#!/usr/bin/env python3
"""Phase N3 acceptance probe: bindings (secrets/cert/SNI, firewall ownership,
network safe-apply, tunnel exposure, elevation tokens).

Boots a fresh QEMU guest and verifies the Phase N3 acceptance gate:
  1. Site create with tls=acme issues per-site cert/key + graph cert node and
     publishes SNI; alias-sharing sites reference-count the same cert_id.
  2. Deleting a site with a published tunnel route removes its cert/key/SNI
     entry, unpublishes the tunnel route, keeps shared server.crt and keeps
     yamtunnel running; deleting one alias site keeps the shared cert alive.
  3. Owner-tagged firewall rules are reported as managed and deleted
     selectively; default flush (manual_only) keeps managed rules and writes a
     pre-flush backup for restore.
  4. Network safe-apply stages /var/lib/yamos/net-pending.json, auto-reverts on
     deadline expiry, confirms persist net.conf, manual revert restores the
     live interface, and a boot_id mismatch (reboot during pending) reverts.
  5. Elevation tokens: scoped, monotonic-clock expiry fields, required for
     destructive planner/job submissions, rejected cross-session and after
     revoke, and locked out after 5 failed re-auth attempts.
"""
import argparse
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402

RESULTS = []
PW = "RootPass123!"


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    print(f"[N3-PROBE] {tag} {name}" + (f" ({detail})" if detail else ""), flush=True)


def ip_u32(s):
    return int(ipaddress.IPv4Address(s))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=240.0)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="yam_n3_")
    disk = os.path.join(tmp, "fat32.disk")
    shutil.copyfile(args.disk, disk)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed = os.path.join(tmp, "test-seed")
    with open(seed, "w", encoding="utf-8") as f:
        f.write(f"root={PW}\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", disk, seed, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sock = os.path.join(tmp, "ser.sock")
    hport = pick_free_port()
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{hport}-:80",
        "-device", "virtio-net-pci,netdev=net0", "-display", "none",
        "-serial", f"unix:{sock},server=on,wait=off",
        "-boot", "d", "-no-reboot",
    ]
    proc = subprocess.Popen(qargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ser = None
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not os.path.exists(sock):
            time.sleep(0.1)
        ser = SerialPump(sock)
        deadline = time.monotonic() + 70
        while time.monotonic() < deadline and "System ready" not in ser.text():
            time.sleep(0.3)
        time.sleep(2.0)

        def login():
            st_, hdrs_, body_ = http_req(hport, "POST", "/api/admin/login",
                                         {"user": "root", "password": PW}, timeout=10)
            if st_ != 200:
                return None, None
            ck = hdrs_.get("Set-Cookie", "").split(";")[0]
            return ck, json.loads(body_).get("csrf", "")

        cookie, csrf = login()
        check("login", bool(cookie and csrf), f"cookie={'yes' if cookie else 'no'}")
        if not cookie:
            return 1

        def timed(method, path, obj=None, timeout=45, ck=None, xcsrf=None):
            t0 = time.perf_counter()
            st_, _, raw = http_req(hport, method, path, obj,
                                   cookie=ck if ck is not None else cookie,
                                   csrf=xcsrf if xcsrf is not None else csrf,
                                   timeout=timeout)
            return st_, raw, (time.perf_counter() - t0)

        def post(path, obj=None, timeout=45, ck=None, xcsrf=None):
            st_, raw, dt = timed("POST", path, obj, timeout, ck, xcsrf)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st_, j, dt

        def get(path, timeout=15, ck=None):
            st_, raw, dt = timed("GET", path, None, timeout, ck)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st_, j, dt

        def fs_read(path):
            st_, j, _ = get(f"/api/admin/fs/read?path={path}", timeout=10)
            if st_ == 200 and isinstance(j, dict) and "content" in j:
                return j.get("content", "")
            return None

        def fs_exists(path):
            return fs_read(path) is not None

        def wait_job(jid, timeout=60.0):
            t0 = time.monotonic()
            last = {}
            while time.monotonic() - t0 < timeout:
                st_, j, _ = get(f"/api/admin/jobs?job_id={jid}", timeout=10)
                if st_ == 200 and j.get("ok") and isinstance(j.get("job"), dict):
                    last = j["job"]
                    if last.get("state") in ("done", "rolled_back", "needs_attention", "cancelled"):
                        return last
                time.sleep(0.4)
            return last

        def graph():
            st_, j, _ = get("/api/admin/graph")
            if st_ == 200 and j.get("ok"):
                return j
            return {}

        def node_by_label(g, label):
            for n in g.get("nodes", []):
                if n.get("label") == label:
                    return n
            return None

        def edges_rel(g, rel):
            return [e for e in g.get("edges", []) if e.get("rel") == rel]

        def status_of(n):
            if not n:
                return {}
            try:
                return json.loads(n.get("status_json") or "{}")
            except Exception:
                return {}

        def tunnel_status():
            st_, j_, _ = get("/api/admin/tunnel/status", timeout=20)
            r = j_.get("result", {}) if isinstance(j_, dict) else {}
            ok = (st_ == 200 and j_.get("ok") is True and isinstance(r, dict) and
                  "state" in r and isinstance(r.get("published_routes"), list))
            return ok, (r if isinstance(r, dict) else {})

        def create_site(host, tls, extra=None):
            req = {"action": "site.create", "host": host, "db_driver": "none",
                   "tls": tls, "start_stack": False}
            if extra:
                req.update(extra)
            st_p, plan, _ = post("/api/admin/plan", req, timeout=10)
            if st_p != 200 or not plan.get("plan_hash"):
                return st_p, plan, {}
            sub = dict(req, plan_hash=plan.get("plan_hash", ""),
                       confirm=plan.get("confirm_phrase", ""))
            st_s, j_s, _ = post("/api/admin/jobs", sub, timeout=10)
            jid = j_s.get("job_id", "")
            job = wait_job(jid, timeout=60.0) if jid else {}
            job["plan_steps"] = [x.get("op") for x in plan.get("steps", [])]
            return st_s, j_s, job

        # ---------------- 1. cert lifecycle + SNI + alias refcount ----------
        host_a, sid_a = "n3alpha.local", "n3alpha_local"
        host_b, sid_b = "n3beta.local", "n3beta_local"
        st_ia, j_ia, job_a = create_site(host_a, "acme")
        cert_a = f"/etc/yamos/certs/sites/{sid_a}/cert.pem"
        key_a = f"/etc/yamos/certs/sites/{sid_a}/key.pem"
        meta_a = f"/etc/yamos/certs/sites/{sid_a}/meta.json"
        ca_txt = fs_read(cert_a) or ""
        ka_txt = fs_read(key_a) or ""
        ma_txt = fs_read(meta_a) or ""
        meta = {}
        try:
            meta = json.loads(ma_txt) if ma_txt else {}
        except Exception:
            pass
        check("cert_issue_creates_site_cert_files",
              st_ia == 202 and job_a.get("state") == "done" and
              "cert.issue" in job_a.get("plan_steps", []) and
              "BEGIN CERTIFICATE" in ca_txt and "PRIVATE KEY" in ka_txt and
              meta.get("state") == "pending" and meta.get("tls") == "acme",
              f"st={st_ia} state={job_a.get('state')} steps={job_a.get('plan_steps')} "
              f"meta_state={meta.get('state')}")

        cert_id = meta.get("cert_id", "")
        g1 = graph()
        site_n = node_by_label(g1, host_a)
        cert_n = node_by_label(g1, cert_id) if cert_id else None
        uses1 = [e for e in edges_rel(g1, "uses")
                 if e.get("dst") == f"urn:yamos:cert:{cert_id}"]
        check("cert_graph_node_state_and_uses_edge",
              site_n is not None and status_of(site_n).get("cert_state") == "pending" and
              cert_n is not None and cert_n.get("kind") == "cert" and len(uses1) == 1,
              f"cert_id={cert_id[:12]} uses={len(uses1)} state={status_of(site_n).get('cert_state')}")

        # Alias site shares the same cert_id (identical cert bytes) -> 2 uses edges
        st_ib, j_ib, job_b = create_site(host_b, "local", {"cert_alias": sid_a})
        cert_b = f"/etc/yamos/certs/sites/{sid_b}/cert.pem"
        cb_txt = fs_read(cert_b) or ""
        g2 = graph()
        uses2 = [e for e in edges_rel(g2, "uses")
                 if e.get("dst") == f"urn:yamos:cert:{cert_id}"]
        check("cert_alias_shares_refcount",
              st_ib == 202 and job_b.get("state") == "done" and
              cb_txt == ca_txt and len(cb_txt) > 100 and len(uses2) == 2,
              f"st={st_ib} state={job_b.get('state')} same_bytes={cb_txt == ca_txt} uses={len(uses2)}")

        # Delete alias site B: own cert copy removed, shared cert node + A survive
        st_db, j_db, _ = post("/api/admin/apps/action",
                              {"action": "delete", "host": host_b}, timeout=60)
        g3 = graph()
        check("shared_cert_survives_alias_site_delete",
              st_db == 200 and j_db.get("ok") is True and j_db.get("state") == "done" and
              not fs_exists(cert_b) and fs_exists(cert_a) and
              node_by_label(g3, cert_id) is not None and node_by_label(g3, host_b) is None,
              f"st={st_db} state={j_db.get('state')} b_gone={not fs_exists(cert_b)} "
              f"a_kept={fs_exists(cert_a)} cert_node={node_by_label(g3, cert_id) is not None}")

        # ---------------- 2. exposure publish / cached GET / site delete ----
        st_e0, j_e0, _ = post("/api/admin/exposure/publish", {"host": host_a}, timeout=10)
        check("exposure_publish_requires_elevation", st_e0 == 403, f"st={st_e0}")

        st_r, j_r, _ = post("/api/admin/reauth",
                            {"scopes": ["exposure.publish", "exposure.unpublish",
                                        "fw.flush", "fw_rule.delete"], "password": PW},
                            timeout=10)
        elev = j_r.get("elevation", "") if isinstance(j_r, dict) else ""
        check("reauth_issues_monotonic_scoped_token",
              st_r == 200 and j_r.get("ok") is True and len(elev) == 64 and
              all(c in "0123456789abcdef" for c in elev) and
              (int(j_r.get("scope_mask", 0)) & 0b11110) == 0b11110 and
              int(j_r.get("ttl_ms", 0)) == 300000 and
              0 < int(j_r.get("expires_ms", 0)) < 10 ** 10 and
              int(j_r.get("max_expires_ms", 0)) - int(j_r.get("expires_ms", 0)) == 600000,
              f"st={st_r} ttl={j_r.get('ttl_ms')} exp={j_r.get('expires_ms')}")

        st_pub, j_pub, _ = post("/api/admin/exposure/publish",
                                {"host": host_a, "elevation": elev}, timeout=30)
        routes_txt = fs_read("/etc/yamos/tunnel/routes.json") or ""
        routes = []
        try:
            routes = json.loads(routes_txt) if routes_txt else []
        except Exception:
            pass
        route_a = next((r for r in routes if r.get("host") == host_a), None)
        g4 = graph()
        exposes4 = [e for e in edges_rel(g4, "exposes")
                    if e.get("src") == f"urn:yamos:site:{sid_a}"]
        site_a_n = node_by_label(g4, host_a)
        check("tunnel_route_publish_records_route_and_edge",
              st_pub == 200 and j_pub.get("ok") is True and j_pub.get("state") == "done" and
              route_a is not None and route_a.get("site_id") == sid_a and
              str(route_a.get("target", "")).startswith("127.0.0.1:") and
              len(exposes4) == 1 and status_of(site_a_n).get("published") is True,
              f"st={st_pub} state={j_pub.get('state')} route={route_a is not None} "
              f"edge={len(exposes4)} pub={status_of(site_a_n).get('published')}")

        lats = []
        ex = {}
        st_ex = 0
        for _ in range(3):
            st_ex, ex, dt_ex = get("/api/admin/exposure", timeout=10)
            lats.append(dt_ex * 1000.0)
        med_ex = sorted(lats)[1]
        ex_sites = {s.get("host"): s for s in ex.get("sites", [])} if isinstance(ex, dict) else {}
        ex_a = ex_sites.get(host_a, {})
        ts = ex.get("tunnel_status", {}) if isinstance(ex, dict) else {}
        check("exposure_get_cached_and_fast",
              st_ex == 200 and ex.get("ok") is True and med_ex < 800.0 and
              ex_a.get("published") is True and ex_a.get("cert_state") == "pending" and
              isinstance(ex.get("routes"), list) and len(ex.get("routes", [])) >= 1 and
              isinstance(ts, dict) and bool(ts) and
              int(ex.get("tunnel_status_age_ms", 999999)) < 15000 and
              isinstance(ex.get("host_tests"), list),
              f"median={med_ex:.1f}ms age={ex.get('tunnel_status_age_ms')} sites={len(ex_sites)}")

        # Delete A: cert/key/meta gone, route unpublished, graph cleaned, server.crt kept
        st_da, j_da, _ = post("/api/admin/apps/action",
                              {"action": "delete", "host": host_a}, timeout=60)
        routes_after = fs_read("/etc/yamos/tunnel/routes.json")
        routes_after_j = []
        if routes_after:
            try:
                routes_after_j = json.loads(routes_after)
            except Exception:
                routes_after_j = []
        g5 = graph()
        still_cert = fs_exists(cert_a) or fs_exists(key_a) or fs_exists(meta_a)
        exp5 = edges_rel(g5, "exposes")
        tun_ok, tun_res = tunnel_status()
        tun_routes = tun_res.get("published_routes", []) if isinstance(tun_res, dict) else []
        check("site_delete_removes_cert_route_keeps_yamtunnel",
              st_da == 200 and j_da.get("ok") is True and j_da.get("state") == "done" and
              not still_cert and fs_exists("/etc/yamos/server.crt") and
              all(r.get("host") != host_a for r in routes_after_j) and
              node_by_label(g5, host_a) is None and
              node_by_label(g5, cert_id) is None and len(exp5) == 0 and
              tun_ok and all(r.get("host") != host_a for r in tun_routes),
              f"st={st_da} state={j_da.get('state')} cert_gone={not still_cert} "
              f"server_crt={fs_exists('/etc/yamos/server.crt')} "
              f"route_gone={all(r.get('host') != host_a for r in routes_after_j)} "
              f"exposes={len(exp5)} tunnel_ok={tun_ok}")

        # ---------------- 3. firewall owner registry ------------------------
        st_fa, j_fa, _ = post("/api/admin/firewall",
                              {"action": "add", "rule_action": 1, "dir": 1, "proto": 6,
                               "dst_port": 9444, "owner_urn": f"urn:yamos:site:{sid_a}"}, timeout=10)
        mid = int(j_fa.get("id", 0)) if isinstance(j_fa, dict) else 0
        st_fu, j_fu, _ = post("/api/admin/firewall",
                              {"action": "add", "rule_action": 1, "dir": 1, "proto": 6,
                               "dst_port": 9445}, timeout=10)
        uid = int(j_fu.get("id", 0)) if isinstance(j_fu, dict) else 0
        st_fbad, _, _ = post("/api/admin/firewall",
                             {"action": "add", "rule_action": 1, "dir": 1, "proto": 6,
                              "dst_port": 9447, "owner_urn": "not-a-urn"}, timeout=10)
        check("firewall_add_owner_tagged_rule",
              st_fa == 200 and j_fa.get("ok") is True and mid > 0 and
              j_fa.get("managed") is True and len(j_fa.get("sig_hash", "")) == 64 and
              st_fu == 200 and j_fu.get("managed") is False and st_fbad == 400,
              f"mid={mid} managed={j_fa.get('managed')} bad={st_fbad}")

        st_fg, j_fg, _ = get("/api/admin/firewall")
        rules = j_fg.get("rules", []) if isinstance(j_fg, dict) else []
        rm = next((r for r in rules if r.get("id") == mid), {})
        ru = next((r for r in rules if r.get("id") == uid), {})
        check("firewall_get_reports_owner_and_managed",
              st_fg == 200 and rm.get("managed") is True and
              rm.get("owner_urn") == f"urn:yamos:site:{sid_a}" and
              len(rm.get("sig_hash", "")) == 64 and
              ru.get("managed") is False and ru.get("owner_urn") == "" and
              "backups_dir" in j_fg,
              f"rm_managed={rm.get('managed')} ru_managed={ru.get('managed')}")

        # default flush = manual_only: managed rule preserved, unmanaged removed, backup written
        st_fl, j_fl, _ = post("/api/admin/firewall", {"action": "flush"}, timeout=30)
        st_fg2, j_fg2, _ = get("/api/admin/firewall")
        rules2 = j_fg2.get("rules", []) if isinstance(j_fg2, dict) else []
        ports2 = [r.get("dst_port") for r in rules2]
        st_bk, j_bk, _ = get("/api/admin/firewall/backups")
        bk_names = [b.get("name") for b in j_bk.get("backups", [])] if isinstance(j_bk, dict) else []
        latest_txt = fs_read("/var/lib/yamos/fw-backups/latest.json") or ""
        check("firewall_flush_manual_only_keeps_managed_with_backup",
              st_fl == 200 and j_fl.get("ok") is True and j_fl.get("state") == "done" and
              9444 in ports2 and 9445 not in ports2 and
              st_bk == 200 and "latest.json" in bk_names and
              any(n != "latest.json" and n.endswith(".json") for n in bk_names) and
              "9445" in latest_txt and "9444" in latest_txt,
              f"st={st_fl} state={j_fl.get('state')} ports={ports2} backups={len(bk_names)}")

        # selective managed delete: add another unmanaged rule, delete managed rule only
        st_fu2, j_fu2, _ = post("/api/admin/firewall",
                                {"action": "add", "rule_action": 1, "dir": 1, "proto": 6,
                                 "dst_port": 9446}, timeout=10)
        uid2 = int(j_fu2.get("id", 0)) if isinstance(j_fu2, dict) else 0
        st_dm, j_dm, _ = post("/api/admin/firewall", {"action": "del", "id": mid}, timeout=30)
        st_fg3, j_fg3, _ = get("/api/admin/firewall")
        rules3 = j_fg3.get("rules", []) if isinstance(j_fg3, dict) else []
        ports3 = [r.get("dst_port") for r in rules3]
        check("firewall_managed_delete_selective",
              st_dm == 200 and j_dm.get("ok") is True and j_dm.get("state") == "done" and
              9444 not in ports3 and 9446 in ports3,
              f"st={st_dm} state={j_dm.get('state')} ports={ports3}")

        # 1-click undo from pre-flush backup
        st_rs, j_rs, _ = post("/api/admin/firewall", {"action": "restore"}, timeout=30)
        st_fg4, j_fg4, _ = get("/api/admin/firewall")
        rules4 = j_fg4.get("rules", []) if isinstance(j_fg4, dict) else []
        r9444 = next((r for r in rules4 if r.get("dst_port") == 9444), {})
        check("firewall_restore_from_backup_restores_owner",
              st_rs == 200 and j_rs.get("ok") is True and int(j_rs.get("restored", 0)) >= 2 and
              int(j_rs.get("owners_restored", 0)) >= 1 and
              r9444.get("managed") is True and
              r9444.get("owner_urn") == f"urn:yamos:site:{sid_a}",
              f"st={st_rs} restored={j_rs.get('restored')} owners={j_rs.get('owners_restored')} "
              f"managed={r9444.get('managed')}")

        # cleanup firewall rules (managed delete via job + direct delete of unmanaged ones)
        if r9444.get("id"):
            post("/api/admin/firewall", {"action": "del", "id": r9444["id"]}, timeout=30)
        for rr in rules4:
            if rr.get("dst_port") in (9445, 9446):
                post("/api/admin/firewall", {"action": "del", "id": rr.get("id")}, timeout=15)

        # ---------------- 4. network safe-apply -----------------------------
        st_n0, n0, _ = get("/api/admin/net")
        iface = n0.get("iface", {}) if isinstance(n0, dict) else {}
        orig_ip = iface.get("ip", "10.0.2.15")
        orig_mask = iface.get("mask", "255.255.255.0")
        orig_gw = iface.get("gateway", "10.0.2.2")
        orig_dns = iface.get("dns", "10.0.2.3")
        if orig_gw in ("", "0.0.0.0"):
            orig_gw = "10.0.2.2"
        if orig_dns in ("", "0.0.0.0"):
            orig_dns = "10.0.2.3"
        base_cfg = {"mode": "static", "ip": orig_ip, "gateway": orig_gw, "dns": orig_dns}

        st_n1, j_n1, _ = post("/api/admin/net/config",
                              dict(base_cfg, prefix=16, timeout_ms=4000), timeout=15)
        st_np1, np1, _ = get("/api/admin/net/pending")
        st_n2, n2, _ = get("/api/admin/net")
        pend1 = np1.get("pending", {}) if isinstance(np1, dict) else {}
        check("net_safe_apply_stages_pending",
              st_n1 == 200 and j_n1.get("pending") is True and int(j_n1.get("ttl_ms", 0)) == 4000 and
              int(j_n1.get("deadline_ms", 0)) > 0 and
              st_np1 == 200 and pend1.get("active") is True and
              0 < int(pend1.get("remaining_ms", 0)) <= 4000 and
              (pend1.get("proposed") or {}).get("prefix") == 16 and
              n2.get("iface", {}).get("mask") == "255.255.0.0" and
              n2.get("pending", {}).get("active") is True and
              fs_exists("/var/lib/yamos/net-pending.json"),
              f"st={st_n1} pending={pend1.get('active')} rem={pend1.get('remaining_ms')} "
              f"mask={n2.get('iface', {}).get('mask')}")

        # Auto-revert on deadline expiry (no confirm, no browser, stackd untouched)
        t0 = time.monotonic()
        reverted = False
        np2 = {}
        while time.monotonic() - t0 < 9.0:
            st_np2, np2, _ = get("/api/admin/net/pending", timeout=10)
            if st_np2 == 200 and np2.get("pending", {}).get("active") is False:
                reverted = True
                break
            time.sleep(0.4)
        st_n3, n3, _ = get("/api/admin/net")
        check("net_auto_revert_on_deadline",
              reverted and n3.get("iface", {}).get("mask") == orig_mask and
              n3.get("pending", {}).get("active") is False and
              not fs_exists("/var/lib/yamos/net-pending.json") and
              not (n3.get("config", {}).get("mode") == "static" and
                   n3.get("config", {}).get("prefix") == 16),
              f"reverted={reverted} mask={n3.get('iface', {}).get('mask')} "
              f"cfg={n3.get('config', {}).get('mode')}/{n3.get('config', {}).get('prefix')}")

        # Confirm persists net.conf and clears pending
        st_n4, j_n4, _ = post("/api/admin/net/config",
                              dict(base_cfg, prefix=24, timeout_ms=10000), timeout=15)
        st_cf, j_cf, _ = post("/api/admin/net/confirm", {}, timeout=10)
        st_n5, n5, _ = get("/api/admin/net")
        check("net_confirm_persists_config",
              st_n4 == 200 and j_n4.get("pending") is True and
              st_cf == 200 and j_cf.get("confirmed") is True and
              j_cf.get("pending") is False and
              n5.get("config", {}).get("mode") == "static" and
              n5.get("config", {}).get("prefix") == 24 and
              n5.get("config", {}).get("ip") == orig_ip and
              n5.get("pending", {}).get("active") is False and
              not fs_exists("/var/lib/yamos/net-pending.json"),
              f"st={st_cf} mode={n5.get('config', {}).get('mode')} pfx={n5.get('config', {}).get('prefix')}")

        # Reset net.conf to dhcp via config + confirm
        post("/api/admin/net/config", {"mode": "dhcp", "timeout_ms": 10000}, timeout=15)
        post("/api/admin/net/confirm", {}, timeout=10)
        st_nr0, nr0, _ = get("/api/admin/net")
        dhcp_reset = nr0.get("config", {}).get("mode") == "dhcp"

        # Manual revert restores previous live interface values
        st_n6, j_n6, _ = post("/api/admin/net/config",
                              dict(base_cfg, prefix=16, timeout_ms=15000), timeout=15)
        st_n7, n7, _ = get("/api/admin/net")
        st_rv, j_rv, _ = post("/api/admin/net/revert", {}, timeout=10)
        st_n8, n8, _ = get("/api/admin/net")
        check("net_manual_revert_restores_previous",
              dhcp_reset and st_n6 == 200 and n7.get("iface", {}).get("mask") == "255.255.0.0" and
              st_rv == 200 and j_rv.get("reverted") is True and
              n8.get("iface", {}).get("mask") == orig_mask and
              n8.get("pending", {}).get("active") is False and
              not fs_exists("/var/lib/yamos/net-pending.json"),
              f"rv={st_rv} mask_before={n7.get('iface', {}).get('mask')} "
              f"mask_after={n8.get('iface', {}).get('mask')} dhcp_reset={dhcp_reset}")

        # Reboot during pending window: boot_id mismatch triggers revert in PID-1 tick
        crafted = {
            "previous": {"mode": "dhcp", "ip_u32": 0, "prefix": 24, "gateway_u32": 0, "dns_u32": 0},
            "proposed": {"mode": "static", "ip_u32": ip_u32(orig_ip), "prefix": 24,
                         "gateway_u32": ip_u32(orig_gw), "dns_u32": ip_u32(orig_dns)},
            "previous_live": {"ip_u32": ip_u32(orig_ip), "netmask_u32": ip_u32(orig_mask),
                              "gateway_u32": ip_u32(orig_gw), "dns_u32": ip_u32(orig_dns),
                              "dhcp_done": True, "is_up": True},
            "deadline_ms": 999999999,
            "saved_ms": 1,
            "boot_id": "deadbeefdeadbeefdeadbeefdeadbeef",
            "applied": False,
        }
        st_wr, _, _ = post("/api/admin/fs/write",
                           {"path": "/var/lib/yamos/net-pending.json",
                            "content": json.dumps(crafted, separators=(",", ":")) + "\n"},
                           timeout=10)
        boot_rev = False
        t0 = time.monotonic()
        while time.monotonic() - t0 < 4.0:
            if not fs_exists("/var/lib/yamos/net-pending.json"):
                boot_rev = True
                break
            time.sleep(0.3)
        st_n9, n9, _ = get("/api/admin/net")
        check("net_reboot_boot_id_mismatch_reverts",
              st_wr == 200 and boot_rev and n9.get("pending", {}).get("active") is False and
              n9.get("iface", {}).get("ip") == orig_ip and
              n9.get("config", {}).get("mode") == "dhcp",
              f"write={st_wr} reverted={boot_rev} ip={n9.get('iface', {}).get('ip')}")

        # ---------------- 5. elevation token enforcement --------------------
        st_ea, _, _ = post("/api/admin/reauth", {"password": PW}, timeout=10)
        st_eb, _, _ = post("/api/admin/reauth",
                           {"scopes": ["not.a.scope"], "password": PW}, timeout=10)
        st_ec, _, _ = post("/api/admin/reauth",
                           {"scopes": ["exposure.publish"], "password": "WrongPass999!"}, timeout=10)
        check("reauth_validates_scopes_and_password",
              st_ea == 400 and st_eb == 400 and st_ec == 401,
              f"noscopes={st_ea} badscope={st_eb} badpw={st_ec}")

        # Destructive planner/job submissions require elevation
        st_p1, _, _ = post("/api/admin/plan", {"action": "fw.flush"}, timeout=10)
        st_p2, _, _ = post("/api/admin/jobs", {"action": "fw.flush", "mode": "manual_only"}, timeout=10)
        st_p3, _, _ = post("/api/admin/exposure/unpublish", {"host": host_a}, timeout=10)
        check("destructive_ops_require_elevation",
              st_p1 == 403 and st_p2 == 403 and st_p3 == 403,
              f"plan={st_p1} jobs={st_p2} unpublish={st_p3}")

        # Wrong scope rejected
        st_r2, j_r2, _ = post("/api/admin/reauth",
                              {"scopes": ["exposure.publish"], "password": PW}, timeout=10)
        tok_pub = j_r2.get("elevation", "") if isinstance(j_r2, dict) else ""
        st_ws1, _, _ = post("/api/admin/plan",
                            {"action": "fw.flush", "elevation": tok_pub}, timeout=10)
        st_ws2, _, _ = post("/api/admin/jobs",
                            {"action": "fw_rule.delete", "rule_id": 1, "elevation": tok_pub}, timeout=10)
        check("elevation_wrong_scope_rejected",
              st_r2 == 200 and len(tok_pub) == 64 and st_ws1 == 403 and st_ws2 == 403,
              f"plan_fw_flush={st_ws1} jobs_fw_del={st_ws2}")

        # Cross-session token rejection
        cookie2, csrf2 = login()
        st_xs, j_xs, _ = post("/api/admin/exposure/publish",
                              {"host": host_a, "elevation": tok_pub},
                              timeout=15, ck=cookie2, xcsrf=csrf2)
        check("elevation_cross_session_rejected",
              bool(cookie2) and st_xs == 403,
              f"st={st_xs} err={j_xs.get('error', '')[:40]}")

        # Revoke invalidates token
        st_r3, j_r3, _ = post("/api/admin/reauth",
                              {"scopes": ["exposure.publish"], "password": PW}, timeout=10)
        tok_rv = j_r3.get("elevation", "") if isinstance(j_r3, dict) else ""
        st_rev, j_rev, _ = post("/api/admin/reauth/revoke",
                                {"elevation": tok_rv}, timeout=10)
        st_after, _, _ = post("/api/admin/plan",
                              {"action": "exposure.publish", "host": host_a, "elevation": tok_rv},
                              timeout=10)
        check("elevation_revoke_invalidates_token",
              st_r3 == 200 and len(tok_rv) == 64 and st_rev == 200 and
              j_rev.get("ok") is True and int(j_rev.get("revoked", 0)) >= 1 and
              st_after == 403,
              f"revoked={j_rev.get('revoked')} after={st_after}")

        # Session logout invalidates session-bound elevation token
        cookie3, csrf3 = login()
        st_r4, j_r4, _ = post("/api/admin/reauth",
                              {"scopes": ["exposure.publish"], "password": PW},
                              timeout=10, ck=cookie3, xcsrf=csrf3)
        tok_s3 = j_r4.get("elevation", "") if isinstance(j_r4, dict) else ""
        st_ok3, _, _ = post("/api/admin/plan",
                            {"action": "exposure.publish", "host": host_a, "elevation": tok_s3},
                            timeout=10, ck=cookie3, xcsrf=csrf3)
        st_lo, _, _ = post("/api/admin/logout", {}, timeout=10, ck=cookie3, xcsrf=csrf3)
        st_gone, _, _ = post("/api/admin/plan",
                             {"action": "exposure.publish", "host": host_a, "elevation": tok_s3},
                             timeout=10, ck=cookie3, xcsrf=csrf3)
        check("logout_invalidates_session_bound_token",
              st_r4 == 200 and len(tok_s3) == 64 and st_ok3 == 404 and st_lo == 200 and st_gone == 401,
              f"before_logout={st_ok3} logout={st_lo} after_logout={st_gone}")

        # Brute-force lockout after 5 failures (done last: locks this IP out of reauth)
        fails = 0
        locked = False
        for _ in range(6):
            st_w, _, _ = post("/api/admin/reauth",
                              {"scopes": ["exposure.publish"], "password": "WrongPass999!"},
                              timeout=10)
            if st_w == 401:
                fails += 1
            elif st_w == 429:
                locked = True
                break
        st_lv, _, _ = post("/api/admin/reauth",
                           {"scopes": ["exposure.publish"], "password": PW}, timeout=10)
        check("reauth_lockout_after_five_failures",
              locked and fails <= 5 and st_lv == 429,
              f"fails={fails} locked={locked} valid_while_locked={st_lv}")

    finally:
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"[N3-PROBE] RESULT: {'PASS' if passed == total else 'FAIL'} {passed}/{total}", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
