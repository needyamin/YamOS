#!/usr/bin/env python3
"""Phase N4 acceptance probe: unified UI shell, impact modal, palette/deep links,
unified services model, and plan-gated destructive actions.

Boots a fresh QEMU guest and verifies:
  1. Static admin_ui.html shell markers (16 nav items, jobs drawer, command
     palette, impact modal, openImpact usage for every destructive action,
     brand token parity, no CDN, reduced-motion + focus-visible rules).
  2. /api/admin/services returns unified PID-1 (init) and yamd units with
     supervisor/readiness/boot/used_by metadata; Stop != Disable.
  3. Every destructive action (unit.*, proc.*, fw.*, fs.delete, volume.*,
     user.*, pkg.*) requires a plan_hash and typed confirm_text: live API tests
     return 409 without them and 200/500 (executed) with them.
  4. fs write is atomic with expect_mtime conflict detection (409).
  5. /api/admin/graph?summary=1, /api/admin/jobs?active=1 and ?local=1 shapes.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402

RESULTS = []
PW = "RootPass123!"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    print(f"[N4-PROBE] {tag} {name}" + (f" ({detail})" if detail else ""), flush=True)


def static_ui_checks():
    p = os.path.join(ROOT, "src", "os", "services", "httpd", "admin_ui.html")
    html = open(p, encoding="utf-8").read()
    nav_tabs = re.findall(r'data-tab="([a-z0-9_-]+)"', html)
    check("ui_16_nav_items", len(nav_tabs) == 16 and "onboarding" in nav_tabs and "features" in nav_tabs and "proxmox" not in nav_tabs,
          f"count={len(nav_tabs)}")
    # Phase 7: automated WCAG 2.1 AA + UTF-8/i18n/RTL verification
    check("wcag_no_utf8_replacement", "\ufffd" not in html, "")
    for wlabel, marker in (
        ("wcag_skip_link", "skip-link"),
        ("wcag_main_landmark", 'role="main"'),
        ("wcag_banner_landmark", 'role="banner"'),
        ("wcag_nav_label", 'aria-label="Primary navigation"'),
        ("wcag_live_region", 'aria-live="polite"'),
        ("i18n_lang_selector", 'id="langSel"'),
        ("i18n_bengali_utf8", "\u09ac\u09be\u0982\u09b2\u09be"),
        ("i18n_arabic_rtl_utf8", "\u0627\u0644\u0639\u0631\u0628\u064a\u0629"),
        ("i18n_dir_switch", "document.documentElement.dir"),
    ):
        check(wlabel, marker in html, "")
    for marker in ("jobsBtn", "jobsCount", "jobsDrawer", "globalSearchBtn", "cmdPalette",
                   "impactModal", "impactCard", "detailDrawer", "globalBanners", "viewRoot",
                   "openImpact", "navigate", "applyDeepLink", "confirm_text", "plan_hash",
                   "plan_hash_required", "confirm_required", "Ctrl", "prefers-reduced-motion",
                   ":focus-visible", 'role="dialog"', 'aria-modal="true"', "graph?summary=1",
                   "jobs?active=1", "expect_mtime"):
        check("ui_marker_" + marker.replace("?", "_").replace('"', "").replace(":", "").replace("=", ""),
              marker in html, "")
    actions = ("unit.stop", "unit.restart", "unit.disable", "proc.signal", "proc.kill",
               "fw.flush", "fw_rule.delete", "fs.delete", "volume.rollback",
               "user.delete", "user.set_role", "pkg.remove", "pkg.upgrade")
    missing = [a for a in actions if a not in html]
    check("ui_impact_actions_wired", not missing, f"missing={missing}")
    check("ui_openImpact_usage", html.count("openImpact(") >= 12, f"count={html.count('openImpact(')}")
    bad_cdn = re.findall(r'(?:src|href)\s*=\s*["\']https?://', html)
    cdn_hosts = re.findall(r'https?://(?:cdn|unpkg|cdnjs|ajax|fonts\.googleapis|fonts\.gstatic)[^"\'\s<]*', html)
    check("ui_no_cdn", not bad_cdn and not cdn_hosts, f"bad={bad_cdn[:2]} cdn={cdn_hosts[:2]}")
    # brand token parity subset (mirrors assets/branding/tokens.css)
    tok_path = os.path.join(ROOT, "assets", "branding", "tokens.css")
    pairs = 0
    if os.path.exists(tok_path):
        tcss = open(tok_path, encoding="utf-8").read()
        for m in re.finditer(r'(--[a-z0-9-]+)\s*:\s*([^;]+);', tcss):
            if m.group(1) in html:
                pairs += 1
    check("ui_brand_token_parity", pairs >= 40, f"pairs={pairs}")
    # Stop != Disable UI wording present
    check("ui_stop_ne_disable", "Stop &ne; Disable" in html or "Stop \u2260 Disable" in html or "does not stop the unit" in html, "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=300.0)
    args = ap.parse_args()

    static_ui_checks()

    tmp = tempfile.mkdtemp(prefix="yam_n4_")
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
        deadline2 = time.monotonic() + 45
        while time.monotonic() < deadline2 and "YAMSTACKD READY" not in ser.text():
            time.sleep(0.3)
        time.sleep(1.5)

        st_, hdrs_, body_ = http_req(hport, "POST", "/api/admin/login",
                                     {"user": "root", "password": PW}, timeout=10)
        cookie = hdrs_.get("Set-Cookie", "").split(";")[0] if st_ == 200 else ""
        csrf = json.loads(body_).get("csrf", "") if st_ == 200 else ""
        check("login", bool(cookie and csrf), f"st={st_}")
        if not cookie:
            return 1

        def post(path, obj=None, timeout=45):
            st_, _, raw = http_req(hport, "POST", path, obj, cookie=cookie, csrf=csrf, timeout=timeout)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st_, j

        def get(path, timeout=15):
            st_, _, raw = http_req(hport, "GET", path, None, cookie=cookie, timeout=timeout)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st_, j

        def wait_job(jid, timeout=60.0):
            t0 = time.monotonic()
            last = {}
            while time.monotonic() - t0 < timeout:
                st_, j = get(f"/api/admin/jobs?job_id={jid}", timeout=10)
                if st_ == 200 and j.get("ok") and isinstance(j.get("job"), dict):
                    last = j["job"]
                    if last.get("state") in ("done", "failed", "rolled_back", "needs_attention", "cancelled"):
                        return last
                time.sleep(0.4)
            return last

        # ---------------- elevation token (admin scope) ----------------
        st_r, j_r = post("/api/admin/reauth", {"scopes": ["admin"], "password": PW}, timeout=10)
        elev = j_r.get("elevation", "") if isinstance(j_r, dict) else ""
        check("reauth_admin_scope", st_r == 200 and len(elev) == 64, f"st={st_r} len={len(elev)}")

        # ---------------- 1. unified services model ----------------
        st_sv, sv = get("/api/admin/services")
        services = sv.get("services", []) if isinstance(sv, dict) else []
        init_units = [s for s in services if s.get("supervisor") == "init"]
        yamd_units = [s for s in services if s.get("supervisor") == "yamd"]
        meta_ok = all(("ready" in s and "boot" in s and "used_by" in s and "description" in s) for s in services)
        check("services_unified_fields", st_sv == 200 and len(init_units) >= 10 and meta_ok,
              f"init={len(init_units)} yamd={len(yamd_units)} meta={meta_ok}")
        if not yamd_units:
            # Create a site so a yamd per-site unit exists, then re-check.
            req = {"action": "site.create", "host": "n4site.local", "db_driver": "none",
                   "app": "/bin/yamweb-app", "tls": "local", "waf": "on", "start_stack": False}
            st_p, plan = post("/api/admin/plan", req, timeout=15)
            if st_p == 200 and plan.get("plan_hash"):
                sub = dict(req, plan_hash=plan.get("plan_hash", ""),
                           confirm_text=plan.get("confirm_phrase", ""))
                st_j, j_j = post("/api/admin/jobs", sub, timeout=15)
                if st_j == 200 and j_j.get("job_id"):
                    wait_job(j_j["job_id"], timeout=60.0)
            time.sleep(1.5)
            st_sv, sv = get("/api/admin/services")
            services = sv.get("services", []) if isinstance(sv, dict) else []
            yamd_units = [s for s in services if s.get("supervisor") == "yamd"]
        check("services_yamd_units_present", len(yamd_units) >= 1,
              f"yamd={[u.get('name') for u in yamd_units][:4]}")
        ymeta = all(("ready" in s and "boot" in s and "enabled" in s and "used_by" in s) for s in yamd_units)
        check("services_yamd_metadata", bool(yamd_units) and ymeta, "")

        # ---------------- 2. Stop != Disable (cron) ----------------
        def svc_of(name, sup="init"):
            _, d = get("/api/admin/services")
            for s in d.get("services", []):
                if s.get("name") == name and (s.get("supervisor") or "init") == sup:
                    return s
            return {}

        def plan_req(body):
            return post("/api/admin/plan", body, timeout=15)

        def submit(body, timeout=20):
            return post("/api/admin/jobs", body, timeout=timeout)

        c0 = svc_of("cron")
        st_nd, _ = plan_req({"action": "unit.disable", "name": "cron", "supervisor": "init"})
        check("unit_disable_plan_requires_elevation", st_nd == 403, f"st={st_nd}")
        st_p, p = plan_req({"action": "unit.disable", "name": "cron", "supervisor": "init", "elevation": elev})
        ph = p.get("plan_hash", "") if isinstance(p, dict) else ""
        cp = p.get("confirm_phrase", "") if isinstance(p, dict) else ""
        check("unit_disable_plan_ok", st_p == 200 and bool(ph) and cp == "DISABLE cron",
              f"st={st_p} cp={cp}")
        base = {"action": "unit.disable", "name": "cron", "supervisor": "init", "elevation": elev}
        st_np, j_np = submit(dict(base, confirm_text="DISABLE cron"))
        check("jobs_without_plan_hash_409", st_np == 409 and j_np.get("code") == "plan_hash_required",
              f"st={st_np} err={j_np.get('error')}")
        st_wc, j_wc = submit(dict(base, plan_hash=ph, confirm_text="WRONG PHRASE"))
        check("jobs_wrong_confirm_text_409", st_wc == 409 and j_wc.get("code") == "confirm_required",
              f"st={st_wc} err={j_wc.get('error')}")
        st_ok, j_ok = submit(dict(base, plan_hash=ph, confirm_text="DISABLE cron"))
        check("unit_disable_executes", st_ok == 200 and j_ok.get("ok") is True and j_ok.get("state") == "done" and j_ok.get("local") is True,
              f"st={st_ok} job={j_ok.get('job_id')} state={j_ok.get('state')}")
        c1 = svc_of("cron")
        check("disable_keeps_running", c1.get("running") is True and c1.get("enabled") is False,
              f"running={c1.get('running')} enabled={c1.get('enabled')}")
        # re-enable boot
        st_p, p = plan_req({"action": "unit.enable", "name": "cron", "supervisor": "init"})
        st_e, j_e = submit({"action": "unit.enable", "name": "cron", "supervisor": "init",
                            "plan_hash": p.get("plan_hash", ""), "confirm_text": ""})
        c2 = svc_of("cron")
        check("unit_enable_restores_boot", st_p == 200 and st_e == 200 and c2.get("enabled") is True,
              f"plan={st_p} job={st_e} enabled={c2.get('enabled')}")
        # stop requires elevation + confirm, and leaves enabled true
        st_ps, _ = plan_req({"action": "unit.stop", "name": "cron", "supervisor": "init"})
        check("unit_stop_plan_requires_elevation", st_ps == 403, f"st={st_ps}")
        st_p, p = plan_req({"action": "unit.stop", "name": "cron", "supervisor": "init", "elevation": elev})
        ph = p.get("plan_hash", "")
        cp = p.get("confirm_phrase", "")
        base = {"action": "unit.stop", "name": "cron", "supervisor": "init", "elevation": elev}
        st_nc, j_nc = submit(dict(base, plan_hash=ph))
        check("unit_stop_missing_confirm_409", st_nc == 409 and j_nc.get("code") == "confirm_required" and cp == "STOP cron",
              f"st={st_nc} cp={cp}")
        st_st, j_st = submit(dict(base, plan_hash=ph, confirm_text="STOP cron"))
        c3 = svc_of("cron")
        check("stop_stops_but_keeps_boot_enabled",
              st_st == 200 and c3.get("running") is False and c3.get("enabled") is True,
              f"st={st_st} running={c3.get('running')} enabled={c3.get('enabled')}")
        st_p, p = plan_req({"action": "unit.start", "name": "cron", "supervisor": "init"})
        st_rs, _ = submit({"action": "unit.start", "name": "cron", "supervisor": "init",
                           "plan_hash": p.get("plan_hash", ""), "confirm_text": ""})
        c4 = svc_of("cron")
        check("unit_start_restores_running", st_p == 200 and st_rs == 200 and c4.get("running") is True,
              f"plan={st_p} job={st_rs} running={c4.get('running')}")

        # ---------------- 3. processes ----------------
        st_t, td = get("/api/admin/tasks")
        tasks = td.get("tasks", []) if isinstance(td, dict) else []
        check("tasks_have_start_tick", st_t == 200 and bool(tasks) and all("start_tick" in t for t in tasks),
              f"n={len(tasks)}")
        st_pp, _ = plan_req({"action": "proc.signal", "pid": 999999, "sig": 15, "pid_start_ms": 1})
        check("proc_signal_plan_requires_elevation", st_pp == 403, f"st={st_pp}")
        st_pk, _ = plan_req({"action": "proc.kill", "pid": 999999, "sig": 9, "pid_start_ms": 1})
        check("proc_kill_plan_requires_elevation", st_pk == 403, f"st={st_pk}")
        st_p, p = plan_req({"action": "proc.signal", "pid": 999999, "sig": 15, "pid_start_ms": 1, "elevation": elev})
        ph = p.get("plan_hash", "")
        check("proc_signal_plan_ok", st_p == 200 and bool(ph) and p.get("confirm_phrase") == "SIGNAL 999999",
              f"st={st_p} cp={p.get('confirm_phrase')}")
        pbody = {"action": "proc.signal", "pid": 999999, "sig": 15, "pid_start_ms": 1, "elevation": elev}
        st_np, _ = submit(dict(pbody, confirm_text="SIGNAL 999999"))
        check("proc_signal_without_plan_hash_409", st_np == 409, f"st={st_np}")
        st_wc, _ = submit(dict(pbody, plan_hash=ph, confirm_text="SIGNAL 1"))
        check("proc_signal_wrong_confirm_409", st_wc == 409, f"st={st_wc}")
        st_nf, j_nf = submit(dict(pbody, plan_hash=ph, confirm_text="SIGNAL 999999"))
        check("proc_signal_missing_task_fails_safely", st_nf == 500 and str(j_nf.get("job_id", "")).startswith("job-local-"),
              f"st={st_nf} job={j_nf.get('job_id')} err={str(j_nf.get('error', ''))[:40]}")
        # identity check: wrong pid_start_ms must not signal a live process
        live = next((t for t in tasks if int(t.get("pid", 0)) > 2 and t.get("is_user")), None)
        if live is None:
            live = next((t for t in tasks if int(t.get("pid", 0)) > 2), None)
        if live:
            pid = int(live["pid"])
            wrong_start = int(live.get("start_tick", 0)) + 12345
            st_p, p = plan_req({"action": "proc.signal", "pid": pid, "sig": 15, "pid_start_ms": wrong_start, "elevation": elev})
            st_id, j_id = submit({"action": "proc.signal", "pid": pid, "sig": 15, "pid_start_ms": wrong_start,
                                  "elevation": elev, "plan_hash": p.get("plan_hash", ""),
                                  "confirm_text": "SIGNAL %d" % pid})
            st_after, td_after = get("/api/admin/tasks")
            still = any(int(t.get("pid", 0)) == pid for t in td_after.get("tasks", []))
            check("proc_signal_pid_identity_check", st_id == 500 and "identity" in str(j_id.get("error", "")).lower() and still,
                  f"st={st_id} err={str(j_id.get('error', ''))[:50]} still={still}")
        else:
            check("proc_signal_pid_identity_check", False, "no live task found")

        # ---------------- 4. firewall ----------------
        st_fp, _ = plan_req({"action": "fw.flush", "mode": "manual_only"})
        check("fw_flush_plan_requires_elevation", st_fp == 403, f"st={st_fp}")
        st_p, p = plan_req({"action": "fw.flush", "mode": "manual_only", "elevation": elev})
        ph = p.get("plan_hash", "")
        check("fw_flush_plan_ok", st_p == 200 and bool(ph), f"st={st_p}")
        st_np, _ = submit({"action": "fw.flush", "mode": "manual_only", "elevation": elev})
        check("fw_flush_without_plan_hash_409", st_np == 409, f"st={st_np}")
        st_fj, j_fj = submit({"action": "fw.flush", "mode": "manual_only", "elevation": elev,
                              "plan_hash": ph, "confirm_text": ""})
        if st_fj in (200, 202) and j_fj.get("job_id"):
            jdone = wait_job(j_fj["job_id"], timeout=40.0)
            check("fw_flush_executes_with_plan_hash", jdone.get("state") == "done", f"state={jdone.get('state')}")
        else:
            check("fw_flush_executes_with_plan_hash", False, f"st={st_fj}")
        post("/api/admin/firewall", {"action": "add", "rule_action": 0, "dir": 1, "proto": 6,
                                     "dst_port": 45678, "src_ip": ""}, timeout=10)
        _, fw = get("/api/admin/firewall")
        rid = 0
        for r in fw.get("rules", []):
            if int(r.get("dst_port", 0)) == 45678:
                rid = int(r.get("id", 0))
        check("firewall_rule_added", rid > 0, f"id={rid}")
        st_fd, _ = plan_req({"action": "fw_rule.delete", "rule_id": rid})
        check("fw_rule_delete_plan_requires_elevation", st_fd == 403, f"st={st_fd}")
        st_p, p = plan_req({"action": "fw_rule.delete", "rule_id": rid, "elevation": elev})
        ph = p.get("plan_hash", "")
        st_np, _ = submit({"action": "fw_rule.delete", "rule_id": rid, "elevation": elev})
        check("fw_rule_delete_without_plan_hash_409", st_np == 409, f"st={st_np}")
        st_fd2, j_fd2 = submit({"action": "fw_rule.delete", "rule_id": rid, "elevation": elev,
                                "plan_hash": ph, "confirm_text": ""})
        if st_fd2 in (200, 202) and j_fd2.get("job_id"):
            jdone = wait_job(j_fd2["job_id"], timeout=40.0)
            _, fw2 = get("/api/admin/firewall")
            gone = not any(int(r.get("dst_port", 0)) == 45678 for r in fw2.get("rules", []))
            check("fw_rule_delete_executes_with_plan_hash", jdone.get("state") == "done" and gone,
                  f"state={jdone.get('state')} gone={gone}")
        else:
            check("fw_rule_delete_executes_with_plan_hash", False, f"st={st_fd2}")

        # ---------------- 5. storage: mtime conflict + fs.delete + volume ----------------
        path = "/tmp/n4_probe.txt"
        st_w1, w1 = post("/api/admin/fs/write", {"path": path, "content": "one"}, timeout=10)
        mt1 = w1.get("mtime", -1)
        st_r, rr = get(f"/api/admin/fs/read?path={path}", timeout=10)
        check("fs_write_returns_mtime", st_w1 == 200 and mt1 != -1 and rr.get("mtime") == mt1,
              f"mtime={mt1} read_mtime={rr.get('mtime')}")
        st_c, c = post("/api/admin/fs/write", {"path": path, "content": "stale", "expect_mtime": (mt1 - 100 if mt1 > 100 else 0)}, timeout=10)
        check("fs_write_conflict_409", st_c == 409 and (c.get("code") == "conflict" or c.get("conflict") is True),
              f"st={st_c} code={c.get('code')}")
        st_w2, w2 = post("/api/admin/fs/write", {"path": path, "content": "two", "expect_mtime": mt1}, timeout=10)
        check("fs_write_atomic_with_mtime", st_w2 == 200 and w2.get("atomic") is True and w2.get("mtime") != mt1,
              f"st={st_w2} atomic={w2.get('atomic')}")
        st_fdel, _ = plan_req({"action": "fs.delete", "path": path})
        check("fs_delete_plan_requires_elevation", st_fdel == 403, f"st={st_fdel}")
        st_p, p = plan_req({"action": "fs.delete", "path": path, "elevation": elev})
        ph = p.get("plan_hash", "")
        check("fs_delete_plan_ok", st_p == 200 and bool(ph) and p.get("confirm_phrase") == f"DELETE {path}",
              f"st={st_p} cp={p.get('confirm_phrase')}")
        fbody = {"action": "fs.delete", "path": path, "elevation": elev}
        st_np, _ = submit(dict(fbody, confirm_text=f"DELETE {path}"))
        check("fs_delete_without_plan_hash_409", st_np == 409, f"st={st_np}")
        st_nc, _ = submit(dict(fbody, plan_hash=ph))
        check("fs_delete_missing_confirm_409", st_nc == 409, f"st={st_nc}")
        st_del, j_del = submit(dict(fbody, plan_hash=ph, confirm_text=f"DELETE {path}"))
        st_rd, _ = get(f"/api/admin/fs/read?path={path}", timeout=10)
        check("fs_delete_executes_with_plan_hash", st_del == 200 and j_del.get("state") == "done" and st_rd == 404,
              f"st={st_del} read={st_rd}")
        st_p, p = plan_req({"action": "volume.snapshot", "name": "n4snap"})
        ph = p.get("plan_hash", "")
        st_np, _ = submit({"action": "volume.snapshot", "name": "n4snap"})
        check("volume_snapshot_requires_plan_hash", st_p == 200 and bool(ph) and st_np == 409,
              f"plan={st_p} nohash={st_np}")
        st_vr, _ = plan_req({"action": "volume.rollback", "name": "n4snap"})
        check("volume_rollback_plan_requires_elevation", st_vr == 403, f"st={st_vr}")
        st_p, p = plan_req({"action": "volume.rollback", "name": "n4snap", "elevation": elev})
        ph = p.get("plan_hash", "")
        st_wc, _ = submit({"action": "volume.rollback", "name": "n4snap", "elevation": elev,
                           "plan_hash": ph, "confirm_text": "ROLLBACK nope"})
        check("volume_rollback_requires_confirm_text",
              st_p == 200 and p.get("confirm_phrase") == "ROLLBACK n4snap" and st_wc == 409,
              f"plan={st_p} cp={p.get('confirm_phrase')} wrong={st_wc}")

        # ---------------- 6. users ----------------
        post("/api/admin/users", {"action": "create", "user": "n4user", "password": "UserPass123!", "admin": False}, timeout=10)
        st_u, ul = get("/api/admin/users")
        nu = next((u for u in ul.get("users", []) if u.get("name") == "n4user"), {})
        check("users_list_has_session_meta", st_u == 200 and "sessions" in nu and "session_count" in nu and "proc_count" in nu,
              f"keys={sorted([k for k in nu.keys() if k in ('sessions','session_count','proc_count','owned_sites')])}")
        st_ur, _ = plan_req({"action": "user.set_role", "user": "n4user", "role": "admin"})
        check("user_set_role_plan_requires_elevation", st_ur == 403, f"st={st_ur}")
        st_p, p = plan_req({"action": "user.set_role", "user": "n4user", "role": "admin", "elevation": elev})
        ph = p.get("plan_hash", "")
        rbody = {"action": "user.set_role", "user": "n4user", "role": "admin", "elevation": elev}
        st_np, _ = submit(dict(rbody, confirm_text="SET ROLE n4user admin"))
        st_nc, _ = submit(dict(rbody, plan_hash=ph))
        st_ok, j_ok = submit(dict(rbody, plan_hash=ph, confirm_text="SET ROLE n4user admin"))
        _, ul2 = get("/api/admin/users")
        nu2 = next((u for u in ul2.get("users", []) if u.get("name") == "n4user"), {})
        check("user_set_role_plan_gated_and_executes",
              st_p == 200 and p.get("confirm_phrase") == "SET ROLE n4user admin" and st_np == 409 and st_nc == 409 and
              st_ok == 200 and j_ok.get("state") == "done" and nu2.get("admin") is True,
              f"plan={st_p} nohash={st_np} noconf={st_nc} job={st_ok} admin={nu2.get('admin')}")
        st_rv, j_rv = post("/api/admin/users", {"action": "revoke", "user": "n4user"}, timeout=10)
        check("users_revoke_sessions_endpoint", st_rv == 200 and j_rv.get("revoked") is True, f"st={st_rv}")
        st_ud, _ = plan_req({"action": "user.delete", "user": "n4user", "transfer_to": "root", "archive_home": True})
        check("user_delete_plan_requires_elevation", st_ud == 403, f"st={st_ud}")
        st_p, p = plan_req({"action": "user.delete", "user": "n4user", "transfer_to": "root",
                            "archive_home": True, "elevation": elev})
        ph = p.get("plan_hash", "")
        dbody = {"action": "user.delete", "user": "n4user", "transfer_to": "root",
                 "archive_home": True, "elevation": elev}
        st_np, _ = submit(dict(dbody, confirm_text="DELETE USER n4user"))
        st_nc, _ = submit(dict(dbody, plan_hash=ph, confirm_text="DELETE USER nope"))
        st_ok, j_ok = submit(dict(dbody, plan_hash=ph, confirm_text="DELETE USER n4user"))
        _, ul3 = get("/api/admin/users")
        gone = not any(u.get("name") == "n4user" for u in ul3.get("users", []))
        check("user_delete_plan_gated_and_executes",
              st_p == 200 and p.get("confirm_phrase") == "DELETE USER n4user" and st_np == 409 and st_nc == 409 and
              st_ok == 200 and j_ok.get("state") == "done" and gone,
              f"plan={st_p} nohash={st_np} badconf={st_nc} job={st_ok} gone={gone}")

        # ---------------- 7. packages ----------------
        st_pk, pk = get("/api/admin/packages")
        pkgs = pk.get("packages", []) if isinstance(pk, dict) else []
        pmeta = all(("manager" in x and "signature" in x and "core" in x and "provides" in x and "used_by" in x) for x in pkgs)
        check("packages_metadata_fields", st_pk == 200 and pmeta and pk.get("manager") == "ypkg",
              f"n={len(pkgs)} meta={pmeta}")
        st_pr, _ = plan_req({"action": "pkg.remove", "name": "yamos", "manager": "ypkg"})
        check("pkg_remove_plan_requires_elevation", st_pr == 403, f"st={st_pr}")
        st_p, p = plan_req({"action": "pkg.remove", "name": "yamos", "manager": "ypkg", "elevation": elev})
        ph = p.get("plan_hash", "")
        pbody = {"action": "pkg.remove", "name": "yamos", "manager": "ypkg", "elevation": elev}
        st_np, _ = submit(dict(pbody, confirm_text="REMOVE PACKAGE yamos"))
        st_nc, _ = submit(dict(pbody, plan_hash=ph, confirm_text="REMOVE PACKAGE x"))
        st_core, j_core = submit(dict(pbody, plan_hash=ph, confirm_text="REMOVE PACKAGE yamos"))
        check("pkg_remove_core_protected",
              st_p == 200 and p.get("confirm_phrase") == "REMOVE PACKAGE yamos" and st_np == 409 and st_nc == 409 and
              st_core == 500 and "protected" in str(j_core.get("error", "")).lower(),
              f"plan={st_p} nohash={st_np} badconf={st_nc} core={st_core} err={str(j_core.get('error', ''))[:40]}")
        st_p, p = plan_req({"action": "pkg.install", "name": "n4demo", "manager": "ypkg"})
        ph = p.get("plan_hash", "")
        st_np, _ = submit({"action": "pkg.install", "name": "n4demo", "manager": "ypkg"})
        check("pkg_install_requires_plan_hash", st_p == 200 and bool(ph) and st_np == 409, f"plan={st_p} nohash={st_np}")

        # ---------------- 8. graph summary + jobs endpoints ----------------
        st_g, g = get("/api/admin/graph?summary=1", timeout=15)
        check("graph_summary_shape", st_g == 200 and g.get("summary") is True and isinstance(g.get("nodes"), list) and
              "graph_rev" in g, f"st={st_g} nodes={len(g.get('nodes', []))}")
        st_a, a = get("/api/admin/jobs?active=1", timeout=10)
        check("jobs_active_endpoint", st_a == 200 and a.get("active") is True and isinstance(a.get("active_count"), int),
              f"st={st_a} active={a.get('active_count')}")
        st_l, lj = get("/api/admin/jobs?local=1", timeout=10)
        ljobs = lj.get("jobs", []) if isinstance(lj, dict) else []
        check("jobs_local_listing", st_l == 200 and isinstance(ljobs, list) and len(ljobs) >= 1 and
              all(j.get("local") is True for j in ljobs), f"n={len(ljobs)}")
        st_j, jj = get("/api/admin/jobs?limit=5", timeout=10)
        check("jobs_list_includes_result_field", st_j == 200 and isinstance(jj.get("jobs"), list),
              f"st={st_j} n={len(jj.get('jobs', []))}")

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
    print(f"[N4-PROBE] RESULT: {'PASS' if passed == total else 'FAIL'} {passed}/{total}", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
