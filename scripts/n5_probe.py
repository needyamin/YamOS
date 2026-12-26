#!/usr/bin/env python3
"""Phase N5 acceptance probe: Spid3rWeb Apps & YamDB Studio flagship flows.

Boots a fresh QEMU guest and verifies:
  1. Static admin_ui.html markers for Site Workspace, New Website wizard,
     unified YamDB Studio (backups/access/connections) and recovery bin.
  2. Wizard-style provisioning of two isolated sites (sqlite + pg16) with
     dedicated owned databases; row isolation across engines.
  3. Unified /api/admin/databases catalog with ownership + site links and
     /api/admin/sites/detail aggregate.
  4. Per-DB backups: sandbox restore (live untouched) and overwrite restore
     with plan_hash + elevation + typed confirmation; pre-restore safety
     snapshot; no cross-site rollback.
  5. Destructive SQL guard (DROP TABLE on an app-owned table -> 409 with
     app_table/owner_site, then confirmed execution with pre-DDL snapshot).
  6. Default cascade delete -> full cleanup + recovery bin entry; restore from
     Recently deleted brings back site, worker and the exact data row.
  7. Shared/external protections (db_linked 409, external_db_protected 403),
     relink with old-DB detach to standalone, unlink, role password rotation
     with rolling worker restart and health verification, env protected-key
     rejection + save&apply, idempotent double submit and fault rollback.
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from admin_probe import SerialPump, http_req, http_raw, pick_free_port  # noqa: E402

RESULTS = []
PW = "RootPass123!"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    print(f"[N5-PROBE] {tag} {name}" + (f" ({detail})" if detail else ""), flush=True)


def static_ui_checks():
    p = os.path.join(ROOT, "src", "os", "services", "httpd", "admin_ui.html")
    html = open(p, encoding="utf-8").read()
    markers = ("loadSiteWorkspace", "renderWorkspace", "wsEnvBody", "wsSaveEnv", "data-wsv",
               "renderSiteWizard", "wizHost", "wizCreate", "idem_key", "recoveryStrip",
               "data-opendb-urn", "Open in Studio", "dbUrn", "data-snap-sandbox",
               "data-snap-overwrite", "dbRotatePw", "runGuardedSql", "app_table",
               "Recently deleted", "Owned", "Shared", "External", "renderWorkspaceMissing",
               "data-chain", "wsMaint", "wsRotate", "data-adopt-db", "dbQueryStr",
               "protected_binding_key", "restore preview")
    missing = [m for m in markers if m not in html]
    check("ui_n5_markers", not missing, f"missing={missing}")
    nav = re.findall(r'data-tab="([a-z0-9_-]+)"', html)
    check("ui_15_nav_preserved", len(nav) == 15, f"count={len(nav)}")
    check("ui_impact_usage_extended", html.count("openImpact(") >= 20, f"count={html.count('openImpact(')}")
    bad_cdn = re.findall(r'(?:src|href)\s*=\s*["\']https?://', html)
    check("ui_no_cdn", not bad_cdn, f"bad={bad_cdn[:2]}")
    for act in ("db.drop", "db.restore", "site.link_db", "site.unlink_db", "recovery.restore",
                "recovery.purge", "site.rotate_app_key"):
        if act not in html:
            check("ui_action_" + act, False, "missing")
            return
    check("ui_new_actions_wired", True, "7 actions")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=600.0)
    args = ap.parse_args()

    static_ui_checks()

    tmp = tempfile.mkdtemp(prefix="yam_n5_")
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
    wport = pick_free_port()
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{hport}-:80,hostfwd=tcp:127.0.0.1:{wport}-:8080",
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

        st_, hdrs_, body_ = http_req(hport, "POST", "/api/admin/login",
                                     {"user": "root", "password": PW}, timeout=10)
        cookie = hdrs_.get("Set-Cookie", "").split(";")[0] if st_ == 200 else ""
        csrf = json.loads(body_).get("csrf", "") if st_ == 200 else ""
        check("login", bool(cookie and csrf), f"st={st_}")
        if not cookie:
            return 1

        def post(path, obj=None, timeout=45):
            st2, _, raw = http_req(hport, "POST", path, obj, cookie=cookie, csrf=csrf, timeout=timeout)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st2, j

        def get(path, timeout=15):
            st2, _, raw = http_req(hport, "GET", path, None, cookie=cookie, timeout=timeout)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st2, j

        def wait_job(jid, timeout=90.0):
            t0 = time.monotonic()
            last = {}
            while time.monotonic() - t0 < timeout:
                st2, j = get(f"/api/admin/jobs?job_id={jid}", timeout=10)
                if st2 == 200 and j.get("ok") and isinstance(j.get("job"), dict):
                    last = j["job"]
                    if last.get("state") in ("done", "failed", "rolled_back", "needs_attention", "cancelled"):
                        return last
                time.sleep(0.35)
            return last

        def fs_exists(path):
            st2, _ = get(f"/api/admin/fs/read?path={path}", timeout=10)
            return st2 == 200

        def plan_only(body, elev=None, timeout=15):
            b = dict(body)
            if elev:
                b["elevation"] = elev
            return post("/api/admin/plan", b, timeout=timeout)

        def submit_and_wait(body, plan, elev=None, extra=None, timeout=90.0, use_confirm_text=True):
            b = dict(body)
            if extra:
                b.update(extra)
            b["plan_hash"] = plan.get("plan_hash", "")
            if use_confirm_text:
                b["confirm_text"] = plan.get("confirm_phrase", "")
            else:
                b["confirm"] = plan.get("confirm_phrase", "")
            if elev:
                b["elevation"] = elev
            st2, j = post("/api/admin/jobs", b, timeout=20)
            jid = j.get("job_id", "")
            job = wait_job(jid, timeout=timeout) if jid else {}
            return st2, j, job

        def catalog():
            st2, c = get("/api/admin/databases", timeout=15)
            dbs = c.get("databases", []) if isinstance(c, dict) else []
            return st2, c, {d.get("name"): d for d in dbs}, dbs

        def site_detail(host):
            st2, d = get(f"/api/admin/sites/detail?host={host}", timeout=15)
            return st2, d

        def q(db_urn, sql, extra=None, timeout=25):
            b = {"db_urn": db_urn, "sql": sql}
            if extra:
                b.update(extra)
            return post("/api/admin/db/query", b, timeout=timeout)

        def browse(db_urn, table, limit=50, timeout=20):
            st2, _, raw = http_req(hport, "GET",
                                   f"/api/admin/db/browse?db_urn={db_urn}&table={table}&limit={limit}&offset=0",
                                   None, cookie=cookie, timeout=timeout)
            try:
                return st2, json.loads(raw)
            except Exception:
                return st2, {}

        def web_get(path, timeout=10.0):
            try:
                return http_raw(wport, "GET", path, timeout=timeout)
            except Exception as e:
                return 0, {}, str(e).encode()

        st_r, j_r = post("/api/admin/reauth", {"scopes": ["admin"], "password": PW}, timeout=10)
        elev = j_r.get("elevation", "") if isinstance(j_r, dict) else ""
        check("reauth_admin_scope", st_r == 200 and len(elev) == 64, f"st={st_r} len={len(elev)}")

        # start YamWeb proxy for end-to-end HTTP checks
        post("/api/admin/apps/action", {"action": "start_stack"}, timeout=20)
        for _ in range(10):
            time.sleep(0.5)
            wst, _, _ = web_get("/", timeout=3.0)
            if wst in (200, 301, 302, 404):
                break

        # ---------------- 1. create sqlite site via wizard-style spec ----------------
        A_HOST = "shop.test.local"
        A_SID = "shop_test_local"
        A_URN = "urn:yamos:db:" + A_SID
        spec_a = {"action": "site.create", "host": A_HOST, "template": "starter",
                  "db_driver": "sqlite", "db_ownership": "owned", "tls": "local", "waf": "on",
                  "rate_limit_rps": 1000, "start_stack": True, "set_default": False,
                  "publish_tunnel": False, "idem_key": "n5-shop-create"}
        st_p, plan_a = plan_only(spec_a, timeout=10)
        check("plan_site_create_sqlite", st_p == 200 and bool(plan_a.get("plan_hash")) and
              plan_a.get("result", {}).get("db_ownership") == "owned" and
              plan_a.get("result", {}).get("port", 0) >= 9100,
              f"st={st_p} port={plan_a.get('result', {}).get('port')} steps={len(plan_a.get('steps', []))}")
        st_j, j, job_a = submit_and_wait(spec_a, plan_a, timeout=90)
        check("site_create_sqlite_done", st_j in (200, 202) and job_a.get("state") == "done",
              f"st={st_j} state={job_a.get('state')} err={job_a.get('error')}")
        st_a, det_a = site_detail(A_HOST)
        check("site_detail_aggregate", st_a == 200 and det_a.get("site", {}).get("db_ownership") == "owned" and
              det_a.get("worker", {}).get("pid", 0) > 0 and det_a.get("db", {}).get("name") == A_SID and
              det_a.get("db", {}).get("ownership") == "owned" and det_a.get("published") is False and
              det_a.get("backups_count") == 0,
              f"st={st_a} pid={det_a.get('worker', {}).get('pid')} db={det_a.get('db', {}).get('name')}")
        # web reachability of the site via YamWeb
        ok_web_a = False
        for _ in range(12):
            wst, _, wb = web_get(f"/site/{A_HOST}/api/health")
            if wst == 200 and b'"ok":true' in wb:
                ok_web_a = True
                break
            time.sleep(0.5)
        check("site_sqlite_health_via_yamweb", ok_web_a, f"last={wst if not ok_web_a else 200}")
        # idempotent double submit returns the same job id
        st_j2, j2 = post("/api/admin/jobs", dict(spec_a, plan_hash=plan_a.get("plan_hash", ""),
                                                  confirm_text="", idem_key="n5-shop-create"), timeout=20)
        check("idem_key_dedupes_create", st_j2 == 200 and j2.get("job_id") == j.get("job_id"),
              f"st={st_j2} same={j2.get('job_id') == j.get('job_id')} idem={j2.get('idempotent')}")

        # ---------------- 2. create pg16 site (engine auto-start) ----------------
        B_HOST = "blog.test.local"
        B_SID = "blog_test_local"
        B_URN = "urn:yamos:db:" + B_SID
        spec_b = {"action": "site.create", "host": B_HOST, "template": "starter",
                  "db_driver": "pg16", "db_ownership": "owned", "tls": "local", "waf": "on",
                  "rate_limit_rps": 1000, "start_stack": True, "set_default": False,
                  "publish_tunnel": False}
        st_p, plan_b = plan_only(spec_b, timeout=10)
        st_j, j, job_b = submit_and_wait(spec_b, plan_b, timeout=120)
        check("site_create_pg16_done", st_p == 200 and st_j in (200, 202) and job_b.get("state") == "done",
              f"plan={st_p} st={st_j} state={job_b.get('state')} err={job_b.get('error')}")
        st_cat, cat, by_name, dbs = catalog()
        da, db_ = by_name.get(A_SID, {}), by_name.get(B_SID, {})
        check("catalog_unified_owned_dbs",
              st_cat == 200 and da.get("ownership") == "owned" and db_.get("ownership") == "owned" and
              da.get("engine") == "sqlite" and db_.get("engine") == "pg16" and
              len(da.get("sites", [])) == 1 and da["sites"][0].get("host") == A_HOST and
              db_["sites"][0].get("host") == B_HOST and
              da.get("path") != db_.get("path") and "/dbs/" in db_.get("path", ""),
              f"st={st_cat} a={da.get('ownership')}/{da.get('engine')} b={db_.get('ownership')}/{db_.get('engine')} bpath={db_.get('path')}")

        # ---------------- 3. real isolation across the two DBs ----------------
        st_qa, qa = q(A_URN, "INSERT INTO tasks(title,done,priority) VALUES ('shop-row',0,1);")
        st_qb, qb = q(B_URN, "CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, done INTEGER, priority INTEGER); INSERT INTO tasks(title,done,priority) VALUES ('blog-row',0,1);")
        st_ba, ba = browse(A_URN, "tasks")
        st_bb, bb = browse(B_URN, "tasks")
        raw_ba, raw_bb = json.dumps(ba), json.dumps(bb)
        check("cross_engine_row_isolation",
              st_qa == 200 and st_qb == 200 and st_ba == 200 and st_bb == 200 and
              "shop-row" in raw_ba and "blog-row" not in raw_ba and
              "blog-row" in raw_bb and "shop-row" not in raw_bb,
              f"qa={st_qa} qb={st_qb} ba={st_ba} bb={st_bb}")

        # ---------------- 4. per-DB backup + sandbox restore ----------------
        st_bk, bk = post("/api/admin/db/backup", {"db_urn": A_URN, "trigger": "manual"}, timeout=30)
        snap1 = bk.get("snapshot", {}).get("snap_id", "")
        check("db_backup_now", st_bk == 200 and bk.get("ok") is True and bool(snap1) and
              bk.get("snapshot", {}).get("integrity") == "ok" and bk.get("snapshot", {}).get("size_bytes", 0) > 0,
              f"st={st_bk} snap={snap1} integ={bk.get('snapshot', {}).get('integrity')}")
        st_bl, bl = get(f"/api/admin/db/backups?db_urn={A_URN}", timeout=15)
        check("db_backups_list", st_bl == 200 and any(b.get("snap_id") == snap1 and b.get("trigger") == "manual"
                                                     for b in bl.get("backups", [])),
              f"st={st_bl} n={len(bl.get('backups', []))}")
        q(A_URN, "INSERT INTO tasks(title,done,priority) VALUES ('post-backup-row',0,2);")
        sb_spec = {"action": "db.restore", "db_urn": A_URN, "snap_id": snap1,
                   "mode": "sandbox", "new_name": "shop_restore"}
        st_p, plan_sb = plan_only(sb_spec, timeout=10)
        st_j, j, job_sb = submit_and_wait(sb_spec, plan_sb, timeout=60)
        st_cat, cat, by_name, dbs = catalog()
        st_rs, rs = browse("urn:yamos:db:shop_restore", "tasks")
        raw_rs = json.dumps(rs)
        st_rl, rl = browse(A_URN, "tasks")
        raw_rl = json.dumps(rl)
        check("per_db_sandbox_restore_isolated",
              st_p == 200 and job_sb.get("state") == "done" and st_cat == 200 and
              by_name.get("shop_restore", {}).get("ownership") == "standalone" and
              "restore preview" in str(by_name.get("shop_restore", {}).get("label", "")) and
              st_rs == 200 and "shop-row" in raw_rs and "post-backup-row" not in raw_rs and
              "post-backup-row" in raw_rl,
              f"plan={st_p} state={job_sb.get('state')} err={job_sb.get('error')} sandbox={st_rs} live_has_post={'post-backup-row' in raw_rl}")

        # ---------------- 5. overwrite restore with plan/elevation/confirm gating ----------------
        ow_spec = {"action": "db.restore", "db_urn": A_URN, "snap_id": snap1, "mode": "overwrite"}
        st_p0, _ = plan_only(ow_spec, timeout=10)
        st_p1, plan_ow = plan_only(ow_spec, elev=elev, timeout=10)
        check("overwrite_restore_plan_requires_elevation",
              st_p0 == 403 and st_p1 == 200 and plan_ow.get("confirm_phrase") == "RESTORE " + A_SID,
              f"noelev={st_p0} elev={st_p1} phrase={plan_ow.get('confirm_phrase')}")
        st_noelev, j_noelev = post("/api/admin/jobs", dict(ow_spec, plan_hash=plan_ow.get("plan_hash", ""),
                                                           confirm_text="RESTORE " + A_SID), timeout=20)
        st_wc, j_wc = post("/api/admin/jobs", dict(ow_spec, plan_hash=plan_ow.get("plan_hash", ""),
                                                   confirm_text="RESTORE wrong", elevation=elev), timeout=20)
        st_ow, j_ow, job_ow = submit_and_wait(ow_spec, plan_ow, elev=elev, timeout=90)
        st_rl2, rl2 = browse(A_URN, "tasks")
        raw_rl2 = json.dumps(rl2)
        st_bb2, bb2 = browse(B_URN, "tasks")
        raw_bb2 = json.dumps(bb2)
        st_bl2, bl2 = get(f"/api/admin/db/backups?db_urn={A_URN}", timeout=15)
        has_safety = any(b.get("trigger") == "pre-restore" for b in bl2.get("backups", []))
        check("overwrite_restore_gated_and_isolated",
              st_noelev == 403 and st_wc == 409 and j_wc.get("code") == "confirm_required" and
              st_ow in (200, 202) and job_ow.get("state") == "done" and
              "shop-row" in raw_rl2 and "post-backup-row" not in raw_rl2 and
              "blog-row" in raw_bb2 and has_safety,
              f"noelev={st_noelev} wrongconf={st_wc}/{j_wc.get('code')} job={job_ow.get('state')} err={job_ow.get('error')} safety={has_safety} live={'shop-row' in raw_rl2}")

        # ---------------- 6. destructive SQL guard + pre-DDL snapshot ----------------
        q(B_URN, "CREATE TABLE IF NOT EXISTS scratch_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT);")
        st_g0, j_g0 = q(B_URN, "DROP TABLE scratch_notes;")
        check("destructive_sql_requires_impact_plan",
              st_g0 == 409 and j_g0.get("code") == "impact_required" and j_g0.get("app_table") is True and
              j_g0.get("owner_site") == B_HOST and bool(j_g0.get("plan_hash")) and j_g0.get("confirm_phrase") == "DROP scratch_notes",
              f"st={st_g0} code={j_g0.get('code')} app={j_g0.get('app_table')} owner={j_g0.get('owner_site')} phrase={j_g0.get('confirm_phrase')}")
        sql_body = {"action": "db.sql_impact", "db_urn": B_URN, "sql": "DROP TABLE scratch_notes;"}
        st_sp, plan_sql = plan_only(sql_body, timeout=10)
        st_g1, j_g1 = q(B_URN, "DROP TABLE scratch_notes;",
                        extra={"plan_hash": plan_sql.get("plan_hash", ""), "confirm_text": "DROP wrong"})
        st_g2, j_g2 = q(B_URN, "DROP TABLE scratch_notes;",
                        extra={"plan_hash": plan_sql.get("plan_hash", ""), "confirm_text": "DROP scratch_notes"})
        st_bl3, bl3 = get(f"/api/admin/db/backups?db_urn={B_URN}", timeout=15)
        has_preddl = any(b.get("trigger") == "pre-ddl" for b in bl3.get("backups", []))
        check("destructive_sql_confirmed_with_pre_ddl_snapshot",
              st_sp == 200 and st_g1 == 409 and j_g1.get("code") == "confirm_required" and
              st_g2 == 200 and j_g2.get("ok") is True and has_preddl,
              f"plan={st_sp} wrong={st_g1}/{j_g1.get('code')} ok={st_g2} preddl={has_preddl}")

        # ---------------- 7. env protected key + save & apply ----------------
        st_eg, eg = get(f"/api/admin/apps/env?host={B_HOST}", timeout=15)
        env_txt = eg.get("content", "")
        tampered = re.sub(r"SPID3R_PG_DATABASE=.*", "SPID3R_PG_DATABASE=evil_db", env_txt)
        st_pk, j_pk = post("/api/admin/apps/env", {"host": B_HOST, "content": tampered}, timeout=20)
        check("env_protected_binding_key_rejected",
              st_eg == 200 and st_pk == 400 and j_pk.get("code") == "protected_binding_key",
              f"eg={st_eg} st={st_pk} code={j_pk.get('code')}")
        st_sv, j_sv = post("/api/admin/apps/env", {"host": B_HOST, "content": env_txt + "# n5-probe-edit\n", "apply": True}, timeout=45)
        ok_h = False
        for _ in range(10):
            wst, _, wb = web_get(f"/site/{B_HOST}/api/health")
            if wst == 200 and b'"driver":"postgres"' in wb:
                ok_h = True
                break
            time.sleep(0.5)
        check("env_save_apply_restarts_worker",
              st_sv == 200 and j_sv.get("ok") is True and j_sv.get("applied") is True and ok_h,
              f"st={st_sv} applied={j_sv.get('applied')} restarted={j_sv.get('restarted')} health={ok_h}")

        # ---------------- 8. role password rotation (pg16) ----------------
        st_rr, j_rr = post("/api/admin/db/role/rotate-password", {"db_urn": B_URN}, timeout=20)
        st_rr2, j_rr2 = post("/api/admin/db/role/rotate-password", {"db_urn": B_URN, "elevation": elev}, timeout=90)
        ok_h2 = False
        for _ in range(12):
            wst, _, wb = web_get(f"/site/{B_HOST}/api/health")
            if wst == 200 and b'"driver":"postgres"' in wb:
                ok_h2 = True
                break
            time.sleep(0.5)
        check("db_role_rotate_coordinated_with_health",
              st_rr == 403 and st_rr2 == 200 and j_rr2.get("rotated") is True and
              B_HOST in j_rr2.get("sites", []) and ok_h2,
              f"noelev={st_rr} st={st_rr2} rotated={j_rr2.get('rotated')} sites={j_rr2.get('sites')} health={ok_h2}")

        # ---------------- 9. shared DB link / protections / unlink ----------------
        cd_spec = {"action": "db.create", "name": "shared_db", "engine": "sqlite", "label": "shared_db"}
        st_p, plan_cd = plan_only(cd_spec, timeout=10)
        st_j, j, job_cd = submit_and_wait(cd_spec, plan_cd, timeout=45)
        st_cat, cat, by_name, dbs = catalog()
        check("standalone_db_create", st_p == 200 and job_cd.get("state") == "done" and
              by_name.get("shared_db", {}).get("ownership") == "standalone" and
              by_name.get("shared_db", {}).get("managed") is True,
              f"plan={st_p} state={job_cd.get('state')} err={job_cd.get('error')}")
        link_spec = {"action": "site.link_db", "host": A_HOST, "db_urn": "urn:yamos:db:shared_db",
                     "ownership": "shared", "old_policy": "detach"}
        st_p, plan_lk = plan_only(link_spec, timeout=10)
        st_j, j, job_lk = submit_and_wait(link_spec, plan_lk, timeout=90)
        st_a2, det_a2 = site_detail(A_HOST)
        st_cat, cat, by_name, dbs = catalog()
        old_after = by_name.get(A_SID, {})
        check("site_relink_old_db_detached_standalone",
              st_p == 200 and job_lk.get("state") == "done" and
              det_a2.get("site", {}).get("db_name") == "shared_db" and
              det_a2.get("site", {}).get("db_ownership") == "shared" and
              old_after.get("ownership") == "standalone" and len(old_after.get("sites", [])) == 0 and
              by_name.get("shared_db", {}).get("ownership") == "shared",
              f"plan={st_p} state={job_lk.get('state')} err={job_lk.get('error')} db={det_a2.get('site', {}).get('db_name')}/{det_a2.get('site', {}).get('db_ownership')} old={old_after.get('ownership')}")
        st_pd, plan_drop_linked = plan_only({"action": "db.drop", "db_urn": "urn:yamos:db:shared_db", "elevation": elev}, timeout=10)
        check("linked_db_drop_restrict_409", st_pd == 409 and plan_drop_linked.get("error") == "db_linked",
              f"st={st_pd} err={plan_drop_linked.get('error')} sites={len(plan_drop_linked.get('sites', []))}")
        # external DB protection
        post("/api/admin/db/setup", {"action": "ysbase_profile", "host": "127.0.0.1", "port": 5432,
                                     "user": "postgres", "database": "yamos"}, timeout=15)
        st_pd2, plan_drop_ext = plan_only({"action": "db.drop", "db_urn": "urn:yamos:db:yamos", "elevation": elev}, timeout=10)
        check("external_db_drop_protected", st_pd2 == 403 and plan_drop_ext.get("error") == "external_db_protected",
              f"st={st_pd2} err={plan_drop_ext.get('error')}")
        un_spec = {"action": "site.unlink_db", "host": A_HOST}
        st_p, plan_un = plan_only(un_spec, timeout=10)
        st_j, j, job_un = submit_and_wait(un_spec, plan_un, timeout=90)
        st_a3, det_a3 = site_detail(A_HOST)
        st_cat, cat, by_name, dbs = catalog()
        check("site_unlink_db_keeps_database",
              st_p == 200 and job_un.get("state") == "done" and
              det_a3.get("site", {}).get("db_driver") == "none" and
              by_name.get("shared_db", {}).get("ownership") == "standalone" and
              by_name.get("shared_db", {}).get("managed") is True,
              f"plan={st_p} state={job_un.get('state')} drv={det_a3.get('site', {}).get('db_driver')} shared={by_name.get('shared_db', {}).get('ownership')}")
        # relink shop back to its original owned DB (data intact)
        rel_spec = {"action": "site.link_db", "host": A_HOST, "db_urn": A_URN, "ownership": "owned", "old_policy": "detach"}
        st_p, plan_rel = plan_only(rel_spec, timeout=10)
        st_j, j, job_rel = submit_and_wait(rel_spec, plan_rel, timeout=90)
        st_a4, det_a4 = site_detail(A_HOST)
        check("site_relink_restores_owned_db",
              st_p == 200 and job_rel.get("state") == "done" and
              det_a4.get("site", {}).get("db_name") == A_SID and
              det_a4.get("site", {}).get("db_ownership") == "owned",
              f"plan={st_p} state={job_rel.get('state')} err={job_rel.get('error')} db={det_a4.get('site', {}).get('db_name')}")

        # ---------------- 10. default cascade delete + recovery restore ----------------
        del_spec = {"action": "site.delete", "host": A_HOST, "retention": "cascade_snapshot"}
        st_p, plan_del = plan_only(del_spec, timeout=10)
        check("delete_plan_default_cascade_snapshot",
              st_p == 200 and plan_del.get("selected_option") == "cascade_snapshot" and
              plan_del.get("confirm_phrase") == "DELETE " + A_HOST and
              A_URN in (plan_del.get("groups", {}).get("delete", []) or []),
              f"st={st_p} opt={plan_del.get('selected_option')} phrase={plan_del.get('confirm_phrase')}")
        st_j, j, job_del = submit_and_wait(del_spec, plan_del, timeout=90)
        st_apps, apps = get("/api/admin/apps", timeout=15)
        still = any(s.get("host") == A_HOST for s in apps.get("sites", []))
        st_rec, rec = get("/api/admin/recovery", timeout=15)
        rec_a = next((r for r in rec.get("recovery", []) if r.get("host") == A_HOST), None)
        st_cat, cat, by_name, dbs = catalog()
        gone_ok = (job_del.get("state") == "done" and not still and
                   not fs_exists(f"/etc/yamos/sites/{A_HOST}.toml") and
                   not fs_exists(f"/etc/yamos/services/site-{A_SID}.service") and
                   not fs_exists(f"/var/lib/sqlite/{A_SID}.db") and
                   not fs_exists(f"/etc/yamos/secrets/sites/{A_SID}.env") and
                   not fs_exists(f"/var/www/{A_HOST}/public/index.html") and
                   A_SID not in by_name and rec_a is not None and rec_a.get("has_db_backup") is True)
        check("cascade_delete_full_cleanup_and_recovery_entry", gone_ok,
              f"state={job_del.get('state')} still={still} toml={fs_exists(f'/etc/yamos/sites/{A_HOST}.toml')} "
              f"db={fs_exists(f'/var/lib/sqlite/{A_SID}.db')} secret={fs_exists(f'/etc/yamos/secrets/sites/{A_SID}.env')} "
              f"doc={fs_exists(f'/var/www/{A_HOST}/public/index.html')} in_cat={A_SID in by_name} rec={bool(rec_a)}")
        # deleted site -> YamWeb 404
        wst_del, _, _ = web_get(f"/site/{A_HOST}/")
        check("deleted_site_yamweb_404", wst_del == 404, f"st={wst_del}")
        # restore from recovery
        rec_urn = (rec_a or {}).get("urn", "urn:yamos:site:" + A_SID)
        rst_spec = {"action": "recovery.restore", "urn": rec_urn}
        st_p, plan_rst = plan_only(rst_spec, timeout=10)
        st_j, j, job_rst = submit_and_wait(rst_spec, plan_rst, timeout=120)
        st_a5, det_a5 = site_detail(A_HOST)
        st_rs2, rs2 = browse(A_URN, "tasks")
        raw_rs2 = json.dumps(rs2)
        st_rec2, rec2 = get("/api/admin/recovery", timeout=15)
        still_rec = any(r.get("host") == A_HOST for r in rec2.get("recovery", []))
        check("recovery_restore_brings_site_and_row_back",
              st_p == 200 and job_rst.get("state") == "done" and st_a5 == 200 and
              det_a5.get("site", {}).get("db_name") == A_SID and
              det_a5.get("worker", {}).get("pid", 0) > 0 and
              st_rs2 == 200 and "shop-row" in raw_rs2 and not still_rec,
              f"plan={st_p} state={job_rst.get('state')} err={job_rst.get('error')} det={st_a5} pid={det_a5.get('worker', {}).get('pid')} row={'shop-row' in raw_rs2} rec_gone={not still_rec}")

        # ---------------- 11. fault injection rolls back partial create ----------------
        F_HOST = "fault.test.local"
        F_SID = "fault_test_local"
        fspec = {"action": "site.create", "host": F_HOST, "template": "starter",
                 "db_driver": "sqlite", "db_ownership": "owned", "start_stack": True,
                 "tls": "local", "waf": "on"}
        st_p, plan_f = plan_only(fspec, timeout=10)
        st_j, j, job_f = submit_and_wait(fspec, plan_f, extra={"fail_at_op": "worker.start"}, timeout=60)
        check("fault_injection_create_rolls_back",
              st_p == 200 and job_f.get("state") == "rolled_back" and
              not fs_exists(f"/etc/yamos/sites/{F_HOST}.toml") and
              not fs_exists(f"/var/lib/sqlite/{F_SID}.db") and
              not fs_exists(f"/etc/yamos/secrets/sites/{F_SID}.env") and
              not fs_exists(f"/etc/yamos/services/site-{F_SID}.service"),
              f"state={job_f.get('state')} err={job_f.get('error')}")

        # ---------------- 12. app list enrichment + kernel log clean ----------------
        st_apps2, apps2 = get("/api/admin/apps", timeout=15)
        enriched = all(all(k in s for k in ("urn", "state", "db_ownership", "db_urn", "published", "maintenance", "drift"))
                       for s in apps2.get("sites", [])) and len(apps2.get("sites", [])) >= 2
        check("apps_list_enriched_fields", st_apps2 == 200 and enriched and "summary" in apps2,
              f"st={st_apps2} n={len(apps2.get('sites', []))}")
        log_txt = ser.text()
        clean = ("PANIC" not in log_txt) and ("[LOCKDEP]" not in log_txt) and ("[EXC]" not in log_txt)
        check("kernel_log_clean", clean)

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
    print(f"[N5-PROBE] RESULT: {'PASS' if passed == total else 'FAIL'} {passed}/{total}", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
