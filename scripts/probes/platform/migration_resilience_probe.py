#!/usr/bin/env python3
"""Phase N7 acceptance probe: legacy migration, isolation, orphan center,
recovery archive hardening, scale/pagination, concurrency and hard-poweroff
crash convergence.

Boots a fresh QEMU guest with pre-existing legacy site manifests/databases
injected on the disk image and verifies:
  1. Static admin_ui.html + yamstackd N7 markers.
  2. One-time idempotent graph migration: legacy SQLite owned file, shared
     PG/YSBase shared/external DBs, shared :9001 legacy worker mode,
     needs_isolation suggestions, rewritten TOMLs with minted s_<8hex> IDs.
  3. Orphans & Adoption Center findings + planner actions: adopt unmanaged DB,
     repair missing manifest, cleanup orphan unit, guarded cleanup of an
     unmanaged data file with pre-delete backup + typed confirmation.
  4. 1-click Isolate legacy site: filtered table clone into dedicated owned
     DB + worker + port, TOML switched, source untouched, old links released.
  5. Legacy cascade deletes: shared PG site detaches from yamos without
     dropping it; sole-owner legacy SQLite site removes its exact .db file;
     shared legacy worker is never stopped.
  6. Recovery archive hardening: verified-ready archive metadata (0700/0600),
     db backup integrity check, APP_KEY restored by default and rotated on
     request.
  7. Scale/pagination: >32 sites visible via /api/admin/apps pagination and
     /api/admin/databases site pagination (no silent 32-site cap).
  8. Concurrency/idempotency: 30 parallel plan + double-submit job requests
     with one idem_key produce a single job without deadlock/timeouts.
  9. Hard-poweroff crash matrix: SIGKILL QEMU mid site.create and mid
     site.delete; reboot same disk; boot recovery converges to a valid
     terminal state with zero unrecorded orphans and unchanged legacy IDs.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import sqlite3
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
    print(f"[N7-PROBE] {tag} {name}" + (f" ({detail})" if detail else ""), flush=True)


def static_ui_checks():
    p = os.path.join(ROOT, "src", "os", "services", "httpd", "admin_ui.html")
    html = open(p, encoding="utf-8").read()
    markers = (
        "orphansBtn", "orphansDrawer", "Orphans &amp; Adoption Center", "openOrphansDrawer",
        "renderOrphansDrawer", "orphanBanner", "injectOrphansBanner", "openIsolateModal",
        "isolateModal", "sites/isolate/preview", "site.isolate", "data-rec-restore-rotate",
        "rotate_app_key", "orphan.adopt", "orphan.repair", "orphan.cleanup",
        "appsPager", "appPrev", "appNext", "Legacy sites need isolation", "data-isolate",
        "Shared tables may contain other sites", "Clone selected tables", "Fresh empty DB",
    )
    missing = [m for m in markers if m not in html]
    check("ui_n7_markers", not missing, f"missing={missing}")
    nav = re.findall(r'data-tab="([a-z0-9_-]+)"', html)
    check("ui_15_nav_preserved", len(nav) == 15, f"count={len(nav)}")
    bad_cdn = re.findall(r'(?:src|href)\s*=\s*["\']https?://', html)
    check("ui_no_cdn", not bad_cdn, f"bad={bad_cdn[:2]}")
    for m in ("klogPre", "audPre", "ytEnrollForm", "updCheck", "updRollback", "dkBody",
              "recoveryStrip", "data-ws", "appsSummary"):
        if m not in html:
            check("ui_preserved_marker_" + m, False, "missing")
            return
    check("ui_preserved_n6_markers", True, "9 markers")
    ys = open(os.path.join(ROOT, "src", "os", "apps", "yamstackd.matrix"), encoding="utf-8").read()
    ymark = ("graph_migration_v1", "migration_state", "site.isolate", "isolate.db_clone",
             "isolate.release_old", "orphan.adopt", "orphan.repair", "orphan.cleanup",
             "orphan.backup_file", "missing_db_file", "orphan_unit", "unmanaged_listener",
             "legacy_shared_db", "released_by", "archive_meta.json", "rotate_app_key",
             "req_orphans_list", "req_site_isolate_preview", "shared_legacy")
    ym = [m for m in ymark if m not in ys]
    check("yamstackd_n7_markers", not ym, f"missing={ym}")


class Guest:
    def __init__(self, iso, disk, tmp, name):
        self.sock = os.path.join(tmp, name + ".sock")
        self.hport = pick_free_port()
        self.wport = pick_free_port()
        qargs = [
            "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
            "-cdrom", iso,
            "-drive", f"file={disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.hport}-:80,hostfwd=tcp:127.0.0.1:{self.wport}-:8080",
            "-device", "virtio-net-pci,netdev=net0", "-display", "none",
            "-serial", f"unix:{self.sock},server=on,wait=off",
            "-boot", "d", "-no-reboot",
        ]
        self.proc = subprocess.Popen(qargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not os.path.exists(self.sock):
            time.sleep(0.1)
        self.ser = SerialPump(self.sock)
        deadline = time.monotonic() + 85
        while time.monotonic() < deadline and "System ready" not in self.ser.text():
            time.sleep(0.3)
        time.sleep(2.0)
        self.cookie = ""
        self.csrf = ""

    def login(self):
        st_, hdrs_, body_ = http_req(self.hport, "POST", "/api/admin/login",
                                     {"user": "root", "password": PW}, timeout=10)
        self.cookie = hdrs_.get("Set-Cookie", "").split(";")[0] if st_ == 200 else ""
        self.csrf = json.loads(body_).get("csrf", "") if st_ == 200 else ""
        return bool(self.cookie and self.csrf)

    def post(self, path, obj=None, timeout=45):
        st2, _, raw = http_req(self.hport, "POST", path, obj, cookie=self.cookie, csrf=self.csrf, timeout=timeout)
        try:
            j = json.loads(raw)
        except Exception:
            j = {}
        return st2, j

    def get(self, path, timeout=15):
        st2, _, raw = http_req(self.hport, "GET", path, None, cookie=self.cookie, timeout=timeout)
        try:
            j = json.loads(raw)
        except Exception:
            j = {}
        return st2, j

    def raw_get(self, path, timeout=15):
        st2, _, raw = http_req(self.hport, "GET", path, None, cookie=self.cookie, timeout=timeout)
        return st2, raw

    def fs_read(self, path):
        st2, raw = self.raw_get(f"/api/admin/fs/read?path={path}", timeout=10)
        if st2 != 200:
            return ""
        try:
            return json.loads(raw).get("content", "")
        except Exception:
            return ""

    def fs_exists(self, path):
        st2, _ = self.get(f"/api/admin/fs/read?path={path}", timeout=10)
        return st2 == 200

    def wait_job(self, jid, timeout=90.0):
        t0 = time.monotonic()
        last = {}
        while time.monotonic() - t0 < timeout:
            st2, j = self.get(f"/api/admin/jobs?job_id={jid}", timeout=10)
            if st2 == 200 and j.get("ok") and isinstance(j.get("job"), dict):
                last = j["job"]
                if last.get("state") in ("done", "failed", "rolled_back", "needs_attention", "cancelled"):
                    return last
            time.sleep(0.35)
        return last

    def plan_only(self, body, elev=None, timeout=15):
        b = dict(body)
        if elev:
            b["elevation"] = elev
        return self.post("/api/admin/plan", b, timeout=timeout)

    def submit_and_wait(self, body, plan, elev=None, extra=None, timeout=100.0):
        b = dict(body)
        if extra:
            b.update(extra)
        b["plan_hash"] = plan.get("plan_hash", "")
        b["confirm_text"] = plan.get("confirm_phrase", "")
        if elev:
            b["elevation"] = elev
        st2, j = self.post("/api/admin/jobs", b, timeout=25)
        jid = j.get("job_id", "")
        job = self.wait_job(jid, timeout=timeout) if jid else {}
        return st2, j, job

    def close(self, hard=False):
        try:
            self.ser.close()
        except Exception:
            pass
        if hard:
            self.proc.kill()
        else:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def inject_legacy(disk, tmp):
    sql = os.path.join(tmp, "legacy.db")
    c = sqlite3.connect(sql)
    c.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT, done INTEGER, priority INTEGER)")
    c.execute("INSERT INTO tasks(title,done,priority) VALUES ('legacy-row',0,1)")
    c.commit()
    c.close()
    sql2 = os.path.join(tmp, "shared_legacy.db")
    c = sqlite3.connect(sql2)
    c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    c.execute("INSERT INTO items(name) VALUES ('shared-row')")
    c.execute("CREATE TABLE other_site (id INTEGER PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO other_site(v) VALUES ('other-row')")
    c.commit()
    c.close()

    dirs = ["::/var", "::/var/lib", "::/var/lib/sqlite", "::/var/www",
            "::/etc", "::/etc/yamos", "::/etc/yamos/sites", "::/etc/yamos/services",
            "::/etc/yamos/secrets", "::/etc/yamos/secrets/sites"]
    hosts = ["legacy_sqlite.local", "legacy_pg.local", "legacy_ys.local",
             "legacy_shared_a.local", "legacy_shared_b.local", "legacy_missing.local"]
    for h in hosts:
        dirs += [f"::/var/www/{h}", f"::/var/www/{h}/public"]
    for d in dirs:
        subprocess.run(["mmd", "-i", disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for f, dest in ((sql, "::/var/lib/sqlite/legacy_sqlite.local.db"),
                    (sql2, "::/var/lib/sqlite/shared_legacy.db")):
        subprocess.run(["mcopy", "-o", "-i", disk, f, dest], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    idx = os.path.join(tmp, "index.html")
    with open(idx, "w", encoding="utf-8") as f:
        f.write("<html><body>legacy site</body></html>\n")

    def toml(host, drv, dbn, dsn, up, port, extra=""):
        return (f'[site]\nhost = "{host}"\napp = "/bin/yamweb-app"\n'
                f'doc_root = "/var/www/{host}/public"\nupstream = "{up}"\nport = {port}\n'
                f'worker_unit = "site-{host.replace(".", "_")}"\n'
                f'db_driver = "{drv}"\ndb_name = "{dbn}"\ndb_dsn = "{dsn}"\n'
                f'secrets_file = "/etc/yamos/secrets/sites/{host.replace(".", "_")}.env"\n'
                f'tls = "local"\nwaf = "on"\nrate_limit_rps = 1000\n{extra}')

    specs = {
        "legacy_sqlite.local": toml("legacy_sqlite.local", "sqlite", "legacy_sqlite_local",
                                    "sqlite:///var/lib/sqlite/legacy_sqlite.local.db", "127.0.0.1:9001", 9001),
        "legacy_pg.local": toml("legacy_pg.local", "pg16", "yamos",
                                "postgres://postgres@127.0.0.1:5432/yamos?sslmode=disable", "127.0.0.1:9001", 9001),
        "legacy_ys.local": toml("legacy_ys.local", "ysbase", "yamos",
                                "postgres://ysbase@127.0.0.1:5433/yamos?sslmode=disable", "127.0.0.1:9000", 9000),
        "legacy_shared_a.local": toml("legacy_shared_a.local", "sqlite", "shared_legacy",
                                      "sqlite:///var/lib/sqlite/shared_legacy.db", "127.0.0.1:9001", 9001),
        "legacy_shared_b.local": toml("legacy_shared_b.local", "sqlite", "shared_legacy",
                                      "sqlite:///var/lib/sqlite/shared_legacy.db", "127.0.0.1:9001", 9001),
        "legacy_missing.local": toml("legacy_missing.local", "sqlite", "legacy_missing",
                                     "sqlite:///var/lib/sqlite/legacy_missing.db", "127.0.0.1:9001", 9001),
    }
    for host, text in specs.items():
        tf = os.path.join(tmp, host + ".toml")
        with open(tf, "w", encoding="utf-8") as f:
            f.write(text)
        subprocess.run(["mcopy", "-o", "-i", disk, tf, f"::/etc/yamos/sites/{host}.toml"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["mcopy", "-o", "-i", disk, idx, f"::/var/www/{host}/public/index.html"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # legacy 0600 env file for legacy_sqlite.local (APP_KEY continuity + env.public archive)
    envf = os.path.join(tmp, "legacy_sqlite.env")
    with open(envf, "w", encoding="utf-8") as f:
        f.write("APP_NAME=legacy_sqlite.local\nAPP_ENV=production\nAPP_KEY=legacyappkey1234567890\n"
                "SPID3R_DB_DRIVER=sqlite\nSPID3R_DB_NAME=legacy_sqlite_local\n"
                "SPID3R_DB_PATH=/var/lib/sqlite/legacy_sqlite.local.db\n"
                "DATABASE_URL=sqlite:///var/lib/sqlite/legacy_sqlite.local.db\n")
    subprocess.run(["mcopy", "-o", "-i", disk, envf, "::/etc/yamos/secrets/sites/legacy_sqlite_local.env"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=1200.0)
    args = ap.parse_args()

    static_ui_checks()

    tmp = tempfile.mkdtemp(prefix="yam_n7_")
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
    for gp in ("::/var/lib/yamos/graph.db", "::/var/lib/yamos/graph.db-wal", "::/var/lib/yamos/graph.db-shm"):
        subprocess.run(["mdel", "-i", disk, gp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    inject_legacy(disk, tmp)

    g = None
    g2 = None
    g3 = None
    saved_sids = {}
    try:
        g = Guest(args.iso, disk, tmp, "ser1")
        check("login", g.login(), f"port={g.hport}")
        if not g.cookie:
            return 1
        st_r, j_r = g.post("/api/admin/reauth", {"scopes": ["admin"], "password": PW}, timeout=10)
        elev = j_r.get("elevation", "") if isinstance(j_r, dict) else ""
        check("reauth_admin_scope", st_r == 200 and len(elev) == 64, f"st={st_r}")
        g.post("/api/admin/apps/action", {"action": "start_stack"}, timeout=20)
        time.sleep(1.0)

        # ================= N7-1: migration =================
        st_a, apps = g.get("/api/admin/apps?offset=0&limit=50", timeout=15)
        by_host = {s.get("host"): s for s in apps.get("sites", [])}
        legacy_hosts = ["legacy_sqlite.local", "legacy_pg.local", "legacy_ys.local",
                        "legacy_shared_a.local", "legacy_shared_b.local", "legacy_missing.local"]
        sids_ok = all(re.fullmatch(r"s_[0-9a-f]{8}", by_host.get(h, {}).get("site_id", "")) for h in legacy_hosts)
        for h in legacy_hosts:
            saved_sids[h] = by_host.get(h, {}).get("site_id", "")
        mig_ok = (st_a == 200 and sids_ok and
                  by_host.get("legacy_sqlite.local", {}).get("db_ownership") == "owned" and
                  by_host.get("legacy_sqlite.local", {}).get("legacy_file") is True and
                  by_host.get("legacy_pg.local", {}).get("db_ownership") == "shared" and
                  by_host.get("legacy_pg.local", {}).get("needs_isolation") is True and
                  by_host.get("legacy_ys.local", {}).get("db_ownership") == "external" and
                  by_host.get("legacy_ys.local", {}).get("needs_isolation") is True and
                  by_host.get("legacy_shared_a.local", {}).get("db_ownership") == "shared" and
                  by_host.get("legacy_shared_a.local", {}).get("needs_isolation") is True and
                  by_host.get("legacy_sqlite.local", {}).get("worker_mode") == "shared_legacy" and
                  by_host.get("legacy_pg.local", {}).get("worker_mode") == "shared_legacy")
        check("migration_conservative_ownership_and_ids", mig_ok,
              f"st={st_a} ids={ {h: by_host.get(h, {}).get('site_id') for h in legacy_hosts} } "
              f"own={ {h: by_host.get(h, {}).get('db_ownership') for h in legacy_hosts} } "
              f"iso={ {h: by_host.get(h, {}).get('needs_isolation') for h in legacy_hosts} }")
        toml_pg = g.fs_read("/etc/yamos/sites/legacy_pg.local.toml")
        toml_sq = g.fs_read("/etc/yamos/sites/legacy_sqlite.local.toml")
        check("migration_rewrote_manifests",
              f'site_id = "{saved_sids["legacy_pg.local"]}"' in toml_pg and
              'db_ownership = "shared"' in toml_pg and 'worker_mode = "shared_legacy"' in toml_pg and
              'legacy_migrated = "true"' in toml_pg and
              'db_ownership = "owned"' in toml_sq and 'legacy_file = "true"' in toml_sq,
              f"pg_len={len(toml_pg)} sq_len={len(toml_sq)}")

        st_o, orph = g.get("/api/admin/orphans", timeout=20)
        findings = orph.get("findings", []) if isinstance(orph, dict) else []
        kinds = set(f.get("kind") for f in findings)
        legacy_f = [f for f in findings if f.get("kind") == "legacy_shared_db"]
        miss_db_f = [f for f in findings if f.get("kind") == "missing_db_file" and f.get("label") == "legacy_missing"]
        legacy_hosts_flagged = set(f.get("host") for f in legacy_f)
        check("reconciler_findings_legacy_and_missing_db",
              st_o == 200 and "legacy_shared_db" in kinds and "missing_db_file" in kinds and
              {"legacy_pg.local", "legacy_ys.local", "legacy_shared_a.local", "legacy_shared_b.local"}.issubset(legacy_hosts_flagged) and
              len(miss_db_f) >= 1 and all(len(f.get("actions", [])) >= 1 for f in legacy_f),
              f"st={st_o} kinds={sorted(kinds)} legacy={len(legacy_f)} missing={len(miss_db_f)}")

        # ================= N7-3: orphan actions =================
        # a) adopt unmanaged db file
        g.post("/api/admin/fs/write", {"path": "/var/lib/sqlite/orphan_extra.db", "content": "orphan-sqlite-bytes"}, timeout=10)
        st_o2, orph2 = g.get("/api/admin/orphans", timeout=20)
        f_extra = next((f for f in orph2.get("findings", []) if f.get("kind") == "unmanaged_db_file" and f.get("label") == "orphan_extra"), None)
        st_pa, plan_ad = g.plan_only({"action": "orphan.adopt", "kind": "unmanaged_db_file",
                                      "file": "/var/lib/sqlite/orphan_extra.db", "name": "orphan_extra",
                                      "ownership": "standalone"}, timeout=10)
        st_ja, j_ad, job_ad = g.submit_and_wait({"action": "orphan.adopt", "kind": "unmanaged_db_file",
                                                 "file": "/var/lib/sqlite/orphan_extra.db", "name": "orphan_extra",
                                                 "ownership": "standalone"}, plan_ad, timeout=40)
        st_db, dbcat = g.get("/api/admin/databases?offset=0&limit=200", timeout=15)
        adopted = next((d for d in dbcat.get("databases", []) if d.get("name") == "orphan_extra"), None)
        check("orphan_adopt_standalone_db",
              f_extra is not None and len(f_extra.get("actions", [])) == 3 and st_pa == 200 and
              job_ad.get("state") == "done" and adopted is not None and adopted.get("ownership") == "standalone",
              f"finding={bool(f_extra)} acts={len((f_extra or {}).get('actions', []))} plan={st_pa} job={job_ad.get('state')} adopted={bool(adopted)}")

        # b) cleanup orphan unit
        g.post("/api/admin/fs/write", {"path": "/etc/yamos/services/site-orphan_ghost.service",
                                       "content": "name = \"site-orphan_ghost\"\ntype = \"service\"\nexec = \"/bin/yamweb-app\"\n"}, timeout=10)
        st_o3, orph3 = g.get("/api/admin/orphans", timeout=20)
        f_unit = next((f for f in orph3.get("findings", []) if f.get("kind") == "orphan_unit" and f.get("unit") == "site-orphan_ghost"), None)
        st_pu, plan_uc = g.plan_only({"action": "orphan.cleanup", "kind": "orphan_unit",
                                      "unit": "site-orphan_ghost", "file": "/etc/yamos/services/site-orphan_ghost.service"}, timeout=10)
        st_ju, j_uc, job_uc = g.submit_and_wait({"action": "orphan.cleanup", "kind": "orphan_unit",
                                                 "unit": "site-orphan_ghost", "file": "/etc/yamos/services/site-orphan_ghost.service"},
                                                plan_uc, timeout=40)
        check("orphan_cleanup_unit",
              f_unit is not None and st_pu == 200 and job_uc.get("state") == "done" and
              not g.fs_exists("/etc/yamos/services/site-orphan_ghost.service"),
              f"finding={bool(f_unit)} plan={st_pu} job={job_uc.get('state')} file_gone={not g.fs_exists('/etc/yamos/services/site-orphan_ghost.service')}")

        # c) cleanup unmanaged db file: requires typed confirm + keeps pre-delete backup
        st_od, j_od = g.post("/api/admin/exec", {"cmd": "yamdbctl init --engine sqlite --db /var/lib/sqlite/orphan_del.db"}, timeout=20)
        od_exists = g.fs_exists("/var/lib/sqlite/orphan_del.db")
        st_pd, plan_dc = g.plan_only({"action": "orphan.cleanup", "kind": "unmanaged_db_file",
                                      "file": "/var/lib/sqlite/orphan_del.db", "name": "orphan_del",
                                      "delete_data": True, "keep_backup": True}, timeout=10)
        st_jw, j_wc = g.post("/api/admin/jobs", {
            "action": "orphan.cleanup", "kind": "unmanaged_db_file", "file": "/var/lib/sqlite/orphan_del.db",
            "name": "orphan_del", "delete_data": True, "keep_backup": True,
            "plan_hash": plan_dc.get("plan_hash", ""), "confirm_text": "WRONG"}, timeout=20)
        st_jd, j_dc, job_dc = g.submit_and_wait({"action": "orphan.cleanup", "kind": "unmanaged_db_file",
                                                 "file": "/var/lib/sqlite/orphan_del.db", "name": "orphan_del",
                                                 "delete_data": True, "keep_backup": True}, plan_dc, timeout=45)
        st_bk, bks = g.get("/api/admin/db/backups?db_urn=urn:yamos:db:orphan_del", timeout=15)
        has_bk = any(b.get("trigger") == "pre-delete" for b in bks.get("backups", []))
        check("orphan_cleanup_data_file_guarded_with_backup",
              st_pd == 200 and plan_dc.get("confirm_phrase") == "DELETE orphan_del" and
              st_jw == 409 and j_wc.get("code") == "confirm_required" and
              job_dc.get("state") == "done" and not g.fs_exists("/var/lib/sqlite/orphan_del.db") and has_bk,
              f"plan={st_pd} phrase={plan_dc.get('confirm_phrase')} wrong={st_jw}/{j_wc.get('code')} job={job_dc.get('state')} err={job_dc.get('error')} steps={str(job_dc.get('steps',''))[-240:]!r} od={st_od}/{od_exists}/{str(j_od.get('output',''))[:80]!r} gone={not g.fs_exists('/var/lib/sqlite/orphan_del.db')} backup={has_bk}")

        # d) manifest_missing repair: create static site then delete its TOML directly
        spec_r = {"action": "site.create", "host": "tmprepair.local", "template": "static",
                  "start_stack": False, "tls": "local", "waf": "on"}
        st_pr, plan_r = g.plan_only(spec_r, timeout=10)
        st_jr, jr, job_r = g.submit_and_wait(spec_r, plan_r, timeout=60)
        st_fd, plan_fd = g.plan_only({"action": "fs.delete", "path": "/etc/yamos/sites/tmprepair.local.toml", "elevation": elev}, timeout=10)
        st_jfd, jfd, job_fd = g.submit_and_wait({"action": "fs.delete", "path": "/etc/yamos/sites/tmprepair.local.toml"},
                                                plan_fd, elev=elev, timeout=40)
        st_o4, orph4 = g.get("/api/admin/orphans", timeout=20)
        f_mm = next((f for f in orph4.get("findings", []) if f.get("kind") == "manifest_missing" and "tmprepair_local" in str(f.get("urn"))), None)
        st_pmr, plan_mr = g.plan_only({"action": "orphan.repair", "kind": "manifest_missing", "urn": "urn:yamos:site:tmprepair_local"}, timeout=10)
        st_jmr, jmr, job_mr = g.submit_and_wait({"action": "orphan.repair", "kind": "manifest_missing",
                                                 "urn": "urn:yamos:site:tmprepair_local"}, plan_mr, timeout=45)
        check("orphan_repair_manifest_missing",
              job_r.get("state") == "done" and job_fd.get("state") == "done" and f_mm is not None and
              len(f_mm.get("actions", [])) >= 2 and st_pmr == 200 and job_mr.get("state") == "done" and
              g.fs_exists("/etc/yamos/sites/tmprepair.local.toml"),
              f"site={job_r.get('state')}/{job_r.get('error')} fd={job_fd.get('state')}/{job_fd.get('error')} finding={bool(f_mm)} plan={st_pmr} job={job_mr.get('state')}/{job_mr.get('error')} toml_restored={g.fs_exists('/etc/yamos/sites/tmprepair.local.toml')}")

        # e) missing_db_file repair without backup returns deterministic 409
        st_pm, plan_missing = g.plan_only({"action": "orphan.repair", "kind": "missing_db_file",
                                           "db_name": "legacy_missing", "db_path": "/var/lib/sqlite/legacy_missing.db"}, timeout=10)
        check("orphan_repair_missing_db_without_backup_rejected",
              st_pm == 409 and plan_missing.get("error") == "no_backup_available",
              f"st={st_pm} err={plan_missing.get('error')}")

        # ================= N7-2: isolate legacy shared site =================
        st_pv, prev = g.get("/api/admin/sites/isolate/preview?host=legacy_shared_a.local", timeout=15)
        prev_tables = prev.get("tables", []) if isinstance(prev, dict) else []
        iso_spec = {"action": "site.isolate", "host": "legacy_shared_a.local",
                    "isolate_mode": "clone_tables", "isolate_tables": "items"}
        st_pi, plan_iso = g.plan_only(iso_spec, timeout=10)
        st_ji, j_iso, job_iso = g.submit_and_wait(iso_spec, plan_iso, timeout=100)
        time.sleep(0.8)
        toml_a = g.fs_read("/etc/yamos/sites/legacy_shared_a.local.toml")
        new_db_m = re.search(r'db_name\s*=\s*"([^"]+)"', toml_a)
        new_db = new_db_m.group(1) if new_db_m else ""
        new_port_m = re.search(r'port\s*=\s*(\d+)', toml_a)
        new_port = int(new_port_m.group(1)) if new_port_m else 0
        st_da, det_a = g.get("/api/admin/sites/detail?urn=urn:yamos:site:" + saved_sids.get("legacy_shared_a.local", ""), timeout=15)
        worker_pid = det_a.get("worker", {}).get("pid", 0) if isinstance(det_a, dict) else 0
        worker_unit = (det_a.get("site", {}) or {}).get("worker_unit", "") if isinstance(det_a, dict) else ""
        ymd_state = g.fs_read("/var/lib/yamd/state.json")
        toml_wu_m = re.search(r'worker_unit\s*=\s*"([^"]*)"', toml_a)
        toml_wu = toml_wu_m.group(1) if toml_wu_m else ""
        st_nb, nb = g.get(f"/api/admin/db/browse?db_urn=urn:yamos:db:{new_db}&table=items&limit=20&offset=0", timeout=15)
        raw_nb = json.dumps(nb)
        st_nbo, nbo = g.get(f"/api/admin/db/browse?db_urn=urn:yamos:db:{new_db}&table=other_site&limit=20&offset=0", timeout=15)
        st_sb, sb = g.get("/api/admin/db/browse?engine=sqlite&db=/var/lib/sqlite/shared_legacy.db&table=items&limit=20&offset=0", timeout=15)
        raw_sb = json.dumps(sb)
        st_so, so = g.get("/api/admin/db/browse?engine=sqlite&db=/var/lib/sqlite/shared_legacy.db&table=other_site&limit=20&offset=0", timeout=15)
        raw_so = json.dumps(so)
        st_ulr, ulr = g.get("/api/admin/logs/unified?source=audit&q=YAMSTACK_SITE_ISOLATED&limit=20", timeout=15)
        rel_txt = json.dumps(ulr)
        released_ok = ("old=urn:yamos:db:shared_legacy" in rel_txt and "legacy_shared_a.local" in rel_txt and
                       f"new=urn:yamos:db:{new_db}" in rel_txt)
        st_o5, orph5 = g.get("/api/admin/orphans", timeout=20)
        still_flag_a = any(f.get("kind") == "legacy_shared_db" and f.get("host") == "legacy_shared_a.local" for f in orph5.get("findings", []))
        still_flag_b = any(f.get("kind") == "legacy_shared_db" and f.get("host") == "legacy_shared_b.local" for f in orph5.get("findings", []))
        check("isolate_legacy_site_clones_tables_switches_worker",
              st_pv == 200 and "items" in prev_tables and st_pi == 200 and job_iso.get("state") == "done" and
              bool(new_db) and new_db != "shared_legacy" and new_port > 0 and new_port != 9001 and
              'db_ownership = "owned"' in toml_a and worker_pid > 0 and
              st_nb == 200 and "shared-row" in raw_nb and "other-row" not in raw_nb and
              st_sb == 200 and "shared-row" in raw_sb and st_so == 200 and "other-row" in raw_so and
              g.fs_exists("/var/lib/sqlite/shared_legacy.db") and released_ok and
              not still_flag_a and still_flag_b,
              f"preview={prev_tables} plan={st_pi} job={job_iso.get('state')} err={job_iso.get('error')} newdb={new_db} port={new_port} pid={worker_pid} st_da={st_da} wu={worker_unit!r} twu={toml_wu!r} detw={str(det_a.get('worker'))[:160]!r} newrow={'shared-row' in raw_nb} filtered={'other-row' not in raw_nb} source={'other-row' in raw_so} released={released_ok} flags={still_flag_a}/{still_flag_b}")

        # ================= N7-5 (part): legacy cascade deletes =================
        st_pp, plan_pdel = g.plan_only({"action": "site.delete", "host": "legacy_pg.local", "retention": "cascade_snapshot"}, timeout=10)
        ops_pg = [s.get("op") for s in plan_pdel.get("steps", [])] if isinstance(plan_pdel, dict) else []
        det_pg = plan_pdel.get("groups", {}).get("detach", []) if isinstance(plan_pdel, dict) else []
        st_jp, jp, job_pdel = g.submit_and_wait({"action": "site.delete", "host": "legacy_pg.local", "retention": "cascade_snapshot"},
                                                plan_pdel, timeout=90)
        st_g2, graph2 = g.get("/api/admin/graph?summary=1", timeout=15)
        db_yamos = next((n for n in graph2.get("nodes", []) if n.get("urn") == "urn:yamos:db:yamos"), None) if isinstance(graph2, dict) else None
        st_rec, rec = g.get("/api/admin/recovery", timeout=15)
        rec_pg = next((r for r in rec.get("recovery", []) if r.get("host") == "legacy_pg.local"), None)
        st_apps2, apps2 = g.get("/api/admin/apps?offset=0&limit=50", timeout=15)
        ys_ok = any(s.get("host") == "legacy_ys.local" for s in apps2.get("sites", []))
        check("legacy_pg_delete_detaches_shared_yamos_worker_untouched",
              st_pp == 200 and "worker.stop" not in ops_pg and "unit.remove" not in ops_pg and
              "urn:yamos:db:yamos" in det_pg and job_pdel.get("state") == "done" and
              not g.fs_exists("/etc/yamos/sites/legacy_pg.local.toml") and db_yamos is not None and ys_ok and
              rec_pg is not None and rec_pg.get("ready") is True and rec_pg.get("has_doc_root") is True,
              f"plan={st_pp} ops={ops_pg} detach={det_pg} job={job_pdel.get('state')} err={job_pdel.get('error')} yamos_node={db_yamos is not None} ys_ok={ys_ok} rec_ready={(rec_pg or {}).get('ready')}")

        st_ps, plan_sdel = g.plan_only({"action": "site.delete", "host": "legacy_sqlite.local", "retention": "cascade_snapshot"}, timeout=10)
        ops_sq = [s.get("op") for s in plan_sdel.get("steps", [])] if isinstance(plan_sdel, dict) else []
        st_js, js, job_sdel = g.submit_and_wait({"action": "site.delete", "host": "legacy_sqlite.local", "retention": "cascade_snapshot"},
                                                plan_sdel, timeout=90)
        st_rec2, rec2 = g.get("/api/admin/recovery", timeout=15)
        rec_sq = next((r for r in rec2.get("recovery", []) if r.get("host") == "legacy_sqlite.local"), None)
        sid_sq = saved_sids.get("legacy_sqlite.local", "")
        arc_meta = {}
        try:
            arc_meta = json.loads(g.fs_read(f"/var/lib/yamos/recovery/{sid_sq}/archive_meta.json") or "{}")
        except Exception:
            arc_meta = {}
        check("legacy_sqlite_delete_removes_exact_db_file_and_archive_ready",
              st_ps == 200 and "worker.stop" not in ops_sq and "unit.remove" not in ops_sq and
              job_sdel.get("state") == "done" and not g.fs_exists("/etc/yamos/sites/legacy_sqlite.local.toml") and
              not g.fs_exists("/var/lib/sqlite/legacy_sqlite.local.db") and
              rec_sq is not None and rec_sq.get("ready") is True and rec_sq.get("has_db_backup") is True and
              rec_sq.get("integrity") == "ok" and arc_meta.get("dir_mode") == "0700" and
              arc_meta.get("secrets_mode") == "0600" and arc_meta.get("env_public") is True and
              g.fs_exists(f"/var/lib/yamos/recovery/{sid_sq}/db.backup") and
              g.fs_exists(f"/var/lib/yamos/recovery/{sid_sq}/env.public"),
              f"plan={st_ps} ops={ops_sq} job={job_sdel.get('state')} err={job_sdel.get('error')} db_gone={not g.fs_exists('/var/lib/sqlite/legacy_sqlite.local.db')} rec={(rec_sq or {}).get('ready')}/{(rec_sq or {}).get('integrity')}/{rec_sq.get('has_db_backup') if rec_sq else None} files={g.fs_exists(f'/var/lib/yamos/recovery/{sid_sq}/db.backup')}/{g.fs_exists(f'/var/lib/yamos/recovery/{sid_sq}/env.public')} meta={arc_meta}")

        # ================= N7-4: recovery APP_KEY restore vs rotate =================
        spec_ak = {"action": "site.create", "host": "restoreak.local", "template": "starter",
                   "db_driver": "sqlite", "db_ownership": "owned", "tls": "local", "waf": "on",
                   "start_stack": True, "publish_tunnel": False}
        st_pk, plan_ak = g.plan_only(spec_ak, timeout=10)
        st_jk, jk, job_ak = g.submit_and_wait(spec_ak, plan_ak, timeout=100)
        env1 = g.fs_read("/etc/yamos/secrets/sites/restoreak_local.env")
        ak1 = ""
        for ln in env1.splitlines():
            if ln.startswith("APP_KEY="):
                ak1 = ln.split("=", 1)[1].strip()
        st_pd1, plan_d1 = g.plan_only({"action": "site.delete", "host": "restoreak.local", "retention": "cascade_snapshot"}, timeout=10)
        st_jd1, jd1, job_d1 = g.submit_and_wait({"action": "site.delete", "host": "restoreak.local", "retention": "cascade_snapshot"}, plan_d1, timeout=90)
        st_rec3, rec3 = g.get("/api/admin/recovery", timeout=15)
        rec_ak = next((r for r in rec3.get("recovery", []) if r.get("host") == "restoreak.local"), None)
        rec_urn = (rec_ak or {}).get("urn", "urn:yamos:site:restoreak_local")
        st_pr1, plan_r1 = g.plan_only({"action": "recovery.restore", "urn": rec_urn}, timeout=10)
        st_jr1, jr1, job_r1 = g.submit_and_wait({"action": "recovery.restore", "urn": rec_urn}, plan_r1, timeout=100)
        env2 = g.fs_read("/etc/yamos/secrets/sites/restoreak_local.env")
        ak2 = ""
        for ln in env2.splitlines():
            if ln.startswith("APP_KEY="):
                ak2 = ln.split("=", 1)[1].strip()
        # delete again and restore with rotate_app_key=true
        st_pd2, plan_d2 = g.plan_only({"action": "site.delete", "host": "restoreak.local", "retention": "cascade_snapshot"}, timeout=10)
        st_jd2, jd2, job_d2 = g.submit_and_wait({"action": "site.delete", "host": "restoreak.local", "retention": "cascade_snapshot"}, plan_d2, timeout=90)
        st_pr2, plan_r2 = g.plan_only({"action": "recovery.restore", "urn": rec_urn, "rotate_app_key": True}, timeout=10)
        st_jr2, jr2, job_r2 = g.submit_and_wait({"action": "recovery.restore", "urn": rec_urn, "rotate_app_key": True}, plan_r2, timeout=100)
        env3 = g.fs_read("/etc/yamos/secrets/sites/restoreak_local.env")
        ak3 = ""
        for ln in env3.splitlines():
            if ln.startswith("APP_KEY="):
                ak3 = ln.split("=", 1)[1].strip()
        check("recovery_restore_app_key_default_and_rotate",
              job_ak.get("state") == "done" and bool(ak1) and job_r1.get("state") == "done" and
              ak2 == ak1 and plan_r2.get("result", {}).get("rotate_app_key") is True and
              job_r2.get("state") == "done" and bool(ak3) and ak3 != ak1,
              f"plan={st_pk}/{plan_ak.get('error')} create={job_ak.get('state')}/{job_ak.get('error')} del1={job_d1.get('state')}/{job_d1.get('error')} r1={st_pr1}/{job_r1.get('state')}/{job_r1.get('error')} kept={ak2 == ak1 and bool(ak1)} r2={st_pr2}/{job_r2.get('state')}/{job_r2.get('error')} rotated={bool(ak3) and ak3 != ak1}")

        # ================= N7-5: pagination >32 sites =================
        page_hosts = []
        for i in range(1, 37):
            host = f"page{i:02d}.test.local"
            sid = f"s_page{i:02d}aaaa"
            txt = (f'[site]\nhost = "{host}"\nsite_id = "{sid}"\napp = "/bin/yamweb-app"\n'
                   f'doc_root = "/var/www/{host}/public"\nupstream = "127.0.0.1:{12100+i}"\nport = {12100+i}\n'
                   f'worker_unit = "site-{sid}"\ndb_driver = "none"\ndb_name = ""\n'
                   f'secrets_file = "/etc/yamos/secrets/sites/{sid}.env"\ntls = "local"\nwaf = "on"\n'
                   f'rate_limit_rps = 1000\nworker_mode = "dedicated"\n')
            st_w, _ = g.post("/api/admin/fs/write", {"path": f"/etc/yamos/sites/{host}.toml", "content": txt}, timeout=10)
            if st_w == 200:
                page_hosts.append(host)
        time.sleep(1.5)
        all_hosts = []
        page_offsets = [0, 12, 24, 36]
        totals = []
        has_more_flags = []
        for off in page_offsets:
            st_pg, pg = 0, {}
            for _try in range(4):
                st_pg, pg = g.get(f"/api/admin/apps?offset={off}&limit=12", timeout=20)
                if st_pg == 200 and isinstance(pg, dict) and pg.get("ok") and "total" in pg:
                    break
                time.sleep(1.0)
            totals.append(pg.get("total", 0) if isinstance(pg, dict) else 0)
            has_more_flags.append(pg.get("has_more") if isinstance(pg, dict) else None)
            all_hosts += [s.get("host") for s in pg.get("sites", [])]
        unique_hosts = set(all_hosts)
        pages_cover = all(h in unique_hosts for h in page_hosts) and totals[0] >= 40 and totals == [totals[0]] * 4
        # databases site pagination
        db_hosts = []
        for off in (0, 15, 30):
            st_dbp, dbp = g.get(f"/api/admin/databases?offset={off}&limit=15", timeout=15)
            db_hosts += [s.get("host") for s in dbp.get("sites", [])]
        db_total = dbp.get("sites_total", 0) if isinstance(dbp, dict) else 0
        db_pages_ok = db_total >= 40 and len([h for h in db_hosts if h in set(page_hosts)]) >= 30
        check("pagination_over_32_sites_visible",
              len(page_hosts) == 36 and pages_cover and len(unique_hosts) >= 40 and
              has_more_flags[0] is True and has_more_flags[-1] is False and db_pages_ok,
              f"created={len(page_hosts)} total={totals} unique={len(unique_hosts)} pages_cover={pages_cover} db_total={db_total} db_page_hosts={len(set(db_hosts))}")

        # ================= N7-5: concurrency + idempotency =================
        plan_body = {"action": "site.delete", "host": "legacy_ys.local", "retention": "cascade_snapshot"}

        def one_plan(_):
            return g.plan_only(plan_body, timeout=15)

        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
            res = list(ex.map(one_plan, range(15)))
        hashes = set(j.get("plan_hash") for st, j in res if st == 200)
        conc_plan_ok = all(st == 200 for st, _ in res) and len(hashes) == 1 and bool(next(iter(hashes)))
        idem_spec = {"action": "site.create", "host": "idem.local", "template": "static",
                     "start_stack": False, "tls": "local", "waf": "on", "idem_key": "n7-idem-concurrent"}
        st_pidem, plan_idem = g.plan_only(idem_spec, timeout=10)
        jbody = dict(idem_spec, plan_hash=plan_idem.get("plan_hash", ""), confirm_text=plan_idem.get("confirm_phrase", ""))

        def one_submit(_):
            return g.post("/api/admin/jobs", jbody, timeout=30)

        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
            jres = list(ex.map(one_submit, range(15)))
        jids = set(j.get("job_id") for st, j in jres if st in (200, 202) and j.get("job_id"))
        one_job = len(jids) == 1
        job_idem = g.wait_job(next(iter(jids)), timeout=60) if one_job else {}
        check("concurrent_plans_and_idempotent_double_submit",
              conc_plan_ok and st_pidem == 200 and all(st in (200, 202) for st, _ in jres) and one_job and
              job_idem.get("state") == "done",
              f"plan_hashes={len(hashes)} plans_ok={all(st == 200 for st, _ in res)} submit_st={sorted(set(st for st, _ in jres))} unique_jobs={len(jids)} state={job_idem.get('state')}")

        # ================= N7-5: hard poweroff crash matrix =================
        # crash 1: mid site.create (real SIGKILL of QEMU)
        crash_spec = {"action": "site.create", "host": "crash.local", "template": "static",
                      "start_stack": False, "tls": "local", "waf": "on"}
        st_pc, plan_crash = 0, {}
        st_jc, j_crash = 0, {}
        crash_jid = ""
        for _try in range(8):
            st_pc, plan_crash = g.plan_only(crash_spec, timeout=10)
            if st_pc != 200 or not plan_crash.get("plan_hash"):
                time.sleep(1.0); continue
            crash_body = dict(crash_spec, plan_hash=plan_crash.get("plan_hash", ""),
                              confirm_text=plan_crash.get("confirm_phrase", ""), delay_ms=1500)
            st_jc, j_crash = g.post("/api/admin/jobs", crash_body, timeout=20)
            crash_jid = j_crash.get("job_id", "")
            if st_jc in (200, 202) and crash_jid:
                break
            time.sleep(0.8)
        time.sleep(0.65)
        g.close(hard=True)
        g = None
        time.sleep(1.0)
        g2 = Guest(args.iso, disk, tmp, "ser2")
        ok2 = g2.login()
        if not ok2:
            check("crash_create_recovers", False, "login after reboot failed")
            return 1
        job_after = g2.wait_job(crash_jid, timeout=90.0)
        st_o6, orph6 = g2.get("/api/admin/orphans", timeout=20)
        crash_find = [f for f in orph6.get("findings", []) if "crash" in json.dumps(f)]
        toml_c = g2.fs_exists("/etc/yamos/sites/crash.local.toml")
        unit_c = g2.fs_exists("/etc/yamos/services/site-crash_local.service")
        db_c = g2.fs_exists("/var/lib/sqlite/crash_local.db")
        if job_after.get("state") == "done":
            state_consistent = toml_c and unit_c
        elif job_after.get("state") == "rolled_back":
            state_consistent = (not toml_c) and (not unit_c) and (not db_c)
        else:
            state_consistent = False
        st_apps_c, apps_c = g2.get("/api/admin/graph?summary=1", timeout=20)
        nys = next((n for n in apps_c.get("nodes", []) if n.get("label") == "legacy_ys.local" and str(n.get("urn", "")).startswith("urn:yamos:site:")), None) if isinstance(apps_c, dict) else None
        sid_after = str(nys.get("urn")).split("urn:yamos:site:")[-1] if nys else ""
        mig_idem = sid_after == saved_sids.get("legacy_ys.local") and bool(sid_after)
        check("hard_poweroff_mid_create_recovers_clean",
              st_jc in (200, 202) and bool(crash_jid) and job_after.get("state") in ("done", "rolled_back") and
              state_consistent and len(crash_find) == 0 and mig_idem,
              f"jid={crash_jid} state={job_after.get('state')} err={job_after.get('error')} toml={toml_c} unit={unit_c} db={db_c} findings={len(crash_find)} mig_idem={mig_idem} saved={saved_sids.get('legacy_ys.local')} after={sid_after!r} apps_st={st_apps_c} nodes_n={len(apps_c.get('nodes', [])) if isinstance(apps_c, dict) else 'na'}")

        # crash 2: mid site.delete (real SIGKILL of QEMU) on an independent site
        dspec = {"action": "site.create", "host": "crashdel.local", "template": "static",
                 "start_stack": False, "tls": "local", "waf": "on"}
        st_pdc, plan_dc0 = g2.plan_only(dspec, timeout=10)
        st_jdc0, jdc0, job_dc0 = g2.submit_and_wait(dspec, plan_dc0, timeout=60)
        del_spec = {"action": "site.delete", "host": "crashdel.local", "retention": "cascade_snapshot"}
        st_pd3, plan_cd = 0, {}
        st_jdc, j_cd = 0, {}
        del_jid = ""
        for _try in range(8):
            st_pd3, plan_cd = g2.plan_only(del_spec, timeout=10)
            if st_pd3 != 200 or not plan_cd.get("plan_hash"):
                time.sleep(1.0); continue
            dbody = dict(del_spec, plan_hash=plan_cd.get("plan_hash", ""),
                         confirm_text=plan_cd.get("confirm_phrase", ""), delay_ms=1500)
            st_jdc, j_cd = g2.post("/api/admin/jobs", dbody, timeout=20)
            del_jid = j_cd.get("job_id", "")
            if st_jdc in (200, 202) and del_jid:
                break
            time.sleep(0.8)
        if job_dc0.get("state") == "done" and bool(del_jid):
            time.sleep(0.65)
            g2.close(hard=True)
            g2 = None
            time.sleep(1.0)
            g3 = Guest(args.iso, disk, tmp, "ser3")
            if not g3.login():
                check("hard_poweroff_mid_delete_recovers_clean", False, "login after second reboot failed")
                return 1
            job_del_after = g3.wait_job(del_jid, timeout=90.0)
            st_o7, orph7 = g3.get("/api/admin/orphans", timeout=20)
            del_find = [f for f in orph7.get("findings", []) if "crashdel" in json.dumps(f)]
            toml_d = g3.fs_exists("/etc/yamos/sites/crashdel.local.toml")
            unit_d = g3.fs_exists("/etc/yamos/services/site-crashdel_local.service")
            db_d = g3.fs_exists("/var/lib/sqlite/crashdel_local.db")
            sec_d = g3.fs_exists("/etc/yamos/secrets/sites/crashdel_local.env")
            if job_del_after.get("state") == "done":
                del_consistent = (not toml_d) and (not unit_d) and (not db_d) and (not sec_d)
            elif job_del_after.get("state") == "rolled_back":
                del_consistent = toml_d and unit_d
            else:
                del_consistent = False
            st_apps_d, apps_d = g3.get("/api/admin/graph?summary=1", timeout=20)
            nys2 = next((n for n in apps_d.get("nodes", []) if n.get("label") == "legacy_ys.local" and str(n.get("urn", "")).startswith("urn:yamos:site:")), None) if isinstance(apps_d, dict) else None
            sid_after2 = str(nys2.get("urn")).split("urn:yamos:site:")[-1] if nys2 else ""
            mig_idem2 = sid_after2 == saved_sids.get("legacy_ys.local") and bool(sid_after2)
            check("hard_poweroff_mid_delete_recovers_clean",
                  st_jdc in (200, 202) and bool(del_jid) and job_del_after.get("state") in ("done", "rolled_back") and
                  del_consistent and len(del_find) == 0 and mig_idem2,
                  f"jid={del_jid} state={job_del_after.get('state')} err={job_del_after.get('error')} toml={toml_d} unit={unit_d} db={db_d} sec={sec_d} findings={len(del_find)} mig_idem={mig_idem2} saved={saved_sids.get('legacy_ys.local')} after={sid_after2!r} apps_st={st_apps_d} nodes_n={len(apps_d.get('nodes', [])) if isinstance(apps_d, dict) else 'na'}")
        else:
            check("hard_poweroff_mid_delete_recovers_clean", False, f"setup create={job_dc0.get('state')} plan={st_pd3}/{plan_cd.get('error')}")

        log_txt = (g3.ser.text() if g3 else "") + (g.ser.text() if g else "")
        clean = ("PANIC" not in log_txt) and ("[LOCKDEP]" not in log_txt) and ("[EXC]" not in log_txt)
        check("kernel_log_clean", clean)

    finally:
        try:
            parts = []
            for x in (g, g2, g3):
                if x is not None:
                    parts.append(x.ser.text())
            open(os.path.join(ROOT, "build", "n7_serial.log"), "w", encoding="utf-8", errors="replace").write("\n===BOOT===\n".join(parts))
        except Exception:
            pass
        for x in (g, g2, g3):
            if x is not None:
                try:
                    x.close()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"[N7-PROBE] RESULT: {'PASS' if passed == total else 'FAIL'} {passed}/{total}", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
