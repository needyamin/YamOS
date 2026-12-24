#!/usr/bin/env python3
"""Automated QEMU verification gate for the YamOS Web Admin Dashboard (/admin).

Boots build/yamkernel.iso under QEMU (-machine q35 -cpu max with SMAP active),
forwards a local port to guest TCP :80, ensures an admin account and a non-admin
account exist on a scratch copy of the disk, and verifies:
  1. GET / and GET /status remain intact (plain text, 200 OK)
  2. GET /admin returns 200 OK full HTML SPA matching Content-Length
  3. Unauthenticated /api/admin/* calls return 401
  4. Wrong password returns 401; non-admin login returns 403
  5. Admin login returns 200, HttpOnly SameSite=Strict cookie + CSRF token
  6. POST without X-Yam-CSRF returns 403
  7. Authenticated GET endpoints return valid JSON
  8. GET /api/admin/fs/read?path=/etc/yamos/shadow returns 403
  9. File write/read/delete round-trip under /tmp/admin_probe.txt
 10. Firewall rule add -> list -> delete round-trip
 11. Hostname update + service restart (cron)
 12. POST /api/admin/exec (ver & spid3r-hello)
 13. Zero PANIC, EXCEPTION, or [LOCKDEP] diagnostics in serial output
"""
import argparse
import gzip
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


class SerialPump:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        self.sock.settimeout(0.2)
        self.lock = threading.Lock()
        self.buf = ""
        self._stop = False
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        while not self._stop:
            try:
                d = self.sock.recv(65536)
                if not d:
                    break
                with self.lock:
                    self.buf += d.decode("utf-8", "replace")
            except socket.timeout:
                continue
            except OSError:
                break

    def text(self):
        with self.lock:
            return self.buf

    def send_line(self, line):
        self.sock.sendall((line + "\n").encode())

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def http_req(port, method, path, body=None, cookie=None, csrf=None, extra_headers=None, timeout=15.0):
    url = f"http://127.0.0.1:{port}{path}"
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-Yam-CSRF"] = csrf
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, dict(r.headers.items()), raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, dict(e.headers.items()), raw.decode("utf-8", "replace")


def http_raw(port, method, path, body=None, extra_headers=None, timeout=15.0):
    url = f"http://127.0.0.1:{port}{path}"
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=120.0)
    args = ap.parse_args()

    tmp_dir = tempfile.mkdtemp(prefix="yam_admin_")
    scratch_disk = os.path.join(tmp_dir, "fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)
    # Provision a deterministic admin account (root=RootPass123!) on the scratch disk only
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", scratch_disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed_file = os.path.join(tmp_dir, "test-seed")
    with open(seed_file, "w", encoding="utf-8") as sf:
        sf.write("root=RootPass123!\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", scratch_disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, seed_file, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ser_sock = os.path.join(tmp_dir, "ser.sock")
    http_port = pick_free_port()
    web_port = pick_free_port()
    while web_port == http_port:
        web_port = pick_free_port()

    qemu_cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:80,hostfwd=tcp:127.0.0.1:{web_port}-:8080",
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"unix:{ser_sock},server=on,wait=off",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]

    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ser = None
    checks = []

    def check(name, ok, detail=""):
        checks.append((name, ok, detail))
        print(f"[ADMIN-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))

    try:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not os.path.exists(ser_sock):
            time.sleep(0.1)
        ser = SerialPump(ser_sock)

        # Wait for httpd / shell readiness
        deadline = time.monotonic() + args.timeout
        ready = False
        while time.monotonic() < deadline:
            if "System ready" in ser.text():
                time.sleep(2.0)
                ready = True
                break
            time.sleep(0.3)
        if not ready:
            print(ser.text()[-2000:])
            raise RuntimeError("QEMU did not reach System ready in time")

        # Wait until GET /status answers
        status_ok = False
        for _ in range(40):
            try:
                st, _, body = http_req(http_port, "GET", "/status", timeout=3.0)
                if st == 200 and "YamOS status" in body and "services:" in body:
                    status_ok = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check("get_status_regression", status_ok)

        st, _, root_body = http_req(http_port, "GET", "/")
        check("get_root_regression", st == 200 and "YamOS" in root_body)

        st, hdrs, admin_html = http_req(http_port, "GET", "/admin")
        cl = int(hdrs.get("Content-Length", hdrs.get("content-length", "0")))
        check("get_admin_spa",
              st == 200 and "YamOS Admin" in admin_html and "</html>" in admin_html and len(admin_html.encode("utf-8")) == cl,
              f"status={st} bytes={len(admin_html.encode('utf-8'))} cl={cl}")

        st_ico, h_ico, b_ico = http_raw(http_port, "GET", "/favicon.ico")
        st_lg, h_lg, b_lg = http_raw(http_port, "GET", "/assets/yamos-logo.png")
        st_ai, h_ai, b_ai = http_raw(http_port, "GET", "/assets/yamos-app-icon.png")
        brand_ok = (
            st_ico == 200 and "image/x-icon" in h_ico.get("content-type", "") and len(b_ico) > 100 and
            st_lg == 200 and "image/png" in h_lg.get("content-type", "") and b_lg.startswith(b"\x89PNG") and
            st_ai == 200 and "image/png" in h_ai.get("content-type", "") and b_ai.startswith(b"\x89PNG") and
            "/assets/yamos-logo.png" in admin_html and "/assets/yamos-app-icon.png" in admin_html
        )
        check("brand_assets_served", brand_ok,
              f"ico={st_ico}/{len(b_ico)}B logo={st_lg}/{len(b_lg)}B icon={st_ai}/{len(b_ai)}B")

        # CSP & browser hardening headers
        hdrs_l = {k.lower(): v for k, v in hdrs.items()}
        csp_ok = (
            "content-security-policy" in hdrs_l
            and hdrs_l.get("x-frame-options") == "DENY"
            and hdrs_l.get("x-content-type-options") == "nosniff"
            and hdrs_l.get("referrer-policy") == "no-referrer"
            and "no-store" in hdrs_l.get("cache-control", "")
        )
        check("security_headers_csp", csp_ok)

        # DNS rebinding defense (disallowed Host header)
        st_h1, _, _ = http_req(http_port, "GET", "/admin", extra_headers={"Host": "evil.attacker.com"})
        st_h2, _, _ = http_req(http_port, "GET", "/api/admin/overview", extra_headers={"Host": "evil.attacker.com"})
        check("dns_rebinding_host_403", st_h1 == 403 and st_h2 == 403, f"admin={st_h1} api={st_h2}")

        # Unauthenticated checks
        st1, _, _ = http_req(http_port, "GET", "/api/admin/overview")
        st2, _, _ = http_req(http_port, "POST", "/api/admin/services", {"name": "cron", "action": "restart"})
        check("unauth_blocked", st1 == 401 and st2 == 401, f"get={st1} post={st2}")

        # Bad password
        st_bp, _, _ = http_req(http_port, "POST", "/api/admin/login", {"user": "root", "password": "wrong"})
        check("bad_password_401", st_bp == 401, f"status={st_bp}")

        # Seed a non-admin user via admin API after logging in as root, then test 403 non-admin denial
        st, hdrs, lbody = http_req(http_port, "POST", "/api/admin/login",
                                   {"user": "root", "password": "RootPass123!"})
        if st != 200:
            check("admin_login_ok", False, f"status={st} body={lbody.strip()}")
            raise RuntimeError("admin login failed")

        set_cookie = hdrs.get("Set-Cookie", hdrs.get("set-cookie", ""))
        ldata = json.loads(lbody)
        cookie = set_cookie.split(";")[0]
        csrf = ldata.get("csrf", "")
        check("admin_login_cookie_csrf",
              st == 200 and "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie and len(csrf) == 32,
              f"cookie_flags={'ok' if 'HttpOnly' in set_cookie else set_cookie}")

        # Create non-admin user alice and verify login is denied with 403
        st_u, _, _ = http_req(http_port, "POST", "/api/admin/users",
                              {"action": "create", "user": "alice", "password": "alicepw123", "admin": False},
                              cookie=cookie, csrf=csrf)
        check("create_non_admin_user", st_u == 200, f"status={st_u}")
        st_na, _, _ = http_req(http_port, "POST", "/api/admin/login",
                               {"user": "alice", "password": "alicepw123"})
        check("non_admin_403", st_na == 403, f"status={st_na}")

        # CSRF rejection
        st, _, _ = http_req(http_port, "POST", "/api/admin/hostname", {"hostname": "bad"}, cookie=cookie)
        check("csrf_required_403", st == 403, f"status={st}")

        # Cross-origin POST rejection (even with valid cookie + CSRF token)
        st_org, _, _ = http_req(http_port, "POST", "/api/admin/hostname", {"hostname": "bad"},
                                cookie=cookie, csrf=csrf,
                                extra_headers={"Origin": "https://evil.attacker.com"})
        check("cross_origin_post_403", st_org == 403, f"status={st_org}")

        # Authenticated GET endpoints
        get_eps = [
            "/api/admin/session", "/api/admin/overview", "/api/admin/services",
            "/api/admin/tasks", "/api/admin/net", "/api/admin/firewall",
            "/api/admin/storage", "/api/admin/users", "/api/admin/packages",
            "/api/admin/logs", "/api/admin/audit",
        ]
        bad_eps = []
        for ep in get_eps:
            st, _, raw = http_req(http_port, "GET", ep, cookie=cookie)
            try:
                json.loads(raw)
                ok = (st == 200)
            except Exception:
                ok = False
            if not ok:
                bad_eps.append(f"{ep}:{st}")
        check("all_get_json_200", len(bad_eps) == 0, ",".join(bad_eps) or f"{len(get_eps)}/{len(get_eps)}")

        # Shadow & sensitive key/boot path hard-blocks
        st, _, _ = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/shadow", cookie=cookie)
        check("shadow_blocked_403", st == 403, f"status={st}")

        st_k1, _, _ = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/server.key", cookie=cookie)
        st_k2, _, _ = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/ssh_host_ed25519.key", cookie=cookie)
        st_pw, _, _ = http_req(http_port, "POST", "/api/admin/fs/write",
                               {"path": "/etc/yamos/passwd", "content": "pwned\n"},
                               cookie=cookie, csrf=csrf)
        st_bt, _, _ = http_req(http_port, "POST", "/api/admin/fs/write",
                               {"path": "/boot/modules.manifest", "content": "pwned\n"},
                               cookie=cookie, csrf=csrf)
        check("sensitive_paths_blocked_403",
              st_k1 == 403 and st_k2 == 403 and st_pw == 403 and st_bt == 403,
              f"srvkey={st_k1} sshkey={st_k2} passwd={st_pw} boot={st_bt}")

        # File write/read/delete round-trip
        st_w, _, _ = http_req(http_port, "POST", "/api/admin/fs/write",
                              {"path": "/tmp/admin_probe.txt", "content": "yam_admin_ok\n"},
                              cookie=cookie, csrf=csrf)
        st_r, _, r_raw = http_req(http_port, "GET", "/api/admin/fs/read?path=/tmp/admin_probe.txt", cookie=cookie)
        st_d, _, _ = http_req(http_port, "POST", "/api/admin/fs/delete",
                              {"path": "/tmp/admin_probe.txt"}, cookie=cookie, csrf=csrf)
        check("fs_roundtrip",
              st_w == 200 and st_r == 200 and json.loads(r_raw).get("content") == "yam_admin_ok\n" and st_d == 200,
              f"w={st_w} r={st_r} d={st_d}")

        # Firewall add -> list -> del
        st_a, _, a_raw = http_req(http_port, "POST", "/api/admin/firewall",
                                  {"action": "add", "rule_action": 1, "dir": 1, "proto": 6, "dst_port": 9999},
                                  cookie=cookie, csrf=csrf)
        rid = json.loads(a_raw).get("id", 0) if st_a == 200 else 0
        st_l, _, l_raw = http_req(http_port, "GET", "/api/admin/firewall", cookie=cookie)
        found = any(r.get("id") == rid and r.get("dst_port") == 9999 for r in json.loads(l_raw).get("rules", []))
        st_dl, _, _ = http_req(http_port, "POST", "/api/admin/firewall",
                               {"action": "del", "id": rid}, cookie=cookie, csrf=csrf)
        check("firewall_roundtrip", st_a == 200 and found and st_dl == 200, f"id={rid} found={found}")

        # Service restart (cron) + enable/disable live RAM state sync
        st_sv, _, sv_raw = http_req(http_port, "POST", "/api/admin/services",
                                    {"name": "cron", "action": "restart"}, cookie=cookie, csrf=csrf)
        check("service_restart_cron", st_sv == 200 and json.loads(sv_raw).get("ok") is True)

        st_en1, _, _ = http_req(http_port, "POST", "/api/admin/services",
                                {"name": "pg16d", "action": "enable"}, cookie=cookie, csrf=csrf)
        _, _, sv_list1 = http_req(http_port, "GET", "/api/admin/services", cookie=cookie)
        pg_en1 = next((s.get("enabled") for s in json.loads(sv_list1).get("services", []) if s.get("name") == "pg16d"), None)
        st_en2, _, _ = http_req(http_port, "POST", "/api/admin/services",
                                {"name": "pg16d", "action": "disable"}, cookie=cookie, csrf=csrf)
        _, _, sv_list2 = http_req(http_port, "GET", "/api/admin/services", cookie=cookie)
        pg_en2 = next((s.get("enabled") for s in json.loads(sv_list2).get("services", []) if s.get("name") == "pg16d"), None)
        check("service_enable_disable_sync",
              st_en1 == 200 and pg_en1 is True and st_en2 == 200 and pg_en2 is False,
              f"en1={pg_en1} en2={pg_en2}")

        # Firewall /32 host mask default & invalid IPv4 rejection
        st_fm, _, fm_raw = http_req(http_port, "POST", "/api/admin/firewall",
                                    {"action": "add", "rule_action": 1, "dir": 1, "proto": 6, "src_ip": "10.0.2.99"},
                                    cookie=cookie, csrf=csrf)
        fm_id = json.loads(fm_raw).get("id", 0) if st_fm == 200 else 0
        _, _, fml_raw = http_req(http_port, "GET", "/api/admin/firewall", cookie=cookie)
        fm_rule = next((r for r in json.loads(fml_raw).get("rules", []) if r.get("id") == fm_id), {})
        if fm_id:
            http_req(http_port, "POST", "/api/admin/firewall", {"action": "del", "id": fm_id}, cookie=cookie, csrf=csrf)
        st_fbad, _, _ = http_req(http_port, "POST", "/api/admin/firewall",
                                 {"action": "add", "rule_action": 1, "dir": 1, "proto": 6, "src_ip": "999.1.1.1"},
                                 cookie=cookie, csrf=csrf)
        check("firewall_host_mask_and_validation",
              st_fm == 200 and fm_rule.get("src_mask") == "255.255.255.255" and st_fbad == 400,
              f"mask={fm_rule.get('src_mask')} bad={st_fbad}")

        # JSON parser safety with embedded key names inside string values
        tricky = '{"path":"/etc/yamos/shadow","action":"delete"}\n'
        st_tw, _, _ = http_req(http_port, "POST", "/api/admin/fs/write",
                               {"content": tricky, "path": "/tmp/json_tricky.txt"},
                               cookie=cookie, csrf=csrf)
        st_tr, _, tr_raw = http_req(http_port, "GET", "/api/admin/fs/read?path=/tmp/json_tricky.txt", cookie=cookie)
        http_req(http_port, "POST", "/api/admin/fs/delete", {"path": "/tmp/json_tricky.txt"}, cookie=cookie, csrf=csrf)
        check("json_parser_embedded_keys",
              st_tw == 200 and st_tr == 200 and json.loads(tr_raw).get("content") == tricky,
              f"tw={st_tw} tr={st_tr}")

        # Invalid username rejected with 400
        st_ub, _, _ = http_req(http_port, "POST", "/api/admin/users",
                               {"action": "create", "user": "bad:user", "password": "Password1!"},
                               cookie=cookie, csrf=csrf)
        check("users_invalid_name_400", st_ub == 400, f"status={st_ub}")

        # Exec built-ins (new + existing) + Ring-3 Spid3r binary + protected cat
        st_e1, _, e1 = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "ver"}, cookie=cookie, csrf=csrf)
        st_e2, _, e2 = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "spid3r-hello"}, cookie=cookie, csrf=csrf)
        check("exec_builtin_and_elf",
              st_e1 == 200 and "1.0.0-LTS" in json.loads(e1).get("output", "") and
              st_e2 == 200 and "hello from spid3r on yamos" in json.loads(e2).get("output", ""),
              f"e1={st_e1} e2={st_e2}")

        nb_ok = True
        nb_fail = []
        for bcmd, expect in (
            ("help", "Built-ins:"),
            ("ls /etc/yamos", "passwd"),
            ("cat /etc/yamos/passwd", "root"),
            ("ps", "PID"),
            ("services", "httpd"),
            ("net", "iface="),
            ("df", "mnt "),
        ):
            bs, _, br = http_req(http_port, "POST", "/api/admin/exec", {"cmd": bcmd}, cookie=cookie, csrf=csrf)
            out = json.loads(br).get("output", "") if bs == 200 else ""
            if bs != 200 or expect not in out:
                nb_ok = False
                nb_fail.append(f"{bcmd}:{bs}")
        cs_sh, _, cr_sh = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "cat /etc/yamos/shadow"}, cookie=cookie, csrf=csrf)
        if json.loads(cr_sh).get("exit_code", 0) == 0:
            nb_ok = False
            nb_fail.append("cat_shadow_allowed")
        check("console_new_builtins", nb_ok, ",".join(nb_fail) or "7+shadow_blocked")

        # Per-page SPA URL routing (reload-safe) + unknown /admin route -> 404
        spa_ok = True
        spa_detail = []
        for sp in ("/admin/services", "/admin/apps", "/admin/databases", "/admin/storage?path=/etc"):
            sp_st, sp_hdrs, sp_body = http_req(http_port, "GET", sp)
            has_csp = any(k.lower() == "content-security-policy" for k in sp_hdrs.keys())
            if not (sp_st == 200 and "YamOS Admin" in sp_body and has_csp):
                spa_ok = False
                spa_detail.append(f"{sp}:{sp_st}")
        bad_st, _, _ = http_req(http_port, "GET", "/admin/nonexistent")
        if bad_st != 404:
            spa_ok = False
            spa_detail.append(f"bad:{bad_st}")
        check("spa_routes_reload", spa_ok, ",".join(spa_detail) or "4x200+404")

        # YamDB Studio: SQLite CRUD + binary detection + fast db/status + security block
        t_ds0 = time.perf_counter()
        st_ds, _, ds_raw = http_req(http_port, "GET", "/api/admin/db/status", cookie=cookie)
        ds_ms = (time.perf_counter() - t_ds0) * 1000.0
        ds_j = json.loads(ds_raw) if st_ds == 200 else {}
        check("db_studio_status_speed", st_ds == 200 and ds_ms < 2000.0, f"{ds_ms:.0f}ms")
        st_init, _, init_raw = http_req(http_port, "POST", "/api/admin/db/setup",
                                        {"action": "sqlite_create", "db": "/var/lib/sqlite/probe.db", "seed": "spid3rweb"},
                                        cookie=cookie, csrf=csrf)
        st_bin, _, bin_raw = http_req(http_port, "GET", "/api/admin/fs/read?path=/var/lib/sqlite/probe.db", cookie=cookie)
        check("binary_file_detection",
              st_bin == 200 and json.loads(bin_raw).get("is_binary") is True,
              f"status={st_bin}")
        st_tb, _, tb_raw = http_req(http_port, "GET",
                                    "/api/admin/db/tables?engine=sqlite&db=/var/lib/sqlite/probe.db",
                                    cookie=cookie)
        tb_names = [t.get("name") for t in json.loads(tb_raw).get("tables", [])] if st_tb == 200 else []
        st_ins, _, ins_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                      {"engine": "sqlite", "db": "/var/lib/sqlite/probe.db",
                                       "sql": "INSERT INTO tasks(title,done,priority) VALUES ('probe-task',0,2);"},
                                      cookie=cookie, csrf=csrf)
        st_br, _, br_raw = http_req(http_port, "GET",
                                    "/api/admin/db/browse?engine=sqlite&db=/var/lib/sqlite/probe.db&table=tasks",
                                    cookie=cookie)
        st_sqblk, _, _ = http_req(http_port, "GET",
                                  "/api/admin/db/tables?engine=sqlite&db=/etc/yamos/shadow",
                                  cookie=cookie)
        check("db_studio_sqlite_crud",
              st_ds == 200 and ds_j.get("probe", {}).get("sqlite_ok") is True and
              st_init == 200 and json.loads(init_raw).get("ok") is True and
              all(x in tb_names for x in ("tasks", "users", "migrations")) and
              st_ins == 200 and json.loads(ins_raw).get("changes") == 1 and
              st_br == 200 and "probe-task" in br_raw and
              st_sqblk == 403,
              f"tables={tb_names} ins={st_ins} br={st_br} blk={st_sqblk}")

        # YamDB Studio: YSBASE profile + live pg16d wire v3 query
        st_yp, _, _ = http_req(http_port, "POST", "/api/admin/db/setup",
                               {"action": "ysbase_profile", "host": "127.0.0.1", "port": 5432,
                                "user": "postgres", "database": "yamos"},
                               cookie=cookie, csrf=csrf)
        st_ps, _, _ = http_req(http_port, "POST", "/api/admin/db/setup",
                               {"action": "engine_start", "engine": "pg16d"},
                               cookie=cookie, csrf=csrf)
        pg_up = False
        for _ in range(12):
            time.sleep(0.5)
            _, _, p_raw = http_req(http_port, "GET", "/api/admin/db/status", cookie=cookie)
            if json.loads(p_raw).get("probe", {}).get("pg16", {}).get("up"):
                pg_up = True
                break
        st_pq, _, pq_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                    {"engine": "pg16", "sql": "SELECT version();"},
                                    cookie=cookie, csrf=csrf)
        st_yq, _, yq_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                    {"engine": "ysbase", "sql": "SELECT version();"},
                                    cookie=cookie, csrf=csrf)
        check("db_studio_pg16_and_ysbase",
              st_yp == 200 and st_ps == 200 and pg_up and
              st_pq == 200 and "PostgreSQL 16.4" in pq_raw and
              st_yq == 200 and "PostgreSQL 16.4" in yq_raw,
              f"yp={st_yp} ps={st_ps} pg_up={pg_up} pq={st_pq} yq={st_yq}")

        # Stop pg16d (verify immediate running=false) -> start mysqld -> test SHOW TABLES + multi-stmt SQL
        st_pst, _, _ = http_req(http_port, "POST", "/api/admin/db/setup",
                                {"action": "engine_stop", "engine": "pg16d"},
                                cookie=cookie, csrf=csrf)
        _, _, sv_after_stop = http_req(http_port, "GET", "/api/admin/services", cookie=cookie)
        pg_stopped_now = next((not s.get("running") for s in json.loads(sv_after_stop).get("services", []) if s.get("name") == "pg16d"), False)
        st_ms, _, _ = http_req(http_port, "POST", "/api/admin/db/setup",
                               {"action": "engine_start", "engine": "mysqld"},
                               cookie=cookie, csrf=csrf)
        my_up = False
        for _ in range(12):
            time.sleep(0.5)
            _, _, m_raw = http_req(http_port, "GET", "/api/admin/db/status", cookie=cookie)
            if json.loads(m_raw).get("probe", {}).get("mysql", {}).get("up"):
                my_up = True
                break
        st_mq1, _, mq1_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                      {"engine": "mysql", "sql": "CREATE TABLE mt_test(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT); INSERT INTO mt_test(v) VALUES ('mysql_ok'); SELECT v FROM mt_test;"},
                                      cookie=cookie, csrf=csrf)
        st_mq2, _, mq2_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                      {"engine": "mysql", "sql": "SHOW TABLES;"},
                                      cookie=cookie, csrf=csrf)
        check("db_studio_mysql_live",
              st_pst == 200 and pg_stopped_now and st_ms == 200 and my_up and
              st_mq1 == 200 and "mysql_ok" in mq1_raw and
              st_mq2 == 200 and "mt_test" in mq2_raw,
              f"pg_stop={pg_stopped_now} my_up={my_up} mq1={st_mq1} mq2={st_mq2}")

        # Spid3rWeb Apps Manager: install -> list -> read/edit .env -> reload -> stop/start -> delete
        st_ai, _, ai_raw = http_req(http_port, "POST", "/api/admin/apps/install",
                                    {"host": "demo.spid3r.local", "db_driver": "sqlite",
                                     "tls": "local", "waf": "on", "start_stack": False, "set_default": True},
                                    cookie=cookie, csrf=csrf)
        st_al, _, al_raw = http_req(http_port, "GET", "/api/admin/apps", cookie=cookie)
        sites = json.loads(al_raw).get("sites", []) if st_al == 200 else []
        demo_site = next((s for s in sites if s.get("host") == "demo.spid3r.local"), None)
        st_eg, _, eg_raw = http_req(http_port, "GET", "/api/admin/apps/env?host=demo.spid3r.local", cookie=cookie)
        env_txt = json.loads(eg_raw).get("content", "") if st_eg == 200 else ""
        st_ep, _, _ = http_req(http_port, "POST", "/api/admin/apps/env",
                               {"host": "demo.spid3r.local", "content": env_txt + "# probe-edited\n"},
                               cookie=cookie, csrf=csrf)
        st_eg2, _, eg2_raw = http_req(http_port, "GET", "/api/admin/apps/env?host=demo.spid3r.local", cookie=cookie)
        st_rl, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                               {"action": "reload"}, cookie=cookie, csrf=csrf)
        st_hl, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                               {"action": "health"}, cookie=cookie, csrf=csrf)
        st_sp, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                               {"action": "stop_stack"}, cookie=cookie, csrf=csrf)
        st_ad, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                               {"action": "delete", "host": "demo.spid3r.local"}, cookie=cookie, csrf=csrf)
        st_al2, _, al2_raw = http_req(http_port, "GET", "/api/admin/apps", cookie=cookie)
        still_there = any(s.get("host") == "demo.spid3r.local" for s in json.loads(al2_raw).get("sites", []))
        check("spid3rweb_apps_crud",
              st_ai == 200 and demo_site is not None and demo_site.get("has_env") and
              demo_site.get("has_spider_toml") and "APP_KEY=" in env_txt and
              st_ep == 200 and "# probe-edited" in json.loads(eg2_raw).get("content", "") and
              st_rl == 200 and st_hl == 200 and st_sp == 200 and st_ad == 200 and not still_there,
              f"ai={st_ai} found={demo_site is not None} ep={st_ep} rl={st_rl} hl={st_hl} sp={st_sp} ad={st_ad} gone={not still_there}")

        # Live Chrome-header Spid3rWeb browsing + Task API CRUD via YamWeb :8080
        st_li, _, _ = http_req(http_port, "POST", "/api/admin/apps/install",
                               {"host": "mysite.local", "db_driver": "sqlite",
                                "tls": "local", "waf": "on", "start_stack": True, "set_default": True},
                               cookie=cookie, csrf=csrf)
        web_ready = False
        chrome_hdrs = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "keep-alive",
        }
        st_root, h_root, b_root = 0, {}, b""
        for _ in range(30):
            time.sleep(0.5)
            try:
                st_h, _, b_h = http_raw(web_port, "GET", "/api/health", timeout=2.0)
                if st_h == 200 and b"sqlite3" in b_h:
                    web_ready = True
                    break
            except Exception:
                continue
        if web_ready:
            st_root, h_root, b_root = http_raw(web_port, "GET", "/", extra_headers=chrome_hdrs)
            html_root = gzip.decompress(b_root).decode("utf-8", "replace") if h_root.get("content-encoding") == "gzip" else b_root.decode("utf-8", "replace")
            st_site, h_site, b_site = http_raw(web_port, "GET", "/site/mysite.local/", extra_headers=chrome_hdrs)
            html_site = gzip.decompress(b_site).decode("utf-8", "replace") if h_site.get("content-encoding") == "gzip" else b_site.decode("utf-8", "replace")
            st_fav, _, _ = http_raw(web_port, "GET", "/favicon.ico", extra_headers=chrome_hdrs)
            st_wh, _, b_wh = http_raw(web_port, "GET", "/api/health")
            wh_j = json.loads(b_wh.decode("utf-8", "replace")) if st_wh == 200 else {}
            st_tc, _, _ = http_raw(web_port, "POST", "/api/tasks", {"title": "Admin Probe Task", "priority": 2})
            st_tl, _, b_tl = http_raw(web_port, "GET", "/api/tasks")
            tl_j = json.loads(b_tl.decode("utf-8", "replace")) if st_tl == 200 else {}
            tid = next((int(t.get("id", 0)) for t in tl_j.get("tasks", []) if t.get("title") == "Admin Probe Task"), 0)
            st_tg, _, _ = http_raw(web_port, "POST", "/api/tasks/toggle", {"id": tid}) if tid > 0 else (0, {}, b"")
            st_td, _, _ = http_raw(web_port, "POST", "/api/tasks/delete", {"id": tid}) if tid > 0 else (0, {}, b"")
            st_tx, _, b_tx = http_raw(web_port, "GET", "/api/tx")
            tx_j = json.loads(b_tx.decode("utf-8", "replace")) if st_tx == 200 else {}
            live_ok = (
                st_li == 200 and st_root == 200 and h_root.get("content-encoding") == "gzip" and
                "mysite.local" in html_root and "Spid3rWeb" in html_root and
                st_site == 200 and "mysite.local" in html_site and
                st_fav == 204 and st_wh == 200 and wh_j.get("sqlite3") is True and
                st_tc == 201 and st_tl == 200 and tid > 0 and
                st_tg == 200 and st_td == 200 and
                st_tx == 200 and int(tx_j.get("sqlite_rows", 0)) >= 1
            )
            live_det = f"root={st_root}/gz={h_root.get('content-encoding')} site={st_site} fav={st_fav} tc={st_tc} tid={tid} tg={st_tg} td={st_td} tx={st_tx}"
        else:
            live_ok = False
            live_det = f"li={st_li} web_ready=False"
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "stop_stack"}, cookie=cookie, csrf=csrf)
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "delete", "host": "mysite.local"}, cookie=cookie, csrf=csrf)
        check("spid3rweb_live_browser", live_ok, live_det)

        # Per-IP brute-force lockout (5 consecutive wrong passwords -> 6th returns 429)
        http_req(http_port, "POST", "/api/admin/logout", {}, cookie=cookie, csrf=csrf)
        statuses = []
        for _ in range(6):
            st_bf, _, _ = http_req(http_port, "POST", "/api/admin/login",
                                   {"user": "root", "password": "wrong_bf_password"})
            statuses.append(st_bf)
        check("bruteforce_lockout_429",
              statuses[:5] == [401, 401, 401, 401, 401] and statuses[5] == 429,
              f"statuses={statuses}")

        log_txt = ser.text()
        clean = ("PANIC" not in log_txt) and ("[LOCKDEP]" not in log_txt) and ("[EXC]" not in log_txt)
        check("kernel_log_clean", clean)

    finally:
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print(f"[ADMIN-PROBE] RESULT: {'PASS' if passed == total and total > 0 else 'FAIL'} {passed}/{total}")
    sys.exit(0 if passed == total and total > 0 else 1)


if __name__ == "__main__":
    main()
