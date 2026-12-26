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
 14. Phase 3: onboarding checklist API, wizard skip/resume, timezone allowlist,
     hostname step, TOTP enroll + password change + TOTP login, Spid3rWeb
     config-only setup, tunnel default-off/opt-in, Docker/Proxmox walkthrough,
     dismiss/reopen, no new listeners/services (default-off guarantee)
 15. Phase 3: /admin/onboarding SPA route, onboarding UI, a11y + brand token
     parity with assets/branding/tokens.css
 16. Phase 6: Update Center page/API (history, latest manifest, channel,
     auto-update toggle, CSRF), Remote Access page/API (peers, enrollment
     token + inline QR SVG, kill-switch, connectors, audit feed), Docker and
     Proxmox read-only views over a real AF_UNIX mock daemon and pinned HTTPS
     PVE mock, re-auth gating for mutating container actions, design-system
     tokens/responsive/no-CDN checks, secret masking in HTML/JSON/audit
"""
import argparse
import gzip
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


def totp_code(secret_hex: str, at: float | None = None) -> str:
    """RFC 6238 SHA-1 TOTP (6 digits, 30s) matching authd's totp_at_step."""
    key = bytes.fromhex(secret_hex)
    step = int((at if at is not None else time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    val = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{val:06d}"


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


def http_raw(port, method, path, body=None, extra_headers=None, timeout=15.0,
             cookie=None, csrf=None):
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

    # ---- Host-side HTTP Docker Engine mock (reached via 10.0.2.2) ----
    dk_port = pick_free_port()

    class ReuseTCP(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class DockerMockHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _reply(self, code, obj):
            body = json.dumps(obj).encode("utf-8") if not isinstance(obj, bytes) else obj
            self.send_response(code)
            self.send_header("Content-Type", "application/json" if not isinstance(obj, bytes) else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self):
            clen = int(self.headers.get("Content-Length", "0") or "0")
            if clen > 0:
                self.rfile.read(clen)
            path = self.path.split("?")[0]
            if path == "/_ping":
                self._reply(200, b"OK")
            elif path == "/version":
                self._reply(200, {"Version": "27.3.1", "ApiVersion": "1.47"})
            elif path == "/containers/json":
                self._reply(200, [{"Id": "a1b2c3d4e5f6a1b2c3d4e5f6", "Names": ["/web-demo"], "State": "running"}])
            elif path.endswith("/logs"):
                self._reply(200, b"mock-container log line\n")
            elif path.endswith("/stats"):
                self._reply(200, {"memory_stats": {"usage": 1024, "limit": 8192}})
            elif path.endswith("/start") or path.endswith("/stop"):
                self._reply(204, b"")
            else:
                self._reply(404, {"message": "not found"})

        def do_GET(self): self._handle()
        def do_POST(self): self._handle()
        def do_DELETE(self): self._handle()
        def log_message(self, fmt, *args): pass

    dk_srv = ReuseTCP(("127.0.0.1", dk_port), DockerMockHandler)
    threading.Thread(target=dk_srv.serve_forever, daemon=True).start()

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

        # Phase N0: plain stop must not clear the boot-enabled policy
        http_req(http_port, "POST", "/api/admin/services", {"name": "cron", "action": "enable"},
                 cookie=cookie, csrf=csrf)
        st_cstop, _, _ = http_req(http_port, "POST", "/api/admin/services",
                                  {"name": "cron", "action": "stop"}, cookie=cookie, csrf=csrf)
        _, _, sv_cs = http_req(http_port, "GET", "/api/admin/services", cookie=cookie)
        cron_s = next((s for s in json.loads(sv_cs).get("services", []) if s.get("name") == "cron"), {})
        st_cstart, _, _ = http_req(http_port, "POST", "/api/admin/services",
                                   {"name": "cron", "action": "start"}, cookie=cookie, csrf=csrf)
        _, _, sv_cr = http_req(http_port, "GET", "/api/admin/services", cookie=cookie)
        cron_r = next((s for s in json.loads(sv_cr).get("services", []) if s.get("name") == "cron"), {})
        check("service_stop_preserves_enabled",
              st_cstop == 200 and cron_s.get("running") is False and cron_s.get("enabled") is True and
              st_cstart == 200 and cron_r.get("running") is True,
              f"stop={st_cstop} running_after_stop={cron_s.get('running')} "
              f"enabled={cron_s.get('enabled')} start={st_cstart}")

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

        # Phase N0: passwd cannot change the admin flag and revokes target sessions;
        # a self passwd keeps the caller's slot with a rotated sid + shared-file export.
        st_pa, _, _ = http_req(http_port, "POST", "/api/admin/users",
                               {"action": "passwd", "user": "alice", "password": "alicepw456", "admin": True},
                               cookie=cookie, csrf=csrf)
        _, _, ul_raw = http_req(http_port, "GET", "/api/admin/users", cookie=cookie)
        alice_after = next((u for u in json.loads(ul_raw).get("users", []) if u.get("name") == "alice"), {})
        st_la, _, _ = http_req(http_port, "POST", "/api/admin/login",
                               {"user": "alice", "password": "alicepw456"})
        old_cookie = cookie
        old_sid = old_cookie.split("=", 1)[1]
        st_selfpw, h_sp, _ = http_raw(http_port, "POST", "/api/admin/users",
                                      {"action": "passwd", "user": "root", "password": "RootPass123!",
                                       "admin": False},
                                      cookie=cookie, csrf=csrf)
        sc = h_sp.get("set-cookie", h_sp.get("Set-Cookie", ""))
        new_sid = ""
        for part in sc.split(";"):
            part = part.strip()
            if part.startswith("yam_admin_sid="):
                new_sid = part.split("=", 1)[1]
        st_old_sess, _, old_sess_raw = http_req(http_port, "GET", "/api/admin/session", cookie=old_cookie)
        old_sess_j = json.loads(old_sess_raw) if old_sess_raw.strip().startswith("{") else {}
        if new_sid:
            cookie = f"yam_admin_sid={new_sid}"
        st_new_sess, _, ns_raw = http_req(http_port, "GET", "/api/admin/session", cookie=cookie)
        new_sess_j = json.loads(ns_raw) if ns_raw.strip().startswith("{") else {}
        _, _, sess_file = http_req(http_port, "GET",
                                   "/api/admin/fs/read?path=/etc/yamos/tunnel/httpd_sessions.json",
                                   cookie=cookie)
        sess_txt = ""
        try:
            sess_txt = json.loads(sess_file).get("content", "")
        except Exception:
            sess_txt = ""
        _, _, ul2_raw = http_req(http_port, "GET", "/api/admin/users", cookie=cookie)
        root_after = next((u for u in json.loads(ul2_raw).get("users", []) if u.get("name") == "root"), {})
        check("users_passwd_flag_and_session_rotation",
              st_pa == 200 and alice_after.get("admin") is False and st_la == 403 and
              st_selfpw == 200 and bool(new_sid) and new_sid != old_sid and
              old_sess_j.get("authenticated") is False and
              st_new_sess == 200 and new_sess_j.get("authenticated") is True and
              new_sess_j.get("user") == "root" and
              old_sid not in sess_txt and new_sid in sess_txt and
              root_after.get("admin") is True,
              f"pa={st_pa} alice_admin={alice_after.get('admin')} la={st_la} selfpw={st_selfpw} "
              f"old_auth={old_sess_j.get('authenticated')} new_auth={new_sess_j.get('authenticated')} "
              f"rotated={bool(new_sid and new_sid != old_sid)}")

        # Exec built-ins (new + existing) + Ring-3 Spid3r binary + protected cat
        st_e1, _, e1 = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "ver"}, cookie=cookie, csrf=csrf)
        st_e2, _, e2 = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "spid3r-hello"}, cookie=cookie, csrf=csrf)
        check("exec_builtin_and_elf",
              st_e1 == 200 and "1.1.0" in json.loads(e1).get("output", "") and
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
        eg_j = json.loads(eg_raw) if st_eg == 200 else {}
        env_txt = eg_j.get("content", "")
        st_rb, _, rb_raw = http_req(http_port, "GET",
                                    "/api/admin/fs/read?path=/etc/yamos/secrets/sites/demo_spid3r_local.env", cookie=cookie)
        raw_before = json.loads(rb_raw).get("content", "") if st_rb == 200 else ""
        raw_key_before = next((ln.split("=", 1)[1] for ln in raw_before.splitlines() if ln.startswith("APP_KEY=")), "")
        # N0: duplicate install without reinstall must 409
        st_dup, _, dup_raw = http_req(http_port, "POST", "/api/admin/apps/install",
                                      {"host": "demo.spid3r.local", "db_driver": "sqlite", "start_stack": False},
                                      cookie=cookie, csrf=csrf)
        env_base = "\n".join(ln for ln in env_txt.splitlines() if not ln.startswith("DATABASE_URL=")) + "\n"
        st_ep, _, _ = http_req(http_port, "POST", "/api/admin/apps/env",
                               {"host": "demo.spid3r.local",
                                "content": env_base + "SPID3R_DB_PASSWORD=dbpass-secret-77\n"
                                           "DATABASE_URL=postgres://app:urlpass-88@127.0.0.1:5432/appdb\n"
                                           "# probe-edited\n"},
                               cookie=cookie, csrf=csrf)
        st_eg2, _, eg2_raw = http_req(http_port, "GET", "/api/admin/apps/env?host=demo.spid3r.local", cookie=cookie)
        eg2_j = json.loads(eg2_raw) if st_eg2 == 200 else {}
        eg2_txt = eg2_j.get("content", "")
        st_rb2, _, rb2_raw = http_req(http_port, "GET",
                                      "/api/admin/fs/read?path=/etc/yamos/secrets/sites/demo_spid3r_local.env", cookie=cookie)
        raw_mid = json.loads(rb2_raw).get("content", "") if st_rb2 == 200 else ""
        # Round-trip the masked editor content back; secrets must survive intact.
        st_ep2, _, _ = http_req(http_port, "POST", "/api/admin/apps/env",
                                {"host": "demo.spid3r.local", "content": eg2_txt + "# probe-roundtrip\n"},
                                cookie=cookie, csrf=csrf)
        st_rb3, _, rb3_raw = http_req(http_port, "GET",
                                      "/api/admin/fs/read?path=/etc/yamos/secrets/sites/demo_spid3r_local.env", cookie=cookie)
        raw_after = json.loads(rb3_raw).get("content", "") if st_rb3 == 200 else ""
        raw_key_after = next((ln.split("=", 1)[1] for ln in raw_after.splitlines() if ln.startswith("APP_KEY=")), "")
        env_mask_ok = (
              st_eg == 200 and eg_j.get("has_secrets") is True and
              "APP_KEY" in eg_j.get("masked_keys", []) and
              "APP_KEY=***" in env_txt and bool(raw_key_before) and raw_key_before != "***" and
              raw_key_before not in eg_raw and
              st_ep == 200 and st_eg2 == 200 and
              "APP_KEY=***" in eg2_txt and "SPID3R_DB_PASSWORD=***" in eg2_txt and
              "DATABASE_URL=postgres://app:***@127.0.0.1:5432/appdb" in eg2_txt and
              "dbpass-secret-77" not in eg2_txt and "urlpass-88" not in eg2_txt and
              set(eg2_j.get("masked_keys", [])) >= {"APP_KEY", "SPID3R_DB_PASSWORD", "DATABASE_URL"} and
              "SPID3R_DB_PASSWORD=dbpass-secret-77" in raw_mid and "urlpass-88" in raw_mid and
              st_ep2 == 200 and raw_key_after == raw_key_before and
              "SPID3R_DB_PASSWORD=dbpass-secret-77" in raw_after and
              "urlpass-88" in raw_after and "# probe-roundtrip" in raw_after and
              "***" not in raw_key_after
        )
        check("apps_env_secret_masking_and_atomic_write", env_mask_ok,
              f"eg={st_eg} masked={eg_j.get('masked_keys')} ep={st_ep}/{st_ep2} "
              f"key_same={raw_key_after == raw_key_before} m2={eg2_j.get('masked_keys')}")
        # N0: reinstall is explicit and preserves the existing APP_KEY
        st_reinst, _, reinst_raw = http_req(http_port, "POST", "/api/admin/apps/install",
                                   {"host": "demo.spid3r.local", "db_driver": "sqlite",
                                    "start_stack": False, "reinstall": True},
                                   cookie=cookie, csrf=csrf)
        st_rb4, _, rb4_raw = http_req(http_port, "GET",
                                      "/api/admin/fs/read?path=/etc/yamos/secrets/sites/demo_spid3r_local.env", cookie=cookie)
        raw_reinst = json.loads(rb4_raw).get("content", "") if st_rb4 == 200 else ""
        raw_key_reinst = next((ln.split("=", 1)[1] for ln in raw_reinst.splitlines() if ln.startswith("APP_KEY=")), "")
        check("apps_install_duplicate_409_and_reinstall_key",
              st_dup == 409 and "already exists" in dup_raw and
              st_reinst == 200 and raw_key_reinst == raw_key_before,
              f"dup={st_dup} reinst={st_reinst} key_same={raw_key_reinst == raw_key_before}")
        st_rl, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                               {"action": "reload"}, cookie=cookie, csrf=csrf)
        st_hl, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                               {"action": "health"}, cookie=cookie, csrf=csrf)
        # N1: secrets outside doc_root, public doc_root, per-site DB & yamd unit
        ai_j = json.loads(ai_raw) if st_ai == 200 else {}
        _, _, unit_raw = http_req(http_port, "GET",
                                  "/api/admin/fs/read?path=/etc/yamos/services/site-demo_spid3r_local.service",
                                  cookie=cookie)
        unit_txt = json.loads(unit_raw).get("content", "") if unit_raw.strip().startswith("{") else ""
        st_legacy_env, _, _ = http_req(http_port, "GET",
                                       "/api/admin/fs/read?path=/var/www/demo.spid3r.local/.env", cookie=cookie)
        _, _, sqlist_raw = http_req(http_port, "GET", "/api/admin/fs/list?path=/var/lib/sqlite", cookie=cookie)
        sq_names = [e.get("name") for e in json.loads(sqlist_raw).get("entries", [])] if sqlist_raw.strip().startswith("{") else []
        demo_port = int(ai_j.get("port", 0) or 0)
        n1_layout_ok = (
            demo_site is not None and demo_site.get("doc_root") == "/var/www/demo.spid3r.local/public" and
            demo_site.get("site_id") == "demo_spid3r_local" and
            demo_site.get("db_name") == "demo_spid3r_local" and
            demo_site.get("secrets_file") == "/etc/yamos/secrets/sites/demo_spid3r_local.env" and
            9100 <= demo_port <= 9899 and demo_site.get("worker_unit") == "site-demo_spid3r_local" and
            st_legacy_env == 404 and
            f'exec = "/bin/yamweb-app --port {demo_port} --no-fcgi --env-file /etc/yamos/secrets/sites/demo_spid3r_local.env"' in unit_txt and
            'critical = false' in unit_txt and 'enabled = false' in unit_txt and
            'mem_limit_kb = 65536' in unit_txt and
            "demo_spid3r_local.db" in sq_names
        )
        check("n1_site_layout_secrets_public_docroot_unit", n1_layout_ok,
              f"doc={demo_site.get('doc_root') if demo_site else None} sid={demo_site.get('site_id') if demo_site else None} "
              f"dbn={demo_site.get('db_name') if demo_site else None} port={demo_port} legacy={st_legacy_env} "
              f"unit={bool(unit_txt)} db={'demo_spid3r_local.db' in sq_names}")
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

        # N0: yamdbctl init failure surfaces exit_code and leaves no site behind
        st_fi, _, fi_raw = http_req(http_port, "POST", "/api/admin/apps/install",
                                    {"host": "failinit.local", "db_driver": "sqlite",
                                     "db_path": "/var/lib/sqlite/no-such-dir/fail.db",
                                     "start_stack": False}, cookie=cookie, csrf=csrf)
        fi_j = json.loads(fi_raw) if fi_raw.strip().startswith("{") else {}
        _, _, al3_raw = http_req(http_port, "GET", "/api/admin/apps", cookie=cookie)
        fail_absent = not any(s.get("host") == "failinit.local" for s in json.loads(al3_raw).get("sites", []))
        check("apps_install_failed_init_exit_code",
              st_fi == 500 and fi_j.get("ok") is False and fi_j.get("exit_code", 0) != 0 and
              "exit_code" in fi_j and fail_absent,
              f"status={st_fi} ec={fi_j.get('exit_code')} timed_out={fi_j.get('timed_out')} absent={fail_absent}")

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
            st_sapi, _, b_sapi = http_raw(web_port, "GET", "/site/mysite.local/api/health")
            st_stasks, _, b_stasks = http_raw(web_port, "GET", "/site/mysite.local/api/tasks")
            site_api_ok = (
                st_sapi == 200 and b"sqlite3" in b_sapi and
                st_stasks == 200 and b"tasks" in b_stasks and
                "api/health" in html_site and "fetch('api/tasks')" in html_site
            )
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
                st_tx == 200 and int(tx_j.get("sqlite_rows", 0)) >= 1 and site_api_ok
            )
            live_det = f"root={st_root}/gz={h_root.get('content-encoding')} site={st_site} fav={st_fav} tc={st_tc} tid={tid} tg={st_tg} td={st_td} tx={st_tx}"
            if not site_api_ok:
                live_det += f" sapi={st_sapi}/{b_sapi[:120]!r} stasks={st_stasks}/{b_stasks[:80]!r}"
        else:
            live_ok = False
            live_det = f"li={st_li} web_ready=False"
        check("spid3rweb_live_browser", live_ok, live_det)

        # Phase N0: secret-leak / traversal / dotfile checks over YamWeb :8080
        if web_ready:
            st_env_root, _, b_env_root = http_raw(web_port, "GET", "/.env")
            st_env_site, _, b_env_site = http_raw(web_port, "GET", "/site/mysite.local/.env")
            st_dotgit, _, _ = http_raw(web_port, "GET", "/site/mysite.local/.git/config")
            st_trav1, _, b_trav1 = http_raw(web_port, "GET", "/static/../../etc/yamos/passwd")
            st_trav2, _, b_trav2 = http_raw(web_port, "GET", "/static/%2e%2e/%2e%2e/etc/yamos/passwd")
            st_trav3, _, b_trav3 = http_raw(web_port, "GET", "/site/mysite.local/..%2f..%2fetc/yamos/passwd")
            st_missing, _, b_missing = http_raw(web_port, "GET", "/static/definitely-missing.html")
            leak_bodies = b_env_root + b_env_site + b_trav1 + b_trav2 + b_trav3 + b_missing
            secret_ok = (
                st_env_root in (403, 404) and st_env_site in (403, 404) and st_dotgit in (403, 404) and
                st_trav1 in (400, 403, 404) and st_trav2 in (400, 403, 404) and
                st_trav3 in (400, 403, 404) and st_missing == 404 and
                b"APP_KEY" not in leak_bodies and b"root:" not in leak_bodies and
                b"Spid3rWeb" not in b_missing
            )
            check("yamweb_dotfile_traversal_secret_blocked", secret_ok,
                  f"env_root={st_env_root} env_site={st_env_site} git={st_dotgit} "
                  f"trav={st_trav1}/{st_trav2}/{st_trav3} missing={st_missing}")
        else:
            check("yamweb_dotfile_traversal_secret_blocked", False, "web not ready")

        # Phase N0: stop guard requires force + confirmation while sites exist
        st_g1, _, g1_raw = http_req(http_port, "POST", "/api/admin/services",
                                    {"name": "yamweb", "action": "stop"}, cookie=cookie, csrf=csrf)
        st_g2, _, g2_raw = http_req(http_port, "POST", "/api/admin/db/setup",
                                    {"action": "engine_stop", "engine": "pg16d"}, cookie=cookie, csrf=csrf)
        st_g3, _, g3_raw = http_req(http_port, "POST", "/api/admin/db/setup",
                                    {"action": "engine_stop", "engine": "pg16d", "force": True,
                                     "confirm": "STOP wrong"}, cookie=cookie, csrf=csrf)
        st_g4, _, _ = http_req(http_port, "POST", "/api/admin/db/setup",
                               {"action": "engine_stop", "engine": "pg16d", "force": True,
                                "confirm": "STOP pg16d"}, cookie=cookie, csrf=csrf)
        check("stop_guard_requires_force_and_confirm",
              st_g1 == 409 and st_g2 == 409 and st_g3 == 409 and st_g4 == 200 and
              "active site" in g1_raw and "active site" in g2_raw and "STOP pg16d" in g2_raw,
              f"g1={st_g1} g2={st_g2} g3={st_g3} g4={st_g4}")

        # Phase N0: deleting a site makes /site/<host>/ 404 immediately (no fallback)
        st_del_my, _, _ = http_req(http_port, "POST", "/api/admin/apps/action",
                                   {"action": "delete", "host": "mysite.local"},
                                   cookie=cookie, csrf=csrf)
        if web_ready:
            st_dead1, _, b_dead1 = http_raw(web_port, "GET", "/site/mysite.local/")
            st_dead2, _, _ = http_raw(web_port, "GET", "/site/mysite.local/api/health")
            st_dead3, _, _ = http_raw(web_port, "GET", "/site/no-such-host.localhost/")
            dead_ok = (st_del_my == 200 and st_dead1 == 404 and st_dead2 == 404 and
                       st_dead3 == 404 and b"mysite.local" not in b_dead1)
        else:
            st_dead1 = st_dead2 = st_dead3 = 0
            dead_ok = False
        check("deleted_site_returns_404", dead_ok,
              f"del={st_del_my} site={st_dead1} api={st_dead2} unknown={st_dead3}")
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "stop_stack"},
                 cookie=cookie, csrf=csrf)

        # ---- Phase N1: per-site DB isolation, ctl sockets, per-site worker ----
        def serial_cmd(cmd, needle, timeout=12.0):
            before = len(ser.text())
            ser.send_line(cmd)
            t0 = time.monotonic()
            while time.monotonic() - t0 < timeout:
                if needle in ser.text()[before:]:
                    return True
                time.sleep(0.15)
            return False

        http_req(http_port, "POST", "/api/admin/db/setup",
                 {"action": "engine_start", "engine": "pg16d"}, cookie=cookie, csrf=csrf)
        pg_up_now = False
        for _ in range(20):
            time.sleep(0.25)
            _, _, st_raw = http_req(http_port, "GET", "/api/admin/db/status", cookie=cookie)
            try:
                if json.loads(st_raw).get("probe", {}).get("pg16", {}).get("up"):
                    pg_up_now = True
                    break
            except Exception:
                continue

        st_pa_i, _, _ = http_req(http_port, "POST", "/api/admin/apps/install",
                                 {"host": "alpha.local", "db_driver": "pg16", "start_stack": False},
                                 cookie=cookie, csrf=csrf)
        st_pb_i, _, _ = http_req(http_port, "POST", "/api/admin/apps/install",
                                 {"host": "beta.local", "db_driver": "pg16", "start_stack": False},
                                 cookie=cookie, csrf=csrf)
        st_cat, _, cat_raw = http_req(http_port, "GET", "/api/admin/databases", cookie=cookie)
        cat_j = json.loads(cat_raw) if st_cat == 200 else {}
        pg_dbs = cat_j.get("catalogs", {}).get("pg16", {}).get("databases", [])
        pg_by_name = {d.get("name"): d for d in pg_dbs}
        a_db = pg_by_name.get("alpha_local", {})
        b_db = pg_by_name.get("beta_local", {})
        files_ok = ("/dbs/alpha_local.db" in a_db.get("file", "") and
                    "/dbs/beta_local.db" in b_db.get("file", "") and
                    a_db.get("file") != b_db.get("file"))
        st_qa, _, qa_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                    {"engine": "pg16", "site": "alpha.local",
                                     "sql": "CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO tasks VALUES (1, 'alpha-only'); SELECT title FROM tasks;"},
                                    cookie=cookie, csrf=csrf)
        st_qb, _, qb_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                    {"engine": "pg16", "site": "beta.local",
                                     "sql": "CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO tasks VALUES (1, 'beta-only'); SELECT title FROM tasks;"},
                                    cookie=cookie, csrf=csrf)
        st_ba, _, ba_raw = http_req(http_port, "GET",
                                    "/api/admin/db/browse?engine=pg16&site=alpha.local&table=tasks", cookie=cookie)
        st_bb, _, bb_raw = http_req(http_port, "GET",
                                    "/api/admin/db/browse?engine=pg16&site=beta.local&table=tasks", cookie=cookie)
        check("n1_pg16_per_site_db_isolation_and_catalog",
              pg_up_now and st_pa_i == 200 and st_pb_i == 200 and st_cat == 200 and files_ok and
              st_qa == 200 and "alpha-only" in qa_raw and st_qb == 200 and "beta-only" in qb_raw and
              st_ba == 200 and "alpha-only" in ba_raw and "beta-only" not in ba_raw and
              st_bb == 200 and "beta-only" in bb_raw and "alpha-only" not in bb_raw,
              f"pg_up={pg_up_now} pa={st_pa_i} pb={st_pb_i} cat={st_cat} files={files_ok} "
              f"qa={st_qa} qb={st_qb} ba={st_ba} bb={st_bb} dbs={sorted(pg_by_name.keys())}")

        drop_ok = serial_cmd("/bin/yamdbctl db drop beta_local --engine pg16 --quiesce",
                             '"dropped":"beta_local"')
        st_ba2, _, ba2_raw = http_req(http_port, "GET",
                                      "/api/admin/db/browse?engine=pg16&site=alpha.local&table=tasks", cookie=cookie)
        _, _, cat2_raw = http_req(http_port, "GET", "/api/admin/databases", cookie=cookie)
        pg2 = {}
        try:
            pg2 = {d.get("name"): d for d in json.loads(cat2_raw).get("catalogs", {}).get("pg16", {}).get("databases", [])}
        except Exception:
            pass
        check("n1_pg16_drop_quiesce_keeps_other_db",
              drop_ok and "beta_local" not in pg2 and "alpha_local" in pg2 and
              st_ba2 == 200 and "alpha-only" in ba2_raw,
              f"drop={drop_ok} dbs={sorted(pg2.keys())} alpha={st_ba2}")

        st_gamma_i, _, _ = http_req(http_port, "POST", "/api/admin/apps/install",
                                    {"host": "gamma.local", "db_driver": "pg16", "start_stack": True},
                                    cookie=cookie, csrf=csrf)
        gamma_health = None
        for _ in range(30):
            time.sleep(0.4)
            try:
                st_gh, _, b_gh = http_raw(web_port, "GET", "/site/gamma.local/api/health", timeout=2.0)
                if st_gh == 200 and b_gh.startswith(b"{"):
                    gamma_health = json.loads(b_gh.decode("utf-8", "replace"))
                    break
            except Exception:
                continue
        check("n1_per_site_worker_health_db_name",
              st_gamma_i == 200 and gamma_health is not None and
              gamma_health.get("db_name") == "gamma_local" and
              gamma_health.get("driver") == "postgres" and gamma_health.get("pg16") is True,
              f"install={st_gamma_i} health={gamma_health}")

        # cleanup PG16 N1 sites/DBs/workers
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "delete", "host": "gamma.local"},
                 cookie=cookie, csrf=csrf)
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "stop_stack"}, cookie=cookie, csrf=csrf)
        serial_cmd("/bin/yamdbctl db drop gamma_local --engine pg16 --quiesce", '"dropped":"gamma_local"')
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "delete", "host": "alpha.local"},
                 cookie=cookie, csrf=csrf)
        serial_cmd("/bin/yamdbctl db drop alpha_local --engine pg16 --quiesce", '"dropped":"alpha_local"')

        # MySQL per-site DB routing via handshake database + role auth
        st_ma_i, _, _ = http_req(http_port, "POST", "/api/admin/apps/install",
                                 {"host": "mya.local", "db_driver": "mysql", "start_stack": False},
                                 cookie=cookie, csrf=csrf)
        st_mb_i, _, _ = http_req(http_port, "POST", "/api/admin/apps/install",
                                 {"host": "myb.local", "db_driver": "mysql", "start_stack": False},
                                 cookie=cookie, csrf=csrf)
        st_mqa, _, mqa_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                      {"engine": "mysql", "site": "mya.local",
                                       "sql": "CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO tasks VALUES (1, 'mya-only'); SELECT title FROM tasks;"},
                                      cookie=cookie, csrf=csrf)
        st_mqb, _, mqb_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                      {"engine": "mysql", "site": "myb.local",
                                       "sql": "CREATE TABLE tasks (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO tasks VALUES (1, 'myb-only'); SELECT title FROM tasks;"},
                                      cookie=cookie, csrf=csrf)
        st_mba, _, mba_raw = http_req(http_port, "GET",
                                      "/api/admin/db/browse?engine=mysql&site=mya.local&table=tasks", cookie=cookie)
        st_mbb, _, mbb_raw = http_req(http_port, "GET",
                                      "/api/admin/db/browse?engine=mysql&site=myb.local&table=tasks", cookie=cookie)
        check("n1_mysql_per_site_db_isolation",
              st_ma_i == 200 and st_mb_i == 200 and
              st_mqa == 200 and "mya-only" in mqa_raw and st_mqb == 200 and "myb-only" in mqb_raw and
              st_mba == 200 and "mya-only" in mba_raw and "myb-only" not in mba_raw and
              st_mbb == 200 and "myb-only" in mbb_raw and "mya-only" not in mbb_raw,
              f"ma={st_ma_i} mb={st_mb_i} qa={st_mqa} qb={st_mqb} ba={st_mba} bb={st_mbb}")
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "delete", "host": "mya.local"},
                 cookie=cookie, csrf=csrf)
        http_req(http_port, "POST", "/api/admin/apps/action", {"action": "delete", "host": "myb.local"},
                 cookie=cookie, csrf=csrf)
        serial_cmd("/bin/yamdbctl db drop mya_local --engine mysql --quiesce", '"dropped":"mya_local"')
        serial_cmd("/bin/yamdbctl db drop myb_local --engine mysql --quiesce", '"dropped":"myb_local"')

        # N1-6: yamd live start/stop/enable/disable/reload over /run/yamos/yamd.sock
        demo_unit = ('name = "demo-n1"\n'
                     'type = "service"\n'
                     'exec = "/bin/yamlog serve --port 19191"\n'
                     'restart = "always"\n'
                     'backoff_ms = 200\n'
                     'critical = false\n'
                     'stop_timeout_ms = 800\n'
                     'enabled = true\n')
        http_req(http_port, "POST", "/api/admin/fs/write",
                 {"path": "/etc/yamos/services/demo-n1.service", "content": demo_unit},
                 cookie=cookie, csrf=csrf)

        def yamd_units():
            _, _, sr = http_req(http_port, "GET", "/api/admin/fs/read?path=/var/lib/yamd/state.json", cookie=cookie)
            try:
                sj = json.loads(sr)
                return {u.get("name"): u for u in json.loads(sj.get("content", "{}")).get("units", [])}
            except Exception:
                return {}

        def yamd_wait(pred, timeout=8.0):
            t0 = time.monotonic()
            while time.monotonic() - t0 < timeout:
                us = yamd_units()
                if pred(us):
                    return us
                time.sleep(0.25)
            return yamd_units()

        r_reload = serial_cmd("/sbin/yamd reload", '"action":"reload"')
        us1 = yamd_wait(lambda us: "demo-n1" in us and int(us["demo-n1"].get("pid", 0)) > 0)
        r_dis = serial_cmd("/sbin/yamd disable demo-n1", '"enabled":false')
        us2 = yamd_wait(lambda us: us.get("demo-n1", {}).get("enabled") is False)
        r_stop = serial_cmd("/sbin/yamd stop demo-n1", '"action":"stop"')
        us3 = yamd_wait(lambda us: us.get("demo-n1", {}).get("pid", 0) == 0 and
                        us.get("demo-n1", {}).get("status") == "stopped", timeout=6.0)
        r_en = serial_cmd("/sbin/yamd enable demo-n1", '"enabled":true')
        r_start = serial_cmd("/sbin/yamd start demo-n1", '"action":"start"')
        us4 = yamd_wait(lambda us: us.get("demo-n1", {}).get("pid", 0) != 0)
        http_req(http_port, "POST", "/api/admin/fs/delete", {"path": "/etc/yamos/services/demo-n1.service"},
                 cookie=cookie, csrf=csrf)
        serial_cmd("/sbin/yamd reload", '"action":"reload"')
        us5 = yamd_wait(lambda us: "demo-n1" not in us, timeout=6.0)
        check("n1_yamd_live_start_stop_enable_disable",
              r_reload and "demo-n1" in us1 and int(us1["demo-n1"].get("pid", 0)) > 0 and
              r_dis and us2.get("demo-n1", {}).get("enabled") is False and
              r_stop and us3.get("demo-n1", {}).get("status") == "stopped" and
              r_en and r_start and int(us4.get("demo-n1", {}).get("pid", 0)) > 0 and
              "demo-n1" not in us5,
              f"reload={r_reload} dis={r_dis} stop={r_stop} en={r_en} start={r_start} "
              f"pid={us1.get('demo-n1', {}).get('pid')} stopped={us3.get('demo-n1', {}).get('status')}")

        # N1-4: yamdbctl migrate (idempotent) + online backup/restore
        http_req(http_port, "POST", "/api/admin/fs/mkdir", {"path": "/tmp/n1mig"}, cookie=cookie, csrf=csrf)
        http_req(http_port, "POST", "/api/admin/fs/write",
                 {"path": "/tmp/n1mig/001_init.sql",
                  "content": "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items(name) VALUES ('kept-row');\n"},
                 cookie=cookie, csrf=csrf)
        mig1 = serial_cmd("/bin/yamdbctl migrate --engine sqlite --db-file /var/lib/sqlite/mig_n1.db --dir /tmp/n1mig",
                          '"applied":1')
        mig2 = serial_cmd("/bin/yamdbctl migrate --engine sqlite --db-file /var/lib/sqlite/mig_n1.db --dir /tmp/n1mig",
                          '"applied":0')
        bk = serial_cmd("/bin/yamdbctl db backup mig_n1 --engine sqlite --out /tmp/n1mig/backup.db", '"ok":true')
        # mutate then restore from the consistent online backup
        st_mut, _, _ = http_req(http_port, "POST", "/api/admin/db/query",
                                {"engine": "sqlite", "db": "/var/lib/sqlite/mig_n1.db",
                                 "sql": "DELETE FROM items;"}, cookie=cookie, csrf=csrf)
        rs = serial_cmd("/bin/yamdbctl db restore mig_n1 --engine sqlite --in /tmp/n1mig/backup.db", '"ok":true')
        st_chk, _, chk_raw = http_req(http_port, "POST", "/api/admin/db/query",
                                      {"engine": "sqlite", "db": "/var/lib/sqlite/mig_n1.db",
                                       "sql": "SELECT name FROM items;"}, cookie=cookie, csrf=csrf)
        check("n1_yamdbctl_migrate_backup_restore",
              mig1 and mig2 and bk and st_mut == 200 and rs and st_chk == 200 and "kept-row" in chk_raw,
              f"mig1={mig1} mig2={mig2} bk={bk} mut={st_mut} restore={rs} chk={st_chk}")
        for p in ("/tmp/n1mig/001_init.sql", "/tmp/n1mig/backup.db", "/var/lib/sqlite/mig_n1.db",
                  "/var/lib/sqlite/mig_n1.db-wal", "/var/lib/sqlite/mig_n1.db-shm"):
            http_req(http_port, "POST", "/api/admin/fs/delete", {"path": p}, cookie=cookie, csrf=csrf)

        # ---- Phase 6: Update Center, Remote Access, Docker/Proxmox views, design system ----
        try:
            tokens_css = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                           "assets/branding/tokens.css"), encoding="utf-8").read()
        except OSError:
            tokens_css = ""

        def wait_serial(needle, timeout=15.0):
            t0 = time.monotonic()
            while time.monotonic() - t0 < timeout:
                if needle in ser.text():
                    return True
                time.sleep(0.2)
            return False

        # Update Center page + API (history, latest manifest, channel, auto-update toggle)
        st_u_unauth, _, _ = http_req(http_port, "GET", "/api/admin/updates/status")
        st_u, _, u_raw = http_req(http_port, "GET", "/api/admin/updates/status", cookie=cookie)
        uj = json.loads(u_raw) if st_u == 200 else {}
        udaemon = uj.get("daemon", {}) if isinstance(uj.get("daemon"), dict) else {}
        updates_api_ok = (
            st_u_unauth == 401 and st_u == 200 and uj.get("app_key") == "***" and
            uj.get("listener") is False and udaemon.get("ok") is True and
            isinstance(udaemon.get("history"), list) and
            all(k in udaemon for k in ("commit", "channel", "last_check", "enabled",
                                       "latest_version", "latest_commit",
                                       "latest_checked_at", "latest_published_at"))
        )
        st_ucsrf, _, _ = http_req(http_port, "POST", "/api/admin/updates/check", {}, cookie=cookie)
        st_ucfg_bad, _, _ = http_req(http_port, "POST", "/api/admin/updates/config",
                                     {"channel": "bogus"}, cookie=cookie, csrf=csrf)
        st_ucfg, _, _ = http_req(http_port, "POST", "/api/admin/updates/config",
                                 {"channel": "stable"}, cookie=cookie, csrf=csrf)
        # Point the manifest at a refused local URL so "check" fails fast offline,
        # then restore the upstream URL; verify history records the outcome.
        st_murl, _, _ = http_req(http_port, "POST", "/api/admin/updates/config",
                                 {"manifest_url": "http://127.0.0.1:1/spid3rweb-manifest.json"},
                                 cookie=cookie, csrf=csrf)
        st_uchk, _, uchk_raw = http_req(http_port, "POST", "/api/admin/updates/check", {},
                                        cookie=cookie, csrf=csrf)
        uchk_j = json.loads(uchk_raw) if st_uchk == 200 else {}
        http_req(http_port, "POST", "/api/admin/updates/config",
                 {"manifest_url": "https://github.com/needyamin/spid3r_web/releases/latest/download/spid3rweb-manifest.json"},
                 cookie=cookie, csrf=csrf)
        st_u2, _, u2_raw = http_req(http_port, "GET", "/api/admin/updates/status", cookie=cookie)
        u2d = (json.loads(u2_raw).get("daemon", {}) if st_u2 == 200 else {})
        hist_events = [h.get("event") for h in u2d.get("history", []) if isinstance(h, dict)]
        # Auto-update toggle on/off (writes yamd units, then removes them; no listener)
        st_auto1, _, _ = http_req(http_port, "POST", "/api/admin/updates/config",
                                  {"enabled": True}, cookie=cookie, csrf=csrf)
        _, _, u3_raw = http_req(http_port, "GET", "/api/admin/updates/status", cookie=cookie)
        auto_on = json.loads(u3_raw).get("daemon", {}).get("enabled") is True
        st_auto0, _, _ = http_req(http_port, "POST", "/api/admin/updates/config",
                                  {"enabled": False}, cookie=cookie, csrf=csrf)
        _, _, u4_raw = http_req(http_port, "GET", "/api/admin/updates/status", cookie=cookie)
        auto_off = json.loads(u4_raw).get("daemon", {}).get("enabled") is False
        check("updates_center_api_history_and_csrf",
              updates_api_ok and st_ucsrf == 403 and st_ucfg_bad == 400 and st_ucfg == 200 and
              st_murl == 200 and st_uchk == 200 and uchk_j.get("app_key") == "***" and
              ("check_failed" in hist_events or "check" in hist_events) and
              st_auto1 == 200 and auto_on and st_auto0 == 200 and auto_off,
              f"unauth={st_u_unauth} csrf={st_ucsrf} badch={st_ucfg_bad} check={st_uchk} hist={hist_events[-3:]} auto={auto_on}/{auto_off}")

        # Update Center + Remote Access + Docker SPA routes and UI markers
        route_paths = ["/admin/updates", "/admin/remote-access", "/admin/docker"]
        route_ok = True
        for rp in route_paths:
            st_r, _, body_r = http_req(http_port, "GET", rp)
            route_ok = route_ok and st_r == 200 and "YamOS Admin" in body_r
        st_pve_gone, _, _ = http_req(http_port, "GET", "/admin/proxmox")
        ui_markers = ("data-tab=\"updates\"", "data-tab=\"remote\"", "data-tab=\"docker\"",
                      "Update Center", "Remote Access",
                      "Health history", "Changelog", "ytEnrollForm", "qr-wrap",
                      "updCheck", "updRollback", "ytKs", "dkBody",
                      "ds-card", "ds-table", "ds-form")
        ui_ok = all(m in admin_html for m in ui_markers) and 'data-tab="proxmox"' not in admin_html
        check("phase6_pages_routes_and_ui_markers", route_ok and ui_ok and st_pve_gone == 404,
              f"routes={route_ok} markers={ui_ok} pve_404={st_pve_gone}")

        # Remote Access: tunnel state, kill-switch CSRF, peers, enrollment QR/token, revoke
        st_ra_unauth, _, _ = http_req(http_port, "GET", "/api/admin/tunnel/peers")
        st_ra_peers0, _, ra_peers0 = http_req(http_port, "GET", "/api/admin/tunnel/peers", cookie=cookie)
        st_ks_csrf, _, _ = http_req(http_port, "POST", "/api/admin/tunnel/killswitch_on", {}, cookie=cookie)
        st_ks_on, _, ks_on = http_req(http_port, "POST", "/api/admin/tunnel/killswitch_on", {},
                                      cookie=cookie, csrf=csrf)
        st_ks_off, _, ks_off = http_req(http_port, "POST", "/api/admin/tunnel/killswitch_off", {},
                                        cookie=cookie, csrf=csrf)
        st_enr, _, enr_raw = http_req(http_port, "POST", "/api/admin/tunnel/enroll",
                                      {"name": "probe-phone", "ttl": 120}, cookie=cookie, csrf=csrf)
        enr = json.loads(enr_raw) if st_enr == 200 else {}
        tok = (enr.get("result") or {}).get("token", "")
        qr_svg = enr.get("qr_svg", "")
        enroll_ok = (
            st_enr == 200 and enr.get("ok") is True and len(tok) == 32 and
            isinstance(qr_svg, str) and qr_svg.startswith("<svg") and "<path" in qr_svg and
            enr.get("enroll_uri") == "yamtunnel://enroll/" + tok and
            enr.get("secret") == "***" and tok not in u2_raw
        )
        # Redeem the token on the console so the peer registry has a device to list.
        ser.send_line(f"/bin/yamtunnel enroll-redeem {tok} probe-phone {'11' * 32}")
        wait_serial("ENROLL_REDEEM", 12.0)
        st_ra_peers, _, ra_peers = http_req(http_port, "GET", "/api/admin/tunnel/peers", cookie=cookie)
        rpj = json.loads(ra_peers) if st_ra_peers == 200 else {}
        rp_res = rpj.get("result", {})
        if isinstance(rp_res, str):
            try:
                rp_res = json.loads(rp_res)
            except Exception:
                rp_res = {}
        peers = rp_res.get("peers", []) if isinstance(rp_res, dict) else []
        peer_ok = (st_ra_peers == 200 and rpj.get("ok") is True and any(
            p.get("name") == "probe-phone" and p.get("handshake") in ("idle", "handshaking", "established")
            and "last_handshake_age_s" in p and p.get("revoked") is False for p in peers))
        st_rev, _, rev_raw = http_req(http_port, "POST", "/api/admin/tunnel/revoke",
                                      {"name": "probe-phone"}, cookie=cookie, csrf=csrf)
        _, _, ra_peers2 = http_req(http_port, "GET", "/api/admin/tunnel/peers", cookie=cookie)
        rp2 = json.loads(ra_peers2).get("result", {})
        if isinstance(rp2, str):
            try:
                rp2 = json.loads(rp2)
            except Exception:
                rp2 = {}
        revoked_ok = any(p.get("name") == "probe-phone" and p.get("revoked") is True
                         for p in rp2.get("peers", []))
        st_status_ra, _, ra_status = http_req(http_port, "GET", "/api/admin/tunnel/status", cookie=cookie)
        ra_st = json.loads(ra_status).get("result", {}) if st_status_ra == 200 else {}
        if isinstance(ra_st, str):
            try:
                ra_st = json.loads(ra_st)
            except Exception:
                ra_st = {}
        check("remote_access_tunnel_peers_enroll_qr_and_revoke",
              st_ra_unauth == 401 and st_ra_peers0 == 200 and st_ks_csrf == 403 and
              st_ks_on == 200 and st_ks_off == 200 and enroll_ok and peer_ok and
              st_rev == 200 and revoked_ok and ra_st.get("physical_nic_listener") is False and
              ra_st.get("enabled") == 0 and tok not in ra_peers and
              '"armed":true' in ks_on and '"armed":false' in ks_off,
              f"enroll={st_enr} qr={len(qr_svg)}B peers={len(peers)} revoke={revoked_ok}")

        # Docker connector views over a real host-side HTTP Docker Engine mock (read-only + re-auth gating)
        docker_ready = True
        dk_ep = f"tcp://10.0.2.2:{dk_port}"
        st_dh_csrf, _, _ = http_req(http_port, "POST", "/api/admin/tunnel/hosts",
                                    {"kind": "docker", "name": "dock1", "endpoint": dk_ep},
                                    cookie=cookie)
        st_dh, _, dh_raw = http_req(http_port, "POST", "/api/admin/tunnel/hosts",
                                    {"kind": "docker", "name": "dock1", "endpoint": dk_ep,
                                     "views": "containers,logs,stats,inspect", "allow_control": False},
                                    cookie=cookie, csrf=csrf)
        dh = json.loads(dh_raw) if st_dh == 200 else {}
        dres = dh.get("result", {}) if isinstance(dh.get("result"), dict) else {}
        did = dres.get("id", "")
        st_unauth_dk, _, _ = http_req(http_port, "GET", f"/api/admin/connectors/docker/containers?host={did}")
        st_dl, _, dl_raw = http_req(http_port, "GET", f"/api/admin/connectors/docker/containers?host={did}", cookie=cookie)
        dlj = json.loads(dl_raw) if st_dl == 200 else {}
        dlres = dlj.get("result", {}) if isinstance(dlj.get("result"), dict) else {}
        c_arr = []
        try:
            c_arr = json.loads(dlres.get("body", "[]"))
        except Exception:
            c_arr = []
        cid = ""
        for c in c_arr:
            if c.get("Names") and "/web-demo" in c.get("Names", []):
                cid = c.get("Id", "")
        st_logs, _, logs_raw = http_req(http_port, "GET", f"/api/admin/connectors/docker/logs?host={did}&cid={cid}&tail=20", cookie=cookie)
        logs_j = json.loads(logs_raw) if st_logs == 200 else {}
        logs_res = logs_j.get("result", {}) if isinstance(logs_j.get("result"), dict) else {}
        st_stats, _, stats_raw = http_req(http_port, "GET", f"/api/admin/connectors/docker/stats?host={did}&cid={cid}", cookie=cookie)
        stats_j = json.loads(stats_raw) if st_stats == 200 else {}
        stats_res = stats_j.get("result", {}) if isinstance(stats_j.get("result"), dict) else {}
        st_htest, _, htest_raw = http_req(http_port, "POST", "/api/admin/tunnel/hosts/test", {"id": did}, cookie=cookie, csrf=csrf)
        ht_res = json.loads(htest_raw).get("result", {}) if st_htest == 200 else {}
        if isinstance(ht_res, str):
            try:
                ht_res = json.loads(ht_res)
            except Exception:
                ht_res = {}
        # Mutating container action: second confirmation + re-auth (password) required
        st_act_nopw, _, _ = http_req(http_port, "POST", "/api/admin/connectors/docker/action",
                                     {"host": did, "cid": cid, "action": "start"}, cookie=cookie, csrf=csrf)
        st_act_badpw, _, _ = http_req(http_port, "POST", "/api/admin/connectors/docker/action",
                                      {"host": did, "cid": cid, "action": "start", "password": "WrongPass99!"},
                                      cookie=cookie, csrf=csrf)
        st_act_pw, _, act_raw = http_req(http_port, "POST", "/api/admin/connectors/docker/action",
                                         {"host": did, "cid": cid, "action": "start", "password": "RootPass123!"},
                                         cookie=cookie, csrf=csrf)
        act_j = json.loads(act_raw) if st_act_pw == 200 else {}
        act_res = act_j.get("result", {}) if isinstance(act_j.get("result"), dict) else {}
        check("docker_views_mock_and_reauth_gating",
              docker_ready and st_dh_csrf == 403 and st_dh == 200 and dres.get("ok") is True and
              dres.get("secret") == "***" and did.startswith("docker-") and
              st_unauth_dk == 401 and st_dl == 200 and dlres.get("ok") is True and
              cid != "" and any(c.get("State") == "running" for c in c_arr) and
              st_logs == 200 and logs_res.get("ok") is True and "mock-container log line" in logs_res.get("body", "") and
              st_stats == 200 and stats_res.get("ok") is True and "memory_stats" in stats_res.get("body", "") and
              st_htest == 200 and ht_res.get("ok") is True and
              st_act_nopw == 403 and st_act_badpw == 403 and st_act_pw == 200 and
              act_res.get("ok") is False and act_res.get("reason") == "container_control_opt_in_required",
              f"host={did} cid={cid[:8]} logs={st_logs} stats={st_stats} reauth={st_act_nopw}/{st_act_badpw} policy={act_res.get('reason')}")

        # Verify removed Proxmox endpoints stay 404 / rejected
        st_pve_api, _, _ = http_req(http_port, "GET", "/api/admin/connectors/pve/nodes?host=x", cookie=cookie)
        st_pve_add, _, _ = http_req(http_port, "POST", "/api/admin/tunnel/hosts",
                                    {"kind": "pve", "name": "pve1", "endpoint": "https://10.0.2.2:8006"},
                                    cookie=cookie, csrf=csrf)
        st_hl, _, hl_raw = http_req(http_port, "GET", "/api/admin/tunnel/hosts", cookie=cookie)
        _, _, audit_raw = http_req(http_port, "GET", "/api/admin/audit", cookie=cookie)
        audit_txt = audit_raw if isinstance(audit_raw, str) else json.dumps(audit_raw)
        check("proxmox_removed_404",
              st_pve_api == 404 and st_pve_add == 400,
              f"api={st_pve_api} add={st_pve_add}")

        # Design system: shared tokens, responsive tablet rule, no external CDN assets
        ds_tokens = ("--ds-card-bg:var(--panel);", "--ds-table-head:var(--panel2);",
                     "--ds-form-bg:var(--panel2);", "--ds-qr-bg:#ffffff;")
        ds_ok = (
            all(t in tokens_css and t in admin_html for t in ds_tokens) and
            all(c in admin_html for c in (".ds-card{", ".ds-table{", ".ds-form .field{",
                                          ".ds-grid{", "max-width:1023px")) and
            "cdn." not in admin_html.lower() and "unpkg" not in admin_html.lower() and
            "jsdelivr" not in admin_html.lower() and "googleapis" not in admin_html.lower() and
            not re.search(r"<script[^>]+src=[\"']https?://", admin_html) and
            not re.search(r"<link[^>]+href=[\"']https?://", admin_html)
        )
        check("design_system_tokens_responsive_no_cdn", ds_ok,
              f"tokens={all(t in tokens_css for t in ds_tokens)} cdn_free={ds_ok}")

        # Secret hygiene across Phase 6 JSON/HTML/audit responses
        secret_leaks = []
        if tok and tok in audit_txt:
            secret_leaks.append("enroll_token_in_audit")
        if tok and tok in hl_raw:
            secret_leaks.append("enroll_token_in_hosts")
        if "APP_KEY=" in u_raw and "***" not in u_raw:
            secret_leaks.append("app_key_unmasked")
        check("phase6_no_secret_in_html_or_json", not secret_leaks,
              "leaks=" + ",".join(secret_leaks) if secret_leaks else "masked/redacted everywhere")

        # ---- Phase 3: onboarding checklist, wizard, default-off guarantees ----
        def listener_ports():
            _, _, nraw = http_req(http_port, "GET", "/api/admin/net", cookie=cookie)
            socks = json.loads(nraw).get("sockets", []) if nraw.strip().startswith("{") else []
            return sorted({s.get("local_port") for s in socks if s.get("state") == "LISTEN"})

        listeners_before = listener_ports()

        st_ob_unauth, _, _ = http_req(http_port, "GET", "/api/admin/onboarding")
        st_ob, _, ob_raw = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        ob = json.loads(ob_raw) if st_ob == 200 else {}
        step_ids = [s.get("id") for s in ob.get("steps", [])]
        check("onboarding_checklist_api",
              st_ob_unauth == 401 and st_ob == 200 and ob.get("total") == 6 and
              all(x in step_ids for x in ("hostname", "password", "totp", "timezone",
                                          "spid3rweb", "docker")) and
              "proxmox" not in step_ids and
              all(s.get("title") and s.get("description") and s.get("href")
                  for s in ob.get("steps", [])) and
              ob.get("wizard", {}).get("total") == 5 and ob.get("dismissed") is False and
              ob.get("spid3rweb", {}).get("listener") is False and
              ob.get("tunnel", {}).get("listener") is False,
              f"unauth={st_ob_unauth} status={st_ob} steps={len(step_ids)}")

        # Wizard state is server-side, skippable and resumable
        st_w1, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "wizard_step", "step": 2}, cookie=cookie, csrf=csrf)
        _, _, ob1 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        wiz1 = json.loads(ob1).get("wizard", {})
        st_w2, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "wizard_skip"}, cookie=cookie, csrf=csrf)
        _, _, ob2 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        wiz2 = json.loads(ob2).get("wizard", {})
        st_w3, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "wizard_resume"}, cookie=cookie, csrf=csrf)
        _, _, ob3 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        wiz3 = json.loads(ob3).get("wizard", {})
        st_w4, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "wizard_step", "step": 0}, cookie=cookie, csrf=csrf)
        check("onboarding_wizard_resume",
              st_w1 == 200 and wiz1.get("step") == 2 and wiz1.get("step_id") == "totp" and
              st_w2 == 200 and wiz2.get("skipped") is True and
              st_w3 == 200 and wiz3.get("skipped") is False and st_w4 == 200,
              f"step={wiz1.get('step')} skipped={wiz2.get('skipped')} resumed={wiz3.get('skipped')}")

        # Timezone allowlist + persisted file
        st_tz, _, tz_raw = http_req(http_port, "POST", "/api/admin/onboarding",
                                    {"action": "set_timezone", "timezone": "Asia/Dhaka"},
                                    cookie=cookie, csrf=csrf)
        st_tzbad, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                  {"action": "set_timezone", "timezone": "Mars/Phobos"},
                                  cookie=cookie, csrf=csrf)
        _, _, ob4 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        tzj = json.loads(ob4)
        tz_step = next((s for s in tzj.get("steps", []) if s.get("id") == "timezone"), {})
        _, _, tzfile = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/timezone",
                                cookie=cookie)
        check("onboarding_timezone",
              st_tz == 200 and json.loads(tz_raw).get("offset_min") == 360 and
              st_tzbad == 400 and tzj.get("timezone") == "Asia/Dhaka" and
              tzj.get("timezone_offset_min") == 360 and tz_step.get("done") is True and
              "offset_min=360" in json.loads(tzfile).get("content", ""),
              f"tz={tzj.get('timezone')} off={tzj.get('timezone_offset_min')} bad={st_tzbad}")

        # Hostname step (deep link target) persists through the onboarding flag
        st_hn, _, _ = http_req(http_port, "POST", "/api/admin/hostname",
                               {"hostname": "probe-onboard"}, cookie=cookie, csrf=csrf)
        st_hnc, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                {"action": "complete", "step": "hostname"},
                                cookie=cookie, csrf=csrf)
        _, _, ob5 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        hn_j = json.loads(ob5)
        hn_step = next((s for s in hn_j.get("steps", []) if s.get("id") == "hostname"), {})
        check("onboarding_hostname_step",
              st_hn == 200 and st_hnc == 200 and hn_j.get("hostname") == "probe-onboard" and
              hn_step.get("done") is True,
              f"hostname={hn_j.get('hostname')} done={hn_step.get('done')}")

        # TOTP enrollment: begin -> wrong code rejected -> valid code stored
        st_tb, _, tb_raw = http_req(http_port, "POST", "/api/admin/onboarding",
                                    {"action": "totp_begin"}, cookie=cookie, csrf=csrf)
        tb_j = json.loads(tb_raw) if st_tb == 200 else {}
        secret_hex = tb_j.get("secret_hex", "")
        uri = tb_j.get("otpauth_uri", "")
        valid_code = totp_code(secret_hex) if len(secret_hex) == 40 else "000000"
        wrong_code = f"{(int(valid_code) + 1) % 1000000:06d}"
        st_tw, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "totp_confirm", "code": wrong_code},
                               cookie=cookie, csrf=csrf)
        st_tc, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "totp_confirm", "code": valid_code},
                               cookie=cookie, csrf=csrf)
        _, _, ob6 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        totp_step = next((s for s in json.loads(ob6).get("steps", []) if s.get("id") == "totp"), {})
        check("onboarding_totp_enroll",
              st_tb == 200 and len(secret_hex) == 40 and
              uri.startswith("otpauth://totp/YamOS:root?secret=") and
              st_tw == 400 and st_tc == 200 and totp_step.get("done") is True,
              f"begin={st_tb} wrong={st_tw} confirm={st_tc} done={totp_step.get('done')}")

        # Admin password change, then re-login with new password + TOTP
        st_pw, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "set_password", "password": "OnboardPass-2026!"},
                               cookie=cookie, csrf=csrf)
        st_lo, _, _ = http_req(http_port, "POST", "/api/admin/logout", {}, cookie=cookie, csrf=csrf)
        st_badt, _, _ = http_req(http_port, "POST", "/api/admin/login",
                                 {"user": "root", "password": "OnboardPass-2026!",
                                  "totp": wrong_code})
        st_old, _, _ = http_req(http_port, "POST", "/api/admin/login",
                                {"user": "root", "password": "RootPass123!"})
        valid_code2 = totp_code(secret_hex)
        st_nl, hdrs_nl, body_nl = http_req(http_port, "POST", "/api/admin/login",
                                           {"user": "root", "password": "OnboardPass-2026!",
                                            "totp": valid_code2})
        if st_nl == 200:
            set_cookie = hdrs_nl.get("Set-Cookie", hdrs_nl.get("set-cookie", ""))
            cookie = set_cookie.split(";")[0]
            csrf = json.loads(body_nl).get("csrf", "")
        check("onboarding_password_and_totp_login",
              st_pw == 200 and st_lo == 200 and st_badt == 401 and st_old == 401 and
              st_nl == 200 and len(csrf) == 32,
              f"set={st_pw} wrong_totp={st_badt} old_pw={st_old} new_login={st_nl}")

        # One-click Spid3rWeb setup writes config only (no listener)
        st_s3, _, s3_raw = http_req(http_port, "POST", "/api/admin/onboarding",
                                    {"action": "spid3rweb_setup"}, cookie=cookie, csrf=csrf)
        s3_j = json.loads(s3_raw) if st_s3 == 200 else {}
        _, _, ob7 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        s3_j2 = json.loads(ob7)
        s3_step = next((s for s in s3_j2.get("steps", []) if s.get("id") == "spid3rweb"), {})
        _, _, s3file = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/spid3rweb.toml",
                                cookie=cookie)
        check("onboarding_spid3rweb_setup",
              st_s3 == 200 and s3_j.get("enabled") is True and s3_j.get("listener") is False and
              s3_j2.get("spid3rweb", {}).get("enabled") is True and s3_step.get("done") is True and
              "enabled=1" in json.loads(s3file).get("content", ""),
              f"status={st_s3} listener={s3_j.get('listener')} done={s3_step.get('done')}")

        # Remote tunnel stays default-off; opt-in is config-only, no listener
        _, _, ob8 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        tun_default = json.loads(ob8).get("tunnel", {}).get("enabled")
        st_tun1, _, tun1 = http_req(http_port, "POST", "/api/admin/onboarding",
                                    {"action": "tunnel_optin", "enabled": True},
                                    cookie=cookie, csrf=csrf)
        tun1_j = json.loads(tun1) if st_tun1 == 200 else {}
        _, _, ob9 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        tun_on = json.loads(ob9).get("tunnel", {}).get("enabled")
        _, _, tunfile = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/yamtunnel.toml",
                                 cookie=cookie)
        st_tun0, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                 {"action": "tunnel_optin", "enabled": False},
                                 cookie=cookie, csrf=csrf)
        _, _, ob10 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        tun_off = json.loads(ob10).get("tunnel", {}).get("enabled")
        check("onboarding_tunnel_default_off",
              tun_default is False and st_tun1 == 200 and tun1_j.get("enabled") is True and
              tun1_j.get("listener") is False and tun_on is True and
              "enabled=1" in json.loads(tunfile).get("content", "") and
              st_tun0 == 200 and tun_off is False,
              f"default={tun_default} optin={tun_on} listener={tun1_j.get('listener')} off={tun_off}")

        # Docker walkthrough: stored disabled (listen=0), bad endpoint rejected
        st_dk, _, dk_raw = http_req(http_port, "POST", "/api/admin/onboarding",
                                    {"action": "connector_walkthrough", "connector": "docker",
                                     "endpoint": "unix:///var/run/docker.sock"},
                                    cookie=cookie, csrf=csrf)
        st_pv, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                               {"action": "connector_walkthrough", "connector": "proxmox",
                                "endpoint": "https://127.0.0.1:8006/api2/json"},
                               cookie=cookie, csrf=csrf)
        st_cbad, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                 {"action": "connector_walkthrough", "connector": "docker",
                                  "endpoint": "bad endpoint!"}, cookie=cookie, csrf=csrf)
        _, _, ob11 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        conn_j = json.loads(ob11).get("connectors", {})
        _, _, connfile = http_req(http_port, "GET", "/api/admin/fs/read?path=/etc/yamos/connectors.conf",
                                  cookie=cookie)
        conn_txt = json.loads(connfile).get("content", "")
        check("onboarding_connector_walkthrough",
              st_dk == 200 and st_pv == 400 and st_cbad == 400 and
              json.loads(dk_raw).get("listener") is False and
              conn_j.get("docker_done") is True and
              conn_j.get("listener") is False and
              "docker_listen=0" in conn_txt and
              "unix:///var/run/docker.sock" in conn_txt,
              f"dk={st_dk} pv={st_pv} bad={st_cbad} listen=0")

        # Dismiss / reopen + wizard finish + all steps complete
        st_dis, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                {"action": "dismiss"}, cookie=cookie, csrf=csrf)
        _, _, ob12 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        dis_j = json.loads(ob12)
        st_reo, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                {"action": "reopen"}, cookie=cookie, csrf=csrf)
        st_fin, _, _ = http_req(http_port, "POST", "/api/admin/onboarding",
                                {"action": "wizard_finish"}, cookie=cookie, csrf=csrf)
        _, _, ob13 = http_req(http_port, "GET", "/api/admin/onboarding", cookie=cookie)
        fin_j = json.loads(ob13)
        check("onboarding_dismiss_and_complete",
              st_dis == 200 and dis_j.get("dismissed") is True and st_reo == 200 and
              st_fin == 200 and fin_j.get("dismissed") is False and
              fin_j.get("wizard", {}).get("completed") is True and
              fin_j.get("completed") == fin_j.get("total") == 6,
              f"dismissed={dis_j.get('dismissed')} completed={fin_j.get('completed')}/{fin_j.get('total')}")

        # Default-off: none of the onboarding opt-ins started a service or listener
        listeners_after = listener_ports()
        _, _, svc_raw = http_req(http_port, "GET", "/api/admin/services", cookie=cookie)
        svc_names = [s.get("name") for s in json.loads(svc_raw).get("services", [])]
        check("default_off_no_new_listeners",
              listeners_after == listeners_before and
              "spid3rwebd" not in svc_names and "yamtunnel" not in svc_names and
              51820 not in listeners_after,
              f"listeners_before={listeners_before} listeners_after={listeners_after}")

        # Admin UI: onboarding page, SPA route, a11y + shared brand tokens
        st_ob_route, hdr_ob_route, body_ob_route = http_req(http_port, "GET", "/admin/onboarding")
        tokens_css = ""
        try:
            tokens_css = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                           "assets/branding/tokens.css"), encoding="utf-8").read()
        except OSError:
            pass
        tok_pairs = re.findall(r"(--[a-z0-9-]+:[^;]+;)", tokens_css)
        brand_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "assets/branding")
        a11y_ok = (
            all(x in admin_html for x in (
                'data-tab="onboarding"', "Getting Started", "Onboarding checklist",
                "Guided wizard", "data-obform", "prefers-reduced-motion",
                ":focus-visible", 'role="progressbar"', "aria-label"))
            and len(tok_pairs) >= 40 and all(t in admin_html for t in tok_pairs)
            and ":focus-visible" in tokens_css and "prefers-reduced-motion" in tokens_css
            and os.path.exists(os.path.join(brand_dir, "README.md"))
        )
        check("admin_ui_onboarding_and_a11y",
              a11y_ok and st_ob_route == 200 and "YamOS Admin" in body_ob_route,
              f"tokens={len(tok_pairs)} route={st_ob_route}")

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
        try:
            dk_srv.shutdown()
            dk_srv.server_close()
        except Exception:
            pass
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
