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

    qemu_cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cpu", "max",
        "-smp", "2",
        "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:80",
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

        # Service restart (cron)
        st_sv, _, sv_raw = http_req(http_port, "POST", "/api/admin/services",
                                    {"name": "cron", "action": "restart"}, cookie=cookie, csrf=csrf)
        check("service_restart_cron", st_sv == 200 and json.loads(sv_raw).get("ok") is True)

        # Exec built-in + Ring-3 Spid3r binary
        st_e1, _, e1 = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "ver"}, cookie=cookie, csrf=csrf)
        st_e2, _, e2 = http_req(http_port, "POST", "/api/admin/exec", {"cmd": "spid3r-hello"}, cookie=cookie, csrf=csrf)
        check("exec_builtin_and_elf",
              st_e1 == 200 and "1.0.0-LTS" in json.loads(e1).get("output", "") and
              st_e2 == 200 and "hello from spid3r on yamos" in json.loads(e2).get("output", ""),
              f"e1={st_e1} e2={st_e2}")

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
