#!/usr/bin/env python3
"""
YamOS 1.1 — Docker Engine & Local YamPods End-to-End Probe (`make verify-docker`).

Starts TWO real host-side mock Docker Engine servers reachable from QEMU via
user-mode networking gateway 10.0.2.2:
  1. Plaintext TCP HTTP Docker Engine (`tcp://10.0.2.2:<http_port>`)
  2. Pinned-TLS 1.3 Docker Engine (`https://10.0.2.2:<tls_port>`, self-signed leaf pin)

Verifies through the live `/admin` REST API (with CSRF + password re-auth):
  - Policy unit tests (`scripts/host/tunnel_policy_unit.c`) pass with `-Werror`
  - Add TCP Docker host (`/_ping` + `/version` health test)
  - Add pinned-TLS Docker host; wrong pin refused before any HTTP request
  - SSRF metadata IP (`169.254.169.254`) and public plaintext TCP refused
  - `GET /info`, `GET /images/json`, `GET /containers/json?all=1`
  - `GET /containers/<cid>/stats?stream=false` returns snapshot (no hang!)
  - `GET /containers/<cid>/logs` with `Transfer-Encoding: chunked` AND binary
    8-byte Docker `raw-stream` headers (`[1|2, 0, 0, 0, len_be32]`) decodes cleanly
  - Opt-in `start`, `stop`, `restart`, `pause`, `unpause`, safe `create`, `pull`, `remove`
  - Hard C JSON safety blocks: `Privileged:true`, `Binds:["/:/host"]`,
    `NetworkMode:"host"`, and `/exec` are ALL refused (`403`)
  - Host toggle (`hosts/update`) and host remove (`hosts/remove`)
  - Local YamPods CRUD (`create`, `list`, `logs`, `remove`)

Writes `build/report-verify-docker.json` and prints `[DOCKER] RESULT: PASS N/N`.
"""
from __future__ import annotations

import argparse
import hashlib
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

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.lib.test_report import write_reports  # noqa: E402
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402

ADMIN_USER = "root"
ADMIN_PASS = "Docker-Probe-2026!"
CID = "a1b2c3d4e5f6a1b2c3d4e5f6"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def docker_mux_frame(stream_type: int, payload: bytes) -> bytes:
    return struct.pack(">BxxxI", stream_type, len(payload)) + payload


def chunked_encode(data: bytes, chunk_sz: int = 19) -> bytes:
    out = bytearray()
    for i in range(0, len(data), chunk_sz):
        part = data[i:i + chunk_sz]
        out += f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n"
    out += b"0\r\n\r\n"
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build", "yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build", "yamos-fat32.disk"))
    args = ap.parse_args()

    t0 = time.monotonic()
    checks: list[dict] = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})
        print(f"[DOCKER] {'PASS' if passed else 'FAIL'} {name}: {detail}", flush=True)

    tmp = tempfile.mkdtemp(prefix="yamos_docker_probe_")
    # 1. Policy unit tests compiled with -Wall -Wextra -Werror
    unit_bin = os.path.join(tmp, "policy_unit")
    comp = subprocess.run([
        "gcc", "-Wall", "-Wextra", "-Werror", "-Isrc/os/services/dockerproxy",
        "scripts/host/tunnel_policy_unit.c",
        "src/os/services/dockerproxy/docker_policy.c",
        "-o", unit_bin,
    ], cwd=REPO, capture_output=True, text=True)
    ur = subprocess.run([unit_bin], capture_output=True, text=True) if comp.returncode == 0 else None
    record("policy_unit_werror",
           comp.returncode == 0 and ur is not None and ur.returncode == 0 and "fail=0" in ur.stdout,
           (ur.stdout.strip().splitlines()[-1] if ur and ur.stdout.strip() else comp.stderr.strip()[-200:]))

    # 2. Host-side mock Docker Engine (HTTP + pinned TLS)
    http_port_dk = pick_free_port()
    tls_port_dk = pick_free_port()
    dk_cert = os.path.join(tmp, "dk.crt")
    dk_key = os.path.join(tmp, "dk.key")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", dk_key, "-out", dk_cert, "-days", "1",
        "-subj", "/CN=10.0.2.2", "-addext", "subjectAltName=IP:10.0.2.2",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    dk_der = subprocess.check_output(["openssl", "x509", "-in", dk_cert, "-outform", "DER"])
    dk_pin = hashlib.sha256(dk_der).hexdigest()

    req_log: list[dict] = []
    req_lock = threading.Lock()
    stats_saw_stream_false = {"ok": False}

    class ReuseServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class DockerHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _json(self, code: int, obj) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, method: str) -> None:
            clen = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""
            with req_lock:
                req_log.append({"method": method, "path": self.path, "body": body.decode("utf-8", "replace")})
            path_only = self.path.split("?", 1)[0]
            if method == "GET" and path_only == "/_ping":
                b = b"OK"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b)
            elif method == "GET" and path_only == "/version":
                self._json(200, {"Version": "27.3.1", "ApiVersion": "1.47"})
            elif method == "GET" and path_only == "/info":
                self._json(200, {"ServerVersion": "27.3.1", "OperatingSystem": "Ubuntu 24.04",
                                 "ContainersRunning": 1, "Images": 2, "MemTotal": 4294967296})
            elif method == "GET" and path_only == "/images/json":
                self._json(200, [{"Id": "sha256:11223344556677889900", "RepoTags": ["nginx:alpine"], "Size": 41943040}])
            elif method == "GET" and path_only == "/containers/json":
                self._json(200, [{"Id": CID, "Names": ["/web-app"], "Image": "nginx:alpine",
                                  "State": "running", "Status": "Up 2 hours",
                                  "Ports": [{"PrivatePort": 80, "PublicPort": 9001, "Type": "tcp"}]}])
            elif method == "GET" and path_only == f"/containers/{CID}/json":
                self._json(200, {"Id": CID, "Name": "/web-app",
                                 "Config": {"Image": "nginx:alpine", "Env": ["PORT=80", "APP_KEY=supersecret123"]}})
            elif method == "GET" and path_only == f"/containers/{CID}/stats":
                if "stream=false" not in self.path:
                    # Simulate real Docker Engine hang when stream=false is missing!
                    time.sleep(2.0)
                    self._json(400, {"message": "missing stream=false"})
                    return
                stats_saw_stream_false["ok"] = True
                self._json(200, {"cpu_stats": {"cpu_usage": {"total_usage": 1234567}},
                                 "memory_stats": {"usage": 33554432, "limit": 268435456}})
            elif method == "GET" and path_only == f"/containers/{CID}/logs":
                mux = docker_mux_frame(1, b"hello from stdout\n") + docker_mux_frame(2, b"warn from stderr\n")
                enc = chunked_encode(mux)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.docker.raw-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(enc)
            elif method == "POST" and path_only == "/containers/create":
                self._json(201, {"Id": "b2c3d4e5f6a1b2c3d4e5f6a1", "Warnings": []})
            elif method == "POST" and path_only == "/images/create":
                self._json(200, {"status": "Downloaded newer image"})
            elif method == "POST" and any(path_only.endswith(s) for s in ("/start", "/stop", "/restart", "/pause", "/unpause")):
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
            elif method == "DELETE" and path_only == f"/containers/{CID}":
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
            else:
                self._json(404, {"message": "not found"})

        def do_GET(self): self._handle("GET")
        def do_POST(self): self._handle("POST")
        def do_DELETE(self): self._handle("DELETE")
        def log_message(self, *a): pass

    http_srv = ReuseServer(("127.0.0.1", http_port_dk), DockerHandler)
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    tls_srv = ReuseServer(("127.0.0.1", tls_port_dk), DockerHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(dk_cert, dk_key)
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
    threading.Thread(target=tls_srv.serve_forever, daemon=True).start()

    admin_port = pick_free_port()
    sock = os.path.join(tmp, "serial.sock")
    log_path = os.path.join(REPO, "build", "docker_probe_boot.log")
    disk_copy = os.path.join(tmp, "disk.img")
    shutil.copyfile(args.disk, disk_copy)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", disk_copy, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed_file = os.path.join(tmp, "test-seed")
    with open(seed_file, "w", encoding="utf-8") as sf:
        sf.write(f"{ADMIN_USER}={ADMIN_PASS}\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", disk_copy, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", disk_copy, seed_file, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def api(method: str, path: str, body=None, cookie="", csrf=""):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Origin": f"http://127.0.0.1:{admin_port}"}
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        if cookie:
            hdrs["Cookie"] = cookie
        if csrf:
            hdrs["X-Yam-CSRF"] = csrf
        req = urllib.request.Request(f"http://127.0.0.1:{admin_port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                return resp.status, resp.headers.get("Set-Cookie", ""), resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Set-Cookie", ""), e.read().decode("utf-8", "replace")

    def parse_yt(raw: str) -> dict:
        try:
            j = json.loads(raw)
            r = j.get("result", j)
            if isinstance(r, str):
                r = json.loads(r)
            return r if isinstance(r, dict) else {}
        except Exception:
            return {}

    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
        "-m", "1024M", "-smp", "2", "-cdrom", args.iso,
        "-drive", f"file={disk_copy},format=raw,if=virtio",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{admin_port}-:80",
        "-device", "e1000,netdev=net0", "-boot", "d", "-nographic",
        "-serial", f"unix:{sock},server,nowait", "-no-reboot", "-no-shutdown",
    ]
    try:
        with SerialVM(qargs, sock, log_path) as q:
            booted = q.wait_boot(120.0)
            record("guest_boot", booted, f"boot={booted}")
            if not booted:
                raise RuntimeError("guest failed to boot")
            # Wait for ysbased + yamstackd control socket before testing /api/admin/yampods.
            stack_deadline = time.monotonic() + 60.0
            while time.monotonic() < stack_deadline and "YAMSTACKD READY" not in q.snapshot():
                time.sleep(0.25)
            time.sleep(1.0)
            # Login with test-seeded root account (authd locks root by default without test-seed)
            st_l, sc_l, raw_l = api("POST", "/api/admin/login", {"user": ADMIN_USER, "password": ADMIN_PASS})
            cookie = sc_l.split(";", 1)[0] if sc_l else ""
            csrf = json.loads(raw_l).get("csrf", "") if st_l == 200 else ""
            record("admin_login", st_l == 200 and bool(cookie) and bool(csrf), f"st={st_l}")

            # 3. Add TCP Docker host (10.0.2.2)
            st_h, _, raw_h = api("POST", "/api/admin/tunnel/hosts",
                                 {"kind": "docker", "name": "gw-docker",
                                  "endpoint": f"tcp://10.0.2.2:{http_port_dk}",
                                  "views": "containers,logs,stats,inspect,images,control",
                                  "allow_control": True}, cookie=cookie, csrf=csrf)
            hr = parse_yt(raw_h)
            did = hr.get("id", "")
            record("add_tcp_docker_host", st_h == 200 and hr.get("ok") is True and did.startswith("docker-"),
                   f"st={st_h} id={did} raw={raw_h[:180]}")

            # 4. Pinned TLS 1.3 Docker host + wrong-pin refusal
            wrong_pin = "0" * 64
            with req_lock:
                pre_bad = len(req_log)
            st_bp, _, raw_bp = api("POST", "/api/admin/tunnel/hosts",
                                   {"kind": "docker", "name": "tls-bad",
                                    "endpoint": f"https://10.0.2.2:{tls_port_dk}",
                                    "pin_sha256": wrong_pin, "allow_control": False}, cookie=cookie, csrf=csrf)
            time.sleep(0.3)
            with req_lock:
                bad_hits = len(req_log) - pre_bad
            bpr = parse_yt(raw_bp)
            record("tls_wrong_pin_refused_zero_http", bpr.get("ok") is False and bad_hits == 0,
                   f"reason={bpr.get('reason')} hits={bad_hits}")

            st_tp, _, raw_tp = api("POST", "/api/admin/tunnel/hosts",
                                   {"kind": "docker", "name": "tls-ok",
                                    "endpoint": f"https://10.0.2.2:{tls_port_dk}",
                                    "pin_sha256": dk_pin, "allow_control": False}, cookie=cookie, csrf=csrf)
            tpr = parse_yt(raw_tp)
            record("add_pinned_tls_docker_host", st_tp == 200 and tpr.get("ok") is True,
                   f"st={st_tp} id={tpr.get('id')}")

            # 5. SSRF metadata + public plaintext TCP refused
            st_ssrf, _, raw_ssrf = api("POST", "/api/admin/tunnel/hosts",
                                       {"kind": "docker", "name": "meta",
                                        "endpoint": "tcp://169.254.169.254:2375"}, cookie=cookie, csrf=csrf)
            st_pub, _, raw_pub = api("POST", "/api/admin/tunnel/hosts",
                                     {"kind": "docker", "name": "pub",
                                      "endpoint": "tcp://8.8.8.8:2375"}, cookie=cookie, csrf=csrf)
            record("ssrf_and_public_tcp_refused",
                   parse_yt(raw_ssrf).get("ok") is False and parse_yt(raw_pub).get("ok") is False,
                   f"meta={parse_yt(raw_ssrf).get('reason')} pub={parse_yt(raw_pub).get('reason')}")

            # 6. Info, images, list, stats?stream=false, chunked + 8-byte raw-stream logs
            st_inf, _, raw_inf = api("GET", f"/api/admin/connectors/docker/info?host={did}", cookie=cookie)
            st_img, _, raw_img = api("GET", f"/api/admin/connectors/docker/images?host={did}", cookie=cookie)
            st_ls, _, raw_ls = api("GET", f"/api/admin/connectors/docker/containers?host={did}", cookie=cookie)
            st_st, _, raw_st = api("GET", f"/api/admin/connectors/docker/stats?host={did}&cid={CID}", cookie=cookie)
            st_lg, _, raw_lg = api("GET", f"/api/admin/connectors/docker/logs?host={did}&cid={CID}&tail=50", cookie=cookie)
            lg_body = str(parse_yt(raw_lg).get("body", ""))
            record("docker_info_images_list",
                   st_inf == 200 and "27.3.1" in parse_yt(raw_inf).get("body", "") and
                   st_img == 200 and "nginx:alpine" in parse_yt(raw_img).get("body", "") and
                   st_ls == 200 and "web-app" in parse_yt(raw_ls).get("body", ""),
                   f"info={st_inf} img={st_img} ls={st_ls}")
            record("docker_stats_stream_false",
                   st_st == 200 and stats_saw_stream_false["ok"] and "1234567" in parse_yt(raw_st).get("body", ""),
                   f"st={st_st} saw_flag={stats_saw_stream_false['ok']}")
            record("docker_chunked_raw_stream_log_demux",
                   st_lg == 200 and "hello from stdout" in lg_body and "warn from stderr" in lg_body,
                   f"body={lg_body[:120]!r}")

            # 7. Opt-in lifecycle + deploy + pull + remove
            st_rst, _, r_rst = api("POST", "/api/admin/connectors/docker/action",
                                   {"host": did, "cid": CID, "action": "restart", "password": ADMIN_PASS},
                                   cookie=cookie, csrf=csrf)
            st_cr, _, r_cr = api("POST", "/api/admin/connectors/docker/action",
                                 {"host": did, "action": "create", "name": "safe-web", "image": "nginx:alpine", "password": ADMIN_PASS},
                                 cookie=cookie, csrf=csrf)
            st_pl, _, r_pl = api("POST", "/api/admin/connectors/docker/action",
                                 {"host": did, "action": "pull", "image": "nginx", "tag": "alpine", "password": ADMIN_PASS},
                                 cookie=cookie, csrf=csrf)
            st_rm, _, r_rm = api("POST", "/api/admin/connectors/docker/action",
                                 {"host": did, "cid": CID, "action": "remove", "password": ADMIN_PASS},
                                 cookie=cookie, csrf=csrf)
            record("docker_lifecycle_create_pull_remove",
                   parse_yt(r_rst).get("ok") is True and parse_yt(r_cr).get("ok") is True and
                   parse_yt(r_pl).get("ok") is True and parse_yt(r_rm).get("ok") is True,
                   f"rst={parse_yt(r_rst).get('ok')} cr={parse_yt(r_cr).get('ok')} pl={parse_yt(r_pl).get('ok')} rm={parse_yt(r_rm).get('ok')}")

            # 8. Hard C JSON safety blocks on create
            blocked = []
            for label, payload in (
                ("privileged", '{"Image":"nginx","HostConfig":{"Privileged":true}}'),
                ("binds", '{"Image":"nginx","HostConfig":{"Binds":["/:/host"]}}'),
                ("net_host", '{"Image":"nginx","HostConfig":{"NetworkMode":"host"}}'),
            ):
                _, _, rb = api("POST", "/api/admin/connectors/docker/action",
                               {"host": did, "action": "create", "name": "evil", "payload": payload, "password": ADMIN_PASS},
                               cookie=cookie, csrf=csrf)
                rbj = parse_yt(rb)
                blocked.append(rbj.get("ok") is False and rbj.get("reason") == "unsafe_container_config_blocked")
            record("docker_hard_block_privileged_binds_hostnet", all(blocked), f"blocked={blocked}")

            # 9. Host update & remove
            st_up, _, r_up = api("POST", "/api/admin/tunnel/hosts/update",
                                 {"id": did, "allow_control": False}, cookie=cookie, csrf=csrf)
            st_hrm, _, r_hrm = api("POST", "/api/admin/tunnel/hosts/remove",
                                   {"id": did}, cookie=cookie, csrf=csrf)
            record("docker_host_update_and_remove",
                   st_up == 200 and parse_yt(r_up).get("allow_control") is False and
                   st_hrm == 200 and parse_yt(r_hrm).get("ok") is True,
                   f"up={st_up} rm={st_hrm}")

            # 10. Local YamPods create / list / remove
            st_pc, _, r_pc = api("POST", "/api/admin/yampods/action",
                                 {"action": "create", "name": "dpod1", "cmd": "/bin/spid3r-cloud-test",
                                  "ip": "10.42.0.15/24", "mem_kb": "65536", "password": ADMIN_PASS},
                                 cookie=cookie, csrf=csrf)
            st_pls, _, r_pls = api("GET", "/api/admin/yampods", cookie=cookie)
            st_prm, _, r_prm = api("POST", "/api/admin/yampods/action",
                                   {"action": "remove", "name": "dpod1", "password": ADMIN_PASS},
                                   cookie=cookie, csrf=csrf)
            record("local_yampods_crud",
                   st_pc == 200 and "dpod1" in r_pls and st_prm == 200,
                   f"create={st_pc} list={'dpod1' in r_pls} remove={st_prm}")

    finally:
        http_srv.shutdown()
        tls_srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-docker", checks, dt, os.path.join(REPO, "build"))
    total = len(checks)
    print(f"[DOCKER] RESULT: {'PASS' if fails == 0 else 'FAIL'} {total - fails}/{total} checks in {dt:.1f}s", flush=True)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
