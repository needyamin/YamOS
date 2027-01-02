#!/usr/bin/env python3
"""Automated QEMU verification gate for YamWeb L7 reverse proxy & edge security.

Boots build/yamkernel.iso with a scratch FAT32 disk carrying virtual-host
configs, an mTLS CA + server/client certificates, JWT verification keys
(HS256/RS256/EdDSA), and starts real host backends reachable via 10.0.2.2:
  - primary echo HTTP backend (also supports auth_request, slow timeout, flaky 503)
  - canary HTTP backend & fire-and-forget mirror HTTP backend
  - mTLS HTTPS upstream (TLS 1.2/1.3, CERT_REQUIRED, session tickets enabled)
  - bidirectional RFC 6455 WebSocket upstream server
  - raw binary HTTP/2 gRPC upstream server (DATA + trailing HEADERS grpc-status)

Verifies all 10 checks:
  1. proxy_headers_spoof_and_trace       RFC 9110/7239, XFF spoof defense, traceparent, header ops
  2. upstream_mtls_and_session_reuse     https:// mTLS client cert + CA pin + session resumption
  3. bidirectional_ws_tunnel             live RFC 6455 101 epoll tunnel + byte accounting
  4. grpc_h2_trailers_and_deadline       h2c gRPC DATA + grpc-timeout + grpc-status/message trailers
  5. timeouts_and_body_header_budgets    431 headers, 413 body, 504 read timeout
  6. retry_idempotency_and_circuit_breaker  non-idempotent POST no retry, GET retry, circuit OPEN 503
  7. canary_splits_pinning_and_mirror    header/cookie/query/weight splits + mirror X-YamWeb-Mirror
  8. edge_auth_acl_basic_jwt_cors        ACL, Basic, HS256/RS256/EdDSA JWT, auth_request, CORS 204
  9. waf_smuggling_ratelimit_and_ban     CL.TE 400, 429+Retry-After, detect vs block, auto-ban
 10. metrics_and_waf_audit_log           Prometheus counters + /var/log/yamweb_waf.jsonl & bans log
"""
import argparse
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, pick_free_port  # noqa: E402
from scripts.probes.platform.web_db_probe import build_h2_frame, parse_h2_frames  # noqa: E402


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def make_jwt(alg: str, claims: dict, secret_or_key) -> str:
    h = b64u(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    p = b64u(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    msg = f"{h}.{p}".encode("ascii")
    if alg == "HS256":
        sig = hmac.new(secret_or_key.encode("utf-8"), msg, hashlib.sha256).digest()
    elif alg == "RS256":
        sig = secret_or_key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "EdDSA":
        sig = secret_or_key.sign(msg)
    else:
        raise ValueError(alg)
    return f"{h}.{p}.{b64u(sig)}"


def strip_ansi(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", s)


def parse_metric(text: str, name: str) -> int:
    m = re.search(rf"(?m)^{re.escape(name)}\s+(\d+)\s*$", text)
    return int(m.group(1)) if m else -1


def raw_http_bytes(port: int, method: str, path: str, headers=None, body: bytes = b"",
                   timeout: float = 20.0):
    hdrs = dict(headers or {})
    if "connection" not in {k.lower() for k in hdrs}:
        hdrs["Connection"] = "close"
    if body and "content-length" not in {k.lower() for k in hdrs} and "transfer-encoding" not in {k.lower() for k in hdrs}:
        hdrs["Content-Length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1"]
    for k, v in hdrs.items():
        if isinstance(v, list):
            for item in v:
                lines.append(f"{k}: {item}")
        else:
            lines.append(f"{k}: {v}")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    data = bytearray()
    try:
        s.sendall(req)
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data.extend(chunk)
            sep = data.find(b"\r\n\r\n")
            if sep >= 0:
                ht = data[:sep].decode("latin1", "replace")
                m = re.search(r"(?im)^content-length:\s*(\d+)\s*$", ht)
                if method.upper() == "HEAD":
                    break
                if m and len(data) >= sep + 4 + int(m.group(1)):
                    break
    finally:
        try:
            s.close()
        except Exception:
            pass
    sep = data.find(b"\r\n\r\n")
    if sep < 0:
        raise RuntimeError(f"Malformed HTTP response ({len(data)}B): {bytes(data[:120])!r}")
    hlines = data[:sep].decode("latin1", "replace").split("\r\n")
    st = int(hlines[0].split()[1]) if len(hlines[0].split()) >= 2 else 0
    out_h = {}
    for ln in hlines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            out_h[k.strip().lower()] = v.strip()
    return st, out_h, bytes(data[sep + 4:])


def max_metric(port: int, name: str, attempts: int = 8) -> int:
    best = -1
    # Keep sockets open across iterations so requests distribute across all forked workers.
    socks = []
    try:
        for _ in range(attempts):
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=10.0)
                socks.append(s)
                s.sendall(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
                buf = bytearray()
                while True:
                    ch = s.recv(16384)
                    if not ch:
                        break
                    buf.extend(ch)
                    sep = buf.find(b"\r\n\r\n")
                    if sep >= 0:
                        ht = buf[:sep].decode("latin1", "replace")
                        m = re.search(r"(?im)^content-length:\s*(\d+)\s*$", ht)
                        if m and len(buf) >= sep + 4 + int(m.group(1)):
                            break
                sep = buf.find(b"\r\n\r\n")
                body = bytes(buf[sep + 4:]) if sep >= 0 else b""
                v = parse_metric(body.decode("utf-8", "replace"), name)
                if v > best:
                    best = v
                if best >= 1:
                    return best
            except Exception:
                pass
            time.sleep(0.05)
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass
    return best


def run_serial_cmd(ser: SerialPump, cmd: str, marker: str, timeout: float = 15.0) -> str:
    start_len = len(ser.text())
    ser.send_line(cmd)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = strip_ansi(ser.text()[start_len:])
        if marker in chunk:
            time.sleep(0.3)
            return strip_ansi(ser.text()[start_len:])
        time.sleep(0.25)
    return strip_ansi(ser.text()[start_len:])


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


class ProxyBackend:
    """Flexible HTTP/HTTPS backend for header echo, auth_request, slow, flaky, canary & mirror."""

    def __init__(self, tag: str, port: int, ssl_ctx=None):
        self.tag = tag
        self.port = port
        self._lock = threading.Lock()
        self.requests = []
        self.flaky_hits = 0
        self.post_hits = 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _handle(self, method: str):
                cl = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(cl) if cl > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with outer._lock:
                    outer.requests.append({"method": method, "path": self.path, "headers": hdrs, "body": raw_body.decode("utf-8", "replace")})
                    if self.path.startswith("/api/flaky"):
                        outer.flaky_hits += 1
                        fh = outer.flaky_hits
                    else:
                        fh = 0
                    if method == "POST" and self.path.startswith("/api/failpost"):
                        outer.post_hits += 1

                if self.path.startswith("/api/slow"):
                    time.sleep(1.5)
                if self.path.startswith("/api/failpost"):
                    payload = b'{"err":"fail"}'
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path.startswith("/api/flaky") and fh == 1:
                    payload = b'{"err":"transient"}'
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path.startswith("/auth-check"):
                    if hdrs.get("x-gate-token") == "secret-ok":
                        self.send_response(200)
                        self.send_header("Auth-User", "alice")
                        self.send_header("Content-Length", "2")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(b"ok")
                    else:
                        self.send_response(403)
                        self.send_header("Content-Length", "4")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(b"deny")
                    return

                payload = json.dumps({
                    "backend": outer.tag,
                    "method": method,
                    "path": self.path,
                    "headers": hdrs,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("X-Upstream-Keep", "kept")
                self.send_header("X-Upstream-Drop", "secret-hdr")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_OPTIONS(self):
                self._handle("OPTIONS")

        self.httpd = QuietHTTPServer(("127.0.0.1", port), Handler)
        if ssl_ctx is not None:
            self.httpd.socket = ssl_ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class WsEchoServer:
    """Minimal RFC 6455 WebSocket server echoing client text frames with 'ECHO:' prefix."""

    def __init__(self, port: int):
        self.port = port
        self._stop = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(10.0)
            req = b""
            while b"\r\n\r\n" not in req:
                c = conn.recv(4096)
                if not c:
                    return
                req += c
            m = re.search(rb"(?i)sec-websocket-key:\s*([^\r\n]+)", req)
            if not m:
                return
            key = m.group(1).strip()
            acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n"
            )
            while True:
                hdr = conn.recv(2)
                if len(hdr) < 2:
                    break
                masked = (hdr[1] & 0x80) != 0
                plen = hdr[1] & 0x7F
                if plen == 126:
                    plen = struct.unpack(">H", conn.recv(2))[0]
                mask = conn.recv(4) if masked else b""
                pay = bytearray()
                while len(pay) < plen:
                    ch = conn.recv(plen - len(pay))
                    if not ch:
                        return
                    pay.extend(ch)
                if masked:
                    pay = bytearray(b ^ mask[i % 4] for i, b in enumerate(pay))
                out = b"ECHO:" + bytes(pay)
                conn.sendall(bytes([0x81, len(out)]) + out)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def start(self):
        self.thread.start()

    def stop(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=5)


def _hpack_lit_plain(name: str, val: str) -> bytes:
    nb = name.encode("ascii")
    vb = val.encode("ascii")
    return bytes([0x00, len(nb)]) + nb + bytes([len(vb)]) + vb


class GrpcH2Server:
    """Minimal raw h2c gRPC server recording request headers/body and returning DATA + grpc-status trailers."""

    def __init__(self, port: int):
        self.port = port
        self._stop = False
        self.seen_hdrs = b""
        self.seen_body = b""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(10.0)
            buf = bytearray()
            while len(buf) < 24:
                c = conn.recv(4096)
                if not c:
                    return
                buf.extend(c)
            if not bytes(buf[:24]).startswith(b"PRI * HTTP/2.0"):
                return
            del buf[:24]
            conn.sendall(build_h2_frame(4, 0, 0, b""))
            req_done = False
            dl = time.monotonic() + 8.0
            while not req_done and time.monotonic() < dl:
                while len(buf) >= 9:
                    flen = (buf[0] << 16) | (buf[1] << 8) | buf[2]
                    ft = buf[3]
                    fl = buf[4]
                    sid = struct.unpack(">I", buf[5:9])[0] & 0x7FFFFFFF
                    if len(buf) < 9 + flen:
                        break
                    pay = bytes(buf[9:9 + flen])
                    del buf[:9 + flen]
                    if ft == 4 and (fl & 1) == 0:
                        conn.sendall(build_h2_frame(4, 1, 0, b""))
                    elif ft == 1 and sid == 1:
                        self.seen_hdrs = pay
                        if fl & 1:
                            req_done = True
                    elif ft == 0 and sid == 1:
                        self.seen_body += pay
                        if fl & 1:
                            req_done = True
                if not req_done:
                    c = conn.recv(16384)
                    if not c:
                        break
                    buf.extend(c)
            resp_hdrs = bytes([0x88]) + _hpack_lit_plain("content-type", "application/grpc")
            resp_msg = b"\x00\x00\x00\x00\x07GRPC_OK"
            resp_tr = _hpack_lit_plain("grpc-status", "0") + _hpack_lit_plain("grpc-message", "ok")
            conn.sendall(
                build_h2_frame(1, 0x04, 1, resp_hdrs)
                + build_h2_frame(0, 0x00, 1, resp_msg)
                + build_h2_frame(1, 0x05, 1, resp_tr)
            )
            time.sleep(0.2)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def start(self):
        self.thread.start()

    def stop(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=5)


def mmd(disk: str, path: str):
    subprocess.run(["mmd", "-i", disk, f"::{path}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mcopy_bytes(disk: str, tmp_dir: str, name: str, data: bytes, dst: str):
    lp = os.path.join(tmp_dir, name)
    with open(lp, "wb") as f:
        f.write(data)
    subprocess.run(["mcopy", "-o", "-i", disk, lp, f"::{dst}"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args()

    ports = set()
    def alloc_port():
        p = pick_free_port()
        while p in ports:
            p = pick_free_port()
        ports.add(p)
        return p

    p_main = alloc_port()
    p_canary = alloc_port()
    p_mirror = alloc_port()
    p_mtls = alloc_port()
    p_ws = alloc_port()
    p_grpc = alloc_port()
    p_dead = alloc_port()
    http_port = alloc_port()
    web_port = alloc_port()
    tls_port = alloc_port()

    tmp_dir = tempfile.mkdtemp(prefix="yam_proxy_")
    scratch_disk = os.path.join(tmp_dir, "fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)

    for d in ["/etc/yamos/sites", "/etc/yamos/certs", "/etc/yamos/jwt"]:
        mmd(scratch_disk, d)

    # Generate CA, server cert, and client cert for real mTLS upstream verification
    ca_key = os.path.join(tmp_dir, "ca.key")
    ca_crt = os.path.join(tmp_dir, "ca.crt")
    srv_key = os.path.join(tmp_dir, "srv.key")
    srv_csr = os.path.join(tmp_dir, "srv.csr")
    srv_crt = os.path.join(tmp_dir, "srv.crt")
    srv_ext = os.path.join(tmp_dir, "srv.ext")
    cli_key = os.path.join(tmp_dir, "cli.key")
    cli_csr = os.path.join(tmp_dir, "cli.csr")
    cli_crt = os.path.join(tmp_dir, "cli.crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", ca_key, "-out", ca_crt, "-days", "30", "-subj", "/CN=YamProxyCA"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    Path(srv_ext).write_text("subjectAltName=DNS:mtls-up.local,IP:10.0.2.2,IP:127.0.0.1\n", encoding="utf-8")
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", srv_key, "-out", srv_csr, "-subj", "/CN=mtls-up.local"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key,
                    "-CAcreateserial", "-out", srv_crt, "-days", "30", "-extfile", srv_ext],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", cli_key, "-out", cli_csr, "-subj", "/CN=yamweb-client"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-req", "-in", cli_csr, "-CA", ca_crt, "-CAkey", ca_key,
                    "-CAcreateserial", "-out", cli_crt, "-days", "30"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    mcopy_bytes(scratch_disk, tmp_dir, "up_ca.crt", Path(ca_crt).read_bytes(), "/etc/yamos/certs/up_ca.crt")
    mcopy_bytes(scratch_disk, tmp_dir, "up_cli.crt", Path(cli_crt).read_bytes(), "/etc/yamos/certs/up_cli.crt")
    mcopy_bytes(scratch_disk, tmp_dir, "up_cli.key", Path(cli_key).read_bytes(), "/etc/yamos/certs/up_cli.key")

    # Generate RSA-2048 & Ed25519 keys for JWT RS256 + EdDSA tests
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_pem = rsa_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub_raw = ed_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ed_pub_hex = ed_pub_raw.hex().encode("ascii")
    mcopy_bytes(scratch_disk, tmp_dir, "rsa_pub.pem", rsa_pub_pem, "/etc/yamos/jwt/rsa_pub.pem")
    mcopy_bytes(scratch_disk, tmp_dir, "ed_pub.hex", ed_pub_hex, "/etc/yamos/jwt/ed_pub.hex")

    # Configure mTLS backend SSLContext
    mtls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    mtls_ctx.load_cert_chain(srv_crt, srv_key)
    mtls_ctx.load_verify_locations(ca_crt)
    mtls_ctx.verify_mode = ssl.CERT_REQUIRED

    # Site configs
    sites = {
        "hdr.toml": f"""host = "hdr.corp.local"
upstream = "10.0.2.2:{p_main}"
trusted_proxies = "10.0.2.0/24"
proxy_host = "backend.internal"
proxy_set_header = "X-Injected: yes"
proxy_remove_header = "X-Strip-Me"
resp_set_header = "X-Edge-Set: ok"
resp_remove_header = "X-Upstream-Drop"
client_max_body_size = "128"
max_header_bytes = "2048"
read_timeout_ms = "500"
""",
        "hdr_untrust.toml": f"""host = "untrust.corp.local"
upstream = "10.0.2.2:{p_main}"
""",
        "mtls.toml": f"""host = "mtls.corp.local"
upstream = "https://10.0.2.2:{p_mtls}"
proxy_ssl_sni = "mtls-up.local"
proxy_ssl_ca = "/etc/yamos/certs/up_ca.crt"
proxy_ssl_cert = "/etc/yamos/certs/up_cli.crt"
proxy_ssl_key = "/etc/yamos/certs/up_cli.key"
proxy_ssl_session_reuse = "on"
""",
        "ws.toml": f"""host = "ws.corp.local"
upstream = "10.0.2.2:{p_ws}"
proxy_upgrade = "on"
ws_idle_timeout_s = "30"
""",
        "grpc.toml": f"""host = "grpc.corp.local"
grpc_pass = "10.0.2.2:{p_grpc}"
""",
        "cb.toml": f"""host = "cb.corp.local"
upstream = "10.0.2.2:{p_dead},10.0.2.2:{p_main}"
cb_min_reqs = "2"
cb_err_pct = "100"
cb_open_s = "30"
proxy_retry_max = "2"
""",
        "cbsingle.toml": f"""host = "cbsingle.corp.local"
upstream = "10.0.2.2:{p_main}"
cb_min_reqs = "2"
cb_err_pct = "100"
cb_open_s = "30"
""",
        "canary.toml": f"""host = "canary.corp.local"
upstream = "10.0.2.2:{p_main}"
canary_upstream = "10.0.2.2:{p_canary}"
canary_header = "X-Canary=1"
canary_cookie = "yw_canary=yes"
canary_query = "c=1"
canary_weight = "50"
mirror_upstream = "10.0.2.2:{p_mirror}"
mirror_pct = "100"
""",
        "auth_acl.toml": f"""host = "acl.corp.local"
upstream = "10.0.2.2:{p_main}"
deny_ips = "10.0.2.2"
""",
        "auth_basic.toml": f"""host = "basic.corp.local"
upstream = "10.0.2.2:{p_main}"
auth_basic = "admin:s3cr3t"
cors_origins = "https://app.example.com"
cors_credentials = "true"
""",
        "auth_hs.toml": f"""host = "hs.corp.local"
upstream = "10.0.2.2:{p_main}"
auth_jwt_alg = "HS256"
auth_jwt_key = "yamweb-hs256-secret-key"
auth_jwt_iss = "yam-idp"
auth_jwt_aud = "yam-api"
""",
        "auth_rs.toml": f"""host = "rs.corp.local"
upstream = "10.0.2.2:{p_main}"
auth_jwt_alg = "RS256"
auth_jwt_key = "/etc/yamos/jwt/rsa_pub.pem"
""",
        "auth_ed.toml": f"""host = "ed.corp.local"
upstream = "10.0.2.2:{p_main}"
auth_jwt_alg = "EdDSA"
auth_jwt_key = "/etc/yamos/jwt/ed_pub.hex"
""",
        "auth_req.toml": f"""host = "ar.corp.local"
upstream = "10.0.2.2:{p_main}"
auth_request = "http://10.0.2.2:{p_main}/auth-check"
""",
        "rl.toml": f"""host = "rl.corp.local"
upstream = "10.0.2.2:{p_main}"
rate_limit_rps = "1"
rate_limit_burst = "1"
rate_limit_key = "api_key"
""",
        "wafdet.toml": f"""host = "wafdet.corp.local"
upstream = "10.0.2.2:{p_main}"
waf_mode = "detect"
""",
        "wafban.toml": f"""host = "wafban.corp.local"
upstream = "10.0.2.2:{p_main}"
waf_mode = "block"
waf_ban_threshold = "2"
waf_ban_ttl_s = "120"
""",
    }
    for fname, content in sites.items():
        mcopy_bytes(scratch_disk, tmp_dir, fname, content.encode("utf-8"), f"/etc/yamos/sites/{fname}")
    mcopy_bytes(scratch_disk, tmp_dir, "services.conf", b"# schema=yamos.config/v1\nyamweb=1\n", "/etc/yamos/services.conf")

    b_main = ProxyBackend("main", p_main)
    b_canary = ProxyBackend("canary", p_canary)
    b_mirror = ProxyBackend("mirror", p_mirror)
    b_mtls = ProxyBackend("mtls", p_mtls, ssl_ctx=mtls_ctx)
    b_ws = WsEchoServer(p_ws)
    b_grpc = GrpcH2Server(p_grpc)
    for srv in (b_main, b_canary, b_mirror, b_mtls, b_ws, b_grpc):
        srv.start()

    ser_sock = os.path.join(tmp_dir, "ser.sock")
    qemu_cmd = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:80,hostfwd=tcp:127.0.0.1:{web_port}-:8080,hostfwd=tcp:127.0.0.1:{tls_port}-:443",
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"unix:{ser_sock},server=on,wait=off",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    checks = []

    def check(name: str, ok: bool, detail: str = ""):
        checks.append((name, bool(ok)))
        print(f"[PROXY-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

    try:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not os.path.exists(ser_sock):
            time.sleep(0.1)
        ser = SerialPump(ser_sock)
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            if "System ready" in ser.text():
                time.sleep(2.0)
                break
            time.sleep(0.3)
        else:
            print(ser.text()[-2000:])
            raise RuntimeError("QEMU did not reach System ready in time")

        up = False
        for _ in range(60):
            try:
                st, _, body = raw_http_bytes(web_port, "GET", "/metrics", {"Host": "localhost"}, timeout=8.0)
                if st == 200 and b"yamweb_" in body:
                    up = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not up:
            print(ser.text()[-2500:])
            raise RuntimeError("yamweb did not become ready")

        # 1. proxy_headers_spoof_and_trace
        st1, h1, b1 = raw_http_bytes(web_port, "GET", "/api/echo", {
            "Host": "hdr.corp.local",
            "X-Forwarded-For": "203.0.113.5",
            "X-Strip-Me": "drop-this",
            "X-Hop-Dyn": "secret-hop",
            "Connection": "close, X-Hop-Dyn",
        })
        j1 = json.loads(b1.decode("utf-8")) if st1 == 200 else {}
        uh1 = j1.get("headers", {})
        st1u, _, b1u = raw_http_bytes(web_port, "GET", "/api/echo", {
            "Host": "untrust.corp.local",
            "X-Forwarded-For": "1.2.3.4",
        })
        uh1u = json.loads(b1u.decode("utf-8")).get("headers", {}) if st1u == 200 else {}
        ok1 = (
            st1 == 200
            and uh1.get("host") == "backend.internal"
            and uh1.get("x-injected") == "yes"
            and "x-strip-me" not in uh1
            and "x-hop-dyn" not in uh1
            and "203.0.113.5" in uh1.get("x-forwarded-for", "")
            and "for=203.0.113.5" in uh1.get("forwarded", "")
            and uh1.get("traceparent", "").startswith("00-")
            and h1.get("x-edge-set") == "ok"
            and "x-upstream-drop" not in h1
            and h1.get("x-upstream-keep") == "kept"
            and bool(h1.get("x-request-id"))
            and st1u == 200
            and uh1u.get("x-forwarded-for") == "10.0.2.2"
        )
        check("proxy_headers_spoof_and_trace", ok1,
              f"host={uh1.get('host')} xff={uh1.get('x-forwarded-for')} untrust_xff={uh1u.get('x-forwarded-for')} tp={bool(uh1.get('traceparent'))} set={h1.get('x-edge-set')}")

        # 2. upstream_mtls_and_session_reuse
        mtls_ok = 0
        for _ in range(5):
            stm, _, bm = raw_http_bytes(web_port, "GET", "/api/mtls", {"Host": "mtls.corp.local"})
            if stm == 200 and json.loads(bm.decode("utf-8")).get("backend") == "mtls":
                mtls_ok += 1
        resumed = max_metric(web_port, "yamweb_upstream_tls_resumed_total", attempts=8)
        check("upstream_mtls_and_session_reuse", mtls_ok == 5 and resumed >= 1,
              f"ok={mtls_ok}/5 resumed={resumed}")

        # 3. bidirectional_ws_tunnel
        ws_ok = False
        try:
            ws_s = socket.create_connection(("127.0.0.1", web_port), timeout=10.0)
            ws_s.settimeout(10.0)
            wkey = base64.b64encode(b"phase7-ws-key123").decode("ascii")
            ws_s.sendall((
                f"GET /ws-chat HTTP/1.1\r\nHost: ws.corp.local\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {wkey}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii"))
            resp = b""
            while b"\r\n\r\n" not in resp:
                resp += ws_s.recv(4096)
            if b" 101 " in resp:
                msg = b"hello-tunnel"
                mask = b"\x11\x22\x33\x44"
                masked = bytes(b ^ mask[i % 4] for i, b in enumerate(msg))
                ws_s.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + masked)
                echo = ws_s.recv(4096)
                ws_ok = b"ECHO:hello-tunnel" in echo
            ws_s.close()
        except Exception as e:
            print(f"[PROXY-PROBE] ws err: {e}", flush=True)
        ws_tot = max_metric(web_port, "yamweb_ws_tunnels_total", attempts=8)
        ws_in = max_metric(web_port, "yamweb_ws_bytes_in_total", attempts=8)
        check("bidirectional_ws_tunnel", ws_ok and ws_tot >= 1 and ws_in >= 10,
              f"echo={ws_ok} tunnels={ws_tot} bytes_in={ws_in}")

        # 4. grpc_h2_trailers_and_deadline
        grpc_ok = False
        try:
            gs = socket.create_connection(("127.0.0.1", web_port), timeout=15.0)
            gs.settimeout(10.0)
            req_hb = (
                bytes([0x83, 0x86])  # POST, http
                + _hpack_lit_plain(":authority", "grpc.corp.local")
                + _hpack_lit_plain(":path", "/pkg.Svc/Call")
                + _hpack_lit_plain("content-type", "application/grpc")
                + _hpack_lit_plain("grpc-timeout", "5S")
            )
            gs.sendall(
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                + build_h2_frame(4, 0, 0, b"")
                + build_h2_frame(1, 0x04, 1, req_hb)
                + build_h2_frame(0, 0x01, 1, b"\x00\x00\x00\x00\x04PING")
            )
            rx = bytearray()
            got_data = b""
            got_tr = b""
            dl = time.monotonic() + 8.0
            while time.monotonic() < dl and not got_tr:
                ch = gs.recv(16384)
                if not ch:
                    break
                rx.extend(ch)
                pos = 0
                while pos + 9 <= len(rx):
                    flen = (rx[pos] << 16) | (rx[pos + 1] << 8) | rx[pos + 2]
                    ft = rx[pos + 3]
                    fl = rx[pos + 4]
                    sid = struct.unpack(">I", rx[pos + 5:pos + 9])[0] & 0x7FFFFFFF
                    if pos + 9 + flen > len(rx):
                        break
                    pay = bytes(rx[pos + 9:pos + 9 + flen])
                    del rx[:pos + 9 + flen]
                    if ft == 0 and sid == 1:
                        got_data += pay
                    elif ft == 1 and sid == 1 and (fl & 1):
                        got_tr = pay
            gs.close()
            grpc_ok = (
                b"GRPC_OK" in got_data
                and b"grpc-status" in got_tr
                and b"grpc-timeout" in b_grpc.seen_hdrs
                and b"PING" in b_grpc.seen_body
            )
        except Exception as e:
            print(f"[PROXY-PROBE] grpc err: {e}", flush=True)
        grpc_m = max_metric(web_port, "yamweb_grpc_requests_total", attempts=8)
        check("grpc_h2_trailers_and_deadline", grpc_ok and grpc_m >= 1,
              f"ok={grpc_ok} data={got_data!r} tr_len={len(got_tr)} metric={grpc_m}")

        # 5. timeouts_and_body_header_budgets
        st413, _, _ = raw_http_bytes(web_port, "POST", "/api/echo", {"Host": "hdr.corp.local"}, body=b"x" * 200)
        st431, _, _ = raw_http_bytes(web_port, "GET", "/api/echo", {"Host": "hdr.corp.local", "X-Big": "a" * 2200})
        st504, _, _ = raw_http_bytes(web_port, "GET", "/api/slow", {"Host": "hdr.corp.local"}, timeout=10.0)
        check("timeouts_and_body_header_budgets", st413 == 413 and st431 == 431 and st504 == 504,
              f"413={st413} 431={st431} 504={st504}")

        # 6. retry_idempotency_and_circuit_breaker
        st_fl, _, _ = raw_http_bytes(web_port, "GET", "/api/echo", {"Host": "cb.corp.local"})
        # Non-idempotent POST should NOT retry (only 1 hit per POST)
        with b_main._lock:
            before_p = b_main.post_hits
        st_fp1, _, _ = raw_http_bytes(web_port, "POST", "/api/failpost", {"Host": "cbsingle.corp.local"}, body=b"{}")
        after_p = b_main.post_hits
        # Trip circuit breaker by sending consecutive failing POSTs before probing GET /api/echo
        cb_open_seen = False
        for _ in range(5):
            raw_http_bytes(web_port, "POST", "/api/failpost", {"Host": "cbsingle.corp.local"}, body=b"{}")
        for _ in range(6):
            st_cb, h_cb, _ = raw_http_bytes(web_port, "GET", "/api/echo", {"Host": "cbsingle.corp.local"})
            if st_cb == 503 and h_cb.get("x-yamweb-circuit") == "open":
                cb_open_seen = True
                break
        cb_m = max_metric(web_port, "yamweb_circuit_open_total", attempts=8)
        check("retry_idempotency_and_circuit_breaker",
              st_fl == 200 and st_fp1 == 503 and (after_p - before_p) == 1 and cb_open_seen and cb_m >= 1,
              f"failover_retry={st_fl} post_hits={after_p - before_p} cb_open={cb_open_seen} cb_m={cb_m}")

        # 7. canary_splits_pinning_and_mirror
        st_ch, h_ch, b_ch = raw_http_bytes(web_port, "GET", "/api/c?a=1", {"Host": "canary.corp.local", "X-Canary": "1"})
        st_cc, h_cc, b_cc = raw_http_bytes(web_port, "GET", "/api/c", {"Host": "canary.corp.local", "Cookie": "yw_canary=yes"})
        st_cq, h_cq, b_cq = raw_http_bytes(web_port, "GET", "/api/c?c=1", {"Host": "canary.corp.local"})
        seen_tags = set()
        for _ in range(10):
            _, _, bw = raw_http_bytes(web_port, "GET", "/api/c", {"Host": "canary.corp.local"})
            seen_tags.add(json.loads(bw.decode("utf-8")).get("backend", ""))
        time.sleep(0.6)
        mir_seen = any(r["headers"].get("x-yamweb-mirror") == "1" for r in b_mirror.requests)
        mir_m = max_metric(web_port, "yamweb_mirror_requests_total", attempts=8)
        ok7 = (
            st_ch == 200 and h_ch.get("x-yamweb-canary") == "canary" and json.loads(b_ch)["backend"] == "canary"
            and st_cc == 200 and json.loads(b_cc)["backend"] == "canary"
            and st_cq == 200 and json.loads(b_cq)["backend"] == "canary"
            and {"main", "canary"}.issubset(seen_tags)
            and mir_seen and mir_m >= 1
        )
        check("canary_splits_pinning_and_mirror", ok7,
              f"hdr={h_ch.get('x-yamweb-canary')} tags={sorted(seen_tags)} mirror={mir_seen} mir_m={mir_m}")

        # 8. edge_auth_acl_basic_jwt_cors
        st_acl, _, _ = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "acl.corp.local"})
        st_b401, _, _ = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "basic.corp.local"})
        bcred = base64.b64encode(b"admin:s3cr3t").decode("ascii")
        st_b200, _, _ = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "basic.corp.local", "Authorization": f"Basic {bcred}"})
        st_cors, h_cors, _ = raw_http_bytes(web_port, "OPTIONS", "/api/x", {
            "Host": "basic.corp.local",
            "Origin": "https://app.example.com",
            "Access-Control-Request-Method": "GET",
        })
        now = int(time.time())
        t_hs = make_jwt("HS256", {"sub": "u-hs", "iss": "yam-idp", "aud": "yam-api", "exp": now + 600}, "yamweb-hs256-secret-key")
        t_hs_exp = make_jwt("HS256", {"sub": "u-hs", "iss": "yam-idp", "aud": "yam-api", "exp": now - 60}, "yamweb-hs256-secret-key")
        t_rs = make_jwt("RS256", {"sub": "u-rs", "exp": now + 600}, rsa_priv)
        t_ed = make_jwt("EdDSA", {"sub": "u-ed", "exp": now + 600}, ed_priv)
        st_hs, _, b_hs = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "hs.corp.local", "Authorization": f"Bearer {t_hs}"})
        st_he, _, _ = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "hs.corp.local", "Authorization": f"Bearer {t_hs_exp}"})
        st_rs, _, b_rs = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "rs.corp.local", "Authorization": f"Bearer {t_rs}"})
        st_ed, _, b_ed = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "ed.corp.local", "Authorization": f"Bearer {t_ed}"})
        st_ar0, _, _ = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "ar.corp.local"})
        st_ar1, _, b_ar1 = raw_http_bytes(web_port, "GET", "/api/x", {"Host": "ar.corp.local", "X-Gate-Token": "secret-ok"})
        ok8 = (
            st_acl == 403 and st_b401 == 401 and st_b200 == 200
            and st_cors == 204 and h_cors.get("access-control-allow-origin") == "https://app.example.com"
            and st_hs == 200 and json.loads(b_hs)["headers"].get("x-auth-sub") == "u-hs"
            and st_he == 401
            and st_rs == 200 and json.loads(b_rs)["headers"].get("x-auth-sub") == "u-rs"
            and st_ed == 200 and json.loads(b_ed)["headers"].get("x-auth-sub") == "u-ed"
            and st_ar0 == 403 and st_ar1 == 200 and json.loads(b_ar1)["headers"].get("auth-user") == "alice"
        )
        check("edge_auth_acl_basic_jwt_cors", ok8,
              f"acl={st_acl} basic={st_b401}/{st_b200} cors={st_cors} hs={st_hs}/{st_he} rs={st_rs} ed={st_ed} ar={st_ar0}/{st_ar1}")

        # 9. waf_smuggling_ratelimit_and_ban
        st_smg, _, _ = raw_http_bytes(web_port, "POST", "/api/x", {
            "Host": "hdr.corp.local",
            "Transfer-Encoding": "chunked",
            "Content-Length": "5",
        }, body=b"0\r\n\r\n")
        # Send burst over a single keep-alive socket so all requests hit the same worker token bucket
        got_429 = False
        ra_hdr = ""
        try:
            rs_rl = socket.create_connection(("127.0.0.1", web_port), timeout=10.0)
            rs_rl.settimeout(5.0)
            for _ in range(4):
                rs_rl.sendall(b"GET /api/rl HTTP/1.1\r\nHost: rl.corp.local\r\nX-API-Key: k-burst\r\nConnection: keep-alive\r\n\r\n")
                resp_b = bytearray()
                while True:
                    ch = rs_rl.recv(16384)
                    if not ch:
                        break
                    resp_b.extend(ch)
                    sep = resp_b.find(b"\r\n\r\n")
                    if sep >= 0:
                        ht = resp_b[:sep].decode("latin1", "replace")
                        m = re.search(r"(?im)^content-length:\s*(\d+)\s*$", ht)
                        if m and len(resp_b) >= sep + 4 + int(m.group(1)):
                            break
                if b" 429 " in bytes(resp_b[:40]):
                    got_429 = True
                    m_ra = re.search(rb"(?im)^retry-after:\s*(\S+)", bytes(resp_b))
                    ra_hdr = m_ra.group(1).decode("ascii", "replace") if m_ra else ""
                    break
            rs_rl.close()
        except Exception as e:
            print(f"[PROXY-PROBE] rl err: {e}", flush=True)
        st_wd, h_wd, _ = raw_http_bytes(web_port, "GET", "/api/q?x=UNION%20SELECT", {"Host": "wafdet.corp.local"})
        # Trigger strikes and verify subsequent clean request on banning worker returns 403 ip_banned
        got_banned = False
        for _ in range(6):
            raw_http_bytes(web_port, "GET", "/api/q?x=UNION%20SELECT", {"Host": "wafban.corp.local"})
            for _ in range(4):
                sb, _, bb = raw_http_bytes(web_port, "GET", "/api/clean", {"Host": "wafban.corp.local"})
                if sb == 403 and b"ip_banned" in bb:
                    got_banned = True
                    break
            if got_banned:
                break
        check("waf_smuggling_ratelimit_and_ban",
              st_smg == 400 and got_429 and bool(ra_hdr) and st_wd == 200
              and "detect:sqli" in h_wd.get("x-yamweb-waf", "") and got_banned,
              f"smug={st_smg} 429={got_429}:ra={ra_hdr} det={st_wd}:{h_wd.get('x-yamweb-waf')} banned={got_banned}")

        # 10. metrics_and_waf_audit_log
        waf_log = run_serial_cmd(ser, "cat /var/log/yamweb_waf.jsonl", "sqli", timeout=15.0)
        bans_log = run_serial_cmd(ser, "cat /var/lib/yamweb/yfw_bans.jsonl", "sqli", timeout=15.0)
        m_rl = max_metric(web_port, "yamweb_rate_limited_total", attempts=8)
        m_det = max_metric(web_port, "yamweb_waf_detected_total", attempts=8)
        m_ban = max_metric(web_port, "yamweb_waf_bans_total", attempts=8)
        ok10 = ("sqli" in waf_log and "10.0.2.2" in bans_log and m_rl >= 1 and m_det >= 1 and m_ban >= 1)
        check("metrics_and_waf_audit_log", ok10,
              f"waf_log={'sqli' in waf_log} bans_log={'10.0.2.2' in bans_log} rl={m_rl} det={m_det} ban={m_ban}")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        for srv in (b_main, b_canary, b_mirror, b_mtls, b_ws, b_grpc):
            try:
                srv.stop()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    print(f"[PROXY-PROBE] RESULT {passed}/{total}", flush=True)
    if passed != total:
        sys.exit(1)


if __name__ == "__main__":
    main()
