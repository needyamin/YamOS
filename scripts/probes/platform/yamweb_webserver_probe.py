#!/usr/bin/env python3
"""Automated QEMU verification gate for YamWeb HTTP web server features.

Boots build/yamkernel.iso with a scratch FAT32 disk carrying virtual-host
configs, static/binary/precompressed assets, a self-signed wildcard TLS
certificate (*.wild.local), and minimal capability-sandboxed Wasm edge filters.
Verifies:

  1. vhost_routing_precedence     exact (=), pref (^~ over ~), glob (~), alias, wildcard SNI host
  2. rewrite_redirect_strip       301 preserve-query, 308 drop-query, strip_prefix to upstream
  3. routing_trace_and_access_log X-YamWeb-Route header + /var/log/yamweb_access.jsonl schema
  4. try_files_and_confinement    $uri / spa fallback + 403 on .., dotfile, encoded traversal
  5. static_range_206_and_binary  NUL-bearing binary, Range 206/416, If-None-Match 304, HEAD
  6. compression_pregz_and_deflate precompressed .gz sidecar + dynamic gzip/deflate JSON
  7. mime_error_page_autoindex_sechdrs MIME types, custom 404/JSON error, autoindex HTML/JSON, security headers
  8. h2_binary_and_rapid_reset    binary HTTP/2 DATA transfer + RST_STREAM flood -> GOAWAY ENHANCE_YOUR_CALM
  9. tls_wildcard_sni_ocsp_hsm    wildcard TLS SNI, /__admin/certs, pkcs11: HSM bind, /__admin/acme/renew
 10. wasm_edge_filter_and_trap    Wasm allow (41), deny (403), redirect (301), fuel trap (503) + metric
"""
import argparse
import gzip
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
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, pick_free_port  # noqa: E402
from scripts.probes.platform.web_db_probe import build_h2_frame, parse_h2_frames  # noqa: E402


# Minimal raw Wasm modules matching src/os/lib/netp9/wasm_mini.c
WASM_MUL_ADD = bytes([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x0a, 0x01, 0x06, 0x68, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x00, 0x00,
    0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41, 0x02, 0x6c, 0x41, 0x01, 0x6a, 0x0b,
])

WASM_LOOP = bytes([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x0a, 0x01, 0x06, 0x68, 0x61, 0x6e, 0x64, 0x6c, 0x65, 0x00, 0x00,
    0x0a, 0x12, 0x01, 0x10, 0x00,
    0x20, 0x00, 0x03, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b,
])


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


class EchoUpstream:
    """Tiny HTTP/1.1 upstream echoing the received path and padding JSON for compression checks."""

    def __init__(self, port: int):
        self.port = port
        self.seen_paths = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                with outer._lock:
                    outer.seen_paths.append(self.path)
                payload = json.dumps({
                    "ok": True,
                    "upstream_path": self.path,
                    "pad": "yamweb-compression-payload-" * 16,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

        self.httpd = QuietHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def raw_http_bytes(port: int, method: str, path: str, headers=None, body: bytes = b"",
                   timeout: float = 20.0, use_tls: bool = False, sni: str = ""):
    """Send raw HTTP/1.1 request and return (status, lower_hdrs_dict, raw_body_bytes)."""
    hdrs = dict(headers or {})
    if "Connection" not in hdrs and "connection" not in {k.lower() for k in hdrs}:
        hdrs["Connection"] = "close"
    if body and "content-length" not in {k.lower() for k in hdrs}:
        hdrs["Content-Length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1"]
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body

    raw_s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s = raw_s
    try:
        if use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            s = ctx.wrap_socket(raw_s, server_hostname=sni or "localhost")
        s.settimeout(timeout)
        s.sendall(req)
        data = bytearray()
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
                head_txt = data[:sep].decode("latin1", "replace")
                m = re.search(r"(?im)^content-length:\s*(\d+)\s*$", head_txt)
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
        raise RuntimeError(f"Malformed HTTP response (got {len(data)} bytes): {bytes(data[:120])!r}")
    hlines = data[:sep].decode("latin1", "replace").split("\r\n")
    st = int(hlines[0].split()[1]) if len(hlines[0].split()) >= 2 else 0
    out_h = {}
    for ln in hlines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            out_h[k.strip().lower()] = v.strip()
    return st, out_h, bytes(data[sep + 4:])


def encode_hpack_req_host(method: str, path: str, authority: str) -> bytes:
    out = bytearray()
    if method == "GET":
        out.append(0x82)
    elif method == "POST":
        out.append(0x83)

    def _lit(name: str, val: str):
        nb = name.encode("ascii")
        vb = val.encode("ascii")
        out.append(0x00)
        out.append(len(nb))
        out.extend(nb)
        out.append(len(vb))
        out.extend(vb)

    _lit(":path", path)
    _lit(":authority", authority)
    return bytes(out)


def mmd(disk: str, path: str):
    subprocess.run(["mmd", "-i", disk, f"::{path}"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mcopy_bytes(disk: str, tmp_dir: str, name: str, data: bytes, dst: str):
    lp = os.path.join(tmp_dir, name)
    with open(lp, "wb") as f:
        f.write(data)
    subprocess.run(["mcopy", "-o", "-i", disk, lp, f"::{dst}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def parse_metric(text: str, name: str) -> int:
    m = re.search(rf"(?m)^{re.escape(name)}\s+(\d+)\s*$", text)
    return int(m.group(1)) if m else -1


def strip_ansi(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", s)


def run_serial_cmd(ser: SerialPump, cmd: str, marker: str, timeout: float = 20.0) -> str:
    start_len = len(ser.text())
    ser.send_line(cmd)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = strip_ansi(ser.text()[start_len:])
        if marker in chunk:
            time.sleep(0.4)
            return strip_ansi(ser.text()[start_len:])
        time.sleep(0.25)
    return strip_ansi(ser.text()[start_len:])


def max_metric(port: int, name: str, attempts: int = 8) -> int:
    best = -1
    for _ in range(attempts):
        try:
            _, _, body = raw_http_bytes(port, "GET", "/metrics", {"Host": "localhost"})
            v = parse_metric(body.decode("utf-8", "replace"), name)
            if v > best:
                best = v
            if best >= 1:
                return best
        except Exception:
            pass
        time.sleep(0.1)
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args()

    up_port = pick_free_port()
    http_port = pick_free_port()
    web_port = pick_free_port()
    tls_port = pick_free_port()
    while len({up_port, http_port, web_port, tls_port}) < 4:
        tls_port = pick_free_port()

    tmp_dir = tempfile.mkdtemp(prefix="yam_web_")
    scratch_disk = os.path.join(tmp_dir, "fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)

    # Create directory layout on scratch FAT32 disk
    for d in [
        "/etc/yamos/sites",
        "/etc/yamos/certs",
        "/var/www/webtest",
        "/var/www/webtest/sub",
        "/var/www/wasm",
    ]:
        mmd(scratch_disk, d)

    # Generate self-signed wildcard certificate (*.wild.local)
    wild_crt = os.path.join(tmp_dir, "wild.crt")
    wild_key = os.path.join(tmp_dir, "wild.key")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", wild_key, "-out", wild_crt,
        "-days", "365", "-subj", "/CN=*.wild.local",
        "-addext", "subjectAltName=DNS:*.wild.local",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mcopy_bytes(scratch_disk, tmp_dir, "wild.crt.copy", Path(wild_crt).read_bytes(), "/etc/yamos/certs/wild.crt")
    mcopy_bytes(scratch_disk, tmp_dir, "wild.key.copy", Path(wild_key).read_bytes(), "/etc/yamos/certs/wild.key")

    # Seed static, precompressed, binary, error, SPA, and MIME test assets
    hello_plain = (b"YamWeb static compression check line.\n" * 16)
    hello_gz = gzip.compress(hello_plain)
    bin_data = bytes(i % 251 for i in range(4096))
    assert b"\x00" in bin_data

    mcopy_bytes(scratch_disk, tmp_dir, "hello.txt", hello_plain, "/var/www/webtest/hello.txt")
    mcopy_bytes(scratch_disk, tmp_dir, "hello.txt.gz", hello_gz, "/var/www/webtest/hello.txt.gz")
    mcopy_bytes(scratch_disk, tmp_dir, "bin.dat", bin_data, "/var/www/webtest/bin.dat")
    mcopy_bytes(scratch_disk, tmp_dir, "404.html", b"<html><body>CUSTOM_404_PAGE</body></html>\n", "/var/www/webtest/404.html")
    mcopy_bytes(scratch_disk, tmp_dir, "spa.html", b"<html><body>SPA_FALLBACK_OK</body></html>\n", "/var/www/webtest/spa.html")
    mcopy_bytes(scratch_disk, tmp_dir, "item.txt", b"sub-item-ok\n", "/var/www/webtest/sub/item.txt")
    mcopy_bytes(scratch_disk, tmp_dir, "dot_secret", b"TOP_SECRET_DOTFILE\n", "/var/www/webtest/.secret")
    mcopy_bytes(scratch_disk, tmp_dir, "style.css", b"body{color:#111;}\n", "/var/www/webtest/style.css")
    mcopy_bytes(scratch_disk, tmp_dir, "app.js", b"console.log('ok');\n", "/var/www/webtest/app.js")
    mcopy_bytes(scratch_disk, tmp_dir, "data.json", b'{"ok":true}\n', "/var/www/webtest/data.json")
    mcopy_bytes(scratch_disk, tmp_dir, "icon.svg", b'<svg xmlns="http://www.w3.org/2000/svg"></svg>\n', "/var/www/webtest/icon.svg")

    # Seed Wasm edge filters
    mcopy_bytes(scratch_disk, tmp_dir, "mul_add.wasm", WASM_MUL_ADD, "/var/www/wasm/mul_add.wasm")
    mcopy_bytes(scratch_disk, tmp_dir, "loop.wasm", WASM_LOOP, "/var/www/wasm/loop.wasm")

    # Seed virtual-host configs
    webtest_toml = f"""host = "web.corp.local"
aliases = "alt.corp.local"
doc_root = "/var/www/webtest"
upstream = "10.0.2.2:{up_port}"
route_trace = "on"
security_headers = "strict"
autoindex = "on"
error_page_404 = "/404.html"
try_files = "$uri, $uri/, /spa.html"

[[rewrite]]
id = "rw-old"
pattern = "/old/*"
target = "/new/$1"
flag = "redirect_301"
preserve_query = "true"

[[rewrite]]
id = "rw-dropq"
pattern = "/dropq/*"
target = "/new/$1"
flag = "redirect_308"
preserve_query = "false"

[[location]]
id = "loc-exact"
match = "= /exact"
upstream = "10.0.2.2:{up_port}"

[[location]]
id = "loc-pref-caret"
match = "^~ /pref/"
upstream = "10.0.2.2:{up_port}"

[[location]]
id = "loc-pref-glob"
match = "~ /pref/*.txt"
upstream = "10.0.2.2:{up_port}"

[[location]]
id = "loc-glob"
match = "~ /glob/*.txt"
upstream = "10.0.2.2:{up_port}"

[[location]]
id = "loc-strip"
match = "/strip/"
strip_prefix = "/strip"
upstream = "10.0.2.2:{up_port}"

[[location]]
id = "loc-wasm-allow"
match = "= /wasm/allow"
wasm_filter = "/var/www/wasm/mul_add.wasm"
wasm_fuel = "1000"
wasm_mem_pages = "1"
wasm_redirect = "/wasm-dest"
upstream = "10.0.2.2:{up_port}"

[[location]]
id = "loc-wasm-trap"
match = "= /wasm/trap"
wasm_filter = "/var/www/wasm/loop.wasm"
wasm_fuel = "200"
wasm_mem_pages = "1"
upstream = "10.0.2.2:{up_port}"
"""
    wild_toml = f"""host = "*.wild.local"
doc_root = "/var/www/webtest"
upstream = "10.0.2.2:{up_port}"
tls_cert = "/etc/yamos/certs/wild.crt"
tls_key = "/etc/yamos/certs/wild.key"
tls_policy = "intermediate"
route_trace = "on"
error_format = "json"
autoindex = "json"
"""
    hsm_toml = """host = "hsm.corp.local"
doc_root = "/var/www/webtest"
tls_cert = "/etc/yamos/certs/wild.crt"
tls_key = "pkcs11:token=yamos-hsm;object=tls-edge;type=private"
tls_policy = "modern"
"""
    mcopy_bytes(scratch_disk, tmp_dir, "webtest.toml", webtest_toml.encode("utf-8"), "/etc/yamos/sites/webtest.toml")
    mcopy_bytes(scratch_disk, tmp_dir, "wild.toml", wild_toml.encode("utf-8"), "/etc/yamos/sites/wild.toml")
    mcopy_bytes(scratch_disk, tmp_dir, "hsm.toml", hsm_toml.encode("utf-8"), "/etc/yamos/sites/hsm.toml")
    mcopy_bytes(scratch_disk, tmp_dir, "services.conf", b"# schema=yamos.config/v1\nyamweb=1\n", "/etc/yamos/services.conf")

    upstream = EchoUpstream(up_port)
    upstream.start()

    ser_sock = os.path.join(tmp_dir, "ser.sock")
    qemu_cmd = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cpu", "max",
        "-smp", "4",
        "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:80,hostfwd=tcp:127.0.0.1:{web_port}-:8080,hostfwd=tcp:127.0.0.1:{tls_port}-:443",
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"unix:{ser_sock},server=on,wait=off",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    checks = []

    def check(name: str, ok: bool, detail: str = ""):
        checks.append((name, bool(ok)))
        print(f"[WEB-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

    try:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not os.path.exists(ser_sock):
            time.sleep(0.1)
        ser = SerialPump(ser_sock)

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

        yamweb_up = False
        for _ in range(60):
            try:
                st, _, body = raw_http_bytes(web_port, "GET", "/metrics", {"Host": "localhost"}, timeout=8.0)
                if st == 200 and b"yamweb_" in body:
                    yamweb_up = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not yamweb_up:
            print(ser.text()[-3000:], flush=True)
            raise RuntimeError("yamweb did not become ready")

        # 1. vhost_routing_precedence (ro-1)
        st_ex, h_ex, _ = raw_http_bytes(web_port, "GET", "/exact", {"Host": "web.corp.local"})
        st_pf, h_pf, _ = raw_http_bytes(web_port, "GET", "/pref/foo.txt", {"Host": "web.corp.local"})
        st_gl, h_gl, _ = raw_http_bytes(web_port, "GET", "/glob/a.txt", {"Host": "web.corp.local"})
        st_al, h_al, _ = raw_http_bytes(web_port, "GET", "/exact", {"Host": "alt.corp.local"})
        st_wd, h_wd, _ = raw_http_bytes(web_port, "GET", "/api/ping", {"Host": "app.wild.local"})
        r_ex = h_ex.get("x-yamweb-route", "")
        r_pf = h_pf.get("x-yamweb-route", "")
        r_gl = h_gl.get("x-yamweb-route", "")
        r_al = h_al.get("x-yamweb-route", "")
        r_wd = h_wd.get("x-yamweb-route", "")
        ok_ro1 = (
            st_ex == 200 and "web.corp.local|loc-exact|exact|/exact" in r_ex
            and st_pf == 200 and "loc-pref-caret|pref_prefix|/pref/" in r_pf
            and st_gl == 200 and "loc-glob|glob|/glob/*.txt" in r_gl
            and st_al == 200 and r_al.startswith("web.corp.local|loc-exact|")
            and st_wd == 200 and r_wd.startswith("*.wild.local|")
        )
        check("vhost_routing_precedence", ok_ro1,
              f"ex={st_ex}:{r_ex} pf={st_pf}:{r_pf} gl={st_gl}:{r_gl} al={st_al}:{r_al} wd={st_wd}:{r_wd}")

        # 2. rewrite_redirect_strip (ro-2)
        st_r1, h_r1, _ = raw_http_bytes(web_port, "GET", "/old/x?k=1", {"Host": "web.corp.local"})
        st_r2, h_r2, _ = raw_http_bytes(web_port, "GET", "/dropq/x?k=1", {"Host": "web.corp.local"})
        st_sp, _, b_sp = raw_http_bytes(web_port, "GET", "/strip/hello?q=2", {"Host": "web.corp.local"})
        up_sp = ""
        try:
            up_sp = json.loads(b_sp.decode("utf-8")).get("upstream_path", "")
        except Exception:
            pass
        ok_ro2 = (
            st_r1 == 301 and h_r1.get("location") == "/new/x?k=1"
            and st_r2 == 308 and h_r2.get("location") == "/new/x"
            and st_sp == 200 and up_sp == "/hello?q=2"
        )
        check("rewrite_redirect_strip", ok_ro2,
              f"301={st_r1}:{h_r1.get('location')} 308={st_r2}:{h_r2.get('location')} strip={st_sp}:{up_sp}")

        # 3. routing_trace_and_access_log (ro-3)
        log_out = run_serial_cmd(ser, "cat /var/log/yamweb_access.jsonl", "loc-exact", timeout=15.0)
        parsed_logs = []
        for ln in log_out.splitlines():
            s = ln.strip()
            i0 = s.find("{")
            i1 = s.rfind("}")
            if i0 >= 0 and i1 > i0:
                try:
                    parsed_logs.append(json.loads(s[i0:i1 + 1]))
                except Exception:
                    pass
        schema_hit = any(
            all(k in row for k in ("vhost", "route_id", "matched_prefix", "status", "bytes", "duration_ms"))
            and row.get("route_id") == "loc-exact"
            for row in parsed_logs
        )
        ok_ro3 = (len(r_ex.split("|")) == 4) and schema_hit
        check("routing_trace_and_access_log", ok_ro3, f"trace={r_ex} log_rows={len(parsed_logs)} hit={schema_hit}")

        # 4. try_files_and_confinement (web-4)
        st_tf1, _, b_tf1 = raw_http_bytes(web_port, "GET", "/sub/item.txt", {"Host": "web.corp.local"})
        st_tf2, _, b_tf2 = raw_http_bytes(web_port, "GET", "/missing-spa-route", {"Host": "web.corp.local"})
        st_tr1, _, _ = raw_http_bytes(web_port, "GET", "/static/../etc/passwd", {"Host": "web.corp.local"})
        st_tr2, _, _ = raw_http_bytes(web_port, "GET", "/static/.secret", {"Host": "web.corp.local"})
        st_tr3, _, _ = raw_http_bytes(web_port, "GET", "/static/%2e%2e/secret", {"Host": "web.corp.local"})
        ok_w4 = (
            st_tf1 == 200 and b"sub-item-ok" in b_tf1
            and st_tf2 == 200 and b"SPA_FALLBACK_OK" in b_tf2
            and st_tr1 == 403 and st_tr2 == 403 and st_tr3 == 403
        )
        check("try_files_and_confinement", ok_w4,
              f"uri={st_tf1} spa={st_tf2} dotdot={st_tr1} dotfile={st_tr2} enc={st_tr3}")

        # 5. static_range_206_and_binary (web-5)
        st_bf, h_bf, b_bf = raw_http_bytes(web_port, "GET", "/static/bin.dat", {"Host": "web.corp.local"})
        etag = h_bf.get("etag", "")
        st_rg, h_rg, b_rg = raw_http_bytes(web_port, "GET", "/static/bin.dat",
                                           {"Host": "web.corp.local", "Range": "bytes=100-199"})
        st_416, _, _ = raw_http_bytes(web_port, "GET", "/static/bin.dat",
                                      {"Host": "web.corp.local", "Range": "bytes=99999-100000"})
        st_304, _, b_304 = raw_http_bytes(web_port, "GET", "/static/bin.dat",
                                          {"Host": "web.corp.local", "If-None-Match": etag})
        st_hd, h_hd, b_hd = raw_http_bytes(web_port, "HEAD", "/static/bin.dat", {"Host": "web.corp.local"})
        ok_w5 = (
            st_bf == 200 and b_bf == bin_data
            and h_bf.get("accept-ranges") == "bytes" and bool(etag) and bool(h_bf.get("last-modified"))
            and st_rg == 206 and h_rg.get("content-range") == "bytes 100-199/4096" and b_rg == bin_data[100:200]
            and st_416 == 416
            and st_304 == 304 and len(b_304) == 0
            and st_hd == 200 and h_hd.get("content-length") == "4096" and len(b_hd) == 0
        )
        check("static_range_206_and_binary", ok_w5,
              f"full={st_bf}:{len(b_bf)} rg={st_rg}:{len(b_rg)} 416={st_416} 304={st_304} head={st_hd}:{h_hd.get('content-length')}:{len(b_hd)}")

        # 6. compression_pregz_and_deflate (web-6)
        st_pg, h_pg, b_pg = raw_http_bytes(web_port, "GET", "/static/hello.txt",
                                           {"Host": "web.corp.local", "Accept-Encoding": "gzip"})
        pg_ok = False
        try:
            pg_ok = (gzip.decompress(b_pg) == hello_plain)
        except Exception:
            pass
        st_dg, h_dg, b_dg = raw_http_bytes(web_port, "GET", "/exact",
                                           {"Host": "web.corp.local", "Accept-Encoding": "gzip"})
        dg_ok = False
        try:
            dg_ok = json.loads(gzip.decompress(b_dg).decode("utf-8")).get("ok") is True
        except Exception:
            pass
        st_df, h_df, b_df = raw_http_bytes(web_port, "GET", "/exact",
                                           {"Host": "web.corp.local", "Accept-Encoding": "deflate"})
        df_ok = False
        try:
            df_ok = json.loads(zlib.decompress(b_df).decode("utf-8")).get("ok") is True
        except Exception:
            pass
        ok_w6 = (
            st_pg == 200 and h_pg.get("content-encoding") == "gzip" and "accept-encoding" in h_pg.get("vary", "").lower() and pg_ok
            and st_dg == 200 and h_dg.get("content-encoding") == "gzip" and dg_ok
            and st_df == 200 and h_df.get("content-encoding") == "deflate" and df_ok
        )
        check("compression_pregz_and_deflate", ok_w6,
              f"pregz={st_pg}:{h_pg.get('content-encoding')}:{pg_ok} gzip={st_dg}:{dg_ok} deflate={st_df}:{df_ok}")

        # 7. mime_error_page_autoindex_sechdrs (web-7)
        st_css, h_css, _ = raw_http_bytes(web_port, "GET", "/static/style.css", {"Host": "web.corp.local"})
        st_js, h_js, _ = raw_http_bytes(web_port, "GET", "/static/app.js", {"Host": "web.corp.local"})
        st_jn, h_jn, _ = raw_http_bytes(web_port, "GET", "/static/data.json", {"Host": "web.corp.local"})
        st_sv, h_sv, _ = raw_http_bytes(web_port, "GET", "/static/icon.svg", {"Host": "web.corp.local"})
        st_e4, _, b_e4 = raw_http_bytes(web_port, "GET", "/static/nonexistent.html", {"Host": "web.corp.local"})
        st_ej, h_ej, b_ej = raw_http_bytes(web_port, "GET", "/static/nonexistent.html", {"Host": "app.wild.local"})
        st_ah, h_ah, b_ah = raw_http_bytes(web_port, "GET", "/static/sub/", {"Host": "web.corp.local"})
        st_aj, h_aj, b_aj = raw_http_bytes(web_port, "GET", "/static/sub/", {"Host": "app.wild.local"})
        st_sc, h_sc, _ = raw_http_bytes(tls_port, "GET", "/static/data.json",
                                        {"Host": "web.corp.local"}, use_tls=True, sni="web.corp.local")
        ej_ok = False
        try:
            ej_ok = json.loads(b_ej.decode("utf-8")).get("status") == 404
        except Exception:
            pass
        aj_ok = False
        try:
            aj_parsed = json.loads(b_aj.decode("utf-8"))
            aj_ok = "item.txt" in json.dumps(aj_parsed)
        except Exception:
            pass
        ok_w7 = (
            st_css == 200 and "text/css" in h_css.get("content-type", "")
            and st_js == 200 and "javascript" in h_js.get("content-type", "")
            and st_jn == 200 and "application/json" in h_jn.get("content-type", "")
            and st_sv == 200 and "image/svg+xml" in h_sv.get("content-type", "")
            and st_e4 == 404 and b"CUSTOM_404_PAGE" in b_e4
            and st_ej == 404 and "application/json" in h_ej.get("content-type", "") and ej_ok
            and st_ah == 200 and b"item.txt" in b_ah and "text/html" in h_ah.get("content-type", "")
            and st_aj == 200 and "application/json" in h_aj.get("content-type", "") and aj_ok
            and h_css.get("x-content-type-options") == "nosniff"
            and "x-frame-options" in h_css
            and "referrer-policy" in h_css
            and "content-security-policy" in h_css
            and st_sc == 200 and "strict-transport-security" in h_sc
        )
        check("mime_error_page_autoindex_sechdrs", ok_w7,
              f"mime={h_css.get('content-type')},{h_sv.get('content-type')} e4={st_e4} ej={st_ej}:{ej_ok} ah={st_ah} aj={st_aj}:{aj_ok} hsts={'strict-transport-security' in h_sc}")

        # 8. h2_binary_and_rapid_reset (web-8)
        h2_bin_ok = False
        h2_goaway_code = -1
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            rs = socket.create_connection(("127.0.0.1", tls_port), timeout=15.0)
            ts = ctx.wrap_socket(rs, server_hostname="api.wild.local")
            ts.settimeout(10.0)
            ts.sendall(
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                + build_h2_frame(4, 0, 0, b"")
                + build_h2_frame(8, 0, 0, struct.pack(">I", 65535))
                + build_h2_frame(1, 0x05, 1, encode_hpack_req_host("GET", "/static/bin.dat", "api.wild.local"))
            )
            rx = bytearray()
            s1_data = bytearray()
            s1_done = False
            dl = time.monotonic() + 10.0
            while time.monotonic() < dl and not s1_done:
                chunk = ts.recv(65536)
                if not chunk:
                    break
                rx.extend(chunk)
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
                        s1_data.extend(pay)
                        if fl & 1:
                            s1_done = True
            h2_bin_ok = (bytes(s1_data) == bin_data)
            ts.close()
        except Exception as e:
            print(f"[WEB-PROBE] h2 bin err: {e}", flush=True)

        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            rs = socket.create_connection(("127.0.0.1", tls_port), timeout=15.0)
            ts = ctx.wrap_socket(rs, server_hostname="api.wild.local")
            ts.settimeout(8.0)
            flood = bytearray(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + build_h2_frame(4, 0, 0, b""))
            for i in range(36):
                flood.extend(build_h2_frame(3, 0, (i * 2) + 1, struct.pack(">I", 8)))
            ts.sendall(bytes(flood))
            rx = bytearray()
            dl = time.monotonic() + 8.0
            while time.monotonic() < dl and h2_goaway_code < 0:
                try:
                    chunk = ts.recv(16384)
                except socket.timeout:
                    break
                if not chunk:
                    break
                rx.extend(chunk)
                for ft, fl, sid, pay in parse_h2_frames(bytes(rx)):
                    if ft == 7 and len(pay) >= 8:
                        h2_goaway_code = struct.unpack(">I", pay[4:8])[0]
                        break
            ts.close()
        except Exception as e:
            print(f"[WEB-PROBE] h2 rst err: {e}", flush=True)

        rst_blocked = max_metric(web_port, "yamweb_h2_rst_blocked_total", attempts=8)
        ok_w8 = h2_bin_ok and (h2_goaway_code == 11) and (rst_blocked >= 1)
        check("h2_binary_and_rapid_reset", ok_w8,
              f"bin={h2_bin_ok} goaway={h2_goaway_code} rst_blocked={rst_blocked}")

        # 9. tls_wildcard_sni_ocsp_hsm (web-9)
        sni_ok = False
        try:
            proc_sni = subprocess.run(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{tls_port}", "-servername", "api.wild.local"],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
            )
            sni_out = proc_sni.stdout.decode("utf-8", "replace")
            sni_ok = "*.wild.local" in sni_out
        except Exception as e:
            print(f"[WEB-PROBE] sni err: {e}", flush=True)

        st_ct, _, b_ct = raw_http_bytes(web_port, "GET", "/__admin/certs", {"Host": "localhost"})
        ct_ok = False
        try:
            cj = json.loads(b_ct.decode("utf-8"))
            certs = cj.get("certs", [])
            has_wild = any(c.get("host") == "*.wild.local" and c.get("cert_info", {}).get("ok") and c.get("cert_info", {}).get("days_left", 0) > 0 for c in certs)
            has_hsm = any(c.get("host") == "hsm.corp.local" and c.get("hsm", {}).get("ok") and c.get("hsm", {}).get("non_exportable") is True for c in certs)
            ct_ok = cj.get("ok") is True and has_wild and has_hsm
        except Exception:
            pass

        hsm_req = json.dumps({
            "host": "hsm.corp.local",
            "key_path": "pkcs11:token=yamos-hsm;object=tls-edge;type=private",
            "tls_policy": "modern",
        }).encode("utf-8")
        st_hs, _, b_hs = raw_http_bytes(web_port, "POST", "/__admin/sni",
                                        {"Host": "localhost", "Content-Type": "application/json"}, body=hsm_req)
        hs_ok = False
        try:
            hj = json.loads(b_hs.decode("utf-8"))
            hs_ok = (st_hs == 200 and hj.get("ok") is True and hj.get("non_exportable") is True)
        except Exception:
            pass

        st_ac, _, b_ac = raw_http_bytes(web_port, "POST", "/__admin/acme/renew",
                                        {"Host": "localhost", "Content-Type": "application/json"}, body=b"{}")
        ac_ok = False
        try:
            ac_ok = (st_ac == 200 and json.loads(b_ac.decode("utf-8")).get("ok") is True)
        except Exception:
            pass

        ok_w9 = sni_ok and ct_ok and hs_ok and ac_ok
        check("tls_wildcard_sni_ocsp_hsm", ok_w9,
              f"sni={sni_ok} certs={st_ct}:{ct_ok} hsm_post={st_hs}:{hs_ok} acme_renew={st_ac}:{ac_ok}")

        # 10. wasm_edge_filter_and_trap (web-10)
        st_wa, h_wa, _ = raw_http_bytes(web_port, "GET", "/wasm/allow?arg=20", {"Host": "web.corp.local"})
        st_wd2, h_wd2, _ = raw_http_bytes(web_port, "GET", "/wasm/allow?arg=201", {"Host": "web.corp.local"})
        st_wr, h_wr, _ = raw_http_bytes(web_port, "GET", "/wasm/allow?arg=150", {"Host": "web.corp.local"})
        st_wt, h_wt, _ = raw_http_bytes(web_port, "GET", "/wasm/trap", {"Host": "web.corp.local"})
        wasm_traps = max_metric(web_port, "yamweb_wasm_traps_total", attempts=8)
        ok_w10 = (
            st_wa == 200 and h_wa.get("x-yamweb-wasm") == "allow" and h_wa.get("x-yamweb-wasm-code") == "41"
            and st_wd2 == 403 and h_wd2.get("x-yamweb-wasm") == "deny"
            and st_wr == 301 and h_wr.get("x-yamweb-wasm") == "redirect" and h_wr.get("location") == "/wasm-dest"
            and st_wt == 503 and h_wt.get("x-yamweb-wasm") == "trap"
            and wasm_traps >= 1
        )
        check("wasm_edge_filter_and_trap", ok_w10,
              f"allow={st_wa}:{h_wa.get('x-yamweb-wasm-code')} deny={st_wd2} redir={st_wr}:{h_wr.get('location')} trap={st_wt} metric={wasm_traps}")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        upstream.stop()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    print(f"[WEB-PROBE] RESULT {passed}/{total}", flush=True)
    if passed != total:
        sys.exit(1)


if __name__ == "__main__":
    main()
