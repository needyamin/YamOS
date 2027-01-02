#!/usr/bin/env python3
"""Automated QEMU verification gate for YamWeb hybrid two-tier content cache.

Boots build/yamkernel.iso with a scratch FAT32 disk carrying cache-enabled site
configs backed by a local HTTP origin server (reachable via 10.0.2.2) and tests:

  1. two_tier_hit_disk_crc32c         MISS -> HIT, Age, sorted query, disk CRC32C tamper detect
  2. rfc9111_directives_and_set_cookie s-maxage, no-store, private, Set-Cookie bypass, Expires, immutable
  3. vary_secondary_key_indexing      Vary: Accept-Encoding, X-Locale isolation + Vary: * bypass
  4. conditional_revalidation_304     client If-None-Match -> 304, upstream 304 -> REVALIDATED
  5. stampede_singleflight_collapse   4 concurrent clients on slow uncached URL -> 1 origin fetch
  6. stale_while_revalidate_nonblocking expired within SWR window -> immediate UPDATING, bg refresh -> HIT
  7. stale_if_error_and_microcache    expired + origin 503 -> STALE; dynamic microcache TTL
  8. range_slicing_206                fixed slice caching serves 206 sub-ranges without extra origin hits
  9. purge_url_prefix_and_tags        instant purge by exact URL, prefix, and Cache-Tag/Surrogate-Key
 10. background_cache_warmer          configured warm URLs + /__admin/cache/warm -> first GET is HIT
 11. quota_lru_eviction_and_inactive  quota & inactive TTL eviction unlinks disk files & updates counters
 12. admin_csrf_rbac_purge_and_metrics Admin :80 CSRF/auth gated purge API + /metrics counters
"""
import argparse
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


class CacheOriginServer:
    """HTTP origin tracking per-path hit counts, validators, and toggleable state."""

    def __init__(self, port):
        self.port = port
        self.lock = threading.Lock()
        self.hits = {}
        self.versions = {}
        self.fail_503 = False
        self.slow_s = 0.45
        self.reval_304 = False
        self.range_hits = []
        self.blob = bytes((i * 37 + 13) & 0xFF for i in range(98304))  # 96 KiB
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _bump(self, key):
                with outer.lock:
                    outer.hits[key] = outer.hits.get(key, 0) + 1
                    return outer.hits[key]

            def _ver(self, key):
                with outer.lock:
                    return outer.versions.get(key, 1)

            def _send(self, code, body_bytes, ctype="text/plain", headers=None):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD" and body_bytes:
                    self.wfile.write(body_bytes)

            def do_GET(self):
                raw_path = self.path
                base = raw_path.split("?", 1)[0]

                if base == "/proxy/basic":
                    n = self._bump("basic")
                    b = f"basic-hit-{n}".encode()
                    self._send(200, b, headers={"Cache-Control": "public, max-age=30", "ETag": f'"b-{n}"'})
                    return

                if base == "/proxy/big20k":
                    n = self._bump("big20k")
                    b = (f"BIG20K-{n}-" + ("Z" * 20480)).encode()
                    self._send(200, b, headers={"Cache-Control": "public, max-age=30"})
                    return

                if base == "/proxy/smax":
                    n = self._bump("smax")
                    self._send(200, f"smax-{n}".encode(), headers={"Cache-Control": "max-age=0, s-maxage=30"})
                    return

                if base == "/proxy/nostore":
                    n = self._bump("nostore")
                    self._send(200, f"ns-{n}".encode(), headers={"Cache-Control": "no-store"})
                    return

                if base == "/proxy/private":
                    n = self._bump("private")
                    self._send(200, f"priv-{n}".encode(), headers={"Cache-Control": "private, max-age=60"})
                    return

                if base == "/proxy/cookie":
                    n = self._bump("cookie")
                    self._send(200, f"ck-{n}".encode(), headers={"Cache-Control": "public, max-age=60", "Set-Cookie": "sid=secret"})
                    return

                if base == "/proxy/expires":
                    n = self._bump("expires")
                    self._send(200, f"exp-{n}".encode(), headers={"Expires": "Wed, 21 Oct 2037 07:28:00 GMT"})
                    return

                if base == "/proxy/immutable":
                    n = self._bump("immutable")
                    self._send(200, f"imm-{n}".encode(), headers={"Cache-Control": "public, max-age=3600, immutable"})
                    return

                if base == "/proxy/vary":
                    loc = self.headers.get("X-Locale", "none")
                    ae = self.headers.get("Accept-Encoding", "identity")
                    n = self._bump(f"vary:{loc}:{ae}")
                    self._send(200, f"loc={loc};ae={ae};n={n}".encode(),
                               headers={"Cache-Control": "public, max-age=30", "Vary": "Accept-Encoding, X-Locale"})
                    return

                if base == "/proxy/varystar":
                    n = self._bump("varystar")
                    self._send(200, f"vs-{n}".encode(), headers={"Cache-Control": "public, max-age=30", "Vary": "*"})
                    return

                if base == "/proxy/reval":
                    inm = self.headers.get("If-None-Match", "")
                    if outer.reval_304 and inm == '"rv-1"':
                        self._bump("reval_304")
                        self._send(304, b"", headers={"Cache-Control": "public, max-age=30", "ETag": '"rv-1"'})
                        return
                    n = self._bump("reval")
                    self._send(200, f"reval-body-{n}".encode(),
                               headers={"Cache-Control": "public, max-age=1", "ETag": '"rv-1"'})
                    return

                if base == "/proxy/stampede":
                    n = self._bump("stampede")
                    time.sleep(outer.slow_s)
                    self._send(200, f"stampede-{n}".encode(), headers={"Cache-Control": "public, max-age=30"})
                    return

                if base == "/proxy/swr":
                    v = self._ver("swr")
                    self._bump("swr")
                    self._send(200, f"swr-v{v}".encode(),
                               headers={"Cache-Control": "public, max-age=1, stale-while-revalidate=30"})
                    return

                if base == "/proxy/sie":
                    if outer.fail_503:
                        self._bump("sie_503")
                        self._send(503, b"origin-down")
                        return
                    n = self._bump("sie")
                    self._send(200, f"sie-ok-{n}".encode(),
                               headers={"Cache-Control": "public, max-age=1, stale-if-error=30"})
                    return

                if base == "/proxy/micro":
                    n = self._bump("micro")
                    self._send(200, f"micro-{n}".encode())
                    return

                if base == "/proxy/blob":
                    rng = self.headers.get("Range", "")
                    with outer.lock:
                        outer.range_hits.append(rng)
                    tot = len(outer.blob)
                    m = re.match(r"bytes=(\d+)-(\d*)", rng)
                    if m:
                        s = int(m.group(1))
                        e = int(m.group(2)) if m.group(2) else tot - 1
                        e = min(e, tot - 1)
                        chunk = outer.blob[s:e + 1]
                        self._send(206, chunk, ctype="application/octet-stream",
                                   headers={"Content-Range": f"bytes {s}-{e}/{tot}",
                                            "Accept-Ranges": "bytes",
                                            "Cache-Control": "public, max-age=60"})
                    else:
                        self._send(200, outer.blob, ctype="application/octet-stream",
                                   headers={"Accept-Ranges": "bytes", "Cache-Control": "public, max-age=60"})
                    return

                if base.startswith("/proxy/tag/"):
                    tag = base.rsplit("/", 1)[1]
                    n = self._bump(f"tag:{tag}")
                    hdr_k = "Surrogate-Key" if tag == "sk" else "Cache-Tag"
                    self._send(200, f"tag-{tag}-{n}".encode(),
                               headers={"Cache-Control": "public, max-age=60", hdr_k: f"{tag},shared"})
                    return

                if base.startswith("/proxy/warm"):
                    n = self._bump(base)
                    self._send(200, f"warm-{base}-{n}".encode(), headers={"Cache-Control": "public, max-age=60"})
                    return

                if base.startswith("/proxy/quota/"):
                    k = base.rsplit("/", 1)[1]
                    n = self._bump(f"quota:{k}")
                    payload = (f"Q{k}-{n}-" + ("X" * 2048)).encode()
                    self._send(200, payload, headers={"Cache-Control": "public, max-age=60"})
                    return

                if base == "/proxy/adminpurge":
                    n = self._bump("adminpurge")
                    self._send(200, f"ap-{n}".encode(), headers={"Cache-Control": "public, max-age=60", "Cache-Tag": "admintag"})
                    return

                self._send(404, b"not-found")

            def do_HEAD(self):
                self.do_GET()

        self.httpd = QuietHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def hit_count(self, key):
        with self.lock:
            return self.hits.get(key, 0)

    def set_version(self, key, v):
        with self.lock:
            self.versions[key] = v


def raw_get(port, host, path, headers=None, timeout=15.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        hdr_lines = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
        if headers:
            for k, v in headers.items():
                hdr_lines += f"{k}: {v}\r\n"
        hdr_lines += "\r\n"
        s.sendall(hdr_lines.encode("latin1"))
        buf = bytearray()
        while True:
            ch = s.recv(65536)
            if not ch:
                break
            buf.extend(ch)
        sep = buf.find(b"\r\n\r\n")
        if sep < 0:
            return 0, {}, b""
        head = buf[:sep].decode("latin1", "replace").split("\r\n")
        code = int(head[0].split(" ", 2)[1])
        hmap = {}
        for ln in head[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hmap[k.strip().lower()] = v.strip()
        return code, hmap, bytes(buf[sep + 4:])
    finally:
        s.close()


def run_serial_cmd(ser, cmd, timeout=12.0):
    start = len(ser.text())
    ser.send_line(cmd)
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        txt = ser.text()[start:]
        if "yam@kernel ~ %" in txt:
            return txt
        time.sleep(0.25)
    return ser.text()[start:]


def admin_login(http_port):
    st, hdrs, body = http_req(http_port, "POST", "/api/admin/login",
                              body={"user": "root", "password": "RootPass123!"}, timeout=15.0)
    if st != 200:
        print(f"[CACHE-PROBE] admin_login failed: st={st} body={body[:120]!r}", flush=True)
        return None, None
    data = json.loads(body)
    csrf = data.get("csrf", "")
    set_ck = {k.lower(): v for k, v in hdrs.items()}.get("set-cookie", "")
    cookie = set_ck.split(";", 1)[0].strip() if set_ck else ""
    return cookie, csrf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args()

    orig_port = pick_free_port()
    http_port = pick_free_port()
    web_port = pick_free_port()
    tls_port = pick_free_port()
    while len({orig_port, http_port, web_port, tls_port}) < 4:
        tls_port = pick_free_port()

    tmp_dir = tempfile.mkdtemp(prefix="yam_cache_")
    scratch_disk = os.path.join(tmp_dir, "fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)

    subprocess.run(["mmd", "-i", scratch_disk, "::/etc/yamos"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mmd", "-i", scratch_disk, "::/etc/yamos/sites"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    svc_local = os.path.join(tmp_dir, "services.conf")
    with open(svc_local, "w", encoding="utf-8", newline="\n") as f:
        f.write("# schema=yamos.config/v1\nyamweb=1\n")
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, svc_local, "::/etc/yamos/services.conf"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", scratch_disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed_local = os.path.join(tmp_dir, "test-seed")
    with open(seed_local, "w", encoding="utf-8", newline="\n") as f:
        f.write("root=RootPass123!\n")
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, seed_local, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sites = {
        "cachetest.toml": f"""host = "cachetest"
upstream = "10.0.2.2:{orig_port}"
proxy_cache = "on"
proxy_cache_zone = "main"
proxy_cache_lock = "on"
proxy_cache_lock_timeout_ms = "3000"
proxy_cache_default_ttl_s = "2"
proxy_cache_warm_urls = "/proxy/warm/boot"
""",
        "slicetest.toml": f"""host = "slicetest"
upstream = "10.0.2.2:{orig_port}"
proxy_cache = "on"
proxy_cache_zone = "slices"
proxy_cache_slice_size = "32768"
""",
        "quotatest.toml": f"""host = "quotatest"
upstream = "10.0.2.2:{orig_port}"
proxy_cache = "on"
proxy_cache_zone = "quota"
proxy_cache_max_bytes = "5000"
proxy_cache_inactive_s = "3"
""",
    }
    for fname, content in sites.items():
        lp = os.path.join(tmp_dir, fname)
        with open(lp, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        subprocess.run(["mcopy", "-o", "-i", scratch_disk, lp, f"::/etc/yamos/sites/{fname}"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    origin = CacheOriginServer(orig_port)
    origin.start()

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

    def check(name, ok, detail=""):
        checks.append((name, bool(ok)))
        print(f"[CACHE-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

    try:
        dl = time.monotonic() + 20.0
        while time.monotonic() < dl and not os.path.exists(ser_sock):
            time.sleep(0.1)
        ser = SerialPump(ser_sock)

        dl = time.monotonic() + args.timeout
        ready = False
        while time.monotonic() < dl:
            if "System ready" in ser.text():
                time.sleep(2.0)
                ready = True
                break
            time.sleep(0.3)
        if not ready:
            raise RuntimeError("QEMU did not reach System ready")

        # Wait for yamweb & initial warm
        up = False
        for _ in range(60):
            try:
                st, _, body = http_req(web_port, "GET", "/__admin/cache/status", timeout=5.0)
                if st == 200 and '"ok":true' in body:
                    up = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not up:
            print("[CACHE-PROBE] serial tail:\n" + ser.text()[-2500:], flush=True)
            raise RuntimeError("yamweb cache endpoint did not become ready")

        # 1. two_tier_hit_disk_crc32c
        st1, h1, b1 = raw_get(web_port, "cachetest", "/proxy/basic?b=2&a=1")
        st2, h2, b2 = raw_get(web_port, "cachetest", "/proxy/basic?a=1&b=2")
        key_hex = hashlib.sha256(b"http|GET|cachetest|/proxy/basic?a=1&b=2").hexdigest()
        disk_path = f"/var/cache/yamweb/{key_hex[:2]}/{key_hex[2:4]}/{key_hex}"
        ls_out = run_serial_cmd(ser, f"ls {disk_path}")
        disk_exists = key_hex[:12] in ls_out
        # Corrupt Tier-2 disk file (>16 KiB so it is not in Tier-1 SHM) and confirm CRC32C detects tamper & refetches
        st_b1, h_b1, b_b1 = raw_get(web_port, "cachetest", "/proxy/big20k")
        st_b2, h_b2, b_b2 = raw_get(web_port, "cachetest", "/proxy/big20k")
        kb = hashlib.sha256(b"http|GET|cachetest|/proxy/big20k").hexdigest()
        db = f"/var/cache/yamweb/{kb[:2]}/{kb[2:4]}/{kb}"
        run_serial_cmd(ser, f"write {db} CORRUPT")
        st_b3, h_b3, b_b3 = raw_get(web_port, "cachetest", "/proxy/big20k")
        ok1 = (st1 == 200 and h1.get("x-cache-status") == "MISS"
               and st2 == 200 and h2.get("x-cache-status") == "HIT"
               and b1 == b2 and int(h2.get("age", "0")) >= 0
               and disk_exists
               and st_b1 == 200 and h_b1.get("x-cache-status") == "MISS"
               and st_b2 == 200 and h_b2.get("x-cache-status") == "HIT" and b_b1 == b_b2
               and st_b3 == 200 and h_b3.get("x-cache-status") == "MISS"
               and b_b3.startswith(b"BIG20K-2-"))
        check("two_tier_hit_disk_crc32c", ok1,
              f"s1={h1.get('x-cache-status')} s2={h2.get('x-cache-status')} disk={disk_exists} t2_hit={h_b2.get('x-cache-status')} tamper_refetch={h_b3.get('x-cache-status')}:{b_b3[:9]!r}")

        # 2. rfc9111_directives_and_set_cookie
        _, hs1, bs1 = raw_get(web_port, "cachetest", "/proxy/smax")
        _, hs2, bs2 = raw_get(web_port, "cachetest", "/proxy/smax")
        _, hn1, _ = raw_get(web_port, "cachetest", "/proxy/nostore")
        _, hn2, _ = raw_get(web_port, "cachetest", "/proxy/nostore")
        _, hp1, _ = raw_get(web_port, "cachetest", "/proxy/private")
        _, hp2, _ = raw_get(web_port, "cachetest", "/proxy/private")
        _, hc1, _ = raw_get(web_port, "cachetest", "/proxy/cookie")
        _, hc2, _ = raw_get(web_port, "cachetest", "/proxy/cookie")
        _, he1, _ = raw_get(web_port, "cachetest", "/proxy/expires")
        _, he2, _ = raw_get(web_port, "cachetest", "/proxy/expires")
        _, hi1, _ = raw_get(web_port, "cachetest", "/proxy/immutable")
        _, hi2, _ = raw_get(web_port, "cachetest", "/proxy/immutable")
        ok2 = (hs1.get("x-cache-status") == "MISS" and hs2.get("x-cache-status") == "HIT" and bs1 == bs2
               and hn1.get("x-cache-status") == "BYPASS" and hn2.get("x-cache-status") == "BYPASS"
               and hp1.get("x-cache-status") == "BYPASS" and hp2.get("x-cache-status") == "BYPASS"
               and hc1.get("x-cache-status") == "BYPASS" and hc2.get("x-cache-status") == "BYPASS"
               and he1.get("x-cache-status") == "MISS" and he2.get("x-cache-status") == "HIT"
               and hi1.get("x-cache-status") == "MISS" and hi2.get("x-cache-status") == "HIT")
        check("rfc9111_directives_and_set_cookie", ok2,
              f"smax={hs2.get('x-cache-status')} ns={hn2.get('x-cache-status')} priv={hp2.get('x-cache-status')} ck={hc2.get('x-cache-status')} exp={he2.get('x-cache-status')} imm={hi2.get('x-cache-status')}")

        # 3. vary_secondary_key_indexing
        _, hv_en1, bv_en1 = raw_get(web_port, "cachetest", "/proxy/vary", {"X-Locale": "en", "Accept-Encoding": "identity"})
        _, hv_fr1, bv_fr1 = raw_get(web_port, "cachetest", "/proxy/vary", {"X-Locale": "fr", "Accept-Encoding": "identity"})
        _, hv_en2, bv_en2 = raw_get(web_port, "cachetest", "/proxy/vary", {"X-Locale": "en", "Accept-Encoding": "identity"})
        _, hv_fr2, bv_fr2 = raw_get(web_port, "cachetest", "/proxy/vary", {"X-Locale": "fr", "Accept-Encoding": "identity"})
        _, hvs1, _ = raw_get(web_port, "cachetest", "/proxy/varystar")
        _, hvs2, _ = raw_get(web_port, "cachetest", "/proxy/varystar")
        ok3 = (hv_en2.get("x-cache-status") == "HIT" and bv_en1 == bv_en2 and b"loc=en" in bv_en2
               and hv_fr2.get("x-cache-status") == "HIT" and bv_fr1 == bv_fr2 and b"loc=fr" in bv_fr2
               and hvs1.get("x-cache-status") == "BYPASS" and hvs2.get("x-cache-status") == "BYPASS")
        check("vary_secondary_key_indexing", ok3,
              f"en={hv_en2.get('x-cache-status')} fr={hv_fr2.get('x-cache-status')} star={hvs2.get('x-cache-status')}")

        # 4. conditional_revalidation_304
        st_rv1, h_rv1, b_rv1 = raw_get(web_port, "cachetest", "/proxy/reval")
        etag_rv = h_rv1.get("etag", "")
        st_304, h_304, b_304 = raw_get(web_port, "cachetest", "/proxy/reval", {"If-None-Match": etag_rv})
        origin.reval_304 = True
        time.sleep(2.2)
        st_rv2, h_rv2, b_rv2 = raw_get(web_port, "cachetest", "/proxy/reval")
        ok4 = (st_rv1 == 200 and st_304 == 304 and h_304.get("x-cache-status") == "HIT"
               and st_rv2 == 200 and h_rv2.get("x-cache-status") == "REVALIDATED"
               and b_rv2 == b_rv1 and origin.hit_count("reval_304") >= 1)
        check("conditional_revalidation_304", ok4,
              f"cli304={st_304} up_status={h_rv2.get('x-cache-status')} rv304_hits={origin.hit_count('reval_304')}")

        # 5. stampede_singleflight_collapse
        results_sp = []
        def do_sp():
            try:
                results_sp.append(raw_get(web_port, "cachetest", "/proxy/stampede", timeout=15.0))
            except Exception as e:
                results_sp.append((0, {"err": str(e)}, b""))
        threads = [threading.Thread(target=do_sp) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        sp_hits = origin.hit_count("stampede")
        sp_codes = [r[0] for r in results_sp]
        sp_statuses = [r[1].get("x-cache-status") for r in results_sp]
        ok5 = (sp_hits == 1 and sp_codes == [200, 200, 200, 200]
               and "MISS" in sp_statuses and "HIT" in sp_statuses)
        check("stampede_singleflight_collapse", ok5,
              f"origin_hits={sp_hits} codes={sp_codes} statuses={sp_statuses}")

        # 6. stale_while_revalidate_nonblocking
        origin.set_version("swr", 1)
        _, h_swr1, b_swr1 = raw_get(web_port, "cachetest", "/proxy/swr")
        time.sleep(2.2)
        origin.set_version("swr", 2)
        _, h_swr2, b_swr2 = raw_get(web_port, "cachetest", "/proxy/swr")
        swr_updated = False
        dl = time.monotonic() + 5.0
        b_swr3 = b""
        while time.monotonic() < dl:
            _, h_swr3, b_swr3 = raw_get(web_port, "cachetest", "/proxy/swr")
            if b_swr3 == b"swr-v2":
                swr_updated = True
                break
            time.sleep(0.3)
        ok6 = (b_swr1 == b"swr-v1" and h_swr2.get("x-cache-status") == "UPDATING"
               and b_swr2 == b"swr-v1" and swr_updated)
        check("stale_while_revalidate_nonblocking", ok6,
              f"s2={h_swr2.get('x-cache-status')}:{b_swr2!r} updated={swr_updated}:{b_swr3!r} origin_hits={origin.hit_count('swr')}")

        # 7. stale_if_error_and_microcache
        origin.fail_503 = False
        _, h_sie1, b_sie1 = raw_get(web_port, "cachetest", "/proxy/sie")
        time.sleep(2.2)
        origin.fail_503 = True
        st_sie2, h_sie2, b_sie2 = raw_get(web_port, "cachetest", "/proxy/sie")
        origin.fail_503 = False
        _, hm1, bm1 = raw_get(web_port, "cachetest", "/proxy/micro")
        _, hm2, bm2 = raw_get(web_port, "cachetest", "/proxy/micro")
        ok7 = (st_sie2 == 200 and h_sie2.get("x-cache-status") == "STALE" and b_sie2 == b_sie1
               and hm1.get("x-cache-status") == "MISS" and hm2.get("x-cache-status") == "HIT" and bm1 == bm2)
        check("stale_if_error_and_microcache", ok7,
              f"sie={st_sie2}:{h_sie2.get('x-cache-status')} micro={hm2.get('x-cache-status')}")

        # 8. range_slicing_206
        origin.range_hits.clear()
        sr1, hr1, br1 = raw_get(web_port, "slicetest", "/proxy/blob", {"Range": "bytes=0-999"})
        sr2, hr2, br2 = raw_get(web_port, "slicetest", "/proxy/blob", {"Range": "bytes=1000-4999"})
        sr3, hr3, br3 = raw_get(web_port, "slicetest", "/proxy/blob", {"Range": "bytes=32768-33767"})
        sr4, hr4, br4 = raw_get(web_port, "slicetest", "/proxy/blob", {"Range": "bytes=33000-34999"})
        ok8 = (sr1 == 206 and br1 == origin.blob[0:1000] and hr1.get("x-cache-status") == "MISS"
               and sr2 == 206 and br2 == origin.blob[1000:5000] and hr2.get("x-cache-status") == "HIT"
               and sr3 == 206 and br3 == origin.blob[32768:33768] and hr3.get("x-cache-status") == "MISS"
               and sr4 == 206 and br4 == origin.blob[33000:35000] and hr4.get("x-cache-status") == "HIT"
               and len(origin.range_hits) == 2)
        check("range_slicing_206", ok8,
              f"origin_ranges={origin.range_hits} s2={hr2.get('x-cache-status')} s4={hr4.get('x-cache-status')}")

        # 9. purge_url_prefix_and_tags
        raw_get(web_port, "cachetest", "/proxy/tag/alpha")
        raw_get(web_port, "cachetest", "/proxy/tag/sk")
        raw_get(web_port, "cachetest", "/proxy/basic?p=1")
        http_req(web_port, "POST", "/__admin/cache/purge", body={"url": "http://cachetest/proxy/basic?p=1"}, timeout=10.0)
        _, hp_u, _ = raw_get(web_port, "cachetest", "/proxy/basic?p=1")
        http_req(web_port, "POST", "/__admin/cache/purge", body={"tag": "alpha"}, timeout=10.0)
        _, hp_t, _ = raw_get(web_port, "cachetest", "/proxy/tag/alpha")
        http_req(web_port, "POST", "/__admin/cache/purge", body={"prefix": "http://cachetest/proxy/tag/"}, timeout=10.0)
        _, hp_p, _ = raw_get(web_port, "cachetest", "/proxy/tag/sk")
        ok9 = (hp_u.get("x-cache-status") == "MISS"
               and hp_t.get("x-cache-status") == "MISS"
               and hp_p.get("x-cache-status") == "MISS")
        check("purge_url_prefix_and_tags", ok9,
              f"url={hp_u.get('x-cache-status')} tag={hp_t.get('x-cache-status')} pfx={hp_p.get('x-cache-status')}")

        # 10. background_cache_warmer
        _, hw_boot, _ = raw_get(web_port, "cachetest", "/proxy/warm/boot")
        http_req(web_port, "POST", "/__admin/cache/warm", body={"host": "cachetest", "path": "/proxy/warm/api"}, timeout=10.0)
        hw_api_st = ""
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            time.sleep(0.3)
            if origin.hit_count("/proxy/warm/api") >= 1:
                _, hw_api, _ = raw_get(web_port, "cachetest", "/proxy/warm/api")
                hw_api_st = hw_api.get("x-cache-status", "")
                break
        ok10 = (hw_boot.get("x-cache-status") == "HIT" and hw_api_st == "HIT")
        check("background_cache_warmer", ok10,
              f"boot={hw_boot.get('x-cache-status')} api={hw_api_st}")

        # 11. quota_lru_eviction_and_inactive
        for i in range(6):
            raw_get(web_port, "quotatest", f"/proxy/quota/{i}")
        st_q, _, b_q = http_req(web_port, "GET", "/__admin/cache/status", timeout=10.0)
        qj = json.loads(b_q) if st_q == 200 else {}
        qzone = next((z for z in qj.get("zones", []) if z.get("name") == "quota"), {})
        ev1 = qzone.get("evictions", 0)
        time.sleep(4.2)  # wait past inactive_s=3 + sweeper tick
        st_q2, _, b_q2 = http_req(web_port, "GET", "/__admin/cache/status", timeout=10.0)
        qj2 = json.loads(b_q2) if st_q2 == 200 else {}
        qzone2 = next((z for z in qj2.get("zones", []) if z.get("name") == "quota"), {})
        ok11 = (ev1 >= 1 and qzone2.get("t2_items", 99) == 0)
        check("quota_lru_eviction_and_inactive", ok11,
              f"evictions={ev1} after_inactive_items={qzone2.get('t2_items')}")

        # 12. admin_csrf_rbac_purge_and_metrics
        raw_get(web_port, "cachetest", "/proxy/adminpurge")
        st_unauth, _, _ = http_req(http_port, "POST", "/api/admin/cache/purge", body={"tag": "admintag"}, timeout=10.0)
        cookie, csrf = admin_login(http_port)
        st_nocsrf, _, _ = http_req(http_port, "POST", "/api/admin/cache/purge",
                                   body={"tag": "admintag"}, cookie=cookie, csrf="badcsrf", timeout=10.0)
        st_astat, _, b_astat = http_req(http_port, "GET", "/api/admin/cache/status",
                                        cookie=cookie, timeout=10.0)
        st_ap, _, b_ap = http_req(http_port, "POST", "/api/admin/cache/purge",
                                  body={"tag": "admintag"}, cookie=cookie, csrf=csrf, timeout=10.0)
        _, h_after_ap, _ = raw_get(web_port, "cachetest", "/proxy/adminpurge")
        st_m, _, b_m = http_req(web_port, "GET", "/metrics", timeout=10.0)
        metrics_ok = (st_m == 200 and 'yamweb_cache_requests_total{zone="main",status="HIT"}' in b_m
                      and 'yamweb_cache_evictions_total{zone="quota"}' in b_m
                      and 'yamweb_cache_purges_total{zone="main"}' in b_m)
        ok12 = (st_unauth == 401 and st_nocsrf == 403 and st_astat == 200 and '"ok":true' in b_astat
                and st_ap == 200 and '"purged":1' in b_ap.replace(" ", "")
                and h_after_ap.get("x-cache-status") == "MISS" and metrics_ok)
        check("admin_csrf_rbac_purge_and_metrics", ok12,
              f"unauth={st_unauth} nocsrf={st_nocsrf} astat={st_astat} ap={st_ap}:{b_ap[:60]} after={h_after_ap.get('x-cache-status')} metrics={metrics_ok}")

    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            pass
        try:
            origin.stop()
        except Exception:
            pass
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    print(f"[CACHE-PROBE] RESULT: {passed}/{total} passed", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
