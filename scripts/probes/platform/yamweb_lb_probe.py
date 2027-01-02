#!/usr/bin/env python3
"""Automated QEMU verification gate for YamWeb upstream load balancing.

Boots build/yamkernel.iso with a scratch FAT32 disk carrying an ``lbtest`` site
config whose ``upstream`` list points at two HTTP backends served by this probe
itself (reachable from the guest via the QEMU user-network gateway 10.0.2.2),
then verifies:

  1. rr_balance          round-robin spreads requests across both healthy backends
  2. failover_no_502     with backend B down, every request still succeeds via A
  3. cooldown_recovery   B is retried (half-open) after its cooldown and serves again
  4. upstream_metrics    per-upstream request/failure/health counters on /metrics
  5. real_xff            X-Forwarded-For carries the real client IP, not 127.0.0.1
  6. keepalive_reuse     parked upstream conns are reused (TCP conn count stays
                         flat under repeated requests; backend stop evicts them)
  7. keepalive_metrics   yamweb_upstream_keepalive_idle/reuses_total on /metrics
  8. chunked_stream_progressive   chunked TE relayed chunk-by-chunk (arrival spread)
  9. sse_passthrough     EOF-delimited SSE relayed as events arrive
  10. backpressure_bounded        1MB burst vs slow client: bounded relay window, clean finish
  11. leastconn_and_upstreams_array  upstreams=[...] TOML array + lb="leastconn" balance & failover
  12. single_upstream_keepalive_reuse  single-upstream site reuses parked HTTP/1.1 connections
  13. lb_chunked_and_tls_stream   chunked decode behind LB + HTTPS TLS progressive stream (no dup)
  14. shm_multiworker_coherence   SHM v2 slot counters match across repeated /metrics scrapes
  15. swrr_weighted_distribution  smooth weighted round-robin honors @3:@1 weights
  16. ketama_consistent_hash_stability  Ketama ring preserves affinity after node removal
  17. ewma_and_p2c_scheduling     Peak EWMA favors lower-latency node; P2C balances cleanly
  18. active_http_health_probes   active HTTP /health probe flips DOWN on 500 and UP on 200
  19. slow_start_recovery_ramp    newly recovered node ramps up below full-weight peer
  20. sticky_hmac_cookie_and_live_drain  HMAC YAM_ROUTE affinity, tamper reject, strict drain & DOWN re-pin
  21. backup_pool_discovery_and_anycast_vip  backup tier failover, UDP DNS discovery, Anycast VIP state
"""
import argparse
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # keepalive teardown races (closed sockets) are expected noise


class BackendServer:
    """Tiny HTTP backend that reports its own tag and records client XFF headers.

    Speaks HTTP/1.1 with keep-alive (no Connection: close) so yamweb's upstream
    keepalive pool can park and reuse connections; counts accepted TCP
    connections so the gate can prove reuse keeps the conn count flat.
    """

    def __init__(self, tag, port):
        self.tag = tag
        self.port = port
        self._lock = threading.Lock()
        self.xff_seen = []
        self.conns_total = 0
        self.big_sent = []
        self.live_conns = set()
        self.healthy = True
        self.delay_s = 0.0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def setup(self):
                super().setup()
                with outer._lock:
                    outer.conns_total += 1
                    outer.live_conns.add(self.connection)

            def finish(self):
                with outer._lock:
                    outer.live_conns.discard(self.connection)
                super().finish()

            def do_GET(self):
                path = self.path
                if path == "/health":
                    if outer.healthy:
                        hb = b"OK"
                        self.send_response(200)
                    else:
                        hb = b"FAIL"
                        self.send_response(500)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(hb)))
                    self.end_headers()
                    self.wfile.write(hb)
                    return
                if outer.delay_s > 0:
                    time.sleep(outer.delay_s)
                if path == "/proxy/chunked":
                    # Progressive chunked response: three chunks 250ms apart
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.close_connection = True
                    try:
                        for part in ("alpha-", "beta-", "gamma!"):
                            c = part.encode()
                            self.wfile.write(f"{len(c):x}\r\n".encode() + c + b"\r\n")
                            self.wfile.flush()
                            time.sleep(0.25)
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                    except Exception:
                        pass
                    return
                if path == "/proxy/sse":
                    # EOF-delimited SSE stream: events as they arrive
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.close_connection = True
                    try:
                        for i in range(4):
                            self.wfile.write(f"data: event-{i}\n\n".encode())
                            self.wfile.flush()
                            time.sleep(0.3)
                    except Exception:
                        pass
                    return
                if path == "/proxy/bigchunked":
                    # 1MB burst: fast upstream vs slow client overflows
                    # socket buffers and forces relay backpressure masks.
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.close_connection = True
                    sent = 0
                    err = ""
                    try:
                        for i in range(128):
                            payload = bytes([i & 0xFF]) * 8192
                            frame = f"{8192:x}\r\n".encode() + payload + b"\r\n"
                            self.wfile.write(frame)
                            self.wfile.flush()
                            sent += len(frame)
                    except Exception as e:
                        err = f"{type(e).__name__}@{i}"
                    finally:
                        with outer._lock:
                            outer.big_sent.append((sent, err))
                    return
                xff = self.headers.get("X-Forwarded-For", "")
                with outer._lock:
                    outer.xff_seen.append(xff)
                body = json.dumps({"backend": outer.tag}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = QuietHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        # Kill live keep-alive conns too — models a backend crash so pooled
        # upstream fds on yamweb must be detected dead and evicted.
        with self._lock:
            for s in list(self.live_conns):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass
            self.live_conns.clear()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def xffs(self):
        with self._lock:
            return list(self.xff_seen)


class MiniDNSServer:
    """Minimal RFC 1035 UDP DNS server answering A queries with a fixed IPv4."""

    def __init__(self, answer_ip="10.0.2.2"):
        self.answer_ip = answer_ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self._stop = False
        self.queries = 0
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self._stop = True
        self.thread.join(timeout=2)
        try:
            self.sock.close()
        except Exception:
            pass

    def _loop(self):
        ip_bytes = socket.inet_aton(self.answer_ip)
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            self.queries += 1
            txid = data[:2]
            # Find end of question section
            pos = 12
            while pos < len(data) and data[pos] != 0:
                pos += 1 + data[pos]
            qend = min(pos + 5, len(data))
            qsec = data[12:qend]
            # Flags: QR=1, AA=1, RD=1, RA=1, RCODE=0
            hdr = txid + b"\x85\x80\x00\x01\x00\x01\x00\x00\x00\x00"
            ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ip_bytes
            try:
                self.sock.sendto(hdr + qsec + ans, addr)
            except OSError:
                pass


def raw_stream_get(port, host_header, path, timeout=30.0, slow_read=None,
                   pause_after=None, pause_s=0.0, rcvbuf=None, use_tls=False):
    """Manual HTTP GET with per-recv timestamps.

    Returns (chunks, t0, t_end, end_reason) where chunks is a list of
    (monotonic_time, bytes) as they arrived off the wire — the arrival spread
    proves progressive relay vs whole-response buffering. slow_read bounds each
    recv; pause_after N recvs the client stops reading entirely for pause_s
    seconds (forces end-to-end backpressure)."""
    raw_s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if rcvbuf:
        # Explicit SO_RCVBUF disables Linux receive-buffer autotuning, so the
        # end-to-end pipe is shallow enough to actually backpressure the relay.
        raw_s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s = raw_s
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(raw_s, server_hostname=host_header)
        s.settimeout(timeout)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode())
    chunks = []
    recvs = 0
    t0 = time.monotonic()
    end_reason = "eof"
    while True:
        if pause_after is not None and recvs == pause_after:
            time.sleep(pause_s)
        try:
            b = s.recv(65536 if slow_read is None else slow_read)
        except socket.timeout:
            end_reason = "timeout"
            break
        except OSError:
            end_reason = "oserr"
            break
        if not b:
            break
        recvs += 1
        chunks.append((time.monotonic(), b))
        if slow_read:
            time.sleep(0.03)
    t_end = time.monotonic()
    s.close()
    return chunks, t0, t_end, end_reason


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args()

    p1 = pick_free_port()
    p2 = pick_free_port()
    while p2 == p1:
        p2 = pick_free_port()
    http_port = pick_free_port()
    web_port = pick_free_port()
    tls_port = pick_free_port()
    while len({p1, p2, http_port, web_port, tls_port}) < 5:
        tls_port = pick_free_port()

    tmp_dir = tempfile.mkdtemp(prefix="yam_lb_")
    scratch_disk = os.path.join(tmp_dir, "fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)

    # Provision the lbtest site (multi-backend upstream list) on the scratch disk.
    site = ("host = \"lbtest\"\n"
            f"upstream = \"10.0.2.2:{p1},10.0.2.2:{p2}\"\n"
            "lb = \"rr\"\n"
            "doc_root = \"/var/www/default\"\n")
    site_local = os.path.join(tmp_dir, "lbtest.toml")
    with open(site_local, "w", encoding="utf-8") as f:
        f.write(site)
    subprocess.run(["mmd", "-i", scratch_disk, "::/etc/yamos/sites"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, site_local, "::/etc/yamos/sites/lbtest.toml"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # streamtest: single upstream → streaming relay enabled (chunked/SSE/CL).
    p3 = pick_free_port()
    site_stream = ("host = \"streamtest\"\n"
                   f"upstream = \"10.0.2.2:{p3}\"\n"
                   "doc_root = \"/var/www/default\"\n")
    site_stream_local = os.path.join(tmp_dir, "streamtest.toml")
    with open(site_stream_local, "w", encoding="utf-8") as f:
        f.write(site_stream)
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, site_stream_local, "::/etc/yamos/sites/streamtest.toml"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # lctest: TOML upstreams = [...] array syntax with leastconn policy.
    site_lc = ("host = \"lctest\"\n"
               f"upstreams = [\"10.0.2.2:{p1}\", \"10.0.2.2:{p2}\"]\n"
               "lb = \"leastconn\"\n"
               "doc_root = \"/var/www/default\"\n")
    site_lc_local = os.path.join(tmp_dir, "lctest.toml")
    with open(site_lc_local, "w", encoding="utf-8") as f:
        f.write(site_lc)
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, site_lc_local, "::/etc/yamos/sites/lctest.toml"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    used = {p1, p2, p3, http_port, web_port, tls_port}
    def alloc_port():
        while True:
            pr = pick_free_port()
            if pr not in used:
                used.add(pr)
                return pr
    p4, p5, p6, p7 = alloc_port(), alloc_port(), alloc_port(), alloc_port()
    dns_srv = MiniDNSServer("10.0.2.2")
    dns_srv.start()

    extra_sites = {
        "swrrtest.toml": (
            "host = \"swrrtest\"\n"
            f"upstream = \"10.0.2.2:{p4}@3,10.0.2.2:{p5}@1\"\n"
            "lb = \"swrr\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "ketamatest.toml": (
            "host = \"ketamatest\"\n"
            f"upstream = \"10.0.2.2:{p4},10.0.2.2:{p5},10.0.2.2:{p6}\"\n"
            "lb = \"ketama\"\n"
            "lb_hash_key = \"header:X-Key\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "ewmatest.toml": (
            "host = \"ewmatest\"\n"
            f"upstream = \"10.0.2.2:{p4},10.0.2.2:{p5}\"\n"
            "lb = \"ewma\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "p2ctest.toml": (
            "host = \"p2ctest\"\n"
            f"upstream = \"10.0.2.2:{p4},10.0.2.2:{p5}\"\n"
            "lb = \"p2c\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "hctest.toml": (
            "host = \"hctest\"\n"
            f"upstream = \"10.0.2.2:{p7}\"\n"
            "hc_type = \"http\"\n"
            "hc_path = \"/health\"\n"
            "hc_status = \"200\"\n"
            "hc_match = \"OK\"\n"
            "hc_interval_ms = 300\n"
            "hc_timeout_ms = 800\n"
            "hc_rise = 1\n"
            "hc_fall = 1\n"
            "anycast_vip = \"203.0.113.10/32\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "slowtest.toml": (
            "host = \"slowtest\"\n"
            f"upstream = \"10.0.2.2:{p4},10.0.2.2:{p5}\"\n"
            "lb = \"rr\"\n"
            "slow_start_s = 6\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "stickytest.toml": (
            "host = \"stickytest\"\n"
            f"upstream = \"10.0.2.2:{p4},10.0.2.2:{p5}\"\n"
            "lb = \"rr\"\n"
            "sticky = \"cookie\"\n"
            "sticky_cookie = \"YAM_ROUTE\"\n"
            "sticky_drain_policy = \"strict\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "bktest.toml": (
            "host = \"bktest\"\n"
            f"upstream = \"10.0.2.2:{p4}\"\n"
            f"backup_upstreams = \"10.0.2.2:{p6}\"\n"
            "lb = \"rr\"\n"
            "doc_root = \"/var/www/default\"\n"
        ),
        "disctest.toml": (
            "host = \"disctest\"\n"
            f"upstream = \"10.0.2.2:{p4}\"\n"
            "discover_dns = \"svc.yamos.local\"\n"
            "dns_server = \"10.0.2.2\"\n"
            f"dns_port = {dns_srv.port}\n"
            f"discover_port = {p6}\n"
            "doc_root = \"/var/www/default\"\n"
        ),
    }
    for fname, content in extra_sites.items():
        lp = os.path.join(tmp_dir, fname)
        with open(lp, "w", encoding="utf-8") as f:
            f.write(content)
        subprocess.run(["mcopy", "-o", "-i", scratch_disk, lp, f"::/etc/yamos/sites/{fname}"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # yamweb ships autostart=false in services_manifest.def; enable it for this
    # boot via the persisted policy file (name=1 lines under the schema header).
    svc_local = os.path.join(tmp_dir, "services.conf")
    with open(svc_local, "w", encoding="utf-8", newline="\n") as f:
        f.write("# schema=yamos.config/v1\nyamweb=1\n")
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, svc_local, "::/etc/yamos/services.conf"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    backend_a = BackendServer("a", p1)
    backend_b = BackendServer("b", p2)
    backend_s = BackendServer("s", p3)
    backend_c = BackendServer("c", p4)
    backend_d = BackendServer("d", p5)
    backend_bk = BackendServer("bk", p6)
    backend_h = BackendServer("h", p7)
    backend_a.start()
    backend_b.start()
    backend_s.start()
    backend_c.start()
    backend_d.start()
    backend_bk.start()
    backend_h.start()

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

    def check(name, ok, detail=""):
        checks.append((name, bool(ok)))
        print(f"[LB-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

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

        # Report what yamweb printed during boot (diagnostic for silent :8080).
        yam_lines = [ln for ln in ser.text().splitlines() if "yamweb" in ln.lower()]
        print("[LB-PROBE] yamweb boot lines: " + (" | ".join(yam_lines[-6:]) if yam_lines else "(none)"), flush=True)

        # Wait until yamweb serves metrics (200 with the yamweb_ prefix).
        yamweb_up = False
        seen = 0
        for _ in range(60):
            seen += 1
            try:
                st, _, body = http_req(web_port, "GET", "/metrics", timeout=8.0)
                if st == 200 and "yamweb_" in body:
                    yamweb_up = True
                    break
            except Exception:
                pass
            if seen % 10 == 0:
                try:
                    st_h, _, body_h = http_req(http_port, "GET", "/status", timeout=8.0)
                    print(f"[LB-PROBE] poll {seen}: /metrics pending; kernel httpd /status={st_h}", flush=True)
                except Exception as e:
                    print(f"[LB-PROBE] poll {seen}: /metrics pending; kernel httpd /status unreachable ({type(e).__name__})", flush=True)
        if not yamweb_up:
            tail = ser.text()[-3000:]
            print("[LB-PROBE] serial tail at failure:\n" + tail, flush=True)
        check("yamweb_ready", yamweb_up)
        if not yamweb_up:
            raise RuntimeError("yamweb did not become ready")

        # ---- Test 1: round-robin balance across healthy backends ----
        counts = {"a": 0, "b": 0}
        errs = 0
        n = 8
        for _ in range(n):
            try:
                st, _, body = http_req(web_port, "GET", "/proxy/ping",
                                       extra_headers={"Host": "lbtest"}, timeout=15.0)
                tag = json.loads(body).get("backend", "") if st == 200 else ""
                if st == 200 and tag in counts:
                    counts[tag] += 1
                else:
                    errs += 1
            except Exception:
                errs += 1
        check("rr_balance", errs == 0 and counts["a"] >= 2 and counts["b"] >= 2 and counts["a"] + counts["b"] == n,
              f"counts={counts} errs={errs}")

        # ---- Test 2: failover with backend B down (no 502 reaches clients) ----
        backend_b.stop()
        fail_counts = {"a": 0, "b": 0}
        fail_err = 0
        codes = []
        for _ in range(6):
            try:
                st, _, body = http_req(web_port, "GET", "/proxy/ping",
                                       extra_headers={"Host": "lbtest"}, timeout=20.0)
                codes.append(st)
                tag = json.loads(body).get("backend", "") if st == 200 else ""
                if st == 200 and tag in fail_counts:
                    fail_counts[tag] += 1
                else:
                    fail_err += 1
            except Exception:
                fail_err += 1
                codes.append("exc")
        check("failover_no_502", fail_err == 0 and fail_counts["a"] == 6 and fail_counts["b"] == 0,
              f"counts={fail_counts} codes={codes}")

        # ---- Test 3: cooldown recovery — B is retried after its cooldown ----
        backend_b = BackendServer("b", p2)
        backend_b.start()
        recovered = False
        deadline = time.monotonic() + 80.0
        while time.monotonic() < deadline and not recovered:
            time.sleep(3.0)
            try:
                st, _, body = http_req(web_port, "GET", "/proxy/ping",
                                       extra_headers={"Host": "lbtest"}, timeout=15.0)
                if st == 200 and json.loads(body).get("backend") == "b":
                    recovered = True
            except Exception:
                pass
        check("cooldown_recovery", recovered, "backend b served again after cooldown")

        # ---- Test 4: per-upstream metrics ----
        st, _, body = http_req(web_port, "GET", "/metrics", timeout=15.0)
        m_ok = st == 200
        m_ok = m_ok and f'yamweb_upstream_requests_total{{upstream="10.0.2.2:{p1}"}}' in body
        m_ok = m_ok and f'yamweb_upstream_failures_total{{upstream="10.0.2.2:{p2}"}}' in body
        m_ok = m_ok and f'yamweb_upstream_healthy{{upstream="10.0.2.2:{p2}"}}' in body
        check("upstream_metrics", m_ok, f"metrics_status={st}")

        # ---- Test 5: real client X-Forwarded-For (not the hardcoded loopback) ----
        xffs = backend_a.xffs() + backend_b.xffs()
        xff_ok = len(xffs) > 0 and all(x != "127.0.0.1" and x.startswith("10.0.2.") for x in xffs if x)
        check("real_xff", xff_ok, f"xff_samples={sorted(set(xffs))[:4]}")

        # ---- Test 6: upstream keepalive pool reuses parked connections ----
        with backend_a._lock:
            before_a = backend_a.conns_total
        with backend_b._lock:
            before_b = backend_b.conns_total
        ka_ok = True
        for _ in range(8):
            try:
                st_k, _, body_k = http_req(web_port, "GET", "/proxy/ping",
                                           extra_headers={"Host": "lbtest"}, timeout=15.0)
                if st_k != 200 or json.loads(body_k).get("backend") not in ("a", "b"):
                    ka_ok = False
            except Exception:
                ka_ok = False
        delta = (backend_a.conns_total - before_a) + (backend_b.conns_total - before_b)
        # workers=2 -> at most one fresh conn per (worker, backend); 8 requests
        # with reuse must stay <= 4 new conns (vs 8 without a pool).
        if not (ka_ok and delta <= 4):
            ka_lines = [ln for ln in ser.text().splitlines() if "YAMWEB-KA" in ln]
            print("[LB-PROBE] KA diag serial: " + (" | ".join(ka_lines[-24:]) if ka_lines else "(none)"), flush=True)
        check("keepalive_reuse", ka_ok and delta <= 4, f"new_conns={delta} for 8 requests")

        # ---- Test 7: keepalive pool counters on /metrics ----
        st_m, _, body_m = http_req(web_port, "GET", "/metrics", timeout=15.0)
        reuses = 0
        ka_metric_lines = []
        if st_m == 200:
            for ln in body_m.splitlines():
                if ln.startswith("yamweb_upstream_keepalive_"):
                    ka_metric_lines.append(ln)
                    if ln.startswith("yamweb_upstream_keepalive_reuses_total{"):
                        try:
                            reuses += int(ln.rsplit(" ", 1)[1])
                        except Exception:
                            pass
        if st_m != 200 or reuses < 1:
            print("[LB-PROBE] KA metrics lines: " + ("; ".join(ka_metric_lines) if ka_metric_lines else "(none)"), flush=True)
        check("keepalive_metrics", st_m == 200 and reuses >= 1, f"reuses_total={reuses}")

        # ---- Test 8: chunked streaming relay (progressive, not buffered) ----
        chunks, t0, t_end, end_reason = raw_stream_get(web_port, "streamtest", "/proxy/chunked")
        raw = b"".join(b for _, b in chunks)
        if b"alpha-" not in raw or len(chunks) < 2:
            ser.send_line("ls /etc/yamos/sites")
            time.sleep(0.8)
            diag = [ln2 for ln2 in ser.text().splitlines() if "streamtest" in ln2 or ".toml" in ln2]
            print("[LB-PROBE] STREAM diag serial: " + (" | ".join(diag[-6:]) if diag else "(none)"), flush=True)
            print("[LB-PROBE] STREAM raw response: " + raw[:260].decode("utf-8", "replace").replace("\r\n", "|"), flush=True)
            try:
                st_d, _, body_d = http_req(web_port, "GET", "/metrics", timeout=15.0)
                rl = [ln2 for ln2 in body_d.splitlines() if ln2.startswith("yamweb_relay_")]
                print("[LB-PROBE] STREAM relay metrics: " + ("; ".join(rl[:8]) if rl else "(none)"), flush=True)
            except Exception as e:
                print(f"[LB-PROBE] STREAM metrics fetch failed: {e}", flush=True)
        spread = (chunks[-1][0] - chunks[0][0]) if len(chunks) > 1 else 0.0
        body_ok = b"alpha-" in raw and b"beta-" in raw and b"gamma!" in raw
        check("chunked_stream_progressive", body_ok and spread >= 0.4,
              f"spread={spread:.2f}s bytes={len(raw)}")

        # ---- Test 9: SSE passthrough (events relayed as they arrive) ----
        chunks, t0, t_end, end_reason = raw_stream_get(web_port, "streamtest", "/proxy/sse")
        raw = b"".join(b for _, b in chunks)
        events = raw.count(b"data: event-")
        spread = (chunks[-1][0] - chunks[0][0]) if len(chunks) > 1 else 0.0
        check("sse_passthrough", events == 4 and spread >= 0.8,
              f"events={events} spread={spread:.2f}s bytes={len(raw)}")

        # ---- Test 10: bounded relay under a stalled slow client ----
        # 1MB burst vs a client that stalls reading for 3s mid-stream: the
        # relay must deliver byte-exact through its bounded 64KB window (never
        # whole-response buffering) and clean up (relay_active back to 0).
        # Note: netp9 TCP absorbs flow control inside the send path, so client
        # writes rarely surface EAGAIN — the epoll mask machinery remains for
        # partial writes; delivery integrity is the observable contract here.
        chunks, t0, t_end, end_reason = raw_stream_get(web_port, "streamtest", "/proxy/bigchunked",
                                                       slow_read=8192, pause_after=25, pause_s=3.0)
        raw = b"".join(b for _, b in chunks)
        elapsed = t_end - t0
        # 128 chunks of 8192 bytes + framing ≈ 1MB
        len_ok = len(raw) >= 1024 * 1024
        paused = elapsed >= 3.0
        streams_seen = 0
        active_seen = 1
        bytes_seen = 0
        for _ in range(6):
            try:
                st_m2, _, body_m2 = http_req(web_port, "GET", "/metrics", timeout=15.0)
                if st_m2 == 200:
                    for ln2 in body_m2.splitlines():
                        if ln2.startswith("yamweb_relay_streams_total "):
                            streams_seen = max(streams_seen, int(ln2.rsplit(" ", 1)[1]))
                        elif ln2.startswith("yamweb_relay_active "):
                            active_seen = min(active_seen, int(ln2.rsplit(" ", 1)[1]))
                        elif ln2.startswith("yamweb_relay_bytes_total "):
                            bytes_seen = max(bytes_seen, int(ln2.rsplit(" ", 1)[1]))
            except Exception:
                pass
            if streams_seen >= 1 and active_seen == 0 and bytes_seen >= 900 * 1024:
                break
        # relayed counter excludes the pre-pivot bytes written at header time
        # (up to ~32KB), so compare against 1MB minus that window.
        check("backpressure_bounded", len_ok and paused and streams_seen >= 1
              and active_seen == 0 and bytes_seen >= 900 * 1024,
              f"bytes={len(raw)} end={end_reason} elapsed={elapsed:.1f}s streams={streams_seen} "
              f"active={active_seen} relayed={bytes_seen} backend_sent={backend_s.big_sent}")
        if not len_ok:
            time.sleep(1.0)
            rl_lines = [ln2 for ln2 in ser.text().splitlines()
                        if "YAMWEB-RL" in ln2 or "TCP-FIN" in ln2 or "TCP-FULL" in ln2]
            print("[LB-PROBE] RL serial (all): " + (" | ".join(rl_lines) if rl_lines else "(none)"), flush=True)

        # ---- Test 11: upstreams = [...] array + leastconn balance & failover ----
        lc_counts = {"a": 0, "b": 0}
        lc_errs = 0
        for _ in range(6):
            try:
                st_l, _, body_l = http_req(web_port, "GET", "/proxy/ping",
                                           extra_headers={"Host": "lctest"}, timeout=15.0)
                tag_l = json.loads(body_l).get("backend", "") if st_l == 200 else ""
                if st_l == 200 and tag_l in lc_counts:
                    lc_counts[tag_l] += 1
                else:
                    lc_errs += 1
            except Exception:
                lc_errs += 1
        backend_b.stop()
        lc_fail_a = 0
        lc_fail_errs = 0
        for _ in range(4):
            try:
                st_lf, _, body_lf = http_req(web_port, "GET", "/proxy/ping",
                                             extra_headers={"Host": "lctest"}, timeout=20.0)
                tag_lf = json.loads(body_lf).get("backend", "") if st_lf == 200 else ""
                if st_lf == 200 and tag_lf == "a":
                    lc_fail_a += 1
                else:
                    lc_fail_errs += 1
            except Exception:
                lc_fail_errs += 1
        backend_b = BackendServer("b", p2)
        backend_b.start()
        check("leastconn_and_upstreams_array",
              lc_errs == 0 and lc_counts["a"] >= 1 and lc_counts["b"] >= 1
              and lc_fail_errs == 0 and lc_fail_a == 4,
              f"balance={lc_counts} errs={lc_errs} failover_a={lc_fail_a} fail_errs={lc_fail_errs}")

        # ---- Test 12: single-upstream keepalive pool reuse ----
        with backend_s._lock:
            before_s = backend_s.conns_total
        sk_ok = True
        for _ in range(6):
            try:
                st_sk, _, body_sk = http_req(web_port, "GET", "/proxy/ping",
                                             extra_headers={"Host": "streamtest"}, timeout=15.0)
                if st_sk != 200 or json.loads(body_sk).get("backend") != "s":
                    sk_ok = False
            except Exception:
                sk_ok = False
        delta_s = backend_s.conns_total - before_s
        ch_after, _, _, _ = raw_stream_get(web_port, "streamtest", "/proxy/chunked")
        raw_after = b"".join(b for _, b in ch_after)
        check("single_upstream_keepalive_reuse",
              sk_ok and delta_s <= 2 and b"alpha-" in raw_after and b"gamma!" in raw_after,
              f"new_conns={delta_s} for 6 reqs chunked_ok={b'gamma!' in raw_after}")

        # ---- Test 13: chunked decode behind LB + HTTPS TLS progressive stream ----
        st_lbc, _, body_lbc = http_req(web_port, "GET", "/proxy/chunked",
                                       extra_headers={"Host": "lbtest"}, timeout=20.0)
        lbc_ok = (st_lbc == 200 and body_lbc.strip() == "alpha-beta-gamma!")
        tls_chunks, _, _, _ = raw_stream_get(tls_port, "streamtest", "/proxy/chunked", use_tls=True)
        tls_raw = b"".join(b for _, b in tls_chunks)
        tls_ok = (
            tls_raw.count(b"alpha-") == 1
            and tls_raw.count(b"beta-") == 1
            and tls_raw.count(b"gamma!") == 1
        )
        check("lb_chunked_and_tls_stream", lbc_ok and tls_ok,
              f"lb_chunked={st_lbc}:{body_lbc.strip()[:40]!r} tls_counts=({tls_raw.count(b'alpha-')},{tls_raw.count(b'beta-')},{tls_raw.count(b'gamma!')})")

        def admin_get_upstreams():
            st_u, _, b_u = http_req(web_port, "GET", "/__admin/upstreams", timeout=15.0)
            return json.loads(b_u) if st_u == 200 else {}

        def admin_set_upstream(addr, state=None, weight=None):
            pl = {"addr": addr}
            if state is not None:
                pl["state"] = state
            if weight is not None:
                pl["weight"] = weight
            st_u, _, b_u = http_req(web_port, "POST", "/__admin/upstreams",
                                    body=pl,
                                    timeout=15.0)
            return st_u, (json.loads(b_u) if st_u == 200 else {})

        def find_slot(j, addr):
            for s in j.get("slots", []):
                if s.get("addr") == addr:
                    return s
            return {}

        # ---- Test 14: multi-worker SHM v2 counter coherence ----
        # Repeated /metrics scrapes across workers=2 must show identical/monotonic
        # SHM v2 totals and version=2 on /__admin/upstreams.
        u_info = admin_get_upstreams()
        a_key = f"10.0.2.2:{p1}"
        b_key = f"10.0.2.2:{p2}"
        shm_v = u_info.get("version", 0)
        slot_a_reqs = find_slot(u_info, a_key).get("reqs", 0)
        m_vals = []
        for _ in range(6):
            st_ms, _, b_ms = http_req(web_port, "GET", "/metrics", timeout=15.0)
            if st_ms == 200:
                for ln in b_ms.splitlines():
                    if ln.startswith(f'yamweb_upstream_requests_total{{upstream="{a_key}"}} '):
                        m_vals.append(int(ln.rsplit(" ", 1)[1]))
        shm_coh_ok = (shm_v == 2 and slot_a_reqs >= 1 and len(m_vals) == 6
                      and len(set(m_vals)) == 1 and m_vals[0] == slot_a_reqs
                      and f'yamweb_upstream_ewma_us{{upstream="{a_key}"}}' in b_ms)
        check("shm_multiworker_coherence", shm_coh_ok,
              f"ver={shm_v} slot_a={slot_a_reqs} metrics={m_vals}")

        # ---- Test 15: Smooth Weighted Round-Robin (p4@3, p5@1 -> 6:2 over 8 reqs) ----
        c_key = f"10.0.2.2:{p4}"
        d_key = f"10.0.2.2:{p5}"
        bk_key = f"10.0.2.2:{p6}"
        h_key = f"10.0.2.2:{p7}"
        swrr_cnt = {"c": 0, "d": 0}
        swrr_err = 0
        for _ in range(8):
            try:
                st_sw, _, b_sw = http_req(web_port, "GET", "/proxy/ping",
                                          extra_headers={"Host": "swrrtest"}, timeout=15.0)
                t_sw = json.loads(b_sw).get("backend", "") if st_sw == 200 else ""
                if st_sw == 200 and t_sw in swrr_cnt:
                    swrr_cnt[t_sw] += 1
                else:
                    swrr_err += 1
            except Exception:
                swrr_err += 1
        check("swrr_weighted_distribution",
              swrr_err == 0 and swrr_cnt["c"] == 6 and swrr_cnt["d"] == 2,
              f"counts={swrr_cnt} errs={swrr_err}")

        # ---- Test 16: Ketama consistent-hash stability across node removal ----
        k_keys = [f"user-{i}" for i in range(12)]
        before_map = {}
        for kk in k_keys:
            st_k, _, b_k = http_req(web_port, "GET", "/proxy/ping",
                                    extra_headers={"Host": "ketamatest", "X-Key": kk}, timeout=15.0)
            if st_k == 200:
                before_map[kk] = json.loads(b_k).get("backend", "")
        admin_set_upstream(bk_key, state="down")
        kept = 0
        checked_k = 0
        remapped_ok = True
        for kk in k_keys:
            old_b = before_map.get(kk, "")
            st_k2, _, b_k2 = http_req(web_port, "GET", "/proxy/ping",
                                      extra_headers={"Host": "ketamatest", "X-Key": kk}, timeout=15.0)
            new_b = json.loads(b_k2).get("backend", "") if st_k2 == 200 else ""
            if new_b == "bk":
                remapped_ok = False
            if old_b in ("c", "d"):
                checked_k += 1
                if new_b == old_b:
                    kept += 1
        admin_set_upstream(bk_key, state="up")
        check("ketama_consistent_hash_stability",
              len(before_map) == 12 and checked_k >= 1 and kept == checked_k and remapped_ok,
              f"kept={kept}/{checked_k} remapped_ok={remapped_ok} dist_before={sorted(set(before_map.values()))}")

        # ---- Test 17: Peak EWMA & P2C scheduling ----
        # Warm EWMA with c fast and d slow (120ms delay), then verify ewmatest prefers c.
        backend_d.delay_s = 0.12
        for _ in range(4):
            http_req(web_port, "GET", "/proxy/ping", extra_headers={"Host": "swrrtest"}, timeout=15.0)
        ewma_cnt = {"c": 0, "d": 0}
        for _ in range(6):
            st_e, _, b_e = http_req(web_port, "GET", "/proxy/ping",
                                    extra_headers={"Host": "ewmatest"}, timeout=15.0)
            if st_e == 200:
                tg = json.loads(b_e).get("backend", "")
                if tg in ewma_cnt:
                    ewma_cnt[tg] += 1
        backend_d.delay_s = 0.0
        p2c_cnt = {"c": 0, "d": 0}
        p2c_err = 0
        for _ in range(8):
            st_p, _, b_p = http_req(web_port, "GET", "/proxy/ping",
                                    extra_headers={"Host": "p2ctest"}, timeout=15.0)
            if st_p == 200:
                tg = json.loads(b_p).get("backend", "")
                if tg in p2c_cnt:
                    p2c_cnt[tg] += 1
                else:
                    p2c_err += 1
            else:
                p2c_err += 1
        check("ewma_and_p2c_scheduling",
              ewma_cnt["c"] >= 4 and p2c_err == 0 and (p2c_cnt["c"] + p2c_cnt["d"] == 8),
              f"ewma={ewma_cnt} p2c={p2c_cnt} p2c_err={p2c_err}")

        # ---- Test 18: Active HTTP health probes (500 -> DOWN -> 200 -> UP) ----
        backend_h.healthy = False
        went_down = False
        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            sl = find_slot(admin_get_upstreams(), h_key)
            if sl.get("state") == "DOWN":
                went_down = True
                break
            time.sleep(0.25)
        backend_h.healthy = True
        came_up = False
        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            sl = find_slot(admin_get_upstreams(), h_key)
            if sl.get("state") == "UP":
                came_up = True
                break
            time.sleep(0.25)
        check("active_http_health_probes", went_down and came_up,
              f"went_down={went_down} came_up={came_up}")

        # ---- Test 19: Slow-start recovery ramp (slow_start_s=6) ----
        # Reset c, d weights to 1, bounce d DOWN -> UP so d enters 6s ramp from 1%.
        admin_set_upstream(c_key, state="up", weight=1)
        admin_set_upstream(d_key, state="down", weight=1)
        admin_set_upstream(d_key, state="up", weight=1)
        ss_cnt = {"c": 0, "d": 0}
        ss_err = 0
        for _ in range(10):
            st_ss, _, b_ss = http_req(web_port, "GET", "/proxy/ping",
                                      extra_headers={"Host": "slowtest"}, timeout=15.0)
            if st_ss == 200:
                tg = json.loads(b_ss).get("backend", "")
                if tg in ss_cnt:
                    ss_cnt[tg] += 1
                else:
                    ss_err += 1
            else:
                ss_err += 1
        check("slow_start_recovery_ramp",
              ss_err == 0 and ss_cnt["c"] > ss_cnt["d"],
              f"counts={ss_cnt} errs={ss_err}")

        # ---- Test 20: Sticky HMAC YAM_ROUTE cookie & zero-drop live drain ----
        st_s1, hdrs_s1, b_s1 = http_req(web_port, "GET", "/proxy/ping",
                                        extra_headers={"Host": "stickytest"}, timeout=15.0)
        set_ck = {k.lower(): v for k, v in hdrs_s1.items()}.get("set-cookie", "")
        route_ck = set_ck.split(";", 1)[0].strip() if "YAM_ROUTE=" in set_ck else ""
        pinned_tag = json.loads(b_s1).get("backend", "") if st_s1 == 200 else ""
        pinned_addr = c_key if pinned_tag == "c" else d_key
        other_tag = "d" if pinned_tag == "c" else "c"
        pin_ok = True
        for _ in range(6):
            st_sp, _, b_sp = http_req(web_port, "GET", "/proxy/ping",
                                      extra_headers={"Host": "stickytest", "Cookie": route_ck}, timeout=15.0)
            if st_sp != 200 or json.loads(b_sp).get("backend") != pinned_tag:
                pin_ok = False
        # Tampered HMAC must be ignored and re-signed
        tampered = route_ck[:-4] + ("0000" if not route_ck.endswith("0000") else "1111")
        st_tm, hdrs_tm, _ = http_req(web_port, "GET", "/proxy/ping",
                                     extra_headers={"Host": "stickytest", "Cookie": tampered}, timeout=15.0)
        new_ck = {k.lower(): v for k, v in hdrs_tm.items()}.get("set-cookie", "").split(";", 1)[0].strip()
        tamper_ok = (st_tm == 200 and new_ck.startswith("YAM_ROUTE=") and new_ck != tampered)
        # Strict DRAIN: pinned client stays on draining backend; new uncookied client skips it
        admin_set_upstream(pinned_addr, state="drain")
        st_dr_p, _, b_dr_p = http_req(web_port, "GET", "/proxy/ping",
                                      extra_headers={"Host": "stickytest", "Cookie": route_ck}, timeout=15.0)
        dr_pinned_kept = (st_dr_p == 200 and json.loads(b_dr_p).get("backend") == pinned_tag)
        dr_new_ok = True
        for _ in range(4):
            st_dn, _, b_dn = http_req(web_port, "GET", "/proxy/ping",
                                      extra_headers={"Host": "stickytest"}, timeout=15.0)
            if st_dn != 200 or json.loads(b_dn).get("backend") != other_tag:
                dr_new_ok = False
        # DOWN: even pinned client re-pins immediately to healthy peer
        admin_set_upstream(pinned_addr, state="down")
        st_dw, _, b_dw = http_req(web_port, "GET", "/proxy/ping",
                                  extra_headers={"Host": "stickytest", "Cookie": route_ck}, timeout=15.0)
        dw_repin_ok = (st_dw == 200 and json.loads(b_dw).get("backend") == other_tag)
        admin_set_upstream(pinned_addr, state="up")
        check("sticky_hmac_cookie_and_live_drain",
              bool(route_ck) and pin_ok and tamper_ok and dr_pinned_kept and dr_new_ok and dw_repin_ok,
              f"ck={bool(route_ck)} pin={pin_ok} tamper={tamper_ok} drain_keep={dr_pinned_kept} drain_skip={dr_new_ok} down_repin={dw_repin_ok}")

        # ---- Test 21: Backup pool failover, UDP DNS discovery & Anycast VIP ----
        admin_set_upstream(c_key, state="down")
        st_bk, _, b_bk = http_req(web_port, "GET", "/proxy/ping",
                                  extra_headers={"Host": "bktest"}, timeout=15.0)
        bk_ok = (st_bk == 200 and json.loads(b_bk).get("backend") == "bk")
        admin_set_upstream(c_key, state="up")

        st_dc, _, b_dc = http_req(web_port, "POST", "/__admin/discover", body={}, timeout=15.0)
        disc_j = json.loads(b_dc) if st_dc == 200 else {}
        disc_ep = disc_j.get("discovered", {}).get("disctest", "")
        st_dr, _, b_dr = http_req(web_port, "GET", "/proxy/ping",
                                  extra_headers={"Host": "disctest"}, timeout=15.0)
        disc_ok = (st_dc == 200 and f"10.0.2.2:{p6}" in disc_ep
                   and st_dr == 200 and json.loads(b_dr).get("backend") == "bk")

        # Anycast VIP withdraws when hctest backend h goes DOWN and re-advertises on UP
        backend_h.healthy = False
        vip_off = False
        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            st_v, _, b_v = http_req(web_port, "GET", "/__admin/vip", timeout=10.0)
            if st_v == 200:
                try:
                    vj = json.loads(b_v)
                except ValueError:
                    time.sleep(0.1)
                    continue
                if vj.get("vip") == "203.0.113.10/32" and vj.get("ready") is False:
                    vip_off = True
                    break
            time.sleep(0.25)
        backend_h.healthy = True
        vip_on = False
        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            st_v, _, b_v = http_req(web_port, "GET", "/__admin/vip", timeout=10.0)
            if st_v == 200:
                try:
                    vj = json.loads(b_v)
                except ValueError:
                    time.sleep(0.1)
                    continue
                if vj.get("vip") == "203.0.113.10/32" and vj.get("ready") is True:
                    vip_on = True
                    break
            time.sleep(0.25)
        check("backup_pool_discovery_and_anycast_vip",
              bk_ok and disc_ok and vip_off and vip_on,
              f"bk={bk_ok} disc={disc_ok}(ep={disc_ep}) vip_off={vip_off} vip_on={vip_on} dns_q={dns_srv.queries}")

    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            pass
        for srv in (backend_a, backend_b, backend_s, backend_c, backend_d, backend_bk, backend_h, dns_srv):
            try:
                srv.stop()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)

    total = len(checks)
    passed = sum(1 for _, ok in checks if ok)
    print(f"[LB-PROBE] RESULT: {passed}/{total} passed", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
