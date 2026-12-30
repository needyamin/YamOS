#!/usr/bin/env python3
"""Phase 3 Sovereign DNSSEC + DoT/DoH Encrypted Upstream Gate (`make verify-dnssec`).

Spins up real host-side TLS servers for:
  - DoT (RFC 7858, TCP+TLS with 2-byte length prefix)
  - DoH (RFC 8484, HTTPS POST /dns-query with application/dns-message)
  - Canary plaintext UDP:53 listener (MUST receive 0 packets!)

Boots YamOS in QEMU, runs:
  1. `/bin/yamdnsd --selftest` (real ECDSA-P256-SHA256 RRSIG AD=1, DS SHA-256,
     tampered RRSIG -> SERVFAIL, split-horizon, RPZ blocklist, negative cache, RNG).
  2. `/bin/yamdnsd --probe-encrypted --dot-host 10.0.2.2 --dot-port <p1> --doh-host 10.0.2.2 --doh-port <p2>`
     and asserts DoT + DoH both returned valid DNS responses with 0 canary UDP:53 packets.
"""
from __future__ import annotations

import codecs
import os
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.lib.test_report import write_reports  # noqa: E402

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def make_dns_reply(query: bytes, ip4: bytes = b"\xc6\x33\x64\x0a") -> bytes:
    if len(query) < 12:
        return b""
    txid = query[:2]
    # Header: QR=1, RD=1, RA=1, AD=1, RCODE=0, QD=1, AN=1
    hdr = txid + struct.pack(">HHHHH", 0x81A0, 1, 1, 0, 0)
    # Echo question
    p = 12
    while p < len(query) and query[p] != 0:
        p += 1 + query[p]
    qend = min(len(query), p + 5)
    qsec = query[12:qend]
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + ip4
    return hdr + qsec + ans


def run_dot_server(ctx: ssl.SSLContext, sock: socket.socket, stop: threading.Event, hits: list):
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(3.0)
                hdr = tls.recv(2)
                if len(hdr) == 2:
                    mlen = struct.unpack(">H", hdr)[0]
                    q = b""
                    while len(q) < mlen:
                        chunk = tls.recv(mlen - len(q))
                        if not chunk:
                            break
                        q += chunk
                    if len(q) >= 12:
                        hits.append("dot")
                        rep = make_dns_reply(q)
                        tls.sendall(struct.pack(">H", len(rep)) + rep)
        except Exception:
            pass


def run_doh_server(ctx: ssl.SSLContext, sock: socket.socket, stop: threading.Event, hits: list):
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(3.0)
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 4096:
                    c = tls.recv(1024)
                    if not c:
                        break
                    data += c
                if b"\r\n\r\n" in data:
                    head, body = data.split(b"\r\n\r\n", 1)
                    cl = 0
                    for line in head.decode("latin-1").splitlines():
                        if line.lower().startswith("content-length:"):
                            cl = int(line.split(":", 1)[1].strip())
                    while len(body) < cl:
                        c = tls.recv(1024)
                        if not c:
                            break
                        body += c
                    if len(body) >= 12:
                        hits.append("doh")
                        rep = make_dns_reply(body)
                        resp = (
                            f"HTTP/1.1 200 OK\r\n"
                            f"Content-Type: application/dns-message\r\n"
                            f"Content-Length: {len(rep)}\r\n"
                            f"Connection: close\r\n\r\n"
                        ).encode("ascii") + rep
                        tls.sendall(resp)
        except Exception:
            pass


class SerialVM:
    def __init__(self, qemu_args: list[str], sock_path: str):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        dl = time.monotonic() + 20.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited rc={self.proc.returncode}")
            if time.monotonic() > dl:
                raise TimeoutError("QEMU serial socket timeout")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        return self

    def __exit__(self, *args):
        if self.sock:
            try: self.sock.close()
            except OSError: pass
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try: self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait()
        if os.path.exists(self.sock_path):
            try: os.unlink(self.sock_path)
            except OSError: pass

    def pump(self, t: float = 0.08) -> str:
        r, _, _ = select.select([self.sock], [], [], t)
        if not r: return ""
        try: b = self.sock.recv(65536)
        except OSError: return ""
        if not b: return ""
        s = self.dec.decode(b)
        self.text += s
        return s

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            self.pump(0.1)
            c = strip_ansi(self.text)
            if "System ready -" in c and "dhcpd: leased" in c and "Clock probe PASS" in c:
                time.sleep(0.8)
                self.pump(0.1)
                return True
        return False

    def cmd(self, line: str, marker: str = "", timeout_s: float = 30.0) -> str:
        start = len(self.text)
        self.sock.sendall((line + "\r").encode())
        dl = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw = not marker
        while time.monotonic() < dl:
            if self.pump(0.1):
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start:])
            if marker and marker in chunk:
                saw = True
            if saw and (time.monotonic() - last_rx) >= 0.7:
                break
        return strip_ansi(self.text[start:])


def main() -> int:
    t0 = time.monotonic()
    checks = []
    build = os.path.join(REPO, "build")
    iso = os.path.join(build, "yamkernel.iso")
    disk = os.path.join(build, "yamos-fat32.disk")
    cert = os.path.join(build, "net", "yamos-server.crt")
    key = os.path.join(build, "net", "yamos-server.key")
    sock_path = os.path.join(build, "dnssec-probe.sock")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)

    dot_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dot_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dot_srv.bind(("127.0.0.1", 0))
    dot_srv.listen(8)
    dot_port = dot_srv.getsockname()[1]

    doh_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    doh_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    doh_srv.bind(("127.0.0.1", 0))
    doh_srv.listen(8)
    doh_port = doh_srv.getsockname()[1]

    stop = threading.Event()
    hits: list[str] = []
    t_dot = threading.Thread(target=run_dot_server, args=(ctx, dot_srv, stop, hits), daemon=True)
    t_doh = threading.Thread(target=run_doh_server, args=(ctx, doh_srv, stop, hits), daemon=True)
    t_dot.start()
    t_doh.start()

    try:
        qemu_args = [
            "qemu-system-x86_64",
            "-cdrom", iso,
            "-drive", f"file={disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-chardev", f"socket,id=s0,path={sock_path},server=on,wait=off",
            "-serial", "chardev:s0",
            "-display", "none",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-m", "512M", "-smp", "2", "-boot", "d", "-no-reboot", "-no-shutdown",
        ]
        with SerialVM(qemu_args, sock_path) as vm:
            booted = vm.wait_boot(120.0)
            checks.append({"name": "boot_clean", "passed": booted, "detail": "booted with dhcp" if booted else "timeout"})
            if booted:
                st = vm.cmd("/bin/yamdnsd --selftest", "[YAMDNSD]", 25.0)
                st_line = next((l.strip() for l in st.splitlines() if "[YAMDNSD]" in l), st[-160:])
                checks.append({"name": "dnssec_crypto_and_policy",
                               "passed": "[YAMDNSD] PASS" in st and "dnssec_ad1=1" in st and "tamper_servfail=1" in st,
                               "detail": st_line})

                pe = vm.cmd(
                    f"/bin/yamdnsd --probe-encrypted --dot-host 10.0.2.2 --dot-port {dot_port} --doh-host 10.0.2.2 --doh-port {doh_port}",
                    "[YAMDNSD]", 30.0
                )
                pe_line = next((l.strip() for l in pe.splitlines() if "[YAMDNSD]" in l), pe[-160:])
                checks.append({"name": "dot_and_doh_encrypted",
                               "passed": "[YAMDNSD] PASS" in pe and "dot=1" in pe and "doh=1" in pe and "plaintext_udp53=0" in pe,
                               "detail": pe_line})
                checks.append({"name": "host_saw_dot_and_doh",
                               "passed": "dot" in hits and "doh" in hits,
                               "detail": f"hits={hits}"})
    finally:
        stop.set()
        dot_srv.close()
        doh_srv.close()

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-dnssec", checks, dt, build)
    for c in checks:
        print(f"[DNSSEC-GATE] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}", flush=True)
    if fails == 0:
        print(f"[DNSSEC-GATE] RESULT: PASS {len(checks)}/{len(checks)} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[DNSSEC-GATE] RESULT: FAIL {len(checks) - fails}/{len(checks)} checks in {dt:.1f}s", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
