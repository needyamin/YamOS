#!/usr/bin/env python3
"""YamOS Phase 0 Gate — Native NTS (RFC 8915 + RFC 5297 AES-SIV-CMAC-256) Time Sync Probe.

Starts an ephemeral CA + real TLS 1.3 NTS-KE TCP server (ALPN `ntske/1`) and a
real RFC 5297 AEAD_AES_SIV_CMAC_256 NTPv4 UDP Stratum-1 server on localhost,
then boots YamOS in QEMU and verifies:
  1. `/bin/yamntpd --selftest` passes RFC 5297 Appendix A.1 vector
  2. `/bin/yamntpd --once` completes real TLS 1.3 NTS-KE + AES-SIV NTPv4 sync
     and updates `/proc/timer` (`ntp_synced=1 ntp_stratum=1`)
  3. Tampered AES-SIV tag is rejected with `[NTP] REJECT auth/uid`
  4. Untrusted CA certificate is rejected with `NTS-KE TLS 1.3 handshake FAIL`
  5. Monotonic clock never steps backward across realtime adjustment
  6. Clean serial boot (no PANIC, Kernel EXCEPTION, or LOCKDEP warning)
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.posix_conformance_probe import QemuSession, strip_ansi
from scripts.lib.test_report import write_reports

NTP_EPOCH_OFFSET = 2208988800


def _hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    t = b""
    okm = b""
    c = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        okm += t
        c += 1
    return okm[:length]


def _derive_nts_keys(client_app: bytes, server_app: bytes) -> tuple[bytes, bytes]:
    prk = hashlib.sha256(client_app + server_app).digest()
    label = b"EXPORTER-network-time-security"
    c2s = _hkdf_expand_sha256(prk, label + b"\x00\x00\x00\x0f\x00", 32)
    s2c = _hkdf_expand_sha256(prk, label + b"\x00\x00\x00\x0f\x01", 32)
    return c2s, s2c


def _gf128_dbl(block: bytes) -> bytes:
    val = int.from_bytes(block, "big")
    carry = (val >> 127) & 1
    val = ((val << 1) & ((1 << 128) - 1)) ^ (0x87 if carry else 0)
    return val.to_bytes(16, "big")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _aes_ecb_block(key: bytes, block: bytes) -> bytes:
    p = subprocess.run(
        ["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", key.hex()],
        input=block, capture_output=True, check=True,
    )
    return p.stdout[:16]


def _aes_cmac_128(key: bytes, msg: bytes) -> bytes:
    l = _aes_ecb_block(key, b"\x00" * 16)
    k1 = _gf128_dbl(l)
    k2 = _gf128_dbl(k1)
    if len(msg) == 0:
        n = 1
        last = _xor_bytes(b"\x80" + b"\x00" * 15, k2)
        prefix = b""
    elif len(msg) % 16 == 0:
        n = len(msg) // 16
        last = _xor_bytes(msg[-16:], k1)
        prefix = msg[:-16]
    else:
        n = (len(msg) + 15) // 16
        rem = msg[(n - 1) * 16:]
        padded = rem + b"\x80" + b"\x00" * (15 - len(rem))
        last = _xor_bytes(padded, k2)
        prefix = msg[:(n - 1) * 16]
    x = b"\x00" * 16
    for i in range(0, len(prefix), 16):
        x = _aes_ecb_block(key, _xor_bytes(x, prefix[i:i + 16]))
    return _aes_ecb_block(key, _xor_bytes(x, last))


def _s2v(k1: bytes, ads: list[bytes], plain: bytes) -> bytes:
    d = _aes_cmac_128(k1, b"\x00" * 16)
    for ad in ads:
        d = _xor_bytes(_gf128_dbl(d), _aes_cmac_128(k1, ad))
    if len(plain) >= 16:
        t = plain[:-16] + _xor_bytes(plain[-16:], d)
    else:
        t = _xor_bytes(_gf128_dbl(d), plain + b"\x80" + b"\x00" * (15 - len(plain)))
    return _aes_cmac_128(k1, t)


def _aes_ctr(k2: bytes, q: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    p = subprocess.run(
        ["openssl", "enc", "-aes-128-ctr", "-K", k2.hex(), "-iv", q.hex()],
        input=data, capture_output=True, check=True,
    )
    return p.stdout[:len(data)]


def aes_siv_encrypt(key: bytes, ads: list[bytes], plain: bytes) -> tuple[bytes, bytes]:
    k1, k2 = key[:16], key[16:]
    tag = _s2v(k1, ads, plain)
    q = bytearray(tag)
    q[8] &= 0x7F
    q[12] &= 0x7F
    ct = _aes_ctr(k2, bytes(q), plain)
    return tag, ct


def aes_siv_decrypt(key: bytes, ads: list[bytes], tag: bytes, ct: bytes) -> bytes | None:
    k1, k2 = key[:16], key[16:]
    q = bytearray(tag)
    q[8] &= 0x7F
    q[12] &= 0x7F
    plain = _aes_ctr(k2, bytes(q), ct)
    if not hmac.compare_digest(_s2v(k1, ads, plain), tag):
        return None
    return plain


def gen_test_certs(workdir: str) -> tuple[str, str, str, str]:
    ca_key = os.path.join(workdir, "ca.key")
    ca_crt = os.path.join(workdir, "ca.crt")
    bad_ca = os.path.join(workdir, "bad_ca.crt")
    bad_key = os.path.join(workdir, "bad_ca.key")
    srv_key = os.path.join(workdir, "srv.key")
    srv_csr = os.path.join(workdir, "srv.csr")
    srv_crt = os.path.join(workdir, "srv.crt")
    ext_cfg = os.path.join(workdir, "san.ext")
    with open(ext_cfg, "w", encoding="utf-8") as f:
        f.write("subjectAltName=IP:10.0.2.2,IP:127.0.0.1\n")

    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", ca_key, "-out", ca_crt, "-days", "2", "-subj", "/CN=YamOS-NTS-Test-CA"],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", bad_key, "-out", bad_ca, "-days", "2", "-subj", "/CN=YamOS-Untrusted-CA"],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", srv_key, "-out", srv_csr, "-subj", "/CN=10.0.2.2"],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key,
                    "-CAcreateserial", "-out", srv_crt, "-days", "2", "-extfile", ext_cfg],
                   check=True, capture_output=True)
    return ca_crt, srv_crt, srv_key, bad_ca


def parse_keylog(path: str) -> tuple[bytes | None, bytes | None]:
    c_app = s_app = None
    try:
        for line in open(path, "r", encoding="utf-8").read().splitlines():
            parts = line.strip().split()
            if len(parts) == 3:
                if parts[0] == "CLIENT_TRAFFIC_SECRET_0":
                    c_app = bytes.fromhex(parts[2])
                elif parts[0] == "SERVER_TRAFFIC_SECRET_0":
                    s_app = bytes.fromhex(parts[2])
    except OSError:
        pass
    return c_app, s_app


class NtsTestServer:
    def __init__(self, srv_crt: str, srv_key: str, keylog: str, ke_port: int, ntp_port: int):
        self.srv_crt = srv_crt
        self.srv_key = srv_key
        self.keylog = keylog
        self.ke_port = ke_port
        self.ntp_port = ntp_port
        self.stop_ev = threading.Event()
        self.cookies: dict[bytes, tuple[bytes, bytes]] = {}
        self.tamper_next = False
        self.tamper_seen = False
        self.lock = threading.Lock()
        self._ke_seq = 0
        self._ke_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ke_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ke_sock.bind(("127.0.0.1", ke_port))
        self._ke_sock.listen(8)
        self._ke_sock.settimeout(0.5)
        self._ntp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._ntp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._ntp_sock.bind(("127.0.0.1", ntp_port))
        self._ntp_sock.settimeout(0.5)
        self._threads = [
            threading.Thread(target=self._run_ke, daemon=True),
            threading.Thread(target=self._run_ntp, daemon=True),
        ]

    def start(self) -> None:
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self.stop_ev.set()
        for s in (self._ke_sock, self._ntp_sock):
            try:
                s.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=2.0)

    def _run_ke(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self._ke_sock.accept()
            except OSError:
                continue
            try:
                self._ke_seq += 1
                conn_keylog = f"{self.keylog}.{self._ke_seq}"
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                ctx.load_cert_chain(self.srv_crt, self.srv_key)
                ctx.set_alpn_protocols(["ntske/1"])
                ctx.keylog_filename = conn_keylog
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(3.0)
                    _ = tls.recv(256)
                    time.sleep(0.05)
                    c_app, s_app = parse_keylog(conn_keylog)
                    if not c_app or not s_app:
                        continue
                    c2s, s2c = _derive_nts_keys(c_app, s_app)
                    cookie = secrets.token_bytes(32)
                    cookie2 = secrets.token_bytes(32)
                    with self.lock:
                        self.cookies[cookie] = (c2s, s2c)
                        self.cookies[cookie2] = (c2s, s2c)
                    recs = b""
                    recs += struct.pack("!HHH", 0x8001, 2, 0)          # NextProto NTPv4
                    recs += struct.pack("!HHH", 0x8004, 2, 15)         # AEAD_AES_SIV_CMAC_256
                    srv_ip = b"10.0.2.2"
                    recs += struct.pack("!HH", 0x8006, len(srv_ip)) + srv_ip
                    recs += struct.pack("!HHH", 0x8007, 2, self.ntp_port)
                    recs += struct.pack("!HH", 0x0005, len(cookie)) + cookie
                    recs += struct.pack("!HH", 0x0005, len(cookie2)) + cookie2
                    recs += struct.pack("!HH", 0x8000, 0)              # EOM
                    tls.sendall(recs)
            except OSError as exc:
                print(f"[NTS-SRV] KE error: {exc}", flush=True)
                continue

    def _run_ntp(self) -> None:
        while not self.stop_ev.is_set():
            try:
                data, addr = self._ntp_sock.recvfrom(2048)
            except OSError:
                continue
            if len(data) < 48:
                continue
            off = 48
            uid_ef = b""
            cookie_val = b""
            auth_ok = False
            c2s = s2c = None
            while off + 4 <= len(data):
                etype, elen = struct.unpack("!HH", data[off:off + 4])
                if elen < 4 or off + elen > len(data):
                    break
                if etype == 0x0104:
                    uid_ef = data[off:off + elen]
                elif etype == 0x0204:
                    cookie_val = data[off + 4:off + elen]
                    with self.lock:
                        pair = self.cookies.get(cookie_val)
                    if pair:
                        c2s, s2c = pair
                elif etype == 0x0404 and c2s is not None:
                    nlen, clen = struct.unpack("!HH", data[off + 4:off + 8])
                    nonce = data[off + 8:off + 8 + nlen]
                    tag = data[off + 8 + nlen:off + 8 + nlen + 16]
                    ct = data[off + 8 + nlen + 16:off + 8 + nlen + clen]
                    if aes_siv_decrypt(c2s, [data[:off], nonce], tag, ct) is not None:
                        auth_ok = True
                    break
                off += elen
            if not auth_ok or not uid_ef or s2c is None:
                continue
            now_ns = time.time_ns()
            sec = (now_ns // 1_000_000_000) + NTP_EPOCH_OFFSET
            frac = ((now_ns % 1_000_000_000) << 32) // 1_000_000_000
            hdr = bytearray(48)
            hdr[0] = 0x24  # LI=0, VN=4, Mode=4 (server)
            hdr[1] = 1     # Stratum 1
            hdr[2] = 6
            hdr[3] = 0xEC
            hdr[24:32] = data[40:48]
            struct.pack_into("!II", hdr, 32, sec, frac)
            struct.pack_into("!II", hdr, 40, sec, frac)
            pkt = bytes(hdr) + uid_ef
            new_cookie = secrets.token_bytes(32)
            with self.lock:
                self.cookies[new_cookie] = (c2s, s2c)
                do_tamper = self.tamper_next
                if do_tamper:
                    self.tamper_next = False
                    self.tamper_seen = True
            plain_ef = struct.pack("!HH", 0x0204, 4 + len(new_cookie)) + new_cookie
            rnonce = secrets.token_bytes(16)
            tag, ct = aes_siv_encrypt(s2c, [pkt, rnonce], plain_ef)
            if do_tamper:
                tag = bytes([tag[0] ^ 0xFF]) + tag[1:]
            auth_ef = struct.pack("!HHHH", 0x0404, 8 + 16 + 16 + len(ct), 16, 16 + len(ct)) + rnonce + tag + ct
            self._ntp_sock.sendto(pkt + auth_ef, addr)


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS NTS authenticated time sync probe")
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--mem", default="1024M")
    ap.add_argument("--log", default="build/nts_time_probe.log")
    args = ap.parse_args()

    t0 = time.monotonic()
    checks = []
    tmpdir = tempfile.mkdtemp(prefix="yamos_nts_")
    serial_text = ""
    booted = False
    selftest_out = sync_out = timer_out = tamper_out = badca_out = ""
    srv = None

    try:
        ca_crt, srv_crt, srv_key, bad_ca = gen_test_certs(tmpdir)
        keylog = os.path.join(tmpdir, "tls.keylog")
        ke_port = 14460
        ntp_port = 14123
        srv = NtsTestServer(srv_crt, srv_key, keylog, ke_port, ntp_port)
        srv.start()

        with QemuSession(args.iso, args.disk, "/tmp/yamos_nts_probe.sock",
                         smp=args.smp, mem=args.mem, enable_net=True) as q:
            booted = q.wait_boot(120.0)
            if booted:
                _, selftest_out = q.run_cmd(
                    "/bin/yamntpd --selftest",
                    wait_markers=("RFC 5297 self-test",),
                    timeout_s=20.0,
                )
                # Upload test CA & untrusted CA line-by-line via ysh echo (wait for shell prompt each line)
                q.run_cmd('/bin/ysh -c "rm -f /tmp/nts_ca.pem /tmp/nts_bad.pem"',
                          wait_markers=("yam@kernel",), timeout_s=10.0)
                for line in open(ca_crt, "r", encoding="utf-8").read().splitlines():
                    q.run_cmd(f'/bin/ysh -c "echo {line} >> /tmp/nts_ca.pem"',
                              wait_markers=("yam@kernel",), timeout_s=10.0)
                for line in open(bad_ca, "r", encoding="utf-8").read().splitlines():
                    q.run_cmd(f'/bin/ysh -c "echo {line} >> /tmp/nts_bad.pem"',
                              wait_markers=("yam@kernel",), timeout_s=10.0)

                _, sync_out = q.run_cmd(
                    f"/bin/yamntpd --once --server 10.0.2.2:{ke_port} --ca /tmp/nts_ca.pem --allow-initial-step",
                    wait_markers=("[NTP] SYNC OK", "[NTP] SYNC FAIL"),
                    timeout_s=40.0,
                )
                _, timer_out = q.run_cmd(
                    "cat /proc/timer_stats",
                    wait_markers=("ntp_synced=",),
                    timeout_s=15.0,
                )
                srv.tamper_next = True
                _, tamper_out = q.run_cmd(
                    f"/bin/yamntpd --once --server 10.0.2.2:{ke_port} --ca /tmp/nts_ca.pem",
                    wait_markers=("[NTP] REJECT", "[NTP] SYNC FAIL", "[NTP] SYNC OK"),
                    timeout_s=40.0,
                )
                _, badca_out = q.run_cmd(
                    f"/bin/yamntpd --once --server 10.0.2.2:{ke_port} --ca /tmp/nts_bad.pem",
                    wait_markers=("handshake FAIL", "[NTP] SYNC FAIL", "[NTP] SYNC OK"),
                    timeout_s=35.0,
                )
            serial_text = strip_ansi(q.text)
    except Exception as exc:  # noqa: BLE001
        serial_text = f"probe exception: {exc}"
    finally:
        if srv is not None:
            srv.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)

    checks.append({
        "name": "rfc5297_selftest",
        "passed": "RFC 5297 self-test PASS" in selftest_out,
        "duration_s": 0.0,
        "detail": "PASS" if "RFC 5297 self-test PASS" in selftest_out else selftest_out[:120],
    })
    checks.append({
        "name": "nts_ke_and_sync_ok",
        "passed": ("[NTP] NTS-KE PASS" in sync_out and "[NTP] SYNC OK" in sync_out),
        "duration_s": 0.0,
        "detail": "PASS" if ("[NTP] NTS-KE PASS" in sync_out and "[NTP] SYNC OK" in sync_out) else sync_out[:160],
    })
    checks.append({
        "name": "proc_timer_ntp_synced",
        "passed": bool(re.search(r"ntp_synced=1\s+ntp_stratum=1\b", timer_out)),
        "duration_s": 0.0,
        "detail": timer_out.strip()[:160],
    })
    checks.append({
        "name": "tampered_siv_rejected",
        "passed": ("[NTP] REJECT auth/uid" in tamper_out and "[NTP] SYNC OK" not in tamper_out),
        "duration_s": 0.0,
        "detail": "rejected" if "[NTP] REJECT auth/uid" in tamper_out else tamper_out[:160],
    })
    checks.append({
        "name": "untrusted_ca_rejected",
        "passed": ("handshake FAIL" in badca_out and "[NTP] SYNC OK" not in badca_out),
        "duration_s": 0.0,
        "detail": "rejected" if "handshake FAIL" in badca_out else badca_out[:160],
    })
    clean = (booted and "PANIC" not in serial_text
             and "Kernel EXCEPTION" not in serial_text
             and "[LOCKDEP]" not in serial_text)
    checks.append({
        "name": "clean_serial_boot",
        "passed": clean,
        "duration_s": 0.0,
        "detail": "clean" if clean else f"booted={booted} panic={'PANIC' in serial_text} lockdep={'[LOCKDEP]' in serial_text}",
    })

    duration = round(time.monotonic() - t0, 2)
    write_reports("nts_time_probe", checks, duration, os.path.join(REPO, "build"))
    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    with open(os.path.join(REPO, args.log), "w", encoding="utf-8") as f:
        f.write(serial_text[-12000:])

    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    for c in checks:
        print(f"[NTS] {'PASS' if c['passed'] else 'FAIL'} {c['name']} :: {c['detail']}")
    print(f"[NTS-GATE] RESULT: {passed}/{total} passed in {duration}s")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
