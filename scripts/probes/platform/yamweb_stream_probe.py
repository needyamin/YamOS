#!/usr/bin/env python3
"""Automated QEMU verification gate for YamWeb L4 TCP/UDP stream proxy.

Boots build/yamkernel.iso with a scratch FAT32 disk carrying declarative
``/etc/yamos/streams/*.toml`` listeners backed by local TCP/UDP/TLS servers
(reachable from the guest via 10.0.2.2) and verifies:

  1. tcp_splice_integrity_and_throughput  256 KiB binary stream via SYS_SPLICE + SHA-256 + metrics
  2. tcp_half_close_fin_propagation       client SHUT_WR -> backend EOF -> full reply returned
  3. udp_stateful_multi_packet_and_responses  pinned NAT session (-1), bounded (1), one-way (0)
  4. proxy_protocol_v1_and_v2_roundtrip   outbound v1/v2 (+SNI TLV), inbound trusted vs untrusted
  5. tls_sni_passthrough_routing          non-terminating ClientHello SNI routing to distinct TLS leaves
  6. l4_tls_termination_fallback          TLS-terminating listener falls back to TLS relay cleanly
  7. l4_policing_acl_conn_cap_and_udp_flood  max_conns_per_ip, deny_ips, UDP flood drop + yfw_bans log
  8. l4_active_health_probes_and_lb       TCP banner probe DOWN -> failover -> UP + /__admin/streams
"""
import argparse
import hashlib
import json
import os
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

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402

PP2_SIG = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"


def mcopy_bytes(disk, tmp_dir, name, data, dest):
    lp = os.path.join(tmp_dir, name)
    Path(lp).write_bytes(data)
    subprocess.run(["mcopy", "-o", "-i", disk, lp, f"::{dest}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_self_signed_cert(tmp_dir, prefix, cn):
    key = os.path.join(tmp_dir, f"{prefix}.key")
    crt = os.path.join(tmp_dir, f"{prefix}.crt")
    ext = os.path.join(tmp_dir, f"{prefix}.ext")
    csr = os.path.join(tmp_dir, f"{prefix}.csr")
    Path(ext).write_text(f"subjectAltName=DNS:{cn},IP:127.0.0.1,IP:10.0.2.2\n", encoding="utf-8")
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={cn}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-req", "-in", csr, "-signkey", key, "-out", crt,
                    "-days", "7", "-extfile", ext],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return crt, key


def start_tcp_echo_server(port, tag="", mode="echo", state=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    srv.settimeout(0.3)
    stop = threading.Event()
    records = []
    lock = threading.Lock()

    def handle(conn):
        try:
            conn.settimeout(10.0)
            if mode == "hc_banner":
                ok = True if state is None else state.get("ok", True)
                conn.sendall((f"READY {tag}\n" if ok else "FAIL\n").encode())
                data = conn.recv(4096)
                if data:
                    conn.sendall(f"{tag}:".encode() + data)
                return
            if mode == "hold":
                conn.sendall(b"HELD\n")
                while not stop.is_set():
                    d = conn.recv(1024)
                    if not d:
                        break
                    conn.sendall(d)
                return
            if mode == "pp_v1":
                buf = bytearray()
                while b"\r\n" not in buf and len(buf) < 256:
                    ch = conn.recv(256)
                    if not ch:
                        break
                    buf.extend(ch)
                idx = buf.find(b"\r\n")
                if idx >= 0:
                    hdr = bytes(buf[:idx]).decode("latin1", "replace")
                    rest = bytes(buf[idx + 2:])
                    with lock:
                        records.append(hdr)
                    conn.sendall(f"V1[{hdr}]".encode() + rest)
                return
            if mode == "pp_v2":
                buf = bytearray()
                while len(buf) < 16:
                    ch = conn.recv(256)
                    if not ch:
                        break
                    buf.extend(ch)
                if len(buf) >= 16 and bytes(buf[:12]) == PP2_SIG:
                    plen = struct.unpack("!H", bytes(buf[14:16]))[0]
                    while len(buf) < 16 + plen:
                        ch = conn.recv(256)
                        if not ch:
                            break
                        buf.extend(ch)
                    pay = bytes(buf[16:16 + plen])
                    sip = socket.inet_ntoa(pay[0:4]) if len(pay) >= 12 else ""
                    sport = struct.unpack("!H", pay[8:10])[0] if len(pay) >= 12 else 0
                    sni = ""
                    off = 12
                    while off + 3 <= len(pay):
                        ty = pay[off]
                        tl = struct.unpack("!H", pay[off + 1:off + 3])[0]
                        off += 3
                        if ty == 0x02 and off + tl <= len(pay):
                            sni = pay[off:off + tl].decode("latin1", "replace")
                        off += tl
                    with lock:
                        records.append((sip, sport, sni))
                    conn.sendall(f"V2[{sip}:{sport}:{sni}]".encode())
                return
            if mode == "halfclose":
                chunks = []
                while True:
                    d = conn.recv(65536)
                    if not d:
                        break
                    chunks.append(d)
                full = b"".join(chunks)
                conn.sendall(b"HC_REPLY:" + str(len(full)).encode() + b":" + hashlib.sha256(full).hexdigest().encode())
                return
            # Default: echo
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                conn.sendall(d)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv, stop, records, lock


def start_tls_echo_server(port, crt, key, label):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_srv.bind(("127.0.0.1", port))
    raw_srv.listen(8)
    raw_srv.settimeout(0.3)
    stop = threading.Event()

    def handle(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as sc:
                sc.settimeout(8.0)
                d = sc.recv(4096)
                sc.sendall(f"TLS:{label}:".encode() + d)
        except Exception:
            try:
                c.close()
            except Exception:
                pass

    def loop():
        while not stop.is_set():
            try:
                c, _ = raw_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return raw_srv, stop


def start_udp_echo_server(port, tag="u"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.3)
    stop = threading.Event()
    seen = []
    lock = threading.Lock()

    def loop():
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            with lock:
                seen.append((addr, data))
            try:
                s.sendto(f"{tag}:{addr[1]}:".encode() + data, addr)
            except OSError:
                pass

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return s, stop, seen, lock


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


def parse_metric(text, name):
    for ln in text.splitlines():
        if ln.startswith(name + " "):
            try:
                return int(ln.rsplit(" ", 1)[1])
            except Exception:
                pass
    return 0


def max_stream_metric(web_port, name, attempts=6):
    best = 0
    socks = []
    try:
        for _ in range(attempts):
            try:
                s = socket.create_connection(("127.0.0.1", web_port), timeout=8.0)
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
                        head = buf[:sep].decode("latin1", "replace")
                        cl = 0
                        for ln in head.split("\r\n"):
                            if ln.lower().startswith("content-length:"):
                                cl = int(ln.split(":", 1)[1].strip())
                        if len(buf) >= sep + 4 + cl:
                            break
                sep = buf.find(b"\r\n\r\n")
                txt = bytes(buf[sep + 4:]).decode("utf-8", "replace") if sep >= 0 else ""
                v = parse_metric(txt, name)
                if v > best:
                    best = v
            except Exception:
                pass
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default="build/yamkernel.iso")
    ap.add_argument("disk", nargs="?", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args()

    used = set()
    def alloc():
        while True:
            p = pick_free_port()
            if p not in used:
                used.add(p)
                return p

    http_port, web_port, tls_port = alloc(), alloc(), alloc()
    be_echo, be_hc, be_pp1, be_pp2 = alloc(), alloc(), alloc(), alloc()
    be_sni_a, be_sni_b, be_hold = alloc(), alloc(), alloc()
    be_hcb1, be_hcb2 = alloc(), alloc()
    be_udp = alloc()

    # Guest listener ports mapped to host ports
    st_echo, st_hc, st_pp1, st_pp2 = 15001, 15002, 15003, 15004
    st_pp_in_ok, st_pp_in_bad = 15005, 15006
    st_sni, st_tlsterm, st_cap, st_deny, st_hcb = 15007, 15008, 15009, 15010, 15011
    st_udp_multi, st_udp_one, st_udp_zero, st_udp_flood = 16001, 16002, 16003, 16004

    hf_echo, hf_hc, hf_pp1, hf_pp2 = alloc(), alloc(), alloc(), alloc()
    hf_pp_in_ok, hf_pp_in_bad = alloc(), alloc()
    hf_sni, hf_tlsterm, hf_cap, hf_deny, hf_hcb = alloc(), alloc(), alloc(), alloc(), alloc()
    hf_udp_multi, hf_udp_one, hf_udp_zero, hf_udp_flood = alloc(), alloc(), alloc(), alloc()

    tmp_dir = tempfile.mkdtemp(prefix="yam_stream_")
    scratch_disk = os.path.join(tmp_dir, "fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)

    for d in ("::/etc/yamos", "::/etc/yamos/streams", "::/etc/yamos/certs"):
        subprocess.run(["mmd", "-i", scratch_disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    crt_a, key_a = make_self_signed_cert(tmp_dir, "alpha", "alpha.sni.local")
    crt_b, key_b = make_self_signed_cert(tmp_dir, "beta", "beta.sni.local")
    crt_t, key_t = make_self_signed_cert(tmp_dir, "term", "term.l4.local")
    mcopy_bytes(scratch_disk, tmp_dir, "l4term.crt", Path(crt_t).read_bytes(), "/etc/yamos/certs/l4term.crt")
    mcopy_bytes(scratch_disk, tmp_dir, "l4term.key", Path(key_t).read_bytes(), "/etc/yamos/certs/l4term.key")

    mcopy_bytes(scratch_disk, tmp_dir, "services.conf", b"# schema=yamos.config/v1\nyamweb=1\n", "/etc/yamos/services.conf")

    hc1_state = {"ok": True}
    hc2_state = {"ok": True}
    servers = []
    servers.append(start_tcp_echo_server(be_echo, "echo", "echo"))
    servers.append(start_tcp_echo_server(be_hc, "hc", "halfclose"))
    pp1_srv = start_tcp_echo_server(be_pp1, "pp1", "pp_v1")
    pp2_srv = start_tcp_echo_server(be_pp2, "pp2", "pp_v2")
    servers.extend([pp1_srv, pp2_srv])
    servers.append(start_tcp_echo_server(be_hold, "hold", "hold"))
    servers.append(start_tcp_echo_server(be_hcb1, "b1", "hc_banner", hc1_state))
    servers.append(start_tcp_echo_server(be_hcb2, "b2", "hc_banner", hc2_state))
    tls_a = start_tls_echo_server(be_sni_a, crt_a, key_a, "ALPHA")
    tls_b = start_tls_echo_server(be_sni_b, crt_b, key_b, "BETA")
    udp_srv = start_udp_echo_server(be_udp, "U")

    streams = {
        "echo.toml": f'name = "echo"\nproto = "tcp"\nlisten_port = {st_echo}\nupstream = "10.0.2.2:{be_echo}"\n',
        "halfclose.toml": f'name = "halfclose"\nproto = "tcp"\nlisten_port = {st_hc}\nupstream = "10.0.2.2:{be_hc}"\n',
        "pp_out1.toml": f'name = "pp_out1"\nproto = "tcp"\nlisten_port = {st_pp1}\nupstream = "10.0.2.2:{be_pp1}"\nproxy_protocol_out = "v1"\n',
        "pp_out2.toml": f'name = "pp_out2"\nproto = "tcp"\nlisten_port = {st_pp2}\nupstream = "10.0.2.2:{be_pp2}"\nproxy_protocol_out = "v2"\n',
        "pp_in_ok.toml": f'name = "pp_in_ok"\nproto = "tcp"\nlisten_port = {st_pp_in_ok}\nupstream = "10.0.2.2:{be_pp1}"\nproxy_protocol_in = "on"\ntrusted_proxies = "10.0.2.0/24"\nproxy_protocol_out = "v1"\n',
        "pp_in_bad.toml": f'name = "pp_in_bad"\nproto = "tcp"\nlisten_port = {st_pp_in_bad}\nupstream = "10.0.2.2:{be_pp1}"\nproxy_protocol_in = "on"\ntrusted_proxies = "198.51.100.0/24"\n',
        "sni.toml": (
            f'name = "sni"\nproto = "tcp"\nlisten_port = {st_sni}\n'
            f'upstream = "10.0.2.2:{be_sni_a}"\nsni_passthrough = "on"\n'
            f'sni_routes = "alpha.sni.local=10.0.2.2:{be_sni_a},beta.sni.local=10.0.2.2:{be_sni_b}"\n'
        ),
        "tlsterm.toml": (
            f'name = "tlsterm"\nproto = "tcp"\nlisten_port = {st_tlsterm}\n'
            f'upstream = "10.0.2.2:{be_echo}"\ntls_terminate = "on"\n'
            f'tls_cert = "/etc/yamos/certs/l4term.crt"\ntls_key = "/etc/yamos/certs/l4term.key"\n'
        ),
        "cap.toml": f'name = "cap"\nproto = "tcp"\nlisten_port = {st_cap}\nupstream = "10.0.2.2:{be_hold}"\nmax_conns_per_ip = 2\n',
        "deny.toml": f'name = "deny"\nproto = "tcp"\nlisten_port = {st_deny}\nupstream = "10.0.2.2:{be_echo}"\ndeny_ips = "10.0.2.0/24"\n',
        "hcb.toml": (
            f'name = "hcb"\nproto = "tcp"\nlisten_port = {st_hcb}\n'
            f'upstream = "10.0.2.2:{be_hcb1},10.0.2.2:{be_hcb2}"\n'
            f'hc_type = "tcp"\nhc_match = "READY"\nhc_interval_ms = 300\nhc_timeout_ms = 600\nhc_rise = 1\nhc_fall = 1\n'
        ),
        "udp_multi.toml": f'name = "udp_multi"\nproto = "udp"\nlisten_port = {st_udp_multi}\nupstream = "10.0.2.2:{be_udp}"\nproxy_responses = -1\nudp_idle_timeout_s = 15\n',
        "udp_one.toml": f'name = "udp_one"\nproto = "udp"\nlisten_port = {st_udp_one}\nupstream = "10.0.2.2:{be_udp}"\nproxy_responses = 1\nudp_idle_timeout_s = 15\n',
        "udp_zero.toml": f'name = "udp_zero"\nproto = "udp"\nlisten_port = {st_udp_zero}\nupstream = "10.0.2.2:{be_udp}"\nproxy_responses = 0\nudp_idle_timeout_s = 15\n',
        "udp_flood.toml": f'name = "udp_flood"\nproto = "udp"\nlisten_port = {st_udp_flood}\nupstream = "10.0.2.2:{be_udp}"\nudp_flood_pps = 3\nudp_idle_timeout_s = 15\n',
    }
    for fn, content in streams.items():
        mcopy_bytes(scratch_disk, tmp_dir, fn, content.encode("utf-8"), f"/etc/yamos/streams/{fn}")

    fwd_rules = [
        f"hostfwd=tcp:127.0.0.1:{http_port}-:80",
        f"hostfwd=tcp:127.0.0.1:{web_port}-:8080",
        f"hostfwd=tcp:127.0.0.1:{tls_port}-:443",
        f"hostfwd=tcp:127.0.0.1:{hf_echo}-:{st_echo}",
        f"hostfwd=tcp:127.0.0.1:{hf_hc}-:{st_hc}",
        f"hostfwd=tcp:127.0.0.1:{hf_pp1}-:{st_pp1}",
        f"hostfwd=tcp:127.0.0.1:{hf_pp2}-:{st_pp2}",
        f"hostfwd=tcp:127.0.0.1:{hf_pp_in_ok}-:{st_pp_in_ok}",
        f"hostfwd=tcp:127.0.0.1:{hf_pp_in_bad}-:{st_pp_in_bad}",
        f"hostfwd=tcp:127.0.0.1:{hf_sni}-:{st_sni}",
        f"hostfwd=tcp:127.0.0.1:{hf_tlsterm}-:{st_tlsterm}",
        f"hostfwd=tcp:127.0.0.1:{hf_cap}-:{st_cap}",
        f"hostfwd=tcp:127.0.0.1:{hf_deny}-:{st_deny}",
        f"hostfwd=tcp:127.0.0.1:{hf_hcb}-:{st_hcb}",
        f"hostfwd=udp:127.0.0.1:{hf_udp_multi}-:{st_udp_multi}",
        f"hostfwd=udp:127.0.0.1:{hf_udp_one}-:{st_udp_one}",
        f"hostfwd=udp:127.0.0.1:{hf_udp_zero}-:{st_udp_zero}",
        f"hostfwd=udp:127.0.0.1:{hf_udp_flood}-:{st_udp_flood}",
    ]
    ser_sock = os.path.join(tmp_dir, "ser.sock")
    qemu_cmd = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0," + ",".join(fwd_rules),
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-serial", f"unix:{ser_sock},server=on,wait=off",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    checks = []

    def check(name, ok, detail=""):
        checks.append((name, bool(ok)))
        print(f"[STREAM-PROBE] {'PASS' if ok else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

    try:
        dl = time.monotonic() + 20.0
        while time.monotonic() < dl and not os.path.exists(ser_sock):
            time.sleep(0.1)
        ser = SerialPump(ser_sock)

        dl = time.monotonic() + args.timeout
        while time.monotonic() < dl:
            if "System ready" in ser.text():
                time.sleep(2.0)
                break
            time.sleep(0.3)

        ready = False
        for _ in range(60):
            try:
                st, _, b = http_req(web_port, "GET", "/__admin/streams", timeout=5.0)
                if st == 200 and '"ok":true' in b:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not ready:
            print("[STREAM-PROBE] serial tail:\n" + ser.text()[-2500:], flush=True)
            raise RuntimeError("yamweb streams endpoint did not become ready")

        # 1. tcp_splice_integrity_and_throughput (256 KiB round-trip)
        payload = bytes((i * 73 + 19) & 0xFF for i in range(262144))
        want_sha = hashlib.sha256(payload).hexdigest()
        s1 = socket.create_connection(("127.0.0.1", hf_echo), timeout=15.0)
        got = bytearray()
        def sender():
            s1.sendall(payload)
        th = threading.Thread(target=sender, daemon=True)
        th.start()
        while len(got) < len(payload):
            ch = s1.recv(65536)
            if not ch:
                break
            got.extend(ch)
        th.join(timeout=10.0)
        s1.close()
        got_sha = hashlib.sha256(bytes(got)).hexdigest()
        sp_bytes = max_stream_metric(web_port, "yamweb_stream_splice_bytes_total")
        check("tcp_splice_integrity_and_throughput",
              len(got) == len(payload) and got_sha == want_sha and sp_bytes >= 262144,
              f"bytes={len(got)} sha_ok={got_sha==want_sha} splice_metric={sp_bytes}")

        # 2. tcp_half_close_fin_propagation
        hc_data = b"HALFCLOSE_TEST_PAYLOAD_" * 512
        hc_sha = hashlib.sha256(hc_data).hexdigest().encode()
        s2 = socket.create_connection(("127.0.0.1", hf_hc), timeout=15.0)
        s2.sendall(hc_data)
        s2.shutdown(socket.SHUT_WR)
        resp2 = b""
        while True:
            ch = s2.recv(4096)
            if not ch:
                break
            resp2 += ch
        s2.close()
        want_r2 = b"HC_REPLY:" + str(len(hc_data)).encode() + b":" + hc_sha
        check("tcp_half_close_fin_propagation", resp2 == want_r2,
              f"got={resp2[:60]!r}")

        # 3. udp_stateful_multi_packet_and_responses
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.settimeout(4.0)
        src_ports = set()
        for i in range(4):
            us.sendto(f"pkt-{i}".encode(), ("127.0.0.1", hf_udp_multi))
            rep, _ = us.recvfrom(2048)
            txt = rep.decode("latin1", "replace")
            if txt.startswith("U:"):
                src_ports.add(txt.split(":", 2)[1])
        us.close()
        u_one = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u_one.settimeout(4.0)
        u_one.sendto(b"once", ("127.0.0.1", hf_udp_one))
        rep1, _ = u_one.recvfrom(2048)
        u_one.close()
        u_zero = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u_zero.settimeout(1.0)
        u_zero.sendto(b"oneway-syslog", ("127.0.0.1", hf_udp_zero))
        time.sleep(0.5)
        with udp_srv[3]:
            oneway_arrived = any(d == b"oneway-syslog" for _, d in udp_srv[2])
        u_zero.close()
        check("udp_stateful_multi_packet_and_responses",
              len(src_ports) == 1 and b"once" in rep1 and oneway_arrived,
              f"pinned_ports={src_ports} rep1={rep1!r} oneway={oneway_arrived}")

        # 4. proxy_protocol_v1_and_v2_roundtrip
        sp1 = socket.create_connection(("127.0.0.1", hf_pp1), timeout=10.0)
        sp1.sendall(b"HI")
        r_pp1 = sp1.recv(1024).decode("latin1", "replace")
        sp1.close()
        sp2 = socket.create_connection(("127.0.0.1", hf_pp2), timeout=10.0)
        sp2.sendall(b"HI")
        r_pp2 = sp2.recv(1024).decode("latin1", "replace")
        sp2.close()
        sp_in_ok = socket.create_connection(("127.0.0.1", hf_pp_in_ok), timeout=10.0)
        sp_in_ok.sendall(b"PROXY TCP4 203.0.113.77 198.51.100.1 44444 15005\r\nOK")
        r_in_ok = sp_in_ok.recv(1024).decode("latin1", "replace")
        sp_in_ok.close()
        sp_in_bad = socket.create_connection(("127.0.0.1", hf_pp_in_bad), timeout=10.0)
        sp_in_bad.settimeout(3.0)
        try:
            sp_in_bad.sendall(b"PROXY TCP4 203.0.113.77 198.51.100.1 44444 15006\r\nOK")
            r_in_bad = sp_in_bad.recv(1024)
        except Exception:
            r_in_bad = b""
        sp_in_bad.close()
        check("proxy_protocol_v1_and_v2_roundtrip",
              "PROXY TCP4 10.0.2.2" in r_pp1 and "V2[10.0.2.2:" in r_pp2
              and "203.0.113.77" in r_in_ok and r_in_bad == b"",
              f"v1={r_pp1[:40]!r} v2={r_pp2[:40]!r} in_ok={r_in_ok[:45]!r} in_bad_empty={r_in_bad==b''}")

        # 5. tls_sni_passthrough_routing
        def sni_call(host_sni):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection(("127.0.0.1", hf_sni), timeout=10.0)
            with ctx.wrap_socket(raw, server_hostname=host_sni) as tls:
                tls.sendall(b"PING")
                return tls.recv(1024).decode("latin1", "replace")
        sa = sni_call("alpha.sni.local")
        sb = sni_call("beta.sni.local")
        check("tls_sni_passthrough_routing",
              sa == "TLS:ALPHA:PING" and sb == "TLS:BETA:PING",
              f"alpha={sa!r} beta={sb!r}")

        # 6. l4_tls_termination_fallback
        ctx_t = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_t.check_hostname = False
        ctx_t.verify_mode = ssl.CERT_NONE
        raw_t = socket.create_connection(("127.0.0.1", hf_tlsterm), timeout=10.0)
        with ctx_t.wrap_socket(raw_t, server_hostname="term.l4.local") as ts:
            ts.sendall(b"L4_TERM_OK")
            r_t = ts.recv(1024)
        check("l4_tls_termination_fallback", r_t == b"L4_TERM_OK", f"got={r_t!r}")

        # 7. l4_policing_acl_conn_cap_and_udp_flood
        c1 = socket.create_connection(("127.0.0.1", hf_cap), timeout=5.0)
        c2 = socket.create_connection(("127.0.0.1", hf_cap), timeout=5.0)
        _ = c1.recv(32)
        _ = c2.recv(32)
        c3 = socket.create_connection(("127.0.0.1", hf_cap), timeout=5.0)
        c3.settimeout(2.0)
        try:
            r3 = c3.recv(32)
        except Exception:
            r3 = b""
        c1.close(); c2.close(); c3.close()
        cd = socket.create_connection(("127.0.0.1", hf_deny), timeout=5.0)
        cd.settimeout(2.0)
        try:
            cd.sendall(b"NO")
            rd = cd.recv(32)
        except Exception:
            rd = b""
        cd.close()
        uf = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(10):
            uf.sendto(f"fl-{i}".encode(), ("127.0.0.1", hf_udp_flood))
        uf.close()
        time.sleep(0.5)
        bans = run_serial_cmd(ser, "cat /var/lib/yamweb/yfw_bans.jsonl")
        check("l4_policing_acl_conn_cap_and_udp_flood",
              r3 == b"" and rd == b"" and "udp_flood" in bans,
              f"cap3_closed={r3==b''} deny_closed={rd==b''} flood_ban={'udp_flood' in bans}")

        # 8. l4_active_health_probes_and_lb
        hc1_state["ok"] = False
        b1_key = f"10.0.2.2:{be_hcb1}"
        down_seen = False
        dl = time.monotonic() + 8.0
        while time.monotonic() < dl:
            st_a, _, b_a = http_req(web_port, "GET", "/__admin/streams", timeout=8.0)
            if st_a == 200:
                aj = json.loads(b_a)
                for sl in aj.get("upstreams", {}).get("slots", []):
                    if sl.get("addr") == b1_key and sl.get("state") == "DOWN":
                        down_seen = True
                        break
            if down_seen:
                break
            time.sleep(0.25)
        sh = socket.create_connection(("127.0.0.1", hf_hcb), timeout=8.0)
        hb_rep = sh.recv(64)
        sh.close()
        hc1_state["ok"] = True
        up_seen = False
        dl = time.monotonic() + 8.0
        while time.monotonic() < dl:
            st_a, _, b_a = http_req(web_port, "GET", "/__admin/streams", timeout=8.0)
            if st_a == 200:
                aj = json.loads(b_a)
                for sl in aj.get("upstreams", {}).get("slots", []):
                    if sl.get("addr") == b1_key and sl.get("state") == "UP":
                        up_seen = True
                        break
            if up_seen:
                break
            time.sleep(0.25)
        check("l4_active_health_probes_and_lb",
              down_seen and b"READY b2" in hb_rep and up_seen,
              f"down={down_seen} failover={hb_rep!r} up={up_seen}")

    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            pass
        for s_item in servers:
            s_item[1].set()
            try:
                s_item[0].close()
            except Exception:
                pass
        for ts_srv, ts_stop in (tls_a, tls_b):
            ts_stop.set()
            try:
                ts_srv.close()
            except Exception:
                pass
        udp_srv[1].set()
        try:
            udp_srv[0].close()
        except Exception:
            pass
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    print(f"[STREAM-PROBE] RESULT: {passed}/{total} passed", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
