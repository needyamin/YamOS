#!/usr/bin/env python3
"""Observability, SIEM & kdump gate (`make verify-kdump-siem`):
  Part A — Observability, Redaction & mTLS SIEM Outage/Replay:
    - Generates a fresh CA + server cert (CN=yamos.local) + client cert for
      real mutual TLS (`ssl.CERT_REQUIRED` / `MBEDTLS_SSL_VERIFY_REQUIRED`).
    - Starts host HTTP Prometheus Remote-Write receiver, OTLP receiver, and
      mTLS SIEM collector that intentionally drops the connection after 5
      records, pauses 2s, and restarts to prove buffer-and-replay (`lost=0`).
    - Verifies `/bin/yamobsd metrics`, `prom-remote-write`, `otlp-export`,
      `log-redact` (zero secret/PII leakage + rotation + zlib `.1.z`), and
      `siem-stream` (100% delivery in monotonic sequence, 0 kernel faults).
  Part B — Real Kernel Panic -> `kdump` -> Offline Symbolication:
    - Boots YamOS with blank 2 MiB `vd1` crash partition, induces `kdump-test`
      panic, and runs `scripts/tools/kdump_symbolicate.py --elf build/yamkernel.elf`
      to verify valid CRC32C, `klog` tail, and resolved source file/function/line.
"""
from __future__ import annotations

import datetime
import http.server
import ipaddress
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

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")


def make_mtls_certs(tmp: Path) -> tuple[Path, Path, Path, Path, Path]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "YamOS-SIEM-CA")])
    ca_crt = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    def issue(cn: str, is_srv: bool):
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        b = (
            x509.CertificateBuilder()
            .subject_name(nm).issuer_name(ca_name)
            .public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
        )
        if is_srv:
            b = b.add_extension(x509.SubjectAlternativeName([
                x509.DNSName("yamos.local"),
                x509.IPAddress(ipaddress.IPv4Address("10.0.2.2")),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]), critical=False)
        c = b.sign(ca_key, hashes.SHA256())
        return c, k

    sc, sk = issue("yamos.local", True)
    cc, ck = issue("yamos-siem-client", False)

    paths = (
        tmp / "siem-ca.crt", tmp / "siem-srv.crt", tmp / "siem-srv.key",
        tmp / "siem-cli.crt", tmp / "siem-cli.key",
    )
    paths[0].write_bytes(ca_crt.public_bytes(serialization.Encoding.PEM))
    paths[1].write_bytes(sc.public_bytes(serialization.Encoding.PEM))
    paths[2].write_bytes(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    paths[3].write_bytes(cc.public_bytes(serialization.Encoding.PEM))
    paths[4].write_bytes(ck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return paths


def start_http_collectors():
    prom_hits: list[bytes] = []
    otlp_hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args): pass
        def do_POST(self):
            cl = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(cl)
            if self.path == "/api/v1/write":
                prom_hits.append(body)
            elif self.path == "/v1/metrics":
                otlp_hits.append(body.decode("utf-8", "replace"))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1], prom_hits, otlp_hits


def start_mtls_siem(ca_p: Path, srv_c: Path, srv_k: Path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(srv_c), str(srv_k))
    ctx.load_verify_locations(str(ca_p))
    ctx.verify_mode = ssl.CERT_REQUIRED

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    events: dict[int, dict] = {}
    dropped_once = {"done": False}
    stop = threading.Event()

    def serve():
        srv.settimeout(0.4)
        while not stop.is_set():
            try:
                cli, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(cli, server_side=True) as tls:
                    buf = b""
                    count_on_conn = 0
                    while not stop.is_set():
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            if not line.strip():
                                continue
                            obj = json.loads(line.decode("utf-8", "replace"))
                            seq = int(obj["seq"])
                            events[seq] = obj
                            tls.sendall(f"ACK {seq}\n".encode("ascii"))
                            count_on_conn += 1
                            # Simulate a collector outage once after 5 events!
                            if not dropped_once["done"] and count_on_conn >= 5:
                                dropped_once["done"] = True
                                raise ConnectionResetError("simulated collector outage")
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=serve, daemon=True).start()
    return port, stop, srv, events, dropped_once


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:220]})
        print(f"[KDUMP-SIEM] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    tmp = Path(tempfile.mkdtemp(prefix="yamos_kdump_siem_"))
    http_srv = None
    siem_stop = None
    siem_sock = None
    try:
        ca_p, sc_p, sk_p, cc_p, ck_p = make_mtls_certs(tmp)
        http_srv, http_port, prom_hits, otlp_hits = start_http_collectors()
        siem_port, siem_stop, siem_sock, siem_events, siem_dropped = start_mtls_siem(ca_p, sc_p, sk_p)

        # Synthetic raw log with secrets + PII + enough lines to trigger rotation + zlib compress
        raw_lines = [
            "INFO auth login user=root Authorization: Bearer sk_live_secret_999 token=abc123456",
            "WARN db connect password=SuperSecret123 passphrase=HiddenPass456",
            "ERROR api req cookie=yam_admin_sid=deadbeefcafebabe APP_KEY=my_app_key_val",
            "INFO user lookup id=1990123456789 ssn=123-45-6789",
            "-----BEGIN " + "RSA PRIVATE KEY----- secret material",
            "INFO key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ]
        for i in range(18):
            raw_lines.append(f"INFO heartbeat node=node-{i} status=ok latency_ms=2")
        (tmp / "raw.log").write_text("\n".join(raw_lines) + "\n", encoding="utf-8")

        extra_ev = [
            "SECCOMP_DENY pid=42 nr=105 profile=yamweb",
            "MAC_DENY label=untrusted target=/etc/yamos/shadow",
            "YAMFILTER_DDOS src=198.51.100.7 syn_drops=1200",
            "AUTH_FAIL user=root src=203.0.113.9",
            "TPM_ATTEST_DRIFT pcr=7 status=mismatch",
        ]
        (tmp / "extra.events").write_text("\n".join(extra_ev) + "\n", encoding="utf-8")

        os_disk = tmp / "os.disk"
        shutil.copyfile(REPO / "build/yamos-fat32.disk", os_disk)
        subprocess.run(["mmd", "-i", str(os_disk), "::/obs"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for src, dst in [
            (ca_p, "::/obs/ca.crt"), (cc_p, "::/obs/cli.crt"), (ck_p, "::/obs/cli.key"),
            (tmp / "raw.log", "::/obs/raw.log"), (tmp / "extra.events", "::/obs/extra.events"),
        ]:
            subprocess.run(["mcopy", "-i", str(os_disk), str(src), dst], check=True)

        iso = REPO / "build/yamkernel.iso"
        sock_a = os.path.join(tempfile.gettempdir(), f"yamos_obs_{os.getpid()}.sock")
        qargs_a = [
            "qemu-system-x86_64", "-machine", "q35", "-cdrom", str(iso),
            "-drive", f"file={os_disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
            "-m", "512M", "-smp", "2", "-display", "none",
            "-serial", f"unix:{sock_a},server,nowait",
            "-boot", "d", "-no-reboot", "-no-shutdown",
        ]
        o_m = o_prw = o_otlp = o_red = o_siem = o_cat = full_a = ""
        boot_a = False
        with SerialVM(qargs_a, sock_a, str(REPO / "build/kdump_siem_a.log")) as vm:
            boot_a = vm.wait_boot(150.0)
            if boot_a:
                o_m = vm.run_cmd("run /bin/yamobsd metrics", wait_marker="[YAMOBSD] METRICS ", timeout_s=25.0)
                o_prw = vm.run_cmd(f"run /bin/yamobsd prom-remote-write --host 10.0.2.2 --port {http_port}",
                                   wait_marker="[YAMOBSD] PROM_REMOTE_WRITE ", timeout_s=25.0)
                o_otlp = vm.run_cmd(f"run /bin/yamobsd otlp-export --host 10.0.2.2 --port {http_port}",
                                    wait_marker="[YAMOBSD] OTLP_EXPORT ", timeout_s=25.0)
                o_red = vm.run_cmd("run /bin/yamobsd log-redact --in /mnt/vd0/obs/raw.log --out /tmp/red.jsonl --rotate-bytes 512 --service yamobsd",
                                   wait_marker="[YAMOBSD] LOG_REDACT ", timeout_s=25.0)
                o_cat = vm.run_cmd("cat /tmp/red.jsonl", timeout_s=15.0)
                o_siem = vm.run_cmd(
                    f"run /bin/yamobsd siem-stream --host 10.0.2.2 --port {siem_port} "
                    "--ca /mnt/vd0/obs/ca.crt --cert /mnt/vd0/obs/cli.crt --key /mnt/vd0/obs/cli.key "
                    "--extra-events /mnt/vd0/obs/extra.events",
                    wait_marker="[YAMOBSD] SIEM_STREAM ", timeout_s=60.0,
                )
            full_a = strip_ansi(vm.snapshot())

        rec("part_a_boot_clean", boot_a, "booted")
        req_metrics = ("yamos_syscall_total", "yamos_numa_nodes", "yamos_pmm_total_bytes",
                       "yamos_psi_cpu_some_us", "yamos_ras_ecc_ue_total", "yamos_yamfilter_syn_drops_total",
                       "yamos_nvme_smart_wear_percent", "yamos_yamfs_pools_total",
                       "yamos_yampods_total", "yamos_raft_quorum_healthy", "yamos_kdump_ready")
        miss_m = [k for k in req_metrics if k not in o_m]
        rec("openmetrics_all_families", "[YAMOBSD] METRICS PASS" in o_m and not miss_m,
            f"missing={miss_m}" if miss_m else "11/11 required families present")
        rec("prom_remote_write_and_otlp",
            "[YAMOBSD] PROM_REMOTE_WRITE PASS" in o_prw and bool(prom_hits)
            and "[YAMOBSD] OTLP_EXPORT PASS" in o_otlp and bool(otlp_hits)
            and "correlation_id" in (otlp_hits[0] if otlp_hits else ""),
            f"prom={len(prom_hits)} otlp={len(otlp_hits)}")
        leaks = [s for s in ("sk_live_secret_999", "SuperSecret123", "HiddenPass456",
                             "deadbeefcafebabe", "my_app_key_val", "1990123456789", "123-45-6789")
                 if s in o_cat]
        rec("log_redaction_rotate_compress",
            "[YAMOBSD] LOG_REDACT PASS" in o_red and "rotated=" in o_red and "rotated=0" not in o_red
            and not leaks and "compressed=" in o_red and "compressed=0" not in o_red,
            f"leaks={leaks} line={next((l.strip() for l in o_red.splitlines() if 'LOG_REDACT' in l), '')}")
        # Verify monotonic sequence 1..N with zero gaps under simulated outage
        seqs = sorted(siem_events.keys())
        expected = list(range(1, len(seqs) + 1))
        rec("siem_mtls_outage_replay_zero_loss",
            "[YAMOBSD] SIEM_STREAM PASS" in o_siem and "lost=0" in o_siem
            and siem_dropped["done"] and seqs == expected and len(seqs) >= 5,
            f"events={len(seqs)} dropped_once={siem_dropped['done']} line={next((l.strip() for l in o_siem.splitlines() if 'SIEM_STREAM' in l), '')}")
        bad_a = [m for m in BAD if m in full_a]
        rec("part_a_no_kernel_faults", not bad_a, "0 faults" if not bad_a else ",".join(bad_a))

        # Part B: Real kernel panic -> kdump -> offline CRC32C + addr2line symbolication
        os_disk_b = tmp / "os_b.disk"
        shutil.copyfile(REPO / "build/yamos-fat32.disk", os_disk_b)
        kdump_disk = tmp / "kdump.disk"
        with open(kdump_disk, "wb") as kf:
            kf.truncate(2 * 1024 * 1024)

        sock_b = os.path.join(tempfile.gettempdir(), f"yamos_kdump_{os.getpid()}.sock")
        qargs_b = [
            "qemu-system-x86_64", "-machine", "q35", "-cdrom", str(iso),
            "-drive", f"file={os_disk_b},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-drive", f"file={kdump_disk},format=raw,if=none,id=vd1",
            "-device", "virtio-blk-pci,drive=vd1",
            "-nic", "none",
            "-m", "512M", "-smp", "2", "-display", "none",
            "-serial", f"unix:{sock_b},server,nowait",
            "-boot", "d", "-no-reboot", "-no-shutdown",
        ]
        kdump_ready = False
        kdump_captured = False
        with SerialVM(qargs_b, sock_b, str(REPO / "build/kdump_siem_b.log")) as vm:
            boot_b = vm.wait_boot(150.0)
            pre = strip_ansi(vm.snapshot())
            kdump_ready = "[KDUMP] Crash partition ready: vd1" in pre
            if boot_b:
                out_p = vm.run_cmd("kdump-test", wait_marker="[KDUMP] Captured", timeout_s=25.0)
                kdump_captured = "[KDUMP] Captured" in out_p

        sym_ok = False
        sym_detail = ""
        if kdump_captured:
            rsym = subprocess.run(
                [sys.executable, str(REPO / "scripts/tools/kdump_symbolicate.py"),
                 "--dump", str(kdump_disk), "--elf", str(REPO / "build/yamkernel.elf"), "--json"],
                capture_output=True, text=True,
            )
            if rsym.returncode == 0:
                sj = json.loads(rsym.stdout)
                funcs = [f["function"] for f in sj.get("frames", [])]
                files = [f["file"] for f in sj.get("frames", [])]
                sym_ok = bool(sj.get("ok")) and any("kdump_trigger_test_panic" in fn for fn in funcs) and any("kdump.c" in fp for fp in files) and sj.get("klog_lines", 0) > 0
                sym_detail = f"crc={sj.get('crc32c')} klog={sj.get('klog_lines')} top={funcs[:2]} files={files[:2]}"
            else:
                sym_detail = (rsym.stdout + rsym.stderr).strip()[:160]
        rec("kdump_panic_capture_and_symbolicate", kdump_ready and kdump_captured and sym_ok,
            f"ready={kdump_ready} cap={kdump_captured} {sym_detail}")
    finally:
        if http_srv:
            http_srv.shutdown()
        if siem_stop:
            siem_stop.set()
        if siem_sock:
            siem_sock.close()
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    write_reports("verify-kdump-siem", checks, dt, str(REPO / "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[KDUMP-SIEM] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
