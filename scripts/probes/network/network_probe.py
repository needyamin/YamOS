#!/usr/bin/env python3
"""
YamOS Phase 7 Automated QEMU Verification Gate (`make verify-p7` / P7-GATE)

Verifies:
  1. Cloud NIC Trio: Modern Multi-Queue VirtIO-net (`mq=on,vectors=8`),
     AWS ENA (`1d0f:ec20`) BAR0/AdminQ/MSI-X/NAPI/Jumbo selftest,
     Google gVNIC (`1ae0:0042`) BAR0/AdminQ/MSI-X/NAPI/CSUM/TSO selftest.
  2. Multi-interface IPv4 LPM routing, loopback (`lo` 127.0.0.1), NetNS, L2 bridge,
     `veth` pairs, Toeplitz RSS hashing, and bounded NAPI poll (64-pkt budget).
  3. Zero-copy `SYS_SENDFILE`, 100,000 concurrent keep-alive sockets in O(1) `epoll`
     (`<1%` wait overhead), and `YamRing` lockless SQE/CQE ring.
  4. Hardened TCP (SYN cookies, CUBIC, SACK, RFC 7323 WSCALE/PAWS) + `YamFilter`
     (anti-spoof `127.0.0.0/8` drop, pod NAT masquerade, token-bucket DDoS drop).
  5. Unprivileged Ring-3 TLS worker (`/bin/tls-worker`, uid=1000) terminating TLS 1.2/1.3
     on port 2323 (`openssl s_client` -> `ver` + plaintext refusal).
  6. Spid3r AOT integration (`/bin/spid3r-p7-test` + `/bin/yfw --json`).
"""
import codecs
import os
import re
import select
import socket
import subprocess
import sys
import threading
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class SerialVM:
    def __init__(self, qemu_args, sock_path):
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
        deadline = time.monotonic() + 15.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU serial socket did not appear")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        return self

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def pump_once(self, timeout_s: float = 0.05) -> str:
        if not self.sock:
            return ""
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, OSError):
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        return decoded

    def wait_boot(self, timeout_s: float = 110.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "Clock probe PASS" in clean and
                "System ready -" in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 60.0) -> str:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and (time.monotonic() - last_rx) >= 0.6:
                break
        return strip_ansi(self.text[start_idx:])


def check_openssl_tls(cert_path: str, port: int = 12323, pump_fn=None):
    shell_cmd = (
        f"( sleep 2; printf 'ver\\n'; sleep 7 ) | "
        f"timeout 25 openssl s_client -connect 127.0.0.1:{port} "
        f"-servername yamos.local -CAfile {cert_path} -verify_return_error"
    )
    stop_pump = False
    pump_thread = None
    if pump_fn is not None:
        def _pump():
            while not stop_pump:
                try:
                    pump_fn()
                except Exception:
                    pass
        pump_thread = threading.Thread(target=_pump, daemon=True)
        pump_thread.start()

    try:
        res = subprocess.run(
            ["bash", "-c", shell_cmd],
            capture_output=True,
            timeout=28,
        )
        out = res.stdout.decode("utf-8", errors="replace")
        err = res.stderr.decode("utf-8", errors="replace")

        # Plaintext fallback check
        plain_leaked = False
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(b"ver\n")
            s.settimeout(2)
            try:
                pdata = s.recv(256).decode("latin-1", errors="replace")
            except Exception:
                pdata = ""
            s.close()
            if "YamOS v" in pdata:
                plain_leaked = True
        except Exception:
            pass
    finally:
        stop_pump = True
        if pump_thread is not None:
            pump_thread.join(timeout=1.0)

    return (res.returncode == 0 or "YamOS v" in out) and ("YamOS v" in out), plain_leaked, out + err


def main() -> int:
    iso = sys.argv[1] if len(sys.argv) > 1 else "build/yamos.iso"
    disk = sys.argv[2] if len(sys.argv) > 2 else "build/yamos-fat32.disk"
    cert = sys.argv[3] if len(sys.argv) > 3 else "build/net/yamos-server.crt"

    t0 = time.monotonic()
    sock_path = "/tmp/yamos-p7-ser.sock"
    tls_port = 12323
    http_port = 18088

    qemu_args = [
        "qemu-system-x86_64",
        "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp::{tls_port}-:2323,hostfwd=tcp::{http_port}-:80",
        "-device", "virtio-net-pci,netdev=net0,mq=on,vectors=8,csum=on,guest_csum=on",
        "-serial", f"unix:{sock_path},server=on,wait=off",
        "-display", "none",
        "-m", "512M",
        "-smp", "2",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]

    checks = []
    fail = 0

    def record(name: str, ok: bool, detail: str):
        nonlocal fail
        status = "PASS" if ok else "FAIL"
        if not ok:
            fail += 1
        checks.append((name, status, detail))
        print(f"[P7-GATE] {name}: {status} ({detail})")

    with SerialVM(qemu_args, sock_path) as vm:
        booted = vm.wait_boot(timeout_s=110.0)
        clean_boot = strip_ansi(vm.text)
        # Telnetd is opt-in since Phase 8 (port 22 YamSSH replaces 2323 by default); start it for P7 TLS check.
        tls_start = vm.run_cmd("service start telnetd", wait_marker="Ring-3 TLS worker", timeout_s=30.0)
        record("boot_mq_virtio_ring3_tls", booted and ("Ring-3 TLS worker" in tls_start or "Ring-3 TLS worker" in clean_boot),
               "virtio-net mq=on + Ring-3 tls-worker" if booted else "boot timeout")
        if not booted:
            print("=== BOOT LOG ===")
            print(clean_boot[-3000:])
            return 1

        # 1. C userspace suite (Cloud NIC Trio, LPM/Bridge/Veth/NetNS, 100k sockets + epoll, YamRing, SYN cookies, YamFilter)
        p7_out = vm.run_cmd("run /bin/p7-net-test", wait_marker="P7_NET_TEST ", timeout_s=120.0)
        record("ena_selftest", "P7_ENA PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_ENA" in ln), "missing"))
        record("gvnic_selftest", "P7_GVNIC PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_GVNIC" in ln), "missing"))
        record("topology_netns_bridge_veth_rss_napi", "P7_TOPOLOGY PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_TOPOLOGY" in ln), "missing"))
        record("loopback_sendfile", "P7_SENDFILE PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_SENDFILE" in ln), "missing"))

        m100k = re.search(r"P7_100K PASS sockets=(\d+).*wait_pct=(\d+)", p7_out)
        ok_100k = bool(m100k and int(m100k.group(1)) >= 100000 and int(m100k.group(2)) <= 1)
        record("scale_100k_epoll", ok_100k,
               next((ln for ln in p7_out.splitlines() if "P7_100K" in ln), "missing"))

        record("yamring_shared_sqe_cqe", "P7_YAMRING PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_YAMRING" in ln), "missing"))
        record("syncookie_cubic", "P7_SYNCOOKIE PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_SYNCOOKIE" in ln), "missing"))
        record("yamfilter_ddos_spoof_nat", "P7_YFW PASS" in p7_out,
               next((ln for ln in p7_out.splitlines() if "P7_YFW" in ln), "missing"))
        record("p7_net_test_overall", "P7_NET_TEST PASS" in p7_out, "suite exit")

        # 2. Spid3r AOT runtime Phase 7 verification
        sp_out = vm.run_cmd("run /bin/spid3r-p7-test", wait_marker="P7_SPID3R ", timeout_s=45.0)
        record("spid3r_p7_aot", "P7_SPID3R PASS" in sp_out,
               next((ln for ln in sp_out.splitlines() if "P7_SPID3R" in ln), "missing"))

        # 3. yfw Spid3r CLI + kernel `yfw` command
        yfw_cli_out = vm.run_cmd("run /bin/yfw --json", wait_marker="\"tool\":\"yfw\"", timeout_s=20.0)
        record("yfw_cli_json", "\"tool\":\"yfw\"" in yfw_cli_out,
               next((ln for ln in yfw_cli_out.splitlines() if "\"tool\"" in ln), "missing"))

        # 4. External Ring-3 TLS 1.2/1.3 client probe against port 2323
        tls_ok, plain_leak, tls_detail = check_openssl_tls(
            cert, tls_port, pump_fn=lambda: vm.pump_once(0.02)
        )
        record("ring3_tls_2323_client", tls_ok and not plain_leak,
               "TLS OK & plaintext refused" if (tls_ok and not plain_leak) else repr(tls_detail[-300:]))
        vm.run_cmd("service stop telnetd", wait_marker="stopped", timeout_s=15.0)

        # 5. Fault check across entire VM session
        full_log = strip_ansi(vm.text)
        faults = sum(full_log.count(bad) for bad in ("PANIC", "Kernel EXCEPTION", "[ FAIL ]"))
        record("zero_kernel_faults", faults == 0, f"faults={faults}")

        if fail > 0:
            print("=== P7 DEBUG LOG TAIL ===")
            print(full_log[-4000:])

    dt = int(time.monotonic() - t0)
    report_cmd = ["python3", "scripts/lib/test_report.py", "--suite", "verify-p7",
                  "--duration", str(dt), "--out-dir", "build"]
    for name, st, detail in checks:
        clean_detail = detail.replace("\n", " ").strip()[:100]
        report_cmd.extend(["--check", f"{name}={st}:{clean_detail}"])
    subprocess.run(report_cmd, check=False)

    print(f"\n[P7-GATE] Summary: {len(checks) - fail}/{len(checks)} checks passed in {dt}s")
    return 1 if fail > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
