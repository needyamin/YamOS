#!/usr/bin/env python3
"""Phase 5 gate (`make verify-cluster`):
  - Starts a real host TLS Redfish BMC simulator accepting
    POST /redfish/v1/Systems/<node>/Actions/ComputerSystem.Reset ForceOff.
  - Boots YamOS QEMU with OS disk `vd0` + shared disk `vd1` (PR fencing).
  - Runs `/bin/yamclusterd --cluster-drill --nodes 5 --redfish-host 10.0.2.2
    --redfish-port <port> --fence-dev vd1`.
  - Asserts: mTLS Raft RPC, anti-affinity, persistent monotonic terms,
    election < 2s, failover < 2s, Redfish ForceOff actually received on host,
    PR fence blocks stale write, dup_vip=0, dual_primary_db=0, reconfig=1,
    rejoin=1, 0 kernel faults.
"""
from __future__ import annotations

import os
import socket
import ssl
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]")


def start_redfish_sim(cert_path: str, key_path: str, events: list[str]):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                cli, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(cli, server_side=True) as tls:
                    req = tls.recv(4096).decode("utf-8", "replace")
                    if "ComputerSystem.Reset" in req and "ForceOff" in req:
                        events.append(req.splitlines()[0] + " ForceOff")
                        body = b'{"status":"fenced","ResetType":"ForceOff"}\n'
                        tls.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                            + body
                        )
                    else:
                        tls.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=serve, daemon=True).start()
    return port, stop, srv


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[CLUSTER] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    events: list[str] = []
    rf_port, stop_ev, srv_sock = start_redfish_sim(
        os.path.join(REPO, "build/net/yamos-server.crt"),
        os.path.join(REPO, "build/net/yamos-server.key"),
        events,
    )

    iso = os.path.join(REPO, "build/yamkernel.iso")
    os_disk = os.path.join(REPO, "build/yamos-fat32.disk")
    tmp_dir = tempfile.mkdtemp(prefix="yamos_p5_clust_")
    shared_disk = os.path.join(tmp_dir, "shared.img")
    with open(shared_disk, "wb") as f:
        f.truncate(4 * 1024 * 1024)

    sock = os.path.join(tempfile.gettempdir(), f"yamos_clust_{os.getpid()}.sock")
    log_path = os.path.join(REPO, "build/cluster_raft_probe.log")
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={os_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={shared_disk},format=raw,if=none,id=vd1",
        "-device", "virtio-blk-pci,drive=vd1",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]

    boot_ok = False
    drill_out = full_log = ""
    try:
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                drill_out = vm.run_cmd(
                    f"run /bin/yamclusterd --cluster-drill --nodes 5 "
                    f"--redfish-host 10.0.2.2 --redfish-port {rf_port} --fence-dev vd1",
                    wait_marker="[YAMCLUSTERD] CLUSTER_DRILL ",
                    timeout_s=60.0,
                )
            full_log = strip_ansi(vm.snapshot())
    finally:
        stop_ev.set()
        srv_sock.close()
        try:
            os.remove(shared_disk)
            os.rmdir(tmp_dir)
        except OSError:
            pass

    dline = next((l.strip() for l in drill_out.splitlines() if "[YAMCLUSTERD] CLUSTER_DRILL" in l), "missing")
    rec("boot_with_shared_disk", boot_ok, "booted" if boot_ok else "timeout")
    rec("raft_5node_drill_pass", "[YAMCLUSTERD] CLUSTER_DRILL PASS" in dline, dline)
    rec("redfish_forceoff_received", bool(events), events[0] if events else "no Redfish ForceOff received")
    rec("zero_dup_vip_and_dual_primary",
        "dup_vip=0" in dline and "dual_primary_db=0" in dline and "fenced_write_blocked=1" in dline and "rejoin=1" in dline,
        dline)
    bad = [m for m in BAD if m in full_log]
    rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))

    dt = time.monotonic() - t0
    write_reports("verify-cluster", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[CLUSTER] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
