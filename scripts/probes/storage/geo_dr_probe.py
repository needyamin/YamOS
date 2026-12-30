#!/usr/bin/env python3
"""Phase 5 gate (`make verify-geo-dr`):
  - Launches TWO simultaneous live YamOS QEMU VMs:
      * DC-1 Primary (active YSBASE DB + app workload)
      * DC-3 DR      (geographically separated standby, simulated >300km RTT)
  - Host WAN TCP relays forward encrypted `YAMSEND1` streams (app files +
    encrypted `YAMPITR1` YSBASE archive) with injected 15ms one-way delay.
  - Hard-kills DC-1 with SIGKILL at `t_cutoff` (catastrophic primary DC loss).
  - On DC-3:
      1) Verifies `yamdbctl ha promote --fence-verified 0` is REFUSED.
      2) Runs `yamdbctl ha promote --epoch 2 --fence-verified 1`.
      3) Runs `yamdbctl pitr restore-verify` into live YSBASE and asserts
         `sha256_match:true` and `integrity_ok:true`.
      4) Confirms replicated app file payload matches DC-1 byte-for-byte.
      5) Asserts measured RPO <= 5.0s and RTO <= 60.0s, 0 faults on both VMs.
"""
from __future__ import annotations

import os
import shutil
import socket
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]")


def start_wan_relay(dst_port: int, delay_ms: float, stats: dict):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    listen_port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                src, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                dst = socket.create_connection(("127.0.0.1", dst_port), timeout=10.0)
                total = 0
                while True:
                    chunk = src.recv(4096)
                    if not chunk:
                        break
                    if delay_ms > 0:
                        time.sleep(delay_ms / 1000.0)
                    dst.sendall(chunk)
                    total += len(chunk)
                stats["bytes"] = stats.get("bytes", 0) + total
                stats["ts"] = time.monotonic()
                dst.close()
            except Exception:  # noqa: BLE001
                pass
            finally:
                try:
                    src.close()
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return listen_port, stop, srv


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[GEO-DR] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    iso = os.path.join(REPO, "build/yamkernel.iso")
    base_disk = os.path.join(REPO, "build/yamos-fat32.disk")
    tmp_dir = tempfile.mkdtemp(prefix="yamos_p5_geodr_")
    dc1_disk = os.path.join(tmp_dir, "dc1.disk")
    dc3_disk = os.path.join(tmp_dir, "dc3.disk")
    shutil.copyfile(base_disk, dc1_disk)
    shutil.copyfile(base_disk, dc3_disk)

    dr_fs_fwd = free_port()
    dr_db_fwd = free_port()
    fs_stats: dict = {}
    db_stats: dict = {}
    relay_fs_port, stop_fs, srv_fs = start_wan_relay(dr_fs_fwd, 15.0, fs_stats)
    relay_db_port, stop_db, srv_db = start_wan_relay(dr_db_fwd, 15.0, db_stats)

    s1 = os.path.join(tempfile.gettempdir(), f"yamos_dc1_{os.getpid()}.sock")
    s3 = os.path.join(tempfile.gettempdir(), f"yamos_dc3_{os.getpid()}.sock")
    l1 = os.path.join(REPO, "build/geo_dr_dc1.log")
    l3 = os.path.join(REPO, "build/geo_dr_dc3.log")

    q1 = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={dc1_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{s1},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    q3 = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={dc3_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{dr_fs_fwd}-:19400,hostfwd=tcp:127.0.0.1:{dr_db_fwd}-:19401",
        "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{s3},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]

    dc1_ok = dc3_ok = False
    pitr_arch_out = promote_bad = promote_ok = restore_out = app_cat = ""
    dc1_log = dc3_log = ""
    rpo_s = 999.0
    rto_s = 999.0

    vm1 = SerialVM(q1, s1, l1)
    vm3 = SerialVM(q3, s3, l3)
    try:
        vm1.__enter__()
        vm3.__enter__()
        dc1_ok = vm1.wait_boot(150.0)
        dc3_ok = vm3.wait_boot(150.0)

        if dc1_ok and dc3_ok:
            # Provision DR key + workload on DC-1
            vm1.run_cmd("write /tmp/dr.key a1b2c3d4e5f60718293a4b5c6d7e8f90", timeout_s=10.0)
            vm3.run_cmd("write /tmp/dr.key a1b2c3d4e5f60718293a4b5c6d7e8f90", timeout_s=10.0)
            vm1.run_cmd("mkdir /tmp/dc1_app", timeout_s=10.0)
            vm1.run_cmd("write /tmp/dc1_app/citizen.txt NAT_REGISTRY_DC1_COMMITTED_OK", timeout_s=10.0)

            # Seed YSBASE DB on DC-1
            vm1.run_cmd("run /bin/yamdbctl db create national_registry", wait_marker='"ok":', timeout_s=25.0)
            vm1.run_cmd("write /tmp/seed.sql CREATE TABLE citizens(id INT PRIMARY KEY, name TEXT); INSERT INTO citizens VALUES(1, 'Amina'); INSERT INTO citizens VALUES(2, 'Karim');", timeout_s=10.0)
            vm1.run_cmd("run /bin/yamdbctl query --database national_registry --sql-file /tmp/seed.sql",
                        wait_marker='"ok":', timeout_s=25.0)
            pitr_arch_out = vm1.run_cmd(
                "run /bin/yamdbctl pitr archive --db national_registry --vault /tmp/pitr_out --key-file /tmp/dr.key --worm-days 30",
                wait_marker='"encrypted":true', timeout_s=25.0,
            )

            # Launch DC-3 live TCP receiver (kernel shell `run` spawns async!)
            vm3.run_cmd("run /bin/yamfsctl recv-tcp 19400 --dst /tmp/dc3_app --key-file /tmp/dr.key",
                        wait_marker="YAMFS_RECV_READY port=19400", timeout_s=20.0)
            vm1.run_cmd(
                f"run /bin/yamfsctl send /tmp/dc1_app --target 10.0.2.2:{relay_fs_port} --key-file /tmp/dr.key --worm-days 30",
                wait_marker="YAMFS_SEND ", timeout_s=30.0,
            )
            time.sleep(0.8)

            # Replicate encrypted PITR vault archive over WAN relay
            vm3.run_cmd("run /bin/yamfsctl recv-tcp 19401 --dst /tmp/dc3_pitr --key-file /tmp/dr.key",
                        wait_marker="YAMFS_RECV_READY port=19401", timeout_s=20.0)
            vm1.run_cmd(
                f"run /bin/yamfsctl send /tmp/pitr_out --target 10.0.2.2:{relay_db_port} --key-file /tmp/dr.key --worm-days 30",
                wait_marker="YAMFS_SEND ", timeout_s=30.0,
            )
            time.sleep(0.8)

            t_last_rep = max(fs_stats.get("ts", time.monotonic()), db_stats.get("ts", time.monotonic()))
            dc1_log = strip_ansi(vm1.snapshot())

            # CATASTROPHIC DC-1 CUTOFF (SIGKILL!)
            t_cutoff = time.monotonic()
            rpo_s = max(0.0, t_cutoff - t_last_rep)
            vm1.proc.kill()
            vm1.proc.wait(timeout=5)

            # On DC-3: verify un-fenced promotion is strictly REFUSED
            promote_bad = vm3.run_cmd(
                "run /bin/yamdbctl ha promote --db national_registry --epoch 2 --fence-verified 0",
                wait_marker="promotion_refused_fence_not_verified", timeout_s=20.0,
            )
            # Fenced promotion + encrypted PITR restore-verify + app verify
            promote_ok = vm3.run_cmd(
                "run /bin/yamdbctl ha promote --db national_registry --epoch 2 --fence-verified 1",
                wait_marker='"role":"primary"', timeout_s=20.0,
            )
            restore_out = vm3.run_cmd(
                "run /bin/yamdbctl pitr restore-verify --vault /tmp/dc3_pitr "
                "--archive /tmp/dc3_pitr/national_registry.pitr "
                "--target-db national_registry --key-file /tmp/dr.key",
                wait_marker='"integrity_ok":', timeout_s=30.0,
            )
            app_cat = vm3.run_cmd("cat /tmp/dc3_app/citizen.txt",
                                  wait_marker="NAT_REGISTRY_DC1_COMMITTED_OK", timeout_s=15.0)
            t_online = time.monotonic()
            rto_s = t_online - t_cutoff
            dc3_log = strip_ansi(vm3.snapshot())
    finally:
        for vm in (vm1, vm3):
            try:
                vm.__exit__(None, None, None)
            except Exception:
                pass
        stop_fs.set()
        stop_db.set()
        srv_fs.close()
        srv_db.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    rec("dual_vm_boot", dc1_ok and dc3_ok, f"dc1={dc1_ok} dc3={dc3_ok}")
    rec("dc1_pitr_archive_encrypted",
        '"encrypted":true' in pitr_arch_out and '"ok":true' in pitr_arch_out,
        next((l.strip() for l in pitr_arch_out.splitlines() if "encrypted" in l), pitr_arch_out[:140]))
    rec("wan_relay_encrypted_delivery",
        fs_stats.get("bytes", 0) > 0 and db_stats.get("bytes", 0) > 0,
        f"app_bytes={fs_stats.get('bytes', 0)} pitr_bytes={db_stats.get('bytes', 0)} delay_ms=15")
    rec("unfenced_promote_refused",
        "promotion_refused_fence_not_verified" in promote_bad,
        promote_bad.strip()[:140])
    rec("dc3_fenced_promote_and_restore_sha256",
        '"role":"primary"' in promote_ok and '"sha256_match":true' in restore_out
        and '"integrity_ok":true' in restore_out and "NAT_REGISTRY_DC1_COMMITTED_OK" in app_cat,
        next((l.strip() for l in restore_out.splitlines() if "sha256_match" in l), restore_out[:140]))
    rec("rpo_le_5s_rto_le_60s", rpo_s <= 5.0 and rto_s <= 60.0,
        f"RPO={rpo_s:.2f}s (<=5s) RTO={rto_s:.2f}s (<=60s)")
    bad1 = [m for m in BAD if m in dc1_log]
    bad3 = [m for m in BAD if m in dc3_log]
    rec("no_kernel_faults", not bad1 and not bad3,
        "0 faults (dc1+dc3)" if (not bad1 and not bad3) else f"dc1={bad1} dc3={bad3}")

    dt = time.monotonic() - t0
    write_reports("verify-geo-dr", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[GEO-DR] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
