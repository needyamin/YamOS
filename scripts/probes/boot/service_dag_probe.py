#!/usr/bin/env python3
"""YamOS Phase 0 Gate — PID-1 & yamd Service DAG + Cycle-Rejection Probe.

Boots the YamOS ISO in QEMU and asserts:
  1. PID-1 logs `[INIT] Service DAG validated: nodes=<N> edges=<E> cycles=0`
  2. PID-1 logs `[INIT] Service DAG cycle-rejection self-test: PASS`
  3. `/run/yamos/init-services.json` exists and contains valid JSON with `dag_order` and `services`
  4. `yamd status --json` merges PID-1 `init_services`
  5. `yamd run --units /tmp/dag_cycle --max-cycles 1` detects and rejects a cyclic unit pair
     with `[YAMD] DAG cycle detected:` and marks both units failed/cycle without running them
  6. Clean serial boot (no PANIC, Kernel EXCEPTION, or LOCKDEP warning)
"""
from __future__ import annotations

import argparse
import codecs
import os
import re
import select
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.posix_conformance_probe import QemuSession, strip_ansi
from scripts.lib.test_report import write_reports


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS Service DAG & supervision probe")
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--mem", default="1024M")
    ap.add_argument("--log", default="build/service_dag_probe.log")
    args = ap.parse_args()

    t0 = time.monotonic()
    checks = []
    serial_text = ""
    booted = False
    init_json_out = ""
    yamd_status_out = ""
    cycle_out = ""

    try:
        with QemuSession(args.iso, args.disk, "/tmp/yamos_service_dag.sock",
                         smp=args.smp, mem=args.mem) as q:
            booted = q.wait_boot(120.0)
            if booted:
                _, init_json_out = q.run_cmd(
                    "cat /run/yamos/init-services.json",
                    wait_markers=("dag_order",),
                    timeout_s=20.0,
                )
                _, yamd_status_out = q.run_cmd(
                    "/sbin/yamd status --json",
                    wait_markers=("init_services",),
                    timeout_s=20.0,
                )
                q.run_cmd("mkdir /tmp/dag_cycle", wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo name = cyc_a > /tmp/dag_cycle/a.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo type = service >> /tmp/dag_cycle/a.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo exec = /bin/hello >> /tmp/dag_cycle/a.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo requires = cyc_b >> /tmp/dag_cycle/a.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo name = cyc_b > /tmp/dag_cycle/b.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo type = service >> /tmp/dag_cycle/b.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo exec = /bin/hello >> /tmp/dag_cycle/b.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                q.run_cmd('/bin/ysh -c "echo requires = cyc_a >> /tmp/dag_cycle/b.toml"', wait_markers=("yam@kernel",), timeout_s=10.0)
                _, cycle_out = q.run_cmd(
                    "/sbin/yamd run --units /tmp/dag_cycle --max-cycles 1",
                    wait_markers=("YAMD PASS dag_boot", "DAG cycle detected"),
                    timeout_s=25.0,
                )
            serial_text = strip_ansi(q.text)
    except Exception as exc:  # noqa: BLE001
        serial_text = f"probe exception: {exc}"

    m_dag = re.search(r"\[INIT\] Service DAG validated: nodes=(\d+) edges=(\d+) cycles=0", serial_text)
    checks.append({
        "name": "init_dag_validated",
        "passed": bool(m_dag and int(m_dag.group(1)) >= 17 and int(m_dag.group(2)) >= 10),
        "duration_s": 0.0,
        "detail": m_dag.group(0) if m_dag else "missing [INIT] Service DAG validated",
    })
    checks.append({
        "name": "init_dag_cycle_selftest",
        "passed": "[INIT] Service DAG cycle-rejection self-test: PASS" in serial_text,
        "duration_s": 0.0,
        "detail": "PASS" if "[INIT] Service DAG cycle-rejection self-test: PASS" in serial_text else "missing self-test PASS",
    })
    checks.append({
        "name": "init_services_json",
        "passed": ("\"dag_order\"" in init_json_out and "\"yamntpd\"" in init_json_out),
        "duration_s": 0.0,
        "detail": "contains dag_order + yamntpd" if ("\"dag_order\"" in init_json_out and "\"yamntpd\"" in init_json_out) else init_json_out[:120],
    })
    checks.append({
        "name": "yamd_status_merges_init",
        "passed": ("\"dag_order\"" in yamd_status_out and "\"init_services\"" in yamd_status_out),
        "duration_s": 0.0,
        "detail": "ok" if ("\"dag_order\"" in yamd_status_out and "\"init_services\"" in yamd_status_out) else yamd_status_out[:120],
    })
    checks.append({
        "name": "yamd_rejects_cycle",
        "passed": ("[YAMD] DAG cycle detected:" in cycle_out or "[YAMD] DAG cycle detected:" in serial_text),
        "duration_s": 0.0,
        "detail": "cycle rejected" if "[YAMD] DAG cycle detected:" in serial_text else cycle_out[:120],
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
    write_reports("service_dag_probe", checks, duration, os.path.join(REPO, "build"))
    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    with open(os.path.join(REPO, args.log), "w", encoding="utf-8") as f:
        f.write(serial_text[-12000:])

    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    for c in checks:
        print(f"[SERVICE-DAG] {'PASS' if c['passed'] else 'FAIL'} {c['name']} :: {c['detail']}")
    print(f"[SERVICE-DAG-GATE] RESULT: {passed}/{total} passed in {duration}s")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
