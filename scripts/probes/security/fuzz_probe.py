#!/usr/bin/env python3
"""Phase 5 corpus-backed fuzz gate (`make verify-fuzz`).

Boots the YamOS ISO, runs `/bin/yam-fuzz` (syscall fault storm, network storm,
and the checked-in `fuzz/corpus/*` harnesses for path/symlink traversal, YamFS
metadata blocks, TCP option/SACK framing, DNS/DHCP packets, and YamFilter
rules), and verifies every harness reports executed cases with zero crashes and
a clean boot log.

Writes `build/fuzz_probe.json` and prints:
    [FUZZ-GATE] RESULT: N/M passed in Xs
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402

BAD_LOG_MARKERS = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]")


def parse_count(out: str, pattern: str) -> list[int]:
    m = re.search(pattern, out)
    if not m:
        return []
    return [int(g) for g in m.groups()]


def qemu_args(iso: str, disk: str, sock: str) -> list[str]:
    return [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2",
        "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS Phase 5 corpus fuzz gate")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--iters", type=int, default=128)
    ap.add_argument("--report-dir", default=os.path.join(REPO, "build"))
    ap.add_argument("--boot-timeout", type=float, default=150.0)
    ap.add_argument("--fuzz-timeout", type=float, default=120.0)
    args = ap.parse_args()

    t0 = time.monotonic()
    os.makedirs(args.report_dir, exist_ok=True)
    checks: list[dict] = []
    fuzz_out = ""
    full_log = ""
    boot_ok = False
    detail = ""

    def add(name: str, ok: bool, msg: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": msg})
        print(f"[FUZZ-GATE] {name}: {'PASS' if ok else 'FAIL'} ({msg})", flush=True)

    if not os.path.isfile(args.iso):
        add("iso_present", False, f"ISO not found: {args.iso}")
    elif not os.path.isfile(args.disk):
        add("disk_present", False, f"disk image not found: {args.disk}")
    else:
        sock = os.path.join(tempfile.gettempdir(), f"yamos_fuzz_{os.getpid()}.sock")
        log_path = os.path.join(args.report_dir, "fuzz_probe.log")
        try:
            with SerialVM(qemu_args(args.iso, args.disk, sock), sock, log_path) as vm:
                boot_ok = vm.wait_boot(args.boot_timeout)
                if boot_ok:
                    fuzz_out = vm.run_cmd(
                        f"/bin/yam-fuzz --iters {max(1, args.iters)}",
                        wait_marker="YAM_FUZZ PASS",
                        timeout_s=args.fuzz_timeout,
                    )
                full_log = vm.snapshot()
        except Exception as exc:  # noqa: BLE001
            detail = f"QEMU exception: {exc}"
            full_log = ""
        else:
            detail = ""

    add("boot", boot_ok, "YamOS userspace booted" if boot_ok else (detail or "boot timeout"))

    paths = parse_count(fuzz_out, r"FUZZ_PATHS PASS cases=(\d+)")
    add("paths_symlinks", bool(paths) and paths[0] > 0,
        f"cases={paths[0]}" if paths else "FUZZ_PATHS PASS not reported")

    yamfs = parse_count(fuzz_out, r"FUZZ_YAMFS PASS blocks=(\d+)")
    add("yamfs_blocks", bool(yamfs) and yamfs[0] > 0,
        f"blocks={yamfs[0]}" if yamfs else "FUZZ_YAMFS PASS not reported")

    net = parse_count(fuzz_out, r"FUZZ_NET_PARSERS PASS tcp=(\d+) dns=(\d+) dhcp=(\d+)")
    add("tcp_dns_dhcp_parsers", bool(net) and all(n > 0 for n in net),
        f"tcp={net[0]} dns={net[1]} dhcp={net[2]}" if net else "FUZZ_NET_PARSERS PASS not reported")

    yfw = parse_count(fuzz_out, r"FUZZ_YFW PASS rules=(\d+)")
    add("yamfilter_rules", bool(yfw) and yfw[0] > 0,
        f"rules={yfw[0]}" if yfw else "FUZZ_YFW PASS not reported")

    p4e = parse_count(fuzz_out, r"FUZZ_P4_EXTENDED PASS ipc=(\d+) tls=(\d+) bgp=(\d+) wg=(\d+) pqc=(\d+)")
    add("p4_extended_corpus", bool(p4e) and all(n > 0 for n in p4e),
        f"ipc={p4e[0]} tls={p4e[1]} bgp={p4e[2]} wg={p4e[3]} pqc={p4e[4]}" if p4e else "FUZZ_P4_EXTENDED PASS not reported")

    corpus = parse_count(fuzz_out, r"FUZZ_CORPUS PASS total=(\d+)")
    add("corpus_total", bool(corpus) and corpus[0] > 0,
        f"total={corpus[0]}" if corpus else "FUZZ_CORPUS PASS not reported")

    sc = parse_count(fuzz_out, r"FUZZ_SYSCALL PASS cases=(\d+) crashes=(\d+)")
    add("syscall_fault_storm", bool(sc) and sc[0] > 0 and sc[1] == 0,
        f"cases={sc[0]} crashes={sc[1]}" if sc else "FUZZ_SYSCALL PASS not reported")

    np = parse_count(fuzz_out, r"FUZZ_NET PASS pkts=(\d+) errors_handled=ok crashes=(\d+)")
    add("network_storm", bool(np) and np[0] > 0 and np[1] == 0,
        f"pkts={np[0]} crashes={np[1]}" if np else "FUZZ_NET PASS not reported")

    bad = [m for m in BAD_LOG_MARKERS if m in full_log]
    add("clean_boot_log", boot_ok and not bad,
        "no PANIC/EXCEPTION/LOCKDEP/[ FAIL ]" if not bad else "found: " + ",".join(bad))

    add("overall", "YAM_FUZZ PASS" in fuzz_out,
        "YAM_FUZZ PASS" if "YAM_FUZZ PASS" in fuzz_out else (fuzz_out[-160:] or "no fuzz output"))

    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    dur = round(time.monotonic() - t0, 2)
    payload = {
        "suite": "verify-fuzz",
        "passed": passed,
        "total": total,
        "failures": total - passed,
        "duration_s": dur,
        "checks": checks,
        "fuzz_output": strip_ansi(fuzz_out),
    }
    report_path = os.path.join(args.report_dir, "fuzz_probe.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\n[FUZZ-GATE] RESULT: {passed}/{total} passed in {dur}s")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
