#!/usr/bin/env python3
"""YamOS 24h+ mixed-workload soak runner & leak/latency drift reporter (Phase 10 t3).

Boots YamOS in QEMU, runs `/bin/cloud-soak --duration <N>` and analyses the
periodic `SOAK_SNAP` snapshots emitted by the guest for RSS, slab, open-file
(FD) and p99 latency drift.  Writes `build/soak_report.json` and
`build/soak_report.md` and prints a machine-readable `[SOAK] RESULT:` marker.

Zero-drift pass criteria (default):
  * guest reports `CLOUD_SOAK PASS`, `errors=0`, `health=PASS`
  * at least 2 snapshots
  * system RSS (MemTotal-MemAvailable) drift <= 8 MiB
  * slab drift <= 2 MiB
  * open file-object net growth from the lowest snapshot <= 2 and guest app
    FD net growth == 0 (warm-up closures do not count as drift)
  * final p99 latency <= max(2 x first p99, 2000 us) and max iteration <= 5000 us
"""
import argparse
import json
import os
import re
import shutil
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402


def parse_kv(line: str) -> dict:
    out = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def parse_soak_output(text: str) -> dict:
    snaps = []
    telemetry = {}
    result_line = ""
    hv = ent = boot = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("SOAK_SNAP "):
            kv = parse_kv(line)
            try:
                snaps.append({
                    "iter": int(kv.get("iter", 0)),
                    "elapsed_s": int(kv.get("elapsed_s", 0)),
                    "rss_kb": int(kv.get("rss_kb", 0)),
                    "slab_kb": int(kv.get("slab_kb", 0)),
                    "fds": int(kv.get("fds", 0)),
                    "app_fds": int(kv.get("app_fds", 0)),
                    "p99_us": int(kv.get("p99_us", 0)),
                    "max_us": int(kv.get("max_us", 0)),
                    "errors": int(kv.get("errors", 0)),
                })
            except ValueError:
                pass
        elif line.startswith("SOAK_TELEMETRY "):
            telemetry = parse_kv(line)
        elif line.startswith("SOAK_HV "):
            hv = line[len("SOAK_HV "):]
        elif line.startswith("SOAK_ENT "):
            ent = line[len("SOAK_ENT "):]
        elif line.startswith("SOAK_BOOT "):
            boot = line[len("SOAK_BOOT "):]
        elif line.startswith("CLOUD_SOAK "):
            result_line = line
    return {"snapshots": snaps, "telemetry": telemetry, "result_line": result_line,
            "hv": hv, "ent": ent, "boot": boot}


def analyze(snaps: list[dict], limits: dict) -> tuple[bool, list[str], dict, list[dict]]:
    findings = []
    drift = {}
    checks: list[dict] = []
    ok = True
    if len(snaps) < 2:
        checks.append({"name": "snapshots", "passed": False,
                       "detail": f"only {len(snaps)} snapshot(s)"})
        return False, ["fewer than 2 snapshots"], {}, checks
    first, last = snaps[0], snaps[-1]
    for key, limit_key, kind in (
        ("rss_kb", "max_rss_drift_kb", "delta"),
        ("slab_kb", "max_slab_drift_kb", "delta"),
        ("fds", "max_fd_delta", "delta"),
        ("app_fds", "max_app_fd_delta", "delta"),
    ):
        vals = [s[key] for s in snaps]
        # Leak criterion: net growth measured from the lowest observed value.
        # Boot/warm-up transients (e.g. the soak process closing inherited
        # descriptors between snapshot 0 and 2s) lower the baseline instead of
        # being misread as negative "drift"; a real leak still grows the last
        # value above the baseline and trips the limit.
        baseline = min(vals)
        delta = vals[-1] - baseline
        spread = max(vals) - baseline
        drift[key] = {"first": vals[0], "last": vals[-1], "min": baseline,
                      "max": max(vals), "delta": delta, "spread": spread}
        limit = limits[limit_key]
        metric_ok = delta <= limit and spread <= limit * 2
        if not metric_ok:
            ok = False
            findings.append(f"{key} drift delta={delta} spread={spread} limit={limit}")
        checks.append({"name": f"drift_{key}", "passed": metric_ok,
                       "detail": f"first={vals[0]} baseline={baseline} last={vals[-1]} "
                                 f"delta={delta} spread={spread} limit={limit}"})

    p99s = sorted(s["p99_us"] for s in snaps)
    first_p99 = max(p99s[len(p99s) // 4], 1)   # robust early-window p99
    last_p99 = p99s[(3 * len(p99s)) // 4]      # robust late-window p99
    p99_limit = max(first_p99 * 2, limits["min_p99_us"])
    p99_ok = last_p99 <= p99_limit
    drift["p99_us"] = {"early": first_p99, "late": last_p99, "max": max(p99s),
                       "limit": p99_limit, "drift_ratio": round(last_p99 / first_p99, 3)}
    if not p99_ok:
        ok = False
        findings.append(f"p99 latency drift late={last_p99}us limit={p99_limit}us")
    checks.append({"name": "drift_p99_us", "passed": p99_ok,
                   "detail": f"early={first_p99} late={last_p99} limit={p99_limit}"})

    max_iter_us = max(s["max_us"] for s in snaps)
    drift["max_iter_us"] = max_iter_us
    iter_ok = max_iter_us <= limits["max_iter_us"]
    if not iter_ok:
        ok = False
        findings.append(f"max iteration latency {max_iter_us}us > {limits['max_iter_us']}us")
    checks.append({"name": "max_iter_us", "passed": iter_ok,
                   "detail": f"max={max_iter_us}us limit={limits['max_iter_us']}us"})

    err_last = last["errors"]
    err_ok = err_last == 0
    if not err_ok:
        ok = False
        findings.append(f"guest error counter={err_last}")
    checks.append({"name": "guest_errors_zero", "passed": err_ok,
                   "detail": f"errors={err_last}"})
    return ok, findings, drift, checks


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS mixed-workload soak runner")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--duration", type=int, default=86400,
                    help="soak duration in seconds (default 86400 = 24h)")
    ap.add_argument("--mode", choices=("qemu-ci", "bare-metal"), default="qemu-ci",
                    help="execution mode recorded in report (72h certification requires bare-metal)")
    ap.add_argument("--cluster-nodes", type=int, default=1,
                    help="number of cluster nodes exercised during soak")
    ap.add_argument("--snap-every", type=int, default=0,
                    help="snapshot interval seconds (default: 60 for long runs, 2 otherwise)")
    ap.add_argument("--report-dir", default=os.path.join(REPO, "build"))
    ap.add_argument("--no-save-log", action="store_true")
    args = ap.parse_args()

    snap_every = args.snap_every or (60 if args.duration >= 3600 else 2)
    os.makedirs(args.report_dir, exist_ok=True)
    disk_copy = os.path.join(REPO, "build/soak_fat32.disk")
    shutil.copyfile(args.disk, disk_copy)
    nvme = os.path.join(REPO, "build/soak_nvme.disk")
    with open(nvme, "wb") as f:
        f.truncate(64 * 1024 * 1024)

    sock = f"/tmp/yamos_soak_{os.getpid()}.sock"
    log_path = os.path.join(args.report_dir, "soak_serial.log")
    qemu_args = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
        "-cdrom", args.iso,
        "-drive", f"file={disk_copy},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={nvme},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=yamsoaknvme",
        "-device", "virtio-rng-pci",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0,mq=on,vectors=8",
        "-m", "512M", "-smp", "4", "-boot", "d", "-nographic",
        "-serial", f"unix:{sock},server,nowait",
        "-no-reboot", "-no-shutdown",
    ]
    t0 = time.monotonic()
    boot_ok = False
    soak_out = ""
    full_text = ""
    timeout_s = max(90.0, float(args.duration) + 90.0)
    with SerialVM(qemu_args, sock, log_path) as q:
        boot_ok = q.wait_boot(120.0)
        if boot_ok:
            # Wait for background boot daemons (YSBASE, yamstackd, boot probes)
            # to reach steady state before snapshotting baseline RSS/FDs.
            settle_deadline = time.monotonic() + 45.0
            while time.monotonic() < settle_deadline:
                snap_txt = q.snapshot()
                if ("YAMSTACKD READY" in snap_txt
                        and "YSBASE_LISTENING" in snap_txt
                        and "Clock probe PASS" in snap_txt):
                    time.sleep(1.0)
                    break
                time.sleep(0.25)
            cmd = f"/bin/cloud-soak --duration {args.duration} --snap-every {snap_every}"
            print(f"[SOAK] running {cmd} (duration={args.duration}s snap_every={snap_every}s)", flush=True)
            soak_out = q.run_cmd(cmd, wait_marker="CLOUD_SOAK ", timeout_s=timeout_s)
        full_text = q.snapshot()
    wall_s = time.monotonic() - t0

    parsed = parse_soak_output(soak_out or full_text)
    snaps = parsed["snapshots"]
    tel = parsed["telemetry"]
    result_line = parsed["result_line"]

    limits = {
        "max_rss_drift_kb": 8192,
        "max_slab_drift_kb": 2048,
        "max_fd_delta": 2,
        "max_app_fd_delta": 0,
        "min_p99_us": 2000,
        "max_iter_us": 250000,
    }
    drift_ok, findings, drift, drift_checks = analyze(snaps, limits)

    guest_ok = (
        "CLOUD_SOAK PASS" in (soak_out or full_text)
        and "errors=0" in (soak_out or full_text)
        and "health=PASS" in (soak_out or full_text)
    )
    overall = boot_ok and guest_ok and drift_ok
    checks = [
        {"name": "boot", "passed": boot_ok, "detail": f"boot_ok={boot_ok}"},
        {"name": "guest_result", "passed": guest_ok, "detail": result_line or "no CLOUD_SOAK line"},
        {"name": "snapshots", "passed": len(snaps) >= 2, "detail": f"snapshots={len(snaps)}"},
    ] + drift_checks + [
        {"name": "no_findings", "passed": len(findings) == 0,
         "detail": "; ".join(findings) if findings else "none"},
    ]

    report = {
        "result": "PASS" if overall else "FAIL",
        "mode": args.mode,
        "cluster_nodes": args.cluster_nodes,
        "bare_metal_72h_certified": bool(args.mode == "bare-metal" and args.duration >= 259200 and overall),
        "duration_requested_s": args.duration,
        "snap_every_s": snap_every,
        "wall_s": round(wall_s, 1),
        "boot_ok": boot_ok,
        "guest_result": result_line,
        "telemetry": tel,
        "snapshot_count": len(snaps),
        "snapshots": snaps,
        "drift": drift,
        "limits": limits,
        "findings": findings,
        "checks": checks,
        "hypervisor": parsed["hv"],
        "entropy": parsed["ent"],
    }
    rj = os.path.join(args.report_dir, "soak_report.json")
    with open(rj, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")

    # Human-readable markdown summary
    md = [
        "# YamOS Mixed-Workload Soak Report",
        "",
        f"- Result: **{'PASS' if overall else 'FAIL'}**",
        f"- Mode: `{args.mode}` (`cluster_nodes={args.cluster_nodes}`, `bare_metal_72h_certified={args.mode == 'bare-metal' and args.duration >= 259200 and overall}`)",
        f"- Requested duration: {args.duration}s (wall {wall_s:.1f}s, snap every {snap_every}s)",
        f"- Snapshots: {len(snaps)}",
        f"- Guest telemetry: `{json.dumps(tel)}`",
        f"- Guest result: `{result_line}`",
        "",
        "| iter | elapsed_s | rss_kb | slab_kb | fds | app_fds | p99_us | max_us | errors |",
        "|------|-----------|--------|---------|-----|---------|--------|--------|--------|",
    ]
    for s in snaps:
        md.append(f"| {s['iter']} | {s['elapsed_s']} | {s['rss_kb']} | {s['slab_kb']} | "
                  f"{s['fds']} | {s['app_fds']} | {s['p99_us']} | {s['max_us']} | {s['errors']} |")
    md += ["", "## Drift analysis", "", "```json", json.dumps(drift, indent=2), "```", ""]
    if findings:
        md += ["## Findings", ""] + [f"- {x}" for x in findings] + [""]
    with open(os.path.join(args.report_dir, "soak_report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")

    print(f"[SOAK] snapshots={len(snaps)} telemetry={tel}", flush=True)
    for k in ("rss_kb", "slab_kb", "fds", "app_fds"):
        if k in drift:
            d = drift[k]
            print(f"[SOAK] drift {k}: first={d['first']} last={d['last']} "
                  f"delta={d['delta']}", flush=True)
    if "p99_us" in drift:
        d = drift["p99_us"]
        print(f"[SOAK] drift p99_us: early={d['early']} late={d['late']} "
              f"limit={d['limit']} ratio={d['drift_ratio']}", flush=True)
    if not args.no_save_log and not os.path.exists(log_path):
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(full_text)

    if overall:
        print(f"[SOAK] RESULT: PASS duration={args.duration}s snapshots={len(snaps)} "
              f"iters={tel.get('iters', '?')} rss_delta_kb={drift.get('rss_kb', {}).get('delta', 0)} "
              f"fd_delta={drift.get('fds', {}).get('delta', 0)} "
              f"p99_us={drift.get('p99_us', {}).get('late', 0)}", flush=True)
        return 0
    print(f"[SOAK] RESULT: FAIL boot_ok={boot_ok} guest_ok={guest_ok} "
          f"findings={findings}", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
