#!/usr/bin/env python3
"""Strict YamOS CI gate runner.

Wraps every `verify-*` target (plus analyze, vendor lock, SBOM, and
reproducibility gates) and fails the run when:

  * a gate command exits non-zero (no `|| true` masking anywhere),
  * a gate executes zero assertions (empty/missing report or summary),
  * any assertion failed, or
  * a test was skipped without being explicitly allowed.

Every gate's structured report is cross-checked: JSON reports in build/
(test_report.py suites, p10/p11 probe JSON, matrix/fuzz reports) and, for
text-only probes, the printed `N/M passed` summary lines. Results are written
to build/gate_report.json and build/gate_report.xml (JUnit).
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from typing import Any

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@dataclasses.dataclass
class Gate:
    name: str
    target: str
    reports: list[str] = dataclasses.field(default_factory=list)
    text_patterns: list[str] = dataclasses.field(default_factory=list)
    markers: list[str] = dataclasses.field(default_factory=list)
    min_assertions: int = 1
    allow_skips: int = 0
    timeout_s: int = 3600
    description: str = ""


GATES: list[Gate] = [
    Gate("verify-log", "verify-log", reports=["report-verify-log.json"],
         markers=["[VERIFY] PASS"], min_assertions=1,
         description="Boot log verification (strict serial-log assertions)"),
    Gate("verify-runtime", "verify-runtime", reports=["__KEEP_REPORT_verify-runtime__.json"],
         markers=["[P0-PROBE] PASS"], min_assertions=1),
    Gate("verify-smp", "verify-smp", reports=["__KEEP_REPORT_verify-smp__.json"], min_assertions=1),
    Gate("verify-spid3r-pal", "verify-spid3r-pal", reports=["__KEEP_REPORT_verify-spid3r-pal__.json"], min_assertions=1),
    Gate("verify-spid3r-selfhost", "verify-spid3r-selfhost", reports=["__KEEP_REPORT_verify-spid3r-selfhost__.json"],
         markers=["[P3-PROBE] PASS"], min_assertions=1),
    Gate("verify-memory", "verify-memory", reports=["report-p4.json"], min_assertions=1),
    Gate("verify-reclaim", "verify-reclaim", reports=["report-p5.json"], min_assertions=1),
    Gate("verify-storage", "verify-storage", reports=["report-p6_probe.json"], min_assertions=1),
    Gate("verify-net", "verify-net", reports=["__KEEP_REPORT_verify-net__.json"], min_assertions=1),
    Gate("verify-security", "verify-security", reports=["__KEEP_REPORT_verify-security__.json"], min_assertions=1),
    Gate("verify-hw", "verify-hw", reports=["__KEEP_REPORT_verify-hw__.json"],
         markers=["[P8-HW-GATE] RESULT:"], min_assertions=12,
         description="Hardware & storage gate (swap/zram/MGLRU, YamFS pools, ext4 e2fsck, AHCI, xHCI hotplug, buses/ACPI)"),
    Gate("verify-net-scale", "verify-net-scale", reports=["__KEEP_REPORT_verify-net-scale__.json"],
         markers=["[P9-GATE] RESULT:"], min_assertions=20,
         description="Dual-stack networking & scale gate (IPv6/VLAN/WireGuard/BBRv2/QUIC+H3/Wasm, /proc/metrics, LA57, NUMA)"),
    Gate("verify-web", "verify-web", reports=[],
         text_patterns=[r"=== Web & DB Gate Summary \((\d+)/(\d+) passed",
                        r"\[P4-GATE\] RESULT: (\d+)/(\d+) passed"],
         markers=["[P4-GATE] RESULT:"], min_assertions=1),
    Gate("verify-cloud-ops", "verify-cloud-ops", reports=["p10_probe.json"],
         markers=["[P10-GATE] RESULT:"], min_assertions=1),
    Gate("verify-lts", "verify-lts", reports=["p11_probe.json"],
         markers=["[P11-GATE] RESULT:"], min_assertions=1),
    Gate("verify-hcl", "verify-hcl", reports=["report-verify-hcl.json"],
         markers=["[HCL] RESULT:"], min_assertions=9,
         description="NIC HCL probe (igb live bind, catalog completeness, e1000 regression)"),
    Gate("verify-installer", "verify-installer", reports=["report-verify-installer.json"],
         markers=["[INSTALLER] RESULT:"], min_assertions=14,
         description="Disk installer gate (unattended + TUI, GPT/Limine BIOS+UEFI boot, YamFS + encrypted volume)"),
    Gate("verify-cloud-publish", "verify-cloud-publish", reports=["publish_report.json"],
         markers=["[PUBLISH] RESULT:"], min_assertions=14,
         description="Cloud image publication pipeline (Ed25519 SHA256SUMS, provider metadata matrix, dry-run upload plan, tamper self-tests)"),
    Gate("verify-soak", "verify-soak", reports=["soak_report.json"],
         markers=["[SOAK] RESULT:"], min_assertions=11,
         description="Mixed-workload soak gate (cloud-soak + RSS/slab/FD/p99 drift analyzer; full 24h via make soak-24h)"),
    Gate("verify-arch", "verify-arch", reports=["report-verify-arch.json"],
         markers=["[ARCH-GATE] RESULT:"], min_assertions=27,
         description="Multi-arch parity gate (x86_64 HAL boundary + AArch64 QEMU virt + RISC-V 64 QEMU virt bootstrap shells)"),
    Gate("verify-cloud-gate", "verify-cloud-gate",
         reports=["report-verify-installer.json", "publish_report.json",
                  "soak_report.json", "report-verify-hcl.json",
                  "report-verify-arch.json"],
         markers=["[P10-GATE] RESULT:"], min_assertions=79,
         description="Cloud release composite gate (installer + cloud publication + soak + NIC HCL + AArch64/RISC-V 64 ports)"),
    Gate("verify-posix", "verify-posix", reports=["report-posix_probe.json"],
         markers=["[POSIX-GATE] RESULT:"], min_assertions=7,
         description="POSIX & Linux compatibility conformance (PTY, inotify, pidfd, dlopen, Linux ABI)"),
    Gate("verify-matrix", "verify-matrix", reports=["matrix_report.json"],
         markers=["[MATRIX] RESULT:"], min_assertions=8,
         description="Multi-cell QEMU hardware matrix (BIOS/UEFI, SMP, RAM, NIC/Block)"),
    Gate("verify-fuzz", "verify-fuzz", reports=["fuzz_probe.json"],
         markers=["[FUZZ-GATE] RESULT:"], min_assertions=4,
         description="Corpus-backed in-guest fuzz harnesses"),
    Gate("analyze", "analyze", reports=["report-analyze.json", "report-inline-asm.json"],
         markers=["[ANALYZE] PASS", "[INLINE-ASM] PASS"], min_assertions=2,
         description="GCC -fanalyzer static analysis + inline-asm audit"),
    Gate("check-vendor-lock", "check-vendor-lock", reports=[],
         text_patterns=[r"\[VENDOR\] PASS: (\d+)/(\d+) vendor trees"],
         markers=["[VENDOR] PASS:"], min_assertions=4,
         description="third_party vendor lockfile SHA-256 verification"),
    Gate("verify-reproducible", "verify-reproducible", reports=[],
         text_patterns=[r"\[REPRO\] PASS: (\d+)/(\d+) artifacts"],
         markers=["[REPRO] PASS:"], min_assertions=18,
         description="18/18 bit-for-bit reproducible ELF/ISO/cloud artifacts"),
    Gate("check-abi", "check-abi", reports=[],
         markers=["[ABI] SELF-TEST PASS", "[ABI] PASS:"], min_assertions=2,
         description="5y/10y LTS ABI stability contract & negative drift self-test"),
    Gate("verify-rbac-governance", "verify-rbac-governance",
         reports=["report-verify-rbac-governance.json"],
         markers=["[RBAC-GOV] RESULT:"], min_assertions=7,
         description="Multi-tenant RBAC & four-eyes Ed25519 approval red-team gate"),
    Gate("verify-kdump-siem", "verify-kdump-siem",
         reports=["report-verify-kdump-siem.json"],
         markers=["[KDUMP-SIEM] RESULT:"], min_assertions=7,
         description="Observability, secret redaction, mTLS SIEM replay & kdump symbolication gate"),
    Gate("verify-yampods-multinode", "verify-yampods-multinode",
         reports=["report-verify-yampods-multinode.json"],
         markers=["[YAMPODS-MN] RESULT:"], min_assertions=4,
         description="Multi-node YamPods scheduler, rolling HTTP, cross-agency ACL & policy presets gate"),
    Gate("verify-chaos-matrix", "verify-chaos-matrix",
         reports=["report-verify-chaos-matrix.json"],
         markers=["[CHAOS] RESULT:"], min_assertions=6,
         description="Chaos engineering matrix scenarios (a)-(h)"),
    Gate("verify-rollout-readiness", "verify-rollout-readiness",
         reports=["report-verify-rollout-readiness.json"],
         markers=["[READINESS] RESULT:"], min_assertions=20,
         description="Compliance dossier, rollout playbook & signed supply-chain readiness gate"),
    Gate("verify-sec-baseline", "verify-sec-baseline", reports=[],
         text_patterns=[r"\[PHASE0\] (\d+)/(\d+) checks passed"],
         markers=["[PHASE0]"], min_assertions=20,
         description="Security baseline static gate (threat model, seccomp/cap profiles, default-off)"),
    Gate("verify-vmware", "verify-vmware", reports=["report-verify-vmware.json"],
         markers=["[VMWARE] RESULT:"], min_assertions=20,
         description="VMware guest integration & boot gate (vmxnet3, backdoor, yamguestd, AHCI BIOS/UEFI)"),
    Gate("verify-spid3rweb", "verify-spid3rweb", reports=["report-verify-spid3rweb.json"],
         text_patterns=[r"\[SPID3RWEB\] (\d+)/(\d+) checks passed"],
         markers=["[SPID3RWEB]"], min_assertions=10,
         description="Spid3rWeb signed update trust chain + QEMU redirect/chunked/.tar.gz/offline upload gate"),
    Gate("verify-tunnel", "verify-tunnel", reports=["report-verify-tunnel.json"],
         markers=["[TUNNEL-PROBE] RESULT:"], min_assertions=30,
         description="YamTunnel WireGuard + pinned TLS + seccomp + gateway red-team gate"),
    Gate("verify-docker", "verify-docker", reports=["report-verify-docker.json"],
         markers=["[DOCKER] RESULT:"], min_assertions=10,
         description="Docker Engine TCP/pinned-TLS + chunked/raw-stream demux + JSON safety + YamPods gate"),
    Gate("sbom", "sbom", reports=[],
         markers=["[SBOM] Vendor lock verified:", "[SBOM] Generated SPDX 2.3"],
         min_assertions=2, description="SPDX 2.3 + CycloneDX 1.5 SBOM with signatures"),
]

SERVICE_SKIP_RE = re.compile(r"\[\s*SKIP\s*\]\s+\S+\s+\(disabled in services\.conf\)")
UNEXPECTED_SKIP_RE = re.compile(r"\bSKIPPED\b|\[\s*SKIP\s*\]|\"skipped\"\s*:\s*true", re.I)
TRACEBACK_MARKER = "Traceback (most recent call last)"


def _entry_passed(entry: dict) -> bool:
    if "passed" in entry:
        return bool(entry["passed"])
    if "status" in entry:
        return str(entry["status"]).strip().upper() in ("PASS", "PASSED", "OK")
    return False


def _entry_skipped(entry: dict) -> bool:
    if entry.get("skipped") is True:
        return True
    st = str(entry.get("status", "")).strip().lower()
    if st in ("skip", "skipped"):
        return True
    if str(entry.get("result", "")).strip().upper() == "SKIP":
        return True
    return False


def normalize_report(data: Any) -> dict:
    """Normalize all YamOS report JSON shapes to a common assertion summary."""
    out = {"total": 0, "passed": 0, "failed": 0, "skipped": 0, "entries": 0, "kind": "unknown"}
    if not isinstance(data, dict):
        return out
    entries = None
    for key in ("checks", "gates", "cells", "results", "cases"):
        if isinstance(data.get(key), list):
            entries = data[key]
            out["kind"] = key
            break
    if entries is not None:
        out["entries"] = len(entries)
        total = len(entries)
        if isinstance(data.get("total"), int) and data["total"] >= 0:
            total = max(total, data["total"])
        out["total"] = total
        passed = sum(1 for e in entries if isinstance(e, dict) and _entry_passed(e))
        skipped = sum(1 for e in entries if isinstance(e, dict) and _entry_skipped(e))
        out["passed"] = passed
        out["skipped"] = skipped + (int(data.get("skipped", 0)) if isinstance(data.get("skipped"), int) else 0)
        # If a report reports total > entries (e.g. summarized), trust its passed
        # count only when consistent with the entries list.
        if isinstance(data.get("passed"), int) and len(entries) == 0:
            out["passed"] = data["passed"]
        out["failed"] = max(total - out["passed"] - out["skipped"], 0)
        if data.get("passed") is False and out["failed"] == 0:
            out["failed"] = 1
        return out

    # test_report.py shape with top-level passed bool / failures
    if isinstance(data.get("total"), int):
        out["total"] = data["total"]
        failures = data.get("failures")
        if isinstance(failures, int):
            out["failed"] = failures
            out["passed"] = max(out["total"] - failures, 0)
        elif isinstance(data.get("passed"), bool):
            out["passed"] = out["total"] if data["passed"] else 0
            out["failed"] = 0 if data["passed"] else out["total"]
        elif isinstance(data.get("passed"), int):
            out["passed"] = data["passed"]
            out["failed"] = max(out["total"] - data["passed"], 0)
        out["skipped"] = int(data.get("skipped", 0)) if isinstance(data.get("skipped"), int) else 0
        out["kind"] = "summary"
    return out


def parse_text_assertions(text: str, patterns: list[str]) -> tuple[int, int, list[str]]:
    """Return (passed, total, errors) extracted from printed summary patterns."""
    passed = 0
    total = 0
    errors: list[str] = []
    for pat in patterns:
        matches = list(re.finditer(pat, text))
        if not matches:
            errors.append(f"summary pattern not found: {pat}")
            continue
        for m in matches:
            groups = m.groups()
            if len(groups) >= 2 and groups[0].isdigit() and groups[1].isdigit():
                p, t = int(groups[0]), int(groups[1])
                passed += p
                total += t
                if p != t:
                    errors.append(f"summary reports {p}/{t} passed ({pat})")
            else:
                passed += 1
                total += 1
    return passed, total, errors


def count_unexpected_skips(text: str) -> int:
    cleaned = SERVICE_SKIP_RE.sub("", text)
    return len(UNEXPECTED_SKIP_RE.findall(cleaned))


def evaluate_gate(
    gate: Gate,
    returncode: int,
    output: str,
    report_dir: str,
) -> dict:
    """Evaluate one gate's exit code, reports, markers, and skips."""
    errors: list[str] = []
    total = 0
    passed = 0
    skipped = 0
    report_files: list[str] = []

    if returncode != 0:
        errors.append(f"exit code {returncode}")

    for marker in gate.markers:
        if marker not in output:
            errors.append(f"missing marker: {marker!r}")

    if TRACEBACK_MARKER in output:
        errors.append("python traceback detected in gate output")

    for rel in gate.reports:
        rp = os.path.join(report_dir, rel)
        report_files.append(rp)
        if not os.path.isfile(rp):
            errors.append(f"missing report: {rel}")
            continue
        try:
            with open(rp, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"invalid report {rel}: {exc}")
            continue
        norm = normalize_report(data)
        total += norm["total"]
        passed += norm["passed"]
        skipped += norm["skipped"]
        if norm["failed"] > 0:
            errors.append(f"{rel}: {norm['failed']} failed assertion(s)")

    if gate.text_patterns:
        p, t, perrs = parse_text_assertions(output, gate.text_patterns)
        passed += p
        total += t
        errors.extend(perrs)

    if not gate.reports and not gate.text_patterns and gate.markers:
        # Marker-only gates (e.g. SBOM): each required marker is an assertion.
        total = len(gate.markers)
        passed = sum(1 for m in gate.markers if m in output)
        if passed < total:
            errors.append(f"only {passed}/{total} required markers present")

    unexpected_skips = count_unexpected_skips(output)
    if unexpected_skips > gate.allow_skips:
        errors.append(f"{unexpected_skips} unexpected skipped test(s) (allowed {gate.allow_skips})")
        skipped += unexpected_skips

    if total <= 0:
        errors.append("zero executed assertions")
    elif total < gate.min_assertions:
        errors.append(f"only {total} assertion(s), expected at least {gate.min_assertions}")

    if total > 0 and passed < total and not any("failed assertion" in e or "reports" in e for e in errors):
        errors.append(f"{passed}/{total} assertions passed")

    return {
        "name": gate.name,
        "target": gate.target,
        "passed": len(errors) == 0,
        "returncode": returncode,
        "assertions_total": total,
        "assertions_passed": passed,
        "assertions_failed": max(total - passed, 0),
        "skipped": skipped,
        "errors": errors,
        "report_files": report_files,
    }


def run_gate(gate: Gate, repo: str, report_dir: str, make_cmd: list[str]) -> dict:
    cmd = make_cmd + [gate.target]
    print(f"[GATES] >>> {gate.name}: {' '.join(cmd)}", flush=True)
    t0 = time.monotonic()
    chunks: list[str] = []
    timed_out = False
    try:
        proc = subprocess.Popen(
            cmd, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", bufsize=1,
        )
    except OSError as exc:
        out = f"failed to launch gate: {exc}"
        print(f"[GATES] {gate.name}: FAIL ({out})", flush=True)
        res = evaluate_gate(gate, 127, out, report_dir)
        res["duration_s"] = round(time.monotonic() - t0, 2)
        return res

    deadline = time.monotonic() + gate.timeout_s
    assert proc.stdout is not None
    try:
        while True:
            line = proc.stdout.readline()
            if line:
                chunks.append(line)
                sys.stdout.write(line)
                sys.stdout.flush()
                continue
            if proc.poll() is not None:
                break
            if time.monotonic() > deadline:
                timed_out = True
                proc.kill()
                break
            time.sleep(0.05)
        proc.wait(timeout=10)
    except Exception:  # noqa: BLE001
        proc.kill()
        proc.wait()
        raise

    output = "".join(chunks)
    rc = 124 if timed_out else (proc.returncode if proc.returncode is not None else 1)
    res = evaluate_gate(gate, rc, output, report_dir)
    if timed_out:
        res["errors"].append(f"timed out after {gate.timeout_s}s")
        res["passed"] = False
    res["duration_s"] = round(time.monotonic() - t0, 2)
    status = "PASS" if res["passed"] else "FAIL"
    print(
        f"[GATES] <<< {gate.name}: {status} "
        f"({res['assertions_passed']}/{res['assertions_total']} assertions, {res['duration_s']}s)"
        + ("" if res["passed"] else " :: " + "; ".join(res["errors"])),
        flush=True,
    )
    return res


def write_gate_reports(results: list[dict], duration_s: float, report_dir: str) -> None:
    os.makedirs(report_dir, exist_ok=True)
    total = len(results)
    passed_n = sum(1 for r in results if r["passed"])
    payload = {
        "suite": "yamos-gates",
        "passed": passed_n == total and total > 0,
        "total": total,
        "failures": total - passed_n,
        "duration_s": round(duration_s, 3),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gates": results,
    }
    json_path = os.path.join(report_dir, "gate_report.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    ts = ET.Element("testsuites", {
        "name": "yamos-gates",
        "tests": str(total),
        "failures": str(total - passed_n),
        "time": f"{duration_s:.3f}",
    })
    for r in results:
        tc = ET.SubElement(ts, "testcase", {
            "classname": "gates",
            "name": r["name"],
            "time": f"{float(r.get('duration_s', 0.0)):.3f}",
        })
        if not r["passed"]:
            fail = ET.SubElement(tc, "failure", {"message": "; ".join(r["errors"]) or "gate failed"})
            fail.text = "\n".join(r["errors"])
    ET.ElementTree(ts).write(
        os.path.join(report_dir, "gate_report.xml"),
        encoding="utf-8", xml_declaration=True,
    )


def run_self_test() -> int:
    """Negative/positive tests proving the validator catches silent failures."""
    ok_all = True

    def expect(name: str, gate: Gate, rc: int, out: str, reports: dict[str, Any], want_pass: bool) -> None:
        nonlocal ok_all
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            for rel, data in reports.items():
                with open(os.path.join(td, rel), "w", encoding="utf-8") as f:
                    json.dump(data, f)
            res = evaluate_gate(gate, rc, out, td)
        good = res["passed"] == want_pass
        print(f"[GATES] self-test {name}: {'PASS' if good else 'FAIL'} "
              f"(passed={res['passed']} errors={res['errors']})")
        if not good:
            ok_all = False

    g = Gate("g", "t", reports=["r.json"], markers=["OK"], min_assertions=1)
    good_report = {"total": 3, "failures": 0, "checks": [
        {"name": "a", "passed": True}, {"name": "b", "passed": True}, {"name": "c", "passed": True},
    ]}
    expect("all_pass", g, 0, "OK", {"r.json": good_report}, True)
    expect("nonzero_exit", g, 1, "OK", {"r.json": good_report}, False)
    expect("zero_assertions", g, 0, "OK", {"r.json": {"total": 0, "checks": []}}, False)
    expect("missing_report", g, 0, "OK", {}, False)
    expect("failed_check", g, 0, "OK", {"r.json": {"total": 2, "checks": [
        {"name": "a", "passed": True}, {"name": "b", "passed": False},
    ]}}, False)
    expect("unexpected_skip", g, 0, "OK\n[SKIP] test_x", {"r.json": good_report}, False)
    expect("service_skip_allowed", g, 0, "OK\n[ SKIP ] yamssh (disabled in services.conf)",
           {"r.json": good_report}, True)
    expect("missing_marker", g, 0, "no marker", {"r.json": good_report}, False)

    gt = Gate("t", "t", text_patterns=[r"RESULT: (\d+)/(\d+) passed"], markers=["RESULT:"], min_assertions=1)
    expect("text_pass", gt, 0, "RESULT: 11/11 passed", {}, True)
    expect("text_fail", gt, 0, "RESULT: 10/11 passed", {}, False)

    print(f"[GATES] SELF-TEST {'PASS' if ok_all else 'FAIL'} (10/10 validator cases)")
    return 0 if ok_all else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS strict CI gate runner")
    ap.add_argument("--only", default="", help="comma-separated gate names to run")
    ap.add_argument("--skip", default="", help="comma-separated gate names to skip")
    ap.add_argument("--list", action="store_true", help="list gates and exit")
    ap.add_argument("--dry-run", action="store_true", help="print gate commands without running")
    ap.add_argument("--self-test", action="store_true", help="run validator self-tests")
    ap.add_argument("--repo", default=REPO)
    ap.add_argument("--report-dir", default="")
    ap.add_argument("--timeout-scale", type=float, default=1.0)
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if args.list:
        for g in GATES:
            print(f"{g.name:22s} -> make {g.target}  [{g.description or 'gate'}]")
        return 0

    only = [s.strip() for s in args.only.split(",") if s.strip()]
    skip = set(s.strip() for s in args.skip.split(",") if s.strip())
    selected = [g for g in GATES if (not only or g.name in only) and g.name not in skip]
    unknown = [n for n in only if n not in {g.name for g in GATES}]
    if unknown:
        print(f"[GATES] unknown gate(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    if not selected:
        print("[GATES] no gates selected", file=sys.stderr)
        return 2

    report_dir = args.report_dir or os.path.join(args.repo, "build")
    make_cmd = ["make", "-C", args.repo]
    if args.dry_run:
        for g in selected:
            print(f"[GATES] dry-run: {' '.join(make_cmd + [g.target])}")
        return 0

    t0 = time.monotonic()
    results: list[dict] = []
    for g in selected:
        if args.timeout_scale != 1.0:
            g.timeout_s = int(g.timeout_s * args.timeout_scale)
        results.append(run_gate(g, args.repo, report_dir, make_cmd))

    dur = time.monotonic() - t0
    write_gate_reports(results, dur, report_dir)
    passed_n = sum(1 for r in results if r["passed"])
    print(f"\n[GATES] RESULT: {passed_n}/{len(results)} gates passed in {dur:.1f}s")
    for r in results:
        if not r["passed"]:
            print(f"  FAIL {r['name']}: {'; '.join(r['errors'])}", file=sys.stderr)
    return 0 if passed_n == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
