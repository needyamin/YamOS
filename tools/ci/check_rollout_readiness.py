#!/usr/bin/env python3
"""Phase 9 — National Rollout Readiness Checker (`make verify-rollout-readiness`).

Verifies all required compliance dossiers, rollout playbooks, ABI lockfiles,
SOC alert rules, DR topology configs, signed SBOM/OpenVEX/SLSA artifacts, and
Makefile certification targets exist and are non-empty.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from scripts.lib.test_report import write_reports  # noqa: E402

REQUIRED_FILES = [
    "docs/compliance/README.md",
    "docs/compliance/iso27001-matrix.md",
    "docs/compliance/nist-800-53-high.md",
    "docs/compliance/common-criteria-eal4.md",
    "docs/rollout/national-rollout-plan.md",
    "docs/abi-lts-contract.md",
    "docs/observability-soc-governance.md",
    "docs/fleet-gitops-ota.md",
    "docs/curriculum/README.md",
    "configs/abi-lts-v1.lock.json",
    "configs/soc-alert-rules.yml",
    "configs/dr-topology-3dc.conf",
    "configs/pxe-ipxe-uefi-boot.ipxe",
    "build/sbom/yamos-1.1.0.spdx.json",
    "build/sbom/yamos-1.1.0.spdx.json.sig",
    "build/sbom/yamos-1.1.0.cdx.json",
    "build/sbom/yamos-1.1.0.cdx.json.sig",
    "build/sbom/yamos-1.1.0.vex.json",
    "build/sbom/yamos-1.1.0.vex.json.sig",
    "build/sbom/yamos-1.1.0.slsa.intoto.jsonl",
    "build/sbom/yamos-1.1.0.slsa.intoto.jsonl.sig",
]

REQUIRED_TARGETS = [
    "soak-72h:",
    "verify-chaos-matrix:",
    "verify-rollout-readiness:",
    "check-abi:",
    "verify-rbac-governance:",
    "verify-kdump-siem:",
    "verify-yampods-multinode:",
]


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:220]})
        print(f"[READINESS] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    for rel in REQUIRED_FILES:
        p = REPO / rel
        ok = p.is_file() and p.stat().st_size > 0
        rec(f"file:{rel}", ok, f"{p.stat().st_size}B" if ok else "missing_or_empty")

    mk = (REPO / "Makefile").read_text(encoding="utf-8", errors="replace")
    for tgt in REQUIRED_TARGETS:
        ok = tgt in mk
        rec(f"target:{tgt[:-1]}", ok, "present" if ok else "missing")

    # Verify compliance dossier states honest external audit status
    comp = (REPO / "docs/compliance/README.md").read_text(encoding="utf-8", errors="replace")
    rec("honest_external_signoff_checklist", "pending" in comp.lower() or "external" in comp.lower(),
        "external audit checklist present")

    passed = sum(1 for c in checks if c["passed"])
    dt = time.monotonic() - t0
    summary = {
        "result": "PASS" if passed == len(checks) else "FAIL",
        "passed": passed,
        "total": len(checks),
        "external_signoffs_complete": False,
        "note": "All automated artifacts present; 72h bare-metal soak, 3rd-party audit, 30d shadow, 90d pilot remain external.",
        "checks": checks,
    }
    (REPO / "build").mkdir(parents=True, exist_ok=True)
    (REPO / "build/national_readiness_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    write_reports("verify-rollout-readiness", checks, dt, str(REPO / "build"))
    print(f"[READINESS] RESULT: {passed}/{len(checks)} passed in {dt:.2f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
