#!/usr/bin/env python3
"""YamOS Bare-Metal HCL Certification Runner & Ed25519 Dossier Generator.

Supports:
  --mode qemu-preview   Collects existing QEMU gate reports (clearly labeled QEMU-EMULATED;
                        never mislabeled as bare-metal silicon certification).
  --mode bare-metal     Records physical server metadata + burn-in/RAS/AC-power-pull checklist
                        and emits an Ed25519-signed certification dossier JSON + Markdown.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign  # noqa: E402


def load_json(path: str) -> dict | None:
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS HCL certification dossier generator")
    ap.add_argument("--mode", choices=("qemu-preview", "bare-metal"), default="qemu-preview")
    ap.add_argument("--oem", default="QEMU-Virtual")
    ap.add_argument("--model", default="q35")
    ap.add_argument("--cpu", default="x86_64-virtual")
    ap.add_argument("--bios", default="Limine/OVMF")
    ap.add_argument("--bmc", default="ipmi-bmc-sim")
    ap.add_argument("--out-dir", default=os.path.join(REPO, "build", "hcl-dossiers"))
    ap.add_argument("--seed-file", default=os.path.join(REPO, "build", "keys", "spid3r-runtime-ed25519.seed"))
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    suites = {}
    for name in ("verify-hcl", "verify-hw", "verify-ras", "verify-storage-hba", "verify-matrix"):
        rep = load_json(os.path.join(REPO, "build", f"report-{name}.json"))
        if rep is not None:
            suites[name] = {
                "passed": rep.get("passed"),
                "checks": len(rep.get("checks", [])),
                "duration_s": rep.get("duration_s"),
            }
        else:
            suites[name] = {"passed": None, "checks": 0, "note": "report not present"}

    env_label = "QEMU-EMULATED (NOT BARE-METAL CERTIFIED)" if args.mode == "qemu-preview" else "BARE-METAL"
    dossier = {
        "schema": "yamos.hcl.dossier/v1",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": env_label,
        "mode": args.mode,
        "platform": {
            "oem": args.oem,
            "model": args.model,
            "cpu": args.cpu,
            "bios": args.bios,
            "bmc": args.bmc,
        },
        "suites": suites,
        "physical_silicon_gates": {
            "burn_in_72h_xeon_epyc": False if args.mode == "qemu-preview" else None,
            "line_rate_10_25_100gbe": False if args.mode == "qemu-preview" else None,
            "physical_ac_power_pull": False if args.mode == "qemu-preview" else None,
            "oem_lab_signoff": False if args.mode == "qemu-preview" else None,
        },
    }

    payload = json.dumps(dossier, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    sig_hex = ""
    pub_hex = ""
    if os.path.isfile(args.seed_file):
        seed_raw = open(args.seed_file, "r", encoding="utf-8").read().strip()
        seed = bytes.fromhex(seed_raw) if len(seed_raw) == 64 else open(args.seed_file, "rb").read()
        if len(seed) == 32:
            pub_hex = ed25519_pubkey(seed).hex()
            sig_hex = ed25519_sign(seed, payload).hex()

    envelope = {
        "dossier": dossier,
        "sha256": digest,
        "ed25519_pub": pub_hex,
        "ed25519_sig": sig_hex,
    }
    slug = f"{args.mode}-{args.oem}-{args.model}".lower().replace(" ", "_")
    json_path = os.path.join(args.out_dir, f"{slug}.json")
    md_path = os.path.join(args.out_dir, f"{slug}.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)
        f.write("\n")

    lines = [
        f"# YamOS HCL Certification Dossier — {args.oem} {args.model}",
        "",
        f"- **Environment:** `{env_label}`",
        f"- **Generated (UTC):** `{dossier['generated_utc']}`",
        f"- **CPU:** `{args.cpu}` | **BIOS:** `{args.bios}` | **BMC:** `{args.bmc}`",
        f"- **SHA-256:** `{digest}`",
        f"- **Ed25519 Pub:** `{pub_hex[:24]}...`" if pub_hex else "- **Ed25519 Pub:** unsigned",
        "",
        "## Suite Results",
        "",
        "| Suite | Passed | Checks | Duration (s) |",
        "| --- | --- | --- | --- |",
    ]
    for sname, sinfo in suites.items():
        lines.append(f"| `{sname}` | `{sinfo['passed']}` | {sinfo['checks']} | {sinfo.get('duration_s', '-')} |")
    lines.append("")
    lines.append("## Physical Silicon Sign-Off")
    lines.append("")
    for k, v in dossier["physical_silicon_gates"].items():
        lines.append(f"- `{k}`: `{v}`")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[HCL-CERT] Wrote {json_path} and {md_path} (signed={bool(sig_hex)}, mode={args.mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
