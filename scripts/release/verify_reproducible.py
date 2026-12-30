#!/usr/bin/env python3
"""Verify bit-for-bit reproducible builds for YamKernel ELF, ISO, and Cloud Images."""
import hashlib
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools", "ci"))
from verify_vendor_lock import verify_lock, DEFAULT_LOCK

EXPECTED_ARTIFACTS = 18


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def snapshot_hashes() -> dict[str, str]:
    targets = {
        "build/yamkernel.elf": os.path.join(REPO, "build/yamkernel.elf"),
        "build/yamkernel.iso": os.path.join(REPO, "build/yamkernel.iso"),
        "build/iso_root/boot/modules.manifest": os.path.join(REPO, "build/iso_root/boot/modules.manifest"),
    }
    cloud_dir = os.path.join(REPO, "build/cloud")
    if os.path.isdir(cloud_dir):
        for fn in sorted(os.listdir(cloud_dir)):
            fp = os.path.join(cloud_dir, fn)
            if os.path.isfile(fp):
                targets[f"build/cloud/{fn}"] = fp
    return {k: sha256_file(v) for k, v in sorted(targets.items()) if os.path.isfile(v)}


def main() -> int:
    import argparse
    import json
    import tempfile

    ap = argparse.ArgumentParser()
    ap.add_argument("--two-host", action="store_true",
                    help="Simulate two independent build hosts with isolated HOME/TMPDIR/HOSTNAME and verify SLSA L3 subjects")
    args = ap.parse_args()

    epoch = os.environ.get("SOURCE_DATE_EPOCH", "1766400000")
    vlock = os.path.join(REPO, DEFAULT_LOCK)
    if not os.path.isfile(vlock):
        print(f"[REPRO] FAIL: missing vendor lockfile {vlock}", file=sys.stderr)
        return 1
    vok, vres, verrs = verify_lock(vlock, REPO, check_git=True)
    if not vok:
        for e in verrs:
            print(f"[REPRO] VENDOR LOCK ERROR: {e}", file=sys.stderr)
        return 1
    print(f"[REPRO] Vendor lock verified: {len(vres)}/{len(vres)} trees match {DEFAULT_LOCK}", flush=True)

    env1 = dict(os.environ)
    env1["SOURCE_DATE_EPOCH"] = epoch
    env2 = dict(os.environ)
    env2["SOURCE_DATE_EPOCH"] = epoch
    t1 = t2 = None
    if args.two_host:
        t1 = tempfile.mkdtemp(prefix="yamos_host_alpha_")
        t2 = tempfile.mkdtemp(prefix="yamos_host_beta_")
        env1.update({"HOSTNAME": "builder-alpha", "USER": "ci-alpha", "HOME": t1, "TMPDIR": t1})
        env2.update({"HOSTNAME": "builder-beta", "USER": "ci-beta", "HOME": t2, "TMPDIR": t2})

    try:
        print(f"[REPRO] Build 1 ({'builder-alpha' if args.two_host else 'host1'}, SOURCE_DATE_EPOCH={epoch})...", flush=True)
        subprocess.run(["make", "iso", "cloud-images"], cwd=REPO, env=env1, check=True)
        h1 = snapshot_hashes()

        for p in ["build/kernel/main.o", "build/yamkernel.elf", "build/yamkernel.iso"]:
            fp = os.path.join(REPO, p)
            if os.path.exists(fp):
                os.unlink(fp)
        cloud_dir = os.path.join(REPO, "build/cloud")
        if os.path.isdir(cloud_dir):
            for fn in os.listdir(cloud_dir):
                fp = os.path.join(cloud_dir, fn)
                if os.path.isfile(fp):
                    os.unlink(fp)

        print(f"[REPRO] Build 2 ({'builder-beta' if args.two_host else 'clean relink'}, SOURCE_DATE_EPOCH={epoch})...", flush=True)
        subprocess.run(["make", "iso", "cloud-images"], cwd=REPO, env=env2, check=True)
        h2 = snapshot_hashes()

        mismatches = []
        for k in sorted(set(h1.keys()) | set(h2.keys())):
            if h1.get(k) != h2.get(k):
                mismatches.append((k, h1.get(k), h2.get(k)))

        if mismatches:
            print(f"[REPRO] FAIL: {len(mismatches)} mismatch(es):", file=sys.stderr)
            for k, a, b in mismatches:
                print(f"  {k}: {a} != {b}", file=sys.stderr)
            return 1

        if len(h1) != EXPECTED_ARTIFACTS:
            print(
                f"[REPRO] FAIL: expected {EXPECTED_ARTIFACTS} reproducible artifacts, found {len(h1)}: "
                + ", ".join(sorted(h1.keys())),
                file=sys.stderr,
            )
            return 1

        if args.two_host:
            # Generate and verify SLSA v1.0 Level 3+ provenance matches both builds
            subprocess.run(["python3", os.path.join(REPO, "scripts/release/generate_sbom.py"),
                            "--epoch", epoch], cwd=REPO, env=env2, check=True)
            slsa_p = os.path.join(REPO, "build/sbom/yamos-1.1.0.slsa.intoto.jsonl")
            stmt = json.loads(open(slsa_p, "r", encoding="utf-8").read().strip())
            subj = {s["name"]: s["digest"]["sha256"] for s in stmt.get("subject", [])}
            for label, bkey in (("yamkernel.elf", "build/yamkernel.elf"),
                                ("yamkernel.iso", "build/yamkernel.iso"),
                                ("modules.manifest", "build/iso_root/boot/modules.manifest")):
                if subj.get(label) != h1.get(bkey):
                    print(f"[REPRO] FAIL: SLSA provenance mismatch for {label}", file=sys.stderr)
                    return 1
            if stmt.get("predicate", {}).get("buildDefinition", {}).get("internalParameters", {}).get("slsaLevel", 0) < 3:
                print("[REPRO] FAIL: SLSA level < 3", file=sys.stderr)
                return 1
            print(f"[REPRO] TWO_HOST PASS: {len(h1)}/{len(h1)} identical + SLSA v1.0 L3 verified (elf={h1['build/yamkernel.elf'][:16]}... iso={h1['build/yamkernel.iso'][:16]}...)")
            return 0

        print(f"[REPRO] PASS: {len(h1)}/{len(h1)} artifacts bit-for-bit identical (yamkernel.elf={h1['build/yamkernel.elf'][:16]}..., yamkernel.iso={h1['build/yamkernel.iso'][:16]}...)")
        return 0
    finally:
        import shutil
        for td in (t1, t2):
            if td:
                shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
