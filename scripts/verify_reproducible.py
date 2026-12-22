#!/usr/bin/env python3
"""Verify bit-for-bit reproducible builds for YamKernel ELF, ISO, and Cloud Images."""
import hashlib
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "1766400000")
    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = epoch

    print(f"[REPRO] Build 1 (SOURCE_DATE_EPOCH={epoch})...", flush=True)
    subprocess.run(["make", "iso", "cloud-images"], cwd=REPO, env=env, check=True)
    h1 = snapshot_hashes()

    # Force recompile of kernel main.o, relink yamkernel.elf, rebuild ISO & cloud images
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

    print(f"[REPRO] Build 2 (clean relink + ISO + cloud-images, same SOURCE_DATE_EPOCH={epoch})...", flush=True)
    subprocess.run(["make", "iso", "cloud-images"], cwd=REPO, env=env, check=True)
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

    print(f"[REPRO] PASS: {len(h1)}/{len(h1)} artifacts bit-for-bit identical (yamkernel.elf={h1['build/yamkernel.elf'][:16]}..., yamkernel.iso={h1['build/yamkernel.iso'][:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
