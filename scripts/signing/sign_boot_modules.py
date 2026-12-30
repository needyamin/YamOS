#!/usr/bin/env python3
"""Generate Ed25519-signed /boot/modules.manifest for YamOS measured/verified boot."""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign, ed25519_verify
from scripts.signing.ensure_signing_keys import ensure_ed25519


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--boot-dir", required=True)
    ap.add_argument("--seed-file", default=None,
                    help="Ed25519 seed file (default: build/keys/ via ensure_signing_keys.py)")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    seed_file = args.seed_file
    if not seed_file:
        seed_file, _, _ = ensure_ed25519(verbose=False)
    seed_hex = open(seed_file, "r", encoding="utf-8").read().strip()
    seed = bytes.fromhex(seed_hex)
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    pub = ed25519_pubkey(seed)

    entries = []
    for fname in sorted(os.listdir(args.boot_dir)):
        if not (fname.endswith(".elf") or fname.endswith(".so")):
            continue
        if fname == "yamkernel.elf":
            continue
        fpath = os.path.join(args.boot_dir, fname)
        if not os.path.isfile(fpath):
            continue
        data = open(fpath, "rb").read()
        sha = hashlib.sha256(data).hexdigest()
        entries.append(f"mod|{fname}|{sha}|{len(data)}")

    body = "YAMMOD1\n" + "\n".join(entries) + "\nEND\n"
    body_bytes = body.encode("utf-8")
    sig = ed25519_sign(seed, body_bytes)
    assert ed25519_verify(pub, body_bytes, sig)

    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
        f.write(f"sig|{sig.hex()}\n")

    print(f"[SEC-BOOT] Signed {args.out} ({len(entries)} modules, pub={pub.hex()[:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
