#!/usr/bin/env python3
"""Sign / verify spid3r_web update manifests (YamOS 1.1 Phase 1).

Canonical signing bytes (docs/spid3rweb.md §3, must match
src/security/update_verify.c::upd_build_canonical):

    SPID3RWEB-UPDATE-V1\\n
    name=<name>\\n
    version=<version>\\n
    commit=<40 hex>\\n
    tarball_url=https://...\\n
    tarball_sha256=<64 hex>\\n
    min_yamos=<version>\\n
    migration=<one line>\\n
    published_at=<unix seconds>\\n
    key_id=0x<8 hex>\\n

Pure-Python RFC 8032 Ed25519 from sign_runtime_manifest.py (stdlib only) so it
runs on Windows hosts, in CI, and inside the yamos-build container.

CLI:
  spid3rweb_manifest.py sign --seed-file build/keys/spid3rweb.seed \\
      --version 1.0.0 --commit <40-hex> --tarball spid3r_web.tar.gz \\
      --tarball-url https://.../spid3r_web-1.0.0.tar.gz \\
      --min-yamos 1.1.0 --migration "php artisan migrate --force" \\
      --published-at 1798000000 --key-id 0x53505742 --out spid3rweb-manifest.json
  spid3rweb_manifest.py verify spid3rweb-manifest.json --pubkey-hex <64-hex>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign, ed25519_verify  # noqa: E402

SCHEMA = 1
NAME = "spid3r_web"
ALG = "ed25519"
DEFAULT_KEY_ID = 0x53505742  # "SPWB", matches YAM_UPDATE_KEYID_SPID3RWEB
CANONICAL_PREFIX = "SPID3RWEB-UPDATE-V1\n"


def canonical_bytes(m: dict) -> bytes:
    key_id = m["key_id"]
    if isinstance(key_id, str):
        key_id = int(key_id, 16) if key_id.lower().startswith("0x") else int(key_id)
    text = (
        CANONICAL_PREFIX
        + f"name={m['name']}\n"
        + f"version={m['version']}\n"
        + f"commit={m['commit']}\n"
        + f"tarball_url={m['tarball_url']}\n"
        + f"tarball_sha256={m['tarball_sha256']}\n"
        + f"min_yamos={m['min_yamos']}\n"
        + f"migration={m.get('migration', '')}\n"
        + f"published_at={int(m['published_at'])}\n"
        + f"key_id=0x{int(key_id):08x}\n"
    )
    return text.encode("utf-8")


def sign_manifest(seed: bytes, *, version: str, commit: str, tarball_sha256: str,
                  tarball_url: str, min_yamos: str, migration: str = "",
                  published_at: int | None = None, key_id: int = DEFAULT_KEY_ID,
                  name: str = NAME) -> dict:
    assert len(seed) == 32
    m = {
        "schema": SCHEMA,
        "name": name,
        "version": version,
        "commit": commit,
        "tarball_url": tarball_url,
        "tarball_sha256": tarball_sha256,
        "min_yamos": min_yamos,
        "migration": migration,
        "published_at": int(published_at if published_at is not None else int(time.time())),
        "key_id": f"0x{key_id:08x}",
        "alg": ALG,
    }
    m["sig"] = ed25519_sign(seed, canonical_bytes(m)).hex()
    return m


def _ver_tuple(v: str) -> tuple[int, ...]:
    parts = [int(x) for x in v.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def verify_manifest(m: dict, pubkey_hex: str, installed_version: str = "",
                    yamos_version: str = "") -> tuple[bool, str]:
    """Reference verifier mirroring src/security/update_verify.c (for probes)."""
    try:
        if m.get("schema") != SCHEMA or m.get("alg") != ALG or m.get("name") != NAME:
            return False, "manifest"
        if not str(m.get("tarball_url", "")).startswith("https://"):
            return False, "manifest"
        sig = bytes.fromhex(m["sig"])
        pub = bytes.fromhex(pubkey_hex)
        if not ed25519_verify(pub, canonical_bytes(m), sig):
            return False, "sig"
        if installed_version and _ver_tuple(m["version"]) < _ver_tuple(installed_version):
            return False, "stale"
        if yamos_version and _ver_tuple(yamos_version) < _ver_tuple(m["min_yamos"]):
            return False, "unsupported"
    except (KeyError, ValueError, TypeError):
        return False, "manifest"
    return True, "ok"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sg = sub.add_parser("sign", help="sign a manifest for a tagged commit")
    sg.add_argument("--seed-file", required=True, help="file with 64 hex chars (32-byte Ed25519 seed)")
    sg.add_argument("--version", required=True)
    sg.add_argument("--commit", required=True, help="40-char git commit SHA")
    tg = sg.add_mutually_exclusive_group(required=True)
    tg.add_argument("--tarball", help="tarball file to hash")
    tg.add_argument("--tarball-sha256", help="precomputed tarball SHA-256")
    sg.add_argument("--tarball-url", required=True)
    sg.add_argument("--min-yamos", default="1.1.0")
    sg.add_argument("--migration", default="")
    sg.add_argument("--published-at", type=int, default=None)
    sg.add_argument("--key-id", default=f"0x{DEFAULT_KEY_ID:08x}")
    sg.add_argument("--out", required=True)

    vf = sub.add_parser("verify", help="verify a manifest with a public key")
    vf.add_argument("manifest")
    vf.add_argument("--pubkey-hex", required=True)
    vf.add_argument("--installed", default="")
    vf.add_argument("--yamos", default="")

    args = ap.parse_args()
    if args.cmd == "sign":
        seed = bytes.fromhex(open(args.seed_file, "r", encoding="utf-8").read().strip())
        if len(seed) != 32:
            print("[SPID3RWEB] seed must be 32 bytes", file=sys.stderr)
            return 2
        sha = args.tarball_sha256
        if sha is None:
            h = hashlib.sha256()
            with open(args.tarball, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            sha = h.hexdigest()
        key_id = int(args.key_id, 16) if args.key_id.lower().startswith("0x") else int(args.key_id)
        m = sign_manifest(seed, version=args.version, commit=args.commit,
                          tarball_sha256=sha, tarball_url=args.tarball_url,
                          min_yamos=args.min_yamos, migration=args.migration,
                          published_at=args.published_at, key_id=key_id)
        pub = ed25519_pubkey(seed)
        ok, reason = verify_manifest(m, pub.hex())
        assert ok, f"self-verify failed: {reason}"
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(m, f, indent=2)
            f.write("\n")
        print(f"[SPID3RWEB] signed {args.out} version={m['version']} commit={m['commit'][:7]} "
              f"key_id=0x{key_id:08x} pub={pub.hex()[:16]}...")
        return 0

    m = json.load(open(args.manifest, "r", encoding="utf-8"))
    ok, reason = verify_manifest(m, args.pubkey_hex, args.installed, args.yamos)
    print(f"[SPID3RWEB] verify {'PASS' if ok else 'REJECT'} reason={reason}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
