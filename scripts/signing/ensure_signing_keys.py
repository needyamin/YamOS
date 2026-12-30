#!/usr/bin/env python3
"""
YamOS Phase 7 — Signing Key Resolver (external KMS/env or ephemeral dev keys).

Private release signing keys are no longer committed to the repository. This
helper materialises the active build keys under `build/keys/` (gitignored) from,
in priority order:

  1. Environment / KMS injection:
       YAMOS_SIGNING_SEED_ED25519  64 hex chars (32-byte Ed25519 seed)
       YAMOS_SIGNING_ECDSA_KEY     path to a PEM EC private key (or PEM text)
       YAMOS_KMS_DIR               directory holding the two files above
  2. An existing key already materialised under build/keys/.
  3. A freshly generated ephemeral development key (never committed).

It can also emit `build/keys/yamos_build_keys.h`, which the kernel build
includes so the pinned trust anchors match whichever key signed this build.
When the header is absent (e.g. standalone syntax checks) the kernel falls back
to the public release anchor compiled into `src/security/keyring.c`.

Only public material is ever printed or written into headers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEYS_DIR = os.path.join(REPO, "build", "keys")
ED_SEED_NAME = "spid3r-runtime-ed25519.seed"
ECDSA_KEY_NAME = "dev-signing-key.pem"
ECDSA_PUB_NAME = "dev-signing-key.pub.pem"
SOURCES_NAME = "sources.json"

sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_pubkey  # noqa: E402


def _chmod_private(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _write_if_changed(path: str, data: bytes) -> bool:
    if os.path.isfile(path):
        try:
            if open(path, "rb").read() == data:
                return False
        except OSError:
            pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return True


def _load_sources() -> dict:
    p = os.path.join(KEYS_DIR, SOURCES_NAME)
    if os.path.isfile(p):
        try:
            return json.load(open(p, "r", encoding="utf-8"))
        except Exception:
            pass
    return {}


def _save_source(name: str, source: str) -> None:
    src = _load_sources()
    src[name] = source
    os.makedirs(KEYS_DIR, exist_ok=True)
    with open(os.path.join(KEYS_DIR, SOURCES_NAME), "w", encoding="utf-8") as f:
        json.dump(src, f, indent=2, sort_keys=True)


def _valid_hex_seed(text: str) -> bytes | None:
    text = text.strip()
    if len(text) != 64:
        return None
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


def _is_production(cli_flag: bool = False) -> bool:
    return cli_flag or os.environ.get("YAMOS_PRODUCTION_SIGNING", "").strip() in ("1", "true", "yes")


def _pkcs11_configured() -> str:
    return os.environ.get("YAMOS_SIGNING_PKCS11_URI", "").strip()


def ensure_ed25519(verbose: bool = False, production: bool = False) -> tuple[str, bytes, bytes]:
    """Return (seed_path, seed32, pub32) for the Ed25519 runtime key."""
    prod = _is_production(production)
    os.makedirs(KEYS_DIR, exist_ok=True)
    seed_path = os.path.join(KEYS_DIR, ED_SEED_NAME)

    env_seed = os.environ.get("YAMOS_SIGNING_SEED_ED25519", "")
    pkcs11_uri = _pkcs11_configured()
    if env_seed:
        seed = _valid_hex_seed(env_seed)
        if seed is None:
            raise SystemExit("[KEYS] YAMOS_SIGNING_SEED_ED25519 must be 64 hex chars (32 bytes)")
        _write_if_changed(seed_path, (seed.hex() + "\n").encode("ascii"))
        _chmod_private(seed_path)
        _save_source("ed25519", "env:YAMOS_SIGNING_SEED_ED25519")
    elif os.environ.get("YAMOS_KMS_DIR"):
        kms_seed = os.path.join(os.environ["YAMOS_KMS_DIR"], ED_SEED_NAME)
        if not os.path.isfile(kms_seed):
            raise SystemExit(f"[KEYS] YAMOS_KMS_DIR set but {kms_seed} is missing")
        seed = _valid_hex_seed(open(kms_seed, "r", encoding="utf-8").read())
        if seed is None:
            raise SystemExit(f"[KEYS] {kms_seed} is not a 32-byte hex Ed25519 seed")
        _write_if_changed(seed_path, (seed.hex() + "\n").encode("ascii"))
        _chmod_private(seed_path)
        _save_source("ed25519", f"kms:{kms_seed}")
    elif prod:
        raise SystemExit(
            "[KEYS] FAIL-CLOSED (production mode): refusing ephemeral/local Ed25519 dev key. "
            "Provide YAMOS_SIGNING_SEED_ED25519, YAMOS_KMS_DIR, or YAMOS_SIGNING_PKCS11_URI"
            + (f" (HSM hook set: {pkcs11_uri}; seed export required for offline verification)" if pkcs11_uri else ".")
        )
    elif os.path.isfile(seed_path):
        seed = _valid_hex_seed(open(seed_path, "r", encoding="utf-8").read())
        if seed is None:
            raise SystemExit(f"[KEYS] {seed_path} is corrupt; remove it to regenerate")
        _chmod_private(seed_path)
        _save_source("ed25519", "local:build/keys")
    else:
        seed = secrets.token_bytes(32)
        _write_if_changed(seed_path, (seed.hex() + "\n").encode("ascii"))
        _chmod_private(seed_path)
        _save_source("ed25519", "ephemeral:generated")
        if verbose:
            print("[KEYS] generated ephemeral Ed25519 dev seed under build/keys/ "
                  "(set YAMOS_SIGNING_SEED_ED25519 or YAMOS_KMS_DIR for release builds)")

    pub = ed25519_pubkey(seed)
    return seed_path, seed, pub


def _openssl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True)


def _ecdsa_pub_pem(key_path: str) -> str:
    res = _openssl("ec", "-in", key_path, "-pubout")
    if res.returncode != 0:
        raise SystemExit(f"[KEYS] openssl could not derive public key from {key_path}: "
                         f"{res.stderr.decode('utf-8', 'replace').strip()}")
    return res.stdout.decode("ascii")


def ensure_ecdsa(verbose: bool = False, production: bool = False) -> tuple[str, str]:
    """Return (key_path, pub_pem) for the ECDSA P-256 package signing key."""
    prod = _is_production(production)
    os.makedirs(KEYS_DIR, exist_ok=True)
    key_path = os.path.join(KEYS_DIR, ECDSA_KEY_NAME)
    pub_path = os.path.join(KEYS_DIR, ECDSA_PUB_NAME)

    env_key = os.environ.get("YAMOS_SIGNING_ECDSA_KEY", "")
    pkcs11_uri = _pkcs11_configured()
    if env_key:
        if os.path.isfile(env_key):
            data = open(env_key, "rb").read()
        else:
            data = env_key.encode("utf-8")
        if b"PRIVATE KEY" not in data:
            raise SystemExit("[KEYS] YAMOS_SIGNING_ECDSA_KEY is neither a PEM file nor PEM text")
        _write_if_changed(key_path, data if data.endswith(b"\n") else data + b"\n")
        _chmod_private(key_path)
        _save_source("ecdsa", "env:YAMOS_SIGNING_ECDSA_KEY")
    elif os.environ.get("YAMOS_KMS_DIR"):
        kms_key = os.path.join(os.environ["YAMOS_KMS_DIR"], ECDSA_KEY_NAME)
        if not os.path.isfile(kms_key):
            raise SystemExit(f"[KEYS] YAMOS_KMS_DIR set but {kms_key} is missing")
        shutil.copyfile(kms_key, key_path)
        _chmod_private(key_path)
        _save_source("ecdsa", f"kms:{kms_key}")
    elif prod:
        raise SystemExit(
            "[KEYS] FAIL-CLOSED (production mode): refusing ephemeral/local ECDSA dev key. "
            "Provide YAMOS_SIGNING_ECDSA_KEY, YAMOS_KMS_DIR, or YAMOS_SIGNING_PKCS11_URI"
            + (f" (HSM hook set: {pkcs11_uri})." if pkcs11_uri else ".")
        )
    elif os.path.isfile(key_path):
        _chmod_private(key_path)
        _save_source("ecdsa", "local:build/keys")
    else:
        if not shutil.which("openssl"):
            raise SystemExit("[KEYS] openssl is required to generate an ephemeral ECDSA P-256 key")
        tmp_key = key_path + ".tmp"
        res = _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", tmp_key)
        if res.returncode != 0:
            raise SystemExit(f"[KEYS] openssl ecparam failed: {res.stderr.decode('utf-8', 'replace')}")
        os.replace(tmp_key, key_path)
        _chmod_private(key_path)
        _save_source("ecdsa", "ephemeral:generated")
        if verbose:
            print("[KEYS] generated ephemeral ECDSA P-256 dev key under build/keys/ "
                  "(set YAMOS_SIGNING_ECDSA_KEY or YAMOS_KMS_DIR for release builds)")

    pub_pem = _ecdsa_pub_pem(key_path)
    _write_if_changed(pub_path, pub_pem.encode("ascii"))
    return key_path, pub_pem


def _c_bytes(pub: bytes) -> str:
    return "{ " + ", ".join(f"0x{b:02x}" for b in pub) + " }"


def _c_string(pem: str) -> str:
    out = []
    for line in pem.splitlines(keepends=True):
        esc = line.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        out.append(f'"{esc}"')
    return " \\\n    ".join(out)


def emit_header(path: str, verbose: bool = False, production: bool = False) -> None:
    prod = _is_production(production)
    _, _, ed_pub = ensure_ed25519(verbose=verbose, production=prod)
    ecdsa_pem: str | None = None
    try:
        _, ecdsa_pem = ensure_ecdsa(verbose=verbose, production=prod)
    except SystemExit as e:
        if prod:
            raise
        if verbose:
            print(f"[KEYS] WARN: ECDSA key unavailable ({e}); kernel keeps fallback PEM")
    src = _load_sources()
    ed_src = src.get("ed25519", "unknown")
    ec_src = src.get("ecdsa", "unknown")
    prod_val = 1 if (prod or (ed_src.startswith(("env:", "kms:")) and ec_src.startswith(("env:", "kms:")))) else 0
    if ecdsa_pem is not None:
        ecdsa_block = (
            "#define YAMOS_BUILD_HAVE_ECDSA 1\n"
            "#define YAMOS_BUILD_YPKG_ECDSA_PUBKEY_PEM \\\n"
            f"    {_c_string(ecdsa_pem)}\n"
        )
    else:
        ecdsa_block = "#define YAMOS_BUILD_HAVE_ECDSA 0\n"
    content = (
        "/* Auto-generated by scripts/signing/ensure_signing_keys.py - DO NOT COMMIT.\n"
        " * Build-time trust anchors matching the active signing keys. */\n"
        "#ifndef YAMOS_BUILD_KEYS_H\n"
        "#define YAMOS_BUILD_KEYS_H\n"
        f"#define YAMOS_BUILD_PRODUCTION_KEYS {prod_val}\n"
        f'#define YAMOS_BUILD_ED25519_SOURCE "{ed_src}"\n'
        f'#define YAMOS_BUILD_ECDSA_SOURCE "{ec_src}"\n'
        f"#define YAMOS_BUILD_PINNED_ED25519_PUBKEY {_c_bytes(ed_pub)}\n"
        "#define YAMOS_BUILD_SPID3RWEB_ED25519_PUBKEY YAMOS_BUILD_PINNED_ED25519_PUBKEY\n"
        "#define YAMOS_BUILD_SPID3RWEB_KEYID 0x53505742u\n"
        + ecdsa_block +
        "#endif /* YAMOS_BUILD_KEYS_H */\n"
    )
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if _write_if_changed(path, content.encode("ascii")):
        if verbose:
            print(f"[KEYS] wrote {path}")
    if verbose:
        print(f"[KEYS] Ed25519 runtime pubkey={ed_pub.hex()} source={src.get('ed25519')}")
        if ecdsa_pem is not None:
            print(f"[KEYS] ECDSA P-256 pubkey sha256={hashlib.sha256(ecdsa_pem.encode()).hexdigest()[:16]} "
                  f"source={src.get('ecdsa')}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ensure-ed25519", action="store_true")
    ap.add_argument("--ensure-ecdsa", action="store_true")
    ap.add_argument("--emit-header", metavar="PATH")
    ap.add_argument("--print-seed-file", action="store_true")
    ap.add_argument("--print-ecdsa-key", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--production", action="store_true",
                    help="fail closed unless external KMS/env/HSM signing keys are provided")
    ap.add_argument("--self-test-production", action="store_true",
                    help="verify fail-closed + KMS injection without mutating build/keys/")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    if args.self_test_production:
        import tempfile
        bak = tempfile.mkdtemp(prefix="yamos_keys_bak_")
        kms = tempfile.mkdtemp(prefix="yamos_kms_test_")
        had_keys = os.path.isdir(KEYS_DIR)
        if had_keys:
            shutil.copytree(KEYS_DIR, os.path.join(bak, "keys"))
        try:
            env_empty = {
                **os.environ,
                "YAMOS_SIGNING_SEED_ED25519": "",
                "YAMOS_SIGNING_ECDSA_KEY": "",
                "YAMOS_KMS_DIR": "",
            }
            r1 = subprocess.run(
                [sys.executable, __file__, "--production", "--ensure-ed25519"],
                env=env_empty, capture_output=True, text=True,
            )
            if r1.returncode == 0:
                raise SystemExit("[SIGNING-PROD] FAIL: production mode accepted missing external key")
            with open(os.path.join(kms, ED_SEED_NAME), "w", encoding="utf-8") as f:
                f.write("01" * 32 + "\n")
            subprocess.run(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                 "-out", os.path.join(kms, ECDSA_KEY_NAME)],
                check=True, capture_output=True,
            )
            hdr = os.path.join(kms, "yamos_build_keys.h")
            r2 = subprocess.run(
                [sys.executable, __file__, "--production", "--emit-header", hdr],
                env={**os.environ, "YAMOS_KMS_DIR": kms}, capture_output=True, text=True,
            )
            if r2.returncode != 0:
                raise SystemExit(f"[SIGNING-PROD] FAIL: KMS production mode failed: {r2.stderr}")
            if "#define YAMOS_BUILD_PRODUCTION_KEYS 1" not in open(hdr, "r", encoding="utf-8").read():
                raise SystemExit("[SIGNING-PROD] FAIL: missing YAMOS_BUILD_PRODUCTION_KEYS 1")
            print("[SIGNING-PROD] PASS fail-closed + KMS injection verified")
            return 0
        finally:
            shutil.rmtree(kms, ignore_errors=True)
            if os.path.isdir(KEYS_DIR):
                shutil.rmtree(KEYS_DIR, ignore_errors=True)
            if had_keys:
                shutil.copytree(os.path.join(bak, "keys"), KEYS_DIR)
            shutil.rmtree(bak, ignore_errors=True)

    prod = _is_production(args.production)
    verbose = not args.quiet
    did = False
    if args.ensure_ed25519:
        ensure_ed25519(verbose=verbose, production=prod)
        did = True
    if args.ensure_ecdsa:
        ensure_ecdsa(verbose=verbose, production=prod)
        did = True
    if args.emit_header:
        emit_header(args.emit_header, verbose=verbose, production=prod)
        did = True
    if args.print_seed_file:
        path, seed, pub = ensure_ed25519(verbose=False, production=prod)
        if verbose:
            print(f"[KEYS] seed_file={path} pub={pub.hex()}")
        else:
            print(path)
        did = True
    if args.print_ecdsa_key:
        path, _ = ensure_ecdsa(verbose=False, production=prod)
        if verbose:
            print(f"[KEYS] ecdsa_key={path}")
        else:
            print(path)
        did = True
    if args.status or not did:
        src = _load_sources()
        ed_p, ed_s, ed_pub = ensure_ed25519(verbose=False, production=prod)
        ec_p, ec_pub = ensure_ecdsa(verbose=False, production=prod)
        print(f"[KEYS] ed25519 seed={ed_p} pub={ed_pub.hex()} source={src.get('ed25519', 'unknown')}")
        print(f"[KEYS] ecdsa   key={ec_p} source={src.get('ecdsa', 'unknown')} "
              f"pub_sha256={hashlib.sha256(ec_pub.encode()).hexdigest()[:16]}")
        if prod:
            ed_src = src.get("ed25519", "")
            ec_src = src.get("ecdsa", "")
            if not (ed_src.startswith(("env:", "kms:")) and ec_src.startswith(("env:", "kms:"))):
                raise SystemExit("[KEYS] FAIL-CLOSED: non-production key source detected")
            print("[KEYS] production signing verification PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
