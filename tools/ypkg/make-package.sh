#!/usr/bin/env bash
# ============================================================================
# ypkg package builder — produces a signed YAMOSYPKG3 manifest.
#
#   tools/ypkg/make-package.sh <payload> <name> <version> <payload_url> <outdir>
#
# The signature is a detached ECDSA P-256 signature over SHA-256(payload) made
# with the active ECDSA P-256 key under build/keys/ (or external KMS), plus an
# Ed25519 signature over SHA-256(payload). The kernel embeds the matching
# public keys and refuses any package it cannot verify.
#
# Signing key handling: the ECDSA P-256 key and Ed25519 seed are resolved at
# build time by scripts/signing/ensure_signing_keys.py (YAMOS_SIGNING_ECDSA_KEY /
# YAMOS_SIGNING_SEED_ED25519 / YAMOS_KMS_DIR, else ephemeral build/keys/ dev
# keys). A release build must inject keys from the signing host / KMS; the
# kernel embeds the matching public halves via build/keys/yamos_build_keys.h.
# ============================================================================
set -euo pipefail

if [ $# -ne 5 ]; then
    echo "usage: $0 <payload> <name> <version> <payload_url> <outdir>" >&2
    exit 2
fi

PAYLOAD="$1"
NAME="$2"
VERSION="$3"
URL="$4"
OUTDIR="$5"
TEMP_ELF=""

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

# Phase 7 t2: private keys are never committed. Resolve the active signing keys
# (external env/KMS or ephemeral dev keys under build/keys/) on demand.
python3 "$REPO/scripts/signing/ensure_signing_keys.py" --ensure-ed25519 --ensure-ecdsa --quiet
KEY="$(python3 "$REPO/scripts/signing/ensure_signing_keys.py" --print-ecdsa-key --quiet)"
ED_SEED="$(python3 "$REPO/scripts/signing/ensure_signing_keys.py" --print-seed-file --quiet)"

[ -f "$PAYLOAD" ] || { echo "no such payload: $PAYLOAD" >&2; exit 1; }
[ -f "$KEY" ]     || { echo "no signing key: $KEY" >&2; exit 1; }
case "$URL" in
    https://*) ;;
    *) echo "payload_url must be https:// (got: $URL)" >&2; exit 1 ;;
esac

mkdir -p "$OUTDIR"

trap '[ -n "$TEMP_ELF" ] && rm -f "$TEMP_ELF" 2>/dev/null || true; rm -f "${SIG_FILE:-}" 2>/dev/null || true' EXIT

# P2-6: Compile Spid3r (.matrix/.mt) sources directly into YamOS Ring-3 ELF64 binaries
case "$PAYLOAD" in
    *.matrix|*.mt)
        SPID3R_BIN="${SPID3R:-spid3r}"
        YAMOS_SYSROOT="${YAMOS_SYSROOT:-build/sysroot}"
        TEMP_ELF="$OUTDIR/.$NAME.elf"
        "$SPID3R_BIN" build "$PAYLOAD" --target x86_64-unknown-yamos --sysroot "$YAMOS_SYSROOT" --release -o "$TEMP_ELF"
        PAYLOAD="$TEMP_ELF"
        ;;
esac

ED_SEED="$(python3 "$REPO/scripts/signing/ensure_signing_keys.py" --print-seed-file --quiet)"

SHA=$(sha256sum "$PAYLOAD" | awk '{print $1}')
SIG_FILE="$OUTDIR/.$NAME.sig"

# openssl dgst -sign emits a DER-encoded ECDSA signature, which is exactly what
# mbedtls_pk_verify expects for MBEDTLS_PK_ECDSA.
openssl dgst -sha256 -sign "$KEY" -out "$SIG_FILE" "$PAYLOAD"
SIG_HEX=$(od -An -v -tx1 "$SIG_FILE" | tr -d ' \n')

ED_SIG_HEX=$(python3 - "$ED_SEED" "$SHA" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "..", "..", "scripts"))
from sign_runtime_manifest import ed25519_sign
seed = bytes.fromhex(open(sys.argv[1]).read().strip())
digest = bytes.fromhex(sys.argv[2])
print(ed25519_sign(seed, digest).hex())
PY
)

MANIFEST="$OUTDIR/$NAME.ypkg"
{
    echo "YAMOSYPKG3"
    echo "name=$NAME"
    echo "version=$VERSION"
    echo "payload_url=$URL"
    echo "payload_sha256=$SHA"
    echo "payload_sig=$SIG_HEX"
    echo "payload_ed25519=$ED_SIG_HEX"
    echo "signer=yamos-dev"
} > "$MANIFEST"

echo "manifest : $MANIFEST"
echo "payload  : $PAYLOAD ($(stat -c%s "$PAYLOAD") bytes)"
echo "sha256   : $SHA"
echo "sig bytes: $(( ${#SIG_HEX} / 2 ))"
