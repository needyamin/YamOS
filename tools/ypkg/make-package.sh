#!/usr/bin/env bash
# ============================================================================
# ypkg package builder — produces a signed YAMOSYPKG2 manifest.
#
#   tools/ypkg/make-package.sh <payload> <name> <version> <payload_url> <outdir>
#
# The signature is a detached ECDSA P-256 signature over SHA-256(payload),
# made with tools/ypkg/dev-signing-key.pem. The kernel embeds the matching
# public key and refuses any package it cannot verify.
#
# Signing key handling: dev-signing-key.pem is a DEVELOPMENT key committed so
# the flow is reproducible. A release build must use a different key whose
# private half never leaves the signing host, and the kernel must be rebuilt
# with the corresponding public key.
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
KEY="$HERE/dev-signing-key.pem"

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

ED_SEED="$HERE/spid3r-runtime-ed25519.seed"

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
