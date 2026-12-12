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

HERE="$(cd "$(dirname "$0")" && pwd)"
KEY="$HERE/dev-signing-key.pem"

[ -f "$PAYLOAD" ] || { echo "no such payload: $PAYLOAD" >&2; exit 1; }
[ -f "$KEY" ]     || { echo "no signing key: $KEY" >&2; exit 1; }
case "$URL" in
    https://*) ;;
    *) echo "payload_url must be https:// (got: $URL)" >&2; exit 1 ;;
esac

mkdir -p "$OUTDIR"

SHA=$(sha256sum "$PAYLOAD" | awk '{print $1}')
SIG_FILE="$OUTDIR/.$NAME.sig"
trap 'rm -f "$SIG_FILE" 2>/dev/null || true' EXIT

# openssl dgst -sign emits a DER-encoded ECDSA signature, which is exactly what
# mbedtls_pk_verify expects for MBEDTLS_PK_ECDSA.
openssl dgst -sha256 -sign "$KEY" -out "$SIG_FILE" "$PAYLOAD"
SIG_HEX=$(od -An -v -tx1 "$SIG_FILE" | tr -d ' \n')

MANIFEST="$OUTDIR/$NAME.ypkg"
{
    echo "YAMOSYPKG2"
    echo "name=$NAME"
    echo "version=$VERSION"
    echo "payload_url=$URL"
    echo "payload_sha256=$SHA"
    echo "payload_sig=$SIG_HEX"
    echo "signer=yamos-dev"
} > "$MANIFEST"

echo "manifest : $MANIFEST"
echo "payload  : $PAYLOAD ($(stat -c%s "$PAYLOAD") bytes)"
echo "sha256   : $SHA"
echo "sig bytes: $(( ${#SIG_HEX} / 2 ))"
