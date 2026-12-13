#!/usr/bin/env python3
"""Generate/verify YamOS SEC-B Ed25519 signatures for runtime-manifest.json and keys.

Uses pure-Python RFC 8032 Ed25519 (stdlib hashlib.sha512 only) so it runs identically
on Windows hosts and inside the yamos-build Docker container without external packages.
"""
import argparse
import hashlib
import json
import os
import sys

# Curve25519 / Ed25519 constants (RFC 8032 §5.1)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = None


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _ed_add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (2 * _D * T1 * T2) % _P
    D = (2 * Z1 * Z2) % _P
    E = (B - A) % _P
    F = (D - C) % _P
    G = (D + C) % _P
    H = (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _ed_scalarmult(P, e: int):
    Q = (0, 1, 1, 0)
    R = P
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, R)
        R = _ed_add(R, R)
        e >>= 1
    return Q


def _encodepoint(P) -> bytes:
    x, y, z, _ = P
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    bits = bytearray(y.to_bytes(32, "little"))
    bits[31] |= (x & 1) << 7
    return bytes(bits)


def _decodepoint(s: bytes):
    assert len(s) == 32
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("non-canonical y")
    sign = (s[31] >> 7) & 1
    yy = (y * y) % _P
    u = (yy - 1) % _P
    v = (_D * yy + 1) % _P
    cand = (u * pow(v, 3, _P) * pow((u * pow(v, 7, _P)) % _P, (_P - 5) // 8, _P)) % _P
    if (v * cand * cand) % _P != u:
        cand = (cand * _I) % _P
    if (v * cand * cand) % _P != u:
        raise ValueError("invalid point")
    if cand == 0 and sign:
        raise ValueError("invalid sign on 0")
    if (cand & 1) != sign:
        cand = _P - cand
    return (cand, y, 1, (cand * y) % _P)


def _clamp_scalar(h32: bytes) -> int:
    a = bytearray(h32)
    a[0] &= 248
    a[31] &= 63
    a[31] |= 64
    return int.from_bytes(a, "little")


def ed25519_pubkey(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = _clamp_scalar(h[:32])
    return _encodepoint(_ed_scalarmult(_B, a))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _encodepoint(_ed_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    R = _encodepoint(_ed_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    R_bytes, S_bytes = sig64[:32], sig64[32:]
    S = int.from_bytes(S_bytes, "little")
    if S >= _L:
        return False
    try:
        A = _decodepoint(pub32)
        R = _decodepoint(R_bytes)
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(R_bytes + pub32 + msg).digest(), "little") % _L
    lhs = _ed_scalarmult(_B, S)
    rhs = _ed_add(R, _ed_scalarmult(A, k))
    return _encodepoint(lhs) == _encodepoint(rhs)


def canonical_signing_payload(lib_name: str, lib_sha256: str) -> bytes:
    return f"SPID3R-SEC-B-V1:{lib_name}:{lib_sha256}".encode("utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed-file", required=True)
    ap.add_argument("--staticlib", required=True)
    ap.add_argument("--manifest-out", required=True)
    ap.add_argument("--pub-out", default=None)
    args = ap.parse_args()

    seed_hex = open(args.seed_file, "r", encoding="utf-8").read().strip()
    seed = bytes.fromhex(seed_hex)
    assert len(seed) == 32, f"seed must be 32 bytes, got {len(seed)}"
    pub = ed25519_pubkey(seed)

    if args.pub_out:
        with open(args.pub_out, "w", encoding="utf-8", newline="\n") as pf:
            pf.write(pub.hex() + "\n")

    lib_bytes = open(args.staticlib, "rb").read()
    lib_sha = hashlib.sha256(lib_bytes).hexdigest()
    lib_name = os.path.basename(args.staticlib)
    payload = canonical_signing_payload(lib_name, lib_sha)
    sig = ed25519_sign(seed, payload)
    assert ed25519_verify(pub, payload, sig)

    manifest = {
        "schema": 1,
        "version": "1.7.1-yamos",
        "staticlib_name": lib_name,
        "staticlib_sha256": lib_sha,
        "provenance": {
            "git_commit": "yamos-p3",
            "llvm_version": "23.1.0",
            "target": "x86_64-unknown-yamos",
        },
        "sec_b": {
            "alg": "ed25519",
            "pubkey_hex": pub.hex(),
            "payload": payload.decode("utf-8"),
            "sig_hex": sig.hex(),
        },
    }
    with open(args.manifest_out, "w", encoding="utf-8", newline="\n") as mf:
        json.dump(manifest, mf, indent=2)
        mf.write("\n")

    sha_path = args.staticlib + ".sha256"
    with open(sha_path, "w", encoding="utf-8", newline="\n") as sf:
        sf.write(f"{lib_sha}  {lib_name}\n")

    print(f"[SEC-B] signed {args.manifest_out} (sha256={lib_sha[:16]}... pub={pub.hex()[:16]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
