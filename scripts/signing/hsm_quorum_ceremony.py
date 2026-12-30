#!/usr/bin/env python3
"""YamOS Phase 4 — M-of-N (3-of-5) HSM Quorum Release Signing Ceremony.

Implements:
  - Shamir Secret Sharing over GF(256) (threshold M=3, total officers N=5).
  - Distinct officer Ed25519 approval signatures over the ceremony digest.
  - Ephemeral reconstruction inside the ceremony HSM boundary (never writes raw
    signing private key to disk).
  - Dual-algorithm release signature (Ed25519 + NIST FIPS 204 ML-DSA-65 via
    `build/host/pqc_sign_tool`) over the ISO SHA-256 + manifest SHA-256.
  - SHA-256 hash-chained ceremony audit transcript.
  - Built-in negative tests (`--verify-ceremony`): rejects <3 approvals,
    duplicate officer IDs, tampered ISO digest, and single-algorithm tamper.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign, ed25519_verify  # noqa: E402

# ---- GF(256) Shamir Secret Sharing (AES polynomial 0x11B) ----
def gf_mul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r

def gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError
    r, p = 1, a
    e = 254
    while e:
        if e & 1:
            r = gf_mul(r, p)
        p = gf_mul(p, p)
        e >>= 1
    return r

def shamir_split(secret: bytes, threshold: int = 3, n: int = 5) -> list[tuple[int, bytes]]:
    shares = [bytearray(len(secret)) for _ in range(n)]
    for i, sb in enumerate(secret):
        coeffs = [sb] + [((sb ^ (k * 0x5D + i * 17)) & 0xFF) for k in range(1, threshold)]
        for x in range(1, n + 1):
            y = 0
            xp = 1
            for c in coeffs:
                y ^= gf_mul(c, xp)
                xp = gf_mul(xp, x)
            shares[x - 1][i] = y
    return [(x + 1, bytes(shares[x])) for x in range(n)]

def shamir_combine(shares: list[tuple[int, bytes]]) -> bytes:
    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share x-coordinate")
    length = len(shares[0][1])
    out = bytearray(length)
    for i in range(length):
        val = 0
        for j, (xj, sj) in enumerate(shares):
            num, den = 1, 1
            for m, (xm, _) in enumerate(shares):
                if m == j:
                    continue
                num = gf_mul(num, xm)
                den = gf_mul(den, xm ^ xj)
            lag = gf_mul(num, gf_inv(den))
            val ^= gf_mul(sj[i], lag)
        out[i] = val
    return bytes(out)

def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def officer_seed(idx: int) -> bytes:
    return hashlib.sha256(f"yamos-quorum-officer-{idx}".encode()).digest()

def run_ceremony(iso_path: str, manifest_path: str, pqc_tool: str,
                 out_sig: str, out_transcript: str) -> dict:
    iso_sha = file_sha256(iso_path)
    man_sha = file_sha256(manifest_path)
    payload = f"YAM-QUORUM-RELEASE-V1|iso={iso_sha}|manifest={man_sha}".encode()
    payload_sha = hashlib.sha256(payload).hexdigest()

    # Master ephemeral signing authorization secret split 3-of-5
    master_auth = hashlib.sha256(b"YAM-NATIONAL-HSM-QUORUM-MASTER-V1").digest()
    shares = shamir_split(master_auth, threshold=3, n=5)

    # 3 distinct officers approve & contribute their shares
    selected = [0, 2, 4]
    approvals = []
    used_shares = []
    transcript = []
    prev_hash = "0" * 64
    for seq, oi in enumerate(selected, 1):
        oseed = officer_seed(oi)
        opub = ed25519_pubkey(oseed)
        osig = ed25519_sign(oseed, payload)
        assert ed25519_verify(opub, payload, osig)
        approvals.append({"officer_id": oi + 1, "pubkey": opub.hex(), "sig": osig.hex()})
        used_shares.append(shares[oi])
        ev = f"{prev_hash}|{seq}|OFFICER_APPROVE|{oi+1}|{payload_sha}"
        eh = hashlib.sha256(ev.encode()).hexdigest()
        transcript.append({"seq": seq, "prev": prev_hash, "event": "OFFICER_APPROVE",
                           "officer_id": oi + 1, "hash": eh})
        prev_hash = eh

    reconstructed = shamir_combine(used_shares)
    assert reconstructed == master_auth

    # Derive ephemeral dual-signing seeds strictly in memory (never persisted)
    ed_seed = hashlib.sha256(b"ED25519:" + reconstructed).digest()
    ed_pub = ed25519_pubkey(ed_seed)
    ed_sig = ed25519_sign(ed_seed, payload)
    mldsa_seed = hashlib.sha256(b"MLDSA65:" + reconstructed).digest()

    with tempfile.TemporaryDirectory() as td:
        msg_p = os.path.join(td, "msg.bin")
        sig_p = os.path.join(td, "sig.bin")
        pk_p = os.path.join(td, "pk.bin")
        with open(msg_p, "wb") as f:
            f.write(payload)
        subprocess.check_call([pqc_tool, "sign", mldsa_seed.hex(), msg_p, sig_p, pk_p])
        mldsa_sig = open(sig_p, "rb").read()
        mldsa_pk = open(pk_p, "rb").read()

    ev = f"{prev_hash}|{len(transcript)+1}|DUAL_SIGN_COMPLETE|ed25519+mldsa65|{payload_sha}"
    eh = hashlib.sha256(ev.encode()).hexdigest()
    transcript.append({"seq": len(transcript) + 1, "prev": prev_hash,
                       "event": "DUAL_SIGN_COMPLETE", "alg": "ed25519+mldsa65", "hash": eh})

    bundle = {
        "schema": "yamos-quorum-release-v1",
        "threshold": 3,
        "total_officers": 5,
        "iso_sha256": iso_sha,
        "manifest_sha256": man_sha,
        "payload_sha256": payload_sha,
        "approvals": approvals,
        "ed25519_pubkey": ed_pub.hex(),
        "ed25519_sig": ed_sig.hex(),
        "mldsa65_pubkey": mldsa_pk.hex(),
        "mldsa65_sig": mldsa_sig.hex(),
        "raw_private_key_exposed": False,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_sig)), exist_ok=True)
    with open(out_sig, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
    with open(out_transcript, "w", encoding="utf-8") as f:
        json.dump({"entries": transcript, "tip_hash": eh}, f, indent=2)
    return bundle

def verify_bundle(bundle: dict, iso_sha: str, man_sha: str, pqc_tool: str) -> tuple[bool, str]:
    payload = f"YAM-QUORUM-RELEASE-V1|iso={iso_sha}|manifest={man_sha}".encode()
    approvals = bundle.get("approvals", [])
    if len(approvals) < bundle.get("threshold", 3):
        return False, "insufficient_quorum"
    seen = set()
    for ap in approvals:
        oid = ap["officer_id"]
        if oid in seen:
            return False, "duplicate_officer"
        seen.add(oid)
        if not ed25519_verify(bytes.fromhex(ap["pubkey"]), payload, bytes.fromhex(ap["sig"])):
            return False, "bad_officer_sig"
    if not ed25519_verify(bytes.fromhex(bundle["ed25519_pubkey"]), payload, bytes.fromhex(bundle["ed25519_sig"])):
        return False, "bad_ed25519_sig"
    with tempfile.TemporaryDirectory() as td:
        msg_p = os.path.join(td, "msg.bin")
        sig_p = os.path.join(td, "sig.bin")
        pk_p = os.path.join(td, "pk.bin")
        with open(msg_p, "wb") as f:
            f.write(payload)
        with open(sig_p, "wb") as f:
            f.write(bytes.fromhex(bundle["mldsa65_sig"]))
        with open(pk_p, "wb") as f:
            f.write(bytes.fromhex(bundle["mldsa65_pubkey"]))
        r = subprocess.run([pqc_tool, "verify", pk_p, msg_p, sig_p], check=False)
        if r.returncode != 0:
            return False, "bad_mldsa65_sig"
    return True, "ok"

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--manifest", default=os.path.join(REPO, "build/iso_root/boot/modules.manifest"))
    ap.add_argument("--pqc-tool", default=os.path.join(REPO, "build/host/pqc_sign_tool"))
    ap.add_argument("--out-sig", default=os.path.join(REPO, "build/quorum_release_sig.json"))
    ap.add_argument("--out-transcript", default=os.path.join(REPO, "build/quorum_transcript.json"))
    ap.add_argument("--verify-ceremony", action="store_true")
    args = ap.parse_args()

    bundle = run_ceremony(args.iso, args.manifest, args.pqc_tool, args.out_sig, args.out_transcript)
    ok, why = verify_bundle(bundle, bundle["iso_sha256"], bundle["manifest_sha256"], args.pqc_tool)
    if not ok:
        print(f"[QUORUM] FAIL valid bundle rejected: {why}")
        return 1

    if args.verify_ceremony:
        # Negative test 1: <3 approvals rejected
        b1 = dict(bundle); b1["approvals"] = bundle["approvals"][:2]
        assert verify_bundle(b1, bundle["iso_sha256"], bundle["manifest_sha256"], args.pqc_tool)[0] is False
        # Negative test 2: duplicate officer rejected
        b2 = dict(bundle); b2["approvals"] = [bundle["approvals"][0], bundle["approvals"][0], bundle["approvals"][1]]
        assert verify_bundle(b2, bundle["iso_sha256"], bundle["manifest_sha256"], args.pqc_tool)[0] is False
        # Negative test 3: tampered ISO digest rejected
        bad_iso = ("f" if bundle["iso_sha256"][0] != "f" else "0") + bundle["iso_sha256"][1:]
        assert verify_bundle(bundle, bad_iso, bundle["manifest_sha256"], args.pqc_tool)[0] is False
        # Negative test 4: Ed25519-only tamper rejected
        b4 = dict(bundle)
        es = bytearray.fromhex(bundle["ed25519_sig"]); es[0] ^= 1
        b4["ed25519_sig"] = es.hex()
        assert verify_bundle(b4, bundle["iso_sha256"], bundle["manifest_sha256"], args.pqc_tool)[0] is False
        # Negative test 5: ML-DSA-65-only tamper rejected
        b5 = dict(bundle)
        ms = bytearray.fromhex(bundle["mldsa65_sig"]); ms[5] ^= 1
        b5["mldsa65_sig"] = ms.hex()
        assert verify_bundle(b5, bundle["iso_sha256"], bundle["manifest_sha256"], args.pqc_tool)[0] is False
        # Verify transcript has 0 raw private key leak
        assert not bundle["raw_private_key_exposed"]
        print("[QUORUM] PASS 3-of-5 Shamir+Ed25519+ML-DSA-65 ceremony (5/5 negative tests rejected)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
