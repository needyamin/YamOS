# National-Security Crypto Core, PKI, PQC & Hardware Trust

This document summarizes YamOS's sovereign hardware-rooted trust, post-quantum cryptography (PQC), mandatory access control (MAC), cryptographic storage lifecycle, audit immutability, hardware control-flow hardening, and sanitizer/fuzzing architecture.

## 1. Post-Quantum Cryptography (FIPS 202 / 203 / 204)
- **FIPS 202 (`src/crypto/pqc_fips202.{h,c}`):** Pure-integer Keccak-f[1600] sponge implementing SHA3-256, SHA3-512, SHAKE128, and SHAKE256, verified against official NIST empty-message KAT vectors.
- **FIPS 203 ML-KEM-768 + X25519 Hybrid (`src/crypto/ml_kem768.{h,c}`):** Exact NTT/INTT, Montgomery arithmetic (`q=3329`), CBD₂ sampling, constant-time implicit rejection `J(z || ct)`, hybrid combiner (`SHAKE256("YAM-HYBRID-KEX-v1" || mlkem_ss || x25519_ss || ct || ek)`), and downgrade-rejection policy check (`pqc_kex_policy_check`).
- **FIPS 204 ML-DSA-65 + Ed25519 Dual-Signature (`src/crypto/ml_dsa65.{h,c}`):** Exact 256-entry NTT twiddle table (`q=8380417`), streamed `ExpandA` (< 4 KiB kernel stack), and strict dual-signature verification (`pqc_dual_verify`) requiring **both** Ed25519 and ML-DSA-65 to pass (single-algorithm tamper always fails).
- **Wired across:** Kernel keyring (`SYS_KEYRING_CTL_PQC_SELFTEST`), `update_verify` (`yam_update_verify_dual_pqc`), WireGuard (`YAM_NET_CTL_WG_PQC_TEST` + `YAM_WG_FLAG_PQC_REQUIRED`), `YamSSH` (`mlkem768x25519-sha256` alongside `curve25519-sha256`), Ring-3 `/bin/tls-worker` & `/bin/mtls-admin` (`--pqc-selftest`).

## 2. HSM PKCS#11 / KMIP & 3-of-5 Quorum Signing Ceremony
- **Cryptoki v2.40 + RFC 7512 URI + KMIP 1.4 TTLV (`src/os/lib/hsm/pkcs11_kmip.{h,c}`):** Non-exportable private key boundary (`CKR_KEY_UNEXTRACTABLE`), AEAD key wrap/unwrap, and binary TTLV wire codec.
- **3-of-5 Quorum Ceremony (`scripts/signing/hsm_quorum_ceremony.py`):** GF(256) Shamir secret sharing + 3 distinct officer Ed25519 approval signatures, ephemeral signing key derivation (never written to disk), dual Ed25519 + ML-DSA-65 release signature via `build/host/pqc_sign_tool`, and SHA-256 hash-chained audit transcript.

## 3. YamGraph MAC Engine (`src/nexus/mac.{h,c}`)
- Bell-LaPadula confidentiality (`No Read Up` / `No Write Down` + 64-bit ministry category isolation) and Biba integrity (`No Read Down` / `No Write Up`).
- Enforcing, audit-only, and off modes; Ed25519-signed versioned policy bundles (`YMCPOL01`) with anti-downgrade and tamper rejection; exposed at `/proc/mac_policy` and `SYS_CAP_CTL` (`10..15`).

## 4. Enterprise Cryptographic Storage & TPM 2.0 Extended Attestation
- **RFC 8452 AES-256-GCM-SIV (`src/crypto/aes_gcm_siv.{h,c}`):** Built strictly on vetted mbedTLS `mbedtls_aes_context` (AES-NI accelerated when available), verified against RFC 8452 Appendix C.2 KAT vectors #1 and #2.
- **Block/YamFS Lifecycle (`src/drivers/block/block.c`, `src/fs/yamfs/yamfs.c`):** Cipher-selectable ChaCha20-Poly1305 or AES-256-GCM-SIV, online key rotation (`block_crypto_rotate_key`), verifiable instant crypto-shred (`block_crypto_shred`), and TPM PCR-bound unattended unlock (`yamfs_volume_unlock_tpm_pcr`).
- **Remote Attestation & Quarantine (`src/os/apps/yamattestd.c`):** Reads live `swtpm`/CRB TPM 2.0 PCRs and signed quotes, checks X.509 certificate chains, and executes a 1-byte tamper quarantine drill revoking escrow keys, installing a `YamFilter` drop rule, and logging `ATTEST_QUARANTINE` to the audit chain.

## 5. Audit WORM Sealing, Merkle Checkpoints & mTLS SIEM Streaming
- `src/security/audit.{h,c}` enforces WORM sealing on `/var/log/audit.yamlog` (`O_TRUNC`/unlink/non-append writes refused in `vfs.c` even for `uid=0`), periodic binary SHA-256 Merkle root checkpoints signed with Ed25519 + RFC 3161 TST hash (`/proc/audit_merkle`), 1024-entry lossless ring with backpressure policy, and mTLS streaming via `/bin/yamattestd --siem-stream`.

## 6. Hardware Control-Flow Hardening, Zero-RWX Audit & Side-Channel Mitigations
- `src/arch/x86_64/security.{h,c}` enables `CR4.CET` + `IA32_S_CET` (`CET_ENDBR_EN`) when CPUID-advertised, probes/enables `IA32_SPEC_CTRL` (`IBRS`/`STIBP`/`SSBD`), provides `security_issue_ibpb()` & `security_clear_mds_buffers()` (`verw`), and enforces kernel `-fcf-protection=branch` (`endbr64`).
- `vmm_harden_kernel_wx()` and `vmm_audit_zero_rwx()` enforce zero RWX pages across kernel and all user address spaces, reported at `/proc/sec_hardening`.

## 7. Sanitizers, Expanded Fuzzing & CVD/CVE Policy
- Freestanding UBSAN runtime (`src/lib/ubsan.c`) + `#ifdef YAM_KASAN` 16-byte redzone & free-poison checks (`src/mem/heap.c`), built into `build/san/yamkernel-san.iso` via `make verify-sanitizers`.
- Expanded checked-in fuzz corpus (`fuzz/corpus/{ipc_msgs,tls_recs,bgp_pkts,wg_pkts,pqc_blobs}.hex`) exercised by `/bin/yam-fuzz` (`make verify-fuzz`).
- Formal coordinated disclosure & SLA policy in [security/cvd-policy.md](security/cvd-policy.md).

## Honest Boundary (Pending External Work)
- **`p4-g4`:** 7-day wall-clock continuous sanitizer/fuzzing campaign and independent third-party human red-team penetration test have **not** been executed in this automated run and remain unchecked in `plan.html`.
