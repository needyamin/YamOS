/* ============================================================================
 * YamOS National-Security Crypto Core — NIST FIPS 204 ML-DSA-65 (Dilithium3)
 * Plus Dual-Signature Ed25519 + ML-DSA-65 verifier.
 * Dual-mode pure-integer C11 (Ring-0 kernel + Ring-3/host).
 * ============================================================================ */
#ifndef _CRYPTO_ML_DSA65_H
#define _CRYPTO_ML_DSA65_H

#include <stdint.h>
#include <stddef.h>

#define MLDSA65_PK_BYTES   1952u
#define MLDSA65_SK_BYTES   4032u
#define MLDSA65_SIG_BYTES  3309u
#define MLDSA65_SEED_BYTES 32u

int mldsa65_keygen(const uint8_t seed[32],
                   uint8_t pk[MLDSA65_PK_BYTES],
                   uint8_t sk[MLDSA65_SK_BYTES]);

int mldsa65_sign(const uint8_t sk[MLDSA65_SK_BYTES],
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t rnd[32],
                 uint8_t sig[MLDSA65_SIG_BYTES]);

int mldsa65_verify(const uint8_t pk[MLDSA65_PK_BYTES],
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t sig[MLDSA65_SIG_BYTES]);

/* Dual-signature verification: BOTH Ed25519 AND ML-DSA-65 must verify.
 * Returns 0 iff both pass; negative error on single-algorithm tamper/failure. */
int pqc_dual_verify(const uint8_t ed_pk[32],
                    const uint8_t mldsa_pk[MLDSA65_PK_BYTES],
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t ed_sig[64],
                    const uint8_t mldsa_sig[MLDSA65_SIG_BYTES]);

/* Self-test: keygen, sign, verify, Ed25519+ML-DSA-65 dual-sig & tamper rejection */
int mldsa65_selftest(void);

#endif /* _CRYPTO_ML_DSA65_H */
