/* ============================================================================
 * YamOS National-Security Crypto Core — NIST FIPS 203 ML-KEM-768
 * Plus Hybrid X25519 + ML-KEM-768 Key Encapsulation Combiner.
 * Dual-mode pure-integer C11 (Ring-0 kernel + Ring-3/host).
 * ============================================================================ */
#ifndef _CRYPTO_ML_KEM768_H
#define _CRYPTO_ML_KEM768_H

#include <stdint.h>
#include <stddef.h>

#define MLKEM768_N          256u
#define MLKEM768_K          3u
#define MLKEM768_Q          3329
#define MLKEM768_EK_BYTES   1184u
#define MLKEM768_DK_BYTES   2400u
#define MLKEM768_CT_BYTES   1088u
#define MLKEM768_SS_BYTES   32u
#define MLKEM768_SEED_BYTES 64u

int mlkem768_keygen(const uint8_t seed[64],
                    uint8_t ek[MLKEM768_EK_BYTES],
                    uint8_t dk[MLKEM768_DK_BYTES]);

int mlkem768_encaps(const uint8_t ek[MLKEM768_EK_BYTES],
                    const uint8_t m[32],
                    uint8_t ct[MLKEM768_CT_BYTES],
                    uint8_t ss[MLKEM768_SS_BYTES]);

int mlkem768_decaps(const uint8_t dk[MLKEM768_DK_BYTES],
                    const uint8_t ct[MLKEM768_CT_BYTES],
                    uint8_t ss[MLKEM768_SS_BYTES]);

/* Hybrid combiner: SHA3-256("YAM-HYBRID-KEX-v1" || mlkem_ss || x25519_ss || ct || ek) */
void pqc_hybrid_kex_combine(const uint8_t mlkem_ss[32],
                            const uint8_t x25519_ss[32],
                            const uint8_t ct[MLKEM768_CT_BYTES],
                            const uint8_t ek[MLKEM768_EK_BYTES],
                            uint8_t out_ss[32]);

/* Returns 0 if hybrid KEX is allowed under policy (rejects downgrade when pqc_required) */
int pqc_kex_policy_check(int negotiated_is_hybrid, int pqc_required);

/* Self-test: ML-KEM-768 keygen/encaps/decaps + tamper implicit rejection +
 * X25519+ML-KEM-768 hybrid combiner + downgrade rejection. Returns 0 on PASS. */
int pqc_hybrid_kex_selftest(void);

#endif /* _CRYPTO_ML_KEM768_H */
