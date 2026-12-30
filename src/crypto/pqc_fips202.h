/* ============================================================================
 * YamOS National-Security Crypto Core — NIST FIPS 202 (SHA-3 / SHAKE)
 * Dual-mode pure-integer C11 (Ring-0 kernel + Ring-3/host).
 * ============================================================================ */
#ifndef _CRYPTO_PQC_FIPS202_H
#define _CRYPTO_PQC_FIPS202_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint64_t s[25];
    unsigned int pos;
} pqc_keccak_ctx_t;

void pqc_keccak_f1600(uint64_t st[25]);

void pqc_shake128_init(pqc_keccak_ctx_t *ctx);
void pqc_shake128_absorb(pqc_keccak_ctx_t *ctx, const uint8_t *in, size_t len);
void pqc_shake128_finalize(pqc_keccak_ctx_t *ctx);
void pqc_shake128_squeeze(pqc_keccak_ctx_t *ctx, uint8_t *out, size_t out_len);
void pqc_shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len);

void pqc_shake256_init(pqc_keccak_ctx_t *ctx);
void pqc_shake256_absorb(pqc_keccak_ctx_t *ctx, const uint8_t *in, size_t len);
void pqc_shake256_finalize(pqc_keccak_ctx_t *ctx);
void pqc_shake256_squeeze(pqc_keccak_ctx_t *ctx, uint8_t *out, size_t out_len);
void pqc_shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len);

void pqc_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]);
void pqc_sha3_512(const uint8_t *in, size_t len, uint8_t out[64]);

/* Constant-time helpers shared by PQC modules */
int  pqc_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);
void pqc_zeroize(void *p, size_t len);

/* Official NIST FIPS 202 KAT self-test (returns 0 on PASS) */
int  pqc_fips202_selftest(void);

#endif /* _CRYPTO_PQC_FIPS202_H */
