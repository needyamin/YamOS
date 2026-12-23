/* ============================================================================
 * YamKernel — BLAKE2s (RFC 7693, pure integer, no FPU)
 * Used by WireGuard for HASH, MAC and HMAC-based KDF.
 * ============================================================================ */
#ifndef _CRYPTO_BLAKE2S_H
#define _CRYPTO_BLAKE2S_H

#include <nexus/types.h>

#define YAM_BLAKE2S_BYTES 32
#define YAM_BLAKE2S_BLOCK 64

typedef struct {
    u32 h[8];
    u32 t[2];
    u32 f[2];
    u8  buf[64];
    usize buflen;
    usize outlen;
} yam_blake2s_ctx_t;

void yam_blake2s_init(yam_blake2s_ctx_t *ctx, usize outlen);
void yam_blake2s_update(yam_blake2s_ctx_t *ctx, const void *data, usize len);
void yam_blake2s_final(yam_blake2s_ctx_t *ctx, u8 *out);

void yam_blake2s(const void *data, usize len, u8 out[32]);
/* keyed BLAKE2s (keylen <= 32) */
void yam_blake2s_keyed(const u8 *key, usize keylen, const void *data, usize len,
                       u8 out[32]);
/* HMAC-BLAKE2s (BLAKE2s as PRF with 64-byte block) */
void yam_hmac_blake2s(const u8 *key, usize keylen, const void *data, usize len,
                      u8 out[32]);

int yam_blake2s_selftest(void);

#endif
