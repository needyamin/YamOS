/* ============================================================================
 * YamOS National-Security Crypto Core — NIST FIPS 202 (SHA-3 / SHAKE)
 * Pure-integer Keccak-f[1600] sponge with zero floating point / SIMD.
 * ============================================================================ */
#include "pqc_fips202.h"

#ifdef YAM_KERNEL
#include "../lib/string.h"
#else
#include <string.h>
#endif

#define SHAKE128_RATE 168u
#define SHAKE256_RATE 136u
#define SHA3_256_RATE 136u
#define SHA3_512_RATE 72u

static inline uint64_t rotl64(uint64_t x, unsigned int s) {
    return (x << s) | (x >> (64u - s));
}

static inline uint64_t load64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static const uint64_t g_keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int g_keccak_rot[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned int g_keccak_piln[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
    15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

void pqc_keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int round = 0; round < 24; round++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        /* Rho Pi */
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned int j = g_keccak_piln[i];
            bc[0] = st[j];
            st[j] = rotl64(t, g_keccak_rot[i]);
            t = bc[0];
        }
        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        /* Iota */
        st[0] ^= g_keccak_rc[round];
    }
}

static void keccak_absorb_rate(pqc_keccak_ctx_t *ctx, unsigned int rate,
                               const uint8_t *in, size_t len) {
    unsigned int pos = ctx->pos;
    while (len > 0) {
        size_t take = rate - pos;
        if (take > len) take = len;
        for (size_t i = 0; i < take; i++) {
            unsigned int idx = pos + (unsigned int)i;
            ctx->s[idx >> 3] ^= (uint64_t)in[i] << ((idx & 7u) * 8u);
        }
        pos += (unsigned int)take;
        in += take;
        len -= take;
        if (pos == rate) {
            pqc_keccak_f1600(ctx->s);
            pos = 0;
        }
    }
    ctx->pos = pos;
}

static void keccak_finalize_rate(pqc_keccak_ctx_t *ctx, unsigned int rate, uint8_t domain) {
    unsigned int pos = ctx->pos;
    ctx->s[pos >> 3] ^= (uint64_t)domain << ((pos & 7u) * 8u);
    unsigned int last = rate - 1u;
    ctx->s[last >> 3] ^= (uint64_t)0x80u << ((last & 7u) * 8u);
    pqc_keccak_f1600(ctx->s);
    ctx->pos = 0;
}

static void keccak_squeeze_rate(pqc_keccak_ctx_t *ctx, unsigned int rate,
                                uint8_t *out, size_t out_len) {
    unsigned int pos = ctx->pos;
    while (out_len > 0) {
        if (pos == rate) {
            pqc_keccak_f1600(ctx->s);
            pos = 0;
        }
        size_t take = rate - pos;
        if (take > out_len) take = out_len;
        for (size_t i = 0; i < take; i++) {
            unsigned int idx = pos + (unsigned int)i;
            out[i] = (uint8_t)(ctx->s[idx >> 3] >> ((idx & 7u) * 8u));
        }
        pos += (unsigned int)take;
        out += take;
        out_len -= take;
    }
    ctx->pos = pos;
}

void pqc_shake128_init(pqc_keccak_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void pqc_shake128_absorb(pqc_keccak_ctx_t *ctx, const uint8_t *in, size_t len) {
    keccak_absorb_rate(ctx, SHAKE128_RATE, in, len);
}

void pqc_shake128_finalize(pqc_keccak_ctx_t *ctx) {
    keccak_finalize_rate(ctx, SHAKE128_RATE, 0x1Fu);
}

void pqc_shake128_squeeze(pqc_keccak_ctx_t *ctx, uint8_t *out, size_t out_len) {
    keccak_squeeze_rate(ctx, SHAKE128_RATE, out, out_len);
}

void pqc_shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len) {
    pqc_keccak_ctx_t ctx;
    pqc_shake128_init(&ctx);
    pqc_shake128_absorb(&ctx, in, in_len);
    pqc_shake128_finalize(&ctx);
    pqc_shake128_squeeze(&ctx, out, out_len);
}

void pqc_shake256_init(pqc_keccak_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void pqc_shake256_absorb(pqc_keccak_ctx_t *ctx, const uint8_t *in, size_t len) {
    keccak_absorb_rate(ctx, SHAKE256_RATE, in, len);
}

void pqc_shake256_finalize(pqc_keccak_ctx_t *ctx) {
    keccak_finalize_rate(ctx, SHAKE256_RATE, 0x1Fu);
}

void pqc_shake256_squeeze(pqc_keccak_ctx_t *ctx, uint8_t *out, size_t out_len) {
    keccak_squeeze_rate(ctx, SHAKE256_RATE, out, out_len);
}

void pqc_shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len) {
    pqc_keccak_ctx_t ctx;
    pqc_shake256_init(&ctx);
    pqc_shake256_absorb(&ctx, in, in_len);
    pqc_shake256_finalize(&ctx);
    pqc_shake256_squeeze(&ctx, out, out_len);
}

void pqc_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]) {
    pqc_keccak_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    keccak_absorb_rate(&ctx, SHA3_256_RATE, in, len);
    keccak_finalize_rate(&ctx, SHA3_256_RATE, 0x06u);
    keccak_squeeze_rate(&ctx, SHA3_256_RATE, out, 32);
    pqc_zeroize(&ctx, sizeof(ctx));
}

void pqc_sha3_512(const uint8_t *in, size_t len, uint8_t out[64]) {
    pqc_keccak_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    keccak_absorb_rate(&ctx, SHA3_512_RATE, in, len);
    keccak_finalize_rate(&ctx, SHA3_512_RATE, 0x06u);
    keccak_squeeze_rate(&ctx, SHA3_512_RATE, out, 64);
    pqc_zeroize(&ctx, sizeof(ctx));
}

int pqc_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff != 0;
}

void pqc_zeroize(void *p, size_t len) {
    if (!p || len == 0) return;
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < len; i++) vp[i] = 0;
}

int pqc_fips202_selftest(void) {
    /* Official NIST FIPS 202 KAT vectors for empty message "" */
    static const uint8_t kat_sha3_256[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
        0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    static const uint8_t kat_sha3_512[64] = {
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5,
        0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75, 0x6e,
        0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59,
        0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c, 0x80, 0xa6,
        0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c,
        0x11, 0xe3, 0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58,
        0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
        0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26
    };
    static const uint8_t kat_shake128[32] = {
        0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d,
        0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3e,
        0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88,
        0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66, 0xef, 0x26
    };
    static const uint8_t kat_shake256[32] = {
        0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
        0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
        0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
        0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f
    };

    uint8_t out64[64];
    uint8_t out32[32];

    pqc_sha3_256((const uint8_t *)"", 0, out32);
    if (pqc_ct_memcmp(out32, kat_sha3_256, 32) != 0) return -1;

    pqc_sha3_512((const uint8_t *)"", 0, out64);
    if (pqc_ct_memcmp(out64, kat_sha3_512, 64) != 0) return -2;

    pqc_shake128(out32, 32, (const uint8_t *)"", 0);
    if (pqc_ct_memcmp(out32, kat_shake128, 32) != 0) return -3;

    pqc_shake256(out32, 32, (const uint8_t *)"", 0);
    if (pqc_ct_memcmp(out32, kat_shake256, 32) != 0) return -4;

    /* Avoid unused helper warnings */
    uint64_t tmp = load64_le(out32);
    store64_le(out32, tmp);
    return 0;
}
