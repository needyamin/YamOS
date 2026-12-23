/* ============================================================================
 * YamKernel — BLAKE2s (RFC 7693, pure integer, no FPU)
 * ============================================================================ */
#include "blake2s.h"
#include "../lib/string.h"

static const u32 b2s_iv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const u8 b2s_sigma[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

static inline u32 rotr32(u32 x, int n) {
    return (x >> n) | (x << (32 - n));
}

static inline u32 load32_le(const u8 *p) {
    return ((u32)p[0]) | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void store32_le(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFF); p[1] = (u8)((v >> 8) & 0xFF);
    p[2] = (u8)((v >> 16) & 0xFF); p[3] = (u8)((v >> 24) & 0xFF);
}

#define B2S_G(r, i, a, b, c, d) do {                       \
    a = a + b + m[b2s_sigma[r][2 * (i)]];                   \
    d = rotr32(d ^ a, 16);                                  \
    c = c + d;                                              \
    b = rotr32(b ^ c, 12);                                  \
    a = a + b + m[b2s_sigma[r][2 * (i) + 1]];               \
    d = rotr32(d ^ a, 8);                                   \
    c = c + d;                                              \
    b = rotr32(b ^ c, 7);                                   \
} while (0)

static void b2s_compress(yam_blake2s_ctx_t *ctx, const u8 block[64]) {
    u32 m[16];
    u32 v[16] = {0};
    for (int i = 0; i < 16; i++) m[i] = load32_le(block + i * 4);
    for (int i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = b2s_iv[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    v[14] ^= ctx->f[0];
    v[15] ^= ctx->f[1];

    for (int r = 0; r < 10; r++) {
        B2S_G(r, 0, v[0], v[4], v[8],  v[12]);
        B2S_G(r, 1, v[1], v[5], v[9],  v[13]);
        B2S_G(r, 2, v[2], v[6], v[10], v[14]);
        B2S_G(r, 3, v[3], v[7], v[11], v[15]);
        B2S_G(r, 4, v[0], v[5], v[10], v[15]);
        B2S_G(r, 5, v[1], v[6], v[11], v[12]);
        B2S_G(r, 6, v[2], v[7], v[8],  v[13]);
        B2S_G(r, 7, v[3], v[4], v[9],  v[14]);
    }
    for (int i = 0; i < 8; i++) ctx->h[i] ^= v[i] ^ v[i + 8];
}

void yam_blake2s_init(yam_blake2s_ctx_t *ctx, usize outlen) {
    if (!ctx) return;
    if (outlen == 0 || outlen > 32) outlen = 32;
    memset(ctx, 0, sizeof(*ctx));
    for (int i = 0; i < 8; i++) ctx->h[i] = b2s_iv[i];
    ctx->h[0] ^= 0x01010000u ^ (u32)outlen;
    ctx->outlen = outlen;
}

void yam_blake2s_update(yam_blake2s_ctx_t *ctx, const void *data, usize len) {
    if (!ctx || !data || len == 0) return;
    const u8 *in = (const u8 *)data;
    while (len > 0) {
        if (ctx->buflen == 64) {
            ctx->t[0] += 64;
            if (ctx->t[0] < 64) ctx->t[1]++;
            b2s_compress(ctx, ctx->buf);
            ctx->buflen = 0;
        }
        usize take = 64 - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, in, take);
        ctx->buflen += take;
        in += take;
        len -= take;
    }
}

void yam_blake2s_final(yam_blake2s_ctx_t *ctx, u8 *out) {
    if (!ctx || !out) return;
    ctx->t[0] += (u32)ctx->buflen;
    if (ctx->t[0] < (u32)ctx->buflen) ctx->t[1]++;
    ctx->f[0] = 0xFFFFFFFFu;
    for (usize i = ctx->buflen; i < 64; i++) ctx->buf[i] = 0;
    b2s_compress(ctx, ctx->buf);
    u8 full[32];
    for (int i = 0; i < 8; i++) store32_le(full + i * 4, ctx->h[i]);
    memcpy(out, full, ctx->outlen);
    memset(full, 0, sizeof(full));
    memset(ctx, 0, sizeof(*ctx));
}

void yam_blake2s(const void *data, usize len, u8 out[32]) {
    yam_blake2s_ctx_t ctx;
    yam_blake2s_init(&ctx, 32);
    yam_blake2s_update(&ctx, data, len);
    yam_blake2s_final(&ctx, out);
}

void yam_blake2s_keyed(const u8 *key, usize keylen, const void *data, usize len,
                       u8 out[32]) {
    yam_blake2s_ctx_t ctx;
    yam_blake2s_init(&ctx, 32);
    if (key && keylen > 0) {
        if (keylen > 32) keylen = 32;
        /* init() set param block for outlen=32 with no key; switch to keyed mode:
         * param word = depth<<24 | fanout<<16 | key_length<<8 | digest_length */
        ctx.h[0] ^= ((u32)keylen << 8);
        u8 kb[64];
        memset(kb, 0, sizeof(kb));
        memcpy(kb, key, keylen);
        yam_blake2s_update(&ctx, kb, 64);
        memset(kb, 0, sizeof(kb));
    }
    yam_blake2s_update(&ctx, data, len);
    yam_blake2s_final(&ctx, out);
}

void yam_hmac_blake2s(const u8 *key, usize keylen, const void *data, usize len,
                      u8 out[32]) {
    u8 kblock[64];
    memset(kblock, 0, sizeof(kblock));
    if (key && keylen > 64) {
        yam_blake2s(key, keylen, kblock);
    } else if (key && keylen > 0) {
        memcpy(kblock, key, keylen);
    }
    u8 ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = (u8)(kblock[i] ^ 0x36);
        opad[i] = (u8)(kblock[i] ^ 0x5C);
    }
    yam_blake2s_ctx_t ctx;
    u8 inner[32];
    yam_blake2s_init(&ctx, 32);
    yam_blake2s_update(&ctx, ipad, 64);
    yam_blake2s_update(&ctx, data, len);
    yam_blake2s_final(&ctx, inner);
    yam_blake2s_init(&ctx, 32);
    yam_blake2s_update(&ctx, opad, 64);
    yam_blake2s_update(&ctx, inner, 32);
    yam_blake2s_final(&ctx, out);
    memset(kblock, 0, sizeof(kblock));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
}

int yam_blake2s_selftest(void) {
    /* RFC 7693 Appendix B: BLAKE2s("abc") */
    static const u8 expect_abc[32] = {
        0x50,0x8c,0x5e,0x8c,0x32,0x7c,0x14,0xe2,
        0xe1,0xa7,0x2b,0xa3,0x4e,0xeb,0x45,0x2f,
        0x37,0x45,0x8b,0x20,0x9e,0xd6,0x3a,0x29,
        0x4d,0x99,0x9b,0x4c,0x86,0x67,0x59,0x82
    };
    u8 out[32];
    yam_blake2s("abc", 3, out);
    if (memcmp(out, expect_abc, 32) != 0) return -1;
    /* empty string vector */
    static const u8 expect_empty[32] = {
        0x69,0x21,0x7a,0x30,0x79,0x90,0x80,0x94,
        0xe1,0x11,0x21,0xd0,0x42,0x35,0x4a,0x7c,
        0x1f,0x55,0xb6,0x48,0x2c,0xa1,0xa5,0x1e,
        0x1b,0x25,0x0d,0xfd,0x1e,0xd0,0xee,0xf9
    };
    yam_blake2s("", 0, out);
    if (memcmp(out, expect_empty, 32) != 0) return -2;
    /* keyed BLAKE2s("abc", key="key") per RFC 7693 / test vectors */
    static const u8 expect_keyed[32] = {
        0x3f,0x97,0x23,0x43,0x7b,0x03,0x3b,0xf0,
        0xc1,0xf4,0xdf,0x43,0xca,0xfd,0x07,0x76,
        0x06,0x8c,0xb0,0xa9,0x59,0x12,0xde,0x13,
        0xf3,0xb2,0x95,0x2a,0x3a,0xba,0x76,0x4d
    };
    yam_blake2s_keyed((const u8 *)"key", 3, "abc", 3, out);
    if (memcmp(out, expect_keyed, 32) != 0) return -3;
    return 0;
}
