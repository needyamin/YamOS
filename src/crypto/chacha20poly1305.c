/* ============================================================================
 * YamKernel — ChaCha20-Poly1305 AEAD (RFC 8439, pure integer, no FPU)
 *
 * ChaCha20 follows RFC 8439 §2.3/§2.4 (32-bit words, 20 rounds).
 * Poly1305 follows the 5x26-bit limb construction (donna-style) so all
 * intermediate products fit in u64 with no 128-bit arithmetic or libgcc calls.
 * ============================================================================ */
#include "chacha20poly1305.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"

extern void kpanic(const char *msg);

static inline u32 ld32le(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void st32le(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFF);
    p[1] = (u8)((v >> 8) & 0xFF);
    p[2] = (u8)((v >> 16) & 0xFF);
    p[3] = (u8)((v >> 24) & 0xFF);
}

static inline u32 rotl32(u32 v, u32 c) {
    return (v << c) | (v >> (32u - c));
}

#define QR(a, b, c, d)                                                       \
    do {                                                                     \
        a += b; d ^= a; d = rotl32(d, 16);                                   \
        c += d; b ^= c; b = rotl32(b, 12);                                   \
        a += b; d ^= a; d = rotl32(d, 8);                                    \
        c += d; b ^= c; b = rotl32(b, 7);                                    \
    } while (0)

static void chacha20_block(const u8 key[32], u32 counter,
                           const u8 nonce[12], u8 out[64]) {
    u32 st[16];
    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) st[4 + i] = ld32le(key + i * 4);
    st[12] = counter;
    st[13] = ld32le(nonce + 0);
    st[14] = ld32le(nonce + 4);
    st[15] = ld32le(nonce + 8);

    u32 w[16];
    for (int i = 0; i < 16; i++) w[i] = st[i];
    for (int r = 0; r < 10; r++) {
        QR(w[0], w[4], w[8],  w[12]);
        QR(w[1], w[5], w[9],  w[13]);
        QR(w[2], w[6], w[10], w[14]);
        QR(w[3], w[7], w[11], w[15]);
        QR(w[0], w[5], w[10], w[15]);
        QR(w[1], w[6], w[11], w[12]);
        QR(w[2], w[7], w[8],  w[13]);
        QR(w[3], w[4], w[9],  w[14]);
    }
    for (int i = 0; i < 16; i++) st32le(out + i * 4, w[i] + st[i]);
}

void yam_chacha20_xor(const u8 key[YAM_AEAD_KEY_BYTES], u32 counter,
                      const u8 nonce[YAM_AEAD_NONCE_BYTES],
                      const u8 *in, u8 *out, usize len) {
    u8 blk[64];
    usize off = 0;
    while (off < len) {
        chacha20_block(key, counter, nonce, blk);
        usize take = len - off;
        if (take > 64) take = 64;
        for (usize i = 0; i < take; i++) {
            u8 b = in ? in[off + i] : 0;
            out[off + i] = (u8)(b ^ blk[i]);
        }
        off += take;
        counter++;
    }
}

/* ---- Poly1305 (5x26-bit limbs) ---- */

typedef struct {
    u32 h[5];
    u32 r[5];
    u32 pad[4];
    u8  buf[16];
    usize buflen;
} poly1305_ctx_t;

static void poly1305_blocks(poly1305_ctx_t *ctx, const u8 *m, usize bytes,
                            u32 hibit) {
    u32 h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    u32 h3 = ctx->h[3], h4 = ctx->h[4];
    u32 r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2];
    u32 r3 = ctx->r[3], r4 = ctx->r[4];
    u32 s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;

    while (bytes >= 16) {
        u64 d0, d1, d2, d3, d4;
        u64 c;

        h0 += ld32le(m + 0) & 0x3ffffffu;
        h1 += (ld32le(m + 3) >> 2) & 0x3ffffffu;
        h2 += (ld32le(m + 6) >> 4) & 0x3ffffffu;
        h3 += (ld32le(m + 9) >> 6) & 0x3ffffffu;
        h4 += (ld32le(m + 12) >> 8) | hibit;

        d0 = (u64)h0 * r0 + (u64)h1 * s4 + (u64)h2 * s3 +
             (u64)h3 * s2 + (u64)h4 * s1;
        d1 = (u64)h0 * r1 + (u64)h1 * r0 + (u64)h2 * s4 +
             (u64)h3 * s3 + (u64)h4 * s2;
        d2 = (u64)h0 * r2 + (u64)h1 * r1 + (u64)h2 * r0 +
             (u64)h3 * s4 + (u64)h4 * s3;
        d3 = (u64)h0 * r3 + (u64)h1 * r2 + (u64)h2 * r1 +
             (u64)h3 * r0 + (u64)h4 * s4;
        d4 = (u64)h0 * r4 + (u64)h1 * r3 + (u64)h2 * r2 +
             (u64)h3 * r1 + (u64)h4 * r0;

        c = d0 >> 26; h0 = (u32)d0 & 0x3ffffffu;
        d1 += c; c = d1 >> 26; h1 = (u32)d1 & 0x3ffffffu;
        d2 += c; c = d2 >> 26; h2 = (u32)d2 & 0x3ffffffu;
        d3 += c; c = d3 >> 26; h3 = (u32)d3 & 0x3ffffffu;
        d4 += c; c = d4 >> 26; h4 = (u32)d4 & 0x3ffffffu;
        h0 += (u32)c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += (u32)c;

        m += 16;
        bytes -= 16;
    }

    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2;
    ctx->h[3] = h3; ctx->h[4] = h4;
}

static void poly1305_init(poly1305_ctx_t *ctx, const u8 key[32]) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->r[0] = (ld32le(key + 0)) & 0x3ffffffu;
    ctx->r[1] = (ld32le(key + 3) >> 2) & 0x3ffff03u;
    ctx->r[2] = (ld32le(key + 6) >> 4) & 0x3ffc0ffu;
    ctx->r[3] = (ld32le(key + 9) >> 6) & 0x3f03fffu;
    ctx->r[4] = (ld32le(key + 12) >> 8) & 0x00fffffu;
    ctx->pad[0] = ld32le(key + 16);
    ctx->pad[1] = ld32le(key + 20);
    ctx->pad[2] = ld32le(key + 24);
    ctx->pad[3] = ld32le(key + 28);
}

static void poly1305_update(poly1305_ctx_t *ctx, const u8 *data, usize len) {
    if (ctx->buflen > 0) {
        usize need = 16 - ctx->buflen;
        usize take = len < need ? len : need;
        if (take > 0) {
            memcpy(ctx->buf + ctx->buflen, data, take);
            ctx->buflen += take;
            data += take;
            len -= take;
        }
        if (ctx->buflen == 16) {
            poly1305_blocks(ctx, ctx->buf, 16, 1u << 24);
            ctx->buflen = 0;
        }
    }
    if (len >= 16) {
        usize full = len & ~(usize)15;
        poly1305_blocks(ctx, data, full, 1u << 24);
        data += full;
        len -= full;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

static void poly1305_finish(poly1305_ctx_t *ctx, u8 tag[16]) {
    if (ctx->buflen > 0) {
        ctx->buf[ctx->buflen] = 1;
        for (usize i = ctx->buflen + 1; i < 16; i++) ctx->buf[i] = 0;
        poly1305_blocks(ctx, ctx->buf, 16, 0);
        ctx->buflen = 0;
    }

    u32 h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    u32 h3 = ctx->h[3], h4 = ctx->h[4];
    u32 c;

    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    /* Compute g = h + 5 - 2^130 and select it when h >= p. */
    u32 g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    u32 g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    u32 g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    u32 g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    u32 g4 = h4 + c - (1u << 26);

    u32 mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    /* Truncate each 32-bit limb of h mod 2^128 before adding the pad;
     * the high bits of each shift are carried by the next limb. */
    u64 f0 = (((u64)h0) | ((u64)h1 << 26)) & 0xffffffffULL;
    u64 f1 = (((u64)h1 >> 6) | ((u64)h2 << 20)) & 0xffffffffULL;
    u64 f2 = (((u64)h2 >> 12) | ((u64)h3 << 14)) & 0xffffffffULL;
    u64 f3 = (((u64)h3 >> 18) | ((u64)h4 << 8)) & 0xffffffffULL;
    u64 f;

    f = f0 + (u64)ctx->pad[0]; f0 = (u32)f;
    f = f1 + (u64)ctx->pad[1] + (f >> 32); f1 = (u32)f;
    f = f2 + (u64)ctx->pad[2] + (f >> 32); f2 = (u32)f;
    f = f3 + (u64)ctx->pad[3] + (f >> 32); f3 = (u32)f;

    st32le(tag + 0,  (u32)f0);
    st32le(tag + 4,  (u32)f1);
    st32le(tag + 8,  (u32)f2);
    st32le(tag + 12, (u32)f3);
}

void yam_poly1305_mac(const u8 key[32], const u8 *msg, usize len, u8 tag[16]) {
    poly1305_ctx_t ctx;
    poly1305_init(&ctx, key);
    if (len > 0) poly1305_update(&ctx, msg, len);
    poly1305_finish(&ctx, tag);
}

static void aead_compute_tag(const u8 key[32], const u8 nonce[12],
                             const u8 *aad, usize aad_len,
                             const u8 *ct, usize ct_len, u8 tag[16]) {
    u8 poly_key[64];
    chacha20_block(key, 0, nonce, poly_key);
    poly1305_ctx_t pctx;
    poly1305_init(&pctx, poly_key);
    if (aad_len > 0) poly1305_update(&pctx, aad, aad_len);
    if ((aad_len & 15u) != 0) {
        static const u8 zeros[16] = {0};
        poly1305_update(&pctx, zeros, 16 - (aad_len & 15u));
    }
    if (ct_len > 0) poly1305_update(&pctx, ct, ct_len);
    if ((ct_len & 15u) != 0) {
        static const u8 zeros[16] = {0};
        poly1305_update(&pctx, zeros, 16 - (ct_len & 15u));
    }
    u8 lens[16];
    for (int i = 0; i < 8; i++) {
        lens[i]     = (u8)(((u64)aad_len >> (i * 8)) & 0xFF);
        lens[8 + i] = (u8)(((u64)ct_len >> (i * 8)) & 0xFF);
    }
    poly1305_update(&pctx, lens, 16);
    poly1305_finish(&pctx, tag);
}

void yam_aead_seal(const u8 key[YAM_AEAD_KEY_BYTES],
                   const u8 nonce[YAM_AEAD_NONCE_BYTES],
                   const u8 *aad, usize aad_len,
                   const u8 *pt, usize pt_len,
                   u8 *ct, u8 tag[YAM_AEAD_TAG_BYTES]) {
    if (pt_len > 0) yam_chacha20_xor(key, 1, nonce, pt, ct, pt_len);
    aead_compute_tag(key, nonce, aad, aad_len, ct, pt_len, tag);
}

int yam_aead_open(const u8 key[YAM_AEAD_KEY_BYTES],
                  const u8 nonce[YAM_AEAD_NONCE_BYTES],
                  const u8 *aad, usize aad_len,
                  const u8 *ct, usize ct_len,
                  const u8 tag[YAM_AEAD_TAG_BYTES],
                  u8 *pt) {
    u8 expect[YAM_AEAD_TAG_BYTES];
    aead_compute_tag(key, nonce, aad, aad_len, ct, ct_len, expect);
    u32 diff = 0;
    for (u32 i = 0; i < YAM_AEAD_TAG_BYTES; i++) diff |= (u32)(expect[i] ^ tag[i]);
    if (diff != 0) return -1;
    if (ct_len > 0) yam_chacha20_xor(key, 1, nonce, ct, pt, ct_len);
    return 0;
}

/* RFC 8439 §2.8.2 AEAD test vector */
void yam_chacha20poly1305_self_test(void) {
    static const u8 key[32] = {
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
        0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
        0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
    };
    static const u8 nonce[12] = {
        0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
    };
    static const u8 aad[12] = {
        0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
    };
    static const char pt[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you only "
        "one tip for the future, sunscreen would be it.";
    static const u8 expect_ct[114] = {
        0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb,0x7b,0x86,0xaf,0xbc,0x53,0xef,0x7e,0xc2,
        0xa4,0xad,0xed,0x51,0x29,0x6e,0x08,0xfe,0xa9,0xe2,0xb5,0xa7,0x36,0xee,0x62,0xd6,
        0x3d,0xbe,0xa4,0x5e,0x8c,0xa9,0x67,0x12,0x82,0xfa,0xfb,0x69,0xda,0x92,0x72,0x8b,
        0x1a,0x71,0xde,0x0a,0x9e,0x06,0x0b,0x29,0x05,0xd6,0xa5,0xb6,0x7e,0xcd,0x3b,0x36,
        0x92,0xdd,0xbd,0x7f,0x2d,0x77,0x8b,0x8c,0x98,0x03,0xae,0xe3,0x28,0x09,0x1b,0x58,
        0xfa,0xb3,0x24,0xe4,0xfa,0xd6,0x75,0x94,0x55,0x85,0x80,0x8b,0x48,0x31,0xd7,0xbc,
        0x3f,0xf4,0xde,0xf0,0x8e,0x4b,0x7a,0x9d,0xe5,0x76,0xd2,0x65,0x86,0xce,0xc6,0x4b,
        0x61,0x16
    };
    static const u8 expect_tag[16] = {
        0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91
    };

    usize pt_len = sizeof(pt) - 1;
    u8 ct[128];
    u8 tag[16];
    yam_aead_seal(key, nonce, aad, sizeof(aad), (const u8 *)pt, pt_len, ct, tag);

    if (memcmp(ct, expect_ct, pt_len) != 0 || memcmp(tag, expect_tag, 16) != 0) {
        kpanic("[CRYPTO] ChaCha20-Poly1305 RFC 8439 test vector failed");
    }

    u8 out[128];
    if (yam_aead_open(key, nonce, aad, sizeof(aad), ct, pt_len, tag, out) != 0 ||
        memcmp(out, pt, pt_len) != 0) {
        kpanic("[CRYPTO] ChaCha20-Poly1305 decrypt round-trip failed");
    }

    tag[0] ^= 0x01;
    if (yam_aead_open(key, nonce, aad, sizeof(aad), ct, pt_len, tag, out) == 0) {
        kpanic("[CRYPTO] ChaCha20-Poly1305 accepted tampered tag");
    }

    kprintf_color(0xFF00FF88,
                  "[CRYPTO] ChaCha20-Poly1305 RFC 8439 self-test: PASS (seal/open/tamper)\n");
}
