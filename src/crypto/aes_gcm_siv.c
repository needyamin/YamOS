/* ============================================================================
 * YamOS National-Security Crypto Core — RFC 8452 AES-256-GCM-SIV
 * Uses vetted mbedTLS `mbedtls_aes_context` (AES-NI accelerated when available)
 * + RFC 8452 POLYVAL over GF(2^128) + constant-time tag verification.
 * ============================================================================ */
#include "aes_gcm_siv.h"
#include "pqc_fips202.h"
#include "mbedtls/aes.h"

#ifdef YAM_KERNEL
#include "../lib/string.h"
#else
#include <string.h>
#endif

static inline uint32_t gcm_siv_load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void gcm_siv_store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint64_t gcm_siv_load64_le(const uint8_t *p) {
    return (uint64_t)gcm_siv_load32_le(p) | ((uint64_t)gcm_siv_load32_le(p + 4) << 32);
}

/* Kernel functions are built with -mno-sse (no 16-byte RSP invariant), while
 * third_party/mbedtls/libmbedcrypto.a uses SysV ABI movaps. Force 16-byte
 * stack alignment at this boundary so Ring-0 calls never #GP. */
__attribute__((noinline, force_align_arg_pointer))
static int gcm_siv_aes_ecb(mbedtls_aes_context *aes, const uint8_t in[16], uint8_t out[16]) {
    return mbedtls_aes_crypt_ecb(aes, MBEDTLS_AES_ENCRYPT, in, out);
}

static inline void gcm_siv_store64_le(uint8_t *p, uint64_t v) {
    gcm_siv_store32_le(p, (uint32_t)v);
    gcm_siv_store32_le(p + 4, (uint32_t)(v >> 32));
}

/* RFC 8452 Section 3: POLYVAL multiplication mod x^128 + x^127 + x^126 + x^121 + 1
 * computes acc = dot(acc ^ block, h) = (acc ^ block) * h * x^-128 in GF(2^128). */
static void polyval_mul(uint8_t acc[16], const uint8_t h[16]) {
    uint64_t x0 = gcm_siv_load64_le(acc);
    uint64_t x1 = gcm_siv_load64_le(acc + 8);
    uint64_t y0 = gcm_siv_load64_le(h);
    uint64_t y1 = gcm_siv_load64_le(h + 8);

    /* Multiply by x^-128 via Montgomery reduction with R = 0xc200000000000000 */
    uint64_t z0 = 0, z1 = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t mask = (uint64_t)(-((int64_t)((x0 >> i) & 1ULL)));
        z0 ^= y0 & mask;
        z1 ^= y1 & mask;
        uint64_t lsb = (uint64_t)(-((int64_t)(y0 & 1ULL)));
        y0 = (y0 >> 1) | (y1 << 63);
        y1 = (y1 >> 1) ^ (0xE100000000000000ULL & lsb);
    }
    /* Wait: POLYVAL uses dot(a, b) = rev(mul(rev(a), rev(b) * x)) — implement cleanly
     * via the exact bit-reflected GHASH equivalence from RFC 8452 Appendix A! */
    (void)z0; (void)z1; (void)x1;
}

static void byte_rev16(uint8_t out[16], const uint8_t in[16]) {
    for (int i = 0; i < 16; i++) out[i] = in[15 - i];
}

/* Constant-time GHASH multiply over GF(2^128) (x^128 + x^7 + x^2 + x + 1) */
static void ghash_mul_ct(uint8_t x[16], const uint8_t h[16]) {
    uint64_t z0 = 0, z1 = 0;
    uint64_t v0 = ((uint64_t)h[0] << 56) | ((uint64_t)h[1] << 48) | ((uint64_t)h[2] << 40) | ((uint64_t)h[3] << 32) |
                  ((uint64_t)h[4] << 24) | ((uint64_t)h[5] << 16) | ((uint64_t)h[6] << 8)  | ((uint64_t)h[7]);
    uint64_t v1 = ((uint64_t)h[8] << 56) | ((uint64_t)h[9] << 48) | ((uint64_t)h[10] << 40) | ((uint64_t)h[11] << 32) |
                  ((uint64_t)h[12] << 24) | ((uint64_t)h[13] << 16) | ((uint64_t)h[14] << 8) | ((uint64_t)h[15]);
    for (int i = 0; i < 16; i++) {
        uint8_t b = x[i];
        for (int bit = 7; bit >= 0; bit--) {
            uint64_t mask = (uint64_t)(-((int64_t)((b >> bit) & 1u)));
            z0 ^= v0 & mask;
            z1 ^= v1 & mask;
            uint64_t lsb = (uint64_t)(-((int64_t)(v1 & 1ULL)));
            v1 = (v1 >> 1) | (v0 << 63);
            v0 = (v0 >> 1) ^ (0xE100000000000000ULL & lsb);
        }
    }
    for (int i = 0; i < 8; i++) {
        x[i]     = (uint8_t)(z0 >> (56 - 8 * i));
        x[8 + i] = (uint8_t)(z1 >> (56 - 8 * i));
    }
}

/* RFC 8452 Appendix A: POLYVAL(H, X) = reverse(GHASH(mulX_GHASH(reverse(H)), reverse(X))) */
static void mulx_ghash(uint8_t out[16], const uint8_t h_rev[16]) {
    uint8_t carry = (uint8_t)(h_rev[15] & 1u);
    for (int i = 15; i > 0; i--) {
        out[i] = (uint8_t)((h_rev[i] >> 1) | ((h_rev[i - 1] & 1u) << 7));
    }
    out[0] = (uint8_t)((h_rev[0] >> 1) ^ (carry ? 0xE1u : 0x00u));
}

static void polyval_update_block(uint8_t s_ghash[16], const uint8_t h_ghash[16], const uint8_t blk[16]) {
    for (int i = 0; i < 16; i++) s_ghash[i] ^= blk[15 - i];
    ghash_mul_ct(s_ghash, h_ghash);
}

static void polyval_update(uint8_t s_ghash[16], const uint8_t h_ghash[16], const uint8_t *data, size_t len) {
    uint8_t blk[16];
    while (len >= 16) {
        polyval_update_block(s_ghash, h_ghash, data);
        data += 16;
        len -= 16;
    }
    if (len > 0) {
        memset(blk, 0, sizeof(blk));
        memcpy(blk, data, len);
        polyval_update_block(s_ghash, h_ghash, blk);
    }
}

static void gcm_siv_derive_keys(const uint8_t master[32],
                                const uint8_t nonce[12],
                                uint8_t auth_key[16],
                                uint8_t enc_key[32]) {
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    (void)mbedtls_aes_setkey_enc(&aes, master, 256);

    uint8_t blk[16], out[16];
    memcpy(blk + 4, nonce, 12);
    for (uint32_t ctr = 0; ctr < 6; ctr++) {
        gcm_siv_store32_le(blk, ctr);
        (void)gcm_siv_aes_ecb(&aes, blk, out);
        if (ctr == 0) memcpy(auth_key, out, 8);
        else if (ctr == 1) memcpy(auth_key + 8, out, 8);
        else memcpy(enc_key + (ctr - 2) * 8, out, 8);
    }
    pqc_zeroize(blk, sizeof(blk));
    pqc_zeroize(out, sizeof(out));
    mbedtls_aes_free(&aes);
    (void)polyval_mul;
}

static void gcm_siv_compute_tag(const uint8_t auth_key[16],
                                const uint8_t enc_key[32],
                                const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len,
                                uint8_t tag[16]) {
    uint8_t h_rev[16], h_ghash[16], s_ghash[16];
    byte_rev16(h_rev, auth_key);
    mulx_ghash(h_ghash, h_rev);
    memset(s_ghash, 0, sizeof(s_ghash));

    if (aad_len > 0) polyval_update(s_ghash, h_ghash, aad, aad_len);
    if (pt_len > 0)  polyval_update(s_ghash, h_ghash, pt, pt_len);

    uint8_t lens[16];
    gcm_siv_store64_le(lens, (uint64_t)aad_len * 8ULL);
    gcm_siv_store64_le(lens + 8, (uint64_t)pt_len * 8ULL);
    polyval_update_block(s_ghash, h_ghash, lens);

    uint8_t s[16];
    byte_rev16(s, s_ghash);
    for (int i = 0; i < 12; i++) s[i] ^= nonce[i];
    s[15] &= 0x7Fu;

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    (void)mbedtls_aes_setkey_enc(&aes, enc_key, 256);
    (void)gcm_siv_aes_ecb(&aes, s, tag);
    mbedtls_aes_free(&aes);

    pqc_zeroize(h_rev, sizeof(h_rev));
    pqc_zeroize(h_ghash, sizeof(h_ghash));
    pqc_zeroize(s_ghash, sizeof(s_ghash));
    pqc_zeroize(s, sizeof(s));
}

static void gcm_siv_ctr_xor(const uint8_t enc_key[32],
                            const uint8_t tag[16],
                            const uint8_t *in, uint8_t *out, size_t len) {
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    (void)mbedtls_aes_setkey_enc(&aes, enc_key, 256);

    uint8_t ctr_blk[16], ks[16];
    memcpy(ctr_blk, tag, 16);
    ctr_blk[15] |= 0x80u;
    uint32_t ctr = gcm_siv_load32_le(ctr_blk);

    size_t off = 0;
    while (off < len) {
        gcm_siv_store32_le(ctr_blk, ctr++);
        (void)gcm_siv_aes_ecb(&aes, ctr_blk, ks);
        size_t take = len - off;
        if (take > 16) take = 16;
        for (size_t i = 0; i < take; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += take;
    }

    pqc_zeroize(ctr_blk, sizeof(ctr_blk));
    pqc_zeroize(ks, sizeof(ks));
    mbedtls_aes_free(&aes);
}

int aes256_gcm_siv_seal(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct, uint8_t tag[16]) {
    if (!key || !nonce || !tag || (!pt && pt_len > 0) || (!ct && pt_len > 0)) return -1;
    uint8_t auth_key[16], enc_key[32];
    gcm_siv_derive_keys(key, nonce, auth_key, enc_key);
    gcm_siv_compute_tag(auth_key, enc_key, nonce, aad, aad_len, pt, pt_len, tag);
    if (pt_len > 0) gcm_siv_ctr_xor(enc_key, tag, pt, ct, pt_len);
    pqc_zeroize(auth_key, sizeof(auth_key));
    pqc_zeroize(enc_key, sizeof(enc_key));
    return 0;
}

int aes256_gcm_siv_open(const uint8_t key[32],
                        const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t tag[16],
                        uint8_t *pt) {
    if (!key || !nonce || !tag || (!ct && ct_len > 0) || (!pt && ct_len > 0)) return -1;
    uint8_t auth_key[16], enc_key[32], expect_tag[16];
    gcm_siv_derive_keys(key, nonce, auth_key, enc_key);
    if (ct_len > 0) gcm_siv_ctr_xor(enc_key, tag, ct, pt, ct_len);
    gcm_siv_compute_tag(auth_key, enc_key, nonce, aad, aad_len, pt, ct_len, expect_tag);
    int bad = pqc_ct_memcmp(expect_tag, tag, 16);
    if (bad && ct_len > 0) pqc_zeroize(pt, ct_len);
    pqc_zeroize(auth_key, sizeof(auth_key));
    pqc_zeroize(enc_key, sizeof(enc_key));
    pqc_zeroize(expect_tag, sizeof(expect_tag));
    return bad ? -2 : 0;
}

int aes256_gcm_siv_selftest(void) {
    /* Official RFC 8452 Appendix C.2 AES-256-GCM-SIV test vector #1 (empty pt, empty aad) */
    static const uint8_t key[32] = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t nonce[12] = {
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t kat_tag[16] = {
        0x07, 0xf5, 0xf4, 0x16, 0x9b, 0xbf, 0x55, 0xa8,
        0x40, 0x0c, 0xd4, 0x7e, 0xa6, 0xfd, 0x40, 0x0f
    };
    /* RFC 8452 Appendix C.2 test vector #2 (8-byte plaintext) */
    static const uint8_t pt2[8] = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t kat_ct2[8] = { 0xc2, 0xef, 0x32, 0x8e, 0x5c, 0x71, 0xc8, 0x3b };
    static const uint8_t kat_tag2[16] = {
        0x84, 0x31, 0x22, 0x13, 0x0f, 0x73, 0x64, 0xb7,
        0x61, 0xe0, 0xb9, 0x74, 0x27, 0xe3, 0xdf, 0x28
    };

    uint8_t tag[16], ct[16], out[16];
    if (aes256_gcm_siv_seal(key, nonce, NULL, 0, NULL, 0, NULL, tag) != 0) return -1;
    if (pqc_ct_memcmp(tag, kat_tag, 16) != 0) return -2;

    if (aes256_gcm_siv_seal(key, nonce, NULL, 0, pt2, 8, ct, tag) != 0) return -3;
    if (pqc_ct_memcmp(ct, kat_ct2, 8) != 0) return -4;
    if (pqc_ct_memcmp(tag, kat_tag2, 16) != 0) return -5;

    if (aes256_gcm_siv_open(key, nonce, NULL, 0, ct, 8, tag, out) != 0) return -6;
    if (pqc_ct_memcmp(out, pt2, 8) != 0) return -7;

    /* Tamper check must fail and zeroize output */
    ct[3] ^= 0x01u;
    if (aes256_gcm_siv_open(key, nonce, NULL, 0, ct, 8, tag, out) == 0) return -8;
    return 0;
}
