/* ============================================================================
 * YamOS National-Security Crypto Core — NIST FIPS 203 ML-KEM-768
 * Exact reference-faithful integer NTT/INTT, Montgomery reduction (q=3329),
 * SampleNTT, SamplePolyCBD_2, Compress/Decompress, ByteEncode/Decode,
 * FO transform with constant-time implicit rejection.
 * Low stack usage (< 4 KiB per frame; scratch allocated & zeroized).
 * ============================================================================ */
#include "ml_kem768.h"
#include "pqc_fips202.h"
#include "x25519.h"

#ifdef YAM_KERNEL
#include "../lib/string.h"
#include "../mem/heap.h"
static void *kem_alloc(size_t n) { return kmalloc(n); }
static void  kem_free(void *p)    { kfree(p); }
#else
#include <stdlib.h>
#include <string.h>
static void *kem_alloc(size_t n) { return malloc(n); }
static void  kem_free(void *p)    { free(p); }
#endif

#define KYBER_Q     3329
#define KYBER_QINV  (-3327) /* q^-1 mod 2^16 */
#define KYBER_K     3
#define KYBER_N     256

typedef struct {
    int16_t c[KYBER_N];
} kem_poly_t;

/* Exact FIPS 203 Montgomery-domain NTT twiddle factors (zeta^BitRev7(i) * 2^16 mod 3329) */
static const int16_t g_kem_zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

static inline int16_t montgomery_reduce(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * KYBER_QINV);
    t = (int16_t)((a - (int32_t)t * KYBER_Q) >> 16);
    return t;
}

static inline int16_t barrett_reduce(int16_t a) {
    const int16_t v = (int16_t)(((1 << 26) + KYBER_Q / 2) / KYBER_Q);
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    t = (int16_t)(t * KYBER_Q);
    return (int16_t)(a - t);
}

static inline int16_t fqmul(int16_t a, int16_t b) {
    return montgomery_reduce((int32_t)a * b);
}

static inline int16_t csubq(int16_t a) {
    a = (int16_t)(a - KYBER_Q);
    a = (int16_t)(a + ((a >> 15) & KYBER_Q));
    return a;
}

static inline uint32_t load24_le(const uint8_t *x) {
    return (uint32_t)x[0] | ((uint32_t)x[1] << 8) | ((uint32_t)x[2] << 16);
}

static inline uint32_t load32_le(const uint8_t *x) {
    return (uint32_t)x[0] | ((uint32_t)x[1] << 8) |
           ((uint32_t)x[2] << 16) | ((uint32_t)x[3] << 24);
}

static void poly_reduce(kem_poly_t *r) {
    for (int i = 0; i < KYBER_N; i++) r->c[i] = barrett_reduce(r->c[i]);
}

static void poly_add(kem_poly_t *r, const kem_poly_t *a, const kem_poly_t *b) {
    for (int i = 0; i < KYBER_N; i++) r->c[i] = (int16_t)(a->c[i] + b->c[i]);
}

static void poly_sub(kem_poly_t *r, const kem_poly_t *a, const kem_poly_t *b) {
    for (int i = 0; i < KYBER_N; i++) r->c[i] = (int16_t)(a->c[i] - b->c[i]);
}

static void kem_ntt(int16_t r[KYBER_N]) {
    unsigned int k = 1;
    for (unsigned int len = 128; len >= 2; len >>= 1) {
        for (unsigned int start = 0; start < 256; start = start + 2 * len) {
            int16_t zeta = g_kem_zetas[k++];
            for (unsigned int j = start; j < start + len; j++) {
                int16_t t = fqmul(zeta, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j] = (int16_t)(r[j] + t);
            }
        }
    }
}

static void kem_invntt(int16_t r[KYBER_N]) {
    const int16_t f = 1441; /* mont^2 / 128 */
    unsigned int k = 127;
    for (unsigned int len = 2; len <= 128; len <<= 1) {
        for (unsigned int start = 0; start < 256; start = start + 2 * len) {
            int16_t zeta = g_kem_zetas[k--];
            for (unsigned int j = start; j < start + len; j++) {
                int16_t t = r[j];
                r[j] = barrett_reduce((int16_t)(t + r[j + len]));
                r[j + len] = (int16_t)(r[j + len] - t);
                r[j + len] = fqmul(zeta, r[j + len]);
            }
        }
    }
    for (unsigned int j = 0; j < 256; j++) r[j] = fqmul(r[j], f);
}

static void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0] = fqmul(a[1], b[1]);
    r[0] = fqmul(r[0], zeta);
    r[0] = (int16_t)(r[0] + fqmul(a[0], b[0]));
    r[1] = fqmul(a[0], b[1]);
    r[1] = (int16_t)(r[1] + fqmul(a[1], b[0]));
}

static void poly_basemul_mont(kem_poly_t *r, const kem_poly_t *a, const kem_poly_t *b) {
    for (unsigned int i = 0; i < KYBER_N / 4; i++) {
        basemul(&r->c[4 * i],     &a->c[4 * i],     &b->c[4 * i],     g_kem_zetas[64 + i]);
        basemul(&r->c[4 * i + 2], &a->c[4 * i + 2], &b->c[4 * i + 2], (int16_t)(-g_kem_zetas[64 + i]));
    }
}

static void poly_tomont(kem_poly_t *r) {
    const int16_t f = (int16_t)((1ULL << 32) % KYBER_Q); /* 1353 */
    for (int i = 0; i < KYBER_N; i++) r->c[i] = montgomery_reduce((int32_t)r->c[i] * f);
}

static void sample_ntt_matrix_elem(kem_poly_t *out, const uint8_t rho[32], uint8_t i, uint8_t j) {
    uint8_t in[34];
    memcpy(in, rho, 32);
    in[32] = j;
    in[33] = i;

    pqc_keccak_ctx_t ctx;
    pqc_shake128_init(&ctx);
    pqc_shake128_absorb(&ctx, in, 34);
    pqc_shake128_finalize(&ctx);

    uint8_t buf[168];
    unsigned int ctr = 0;
    while (ctr < KYBER_N) {
        pqc_shake128_squeeze(&ctx, buf, sizeof(buf));
        for (unsigned int pos = 0; pos + 3 <= sizeof(buf) && ctr < KYBER_N; pos += 3) {
            uint16_t d1 = (uint16_t)(((buf[pos + 0] >> 0) | ((uint16_t)buf[pos + 1] << 8)) & 0x0FFFu);
            uint16_t d2 = (uint16_t)(((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4)) & 0x0FFFu);
            if (d1 < KYBER_Q) out->c[ctr++] = (int16_t)d1;
            if (ctr < KYBER_N && d2 < KYBER_Q) out->c[ctr++] = (int16_t)d2;
        }
    }
    pqc_zeroize(&ctx, sizeof(ctx));
}

static void poly_cbd2(kem_poly_t *r, const uint8_t seed[32], uint8_t nonce) {
    uint8_t in[33];
    uint8_t buf[128];
    memcpy(in, seed, 32);
    in[32] = nonce;
    pqc_shake256(buf, sizeof(buf), in, sizeof(in));
    for (int i = 0; i < KYBER_N / 8; i++) {
        uint32_t t = load32_le(buf + 4 * i);
        uint32_t d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (int j = 0; j < 8; j++) {
            int16_t a = (int16_t)((d >> (4 * j + 0)) & 0x3u);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3u);
            r->c[8 * i + j] = (int16_t)(a - b);
        }
    }
    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(in, sizeof(in));
}

static void poly_tobytes12(uint8_t r[384], const kem_poly_t *a) {
    for (int i = 0; i < KYBER_N / 2; i++) {
        int16_t t0 = barrett_reduce(a->c[2 * i]);
        int16_t t1 = barrett_reduce(a->c[2 * i + 1]);
        if (t0 < 0) t0 = (int16_t)(t0 + KYBER_Q);
        if (t1 < 0) t1 = (int16_t)(t1 + KYBER_Q);
        r[3 * i + 0] = (uint8_t)(t0 >> 0);
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

static void poly_frombytes12(kem_poly_t *r, const uint8_t a[384]) {
    for (int i = 0; i < KYBER_N / 2; i++) {
        r->c[2 * i + 0] = (int16_t)(((uint16_t)a[3 * i + 0] | ((uint16_t)a[3 * i + 1] << 8)) & 0x0FFFu);
        r->c[2 * i + 1] = (int16_t)(((uint16_t)a[3 * i + 1] >> 4 | ((uint16_t)a[3 * i + 2] << 4)) & 0x0FFFu);
    }
}

static void poly_frommsg(kem_poly_t *r, const uint8_t msg[32]) {
    for (int i = 0; i < KYBER_N / 8; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t mask = (int16_t)(-((int16_t)((msg[i] >> j) & 1u)));
            r->c[8 * i + j] = (int16_t)(mask & ((KYBER_Q + 1) / 2));
        }
    }
}

static void poly_tomsg(uint8_t msg[32], const kem_poly_t *a) {
    for (int i = 0; i < KYBER_N / 8; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            int16_t u = barrett_reduce(a->c[8 * i + j]);
            if (u < 0) u = (int16_t)(u + KYBER_Q);
            uint32_t t = (uint32_t)u;
            t = (((t << 1) + KYBER_Q / 2) / KYBER_Q) & 1u;
            msg[i] |= (uint8_t)(t << j);
        }
    }
}

static void poly_compress4(uint8_t r[128], const kem_poly_t *a) {
    uint8_t t[8];
    for (int i = 0; i < KYBER_N / 8; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t u = barrett_reduce(a->c[8 * i + j]);
            if (u < 0) u = (int16_t)(u + KYBER_Q);
            uint32_t d = (uint32_t)u;
            d = ((d << 4) + KYBER_Q / 2) / KYBER_Q;
            t[j] = (uint8_t)(d & 0x0Fu);
        }
        r[4 * i + 0] = (uint8_t)(t[0] | (t[1] << 4));
        r[4 * i + 1] = (uint8_t)(t[2] | (t[3] << 4));
        r[4 * i + 2] = (uint8_t)(t[4] | (t[5] << 4));
        r[4 * i + 3] = (uint8_t)(t[6] | (t[7] << 4));
    }
}

static void poly_decompress4(kem_poly_t *r, const uint8_t a[128]) {
    for (int i = 0; i < KYBER_N / 2; i++) {
        r->c[2 * i + 0] = (int16_t)((((uint32_t)(a[i] & 0x0Fu) * KYBER_Q) + 8u) >> 4);
        r->c[2 * i + 1] = (int16_t)((((uint32_t)(a[i] >> 4)    * KYBER_Q) + 8u) >> 4);
    }
}

static void poly_compress10(uint8_t r[320], const kem_poly_t *a) {
    uint16_t t[4];
    for (int i = 0; i < KYBER_N / 4; i++) {
        for (int j = 0; j < 4; j++) {
            int16_t u = barrett_reduce(a->c[4 * i + j]);
            if (u < 0) u = (int16_t)(u + KYBER_Q);
            uint64_t d = (uint64_t)(uint32_t)u;
            d = ((d << 10) + (KYBER_Q / 2)) / KYBER_Q;
            t[j] = (uint16_t)(d & 0x3FFu);
        }
        r[5 * i + 0] = (uint8_t)(t[0] >> 0);
        r[5 * i + 1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
        r[5 * i + 2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
        r[5 * i + 3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
        r[5 * i + 4] = (uint8_t)(t[3] >> 2);
    }
}

static void poly_decompress10(kem_poly_t *r, const uint8_t a[320]) {
    for (int i = 0; i < KYBER_N / 4; i++) {
        uint16_t t[4];
        t[0] = (uint16_t)(((uint16_t)a[5 * i + 0] >> 0) | ((uint16_t)a[5 * i + 1] << 8));
        t[1] = (uint16_t)(((uint16_t)a[5 * i + 1] >> 2) | ((uint16_t)a[5 * i + 2] << 6));
        t[2] = (uint16_t)(((uint16_t)a[5 * i + 2] >> 4) | ((uint16_t)a[5 * i + 3] << 4));
        t[3] = (uint16_t)(((uint16_t)a[5 * i + 3] >> 6) | ((uint16_t)a[5 * i + 4] << 2));
        for (int j = 0; j < 4; j++) {
            r->c[4 * i + j] = (int16_t)((((uint32_t)(t[j] & 0x3FFu) * KYBER_Q) + 512u) >> 10);
        }
    }
}

/* Scratch struct keeps all large polynomials off the kernel stack */
typedef struct {
    kem_poly_t s[KYBER_K];
    kem_poly_t e[KYBER_K];
    kem_poly_t t[KYBER_K];
    kem_poly_t a_ij;
    kem_poly_t acc;
    kem_poly_t prod;
    kem_poly_t v;
} kem_scratch_t;

static int indcpa_keypair(const uint8_t d[32],
                          uint8_t pk[MLKEM768_EK_BYTES],
                          uint8_t sk[1152]) {
    kem_scratch_t *ws = (kem_scratch_t *)kem_alloc(sizeof(*ws));
    if (!ws) return -1;
    memset(ws, 0, sizeof(*ws));

    uint8_t buf[64];
    uint8_t din[33];
    memcpy(din, d, 32);
    din[32] = KYBER_K;
    pqc_sha3_512(din, 33, buf);
    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + 32;

    uint8_t nonce = 0;
    for (int i = 0; i < KYBER_K; i++) {
        poly_cbd2(&ws->s[i], sigma, nonce++);
        kem_ntt(ws->s[i].c);
        poly_reduce(&ws->s[i]);
    }
    for (int i = 0; i < KYBER_K; i++) {
        poly_cbd2(&ws->e[i], sigma, nonce++);
        kem_ntt(ws->e[i].c);
        poly_reduce(&ws->e[i]);
    }

    /* FIPS 203 K-PKE.KeyGen: reduce acc before tomont to stay well inside int16 */
    for (uint8_t i = 0; i < KYBER_K; i++) {
        memset(&ws->acc, 0, sizeof(ws->acc));
        for (uint8_t j = 0; j < KYBER_K; j++) {
            sample_ntt_matrix_elem(&ws->a_ij, rho, i, j);
            poly_basemul_mont(&ws->prod, &ws->a_ij, &ws->s[j]);
            poly_add(&ws->acc, &ws->acc, &ws->prod);
        }
        poly_tomont(&ws->acc);
        poly_add(&ws->t[i], &ws->acc, &ws->e[i]);
        poly_reduce(&ws->t[i]);
        poly_tobytes12(pk + i * 384, &ws->t[i]);
        poly_tobytes12(sk + i * 384, &ws->s[i]);
    }
    memcpy(pk + KYBER_K * 384, rho, 32);

    pqc_zeroize(din, sizeof(din));
    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(ws, sizeof(*ws));
    kem_free(ws);
    return 0;
}

static int indcpa_enc(uint8_t c[MLKEM768_CT_BYTES],
                      const uint8_t m[32],
                      const uint8_t pk[MLKEM768_EK_BYTES],
                      const uint8_t coins[32]) {
    kem_scratch_t *ws = (kem_scratch_t *)kem_alloc(sizeof(*ws));
    if (!ws) return -1;
    memset(ws, 0, sizeof(*ws));

    const uint8_t *rho = pk + KYBER_K * 384;
    for (int i = 0; i < KYBER_K; i++) poly_frombytes12(&ws->t[i], pk + i * 384);

    uint8_t nonce = 0;
    for (int i = 0; i < KYBER_K; i++) {
        poly_cbd2(&ws->s[i], coins, nonce++);
        kem_ntt(ws->s[i].c);
        poly_reduce(&ws->s[i]);
    }
    for (int i = 0; i < KYBER_K; i++) {
        poly_cbd2(&ws->e[i], coins, nonce++);
    }
    kem_poly_t epp;
    poly_cbd2(&epp, coins, nonce++);

    /* u = INTT(A^T * r) + e1 */
    for (uint8_t i = 0; i < KYBER_K; i++) {
        memset(&ws->acc, 0, sizeof(ws->acc));
        for (uint8_t j = 0; j < KYBER_K; j++) {
            sample_ntt_matrix_elem(&ws->a_ij, rho, j, i); /* A^T[i][j] = A[j][i] */
            poly_basemul_mont(&ws->prod, &ws->a_ij, &ws->s[j]);
            poly_add(&ws->acc, &ws->acc, &ws->prod);
        }
        kem_invntt(ws->acc.c);
        poly_add(&ws->acc, &ws->acc, &ws->e[i]);
        poly_reduce(&ws->acc);
        poly_compress10(c + i * 320, &ws->acc);
    }

    /* v = INTT(t^T * r) + e2 + Decompress(m) */
    memset(&ws->v, 0, sizeof(ws->v));
    for (int i = 0; i < KYBER_K; i++) {
        poly_basemul_mont(&ws->prod, &ws->t[i], &ws->s[i]);
        poly_add(&ws->v, &ws->v, &ws->prod);
    }
    kem_invntt(ws->v.c);
    poly_add(&ws->v, &ws->v, &epp);
    poly_frommsg(&ws->acc, m);
    poly_add(&ws->v, &ws->v, &ws->acc);
    poly_reduce(&ws->v);
    poly_compress4(c + KYBER_K * 320, &ws->v);

    pqc_zeroize(&epp, sizeof(epp));
    pqc_zeroize(ws, sizeof(*ws));
    kem_free(ws);
    return 0;
}

static int indcpa_dec(uint8_t m[32],
                      const uint8_t c[MLKEM768_CT_BYTES],
                      const uint8_t sk[1152]) {
    kem_scratch_t *ws = (kem_scratch_t *)kem_alloc(sizeof(*ws));
    if (!ws) return -1;
    memset(ws, 0, sizeof(*ws));

    for (int i = 0; i < KYBER_K; i++) {
        poly_decompress10(&ws->e[i], c + i * 320);
        kem_ntt(ws->e[i].c);
        poly_frombytes12(&ws->s[i], sk + i * 384);
    }
    poly_decompress4(&ws->v, c + KYBER_K * 320);

    memset(&ws->acc, 0, sizeof(ws->acc));
    for (int i = 0; i < KYBER_K; i++) {
        poly_basemul_mont(&ws->prod, &ws->s[i], &ws->e[i]);
        poly_add(&ws->acc, &ws->acc, &ws->prod);
    }
    kem_invntt(ws->acc.c);
    poly_sub(&ws->v, &ws->v, &ws->acc);
    poly_reduce(&ws->v);
    poly_tomsg(m, &ws->v);

    pqc_zeroize(ws, sizeof(*ws));
    kem_free(ws);
    return 0;
}

int mlkem768_keygen(const uint8_t seed[64],
                    uint8_t ek[MLKEM768_EK_BYTES],
                    uint8_t dk[MLKEM768_DK_BYTES]) {
    if (!seed || !ek || !dk) return -1;
    if (indcpa_keypair(seed, ek, dk) != 0) return -1;
    memcpy(dk + 1152, ek, MLKEM768_EK_BYTES);
    pqc_sha3_256(ek, MLKEM768_EK_BYTES, dk + 1152 + MLKEM768_EK_BYTES);
    memcpy(dk + 1152 + MLKEM768_EK_BYTES + 32, seed + 32, 32);
    return 0;
}

int mlkem768_encaps(const uint8_t ek[MLKEM768_EK_BYTES],
                    const uint8_t m[32],
                    uint8_t ct[MLKEM768_CT_BYTES],
                    uint8_t ss[MLKEM768_SS_BYTES]) {
    if (!ek || !m || !ct || !ss) return -1;
    /* FIPS 203 encapsulation key modulus check: every 12-bit coeff < q */
    for (unsigned int i = 0; i < KYBER_K * 384; i += 3) {
        uint16_t d1 = (uint16_t)(((uint16_t)ek[i] | ((uint16_t)ek[i + 1] << 8)) & 0x0FFFu);
        uint16_t d2 = (uint16_t)(((uint16_t)ek[i + 1] >> 4 | ((uint16_t)ek[i + 2] << 4)) & 0x0FFFu);
        if (d1 >= KYBER_Q || d2 >= KYBER_Q) return -2;
    }

    uint8_t buf[64];
    uint8_t kr[64];
    memcpy(buf, m, 32);
    pqc_sha3_256(ek, MLKEM768_EK_BYTES, buf + 32);
    pqc_sha3_512(buf, 64, kr);

    int rc = indcpa_enc(ct, m, ek, kr + 32);
    memcpy(ss, kr, 32);

    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(kr, sizeof(kr));
    return rc;
}

int mlkem768_decaps(const uint8_t dk[MLKEM768_DK_BYTES],
                    const uint8_t ct[MLKEM768_CT_BYTES],
                    uint8_t ss[MLKEM768_SS_BYTES]) {
    if (!dk || !ct || !ss) return -1;
    const uint8_t *ek = dk + 1152;
    const uint8_t *h  = dk + 1152 + MLKEM768_EK_BYTES;
    const uint8_t *z  = dk + 1152 + MLKEM768_EK_BYTES + 32;

    uint8_t *cmp = (uint8_t *)kem_alloc(MLKEM768_CT_BYTES + 32);
    if (!cmp) return -1;

    uint8_t buf[64];
    uint8_t kr[64];
    uint8_t fail_ss[32];

    if (indcpa_dec(buf, ct, dk) != 0) {
        kem_free(cmp);
        return -1;
    }
    memcpy(buf + 32, h, 32);
    pqc_sha3_512(buf, 64, kr);

    int rc = indcpa_enc(cmp, buf, ek, kr + 32);
    int fail = (rc != 0) ? 1 : pqc_ct_memcmp(ct, cmp, MLKEM768_CT_BYTES);

    /* Constant-time implicit rejection: J(z || ct) */
    memcpy(cmp, z, 32);
    memcpy(cmp + 32, ct, MLKEM768_CT_BYTES);
    pqc_shake256(fail_ss, 32, cmp, 32 + MLKEM768_CT_BYTES);

    uint8_t mask = (uint8_t)(-(uint8_t)(fail & 1));
    for (int i = 0; i < 32; i++) {
        ss[i] = (uint8_t)(kr[i] ^ (mask & (kr[i] ^ fail_ss[i])));
    }

    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(kr, sizeof(kr));
    pqc_zeroize(fail_ss, sizeof(fail_ss));
    pqc_zeroize(cmp, MLKEM768_CT_BYTES + 32);
    kem_free(cmp);
    (void)load24_le;
    return 0;
}

void pqc_hybrid_kex_combine(const uint8_t mlkem_ss[32],
                            const uint8_t x25519_ss[32],
                            const uint8_t ct[MLKEM768_CT_BYTES],
                            const uint8_t ek[MLKEM768_EK_BYTES],
                            uint8_t out_ss[32]) {
    pqc_keccak_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    static const uint8_t label[] = "YAM-HYBRID-KEX-v1";
    pqc_shake256_init(&ctx);
    pqc_shake256_absorb(&ctx, label, sizeof(label) - 1u);
    pqc_shake256_absorb(&ctx, mlkem_ss, 32);
    pqc_shake256_absorb(&ctx, x25519_ss, 32);
    pqc_shake256_absorb(&ctx, ct, MLKEM768_CT_BYTES);
    pqc_shake256_absorb(&ctx, ek, MLKEM768_EK_BYTES);
    pqc_shake256_finalize(&ctx);
    pqc_shake256_squeeze(&ctx, out_ss, 32);
    pqc_zeroize(&ctx, sizeof(ctx));
}

int pqc_kex_policy_check(int negotiated_is_hybrid, int pqc_required) {
    if (pqc_required && !negotiated_is_hybrid) return -1;
    return 0;
}

int pqc_hybrid_kex_selftest(void) {
    uint8_t *buf = (uint8_t *)kem_alloc(MLKEM768_EK_BYTES + MLKEM768_DK_BYTES + MLKEM768_CT_BYTES);
    if (!buf) return -1;
    uint8_t *ek = buf;
    uint8_t *dk = buf + MLKEM768_EK_BYTES;
    uint8_t *ct = buf + MLKEM768_EK_BYTES + MLKEM768_DK_BYTES;

    uint8_t seed[64], m[32], ss_e[32], ss_d[32], ss_bad[32];
    for (int i = 0; i < 64; i++) seed[i] = (uint8_t)(0xA5 ^ (i * 13));
    for (int i = 0; i < 32; i++) m[i] = (uint8_t)(0x3C + i * 7);

    int rc = 0;
    if (mlkem768_keygen(seed, ek, dk) != 0) rc = -2;
    else if (mlkem768_encaps(ek, m, ct, ss_e) != 0) rc = -3;
    else if (mlkem768_decaps(dk, ct, ss_d) != 0) rc = -4;
    else if (pqc_ct_memcmp(ss_e, ss_d, 32) != 0) rc = -5;

    if (rc == 0) {
        /* 1-byte ciphertext tamper must yield a different implicit-rejection key */
        ct[17] ^= 0x01u;
        if (mlkem768_decaps(dk, ct, ss_bad) != 0 || pqc_ct_memcmp(ss_e, ss_bad, 32) == 0) {
            rc = -6;
        }
        ct[17] ^= 0x01u;
    }

    if (rc == 0) {
        /* Hybrid X25519 + ML-KEM-768 agreement */
        uint8_t a_priv[32], b_priv[32], a_pub[32], b_pub[32], x_ab[32], x_ba[32];
        uint8_t hyb_a[32], hyb_b[32];
        for (int i = 0; i < 32; i++) {
            a_priv[i] = (uint8_t)(0x11 + i * 3);
            b_priv[i] = (uint8_t)(0x77 + i * 5);
        }
        yam_x25519_base(a_pub, a_priv);
        yam_x25519_base(b_pub, b_priv);
        yam_x25519(x_ab, a_priv, b_pub);
        yam_x25519(x_ba, b_priv, a_pub);
        pqc_hybrid_kex_combine(ss_e, x_ab, ct, ek, hyb_a);
        pqc_hybrid_kex_combine(ss_d, x_ba, ct, ek, hyb_b);
        if (pqc_ct_memcmp(hyb_a, hyb_b, 32) != 0) rc = -7;
        /* Downgrade policy check: classical-only MUST be rejected when PQC required */
        if (pqc_kex_policy_check(0, 1) == 0 || pqc_kex_policy_check(1, 1) != 0) rc = -8;
    }

    pqc_zeroize(buf, MLKEM768_EK_BYTES + MLKEM768_DK_BYTES + MLKEM768_CT_BYTES);
    kem_free(buf);
    return rc;
}
