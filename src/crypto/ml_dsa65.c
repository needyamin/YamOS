/* ============================================================================
 * YamOS National-Security Crypto Core — NIST FIPS 204 ML-DSA-65 (Dilithium3)
 * Pure-integer NTT/INTT (q=8380417), streamed ExpandA, ExpandS, ExpandMask,
 * SampleInBall, Power2Round, Decompose, MakeHint/UseHint, exact FIPS 204
 * bit-packing (pk=1952, sk=4032, sig=3309). Low kernel stack (< 4 KiB).
 * ============================================================================ */
#include "ml_dsa65.h"
#include "pqc_fips202.h"
#include "ed25519.h"

#ifdef YAM_KERNEL
#include "../lib/string.h"
#include "../mem/heap.h"
static void *dsa_alloc(size_t n) { return kmalloc(n); }
static void  dsa_free(void *p)    { kfree(p); }
#else
#include <stdlib.h>
#include <string.h>
static void *dsa_alloc(size_t n) { return malloc(n); }
static void  dsa_free(void *p)    { free(p); }
#endif

#define DSA_N      256
#define DSA_Q      8380417
#define DSA_QINV   58728449 /* q^-1 mod 2^32 */
#define DSA_D      13
#define DSA_K      6
#define DSA_L      5
#define DSA_ETA    4
#define DSA_TAU    49
#define DSA_BETA   196
#define DSA_GAMMA1 (1 << 19)          /* 524288 */
#define DSA_GAMMA2 ((DSA_Q - 1) / 32) /* 261888 */
#define DSA_OMEGA  55
#define DSA_CTILDE 48
#define DSA_SEEDBYTES 32
#define DSA_CRHBYTES  64
#define DSA_TRBYTES   64

#define DSA_POLYT1_PACKED   320u
#define DSA_POLYT0_PACKED   416u
#define DSA_POLYETA_PACKED  128u
#define DSA_POLYZ_PACKED    640u
#define DSA_POLYW1_PACKED   128u

typedef struct {
    int32_t c[DSA_N];
} dsa_poly_t;

/* Exact FIPS 204 / Dilithium Montgomery-domain NTT twiddle factors */
static const int32_t g_dsa_zetas[DSA_N] = {
           0,    25847, -2608894,  -518909,   237124,  -777960,  -876248,   466468,
     1826347,  2353451,  -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
     2725464,  1024112, -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,  4010497,   280005,
     2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
    -3861115, -3043716,  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
    -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
      811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
    -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
     3412210,  -983419,  2147896,  2715295, -2967645, -3693493,  -411027, -2477047,
     -671102, -1228525,   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
    -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
    -3724342,    -8578,  1653064, -3249728,  2389356,  -210977,   759969, -1316856,
      189548, -3553272,  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
     1285669, -1584928,  -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
     2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
      266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
      900702,  1859098,   909542,   819034,   495491, -1613174,   -43260,  -522500,
     -655327, -3122442,  2031748,  3207046, -3556995,  -525098,  -768622, -3595838,
      342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
     2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
    -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
    -1333058,  1237275, -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
    -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
     -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
    -2013608,  2432395,  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
    -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
    -3038916,  3523897,  3866901,   269760,  2213111,  -975884,  1717735,   472078,
     -426683,  1723600, -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
    -2939036, -2235985,  -420899, -2286327,   183443,  -976891,  1612842, -3545687,
     -554416,  3919660,   -48306, -1362209,  3937738,  1400424,  -846154,  1976782
};

static inline int32_t mont_reduce(int64_t a) {
    int32_t t = (int32_t)((int64_t)(int32_t)a * (int64_t)DSA_QINV);
    t = (int32_t)((a - (int64_t)t * (int64_t)DSA_Q) >> 32);
    return t;
}

static inline int32_t reduce32(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    t = a - t * DSA_Q;
    return t;
}

static inline int32_t caddq(int32_t a) {
    a += (a >> 31) & DSA_Q;
    return a;
}

static inline int32_t freeze(int32_t a) {
    return caddq(reduce32(a));
}

static void dsa_ntt(int32_t a[DSA_N]) {
    unsigned int k = 0;
    for (unsigned int len = 128; len > 0; len >>= 1) {
        for (unsigned int start = 0; start < DSA_N; start = start + 2 * len) {
            int32_t zeta = g_dsa_zetas[++k];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = mont_reduce((int64_t)zeta * a[j + len]);
                a[j + len] = a[j] - t;
                a[j] = a[j] + t;
            }
        }
    }
}

static void dsa_invntt_tomont(int32_t a[DSA_N]) {
    const int32_t f = 41978; /* mont^2 / 256 */
    unsigned int k = 256;
    for (unsigned int len = 1; len < DSA_N; len <<= 1) {
        for (unsigned int start = 0; start < DSA_N; start = start + 2 * len) {
            int32_t zeta = -g_dsa_zetas[--k];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = mont_reduce((int64_t)zeta * a[j + len]);
            }
        }
    }
    for (unsigned int j = 0; j < DSA_N; j++) {
        a[j] = mont_reduce((int64_t)f * a[j]);
    }
}

static void dsa_poly_pointwise(dsa_poly_t *c, const dsa_poly_t *a, const dsa_poly_t *b) {
    for (int i = 0; i < DSA_N; i++) {
        c->c[i] = mont_reduce((int64_t)a->c[i] * b->c[i]);
    }
}

static void dsa_poly_add(dsa_poly_t *c, const dsa_poly_t *a, const dsa_poly_t *b) {
    for (int i = 0; i < DSA_N; i++) c->c[i] = a->c[i] + b->c[i];
}

static void dsa_poly_sub(dsa_poly_t *c, const dsa_poly_t *a, const dsa_poly_t *b) {
    for (int i = 0; i < DSA_N; i++) c->c[i] = a->c[i] - b->c[i];
}

static void dsa_poly_reduce(dsa_poly_t *a) {
    for (int i = 0; i < DSA_N; i++) a->c[i] = reduce32(a->c[i]);
}

static void dsa_poly_caddq(dsa_poly_t *a) {
    for (int i = 0; i < DSA_N; i++) a->c[i] = caddq(a->c[i]);
}

static void dsa_poly_shiftl(dsa_poly_t *a) {
    for (int i = 0; i < DSA_N; i++) a->c[i] <<= DSA_D;
}

static int dsa_poly_chknorm(const dsa_poly_t *a, int32_t B) {
    if (B > (DSA_Q - 1) / 8) return 1;
    for (int i = 0; i < DSA_N; i++) {
        int32_t t = a->c[i] >> 31;
        t = a->c[i] - (t & (2 * a->c[i]));
        if (t >= B) return 1;
    }
    return 0;
}

static int32_t power2round(int32_t *a0, int32_t a) {
    int32_t a1 = (a + (1 << (DSA_D - 1)) - 1) >> DSA_D;
    *a0 = a - (a1 << DSA_D);
    return a1;
}

static int32_t decompose(int32_t *a0, int32_t a) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    *a0 = a - a1 * 2 * DSA_GAMMA2;
    *a0 -= (((DSA_Q - 1) / 2 - *a0) >> 31) & DSA_Q;
    return a1;
}

static unsigned int make_hint(int32_t a0, int32_t a1) {
    if (a0 > DSA_GAMMA2 || a0 < -DSA_GAMMA2 || (a0 == -DSA_GAMMA2 && a1 != 0)) {
        return 1u;
    }
    return 0u;
}

static int32_t use_hint(int32_t a, unsigned int hint) {
    int32_t a0 = 0;
    int32_t a1 = decompose(&a0, a);
    if (hint == 0u) return a1;
    if (a0 > 0) return (a1 + 1) & 15;
    return (a1 - 1) & 15;
}

static void expand_a_elem(dsa_poly_t *out, const uint8_t rho[32], uint8_t i, uint8_t j) {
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
    while (ctr < DSA_N) {
        pqc_shake128_squeeze(&ctx, buf, sizeof(buf));
        for (unsigned int pos = 0; pos + 3 <= sizeof(buf) && ctr < DSA_N; pos += 3) {
            uint32_t t = (uint32_t)buf[pos] |
                         ((uint32_t)buf[pos + 1] << 8) |
                         ((uint32_t)(buf[pos + 2] & 0x7Fu) << 16);
            if (t < (uint32_t)DSA_Q) out->c[ctr++] = (int32_t)t;
        }
    }
    pqc_zeroize(&ctx, sizeof(ctx));
}

static void poly_uniform_eta(dsa_poly_t *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t in[66];
    memcpy(in, seed, 64);
    in[64] = (uint8_t)(nonce & 0xFFu);
    in[65] = (uint8_t)(nonce >> 8);

    pqc_keccak_ctx_t ctx;
    pqc_shake256_init(&ctx);
    pqc_shake256_absorb(&ctx, in, 66);
    pqc_shake256_finalize(&ctx);

    uint8_t buf[136];
    unsigned int ctr = 0;
    while (ctr < DSA_N) {
        pqc_shake256_squeeze(&ctx, buf, sizeof(buf));
        for (unsigned int pos = 0; pos < sizeof(buf) && ctr < DSA_N; pos++) {
            uint32_t t0 = buf[pos] & 0x0Fu;
            uint32_t t1 = buf[pos] >> 4;
            if (t0 < 9u) a->c[ctr++] = DSA_ETA - (int32_t)t0;
            if (ctr < DSA_N && t1 < 9u) a->c[ctr++] = DSA_ETA - (int32_t)t1;
        }
    }
    pqc_zeroize(&ctx, sizeof(ctx));
    pqc_zeroize(in, sizeof(in));
}

static void poly_uniform_gamma1(dsa_poly_t *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t in[66];
    memcpy(in, seed, 64);
    in[64] = (uint8_t)(nonce & 0xFFu);
    in[65] = (uint8_t)(nonce >> 8);

    uint8_t buf[DSA_POLYZ_PACKED];
    pqc_shake256(buf, sizeof(buf), in, sizeof(in));
    for (int i = 0; i < DSA_N / 2; i++) {
        uint32_t t0 = (uint32_t)buf[5 * i + 0] |
                      ((uint32_t)buf[5 * i + 1] << 8) |
                      ((uint32_t)buf[5 * i + 2] << 16);
        t0 &= 0xFFFFFu;
        uint32_t t1 = ((uint32_t)buf[5 * i + 2] >> 4) |
                      ((uint32_t)buf[5 * i + 3] << 4) |
                      ((uint32_t)buf[5 * i + 4] << 12);
        t1 &= 0xFFFFFu;
        a->c[2 * i + 0] = DSA_GAMMA1 - (int32_t)t0;
        a->c[2 * i + 1] = DSA_GAMMA1 - (int32_t)t1;
    }
    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(in, sizeof(in));
}

static void poly_challenge(dsa_poly_t *c, const uint8_t ctilde[DSA_CTILDE]) {
    pqc_keccak_ctx_t ctx;
    pqc_shake256_init(&ctx);
    pqc_shake256_absorb(&ctx, ctilde, DSA_CTILDE);
    pqc_shake256_finalize(&ctx);

    uint8_t buf[136];
    pqc_shake256_squeeze(&ctx, buf, sizeof(buf));

    uint64_t signs = 0;
    for (int i = 0; i < 8; i++) signs |= (uint64_t)buf[i] << (8 * i);
    unsigned int pos = 8;

    memset(c->c, 0, sizeof(c->c));
    for (int i = DSA_N - DSA_TAU; i < DSA_N; i++) {
        uint8_t b;
        do {
            if (pos >= sizeof(buf)) {
                pqc_shake256_squeeze(&ctx, buf, sizeof(buf));
                pos = 0;
            }
            b = buf[pos++];
        } while (b > (uint8_t)i);
        c->c[i] = c->c[b];
        c->c[b] = (int32_t)(1 - 2 * (int32_t)(signs & 1u));
        signs >>= 1;
    }
    pqc_zeroize(&ctx, sizeof(ctx));
}

/* ---- FIPS 204 Bit Packing ---- */
static void polyt1_pack(uint8_t r[DSA_POLYT1_PACKED], const dsa_poly_t *a) {
    for (int i = 0; i < DSA_N / 4; i++) {
        r[5 * i + 0] = (uint8_t)(a->c[4 * i + 0] >> 0);
        r[5 * i + 1] = (uint8_t)((a->c[4 * i + 0] >> 8) | (a->c[4 * i + 1] << 2));
        r[5 * i + 2] = (uint8_t)((a->c[4 * i + 1] >> 6) | (a->c[4 * i + 2] << 4));
        r[5 * i + 3] = (uint8_t)((a->c[4 * i + 2] >> 4) | (a->c[4 * i + 3] << 6));
        r[5 * i + 4] = (uint8_t)(a->c[4 * i + 3] >> 2);
    }
}

static void polyt1_unpack(dsa_poly_t *r, const uint8_t a[DSA_POLYT1_PACKED]) {
    for (int i = 0; i < DSA_N / 4; i++) {
        r->c[4 * i + 0] = (int32_t)((((uint32_t)a[5 * i + 0] >> 0) | ((uint32_t)a[5 * i + 1] << 8)) & 0x3FFu);
        r->c[4 * i + 1] = (int32_t)((((uint32_t)a[5 * i + 1] >> 2) | ((uint32_t)a[5 * i + 2] << 6)) & 0x3FFu);
        r->c[4 * i + 2] = (int32_t)((((uint32_t)a[5 * i + 2] >> 4) | ((uint32_t)a[5 * i + 3] << 4)) & 0x3FFu);
        r->c[4 * i + 3] = (int32_t)((((uint32_t)a[5 * i + 3] >> 6) | ((uint32_t)a[5 * i + 4] << 2)) & 0x3FFu);
    }
}

static void polyt0_pack(uint8_t r[DSA_POLYT0_PACKED], const dsa_poly_t *a) {
    uint32_t t[8];
    for (int i = 0; i < DSA_N / 8; i++) {
        for (int j = 0; j < 8; j++) t[j] = (uint32_t)((1 << (DSA_D - 1)) - a->c[8 * i + j]);
        r[13 * i + 0]  = (uint8_t)(t[0]);
        r[13 * i + 1]  = (uint8_t)((t[0] >> 8) | (t[1] << 5));
        r[13 * i + 2]  = (uint8_t)(t[1] >> 3);
        r[13 * i + 3]  = (uint8_t)((t[1] >> 11) | (t[2] << 2));
        r[13 * i + 4]  = (uint8_t)((t[2] >> 6) | (t[3] << 7));
        r[13 * i + 5]  = (uint8_t)(t[3] >> 1);
        r[13 * i + 6]  = (uint8_t)((t[3] >> 9) | (t[4] << 4));
        r[13 * i + 7]  = (uint8_t)(t[4] >> 4);
        r[13 * i + 8]  = (uint8_t)((t[4] >> 12) | (t[5] << 1));
        r[13 * i + 9]  = (uint8_t)((t[5] >> 7) | (t[6] << 6));
        r[13 * i + 10] = (uint8_t)(t[6] >> 2);
        r[13 * i + 11] = (uint8_t)((t[6] >> 10) | (t[7] << 3));
        r[13 * i + 12] = (uint8_t)(t[7] >> 5);
    }
}

static void polyt0_unpack(dsa_poly_t *r, const uint8_t a[DSA_POLYT0_PACKED]) {
    for (int i = 0; i < DSA_N / 8; i++) {
        uint32_t t[8];
        t[0] = ((uint32_t)a[13 * i + 0]) | ((uint32_t)a[13 * i + 1] << 8);
        t[1] = ((uint32_t)a[13 * i + 1] >> 5) | ((uint32_t)a[13 * i + 2] << 3) | ((uint32_t)a[13 * i + 3] << 11);
        t[2] = ((uint32_t)a[13 * i + 3] >> 2) | ((uint32_t)a[13 * i + 4] << 6);
        t[3] = ((uint32_t)a[13 * i + 4] >> 7) | ((uint32_t)a[13 * i + 5] << 1) | ((uint32_t)a[13 * i + 6] << 9);
        t[4] = ((uint32_t)a[13 * i + 6] >> 4) | ((uint32_t)a[13 * i + 7] << 4) | ((uint32_t)a[13 * i + 8] << 12);
        t[5] = ((uint32_t)a[13 * i + 8] >> 1) | ((uint32_t)a[13 * i + 9] << 7);
        t[6] = ((uint32_t)a[13 * i + 9] >> 6) | ((uint32_t)a[13 * i + 10] << 2) | ((uint32_t)a[13 * i + 11] << 10);
        t[7] = ((uint32_t)a[13 * i + 11] >> 3) | ((uint32_t)a[13 * i + 12] << 5);
        for (int j = 0; j < 8; j++) r->c[8 * i + j] = (1 << (DSA_D - 1)) - (int32_t)(t[j] & 0x1FFFu);
    }
}

static void polyeta_pack(uint8_t r[DSA_POLYETA_PACKED], const dsa_poly_t *a) {
    for (int i = 0; i < DSA_N / 2; i++) {
        uint8_t t0 = (uint8_t)(DSA_ETA - a->c[2 * i + 0]);
        uint8_t t1 = (uint8_t)(DSA_ETA - a->c[2 * i + 1]);
        r[i] = (uint8_t)((t0 & 0x0Fu) | ((t1 & 0x0Fu) << 4));
    }
}

static void polyeta_unpack(dsa_poly_t *r, const uint8_t a[DSA_POLYETA_PACKED]) {
    for (int i = 0; i < DSA_N / 2; i++) {
        r->c[2 * i + 0] = DSA_ETA - (int32_t)(a[i] & 0x0Fu);
        r->c[2 * i + 1] = DSA_ETA - (int32_t)(a[i] >> 4);
    }
}

static void polyz_pack(uint8_t r[DSA_POLYZ_PACKED], const dsa_poly_t *a) {
    for (int i = 0; i < DSA_N / 2; i++) {
        uint32_t t0 = (uint32_t)(DSA_GAMMA1 - a->c[2 * i + 0]);
        uint32_t t1 = (uint32_t)(DSA_GAMMA1 - a->c[2 * i + 1]);
        r[5 * i + 0] = (uint8_t)(t0);
        r[5 * i + 1] = (uint8_t)(t0 >> 8);
        r[5 * i + 2] = (uint8_t)((t0 >> 16) | (t1 << 4));
        r[5 * i + 3] = (uint8_t)(t1 >> 4);
        r[5 * i + 4] = (uint8_t)(t1 >> 12);
    }
}

static void polyz_unpack(dsa_poly_t *r, const uint8_t a[DSA_POLYZ_PACKED]) {
    for (int i = 0; i < DSA_N / 2; i++) {
        uint32_t t0 = ((uint32_t)a[5 * i + 0]) | ((uint32_t)a[5 * i + 1] << 8) | ((uint32_t)a[5 * i + 2] << 16);
        t0 &= 0xFFFFFu;
        uint32_t t1 = ((uint32_t)a[5 * i + 2] >> 4) | ((uint32_t)a[5 * i + 3] << 4) | ((uint32_t)a[5 * i + 4] << 12);
        t1 &= 0xFFFFFu;
        r->c[2 * i + 0] = DSA_GAMMA1 - (int32_t)t0;
        r->c[2 * i + 1] = DSA_GAMMA1 - (int32_t)t1;
    }
}

static void polyw1_pack(uint8_t r[DSA_POLYW1_PACKED], const dsa_poly_t *a) {
    for (int i = 0; i < DSA_N / 2; i++) {
        r[i] = (uint8_t)((a->c[2 * i + 0] & 0x0Fu) | ((a->c[2 * i + 1] & 0x0Fu) << 4));
    }
}

static void pack_sig(uint8_t sig[MLDSA65_SIG_BYTES],
                     const uint8_t ctilde[DSA_CTILDE],
                     const dsa_poly_t z[DSA_L],
                     const dsa_poly_t h[DSA_K]) {
    size_t off = 0;
    memcpy(sig + off, ctilde, DSA_CTILDE);
    off += DSA_CTILDE;
    for (int i = 0; i < DSA_L; i++) {
        polyz_pack(sig + off, &z[i]);
        off += DSA_POLYZ_PACKED;
    }
    memset(sig + off, 0, DSA_OMEGA + DSA_K);
    unsigned int k = 0;
    for (int i = 0; i < DSA_K; i++) {
        for (int j = 0; j < DSA_N; j++) {
            if (h[i].c[j] != 0) sig[off + k++] = (uint8_t)j;
        }
        sig[off + DSA_OMEGA + i] = (uint8_t)k;
    }
}

static int unpack_sig(uint8_t ctilde[DSA_CTILDE],
                      dsa_poly_t z[DSA_L],
                      dsa_poly_t h[DSA_K],
                      const uint8_t sig[MLDSA65_SIG_BYTES]) {
    size_t off = 0;
    memcpy(ctilde, sig + off, DSA_CTILDE);
    off += DSA_CTILDE;
    for (int i = 0; i < DSA_L; i++) {
        polyz_unpack(&z[i], sig + off);
        off += DSA_POLYZ_PACKED;
    }
    unsigned int k = 0;
    for (int i = 0; i < DSA_K; i++) {
        memset(h[i].c, 0, sizeof(h[i].c));
        unsigned int lim = sig[off + DSA_OMEGA + i];
        if (lim < k || lim > DSA_OMEGA) return -1;
        for (unsigned int j = k; j < lim; j++) {
            if (j > k && sig[off + j] <= sig[off + j - 1]) return -1;
            h[i].c[sig[off + j]] = 1;
        }
        k = lim;
    }
    for (unsigned int j = k; j < DSA_OMEGA; j++) {
        if (sig[off + j] != 0) return -1;
    }
    return 0;
}

typedef struct {
    dsa_poly_t s1[DSA_L];
    dsa_poly_t s2[DSA_K];
    dsa_poly_t t0[DSA_K];
    dsa_poly_t t1[DSA_K];
    dsa_poly_t y[DSA_L];
    dsa_poly_t z[DSA_L];
    dsa_poly_t w[DSA_K];
    dsa_poly_t w1[DSA_K];
    dsa_poly_t w0[DSA_K];
    dsa_poly_t h[DSA_K];
    dsa_poly_t cp;
    dsa_poly_t a_ij;
    dsa_poly_t tmp;
    uint8_t    w1_buf[DSA_K * DSA_POLYW1_PACKED];
} dsa_ws_t;

int mldsa65_keygen(const uint8_t seed[32],
                   uint8_t pk[MLDSA65_PK_BYTES],
                   uint8_t sk[MLDSA65_SK_BYTES]) {
    if (!seed || !pk || !sk) return -1;
    dsa_ws_t *ws = (dsa_ws_t *)dsa_alloc(sizeof(*ws));
    if (!ws) return -1;
    memset(ws, 0, sizeof(*ws));

    uint8_t sb_in[34];
    uint8_t seedbuf[128];
    memcpy(sb_in, seed, 32);
    sb_in[32] = DSA_K;
    sb_in[33] = DSA_L;
    pqc_shake256(seedbuf, sizeof(seedbuf), sb_in, sizeof(sb_in));
    const uint8_t *rho = seedbuf;
    const uint8_t *rhoprime = seedbuf + 32;
    const uint8_t *key = seedbuf + 96;

    for (uint16_t i = 0; i < DSA_L; i++) poly_uniform_eta(&ws->s1[i], rhoprime, i);
    for (uint16_t i = 0; i < DSA_K; i++) poly_uniform_eta(&ws->s2[i], rhoprime, (uint16_t)(DSA_L + i));

    for (int i = 0; i < DSA_L; i++) {
        ws->y[i] = ws->s1[i];
        dsa_ntt(ws->y[i].c);
    }

    size_t pk_off = 0;
    memcpy(pk, rho, 32);
    pk_off += 32;

    for (uint8_t i = 0; i < DSA_K; i++) {
        memset(&ws->w[i], 0, sizeof(dsa_poly_t));
        for (uint8_t j = 0; j < DSA_L; j++) {
            expand_a_elem(&ws->a_ij, rho, i, j);
            dsa_poly_pointwise(&ws->tmp, &ws->a_ij, &ws->y[j]);
            dsa_poly_add(&ws->w[i], &ws->w[i], &ws->tmp);
        }
        dsa_poly_reduce(&ws->w[i]);
        dsa_invntt_tomont(ws->w[i].c);
        dsa_poly_add(&ws->w[i], &ws->w[i], &ws->s2[i]);
        dsa_poly_caddq(&ws->w[i]);
        for (int n = 0; n < DSA_N; n++) {
            ws->t1[i].c[n] = power2round(&ws->t0[i].c[n], freeze(ws->w[i].c[n]));
        }
        polyt1_pack(pk + pk_off, &ws->t1[i]);
        pk_off += DSA_POLYT1_PACKED;
    }

    uint8_t tr[DSA_TRBYTES];
    pqc_shake256(tr, DSA_TRBYTES, pk, MLDSA65_PK_BYTES);

    size_t sk_off = 0;
    memcpy(sk + sk_off, rho, 32); sk_off += 32;
    memcpy(sk + sk_off, key, 32); sk_off += 32;
    memcpy(sk + sk_off, tr, DSA_TRBYTES); sk_off += DSA_TRBYTES;
    for (int i = 0; i < DSA_L; i++) { polyeta_pack(sk + sk_off, &ws->s1[i]); sk_off += DSA_POLYETA_PACKED; }
    for (int i = 0; i < DSA_K; i++) { polyeta_pack(sk + sk_off, &ws->s2[i]); sk_off += DSA_POLYETA_PACKED; }
    for (int i = 0; i < DSA_K; i++) { polyt0_pack(sk + sk_off, &ws->t0[i]); sk_off += DSA_POLYT0_PACKED; }

    pqc_zeroize(sb_in, sizeof(sb_in));
    pqc_zeroize(seedbuf, sizeof(seedbuf));
    pqc_zeroize(tr, sizeof(tr));
    pqc_zeroize(ws, sizeof(*ws));
    dsa_free(ws);
    return 0;
}

int mldsa65_sign(const uint8_t sk[MLDSA65_SK_BYTES],
                 const uint8_t *msg, size_t msg_len,
                 const uint8_t rnd[32],
                 uint8_t sig[MLDSA65_SIG_BYTES]) {
    if (!sk || (!msg && msg_len > 0) || !rnd || !sig) return -1;
    dsa_ws_t *ws = (dsa_ws_t *)dsa_alloc(sizeof(*ws));
    if (!ws) return -1;
    memset(ws, 0, sizeof(*ws));

    const uint8_t *rho = sk;
    const uint8_t *key = sk + 32;
    const uint8_t *tr  = sk + 64;
    size_t off = 128;
    for (int i = 0; i < DSA_L; i++) { polyeta_unpack(&ws->s1[i], sk + off); dsa_ntt(ws->s1[i].c); off += DSA_POLYETA_PACKED; }
    for (int i = 0; i < DSA_K; i++) { polyeta_unpack(&ws->s2[i], sk + off); dsa_ntt(ws->s2[i].c); off += DSA_POLYETA_PACKED; }
    for (int i = 0; i < DSA_K; i++) { polyt0_unpack(&ws->t0[i], sk + off);  dsa_ntt(ws->t0[i].c); off += DSA_POLYT0_PACKED; }

    /* mu = SHAKE256(tr || 0x00 || 0x00 || msg, 64) (FIPS 204 pure ML-DSA empty ctx) */
    uint8_t mu[DSA_CRHBYTES];
    uint8_t pre[2] = { 0, 0 };
    pqc_keccak_ctx_t kctx;
    pqc_shake256_init(&kctx);
    pqc_shake256_absorb(&kctx, tr, DSA_TRBYTES);
    pqc_shake256_absorb(&kctx, pre, 2);
    if (msg_len > 0) pqc_shake256_absorb(&kctx, msg, msg_len);
    pqc_shake256_finalize(&kctx);
    pqc_shake256_squeeze(&kctx, mu, sizeof(mu));

    /* rhoprime = SHAKE256(key || rnd || mu, 64) */
    uint8_t rhoprime[DSA_CRHBYTES];
    pqc_shake256_init(&kctx);
    pqc_shake256_absorb(&kctx, key, 32);
    pqc_shake256_absorb(&kctx, rnd, 32);
    pqc_shake256_absorb(&kctx, mu, sizeof(mu));
    pqc_shake256_finalize(&kctx);
    pqc_shake256_squeeze(&kctx, rhoprime, sizeof(rhoprime));

    uint16_t kappa = 0;
    uint8_t ctilde[DSA_CTILDE];
    int done = 0;
    static const uint32_t dbg_lim = 512;
    for (uint32_t attempt = 0; attempt < dbg_lim && !done; attempt++) {
        for (int i = 0; i < DSA_L; i++) {
            poly_uniform_gamma1(&ws->y[i], rhoprime, kappa++);
            ws->z[i] = ws->y[i];
            dsa_ntt(ws->z[i].c);
        }

        for (uint8_t i = 0; i < DSA_K; i++) {
            memset(&ws->w[i], 0, sizeof(dsa_poly_t));
            for (uint8_t j = 0; j < DSA_L; j++) {
                expand_a_elem(&ws->a_ij, rho, i, j);
                dsa_poly_pointwise(&ws->tmp, &ws->a_ij, &ws->z[j]);
                dsa_poly_add(&ws->w[i], &ws->w[i], &ws->tmp);
            }
            dsa_poly_reduce(&ws->w[i]);
            dsa_invntt_tomont(ws->w[i].c);
            dsa_poly_caddq(&ws->w[i]);
            for (int n = 0; n < DSA_N; n++) {
                ws->w1[i].c[n] = decompose(&ws->w0[i].c[n], freeze(ws->w[i].c[n]));
            }
            polyw1_pack(ws->w1_buf + i * DSA_POLYW1_PACKED, &ws->w1[i]);
        }

        /* ctilde = SHAKE256(mu || w1_packed, 48) */
        pqc_shake256_init(&kctx);
        pqc_shake256_absorb(&kctx, mu, sizeof(mu));
        pqc_shake256_absorb(&kctx, ws->w1_buf, sizeof(ws->w1_buf));
        pqc_shake256_finalize(&kctx);
        pqc_shake256_squeeze(&kctx, ctilde, sizeof(ctilde));

        poly_challenge(&ws->cp, ctilde);
        dsa_ntt(ws->cp.c);

        /* z = y + c * s1 */
        int reject = 0;
        for (int i = 0; i < DSA_L; i++) {
            dsa_poly_pointwise(&ws->z[i], &ws->cp, &ws->s1[i]);
            dsa_invntt_tomont(ws->z[i].c);
            dsa_poly_add(&ws->z[i], &ws->z[i], &ws->y[i]);
            dsa_poly_reduce(&ws->z[i]);
            if (dsa_poly_chknorm(&ws->z[i], DSA_GAMMA1 - DSA_BETA)) {
                reject = 1;
                break;
            }
        }
        if (reject) continue;

        /* w0 = w0 - c * s2; check norm < gamma2 - beta */
        for (int i = 0; i < DSA_K; i++) {
            dsa_poly_pointwise(&ws->tmp, &ws->cp, &ws->s2[i]);
            dsa_invntt_tomont(ws->tmp.c);
            dsa_poly_sub(&ws->w0[i], &ws->w0[i], &ws->tmp);
            dsa_poly_reduce(&ws->w0[i]);
            if (dsa_poly_chknorm(&ws->w0[i], DSA_GAMMA2 - DSA_BETA)) {
                reject = 1;
                break;
            }
        }
        if (reject) continue;

        /* h = MakeHint(-c*t0, w0 + c*t0) */
        unsigned int hint_ones = 0;
        for (int i = 0; i < DSA_K; i++) {
            dsa_poly_pointwise(&ws->tmp, &ws->cp, &ws->t0[i]);
            dsa_invntt_tomont(ws->tmp.c);
            dsa_poly_reduce(&ws->tmp);
            if (dsa_poly_chknorm(&ws->tmp, DSA_GAMMA2)) {
                reject = 1;
                break;
            }
            dsa_poly_add(&ws->w0[i], &ws->w0[i], &ws->tmp);
            for (int n = 0; n < DSA_N; n++) {
                ws->h[i].c[n] = (int32_t)make_hint(ws->w0[i].c[n], ws->w1[i].c[n]);
                hint_ones += (unsigned int)ws->h[i].c[n];
            }
        }
        if (reject || hint_ones > DSA_OMEGA) continue;

        pack_sig(sig, ctilde, ws->z, ws->h);
        done = 1;
    }

    pqc_zeroize(&kctx, sizeof(kctx));
    pqc_zeroize(mu, sizeof(mu));
    pqc_zeroize(rhoprime, sizeof(rhoprime));
    pqc_zeroize(ws, sizeof(*ws));
    dsa_free(ws);
    return done ? 0 : -2;
}

int mldsa65_verify(const uint8_t pk[MLDSA65_PK_BYTES],
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t sig[MLDSA65_SIG_BYTES]) {
    if (!pk || (!msg && msg_len > 0) || !sig) return -1;
    dsa_ws_t *ws = (dsa_ws_t *)dsa_alloc(sizeof(*ws));
    if (!ws) return -1;
    memset(ws, 0, sizeof(*ws));

    uint8_t ctilde[DSA_CTILDE];
    uint8_t ctilde2[DSA_CTILDE];
    if (unpack_sig(ctilde, ws->z, ws->h, sig) != 0) {
        dsa_free(ws);
        return -2;
    }
    for (int i = 0; i < DSA_L; i++) {
        if (dsa_poly_chknorm(&ws->z[i], DSA_GAMMA1 - DSA_BETA)) {
            dsa_free(ws);
            return -3;
        }
    }

    const uint8_t *rho = pk;
    for (int i = 0; i < DSA_K; i++) {
        polyt1_unpack(&ws->t1[i], pk + 32 + i * DSA_POLYT1_PACKED);
    }

    uint8_t tr[DSA_TRBYTES];
    uint8_t mu[DSA_CRHBYTES];
    uint8_t pre[2] = { 0, 0 };
    pqc_shake256(tr, DSA_TRBYTES, pk, MLDSA65_PK_BYTES);

    pqc_keccak_ctx_t kctx;
    pqc_shake256_init(&kctx);
    pqc_shake256_absorb(&kctx, tr, DSA_TRBYTES);
    pqc_shake256_absorb(&kctx, pre, 2);
    if (msg_len > 0) pqc_shake256_absorb(&kctx, msg, msg_len);
    pqc_shake256_finalize(&kctx);
    pqc_shake256_squeeze(&kctx, mu, sizeof(mu));

    poly_challenge(&ws->cp, ctilde);
    dsa_ntt(ws->cp.c);

    for (int i = 0; i < DSA_L; i++) dsa_ntt(ws->z[i].c);

    for (uint8_t i = 0; i < DSA_K; i++) {
        memset(&ws->w[i], 0, sizeof(dsa_poly_t));
        for (uint8_t j = 0; j < DSA_L; j++) {
            expand_a_elem(&ws->a_ij, rho, i, j);
            dsa_poly_pointwise(&ws->tmp, &ws->a_ij, &ws->z[j]);
            dsa_poly_add(&ws->w[i], &ws->w[i], &ws->tmp);
        }
        dsa_poly_shiftl(&ws->t1[i]);
        dsa_ntt(ws->t1[i].c);
        dsa_poly_pointwise(&ws->tmp, &ws->cp, &ws->t1[i]);
        dsa_poly_sub(&ws->w[i], &ws->w[i], &ws->tmp);
        dsa_poly_reduce(&ws->w[i]);
        dsa_invntt_tomont(ws->w[i].c);
        dsa_poly_caddq(&ws->w[i]);
        for (int n = 0; n < DSA_N; n++) {
            ws->w1[i].c[n] = use_hint(freeze(ws->w[i].c[n]), (unsigned int)ws->h[i].c[n]);
        }
        polyw1_pack(ws->w1_buf + i * DSA_POLYW1_PACKED, &ws->w1[i]);
    }

    pqc_shake256_init(&kctx);
    pqc_shake256_absorb(&kctx, mu, sizeof(mu));
    pqc_shake256_absorb(&kctx, ws->w1_buf, sizeof(ws->w1_buf));
    pqc_shake256_finalize(&kctx);
    pqc_shake256_squeeze(&kctx, ctilde2, sizeof(ctilde2));

    int bad = pqc_ct_memcmp(ctilde, ctilde2, DSA_CTILDE);
    pqc_zeroize(&kctx, sizeof(kctx));
    pqc_zeroize(ws, sizeof(*ws));
    dsa_free(ws);
    return bad ? -4 : 0;
}

int pqc_dual_verify(const uint8_t ed_pk[32],
                    const uint8_t mldsa_pk[MLDSA65_PK_BYTES],
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t ed_sig[64],
                    const uint8_t mldsa_sig[MLDSA65_SIG_BYTES]) {
    if (!ed_pk || !mldsa_pk || !ed_sig || !mldsa_sig) return -1;
    int ed_ok = ed25519_verify(msg, msg_len, ed_sig, ed_pk) ? 0 : -2;
    int pq_ok = (mldsa65_verify(mldsa_pk, msg, msg_len, mldsa_sig) == 0) ? 0 : -3;
    if (ed_ok != 0) return ed_ok;
    if (pq_ok != 0) return pq_ok;
    return 0;
}

int mldsa65_selftest(void) {
    uint8_t *buf = (uint8_t *)dsa_alloc(MLDSA65_PK_BYTES + MLDSA65_SK_BYTES + MLDSA65_SIG_BYTES);
    if (!buf) return -1;
    uint8_t *pk  = buf;
    uint8_t *sk  = buf + MLDSA65_PK_BYTES;
    uint8_t *sig = buf + MLDSA65_PK_BYTES + MLDSA65_SK_BYTES;

    uint8_t seed[32], rnd[32], ed_seed[32], ed_pk[32], ed_sig[64];
    for (int i = 0; i < 32; i++) {
        seed[i]    = (uint8_t)(0x42 + i * 11);
        rnd[i]     = (uint8_t)(0x99 ^ (i * 5));
        ed_seed[i] = (uint8_t)(0x21 + i * 7);
    }
    static const uint8_t msg[] = "YamOS-National-Security-FIPS204-DualSig-Test";

    int rc = 0;
    if (mldsa65_keygen(seed, pk, sk) != 0) rc = -2;
    else if (mldsa65_sign(sk, msg, sizeof(msg) - 1, rnd, sig) != 0) rc = -3;
    else if (mldsa65_verify(pk, msg, sizeof(msg) - 1, sig) != 0) rc = -4;

    if (rc == 0) {
        ed25519_pubkey(ed_seed, ed_pk);
        ed25519_sign(ed_seed, msg, sizeof(msg) - 1, ed_sig);
        /* Valid dual signature passes */
        if (pqc_dual_verify(ed_pk, pk, msg, sizeof(msg) - 1, ed_sig, sig) != 0) rc = -5;
        /* Single-algorithm tamper on Ed25519 must fail */
        ed_sig[0] ^= 0x01u;
        if (rc == 0 && pqc_dual_verify(ed_pk, pk, msg, sizeof(msg) - 1, ed_sig, sig) == 0) rc = -6;
        ed_sig[0] ^= 0x01u;
        /* Single-algorithm tamper on ML-DSA-65 must fail */
        sig[10] ^= 0x01u;
        if (rc == 0 && pqc_dual_verify(ed_pk, pk, msg, sizeof(msg) - 1, ed_sig, sig) == 0) rc = -7;
        sig[10] ^= 0x01u;
    }

    pqc_zeroize(buf, MLDSA65_PK_BYTES + MLDSA65_SK_BYTES + MLDSA65_SIG_BYTES);
    dsa_free(buf);
    return rc;
}
