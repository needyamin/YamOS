/* ============================================================================
 * YamKernel — RFC 8032 Ed25519 Signature Verification (-mno-sse, pure integer)
 * Derived from public-domain TweetNaCl field/curve primitives, adapted to
 * freestanding C11 with inline pure-integer SHA-512 and strict RFC 8032 checks.
 * ============================================================================ */
#include "ed25519.h"
#include "../lib/string.h"

/* Pure-integer FIPS 180-4 SHA-512 so Ring-0 verification never touches XMM/SSE */
static const u64 SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

typedef struct {
    u64 state[8];
    u64 count_lo;
    u64 count_hi;
    u8  buf[128];
} yam_sha512_ctx_t;

static inline u64 rotr64(u64 x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static void sha512_compress(u64 st[8], const u8 blk[128]) {
    u64 w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((u64)blk[8 * i]     << 56) | ((u64)blk[8 * i + 1] << 48) |
               ((u64)blk[8 * i + 2] << 40) | ((u64)blk[8 * i + 3] << 32) |
               ((u64)blk[8 * i + 4] << 24) | ((u64)blk[8 * i + 5] << 16) |
               ((u64)blk[8 * i + 6] <<  8) |  (u64)blk[8 * i + 7];
    }
    for (int i = 16; i < 80; i++) {
        u64 s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        u64 s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u64 a = st[0], b = st[1], c = st[2], d = st[3];
    u64 e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 80; i++) {
        u64 S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        u64 ch = (e & f) ^ ((~e) & g);
        u64 t1 = h + S1 + ch + SHA512_K[i] + w[i];
        u64 S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        u64 maj = (a & b) ^ (a & c) ^ (b & c);
        u64 t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void yam_sha512_init(yam_sha512_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->count_lo = 0;
    ctx->count_hi = 0;
}

static void yam_sha512_update(yam_sha512_ctx_t *ctx, const u8 *data, usize len) {
    usize have = (usize)(ctx->count_lo & 127u);
    u64 prev_lo = ctx->count_lo;
    ctx->count_lo += (u64)len;
    if (ctx->count_lo < prev_lo) ctx->count_hi++;

    usize off = 0;
    if (have > 0 && have + len >= 128u) {
        usize fill = 128u - have;
        memcpy(ctx->buf + have, data, fill);
        sha512_compress(ctx->state, ctx->buf);
        off += fill;
        have = 0;
    }
    while (off + 128u <= len) {
        sha512_compress(ctx->state, data + off);
        off += 128u;
    }
    if (off < len) {
        memcpy(ctx->buf + have, data + off, len - off);
    }
}

static void yam_sha512_finish(yam_sha512_ctx_t *ctx, u8 out[64]) {
    u64 bits_lo = ctx->count_lo << 3;
    u64 bits_hi = (ctx->count_hi << 3) | (ctx->count_lo >> 61);
    usize have = (usize)(ctx->count_lo & 127u);
    ctx->buf[have++] = 0x80u;
    if (have > 112u) {
        memset(ctx->buf + have, 0, 128u - have);
        sha512_compress(ctx->state, ctx->buf);
        have = 0;
    }
    memset(ctx->buf + have, 0, 112u - have);
    for (int i = 0; i < 8; i++) {
        ctx->buf[112 + i] = (u8)((bits_hi >> (56 - 8 * i)) & 0xffu);
        ctx->buf[120 + i] = (u8)((bits_lo >> (56 - 8 * i)) & 0xffu);
    }
    sha512_compress(ctx->state, ctx->buf);
    for (int i = 0; i < 8; i++) {
        for (int j = 0; j < 8; j++) {
            out[8 * i + j] = (u8)((ctx->state[i] >> (56 - 8 * j)) & 0xffu);
        }
    }
}

typedef i64 gf[16];

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf D_ED = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf D2_ED = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf X_ED = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf Y_ED = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const gf I_ED = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

/* Group order L in little-endian base 256 */
static const u64 L_ORDER[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static void set25519(gf r, const gf a) {
    for (int i = 0; i < 16; i++) r[i] = a[i];
}

static void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        i64 c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= (i64)((u64)c << 16);
    }
}

static void sel25519(gf p, gf q, int b) {
    i64 c = ~(i64)(b - 1);
    for (int i = 0; i < 16; i++) {
        i64 t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(u8 *o, const gf n) {
    gf m, t;
    set25519(t, n);
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (u8)(t[i] & 0xff);
        o[2 * i + 1] = (u8)((t[i] >> 8) & 0xff);
    }
}

static int neq25519(const gf a, const gf b) {
    u8 c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    u32 diff = 0;
    for (int i = 0; i < 32; i++) diff |= (u32)(c[i] ^ d[i]);
    return diff != 0;
}

static u8 par25519(const gf a) {
    u8 d[32];
    pack25519(d, a);
    return (u8)(d[0] & 1);
}

static void unpack25519(gf o, const u8 *n) {
    for (int i = 0; i < 16; i++) o[i] = (i64)n[2 * i] + ((i64)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void fe_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void fe_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void fe_mul(gf o, const gf a, const gf b) {
    i64 t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    }
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void fe_sq(gf o, const gf a) {
    fe_mul(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; a--) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    set25519(o, c);
}

static void pow2523(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 250; a >= 0; a--) {
        fe_sq(c, c);
        if (a != 1) fe_mul(c, c, i);
    }
    set25519(o, c);
}

static void pt_add(gf p[4], const gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    fe_sub(a, p[1], p[0]);
    fe_sub(t, q[1], q[0]);
    fe_mul(a, a, t);
    fe_add(b, p[0], p[1]);
    fe_add(t, q[0], q[1]);
    fe_mul(b, b, t);
    fe_mul(c, p[3], q[3]);
    fe_mul(c, c, D2_ED);
    fe_mul(d, p[2], q[2]);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);

    fe_mul(p[0], e, f);
    fe_mul(p[1], h, g);
    fe_mul(p[2], g, f);
    fe_mul(p[3], e, h);
}

static void pt_cswap(gf p[4], gf q[4], u8 b) {
    for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b);
}

static void pt_pack(u8 *r, const gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    fe_mul(tx, p[0], zi);
    fe_mul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (u8)(par25519(tx) << 7);
}

static void pt_scalarmult(gf p[4], const gf q[4], const u8 *s) {
    gf r[4];
    set25519(r[0], gf0);
    set25519(r[1], gf1);
    set25519(r[2], gf1);
    set25519(r[3], gf0);
    gf q_copy[4];
    for (int k = 0; k < 4; k++) set25519(q_copy[k], q[k]);

    for (int i = 255; i >= 0; i--) {
        u8 b = (u8)((s[i / 8] >> (i & 7)) & 1);
        pt_cswap(r, q_copy, b);
        pt_add(q_copy, r);
        pt_add(r, r);
        pt_cswap(r, q_copy, b);
    }
    for (int k = 0; k < 4; k++) set25519(p[k], r[k]);
}

static void pt_scalarbase(gf p[4], const u8 *s) {
    gf q[4];
    set25519(q[0], X_ED);
    set25519(q[1], Y_ED);
    set25519(q[2], gf1);
    fe_mul(q[3], X_ED, Y_ED);
    pt_scalarmult(p, q, s);
}

static int pt_unpackneg(gf r[4], const u8 p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], gf1);
    unpack25519(r[1], p);
    fe_sq(num, r[1]);
    fe_mul(den, num, D_ED);
    fe_sub(num, num, r[2]);
    fe_add(den, r[2], den);

    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);

    pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(r[0], t, den);

    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (neq25519(chk, num)) fe_mul(r[0], r[0], I_ED);

    fe_sq(chk, r[0]);
    fe_mul(chk, chk, den);
    if (neq25519(chk, num)) return -1;

    if (par25519(r[0]) == (p[31] >> 7)) fe_sub(r[0], gf0, r[0]);

    fe_mul(r[3], r[0], r[1]);
    return 0;
}

static void mod_l(u8 *r, i64 x[64]) {
    for (int i = 63; i >= 32; i--) {
        i64 carry = 0;
        for (int j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (i64)L_ORDER[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    i64 carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (i64)L_ORDER[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) x[j] -= carry * (i64)L_ORDER[j];
    for (int i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (u8)(x[i] & 255);
    }
}

static void reduce_scalar64(u8 out32[32], const u8 h64[64]) {
    i64 x[64];
    for (int i = 0; i < 64; i++) x[i] = (i64)h64[i];
    mod_l(out32, x);
}

static bool scalar_lt_l(const u8 s[32]) {
    /* Return true iff s (little-endian) < L_ORDER */
    for (int i = 31; i >= 0; i--) {
        if (s[i] < (u8)L_ORDER[i]) return true;
        if (s[i] > (u8)L_ORDER[i]) return false;
    }
    return false;
}

bool ed25519_verify(const u8 *msg, usize msg_len,
                    const u8 sig[ED25519_SIG_BYTES],
                    const u8 pubkey[ED25519_PUBKEY_BYTES]) {
    if (!sig || !pubkey || (!msg && msg_len > 0)) return false;

    /* RFC 8032 §5.1.7: reject non-canonical S >= L */
    if (!scalar_lt_l(sig + 32)) return false;

    gf p[4], q[4];
    if (pt_unpackneg(q, pubkey) != 0) return false;

    /* H = SHA512(R || A || M) mod L */
    yam_sha512_ctx_t ctx;
    u8 h64[64];
    yam_sha512_init(&ctx);
    yam_sha512_update(&ctx, sig, 32);
    yam_sha512_update(&ctx, pubkey, 32);
    if (msg_len > 0) yam_sha512_update(&ctx, msg, msg_len);
    yam_sha512_finish(&ctx, h64);

    u8 h[32];
    reduce_scalar64(h, h64);

    /* Compute [S]B - [H]A (q already carries -A due to unpackneg) */
    pt_scalarmult(p, q, h);
    gf sB[4];
    pt_scalarbase(sB, sig + 32);
    pt_add(p, sB);

    u8 check_r[32];
    pt_pack(check_r, p);

    u32 diff = 0;
    for (int i = 0; i < 32; i++) diff |= (u32)(check_r[i] ^ sig[i]);
    return diff == 0;
}

/* ---- RFC 8032 signing (Phase 7 t5: TPM quote attestation) ---- */

/* out = (a * b) mod L, little-endian 32-byte scalars. */
static void sc_mul_mod_l(u8 out[32], const u8 a[32], const u8 b[32]) {
    u32 tmp[64];
    for (int i = 0; i < 64; i++) tmp[i] = 0;
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 32; j++) {
            tmp[i + j] += (u32)a[i] * (u32)b[j];
        }
    }
    for (int i = 0; i < 63; i++) {
        tmp[i + 1] += tmp[i] >> 8;
        tmp[i] &= 0xFFu;
    }
    i64 x[64];
    for (int i = 0; i < 64; i++) x[i] = (i64)tmp[i];
    mod_l(out, x);
}

/* out = (a + b) mod L, little-endian 32-byte scalars. */
static void sc_add_mod_l(u8 out[32], const u8 a[32], const u8 b[32]) {
    u8 sum[33];
    u16 carry = 0;
    for (int i = 0; i < 32; i++) {
        u16 v = (u16)a[i] + (u16)b[i] + carry;
        sum[i] = (u8)(v & 0xFFu);
        carry = (u16)(v >> 8);
    }
    sum[32] = (u8)carry;
    i64 x[64];
    for (int i = 0; i < 64; i++) x[i] = 0;
    for (int i = 0; i < 33; i++) x[i] = (i64)sum[i];
    mod_l(out, x);
}

static void ed25519_expand_seed(const u8 seed[32], u8 a[32], u8 prefix[32]) {
    yam_sha512_ctx_t ctx;
    u8 h[64];
    yam_sha512_init(&ctx);
    yam_sha512_update(&ctx, seed, 32);
    yam_sha512_finish(&ctx, h);
    memcpy(a, h, 32);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    memcpy(prefix, h + 32, 32);
}

void ed25519_pubkey(const u8 seed[32], u8 pubkey[ED25519_PUBKEY_BYTES]) {
    if (!seed || !pubkey) return;
    u8 a[32], prefix[32];
    ed25519_expand_seed(seed, a, prefix);
    gf A[4];
    pt_scalarbase(A, a);
    pt_pack(pubkey, A);
}

void ed25519_sign(const u8 seed[32], const u8 *msg, usize msg_len,
                  u8 sig[ED25519_SIG_BYTES]) {
    if (!seed || !sig || (!msg && msg_len > 0)) return;
    u8 a[32], prefix[32];
    ed25519_expand_seed(seed, a, prefix);

    u8 pub[32];
    gf A[4];
    pt_scalarbase(A, a);
    pt_pack(pub, A);

    /* r = SHA512(prefix || M) mod L */
    yam_sha512_ctx_t ctx;
    u8 r64[64];
    yam_sha512_init(&ctx);
    yam_sha512_update(&ctx, prefix, 32);
    if (msg_len > 0) yam_sha512_update(&ctx, msg, msg_len);
    yam_sha512_finish(&ctx, r64);
    u8 r[32];
    reduce_scalar64(r, r64);

    gf R[4];
    pt_scalarbase(R, r);
    pt_pack(sig, R);

    /* h = SHA512(R || A || M) mod L */
    u8 h64[64];
    yam_sha512_init(&ctx);
    yam_sha512_update(&ctx, sig, 32);
    yam_sha512_update(&ctx, pub, 32);
    if (msg_len > 0) yam_sha512_update(&ctx, msg, msg_len);
    yam_sha512_finish(&ctx, h64);
    u8 h[32];
    reduce_scalar64(h, h64);

    /* S = (r + h*a) mod L */
    u8 ha[32], S[32];
    sc_mul_mod_l(ha, h, a);
    sc_add_mod_l(S, r, ha);
    memcpy(sig + 32, S, 32);
}

/* Pure-integer FIPS 180-4 SHA-256 (-mno-sse, zero heap) */
static const u32 SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline u32 rotr32(u32 x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_compress(u32 st[8], const u8 blk[64]) {
    u32 w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((u32)blk[4 * i] << 24) | ((u32)blk[4 * i + 1] << 16) |
               ((u32)blk[4 * i + 2] << 8) | (u32)blk[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        u32 s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = st[0], b = st[1], c = st[2], d = st[3];
    u32 e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        u32 ch = (e & f) ^ ((~e) & g);
        u32 tmp1 = h + S1 + ch + SHA256_K[i] + w[i];
        u32 S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        u32 maj = (a & b) ^ (a & c) ^ (b & c);
        u32 tmp2 = S0 + maj;
        h = g; g = f; f = e; e = d + tmp1;
        d = c; c = b; b = a; a = tmp1 + tmp2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void yam_sha256(const void *data, usize len, u8 out[32]) {
    u32 st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    const u8 *p = (const u8 *)data;
    u64 bit_len = (u64)len * 8ULL;
    u8 buf[64];
    usize bpos = 0;

    for (usize i = 0; i < len; i++) {
        buf[bpos++] = p[i];
        if (bpos == 64) {
            sha256_compress(st, buf);
            bpos = 0;
        }
    }
    buf[bpos++] = 0x80u;
    if (bpos > 56) {
        while (bpos < 64) buf[bpos++] = 0;
        sha256_compress(st, buf);
        bpos = 0;
    }
    while (bpos < 56) buf[bpos++] = 0;
    for (int i = 0; i < 8; i++) {
        buf[56 + i] = (u8)((bit_len >> (56 - i * 8)) & 0xFFu);
    }
    sha256_compress(st, buf);

    for (int i = 0; i < 8; i++) {
        out[4 * i]     = (u8)((st[i] >> 24) & 0xFFu);
        out[4 * i + 1] = (u8)((st[i] >> 16) & 0xFFu);
        out[4 * i + 2] = (u8)((st[i] >> 8) & 0xFFu);
        out[4 * i + 3] = (u8)(st[i] & 0xFFu);
    }
}
