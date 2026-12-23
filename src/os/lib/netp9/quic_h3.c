/* ============================================================================
 * YamOS Phase 9 t5 — QUIC v1 / HTTP/3 minimal transport implementation
 * ============================================================================ */
#include "quic_h3.h"
#include <string.h>

/* ---- SHA-256 (compact, pure integer) ---- */
typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t buf[64];
    size_t blen;
} sha256_ctx_t;

static const uint32_t sha_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(sha256_ctx_t *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + sha_k[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(sha256_ctx_t *c) {
    static const uint32_t iv[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    memcpy(c->h, iv, sizeof(iv));
    c->bits = 0; c->blen = 0;
}

static void sha256_update(sha256_ctx_t *c, const uint8_t *p, size_t n) {
    c->bits += (uint64_t)n * 8u;
    while (n > 0) {
        size_t take = 64 - c->blen;
        if (take > n) take = n;
        memcpy(c->buf + c->blen, p, take);
        c->blen += take; p += take; n -= take;
        if (c->blen == 64) { sha256_block(c, c->buf); c->blen = 0; }
    }
}

static void sha256_final(sha256_ctx_t *c, uint8_t out[32]) {
    uint64_t bits = c->bits;
    uint8_t pad[72];
    size_t plen = (c->blen < 56) ? (56 - c->blen) : (120 - c->blen);
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    for (int i = 0; i < 8; i++) pad[plen + (size_t)i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(c, pad, plen + 8);
    for (int i = 0; i < 8; i++) {
        out[i*4] = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)c->h[i];
    }
}

static void hmac_sha256(const uint8_t *key, size_t klen,
                        const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t kb[64];
    memset(kb, 0, sizeof(kb));
    if (klen > 64) { sha256_ctx_t c; sha256_init(&c); sha256_update(&c, key, klen); sha256_final(&c, kb); }
    else memcpy(kb, key, klen);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = kb[i] ^ 0x36; opad[i] = kb[i] ^ 0x5c; }
    sha256_ctx_t c;
    uint8_t inner[32];
    sha256_init(&c); sha256_update(&c, ipad, 64); sha256_update(&c, msg, mlen); sha256_final(&c, inner);
    sha256_init(&c); sha256_update(&c, opad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
}

static void hkdf_expand_label(const uint8_t secret[32], const char *label,
                              uint8_t *out, size_t outlen) {
    uint8_t info[128];
    size_t llen = strlen(label);
    size_t pos = 0;
    info[pos++] = (uint8_t)(outlen >> 8); info[pos++] = (uint8_t)outlen;
    info[pos++] = (uint8_t)(6 + llen);
    memcpy(info + pos, "tls13 ", 6); pos += 6;
    memcpy(info + pos, label, llen); pos += llen;
    info[pos++] = 0;
    uint8_t prev[32];
    size_t done = 0;
    uint8_t ctr = 1;
    while (done < outlen) {
        uint8_t buf[128 + 33];
        memcpy(buf, prev, done ? 32 : 0);
        size_t base = done ? 32 : 0;
        memcpy(buf + base, info, pos);
        buf[base + pos] = ctr++;
        hmac_sha256(secret, 32, buf, base + pos + 1, prev);
        size_t take = outlen - done;
        if (take > 32) take = 32;
        memcpy(out + done, prev, take);
        done += take;
    }
}

/* ---- ChaCha20 + Poly1305 AEAD (RFC 8439) ---- */
static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void chacha20_block(const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12],
                           uint8_t out[64]) {
    uint32_t st[16], w[16];
    st[0] = 0x61707865u; st[1] = 0x3320646eu; st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++)
        st[4+i] = (uint32_t)key[i*4] | ((uint32_t)key[i*4+1] << 8) |
                  ((uint32_t)key[i*4+2] << 16) | ((uint32_t)key[i*4+3] << 24);
    st[12] = ctr;
    for (int i = 0; i < 3; i++)
        st[13+i] = (uint32_t)nonce[i*4] | ((uint32_t)nonce[i*4+1] << 8) |
                   ((uint32_t)nonce[i*4+2] << 16) | ((uint32_t)nonce[i*4+3] << 24);
    memcpy(w, st, sizeof(w));
    for (int i = 0; i < 10; i++) {
        #define QR(a,b,c,d) do { \
            w[a]+=w[b]; w[d]=rotl32(w[d]^w[a],16); \
            w[c]+=w[d]; w[b]=rotl32(w[b]^w[c],12); \
            w[a]+=w[b]; w[d]=rotl32(w[d]^w[a],8);  \
            w[c]+=w[d]; w[b]=rotl32(w[b]^w[c],7); } while (0)
        QR(0,4,8,12); QR(1,5,9,13); QR(2,6,10,14); QR(3,7,11,15);
        QR(0,5,10,15); QR(1,6,11,12); QR(2,7,8,13); QR(3,4,9,14);
        #undef QR
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = w[i] + st[i];
        out[i*4] = (uint8_t)v; out[i*4+1] = (uint8_t)(v >> 8);
        out[i*4+2] = (uint8_t)(v >> 16); out[i*4+3] = (uint8_t)(v >> 24);
    }
}

static void chacha20_xor(const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12],
                         const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t blk[64];
    size_t pos = 0;
    while (pos < len) {
        chacha20_block(key, ctr++, nonce, blk);
        size_t take = len - pos;
        if (take > 64) take = 64;
        for (size_t i = 0; i < take; i++) out[pos+i] = in[pos+i] ^ blk[i];
        pos += take;
    }
}

/* Poly1305 using 26-bit limbs (simplified 32-bit arithmetic via uint64) */
static void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]) {
    uint64_t r0 = ((uint64_t)(key[0] | (key[1] << 8) | (key[2] << 16) | ((key[3] & 3) << 24)));
    /* Use 5x26-bit limbs as in RFC 8439 reference */
    uint32_t t0 = (uint32_t)key[0] | ((uint32_t)key[1] << 8) | ((uint32_t)key[2] << 16) | ((uint32_t)key[3] << 24);
    (void)t0; (void)r0;
    uint32_t r[5], h[5], pad[4];
    r[0] = ((uint32_t)key[0] | ((uint32_t)key[1] << 8) | ((uint32_t)key[2] << 16) | ((uint32_t)key[3] << 24)) & 0x3ffffffu;
    r[1] = (((uint32_t)key[3] >> 2) | ((uint32_t)key[4] << 6) | ((uint32_t)key[5] << 14) | ((uint32_t)key[6] << 22)) & 0x3ffff03u;
    r[2] = (((uint32_t)key[6] >> 4) | ((uint32_t)key[7] << 4) | ((uint32_t)key[8] << 12) | ((uint32_t)key[9] << 20)) & 0x3ffc0ffu;
    r[3] = (((uint32_t)key[9] >> 6) | ((uint32_t)key[10] << 2) | ((uint32_t)key[11] << 10) | ((uint32_t)key[12] << 18)) & 0x3f03fffu;
    r[4] = (((uint32_t)key[12] >> 8) | ((uint32_t)key[13] << 0) | ((uint32_t)key[14] << 8) | ((uint32_t)key[15] << 16)) & 0x00fffffu;
    for (int i = 0; i < 4; i++)
        pad[i] = (uint32_t)key[16+i*4] | ((uint32_t)key[16+i*4+1] << 8) |
                 ((uint32_t)key[16+i*4+2] << 16) | ((uint32_t)key[16+i*4+3] << 24);
    h[0]=h[1]=h[2]=h[3]=h[4]=0;
    const uint8_t *p = msg;
    size_t rem = len;
    while (rem > 0 || rem == 0) {
        size_t take = rem > 16 ? 16 : rem;
        uint8_t blk[17];
        memset(blk, 0, sizeof(blk));
        memcpy(blk, p, take);
        blk[take] = 1;
        uint32_t n0 = (uint32_t)blk[0] | ((uint32_t)blk[1]<<8) | ((uint32_t)blk[2]<<16) | ((uint32_t)blk[3]<<24);
        uint32_t n1 = (uint32_t)blk[4] | ((uint32_t)blk[5]<<8) | ((uint32_t)blk[6]<<16) | ((uint32_t)blk[7]<<24);
        uint32_t n2 = (uint32_t)blk[8] | ((uint32_t)blk[9]<<8) | ((uint32_t)blk[10]<<16) | ((uint32_t)blk[11]<<24);
        uint32_t n3 = (uint32_t)blk[12] | ((uint32_t)blk[13]<<8) | ((uint32_t)blk[14]<<16) | ((uint32_t)blk[15]<<24);
        uint32_t n4 = blk[16];
        h[0] += n0 & 0x3ffffffu;
        h[1] += ((n0 >> 26) | (n1 << 6)) & 0x3ffffffu;
        h[2] += ((n1 >> 20) | (n2 << 12)) & 0x3ffffffu;
        h[3] += ((n2 >> 14) | (n3 << 18)) & 0x3ffffffu;
        h[4] += ((n3 >> 8) | (n4 << 24));
        uint64_t d0 = (uint64_t)h[0]*r[0] + (uint64_t)h[1]*r[4]*5 + (uint64_t)h[2]*r[3]*5 + (uint64_t)h[3]*r[2]*5 + (uint64_t)h[4]*r[1]*5;
        uint64_t d1 = (uint64_t)h[0]*r[1] + (uint64_t)h[1]*r[0] + (uint64_t)h[2]*r[4]*5 + (uint64_t)h[3]*r[3]*5 + (uint64_t)h[4]*r[2]*5;
        uint64_t d2 = (uint64_t)h[0]*r[2] + (uint64_t)h[1]*r[1] + (uint64_t)h[2]*r[0] + (uint64_t)h[3]*r[4]*5 + (uint64_t)h[4]*r[3]*5;
        uint64_t d3 = (uint64_t)h[0]*r[3] + (uint64_t)h[1]*r[2] + (uint64_t)h[2]*r[1] + (uint64_t)h[3]*r[0] + (uint64_t)h[4]*r[4]*5;
        uint64_t d4 = (uint64_t)h[0]*r[4] + (uint64_t)h[1]*r[3] + (uint64_t)h[2]*r[2] + (uint64_t)h[3]*r[1] + (uint64_t)h[4]*r[0];
        uint32_t c;
        c = (uint32_t)(d0 >> 26); h[0] = (uint32_t)d0 & 0x3ffffffu; d1 += c;
        c = (uint32_t)(d1 >> 26); h[1] = (uint32_t)d1 & 0x3ffffffu; d2 += c;
        c = (uint32_t)(d2 >> 26); h[2] = (uint32_t)d2 & 0x3ffffffu; d3 += c;
        c = (uint32_t)(d3 >> 26); h[3] = (uint32_t)d3 & 0x3ffffffu; d4 += c;
        c = (uint32_t)(d4 >> 26); h[4] = (uint32_t)d4 & 0x3ffffffu; h[0] += c * 5;
        c = h[0] >> 26; h[0] &= 0x3ffffffu; h[1] += c;
        if (rem <= 16) break;
        p += 16; rem -= 16;
    }
    uint32_t c;
    c = h[1] >> 26; h[1] &= 0x3ffffffu; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3ffffffu; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3ffffffu; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3ffffffu; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3ffffffu; h[1] += c;
    uint32_t g[5];
    g[0] = h[0] + 5; c = g[0] >> 26; g[0] &= 0x3ffffffu;
    g[1] = h[1] + c; c = g[1] >> 26; g[1] &= 0x3ffffffu;
    g[2] = h[2] + c; c = g[2] >> 26; g[2] &= 0x3ffffffu;
    g[3] = h[3] + c; c = g[3] >> 26; g[3] &= 0x3ffffffu;
    g[4] = h[4] + c - (1u << 26);
    uint32_t mask = (g[4] >> 31) - 1u;
    for (int i = 0; i < 5; i++) { g[i] &= mask; mask = ~mask; h[i] = (h[i] & mask) | g[i]; }
    uint64_t f0 = ((uint64_t)h[0] | ((uint64_t)h[1] << 26)) + pad[0];
    uint64_t f1 = ((uint64_t)(h[1] >> 6) | ((uint64_t)h[2] << 20)) + pad[1] + (f0 >> 32);
    uint64_t f2 = ((uint64_t)(h[2] >> 12) | ((uint64_t)h[3] << 14)) + pad[2] + (f1 >> 32);
    uint64_t f3 = ((uint64_t)(h[3] >> 18) | ((uint64_t)h[4] << 8)) + pad[3] + (f2 >> 32);
    uint32_t o[4] = { (uint32_t)f0, (uint32_t)f1, (uint32_t)f2, (uint32_t)f3 };
    for (int i = 0; i < 4; i++) {
        tag[i*4] = (uint8_t)o[i]; tag[i*4+1] = (uint8_t)(o[i] >> 8);
        tag[i*4+2] = (uint8_t)(o[i] >> 16); tag[i*4+3] = (uint8_t)(o[i] >> 24);
    }
}

static void aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t tag[16]) {
    uint8_t poly_key[64];
    chacha20_block(key, 0, nonce, poly_key);
    chacha20_xor(key, 1, nonce, pt, ct, pt_len);
    /* Poly1305 over aad || pad || ct || pad || len(aad) || len(ct) */
    size_t total = aad_len + ((16 - (aad_len & 15)) & 15) +
                   pt_len + ((16 - (pt_len & 15)) & 15) + 16;
    uint8_t buf[QUIC_H3_MAX_PAYLOAD + 256];
    if (total > sizeof(buf)) { memset(tag, 0, 16); return; }
    size_t pos = 0;
    memcpy(buf + pos, aad, aad_len); pos += aad_len;
    memset(buf + pos, 0, ((16 - (aad_len & 15)) & 15)); pos += ((16 - (aad_len & 15)) & 15);
    memcpy(buf + pos, ct, pt_len); pos += pt_len;
    memset(buf + pos, 0, ((16 - (pt_len & 15)) & 15)); pos += ((16 - (pt_len & 15)) & 15);
    for (int i = 0; i < 8; i++) buf[pos + i] = (uint8_t)(aad_len >> (i * 8));
    for (int i = 0; i < 8; i++) buf[pos + 8 + i] = (uint8_t)(pt_len >> (i * 8));
    pos += 16;
    poly1305_mac(poly_key, buf, pos, tag);
}

static int aead_open(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len, const uint8_t tag[16],
                     uint8_t *pt) {
    uint8_t poly_key[64], expect[16];
    chacha20_block(key, 0, nonce, poly_key);
    size_t total = aad_len + ((16 - (aad_len & 15)) & 15) +
                   ct_len + ((16 - (ct_len & 15)) & 15) + 16;
    uint8_t buf[QUIC_H3_MAX_PAYLOAD + 256];
    if (total > sizeof(buf)) return -1;
    size_t pos = 0;
    memcpy(buf + pos, aad, aad_len); pos += aad_len;
    memset(buf + pos, 0, ((16 - (aad_len & 15)) & 15)); pos += ((16 - (aad_len & 15)) & 15);
    memcpy(buf + pos, ct, ct_len); pos += ct_len;
    memset(buf + pos, 0, ((16 - (ct_len & 15)) & 15)); pos += ((16 - (ct_len & 15)) & 15);
    for (int i = 0; i < 8; i++) buf[pos + i] = (uint8_t)(aad_len >> (i * 8));
    for (int i = 0; i < 8; i++) buf[pos + 8 + i] = (uint8_t)(ct_len >> (i * 8));
    pos += 16;
    poly1305_mac(poly_key, buf, pos, expect);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(expect[i] ^ tag[i]);
    if (diff) return -1;
    chacha20_xor(key, 1, nonce, ct, pt, ct_len);
    return 0;
}

/* ---- Varints ---- */
size_t quic_varint_put(uint8_t *out, uint64_t v) {
    if (v < (1ULL << 6)) { out[0] = (uint8_t)v; return 1; }
    if (v < (1ULL << 14)) {
        out[0] = (uint8_t)(0x40 | (v >> 8)); out[1] = (uint8_t)v; return 2;
    }
    if (v < (1ULL << 30)) {
        out[0] = (uint8_t)(0x80 | (v >> 24)); out[1] = (uint8_t)(v >> 16);
        out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v; return 4;
    }
    out[0] = (uint8_t)(0xC0 | (v >> 56)); out[1] = (uint8_t)(v >> 48);
    out[2] = (uint8_t)(v >> 40); out[3] = (uint8_t)(v >> 32);
    out[4] = (uint8_t)(v >> 24); out[5] = (uint8_t)(v >> 16);
    out[6] = (uint8_t)(v >> 8); out[7] = (uint8_t)v;
    return 8;
}

bool quic_varint_get(const uint8_t *in, size_t len, uint64_t *out, size_t *used) {
    if (!in || len == 0) return false;
    size_t n = (size_t)1u << (in[0] >> 6);
    if (len < n) return false;
    uint64_t v = in[0] & 0x3f;
    for (size_t i = 1; i < n; i++) v = (v << 8) | in[i];
    if (out) *out = v;
    if (used) *used = n;
    return true;
}

void quic_derive_keys(const uint8_t secret[32], const char *label,
                      uint8_t key[32], uint8_t iv[12], uint8_t hp[32]) {
    hkdf_expand_label(secret, label, key, 32);
    hkdf_expand_label(secret, label, iv, 12);
    hkdf_expand_label(secret, label, hp, 32);
}

/* ---- Packet protection (simplified: ChaCha20 header mask + AEAD payload) ---- */
int quic_seal_packet(quic_conn_t *c, quic_packet_t *p, uint8_t *out, size_t cap,
                     size_t *out_len) {
    if (!c || !p || !out) return -1;
    size_t pos = 0;
    uint8_t hdr[64];
    if (p->type == 2) {
        /* short header: first byte 0x40 | pn_len-1, dcid, pn */
        hdr[pos++] = 0x43; /* fixed bit + 4-byte PN */
        memcpy(hdr + pos, p->dcid, p->dcid_len); pos += p->dcid_len;
        for (int i = 0; i < 4; i++) hdr[pos++] = (uint8_t)(p->pkt_num >> (i * 8));
    } else {
        hdr[pos++] = (uint8_t)(0xC3 | (p->type == 1 ? 0x10 : 0x00));
        hdr[pos++] = 0; hdr[pos++] = 0; hdr[pos++] = 0; hdr[pos++] = 1; /* v1 */
        hdr[pos++] = p->dcid_len; memcpy(hdr + pos, p->dcid, p->dcid_len); pos += p->dcid_len;
        hdr[pos++] = p->scid_len; memcpy(hdr + pos, p->scid, p->scid_len); pos += p->scid_len;
        if (p->type == 0) { hdr[pos++] = 0; } /* token len 0 */
        for (int i = 0; i < 4; i++) hdr[pos++] = (uint8_t)(p->pkt_num >> (i * 8));
    }
    if (pos + p->payload_len + 16 > cap) return -1;

    /* Header protection mask from sample at pn_offset + 4 */
    uint8_t nonce[12];
    memcpy(nonce, c->write_iv, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(p->pkt_num >> (i * 8));
    size_t pn_off = (p->type == 2) ? (1 + p->dcid_len)
                                   : (1 + 4 + 1 + p->dcid_len + 1 + p->scid_len + (p->type == 0 ? 1 : 0));
    uint8_t mask[64];
    uint8_t hp_chacha[32];
    memcpy(hp_chacha, c->write_hp, 32);
    uint8_t zero_nonce[12] = {0};
    chacha20_block(hp_chacha, 0, zero_nonce, mask);
    hdr[0] ^= (uint8_t)(mask[0] & 0x0f);
    for (int i = 0; i < 4; i++) hdr[pn_off + i] ^= mask[1 + i];

    memcpy(out, hdr, pos);
    uint8_t tag[16];
    aead_seal(c->write_key, nonce, out, pos, p->payload, p->payload_len,
              out + pos, tag);
    memcpy(out + pos + p->payload_len, tag, 16);
    *out_len = pos + p->payload_len + 16;
    c->write_pn++;
    return 0;
}

int quic_open_packet(quic_conn_t *c, const uint8_t *in, size_t len,
                     quic_packet_t *p) {
    if (!c || !in || !p || len < 16) return -1;
    memset(p, 0, sizeof(*p));
    size_t pos = 0;
    bool short_hdr = (in[0] & 0x80) == 0;
    uint8_t first = in[0];
    if (short_hdr) {
        p->type = 2;
        p->dcid_len = 8;
        memcpy(p->dcid, in + 1, 8);
        pos = 1 + 8;
    } else {
        if (len < 7) return -1;
        uint8_t v = in[1];
        if (in[1] != 0 || in[2] != 0 || in[3] != 0 || in[4] != 1) return -1;
        (void)v;
        p->type = ((in[0] & 0x30) == 0x10) ? 1 : 0;
        pos = 5;
        p->dcid_len = in[pos++]; if (p->dcid_len > 8 || pos + p->dcid_len > len) return -1;
        memcpy(p->dcid, in + pos, p->dcid_len); pos += p->dcid_len;
        p->scid_len = in[pos++]; if (p->scid_len > 8 || pos + p->scid_len > len) return -1;
        memcpy(p->scid, in + pos, p->scid_len); pos += p->scid_len;
        if (p->type == 0) {
            uint64_t tok_len = 0; size_t used = 0;
            if (!quic_varint_get(in + pos, len - pos, &tok_len, &used)) return -1;
            pos += used + (size_t)tok_len;
            if (pos > len) return -1;
        }
    }
    size_t pn_off = pos;
    if (pos + 4 + 16 > len) return -1;
    /* Unprotect header */
    uint8_t mask[64], zero_nonce[12] = {0};
    uint8_t hp_chacha[32];
    memcpy(hp_chacha, c->read_hp, 32);
    chacha20_block(hp_chacha, 0, zero_nonce, mask);
    uint8_t hdr0 = in[0] ^ (uint8_t)(mask[0] & 0x0f);
    uint8_t pn_bytes[4];
    for (int i = 0; i < 4; i++) pn_bytes[i] = in[pn_off + i] ^ mask[1 + i];
    uint64_t pn = 0;
    for (int i = 0; i < 4; i++) pn |= (uint64_t)pn_bytes[i] << (i * 8);
    p->pkt_num = pn;
    (void)first; (void)hdr0;

    uint8_t nonce[12];
    memcpy(nonce, c->read_iv, 12);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(pn >> (i * 8));
    size_t ct_len = len - (pn_off + 4) - 16;
    if (ct_len > QUIC_H3_MAX_PAYLOAD) return -1;
    if (aead_open(c->read_key, nonce, in, pn_off + 4, in + pn_off + 4, ct_len,
                  in + len - 16, p->payload) != 0) return -1;
    p->payload_len = ct_len;
    c->read_pn++;
    return 0;
}

/* ---- Streams + STREAM frames ---- */
static quic_stream_t *find_stream(quic_conn_t *c, uint64_t id) {
    for (int i = 0; i < QUIC_H3_MAX_STREAMS; i++)
        if (c->streams[i].open && c->streams[i].stream_id == id) return &c->streams[i];
    return NULL;
}

int quic_stream_open(quic_conn_t *c, uint64_t stream_id) {
    if (!c) return -1;
    if (find_stream(c, stream_id)) return 0;
    for (int i = 0; i < QUIC_H3_MAX_STREAMS; i++) {
        if (!c->streams[i].open) {
            memset(&c->streams[i], 0, sizeof(c->streams[i]));
            c->streams[i].open = true;
            c->streams[i].stream_id = stream_id;
            return 0;
        }
    }
    return -1;
}

int quic_stream_write(quic_conn_t *c, uint64_t stream_id,
                      const uint8_t *data, size_t len, bool fin) {
    quic_stream_t *s = find_stream(c, stream_id);
    if (!s || s->len + len > sizeof(s->data)) return -1;
    memcpy(s->data + s->len, data, len);
    s->len += len;
    if (fin) s->fin = true;
    return (int)len;
}

int quic_stream_read(quic_conn_t *c, uint64_t stream_id,
                     uint8_t *out, size_t cap, size_t *out_len) {
    quic_stream_t *s = find_stream(c, stream_id);
    if (!s) return -1;
    size_t avail = s->len - s->offset;
    if (avail > cap) avail = cap;
    memcpy(out, s->data + s->offset, avail);
    s->offset += avail;
    if (out_len) *out_len = avail;
    return 0;
}

int quic_encode_stream_frame(uint64_t stream_id, uint64_t offset,
                             const uint8_t *data, size_t len, bool fin,
                             uint8_t *out, size_t cap, size_t *out_len) {
    if (!out || !out_len || len > 1000) return -1;
    size_t pos = 0;
    if (pos >= cap) return -1;
    out[pos++] = (uint8_t)(0x08 | (fin ? 0x01 : 0x00) | 0x02 | 0x04); /* OFF+LEN */
    pos += quic_varint_put(out + pos, stream_id);
    pos += quic_varint_put(out + pos, offset);
    pos += quic_varint_put(out + pos, (uint64_t)len);
    if (pos + len > cap) return -1;
    if (data && len) memcpy(out + pos, data, len);
    pos += len;
    *out_len = pos;
    return 0;
}

int quic_decode_stream_frame(const uint8_t *in, size_t len, quic_conn_t *c) {
    if (!in || len < 2 || !c) return -1;
    uint8_t type = in[0];
    if ((type & 0xf8) != 0x08) return -1;
    size_t pos = 1, used = 0;
    uint64_t sid = 0, off = 0, dlen = 0;
    if (!quic_varint_get(in + pos, len - pos, &sid, &used)) return -1;
    pos += used;
    if (type & 0x04) {
        if (!quic_varint_get(in + pos, len - pos, &off, &used)) return -1;
        pos += used;
    }
    if (type & 0x02) {
        if (!quic_varint_get(in + pos, len - pos, &dlen, &used)) return -1;
        pos += used;
    } else {
        dlen = len - pos;
    }
    if (pos + dlen > len) return -1;
    if (!find_stream(c, sid)) {
        if (quic_stream_open(c, sid) != 0) return -1;
    }
    quic_stream_t *s = find_stream(c, sid);
    if (!s || off + dlen > sizeof(s->data)) return -1;
    memcpy(s->data + off, in + pos, (size_t)dlen);
    if (off + dlen > s->len) s->len = (size_t)(off + dlen);
    if (type & 0x01) s->fin = true;
    return 0;
}

/* ---- HTTP/3 framing + minimal QPACK static table ---- */
int h3_encode_request(const char *authority, const char *path,
                      uint8_t *out, size_t cap, size_t *out_len) {
    if (!out || !out_len) return -1;
    uint8_t q[512];
    size_t qp = 0;
    /* :method GET = static index 17 -> 0xC0 | 17 = 0xD1 (2-bit prefix 1) */
    q[qp++] = 0xC0 | 17;
    /* :scheme https = static index 23 -> 0xC0 | 23 */
    q[qp++] = 0xC0 | 23;
    /* :path literal with static name ref 1 (:path /) */
    size_t plen = strlen(path);
    if (qp + 3 + plen > sizeof(q)) return -1;
    q[qp++] = 0x51; /* literal with name ref: static index 1 (:path) */
    q[qp++] = (uint8_t)plen;
    memcpy(q + qp, path, plen); qp += plen;
    /* :authority literal with static name ref 0 */
    size_t alen = strlen(authority);
    if (qp + 3 + alen > sizeof(q)) return -1;
    q[qp++] = 0x50;
    q[qp++] = (uint8_t)alen;
    memcpy(q + qp, authority, alen); qp += alen;

    size_t pos = 0;
    if (pos + 4 > cap) return -1;
    pos += quic_varint_put(out + pos, 0x01); /* HEADERS frame type */
    pos += quic_varint_put(out + pos, (uint64_t)qp);
    if (pos + qp > cap) return -1;
    memcpy(out + pos, q, qp); pos += qp;
    *out_len = pos;
    return 0;
}

int h3_encode_response(int status, const char *content_type,
                       const uint8_t *body, size_t body_len,
                       uint8_t *out, size_t cap, size_t *out_len) {
    if (!out || !out_len) return -1;
    uint8_t q[128];
    size_t qp = 0;
    q[qp++] = 0x59; /* :status literal with static name ref 25 */
    char st[4];
    st[0] = (char)('0' + (status / 100) % 10);
    st[1] = (char)('0' + (status / 10) % 10);
    st[2] = (char)('0' + status % 10);
    st[3] = 0;
    q[qp++] = 3; memcpy(q + qp, st, 3); qp += 3;
    if (content_type) {
        size_t cl = strlen(content_type);
        if (cl > 32) cl = 32;
        q[qp++] = 0x5F; /* content-type static name ref 31 */
        q[qp++] = (uint8_t)cl;
        memcpy(q + qp, content_type, cl); qp += cl;
    }
    size_t pos = 0;
    if (pos + 4 > cap) return -1;
    pos += quic_varint_put(out + pos, 0x01);
    pos += quic_varint_put(out + pos, (uint64_t)qp);
    if (pos + qp > cap) return -1;
    memcpy(out + pos, q, qp); pos += qp;
    if (body && body_len > 0) {
        size_t hdr[2];
        uint8_t tmp[16];
        size_t n1 = quic_varint_put(tmp, 0x00); /* DATA frame type */
        size_t n2 = quic_varint_put(tmp + n1, (uint64_t)body_len);
        (void)hdr;
        if (pos + n1 + n2 + body_len > cap) return -1;
        memcpy(out + pos, tmp, n1 + n2); pos += n1 + n2;
        memcpy(out + pos, body, body_len); pos += body_len;
    }
    *out_len = pos;
    return 0;
}

int h3_parse_request(const uint8_t *in, size_t len, char *method, size_t mcap,
                     char *path, size_t pcap) {
    if (!in || len < 2) return -1;
    size_t pos = 0, used = 0;
    uint64_t ftype = 0, flen = 0;
    if (!quic_varint_get(in, len, &ftype, &used)) return -1;
    pos += used;
    if (ftype != 0x01) return -1;
    if (!quic_varint_get(in + pos, len - pos, &flen, &used)) return -1;
    pos += used;
    if (pos + flen > len) return -1;
    const uint8_t *q = in + pos;
    size_t qlen = (size_t)flen;
    if (method && mcap) method[0] = 0;
    if (path && pcap) path[0] = 0;
    size_t qi = 0;
    while (qi < qlen) {
        uint8_t b = q[qi];
        if (b & 0x80) { /* static table indexed */
            uint8_t idx = (uint8_t)(b & 0x3f);
            qi++;
            if (idx == 17 && method && mcap) {
                strncpy(method, "GET", mcap - 1); method[mcap - 1] = 0;
            }
            continue;
        }
        if ((b & 0xC0) == 0x40) { /* literal with name ref (4-bit prefix) */
            if (qi + 2 > qlen) return -1;
            uint8_t nidx = (uint8_t)(b & 0x0f);
            qi++;
            if ((q[qi] & 0x80) == 0) {
                uint8_t slen = q[qi++];
                if (qi + slen > qlen) return -1;
                if (nidx == 1 && path && pcap) {
                    size_t cp = slen < pcap - 1 ? slen : pcap - 1;
                    memcpy(path, q + qi, cp); path[cp] = 0;
                }
                qi += slen;
            } else if ((q[qi] & 0xC0) == 0x80) {
                if (qi + 2 > qlen) return -1;
                uint8_t slen = q[qi + 1];
                qi += 2;
                if (qi + slen > qlen) return -1;
                if (nidx == 1 && path && pcap) {
                    size_t cp = slen < pcap - 1 ? slen : pcap - 1;
                    memcpy(path, q + qi, cp); path[cp] = 0;
                }
                qi += slen;
            } else {
                /* literal with literal name */
                if (qi + 2 > qlen) return -1;
                uint8_t nlen = q[qi++];
                qi += nlen;
                if (qi >= qlen) return -1;
                uint8_t slen = q[qi++];
                if (qi + slen > qlen) return -1;
                if (nlen == 7 && memcmp(q + qi - nlen - 1, ":method", 7) == 0 &&
                    method && mcap) {
                    size_t cp = slen < mcap - 1 ? slen : mcap - 1;
                    memcpy(method, q + qi, cp); method[cp] = 0;
                }
                qi += slen;
            }
            continue;
        }
        /* Skip other QPACK representations conservatively */
        return -1;
    }
    return 0;
}

int h3_parse_response(const uint8_t *in, size_t len, int *status,
                      char *body, size_t bcap, size_t *body_len) {
    if (!in || len < 2) return -1;
    size_t pos = 0, used = 0;
    uint64_t ftype = 0, flen = 0;
    if (!quic_varint_get(in, len, &ftype, &used)) return -1;
    pos += used;
    if (ftype != 0x01) return -1;
    if (!quic_varint_get(in + pos, len - pos, &flen, &used)) return -1;
    pos += used;
    if (pos + flen > len) return -1;
    const uint8_t *q = in + pos;
    size_t qlen = (size_t)flen;
    int st = 0;
    if (qlen >= 5 && q[0] == 0x59 && q[1] == 3) {
        st = (q[2] - '0') * 100 + (q[3] - '0') * 10 + (q[4] - '0');
    }
    pos += qlen;
    if (status) *status = st;
    size_t bl = 0;
    if (pos < len) {
        uint64_t dt = 0, dl = 0;
        if (!quic_varint_get(in + pos, len - pos, &dt, &used)) return -1;
        pos += used;
        if (dt != 0) return -1;
        if (!quic_varint_get(in + pos, len - pos, &dl, &used)) return -1;
        pos += used;
        if (pos + dl > len) return -1;
        if (body && bcap) {
            size_t cp = (size_t)dl < bcap ? (size_t)dl : bcap;
            memcpy(body, in + pos, cp);
            bl = cp;
        } else bl = (size_t)dl;
    }
    if (body_len) *body_len = bl;
    return 0;
}

int h3_dispatch_worker(h3_worker_fn fn, const uint8_t *req, size_t req_len,
                       uint8_t *resp, size_t rcap, size_t *resp_len,
                       uint64_t fuel, uint32_t mem_pages, uint32_t caps,
                       uint32_t route_caps) {
    /* Capability sandbox: worker may only use caps granted to its route. */
    if (!fn || !req || !resp || !resp_len) return -1;
    if ((caps & ~route_caps) != 0) return -1;
    if (mem_pages == 0 || mem_pages > 64) return -1;
    if (fuel == 0 || fuel > 100000000ULL) return -1;
    return fn(req, req_len, resp, rcap, resp_len, fuel, mem_pages, caps);
}

/* ---- Self-test ---- */
static int selftest_worker(const uint8_t *req, size_t req_len,
                           uint8_t *resp, size_t rcap, size_t *resp_len,
                           uint64_t fuel, uint32_t mem_pages, uint32_t caps) {
    if (!req || req_len == 0 || !resp || !resp_len || rcap == 0 || fuel == 0 ||
        mem_pages == 0 || caps == 0)
        return -1;
    resp[0] = (uint8_t)(req[0] ^ (uint8_t)caps);
    *resp_len = 1;
    return 0;
}

int quic_h3_selftest(uint64_t *out_mask) {
    uint64_t mask = 0;

    /* 1. SHA-256 vector "abc" */
    static const uint8_t expect_sha[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    sha256_ctx_t sc;
    uint8_t dig[32];
    sha256_init(&sc);
    sha256_update(&sc, (const uint8_t *)"abc", 3);
    sha256_final(&sc, dig);
    if (memcmp(dig, expect_sha, 32) == 0) mask |= 1ULL;

    /* 2. ChaCha20-Poly1305 AEAD roundtrip + tamper reject (RFC 8439 vector) */
    static const uint8_t aead_key[32] = {
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
    };
    static const uint8_t aead_nonce[12] = {0x07,0,0,0,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47};
    static const uint8_t aead_aad[12] = {0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7};
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint8_t ct[160], dec[160], tag[16];
    aead_seal(aead_key, aead_nonce, aead_aad, 12, (const uint8_t *)pt, strlen(pt), ct, tag);
    int aead_ok = (aead_open(aead_key, aead_nonce, aead_aad, 12, ct, strlen(pt), tag, dec) == 0 &&
                   memcmp(dec, pt, strlen(pt)) == 0);
    tag[0] ^= 1;
    int tamper_ok = (aead_open(aead_key, aead_nonce, aead_aad, 12, ct, strlen(pt), tag, dec) != 0);
    if (aead_ok && tamper_ok) mask |= 2ULL;

    /* 3. QUIC varint + packet protect/unprotect */
    uint8_t vbuf[8];
    size_t vlen = quic_varint_put(vbuf, 151288809941952652ULL);
    uint64_t vout = 0; size_t vused = 0;
    int varint_ok = (vlen == 8 && quic_varint_get(vbuf, vlen, &vout, &vused) && vout == 151288809941952652ULL);
    if (varint_ok) mask |= 4ULL;

    quic_conn_t c;
    memset(&c, 0, sizeof(c));
    uint8_t secret[32];
    memset(secret, 0x5a, sizeof(secret));
    quic_derive_keys(secret, "quic ", c.write_key, c.write_iv, c.write_hp);
    quic_derive_keys(secret, "quic ", c.read_key, c.read_iv, c.read_hp);
    quic_packet_t p, p2;
    memset(&p, 0, sizeof(p));
    p.type = 0;
    p.dcid_len = 8; memset(p.dcid, 0x11, 8);
    p.scid_len = 8; memset(p.scid, 0x22, 8);
    p.pkt_num = 7;
    const char *payload = "initial-crypto-frame";
    p.payload_len = strlen(payload);
    memcpy(p.payload, payload, p.payload_len);
    uint8_t wire[256];
    size_t wlen = 0;
    int seal_ok = (quic_seal_packet(&c, &p, wire, sizeof(wire), &wlen) == 0 &&
                   quic_open_packet(&c, wire, wlen, &p2) == 0 &&
                   p2.payload_len == p.payload_len &&
                   memcmp(p2.payload, payload, p.payload_len) == 0 &&
                   p2.pkt_num == 7);
    wire[wlen - 1] ^= 0x40;
    quic_packet_t pbad;
    int bad_ok = (quic_open_packet(&c, wire, wlen, &pbad) != 0);
    if (seal_ok && bad_ok) mask |= 8ULL;

    /* 4. Stream multiplexing + STREAM frame roundtrip */
    quic_conn_t sx, rx;
    memset(&sx, 0, sizeof(sx));
    memset(&rx, 0, sizeof(rx));
    uint8_t frame[256];
    size_t flen = 0;
    int mux_ok = 1;
    for (int i = 0; i < 4; i++) {
        uint64_t sid = (uint64_t)i * 4;
        char msg[32];
        msg[0]='s'; msg[1]='t'; msg[2]='r'; msg[3]='e'; msg[4]='a'; msg[5]='m';
        msg[6]='-'; msg[7]=(char)('0' + i); msg[8]=0;
        size_t ml = 8;
        if (quic_encode_stream_frame(sid, 0, (const uint8_t *)msg, ml, true,
                                     frame, sizeof(frame), &flen) != 0) mux_ok = 0;
        if (quic_decode_stream_frame(frame, flen, &rx) != 0) mux_ok = 0;
        uint8_t out[32]; size_t ol = 0;
        if (quic_stream_read(&rx, sid, out, sizeof(out), &ol) != 0 ||
            ol != ml || memcmp(out, msg, ml) != 0) mux_ok = 0;
    }
    if (mux_ok) mask |= 16ULL;

    /* 5. HTTP/3 HEADERS/DATA request + response roundtrip */
    uint8_t h3req[256], h3resp[256];
    size_t rlen = 0, slen = 0;
    int h3_ok = 0;
    if (h3_encode_request("api.example.com", "/v1/health", h3req, sizeof(h3req), &rlen) == 0) {
        char method[16], path[64];
        if (h3_parse_request(h3req, rlen, method, sizeof(method), path, sizeof(path)) == 0 &&
            strcmp(method, "GET") == 0 && strcmp(path, "/v1/health") == 0) {
            if (h3_encode_response(200, "application/json", (const uint8_t *)"{\"ok\":true}", 11,
                                   h3resp, sizeof(h3resp), &slen) == 0) {
                int st = 0; char body[64]; size_t bl = 0;
                if (h3_parse_response(h3resp, slen, &st, body, sizeof(body), &bl) == 0 &&
                    st == 200 && bl == 11 && memcmp(body, "{\"ok\":true}", 11) == 0)
                    h3_ok = 1;
            }
        }
    }
    if (h3_ok) mask |= 32ULL;

    /* 6. Capability sandbox: ungranted cap rejected before worker runs */
    uint8_t sreq[1] = { 0x41 }, sresp[4];
    size_t sresplen = 0;
    int cap_ok = (h3_dispatch_worker(selftest_worker, sreq, 1, sresp, sizeof(sresp),
                                     &sresplen, 1000, 1, 0x2u, 0x1u) != 0) &&
                 (h3_dispatch_worker(selftest_worker, sreq, 1, sresp, sizeof(sresp),
                                     &sresplen, 1000, 1, 0x1u, 0x1u) == 0) &&
                 (sresplen == 1 && sresp[0] == 0x40) &&
                 (h3_dispatch_worker(selftest_worker, sreq, 1, sresp, sizeof(sresp),
                                     &sresplen, 0, 1, 0x1u, 0x1u) != 0) &&
                 (h3_dispatch_worker(selftest_worker, sreq, 1, sresp, sizeof(sresp),
                                     &sresplen, 1000, 65, 0x1u, 0x1u) != 0);
    if (cap_ok) mask |= 64ULL;

    if (out_mask) *out_mask = mask;
    return (mask == 0x7FULL) ? 0 : -1;
}
