/* ============================================================================
 * Pure-Integer C11 Zlib (RFC 1950 + RFC 1951 Inflate & Deflate + Adler-32)
 * Zero external dependencies; freestanding PAL & host GCC -Wall -Wextra -Werror
 * ============================================================================ */
#include "yam_zlib.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#else
void *malloc(size_t size);
void *realloc(void *ptr, size_t new_size);
void  free(void *ptr);
void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
#endif

uint32_t yam_adler32(const uint8_t *data, size_t len) {
    const uint32_t MOD = 65521u;
    uint32_t s1 = 1u;
    uint32_t s2 = 0u;
    size_t i = 0;
    while (i < len) {
        size_t chunk = len - i;
        if (chunk > 5552u) chunk = 5552u;
        for (size_t j = 0; j < chunk; j++) {
            s1 += data[i + j];
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
        i += chunk;
    }
    return (s2 << 16) | s1;
}

/* ============================================================================
 * Inflate (RFC 1951)
 * ============================================================================ */
#define Z_MAXBITS 15
#define Z_MAXLCODES 286
#define Z_MAXDCODES 30

typedef struct {
    const uint8_t *in;
    size_t in_len;
    size_t pos;
    uint32_t bitbuf;
    int bitcnt;
} z_bitreader_t;

typedef struct {
    int count[Z_MAXBITS + 1];
    int symbol[Z_MAXLCODES + 1];
} z_huff_t;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    size_t max_out;
} z_outbuf_t;

static int z_out_ensure(z_outbuf_t *ob, size_t add) {
    if (add > ob->max_out || ob->len > ob->max_out - add) return -1;
    size_t need = ob->len + add;
    if (need <= ob->cap) return 0;
    size_t nc = ob->cap ? ob->cap : 256u;
    while (nc < need) {
        if (nc > (SIZE_MAX / 2u)) { nc = need; break; }
        nc *= 2u;
    }
    if (nc > ob->max_out) nc = ob->max_out;
    uint8_t *nb = (uint8_t *)realloc(ob->data, nc);
    if (!nb) return -1;
    ob->data = nb;
    ob->cap = nc;
    return 0;
}

static int z_bits(z_bitreader_t *br, int need, uint32_t *val_out) {
    uint32_t val = br->bitbuf;
    while (br->bitcnt < need) {
        if (br->pos >= br->in_len) return -1;
        val |= ((uint32_t)br->in[br->pos++]) << br->bitcnt;
        br->bitcnt += 8;
    }
    br->bitbuf = (need >= 32) ? 0u : (val >> need);
    br->bitcnt -= need;
    *val_out = (need >= 32) ? val : (val & ((1u << need) - 1u));
    return 0;
}

static void z_align_byte(z_bitreader_t *br) {
    br->bitbuf = 0u;
    br->bitcnt = 0;
}

static int z_huff_build(z_huff_t *h, const int *lengths, int num) {
    int offs[Z_MAXBITS + 1];
    for (int i = 0; i <= Z_MAXBITS; i++) h->count[i] = 0;
    for (int i = 0; i < num; i++) {
        if (lengths[i] < 0 || lengths[i] > Z_MAXBITS) return -1;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == num) return 0;

    int left = 1;
    for (int len = 1; len <= Z_MAXBITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }

    offs[1] = 0;
    for (int len = 1; len < Z_MAXBITS; len++) {
        offs[len + 1] = offs[len] + h->count[len];
    }
    for (int sym = 0; sym < num; sym++) {
        int l = lengths[sym];
        if (l != 0) h->symbol[offs[l]++] = sym;
    }
    return left; /* 0 = complete, >0 = incomplete */
}

static int z_huff_decode(z_bitreader_t *br, const z_huff_t *h, int *sym_out) {
    int code = 0;
    int first = 0;
    int index = 0;
    for (int len = 1; len <= Z_MAXBITS; len++) {
        uint32_t bit = 0;
        if (z_bits(br, 1, &bit) != 0) return -1;
        code |= (int)bit;
        int count = h->count[len];
        if (code - count < first) {
            *sym_out = h->symbol[index + (code - first)];
            return 0;
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static int z_inflate_codes(z_bitreader_t *br, const z_huff_t *lcode,
                           const z_huff_t *dcode, z_outbuf_t *ob) {
    static const uint16_t lens[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t lext[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dists[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t dext[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    for (;;) {
        int sym = 0;
        if (z_huff_decode(br, lcode, &sym) != 0) return -1;
        if (sym < 256) {
            if (z_out_ensure(ob, 1u) != 0) return -1;
            ob->data[ob->len++] = (uint8_t)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29) return -1;
            uint32_t extra = 0;
            if (lext[sym] && z_bits(br, lext[sym], &extra) != 0) return -1;
            size_t len = (size_t)lens[sym] + (size_t)extra;

            int dsym = 0;
            if (z_huff_decode(br, dcode, &dsym) != 0 || dsym >= 30) return -1;
            uint32_t dex = 0;
            if (dext[dsym] && z_bits(br, dext[dsym], &dex) != 0) return -1;
            size_t dist = (size_t)dists[dsym] + (size_t)dex;
            if (dist == 0 || dist > ob->len) return -1;
            if (z_out_ensure(ob, len) != 0) return -1;
            for (size_t i = 0; i < len; i++) {
                ob->data[ob->len] = ob->data[ob->len - dist];
                ob->len++;
            }
        }
    }
}

static int z_inflate_stored(z_bitreader_t *br, z_outbuf_t *ob) {
    z_align_byte(br);
    if (br->pos + 4u > br->in_len) return -1;
    uint16_t len = (uint16_t)br->in[br->pos] | ((uint16_t)br->in[br->pos + 1] << 8);
    uint16_t nlen = (uint16_t)br->in[br->pos + 2] | ((uint16_t)br->in[br->pos + 3] << 8);
    br->pos += 4u;
    if ((uint16_t)(len ^ nlen) != 0xFFFFu) return -1;
    if (br->pos + len > br->in_len) return -1;
    if (len > 0) {
        if (z_out_ensure(ob, len) != 0) return -1;
        memcpy(ob->data + ob->len, br->in + br->pos, len);
        ob->len += len;
        br->pos += len;
    }
    return 0;
}

static int z_inflate_fixed(z_bitreader_t *br, z_outbuf_t *ob) {
    int llens[288];
    int dlens[32];
    int i = 0;
    for (; i < 144; i++) llens[i] = 8;
    for (; i < 256; i++) llens[i] = 9;
    for (; i < 280; i++) llens[i] = 7;
    for (; i < 288; i++) llens[i] = 8;
    for (i = 0; i < 32; i++) dlens[i] = 5;

    z_huff_t lc, dc;
    if (z_huff_build(&lc, llens, 288) < 0) return -1;
    if (z_huff_build(&dc, dlens, 32) < 0) return -1;
    return z_inflate_codes(br, &lc, &dc, ob);
}

static int z_inflate_dynamic(z_bitreader_t *br, z_outbuf_t *ob) {
    static const uint8_t order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    uint32_t v = 0;
    if (z_bits(br, 5, &v) != 0) return -1;
    int nlen = (int)v + 257;
    if (z_bits(br, 5, &v) != 0) return -1;
    int ndist = (int)v + 1;
    if (z_bits(br, 4, &v) != 0) return -1;
    int ncode = (int)v + 4;
    if (nlen > Z_MAXLCODES || ndist > Z_MAXDCODES) return -1;

    int lengths[Z_MAXLCODES + Z_MAXDCODES];
    for (int i = 0; i < 19; i++) lengths[i] = 0;
    for (int i = 0; i < ncode; i++) {
        if (z_bits(br, 3, &v) != 0) return -1;
        lengths[order[i]] = (int)v;
    }

    z_huff_t cl;
    if (z_huff_build(&cl, lengths, 19) != 0) return -1;

    int idx = 0;
    int total = nlen + ndist;
    while (idx < total) {
        int sym = 0;
        if (z_huff_decode(br, &cl, &sym) != 0) return -1;
        if (sym < 16) {
            lengths[idx++] = sym;
        } else {
            int val = 0;
            int rep = 0;
            if (sym == 16) {
                if (idx == 0) return -1;
                val = lengths[idx - 1];
                if (z_bits(br, 2, &v) != 0) return -1;
                rep = 3 + (int)v;
            } else if (sym == 17) {
                if (z_bits(br, 3, &v) != 0) return -1;
                rep = 3 + (int)v;
            } else if (sym == 18) {
                if (z_bits(br, 7, &v) != 0) return -1;
                rep = 11 + (int)v;
            } else {
                return -1;
            }
            if (idx + rep > total) return -1;
            for (int k = 0; k < rep; k++) lengths[idx++] = val;
        }
    }
    if (lengths[256] == 0) return -1;

    z_huff_t lc, dc;
    if (z_huff_build(&lc, lengths, nlen) < 0) return -1;
    if (z_huff_build(&dc, lengths + nlen, ndist) < 0) return -1;
    return z_inflate_codes(br, &lc, &dc, ob);
}

int yam_zlib_inflate(const uint8_t *in, size_t in_len, size_t *consumed_out,
                     uint8_t **out_buf, size_t *out_len, size_t max_out) {
    if (!in || !out_buf || !out_len) return -1;
    if (max_out == 0) max_out = YAM_ZLIB_DEFAULT_MAX_OUT;
    if (in_len < 6u) return -1;

    uint8_t cmf = in[0];
    uint8_t flg = in[1];
    if ((cmf & 0x0Fu) != 8u) return -1;          /* CM must be deflate (8) */
    if ((cmf >> 4) > 7u) return -1;              /* CINFO <= 7 (32K window) */
    if ((((uint16_t)cmf << 8) | flg) % 31u != 0) return -1;
    if ((flg & 0x20u) != 0) return -1;           /* FDICT not supported */

    z_bitreader_t br;
    br.in = in + 2u;
    br.in_len = in_len - 2u;
    br.pos = 0;
    br.bitbuf = 0;
    br.bitcnt = 0;

    z_outbuf_t ob;
    ob.data = (uint8_t *)malloc(128u);
    if (!ob.data) return -1;
    ob.len = 0;
    ob.cap = 128u;
    ob.max_out = max_out;

    int rc = 0;
    uint32_t last = 0;
    do {
        uint32_t btype = 0;
        if (z_bits(&br, 1, &last) != 0 || z_bits(&br, 2, &btype) != 0) {
            rc = -1;
            break;
        }
        if (btype == 0u) rc = z_inflate_stored(&br, &ob);
        else if (btype == 1u) rc = z_inflate_fixed(&br, &ob);
        else if (btype == 2u) rc = z_inflate_dynamic(&br, &ob);
        else rc = -1;
    } while (rc == 0 && !last);

    if (rc == 0) {
        z_align_byte(&br);
        if (br.pos + 4u > br.in_len) {
            rc = -1;
        } else {
            uint32_t expected = ((uint32_t)br.in[br.pos] << 24) |
                                ((uint32_t)br.in[br.pos + 1] << 16) |
                                ((uint32_t)br.in[br.pos + 2] << 8) |
                                ((uint32_t)br.in[br.pos + 3]);
            uint32_t actual = yam_adler32(ob.data, ob.len);
            if (actual != expected) {
                rc = -1;
            } else {
                br.pos += 4u;
            }
        }
    }

    if (rc != 0) {
        free(ob.data);
        *out_buf = NULL;
        *out_len = 0;
        return -1;
    }
    if (consumed_out) *consumed_out = br.pos + 2u;
    *out_buf = ob.data;
    *out_len = ob.len;
    return 0;
}

/* ============================================================================
 * Deflate (RFC 1950 + RFC 1951 LZ77 + Fixed Huffman, with stored fallback)
 * ============================================================================ */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    uint32_t bitbuf;
    int bitcnt;
} z_bitwriter_t;

static int z_bw_ensure(z_bitwriter_t *bw, size_t add) {
    if (bw->len + add <= bw->cap) return 0;
    size_t nc = bw->cap ? bw->cap : 256u;
    while (nc < bw->len + add) {
        if (nc > (SIZE_MAX / 2u)) { nc = bw->len + add; break; }
        nc *= 2u;
    }
    uint8_t *nb = (uint8_t *)realloc(bw->data, nc);
    if (!nb) return -1;
    bw->data = nb;
    bw->cap = nc;
    return 0;
}

static int z_bw_bits(z_bitwriter_t *bw, uint32_t val, int nbits) {
    bw->bitbuf |= (val << bw->bitcnt);
    bw->bitcnt += nbits;
    while (bw->bitcnt >= 8) {
        if (z_bw_ensure(bw, 1u) != 0) return -1;
        bw->data[bw->len++] = (uint8_t)(bw->bitbuf & 0xFFu);
        bw->bitbuf >>= 8;
        bw->bitcnt -= 8;
    }
    return 0;
}

static int z_bw_flush(z_bitwriter_t *bw) {
    if (bw->bitcnt > 0) {
        if (z_bw_ensure(bw, 1u) != 0) return -1;
        bw->data[bw->len++] = (uint8_t)(bw->bitbuf & 0xFFu);
        bw->bitbuf = 0;
        bw->bitcnt = 0;
    }
    return 0;
}

static uint32_t z_bitrev(uint32_t code, int bits) {
    uint32_t out = 0;
    for (int i = 0; i < bits; i++) {
        out = (out << 1) | (code & 1u);
        code >>= 1;
    }
    return out;
}

static int z_emit_fixed_litlen(z_bitwriter_t *bw, uint32_t sym) {
    if (sym <= 143u) {
        return z_bw_bits(bw, z_bitrev(0x30u + sym, 8), 8);
    } else if (sym <= 255u) {
        return z_bw_bits(bw, z_bitrev(0x190u + (sym - 144u), 9), 9);
    } else if (sym <= 279u) {
        return z_bw_bits(bw, z_bitrev(sym - 256u, 7), 7);
    } else if (sym <= 287u) {
        return z_bw_bits(bw, z_bitrev(0xC0u + (sym - 280u), 8), 8);
    }
    return -1;
}

static int z_emit_match(z_bitwriter_t *bw, size_t len, size_t dist) {
    static const uint16_t lbase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t lext[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dbase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t dext[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    int lidx = 28;
    for (int i = 0; i < 28; i++) {
        if (len < lbase[i + 1]) { lidx = i; break; }
    }
    if (z_emit_fixed_litlen(bw, (uint32_t)(257 + lidx)) != 0) return -1;
    if (lext[lidx]) {
        if (z_bw_bits(bw, (uint32_t)(len - lbase[lidx]), lext[lidx]) != 0) return -1;
    }

    int didx = 29;
    for (int i = 0; i < 29; i++) {
        if (dist < dbase[i + 1]) { didx = i; break; }
    }
    if (z_bw_bits(bw, z_bitrev((uint32_t)didx, 5), 5) != 0) return -1;
    if (dext[didx]) {
        if (z_bw_bits(bw, (uint32_t)(dist - dbase[didx]), dext[didx]) != 0) return -1;
    }
    return 0;
}

#define Z_HASH_BITS 13
#define Z_HASH_SIZE (1u << Z_HASH_BITS)
#define Z_WIN_SIZE  32768u

static uint32_t z_hash3(const uint8_t *p) {
    uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    return ((v * 2654435761u) >> (32 - Z_HASH_BITS)) & (Z_HASH_SIZE - 1u);
}

static int z_deflate_stored(const uint8_t *in, size_t in_len,
                            uint8_t **out_buf, size_t *out_len) {
    size_t nblocks = in_len ? ((in_len + 65534u) / 65535u) : 1u;
    size_t total = 2u + in_len + nblocks * 5u + 4u;
    uint8_t *out = (uint8_t *)malloc(total);
    if (!out) return -1;
    size_t o = 0;
    out[o++] = 0x78u;
    out[o++] = 0x01u;
    size_t pos = 0;
    do {
        size_t chunk = in_len - pos;
        if (chunk > 65535u) chunk = 65535u;
        uint8_t bfinal = (pos + chunk >= in_len) ? 1u : 0u;
        out[o++] = bfinal; /* BTYPE = 00 */
        uint16_t l = (uint16_t)chunk;
        uint16_t nl = (uint16_t)~l;
        out[o++] = (uint8_t)(l & 0xFFu);
        out[o++] = (uint8_t)((l >> 8) & 0xFFu);
        out[o++] = (uint8_t)(nl & 0xFFu);
        out[o++] = (uint8_t)((nl >> 8) & 0xFFu);
        if (chunk > 0) memcpy(out + o, in + pos, chunk);
        o += chunk;
        pos += chunk;
    } while (pos < in_len);

    uint32_t adl = yam_adler32(in, in_len);
    out[o++] = (uint8_t)((adl >> 24) & 0xFFu);
    out[o++] = (uint8_t)((adl >> 16) & 0xFFu);
    out[o++] = (uint8_t)((adl >> 8) & 0xFFu);
    out[o++] = (uint8_t)(adl & 0xFFu);
    *out_buf = out;
    *out_len = o;
    return 0;
}

int yam_zlib_deflate(const uint8_t *in, size_t in_len,
                     uint8_t **out_buf, size_t *out_len) {
    if (!out_buf || !out_len) return -1;
    if (!in && in_len > 0) return -1;
    if (in_len == 0) return z_deflate_stored((const uint8_t *)"", 0, out_buf, out_len);

    z_bitwriter_t bw;
    memset(&bw, 0, sizeof(bw));
    bw.data = (uint8_t *)malloc(in_len < 128u ? 192u : in_len + 64u);
    if (!bw.data) return -1;
    bw.cap = in_len < 128u ? 192u : in_len + 64u;

    /* RFC 1950 header: CMF=0x78 (deflate, 32K), FLG=0x9C (default, FCHECK ok) */
    bw.data[bw.len++] = 0x78u;
    bw.data[bw.len++] = 0x9Cu;

    /* Single final fixed-Huffman block: BFINAL=1, BTYPE=01 */
    if (z_bw_bits(&bw, 1u, 1) != 0 || z_bw_bits(&bw, 1u, 2) != 0) {
        free(bw.data);
        return -1;
    }

    int32_t *head = (int32_t *)malloc(Z_HASH_SIZE * sizeof(int32_t));
    if (!head) {
        free(bw.data);
        return z_deflate_stored(in, in_len, out_buf, out_len);
    }
    for (size_t i = 0; i < Z_HASH_SIZE; i++) head[i] = -1;

    size_t pos = 0;
    int rc = 0;
    while (pos < in_len && rc == 0) {
        size_t best_len = 0;
        size_t best_dist = 0;
        if (pos + 3u <= in_len) {
            uint32_t h = z_hash3(in + pos);
            int32_t prev = head[h];
            head[h] = (int32_t)pos;
            if (prev >= 0) {
                size_t dist = pos - (size_t)prev;
                if (dist > 0 && dist <= Z_WIN_SIZE) {
                    size_t max_l = in_len - pos;
                    if (max_l > 258u) max_l = 258u;
                    size_t l = 0;
                    while (l < max_l && in[(size_t)prev + l] == in[pos + l]) l++;
                    if (l >= 3u) {
                        best_len = l;
                        best_dist = dist;
                    }
                }
            }
        }
        if (best_len >= 3u) {
            rc = z_emit_match(&bw, best_len, best_dist);
            size_t end = pos + best_len;
            pos++;
            while (pos < end) {
                if (pos + 3u <= in_len) head[z_hash3(in + pos)] = (int32_t)pos;
                pos++;
            }
        } else {
            rc = z_emit_fixed_litlen(&bw, in[pos]);
            pos++;
        }
    }
    free(head);

    if (rc == 0) rc = z_emit_fixed_litlen(&bw, 256u); /* EOB */
    if (rc == 0) rc = z_bw_flush(&bw);
    if (rc == 0) rc = z_bw_ensure(&bw, 4u);
    if (rc != 0) {
        free(bw.data);
        return -1;
    }

    uint32_t adl = yam_adler32(in, in_len);
    bw.data[bw.len++] = (uint8_t)((adl >> 24) & 0xFFu);
    bw.data[bw.len++] = (uint8_t)((adl >> 16) & 0xFFu);
    bw.data[bw.len++] = (uint8_t)((adl >> 8) & 0xFFu);
    bw.data[bw.len++] = (uint8_t)(adl & 0xFFu);

    /* If incompressible data expanded beyond stored size, emit stored blocks instead */
    size_t stored_est = 2u + in_len + ((in_len + 65534u) / 65535u) * 5u + 4u;
    if (bw.len > stored_est) {
        free(bw.data);
        return z_deflate_stored(in, in_len, out_buf, out_len);
    }

    *out_buf = bw.data;
    *out_len = bw.len;
    return 0;
}

uint32_t yam_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

int yam_inflate_raw(const uint8_t *in, size_t in_len, size_t *consumed_out,
                    uint8_t **out_buf, size_t *out_len, size_t max_out) {
    if (!in || !out_buf || !out_len) return -1;
    if (max_out == 0) max_out = YAM_ZLIB_DEFAULT_MAX_OUT;

    z_bitreader_t br;
    br.in = in;
    br.in_len = in_len;
    br.pos = 0;
    br.bitbuf = 0;
    br.bitcnt = 0;

    z_outbuf_t ob;
    ob.data = (uint8_t *)malloc(128u);
    if (!ob.data) return -1;
    ob.len = 0;
    ob.cap = 128u;
    ob.max_out = max_out;

    int rc = 0;
    uint32_t last = 0;
    do {
        uint32_t btype = 0;
        if (z_bits(&br, 1, &last) != 0 || z_bits(&br, 2, &btype) != 0) {
            rc = -1;
            break;
        }
        if (btype == 0u) rc = z_inflate_stored(&br, &ob);
        else if (btype == 1u) rc = z_inflate_fixed(&br, &ob);
        else if (btype == 2u) rc = z_inflate_dynamic(&br, &ob);
        else rc = -1;
    } while (rc == 0 && !last);

    if (rc != 0) {
        free(ob.data);
        *out_buf = NULL;
        *out_len = 0;
        return -1;
    }
    z_align_byte(&br);
    if (consumed_out) *consumed_out = br.pos;
    *out_buf = ob.data;
    *out_len = ob.len;
    return 0;
}

int yam_deflate_raw(const uint8_t *in, size_t in_len,
                    uint8_t **out_buf, size_t *out_len) {
    uint8_t *zbuf = NULL;
    size_t zlen = 0;
    if (yam_zlib_deflate(in, in_len, &zbuf, &zlen) != 0 || zlen < 6u) {
        if (zbuf) free(zbuf);
        return -1;
    }
    size_t rlen = zlen - 6u;
    uint8_t *raw = (uint8_t *)malloc(rlen ? rlen : 1u);
    if (!raw) { free(zbuf); return -1; }
    if (rlen > 0) memcpy(raw, zbuf + 2u, rlen);
    free(zbuf);
    *out_buf = raw;
    *out_len = rlen;
    return 0;
}
