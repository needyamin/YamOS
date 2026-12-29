/* ============================================================================
 * Native YamGit — Packfile v2 Unpacker, Delta Engine (OFS/REF), Index v2 & Packer
 * ============================================================================ */
#include "yam_git.h"
#include "yam_zlib.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#else
#ifndef SIZE_MAX
#define SIZE_MAX (~(size_t)0)
#endif
void *malloc(size_t size);
void *realloc(void *ptr, size_t new_size);
void  free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int   memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
#endif

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static size_t read_varint_le(const uint8_t *p, size_t avail, size_t *val_out) {
    size_t val = 0;
    size_t shift = 0;
    size_t i = 0;
    while (i < avail) {
        uint8_t c = p[i++];
        val |= (size_t)(c & 0x7Fu) << shift;
        if (!(c & 0x80u)) {
            *val_out = val;
            return i;
        }
        shift += 7u;
        if (shift >= 63u) return 0;
    }
    return 0;
}

/* Git packfile delta applier (copy + insert opcodes) */
int yam_git_apply_delta(const uint8_t *base, size_t base_len,
                        const uint8_t *delta, size_t delta_len,
                        uint8_t **out_buf, size_t *out_len) {
    if (!base || !delta || !out_buf || !out_len) return -1;
    size_t pos = 0;
    size_t exp_base = 0, exp_res = 0;
    size_t n1 = read_varint_le(delta + pos, delta_len - pos, &exp_base);
    if (n1 == 0) return -1;
    pos += n1;
    size_t n2 = read_varint_le(delta + pos, delta_len - pos, &exp_res);
    if (n2 == 0) return -1;
    pos += n2;
    if (exp_base != base_len) return -1;
    if (exp_res > YAM_ZLIB_DEFAULT_MAX_OUT) return -1;

    uint8_t *out = (uint8_t *)malloc(exp_res + 1u);
    if (!out) return -1;
    size_t opos = 0;

    while (pos < delta_len) {
        uint8_t cmd = delta[pos++];
        if (cmd & 0x80u) {
            size_t off = 0, sz = 0;
            if (cmd & 0x01u) { if (pos >= delta_len) goto fail; off |= (size_t)delta[pos++]; }
            if (cmd & 0x02u) { if (pos >= delta_len) goto fail; off |= (size_t)delta[pos++] << 8; }
            if (cmd & 0x04u) { if (pos >= delta_len) goto fail; off |= (size_t)delta[pos++] << 16; }
            if (cmd & 0x08u) { if (pos >= delta_len) goto fail; off |= (size_t)delta[pos++] << 24; }
            if (cmd & 0x10u) { if (pos >= delta_len) goto fail; sz |= (size_t)delta[pos++]; }
            if (cmd & 0x20u) { if (pos >= delta_len) goto fail; sz |= (size_t)delta[pos++] << 8; }
            if (cmd & 0x40u) { if (pos >= delta_len) goto fail; sz |= (size_t)delta[pos++] << 16; }
            if (sz == 0) sz = 0x10000u;
            if (off > base_len || sz > base_len - off) goto fail;
            if (sz > exp_res - opos) goto fail;
            memcpy(out + opos, base + off, sz);
            opos += sz;
        } else if (cmd != 0u) {
            size_t sz = (size_t)cmd;
            if (sz > delta_len - pos || sz > exp_res - opos) goto fail;
            memcpy(out + opos, delta + pos, sz);
            pos += sz;
            opos += sz;
        } else {
            goto fail;
        }
    }
    if (opos != exp_res) goto fail;
    out[opos] = '\0';
    *out_buf = out;
    *out_len = opos;
    return 0;

fail:
    free(out);
    return -1;
}

typedef struct {
    size_t   pack_off;
    int      raw_type;     /* 1..4 or 6/7 */
    int      final_type;   /* 1..4 once resolved */
    size_t   base_off;     /* for OBJ_OFS_DELTA */
    yam_oid_t base_oid;    /* for OBJ_REF_DELTA */
    uint8_t *payload;      /* raw object body OR delta stream */
    size_t   payload_len;
    yam_oid_t oid;
    int      resolved;
} pack_ent_t;

static void set_err_s(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

static int parse_pack_entry_header(const uint8_t *pack, size_t pack_len, size_t pos,
                                   int *type_out, size_t *size_out, size_t *hdr_len_out) {
    if (pos >= pack_len) return -1;
    uint8_t c = pack[pos];
    int type = (int)((c >> 4) & 0x07u);
    size_t size = (size_t)(c & 0x0Fu);
    size_t shift = 4u;
    size_t i = 1u;
    while (c & 0x80u) {
        if (pos + i >= pack_len || shift >= 56u) return -1;
        c = pack[pos + i++];
        size |= (size_t)(c & 0x7Fu) << shift;
        shift += 7u;
    }
    *type_out = type;
    *size_out = size;
    *hdr_len_out = i;
    return 0;
}

/* Git's OBJ_OFS_DELTA negative offset encoding (note +1 on continuation bytes!) */
static int parse_ofs_delta(const uint8_t *pack, size_t pack_len, size_t pos,
                           size_t *neg_off_out, size_t *consumed_out) {
    if (pos >= pack_len) return -1;
    uint8_t c = pack[pos];
    size_t val = (size_t)(c & 0x7Fu);
    size_t i = 1u;
    while (c & 0x80u) {
        if (pos + i >= pack_len) return -1;
        c = pack[pos + i++];
        val = ((val + 1u) << 7) | (size_t)(c & 0x7Fu);
    }
    *neg_off_out = val;
    *consumed_out = i;
    return 0;
}

int yam_git_unpack_packfile(const char *gitdir, const uint8_t *pack, size_t pack_len,
                            size_t *objects_out, char *err, size_t err_cap) {
    if (!gitdir || !pack || pack_len < 32u) {
        set_err_s(err, err_cap, "packfile too small");
        return -1;
    }
    if (memcmp(pack, "PACK", 4u) != 0) {
        set_err_s(err, err_cap, "invalid PACK magic");
        return -1;
    }
    uint32_t ver = be32(pack + 4u);
    uint32_t count = be32(pack + 8u);
    if (ver != 2u && ver != 3u) {
        set_err_s(err, err_cap, "unsupported packfile version");
        return -1;
    }

    /* Verify trailing SHA-1 over pack[0..pack_len-20] */
    uint8_t calc[20];
    yam_sha1_bytes(pack, pack_len - 20u, calc);
    if (memcmp(calc, pack + pack_len - 20u, 20u) != 0) {
        set_err_s(err, err_cap, "packfile SHA-1 checksum mismatch");
        return -1;
    }

    if (count == 0u) {
        if (objects_out) *objects_out = 0u;
        return 0;
    }

    pack_ent_t *ents = (pack_ent_t *)malloc((size_t)count * sizeof(pack_ent_t));
    if (!ents) {
        set_err_s(err, err_cap, "out of memory allocating pack table");
        return -1;
    }
    memset(ents, 0, (size_t)count * sizeof(pack_ent_t));

    size_t pos = 12u;
    size_t limit = pack_len - 20u;
    int rc = 0;

    for (uint32_t i = 0; i < count; i++) {
        ents[i].pack_off = pos;
        int type = 0;
        size_t obj_size = 0, hlen = 0;
        if (parse_pack_entry_header(pack, limit, pos, &type, &obj_size, &hlen) != 0) {
            set_err_s(err, err_cap, "corrupt pack entry header");
            rc = -1;
            break;
        }
        pos += hlen;
        ents[i].raw_type = type;

        if (type == YAM_OBJ_OFS_DELTA) {
            size_t neg = 0, c = 0;
            if (parse_ofs_delta(pack, limit, pos, &neg, &c) != 0 || neg == 0 || neg > ents[i].pack_off) {
                set_err_s(err, err_cap, "corrupt OFS_DELTA offset");
                rc = -1;
                break;
            }
            ents[i].base_off = ents[i].pack_off - neg;
            pos += c;
        } else if (type == YAM_OBJ_REF_DELTA) {
            if (pos + 20u > limit) {
                set_err_s(err, err_cap, "truncated REF_DELTA base OID");
                rc = -1;
                break;
            }
            memcpy(ents[i].base_oid.b, pack + pos, 20u);
            pos += 20u;
        } else if (type < 1 || type > 4) {
            set_err_s(err, err_cap, "invalid pack object type");
            rc = -1;
            break;
        }

        uint8_t *zout = NULL;
        size_t zout_len = 0, consumed = 0;
        if (yam_zlib_inflate(pack + pos, limit - pos, &consumed,
                             &zout, &zout_len, YAM_ZLIB_DEFAULT_MAX_OUT) != 0) {
            set_err_s(err, err_cap, "zlib inflate failed inside packfile");
            rc = -1;
            break;
        }
        pos += consumed;
        ents[i].payload = zout;
        ents[i].payload_len = zout_len;

        if (type >= 1 && type <= 4) {
            ents[i].final_type = type;
            if (yam_git_odb_write(gitdir, type, zout, zout_len, &ents[i].oid) != 0) {
                set_err_s(err, err_cap, "failed writing loose object");
                rc = -1;
                break;
            }
            ents[i].resolved = 1;
        }
    }

    /* Iteratively resolve OFS_DELTA and REF_DELTA chains (up to 64 passes) */
    if (rc == 0) {
        for (int pass = 0; pass < 64; pass++) {
            int remaining = 0;
            int progressed = 0;
            for (uint32_t i = 0; i < count; i++) {
                if (ents[i].resolved) continue;
                remaining++;
                uint8_t *base_buf = NULL;
                size_t base_len = 0;
                int base_type = 0;
                int free_base = 0;

                if (ents[i].raw_type == YAM_OBJ_OFS_DELTA) {
                    for (uint32_t j = 0; j < count; j++) {
                        if (ents[j].pack_off == ents[i].base_off && ents[j].resolved) {
                            base_buf = ents[j].payload;
                            base_len = ents[j].payload_len;
                            base_type = ents[j].final_type;
                            break;
                        }
                    }
                } else if (ents[i].raw_type == YAM_OBJ_REF_DELTA) {
                    for (uint32_t j = 0; j < count; j++) {
                        if (ents[j].resolved && yam_oid_cmp(&ents[j].oid, &ents[i].base_oid) == 0) {
                            base_buf = ents[j].payload;
                            base_len = ents[j].payload_len;
                            base_type = ents[j].final_type;
                            break;
                        }
                    }
                    if (!base_buf && yam_git_odb_read(gitdir, &ents[i].base_oid,
                                                      &base_type, &base_buf, &base_len) == 0) {
                        free_base = 1;
                    }
                }

                if (!base_buf) continue;
                uint8_t *res_buf = NULL;
                size_t res_len = 0;
                int drc = yam_git_apply_delta(base_buf, base_len,
                                              ents[i].payload, ents[i].payload_len,
                                              &res_buf, &res_len);
                if (free_base) free(base_buf);
                if (drc != 0) {
                    set_err_s(err, err_cap, "delta reconstruction failed");
                    rc = -1;
                    break;
                }
                if (yam_git_odb_write(gitdir, base_type, res_buf, res_len, &ents[i].oid) != 0) {
                    free(res_buf);
                    set_err_s(err, err_cap, "failed writing reconstructed delta object");
                    rc = -1;
                    break;
                }
                free(ents[i].payload);
                ents[i].payload = res_buf;
                ents[i].payload_len = res_len;
                ents[i].final_type = base_type;
                ents[i].resolved = 1;
                progressed = 1;
            }
            if (rc != 0 || remaining == 0) break;
            if (!progressed) {
                set_err_s(err, err_cap, "unresolved delta base in packfile");
                rc = -1;
                break;
            }
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        if (ents[i].payload) free(ents[i].payload);
    }
    free(ents);
    if (rc == 0 && objects_out) *objects_out = (size_t)count;
    return rc;
}

static int read_pack_at_offset(const char *gitdir, const uint8_t *pack, size_t pack_len,
                               size_t off, int *type_out, uint8_t **data_out, size_t *len_out,
                               int depth) {
    if (depth > 64 || off < 12u || off >= pack_len - 20u) return -1;
    int type = 0;
    size_t sz = 0, hlen = 0;
    if (parse_pack_entry_header(pack, pack_len - 20u, off, &type, &sz, &hlen) != 0) return -1;
    size_t pos = off + hlen;

    if (type >= 1 && type <= 4) {
        if (yam_zlib_inflate(pack + pos, (pack_len - 20u) - pos, NULL,
                             data_out, len_out, YAM_ZLIB_DEFAULT_MAX_OUT) != 0) return -1;
        *type_out = type;
        return 0;
    }
    uint8_t *base = NULL;
    size_t base_len = 0;
    int base_type = 0;
    if (type == YAM_OBJ_OFS_DELTA) {
        size_t neg = 0, c = 0;
        if (parse_ofs_delta(pack, pack_len - 20u, pos, &neg, &c) != 0 || neg == 0 || neg > off) return -1;
        pos += c;
        if (read_pack_at_offset(gitdir, pack, pack_len, off - neg,
                                &base_type, &base, &base_len, depth + 1) != 0) return -1;
    } else if (type == YAM_OBJ_REF_DELTA) {
        if (pos + 20u > pack_len - 20u) return -1;
        yam_oid_t boid;
        memcpy(boid.b, pack + pos, 20u);
        pos += 20u;
        if (yam_git_odb_read(gitdir, &boid, &base_type, &base, &base_len) != 0) return -1;
    } else {
        return -1;
    }

    uint8_t *delta = NULL;
    size_t delta_len = 0;
    if (yam_zlib_inflate(pack + pos, (pack_len - 20u) - pos, NULL,
                         &delta, &delta_len, YAM_ZLIB_DEFAULT_MAX_OUT) != 0) {
        free(base);
        return -1;
    }
    int drc = yam_git_apply_delta(base, base_len, delta, delta_len, data_out, len_out);
    free(base);
    free(delta);
    if (drc != 0) return -1;
    *type_out = base_type;
    return 0;
}

int yam_git_read_object_from_pack(const char *gitdir, const char *pack_path,
                                  const char *idx_path, const yam_oid_t *oid,
                                  int *type_out, uint8_t **data_out, size_t *len_out) {
    uint8_t *idx = NULL;
    size_t idx_len = 0;
    if (yam_fs_read_file(idx_path, &idx, &idx_len) != 0) return -1;
    if (idx_len < 1032u || be32(idx) != 0xFF744F63u || be32(idx + 4u) != 2u) {
        free(idx);
        return -1;
    }
    uint32_t total = be32(idx + 8u + 255u * 4u);
    uint8_t fan = oid->b[0];
    uint32_t lo = (fan == 0u) ? 0u : be32(idx + 8u + (size_t)(fan - 1u) * 4u);
    uint32_t hi = be32(idx + 8u + (size_t)fan * 4u);
    size_t names_off = 8u + 1024u;
    size_t crc_off = names_off + (size_t)total * 20u;
    size_t offs_off = crc_off + (size_t)total * 4u;
    if (offs_off + (size_t)total * 4u > idx_len) { free(idx); return -1; }

    int found_idx = -1;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        int c = memcmp(idx + names_off + (size_t)mid * 20u, oid->b, 20u);
        if (c == 0) { found_idx = (int)mid; break; }
        if (c < 0) lo = mid + 1u;
        else hi = mid;
    }
    if (found_idx < 0) { free(idx); return -1; }
    uint32_t off32 = be32(idx + offs_off + (size_t)found_idx * 4u);
    free(idx);
    if (off32 & 0x80000000u) return -1; /* >2GiB pack unsupported */

    uint8_t *pack = NULL;
    size_t pack_len = 0;
    if (yam_fs_read_file(pack_path, &pack, &pack_len) != 0) return -1;
    int rc = read_pack_at_offset(gitdir, pack, pack_len, (size_t)off32,
                                 type_out, data_out, len_out, 0);
    free(pack);
    return rc;
}

/* ============================================================================
 * Packfile v2 Builder (for `yamgit push`)
 * ============================================================================ */
typedef struct {
    yam_oid_t *oids;
    size_t count;
    size_t cap;
} oid_set_t;

static int oid_set_has(const oid_set_t *s, const yam_oid_t *o) {
    for (size_t i = 0; i < s->count; i++) {
        if (yam_oid_cmp(&s->oids[i], o) == 0) return 1;
    }
    return 0;
}

static int oid_set_add(oid_set_t *s, const yam_oid_t *o) {
    if (oid_set_has(s, o)) return 0;
    if (s->count == s->cap) {
        size_t nc = s->cap ? s->cap * 2u : 32u;
        yam_oid_t *no = (yam_oid_t *)realloc(s->oids, nc * sizeof(yam_oid_t));
        if (!no) return -1;
        s->oids = no;
        s->cap = nc;
    }
    s->oids[s->count++] = *o;
    return 1;
}

static void collect_tree_objects(const char *gitdir, const yam_oid_t *tree_oid,
                                 const oid_set_t *excl, oid_set_t *out) {
    if (oid_set_has(excl, tree_oid)) return;
    if (oid_set_add(out, tree_oid) != 1) return;
    int type = 0;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_git_odb_read(gitdir, tree_oid, &type, &buf, &len) != 0 || type != YAM_OBJ_TREE) {
        if (buf) free(buf);
        return;
    }
    size_t pos = 0;
    while (pos < len) {
        size_t sp = pos;
        while (sp < len && buf[sp] != ' ') sp++;
        size_t nul = sp + 1u;
        while (nul < len && buf[nul] != '\0') nul++;
        if (nul + 21u > len) break;
        int is_dir = (sp - pos == 5u && memcmp(buf + pos, "40000", 5u) == 0) ||
                     (sp - pos == 6u && memcmp(buf + pos, "040000", 6u) == 0);
        yam_oid_t eoid;
        memcpy(eoid.b, buf + nul + 1u, 20u);
        if (is_dir) {
            collect_tree_objects(gitdir, &eoid, excl, out);
        } else {
            if (!oid_set_has(excl, &eoid)) (void)oid_set_add(out, &eoid);
        }
        pos = nul + 21u;
    }
    free(buf);
}

static void collect_commit_graph(const char *gitdir, const yam_oid_t *oid,
                                 const oid_set_t *excl, oid_set_t *out, int excl_mode) {
    if (!oid || yam_oid_is_zero(oid)) return;
    if (!excl_mode && oid_set_has(excl, oid)) return;
    if (oid_set_add(out, oid) != 1) return;

    int type = 0;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_git_odb_read(gitdir, oid, &type, &buf, &len) != 0 || type != YAM_OBJ_COMMIT) {
        if (buf) free(buf);
        return;
    }
    yam_oid_t tree;
    if (yam_git_parse_commit_tree(buf, len, &tree) == 0) {
        collect_tree_objects(gitdir, &tree, excl_mode ? &((oid_set_t){0}) : excl, out);
    }
    /* Follow all parent lines */
    size_t i = 0;
    while (i < len) {
        if (buf[i] == '\n') break;
        size_t le = i;
        while (le < len && buf[le] != '\n') le++;
        if (le - i >= 47u && memcmp(buf + i, "parent ", 7u) == 0) {
            yam_oid_t poid;
            if (yam_oid_from_hex((const char *)(buf + i + 7u), &poid) == 0) {
                collect_commit_graph(gitdir, &poid, excl, out, excl_mode);
            }
        }
        i = (le < len) ? (le + 1u) : len;
    }
    free(buf);
}

static int buf_append(uint8_t **buf, size_t *len, size_t *cap, const void *src, size_t n) {
    if (*len + n > *cap) {
        size_t nc = *cap ? *cap : 4096u;
        while (nc < *len + n) nc *= 2u;
        uint8_t *nb = (uint8_t *)realloc(*buf, nc);
        if (!nb) return -1;
        *buf = nb;
        *cap = nc;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    return 0;
}

int yam_git_build_packfile(const char *gitdir,
                           const yam_oid_t *want_oids, size_t n_want,
                           const yam_oid_t *have_oids, size_t n_have,
                           uint8_t **pack_out, size_t *pack_len,
                           char *err, size_t err_cap) {
    oid_set_t excl = {0}, send = {0};
    for (size_t i = 0; i < n_have; i++) {
        collect_commit_graph(gitdir, &have_oids[i], &excl, &excl, 1);
    }
    for (size_t i = 0; i < n_want; i++) {
        collect_commit_graph(gitdir, &want_oids[i], &excl, &send, 0);
    }
    free(excl.oids);

    uint8_t *pack = NULL;
    size_t plen = 0, pcap = 0;
    uint8_t hdr[12];
    memcpy(hdr, "PACK", 4u);
    put_be32(hdr + 4u, 2u);
    put_be32(hdr + 8u, (uint32_t)send.count);
    if (buf_append(&pack, &plen, &pcap, hdr, 12u) != 0) {
        free(send.oids);
        set_err_s(err, err_cap, "OOM building pack header");
        return -1;
    }

    int rc = 0;
    for (size_t i = 0; i < send.count; i++) {
        int type = 0;
        uint8_t *obj = NULL;
        size_t olen = 0;
        if (yam_git_odb_read(gitdir, &send.oids[i], &type, &obj, &olen) != 0) {
            set_err_s(err, err_cap, "missing local object while packing");
            rc = -1;
            break;
        }
        uint8_t eh[16];
        size_t epos = 0;
        size_t sz = olen;
        uint8_t c = (uint8_t)(((type & 0x7) << 4) | (int)(sz & 0xFu));
        sz >>= 4;
        if (sz > 0) c |= 0x80u;
        eh[epos++] = c;
        while (sz > 0) {
            c = (uint8_t)(sz & 0x7Fu);
            sz >>= 7;
            if (sz > 0) c |= 0x80u;
            eh[epos++] = c;
        }
        uint8_t *zbuf = NULL;
        size_t zlen = 0;
        if (yam_zlib_deflate(obj, olen, &zbuf, &zlen) != 0) {
            free(obj);
            set_err_s(err, err_cap, "zlib deflate failed while packing");
            rc = -1;
            break;
        }
        free(obj);
        if (buf_append(&pack, &plen, &pcap, eh, epos) != 0 ||
            buf_append(&pack, &plen, &pcap, zbuf, zlen) != 0) {
            free(zbuf);
            rc = -1;
            break;
        }
        free(zbuf);
    }
    free(send.oids);

    if (rc == 0) {
        uint8_t sha[20];
        yam_sha1_bytes(pack, plen, sha);
        if (buf_append(&pack, &plen, &pcap, sha, 20u) != 0) rc = -1;
    }
    if (rc != 0) {
        free(pack);
        return -1;
    }
    *pack_out = pack;
    *pack_len = plen;
    return 0;
}
