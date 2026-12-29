/* ============================================================================
 * Native POSIX USTAR `tar` & RFC 1952 `gzip` / `gunzip`
 * Shares raw RFC 1951 DEFLATE + CRC-32 with yam_zlib.
 * Hardened extraction rejects path traversal (../, leading /, \, .git escapes).
 * ============================================================================ */
#include "yam_tar_gz.h"
#include "../yamgit/yam_git.h"
#include "../yamgit/yam_zlib.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#else
void  *malloc(size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
#endif

static void set_err(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t get_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* ============================================================================
 * RFC 1952 gzip / gunzip
 * ============================================================================ */
int yam_gzip_compress(const uint8_t *in, size_t in_len, const char *orig_name,
                      uint8_t **out_buf, size_t *out_len) {
    if (!out_buf || !out_len || (!in && in_len > 0)) return -1;
    uint8_t *raw = NULL;
    size_t rlen = 0;
    if (yam_deflate_raw(in ? in : (const uint8_t *)"", in_len, &raw, &rlen) != 0) return -1;

    size_t nlen = (orig_name && orig_name[0]) ? (strlen(orig_name) + 1u) : 0u;
    size_t tot = 10u + nlen + rlen + 8u;
    uint8_t *out = (uint8_t *)malloc(tot);
    if (!out) { free(raw); return -1; }

    size_t pos = 0;
    out[pos++] = 0x1Fu;
    out[pos++] = 0x8Bu;
    out[pos++] = 0x08u; /* deflate */
    out[pos++] = nlen ? 0x08u : 0x00u; /* FNAME */
    put_le32(out + pos, 0u); pos += 4u; /* MTIME */
    out[pos++] = 0x00u; /* XFL */
    out[pos++] = 0x03u; /* OS = Unix */
    if (nlen) { memcpy(out + pos, orig_name, nlen); pos += nlen; }
    if (rlen) { memcpy(out + pos, raw, rlen); pos += rlen; }
    free(raw);

    uint32_t crc = yam_crc32(in ? in : (const uint8_t *)"", in_len);
    put_le32(out + pos, crc); pos += 4u;
    put_le32(out + pos, (uint32_t)(in_len & 0xFFFFFFFFu)); pos += 4u;

    *out_buf = out;
    *out_len = pos;
    return 0;
}

int yam_gzip_decompress(const uint8_t *in, size_t in_len,
                        uint8_t **out_buf, size_t *out_len, size_t max_out) {
    if (!in || !out_buf || !out_len || in_len < 18u) return -1;
    if (in[0] != 0x1Fu || in[1] != 0x8Bu || in[2] != 0x08u) return -1;
    uint8_t flg = in[3];
    size_t pos = 10u;
    if (flg & 0x04u) { /* FEXTRA */
        if (pos + 2u > in_len) return -1;
        uint16_t xlen = get_le16(in + pos);
        pos += 2u + (size_t)xlen;
        if (pos > in_len) return -1;
    }
    if (flg & 0x08u) { /* FNAME */
        while (pos < in_len && in[pos] != 0) pos++;
        if (pos >= in_len) return -1;
        pos++;
    }
    if (flg & 0x10u) { /* FCOMMENT */
        while (pos < in_len && in[pos] != 0) pos++;
        if (pos >= in_len) return -1;
        pos++;
    }
    if (flg & 0x02u) { /* FHCRC */
        if (pos + 2u > in_len) return -1;
        pos += 2u;
    }
    if (pos + 8u > in_len) return -1;

    uint8_t *plain = NULL;
    size_t plen = 0, consumed = 0;
    if (yam_inflate_raw(in + pos, in_len - pos - 8u, &consumed,
                        &plain, &plen, max_out) != 0) {
        return -1;
    }
    if (pos + consumed + 8u > in_len) {
        free(plain);
        return -1;
    }
    uint32_t exp_crc = get_le32(in + pos + consumed);
    uint32_t exp_sz  = get_le32(in + pos + consumed + 4u);
    uint32_t act_crc = yam_crc32(plain, plen);
    if (act_crc != exp_crc || (uint32_t)(plen & 0xFFFFFFFFu) != exp_sz) {
        free(plain);
        return -1;
    }
    *out_buf = plain;
    *out_len = plen;
    return 0;
}

/* ============================================================================
 * POSIX USTAR tar
 * ============================================================================ */
static void fmt_octal(char *dst, size_t width, uint64_t val) {
    memset(dst, '0', width - 1u);
    dst[width - 1u] = '\0';
    for (int i = (int)width - 2; i >= 0 && val > 0; i--) {
        dst[i] = (char)('0' + (val & 7u));
        val >>= 3;
    }
}

static uint64_t parse_octal(const uint8_t *src, size_t len) {
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c == ' ' || c == '\0') { if (v > 0) break; continue; }
        if (c < '0' || c > '7') break;
        v = (v << 3) | (uint64_t)(c - '0');
    }
    return v;
}

static int tar_is_zero_block(const uint8_t *blk) {
    for (size_t i = 0; i < 512u; i++) {
        if (blk[i] != 0) return 0;
    }
    return 1;
}

static int tar_buf_add(uint8_t **buf, size_t *len, size_t *cap, const void *src, size_t n) {
    if (*len + n > *cap) {
        size_t nc = *cap ? *cap : 8192u;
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

static int tar_emit_header(uint8_t **buf, size_t *len, size_t *cap,
                           const char *name, uint32_t mode, uint64_t size,
                           uint64_t mtime, char typeflag) {
    uint8_t hdr[512];
    memset(hdr, 0, sizeof(hdr));
    size_t nl = strlen(name);
    if (nl > 100u) return -1;
    memcpy(hdr, name, nl);
    fmt_octal((char *)(hdr + 100u), 8u, mode & 07777u);
    fmt_octal((char *)(hdr + 108u), 8u, 0u);
    fmt_octal((char *)(hdr + 116u), 8u, 0u);
    fmt_octal((char *)(hdr + 124u), 12u, size);
    fmt_octal((char *)(hdr + 136u), 12u, mtime);
    memset(hdr + 148u, ' ', 8u);
    hdr[156u] = (uint8_t)typeflag;
    memcpy(hdr + 257u, "ustar", 6u);
    memcpy(hdr + 263u, "00", 2u);
    uint32_t sum = 0;
    for (size_t i = 0; i < 512u; i++) sum += hdr[i];
    fmt_octal((char *)(hdr + 148u), 7u, sum);
    hdr[155u] = ' ';
    return tar_buf_add(buf, len, cap, hdr, 512u);
}

static int tar_add_path(const char *path, const char *arc_name,
                        uint8_t **buf, size_t *len, size_t *cap,
                        yam_strbuf_t *log) {
    uint32_t sz = 0, mtime = 0, mode = 0, ino = 0;
    if (yam_fs_stat_info(path, &sz, &mtime, &mode, &ino) != 0) return -1;

    while (arc_name[0] == '.' && arc_name[1] == '/') arc_name += 2;
    while (arc_name[0] == '/') arc_name++;

    if ((mode & 0170000u) == 0040000u) {
        if (arc_name[0]) {
            char dname[128];
            size_t al = strlen(arc_name);
            if (al + 2u >= sizeof(dname)) return -1;
            memcpy(dname, arc_name, al);
            if (dname[al - 1u] != '/') { dname[al] = '/'; dname[al + 1u] = '\0'; }
            else dname[al] = '\0';
            if (tar_emit_header(buf, len, cap, dname, 0755u, 0u, mtime, '5') != 0) return -1;
            if (log) { (void)yam_sb_append_str(log, dname); (void)yam_sb_append_str(log, "\n"); }
        }
        char **names = NULL;
        size_t cnt = 0;
        if (yam_fs_listdir(path, &names, &cnt) != 0) return -1;
        int rc = 0;
        for (size_t i = 0; i < cnt; i++) {
            char cp[1024], ca[128];
            size_t pl = strlen(path), nl = strlen(names[i]);
            if (pl + 2u + nl >= sizeof(cp)) { rc = -1; break; }
            memcpy(cp, path, pl);
            if (pl > 0 && cp[pl - 1u] != '/') cp[pl++] = '/';
            memcpy(cp + pl, names[i], nl + 1u);

            size_t al = strlen(arc_name);
            if (al + 2u + nl >= sizeof(ca)) { rc = -1; break; }
            if (al > 0) {
                memcpy(ca, arc_name, al);
                if (ca[al - 1u] != '/') ca[al++] = '/';
            }
            memcpy(ca + al, names[i], nl + 1u);

            if (tar_add_path(cp, ca, buf, len, cap, log) != 0) { rc = -1; break; }
        }
        yam_fs_free_list(names, cnt);
        return rc;
    }

    uint8_t *data = NULL;
    size_t dlen = 0;
    if (yam_fs_read_file(path, &data, &dlen) != 0) return -1;
    uint32_t fmode = (mode & 0111u) ? 0755u : 0644u;
    int rc = tar_emit_header(buf, len, cap, arc_name, fmode, dlen, mtime, '0');
    if (rc == 0 && dlen > 0) rc = tar_buf_add(buf, len, cap, data, dlen);
    free(data);
    if (rc == 0) {
        size_t rem = (512u - (dlen % 512u)) % 512u;
        if (rem > 0) {
            uint8_t z[512];
            memset(z, 0, rem);
            rc = tar_buf_add(buf, len, cap, z, rem);
        }
        if (log) { (void)yam_sb_append_str(log, arc_name); (void)yam_sb_append_str(log, "\n"); }
    }
    return rc;
}

int yam_tar_create(int n_paths, const char **paths, int gzip,
                   const char *archive_path, char *out_log, size_t log_cap,
                   char *err, size_t err_cap) {
    uint8_t *tar = NULL;
    size_t tlen = 0, tcap = 0;
    yam_strbuf_t log = {0};

    for (int i = 0; i < n_paths; i++) {
        if (tar_add_path(paths[i], paths[i], &tar, &tlen, &tcap, &log) != 0) {
            free(tar);
            yam_sb_free(&log);
            set_err(err, err_cap, "failed adding path to tar archive");
            return -1;
        }
    }
    uint8_t eof[1024];
    memset(eof, 0, sizeof(eof));
    if (tar_buf_add(&tar, &tlen, &tcap, eof, sizeof(eof)) != 0) {
        free(tar); yam_sb_free(&log); return -1;
    }

    int rc = -1;
    if (gzip) {
        uint8_t *gz = NULL;
        size_t gzl = 0;
        if (yam_gzip_compress(tar, tlen, NULL, &gz, &gzl) == 0) {
            rc = yam_fs_write_file_atomic(archive_path, gz, gzl, 0644u);
            free(gz);
        }
    } else {
        rc = yam_fs_write_file_atomic(archive_path, tar, tlen, 0644u);
    }
    free(tar);
    if (out_log && log_cap > 0 && log.data) {
        size_t cl = log.len < log_cap - 1u ? log.len : log_cap - 1u;
        memcpy(out_log, log.data, cl);
        out_log[cl] = '\0';
    }
    yam_sb_free(&log);
    if (rc != 0) set_err(err, err_cap, "failed writing archive file");
    return rc;
}

static int tar_is_safe_entry(const char *name) {
    if (!name || !name[0]) return 0;
    size_t len = strlen(name);
    char copy[256];
    if (len >= sizeof(copy)) return 0;
    memcpy(copy, name, len + 1u);
    while (len > 0 && copy[len - 1u] == '/') copy[--len] = '\0';
    if (len == 0) return 0;
    return yam_git_is_safe_relpath(copy);
}

int yam_tar_extract(const char *archive_path, const char *dest_dir,
                    int gzip, int list_only,
                    char *out_log, size_t log_cap,
                    char *err, size_t err_cap) {
    uint8_t *raw = NULL;
    size_t rlen = 0;
    if (yam_fs_read_file(archive_path, &raw, &rlen) != 0) {
        set_err(err, err_cap, "cannot read archive file");
        return -1;
    }

    uint8_t *tar = raw;
    size_t tlen = rlen;
    int free_tar = 0;
    int is_gz = gzip || (rlen >= 2u && raw[0] == 0x1Fu && raw[1] == 0x8Bu);
    if (is_gz) {
        uint8_t *plain = NULL;
        size_t plen = 0;
        if (yam_gzip_decompress(raw, rlen, &plain, &plen, YAM_ZLIB_DEFAULT_MAX_OUT) != 0) {
            free(raw);
            set_err(err, err_cap, "gzip decompression / CRC-32 failed");
            return -1;
        }
        free(raw);
        tar = plain;
        tlen = plen;
        free_tar = 1;
    }

    yam_strbuf_t log = {0};
    size_t pos = 0;
    int rc = 0;
    while (pos + 512u <= tlen) {
        const uint8_t *hdr = tar + pos;
        if (tar_is_zero_block(hdr)) break;
        pos += 512u;

        /* Verify header checksum */
        uint32_t exp_sum = (uint32_t)parse_octal(hdr + 148u, 8u);
        uint32_t act_sum = 0;
        for (size_t i = 0; i < 512u; i++) {
            act_sum += (i >= 148u && i < 156u) ? (uint32_t)' ' : (uint32_t)hdr[i];
        }
        if (act_sum != exp_sum) {
            set_err(err, err_cap, "tar header checksum mismatch");
            rc = -1;
            break;
        }

        char name[256];
        memset(name, 0, sizeof(name));
        char prefix[156], base[101];
        memcpy(base, hdr, 100u); base[100] = '\0';
        memcpy(prefix, hdr + 345u, 155u); prefix[155] = '\0';
        if (prefix[0] && memcmp(hdr + 257u, "ustar", 5u) == 0) {
            size_t pl = strlen(prefix), bl = strlen(base);
            if (pl + 1u + bl < sizeof(name)) {
                memcpy(name, prefix, pl);
                name[pl] = '/';
                memcpy(name + pl + 1u, base, bl + 1u);
            }
        } else {
            memcpy(name, base, strlen(base) + 1u);
        }

        uint64_t fsz = parse_octal(hdr + 124u, 12u);
        uint32_t fmode = (uint32_t)parse_octal(hdr + 100u, 8u);
        char type = (char)hdr[156u];
        if (type == '\0') type = '0';

        if (!tar_is_safe_entry(name)) {
            set_err(err, err_cap, "blocked unsafe tar path traversal entry");
            rc = -1;
            break;
        }
        if (pos + fsz > tlen) {
            set_err(err, err_cap, "truncated tar archive entry");
            rc = -1;
            break;
        }

        if (list_only) {
            (void)yam_sb_append_str(&log, name);
            (void)yam_sb_append_str(&log, "\n");
        } else {
            char dst[1024];
            size_t dl = strlen(dest_dir ? dest_dir : ".");
            size_t nl = strlen(name);
            if (dl + 2u + nl >= sizeof(dst)) { rc = -1; break; }
            memcpy(dst, dest_dir ? dest_dir : ".", dl);
            if (dl > 0 && dst[dl - 1u] != '/') dst[dl++] = '/';
            memcpy(dst + dl, name, nl + 1u);
            if (type == '5') {
                (void)yam_fs_mkdir_p(dst, 0755u);
            } else if (type == '0') {
                if (yam_fs_write_file_atomic(dst, tar + pos, (size_t)fsz,
                                             (fmode & 0111u) ? 0755u : 0644u) != 0) {
                    set_err(err, err_cap, "failed extracting tar file");
                    rc = -1;
                    break;
                }
            }
            (void)yam_sb_append_str(&log, name);
            (void)yam_sb_append_str(&log, "\n");
        }
        size_t padded = (size_t)((fsz + 511u) & ~511ULL);
        pos += padded;
    }

    if (free_tar) free(tar);
    else free(raw);
    if (out_log && log_cap > 0 && log.data) {
        size_t cl = log.len < log_cap - 1u ? log.len : log_cap - 1u;
        memcpy(out_log, log.data, cl);
        out_log[cl] = '\0';
    }
    yam_sb_free(&log);
    return rc;
}

int yam_tar_run_argv(int argc, const char **argv,
                     char **out_buf, size_t *out_len,
                     char *err, size_t err_cap) {
    *out_buf = NULL; *out_len = 0;
    if (argc < 1) { set_err(err, err_cap, "usage: tar|gzip|gunzip ..."); return 2; }
    const char *prog = argv[0];

    if (strcmp(prog, "gzip") == 0 || strcmp(prog, "gunzip") == 0) {
        int decomp = (strcmp(prog, "gunzip") == 0);
        int keep = 0;
        const char *file = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "-d") == 0) decomp = 1;
            else if (strcmp(argv[i], "-k") == 0) keep = 1;
            else if (!file) file = argv[i];
        }
        if (!file) { set_err(err, err_cap, "missing file operand"); return 2; }
        uint8_t *in = NULL; size_t ilen = 0;
        if (yam_fs_read_file(file, &in, &ilen) != 0) { set_err(err, err_cap, "cannot read file"); return 1; }
        uint8_t *out = NULL; size_t olen = 0;
        int rc = decomp ? yam_gzip_decompress(in, ilen, &out, &olen, YAM_ZLIB_DEFAULT_MAX_OUT)
                        : yam_gzip_compress(in, ilen, file, &out, &olen);
        free(in);
        if (rc != 0) { set_err(err, err_cap, decomp ? "invalid gzip stream" : "gzip compress failed"); return 1; }
        char dpath[1024];
        size_t fl = strlen(file);
        if (decomp) {
            if (fl > 3u && strcmp(file + fl - 3u, ".gz") == 0) {
                memcpy(dpath, file, fl - 3u); dpath[fl - 3u] = '\0';
            } else { memcpy(dpath, file, fl); memcpy(dpath + fl, ".out", 5u); }
        } else {
            memcpy(dpath, file, fl); memcpy(dpath + fl, ".gz", 4u);
        }
        rc = yam_fs_write_file_atomic(dpath, out, olen, 0644u);
        free(out);
        if (rc == 0 && !keep) (void)yam_fs_unlink(file);
        return rc == 0 ? 0 : 1;
    }

    /* tar */
    int create = 0, extract = 0, list = 0, gzip = 0;
    const char *archive = NULL;
    const char *dest = ".";
    const char *items[64];
    int n_items = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (a[0] == '-' && a[1] != '\0' && strcmp(a, "-C") != 0) {
            for (const char *c = a + 1; *c; c++) {
                if (*c == 'c') create = 1;
                else if (*c == 'x') extract = 1;
                else if (*c == 't') list = 1;
                else if (*c == 'z') gzip = 1;
                else if (*c == 'f' && i + 1 < argc) { archive = argv[++i]; break; }
            }
        } else if (strcmp(a, "-C") == 0 && i + 1 < argc) {
            dest = argv[++i];
        } else if (!archive && (create || extract || list)) {
            archive = a;
        } else if (n_items < 64) {
            items[n_items++] = a;
        }
    }
    if (!archive) { set_err(err, err_cap, "usage: tar -cf|-xf|-tf|-czf|-xzf|-tzf <archive> [-C dir] [paths...]"); return 2; }
    char *log = (char *)malloc(32768u);
    if (!log) return 1;
    log[0] = '\0';
    int rc = -1;
    if (create) rc = yam_tar_create(n_items, items, gzip, archive, log, 32768u, err, err_cap);
    else if (extract) rc = yam_tar_extract(archive, dest, gzip, 0, log, 32768u, err, err_cap);
    else if (list) rc = yam_tar_extract(archive, dest, gzip, 1, log, 32768u, err, err_cap);
    else set_err(err, err_cap, "specify -c, -x, or -t");
    *out_buf = log;
    *out_len = strlen(log);
    return rc == 0 ? 0 : 1;
}
