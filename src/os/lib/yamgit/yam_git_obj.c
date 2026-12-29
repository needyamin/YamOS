/* ============================================================================
 * Native YamGit — Object Database, Refs, Config & Cross-Platform FS Layer
 * ============================================================================ */
#include "yam_git.h"
#include "yam_zlib.h"

#ifdef YAM_HOST_TEST
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#else
#ifndef SIZE_MAX
#define SIZE_MAX (~(size_t)0)
#endif
#include "../libyam/syscall.h"
void  *malloc(size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
char  *strncpy(char *dst, const char *src, size_t n);
int    close(int fd);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int    rename(const char *oldpath, const char *newpath);
#endif

#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include "mbedtls/sha1.h"

void yam_git_set_err(yam_git_ctx_t *ctx, const char *msg) {
    if (!ctx) return;
    if (!msg) msg = "yamgit error";
    size_t n = strlen(msg);
    if (n >= sizeof(ctx->err)) n = sizeof(ctx->err) - 1u;
    memcpy(ctx->err, msg, n);
    ctx->err[n] = '\0';
}

int yam_sb_append(yam_strbuf_t *sb, const char *s, size_t n) {
    if (!sb) return 0;
    if (n == 0) return 0;
    if (sb->len + n + 1u > sb->cap) {
        size_t nc = sb->cap ? sb->cap : 512u;
        while (nc < sb->len + n + 1u) {
            if (nc > (~(size_t)0) / 2u) { nc = sb->len + n + 1u; break; }
            nc *= 2u;
        }
        char *nb = (char *)realloc(sb->data, nc);
        if (!nb) return -1;
        sb->data = nb;
        sb->cap = nc;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

int yam_sb_append_str(yam_strbuf_t *sb, const char *s) {
    return s ? yam_sb_append(sb, s, strlen(s)) : 0;
}

void yam_sb_free(yam_strbuf_t *sb) {
    if (sb && sb->data) free(sb->data);
    if (sb) { sb->data = NULL; sb->len = 0; sb->cap = 0; }
}

void yam_oid_to_hex(const yam_oid_t *oid, char out[41]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        out[i * 2] = hx[(oid->b[i] >> 4) & 0xFu];
        out[i * 2 + 1] = hx[oid->b[i] & 0xFu];
    }
    out[40] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int yam_oid_from_hex(const char *hex, yam_oid_t *out) {
    if (!hex || !out || strlen(hex) < 40u) return -1;
    for (int i = 0; i < 20; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out->b[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int yam_oid_cmp(const yam_oid_t *a, const yam_oid_t *b) {
    return memcmp(a->b, b->b, 20u);
}

int yam_oid_is_zero(const yam_oid_t *a) {
    uint8_t z = 0;
    for (int i = 0; i < 20; i++) z |= a->b[i];
    return z == 0;
}

void yam_sha1_bytes(const uint8_t *data, size_t len, uint8_t out[20]) {
    mbedtls_sha1(data, len, out);
}

const char *yam_git_type_name(int type) {
    switch (type) {
        case YAM_OBJ_COMMIT: return "commit";
        case YAM_OBJ_TREE:   return "tree";
        case YAM_OBJ_BLOB:   return "blob";
        case YAM_OBJ_TAG:    return "tag";
        default:             return "unknown";
    }
}

int yam_git_type_from_name(const char *name) {
    if (!name) return -1;
    if (strcmp(name, "commit") == 0) return YAM_OBJ_COMMIT;
    if (strcmp(name, "tree") == 0)   return YAM_OBJ_TREE;
    if (strcmp(name, "blob") == 0)   return YAM_OBJ_BLOB;
    if (strcmp(name, "tag") == 0)    return YAM_OBJ_TAG;
    return -1;
}

/* ============================================================================
 * Cross-platform FS helpers
 * ============================================================================ */
int yam_fs_mkdir_p(const char *path, uint32_t mode) {
    if (!path || !path[0]) return -1;
    char tmp[1024];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
#ifdef YAM_HOST_TEST
            (void)mkdir(tmp, (mode_t)mode);
#else
            (void)syscall2(SYS_MKDIR, (uint64_t)(uintptr_t)tmp, mode);
#endif
            tmp[i] = '/';
        }
    }
#ifdef YAM_HOST_TEST
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) return -1;
#else
    int64_t rc = (int64_t)syscall2(SYS_MKDIR, (uint64_t)(uintptr_t)tmp, mode);
    if (rc < 0 && !yam_fs_exists(tmp)) return -1;
#endif
    return 0;
}

int yam_fs_read_file(const char *path, uint8_t **out, size_t *out_len) {
    if (!path || !out || !out_len) return -1;
#ifdef YAM_HOST_TEST
    int fd = open(path, O_RDONLY);
#else
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)path, 0);
#endif
    if (fd < 0) return -1;
    size_t cap = 4096u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { close(fd); return -1; }
    size_t len = 0;
    for (;;) {
        if (len + 2048u >= cap) {
            if (cap >= 64u * 1024u * 1024u) break;
            size_t nc = cap * 2u;
            uint8_t *nb = (uint8_t *)realloc(buf, nc);
            if (!nb) { free(buf); close(fd); return -1; }
            buf = nb;
            cap = nc;
        }
#ifdef YAM_HOST_TEST
        ssize_t n = read(fd, buf + len, cap - 1u - len);
#else
        int64_t n = read(fd, buf + len, cap - 1u - len);
#endif
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return 0;
}

static int yam_fs_ensure_parent(const char *path) {
    char tmp[1024];
    size_t n = strlen(path);
    if (n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1u);
    for (size_t i = n; i > 0; i--) {
        if (tmp[i - 1] == '/') {
            if (i == 1) return 0;
            tmp[i - 1] = '\0';
            return yam_fs_mkdir_p(tmp, 0755u);
        }
    }
    return 0;
}

int yam_fs_write_file_atomic(const char *path, const uint8_t *data, size_t len, uint32_t mode) {
    if (!path || (!data && len > 0)) return -1;
    if (yam_fs_ensure_parent(path) != 0) return -1;
    char tmpp[1040];
    size_t n = strlen(path);
    if (n + 10u >= sizeof(tmpp)) return -1;
    memcpy(tmpp, path, n);
    memcpy(tmpp + n, ".yamtmp", 8u);

#ifdef YAM_HOST_TEST
    int fd = open(tmpp, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); (void)unlink(tmpp); return -1; }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmpp, path) != 0) { (void)unlink(tmpp); return -1; }
    return 0;
#else
    int fd = (int)(int64_t)syscall3(SYS_OPEN, (uint64_t)(uintptr_t)tmpp,
                                    0x0001u | 0x0040u | 0x0200u, mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        int64_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); (void)syscall1(SYS_UNLINK, (uint64_t)(uintptr_t)tmpp); return -1; }
        off += (size_t)w;
    }
    close(fd);
    /* YamOS rename() intentionally refuses existing destinations; replace cleanly. */
    if (yam_fs_exists(path)) {
        (void)syscall1(SYS_UNLINK, (uint64_t)(uintptr_t)path);
    }
    if (rename(tmpp, path) != 0) {
        (void)syscall1(SYS_UNLINK, (uint64_t)(uintptr_t)tmpp);
        /* Direct overwrite fallback for filesystems where rename is restricted */
        int dfd = (int)(int64_t)syscall3(SYS_OPEN, (uint64_t)(uintptr_t)path,
                                         0x0001u | 0x0040u | 0x0200u, mode);
        if (dfd < 0) return -1;
        off = 0;
        while (off < len) {
            int64_t w = write(dfd, data + off, len - off);
            if (w <= 0) { close(dfd); return -1; }
            off += (size_t)w;
        }
        close(dfd);
    }
    return 0;
#endif
}

int yam_fs_exists(const char *path) {
    if (!path || !path[0]) return 0;
#ifdef YAM_HOST_TEST
    struct stat st;
    return stat(path, &st) == 0;
#else
    yam_stat_t st;
    return (int64_t)syscall2(SYS_STAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&st) == 0;
#endif
}

int yam_fs_unlink(const char *path) {
#ifdef YAM_HOST_TEST
    return unlink(path);
#else
    return (int)(int64_t)syscall1(SYS_UNLINK, (uint64_t)(uintptr_t)path);
#endif
}

int yam_fs_stat_info(const char *path, uint32_t *size_out, uint32_t *mtime_out,
                     uint32_t *mode_out, uint32_t *ino_out) {
#ifdef YAM_HOST_TEST
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    if (size_out) *size_out = (uint32_t)st.st_size;
    if (mtime_out) *mtime_out = (uint32_t)st.st_mtime;
    if (mode_out) *mode_out = (uint32_t)st.st_mode;
    if (ino_out) *ino_out = (uint32_t)st.st_ino;
    return 0;
#else
    yam_stat_t st;
    if ((int64_t)syscall2(SYS_STAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&st) != 0) return -1;
    if (size_out) *size_out = (uint32_t)st.size;
    if (mtime_out) *mtime_out = (uint32_t)st.mtime;
    if (mode_out) *mode_out = st.mode;
    if (ino_out) *ino_out = (uint32_t)st.ino;
    return 0;
#endif
}

int yam_fs_listdir(const char *dir, char ***names_out, size_t *count_out) {
    *names_out = NULL;
    *count_out = 0;
    char **list = NULL;
    size_t count = 0, cap = 0;
#ifdef YAM_HOST_TEST
    DIR *d = opendir(dir);
    if (!d) return -1;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (count == cap) {
            size_t nc = cap ? cap * 2u : 16u;
            char **nl = (char **)realloc(list, nc * sizeof(char *));
            if (!nl) { closedir(d); yam_fs_free_list(list, count); return -1; }
            list = nl; cap = nc;
        }
        size_t l = strlen(ent->d_name);
        char *dup = (char *)malloc(l + 1u);
        if (!dup) { closedir(d); yam_fs_free_list(list, count); return -1; }
        memcpy(dup, ent->d_name, l + 1u);
        list[count++] = dup;
    }
    closedir(d);
    *names_out = list;
    *count_out = count;
    return 0;
#else
    for (uint32_t idx = 0; idx < 1024u; idx++) {
        yam_dirent_t ent;
        memset(&ent, 0, sizeof(ent));
        if ((int64_t)syscall3(SYS_READDIR, (uint64_t)(uintptr_t)dir,
                              (uint64_t)idx, (uint64_t)(uintptr_t)&ent) < 0) {
            break;
        }
        if (strcmp(ent.name, ".") == 0 || strcmp(ent.name, "..") == 0) continue;
        if (count == cap) {
            size_t nc = cap ? cap * 2u : 16u;
            char **nl = (char **)realloc(list, nc * sizeof(char *));
            if (!nl) { yam_fs_free_list(list, count); return -1; }
            list = nl; cap = nc;
        }
        size_t l = strlen(ent.name);
        char *dup = (char *)malloc(l + 1u);
        if (!dup) { yam_fs_free_list(list, count); return -1; }
        memcpy(dup, ent.name, l + 1u);
        list[count++] = dup;
    }
    *names_out = list;
    *count_out = count;
    return 0;
#endif
}

void yam_fs_free_list(char **names, size_t count) {
    if (!names) return;
    for (size_t i = 0; i < count; i++) free(names[i]);
    free(names);
}

int yam_fs_getcwd(char *buf, size_t cap) {
    if (!buf || cap < 2u) return -1;
#ifdef YAM_HOST_TEST
    return getcwd(buf, cap) ? 0 : -1;
#else
    int64_t rc = (int64_t)syscall2(SYS_GETCWD, (uint64_t)(uintptr_t)buf, cap);
    if (rc < 0) { buf[0] = '/'; buf[1] = '\0'; return -1; }
    buf[cap - 1u] = '\0';
    return 0;
#endif
}

int64_t yam_fs_unix_time(void) {
#ifdef YAM_HOST_TEST
    return (int64_t)time(NULL);
#else
    yam_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, 0, (uint64_t)(uintptr_t)&ts) != 0) return 1766400000LL;
    return (int64_t)ts.tv_sec;
#endif
}

const char *yam_fs_getenv(const char *name) {
#ifdef YAM_HOST_TEST
    return getenv(name);
#else
    (void)name;
    return NULL;
#endif
}

static int ieq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return 0;
    }
    return 1;
}

/* Reject path traversal, absolute paths, backslashes, and .git injection */
int yam_git_is_safe_relpath(const char *rel) {
    if (!rel || !rel[0]) return 0;
    if (rel[0] == '/' || rel[0] == '\\') return 0;
    const char *p = rel;
    while (*p) {
        const char *start = p;
        while (*p && *p != '/') {
            if (*p == '\\') return 0;
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == 0) return 0;
        if (len == 1 && start[0] == '.') return 0;
        if (len == 2 && start[0] == '.' && start[1] == '.') return 0;
        if (len == 4 && ieq_n(start, ".git", 4u)) return 0;
        if (*p == '/') {
            p++;
            if (!*p) return 0; /* trailing slash */
        }
    }
    return 1;
}

/* ============================================================================
 * Object Database (Loose + Pack v2 fallback)
 * ============================================================================ */
static size_t fmt_u64(uint64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1u; }
    char rev[24];
    int r = 0;
    while (v > 0) { rev[r++] = (char)('0' + (v % 10u)); v /= 10u; }
    size_t n = 0;
    while (r > 0) out[n++] = rev[--r];
    out[n] = '\0';
    return n;
}

static uint8_t *build_raw_object(int type, const uint8_t *data, size_t len, size_t *raw_len_out) {
    const char *tname = yam_git_type_name(type);
    char lbuf[32];
    size_t ln = fmt_u64((uint64_t)len, lbuf);
    size_t tn = strlen(tname);
    size_t hdr_len = tn + 1u + ln + 1u;
    uint8_t *raw = (uint8_t *)malloc(hdr_len + len);
    if (!raw) return NULL;
    memcpy(raw, tname, tn);
    raw[tn] = ' ';
    memcpy(raw + tn + 1u, lbuf, ln);
    raw[tn + 1u + ln] = '\0';
    if (len > 0) memcpy(raw + hdr_len, data, len);
    *raw_len_out = hdr_len + len;
    return raw;
}

int yam_git_hash_object(int type, const uint8_t *data, size_t len, yam_oid_t *oid_out) {
    size_t raw_len = 0;
    uint8_t *raw = build_raw_object(type, data, len, &raw_len);
    if (!raw) return -1;
    yam_sha1_bytes(raw, raw_len, oid_out->b);
    free(raw);
    return 0;
}

static int build_obj_path(const char *gitdir, const yam_oid_t *oid, char *out, size_t cap) {
    char hex[41];
    yam_oid_to_hex(oid, hex);
    size_t gd = strlen(gitdir);
    if (gd + 52u >= cap) return -1;
    size_t p = 0;
    memcpy(out + p, gitdir, gd); p += gd;
    memcpy(out + p, "/objects/", 9u); p += 9u;
    out[p++] = hex[0]; out[p++] = hex[1]; out[p++] = '/';
    memcpy(out + p, hex + 2, 38u); p += 38u;
    out[p] = '\0';
    return 0;
}

int yam_git_odb_write(const char *gitdir, int type, const uint8_t *data, size_t len,
                      yam_oid_t *oid_out) {
    size_t raw_len = 0;
    uint8_t *raw = build_raw_object(type, data, len, &raw_len);
    if (!raw) return -1;
    yam_oid_t oid;
    yam_sha1_bytes(raw, raw_len, oid.b);
    if (oid_out) *oid_out = oid;

    char path[1024];
    if (build_obj_path(gitdir, &oid, path, sizeof(path)) != 0) {
        free(raw);
        return -1;
    }
    if (yam_fs_exists(path)) {
        free(raw);
        return 0;
    }
    uint8_t *zbuf = NULL;
    size_t zlen = 0;
    int rc = yam_zlib_deflate(raw, raw_len, &zbuf, &zlen);
    free(raw);
    if (rc != 0) return -1;
    rc = yam_fs_write_file_atomic(path, zbuf, zlen, 0444u);
    free(zbuf);
    return rc;
}

static int parse_loose_object(const uint8_t *raw, size_t raw_len,
                              int *type_out, uint8_t **data_out, size_t *len_out) {
    size_t sp = 0;
    while (sp < raw_len && raw[sp] != ' ') sp++;
    if (sp >= raw_len || sp > 16u) return -1;
    char tname[20];
    memcpy(tname, raw, sp);
    tname[sp] = '\0';
    int type = yam_git_type_from_name(tname);
    if (type < 0) return -1;
    size_t nul = sp + 1u;
    size_t declared = 0;
    while (nul < raw_len && raw[nul] != '\0') {
        if (raw[nul] < '0' || raw[nul] > '9') return -1;
        declared = declared * 10u + (size_t)(raw[nul] - '0');
        nul++;
    }
    if (nul >= raw_len) return -1;
    size_t body_off = nul + 1u;
    if (body_off + declared != raw_len) return -1;
    uint8_t *body = (uint8_t *)malloc(declared + 1u);
    if (!body) return -1;
    if (declared > 0) memcpy(body, raw + body_off, declared);
    body[declared] = '\0';
    if (type_out) *type_out = type;
    if (data_out) *data_out = body;
    else free(body);
    if (len_out) *len_out = declared;
    return 0;
}

int yam_git_odb_read(const char *gitdir, const yam_oid_t *oid,
                     int *type_out, uint8_t **data_out, size_t *len_out) {
    char path[1024];
    if (build_obj_path(gitdir, oid, path, sizeof(path)) == 0 && yam_fs_exists(path)) {
        uint8_t *zbuf = NULL;
        size_t zlen = 0;
        if (yam_fs_read_file(path, &zbuf, &zlen) == 0) {
            uint8_t *raw = NULL;
            size_t raw_len = 0;
            int irc = yam_zlib_inflate(zbuf, zlen, NULL, &raw, &raw_len, YAM_ZLIB_DEFAULT_MAX_OUT);
            free(zbuf);
            if (irc == 0) {
                int prc = parse_loose_object(raw, raw_len, type_out, data_out, len_out);
                free(raw);
                if (prc == 0) return 0;
            }
        }
    }

    /* Fallback: scan .git/objects/pack for .idx files */
    char pdir[1024];
    size_t gd = strlen(gitdir);
    if (gd + 16u >= sizeof(pdir)) return -1;
    memcpy(pdir, gitdir, gd);
    memcpy(pdir + gd, "/objects/pack", 14u);
    char **names = NULL;
    size_t n = 0;
    if (yam_fs_listdir(pdir, &names, &n) == 0) {
        int found = -1;
        for (size_t i = 0; i < n; i++) {
            size_t nl = strlen(names[i]);
            if (nl > 4u && strcmp(names[i] + nl - 4u, ".idx") == 0) {
                char idxp[1024], packp[1024];
                size_t pdl = strlen(pdir);
                if (pdl + nl + 4u < sizeof(idxp)) {
                    memcpy(idxp, pdir, pdl); idxp[pdl] = '/';
                    memcpy(idxp + pdl + 1u, names[i], nl + 1u);
                    memcpy(packp, idxp, pdl + 1u + nl - 4u);
                    memcpy(packp + pdl + 1u + nl - 4u, ".pack", 6u);
                    if (yam_git_read_object_from_pack(gitdir, packp, idxp, oid,
                                                      type_out, data_out, len_out) == 0) {
                        found = 0;
                        break;
                    }
                }
            }
        }
        yam_fs_free_list(names, n);
        return found;
    }
    return -1;
}

int yam_git_odb_exists(const char *gitdir, const yam_oid_t *oid) {
    char path[1024];
    if (build_obj_path(gitdir, oid, path, sizeof(path)) == 0 && yam_fs_exists(path)) {
        return 1;
    }
    int type = 0;
    size_t len = 0;
    if (yam_git_odb_read(gitdir, oid, &type, NULL, &len) == 0) return 1;
    return 0;
}

/* ============================================================================
 * Refs & HEAD
 * ============================================================================ */
static int join_path(const char *a, const char *b, char *out, size_t cap) {
    size_t la = strlen(a), lb = strlen(b);
    if (la + 1u + lb + 1u > cap) return -1;
    memcpy(out, a, la);
    out[la] = '/';
    memcpy(out + la + 1u, b, lb + 1u);
    return 0;
}

int yam_git_read_ref(const char *gitdir, const char *refname, yam_oid_t *oid_out) {
    char path[1024];
    if (join_path(gitdir, refname, path, sizeof(path)) == 0) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (yam_fs_read_file(path, &buf, &len) == 0) {
            char *s = (char *)buf;
            while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ')) {
                s[--len] = '\0';
            }
            if (len > 5u && memcmp(s, "ref: ", 5u) == 0) {
                char target[256];
                size_t tl = len - 5u;
                if (tl >= sizeof(target)) { free(buf); return -1; }
                memcpy(target, s + 5u, tl + 1u);
                free(buf);
                return yam_git_read_ref(gitdir, target, oid_out);
            }
            int rc = yam_oid_from_hex(s, oid_out);
            free(buf);
            return rc;
        }
    }

    /* Check packed-refs */
    if (join_path(gitdir, "packed-refs", path, sizeof(path)) == 0) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (yam_fs_read_file(path, &buf, &len) == 0) {
            char *p = (char *)buf;
            while (*p) {
                if (*p == '#' || *p == '^') {
                    while (*p && *p != '\n') p++;
                    if (*p) p++;
                    continue;
                }
                char *le = p;
                while (*le && *le != '\n' && *le != '\r') le++;
                char saved = *le;
                *le = '\0';
                if ((size_t)(le - p) > 41u && p[40] == ' ' && strcmp(p + 41, refname) == 0) {
                    int rc = yam_oid_from_hex(p, oid_out);
                    free(buf);
                    return rc;
                }
                p = saved ? (le + 1) : le;
            }
            free(buf);
        }
    }
    return -1;
}

int yam_git_write_ref(const char *gitdir, const char *refname, const yam_oid_t *oid) {
    char path[1024];
    if (join_path(gitdir, refname, path, sizeof(path)) != 0) return -1;
    char hex[42];
    yam_oid_to_hex(oid, hex);
    hex[40] = '\n';
    hex[41] = '\0';
    return yam_fs_write_file_atomic(path, (const uint8_t *)hex, 41u, 0644u);
}

int yam_git_write_symref(const char *gitdir, const char *symref, const char *target) {
    char path[1024];
    if (join_path(gitdir, symref, path, sizeof(path)) != 0) return -1;
    char buf[300];
    size_t tl = strlen(target);
    if (tl + 8u >= sizeof(buf)) return -1;
    memcpy(buf, "ref: ", 5u);
    memcpy(buf + 5u, target, tl);
    buf[5u + tl] = '\n';
    return yam_fs_write_file_atomic(path, (const uint8_t *)buf, 6u + tl, 0644u);
}

int yam_git_resolve_head(const char *gitdir, char *branch_ref_out, size_t cap,
                         yam_oid_t *oid_out) {
    if (branch_ref_out && cap > 0) branch_ref_out[0] = '\0';
    if (oid_out) memset(oid_out, 0, sizeof(*oid_out));
    char path[1024];
    if (join_path(gitdir, "HEAD", path, sizeof(path)) != 0) return -1;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) return -1;
    char *s = (char *)buf;
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ')) {
        s[--len] = '\0';
    }
    if (len > 5u && memcmp(s, "ref: ", 5u) == 0) {
        if (branch_ref_out && cap > 0) {
            size_t tl = len - 5u;
            if (tl >= cap) tl = cap - 1u;
            memcpy(branch_ref_out, s + 5u, tl);
            branch_ref_out[tl] = '\0';
        }
        if (oid_out) {
            if (yam_git_read_ref(gitdir, s + 5u, oid_out) != 0) {
                memset(oid_out, 0, sizeof(*oid_out));
            }
        }
        free(buf);
        return 0;
    }
    int rc = oid_out ? yam_oid_from_hex(s, oid_out) : 0;
    free(buf);
    return rc;
}

/* ============================================================================
 * INI Config (.git/config & /root/.yamgitconfig)
 * ============================================================================ */
static int cfg_match_header(const char *line, const char *section, const char *sub) {
    while (*line == ' ' || *line == '\t') line++;
    if (*line != '[') return 0;
    line++;
    size_t sl = strlen(section);
    if (!ieq_n(line, section, sl)) return 0;
    line += sl;
    if (!sub || !sub[0]) {
        while (*line == ' ' || *line == '\t') line++;
        return *line == ']';
    }
    if (*line != ' ' && *line != '\t') return 0;
    while (*line == ' ' || *line == '\t') line++;
    if (*line != '"') return 0;
    line++;
    size_t subl = strlen(sub);
    if (strncmp(line, sub, subl) != 0) return 0;
    line += subl;
    if (*line != '"') return 0;
    line++;
    while (*line == ' ' || *line == '\t') line++;
    return *line == ']';
}

static int cfg_read_file(const char *path, const char *section, const char *sub,
                         const char *key, char *val_out, size_t cap) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) return -1;
    int in_sec = 0;
    size_t kl = strlen(key);
    char *p = (char *)buf;
    while (*p) {
        char *le = p;
        while (*le && *le != '\n' && *le != '\r') le++;
        char saved = *le;
        *le = '\0';
        char *t = p;
        while (*t == ' ' || *t == '\t') t++;
        if (*t == '[') {
            in_sec = cfg_match_header(t, section, sub);
        } else if (in_sec && *t != '#' && *t != ';') {
            char *eq = t;
            while (*eq && *eq != '=') eq++;
            if (*eq == '=') {
                char *ke = eq;
                while (ke > t && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
                if ((size_t)(ke - t) == kl && ieq_n(t, key, kl)) {
                    char *vs = eq + 1;
                    while (*vs == ' ' || *vs == '\t') vs++;
                    char *ve = vs + strlen(vs);
                    while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                    size_t vl = (size_t)(ve - vs);
                    if (vl >= cap) vl = cap - 1u;
                    memcpy(val_out, vs, vl);
                    val_out[vl] = '\0';
                    free(buf);
                    return 0;
                }
            }
        }
        p = saved ? (le + 1) : le;
    }
    free(buf);
    return -1;
}

int yam_git_config_get(const char *gitdir, const char *section, const char *sub,
                       const char *key, char *val_out, size_t cap) {
    if (gitdir && gitdir[0]) {
        char cfg[1024];
        if (join_path(gitdir, "config", cfg, sizeof(cfg)) == 0 &&
            cfg_read_file(cfg, section, sub, key, val_out, cap) == 0) {
            return 0;
        }
    }
    const char *home = yam_fs_getenv("HOME");
    if (!home || !home[0]) home = "/home/root";
    char gcfg[512];
    if (join_path(home, ".yamgitconfig", gcfg, sizeof(gcfg)) == 0 &&
        cfg_read_file(gcfg, section, sub, key, val_out, cap) == 0) {
        return 0;
    }
    return -1;
}

int yam_git_config_set(const char *cfg_path, const char *section, const char *sub,
                       const char *key, const char *val) {
    uint8_t *buf = NULL;
    size_t len = 0;
    int has = (yam_fs_read_file(cfg_path, &buf, &len) == 0);
    yam_strbuf_t out = {0};
    int in_sec = 0;
    int replaced = 0;
    int saw_sec = 0;
    size_t kl = strlen(key);

    if (has) {
        char *p = (char *)buf;
        while (*p) {
            char *le = p;
            while (*le && *le != '\n') le++;
            int has_nl = (*le == '\n');
            char *line_end = le;
            if (line_end > p && line_end[-1] == '\r') line_end--;
            char saved = *line_end;
            *line_end = '\0';

            char *t = p;
            while (*t == ' ' || *t == '\t') t++;
            if (*t == '[') {
                if (in_sec && !replaced) {
                    (void)yam_sb_append_str(&out, "\t");
                    (void)yam_sb_append_str(&out, key);
                    (void)yam_sb_append_str(&out, " = ");
                    (void)yam_sb_append_str(&out, val);
                    (void)yam_sb_append_str(&out, "\n");
                    replaced = 1;
                }
                in_sec = cfg_match_header(t, section, sub);
                if (in_sec) saw_sec = 1;
                (void)yam_sb_append_str(&out, p);
                (void)yam_sb_append_str(&out, "\n");
            } else if (in_sec && *t != '#' && *t != ';') {
                char *eq = t;
                while (*eq && *eq != '=') eq++;
                char *ke = eq;
                while (ke > t && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
                if (*eq == '=' && (size_t)(ke - t) == kl && ieq_n(t, key, kl)) {
                    (void)yam_sb_append_str(&out, "\t");
                    (void)yam_sb_append_str(&out, key);
                    (void)yam_sb_append_str(&out, " = ");
                    (void)yam_sb_append_str(&out, val);
                    (void)yam_sb_append_str(&out, "\n");
                    replaced = 1;
                } else {
                    (void)yam_sb_append_str(&out, p);
                    (void)yam_sb_append_str(&out, "\n");
                }
            } else {
                (void)yam_sb_append_str(&out, p);
                (void)yam_sb_append_str(&out, "\n");
            }
            *line_end = saved;
            p = has_nl ? (le + 1) : le;
        }
        free(buf);
    }

    if (!replaced) {
        if (!saw_sec) {
            (void)yam_sb_append_str(&out, "[");
            (void)yam_sb_append_str(&out, section);
            if (sub && sub[0]) {
                (void)yam_sb_append_str(&out, " \"");
                (void)yam_sb_append_str(&out, sub);
                (void)yam_sb_append_str(&out, "\"");
            }
            (void)yam_sb_append_str(&out, "]\n");
        }
        (void)yam_sb_append_str(&out, "\t");
        (void)yam_sb_append_str(&out, key);
        (void)yam_sb_append_str(&out, " = ");
        (void)yam_sb_append_str(&out, val);
        (void)yam_sb_append_str(&out, "\n");
    }

    int rc = yam_fs_write_file_atomic(cfg_path, (const uint8_t *)out.data, out.len, 0644u);
    yam_sb_free(&out);
    return rc;
}

/* ============================================================================
 * Commit Parsing & Ancestry
 * ============================================================================ */
int yam_git_parse_commit_tree(const uint8_t *data, size_t len, yam_oid_t *tree_out) {
    if (len >= 45u && memcmp(data, "tree ", 5u) == 0) {
        return yam_oid_from_hex((const char *)(data + 5u), tree_out);
    }
    return -1;
}

int yam_git_parse_commit_parent(const uint8_t *data, size_t len, yam_oid_t *parent_out) {
    size_t i = 0;
    while (i < len) {
        if (data[i] == '\n') break;
        size_t le = i;
        while (le < len && data[le] != '\n') le++;
        if (le - i >= 47u && memcmp(data + i, "parent ", 7u) == 0) {
            return yam_oid_from_hex((const char *)(data + i + 7u), parent_out);
        }
        i = (le < len) ? (le + 1u) : len;
    }
    return -1;
}

int yam_git_is_ancestor(const char *gitdir, const yam_oid_t *anc, const yam_oid_t *desc) {
    yam_oid_t cur = *desc;
    for (int depth = 0; depth < 2048; depth++) {
        if (yam_oid_cmp(&cur, anc) == 0) return 1;
        int type = 0;
        uint8_t *buf = NULL;
        size_t len = 0;
        if (yam_git_odb_read(gitdir, &cur, &type, &buf, &len) != 0 || type != YAM_OBJ_COMMIT) {
            if (buf) free(buf);
            return 0;
        }
        yam_oid_t parent;
        int hp = yam_git_parse_commit_parent(buf, len, &parent);
        free(buf);
        if (hp != 0) return 0;
        cur = parent;
    }
    return 0;
}
