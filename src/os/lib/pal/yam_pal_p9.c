/* ============================================================================
 * YamOS Phase 9 PAL Bridges for Spid3r AOT (YamWeb, ACMEv2, SQLite3, SHM, FD-Pass)
 * ============================================================================ */
#include <stddef.h>
#include <stdarg.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include <stdbool.h>

#include "../libyam/syscall.h"
#include "psa/crypto.h"
#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "sqlite3.h"
#include "../netp9/quic_h3.h"
#include "../netp9/wasm_mini.h"

void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t new_size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
char *strncpy(char *dst, const char *src, size_t n);
char *strstr(const char *hay, const char *needle);
int *__errno_location(void);
void explicit_bzero(void *buf, size_t len);

int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int close(int fd);
int open64(const char *pathname, int flags, ...);
int stat64(const char *path, void *st);
int lstat64(const char *path, void *st);
int fstat64(int fd, void *st);
int __xpg_strerror_r(int errnum, char *buf, size_t buflen);
int setenv(const char *name, const char *value, int overwrite);
int epoll_create1(int flags);
int epoll_ctl(int epfd, int op, int fd, void *event);
int epoll_wait(int epfd, void *events, int maxevents, int timeout);
int socketpair(int domain, int type, int protocol, int sv[2]);
int accept4(int sockfd, void *addr, uint32_t *addrlen, int flags);
int socket(int domain, int type, int protocol);
int bind(int sockfd, const void *addr, uint32_t addrlen);
int connect(int sockfd, const void *addr, uint32_t addrlen);
int listen(int sockfd, int backlog);
int setsockopt(int sockfd, int lvl, int opt, const void *val, uint32_t len);
int fsync(int fd);
int64_t sendmsg(int sockfd, const void *msg, int flags);
int64_t recvmsg(int sockfd, void *msg, int flags);

/* Weak POSIX shims for statically linked SQLite3 & mbedTLS in libyam_pal.a */
__attribute__((weak)) int errno = 0;

struct pal_libc_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    int64_t  st_size;
    long     st_blksize;
    long     st_blocks;
    long     st_atime;
    long     st_mtime;
    long     st_ctime;
};

static void p9_fill_libc_stat(struct pal_libc_stat *dst, const yam_stat_t *src) {
    dst->st_dev     = src->dev;
    dst->st_ino     = src->ino;
    dst->st_mode    = src->mode;
    dst->st_nlink   = src->nlink ? src->nlink : 1u;
    dst->st_uid     = src->uid;
    dst->st_gid     = src->gid;
    dst->st_rdev    = src->rdev;
    dst->st_size    = src->size;
    dst->st_blksize = (long)(src->blksize ? src->blksize : 512u);
    dst->st_blocks  = (long)src->blocks;
    dst->st_atime   = (long)src->atime;
    dst->st_mtime   = (long)src->mtime;
    dst->st_ctime   = (long)src->ctime;
}

__attribute__((weak)) int stat(const char *path, void *st) {
    if (!path || !st) { *__errno_location() = 22; return -1; }
    yam_stat_t yst;
    if ((int64_t)syscall2(SYS_STAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&yst) < 0) {
        *__errno_location() = 2;
        return -1;
    }
    p9_fill_libc_stat((struct pal_libc_stat *)st, &yst);
    return 0;
}
__attribute__((weak)) int lstat(const char *path, void *st) {
    if (!path || !st) { *__errno_location() = 22; return -1; }
    yam_stat_t yst;
    if ((int64_t)syscall2(SYS_LSTAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&yst) < 0) {
        *__errno_location() = 2;
        return -1;
    }
    p9_fill_libc_stat((struct pal_libc_stat *)st, &yst);
    return 0;
}
__attribute__((weak)) int fstat(int fd, void *st) {
    if (fd < 0 || !st) { *__errno_location() = 9; return -1; }
    yam_stat_t yst;
    if ((int64_t)syscall2(SYS_FSTAT, (uint64_t)fd, (uint64_t)(uintptr_t)&yst) < 0) {
        *__errno_location() = 9;
        return -1;
    }
    p9_fill_libc_stat((struct pal_libc_stat *)st, &yst);
    return 0;
}
__attribute__((weak)) int access(const char *path, int mode) {
    (void)mode;
    if (!path) return -1;
    yam_stat_t yst;
    if ((int64_t)syscall2(SYS_STAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&yst) < 0) {
        *__errno_location() = 2;
        return -1;
    }
    return 0;
}
__attribute__((weak)) int nanosleep(const struct timespec *req, struct timespec *rem) {
    return clock_nanosleep(1, 0, req, rem);
}
__attribute__((weak)) char *strerror(int errnum) {
    static char ebuf[64];
    __xpg_strerror_r(errnum, ebuf, sizeof(ebuf));
    return ebuf;
}
__attribute__((weak)) struct tm *localtime(const time_t *t) {
    static struct tm tm_buf;
    time_t secs = t ? *t : 0;
    if (secs < 0) secs = 0;
    unsigned long s = (unsigned long)secs;
    memset(&tm_buf, 0, sizeof(tm_buf));
    tm_buf.tm_sec = (int)(s % 60UL); s /= 60UL;
    tm_buf.tm_min = (int)(s % 60UL); s /= 60UL;
    tm_buf.tm_hour = (int)(s % 24UL); s /= 24UL;
    unsigned long days = s;
    tm_buf.tm_wday = (int)((days + 4UL) % 7UL);
    int yr = 1970;
    for (;;) {
        int leap = (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0)) ? 1 : 0;
        unsigned long yd = 365UL + (unsigned long)leap;
        if (days < yd) break;
        days -= yd;
        yr++;
    }
    static const int md[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    int leap = (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0)) ? 1 : 0;
    int mon = 0;
    while (mon < 12) {
        unsigned long dm = (unsigned long)md[mon] + ((mon == 1) ? (unsigned long)leap : 0UL);
        if (days < dm) break;
        days -= dm;
        mon++;
    }
    tm_buf.tm_year = yr - 1900;
    tm_buf.tm_mon = mon;
    tm_buf.tm_mday = (int)days + 1;
    return &tm_buf;
}

__attribute__((weak)) int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int rfd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)"/dev/urandom", 0);
    if (rfd >= 0) {
        while (got < len) {
            int64_t n = read(rfd, output + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(rfd);
    }
    while (got < len) {
        uint32_t lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        uint64_t v = ((uint64_t)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) {
            output[got++] = (unsigned char)((v >> (b * 8)) & 0xFFu);
        }
    }
    if (olen) *olen = len;
    return 0;
}

__attribute__((weak)) struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_out) {
    time_t t = tt ? (time_t)*tt : 0;
    struct tm *p = localtime(&t);
    if (tm_out && p) memcpy(tm_out, p, sizeof(*tm_out));
    return tm_out;
}

__attribute__((weak)) int vsnprintf(char *s, size_t n, const char *fmt, va_list ap) {
    (void)fmt;
    (void)ap;
    if (s && n > 0) s[0] = '\0';
    return 0;
}

__attribute__((weak)) int inet_pton(int af, const char *src, void *dst) {
    if (af != 2 || !src || !dst) return 0;
    uint32_t parts[4];
    int idx = 0;
    uint32_t val = 0;
    int has_digit = 0;
    for (const char *p = src; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (uint32_t)(*p - '0');
            if (val > 255u) return 0;
            has_digit = 1;
        } else if (*p == '.' || *p == '\0') {
            if (!has_digit || idx >= 4) return 0;
            parts[idx++] = val;
            val = 0;
            has_digit = 0;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    uint8_t *b = (uint8_t *)dst;
    b[0] = (uint8_t)parts[0]; b[1] = (uint8_t)parts[1];
    b[2] = (uint8_t)parts[2]; b[3] = (uint8_t)parts[3];
    return 1;
}

/* Fallback stub for Spid3r loop ASCII view hoisting when older libspid3r_lang.a is linked.
 * Writes {NULL, 0} to *out and returns 0 so callers execute the exact generic fallback. */
__attribute__((weak)) int8_t spid3r_str_ascii_view(const void *obj, void *out) {
    (void)obj;
    if (out) memset(out, 0, 16);
    return 0;
}

/* ---- Helpers ---- */
static char *g_p9_dyn_buf = NULL;
static size_t g_p9_dyn_cap = 0;

static char *p9_buf_ensure(size_t need) {
    if (need <= g_p9_dyn_cap && g_p9_dyn_buf) return g_p9_dyn_buf;
    size_t nc = need < 4096u ? 4096u : (need + 4095u) & ~(size_t)4095u;
    char *nb = (char *)realloc(g_p9_dyn_buf, nc);
    if (!nb) return NULL;
    g_p9_dyn_buf = nb;
    g_p9_dyn_cap = nc;
    return g_p9_dyn_buf;
}

static size_t p9_fmt_i64(int64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    size_t pos = 0;
    uint64_t uv = (v < 0) ? (uint64_t)(-(v + 1)) + 1ULL : (uint64_t)v;
    if (v < 0) out[pos++] = '-';
    char rev[32];
    int r = 0;
    while (uv > 0) { rev[r++] = (char)('0' + (uv % 10ULL)); uv /= 10ULL; }
    while (r > 0) out[pos++] = rev[--r];
    out[pos] = '\0';
    return pos;
}

static size_t p9_fmt_u64_hex(uint64_t v, char *out) {
    static const char xd[] = "0123456789abcdef";
    char rev[20];
    int r = 0;
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    while (v > 0) { rev[r++] = xd[v & 0xFu]; v >>= 4; }
    size_t pos = 0;
    while (r > 0) out[pos++] = rev[--r];
    out[pos] = '\0';
    return pos;
}

static int p9_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t p9_hex_decode(const char *hex, uint8_t *out, size_t cap) {
    if (!hex) return 0;
    size_t len = strlen(hex);
    size_t n = len / 2u;
    if (n > cap) n = cap;
    size_t out_n = 0;
    for (size_t i = 0; i < n; i++) {
        int hi = p9_hex_val(hex[i * 2u]);
        int lo = p9_hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) break;
        out[out_n++] = (uint8_t)((hi << 4) | lo);
    }
    return out_n;
}

static void p9_hex_encode(const uint8_t *src, size_t len, char *dst) {
    static const char xd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[i * 2u] = xd[(src[i] >> 4) & 0xFu];
        dst[i * 2u + 1u] = xd[src[i] & 0xFu];
    }
    dst[len * 2u] = '\0';
}

static size_t p9_b64u_encode(const uint8_t *src, size_t slen, char *dst, size_t dcap) {
    size_t olen = 0;
    if (slen == 0) {
        if (dcap > 0) dst[0] = '\0';
        return 0;
    }
    if (mbedtls_base64_encode((unsigned char *)dst, dcap, &olen, src, slen) != 0) {
        if (dcap > 0) dst[0] = '\0';
        return 0;
    }
    size_t out_len = 0;
    for (size_t i = 0; i < olen; i++) {
        char c = dst[i];
        if (c == '+') dst[out_len++] = '-';
        else if (c == '/') dst[out_len++] = '_';
        else if (c != '=') dst[out_len++] = c;
    }
    dst[out_len] = '\0';
    return out_len;
}

static uint32_t p9_parse_ipv4(const char *ip) {
    if (!ip || !ip[0]) return 0;
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0;
    for (size_t i = 0; ip[i] && idx < 4; i++) {
        if (ip[i] == '.') idx++;
        else if (ip[i] >= '0' && ip[i] <= '9') parts[idx] = parts[idx] * 10u + (uint32_t)(ip[i] - '0');
    }
    if (idx != 3) return 0;
    return ((parts[0] & 0xFFu) << 24) | ((parts[1] & 0xFFu) << 16) |
           ((parts[2] & 0xFFu) << 8) | (parts[3] & 0xFFu);
}

static uint16_t p9_htons(uint16_t x) { return (uint16_t)((x >> 8) | (x << 8)); }
static uint32_t p9_htonl(uint32_t x) {
    return ((x & 0xFFu) << 24) | ((x & 0xFF00u) << 8) | ((x & 0xFF0000u) >> 8) | ((x >> 24) & 0xFFu);
}

/* ============================================================================
 * 1. Native SQLite 3.46.1 PAL Driver
 * ============================================================================ */
#define P9_SQLITE_MAX 16
static sqlite3 *g_sq_handles[P9_SQLITE_MAX];
static char g_sq_err[256];

static void sq_set_err(const char *msg) {
    if (!msg) msg = "unknown sqlite error";
    strncpy(g_sq_err, msg, sizeof(g_sq_err) - 1);
    g_sq_err[sizeof(g_sq_err) - 1] = '\0';
}

const char *yam_pal_sqlite_last_error(void) {
    return g_sq_err;
}

static void p9_ensure_parent_dirs(const char *path) {
    if (!path || path[0] != '/') return;
    char tmp[256];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) len = sizeof(tmp) - 1u;
    memcpy(tmp, path, len);
    tmp[len] = '\0';
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            syscall2(SYS_MKDIR, (uint64_t)(uintptr_t)tmp, 0755);
            tmp[i] = '/';
        }
    }
}

int64_t yam_pal_sqlite_open(const char *path) {
    if (!path || !path[0]) path = ":memory:";
    if (path[0] == '/') p9_ensure_parent_dirs(path);
    int slot = -1;
    for (int i = 0; i < P9_SQLITE_MAX; i++) {
        if (!g_sq_handles[i]) { slot = i; break; }
    }
    if (slot < 0) { sq_set_err("sqlite handle table full"); return -1; }
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK || !db) {
        sq_set_err(db ? sqlite3_errmsg(db) : "sqlite3_open_v2 failed");
        if (db) sqlite3_close_v2(db);
        return -1;
    }
    if (strcmp(path, ":memory:") != 0) {
        (void)sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;", NULL, NULL, NULL);
    }
    g_sq_handles[slot] = db;
    g_sq_err[0] = '\0';
    return (int64_t)(slot + 1);
}

int64_t yam_pal_sqlite_close(int64_t h) {
    int slot = (int)h - 1;
    if (slot < 0 || slot >= P9_SQLITE_MAX || !g_sq_handles[slot]) return -1;
    sqlite3_close_v2(g_sq_handles[slot]);
    g_sq_handles[slot] = NULL;
    return 0;
}

int64_t yam_pal_sqlite_exec(int64_t h, const char *sql) {
    int slot = (int)h - 1;
    if (slot < 0 || slot >= P9_SQLITE_MAX || !g_sq_handles[slot] || !sql) {
        sq_set_err("invalid sqlite handle");
        return -1;
    }
    char *errmsg = NULL;
    int rc = sqlite3_exec(g_sq_handles[slot], sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        sq_set_err(errmsg ? errmsg : sqlite3_errmsg(g_sq_handles[slot]));
        if (errmsg) sqlite3_free(errmsg);
        return -1;
    }
    return (int64_t)sqlite3_changes(g_sq_handles[slot]);
}

int64_t yam_pal_sqlite_last_rowid(int64_t h) {
    int slot = (int)h - 1;
    if (slot < 0 || slot >= P9_SQLITE_MAX || !g_sq_handles[slot]) return -1;
    return (int64_t)sqlite3_last_insert_rowid(g_sq_handles[slot]);
}

/* Growable JSON string builder: never truncates a row or drops a delimiter. */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int oom;
} p9_jb_t;

static int p9_jb_reserve(p9_jb_t *b, size_t extra) {
    if (b->oom) return -1;
    if (extra > (size_t)1u << 30) { b->oom = 1; return -1; }
    if (b->len + extra + 1u <= b->cap) return 0;
    size_t need = b->len + extra + 1u;
    size_t nc = b->cap ? b->cap : 256u;
    while (nc < need) {
        if (nc > ((size_t)1u << 24)) { nc = need; break; }
        nc *= 2u;
    }
    char *nb = (char *)realloc(b->buf, nc);
    if (!nb) { b->oom = 1; return -1; }
    b->buf = nb;
    b->cap = nc;
    return 0;
}

static void p9_jb_putc(p9_jb_t *b, char c) {
    if (p9_jb_reserve(b, 1) != 0) return;
    b->buf[b->len++] = c;
}

static void p9_jb_puts(p9_jb_t *b, const char *s, size_t n) {
    if (p9_jb_reserve(b, n) != 0) return;
    memcpy(b->buf + b->len, s, n);
    b->len += n;
}

static void p9_jb_escaped(p9_jb_t *b, const char *s) {
    p9_jb_putc(b, '"');
    for (size_t i = 0; s && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { p9_jb_putc(b, '\\'); p9_jb_putc(b, (char)c); }
        else if (c == '\n') { p9_jb_putc(b, '\\'); p9_jb_putc(b, 'n'); }
        else if (c == '\r') { p9_jb_putc(b, '\\'); p9_jb_putc(b, 'r'); }
        else if (c == '\t') { p9_jb_putc(b, '\\'); p9_jb_putc(b, 't'); }
        else if (c < 32) { p9_jb_putc(b, ' '); }
        else { p9_jb_putc(b, (char)c); }
    }
    p9_jb_putc(b, '"');
}

/* Serializes all rows of stmt into a JSON array of objects and copies it into
 * the shared PAL return buffer (valid until the next p9_buf_ensure call). */
static const char *p9_stmt_to_json(sqlite3 *db, sqlite3_stmt *stmt) {
    p9_jb_t b;
    b.buf = NULL; b.len = 0; b.cap = 0; b.oom = 0;
    p9_jb_putc(&b, '[');
    int ncols = sqlite3_column_count(stmt);
    int row_idx = 0;
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (row_idx++ > 0) p9_jb_putc(&b, ',');
        p9_jb_putc(&b, '{');
        for (int c = 0; c < ncols; c++) {
            if (c > 0) p9_jb_putc(&b, ',');
            const char *cname = sqlite3_column_name(stmt, c);
            p9_jb_escaped(&b, cname ? cname : "col");
            p9_jb_putc(&b, ':');
            int ctype = sqlite3_column_type(stmt, c);
            if (ctype == SQLITE_INTEGER) {
                char nbuf[32];
                size_t nl = p9_fmt_i64(sqlite3_column_int64(stmt, c), nbuf);
                p9_jb_puts(&b, nbuf, nl);
            } else if (ctype == SQLITE_FLOAT) {
                const char *ftxt = (const char *)sqlite3_column_text(stmt, c);
                if (ftxt) p9_jb_puts(&b, ftxt, strlen(ftxt));
                else p9_jb_putc(&b, '0');
            } else if (ctype == SQLITE_NULL) {
                p9_jb_puts(&b, "null", 4);
            } else {
                const char *txt = (const char *)sqlite3_column_text(stmt, c);
                p9_jb_escaped(&b, txt ? txt : "");
            }
        }
        p9_jb_putc(&b, '}');
    }
    sqlite3_finalize(stmt);
    if (!b.oom && rc != SQLITE_DONE && rc != SQLITE_ROW) {
        free(b.buf);
        sq_set_err(sqlite3_errmsg(db));
        char *out = p9_buf_ensure(512);
        if (!out) return "ERR:oom";
        memcpy(out, "ERR:", 4);
        strncpy(out + 4, g_sq_err, 480);
        out[484] = '\0';
        return out;
    }
    if (!b.oom) p9_jb_putc(&b, ']');
    if (b.oom || !b.buf) { free(b.buf); return "ERR:oom"; }
    size_t total = b.len + 1u;
    char *out = p9_buf_ensure(total);
    if (!out) { free(b.buf); return "ERR:oom"; }
    memcpy(out, b.buf, b.len);
    out[b.len] = '\0';
    free(b.buf);
    return out;
}

const char *yam_pal_sqlite_query_json(int64_t h, const char *sql) {
    int slot = (int)h - 1;
    if (slot < 0 || slot >= P9_SQLITE_MAX || !g_sq_handles[slot] || !sql) {
        return "ERR:invalid sqlite handle";
    }
    sqlite3 *db = g_sq_handles[slot];
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        sq_set_err(sqlite3_errmsg(db));
        char *out = p9_buf_ensure(512);
        if (!out) return "ERR:oom";
        memcpy(out, "ERR:", 4);
        strncpy(out + 4, g_sq_err, 480);
        out[484] = '\0';
        return out;
    }
    return p9_stmt_to_json(db, stmt);
}

/* ============================================================================
 * 1b. Phase N2 — parameter-bound SQLite helpers for the yamstackd graph store.
 * Parameters travel as a single string of \x1F-separated fields (one per ?
 * placeholder, max 32); a field equal to a single \x1E byte binds SQL NULL.
 * Values are ALWAYS bound through sqlite3_bind_text — never interpolated.
 * ============================================================================ */
static sqlite3 *p9_db_for(int64_t h) {
    int slot = (int)h - 1;
    if (slot < 0 || slot >= P9_SQLITE_MAX) return NULL;
    return g_sq_handles[slot];
}

static int p9_bind_params(sqlite3_stmt *stmt, const char *params) {
    if (!stmt || !params || !params[0]) return 0;
    int idx = 1;
    const char *p = params;
    while (idx <= 256) {
        const char *sep = NULL;
        for (const char *q = p; *q; q++) { if (*q == '\x1f') { sep = q; break; } }
        size_t len = sep ? (size_t)(sep - p) : strlen(p);
        if (len == 1u && p[0] == '\x1e') {
            sqlite3_bind_null(stmt, idx);
        } else {
            sqlite3_bind_text(stmt, idx, p, (int)len, SQLITE_TRANSIENT);
        }
        idx++;
        if (!sep) break;
        p = sep + 1;
    }
    return 0;
}

int64_t yam_pal_stack_sql_exec(int64_t h, const char *sql, const char *params) {
    sqlite3 *db = p9_db_for(h);
    if (!db || !sql) { sq_set_err("invalid sqlite handle"); return -1; }
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        sq_set_err(sqlite3_errmsg(db));
        return -1;
    }
    p9_bind_params(stmt, params);
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) { /* discard rows */ }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) { sq_set_err(sqlite3_errmsg(db)); return -1; }
    return (int64_t)sqlite3_changes(db);
}

const char *yam_pal_stack_sql_json(int64_t h, const char *sql, const char *params) {
    sqlite3 *db = p9_db_for(h);
    if (!db || !sql) return "ERR:invalid sqlite handle";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        sq_set_err(sqlite3_errmsg(db));
        char *out = p9_buf_ensure(512);
        if (!out) return "ERR:oom";
        memcpy(out, "ERR:", 4);
        strncpy(out + 4, g_sq_err, 480);
        out[484] = '\0';
        return out;
    }
    p9_bind_params(stmt, params);
    return p9_stmt_to_json(db, stmt);
}

/* ============================================================================
 * 2. Native TCP, SO_REUSEPORT, epoll, AF_UNIX SCM_RIGHTS, SHM & gzip
 * ============================================================================ */
#pragma pack(push, 1)
typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} p9_sockaddr_in_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t events;
    uint64_t data;
} p9_epoll_ev_t;
#pragma pack(pop)

int64_t yam_pal_tcp_listen_fd(const char *ip_str, int64_t port, int64_t reuseport) {
    int fd = socket(2 /* AF_INET */, 1 | 0x800 /* SOCK_STREAM | SOCK_NONBLOCK */, 6 /* TCP */);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, 1 /* SOL_SOCKET */, 2 /* SO_REUSEADDR */, &one, sizeof(one));
    if (reuseport) setsockopt(fd, 1 /* SOL_SOCKET */, 15 /* SO_REUSEPORT */, &one, sizeof(one));
    setsockopt(fd, 6 /* IPPROTO_TCP */, 1 /* TCP_NODELAY */, &one, sizeof(one));

    p9_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_port = p9_htons((uint16_t)port);
    sa.sin_addr = p9_htonl(p9_parse_ipv4(ip_str));
    if (bind(fd, &sa, sizeof(sa)) < 0 || listen(fd, 128) < 0) {
        close(fd);
        return -1;
    }
    return (int64_t)fd;
}

int64_t yam_pal_tcp_accept_fd(int64_t listen_fd) {
    p9_sockaddr_in_t sa;
    uint32_t len = sizeof(sa);
    int cfd = accept4((int)listen_fd, &sa, &len, 0x800 /* SOCK_NONBLOCK */);
    if (cfd >= 0) {
        int one = 1;
        setsockopt(cfd, 6, 1, &one, sizeof(one));
    }
    return (int64_t)cfd;
}

int64_t yam_pal_fd_set_nonblock(int64_t fd, int64_t nb);

typedef struct __attribute__((packed)) {
    int fd;
    short events;
    short revents;
} p9_pollfd_t;

int64_t yam_pal_tcp_connect_fd(const char *ip_str, int64_t port) {
    uint32_t ip_ho = p9_parse_ipv4(ip_str);
    int loopback = ((ip_ho >> 24) == 127u);
    int fd = socket(2, 1 | 0x800 /* SOCK_NONBLOCK */, 6);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, 6, 1, &one, sizeof(one));
    p9_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_port = p9_htons((uint16_t)port);
    sa.sin_addr = p9_htonl(ip_ho);
    int rc = connect(fd, &sa, sizeof(sa));
    if (rc < 0) {
        int err = *__errno_location();
        if (err != 115 /* EINPROGRESS */ && err != 11 /* EAGAIN */ && rc != -115 && rc != -11) {
            close(fd);
            return -1;
        }
        int connected = 0;
        int max_iters = loopback ? 25 : 80;
        for (int i = 0; i < max_iters; i++) {
            p9_pollfd_t pfd;
            pfd.fd = fd;
            pfd.events = 0x004 /* POLLOUT */;
            pfd.revents = 0;
            int64_t pr = (int64_t)syscall3(SYS_POLL, (uint64_t)(uintptr_t)&pfd, 1, 10);
            if (pr > 0) {
                if (pfd.revents & (0x008 | 0x010 /* POLLERR | POLLHUP */)) break;
                if (pfd.revents & 0x004 /* POLLOUT */) { connected = 1; break; }
            }
        }
        if (!connected) {
            close(fd);
            return -1;
        }
    }
    yam_pal_fd_set_nonblock((int64_t)fd, 0);
    return (int64_t)fd;
}

int64_t yam_pal_fd_set_nonblock(int64_t fd, int64_t nb) {
    int flags = (int)syscall3(SYS_FCNTL, (uint64_t)fd, 3 /* F_GETFL */, 0);
    if (flags < 0) flags = 0;
    if (nb) flags |= 0x800; else flags &= ~0x800;
    return (int64_t)syscall3(SYS_FCNTL, (uint64_t)fd, 4 /* F_SETFL */, (uint64_t)flags);
}

const char *yam_pal_fd_read_str(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 8192;
    if (max_bytes > 65536) max_bytes = 65536;
    char *out = p9_buf_ensure((size_t)max_bytes + 8u);
    if (!out) return "EOF";
    int64_t n = (int64_t)syscall3(SYS_READ, (uint64_t)fd, (uint64_t)(uintptr_t)(out + 3), (uint64_t)max_bytes);
    if (n == -11 || n == -115) return "";
    if (n <= 0) return "EOF";
    out[0] = 'O'; out[1] = 'K'; out[2] = ':';
    out[3 + n] = '\0';
    return out;
}

const char *yam_pal_fd_read_hex(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 8192;
    if (max_bytes > 32768) max_bytes = 32768;
    uint8_t tmp[32768];
    int64_t n = (int64_t)syscall3(SYS_READ, (uint64_t)fd, (uint64_t)(uintptr_t)tmp, (uint64_t)max_bytes);
    if (n == -11 || n == -115) return "";
    if (n <= 0) return "EOF";
    char *out = p9_buf_ensure((size_t)n * 2u + 8u);
    if (!out) return "EOF";
    out[0] = 'O'; out[1] = 'K'; out[2] = ':';
    p9_hex_encode(tmp, (size_t)n, out + 3);
    return out;
}

extern int64_t yam_pal_sleep_ms(int64_t ms);

static int64_t p9_write_all(int64_t fd, const uint8_t *buf, size_t len) {
    if (!buf || len == 0) return 0;
    size_t sent = 0;
    int retries = 0;
    while (sent < len) {
        int64_t w = (int64_t)syscall3(SYS_WRITE_FD, (uint64_t)fd,
                                      (uint64_t)(uintptr_t)(buf + sent),
                                      (uint64_t)(len - sent));
        if (w > 0) {
            sent += (size_t)w;
            retries = 0;
            continue;
        }
        if ((w == -11 || w == -115) && retries < 400) {
            retries++;
            (void)yam_pal_sleep_ms(1);
            continue;
        }
        return sent > 0 ? (int64_t)sent : w;
    }
    return (int64_t)sent;
}

int64_t yam_pal_fd_write_str(int64_t fd, const char *s) {
    if (!s) return 0;
    return p9_write_all(fd, (const uint8_t *)s, strlen(s));
}

int64_t yam_pal_fd_write_hex(int64_t fd, const char *hex) {
    if (!hex) return 0;
    uint8_t tmp[32768];
    size_t n = p9_hex_decode(hex, tmp, sizeof(tmp));
    if (n == 0) return 0;
    return p9_write_all(fd, tmp, n);
}

int64_t yam_pal_fd_close(int64_t fd) {
    return (int64_t)close((int)fd);
}

int64_t yam_pal_epoll_create(void) { return (int64_t)epoll_create1(0); }

int64_t yam_pal_epoll_ctl(int64_t epfd, int64_t op, int64_t fd, int64_t events) {
    p9_epoll_ev_t ev;
    ev.events = (uint32_t)events;
    ev.data = (uint64_t)fd;
    return (int64_t)epoll_ctl((int)epfd, (int)op, (int)fd, &ev);
}

const char *yam_pal_epoll_wait_csv(int64_t epfd, int64_t timeout_ms) {
    p9_epoll_ev_t evs[32];
    int n = epoll_wait((int)epfd, evs, 32, (int)timeout_ms);
    char *out = p9_buf_ensure(1024);
    if (!out || n <= 0) { if (out) out[0] = '\0'; return out ? out : ""; }
    size_t pos = 0;
    for (int i = 0; i < n && pos + 32 < 1024; i++) {
        if (i > 0) out[pos++] = ',';
        pos += p9_fmt_i64((int64_t)evs[i].data, out + pos);
        out[pos++] = ':';
        pos += p9_fmt_i64((int64_t)evs[i].events, out + pos);
    }
    out[pos] = '\0';
    return out;
}

/* AF_UNIX socketpair + SCM_RIGHTS FD passing */
const char *yam_pal_socketpair(void) {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, 1 /* SOCK_STREAM */, 0, sv) < 0) return "";
    char *out = p9_buf_ensure(64);
    if (!out) return "";
    size_t p = p9_fmt_i64(sv[0], out);
    out[p++] = ':';
    p9_fmt_i64(sv[1], out + p);
    return out;
}

int64_t yam_pal_send_fd(int64_t unix_fd, int64_t fd_to_send, const char *tag) {
    char msg_buf[64];
    size_t tlen = tag ? strlen(tag) : 0;
    if (tlen == 0) { msg_buf[0] = 'F'; msg_buf[1] = 'D'; tlen = 2; }
    else if (tlen > sizeof(msg_buf)) tlen = sizeof(msg_buf);
    if (tag && tag[0]) memcpy(msg_buf, tag, tlen);

    yam_iovec_t iov;
    iov.iov_base = msg_buf;
    iov.iov_len = tlen;

    uint8_t cbuf[sizeof(yam_cmsghdr_t) + sizeof(int)];
    yam_cmsghdr_t *ch = (yam_cmsghdr_t *)cbuf;
    ch->cmsg_len = sizeof(cbuf);
    ch->cmsg_level = 1 /* SOL_SOCKET */;
    ch->cmsg_type = SCM_RIGHTS;
    int sfd = (int)fd_to_send;
    memcpy(cbuf + sizeof(yam_cmsghdr_t), &sfd, sizeof(int));

    yam_msghdr_t m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);
    return (int64_t)sendmsg((int)unix_fd, &m, 0);
}

static char g_last_fd_tag[64];
const char *yam_pal_recv_fd_tag(void) { return g_last_fd_tag; }

int64_t yam_pal_recv_fd(int64_t unix_fd) {
    char msg_buf[64];
    memset(msg_buf, 0, sizeof(msg_buf));
    g_last_fd_tag[0] = '\0';

    yam_iovec_t iov;
    iov.iov_base = msg_buf;
    iov.iov_len = sizeof(msg_buf) - 1u;

    uint8_t cbuf[sizeof(yam_cmsghdr_t) + sizeof(int)];
    memset(cbuf, 0, sizeof(cbuf));

    yam_msghdr_t m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);

    int64_t n = (int64_t)recvmsg((int)unix_fd, &m, 0);
    if (n < 0) return -1;
    if (n > 0) {
        size_t cp = (size_t)n < sizeof(g_last_fd_tag) - 1u ? (size_t)n : sizeof(g_last_fd_tag) - 1u;
        memcpy(g_last_fd_tag, msg_buf, cp);
        g_last_fd_tag[cp] = '\0';
    }
    if (m.msg_controllen >= sizeof(yam_cmsghdr_t) + sizeof(int)) {
        yam_cmsghdr_t *ch = (yam_cmsghdr_t *)cbuf;
        if (ch->cmsg_level == 1 && ch->cmsg_type == SCM_RIGHTS) {
            int rfd = -1;
            memcpy(&rfd, cbuf + sizeof(yam_cmsghdr_t), sizeof(int));
            return (int64_t)rfd;
        }
    }
    return -1;
}

/* SysV / POSIX 2 MiB HugePage Shared Memory */
static void *g_shm_ptrs[32];
static uint64_t g_shm_sizes[32];

int64_t yam_pal_shm_create(int64_t key, int64_t size, int64_t hugepage) {
    yam_shm_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.key = (i32)key;
    arg.size = (uint64_t)size;
    arg.flags = YAM_SHM_CREATE | (hugepage ? YAM_SHM_HUGETLB : 0u);
    return (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_GET, (uint64_t)(uintptr_t)&arg, 0, 0);
}

int64_t yam_pal_shm_attach(int64_t shm_id) {
    if (shm_id <= 0 || shm_id >= 32) return -1;
    if (!g_shm_ptrs[shm_id]) {
        yam_shm_arg_t st;
        memset(&st, 0, sizeof(st));
        if ((int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (uint64_t)shm_id, (uint64_t)(uintptr_t)&st, 0) < 0)
            return -1;
        int64_t va = (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_ATTACH, (uint64_t)shm_id, 0x3, 0);
        if (va <= 0) return -1;
        g_shm_ptrs[shm_id] = (void *)(uintptr_t)va;
        g_shm_sizes[shm_id] = st.size;
    }
    return 0;
}

int64_t yam_pal_shm_write(int64_t shm_id, int64_t offset, const char *data) {
    if (yam_pal_shm_attach(shm_id) < 0 || !data || offset < 0) return -1;
    uint64_t sz = g_shm_sizes[shm_id];
    size_t len = strlen(data);
    if ((uint64_t)offset + len + 1ULL > sz) return -1;
    memcpy((uint8_t *)g_shm_ptrs[shm_id] + offset, data, len + 1u);
    return (int64_t)len;
}

int64_t yam_pal_shm_write_bin(int64_t shm_id, int64_t offset, const uint8_t *src, int64_t len) {
    if (yam_pal_shm_attach(shm_id) < 0 || offset < 0 || len < 0) return -1;
    if (len > 0 && !src) return -1;
    uint64_t sz = g_shm_sizes[shm_id];
    if ((uint64_t)offset > sz || (uint64_t)len > sz - (uint64_t)offset) return -1;
    if (len > 0) {
        memcpy((uint8_t *)g_shm_ptrs[shm_id] + offset, src, (size_t)len);
    }
    return len;
}

const char *yam_pal_shm_read(int64_t shm_id, int64_t offset, int64_t max_len) {
    if (yam_pal_shm_attach(shm_id) < 0 || offset < 0) return "";
    uint64_t sz = g_shm_sizes[shm_id];
    if ((uint64_t)offset >= sz) return "";
    if (max_len <= 0 || max_len > 16384) max_len = 4096;
    char *out = p9_buf_ensure((size_t)max_len + 4u);
    if (!out) return "";
    const char *src = (const char *)g_shm_ptrs[shm_id] + offset;
    uint64_t avail = sz - (uint64_t)offset;
    size_t lim = ((uint64_t)max_len < avail) ? (size_t)max_len : (size_t)avail;
    size_t i = 0;
    for (; i < lim && src[i]; i++) out[i] = src[i];
    out[i] = '\0';
    return out;
}

int64_t yam_pal_shm_read_bin(int64_t shm_id, int64_t offset, uint8_t *dst, int64_t len) {
    if (yam_pal_shm_attach(shm_id) < 0 || offset < 0 || len < 0) return -1;
    if (len > 0 && !dst) return -1;
    uint64_t sz = g_shm_sizes[shm_id];
    if ((uint64_t)offset >= sz || len == 0) return 0;
    uint64_t avail = sz - (uint64_t)offset;
    size_t n = ((uint64_t)len < avail) ? (size_t)len : (size_t)avail;
    memcpy(dst, (const uint8_t *)g_shm_ptrs[shm_id] + offset, n);
    return (int64_t)n;
}

const char *yam_pal_shm_stat_str(int64_t shm_id) {
    yam_shm_arg_t st;
    memset(&st, 0, sizeof(st));
    if ((int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (uint64_t)shm_id, (uint64_t)(uintptr_t)&st, 0) < 0)
        return "ERR";
    char *out = p9_buf_ensure(256);
    if (!out) return "ERR";
    size_t p = 0;
    memcpy(out + p, "id=", 3); p += 3; p += p9_fmt_i64(st.shm_id, out + p);
    memcpy(out + p, ",size=", 6); p += 6; p += p9_fmt_i64((int64_t)st.size, out + p);
    memcpy(out + p, ",huge=", 6); p += 6; p += p9_fmt_i64(st.is_huge, out + p);
    memcpy(out + p, ",pages=", 7); p += 7; p += p9_fmt_i64((int64_t)st.page_count, out + p);
    memcpy(out + p, ",attaches=", 10); p += 10; p += p9_fmt_i64(st.attach_count, out + p);
    memcpy(out + p, ",phys=0x", 8); p += 8; p += p9_fmt_u64_hex(st.phys_base, out + p);
    out[p] = '\0';
    return out;
}

int64_t yam_pal_shm_unlink(int64_t shm_id) {
    if (shm_id > 0 && shm_id < 32 && g_shm_ptrs[shm_id]) {
        syscall4(SYS_SHM_CTL, YAM_SHM_OP_DETACH, (uint64_t)(uintptr_t)g_shm_ptrs[shm_id], 0, 0);
        g_shm_ptrs[shm_id] = NULL;
    }
    return (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_UNLINK, (uint64_t)shm_id, 0, 0);
}

int64_t yam_pal_fsync_file(const char *path) {
    if (!path || !path[0]) return -1;
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)path, 0);
    if (fd < 0) return -1;
    int rc = fsync(fd);
    close(fd);
    return (int64_t)rc;
}

int64_t yam_pal_fork(void) { return (int64_t)syscall0(SYS_FORK); }
int64_t yam_pal_waitpid_nb(int64_t pid) {
    int st = 0;
    return (int64_t)syscall3(SYS_WAITPID, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 1 /* WNOHANG */);
}
int64_t yam_pal_kill(int64_t pid, int64_t sig) {
    return (int64_t)syscall2(SYS_KILL, (uint64_t)pid, (uint64_t)sig);
}
int64_t yam_pal_exec_file(const char *path, const char *arg1, const char *arg2) {
    const char *argv[4];
    int argc = 0;
    argv[argc++] = path;
    if (arg1 && arg1[0]) argv[argc++] = arg1;
    if (arg2 && arg2[0]) argv[argc++] = arg2;
    argv[argc] = NULL;
    const char *envp[2] = { "PATH=/bin:/usr/bin:/usr/local/bin", NULL };
    return (int64_t)syscall3(SYS_EXECVE, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp);
}

/* Valid RFC 1952 GZIP stored-deflate encoder with IEEE 802.3 CRC32 */
static uint32_t p9_crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

const char *yam_pal_gzip_hex(const char *input) {
    if (!input) input = "";
    size_t len = strlen(input);
    if (len > 30000u) len = 30000u;
    uint8_t gz[30064];
    size_t p = 0;
    gz[p++] = 0x1Fu; gz[p++] = 0x8Bu; gz[p++] = 0x08u; gz[p++] = 0x00u;
    gz[p++] = 0x00u; gz[p++] = 0x00u; gz[p++] = 0x00u; gz[p++] = 0x00u;
    gz[p++] = 0x00u; gz[p++] = 0x03u; /* OS = Unix */
    /* BFINAL=1, BTYPE=00 (stored block) */
    gz[p++] = 0x01u;
    uint16_t ulen = (uint16_t)len;
    uint16_t nlen = (uint16_t)(~ulen);
    gz[p++] = (uint8_t)(ulen & 0xFFu);
    gz[p++] = (uint8_t)(ulen >> 8);
    gz[p++] = (uint8_t)(nlen & 0xFFu);
    gz[p++] = (uint8_t)(nlen >> 8);
    if (len > 0) { memcpy(gz + p, input, len); p += len; }
    uint32_t crc = p9_crc32_ieee((const uint8_t *)input, len);
    uint32_t isz = (uint32_t)len;
    gz[p++] = (uint8_t)(crc & 0xFFu); gz[p++] = (uint8_t)((crc >> 8) & 0xFFu);
    gz[p++] = (uint8_t)((crc >> 16) & 0xFFu); gz[p++] = (uint8_t)((crc >> 24) & 0xFFu);
    gz[p++] = (uint8_t)(isz & 0xFFu); gz[p++] = (uint8_t)((isz >> 8) & 0xFFu);
    gz[p++] = (uint8_t)((isz >> 16) & 0xFFu); gz[p++] = (uint8_t)((isz >> 24) & 0xFFu);

    char *out = p9_buf_ensure(p * 2u + 4u);
    if (!out) return "";
    p9_hex_encode(gz, p, out);
    return out;
}

/* ============================================================================
 * 3. mbedTLS 3.6.2 Server (TLS 1.3 + ALPN h2/http1.1/acme-tls + Atomic SNI)
 *    + mbedTLS Client + ACMEv2 ES256 JWS & ECDSA P-256 CSR
 * ============================================================================ */
static int p9_psa_ready = 0;
static void p9_ensure_psa(void) {
    if (!p9_psa_ready) {
        if (psa_crypto_init() == PSA_SUCCESS) p9_psa_ready = 1;
    }
}

static int p9_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    int64_t rc = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)len, 0, 0, 0);
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return -0x004E;
    }
    if (rc == 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return (int)rc;
}

static int p9_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    int64_t rc = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)len, 0, 0, 0);
    if (rc == 0) return 0;
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_READ;
        return -0x004C;
    }
    return (int)rc;
}

static int p9_read_file_pem(const char *path, unsigned char *buf, size_t cap) {
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)path, 0);
    if (fd < 0) return -1;
    size_t tot = 0;
    while (tot + 1u < cap) {
        int64_t n = read(fd, buf + tot, cap - 1u - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    close(fd);
    if (tot == 0) return -1;
    buf[tot] = '\0';
    return (int)tot;
}

typedef struct {
    int active;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
} p9_cert_gen_t;

typedef struct {
    int active;
    char host[128];
    uint32_t cur_idx;
    p9_cert_gen_t gens[8];
} p9_sni_slot_t;

typedef struct {
    int active;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_config conf;
    const char *alpn_list[8];
    char alpn_storage[128];
    p9_cert_gen_t dflt_gens[8];
    uint32_t dflt_cur;
    p9_sni_slot_t snis[12];
    p9_sni_slot_t acme_snis[8];
    char ocsp_staple_hex[2048];
    mbedtls_x509_crt client_ca;
    int has_client_ca;
    int client_auth_mode;
} p9_tls_srv_t;

#define P9_MAX_TLS_SRV 4
#define P9_MAX_TLS_SSL 64
static p9_tls_srv_t g_tls_srvs[P9_MAX_TLS_SRV];

typedef struct {
    int active;
    int is_client;
    int fd;
    int handshake_done;
    int srv_idx;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config cli_conf;
    mbedtls_x509_crt cli_ca;
    mbedtls_entropy_context cli_ent;
    mbedtls_ctr_drbg_context cli_drbg;
    char peer_fpr[65];
    char peer_subj[256];
} p9_tls_conn_t;

static p9_tls_conn_t g_tls_conns[P9_MAX_TLS_SSL];

static int p9_acme_ext_cb(void *p_ctx, mbedtls_x509_crt const *crt,
                          mbedtls_x509_buf const *oid, int critical,
                          const unsigned char *p, const unsigned char *end) {
    (void)p_ctx; (void)crt; (void)oid; (void)critical; (void)p; (void)end;
    return 0;
}

static int p9_cert_cb(mbedtls_ssl_context *ssl) {
    p9_tls_srv_t *srv = (p9_tls_srv_t *)mbedtls_ssl_get_user_data_p(ssl);
    if (!srv) return 0;

    size_t sni_len = 0;
    const unsigned char *sni = mbedtls_ssl_get_hs_sni(ssl, &sni_len);
    const char *alpn = mbedtls_ssl_get_alpn_protocol(ssl);

    if (sni && sni_len > 0 && sni_len < 128) {
        char hbuf[128];
        memcpy(hbuf, sni, sni_len);
        hbuf[sni_len] = '\0';

        if (alpn && strcmp(alpn, "acme-tls/1") == 0) {
            for (int i = 0; i < 8; i++) {
                if (srv->acme_snis[i].active && strcmp(srv->acme_snis[i].host, hbuf) == 0) {
                    uint32_t g = __atomic_load_n(&srv->acme_snis[i].cur_idx, __ATOMIC_ACQUIRE);
                    p9_cert_gen_t *cg = &srv->acme_snis[i].gens[g & 7u];
                    if (cg->active) return mbedtls_ssl_set_hs_own_cert(ssl, &cg->cert, &cg->key);
                }
            }
        }

        for (int i = 0; i < 12; i++) {
            if (srv->snis[i].active && strcmp(srv->snis[i].host, hbuf) == 0) {
                uint32_t g = __atomic_load_n(&srv->snis[i].cur_idx, __ATOMIC_ACQUIRE);
                p9_cert_gen_t *cg = &srv->snis[i].gens[g & 7u];
                if (cg->active) return mbedtls_ssl_set_hs_own_cert(ssl, &cg->cert, &cg->key);
            }
        }
    }

    uint32_t dg = __atomic_load_n(&srv->dflt_cur, __ATOMIC_ACQUIRE);
    p9_cert_gen_t *dc = &srv->dflt_gens[dg & 7u];
    if (dc->active) return mbedtls_ssl_set_hs_own_cert(ssl, &dc->cert, &dc->key);
    return 0;
}

int64_t yam_pal_tls_srv_init(const char *cert_path, const char *key_path, const char *alpn_csv) {
    p9_ensure_psa();
    int slot = -1;
    for (int i = 0; i < P9_MAX_TLS_SRV; i++) {
        if (!g_tls_srvs[i].active) { slot = i; break; }
    }
    if (slot < 0) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[slot];
    memset(s, 0, sizeof(*s));
    mbedtls_entropy_init(&s->ent);
    mbedtls_ctr_drbg_init(&s->drbg);
    mbedtls_ssl_config_init(&s->conf);
    if (mbedtls_ctr_drbg_seed(&s->drbg, mbedtls_entropy_func, &s->ent,
                              (const unsigned char *)"yamweb-tls", 10) != 0) return -1;
    if (mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) return -1;
    mbedtls_ssl_conf_rng(&s->conf, mbedtls_ctr_drbg_random, &s->drbg);
    mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&s->conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_set_user_data_p(&s->conf, s);
    mbedtls_ssl_conf_cert_cb(&s->conf, p9_cert_cb);

    if (!alpn_csv || !alpn_csv[0]) alpn_csv = "h2,http/1.1,acme-tls/1";
    strncpy(s->alpn_storage, alpn_csv, sizeof(s->alpn_storage) - 1);
    int ac = 0;
    char *p = s->alpn_storage;
    while (*p && ac < 7) {
        s->alpn_list[ac++] = p;
        while (*p && *p != ',') p++;
        if (*p == ',') *p++ = '\0';
    }
    s->alpn_list[ac] = NULL;
    mbedtls_ssl_conf_alpn_protocols(&s->conf, s->alpn_list);

    unsigned char cpem[8192], kpem[8192];
    int cl = p9_read_file_pem(cert_path ? cert_path : "/etc/yamos/server.crt", cpem, sizeof(cpem));
    int kl = p9_read_file_pem(key_path ? key_path : "/etc/yamos/server.key", kpem, sizeof(kpem));
    if (cl <= 0 || kl <= 0) return -1;

    p9_cert_gen_t *cg = &s->dflt_gens[0];
    mbedtls_x509_crt_init(&cg->cert);
    mbedtls_pk_init(&cg->key);
    if (mbedtls_x509_crt_parse(&cg->cert, cpem, (size_t)cl + 1u) != 0) return -1;
    if (mbedtls_pk_parse_key(&cg->key, kpem, (size_t)kl + 1u, NULL, 0,
                             mbedtls_ctr_drbg_random, &s->drbg) != 0) return -1;
    cg->active = 1;
    s->dflt_cur = 0;
    mbedtls_ssl_conf_own_cert(&s->conf, &cg->cert, &cg->key);
    s->active = 1;
    return (int64_t)(slot + 1);
}

int64_t yam_pal_tls_srv_set_client_ca(int64_t ctx_id, const char *ca_path, int64_t verify_mode) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    if (!ca_path || !ca_path[0]) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[idx];

    unsigned char capem[16384];
    int cl = p9_read_file_pem(ca_path, capem, sizeof(capem));
    if (cl <= 0) return -1;

    mbedtls_x509_crt tmp_ca;
    mbedtls_x509_crt_init(&tmp_ca);
    int prc = mbedtls_x509_crt_parse(&tmp_ca, capem, (size_t)cl + 1u);
    mbedtls_platform_zeroize(capem, sizeof(capem));
    if (prc != 0) {
        mbedtls_x509_crt_free(&tmp_ca);
        return -1;
    }

    if (s->has_client_ca) {
        mbedtls_x509_crt_free(&s->client_ca);
    }
    s->client_ca = tmp_ca;
    s->has_client_ca = 1;

    int mode = MBEDTLS_SSL_VERIFY_REQUIRED;
    if (verify_mode == 0) mode = MBEDTLS_SSL_VERIFY_NONE;
    else if (verify_mode == 1) mode = MBEDTLS_SSL_VERIFY_OPTIONAL;
    s->client_auth_mode = mode;

    mbedtls_ssl_conf_ca_chain(&s->conf, &s->client_ca, NULL);
    mbedtls_ssl_conf_authmode(&s->conf, mode);
    return 0;
}

int64_t yam_pal_tls_srv_init_mtls(const char *cert_path, const char *key_path,
                                  const char *alpn_csv, const char *client_ca_path,
                                  int64_t require_client_cert) {
    if (require_client_cert != 0 && (!client_ca_path || !client_ca_path[0])) {
        return -1;
    }
    int64_t ctx_id = yam_pal_tls_srv_init(cert_path, key_path, alpn_csv);
    if (ctx_id < 0) return -1;
    if (client_ca_path && client_ca_path[0]) {
        int64_t mode = require_client_cert ? 2 : 1;
        if (yam_pal_tls_srv_set_client_ca(ctx_id, client_ca_path, mode) != 0) {
            p9_tls_srv_t *s = &g_tls_srvs[(int)ctx_id - 1];
            if (s->dflt_gens[0].active) {
                mbedtls_x509_crt_free(&s->dflt_gens[0].cert);
                mbedtls_pk_free(&s->dflt_gens[0].key);
                s->dflt_gens[0].active = 0;
            }
            if (s->has_client_ca) {
                mbedtls_x509_crt_free(&s->client_ca);
                s->has_client_ca = 0;
            }
            mbedtls_ssl_config_free(&s->conf);
            mbedtls_ctr_drbg_free(&s->drbg);
            mbedtls_entropy_free(&s->ent);
            s->active = 0;
            return -1;
        }
    }
    return ctx_id;
}

int64_t yam_pal_tls_srv_reload_cert(int64_t ctx_id, const char *sni_host,
                                    const char *cert_path, const char *key_path) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[idx];
    unsigned char cpem[8192], kpem[8192];
    int cl = p9_read_file_pem(cert_path, cpem, sizeof(cpem));
    int kl = p9_read_file_pem(key_path, kpem, sizeof(kpem));
    if (cl <= 0 || kl <= 0) return -1;

    if (!sni_host || !sni_host[0]) {
        uint32_t nxt = (s->dflt_cur + 1u) & 7u;
        p9_cert_gen_t *cg = &s->dflt_gens[nxt];
        if (cg->active) { mbedtls_x509_crt_free(&cg->cert); mbedtls_pk_free(&cg->key); cg->active = 0; }
        mbedtls_x509_crt_init(&cg->cert);
        mbedtls_pk_init(&cg->key);
        if (mbedtls_x509_crt_parse(&cg->cert, cpem, (size_t)cl + 1u) != 0 ||
            mbedtls_pk_parse_key(&cg->key, kpem, (size_t)kl + 1u, NULL, 0,
                                 mbedtls_ctr_drbg_random, &s->drbg) != 0) return -1;
        cg->active = 1;
        __atomic_store_n(&s->dflt_cur, nxt, __ATOMIC_RELEASE);
        return (int64_t)nxt;
    }

    int slot = -1;
    for (int i = 0; i < 12; i++) {
        if (s->snis[i].active && strcmp(s->snis[i].host, sni_host) == 0) { slot = i; break; }
        if (slot < 0 && !s->snis[i].active) slot = i;
    }
    if (slot < 0) return -1;
    p9_sni_slot_t *ent = &s->snis[slot];
    if (!ent->active) {
        memset(ent, 0, sizeof(*ent));
        strncpy(ent->host, sni_host, sizeof(ent->host) - 1);
    }
    uint32_t nxt = ent->active ? ((ent->cur_idx + 1u) & 7u) : 0u;
    p9_cert_gen_t *cg = &ent->gens[nxt];
    if (cg->active) { mbedtls_x509_crt_free(&cg->cert); mbedtls_pk_free(&cg->key); cg->active = 0; }
    mbedtls_x509_crt_init(&cg->cert);
    mbedtls_pk_init(&cg->key);
    if (mbedtls_x509_crt_parse(&cg->cert, cpem, (size_t)cl + 1u) != 0 ||
        mbedtls_pk_parse_key(&cg->key, kpem, (size_t)kl + 1u, NULL, 0,
                             mbedtls_ctr_drbg_random, &s->drbg) != 0) return -1;
    cg->active = 1;
    __atomic_store_n(&ent->cur_idx, nxt, __ATOMIC_RELEASE);
    ent->active = 1;
    return (int64_t)nxt;
}

/* Phase N3: generate a self-signed per-site certificate (ECDSA P-256, SAN DNS)
 * and write PEM files. Used by yamstackd's cert adapter for tls=local sites
 * and as bootstrap cert material while an ACME order is pending. */
int64_t yam_pal_tls_gen_self_signed(const char *domain, const char *cert_path,
                                    const char *key_path, int64_t days) {
    (void)days;
    if (!domain || !domain[0] || !cert_path || !key_path) return -1;
    p9_ensure_psa();
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    unsigned char cert_pem[4096];
    unsigned char key_pem[2048];
    memset(cert_pem, 0, sizeof(cert_pem));
    memset(key_pem, 0, sizeof(key_pem));
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);
    int64_t rc = -1;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent,
                              (const unsigned char *)"yamweb-site", 11) != 0) goto out;
    if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0 ||
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key),
                            mbedtls_ctr_drbg_random, &drbg) != 0) goto out;
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &key);
    char subj[160];
    memset(subj, 0, sizeof(subj));
    memcpy(subj, "CN=", 3);
    strncpy(subj + 3, domain, sizeof(subj) - 4);
    if (mbedtls_x509write_crt_set_subject_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_issuer_name(&crt, subj) != 0) goto out;
    uint8_t ser[8];
    if (mbedtls_ctr_drbg_random(&drbg, ser, sizeof(ser)) != 0) goto out;
    ser[0] &= 0x7Fu;
    if (ser[0] == 0) ser[0] = 1;
    mbedtls_x509write_crt_set_serial_raw(&crt, ser, sizeof(ser));
    mbedtls_x509write_crt_set_validity(&crt, "20250101000000", "20350101000000");
    mbedtls_x509_san_list san;
    memset(&san, 0, sizeof(san));
    san.node.type = MBEDTLS_X509_SAN_DNS_NAME;
    san.node.san.unstructured_name.p = (unsigned char *)domain;
    san.node.san.unstructured_name.len = strlen(domain);
    if (mbedtls_x509write_crt_set_subject_alternative_name(&crt, &san) != 0) goto out;
    if (mbedtls_x509write_crt_pem(&crt, cert_pem, sizeof(cert_pem),
                                  mbedtls_ctr_drbg_random, &drbg) != 0) goto out;
    if (mbedtls_pk_write_key_pem(&key, key_pem, sizeof(key_pem)) != 0) goto out;
    int kfd = open64(key_path, 01 | 0100 | 01000 /* WRONLY|CREAT|TRUNC */, 0600);
    if (kfd < 0) goto out;
    size_t klen = strlen((char *)key_pem);
    if (write(kfd, key_pem, klen) != (int64_t)klen) { close(kfd); goto out; }
    (void)fsync(kfd);
    close(kfd);
    int cfd = open64(cert_path, 01 | 0100 | 01000, 0644);
    if (cfd < 0) goto out;
    size_t clen = strlen((char *)cert_pem);
    if (write(cfd, cert_pem, clen) != (int64_t)clen) { close(cfd); goto out; }
    (void)fsync(cfd);
    close(cfd);
    rc = 0;
out:
    mbedtls_platform_zeroize(key_pem, sizeof(key_pem));
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return rc;
}

/* Phase N3: remove a per-site SNI entry from the TLS server context so a
 * deleted site no longer serves its certificate. Idempotent. */
int64_t yam_pal_tls_srv_remove_sni(int64_t ctx_id, const char *sni_host) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    if (!sni_host || !sni_host[0]) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[idx];
    for (int i = 0; i < 12; i++) {
        if (s->snis[i].active && strcmp(s->snis[i].host, sni_host) == 0) {
            s->snis[i].active = 0;
            for (int g = 0; g < 8; g++) {
                p9_cert_gen_t *cg = &s->snis[i].gens[g];
                if (cg->active) {
                    mbedtls_x509_crt_free(&cg->cert);
                    mbedtls_pk_free(&cg->key);
                    cg->active = 0;
                }
            }
            memset(&s->snis[i], 0, sizeof(s->snis[i]));
            return 0;
        }
    }
    return 0;
}

/* RFC 8737 TLS-ALPN-01 Ephemeral ECDSA P-256 Cert with id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31) */
int64_t yam_pal_tls_srv_set_acme_alpn(int64_t ctx_id, const char *domain, const char *key_auth) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active || !domain || !key_auth) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[idx];

    uint8_t digest[32];
    mbedtls_sha256((const unsigned char *)key_auth, strlen(key_auth), digest, 0);
    uint8_t ext_val[34];
    ext_val[0] = 0x04; /* ASN.1 OCTET STRING */
    ext_val[1] = 32;
    memcpy(ext_val + 2, digest, 32);

    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0 ||
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key),
                            mbedtls_ctr_drbg_random, &s->drbg) != 0) {
        mbedtls_pk_free(&key);
        return -1;
    }

    mbedtls_x509write_cert crt_w;
    mbedtls_x509write_crt_init(&crt_w);
    mbedtls_x509write_crt_set_version(&crt_w, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt_w, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt_w, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt_w, &key);
    char subj[160];
    memset(subj, 0, sizeof(subj));
    memcpy(subj, "CN=", 3);
    strncpy(subj + 3, domain, sizeof(subj) - 4);
    mbedtls_x509write_crt_set_subject_name(&crt_w, subj);
    mbedtls_x509write_crt_set_issuer_name(&crt_w, subj);
    uint8_t ser[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    mbedtls_x509write_crt_set_serial_raw(&crt_w, ser, sizeof(ser));
    mbedtls_x509write_crt_set_validity(&crt_w, "20260101000000", "20280101000000");

    mbedtls_x509_san_list san;
    memset(&san, 0, sizeof(san));
    san.node.type = MBEDTLS_X509_SAN_DNS_NAME;
    san.node.san.unstructured_name.p = (unsigned char *)domain;
    san.node.san.unstructured_name.len = strlen(domain);
    mbedtls_x509write_crt_set_subject_alternative_name(&crt_w, &san);

    static const char acme_oid[] = "\x2B\x06\x01\x05\x05\x07\x01\x1F"; /* 1.3.6.1.5.5.7.1.31 */
    int rc_ext = mbedtls_x509write_crt_set_extension(&crt_w, acme_oid, 8, 1, ext_val, sizeof(ext_val));
    unsigned char der[4096];
    int der_len = mbedtls_x509write_crt_der(&crt_w, der, sizeof(der), mbedtls_ctr_drbg_random, &s->drbg);
    mbedtls_x509write_crt_free(&crt_w);
    if (der_len <= 0 || rc_ext != 0) {
        mbedtls_pk_free(&key);
        return -1;
    }

    int slot = -1;
    for (int i = 0; i < 8; i++) {
        if (s->acme_snis[i].active && strcmp(s->acme_snis[i].host, domain) == 0) { slot = i; break; }
        if (slot < 0 && !s->acme_snis[i].active) slot = i;
    }
    if (slot < 0) { mbedtls_pk_free(&key); return -1; }
    p9_sni_slot_t *ent = &s->acme_snis[slot];
    if (!ent->active) {
        memset(ent, 0, sizeof(*ent));
        strncpy(ent->host, domain, sizeof(ent->host) - 1);
    }
    uint32_t nxt = ent->active ? ((ent->cur_idx + 1u) & 7u) : 0u;
    p9_cert_gen_t *cg = &ent->gens[nxt];
    if (cg->active) { mbedtls_x509_crt_free(&cg->cert); mbedtls_pk_free(&cg->key); cg->active = 0; }
    mbedtls_x509_crt_init(&cg->cert);
    mbedtls_pk_init(&cg->key);
    if (mbedtls_x509_crt_parse_der_with_ext_cb(&cg->cert, der + sizeof(der) - (size_t)der_len,
                                               (size_t)der_len, 1, p9_acme_ext_cb, NULL) != 0) {
        mbedtls_pk_free(&key); return -1;
    }
    cg->key = key;
    cg->active = 1;
    __atomic_store_n(&ent->cur_idx, nxt, __ATOMIC_RELEASE);
    ent->active = 1;
    return 0;
}

int64_t yam_pal_tls_srv_set_ocsp(int64_t ctx_id, const char *ocsp_hex) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    strncpy(g_tls_srvs[idx].ocsp_staple_hex, ocsp_hex ? ocsp_hex : "", 2047);
    g_tls_srvs[idx].ocsp_staple_hex[2047] = '\0';
    return 0;
}

const char *yam_pal_tls_srv_get_ocsp(int64_t ctx_id) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return "";
    return g_tls_srvs[idx].ocsp_staple_hex;
}

int64_t yam_pal_tls_accept(int64_t ctx_id, int64_t tcp_fd) {
    int srv_idx = (int)ctx_id - 1;
    if (srv_idx < 0 || srv_idx >= P9_MAX_TLS_SRV || !g_tls_srvs[srv_idx].active || tcp_fd < 0)
        return -1;
    int slot = -1;
    for (int i = 0; i < P9_MAX_TLS_SSL; i++) {
        if (!g_tls_conns[i].active) { slot = i; break; }
    }
    if (slot < 0) return -1;
    p9_tls_conn_t *c = &g_tls_conns[slot];
    memset(c, 0, sizeof(*c));
    c->active = 1;
    c->fd = (int)tcp_fd;
    c->srv_idx = srv_idx;
    mbedtls_ssl_init(&c->ssl);
    if (mbedtls_ssl_setup(&c->ssl, &g_tls_srvs[srv_idx].conf) != 0) {
        mbedtls_ssl_free(&c->ssl);
        c->active = 0;
        return -1;
    }
    mbedtls_ssl_set_user_data_p(&c->ssl, &g_tls_srvs[srv_idx]);
    mbedtls_ssl_set_bio(&c->ssl, &c->fd, p9_bio_send, p9_bio_recv, NULL);
    return (int64_t)(slot + 1);
}

int64_t yam_pal_tls_handshake_step(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
    p9_tls_conn_t *c = &g_tls_conns[slot];
    if (c->handshake_done) return 0;
    int rc = mbedtls_ssl_handshake(&c->ssl);
    if (rc == 0) {
        c->handshake_done = 1;
        return 0;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return 1;
    return -1;
}

const char *yam_pal_tls_alpn(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return "";
    const char *a = mbedtls_ssl_get_alpn_protocol(&g_tls_conns[slot].ssl);
    return a ? a : "";
}

const char *yam_pal_tls_version(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return "";
    return mbedtls_ssl_get_version(&g_tls_conns[slot].ssl);
}

static char g_tls_fpr_hex[65];

const char *yam_pal_tls_peer_cert_sha256(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return "";
    p9_tls_conn_t *c = &g_tls_conns[slot];
    const mbedtls_x509_crt *crt = mbedtls_ssl_get_peer_cert(&c->ssl);
    if (!crt || !crt->raw.p || crt->raw.len == 0) return "";
    unsigned char dig[32];
    if (mbedtls_sha256(crt->raw.p, crt->raw.len, dig, 0) != 0) return "";
    static const char hd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        c->peer_fpr[i * 2]     = hd[(dig[i] >> 4) & 0xF];
        c->peer_fpr[i * 2 + 1] = hd[dig[i] & 0xF];
    }
    c->peer_fpr[64] = '\0';
    mbedtls_platform_zeroize(dig, sizeof(dig));
    return c->peer_fpr;
}

const char *yam_pal_tls_peer_subject(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return "";
    p9_tls_conn_t *c = &g_tls_conns[slot];
    const mbedtls_x509_crt *crt = mbedtls_ssl_get_peer_cert(&c->ssl);
    if (!crt) return "";
    int n = mbedtls_x509_dn_gets(c->peer_subj, sizeof(c->peer_subj), &crt->subject);
    if (n < 0) {
        c->peer_subj[0] = '\0';
        return "";
    }
    c->peer_subj[sizeof(c->peer_subj) - 1u] = '\0';
    return c->peer_subj;
}

const char *yam_pal_tls_cert_file_sha256(const char *path) {
    unsigned char buf[16384];
    int n = p9_read_file_pem(path, buf, sizeof(buf));
    if (n <= 0) return "";
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    int rc = mbedtls_x509_crt_parse(&crt, buf, (size_t)n + 1u);
    if (rc != 0) {
        mbedtls_x509_crt_free(&crt);
        mbedtls_x509_crt_init(&crt);
        rc = mbedtls_x509_crt_parse_der(&crt, buf, (size_t)n);
    }
    if (rc != 0 || !crt.raw.p || crt.raw.len == 0) {
        mbedtls_x509_crt_free(&crt);
        mbedtls_platform_zeroize(buf, sizeof(buf));
        return "";
    }
    unsigned char dig[32];
    mbedtls_sha256(crt.raw.p, crt.raw.len, dig, 0);
    static const char hd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        g_tls_fpr_hex[i * 2]     = hd[(dig[i] >> 4) & 0xF];
        g_tls_fpr_hex[i * 2 + 1] = hd[dig[i] & 0xF];
    }
    g_tls_fpr_hex[64] = '\0';
    mbedtls_x509_crt_free(&crt);
    mbedtls_platform_zeroize(dig, sizeof(dig));
    mbedtls_platform_zeroize(buf, sizeof(buf));
    return g_tls_fpr_hex;
}

const char *yam_pal_tls_read_str(int64_t ssl_id, int64_t max_bytes) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return "EOF";
    if (max_bytes <= 0 || max_bytes > 32768) max_bytes = 8192;
    char *out = p9_buf_ensure((size_t)max_bytes + 8u);
    if (!out) return "EOF";
    int n = mbedtls_ssl_read(&g_tls_conns[slot].ssl, (unsigned char *)(out + 3), (size_t)max_bytes);
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return "";
    if (n <= 0) return "EOF";
    out[0] = 'O'; out[1] = 'K'; out[2] = ':';
    out[3 + n] = '\0';
    return out;
}

const char *yam_pal_tls_read_hex(int64_t ssl_id, int64_t max_bytes) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return "EOF";
    if (max_bytes <= 0 || max_bytes > 16384) max_bytes = 8192;
    unsigned char tmp[16384];
    int n = mbedtls_ssl_read(&g_tls_conns[slot].ssl, tmp, (size_t)max_bytes);
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return "";
    if (n <= 0) return "EOF";
    char *out = p9_buf_ensure((size_t)n * 2u + 8u);
    if (!out) return "EOF";
    out[0] = 'O'; out[1] = 'K'; out[2] = ':';
    p9_hex_encode(tmp, (size_t)n, out + 3);
    return out;
}

int64_t yam_pal_tls_write_str(int64_t ssl_id, const char *s) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active || !s) return -1;
    size_t len = strlen(s);
    int n = mbedtls_ssl_write(&g_tls_conns[slot].ssl, (const unsigned char *)s, len);
    if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ) return -11;
    return (int64_t)n;
}

int64_t yam_pal_tls_write_hex(int64_t ssl_id, const char *hex) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active || !hex) return -1;
    uint8_t tmp[16384];
    size_t n = p9_hex_decode(hex, tmp, sizeof(tmp));
    if (n == 0) return 0;
    int w = mbedtls_ssl_write(&g_tls_conns[slot].ssl, tmp, n);
    if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ) return -11;
    return (int64_t)w;
}

int64_t yam_pal_tls_read_bin(int64_t ssl_id, uint8_t *dst, int64_t max_bytes) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
    if (!dst || max_bytes <= 0) return -1;
    int n = mbedtls_ssl_read(&g_tls_conns[slot].ssl, dst, (size_t)max_bytes);
    if (n > 0) return (int64_t)n;
    if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return -11;
    return -1;
}

int64_t yam_pal_tls_write_bin(int64_t ssl_id, const uint8_t *src, int64_t len) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
    if (len < 0 || (len > 0 && !src)) return -1;
    if (len == 0) return 0;
    int w = mbedtls_ssl_write(&g_tls_conns[slot].ssl, src, (size_t)len);
    if (w >= 0) return (int64_t)w;
    if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ) return -11;
    return -1;
}

int64_t yam_pal_tls_close(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
    p9_tls_conn_t *c = &g_tls_conns[slot];
    mbedtls_ssl_close_notify(&c->ssl);
    mbedtls_ssl_free(&c->ssl);
    if (c->is_client) {
        mbedtls_x509_crt_free(&c->cli_ca);
        mbedtls_ssl_config_free(&c->cli_conf);
        mbedtls_ctr_drbg_free(&c->cli_drbg);
        mbedtls_entropy_free(&c->cli_ent);
    }
    if (c->fd >= 0) close(c->fd);
    c->active = 0;
    return 0;
}

/* TLS 1.3 Client (for ACMEv2 HTTPS & upstream HTTPS proxies) */
int64_t yam_pal_tls_cli_connect(const char *ip_str, int64_t port, const char *sni, const char *ca_path) {
    p9_ensure_psa();
    int64_t fd = yam_pal_tcp_connect_fd(ip_str, port);
    if (fd < 0) return -1;
    int slot = -1;
    for (int i = 0; i < P9_MAX_TLS_SSL; i++) {
        if (!g_tls_conns[i].active) { slot = i; break; }
    }
    if (slot < 0) { close((int)fd); return -1; }
    p9_tls_conn_t *c = &g_tls_conns[slot];
    memset(c, 0, sizeof(*c));
    c->active = 1;
    c->is_client = 1;
    c->fd = (int)fd;
    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->cli_conf);
    mbedtls_x509_crt_init(&c->cli_ca);
    mbedtls_entropy_init(&c->cli_ent);
    mbedtls_ctr_drbg_init(&c->cli_drbg);
    if (mbedtls_ctr_drbg_seed(&c->cli_drbg, mbedtls_entropy_func, &c->cli_ent,
                              (const unsigned char *)"yamweb-cli", 10) != 0 ||
        mbedtls_ssl_config_defaults(&c->cli_conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        yam_pal_tls_close((int64_t)(slot + 1));
        return -1;
    }
    mbedtls_ssl_conf_rng(&c->cli_conf, mbedtls_ctr_drbg_random, &c->cli_drbg);
    if (ca_path && ca_path[0]) {
        unsigned char cpem[8192];
        int cl = p9_read_file_pem(ca_path, cpem, sizeof(cpem));
        if (cl > 0 && mbedtls_x509_crt_parse(&c->cli_ca, cpem, (size_t)cl + 1u) == 0) {
            mbedtls_ssl_conf_ca_chain(&c->cli_conf, &c->cli_ca, NULL);
            mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        } else {
            mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_NONE);
        }
    } else {
        mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    if (mbedtls_ssl_setup(&c->ssl, &c->cli_conf) != 0) {
        yam_pal_tls_close((int64_t)(slot + 1));
        return -1;
    }
    if (sni && sni[0]) mbedtls_ssl_set_hostname(&c->ssl, sni);
    mbedtls_ssl_set_bio(&c->ssl, &c->fd, p9_bio_send, p9_bio_recv, NULL);
    int rc;
    while ((rc = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
    }
    c->handshake_done = 1;
    return (int64_t)(slot + 1);
}

/* ACMEv2 Cryptographic Helpers (ECDSA P-256 JWK, JWS ES256, PKCS#10 CSR) */
const char *yam_pal_b64u_str(const char *s) {
    if (!s) s = "";
    size_t len = strlen(s);
    char *out = p9_buf_ensure(len * 2u + 16u);
    if (!out) return "";
    p9_b64u_encode((const uint8_t *)s, len, out, len * 2u + 16u);
    return out;
}

const char *yam_pal_sha256_b64u(const char *s) {
    if (!s) s = "";
    uint8_t dig[32];
    mbedtls_sha256((const unsigned char *)s, strlen(s), dig, 0);
    char *out = p9_buf_ensure(64);
    if (!out) return "";
    p9_b64u_encode(dig, 32, out, 64);
    return out;
}

const char *yam_pal_acme_keygen_pem(void) {
    p9_ensure_psa();
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context pk;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&pk);
    char *out = p9_buf_ensure(1024);
    if (!out) return "ERR";
    out[0] = '\0';
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"acme-acct", 9) == 0 &&
        mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk),
                            mbedtls_ctr_drbg_random, &drbg) == 0) {
        mbedtls_pk_write_key_pem(&pk, (unsigned char *)out, 1024);
    }
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return out[0] ? out : "ERR";
}

static int p9_ec_extract_xy(const char *priv_pem, char *xb, size_t xcap, char *yb, size_t ycap) {
    p9_ensure_psa();
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context pk;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&pk);
    int ok = 0;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"acme-xy", 7) == 0 &&
        mbedtls_pk_parse_key(&pk, (const unsigned char *)priv_pem, strlen(priv_pem) + 1u,
                             NULL, 0, mbedtls_ctr_drbg_random, &drbg) == 0 &&
        mbedtls_pk_get_type(&pk) == MBEDTLS_PK_ECKEY) {
        mbedtls_ecp_keypair *ec = mbedtls_pk_ec(pk);
        uint8_t pt[65];
        size_t olen = 0;
        mbedtls_ecp_group grp;
        mbedtls_ecp_point Q;
        mbedtls_ecp_group_init(&grp);
        mbedtls_ecp_point_init(&Q);
        if (mbedtls_ecp_export(ec, &grp, NULL, &Q) == 0 &&
            mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &olen, pt, sizeof(pt)) == 0 && olen == 65) {
            p9_b64u_encode(pt + 1, 32, xb, xcap);
            p9_b64u_encode(pt + 33, 32, yb, ycap);
            ok = 1;
        }
        mbedtls_ecp_point_free(&Q);
        mbedtls_ecp_group_free(&grp);
    }
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return ok ? 0 : -1;
}

const char *yam_pal_acme_jwk_json(const char *priv_pem) {
    char xb[64], yb[64];
    if (!priv_pem || p9_ec_extract_xy(priv_pem, xb, sizeof(xb), yb, sizeof(yb)) != 0) return "ERR";
    char *out = p9_buf_ensure(256);
    if (!out) return "ERR";
    size_t p = 0;
    const char *p1 = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"";
    const char *p2 = "\",\"y\":\"";
    const char *p3 = "\"}";
    memcpy(out + p, p1, strlen(p1)); p += strlen(p1);
    memcpy(out + p, xb, strlen(xb)); p += strlen(xb);
    memcpy(out + p, p2, strlen(p2)); p += strlen(p2);
    memcpy(out + p, yb, strlen(yb)); p += strlen(yb);
    memcpy(out + p, p3, strlen(p3)); p += strlen(p3);
    out[p] = '\0';
    return out;
}

const char *yam_pal_acme_jws_es256(const char *priv_pem, const char *protected_json, const char *payload_str) {
    if (!priv_pem || !protected_json) return "ERR";
    if (!payload_str) payload_str = "";
    p9_ensure_psa();

    size_t prot_len = strlen(protected_json);
    size_t pay_len = strlen(payload_str);
    size_t need = (prot_len + pay_len) * 2u + 512u;
    char *b64_prot = (char *)malloc(prot_len * 2u + 16u);
    char *b64_pay  = (char *)malloc(pay_len * 2u + 16u);
    if (!b64_prot || !b64_pay) { free(b64_prot); free(b64_pay); return "ERR"; }
    size_t pl = p9_b64u_encode((const uint8_t *)protected_json, prot_len, b64_prot, prot_len * 2u + 16u);
    size_t al = p9_b64u_encode((const uint8_t *)payload_str, pay_len, b64_pay, pay_len * 2u + 16u);

    size_t sin_len = pl + 1u + al;
    char *sign_in = (char *)malloc(sin_len + 1u);
    if (!sign_in) { free(b64_prot); free(b64_pay); return "ERR"; }
    memcpy(sign_in, b64_prot, pl);
    sign_in[pl] = '.';
    memcpy(sign_in + pl + 1u, b64_pay, al);
    sign_in[sin_len] = '\0';

    uint8_t digest[32];
    mbedtls_sha256((const unsigned char *)sign_in, sin_len, digest, 0);
    free(sign_in);

    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context pk;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&pk);

    uint8_t rawsig[64];
    int ok = 0;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"acme-jws", 8) == 0 &&
        mbedtls_pk_parse_key(&pk, (const unsigned char *)priv_pem, strlen(priv_pem) + 1u,
                             NULL, 0, mbedtls_ctr_drbg_random, &drbg) == 0) {
        mbedtls_mpi r, s;
        mbedtls_ecp_group grp;
        mbedtls_mpi d;
        mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
        mbedtls_ecp_group_init(&grp); mbedtls_mpi_init(&d);
        if (mbedtls_ecp_export(mbedtls_pk_ec(pk), &grp, &d, NULL) == 0 &&
            mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &d, digest, 32, MBEDTLS_MD_SHA256,
                                       mbedtls_ctr_drbg_random, &drbg) == 0 &&
            mbedtls_mpi_write_binary(&r, rawsig, 32) == 0 &&
            mbedtls_mpi_write_binary(&s, rawsig + 32, 32) == 0) {
            ok = 1;
        }
        mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
        mbedtls_ecp_group_free(&grp); mbedtls_mpi_free(&d);
    }
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);

    if (!ok) { free(b64_prot); free(b64_pay); return "ERR"; }
    char b64_sig[128];
    size_t sl = p9_b64u_encode(rawsig, 64, b64_sig, sizeof(b64_sig));

    char *out = p9_buf_ensure(need);
    if (!out) { free(b64_prot); free(b64_pay); return "ERR"; }
    size_t p = 0;
    const char *k1 = "{\"protected\":\"";
    const char *k2 = "\",\"payload\":\"";
    const char *k3 = "\",\"signature\":\"";
    const char *k4 = "\"}";
    memcpy(out + p, k1, strlen(k1)); p += strlen(k1);
    memcpy(out + p, b64_prot, pl); p += pl;
    memcpy(out + p, k2, strlen(k2)); p += strlen(k2);
    memcpy(out + p, b64_pay, al); p += al;
    memcpy(out + p, k3, strlen(k3)); p += strlen(k3);
    memcpy(out + p, b64_sig, sl); p += sl;
    memcpy(out + p, k4, strlen(k4)); p += strlen(k4);
    out[p] = '\0';
    free(b64_prot);
    free(b64_pay);
    return out;
}

const char *yam_pal_acme_csr_b64u(const char *domain, const char *out_key_path) {
    if (!domain || !domain[0] || !out_key_path || !out_key_path[0]) return "ERR";
    p9_ensure_psa();

    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_pk_context key;
    mbedtls_x509write_csr csr;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_pk_init(&key);
    mbedtls_x509write_csr_init(&csr);

    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"acme-csr", 8) != 0 ||
        mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0 ||
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key),
                            mbedtls_ctr_drbg_random, &drbg) != 0) {
        mbedtls_x509write_csr_free(&csr); mbedtls_pk_free(&key);
        mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
        return "ERR";
    }

    unsigned char kpem[1024];
    memset(kpem, 0, sizeof(kpem));
    if (mbedtls_pk_write_key_pem(&key, kpem, sizeof(kpem)) == 0) {
        int kfd = open64(out_key_path, 01 | 0100 | 01000 /* WRONLY|CREAT|TRUNC */, 0600);
        if (kfd >= 0) {
            write(kfd, kpem, strlen((char *)kpem));
            fsync(kfd);
            close(kfd);
        }
    }

    char subj[160];
    memset(subj, 0, sizeof(subj));
    memcpy(subj, "CN=", 3);
    strncpy(subj + 3, domain, sizeof(subj) - 4);
    mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
    mbedtls_x509write_csr_set_key(&csr, &key);
    mbedtls_x509write_csr_set_subject_name(&csr, subj);
    mbedtls_x509_san_list san;
    memset(&san, 0, sizeof(san));
    san.node.type = MBEDTLS_X509_SAN_DNS_NAME;
    san.node.san.unstructured_name.p = (unsigned char *)domain;
    san.node.san.unstructured_name.len = strlen(domain);
    mbedtls_x509write_csr_set_subject_alternative_name(&csr, &san);

    unsigned char der[2048];
    int der_len = mbedtls_x509write_csr_der(&csr, der, sizeof(der), mbedtls_ctr_drbg_random, &drbg);
    mbedtls_x509write_csr_free(&csr);
    mbedtls_pk_free(&key);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);

    if (der_len <= 0) return "ERR";
    const unsigned char *der_start = der + sizeof(der) - (size_t)der_len;
    char *out = p9_buf_ensure((size_t)der_len * 2u + 16u);
    if (!out) return "ERR";
    p9_b64u_encode(der_start, (size_t)der_len, out, (size_t)der_len * 2u + 16u);
    return out;
}

/* ---- Phase 9 t5: QUIC/HTTP/3 + capability-sandboxed Wasm worker bridges ---- */
int64_t yam_pal_quic_h3_selftest(void) {
    uint64_t mask = 0;
    int rc = quic_h3_selftest(&mask);
    return (rc == 0) ? (int64_t)(mask | 0x100u) : (int64_t)mask;
}

int64_t yam_pal_wasm_selftest(void) {
    uint64_t mask = 0;
    uint32_t fuel = 0;
    int rc = wasm_selftest(&mask, &fuel);
    if (rc != 0) return (int64_t)mask;
    return (int64_t)(mask | 0x100u | ((uint64_t)(fuel & 0xFFFFu) << 16));
}

int64_t yam_pal_wasm_run_worker(const void *mod, int64_t len, int64_t arg,
                                int64_t fuel, int64_t mem_pages, int64_t caps) {
    if (!mod || len <= 0) return -1;
    wasm_worker_t w;
    memset(&w, 0, sizeof(w));
    if (fuel <= 0 || fuel > 0xFFFFFFFFLL) return -1;
    if (mem_pages <= 0 || mem_pages > WASM_MINI_MAX_PAGES) return -1;
    w.fuel = (uint64_t)fuel;
    w.mem_pages = (uint32_t)mem_pages;
    w.caps = (uint32_t)caps;
    int32_t out = 0;
    int rc = wasm_run_worker((const uint8_t *)mod, (size_t)len, (int32_t)arg, &w, &out);
    if (rc != 0) return -1000 - (int64_t)w.traps;
    return (int64_t)out;
}
