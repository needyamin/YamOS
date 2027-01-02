/* ============================================================================
 * YamOS PAL Bridges for Spid3r AOT (YamWeb, ACMEv2, SHM, FD-Pass)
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
#include "../netp9/quic_h3.h"
#include "../netp9/wasm_mini.h"
#include "../hsm/pkcs11_kmip.h"
#include "../../../crypto/ed25519.h"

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
int getpeername(int sockfd, void *addr, uint32_t *alen);
int socket(int domain, int type, int protocol);
int bind(int sockfd, const void *addr, uint32_t addrlen);
int connect(int sockfd, const void *addr, uint32_t addrlen);
int listen(int sockfd, int backlog);
int setsockopt(int sockfd, int lvl, int opt, const void *val, uint32_t len);
int fsync(int fd);
int64_t sendmsg(int sockfd, const void *msg, int flags);
int64_t recvmsg(int sockfd, void *msg, int flags);

/* Weak POSIX shims for statically linked mbedTLS in libyam_pal.a */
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

static int p9_parse_ipv4_strict(const char *ip, uint32_t *out_ho) {
    if (!ip || !ip[0] || !out_ho) return 0;
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0;
    uint32_t cur = 0;
    int has = 0;
    for (const char *p = ip; ; p++) {
        if (*p >= '0' && *p <= '9') {
            cur = cur * 10u + (uint32_t)(*p - '0');
            if (cur > 255u) return 0;
            has = 1;
        } else if (*p == '.' || *p == '\0') {
            if (!has || idx >= 4) return 0;
            parts[idx++] = cur;
            cur = 0;
            has = 0;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    *out_ho = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return 1;
}

static uint32_t p9_parse_ipv4(const char *ip) {
    uint32_t ho = 0;
    return p9_parse_ipv4_strict(ip, &ho) ? ho : 0;
}

static int p9_str_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return 0;
    }
    return *a == '\0' && *b == '\0';
}

static int p9_hosts_lookup(const char *host, uint32_t *out_ho) {
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)"/etc/hosts", 0);
    if (fd < 0) return -1;
    char buf[4096];
    int64_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        if (*p == '#') {
            while (*p && *p != '\n') p++;
            continue;
        }
        char *ip_tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '#') p++;
        char sep = *p;
        *p = '\0';
        uint32_t ip_ho = 0;
        int valid = p9_parse_ipv4_strict(ip_tok, &ip_ho);
        if (sep == '\r' || sep == '\n' || sep == '\0') { if (sep) p++; continue; }
        if (sep == '#') { while (*p && *p != '\n') p++; continue; }
        p++;
        while (*p && *p != '\n') {
            while (*p == ' ' || *p == '\t' || *p == '\r') p++;
            if (!*p || *p == '\n') break;
            if (*p == '#') { while (*p && *p != '\n') p++; break; }
            char *name_tok = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '#') p++;
            char nsep = *p;
            *p = '\0';
            if (valid && p9_str_ieq(name_tok, host)) {
                *out_ho = ip_ho;
                return 0;
            }
            if (nsep == '#') { while (*p && *p != '\n') p++; break; }
            if (nsep == '\n' || nsep == '\0') break;
            p++;
        }
    }
    return -1;
}

int p9_resolve_ipv4_ho(const char *host, uint32_t *out_ho) {
    if (!host || !host[0] || !out_ho) return -1;
    if (p9_parse_ipv4_strict(host, out_ho)) return 0;
    if (p9_str_ieq(host, "localhost")) {
        *out_ho = (127u << 24) | 1u;
        return 0;
    }
    if (p9_hosts_lookup(host, out_ho) == 0) return 0;
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen > 253u) return -1;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.out1 = (uint64_t)(uintptr_t)host;
    arg.u1 = (uint32_t)hlen;
    int64_t rc = (int64_t)syscall2(SYS_NET_CTL, YAM_NET_CTL_DNS_RESOLVE, (uint64_t)(uintptr_t)&arg);
    if (rc == 0 && arg.out2 != 0) {
        *out_ho = (uint32_t)arg.out2;
        return 0;
    }
    return -1;
}

static char g_p9_resolved_ip[32];

const char *yam_pal_net_resolve_ipv4(const char *host) {
    uint32_t ip_ho = 0;
    if (p9_resolve_ipv4_ho(host, &ip_ho) != 0) return "";
    size_t pos = 0;
    uint32_t oct[4] = { (ip_ho >> 24) & 0xFFu, (ip_ho >> 16) & 0xFFu,
                        (ip_ho >> 8) & 0xFFu, ip_ho & 0xFFu };
    for (int i = 0; i < 4; i++) {
        if (i > 0) g_p9_resolved_ip[pos++] = '.';
        pos += p9_fmt_i64((int64_t)oct[i], g_p9_resolved_ip + pos);
    }
    g_p9_resolved_ip[pos] = '\0';
    return g_p9_resolved_ip;
}

int64_t yam_pal_feature_enabled(int64_t feat_id) {
    if (feat_id < 0 || feat_id >= 64) return 0;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    int64_t rc = (int64_t)syscall2(SYS_NET_CTL, YAM_NET_CTL_FEATURE_GET, (uint64_t)(uintptr_t)&arg);
    if (rc != 0) return 0;
    return ((arg.out1 >> (uint64_t)feat_id) & 1ULL) != 0ULL ? 1 : 0;
}

static uint16_t p9_htons(uint16_t x) { return (uint16_t)((x >> 8) | (x << 8)); }
static uint32_t p9_htonl(uint32_t x) {
    return ((x & 0xFFu) << 24) | ((x & 0xFF00u) << 8) | ((x & 0xFF0000u) >> 8) | ((x >> 24) & 0xFFu);
}

/* ============================================================================
 * 1. Native TCP, SO_REUSEPORT, epoll, AF_UNIX SCM_RIGHTS, SHM & gzip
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

/* Peer IPv4 of an established TCP fd as dotted-quad (kernel SYS_GETPEERNAME).
 * Falls back to loopback if the peer address is unavailable. */
const char *yam_pal_tcp_peer_ip_fd(int64_t fd) {
    char *out = p9_buf_ensure(16);
    if (!out) return "127.0.0.1";
    p9_sockaddr_in_t sa;
    uint32_t len = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    if (getpeername((int)fd, &sa, &len) != 0) {
        out[0] = '1'; out[1] = '2'; out[2] = '7'; out[3] = '.';
        out[4] = '0'; out[5] = '.'; out[6] = '0'; out[7] = '.';
        out[8] = '1'; out[9] = '\0';
        return out;
    }
    const uint8_t *b = (const uint8_t *)&sa.sin_addr;
    size_t pos = 0;
    for (int i = 0; i < 4; i++) {
        unsigned v = b[i];
        if (v >= 100) out[pos++] = (char)('0' + v / 100);
        if (v >= 10) out[pos++] = (char)('0' + (v / 10) % 10);
        out[pos++] = (char)('0' + v % 10);
        if (i < 3) out[pos++] = '.';
    }
    out[pos] = '\0';
    return out;
}

int64_t yam_pal_fd_set_nonblock(int64_t fd, int64_t nb);

typedef struct __attribute__((packed)) {
    int fd;
    short events;
    short revents;
} p9_pollfd_t;

int64_t yam_pal_tcp_connect_timeout_fd(const char *ip_str, int64_t port, int64_t timeout_ms) {
    uint32_t ip_ho = 0;
    if (p9_resolve_ipv4_ho(ip_str, &ip_ho) != 0 || ip_ho == 0) return -1;
    if (timeout_ms < 50) timeout_ms = 50;
    if (timeout_ms > 30000) timeout_ms = 30000;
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
        int failed = 0;
        int max_iters = (int)((timeout_ms + 9) / 10);
        for (int i = 0; i < max_iters; i++) {
            p9_pollfd_t pfd;
            pfd.fd = fd;
            pfd.events = 0x004 /* POLLOUT */;
            pfd.revents = 0;
            int64_t pr = (int64_t)syscall3(SYS_POLL, (uint64_t)(uintptr_t)&pfd, 1, 10);
            if (pr > 0) {
                if (pfd.revents & (0x008 | 0x010 /* POLLERR | POLLHUP */)) { failed = 1; break; }
                if (pfd.revents & 0x004 /* POLLOUT */) { connected = 1; break; }
            }
        }
        if (!connected) {
            close(fd);
            return failed ? -1 : -110;
        }
    }
    yam_pal_fd_set_nonblock((int64_t)fd, 0);
    return (int64_t)fd;
}

int64_t yam_pal_tcp_connect_nb_fd(const char *ip_str, int64_t port) {
    uint32_t ip_ho = 0;
    if (p9_resolve_ipv4_ho(ip_str, &ip_ho) != 0 || ip_ho == 0) return -1;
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
    }
    return (int64_t)fd;
}

int64_t yam_pal_tcp_connect_fd(const char *ip_str, int64_t port) {
    uint32_t ip_ho = 0;
    if (p9_resolve_ipv4_ho(ip_str, &ip_ho) != 0 || ip_ho == 0) return -1;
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
    p9_sni_slot_t snis[24];
    p9_sni_slot_t acme_snis[8];
    char ocsp_staple_hex[2048];
    char tls_policy[32];
    char hsm_uri[160];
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
    mbedtls_x509_crt cli_own_crt;
    mbedtls_pk_context cli_own_key;
    int cli_has_own;
    int cli_resumed;
    const char *cli_alpn[4];
    char cli_alpn_buf[3][24];
    mbedtls_entropy_context cli_ent;
    mbedtls_ctr_drbg_context cli_drbg;
    char peer_fpr[65];
    char peer_subj[256];
} p9_tls_conn_t;

#define P9_MAX_CLI_SESS 16
typedef struct {
    int valid;
    char key[96];
    mbedtls_ssl_session sess;
} p9_cli_sess_ent_t;
static p9_cli_sess_ent_t g_tls_cli_sess[P9_MAX_CLI_SESS];

static p9_tls_conn_t g_tls_conns[P9_MAX_TLS_SSL];

static int p9_acme_ext_cb(void *p_ctx, mbedtls_x509_crt const *crt,
                          mbedtls_x509_buf const *oid, int critical,
                          const unsigned char *p, const unsigned char *end) {
    (void)p_ctx; (void)crt; (void)oid; (void)critical; (void)p; (void)end;
    return 0;
}

static int p9_ascii_lower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static int p9_strcasecmp(const char *a, const char *b) {
    if (!a || !b) return -1;
    while (*a && *b) {
        int la = p9_ascii_lower((unsigned char)*a);
        int lb = p9_ascii_lower((unsigned char)*b);
        if (la != lb) return la - lb;
        a++; b++;
    }
    return p9_ascii_lower((unsigned char)*a) - p9_ascii_lower((unsigned char)*b);
}

static int p9_wildcard_sni_match(const char *pattern, const char *host) {
    if (!pattern || !host) return 0;
    if (pattern[0] != '*' || pattern[1] != '.' || pattern[2] == '\0') return 0;
    /* RFC 6125 single-label wildcard: *.example.com matches a.example.com,
     * never example.com and never a.b.example.com. */
    const char *dot = (const char *)0;
    for (const char *q = host; *q; q++) {
        if (*q == '.') { dot = q; break; }
    }
    if (!dot || dot == host) return 0;
    return p9_strcasecmp(dot, pattern + 1) == 0;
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
                if (srv->acme_snis[i].active && p9_strcasecmp(srv->acme_snis[i].host, hbuf) == 0) {
                    uint32_t g = __atomic_load_n(&srv->acme_snis[i].cur_idx, __ATOMIC_ACQUIRE);
                    p9_cert_gen_t *cg = &srv->acme_snis[i].gens[g & 7u];
                    if (cg->active) return mbedtls_ssl_set_hs_own_cert(ssl, &cg->cert, &cg->key);
                }
            }
        }

        /* Pass 1: exact case-insensitive SNI match */
        for (int i = 0; i < 24; i++) {
            if (srv->snis[i].active && p9_strcasecmp(srv->snis[i].host, hbuf) == 0) {
                uint32_t g = __atomic_load_n(&srv->snis[i].cur_idx, __ATOMIC_ACQUIRE);
                p9_cert_gen_t *cg = &srv->snis[i].gens[g & 7u];
                if (cg->active) return mbedtls_ssl_set_hs_own_cert(ssl, &cg->cert, &cg->key);
            }
        }
        /* Pass 2: RFC 6125 single-label wildcard SNI match (*.domain) */
        for (int i = 0; i < 24; i++) {
            if (srv->snis[i].active && p9_wildcard_sni_match(srv->snis[i].host, hbuf)) {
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

int yam_pal_tls_srv_export_active(int64_t ctx_id, const char *sni_host,
                                  const mbedtls_x509_crt **out_crt,
                                  mbedtls_pk_context **out_key,
                                  mbedtls_ctr_drbg_context **out_drbg,
                                  uint32_t *out_gen) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    p9_tls_srv_t *srv = &g_tls_srvs[idx];
    if (out_drbg) *out_drbg = &srv->drbg;
    if (sni_host && sni_host[0]) {
        for (int i = 0; i < 24; i++) {
            if (srv->snis[i].active && p9_strcasecmp(srv->snis[i].host, sni_host) == 0) {
                uint32_t g = __atomic_load_n(&srv->snis[i].cur_idx, __ATOMIC_ACQUIRE);
                p9_cert_gen_t *cg = &srv->snis[i].gens[g & 7u];
                if (cg->active) {
                    if (out_crt) *out_crt = &cg->cert;
                    if (out_key) *out_key = &cg->key;
                    if (out_gen) *out_gen = g;
                    return 0;
                }
            }
        }
        for (int i = 0; i < 24; i++) {
            if (srv->snis[i].active && p9_wildcard_sni_match(srv->snis[i].host, sni_host)) {
                uint32_t g = __atomic_load_n(&srv->snis[i].cur_idx, __ATOMIC_ACQUIRE);
                p9_cert_gen_t *cg = &srv->snis[i].gens[g & 7u];
                if (cg->active) {
                    if (out_crt) *out_crt = &cg->cert;
                    if (out_key) *out_key = &cg->key;
                    if (out_gen) *out_gen = g;
                    return 0;
                }
            }
        }
    }
    uint32_t dg = __atomic_load_n(&srv->dflt_cur, __ATOMIC_ACQUIRE);
    p9_cert_gen_t *dc = &srv->dflt_gens[dg & 7u];
    if (!dc->active) return -1;
    if (out_crt) *out_crt = &dc->cert;
    if (out_key) *out_key = &dc->key;
    if (out_gen) *out_gen = dg;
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
    for (int i = 0; i < 24; i++) {
        if (s->snis[i].active && p9_strcasecmp(s->snis[i].host, sni_host) == 0) { slot = i; break; }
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

/* generate a self-signed per-site certificate (ECDSA P-256, SAN DNS)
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

/* remove a per-site SNI entry from the TLS server context so a
 * deleted site no longer serves its certificate. Idempotent. */
int64_t yam_pal_tls_srv_remove_sni(int64_t ctx_id, const char *sni_host) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    if (!sni_host || !sni_host[0]) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[idx];
    for (int i = 0; i < 24; i++) {
        if (s->snis[i].active && p9_strcasecmp(s->snis[i].host, sni_host) == 0) {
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

/* PAL buffer header protocol — must match yam_buf_hdr_t in yam_pal_net.c:
 * {uint64 cap; uint64 len;} precedes the user area returned by buf_alloc. */
typedef struct {
    uint64_t cap;
    uint64_t len;
} yam_web_buf_hdr_t;

/* Append raw TLS plaintext into a PAL buffer at its current len and extend the
 * header length (same protocol as yam_pal_fd_read_bin). Return codes match:
 * >0 bytes, 0 = close-notify EOF, -11 = WANT_READ, -1 = error. */
int64_t yam_pal_tls_read_bin2(int64_t ssl_id, void *p, int64_t max_bytes) {
    if (!p || max_bytes <= 0) return -1;
    yam_web_buf_hdr_t *h = (yam_web_buf_hdr_t *)((uint8_t *)p - sizeof(yam_web_buf_hdr_t));
    if ((uint64_t)max_bytes > h->cap - h->len) max_bytes = (int64_t)(h->cap - h->len);
    if (max_bytes <= 0) return -1;
    int64_t n = yam_pal_tls_read_bin(ssl_id, (uint8_t *)p + h->len, max_bytes);
    if (n > 0) h->len += (uint64_t)n;
    return n;
}

int64_t yam_pal_tls_close(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
    p9_tls_conn_t *c = &g_tls_conns[slot];
    mbedtls_ssl_close_notify(&c->ssl);
    mbedtls_ssl_free(&c->ssl);
    if (c->is_client) {
        if (c->cli_has_own) {
            mbedtls_x509_crt_free(&c->cli_own_crt);
            mbedtls_pk_free(&c->cli_own_key);
        }
        mbedtls_x509_crt_free(&c->cli_ca);
        mbedtls_ssl_config_free(&c->cli_conf);
        mbedtls_ctr_drbg_free(&c->cli_drbg);
        mbedtls_entropy_free(&c->cli_ent);
    }
    if (c->fd >= 0) close(c->fd);
    c->active = 0;
    return 0;
}

int64_t yam_pal_tls_fd(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
    return (int64_t)g_tls_conns[slot].fd;
}

int64_t yam_pal_tls_cli_resumed(int64_t ssl_id) {
    int slot = (int)ssl_id - 1;
    if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return 0;
    return (int64_t)g_tls_conns[slot].cli_resumed;
}

int64_t yam_pal_tls_cli_connect_ex(const char *ip_str, int64_t port, const char *sni,
                                   const char *ca_path, const char *client_cert_path,
                                   const char *client_key_path, const char *alpn_csv,
                                   const char *resume_key, int64_t timeout_ms) {
    p9_ensure_psa();
    if (timeout_ms <= 0) timeout_ms = 5000;
    int64_t fd = yam_pal_tcp_connect_timeout_fd(ip_str, port, timeout_ms);
    if (fd < 0) return fd;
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
    mbedtls_ssl_conf_min_tls_version(&c->cli_conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&c->cli_conf, MBEDTLS_SSL_VERSION_TLS1_3);
    if (ca_path && ca_path[0]) {
        const size_t ca_cap = 262144u;
        unsigned char *cpem = (unsigned char *)malloc(ca_cap);
        if (!cpem) { yam_pal_tls_close((int64_t)(slot + 1)); return -1; }
        int cl = p9_read_file_pem(ca_path, cpem, ca_cap);
        int prc = (cl > 0) ? mbedtls_x509_crt_parse(&c->cli_ca, cpem, (size_t)cl + 1u) : -1;
        free(cpem);
        if (cl <= 0 || prc < 0 || c->cli_ca.raw.len == 0) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        mbedtls_ssl_conf_ca_chain(&c->cli_conf, &c->cli_ca, NULL);
        mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    if (client_cert_path && client_cert_path[0] && client_key_path && client_key_path[0]) {
        mbedtls_x509_crt_init(&c->cli_own_crt);
        mbedtls_pk_init(&c->cli_own_key);
        c->cli_has_own = 1;
        unsigned char *cpem = (unsigned char *)malloc(16384u);
        unsigned char *kpem = (unsigned char *)malloc(16384u);
        if (!cpem || !kpem) {
            free(cpem); free(kpem);
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        int cl = p9_read_file_pem(client_cert_path, cpem, 16384u);
        int kl = p9_read_file_pem(client_key_path, kpem, 16384u);
        int crc = (cl > 0) ? mbedtls_x509_crt_parse(&c->cli_own_crt, cpem, (size_t)cl + 1u) : -1;
        int krc = (kl > 0) ? mbedtls_pk_parse_key(&c->cli_own_key, kpem, (size_t)kl + 1u, NULL, 0,
                                                  mbedtls_ctr_drbg_random, &c->cli_drbg) : -1;
        mbedtls_platform_zeroize(kpem, 16384u);
        free(cpem); free(kpem);
        if (crc != 0 || krc != 0 ||
            mbedtls_ssl_conf_own_cert(&c->cli_conf, &c->cli_own_crt, &c->cli_own_key) != 0) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
    }
    if (alpn_csv && alpn_csv[0]) {
        int an = 0;
        const char *q = alpn_csv;
        while (*q && an < 3) {
            while (*q == ' ' || *q == ',') q++;
            if (!*q) break;
            size_t len = 0;
            while (q[len] && q[len] != ',' && q[len] != ' ' && len < 23u) len++;
            if (len > 0) {
                memcpy(c->cli_alpn_buf[an], q, len);
                c->cli_alpn_buf[an][len] = '\0';
                c->cli_alpn[an] = c->cli_alpn_buf[an];
                an++;
            }
            q += len;
            while (*q && *q != ',') q++;
        }
        c->cli_alpn[an] = NULL;
        if (an > 0) {
            (void)mbedtls_ssl_conf_alpn_protocols(&c->cli_conf, c->cli_alpn);
        }
    }
    if (mbedtls_ssl_setup(&c->ssl, &c->cli_conf) != 0) {
        yam_pal_tls_close((int64_t)(slot + 1));
        return -1;
    }
    if (sni && sni[0]) mbedtls_ssl_set_hostname(&c->ssl, sni);
    int sess_idx = -1;
    int had_cached = 0;
    if (resume_key && resume_key[0]) {
        for (int i = 0; i < P9_MAX_CLI_SESS; i++) {
            if (g_tls_cli_sess[i].valid && strcmp(g_tls_cli_sess[i].key, resume_key) == 0) {
                sess_idx = i;
                if (mbedtls_ssl_set_session(&c->ssl, &g_tls_cli_sess[i].sess) == 0) {
                    had_cached = 1;
                }
                break;
            }
        }
    }
    mbedtls_ssl_set_bio(&c->ssl, &c->fd, p9_bio_send, p9_bio_recv, NULL);
    int rc;
    int hs_spins = 0;
    int hs_max = (int)((timeout_ms + 4) / 5);
    if (hs_max < 100) hs_max = 100;
    while ((rc = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        if (++hs_spins > hs_max) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -110;
        }
        struct timespec ts = {0, 5000000L};
        (void)nanosleep(&ts, (struct timespec *)0);
    }
    c->handshake_done = 1;
    c->cli_resumed = had_cached ? 1 : 0;
    if (resume_key && resume_key[0]) {
        if (sess_idx < 0) {
            for (int i = 0; i < P9_MAX_CLI_SESS; i++) {
                if (!g_tls_cli_sess[i].valid) { sess_idx = i; break; }
            }
            if (sess_idx < 0) sess_idx = 0;
        }
        if (g_tls_cli_sess[sess_idx].valid) {
            mbedtls_ssl_session_free(&g_tls_cli_sess[sess_idx].sess);
            g_tls_cli_sess[sess_idx].valid = 0;
        }
        mbedtls_ssl_session_init(&g_tls_cli_sess[sess_idx].sess);
        if (mbedtls_ssl_get_session(&c->ssl, &g_tls_cli_sess[sess_idx].sess) == 0) {
            strncpy(g_tls_cli_sess[sess_idx].key, resume_key, sizeof(g_tls_cli_sess[sess_idx].key) - 1);
            g_tls_cli_sess[sess_idx].key[sizeof(g_tls_cli_sess[sess_idx].key) - 1] = '\0';
            g_tls_cli_sess[sess_idx].valid = 1;
        } else {
            mbedtls_ssl_session_free(&g_tls_cli_sess[sess_idx].sess);
        }
    }
    return (int64_t)(slot + 1);
}

/* In-place TLS 1.3 client upgrade on an already-connected TCP fd (for upstream STARTTLS/STLS) */
int64_t yam_pal_tls_cli_wrap_fd(int64_t fd, const char *sni, const char *ca_path, int64_t timeout_ms) {
    p9_ensure_psa();
    if (fd < 0) return -1;
    if (timeout_ms <= 0) timeout_ms = 5000;
    int slot = -1;
    for (int i = 0; i < P9_MAX_TLS_SSL; i++) {
        if (!g_tls_conns[i].active) { slot = i; break; }
    }
    if (slot < 0) return -1;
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
                              (const unsigned char *)"yammail-stls", 12) != 0 ||
        mbedtls_ssl_config_defaults(&c->cli_conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        yam_pal_tls_close((int64_t)(slot + 1));
        return -1;
    }
    mbedtls_ssl_conf_rng(&c->cli_conf, mbedtls_ctr_drbg_random, &c->cli_drbg);
    mbedtls_ssl_conf_min_tls_version(&c->cli_conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&c->cli_conf, MBEDTLS_SSL_VERSION_TLS1_3);
    if (ca_path && ca_path[0]) {
        const size_t ca_cap = 262144u;
        unsigned char *cpem = (unsigned char *)malloc(ca_cap);
        if (!cpem) { yam_pal_tls_close((int64_t)(slot + 1)); return -1; }
        int cl = p9_read_file_pem(ca_path, cpem, ca_cap);
        int prc = (cl > 0) ? mbedtls_x509_crt_parse(&c->cli_ca, cpem, (size_t)cl + 1u) : -1;
        free(cpem);
        if (cl <= 0 || prc < 0 || c->cli_ca.raw.len == 0) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        mbedtls_ssl_conf_ca_chain(&c->cli_conf, &c->cli_ca, NULL);
        mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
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
    int hs_spins = 0;
    int hs_max = (int)((timeout_ms + 4) / 5);
    if (hs_max < 100) hs_max = 100;
    while ((rc = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        if (++hs_spins > hs_max) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -110;
        }
        struct timespec ts = {0, 5000000L};
        (void)nanosleep(&ts, (struct timespec *)0);
    }
    c->handshake_done = 1;
    return (int64_t)(slot + 1);
}

/* Bidirectional non-blocking pump for mixed plain-TCP / TLS relay pairs.
 * Returns: >0 bytes forwarded, 0 idle, -1 peer EOF or fatal error. */
static int p9_ep_read_nb(int fd, int64_t ssl_id, unsigned char *buf, size_t cap) {
    if (ssl_id > 0) {
        int slot = (int)ssl_id - 1;
        if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
        int n = mbedtls_ssl_read(&g_tls_conns[slot].ssl, buf, cap);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
        if (n <= 0) return -1;
        return n;
    }
    if (fd < 0) return -1;
    int64_t n = (int64_t)syscall3(SYS_READ, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)cap);
    if (n == -11 || n == -115) return 0;
    if (n <= 0) return -1;
    return (int)n;
}

static int p9_ep_write_all(int fd, int64_t ssl_id, const unsigned char *buf, size_t len) {
    size_t off = 0;
    int spins = 0;
    while (off < len) {
        int w;
        if (ssl_id > 0) {
            int slot = (int)ssl_id - 1;
            if (slot < 0 || slot >= P9_MAX_TLS_SSL || !g_tls_conns[slot].active) return -1;
            w = mbedtls_ssl_write(&g_tls_conns[slot].ssl, buf + off, len - off);
            if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ) {
                if (++spins > 200) return -1;
                struct timespec ts = {0, 2000000L};
                (void)nanosleep(&ts, (struct timespec *)0);
                continue;
            }
        } else {
            if (fd < 0) return -1;
            int64_t r = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(buf + off),
                                          (uint64_t)(len - off), 0, 0, 0);
            if (r == -11 || r == -115) {
                if (++spins > 200) return -1;
                struct timespec ts = {0, 2000000L};
                (void)nanosleep(&ts, (struct timespec *)0);
                continue;
            }
            w = (int)r;
        }
        if (w <= 0) return -1;
        off += (size_t)w;
        spins = 0;
    }
    return (int)off;
}

int64_t yam_pal_tls_fd_rw_step(int64_t fd_a, int64_t ssl_a, int64_t fd_b, int64_t ssl_b) {
    unsigned char buf[4096];
    int64_t moved = 0;
    int n = p9_ep_read_nb((int)fd_a, ssl_a, buf, sizeof(buf));
    if (n < 0) return -1;
    if (n > 0) {
        if (p9_ep_write_all((int)fd_b, ssl_b, buf, (size_t)n) < 0) return -1;
        moved += n;
    }
    n = p9_ep_read_nb((int)fd_b, ssl_b, buf, sizeof(buf));
    if (n < 0) return -1;
    if (n > 0) {
        if (p9_ep_write_all((int)fd_a, ssl_a, buf, (size_t)n) < 0) return -1;
        moved += n;
    }
    return moved;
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
        const size_t ca_cap = 262144u;
        unsigned char *cpem = (unsigned char *)malloc(ca_cap);
        if (!cpem) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        int cl = p9_read_file_pem(ca_path, cpem, ca_cap);
        int prc = (cl > 0) ? mbedtls_x509_crt_parse(&c->cli_ca, cpem, (size_t)cl + 1u) : -1;
        free(cpem);
        /* Fail closed: if caller supplied a CA path it must load and parse cleanly. */
        if (cl <= 0 || prc < 0 || c->cli_ca.raw.len == 0) {
            yam_pal_tls_close((int64_t)(slot + 1));
            return -1;
        }
        mbedtls_ssl_conf_ca_chain(&c->cli_conf, &c->cli_ca, NULL);
        mbedtls_ssl_conf_authmode(&c->cli_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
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

/* ---- QUIC/HTTP/3 + capability-sandboxed Wasm worker bridges ---- */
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

int64_t yam_pal_wasm_run_file(const char *wasm_path, int64_t arg,
                              int64_t fuel, int64_t mem_pages, int64_t caps) {
    if (!wasm_path || !wasm_path[0]) return -2;
    int fd = open64(wasm_path, 0 /* O_RDONLY */, 0);
    if (fd < 0) return -2;
    uint8_t *buf = (uint8_t *)malloc(65536u);
    if (!buf) { close(fd); return -3; }
    size_t tot = 0;
    while (tot < 65536u) {
        int64_t n = read(fd, buf + tot, 65536u - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    close(fd);
    if (tot == 0) { free(buf); return -2; }
    int64_t rc = yam_pal_wasm_run_worker(buf, (int64_t)tot, arg, fuel, mem_pages, caps);
    free(buf);
    return rc;
}

/* ---- Static file confinement, stat, and positional binary reads ---- */
extern void *yam_pal_buf_alloc(int64_t nbytes);
extern int64_t yam_pal_buf_free(void *p);
extern int64_t yam_pal_fd_write_bin(int64_t fd, void *p, int64_t off, int64_t len);
extern int64_t yam_pal_pread_bin(int64_t fd, uint8_t *buf, int64_t len, int64_t offset);
extern int64_t yam_pal_unix_time(void);

const char *yam_pal_file_stat_csv(const char *path) {
    static char sbuf[96];
    sbuf[0] = '\0';
    if (!path || !path[0]) return "";
    yam_stat_t lst;
    if ((int64_t)syscall2(SYS_LSTAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&lst) < 0) {
        return "";
    }
    char kind = 'F';
    uint32_t ft = lst.mode & 0170000u;
    if (ft == 0120000u) kind = 'L';
    else if (ft == 0040000u) kind = 'D';
    else if (ft != 0100000u && ft != 0u) return "";
    size_t pos = 0;
    sbuf[pos++] = kind;
    sbuf[pos++] = ':';
    pos += p9_fmt_i64(lst.size, sbuf + pos);
    sbuf[pos++] = ':';
    pos += p9_fmt_i64((int64_t)lst.mtime, sbuf + pos);
    sbuf[pos] = '\0';
    return sbuf;
}

static int p9_has_encoded_sep(const char *s) {
    for (const char *p = s; *p; p++) {
        if (*p == '\\') return 1;
        if (*p == '%' && p[1] && p[2]) {
            int h1 = p9_ascii_lower((unsigned char)p[1]);
            int h2 = p9_ascii_lower((unsigned char)p[2]);
            if (h1 == '2' && (h2 == 'e' || h2 == 'f')) return 1;
            if (h1 == '5' && h2 == 'c') return 1;
        }
    }
    return 0;
}

const char *yam_pal_path_confined(const char *doc_root, const char *rel_path) {
    static char cbuf[1024];
    cbuf[0] = '\0';
    if (!doc_root || doc_root[0] != '/' || !rel_path) return "";
    if (p9_has_encoded_sep(doc_root) || p9_has_encoded_sep(rel_path)) return "";

    /* Normalize doc_root (strip trailing slashes except root "/") */
    char root[512];
    size_t rlen = strlen(doc_root);
    if (rlen >= sizeof(root)) return "";
    memcpy(root, doc_root, rlen + 1u);
    while (rlen > 1u && root[rlen - 1u] == '/') root[--rlen] = '\0';

    /* Build normalized path while rejecting dotfile segments & ".." */
    size_t pos = rlen;
    memcpy(cbuf, root, rlen);
    cbuf[pos] = '\0';

    const char *p = rel_path;
    while (*p == '/') p++;
    while (*p) {
        const char *seg_start = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg_start);
        while (*p == '/') p++;
        if (slen == 0) continue;
        /* Ignore single "." path segment, block ".." and dotfiles */
        if (slen == 1u && seg_start[0] == '.') continue;
        if (seg_start[0] == '.') return "";
        if (pos + 1u + slen + 1u >= sizeof(cbuf)) return "";
        if (!(pos == 1u && cbuf[0] == '/')) cbuf[pos++] = '/';
        memcpy(cbuf + pos, seg_start, slen);
        pos += slen;
        cbuf[pos] = '\0';
        /* Walk component with lstat64: reject any symlink escape inside doc_root */
        yam_stat_t lst;
        if ((int64_t)syscall2(SYS_LSTAT, (uint64_t)(uintptr_t)cbuf, (uint64_t)(uintptr_t)&lst) == 0) {
            if ((lst.mode & 0170000u) == 0120000u) return "";
        }
    }

    /* Confirm root prefix boundary */
    if (rlen == 1u && root[0] == '/') {
        if (cbuf[0] != '/') return "";
    } else {
        if (strncmp(cbuf, root, rlen) != 0) return "";
        if (cbuf[rlen] != '\0' && cbuf[rlen] != '/') return "";
    }
    return cbuf;
}

int64_t yam_pal_file_open_ro(const char *path) {
    if (!path || !path[0]) return -1;
    yam_stat_t st;
    if ((int64_t)syscall2(SYS_LSTAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&st) < 0) return -1;
    uint32_t ft = st.mode & 0170000u;
    if (ft == 0120000u || ft == 0040000u) return -1;
    return (int64_t)open64(path, 0 /* O_RDONLY */, 0);
}

int64_t yam_pal_fd_pread_buf(int64_t fd, void *p, int64_t offset, int64_t max_bytes) {
    if (fd < 0 || !p || offset < 0 || max_bytes <= 0) return -1;
    yam_web_buf_hdr_t *h = (yam_web_buf_hdr_t *)((uint8_t *)p - sizeof(yam_web_buf_hdr_t));
    if ((uint64_t)max_bytes > h->cap) max_bytes = (int64_t)h->cap;
    int64_t n = yam_pal_pread_bin(fd, (uint8_t *)p, max_bytes, offset);
    h->len = (n > 0) ? (uint64_t)n : 0u;
    return n;
}

/* ---- Native binary HTTP/2 framing & HPACK codec (RFC 9113 / RFC 7541) ---- */
static int64_t p9_write_all_raw(int64_t ssl_id, int64_t fd, const uint8_t *buf, size_t len) {
    if (len == 0) return 0;
    if (ssl_id > 0) {
        size_t sent = 0;
        int retries = 0;
        while (sent < len) {
            int64_t w = yam_pal_tls_write_bin(ssl_id, buf + sent, (int64_t)(len - sent));
            if (w > 0) { sent += (size_t)w; retries = 0; continue; }
            if (w == -11 && retries < 400) {
                retries++;
                struct timespec ts = {0, 1000000L};
                (void)nanosleep(&ts, (struct timespec *)0);
                continue;
            }
            return sent > 0 ? (int64_t)sent : w;
        }
        return (int64_t)sent;
    }
    void *tmp = yam_pal_buf_alloc((int64_t)len);
    if (!tmp) return -1;
    memcpy(tmp, buf, len);
    ((yam_web_buf_hdr_t *)((uint8_t *)tmp - sizeof(yam_web_buf_hdr_t)))->len = len;
    int64_t rc = yam_pal_fd_write_bin(fd, tmp, 0, (int64_t)len);
    (void)yam_pal_buf_free(tmp);
    return rc;
}

int64_t yam_pal_h2_write_frame(int64_t ssl_id, int64_t fd, int64_t ftype,
                               int64_t flags, int64_t sid,
                               void *pay_buf, int64_t pay_off, int64_t pay_len) {
    if (pay_len < 0 || pay_off < 0) return -1;
    const uint8_t *pay = (const uint8_t *)0;
    if (pay_len > 0) {
        if (!pay_buf) return -1;
        yam_web_buf_hdr_t *ph = (yam_web_buf_hdr_t *)((uint8_t *)pay_buf - sizeof(yam_web_buf_hdr_t));
        if ((uint64_t)(pay_off + pay_len) > ph->len) return -1;
        pay = (const uint8_t *)pay_buf + pay_off;
    }
    size_t total = 9u + (size_t)pay_len;
    uint8_t *frame = (uint8_t *)malloc(total);
    if (!frame) return -1;
    frame[0] = (uint8_t)(((uint32_t)pay_len >> 16) & 0xFFu);
    frame[1] = (uint8_t)(((uint32_t)pay_len >> 8) & 0xFFu);
    frame[2] = (uint8_t)((uint32_t)pay_len & 0xFFu);
    frame[3] = (uint8_t)(ftype & 0xFF);
    frame[4] = (uint8_t)(flags & 0xFF);
    uint32_t usid = (uint32_t)sid & 0x7FFFFFFFu;
    frame[5] = (uint8_t)((usid >> 24) & 0xFFu);
    frame[6] = (uint8_t)((usid >> 16) & 0xFFu);
    frame[7] = (uint8_t)((usid >> 8) & 0xFFu);
    frame[8] = (uint8_t)(usid & 0xFFu);
    if (pay_len > 0) memcpy(frame + 9, pay, (size_t)pay_len);
    int64_t rc = p9_write_all_raw(ssl_id, fd, frame, total);
    free(frame);
    return rc;
}

int64_t yam_pal_h2_write_str_frame(int64_t ssl_id, int64_t fd, int64_t ftype,
                                   int64_t flags, int64_t sid,
                                   const char *data, int64_t data_len) {
    if (data_len < 0) return -1;
    if (data_len == 0 || !data) {
        return yam_pal_h2_write_frame(ssl_id, fd, ftype, flags, sid, (void *)0, 0, 0);
    }
    size_t total = 9u + (size_t)data_len;
    uint8_t *frame = (uint8_t *)malloc(total);
    if (!frame) return -1;
    frame[0] = (uint8_t)(((uint32_t)data_len >> 16) & 0xFFu);
    frame[1] = (uint8_t)(((uint32_t)data_len >> 8) & 0xFFu);
    frame[2] = (uint8_t)((uint32_t)data_len & 0xFFu);
    frame[3] = (uint8_t)(ftype & 0xFF);
    frame[4] = (uint8_t)(flags & 0xFF);
    uint32_t usid = (uint32_t)sid & 0x7FFFFFFFu;
    frame[5] = (uint8_t)((usid >> 24) & 0xFFu);
    frame[6] = (uint8_t)((usid >> 16) & 0xFFu);
    frame[7] = (uint8_t)((usid >> 8) & 0xFFu);
    frame[8] = (uint8_t)(usid & 0xFFu);
    memcpy(frame + 9, data, (size_t)data_len);
    int64_t rc = p9_write_all_raw(ssl_id, fd, frame, total);
    free(frame);
    return rc;
}

typedef struct { const char *name; const char *val; } p9_hpack_ent_t;
static const p9_hpack_ent_t g_hpack_static[62] = {
    {"", ""},
    {":authority", ""}, {":method", "GET"}, {":method", "POST"},
    {":path", "/"}, {":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"},
    {":status", "200"}, {":status", "204"}, {":status", "206"}, {":status", "304"},
    {":status", "400"}, {":status", "404"}, {":status", "500"},
    {"accept-charset", ""}, {"accept-encoding", "gzip, deflate"}, {"accept-language", ""},
    {"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
    {"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
    {"content-disposition", ""}, {"content-encoding", ""}, {"content-language", ""},
    {"content-length", ""}, {"content-location", ""}, {"content-range", ""},
    {"content-type", ""}, {"cookie", ""}, {"date", ""}, {"etag", ""}, {"expect", ""},
    {"expires", ""}, {"from", ""}, {"host", ""}, {"if-match", ""},
    {"if-modified-since", ""}, {"if-none-match", ""}, {"if-range", ""},
    {"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""},
    {"max-forwards", ""}, {"proxy-authenticate", ""}, {"proxy-authorization", ""},
    {"range", ""}, {"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""},
    {"set-cookie", ""}, {"strict-transport-security", ""}, {"transfer-encoding", ""},
    {"user-agent", ""}, {"vary", ""}, {"via", ""}, {"www-authenticate", ""}
};

static size_t p9_hpack_read_int(const uint8_t *in, size_t end, size_t *pos, uint8_t prefix_bits, int *ok) {
    uint8_t mask = (uint8_t)((1u << prefix_bits) - 1u);
    if (*pos >= end) { *ok = 0; return 0; }
    size_t val = (size_t)(in[(*pos)++] & mask);
    if (val < mask) { *ok = 1; return val; }
    size_t m = 0;
    while (*pos < end && m <= 28u) {
        uint8_t b = in[(*pos)++];
        val += (size_t)(b & 0x7Fu) << m;
        if ((b & 0x80u) == 0) { *ok = 1; return val; }
        m += 7u;
    }
    *ok = 0;
    return 0;
}

static void p9_json_append_esc(char *dst, size_t cap, size_t *pos, const char *s, size_t slen) {
    for (size_t i = 0; i < slen && *pos + 6u < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { dst[(*pos)++] = '\\'; dst[(*pos)++] = (char)c; }
        else if (c == '\r') { dst[(*pos)++] = '\\'; dst[(*pos)++] = 'r'; }
        else if (c == '\n') { dst[(*pos)++] = '\\'; dst[(*pos)++] = 'n'; }
        else if (c == '\t') { dst[(*pos)++] = '\\'; dst[(*pos)++] = 't'; }
        else if (c >= 32 && c < 127) { dst[(*pos)++] = (char)c; }
    }
}

const char *yam_pal_h2_parse_hdrs(void *rx_buf, int64_t pay_off, int64_t pay_len, int64_t max_dyn_bytes) {
    static char out_json[8192];
    if (!rx_buf || pay_off < 0 || pay_len < 0) return "ERR";
    yam_web_buf_hdr_t *bh = (yam_web_buf_hdr_t *)((uint8_t *)rx_buf - sizeof(yam_web_buf_hdr_t));
    if ((uint64_t)(pay_off + pay_len) > bh->len) return "ERR";
    if (max_dyn_bytes <= 0) max_dyn_bytes = 4096;

    const uint8_t *in = (const uint8_t *)rx_buf + pay_off;
    size_t end = (size_t)pay_len;
    size_t pos = 0;

    /* Per-block bounded dynamic table */
    char dyn_n[16][64], dyn_v[16][128];
    size_t dyn_cnt = 0;
    size_t dyn_bytes = 0;

    size_t opos = 0;
    out_json[opos++] = '{';
    int first = 1;

    while (pos < end) {
        uint8_t b = in[pos];
        int ok = 0;
        const char *name = "";
        size_t nlen = 0;
        const char *val = "";
        size_t vlen = 0;
        int add_dyn = 0;
        char ntmp[128], vtmp[512];

        if (b & 0x80u) {
            size_t idx = p9_hpack_read_int(in, end, &pos, 7, &ok);
            if (!ok || idx == 0) return "ERR";
            if (idx <= 61u) {
                name = g_hpack_static[idx].name;
                val = g_hpack_static[idx].val;
            } else if (idx - 62u < dyn_cnt) {
                size_t di = dyn_cnt - 1u - (idx - 62u);
                name = dyn_n[di];
                val = dyn_v[di];
            } else {
                return "ERR";
            }
            nlen = strlen(name);
            vlen = strlen(val);
        } else if ((b & 0xE0u) == 0x20u) {
            /* Dynamic table size update — enforce server max_dyn_bytes cap */
            size_t new_sz = p9_hpack_read_int(in, end, &pos, 5, &ok);
            if (!ok || new_sz > (size_t)max_dyn_bytes) return "ERR";
            while (dyn_cnt > 0 && dyn_bytes > new_sz) {
                size_t esz = strlen(dyn_n[0]) + strlen(dyn_v[0]) + 32u;
                dyn_bytes = (dyn_bytes > esz) ? (dyn_bytes - esz) : 0u;
                for (size_t i = 1; i < dyn_cnt; i++) {
                    memcpy(dyn_n[i - 1], dyn_n[i], 64);
                    memcpy(dyn_v[i - 1], dyn_v[i], 128);
                }
                dyn_cnt--;
            }
            continue;
        } else {
            uint8_t pref = 4;
            if ((b & 0xC0u) == 0x40u) { pref = 6; add_dyn = 1; }
            size_t idx = p9_hpack_read_int(in, end, &pos, pref, &ok);
            if (!ok) return "ERR";
            if (idx > 0) {
                if (idx <= 61u) name = g_hpack_static[idx].name;
                else if (idx - 62u < dyn_cnt) name = dyn_n[dyn_cnt - 1u - (idx - 62u)];
                else return "ERR";
                nlen = strlen(name);
            } else {
                if (pos >= end) return "ERR";
                int nhuff = (in[pos] & 0x80u) != 0;
                size_t l = p9_hpack_read_int(in, end, &pos, 7, &ok);
                if (!ok || pos + l > end) return "ERR";
                if (!nhuff) {
                    size_t cp = l < sizeof(ntmp) - 1u ? l : sizeof(ntmp) - 1u;
                    for (size_t i = 0; i < cp; i++) ntmp[i] = (char)p9_ascii_lower(in[pos + i]);
                    ntmp[cp] = '\0';
                    name = ntmp; nlen = cp;
                }
                pos += l;
            }
            if (pos >= end) return "ERR";
            int vhuff = (in[pos] & 0x80u) != 0;
            size_t vl = p9_hpack_read_int(in, end, &pos, 7, &ok);
            if (!ok || pos + vl > end) return "ERR";
            if (!vhuff) {
                size_t cp = vl < sizeof(vtmp) - 1u ? vl : sizeof(vtmp) - 1u;
                memcpy(vtmp, in + pos, cp);
                vtmp[cp] = '\0';
                val = vtmp; vlen = cp;
            }
            pos += vl;
        }

        if (nlen > 0 && opos + nlen + vlen + 16u < sizeof(out_json)) {
            if (!first) out_json[opos++] = ',';
            first = 0;
            out_json[opos++] = '"';
            p9_json_append_esc(out_json, sizeof(out_json), &opos, name, nlen);
            out_json[opos++] = '"';
            out_json[opos++] = ':';
            out_json[opos++] = '"';
            p9_json_append_esc(out_json, sizeof(out_json), &opos, val, vlen);
            out_json[opos++] = '"';
        }
        if (add_dyn && nlen > 0 && nlen < 64u && vlen < 128u) {
            size_t esz = nlen + vlen + 32u;
            if (esz <= (size_t)max_dyn_bytes) {
                while (dyn_cnt >= 16u || dyn_bytes + esz > (size_t)max_dyn_bytes) {
                    if (dyn_cnt == 0) break;
                    size_t osz = strlen(dyn_n[0]) + strlen(dyn_v[0]) + 32u;
                    dyn_bytes = (dyn_bytes > osz) ? (dyn_bytes - osz) : 0u;
                    for (size_t i = 1; i < dyn_cnt; i++) {
                        memcpy(dyn_n[i - 1], dyn_n[i], 64);
                        memcpy(dyn_v[i - 1], dyn_v[i], 128);
                    }
                    dyn_cnt--;
                }
                if (dyn_cnt < 16u) {
                    memcpy(dyn_n[dyn_cnt], name, nlen); dyn_n[dyn_cnt][nlen] = '\0';
                    memcpy(dyn_v[dyn_cnt], val, vlen); dyn_v[dyn_cnt][vlen] = '\0';
                    dyn_bytes += esz;
                    dyn_cnt++;
                }
            }
        }
    }
    if (opos + 2u < sizeof(out_json)) {
        out_json[opos++] = '}';
        out_json[opos] = '\0';
    }
    return out_json;
}

static void p9_hpack_put_int(uint8_t *out, size_t cap, size_t *pos, uint8_t first_mask, uint8_t pref_bits, size_t val) {
    size_t maxp = ((size_t)1u << pref_bits) - 1u;
    if (*pos >= cap) return;
    if (val < maxp) {
        out[(*pos)++] = (uint8_t)(first_mask | val);
        return;
    }
    out[(*pos)++] = (uint8_t)(first_mask | maxp);
    val -= maxp;
    while (val >= 128u && *pos < cap) {
        out[(*pos)++] = (uint8_t)((val & 0x7Fu) | 0x80u);
        val >>= 7;
    }
    if (*pos < cap) out[(*pos)++] = (uint8_t)val;
}

static void p9_hpack_put_lit(uint8_t *out, size_t cap, size_t *pos, const char *name, const char *val) {
    size_t nl = strlen(name), vl = strlen(val);
    if (*pos + nl + vl + 12u >= cap) return;
    out[(*pos)++] = 0x00u; /* literal without indexing */
    p9_hpack_put_int(out, cap, pos, 0x00u, 7, nl);
    for (size_t i = 0; i < nl && *pos < cap; i++) out[(*pos)++] = (uint8_t)p9_ascii_lower((unsigned char)name[i]);
    p9_hpack_put_int(out, cap, pos, 0x00u, 7, vl);
    memcpy(out + *pos, val, vl);
    *pos += vl;
}

void *yam_pal_h2_build_resp_hdrs(int64_t status, const char *ctype, const char *extra_hdrs_nl) {
    size_t cap = 4096u;
    if (extra_hdrs_nl) cap += strlen(extra_hdrs_nl) + 256u;
    void *p = yam_pal_buf_alloc((int64_t)cap);
    if (!p) return (void *)0;
    uint8_t *out = (uint8_t *)p;
    size_t pos = 0;

    if (status > 0) {
        if (status == 200) out[pos++] = 0x88u;
        else if (status == 204) out[pos++] = 0x89u;
        else if (status == 206) out[pos++] = 0x8Au;
        else if (status == 304) out[pos++] = 0x8Bu;
        else if (status == 400) out[pos++] = 0x8Cu;
        else if (status == 404) out[pos++] = 0x8Eu;
        else if (status == 500) out[pos++] = 0x8Fu;
        else {
            char st_s[16];
            p9_fmt_i64(status, st_s);
            p9_hpack_put_lit(out, cap, &pos, ":status", st_s);
        }
        p9_hpack_put_lit(out, cap, &pos, "content-type", ctype && ctype[0] ? ctype : "application/octet-stream");
        p9_hpack_put_lit(out, cap, &pos, "server", "YamWeb/1.0");
        p9_hpack_put_lit(out, cap, &pos, "x-yamweb-proto", "h2");
    }

    if (extra_hdrs_nl && extra_hdrs_nl[0]) {
        const char *q = extra_hdrs_nl;
        while (*q) {
            const char *ls = q;
            while (*q && *q != '\n' && *q != '\r') q++;
            size_t llen = (size_t)(q - ls);
            while (*q == '\n' || *q == '\r') q++;
            if (llen == 0) continue;
            const char *col = (const char *)0;
            for (size_t i = 0; i < llen; i++) {
                if (ls[i] == ':') { col = ls + i; break; }
            }
            if (!col || col == ls) continue;
            size_t nl = (size_t)(col - ls);
            const char *vs = col + 1;
            size_t vl = llen - nl - 1u;
            while (vl > 0 && (*vs == ' ' || *vs == '\t')) { vs++; vl--; }
            if (nl < 64u && vl < 1024u) {
                char nb[64], vb[1024];
                memcpy(nb, ls, nl); nb[nl] = '\0';
                memcpy(vb, vs, vl); vb[vl] = '\0';
                /* Skip HTTP/1.1 connection-specific headers disallowed in HTTP/2 */
                if (p9_strcasecmp(nb, "connection") != 0 &&
                    p9_strcasecmp(nb, "transfer-encoding") != 0 &&
                    p9_strcasecmp(nb, "keep-alive") != 0) {
                    p9_hpack_put_lit(out, cap, &pos, nb, vb);
                }
            }
        }
    }
    ((yam_web_buf_hdr_t *)((uint8_t *)p - sizeof(yam_web_buf_hdr_t)))->len = pos;
    return p;
}

/* ---- TLS policy, certificate metadata & PKCS#11 HSM key URI binding ---- */
int64_t yam_pal_tls_srv_set_policy(int64_t ctx_id, const char *policy) {
    int idx = (int)ctx_id - 1;
    if (idx < 0 || idx >= P9_MAX_TLS_SRV || !g_tls_srvs[idx].active) return -1;
    p9_tls_srv_t *s = &g_tls_srvs[idx];
    const char *pol = (policy && policy[0]) ? policy : "intermediate";
    if (p9_strcasecmp(pol, "modern") == 0) {
        mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_max_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_3);
        strncpy(s->tls_policy, "modern", sizeof(s->tls_policy) - 1);
    } else {
        mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_max_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_3);
        strncpy(s->tls_policy, "intermediate", sizeof(s->tls_policy) - 1);
    }
    s->tls_policy[sizeof(s->tls_policy) - 1] = '\0';
    return 0;
}

static int64_t p9_days_from_civil(int y, int m, int d) {
    y -= (m <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = (int64_t)(y - era * 400);
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

const char *yam_pal_tls_cert_info_json(const char *cert_path) {
    static char jbuf[512];
    if (!cert_path || !cert_path[0]) return "{\"ok\":false}";
    unsigned char cpem[8192];
    int cl = p9_read_file_pem(cert_path, cpem, sizeof(cpem));
    if (cl <= 0) return "{\"ok\":false}";
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    if (mbedtls_x509_crt_parse(&crt, cpem, (size_t)cl + 1u) != 0) {
        mbedtls_x509_crt_free(&crt);
        return "{\"ok\":false}";
    }
    char subj[192];
    memset(subj, 0, sizeof(subj));
    int sn = mbedtls_x509_dn_gets(subj, sizeof(subj) - 1u, &crt.subject);
    if (sn < 0) subj[0] = '\0';
    int vy = crt.valid_to.year, vm = crt.valid_to.mon, vd = crt.valid_to.day;
    int64_t now_s = yam_pal_unix_time();
    int64_t now_days = now_s / 86400LL;
    int64_t exp_days = p9_days_from_civil(vy, vm, vd);
    int64_t days_left = exp_days - now_days;
    mbedtls_x509_crt_free(&crt);

    size_t pos = 0;
    const char *p1 = "{\"ok\":true,\"subject\":\"";
    memcpy(jbuf + pos, p1, strlen(p1)); pos += strlen(p1);
    p9_json_append_esc(jbuf, sizeof(jbuf), &pos, subj, strlen(subj));
    const char *p2 = "\",\"valid_to\":\"";
    memcpy(jbuf + pos, p2, strlen(p2)); pos += strlen(p2);
    char dtmp[32];
    dtmp[0] = (char)('0' + ((vy / 1000) % 10));
    dtmp[1] = (char)('0' + ((vy / 100) % 10));
    dtmp[2] = (char)('0' + ((vy / 10) % 10));
    dtmp[3] = (char)('0' + (vy % 10));
    dtmp[4] = '-';
    dtmp[5] = (char)('0' + ((vm / 10) % 10));
    dtmp[6] = (char)('0' + (vm % 10));
    dtmp[7] = '-';
    dtmp[8] = (char)('0' + ((vd / 10) % 10));
    dtmp[9] = (char)('0' + (vd % 10));
    dtmp[10] = '\0';
    memcpy(jbuf + pos, dtmp, 10); pos += 10;
    const char *p3 = "\",\"days_left\":";
    memcpy(jbuf + pos, p3, strlen(p3)); pos += strlen(p3);
    pos += p9_fmt_i64(days_left, jbuf + pos);
    jbuf[pos++] = '}';
    jbuf[pos] = '\0';
    return jbuf;
}

const char *yam_pal_tls_hsm_bind_uri(const char *uri) {
    static char hbuf[384];
    p11_uri_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    if (!uri || p11_parse_uri(uri, &parsed) != 0) {
        return "{\"ok\":false,\"error\":\"invalid_pkcs11_uri\"}";
    }
    if (yam_C_Initialize() != CKR_OK) {
        return "{\"ok\":false,\"error\":\"hsm_init_failed\"}";
    }
    CK_SESSION_HANDLE hs = 0;
    if (yam_C_OpenSession(&hs) != CKR_OK || yam_C_Login(hs, "yamos-hsm-pin") != CKR_OK) {
        return "{\"ok\":false,\"error\":\"hsm_session_failed\"}";
    }
    int non_exp = (yam_C_ExportPrivateKeyAttempt(hs, 1u) == CKR_KEY_UNEXTRACTABLE) ? 1 : 0;
    size_t pos = 0;
    const char *p1 = "{\"ok\":true,\"token\":\"";
    memcpy(hbuf + pos, p1, strlen(p1)); pos += strlen(p1);
    p9_json_append_esc(hbuf, sizeof(hbuf), &pos, parsed.token, strlen(parsed.token));
    const char *p2 = "\",\"object\":\"";
    memcpy(hbuf + pos, p2, strlen(p2)); pos += strlen(p2);
    p9_json_append_esc(hbuf, sizeof(hbuf), &pos, parsed.object, strlen(parsed.object));
    const char *p3 = "\",\"type\":\"";
    memcpy(hbuf + pos, p3, strlen(p3)); pos += strlen(p3);
    p9_json_append_esc(hbuf, sizeof(hbuf), &pos, parsed.type, strlen(parsed.type));
    const char *p4 = non_exp ? "\",\"non_exportable\":true}" : "\",\"non_exportable\":false}";
    memcpy(hbuf + pos, p4, strlen(p4)); pos += strlen(p4);
    hbuf[pos] = '\0';
    return hbuf;
}

/* ---- HTTP/2 Client Request Header Builder (gRPC / h2 upstream) ---- */
void *yam_pal_h2_build_req_hdrs(const char *method, const char *scheme,
                                const char *authority, const char *path,
                                const char *extra_hdrs_nl) {
    size_t cap = 4096u;
    if (extra_hdrs_nl) cap += strlen(extra_hdrs_nl) + 256u;
    void *p = yam_pal_buf_alloc((int64_t)cap);
    if (!p) return (void *)0;
    uint8_t *out = (uint8_t *)p;
    size_t pos = 0;

    if (method && strcmp(method, "GET") == 0) out[pos++] = 0x82u;
    else if (method && strcmp(method, "POST") == 0) out[pos++] = 0x83u;
    else p9_hpack_put_lit(out, cap, &pos, ":method", method && method[0] ? method : "POST");

    if (scheme && strcmp(scheme, "https") == 0) out[pos++] = 0x87u;
    else out[pos++] = 0x86u;

    p9_hpack_put_lit(out, cap, &pos, ":authority", authority && authority[0] ? authority : "localhost");
    p9_hpack_put_lit(out, cap, &pos, ":path", path && path[0] ? path : "/");

    if (extra_hdrs_nl && extra_hdrs_nl[0]) {
        const char *q = extra_hdrs_nl;
        while (*q) {
            const char *ls = q;
            while (*q && *q != '\n' && *q != '\r') q++;
            size_t llen = (size_t)(q - ls);
            while (*q == '\n' || *q == '\r') q++;
            if (llen == 0) continue;
            const char *col = (const char *)0;
            for (size_t i = 0; i < llen; i++) {
                if (ls[i] == ':') { col = ls + i; break; }
            }
            if (!col || col == ls) continue;
            size_t nl = (size_t)(col - ls);
            const char *vs = col + 1;
            size_t vl = llen - nl - 1u;
            while (vl > 0 && (*vs == ' ' || *vs == '\t')) { vs++; vl--; }
            if (nl < 64u && vl < 1024u) {
                char nb[64], vb[1024];
                memcpy(nb, ls, nl); nb[nl] = '\0';
                memcpy(vb, vs, vl); vb[vl] = '\0';
                if (p9_strcasecmp(nb, "connection") != 0 &&
                    p9_strcasecmp(nb, "transfer-encoding") != 0 &&
                    p9_strcasecmp(nb, "keep-alive") != 0 &&
                    p9_strcasecmp(nb, "host") != 0 &&
                    p9_strcasecmp(nb, "upgrade") != 0 &&
                    nb[0] != ':') {
                    p9_hpack_put_lit(out, cap, &pos, nb, vb);
                }
            }
        }
    }
    ((yam_web_buf_hdr_t *)((uint8_t *)p - sizeof(yam_web_buf_hdr_t)))->len = pos;
    return p;
}

/* ---- CSPRNG Hex, Base64 Decode & Native JWT Verifier (HS256/RS256/EdDSA) ---- */
const char *yam_pal_rand_hex(int64_t nbytes) {
    static char rbuf[132];
    if (nbytes < 1) nbytes = 8;
    if (nbytes > 64) nbytes = 64;
    uint8_t raw[64];
    p9_ensure_psa();
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"yw-rng", 6) == 0) {
        (void)mbedtls_ctr_drbg_random(&drbg, raw, (size_t)nbytes);
    } else {
        uint64_t t = (uint64_t)yam_pal_unix_time() ^ (uint64_t)(uintptr_t)&raw;
        for (int64_t i = 0; i < nbytes; i++) {
            t = t * 6364136223846793005ULL + 1442695040888963407ULL;
            raw[i] = (uint8_t)(t >> 32);
        }
    }
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    p9_hex_encode(raw, (size_t)nbytes, rbuf);
    return rbuf;
}

static size_t p9_b64u_decode(const char *src, size_t slen, uint8_t *dst, size_t dcap) {
    if (!src || slen == 0 || !dst || dcap == 0) return 0;
    size_t padded = (slen + 3u) & ~3u;
    if (padded > 8192u) return 0;
    unsigned char tmp[8192];
    for (size_t i = 0; i < slen; i++) {
        char ch = src[i];
        if (ch == '-') tmp[i] = '+';
        else if (ch == '_') tmp[i] = '/';
        else tmp[i] = (unsigned char)ch;
    }
    for (size_t i = slen; i < padded; i++) tmp[i] = '=';
    size_t olen = 0;
    if (mbedtls_base64_decode(dst, dcap, &olen, tmp, padded) != 0) return 0;
    return olen;
}

const char *yam_pal_b64_decode_str(const char *b64) {
    static char dbuf[2048];
    dbuf[0] = '\0';
    if (!b64 || !b64[0]) return "";
    size_t slen = strlen(b64);
    size_t olen = 0;
    if (mbedtls_base64_decode((unsigned char *)dbuf, sizeof(dbuf) - 1u, &olen,
                              (const unsigned char *)b64, slen) != 0) {
        return "";
    }
    dbuf[olen] = '\0';
    return dbuf;
}

static int p9_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static int p9_json_get_str(const char *json, const char *key, char *out, size_t cap) {
    out[0] = '\0';
    char pat[64];
    size_t kl = strlen(key);
    if (kl + 4u >= sizeof(pat)) return 0;
    pat[0] = '"'; memcpy(pat + 1, key, kl); pat[kl + 1] = '"'; pat[kl + 2] = '\0';
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += kl + 2;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return 0;
    p++;
    size_t pos = 0;
    while (*p && *p != '"' && pos + 1u < cap) {
        if (*p == '\\' && p[1]) { p++; }
        out[pos++] = *p++;
    }
    out[pos] = '\0';
    return 1;
}

static int p9_json_get_i64(const char *json, const char *key, int64_t *out) {
    char pat[64];
    size_t kl = strlen(key);
    if (kl + 4u >= sizeof(pat)) return 0;
    pat[0] = '"'; memcpy(pat + 1, key, kl); pat[kl + 1] = '"'; pat[kl + 2] = '\0';
    const char *p = strstr(json, pat);
    if (!p) return 0;
    p += kl + 2;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    int64_t v = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
    *out = neg ? -v : v;
    return 1;
}

const char *yam_pal_jwt_verify(const char *token, const char *alg,
                               const char *key_or_path,
                               const char *expected_iss,
                               const char *expected_aud) {
    static char jres[512];
    if (!token || !token[0] || !alg || !alg[0] || !key_or_path || !key_or_path[0]) {
        return "{\"ok\":false,\"error\":\"missing_param\"}";
    }
    const char *d1 = (const char *)0;
    const char *d2 = (const char *)0;
    for (const char *q = token; *q; q++) {
        if (*q == '.') {
            if (!d1) d1 = q;
            else if (!d2) { d2 = q; break; }
        }
    }
    if (!d1 || !d2 || d2 <= d1 + 1 || d2[1] == '\0') {
        return "{\"ok\":false,\"error\":\"malformed_jwt\"}";
    }
    size_t h_b64_len = (size_t)(d1 - token);
    size_t p_b64_len = (size_t)(d2 - (d1 + 1));
    size_t s_b64_len = strlen(d2 + 1);
    size_t signed_len = (size_t)(d2 - token);

    uint8_t hdr_raw[512], pay_raw[4096], sig_raw[1024];
    size_t hl = p9_b64u_decode(token, h_b64_len, hdr_raw, sizeof(hdr_raw) - 1u);
    size_t pl = p9_b64u_decode(d1 + 1, p_b64_len, pay_raw, sizeof(pay_raw) - 1u);
    size_t sl = p9_b64u_decode(d2 + 1, s_b64_len, sig_raw, sizeof(sig_raw));
    if (hl == 0 || pl == 0 || sl == 0) {
        return "{\"ok\":false,\"error\":\"invalid_base64url\"}";
    }
    hdr_raw[hl] = '\0';
    pay_raw[pl] = '\0';

    char tok_alg[32];
    if (!p9_json_get_str((const char *)hdr_raw, "alg", tok_alg, sizeof(tok_alg))) {
        return "{\"ok\":false,\"error\":\"missing_alg\"}";
    }
    if (strcmp(tok_alg, alg) != 0) {
        return "{\"ok\":false,\"error\":\"alg_mismatch\"}";
    }

    int sig_ok = 0;
    if (strcmp(alg, "HS256") == 0) {
        uint8_t key_buf[2048];
        size_t klen = 0;
        if (key_or_path[0] == '/') {
            int r = p9_read_file_pem(key_or_path, key_buf, sizeof(key_buf));
            if (r > 0) {
                while (r > 0 && (key_buf[r - 1] == '\n' || key_buf[r - 1] == '\r')) r--;
                klen = (size_t)r;
            }
        }
        if (klen == 0 && key_or_path[0] != '/') {
            klen = strlen(key_or_path);
            if (klen >= sizeof(key_buf)) klen = sizeof(key_buf) - 1u;
            memcpy(key_buf, key_or_path, klen);
        }
        if (klen == 0 || sl != 32u) return "{\"ok\":false,\"error\":\"invalid_hs256_key_or_sig\"}";
        uint8_t mac[32];
        const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        if (mi && mbedtls_md_hmac(mi, key_buf, klen, (const unsigned char *)token, signed_len, mac) == 0) {
            sig_ok = p9_ct_eq(mac, sig_raw, 32u);
        }
    } else if (strcmp(alg, "RS256") == 0) {
        p9_ensure_psa();
        unsigned char kpem[4096];
        size_t klen = 0;
        if (key_or_path[0] == '/') {
            int r = p9_read_file_pem(key_or_path, kpem, sizeof(kpem));
            if (r > 0) klen = (size_t)r + 1u;
        } else {
            klen = strlen(key_or_path) + 1u;
            if (klen <= sizeof(kpem)) memcpy(kpem, key_or_path, klen);
            else klen = 0;
        }
        if (klen == 0) return "{\"ok\":false,\"error\":\"missing_rs256_key\"}";
        uint8_t hash[32];
        mbedtls_sha256((const unsigned char *)token, signed_len, hash, 0);
        mbedtls_pk_context pk;
        mbedtls_pk_init(&pk);
        if (mbedtls_pk_parse_public_key(&pk, kpem, klen) == 0) {
            if (mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig_raw, sl) == 0) {
                sig_ok = 1;
            }
        }
        mbedtls_pk_free(&pk);
    } else if (strcmp(alg, "EdDSA") == 0) {
        uint8_t pub[32];
        int have_pub = 0;
        if (strlen(key_or_path) == 64u) {
            if (p9_hex_decode(key_or_path, pub, 32u) == 32u) have_pub = 1;
        } else if (key_or_path[0] == '/') {
            unsigned char fbuf[512];
            int r = p9_read_file_pem(key_or_path, fbuf, sizeof(fbuf));
            if (r == 32) {
                memcpy(pub, fbuf, 32);
                have_pub = 1;
            } else if (r > 32) {
                /* Support hex file or Ed25519 SubjectPublicKeyInfo PEM */
                char *hdr = strstr((char *)fbuf, "-----BEGIN PUBLIC KEY-----");
                if (hdr) {
                    char b64[256];
                    size_t bp = 0;
                    const char *q = hdr + 26;
                    while (*q && *q != '-' && bp + 1u < sizeof(b64)) {
                        if (*q != '\r' && *q != '\n' && *q != ' ' && *q != '\t') b64[bp++] = *q;
                        q++;
                    }
                    b64[bp] = '\0';
                    uint8_t der[128];
                    size_t dlen = 0;
                    if (mbedtls_base64_decode(der, sizeof(der), &dlen, (const unsigned char *)b64, bp) == 0 && dlen >= 32u) {
                        memcpy(pub, der + dlen - 32u, 32u);
                        have_pub = 1;
                    }
                } else {
                    while (r > 0 && (fbuf[r - 1] == '\n' || fbuf[r - 1] == '\r' || fbuf[r - 1] == ' ')) r--;
                    if (r == 64 && p9_hex_decode((const char *)fbuf, pub, 32u) == 32u) have_pub = 1;
                }
            }
        }
        if (!have_pub || sl != ED25519_SIG_BYTES) return "{\"ok\":false,\"error\":\"invalid_eddsa_key_or_sig\"}";
        if (ed25519_verify((const uint8_t *)token, signed_len, sig_raw, pub)) sig_ok = 1;
    } else {
        return "{\"ok\":false,\"error\":\"unsupported_alg\"}";
    }

    if (!sig_ok) return "{\"ok\":false,\"error\":\"invalid_signature\"}";

    int64_t now_s = yam_pal_unix_time();
    int64_t exp = 0, nbf = 0;
    int has_exp = p9_json_get_i64((const char *)pay_raw, "exp", &exp);
    int has_nbf = p9_json_get_i64((const char *)pay_raw, "nbf", &nbf);
    if (has_exp && exp <= now_s) return "{\"ok\":false,\"error\":\"token_expired\"}";
    if (has_nbf && nbf > now_s + 5) return "{\"ok\":false,\"error\":\"token_not_yet_valid\"}";

    char sub[128], iss[128], aud[128];
    (void)p9_json_get_str((const char *)pay_raw, "sub", sub, sizeof(sub));
    (void)p9_json_get_str((const char *)pay_raw, "iss", iss, sizeof(iss));
    (void)p9_json_get_str((const char *)pay_raw, "aud", aud, sizeof(aud));
    if (expected_iss && expected_iss[0] && strcmp(iss, expected_iss) != 0) {
        return "{\"ok\":false,\"error\":\"invalid_iss\"}";
    }
    if (expected_aud && expected_aud[0] && strcmp(aud, expected_aud) != 0) {
        return "{\"ok\":false,\"error\":\"invalid_aud\"}";
    }

    size_t pos = 0;
    const char *p1 = "{\"ok\":true,\"sub\":\"";
    memcpy(jres + pos, p1, strlen(p1)); pos += strlen(p1);
    p9_json_append_esc(jres, sizeof(jres), &pos, sub, strlen(sub));
    const char *p2 = "\",\"iss\":\"";
    memcpy(jres + pos, p2, strlen(p2)); pos += strlen(p2);
    p9_json_append_esc(jres, sizeof(jres), &pos, iss, strlen(iss));
    const char *p3 = "\",\"aud\":\"";
    memcpy(jres + pos, p3, strlen(p3)); pos += strlen(p3);
    p9_json_append_esc(jres, sizeof(jres), &pos, aud, strlen(aud));
    const char *p4 = "\",\"exp\":";
    memcpy(jres + pos, p4, strlen(p4)); pos += strlen(p4);
    pos += p9_fmt_i64(exp, jres + pos);
    jres[pos++] = '}';
    jres[pos] = '\0';
    return jres;
}

/* ============================================================================
 * Shared-Memory Load Balancer Plane, Active Probes, Ketama & DNS Discovery
 * ============================================================================ */

#define YAM_LB_SHM_OFF     4096u
#define YAM_LB_MAGIC       0x59574542u
#define YAM_LB_VERSION     2u
#define YAM_LB_MAX_SLOTS   128u
#define YAM_LB_MAX_STICKY  256u
#define YAM_LB_FLAG_DRAIN  1u
#define YAM_LB_FLAG_DOWN   2u
#define YAM_LB_FLAG_BACKUP 4u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t slot_count;
    uint32_t sticky_count;
    uint64_t rr_global;
    uint32_t vip_ready;
    uint32_t vip_seq;
    uint32_t slot_lock;
    uint32_t sticky_lock;
    uint32_t pad[6];
} yam_lb_shm_hdr_t;

typedef struct {
    char addr[64];
    uint32_t state;        /* 0=unused, 1=UP, 2=DOWN */
    uint32_t flags;        /* DRAIN|DOWN|BACKUP */
    uint32_t weight;
    uint32_t max_conns;
    uint32_t active_conns;
    uint32_t consec_ok;
    uint32_t consec_fail;
    uint32_t ewma_us;
    uint32_t reserved;
    uint64_t reqs_total;
    uint64_t errs_total;
    uint64_t recovered_ms;
    uint64_t last_hc_ms;
} yam_lb_slot_t;

typedef struct {
    char key[56];
    char addr[64];
    uint64_t expire_s;
} yam_lb_sticky_t;

typedef struct {
    yam_lb_shm_hdr_t hdr;
    yam_lb_slot_t slots[YAM_LB_MAX_SLOTS];
    yam_lb_sticky_t sticky[YAM_LB_MAX_STICKY];
} yam_lb_shm_arena_t;

static inline uint64_t p9_mono_us(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, 1ULL /* CLOCK_MONOTONIC */, (uint64_t)(uintptr_t)&ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000);
    }
    return (uint64_t)yam_pal_unix_time() * 1000000ULL;
}

static inline uint64_t p9_mono_ms(void) {
    return p9_mono_us() / 1000ULL;
}

int64_t yam_pal_lb_mono_us(void) {
    return (int64_t)p9_mono_us();
}

static inline void lb_spin_lock(uint32_t *lk) {
    while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
        __asm__ volatile("pause");
    }
}

static inline void lb_spin_unlock(uint32_t *lk) {
    __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
}

static yam_lb_shm_arena_t *lb_arena(int64_t shm_id) {
    if (yam_pal_shm_attach(shm_id) < 0) return NULL;
    if (g_shm_sizes[shm_id] < (uint64_t)YAM_LB_SHM_OFF + sizeof(yam_lb_shm_arena_t)) return NULL;
    return (yam_lb_shm_arena_t *)((uint8_t *)g_shm_ptrs[shm_id] + YAM_LB_SHM_OFF);
}

static size_t lb_fmt_u64(uint64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    char tmp[24];
    size_t n = 0;
    while (v > 0 && n < 24) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    for (size_t i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
    return n;
}

int64_t yam_pal_lb_shm_init(int64_t shm_id) {
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    uint32_t magic = __atomic_load_n(&a->hdr.magic, __ATOMIC_ACQUIRE);
    uint32_t ver = __atomic_load_n(&a->hdr.version, __ATOMIC_ACQUIRE);
    if (magic == YAM_LB_MAGIC && ver == YAM_LB_VERSION) return 0;
    memset(a, 0, sizeof(*a));
    a->hdr.slot_count = YAM_LB_MAX_SLOTS;
    a->hdr.sticky_count = YAM_LB_MAX_STICKY;
    __atomic_store_n(&a->hdr.version, YAM_LB_VERSION, __ATOMIC_RELEASE);
    __atomic_store_n(&a->hdr.magic, YAM_LB_MAGIC, __ATOMIC_RELEASE);
    return 0;
}

static int lb_find_slot_locked(yam_lb_shm_arena_t *a, const char *addr) {
    for (uint32_t i = 0; i < YAM_LB_MAX_SLOTS; i++) {
        uint32_t st = __atomic_load_n(&a->slots[i].state, __ATOMIC_ACQUIRE);
        if (st != 0 && strcmp(a->slots[i].addr, addr) == 0) return (int)i;
    }
    return -1;
}

int64_t yam_pal_lb_slot_ensure(int64_t shm_id, const char *addr, int64_t weight, int64_t is_backup, int64_t max_conns) {
    if (!addr || !addr[0]) return -1;
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    if (__atomic_load_n(&a->hdr.magic, __ATOMIC_ACQUIRE) != YAM_LB_MAGIC) {
        (void)yam_pal_lb_shm_init(shm_id);
    }
    lb_spin_lock(&a->hdr.slot_lock);
    int idx = lb_find_slot_locked(a, addr);
    if (idx >= 0) {
        yam_lb_slot_t *s = &a->slots[idx];
        uint32_t fl = __atomic_load_n(&s->flags, __ATOMIC_RELAXED);
        if (is_backup) fl |= YAM_LB_FLAG_BACKUP;
        else fl &= ~YAM_LB_FLAG_BACKUP;
        __atomic_store_n(&s->flags, fl, __ATOMIC_RELEASE);
        if (max_conns >= 0) __atomic_store_n(&s->max_conns, (uint32_t)max_conns, __ATOMIC_RELEASE);
        if (weight > 0 && __atomic_load_n(&s->weight, __ATOMIC_RELAXED) == 0) {
            __atomic_store_n(&s->weight, (uint32_t)weight, __ATOMIC_RELEASE);
        }
        lb_spin_unlock(&a->hdr.slot_lock);
        return idx;
    }
    for (uint32_t i = 0; i < YAM_LB_MAX_SLOTS; i++) {
        if (__atomic_load_n(&a->slots[i].state, __ATOMIC_RELAXED) == 0) {
            yam_lb_slot_t *s = &a->slots[i];
            memset(s, 0, sizeof(*s));
            size_t alen = strlen(addr);
            if (alen >= sizeof(s->addr)) alen = sizeof(s->addr) - 1u;
            memcpy(s->addr, addr, alen);
            s->addr[alen] = '\0';
            s->weight = (weight > 0) ? (uint32_t)weight : 1u;
            s->max_conns = (max_conns > 0) ? (uint32_t)max_conns : 0u;
            s->flags = is_backup ? YAM_LB_FLAG_BACKUP : 0u;
            __atomic_store_n(&s->state, 1u, __ATOMIC_RELEASE);
            lb_spin_unlock(&a->hdr.slot_lock);
            return (int64_t)i;
        }
    }
    lb_spin_unlock(&a->hdr.slot_lock);
    return -1;
}

int64_t yam_pal_lb_slot_set_admin(int64_t shm_id, const char *addr, int64_t flags_set, int64_t weight) {
    if (!addr || !addr[0]) return -1;
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    lb_spin_lock(&a->hdr.slot_lock);
    int idx = lb_find_slot_locked(a, addr);
    if (idx < 0) {
        lb_spin_unlock(&a->hdr.slot_lock);
        return -1;
    }
    yam_lb_slot_t *s = &a->slots[idx];
    if (flags_set >= 0) {
        uint32_t old_fl = __atomic_load_n(&s->flags, __ATOMIC_RELAXED);
        uint32_t new_fl = (old_fl & YAM_LB_FLAG_BACKUP) | ((uint32_t)flags_set & (YAM_LB_FLAG_DRAIN | YAM_LB_FLAG_DOWN));
        __atomic_store_n(&s->flags, new_fl, __ATOMIC_RELEASE);
        if (new_fl & YAM_LB_FLAG_DOWN) {
            __atomic_store_n(&s->state, 2u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->consec_ok, 0u, __ATOMIC_RELEASE);
        } else if ((old_fl & YAM_LB_FLAG_DOWN) != 0u) {
            __atomic_store_n(&s->recovered_ms, p9_mono_ms(), __ATOMIC_RELEASE);
            __atomic_store_n(&s->state, 1u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->consec_fail, 0u, __ATOMIC_RELEASE);
        }
    }
    if (weight > 0) {
        __atomic_store_n(&s->weight, (uint32_t)weight, __ATOMIC_RELEASE);
    }
    lb_spin_unlock(&a->hdr.slot_lock);
    return (int64_t)idx;
}

int64_t yam_pal_lb_slot_pick_enter(int64_t shm_id, const char *addr, int64_t max_conns) {
    if (!addr || !addr[0]) return -1;
    int64_t idx = yam_pal_lb_slot_ensure(shm_id, addr, 1, 0, (max_conns > 0) ? max_conns : -1);
    if (idx < 0) return -1;
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    yam_lb_slot_t *s = &a->slots[idx];
    uint32_t mc = (max_conns > 0) ? (uint32_t)max_conns : __atomic_load_n(&s->max_conns, __ATOMIC_ACQUIRE);
    uint32_t cur = __atomic_load_n(&s->active_conns, __ATOMIC_RELAXED);
    for (;;) {
        if (mc > 0 && cur >= mc) return -2;
        if (__atomic_compare_exchange_n(&s->active_conns, &cur, cur + 1u, 1, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            break;
        }
    }
    (void)__atomic_add_fetch(&s->reqs_total, 1ULL, __ATOMIC_RELAXED);
    return idx;
}

int64_t yam_pal_lb_slot_finish(int64_t shm_id, int64_t slot_idx, int64_t ok, int64_t latency_us) {
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a || slot_idx < 0 || (uint32_t)slot_idx >= YAM_LB_MAX_SLOTS) return -1;
    yam_lb_slot_t *s = &a->slots[slot_idx];
    uint32_t cur = __atomic_load_n(&s->active_conns, __ATOMIC_RELAXED);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&s->active_conns, &cur, cur - 1u, 1, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            break;
        }
    }
    if (!ok) {
        (void)__atomic_add_fetch(&s->errs_total, 1ULL, __ATOMIC_RELAXED);
    }
    if (latency_us > 0) {
        uint32_t lat = (latency_us > 60000000LL) ? 60000000u : (uint32_t)latency_us;
        uint32_t old = __atomic_load_n(&s->ewma_us, __ATOMIC_RELAXED);
        uint32_t nw = (old == 0) ? lat : (uint32_t)(((uint64_t)old * 3ULL + (uint64_t)lat) / 4ULL);
        __atomic_store_n(&s->ewma_us, nw, __ATOMIC_RELAXED);
    }
    return 0;
}

int64_t yam_pal_lb_slot_hc_report(int64_t shm_id, const char *addr, int64_t ok, int64_t latency_us, int64_t rise, int64_t fall) {
    if (!addr || !addr[0]) return -1;
    int64_t idx = yam_pal_lb_slot_ensure(shm_id, addr, 1, 0, -1);
    if (idx < 0) return -1;
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    yam_lb_slot_t *s = &a->slots[idx];
    uint64_t now_ms = p9_mono_ms();
    __atomic_store_n(&s->last_hc_ms, now_ms, __ATOMIC_RELEASE);
    if (rise < 1) rise = 1;
    if (fall < 1) fall = 1;
    uint32_t fl = __atomic_load_n(&s->flags, __ATOMIC_ACQUIRE);
    if (fl & YAM_LB_FLAG_DOWN) {
        __atomic_store_n(&s->state, 2u, __ATOMIC_RELEASE);
        return 2;
    }
    if (ok) {
        if (latency_us > 0) {
            uint32_t lat = (latency_us > 60000000LL) ? 60000000u : (uint32_t)latency_us;
            uint32_t old = __atomic_load_n(&s->ewma_us, __ATOMIC_RELAXED);
            uint32_t nw = (old == 0) ? lat : (uint32_t)(((uint64_t)old * 3ULL + (uint64_t)lat) / 4ULL);
            __atomic_store_n(&s->ewma_us, nw, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&s->consec_fail, 0u, __ATOMIC_RELAXED);
        uint32_t cok = __atomic_add_fetch(&s->consec_ok, 1u, __ATOMIC_ACQ_REL);
        if (cok >= (uint32_t)rise) {
            uint32_t prev = __atomic_exchange_n(&s->state, 1u, __ATOMIC_ACQ_REL);
            if (prev == 2u) {
                __atomic_store_n(&s->recovered_ms, now_ms, __ATOMIC_RELEASE);
            }
        }
    } else {
        __atomic_store_n(&s->consec_ok, 0u, __ATOMIC_RELAXED);
        uint32_t cfl = __atomic_add_fetch(&s->consec_fail, 1u, __ATOMIC_ACQ_REL);
        if (cfl >= (uint32_t)fall) {
            __atomic_store_n(&s->state, 2u, __ATOMIC_RELEASE);
        }
    }
    return (int64_t)__atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
}

const char *yam_pal_lb_slot_stat_csv(int64_t shm_id, const char *addr) {
    if (!addr || !addr[0]) return "";
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return "";
    int idx = lb_find_slot_locked(a, addr);
    if (idx < 0) return "";
    yam_lb_slot_t *s = &a->slots[idx];
    uint64_t rec_ms = __atomic_load_n(&s->recovered_ms, __ATOMIC_ACQUIRE);
    uint64_t now_ms = p9_mono_ms();
    uint64_t age_ms = (rec_ms > 0 && now_ms >= rec_ms) ? (now_ms - rec_ms) : 0ULL;
    char *out = p9_buf_ensure(256);
    if (!out) return "";
    size_t p = 0;
    p += p9_fmt_i64(idx, out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->state, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->flags, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->weight, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->active_conns, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->ewma_us, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->reqs_total, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->errs_total, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(rec_ms, out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->max_conns, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->consec_ok, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(__atomic_load_n(&s->consec_fail, __ATOMIC_ACQUIRE), out + p); out[p++] = ',';
    p += lb_fmt_u64(age_ms, out + p);
    out[p] = '\0';
    return out;
}

const char *yam_pal_lb_shm_json(int64_t shm_id) {
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return "{\"version\":2,\"vip_ready\":0,\"vip_seq\":0,\"slots\":[]}";
    if (__atomic_load_n(&a->hdr.magic, __ATOMIC_ACQUIRE) != YAM_LB_MAGIC) {
        (void)yam_pal_lb_shm_init(shm_id);
    }
    size_t cap = 32768u;
    char *out = p9_buf_ensure(cap);
    if (!out) return "{\"version\":2,\"vip_ready\":0,\"vip_seq\":0,\"slots\":[]}";
    uint64_t now_ms = p9_mono_ms();
    size_t p = 0;
    const char *h1 = "{\"version\":2,\"vip_ready\":";
    memcpy(out + p, h1, strlen(h1)); p += strlen(h1);
    p += lb_fmt_u64(__atomic_load_n(&a->hdr.vip_ready, __ATOMIC_ACQUIRE), out + p);
    const char *h2 = ",\"vip_seq\":";
    memcpy(out + p, h2, strlen(h2)); p += strlen(h2);
    p += lb_fmt_u64(__atomic_load_n(&a->hdr.vip_seq, __ATOMIC_ACQUIRE), out + p);
    const char *h3 = ",\"slots\":[";
    memcpy(out + p, h3, strlen(h3)); p += strlen(h3);
    int first = 1;
    for (uint32_t i = 0; i < YAM_LB_MAX_SLOTS && p + 320u < cap; i++) {
        uint32_t st = __atomic_load_n(&a->slots[i].state, __ATOMIC_ACQUIRE);
        if (st == 0) continue;
        yam_lb_slot_t *s = &a->slots[i];
        uint32_t fl = __atomic_load_n(&s->flags, __ATOMIC_ACQUIRE);
        uint64_t rec_ms = __atomic_load_n(&s->recovered_ms, __ATOMIC_ACQUIRE);
        uint64_t age_ms = (rec_ms > 0 && now_ms >= rec_ms) ? (now_ms - rec_ms) : 0ULL;
        if (!first) out[p++] = ',';
        first = 0;
        const char *k1 = "{\"idx\":";
        memcpy(out + p, k1, strlen(k1)); p += strlen(k1);
        p += lb_fmt_u64(i, out + p);
        const char *k2 = ",\"addr\":\"";
        memcpy(out + p, k2, strlen(k2)); p += strlen(k2);
        p9_json_append_esc(out, cap, &p, s->addr, strlen(s->addr));
        const char *k3 = "\",\"state\":\"";
        memcpy(out + p, k3, strlen(k3)); p += strlen(k3);
        const char *st_s = (st == 1u) ? "UP" : "DOWN";
        memcpy(out + p, st_s, strlen(st_s)); p += strlen(st_s);
        const char *k4 = "\",\"draining\":";
        memcpy(out + p, k4, strlen(k4)); p += strlen(k4);
        const char *dr_s = (fl & YAM_LB_FLAG_DRAIN) ? "true" : "false";
        memcpy(out + p, dr_s, strlen(dr_s)); p += strlen(dr_s);
        const char *k5 = ",\"admin_down\":";
        memcpy(out + p, k5, strlen(k5)); p += strlen(k5);
        const char *ad_s = (fl & YAM_LB_FLAG_DOWN) ? "true" : "false";
        memcpy(out + p, ad_s, strlen(ad_s)); p += strlen(ad_s);
        const char *k6 = ",\"backup\":";
        memcpy(out + p, k6, strlen(k6)); p += strlen(k6);
        const char *bk_s = (fl & YAM_LB_FLAG_BACKUP) ? "true" : "false";
        memcpy(out + p, bk_s, strlen(bk_s)); p += strlen(bk_s);
        const char *k7 = ",\"flags\":";
        memcpy(out + p, k7, strlen(k7)); p += strlen(k7);
        p += lb_fmt_u64(fl, out + p);
        const char *k8 = ",\"weight\":";
        memcpy(out + p, k8, strlen(k8)); p += strlen(k8);
        p += lb_fmt_u64(__atomic_load_n(&s->weight, __ATOMIC_ACQUIRE), out + p);
        const char *k9 = ",\"max_conns\":";
        memcpy(out + p, k9, strlen(k9)); p += strlen(k9);
        p += lb_fmt_u64(__atomic_load_n(&s->max_conns, __ATOMIC_ACQUIRE), out + p);
        const char *k10 = ",\"active_conns\":";
        memcpy(out + p, k10, strlen(k10)); p += strlen(k10);
        p += lb_fmt_u64(__atomic_load_n(&s->active_conns, __ATOMIC_ACQUIRE), out + p);
        const char *k11 = ",\"ewma_us\":";
        memcpy(out + p, k11, strlen(k11)); p += strlen(k11);
        p += lb_fmt_u64(__atomic_load_n(&s->ewma_us, __ATOMIC_ACQUIRE), out + p);
        const char *k12 = ",\"reqs\":";
        memcpy(out + p, k12, strlen(k12)); p += strlen(k12);
        p += lb_fmt_u64(__atomic_load_n(&s->reqs_total, __ATOMIC_ACQUIRE), out + p);
        const char *k13 = ",\"errs\":";
        memcpy(out + p, k13, strlen(k13)); p += strlen(k13);
        p += lb_fmt_u64(__atomic_load_n(&s->errs_total, __ATOMIC_ACQUIRE), out + p);
        const char *k14 = ",\"recovery_age_ms\":";
        memcpy(out + p, k14, strlen(k14)); p += strlen(k14);
        p += lb_fmt_u64(age_ms, out + p);
        out[p++] = '}';
    }
    out[p++] = ']';
    out[p++] = '}';
    out[p] = '\0';
    return out;
}

int64_t yam_pal_lb_sticky_put(int64_t shm_id, const char *key, const char *addr, int64_t ttl_s) {
    if (!key || !key[0] || !addr || !addr[0]) return -1;
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    if (ttl_s <= 0) ttl_s = 3600;
    uint64_t now_s = (uint64_t)yam_pal_unix_time();
    uint64_t exp_s = now_s + (uint64_t)ttl_s;
    lb_spin_lock(&a->hdr.sticky_lock);
    int slot = -1;
    int oldest = 0;
    uint64_t oldest_exp = 0xFFFFFFFFFFFFFFFFULL;
    for (uint32_t i = 0; i < YAM_LB_MAX_STICKY; i++) {
        if (a->sticky[i].key[0] && strcmp(a->sticky[i].key, key) == 0) {
            slot = (int)i;
            break;
        }
        if (a->sticky[i].expire_s <= now_s || a->sticky[i].key[0] == '\0') {
            if (slot < 0) slot = (int)i;
        }
        if (a->sticky[i].expire_s < oldest_exp) {
            oldest_exp = a->sticky[i].expire_s;
            oldest = (int)i;
        }
    }
    if (slot < 0) slot = oldest;
    yam_lb_sticky_t *e = &a->sticky[slot];
    size_t kl = strlen(key);
    if (kl >= sizeof(e->key)) kl = sizeof(e->key) - 1u;
    size_t al = strlen(addr);
    if (al >= sizeof(e->addr)) al = sizeof(e->addr) - 1u;
    memcpy(e->key, key, kl); e->key[kl] = '\0';
    memcpy(e->addr, addr, al); e->addr[al] = '\0';
    __atomic_store_n(&e->expire_s, exp_s, __ATOMIC_RELEASE);
    lb_spin_unlock(&a->hdr.sticky_lock);
    return 0;
}

const char *yam_pal_lb_sticky_get(int64_t shm_id, const char *key) {
    if (!key || !key[0]) return "";
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return "";
    uint64_t now_s = (uint64_t)yam_pal_unix_time();
    char *out = p9_buf_ensure(128);
    if (!out) return "";
    out[0] = '\0';
    lb_spin_lock(&a->hdr.sticky_lock);
    for (uint32_t i = 0; i < YAM_LB_MAX_STICKY; i++) {
        if (a->sticky[i].expire_s > now_s && strcmp(a->sticky[i].key, key) == 0) {
            size_t al = strlen(a->sticky[i].addr);
            if (al >= 120u) al = 119u;
            memcpy(out, a->sticky[i].addr, al);
            out[al] = '\0';
            break;
        }
    }
    lb_spin_unlock(&a->hdr.sticky_lock);
    return out;
}

const char *yam_pal_lb_hmac_hex(const char *secret, const char *msg) {
    if (!secret) secret = "";
    if (!msg) msg = "";
    uint8_t mac[32];
    memset(mac, 0, sizeof(mac));
    const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (mi) {
        (void)mbedtls_md_hmac(mi,
                              (const unsigned char *)secret, strlen(secret),
                              (const unsigned char *)msg, strlen(msg),
                              mac);
    }
    char *out = p9_buf_ensure(80);
    if (!out) return "";
    p9_hex_encode(mac, 32u, out);
    return out;
}

typedef struct {
    uint32_t point;
    uint32_t idx;
} lb_vnode_t;

static uint32_t lb_sha256_u32(const char *s, size_t len) {
    uint8_t digest[32];
    (void)mbedtls_sha256((const unsigned char *)s, len, digest, 0);
    return ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16) |
           ((uint32_t)digest[2] << 8)  | ((uint32_t)digest[3]);
}

int64_t yam_pal_lb_ketama_pick(const char *key, const char *addrs_csv, const char *weights_csv, int64_t slot_hint) {
    if (!addrs_csv || !addrs_csv[0]) return -1;
    char addrs[64][64];
    uint32_t weights[64];
    uint32_t n = 0;

    const char *p = addrs_csv;
    while (*p && n < 64u) {
        const char *c = p;
        while (*c && *c != ',') c++;
        size_t l = (size_t)(c - p);
        while (l > 0 && (*p == ' ' || *p == '\t')) { p++; l--; }
        while (l > 0 && (p[l - 1] == ' ' || p[l - 1] == '\t')) l--;
        if (l > 0) {
            if (l >= 63u) l = 63u;
            memcpy(addrs[n], p, l);
            addrs[n][l] = '\0';
            weights[n] = 1u;
            n++;
        }
        if (*c == ',') p = c + 1;
        else break;
    }
    if (n == 0) return -1;
    if (n == 1) return 0;

    if (weights_csv && weights_csv[0]) {
        const char *wp = weights_csv;
        uint32_t wi = 0;
        while (*wp && wi < n) {
            uint32_t val = 0;
            while (*wp == ' ' || *wp == '\t') wp++;
            while (*wp >= '0' && *wp <= '9') { val = val * 10u + (uint32_t)(*wp - '0'); wp++; }
            weights[wi++] = (val > 0) ? val : 1u;
            while (*wp && *wp != ',') wp++;
            if (*wp == ',') wp++;
        }
    }

    static lb_vnode_t ring[4096];
    uint32_t rc = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t vcnt = weights[i] * 40u;
        if (vcnt < 40u) vcnt = 40u;
        if (vcnt > 160u) vcnt = 160u;
        char vbuf[96];
        size_t al = strlen(addrs[i]);
        if (al > 63u) al = 63u;
        memcpy(vbuf, addrs[i], al);
        vbuf[al] = '#';
        for (uint32_t v = 0; v < vcnt && rc < 4096u; v++) {
            size_t nl = lb_fmt_u64(v, vbuf + al + 1u);
            uint8_t digest[32];
            (void)mbedtls_sha256((const unsigned char *)vbuf, al + 1u + nl, digest, 0);
            uint32_t pt = ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16) |
                          ((uint32_t)digest[2] << 8)  | ((uint32_t)digest[3]);
            ring[rc].point = pt;
            ring[rc].idx = i;
            rc++;
        }
    }
    if (rc == 0) return 0;

    /* Simple shell sort — fast and allocation-free for <= 4096 entries */
    for (uint32_t gap = rc / 2u; gap > 0; gap /= 2u) {
        for (uint32_t i = gap; i < rc; i++) {
            lb_vnode_t tmp = ring[i];
            uint32_t j = i;
            while (j >= gap && ring[j - gap].point > tmp.point) {
                ring[j] = ring[j - gap];
                j -= gap;
            }
            ring[j] = tmp;
        }
    }

    if (!key) key = "";
    uint32_t h = lb_sha256_u32(key, strlen(key));
    uint32_t lo = 0, hi = rc;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (ring[mid].point < h) lo = mid + 1u;
        else hi = mid;
    }
    if (lo >= rc) lo = 0;
    if (slot_hint <= 0) return (int64_t)ring[lo].idx;

    /* Step forward through distinct backend indices for bounded-load failover */
    uint64_t seen_mask = 0ULL;
    uint32_t distinct = 0;
    for (uint32_t off = 0; off < rc; off++) {
        uint32_t bi = ring[(lo + off) % rc].idx;
        uint64_t bit = (bi < 64u) ? (1ULL << bi) : 0ULL;
        if ((seen_mask & bit) == 0ULL) {
            seen_mask |= bit;
            if ((int64_t)distinct == slot_hint) return (int64_t)bi;
            distinct++;
        }
    }
    return (int64_t)ring[lo].idx;
}

int64_t yam_pal_lb_udp_probe(const char *ip_str, int64_t port, const char *payload, int64_t timeout_ms) {
    if (!ip_str || port <= 0 || port > 65535) return -1;
    uint32_t ip_ho = 0;
    if (!p9_parse_ipv4_strict(ip_str, &ip_ho)) return -1;
    if (timeout_ms <= 0) timeout_ms = 500;
    int fd = socket(2 /* AF_INET */, 2 | 0x800 /* SOCK_DGRAM | SOCK_NONBLOCK */, 17 /* IPPROTO_UDP */);
    if (fd < 0) return -1;
    p9_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_port = p9_htons((uint16_t)port);
    sa.sin_addr = p9_htonl(ip_ho);
    const char *msg = payload ? payload : "PING";
    size_t mlen = strlen(msg);
    if (mlen == 0) { msg = "PING"; mlen = 4; }
    uint64_t t0 = p9_mono_us();
    int64_t s = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)msg, (uint64_t)mlen,
                                  0, (uint64_t)(uintptr_t)&sa, sizeof(sa));
    if (s < 0) {
        close(fd);
        return -1;
    }
    p9_pollfd_t pfd;
    pfd.fd = fd;
    pfd.events = 1 /* POLLIN */;
    pfd.revents = 0;
    int64_t pr = (int64_t)syscall3(SYS_POLL, (uint64_t)(uintptr_t)&pfd, 1, (uint64_t)timeout_ms);
    if (pr <= 0 || (pfd.revents & 1) == 0) {
        close(fd);
        return -1;
    }
    uint8_t rx[256];
    int64_t r = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)rx, sizeof(rx), 0, 0, 0);
    close(fd);
    if (r < 0) return -1;
    uint64_t elapsed = p9_mono_us() - t0;
    return (elapsed > 0) ? (int64_t)elapsed : 1;
}

static size_t lb_dns_read_name(const uint8_t *pkt, size_t pkt_len, size_t off, char *out, size_t out_cap) {
    size_t orig_next = 0;
    int jumped = 0;
    int steps = 0;
    size_t op = 0;
    while (off < pkt_len && steps < 64) {
        steps++;
        uint8_t b = pkt[off];
        if (b == 0) {
            if (!jumped) orig_next = off + 1u;
            break;
        }
        if ((b & 0xC0u) == 0xC0u) {
            if (off + 1u >= pkt_len) break;
            if (!jumped) orig_next = off + 2u;
            off = (size_t)(((uint16_t)(b & 0x3Fu) << 8) | pkt[off + 1u]);
            jumped = 1;
            continue;
        }
        uint8_t ll = b;
        off++;
        if (off + ll > pkt_len) break;
        if (op > 0 && op + 1u < out_cap) out[op++] = '.';
        for (uint8_t i = 0; i < ll && op + 1u < out_cap; i++) {
            out[op++] = (char)pkt[off + i];
        }
        off += ll;
    }
    out[op] = '\0';
    return jumped ? orig_next : (orig_next ? orig_next : off);
}

static size_t lb_dns_fmt_ipv6(const uint8_t *b, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (i > 0) out[p++] = ':';
        uint16_t w = ((uint16_t)b[i * 2] << 8) | b[i * 2 + 1];
        if (w == 0) {
            out[p++] = '0';
        } else {
            int started = 0;
            for (int sh = 12; sh >= 0; sh -= 4) {
                uint8_t nib = (uint8_t)((w >> sh) & 0xFu);
                if (nib != 0 || started || sh == 0) {
                    out[p++] = hx[nib];
                    started = 1;
                }
            }
        }
    }
    out[p] = '\0';
    return p;
}

const char *yam_pal_lb_dns_query(const char *dns_ip, int64_t dns_port, const char *qname, const char *qtype_str, int64_t timeout_ms) {
    if (!dns_ip || !qname || !qname[0]) return "";
    if (dns_port <= 0 || dns_port > 65535) dns_port = 53;
    if (timeout_ms <= 0) timeout_ms = 1000;
    uint32_t dip_ho = 0;
    if (!p9_parse_ipv4_strict(dns_ip, &dip_ho)) return "";
    uint16_t qtype = 1u; /* A */
    if (qtype_str) {
        if (strcmp(qtype_str, "AAAA") == 0 || strcmp(qtype_str, "aaaa") == 0) qtype = 28u;
        else if (strcmp(qtype_str, "SRV") == 0 || strcmp(qtype_str, "srv") == 0) qtype = 33u;
    }

    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    uint16_t txid = (uint16_t)(p9_mono_us() & 0xFFFFu);
    pkt[0] = (uint8_t)(txid >> 8); pkt[1] = (uint8_t)(txid & 0xFFu);
    pkt[2] = 0x01; pkt[3] = 0x00; /* RD=1 */
    pkt[4] = 0x00; pkt[5] = 0x01; /* QDCOUNT=1 */
    size_t pos = 12u;
    const char *lp = qname;
    while (*lp && pos + 64u < sizeof(pkt) - 8u) {
        const char *dot = lp;
        while (*dot && *dot != '.') dot++;
        size_t ll = (size_t)(dot - lp);
        if (ll > 0 && ll < 64u) {
            pkt[pos++] = (uint8_t)ll;
            memcpy(pkt + pos, lp, ll);
            pos += ll;
        }
        if (*dot == '.') lp = dot + 1;
        else break;
    }
    pkt[pos++] = 0x00;
    pkt[pos++] = (uint8_t)(qtype >> 8); pkt[pos++] = (uint8_t)(qtype & 0xFFu);
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* IN */

    int fd = socket(2 /* AF_INET */, 2 | 0x800 /* SOCK_DGRAM | SOCK_NONBLOCK */, 17 /* IPPROTO_UDP */);
    if (fd < 0) return "";
    p9_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = 2;
    sa.sin_port = p9_htons((uint16_t)dns_port);
    sa.sin_addr = p9_htonl(dip_ho);
    int64_t sr = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)pkt, (uint64_t)pos,
                                   0, (uint64_t)(uintptr_t)&sa, sizeof(sa));
    if (sr < 0) { close(fd); return ""; }

    uint64_t deadline = p9_mono_ms() + (uint64_t)timeout_ms;
    uint8_t rx[1024];
    int64_t rlen = -1;
    while (p9_mono_ms() < deadline) {
        uint64_t rem = deadline - p9_mono_ms();
        p9_pollfd_t pfd;
        pfd.fd = fd; pfd.events = 1; pfd.revents = 0;
        int64_t pr = (int64_t)syscall3(SYS_POLL, (uint64_t)(uintptr_t)&pfd, 1, rem);
        if (pr <= 0) break;
        rlen = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)rx, sizeof(rx), 0, 0, 0);
        if (rlen >= 12) {
            uint16_t rid = ((uint16_t)rx[0] << 8) | rx[1];
            if (rid == txid) break;
            rlen = -1;
        }
    }
    close(fd);
    if (rlen < 12) return "";

    size_t pl = (size_t)rlen;
    uint16_t qd = ((uint16_t)rx[4] << 8) | rx[5];
    uint16_t an = ((uint16_t)rx[6] << 8) | rx[7];
    size_t off = 12u;
    char tmp_name[256];
    for (uint16_t q = 0; q < qd && off < pl; q++) {
        off = lb_dns_read_name(rx, pl, off, tmp_name, sizeof(tmp_name));
        off += 4u;
    }

    char *out = p9_buf_ensure(2048);
    if (!out) return "";
    size_t op = 0;
    out[0] = '\0';
    for (uint16_t i = 0; i < an && off + 10u <= pl && op + 200u < 2048u; i++) {
        off = lb_dns_read_name(rx, pl, off, tmp_name, sizeof(tmp_name));
        if (off + 10u > pl) break;
        uint16_t rt = ((uint16_t)rx[off] << 8) | rx[off + 1];
        uint16_t rdlen = ((uint16_t)rx[off + 8] << 8) | rx[off + 9];
        off += 10u;
        if (off + rdlen > pl) break;
        if (rt == 1u && rdlen == 4u) {
            if (op > 0) out[op++] = ',';
            op += lb_fmt_u64(rx[off], out + op); out[op++] = '.';
            op += lb_fmt_u64(rx[off + 1], out + op); out[op++] = '.';
            op += lb_fmt_u64(rx[off + 2], out + op); out[op++] = '.';
            op += lb_fmt_u64(rx[off + 3], out + op);
        } else if (rt == 28u && rdlen == 16u) {
            if (op > 0) out[op++] = ',';
            op += lb_dns_fmt_ipv6(rx + off, out + op);
        } else if (rt == 33u && rdlen >= 7u) {
            uint16_t wt = ((uint16_t)rx[off + 2] << 8) | rx[off + 3];
            uint16_t prt = ((uint16_t)rx[off + 4] << 8) | rx[off + 5];
            char tgt[160];
            (void)lb_dns_read_name(rx, pl, off + 6u, tgt, sizeof(tgt));
            if (tgt[0] && prt > 0) {
                if (op > 0) out[op++] = ',';
                size_t tl = strlen(tgt);
                if (tl > 120u) tl = 120u;
                memcpy(out + op, tgt, tl); op += tl;
                out[op++] = ':';
                op += lb_fmt_u64(prt, out + op);
                if (wt > 0) {
                    out[op++] = '@';
                    op += lb_fmt_u64(wt, out + op);
                }
            }
        }
        off += rdlen;
    }
    out[op] = '\0';
    return out;
}

int64_t yam_pal_lb_vip_set_ready(int64_t shm_id, int64_t ready) {
    yam_lb_shm_arena_t *a = lb_arena(shm_id);
    if (!a) return -1;
    uint32_t r = ready ? 1u : 0u;
    uint32_t old = __atomic_exchange_n(&a->hdr.vip_ready, r, __ATOMIC_ACQ_REL);
    if (old != r) {
        return (int64_t)__atomic_add_fetch(&a->hdr.vip_seq, 1u, __ATOMIC_ACQ_REL);
    }
    return (int64_t)__atomic_load_n(&a->hdr.vip_seq, __ATOMIC_ACQUIRE);
}
