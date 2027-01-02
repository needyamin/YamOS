/* ============================================================================
 * YamOS PAL — L4 TCP/UDP Stream Proxy Helpers
 *
 * Provides zero-copy SYS_SPLICE dispatch, half-close SHUT_RD/SHUT_WR,
 * non-consuming TLS ClientHello SNI/ALPN peeking (MSG_PEEK), HAProxy PROXY
 * Protocol v1/v2 encoding & parsing, UDP non-blocking datagram I/O, CIDR
 * matching, UDP active health probes, and YamFilter ban logging.
 * ============================================================================ */
#include <stddef.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include <stdbool.h>

#include "../libyam/syscall.h"

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);

int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int close(int fd);
int open64(const char *pathname, int flags, ...);
int mkdir(const char *path, uint32_t mode);
int socket(int domain, int type, int protocol);
int bind(int sockfd, const void *addr, uint32_t addrlen);
int setsockopt(int sockfd, int lvl, int opt, const void *val, uint32_t len);
int getpeername(int sockfd, void *addr, uint32_t *alen);
int getsockname(int sockfd, void *addr, uint32_t *alen);

extern int64_t yam_pal_unix_time(void);
extern int64_t yam_pal_buf_set_size(void *p, int64_t len);

#define ST_AF_INET          2
#define ST_SOCK_DGRAM       2
#define ST_SOCK_NONBLOCK    0x800
#define ST_IPPROTO_UDP      17
#define ST_SOL_SOCKET       1
#define ST_SO_REUSEADDR     2
#define ST_MSG_PEEK         2
#define ST_POLLIN           1
#define ST_O_WRONLY         1
#define ST_O_CREAT          0x40
#define ST_O_APPEND         0x400

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} st_sockaddr_in_t;

typedef struct {
    int32_t fd;
    int16_t events;
    int16_t revents;
} st_pollfd_t;

static char *g_st_buf = NULL;
static size_t g_st_buf_cap = 0;

static char *st_buf_ensure(size_t need) {
    if (need > g_st_buf_cap) {
        size_t ncap = (need + 4095u) & ~4095u;
        char *nb = (char *)malloc(ncap);
        if (!nb) return NULL;
        if (g_st_buf) free(g_st_buf);
        g_st_buf = nb;
        g_st_buf_cap = ncap;
    }
    return g_st_buf;
}

static uint16_t st_htons(uint16_t x) { return (uint16_t)((x >> 8) | (x << 8)); }
static uint16_t st_ntohs(uint16_t x) { return st_htons(x); }
static uint32_t st_htonl(uint32_t x) {
    return ((x & 0xFF000000u) >> 24) | ((x & 0x00FF0000u) >> 8) |
           ((x & 0x0000FF00u) << 8)  | ((x & 0x000000FFu) << 24);
}
static uint32_t st_ntohl(uint32_t x) { return st_htonl(x); }

static uint64_t st_mono_ms(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, 1ULL, (uint64_t)(uintptr_t)&ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000LL);
    }
    return (uint64_t)yam_pal_unix_time() * 1000ULL;
}

static size_t st_fmt_u64(uint64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    char tmp[24];
    size_t n = 0;
    while (v > 0 && n < 24u) { tmp[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    for (size_t i = 0; i < n; i++) out[i] = tmp[n - 1u - i];
    out[n] = '\0';
    return n;
}

static void st_fmt_ipv4(uint32_t ip_ho, char *out) {
    size_t p = 0;
    p += st_fmt_u64((ip_ho >> 24) & 255u, out + p); out[p++] = '.';
    p += st_fmt_u64((ip_ho >> 16) & 255u, out + p); out[p++] = '.';
    p += st_fmt_u64((ip_ho >> 8) & 255u, out + p);  out[p++] = '.';
    p += st_fmt_u64(ip_ho & 255u, out + p);
    out[p] = '\0';
}

static int st_parse_ipv4(const char *s, uint32_t *out_ho) {
    if (!s || !out_ho) return 0;
    uint32_t parts[4] = {0, 0, 0, 0};
    uint32_t val = 0;
    int idx = 0, dig = 0;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (uint32_t)(*p - '0');
            if (val > 255u) return 0;
            dig = 1;
        } else if (*p == '.' || *p == '\0') {
            if (!dig || idx >= 4) return 0;
            parts[idx++] = val; val = 0; dig = 0;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    *out_ho = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return 1;
}

static void st_json_append(char *dst, size_t cap, size_t *pos, const char *s) {
    size_t l = strlen(s);
    if (*pos + l >= cap) return;
    memcpy(dst + *pos, s, l);
    *pos += l;
}

static void st_json_esc(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    size_t p = *pos;
    for (size_t i = 0; s[i] && p + 6u < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { dst[p++] = '\\'; dst[p++] = (char)c; }
        else if (c == '\r' || c == '\n' || c == '\t' || c < 0x20u) dst[p++] = ' ';
        else dst[p++] = (char)c;
    }
    *pos = p;
}

static int st_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)p,
                                      (uint64_t)rem, 0, 0, 0);
        if (w <= 0) return -1;
        p += (size_t)w;
        rem -= (size_t)w;
    }
    return 0;
}

static int st_poll_readable(int fd, int64_t timeout_ms) {
    if (timeout_ms <= 0) timeout_ms = 500;
    uint64_t deadline = st_mono_ms() + (uint64_t)timeout_ms;
    while (st_mono_ms() < deadline) {
        st_pollfd_t pfd;
        pfd.fd = fd;
        pfd.events = ST_POLLIN;
        pfd.revents = 0;
        int64_t rem = (int64_t)(deadline - st_mono_ms());
        if (rem > 50) rem = 50;
        if (rem < 1) rem = 1;
        int64_t pr = (int64_t)syscall3(SYS_POLL, (uint64_t)(uintptr_t)&pfd, 1, (uint64_t)rem);
        if (pr > 0 && (pfd.revents & ST_POLLIN) != 0) return 1;
        (void)syscall1(SYS_SLEEPMS, 5);
    }
    return 0;
}

/* ---- Zero-copy splice & shutdown ---- */
int64_t yam_pal_stream_splice(int64_t fd_in, int64_t fd_out, int64_t max_bytes, int64_t propagate_fin) {
    if (fd_in < 0 || fd_out < 0 || max_bytes <= 0) return -1;
    uint32_t flags = YAM_SPLICE_F_NONBLOCK | (propagate_fin ? YAM_SPLICE_F_PROPAGATE_FIN : 0u);
    return (int64_t)syscall6(SYS_SPLICE, (uint64_t)fd_in, 0, (uint64_t)fd_out, 0, (uint64_t)max_bytes, flags);
}

int64_t yam_pal_stream_shutdown(int64_t fd, int64_t how) {
    if (fd < 0) return -1;
    return (int64_t)syscall2(SYS_SHUTDOWN, (uint64_t)fd, (uint64_t)how);
}

int64_t yam_pal_stream_peer_port(int64_t fd) {
    st_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    uint32_t al = (uint32_t)sizeof(sa);
    if (getpeername((int)fd, &sa, &al) != 0) return 0;
    return (int64_t)st_ntohs(sa.sin_port);
}

int64_t yam_pal_stream_local_port(int64_t fd) {
    st_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    uint32_t al = (uint32_t)sizeof(sa);
    if (getsockname((int)fd, &sa, &al) != 0) return 0;
    return (int64_t)st_ntohs(sa.sin_port);
}

/* ---- Non-terminating TLS ClientHello SNI & ALPN Peek (MSG_PEEK) ---- */
const char *yam_pal_stream_peek_tls_hello(int64_t fd, int64_t timeout_ms) {
    if (fd < 0) return "{\"is_tls\":false}";
    if (!st_poll_readable((int)fd, timeout_ms > 0 ? timeout_ms : 1500)) {
        return "{\"is_tls\":false}";
    }
    uint8_t buf[2048];
    int64_t n = 0;
    uint64_t deadline = st_mono_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1500);
    for (;;) {
        n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                              sizeof(buf), ST_MSG_PEEK, 0, 0);
        if (n >= 5) {
            if (buf[0] != 0x16u) return "{\"is_tls\":false}";
            size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
            if ((size_t)n >= 5u + rec_len || (size_t)n >= 512u || st_mono_ms() >= deadline) break;
        } else if (n == 0 || st_mono_ms() >= deadline) {
            return "{\"is_tls\":false}";
        }
        (void)syscall1(SYS_SLEEPMS, 5);
    }
    size_t len = (size_t)n;
    if (len < 43u || buf[0] != 0x16u || buf[5] != 0x01u) {
        return "{\"is_tls\":false}";
    }
    size_t p = 5u + 4u + 2u + 32u; /* rec(5)+hs(4)+ver(2)+random(32) */
    if (p >= len) return "{\"is_tls\":true,\"sni\":\"\",\"alpn\":\"\"}";
    size_t sid_len = buf[p++];
    if (p + sid_len + 2u > len) return "{\"is_tls\":true,\"sni\":\"\",\"alpn\":\"\"}";
    p += sid_len;
    size_t cs_len = ((size_t)buf[p] << 8) | buf[p + 1u];
    p += 2u;
    if (p + cs_len + 1u > len) return "{\"is_tls\":true,\"sni\":\"\",\"alpn\":\"\"}";
    p += cs_len;
    size_t comp_len = buf[p++];
    if (p + comp_len + 2u > len) return "{\"is_tls\":true,\"sni\":\"\",\"alpn\":\"\"}";
    p += comp_len;
    size_t ext_total = ((size_t)buf[p] << 8) | buf[p + 1u];
    p += 2u;
    if (p + ext_total > len) ext_total = len - p;
    size_t ext_end = p + ext_total;

    char sni[160]; sni[0] = '\0';
    char alpn[64]; alpn[0] = '\0';
    while (p + 4u <= ext_end) {
        uint16_t et = (uint16_t)(((uint16_t)buf[p] << 8) | buf[p + 1u]);
        uint16_t el = (uint16_t)(((uint16_t)buf[p + 2u] << 8) | buf[p + 3u]);
        p += 4u;
        if (p + el > ext_end) break;
        if (et == 0x0000u && el >= 5u) {
            size_t q = p + 2u; /* skip server_name_list len */
            if (q + 3u <= p + el && buf[q] == 0x00u) {
                size_t nl = ((size_t)buf[q + 1u] << 8) | buf[q + 2u];
                q += 3u;
                if (q + nl <= p + el) {
                    if (nl >= sizeof(sni)) nl = sizeof(sni) - 1u;
                    memcpy(sni, buf + q, nl);
                    sni[nl] = '\0';
                }
            }
        } else if (et == 0x0010u && el >= 4u) {
            size_t q = p + 2u; /* skip ALPN list len */
            if (q < p + el) {
                size_t pl = buf[q++];
                if (pl > 0 && q + pl <= p + el) {
                    if (pl >= sizeof(alpn)) pl = sizeof(alpn) - 1u;
                    memcpy(alpn, buf + q, pl);
                    alpn[pl] = '\0';
                }
            }
        }
        p += el;
    }

    char *out = st_buf_ensure(512);
    if (!out) return "{\"is_tls\":false}";
    size_t op = 0;
    st_json_append(out, 512, &op, "{\"is_tls\":true,\"sni\":\"");
    st_json_esc(out, 512, &op, sni);
    st_json_append(out, 512, &op, "\",\"alpn\":\"");
    st_json_esc(out, 512, &op, alpn);
    st_json_append(out, 512, &op, "\"}");
    out[op] = '\0';
    return out;
}

/* ---- HAProxy PROXY Protocol v1 & v2 ---- */
static const uint8_t g_pp2_sig[12] = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
};

int64_t yam_pal_stream_write_proxy_v1(int64_t fd, const char *src_ip, int64_t src_port,
                                      const char *dst_ip, int64_t dst_port) {
    if (fd < 0 || !src_ip || !dst_ip) return -1;
    char hdr[128];
    size_t p = 0;
    const char *pfx = "PROXY TCP4 ";
    memcpy(hdr + p, pfx, strlen(pfx)); p += strlen(pfx);
    size_t l = strlen(src_ip); memcpy(hdr + p, src_ip, l); p += l;
    hdr[p++] = ' ';
    l = strlen(dst_ip); memcpy(hdr + p, dst_ip, l); p += l;
    hdr[p++] = ' ';
    p += st_fmt_u64((uint64_t)(src_port > 0 ? src_port : 0), hdr + p);
    hdr[p++] = ' ';
    p += st_fmt_u64((uint64_t)(dst_port > 0 ? dst_port : 0), hdr + p);
    hdr[p++] = '\r'; hdr[p++] = '\n';
    return st_write_all((int)fd, hdr, p) == 0 ? (int64_t)p : -1;
}

int64_t yam_pal_stream_write_proxy_v2(int64_t fd, const char *src_ip, int64_t src_port,
                                      const char *dst_ip, int64_t dst_port,
                                      const char *sni, const char *tls_cipher) {
    if (fd < 0 || !src_ip || !dst_ip) return -1;
    uint32_t sip = 0, dip = 0;
    if (!st_parse_ipv4(src_ip, &sip)) sip = 0x7F000001u;
    if (!st_parse_ipv4(dst_ip, &dip)) dip = 0x7F000001u;
    uint8_t pkt[384];
    memcpy(pkt, g_pp2_sig, 12u);
    pkt[12] = 0x21u; /* version 2, PROXY command */
    pkt[13] = 0x11u; /* AF_INET + STREAM */
    size_t off = 16u;
    pkt[off++] = (uint8_t)((sip >> 24) & 255u);
    pkt[off++] = (uint8_t)((sip >> 16) & 255u);
    pkt[off++] = (uint8_t)((sip >> 8) & 255u);
    pkt[off++] = (uint8_t)(sip & 255u);
    pkt[off++] = (uint8_t)((dip >> 24) & 255u);
    pkt[off++] = (uint8_t)((dip >> 16) & 255u);
    pkt[off++] = (uint8_t)((dip >> 8) & 255u);
    pkt[off++] = (uint8_t)(dip & 255u);
    uint16_t sp = (uint16_t)(src_port > 0 ? src_port : 0);
    uint16_t dp = (uint16_t)(dst_port > 0 ? dst_port : 0);
    pkt[off++] = (uint8_t)(sp >> 8); pkt[off++] = (uint8_t)(sp & 255u);
    pkt[off++] = (uint8_t)(dp >> 8); pkt[off++] = (uint8_t)(dp & 255u);
    if (sni && sni[0]) {
        size_t sl = strlen(sni);
        if (sl > 120u) sl = 120u;
        pkt[off++] = 0x02u; /* PP2_TYPE_AUTHORITY */
        pkt[off++] = (uint8_t)(sl >> 8);
        pkt[off++] = (uint8_t)(sl & 255u);
        memcpy(pkt + off, sni, sl);
        off += sl;
    }
    if (tls_cipher && tls_cipher[0]) {
        size_t cl = strlen(tls_cipher);
        if (cl > 96u) cl = 96u;
        size_t ssl_val_len = 5u + 3u + cl; /* client(1)+verify(4)+subtlv(0x23+len+cipher) */
        pkt[off++] = 0x20u; /* PP2_TYPE_SSL */
        pkt[off++] = (uint8_t)(ssl_val_len >> 8);
        pkt[off++] = (uint8_t)(ssl_val_len & 255u);
        pkt[off++] = 0x01u; /* PP2_CLIENT_SSL */
        pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
        pkt[off++] = 0x23u; /* PP2_SUBTYPE_SSL_CIPHER */
        pkt[off++] = (uint8_t)(cl >> 8);
        pkt[off++] = (uint8_t)(cl & 255u);
        memcpy(pkt + off, tls_cipher, cl);
        off += cl;
    }
    uint16_t pay_len = (uint16_t)(off - 16u);
    pkt[14] = (uint8_t)(pay_len >> 8);
    pkt[15] = (uint8_t)(pay_len & 255u);
    return st_write_all((int)fd, pkt, off) == 0 ? (int64_t)off : -1;
}

static int st_consume_exact(int fd, uint8_t *dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        int64_t r = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)(dst + got),
                                      (uint64_t)(n - got), 0, 0, 0);
        if (r <= 0) {
            if (r == -11) { (void)syscall1(SYS_SLEEPMS, 2); continue; }
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

const char *yam_pal_stream_read_proxy_hdr(int64_t fd, int64_t timeout_ms) {
    if (fd < 0) return "{\"ok\":false}";
    if (!st_poll_readable((int)fd, timeout_ms > 0 ? timeout_ms : 1500)) {
        return "{\"ok\":false}";
    }
    uint8_t peek[256];
    int64_t pn = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)peek,
                                   sizeof(peek), ST_MSG_PEEK, 0, 0);
    if (pn < 12) return "{\"ok\":false}";

    char src_ip[24]; src_ip[0] = '\0';
    char dst_ip[24]; dst_ip[0] = '\0';
    char sni[128];   sni[0] = '\0';
    uint32_t src_port = 0, dst_port = 0;
    int ver = 0;

    if (pn >= 16 && memcmp(peek, g_pp2_sig, 12u) == 0) {
        ver = 2;
        uint16_t pay_len = (uint16_t)(((uint16_t)peek[14] << 8) | peek[15]);
        size_t total = 16u + (size_t)pay_len;
        if (total > 384u) return "{\"ok\":false}";
        uint8_t full[384];
        if (st_consume_exact((int)fd, full, total) != 0) return "{\"ok\":false}";
        if ((full[12] & 0xF0u) != 0x20u) return "{\"ok\":false}";
        if (full[13] == 0x11u && pay_len >= 12u) {
            uint32_t sip = ((uint32_t)full[16] << 24) | ((uint32_t)full[17] << 16) |
                           ((uint32_t)full[18] << 8)  | full[19];
            uint32_t dip = ((uint32_t)full[20] << 24) | ((uint32_t)full[21] << 16) |
                           ((uint32_t)full[22] << 8)  | full[23];
            src_port = ((uint32_t)full[24] << 8) | full[25];
            dst_port = ((uint32_t)full[26] << 8) | full[27];
            st_fmt_ipv4(sip, src_ip);
            st_fmt_ipv4(dip, dst_ip);
            size_t tlv = 28u;
            while (tlv + 3u <= total) {
                uint8_t ty = full[tlv];
                uint16_t tl = (uint16_t)(((uint16_t)full[tlv + 1u] << 8) | full[tlv + 2u]);
                tlv += 3u;
                if (tlv + tl > total) break;
                if (ty == 0x02u && tl > 0) {
                    size_t cl = (tl < sizeof(sni) - 1u) ? tl : (sizeof(sni) - 1u);
                    memcpy(sni, full + tlv, cl);
                    sni[cl] = '\0';
                }
                tlv += tl;
            }
        }
    } else if (strncmp((const char *)peek, "PROXY ", 6) == 0) {
        size_t lim = ((size_t)pn < 108u) ? (size_t)pn : 108u;
        size_t crlf = 0;
        for (size_t i = 0; i + 1u < lim; i++) {
            if (peek[i] == '\r' && peek[i + 1u] == '\n') { crlf = i; break; }
        }
        if (crlf == 0) return "{\"ok\":false}";
        uint8_t line[128];
        if (st_consume_exact((int)fd, line, crlf + 2u) != 0) return "{\"ok\":false}";
        line[crlf] = '\0';
        ver = 1;
        /* Parse: PROXY TCP4 <src_ip> <dst_ip> <src_port> <dst_port> */
        char toks[6][32];
        int nt = 0;
        char *q = (char *)line;
        while (*q && nt < 6) {
            while (*q == ' ') q++;
            if (!*q) break;
            size_t k = 0;
            while (*q && *q != ' ' && k < 31u) toks[nt][k++] = *q++;
            toks[nt][k] = '\0';
            nt++;
        }
        if (nt >= 6 && strcmp(toks[1], "TCP4") == 0) {
            size_t sl = strlen(toks[2]); if (sl >= sizeof(src_ip)) sl = sizeof(src_ip) - 1u;
            size_t dl = strlen(toks[3]); if (dl >= sizeof(dst_ip)) dl = sizeof(dst_ip) - 1u;
            memcpy(src_ip, toks[2], sl); src_ip[sl] = '\0';
            memcpy(dst_ip, toks[3], dl); dst_ip[dl] = '\0';
            for (const char *c = toks[4]; *c >= '0' && *c <= '9'; c++) src_port = src_port * 10u + (uint32_t)(*c - '0');
            for (const char *c = toks[5]; *c >= '0' && *c <= '9'; c++) dst_port = dst_port * 10u + (uint32_t)(*c - '0');
        }
    } else {
        return "{\"ok\":false}";
    }

    char *out = st_buf_ensure(512);
    if (!out) return "{\"ok\":false}";
    size_t op = 0;
    st_json_append(out, 512, &op, "{\"ok\":true,\"ver\":");
    op += st_fmt_u64((uint64_t)ver, out + op);
    st_json_append(out, 512, &op, ",\"src_ip\":\""); st_json_esc(out, 512, &op, src_ip);
    st_json_append(out, 512, &op, "\",\"dst_ip\":\""); st_json_esc(out, 512, &op, dst_ip);
    st_json_append(out, 512, &op, "\",\"src_port\":"); op += st_fmt_u64(src_port, out + op);
    st_json_append(out, 512, &op, ",\"dst_port\":"); op += st_fmt_u64(dst_port, out + op);
    st_json_append(out, 512, &op, ",\"sni\":\""); st_json_esc(out, 512, &op, sni);
    st_json_append(out, 512, &op, "\"}");
    out[op] = '\0';
    return out;
}

/* ---- Non-blocking UDP Datagram I/O ---- */
int64_t yam_pal_udp_bind(const char *ip_str, int64_t port) {
    if (port <= 0 || port > 65535) return -1;
    int fd = socket(ST_AF_INET, ST_SOCK_DGRAM | ST_SOCK_NONBLOCK, ST_IPPROTO_UDP);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, ST_SOL_SOCKET, ST_SO_REUSEADDR, &one, (uint32_t)sizeof(one));
    uint32_t ip_ho = 0;
    if (ip_str && ip_str[0] && strcmp(ip_str, "0.0.0.0") != 0) {
        (void)st_parse_ipv4(ip_str, &ip_ho);
    }
    st_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = ST_AF_INET;
    sa.sin_port = st_htons((uint16_t)port);
    sa.sin_addr = st_htonl(ip_ho);
    if (bind(fd, &sa, (uint32_t)sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return (int64_t)fd;
}

int64_t yam_pal_udp_open_ephemeral(void) {
    int fd = socket(ST_AF_INET, ST_SOCK_DGRAM | ST_SOCK_NONBLOCK, ST_IPPROTO_UDP);
    return (fd >= 0) ? (int64_t)fd : -1;
}

const char *yam_pal_udp_recv_into(int64_t fd, void *buf, int64_t cap) {
    if (fd < 0 || !buf || cap <= 0) return "";
    st_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    uint32_t al = (uint32_t)sizeof(sa);
    int64_t r = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                                  (uint64_t)cap, 0, (uint64_t)(uintptr_t)&sa, (uint64_t)(uintptr_t)&al);
    if (r <= 0) return "";
    (void)yam_pal_buf_set_size(buf, r);
    char ip_s[24];
    st_fmt_ipv4(st_ntohl(sa.sin_addr), ip_s);
    char *out = st_buf_ensure(96);
    if (!out) return "";
    size_t p = 0;
    size_t il = strlen(ip_s); memcpy(out + p, ip_s, il); p += il;
    out[p++] = ':';
    p += st_fmt_u64((uint64_t)st_ntohs(sa.sin_port), out + p);
    out[p++] = ':';
    p += st_fmt_u64((uint64_t)r, out + p);
    out[p] = '\0';
    return out;
}

int64_t yam_pal_udp_send_buf(int64_t fd, const char *dst_ip, int64_t dst_port,
                             const void *buf, int64_t len) {
    if (fd < 0 || !dst_ip || dst_port <= 0 || dst_port > 65535 || !buf || len < 0) return -1;
    uint32_t ip_ho = 0;
    if (!st_parse_ipv4(dst_ip, &ip_ho)) return -1;
    st_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = ST_AF_INET;
    sa.sin_port = st_htons((uint16_t)dst_port);
    sa.sin_addr = st_htonl(ip_ho);
    return (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)len, 0, (uint64_t)(uintptr_t)&sa, (uint32_t)sizeof(sa));
}

/* ---- CIDR Match, UDP Active Probe & YamFilter Ban Log ---- */
int64_t yam_pal_stream_cidr_match(const char *ip_str, const char *cidr_csv) {
    if (!ip_str || !cidr_csv || !cidr_csv[0]) return 0;
    uint32_t ip = 0;
    if (!st_parse_ipv4(ip_str, &ip)) return 0;
    const char *p = cidr_csv;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == '\t') p++;
        if (!*p) break;
        char tok[40];
        size_t k = 0;
        while (*p && *p != ',' && *p != ' ' && *p != '\t' && k < 39u) tok[k++] = *p++;
        tok[k] = '\0';
        uint32_t pfx_bits = 32u;
        char *sl = NULL;
        for (size_t i = 0; tok[i]; i++) {
            if (tok[i] == '/') { sl = tok + i; break; }
        }
        if (sl) {
            *sl++ = '\0';
            uint32_t v = 0;
            int any = 0;
            while (*sl >= '0' && *sl <= '9') { v = v * 10u + (uint32_t)(*sl - '0'); sl++; any = 1; }
            if (any && v <= 32u) pfx_bits = v;
        }
        uint32_t net = 0;
        if (!st_parse_ipv4(tok, &net)) continue;
        uint32_t mask = (pfx_bits == 0u) ? 0u : (0xFFFFFFFFu << (32u - pfx_bits));
        if ((ip & mask) == (net & mask)) return 1;
    }
    return 0;
}

int64_t yam_pal_stream_udp_send_expect(const char *ip_str, int64_t port,
                                       const char *send_str, const char *expect_str,
                                       int64_t timeout_ms) {
    if (!ip_str || port <= 0 || port > 65535) return 0;
    uint32_t ip = 0;
    if (!st_parse_ipv4(ip_str, &ip)) return 0;
    int fd = socket(ST_AF_INET, ST_SOCK_DGRAM | ST_SOCK_NONBLOCK, ST_IPPROTO_UDP);
    if (fd < 0) return 0;
    st_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = ST_AF_INET;
    sa.sin_port = st_htons((uint16_t)port);
    sa.sin_addr = st_htonl(ip);
    const char *msg = (send_str && send_str[0]) ? send_str : "PING";
    size_t ml = strlen(msg);
    int64_t s = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)msg,
                                  (uint64_t)ml, 0, (uint64_t)(uintptr_t)&sa, (uint32_t)sizeof(sa));
    if (s < 0) { close(fd); return 0; }
    if (!st_poll_readable(fd, timeout_ms > 0 ? timeout_ms : 800)) {
        close(fd);
        return 0;
    }
    char rx[512];
    int64_t r = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)rx,
                                  sizeof(rx) - 1u, 0, 0, 0);
    close(fd);
    if (r <= 0) return 0;
    rx[r] = '\0';
    if (!expect_str || !expect_str[0]) return 1;
    size_t el = strlen(expect_str);
    for (size_t i = 0; i + el <= (size_t)r; i++) {
        if (memcmp(rx + i, expect_str, el) == 0) return 1;
    }
    return 0;
}

int64_t yam_pal_stream_yfw_ban(const char *ip_str, const char *reason, int64_t pps) {
    if (!ip_str || !ip_str[0]) return -1;
    (void)mkdir("/var", 0755);
    (void)mkdir("/var/lib", 0755);
    (void)mkdir("/var/lib/yamweb", 0755);
    int fd = open64("/var/lib/yamweb/yfw_bans.jsonl", ST_O_WRONLY | ST_O_CREAT | ST_O_APPEND, 0600);
    if (fd < 0) return -1;
    char line[256];
    size_t p = 0;
    st_json_append(line, sizeof(line), &p, "{\"ts\":");
    p += st_fmt_u64((uint64_t)yam_pal_unix_time(), line + p);
    st_json_append(line, sizeof(line), &p, ",\"ip\":\"");
    st_json_esc(line, sizeof(line), &p, ip_str);
    st_json_append(line, sizeof(line), &p, "\",\"reason\":\"");
    st_json_esc(line, sizeof(line), &p, reason ? reason : "udp_flood");
    st_json_append(line, sizeof(line), &p, "\",\"pps\":");
    p += st_fmt_u64((uint64_t)(pps > 0 ? pps : 0), line + p);
    st_json_append(line, sizeof(line), &p, "}\n");
    int64_t w = write(fd, line, p);
    close(fd);
    return w > 0 ? 0 : -1;
}
