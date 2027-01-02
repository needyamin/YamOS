/* ============================================================================
 * YamOS PAL — Native Mail Proxy Support (SMTP, IMAP4rev1, POP3)
 *
 * Provides:
 *   - Shared-memory atomic telemetry + 64-slot auth brute-force/tarpit/ban table
 *   - Privilege drop helper (SYS_SETUID)
 *   - Base64 encode/decode helpers
 *   - SMTP bare-CR/LF & embedded EOD smuggling scanner
 *   - RFC 1035 UDP DNS resolver (A, MX, TXT multi-string, TLSA)
 *   - DNSBL & RPZ domain checks
 *   - RFC 7208 SPF evaluator (ip4/cidr, a, mx, include w/ 10-lookup cap, redirect, all)
 *   - RFC 6376 DKIM relaxed/relaxed verify & sign (RSA-SHA256 & Ed25519 + pkcs11:)
 *   - RFC 7489 DMARC alignment & policy evaluator
 *   - DANE TLSA (RFC 6698/7672) & MTA-STS (RFC 8461) helpers
 *   - Nginx-compatible auth_http HTTP/HTTPS auth & dynamic shard routing broker
 *   - Privacy-safe JSONL audit logger (no passwords, no message bodies)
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
#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "../hsm/pkcs11_kmip.h"
#include "../../../crypto/ed25519.h"

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
char *strstr(const char *hay, const char *needle);
int close(int fd);
int open64(const char *pathname, int flags, ...);
int mkdir(const char *path, uint32_t mode);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int socket(int domain, int type, int protocol);

extern int64_t yam_pal_unix_time(void);
extern int64_t yam_pal_tcp_connect_timeout_fd(const char *ip_str, int64_t port, int64_t timeout_ms);
extern int64_t yam_pal_tls_cli_connect_ex(const char *ip_str, int64_t port, const char *sni,
                                          const char *ca_path, const char *client_cert_path,
                                          const char *client_key_path, const char *alpn_csv,
                                          const char *resume_key, int64_t timeout_ms);
extern const char *yam_pal_tls_read_str(int64_t ssl_id, int64_t max_bytes);
extern int64_t yam_pal_tls_write_str(int64_t ssl_id, const char *s);
extern int64_t yam_pal_tls_close(int64_t ssl_id);
extern const char *yam_pal_fd_read_str(int64_t fd, int64_t max_bytes);
extern int64_t yam_pal_fd_write_str(int64_t fd, const char *s);
extern int64_t yam_pal_stream_yfw_ban(const char *ip_str, const char *reason, int64_t pps);

#define MP_SHM_MAGIC       0x594D4149u
#define MP_BAN_SLOTS       64
#define MP_AF_INET         2
#define MP_SOCK_DGRAM      2
#define MP_SOCK_NONBLOCK   0x800
#define MP_IPPROTO_UDP     17
#define MP_POLLIN          1
#define MP_O_RDONLY        0
#define MP_O_WRONLY        1
#define MP_O_CREAT         0x40
#define MP_O_APPEND        0x400

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} mp_sockaddr_in_t;

typedef struct {
    int32_t fd;
    int16_t events;
    int16_t revents;
} mp_pollfd_t;

typedef struct {
    uint32_t ip_ho;
    uint32_t fails;
    uint64_t last_fail_s;
    uint64_t banned_until_s;
} mp_ban_slot_t;

typedef struct {
    uint32_t magic;
    uint32_t _pad;
    uint64_t smtp_conns;
    uint64_t smtp_msgs;
    uint64_t imap_conns;
    uint64_t pop3_conns;
    uint64_t auth_ok;
    uint64_t auth_fail;
    uint64_t relay_blocked;
    uint64_t smuggle_blocked;
    uint64_t pregreet_blocked;
    uint64_t bdat_blocked;
    uint64_t dnsbl_blocked;
    uint64_t rpz_blocked;
    uint64_t spf_pass;
    uint64_t spf_fail;
    uint64_t dkim_pass;
    uint64_t dkim_fail;
    uint64_t dkim_signed;
    uint64_t dmarc_pass;
    uint64_t dmarc_reject;
    uint64_t dane_ok;
    uint64_t dane_fail;
    uint64_t mta_sts_ok;
    uint64_t mta_sts_fail;
    uint64_t bans;
    uint64_t tarpit_hits;
    uint64_t auth_http_calls;
    uint64_t auth_http_errors;
    uint64_t active_conns;
    uint64_t reload_count;
    mp_ban_slot_t ban_slots[MP_BAN_SLOTS];
} mp_shm_arena_t;

static mp_shm_arena_t  g_mp_local;
static mp_shm_arena_t *g_mp_shm = &g_mp_local;
static char           *g_mp_buf = NULL;
static size_t          g_mp_buf_cap = 0;

static char *mp_buf_ensure(size_t need) {
    if (need > g_mp_buf_cap) {
        size_t ncap = (need + 4095u) & ~4095u;
        char *nb = (char *)malloc(ncap);
        if (!nb) return NULL;
        if (g_mp_buf) free(g_mp_buf);
        g_mp_buf = nb;
        g_mp_buf_cap = ncap;
    }
    return g_mp_buf;
}

static uint16_t mp_htons(uint16_t x) { return (uint16_t)((x >> 8) | (x << 8)); }
static uint32_t mp_htonl(uint32_t x) {
    return ((x & 0xFF000000u) >> 24) | ((x & 0x00FF0000u) >> 8) |
           ((x & 0x0000FF00u) << 8)  | ((x & 0x000000FFu) << 24);
}

static uint64_t mp_mono_ms(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0; ts.tv_nsec = 0;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, 1ULL, (uint64_t)(uintptr_t)&ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000LL);
    }
    return (uint64_t)yam_pal_unix_time() * 1000ULL;
}

static int mp_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static int mp_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int da = mp_tolower((unsigned char)*a);
        int db = mp_tolower((unsigned char)*b);
        if (da != db) return da - db;
        a++; b++;
    }
    return mp_tolower((unsigned char)*a) - mp_tolower((unsigned char)*b);
}

static int mp_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int da = mp_tolower((unsigned char)a[i]);
        int db = mp_tolower((unsigned char)b[i]);
        if (da != db) return da - db;
        if (a[i] == '\0') return 0;
    }
    return 0;
}

static size_t mp_fmt_u64(uint64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    char tmp[24];
    size_t n = 0;
    while (v > 0 && n < 24u) { tmp[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    for (size_t i = 0; i < n; i++) out[i] = tmp[n - 1u - i];
    out[n] = '\0';
    return n;
}

static uint64_t mp_parse_u64(const char *s) {
    uint64_t v = 0;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ULL + (uint64_t)(*s - '0');
        s++;
    }
    return v;
}

static int mp_parse_ipv4(const char *s, uint32_t *out_ho) {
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

static void mp_fmt_ipv4(uint32_t ip_ho, char *out) {
    size_t p = 0;
    p += mp_fmt_u64((ip_ho >> 24) & 255u, out + p); out[p++] = '.';
    p += mp_fmt_u64((ip_ho >> 16) & 255u, out + p); out[p++] = '.';
    p += mp_fmt_u64((ip_ho >> 8) & 255u, out + p);  out[p++] = '.';
    p += mp_fmt_u64(ip_ho & 255u, out + p);
    out[p] = '\0';
}

static void mp_append(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    size_t l = strlen(s);
    if (*pos + l >= cap) l = (cap > *pos + 1u) ? (cap - *pos - 1u) : 0;
    if (l > 0) { memcpy(dst + *pos, s, l); *pos += l; }
    dst[*pos] = '\0';
}

static void mp_append_n(char *dst, size_t cap, size_t *pos, const char *s, size_t n) {
    if (!s || n == 0) return;
    if (*pos + n >= cap) n = (cap > *pos + 1u) ? (cap - *pos - 1u) : 0;
    if (n > 0) { memcpy(dst + *pos, s, n); *pos += n; }
    dst[*pos] = '\0';
}

static void mp_append_u64(char *dst, size_t cap, size_t *pos, uint64_t v) {
    char tmp[24];
    mp_fmt_u64(v, tmp);
    mp_append(dst, cap, pos, tmp);
}

static void mp_json_esc(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    size_t p = *pos;
    for (size_t i = 0; s[i] && p + 6u < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { dst[p++] = '\\'; dst[p++] = (char)c; }
        else if (c == '\r' || c == '\n' || c == '\t' || c < 0x20u) dst[p++] = ' ';
        else dst[p++] = (char)c;
    }
    dst[p] = '\0';
    *pos = p;
}

static void mp_trim_domain(const char *in, char *out, size_t cap) {
    size_t n = 0;
    while (in && in[n] && n + 1u < cap) {
        char c = in[n];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '>' || c == '<') break;
        out[n] = (char)mp_tolower((unsigned char)c);
        n++;
    }
    while (n > 0 && out[n - 1u] == '.') n--;
    out[n] = '\0';
}

static void mp_hex_enc(const uint8_t *in, size_t len, char *out) {
    static const char hd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u]      = hd[(in[i] >> 4) & 0xF];
        out[i * 2u + 1u] = hd[in[i] & 0xF];
    }
    out[len * 2u] = '\0';
}

static int mp_hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int mp_hex_dec(const char *hex, uint8_t *out, size_t cap) {
    size_t len = strlen(hex);
    if ((len & 1u) != 0 || (len / 2u) > cap) return -1;
    for (size_t i = 0; i < len / 2u; i++) {
        int hi = mp_hex_nib(hex[i * 2u]);
        int lo = mp_hex_nib(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(len / 2u);
}

static int mp_read_file(const char *path, uint8_t *out, size_t cap) {
    if (!path || !out || cap < 2u) return -1;
    int fd = open64(path, MP_O_RDONLY, 0);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total + 1u < cap) {
        int64_t r = read(fd, out + total, cap - 1u - total);
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    out[total] = '\0';
    return (int)total;
}

/* ---- SHM Arena & Counters ---- */
int64_t yam_pal_mail_shm_init(int64_t shm_id) {
    if (shm_id <= 0) return -1;
    yam_shm_arg_t st;
    memset(&st, 0, sizeof(st));
    if ((int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (uint64_t)shm_id,
                          (uint64_t)(uintptr_t)&st, 0) < 0) {
        return -1;
    }
    if (st.size < sizeof(mp_shm_arena_t)) return -1;
    int64_t va = (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_ATTACH, (uint64_t)shm_id, 0x3, 0);
    if (va <= 0) return -1;
    mp_shm_arena_t *p = (mp_shm_arena_t *)(uintptr_t)va;
    if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != MP_SHM_MAGIC) {
        memset(p, 0, sizeof(*p));
        __atomic_store_n(&p->magic, MP_SHM_MAGIC, __ATOMIC_RELEASE);
    }
    g_mp_shm = p;
    return 0;
}

static uint64_t *mp_counter_ptr(const char *name) {
    mp_shm_arena_t *a = g_mp_shm;
    if (!a || !name) return NULL;
    if (strcmp(name, "smtp_conns") == 0)       return &a->smtp_conns;
    if (strcmp(name, "smtp_msgs") == 0)        return &a->smtp_msgs;
    if (strcmp(name, "imap_conns") == 0)       return &a->imap_conns;
    if (strcmp(name, "pop3_conns") == 0)       return &a->pop3_conns;
    if (strcmp(name, "auth_ok") == 0)          return &a->auth_ok;
    if (strcmp(name, "auth_fail") == 0)        return &a->auth_fail;
    if (strcmp(name, "relay_blocked") == 0)    return &a->relay_blocked;
    if (strcmp(name, "smuggle_blocked") == 0)  return &a->smuggle_blocked;
    if (strcmp(name, "pregreet_blocked") == 0) return &a->pregreet_blocked;
    if (strcmp(name, "bdat_blocked") == 0)     return &a->bdat_blocked;
    if (strcmp(name, "dnsbl_blocked") == 0)    return &a->dnsbl_blocked;
    if (strcmp(name, "rpz_blocked") == 0)      return &a->rpz_blocked;
    if (strcmp(name, "spf_pass") == 0)         return &a->spf_pass;
    if (strcmp(name, "spf_fail") == 0)         return &a->spf_fail;
    if (strcmp(name, "dkim_pass") == 0)        return &a->dkim_pass;
    if (strcmp(name, "dkim_fail") == 0)        return &a->dkim_fail;
    if (strcmp(name, "dkim_signed") == 0)      return &a->dkim_signed;
    if (strcmp(name, "dmarc_pass") == 0)       return &a->dmarc_pass;
    if (strcmp(name, "dmarc_reject") == 0)     return &a->dmarc_reject;
    if (strcmp(name, "dane_ok") == 0)          return &a->dane_ok;
    if (strcmp(name, "dane_fail") == 0)        return &a->dane_fail;
    if (strcmp(name, "mta_sts_ok") == 0)       return &a->mta_sts_ok;
    if (strcmp(name, "mta_sts_fail") == 0)     return &a->mta_sts_fail;
    if (strcmp(name, "bans") == 0)             return &a->bans;
    if (strcmp(name, "tarpit_hits") == 0)      return &a->tarpit_hits;
    if (strcmp(name, "auth_http_calls") == 0)  return &a->auth_http_calls;
    if (strcmp(name, "auth_http_errors") == 0) return &a->auth_http_errors;
    if (strcmp(name, "active_conns") == 0)     return &a->active_conns;
    if (strcmp(name, "reload_count") == 0)     return &a->reload_count;
    return NULL;
}

int64_t yam_pal_mail_stat_add(int64_t shm_id, const char *name, int64_t delta) {
    (void)shm_id;
    uint64_t *p = mp_counter_ptr(name);
    if (!p) return -1;
    if (delta >= 0) {
        return (int64_t)__atomic_add_fetch(p, (uint64_t)delta, __ATOMIC_RELAXED);
    }
    uint64_t sub = (uint64_t)(-delta);
    uint64_t cur = __atomic_load_n(p, __ATOMIC_RELAXED);
    if (cur < sub) {
        __atomic_store_n(p, 0, __ATOMIC_RELAXED);
        return 0;
    }
    return (int64_t)__atomic_sub_fetch(p, sub, __ATOMIC_RELAXED);
}

int64_t yam_pal_mail_stat_inc(int64_t shm_id, const char *name) {
    return yam_pal_mail_stat_add(shm_id, name, 1);
}

const char *yam_pal_mail_stats_json(int64_t shm_id, int64_t workers, int64_t reload_gen) {
    (void)shm_id;
    mp_shm_arena_t *a = g_mp_shm;
    char *out = mp_buf_ensure(2048);
    if (!out) return "{}";
    size_t p = 0;
    uint64_t now = (uint64_t)yam_pal_unix_time();
    uint64_t active_bans = 0;
    for (int i = 0; i < MP_BAN_SLOTS; i++) {
        if (a->ban_slots[i].ip_ho != 0 && a->ban_slots[i].banned_until_s > now) active_bans++;
    }
    mp_append(out, 2048, &p, "{\"ok\":true,\"service\":\"yammail\",\"workers\":");
    mp_append_u64(out, 2048, &p, (uint64_t)(workers > 0 ? workers : 1));
    mp_append(out, 2048, &p, ",\"reload_gen\":"); mp_append_u64(out, 2048, &p, (uint64_t)(reload_gen >= 0 ? reload_gen : 0));
    mp_append(out, 2048, &p, ",\"smtp_conns\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->smtp_conns, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"smtp_msgs\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->smtp_msgs, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"imap_conns\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->imap_conns, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"pop3_conns\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->pop3_conns, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"auth_ok\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->auth_ok, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"auth_fail\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->auth_fail, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"relay_blocked\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->relay_blocked, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"smuggle_blocked\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->smuggle_blocked, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"pregreet_blocked\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->pregreet_blocked, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"bdat_blocked\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->bdat_blocked, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dnsbl_blocked\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dnsbl_blocked, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"rpz_blocked\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->rpz_blocked, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"spf_pass\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->spf_pass, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"spf_fail\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->spf_fail, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dkim_pass\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dkim_pass, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dkim_fail\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dkim_fail, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dkim_signed\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dkim_signed, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dmarc_pass\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dmarc_pass, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dmarc_reject\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dmarc_reject, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dane_ok\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dane_ok, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"dane_fail\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->dane_fail, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"mta_sts_ok\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->mta_sts_ok, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"mta_sts_fail\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->mta_sts_fail, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"bans\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->bans, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"active_bans\":"); mp_append_u64(out, 2048, &p, active_bans);
    mp_append(out, 2048, &p, ",\"tarpit_hits\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->tarpit_hits, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"auth_http_calls\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->auth_http_calls, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"auth_http_errors\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->auth_http_errors, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"active_conns\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->active_conns, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, ",\"reload_count\":"); mp_append_u64(out, 2048, &p, __atomic_load_n(&a->reload_count, __ATOMIC_RELAXED));
    mp_append(out, 2048, &p, "}");
    return out;
}

static void mp_prom_line(char *out, size_t cap, size_t *p, const char *metric, const char *type, uint64_t val) {
    mp_append(out, cap, p, "# TYPE "); mp_append(out, cap, p, metric); mp_append(out, cap, p, " ");
    mp_append(out, cap, p, type); mp_append(out, cap, p, "\n");
    mp_append(out, cap, p, metric); mp_append(out, cap, p, " ");
    mp_append_u64(out, cap, p, val); mp_append(out, cap, p, "\n");
}

const char *yam_pal_mail_metrics_prom(int64_t shm_id, int64_t workers, int64_t reload_gen) {
    (void)shm_id;
    mp_shm_arena_t *a = g_mp_shm;
    char *out = mp_buf_ensure(4096);
    if (!out) return "";
    size_t p = 0;
    uint64_t now = (uint64_t)yam_pal_unix_time();
    uint64_t active_bans = 0;
    for (int i = 0; i < MP_BAN_SLOTS; i++) {
        if (a->ban_slots[i].ip_ho != 0 && a->ban_slots[i].banned_until_s > now) active_bans++;
    }
    mp_prom_line(out, 4096, &p, "yammail_workers", "gauge", (uint64_t)(workers > 0 ? workers : 1));
    mp_prom_line(out, 4096, &p, "yammail_reload_gen", "gauge", (uint64_t)(reload_gen >= 0 ? reload_gen : 0));
    mp_prom_line(out, 4096, &p, "yammail_active_conns", "gauge", __atomic_load_n(&a->active_conns, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_smtp_conns_total", "counter", __atomic_load_n(&a->smtp_conns, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_smtp_msgs_total", "counter", __atomic_load_n(&a->smtp_msgs, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_imap_conns_total", "counter", __atomic_load_n(&a->imap_conns, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_pop3_conns_total", "counter", __atomic_load_n(&a->pop3_conns, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_auth_ok_total", "counter", __atomic_load_n(&a->auth_ok, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_auth_fail_total", "counter", __atomic_load_n(&a->auth_fail, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_relay_blocked_total", "counter", __atomic_load_n(&a->relay_blocked, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_smuggle_blocked_total", "counter", __atomic_load_n(&a->smuggle_blocked, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_pregreet_blocked_total", "counter", __atomic_load_n(&a->pregreet_blocked, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_bdat_blocked_total", "counter", __atomic_load_n(&a->bdat_blocked, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_dnsbl_blocked_total", "counter", __atomic_load_n(&a->dnsbl_blocked, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_rpz_blocked_total", "counter", __atomic_load_n(&a->rpz_blocked, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_spf_pass_total", "counter", __atomic_load_n(&a->spf_pass, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_spf_fail_total", "counter", __atomic_load_n(&a->spf_fail, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_dkim_pass_total", "counter", __atomic_load_n(&a->dkim_pass, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_dkim_fail_total", "counter", __atomic_load_n(&a->dkim_fail, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_dkim_signed_total", "counter", __atomic_load_n(&a->dkim_signed, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_dmarc_pass_total", "counter", __atomic_load_n(&a->dmarc_pass, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_dmarc_reject_total", "counter", __atomic_load_n(&a->dmarc_reject, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_bans_total", "counter", __atomic_load_n(&a->bans, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_active_bans", "gauge", active_bans);
    mp_prom_line(out, 4096, &p, "yammail_tarpit_hits_total", "counter", __atomic_load_n(&a->tarpit_hits, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_auth_http_calls_total", "counter", __atomic_load_n(&a->auth_http_calls, __ATOMIC_RELAXED));
    mp_prom_line(out, 4096, &p, "yammail_auth_http_errors_total", "counter", __atomic_load_n(&a->auth_http_errors, __ATOMIC_RELAXED));
    return out;
}

/* ---- Brute-force progressive tarpit & YamFilter ban ---- */
int64_t yam_pal_mail_auth_check_ip(int64_t shm_id, const char *ip) {
    (void)shm_id;
    uint32_t ip_ho = 0;
    if (!mp_parse_ipv4(ip, &ip_ho)) return 0;
    uint64_t now = (uint64_t)yam_pal_unix_time();
    for (int i = 0; i < MP_BAN_SLOTS; i++) {
        mp_ban_slot_t *s = &g_mp_shm->ban_slots[i];
        if (s->ip_ho == ip_ho) {
            if (s->banned_until_s > now) return -1;
            if (s->last_fail_s + 120u < now) {
                s->fails = 0;
                return 0;
            }
            if (s->fails == 0) return 0;
            int64_t delay = 250LL << (s->fails > 4u ? 4u : s->fails - 1u);
            if (delay > 2000) delay = 2000;
            __atomic_add_fetch(&g_mp_shm->tarpit_hits, 1ULL, __ATOMIC_RELAXED);
            return delay;
        }
    }
    return 0;
}

int64_t yam_pal_mail_auth_record_fail(int64_t shm_id, const char *ip, int64_t ban_after, int64_t ban_ttl_s) {
    (void)shm_id;
    uint32_t ip_ho = 0;
    if (!mp_parse_ipv4(ip, &ip_ho)) return 0;
    if (ban_after <= 0) ban_after = 5;
    if (ban_ttl_s <= 0) ban_ttl_s = 300;
    uint64_t now = (uint64_t)yam_pal_unix_time();
    int slot = -1;
    int oldest = 0;
    uint64_t oldest_ts = UINT64_MAX;
    for (int i = 0; i < MP_BAN_SLOTS; i++) {
        mp_ban_slot_t *s = &g_mp_shm->ban_slots[i];
        if (s->ip_ho == ip_ho) { slot = i; break; }
        if (s->ip_ho == 0 && slot < 0) slot = i;
        if (s->last_fail_s < oldest_ts) { oldest_ts = s->last_fail_s; oldest = i; }
    }
    if (slot < 0) slot = oldest;
    mp_ban_slot_t *s = &g_mp_shm->ban_slots[slot];
    if (s->ip_ho != ip_ho || s->last_fail_s + 120u < now) {
        s->ip_ho = ip_ho;
        s->fails = 0;
        s->banned_until_s = 0;
    }
    s->fails++;
    s->last_fail_s = now;
    if ((int64_t)s->fails >= ban_after) {
        s->banned_until_s = now + (uint64_t)ban_ttl_s;
        __atomic_add_fetch(&g_mp_shm->bans, 1ULL, __ATOMIC_RELAXED);
        (void)yam_pal_stream_yfw_ban(ip, "yammail-bruteforce", (int64_t)s->fails);
        return -1;
    }
    int64_t delay = 250LL << (s->fails > 4u ? 4u : s->fails - 1u);
    if (delay > 2000) delay = 2000;
    return delay;
}

int64_t yam_pal_mail_auth_record_ok(int64_t shm_id, const char *ip) {
    (void)shm_id;
    uint32_t ip_ho = 0;
    if (!mp_parse_ipv4(ip, &ip_ho)) return 0;
    for (int i = 0; i < MP_BAN_SLOTS; i++) {
        if (g_mp_shm->ban_slots[i].ip_ho == ip_ho &&
            g_mp_shm->ban_slots[i].banned_until_s <= (uint64_t)yam_pal_unix_time()) {
            g_mp_shm->ban_slots[i].fails = 0;
            g_mp_shm->ban_slots[i].ip_ho = 0;
        }
    }
    return 0;
}

/* ---- Privilege drop & Base64 helpers ---- */
int64_t yam_pal_mail_drop_privs(int64_t uid, int64_t gid) {
    (void)gid;
    if (uid <= 0) return 0;
    return (int64_t)syscall1(SYS_SETUID, (uint64_t)uid);
}

const char *yam_pal_mail_b64_encode(const char *s) {
    if (!s) return "";
    size_t slen = strlen(s);
    size_t cap = (slen * 4u) / 3u + 16u;
    char *out = mp_buf_ensure(cap);
    if (!out) return "";
    size_t olen = 0;
    if (mbedtls_base64_encode((unsigned char *)out, cap, &olen, (const unsigned char *)s, slen) != 0)
        return "";
    out[olen] = '\0';
    return out;
}

const char *yam_pal_mail_b64_decode(const char *b64) {
    if (!b64) return "";
    size_t blen = strlen(b64);
    size_t cap = blen + 16u;
    char *out = mp_buf_ensure(cap);
    if (!out) return "";
    size_t olen = 0;
    if (mbedtls_base64_decode((unsigned char *)out, cap - 1u, &olen, (const unsigned char *)b64, blen) != 0)
        return "";
    /* Replace NULs with tab so callers can parse SASL PLAIN "\0user\0pass" cleanly */
    for (size_t i = 0; i < olen; i++) {
        if (out[i] == '\0') out[i] = '\t';
    }
    out[olen] = '\0';
    return out;
}

/* ---- SMTP smuggling scanner ----
 * Returns: 0 clean, 1 bare LF, 2 bare CR, 3 embedded smuggling EOD sequence */
int64_t yam_pal_mail_scan_smuggle(const char *data) {
    if (!data) return 0;
    size_t len = strlen(data);
    for (size_t i = 0; i < len; i++) {
        char c = data[i];
        if (c == '\n') {
            if (i == 0 || data[i - 1u] != '\r') return 1;
            if (i + 3u < len && data[i + 1u] == '.' &&
                (data[i + 2u] == '\n' || data[i + 2u] == '\r')) {
                if (data[i + 2u] == '\n') return 3;
                if (i + 3u >= len || data[i + 3u] != '\n') return 3;
            }
        } else if (c == '\r') {
            if (i + 1u >= len || data[i + 1u] != '\n') return 2;
        }
    }
    return 0;
}

/* ---- RFC 1035 UDP DNS Resolver (A, MX, TXT, TLSA) ---- */
static size_t mp_dns_read_name(const uint8_t *pkt, size_t plen, size_t off, char *out, size_t cap) {
    size_t p = 0;
    size_t ret_off = 0;
    int jumped = 0;
    int guard = 0;
    while (off < plen && guard++ < 64) {
        uint8_t l = pkt[off];
        if (l == 0) { if (!jumped) ret_off = off + 1u; break; }
        if ((l & 0xC0u) == 0xC0u) {
            if (off + 1u >= plen) break;
            if (!jumped) ret_off = off + 2u;
            off = (size_t)(((uint16_t)(l & 0x3Fu) << 8) | pkt[off + 1u]);
            jumped = 1;
            continue;
        }
        off++;
        if (off + l > plen) break;
        if (p > 0 && p + 1u < cap) out[p++] = '.';
        for (uint8_t i = 0; i < l && p + 1u < cap; i++) out[p++] = (char)pkt[off + i];
        off += l;
    }
    out[p] = '\0';
    return ret_off ? ret_off : off;
}

static int mp_dns_query_raw(const char *dns_ip, int64_t dns_port, const char *qname,
                            uint16_t qtype, int64_t timeout_ms, char *out, size_t cap) {
    if (!dns_ip || !qname || !qname[0] || !out || cap < 8u) return -1;
    out[0] = '\0';
    if (dns_port <= 0 || dns_port > 65535) dns_port = 53;
    if (timeout_ms <= 0) timeout_ms = 1200;
    uint32_t dip_ho = 0;
    if (!mp_parse_ipv4(dns_ip, &dip_ho)) return -1;

    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    uint16_t txid = (uint16_t)(mp_mono_ms() ^ (uint64_t)(uintptr_t)qname);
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

    int fd = socket(MP_AF_INET, MP_SOCK_DGRAM | MP_SOCK_NONBLOCK, MP_IPPROTO_UDP);
    if (fd < 0) return -1;
    mp_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = MP_AF_INET;
    sa.sin_port = mp_htons((uint16_t)dns_port);
    sa.sin_addr = mp_htonl(dip_ho);
    int64_t sr = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)pkt,
                                   (uint64_t)pos, 0, (uint64_t)(uintptr_t)&sa, sizeof(sa));
    if (sr < 0) { close(fd); return -1; }

    uint64_t deadline = mp_mono_ms() + (uint64_t)timeout_ms;
    uint8_t rx[1500];
    int64_t rlen = -1;
    while (mp_mono_ms() < deadline) {
        int64_t got = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)rx,
                                        sizeof(rx), 0, 0, 0);
        if (got >= 12) {
            uint16_t rid = ((uint16_t)rx[0] << 8) | rx[1];
            if (rid == txid) {
                rlen = got;
                break;
            }
            continue;
        }
        (void)syscall1(SYS_SLEEPMS, 5);
    }
    close(fd);
    if (rlen < 12) return -1;

    size_t pl = (size_t)rlen;
    uint8_t rcode = rx[3] & 0x0Fu;
    if (rcode != 0) return (int)rcode;
    uint16_t qd = ((uint16_t)rx[4] << 8) | rx[5];
    uint16_t an = ((uint16_t)rx[6] << 8) | rx[7];
    size_t off = 12u;
    char tmp_name[256];
    for (uint16_t q = 0; q < qd && off < pl; q++) {
        off = mp_dns_read_name(rx, pl, off, tmp_name, sizeof(tmp_name));
        off += 4u;
    }

    size_t op = 0;
    for (uint16_t i = 0; i < an && off + 10u <= pl && op + 16u < cap; i++) {
        off = mp_dns_read_name(rx, pl, off, tmp_name, sizeof(tmp_name));
        if (off + 10u > pl) break;
        uint16_t rt = ((uint16_t)rx[off] << 8) | rx[off + 1];
        uint16_t rdlen = ((uint16_t)rx[off + 8] << 8) | rx[off + 9];
        off += 10u;
        if (off + rdlen > pl) break;
        if (rt == qtype) {
            if (op > 0) mp_append(out, cap, &op, "\n");
            if (rt == 1u && rdlen == 4u) {
                char ipbuf[24];
                uint32_t ip = ((uint32_t)rx[off] << 24) | ((uint32_t)rx[off + 1] << 16) |
                              ((uint32_t)rx[off + 2] << 8) | rx[off + 3];
                mp_fmt_ipv4(ip, ipbuf);
                mp_append(out, cap, &op, ipbuf);
            } else if (rt == 15u && rdlen >= 3u) {
                char mx[200];
                (void)mp_dns_read_name(rx, pl, off + 2u, mx, sizeof(mx));
                mp_append(out, cap, &op, mx);
            } else if (rt == 16u) {
                size_t tp = off;
                size_t tend = off + rdlen;
                while (tp < tend) {
                    uint8_t sl = rx[tp++];
                    if (tp + sl > tend) break;
                    mp_append_n(out, cap, &op, (const char *)(rx + tp), sl);
                    tp += sl;
                }
            } else if (rt == 52u && rdlen >= 4u) {
                mp_append_u64(out, cap, &op, rx[off]); mp_append(out, cap, &op, " ");
                mp_append_u64(out, cap, &op, rx[off + 1]); mp_append(out, cap, &op, " ");
                mp_append_u64(out, cap, &op, rx[off + 2]); mp_append(out, cap, &op, " ");
                char hbuf[256];
                size_t dlen = rdlen - 3u;
                if (dlen > 120u) dlen = 120u;
                mp_hex_enc(rx + off + 3u, dlen, hbuf);
                mp_append(out, cap, &op, hbuf);
            }
        }
        off += rdlen;
    }
    return 0;
}

const char *yam_pal_mail_dns_query(const char *dns_ip, int64_t dns_port,
                                   const char *qname, const char *qtype_str, int64_t timeout_ms) {
    uint16_t qt = 1u;
    if (qtype_str) {
        if (mp_strcasecmp(qtype_str, "MX") == 0) qt = 15u;
        else if (mp_strcasecmp(qtype_str, "TXT") == 0) qt = 16u;
        else if (mp_strcasecmp(qtype_str, "TLSA") == 0) qt = 52u;
    }
    char *out = mp_buf_ensure(2048);
    if (!out) return "";
    if (mp_dns_query_raw(dns_ip, dns_port, qname, qt, timeout_ms, out, 2048) != 0) {
        out[0] = '\0';
    }
    return out;
}

/* ---- DNSBL & RPZ ---- */
int64_t yam_pal_mail_dnsbl_check(const char *dns_ip, int64_t dns_port,
                                 const char *client_ip, const char *zone, int64_t timeout_ms) {
    if (!dns_ip || !client_ip || !zone || !zone[0]) return 0;
    uint32_t ip_ho = 0;
    if (!mp_parse_ipv4(client_ip, &ip_ho)) return 0;
    char qname[256];
    size_t p = 0;
    mp_append_u64(qname, sizeof(qname), &p, ip_ho & 255u); mp_append(qname, sizeof(qname), &p, ".");
    mp_append_u64(qname, sizeof(qname), &p, (ip_ho >> 8) & 255u); mp_append(qname, sizeof(qname), &p, ".");
    mp_append_u64(qname, sizeof(qname), &p, (ip_ho >> 16) & 255u); mp_append(qname, sizeof(qname), &p, ".");
    mp_append_u64(qname, sizeof(qname), &p, (ip_ho >> 24) & 255u); mp_append(qname, sizeof(qname), &p, ".");
    mp_append(qname, sizeof(qname), &p, zone);
    char ans[256];
    if (mp_dns_query_raw(dns_ip, dns_port, qname, 1u, timeout_ms, ans, sizeof(ans)) == 0 && ans[0]) {
        if (strncmp(ans, "127.", 4) == 0) return 1;
    }
    return 0;
}

int64_t yam_pal_mail_rpz_check(const char *domain, const char *rpz_csv) {
    if (!domain || !domain[0] || !rpz_csv || !rpz_csv[0]) return 0;
    char d[192];
    mp_trim_domain(domain, d, sizeof(d));
    size_t dl = strlen(d);
    const char *p = rpz_csv;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        char entry[192];
        size_t el = 0;
        while (*p && *p != ',' && *p != ' ' && el + 1u < sizeof(entry)) {
            entry[el++] = (char)mp_tolower((unsigned char)*p++);
        }
        while (el > 0 && entry[el - 1u] == '.') el--;
        entry[el] = '\0';
        if (el == 0) continue;
        if (dl == el && strcmp(d, entry) == 0) return 1;
        if (dl > el && d[dl - el - 1u] == '.' && strcmp(d + dl - el, entry) == 0) return 1;
    }
    return 0;
}

/* ---- RFC 7208 SPF Evaluator ---- */
static int mp_cidr_match_ipv4(uint32_t ip_ho, const char *spec) {
    char ipbuf[32];
    size_t n = 0;
    while (spec[n] && spec[n] != '/' && n + 1u < sizeof(ipbuf)) { ipbuf[n] = spec[n]; n++; }
    ipbuf[n] = '\0';
    uint32_t net_ho = 0;
    if (!mp_parse_ipv4(ipbuf, &net_ho)) return 0;
    uint32_t prefix = 32u;
    if (spec[n] == '/') {
        uint64_t pv = mp_parse_u64(spec + n + 1u);
        if (pv > 32u) return 0;
        prefix = (uint32_t)pv;
    }
    if (prefix == 0) return 1;
    uint32_t mask = 0xFFFFFFFFu << (32u - prefix);
    return (ip_ho & mask) == (net_ho & mask);
}

static int mp_ip_in_a_list(const char *a_list, uint32_t client_ho) {
    const char *p = a_list;
    while (*p) {
        char ipbuf[24];
        size_t n = 0;
        while (*p && *p != '\n' && n + 1u < sizeof(ipbuf)) ipbuf[n++] = *p++;
        ipbuf[n] = '\0';
        if (*p == '\n') p++;
        uint32_t rip = 0;
        if (mp_parse_ipv4(ipbuf, &rip) && rip == client_ho) return 1;
    }
    return 0;
}

static const char *mp_spf_eval(const char *dns_ip, int64_t dns_port, uint32_t client_ho,
                               const char *domain, int *lookups, int64_t timeout_ms) {
    if (*lookups >= 10) return "permerror";
    (*lookups)++;
    char txts[1536];
    if (mp_dns_query_raw(dns_ip, dns_port, domain, 16u, timeout_ms, txts, sizeof(txts)) != 0 || !txts[0]) {
        return "none";
    }
    /* Find v=spf1 line */
    const char *rec = NULL;
    const char *lp = txts;
    while (*lp) {
        if (mp_strncasecmp(lp, "v=spf1", 6) == 0 && (lp[6] == ' ' || lp[6] == '\n' || lp[6] == '\0')) {
            rec = lp;
            break;
        }
        while (*lp && *lp != '\n') lp++;
        if (*lp == '\n') lp++;
    }
    if (!rec) return "none";

    char redirect[192];
    redirect[0] = '\0';
    const char *p = rec + 6;
    while (*p && *p != '\n') {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') break;
        char tok[256];
        size_t tl = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && tl + 1u < sizeof(tok)) tok[tl++] = *p++;
        tok[tl] = '\0';
        const char *res = "pass";
        const char *m = tok;
        if (*m == '+') { res = "pass"; m++; }
        else if (*m == '-') { res = "fail"; m++; }
        else if (*m == '~') { res = "softfail"; m++; }
        else if (*m == '?') { res = "neutral"; m++; }

        if (mp_strcasecmp(m, "all") == 0) return res;
        if (mp_strncasecmp(m, "ip4:", 4) == 0) {
            if (mp_cidr_match_ipv4(client_ho, m + 4)) return res;
        } else if (mp_strcasecmp(m, "a") == 0 || mp_strncasecmp(m, "a:", 2) == 0) {
            if (*lookups >= 10) return "permerror";
            (*lookups)++;
            char a_ans[512];
            const char *ad = (m[1] == ':') ? (m + 2) : domain;
            if (mp_dns_query_raw(dns_ip, dns_port, ad, 1u, timeout_ms, a_ans, sizeof(a_ans)) == 0 &&
                mp_ip_in_a_list(a_ans, client_ho)) return res;
        } else if (mp_strcasecmp(m, "mx") == 0 || mp_strncasecmp(m, "mx:", 3) == 0) {
            if (*lookups >= 10) return "permerror";
            (*lookups)++;
            char mx_ans[512];
            const char *md = (m[2] == ':') ? (m + 3) : domain;
            if (mp_dns_query_raw(dns_ip, dns_port, md, 15u, timeout_ms, mx_ans, sizeof(mx_ans)) == 0) {
                const char *mp2 = mx_ans;
                while (*mp2) {
                    char mh[192];
                    size_t ml = 0;
                    while (*mp2 && *mp2 != '\n' && ml + 1u < sizeof(mh)) mh[ml++] = *mp2++;
                    mh[ml] = '\0';
                    if (*mp2 == '\n') mp2++;
                    if (!mh[0]) continue;
                    char a_ans[512];
                    if (mp_dns_query_raw(dns_ip, dns_port, mh, 1u, timeout_ms, a_ans, sizeof(a_ans)) == 0 &&
                        mp_ip_in_a_list(a_ans, client_ho)) return res;
                }
            }
        } else if (mp_strncasecmp(m, "include:", 8) == 0) {
            const char *ir = mp_spf_eval(dns_ip, dns_port, client_ho, m + 8, lookups, timeout_ms);
            if (strcmp(ir, "pass") == 0) return res;
            if (strcmp(ir, "permerror") == 0) return "permerror";
        } else if (mp_strncasecmp(m, "redirect=", 9) == 0) {
            mp_trim_domain(m + 9, redirect, sizeof(redirect));
        }
    }
    if (redirect[0]) {
        return mp_spf_eval(dns_ip, dns_port, client_ho, redirect, lookups, timeout_ms);
    }
    return "neutral";
}

const char *yam_pal_mail_spf_check(const char *dns_ip, int64_t dns_port,
                                   const char *client_ip, const char *domain, int64_t timeout_ms) {
    uint32_t ip_ho = 0;
    if (!mp_parse_ipv4(client_ip, &ip_ho) || !domain || !domain[0]) return "none";
    char d[192];
    mp_trim_domain(domain, d, sizeof(d));
    int lookups = 0;
    return mp_spf_eval(dns_ip, dns_port, ip_ho, d, &lookups, timeout_ms);
}

/* ---- RFC 6376 DKIM (relaxed/relaxed, RSA-SHA256 & Ed25519 + HSM) ---- */
static void mp_dkim_canon_header(const char *name, const char *raw_val, char *out, size_t cap, size_t *pos) {
    /* lowercase header name */
    for (size_t i = 0; name[i] && *pos + 2u < cap; i++) {
        out[(*pos)++] = (char)mp_tolower((unsigned char)name[i]);
    }
    if (*pos + 2u < cap) out[(*pos)++] = ':';
    /* skip leading WSP */
    const char *p = raw_val;
    while (*p == ' ' || *p == '\t') p++;
    int in_wsp = 0;
    while (*p) {
        if (*p == '\r' || *p == '\n') { p++; continue; }
        if (*p == ' ' || *p == '\t') { in_wsp = 1; p++; continue; }
        if (in_wsp && *pos + 2u < cap) { out[(*pos)++] = ' '; }
        in_wsp = 0;
        if (*pos + 2u < cap) out[(*pos)++] = *p;
        p++;
    }
    out[*pos] = '\0';
}

static size_t mp_dkim_canon_body_relaxed(const char *body, char *out, size_t cap) {
    size_t p = 0;
    size_t blen = strlen(body);
    size_t i = 0;
    while (i < blen) {
        size_t lstart = i;
        while (i < blen && body[i] != '\n') i++;
        size_t lend = i;
        if (lend > lstart && body[lend - 1u] == '\r') lend--;
        if (i < blen && body[i] == '\n') i++;
        /* canonicalize WSP runs and trim trailing WSP */
        size_t line_out_start = p;
        int in_wsp = 0;
        for (size_t k = lstart; k < lend; k++) {
            char c = body[k];
            if (c == ' ' || c == '\t') { in_wsp = 1; continue; }
            if (in_wsp && p + 4u < cap) out[p++] = ' ';
            in_wsp = 0;
            if (p + 4u < cap) out[p++] = c;
        }
        (void)line_out_start;
        if (p + 3u < cap) { out[p++] = '\r'; out[p++] = '\n'; }
    }
    /* Remove trailing empty CRLFs */
    while (p >= 2u && out[p - 2u] == '\r' && out[p - 1u] == '\n') {
        if (p == 2u) { p = 0; break; }
        if (p >= 4u && out[p - 4u] == '\r' && out[p - 3u] == '\n') { p -= 2u; }
        else break;
    }
    out[p] = '\0';
    return p;
}

static int mp_dkim_get_tag(const char *hdr, const char *tag, char *out, size_t cap) {
    size_t tlen = strlen(tag);
    const char *p = hdr;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ';') p++;
        if (!*p) break;
        if (mp_strncasecmp(p, tag, tlen) == 0 && p[tlen] == '=') {
            p += tlen + 1u;
            size_t n = 0;
            while (*p && *p != ';' && n + 1u < cap) {
                if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') out[n++] = *p;
                p++;
            }
            out[n] = '\0';
            return 1;
        }
        while (*p && *p != ';') p++;
    }
    out[0] = '\0';
    return 0;
}

/* Split raw_msg into headers + body, find header value (case-insensitive, unfolded) */
static int mp_msg_find_hdr(const char *hdrs, size_t hlen, const char *name,
                           char *val_out, size_t val_cap, char *raw_line_out, size_t raw_cap) {
    size_t nlen = strlen(name);
    size_t i = 0;
    while (i < hlen) {
        size_t start = i;
        while (i < hlen) {
            if (hdrs[i] == '\n') {
                if (i + 1u < hlen && (hdrs[i + 1u] == ' ' || hdrs[i + 1u] == '\t')) {
                    i++;
                    continue;
                }
                i++;
                break;
            }
            i++;
        }
        size_t end = i;
        if (end - start > nlen + 1u &&
            mp_strncasecmp(hdrs + start, name, nlen) == 0 &&
            hdrs[start + nlen] == ':') {
            if (raw_line_out && raw_cap > 1u) {
                size_t rl = end - start;
                if (rl >= raw_cap) rl = raw_cap - 1u;
                memcpy(raw_line_out, hdrs + start, rl);
                raw_line_out[rl] = '\0';
            }
            if (val_out && val_cap > 1u) {
                size_t vs = start + nlen + 1u;
                size_t vl = end - vs;
                if (vl >= val_cap) vl = val_cap - 1u;
                memcpy(val_out, hdrs + vs, vl);
                val_out[vl] = '\0';
            }
            return 1;
        }
    }
    return 0;
}

static size_t mp_dkim_build_signing_input(const char *hdrs, size_t hlen, const char *hlist,
                                          const char *dkim_hdr_val_no_b, char *out, size_t cap) {
    size_t pos = 0;
    const char *p = hlist;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ':') p++;
        if (!*p) break;
        char hname[64];
        size_t nl = 0;
        while (*p && *p != ':' && *p != ' ' && *p != '\t' && nl + 1u < sizeof(hname)) hname[nl++] = *p++;
        hname[nl] = '\0';
        char hval[1024];
        if (mp_msg_find_hdr(hdrs, hlen, hname, hval, sizeof(hval), NULL, 0)) {
            mp_dkim_canon_header(hname, hval, out, cap, &pos);
            mp_append(out, cap, &pos, "\r\n");
        }
    }
    mp_dkim_canon_header("dkim-signature", dkim_hdr_val_no_b, out, cap, &pos);
    return pos;
}

static int mp_dkim_strip_b_value(const char *val, char *out, size_t cap) {
    size_t p = 0;
    size_t i = 0;
    while (val[i] && p + 2u < cap) {
        /* match b= at start or after whitespace / semicolon */
        int at_key = (i == 0 || val[i - 1u] == ';' || val[i - 1u] == ' ' || val[i - 1u] == '\t' ||
                      val[i - 1u] == '\r' || val[i - 1u] == '\n');
        if (at_key && (val[i] == 'b' || val[i] == 'B') && val[i + 1u] == '=') {
            out[p++] = val[i++];
            out[p++] = val[i++];
            while (val[i] && val[i] != ';') i++;
            continue;
        }
        out[p++] = val[i++];
    }
    out[p] = '\0';
    return 0;
}

const char *yam_pal_mail_dkim_verify(const char *dns_ip, int64_t dns_port,
                                     const char *raw_msg, int64_t timeout_ms) {
    if (!raw_msg || !raw_msg[0]) return "none";
    const char *sep = strstr(raw_msg, "\r\n\r\n");
    size_t hlen = sep ? (size_t)(sep - raw_msg + 2u) : strlen(raw_msg);
    const char *body = sep ? (sep + 4u) : "";

    char dkim_val[1536];
    if (!mp_msg_find_hdr(raw_msg, hlen, "DKIM-Signature", dkim_val, sizeof(dkim_val), NULL, 0)) {
        return "none";
    }
    char alg[32], domain[128], selector[64], hlist[256], bh_b64[128], b_b64[1024];
    if (!mp_dkim_get_tag(dkim_val, "a", alg, sizeof(alg)) ||
        !mp_dkim_get_tag(dkim_val, "d", domain, sizeof(domain)) ||
        !mp_dkim_get_tag(dkim_val, "s", selector, sizeof(selector)) ||
        !mp_dkim_get_tag(dkim_val, "h", hlist, sizeof(hlist)) ||
        !mp_dkim_get_tag(dkim_val, "bh", bh_b64, sizeof(bh_b64)) ||
        !mp_dkim_get_tag(dkim_val, "b", b_b64, sizeof(b_b64))) {
        return "fail:missing_tag";
    }

    char *cbody = (char *)malloc(32768);
    if (!cbody) return "fail:oom";
    size_t cblen = mp_dkim_canon_body_relaxed(body, cbody, 32768);
    unsigned char bh_calc[32];
    mbedtls_sha256((const unsigned char *)cbody, cblen, bh_calc, 0);
    free(cbody);

    unsigned char bh_exp[64];
    size_t bh_exp_len = 0;
    if (mbedtls_base64_decode(bh_exp, sizeof(bh_exp), &bh_exp_len,
                              (const unsigned char *)bh_b64, strlen(bh_b64)) != 0 ||
        bh_exp_len != 32u || memcmp(bh_calc, bh_exp, 32u) != 0) {
        return "fail:bh_mismatch";
    }

    char qname[256];
    size_t qp = 0;
    mp_append(qname, sizeof(qname), &qp, selector);
    mp_append(qname, sizeof(qname), &qp, "._domainkey.");
    mp_append(qname, sizeof(qname), &qp, domain);
    char txt[1536];
    if (mp_dns_query_raw(dns_ip, dns_port, qname, 16u, timeout_ms, txt, sizeof(txt)) != 0 || !txt[0]) {
        return "fail:dns_key_missing";
    }
    char pk_b64[1024];
    if (!mp_dkim_get_tag(txt, "p", pk_b64, sizeof(pk_b64)) || !pk_b64[0]) {
        return "fail:key_revoked";
    }
    unsigned char pk_der[768];
    size_t pk_len = 0;
    if (mbedtls_base64_decode(pk_der, sizeof(pk_der), &pk_len,
                              (const unsigned char *)pk_b64, strlen(pk_b64)) != 0) {
        return "fail:bad_key_b64";
    }
    unsigned char sig_raw[512];
    size_t sig_len = 0;
    if (mbedtls_base64_decode(sig_raw, sizeof(sig_raw), &sig_len,
                              (const unsigned char *)b_b64, strlen(b_b64)) != 0) {
        return "fail:bad_sig_b64";
    }

    char dkim_no_b[1536];
    mp_dkim_strip_b_value(dkim_val, dkim_no_b, sizeof(dkim_no_b));
    char *sinput = (char *)malloc(8192);
    if (!sinput) return "fail:oom";
    size_t silen = mp_dkim_build_signing_input(raw_msg, hlen, hlist, dkim_no_b, sinput, 8192);

    int ok = 0;
    if (mp_strcasecmp(alg, "ed25519-sha256") == 0) {
        if (pk_len == 32u && sig_len == 64u) {
            unsigned char sh[32];
            mbedtls_sha256((const unsigned char *)sinput, silen, sh, 0);
            ok = ed25519_verify(sh, 32u, sig_raw, pk_der) ? 1 : 0;
        }
    } else if (mp_strcasecmp(alg, "rsa-sha256") == 0) {
        mbedtls_pk_context pk;
        mbedtls_pk_init(&pk);
        if (mbedtls_pk_parse_public_key(&pk, pk_der, pk_len) == 0) {
            unsigned char sh[32];
            mbedtls_sha256((const unsigned char *)sinput, silen, sh, 0);
            if (mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, sh, 32u, sig_raw, sig_len) == 0) ok = 1;
        }
        mbedtls_pk_free(&pk);
    }
    free(sinput);

    char *out = mp_buf_ensure(256);
    if (!out) return ok ? "pass" : "fail:sig_invalid";
    size_t op = 0;
    if (ok) {
        mp_append(out, 256, &op, "pass:"); mp_append(out, 256, &op, domain);
        mp_append(out, 256, &op, ":"); mp_append(out, 256, &op, selector);
        mp_append(out, 256, &op, ":"); mp_append(out, 256, &op, alg);
    } else {
        mp_append(out, 256, &op, "fail:sig_invalid");
    }
    return out;
}

const char *yam_pal_mail_dkim_sign(const char *raw_msg, const char *domain,
                                   const char *selector, const char *alg, const char *key_ref) {
    if (!raw_msg || !domain || !selector || !key_ref || !key_ref[0]) return "";
    const char *use_alg = (alg && alg[0]) ? alg : "ed25519-sha256";
    const char *sep = strstr(raw_msg, "\r\n\r\n");
    size_t hlen = sep ? (size_t)(sep - raw_msg + 2u) : strlen(raw_msg);
    const char *body = sep ? (sep + 4u) : "";

    char *cbody = (char *)malloc(32768);
    if (!cbody) return "";
    size_t cblen = mp_dkim_canon_body_relaxed(body, cbody, 32768);
    unsigned char bh_raw[32];
    mbedtls_sha256((const unsigned char *)cbody, cblen, bh_raw, 0);
    free(cbody);
    char bh_b64[64];
    size_t bh_len = 0;
    (void)mbedtls_base64_encode((unsigned char *)bh_b64, sizeof(bh_b64), &bh_len, bh_raw, 32u);
    bh_b64[bh_len] = '\0';

    const char *hlist = "from:to:subject:date";
    char hdr_tmpl[768];
    size_t tp = 0;
    mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, "v=1; a="); mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, use_alg);
    mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, "; c=relaxed/relaxed; d="); mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, domain);
    mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, "; s="); mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, selector);
    mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, "; h="); mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, hlist);
    mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, "; bh="); mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, bh_b64);
    mp_append(hdr_tmpl, sizeof(hdr_tmpl), &tp, "; b=");

    char *sinput = (char *)malloc(8192);
    if (!sinput) return "";
    size_t silen = mp_dkim_build_signing_input(raw_msg, hlen, hlist, hdr_tmpl, sinput, 8192);
    unsigned char sh[32];
    mbedtls_sha256((const unsigned char *)sinput, silen, sh, 0);
    free(sinput);

    unsigned char sig_raw[512];
    size_t sig_len = 0;
    int signed_ok = 0;
    if (strncmp(key_ref, "pkcs11:", 7) == 0) {
        p11_uri_t uri;
        CK_SESSION_HANDLE hs = 0;
        if (p11_parse_uri(key_ref, &uri) == 0 && yam_C_Initialize() == CKR_OK &&
            yam_C_OpenSession(&hs) == CKR_OK && yam_C_Login(hs, "1234") == CKR_OK &&
            yam_C_SignInit(hs, 1u) == CKR_OK &&
            yam_C_Sign(hs, sh, 32u, sig_raw, &sig_len) == CKR_OK && sig_len > 0) {
            signed_ok = 1;
        }
    } else if (mp_strcasecmp(use_alg, "ed25519-sha256") == 0) {
        uint8_t seed[32];
        uint8_t fbuf[128];
        int got = mp_read_file(key_ref, fbuf, sizeof(fbuf));
        if (got == 32) {
            memcpy(seed, fbuf, 32u);
            ed25519_sign(seed, sh, 32u, sig_raw);
            sig_len = 64u;
            signed_ok = 1;
        } else if (got >= 64 && mp_hex_dec((const char *)fbuf, seed, 32u) == 32) {
            ed25519_sign(seed, sh, 32u, sig_raw);
            sig_len = 64u;
            signed_ok = 1;
        }
        mbedtls_platform_zeroize(seed, sizeof(seed));
        mbedtls_platform_zeroize(fbuf, sizeof(fbuf));
    } else {
        uint8_t kpem[8192];
        int kl = mp_read_file(key_ref, kpem, sizeof(kpem));
        if (kl > 0) {
            mbedtls_pk_context pk;
            mbedtls_entropy_context ent;
            mbedtls_ctr_drbg_context drbg;
            mbedtls_pk_init(&pk);
            mbedtls_entropy_init(&ent);
            mbedtls_ctr_drbg_init(&drbg);
            if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent,
                                      (const unsigned char *)"yammail-dkim", 12) == 0 &&
                mbedtls_pk_parse_key(&pk, kpem, (size_t)kl + 1u, NULL, 0,
                                     mbedtls_ctr_drbg_random, &drbg) == 0 &&
                mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA256, sh, 32u, sig_raw, sizeof(sig_raw), &sig_len,
                                mbedtls_ctr_drbg_random, &drbg) == 0) {
                signed_ok = 1;
            }
            mbedtls_pk_free(&pk);
            mbedtls_ctr_drbg_free(&drbg);
            mbedtls_entropy_free(&ent);
        }
        mbedtls_platform_zeroize(kpem, sizeof(kpem));
    }
    if (!signed_ok) return "";

    char sig_b64[1024];
    size_t sb_len = 0;
    if (mbedtls_base64_encode((unsigned char *)sig_b64, sizeof(sig_b64), &sb_len, sig_raw, sig_len) != 0)
        return "";
    sig_b64[sb_len] = '\0';

    char *out = mp_buf_ensure(2048);
    if (!out) return "";
    size_t op = 0;
    mp_append(out, 2048, &op, "DKIM-Signature: ");
    mp_append(out, 2048, &op, hdr_tmpl);
    mp_append(out, 2048, &op, sig_b64);
    mp_append(out, 2048, &op, "\r\n");
    return out;
}

/* ---- RFC 7489 DMARC ---- */
static void mp_org_domain(const char *d, char *out, size_t cap) {
    char tmp[192];
    mp_trim_domain(d, tmp, sizeof(tmp));
    size_t len = strlen(tmp);
    int dots = 0;
    size_t cut = 0;
    for (size_t i = len; i > 0; i--) {
        if (tmp[i - 1u] == '.') {
            dots++;
            if (dots == 2) { cut = i; break; }
        }
    }
    size_t p = 0;
    mp_append(out, cap, &p, tmp + cut);
}

static int mp_dmarc_aligned(const char *from_d, const char *other_d, int strict) {
    char a[192], b[192];
    if (strict) {
        mp_trim_domain(from_d, a, sizeof(a));
        mp_trim_domain(other_d, b, sizeof(b));
    } else {
        mp_org_domain(from_d, a, sizeof(a));
        mp_org_domain(other_d, b, sizeof(b));
    }
    return a[0] && b[0] && strcmp(a, b) == 0;
}

const char *yam_pal_mail_dmarc_check(const char *dns_ip, int64_t dns_port, const char *from_domain,
                                     const char *spf_res, const char *spf_domain,
                                     const char *dkim_res, const char *dkim_domain, int64_t timeout_ms) {
    char fd[192];
    mp_trim_domain(from_domain, fd, sizeof(fd));
    if (!fd[0]) return "none:none";
    char qname[256];
    size_t qp = 0;
    mp_append(qname, sizeof(qname), &qp, "_dmarc.");
    mp_append(qname, sizeof(qname), &qp, fd);
    char txt[1024];
    if (mp_dns_query_raw(dns_ip, dns_port, qname, 16u, timeout_ms, txt, sizeof(txt)) != 0 || !txt[0]) {
        return "none:none";
    }
    char pol[32] = "none";
    char aspf[8] = "r";
    char adkim[8] = "r";
    (void)mp_dkim_get_tag(txt, "p", pol, sizeof(pol));
    (void)mp_dkim_get_tag(txt, "aspf", aspf, sizeof(aspf));
    (void)mp_dkim_get_tag(txt, "adkim", adkim, sizeof(adkim));

    int spf_ok = (spf_res && mp_strcasecmp(spf_res, "pass") == 0 &&
                  mp_dmarc_aligned(fd, spf_domain, aspf[0] == 's'));
    int dkim_ok = (dkim_res && mp_strncasecmp(dkim_res, "pass", 4) == 0 &&
                   mp_dmarc_aligned(fd, dkim_domain, adkim[0] == 's'));

    char *out = mp_buf_ensure(128);
    if (!out) return (spf_ok || dkim_ok) ? "pass:none" : "fail:none";
    size_t op = 0;
    if (spf_ok || dkim_ok) {
        mp_append(out, 128, &op, "pass:"); mp_append(out, 128, &op, pol[0] ? pol : "none");
    } else if (mp_strcasecmp(pol, "reject") == 0) {
        mp_append(out, 128, &op, "reject:p=reject");
    } else if (mp_strcasecmp(pol, "quarantine") == 0) {
        mp_append(out, 128, &op, "quarantine:p=quarantine");
    } else {
        mp_append(out, 128, &op, "fail:p=none");
    }
    return out;
}

/* ---- DANE TLSA & MTA-STS Helpers ---- */
int64_t yam_pal_mail_dane_check(const char *dns_ip, int64_t dns_port, const char *host,
                                int64_t port, const char *cert_sha256_hex, int64_t timeout_ms) {
    if (!host || !host[0] || !cert_sha256_hex || !cert_sha256_hex[0]) return 0;
    char qname[256];
    size_t qp = 0;
    mp_append(qname, sizeof(qname), &qp, "_");
    mp_append_u64(qname, sizeof(qname), &qp, (uint64_t)(port > 0 ? port : 25));
    mp_append(qname, sizeof(qname), &qp, "._tcp.");
    mp_append(qname, sizeof(qname), &qp, host);
    char ans[512];
    if (mp_dns_query_raw(dns_ip, dns_port, qname, 52u, timeout_ms, ans, sizeof(ans)) != 0 || !ans[0]) {
        return 0; /* No TLSA record */
    }
    const char *p = ans;
    while (*p) {
        /* Format: "<usage> <sel> <mtype> <hex>" */
        int usage = (int)mp_parse_u64(p);
        while (*p && *p != ' ' && *p != '\n') p++;
        while (*p == ' ') p++;
        int sel = (int)mp_parse_u64(p);
        while (*p && *p != ' ' && *p != '\n') p++;
        while (*p == ' ') p++;
        int mtype = (int)mp_parse_u64(p);
        while (*p && *p != ' ' && *p != '\n') p++;
        while (*p == ' ') p++;
        char rec_hex[160];
        size_t hl = 0;
        while (*p && *p != '\n' && *p != ' ' && hl + 1u < sizeof(rec_hex)) {
            rec_hex[hl++] = (char)mp_tolower((unsigned char)*p++);
        }
        rec_hex[hl] = '\0';
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
        (void)sel;
        if (usage == 3 && mtype == 1 && mp_strcasecmp(rec_hex, cert_sha256_hex) == 0) return 1;
    }
    return -1; /* TLSA present but mismatch */
}

const char *yam_pal_mail_mta_sts_check(const char *dns_ip, int64_t dns_port,
                                       const char *domain, int64_t timeout_ms) {
    char d[192];
    mp_trim_domain(domain, d, sizeof(d));
    if (!d[0]) return "none";
    char qname[256];
    size_t qp = 0;
    mp_append(qname, sizeof(qname), &qp, "_mta-sts.");
    mp_append(qname, sizeof(qname), &qp, d);
    char txt[512];
    if (mp_dns_query_raw(dns_ip, dns_port, qname, 16u, timeout_ms, txt, sizeof(txt)) != 0 || !txt[0]) {
        return "none";
    }
    char ver[32], id[96];
    if (mp_dkim_get_tag(txt, "v", ver, sizeof(ver)) && mp_strcasecmp(ver, "STSv1") == 0) {
        (void)mp_dkim_get_tag(txt, "id", id, sizeof(id));
        char *out = mp_buf_ensure(128);
        if (!out) return "ok";
        size_t op = 0;
        mp_append(out, 128, &op, "ok:"); mp_append(out, 128, &op, id);
        return out;
    }
    return "none";
}

/* ---- Nginx-compatible auth_http Broker ---- */
static void mp_hdr_get_ci(const char *hdrs, const char *name, char *out, size_t cap) {
    out[0] = '\0';
    size_t nlen = strlen(name);
    const char *p = hdrs;
    while (*p) {
        if (mp_strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            p += nlen + 1u;
            while (*p == ' ' || *p == '\t') p++;
            size_t n = 0;
            while (*p && *p != '\r' && *p != '\n' && n + 1u < cap) out[n++] = *p++;
            out[n] = '\0';
            return;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
}

const char *yam_pal_mail_auth_http(const char *url, const char *proto, const char *user,
                                   const char *pass, const char *client_ip, const char *auth_method,
                                   const char *helo, const char *tls_ver, int64_t timeout_ms) {
    if (!url || !url[0]) return "{\"status\":\"ERROR\",\"error_code\":\"no_url\"}";
    if (timeout_ms <= 0) timeout_ms = 2000;
    int use_tls = 0;
    const char *p = url;
    if (strncmp(p, "https://", 8) == 0) { use_tls = 1; p += 8; }
    else if (strncmp(p, "http://", 7) == 0) { p += 7; }
    else return "{\"status\":\"ERROR\",\"error_code\":\"bad_scheme\"}";

    char host[128];
    size_t hl = 0;
    while (*p && *p != ':' && *p != '/' && hl + 1u < sizeof(host)) host[hl++] = *p++;
    host[hl] = '\0';
    int64_t port = use_tls ? 443 : 80;
    if (*p == ':') {
        p++;
        port = (int64_t)mp_parse_u64(p);
        while (*p >= '0' && *p <= '9') p++;
    }
    const char *path = (*p == '/') ? p : "/auth";

    __atomic_add_fetch(&g_mp_shm->auth_http_calls, 1ULL, __ATOMIC_RELAXED);
    int64_t fd = -1, ssl_id = -1;
    if (use_tls) {
        ssl_id = yam_pal_tls_cli_connect_ex(host, port, host, "", "", "", "", "", timeout_ms);
        if (ssl_id <= 0) {
            __atomic_add_fetch(&g_mp_shm->auth_http_errors, 1ULL, __ATOMIC_RELAXED);
            return "{\"status\":\"ERROR\",\"error_code\":\"tls_connect_failed\"}";
        }
    } else {
        fd = yam_pal_tcp_connect_timeout_fd(host, port, timeout_ms);
        if (fd < 0) {
            __atomic_add_fetch(&g_mp_shm->auth_http_errors, 1ULL, __ATOMIC_RELAXED);
            return "{\"status\":\"ERROR\",\"error_code\":\"connect_failed\"}";
        }
    }

    char req[1536];
    size_t rp = 0;
    mp_append(req, sizeof(req), &rp, "GET "); mp_append(req, sizeof(req), &rp, path);
    mp_append(req, sizeof(req), &rp, " HTTP/1.1\r\nHost: "); mp_append(req, sizeof(req), &rp, host);
    mp_append(req, sizeof(req), &rp, "\r\nAuth-Method: "); mp_append(req, sizeof(req), &rp, auth_method ? auth_method : "plain");
    mp_append(req, sizeof(req), &rp, "\r\nAuth-User: "); mp_append(req, sizeof(req), &rp, user ? user : "");
    mp_append(req, sizeof(req), &rp, "\r\nAuth-Pass: "); mp_append(req, sizeof(req), &rp, pass ? pass : "");
    mp_append(req, sizeof(req), &rp, "\r\nAuth-Protocol: "); mp_append(req, sizeof(req), &rp, proto ? proto : "smtp");
    mp_append(req, sizeof(req), &rp, "\r\nAuth-Login-Attempt: 1");
    mp_append(req, sizeof(req), &rp, "\r\nClient-IP: "); mp_append(req, sizeof(req), &rp, client_ip ? client_ip : "");
    mp_append(req, sizeof(req), &rp, "\r\nClient-Host: "); mp_append(req, sizeof(req), &rp, client_ip ? client_ip : "");
    mp_append(req, sizeof(req), &rp, "\r\nAuth-SMTP-Helo: "); mp_append(req, sizeof(req), &rp, helo ? helo : "");
    mp_append(req, sizeof(req), &rp, "\r\nAuth-SSL: "); mp_append(req, sizeof(req), &rp, (tls_ver && tls_ver[0]) ? "on" : "off");
    mp_append(req, sizeof(req), &rp, "\r\nConnection: close\r\n\r\n");

    int64_t wr = use_tls ? yam_pal_tls_write_str(ssl_id, req) : yam_pal_fd_write_str(fd, req);
    if (wr <= 0) {
        if (use_tls) yam_pal_tls_close(ssl_id); else close((int)fd);
        __atomic_add_fetch(&g_mp_shm->auth_http_errors, 1ULL, __ATOMIC_RELAXED);
        return "{\"status\":\"ERROR\",\"error_code\":\"write_failed\"}";
    }

    char resp[4096];
    size_t rlen = 0;
    uint64_t deadline = mp_mono_ms() + (uint64_t)timeout_ms;
    while (mp_mono_ms() < deadline && rlen + 1u < sizeof(resp)) {
        const char *chunk = use_tls ? yam_pal_tls_read_str(ssl_id, 2048) : yam_pal_fd_read_str(fd, 2048);
        if (!chunk || chunk[0] == '\0') {
            (void)syscall1(SYS_SLEEPMS, 5);
            continue;
        }
        if (strcmp(chunk, "EOF") == 0) break;
        if (strncmp(chunk, "OK:", 3) == 0) {
            size_t cl = strlen(chunk + 3);
            if (cl > sizeof(resp) - 1u - rlen) cl = sizeof(resp) - 1u - rlen;
            memcpy(resp + rlen, chunk + 3, cl);
            rlen += cl;
            resp[rlen] = '\0';
            if (strstr(resp, "\r\n\r\n")) break;
        }
    }
    if (use_tls) yam_pal_tls_close(ssl_id); else close((int)fd);
    if (rlen == 0) {
        __atomic_add_fetch(&g_mp_shm->auth_http_errors, 1ULL, __ATOMIC_RELAXED);
        return "{\"status\":\"ERROR\",\"error_code\":\"timeout\"}";
    }

    char status[64], server[128], sport[16], auser[128], ecode[64], wait_s[16];
    mp_hdr_get_ci(resp, "Auth-Status", status, sizeof(status));
    mp_hdr_get_ci(resp, "Auth-Server", server, sizeof(server));
    mp_hdr_get_ci(resp, "Auth-Port", sport, sizeof(sport));
    mp_hdr_get_ci(resp, "Auth-User", auser, sizeof(auser));
    mp_hdr_get_ci(resp, "Auth-Error-Code", ecode, sizeof(ecode));
    mp_hdr_get_ci(resp, "Auth-Wait", wait_s, sizeof(wait_s));
    if (!status[0]) {
        __atomic_add_fetch(&g_mp_shm->auth_http_errors, 1ULL, __ATOMIC_RELAXED);
        return "{\"status\":\"ERROR\",\"error_code\":\"missing_auth_status\"}";
    }

    char *out = mp_buf_ensure(1024);
    if (!out) return "{\"status\":\"ERROR\"}";
    size_t op = 0;
    mp_append(out, 1024, &op, "{\"status\":\""); mp_json_esc(out, 1024, &op, status);
    mp_append(out, 1024, &op, "\",\"server\":\""); mp_json_esc(out, 1024, &op, server);
    mp_append(out, 1024, &op, "\",\"port\":"); mp_append_u64(out, 1024, &op, mp_parse_u64(sport));
    mp_append(out, 1024, &op, ",\"user\":\""); mp_json_esc(out, 1024, &op, auser[0] ? auser : (user ? user : ""));
    mp_append(out, 1024, &op, "\",\"error_code\":\""); mp_json_esc(out, 1024, &op, ecode);
    mp_append(out, 1024, &op, "\",\"wait\":"); mp_append_u64(out, 1024, &op, mp_parse_u64(wait_s));
    mp_append(out, 1024, &op, "}");
    return out;
}

/* ---- Privacy-safe JSONL audit append (never logs passwords or bodies) ---- */
int64_t yam_pal_mail_prep_log(const char *path, int64_t uid) {
    if (!path || !path[0]) path = "/var/log/yammail.jsonl";
    (void)mkdir("/var", 0755);
    (void)mkdir("/var/log", 0755);
    (void)mkdir("/var/lib", 0755);
    (void)mkdir("/var/lib/yamweb", 0755);
    int fd = open64(path, MP_O_WRONLY | MP_O_CREAT | MP_O_APPEND, 0640);
    if (fd >= 0) close(fd);
    if (uid > 0) {
        return (int64_t)syscall3(SYS_CHOWN, (uint64_t)(uintptr_t)path, (uint64_t)uid, (uint64_t)uid);
    }
    return 0;
}

int64_t yam_pal_mail_audit_log(const char *path, const char *event, const char *proto,
                               const char *client_ip, const char *user, const char *detail) {
    if (!path || !path[0]) path = "/var/log/yammail.jsonl";
    (void)mkdir("/var", 0755);
    (void)mkdir("/var/log", 0755);
    int fd = open64(path, MP_O_WRONLY | MP_O_CREAT | MP_O_APPEND, 0640);
    if (fd < 0) return -1;
    char line[640];
    size_t p = 0;
    mp_append(line, sizeof(line), &p, "{\"ts\":");
    mp_append_u64(line, sizeof(line), &p, (uint64_t)yam_pal_unix_time());
    mp_append(line, sizeof(line), &p, ",\"event\":\""); mp_json_esc(line, sizeof(line), &p, event ? event : "");
    mp_append(line, sizeof(line), &p, "\",\"proto\":\""); mp_json_esc(line, sizeof(line), &p, proto ? proto : "");
    mp_append(line, sizeof(line), &p, "\",\"client_ip\":\""); mp_json_esc(line, sizeof(line), &p, client_ip ? client_ip : "");
    mp_append(line, sizeof(line), &p, "\",\"user\":\""); mp_json_esc(line, sizeof(line), &p, user ? user : "");
    mp_append(line, sizeof(line), &p, "\",\"detail\":\""); mp_json_esc(line, sizeof(line), &p, detail ? detail : "");
    mp_append(line, sizeof(line), &p, "\"}\n");
    int64_t w = write(fd, line, p);
    close(fd);
    return w;
}
