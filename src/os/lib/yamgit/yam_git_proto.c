/* ============================================================================
 * Native YamGit — Smart Git Protocol (pkt-line, side-band-64k, SSH & HTTPS)
 * Zero Linux compat, zero curl, zero libgit2, zero libssh2.
 * ============================================================================ */
#include "yam_git.h"
#include "../yamssh/ssh_client.h"

#ifdef YAM_HOST_TEST
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#else
#ifndef SIZE_MAX
#define SIZE_MAX (~(size_t)0)
#endif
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
int64_t yam_pal_tcp_connect_fd(const char *ip_str, int64_t port);
#include "../libyam/syscall.h"
#endif

#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#define YAM_DEFAULT_CA_PATH "/etc/yamos/certs/ca-bundle.pem"

/* ============================================================================
 * URL Parser (git@host:path, ssh://..., https://..., http://...)
 * ============================================================================ */
static uint16_t parse_u16(const char *s, size_t n, uint16_t fallback) {
    if (n == 0) return fallback;
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return fallback;
        v = v * 10u + (uint32_t)(s[i] - '0');
        if (v > 65535u) return fallback;
    }
    return (uint16_t)v;
}

static void copy_str_lim(char *dst, size_t cap, const char *src, size_t n) {
    if (cap == 0) return;
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int yam_git_parse_url(const char *url, yam_git_remote_url_t *out) {
    if (!url || !url[0] || !out) return -1;
    memset(out, 0, sizeof(*out));

    const char *rest = NULL;
    if (strncmp(url, "ssh://", 6u) == 0) {
        out->transport = YAM_GIT_TRANS_SSH;
        out->port = 22u;
        rest = url + 6u;
    } else if (strncmp(url, "https://", 8u) == 0) {
        out->transport = YAM_GIT_TRANS_HTTPS;
        out->port = 443u;
        rest = url + 8u;
    } else if (strncmp(url, "http://", 7u) == 0) {
        out->transport = YAM_GIT_TRANS_HTTP;
        out->port = 80u;
        rest = url + 7u;
    } else {
        /* SCP-style SSH URL: [user@]host:path */
        const char *colon = NULL;
        const char *slash = NULL;
        for (const char *p = url; *p; p++) {
            if (*p == '/' && !slash) slash = p;
            if (*p == ':' && !colon) { colon = p; break; }
        }
        if (!colon || (slash && slash < colon)) return -1;
        out->transport = YAM_GIT_TRANS_SSH;
        out->port = 22u;
        const char *at = NULL;
        for (const char *p = url; p < colon; p++) {
            if (*p == '@') at = p;
        }
        if (at) {
            copy_str_lim(out->user, sizeof(out->user), url, (size_t)(at - url));
            copy_str_lim(out->host, sizeof(out->host), at + 1, (size_t)(colon - (at + 1)));
        } else {
            copy_str_lim(out->user, sizeof(out->user), "git", 3u);
            copy_str_lim(out->host, sizeof(out->host), url, (size_t)(colon - url));
        }
        copy_str_lim(out->path, sizeof(out->path), colon + 1, strlen(colon + 1));
        return (out->host[0] && out->path[0]) ? 0 : -1;
    }

    const char *slash = rest;
    while (*slash && *slash != '/') slash++;
    const char *authority_end = slash;

    const char *at = NULL;
    for (const char *p = rest; p < authority_end; p++) {
        if (*p == '@') at = p;
    }
    const char *hostport = rest;
    if (at) {
        const char *up_colon = NULL;
        for (const char *p = rest; p < at; p++) {
            if (*p == ':') { up_colon = p; break; }
        }
        if (up_colon) {
            copy_str_lim(out->user, sizeof(out->user), rest, (size_t)(up_colon - rest));
            copy_str_lim(out->pass, sizeof(out->pass), up_colon + 1, (size_t)(at - (up_colon + 1)));
        } else {
            copy_str_lim(out->user, sizeof(out->user), rest, (size_t)(at - rest));
        }
        hostport = at + 1;
    } else if (out->transport == YAM_GIT_TRANS_SSH) {
        copy_str_lim(out->user, sizeof(out->user), "git", 3u);
    }

    const char *pcolon = NULL;
    for (const char *p = hostport; p < authority_end; p++) {
        if (*p == ':') pcolon = p;
    }
    if (pcolon) {
        copy_str_lim(out->host, sizeof(out->host), hostport, (size_t)(pcolon - hostport));
        out->port = parse_u16(pcolon + 1, (size_t)(authority_end - (pcolon + 1)), out->port);
    } else {
        copy_str_lim(out->host, sizeof(out->host), hostport, (size_t)(authority_end - hostport));
    }

    if (*slash == '/') {
        copy_str_lim(out->path, sizeof(out->path), slash, strlen(slash));
    } else {
        copy_str_lim(out->path, sizeof(out->path), "/", 1u);
    }
    return out->host[0] ? 0 : -1;
}

/* ============================================================================
 * Dynamic Byte Buffer & Pkt-line Codec
 * ============================================================================ */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} pbuf_t;

static int pbuf_add(pbuf_t *b, const void *src, size_t n) {
    if (n == 0) return 0;
    if (b->len + n + 1u > b->cap) {
        size_t nc = b->cap ? b->cap : 4096u;
        while (nc < b->len + n + 1u) {
            if (nc > (~(size_t)0) / 2u) { nc = b->len + n + 1u; break; }
            nc *= 2u;
        }
        uint8_t *nb = (uint8_t *)realloc(b->data, nc);
        if (!nb) return -1;
        b->data = nb;
        b->cap = nc;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

static void pbuf_free(pbuf_t *b) {
    if (b->data) free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int hex4_val(const uint8_t *p) {
    int v = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t c = p[i];
        int d = (c >= '0' && c <= '9') ? (c - '0') :
                (c >= 'a' && c <= 'f') ? (c - 'a' + 10) :
                (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
        if (d < 0) return -1;
        v = (v << 4) | d;
    }
    return v;
}

static int pkt_append(pbuf_t *b, const void *data, size_t len) {
    static const char hx[] = "0123456789abcdef";
    size_t tot = len + 4u;
    if (tot > 65520u) return -1;
    uint8_t h[4];
    h[0] = (uint8_t)hx[(tot >> 12) & 0xFu];
    h[1] = (uint8_t)hx[(tot >> 8) & 0xFu];
    h[2] = (uint8_t)hx[(tot >> 4) & 0xFu];
    h[3] = (uint8_t)hx[tot & 0xFu];
    if (pbuf_add(b, h, 4u) != 0) return -1;
    return pbuf_add(b, data, len);
}

static int pkt_append_flush(pbuf_t *b) {
    return pbuf_add(b, "0000", 4u);
}

typedef struct {
    void *ctx;
    int (*read_exact)(void *ctx, uint8_t *buf, size_t len);
} pkt_reader_t;

/* Returns: >0 payload bytes, 0 for flush-pkt ("0000"), -2 for EOF, -1 error */
static int pkt_read_next(pkt_reader_t *r, uint8_t **out, size_t *len_out) {
    uint8_t h[4];
    int rc = r->read_exact(r->ctx, h, 4u);
    if (rc == -2) return -2;
    if (rc != 0) return -1;
    int tot = hex4_val(h);
    if (tot == 0) { *out = NULL; *len_out = 0; return 0; }
    if (tot == 1 || tot == 2) { *out = NULL; *len_out = 0; return 0; } /* delim/resp-end */
    if (tot < 4 || tot > 65520) return -1;
    size_t plen = (size_t)(tot - 4);
    uint8_t *buf = (uint8_t *)malloc(plen + 1u);
    if (!buf) return -1;
    if (plen > 0 && r->read_exact(r->ctx, buf, plen) != 0) {
        free(buf);
        return -1;
    }
    buf[plen] = '\0';
    *out = buf;
    *len_out = plen;
    return (int)plen;
}

static void add_remote_ref(yam_git_remote_ref_t **refs, size_t *n, size_t *cap,
                           const char *name, const yam_oid_t *oid) {
    if (*n == *cap) {
        size_t nc = *cap ? (*cap * 2u) : 16u;
        yam_git_remote_ref_t *nr = (yam_git_remote_ref_t *)realloc(
            *refs, nc * sizeof(yam_git_remote_ref_t));
        if (!nr) return;
        *refs = nr;
        *cap = nc;
    }
    size_t nl = strlen(name);
    if (nl >= sizeof((*refs)[0].name)) nl = sizeof((*refs)[0].name) - 1u;
    memcpy((*refs)[*n].name, name, nl);
    (*refs)[*n].name[nl] = '\0';
    (*refs)[*n].oid = *oid;
    (*n)++;
}

static void parse_caps_for_symref(const char *caps, size_t cap_len,
                                  char *head_symref, size_t sym_cap) {
    if (!head_symref || sym_cap == 0) return;
    size_t i = 0;
    while (i < cap_len) {
        while (i < cap_len && (caps[i] == ' ' || caps[i] == '\n')) i++;
        size_t s = i;
        while (i < cap_len && caps[i] != ' ' && caps[i] != '\n') i++;
        if (i - s > 12u && memcmp(caps + s, "symref=HEAD:", 12u) == 0) {
            copy_str_lim(head_symref, sym_cap, caps + s + 12u, (i - s) - 12u);
        }
    }
}

static int parse_ref_advertisement(pkt_reader_t *r,
                                   yam_git_remote_ref_t **refs_out, size_t *n_out,
                                   char *head_symref, size_t sym_cap,
                                   int *has_sideband_out) {
    yam_git_remote_ref_t *refs = NULL;
    size_t n = 0, cap = 0;
    int first = 1;
    int saw_service_hdr = 0;
    if (has_sideband_out) *has_sideband_out = 0;
    if (head_symref && sym_cap > 0) head_symref[0] = '\0';

    for (;;) {
        uint8_t *line = NULL;
        size_t llen = 0;
        int rc = pkt_read_next(r, &line, &llen);
        if (rc == 0) {
            /* Smart HTTP puts a flush-pkt right after "# service=..." before refs. */
            if (saw_service_hdr && n == 0) { saw_service_hdr = 0; continue; }
            break; /* end of ref advertisement */
        }
        if (rc < 0) { free(refs); return -1; }
        /* Skip smart HTTP service comment line ("# service=git-upload-pack\n") */
        if (llen > 0 && line[0] == '#') {
            saw_service_hdr = 1;
            free(line);
            continue;
        }
        if (llen > 41u && line[40] == ' ') {
            yam_oid_t oid;
            if (yam_oid_from_hex((const char *)line, &oid) == 0) {
                /* Split refname and optional NUL-separated capabilities */
                size_t name_end = 41u;
                while (name_end < llen && line[name_end] != '\0' &&
                       line[name_end] != '\n' && line[name_end] != '\r') {
                    name_end++;
                }
                char rname[160];
                copy_str_lim(rname, sizeof(rname), (const char *)(line + 41u),
                             name_end - 41u);
                if (first && name_end < llen && line[name_end] == '\0') {
                    const char *caps = (const char *)(line + name_end + 1u);
                    size_t clen = llen - (name_end + 1u);
                    parse_caps_for_symref(caps, clen, head_symref, sym_cap);
                    if (has_sideband_out) {
                        for (size_t k = 0; k + 14u <= clen; k++) {
                            if (memcmp(caps + k, "side-band-64k", 13u) == 0) {
                                *has_sideband_out = 1;
                            }
                        }
                    }
                    first = 0;
                }
                /* Special empty-repo marker "capabilities^{}" */
                if (strcmp(rname, "capabilities^{}") != 0) {
                    add_remote_ref(&refs, &n, &cap, rname, &oid);
                }
            }
        }
        free(line);
    }
    *refs_out = refs;
    *n_out = n;
    return 0;
}

static size_t fmt_deepen_line(int depth, char out[32]) {
    memcpy(out, "deepen ", 7u);
    char rev[16];
    size_t rn = 0;
    unsigned int v = (unsigned int)depth;
    do {
        rev[rn++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v > 0u && rn < sizeof(rev));
    size_t p = 7u;
    while (rn > 0u) out[p++] = rev[--rn];
    out[p++] = '\n';
    return p;
}

static int read_pack_with_sideband(pkt_reader_t *r, int use_sideband,
                                   pbuf_t *pack_out, yam_git_ctx_t *ctx) {
    int saw_shallow = 0;
    for (;;) {
        uint8_t *line = NULL;
        size_t llen = 0;
        int rc = pkt_read_next(r, &line, &llen);
        if (rc == 0) {
            if (saw_shallow && pack_out->len == 0) { saw_shallow = 0; continue; }
            break;
        }
        if (rc == -2) break;
        if (rc < 0) return -1;
        if (llen == 0) { free(line); continue; }

        if ((llen >= 8u && memcmp(line, "shallow ", 8u) == 0) ||
            (llen >= 10u && memcmp(line, "unshallow ", 10u) == 0)) {
            saw_shallow = 1;
            free(line);
            continue;
        }
        if (llen >= 3u && memcmp(line, "NAK", 3u) == 0) {
            free(line);
            continue;
        }
        if (llen >= 3u && memcmp(line, "ACK", 3u) == 0) {
            free(line);
            continue;
        }
        if (use_sideband) {
            uint8_t band = line[0];
            if (band == 1u) {
                if (pbuf_add(pack_out, line + 1u, llen - 1u) != 0) {
                    free(line);
                    return -1;
                }
            } else if (band == 2u) {
                /* remote progress ignored cleanly */
            } else if (band == 3u) {
                yam_git_set_err(ctx, (const char *)(line + 1u));
                free(line);
                return -1;
            }
        }
        free(line);
    }
    return 0;
}

/* ============================================================================
 * SSH Transport Adapter
 * ============================================================================ */
typedef struct {
    yam_ssh_client_t *cli;
} ssh_pr_ctx_t;

static int ssh_read_exact_cb(void *ctx, uint8_t *buf, size_t len) {
    ssh_pr_ctx_t *sc = (ssh_pr_ctx_t *)ctx;
    size_t got = 0;
    while (got < len) {
        int is_err = 0;
        int n = yam_ssh_channel_read(sc->cli, buf + got, len - got, &is_err);
        if (n < 0) return -1;
        if (n == 0) return (got == 0) ? -2 : -1;
        if (is_err) continue;
        got += (size_t)n;
    }
    return 0;
}

static void ssh_sanitize_repo_path(const char *in, char *out, size_t cap) {
    size_t p = 0;
    out[p++] = '\'';
    for (size_t i = 0; in[i] && p + 2u < cap; i++) {
        if (in[i] == '\'' || in[i] == ';' || in[i] == '|' || in[i] == '&' ||
            in[i] == '`' || in[i] == '$' || in[i] == '\n' || in[i] == '\r') {
            continue;
        }
        out[p++] = in[i];
    }
    out[p++] = '\'';
    out[p] = '\0';
}

/* ============================================================================
 * HTTPS / HTTP Smart Transport Adapter (TLS 1.3 via mbedTLS, fail-closed CA)
 * ============================================================================ */
static int git_mbed_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
#ifdef YAM_HOST_TEST
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n <= 0) { close(fd); return -1; }
        got += (size_t)n;
    }
    close(fd);
    return 0;
#else
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)"/dev/urandom", 0);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        int64_t n = read(fd, out + got, len - got);
        if (n <= 0) { close(fd); return -1; }
        got += (size_t)n;
    }
    close(fd);
    return 0;
#endif
}

static int http_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
#ifdef YAM_HOST_TEST
    ssize_t n = send(fd, buf, len, 0);
#else
    int64_t n = write(fd, buf, len);
#endif
    if (n < 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return (int)n;
}

static int http_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
#ifdef YAM_HOST_TEST
    ssize_t n = recv(fd, buf, len, 0);
#else
    int64_t n = read(fd, buf, len);
#endif
    if (n < 0) return MBEDTLS_ERR_SSL_WANT_READ;
    if (n == 0) return 0;
    return (int)n;
}

static int http_tcp_open(const char *host, uint16_t port) {
#ifdef YAM_HOST_TEST
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);
    return fd;
#else
    return (int)yam_pal_tcp_connect_fd(host, (int64_t)port);
#endif
}

static const char GIT_B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t git_b64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    size_t pos = 0, i = 0;
    while (i < len && pos + 4u < cap) {
        size_t rem = len - i;
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0u;
        uint32_t c = (i < len) ? in[i++] : 0u;
        if (rem > 3u) rem = 3u;
        uint32_t v = (a << 16) | (b << 8) | c;
        out[pos++] = GIT_B64[(v >> 18) & 63u];
        out[pos++] = GIT_B64[(v >> 12) & 63u];
        out[pos++] = (rem == 1u) ? '=' : GIT_B64[(v >> 6) & 63u];
        out[pos++] = (rem < 3u) ? '=' : GIT_B64[v & 63u];
    }
    if (pos < cap) out[pos] = '\0';
    return pos;
}

static int http_decode_chunked(const uint8_t *src, size_t len, pbuf_t *out) {
    size_t pos = 0;
    while (pos < len) {
        size_t le = pos;
        while (le + 1u < len && !(src[le] == '\r' && src[le + 1u] == '\n')) le++;
        if (le + 1u >= len) break;
        size_t chunk = 0;
        for (size_t i = pos; i < le; i++) {
            uint8_t c = src[i];
            if (c == ';') break;
            int d = (c >= '0' && c <= '9') ? (c - '0') :
                    (c >= 'a' && c <= 'f') ? (c - 'a' + 10) :
                    (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
            if (d < 0) return -1;
            chunk = (chunk << 4) | (size_t)d;
        }
        pos = le + 2u;
        if (chunk == 0) return 0;
        if (pos + chunk > len) return -1;
        if (pbuf_add(out, src + pos, chunk) != 0) return -1;
        pos += chunk;
        if (pos + 2u <= len && src[pos] == '\r' && src[pos + 1u] == '\n') pos += 2u;
    }
    return 0;
}

static int ci_contains(const char *hay, size_t hlen, const char *needle) {
    size_t nl = strlen(needle);
    if (nl > hlen) return 0;
    for (size_t i = 0; i + nl <= hlen; i++) {
        int match = 1;
        for (size_t j = 0; j < nl; j++) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
            if (a != b) { match = 0; break; }
        }
        if (match) return 1;
    }
    return 0;
}

static int http_request(const yam_git_remote_url_t *u, const char *method,
                        const char *req_path, const char *content_type,
                        const uint8_t *body, size_t body_len,
                        const char *ca_path, int *status_out,
                        pbuf_t *resp_body, yam_git_ctx_t *ctx) {
    int use_tls = (u->transport == YAM_GIT_TRANS_HTTPS);
    int fd = http_tcp_open(u->host, u->port);
    if (fd < 0) {
        yam_git_set_err(ctx, "HTTP TCP connect failed");
        return -1;
    }

    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    if (use_tls) {
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&ca);
        mbedtls_entropy_init(&ent);
        mbedtls_ctr_drbg_init(&drbg);

        const char *cp = (ca_path && ca_path[0]) ? ca_path : YAM_DEFAULT_CA_PATH;
        uint8_t *ca_buf = NULL;
        size_t ca_len = 0;
        if (yam_fs_read_file(cp, &ca_buf, &ca_len) != 0 || ca_len == 0) {
            yam_git_set_err(ctx, "TLS CA bundle unreadable (fail-closed)");
            if (ca_buf) free(ca_buf);
            close(fd);
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
            return -1;
        }
        int prc = mbedtls_x509_crt_parse(&ca, ca_buf, ca_len + 1u);
        free(ca_buf);
        if (prc < 0 || ca.raw.len == 0) {
            yam_git_set_err(ctx, "TLS CA bundle parse failed (fail-closed)");
            close(fd);
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
            return -1;
        }
        if (mbedtls_ctr_drbg_seed(&drbg, git_mbed_rng, NULL,
                                  (const unsigned char *)"yamgit", 6u) != 0 ||
            mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
            close(fd);
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
            return -1;
        }
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
        mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        if (mbedtls_ssl_setup(&ssl, &conf) != 0 ||
            mbedtls_ssl_set_hostname(&ssl, u->host) != 0) {
            close(fd);
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
            return -1;
        }
        mbedtls_ssl_set_bio(&ssl, &fd, http_bio_send, http_bio_recv, NULL);
        int hrc;
        while ((hrc = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (hrc != MBEDTLS_ERR_SSL_WANT_READ && hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                yam_git_set_err(ctx, "TLS handshake / certificate verification failed");
                close(fd);
                mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
                mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
                return -1;
            }
        }
    }

    yam_strbuf_t hdr = {0};
    (void)yam_sb_append_str(&hdr, method);
    (void)yam_sb_append_str(&hdr, " ");
    (void)yam_sb_append_str(&hdr, req_path);
    (void)yam_sb_append_str(&hdr, " HTTP/1.1\r\nHost: ");
    (void)yam_sb_append_str(&hdr, u->host);
    (void)yam_sb_append_str(&hdr, "\r\nUser-Agent: git/yamgit-1.1\r\nAccept: */*\r\nConnection: close\r\n");

    const char *tok = yam_fs_getenv("YAMGIT_TOKEN");
    if (u->user[0] || u->pass[0] || (tok && tok[0])) {
        char up[420];
        up[0] = '\0';
        size_t p = 0;
        const char *us = u->user[0] ? u->user : "x-access-token";
        const char *pw = u->pass[0] ? u->pass : (tok ? tok : "");
        size_t ul = strlen(us), pl = strlen(pw);
        if (ul + 1u + pl < sizeof(up)) {
            memcpy(up + p, us, ul); p += ul;
            up[p++] = ':';
            memcpy(up + p, pw, pl); p += pl;
            up[p] = '\0';
            char b64[600];
            git_b64_encode((const uint8_t *)up, p, b64, sizeof(b64));
            (void)yam_sb_append_str(&hdr, "Authorization: Basic ");
            (void)yam_sb_append_str(&hdr, b64);
            (void)yam_sb_append_str(&hdr, "\r\n");
        }
    }

    if (content_type && content_type[0]) {
        (void)yam_sb_append_str(&hdr, "Content-Type: ");
        (void)yam_sb_append_str(&hdr, content_type);
        (void)yam_sb_append_str(&hdr, "\r\n");
    }
    if (body && body_len > 0) {
        char cl[32];
        size_t v = body_len;
        char rev[24];
        int ri = 0;
        while (v > 0) { rev[ri++] = (char)('0' + (v % 10u)); v /= 10u; }
        size_t ci = 0;
        while (ri > 0) cl[ci++] = rev[--ri];
        cl[ci] = '\0';
        (void)yam_sb_append_str(&hdr, "Content-Length: ");
        (void)yam_sb_append_str(&hdr, cl);
        (void)yam_sb_append_str(&hdr, "\r\n");
    }
    (void)yam_sb_append_str(&hdr, "\r\n");

    int rc = 0;
    size_t sent = 0;
    while (sent < hdr.len) {
        int n = use_tls ? mbedtls_ssl_write(&ssl, (const unsigned char *)hdr.data + sent, hdr.len - sent)
                        : (int)write(fd, hdr.data + sent, hdr.len - sent);
        if (n < 0) {
            if (use_tls && (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)) continue;
            rc = -1; break;
        }
        sent += (size_t)n;
    }
    yam_sb_free(&hdr);

    sent = 0;
    while (rc == 0 && body && sent < body_len) {
        int n = use_tls ? mbedtls_ssl_write(&ssl, body + sent, body_len - sent)
                        : (int)write(fd, body + sent, body_len - sent);
        if (n < 0) {
            if (use_tls && (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)) continue;
            rc = -1; break;
        }
        sent += (size_t)n;
    }

    pbuf_t raw = {0};
    if (rc == 0) {
        uint8_t tmp[8192];
        for (;;) {
            int n = use_tls ? mbedtls_ssl_read(&ssl, tmp, sizeof(tmp))
                            : (int)read(fd, tmp, sizeof(tmp));
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (n <= 0) break;
            if (pbuf_add(&raw, tmp, (size_t)n) != 0) { rc = -1; break; }
        }
    }

    if (use_tls) {
        mbedtls_ssl_close_notify(&ssl);
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        mbedtls_x509_crt_free(&ca);
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&ent);
    }
    close(fd);

    if (rc != 0 || raw.len < 12u) {
        pbuf_free(&raw);
        yam_git_set_err(ctx, "HTTP response truncated");
        return -1;
    }

    /* Locate end of headers (\r\n\r\n) */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3u < raw.len; i++) {
        if (raw.data[i] == '\r' && raw.data[i + 1] == '\n' &&
            raw.data[i + 2] == '\r' && raw.data[i + 3] == '\n') {
            hdr_end = i + 4u;
            break;
        }
    }
    if (hdr_end == 0) {
        pbuf_free(&raw);
        yam_git_set_err(ctx, "malformed HTTP response headers");
        return -1;
    }

    int status = 0;
    const char *sp = (const char *)raw.data;
    while (sp < (const char *)raw.data + hdr_end && *sp != ' ') sp++;
    while (sp < (const char *)raw.data + hdr_end && *sp == ' ') sp++;
    for (int i = 0; i < 3 && sp[i] >= '0' && sp[i] <= '9'; i++) {
        status = status * 10 + (sp[i] - '0');
    }
    if (status_out) *status_out = status;

    int is_chunked = ci_contains((const char *)raw.data, hdr_end, "transfer-encoding: chunked");
    const uint8_t *bstart = raw.data + hdr_end;
    size_t blen = raw.len - hdr_end;
    if (is_chunked) {
        rc = http_decode_chunked(bstart, blen, resp_body);
    } else {
        rc = pbuf_add(resp_body, bstart, blen);
    }
    pbuf_free(&raw);
    return rc;
}

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} mem_pr_ctx_t;

static int mem_read_exact_cb(void *ctx, uint8_t *buf, size_t len) {
    mem_pr_ctx_t *mc = (mem_pr_ctx_t *)ctx;
    if (mc->pos >= mc->len) return -2;
    if (len > mc->len - mc->pos) return -1;
    memcpy(buf, mc->data + mc->pos, len);
    mc->pos += len;
    return 0;
}

/* ============================================================================
 * Public Smart Fetch & Push API
 * ============================================================================ */
int yam_git_remote_fetch_pack(const char *gitdir, const char *url,
                              const yam_oid_t *haves, size_t n_haves,
                              yam_git_remote_ref_t **refs_out, size_t *n_refs_out,
                              char *head_symref_out, size_t sym_cap,
                              yam_git_ctx_t *ctx) {
    yam_git_remote_url_t u;
    if (yam_git_parse_url(url, &u) != 0) {
        yam_git_set_err(ctx, "invalid remote URL");
        return -1;
    }

    yam_git_remote_ref_t *refs = NULL;
    size_t n_refs = 0;
    int has_sb = 0;
    pbuf_t pack = {0};

    if (u.transport == YAM_GIT_TRANS_SSH) {
        yam_ssh_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.host = u.host;
        opts.port = u.port;
        opts.user = u.user;
        opts.key_path = ctx->key_path;
        opts.known_hosts_path = ctx->known_hosts_path;
        opts.hk_policy = (ctx->hk_policy == 1) ? YAM_SSH_HK_ACCEPT_NEW :
                         (ctx->hk_policy == 2) ? YAM_SSH_HK_INSECURE : YAM_SSH_HK_STRICT;

        yam_ssh_client_t ssh;
        if (yam_ssh_connect(&ssh, &opts) != YAM_SSH_OK) {
            yam_git_set_err(ctx, ssh.err[0] ? ssh.err : "SSH connect failed");
            return -1;
        }
        char qpath[600], cmd[640];
        ssh_sanitize_repo_path(u.path, qpath, sizeof(qpath));
        size_t ql = strlen(qpath);
        memcpy(cmd, "git-upload-pack ", 16u);
        memcpy(cmd + 16u, qpath, ql + 1u);
        if (yam_ssh_channel_open_exec(&ssh, cmd) != YAM_SSH_OK) {
            yam_git_set_err(ctx, "SSH exec git-upload-pack failed");
            yam_ssh_close(&ssh);
            return -1;
        }

        ssh_pr_ctx_t sc = { &ssh };
        pkt_reader_t pr = { &sc, ssh_read_exact_cb };
        if (parse_ref_advertisement(&pr, &refs, &n_refs, head_symref_out, sym_cap, &has_sb) != 0) {
            yam_git_set_err(ctx, "failed parsing remote ref advertisement");
            yam_ssh_close(&ssh);
            return -1;
        }

        /* Collect unique wanted OIDs not already present locally */
        pbuf_t req = {0};
        int wants = 0;
        for (size_t i = 0; i < n_refs; i++) {
            if (yam_oid_is_zero(&refs[i].oid)) continue;
            if (yam_git_odb_exists(gitdir, &refs[i].oid)) continue;
            int dup = 0;
            for (size_t j = 0; j < i; j++) {
                if (yam_oid_cmp(&refs[j].oid, &refs[i].oid) == 0) { dup = 1; break; }
            }
            if (dup) continue;
            char hex[41];
            yam_oid_to_hex(&refs[i].oid, hex);
            char line[160];
            if (wants == 0) {
                const char *caps = has_sb ? " side-band-64k ofs-delta agent=yamgit/1.1\n"
                                          : " ofs-delta agent=yamgit/1.1\n";
                memcpy(line, "want ", 5u);
                memcpy(line + 5u, hex, 40u);
                size_t cl = strlen(caps);
                memcpy(line + 45u, caps, cl);
                (void)pkt_append(&req, line, 45u + cl);
            } else {
                memcpy(line, "want ", 5u);
                memcpy(line + 5u, hex, 40u);
                line[45u] = '\n';
                (void)pkt_append(&req, line, 46u);
            }
            wants++;
        }
        if (wants == 0) {
            (void)pkt_append_flush(&req);
            (void)yam_ssh_channel_write(&ssh, req.data, req.len);
            pbuf_free(&req);
            yam_ssh_close(&ssh);
            *refs_out = refs;
            *n_refs_out = n_refs;
            return 0;
        }
        if (ctx->depth > 0) {
            char dline[32];
            size_t dn = fmt_deepen_line(ctx->depth, dline);
            (void)pkt_append(&req, dline, dn);
        }
        (void)pkt_append_flush(&req);
        for (size_t i = 0; i < n_haves; i++) {
            char hex[41];
            yam_oid_to_hex(&haves[i], hex);
            char line[64];
            memcpy(line, "have ", 5u);
            memcpy(line + 5u, hex, 40u);
            line[45u] = '\n';
            (void)pkt_append(&req, line, 46u);
        }
        (void)pkt_append(&req, "done\n", 5u);
        if (yam_ssh_channel_write(&ssh, req.data, req.len) != YAM_SSH_OK) {
            pbuf_free(&req);
            free(refs);
            yam_ssh_close(&ssh);
            yam_git_set_err(ctx, "failed sending upload-pack request");
            return -1;
        }
        pbuf_free(&req);

        int prc = read_pack_with_sideband(&pr, has_sb, &pack, ctx);
        yam_ssh_close(&ssh);
        if (prc != 0) {
            pbuf_free(&pack);
            free(refs);
            return -1;
        }
    } else if (u.transport == YAM_GIT_TRANS_HTTPS || u.transport == YAM_GIT_TRANS_HTTP) {
        char path_info[640], path_post[640];
        size_t pl = strlen(u.path);
        while (pl > 1u && u.path[pl - 1u] == '/') pl--;
        memcpy(path_info, u.path, pl);
        memcpy(path_info + pl, "/info/refs?service=git-upload-pack", 35u);
        memcpy(path_post, u.path, pl);
        memcpy(path_post + pl, "/git-upload-pack", 17u);

        int status = 0;
        pbuf_t disc = {0};
        if (http_request(&u, "GET", path_info, NULL, NULL, 0u,
                         ctx->ca_path, &status, &disc, ctx) != 0) {
            pbuf_free(&disc);
            return -1;
        }
        if (status != 200) {
            pbuf_free(&disc);
            yam_git_set_err(ctx, "remote HTTP discovery returned non-200");
            return -1;
        }
        mem_pr_ctx_t mc = { disc.data, disc.len, 0u };
        pkt_reader_t pr = { &mc, mem_read_exact_cb };
        if (parse_ref_advertisement(&pr, &refs, &n_refs, head_symref_out, sym_cap, &has_sb) != 0) {
            pbuf_free(&disc);
            yam_git_set_err(ctx, "failed parsing HTTP ref advertisement");
            return -1;
        }
        pbuf_free(&disc);

        pbuf_t req = {0};
        int wants = 0;
        for (size_t i = 0; i < n_refs; i++) {
            if (yam_oid_is_zero(&refs[i].oid) || yam_git_odb_exists(gitdir, &refs[i].oid)) continue;
            int dup = 0;
            for (size_t j = 0; j < i; j++) {
                if (yam_oid_cmp(&refs[j].oid, &refs[i].oid) == 0) { dup = 1; break; }
            }
            if (dup) continue;
            char hex[41];
            yam_oid_to_hex(&refs[i].oid, hex);
            char line[160];
            if (wants == 0) {
                const char *caps = has_sb ? " side-band-64k ofs-delta agent=yamgit/1.1\n"
                                          : " ofs-delta agent=yamgit/1.1\n";
                memcpy(line, "want ", 5u);
                memcpy(line + 5u, hex, 40u);
                size_t cl = strlen(caps);
                memcpy(line + 45u, caps, cl);
                (void)pkt_append(&req, line, 45u + cl);
            } else {
                memcpy(line, "want ", 5u);
                memcpy(line + 5u, hex, 40u);
                line[45u] = '\n';
                (void)pkt_append(&req, line, 46u);
            }
            wants++;
        }
        if (wants == 0) {
            pbuf_free(&req);
            *refs_out = refs;
            *n_refs_out = n_refs;
            return 0;
        }
        if (ctx->depth > 0) {
            char dline[32];
            size_t dn = fmt_deepen_line(ctx->depth, dline);
            (void)pkt_append(&req, dline, dn);
        }
        (void)pkt_append_flush(&req);
        for (size_t i = 0; i < n_haves; i++) {
            char hex[41];
            yam_oid_to_hex(&haves[i], hex);
            char line[64];
            memcpy(line, "have ", 5u);
            memcpy(line + 5u, hex, 40u);
            line[45u] = '\n';
            (void)pkt_append(&req, line, 46u);
        }
        (void)pkt_append(&req, "done\n", 5u);

        pbuf_t resp = {0};
        if (http_request(&u, "POST", path_post, "application/x-git-upload-pack-request",
                         req.data, req.len, ctx->ca_path, &status, &resp, ctx) != 0 || status != 200) {
            pbuf_free(&req);
            pbuf_free(&resp);
            free(refs);
            if (!ctx->err[0]) yam_git_set_err(ctx, "HTTP upload-pack POST failed");
            return -1;
        }
        pbuf_free(&req);

        mem_pr_ctx_t rc2 = { resp.data, resp.len, 0u };
        pkt_reader_t pr2 = { &rc2, mem_read_exact_cb };
        int prc = read_pack_with_sideband(&pr2, has_sb, &pack, ctx);
        pbuf_free(&resp);
        if (prc != 0) {
            pbuf_free(&pack);
            free(refs);
            return -1;
        }
    } else {
        yam_git_set_err(ctx, "unsupported remote transport");
        return -1;
    }

    if (pack.len > 0) {
        size_t nobj = 0;
        if (yam_git_unpack_packfile(gitdir, pack.data, pack.len, &nobj,
                                    ctx->err, sizeof(ctx->err)) != 0) {
            pbuf_free(&pack);
            free(refs);
            return -1;
        }
    }
    pbuf_free(&pack);
    *refs_out = refs;
    *n_refs_out = n_refs;
    return 0;
}

static int parse_report_status(pkt_reader_t *r, const char *refname, yam_git_ctx_t *ctx) {
    int unpack_ok = 0;
    int ref_ok = 0;
    for (;;) {
        uint8_t *line = NULL;
        size_t llen = 0;
        int rc = pkt_read_next(r, &line, &llen);
        if (rc == 0 || rc == -2) break;
        if (rc < 0) return -1;
        if (llen >= 9u && memcmp(line, "unpack ok", 9u) == 0) unpack_ok = 1;
        if (llen >= 3u && memcmp(line, "ok ", 3u) == 0) {
            size_t end = llen;
            while (end > 3u && (line[end - 1] == '\n' || line[end - 1] == '\r')) end--;
            if (end - 3u == strlen(refname) && memcmp(line + 3u, refname, end - 3u) == 0) {
                ref_ok = 1;
            }
        }
        if (llen >= 3u && memcmp(line, "ng ", 3u) == 0) {
            yam_git_set_err(ctx, (const char *)line);
            free(line);
            return -1;
        }
        free(line);
    }
    if (!unpack_ok || !ref_ok) {
        yam_git_set_err(ctx, "remote did not confirm push (report-status failed)");
        return -1;
    }
    return 0;
}

int yam_git_remote_push_ref(const char *gitdir, const char *url,
                            const char *refname, const yam_oid_t *new_oid,
                            yam_git_ctx_t *ctx) {
    yam_git_remote_url_t u;
    if (yam_git_parse_url(url, &u) != 0) {
        yam_git_set_err(ctx, "invalid remote URL");
        return -1;
    }

    yam_oid_t zero;
    memset(&zero, 0, sizeof(zero));

    if (u.transport == YAM_GIT_TRANS_SSH) {
        yam_ssh_opts_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.host = u.host;
        opts.port = u.port;
        opts.user = u.user;
        opts.key_path = ctx->key_path;
        opts.known_hosts_path = ctx->known_hosts_path;
        opts.hk_policy = (ctx->hk_policy == 1) ? YAM_SSH_HK_ACCEPT_NEW :
                         (ctx->hk_policy == 2) ? YAM_SSH_HK_INSECURE : YAM_SSH_HK_STRICT;

        yam_ssh_client_t ssh;
        if (yam_ssh_connect(&ssh, &opts) != YAM_SSH_OK) {
            yam_git_set_err(ctx, ssh.err[0] ? ssh.err : "SSH connect failed");
            return -1;
        }
        char qpath[600], cmd[640];
        ssh_sanitize_repo_path(u.path, qpath, sizeof(qpath));
        size_t ql = strlen(qpath);
        memcpy(cmd, "git-receive-pack ", 17u);
        memcpy(cmd + 17u, qpath, ql + 1u);
        if (yam_ssh_channel_open_exec(&ssh, cmd) != YAM_SSH_OK) {
            yam_git_set_err(ctx, "SSH exec git-receive-pack failed");
            yam_ssh_close(&ssh);
            return -1;
        }

        ssh_pr_ctx_t sc = { &ssh };
        pkt_reader_t pr = { &sc, ssh_read_exact_cb };
        yam_git_remote_ref_t *refs = NULL;
        size_t n_refs = 0;
        char sym[160];
        int has_sb = 0;
        if (parse_ref_advertisement(&pr, &refs, &n_refs, sym, sizeof(sym), &has_sb) != 0) {
            yam_git_set_err(ctx, "failed reading receive-pack refs");
            yam_ssh_close(&ssh);
            return -1;
        }

        yam_oid_t old_oid = zero;
        yam_oid_t *haves = n_refs ? (yam_oid_t *)malloc(n_refs * sizeof(yam_oid_t)) : NULL;
        size_t nh = 0;
        for (size_t i = 0; i < n_refs; i++) {
            if (strcmp(refs[i].name, refname) == 0) old_oid = refs[i].oid;
            if (haves && yam_git_odb_exists(gitdir, &refs[i].oid)) {
                haves[nh++] = refs[i].oid;
            }
        }
        free(refs);

        uint8_t *pack = NULL;
        size_t pack_len = 0;
        if (yam_git_build_packfile(gitdir, new_oid, 1u, haves, nh,
                                   &pack, &pack_len, ctx->err, sizeof(ctx->err)) != 0) {
            if (haves) free(haves);
            yam_ssh_close(&ssh);
            return -1;
        }
        if (haves) free(haves);

        char ohex[41], nhex[41];
        yam_oid_to_hex(&old_oid, ohex);
        yam_oid_to_hex(new_oid, nhex);
        pbuf_t req = {0};
        char line[320];
        size_t pos = 0;
        memcpy(line + pos, ohex, 40u); pos += 40u;
        line[pos++] = ' ';
        memcpy(line + pos, nhex, 40u); pos += 40u;
        line[pos++] = ' ';
        size_t rl = strlen(refname);
        memcpy(line + pos, refname, rl); pos += rl;
        line[pos++] = '\0';
        static const char rcaps[] = " report-status agent=yamgit/1.1\n";
        memcpy(line + pos, rcaps, sizeof(rcaps) - 1u);
        pos += sizeof(rcaps) - 1u;
        (void)pkt_append(&req, line, pos);
        (void)pkt_append_flush(&req);

        int rc = yam_ssh_channel_write(&ssh, req.data, req.len);
        pbuf_free(&req);
        if (rc == YAM_SSH_OK) rc = yam_ssh_channel_write(&ssh, pack, pack_len);
        free(pack);
        if (rc == YAM_SSH_OK) rc = yam_ssh_channel_send_eof(&ssh);
        if (rc != YAM_SSH_OK) {
            yam_git_set_err(ctx, "failed uploading packfile over SSH");
            yam_ssh_close(&ssh);
            return -1;
        }

        int s_rc = parse_report_status(&pr, refname, ctx);
        (void)yam_ssh_channel_wait_close(&ssh);
        yam_ssh_close(&ssh);
        return s_rc;
    }

    if (u.transport == YAM_GIT_TRANS_HTTPS || u.transport == YAM_GIT_TRANS_HTTP) {
        char path_info[640], path_post[640];
        size_t pl = strlen(u.path);
        while (pl > 1u && u.path[pl - 1u] == '/') pl--;
        memcpy(path_info, u.path, pl);
        memcpy(path_info + pl, "/info/refs?service=git-receive-pack", 36u);
        memcpy(path_post, u.path, pl);
        memcpy(path_post + pl, "/git-receive-pack", 18u);

        int status = 0;
        pbuf_t disc = {0};
        if (http_request(&u, "GET", path_info, NULL, NULL, 0u,
                         ctx->ca_path, &status, &disc, ctx) != 0 || status != 200) {
            pbuf_free(&disc);
            if (!ctx->err[0]) yam_git_set_err(ctx, "HTTP receive-pack discovery failed");
            return -1;
        }
        mem_pr_ctx_t mc = { disc.data, disc.len, 0u };
        pkt_reader_t pr = { &mc, mem_read_exact_cb };
        yam_git_remote_ref_t *refs = NULL;
        size_t n_refs = 0;
        char sym[160];
        int has_sb = 0;
        if (parse_ref_advertisement(&pr, &refs, &n_refs, sym, sizeof(sym), &has_sb) != 0) {
            pbuf_free(&disc);
            yam_git_set_err(ctx, "failed parsing HTTP receive-pack refs");
            return -1;
        }
        pbuf_free(&disc);

        yam_oid_t old_oid = zero;
        yam_oid_t *haves = n_refs ? (yam_oid_t *)malloc(n_refs * sizeof(yam_oid_t)) : NULL;
        size_t nh = 0;
        for (size_t i = 0; i < n_refs; i++) {
            if (strcmp(refs[i].name, refname) == 0) old_oid = refs[i].oid;
            if (haves && yam_git_odb_exists(gitdir, &refs[i].oid)) {
                haves[nh++] = refs[i].oid;
            }
        }
        free(refs);

        uint8_t *pack = NULL;
        size_t pack_len = 0;
        if (yam_git_build_packfile(gitdir, new_oid, 1u, haves, nh,
                                   &pack, &pack_len, ctx->err, sizeof(ctx->err)) != 0) {
            if (haves) free(haves);
            return -1;
        }
        if (haves) free(haves);

        char ohex[41], nhex[41];
        yam_oid_to_hex(&old_oid, ohex);
        yam_oid_to_hex(new_oid, nhex);
        pbuf_t req = {0};
        char line[320];
        size_t pos = 0;
        memcpy(line + pos, ohex, 40u); pos += 40u;
        line[pos++] = ' ';
        memcpy(line + pos, nhex, 40u); pos += 40u;
        line[pos++] = ' ';
        size_t rl = strlen(refname);
        memcpy(line + pos, refname, rl); pos += rl;
        line[pos++] = '\0';
        static const char rcaps[] = " report-status agent=yamgit/1.1\n";
        memcpy(line + pos, rcaps, sizeof(rcaps) - 1u);
        pos += sizeof(rcaps) - 1u;
        (void)pkt_append(&req, line, pos);
        (void)pkt_append_flush(&req);
        (void)pbuf_add(&req, pack, pack_len);
        free(pack);

        pbuf_t resp = {0};
        int hrc = http_request(&u, "POST", path_post, "application/x-git-receive-pack-request",
                               req.data, req.len, ctx->ca_path, &status, &resp, ctx);
        pbuf_free(&req);
        if (hrc != 0 || status != 200) {
            pbuf_free(&resp);
            if (!ctx->err[0]) yam_git_set_err(ctx, "HTTP receive-pack POST failed");
            return -1;
        }
        mem_pr_ctx_t rc2 = { resp.data, resp.len, 0u };
        pkt_reader_t pr2 = { &rc2, mem_read_exact_cb };
        int s_rc = parse_report_status(&pr2, refname, ctx);
        pbuf_free(&resp);
        return s_rc;
    }

    yam_git_set_err(ctx, "unsupported push transport");
    return -1;
}
