/* ============================================================================
 * Native YamCurl — HTTP/1.1 + TLS 1.3 Client (zero curl/glibc/Linux compat)
 * Features: -X, -H, -d/--data-binary (@file), -u, -o, -I, -i, -L, -f, -k,
 *           --cacert, -s, chunked decoding, RFC 1952 gzip decompression.
 * ============================================================================ */
#include "yam_curl.h"
#include "../yamgit/yam_git.h"
#include "../yamgit/yam_zlib.h"
#include "../yamarchive/yam_tar_gz.h"

#ifdef YAM_HOST_TEST
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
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

#define CURL_DEFAULT_CA "/etc/yamos/certs/ca-bundle.pem"

static void c_err(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} cbuf_t;

static int cbuf_add(cbuf_t *b, const void *p, size_t n) {
    if (n == 0) return 0;
    if (b->len + n + 1u > b->cap) {
        size_t nc = b->cap ? b->cap : 4096u;
        while (nc < b->len + n + 1u) nc *= 2u;
        uint8_t *nb = (uint8_t *)realloc(b->data, nc);
        if (!nb) return -1;
        b->data = nb;
        b->cap = nc;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

static int cbuf_add_s(cbuf_t *b, const char *s) {
    return s ? cbuf_add(b, s, strlen(s)) : 0;
}

static int c_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
#ifdef YAM_HOST_TEST
    int fd = open("/dev/urandom", O_RDONLY);
#else
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)"/dev/urandom", 0);
#endif
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        int64_t n = read(fd, out + got, len - got);
        if (n <= 0) { close(fd); return -1; }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static int c_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
#ifdef YAM_HOST_TEST
    ssize_t n = send(fd, buf, len, 0);
#else
    int64_t n = write(fd, buf, len);
#endif
    return n < 0 ? MBEDTLS_ERR_SSL_WANT_WRITE : (int)n;
}

static int c_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
#ifdef YAM_HOST_TEST
    ssize_t n = recv(fd, buf, len, 0);
#else
    int64_t n = read(fd, buf, len);
#endif
    if (n < 0) return MBEDTLS_ERR_SSL_WANT_READ;
    return (int)n;
}

static int c_tcp_open(const char *host, uint16_t port) {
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

static int ci_has(const char *hay, size_t hlen, const char *needle) {
    size_t nl = strlen(needle);
    if (nl > hlen) return 0;
    for (size_t i = 0; i + nl <= hlen; i++) {
        int ok = 1;
        for (size_t j = 0; j < nl; j++) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

static int get_hdr_val(const char *hdrs, size_t hlen, const char *key, char *out, size_t cap) {
    size_t kl = strlen(key);
    size_t pos = 0;
    while (pos < hlen) {
        size_t le = pos;
        while (le < hlen && hdrs[le] != '\n') le++;
        size_t l = le - pos;
        if (l > 0 && hdrs[pos + l - 1u] == '\r') l--;
        if (l > kl + 1u && ci_has(hdrs + pos, kl, key) && hdrs[pos + kl] == ':') {
            const char *v = hdrs + pos + kl + 1u;
            size_t vl = l - kl - 1u;
            while (vl > 0 && (*v == ' ' || *v == '\t')) { v++; vl--; }
            if (vl >= cap) vl = cap - 1u;
            memcpy(out, v, vl);
            out[vl] = '\0';
            return 1;
        }
        pos = (le < hlen) ? (le + 1u) : hlen;
    }
    return 0;
}

static size_t c_b64(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t pos = 0, i = 0;
    while (i < len && pos + 4u < cap) {
        size_t rem = len - i;
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0u;
        uint32_t c = (i < len) ? in[i++] : 0u;
        if (rem > 3u) rem = 3u;
        uint32_t v = (a << 16) | (b << 8) | c;
        out[pos++] = T[(v >> 18) & 63u];
        out[pos++] = T[(v >> 12) & 63u];
        out[pos++] = (rem == 1u) ? '=' : T[(v >> 6) & 63u];
        out[pos++] = (rem < 3u) ? '=' : T[v & 63u];
    }
    if (pos < cap) out[pos] = '\0';
    return pos;
}

static int decode_chunked(const uint8_t *src, size_t len, cbuf_t *out) {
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
        if (cbuf_add(out, src + pos, chunk) != 0) return -1;
        pos += chunk;
        if (pos + 2u <= len && src[pos] == '\r' && src[pos + 1u] == '\n') pos += 2u;
    }
    return 0;
}

static void fmt_usize(size_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return; }
    char rev[24]; int r = 0;
    while (v > 0) { rev[r++] = (char)('0' + (v % 10u)); v /= 10u; }
    int p = 0;
    while (r > 0) out[p++] = rev[--r];
    out[p] = '\0';
}

int yam_curl_run_argv(int argc, const char **argv,
                      char **out_buf, size_t *out_len,
                      char *err, size_t err_cap,
                      int *used_insecure_out) {
    *out_buf = NULL; *out_len = 0;
    if (used_insecure_out) *used_insecure_out = 0;

    const char *method = NULL;
    const char *url_in = NULL;
    const char *hdrs[32];
    int n_hdrs = 0;
    const char *data_arg = NULL;
    const char *userpwd = NULL;
    const char *out_path = NULL;
    const char *ca_path = NULL;
    int head_only = 0, inc_hdrs = 0, follow = 0, fail_http = 0, insecure = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if ((strcmp(a, "-X") == 0 || strcmp(a, "--request") == 0) && i + 1 < argc) method = argv[++i];
        else if ((strcmp(a, "-H") == 0 || strcmp(a, "--header") == 0) && i + 1 < argc && n_hdrs < 32) hdrs[n_hdrs++] = argv[++i];
        else if ((strcmp(a, "-d") == 0 || strcmp(a, "--data") == 0 || strcmp(a, "--data-binary") == 0) && i + 1 < argc) data_arg = argv[++i];
        else if ((strcmp(a, "-u") == 0 || strcmp(a, "--user") == 0) && i + 1 < argc) userpwd = argv[++i];
        else if ((strcmp(a, "-o") == 0 || strcmp(a, "--output") == 0) && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(a, "--cacert") == 0 && i + 1 < argc) ca_path = argv[++i];
        else if (strcmp(a, "-I") == 0 || strcmp(a, "--head") == 0) { head_only = 1; inc_hdrs = 1; }
        else if (strcmp(a, "-i") == 0 || strcmp(a, "--include") == 0) inc_hdrs = 1;
        else if (strcmp(a, "-L") == 0 || strcmp(a, "--location") == 0) follow = 1;
        else if (strcmp(a, "-f") == 0 || strcmp(a, "--fail") == 0) fail_http = 1;
        else if (strcmp(a, "-k") == 0 || strcmp(a, "--insecure") == 0) insecure = 1;
        else if (strcmp(a, "-s") == 0 || strcmp(a, "-S") == 0 || strcmp(a, "-sS") == 0 || strcmp(a, "--silent") == 0) { /* quiet by default */ }
        else if (!url_in && a[0] != '-') url_in = a;
    }

    if (!url_in) {
        c_err(err, err_cap, "usage: curl [-X METHOD] [-H hdr] [-d data] [-u user:pass] [-o file] [-iILfk] [--cacert pem] <url>");
        return 2;
    }
    if (insecure && used_insecure_out) *used_insecure_out = 1;
    if (!method) method = head_only ? "HEAD" : (data_arg ? "POST" : "GET");

    uint8_t *req_body = NULL;
    size_t req_body_len = 0;
    int free_req_body = 0;
    if (data_arg) {
        if (data_arg[0] == '@' && data_arg[1]) {
            if (yam_fs_read_file(data_arg + 1, &req_body, &req_body_len) != 0) {
                c_err(err, err_cap, "cannot read -d @file");
                return 26;
            }
            free_req_body = 1;
        } else {
            req_body = (uint8_t *)data_arg;
            req_body_len = strlen(data_arg);
        }
    }

    char cur_url[1024];
    size_t ul = strlen(url_in);
    if (ul >= sizeof(cur_url)) { if (free_req_body) free(req_body); return 3; }
    memcpy(cur_url, url_in, ul + 1u);

    for (int hop = 0; hop <= (follow ? 10 : 0); hop++) {
        yam_git_remote_url_t u;
        if (yam_git_parse_url(cur_url, &u) != 0 ||
            (u.transport != YAM_GIT_TRANS_HTTP && u.transport != YAM_GIT_TRANS_HTTPS)) {
            if (free_req_body) free(req_body);
            c_err(err, err_cap, "unsupported URL scheme (use http:// or https://)");
            return 1;
        }

        int use_tls = (u.transport == YAM_GIT_TRANS_HTTPS);
        int fd = c_tcp_open(u.host, u.port);
        if (fd < 0) {
            if (free_req_body) free(req_body);
            c_err(err, err_cap, "TCP connect failed");
            return 7;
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

            int setup_ok = (mbedtls_ctr_drbg_seed(&drbg, c_rng, NULL,
                                (const unsigned char *)"yamcurl", 7u) == 0 &&
                            mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT) == 0);
            if (setup_ok) {
                mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
                if (insecure) {
                    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
                } else {
                    const char *cp = (ca_path && ca_path[0]) ? ca_path : CURL_DEFAULT_CA;
                    uint8_t *cab = NULL; size_t cal = 0;
                    if (yam_fs_read_file(cp, &cab, &cal) != 0 || cal == 0) {
                        if (cab) free(cab);
                        c_err(err, err_cap, "TLS CA bundle unreadable (fail-closed)");
                        setup_ok = 0;
                    } else {
                        int prc = mbedtls_x509_crt_parse(&ca, cab, cal + 1u);
                        free(cab);
                        if (prc < 0 || ca.raw.len == 0) {
                            c_err(err, err_cap, "TLS CA bundle parse failed (fail-closed)");
                            setup_ok = 0;
                        } else {
                            mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
                            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
                        }
                    }
                }
            }
            if (!setup_ok || mbedtls_ssl_setup(&ssl, &conf) != 0 ||
                mbedtls_ssl_set_hostname(&ssl, u.host) != 0) {
                if (!err || !err[0]) c_err(err, err_cap, "TLS setup failed");
                close(fd);
                mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
                mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
                if (free_req_body) free(req_body);
                return 60;
            }
            mbedtls_ssl_set_bio(&ssl, &fd, c_bio_send, c_bio_recv, NULL);
            int hrc;
            while ((hrc = mbedtls_ssl_handshake(&ssl)) != 0) {
                if (hrc != MBEDTLS_ERR_SSL_WANT_READ && hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    c_err(err, err_cap, "TLS certificate verification / handshake failed");
                    close(fd);
                    mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
                    mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
                    if (free_req_body) free(req_body);
                    return 60;
                }
            }
        }

        cbuf_t req = {0};
        (void)cbuf_add_s(&req, method);
        (void)cbuf_add_s(&req, " ");
        (void)cbuf_add_s(&req, u.path);
        (void)cbuf_add_s(&req, " HTTP/1.1\r\nHost: ");
        (void)cbuf_add_s(&req, u.host);
        (void)cbuf_add_s(&req, "\r\nUser-Agent: YamCurl/1.1\r\nAccept: */*\r\nConnection: close\r\n");

        const char *auth_src = userpwd;
        char url_up[390];
        if (!auth_src && u.user[0]) {
            size_t p = 0, a1 = strlen(u.user), a2 = strlen(u.pass);
            if (a1 + 1u + a2 < sizeof(url_up)) {
                memcpy(url_up + p, u.user, a1); p += a1;
                url_up[p++] = ':';
                memcpy(url_up + p, u.pass, a2); p += a2;
                url_up[p] = '\0';
                auth_src = url_up;
            }
        }
        if (auth_src && auth_src[0]) {
            char b64[600];
            c_b64((const uint8_t *)auth_src, strlen(auth_src), b64, sizeof(b64));
            (void)cbuf_add_s(&req, "Authorization: Basic ");
            (void)cbuf_add_s(&req, b64);
            (void)cbuf_add_s(&req, "\r\n");
        }
        for (int i = 0; i < n_hdrs; i++) {
            (void)cbuf_add_s(&req, hdrs[i]);
            (void)cbuf_add_s(&req, "\r\n");
        }
        if (req_body_len > 0) {
            char cl[24];
            fmt_usize(req_body_len, cl);
            (void)cbuf_add_s(&req, "Content-Length: ");
            (void)cbuf_add_s(&req, cl);
            (void)cbuf_add_s(&req, "\r\n");
        }
        (void)cbuf_add_s(&req, "\r\n");

        size_t sent = 0;
        int werr = 0;
        while (sent < req.len) {
            int n = use_tls ? mbedtls_ssl_write(&ssl, req.data + sent, req.len - sent)
                            : (int)write(fd, req.data + sent, req.len - sent);
            if (n < 0) {
                if (use_tls && (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)) continue;
                werr = 1; break;
            }
            sent += (size_t)n;
        }
        free(req.data);

        sent = 0;
        while (!werr && sent < req_body_len) {
            int n = use_tls ? mbedtls_ssl_write(&ssl, req_body + sent, req_body_len - sent)
                            : (int)write(fd, req_body + sent, req_body_len - sent);
            if (n < 0) {
                if (use_tls && (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)) continue;
                werr = 1; break;
            }
            sent += (size_t)n;
        }

        cbuf_t raw = {0};
        if (!werr) {
            uint8_t tmp[8192];
            for (;;) {
                int n = use_tls ? mbedtls_ssl_read(&ssl, tmp, sizeof(tmp))
                                : (int)read(fd, tmp, sizeof(tmp));
                if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
                if (n <= 0) break;
                if (cbuf_add(&raw, tmp, (size_t)n) != 0) break;
            }
        }
        if (use_tls) {
            mbedtls_ssl_close_notify(&ssl);
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
        }
        close(fd);

        if (werr || raw.len < 12u) {
            free(raw.data);
            if (free_req_body) free(req_body);
            c_err(err, err_cap, "empty or truncated HTTP response");
            return 52;
        }

        size_t hdr_end = 0;
        for (size_t i = 0; i + 3u < raw.len; i++) {
            if (raw.data[i] == '\r' && raw.data[i + 1] == '\n' &&
                raw.data[i + 2] == '\r' && raw.data[i + 3] == '\n') {
                hdr_end = i + 4u;
                break;
            }
        }
        if (hdr_end == 0) { free(raw.data); if (free_req_body) free(req_body); c_err(err, err_cap, "malformed HTTP headers"); return 56; }

        int status = 0;
        const char *sp = (const char *)raw.data;
        while (sp < (const char *)raw.data + hdr_end && *sp != ' ') sp++;
        while (sp < (const char *)raw.data + hdr_end && *sp == ' ') sp++;
        for (int i = 0; i < 3 && sp[i] >= '0' && sp[i] <= '9'; i++) status = status * 10 + (sp[i] - '0');

        if (follow && (status == 301 || status == 302 || status == 303 || status == 307 || status == 308)) {
            char loc[768];
            if (get_hdr_val((const char *)raw.data, hdr_end, "Location", loc, sizeof(loc))) {
                free(raw.data);
                if (strncmp(loc, "http://", 7u) == 0 || strncmp(loc, "https://", 8u) == 0) {
                    memcpy(cur_url, loc, strlen(loc) + 1u);
                } else if (loc[0] == '/') {
                    size_t p = 0;
                    const char *sch = (u.transport == YAM_GIT_TRANS_HTTPS) ? "https://" : "http://";
                    memcpy(cur_url + p, sch, strlen(sch)); p += strlen(sch);
                    memcpy(cur_url + p, u.host, strlen(u.host)); p += strlen(u.host);
                    if ((u.transport == YAM_GIT_TRANS_HTTPS && u.port != 443u) ||
                        (u.transport == YAM_GIT_TRANS_HTTP && u.port != 80u)) {
                        cur_url[p++] = ':';
                        char pb[16]; fmt_usize(u.port, pb);
                        memcpy(cur_url + p, pb, strlen(pb)); p += strlen(pb);
                    }
                    memcpy(cur_url + p, loc, strlen(loc) + 1u);
                }
                if (status == 303) { method = "GET"; req_body_len = 0; }
                continue;
            }
        }

        cbuf_t body = {0};
        if (!head_only) {
            int chunked = ci_has((const char *)raw.data, hdr_end, "transfer-encoding: chunked");
            if (chunked) (void)decode_chunked(raw.data + hdr_end, raw.len - hdr_end, &body);
            else (void)cbuf_add(&body, raw.data + hdr_end, raw.len - hdr_end);

            char enc[64];
            if (get_hdr_val((const char *)raw.data, hdr_end, "Content-Encoding", enc, sizeof(enc)) &&
                ci_has(enc, strlen(enc), "gzip") && body.len >= 18u) {
                uint8_t *unz = NULL; size_t unzl = 0;
                if (yam_gzip_decompress(body.data, body.len, &unz, &unzl, YAM_ZLIB_DEFAULT_MAX_OUT) == 0) {
                    free(body.data);
                    body.data = (uint8_t *)realloc(unz, unzl + 1u);
                    if (body.data) { body.data[unzl] = '\0'; body.len = unzl; body.cap = unzl + 1u; }
                    else { body.len = 0; body.cap = 0; }
                }
            }
        }

        if (out_path && out_path[0]) {
            (void)yam_fs_write_file_atomic(out_path, body.data ? body.data : (const uint8_t *)"",
                                           body.len, 0644u);
            if (inc_hdrs) {
                *out_buf = (char *)malloc(hdr_end + 1u);
                if (*out_buf) { memcpy(*out_buf, raw.data, hdr_end); (*out_buf)[hdr_end] = '\0'; *out_len = hdr_end; }
            }
        } else {
            cbuf_t out = {0};
            if (inc_hdrs) (void)cbuf_add(&out, raw.data, hdr_end);
            if (body.data && body.len > 0) (void)cbuf_add(&out, body.data, body.len);
            *out_buf = (char *)out.data;
            *out_len = out.len;
        }
        free(body.data);
        free(raw.data);
        if (free_req_body) free(req_body);
        if (fail_http && status >= 400) {
            c_err(err, err_cap, "HTTP error status >= 400");
            return 22;
        }
        return 0;
    }
    if (free_req_body) free(req_body);
    c_err(err, err_cap, "too many redirects");
    return 47;
}
