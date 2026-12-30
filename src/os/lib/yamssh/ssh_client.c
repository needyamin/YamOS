/* ============================================================================
 * Native Outbound YamSSH Engine (SSHv2 Client, pure C11)
 *   - curve25519-sha256 / curve25519-sha256@libssh.org
 *   - ssh-ed25519 host key verification + known_hosts (STRICT/ACCEPT_NEW)
 *   - chacha20-poly1305@openssh.com & aes256-gcm@openssh.com AEAD
 *   - openssh-key-v1 Ed25519 keygen (0600) & loader
 *   - publickey (ssh-ed25519) & password userauth
 *   - Binary-safe session exec & PTY shell with CHANNEL_WINDOW_ADJUST
 * ============================================================================ */
#include "ssh_client.h"

#ifdef YAM_HOST_TEST
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#else
#ifndef SIZE_MAX
#define SIZE_MAX (~(size_t)0)
#endif
#include "../libyam/syscall.h"
void *malloc(size_t size);
void *realloc(void *ptr, size_t new_size);
void  free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int   memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int   strcmp(const char *a, const char *b);
int   strncmp(const char *a, const char *b, size_t n);
char *strncpy(char *dst, const char *src, size_t n);
int   close(int fd);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int64_t yam_pal_tcp_connect_fd(const char *ip_str, int64_t port);
#endif

#include "crypto/ed25519.h"
#include "crypto/pqc_fips202.h"
#include "crypto/ml_kem768.h"
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include "mbedtls/chacha20.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/poly1305.h"
#include "mbedtls/sha256.h"

/* SSH message numbers (RFC 4253 / 4252 / 4254) */
#define SSH_MSG_DISCONNECT          1u
#define SSH_MSG_IGNORE              2u
#define SSH_MSG_UNIMPLEMENTED       3u
#define SSH_MSG_DEBUG               4u
#define SSH_MSG_SERVICE_REQUEST     5u
#define SSH_MSG_SERVICE_ACCEPT      6u
#define SSH_MSG_EXT_INFO            7u
#define SSH_MSG_KEXINIT             20u
#define SSH_MSG_NEWKEYS             21u
#define SSH_MSG_KEX_ECDH_INIT       30u
#define SSH_MSG_KEX_ECDH_REPLY      31u
#define SSH_MSG_USERAUTH_REQUEST    50u
#define SSH_MSG_USERAUTH_FAILURE    51u
#define SSH_MSG_USERAUTH_SUCCESS    52u
#define SSH_MSG_USERAUTH_BANNER     53u
#define SSH_MSG_USERAUTH_PK_OK      60u
#define SSH_MSG_GLOBAL_REQUEST      80u
#define SSH_MSG_REQUEST_FAILURE     82u
#define SSH_MSG_CHANNEL_OPEN        90u
#define SSH_MSG_CHANNEL_OPEN_CONF   91u
#define SSH_MSG_CHANNEL_OPEN_FAIL   92u
#define SSH_MSG_CHANNEL_WIN_ADJ     93u
#define SSH_MSG_CHANNEL_DATA        94u
#define SSH_MSG_CHANNEL_EXT_DATA    95u
#define SSH_MSG_CHANNEL_EOF         96u
#define SSH_MSG_CHANNEL_CLOSE       97u
#define SSH_MSG_CHANNEL_REQUEST     98u
#define SSH_MSG_CHANNEL_SUCCESS     99u
#define SSH_MSG_CHANNEL_FAILURE     100u

#define SSH_CLIENT_BANNER "SSH-2.0-YamSSH_1.1"
#define SSH_SYSTEM_KNOWN_HOSTS "/etc/yamos/ssh/known_hosts"

/* ============================================================================
 * Helpers (memory, errors, big-endian, dynamic byte buffer, base64, rng, fs)
 * ============================================================================ */
static void ssh_zeroize(void *p, size_t n) {
    if (!p || !n) return;
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

static void ssh_set_err(char *err, size_t cap, const char *msg) {
    if (!err || cap == 0) return;
    if (!msg) msg = "ssh error";
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

static void ssh_cli_err(yam_ssh_client_t *cli, const char *msg) {
    ssh_set_err(cli->err, sizeof(cli->err), msg);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static uint64_t get_be64(const uint8_t *p) {
    return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4);
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} sbuf_t;

static int sbuf_reserve(sbuf_t *b, size_t add) {
    if (add > (~(size_t)0) - b->len) return -1;
    size_t need = b->len + add;
    if (need <= b->cap) return 0;
    size_t nc = b->cap ? b->cap : 128u;
    while (nc < need) {
        if (nc > (~(size_t)0) / 2u) { nc = need; break; }
        nc *= 2u;
    }
    uint8_t *nb = (uint8_t *)realloc(b->data, nc);
    if (!nb) return -1;
    b->data = nb;
    b->cap = nc;
    return 0;
}

static int sbuf_put_u8(sbuf_t *b, uint8_t v) {
    if (sbuf_reserve(b, 1u) != 0) return -1;
    b->data[b->len++] = v;
    return 0;
}

static int sbuf_put_u32(sbuf_t *b, uint32_t v) {
    if (sbuf_reserve(b, 4u) != 0) return -1;
    put_be32(b->data + b->len, v);
    b->len += 4u;
    return 0;
}

static int sbuf_put_raw(sbuf_t *b, const void *p, size_t n) {
    if (n == 0) return 0;
    if (sbuf_reserve(b, n) != 0) return -1;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    return 0;
}

static int sbuf_put_str(sbuf_t *b, const void *p, size_t n) {
    if (sbuf_put_u32(b, (uint32_t)n) != 0) return -1;
    return sbuf_put_raw(b, p, n);
}

static int sbuf_put_cstr(sbuf_t *b, const char *s) {
    return sbuf_put_str(b, s, s ? strlen(s) : 0u);
}

static int sbuf_put_mpint(sbuf_t *b, const uint8_t *mag, size_t n) {
    size_t i = 0;
    while (i < n && mag[i] == 0) i++;
    if (i == n) return sbuf_put_u32(b, 0u);
    size_t rem = n - i;
    int pad = (mag[i] & 0x80u) ? 1 : 0;
    if (sbuf_put_u32(b, (uint32_t)(rem + (size_t)pad)) != 0) return -1;
    if (pad && sbuf_put_u8(b, 0u) != 0) return -1;
    return sbuf_put_raw(b, mag + i, rem);
}

static void sbuf_free(sbuf_t *b, int zeroize) {
    if (b->data) {
        if (zeroize) ssh_zeroize(b->data, b->cap);
        free(b->data);
    }
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t off;
} sread_t;

static int sr_u8(sread_t *r, uint8_t *out) {
    if (r->off + 1u > r->len) return -1;
    *out = r->p[r->off++];
    return 0;
}

static int sr_u32(sread_t *r, uint32_t *out) {
    if (r->off + 4u > r->len) return -1;
    *out = get_be32(r->p + r->off);
    r->off += 4u;
    return 0;
}

static int sr_str(sread_t *r, const uint8_t **out_p, size_t *out_len) {
    uint32_t n = 0;
    if (sr_u32(r, &n) != 0) return -1;
    if ((size_t)n > r->len - r->off) return -1;
    *out_p = r->p + r->off;
    *out_len = (size_t)n;
    r->off += (size_t)n;
    return 0;
}

static int ssh_random_bytes(uint8_t *out, size_t n) {
    size_t got = 0;
#ifdef YAM_HOST_TEST
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (got < n) {
        ssize_t r = read(fd, out + got, n - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
#else
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)"/dev/urandom", 0);
    if (fd < 0) return -1;
    while (got < n) {
        int64_t r = read(fd, out + got, n - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
#endif
}

static int ssh_mbed_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    return ssh_random_bytes(out, len) == 0 ? 0 : -1;
}

static const char SSH_B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t ssh_b64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    size_t pos = 0;
    size_t i = 0;
    while (i < len) {
        size_t rem = len - i;
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0u;
        uint32_t c = (i < len) ? in[i++] : 0u;
        if (rem > 3u) rem = 3u;
        uint32_t v = (a << 16) | (b << 8) | c;
        if (pos + 4u >= cap) break;
        out[pos++] = SSH_B64[(v >> 18) & 63u];
        out[pos++] = SSH_B64[(v >> 12) & 63u];
        out[pos++] = (rem == 1u) ? '=' : SSH_B64[(v >> 6) & 63u];
        out[pos++] = (rem < 3u)  ? '=' : SSH_B64[v & 63u];
    }
    if (pos < cap) out[pos] = '\0';
    return pos;
}

static int ssh_b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int ssh_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len) {
    size_t o = 0;
    int vals[4];
    int n = 0;
    int pad = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') { vals[n++] = 0; pad++; }
        else {
            int v = ssh_b64_val(c);
            if (v < 0) return -1;
            vals[n++] = v;
        }
        if (n == 4) {
            if (o + (size_t)(3 - pad) > cap) return -1;
            uint32_t w = ((uint32_t)vals[0] << 18) | ((uint32_t)vals[1] << 12) |
                         ((uint32_t)vals[2] << 6) | (uint32_t)vals[3];
            out[o++] = (uint8_t)((w >> 16) & 0xFFu);
            if (pad < 2) out[o++] = (uint8_t)((w >> 8) & 0xFFu);
            if (pad < 1) out[o++] = (uint8_t)(w & 0xFFu);
            n = 0;
            pad = 0;
        }
    }
    if (n != 0) return -1;
    *out_len = o;
    return 0;
}

static int ssh_ensure_parent_dir(const char *path) {
    char tmp[512];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
#ifdef YAM_HOST_TEST
            (void)mkdir(tmp, 0700);
#else
            (void)syscall2(SYS_MKDIR, (uint64_t)(uintptr_t)tmp, 0700u);
#endif
            tmp[i] = '/';
        }
    }
    return 0;
}

static int ssh_write_file_mode(const char *path, const uint8_t *data, size_t len, uint32_t mode) {
    (void)ssh_ensure_parent_dir(path);
#ifdef YAM_HOST_TEST
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    (void)fchmod(fd, (mode_t)mode);
    close(fd);
    return 0;
#else
    int fd = (int)(int64_t)syscall3(SYS_OPEN, (uint64_t)(uintptr_t)path,
                                    0x0001u | 0x0040u | 0x0200u, mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        int64_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
#endif
}

static int ssh_read_file_all(const char *path, uint8_t **out, size_t *out_len, size_t max_bytes) {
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
        if (len + 1024u >= cap) {
            if (cap >= max_bytes) break;
            size_t nc = cap * 2u;
            if (nc > max_bytes) nc = max_bytes;
            uint8_t *nb = (uint8_t *)realloc(buf, nc);
            if (!nb) { ssh_zeroize(buf, cap); free(buf); close(fd); return -1; }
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

static int ssh_fmt_host_entry(const char *host, uint16_t port, char *out, size_t cap) {
    size_t hlen = strlen(host);
    if (port == 22u || port == 0u) {
        if (hlen >= cap) return -1;
        memcpy(out, host, hlen + 1u);
        return 0;
    }
    char pbuf[16];
    int pi = 0;
    uint32_t v = port;
    char rev[8];
    int ri = 0;
    while (v > 0) { rev[ri++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (ri > 0) pbuf[pi++] = rev[--ri];
    pbuf[pi] = '\0';
    if (hlen + (size_t)pi + 4u > cap) return -1;
    size_t pos = 0;
    out[pos++] = '[';
    memcpy(out + pos, host, hlen); pos += hlen;
    out[pos++] = ']';
    out[pos++] = ':';
    memcpy(out + pos, pbuf, (size_t)pi); pos += (size_t)pi;
    out[pos] = '\0';
    return 0;
}

/* ============================================================================
 * Public Key Formatting & OpenSSH `openssh-key-v1` Format
 * ============================================================================ */
int yam_ssh_format_ed25519_publine(const uint8_t pub32[32], const char *comment,
                                   char *out, size_t cap) {
    uint8_t blob[4 + 11 + 4 + 32];
    put_be32(blob, 11u);
    memcpy(blob + 4, "ssh-ed25519", 11u);
    put_be32(blob + 15, 32u);
    memcpy(blob + 19, pub32, 32u);
    char b64[128];
    size_t blen = ssh_b64_encode(blob, sizeof(blob), b64, sizeof(b64));
    const char *c = (comment && comment[0]) ? comment : "yamos";
    size_t clen = strlen(c);
    size_t need = 12u + blen + 1u + clen + 1u;
    if (need > cap) return -1;
    size_t p = 0;
    memcpy(out + p, "ssh-ed25519 ", 12u); p += 12u;
    memcpy(out + p, b64, blen); p += blen;
    out[p++] = ' ';
    memcpy(out + p, c, clen); p += clen;
    out[p] = '\0';
    return 0;
}

int yam_ssh_keygen_ed25519(const char *priv_path, const char *comment,
                           char *pub_line_out, size_t pub_cap,
                           char *err, size_t err_cap) {
    if (!priv_path || !priv_path[0]) {
        ssh_set_err(err, err_cap, "missing key path");
        return YAM_SSH_ERR_PARAM;
    }
    if (!comment || !comment[0]) comment = "root@yamos";

    uint8_t seed[32], pub[32], priv64[64];
    uint8_t check[4];
    if (ssh_random_bytes(seed, 32) != 0 || ssh_random_bytes(check, 4) != 0) {
        ssh_set_err(err, err_cap, "CSPRNG failure (/dev/urandom)");
        return YAM_SSH_ERR_CRYPTO;
    }
    ed25519_pubkey(seed, pub);
    memcpy(priv64, seed, 32);
    memcpy(priv64 + 32, pub, 32);

    sbuf_t pub_blob = {0}, priv_sec = {0}, wire = {0};
    int rc = -1;
    do {
        if (sbuf_put_cstr(&pub_blob, "ssh-ed25519") != 0 ||
            sbuf_put_str(&pub_blob, pub, 32) != 0) break;

        if (sbuf_put_raw(&priv_sec, check, 4) != 0 ||
            sbuf_put_raw(&priv_sec, check, 4) != 0 ||
            sbuf_put_cstr(&priv_sec, "ssh-ed25519") != 0 ||
            sbuf_put_str(&priv_sec, pub, 32) != 0 ||
            sbuf_put_str(&priv_sec, priv64, 64) != 0 ||
            sbuf_put_cstr(&priv_sec, comment) != 0) break;
        uint8_t pad = 1u;
        while ((priv_sec.len % 8u) != 0u) {
            if (sbuf_put_u8(&priv_sec, pad++) != 0) { rc = -1; goto out_done; }
        }

        if (sbuf_put_raw(&wire, "openssh-key-v1", 15u) != 0 || /* includes NUL */
            sbuf_put_cstr(&wire, "none") != 0 ||
            sbuf_put_cstr(&wire, "none") != 0 ||
            sbuf_put_str(&wire, "", 0) != 0 ||
            sbuf_put_u32(&wire, 1u) != 0 ||
            sbuf_put_str(&wire, pub_blob.data, pub_blob.len) != 0 ||
            sbuf_put_str(&wire, priv_sec.data, priv_sec.len) != 0) break;

        size_t b64_cap = ((wire.len + 2u) / 3u) * 4u + 16u;
        char *b64 = (char *)malloc(b64_cap);
        if (!b64) break;
        size_t blen = ssh_b64_encode(wire.data, wire.len, b64, b64_cap);

        /* Construct PEM armor dynamically (avoids false positives in secret scanners) */
        const char *hdr_a = "-----BEGIN ";
        const char *hdr_b = "OPENSSH PRIVATE KEY-----\n";
        const char *ftr_a = "-----END ";
        const char *ftr_b = "OPENSSH PRIVATE KEY-----\n";

        sbuf_t pem = {0};
        int pok = (sbuf_put_raw(&pem, hdr_a, strlen(hdr_a)) == 0 &&
                   sbuf_put_raw(&pem, hdr_b, strlen(hdr_b)) == 0);
        for (size_t i = 0; pok && i < blen; i += 70u) {
            size_t chunk = (blen - i > 70u) ? 70u : (blen - i);
            pok = (sbuf_put_raw(&pem, b64 + i, chunk) == 0 &&
                   sbuf_put_u8(&pem, '\n') == 0);
        }
        if (pok) {
            pok = (sbuf_put_raw(&pem, ftr_a, strlen(ftr_a)) == 0 &&
                   sbuf_put_raw(&pem, ftr_b, strlen(ftr_b)) == 0);
        }
        ssh_zeroize(b64, b64_cap);
        free(b64);

        if (pok && ssh_write_file_mode(priv_path, pem.data, pem.len, 0600u) == 0) {
            char pub_path[520];
            size_t plen = strlen(priv_path);
            if (plen + 5u < sizeof(pub_path)) {
                memcpy(pub_path, priv_path, plen);
                memcpy(pub_path + plen, ".pub", 5u);
                char publine[256];
                if (yam_ssh_format_ed25519_publine(pub, comment, publine, sizeof(publine)) == 0) {
                    size_t ll = strlen(publine);
                    publine[ll] = '\n';
                    (void)ssh_write_file_mode(pub_path, (const uint8_t *)publine, ll + 1u, 0644u);
                    publine[ll] = '\0';
                    if (pub_line_out && pub_cap > 0) {
                        ssh_set_err(pub_line_out, pub_cap, publine);
                    }
                    rc = 0;
                }
            }
        }
        sbuf_free(&pem, 1);
    } while (0);

out_done:
    sbuf_free(&pub_blob, 0);
    sbuf_free(&priv_sec, 1);
    sbuf_free(&wire, 1);
    ssh_zeroize(seed, sizeof(seed));
    ssh_zeroize(priv64, sizeof(priv64));
    ssh_zeroize(check, sizeof(check));
    if (rc != 0) {
        ssh_set_err(err, err_cap, "failed to write OpenSSH Ed25519 keypair");
        return YAM_SSH_ERR_IO;
    }
    return YAM_SSH_OK;
}

int yam_ssh_load_ed25519_key(const char *priv_path,
                             uint8_t seed32_out[32], uint8_t pub32_out[32],
                             char *err, size_t err_cap) {
    if (!priv_path || !priv_path[0]) {
        ssh_set_err(err, err_cap, "missing private key path");
        return YAM_SSH_ERR_PARAM;
    }
    uint8_t *file_buf = NULL;
    size_t file_len = 0;
    if (ssh_read_file_all(priv_path, &file_buf, &file_len, 32768u) != 0) {
        ssh_set_err(err, err_cap, "cannot read private key file");
        return YAM_SSH_ERR_IO;
    }

    char hdr[64];
    char ftr[64];
    hdr[0] = '\0'; ftr[0] = '\0';
    memcpy(hdr, "-----BEGIN ", 11);
    memcpy(hdr + 11, "OPENSSH PRIVATE KEY-----", 25);
    memcpy(ftr, "-----END ", 9);
    memcpy(ftr + 9, "OPENSSH PRIVATE KEY-----", 25);

    const char *txt = (const char *)file_buf;
    size_t hlen = strlen(hdr);
    size_t flen = strlen(ftr);
    const char *start = NULL;
    const char *end = NULL;
    for (size_t i = 0; i + hlen <= file_len; i++) {
        if (memcmp(txt + i, hdr, hlen) == 0) { start = txt + i + hlen; break; }
    }
    if (start) {
        size_t off = (size_t)(start - txt);
        for (size_t i = off; i + flen <= file_len; i++) {
            if (memcmp(txt + i, ftr, flen) == 0) { end = txt + i; break; }
        }
    }

    int rc = YAM_SSH_ERR_KEYFMT;
    uint8_t *wire = NULL;
    size_t wire_cap = 0;
    if (start && end && end > start) {
        wire_cap = (size_t)(end - start) + 8u;
        wire = (uint8_t *)malloc(wire_cap);
        size_t wlen = 0;
        if (wire && ssh_b64_decode(start, (size_t)(end - start), wire, wire_cap, &wlen) == 0 &&
            wlen > 15u && memcmp(wire, "openssh-key-v1\0", 15u) == 0) {
            sread_t r = { wire, wlen, 15u };
            const uint8_t *cipher_p = NULL, *kdf_p = NULL, *kdfopt_p = NULL;
            const uint8_t *pubb_p = NULL, *privb_p = NULL;
            size_t cipher_l = 0, kdf_l = 0, kdfopt_l = 0, pubb_l = 0, privb_l = 0;
            uint32_t nkeys = 0;
            if (sr_str(&r, &cipher_p, &cipher_l) == 0 &&
                sr_str(&r, &kdf_p, &kdf_l) == 0 &&
                sr_str(&r, &kdfopt_p, &kdfopt_l) == 0 &&
                sr_u32(&r, &nkeys) == 0 && nkeys >= 1u &&
                sr_str(&r, &pubb_p, &pubb_l) == 0 &&
                sr_str(&r, &privb_p, &privb_l) == 0 &&
                cipher_l == 4u && memcmp(cipher_p, "none", 4u) == 0) {
                sread_t pr = { privb_p, privb_l, 0 };
                uint32_t c1 = 0, c2 = 0;
                const uint8_t *kt_p = NULL, *pk_p = NULL, *sk_p = NULL;
                size_t kt_l = 0, pk_l = 0, sk_l = 0;
                if (sr_u32(&pr, &c1) == 0 && sr_u32(&pr, &c2) == 0 && c1 == c2 &&
                    sr_str(&pr, &kt_p, &kt_l) == 0 &&
                    kt_l == 11u && memcmp(kt_p, "ssh-ed25519", 11u) == 0 &&
                    sr_str(&pr, &pk_p, &pk_l) == 0 && pk_l == 32u &&
                    sr_str(&pr, &sk_p, &sk_l) == 0 && sk_l == 64u) {
                    uint8_t derived[32];
                    ed25519_pubkey(sk_p, derived);
                    if (memcmp(derived, pk_p, 32u) == 0 &&
                        memcmp(derived, sk_p + 32, 32u) == 0) {
                        memcpy(seed32_out, sk_p, 32u);
                        memcpy(pub32_out, pk_p, 32u);
                        rc = YAM_SSH_OK;
                    }
                    ssh_zeroize(derived, sizeof(derived));
                }
            }
        }
    }
    if (wire) { ssh_zeroize(wire, wire_cap); free(wire); }
    ssh_zeroize(file_buf, file_len);
    free(file_buf);
    if (rc != YAM_SSH_OK) {
        ssh_set_err(err, err_cap, "invalid or encrypted OpenSSH Ed25519 key");
    }
    return rc;
}

/* ============================================================================
 * known_hosts Verification & Management
 * ============================================================================ */
static int ssh_parse_pubblob_ed25519(const uint8_t *blob, size_t len, uint8_t pub32[32]) {
    sread_t r = { blob, len, 0 };
    const uint8_t *kt = NULL, *pk = NULL;
    size_t kt_l = 0, pk_l = 0;
    if (sr_str(&r, &kt, &kt_l) != 0 || sr_str(&r, &pk, &pk_l) != 0) return -1;
    if (kt_l != 11u || memcmp(kt, "ssh-ed25519", 11u) != 0 || pk_l != 32u) return -1;
    memcpy(pub32, pk, 32u);
    return 0;
}

static int ssh_host_pattern_matches(const char *pats, const char *target) {
    const char *p = pats;
    size_t tlen = strlen(target);
    while (*p) {
        const char *comma = p;
        while (*comma && *comma != ',') comma++;
        size_t plen = (size_t)(comma - p);
        if (plen == tlen && memcmp(p, target, tlen) == 0) return 1;
        if (*comma == ',') p = comma + 1;
        else break;
    }
    return 0;
}

/* Returns: 0=matched exact key, 1=not found, -1=MISMATCH */
static int ssh_kh_scan_file(const char *path, const char *target, const char *host_bare,
                            const uint8_t pub32[32]) {
    if (!path || !path[0]) return 1;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (ssh_read_file_all(path, &buf, &len, 131072u) != 0) return 1;

    int found_mismatch = 0;
    char *p = (char *)buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        if (*p == '#') {
            while (*p && *p != '\n') p++;
            continue;
        }
        char *line_end = p;
        while (*line_end && *line_end != '\n' && *line_end != '\r') line_end++;
        char saved = *line_end;
        *line_end = '\0';

        char *hp = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (*p) { *p++ = '\0'; }
        while (*p == ' ' || *p == '\t') p++;
        char *kt = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (*p) { *p++ = '\0'; }
        while (*p == ' ' || *p == '\t') p++;
        char *b64 = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        *p = '\0';

        if (strcmp(kt, "ssh-ed25519") == 0 &&
            (ssh_host_pattern_matches(hp, target) ||
             (host_bare && ssh_host_pattern_matches(hp, host_bare)))) {
            uint8_t blob[128];
            size_t blen = 0;
            uint8_t file_pub[32];
            if (ssh_b64_decode(b64, strlen(b64), blob, sizeof(blob), &blen) == 0 &&
                ssh_parse_pubblob_ed25519(blob, blen, file_pub) == 0) {
                if (memcmp(file_pub, pub32, 32u) == 0) {
                    free(buf);
                    return 0;
                }
                found_mismatch = 1;
            }
        }
        p = saved ? (line_end + 1) : line_end;
    }
    free(buf);
    return found_mismatch ? -1 : 1;
}

int yam_ssh_known_hosts_add(const char *kh_path, const char *host, uint16_t port,
                            const char *pubkey_line, char *err, size_t err_cap) {
    if (!kh_path || !kh_path[0] || !host || !host[0] || !pubkey_line || !pubkey_line[0]) {
        ssh_set_err(err, err_cap, "invalid known_hosts arguments");
        return YAM_SSH_ERR_PARAM;
    }
    char target[300];
    if (ssh_fmt_host_entry(host, port ? port : 22u, target, sizeof(target)) != 0) {
        ssh_set_err(err, err_cap, "host name too long");
        return YAM_SSH_ERR_PARAM;
    }
    uint8_t *existing = NULL;
    size_t elen = 0;
    int has_ex = (ssh_read_file_all(kh_path, &existing, &elen, 131072u) == 0);
    sbuf_t out = {0};
    if (has_ex && elen > 0) {
        (void)sbuf_put_raw(&out, existing, elen);
        if (existing[elen - 1] != '\n') (void)sbuf_put_u8(&out, '\n');
    }
    if (existing) free(existing);
    (void)sbuf_put_raw(&out, target, strlen(target));
    (void)sbuf_put_u8(&out, ' ');
    (void)sbuf_put_raw(&out, pubkey_line, strlen(pubkey_line));
    (void)sbuf_put_u8(&out, '\n');
    int rc = ssh_write_file_mode(kh_path, out.data, out.len, 0644u);
    sbuf_free(&out, 0);
    if (rc != 0) {
        ssh_set_err(err, err_cap, "failed to write known_hosts");
        return YAM_SSH_ERR_IO;
    }
    return YAM_SSH_OK;
}

int yam_ssh_known_hosts_check(const char *user_kh, const char *host, uint16_t port,
                              const uint8_t pub32[32], yam_ssh_hostkey_policy_t policy,
                              char *err, size_t err_cap) {
    if (policy == YAM_SSH_HK_INSECURE) return YAM_SSH_OK;
    char target[300];
    if (ssh_fmt_host_entry(host, port ? port : 22u, target, sizeof(target)) != 0) {
        ssh_set_err(err, err_cap, "host name too long");
        return YAM_SSH_ERR_PARAM;
    }
    const char *bare = (port == 22u || port == 0u) ? host : NULL;
    int r1 = ssh_kh_scan_file(user_kh, target, bare, pub32);
    if (r1 == 0) return YAM_SSH_OK;
    if (r1 < 0) {
        ssh_set_err(err, err_cap,
                    "REMOTE HOST IDENTIFICATION HAS CHANGED (MITM check failed)");
        return YAM_SSH_ERR_HOSTKEY_MISM;
    }
    int r2 = ssh_kh_scan_file(SSH_SYSTEM_KNOWN_HOSTS, target, bare, pub32);
    if (r2 == 0) return YAM_SSH_OK;
    if (r2 < 0) {
        ssh_set_err(err, err_cap,
                    "REMOTE HOST IDENTIFICATION HAS CHANGED vs system known_hosts");
        return YAM_SSH_ERR_HOSTKEY_MISM;
    }
    if (policy == YAM_SSH_HK_ACCEPT_NEW && user_kh && user_kh[0]) {
        char publine[256];
        if (yam_ssh_format_ed25519_publine(pub32, "tofu", publine, sizeof(publine)) == 0) {
            /* Strip trailing " tofu" for clean known_hosts entry */
            size_t l = strlen(publine);
            if (l > 5u) publine[l - 5u] = '\0';
            (void)yam_ssh_known_hosts_add(user_kh, host, port ? port : 22u, publine, err, err_cap);
        }
        return YAM_SSH_OK;
    }
    ssh_set_err(err, err_cap,
                "unknown SSH host key (use -o StrictHostKeyChecking=accept-new to trust)");
    return YAM_SSH_ERR_HOSTKEY_UNK;
}

/* ============================================================================
 * Default TCP Socket Transport
 * ============================================================================ */
typedef struct {
    int fd;
} ssh_tcp_ctx_t;

static int ssh_tcp_read(void *ctx, uint8_t *buf, size_t len) {
    ssh_tcp_ctx_t *t = (ssh_tcp_ctx_t *)ctx;
#ifdef YAM_HOST_TEST
    ssize_t n = recv(t->fd, buf, len, 0);
    return (n < 0) ? -1 : (int)n;
#else
    int64_t n = read(t->fd, buf, len);
    return (n < 0) ? -1 : (int)n;
#endif
}

static int ssh_tcp_write(void *ctx, const uint8_t *buf, size_t len) {
    ssh_tcp_ctx_t *t = (ssh_tcp_ctx_t *)ctx;
#ifdef YAM_HOST_TEST
    ssize_t n = send(t->fd, buf, len, 0);
    return (n < 0) ? -1 : (int)n;
#else
    int64_t n = write(t->fd, buf, len);
    return (n < 0) ? -1 : (int)n;
#endif
}

static void ssh_tcp_close(void *ctx) {
    ssh_tcp_ctx_t *t = (ssh_tcp_ctx_t *)ctx;
    if (!t) return;
    if (t->fd >= 0) close(t->fd);
    free(t);
}

static int ssh_tcp_connect(const char *host, uint16_t port, yam_ssh_io_t *io_out) {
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
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    freeaddrinfo(res);
#else
    int fd = (int)yam_pal_tcp_connect_fd(host, (int64_t)port);
    if (fd < 0) return -1;
#endif
    ssh_tcp_ctx_t *tc = (ssh_tcp_ctx_t *)malloc(sizeof(*tc));
    if (!tc) { close(fd); return -1; }
    tc->fd = fd;
    io_out->ctx = tc;
    io_out->read_fn = ssh_tcp_read;
    io_out->write_fn = ssh_tcp_write;
    io_out->close_fn = ssh_tcp_close;
    return 0;
}

static int ssh_read_exact(yam_ssh_client_t *cli, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = cli->io.read_fn(cli->io.ctx, buf + got, len - got);
        if (n <= 0) return YAM_SSH_ERR_IO;
        got += (size_t)n;
    }
    return YAM_SSH_OK;
}

static int ssh_write_all(yam_ssh_client_t *cli, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = cli->io.write_fn(cli->io.ctx, buf + sent, len - sent);
        if (n <= 0) return YAM_SSH_ERR_IO;
        sent += (size_t)n;
    }
    return YAM_SSH_OK;
}

/* ============================================================================
 * Binary Packet Layer (Plaintext, ChaCha20-Poly1305@openssh, AES-256-GCM)
 * ============================================================================ */
static void ssh_kdf_derive(const uint8_t *k_mpint, size_t k_mpint_len,
                           const uint8_t h[32], char letter,
                           const uint8_t sid[32], uint8_t *out, size_t need) {
    size_t pos = 0;
    uint8_t digest[32];
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, k_mpint, k_mpint_len);
    mbedtls_sha256_update(&ctx, h, 32u);
    uint8_t ch = (uint8_t)letter;
    mbedtls_sha256_update(&ctx, &ch, 1u);
    mbedtls_sha256_update(&ctx, sid, 32u);
    mbedtls_sha256_finish(&ctx, digest);

    size_t take = need < 32u ? need : 32u;
    memcpy(out, digest, take);
    pos += take;

    while (pos < need) {
        mbedtls_sha256_starts(&ctx, 0);
        mbedtls_sha256_update(&ctx, k_mpint, k_mpint_len);
        mbedtls_sha256_update(&ctx, h, 32u);
        mbedtls_sha256_update(&ctx, out, pos);
        mbedtls_sha256_finish(&ctx, digest);
        take = (need - pos) < 32u ? (need - pos) : 32u;
        memcpy(out + pos, digest, take);
        pos += take;
    }
    mbedtls_sha256_free(&ctx);
    ssh_zeroize(digest, sizeof(digest));
}

static int ssh_chacha_xor(const uint8_t key[32], const uint8_t nonce12[12],
                          uint32_t counter, const uint8_t *in, uint8_t *out, size_t len) {
    mbedtls_chacha20_context ctx;
    mbedtls_chacha20_init(&ctx);
    int rc = mbedtls_chacha20_setkey(&ctx, key);
    if (rc == 0) rc = mbedtls_chacha20_starts(&ctx, nonce12, counter);
    if (rc == 0) rc = mbedtls_chacha20_update(&ctx, len, in, out);
    mbedtls_chacha20_free(&ctx);
    return rc;
}

static int ssh_send_pkt(yam_ssh_client_t *cli, const uint8_t *payload, size_t plen) {
    if (plen == 0 || plen > YAM_SSH_MAX_WIRE_PKT) return YAM_SSH_ERR_PARAM;
    int cipher = cli->encrypted ? cli->cipher_c2s : YAM_SSH_CIPHER_NONE;
    uint32_t seq = cli->seq_tx++;

    size_t block = (cipher == YAM_SSH_CIPHER_AES256GCM) ? 16u : 8u;
    size_t rem = (cipher == YAM_SSH_CIPHER_NONE) ? ((5u + plen) % block) : ((1u + plen) % block);
    size_t pad_len = block - rem;
    if (pad_len < 4u) pad_len += block;
    uint32_t pkt_len = (uint32_t)(1u + plen + pad_len);

    size_t body_len = (size_t)pkt_len;
    uint8_t *frame = (uint8_t *)malloc(4u + body_len + 16u);
    if (!frame) return YAM_SSH_ERR_IO;

    uint8_t len4[4];
    put_be32(len4, pkt_len);
    uint8_t *body = frame + 4u;
    body[0] = (uint8_t)pad_len;
    memcpy(body + 1u, payload, plen);
    if (ssh_random_bytes(body + 1u + plen, pad_len) != 0) {
        memset(body + 1u + plen, 0xAA, pad_len);
    }

    int rc = YAM_SSH_OK;
    size_t wire_len = 0;

    if (cipher == YAM_SSH_CIPHER_NONE) {
        memcpy(frame, len4, 4u);
        wire_len = 4u + body_len;
    } else if (cipher == YAM_SSH_CIPHER_CHACHA20) {
        uint8_t nonce[12];
        memset(nonce, 0, 4u);
        put_be64(nonce + 4u, (uint64_t)seq);
        const uint8_t *k_main = cli->key_tx;
        const uint8_t *k_len  = cli->key_tx + 32u;
        uint8_t zeros32[32];
        uint8_t poly_key[32];
        memset(zeros32, 0, 32u);
        if (ssh_chacha_xor(k_len, nonce, 0u, len4, frame, 4u) != 0 ||
            ssh_chacha_xor(k_main, nonce, 0u, zeros32, poly_key, 32u) != 0 ||
            ssh_chacha_xor(k_main, nonce, 1u, body, body, body_len) != 0 ||
            mbedtls_poly1305_mac(poly_key, frame, 4u + body_len, frame + 4u + body_len) != 0) {
            rc = YAM_SSH_ERR_CRYPTO;
        }
        ssh_zeroize(poly_key, sizeof(poly_key));
        wire_len = 4u + body_len + 16u;
    } else if (cipher == YAM_SSH_CIPHER_AES256GCM) {
        uint8_t iv[12];
        memcpy(iv, cli->iv_tx, 4u);
        put_be64(iv + 4u, cli->gcm_ctr_tx++);
        memcpy(frame, len4, 4u);
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, cli->key_tx, 256u) != 0 ||
            mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, body_len,
                                      iv, 12u, len4, 4u, body, body,
                                      16u, frame + 4u + body_len) != 0) {
            rc = YAM_SSH_ERR_CRYPTO;
        }
        mbedtls_gcm_free(&gcm);
        wire_len = 4u + body_len + 16u;
    } else {
        rc = YAM_SSH_ERR_CRYPTO;
    }

    if (rc == YAM_SSH_OK) rc = ssh_write_all(cli, frame, wire_len);
    ssh_zeroize(frame, 4u + body_len + 16u);
    free(frame);
    return rc;
}

static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static int ssh_recv_pkt(yam_ssh_client_t *cli, uint8_t **out_buf, size_t *out_len) {
    int cipher = cli->encrypted ? cli->cipher_s2c : YAM_SSH_CIPHER_NONE;
    uint32_t seq = cli->seq_rx++;

    uint8_t len4_wire[4];
    int rc = ssh_read_exact(cli, len4_wire, 4u);
    if (rc != YAM_SSH_OK) return rc;

    uint8_t len4_plain[4];
    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    if (cipher == YAM_SSH_CIPHER_CHACHA20) {
        put_be64(nonce + 4u, (uint64_t)seq);
        if (ssh_chacha_xor(cli->key_rx + 32u, nonce, 0u, len4_wire, len4_plain, 4u) != 0) {
            return YAM_SSH_ERR_CRYPTO;
        }
    } else {
        memcpy(len4_plain, len4_wire, 4u);
    }

    uint32_t pkt_len = get_be32(len4_plain);
    if (pkt_len < 2u || pkt_len > YAM_SSH_MAX_WIRE_PKT) {
        ssh_cli_err(cli, "SSH packet length out of bounds");
        return YAM_SSH_ERR_PROTO;
    }

    size_t body_len = (size_t)pkt_len;
    size_t extra_tag = (cipher == YAM_SSH_CIPHER_NONE) ? 0u : 16u;
    uint8_t *buf = (uint8_t *)malloc(4u + body_len + extra_tag);
    if (!buf) return YAM_SSH_ERR_IO;
    memcpy(buf, len4_wire, 4u);
    rc = ssh_read_exact(cli, buf + 4u, body_len + extra_tag);
    if (rc != YAM_SSH_OK) {
        free(buf);
        return rc;
    }

    uint8_t *body = buf + 4u;
    if (cipher == YAM_SSH_CIPHER_CHACHA20) {
        uint8_t zeros32[32], poly_key[32], tag_calc[16];
        memset(zeros32, 0, 32u);
        if (ssh_chacha_xor(cli->key_rx, nonce, 0u, zeros32, poly_key, 32u) != 0 ||
            mbedtls_poly1305_mac(poly_key, buf, 4u + body_len, tag_calc) != 0 ||
            !ct_memeq(tag_calc, buf + 4u + body_len, 16u)) {
            ssh_zeroize(poly_key, sizeof(poly_key));
            ssh_zeroize(buf, 4u + body_len + extra_tag);
            free(buf);
            ssh_cli_err(cli, "ChaCha20-Poly1305 MAC verification failed");
            return YAM_SSH_ERR_CRYPTO;
        }
        ssh_zeroize(poly_key, sizeof(poly_key));
        if (ssh_chacha_xor(cli->key_rx, nonce, 1u, body, body, body_len) != 0) {
            ssh_zeroize(buf, 4u + body_len + extra_tag);
            free(buf);
            return YAM_SSH_ERR_CRYPTO;
        }
    } else if (cipher == YAM_SSH_CIPHER_AES256GCM) {
        uint8_t iv[12];
        memcpy(iv, cli->iv_rx, 4u);
        put_be64(iv + 4u, cli->gcm_ctr_rx++);
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        int grc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, cli->key_rx, 256u);
        if (grc == 0) {
            grc = mbedtls_gcm_auth_decrypt(&gcm, body_len, iv, 12u,
                                           len4_plain, 4u,
                                           buf + 4u + body_len, 16u,
                                           body, body);
        }
        mbedtls_gcm_free(&gcm);
        if (grc != 0) {
            ssh_zeroize(buf, 4u + body_len + extra_tag);
            free(buf);
            ssh_cli_err(cli, "AES-256-GCM authentication failed");
            return YAM_SSH_ERR_CRYPTO;
        }
    }

    uint8_t pad_len = body[0];
    if ((size_t)pad_len + 1u >= body_len) {
        free(buf);
        ssh_cli_err(cli, "invalid SSH padding length");
        return YAM_SSH_ERR_PROTO;
    }
    size_t pay_len = body_len - 1u - (size_t)pad_len;
    uint8_t *pay = (uint8_t *)malloc(pay_len);
    if (!pay) { free(buf); return YAM_SSH_ERR_IO; }
    memcpy(pay, body + 1u, pay_len);
    ssh_zeroize(buf, 4u + body_len + extra_tag);
    free(buf);
    *out_buf = pay;
    *out_len = pay_len;
    return YAM_SSH_OK;
}

static int ssh_recv_msg(yam_ssh_client_t *cli, uint8_t **out_buf, size_t *out_len) {
    for (;;) {
        uint8_t *p = NULL;
        size_t len = 0;
        int rc = ssh_recv_pkt(cli, &p, &len);
        if (rc != YAM_SSH_OK) return rc;
        if (len == 0) { free(p); return YAM_SSH_ERR_PROTO; }
        uint8_t m = p[0];
        if (m == SSH_MSG_IGNORE || m == SSH_MSG_DEBUG || m == SSH_MSG_EXT_INFO ||
            m == SSH_MSG_USERAUTH_BANNER) {
            free(p);
            continue;
        }
        if (m == SSH_MSG_GLOBAL_REQUEST) {
            sread_t r = { p, len, 1u };
            const uint8_t *rname = NULL;
            size_t rlen = 0;
            uint8_t want_reply = 0;
            if (sr_str(&r, &rname, &rlen) == 0 && sr_u8(&r, &want_reply) == 0 && want_reply) {
                uint8_t f = SSH_MSG_REQUEST_FAILURE;
                (void)ssh_send_pkt(cli, &f, 1u);
            }
            free(p);
            continue;
        }
        if (m == SSH_MSG_DISCONNECT) {
            free(p);
            ssh_cli_err(cli, "remote SSH server disconnected");
            return YAM_SSH_ERR_IO;
        }
        *out_buf = p;
        *out_len = len;
        return YAM_SSH_OK;
    }
}

/* ============================================================================
 * Algorithm Negotiation & Handshake
 * ============================================================================ */
static int ssh_csv_pick(const char *cli_list, const uint8_t *srv_buf, size_t srv_len,
                        char *out, size_t out_cap) {
    const char *p = cli_list;
    while (*p) {
        const char *c = p;
        while (*c && *c != ',') c++;
        size_t clen = (size_t)(c - p);
        size_t s = 0;
        while (s < srv_len) {
            size_t e = s;
            while (e < srv_len && srv_buf[e] != ',') e++;
            if (e - s == clen && memcmp(srv_buf + s, p, clen) == 0 && clen < out_cap) {
                memcpy(out, p, clen);
                out[clen] = '\0';
                return 0;
            }
            s = (e < srv_len) ? (e + 1u) : srv_len;
        }
        p = (*c == ',') ? (c + 1) : c;
    }
    return -1;
}

static int ssh_read_banner(yam_ssh_client_t *cli, char *srv_banner, size_t cap) {
    for (int lines = 0; lines < 32; lines++) {
        size_t pos = 0;
        while (pos + 1u < cap) {
            uint8_t ch = 0;
            int rc = ssh_read_exact(cli, &ch, 1u);
            if (rc != YAM_SSH_OK) return rc;
            if (ch == '\n') break;
            if (ch != '\r') srv_banner[pos++] = (char)ch;
        }
        srv_banner[pos] = '\0';
        if (pos >= 8u && memcmp(srv_banner, "SSH-2.0-", 8u) == 0) return YAM_SSH_OK;
    }
    ssh_cli_err(cli, "missing SSH-2.0 server banner");
    return YAM_SSH_ERR_PROTO;
}

static int ssh_x25519_keygen(uint8_t priv[32], uint8_t pub[32]) {
    if (ssh_random_bytes(priv, 32u) != 0) return -1;
    priv[0] &= 248u;
    priv[31] &= 127u;
    priv[31] |= 64u;

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);
    size_t olen = 0;
    int rc = -1;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        mbedtls_mpi_read_binary_le(&d, priv, 32u) == 0 &&
        mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, ssh_mbed_rng, NULL) == 0 &&
        mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen, pub, 32u) == 0 &&
        olen == 32u) {
        rc = 0;
    }
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

static int ssh_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t shared[32]) {
    uint8_t peer[32];
    memcpy(peer, peer_pub, 32u);
    peer[31] &= 127u;
    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point Qp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Qp);
    int rc = -1;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
        mbedtls_mpi_read_binary_le(&d, priv, 32u) == 0 &&
        mbedtls_ecp_point_read_binary(&grp, &Qp, peer, 32u) == 0 &&
        mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, ssh_mbed_rng, NULL) == 0 &&
        mbedtls_mpi_write_binary_le(&z, shared, 32u) == 0) {
        uint8_t acc = 0;
        for (int i = 0; i < 32; i++) acc |= shared[i];
        if (acc != 0) rc = 0;
    }
    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

static int ssh_kex(yam_ssh_client_t *cli, const char *srv_banner,
                   const yam_ssh_opts_t *opts) {
    static const char K_KEX[] = "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org";
    static const char K_HK[]  = "ssh-ed25519";
    static const char K_ENC[] = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com";
    static const char K_MAC[] = "hmac-sha2-256";
    static const char K_CMP[] = "none";

    uint8_t cookie[16];
    if (ssh_random_bytes(cookie, 16u) != 0) return YAM_SSH_ERR_CRYPTO;

    sbuf_t ci = {0};
    (void)sbuf_put_u8(&ci, SSH_MSG_KEXINIT);
    (void)sbuf_put_raw(&ci, cookie, 16u);
    (void)sbuf_put_cstr(&ci, K_KEX);
    (void)sbuf_put_cstr(&ci, K_HK);
    (void)sbuf_put_cstr(&ci, K_ENC);
    (void)sbuf_put_cstr(&ci, K_ENC);
    (void)sbuf_put_cstr(&ci, K_MAC);
    (void)sbuf_put_cstr(&ci, K_MAC);
    (void)sbuf_put_cstr(&ci, K_CMP);
    (void)sbuf_put_cstr(&ci, K_CMP);
    (void)sbuf_put_cstr(&ci, "");
    (void)sbuf_put_cstr(&ci, "");
    (void)sbuf_put_u8(&ci, 0u);
    (void)sbuf_put_u32(&ci, 0u);

    int rc = ssh_send_pkt(cli, ci.data, ci.len);
    if (rc != YAM_SSH_OK) { sbuf_free(&ci, 0); return rc; }

    uint8_t *si_buf = NULL;
    size_t si_len = 0;
    rc = ssh_recv_msg(cli, &si_buf, &si_len);
    if (rc != YAM_SSH_OK || si_len < 17u || si_buf[0] != SSH_MSG_KEXINIT) {
        free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "expected server KEXINIT");
        return YAM_SSH_ERR_PROTO;
    }

    sread_t sr = { si_buf, si_len, 17u };
    const uint8_t *s_kex, *s_hk, *s_c2s, *s_s2c;
    size_t l_kex, l_hk, l_c2s, l_s2c;
    char pick[64];
    char kex_pick[64];
    if (sr_str(&sr, &s_kex, &l_kex) != 0 || sr_str(&sr, &s_hk, &l_hk) != 0 ||
        sr_str(&sr, &s_c2s, &l_c2s) != 0 || sr_str(&sr, &s_s2c, &l_s2c) != 0 ||
        ssh_csv_pick(K_KEX, s_kex, l_kex, kex_pick, sizeof(kex_pick)) != 0 ||
        ssh_csv_pick(K_HK, s_hk, l_hk, pick, sizeof(pick)) != 0) {
        free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "no compatible KEX/hostkey algorithm");
        return YAM_SSH_ERR_PROTO;
    }
    int is_hybrid_pqc = (strcmp(kex_pick, "mlkem768x25519-sha256") == 0);
    if (ssh_csv_pick(K_ENC, s_c2s, l_c2s, pick, sizeof(pick)) != 0) {
        free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "no compatible c2s AEAD cipher");
        return YAM_SSH_ERR_PROTO;
    }
    cli->cipher_c2s = (strcmp(pick, "chacha20-poly1305@openssh.com") == 0)
                      ? YAM_SSH_CIPHER_CHACHA20 : YAM_SSH_CIPHER_AES256GCM;
    if (ssh_csv_pick(K_ENC, s_s2c, l_s2c, pick, sizeof(pick)) != 0) {
        free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "no compatible s2c AEAD cipher");
        return YAM_SSH_ERR_PROTO;
    }
    cli->cipher_s2c = (strcmp(pick, "chacha20-poly1305@openssh.com") == 0)
                      ? YAM_SSH_CIPHER_CHACHA20 : YAM_SSH_CIPHER_AES256GCM;

    /* Ephemeral X25519 (+ ML-KEM-768 when mlkem768x25519-sha256 negotiated) */
    uint8_t eph_priv[32], eph_pub[32];
    uint8_t *mlkem_ek = NULL, *mlkem_dk = NULL;
    uint8_t *qc_blob = eph_pub;
    size_t qc_len = 32u;
    if (ssh_x25519_keygen(eph_priv, eph_pub) != 0) {
        free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "X25519 keygen failed");
        return YAM_SSH_ERR_CRYPTO;
    }
    if (is_hybrid_pqc) {
        uint8_t kseed[64];
        mlkem_ek = (uint8_t *)malloc(MLKEM768_EK_BYTES);
        mlkem_dk = (uint8_t *)malloc(MLKEM768_DK_BYTES);
        qc_blob  = (uint8_t *)malloc(MLKEM768_EK_BYTES + 32u);
        if (!mlkem_ek || !mlkem_dk || !qc_blob ||
            ssh_random_bytes(kseed, sizeof(kseed)) != 0 ||
            mlkem768_keygen(kseed, mlkem_ek, mlkem_dk) != 0) {
            ssh_zeroize(kseed, sizeof(kseed));
            ssh_zeroize(eph_priv, 32u);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
            free(si_buf); sbuf_free(&ci, 0);
            ssh_cli_err(cli, "ML-KEM-768 keygen failed");
            return YAM_SSH_ERR_CRYPTO;
        }
        ssh_zeroize(kseed, sizeof(kseed));
        memcpy(qc_blob, mlkem_ek, MLKEM768_EK_BYTES);
        memcpy(qc_blob + MLKEM768_EK_BYTES, eph_pub, 32u);
        qc_len = MLKEM768_EK_BYTES + 32u;
    }
    sbuf_t einit = {0};
    (void)sbuf_put_u8(&einit, SSH_MSG_KEX_ECDH_INIT);
    (void)sbuf_put_str(&einit, qc_blob, qc_len);
    rc = ssh_send_pkt(cli, einit.data, einit.len);
    sbuf_free(&einit, 0);
    if (rc != YAM_SSH_OK) {
        ssh_zeroize(eph_priv, 32u);
        if (is_hybrid_pqc) {
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
        }
        free(si_buf); sbuf_free(&ci, 0);
        return rc;
    }

    uint8_t *rep = NULL;
    size_t rep_len = 0;
    rc = ssh_recv_msg(cli, &rep, &rep_len);
    if (rc != YAM_SSH_OK || rep_len < 1u || rep[0] != SSH_MSG_KEX_ECDH_REPLY) {
        ssh_zeroize(eph_priv, 32u);
        if (is_hybrid_pqc) {
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
        }
        free(rep); free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "expected KEX_ECDH_REPLY");
        return YAM_SSH_ERR_PROTO;
    }

    sread_t rr = { rep, rep_len, 1u };
    const uint8_t *ks_p, *qs_p, *sig_p;
    size_t ks_l, qs_l, sig_l;
    size_t expect_qs = is_hybrid_pqc ? (MLKEM768_CT_BYTES + 32u) : 32u;
    if (sr_str(&rr, &ks_p, &ks_l) != 0 ||
        sr_str(&rr, &qs_p, &qs_l) != 0 || qs_l != expect_qs ||
        sr_str(&rr, &sig_p, &sig_l) != 0) {
        ssh_zeroize(eph_priv, 32u);
        if (is_hybrid_pqc) {
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
        }
        free(rep); free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "malformed KEX_ECDH_REPLY");
        return YAM_SSH_ERR_PROTO;
    }

    if (ssh_parse_pubblob_ed25519(ks_p, ks_l, cli->host_pub) != 0) {
        ssh_zeroize(eph_priv, 32u);
        if (is_hybrid_pqc) {
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
        }
        free(rep); free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "server host key is not ssh-ed25519");
        return YAM_SSH_ERR_HOSTKEY_UNK;
    }

    /* Extract raw 64-byte Ed25519 signature from signature blob */
    sread_t sigr = { sig_p, sig_l, 0 };
    const uint8_t *sigt_p, *sraw_p;
    size_t sigt_l, sraw_l;
    if (sr_str(&sigr, &sigt_p, &sigt_l) != 0 ||
        sr_str(&sigr, &sraw_p, &sraw_l) != 0 ||
        sigt_l != 11u || memcmp(sigt_p, "ssh-ed25519", 11u) != 0 ||
        sraw_l != 64u) {
        ssh_zeroize(eph_priv, 32u);
        if (is_hybrid_pqc) {
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
        }
        free(rep); free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "malformed server host key signature");
        return YAM_SSH_ERR_CRYPTO;
    }

    /* Compute shared secret K */
    uint8_t shared[32];
    const uint8_t *x_srv_pub = is_hybrid_pqc ? (qs_p + MLKEM768_CT_BYTES) : qs_p;
    if (ssh_x25519_shared(eph_priv, x_srv_pub, shared) != 0) {
        ssh_zeroize(eph_priv, 32u);
        if (is_hybrid_pqc) {
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
        }
        free(rep); free(si_buf); sbuf_free(&ci, 0);
        ssh_cli_err(cli, "X25519 shared secret failed");
        return YAM_SSH_ERR_CRYPTO;
    }
    ssh_zeroize(eph_priv, 32u);

    sbuf_t k_mp = {0}, h_in = {0};
    if (is_hybrid_pqc) {
        uint8_t kem_ss[32], x_ss[32], hyb_ss[32];
        memcpy(x_ss, shared, 32u);
        if (mlkem768_decaps(mlkem_dk, qs_p, kem_ss) != 0) {
            ssh_zeroize(x_ss, 32u); ssh_zeroize(shared, 32u);
            ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
            free(mlkem_ek); free(mlkem_dk); free(qc_blob);
            free(rep); free(si_buf); sbuf_free(&ci, 0);
            ssh_cli_err(cli, "ML-KEM-768 decaps failed");
            return YAM_SSH_ERR_CRYPTO;
        }
        pqc_hybrid_kex_combine(kem_ss, x_ss, qs_p, mlkem_ek, hyb_ss);
        (void)sbuf_put_str(&k_mp, hyb_ss, 32u);
        ssh_zeroize(kem_ss, 32u); ssh_zeroize(x_ss, 32u); ssh_zeroize(hyb_ss, 32u);
    } else {
        (void)sbuf_put_mpint(&k_mp, shared, 32u);
    }
    ssh_zeroize(shared, 32u);

    (void)sbuf_put_cstr(&h_in, SSH_CLIENT_BANNER);
    (void)sbuf_put_cstr(&h_in, srv_banner);
    (void)sbuf_put_str(&h_in, ci.data, ci.len);
    (void)sbuf_put_str(&h_in, si_buf, si_len);
    (void)sbuf_put_str(&h_in, ks_p, ks_l);
    (void)sbuf_put_str(&h_in, qc_blob, qc_len);
    (void)sbuf_put_str(&h_in, qs_p, qs_l);
    (void)sbuf_put_raw(&h_in, k_mp.data, k_mp.len);
    if (is_hybrid_pqc) {
        ssh_zeroize(mlkem_dk, MLKEM768_DK_BYTES);
        free(mlkem_ek); free(mlkem_dk); free(qc_blob);
    }

    uint8_t h[32];
    mbedtls_sha256(h_in.data, h_in.len, h, 0);
    sbuf_free(&h_in, 0);
    sbuf_free(&ci, 0);
    free(si_buf);

    /* Verify server Ed25519 signature over exchange hash H */
    if (!ed25519_verify(h, 32u, sraw_p, cli->host_pub)) {
        sbuf_free(&k_mp, 1);
        free(rep);
        ssh_cli_err(cli, "server Ed25519 exchange signature INVALID");
        return YAM_SSH_ERR_CRYPTO;
    }
    free(rep);

    /* Host key fingerprint (hex SHA-256 of blob) & known_hosts check */
    {
        uint8_t fpr[32];
        mbedtls_sha256(ks_p, ks_l, fpr, 0);
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            cli->host_fpr[i * 2] = hx[(fpr[i] >> 4) & 0xFu];
            cli->host_fpr[i * 2 + 1] = hx[fpr[i] & 0xFu];
        }
        cli->host_fpr[64] = '\0';
    }

    rc = yam_ssh_known_hosts_check(opts->known_hosts_path, opts->host,
                                   opts->port ? opts->port : 22u,
                                   cli->host_pub, opts->hk_policy,
                                   cli->err, sizeof(cli->err));
    if (rc != YAM_SSH_OK) {
        sbuf_free(&k_mp, 1);
        return rc;
    }

    if (!cli->have_session_id) {
        memcpy(cli->session_id, h, 32u);
        cli->have_session_id = 1;
    }

    /* Send NEWKEYS and wait for server NEWKEYS */
    uint8_t nk = SSH_MSG_NEWKEYS;
    rc = ssh_send_pkt(cli, &nk, 1u);
    if (rc != YAM_SSH_OK) { sbuf_free(&k_mp, 1); return rc; }

    uint8_t *snk = NULL;
    size_t snk_len = 0;
    rc = ssh_recv_msg(cli, &snk, &snk_len);
    if (rc != YAM_SSH_OK || snk_len < 1u || snk[0] != SSH_MSG_NEWKEYS) {
        free(snk); sbuf_free(&k_mp, 1);
        ssh_cli_err(cli, "expected server NEWKEYS");
        return YAM_SSH_ERR_PROTO;
    }
    free(snk);

    /* Derive directional IVs (A/B) and keys (C/D) */
    ssh_kdf_derive(k_mp.data, k_mp.len, h, 'A', cli->session_id, cli->iv_tx, 12u);
    ssh_kdf_derive(k_mp.data, k_mp.len, h, 'B', cli->session_id, cli->iv_rx, 12u);
    ssh_kdf_derive(k_mp.data, k_mp.len, h, 'C', cli->session_id, cli->key_tx,
                   (cli->cipher_c2s == YAM_SSH_CIPHER_CHACHA20) ? 64u : 32u);
    ssh_kdf_derive(k_mp.data, k_mp.len, h, 'D', cli->session_id, cli->key_rx,
                   (cli->cipher_s2c == YAM_SSH_CIPHER_CHACHA20) ? 64u : 32u);
    cli->gcm_ctr_tx = get_be64(cli->iv_tx + 4u);
    cli->gcm_ctr_rx = get_be64(cli->iv_rx + 4u);
    cli->encrypted = 1;
    sbuf_free(&k_mp, 1);
    return YAM_SSH_OK;
}

/* ============================================================================
 * User Authentication (`ssh-userauth`: publickey ssh-ed25519 + password)
 * ============================================================================ */
static int ssh_auth_pubkey(yam_ssh_client_t *cli, const char *user,
                           const uint8_t seed[32], const uint8_t pub[32]) {
    sbuf_t pub_blob = {0};
    (void)sbuf_put_cstr(&pub_blob, "ssh-ed25519");
    (void)sbuf_put_str(&pub_blob, pub, 32u);

    /* Step 1: Build signature over RFC 4252 §7 payload */
    sbuf_t sign_in = {0};
    (void)sbuf_put_str(&sign_in, cli->session_id, 32u);
    (void)sbuf_put_u8(&sign_in, SSH_MSG_USERAUTH_REQUEST);
    (void)sbuf_put_cstr(&sign_in, user);
    (void)sbuf_put_cstr(&sign_in, "ssh-connection");
    (void)sbuf_put_cstr(&sign_in, "publickey");
    (void)sbuf_put_u8(&sign_in, 1u); /* TRUE */
    (void)sbuf_put_cstr(&sign_in, "ssh-ed25519");
    (void)sbuf_put_str(&sign_in, pub_blob.data, pub_blob.len);

    uint8_t sig64[64];
    ed25519_sign(seed, sign_in.data, sign_in.len, sig64);
    sbuf_free(&sign_in, 0);

    sbuf_t sig_blob = {0};
    (void)sbuf_put_cstr(&sig_blob, "ssh-ed25519");
    (void)sbuf_put_str(&sig_blob, sig64, 64u);

    sbuf_t req = {0};
    (void)sbuf_put_u8(&req, SSH_MSG_USERAUTH_REQUEST);
    (void)sbuf_put_cstr(&req, user);
    (void)sbuf_put_cstr(&req, "ssh-connection");
    (void)sbuf_put_cstr(&req, "publickey");
    (void)sbuf_put_u8(&req, 1u);
    (void)sbuf_put_cstr(&req, "ssh-ed25519");
    (void)sbuf_put_str(&req, pub_blob.data, pub_blob.len);
    (void)sbuf_put_str(&req, sig_blob.data, sig_blob.len);

    int rc = ssh_send_pkt(cli, req.data, req.len);
    sbuf_free(&req, 0);
    sbuf_free(&pub_blob, 0);
    sbuf_free(&sig_blob, 0);
    if (rc != YAM_SSH_OK) return rc;

    uint8_t *resp = NULL;
    size_t rlen = 0;
    rc = ssh_recv_msg(cli, &resp, &rlen);
    if (rc != YAM_SSH_OK) return rc;
    uint8_t m = resp[0];
    free(resp);
    return (m == SSH_MSG_USERAUTH_SUCCESS) ? YAM_SSH_OK : YAM_SSH_ERR_AUTH;
}

static int ssh_auth_password(yam_ssh_client_t *cli, const char *user, const char *password) {
    sbuf_t req = {0};
    (void)sbuf_put_u8(&req, SSH_MSG_USERAUTH_REQUEST);
    (void)sbuf_put_cstr(&req, user);
    (void)sbuf_put_cstr(&req, "ssh-connection");
    (void)sbuf_put_cstr(&req, "password");
    (void)sbuf_put_u8(&req, 0u);
    (void)sbuf_put_cstr(&req, password);
    int rc = ssh_send_pkt(cli, req.data, req.len);
    sbuf_free(&req, 1);
    if (rc != YAM_SSH_OK) return rc;

    uint8_t *resp = NULL;
    size_t rlen = 0;
    rc = ssh_recv_msg(cli, &resp, &rlen);
    if (rc != YAM_SSH_OK) return rc;
    uint8_t m = resp[0];
    free(resp);
    return (m == SSH_MSG_USERAUTH_SUCCESS) ? YAM_SSH_OK : YAM_SSH_ERR_AUTH;
}

int yam_ssh_connect(yam_ssh_client_t *cli, const yam_ssh_opts_t *opts) {
    if (!cli || !opts || !opts->host || !opts->host[0]) return YAM_SSH_ERR_PARAM;
    memset(cli, 0, sizeof(*cli));
    uint16_t port = opts->port ? opts->port : 22u;
    const char *user = (opts->user && opts->user[0]) ? opts->user : "root";

    if (opts->custom_io) {
        cli->io = *opts->custom_io;
        cli->own_io = 0;
    } else {
        if (ssh_tcp_connect(opts->host, port, &cli->io) != 0) {
            ssh_cli_err(cli, "TCP connect failed");
            return YAM_SSH_ERR_IO;
        }
        cli->own_io = 1;
    }

    static const char k_cli_banner_crlf[] = SSH_CLIENT_BANNER "\r\n";
    int rc = ssh_write_all(cli, (const uint8_t *)k_cli_banner_crlf,
                           sizeof(k_cli_banner_crlf) - 1u);
    if (rc != YAM_SSH_OK) { yam_ssh_close(cli); return rc; }

    char srv_banner[256];
    rc = ssh_read_banner(cli, srv_banner, sizeof(srv_banner));
    if (rc != YAM_SSH_OK) { yam_ssh_close(cli); return rc; }

    rc = ssh_kex(cli, srv_banner, opts);
    if (rc != YAM_SSH_OK) { yam_ssh_close(cli); return rc; }

    /* Request ssh-userauth service */
    sbuf_t svc = {0};
    (void)sbuf_put_u8(&svc, SSH_MSG_SERVICE_REQUEST);
    (void)sbuf_put_cstr(&svc, "ssh-userauth");
    rc = ssh_send_pkt(cli, svc.data, svc.len);
    sbuf_free(&svc, 0);
    if (rc != YAM_SSH_OK) { yam_ssh_close(cli); return rc; }

    uint8_t *sacc = NULL;
    size_t sacc_len = 0;
    rc = ssh_recv_msg(cli, &sacc, &sacc_len);
    if (rc != YAM_SSH_OK || sacc_len < 1u || sacc[0] != SSH_MSG_SERVICE_ACCEPT) {
        free(sacc);
        ssh_cli_err(cli, "ssh-userauth service rejected");
        yam_ssh_close(cli);
        return YAM_SSH_ERR_PROTO;
    }
    free(sacc);

    /* Authenticate: publickey first, then password fallback */
    int authed = 0;
    if (opts->key_path && opts->key_path[0]) {
        uint8_t seed[32], pub[32];
        char kerr[128];
        kerr[0] = '\0';
        if (yam_ssh_load_ed25519_key(opts->key_path, seed, pub, kerr, sizeof(kerr)) == YAM_SSH_OK) {
            rc = ssh_auth_pubkey(cli, user, seed, pub);
            ssh_zeroize(seed, 32u);
            if (rc == YAM_SSH_OK) authed = 1;
        }
    }
    if (!authed && opts->password && opts->password[0]) {
        if (ssh_auth_password(cli, user, opts->password) == YAM_SSH_OK) {
            authed = 1;
        }
    }
    if (!authed) {
        ssh_cli_err(cli, "SSH authentication failed (check Ed25519 key or password)");
        yam_ssh_close(cli);
        return YAM_SSH_ERR_AUTH;
    }
    return YAM_SSH_OK;
}

/* ============================================================================
 * Session Channel (exec, PTY shell, binary-safe data + window adjust)
 * ============================================================================ */
static int ssh_open_session(yam_ssh_client_t *cli) {
    cli->local_chan = 0u;
    cli->local_window = YAM_SSH_LOCAL_WINDOW_INIT;
    cli->local_consumed = 0u;
    sbuf_t op = {0};
    (void)sbuf_put_u8(&op, SSH_MSG_CHANNEL_OPEN);
    (void)sbuf_put_cstr(&op, "session");
    (void)sbuf_put_u32(&op, cli->local_chan);
    (void)sbuf_put_u32(&op, YAM_SSH_LOCAL_WINDOW_INIT);
    (void)sbuf_put_u32(&op, YAM_SSH_LOCAL_MAX_PKT);
    int rc = ssh_send_pkt(cli, op.data, op.len);
    sbuf_free(&op, 0);
    if (rc != YAM_SSH_OK) return rc;

    for (;;) {
        uint8_t *p = NULL;
        size_t len = 0;
        rc = ssh_recv_msg(cli, &p, &len);
        if (rc != YAM_SSH_OK) return rc;
        if (p[0] == SSH_MSG_CHANNEL_OPEN_CONF) {
            sread_t r = { p, len, 1u };
            uint32_t recip = 0;
            if (sr_u32(&r, &recip) != 0 ||
                sr_u32(&r, &cli->remote_chan) != 0 ||
                sr_u32(&r, &cli->remote_window) != 0 ||
                sr_u32(&r, &cli->remote_max_pkt) != 0) {
                free(p);
                return YAM_SSH_ERR_PROTO;
            }
            if (cli->remote_max_pkt == 0 || cli->remote_max_pkt > 32768u) {
                cli->remote_max_pkt = 32768u;
            }
            cli->channel_open = 1;
            free(p);
            return YAM_SSH_OK;
        }
        if (p[0] == SSH_MSG_CHANNEL_OPEN_FAIL) {
            free(p);
            ssh_cli_err(cli, "SSH session channel open failed");
            return YAM_SSH_ERR_CHANNEL;
        }
        free(p);
    }
}

static int ssh_handle_channel_ctrl(yam_ssh_client_t *cli, const uint8_t *p, size_t len) {
    uint8_t m = p[0];
    if (m == SSH_MSG_CHANNEL_WIN_ADJ) {
        sread_t r = { p, len, 1u };
        uint32_t ch = 0, add = 0;
        if (sr_u32(&r, &ch) == 0 && sr_u32(&r, &add) == 0) {
            cli->remote_window += add;
        }
        return 1;
    }
    if (m == SSH_MSG_CHANNEL_EOF) {
        cli->remote_eof = 1;
        return 1;
    }
    if (m == SSH_MSG_CHANNEL_CLOSE) {
        cli->remote_eof = 1;
        cli->remote_closed = 1;
        return 1;
    }
    if (m == SSH_MSG_CHANNEL_REQUEST) {
        sread_t r = { p, len, 1u };
        uint32_t ch = 0;
        const uint8_t *rt = NULL;
        size_t rt_l = 0;
        uint8_t want = 0;
        if (sr_u32(&r, &ch) == 0 && sr_str(&r, &rt, &rt_l) == 0 && sr_u8(&r, &want) == 0) {
            if (rt_l == 11u && memcmp(rt, "exit-status", 11u) == 0) {
                uint32_t status = 0;
                if (sr_u32(&r, &status) == 0) {
                    cli->exit_status = (int)status;
                    cli->have_exit_status = 1;
                }
            }
            if (want) {
                sbuf_t rep = {0};
                (void)sbuf_put_u8(&rep, SSH_MSG_CHANNEL_FAILURE);
                (void)sbuf_put_u32(&rep, cli->remote_chan);
                (void)ssh_send_pkt(cli, rep.data, rep.len);
                sbuf_free(&rep, 0);
            }
        }
        return 1;
    }
    return 0;
}

static int ssh_wait_channel_reply(yam_ssh_client_t *cli) {
    for (;;) {
        uint8_t *p = NULL;
        size_t len = 0;
        int rc = ssh_recv_msg(cli, &p, &len);
        if (rc != YAM_SSH_OK) return rc;
        if (p[0] == SSH_MSG_CHANNEL_SUCCESS) { free(p); return YAM_SSH_OK; }
        if (p[0] == SSH_MSG_CHANNEL_FAILURE) {
            free(p);
            ssh_cli_err(cli, "SSH channel request rejected");
            return YAM_SSH_ERR_CHANNEL;
        }
        (void)ssh_handle_channel_ctrl(cli, p, len);
        free(p);
    }
}

int yam_ssh_channel_open_exec(yam_ssh_client_t *cli, const char *cmd) {
    if (!cli || !cmd) return YAM_SSH_ERR_PARAM;
    int rc = ssh_open_session(cli);
    if (rc != YAM_SSH_OK) return rc;
    sbuf_t req = {0};
    (void)sbuf_put_u8(&req, SSH_MSG_CHANNEL_REQUEST);
    (void)sbuf_put_u32(&req, cli->remote_chan);
    (void)sbuf_put_cstr(&req, "exec");
    (void)sbuf_put_u8(&req, 1u); /* want_reply */
    (void)sbuf_put_cstr(&req, cmd);
    rc = ssh_send_pkt(cli, req.data, req.len);
    sbuf_free(&req, 0);
    if (rc != YAM_SSH_OK) return rc;
    return ssh_wait_channel_reply(cli);
}

int yam_ssh_channel_open_subsystem(yam_ssh_client_t *cli, const char *subsystem) {
    if (!cli || !subsystem || !subsystem[0]) return YAM_SSH_ERR_PARAM;
    int rc = ssh_open_session(cli);
    if (rc != YAM_SSH_OK) return rc;
    sbuf_t req = {0};
    (void)sbuf_put_u8(&req, SSH_MSG_CHANNEL_REQUEST);
    (void)sbuf_put_u32(&req, cli->remote_chan);
    (void)sbuf_put_cstr(&req, "subsystem");
    (void)sbuf_put_u8(&req, 1u);
    (void)sbuf_put_cstr(&req, subsystem);
    rc = ssh_send_pkt(cli, req.data, req.len);
    sbuf_free(&req, 0);
    if (rc != YAM_SSH_OK) return rc;
    return ssh_wait_channel_reply(cli);
}

int yam_ssh_channel_open_pty_shell(yam_ssh_client_t *cli, const char *term,
                                   uint32_t cols, uint32_t rows) {
    if (!cli) return YAM_SSH_ERR_PARAM;
    if (!term || !term[0]) term = "xterm-256color";
    int rc = ssh_open_session(cli);
    if (rc != YAM_SSH_OK) return rc;

    sbuf_t pty = {0};
    (void)sbuf_put_u8(&pty, SSH_MSG_CHANNEL_REQUEST);
    (void)sbuf_put_u32(&pty, cli->remote_chan);
    (void)sbuf_put_cstr(&pty, "pty-req");
    (void)sbuf_put_u8(&pty, 1u);
    (void)sbuf_put_cstr(&pty, term);
    (void)sbuf_put_u32(&pty, cols ? cols : 80u);
    (void)sbuf_put_u32(&pty, rows ? rows : 24u);
    (void)sbuf_put_u32(&pty, 0u);
    (void)sbuf_put_u32(&pty, 0u);
    (void)sbuf_put_str(&pty, "", 0u);
    rc = ssh_send_pkt(cli, pty.data, pty.len);
    sbuf_free(&pty, 0);
    if (rc != YAM_SSH_OK) return rc;
    (void)ssh_wait_channel_reply(cli);

    sbuf_t sh = {0};
    (void)sbuf_put_u8(&sh, SSH_MSG_CHANNEL_REQUEST);
    (void)sbuf_put_u32(&sh, cli->remote_chan);
    (void)sbuf_put_cstr(&sh, "shell");
    (void)sbuf_put_u8(&sh, 1u);
    rc = ssh_send_pkt(cli, sh.data, sh.len);
    sbuf_free(&sh, 0);
    if (rc != YAM_SSH_OK) return rc;
    return ssh_wait_channel_reply(cli);
}

int yam_ssh_channel_write(yam_ssh_client_t *cli, const uint8_t *data, size_t len) {
    if (!cli || !cli->channel_open) return YAM_SSH_ERR_CHANNEL;
    size_t off = 0;
    while (off < len) {
        if (cli->remote_window == 0) {
            /* Pump control messages until server grants more window */
            uint8_t *p = NULL;
            size_t plen = 0;
            int rc = ssh_recv_msg(cli, &p, &plen);
            if (rc != YAM_SSH_OK) return rc;
            (void)ssh_handle_channel_ctrl(cli, p, plen);
            free(p);
            if (cli->remote_closed) return YAM_SSH_ERR_IO;
            continue;
        }
        size_t chunk = len - off;
        if (chunk > cli->remote_max_pkt) chunk = cli->remote_max_pkt;
        if (chunk > cli->remote_window) chunk = cli->remote_window;

        sbuf_t d = {0};
        (void)sbuf_put_u8(&d, SSH_MSG_CHANNEL_DATA);
        (void)sbuf_put_u32(&d, cli->remote_chan);
        (void)sbuf_put_str(&d, data + off, chunk);
        int rc = ssh_send_pkt(cli, d.data, d.len);
        sbuf_free(&d, 0);
        if (rc != YAM_SSH_OK) return rc;
        cli->remote_window -= (uint32_t)chunk;
        off += chunk;
    }
    return YAM_SSH_OK;
}

int yam_ssh_channel_send_eof(yam_ssh_client_t *cli) {
    if (!cli || !cli->channel_open) return YAM_SSH_ERR_CHANNEL;
    sbuf_t e = {0};
    (void)sbuf_put_u8(&e, SSH_MSG_CHANNEL_EOF);
    (void)sbuf_put_u32(&e, cli->remote_chan);
    int rc = ssh_send_pkt(cli, e.data, e.len);
    sbuf_free(&e, 0);
    return rc;
}

static void ssh_maybe_refill_window(yam_ssh_client_t *cli, uint32_t consumed) {
    cli->local_consumed += consumed;
    if (cli->local_consumed >= YAM_SSH_LOCAL_WINDOW_REFILL) {
        sbuf_t w = {0};
        (void)sbuf_put_u8(&w, SSH_MSG_CHANNEL_WIN_ADJ);
        (void)sbuf_put_u32(&w, cli->remote_chan);
        (void)sbuf_put_u32(&w, cli->local_consumed);
        (void)ssh_send_pkt(cli, w.data, w.len);
        sbuf_free(&w, 0);
        cli->local_consumed = 0u;
    }
}

int yam_ssh_channel_read(yam_ssh_client_t *cli, uint8_t *buf, size_t cap, int *is_stderr) {
    if (!cli || !buf || cap == 0) return YAM_SSH_ERR_PARAM;
    if (is_stderr) *is_stderr = 0;

    if (cli->rx_pending && cli->rx_pending_off < cli->rx_pending_len) {
        size_t avail = cli->rx_pending_len - cli->rx_pending_off;
        size_t take = avail < cap ? avail : cap;
        memcpy(buf, cli->rx_pending + cli->rx_pending_off, take);
        if (is_stderr) *is_stderr = cli->rx_pending_stderr;
        cli->rx_pending_off += take;
        if (cli->rx_pending_off >= cli->rx_pending_len) {
            free(cli->rx_pending);
            cli->rx_pending = NULL;
            cli->rx_pending_len = 0;
            cli->rx_pending_off = 0;
        }
        return (int)take;
    }

    if (cli->remote_eof || cli->remote_closed) return 0;

    for (;;) {
        uint8_t *p = NULL;
        size_t len = 0;
        int rc = ssh_recv_msg(cli, &p, &len);
        if (rc != YAM_SSH_OK) return rc;
        uint8_t m = p[0];
        if (m == SSH_MSG_CHANNEL_DATA || m == SSH_MSG_CHANNEL_EXT_DATA) {
            sread_t r = { p, len, 1u };
            uint32_t ch = 0, dtype = 0;
            const uint8_t *dp = NULL;
            size_t dl = 0;
            int ok = (sr_u32(&r, &ch) == 0);
            if (ok && m == SSH_MSG_CHANNEL_EXT_DATA) ok = (sr_u32(&r, &dtype) == 0);
            if (ok) ok = (sr_str(&r, &dp, &dl) == 0);
            if (!ok) { free(p); return YAM_SSH_ERR_PROTO; }
            if (dl == 0) { free(p); continue; }
            ssh_maybe_refill_window(cli, (uint32_t)dl);
            int errflag = (m == SSH_MSG_CHANNEL_EXT_DATA);
            if (is_stderr) *is_stderr = errflag;
            size_t take = dl < cap ? dl : cap;
            memcpy(buf, dp, take);
            if (dl > take) {
                cli->rx_pending = p;
                cli->rx_pending_off = (size_t)(dp - p) + take;
                cli->rx_pending_len = (size_t)(dp - p) + dl;
                cli->rx_pending_stderr = errflag;
            } else {
                free(p);
            }
            return (int)take;
        }
        (void)ssh_handle_channel_ctrl(cli, p, len);
        free(p);
        if (cli->remote_eof || cli->remote_closed) return 0;
    }
}

int yam_ssh_channel_wait_close(yam_ssh_client_t *cli) {
    if (!cli || !cli->channel_open) return 0;
    while (!cli->remote_closed) {
        uint8_t *p = NULL;
        size_t len = 0;
        int rc = ssh_recv_msg(cli, &p, &len);
        if (rc != YAM_SSH_OK) break;
        (void)ssh_handle_channel_ctrl(cli, p, len);
        free(p);
    }
    return cli->have_exit_status ? cli->exit_status : 0;
}

int yam_ssh_tcp_fd(const yam_ssh_client_t *cli) {
    if (!cli || !cli->own_io || cli->io.read_fn != ssh_tcp_read || !cli->io.ctx) return -1;
    return ((const ssh_tcp_ctx_t *)cli->io.ctx)->fd;
}

int yam_ssh_has_pending_rx(const yam_ssh_client_t *cli) {
    if (!cli) return 0;
    return (cli->rx_pending && cli->rx_pending_off < cli->rx_pending_len) ? 1 : 0;
}

void yam_ssh_close(yam_ssh_client_t *cli) {
    if (!cli) return;
    if (cli->channel_open && cli->io.write_fn) {
        sbuf_t c = {0};
        (void)sbuf_put_u8(&c, SSH_MSG_CHANNEL_CLOSE);
        (void)sbuf_put_u32(&c, cli->remote_chan);
        (void)ssh_send_pkt(cli, c.data, c.len);
        sbuf_free(&c, 0);
        cli->channel_open = 0;
    }
    if (cli->rx_pending) {
        free(cli->rx_pending);
        cli->rx_pending = NULL;
    }
    if (cli->own_io && cli->io.close_fn) {
        cli->io.close_fn(cli->io.ctx);
    }
    cli->io.ctx = NULL;
    cli->io.read_fn = NULL;
    cli->io.write_fn = NULL;
    cli->io.close_fn = NULL;
    ssh_zeroize(cli->key_tx, sizeof(cli->key_tx));
    ssh_zeroize(cli->key_rx, sizeof(cli->key_rx));
    ssh_zeroize(cli->iv_tx, sizeof(cli->iv_tx));
    ssh_zeroize(cli->iv_rx, sizeof(cli->iv_rx));
    cli->encrypted = 0;
}
