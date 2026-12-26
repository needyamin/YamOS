/* YamOS YamTunnel PAL bridge
 * WireGuard control plane, Docker policy, YamFilter rules with dst_ip,
 * AF_UNIX / TCP HTTP client, and certificate-pinned HTTPS 1.3 client.
 */
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdbool.h>
void *memset(void *dst, int c, size_t n);
void *malloc(size_t size);
void *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
char *strstr(const char *haystack, const char *needle);
#include "../libyam/syscall.h"
#include "../services/dockerproxy/docker_policy.h"
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include "mbedtls/sha256.h"
#include "mbedtls/platform_util.h"

extern int close(int fd);
extern int64_t yam_pal_tls_cli_connect(const char *ip_str, int64_t port, const char *sni, const char *ca_path);
extern const char *yam_pal_tls_peer_cert_sha256(int64_t ssl_id);
extern const char *yam_pal_tls_read_str(int64_t ssl_id, int64_t max_bytes);
extern int64_t yam_pal_tls_read_bin(int64_t ssl_id, uint8_t *dst, int64_t max_bytes);
extern int64_t yam_pal_tls_write_str(int64_t ssl_id, const char *s);
extern int64_t yam_pal_tls_close(int64_t ssl_id);
extern const char *yam_pal_crypto_x25519_keypair(const char *priv_hex);

static char g_p11_buf_a[262144];
static char g_p11_buf_b[262144];
static int  g_p11_buf_sel = 0;

static char *p11_alloc_buf(size_t cap) {
    /* Keep a pool of reusable static buffers so returned strings survive until next call. */
    (void)cap;
    g_p11_buf_sel = (g_p11_buf_sel + 1) & 3;
    switch (g_p11_buf_sel) {
        case 0: return g_p11_buf_a;
        case 1: return g_p11_buf_b;
        default: {
            /* Rotate two heap-backed scratch slots for concurrent client calls. */
            static char *heap_slots[2] = { NULL, NULL };
            int h = (g_p11_buf_sel - 2);
            if (!heap_slots[h]) heap_slots[h] = (char *)malloc(262144u);
            return heap_slots[h] ? heap_slots[h] : g_p11_buf_a;
        }
    }
}

static void p11_append_str(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) return;
    while (*s && *pos + 1 < cap) dst[(*pos)++] = *s++;
    dst[*pos] = 0;
}

static void p11_append_u64(char *dst, size_t cap, size_t *pos, uint64_t v) {
    char rev[24];
    int r = 0;
    if (v == 0) { rev[r++] = '0'; }
    while (v > 0) { rev[r++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    while (r > 0 && *pos + 1 < cap) dst[(*pos)++] = rev[--r];
    dst[*pos] = 0;
}

static void p11_append_i64(char *dst, size_t cap, size_t *pos, int64_t v) {
    if (v < 0) {
        if (*pos + 1 < cap) dst[(*pos)++] = '-';
        dst[*pos] = 0;
        uint64_t uv = (uint64_t)(-(v + 1)) + 1ULL;
        p11_append_u64(dst, cap, pos, uv);
    } else {
        p11_append_u64(dst, cap, pos, (uint64_t)v);
    }
}

static void p11_hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char hd[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = hd[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = hd[in[i] & 0xF];
    }
    out[n * 2] = 0;
}

static int p11_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int p11_hex_decode(const char *s, uint8_t *out, size_t max) {
    if (!s) return -1;
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > max) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = p11_hex_val(s[i * 2]);
        int lo = p11_hex_val(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static int p11_ct_strcmp(const char *a, const char *b) {
    volatile unsigned char diff = 0;
    size_t i = 0;
    for (; a[i] && b[i]; i++) diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return diff == 0 ? 0 : 1;
}

/* ---------------- WireGuard control plane (p5-1) ---------------- */

int64_t yam_pal_wg_config(const char *priv_hex, int64_t listen_port, uint32_t ip,
                          int64_t prefix, uint32_t ns_id, int64_t flags) {
    uint8_t priv[32];
    if (p11_hex_decode(priv_hex, priv, 32) != 32) return -1;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.wg_privkey, priv, 32);
    arg.u1 = (uint32_t)listen_port;
    arg.u2 = ip;
    arg.u3 = (uint32_t)prefix;
    arg.u4 = ns_id;
    arg.wg_flags = (uint16_t)flags;
    int64_t rc = (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_CONFIG, (uint64_t)(uintptr_t)&arg, 0);
    mbedtls_platform_zeroize(priv, sizeof(priv));
    if (rc != 0) return rc;
    return (int64_t)arg.out1;
}

int64_t yam_pal_wg_add_peer(const char *pub_hex, const char *psk_hex,
                            uint32_t allowed_ip, uint32_t allowed_mask,
                            uint32_t endpoint_ip, uint16_t endpoint_port,
                            int64_t keepalive_s) {
    uint8_t pub[32], psk[32];
    memset(psk, 0, sizeof(psk));
    if (p11_hex_decode(pub_hex, pub, 32) != 32) return -1;
    if (psk_hex && psk_hex[0]) {
        if (p11_hex_decode(psk_hex, psk, 32) != 32) return -1;
    }
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.wg_peer, pub, 32);
    memcpy(arg.wg_psk, psk, 32);
    arg.wg_allowed_ip = allowed_ip;
    arg.wg_allowed_mask = allowed_mask;
    arg.wg_endpoint_ip = endpoint_ip;
    arg.wg_endpoint_port = endpoint_port;
    arg.u1 = (uint32_t)keepalive_s;
    int64_t rc = (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_ADD_PEER, (uint64_t)(uintptr_t)&arg, 0);
    mbedtls_platform_zeroize(psk, sizeof(psk));
    return rc;
}

int64_t yam_pal_wg_del_peer(const char *pub_hex) {
    uint8_t pub[32];
    if (p11_hex_decode(pub_hex, pub, 32) != 32) return -1;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.wg_peer, pub, 32);
    return (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_DEL_PEER, (uint64_t)(uintptr_t)&arg, 0);
}

int64_t yam_pal_wg_disable(void) {
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    return (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_DISABLE, (uint64_t)(uintptr_t)&arg, 0);
}

int64_t yam_pal_wg_handshake(const char *pub_hex) {
    uint8_t pub[32];
    if (p11_hex_decode(pub_hex, pub, 32) != 32) return -1;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.wg_peer, pub, 32);
    return (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_HANDSHAKE, (uint64_t)(uintptr_t)&arg, 0);
}

const char *yam_pal_wg_pubkey_hex(const char *priv_hex) {
    const char *kp = yam_pal_crypto_x25519_keypair(priv_hex);
    if (!kp || strlen(kp) < 129) return "";
    char *out = p11_alloc_buf(64);
    memcpy(out, kp + 65, 64);
    out[64] = 0;
    return out;
}

const char *yam_pal_wg_stats_json(void) {
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    int64_t rc = (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_STATS, (uint64_t)(uintptr_t)&arg, 0);
    char *out = p11_alloc_buf(256);
    size_t pos = 0;
    out[0] = 0;
    p11_append_str(out, 256, &pos, "{\"ok\":");
    p11_append_i64(out, 256, &pos, rc);
    p11_append_str(out, 256, &pos, ",\"enabled\":");
    p11_append_u64(out, 256, &pos, arg.out1);
    p11_append_str(out, 256, &pos, ",\"peers\":");
    p11_append_u64(out, 256, &pos, arg.out2);
    p11_append_str(out, 256, &pos, ",\"tx_pkts\":");
    p11_append_u64(out, 256, &pos, arg.out3);
    p11_append_str(out, 256, &pos, ",\"rx_pkts\":");
    p11_append_u64(out, 256, &pos, arg.out4);
    p11_append_str(out, 256, &pos, ",\"tx_bytes\":");
    p11_append_u64(out, 256, &pos, arg.out5);
    p11_append_str(out, 256, &pos, ",\"rx_bytes\":");
    p11_append_u64(out, 256, &pos, arg.out6);
    p11_append_str(out, 256, &pos, ",\"replay_drops\":");
    p11_append_u64(out, 256, &pos, arg.out7);
    p11_append_str(out, 256, &pos, ",\"handshakes\":");
    p11_append_u64(out, 256, &pos, arg.out8);
    p11_append_str(out, 256, &pos, "}");
    return out;
}

const char *yam_pal_wg_loopback_test(void) {
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    int64_t rc = (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_LOOPBACK_TEST, (uint64_t)(uintptr_t)&arg, 0);
    char *out = p11_alloc_buf(256);
    size_t pos = 0;
    out[0] = 0;
    p11_append_i64(out, 256, &pos, rc);
    p11_append_str(out, 256, &pos, ":");
    p11_append_u64(out, 256, &pos, arg.out1);
    p11_append_str(out, 256, &pos, ":");
    p11_append_u64(out, 256, &pos, arg.out2 & 0xFFu);
    p11_append_str(out, 256, &pos, ":");
    p11_append_u64(out, 256, &pos, arg.out2 >> 8);
    return out;
}

int64_t yam_pal_wg_selftest(void) {
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    int64_t rc = (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_SELFTEST, (uint64_t)(uintptr_t)&arg, 0);
    return rc == 0 ? (int64_t)arg.out1 : -1;
}

/* ---------------- Connector policy (p5-4, p5-5) ---------------- */

int64_t yam_pal_docker_policy_check(const char *method, const char *path, int64_t allow_control) {
    return yam_docker_policy_check(method, path, (int)allow_control);
}
const char *yam_pal_docker_policy_reason(int64_t code) {
    return yam_docker_policy_reason((int)code);
}
int64_t yam_pal_docker_socket_valid(const char *path) {
    return yam_docker_socket_valid(path);
}
int64_t yam_pal_docker_endpoint_valid(const char *endpoint, const char *pin) {
    return yam_docker_endpoint_valid(endpoint, pin);
}
int64_t yam_pal_docker_create_body_safe(const char *json_body) {
    return yam_docker_create_body_safe(json_body);
}

const char *yam_pal_p11_sha256_hex(const char *text) {
    uint8_t dig[32];
    mbedtls_sha256((const unsigned char *)(text ? text : ""), text ? strlen(text) : 0, dig, 0);
    char *out = p11_alloc_buf(64);
    p11_hex_encode(dig, 32, out);
    mbedtls_platform_zeroize(dig, sizeof(dig));
    return out;
}

/* ---------------- YamFilter full-rule helpers (p5-7) ---------------- */

int64_t yam_pal_yfw_add_rule_full(int64_t action, int64_t dir, int64_t proto,
                                  uint32_t src_ip, uint32_t src_mask,
                                  uint32_t dst_ip, uint32_t dst_mask,
                                  int64_t dst_port, int64_t rate_pps, int64_t burst) {
    yam_yfw_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.rule.action = (uint8_t)action;
    arg.rule.dir = (uint8_t)dir;
    arg.rule.proto = (uint8_t)proto;
    arg.rule.src_ip = src_ip;
    arg.rule.src_mask = src_mask;
    arg.rule.dst_ip = dst_ip;
    arg.rule.dst_mask = dst_mask;
    arg.rule.dst_port = (uint16_t)dst_port;
    arg.rule.rate_pps = (uint16_t)rate_pps;
    arg.rule.burst = (uint32_t)burst;
    arg.rule.vlan_id = 0xFFFFu;
    return (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_ADD_RULE, (uint64_t)(uintptr_t)&arg, 0, 0);
}

int64_t yam_pal_yfw_test_packet(int64_t dir, int64_t proto, uint32_t src_ip, uint32_t dst_ip, int64_t dport) {
    yam_yfw_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.rule.dir = (uint8_t)dir;
    arg.rule.proto = (uint8_t)proto;
    arg.rule.src_ip = src_ip;
    arg.rule.dst_ip = dst_ip;
    arg.rule.dst_port = (uint16_t)dport;
    arg.rule.vlan_id = 0xFFFFu;
    return (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_TEST_PKT, (uint64_t)(uintptr_t)&arg, 0, 0);
}

/* ---------------- Docker Unix-socket HTTP client (p5-4) ---------------- */

const char *yam_pal_tunnel_unix_request(const char *sock_path, const char *req_str, int64_t max_bytes) {
    char *out = p11_alloc_buf(262144);
    out[0] = 0;
    if (!sock_path || !req_str) return "ERR:arg";
    if (!yam_docker_socket_valid(sock_path)) return "ERR:socket_path_policy";
    if (max_bytes <= 0 || max_bytes > 250000) max_bytes = 131072;

    int fd = (int)(int64_t)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, 1 | 0x800 /* SOCK_STREAM | SOCK_NONBLOCK */, 0);
    if (fd < 0) return "ERR:socket";
    struct { uint16_t family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    sa.family = 1;
    size_t sl = strlen(sock_path);
    if (sl > 107) { close(fd); return "ERR:path_len"; }
    memcpy(sa.path, sock_path, sl + 1);
    int64_t crc = (int64_t)syscall3(SYS_CONNECT, (uint64_t)fd, (uint64_t)(uintptr_t)&sa, sizeof(sa));
    if (crc < 0) { close(fd); return "ERR:connect"; }

    size_t rlen = strlen(req_str);
    size_t sent = 0;
    while (sent < rlen) {
        int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(req_str + sent),
                                      rlen - sent, 0, 0, 0);
        if (w <= 0) { close(fd); return "ERR:write"; }
        sent += (size_t)w;
    }

    size_t tot = 0;
    int idle_rounds = 0;
    while (tot < (size_t)max_bytes) {
        char tmp[8192];
        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)tmp,
                                      sizeof(tmp), 0, 0, 0);
        if (n > 0) {
            size_t copy = (size_t)n;
            if (tot + copy >= (size_t)max_bytes) copy = (size_t)max_bytes - tot - 1;
            memcpy(out + tot, tmp, copy);
            tot += copy;
            out[tot] = 0;
            idle_rounds = 0;
            /* Stop once complete HTTP/1.1 body (Content-Length satisfied) received */
            char *hdr_end = strstr(out, "\r\n\r\n");
            if (hdr_end) {
                const char *clp = strstr(out, "Content-Length:");
                if (!clp) clp = strstr(out, "content-length:");
                if (clp && clp < hdr_end) {
                    long clen = 0;
                    const char *p = clp + 15;
                    while (*p == ' ') p++;
                    while (*p >= '0' && *p <= '9') clen = clen * 10 + (*p++ - '0');
                    size_t hdrlen = (size_t)(hdr_end + 4 - out);
                    if ((long)(tot - hdrlen) >= clen) break;
                } else if (strstr(out, "Transfer-Encoding: chunked")) {
                    if (strstr(hdr_end + 4, "0\r\n\r\n")) break;
                }
            }
        } else if (n == 0) {
            break; /* EOF */
        } else {
            /* Nonblocking fd returns -EAGAIN while waiting: bounded spin */
            idle_rounds++;
            if (idle_rounds > 2000000) break;
            syscall1(SYS_YIELD, 0);
        }
    }
    close(fd);
    return out;
}

/* ---------------- Pinned HTTPS 1.3 client (Docker TLS :2376) ---------------- */

const char *yam_pal_tunnel_pinned_https(const char *ip_str, int64_t port, const char *sni,
                                        const char *pin_sha256_hex, const char *req_str,
                                        int64_t max_bytes) {
    char *out = p11_alloc_buf(262144);
    out[0] = 0;
    if (!ip_str || !req_str || !pin_sha256_hex || strlen(pin_sha256_hex) != 64) return "ERR:pin_required";
    if (max_bytes <= 0 || max_bytes > 250000) max_bytes = 131072;

    int64_t ssl = yam_pal_tls_cli_connect(ip_str, port, sni, "");
    if (ssl <= 0) return "ERR:tls_connect";

    const char *fpr = yam_pal_tls_peer_cert_sha256(ssl);
    if (!fpr || !fpr[0] || p11_ct_strcmp(fpr, pin_sha256_hex) != 0) {
        char got[65];
        size_t gl = fpr ? strlen(fpr) : 0;
        if (gl > 64) gl = 64;
        if (fpr) memcpy(got, fpr, gl);
        got[gl] = 0;
        yam_pal_tls_close(ssl);
        size_t pos = 0;
        out[0] = 0;
        p11_append_str(out, 256, &pos, "ERR:pin_mismatch got=");
        p11_append_str(out, 256, &pos, got);
        return out;
    }

    size_t rlen = strlen(req_str);
    size_t off = 0;
    int guard = 0;
    while (off < rlen && guard++ < 2000) {
        /* Build suffix slice safely */
        char slice[32768];
        size_t rem = rlen - off;
        if (rem >= sizeof(slice)) rem = sizeof(slice) - 1;
        memcpy(slice, req_str + off, rem);
        slice[rem] = 0;
        int64_t w = yam_pal_tls_write_str(ssl, slice);
        if (w > 0) { off += (size_t)w; guard = 0; }
        else if (w == -11) { continue; }
        else { yam_pal_tls_close(ssl); return "ERR:tls_write"; }
    }

    size_t tot = 0;
    int idle = 0;
    while (tot < (size_t)max_bytes && idle < 4000) {
        const char *r = yam_pal_tls_read_str(ssl, 8192);
        if (!r || strcmp(r, "EOF") == 0) break;
        if (r[0] == 0) { idle++; syscall1(SYS_YIELD, 0); continue; }
        if (r[0] == 'O' && r[1] == 'K' && r[2] == ':') {
            const char *body = r + 3;
            size_t bn = strlen(body);
            if (tot + bn >= (size_t)max_bytes) bn = (size_t)max_bytes - tot - 1;
            memcpy(out + tot, body, bn);
            tot += bn;
            out[tot] = 0;
            idle = 0;
            char *hdr_end = strstr(out, "\r\n\r\n");
            if (hdr_end) {
                const char *clp = strstr(out, "Content-Length:");
                if (!clp) clp = strstr(out, "content-length:");
                if (clp && clp < hdr_end) {
                    long clen = 0;
                    const char *p = clp + 15;
                    while (*p == ' ') p++;
                    while (*p >= '0' && *p <= '9') clen = clen * 10 + (*p++ - '0');
                    size_t hdrlen = (size_t)(hdr_end + 4 - out);
                    if ((long)(tot - hdrlen) >= clen) break;
                }
            }
        } else {
            yam_pal_tls_close(ssl);
            return "ERR:tls_read";
        }
    }
    yam_pal_tls_close(ssl);
    return out;
}

/* ---------------- Binary-safe HTTP chunked & Docker raw-stream log demux ---- */

static int p11_strcasestr_hdr(const char *hay, size_t hay_len, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0 || nl > hay_len) return 0;
    for (size_t i = 0; i + nl <= hay_len; i++) {
        size_t j = 0;
        while (j < nl) {
            char a = hay[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            j++;
        }
        if (j == nl) return 1;
    }
    return 0;
}

static size_t p11_find_hdr_end(const uint8_t *buf, size_t len) {
    if (len < 4) return 0;
    for (size_t i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return i + 4;
        }
    }
    return 0;
}

static size_t p11_decode_chunked_bin(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    size_t p = 0, w = 0;
    while (p < in_len) {
        size_t chunk_sz = 0;
        int got_hex = 0;
        while (p < in_len) {
            int hv = p11_hex_val((char)in[p]);
            if (hv >= 0) { chunk_sz = (chunk_sz << 4) | (size_t)hv; got_hex = 1; p++; }
            else break;
        }
        if (!got_hex) break;
        while (p < in_len && in[p] != '\n') p++;
        if (p < in_len && in[p] == '\n') p++;
        if (chunk_sz == 0) break;
        size_t take = chunk_sz;
        if (take > in_len - p) take = in_len - p;
        if (w + take >= out_cap) take = out_cap - 1 - w;
        if (take > 0) { memcpy(out + w, in + p, take); w += take; }
        p += chunk_sz;
        if (p + 1 < in_len && in[p] == '\r' && in[p + 1] == '\n') p += 2;
        else if (p < in_len && in[p] == '\n') p++;
    }
    return w;
}

static void p11_finalize_docker_http(const uint8_t *raw, size_t raw_len,
                                     int demux_logs, char *out, size_t out_cap) {
    out[0] = 0;
    size_t hdr_end = p11_find_hdr_end(raw, raw_len);
    if (hdr_end == 0) {
        size_t c = raw_len < out_cap - 1 ? raw_len : out_cap - 1;
        for (size_t i = 0; i < c; i++) out[i] = raw[i] ? (char)raw[i] : ' ';
        out[c] = 0;
        return;
    }
    /* Copy status line + blank line separator for upstream status parser. */
    size_t pos = 0;
    for (size_t i = 0; i < hdr_end && pos + 1 < out_cap; i++) {
        if (raw[i] == '\r' || raw[i] == '\n') break;
        out[pos++] = (char)raw[i];
    }
    p11_append_str(out, out_cap, &pos, "\r\n\r\n");

    const uint8_t *body_ptr = raw + hdr_end;
    size_t body_len = raw_len - hdr_end;
    uint8_t *decoded = NULL;
    if (p11_strcasestr_hdr((const char *)raw, hdr_end, "transfer-encoding: chunked")) {
        decoded = (uint8_t *)malloc(body_len + 16u);
        if (decoded) {
            body_len = p11_decode_chunked_bin(body_ptr, body_len, decoded, body_len + 16u);
            body_ptr = decoded;
        }
    }

    /* Check Docker 8-byte multiplexed raw-stream framing: [1|2, 0, 0, 0, len_be32] */
    int looks_mux = 0;
    if (demux_logs && body_len >= 8) {
        uint8_t st = body_ptr[0];
        uint32_t flen = ((uint32_t)body_ptr[4] << 24) | ((uint32_t)body_ptr[5] << 16) |
                        ((uint32_t)body_ptr[6] << 8) | (uint32_t)body_ptr[7];
        if ((st == 1u || st == 2u) && body_ptr[1] == 0 && body_ptr[2] == 0 && body_ptr[3] == 0 &&
            (size_t)flen + 8u <= body_len) {
            looks_mux = 1;
        }
    }
    if (looks_mux) {
        size_t p = 0;
        while (p + 8 <= body_len && pos + 1 < out_cap) {
            uint8_t st = body_ptr[p];
            uint32_t flen = ((uint32_t)body_ptr[p + 4] << 24) | ((uint32_t)body_ptr[p + 5] << 16) |
                            ((uint32_t)body_ptr[p + 6] << 8) | (uint32_t)body_ptr[p + 7];
            p += 8;
            if ((size_t)flen > body_len - p) flen = (uint32_t)(body_len - p);
            if (st == 2u) p11_append_str(out, out_cap, &pos, "[stderr] ");
            for (uint32_t j = 0; j < flen && pos + 1 < out_cap; j++) {
                uint8_t b = body_ptr[p + j];
                if (b != 0) out[pos++] = (char)b;
            }
            p += flen;
        }
        out[pos] = 0;
    } else {
        for (size_t i = 0; i < body_len && pos + 1 < out_cap; i++) {
            uint8_t b = body_ptr[i];
            if (b != 0) out[pos++] = (char)b;
        }
        out[pos] = 0;
    }
    if (decoded) {
        extern void free(void *p);
        free(decoded);
    }
}

static int p11_parse_ipv4_bytes(const char *s, uint32_t *out) {
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0, cur = 0, digits = 0;
    for (const char *p = s; *p; p++) {
        if (*p >= '0' && *p <= '9') {
            cur = cur * 10 + (*p - '0');
            if (cur > 255) return 0;
            digits++;
        } else if (*p == '.') {
            if (digits == 0 || idx >= 3) return 0;
            parts[idx++] = (uint32_t)cur;
            cur = 0; digits = 0;
        } else {
            return 0;
        }
    }
    if (digits == 0 || idx != 3) return 0;
    parts[3] = (uint32_t)cur;
    *out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return 1;
}

static int p11_http_complete_bin(const uint8_t *buf, size_t tot) {
    size_t hdr_end = p11_find_hdr_end(buf, tot);
    if (hdr_end == 0) return 0;
    const char *hdr = (const char *)buf;
    if (p11_strcasestr_hdr(hdr, hdr_end, "transfer-encoding: chunked")) {
        if (tot >= hdr_end + 5) {
            for (size_t i = hdr_end; i + 4 < tot; i++) {
                if (buf[i] == '0' && buf[i + 1] == '\r' && buf[i + 2] == '\n' &&
                    buf[i + 3] == '\r' && buf[i + 4] == '\n') return 1;
            }
        }
        return 0;
    }
    for (size_t i = 0; i + 16 < hdr_end; i++) {
        if (p11_strcasestr_hdr(hdr + i, 15, "content-length:")) {
            long clen = 0;
            size_t k = i + 15;
            while (k < hdr_end && hdr[k] == ' ') k++;
            while (k < hdr_end && hdr[k] >= '0' && hdr[k] <= '9') {
                clen = clen * 10 + (hdr[k++] - '0');
            }
            if ((long)(tot - hdr_end) >= clen) return 1;
            return 0;
        }
    }
    return 0;
}

const char *yam_pal_tunnel_tcp_http(const char *ip_str, int64_t port,
                                    const char *req_str, int64_t max_bytes) {
    char *out = p11_alloc_buf(262144);
    out[0] = 0;
    if (!ip_str || !req_str || port < 1 || port > 65535) return "ERR:arg";
    if (max_bytes <= 0 || max_bytes > 250000) max_bytes = 131072;
    uint32_t ip = 0;
    if (!p11_parse_ipv4_bytes(ip_str, &ip)) return "ERR:bad_ip";

    extern int64_t yam_pal_tcp_connect_fd(const char *ip_s, int64_t port_i);
    int fd = (int)yam_pal_tcp_connect_fd(ip_str, port);
    if (fd < 0) return "ERR:tcp_connect";

    size_t rlen = strlen(req_str), sent = 0;
    int wguard = 0;
    while (sent < rlen && wguard++ < 2000) {
        int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(req_str + sent),
                                      rlen - sent, 0, 0, 0);
        if (w > 0) { sent += (size_t)w; wguard = 0; }
        else { syscall2(SYS_SLEEPMS, 2, 0); }
    }
    if (sent < rlen) { close(fd); return "ERR:tcp_write"; }

    extern void free(void *p);
    uint8_t *raw = (uint8_t *)malloc((size_t)max_bytes + 16u);
    if (!raw) { close(fd); return "ERR:oom"; }
    size_t tot = 0;
    int idle = 0;
    while (tot < (size_t)max_bytes && idle < 3000) {
        uint8_t tmp[8192];
        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)tmp,
                                      sizeof(tmp), 0, 0, 0);
        if (n > 0) {
            size_t copy = (size_t)n;
            if (tot + copy > (size_t)max_bytes) copy = (size_t)max_bytes - tot;
            memcpy(raw + tot, tmp, copy);
            tot += copy;
            idle = 0;
            if (p11_http_complete_bin(raw, tot)) break;
        } else if (n == 0) {
            break;
        } else {
            idle++;
            if (idle > 100) syscall2(SYS_SLEEPMS, 2, 0);
            else syscall1(SYS_YIELD, 0);
        }
    }
    close(fd);
    p11_finalize_docker_http(raw, tot, 0, out, 262144);
    free(raw);
    return out;
}

const char *yam_pal_tunnel_http_request(const char *endpoint, const char *pin_sha256,
                                        const char *req_str, int64_t max_bytes,
                                        int64_t demux_logs) {
    char *out = p11_alloc_buf(262144);
    out[0] = 0;
    if (!endpoint || !req_str) return "ERR:arg";
    if (!yam_docker_endpoint_valid(endpoint, pin_sha256 ? pin_sha256 : "")) return "ERR:endpoint_policy";
    if (max_bytes <= 0 || max_bytes > 250000) max_bytes = 131072;

    extern void free(void *p);
    uint8_t *raw = (uint8_t *)malloc((size_t)max_bytes + 16u);
    if (!raw) return "ERR:oom";
    size_t tot = 0;

    if (endpoint[0] == '/' || (endpoint[0] == 'u' && endpoint[1] == 'n' && endpoint[2] == 'i' && endpoint[3] == 'x')) {
        const char *sock_path = (endpoint[0] == '/') ? endpoint : (endpoint + 7);
        int fd = (int)(int64_t)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, 1 | 0x800, 0);
        if (fd < 0) { free(raw); return "ERR:socket"; }
        struct { uint16_t family; char path[108]; } sa;
        memset(&sa, 0, sizeof(sa));
        sa.family = 1;
        size_t sl = strlen(sock_path);
        if (sl > 107) { close(fd); free(raw); return "ERR:path_len"; }
        memcpy(sa.path, sock_path, sl + 1);
        if ((int64_t)syscall3(SYS_CONNECT, (uint64_t)fd, (uint64_t)(uintptr_t)&sa, sizeof(sa)) < 0) {
            close(fd); free(raw); return "ERR:connect";
        }
        size_t rlen = strlen(req_str), sent = 0;
        while (sent < rlen) {
            int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(req_str + sent), rlen - sent, 0, 0, 0);
            if (w <= 0) { close(fd); free(raw); return "ERR:write"; }
            sent += (size_t)w;
        }
        int idle = 0;
        while (tot < (size_t)max_bytes && idle < 2000000) {
            uint8_t tmp[8192];
            int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)tmp, sizeof(tmp), 0, 0, 0);
            if (n > 0) {
                size_t copy = (size_t)n;
                if (tot + copy > (size_t)max_bytes) copy = (size_t)max_bytes - tot;
                memcpy(raw + tot, tmp, copy);
                tot += copy;
                idle = 0;
                if (p11_http_complete_bin(raw, tot)) break;
            } else if (n == 0) break;
            else { idle++; syscall1(SYS_YIELD, 0); }
        }
        close(fd);
    } else if (endpoint[0] == 'h' && endpoint[4] == 's') {
        /* https://<host>:<port> with mandatory leaf SHA-256 cert pinning */
        const char *hp = endpoint + 8;
        char host[128];
        int hi = 0;
        int64_t port = 2376;
        while (hp[hi] && hp[hi] != ':' && hi < 127) { host[hi] = hp[hi]; hi++; }
        host[hi] = 0;
        if (hp[hi] == ':') {
            port = 0;
            for (const char *pp = hp + hi + 1; *pp >= '0' && *pp <= '9'; pp++) port = port * 10 + (*pp - '0');
        }
        int64_t ssl = yam_pal_tls_cli_connect(host, port, host, "");
        if (ssl <= 0) { free(raw); return "ERR:tls_connect"; }
        const char *fpr = yam_pal_tls_peer_cert_sha256(ssl);
        if (!fpr || !fpr[0] || p11_ct_strcmp(fpr, pin_sha256) != 0) {
            yam_pal_tls_close(ssl);
            free(raw);
            return "ERR:pin_mismatch";
        }
        size_t rlen = strlen(req_str), off = 0;
        int wguard = 0;
        while (off < rlen && wguard++ < 2000) {
            char slice[32768];
            size_t rem = rlen - off;
            if (rem >= sizeof(slice)) rem = sizeof(slice) - 1;
            memcpy(slice, req_str + off, rem);
            slice[rem] = 0;
            int64_t w = yam_pal_tls_write_str(ssl, slice);
            if (w > 0) { off += (size_t)w; wguard = 0; }
            else if (w == -11) continue;
            else { yam_pal_tls_close(ssl); free(raw); return "ERR:tls_write"; }
        }
        int idle = 0;
        while (tot < (size_t)max_bytes && idle < 4000) {
            uint8_t tmp[8192];
            int64_t n = yam_pal_tls_read_bin(ssl, tmp, (int64_t)sizeof(tmp));
            if (n > 0) {
                size_t copy = (size_t)n;
                if (tot + copy > (size_t)max_bytes) copy = (size_t)max_bytes - tot;
                memcpy(raw + tot, tmp, copy);
                tot += copy;
                idle = 0;
                if (p11_http_complete_bin(raw, tot)) break;
            } else if (n == 0) {
                break; /* EOF */
            } else if (n == -11 || n == -65536) {
                idle++; syscall1(SYS_YIELD, 0);
            } else {
                break;
            }
        }
        yam_pal_tls_close(ssl);
    } else {
        /* tcp://<ip>:<port> or http://<ip>:<port> */
        const char *hp = (endpoint[0] == 't') ? (endpoint + 6) : (endpoint + 7);
        char host[128];
        int hi = 0;
        int64_t port = 2375;
        while (hp[hi] && hp[hi] != ':' && hi < 127) { host[hi] = hp[hi]; hi++; }
        host[hi] = 0;
        if (hp[hi] == ':') {
            port = 0;
            for (const char *pp = hp + hi + 1; *pp >= '0' && *pp <= '9'; pp++) port = port * 10 + (*pp - '0');
        }
        extern int64_t yam_pal_tcp_connect_fd(const char *ip_s, int64_t port_i);
        int fd = (int)yam_pal_tcp_connect_fd(host, port);
        if (fd < 0) { free(raw); return "ERR:tcp_connect"; }
        size_t rlen = strlen(req_str), sent = 0;
        int wguard = 0;
        while (sent < rlen && wguard++ < 2000) {
            int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(req_str + sent), rlen - sent, 0, 0, 0);
            if (w > 0) { sent += (size_t)w; wguard = 0; }
            else { syscall2(SYS_SLEEPMS, 2, 0); }
        }
        if (sent < rlen) { close(fd); free(raw); return "ERR:tcp_write"; }
        int idle = 0;
        while (tot < (size_t)max_bytes && idle < 3000) {
            uint8_t tmp[8192];
            int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)tmp, sizeof(tmp), 0, 0, 0);
            if (n > 0) {
                size_t copy = (size_t)n;
                if (tot + copy > (size_t)max_bytes) copy = (size_t)max_bytes - tot;
                memcpy(raw + tot, tmp, copy);
                tot += copy;
                idle = 0;
                if (p11_http_complete_bin(raw, tot)) break;
            } else if (n == 0) break;
            else {
                idle++;
                if (idle > 100) syscall2(SYS_SLEEPMS, 2, 0);
                else syscall1(SYS_YIELD, 0);
            }
        }
        close(fd);
    }

    p11_finalize_docker_http(raw, tot, demux_logs ? 1 : 0, out, 262144);
    free(raw);
    return out;
}

int64_t yam_pal_yfw_del_rule(int64_t id) {
    yam_yfw_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.rule.id = (uint32_t)id;
    return (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_DEL_RULE, (uint64_t)(uintptr_t)&arg, 0, 0);
}

/* ---------------- Phase N3: orchestrator firewall adapter helpers ---------------- */
int64_t yam_pal_stack_fw_del(int64_t id) {
    return yam_pal_yfw_del_rule(id);
}

int64_t yam_pal_stack_fw_flush(void) {
    yam_yfw_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    return (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_FLUSH, (uint64_t)(uintptr_t)&arg, 0, 0);
}

static void p11_append_ip(char *out, size_t cap, size_t *pos, uint32_t ip) {
    char tmp[24];
    size_t p = 0;
    for (int shift = 24; shift >= 0; shift -= 8) {
        uint32_t v = (ip >> shift) & 0xFFu;
        if (v >= 100u) tmp[p++] = (char)('0' + (v / 100u));
        if (v >= 10u) tmp[p++] = (char)('0' + ((v / 10u) % 10u));
        tmp[p++] = (char)('0' + (v % 10u));
        if (shift > 0) tmp[p++] = '.';
    }
    tmp[p] = 0;
    p11_append_str(out, cap, pos, tmp);
}

const char *yam_pal_stack_fw_list_json(void) {
    yam_yfw_rule_t rules[64];
    memset(rules, 0, sizeof(rules));
    int64_t n = (int64_t)syscall4(SYS_YFW_CTL, YFW_CTL_LIST_RULES, 0,
                                  (uint64_t)(uintptr_t)rules, sizeof(rules));
    char *out = p11_alloc_buf(32768);
    size_t cap = 32768;
    size_t pos = 0;
    out[0] = 0;
    p11_append_str(out, cap, &pos, "{\"ok\":true,\"rules\":[");
    if (n > 64) n = 64;
    for (int64_t i = 0; i < n; i++) {
        const yam_yfw_rule_t *r = &rules[i];
        if (i > 0) p11_append_str(out, cap, &pos, ",");
        p11_append_str(out, cap, &pos, "{\"id\":"); p11_append_u64(out, cap, &pos, r->id);
        p11_append_str(out, cap, &pos, ",\"action\":"); p11_append_u64(out, cap, &pos, r->action);
        p11_append_str(out, cap, &pos, ",\"dir\":"); p11_append_u64(out, cap, &pos, r->dir);
        p11_append_str(out, cap, &pos, ",\"proto\":"); p11_append_u64(out, cap, &pos, r->proto);
        p11_append_str(out, cap, &pos, ",\"src_ip\":\""); p11_append_ip(out, cap, &pos, r->src_ip);
        p11_append_str(out, cap, &pos, "\",\"src_mask\":\""); p11_append_ip(out, cap, &pos, r->src_mask);
        p11_append_str(out, cap, &pos, "\",\"dst_ip\":\""); p11_append_ip(out, cap, &pos, r->dst_ip);
        p11_append_str(out, cap, &pos, "\",\"dst_mask\":\""); p11_append_ip(out, cap, &pos, r->dst_mask);
        p11_append_str(out, cap, &pos, "\",\"dst_port\":"); p11_append_u64(out, cap, &pos, r->dst_port);
        p11_append_str(out, cap, &pos, ",\"rate_pps\":"); p11_append_u64(out, cap, &pos, r->rate_pps);
        p11_append_str(out, cap, &pos, ",\"burst\":"); p11_append_u64(out, cap, &pos, r->burst);
        p11_append_str(out, cap, &pos, ",\"hits\":"); p11_append_u64(out, cap, &pos, r->hits);
        p11_append_str(out, cap, &pos, ",\"drops\":"); p11_append_u64(out, cap, &pos, r->drops);
        p11_append_str(out, cap, &pos, ",\"src_u32\":"); p11_append_u64(out, cap, &pos, r->src_ip);
        p11_append_str(out, cap, &pos, ",\"src_mask_u32\":"); p11_append_u64(out, cap, &pos, r->src_mask);
        p11_append_str(out, cap, &pos, ",\"dst_u32\":"); p11_append_u64(out, cap, &pos, r->dst_ip);
        p11_append_str(out, cap, &pos, ",\"dst_mask_u32\":"); p11_append_u64(out, cap, &pos, r->dst_mask);
        p11_append_str(out, cap, &pos, "}");
    }
    p11_append_str(out, cap, &pos, "]}");
    return out;
}

int64_t yam_pal_wg_peer_last_hs(const char *pub_hex) {
    uint8_t pub[32];
    if (p11_hex_decode(pub_hex, pub, 32) != 32) return 0;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.wg_peer, pub, 32);
    (void)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_PEER_STATUS, (uint64_t)(uintptr_t)&arg, 0);
    return (int64_t)arg.out2;
}

int64_t yam_pal_wg_peer_status(const char *pub_hex) {
    uint8_t pub[32];
    if (p11_hex_decode(pub_hex, pub, 32) != 32) return -1;
    yam_net_ctl_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.wg_peer, pub, 32);
    return (int64_t)syscall3(SYS_NET_CTL, YAM_NET_CTL_WG_PEER_STATUS, (uint64_t)(uintptr_t)&arg, 0);
}

/* ---------------- Phase N2: generic AF_UNIX one-shot request ---------------- */
/* Sends req_str on an AF_UNIX stream socket and reads until the peer closes
 * (or max_bytes is reached). Used by yamstackctl/yamwebctl/yamstackd clients
 * for /run/yamos/stackd.sock and /run/yamos/yamd.sock. */
static bool p11_has_newline(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) if (s[i] == '\n') return true;
    return false;
}

const char *yam_pal_stack_request(const char *sock_path, const char *req_str, int64_t max_bytes) {
    char *out = p11_alloc_buf(65536);
    out[0] = 0;
    if (!sock_path || !sock_path[0] || !req_str) return "ERR:arg";
    if (max_bytes <= 0 || max_bytes > 60000) max_bytes = 32768;
    if (strlen(sock_path) > 107) return "ERR:path_len";

    /* SOCK_CLOEXEC so spawned children never inherit one-shot control sockets. */
    int fd = (int)(int64_t)syscall3(SYS_SOCKET, 1 /* AF_UNIX */,
                                    1 | 0x800 | 0x80000 /* STREAM|NONBLOCK|CLOEXEC */, 0);
    if (fd < 0) return "ERR:socket";
    struct { uint16_t family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    sa.family = 1;
    memcpy(sa.path, sock_path, strlen(sock_path) + 1);
    int64_t crc = (int64_t)syscall3(SYS_CONNECT, (uint64_t)fd, (uint64_t)(uintptr_t)&sa, sizeof(sa));
    if (crc < 0) { close(fd); return "ERR:connect"; }

    size_t rlen = strlen(req_str);
    size_t sent = 0;
    int idle_ms = 0;
    while (sent < rlen) {
        int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(req_str + sent),
                                      rlen - sent, 0, 0, 0);
        if (w > 0) { sent += (size_t)w; idle_ms = 0; continue; }
        syscall2(SYS_SLEEPMS, 1, 0);
        idle_ms++;
        if (idle_ms > 2000) { close(fd); return "ERR:write"; }
    }

    /* Both yamd and yamstackd answer with one compact JSON line terminated by '\n'.
     * Do not rely solely on EOF: inherited socket references in forked children
     * can delay close delivery. Bounded sleep_ms budget caps worst-case latency. */
    size_t tot = 0;
    int spins = 0;
    idle_ms = 0;
    while (tot < (size_t)max_bytes) {
        char tmp[4096];
        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)tmp,
                                      sizeof(tmp), 0, 0, 0);
        if (n > 0) {
            size_t copy = (size_t)n;
            if (copy > (size_t)max_bytes - 1 - tot) copy = (size_t)max_bytes - 1 - tot;
            memcpy(out + tot, tmp, copy);
            tot += copy;
            out[tot] = 0;
            if (p11_has_newline(out, tot)) break;
            spins = 0;
            idle_ms = 0;
        } else if (n == 0) {
            break; /* peer closed cleanly */
        } else {
            spins++;
            if (spins < 20000 && idle_ms < 3000) {
                syscall1(SYS_YIELD, 0);
            } else {
                syscall2(SYS_SLEEPMS, 1, 0);
                idle_ms++;
                if (idle_ms >= 3000) break;
            }
        }
    }
    close(fd);
    return out;
}
