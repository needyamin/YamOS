/* ============================================================================
 * YamOS PAL — Production QUIC v1 (RFC 9000/9001/9002) & HTTP/3 (RFC 9114/9204)
 *
 * Implements:
 *   - UDP socket hardening (SO_RCVBUF/SO_SNDBUF 256 KiB, non-blocking batch drain)
 *   - Stateless Initial < 1200 B amplification defense & Retry tokens (RFC 9001 §5.8)
 *   - Real TLS 1.3 handshake over CRYPTO frames: X25519 ECDHE, ALPN "h3", SNI,
 *     live certificate & ECDSA/RSA-PSS CertificateVerify from yam_pal_web.c
 *   - 0-RTT early data with NewSessionTicket & 256-entry anti-replay window
 *   - Connection ID worker routing byte (0xA0 | worker_id)
 *   - RFC 9002 ACK processing, RTT histogram, and PTO loss detection/retransmit
 *   - RFC 9114 HTTP/3 control stream + SETTINGS + QPACK static-table HEADERS/DATA
 *   - Shared-memory atomic telemetry coherent across all yamweb workers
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
#include "mbedtls/aes.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509_crt.h"
#include "../../../crypto/x25519.h"

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
int close(int fd);
int socket(int domain, int type, int protocol);
int bind(int sockfd, const void *addr, uint32_t addrlen);
int setsockopt(int sockfd, int lvl, int opt, const void *val, uint32_t len);

extern int64_t yam_pal_unix_time(void);
extern int yam_pal_tls_srv_export_active(int64_t ctx_id, const char *sni_host,
                                         const mbedtls_x509_crt **out_crt,
                                         mbedtls_pk_context **out_key,
                                         mbedtls_ctr_drbg_context **out_drbg,
                                         uint32_t *out_gen);

#define Q_AF_INET       2
#define Q_SOCK_DGRAM    2
#define Q_SOCK_NONBLOCK 0x800
#define Q_IPPROTO_UDP   17
#define Q_SOL_SOCKET    1
#define Q_SO_REUSEADDR  2
#define Q_SO_SNDBUF     7
#define Q_SO_RCVBUF     8

#define Q_SHM_MAGIC     0x59515549u
#define Q_MAX_CONNS     32
#define Q_MAX_STREAMS   8
#define Q_MAX_SENT      16
#define Q_STREAM_CAP    16384
#define Q_CRYPTO_CAP    8192
#define Q_REPLAY_CAP    256
#define Q_REPLAY_WIN_S  60u

#define Q_PKT_INITIAL   0
#define Q_PKT_0RTT      1
#define Q_PKT_HANDSHAKE 2
#define Q_PKT_1RTT      3

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} q_sockaddr_in_t;

typedef struct {
    uint32_t magic;
    uint32_t require_retry;
    uint32_t udp_port;
    uint32_t cert_gen;
    uint64_t handshakes_total;
    uint64_t handshakes_failed;
    uint64_t active_conns;
    uint64_t active_streams;
    uint64_t zero_rtt_accepted;
    uint64_t zero_rtt_rejected;
    uint64_t small_initial_drops;
    uint64_t retry_sent;
    uint64_t retry_rejected;
    uint64_t amp_drops;
    uint64_t packets_rx;
    uint64_t packets_tx;
    uint64_t packets_lost;
    uint64_t packets_retransmitted;
    uint64_t worker_cid_routes;
    uint64_t h3_requests;
    uint64_t rtt_le_1ms;
    uint64_t rtt_le_5ms;
    uint64_t rtt_le_20ms;
    uint64_t rtt_le_100ms;
    uint64_t rtt_gt_100ms;
    uint64_t rtt_sum_us;
    uint64_t rtt_count;
} q_shm_stats_t;

typedef struct {
    uint8_t  used;
    uint8_t  hash[16];
    uint32_t ts_s;
} q_replay_ent_t;

typedef struct {
    uint8_t  key[16];
    uint8_t  iv[12];
    uint8_t  hp[16];
    uint8_t  ready;
    uint64_t next_pn;
    uint64_t largest_rx_pn;
    uint8_t  has_rx_pn;
} q_keys_t;

typedef struct {
    uint8_t  active;
    uint64_t pn;
    uint64_t sent_us;
    uint8_t  retries;
    uint8_t  pkt_type;
    size_t   payload_len;
    uint8_t  payload[1200];
} q_sent_pkt_t;

typedef struct {
    uint8_t  open;
    uint8_t  fin_rx;
    uint8_t  dispatched;
    uint8_t  is_0rtt;
    uint64_t sid;
    size_t   len;
    uint8_t  buf[Q_STREAM_CAP];
} q_stream_t;

typedef struct {
    uint8_t  active;
    uint8_t  hs_done;
    uint8_t  addr_validated;
    uint8_t  zero_rtt_accepted;
    uint8_t  ctrl_sent;
    uint8_t  nst_sent;
    uint8_t  want_ack_1rtt;
    uint8_t  want_ack_hs;
    uint32_t id;
    uint32_t peer_ip_ho;
    uint16_t peer_port_ho;
    uint8_t  scid[8];
    uint8_t  dcid[20];
    uint8_t  dcid_len;
    uint8_t  odcid[20];
    uint8_t  odcid_len;
    uint64_t bytes_rx;
    uint64_t bytes_tx;
    uint64_t last_rx_ms;
    uint64_t srtt_us;
    uint64_t rttvar_us;
    uint64_t min_rtt_us;
    uint32_t cert_gen;
    char     sni[128];

    q_keys_t init_rx, init_tx;
    q_keys_t zrtt_rx;
    q_keys_t hs_rx, hs_tx;
    q_keys_t ap_rx, ap_tx;

    uint8_t  c_hs_secret[32];
    uint8_t  s_hs_secret[32];
    uint8_t  c_ap_secret[32];
    uint8_t  s_ap_secret[32];
    uint8_t  master_secret[32];
    uint8_t  res_master[32];
    uint8_t  transcript_hash_sfin[32];
    mbedtls_sha256_context th;

    uint8_t  crypto_in[Q_CRYPTO_CAP];
    size_t   crypto_in_len;
    uint8_t  hs_crypto_in[Q_CRYPTO_CAP];
    size_t   hs_crypto_in_len;

    q_stream_t   streams[Q_MAX_STREAMS];
    q_sent_pkt_t sent[Q_MAX_SENT];
} q_conn_t;

static q_shm_stats_t  g_qlocal;
static q_shm_stats_t *g_qshm = &g_qlocal;
static q_conn_t       g_qconns[Q_MAX_CONNS];
static q_replay_ent_t g_qreplay[Q_REPLAY_CAP];
static uint32_t       g_qreplay_idx = 0;
static uint32_t       g_qnext_id = 1;
static uint8_t        g_qworker_id = 0;
static uint8_t        g_qretry_key[32];
static uint8_t        g_qticket_key[32];
static uint8_t        g_qkeys_init = 0;
static char          *g_qjson_buf = NULL;
static size_t         g_qjson_cap = 0;

static const uint8_t Q_V1_INIT_SALT[20] = {
    0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,
    0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a
};
static const uint8_t Q_RETRY_KEY[16] = {
    0xbe,0x0c,0x69,0x0b,0x9f,0x66,0x57,0x5a,0x1d,0x76,0x6b,0x54,0xe3,0x68,0xc8,0x4e
};
static const uint8_t Q_RETRY_NONCE[12] = {
    0x46,0x15,0x99,0xd3,0x5d,0x63,0x2b,0xf2,0x23,0x98,0x25,0xbb
};

static uint16_t q_htons(uint16_t x) { return (uint16_t)((x >> 8) | (x << 8)); }
static uint16_t q_ntohs(uint16_t x) { return q_htons(x); }
static uint32_t q_htonl(uint32_t x) {
    return ((x & 0xFF000000u) >> 24) | ((x & 0x00FF0000u) >> 8) |
           ((x & 0x0000FF00u) << 8)  | ((x & 0x000000FFu) << 24);
}
static uint32_t q_ntohl(uint32_t x) { return q_htonl(x); }

static uint64_t q_mono_us(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0; ts.tv_nsec = 0;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, 1ULL, (uint64_t)(uintptr_t)&ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000LL);
    }
    return (uint64_t)yam_pal_unix_time() * 1000000ULL;
}
static uint64_t q_mono_ms(void) { return q_mono_us() / 1000ULL; }

static uint64_t g_qrand_ctr = 1;

static void q_rand_bytes(uint8_t *out, size_t n) {
    uint64_t seed = q_mono_us() ^ ((uint64_t)(uintptr_t)out * 0x9e3779b97f4a7c15ULL) ^
                    ((g_qrand_ctr++) * 0xbf58476d1ce4e5b9ULL);
    for (size_t i = 0; i < n; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = (uint8_t)(seed >> 33);
    }
}

static void q_ensure_server_keys(int64_t tls_ctx) {
    if (g_qkeys_init) return;
    mbedtls_ctr_drbg_context *drbg = NULL;
    if (tls_ctx > 0 && yam_pal_tls_srv_export_active(tls_ctx, "", NULL, NULL, &drbg, NULL) == 0 && drbg) {
        if (mbedtls_ctr_drbg_random(drbg, g_qretry_key, 32) == 0 &&
            mbedtls_ctr_drbg_random(drbg, g_qticket_key, 32) == 0) {
            g_qkeys_init = 1;
            return;
        }
    }
    q_rand_bytes(g_qretry_key, 32);
    q_rand_bytes(g_qticket_key, 32);
    g_qkeys_init = 1;
}

static int q_json_ensure(size_t need) {
    if (need > g_qjson_cap) {
        size_t ncap = (need + 4095u) & ~4095u;
        char *nb = (char *)malloc(ncap);
        if (!nb) return -1;
        if (g_qjson_buf) free(g_qjson_buf);
        g_qjson_buf = nb;
        g_qjson_cap = ncap;
    }
    return 0;
}

static size_t q_fmt_u64(uint64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1; }
    char tmp[24]; size_t n = 0;
    while (v > 0 && n < 24u) { tmp[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    for (size_t i = 0; i < n; i++) out[i] = tmp[n - 1u - i];
    out[n] = '\0';
    return n;
}

static size_t q_json_append_str(char *dst, size_t cap, size_t p, const char *s, size_t slen) {
    if (p + 1 >= cap) return p;
    dst[p++] = '"';
    for (size_t i = 0; i < slen && p + 6 < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { dst[p++] = '\\'; dst[p++] = (char)c; }
        else if (c == '\n') { dst[p++] = '\\'; dst[p++] = 'n'; }
        else if (c == '\r') { dst[p++] = '\\'; dst[p++] = 'r'; }
        else if (c == '\t') { dst[p++] = '\\'; dst[p++] = 't'; }
        else if (c < 0x20u) {
            static const char hx[] = "0123456789abcdef";
            dst[p++] = '\\'; dst[p++] = 'u'; dst[p++] = '0'; dst[p++] = '0';
            dst[p++] = hx[(c >> 4) & 0xF]; dst[p++] = hx[c & 0xF];
        } else {
            dst[p++] = (char)c;
        }
    }
    if (p < cap) dst[p++] = '"';
    return p;
}

static void q_fmt_ipv4(uint32_t ip_ho, char *out) {
    size_t p = 0;
    p += q_fmt_u64((ip_ho >> 24) & 255u, out + p); out[p++] = '.';
    p += q_fmt_u64((ip_ho >> 16) & 255u, out + p); out[p++] = '.';
    p += q_fmt_u64((ip_ho >> 8) & 255u, out + p);  out[p++] = '.';
    p += q_fmt_u64(ip_ho & 255u, out + p);
    out[p] = '\0';
}

static int q_ci_eq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
    }
    return 1;
}

/* ---- Varints (RFC 9000 §16) ---- */
static size_t q_vi_put(uint8_t *out, uint64_t v) {
    if (v < (1ULL << 6)) { out[0] = (uint8_t)v; return 1; }
    if (v < (1ULL << 14)) {
        out[0] = (uint8_t)(0x40u | (v >> 8)); out[1] = (uint8_t)v; return 2;
    }
    if (v < (1ULL << 30)) {
        out[0] = (uint8_t)(0x80u | (v >> 24)); out[1] = (uint8_t)(v >> 16);
        out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v; return 4;
    }
    out[0] = (uint8_t)(0xC0u | (v >> 56)); out[1] = (uint8_t)(v >> 48);
    out[2] = (uint8_t)(v >> 40); out[3] = (uint8_t)(v >> 32);
    out[4] = (uint8_t)(v >> 24); out[5] = (uint8_t)(v >> 16);
    out[6] = (uint8_t)(v >> 8); out[7] = (uint8_t)v; return 8;
}

static int q_vi_get(const uint8_t *in, size_t len, uint64_t *out, size_t *used) {
    if (!in || len == 0) return 0;
    size_t n = (size_t)1u << (in[0] >> 6);
    if (len < n) return 0;
    uint64_t v = in[0] & 0x3fu;
    for (size_t i = 1; i < n; i++) v = (v << 8) | in[i];
    if (out) *out = v;
    if (used) *used = n;
    return 1;
}

/* ---- Crypto helpers (HKDF-SHA256, AES-128-GCM, AES-128-ECB HP) ---- */
static void q_sha256(const uint8_t *in, size_t len, uint8_t out[32]) {
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    (void)mbedtls_sha256_starts(&c, 0);
    if (len > 0) (void)mbedtls_sha256_update(&c, in, len);
    (void)mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
}

static void q_hmac_sha256(const uint8_t *key, size_t klen,
                          const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    (void)mbedtls_md_hmac(mi, key, klen, msg, mlen, out);
}

static void q_hkdf_extract(const uint8_t *salt, size_t slen,
                           const uint8_t *ikm, size_t ilen, uint8_t prk[32]) {
    q_hmac_sha256(salt, slen, ikm, ilen, prk);
}

static void q_hkdf_expand_label(const uint8_t secret[32], const char *label,
                                const uint8_t *ctx, size_t ctx_len,
                                uint8_t *out, size_t out_len) {
    uint8_t info[160];
    size_t llen = strlen(label);
    size_t p = 0;
    info[p++] = (uint8_t)(out_len >> 8);
    info[p++] = (uint8_t)(out_len & 0xFFu);
    info[p++] = (uint8_t)(6u + llen);
    memcpy(info + p, "tls13 ", 6); p += 6;
    memcpy(info + p, label, llen); p += llen;
    info[p++] = (uint8_t)ctx_len;
    if (ctx && ctx_len > 0) { memcpy(info + p, ctx, ctx_len); p += ctx_len; }
    uint8_t prev[32];
    size_t done = 0;
    uint8_t ctr = 1;
    while (done < out_len) {
        uint8_t buf[200];
        size_t bp = 0;
        if (done > 0) { memcpy(buf, prev, 32); bp = 32; }
        memcpy(buf + bp, info, p); bp += p;
        buf[bp++] = ctr++;
        q_hmac_sha256(secret, 32, buf, bp, prev);
        size_t take = out_len - done;
        if (take > 32) take = 32;
        memcpy(out + done, prev, take);
        done += take;
    }
}

static void q_derive_secret(const uint8_t secret[32], const char *label,
                            const uint8_t hash[32], uint8_t out[32]) {
    q_hkdf_expand_label(secret, label, hash, 32, out, 32);
}

static void q_derive_keys(const uint8_t traffic_secret[32], q_keys_t *k) {
    q_hkdf_expand_label(traffic_secret, "quic key", NULL, 0, k->key, 16);
    q_hkdf_expand_label(traffic_secret, "quic iv",  NULL, 0, k->iv, 12);
    q_hkdf_expand_label(traffic_secret, "quic hp",  NULL, 0, k->hp, 16);
    k->ready = 1;
}

static int q_aes128_ecb_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_enc(&aes, key, 128);
    if (rc == 0) rc = mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in, out);
    mbedtls_aes_free(&aes);
    return rc;
}

static int q_gcm_seal(const uint8_t key[16], const uint8_t iv[12], uint64_t pn,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len,
                      uint8_t *ct, uint8_t tag[16]) {
    uint8_t nonce[12];
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(pn >> (i * 8));
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (rc == 0) rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, pt_len,
                                                nonce, 12, aad, aad_len, pt, ct, 16, tag);
    mbedtls_gcm_free(&gcm);
    return rc;
}

static int q_gcm_open(const uint8_t key[16], const uint8_t iv[12], uint64_t pn,
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t tag[16], uint8_t *pt) {
    uint8_t nonce[12];
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(pn >> (i * 8));
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (rc == 0) rc = mbedtls_gcm_auth_decrypt(&gcm, ct_len, nonce, 12,
                                               aad, aad_len, tag, 16, ct, pt);
    mbedtls_gcm_free(&gcm);
    return rc;
}

static uint64_t q_decode_pn(uint64_t largest, uint64_t trunc, size_t pn_bits) {
    uint64_t expected = largest + 1ULL;
    uint64_t win = 1ULL << pn_bits;
    uint64_t half = win >> 1;
    uint64_t mask = win - 1ULL;
    uint64_t cand = (expected & ~mask) | trunc;
    if (cand + half <= expected && cand < (1ULL << 62) - win) cand += win;
    else if (cand > expected + half && cand >= win) cand -= win;
    return cand;
}

static int q_udp_send(int fd, uint32_t ip_ho, uint16_t port_ho, const uint8_t *buf, size_t len) {
    q_sockaddr_in_t dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = Q_AF_INET;
    dst.sin_port = q_htons(port_ho);
    dst.sin_addr = q_htonl(ip_ho);
    int64_t r = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)buf, len,
                                  0, (uint64_t)(uintptr_t)&dst, sizeof(dst));
    if (r > 0) __atomic_fetch_add(&g_qshm->packets_tx, 1ULL, __ATOMIC_RELAXED);
    return (int)r;
}

/* ---- Build & Send Protected QUIC Packet ---- */
static int q_send_protected(int fd, q_conn_t *c, uint8_t pkt_type,
                            const uint8_t *payload, size_t plen,
                            int record_for_loss, uint64_t force_pn) {
    if (!c || plen > 1200u) return -1;
    q_keys_t *k = (pkt_type == Q_PKT_INITIAL) ? &c->init_tx
                : (pkt_type == Q_PKT_HANDSHAKE) ? &c->hs_tx
                : &c->ap_tx;
    if (!k->ready) return -1;

    uint64_t pn = (force_pn != UINT64_MAX) ? force_pn : k->next_pn++;
    uint8_t pt[1220];
    size_t use_len = plen;
    memcpy(pt, payload, plen);
    /* Ensure sample at pn_off + 4 fits inside ct+tag (need pn_len + ct + 16 >= 20 => ct >= 2 with 2-byte pn) */
    while (use_len < 4u) pt[use_len++] = 0x00u;

    uint8_t out[1500];
    size_t p = 0;
    size_t pn_off = 0;
    const size_t pn_len = 2u;
    int is_long = (pkt_type != Q_PKT_1RTT);

    if (!is_long) {
        out[p++] = (uint8_t)(0x40u | (pn_len - 1u));
        memcpy(out + p, c->dcid, c->dcid_len); p += c->dcid_len;
        pn_off = p;
    } else {
        uint8_t type_bits = (pkt_type == Q_PKT_INITIAL) ? 0x00u : 0x20u;
        out[p++] = (uint8_t)(0xC0u | type_bits | (pn_len - 1u));
        out[p++] = 0; out[p++] = 0; out[p++] = 0; out[p++] = 1;
        out[p++] = c->dcid_len; memcpy(out + p, c->dcid, c->dcid_len); p += c->dcid_len;
        out[p++] = 8u; memcpy(out + p, c->scid, 8); p += 8u;
        if (pkt_type == Q_PKT_INITIAL) out[p++] = 0u; /* token len 0 */
        p += q_vi_put(out + p, (uint64_t)(pn_len + use_len + 16u));
        pn_off = p;
    }
    out[p++] = (uint8_t)((pn >> 8) & 0xFFu);
    out[p++] = (uint8_t)(pn & 0xFFu);

    uint8_t tag[16];
    if (q_gcm_seal(k->key, k->iv, pn, out, p, pt, use_len, out + p, tag) != 0) return -1;
    memcpy(out + p + use_len, tag, 16);
    size_t total = p + use_len + 16u;

    /* 3x amplification defense before peer address validation */
    if (!c->addr_validated && c->bytes_tx + total > c->bytes_rx * 3ULL) {
        __atomic_fetch_add(&g_qshm->amp_drops, 1ULL, __ATOMIC_RELAXED);
        return -2;
    }

    /* Header protection */
    uint8_t mask[16];
    if (q_aes128_ecb_block(k->hp, out + pn_off + 4u, mask) != 0) return -1;
    out[0] ^= (uint8_t)(mask[0] & (is_long ? 0x0Fu : 0x1Fu));
    for (size_t i = 0; i < pn_len; i++) out[pn_off + i] ^= mask[1u + i];

    int rc = q_udp_send(fd, c->peer_ip_ho, c->peer_port_ho, out, total);
    if (rc > 0) {
        c->bytes_tx += (uint64_t)total;
        if (record_for_loss && pkt_type == Q_PKT_1RTT) {
            int slot = -1;
            for (int i = 0; i < Q_MAX_SENT; i++) {
                if (!c->sent[i].active) { slot = i; break; }
            }
            if (slot < 0) slot = (int)(pn % Q_MAX_SENT);
            c->sent[slot].active = 1;
            c->sent[slot].pn = pn;
            c->sent[slot].sent_us = q_mono_us();
            c->sent[slot].retries = 0;
            c->sent[slot].pkt_type = pkt_type;
            c->sent[slot].payload_len = use_len;
            memcpy(c->sent[slot].payload, pt, use_len);
        }
    }
    return rc;
}

static void q_send_ack_only(int fd, q_conn_t *c, uint8_t pkt_type, uint64_t rx_pn) {
    uint8_t f[32]; size_t p = 0;
    f[p++] = 0x02u; /* ACK */
    p += q_vi_put(f + p, rx_pn); /* largest acked */
    p += q_vi_put(f + p, 0);     /* ack delay */
    p += q_vi_put(f + p, 0);     /* ack range count */
    p += q_vi_put(f + p, 0);     /* first ack range */
    (void)q_send_protected(fd, c, pkt_type, f, p, 0, UINT64_MAX);
}

/* ---- Stateless Retry Token & RFC 9001 §5.8 Retry Packet ---- */
static void q_send_retry(int fd, uint32_t peer_ip_ho, uint16_t peer_port_ho,
                         const uint8_t *odcid, uint8_t odcid_len,
                         const uint8_t *cscid, uint8_t cscid_len) {
    uint8_t new_scid[8];
    new_scid[0] = (uint8_t)(0xA0u | (g_qworker_id & 0x0Fu));
    q_rand_bytes(new_scid + 1, 7);

    uint32_t now_s = (uint32_t)yam_pal_unix_time();
    uint8_t tok[64]; size_t tp = 0;
    tok[tp++] = (uint8_t)(now_s >> 24); tok[tp++] = (uint8_t)(now_s >> 16);
    tok[tp++] = (uint8_t)(now_s >> 8);  tok[tp++] = (uint8_t)now_s;
    tok[tp++] = (uint8_t)(peer_ip_ho >> 24); tok[tp++] = (uint8_t)(peer_ip_ho >> 16);
    tok[tp++] = (uint8_t)(peer_ip_ho >> 8);  tok[tp++] = (uint8_t)peer_ip_ho;
    tok[tp++] = odcid_len;
    memcpy(tok + tp, odcid, odcid_len); tp += odcid_len;
    uint8_t mac[32];
    q_hmac_sha256(g_qretry_key, 32, tok, tp, mac);
    memcpy(tok + tp, mac, 16); tp += 16;

    uint8_t pkt[256]; size_t p = 0;
    pkt[p++] = 0xF0u; /* Retry long header */
    pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 0; pkt[p++] = 1;
    pkt[p++] = cscid_len; memcpy(pkt + p, cscid, cscid_len); p += cscid_len;
    pkt[p++] = 8u; memcpy(pkt + p, new_scid, 8); p += 8u;
    memcpy(pkt + p, tok, tp); p += tp;

    /* RFC 9001 §5.8 Retry Pseudo-Packet AAD */
    uint8_t aad[300]; size_t ap = 0;
    aad[ap++] = odcid_len;
    memcpy(aad + ap, odcid, odcid_len); ap += odcid_len;
    memcpy(aad + ap, pkt, p); ap += p;
    uint8_t tag[16];
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, Q_RETRY_KEY, 128) == 0) {
        (void)mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 0,
                                        Q_RETRY_NONCE, 12, aad, ap, NULL, NULL, 16, tag);
    }
    mbedtls_gcm_free(&gcm);
    memcpy(pkt + p, tag, 16); p += 16;
    (void)q_udp_send(fd, peer_ip_ho, peer_port_ho, pkt, p);
    __atomic_fetch_add(&g_qshm->retry_sent, 1ULL, __ATOMIC_RELAXED);
}

static int q_verify_retry_token(const uint8_t *tok, size_t tlen, uint32_t peer_ip_ho,
                                uint8_t *out_odcid, uint8_t *out_odcid_len) {
    if (tlen < 9u + 16u || tlen > 64u) return 0;
    uint8_t ocl = tok[8];
    if (9u + (size_t)ocl + 16u != tlen || ocl > 20u) return 0;
    uint8_t mac[32];
    q_hmac_sha256(g_qretry_key, 32, tok, 9u + ocl, mac);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(mac[i] ^ tok[9u + ocl + (size_t)i]);
    if (diff != 0) return 0;
    uint32_t ts = ((uint32_t)tok[0] << 24) | ((uint32_t)tok[1] << 16) |
                  ((uint32_t)tok[2] << 8)  | tok[3];
    uint32_t ip = ((uint32_t)tok[4] << 24) | ((uint32_t)tok[5] << 16) |
                  ((uint32_t)tok[6] << 8)  | tok[7];
    uint32_t now_s = (uint32_t)yam_pal_unix_time();
    if (ip != peer_ip_ho) return 0;
    if (now_s > ts && now_s - ts > 60u) return 0;
    if (out_odcid && out_odcid_len) {
        memcpy(out_odcid, tok + 9, ocl);
        *out_odcid_len = ocl;
    }
    return 1;
}

/* ---- 0-RTT Session Ticket & Anti-Replay ---- */
static void q_ticket_xor_psk(const uint8_t nonce[8], uint8_t psk[32]) {
    uint8_t pad[32];
    q_hmac_sha256(g_qticket_key, 32, nonce, 8, pad);
    for (int i = 0; i < 32; i++) psk[i] ^= pad[i];
}

static size_t q_build_ticket_blob(const uint8_t psk[32], const uint8_t nonce[8],
                                  const char *sni, uint8_t *out, size_t cap) {
    size_t slen = strlen(sni);
    if (slen > 64u) slen = 64u;
    size_t need = 4u + 4u + 8u + 32u + 1u + slen + 16u;
    if (need > cap) return 0;
    uint32_t now_s = (uint32_t)yam_pal_unix_time();
    size_t p = 0;
    memcpy(out + p, "YQ01", 4); p += 4;
    out[p++] = (uint8_t)(now_s >> 24); out[p++] = (uint8_t)(now_s >> 16);
    out[p++] = (uint8_t)(now_s >> 8);  out[p++] = (uint8_t)now_s;
    memcpy(out + p, nonce, 8); p += 8;
    uint8_t enc_psk[32];
    memcpy(enc_psk, psk, 32);
    q_ticket_xor_psk(nonce, enc_psk);
    memcpy(out + p, enc_psk, 32); p += 32;
    out[p++] = (uint8_t)slen;
    if (slen > 0) { memcpy(out + p, sni, slen); p += slen; }
    uint8_t mac[32];
    q_hmac_sha256(g_qticket_key, 32, out, p, mac);
    memcpy(out + p, mac, 16); p += 16;
    return p;
}

static int q_open_ticket_blob(const uint8_t *in, size_t len, uint8_t out_psk[32], uint8_t out_nonce[8]) {
    if (len < 4u + 4u + 8u + 32u + 1u + 16u) return 0;
    if (memcmp(in, "YQ01", 4) != 0) return 0;
    size_t slen = in[48];
    if (49u + slen + 16u != len) return 0;
    uint8_t mac[32];
    q_hmac_sha256(g_qticket_key, 32, in, 49u + slen, mac);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(mac[i] ^ in[49u + slen + (size_t)i]);
    if (diff != 0) return 0;
    uint32_t ts = ((uint32_t)in[4] << 24) | ((uint32_t)in[5] << 16) |
                  ((uint32_t)in[6] << 8)  | in[7];
    uint32_t now_s = (uint32_t)yam_pal_unix_time();
    if (now_s > ts && now_s - ts > 3600u) return 0;
    memcpy(out_nonce, in + 8, 8);
    memcpy(out_psk, in + 16, 32);
    q_ticket_xor_psk(out_nonce, out_psk);
    return 1;
}

static int q_replay_check_and_mark(const uint8_t nonce[8], const uint8_t cli_rand[32]) {
    uint8_t tmp[40], dg[32];
    memcpy(tmp, nonce, 8);
    memcpy(tmp + 8, cli_rand, 32);
    q_sha256(tmp, 40, dg);
    uint32_t now_s = (uint32_t)yam_pal_unix_time();
    for (int i = 0; i < Q_REPLAY_CAP; i++) {
        if (g_qreplay[i].used && memcmp(g_qreplay[i].hash, dg, 16) == 0) {
            if (now_s <= g_qreplay[i].ts_s + Q_REPLAY_WIN_S) return 0; /* REPLAY */
        }
    }
    q_replay_ent_t *e = &g_qreplay[g_qreplay_idx++ % Q_REPLAY_CAP];
    e->used = 1;
    memcpy(e->hash, dg, 16);
    e->ts_s = now_s;
    return 1;
}

/* ---- Send HTTP/3 Server Control Stream + NewSessionTicket ---- */
static void q_send_h3_settings(int fd, q_conn_t *c) {
    if (c->ctrl_sent) return;
    c->ctrl_sent = 1;
    /* STREAM frame on unidirectional server control stream 3: type=0x00, SETTINGS frame (0x04, len=0) */
    uint8_t sf[16]; size_t p = 0;
    sf[p++] = 0x0Au; /* STREAM + LEN */
    p += q_vi_put(sf + p, 3ULL); /* server uni control stream */
    p += q_vi_put(sf + p, 3ULL);
    sf[p++] = 0x00u; /* HTTP/3 control stream type */
    sf[p++] = 0x04u; /* SETTINGS */
    sf[p++] = 0x00u; /* 0-length SETTINGS */
    (void)q_send_protected(fd, c, Q_PKT_1RTT, sf, p, 0, UINT64_MAX);
}

static void q_send_new_session_ticket(int fd, q_conn_t *c) {
    if (c->nst_sent) return;
    c->nst_sent = 1;
    uint8_t nonce[8];
    q_rand_bytes(nonce, 8);
    uint8_t psk[32];
    q_hkdf_expand_label(c->res_master, "resumption", nonce, 8, psk, 32);
    uint8_t ticket[160];
    size_t tlen = q_build_ticket_blob(psk, nonce, c->sni, ticket, sizeof(ticket));
    if (tlen == 0) return;

    /* TLS 1.3 NewSessionTicket (0x04) */
    uint8_t body[220]; size_t bp = 0;
    body[bp++] = 0x00; body[bp++] = 0x00; body[bp++] = 0x0E; body[bp++] = 0x10; /* lifetime 3600s */
    body[bp++] = 0x01; body[bp++] = 0x02; body[bp++] = 0x03; body[bp++] = 0x04; /* age_add */
    body[bp++] = 8u; memcpy(body + bp, nonce, 8); bp += 8;
    body[bp++] = (uint8_t)(tlen >> 8); body[bp++] = (uint8_t)(tlen & 0xFFu);
    memcpy(body + bp, ticket, tlen); bp += tlen;
    /* early_data extension (0x002a, len 4, max_early_data_size=16384) */
    body[bp++] = 0x00; body[bp++] = 0x0A; /* ext list len */
    body[bp++] = 0x00; body[bp++] = 0x2A;
    body[bp++] = 0x00; body[bp++] = 0x04;
    body[bp++] = 0x00; body[bp++] = 0x00; body[bp++] = 0x40; body[bp++] = 0x00;

    uint8_t cf[256]; size_t cp = 0;
    cf[cp++] = 0x06u; /* CRYPTO */
    cp += q_vi_put(cf + cp, 0ULL);
    cp += q_vi_put(cf + cp, (uint64_t)(4u + bp));
    cf[cp++] = 0x04u; /* NewSessionTicket */
    cf[cp++] = (uint8_t)((bp >> 16) & 0xFFu);
    cf[cp++] = (uint8_t)((bp >> 8) & 0xFFu);
    cf[cp++] = (uint8_t)(bp & 0xFFu);
    memcpy(cf + cp, body, bp); cp += bp;
    (void)q_send_protected(fd, c, Q_PKT_1RTT, cf, cp, 0, UINT64_MAX);
}

/* ---- Process TLS 1.3 ClientHello & Send Server Flight ---- */
static void q_send_crypto_flight(int fd, q_conn_t *c, uint8_t pkt_type,
                                 const uint8_t *hs, size_t hslen) {
    size_t off = 0;
    while (off < hslen) {
        size_t chunk = hslen - off;
        if (chunk > 980u) chunk = 980u;
        uint8_t f[1024]; size_t fp = 0;
        f[fp++] = 0x06u; /* CRYPTO */
        fp += q_vi_put(f + fp, (uint64_t)off);
        fp += q_vi_put(f + fp, (uint64_t)chunk);
        memcpy(f + fp, hs + off, chunk); fp += chunk;
        (void)q_send_protected(fd, c, pkt_type, f, fp, 0, UINT64_MAX);
        off += chunk;
    }
}

static int q_process_client_hello(int fd, int64_t tls_ctx, q_conn_t *c,
                                  const uint8_t *ch, size_t chlen) {
    if (chlen < 42u || ch[0] != 0x01u) return -1;
    uint32_t mlen = ((uint32_t)ch[1] << 16) | ((uint32_t)ch[2] << 8) | ch[3];
    if (4u + mlen > chlen) return -1;
    size_t msg_len = 4u + mlen;
    size_t p = 4u + 2u; /* type + len + legacy_version */
    const uint8_t *cli_rand = ch + p; p += 32u;
    size_t sid_len = ch[p++];
    if (p + sid_len + 2u > msg_len) return -1;
    const uint8_t *legacy_sid = ch + p; p += sid_len;
    size_t cs_len = ((size_t)ch[p] << 8) | ch[p + 1u]; p += 2u;
    if (p + cs_len + 1u > msg_len) return -1;
    p += cs_len;
    size_t comp_len = ch[p++];
    if (p + comp_len + 2u > msg_len) return -1;
    p += comp_len;
    size_t ext_len = ((size_t)ch[p] << 8) | ch[p + 1u]; p += 2u;
    if (p + ext_len > msg_len) return -1;
    size_t ext_end = p + ext_len;

    uint8_t cli_x25519[32]; int has_x25519 = 0;
    int has_h3 = 0, has_early = 0;
    const uint8_t *ticket_ptr = NULL; size_t ticket_len = 0;
    c->sni[0] = '\0';

    while (p + 4u <= ext_end) {
        uint16_t et = (uint16_t)(((uint16_t)ch[p] << 8) | ch[p + 1u]);
        uint16_t el = (uint16_t)(((uint16_t)ch[p + 2u] << 8) | ch[p + 3u]);
        p += 4u;
        if (p + el > ext_end) break;
        const uint8_t *ep = ch + p;
        if (et == 0x0000u && el >= 5u) { /* SNI */
            size_t nl = ((size_t)ep[3] << 8) | ep[4];
            if (5u + nl <= el && nl < sizeof(c->sni)) {
                memcpy(c->sni, ep + 5u, nl);
                c->sni[nl] = '\0';
            }
        } else if (et == 0x0010u && el >= 3u) { /* ALPN */
            size_t lp = 2u;
            while (lp < el) {
                size_t pl = ep[lp++];
                if (lp + pl > el) break;
                if (pl == 2u && ep[lp] == 'h' && ep[lp + 1u] == '3') has_h3 = 1;
                lp += pl;
            }
        } else if (et == 0x0033u && el >= 6u) { /* key_share */
            size_t kp = 2u;
            while (kp + 4u <= el) {
                uint16_t grp = (uint16_t)(((uint16_t)ep[kp] << 8) | ep[kp + 1u]);
                uint16_t kl  = (uint16_t)(((uint16_t)ep[kp + 2u] << 8) | ep[kp + 3u]);
                kp += 4u;
                if (kp + kl > el) break;
                if (grp == 0x001du && kl == 32u) {
                    memcpy(cli_x25519, ep + kp, 32u);
                    has_x25519 = 1;
                }
                kp += kl;
            }
        } else if (et == 0x002au) { /* early_data */
            has_early = 1;
        } else if (et == 0x0029u && el >= 6u) { /* pre_shared_key (simplified first identity) */
            size_t id_list = ((size_t)ep[0] << 8) | ep[1];
            if (2u + id_list <= el && id_list >= 2u) {
                size_t id0_len = ((size_t)ep[2] << 8) | ep[3];
                if (4u + id0_len <= 2u + id_list) {
                    ticket_ptr = ep + 4u;
                    ticket_len = id0_len;
                }
            }
        }
        p += el;
    }

    if (!has_x25519 || !has_h3) {
        __atomic_fetch_add(&g_qshm->handshakes_failed, 1ULL, __ATOMIC_RELAXED);
        return -1;
    }

    const mbedtls_x509_crt *crt = NULL;
    mbedtls_pk_context *key = NULL;
    mbedtls_ctr_drbg_context *drbg = NULL;
    uint32_t cgen = 0;
    if (yam_pal_tls_srv_export_active(tls_ctx, c->sni, &crt, &key, &drbg, &cgen) != 0 || !crt || !key) {
        __atomic_fetch_add(&g_qshm->handshakes_failed, 1ULL, __ATOMIC_RELAXED);
        return -1;
    }
    c->cert_gen = cgen;
    __atomic_store_n(&g_qshm->cert_gen, cgen, __ATOMIC_RELAXED);

    /* Init TLS 1.3 transcript hash */
    mbedtls_sha256_init(&c->th);
    (void)mbedtls_sha256_starts(&c->th, 0);
    (void)mbedtls_sha256_update(&c->th, ch, msg_len);
    uint8_t ch_hash[32];
    mbedtls_sha256_context th_copy;
    mbedtls_sha256_init(&th_copy);
    mbedtls_sha256_clone(&th_copy, &c->th);
    (void)mbedtls_sha256_finish(&th_copy, ch_hash);
    mbedtls_sha256_free(&th_copy);

    /* Early secret (optional 0-RTT PSK + anti-replay check) */
    uint8_t zeros32[32]; memset(zeros32, 0, 32);
    uint8_t empty_hash[32]; q_sha256(NULL, 0, empty_hash);
    uint8_t psk32[32]; memset(psk32, 0, 32);
    uint8_t t_nonce[8];
    int psk_valid = 0;
    if (has_early && ticket_ptr && q_open_ticket_blob(ticket_ptr, ticket_len, psk32, t_nonce)) {
        psk_valid = 1;
        if (q_replay_check_and_mark(t_nonce, cli_rand)) {
            c->zero_rtt_accepted = 1;
            __atomic_fetch_add(&g_qshm->zero_rtt_accepted, 1ULL, __ATOMIC_RELAXED);
        } else {
            c->zero_rtt_accepted = 0;
            __atomic_fetch_add(&g_qshm->zero_rtt_rejected, 1ULL, __ATOMIC_RELAXED);
        }
    }
    uint8_t early_secret[32];
    q_hkdf_extract(zeros32, 32, psk_valid ? psk32 : zeros32, 32, early_secret);
    if (c->zero_rtt_accepted) {
        uint8_t ce_sec[32];
        q_derive_secret(early_secret, "c e traffic", ch_hash, ce_sec);
        q_derive_keys(ce_sec, &c->zrtt_rx);
    }

    /* Server X25519 keygen + ECDHE shared secret */
    uint8_t srv_priv[32], srv_pub[32], shared[32];
    if (drbg) (void)mbedtls_ctr_drbg_random(drbg, srv_priv, 32);
    else q_rand_bytes(srv_priv, 32);
    yam_x25519_base(srv_pub, srv_priv);
    yam_x25519(shared, srv_priv, cli_x25519);

    /* Build ServerHello */
    uint8_t srv_rand[32];
    if (drbg) (void)mbedtls_ctr_drbg_random(drbg, srv_rand, 32);
    else q_rand_bytes(srv_rand, 32);
    uint8_t sh[200]; size_t sp = 4u;
    sh[sp++] = 0x03; sh[sp++] = 0x03;
    memcpy(sh + sp, srv_rand, 32); sp += 32;
    sh[sp++] = (uint8_t)sid_len;
    if (sid_len > 0) { memcpy(sh + sp, legacy_sid, sid_len); sp += sid_len; }
    sh[sp++] = 0x13; sh[sp++] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    sh[sp++] = 0x00;
    size_t el_pos = sp; sp += 2u;
    /* supported_versions = 0x0304 */
    sh[sp++] = 0x00; sh[sp++] = 0x2b; sh[sp++] = 0x00; sh[sp++] = 0x02;
    sh[sp++] = 0x03; sh[sp++] = 0x04;
    /* key_share = X25519 */
    sh[sp++] = 0x00; sh[sp++] = 0x33; sh[sp++] = 0x00; sh[sp++] = 0x24;
    sh[sp++] = 0x00; sh[sp++] = 0x1d; sh[sp++] = 0x00; sh[sp++] = 0x20;
    memcpy(sh + sp, srv_pub, 32); sp += 32;
    if (psk_valid) { /* pre_shared_key selected_identity = 0 */
        sh[sp++] = 0x00; sh[sp++] = 0x29; sh[sp++] = 0x00; sh[sp++] = 0x02;
        sh[sp++] = 0x00; sh[sp++] = 0x00;
    }
    size_t sh_ext_len = sp - (el_pos + 2u);
    sh[el_pos] = (uint8_t)(sh_ext_len >> 8); sh[el_pos + 1u] = (uint8_t)(sh_ext_len & 0xFFu);
    size_t sh_body = sp - 4u;
    sh[0] = 0x02u;
    sh[1] = (uint8_t)((sh_body >> 16) & 0xFFu);
    sh[2] = (uint8_t)((sh_body >> 8) & 0xFFu);
    sh[3] = (uint8_t)(sh_body & 0xFFu);

    /* Update transcript & derive Handshake keys */
    (void)mbedtls_sha256_update(&c->th, sh, sp);
    uint8_t chsh_hash[32];
    mbedtls_sha256_init(&th_copy);
    mbedtls_sha256_clone(&th_copy, &c->th);
    (void)mbedtls_sha256_finish(&th_copy, chsh_hash);
    mbedtls_sha256_free(&th_copy);

    uint8_t d1[32], hs_secret[32];
    q_derive_secret(early_secret, "derived", empty_hash, d1);
    q_hkdf_extract(d1, 32, shared, 32, hs_secret);
    q_derive_secret(hs_secret, "c hs traffic", chsh_hash, c->c_hs_secret);
    q_derive_secret(hs_secret, "s hs traffic", chsh_hash, c->s_hs_secret);
    q_derive_keys(c->c_hs_secret, &c->hs_rx);
    q_derive_keys(c->s_hs_secret, &c->hs_tx);

    /* Send ServerHello in Initial packet */
    q_send_crypto_flight(fd, c, Q_PKT_INITIAL, sh, sp);

    /* Build Handshake flight: EncryptedExtensions + Certificate + CertificateVerify + Finished */
    uint8_t flight[4096]; size_t fp = 0;

    /* 1. EncryptedExtensions */
    uint8_t ee[128]; size_t eep = 4u;
    size_t ee_el_pos = eep; eep += 2u;
    /* ALPN "h3" */
    ee[eep++] = 0x00; ee[eep++] = 0x10; ee[eep++] = 0x00; ee[eep++] = 0x05;
    ee[eep++] = 0x00; ee[eep++] = 0x03; ee[eep++] = 0x02; ee[eep++] = 'h'; ee[eep++] = '3';
    /* quic_transport_parameters (0x0039): initial_max_data, max_stream_data, max_streams_bidi, initial_scid */
    uint8_t tp[64]; size_t tpp = 0;
    tp[tpp++] = 0x04; tp[tpp++] = 0x04; tpp += q_vi_put(tp + tpp, 1048576ULL);
    tp[tpp++] = 0x05; tp[tpp++] = 0x04; tpp += q_vi_put(tp + tpp, 262144ULL);
    tp[tpp++] = 0x06; tp[tpp++] = 0x04; tpp += q_vi_put(tp + tpp, 262144ULL);
    tp[tpp++] = 0x07; tp[tpp++] = 0x04; tpp += q_vi_put(tp + tpp, 262144ULL);
    tp[tpp++] = 0x08; tp[tpp++] = 0x01; tp[tpp++] = 64u;
    tp[tpp++] = 0x0f; tp[tpp++] = 0x08; memcpy(tp + tpp, c->scid, 8); tpp += 8;
    tp[tpp++] = 0x00; tp[tpp++] = c->odcid_len;
    memcpy(tp + tpp, c->odcid, c->odcid_len); tpp += c->odcid_len;
    ee[eep++] = 0x00; ee[eep++] = 0x39;
    ee[eep++] = (uint8_t)(tpp >> 8); ee[eep++] = (uint8_t)(tpp & 0xFFu);
    memcpy(ee + eep, tp, tpp); eep += tpp;
    if (c->zero_rtt_accepted) {
        ee[eep++] = 0x00; ee[eep++] = 0x2a; ee[eep++] = 0x00; ee[eep++] = 0x00;
    }
    size_t ee_el = eep - (ee_el_pos + 2u);
    ee[ee_el_pos] = (uint8_t)(ee_el >> 8); ee[ee_el_pos + 1u] = (uint8_t)(ee_el & 0xFFu);
    size_t ee_body = eep - 4u;
    ee[0] = 0x08u; ee[1] = (uint8_t)(ee_body >> 16); ee[2] = (uint8_t)(ee_body >> 8); ee[3] = (uint8_t)ee_body;
    memcpy(flight + fp, ee, eep); fp += eep;
    (void)mbedtls_sha256_update(&c->th, ee, eep);

    /* 2. Certificate */
    if (fp + 16u + crt->raw.len > sizeof(flight)) return -1;
    size_t c_start = fp;
    flight[fp++] = 0x0Bu; fp += 3u;
    flight[fp++] = 0x00u; /* context len 0 */
    size_t list_len_pos = fp; fp += 3u;
    flight[fp++] = (uint8_t)((crt->raw.len >> 16) & 0xFFu);
    flight[fp++] = (uint8_t)((crt->raw.len >> 8) & 0xFFu);
    flight[fp++] = (uint8_t)(crt->raw.len & 0xFFu);
    memcpy(flight + fp, crt->raw.p, crt->raw.len); fp += crt->raw.len;
    flight[fp++] = 0x00; flight[fp++] = 0x00; /* cert extensions len 0 */
    size_t list_len = fp - (list_len_pos + 3u);
    flight[list_len_pos] = (uint8_t)(list_len >> 16);
    flight[list_len_pos + 1u] = (uint8_t)(list_len >> 8);
    flight[list_len_pos + 2u] = (uint8_t)(list_len & 0xFFu);
    size_t c_body = fp - (c_start + 4u);
    flight[c_start + 1u] = (uint8_t)(c_body >> 16);
    flight[c_start + 2u] = (uint8_t)(c_body >> 8);
    flight[c_start + 3u] = (uint8_t)(c_body & 0xFFu);
    (void)mbedtls_sha256_update(&c->th, flight + c_start, fp - c_start);

    /* 3. CertificateVerify */
    uint8_t th_cv[32];
    mbedtls_sha256_init(&th_copy);
    mbedtls_sha256_clone(&th_copy, &c->th);
    (void)mbedtls_sha256_finish(&th_copy, th_cv);
    mbedtls_sha256_free(&th_copy);

    uint8_t cv_in[130];
    memset(cv_in, 0x20, 64);
    memcpy(cv_in + 64, "TLS 1.3, server CertificateVerify", 33);
    cv_in[97] = 0x00;
    memcpy(cv_in + 98, th_cv, 32);
    uint8_t cv_hash[32];
    q_sha256(cv_in, 130, cv_hash);

    uint8_t sig[512]; size_t sig_len = 0; uint16_t sig_alg = 0x0403u;
    int s_rc = -1;
    if (mbedtls_pk_get_type(key) == MBEDTLS_PK_RSA) {
        sig_alg = 0x0804u;
        s_rc = mbedtls_pk_sign_ext(MBEDTLS_PK_RSASSA_PSS, key, MBEDTLS_MD_SHA256,
                                   cv_hash, 32, sig, sizeof(sig), &sig_len,
                                   mbedtls_ctr_drbg_random, drbg);
    } else {
        sig_alg = 0x0403u;
        s_rc = mbedtls_pk_sign(key, MBEDTLS_MD_SHA256, cv_hash, 32, sig, sizeof(sig), &sig_len,
                               mbedtls_ctr_drbg_random, drbg);
    }
    if (s_rc != 0) {
        __atomic_fetch_add(&g_qshm->handshakes_failed, 1ULL, __ATOMIC_RELAXED);
        return -1;
    }
    size_t cv_start = fp;
    size_t cv_body = 4u + sig_len;
    flight[fp++] = 0x0Fu;
    flight[fp++] = (uint8_t)(cv_body >> 16);
    flight[fp++] = (uint8_t)(cv_body >> 8);
    flight[fp++] = (uint8_t)(cv_body & 0xFFu);
    flight[fp++] = (uint8_t)(sig_alg >> 8);
    flight[fp++] = (uint8_t)(sig_alg & 0xFFu);
    flight[fp++] = (uint8_t)(sig_len >> 8);
    flight[fp++] = (uint8_t)(sig_len & 0xFFu);
    memcpy(flight + fp, sig, sig_len); fp += sig_len;
    (void)mbedtls_sha256_update(&c->th, flight + cv_start, fp - cv_start);

    /* 4. Finished */
    uint8_t th_fin[32], fin_key[32], verify_data[32];
    mbedtls_sha256_init(&th_copy);
    mbedtls_sha256_clone(&th_copy, &c->th);
    (void)mbedtls_sha256_finish(&th_copy, th_fin);
    mbedtls_sha256_free(&th_copy);
    q_hkdf_expand_label(c->s_hs_secret, "finished", NULL, 0, fin_key, 32);
    q_hmac_sha256(fin_key, 32, th_fin, 32, verify_data);
    size_t fin_start = fp;
    flight[fp++] = 0x14u; flight[fp++] = 0; flight[fp++] = 0; flight[fp++] = 32u;
    memcpy(flight + fp, verify_data, 32); fp += 32u;
    (void)mbedtls_sha256_update(&c->th, flight + fin_start, fp - fin_start);

    /* Save transcript hash through server Finished & derive 1-RTT Application keys */
    mbedtls_sha256_init(&th_copy);
    mbedtls_sha256_clone(&th_copy, &c->th);
    (void)mbedtls_sha256_finish(&th_copy, c->transcript_hash_sfin);
    mbedtls_sha256_free(&th_copy);

    uint8_t d2[32];
    q_derive_secret(hs_secret, "derived", empty_hash, d2);
    q_hkdf_extract(d2, 32, zeros32, 32, c->master_secret);
    q_derive_secret(c->master_secret, "c ap traffic", c->transcript_hash_sfin, c->c_ap_secret);
    q_derive_secret(c->master_secret, "s ap traffic", c->transcript_hash_sfin, c->s_ap_secret);
    q_derive_keys(c->c_ap_secret, &c->ap_rx);
    q_derive_keys(c->s_ap_secret, &c->ap_tx);

    /* Transmit Handshake flight */
    q_send_crypto_flight(fd, c, Q_PKT_HANDSHAKE, flight, fp);
    return 0;
}

/* ---- HTTP/3 QPACK Static-Table Parser & Response Builder ---- */
static const char *qpack_static_name(uint64_t idx, const char **out_val) {
    *out_val = "";
    switch (idx) {
        case 0:  return ":authority";
        case 1:  *out_val = "/"; return ":path";
        case 15: *out_val = "CONNECT"; return ":method";
        case 16: *out_val = "DELETE"; return ":method";
        case 17: *out_val = "GET"; return ":method";
        case 18: *out_val = "HEAD"; return ":method";
        case 19: *out_val = "OPTIONS"; return ":method";
        case 20: *out_val = "POST"; return ":method";
        case 21: *out_val = "PUT"; return ":method";
        case 22: *out_val = "http"; return ":scheme";
        case 23: *out_val = "https"; return ":scheme";
        case 29: *out_val = "*/*"; return "accept";
        case 31: return "accept-encoding";
        case 44: return "content-type";
        case 50: return "host";
        case 95: return "user-agent";
        default: return NULL;
    }
}

static size_t q_read_pref_int(const uint8_t *b, size_t len, uint8_t prefix_bits, uint64_t *out) {
    if (len == 0) return 0;
    uint64_t mask = (1ULL << prefix_bits) - 1ULL;
    uint64_t v = b[0] & mask;
    if (v < mask) { *out = v; return 1; }
    size_t i = 1; uint64_t m = 0;
    while (i < len) {
        uint8_t c = b[i++];
        v += (uint64_t)(c & 0x7Fu) << m;
        if ((c & 0x80u) == 0) { *out = v; return i; }
        m += 7;
        if (m > 56) return 0;
    }
    return 0;
}

static int q_build_req_json(q_conn_t *c, q_stream_t *st, char *out, size_t cap) {
    const uint8_t *b = st->buf;
    size_t len = st->len;
    size_t p = 0, used = 0;
    char method[16] = "GET";
    char path[512] = "/";
    char host[128] = "";
    char body[2048]; size_t blen = 0;
    size_t hp_start = 0;
    char hbuf[2048]; size_t hbp = 0;
    hbuf[hbp++] = '{';
    int hcount = 0;

    if (c->sni[0]) { memcpy(host, c->sni, strlen(c->sni) + 1); }

    while (p < len) {
        uint64_t ft = 0, fl = 0;
        if (!q_vi_get(b + p, len - p, &ft, &used)) break;
        p += used;
        if (!q_vi_get(b + p, len - p, &fl, &used)) break;
        p += used;
        if (p + fl > len) break;
        const uint8_t *fp = b + p;
        size_t flen = (size_t)fl;
        p += flen;

        if (ft == 0x01u && flen >= 2u) { /* HEADERS (QPACK) */
            size_t qi = 2u; /* skip Required Insert Count + Delta Base (0x00 0x00) */
            while (qi < flen) {
                uint8_t c0 = fp[qi];
                const char *kname = NULL, *kval = "";
                uint8_t vbuf[512]; size_t vlen = 0;
                uint8_t nbuf[128]; size_t nlen = 0;
                if ((c0 & 0xC0u) == 0xC0u) { /* Indexed Field Line (static) */
                    uint64_t idx = 0;
                    size_t n = q_read_pref_int(fp + qi, flen - qi, 6, &idx);
                    if (n == 0) break;
                    qi += n;
                    kname = qpack_static_name(idx, &kval);
                    if (kname) {
                        vlen = strlen(kval);
                        if (vlen > sizeof(vbuf) - 1) vlen = sizeof(vbuf) - 1;
                        memcpy(vbuf, kval, vlen);
                    }
                } else if ((c0 & 0xF0u) == 0x50u) { /* Literal with Static Name Reference */
                    uint64_t idx = 0;
                    size_t n = q_read_pref_int(fp + qi, flen - qi, 4, &idx);
                    if (n == 0) break;
                    qi += n;
                    if (qi >= flen) break;
                    uint64_t sl = 0;
                    size_t sn = q_read_pref_int(fp + qi, flen - qi, 7, &sl);
                    if (sn == 0 || qi + sn + sl > flen) break;
                    qi += sn;
                    kname = qpack_static_name(idx, &kval);
                    vlen = (size_t)sl < sizeof(vbuf) - 1 ? (size_t)sl : sizeof(vbuf) - 1;
                    memcpy(vbuf, fp + qi, vlen);
                    qi += (size_t)sl;
                } else if ((c0 & 0xE0u) == 0x20u) { /* Literal with Literal Name */
                    uint64_t nl = 0, sl = 0;
                    size_t nn = q_read_pref_int(fp + qi, flen - qi, 3, &nl);
                    if (nn == 0 || qi + nn + nl > flen) break;
                    qi += nn;
                    nlen = (size_t)nl < sizeof(nbuf) - 1 ? (size_t)nl : sizeof(nbuf) - 1;
                    memcpy(nbuf, fp + qi, nlen); nbuf[nlen] = '\0';
                    qi += (size_t)nl;
                    size_t sn = q_read_pref_int(fp + qi, flen - qi, 7, &sl);
                    if (sn == 0 || qi + sn + sl > flen) break;
                    qi += sn;
                    vlen = (size_t)sl < sizeof(vbuf) - 1 ? (size_t)sl : sizeof(vbuf) - 1;
                    memcpy(vbuf, fp + qi, vlen);
                    qi += (size_t)sl;
                    kname = (const char *)nbuf;
                } else {
                    break;
                }
                if (kname) {
                    vbuf[vlen] = '\0';
                    if (strcmp(kname, ":method") == 0) {
                        size_t cp = vlen < sizeof(method) - 1 ? vlen : sizeof(method) - 1;
                        memcpy(method, vbuf, cp); method[cp] = '\0';
                    } else if (strcmp(kname, ":path") == 0) {
                        size_t cp = vlen < sizeof(path) - 1 ? vlen : sizeof(path) - 1;
                        memcpy(path, vbuf, cp); path[cp] = '\0';
                    } else if (strcmp(kname, ":authority") == 0 || strcmp(kname, "host") == 0) {
                        size_t cp = vlen < sizeof(host) - 1 ? vlen : sizeof(host) - 1;
                        memcpy(host, vbuf, cp); host[cp] = '\0';
                    } else if (kname[0] != ':') {
                        if (hcount > 0 && hbp < sizeof(hbuf) - 2) hbuf[hbp++] = ',';
                        hbp = q_json_append_str(hbuf, sizeof(hbuf) - 2, hbp, kname, strlen(kname));
                        if (hbp < sizeof(hbuf) - 2) hbuf[hbp++] = ':';
                        hbp = q_json_append_str(hbuf, sizeof(hbuf) - 2, hbp, (const char *)vbuf, vlen);
                        hcount++;
                    }
                }
            }
        } else if (ft == 0x00u) { /* DATA */
            size_t cp = flen < sizeof(body) - blen ? flen : sizeof(body) - blen;
            if (cp > 0) { memcpy(body + blen, fp, cp); blen += cp; }
        }
    }
    if (host[0]) {
        if (hcount > 0 && hbp < sizeof(hbuf) - 2) hbuf[hbp++] = ',';
        hbp = q_json_append_str(hbuf, sizeof(hbuf) - 2, hbp, "host", 4);
        if (hbp < sizeof(hbuf) - 2) hbuf[hbp++] = ':';
        hbp = q_json_append_str(hbuf, sizeof(hbuf) - 2, hbp, host, strlen(host));
    }
    hbuf[hbp++] = '}'; hbuf[hbp] = '\0';
    (void)hp_start;

    char ipstr[24];
    q_fmt_ipv4(c->peer_ip_ho, ipstr);
    size_t op = 0;
    const char *p0 = "{\"has_req\":true,\"conn_id\":";
    size_t l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op += q_fmt_u64(c->id, out + op);
    p0 = ",\"stream_id\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op += q_fmt_u64(st->sid, out + op);
    p0 = ",\"is_0rtt\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    p0 = st->is_0rtt ? "true" : "false"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    p0 = ",\"method\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op = q_json_append_str(out, cap - 16, op, method, strlen(method));
    p0 = ",\"path\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op = q_json_append_str(out, cap - 16, op, path, strlen(path));
    p0 = ",\"host\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op = q_json_append_str(out, cap - 16, op, host, strlen(host));
    p0 = ",\"sni\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op = q_json_append_str(out, cap - 16, op, c->sni, strlen(c->sni));
    p0 = ",\"peer_ip\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op = q_json_append_str(out, cap - 16, op, ipstr, strlen(ipstr));
    p0 = ",\"headers\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    if (op + hbp < cap - 64) { memcpy(out + op, hbuf, hbp); op += hbp; }
    p0 = ",\"body\":"; l = strlen(p0); memcpy(out + op, p0, l); op += l;
    op = q_json_append_str(out, cap - 4, op, body, blen);
    out[op++] = '}'; out[op] = '\0';
    __atomic_fetch_add(&g_qshm->h3_requests, 1ULL, __ATOMIC_RELAXED);
    return 1;
}

/* ---- Frame Processing inside Decrypted Packet ---- */
static void q_process_ack(q_conn_t *c, uint64_t largest_acked) {
    uint64_t now_us = q_mono_us();
    for (int i = 0; i < Q_MAX_SENT; i++) {
        if (c->sent[i].active && c->sent[i].pn <= largest_acked) {
            uint64_t rtt = (now_us > c->sent[i].sent_us) ? (now_us - c->sent[i].sent_us) : 100ULL;
            if (c->srtt_us == 0) { c->srtt_us = rtt; c->rttvar_us = rtt / 2; c->min_rtt_us = rtt; }
            else {
                uint64_t diff = (rtt > c->srtt_us) ? (rtt - c->srtt_us) : (c->srtt_us - rtt);
                c->rttvar_us = (3 * c->rttvar_us + diff) / 4;
                c->srtt_us = (7 * c->srtt_us + rtt) / 8;
                if (rtt < c->min_rtt_us) c->min_rtt_us = rtt;
            }
            if (rtt <= 1000ULL)       __atomic_fetch_add(&g_qshm->rtt_le_1ms, 1ULL, __ATOMIC_RELAXED);
            else if (rtt <= 5000ULL)  __atomic_fetch_add(&g_qshm->rtt_le_5ms, 1ULL, __ATOMIC_RELAXED);
            else if (rtt <= 20000ULL) __atomic_fetch_add(&g_qshm->rtt_le_20ms, 1ULL, __ATOMIC_RELAXED);
            else if (rtt <= 100000ULL)__atomic_fetch_add(&g_qshm->rtt_le_100ms, 1ULL, __ATOMIC_RELAXED);
            else                      __atomic_fetch_add(&g_qshm->rtt_gt_100ms, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_qshm->rtt_sum_us, rtt, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_qshm->rtt_count, 1ULL, __ATOMIC_RELAXED);
            c->sent[i].active = 0;
        }
    }
}

static void q_process_frames(int fd, int64_t tls_ctx, q_conn_t *c, uint8_t pkt_type,
                             const uint8_t *pt, size_t plen, uint64_t rx_pn) {
    size_t p = 0, used = 0;
    int need_ack = 0;
    while (p < plen) {
        uint8_t ft = pt[p++];
        if (ft == 0x00u || ft == 0x01u) continue; /* PADDING / PING */
        if (ft == 0x02u || ft == 0x03u) { /* ACK */
            uint64_t largest = 0, delay = 0, rcnt = 0, first_r = 0;
            if (!q_vi_get(pt + p, plen - p, &largest, &used)) break;
            p += used;
            if (!q_vi_get(pt + p, plen - p, &delay, &used)) break;
            p += used;
            if (!q_vi_get(pt + p, plen - p, &rcnt, &used)) break;
            p += used;
            if (!q_vi_get(pt + p, plen - p, &first_r, &used)) break;
            p += used;
            for (uint64_t ri = 0; ri < rcnt; ri++) {
                uint64_t gap = 0, al = 0;
                if (!q_vi_get(pt + p, plen - p, &gap, &used)) break;
                p += used;
                if (!q_vi_get(pt + p, plen - p, &al, &used)) break;
                p += used;
            }
            q_process_ack(c, largest);
            continue;
        }
        if (ft == 0x06u) { /* CRYPTO */
            need_ack = 1;
            uint64_t off = 0, cl = 0;
            if (!q_vi_get(pt + p, plen - p, &off, &used)) break;
            p += used;
            if (!q_vi_get(pt + p, plen - p, &cl, &used)) break;
            p += used;
            if (p + cl > plen) break;
            if (pkt_type == Q_PKT_INITIAL) {
                if (off + cl <= Q_CRYPTO_CAP) {
                    memcpy(c->crypto_in + off, pt + p, (size_t)cl);
                    if (off + cl > c->crypto_in_len) c->crypto_in_len = (size_t)(off + cl);
                }
                if (c->crypto_in_len >= 4u && !c->hs_tx.ready) {
                    uint32_t mlen = ((uint32_t)c->crypto_in[1] << 16) |
                                    ((uint32_t)c->crypto_in[2] << 8) | c->crypto_in[3];
                    if (c->crypto_in_len >= 4u + mlen) {
                        (void)q_process_client_hello(fd, tls_ctx, c, c->crypto_in, 4u + mlen);
                    }
                }
            } else if (pkt_type == Q_PKT_HANDSHAKE) {
                if (off + cl <= Q_CRYPTO_CAP) {
                    memcpy(c->hs_crypto_in + off, pt + p, (size_t)cl);
                    if (off + cl > c->hs_crypto_in_len) c->hs_crypto_in_len = (size_t)(off + cl);
                }
                if (!c->hs_done && c->hs_crypto_in_len >= 36u && c->hs_crypto_in[0] == 0x14u) {
                    uint8_t c_fk[32], expect[32];
                    q_hkdf_expand_label(c->c_hs_secret, "finished", NULL, 0, c_fk, 32);
                    q_hmac_sha256(c_fk, 32, c->transcript_hash_sfin, 32, expect);
                    uint8_t diff = 0;
                    for (int i = 0; i < 32; i++) diff |= (uint8_t)(expect[i] ^ c->hs_crypto_in[4 + i]);
                    if (diff == 0) {
                        c->hs_done = 1;
                        c->addr_validated = 1;
                        (void)mbedtls_sha256_update(&c->th, c->hs_crypto_in, 36);
                        uint8_t cfin_th[32];
                        (void)mbedtls_sha256_finish(&c->th, cfin_th);
                        q_derive_secret(c->master_secret, "res master", cfin_th, c->res_master);
                        __atomic_fetch_add(&g_qshm->handshakes_total, 1ULL, __ATOMIC_RELAXED);
                        q_send_ack_only(fd, c, Q_PKT_HANDSHAKE, rx_pn);
                        q_send_h3_settings(fd, c);
                        q_send_new_session_ticket(fd, c);
                    }
                }
            }
            p += (size_t)cl;
            continue;
        }
        if ((ft & 0xF8u) == 0x08u) { /* STREAM */
            need_ack = 1;
            uint64_t sid = 0, off = 0, slen = 0;
            if (!q_vi_get(pt + p, plen - p, &sid, &used)) break;
            p += used;
            if (ft & 0x04u) { if (!q_vi_get(pt + p, plen - p, &off, &used)) break; p += used; }
            if (ft & 0x02u) { if (!q_vi_get(pt + p, plen - p, &slen, &used)) break; p += used; }
            else slen = plen - p;
            if (p + slen > plen) break;
            if ((sid & 0x03u) == 0x00u) { /* client bidirectional HTTP/3 request stream */
                q_stream_t *st = NULL;
                for (int i = 0; i < Q_MAX_STREAMS; i++) {
                    if (c->streams[i].open && c->streams[i].sid == sid) { st = &c->streams[i]; break; }
                }
                if (!st) {
                    for (int i = 0; i < Q_MAX_STREAMS; i++) {
                        if (!c->streams[i].open) {
                            st = &c->streams[i];
                            memset(st, 0, sizeof(*st));
                            st->open = 1;
                            st->sid = sid;
                            st->is_0rtt = (pkt_type == Q_PKT_0RTT) ? 1 : 0;
                            __atomic_fetch_add(&g_qshm->active_streams, 1ULL, __ATOMIC_RELAXED);
                            break;
                        }
                    }
                }
                if (st && off + slen <= Q_STREAM_CAP) {
                    memcpy(st->buf + off, pt + p, (size_t)slen);
                    if (off + slen > st->len) st->len = (size_t)(off + slen);
                    if (ft & 0x01u) st->fin_rx = 1;
                }
            }
            p += (size_t)slen;
            continue;
        }
        if (ft == 0x1Cu || ft == 0x1Du) { /* CONNECTION_CLOSE */
            c->active = 0;
            break;
        }
        /* Unknown/unneeded frame: stop safely */
        break;
    }
    if (need_ack && pkt_type == Q_PKT_1RTT) c->want_ack_1rtt = 1;
    if (need_ack && pkt_type == Q_PKT_INITIAL && c->init_tx.ready) {
        q_send_ack_only(fd, c, Q_PKT_INITIAL, rx_pn);
    }
}

static q_conn_t *q_find_conn_by_scid(const uint8_t *dcid, uint8_t dlen) {
    if (dlen != 8u) return NULL;
    for (int i = 0; i < Q_MAX_CONNS; i++) {
        if (g_qconns[i].active && memcmp(g_qconns[i].scid, dcid, 8u) == 0) {
            __atomic_fetch_add(&g_qshm->worker_cid_routes, 1ULL, __ATOMIC_RELAXED);
            return &g_qconns[i];
        }
    }
    return NULL;
}

static q_conn_t *q_find_or_alloc_initial(const uint8_t *dcid, uint8_t dlen,
                                          const uint8_t *scid, uint8_t slen,
                                          uint32_t peer_ip_ho, uint16_t peer_port_ho,
                                          int validated) {
    for (int i = 0; i < Q_MAX_CONNS; i++) {
        if (g_qconns[i].active && g_qconns[i].odcid_len == dlen &&
            memcmp(g_qconns[i].odcid, dcid, dlen) == 0) {
            return &g_qconns[i];
        }
    }
    int slot = -1;
    for (int i = 0; i < Q_MAX_CONNS; i++) {
        if (!g_qconns[i].active) { slot = i; break; }
    }
    if (slot < 0) return NULL;
    q_conn_t *c = &g_qconns[slot];
    memset(c, 0, sizeof(*c));
    c->active = 1;
    c->id = g_qnext_id++;
    c->peer_ip_ho = peer_ip_ho;
    c->peer_port_ho = peer_port_ho;
    c->addr_validated = (uint8_t)(validated ? 1 : 0);
    c->scid[0] = (uint8_t)(0xA0u | (g_qworker_id & 0x0Fu));
    q_rand_bytes(c->scid + 1, 7);
    c->dcid_len = (slen <= 20u) ? slen : 20u;
    if (c->dcid_len > 0) memcpy(c->dcid, scid, c->dcid_len);
    c->odcid_len = (dlen <= 20u) ? dlen : 20u;
    if (c->odcid_len > 0) memcpy(c->odcid, dcid, c->odcid_len);
    c->last_rx_ms = q_mono_ms();

    /* Derive RFC 9001 Initial keys from client DCID */
    uint8_t init_sec[32], cli_in[32], srv_in[32];
    q_hkdf_extract(Q_V1_INIT_SALT, 20, dcid, dlen, init_sec);
    q_hkdf_expand_label(init_sec, "client in", NULL, 0, cli_in, 32);
    q_hkdf_expand_label(init_sec, "server in", NULL, 0, srv_in, 32);
    q_derive_keys(cli_in, &c->init_rx);
    q_derive_keys(srv_in, &c->init_tx);
    return c;
}

static void q_handle_datagram(int fd, int64_t tls_ctx, const uint8_t *buf, size_t len,
                              uint32_t peer_ip_ho, uint16_t peer_port_ho) {
    if (len < 20u) return;
    __atomic_fetch_add(&g_qshm->packets_rx, 1ULL, __ATOMIC_RELAXED);

    uint8_t b0 = buf[0];
    int is_long = (b0 & 0x80u) != 0;

    if (is_long) {
        if (len < 7u) return;
        if (buf[1] != 0 || buf[2] != 0 || buf[3] != 0 || buf[4] != 1) return; /* QUIC v1 only */
        uint8_t ltype = (uint8_t)((b0 >> 4) & 0x03u); /* 0=Initial, 1=0RTT, 2=Handshake */
        size_t p = 5u;
        uint8_t dlen = buf[p++]; if (dlen > 20u || p + dlen >= len) return;
        const uint8_t *dcid = buf + p; p += dlen;
        uint8_t slen = buf[p++]; if (slen > 20u || p + slen >= len) return;
        const uint8_t *scid = buf + p; p += slen;

        const uint8_t *tok = NULL; uint64_t tlen = 0; size_t used = 0;
        if (ltype == 0) { /* Initial */
            /* RFC 9000 §14.1: drop undersized Initial packets silently */
            if (len < 1200u) {
                __atomic_fetch_add(&g_qshm->small_initial_drops, 1ULL, __ATOMIC_RELAXED);
                return;
            }
            if (!q_vi_get(buf + p, len - p, &tlen, &used)) return;
            p += used;
            if (p + tlen > len) return;
            tok = buf + p; p += (size_t)tlen;

            int validated = 0;
            uint8_t orig_dcid[20]; uint8_t orig_dlen = 0;
            if (__atomic_load_n(&g_qshm->require_retry, __ATOMIC_RELAXED)) {
                if (tlen == 0) {
                    q_send_retry(fd, peer_ip_ho, peer_port_ho, dcid, dlen, scid, slen);
                    return;
                }
                if (!q_verify_retry_token(tok, (size_t)tlen, peer_ip_ho, orig_dcid, &orig_dlen)) {
                    __atomic_fetch_add(&g_qshm->retry_rejected, 1ULL, __ATOMIC_RELAXED);
                    return;
                }
                validated = 1;
            } else if (tlen > 0) {
                if (q_verify_retry_token(tok, (size_t)tlen, peer_ip_ho, orig_dcid, &orig_dlen)) {
                    validated = 1;
                }
            }

            uint64_t plen = 0;
            if (!q_vi_get(buf + p, len - p, &plen, &used)) return;
            p += used;
            size_t pn_off = p;
            if (pn_off + plen > len || plen < 20u) return;

            q_conn_t *c = q_find_or_alloc_initial(dcid, dlen, scid, slen, peer_ip_ho, peer_port_ho, validated);
            if (!c) return;
            c->bytes_rx += (uint64_t)len;
            c->last_rx_ms = q_mono_ms();

            /* Unprotect header */
            uint8_t mask[16];
            if (q_aes128_ecb_block(c->init_rx.hp, buf + pn_off + 4u, mask) != 0) return;
            uint8_t hdr0 = (uint8_t)(buf[0] ^ (mask[0] & 0x0Fu));
            size_t pn_len = (size_t)(hdr0 & 0x03u) + 1u;
            if (pn_len + 16u > plen) return;
            uint8_t hdr[1500];
            memcpy(hdr, buf, pn_off + pn_len);
            hdr[0] = hdr0;
            uint64_t trunc = 0;
            for (size_t i = 0; i < pn_len; i++) {
                uint8_t pb = (uint8_t)(buf[pn_off + i] ^ mask[1u + i]);
                hdr[pn_off + i] = pb;
                trunc = (trunc << 8) | pb;
            }
            uint64_t rx_pn = c->init_rx.has_rx_pn ? q_decode_pn(c->init_rx.largest_rx_pn, trunc, pn_len * 8u) : trunc;
            size_t ct_len = (size_t)plen - pn_len - 16u;
            uint8_t pt[1400];
            if (q_gcm_open(c->init_rx.key, c->init_rx.iv, rx_pn, hdr, pn_off + pn_len,
                           buf + pn_off + pn_len, ct_len, buf + pn_off + pn_len + ct_len, pt) != 0) {
                return;
            }
            c->init_rx.has_rx_pn = 1;
            if (rx_pn > c->init_rx.largest_rx_pn) c->init_rx.largest_rx_pn = rx_pn;
            q_process_frames(fd, tls_ctx, c, Q_PKT_INITIAL, pt, ct_len, rx_pn);
            return;
        }

        if (ltype == 1 || ltype == 2) { /* 0-RTT or Handshake */
            uint64_t plen = 0;
            if (!q_vi_get(buf + p, len - p, &plen, &used)) return;
            p += used;
            size_t pn_off = p;
            if (pn_off + plen > len || plen < 20u) return;

            q_conn_t *c = q_find_conn_by_scid(dcid, dlen);
            if (!c && ltype == 1) {
                /* 0-RTT packet referencing original DCID */
                for (int i = 0; i < Q_MAX_CONNS; i++) {
                    if (g_qconns[i].active && g_qconns[i].odcid_len == dlen &&
                        memcmp(g_qconns[i].odcid, dcid, dlen) == 0) { c = &g_qconns[i]; break; }
                }
            }
            if (!c) return;
            q_keys_t *rk = (ltype == 1) ? &c->zrtt_rx : &c->hs_rx;
            if (!rk->ready) return;
            if (ltype == 1 && !c->zero_rtt_accepted) return;

            uint8_t mask[16];
            if (q_aes128_ecb_block(rk->hp, buf + pn_off + 4u, mask) != 0) return;
            uint8_t hdr0 = (uint8_t)(buf[0] ^ (mask[0] & 0x0Fu));
            size_t pn_len = (size_t)(hdr0 & 0x03u) + 1u;
            if (pn_len + 16u > plen) return;
            uint8_t hdr[1500];
            memcpy(hdr, buf, pn_off + pn_len);
            hdr[0] = hdr0;
            uint64_t trunc = 0;
            for (size_t i = 0; i < pn_len; i++) {
                uint8_t pb = (uint8_t)(buf[pn_off + i] ^ mask[1u + i]);
                hdr[pn_off + i] = pb;
                trunc = (trunc << 8) | pb;
            }
            uint64_t rx_pn = rk->has_rx_pn ? q_decode_pn(rk->largest_rx_pn, trunc, pn_len * 8u) : trunc;
            size_t ct_len = (size_t)plen - pn_len - 16u;
            uint8_t pt[1400];
            if (q_gcm_open(rk->key, rk->iv, rx_pn, hdr, pn_off + pn_len,
                           buf + pn_off + pn_len, ct_len, buf + pn_off + pn_len + ct_len, pt) != 0) {
                return;
            }
            rk->has_rx_pn = 1;
            if (rx_pn > rk->largest_rx_pn) rk->largest_rx_pn = rx_pn;
            c->bytes_rx += (uint64_t)len;
            c->last_rx_ms = q_mono_ms();
            q_process_frames(fd, tls_ctx, c, (ltype == 1) ? Q_PKT_0RTT : Q_PKT_HANDSHAKE, pt, ct_len, rx_pn);
            return;
        }
        return;
    }

    /* Short Header (1-RTT) */
    if (len < 1u + 8u + 4u + 16u) return;
    q_conn_t *c = q_find_conn_by_scid(buf + 1u, 8u);
    if (!c || !c->ap_rx.ready) return;
    size_t pn_off = 1u + 8u;
    uint8_t mask[16];
    if (q_aes128_ecb_block(c->ap_rx.hp, buf + pn_off + 4u, mask) != 0) return;
    uint8_t hdr0 = (uint8_t)(buf[0] ^ (mask[0] & 0x1Fu));
    size_t pn_len = (size_t)(hdr0 & 0x03u) + 1u;
    if (pn_off + pn_len + 16u > len) return;
    uint8_t hdr[64];
    memcpy(hdr, buf, pn_off + pn_len);
    hdr[0] = hdr0;
    uint64_t trunc = 0;
    for (size_t i = 0; i < pn_len; i++) {
        uint8_t pb = (uint8_t)(buf[pn_off + i] ^ mask[1u + i]);
        hdr[pn_off + i] = pb;
        trunc = (trunc << 8) | pb;
    }
    uint64_t rx_pn = c->ap_rx.has_rx_pn ? q_decode_pn(c->ap_rx.largest_rx_pn, trunc, pn_len * 8u) : trunc;
    size_t ct_len = len - (pn_off + pn_len) - 16u;
    uint8_t pt[1400];
    if (q_gcm_open(c->ap_rx.key, c->ap_rx.iv, rx_pn, hdr, pn_off + pn_len,
                   buf + pn_off + pn_len, ct_len, buf + len - 16u, pt) != 0) {
        return;
    }
    c->ap_rx.has_rx_pn = 1;
    if (rx_pn > c->ap_rx.largest_rx_pn) c->ap_rx.largest_rx_pn = rx_pn;
    c->bytes_rx += (uint64_t)len;
    c->last_rx_ms = q_mono_ms();
    q_process_frames(fd, tls_ctx, c, Q_PKT_1RTT, pt, ct_len, rx_pn);
    if (c->want_ack_1rtt) {
        c->want_ack_1rtt = 0;
        q_send_ack_only(fd, c, Q_PKT_1RTT, rx_pn);
    }
}

/* ---- Exported PAL Functions ---- */
int64_t yam_pal_quic_shm_init(int64_t shm_id) {
    if (shm_id <= 0) return -1;
    yam_shm_arg_t st;
    memset(&st, 0, sizeof(st));
    if ((int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (uint64_t)shm_id, (uint64_t)(uintptr_t)&st, 0) < 0)
        return -1;
    if (st.size < sizeof(q_shm_stats_t)) return -1;
    int64_t va = (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_ATTACH, (uint64_t)shm_id, 0x3, 0);
    if (va < 0 || va == 0) return -1;
    q_shm_stats_t *p = (q_shm_stats_t *)(uintptr_t)va;
    if (__atomic_load_n(&p->magic, __ATOMIC_ACQUIRE) != Q_SHM_MAGIC) {
        memset(p, 0, sizeof(*p));
        __atomic_store_n(&p->magic, Q_SHM_MAGIC, __ATOMIC_RELEASE);
    }
    g_qshm = p;
    return 0;
}

int64_t yam_pal_quic_bind(int64_t port, int64_t worker_id) {
    if (port <= 0 || port > 65535) return -1;
    g_qworker_id = (uint8_t)(worker_id & 0x0Fu);
    int fd = socket(Q_AF_INET, Q_SOCK_DGRAM | Q_SOCK_NONBLOCK, Q_IPPROTO_UDP);
    if (fd < 0) return -1;
    int one = 1;
    int buf_sz = 262144;
    (void)setsockopt(fd, Q_SOL_SOCKET, Q_SO_REUSEADDR, &one, sizeof(one));
    (void)setsockopt(fd, Q_SOL_SOCKET, Q_SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    (void)setsockopt(fd, Q_SOL_SOCKET, Q_SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    q_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = Q_AF_INET;
    sa.sin_port = q_htons((uint16_t)port);
    sa.sin_addr = 0;
    if (bind(fd, &sa, sizeof(sa)) != 0) {
        (void)close(fd);
        return -1;
    }
    __atomic_store_n(&g_qshm->udp_port, (uint32_t)port, __ATOMIC_RELAXED);
    return (int64_t)fd;
}

const char *yam_pal_quic_poll(int64_t qfd, int64_t tls_ctx) {
    if (qfd < 0) return "{\"has_req\":false}";
    q_ensure_server_keys(tls_ctx);
    if (q_json_ensure(8192) != 0) return "{\"has_req\":false}";

    /* Drain up to 16 pending UDP datagrams per poll */
    for (int iter = 0; iter < 16; iter++) {
        uint8_t buf[2048];
        q_sockaddr_in_t src;
        memset(&src, 0, sizeof(src));
        uint32_t al = sizeof(src);
        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)qfd, (uint64_t)(uintptr_t)buf,
                                      sizeof(buf), 0x40u /* MSG_DONTWAIT */,
                                      (uint64_t)(uintptr_t)&src, (uint64_t)(uintptr_t)&al);
        if (n <= 0) break;
        uint32_t sip = q_ntohl(src.sin_addr);
        uint16_t sport = q_ntohs(src.sin_port);
        q_handle_datagram((int)qfd, tls_ctx, buf, (size_t)n, sip, sport);
    }

    /* Update active connection gauge & return next complete HTTP/3 request */
    uint64_t active_c = 0;
    for (int i = 0; i < Q_MAX_CONNS; i++) {
        if (!g_qconns[i].active) continue;
        active_c++;
        q_conn_t *c = &g_qconns[i];
        for (int s = 0; s < Q_MAX_STREAMS; s++) {
            q_stream_t *st = &c->streams[s];
            if (st->open && st->fin_rx && !st->dispatched) {
                st->dispatched = 1;
                __atomic_store_n(&g_qshm->active_conns, active_c, __ATOMIC_RELAXED);
                if (q_build_req_json(c, st, g_qjson_buf, g_qjson_cap)) {
                    return g_qjson_buf;
                }
            }
        }
    }
    __atomic_store_n(&g_qshm->active_conns, active_c, __ATOMIC_RELAXED);
    return "{\"has_req\":false}";
}

static size_t q_qpack_enc_kv(uint8_t *out, size_t cap, const char *name, const char *val) {
    size_t nl = strlen(name), vl = strlen(val);
    if (nl + vl + 8u > cap) return 0;
    size_t p = 0;
    /* Literal with literal name (001N Hxxx), N=0, H=0 */
    if (nl < 7u) out[p++] = (uint8_t)(0x20u | nl);
    else {
        out[p++] = 0x27u;
        size_t rem = nl - 7u;
        while (rem >= 127u) { out[p++] = 0xFFu; rem -= 127u; }
        out[p++] = (uint8_t)rem;
    }
    for (size_t i = 0; i < nl; i++) {
        char ch = name[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
        out[p++] = (uint8_t)ch;
    }
    if (vl < 127u) out[p++] = (uint8_t)vl;
    else {
        out[p++] = 0x7Fu;
        size_t rem = vl - 127u;
        while (rem >= 127u) { out[p++] = 0xFFu; rem -= 127u; }
        out[p++] = (uint8_t)rem;
    }
    memcpy(out + p, val, vl); p += vl;
    return p;
}

int64_t yam_pal_quic_send_h3_resp(int64_t qfd, int64_t conn_id, int64_t stream_id,
                                  int64_t status, const char *ctype,
                                  const char *extra_hdrs, const char *body) {
    if (qfd < 0 || conn_id <= 0) return -1;
    q_conn_t *c = NULL;
    for (int i = 0; i < Q_MAX_CONNS; i++) {
        if (g_qconns[i].active && g_qconns[i].id == (uint32_t)conn_id) { c = &g_qconns[i]; break; }
    }
    if (!c) return -1;

    uint8_t h3[8192]; size_t hp = 0;
    uint8_t qp[2048]; size_t qlen = 0;
    qp[qlen++] = 0x00; qp[qlen++] = 0x00; /* QPACK Required Insert Count=0, Delta Base=0 */
    char st_s[8];
    st_s[0] = (char)('0' + (status / 100) % 10);
    st_s[1] = (char)('0' + (status / 10) % 10);
    st_s[2] = (char)('0' + status % 10);
    st_s[3] = '\0';
    qlen += q_qpack_enc_kv(qp + qlen, sizeof(qp) - qlen, ":status", st_s);
    if (ctype && ctype[0]) qlen += q_qpack_enc_kv(qp + qlen, sizeof(qp) - qlen, "content-type", ctype);
    const char *bptr = body ? body : "";
    size_t blen = strlen(bptr);
    char cl_s[24]; (void)q_fmt_u64((uint64_t)blen, cl_s);
    qlen += q_qpack_enc_kv(qp + qlen, sizeof(qp) - qlen, "content-length", cl_s);

    if (extra_hdrs && extra_hdrs[0]) {
        const char *lp = extra_hdrs;
        while (*lp) {
            const char *eol = lp;
            while (*eol && *eol != '\r' && *eol != '\n') eol++;
            const char *col = lp;
            while (col < eol && *col != ':') col++;
            if (col > lp && col < eol) {
                char hn[128], hv[512];
                size_t nl = (size_t)(col - lp); if (nl >= sizeof(hn)) nl = sizeof(hn) - 1;
                memcpy(hn, lp, nl); hn[nl] = '\0';
                const char *vp = col + 1;
                while (vp < eol && (*vp == ' ' || *vp == '\t')) vp++;
                size_t vl = (size_t)(eol - vp); if (vl >= sizeof(hv)) vl = sizeof(hv) - 1;
                memcpy(hv, vp, vl); hv[vl] = '\0';
                if (!q_ci_eq(hn, "connection", 10) && !q_ci_eq(hn, "transfer-encoding", 17)) {
                    qlen += q_qpack_enc_kv(qp + qlen, sizeof(qp) - qlen, hn, hv);
                }
            }
            lp = eol;
            while (*lp == '\r' || *lp == '\n') lp++;
        }
    }

    hp += q_vi_put(h3 + hp, 0x01ULL); /* HEADERS */
    hp += q_vi_put(h3 + hp, (uint64_t)qlen);
    memcpy(h3 + hp, qp, qlen); hp += qlen;
    if (blen > 0 && hp + 16u + blen <= sizeof(h3)) {
        hp += q_vi_put(h3 + hp, 0x00ULL); /* DATA */
        hp += q_vi_put(h3 + hp, (uint64_t)blen);
        memcpy(h3 + hp, bptr, blen); hp += blen;
    }

    /* Fragment into MTU-safe 1-RTT STREAM packets (record for RFC 9002 loss detection) */
    size_t off = 0;
    while (off < hp) {
        size_t chunk = hp - off;
        if (chunk > 1024u) chunk = 1024u;
        int fin = (off + chunk >= hp) ? 1 : 0;
        uint8_t sf[1100]; size_t sp = 0;
        sf[sp++] = (uint8_t)(0x08u | 0x04u | 0x02u | (fin ? 0x01u : 0x00u));
        sp += q_vi_put(sf + sp, (uint64_t)stream_id);
        sp += q_vi_put(sf + sp, (uint64_t)off);
        sp += q_vi_put(sf + sp, (uint64_t)chunk);
        memcpy(sf + sp, h3 + off, chunk); sp += chunk;
        (void)q_send_protected((int)qfd, c, Q_PKT_1RTT, sf, sp, 1, UINT64_MAX);
        off += chunk;
    }

    /* Release stream slot */
    for (int s = 0; s < Q_MAX_STREAMS; s++) {
        if (c->streams[s].open && c->streams[s].sid == (uint64_t)stream_id) {
            c->streams[s].open = 0;
            if (__atomic_load_n(&g_qshm->active_streams, __ATOMIC_RELAXED) > 0) {
                __atomic_fetch_sub(&g_qshm->active_streams, 1ULL, __ATOMIC_RELAXED);
            }
            break;
        }
    }
    return (int64_t)hp;
}

int64_t yam_pal_quic_tick(int64_t qfd) {
    if (qfd < 0) return 0;
    uint64_t now_us = q_mono_us();
    uint64_t now_ms = now_us / 1000ULL;
    int64_t retx = 0;
    for (int i = 0; i < Q_MAX_CONNS; i++) {
        if (!g_qconns[i].active) continue;
        q_conn_t *c = &g_qconns[i];
        if (now_ms > c->last_rx_ms && now_ms - c->last_rx_ms > 30000ULL) {
            c->active = 0;
            continue;
        }
        uint64_t pto_us = (c->srtt_us > 0) ? (c->srtt_us + 4ULL * c->rttvar_us + 50000ULL) : 250000ULL;
        if (pto_us < 150000ULL) pto_us = 150000ULL;
        if (pto_us > 1000000ULL) pto_us = 1000000ULL;
        for (int s = 0; s < Q_MAX_SENT; s++) {
            q_sent_pkt_t *sp = &c->sent[s];
            if (!sp->active) continue;
            if (now_us > sp->sent_us && now_us - sp->sent_us >= pto_us) {
                if (sp->retries >= 4u) {
                    sp->active = 0;
                    continue;
                }
                sp->retries++;
                sp->sent_us = now_us;
                uint64_t new_pn = c->ap_tx.next_pn++;
                sp->pn = new_pn;
                __atomic_fetch_add(&g_qshm->packets_lost, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&g_qshm->packets_retransmitted, 1ULL, __ATOMIC_RELAXED);
                (void)q_send_protected((int)qfd, c, sp->pkt_type, sp->payload, sp->payload_len, 0, new_pn);
                retx++;
            }
        }
    }
    return retx;
}

int64_t yam_pal_quic_set_config(int64_t require_retry) {
    __atomic_store_n(&g_qshm->require_retry, require_retry ? 1u : 0u, __ATOMIC_RELAXED);
    return 0;
}

const char *yam_pal_quic_stats_json(int64_t qfd, int64_t tls_ctx) {
    (void)qfd;
    uint32_t cgen = __atomic_load_n(&g_qshm->cert_gen, __ATOMIC_RELAXED);
    if (tls_ctx > 0) (void)yam_pal_tls_srv_export_active(tls_ctx, "", NULL, NULL, NULL, &cgen);
    if (q_json_ensure(2048) != 0) return "{\"ok\":false}";
    char *o = g_qjson_buf; size_t p = 0;
    const char *s;
    #define ADD_LIT(str) do { s = (str); size_t _l = strlen(s); memcpy(o + p, s, _l); p += _l; } while (0)
    #define ADD_KV_U(k, v) do { ADD_LIT(k); p += q_fmt_u64((uint64_t)(v), o + p); } while (0)
    ADD_LIT("{\"ok\":true");
    ADD_KV_U(",\"udp_port\":", __atomic_load_n(&g_qshm->udp_port, __ATOMIC_RELAXED));
    ADD_KV_U(",\"require_retry\":", __atomic_load_n(&g_qshm->require_retry, __ATOMIC_RELAXED));
    ADD_KV_U(",\"cert_gen\":", cgen);
    ADD_KV_U(",\"handshakes_total\":", __atomic_load_n(&g_qshm->handshakes_total, __ATOMIC_RELAXED));
    ADD_KV_U(",\"handshakes_failed\":", __atomic_load_n(&g_qshm->handshakes_failed, __ATOMIC_RELAXED));
    ADD_KV_U(",\"active_conns\":", __atomic_load_n(&g_qshm->active_conns, __ATOMIC_RELAXED));
    ADD_KV_U(",\"active_streams\":", __atomic_load_n(&g_qshm->active_streams, __ATOMIC_RELAXED));
    ADD_KV_U(",\"zero_rtt_accepted\":", __atomic_load_n(&g_qshm->zero_rtt_accepted, __ATOMIC_RELAXED));
    ADD_KV_U(",\"zero_rtt_rejected\":", __atomic_load_n(&g_qshm->zero_rtt_rejected, __ATOMIC_RELAXED));
    ADD_KV_U(",\"small_initial_drops\":", __atomic_load_n(&g_qshm->small_initial_drops, __ATOMIC_RELAXED));
    ADD_KV_U(",\"retry_sent\":", __atomic_load_n(&g_qshm->retry_sent, __ATOMIC_RELAXED));
    ADD_KV_U(",\"retry_rejected\":", __atomic_load_n(&g_qshm->retry_rejected, __ATOMIC_RELAXED));
    ADD_KV_U(",\"amp_drops\":", __atomic_load_n(&g_qshm->amp_drops, __ATOMIC_RELAXED));
    ADD_KV_U(",\"packets_rx\":", __atomic_load_n(&g_qshm->packets_rx, __ATOMIC_RELAXED));
    ADD_KV_U(",\"packets_tx\":", __atomic_load_n(&g_qshm->packets_tx, __ATOMIC_RELAXED));
    ADD_KV_U(",\"packets_lost\":", __atomic_load_n(&g_qshm->packets_lost, __ATOMIC_RELAXED));
    ADD_KV_U(",\"packets_retransmitted\":", __atomic_load_n(&g_qshm->packets_retransmitted, __ATOMIC_RELAXED));
    ADD_KV_U(",\"worker_cid_routes\":", __atomic_load_n(&g_qshm->worker_cid_routes, __ATOMIC_RELAXED));
    ADD_KV_U(",\"h3_requests\":", __atomic_load_n(&g_qshm->h3_requests, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_le_1ms\":", __atomic_load_n(&g_qshm->rtt_le_1ms, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_le_5ms\":", __atomic_load_n(&g_qshm->rtt_le_5ms, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_le_20ms\":", __atomic_load_n(&g_qshm->rtt_le_20ms, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_le_100ms\":", __atomic_load_n(&g_qshm->rtt_le_100ms, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_gt_100ms\":", __atomic_load_n(&g_qshm->rtt_gt_100ms, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_sum_us\":", __atomic_load_n(&g_qshm->rtt_sum_us, __ATOMIC_RELAXED));
    ADD_KV_U(",\"rtt_count\":", __atomic_load_n(&g_qshm->rtt_count, __ATOMIC_RELAXED));
    ADD_LIT("}");
    o[p] = '\0';
    #undef ADD_LIT
    #undef ADD_KV_U
    return o;
}
