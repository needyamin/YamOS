/* ============================================================================
 * YamOS — Native Authenticated Time Synchronization Daemon (/bin/yamntpd)
 *
 * Implements:
 *   - RFC 8915 Network Time Security Key Establishment (NTS-KE) over TLS 1.3
 *     with strict certificate verification (MBEDTLS_SSL_VERIFY_REQUIRED) and
 *     ALPN "ntske/1"
 *   - RFC 5297 AEAD_AES_SIV_CMAC_256 (CMAC S2V + AES-128-CTR)
 *   - RFC 5905 NTPv4 UDP client with NTS Extension Fields:
 *       0x0104 (Unique Identifier), 0x0204 (NTS Cookie),
 *       0x0404 (NTS Authenticator and Encrypted Extension Fields)
 *   - Multi-server selection, leap indicator & KoD (stratum=0) rejection,
 *     monotonic-clock protection, gradual adjtimex() slew (<=500 ppm),
 *     audit logging (NTP_REJECT_AUTH / NTP_DRIFT_ALERT)
 *
 * Note on TLS 1.3 key export under mbedTLS 3.6.2:
 *   mbedTLS 3.6.2 does not expose mbedtls_ssl_export_keying_material() or
 *   EXPORTER_MASTER_SECRET in mbedtls_ssl_key_export_type. We capture
 *   TLS 1.3 CLIENT_APPLICATION_TRAFFIC_SECRET and
 *   SERVER_APPLICATION_TRAFFIC_SECRET via mbedtls_ssl_set_export_keys_cb()
 *   and derive 32-byte C2S/S2C keys via SHA-256 HKDF-Expand with label
 *   "EXPORTER-network-time-security" and 5-byte NTS context
 *   {0x00,0x00,0x00,0x0F,0x00/0x01}.
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include "../../os/lib/libyam/syscall.h"

#include "psa/crypto.h"
#include "mbedtls/aes.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#define AF_INET_U             2
#define SOCK_STREAM_U         1
#define SOCK_DGRAM_U          2
#define SOCK_NONBLOCK_U       0x800
#define IPPROTO_TCP_U         6
#define IPPROTO_UDP_U         17

#define NTS_KE_DEFAULT_PORT   4460
#define NTP_DEFAULT_PORT      123
#define NTP_EPOCH_OFFSET      2208988800ULL

#define NTS_REC_EOM           0
#define NTS_REC_NEXT_PROTO    1
#define NTS_REC_ERROR         2
#define NTS_REC_WARNING       3
#define NTS_REC_AEAD_ALG      4
#define NTS_REC_NEW_COOKIE    5
#define NTS_REC_NTP_SERVER    6
#define NTS_REC_NTP_PORT      7

#define NTS_PROTO_NTPV4       0
#define NTS_AEAD_AES_SIV_256  15

#define NTP_EF_UNIQUE_ID      0x0104
#define NTP_EF_COOKIE         0x0204
#define NTP_EF_AUTHENTICATOR  0x0404

#define MAX_NTS_SERVERS       4
#define MAX_COOKIES           8
#define MAX_COOKIE_LEN        256
#define DEFAULT_CFG_PATH      "/etc/yamos/ntp.conf"
#define DEFAULT_CA_PATH       "/etc/yamos/certs/ca-bundle.pem"
#define CA_BUF_MAX            32768

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct {
    char host[128];
    u16  ke_port;
    u16  ntp_port;
    char ntp_host[128];
    u8   c2s[32];
    u8   s2c[32];
    u8   cookies[MAX_COOKIES][MAX_COOKIE_LEN];
    u16  cookie_len[MAX_COOKIES];
    int  cookie_count;
    bool have_keys;
} nts_server_t;

typedef struct {
    u8   client_app_secret[64];
    size_t client_app_len;
    u8   server_app_secret[64];
    size_t server_app_len;
    int  prf_type;
    bool got_client;
    bool got_server;
} nts_export_ctx_t;

/* ---- mbedTLS platform hooks ---- */

void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = 0;
}

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int rfd = open("/dev/urandom", 0);
    if (rfd >= 0) {
        while (got < len) {
            isize n = read(rfd, output + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(rfd);
    }
    while (got < len) {
        u32 lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        u64 v = ((u64)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) {
            output[got++] = (unsigned char)((v >> (b * 8)) & 0xFF);
        }
    }
    if (olen) *olen = len;
    return 0;
}

int rand(void) {
    unsigned int r = 0;
    size_t dummy = 0;
    mbedtls_hardware_poll(NULL, (unsigned char *)&r, sizeof(r), &dummy);
    return (int)(r & 0x7FFFFFFFu);
}

struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf) {
    time_t t = (time_t)(*tt);
    return gmtime_r(&t, tm_buf);
}

/* ---- Byte / net helpers ---- */

static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static u16 rd_be16(const u8 *p) { return (u16)(((u16)p[0] << 8) | p[1]); }
static u32 rd_be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static void wr_be16(u8 *p, u16 v) { p[0] = (u8)(v >> 8); p[1] = (u8)(v & 0xFF); }
static void wr_be32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)((v >> 16) & 0xFF);
    p[2] = (u8)((v >> 8) & 0xFF); p[3] = (u8)(v & 0xFF);
}

static bool parse_ipv4(const char *s, u8 out[4]) {
    if (!s || !s[0]) return false;
    u32 parts[4];
    int idx = 0;
    u32 val = 0;
    bool has = false;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return false;
            has = true;
        } else if (*p == '.' || *p == '\0') {
            if (!has || idx >= 4) return false;
            parts[idx++] = val;
            val = 0;
            has = false;
            if (*p == '\0') break;
        } else {
            return false;
        }
    }
    if (idx != 4) return false;
    for (int i = 0; i < 4; i++) out[i] = (u8)parts[i];
    return true;
}

static u64 now_mono_ms(void) {
    yam_timespec_t ts;
    if ((i64)syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(uintptr_t)&ts) == 0) {
        return (u64)ts.tv_sec * 1000ULL + (u64)(ts.tv_nsec / 1000000LL);
    }
    return 0;
}

static i64 now_real_ns(void) {
    yam_timespec_t ts;
    if ((i64)syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_REALTIME, (u64)(uintptr_t)&ts) == 0) {
        return ts.tv_sec * 1000000000LL + ts.tv_nsec;
    }
    return 0;
}

static void audit_event(const char *cat, const char *msg) {
    (void)syscall3(SYS_AUDIT_LOG, 0, (u64)(uintptr_t)cat, (u64)(uintptr_t)msg);
}

static int read_entire_file(const char *path, u8 *buf, size_t cap) {
    int fd = open(path, 0);
    if (fd < 0) return -1;
    size_t tot = 0;
    while (tot + 1 < cap) {
        isize n = read(fd, buf + tot, cap - 1 - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    close(fd);
    buf[tot] = 0;
    return (int)tot;
}

/* ---- RFC 5297 AEAD_AES_SIV_CMAC_256 ---- */

static void gf128_dbl(u8 out[16], const u8 in[16]) {
    u8 carry = 0;
    for (int i = 15; i >= 0; i--) {
        u8 next_carry = (in[i] & 0x80) ? 1 : 0;
        out[i] = (u8)((in[i] << 1) | carry);
        carry = next_carry;
    }
    if (carry) out[15] ^= 0x87;
}

static int s2v_cmac(const u8 k1[16],
                    const u8 *const *ad, const size_t *ad_len, size_t n_ad,
                    const u8 *plain, size_t plain_len,
                    u8 v_out[16]) {
    const mbedtls_cipher_info_t *ci = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
    if (!ci) return -1;
    u8 zero[16];
    memset(zero, 0, sizeof(zero));
    u8 d[16];
    if (mbedtls_cipher_cmac(ci, k1, 128, zero, 16, d) != 0) return -1;

    for (size_t i = 0; i < n_ad; i++) {
        u8 tmp[16], mac[16];
        gf128_dbl(tmp, d);
        if (mbedtls_cipher_cmac(ci, k1, 128, ad[i], ad_len[i], mac) != 0) return -1;
        for (int b = 0; b < 16; b++) d[b] = (u8)(tmp[b] ^ mac[b]);
    }

    if (plain_len >= 16) {
        u8 *tbuf = (u8 *)malloc(plain_len);
        if (!tbuf) return -1;
        memcpy(tbuf, plain, plain_len);
        for (int b = 0; b < 16; b++) tbuf[plain_len - 16 + (size_t)b] ^= d[b];
        int rc = mbedtls_cipher_cmac(ci, k1, 128, tbuf, plain_len, v_out);
        free(tbuf);
        return rc;
    } else {
        u8 t[16];
        gf128_dbl(t, d);
        for (size_t b = 0; b < plain_len; b++) t[b] ^= plain[b];
        t[plain_len] ^= 0x80;
        return mbedtls_cipher_cmac(ci, k1, 128, t, 16, v_out);
    }
}

static int aes_siv_cmac_256_encrypt(const u8 key[32],
                                    const u8 *const *ad, const size_t *ad_len, size_t n_ad,
                                    const u8 *plain, size_t plain_len,
                                    u8 tag_out[16], u8 *ct_out) {
    if (s2v_cmac(key, ad, ad_len, n_ad, plain, plain_len, tag_out) != 0) return -1;
    if (plain_len == 0) return 0;
    u8 q[16];
    memcpy(q, tag_out, 16);
    q[8] &= 0x7F;
    q[12] &= 0x7F;
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_enc(&aes, key + 16, 128);
    if (rc == 0) {
        size_t nc_off = 0;
        u8 sb[16];
        memset(sb, 0, sizeof(sb));
        rc = mbedtls_aes_crypt_ctr(&aes, plain_len, &nc_off, q, sb, plain, ct_out);
    }
    mbedtls_aes_free(&aes);
    return rc;
}

static int aes_siv_cmac_256_decrypt(const u8 key[32],
                                    const u8 *const *ad, const size_t *ad_len, size_t n_ad,
                                    const u8 tag[16], const u8 *ct, size_t ct_len,
                                    u8 *plain_out) {
    if (ct_len > 0) {
        u8 q[16];
        memcpy(q, tag, 16);
        q[8] &= 0x7F;
        q[12] &= 0x7F;
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        int rc = mbedtls_aes_setkey_enc(&aes, key + 16, 128);
        if (rc == 0) {
            size_t nc_off = 0;
            u8 sb[16];
            memset(sb, 0, sizeof(sb));
            rc = mbedtls_aes_crypt_ctr(&aes, ct_len, &nc_off, q, sb, ct, plain_out);
        }
        mbedtls_aes_free(&aes);
        if (rc != 0) return -1;
    }
    u8 check[16];
    if (s2v_cmac(key, ad, ad_len, n_ad, plain_out, ct_len, check) != 0) return -1;
    u8 diff = 0;
    for (int i = 0; i < 16; i++) diff |= (u8)(check[i] ^ tag[i]);
    if (diff != 0) {
        if (ct_len > 0) explicit_bzero(plain_out, ct_len);
        return -1;
    }
    return 0;
}

/* RFC 5297 Appendix A.1 deterministic authenticated encryption test vector */
static int aes_siv_selftest(void) {
    static const u8 key[32] = {
        0xff,0xfe,0xfd,0xfc,0xfb,0xfa,0xf9,0xf8,0xf7,0xf6,0xf5,0xf4,0xf3,0xf2,0xf1,0xf0,
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
    };
    static const u8 ad0[24] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,
        0x1c,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27
    };
    static const u8 pt[14] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee
    };
    static const u8 exp_tag[16] = {
        0x85,0x63,0x2d,0x07,0xc6,0xe8,0xf3,0x7f,0x95,0x0a,0xcd,0x32,0x0a,0x2e,0xcc,0x93
    };
    static const u8 exp_ct[14] = {
        0x40,0xc0,0x2b,0x96,0x90,0xc4,0xdc,0x04,0xda,0xef,0x7f,0x6a,0xfe,0x5c
    };
    const u8 *ads[1] = { ad0 };
    size_t adls[1] = { sizeof(ad0) };
    u8 tag[16], ct[14], dec[14];
    if (aes_siv_cmac_256_encrypt(key, ads, adls, 1, pt, sizeof(pt), tag, ct) != 0) return -1;
    if (memcmp(tag, exp_tag, 16) != 0 || memcmp(ct, exp_ct, 14) != 0) return -1;
    if (aes_siv_cmac_256_decrypt(key, ads, adls, 1, tag, ct, sizeof(ct), dec) != 0) return -1;
    if (memcmp(dec, pt, sizeof(pt)) != 0) return -1;
    tag[0] ^= 1;
    if (aes_siv_cmac_256_decrypt(key, ads, adls, 1, tag, ct, sizeof(ct), dec) == 0) return -1;
    return 0;
}

/* ---- TLS 1.3 NTS-KE key export callback ---- */

static void nts_export_cb(void *p_expkey,
                          mbedtls_ssl_key_export_type type,
                          const unsigned char *secret,
                          size_t secret_len,
                          const unsigned char client_random[32],
                          const unsigned char server_random[32],
                          mbedtls_tls_prf_types tls_prf_type) {
    (void)client_random;
    (void)server_random;
    nts_export_ctx_t *ec = (nts_export_ctx_t *)p_expkey;
    if (!ec || secret_len == 0 || secret_len > sizeof(ec->client_app_secret)) return;
    ec->prf_type = (int)tls_prf_type;
    if (type == MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_APPLICATION_TRAFFIC_SECRET) {
        memcpy(ec->client_app_secret, secret, secret_len);
        ec->client_app_len = secret_len;
        ec->got_client = true;
    } else if (type == MBEDTLS_SSL_KEY_EXPORT_TLS1_3_SERVER_APPLICATION_TRAFFIC_SECRET) {
        memcpy(ec->server_app_secret, secret, secret_len);
        ec->server_app_len = secret_len;
        ec->got_server = true;
    }
}

static int derive_nts_keys(const nts_export_ctx_t *ec, u8 c2s_out[32], u8 s2c_out[32]) {
    if (!ec || !ec->got_client || !ec->got_server) return -1;
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return -1;
    /* PRK = SHA-256(client_app_traffic_secret || server_app_traffic_secret) */
    u8 combined[128];
    if (ec->client_app_len + ec->server_app_len > sizeof(combined)) return -1;
    memcpy(combined, ec->client_app_secret, ec->client_app_len);
    memcpy(combined + ec->client_app_len, ec->server_app_secret, ec->server_app_len);
    u8 prk[32];
    if (mbedtls_md(md, combined, ec->client_app_len + ec->server_app_len, prk) != 0) return -1;

    static const char label[] = "EXPORTER-network-time-security";
    u8 info[sizeof(label) - 1 + 5];
    memcpy(info, label, sizeof(label) - 1);
    info[sizeof(label) - 1 + 0] = 0x00;
    info[sizeof(label) - 1 + 1] = 0x00;
    info[sizeof(label) - 1 + 2] = 0x00;
    info[sizeof(label) - 1 + 3] = 0x0F; /* AEAD_AES_SIV_CMAC_256 = 15 */
    info[sizeof(label) - 1 + 4] = 0x00; /* C2S */
    if (mbedtls_hkdf_expand(md, prk, sizeof(prk), info, sizeof(info), c2s_out, 32) != 0) return -1;
    info[sizeof(label) - 1 + 4] = 0x01; /* S2C */
    if (mbedtls_hkdf_expand(md, prk, sizeof(prk), info, sizeof(info), s2c_out, 32) != 0) return -1;
    explicit_bzero(prk, sizeof(prk));
    explicit_bzero(combined, sizeof(combined));
    return 0;
}

/* ---- Socket BIO helpers ---- */

static int bio_send_cb(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = (i64)syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return -0x004E;
    }
    return (int)rc;
}

static int bio_recv_cb(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = (i64)syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc == 0) return 0;
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_READ;
        return -0x004C;
    }
    return (int)rc;
}

static int tcp_connect_host(const char *host, u16 port) {
    u8 ip[4];
    if (!parse_ipv4(host, ip)) return -1;
    /* Call SYS_CONNECT once on a blocking socket so YamOS never re-inserts the
     * same tcp_sock_t into g_tcp_hash[] or resets snd_isn mid-handshake. */
    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (fd < 0) return -1;
    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons(port);
    memcpy(&sa.sin_addr, ip, 4);
    if ((i64)syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    (void)syscall3(SYS_FCNTL, (u64)fd, 4 /* F_SETFL */, (u64)SOCK_NONBLOCK_U);
    return fd;
}

/* ---- RFC 8915 NTS-KE Exchange ---- */

static int nts_ke_exchange(nts_server_t *srv, const char *ca_path) {
    u8 *ca_buf = (u8 *)malloc(CA_BUF_MAX);
    if (!ca_buf) return -1;
    int ca_len = read_entire_file(ca_path, ca_buf, CA_BUF_MAX);
    if (ca_len <= 0) {
        free(ca_buf);
        printf("[NTP] NTS-KE FAIL: cannot load CA bundle %s\n", ca_path);
        return -1;
    }

    int fd = tcp_connect_host(srv->host, srv->ke_port);
    if (fd < 0) {
        free(ca_buf);
        printf("[NTP] NTS-KE FAIL: connect %s:%u failed\n", srv->host, (unsigned)srv->ke_port);
        return -1;
    }

    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_context entropy;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&cacert);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_entropy_init(&entropy);

    int ret = -1;
    const char *pers = "yamntpd-ntske";
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)pers, strlen(pers)) != 0) {
        goto cleanup;
    }
    int pcrc = mbedtls_x509_crt_parse(&cacert, ca_buf, (size_t)ca_len + 1);
    if (pcrc != 0) {
        printf("[NTP] NTS-KE FAIL: CA parse failed err=-0x%04x\n", (unsigned)(-pcrc));
        fflush(stdout);
        goto cleanup;
    }
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        goto cleanup;
    }
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    static const char *alpn[] = { "ntske/1", NULL };
    (void)mbedtls_ssl_conf_alpn_protocols(&conf, alpn);

    nts_export_ctx_t ec;
    memset(&ec, 0, sizeof(ec));
    mbedtls_ssl_set_export_keys_cb(&ssl, nts_export_cb, &ec);

    if (mbedtls_ssl_setup(&ssl, &conf) != 0) goto cleanup;
    (void)mbedtls_ssl_set_hostname(&ssl, srv->host);
    mbedtls_ssl_set_bio(&ssl, &fd, bio_send_cb, bio_recv_cb, NULL);

    u64 deadline = now_mono_ms() + 5000;
    int hs = 0;
    while ((hs = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (hs != MBEDTLS_ERR_SSL_WANT_READ && hs != MBEDTLS_ERR_SSL_WANT_WRITE) {
            printf("[NTP] NTS-KE TLS 1.3 handshake FAIL err=-0x%04x\n", (unsigned)(-hs));
            fflush(stdout);
            audit_event("NTP_REJECT_AUTH", "NTS-KE TLS certificate verification or handshake failed");
            goto cleanup;
        }
        if (now_mono_ms() > deadline) {
            printf("[NTP] NTS-KE TLS 1.3 handshake TIMEOUT last=-0x%04x\n", (unsigned)(-hs));
            fflush(stdout);
            goto cleanup;
        }
        syscall1(SYS_SLEEPMS, 5);
    }

    if (derive_nts_keys(&ec, srv->c2s, srv->s2c) != 0) {
        printf("[NTP] NTS-KE FAIL: key export derivation failed\n");
        goto cleanup;
    }

    /* Send NTS-KE request: NextProto=NTPv4(0), AEAD=AES_SIV_CMAC_256(15), EOM */
    u8 req[16];
    /* Critical bit = 0x8000 */
    wr_be16(req + 0, 0x8000u | NTS_REC_NEXT_PROTO);
    wr_be16(req + 2, 2);
    wr_be16(req + 4, NTS_PROTO_NTPV4);

    wr_be16(req + 6, 0x8000u | NTS_REC_AEAD_ALG);
    wr_be16(req + 8, 2);
    wr_be16(req + 10, NTS_AEAD_AES_SIV_256);

    wr_be16(req + 12, 0x8000u | NTS_REC_EOM);
    wr_be16(req + 14, 0);

    size_t sent = 0;
    while (sent < sizeof(req)) {
        int n = mbedtls_ssl_write(&ssl, req + sent, sizeof(req) - sent);
        if (n > 0) sent += (size_t)n;
        else if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_mono_ms() > deadline) goto cleanup;
            syscall1(SYS_SLEEPMS, 5);
        } else {
            goto cleanup;
        }
    }

    /* Read NTS-KE response records */
    u8 resp[2048];
    size_t rlen = 0;
    deadline = now_mono_ms() + 4000;
    while (rlen < sizeof(resp)) {
        int n = mbedtls_ssl_read(&ssl, resp + rlen, sizeof(resp) - rlen);
        if (n > 0) {
            rlen += (size_t)n;
            /* Check if EOM already arrived */
            size_t off = 0;
            bool done = false;
            while (off + 4 <= rlen) {
                u16 rtype = rd_be16(resp + off) & 0x7FFFu;
                u16 blen = rd_be16(resp + off + 2);
                if (off + 4 + blen > rlen) break;
                off += 4 + blen;
                if (rtype == NTS_REC_EOM) { done = true; break; }
            }
            if (done) break;
        } else if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (now_mono_ms() > deadline) break;
            syscall1(SYS_SLEEPMS, 5);
        } else {
            break;
        }
    }

    (void)mbedtls_ssl_close_notify(&ssl);

    /* Parse records */
    bool proto_ok = false, aead_ok = false, saw_eom = false;
    srv->cookie_count = 0;
    strncpy(srv->ntp_host, srv->host, sizeof(srv->ntp_host) - 1);
    srv->ntp_port = NTP_DEFAULT_PORT;
    size_t off = 0;
    while (off + 4 <= rlen) {
        u16 rtype = rd_be16(resp + off) & 0x7FFFu;
        u16 blen = rd_be16(resp + off + 2);
        const u8 *body = resp + off + 4;
        if (off + 4 + blen > rlen) break;
        if (rtype == NTS_REC_EOM) { saw_eom = true; break; }
        if (rtype == NTS_REC_ERROR) {
            printf("[NTP] NTS-KE FAIL: server returned error record\n");
            goto cleanup;
        }
        if (rtype == NTS_REC_NEXT_PROTO && blen == 2 && rd_be16(body) == NTS_PROTO_NTPV4) proto_ok = true;
        if (rtype == NTS_REC_AEAD_ALG && blen == 2 && rd_be16(body) == NTS_AEAD_AES_SIV_256) aead_ok = true;
        if (rtype == NTS_REC_NEW_COOKIE && blen > 0 && blen <= MAX_COOKIE_LEN && srv->cookie_count < MAX_COOKIES) {
            memcpy(srv->cookies[srv->cookie_count], body, blen);
            srv->cookie_len[srv->cookie_count] = blen;
            srv->cookie_count++;
        }
        if (rtype == NTS_REC_NTP_SERVER && blen > 0 && blen < sizeof(srv->ntp_host)) {
            memcpy(srv->ntp_host, body, blen);
            srv->ntp_host[blen] = 0;
        }
        if (rtype == NTS_REC_NTP_PORT && blen == 2) {
            srv->ntp_port = rd_be16(body);
        }
        off += 4 + blen;
    }

    if (proto_ok && aead_ok && saw_eom && srv->cookie_count > 0) {
        srv->have_keys = true;
        ret = 0;
        printf("[NTP] NTS-KE PASS server=%s ntp=%s:%u cookies=%d\n",
               srv->host, srv->ntp_host, (unsigned)srv->ntp_port, srv->cookie_count);
    } else {
        printf("[NTP] NTS-KE FAIL: incomplete response proto=%d aead=%d eom=%d cookies=%d\n",
               (int)proto_ok, (int)aead_ok, (int)saw_eom, srv->cookie_count);
    }

cleanup:
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    close(fd);
    free(ca_buf);
    return ret;
}

/* ---- RFC 5905 NTPv4 + NTS Extension Fields UDP Query ---- */

static int ntp_query_nts(nts_server_t *srv, i64 *offset_ns_out, u32 *stratum_out, u32 *leap_out) {
    if (!srv->have_keys || srv->cookie_count <= 0) return -1;
    u8 ip[4];
    if (!parse_ipv4(srv->ntp_host, ip)) return -1;

    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_DGRAM_U | SOCK_NONBLOCK_U, IPPROTO_UDP_U);
    if (fd < 0) return -1;

    u8 pkt[1024];
    memset(pkt, 0, sizeof(pkt));
    /* LI=0, VN=4, Mode=3 (client) => 0x23 */
    pkt[0] = 0x23;
    pkt[2] = 6; /* poll */
    pkt[3] = (u8)(-20); /* precision */

    /* T1 = current realtime */
    i64 t1_ns = now_real_ns();
    u64 t1_sec = (u64)(t1_ns / 1000000000LL) + NTP_EPOCH_OFFSET;
    u64 t1_frac = ((u64)(t1_ns % 1000000000LL) << 32) / 1000000000ULL;
    wr_be32(pkt + 40, (u32)t1_sec);
    wr_be32(pkt + 44, (u32)t1_frac);

    size_t pos = 48;

    /* EF 0x0104: Unique Identifier (32 random bytes, total 36 bytes) */
    u8 uid[32];
    size_t dummy = 0;
    mbedtls_hardware_poll(NULL, uid, sizeof(uid), &dummy);
    wr_be16(pkt + pos, NTP_EF_UNIQUE_ID);
    wr_be16(pkt + pos + 2, 36);
    memcpy(pkt + pos + 4, uid, 32);
    pos += 36;

    /* EF 0x0204: NTS Cookie (4-byte aligned) */
    u8 *cookie = srv->cookies[0];
    u16 clen = srv->cookie_len[0];
    u16 padded_clen = (u16)((clen + 3u) & ~3u);
    wr_be16(pkt + pos, NTP_EF_COOKIE);
    wr_be16(pkt + pos + 2, (u16)(4 + padded_clen));
    memcpy(pkt + pos + 4, cookie, clen);
    pos += 4 + padded_clen;

    /* EF 0x0404: NTS Authenticator (AD = pkt[0..pos], empty plaintext, 16B nonce, 16B SIV tag) */
    u8 nonce[16];
    mbedtls_hardware_poll(NULL, nonce, sizeof(nonce), &dummy);
    const u8 *ads[2] = { pkt, nonce };
    size_t adls[2] = { pos, sizeof(nonce) };
    u8 tag[16];
    if (aes_siv_cmac_256_encrypt(srv->c2s, ads, adls, 2, NULL, 0, tag, NULL) != 0) {
        close(fd);
        return -1;
    }
    wr_be16(pkt + pos, NTP_EF_AUTHENTICATOR);
    wr_be16(pkt + pos + 2, 4 + 2 + 2 + 16 + 16); /* 40 bytes */
    wr_be16(pkt + pos + 4, 16); /* nonce len */
    wr_be16(pkt + pos + 6, 16); /* ciphertext+tag len (0 + 16) */
    memcpy(pkt + pos + 8, nonce, 16);
    memcpy(pkt + pos + 24, tag, 16);
    pos += 40;

    /* Rotate consumed cookie */
    if (srv->cookie_count > 1) {
        for (int i = 1; i < srv->cookie_count; i++) {
            memcpy(srv->cookies[i - 1], srv->cookies[i], srv->cookie_len[i]);
            srv->cookie_len[i - 1] = srv->cookie_len[i];
        }
    }
    srv->cookie_count--;

    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons(srv->ntp_port);
    memcpy(&sa.sin_addr, ip, 4);

    if ((i64)syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)pkt, (u64)pos, 0,
                      (u64)(uintptr_t)&sa, sizeof(sa)) != (i64)pos) {
        close(fd);
        return -1;
    }

    u8 rx[1024];
    i64 rn = -11;
    u64 deadline = now_mono_ms() + 3000;
    while (now_mono_ms() < deadline) {
        rn = (i64)syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)rx, sizeof(rx), 0, 0, 0);
        if (rn >= 48) break;
        syscall1(SYS_SLEEPMS, 10);
    }
    close(fd);
    if (rn < 48) return -1;
    i64 t4_ns = now_real_ns();

    /* Locate Authenticator EF (0x0404) & verify Unique ID (0x0104) */
    size_t off = 48;
    bool uid_ok = false;
    bool auth_ok = false;
    while (off + 4 <= (size_t)rn) {
        u16 etype = rd_be16(rx + off);
        u16 elen = rd_be16(rx + off + 2);
        if (elen < 4 || off + elen > (size_t)rn) break;
        if (etype == NTP_EF_UNIQUE_ID && elen >= 36) {
            if (memcmp(rx + off + 4, uid, 32) == 0) uid_ok = true;
        } else if (etype == NTP_EF_AUTHENTICATOR && elen >= 8) {
            u16 nlen = rd_be16(rx + off + 4);
            u16 clen_tot = rd_be16(rx + off + 6);
            if (nlen >= 16 && clen_tot >= 16 && (size_t)(8 + nlen + clen_tot) <= elen) {
                const u8 *rnonce = rx + off + 8;
                const u8 *rtag = rx + off + 8 + nlen;
                const u8 *rct = rtag + 16;
                size_t rct_len = (size_t)(clen_tot - 16);
                u8 *plain = rct_len ? (u8 *)malloc(rct_len) : NULL;
                const u8 *rads[2] = { rx, rnonce };
                size_t radls[2] = { off, nlen };
                if (aes_siv_cmac_256_decrypt(srv->s2c, rads, radls, 2, rtag, rct, rct_len, plain) == 0) {
                    auth_ok = true;
                    /* Parse encrypted new cookies inside plain */
                    size_t poff = 0;
                    while (plain && poff + 4 <= rct_len) {
                        u16 pt = rd_be16(plain + poff);
                        u16 pl = rd_be16(plain + poff + 2);
                        if (pl < 4 || poff + pl > rct_len) break;
                        if (pt == NTS_REC_NEW_COOKIE || pt == NTP_EF_COOKIE) {
                            u16 csz = (u16)(pl - 4);
                            if (csz > 0 && csz <= MAX_COOKIE_LEN && srv->cookie_count < MAX_COOKIES) {
                                memcpy(srv->cookies[srv->cookie_count], plain + poff + 4, csz);
                                srv->cookie_len[srv->cookie_count] = csz;
                                srv->cookie_count++;
                            }
                        }
                        poff += pl;
                    }
                }
                if (plain) free(plain);
            }
            break;
        }
        off += elen;
    }

    if (!uid_ok || !auth_ok) {
        audit_event("NTP_REJECT_AUTH", "NTPv4 response failed NTS AES-SIV or UniqueID check");
        printf("[NTP] REJECT auth/uid server=%s uid_ok=%d auth_ok=%d\n",
               srv->ntp_host, (int)uid_ok, (int)auth_ok);
        return -2;
    }

    u8 li = (u8)((rx[0] >> 6) & 3u);
    u8 stratum = rx[1];
    if (stratum == 0 || li == 3u) {
        audit_event("NTP_REJECT_AUTH", "NTPv4 response rejected (KoD stratum=0 or leap=3)");
        printf("[NTP] REJECT kiss/unsync server=%s stratum=%u li=%u\n",
               srv->ntp_host, (unsigned)stratum, (unsigned)li);
        return -3;
    }

    /* Decode T2 (receive) and T3 (transmit) timestamps */
    u64 t2_sec = rd_be32(rx + 32);
    u64 t2_frac = rd_be32(rx + 36);
    u64 t3_sec = rd_be32(rx + 40);
    u64 t3_frac = rd_be32(rx + 44);
    if (t2_sec < NTP_EPOCH_OFFSET || t3_sec < NTP_EPOCH_OFFSET) return -1;
    i64 t2_ns = (i64)(t2_sec - NTP_EPOCH_OFFSET) * 1000000000LL + (i64)((t2_frac * 1000000000ULL) >> 32);
    i64 t3_ns = (i64)(t3_sec - NTP_EPOCH_OFFSET) * 1000000000LL + (i64)((t3_frac * 1000000000ULL) >> 32);

    i64 offset_ns = ((t2_ns - t1_ns) + (t3_ns - t4_ns)) / 2;
    if (offset_ns_out) *offset_ns_out = offset_ns;
    if (stratum_out) *stratum_out = stratum;
    if (leap_out) *leap_out = li;
    return 0;
}

static void add_server(nts_server_t *servers, int *count, const char *spec) {
    if (*count >= MAX_NTS_SERVERS || !spec || !spec[0]) return;
    nts_server_t *s = &servers[*count];
    memset(s, 0, sizeof(*s));
    s->ke_port = NTS_KE_DEFAULT_PORT;
    s->ntp_port = NTP_DEFAULT_PORT;
    const char *colon = strchr(spec, ':');
    if (colon) {
        size_t hlen = (size_t)(colon - spec);
        if (hlen >= sizeof(s->host)) hlen = sizeof(s->host) - 1;
        memcpy(s->host, spec, hlen);
        s->host[hlen] = 0;
        u32 p = 0;
        for (const char *q = colon + 1; *q >= '0' && *q <= '9'; q++) p = p * 10u + (u32)(*q - '0');
        if (p > 0 && p <= 65535u) s->ke_port = (u16)p;
    } else {
        strncpy(s->host, spec, sizeof(s->host) - 1);
    }
    (*count)++;
}

static void load_ntp_conf(const char *path, nts_server_t *servers, int *count, char *ca_path, size_t ca_cap) {
    u8 buf[2048];
    int n = read_entire_file(path, buf, sizeof(buf));
    if (n <= 0) return;
    char *p = (char *)buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        char *eol = p;
        while (*eol && *eol != '\n') eol++;
        char saved = *eol;
        *eol = 0;
        if (strncmp(p, "server ", 7) == 0) {
            char *val = p + 7;
            while (*val == ' ' || *val == '\t') val++;
            char *sp = val;
            while (*sp && *sp != ' ' && *sp != '\t') sp++;
            *sp = 0;
            add_server(servers, count, val);
        } else if (strncmp(p, "ca ", 3) == 0) {
            char *val = p + 3;
            while (*val == ' ' || *val == '\t') val++;
            strncpy(ca_path, val, ca_cap - 1);
            ca_path[ca_cap - 1] = 0;
        }
        *eol = saved;
        if (!saved) break;
        p = eol + 1;
    }
}

static int apply_time_sample(i64 offset_ns, u32 stratum, u32 leap, bool allow_step) {
    i64 abs_off = offset_ns < 0 ? -offset_ns : offset_ns;
    /* Guard monotonic clock: never touch YAM_CLOCK_MONOTONIC. */
    if (allow_step && abs_off > 500000000LL) {
        i64 cur_ns = now_real_ns();
        i64 target = cur_ns + offset_ns;
        if (target > 0) {
            yam_timespec_t ts;
            ts.tv_sec = target / 1000000000LL;
            ts.tv_nsec = target % 1000000000LL;
            if ((i64)syscall3(SYS_CLOCK_SETTIME, YAM_CLOCK_REALTIME, (u64)(uintptr_t)&ts, YAM_CLOCK_SET_STEP) != 0) {
                return -1;
            }
        }
    }
    yam_timex_t tx;
    memset(&tx, 0, sizeof(tx));
    tx.modes = 1;
    tx.offset_ns = offset_ns;
    /* Proportional slew capped at +-500 ppm */
    i64 ppm = offset_ns / 1000000LL;
    if (ppm > 500) ppm = 500;
    if (ppm < -500) ppm = -500;
    tx.freq_ppm = ppm;
    tx.stratum = stratum;
    tx.leap_indicator = leap;
    tx.drift_alert_ppm = 450;
    tx.synced = 1;
    return (int)syscall3(SYS_CLOCK_SETTIME, YAM_CLOCK_REALTIME, (u64)(uintptr_t)&tx, YAM_CLOCK_SET_ADJTIMEX);
}

static int print_status(void) {
    yam_timex_t tx;
    memset(&tx, 0, sizeof(tx));
    if ((i64)syscall3(SYS_CLOCK_SETTIME, YAM_CLOCK_REALTIME, (u64)(uintptr_t)&tx, YAM_CLOCK_GET_ADJTIMEX) != 0) {
        printf("yamntpd: failed to query clock state\n");
        return 1;
    }
    printf("ntp_synced=%u ntp_stratum=%u ntp_offset_us=%ld ntp_slew_ppm=%ld ntp_leap=%u ntp_drift_alerts=%lu\n",
           (unsigned)tx.synced, (unsigned)tx.stratum,
           (long)(tx.offset_ns / 1000LL), (long)tx.freq_ppm,
           (unsigned)tx.leap_indicator, (unsigned long)tx.drift_alerts);
    return 0;
}

int main(int argc, char **argv) {
    const char *cfg_path = DEFAULT_CFG_PATH;
    char ca_path[128];
    strncpy(ca_path, DEFAULT_CA_PATH, sizeof(ca_path) - 1);
    ca_path[sizeof(ca_path) - 1] = 0;

    nts_server_t servers[MAX_NTS_SERVERS];
    int n_servers = 0;
    bool once = false;
    bool daemon_mode = false;
    bool allow_step = false;
    bool show_status = false;
    bool selftest_only = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) cfg_path = argv[++i];
        else if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) add_server(servers, &n_servers, argv[++i]);
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            strncpy(ca_path, argv[++i], sizeof(ca_path) - 1);
            ca_path[sizeof(ca_path) - 1] = 0;
        }
        else if (strcmp(argv[i], "--once") == 0) once = true;
        else if (strcmp(argv[i], "--daemon") == 0) daemon_mode = true;
        else if (strcmp(argv[i], "--allow-initial-step") == 0) allow_step = true;
        else if (strcmp(argv[i], "--status") == 0) show_status = true;
        else if (strcmp(argv[i], "--selftest") == 0) selftest_only = true;
    }

    if (show_status) return print_status();

    if (aes_siv_selftest() != 0) {
        printf("[NTP] AES-SIV-CMAC-256 RFC 5297 self-test FAIL\n");
        fflush(stdout);
        return 1;
    }
    if (selftest_only) {
        printf("[NTP] AES-SIV-CMAC-256 RFC 5297 self-test PASS\n");
        fflush(stdout);
        return 0;
    }

    (void)psa_crypto_init();

    if (n_servers == 0) {
        load_ntp_conf(cfg_path, servers, &n_servers, ca_path, sizeof(ca_path));
    }
    if (n_servers == 0) {
        if (daemon_mode) {
            /* Idle cleanly when no NTS servers are configured yet. */
            for (;;) syscall1(SYS_SLEEPMS, 60000);
        }
        printf("[NTP] no servers configured (use --server or /etc/yamos/ntp.conf)\n");
        return 1;
    }

    int rc = 1;
    for (;;) {
        bool any_ok = false;
        i64 best_offset = 0;
        u32 best_stratum = 16;
        u32 best_leap = 0;

        for (int i = 0; i < n_servers; i++) {
            if (!servers[i].have_keys || servers[i].cookie_count <= 0) {
                if (nts_ke_exchange(&servers[i], ca_path) != 0) continue;
            }
            i64 off_ns = 0;
            u32 stratum = 16, leap = 0;
            int qrc = ntp_query_nts(&servers[i], &off_ns, &stratum, &leap);
            if (qrc == 0 && stratum < best_stratum) {
                best_offset = off_ns;
                best_stratum = stratum;
                best_leap = leap;
                any_ok = true;
            }
        }

        if (any_ok) {
            if (apply_time_sample(best_offset, best_stratum, best_leap, allow_step) == 0) {
                printf("[NTP] SYNC OK stratum=%u offset_us=%ld leap=%u\n",
                       (unsigned)best_stratum, (long)(best_offset / 1000LL), (unsigned)best_leap);
                rc = 0;
            } else {
                printf("[NTP] SYNC FAIL: adjtimex rejected\n");
                rc = 1;
            }
            allow_step = false; /* step only on initial sync */
        } else {
            printf("[NTP] SYNC FAIL: no authenticated NTS response\n");
            rc = 1;
        }

        if (once || !daemon_mode) break;
        syscall1(SYS_SLEEPMS, 60000);
    }
    fflush(stdout);
    return rc;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
