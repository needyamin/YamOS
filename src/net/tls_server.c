/* ============================================================================
 * YamOS — TLS server over the native TCP stack (Phase 7, stage C)
 *
 * See tls_server.h for why this exists instead of lwIP's altcp_tls. The shape
 * deliberately mirrors https.c: same entropy/DRBG setup, same poll-driven BIO,
 * same "WANT_READ rather than block" contract. What differs is that this side
 * presents a certificate instead of verifying one.
 * ============================================================================ */

#include "tls_server.h"

#include "net.h"

#include "../drivers/timer/pit.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "fs/vfs.h"
#include "sched/sched.h"

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

/* Seeded by the build: see the xxd rules for yamos_cert_pem / yamos_key_pem in
 * the Makefile. These are the fallback when /etc/yamos has not been provisioned
 * yet (a disk image made before this stage, or an admin who removed them). */
extern unsigned char yamos_cert_pem[];
extern unsigned int  yamos_cert_pem_len;
extern unsigned char yamos_key_pem[];
extern unsigned int  yamos_key_pem_len;

#define TLS_CERT_PATH   "/etc/yamos/server.crt"
#define TLS_KEY_PATH    "/etc/yamos/server.key"
#define TLS_CRED_MAX    8192
#define TLS_HANDSHAKE_TIMEOUT_MS 20000ULL

struct tls_conn {
    mbedtls_ssl_context ssl;
    int  fd;
    bool open;
};

static mbedtls_entropy_context  g_entropy;
static mbedtls_ctr_drbg_context g_drbg;
static mbedtls_ssl_config       g_conf;
static mbedtls_x509_crt         g_cert;
static mbedtls_pk_context       g_key;

static bool        g_ready;
static const char *g_err = "not initialised";
static const char *g_source = "embedded";
static char        g_errbuf[128];

const char *tls_server_error(void) { return g_err; }
bool tls_server_ready(void) { return g_ready; }
const char *tls_server_cred_source(void) { return g_source; }

/* ---- Credential loading ------------------------------------------------- */

/* Read a PEM file into buf. Returns bytes read (NUL terminated), or -1. */
static int read_pem(const char *path, unsigned char *buf, usize cap) {
    int fd = sys_open(path, 0 /* O_RDONLY */);
    if (fd < 0) return -1;

    int total = 0;
    while (total < (int)cap - 1) {
        isize n = sys_read(fd, buf + total, cap - 1 - (usize)total);
        if (n <= 0) break;
        total += (int)n;
    }
    sys_close(fd);
    if (total <= 0) return -1;
    buf[total] = 0;
    return total;
}

static bool parse_pair(const unsigned char *cert, usize cert_len,
                       const unsigned char *key, usize key_len) {
    int rc = mbedtls_x509_crt_parse(&g_cert, cert, cert_len);
    if (rc != 0) {
        ksnprintf(g_errbuf, sizeof(g_errbuf),
                  "certificate parse failed (-0x%04x)", -rc);
        g_err = g_errbuf;
        return false;
    }

    /* Unencrypted keys need no RNG, so pass none. */
    rc = mbedtls_pk_parse_key(&g_key, key, key_len, NULL, 0, NULL, NULL);
    if (rc != 0) {
        ksnprintf(g_errbuf, sizeof(g_errbuf),
                  "private key parse failed (-0x%04x)", -rc);
        g_err = g_errbuf;
        return false;
    }

    rc = mbedtls_ssl_conf_own_cert(&g_conf, &g_cert, &g_key);
    if (rc != 0) {
        ksnprintf(g_errbuf, sizeof(g_errbuf),
                  "conf_own_cert failed (-0x%04x)", -rc);
        g_err = g_errbuf;
        return false;
    }
    return true;
}

/* ---- Server context ----------------------------------------------------- */

bool tls_server_init(void) {
    static unsigned char cert_buf[TLS_CRED_MAX];
    static unsigned char key_buf[TLS_CRED_MAX];
    int rc;

    if (g_ready) return true;

    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_drbg);
    mbedtls_ssl_config_init(&g_conf);
    mbedtls_x509_crt_init(&g_cert);
    mbedtls_pk_init(&g_key);

    rc = mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_entropy,
                               (const unsigned char *)"yamos-tls-server", 17);
    if (rc != 0) {
        ksnprintf(g_errbuf, sizeof(g_errbuf),
                  "ctr_drbg_seed failed (-0x%04x)", -rc);
        g_err = g_errbuf;
        return false;
    }

    rc = mbedtls_ssl_config_defaults(&g_conf, MBEDTLS_SSL_IS_SERVER,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        ksnprintf(g_errbuf, sizeof(g_errbuf),
                  "ssl_config_defaults failed (-0x%04x)", -rc);
        g_err = g_errbuf;
        return false;
    }

    mbedtls_ssl_conf_rng(&g_conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_min_tls_version(&g_conf, MBEDTLS_SSL_VERSION_TLS1_2);

    /* A console client presents no certificate; requiring one would mean
     * provisioning client certs for every operator, which this stage does not
     * do. What TLS buys here is confidentiality and server authentication,
     * which is exactly what the plaintext listener lacked. */
    mbedtls_ssl_conf_authmode(&g_conf, MBEDTLS_SSL_VERIFY_NONE);

    /* /etc/yamos wins so an operator can install a real certificate; the
     * build-time pair is only a seed for a fresh image. */
    int cert_len = read_pem(TLS_CERT_PATH, cert_buf, sizeof(cert_buf));
    int key_len  = read_pem(TLS_KEY_PATH, key_buf, sizeof(key_buf));
    if (cert_len > 0 && key_len > 0) {
        g_source = TLS_CERT_PATH;
        if (!parse_pair(cert_buf, (usize)cert_len + 1, key_buf, (usize)key_len + 1)) {
            kprintf("[TLS] %s\n", g_err);
            g_source = "embedded";
            /* Fall through: a broken provisioned pair must not disable the
             * listener when a usable built-in pair exists. */
        } else {
            g_ready = true;
            return true;
        }
    }

    if (yamos_cert_pem_len == 0 || yamos_key_pem_len == 0) {
        g_err = "no certificate: /etc/yamos empty and nothing embedded";
        return false;
    }
    if (!parse_pair(yamos_cert_pem, (usize)yamos_cert_pem_len,
                    yamos_key_pem, (usize)yamos_key_pem_len)) {
        kprintf("[TLS] %s\n", g_err);
        return false;
    }

    g_ready = true;
    return true;
}

/* ---- Per-connection ----------------------------------------------------- */

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    tls_conn_t *c = (tls_conn_t *)ctx;
    int r = tcp_send(c->fd, buf, (usize)len);
    if (r < 0) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    if (r == 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return r;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    tls_conn_t *c = (tls_conn_t *)ctx;
    if (tcp_available(c->fd) <= 0) {
        if (tcp_peer_closed(c->fd)) return 0;   /* EOF: let the record layer finish */
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    int r = tcp_recv(c->fd, buf, (usize)len);
    if (r < 0) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    return r;
}

static tls_conn_t g_conns[2];

tls_conn_t *tls_server_accept(int fd) {
    if (!g_ready || fd < 0) return NULL;

    tls_conn_t *c = NULL;
    for (int i = 0; i < (int)(sizeof(g_conns) / sizeof(g_conns[0])); i++) {
        if (!g_conns[i].open) { c = &g_conns[i]; break; }
    }
    if (!c) return NULL;

    memset(c, 0, sizeof(*c));
    c->fd = fd;

    int rc = mbedtls_ssl_setup(&c->ssl, &g_conf);
    if (rc != 0) {
        kprintf("[TLS] ssl_setup failed (-0x%04x)\n", -rc);
        return NULL;
    }
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, NULL);

    u64 t0 = pit_uptime_ms();
    for (;;) {
        rc = mbedtls_ssl_handshake(&c->ssl);
        if (rc == 0) break;

        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            char ebuf[96];
            mbedtls_strerror(rc, ebuf, sizeof(ebuf));
            kprintf("[TLS] handshake failed: %s (-0x%04x)\n", ebuf, -rc);
            mbedtls_ssl_free(&c->ssl);
            return NULL;
        }

        if (pit_uptime_ms() - t0 > TLS_HANDSHAKE_TIMEOUT_MS) {
            kprintf("[TLS] handshake timed out after %lu ms\n",
                    (unsigned long)TLS_HANDSHAKE_TIMEOUT_MS);
            mbedtls_ssl_free(&c->ssl);
            return NULL;
        }

        net_poll();
        sched_yield();
    }

    c->open = true;
    return c;
}

void tls_server_close(tls_conn_t *c) {
    if (!c) return;
    if (c->open) mbedtls_ssl_close_notify(&c->ssl);
    mbedtls_ssl_free(&c->ssl);
    c->open = false;
    c->fd = -1;
}

int tls_conn_available(tls_conn_t *c) {
    if (!c || !c->open) return 0;
    int avail = (int)mbedtls_ssl_get_bytes_avail(&c->ssl);
    int raw = tcp_available(c->fd);
    if (raw > 0) avail += raw;
    return avail;
}

int tls_conn_read(tls_conn_t *c, void *buf, usize cap) {
    if (!c || !c->open || !cap) return -1;
    int rc = mbedtls_ssl_read(&c->ssl, (unsigned char *)buf, cap);
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
        return 0;
    if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        return 0;
    if (rc < 0) return -1;
    return rc;
}

int tls_conn_write(tls_conn_t *c, const void *buf, usize len) {
    if (!c || !c->open || !len) return -1;
    int rc = mbedtls_ssl_write(&c->ssl, (const unsigned char *)buf, len);
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
        return 0;
    if (rc < 0) return -1;
    return rc;
}

bool tls_conn_peer_closed(tls_conn_t *c) {
    if (!c || !c->open) return true;
    return tcp_peer_closed(c->fd);
}

const char *tls_conn_version(tls_conn_t *c) {
    if (!c || !c->open) return "none";
    const char *v = mbedtls_ssl_get_version(&c->ssl);
    return v ? v : "none";
}

const char *tls_conn_ciphersuite(tls_conn_t *c) {
    if (!c || !c->open) return "none";
    const char *s = mbedtls_ssl_get_ciphersuite(&c->ssl);
    return s ? s : "none";
}
