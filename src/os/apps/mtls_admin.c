/* ============================================================================
 * YamOS Phase 8 — Mutual-TLS Admin API Daemon (/bin/mtls-admin, port 8443)
 *
 * - Drops UID/GID to 1000 (non-root Ring-3 service in YAM_PROFILE_NET_WORKER)
 * - Enforces mbedTLS MBEDTLS_SSL_VERIFY_REQUIRED against /etc/yamos/admin-ca.crt
 * - Rejects clients missing a CA-signed admin certificate cleanly
 * - Serves JSON admin telemetry (/status, /audit, /health) over verified mTLS
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "../../os/lib/libyam/syscall.h"

#include "psa/crypto.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "../../crypto/pqc_fips202.h"
#include "../../crypto/ml_kem768.h"

#define MTLS_LISTEN_PORT   8443
#define TLS_CERT_PATH      "/etc/yamos/server.crt"
#define TLS_KEY_PATH       "/etc/yamos/server.key"
#define ADMIN_CA_PATH      "/etc/yamos/admin-ca.crt"
#define TLS_CRED_MAX       8192

#define AF_INET_U          2
#define SOCK_STREAM_U      1
#define SOCK_NONBLOCK_U    0x800
#define IPPROTO_TCP_U      6
#define SOL_SOCKET_U       1
#define SO_REUSEADDR_U     2
#define SO_REUSEPORT_U     15
#define TCP_NODELAY_U      1
#define EPOLLIN_U          0x001u
#define EPOLL_CTL_ADD_U    1

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct {
    u32 events;
    u32 _pad;
    u64 data;
} epoll_ev_u_t;

static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }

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

struct tm;
extern struct tm *gmtime_r(const time_t *timep, struct tm *result);
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf) {
    time_t t = (time_t)(*tt);
    return gmtime_r(&t, tm_buf);
}

int inet_pton(int af, const char *src, void *dst) {
    if (af != AF_INET_U || !src || !dst) return 0;
    u32 parts[4];
    int idx = 0;
    u32 val = 0;
    bool has_digit = false;
    for (const char *p = src; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return 0;
            has_digit = true;
        } else if (*p == '.' || *p == '\0') {
            if (!has_digit || idx >= 4) return 0;
            parts[idx++] = val;
            val = 0;
            has_digit = false;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    u8 *out = (u8 *)dst;
    for (int i = 0; i < 4; i++) out[i] = (u8)parts[i];
    return 1;
}

static int u_sock_errno_eagain(i64 rc) {
    return rc == -11 || rc == -115;
}

static u64 now_ms_u(void) {
    yam_timespec_t ts;
    if (syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(uintptr_t)&ts) == 0) {
        return (u64)ts.tv_sec * 1000ULL + (u64)(ts.tv_nsec / 1000000LL);
    }
    return 0;
}

static int bio_send_cb(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) {
        if (u_sock_errno_eagain(rc)) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return -0x004E;
    }
    if (rc == 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return (int)rc;
}

static int bio_recv_cb(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc == 0) return 0;
    if (rc < 0) {
        if (u_sock_errno_eagain(rc)) return MBEDTLS_ERR_SSL_WANT_READ;
        return -0x004C;
    }
    return (int)rc;
}

static int read_file_pem(const char *path, unsigned char *buf, size_t cap) {
    int fd = open(path, 0);
    if (fd < 0) return -1;
    size_t tot = 0;
    while (tot + 1 < cap) {
        isize n = read(fd, buf + tot, cap - 1 - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    close(fd);
    if (tot == 0) return -1;
    buf[tot] = '\0';
    return (int)tot;
}

static mbedtls_entropy_context  g_ent;
static mbedtls_ctr_drbg_context g_drbg;
static mbedtls_ssl_config       g_conf;
static mbedtls_x509_crt         g_cert;
static mbedtls_x509_crt         g_ca_crt;
static mbedtls_pk_context       g_key;

static int mtls_ctx_setup(void) {
    static unsigned char cert_pem[TLS_CRED_MAX];
    static unsigned char key_pem[TLS_CRED_MAX];
    static unsigned char ca_pem[TLS_CRED_MAX];

    if (psa_crypto_init() != PSA_SUCCESS) return -1;

    mbedtls_entropy_init(&g_ent);
    mbedtls_ctr_drbg_init(&g_drbg);
    mbedtls_ssl_config_init(&g_conf);
    mbedtls_x509_crt_init(&g_cert);
    mbedtls_x509_crt_init(&g_ca_crt);
    mbedtls_pk_init(&g_key);

    if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent,
                              (const unsigned char *)"yamos-mtls-admin", 16) != 0) {
        return -1;
    }
    if (mbedtls_ssl_config_defaults(&g_conf, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        return -1;
    }
    mbedtls_ssl_conf_rng(&g_conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_min_tls_version(&g_conf, MBEDTLS_SSL_VERSION_TLS1_2);

    int clen = read_file_pem(TLS_CERT_PATH, cert_pem, sizeof(cert_pem));
    int klen = read_file_pem(TLS_KEY_PATH, key_pem, sizeof(key_pem));
    int alen = read_file_pem(ADMIN_CA_PATH, ca_pem, sizeof(ca_pem));
    if (clen <= 0 || klen <= 0 || alen <= 0) {
        printf("[MTLS-ADMIN] missing cert/key/CA (%s / %s / %s)\n",
               TLS_CERT_PATH, TLS_KEY_PATH, ADMIN_CA_PATH);
        return -1;
    }
    if (mbedtls_x509_crt_parse(&g_cert, cert_pem, (size_t)clen + 1) != 0 ||
        mbedtls_x509_crt_parse(&g_ca_crt, ca_pem, (size_t)alen + 1) != 0 ||
        mbedtls_pk_parse_key(&g_key, key_pem, (size_t)klen + 1,
                             NULL, 0, mbedtls_ctr_drbg_random, &g_drbg) != 0) {
        return -1;
    }
    mbedtls_ssl_conf_ca_chain(&g_conf, &g_ca_crt, NULL);
    mbedtls_ssl_conf_authmode(&g_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    if (mbedtls_ssl_conf_own_cert(&g_conf, &g_cert, &g_key) != 0) return -1;
    return 0;
}

static void handle_client(int cli_fd) {
    int one = 1;
    syscall5(SYS_SETSOCKOPT, (u64)cli_fd, IPPROTO_TCP_U, TCP_NODELAY_U,
             (u64)(uintptr_t)&one, sizeof(one));

    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    if (mbedtls_ssl_setup(&ssl, &g_conf) != 0) {
        mbedtls_ssl_free(&ssl);
        close(cli_fd);
        return;
    }
    mbedtls_ssl_set_bio(&ssl, &cli_fd, bio_send_cb, bio_recv_cb, NULL);

    u64 deadline = now_ms_u() + 15000ULL;
    int rc;
    while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            printf("[MTLS-ADMIN] client certificate rejected (err=-0x%04x)\n", (unsigned)(-rc));
            fflush(stdout);
            syscall3(SYS_AUDIT_LOG, 0, (u64)(uintptr_t)"MTLS_DENY",
                     (u64)(uintptr_t)"rejected unauthenticated mTLS admin client");
            mbedtls_ssl_free(&ssl);
            close(cli_fd);
            return;
        }
        if (now_ms_u() >= deadline) {
            mbedtls_ssl_free(&ssl);
            close(cli_fd);
            return;
        }
        syscall1(SYS_SLEEPMS, 2);
    }

    char subj[128] = "verified-admin";
    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&ssl);
    if (peer) {
        mbedtls_x509_dn_gets(subj, sizeof(subj), &peer->subject);
    }
    syscall3(SYS_AUDIT_LOG, 0, (u64)(uintptr_t)"MTLS_OK", (u64)(uintptr_t)subj);

    char req[1024];
    int n = 0;
    u64 rdead = now_ms_u() + 8000ULL;
    while (now_ms_u() < rdead) {
        int r = mbedtls_ssl_read(&ssl, (unsigned char *)req, sizeof(req) - 1);
        if (r > 0) { n = r; break; }
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) break;
        syscall1(SYS_SLEEPMS, 2);
    }
    if (n > 0) {
        req[n] = '\0';
        i64 audit_n = (i64)syscall3(SYS_AUDIT_LOG, 2, 0, 0);
        i64 uid_now = (i64)syscall0(SYS_GETUID);
        char body[512];
        if (strstr(req, "GET /audit") != NULL) {
            snprintf(body, sizeof(body),
                     "{\"service\":\"mtls-admin\",\"audit_entries\":%ld,\"uid\":%ld,\"mtls\":\"verified\"}\n",
                     (long)audit_n, (long)uid_now);
        } else {
            snprintf(body, sizeof(body),
                     "{\"service\":\"mtls-admin\",\"status\":\"ok\",\"uid\":%ld,\"mtls\":\"verified\",\"peer\":\"%s\"}\n",
                     (long)uid_now, subj);
        }
        char resp[1024];
        int rlen = snprintf(resp, sizeof(resp),
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            "Content-Length: %lu\r\n"
                            "Connection: close\r\n\r\n%s",
                            (unsigned long)strlen(body), body);
        size_t off = 0;
        while (off < (size_t)rlen) {
            int w = mbedtls_ssl_write(&ssl, (const unsigned char *)resp + off, (size_t)rlen - off);
            if (w > 0) off += (size_t)w;
            else if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ) syscall1(SYS_SLEEPMS, 1);
            else break;
        }
    }

    mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    close(cli_fd);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--pqc-selftest") == 0) {
        int r1 = pqc_fips202_selftest();
        int r2 = pqc_hybrid_kex_selftest();
        int r3 = (pqc_kex_policy_check(0, 1) != 0 && pqc_kex_policy_check(1, 1) == 0) ? 0 : -1;
        int ok = (r1 == 0 && r2 == 0 && r3 == 0);
        printf("[MTLS-ADMIN] PQC %s group=X25519MLKEM768 fips202=%d hybrid=%d downgrade_reject=%d\n",
               ok ? "PASS" : "FAIL", r1 == 0 ? 1 : 0, r2 == 0 ? 1 : 0, r3 == 0 ? 1 : 0);
        return ok ? 0 : 1;
    }
    (void)argc; (void)argv;
    syscall2(SYS_SETUID, 1000, 1000);

    for (int retry = 0; retry < 20; retry++) {
        if (mtls_ctx_setup() == 0) break;
        if (retry == 19) return 1;
        syscall1(SYS_SLEEPMS, 200);
    }

    int srv = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    if (srv < 0) return 2;

    int one = 1;
    syscall5(SYS_SETSOCKOPT, (u64)srv, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
    syscall5(SYS_SETSOCKOPT, (u64)srv, SOL_SOCKET_U, SO_REUSEPORT_U, (u64)(uintptr_t)&one, sizeof(one));

    sockaddr_in_u_t addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET_U;
    addr.sin_port = u_htons(MTLS_LISTEN_PORT);
    addr.sin_addr = 0;
    if (syscall3(SYS_BIND, (u64)srv, (u64)(uintptr_t)&addr, sizeof(addr)) != 0 ||
        syscall2(SYS_LISTEN, (u64)srv, 32) != 0) {
        close(srv);
        return 3;
    }

    int ep = (int)syscall1(SYS_EPOLL_CREATE1, 0);
    if (ep >= 0) {
        epoll_ev_u_t ev;
        ev.events = EPOLLIN_U;
        ev.data = (u64)srv;
        syscall4(SYS_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD_U, (u64)srv, (u64)(uintptr_t)&ev);
    }

    printf("[MTLS-ADMIN] mutual-TLS admin API listening on 0.0.0.0:%d (uid=%ld)\n",
           MTLS_LISTEN_PORT, (long)syscall0(SYS_GETUID));
    fflush(stdout);

    for (;;) {
        int cli = (int)syscall4(SYS_ACCEPT4, (u64)srv, 0, 0, SOCK_NONBLOCK_U);
        if (cli >= 0) {
            handle_client(cli);
            continue;
        }
        if (ep >= 0) {
            epoll_ev_u_t evs[4];
            syscall4(SYS_EPOLL_WAIT, (u64)ep, (u64)(uintptr_t)evs, 4, 25);
        } else {
            syscall1(SYS_SLEEPMS, 10);
        }
    }
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
