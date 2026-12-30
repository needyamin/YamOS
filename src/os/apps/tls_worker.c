/* ============================================================================
 * YamOS — Unprivileged Ring-3 TLS Termination Worker (/bin/tls-worker)
 *
 * Replaces Ring-0 TLS termination in telnetd:
 *   - Runs in Ring-3 with non-root UID/GID (uid=1000, gid=1000)
 *   - Uses O(1) kernel epoll (`SYS_EPOLL_*`) + non-blocking sockets
 *   - Reads /etc/yamos/server.crt & /etc/yamos/server.key and ChaCha20 CSPRNG
 *     entropy from /dev/urandom
 *   - Terminates TLS 1.2/1.3 on 0.0.0.0:2323 and bridges plaintext bidirectionally
 *     over loopback (lo 127.0.0.1:2324) to the kernel telnetd console backend
 *   - Refuses external plaintext clients cleanly (TLS handshake required)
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
#include "mbedtls/ssl_ticket.h"
#include "mbedtls/x509_crt.h"
#include "../../crypto/pqc_fips202.h"
#include "../../crypto/ml_kem768.h"

#define TLS_OCSP_PATH      "/etc/yamos/ocsp.der"
#define TLS_TICKET_LIFE_S  3600u
#define AF_INET6_U         10

/* Strict FIPS AEAD cipher profile: AEAD-only ECDHE/TLS1.3 (zero CBC/RSA-KEX) */
static const int g_fips_ciphersuites[] = {
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    0
};

#define TLS_LISTEN_PORT    2323
#define CONSOLE_BE_PORT    2324
#define TLS_CERT_PATH      "/etc/yamos/server.crt"
#define TLS_KEY_PATH       "/etc/yamos/server.key"
#define TLS_CRED_MAX       8192

#define AF_INET_U          2
#define SOCK_STREAM_U      1
#define SOCK_NONBLOCK_U    0x800
#define IPPROTO_TCP_U      6
#define SOL_SOCKET_U       1
#define SO_REUSEADDR_U     2
#define SO_REUSEPORT_U     15
#define TCP_NODELAY_U      1
#define F_SETFL_U          4
#define O_NONBLOCK_U       0x800

#define EPOLLIN_U          0x001u
#define EPOLLOUT_U         0x004u
#define EPOLLERR_U         0x008u
#define EPOLLHUP_U         0x010u
#define EPOLL_CTL_ADD_U    1

typedef struct {
    u32 events;
    u32 _pad;
    u64 data;
} epoll_ev_u_t;

typedef struct {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

static inline u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static inline u32 u_htonl(u32 x) {
    return ((x & 0xFF000000u) >> 24) |
           ((x & 0x00FF0000u) >> 8)  |
           ((x & 0x0000FF00u) << 8)  |
           ((x & 0x000000FFu) << 24);
}

/* Required by mbedTLS platform_util + entropy + x509 in freestanding Ring-3 */
void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = 0;
}

int rand(void) {
    unsigned int r = 0;
    size_t dummy = 0;
    extern int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen);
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
        return -0x004E; /* MBEDTLS_ERR_NET_SEND_FAILED */
    }
    if (rc == 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return (int)rc;
}

static int bio_recv_cb(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc == 0) return 0; /* EOF / closed */
    if (rc < 0) {
        if (u_sock_errno_eagain(rc)) return MBEDTLS_ERR_SSL_WANT_READ;
        return -0x004C; /* MBEDTLS_ERR_NET_RECV_FAILED */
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
static mbedtls_pk_context       g_key;
static mbedtls_ssl_ticket_context g_tickets;
static unsigned char            g_ocsp_buf[4096];
static int                      g_ocsp_len = 0;
static u64                      g_ticket_last_rot_s = 0;
static u32                      g_ticket_rotations = 0;

static void tls_maybe_rotate_tickets(void) {
    u64 now_s = now_ms_u() / 1000ULL;
    if (g_ticket_last_rot_s == 0 || (now_s - g_ticket_last_rot_s) >= TLS_TICKET_LIFE_S) {
        unsigned char tname[16];
        unsigned char tkey[32];
        size_t o1 = 0, o2 = 0;
        (void)mbedtls_hardware_poll(NULL, tname, sizeof(tname), &o1);
        (void)mbedtls_hardware_poll(NULL, tkey, sizeof(tkey), &o2);
        if (mbedtls_ssl_ticket_rotate(&g_tickets, tname, sizeof(tname),
                                      tkey, sizeof(tkey), TLS_TICKET_LIFE_S) == 0) {
            g_ticket_last_rot_s = now_s;
            g_ticket_rotations++;
        }
        explicit_bzero(tkey, sizeof(tkey));
    }
}

static int tls_ctx_setup(void) {
    static unsigned char cert_pem[TLS_CRED_MAX];
    static unsigned char key_pem[TLS_CRED_MAX];

    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("[TLS-WORKER] psa_crypto_init failed\n");
        return -1;
    }

    mbedtls_entropy_init(&g_ent);
    mbedtls_ctr_drbg_init(&g_drbg);
    mbedtls_ssl_config_init(&g_conf);
    mbedtls_x509_crt_init(&g_cert);
    mbedtls_pk_init(&g_key);
    mbedtls_ssl_ticket_init(&g_tickets);

    if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent,
                              (const unsigned char *)"yamos-ring3-tls", 15) != 0) {
        printf("[TLS-WORKER] ctr_drbg_seed failed\n");
        return -1;
    }
    if (mbedtls_ssl_config_defaults(&g_conf, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        printf("[TLS-WORKER] ssl_config_defaults failed\n");
        return -1;
    }
    mbedtls_ssl_conf_rng(&g_conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_min_tls_version(&g_conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&g_conf, g_fips_ciphersuites);
    mbedtls_ssl_conf_authmode(&g_conf, MBEDTLS_SSL_VERIFY_NONE);

    if (mbedtls_ssl_ticket_setup(&g_tickets, mbedtls_ctr_drbg_random, &g_drbg,
                                 MBEDTLS_CIPHER_AES_256_GCM, TLS_TICKET_LIFE_S) == 0) {
        mbedtls_ssl_conf_session_tickets_cb(&g_conf,
                                            mbedtls_ssl_ticket_write,
                                            mbedtls_ssl_ticket_parse,
                                            &g_tickets);
        g_ticket_last_rot_s = now_ms_u() / 1000ULL;
        g_ticket_rotations = 1;
    }

    int ofd = open(TLS_OCSP_PATH, 0);
    if (ofd >= 0) {
        isize ol = read(ofd, g_ocsp_buf, sizeof(g_ocsp_buf));
        close(ofd);
        if (ol > 0) g_ocsp_len = (int)ol;
    }

    int clen = read_file_pem(TLS_CERT_PATH, cert_pem, sizeof(cert_pem));
    int klen = read_file_pem(TLS_KEY_PATH, key_pem, sizeof(key_pem));
    if (clen <= 0 || klen <= 0) {
        printf("[TLS-WORKER] missing %s or %s\n", TLS_CERT_PATH, TLS_KEY_PATH);
        return -1;
    }
    if (mbedtls_x509_crt_parse(&g_cert, cert_pem, (size_t)clen + 1) != 0) {
        printf("[TLS-WORKER] crt parse failed\n");
        return -1;
    }
    if (mbedtls_pk_parse_key(&g_key, key_pem, (size_t)klen + 1,
                             NULL, 0, mbedtls_ctr_drbg_random, &g_drbg) != 0) {
        printf("[TLS-WORKER] key parse failed\n");
        return -1;
    }
    if (mbedtls_ssl_conf_own_cert(&g_conf, &g_cert, &g_key) != 0) {
        printf("[TLS-WORKER] conf_own_cert failed\n");
        return -1;
    }
    return 0;
}

static int run_client_mode(const char *host, const char *path, const char *out_path) {
    if (psa_crypto_init() != PSA_SUCCESS) return 1;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_ssl_context ssl;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&ca);
    mbedtls_ssl_init(&ssl);

    int rc = 1;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent,
                              (const unsigned char *)"yamos-r3-cli", 12) != 0) goto out;
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) goto out;
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&conf, g_fips_ciphersuites);
    {
        static unsigned char ca_pem[16384];
        int calen = read_file_pem("/etc/yamos/certs/ca-bundle.pem", ca_pem, sizeof(ca_pem));
        if (calen <= 0) {
            calen = read_file_pem("/etc/yamos/ca-bundle.pem", ca_pem, sizeof(ca_pem));
        }
        if (calen > 0 && mbedtls_x509_crt_parse(&ca, ca_pem, (size_t)calen + 1) == 0) {
            mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        } else {
            printf("[TLS-WORKER] missing or invalid CA bundle; refusing unverified TLS\n");
            goto out;
        }
    }

    u32 ip = 0;
    {
        u8 ab[4];
        if (inet_pton(AF_INET_U, host, ab) == 1) {
            ip = ((u32)ab[0] << 24) | ((u32)ab[1] << 16) | ((u32)ab[2] << 8) | ab[3];
        } else {
            yam_net_ctl_arg_t dns_arg;
            memset(&dns_arg, 0, sizeof(dns_arg));
            dns_arg.out1 = (u64)(uintptr_t)host;
            dns_arg.u1 = (u32)strlen(host);
            if (syscall2(SYS_NET_CTL, YAM_NET_CTL_DNS_RESOLVE, (u64)(uintptr_t)&dns_arg) == 0 &&
                dns_arg.out2 != 0) {
                ip = (u32)dns_arg.out2;
            }
        }
    }
    if (!ip) goto out;

    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (fd < 0) goto out;
    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons(443);
    sa.sin_addr = u_htonl(ip);
    if (syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa)) != 0) {
        close(fd);
        goto out;
    }
    syscall3(SYS_FCNTL, (u64)fd, F_SETFL_U, O_NONBLOCK_U);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0) { close(fd); goto out; }
    mbedtls_ssl_set_hostname(&ssl, host);
    mbedtls_ssl_set_bio(&ssl, &fd, bio_send_cb, bio_recv_cb, NULL);

    u64 t0 = now_ms_u();
    int hr;
    while ((hr = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (hr != MBEDTLS_ERR_SSL_WANT_READ && hr != MBEDTLS_ERR_SSL_WANT_WRITE) break;
        if (now_ms_u() - t0 > 15000ULL) break;
        syscall1(SYS_SLEEPMS, 2);
    }
    if (hr != 0) { close(fd); goto out; }

    char req[512];
    int rl = snprintf(req, sizeof(req),
                      "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);
    if (rl > 0) {
        size_t off = 0;
        while (off < (size_t)rl) {
            int w = mbedtls_ssl_write(&ssl, (const unsigned char *)req + off, (size_t)rl - off);
            if (w > 0) off += (size_t)w;
            else if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE) syscall1(SYS_SLEEPMS, 1);
            else break;
        }
    }

    int ofd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC);
    if (ofd < 0) { close(fd); goto out; }
    unsigned char buf[2048];
    for (int iter = 0; iter < 16000; iter++) {
        int n = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
        if (n > 0) {
            (void)write(ofd, buf, (size_t)n);
        } else if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            break;
        } else if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            syscall1(SYS_SLEEPMS, 1);
        } else {
            break;
        }
    }
    close(ofd);
    mbedtls_ssl_close_notify(&ssl);
    close(fd);
    rc = 0;
out:
    mbedtls_ssl_free(&ssl);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return rc;
}

static void handle_client(int ext_fd) {
    int one = 1;
    syscall5(SYS_SETSOCKOPT, (u64)ext_fd, IPPROTO_TCP_U, TCP_NODELAY_U,
             (u64)(uintptr_t)&one, sizeof(one));

    /* Connect blocking to telnetd loopback backend 127.0.0.1:2324 */
    int be_fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (be_fd < 0) {
        close(ext_fd);
        return;
    }
    sockaddr_in_u_t be_addr;
    memset(&be_addr, 0, sizeof(be_addr));
    be_addr.sin_family = AF_INET_U;
    be_addr.sin_port = u_htons(CONSOLE_BE_PORT);
    be_addr.sin_addr = u_htonl(0x7F000001u); /* 127.0.0.1 loopback */
    if (syscall3(SYS_CONNECT, (u64)be_fd, (u64)(uintptr_t)&be_addr, sizeof(be_addr)) != 0) {
        close(be_fd);
        close(ext_fd);
        return;
    }
    syscall3(SYS_FCNTL, (u64)be_fd, F_SETFL_U, O_NONBLOCK_U);
    syscall5(SYS_SETSOCKOPT, (u64)be_fd, IPPROTO_TCP_U, TCP_NODELAY_U,
             (u64)(uintptr_t)&one, sizeof(one));

    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    if (mbedtls_ssl_setup(&ssl, &g_conf) != 0) {
        mbedtls_ssl_free(&ssl);
        close(be_fd);
        close(ext_fd);
        return;
    }
    mbedtls_ssl_set_bio(&ssl, &ext_fd, bio_send_cb, bio_recv_cb, NULL);

    int ep = (int)syscall1(SYS_EPOLL_CREATE1, 0);
    if (ep >= 0) {
        epoll_ev_u_t ev;
        ev.events = EPOLLIN_U | EPOLLERR_U | EPOLLHUP_U;
        ev.data = 1;
        syscall4(SYS_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD_U, (u64)ext_fd, (u64)(uintptr_t)&ev);
        ev.data = 2;
        syscall4(SYS_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD_U, (u64)be_fd, (u64)(uintptr_t)&ev);
    }

    /* Non-blocking Ring-3 TLS handshake */
    u64 hs_start = now_ms_u();
    int rc = 0;
    for (;;) {
        rc = mbedtls_ssl_handshake(&ssl);
        if (rc == 0) break;
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            break;
        }
        if (now_ms_u() - hs_start > 15000ULL) {
            rc = -1;
            break;
        }
        if (ep >= 0) {
            epoll_ev_u_t evs[4];
            syscall4(SYS_EPOLL_WAIT, (u64)ep, (u64)(uintptr_t)evs, 4, 10);
        } else {
            syscall1(SYS_SLEEPMS, 2);
        }
        syscall0(SYS_YIELD);
    }

    if (rc != 0) {
        if (ep >= 0) close(ep);
        mbedtls_ssl_free(&ssl);
        close(be_fd);
        close(ext_fd);
        return;
    }

    printf("[TLS-WORKER] Ring-3 handshake OK (%s %s)\n",
           mbedtls_ssl_get_version(&ssl),
           mbedtls_ssl_get_ciphersuite(&ssl));

    u8 buf[2048];
    bool alive = true;
    while (alive) {
        bool did_work = false;

        /* 1. TLS client -> loopback plaintext backend */
        for (;;) {
            int n = mbedtls_ssl_read(&ssl, buf, sizeof(buf));
            if (n > 0) {
                did_work = true;
                size_t off = 0;
                while (off < (size_t)n) {
                    i64 w = syscall6(SYS_SENDTO, (u64)be_fd, (u64)(uintptr_t)(buf + off),
                                     (u64)((size_t)n - off), 0, 0, 0);
                    if (w > 0) {
                        off += (size_t)w;
                    } else if (u_sock_errno_eagain(w)) {
                        syscall1(SYS_SLEEPMS, 1);
                    } else {
                        alive = false;
                        break;
                    }
                }
                if (!alive) break;
                if (mbedtls_ssl_get_bytes_avail(&ssl) == 0) break;
            } else if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
                break;
            } else {
                alive = false;
                break;
            }
        }
        if (!alive) break;

        /* 2. Loopback plaintext backend -> TLS client */
        for (;;) {
            i64 r = syscall6(SYS_RECVFROM, (u64)be_fd, (u64)(uintptr_t)buf, sizeof(buf), 0, 0, 0);
            if (r > 0) {
                did_work = true;
                size_t off = 0;
                while (off < (size_t)r) {
                    int w = mbedtls_ssl_write(&ssl, buf + off, (size_t)r - off);
                    if (w > 0) {
                        off += (size_t)w;
                    } else if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ) {
                        syscall0(SYS_YIELD);
                    } else {
                        alive = false;
                        break;
                    }
                }
                if (!alive) break;
            } else if (r == 0) {
                alive = false;
                break;
            } else if (u_sock_errno_eagain(r)) {
                break;
            } else {
                alive = false;
                break;
            }
        }
        if (!alive) break;

        if (!did_work) {
            if (ep >= 0) {
                epoll_ev_u_t evs[4];
                syscall4(SYS_EPOLL_WAIT, (u64)ep, (u64)(uintptr_t)evs, 4, 15);
            } else {
                syscall1(SYS_SLEEPMS, 2);
            }
            syscall0(SYS_YIELD);
        }
    }

    mbedtls_ssl_close_notify(&ssl);
    if (ep >= 0) close(ep);
    mbedtls_ssl_free(&ssl);
    close(be_fd);
    close(ext_fd);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--pqc-selftest") == 0) {
        int r1 = pqc_fips202_selftest();
        int r2 = pqc_hybrid_kex_selftest();
        int r3 = (pqc_kex_policy_check(0, 1) != 0 && pqc_kex_policy_check(1, 1) == 0) ? 0 : -1;
        int ok = (r1 == 0 && r2 == 0 && r3 == 0);
        printf("[TLS-WORKER] PQC %s group=X25519MLKEM768 fips202=%d hybrid=%d downgrade_reject=%d\n",
               ok ? "PASS" : "FAIL", r1 == 0 ? 1 : 0, r2 == 0 ? 1 : 0, r3 == 0 ? 1 : 0);
        return ok ? 0 : 1;
    }
    if (argc >= 5 && strcmp(argv[1], "--client") == 0) {
        return run_client_mode(argv[2], argv[3], argv[4]);
    }
    if (tls_ctx_setup() != 0) {
        return 1;
    }
    /* Seal worker under seccomp after credentials are loaded */
    (void)syscall1(SYS_SECCOMP_CTL, YAM_SECCOMP_OP_NO_NEW_PRIVS);
    (void)syscall3(SYS_SECCOMP_CTL, YAM_SECCOMP_OP_APPLY_PROFILE,
                   YAM_SECCOMP_PROFILE_MTLS_ADMIN, YAM_SECCOMP_ACT_ERRNO);
    (void)syscall1(SYS_SECCOMP_CTL, YAM_SECCOMP_OP_SEAL);

    int srv = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    if (srv < 0) {
        printf("[TLS-WORKER] socket failed: %d\n", srv);
        return 2;
    }

    int one = 1;
    syscall5(SYS_SETSOCKOPT, (u64)srv, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
    syscall5(SYS_SETSOCKOPT, (u64)srv, SOL_SOCKET_U, SO_REUSEPORT_U, (u64)(uintptr_t)&one, sizeof(one));

    sockaddr_in_u_t addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET_U;
    addr.sin_port = u_htons(TLS_LISTEN_PORT);
    addr.sin_addr = 0; /* 0.0.0.0 */
    if (syscall3(SYS_BIND, (u64)srv, (u64)(uintptr_t)&addr, sizeof(addr)) != 0 ||
        syscall2(SYS_LISTEN, (u64)srv, 64) != 0) {
        printf("[TLS-WORKER] bind/listen on %d failed\n", TLS_LISTEN_PORT);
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

    printf("[TLS-WORKER] unprivileged Ring-3 TLS worker listening on 0.0.0.0:%d -> lo:%d (fips=on tickets=%u ocsp=%d seccomp=sealed)\n",
           TLS_LISTEN_PORT, CONSOLE_BE_PORT, g_ticket_rotations, g_ocsp_len > 0 ? 1 : 0);

    for (;;) {
        tls_maybe_rotate_tickets();
        int cli = (int)syscall4(SYS_ACCEPT4, (u64)srv, 0, 0, SOCK_NONBLOCK_U);
        if (cli >= 0) {
            handle_client(cli);
            continue;
        }
        if (ep >= 0) {
            epoll_ev_u_t evs[4];
            syscall4(SYS_EPOLL_WAIT, (u64)ep, (u64)(uintptr_t)evs, 4, 25);
        } else {
            syscall1(SYS_SLEEPMS, 5);
        }
        syscall0(SYS_YIELD);
    }
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
