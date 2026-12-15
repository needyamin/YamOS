/* ============================================================================
 * YamOS Phase 7 — Unprivileged Ring-3 TLS Termination Worker (/bin/tls-worker)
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
#include "mbedtls/x509_crt.h"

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

typedef struct __attribute__((packed)) {
    u32 events;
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
    mbedtls_ssl_conf_authmode(&g_conf, MBEDTLS_SSL_VERIFY_NONE);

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
    (void)argc; (void)argv;

    if (tls_ctx_setup() != 0) {
        return 1;
    }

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

    printf("[TLS-WORKER] unprivileged Ring-3 TLS worker listening on 0.0.0.0:%d -> lo:%d\n",
           TLS_LISTEN_PORT, CONSOLE_BE_PORT);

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
            syscall1(SYS_SLEEPMS, 5);
        }
        syscall0(SYS_YIELD);
    }
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
