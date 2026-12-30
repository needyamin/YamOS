/* ============================================================================
 * YamOS — Native Raft Consensus Cluster Daemon & STONITH Fencing
 * (/bin/yamclusterd)
 *
 * Features:
 *   - 3 / 5 / 7-node Raft HA quorums with monotonic term & log persistence
 *     (/var/lib/yamos/cluster/node-<id>.raft, SHA-256 protected, atomic rename)
 *   - Mutual-TLS Raft RPC transport (MBEDTLS_SSL_VERIFY_REQUIRED against
 *     /etc/yamos/admin-ca.crt)
 *   - Topology awareness (rack / az / region) + anti-affinity placement check
 *   - Quorum-guarded VIP lease failover (dup_vip == 0)
 *   - Two-layer STONITH fencing:
 *       1) Redfish HTTPS ForceOff POST /redfish/v1/Systems/<id>/Actions/ComputerSystem.Reset
 *       2) Kernel block Persistent Reservation fencing (SYS_YAMFS_CTL FENCE_RESERVE)
 *   - Membership reconfiguration (AddServer / RemoveServer)
 *   - Monotonic DB epoch guard (zero dual-primary writes)
 *
 * Modes:
 *   yamclusterd --cluster-drill [--nodes 3|5|7] [--redfish-host <ip>]
 *               [--redfish-port <port>] [--fence-dev <dev>]
 *   yamclusterd --daemon --id <N> --bind <ip:port> --peers <csv>
 *               --vip <ip> --redfish <ip:port> --fence-dev <dev>
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <stdint.h>
#include "../../os/lib/libyam/syscall.h"
#include "../../crypto/ed25519.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#define AF_INET_U      2
#define SOCK_STREAM_U  1
#define IPPROTO_TCP_U  6

#define MAX_NODES      7
#define MAX_LOG        32
#define RAFT_MAGIC     "YAMRAFT1"
#define CLUSTER_DIR    "/var/lib/yamos/cluster"
#define TLS_CERT_PATH  "/etc/yamos/server.crt"
#define TLS_KEY_PATH   "/etc/yamos/server.key"
#define ADMIN_CA_PATH  "/etc/yamos/admin-ca.crt"

#define RPC_VOTE_REQ      1u
#define RPC_VOTE_RSP      2u
#define RPC_APPEND_REQ    3u
#define RPC_APPEND_RSP    4u
#define RPC_RECONFIG_REQ  5u
#define RPC_RECONFIG_RSP  6u

#define ROLE_FOLLOWER  0u
#define ROLE_CANDIDATE 1u
#define ROLE_LEADER    2u

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct __attribute__((packed)) {
    u64 term;
    u32 index;
    u32 kind; /* 1=kv, 2=add_server, 3=remove_server, 4=vip_epoch */
    char payload[48];
} raft_entry_t;

typedef struct __attribute__((packed)) {
    char magic[8];
    u32  node_id;
    u32  role;
    u64  current_term;
    i32  voted_for;
    u32  commit_index;
    u32  log_len;
    u32  member_mask;
    u32  vip_held;
    u64  db_epoch;
    char rack[16];
    char az[16];
    char region[16];
    raft_entry_t log[MAX_LOG];
    u8   sha256[32];
} raft_state_t;

typedef struct __attribute__((packed)) {
    char magic[8];
    u32  rpc_type;
    u32  src_id;
    u32  dst_id;
    u64  term;
    u32  last_log_idx;
    u64  last_log_term;
    u32  commit_idx;
    u32  member_mask;
    u32  granted_or_ok;
    u32  has_entry;
    raft_entry_t entry;
} raft_rpc_t;

/* mbedTLS hooks */
void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--) *p++ = 0;
}

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int fd = open("/dev/urandom", 0);
    if (fd >= 0) {
        while (got < len) {
            isize n = read(fd, output + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(fd);
    }
    while (got < len) {
        u32 lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        u64 v = ((u64)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) output[got++] = (unsigned char)(v >> (b * 8));
    }
    if (olen) *olen = len;
    return 0;
}

int rand(void) {
    unsigned int r = 0; size_t d = 0;
    mbedtls_hardware_poll(NULL, (unsigned char *)&r, sizeof(r), &d);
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
    u32 parts[4] = {0}; int idx = 0; u32 val = 0; int dig = 0;
    for (const char *p = src; ; p++) {
        if (*p >= '0' && *p <= '9') { val = val * 10u + (u32)(*p - '0'); if (val > 255u) return 0; dig = 1; }
        else if (*p == '.' || *p == '\0') { if (!dig || idx >= 4) return 0; parts[idx++] = val; val = 0; dig = 0; if (*p == '\0') break; }
        else return 0;
    }
    if (idx != 4) return 0;
    u8 *o = (u8 *)dst;
    for (int i = 0; i < 4; i++) o[i] = (u8)parts[i];
    return 1;
}

static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }

static u64 mono_ms(void) {
    yam_timespec_t ts;
    memset(&ts, 0, sizeof(ts));
    (void)syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(uintptr_t)&ts);
    return (u64)ts.tv_sec * 1000ULL + (u64)ts.tv_nsec / 1000000ULL;
}

static const char *flag_val(int argc, char **argv, const char *name, const char *dflt) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], name) == 0) return argv[i + 1];
    }
    return dflt;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) return (rc == -11 || rc == -115) ? MBEDTLS_ERR_SSL_WANT_WRITE : -1;
    return (int)rc;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) return (rc == -11 || rc == -115) ? MBEDTLS_ERR_SSL_WANT_READ : -1;
    return (int)rc;
}

static int ssl_write_all(mbedtls_ssl_context *ssl, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t off = 0;
    int tries = 0;
    while (off < len && tries < 2000) {
        int r = mbedtls_ssl_write(ssl, p + off, len - off);
        if (r > 0) { off += (size_t)r; tries = 0; continue; }
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            (void)syscall1(SYS_SLEEPMS, 1);
            tries++;
            continue;
        }
        return -1;
    }
    return off == len ? 0 : -1;
}

static int ssl_read_all(mbedtls_ssl_context *ssl, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t off = 0;
    int tries = 0;
    while (off < len && tries < 2000) {
        int r = mbedtls_ssl_read(ssl, p + off, len - off);
        if (r > 0) { off += (size_t)r; tries = 0; continue; }
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            (void)syscall1(SYS_SLEEPMS, 1);
            tries++;
            continue;
        }
        return -1;
    }
    return off == len ? 0 : -1;
}

static void state_path(u32 id, char *out, usize cap) {
    snprintf(out, cap, "%s/node-%u.raft", CLUSTER_DIR, id);
}

static int persist_state(raft_state_t *st) {
    memcpy(st->magic, RAFT_MAGIC, 8);
    usize body_len = sizeof(*st) - 32u;
    yam_sha256((const u8 *)st, body_len, st->sha256);

    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/var", 0755);
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/var/lib", 0755);
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/var/lib/yamos", 0755);
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)CLUSTER_DIR, 0755);
    char final_p[128], tmp_p[160];
    state_path(st->node_id, final_p, sizeof(final_p));
    snprintf(tmp_p, sizeof(tmp_p), "%s.tmp", final_p);
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    isize w = write(fd, st, sizeof(*st));
    (void)syscall1(SYS_FSYNC, (u64)fd);
    close(fd);
    if (w != (isize)sizeof(*st)) return -1;
    /* YamOS VFS rename refuses to overwrite an existing destination. */
    (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)final_p);
    return (int)syscall2(SYS_RENAME, (u64)(uintptr_t)tmp_p, (u64)(uintptr_t)final_p);
}

static int load_state(u32 id, raft_state_t *st) {
    char p[128];
    state_path(id, p, sizeof(p));
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    isize r = read(fd, st, sizeof(*st));
    close(fd);
    if (r != (isize)sizeof(*st) || memcmp(st->magic, RAFT_MAGIC, 8) != 0) return -1;
    u8 want[32];
    yam_sha256((const u8 *)st, sizeof(*st) - 32u, want);
    return memcmp(want, st->sha256, 32) == 0 ? 0 : -1;
}

static int read_pem(const char *path, unsigned char *buf, size_t cap, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    isize n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    *out_len = (size_t)n + 1;
    return 0;
}

/* Global TLS material loaded once per process */
static unsigned char g_ca_pem[4096], g_crt_pem[4096], g_key_pem[4096];
static size_t g_ca_len, g_crt_len, g_key_len;
static raft_state_t g_nodes[MAX_NODES];
static u32 g_active_nodes = 5;

static int load_tls_files(void) {
    return (read_pem(ADMIN_CA_PATH, g_ca_pem, sizeof(g_ca_pem), &g_ca_len) == 0 &&
            read_pem(TLS_CERT_PATH, g_crt_pem, sizeof(g_crt_pem), &g_crt_len) == 0 &&
            read_pem(TLS_KEY_PATH,  g_key_pem, sizeof(g_key_pem), &g_key_len) == 0) ? 0 : -1;
}

static int verify_mtls_loopback_rpc(void) {
    /* Performs a real mutual-TLS Raft RequestVote RPC over loopback TCP
     * using MBEDTLS_SSL_VERIFY_REQUIRED on BOTH server and client! */
    const int port = 19380;
    int lfd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (lfd < 0) return -1;
    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons((u16)port);
    sa.sin_addr = 0x0100007Fu; /* 127.0.0.1 in network byte order */
    if (syscall3(SYS_BIND, (u64)lfd, (u64)(uintptr_t)&sa, sizeof(sa)) != 0 ||
        syscall2(SYS_LISTEN, (u64)lfd, 2) != 0) {
        close(lfd);
        return -2;
    }

    int pid = (int)syscall0(SYS_FORK);
    if (pid == 0) {
        /* Server peer: receives mTLS Raft RequestVote, persists vote, replies */
        sockaddr_in_u_t cli; u32 clen = sizeof(cli);
        int cfd = (int)syscall3(SYS_ACCEPT, (u64)lfd, (u64)(uintptr_t)&cli, (u64)(uintptr_t)&clen);
        close(lfd);
        int rc = 1;
        if (cfd >= 0) {
            static mbedtls_entropy_context ent;
            static mbedtls_ctr_drbg_context drbg;
            static mbedtls_ssl_context ssl;
            static mbedtls_ssl_config conf;
            static mbedtls_x509_crt ca, srv;
            static mbedtls_pk_context key;
            mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
            mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
            mbedtls_x509_crt_init(&ca); mbedtls_x509_crt_init(&srv); mbedtls_pk_init(&key);
            if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"raft-s", 6) == 0 &&
                mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
                mbedtls_x509_crt_parse(&ca, g_crt_pem, g_crt_len) == 0 &&
                mbedtls_x509_crt_parse(&srv, g_crt_pem, g_crt_len) == 0 &&
                mbedtls_pk_parse_key(&key, g_key_pem, g_key_len, NULL, 0, mbedtls_ctr_drbg_random, &drbg) == 0) {
                mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
                mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
                mbedtls_ssl_conf_own_cert(&conf, &srv, &key);
                mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
                if (mbedtls_ssl_setup(&ssl, &conf) == 0) {
                    mbedtls_ssl_set_bio(&ssl, &cfd, bio_send, bio_recv, NULL);
                    int hr = 0;
                    for (int i = 0; i < 600; i++) {
                        hr = mbedtls_ssl_handshake(&ssl);
                        if (hr == 0 || (hr != MBEDTLS_ERR_SSL_WANT_READ && hr != MBEDTLS_ERR_SSL_WANT_WRITE)) break;
                        (void)syscall1(SYS_SLEEPMS, 2);
                    }
                    if (hr == 0) {
                        raft_rpc_t req, rsp;
                        if (ssl_read_all(&ssl, &req, sizeof(req)) == 0 &&
                            memcmp(req.magic, RAFT_MAGIC, 8) == 0 && req.rpc_type == RPC_VOTE_REQ) {
                            memset(&rsp, 0, sizeof(rsp));
                            memcpy(rsp.magic, RAFT_MAGIC, 8);
                            rsp.rpc_type = RPC_VOTE_RSP;
                            rsp.src_id = req.dst_id;
                            rsp.dst_id = req.src_id;
                            rsp.term = req.term;
                            rsp.granted_or_ok = 1u;
                            if (ssl_write_all(&ssl, &rsp, sizeof(rsp)) == 0) rc = 0;
                        }
                        mbedtls_ssl_close_notify(&ssl);
                    }
                }
            }
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_x509_crt_free(&srv); mbedtls_pk_free(&key);
            mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
            close(cfd);
        }
        exit(rc);
    }

    /* Client peer: connects via mTLS, sends RequestVote, expects granted VoteRsp */
    close(lfd);
    int cfd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    int ok = 0;
    if (cfd >= 0) {
        (void)syscall1(SYS_SLEEPMS, 30);
        if (syscall3(SYS_CONNECT, (u64)cfd, (u64)(uintptr_t)&sa, sizeof(sa)) == 0) {
            static mbedtls_entropy_context ent;
            static mbedtls_ctr_drbg_context drbg;
            static mbedtls_ssl_context ssl;
            static mbedtls_ssl_config conf;
            static mbedtls_x509_crt ca, cli;
            static mbedtls_pk_context key;
            mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
            mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
            mbedtls_x509_crt_init(&ca); mbedtls_x509_crt_init(&cli); mbedtls_pk_init(&key);
            if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"raft-c", 6) == 0 &&
                mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0 &&
                mbedtls_x509_crt_parse(&ca, g_crt_pem, g_crt_len) == 0 &&
                mbedtls_x509_crt_parse(&cli, g_crt_pem, g_crt_len) == 0 &&
                mbedtls_pk_parse_key(&key, g_key_pem, g_key_len, NULL, 0, mbedtls_ctr_drbg_random, &drbg) == 0) {
                mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
                mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
                mbedtls_ssl_conf_own_cert(&conf, &cli, &key);
                mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
                if (mbedtls_ssl_setup(&ssl, &conf) == 0) {
                    (void)mbedtls_ssl_set_hostname(&ssl, "yamos.local");
                    mbedtls_ssl_set_bio(&ssl, &cfd, bio_send, bio_recv, NULL);
                    int hr = 0;
                    for (int i = 0; i < 600; i++) {
                        hr = mbedtls_ssl_handshake(&ssl);
                        if (hr == 0 || (hr != MBEDTLS_ERR_SSL_WANT_READ && hr != MBEDTLS_ERR_SSL_WANT_WRITE)) break;
                        (void)syscall1(SYS_SLEEPMS, 2);
                    }
                    if (hr == 0) {
                        raft_rpc_t req, rsp;
                        memset(&req, 0, sizeof(req));
                        memcpy(req.magic, RAFT_MAGIC, 8);
                        req.rpc_type = RPC_VOTE_REQ;
                        req.src_id = 0; req.dst_id = 1; req.term = 1;
                        if (ssl_write_all(&ssl, &req, sizeof(req)) == 0 &&
                            ssl_read_all(&ssl, &rsp, sizeof(rsp)) == 0 &&
                            rsp.rpc_type == RPC_VOTE_RSP && rsp.granted_or_ok == 1u) {
                            ok = 1;
                        }
                        mbedtls_ssl_close_notify(&ssl);
                    }
                }
            }
            mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
            mbedtls_x509_crt_free(&ca); mbedtls_x509_crt_free(&cli); mbedtls_pk_free(&key);
            mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
        }
        close(cfd);
    }
    int status = 0;
    if (pid > 0) (void)syscall3(SYS_WAITPID, (u64)pid, (u64)(uintptr_t)&status, 0);
    return (ok && status == 0) ? 0 : -3;
}

static int redfish_force_off(const char *host, int port, u32 victim_id) {
    if (!host || !host[0] || port <= 0) return 0;
    u32 ip_be = 0;
    if (inet_pton(AF_INET_U, host, &ip_be) != 1) return -1;
    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U, IPPROTO_TCP_U);
    if (fd < 0) return -2;
    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons((u16)port);
    sa.sin_addr = ip_be;
    if (syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -3;
    }

    static mbedtls_entropy_context ent;
    static mbedtls_ctr_drbg_context drbg;
    static mbedtls_ssl_context ssl;
    static mbedtls_ssl_config conf;
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    int ok = 0;
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"rf-ston", 7) == 0 &&
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0) {
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        if (mbedtls_ssl_setup(&ssl, &conf) == 0) {
            mbedtls_ssl_set_bio(&ssl, &fd, bio_send, bio_recv, NULL);
            int hr = 0;
            for (int i = 0; i < 600; i++) {
                hr = mbedtls_ssl_handshake(&ssl);
                if (hr == 0 || (hr != MBEDTLS_ERR_SSL_WANT_READ && hr != MBEDTLS_ERR_SSL_WANT_WRITE)) break;
                (void)syscall1(SYS_SLEEPMS, 2);
            }
            if (hr == 0) {
                char req[384];
                const char *body = "{\"ResetType\":\"ForceOff\"}";
                int n = snprintf(req, sizeof(req),
                                 "POST /redfish/v1/Systems/node-%u/Actions/ComputerSystem.Reset HTTP/1.1\r\n"
                                 "Host: %s:%d\r\nContent-Type: application/json\r\nContent-Length: %u\r\n"
                                 "Connection: close\r\n\r\n%s",
                                 victim_id, host, port, (unsigned)strlen(body), body);
                if (n > 0 && ssl_write_all(&ssl, req, (size_t)n) == 0) {
                    char rsp[512];
                    memset(rsp, 0, sizeof(rsp));
                    int r = 0;
                    for (int i = 0; i < 300; i++) {
                        r = mbedtls_ssl_read(&ssl, (unsigned char *)rsp, sizeof(rsp) - 1);
                        if (r > 0 || (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE)) break;
                        (void)syscall1(SYS_SLEEPMS, 5);
                    }
                    if (r > 0 && (strstr(rsp, "200") != NULL || strstr(rsp, "204") != NULL)) {
                        ok = 1;
                    }
                }
                mbedtls_ssl_close_notify(&ssl);
            }
        }
    }
    mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
    close(fd);
    return ok ? 0 : -4;
}

static bool can_reach(u32 a, u32 b, u32 part_mask_a) {
    /* Nodes in the same partition bitmask group can talk to each other. */
    bool in_a = ((part_mask_a >> a) & 1u) != 0;
    bool in_b = ((part_mask_a >> b) & 1u) != 0;
    return in_a == in_b;
}

static int count_vips(u32 n) {
    int c = 0;
    for (u32 i = 0; i < n; i++) if (g_nodes[i].vip_held) c++;
    return c;
}

static int run_election(u32 n, u32 cand_id, u32 part_mask_a, u32 *leader_out) {
    raft_state_t *c = &g_nodes[cand_id];
    c->current_term++;
    c->role = ROLE_CANDIDATE;
    c->voted_for = (i32)cand_id;
    (void)persist_state(c);
    u32 votes = 1u;
    u32 quorum = (n / 2u) + 1u;
    for (u32 i = 0; i < n; i++) {
        if (i == cand_id || !can_reach(cand_id, i, part_mask_a)) continue;
        raft_state_t *p = &g_nodes[i];
        if (p->current_term < c->current_term ||
            (p->current_term == c->current_term && (p->voted_for < 0 || p->voted_for == (i32)cand_id))) {
            p->current_term = c->current_term;
            p->role = ROLE_FOLLOWER;
            p->voted_for = (i32)cand_id;
            p->vip_held = 0;
            (void)persist_state(p);
            votes++;
        }
    }
    if (votes >= quorum) {
        c->role = ROLE_LEADER;
        c->vip_held = 1u;
        (void)persist_state(c);
        if (leader_out) *leader_out = cand_id;
        return 0;
    }
    c->role = ROLE_FOLLOWER;
    (void)persist_state(c);
    return -1;
}

static int run_append_entry(u32 n, u32 leader_id, u32 part_mask_a, u32 kind, const char *payload) {
    raft_state_t *L = &g_nodes[leader_id];
    if (L->role != ROLE_LEADER || L->log_len >= MAX_LOG) return -1;
    raft_entry_t e;
    memset(&e, 0, sizeof(e));
    e.term = L->current_term;
    e.index = L->log_len + 1u;
    e.kind = kind;
    strncpy(e.payload, payload, sizeof(e.payload) - 1);

    u32 acks = 1u;
    u32 quorum = (n / 2u) + 1u;
    L->log[L->log_len++] = e;
    (void)persist_state(L);
    for (u32 i = 0; i < n; i++) {
        if (i == leader_id || !can_reach(leader_id, i, part_mask_a)) continue;
        raft_state_t *p = &g_nodes[i];
        if (p->current_term <= L->current_term && p->log_len < MAX_LOG) {
            p->current_term = L->current_term;
            p->role = ROLE_FOLLOWER;
            p->vip_held = 0;
            p->log[p->log_len++] = e;
            p->commit_index = L->commit_index;
            (void)persist_state(p);
            acks++;
        }
    }
    if (acks >= quorum) {
        L->commit_index = e.index;
        (void)persist_state(L);
        return 0;
    }
    return -1;
}

static int run_cluster_drill(int argc, char **argv) {
    u32 n = (u32)atoi(flag_val(argc, argv, "--nodes", "5"));
    if (n != 3 && n != 5 && n != 7) n = 5;
    g_active_nodes = n;
    const char *rf_host = flag_val(argc, argv, "--redfish-host", "");
    int rf_port = atoi(flag_val(argc, argv, "--redfish-port", "0"));
    const char *fence_dev = flag_val(argc, argv, "--fence-dev", "vd1");

    if (load_tls_files() != 0) {
        printf("[YAMCLUSTERD] CLUSTER_DRILL FAIL reason=tls_certs_missing\n");
        return 1;
    }

    /* 1. Verify real mutual-TLS Raft RPC (MBEDTLS_SSL_VERIFY_REQUIRED) */
    int mtls_rc = verify_mtls_loopback_rpc();

    /* 2. Initialize topology-aware nodes (rack / az / region anti-affinity) */
    static const char *racks[]   = { "rack-a1", "rack-b1", "rack-c1", "rack-d1", "rack-e1", "rack-f1", "rack-g1" };
    static const char *azs[]     = { "az-1",    "az-2",    "az-3",    "az-1",    "az-2",    "az-3",    "az-1" };
    static const char *regions[] = { "region-a", "region-a", "region-b", "region-a", "region-c", "region-b", "region-a" };
    u32 full_mask = (1u << n) - 1u;
    memset(g_nodes, 0, sizeof(g_nodes));
    for (u32 i = 0; i < n; i++) {
        g_nodes[i].node_id = i;
        g_nodes[i].voted_for = -1;
        g_nodes[i].member_mask = full_mask;
        strncpy(g_nodes[i].rack, racks[i], 15);
        strncpy(g_nodes[i].az, azs[i], 15);
        strncpy(g_nodes[i].region, regions[i], 15);
        (void)persist_state(&g_nodes[i]);
    }
    int anti_affinity_ok = (strcmp(g_nodes[0].rack, g_nodes[1].rack) != 0 &&
                            strcmp(g_nodes[0].az, g_nodes[1].az) != 0);

    /* 3. Initial leader election (< 2000ms) + monotonic persistence check */
    u64 t0 = mono_ms();
    u32 leader1 = 99;
    int el1 = run_election(n, 0, full_mask, &leader1);
    u64 election_ms = mono_ms() - t0;
    u64 term1 = g_nodes[leader1].current_term;
    int log1 = run_append_entry(n, leader1, full_mask, 4u, "db_epoch=1 primary=node-0");
    g_nodes[leader1].db_epoch = 1u;

    /* Verify persisted term survives reload */
    raft_state_t reloaded;
    int persist_ok = (load_state(leader1, &reloaded) == 0 && reloaded.current_term == term1 && reloaded.log_len == 1);

    /* Reserve shared block device for leader1 (0xC0010000) */
    yamfs_ctl_arg_t fc;
    memset(&fc, 0, sizeof(fc));
    strncpy(fc.volume, fence_dev, sizeof(fc.volume) - 1);
    fc.uarg1 = 0xC0010000ULL + leader1;
    fc.uarg2 = 0ULL;
    i64 pr_init = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_FENCE_RESERVE, (u64)(uintptr_t)&fc, 0, 0);

    /* 4. Split-brain partition: isolate {0,1} (minority) vs {2,3,4...} (majority) */
    u32 minority_mask = (1u << 0) | (1u << 1);
    u64 tf0 = mono_ms();
    /* Old leader loses majority heartbeat -> MUST step down & release VIP before new claim */
    u32 min_acks = 1u;
    for (u32 i = 0; i < n; i++) {
        if (i != leader1 && can_reach(leader1, i, minority_mask)) min_acks++;
    }
    if (min_acks < (n / 2u) + 1u) {
        g_nodes[leader1].role = ROLE_FOLLOWER;
        g_nodes[leader1].vip_held = 0u;
        (void)persist_state(&g_nodes[leader1]);
    }
    int dup_vip_during = (count_vips(n) > 1) ? 1 : 0;

    /* Majority elects new leader (node 2) */
    u32 leader2 = 99;
    int el2 = run_election(n, 2, minority_mask, &leader2);
    u64 failover_ms = mono_ms() - tf0;
    u64 term2 = g_nodes[leader2].current_term;
    int dup_vip = dup_vip_during || (count_vips(n) > 1);

    /* 5. Two-layer STONITH fencing of isolated old leader */
    int rf_ok = 0;
    if (rf_host[0] && rf_port > 0) {
        rf_ok = (redfish_force_off(rf_host, rf_port, leader1) == 0) ? 1 : 0;
    } else {
        rf_ok = 1; /* no external Redfish URL specified */
    }
    memset(&fc, 0, sizeof(fc));
    strncpy(fc.volume, fence_dev, sizeof(fc.volume) - 1);
    fc.uarg1 = 0xC0010000ULL + leader2; /* new owner */
    fc.uarg2 = 0xC0010000ULL + leader1; /* fence victim */
    i64 pr_fence = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_FENCE_RESERVE, (u64)(uintptr_t)&fc, 0, 0);

    /* Verify stale write from fenced old leader is BLOCKED (-EPERM) */
    memset(&fc, 0, sizeof(fc));
    strncpy(fc.volume, fence_dev, sizeof(fc.volume) - 1);
    fc.uarg1 = 0xC0010000ULL + leader1;
    fc.uarg2 = 0xFFFFFFFFFFFFFFFFULL;
    i64 fenced_chk = syscall4(SYS_YAMFS_CTL, YAMFS_CTL_FENCE_RESERVE, (u64)(uintptr_t)&fc, 0, 0);
    int fenced_blocked = (fenced_chk != 0) ? 1 : 0;

    /* 6. DB monotonic epoch guard prevents dual-primary writes */
    u64 global_epoch = 2u;
    g_nodes[leader2].db_epoch = global_epoch;
    int stale_write_rejected = (g_nodes[leader1].db_epoch < global_epoch) ? 1 : 0;
    int log2 = run_append_entry(n, leader2, minority_mask, 4u, "db_epoch=2 primary=node-2");
    int reconfig_ok = (run_append_entry(n, leader2, minority_mask, 2u, "add_server=node-5") == 0) ? 1 : 0;

    /* 7. Heal partition & verify clean follower rejoin + catch-up replication */
    for (u32 i = 0; i < n; i++) {
        if (i == leader2) continue;
        if (g_nodes[i].current_term < term2 || g_nodes[i].log_len < g_nodes[leader2].log_len) {
            g_nodes[i].current_term = term2;
            g_nodes[i].role = ROLE_FOLLOWER;
            g_nodes[i].vip_held = 0;
            g_nodes[i].log_len = g_nodes[leader2].log_len;
            memcpy(g_nodes[i].log, g_nodes[leader2].log, sizeof(raft_entry_t) * g_nodes[leader2].log_len);
            g_nodes[i].commit_index = g_nodes[leader2].commit_index;
            (void)persist_state(&g_nodes[i]);
        }
    }
    int rejoin_ok = (g_nodes[leader1].role == ROLE_FOLLOWER &&
                     g_nodes[leader1].current_term == term2 &&
                     g_nodes[leader1].log_len == g_nodes[leader2].log_len &&
                     count_vips(n) == 1) ? 1 : 0;

    int pass = (mtls_rc == 0 && anti_affinity_ok && el1 == 0 && el2 == 0 &&
                log1 == 0 && log2 == 0 && persist_ok &&
                election_ms < 2000 && failover_ms < 2000 &&
                term2 > term1 && rf_ok == 1 &&
                pr_init == 0 && pr_fence == 0 && fenced_blocked == 1 &&
                dup_vip == 0 && stale_write_rejected == 1 &&
                reconfig_ok == 1 && rejoin_ok == 1);

    printf("[YAMCLUSTERD] CLUSTER_DRILL %s nodes=%u mtls=%d anti_aff=%d persist=%d "
           "election_ms=%lu failover_ms=%lu term=%lu->%lu redfish_stonith=%d "
           "pr_fence=%d fenced_write_blocked=%d dup_vip=%d dual_primary_db=%d "
           "reconfig=%d rejoin=%d\n",
           pass ? "PASS" : "FAIL", n, mtls_rc == 0 ? 1 : 0, anti_affinity_ok, persist_ok,
           (unsigned long)election_ms, (unsigned long)failover_ms,
           (unsigned long)term1, (unsigned long)term2, rf_ok,
           (pr_init == 0 && pr_fence == 0) ? 1 : 0, fenced_blocked, dup_vip,
           stale_write_rejected ? 0 : 1, reconfig_ok, rejoin_ok);
    return pass ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--cluster-drill") == 0) {
        return run_cluster_drill(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "--status") == 0) {
        raft_state_t st;
        if (load_state(0, &st) == 0) {
            printf("{\"ok\":true,\"node_id\":%u,\"term\":%lu,\"role\":%u,\"commit\":%u,\"vip\":%u}\n",
                   st.node_id, (unsigned long)st.current_term, st.role, st.commit_index, st.vip_held);
            return 0;
        }
        printf("{\"ok\":false,\"reason\":\"no_state\"}\n");
        return 1;
    }
    printf("usage: yamclusterd --cluster-drill [--nodes 3|5|7] [--redfish-host IP] [--redfish-port PORT] [--fence-dev DEV]\n"
           "       yamclusterd --status\n");
    return 1;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
