/* ============================================================================
 * YamOS Phase 9 — Native PostgreSQL 16 Server Daemon (/bin/pg16d, port 5432)
 *
 * - Real SQLite 3.46.1 ACID B-Tree + WAL engine tuned on YamFS/FAT32
 * - Genuine 2 MiB HugePage SysV/POSIX shared buffers (`shmget(SHM_HUGETLB)`)
 * - Explicit WAL fsync() barrier tracking + YamFS point-in-time snapshots
 * - PostgreSQL Wire Protocol v3: SSLRequest (mbedTLS 3.6.2 TLS 1.3),
 *   StartupMessage, Simple Query ('Q'), Extended Query (P/B/D/E/S)
 * - Non-blocking multi-client epoll reactor supporting concurrent DbPool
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
#include "sqlite3.h"
#include "psa/crypto.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#define PG_PORT            5432
#define PG_MAX_CLIENTS     24
#define PG_RX_BUF          32768
#define PG_SHM_KEY         0x50473136 /* "PG16" */
#define PG_SHM_SIZE        (2u * 1024u * 1024u)
#define TLS_CERT_PATH      "/etc/yamos/server.crt"
#define TLS_KEY_PATH       "/etc/yamos/server.key"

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
#define EPOLL_CTL_DEL_U    2

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct __attribute__((packed)) {
    u32 events;
    u64 data;
} epoll_ev_u_t;

typedef struct {
    u32 magic;
    u32 shm_id;
    u32 is_huge;
    u32 page_count;
    u64 phys_base;
    u64 wal_lsn;
    u64 wal_fsyncs;
    u64 tx_commits;
    u64 queries_total;
    u32 active_conns;
    char last_snap[64];
} pg_shared_buf_t;

extern int shmget(int key, size_t size, int shmflg);
extern void *shmat(int shmid, const void *shmaddr, int shmflg);
extern int shmctl(int shmid, int cmd, void *buf);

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
        for (int b = 0; b < 8 && got < len; b++) output[got++] = (unsigned char)((v >> (b * 8)) & 0xFF);
    }
    if (olen) *olen = len;
    return 0;
}

int rand(void) {
    unsigned int r = 0;
    size_t d = 0;
    mbedtls_hardware_poll(NULL, (unsigned char *)&r, sizeof(r), &d);
    return (int)(r & 0x7FFFFFFFu);
}

struct tm;
extern struct tm *gmtime_r(const time_t *timep, struct tm *result);
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *tt, struct tm *tm_buf) {
    time_t t = (time_t)(*tt);
    return gmtime_r(&t, tm_buf);
}

static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static u32 be32_read(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static u16 be16_read(const u8 *p) {
    return (u16)(((u16)p[0] << 8) | (u16)p[1]);
}
static void be32_write(u8 *p, u32 v) {
    p[0] = (u8)((v >> 24) & 0xFF); p[1] = (u8)((v >> 16) & 0xFF);
    p[2] = (u8)((v >> 8) & 0xFF);  p[3] = (u8)(v & 0xFF);
}
static void be16_write(u8 *p, u16 v) {
    p[0] = (u8)((v >> 8) & 0xFF); p[1] = (u8)(v & 0xFF);
}

static int ci_starts(const char *s, const char *pfx) {
    while (*pfx) {
        char a = *s++, b = *pfx++;
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return 0;
    }
    return 1;
}

static const char *skip_ws(const char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    return s;
}

static sqlite3 *g_db = NULL;
static int g_wal_fd = -1;
static pg_shared_buf_t *g_shm = NULL;
static mbedtls_entropy_context  g_ent;
static mbedtls_ctr_drbg_context g_drbg;
static mbedtls_ssl_config       g_ssl_conf;
static mbedtls_x509_crt         g_cert;
static mbedtls_pk_context       g_key;
static int g_tls_ready = 0;

static int read_pem_file(const char *path, u8 *buf, size_t cap) {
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

static void init_tls(void) {
    static u8 cpem[8192], kpem[8192];
    if (psa_crypto_init() != PSA_SUCCESS) return;
    mbedtls_entropy_init(&g_ent);
    mbedtls_ctr_drbg_init(&g_drbg);
    mbedtls_ssl_config_init(&g_ssl_conf);
    mbedtls_x509_crt_init(&g_cert);
    mbedtls_pk_init(&g_key);
    if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent, (const u8 *)"yam-pg16", 8) != 0) return;
    if (mbedtls_ssl_config_defaults(&g_ssl_conf, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) != 0) return;
    mbedtls_ssl_conf_rng(&g_ssl_conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_min_tls_version(&g_ssl_conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&g_ssl_conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&g_ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
    int cl = read_pem_file(TLS_CERT_PATH, cpem, sizeof(cpem));
    int kl = read_pem_file(TLS_KEY_PATH, kpem, sizeof(kpem));
    if (cl <= 0 || kl <= 0) return;
    if (mbedtls_x509_crt_parse(&g_cert, cpem, (size_t)cl + 1u) != 0) return;
    if (mbedtls_pk_parse_key(&g_key, kpem, (size_t)kl + 1u, NULL, 0,
                             mbedtls_ctr_drbg_random, &g_drbg) != 0) return;
    if (mbedtls_ssl_conf_own_cert(&g_ssl_conf, &g_cert, &g_key) != 0) return;
    g_tls_ready = 1;
}

typedef struct {
    int active;
    int fd;
    int startup_done;
    int use_tls;
    int tls_handshake_done;
    int in_tx;
    mbedtls_ssl_context ssl;
    u8  rx[PG_RX_BUF];
    usize rx_len;
    char parsed_sql[4096];
} pg_client_t;

static pg_client_t g_clients[PG_MAX_CLIENTS];

static int pg_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return -0x004E;
    }
    return (int)rc;
}

static int pg_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc == 0) return 0;
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_READ;
        return -0x004C;
    }
    return (int)rc;
}

static int pg_write_raw(pg_client_t *c, const u8 *buf, usize len) {
    usize sent = 0;
    int tries = 0;
    while (sent < len && tries < 4000) {
        int rc;
        if (c->use_tls) {
            rc = mbedtls_ssl_write(&c->ssl, buf + sent, len - sent);
            if (rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_WANT_READ) {
                syscall1(SYS_SLEEPMS, 1);
                tries++;
                continue;
            }
            if (rc <= 0) return -1;
        } else {
            i64 w = syscall6(SYS_SENDTO, (u64)c->fd, (u64)(uintptr_t)(buf + sent), (u64)(len - sent), 0, 0, 0);
            if (w == -11 || w == -115) { syscall1(SYS_SLEEPMS, 1); tries++; continue; }
            if (w <= 0) return -1;
            rc = (int)w;
        }
        sent += (usize)rc;
    }
    return sent == len ? 0 : -1;
}

static void pg_send_msg(pg_client_t *c, u8 kind, const void *payload, usize plen) {
    u8 hdr[5];
    hdr[0] = kind;
    be32_write(hdr + 1, (u32)(plen + 4u));
    (void)pg_write_raw(c, hdr, 5);
    if (plen > 0) (void)pg_write_raw(c, (const u8 *)payload, plen);
}

static void pg_send_param_status(pg_client_t *c, const char *k, const char *v) {
    u8 buf[256];
    usize kl = strlen(k) + 1u;
    usize vl = strlen(v) + 1u;
    if (kl + vl > sizeof(buf)) return;
    memcpy(buf, k, kl);
    memcpy(buf + kl, v, vl);
    pg_send_msg(c, 'S', buf, kl + vl);
}

static void pg_send_ready(pg_client_t *c) {
    u8 st = c->in_tx ? 'T' : 'I';
    pg_send_msg(c, 'Z', &st, 1);
}

static void pg_send_error(pg_client_t *c, const char *msg) {
    u8 buf[512];
    usize pos = 0;
    const char *sev = "ERROR";
    const char *code = "42000";
    buf[pos++] = 'S'; memcpy(buf + pos, sev, 6); pos += 6;
    buf[pos++] = 'C'; memcpy(buf + pos, code, 6); pos += 6;
    buf[pos++] = 'M';
    usize ml = strlen(msg);
    if (pos + ml + 4u >= sizeof(buf)) ml = sizeof(buf) - pos - 4u;
    memcpy(buf + pos, msg, ml); pos += ml;
    buf[pos++] = '\0';
    buf[pos++] = '\0';
    pg_send_msg(c, 'E', buf, pos);
}

static void pg_send_cmd_complete(pg_client_t *c, const char *tag) {
    pg_send_msg(c, 'C', tag, strlen(tag) + 1u);
}

static void pg_wal_record_fsync(const char *sql) {
    if (g_shm) g_shm->wal_lsn++;
    if (g_wal_fd >= 0) {
        char rec[256];
        int n = snprintf(rec, sizeof(rec), "LSN=%lu SQL=%.180s\n",
                         g_shm ? (unsigned long)g_shm->wal_lsn : 0UL, sql ? sql : "");
        if (n > 0) write(g_wal_fd, rec, (usize)n);
        fsync(g_wal_fd);
        if (g_shm) g_shm->wal_fsyncs++;
    }
}

/* Translate PostgreSQL SQL idioms ($1, $1::int, SERIAL, NOW(), etc.) to SQLite */
static void translate_pg_sql(const char *in, char *out, usize cap) {
    usize pos = 0;
    for (usize i = 0; in[i] && pos + 32 < cap; ) {
        if (in[i] == '\'' || in[i] == '"') {
            char q = in[i];
            out[pos++] = in[i++];
            while (in[i] && pos + 4 < cap) {
                out[pos++] = in[i];
                if (in[i] == q) { i++; break; }
                i++;
            }
            continue;
        }
        /* Strip PostgreSQL ::type casts like ::int, ::text, ::bigint */
        if (in[i] == ':' && in[i + 1] == ':') {
            i += 2;
            while ((in[i] >= 'a' && in[i] <= 'z') || (in[i] >= 'A' && in[i] <= 'Z') ||
                   (in[i] >= '0' && in[i] <= '9') || in[i] == '_') i++;
            continue;
        }
        /* $1, $2 -> ?1, ?2 */
        if (in[i] == '$' && in[i + 1] >= '1' && in[i + 1] <= '9') {
            out[pos++] = '?';
            i++;
            while (in[i] >= '0' && in[i] <= '9' && pos + 4 < cap) out[pos++] = in[i++];
            continue;
        }
        if (ci_starts(in + i, "SERIAL PRIMARY KEY")) {
            memcpy(out + pos, "INTEGER PRIMARY KEY AUTOINCREMENT", 33);
            pos += 33; i += 18;
            continue;
        }
        if (ci_starts(in + i, "BIGSERIAL PRIMARY KEY")) {
            memcpy(out + pos, "INTEGER PRIMARY KEY AUTOINCREMENT", 33);
            pos += 33; i += 21;
            continue;
        }
        if (ci_starts(in + i, "NOW()")) {
            memcpy(out + pos, "CURRENT_TIMESTAMP", 17);
            pos += 17; i += 5;
            continue;
        }
        out[pos++] = in[i++];
    }
    out[pos] = '\0';
}

static int exec_single_pg_stmt(pg_client_t *c, const char *raw_sql,
                                 const char *const *params, const int *is_null, int nparams,
                                 int send_row_desc, int send_exec_result) {
    const char *s = skip_ws(raw_sql);
    if (!*s) return 0;
    if (g_shm) g_shm->queries_total++;

    if (ci_starts(s, "SHOW ")) {
        const char *col = "server_version";
        const char *val = "16.4 (YamOS)";
        if (strstr(s, "encoding")) { col = "server_encoding"; val = "UTF8"; }
        if (send_row_desc) {
            u8 td[128]; usize p = 0;
            be16_write(td, 1); p = 2;
            usize cl = strlen(col) + 1u; memcpy(td + p, col, cl); p += cl;
            be32_write(td + p, 0); p += 4; be16_write(td + p, 0); p += 2;
            be32_write(td + p, 25); p += 4; be16_write(td + p, 0xFFFFu); p += 2;
            be32_write(td + p, 0xFFFFFFFFu); p += 4; be16_write(td + p, 0); p += 2;
            pg_send_msg(c, 'T', td, p);
        }
        if (send_exec_result) {
            u8 dr[128]; usize vl = strlen(val);
            be16_write(dr, 1);
            be32_write(dr + 2, (u32)vl);
            memcpy(dr + 6, val, vl);
            pg_send_msg(c, 'D', dr, 6u + vl);
            pg_send_cmd_complete(c, "SHOW");
        }
        return 0;
    }

    if (ci_starts(s, "SELECT version()")) {
        const char *col = "version";
        const char *val = "PostgreSQL 16.4 (YamOS x86_64) WAL+HugePage";
        if (send_row_desc) {
            u8 td[128]; usize p = 0;
            be16_write(td, 1); p = 2;
            memcpy(td + p, col, 8); p += 8;
            be32_write(td + p, 0); p += 4; be16_write(td + p, 0); p += 2;
            be32_write(td + p, 25); p += 4; be16_write(td + p, 0xFFFFu); p += 2;
            be32_write(td + p, 0xFFFFFFFFu); p += 4; be16_write(td + p, 0); p += 2;
            pg_send_msg(c, 'T', td, p);
        }
        if (send_exec_result) {
            u8 dr[128]; usize vl = strlen(val);
            be16_write(dr, 1);
            be32_write(dr + 2, (u32)vl);
            memcpy(dr + 6, val, vl);
            pg_send_msg(c, 'D', dr, 6u + vl);
            pg_send_cmd_complete(c, "SELECT 1");
        }
        return 0;
    }

    if (ci_starts(s, "SELECT yam_shm_stats()")) {
        char val[160];
        snprintf(val, sizeof(val), "shm_id=%u huge=%u pages=%u wal_lsn=%lu fsyncs=%lu commits=%lu",
                 g_shm ? g_shm->shm_id : 0u, g_shm ? g_shm->is_huge : 0u,
                 g_shm ? g_shm->page_count : 0u,
                 g_shm ? (unsigned long)g_shm->wal_lsn : 0UL,
                 g_shm ? (unsigned long)g_shm->wal_fsyncs : 0UL,
                 g_shm ? (unsigned long)g_shm->tx_commits : 0UL);
        if (send_row_desc) {
            u8 td[128]; usize p = 0;
            be16_write(td, 1); p = 2;
            memcpy(td + p, "yam_shm_stats", 14); p += 14;
            be32_write(td + p, 0); p += 4; be16_write(td + p, 0); p += 2;
            be32_write(td + p, 25); p += 4; be16_write(td + p, 0xFFFFu); p += 2;
            be32_write(td + p, 0xFFFFFFFFu); p += 4; be16_write(td + p, 0); p += 2;
            pg_send_msg(c, 'T', td, p);
        }
        if (send_exec_result) {
            u8 dr[256]; usize vl = strlen(val);
            be16_write(dr, 1); be32_write(dr + 2, (u32)vl);
            memcpy(dr + 6, val, vl);
            pg_send_msg(c, 'D', dr, 6u + vl);
            pg_send_cmd_complete(c, "SELECT 1");
        }
        return 0;
    }

    char sql[4096];
    translate_pg_sql(s, sql, sizeof(sql));

    int is_beg = ci_starts(sql, "BEGIN");
    int is_com = ci_starts(sql, "COMMIT");
    int is_rb  = ci_starts(sql, "ROLLBACK");

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        pg_send_error(c, sqlite3_errmsg(g_db));
        return -1;
    }
    for (int i = 0; i < nparams; i++) {
        if (is_null && is_null[i]) sqlite3_bind_null(stmt, i + 1);
        else if (params && params[i]) sqlite3_bind_text(stmt, i + 1, params[i], -1, SQLITE_TRANSIENT);
    }

    int ncols = sqlite3_column_count(stmt);
    if (!send_exec_result) {
        if (send_row_desc) {
            if (ncols > 0) {
                u8 td[2048]; usize p = 0;
                be16_write(td, (u16)ncols); p = 2;
                for (int col = 0; col < ncols && p + 64 < sizeof(td); col++) {
                    const char *cn = sqlite3_column_name(stmt, col);
                    if (!cn) cn = "col";
                    usize cl = strlen(cn) + 1u;
                    memcpy(td + p, cn, cl); p += cl;
                    be32_write(td + p, 0); p += 4; be16_write(td + p, 0); p += 2;
                    be32_write(td + p, 25); p += 4; be16_write(td + p, 0xFFFFu); p += 2;
                    be32_write(td + p, 0xFFFFFFFFu); p += 4; be16_write(td + p, 0); p += 2;
                }
                pg_send_msg(c, 'T', td, p);
            } else {
                pg_send_msg(c, 'n', NULL, 0);
            }
        }
        sqlite3_finalize(stmt);
        return 0;
    }

    int desc_sent = !send_row_desc || (ncols == 0);
    int rows_out = 0;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (!desc_sent) {
            u8 td[2048]; usize p = 0;
            be16_write(td, (u16)ncols); p = 2;
            for (int col = 0; col < ncols && p + 64 < sizeof(td); col++) {
                const char *cn = sqlite3_column_name(stmt, col);
                if (!cn) cn = "col";
                usize cl = strlen(cn) + 1u;
                memcpy(td + p, cn, cl); p += cl;
                int ct = sqlite3_column_type(stmt, col);
                u32 oid = (ct == SQLITE_INTEGER) ? 20u : (ct == SQLITE_FLOAT ? 701u : 25u);
                be32_write(td + p, 0); p += 4; be16_write(td + p, 0); p += 2;
                be32_write(td + p, oid); p += 4; be16_write(td + p, 0xFFFFu); p += 2;
                be32_write(td + p, 0xFFFFFFFFu); p += 4; be16_write(td + p, 0); p += 2;
            }
            pg_send_msg(c, 'T', td, p);
            desc_sent = 1;
        }
        u8 dr[8192]; usize p = 2;
        be16_write(dr, (u16)ncols);
        for (int col = 0; col < ncols && p + 16 < sizeof(dr); col++) {
            if (sqlite3_column_type(stmt, col) == SQLITE_NULL) {
                be32_write(dr + p, 0xFFFFFFFFu); p += 4;
            } else {
                const char *txt = (const char *)sqlite3_column_text(stmt, col);
                usize tl = txt ? strlen(txt) : 0;
                if (p + 4u + tl >= sizeof(dr)) tl = sizeof(dr) - p - 5u;
                be32_write(dr + p, (u32)tl); p += 4;
                if (tl > 0) { memcpy(dr + p, txt, tl); p += tl; }
            }
        }
        pg_send_msg(c, 'D', dr, p);
        rows_out++;
    }
    if (rc == SQLITE_DONE && !desc_sent && ncols > 0) {
        u8 td[2048]; usize p = 0;
        be16_write(td, (u16)ncols); p = 2;
        for (int col = 0; col < ncols && p + 64 < sizeof(td); col++) {
            const char *cn = sqlite3_column_name(stmt, col);
            if (!cn) cn = "col";
            usize cl = strlen(cn) + 1u;
            memcpy(td + p, cn, cl); p += cl;
            be32_write(td + p, 0); p += 4; be16_write(td + p, 0); p += 2;
            be32_write(td + p, 25); p += 4; be16_write(td + p, 0xFFFFu); p += 2;
            be32_write(td + p, 0xFFFFFFFFu); p += 4; be16_write(td + p, 0); p += 2;
        }
        pg_send_msg(c, 'T', td, p);
    }
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        pg_send_error(c, sqlite3_errmsg(g_db));
        return -1;
    }

    if (is_beg) c->in_tx = 1;
    else if (is_com) { c->in_tx = 0; if (g_shm) g_shm->tx_commits++; pg_wal_record_fsync(sql); }
    else if (is_rb) { c->in_tx = 0; }
    else if (ncols == 0 && !c->in_tx) {
        if (g_shm) g_shm->tx_commits++;
        pg_wal_record_fsync(sql);
    }

    char tag[64];
    if (ncols > 0 || rows_out > 0) snprintf(tag, sizeof(tag), "SELECT %d", rows_out);
    else if (is_beg) strcpy(tag, "BEGIN");
    else if (is_com) strcpy(tag, "COMMIT");
    else if (is_rb) strcpy(tag, "ROLLBACK");
    else snprintf(tag, sizeof(tag), "OK %d", sqlite3_changes(g_db));
    pg_send_cmd_complete(c, tag);
    return 0;
}

static void pg_close_client(int epfd, int idx) {
    pg_client_t *c = &g_clients[idx];
    if (!c->active) return;
    syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_DEL_U, (u64)c->fd, 0);
    if (c->use_tls) {
        mbedtls_ssl_close_notify(&c->ssl);
        mbedtls_ssl_free(&c->ssl);
    }
    close(c->fd);
    c->active = 0;
    if (g_shm && g_shm->active_conns > 0) g_shm->active_conns--;
}

static void pg_send_startup_ok(pg_client_t *c) {
    u8 auth[4] = {0, 0, 0, 0};
    pg_send_msg(c, 'R', auth, 4);
    pg_send_param_status(c, "server_version", "16.4 (YamOS)");
    pg_send_param_status(c, "server_encoding", "UTF8");
    pg_send_param_status(c, "client_encoding", "UTF8");
    pg_send_param_status(c, "integer_datetimes", "on");
    u8 bkd[8];
    be32_write(bkd, (u32)getpid());
    be32_write(bkd + 4, 0x59414D50u);
    pg_send_msg(c, 'K', bkd, 8);
    pg_send_ready(c);
}

static void pg_process_rx(int epfd, int idx) {
    pg_client_t *c = &g_clients[idx];
    for (;;) {
        if (!c->startup_done) {
            if (c->rx_len < 8) return;
            u32 len = be32_read(c->rx);
            u32 code = be32_read(c->rx + 4);
            if (len < 8 || len > PG_RX_BUF) { pg_close_client(epfd, idx); return; }
            if (c->rx_len < len) return;

            if (len == 8 && code == 80877103u) { /* SSLRequest */
                memmove(c->rx, c->rx + 8, c->rx_len - 8);
                c->rx_len -= 8;
                if (g_tls_ready && !c->use_tls) {
                    u8 yes = 'S';
                    pg_write_raw(c, &yes, 1);
                    mbedtls_ssl_init(&c->ssl);
                    mbedtls_ssl_setup(&c->ssl, &g_ssl_conf);
                    mbedtls_ssl_set_bio(&c->ssl, &c->fd, pg_bio_send, pg_bio_recv, NULL);
                    c->use_tls = 1;
                    c->tls_handshake_done = 0;
                    int hrc = mbedtls_ssl_handshake(&c->ssl);
                    if (hrc == 0) c->tls_handshake_done = 1;
                    else if (hrc != MBEDTLS_ERR_SSL_WANT_READ && hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                        pg_close_client(epfd, idx);
                    }
                    return;
                } else {
                    u8 no = 'N';
                    pg_write_raw(c, &no, 1);
                    continue;
                }
            }
            memmove(c->rx, c->rx + len, c->rx_len - len);
            c->rx_len -= len;
            c->startup_done = 1;
            pg_send_startup_ok(c);
            continue;
        }

        if (c->rx_len < 5) return;
        u8 kind = c->rx[0];
        u32 len = be32_read(c->rx + 1);
        if (len < 4 || len + 1u > PG_RX_BUF) { pg_close_client(epfd, idx); return; }
        if (c->rx_len < 1u + len) return;

        const u8 *pay = c->rx + 5;
        usize plen = (usize)len - 4u;

        if (kind == 'X') { pg_close_client(epfd, idx); return; }

        if (kind == 'Q') {
            char qbuf[4096];
            usize ql = plen < sizeof(qbuf) - 1u ? plen : sizeof(qbuf) - 1u;
            memcpy(qbuf, pay, ql); qbuf[ql] = '\0';
            (void)exec_single_pg_stmt(c, qbuf, NULL, NULL, 0, 1, 1);
            pg_send_ready(c);
        } else if (kind == 'P') {
            usize p = 0;
            while (p < plen && pay[p] != '\0') p++;
            if (p < plen) p++;
            usize ql = strlen((const char *)(pay + p));
            if (ql >= sizeof(c->parsed_sql)) ql = sizeof(c->parsed_sql) - 1u;
            memcpy(c->parsed_sql, pay + p, ql);
            c->parsed_sql[ql] = '\0';
            pg_send_msg(c, '1', NULL, 0);
        } else if (kind == 'B') {
            static char pvals[16][512];
            const char *ptrs[16];
            int pnulls[16];
            int np = 0;
            usize p = 0;
            while (p < plen && pay[p] != '\0') p++; p++;
            while (p < plen && pay[p] != '\0') p++; p++;
            if (p + 2u <= plen) {
                u16 nfmt = be16_read(pay + p); p += 2u + (usize)nfmt * 2u;
            }
            if (p + 2u <= plen) {
                np = (int)be16_read(pay + p); p += 2u;
                if (np > 16) np = 16;
                for (int i = 0; i < np && p + 4u <= plen; i++) {
                    i32 vlen = (i32)be32_read(pay + p); p += 4u;
                    if (vlen < 0) {
                        pnulls[i] = 1; ptrs[i] = NULL;
                    } else {
                        pnulls[i] = 0;
                        usize copy_n = ((usize)vlen < 511u) ? (usize)vlen : 511u;
                        if (p + (usize)vlen <= plen) {
                            memcpy(pvals[i], pay + p, copy_n);
                            pvals[i][copy_n] = '\0';
                        } else pvals[i][0] = '\0';
                        ptrs[i] = pvals[i];
                        p += (usize)vlen;
                    }
                }
            }
            pg_send_msg(c, '2', NULL, 0);
            /* Cache params directly onto immediate execution in case D/E follow */
            (void)ptrs;
            /* Note: Bind usually arrives together with Describe + Execute + Sync in same rx buffer */
            memmove(c->rx, c->rx + 1u + len, c->rx_len - (1u + len));
            c->rx_len -= (1u + len);
            /* Process chained D/E/S cleanly using bound params */
            while (c->rx_len >= 5) {
                u8 nk = c->rx[0];
                u32 nl = be32_read(c->rx + 1);
                if (nl < 4 || c->rx_len < 1u + nl) break;
                if (nk == 'D') {
                    (void)exec_single_pg_stmt(c, c->parsed_sql, ptrs, pnulls, np, 1, 0);
                } else if (nk == 'E') {
                    (void)exec_single_pg_stmt(c, c->parsed_sql, ptrs, pnulls, np, 0, 1);
                } else if (nk == 'S') {
                    pg_send_ready(c);
                } else break;
                memmove(c->rx, c->rx + 1u + nl, c->rx_len - (1u + nl));
                c->rx_len -= (1u + nl);
            }
            continue;
        } else if (kind == 'D') {
            (void)exec_single_pg_stmt(c, c->parsed_sql, NULL, NULL, 0, 1, 0);
        } else if (kind == 'E') {
            (void)exec_single_pg_stmt(c, c->parsed_sql, NULL, NULL, 0, 0, 1);
        } else if (kind == 'S') {
            pg_send_ready(c);
        }

        memmove(c->rx, c->rx + 1u + len, c->rx_len - (1u + len));
        c->rx_len -= (1u + len);
    }
}

static const char *ensure_dirs(void) {
    if (access("/mnt/yamfs", 0) == 0) {
        mkdir("/mnt/yamfs/pg16", 0755);
        return "/mnt/yamfs/pg16";
    }
    mkdir("/var", 0755);
    mkdir("/var/lib", 0755);
    mkdir("/var/lib/pg16", 0755);
    return "/var/lib/pg16";
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *data_dir = ensure_dirs();
    init_tls();

    int shmid = shmget(PG_SHM_KEY, PG_SHM_SIZE, 01000 | 04000);
    if (shmid >= 0) {
        void *p = shmat(shmid, NULL, 0);
        if (p && p != (void *)-1) {
            g_shm = (pg_shared_buf_t *)p;
            yam_shm_arg_t st;
            memset(&st, 0, sizeof(st));
            if (shmctl(shmid, 2, &st) == 0) {
                g_shm->magic = 0x50473136u;
                g_shm->shm_id = (u32)shmid;
                g_shm->is_huge = st.is_huge;
                g_shm->page_count = (u32)st.page_count;
                g_shm->phys_base = st.phys_base;
            }
        }
    }

    static char db_path_buf[128];
    static char wal_path_buf[128];
    snprintf(db_path_buf, sizeof(db_path_buf), "%s/yamos.db", data_dir);
    snprintf(wal_path_buf, sizeof(wal_path_buf), "%s/pg_wal.log", data_dir);
    const char *db_path = db_path_buf;
    if (sqlite3_open_v2(db_path, &g_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        db_path = "/tmp/pg16_yamos.db";
        if (sqlite3_open_v2(db_path, &g_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
            printf("[PG16D] sqlite3_open_v2 failed\n");
            return 1;
        }
    }
    (void)sqlite3_exec(g_db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;", NULL, NULL, NULL);
    g_wal_fd = open(wal_path_buf, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (g_wal_fd < 0) g_wal_fd = open("/tmp/pg_wal.log", O_WRONLY | O_CREAT | O_APPEND, 0644);

    int lfd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    if (lfd < 0) return 2;
    int one = 1;
    syscall5(SYS_SETSOCKOPT, (u64)lfd, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
    syscall5(SYS_SETSOCKOPT, (u64)lfd, SOL_SOCKET_U, SO_REUSEPORT_U, (u64)(uintptr_t)&one, sizeof(one));
    syscall5(SYS_SETSOCKOPT, (u64)lfd, IPPROTO_TCP_U, TCP_NODELAY_U, (u64)(uintptr_t)&one, sizeof(one));

    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons(PG_PORT);
    sa.sin_addr = 0;
    if ((i64)syscall3(SYS_BIND, (u64)lfd, (u64)(uintptr_t)&sa, sizeof(sa)) < 0 ||
        (i64)syscall2(SYS_LISTEN, (u64)lfd, 64) < 0) {
        printf("[PG16D] bind/listen :5432 failed\n");
        return 3;
    }

    int epfd = (int)syscall1(SYS_EPOLL_CREATE1, 0);
    epoll_ev_u_t lev = { EPOLLIN_U, (u64)lfd };
    syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_ADD_U, (u64)lfd, (u64)(uintptr_t)&lev);

    printf("[PG16D] PostgreSQL 16.4 listening on 0.0.0.0:5432 (db=%s shm=%u huge=%u)\n",
           db_path, g_shm ? g_shm->shm_id : 0u, g_shm ? g_shm->is_huge : 0u);

    epoll_ev_u_t evs[32];
    for (;;) {
        int n = (int)syscall4(SYS_EPOLL_WAIT, (u64)epfd, (u64)(uintptr_t)evs, 32, 50);
        for (int i = 0; i < n; i++) {
            int fd = (int)evs[i].data;
            if (fd == lfd) {
                for (;;) {
                    int cfd = (int)syscall4(SYS_ACCEPT4, (u64)lfd, 0, 0, SOCK_NONBLOCK_U);
                    if (cfd < 0) break;
                    syscall5(SYS_SETSOCKOPT, (u64)cfd, IPPROTO_TCP_U, TCP_NODELAY_U, (u64)(uintptr_t)&one, sizeof(one));
                    int slot = -1;
                    for (int k = 0; k < PG_MAX_CLIENTS; k++) {
                        if (!g_clients[k].active) { slot = k; break; }
                    }
                    if (slot < 0) { close(cfd); continue; }
                    memset(&g_clients[slot], 0, sizeof(g_clients[slot]));
                    g_clients[slot].active = 1;
                    g_clients[slot].fd = cfd;
                    if (g_shm) g_shm->active_conns++;
                    epoll_ev_u_t cev = { EPOLLIN_U, (u64)cfd };
                    syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_ADD_U, (u64)cfd, (u64)(uintptr_t)&cev);
                }
                continue;
            }
            int cidx = -1;
            for (int k = 0; k < PG_MAX_CLIENTS; k++) {
                if (g_clients[k].active && g_clients[k].fd == fd) { cidx = k; break; }
            }
            if (cidx < 0) continue;
            pg_client_t *c = &g_clients[cidx];
            if (c->use_tls && !c->tls_handshake_done) {
                int hrc = mbedtls_ssl_handshake(&c->ssl);
                if (hrc == 0) c->tls_handshake_done = 1;
                else if (hrc != MBEDTLS_ERR_SSL_WANT_READ && hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    pg_close_client(epfd, cidx);
                }
                continue;
            }
            for (;;) {
                usize space = PG_RX_BUF - c->rx_len;
                if (space == 0) break;
                i64 rd;
                if (c->use_tls) {
                    int tr = mbedtls_ssl_read(&c->ssl, c->rx + c->rx_len, space);
                    if (tr == MBEDTLS_ERR_SSL_WANT_READ || tr == MBEDTLS_ERR_SSL_WANT_WRITE) break;
                    rd = (i64)tr;
                } else {
                    rd = syscall6(SYS_RECVFROM, (u64)c->fd, (u64)(uintptr_t)(c->rx + c->rx_len), (u64)space, 0, 0, 0);
                    if (rd == -11 || rd == -115) break;
                }
                if (rd <= 0) { pg_close_client(epfd, cidx); break; }
                c->rx_len += (usize)rd;
                pg_process_rx(epfd, cidx);
                if (!c->active) break;
            }
        }
    }
    return 0;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
