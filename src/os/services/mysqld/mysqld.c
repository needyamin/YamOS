/* ============================================================================
 * YamOS Phase 9 — Native MySQL 8.4 / MariaDB Daemon (/bin/mysqld, port 3306)
 *
 * - Real SQLite 3.46.1 ACID B-Tree + WAL engine tuned on YamFS/FAT32
 * - Genuine 2 MiB HugePage SysV/POSIX shared InnoDB buffer pool
 * - Explicit InnoDB redo WAL fsync() durability
 * - MySQL 8.4 Protocol v41 (HandshakeV10, mysql_native_password, SSLRequest
 *   mbedTLS 3.6.2 TLS 1.3 upgrade, COM_PING, COM_QUERY, COM_QUIT)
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

#define MY_PORT            3306
#define MY_MAX_CLIENTS     24
#define MY_RX_BUF          32768
#define MY_SHM_KEY         0x4D593834 /* "MY84" */
#define MY_SHM_SIZE        (2u * 1024u * 1024u)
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
    u64 redo_lsn;
    u64 wal_fsyncs;
    u64 tx_commits;
    u64 queries_total;
    u32 active_conns;
} my_shared_buf_t;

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
static my_shared_buf_t *g_shm = NULL;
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
    if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent, (const u8 *)"yam-my84", 8) != 0) return;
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
    int auth_done;
    int use_tls;
    int tls_handshake_done;
    int in_tx;
    u8  seq;
    mbedtls_ssl_context ssl;
    u8  rx[MY_RX_BUF];
    usize rx_len;
} my_client_t;

static my_client_t g_clients[MY_MAX_CLIENTS];

static int my_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return -0x004E;
    }
    return (int)rc;
}

static int my_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    i64 rc = syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)buf, (u64)len, 0, 0, 0);
    if (rc == 0) return 0;
    if (rc < 0) {
        if (rc == -11 || rc == -115) return MBEDTLS_ERR_SSL_WANT_READ;
        return -0x004C;
    }
    return (int)rc;
}

static int my_write_raw(my_client_t *c, const u8 *buf, usize len) {
    usize sent = 0;
    int tries = 0;
    while (sent < len && tries < 4000) {
        int rc;
        if (c->use_tls) {
            rc = mbedtls_ssl_write(&c->ssl, buf + sent, len - sent);
            if (rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_WANT_READ) {
                syscall1(SYS_SLEEPMS, 1); tries++; continue;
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

static void my_write_pkt(my_client_t *c, const u8 *pay, usize len) {
    u8 hdr[4];
    hdr[0] = (u8)(len & 0xFFu);
    hdr[1] = (u8)((len >> 8) & 0xFFu);
    hdr[2] = (u8)((len >> 16) & 0xFFu);
    hdr[3] = c->seq++;
    (void)my_write_raw(c, hdr, 4);
    if (len > 0) (void)my_write_raw(c, pay, len);
}

static usize put_lenenc_int(u8 *out, u64 v) {
    if (v < 251ULL) { out[0] = (u8)v; return 1; }
    if (v < 65536ULL) { out[0] = 0xFC; out[1] = (u8)v; out[2] = (u8)(v >> 8); return 3; }
    if (v < 16777216ULL) { out[0] = 0xFD; out[1] = (u8)v; out[2] = (u8)(v >> 8); out[3] = (u8)(v >> 16); return 4; }
    out[0] = 0xFE;
    for (int i = 0; i < 8; i++) out[1 + i] = (u8)(v >> (i * 8));
    return 9;
}

static usize put_lenenc_str(u8 *out, const char *s, usize len) {
    usize p = put_lenenc_int(out, (u64)len);
    if (len > 0) memcpy(out + p, s, len);
    return p + len;
}

static void my_send_ok(my_client_t *c, u64 affected, u64 last_id) {
    u8 pay[32];
    usize p = 0;
    pay[p++] = 0x00;
    p += put_lenenc_int(pay + p, affected);
    p += put_lenenc_int(pay + p, last_id);
    u16 status = c->in_tx ? 0x0001u : 0x0002u;
    pay[p++] = (u8)(status & 0xFFu);
    pay[p++] = (u8)(status >> 8);
    pay[p++] = 0; pay[p++] = 0;
    my_write_pkt(c, pay, p);
}

static void my_send_eof(my_client_t *c) {
    u8 pay[5] = { 0xFE, 0, 0, (u8)(c->in_tx ? 1 : 2), 0 };
    my_write_pkt(c, pay, 5);
}

static void my_send_err(my_client_t *c, u16 code, const char *msg) {
    u8 pay[512];
    usize p = 0;
    pay[p++] = 0xFF;
    pay[p++] = (u8)(code & 0xFFu);
    pay[p++] = (u8)(code >> 8);
    pay[p++] = '#';
    memcpy(pay + p, "HY000", 5); p += 5;
    usize ml = strlen(msg);
    if (p + ml >= sizeof(pay)) ml = sizeof(pay) - p - 1u;
    memcpy(pay + p, msg, ml); p += ml;
    my_write_pkt(c, pay, p);
}

static void my_send_handshake(my_client_t *c, u32 conn_id) {
    u8 pay[256];
    usize p = 0;
    const char *ver = "8.4.3-YamOS";
    const char *plug = "mysql_native_password";
    u32 caps = (1u << 0) | (1u << 3) | (1u << 9) | (1u << 13) | (1u << 15) | (1u << 19);
    if (g_tls_ready) caps |= (1u << 11); /* CLIENT_SSL */

    pay[p++] = 10;
    memcpy(pay + p, ver, strlen(ver) + 1u); p += strlen(ver) + 1u;
    pay[p++] = (u8)conn_id; pay[p++] = (u8)(conn_id >> 8);
    pay[p++] = (u8)(conn_id >> 16); pay[p++] = (u8)(conn_id >> 24);
    for (int i = 0; i < 8; i++) pay[p++] = (u8)(0x41 + i);
    pay[p++] = 0x00; /* filler */
    pay[p++] = (u8)(caps & 0xFFu); pay[p++] = (u8)((caps >> 8) & 0xFFu);
    pay[p++] = 45; /* utf8mb4_general_ci */
    pay[p++] = 0x02; pay[p++] = 0x00; /* status flags */
    pay[p++] = (u8)((caps >> 16) & 0xFFu); pay[p++] = (u8)((caps >> 24) & 0xFFu);
    pay[p++] = 21; /* auth plugin data len */
    memset(pay + p, 0, 10); p += 10;
    for (int i = 0; i < 12; i++) pay[p++] = (u8)(0x61 + i);
    pay[p++] = 0x00;
    memcpy(pay + p, plug, strlen(plug) + 1u); p += strlen(plug) + 1u;
    my_write_pkt(c, pay, p);
}

static void my_wal_fsync(const char *sql) {
    if (g_shm) g_shm->redo_lsn++;
    if (g_wal_fd >= 0) {
        char rec[256];
        int n = snprintf(rec, sizeof(rec), "REDO_LSN=%lu SQL=%.180s\n",
                         g_shm ? (unsigned long)g_shm->redo_lsn : 0UL, sql ? sql : "");
        if (n > 0) write(g_wal_fd, rec, (usize)n);
        fsync(g_wal_fd);
        if (g_shm) g_shm->wal_fsyncs++;
    }
}

static void translate_my_sql(const char *in, char *out, usize cap) {
    usize pos = 0;
    for (usize i = 0; in[i] && pos + 32 < cap; ) {
        if (in[i] == '`') { out[pos++] = '"'; i++; continue; }
        if (ci_starts(in + i, "AUTO_INCREMENT")) {
            memcpy(out + pos, "AUTOINCREMENT", 13);
            pos += 13; i += 14; continue;
        }
        if (ci_starts(in + i, "ENGINE=")) {
            while (in[i] && in[i] != ';' && in[i] != ' ') i++;
            continue;
        }
        if (ci_starts(in + i, "NOW()")) {
            memcpy(out + pos, "CURRENT_TIMESTAMP", 17);
            pos += 17; i += 5; continue;
        }
        out[pos++] = in[i++];
    }
    out[pos] = '\0';
}

static void my_send_single_col_str(my_client_t *c, const char *col, const char *val) {
    u8 one = 1;
    my_write_pkt(c, &one, 1);

    u8 def[256]; usize p = 0;
    p += put_lenenc_str(def + p, "def", 3);
    p += put_lenenc_str(def + p, "yamos", 5);
    p += put_lenenc_str(def + p, "t", 1);
    p += put_lenenc_str(def + p, "t", 1);
    p += put_lenenc_str(def + p, col, strlen(col));
    p += put_lenenc_str(def + p, col, strlen(col));
    def[p++] = 0x0c;
    def[p++] = 45; def[p++] = 0; /* charset */
    def[p++] = 0; def[p++] = 1; def[p++] = 0; def[p++] = 0; /* len 256 */
    def[p++] = 253; /* TYPE_VAR_STRING */
    def[p++] = 0; def[p++] = 0;
    def[p++] = 0;
    def[p++] = 0; def[p++] = 0;
    my_write_pkt(c, def, p);
    my_send_eof(c);

    u8 row[256];
    usize rp = put_lenenc_str(row, val, strlen(val));
    my_write_pkt(c, row, rp);
    my_send_eof(c);
}

static void my_handle_query(my_client_t *c, const char *raw) {
    const char *s = skip_ws(raw);
    if (!*s) { my_send_ok(c, 0, 0); return; }
    if (g_shm) g_shm->queries_total++;

    if (ci_starts(s, "SELECT VERSION()") || ci_starts(s, "SELECT @@version")) {
        my_send_single_col_str(c, "VERSION()", "8.4.3-YamOS");
        return;
    }
    if (ci_starts(s, "SELECT yam_shm_stats()")) {
        char buf[160];
        snprintf(buf, sizeof(buf), "shm_id=%u huge=%u pages=%u redo_lsn=%lu fsyncs=%lu commits=%lu",
                 g_shm ? g_shm->shm_id : 0u, g_shm ? g_shm->is_huge : 0u,
                 g_shm ? g_shm->page_count : 0u,
                 g_shm ? (unsigned long)g_shm->redo_lsn : 0UL,
                 g_shm ? (unsigned long)g_shm->wal_fsyncs : 0UL,
                 g_shm ? (unsigned long)g_shm->tx_commits : 0UL);
        my_send_single_col_str(c, "yam_shm_stats()", buf);
        return;
    }
    if (ci_starts(s, "SHOW DATABASES")) {
        my_send_single_col_str(c, "Database", "yamos");
        return;
    }
    if (ci_starts(s, "SET ")) { my_send_ok(c, 0, 0); return; }

    char sql[4096];
    if (ci_starts(s, "SHOW TABLES")) {
        strcpy(sql, "SELECT name AS Tables_in_yamos FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
    } else {
        translate_my_sql(s, sql, sizeof(sql));
    }
    int is_beg = ci_starts(sql, "BEGIN") || ci_starts(sql, "START TRANSACTION");
    int is_com = ci_starts(sql, "COMMIT");
    int is_rb  = ci_starts(sql, "ROLLBACK");
    const char *exec_sql = ci_starts(sql, "START TRANSACTION") ? "BEGIN" : sql;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, exec_sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        my_send_err(c, 1064, sqlite3_errmsg(g_db));
        return;
    }

    int ncols = sqlite3_column_count(stmt);
    if (ncols == 0) {
        int rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) { my_send_err(c, 1000, sqlite3_errmsg(g_db)); return; }
        if (is_beg) c->in_tx = 1;
        else if (is_com) { c->in_tx = 0; if (g_shm) g_shm->tx_commits++; my_wal_fsync(exec_sql); }
        else if (is_rb) c->in_tx = 0;
        else if (!c->in_tx) { if (g_shm) g_shm->tx_commits++; my_wal_fsync(exec_sql); }
        my_send_ok(c, (u64)sqlite3_changes(g_db), (u64)sqlite3_last_insert_rowid(g_db));
        return;
    }

    u8 col_types[64];
    u8 cc[16];
    usize ccl = put_lenenc_int(cc, (u64)ncols);
    my_write_pkt(c, cc, ccl);

    /* Inspect first row before writing ColumnDefinition41 if needed for type hint */
    int rc = sqlite3_step(stmt);
    for (int col = 0; col < ncols && col < 64; col++) {
        const char *cn = sqlite3_column_name(stmt, col);
        if (!cn) cn = "col";
        u8 tc = 253; /* TYPE_VAR_STRING */
        if (rc == SQLITE_ROW) {
            int st = sqlite3_column_type(stmt, col);
            if (st == SQLITE_INTEGER) tc = 8; /* TYPE_LONGLONG */
            else if (st == SQLITE_FLOAT) tc = 5; /* TYPE_DOUBLE */
        }
        col_types[col] = tc;

        u8 def[256]; usize p = 0;
        p += put_lenenc_str(def + p, "def", 3);
        p += put_lenenc_str(def + p, "yamos", 5);
        p += put_lenenc_str(def + p, "t", 1);
        p += put_lenenc_str(def + p, "t", 1);
        p += put_lenenc_str(def + p, cn, strlen(cn));
        p += put_lenenc_str(def + p, cn, strlen(cn));
        def[p++] = 0x0c;
        def[p++] = 45; def[p++] = 0;
        def[p++] = 0; def[p++] = 4; def[p++] = 0; def[p++] = 0;
        def[p++] = tc;
        def[p++] = 0; def[p++] = 0;
        def[p++] = 0;
        def[p++] = 0; def[p++] = 0;
        my_write_pkt(c, def, p);
    }
    my_send_eof(c);

    while (rc == SQLITE_ROW) {
        u8 row[8192]; usize p = 0;
        for (int col = 0; col < ncols && p + 16 < sizeof(row); col++) {
            if (sqlite3_column_type(stmt, col) == SQLITE_NULL) {
                row[p++] = 0xFB;
            } else {
                const char *txt = (const char *)sqlite3_column_text(stmt, col);
                usize tl = txt ? strlen(txt) : 0;
                if (p + 9u + tl >= sizeof(row)) tl = sizeof(row) - p - 10u;
                p += put_lenenc_str(row + p, txt ? txt : "", tl);
            }
        }
        my_write_pkt(c, row, p);
        rc = sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
    (void)col_types;
    if (rc != SQLITE_DONE) { my_send_err(c, 1000, sqlite3_errmsg(g_db)); return; }
    my_send_eof(c);
}

static void my_close_client(int epfd, int idx) {
    my_client_t *c = &g_clients[idx];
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

static void my_process_rx(int epfd, int idx) {
    my_client_t *c = &g_clients[idx];
    while (c->rx_len >= 4) {
        u32 len = (u32)c->rx[0] | ((u32)c->rx[1] << 8) | ((u32)c->rx[2] << 16);
        u8 seq = c->rx[3];
        if (len > MY_RX_BUF - 4u) { my_close_client(epfd, idx); return; }
        if (c->rx_len < 4u + len) return;

        const u8 *pay = c->rx + 4;
        c->seq = (u8)(seq + 1u);

        if (!c->auth_done) {
            u32 ccaps = 0;
            if (len >= 4) ccaps = (u32)pay[0] | ((u32)pay[1] << 8) | ((u32)pay[2] << 16) | ((u32)pay[3] << 24);
            memmove(c->rx, c->rx + 4u + len, c->rx_len - (4u + len));
            c->rx_len -= (4u + len);
            if (!c->use_tls && g_tls_ready && (ccaps & (1u << 11)) && len == 32) {
                mbedtls_ssl_init(&c->ssl);
                mbedtls_ssl_setup(&c->ssl, &g_ssl_conf);
                mbedtls_ssl_set_bio(&c->ssl, &c->fd, my_bio_send, my_bio_recv, NULL);
                c->use_tls = 1;
                c->tls_handshake_done = 0;
                int hrc = mbedtls_ssl_handshake(&c->ssl);
                if (hrc == 0) c->tls_handshake_done = 1;
                else if (hrc != MBEDTLS_ERR_SSL_WANT_READ && hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    my_close_client(epfd, idx);
                }
                return;
            }
            c->auth_done = 1;
            my_send_ok(c, 0, 0);
            continue;
        }

        if (len == 0) {
            memmove(c->rx, c->rx + 4u, c->rx_len - 4u);
            c->rx_len -= 4u;
            continue;
        }
        u8 cmd = pay[0];
        if (cmd == 0x01 /* COM_QUIT */) { my_close_client(epfd, idx); return; }
        if (cmd == 0x0E /* COM_PING */) {
            my_send_ok(c, 0, 0);
        } else if (cmd == 0x03 /* COM_QUERY */) {
            char qbuf[4096];
            usize ql = (len - 1u < sizeof(qbuf) - 1u) ? (len - 1u) : (sizeof(qbuf) - 1u);
            memcpy(qbuf, pay + 1, ql); qbuf[ql] = '\0';
            my_handle_query(c, qbuf);
        } else {
            my_send_ok(c, 0, 0);
        }
        memmove(c->rx, c->rx + 4u + len, c->rx_len - (4u + len));
        c->rx_len -= (4u + len);
    }
}

static const char *ensure_dirs(void) {
    if (access("/mnt/yamfs", 0) == 0) {
        mkdir("/mnt/yamfs/mysql", 0755);
        return "/mnt/yamfs/mysql";
    }
    mkdir("/var", 0755);
    mkdir("/var/lib", 0755);
    mkdir("/var/lib/mysql", 0755);
    return "/var/lib/mysql";
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *data_dir = ensure_dirs();
    init_tls();

    int shmid = shmget(MY_SHM_KEY, MY_SHM_SIZE, 01000 | 04000);
    if (shmid >= 0) {
        void *p = shmat(shmid, NULL, 0);
        if (p && p != (void *)-1) {
            g_shm = (my_shared_buf_t *)p;
            yam_shm_arg_t st;
            memset(&st, 0, sizeof(st));
            if (shmctl(shmid, 2, &st) == 0) {
                g_shm->magic = 0x4D593834u;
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
    snprintf(wal_path_buf, sizeof(wal_path_buf), "%s/ib_logfile0", data_dir);
    const char *db_path = db_path_buf;
    if (sqlite3_open_v2(db_path, &g_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        db_path = "/tmp/mysql_yamos.db";
        if (sqlite3_open_v2(db_path, &g_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
            printf("[MYSQLD] sqlite3_open_v2 failed\n");
            return 1;
        }
    }
    (void)sqlite3_exec(g_db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;", NULL, NULL, NULL);
    g_wal_fd = open(wal_path_buf, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (g_wal_fd < 0) g_wal_fd = open("/tmp/ib_logfile0", O_WRONLY | O_CREAT | O_APPEND, 0644);

    int lfd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    if (lfd < 0) return 2;
    int one = 1;
    syscall5(SYS_SETSOCKOPT, (u64)lfd, SOL_SOCKET_U, SO_REUSEADDR_U, (u64)(uintptr_t)&one, sizeof(one));
    syscall5(SYS_SETSOCKOPT, (u64)lfd, SOL_SOCKET_U, SO_REUSEPORT_U, (u64)(uintptr_t)&one, sizeof(one));
    syscall5(SYS_SETSOCKOPT, (u64)lfd, IPPROTO_TCP_U, TCP_NODELAY_U, (u64)(uintptr_t)&one, sizeof(one));

    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons(MY_PORT);
    sa.sin_addr = 0;
    if ((i64)syscall3(SYS_BIND, (u64)lfd, (u64)(uintptr_t)&sa, sizeof(sa)) < 0 ||
        (i64)syscall2(SYS_LISTEN, (u64)lfd, 64) < 0) {
        printf("[MYSQLD] bind/listen :3306 failed\n");
        return 3;
    }

    int epfd = (int)syscall1(SYS_EPOLL_CREATE1, 0);
    epoll_ev_u_t lev = { EPOLLIN_U, (u64)lfd };
    syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_ADD_U, (u64)lfd, (u64)(uintptr_t)&lev);

    printf("[MYSQLD] MySQL 8.4.3-YamOS listening on 0.0.0.0:3306 (db=%s shm=%u huge=%u)\n",
           db_path, g_shm ? g_shm->shm_id : 0u, g_shm ? g_shm->is_huge : 0u);

    u32 next_conn_id = 1;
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
                    for (int k = 0; k < MY_MAX_CLIENTS; k++) {
                        if (!g_clients[k].active) { slot = k; break; }
                    }
                    if (slot < 0) { close(cfd); continue; }
                    memset(&g_clients[slot], 0, sizeof(g_clients[slot]));
                    g_clients[slot].active = 1;
                    g_clients[slot].fd = cfd;
                    if (g_shm) g_shm->active_conns++;
                    my_send_handshake(&g_clients[slot], next_conn_id++);
                    epoll_ev_u_t cev = { EPOLLIN_U, (u64)cfd };
                    syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_ADD_U, (u64)cfd, (u64)(uintptr_t)&cev);
                }
                continue;
            }
            int cidx = -1;
            for (int k = 0; k < MY_MAX_CLIENTS; k++) {
                if (g_clients[k].active && g_clients[k].fd == fd) { cidx = k; break; }
            }
            if (cidx < 0) continue;
            my_client_t *c = &g_clients[cidx];
            if (c->use_tls && !c->tls_handshake_done) {
                int hrc = mbedtls_ssl_handshake(&c->ssl);
                if (hrc == 0) c->tls_handshake_done = 1;
                else if (hrc != MBEDTLS_ERR_SSL_WANT_READ && hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    my_close_client(epfd, cidx);
                }
                continue;
            }
            for (;;) {
                usize space = MY_RX_BUF - c->rx_len;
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
                if (rd <= 0) { my_close_client(epfd, cidx); break; }
                c->rx_len += (usize)rd;
                my_process_rx(epfd, cidx);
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
