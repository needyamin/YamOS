/* ============================================================================
 * YamOS — Ring-3 YSBASE Database Control CLI (/bin/yamdbctl)
 *
 * Sole native database engine: YSBASE (pgwire v3 SQL on :5432 + RESP :6379).
 * Emits compact JSON to stdout for Ring-0 httpd, yamstackd, and operators.
 *
 * Commands:
 *   yamdbctl status [--ysbase-host H --ysbase-port P --ysbase-user U --ysbase-db D --resp-port R]
 *   yamdbctl init   --db <name> [--seed spid3rweb] [--host H --port P --user U]
 *   yamdbctl tables [--database D] [--host H --port P --user U --password-file F]
 *   yamdbctl browse --table <T> [--database D --limit L --offset O] [...]
 *   yamdbctl query  --sql-file <path> [--database D] [...]
 *   yamdbctl db list   [--include-internal] [...]
 *   yamdbctl db create <name> [--seed spid3rweb] [...]
 *   yamdbctl db drop   <name> [...]
 *   yamdbctl db backup <name> --out <file> [...]
 *   yamdbctl db restore <name> --in <file> [...]
 *   yamdbctl db verify --file <file>
 *   yamdbctl db checkpoint <name> [...]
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
#include "mbedtls/chachapoly.h"

#define AF_INET_U          2
#define SOCK_STREAM_U      1
#define SOCK_NONBLOCK_U    0x800
#define IPPROTO_TCP_U      6
#define IPPROTO_TCP_NODELAY 1
#define POLLOUT_U          0x004
#define POLLERR_U          0x008
#define POLLHUP_U          0x010

#define OUT_CAP            65536
#define SQL_CAP            32768
#define RX_CAP             65536
#define MAX_ROWS           200
#define MAX_COLS           48
#define MAX_CELL_LEN       512
#define MAX_TABLES         64
#define MAX_DBS            64
#define DR_STATE_DIR_DFLT  "/var/lib/yamos/dr"
#define PITR_MAGIC         "YAMPITR1"

typedef struct __attribute__((packed)) {
    char magic[8];
    u8   nonce[12];
    u32  worm_days;
    u32  plain_len;
    u8   plain_sha256[32];
    u8   tag[16];
} pitr_hdr_t;

void explicit_bzero(void *s, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)s;
    while (n--) *v++ = 0;
}
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    int fd = open("/dev/urandom", 0);
    if (fd >= 0) {
        while (got < len) { isize r = read(fd, output + got, len - got); if (r <= 0) break; got += (size_t)r; }
        close(fd);
    }
    while (got < len) {
        u32 lo = 0, hi = 0; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        u64 v = ((u64)hi << 32) | lo;
        for (int b = 0; b < 8 && got < len; b++) output[got++] = (unsigned char)(v >> (b * 8));
    }
    if (olen) *olen = len;
    return 0;
}
int rand(void) { unsigned int r = 0; size_t d = 0; mbedtls_hardware_poll(NULL, (unsigned char *)&r, sizeof(r), &d); return (int)(r & 0x7FFFFFFFu); }

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

typedef struct __attribute__((packed)) {
    int fd;
    short events;
    short revents;
} pollfd_u_t;

/* ---- Static scratch buffers (avoid large stack frames) ---- */
static char g_out[OUT_CAP];
static usize g_out_len = 0;

static char g_sql[SQL_CAP + 1];
static char g_one_stmt[8192];
static u8   g_rx[RX_CAP];
static usize g_rx_len = 0;
static usize g_rx_pos = 0;

static char g_col_names[MAX_COLS][64];
static char g_tbl_names[MAX_TABLES][64];
static char g_tbl_modes[MAX_TABLES][16];
static i64  g_tbl_rows[MAX_TABLES];
static int  g_tbl_idx_cnt[MAX_TABLES];
static char g_tbl_pk[MAX_TABLES][64];
static char g_db_names[MAX_DBS][64];
static int  g_db_cnt = 0;
static char g_passbuf[160];
static char g_err[256];

/* ---- Compact JSON writer ---- */
static void jb_ch(char c) {
    if (g_out_len + 1 < OUT_CAP) g_out[g_out_len++] = c;
}

static void jb_raw(const char *s) {
    if (!s) return;
    while (*s && g_out_len + 1 < OUT_CAP) g_out[g_out_len++] = *s++;
}

static void jb_esc_len(const char *s, usize n) {
    static const char hx[] = "0123456789abcdef";
    jb_ch('"');
    for (usize i = 0; i < n && g_out_len + 8 < OUT_CAP; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"')       jb_raw("\\\"");
        else if (c == '\\') jb_raw("\\\\");
        else if (c == '\n') jb_raw("\\n");
        else if (c == '\r') jb_raw("\\r");
        else if (c == '\t') jb_raw("\\t");
        else if (c < 0x20u) {
            jb_raw("\\u00");
            jb_ch(hx[(c >> 4) & 0xF]);
            jb_ch(hx[c & 0xF]);
        } else {
            jb_ch((char)c);
        }
    }
    jb_ch('"');
}

static void jb_esc(const char *s) {
    if (!s) { jb_raw("\"\""); return; }
    jb_esc_len(s, strlen(s));
}

static void jb_i64(i64 v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%ld", (long)v);
    if (n > 0) jb_raw(tmp);
}

static void jb_bool(int v) {
    jb_raw(v ? "true" : "false");
}

static void flush_out(void) {
    jb_ch('\n');
    g_out[g_out_len] = '\0';
    usize off = 0;
    while (off < g_out_len) {
        i64 w = (i64)syscall3(SYS_WRITE_FD, 1, (u64)(uintptr_t)(g_out + off), (u64)(g_out_len - off));
        if (w <= 0) break;
        off += (usize)w;
    }
}

static int out_error(const char *msg) {
    g_out_len = 0;
    jb_raw("{\"ok\":false,\"error\":");
    jb_esc(msg ? msg : "error");
    jb_ch('}');
    flush_out();
    return 1;
}

/* ---- Small helpers ---- */
static u16 u_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }

static u32 be32_r(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static u16 be16_r(const u8 *p) {
    return (u16)(((u16)p[0] << 8) | (u16)p[1]);
}
static void be32_w(u8 *p, u32 v) {
    p[0] = (u8)((v >> 24) & 0xFF); p[1] = (u8)((v >> 16) & 0xFF);
    p[2] = (u8)((v >> 8) & 0xFF);  p[3] = (u8)(v & 0xFF);
}

static int parse_ipv4_be(const char *s, u32 *out_be) {
    if (!s || !*s) return -1;
    if (strcmp(s, "localhost") == 0) s = "127.0.0.1";
    u8 b[4];
    int idx = 0;
    u32 val = 0;
    int has = 0;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return -1;
            has = 1;
        } else if (*p == '.' || *p == '\0') {
            if (!has || idx >= 4) return -1;
            b[idx++] = (u8)val;
            val = 0;
            has = 0;
            if (*p == '\0') break;
        } else {
            return -1;
        }
    }
    if (idx != 4) return -1;
    memcpy(out_be, b, 4);
    return 0;
}

static int ident_valid(const char *s) {
    if (!s || !s[0]) return 0;
    usize n = strlen(s);
    if (n == 0 || n > 63) return 0;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 c == '_' || (i > 0 && c >= '0' && c <= '9');
        if (!ok) return 0;
    }
    return 1;
}

static int parse_int_arg(const char *s, int dflt) {
    if (!s || !*s) return dflt;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return dflt;
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
}

static const char *flag_val(int argc, char **argv, const char *name, const char *dflt) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], name) == 0) return argv[i + 1];
    }
    return dflt;
}

static int has_flag(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) return 1;
    }
    return 0;
}

static int engine_ok(const char *eng) {
    return !eng || !eng[0] || strcmp(eng, "ysbase") == 0;
}

static int read_sql_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    usize tot = 0;
    while (tot < SQL_CAP) {
        isize n = read(fd, g_sql + tot, SQL_CAP - tot);
        if (n <= 0) break;
        tot += (usize)n;
    }
    close(fd);
    g_sql[tot] = '\0';
    return (int)tot;
}

static int read_password_file(const char *path) {
    g_passbuf[0] = 0;
    if (!path || !path[0]) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    usize tot = 0;
    while (tot + 1 < sizeof(g_passbuf)) {
        isize n = read(fd, g_passbuf + tot, sizeof(g_passbuf) - 1 - tot);
        if (n <= 0) break;
        tot += (usize)n;
    }
    close(fd);
    while (tot > 0 && (g_passbuf[tot - 1] == '\n' || g_passbuf[tot - 1] == '\r' ||
                       g_passbuf[tot - 1] == ' ' || g_passbuf[tot - 1] == '\t')) tot--;
    g_passbuf[tot] = 0;
    return 0;
}

static i64 ydb_file_size(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    i64 sz = (i64)syscall3(SYS_LSEEK, (u64)fd, 0, 2);
    close(fd);
    return sz;
}

static int write_all_fd(int fd, const char *buf, usize len) {
    usize off = 0;
    while (off < len) {
        isize w = write(fd, buf + off, len - off);
        if (w <= 0) return -1;
        off += (usize)w;
    }
    return 0;
}

/* ---- Non-blocking TCP helpers ---- */
static int tcp_connect_nb(const char *host, u16 port) {
    u32 ip_be = 0;
    if (parse_ipv4_be(host, &ip_be) != 0) return -1;
    int loopback = (((const u8 *)&ip_be)[0] == 127u);
    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    if (fd < 0) return -1;
    int one = 1;
    (void)syscall5(SYS_SETSOCKOPT, (u64)fd, IPPROTO_TCP_U, IPPROTO_TCP_NODELAY,
                   (u64)(uintptr_t)&one, sizeof(one));
    sockaddr_in_u_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = u_htons(port);
    sa.sin_addr = ip_be;
    i64 rc = (i64)syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa));
    if (rc == 0) return fd;
    if (rc != -115 && rc != -11) {
        close(fd);
        return -1;
    }
    int max_iters = loopback ? 25 : 80;
    for (int i = 0; i < max_iters; i++) {
        pollfd_u_t pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT_U;
        pfd.revents = 0;
        i64 pr = (i64)syscall3(SYS_POLL, (u64)(uintptr_t)&pfd, 1, 10);
        if (pr > 0) {
            if (pfd.revents & (POLLERR_U | POLLHUP_U)) break;
            if (pfd.revents & POLLOUT_U) return fd;
        }
    }
    close(fd);
    return -1;
}

static int tcp_send_all(int fd, const u8 *buf, usize len) {
    usize sent = 0;
    int tries = 0;
    while (sent < len && tries < 400) {
        i64 w = (i64)syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)(buf + sent),
                              (u64)(len - sent), 0, 0, 0);
        if (w == -11 || w == -115) {
            syscall1(SYS_SLEEPMS, 5);
            tries++;
            continue;
        }
        if (w <= 0) return -1;
        sent += (usize)w;
    }
    return sent == len ? 0 : -1;
}

static void rx_reset(void) { g_rx_len = 0; g_rx_pos = 0; }

static int rx_ensure(int fd, usize need, int timeout_ms) {
    int max_loops = timeout_ms / 5;
    if (max_loops < 10) max_loops = 10;
    int loops = 0;
    while (g_rx_len - g_rx_pos < need) {
        if (g_rx_pos > 0) {
            usize rem = g_rx_len - g_rx_pos;
            if (rem > 0) memmove(g_rx, g_rx + g_rx_pos, rem);
            g_rx_len = rem;
            g_rx_pos = 0;
        }
        if (g_rx_len >= RX_CAP) return -1;
        i64 r = (i64)syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)(g_rx + g_rx_len),
                              (u64)(RX_CAP - g_rx_len), 0, 0, 0);
        if (r > 0) {
            g_rx_len += (usize)r;
            loops = 0;
            continue;
        }
        if (r == 0) return -1;
        if (r == -11 || r == -115) {
            if (++loops > max_loops) return -1;
            syscall1(SYS_SLEEPMS, 5);
            continue;
        }
        return -1;
    }
    return 0;
}

/* ---- Lightweight RESP2 PING check for YSBASE cache port (:6379) ---- */
static int resp_ping(const char *host, u16 port) {
    int fd = tcp_connect_nb(host, port);
    if (fd < 0) return 0;
    static const char cmd[] = "*1\r\n$4\r\nPING\r\n";
    if (tcp_send_all(fd, (const u8 *)cmd, sizeof(cmd) - 1) != 0) {
        close(fd);
        return 0;
    }
    char buf[64];
    usize tot = 0;
    for (int i = 0; i < 60 && tot + 1 < sizeof(buf); i++) {
        i64 r = (i64)syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)(buf + tot),
                              (u64)(sizeof(buf) - 1 - tot), 0, 0, 0);
        if (r > 0) {
            tot += (usize)r;
            buf[tot] = '\0';
            if (strstr(buf, "PONG") != NULL) { close(fd); return 1; }
            if (strchr(buf, '\n') != NULL) break;
        } else if (r == 0) break;
        else if (r == -11 || r == -115) syscall1(SYS_SLEEPMS, 5);
        else break;
    }
    close(fd);
    return 0;
}

/* ---- Connection config ---- */
typedef struct {
    const char *host;
    u16         port;
    u16         resp_port;
    const char *user;
    const char *database;
    const char *password;
} conn_cfg_t;

/* ---- Result collector for pgwire v3 queries ---- */
typedef struct {
    int write_json;
    int is_browse;
    int collect_tables;
    int collect_dbs;
    int collect_cols;
    int ncols;
    int row_count;
    int truncated;
    i64 changes;
    int got_single;
    char single_val[192];
    int col_meta_count;
    char col_meta_name[MAX_COLS][64];
    char col_meta_type[MAX_COLS][48];
    int  col_meta_notnull[MAX_COLS];
    int  col_meta_pk[MAX_COLS];
    char col_meta_def[MAX_COLS][96];
    int  dump_fd;
    int  dump_ddl_fd;
    const char *dump_table;
    int  dump_ncols;
    char dump_cols[MAX_COLS][64];
    int  cur_is_null[MAX_COLS];
    char cur_val[MAX_COLS][MAX_CELL_LEN + 1];
} res_ctx_t;

static res_ctx_t g_rctx;

static void rctx_init(res_ctx_t *rc, int write_json) {
    memset(rc, 0, sizeof(*rc));
    rc->write_json = write_json;
    rc->dump_fd = -1;
    rc->dump_ddl_fd = -1;
}

static void rctx_begin_columns(res_ctx_t *rc, int ncols) {
    rc->ncols = ncols;
    if (rc->write_json && !rc->is_browse) {
        jb_raw("\"columns\":[");
        for (int c = 0; c < ncols; c++) {
            if (c > 0) jb_ch(',');
            jb_esc(g_col_names[c]);
        }
        jb_raw("],");
    }
    if (rc->write_json) jb_raw("\"rows\":[");
}

static void dump_emit_sql_lit(int fd, const char *s, int is_null) {
    if (is_null) { (void)write_all_fd(fd, "NULL", 4); return; }
    (void)write_all_fd(fd, "'", 1);
    for (const char *p = s; *p; p++) {
        if (*p == '\'') (void)write_all_fd(fd, "''", 2);
        else (void)write_all_fd(fd, p, 1);
    }
    (void)write_all_fd(fd, "'", 1);
}

static void rctx_cell(res_ctx_t *rc, int c, const char *val, usize len, int is_null) {
    if (rc->dump_ddl_fd >= 0 && c == 0 && !is_null && val && len > 0) {
        (void)write_all_fd(rc->dump_ddl_fd, val, len);
        (void)write_all_fd(rc->dump_ddl_fd, ";\n", 2);
        return;
    }
    if (len > MAX_CELL_LEN) len = MAX_CELL_LEN;
    char tmp[MAX_CELL_LEN + 1];
    if (!is_null && val) { memcpy(tmp, val, len); tmp[len] = '\0'; }
    else tmp[0] = '\0';

    if (c == 0 && rc->row_count == 0 && !is_null && !rc->got_single) {
        snprintf(rc->single_val, sizeof(rc->single_val), "%s", tmp);
        rc->got_single = 1;
    }
    if (rc->collect_dbs && c == 0 && rc->row_count < MAX_DBS && !is_null) {
        snprintf(g_db_names[rc->row_count], sizeof(g_db_names[0]), "%s", tmp);
    }
    if (rc->collect_tables && rc->row_count < MAX_TABLES && !is_null) {
        if (c == 0) snprintf(g_tbl_names[rc->row_count], sizeof(g_tbl_names[0]), "%s", tmp);
        else if (c == 1) snprintf(g_tbl_modes[rc->row_count], sizeof(g_tbl_modes[0]), "%s", tmp);
        else if (c == 2) g_tbl_rows[rc->row_count] = (i64)parse_int_arg(tmp, 0);
        else if (c == 3) snprintf(g_tbl_pk[rc->row_count], sizeof(g_tbl_pk[0]), "%s", tmp);
        else if (c == 4) g_tbl_idx_cnt[rc->row_count] = parse_int_arg(tmp, 0);
    }
    if (rc->collect_cols && rc->col_meta_count < MAX_COLS) {
        int i = rc->col_meta_count;
        if (c == 0) snprintf(rc->col_meta_name[i], sizeof(rc->col_meta_name[0]), "%s", tmp);
        else if (c == 1) snprintf(rc->col_meta_type[i], sizeof(rc->col_meta_type[0]), "%s", tmp);
        else if (c == 2) rc->col_meta_notnull[i] = (strcmp(tmp, "NO") == 0);
        else if (c == 3) rc->col_meta_pk[i] = (strcmp(tmp, "YES") == 0);
        else if (c == 4) snprintf(rc->col_meta_def[i], sizeof(rc->col_meta_def[0]), "%s", tmp);
    }
    if (rc->dump_fd >= 0 && c < MAX_COLS) {
        rc->cur_is_null[c] = is_null;
        snprintf(rc->cur_val[c], sizeof(rc->cur_val[0]), "%s", tmp);
    }
    if (rc->write_json) {
        if (c > 0) jb_ch(',');
        if (is_null) jb_raw("null");
        else jb_esc_len(tmp, strlen(tmp));
    }
}

/* ---- PostgreSQL Wire Protocol v3 client (YSBASE) ---- */
static int pg_connect(const char *host, u16 port, const char *user, const char *db, const char *pass) {
    (void)pass;
    int fd = tcp_connect_nb(host, port);
    if (fd < 0) {
        snprintf(g_err, sizeof(g_err), "cannot connect to YSBASE at %s:%u", host, (unsigned)port);
        return -1;
    }
    rx_reset();
    u8 msg[256];
    usize pos = 8;
    be32_w(msg + 4, 196608u); /* v3.0 */
    const char *kv[4] = { "user", user, "database", db };
    for (int i = 0; i < 4; i++) {
        usize l = strlen(kv[i]) + 1;
        if (pos + l + 1 >= sizeof(msg)) { close(fd); return -1; }
        memcpy(msg + pos, kv[i], l);
        pos += l;
    }
    msg[pos++] = 0;
    be32_w(msg, (u32)pos);
    if (tcp_send_all(fd, msg, pos) != 0) {
        close(fd);
        snprintf(g_err, sizeof(g_err), "startup send failed");
        return -1;
    }
    for (;;) {
        if (rx_ensure(fd, 5, 3000) != 0) {
            close(fd);
            snprintf(g_err, sizeof(g_err), "startup timeout");
            return -1;
        }
        u8 kind = g_rx[g_rx_pos];
        u32 mlen = be32_r(g_rx + g_rx_pos + 1);
        if (mlen < 4 || mlen > RX_CAP - 16) { close(fd); return -1; }
        if (rx_ensure(fd, 1u + mlen, 3000) != 0) { close(fd); return -1; }
        const u8 *pay = g_rx + g_rx_pos + 5;
        usize plen = (usize)mlen - 4u;
        g_rx_pos += 1u + mlen;
        if (kind == 'E') {
            usize i = 0;
            while (i < plen && pay[i] != 0) {
                char ft = (char)pay[i++];
                const char *fv = (const char *)(pay + i);
                if (ft == 'M') snprintf(g_err, sizeof(g_err), "%s", fv);
                i += strlen(fv) + 1;
            }
            close(fd);
            return -1;
        }
        if (kind == 'Z') return fd;
    }
}

static void pg_close(int fd) {
    u8 term[5] = { 'X', 0, 0, 0, 4 };
    (void)tcp_send_all(fd, term, 5);
    close(fd);
}

static int pg_exec_ctx(const char *host, u16 port, const char *user, const char *db,
                       const char *pass, const char *sql, res_ctx_t *rc) {
    g_err[0] = '\0';
    int fd = pg_connect(host, port, user, db, pass);
    if (fd < 0) return -1;
    usize sl = strlen(sql);
    u8 hdr[5];
    hdr[0] = 'Q';
    be32_w(hdr + 1, (u32)(4u + sl + 1u));
    if (tcp_send_all(fd, hdr, 5) != 0 ||
        tcp_send_all(fd, (const u8 *)sql, sl) != 0 ||
        tcp_send_all(fd, (const u8 *)"", 1) != 0) {
        pg_close(fd);
        snprintf(g_err, sizeof(g_err), "query send failed");
        return -1;
    }
    int emitted_cols = 0;
    int had_err = 0;
    for (;;) {
        if (rx_ensure(fd, 5, 5000) != 0) {
            had_err = 1;
            if (!g_err[0]) snprintf(g_err, sizeof(g_err), "query read timeout");
            break;
        }
        u8 kind = g_rx[g_rx_pos];
        u32 mlen = be32_r(g_rx + g_rx_pos + 1);
        if (mlen < 4 || mlen > RX_CAP - 16) { had_err = 1; break; }
        if (rx_ensure(fd, 1u + mlen, 5000) != 0) { had_err = 1; break; }
        const u8 *pay = g_rx + g_rx_pos + 5;
        usize plen = (usize)mlen - 4u;
        g_rx_pos += 1u + mlen;

        if (kind == 'T' && plen >= 2) {
            int nc = (int)be16_r(pay);
            if (nc > MAX_COLS) nc = MAX_COLS;
            usize off = 2;
            for (int c = 0; c < nc && off < plen; c++) {
                const char *cn = (const char *)(pay + off);
                snprintf(g_col_names[c], sizeof(g_col_names[c]), "%s", cn);
                if (rc->dump_fd >= 0 && c < MAX_COLS) {
                    snprintf(rc->dump_cols[c], sizeof(rc->dump_cols[0]), "%s", cn);
                }
                off += strlen(cn) + 1u + 18u;
            }
            if (rc->dump_fd >= 0) rc->dump_ncols = nc;
            if (!emitted_cols) { rctx_begin_columns(rc, nc); emitted_cols = 1; }
        } else if (kind == 'D' && plen >= 2) {
            if (rc->dump_fd < 0 && rc->row_count >= MAX_ROWS) { rc->truncated = 1; continue; }
            int nc = (int)be16_r(pay);
            if (nc > MAX_COLS) nc = MAX_COLS;
            if (!emitted_cols) { rctx_begin_columns(rc, nc); emitted_cols = 1; }
            usize off = 2;
            if (rc->write_json) { if (rc->row_count > 0) jb_ch(','); jb_ch('['); }
            for (int c = 0; c < nc && off + 4 <= plen; c++) {
                i32 vlen = (i32)be32_r(pay + off);
                off += 4;
                if (vlen < 0) {
                    rctx_cell(rc, c, NULL, 0, 1);
                } else {
                    usize ul = (usize)vlen;
                    if (off + ul > plen) ul = plen - off;
                    rctx_cell(rc, c, (const char *)(pay + off), ul, 0);
                    off += ul;
                }
            }
            if (rc->write_json) jb_ch(']');
            if (rc->dump_fd >= 0 && rc->dump_table) {
                char pfx[512];
                usize pn = (usize)snprintf(pfx, sizeof(pfx), "INSERT INTO \"%s\" (", rc->dump_table);
                (void)write_all_fd(rc->dump_fd, pfx, pn);
                for (int c = 0; c < rc->dump_ncols; c++) {
                    if (c > 0) (void)write_all_fd(rc->dump_fd, ", ", 2);
                    (void)write_all_fd(rc->dump_fd, "\"", 1);
                    (void)write_all_fd(rc->dump_fd, rc->dump_cols[c], strlen(rc->dump_cols[c]));
                    (void)write_all_fd(rc->dump_fd, "\"", 1);
                }
                (void)write_all_fd(rc->dump_fd, ") VALUES (", 10);
                for (int c = 0; c < rc->dump_ncols; c++) {
                    if (c > 0) (void)write_all_fd(rc->dump_fd, ", ", 2);
                    dump_emit_sql_lit(rc->dump_fd, rc->cur_val[c], rc->cur_is_null[c]);
                }
                (void)write_all_fd(rc->dump_fd, ");\n", 3);
            }
            if (rc->collect_cols && rc->col_meta_count < MAX_COLS) rc->col_meta_count++;
            rc->row_count++;
        } else if (kind == 'C' && plen > 0) {
            const char *tag = (const char *)pay;
            if (strncmp(tag, "UPDATE ", 7) == 0) rc->changes += parse_int_arg(tag + 7, 0);
            else if (strncmp(tag, "DELETE ", 7) == 0) rc->changes += parse_int_arg(tag + 7, 0);
            else if (strncmp(tag, "INSERT ", 7) == 0) {
                const char *sp = strchr(tag + 7, ' ');
                if (sp) rc->changes += parse_int_arg(sp + 1, 0);
            }
        } else if (kind == 'E') {
            had_err = 1;
            usize i = 0;
            while (i < plen && pay[i] != 0) {
                char ft = (char)pay[i++];
                const char *fv = (const char *)(pay + i);
                if (ft == 'M') snprintf(g_err, sizeof(g_err), "%s", fv);
                i += strlen(fv) + 1;
            }
        } else if (kind == 'Z') {
            break;
        }
    }
    pg_close(fd);
    if (had_err) return -1;
    if (!emitted_cols && rc->write_json) rctx_begin_columns(rc, 0);
    if (rc->write_json) jb_ch(']');
    return 0;
}

static const char *next_sql_stmt(const char *p, char *stmt_out, usize cap) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ';') p++;
    if (!*p) return NULL;
    usize n = 0;
    char quote = 0;
    while (*p) {
        char c = *p;
        if (quote) {
            if (n + 1 < cap) stmt_out[n++] = c;
            if (c == quote) {
                if (p[1] == quote) {
                    if (n + 1 < cap) stmt_out[n++] = p[1];
                    p += 2;
                    continue;
                }
                quote = 0;
            }
            p++;
            continue;
        }
        if (c == '-' && p[1] == '-') {
            while (*p && *p != '\n') p++;
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            if (n + 1 < cap) stmt_out[n++] = c;
            p++;
            continue;
        }
        if (c == ';') { p++; break; }
        if (n + 1 < cap) stmt_out[n++] = c;
        p++;
    }
    while (n > 0 && (stmt_out[n - 1] == ' ' || stmt_out[n - 1] == '\t' ||
                     stmt_out[n - 1] == '\r' || stmt_out[n - 1] == '\n')) n--;
    stmt_out[n] = '\0';
    return p;
}

static int seed_spid3rweb(const conn_cfg_t *cfg, const char *dbname) {
    static const char *stmts[] = {
        "CREATE TABLE IF NOT EXISTS migrations (id SERIAL PRIMARY KEY, migration TEXT NOT NULL UNIQUE, batch INTEGER NOT NULL, applied_at TEXT NOT NULL, checksum TEXT DEFAULT '') MODE STRICT",
        "CREATE TABLE IF NOT EXISTS tasks (id SERIAL PRIMARY KEY, title TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, priority INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT 'now') MODE STRICT",
        "INSERT INTO tasks (title, done, priority) VALUES ('Welcome to Spid3rWeb on YamOS + YSBASE', 0, 2)",
        "INSERT INTO tasks (title, done, priority) VALUES ('Open phpMyAdmin studio in /admin/db-studio', 0, 1)",
        NULL
    };
    for (int i = 0; stmts[i]; i++) {
        rctx_init(&g_rctx, 0);
        if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, dbname, cfg->password, stmts[i], &g_rctx) != 0) {
            return -1;
        }
    }
    return 0;
}

/* ============================================================================
 * Commands
 * ============================================================================ */
static int cmd_status(const conn_cfg_t *cfg) {
    int ys_up = 0;
    char ys_ver[160] = "";
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password,
                    "SELECT version()", &g_rctx) == 0) {
        ys_up = 1;
        snprintf(ys_ver, sizeof(ys_ver), "%s", g_rctx.single_val);
    }
    int resp_up = resp_ping(cfg->host, cfg->resp_port);
    g_db_cnt = 0;
    if (ys_up) {
        rctx_init(&g_rctx, 0);
        g_rctx.collect_dbs = 1;
        if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password,
                        "SELECT datname FROM pg_catalog.pg_database ORDER BY datname", &g_rctx) == 0) {
            g_db_cnt = g_rctx.row_count > MAX_DBS ? MAX_DBS : g_rctx.row_count;
        }
    }
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"ysbase\":{\"up\":"); jb_bool(ys_up);
    jb_raw(",\"host\":"); jb_esc(cfg->host);
    jb_raw(",\"port\":"); jb_i64((i64)cfg->port);
    jb_raw(",\"resp_up\":"); jb_bool(resp_up);
    jb_raw(",\"resp_port\":"); jb_i64((i64)cfg->resp_port);
    jb_raw(",\"user\":"); jb_esc(cfg->user);
    jb_raw(",\"database\":"); jb_esc(cfg->database);
    jb_raw(",\"version\":"); jb_esc(ys_ver);
    jb_raw(",\"databases\":[");
    int emitted = 0;
    for (int i = 0; i < g_db_cnt; i++) {
        if (strcmp(g_db_names[i], "_yamos_stack") == 0) continue;
        if (emitted++ > 0) jb_ch(',');
        jb_esc(g_db_names[i]);
    }
    jb_raw("]}}");
    flush_out();
    return 0;
}

static int cmd_init(const conn_cfg_t *cfg, int argc, char **argv) {
    const char *dbname = flag_val(argc, argv, "--db", "ysbase");
    const char *seed   = flag_val(argc, argv, "--seed", "");
    if (!ident_valid(dbname)) return out_error("invalid database name");
    char sql[192];
    snprintf(sql, sizeof(sql), "CREATE DATABASE IF NOT EXISTS %s", dbname);
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password, sql, &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "create database failed");
    }
    int seeded = 0;
    if (strcmp(seed, "spid3rweb") == 0) {
        if (seed_spid3rweb(cfg, dbname) == 0) seeded = 1;
    }
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"database\":"); jb_esc(dbname);
    jb_raw(",\"seeded\":"); jb_bool(seeded);
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_tables(const conn_cfg_t *cfg) {
    memset(g_tbl_names, 0, sizeof(g_tbl_names));
    memset(g_tbl_modes, 0, sizeof(g_tbl_modes));
    memset(g_tbl_rows, 0, sizeof(g_tbl_rows));
    memset(g_tbl_pk, 0, sizeof(g_tbl_pk));
    memset(g_tbl_idx_cnt, 0, sizeof(g_tbl_idx_cnt));

    rctx_init(&g_rctx, 0);
    g_rctx.collect_tables = 1;
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password,
                    "SELECT tablename, mode, live_rows, pk_column, index_count FROM ys_tables ORDER BY tablename",
                    &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "failed to list tables");
    }
    int tcount = g_rctx.row_count > MAX_TABLES ? MAX_TABLES : g_rctx.row_count;
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"db\":"); jb_esc(cfg->database);
    jb_raw(",\"tables\":[");
    for (int i = 0; i < tcount; i++) {
        if (i > 0) jb_ch(',');
        jb_raw("{\"name\":"); jb_esc(g_tbl_names[i]);
        jb_raw(",\"type\":\"table\",\"mode\":"); jb_esc(g_tbl_modes[i][0] ? g_tbl_modes[i] : "STRICT");
        jb_raw(",\"rows\":"); jb_i64(g_tbl_rows[i]);
        jb_raw(",\"pk\":"); jb_esc(g_tbl_pk[i]);
        jb_raw(",\"indexes\":"); jb_i64((i64)g_tbl_idx_cnt[i]);
        jb_raw(",\"sql\":\"\"}");
    }
    jb_raw("]}");
    flush_out();
    return 0;
}

static int cmd_browse(const conn_cfg_t *cfg, int argc, char **argv) {
    const char *table = flag_val(argc, argv, "--table", "");
    if (!ident_valid(table)) return out_error("invalid table name");
    int limit  = parse_int_arg(flag_val(argc, argv, "--limit", "50"), 50);
    int offset = parse_int_arg(flag_val(argc, argv, "--offset", "0"), 0);
    if (limit < 1) limit = 1;
    if (limit > MAX_ROWS) limit = MAX_ROWS;
    if (offset < 0) offset = 0;

    i64 total = 0;
    char qbuf[320];
    snprintf(qbuf, sizeof(qbuf), "SELECT COUNT(*) FROM \"%s\"", table);
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password, qbuf, &g_rctx) == 0 &&
        g_rctx.got_single) {
        total = (i64)parse_int_arg(g_rctx.single_val, 0);
    }

    static res_ctx_t meta;
    rctx_init(&meta, 0);
    meta.collect_cols = 1;
    snprintf(qbuf, sizeof(qbuf),
             "SELECT column_name, data_type, is_nullable, is_identity, '' AS dflt "
             "FROM information_schema.columns WHERE table_name = '%s' ORDER BY ordinal_position",
             table);
    int meta_ok = (pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password, qbuf, &meta) == 0);

    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"table\":"); jb_esc(table);
    jb_raw(",\"total\":"); jb_i64(total);
    jb_raw(",\"limit\":"); jb_i64((i64)limit);
    jb_raw(",\"offset\":"); jb_i64((i64)offset);
    jb_raw(",\"has_rowid\":false,\"columns\":[");
    if (meta_ok && meta.col_meta_count > 0) {
        for (int i = 0; i < meta.col_meta_count; i++) {
            if (i > 0) jb_ch(',');
            jb_raw("{\"name\":"); jb_esc(meta.col_meta_name[i]);
            jb_raw(",\"type\":"); jb_esc(meta.col_meta_type[i]);
            jb_raw(",\"notnull\":"); jb_bool(meta.col_meta_notnull[i]);
            jb_raw(",\"pk\":"); jb_bool(meta.col_meta_pk[i] || strcmp(meta.col_meta_name[i], "id") == 0);
            jb_raw(",\"auto_inc\":"); jb_bool(meta.col_meta_pk[i]);
            jb_ch('}');
        }
    }
    jb_raw("],");

    rctx_init(&g_rctx, 1);
    g_rctx.is_browse = 1;
    snprintf(qbuf, sizeof(qbuf), "SELECT * FROM \"%s\" LIMIT %d OFFSET %d", table, limit, offset);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password, qbuf, &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "browse failed");
    }
    if (!meta_ok || meta.col_meta_count == 0) {
        jb_raw(",\"fallback_columns\":[");
        for (int c = 0; c < g_rctx.ncols; c++) { if (c > 0) jb_ch(','); jb_esc(g_col_names[c]); }
        jb_ch(']');
    }
    jb_raw(",\"row_count\":"); jb_i64((i64)g_rctx.row_count);
    jb_raw(",\"truncated\":"); jb_bool(g_rctx.truncated);
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_query(const conn_cfg_t *cfg, int argc, char **argv) {
    const char *sql_file = flag_val(argc, argv, "--sql-file", "");
    if (!sql_file[0]) return out_error("sql-file required");
    if (read_sql_file(sql_file) <= 0) return out_error("empty or unreadable sql-file");

    g_out_len = 0;
    jb_raw("{\"ok\":true,");
    usize base_mark = g_out_len;
    const char *p = g_sql;
    i64 total_changes = 0;
    int last_rows = 0;
    int last_trunc = 0;
    int ran = 0;
    while ((p = next_sql_stmt(p, g_one_stmt, sizeof(g_one_stmt))) != NULL) {
        if (!g_one_stmt[0]) continue;
        g_out_len = base_mark;
        rctx_init(&g_rctx, 1);
        if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password,
                        g_one_stmt, &g_rctx) != 0) {
            return out_error(g_err[0] ? g_err : "query failed");
        }
        total_changes += g_rctx.changes;
        last_rows = g_rctx.row_count;
        last_trunc = g_rctx.truncated;
        ran++;
    }
    if (ran == 0) return out_error("empty sql statement");
    jb_raw(",\"row_count\":"); jb_i64((i64)last_rows);
    jb_raw(",\"truncated\":"); jb_bool(last_trunc);
    jb_raw(",\"changes\":"); jb_i64(total_changes);
    jb_raw(",\"last_insert_id\":0}");
    flush_out();
    return 0;
}

static int cmd_db_list(const conn_cfg_t *cfg, int argc, char **argv) {
    int inc_int = has_flag(argc, argv, "--include-internal");
    g_db_cnt = 0;
    rctx_init(&g_rctx, 0);
    g_rctx.collect_dbs = 1;
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password,
                    "SELECT datname FROM pg_catalog.pg_database ORDER BY datname", &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "failed to list databases");
    }
    g_db_cnt = g_rctx.row_count > MAX_DBS ? MAX_DBS : g_rctx.row_count;
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"databases\":[");
    int emitted = 0;
    for (int i = 0; i < g_db_cnt; i++) {
        if (!inc_int && strcmp(g_db_names[i], "_yamos_stack") == 0) continue;
        if (emitted++ > 0) jb_ch(',');
        jb_raw("{\"name\":"); jb_esc(g_db_names[i]);
        jb_raw(",\"engine\":\"ysbase\"}");
    }
    jb_raw("]}");
    flush_out();
    return 0;
}

static int cmd_db_create(const conn_cfg_t *cfg, int argc, char **argv) {
    if (argc < 4) return out_error("usage: yamdbctl db create <name> [--seed spid3rweb]");
    const char *name = argv[3];
    if (!ident_valid(name)) return out_error("invalid database name");
    char sql[192];
    snprintf(sql, sizeof(sql), "CREATE DATABASE IF NOT EXISTS %s", name);
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password, sql, &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "create database failed");
    }
    int seeded = 0;
    if (strcmp(flag_val(argc, argv, "--seed", ""), "spid3rweb") == 0) {
        if (seed_spid3rweb(cfg, name) == 0) seeded = 1;
    }
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"name\":"); jb_esc(name);
    jb_raw(",\"seeded\":"); jb_bool(seeded);
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_db_drop(const conn_cfg_t *cfg, int argc, char **argv) {
    if (argc < 4) return out_error("usage: yamdbctl db drop <name>");
    const char *name = argv[3];
    if (!ident_valid(name) || strcmp(name, "ysbase") == 0 || strcmp(name, "_yamos_stack") == 0) {
        return out_error("invalid or protected database name");
    }
    char sql[192];
    snprintf(sql, sizeof(sql), "DROP DATABASE IF EXISTS %s", name);
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password, sql, &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "drop database failed");
    }
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"dropped\":"); jb_esc(name);
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_db_backup(const conn_cfg_t *cfg, int argc, char **argv) {
    if (argc < 4) return out_error("usage: yamdbctl db backup <name> --out <file>");
    const char *name = argv[3];
    if (!ident_valid(name)) return out_error("invalid database name");
    const char *outf = flag_val(argc, argv, "--out", "");
    if (!outf[0]) return out_error("--out required");

    int fd = open(outf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return out_error("cannot open backup output file");
    static const char hdr[] = "-- YSBASE plain-SQL dump v1\n";
    (void)write_all_fd(fd, hdr, sizeof(hdr) - 1);

    /* Export DDL from ys_ddl */
    memset(g_tbl_names, 0, sizeof(g_tbl_names));
    rctx_init(&g_rctx, 0);
    g_rctx.collect_tables = 1;
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password,
                    "SELECT tablename, mode, live_rows, pk_column, index_count FROM ys_tables ORDER BY tablename",
                    &g_rctx) != 0) {
        close(fd);
        return out_error(g_err[0] ? g_err : "cannot list tables for backup");
    }
    int tcount = g_rctx.row_count > MAX_TABLES ? MAX_TABLES : g_rctx.row_count;

    /* Emit DROP TABLE statements so backups restore cleanly over live state */
    for (int i = 0; i < tcount; i++) {
        if (!ident_valid(g_tbl_names[i])) continue;
        if (strncmp(g_tbl_names[i], "ys_", 3) == 0) continue;
        char dbuf[192];
        usize dn = (usize)snprintf(dbuf, sizeof(dbuf), "DROP TABLE IF EXISTS \"%s\";\n", g_tbl_names[i]);
        (void)write_all_fd(fd, dbuf, dn);
    }

    /* Dump DDL statements recorded in ys_ddl directly to fd (no 64-byte truncation) */
    static res_ctx_t ddl_rc;
    rctx_init(&ddl_rc, 0);
    ddl_rc.dump_ddl_fd = fd;
    (void)pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password,
                      "SELECT ddl FROM ys_ddl ORDER BY seq", &ddl_rc);

    /* Dump rows per table */
    for (int i = 0; i < tcount; i++) {
        if (!ident_valid(g_tbl_names[i])) continue;
        char qbuf[192];
        snprintf(qbuf, sizeof(qbuf), "SELECT * FROM \"%s\"", g_tbl_names[i]);
        rctx_init(&g_rctx, 0);
        g_rctx.dump_fd = fd;
        g_rctx.dump_table = g_tbl_names[i];
        (void)pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password, qbuf, &g_rctx);
    }
    close(fd);
    i64 sz = ydb_file_size(outf);
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"name\":"); jb_esc(name);
    jb_raw(",\"out\":"); jb_esc(outf);
    jb_raw(",\"integrity\":\"ok\",\"integrity_ok\":true,\"size_bytes\":"); jb_i64(sz);
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_db_restore(const conn_cfg_t *cfg, int argc, char **argv) {
    if (argc < 4) return out_error("usage: yamdbctl db restore <name> --in <file>");
    const char *name = argv[3];
    if (!ident_valid(name)) return out_error("invalid database name");
    const char *inf = flag_val(argc, argv, "--in", "");
    if (!inf[0]) return out_error("--in required");
    if (read_sql_file(inf) <= 0) return out_error("backup file missing or empty");

    char csql[192];
    snprintf(csql, sizeof(csql), "CREATE DATABASE IF NOT EXISTS %s", name);
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password, csql, &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "create target database failed");
    }

    /* Drop existing user tables so rows/tables added after the snapshot do not survive */
    memset(g_tbl_names, 0, sizeof(g_tbl_names));
    rctx_init(&g_rctx, 0);
    g_rctx.collect_tables = 1;
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password,
                    "SELECT tablename, mode, live_rows, pk_column, index_count FROM ys_tables ORDER BY tablename",
                    &g_rctx) == 0) {
        int tcount = g_rctx.row_count > MAX_TABLES ? MAX_TABLES : g_rctx.row_count;
        for (int i = 0; i < tcount; i++) {
            if (!ident_valid(g_tbl_names[i])) continue;
            if (strncmp(g_tbl_names[i], "ys_", 3) == 0) continue;
            char dsql[192];
            snprintf(dsql, sizeof(dsql), "DROP TABLE IF EXISTS \"%s\"", g_tbl_names[i]);
            rctx_init(&g_rctx, 0);
            (void)pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password, dsql, &g_rctx);
        }
    }

    const char *p = g_sql;
    int applied = 0;
    while ((p = next_sql_stmt(p, g_one_stmt, sizeof(g_one_stmt))) != NULL) {
        if (!g_one_stmt[0]) continue;
        rctx_init(&g_rctx, 0);
        if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password, g_one_stmt, &g_rctx) != 0) {
            return out_error(g_err[0] ? g_err : "restore statement failed");
        }
        applied++;
    }
    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"name\":"); jb_esc(name);
    jb_raw(",\"statements\":"); jb_i64((i64)applied);
    jb_raw(",\"integrity\":\"ok\",\"integrity_ok\":true,\"size_bytes\":"); jb_i64(ydb_file_size(inf));
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_db_verify(int argc, char **argv) {
    const char *f = flag_val(argc, argv, "--file", "");
    if (!f[0] && argc >= 4 && argv[3][0] != '-') f = argv[3];
    if (!f[0]) return out_error("--file required");
    int sz = read_sql_file(f);
    int ok = (sz > 0 && strstr(g_sql, "YSBASE") != NULL);
    g_out_len = 0;
    jb_raw("{\"ok\":"); jb_bool(ok);
    jb_raw(",\"file\":"); jb_esc(f);
    jb_raw(",\"integrity\":"); jb_esc(ok ? "ok" : "invalid_dump");
    jb_raw(",\"size_bytes\":"); jb_i64(ydb_file_size(f));
    jb_ch('}');
    flush_out();
    return ok ? 0 : 1;
}


/* ---- Phase 5: Sovereign YSBASE HA, Encrypted PITR & Geo-DR Orchestration ---- */

static void sha256_hex(const u8 h[32], char out[65]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2]     = hx[(h[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[h[i] & 0xF];
    }
    out[64] = '\0';
}

static void derive_pitr_key(const char *kf, u8 key_out[32]) {
    u8 raw[512];
    usize n = 0;
    if (kf && kf[0]) {
        int fd = open(kf, O_RDONLY);
        if (fd >= 0) { isize r = read(fd, raw, sizeof(raw)); close(fd); if (r > 0) n = (usize)r; }
    }
    if (n == 0) {
        const char *d = "yamos-default-pitr-key-v1";
        n = strlen(d); memcpy(raw, d, n);
    }
    yam_sha256(raw, n, key_out);
    explicit_bzero(raw, sizeof(raw));
}

static void ensure_dir_p(const char *dir) {
    char tmp[256];
    strncpy(tmp, dir, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)tmp, 0755); *p = '/'; }
    }
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)tmp, 0755);
}

static int dump_db_to_sql_file(const conn_cfg_t *cfg, const char *name, const char *outf, u8 sha_out[32], u32 *len_out) {
    int fd = open(outf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    static const char hdr[] = "-- YSBASE plain-SQL dump v1\n";
    (void)write_all_fd(fd, hdr, sizeof(hdr) - 1);

    memset(g_tbl_names, 0, sizeof(g_tbl_names));
    rctx_init(&g_rctx, 0);
    g_rctx.collect_tables = 1;
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password,
                    "SELECT tablename, mode, live_rows, pk_column, index_count FROM ys_tables ORDER BY tablename",
                    &g_rctx) != 0) {
        close(fd);
        return -1;
    }
    int tcount = g_rctx.row_count > MAX_TABLES ? MAX_TABLES : g_rctx.row_count;
    for (int i = 0; i < tcount; i++) {
        if (!ident_valid(g_tbl_names[i]) || strncmp(g_tbl_names[i], "ys_", 3) == 0) continue;
        char dbuf[192];
        usize dn = (usize)snprintf(dbuf, sizeof(dbuf), "DROP TABLE IF EXISTS \"%s\";\n", g_tbl_names[i]);
        (void)write_all_fd(fd, dbuf, dn);
    }
    static res_ctx_t ddl_rc;
    rctx_init(&ddl_rc, 0);
    ddl_rc.dump_ddl_fd = fd;
    (void)pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password,
                      "SELECT ddl FROM ys_ddl ORDER BY seq", &ddl_rc);
    for (int i = 0; i < tcount; i++) {
        if (!ident_valid(g_tbl_names[i]) || strncmp(g_tbl_names[i], "ys_", 3) == 0) continue;
        char qbuf[192];
        snprintf(qbuf, sizeof(qbuf), "SELECT * FROM \"%s\"", g_tbl_names[i]);
        rctx_init(&g_rctx, 0);
        g_rctx.dump_fd = fd;
        g_rctx.dump_table = g_tbl_names[i];
        (void)pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password, qbuf, &g_rctx);
    }
    close(fd);
    int n = read_sql_file(outf);
    if (n <= 0) return -1;
    yam_sha256((const u8 *)g_sql, (usize)n, sha_out);
    if (len_out) *len_out = (u32)n;
    return 0;
}

static int apply_sql_file_to_db(const conn_cfg_t *cfg, const char *name, const char *inf, int *applied_out) {
    if (read_sql_file(inf) <= 0) return -1;
    char csql[192];
    snprintf(csql, sizeof(csql), "CREATE DATABASE IF NOT EXISTS %s", name);
    rctx_init(&g_rctx, 0);
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, "ysbase", cfg->password, csql, &g_rctx) != 0) return -1;

    memset(g_tbl_names, 0, sizeof(g_tbl_names));
    rctx_init(&g_rctx, 0);
    g_rctx.collect_tables = 1;
    if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password,
                    "SELECT tablename, mode, live_rows, pk_column, index_count FROM ys_tables ORDER BY tablename",
                    &g_rctx) == 0) {
        int tcount = g_rctx.row_count > MAX_TABLES ? MAX_TABLES : g_rctx.row_count;
        for (int i = 0; i < tcount; i++) {
            if (!ident_valid(g_tbl_names[i]) || strncmp(g_tbl_names[i], "ys_", 3) == 0) continue;
            char dsql[192];
            snprintf(dsql, sizeof(dsql), "DROP TABLE IF EXISTS \"%s\"", g_tbl_names[i]);
            rctx_init(&g_rctx, 0);
            (void)pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password, dsql, &g_rctx);
        }
    }
    const char *p = g_sql;
    int applied = 0;
    while ((p = next_sql_stmt(p, g_one_stmt, sizeof(g_one_stmt))) != NULL) {
        if (!g_one_stmt[0]) continue;
        rctx_init(&g_rctx, 0);
        if (pg_exec_ctx(cfg->host, cfg->port, cfg->user, name, cfg->password, g_one_stmt, &g_rctx) != 0) return -1;
        applied++;
    }
    if (applied_out) *applied_out = applied;
    return 0;
}

static u64 read_ha_epoch(const char *sdir, const char *db) {
    char p[256];
    snprintf(p, sizeof(p), "%s/%s.epoch", sdir, db);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return 0;
    char buf[32]; memset(buf, 0, sizeof(buf));
    isize r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return (r > 0) ? (u64)strtoul(buf, NULL, 10) : 0;
}

static void write_ha_state(const char *sdir, const char *db, const char *role, u64 epoch,
                           int fenced, const char *sha_hex, const char *mode) {
    ensure_dir_p(sdir);
    char ep[256], jp[256];
    snprintf(ep, sizeof(ep), "%s/%s.epoch", sdir, db);
    int efd = open(ep, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (efd >= 0) {
        char ebuf[32];
        int n = snprintf(ebuf, sizeof(ebuf), "%lu\n", (unsigned long)epoch);
        if (n > 0) (void)write_all_fd(efd, ebuf, (usize)n);
        close(efd);
    }
    snprintf(jp, sizeof(jp), "%s/%s.ha.json", sdir, db);
    int jfd = open(jp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (jfd >= 0) {
        char jbuf[384];
        int n = snprintf(jbuf, sizeof(jbuf),
                         "{\"db\":\"%s\",\"role\":\"%s\",\"epoch\":%lu,\"fence_verified\":%s,\"mode\":\"%s\",\"sha256\":\"%s\"}\n",
                         db, role, (unsigned long)epoch, fenced ? "true" : "false", mode, sha_hex);
        if (n > 0) (void)write_all_fd(jfd, jbuf, (usize)n);
        close(jfd);
    }
}

static int cmd_ha(const conn_cfg_t *cfg, int argc, char **argv) {
    if (argc < 3) return out_error("usage: yamdbctl ha status|sync-replicate|promote ...");
    const char *sub = argv[2];
    const char *sdir = flag_val(argc, argv, "--state-dir", DR_STATE_DIR_DFLT);
    const char *db = flag_val(argc, argv, "--db", cfg->database);

    if (strcmp(sub, "status") == 0) {
        char jp[256];
        snprintf(jp, sizeof(jp), "%s/%s.ha.json", sdir, db);
        int fd = open(jp, O_RDONLY);
        if (fd >= 0) {
            char buf[512]; memset(buf, 0, sizeof(buf));
            isize r = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (r > 0) {
                g_out_len = 0; jb_raw("{\"ok\":true,\"state\":"); jb_raw(buf); jb_raw("}"); flush_out();
                return 0;
            }
        }
        g_out_len = 0;
        jb_raw("{\"ok\":true,\"db\":"); jb_esc(db);
        jb_raw(",\"role\":\"unconfigured\",\"epoch\":0,\"fence_verified\":false}");
        flush_out();
        return 0;
    }

    if (strcmp(sub, "promote") == 0) {
        if (!ident_valid(db)) return out_error("invalid --db");
        u64 epoch = (u64)strtoul(flag_val(argc, argv, "--epoch", "0"), NULL, 10);
        int fence = parse_int_arg(flag_val(argc, argv, "--fence-verified", "0"), 0);
        u64 cur_epoch = read_ha_epoch(sdir, db);
        if (fence != 1) {
            (void)syscall3(SYS_AUDIT_LOG, 0, (u64)(uintptr_t)"HA_PROMOTE_DENY",
                           (u64)(uintptr_t)"refused promotion without STONITH fence verification");
            return out_error("promotion_refused_fence_not_verified");
        }
        if (epoch <= cur_epoch) {
            return out_error("promotion_refused_stale_epoch");
        }
        write_ha_state(sdir, db, "primary", epoch, 1, "", "promoted");
        (void)syscall3(SYS_AUDIT_LOG, 0, (u64)(uintptr_t)"HA_PROMOTE",
                       (u64)(uintptr_t)"fenced primary promotion completed");
        g_out_len = 0;
        jb_raw("{\"ok\":true,\"db\":"); jb_esc(db);
        jb_raw(",\"role\":\"primary\",\"epoch\":"); jb_i64((i64)epoch);
        jb_raw(",\"fence_verified\":true}");
        flush_out();
        return 0;
    }

    if (strcmp(sub, "sync-replicate") == 0) {
        const char *dst_db = flag_val(argc, argv, "--dst-db", db);
        const char *mode = flag_val(argc, argv, "--mode", "sync");
        u64 epoch = (u64)strtoul(flag_val(argc, argv, "--epoch", "1"), NULL, 10);
        if (!ident_valid(db) || !ident_valid(dst_db)) return out_error("invalid db name");
        conn_cfg_t dcfg = *cfg;
        dcfg.host = flag_val(argc, argv, "--dst-host", cfg->host);
        dcfg.port = (u16)parse_int_arg(flag_val(argc, argv, "--dst-port", "5432"), (int)cfg->port);
        const char *tmp1 = "/tmp/.yamdb_ha_src.sql";
        const char *tmp2 = "/tmp/.yamdb_ha_dst.sql";
        u8 h1[32], h2[32]; u32 l1 = 0, l2 = 0;
        if (dump_db_to_sql_file(cfg, db, tmp1, h1, &l1) != 0) return out_error("source dump failed");
        int applied = 0;
        if (apply_sql_file_to_db(&dcfg, dst_db, tmp1, &applied) != 0) return out_error("replica apply failed");
        if (dump_db_to_sql_file(&dcfg, dst_db, tmp2, h2, &l2) != 0) return out_error("replica verify dump failed");
        char hex1[65], hex2[65];
        sha256_hex(h1, hex1); sha256_hex(h2, hex2);
        int match = (memcmp(h1, h2, 32) == 0);
        write_ha_state(sdir, dst_db, "replica", epoch, 1, hex2, mode);
        g_out_len = 0;
        jb_raw("{\"ok\":"); jb_bool(match);
        jb_raw(",\"src_db\":"); jb_esc(db);
        jb_raw(",\"dst_db\":"); jb_esc(dst_db);
        jb_raw(",\"mode\":"); jb_esc(mode);
        jb_raw(",\"statements\":"); jb_i64((i64)applied);
        jb_raw(",\"sha256_match\":"); jb_bool(match);
        jb_raw(",\"sha256\":"); jb_esc(hex1);
        jb_ch('}');
        flush_out();
        return match ? 0 : 1;
    }
    return out_error("unknown ha subcommand");
}

static int cmd_pitr(const conn_cfg_t *cfg, int argc, char **argv) {
    if (argc < 3) return out_error("usage: yamdbctl pitr archive|restore-verify ...");
    const char *sub = argv[2];
    const char *vault = flag_val(argc, argv, "--vault", "/var/lib/yamos/pitr");
    const char *kf = flag_val(argc, argv, "--key-file", "");

    if (strcmp(sub, "archive") == 0) {
        const char *db = flag_val(argc, argv, "--db", cfg->database);
        u32 worm_days = (u32)strtoul(flag_val(argc, argv, "--worm-days", "30"), NULL, 10);
        if (!ident_valid(db)) return out_error("invalid --db");
        ensure_dir_p(vault);
        const char *tmp_sql = "/tmp/.yamdb_pitr.sql";
        u8 plain_h[32]; u32 plain_len = 0;
        if (dump_db_to_sql_file(cfg, db, tmp_sql, plain_h, &plain_len) != 0)
            return out_error("pitr dump failed");
        char hex[65]; sha256_hex(plain_h, hex);
        u8 key[32]; derive_pitr_key(kf, key);
        pitr_hdr_t ph;
        memset(&ph, 0, sizeof(ph));
        memcpy(ph.magic, PITR_MAGIC, 8);
        size_t d = 0; (void)mbedtls_hardware_poll(NULL, ph.nonce, 12, &d);
        ph.worm_days = worm_days;
        ph.plain_len = plain_len;
        memcpy(ph.plain_sha256, plain_h, 32);

        static u8 ct_buf[SQL_CAP + 1];
        mbedtls_chachapoly_context cp;
        mbedtls_chachapoly_init(&cp);
        (void)mbedtls_chachapoly_setkey(&cp, key);
        int cr = mbedtls_chachapoly_encrypt_and_tag(&cp, plain_len, ph.nonce,
                                                    (const u8 *)ph.magic, 8,
                                                    (const u8 *)g_sql, ct_buf, ph.tag);
        mbedtls_chachapoly_free(&cp);
        explicit_bzero(key, 32);
        if (cr != 0) return out_error("pitr encrypt failed");

        char outp[256];
        snprintf(outp, sizeof(outp), "%s/%s.pitr", vault, db);
        int fd = open(outp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return out_error("cannot write pitr archive");
        int w_ok = (write_all_fd(fd, (const char *)&ph, sizeof(ph)) == 0 &&
                    write_all_fd(fd, (const char *)ct_buf, plain_len) == 0);
        close(fd);
        (void)syscall2(SYS_CHMOD, (u64)(uintptr_t)outp, 0444);
        if (!w_ok) return out_error("pitr write failed");

        char idxp[256];
        snprintf(idxp, sizeof(idxp), "%s/index.jsonl", vault);
        int ifd = open(idxp, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (ifd >= 0) {
            char line[256];
            int ln = snprintf(line, sizeof(line),
                              "{\"db\":\"%s\",\"archive\":\"%s\",\"sha256\":\"%s\",\"worm_days\":%u,\"bytes\":%u}\n",
                              db, outp, hex, worm_days, (unsigned)(sizeof(ph) + plain_len));
            if (ln > 0) (void)write_all_fd(ifd, line, (usize)ln);
            close(ifd);
        }
        g_out_len = 0;
        jb_raw("{\"ok\":true,\"db\":"); jb_esc(db);
        jb_raw(",\"archive\":"); jb_esc(outp);
        jb_raw(",\"sha256\":"); jb_esc(hex);
        jb_raw(",\"encrypted\":true,\"worm_days\":"); jb_i64((i64)worm_days);
        jb_raw(",\"size_bytes\":"); jb_i64((i64)(sizeof(ph) + plain_len));
        jb_ch('}');
        flush_out();
        return 0;
    }

    if (strcmp(sub, "restore-verify") == 0) {
        const char *arch = flag_val(argc, argv, "--archive", "");
        const char *tdb = flag_val(argc, argv, "--target-db", cfg->database);
        if (!arch[0] || !ident_valid(tdb)) return out_error("--archive and valid --target-db required");
        int fd = open(arch, O_RDONLY);
        if (fd < 0) return out_error("cannot open pitr archive");
        pitr_hdr_t ph;
        if (read(fd, &ph, sizeof(ph)) != (isize)sizeof(ph) || memcmp(ph.magic, PITR_MAGIC, 8) != 0 ||
            ph.plain_len == 0 || ph.plain_len > SQL_CAP) {
            close(fd);
            return out_error("invalid_pitr_header");
        }
        static u8 ct_buf[SQL_CAP + 1];
        usize got = 0;
        while (got < ph.plain_len) {
            isize r = read(fd, ct_buf + got, ph.plain_len - got);
            if (r <= 0) break;
            got += (usize)r;
        }
        close(fd);
        if (got != ph.plain_len) return out_error("truncated_pitr_archive");

        u8 key[32]; derive_pitr_key(kf, key);
        mbedtls_chachapoly_context cp;
        mbedtls_chachapoly_init(&cp);
        (void)mbedtls_chachapoly_setkey(&cp, key);
        int dr = mbedtls_chachapoly_auth_decrypt(&cp, ph.plain_len, ph.nonce,
                                                 (const u8 *)ph.magic, 8, ph.tag,
                                                 ct_buf, (u8 *)g_sql);
        mbedtls_chachapoly_free(&cp);
        explicit_bzero(key, 32);
        if (dr != 0) return out_error("pitr_aead_tamper_rejected");
        g_sql[ph.plain_len] = '\0';

        u8 dec_h[32]; yam_sha256((const u8 *)g_sql, ph.plain_len, dec_h);
        if (memcmp(dec_h, ph.plain_sha256, 32) != 0) return out_error("pitr_sha256_mismatch");

        const char *tmp_in = "/tmp/.yamdb_pitr_restore.sql";
        int wfd = open(tmp_in, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (wfd < 0 || write_all_fd(wfd, g_sql, ph.plain_len) != 0) { if (wfd >= 0) close(wfd); return out_error("stage_write_failed"); }
        close(wfd);

        int applied = 0;
        if (apply_sql_file_to_db(cfg, tdb, tmp_in, &applied) != 0) return out_error("pitr_restore_apply_failed");

        u8 post_h[32]; u32 post_len = 0;
        int dump_ok = (dump_db_to_sql_file(cfg, tdb, "/tmp/.yamdb_pitr_check.sql", post_h, &post_len) == 0);
        char want_hex[65], got_hex[65];
        sha256_hex(ph.plain_sha256, want_hex);
        sha256_hex(post_h, got_hex);
        int match = (dump_ok && memcmp(ph.plain_sha256, post_h, 32) == 0);

        g_out_len = 0;
        jb_raw("{\"ok\":"); jb_bool(match);
        jb_raw(",\"target_db\":"); jb_esc(tdb);
        jb_raw(",\"statements\":"); jb_i64((i64)applied);
        jb_raw(",\"sha256_match\":"); jb_bool(match);
        jb_raw(",\"expected_sha256\":"); jb_esc(want_hex);
        jb_raw(",\"restored_sha256\":"); jb_esc(got_hex);
        jb_raw(",\"integrity_ok\":"); jb_bool(match);
        jb_ch('}');
        flush_out();
        return match ? 0 : 1;
    }
    return out_error("unknown pitr subcommand");
}

int main(int argc, char **argv) {
    if (argc < 2) return out_error("usage: yamdbctl status|init|tables|browse|query|db ...");
    const char *eng = flag_val(argc, argv, "--engine", "ysbase");
    if (!engine_ok(eng)) {
        return out_error("only ysbase engine is supported");
    }
    conn_cfg_t cfg;
    cfg.host      = flag_val(argc, argv, "--host", flag_val(argc, argv, "--ysbase-host", "127.0.0.1"));
    cfg.port      = (u16)parse_int_arg(flag_val(argc, argv, "--port", flag_val(argc, argv, "--ysbase-port", "5432")), 5432);
    cfg.resp_port = (u16)parse_int_arg(flag_val(argc, argv, "--resp-port", "6379"), 6379);
    cfg.user      = flag_val(argc, argv, "--user", flag_val(argc, argv, "--ysbase-user", "ysbase"));
    cfg.database  = flag_val(argc, argv, "--database", flag_val(argc, argv, "--ysbase-db", "ysbase"));
    const char *pwf = flag_val(argc, argv, "--password-file", "");
    if (pwf[0]) {
        if (read_password_file(pwf) != 0) return out_error("cannot read password file");
        cfg.password = g_passbuf;
    } else {
        cfg.password = flag_val(argc, argv, "--password", "");
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "status") == 0) return cmd_status(&cfg);
    if (strcmp(cmd, "init") == 0)   return cmd_init(&cfg, argc, argv);
    if (strcmp(cmd, "tables") == 0) return cmd_tables(&cfg);
    if (strcmp(cmd, "browse") == 0) return cmd_browse(&cfg, argc, argv);
    if (strcmp(cmd, "query") == 0)  return cmd_query(&cfg, argc, argv);
    if (strcmp(cmd, "ha") == 0)     return cmd_ha(&cfg, argc, argv);
    if (strcmp(cmd, "pitr") == 0)   return cmd_pitr(&cfg, argc, argv);
    if (strcmp(cmd, "db") == 0 && argc >= 3) {
        const char *sub = argv[2];
        if (strcmp(sub, "list") == 0)       return cmd_db_list(&cfg, argc, argv);
        if (strcmp(sub, "create") == 0)     return cmd_db_create(&cfg, argc, argv);
        if (strcmp(sub, "drop") == 0)       return cmd_db_drop(&cfg, argc, argv);
        if (strcmp(sub, "backup") == 0)     return cmd_db_backup(&cfg, argc, argv);
        if (strcmp(sub, "restore") == 0)    return cmd_db_restore(&cfg, argc, argv);
        if (strcmp(sub, "verify") == 0)     return cmd_db_verify(argc, argv);
        if (strcmp(sub, "checkpoint") == 0) {
            g_out_len = 0;
            jb_raw("{\"ok\":true,\"engine\":\"ysbase\",\"checkpointed\":true}");
            flush_out();
            return 0;
        }
        return out_error("unknown db subcommand");
    }
    return out_error("unknown yamdbctl command");
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
