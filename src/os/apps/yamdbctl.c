/* ============================================================================
 * YamOS — Ring-3 Multi-Engine Database Control CLI (/bin/yamdbctl)
 *
 * Powers YamDB Studio (/admin/databases) while keeping Ring-0 httpd tiny,
 * pure-integer, and crash-isolated. Emits compact JSON to stdout.
 *
 * Supported engines:
 *   - sqlite  : Embedded SQLite 3.46.1 (WAL mode)
 *   - pg16    : Native PostgreSQL 16 daemon (pg16d, 127.0.0.1:5432, pgwire v3)
 *   - mysql   : Native MySQL 8.4 daemon (mysqld, 127.0.0.1:3306, v41)
 *   - ysbase  : Configurable YSBASE server profile (pgwire v3, default :5433)
 *
 * Commands:
 *   yamdbctl status [--ysbase-host H --ysbase-port P --ysbase-user U --ysbase-db D]
 *   yamdbctl init   --engine sqlite --db <path> [--seed spid3rweb]
 *   yamdbctl tables --engine <E> [--db <path>] [--host H --port P --user U --database D]
 *   yamdbctl browse --engine <E> --table <T> [--limit L --offset O] [...]
 *   yamdbctl query  --engine <E> --sql-file <path> [...]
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

#define AF_INET_U          2
#define SOCK_STREAM_U      1
#define SOCK_NONBLOCK_U    0x800
#define IPPROTO_TCP_U      6
#define SOL_SOCKET_U       1
#define SO_ERROR_U         4
#define IPPROTO_TCP_NODELAY 1

#define OUT_CAP            48000
#define SQL_CAP            12288
#define RX_CAP             65536
#define MAX_ROWS           200
#define MAX_COLS           48
#define MAX_CELL_LEN       512
#define MAX_TABLES         64
#define MAX_SQLITE_DBS     32

typedef struct __attribute__((packed)) {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} sockaddr_in_u_t;

/* ---- Static scratch buffers (avoid large stack allocations) ---- */
static char g_out[OUT_CAP];
static usize g_out_len = 0;

static char g_sql[SQL_CAP + 1];
static u8   g_rx[RX_CAP];
static usize g_rx_len = 0;
static usize g_rx_pos = 0;

static char g_col_names[MAX_COLS][64];
static char g_cell_buf[MAX_CELL_LEN + 1];
static char g_tbl_names[MAX_TABLES][64];
static char g_tbl_sql[MAX_TABLES][512];
static char g_db_paths[MAX_SQLITE_DBS][224];
static u64  g_db_sizes[MAX_SQLITE_DBS];
static int  g_db_count = 0;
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

static void jb_u64(u64 v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%lu", (unsigned long)v);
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
    if (n == 0 || n > 64) return 0;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 c == '_' || (i > 0 && c >= '0' && c <= '9');
        if (!ok) return 0;
    }
    return 1;
}

static int ends_with_ci(const char *s, const char *suf) {
    usize sl = strlen(s), xl = strlen(suf);
    if (sl < xl) return 0;
    const char *p = s + sl - xl;
    for (usize i = 0; i < xl; i++) {
        char a = p[i], b = suf[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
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

/* ---- Non-blocking TCP helpers with bounded timeouts ---- */
#define F_SETFL_U          4
#define POLLOUT_U          0x004
#define POLLERR_U          0x008
#define POLLHUP_U          0x010

typedef struct __attribute__((packed)) {
    int fd;
    short events;
    short revents;
} pollfd_u_t;

static int is_loopback_be(u32 ip_be) {
    return ((const u8 *)&ip_be)[0] == 127u;
}

static int tcp_connect_nb(const char *host, u16 port) {
    u32 ip_be = 0;
    if (parse_ipv4_be(host, &ip_be) != 0) return -1;
    int loopback = is_loopback_be(ip_be);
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
    if (rc != -115 /* EINPROGRESS */ && rc != -11 /* EAGAIN */) {
        close(fd);
        return -1;
    }
    /* tcp_poll_events returns POLLHUP immediately on RST (closed port)
     * and POLLOUT once ESTABLISHED. */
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
        if (g_rx_len >= RX_CAP) return -2; /* buffer full */
        i64 r = (i64)syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)(g_rx + g_rx_len),
                              (u64)(RX_CAP - g_rx_len), 0, 0, 0);
        if (r > 0) {
            g_rx_len += (usize)r;
            loops = 0;
            continue;
        }
        if (r == 0) return -1; /* EOF */
        if (r == -11 || r == -115) {
            if (++loops > max_loops) return -1;
            syscall1(SYS_SLEEPMS, 5);
            continue;
        }
        return -1;
    }
    return 0;
}

/* ============================================================================
 * Result callback model (shared across SQLite / PG16 / YSBASE / MySQL)
 * ============================================================================ */
typedef struct {
    int write_json;     /* 1 = stream query JSON directly into g_out */
    int is_browse;      /* 1 = format as browse rows array only */
    int ncols;
    int row_count;
    int truncated;
    i64 changes;
    i64 last_id;
    char single_val[256];
    int got_single;
    int tbl_idx;        /* for collecting table list */
    int collect_tables;
    int collect_cols;
    int col_meta_count;
    char col_meta_name[MAX_COLS][64];
    char col_meta_type[MAX_COLS][32];
    int  col_meta_notnull[MAX_COLS];
    int  col_meta_pk[MAX_COLS];
    int  row_started;
} res_ctx_t;

static res_ctx_t g_rctx;

static void rctx_init(res_ctx_t *rc, int write_json) {
    memset(rc, 0, sizeof(*rc));
    rc->write_json = write_json;
}

static void rctx_begin_columns(res_ctx_t *rc, int ncols) {
    if (ncols > MAX_COLS) ncols = MAX_COLS;
    rc->ncols = ncols;
    if (rc->write_json && !rc->is_browse) {
        jb_raw("\"columns\":[");
        for (int i = 0; i < ncols; i++) {
            if (i > 0) jb_ch(',');
            jb_esc(g_col_names[i]);
        }
        jb_raw("],\"rows\":[");
    } else if (rc->write_json && rc->is_browse) {
        jb_raw("\"rows\":[");
    }
}

static void rctx_add_cell(res_ctx_t *rc, int col, const char *txt, usize len, int is_null,
                          char *row_cells_opt) {
    (void)row_cells_opt;
    if (rc->collect_tables && col <= 2 && rc->tbl_idx >= 0 && rc->tbl_idx < MAX_TABLES) {
        if (!is_null && txt) {
            if (col == 0) {
                usize c = len < 63 ? len : 63;
                memcpy(g_tbl_names[rc->tbl_idx], txt, c);
                g_tbl_names[rc->tbl_idx][c] = '\0';
            } else if (col == 2) {
                usize c = len < 511 ? len : 511;
                memcpy(g_tbl_sql[rc->tbl_idx], txt, c);
                g_tbl_sql[rc->tbl_idx][c] = '\0';
            }
        }
    }
    if (rc->collect_cols && rc->col_meta_count < MAX_COLS) {
        int i = rc->col_meta_count;
        if (!is_null && txt) {
            if (col == 1) {
                usize c = len < 63 ? len : 63;
                memcpy(g_col_names[i], txt, c); g_col_names[i][c] = '\0';
                memcpy(rc->col_meta_name[i], txt, c); rc->col_meta_name[i][c] = '\0';
            } else if (col == 2) {
                usize c = len < 31 ? len : 31;
                memcpy(rc->col_meta_type[i], txt, c); rc->col_meta_type[i][c] = '\0';
            } else if (col == 3) {
                rc->col_meta_notnull[i] = (txt[0] != '0');
            } else if (col == 5) {
                rc->col_meta_pk[i] = (txt[0] != '0');
            }
        }
    }
    if (!rc->got_single && col == 0 && !is_null && txt) {
        usize c = len < sizeof(rc->single_val) - 1 ? len : sizeof(rc->single_val) - 1;
        memcpy(rc->single_val, txt, c);
        rc->single_val[c] = '\0';
        rc->got_single = 1;
    }
    if (rc->write_json && rc->row_count < MAX_ROWS) {
        if (col > 0) jb_ch(',');
        if (is_null) {
            jb_raw("null");
        } else {
            usize c = len < MAX_CELL_LEN ? len : MAX_CELL_LEN;
            jb_esc_len(txt ? txt : "", c);
        }
    }
}

/* ============================================================================
 * SQLite 3 Backend
 * ============================================================================ */
static int sqlite_exec_ctx(const char *db_path, const char *sql, res_ctx_t *rc) {
    sqlite3 *db = NULL;
    g_err[0] = '\0';
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        snprintf(g_err, sizeof(g_err), "%s", db ? sqlite3_errmsg(db) : "sqlite open failed");
        if (db) sqlite3_close(db);
        return -1;
    }
    (void)sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=2000;", NULL, NULL, NULL);

    const char *tail = sql;
    int last_ncols = 0;
    int emitted_cols = 0;
    usize cols_mark = g_out_len;
    i64 total_changes = 0;
    i64 last_id = 0;

    while (tail && *tail) {
        while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n' || *tail == ';') tail++;
        if (!*tail) break;
        sqlite3_stmt *stmt = NULL;
        const char *next = NULL;
        if (sqlite3_prepare_v2(db, tail, -1, &stmt, &next) != SQLITE_OK) {
            snprintf(g_err, sizeof(g_err), "%s", sqlite3_errmsg(db));
            sqlite3_close(db);
            return -1;
        }
        if (!stmt) { tail = next; continue; }
        int ncols = sqlite3_column_count(stmt);
        last_ncols = ncols;
        if (ncols > 0) {
            if (ncols > MAX_COLS) ncols = MAX_COLS;
            for (int c = 0; c < ncols; c++) {
                const char *cn = sqlite3_column_name(stmt, c);
                snprintf(g_col_names[c], sizeof(g_col_names[c]), "%s", cn ? cn : "col");
            }
            if (emitted_cols) {
                /* Multi-SELECT: reset output to cols_mark so JSON stays valid with last result set */
                g_out_len = cols_mark;
                rc->row_count = 0;
                rc->truncated = 0;
            }
            cols_mark = g_out_len;
            rctx_begin_columns(rc, ncols);
            emitted_cols = 1;
            int st;
            while ((st = sqlite3_step(stmt)) == SQLITE_ROW) {
                if (rc->row_count >= MAX_ROWS) {
                    rc->truncated = 1;
                    break;
                }
                if (rc->collect_tables) rc->tbl_idx = rc->row_count;
                if (rc->write_json) {
                    if (rc->row_count > 0) jb_ch(',');
                    jb_ch('[');
                }
                for (int c = 0; c < ncols; c++) {
                    if (sqlite3_column_type(stmt, c) == SQLITE_NULL) {
                        rctx_add_cell(rc, c, NULL, 0, 1, NULL);
                    } else {
                        const char *txt = (const char *)sqlite3_column_text(stmt, c);
                        int nbytes = sqlite3_column_bytes(stmt, c);
                        if (nbytes < 0) nbytes = 0;
                        rctx_add_cell(rc, c, txt ? txt : "", (usize)nbytes, 0, NULL);
                    }
                }
                if (rc->write_json) jb_ch(']');
                if (rc->collect_cols && rc->col_meta_count < MAX_COLS) rc->col_meta_count++;
                rc->row_count++;
            }
            if (st != SQLITE_DONE && st != SQLITE_ROW) {
                snprintf(g_err, sizeof(g_err), "%s", sqlite3_errmsg(db));
                sqlite3_finalize(stmt);
                sqlite3_close(db);
                return -1;
            }
        } else {
            int st = sqlite3_step(stmt);
            if (st != SQLITE_DONE) {
                snprintf(g_err, sizeof(g_err), "%s", sqlite3_errmsg(db));
                sqlite3_finalize(stmt);
                sqlite3_close(db);
                return -1;
            }
            total_changes += (i64)sqlite3_changes(db);
            last_id = (i64)sqlite3_last_insert_rowid(db);
        }
        sqlite3_finalize(stmt);
        tail = next;
    }

    if (last_ncols == 0 && !emitted_cols && rc->write_json) {
        rctx_begin_columns(rc, 0);
    }
    if (rc->write_json) jb_ch(']');
    rc->changes = total_changes;
    rc->last_id = last_id;
    sqlite3_close(db);
    return 0;
}

/* ============================================================================
 * PostgreSQL Wire Protocol v3 Client (pg16d & YSBASE)
 * ============================================================================ */
static int pg_connect(const char *host, u16 port, const char *user, const char *db, const char *pass) {
    int fd = tcp_connect_nb(host, port);
    if (fd < 0) { snprintf(g_err, sizeof(g_err), "connect %s:%u failed", host, (unsigned)port); return -1; }
    rx_reset();

    u8 msg[512];
    usize p = 8;
    const char *uk = "user";
    const char *dk = "database";
    usize l;
    l = strlen(uk) + 1; memcpy(msg + p, uk, l); p += l;
    l = strlen(user) + 1; memcpy(msg + p, user, l); p += l;
    l = strlen(dk) + 1; memcpy(msg + p, dk, l); p += l;
    l = strlen(db) + 1; memcpy(msg + p, db, l); p += l;
    msg[p++] = 0;
    be32_w(msg, (u32)p);
    be32_w(msg + 4, 196608u); /* v3.0 */
    if (tcp_send_all(fd, msg, p) != 0) {
        close(fd);
        snprintf(g_err, sizeof(g_err), "startup send failed");
        return -1;
    }

    for (;;) {
        if (rx_ensure(fd, 5, 2500) != 0) {
            close(fd);
            snprintf(g_err, sizeof(g_err), "startup read timeout");
            return -1;
        }
        u8 kind = g_rx[g_rx_pos];
        u32 mlen = be32_r(g_rx + g_rx_pos + 1);
        if (mlen < 4 || mlen > RX_CAP - 16) { close(fd); return -1; }
        if (rx_ensure(fd, 1u + mlen, 2500) != 0) { close(fd); return -1; }
        const u8 *pay = g_rx + g_rx_pos + 5;
        usize plen = (usize)mlen - 4u;
        g_rx_pos += 1u + mlen;

        if (kind == 'Z') return fd;
        if (kind == 'R' && plen >= 4) {
            u32 auth_code = be32_r(pay);
            if (auth_code == 0) continue;
            if (auth_code == 3 && pass && pass[0]) {
                u8 pwbuf[256];
                usize pwlen = strlen(pass) + 1;
                if (pwlen > 240) pwlen = 240;
                pwbuf[0] = 'p';
                be32_w(pwbuf + 1, (u32)(4 + pwlen));
                memcpy(pwbuf + 5, pass, pwlen);
                if (tcp_send_all(fd, pwbuf, 5 + pwlen) != 0) { close(fd); return -1; }
                continue;
            }
            snprintf(g_err, sizeof(g_err), "unsupported pg auth code %u", (unsigned)auth_code);
            close(fd);
            return -1;
        }
        if (kind == 'E') {
            usize i = 0;
            g_err[0] = '\0';
            while (i < plen && pay[i] != 0) {
                char ft = (char)pay[i++];
                const char *fv = (const char *)(pay + i);
                if (ft == 'M') snprintf(g_err, sizeof(g_err), "%s", fv);
                i += strlen(fv) + 1;
            }
            close(fd);
            return -1;
        }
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
        if (rx_ensure(fd, 5, 3000) != 0) {
            had_err = 1;
            if (!g_err[0]) snprintf(g_err, sizeof(g_err), "query read timeout");
            break;
        }
        u8 kind = g_rx[g_rx_pos];
        u32 mlen = be32_r(g_rx + g_rx_pos + 1);
        if (mlen < 4 || mlen > RX_CAP - 16) { had_err = 1; break; }
        if (rx_ensure(fd, 1u + mlen, 3000) != 0) { had_err = 1; break; }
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
                off += strlen(cn) + 1u + 18u;
            }
            if (!emitted_cols) {
                rctx_begin_columns(rc, nc);
                emitted_cols = 1;
            }
        } else if (kind == 'D' && plen >= 2) {
            if (rc->row_count >= MAX_ROWS) {
                rc->truncated = 1;
                continue;
            }
            if (!emitted_cols) {
                rctx_begin_columns(rc, (int)be16_r(pay));
                emitted_cols = 1;
            }
            int nc = (int)be16_r(pay);
            if (nc > MAX_COLS) nc = MAX_COLS;
            usize off = 2;
            if (rc->collect_tables) rc->tbl_idx = rc->row_count;
            if (rc->write_json) {
                if (rc->row_count > 0) jb_ch(',');
                jb_ch('[');
            }
            for (int c = 0; c < nc && off + 4 <= plen; c++) {
                i32 vlen = (i32)be32_r(pay + off);
                off += 4;
                if (vlen < 0) {
                    rctx_add_cell(rc, c, NULL, 0, 1, NULL);
                } else {
                    usize ul = (usize)vlen;
                    if (off + ul > plen) ul = plen - off;
                    rctx_add_cell(rc, c, (const char *)(pay + off), ul, 0, NULL);
                    off += ul;
                }
            }
            if (rc->write_json) jb_ch(']');
            if (rc->collect_cols && rc->col_meta_count < MAX_COLS) rc->col_meta_count++;
            rc->row_count++;
        } else if (kind == 'C' && plen > 0) {
            /* CommandComplete tag e.g. "OK 1", "INSERT 0 1", "DELETE 2" */
            const char *tag = (const char *)pay;
            if (strncmp(tag, "OK ", 3) == 0) rc->changes += parse_int_arg(tag + 3, 0);
            else if (strncmp(tag, "UPDATE ", 7) == 0) rc->changes += parse_int_arg(tag + 7, 0);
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

/* ============================================================================
 * MySQL 8.4 Protocol v41 Client (mysqld)
 * ============================================================================ */
static u64 get_lenenc_int(const u8 *p, usize rem, usize *used) {
    if (rem == 0) { *used = 0; return 0; }
    u8 b = p[0];
    if (b < 0xFB) { *used = 1; return b; }
    if (b == 0xFC && rem >= 3) { *used = 3; return (u64)p[1] | ((u64)p[2] << 8); }
    if (b == 0xFD && rem >= 4) { *used = 4; return (u64)p[1] | ((u64)p[2] << 8) | ((u64)p[3] << 16); }
    if (b == 0xFE && rem >= 9) {
        *used = 9;
        u64 v = 0;
        for (int i = 0; i < 8; i++) v |= ((u64)p[1 + i] << (i * 8));
        return v;
    }
    *used = 1;
    return 0;
}

static int my_read_pkt(int fd, const u8 **pay, usize *plen) {
    if (rx_ensure(fd, 4, 2500) != 0) return -1;
    u32 len = (u32)g_rx[g_rx_pos] | ((u32)g_rx[g_rx_pos + 1] << 8) | ((u32)g_rx[g_rx_pos + 2] << 16);
    if (len > RX_CAP - 16) return -1;
    if (rx_ensure(fd, 4u + len, 2500) != 0) return -1;
    *pay = g_rx + g_rx_pos + 4;
    *plen = (usize)len;
    g_rx_pos += 4u + len;
    return 0;
}

static int my_connect(const char *host, u16 port, const char *user) {
    int fd = tcp_connect_nb(host, port);
    if (fd < 0) { snprintf(g_err, sizeof(g_err), "connect %s:%u failed", host, (unsigned)port); return -1; }
    rx_reset();
    const u8 *pay = NULL; usize plen = 0;
    if (my_read_pkt(fd, &pay, &plen) != 0 || plen < 1) { close(fd); return -1; }

    u8 resp[128];
    memset(resp, 0, sizeof(resp));
    usize p = 4;
    u32 caps = 0x000AA205u;
    resp[p++] = (u8)(caps & 0xFF); resp[p++] = (u8)((caps >> 8) & 0xFF);
    resp[p++] = (u8)((caps >> 16) & 0xFF); resp[p++] = (u8)((caps >> 24) & 0xFF);
    resp[p++] = 0; resp[p++] = 0; resp[p++] = 0; resp[p++] = 1; /* max pkt 16M */
    resp[p++] = 45; /* utf8mb4 */
    p += 23; /* reserved zeros */
    usize ul = strlen(user) + 1;
    if (ul > 48) ul = 48;
    memcpy(resp + p, user, ul); p += ul;
    resp[p++] = 0; /* empty auth response */
    usize body = p - 4;
    resp[0] = (u8)(body & 0xFF); resp[1] = (u8)((body >> 8) & 0xFF); resp[2] = (u8)((body >> 16) & 0xFF);
    resp[3] = 1;
    if (tcp_send_all(fd, resp, p) != 0) { close(fd); return -1; }
    if (my_read_pkt(fd, &pay, &plen) != 0 || plen < 1 || pay[0] == 0xFF) {
        if (pay && plen > 9) snprintf(g_err, sizeof(g_err), "%.*s", (int)(plen - 9), (const char *)(pay + 9));
        close(fd);
        return -1;
    }
    return fd;
}

static void my_close(int fd) {
    u8 quit[5] = { 1, 0, 0, 0, 0x01 };
    (void)tcp_send_all(fd, quit, 5);
    close(fd);
}

static int my_exec_ctx(const char *host, u16 port, const char *user, const char *sql, res_ctx_t *rc) {
    g_err[0] = '\0';
    int fd = my_connect(host, port, user);
    if (fd < 0) return -1;

    usize sl = strlen(sql);
    u8 hdr[5];
    u32 pkt_len = (u32)(1u + sl);
    hdr[0] = (u8)(pkt_len & 0xFF); hdr[1] = (u8)((pkt_len >> 8) & 0xFF); hdr[2] = (u8)((pkt_len >> 16) & 0xFF);
    hdr[3] = 0;
    hdr[4] = 0x03; /* COM_QUERY */
    if (tcp_send_all(fd, hdr, 5) != 0 || tcp_send_all(fd, (const u8 *)sql, sl) != 0) {
        my_close(fd);
        snprintf(g_err, sizeof(g_err), "mysql send failed");
        return -1;
    }

    const u8 *pay = NULL; usize plen = 0;
    if (my_read_pkt(fd, &pay, &plen) != 0 || plen < 1) {
        my_close(fd);
        snprintf(g_err, sizeof(g_err), "mysql read timeout");
        return -1;
    }
    if (pay[0] == 0x00) {
        usize u1 = 0, u2 = 0;
        rc->changes = (i64)get_lenenc_int(pay + 1, plen - 1, &u1);
        rc->last_id = (i64)get_lenenc_int(pay + 1 + u1, plen - 1 - u1, &u2);
        if (rc->write_json) { rctx_begin_columns(rc, 0); jb_ch(']'); }
        my_close(fd);
        return 0;
    }
    if (pay[0] == 0xFF) {
        if (plen > 9) snprintf(g_err, sizeof(g_err), "%.*s", (int)(plen - 9), (const char *)(pay + 9));
        else snprintf(g_err, sizeof(g_err), "mysql error");
        my_close(fd);
        return -1;
    }

    usize cu = 0;
    int nc = (int)get_lenenc_int(pay, plen, &cu);
    if (nc > MAX_COLS) nc = MAX_COLS;
    for (int c = 0; c < nc; c++) {
        if (my_read_pkt(fd, &pay, &plen) != 0) { my_close(fd); return -1; }
        /* ColumnDefinition41: catalog, schema, table, org_table, name */
        usize off = 0;
        for (int f = 0; f < 5 && off < plen; f++) {
            usize lu = 0;
            u64 slen = get_lenenc_int(pay + off, plen - off, &lu);
            off += lu;
            if (f == 4) {
                usize copy = (usize)slen;
                if (off + copy > plen) copy = plen - off;
                if (copy > 63) copy = 63;
                memcpy(g_col_names[c], pay + off, copy);
                g_col_names[c][copy] = '\0';
            }
            off += (usize)slen;
        }
    }
    /* Read EOF after column defs */
    if (my_read_pkt(fd, &pay, &plen) != 0) { my_close(fd); return -1; }
    rctx_begin_columns(rc, nc);

    for (;;) {
        if (my_read_pkt(fd, &pay, &plen) != 0) break;
        if (plen >= 1 && pay[0] == 0xFE && plen < 9) break;
        if (plen >= 1 && pay[0] == 0xFF) {
            if (plen > 9) snprintf(g_err, sizeof(g_err), "%.*s", (int)(plen - 9), (const char *)(pay + 9));
            my_close(fd);
            return -1;
        }
        if (rc->row_count >= MAX_ROWS) {
            rc->truncated = 1;
            continue;
        }
        if (rc->collect_tables) rc->tbl_idx = rc->row_count;
        if (rc->write_json) {
            if (rc->row_count > 0) jb_ch(',');
            jb_ch('[');
        }
        usize off = 0;
        for (int c = 0; c < nc && off < plen; c++) {
            if (pay[off] == 0xFB) {
                off++;
                rctx_add_cell(rc, c, NULL, 0, 1, NULL);
            } else {
                usize lu = 0;
                u64 slen = get_lenenc_int(pay + off, plen - off, &lu);
                off += lu;
                usize ul = (usize)slen;
                if (off + ul > plen) ul = plen - off;
                rctx_add_cell(rc, c, (const char *)(pay + off), ul, 0, NULL);
                off += ul;
            }
        }
        if (rc->write_json) jb_ch(']');
        if (rc->collect_cols && rc->col_meta_count < MAX_COLS) rc->col_meta_count++;
        rc->row_count++;
    }
    if (rc->write_json) jb_ch(']');
    my_close(fd);
    return 0;
}

/* ============================================================================
 * Engine dispatch helper
 * ============================================================================ */
typedef struct {
    const char *engine;
    const char *db_path;
    const char *host;
    u16         port;
    const char *user;
    const char *database;
    const char *password;
} conn_cfg_t;

static int run_sql_on_engine(const conn_cfg_t *cfg, const char *sql, res_ctx_t *rc) {
    if (strcmp(cfg->engine, "sqlite") == 0) {
        return sqlite_exec_ctx(cfg->db_path, sql, rc);
    }
    if (strcmp(cfg->engine, "pg16") == 0) {
        return pg_exec_ctx("127.0.0.1", 5432, "postgres", "yamos", "", sql, rc);
    }
    if (strcmp(cfg->engine, "ysbase") == 0) {
        return pg_exec_ctx(cfg->host, cfg->port, cfg->user, cfg->database, cfg->password, sql, rc);
    }
    if (strcmp(cfg->engine, "mysql") == 0) {
        return my_exec_ctx("127.0.0.1", 3306, "root", sql, rc);
    }
    snprintf(g_err, sizeof(g_err), "unknown engine");
    return -1;
}

/* ============================================================================
 * SQLite file discovery via SYS_READDIR
 * ============================================================================ */
static void scan_sqlite_dir(const char *dir) {
    yam_dirent_t de;
    for (u32 i = 0; i < 64 && g_db_count < MAX_SQLITE_DBS; i++) {
        memset(&de, 0, sizeof(de));
        if ((i64)syscall3(SYS_READDIR, (u64)(uintptr_t)dir, (u64)i, (u64)(uintptr_t)&de) != 0) break;
        if (de.is_dir || !de.name[0]) continue;
        if (ends_with_ci(de.name, ".db") || ends_with_ci(de.name, ".sqlite")) {
            snprintf(g_db_paths[g_db_count], sizeof(g_db_paths[g_db_count]), "%s/%s", dir, de.name);
            g_db_sizes[g_db_count] = de.size;
            g_db_count++;
        }
    }
}

/* ============================================================================
 * Commands
 * ============================================================================ */
static int has_flag(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) return 1;
    }
    return 0;
}

static int cmd_status(int argc, char **argv) {
    const char *yhost = flag_val(argc, argv, "--ysbase-host", "127.0.0.1");
    u16 yport = (u16)parse_int_arg(flag_val(argc, argv, "--ysbase-port", "5433"), 5433);
    const char *yuser = flag_val(argc, argv, "--ysbase-user", "ysbase");
    const char *ydb   = flag_val(argc, argv, "--ysbase-db", "ysbase");
    int skip_pg = has_flag(argc, argv, "--skip-pg16");
    int skip_my = has_flag(argc, argv, "--skip-mysql");
    int skip_ys = has_flag(argc, argv, "--skip-ysbase");

    mkdir("/var", 0755);
    mkdir("/var/lib", 0755);
    mkdir("/var/lib/sqlite", 0755);

    /* Ensure default SQLite file can be listed */
    g_db_count = 0;
    scan_sqlite_dir("/var/lib/sqlite");
    scan_sqlite_dir("/mnt/yamfs/sqlite");

    /* Also scan /var/www/<site>/storage/database */
    yam_dirent_t de;
    for (u32 i = 0; i < 24 && g_db_count < MAX_SQLITE_DBS; i++) {
        memset(&de, 0, sizeof(de));
        if ((i64)syscall3(SYS_READDIR, (u64)(uintptr_t)"/var/www", (u64)i, (u64)(uintptr_t)&de) != 0) break;
        if (!de.is_dir || de.name[0] == '.') continue;
        char sub[224];
        snprintf(sub, sizeof(sub), "/var/www/%s/storage/database", de.name);
        scan_sqlite_dir(sub);
    }

    int pg_up = 0;
    char pg_ver[128] = "";
    char pg_shm[160] = "";
    if (!skip_pg) {
        rctx_init(&g_rctx, 0);
        if (pg_exec_ctx("127.0.0.1", 5432, "postgres", "yamos", "", "SELECT version()", &g_rctx) == 0) {
            pg_up = 1;
            snprintf(pg_ver, sizeof(pg_ver), "%s", g_rctx.single_val);
            rctx_init(&g_rctx, 0);
            if (pg_exec_ctx("127.0.0.1", 5432, "postgres", "yamos", "", "SELECT yam_shm_stats()", &g_rctx) == 0) {
                snprintf(pg_shm, sizeof(pg_shm), "%s", g_rctx.single_val);
            }
        }
    }

    int my_up = 0;
    char my_ver[128] = "";
    char my_shm[160] = "";
    if (!skip_my) {
        rctx_init(&g_rctx, 0);
        if (my_exec_ctx("127.0.0.1", 3306, "root", "SELECT VERSION()", &g_rctx) == 0) {
            my_up = 1;
            snprintf(my_ver, sizeof(my_ver), "%s", g_rctx.single_val);
            rctx_init(&g_rctx, 0);
            if (my_exec_ctx("127.0.0.1", 3306, "root", "SELECT yam_shm_stats()", &g_rctx) == 0) {
                snprintf(my_shm, sizeof(my_shm), "%s", g_rctx.single_val);
            }
        }
    }

    int ys_up = 0;
    char ys_ver[128] = "";
    if (!skip_ys && !(skip_pg && strcmp(yhost, "127.0.0.1") == 0 && yport == 5432)) {
        rctx_init(&g_rctx, 0);
        if (pg_exec_ctx(yhost, yport, yuser, ydb, "", "SELECT version()", &g_rctx) == 0) {
            ys_up = 1;
            snprintf(ys_ver, sizeof(ys_ver), "%s", g_rctx.single_val);
        }
    }

    g_out_len = 0;
    jb_raw("{\"ok\":true,\"sqlite_ok\":true,\"sqlite_dbs\":[");
    for (int i = 0; i < g_db_count; i++) {
        if (i > 0) jb_ch(',');
        jb_raw("{\"path\":"); jb_esc(g_db_paths[i]);
        jb_raw(",\"size\":"); jb_u64(g_db_sizes[i]);
        jb_ch('}');
    }
    jb_raw("],\"pg16\":{\"up\":"); jb_bool(pg_up);
    jb_raw(",\"port\":5432,\"version\":"); jb_esc(pg_ver);
    jb_raw(",\"shm\":"); jb_esc(pg_shm);
    jb_raw("},\"mysql\":{\"up\":"); jb_bool(my_up);
    jb_raw(",\"port\":3306,\"version\":"); jb_esc(my_ver);
    jb_raw(",\"shm\":"); jb_esc(my_shm);
    jb_raw("},\"ysbase\":{\"up\":"); jb_bool(ys_up);
    jb_raw(",\"host\":"); jb_esc(yhost);
    jb_raw(",\"port\":"); jb_i64((i64)yport);
    jb_raw(",\"user\":"); jb_esc(yuser);
    jb_raw(",\"database\":"); jb_esc(ydb);
    jb_raw(",\"version\":"); jb_esc(ys_ver);
    jb_raw("}}");
    flush_out();
    return 0;
}

static int cmd_init(int argc, char **argv) {
    const char *db_path = flag_val(argc, argv, "--db", "/var/lib/sqlite/yamos.db");
    const char *seed    = flag_val(argc, argv, "--seed", "");
    mkdir("/var", 0755);
    mkdir("/var/lib", 0755);
    mkdir("/var/lib/sqlite", 0755);

    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        int rc_err = out_error(db ? sqlite3_errmsg(db) : "cannot create sqlite db");
        if (db) sqlite3_close(db);
        return rc_err;
    }
    (void)sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", NULL, NULL, NULL);

    int seeded = 0;
    if (strcmp(seed, "spid3rweb") == 0) {
        const char *ddl =
            "CREATE TABLE IF NOT EXISTS migrations ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  migration TEXT NOT NULL,"
            "  batch INTEGER NOT NULL,"
            "  ran_at TEXT DEFAULT CURRENT_TIMESTAMP"
            ");"
            "CREATE TABLE IF NOT EXISTS users ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  name TEXT NOT NULL,"
            "  email TEXT UNIQUE NOT NULL,"
            "  role TEXT DEFAULT 'user',"
            "  created_at TEXT DEFAULT CURRENT_TIMESTAMP"
            ");"
            "CREATE TABLE IF NOT EXISTS tasks ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  title TEXT NOT NULL,"
            "  done INTEGER DEFAULT 0,"
            "  priority INTEGER DEFAULT 1,"
            "  created_at TEXT DEFAULT CURRENT_TIMESTAMP"
            ");";
        char *em = NULL;
        if (sqlite3_exec(db, ddl, NULL, NULL, &em) != SQLITE_OK) {
            snprintf(g_err, sizeof(g_err), "%s", em ? em : "seed ddl failed");
            if (em) sqlite3_free(em);
            sqlite3_close(db);
            return out_error(g_err);
        }
        sqlite3_stmt *st = NULL;
        int tcnt = 0;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM tasks", -1, &st, NULL) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) tcnt = sqlite3_column_int(st, 0);
            sqlite3_finalize(st);
        }
        if (tcnt == 0) {
            (void)sqlite3_exec(db,
                "INSERT INTO migrations(migration,batch) VALUES ('0001_create_spid3rweb_core',1);"
                "INSERT INTO tasks(title,done,priority) VALUES ('Configure Spid3rWeb APP_KEY',1,1);"
                "INSERT INTO tasks(title,done,priority) VALUES ('Connect YSBASE / SQLite / PG16',0,2);",
                NULL, NULL, NULL);
        }
        seeded = 1;
    }
    sqlite3_close(db);

    g_out_len = 0;
    jb_raw("{\"ok\":true,\"db\":"); jb_esc(db_path);
    jb_raw(",\"seeded\":"); jb_bool(seeded);
    jb_ch('}');
    flush_out();
    return 0;
}

static int cmd_tables(const conn_cfg_t *cfg) {
    memset(g_tbl_names, 0, sizeof(g_tbl_names));
    memset(g_tbl_sql, 0, sizeof(g_tbl_sql));
    rctx_init(&g_rctx, 0);
    g_rctx.collect_tables = 1;

    int rc = -1;
    if (strcmp(cfg->engine, "ysbase") == 0) {
        rc = run_sql_on_engine(cfg,
            "SELECT tablename AS name, 'table' AS type, '' AS sql FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
            &g_rctx);
        if (rc != 0) {
            rctx_init(&g_rctx, 0);
            g_rctx.collect_tables = 1;
            rc = run_sql_on_engine(cfg,
                "SELECT name, type, COALESCE(sql,'') AS sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                &g_rctx);
        }
    } else {
        rc = run_sql_on_engine(cfg,
            "SELECT name, type, COALESCE(sql,'') AS sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            &g_rctx);
    }
    if (rc != 0) return out_error(g_err[0] ? g_err : "failed to list tables");

    int tcount = g_rctx.row_count;
    if (tcount > MAX_TABLES) tcount = MAX_TABLES;

    g_out_len = 0;
    jb_raw("{\"ok\":true,\"engine\":"); jb_esc(cfg->engine);
    jb_raw(",\"db\":"); jb_esc(strcmp(cfg->engine, "sqlite") == 0 ? cfg->db_path : cfg->database);
    jb_raw(",\"tables\":[");
    for (int i = 0; i < tcount; i++) {
        if (i > 0) jb_ch(',');
        i64 cnt = 0;
        if (ident_valid(g_tbl_names[i])) {
            char csql[128];
            snprintf(csql, sizeof(csql), "SELECT COUNT(*) FROM \"%s\"", g_tbl_names[i]);
            rctx_init(&g_rctx, 0);
            if (run_sql_on_engine(cfg, csql, &g_rctx) == 0 && g_rctx.got_single) {
                cnt = (i64)parse_int_arg(g_rctx.single_val, 0);
            }
        }
        jb_raw("{\"name\":"); jb_esc(g_tbl_names[i]);
        jb_raw(",\"type\":\"table\",\"rows\":"); jb_i64(cnt);
        jb_raw(",\"sql\":"); jb_esc(g_tbl_sql[i]);
        jb_ch('}');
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
    char qbuf[256];
    snprintf(qbuf, sizeof(qbuf), "SELECT COUNT(*) FROM \"%s\"", table);
    rctx_init(&g_rctx, 0);
    if (run_sql_on_engine(cfg, qbuf, &g_rctx) == 0 && g_rctx.got_single) {
        total = (i64)parse_int_arg(g_rctx.single_val, 0);
    }

    static res_ctx_t meta;
    rctx_init(&meta, 0);
    meta.collect_cols = 1;
    snprintf(qbuf, sizeof(qbuf), "PRAGMA table_info(\"%s\")", table);
    int meta_ok = (run_sql_on_engine(cfg, qbuf, &meta) == 0);

    int has_pk = 0;
    if (meta_ok && meta.col_meta_count > 0) {
        for (int i = 0; i < meta.col_meta_count; i++) {
            if (meta.col_meta_pk[i]) has_pk = 1;
        }
    }
    int use_rowid = (strcmp(cfg->engine, "sqlite") == 0 && meta_ok && meta.col_meta_count > 0 && !has_pk);

    g_out_len = 0;
    jb_raw("{\"ok\":true,\"table\":"); jb_esc(table);
    jb_raw(",\"total\":"); jb_i64(total);
    jb_raw(",\"limit\":"); jb_i64((i64)limit);
    jb_raw(",\"offset\":"); jb_i64((i64)offset);
    jb_raw(",\"has_rowid\":"); jb_bool(use_rowid);
    jb_raw(",\"columns\":[");
    if (meta_ok && meta.col_meta_count > 0) {
        int emitted = 0;
        if (use_rowid) {
            jb_raw("{\"name\":\"_rowid_\",\"type\":\"INTEGER\",\"notnull\":true,\"pk\":true}");
            emitted = 1;
        }
        for (int i = 0; i < meta.col_meta_count; i++) {
            if (emitted > 0) jb_ch(',');
            jb_raw("{\"name\":"); jb_esc(meta.col_meta_name[i]);
            jb_raw(",\"type\":"); jb_esc(meta.col_meta_type[i]);
            jb_raw(",\"notnull\":"); jb_bool(meta.col_meta_notnull[i]);
            jb_raw(",\"pk\":"); jb_bool(meta.col_meta_pk[i]);
            jb_ch('}');
            emitted++;
        }
        jb_raw("],");
    } else {
        jb_raw("],");
    }

    rctx_init(&g_rctx, 1);
    g_rctx.is_browse = 1;
    if (use_rowid) {
        snprintf(qbuf, sizeof(qbuf), "SELECT rowid AS _rowid_, * FROM \"%s\" LIMIT %d OFFSET %d",
                 table, limit, offset);
    } else {
        snprintf(qbuf, sizeof(qbuf), "SELECT * FROM \"%s\" LIMIT %d OFFSET %d", table, limit, offset);
    }
    if (run_sql_on_engine(cfg, qbuf, &g_rctx) != 0) {
        return out_error(g_err[0] ? g_err : "browse failed");
    }
    if (!meta_ok || meta.col_meta_count == 0) {
        jb_raw(",\"fallback_columns\":[");
        for (int c = 0; c < g_rctx.ncols; c++) {
            if (c > 0) jb_ch(',');
            jb_esc(g_col_names[c]);
        }
        jb_ch(']');
    }
    jb_raw(",\"row_count\":"); jb_i64((i64)g_rctx.row_count);
    jb_raw(",\"truncated\":"); jb_bool(g_rctx.truncated);
    jb_ch('}');
    flush_out();
    return 0;
}

/* Split SQL buffer on top-level semicolons (respecting quotes) */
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

static char g_one_stmt[4096];

static int cmd_query(const conn_cfg_t *cfg, int argc, char **argv) {
    const char *sql_file = flag_val(argc, argv, "--sql-file", "");
    if (!sql_file[0]) return out_error("sql-file required");
    if (read_sql_file(sql_file) <= 0) return out_error("empty or unreadable sql-file");

    g_out_len = 0;
    jb_raw("{\"ok\":true,");
    if (strcmp(cfg->engine, "sqlite") == 0) {
        rctx_init(&g_rctx, 1);
        if (run_sql_on_engine(cfg, g_sql, &g_rctx) != 0) {
            return out_error(g_err[0] ? g_err : "query failed");
        }
        jb_raw(",\"row_count\":"); jb_i64((i64)g_rctx.row_count);
        jb_raw(",\"truncated\":"); jb_bool(g_rctx.truncated);
        jb_raw(",\"changes\":"); jb_i64(g_rctx.changes);
        jb_raw(",\"last_insert_id\":"); jb_i64(g_rctx.last_id);
        jb_ch('}');
        flush_out();
        return 0;
    }

    /* Multi-statement support for pg16 / mysql / ysbase */
    usize base_mark = g_out_len;
    const char *p = g_sql;
    i64 total_changes = 0;
    i64 last_id = 0;
    int last_rows = 0;
    int last_trunc = 0;
    int ran = 0;
    while ((p = next_sql_stmt(p, g_one_stmt, sizeof(g_one_stmt))) != NULL) {
        if (!g_one_stmt[0]) continue;
        g_out_len = base_mark;
        rctx_init(&g_rctx, 1);
        if (run_sql_on_engine(cfg, g_one_stmt, &g_rctx) != 0) {
            return out_error(g_err[0] ? g_err : "query failed");
        }
        total_changes += g_rctx.changes;
        if (g_rctx.last_id) last_id = g_rctx.last_id;
        last_rows = g_rctx.row_count;
        last_trunc = g_rctx.truncated;
        ran++;
    }
    if (ran == 0) return out_error("empty sql statement");
    jb_raw(",\"row_count\":"); jb_i64((i64)last_rows);
    jb_raw(",\"truncated\":"); jb_bool(last_trunc);
    jb_raw(",\"changes\":"); jb_i64(total_changes);
    jb_raw(",\"last_insert_id\":"); jb_i64(last_id);
    jb_ch('}');
    flush_out();
    return 0;
}

int main(int argc, char **argv) {
    (void)g_cell_buf;
    if (argc < 2) return out_error("usage: yamdbctl status|init|tables|browse|query ...");

    const char *cmd = argv[1];
    if (strcmp(cmd, "status") == 0) return cmd_status(argc, argv);
    if (strcmp(cmd, "init") == 0)   return cmd_init(argc, argv);

    conn_cfg_t cfg;
    cfg.engine   = flag_val(argc, argv, "--engine", "sqlite");
    cfg.db_path  = flag_val(argc, argv, "--db", "/var/lib/sqlite/yamos.db");
    cfg.host     = flag_val(argc, argv, "--host", "127.0.0.1");
    cfg.port     = (u16)parse_int_arg(flag_val(argc, argv, "--port", "5433"), 5433);
    cfg.user     = flag_val(argc, argv, "--user", strcmp(cfg.engine, "ysbase") == 0 ? "ysbase" : "postgres");
    cfg.database = flag_val(argc, argv, "--database", strcmp(cfg.engine, "ysbase") == 0 ? "ysbase" : "yamos");
    cfg.password = flag_val(argc, argv, "--password", "");

    if (strcmp(cmd, "tables") == 0) return cmd_tables(&cfg);
    if (strcmp(cmd, "browse") == 0) return cmd_browse(&cfg, argc, argv);
    if (strcmp(cmd, "query") == 0)  return cmd_query(&cfg, argc, argv);
    return out_error("unknown yamdbctl command");
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
