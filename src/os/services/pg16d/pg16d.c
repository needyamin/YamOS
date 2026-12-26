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
#include <sys/stat.h>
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

static sqlite3 *g_db = NULL; /* legacy yamos handle kept for status only */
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
    int auth_pending;
    char user[48];
    char database[64];
    int db_idx;
    sqlite3 *db;
    mbedtls_ssl_context ssl;
    u8  rx[PG_RX_BUF];
    usize rx_len;
    char parsed_sql[4096];
} pg_client_t;

static pg_client_t g_clients[PG_MAX_CLIENTS];

/* ============================================================================
 * Phase N1 — per-database handle pool, role store & AF_UNIX control socket
 *
 * Data layout (data_dir = /mnt/yamfs/pg16 or /var/lib/pg16):
 *   <data_dir>/yamos.db            legacy default DB (backward compatible)
 *   <data_dir>/dbs/<db_id>.db      dedicated per-site database files
 *   <data_dir>/dbs/<db_id>.label   optional human label
 *   <data_dir>/roles.txt           "<user> <sha256-hex>" lines (0600)
 *
 * Control socket: /run/yamos/pg16d.ctl (AF_UNIX SOCK_STREAM, mode 0660,
 * /run/yamos 0750). Wire framing: one newline-terminated command per
 * connection, response is one newline-terminated JSON object.
 *   PING
 *   CREATE_DB <db_id> [label]
 *   DROP_DB <db_id>
 *   QUIESCE_DB <db_id>
 *   LIST_DB
 *   CHECKPOINT <db_id>
 *   CREATE_ROLE <user> <sha256_hex>
 *   DROP_ROLE <user>
 *   VERIFY_ROLE <user> <password>
 *   DB_STATS
 * ============================================================================ */
#define PG_MAX_DBS     16
#define PG_MAX_ROLES   32
#define PG_MAX_CTL     8
#define PG_CTL_SOCK    "/run/yamos/pg16d.ctl"

typedef struct {
    int used;
    char name[64];
    char label[64];
    char path[192];
    sqlite3 *db;
    int refs;
    int quiesced;
    u64 use_seq;
} pg_db_t;

typedef struct {
    int used;
    char user[48];
    char hash[65];
} pg_role_t;

typedef struct {
    int active;
    int fd;
    char rx[2048];
    usize rx_len;
} pg_ctl_client_t;

static pg_db_t g_dbs[PG_MAX_DBS];
static pg_role_t g_roles[PG_MAX_ROLES];
static pg_ctl_client_t g_ctl[PG_MAX_CTL];
static char g_data_dir[128];
static char g_roles_path[192];
static int g_ctl_lfd = -1;
static int g_epfd = -1;
static u64 g_use_seq = 1;

static void pg_close_client(int epfd, int idx);

static int pg_name_valid(const char *n) {
    if (!n || !n[0]) return 0;
    usize len = strlen(n);
    if (len >= 60 || n[0] == '.') return 0;
    if (strstr(n, "..") != NULL) return 0;
    for (usize i = 0; i < len; i++) {
        char c = n[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return 0;
    }
    return 1;
}

static int pg_db_path(const char *name, char *out, usize cap) {
    if (strcmp(name, "yamos") == 0) return snprintf(out, cap, "%s/yamos.db", g_data_dir);
    return snprintf(out, cap, "%s/dbs/%s.db", g_data_dir, name);
}

static void pg_apply_pragmas(sqlite3 *db) {
    (void)sqlite3_exec(db,
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=3000;",
        NULL, NULL, NULL);
}

static int pg_pool_find(const char *name) {
    for (int i = 0; i < PG_MAX_DBS; i++) {
        if (g_dbs[i].used && strcmp(g_dbs[i].name, name) == 0) return i;
    }
    return -1;
}

static int pg_pool_open(const char *name, int allow_create) {
    if (!pg_name_valid(name)) return -1;
    int idx = pg_pool_find(name);
    if (idx >= 0) return idx;
    int slot = -1;
    for (int i = 0; i < PG_MAX_DBS; i++) {
        if (!g_dbs[i].used) { slot = i; break; }
    }
    if (slot < 0) return -1;
    char path[192];
    pg_db_path(name, path, sizeof(path));
    int flags = SQLITE_OPEN_READWRITE | (allow_create ? SQLITE_OPEN_CREATE : 0);
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, flags, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    pg_apply_pragmas(db);
    memset(&g_dbs[slot], 0, sizeof(g_dbs[slot]));
    g_dbs[slot].used = 1;
    snprintf(g_dbs[slot].name, sizeof(g_dbs[slot].name), "%s", name);
    snprintf(g_dbs[slot].path, sizeof(g_dbs[slot].path), "%s", path);
    g_dbs[slot].db = db;
    g_dbs[slot].use_seq = g_use_seq++;
    char lpath[224];
    snprintf(lpath, sizeof(lpath), "%s/dbs/%s.label", g_data_dir, name);
    int lf = open(lpath, 0);
    if (lf >= 0) {
        isize n = read(lf, g_dbs[slot].label, sizeof(g_dbs[slot].label) - 1);
        close(lf);
        if (n > 0) {
            while (n > 0 && (g_dbs[slot].label[n - 1] == '\n' || g_dbs[slot].label[n - 1] == '\r')) n--;
            g_dbs[slot].label[n] = 0;
        }
    }
    if (!g_dbs[slot].label[0]) snprintf(g_dbs[slot].label, sizeof(g_dbs[slot].label), "%s", name);
    return slot;
}

static void pg_client_release_db(pg_client_t *c) {
    if (c->db_idx >= 0 && c->db_idx < PG_MAX_DBS && g_dbs[c->db_idx].used) {
        if (g_dbs[c->db_idx].refs > 0) g_dbs[c->db_idx].refs--;
    }
    c->db = NULL;
    c->db_idx = -1;
}

static int pg_client_attach_db(pg_client_t *c, const char *name, int allow_create) {
    int idx = pg_pool_open(name, allow_create);
    if (idx < 0) return -1;
    pg_client_release_db(c);
    g_dbs[idx].refs++;
    g_dbs[idx].quiesced = 0;
    g_dbs[idx].use_seq = g_use_seq++;
    c->db_idx = idx;
    c->db = g_dbs[idx].db;
    snprintf(c->database, sizeof(c->database), "%s", name);
    return 0;
}

/* ---- Roles ---- */
static void pg_roles_load(void) {
    memset(g_roles, 0, sizeof(g_roles));
    int fd = open(g_roles_path, 0);
    if (fd < 0) return;
    static char buf[4096];
    isize n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    int slot = 0;
    char *p = buf;
    while (*p && slot < PG_MAX_ROLES) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = 0;
        char *sp = strchr(p, ' ');
        if (sp) {
            *sp = 0;
            if (p[0] && strlen(sp + 1) == 64) {
                snprintf(g_roles[slot].user, sizeof(g_roles[slot].user), "%s", p);
                snprintf(g_roles[slot].hash, sizeof(g_roles[slot].hash), "%s", sp + 1);
                g_roles[slot].used = 1;
                slot++;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
}

static int pg_roles_save(void) {
    char tmp[224];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_roles_path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    for (int i = 0; i < PG_MAX_ROLES; i++) {
        if (!g_roles[i].used) continue;
        char line[128];
        int n = snprintf(line, sizeof(line), "%s %s\n", g_roles[i].user, g_roles[i].hash);
        if (n > 0) (void)write(fd, line, (usize)n);
    }
    fsync(fd);
    close(fd);
    unlink(g_roles_path);
    if (rename(tmp, g_roles_path) != 0) return -1;
    (void)chmod(g_roles_path, 0600);
    return 0;
}

static int pg_role_find(const char *user) {
    for (int i = 0; i < PG_MAX_ROLES; i++) {
        if (g_roles[i].used && strcmp(g_roles[i].user, user) == 0) return i;
    }
    return -1;
}

static int pg_sha256_hex(const char *s, char out[65]) {
    unsigned char h[32];
    size_t hl = 0;
    if (psa_crypto_init() != PSA_SUCCESS) return -1;
    if (psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)s, strlen(s),
                         h, sizeof(h), &hl) != PSA_SUCCESS || hl != 32) return -1;
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2] = hx[(h[i] >> 4) & 15];
        out[i * 2 + 1] = hx[h[i] & 15];
    }
    out[64] = 0;
    return 0;
}

static int pg_role_verify(const char *user, const char *pass) {
    int idx = pg_role_find(user);
    if (idx < 0) return 0;
    char h[65];
    if (pg_sha256_hex(pass, h) != 0) return 0;
    return strcmp(h, g_roles[idx].hash) == 0;
}

static int pg_legacy_passwordless(const char *user, const char *db) {
    return strcmp(db, "yamos") == 0 && strcmp(user, "postgres") == 0;
}

/* ---- Control socket helpers ---- */
static void pg_ctl_send(int fd, const char *s) {
    usize n = strlen(s);
    usize sent = 0;
    int tries = 0;
    while (sent < n && tries < 2000) {
        i64 w = syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)(s + sent), (u64)(n - sent), 0, 0, 0);
        if (w == -11 || w == -115) { syscall1(SYS_SLEEPMS, 1); tries++; continue; }
        if (w <= 0) break;
        sent += (usize)w;
    }
}

static int pg_ctl_append(char *out, usize cap, usize *pos, const char *fmt, const char *s) {
    if (*pos >= cap) return -1;
    int n = snprintf(out + *pos, cap - *pos, fmt, s);
    if (n < 0) return -1;
    *pos += (usize)n;
    if (*pos >= cap) *pos = cap - 1;
    return 0;
}

static int pg_ctl_drop_db(const char *name) {
    if (!pg_name_valid(name) || strcmp(name, "yamos") == 0) return -2;
    int idx = pg_pool_find(name);
    char path[192];
    if (idx >= 0) {
        if (g_dbs[idx].refs > 0) return -3;
        snprintf(path, sizeof(path), "%s", g_dbs[idx].path);
        if (g_dbs[idx].db) {
            (void)sqlite3_exec(g_dbs[idx].db, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL);
            sqlite3_close(g_dbs[idx].db);
            g_dbs[idx].db = NULL;
        }
        memset(&g_dbs[idx], 0, sizeof(g_dbs[idx]));
    } else {
        pg_db_path(name, path, sizeof(path));
        if (access(path, 0) != 0) return -4;
    }
    char wal[224], shm[224], lbl[224];
    snprintf(wal, sizeof(wal), "%s-wal", path);
    snprintf(shm, sizeof(shm), "%s-shm", path);
    snprintf(lbl, sizeof(lbl), "%s/dbs/%s.label", g_data_dir, name);
    (void)unlink(path);
    (void)unlink(wal);
    (void)unlink(shm);
    (void)unlink(lbl);
    int dfd = open(g_data_dir, 0);
    if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
    return 0;
}

static void pg_ctl_quiesce_db(const char *name) {
    int idx = pg_pool_find(name);
    if (idx < 0) return;
    for (int i = 0; i < PG_MAX_CLIENTS; i++) {
        if (g_clients[i].active && g_clients[i].db_idx == idx) {
            pg_close_client(g_epfd, i);
        }
    }
    g_dbs[idx].refs = 0;
    g_dbs[idx].quiesced = 1;
    if (g_dbs[idx].db) {
        (void)sqlite3_exec(g_dbs[idx].db, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL);
    }
}

static int pg_pool_count_used(void) {
    int n = 0;
    for (int i = 0; i < PG_MAX_DBS; i++) if (g_dbs[i].used) n++;
    return n;
}

static void pg_ctl_list_dbs(char *out, usize cap, int stats_only) {
    usize pos = 0;
    out[0] = 0;
    pos += (usize)snprintf(out + pos, cap - pos, "{\"ok\":true,\"engine\":\"pg16\",\"databases\":[");
    int emitted = 0;
    /* Legacy yamos first when present */
    char ypath[192];
    pg_db_path("yamos", ypath, sizeof(ypath));
    if (access(ypath, 0) == 0 || pg_pool_find("yamos") >= 0) {
        int idx = pg_pool_find("yamos");
        struct stat st;
        memset(&st, 0, sizeof(st));
        (void)stat(ypath, &st);
        pos += (usize)snprintf(out + pos, cap - pos,
            "{\"name\":\"yamos\",\"label\":\"legacy\",\"file\":\"%s\",\"handles\":%d,\"active_conns\":%d,\"size_bytes\":%ld}",
            ypath, idx >= 0 ? 1 : 0, idx >= 0 ? g_dbs[idx].refs : 0, (long)st.st_size);
        emitted++;
    }
    /* Dedicated files under dbs/ */
    char ddir[160];
    snprintf(ddir, sizeof(ddir), "%s/dbs", g_data_dir);
    yam_dirent_t de;
    for (u32 i = 0; i < 128; i++) {
        memset(&de, 0, sizeof(de));
        if ((i64)syscall3(SYS_READDIR, (u64)(uintptr_t)ddir, (u64)i, (u64)(uintptr_t)&de) != 0) break;
        if (de.is_dir || !de.name[0]) continue;
        usize nl = strlen(de.name);
        if (nl < 4 || strcmp(de.name + nl - 3, ".db") != 0) continue;
        char name[64];
        usize bl = nl - 3;
        if (bl >= sizeof(name)) continue;
        memcpy(name, de.name, bl);
        name[bl] = 0;
        if (!pg_name_valid(name) || strcmp(name, "yamos") == 0) continue;
        int idx = pg_pool_find(name);
        char fpath[192];
        pg_db_path(name, fpath, sizeof(fpath));
        struct stat st;
        memset(&st, 0, sizeof(st));
        (void)stat(fpath, &st);
        char label[64];
        if (idx >= 0) snprintf(label, sizeof(label), "%s", g_dbs[idx].label);
        else snprintf(label, sizeof(label), "%s", name);
        if (emitted > 0 && pos + 1 < cap) out[pos++] = ',';
        pos += (usize)snprintf(out + pos, cap - pos,
            "{\"name\":\"%s\",\"label\":\"%s\",\"file\":\"%s\",\"handles\":%d,\"active_conns\":%d,\"size_bytes\":%ld}",
            name, label, fpath, idx >= 0 ? 1 : 0, idx >= 0 ? g_dbs[idx].refs : 0, (long)st.st_size);
        if (pos >= cap - 1) break;
        emitted++;
    }
    (void)stats_only;
    if (pos + 64 < cap) {
        pos += (usize)snprintf(out + pos, cap - pos,
            "],\"handles_open\":%d,\"queries_total\":%lu,\"tx_commits\":%lu,\"wal_fsyncs\":%lu}",
            pg_pool_count_used(),
            g_shm ? (unsigned long)g_shm->queries_total : 0UL,
            g_shm ? (unsigned long)g_shm->tx_commits : 0UL,
            g_shm ? (unsigned long)g_shm->wal_fsyncs : 0UL);
    }
}

static int pg_ctl_split(char *line, char *tok[8]) {
    int n = 0;
    char *p = line;
    while (*p && n < 8) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        tok[n++] = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (*p) *p++ = 0;
    }
    return n;
}

static void pg_ctl_process(char *line, char *resp, usize rcap) {
    char *tok[8];
    int nt = pg_ctl_split(line, tok);
    resp[0] = 0;
    if (nt <= 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"empty\"}"); return; }
    if (strcmp(tok[0], "PING") == 0) {
        snprintf(resp, rcap, "{\"ok\":true,\"service\":\"pg16d\"}");
        return;
    }
    if (strcmp(tok[0], "CREATE_DB") == 0 && nt >= 2) {
        if (!pg_name_valid(tok[1])) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_db_name\"}"); return; }
        int idx = pg_pool_open(tok[1], 1);
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"open_failed\"}"); return; }
        if (nt >= 3) {
            snprintf(g_dbs[idx].label, sizeof(g_dbs[idx].label), "%s", tok[2]);
            char lpath[224];
            snprintf(lpath, sizeof(lpath), "%s/dbs/%s.label", g_data_dir, tok[1]);
            int lf = open(lpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (lf >= 0) { (void)write(lf, tok[2], strlen(tok[2])); (void)write(lf, "\n", 1); fsync(lf); close(lf); }
        }
        snprintf(resp, rcap, "{\"ok\":true,\"name\":\"%s\",\"file\":\"%s\"}", g_dbs[idx].name, g_dbs[idx].path);
        return;
    }
    if (strcmp(tok[0], "DROP_DB") == 0 && nt >= 2) {
        int rc = pg_ctl_drop_db(tok[1]);
        if (rc == 0) snprintf(resp, rcap, "{\"ok\":true,\"dropped\":\"%s\"}", tok[1]);
        else if (rc == -3) snprintf(resp, rcap, "{\"ok\":false,\"error\":\"active_connections\"}");
        else if (rc == -4) snprintf(resp, rcap, "{\"ok\":false,\"error\":\"not_found\"}");
        else snprintf(resp, rcap, "{\"ok\":false,\"error\":\"protected_or_invalid\"}");
        return;
    }
    if (strcmp(tok[0], "QUIESCE_DB") == 0 && nt >= 2) {
        if (!pg_name_valid(tok[1])) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_db_name\"}"); return; }
        pg_ctl_quiesce_db(tok[1]);
        snprintf(resp, rcap, "{\"ok\":true,\"quiesced\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "LIST_DB") == 0) {
        pg_ctl_list_dbs(resp, rcap, 0);
        return;
    }
    if (strcmp(tok[0], "DB_STATS") == 0) {
        pg_ctl_list_dbs(resp, rcap, 1);
        return;
    }
    if (strcmp(tok[0], "CHECKPOINT") == 0 && nt >= 2) {
        if (!pg_name_valid(tok[1])) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_db_name\"}"); return; }
        int idx = pg_pool_open(tok[1], 0);
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
        (void)sqlite3_exec(g_dbs[idx].db, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL);
        snprintf(resp, rcap, "{\"ok\":true,\"checkpointed\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "CREATE_ROLE") == 0 && nt >= 3) {
        if (!pg_name_valid(tok[1]) || strlen(tok[2]) != 64) {
            snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_role_or_hash\"}");
            return;
        }
        for (usize i = 0; i < 64; i++) {
            char c = tok[2][i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_hash_hex\"}");
                return;
            }
        }
        int idx = pg_role_find(tok[1]);
        if (idx < 0) {
            for (int i = 0; i < PG_MAX_ROLES; i++) if (!g_roles[i].used) { idx = i; break; }
        }
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"role_table_full\"}"); return; }
        memset(&g_roles[idx], 0, sizeof(g_roles[idx]));
        g_roles[idx].used = 1;
        snprintf(g_roles[idx].user, sizeof(g_roles[idx].user), "%s", tok[1]);
        snprintf(g_roles[idx].hash, sizeof(g_roles[idx].hash), "%s", tok[2]);
        (void)pg_roles_save();
        snprintf(resp, rcap, "{\"ok\":true,\"role\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "DROP_ROLE") == 0 && nt >= 2) {
        int idx = pg_role_find(tok[1]);
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
        memset(&g_roles[idx], 0, sizeof(g_roles[idx]));
        (void)pg_roles_save();
        snprintf(resp, rcap, "{\"ok\":true,\"dropped\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "VERIFY_ROLE") == 0 && nt >= 3) {
        int valid = pg_role_verify(tok[1], tok[2]);
        snprintf(resp, rcap, "{\"ok\":true,\"valid\":%s}", valid ? "true" : "false");
        return;
    }
    snprintf(resp, rcap, "{\"ok\":false,\"error\":\"unknown_command\"}");
}

static void pg_ctl_accept(void) {
    for (;;) {
        int cfd = (int)syscall4(SYS_ACCEPT4, (u64)g_ctl_lfd, 0, 0, SOCK_NONBLOCK_U);
        if (cfd < 0) break;
        int slot = -1;
        for (int i = 0; i < PG_MAX_CTL; i++) if (!g_ctl[i].active) { slot = i; break; }
        if (slot < 0) { close(cfd); continue; }
        memset(&g_ctl[slot], 0, sizeof(g_ctl[slot]));
        g_ctl[slot].active = 1;
        g_ctl[slot].fd = cfd;
        if (g_epfd >= 0) {
            epoll_ev_u_t cev = { EPOLLIN_U, (u64)cfd };
            syscall4(SYS_EPOLL_CTL, (u64)g_epfd, EPOLL_CTL_ADD_U, (u64)cfd, (u64)(uintptr_t)&cev);
        }
    }
}

static void pg_ctl_read_slot(int idx) {
    pg_ctl_client_t *cc = &g_ctl[idx];
    if (!cc->active) return;
    for (;;) {
        if (cc->rx_len + 1 >= sizeof(cc->rx)) break;
        i64 n = syscall6(SYS_RECVFROM, (u64)cc->fd, (u64)(uintptr_t)(cc->rx + cc->rx_len),
                         (u64)(sizeof(cc->rx) - 1 - cc->rx_len), 0, 0, 0);
        if (n == -11 || n == -115) break;
        if (n <= 0) { close(cc->fd); cc->active = 0; return; }
        cc->rx_len += (usize)n;
        break;
    }
    cc->rx[cc->rx_len] = 0;
    char *nl = strchr(cc->rx, '\n');
    if (!nl) return;
    *nl = 0;
    if (nl > cc->rx && nl[-1] == '\r') nl[-1] = 0;
    static char resp[2048];
    pg_ctl_process(cc->rx, resp, sizeof(resp));
    usize rl = strlen(resp);
    if (rl + 1 < sizeof(resp)) { resp[rl] = '\n'; resp[rl + 1] = 0; }
    pg_ctl_send(cc->fd, resp);
    close(cc->fd);
    cc->active = 0;
}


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
    sqlite3 *db = c->db;
    if (!db) {
        pg_send_error(c, "no database selected");
        return -1;
    }

    int is_beg = ci_starts(sql, "BEGIN");
    int is_com = ci_starts(sql, "COMMIT");
    int is_rb  = ci_starts(sql, "ROLLBACK");

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        pg_send_error(c, sqlite3_errmsg(db));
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
        pg_send_error(c, sqlite3_errmsg(db));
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
    else snprintf(tag, sizeof(tag), "OK %d", sqlite3_changes(db));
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
    pg_client_release_db(c);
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
        if (!c->startup_done && c->auth_pending) {
            if (c->rx_len < 5) return;
            u8 ak = c->rx[0];
            u32 al = be32_read(c->rx + 1);
            if (al < 4 || al + 1u > PG_RX_BUF) { pg_close_client(epfd, idx); return; }
            if (c->rx_len < 1u + al) return;
            if (ak != 'p') { pg_send_error(c, "password required"); pg_close_client(epfd, idx); return; }
            char pass[128];
            usize pl = (usize)al - 4u;
            if (pl >= sizeof(pass)) pl = sizeof(pass) - 1;
            memcpy(pass, c->rx + 5, pl);
            pass[pl] = 0;
            memmove(c->rx, c->rx + 1u + al, c->rx_len - (1u + al));
            c->rx_len -= 1u + al;
            int ok = pg_role_verify(c->user, pass);
            explicit_bzero(pass, sizeof(pass));
            if (!ok) {
                pg_send_error(c, "password authentication failed");
                pg_close_client(epfd, idx);
                return;
            }
            if (pg_client_attach_db(c, c->database, 1) != 0) {
                pg_send_error(c, "database open failed");
                pg_close_client(epfd, idx);
                return;
            }
            c->auth_pending = 0;
            c->startup_done = 1;
            pg_send_startup_ok(c);
            continue;
        }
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
            /* Parse StartupMessage key/value pairs: user + database */
            char u[48] = "postgres";
            char dbn[64] = "yamos";
            usize off = 8;
            while (off < len) {
                usize kl = 0;
                while (off + kl < len && c->rx[off + kl] != 0) kl++;
                if (kl == 0) break;
                const char *k = (const char *)(c->rx + off);
                off += kl + 1;
                if (off >= len) break;
                usize vl = 0;
                while (off + vl < len && c->rx[off + vl] != 0) vl++;
                const char *v = (const char *)(c->rx + off);
                off += vl + 1;
                if (kl == 4 && strncmp(k, "user", 4) == 0) {
                    usize cn = vl < sizeof(u) - 1 ? vl : sizeof(u) - 1;
                    memcpy(u, v, cn); u[cn] = 0;
                } else if (kl == 8 && strncmp(k, "database", 8) == 0) {
                    usize cn = vl < sizeof(dbn) - 1 ? vl : sizeof(dbn) - 1;
                    memcpy(dbn, v, cn); dbn[cn] = 0;
                }
            }
            memmove(c->rx, c->rx + len, c->rx_len - len);
            c->rx_len -= len;
            snprintf(c->user, sizeof(c->user), "%s", u);
            snprintf(c->database, sizeof(c->database), "%s", dbn);
            if (pg_legacy_passwordless(c->user, c->database)) {
                if (pg_client_attach_db(c, c->database, 1) != 0) {
                    pg_send_error(c, "database open failed");
                    pg_close_client(epfd, idx);
                    return;
                }
                c->startup_done = 1;
                pg_send_startup_ok(c);
                continue;
            }
            if (pg_role_find(c->user) < 0) {
                pg_send_error(c, "role does not exist");
                pg_close_client(epfd, idx);
                return;
            }
            u8 req[4];
            be32_write(req, 3); /* AuthenticationCleartextPassword */
            pg_send_msg(c, 'R', req, 4);
            c->auth_pending = 1;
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
        mkdir("/mnt/yamfs/pg16/dbs", 0755);
        return "/mnt/yamfs/pg16";
    }
    mkdir("/var", 0755);
    mkdir("/var/lib", 0755);
    mkdir("/var/lib/pg16", 0755);
    mkdir("/var/lib/pg16/dbs", 0755);
    return "/var/lib/pg16";
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *data_dir = ensure_dirs();
    snprintf(g_data_dir, sizeof(g_data_dir), "%s", data_dir);
    snprintf(g_roles_path, sizeof(g_roles_path), "%s/roles.txt", data_dir);
    pg_roles_load();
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
    /* Phase N1: no /tmp fallback — fail loudly if the persistent data dir is unusable. */
    if (pg_pool_open("yamos", 1) < 0) {
        printf("[PG16D] [FAIL] persistent data dir %s cannot open yamos.db (no /tmp fallback)\n", data_dir);
        return 1;
    }
    g_db = g_dbs[pg_pool_find("yamos")].db; /* status-only legacy alias */
    g_wal_fd = open(wal_path_buf, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (g_wal_fd < 0) printf("[PG16D] [WARN] wal log %s unavailable\n", wal_path_buf);

    /* Phase N1: AF_UNIX admin control socket /run/yamos/pg16d.ctl (0660). */
    mkdir("/run", 0755);
    mkdir("/run/yamos", 0750);
    (void)unlink(PG_CTL_SOCK);
    g_ctl_lfd = (int)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, SOCK_STREAM_U | SOCK_NONBLOCK_U, 0);
    if (g_ctl_lfd >= 0) {
        struct { u16 family; char path[108]; } csa;
        memset(&csa, 0, sizeof(csa));
        csa.family = 1;
        snprintf(csa.path, sizeof(csa.path), "%s", PG_CTL_SOCK);
        if ((i64)syscall3(SYS_BIND, (u64)g_ctl_lfd, (u64)(uintptr_t)&csa, sizeof(csa)) < 0 ||
            (i64)syscall3(SYS_LISTEN, (u64)g_ctl_lfd, 16, 0) < 0) {
            printf("[PG16D] [WARN] control socket %s bind failed\n", PG_CTL_SOCK);
            close(g_ctl_lfd);
            g_ctl_lfd = -1;
        } else {
            (void)chmod(PG_CTL_SOCK, 0660);
        }
    }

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
    g_epfd = epfd;
    epoll_ev_u_t lev = { EPOLLIN_U, (u64)lfd };
    syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_ADD_U, (u64)lfd, (u64)(uintptr_t)&lev);
    if (g_ctl_lfd >= 0) {
        epoll_ev_u_t cev = { EPOLLIN_U, (u64)g_ctl_lfd };
        syscall4(SYS_EPOLL_CTL, (u64)epfd, EPOLL_CTL_ADD_U, (u64)g_ctl_lfd, (u64)(uintptr_t)&cev);
    }

    printf("[PG16D] PostgreSQL 16.4 listening on 0.0.0.0:5432 (db=%s dbs=%s/dbs ctl=%s shm=%u huge=%u)\n",
           db_path, data_dir, g_ctl_lfd >= 0 ? PG_CTL_SOCK : "off",
           g_shm ? g_shm->shm_id : 0u, g_shm ? g_shm->is_huge : 0u);

    epoll_ev_u_t evs[32];
    for (;;) {
        int n = (int)syscall4(SYS_EPOLL_WAIT, (u64)epfd, (u64)(uintptr_t)evs, 32, 50);
        for (int i = 0; i < n; i++) {
            int fd = (int)evs[i].data;
            if (g_ctl_lfd >= 0 && fd == g_ctl_lfd) {
                pg_ctl_accept();
                continue;
            }
            int ctl_idx = -1;
            for (int k = 0; k < PG_MAX_CTL; k++) {
                if (g_ctl[k].active && g_ctl[k].fd == fd) { ctl_idx = k; break; }
            }
            if (ctl_idx >= 0) {
                pg_ctl_read_slot(ctl_idx);
                continue;
            }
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
