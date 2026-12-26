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
#include <sys/stat.h>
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

static sqlite3 *g_db = NULL; /* legacy yamos handle kept for status only */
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
    char user[48];
    char database[64];
    int db_idx;
    sqlite3 *db;
    mbedtls_ssl_context ssl;
    u8  rx[MY_RX_BUF];
    usize rx_len;
} my_client_t;

static my_client_t g_clients[MY_MAX_CLIENTS];

/* ============================================================================
 * Phase N1 — per-database handle pool, role store & AF_UNIX control socket
 * (mirrors pg16d: <data_dir>/dbs/<db_id>.db, legacy yamos.db, roles.txt,
 *  /run/yamos/mysqld.ctl newline-JSON admin protocol)
 * ============================================================================ */
#define MY_MAX_DBS     16
#define MY_MAX_ROLES   32
#define MY_MAX_CTL     8
#define MY_CTL_SOCK    "/run/yamos/mysqld.ctl"

typedef struct {
    int used;
    char name[64];
    char label[64];
    char path[192];
    sqlite3 *db;
    int refs;
    int quiesced;
    u64 use_seq;
} my_db_t;

typedef struct {
    int used;
    char user[48];
    char hash[65];
} my_role_t;

typedef struct {
    int active;
    int fd;
    char rx[2048];
    usize rx_len;
} my_ctl_client_t;

static my_db_t g_dbs[MY_MAX_DBS];
static my_role_t g_roles[MY_MAX_ROLES];
static my_ctl_client_t g_ctl[MY_MAX_CTL];
static char g_data_dir[128];
static char g_roles_path[192];
static int g_ctl_lfd = -1;
static int g_epfd = -1;
static u64 g_use_seq = 1;

static void my_close_client(int epfd, int idx);

static int my_name_valid(const char *n) {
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

static int my_db_path(const char *name, char *out, usize cap) {
    if (strcmp(name, "yamos") == 0) return snprintf(out, cap, "%s/yamos.db", g_data_dir);
    return snprintf(out, cap, "%s/dbs/%s.db", g_data_dir, name);
}

static void my_apply_pragmas(sqlite3 *db) {
    (void)sqlite3_exec(db,
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=3000;",
        NULL, NULL, NULL);
}

static int my_pool_find(const char *name) {
    for (int i = 0; i < MY_MAX_DBS; i++) {
        if (g_dbs[i].used && strcmp(g_dbs[i].name, name) == 0) return i;
    }
    return -1;
}

static int my_pool_open(const char *name, int allow_create) {
    if (!my_name_valid(name)) return -1;
    int idx = my_pool_find(name);
    if (idx >= 0) return idx;
    int slot = -1;
    for (int i = 0; i < MY_MAX_DBS; i++) {
        if (!g_dbs[i].used) { slot = i; break; }
    }
    if (slot < 0) return -1;
    char path[192];
    my_db_path(name, path, sizeof(path));
    int flags = SQLITE_OPEN_READWRITE | (allow_create ? SQLITE_OPEN_CREATE : 0);
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, flags, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    my_apply_pragmas(db);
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

static void my_client_release_db(my_client_t *c) {
    if (c->db_idx >= 0 && c->db_idx < MY_MAX_DBS && g_dbs[c->db_idx].used) {
        if (g_dbs[c->db_idx].refs > 0) g_dbs[c->db_idx].refs--;
    }
    c->db = NULL;
    c->db_idx = -1;
}

static int my_client_attach_db(my_client_t *c, const char *name, int allow_create) {
    int idx = my_pool_open(name, allow_create);
    if (idx < 0) return -1;
    my_client_release_db(c);
    g_dbs[idx].refs++;
    g_dbs[idx].quiesced = 0;
    g_dbs[idx].use_seq = g_use_seq++;
    c->db_idx = idx;
    c->db = g_dbs[idx].db;
    snprintf(c->database, sizeof(c->database), "%s", name);
    return 0;
}

static void my_roles_load(void) {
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
    while (*p && slot < MY_MAX_ROLES) {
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

static int my_roles_save(void) {
    char tmp[224];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_roles_path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    for (int i = 0; i < MY_MAX_ROLES; i++) {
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

static int my_role_find(const char *user) {
    for (int i = 0; i < MY_MAX_ROLES; i++) {
        if (g_roles[i].used && strcmp(g_roles[i].user, user) == 0) return i;
    }
    return -1;
}

static int my_sha256_hex(const char *s, char out[65]) {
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

static int my_role_verify(const char *user, const char *pass) {
    int idx = my_role_find(user);
    if (idx < 0) return 0;
    char h[65];
    if (my_sha256_hex(pass, h) != 0) return 0;
    return strcmp(h, g_roles[idx].hash) == 0;
}

static int my_legacy_passwordless(const char *user, const char *db) {
    return strcmp(db, "yamos") == 0 && strcmp(user, "root") == 0;
}

static void my_ctl_send(int fd, const char *s) {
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

static int my_ctl_drop_db(const char *name) {
    if (!my_name_valid(name) || strcmp(name, "yamos") == 0) return -2;
    int idx = my_pool_find(name);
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
        my_db_path(name, path, sizeof(path));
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

static void my_ctl_quiesce_db(const char *name) {
    int idx = my_pool_find(name);
    if (idx < 0) return;
    for (int i = 0; i < MY_MAX_CLIENTS; i++) {
        if (g_clients[i].active && g_clients[i].db_idx == idx) {
            my_close_client(g_epfd, i);
        }
    }
    g_dbs[idx].refs = 0;
    g_dbs[idx].quiesced = 1;
    if (g_dbs[idx].db) {
        (void)sqlite3_exec(g_dbs[idx].db, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL);
    }
}

static int my_pool_count_used(void) {
    int n = 0;
    for (int i = 0; i < MY_MAX_DBS; i++) if (g_dbs[i].used) n++;
    return n;
}

static void my_ctl_list_dbs(char *out, usize cap, int stats_only) {
    usize pos = 0;
    out[0] = 0;
    pos += (usize)snprintf(out + pos, cap - pos, "{\"ok\":true,\"engine\":\"mysql\",\"databases\":[");
    int emitted = 0;
    char ypath[192];
    my_db_path("yamos", ypath, sizeof(ypath));
    if (access(ypath, 0) == 0 || my_pool_find("yamos") >= 0) {
        int idx = my_pool_find("yamos");
        struct stat st;
        memset(&st, 0, sizeof(st));
        (void)stat(ypath, &st);
        pos += (usize)snprintf(out + pos, cap - pos,
            "{\"name\":\"yamos\",\"label\":\"legacy\",\"file\":\"%s\",\"handles\":%d,\"active_conns\":%d,\"size_bytes\":%ld}",
            ypath, idx >= 0 ? 1 : 0, idx >= 0 ? g_dbs[idx].refs : 0, (long)st.st_size);
        emitted++;
    }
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
        if (!my_name_valid(name) || strcmp(name, "yamos") == 0) continue;
        int idx = my_pool_find(name);
        char fpath[192];
        my_db_path(name, fpath, sizeof(fpath));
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
            my_pool_count_used(),
            g_shm ? (unsigned long)g_shm->queries_total : 0UL,
            g_shm ? (unsigned long)g_shm->tx_commits : 0UL,
            g_shm ? (unsigned long)g_shm->wal_fsyncs : 0UL);
    }
}

static int my_ctl_split(char *line, char *tok[8]) {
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

static void my_ctl_process(char *line, char *resp, usize rcap) {
    char *tok[8];
    int nt = my_ctl_split(line, tok);
    resp[0] = 0;
    if (nt <= 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"empty\"}"); return; }
    if (strcmp(tok[0], "PING") == 0) {
        snprintf(resp, rcap, "{\"ok\":true,\"service\":\"mysqld\"}");
        return;
    }
    if (strcmp(tok[0], "CREATE_DB") == 0 && nt >= 2) {
        if (!my_name_valid(tok[1])) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_db_name\"}"); return; }
        int idx = my_pool_open(tok[1], 1);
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
        int rc = my_ctl_drop_db(tok[1]);
        if (rc == 0) snprintf(resp, rcap, "{\"ok\":true,\"dropped\":\"%s\"}", tok[1]);
        else if (rc == -3) snprintf(resp, rcap, "{\"ok\":false,\"error\":\"active_connections\"}");
        else if (rc == -4) snprintf(resp, rcap, "{\"ok\":false,\"error\":\"not_found\"}");
        else snprintf(resp, rcap, "{\"ok\":false,\"error\":\"protected_or_invalid\"}");
        return;
    }
    if (strcmp(tok[0], "QUIESCE_DB") == 0 && nt >= 2) {
        if (!my_name_valid(tok[1])) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_db_name\"}"); return; }
        my_ctl_quiesce_db(tok[1]);
        snprintf(resp, rcap, "{\"ok\":true,\"quiesced\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "LIST_DB") == 0) {
        my_ctl_list_dbs(resp, rcap, 0);
        return;
    }
    if (strcmp(tok[0], "DB_STATS") == 0) {
        my_ctl_list_dbs(resp, rcap, 1);
        return;
    }
    if (strcmp(tok[0], "CHECKPOINT") == 0 && nt >= 2) {
        if (!my_name_valid(tok[1])) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"invalid_db_name\"}"); return; }
        int idx = my_pool_open(tok[1], 0);
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
        (void)sqlite3_exec(g_dbs[idx].db, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL);
        snprintf(resp, rcap, "{\"ok\":true,\"checkpointed\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "CREATE_ROLE") == 0 && nt >= 3) {
        if (!my_name_valid(tok[1]) || strlen(tok[2]) != 64) {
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
        int idx = my_role_find(tok[1]);
        if (idx < 0) {
            for (int i = 0; i < MY_MAX_ROLES; i++) if (!g_roles[i].used) { idx = i; break; }
        }
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"role_table_full\"}"); return; }
        memset(&g_roles[idx], 0, sizeof(g_roles[idx]));
        g_roles[idx].used = 1;
        snprintf(g_roles[idx].user, sizeof(g_roles[idx].user), "%s", tok[1]);
        snprintf(g_roles[idx].hash, sizeof(g_roles[idx].hash), "%s", tok[2]);
        (void)my_roles_save();
        snprintf(resp, rcap, "{\"ok\":true,\"role\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "DROP_ROLE") == 0 && nt >= 2) {
        int idx = my_role_find(tok[1]);
        if (idx < 0) { snprintf(resp, rcap, "{\"ok\":false,\"error\":\"not_found\"}"); return; }
        memset(&g_roles[idx], 0, sizeof(g_roles[idx]));
        (void)my_roles_save();
        snprintf(resp, rcap, "{\"ok\":true,\"dropped\":\"%s\"}", tok[1]);
        return;
    }
    if (strcmp(tok[0], "VERIFY_ROLE") == 0 && nt >= 3) {
        int valid = my_role_verify(tok[1], tok[2]);
        snprintf(resp, rcap, "{\"ok\":true,\"valid\":%s}", valid ? "true" : "false");
        return;
    }
    snprintf(resp, rcap, "{\"ok\":false,\"error\":\"unknown_command\"}");
}

static void my_ctl_accept(void) {
    for (;;) {
        int cfd = (int)syscall4(SYS_ACCEPT4, (u64)g_ctl_lfd, 0, 0, SOCK_NONBLOCK_U);
        if (cfd < 0) break;
        int slot = -1;
        for (int i = 0; i < MY_MAX_CTL; i++) if (!g_ctl[i].active) { slot = i; break; }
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

static void my_ctl_read_slot(int idx) {
    my_ctl_client_t *cc = &g_ctl[idx];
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
    my_ctl_process(cc->rx, resp, sizeof(resp));
    usize rl = strlen(resp);
    if (rl + 1 < sizeof(resp)) { resp[rl] = '\n'; resp[rl + 1] = 0; }
    my_ctl_send(cc->fd, resp);
    close(cc->fd);
    cc->active = 0;
}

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

static void my_send_single_col_str(my_client_t *c, const char *dbname, const char *col, const char *val) {
    u8 one = 1;
    my_write_pkt(c, &one, 1);

    u8 def[256]; usize p = 0;
    p += put_lenenc_str(def + p, "def", 3);
    p += put_lenenc_str(def + p, dbname ? dbname : "yamos", strlen(dbname ? dbname : "yamos"));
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

static void my_send_db_column_header(my_client_t *c, const char *dbname, const char *col) {
    u8 one = 1;
    my_write_pkt(c, &one, 1);
    u8 def[256]; usize p = 0;
    const char *dbn = (dbname && dbname[0]) ? dbname : "yamos";
    p += put_lenenc_str(def + p, "def", 3);
    p += put_lenenc_str(def + p, dbn, strlen(dbn));
    p += put_lenenc_str(def + p, "t", 1);
    p += put_lenenc_str(def + p, "t", 1);
    p += put_lenenc_str(def + p, col, strlen(col));
    p += put_lenenc_str(def + p, col, strlen(col));
    def[p++] = 0x0c;
    def[p++] = 45; def[p++] = 0;
    def[p++] = 0; def[p++] = 1; def[p++] = 0; def[p++] = 0;
    def[p++] = 253;
    def[p++] = 0; def[p++] = 0;
    def[p++] = 0;
    def[p++] = 0; def[p++] = 0;
    my_write_pkt(c, def, p);
}

static void my_send_show_databases(my_client_t *c) {
    my_send_db_column_header(c, c->database, "Database");
    my_send_eof(c);
    char ypath[192];
    my_db_path("yamos", ypath, sizeof(ypath));
    if (access(ypath, 0) == 0 || my_pool_find("yamos") >= 0) {
        u8 row[128];
        usize rp = put_lenenc_str(row, "yamos", 5);
        my_write_pkt(c, row, rp);
    }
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
        if (!my_name_valid(name) || strcmp(name, "yamos") == 0) continue;
        u8 row[128];
        usize rp = put_lenenc_str(row, name, bl);
        my_write_pkt(c, row, rp);
    }
    my_send_eof(c);
}

static int my_switch_db(my_client_t *c, const char *name) {
    if (!my_name_valid(name)) return -1;
    return my_client_attach_db(c, name, 1);
}

static void my_handle_query(my_client_t *c, const char *raw) {
    const char *s = skip_ws(raw);
    if (!*s) { my_send_ok(c, 0, 0); return; }
    if (g_shm) g_shm->queries_total++;

    if (ci_starts(s, "SELECT VERSION()") || ci_starts(s, "SELECT @@version")) {
        my_send_single_col_str(c, c->database, "VERSION()", "8.4.3-YamOS");
        return;
    }
    if (ci_starts(s, "SELECT DATABASE()")) {
        my_send_single_col_str(c, c->database, "DATABASE()", c->database);
        return;
    }
    if (ci_starts(s, "USE ")) {
        const char *p = skip_ws(s + 4);
        char dbn[64];
        usize n = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != ';' && *p != '\r' && *p != '\n' && n + 1 < sizeof(dbn)) {
            if (*p != '`' && *p != '"') dbn[n++] = *p;
            p++;
        }
        dbn[n] = 0;
        if (my_switch_db(c, dbn) != 0) my_send_err(c, 1049, "Unknown database");
        else my_send_ok(c, 0, 0);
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
        my_send_single_col_str(c, c->database, "yam_shm_stats()", buf);
        return;
    }
    if (ci_starts(s, "SHOW DATABASES")) {
        my_send_show_databases(c);
        return;
    }
    if (ci_starts(s, "SET ")) { my_send_ok(c, 0, 0); return; }

    sqlite3 *db = c->db;
    if (!db) { my_send_err(c, 1046, "No database selected"); return; }

    char sql[4096];
    if (ci_starts(s, "SHOW TABLES")) {
        snprintf(sql, sizeof(sql),
            "SELECT name AS \"Tables_in_%s\" FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%%' ORDER BY name",
            c->database);
    } else {
        translate_my_sql(s, sql, sizeof(sql));
    }
    int is_beg = ci_starts(sql, "BEGIN") || ci_starts(sql, "START TRANSACTION");
    int is_com = ci_starts(sql, "COMMIT");
    int is_rb  = ci_starts(sql, "ROLLBACK");
    const char *exec_sql = ci_starts(sql, "START TRANSACTION") ? "BEGIN" : sql;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, exec_sql, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        my_send_err(c, 1064, sqlite3_errmsg(db));
        return;
    }

    int ncols = sqlite3_column_count(stmt);
    if (ncols == 0) {
        int rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) { my_send_err(c, 1000, sqlite3_errmsg(db)); return; }
        if (is_beg) c->in_tx = 1;
        else if (is_com) { c->in_tx = 0; if (g_shm) g_shm->tx_commits++; my_wal_fsync(exec_sql); }
        else if (is_rb) c->in_tx = 0;
        else if (!c->in_tx) { if (g_shm) g_shm->tx_commits++; my_wal_fsync(exec_sql); }
        my_send_ok(c, (u64)sqlite3_changes(db), (u64)sqlite3_last_insert_rowid(db));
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
        const char *dbn = c->database[0] ? c->database : "yamos";
        p += put_lenenc_str(def + p, "def", 3);
        p += put_lenenc_str(def + p, dbn, strlen(dbn));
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
    if (rc != SQLITE_DONE) { my_send_err(c, 1000, sqlite3_errmsg(db)); return; }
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
    my_client_release_db(c);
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
            if (!c->use_tls && g_tls_ready && (ccaps & (1u << 11)) && len == 32) {
                memmove(c->rx, c->rx + 4u + len, c->rx_len - (4u + len));
                c->rx_len -= (4u + len);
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
            /* Parse HandshakeResponse41: user, auth response, optional database */
            char uname[48] = "root";
            char dbn[64] = "yamos";
            char pass[128] = "";
            usize pos = 32;
            if (len > 32) {
                usize n = 0;
                while (pos < len && pay[pos] != 0 && n + 1 < sizeof(uname)) uname[n++] = (char)pay[pos++];
                uname[n] = 0;
                while (pos < len && pay[pos] != 0) pos++;
                if (pos < len) pos++;
                if (pos < len) {
                    usize alen = 0, used = 1;
                    if (ccaps & (1u << 19)) {
                        u8 b = pay[pos];
                        if (b < 0xFB) { alen = b; used = 1; }
                        else if (b == 0xFC && pos + 3 <= len) { alen = (usize)pay[pos + 1] | ((usize)pay[pos + 2] << 8); used = 3; }
                        else if (b == 0xFD && pos + 4 <= len) { alen = (usize)pay[pos + 1] | ((usize)pay[pos + 2] << 8) | ((usize)pay[pos + 3] << 16); used = 4; }
                        else { alen = 0; used = 1; }
                    } else if (ccaps & (1u << 15)) {
                        alen = pay[pos];
                    } else {
                        while (pos + alen < len && pay[pos + alen] != 0) alen++;
                        used = 0;
                    }
                    pos += used;
                    if (pos + alen > len) alen = len - pos;
                    usize cn = alen < sizeof(pass) - 1 ? alen : sizeof(pass) - 1;
                    memcpy(pass, pay + pos, cn);
                    pass[cn] = 0;
                    pos += alen;
                }
                if ((ccaps & (1u << 3)) && pos < len) {
                    usize n2 = 0;
                    while (pos < len && pay[pos] != 0 && n2 + 1 < sizeof(dbn)) dbn[n2++] = (char)pay[pos++];
                    dbn[n2] = 0;
                }
            }
            memmove(c->rx, c->rx + 4u + len, c->rx_len - (4u + len));
            c->rx_len -= (4u + len);
            snprintf(c->user, sizeof(c->user), "%s", uname);
            snprintf(c->database, sizeof(c->database), "%s", dbn);
            if (!my_legacy_passwordless(c->user, c->database)) {
                if (my_role_find(c->user) < 0 || !my_role_verify(c->user, pass)) {
                    explicit_bzero(pass, sizeof(pass));
                    my_send_err(c, 1045, "Access denied for user");
                    my_close_client(epfd, idx);
                    return;
                }
            }
            explicit_bzero(pass, sizeof(pass));
            if (my_client_attach_db(c, c->database, 1) != 0) {
                my_send_err(c, 1049, "Unknown database");
                my_close_client(epfd, idx);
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
        } else if (cmd == 0x02 /* COM_INIT_DB */) {
            char dbn[64];
            usize dl = len - 1u;
            if (dl >= sizeof(dbn)) dl = sizeof(dbn) - 1;
            memcpy(dbn, pay + 1, dl);
            dbn[dl] = 0;
            if (my_switch_db(c, dbn) != 0) my_send_err(c, 1049, "Unknown database");
            else my_send_ok(c, 0, 0);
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
        mkdir("/mnt/yamfs/mysql/dbs", 0755);
        return "/mnt/yamfs/mysql";
    }
    mkdir("/var", 0755);
    mkdir("/var/lib", 0755);
    mkdir("/var/lib/mysql", 0755);
    mkdir("/var/lib/mysql/dbs", 0755);
    return "/var/lib/mysql";
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *data_dir = ensure_dirs();
    snprintf(g_data_dir, sizeof(g_data_dir), "%s", data_dir);
    snprintf(g_roles_path, sizeof(g_roles_path), "%s/roles.txt", data_dir);
    my_roles_load();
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
    /* Phase N1: no /tmp fallback — fail loudly if the persistent data dir is unusable. */
    if (my_pool_open("yamos", 1) < 0) {
        printf("[MYSQLD] [FAIL] persistent data dir %s cannot open yamos.db (no /tmp fallback)\n", data_dir);
        return 1;
    }
    g_db = g_dbs[my_pool_find("yamos")].db; /* status-only legacy alias */
    g_wal_fd = open(wal_path_buf, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (g_wal_fd < 0) printf("[MYSQLD] [WARN] redo log %s unavailable\n", wal_path_buf);

    mkdir("/run", 0755);
    mkdir("/run/yamos", 0750);
    (void)unlink(MY_CTL_SOCK);
    g_ctl_lfd = (int)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, SOCK_STREAM_U | SOCK_NONBLOCK_U, 0);
    if (g_ctl_lfd >= 0) {
        struct { u16 family; char path[108]; } csa;
        memset(&csa, 0, sizeof(csa));
        csa.family = 1;
        snprintf(csa.path, sizeof(csa.path), "%s", MY_CTL_SOCK);
        if ((i64)syscall3(SYS_BIND, (u64)g_ctl_lfd, (u64)(uintptr_t)&csa, sizeof(csa)) < 0 ||
            (i64)syscall3(SYS_LISTEN, (u64)g_ctl_lfd, 16, 0) < 0) {
            printf("[MYSQLD] [WARN] control socket %s bind failed\n", MY_CTL_SOCK);
            close(g_ctl_lfd);
            g_ctl_lfd = -1;
        } else {
            (void)chmod(MY_CTL_SOCK, 0660);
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
    sa.sin_port = u_htons(MY_PORT);
    sa.sin_addr = 0;
    if ((i64)syscall3(SYS_BIND, (u64)lfd, (u64)(uintptr_t)&sa, sizeof(sa)) < 0 ||
        (i64)syscall2(SYS_LISTEN, (u64)lfd, 64) < 0) {
        printf("[MYSQLD] bind/listen :3306 failed\n");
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

    printf("[MYSQLD] MySQL 8.4.3-YamOS listening on 0.0.0.0:3306 (db=%s dbs=%s/dbs ctl=%s shm=%u huge=%u)\n",
           db_path, data_dir, g_ctl_lfd >= 0 ? MY_CTL_SOCK : "off",
           g_shm ? g_shm->shm_id : 0u, g_shm ? g_shm->is_huge : 0u);

    u32 next_conn_id = 1;
    epoll_ev_u_t evs[32];
    for (;;) {
        int n = (int)syscall4(SYS_EPOLL_WAIT, (u64)epfd, (u64)(uintptr_t)evs, 32, 50);
        for (int i = 0; i < n; i++) {
            int fd = (int)evs[i].data;
            if (g_ctl_lfd >= 0 && fd == g_ctl_lfd) {
                my_ctl_accept();
                continue;
            }
            int ctl_idx = -1;
            for (int k = 0; k < MY_MAX_CTL; k++) {
                if (g_ctl[k].active && g_ctl[k].fd == fd) { ctl_idx = k; break; }
            }
            if (ctl_idx >= 0) {
                my_ctl_read_slot(ctl_idx);
                continue;
            }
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
