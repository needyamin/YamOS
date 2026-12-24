/* ============================================================================
 * YamOS — Authenticated Web Admin Dashboard REST API (/api/admin/...)
 *
 * Pure integer Ring-0 C11 (-mno-sse -mno-red-zone -mcmodel=kernel).
 * Every mutating route requires:
 *   1. Valid CSPRNG-backed admin session cookie (`yam_admin_sid`)
 *   2. Matching `X-Yam-CSRF` header
 *   3. Audit log entry via audit_log() + klog_event()
 * ============================================================================ */
#include "admin_api.h"

#include "../../../include/yamos_version.h"
#include "../../../arch/x86_64/power.h"
#include "../../../drivers/block/block.h"
#include "../../../drivers/timer/pit.h"
#include "../../../fs/elf.h"
#include "../../../fs/vfs.h"
#include "../../../lib/klog.h"
#include "../../../lib/kprintf.h"
#include "../../../lib/string.h"
#include "../../../mem/pmm.h"
#include "../../../net/net.h"
#include "../../../net/yamfilter/yamfilter.h"
#include "../../../nexus/graph.h"
#include "../../../sched/sched.h"
#include "../../../sched/wait.h"
#include "../../../security/audit.h"
#include "../../bin/service_manager.h"
#include "../config/yamos_config.h"
#include "../ypkg/ypkg.h"

extern void devfs_rng_bytes(u8 *out, usize len);
extern void devfs_rng_get_stats(u64 *reseeds, u64 *virtio_b, u64 *rdrand_b,
                                u64 *rdseed_b, bool *health_ok);

#define ADMIN_MAX_SESSIONS   8
#define ADMIN_MAX_RATE_IPS   16
#define ADMIN_SESSION_TTL_MS (30ULL * 60ULL * 1000ULL)
#define ADMIN_MAX_FAILS      5u
#define ADMIN_LOCKOUT_MS     30000ULL
#define ADMIN_FLOOD_WIN_MS   10000ULL
#define ADMIN_FLOOD_MAX_REQ  150u
#define ADMIN_CONF_PATH      "/etc/yamos/admin.conf"

#define ADMIN_JSON_CAP       65536
#define ADMIN_FS_READ_MAX    32768
#define ADMIN_AUDIT_TAIL_MAX 16384
#define ADMIN_EXEC_OUT_MAX   12288
#define ADMIN_EXEC_PATH      "/tmp/.admin_exec.out"
#define ADMIN_SQL_IN_PATH    "/tmp/.admin_sql.in"
#define ADMIN_DB_OUT_PATH    "/tmp/.admin_db.out"
#define ADMIN_YSBASE_CONF    "/etc/yamos/ysbase.conf"
#define ADMIN_SITES_DIR      "/etc/yamos/sites"
#define ADMIN_YAMWEB_RELOAD  "/etc/yamos/yamweb.reload"
#define ADMIN_DB_OUT_MAX     51200
#define ADMIN_SQL_IN_MAX     12000
#define ADMIN_ENV_MAX        8192

#define VFS_O_RDONLY 0u
#define VFS_O_WRONLY 1u
#define VFS_O_CREAT  0x0040u
#define VFS_O_TRUNC  0x0200u

typedef struct {
    bool active;
    char sid[65];   /* 256-bit hex */
    char csrf[33];  /* 128-bit hex */
    char user[YAM_ACCOUNT_NAME_MAX];
    u32  uid;
    u32  client_ip;
    u64  created_ms;
    u64  last_ms;
} admin_session_t;

typedef struct {
    bool active;
    u32  ip;
    u32  login_fails;
    u64  lockout_until_ms;
    u64  req_win_ms;
    u32  req_count;
    u64  last_seen_ms;
} admin_ip_rate_t;

static admin_session_t g_sessions[ADMIN_MAX_SESSIONS];
static admin_ip_rate_t g_rates[ADMIN_MAX_RATE_IPS];
static char g_canon1[256];
static char g_canon2[256];
static char g_parent[256];
static char g_conf_buf[256];

/* Static scratch buffers (safe: httpd_run processes requests sequentially) */
static char g_json[ADMIN_JSON_CAP];
static char g_fs_buf[ADMIN_FS_READ_MAX + 1];
static char g_audit_buf[ADMIN_AUDIT_TAIL_MAX + 1];
static char g_exec_buf[ADMIN_EXEC_OUT_MAX + 1];
static char g_db_out[ADMIN_DB_OUT_MAX + 1];
static char g_sql_in[ADMIN_SQL_IN_MAX + 1];
static char g_env_buf[ADMIN_ENV_MAX + 1];
static char g_toml_buf[8192];
static char g_site_key[64];
static char g_app_bins[16][128];
static char g_ys_host[96];
static char g_ys_user[48];
static char g_ys_db[48];
static char g_ys_port_str[16];
static char g_lim_str[16];
static char g_off_str[16];
static char g_db_engine[24];
static char g_db_file[224];
static char g_db_table[80];
static char g_site_host[96];
static char g_site_app[160];
static char g_site_up[96];
static char g_site_drv[24];
static char g_site_dsn[224];
static char g_site_tls[16];
static char g_site_waf[16];
static char g_site_rl[24];
static char g_site_doc[160];
static char g_site_toml[160];
static char g_site_env[192];
static char g_site_sqlpath[224];
static sched_task_snapshot_t g_tasks[128];
static net_sock_info_t g_socks[64];
static yam_yfw_rule_t g_yfw_rules[YFW_MAX_RULES];
static yam_account_t g_accts[32];
static vfs_mount_info_t g_mounts[24];
static ypkg_index_row_t g_pkgs[64];
static u32 g_pkg_count = 0;

/* Scratch string buffers for handlers (avoid large stack allocations) */
static char g_s1[256];
static char g_s2[256];
static char g_s3[256];
static char g_s4[256];
static char g_s5[256];
static char g_s6[256];
static char g_pw[128];
static char g_totp[32];
static char g_content_in[HTTPD_BODY_IN_MAX + 1];

/* ---- Constant-time helpers & CSPRNG hex ---- */

static void secure_zero(void *p, usize n) {
    volatile u8 *v = (volatile u8 *)p;
    while (n--) *v++ = 0;
}

static bool ct_streq(const char *a, const char *b) {
    if (!a || !b) return false;
    usize la = strlen(a);
    usize lb = strlen(b);
    if (la != lb || la == 0) return false;
    u8 diff = 0;
    for (usize i = 0; i < la; i++) {
        diff |= (u8)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static void bytes_to_hex(const u8 *src, usize n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (usize i = 0; i < n; i++) {
        out[i * 2]     = hx[(src[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[src[i] & 0xF];
    }
    out[n * 2] = 0;
}

/* ---- Safe bounded JSON builder ---- */

typedef struct {
    char  *buf;
    usize  cap;
    usize  len;
} jbuf_t;

static void jb_init(jbuf_t *jb, char *buf, usize cap) {
    jb->buf = buf;
    jb->cap = cap;
    jb->len = 0;
    if (cap > 0) buf[0] = 0;
}

static void jb_ch(jbuf_t *jb, char c) {
    if (jb->len + 1 < jb->cap) {
        jb->buf[jb->len++] = c;
        jb->buf[jb->len] = 0;
    }
}

static void jb_raw(jbuf_t *jb, const char *s) {
    if (!s) return;
    while (*s && jb->len + 1 < jb->cap) {
        jb->buf[jb->len++] = *s++;
    }
    if (jb->cap > 0) jb->buf[jb->len] = 0;
}

static void jb_esc_len(jbuf_t *jb, const char *s, usize n) {
    static const char hx[] = "0123456789abcdef";
    jb_ch(jb, '"');
    for (usize i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"')       jb_raw(jb, "\\\"");
        else if (c == '\\') jb_raw(jb, "\\\\");
        else if (c == '\n') jb_raw(jb, "\\n");
        else if (c == '\r') jb_raw(jb, "\\r");
        else if (c == '\t') jb_raw(jb, "\\t");
        else if (c < 0x20) {
            jb_raw(jb, "\\u00");
            jb_ch(jb, hx[(c >> 4) & 0xF]);
            jb_ch(jb, hx[c & 0xF]);
        } else {
            jb_ch(jb, (char)c);
        }
    }
    jb_ch(jb, '"');
}

static void jb_esc(jbuf_t *jb, const char *s) {
    if (!s) {
        jb_raw(jb, "\"\"");
        return;
    }
    jb_esc_len(jb, s, strlen(s));
}

static void jb_u64(jbuf_t *jb, u64 v) {
    char tmp[24];
    int n = ksnprintf(tmp, sizeof(tmp), "%lu", (unsigned long)v);
    if (n > 0) jb_raw(jb, tmp);
}

static void jb_i64(jbuf_t *jb, i64 v) {
    char tmp[24];
    int n = ksnprintf(tmp, sizeof(tmp), "%ld", (long)v);
    if (n > 0) jb_raw(jb, tmp);
}

static void jb_bool(jbuf_t *jb, bool v) {
    jb_raw(jb, v ? "true" : "false");
}

static void jb_ip(jbuf_t *jb, u32 ip) {
    char tmp[24];
    ksnprintf(tmp, sizeof(tmp), "%u.%u.%u.%u",
              (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
              (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
    jb_esc(jb, tmp);
}

static void reply_err(int fd, const char *status, const char *msg) {
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":false,\"error\":");
    jb_esc(&jb, msg);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, status, "", jb.buf, jb.len);
}

/* ---- Minimal JSON & Query parsers ---- */

static void skip_ws(const char **pp) {
    const char *p = *pp;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    *pp = p;
}

static const char *json_skip_value(const char *p) {
    skip_ws(&p);
    if (!*p) return p;
    if (*p == '"') {
        p++;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1]) p += 2;
            else p++;
        }
        if (*p == '"') p++;
        return p;
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        bool in_str = false;
        while (*p) {
            char c = *p;
            if (in_str) {
                if (c == '\\' && p[1]) { p += 2; continue; }
                if (c == '"') in_str = false;
            } else {
                if (c == '"') in_str = true;
                else if (c == '{' || c == '[') depth++;
                else if (c == '}' || c == ']') {
                    depth--;
                    if (depth == 0) { p++; break; }
                }
            }
            p++;
        }
        return p;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    return p;
}

static const char *json_find_key(const char *json, const char *key) {
    if (!json || !key) return NULL;
    usize klen = strlen(key);
    const char *p = json;
    skip_ws(&p);
    if (*p != '{') return NULL;
    p++;
    while (*p) {
        skip_ws(&p);
        if (*p == '}' || !*p) break;
        if (*p == ',') { p++; continue; }
        if (*p != '"') break;
        p++;
        const char *start = p;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1]) p += 2;
            else p++;
        }
        usize len = (usize)(p - start);
        if (*p == '"') p++;
        skip_ws(&p);
        if (*p != ':') break;
        p++;
        skip_ws(&p);
        if (len == klen && strncmp(start, key, klen) == 0) {
            return p;
        }
        p = json_skip_value(p);
    }
    return NULL;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool json_get_str(const char *json, const char *key, char *out, usize cap) {
    if (!out || cap == 0) return false;
    out[0] = 0;
    const char *v = json_find_key(json, key);
    if (!v || *v != '"') return false;
    v++;
    usize i = 0;
    while (*v && *v != '"') {
        char ch = *v++;
        if (ch == '\\' && *v) {
            char e = *v++;
            if (e == 'n') ch = '\n';
            else if (e == 'r') ch = '\r';
            else if (e == 't') ch = '\t';
            else if (e == '"') ch = '"';
            else if (e == '\\') ch = '\\';
            else if (e == '/') ch = '/';
            else if (e == 'u' && v[0] && v[1] && v[2] && v[3]) {
                int h1 = hex_val(v[2]), h2 = hex_val(v[3]);
                ch = (h1 >= 0 && h2 >= 0) ? (char)((h1 << 4) | h2) : '?';
                v += 4;
            } else {
                ch = e;
            }
        }
        if (i + 1 < cap) out[i++] = ch;
    }
    out[i] = 0;
    return *v == '"';
}

static bool json_get_i64(const char *json, const char *key, i64 *out) {
    const char *v = json_find_key(json, key);
    if (!v) return false;
    bool quoted = false;
    if (*v == '"') { quoted = true; v++; }
    bool neg = false;
    if (*v == '-') { neg = true; v++; }
    if (*v < '0' || *v > '9') return false;
    i64 acc = 0;
    while (*v >= '0' && *v <= '9') {
        acc = acc * 10 + (i64)(*v - '0');
        v++;
    }
    if (quoted && *v == '"') v++;
    *out = neg ? -acc : acc;
    return true;
}

static bool json_get_bool(const char *json, const char *key, bool *out) {
    const char *v = json_find_key(json, key);
    if (!v) return false;
    if (strncmp(v, "true", 4) == 0)  { *out = true; return true; }
    if (strncmp(v, "false", 5) == 0) { *out = false; return true; }
    if (*v == '1') { *out = true; return true; }
    if (*v == '0') { *out = false; return true; }
    return false;
}

static bool query_get_param(const char *query, const char *key, char *out, usize cap) {
    if (!query || !key || !out || cap == 0) return false;
    out[0] = 0;
    usize klen = strlen(key);
    const char *p = query;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            p += klen + 1;
            usize i = 0;
            while (*p && *p != '&') {
                char c = *p++;
                if (c == '+') c = ' ';
                else if (c == '%' && p[0] && p[1]) {
                    int h1 = hex_val(p[0]), h2 = hex_val(p[1]);
                    if (h1 >= 0 && h2 >= 0) {
                        c = (char)((h1 << 4) | h2);
                        p += 2;
                    }
                }
                if (i + 1 < cap) out[i++] = c;
            }
            out[i] = 0;
            return true;
        }
        while (*p && *p != '&') p++;
        if (*p == '&') p++;
    }
    return false;
}

static bool parse_ipv4_host(const char *s, u32 *out) {
    if (!s || !*s) return false;
    u32 parts[4];
    int idx = 0;
    u32 val = 0;
    bool has = false;
    for (const char *p = s; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return false;
            has = true;
        } else if (*p == '.' || *p == 0) {
            if (!has || idx >= 4) return false;
            parts[idx++] = val;
            val = 0;
            has = false;
            if (*p == 0) break;
        } else {
            return false;
        }
    }
    if (idx != 4) return false;
    *out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

static usize read_small_file(const char *path, char *buf, usize cap);

/* ---- Network, Host, Origin & Path security guards ---- */

static char admin_tolower(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static bool streq_ci(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (admin_tolower(*a) != admin_tolower(*b)) return false;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static bool is_private_or_local_ip(u32 ip) {
    if (ip == 0) return true;
    u32 a = (ip >> 24) & 0xFFu;
    u32 b = (ip >> 16) & 0xFFu;
    if (a == 127u) return true;                             /* 127.0.0.0/8 loopback */
    if (a == 10u) return true;                              /* 10.0.0.0/8 RFC1918 */
    if (a == 172u && (b & 0xF0u) == 16u) return true;       /* 172.16.0.0/12 RFC1918 */
    if (a == 192u && b == 168u) return true;                /* 192.168.0.0/16 RFC1918 */
    if (a == 169u && b == 254u) return true;                /* 169.254.0.0/16 link-local */
    return false;
}

static bool admin_allow_public_configured(void) {
    usize n = read_small_file(ADMIN_CONF_PATH, g_conf_buf, sizeof(g_conf_buf));
    if (n == 0) return false;
    if (strstr(g_conf_buf, "allow_public=1") != NULL) return true;
    return false;
}

static void strip_host_port(const char *in, char *out, usize cap) {
    if (!in || cap == 0) {
        if (cap > 0) out[0] = 0;
        return;
    }
    usize i = 0;
    if (in[0] == '[') {
        while (in[i] && i + 1 < cap) {
            out[i] = in[i];
            if (in[i] == ']') { i++; break; }
            i++;
        }
        out[i] = 0;
        return;
    }
    while (in[i] && in[i] != ':' && i + 1 < cap) {
        out[i] = in[i];
        i++;
    }
    out[i] = 0;
}

static bool host_is_allowed(const char *raw_host) {
    if (!raw_host || !raw_host[0]) return true; /* HTTP/1.0 without Host */
    char h[128];
    strip_host_port(raw_host, h, sizeof(h));
    if (!h[0]) return false;
    if (streq_ci(h, "localhost") || strcmp(h, "127.0.0.1") == 0 || strcmp(h, "[::1]") == 0) {
        return true;
    }
    if (g_net_iface.ip_addr != 0) {
        char nip[24];
        ksnprintf(nip, sizeof(nip), "%u.%u.%u.%u",
                  (unsigned)((g_net_iface.ip_addr >> 24) & 0xFFu),
                  (unsigned)((g_net_iface.ip_addr >> 16) & 0xFFu),
                  (unsigned)((g_net_iface.ip_addr >> 8) & 0xFFu),
                  (unsigned)(g_net_iface.ip_addr & 0xFFu));
        if (strcmp(h, nip) == 0) return true;
    }
    char hname[96];
    hname[0] = 0;
    if (yam_hostname_get(hname, sizeof(hname)) && hname[0] && streq_ci(h, hname)) {
        return true;
    }
    return false;
}

static bool origin_matches_host(const char *origin, const char *raw_host) {
    if (!origin || !origin[0]) return true;
    const char *p = NULL;
    if (strncmp(origin, "http://", 7) == 0) p = origin + 7;
    else if (strncmp(origin, "https://", 8) == 0) p = origin + 8;
    else return false;

    char oh[128];
    usize i = 0;
    while (p[i] && p[i] != '/' && p[i] != '?' && p[i] != '#' && i + 1 < sizeof(oh)) {
        oh[i] = p[i];
        i++;
    }
    oh[i] = 0;
    if (!oh[0]) return false;

    if (raw_host && raw_host[0]) {
        return streq_ci(oh, raw_host);
    }
    return host_is_allowed(oh);
}

bool admin_access_allowed(const httpd_req_t *req, const char **deny_reason) {
    if (!req) return false;
    if (!is_private_or_local_ip(req->client_ip) && !admin_allow_public_configured()) {
        if (deny_reason) *deny_reason = "Admin dashboard restricted to private/local networks";
        audit_log("ADMIN_NET_DENY", 0, 0, req->host[0] ? req->host : "public-ip");
        return false;
    }
    if (!host_is_allowed(req->host)) {
        if (deny_reason) *deny_reason = "Disallowed Host header";
        audit_log("ADMIN_HOST_DENY", 0, 0, req->host);
        return false;
    }
    return true;
}

static bool path_is_sensitive(const char *p, bool for_write) {
    if (!p || !p[0]) return true;
    if (strcmp(p, YAM_CFG_SHADOW) == 0) return true;
    if (strncmp(p, "/etc/yamos/", 11) == 0) {
        if (strstr(p, "shadow") != NULL) return true;
        usize l = strlen(p);
        if (l >= 4 && strcmp(p + l - 4, ".key") == 0) return true;
        if (l >= 5 && strcmp(p + l - 5, ".seed") == 0) return true;
        if (for_write && strcmp(p, YAM_CFG_PASSWD) == 0) return true;
    }
    if (strncmp(p, "/boot/", 6) == 0 || strcmp(p, "/boot") == 0) {
        if (for_write) return true;
        usize l = strlen(p);
        if (l >= 4 && strcmp(p + l - 4, ".key") == 0) return true;
        if (l >= 5 && strcmp(p + l - 5, ".seed") == 0) return true;
    }
    return false;
}

static bool admin_path_safe(const char *path, bool for_write) {
    if (!path || path[0] != '/') return false;
    usize len = strlen(path);
    if (len == 0 || len >= 240) return false;
    for (usize i = 0; i < len; i++) {
        if ((unsigned char)path[i] < 0x20u || path[i] == 0x7F) return false;
    }
    /* Reject any ".." segment */
    const char *p = path;
    while (*p) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == 0)) return false;
        while (*p && *p != '/') p++;
        while (*p == '/') p++;
    }
    if (path_is_sensitive(path, for_write)) return false;

    /* Canonicalize target (follows symlinks) to block symlink-to-shadow escapes */
    if (vfs_canonicalize_path_public(path, true, g_canon1, sizeof(g_canon1)) == 0) {
        if (path_is_sensitive(g_canon1, for_write)) return false;
    }

    /* For writes/mkdir when leaf may not exist yet, canonicalize parent dir too */
    if (for_write) {
        strncpy(g_parent, path, sizeof(g_parent) - 1);
        g_parent[sizeof(g_parent) - 1] = 0;
        usize pl = strlen(g_parent);
        while (pl > 1 && g_parent[pl - 1] == '/') g_parent[--pl] = 0;
        char *slash = NULL;
        for (char *q = g_parent; *q; q++) {
            if (*q == '/') slash = q;
        }
        if (slash) {
            const char *leaf = slash + 1;
            char leaf_buf[128];
            strncpy(leaf_buf, leaf, sizeof(leaf_buf) - 1);
            leaf_buf[sizeof(leaf_buf) - 1] = 0;
            if (slash == g_parent) g_parent[1] = 0;
            else *slash = 0;
            if (vfs_canonicalize_path_public(g_parent, true, g_canon2, sizeof(g_canon2)) == 0) {
                char joined[256];
                if (strcmp(g_canon2, "/") == 0) {
                    ksnprintf(joined, sizeof(joined), "/%s", leaf_buf);
                } else {
                    ksnprintf(joined, sizeof(joined), "%s/%s", g_canon2, leaf_buf);
                }
                if (path_is_sensitive(joined, true)) return false;
            }
        }
    }
    return true;
}

/* ---- Per-IP rate limiting ---- */

static admin_ip_rate_t *rate_slot_for(u32 ip) {
    u64 now = pit_uptime_ms();
    int free_idx = -1;
    int oldest_idx = 0;
    u64 oldest_ms = now + 1;
    for (int i = 0; i < ADMIN_MAX_RATE_IPS; i++) {
        if (g_rates[i].active && g_rates[i].ip == ip) {
            g_rates[i].last_seen_ms = now;
            return &g_rates[i];
        }
        if (!g_rates[i].active && free_idx < 0) free_idx = i;
        if (g_rates[i].active && g_rates[i].last_seen_ms < oldest_ms) {
            oldest_ms = g_rates[i].last_seen_ms;
            oldest_idx = i;
        }
    }
    int idx = free_idx >= 0 ? free_idx : oldest_idx;
    memset(&g_rates[idx], 0, sizeof(g_rates[idx]));
    g_rates[idx].active = true;
    g_rates[idx].ip = ip;
    g_rates[idx].req_win_ms = now;
    g_rates[idx].last_seen_ms = now;
    return &g_rates[idx];
}

static bool rate_allow_request(u32 ip) {
    admin_ip_rate_t *rt = rate_slot_for(ip);
    u64 now = pit_uptime_ms();
    if (now - rt->req_win_ms > ADMIN_FLOOD_WIN_MS) {
        rt->req_win_ms = now;
        rt->req_count = 0;
    }
    rt->req_count++;
    return rt->req_count <= ADMIN_FLOOD_MAX_REQ;
}

/* ---- Session management ---- */

static admin_session_t *session_lookup(const char *sid, u32 client_ip) {
    if (!sid || !sid[0]) return NULL;
    u64 now = pit_uptime_ms();
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) continue;
        if (now - g_sessions[i].last_ms > ADMIN_SESSION_TTL_MS) {
            secure_zero(&g_sessions[i], sizeof(g_sessions[i]));
            continue;
        }
        if (ct_streq(g_sessions[i].sid, sid)) {
            if (g_sessions[i].client_ip != client_ip) {
                audit_log("ADMIN_SID_IP_MISMATCH", 0, g_sessions[i].uid, g_sessions[i].user);
                return NULL;
            }
            g_sessions[i].last_ms = now;
            return &g_sessions[i];
        }
    }
    return NULL;
}

static void session_destroy_sid(const char *sid) {
    if (!sid || !sid[0]) return;
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (g_sessions[i].active && ct_streq(g_sessions[i].sid, sid)) {
            secure_zero(&g_sessions[i], sizeof(g_sessions[i]));
        }
    }
}

static admin_session_t *session_create(const char *user, u32 uid, u32 client_ip) {
    u64 now = pit_uptime_ms();
    int slot = -1;
    u64 oldest = now + 1;
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) { slot = i; break; }
        if (g_sessions[i].last_ms < oldest) {
            oldest = g_sessions[i].last_ms;
            slot = i;
        }
    }
    if (slot < 0) slot = 0;

    admin_session_t *s = &g_sessions[slot];
    secure_zero(s, sizeof(*s));
    u8 rnd[48];
    devfs_rng_bytes(rnd, sizeof(rnd));
    bytes_to_hex(rnd, 32, s->sid);
    bytes_to_hex(rnd + 32, 16, s->csrf);
    secure_zero(rnd, sizeof(rnd));
    strncpy(s->user, user, sizeof(s->user) - 1);
    s->uid = uid;
    s->client_ip = client_ip;
    s->created_ms = now;
    s->last_ms = now;
    s->active = true;
    return s;
}

static const char *task_state_str(u8 st) {
    switch (st) {
        case TASK_RUNNING: return "running";
        case TASK_READY:   return "ready";
        case TASK_BLOCKED: return "sleeping";
        case TASK_ZOMBIE:  return "zombie";
        case TASK_STOPPED: return "stopped";
        default:           return "unknown";
    }
}

static const char *block_kind_str(block_device_kind_t k) {
    switch (k) {
        case BLOCK_DEVICE_NVME:   return "nvme";
        case BLOCK_DEVICE_VIRTIO: return "virtio";
        case BLOCK_DEVICE_SCSI:   return "scsi";
        case BLOCK_DEVICE_RAM:    return "ram";
        case BLOCK_DEVICE_AHCI:   return "ahci";
        case BLOCK_DEVICE_USB:    return "usb";
        default:                  return "unknown";
    }
}

static int pkg_collect_cb(const ypkg_index_row_t *row, void *ctx) {
    (void)ctx;
    if (g_pkg_count < 64 && row) {
        g_pkgs[g_pkg_count++] = *row;
    }
    return 0;
}

/* ---- Read small text file helper ---- */
static usize read_small_file(const char *path, char *buf, usize cap) {
    if (!path || !buf || cap < 2) return 0;
    int fd = sys_open(path, VFS_O_RDONLY);
    if (fd < 0) return 0;
    usize tot = 0;
    while (tot + 1 < cap) {
        isize n = sys_read(fd, buf + tot, cap - 1 - tot);
        if (n <= 0) break;
        tot += (usize)n;
    }
    sys_close(fd);
    buf[tot] = 0;
    return tot;
}

/* ---- Route handlers ---- */

static void handle_session(int fd, admin_session_t *sess) {
    char host[96] = "yamos";
    (void)yam_hostname_get(host, sizeof(host));
    bool needs_setup = !yam_accounts_exist();

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"authenticated\":");
    jb_bool(&jb, sess != NULL);
    jb_raw(&jb, ",\"needs_setup\":");
    jb_bool(&jb, needs_setup);
    jb_raw(&jb, ",\"version\":");
    jb_esc(&jb, YAMOS_VERSION);
    jb_raw(&jb, ",\"hostname\":");
    jb_esc(&jb, host);
    if (sess) {
        jb_raw(&jb, ",\"user\":");
        jb_esc(&jb, sess->user);
        jb_raw(&jb, ",\"uid\":");
        jb_u64(&jb, sess->uid);
        jb_raw(&jb, ",\"csrf\":");
        jb_esc(&jb, sess->csrf);
    }
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_setup(int fd, const httpd_req_t *req) {
    if (yam_accounts_exist()) {
        reply_err(fd, "403 Forbidden", "Setup already completed");
        return;
    }
    json_get_str(req->body, "hostname", g_s1, sizeof(g_s1));
    json_get_str(req->body, "user", g_s2, sizeof(g_s2));
    json_get_str(req->body, "password", g_pw, sizeof(g_pw));
    if (!g_s2[0] || strlen(g_pw) < 4) {
        secure_zero(g_pw, sizeof(g_pw));
        reply_err(fd, "400 Bad Request", "Username required and password must be >= 4 chars");
        return;
    }
    if (g_s1[0]) (void)yam_hostname_set(g_s1);
    bool ok = yam_account_set(g_s2, g_pw, true);
    secure_zero(g_pw, sizeof(g_pw));
    if (!ok) {
        reply_err(fd, "500 Internal Server Error", "Failed to create initial admin account");
        return;
    }
    yam_account_t acct;
    u32 uid = 0;
    if (yam_account_lookup(g_s2, &acct)) uid = acct.uid;
    admin_session_t *s = session_create(g_s2, uid, req->client_ip);
    audit_log("ADMIN_SETUP", 0, uid, s->user);
    klog_event("[ADMIN]", "initial setup completed by %s", s->user);

    static char cookie[192];
    ksnprintf(cookie, sizeof(cookie),
              "Set-Cookie: yam_admin_sid=%s; HttpOnly; SameSite=Strict; Path=/\r\n", s->sid);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"user\":");
    jb_esc(&jb, s->user);
    jb_raw(&jb, ",\"uid\":");
    jb_u64(&jb, s->uid);
    jb_raw(&jb, ",\"csrf\":");
    jb_esc(&jb, s->csrf);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", cookie, jb.buf, jb.len);
}

static void handle_login(int fd, const httpd_req_t *req) {
    u64 now = pit_uptime_ms();
    admin_ip_rate_t *rt = rate_slot_for(req->client_ip);
    if (rt->lockout_until_ms > now) {
        reply_err(fd, "429 Too Many Requests", "Too many failed attempts; wait 30s");
        return;
    }
    json_get_str(req->body, "user", g_s1, sizeof(g_s1));
    json_get_str(req->body, "password", g_pw, sizeof(g_pw));
    json_get_str(req->body, "totp", g_totp, sizeof(g_totp));

    if (!g_s1[0] || !g_pw[0]) {
        secure_zero(g_pw, sizeof(g_pw));
        reply_err(fd, "400 Bad Request", "Username and password required");
        return;
    }

    yam_account_t acct;
    memset(&acct, 0, sizeof(acct));
    bool ok = yam_account_verify_totp(g_s1, g_pw, g_totp[0] ? g_totp : NULL, &acct);
    secure_zero(g_pw, sizeof(g_pw));
    secure_zero(g_totp, sizeof(g_totp));

    if (!ok) {
        rt->login_fails++;
        if (rt->login_fails >= ADMIN_MAX_FAILS) {
            rt->lockout_until_ms = now + ADMIN_LOCKOUT_MS;
            rt->login_fails = 0;
            audit_log("ADMIN_LOCKOUT", 0, 0, g_s1);
        }
        audit_log("ADMIN_LOGIN_FAIL", 0, 0, g_s1);
        klog_event("[ADMIN]", "failed login user=%s", g_s1);
        reply_err(fd, "401 Unauthorized", "Invalid credentials");
        return;
    }
    if (!acct.admin) {
        audit_log("ADMIN_LOGIN_DENY", 0, acct.uid, acct.name);
        klog_event("[ADMIN]", "non-admin login denied user=%s", acct.name);
        reply_err(fd, "403 Forbidden", "Administrator privileges required");
        return;
    }

    rt->login_fails = 0;
    rt->lockout_until_ms = 0;
    /* Invalidate any pre-existing session cookie to prevent session fixation */
    session_destroy_sid(req->cookie_sid);
    admin_session_t *s = session_create(acct.name, acct.uid, req->client_ip);
    audit_log("ADMIN_LOGIN", 0, s->uid, s->user);
    klog_event("[ADMIN]", "login ok user=%s uid=%u", s->user, (unsigned)s->uid);

    static char cookie[192];
    ksnprintf(cookie, sizeof(cookie),
              "Set-Cookie: yam_admin_sid=%s; HttpOnly; SameSite=Strict; Path=/\r\n", s->sid);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"user\":");
    jb_esc(&jb, s->user);
    jb_raw(&jb, ",\"uid\":");
    jb_u64(&jb, s->uid);
    jb_raw(&jb, ",\"csrf\":");
    jb_esc(&jb, s->csrf);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", cookie, jb.buf, jb.len);
}

static void handle_logout(int fd, admin_session_t *sess) {
    audit_log("ADMIN_LOGOUT", 0, sess->uid, sess->user);
    secure_zero(sess, sizeof(*sess));
    static const char clr[] =
        "Set-Cookie: yam_admin_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n";
    static const char body[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", clr, body, sizeof(body) - 1);
}

static void handle_overview(int fd) {
    char host[96] = "yamos";
    (void)yam_hostname_get(host, sizeof(host));
    u64 up_ms = pit_uptime_ms();
    u64 total_b = pmm_total_memory();
    u64 free_b = pmm_free_memory();
    u64 used_b = total_b > free_b ? total_b - free_b : 0;

    sched_info_t si;
    memset(&si, 0, sizeof(si));
    sched_get_info(&si);

    int svc_total = yam_service_count();
    int svc_run = 0;
    for (int i = 0; i < svc_total; i++) {
        yam_service_status_t st;
        if (yam_service_status(i, &st) && strcmp(st.state, "running") == 0) {
            svc_run++;
        }
    }

    u64 rng_reseeds = 0, rng_v = 0, rng_r = 0, rng_s = 0;
    bool rng_ok = false;
    devfs_rng_get_stats(&rng_reseeds, &rng_v, &rng_r, &rng_s, &rng_ok);

    char mac[24];
    ksnprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
              g_net_iface.mac_addr[0], g_net_iface.mac_addr[1], g_net_iface.mac_addr[2],
              g_net_iface.mac_addr[3], g_net_iface.mac_addr[4], g_net_iface.mac_addr[5]);

    usize psi_cpu_len = read_small_file("/proc/pressure/cpu", g_s1, sizeof(g_s1));
    usize psi_mem_len = read_small_file("/proc/pressure/memory", g_s2, sizeof(g_s2));
    usize psi_io_len  = read_small_file("/proc/pressure/io", g_s3, sizeof(g_s3));
    (void)psi_cpu_len; (void)psi_mem_len; (void)psi_io_len;

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"version\":"); jb_esc(&jb, YAMOS_VERSION);
    jb_raw(&jb, ",\"arch\":"); jb_esc(&jb, YAMOS_ARCH);
    jb_raw(&jb, ",\"model\":"); jb_esc(&jb, YAMOS_MODEL);
    jb_raw(&jb, ",\"hostname\":"); jb_esc(&jb, host);
    jb_raw(&jb, ",\"uptime_ms\":"); jb_u64(&jb, up_ms);
    jb_raw(&jb, ",\"cpus\":"); jb_u64(&jb, si.schedulable_cpus ? si.schedulable_cpus : si.detected_cpus);
    jb_raw(&jb, ",\"tasks_total\":"); jb_u64(&jb, si.total_tasks);
    jb_raw(&jb, ",\"tasks_running\":"); jb_u64(&jb, si.running_tasks);
    jb_raw(&jb, ",\"ctx_switches\":"); jb_u64(&jb, si.total_switches);
    jb_raw(&jb, ",\"mem_total_bytes\":"); jb_u64(&jb, total_b);
    jb_raw(&jb, ",\"mem_used_bytes\":"); jb_u64(&jb, used_b);
    jb_raw(&jb, ",\"mem_free_bytes\":"); jb_u64(&jb, free_b);
    jb_raw(&jb, ",\"services_running\":"); jb_u64(&jb, (u64)svc_run);
    jb_raw(&jb, ",\"services_total\":"); jb_u64(&jb, (u64)svc_total);
    jb_raw(&jb, ",\"yamgraph_nodes\":"); jb_u64(&jb, yamgraph_node_count());
    jb_raw(&jb, ",\"yamgraph_edges\":"); jb_u64(&jb, yamgraph_edge_count());
    jb_raw(&jb, ",\"csprng_health\":"); jb_bool(&jb, rng_ok);
    jb_raw(&jb, ",\"csprng_reseeds\":"); jb_u64(&jb, rng_reseeds);
    jb_raw(&jb, ",\"net\":{\"up\":"); jb_bool(&jb, g_net_iface.is_up);
    jb_raw(&jb, ",\"driver\":"); jb_esc(&jb, g_net_iface.name ? g_net_iface.name : "none");
    jb_raw(&jb, ",\"ip\":"); jb_ip(&jb, g_net_iface.ip_addr);
    jb_raw(&jb, ",\"mask\":"); jb_ip(&jb, g_net_iface.netmask);
    jb_raw(&jb, ",\"gateway\":"); jb_ip(&jb, g_net_iface.gateway);
    jb_raw(&jb, ",\"dns\":"); jb_ip(&jb, g_net_iface.dns_server);
    jb_raw(&jb, ",\"dhcp\":"); jb_bool(&jb, g_net_iface.dhcp_done);
    jb_raw(&jb, ",\"mac\":"); jb_esc(&jb, mac);
    jb_raw(&jb, "},\"psi\":{\"cpu\":"); jb_esc(&jb, g_s1);
    jb_raw(&jb, ",\"memory\":"); jb_esc(&jb, g_s2);
    jb_raw(&jb, ",\"io\":"); jb_esc(&jb, g_s3);
    jb_raw(&jb, "}}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_hostname_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "hostname", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "hostname is required");
        return;
    }
    if (!yam_hostname_set(g_s1)) {
        reply_err(fd, "500 Internal Server Error", "failed to save hostname");
        return;
    }
    audit_log("ADMIN_HOSTNAME", 0, sess->uid, g_s1);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"hostname\":");
    jb_esc(&jb, g_s1);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_power_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required (reboot|shutdown)");
        return;
    }
    bool is_reboot = strcmp(g_s1, "reboot") == 0;
    bool is_shut   = strcmp(g_s1, "shutdown") == 0;
    if (!is_reboot && !is_shut) {
        reply_err(fd, "400 Bad Request", "invalid action");
        return;
    }
    audit_log("ADMIN_POWER", 0, sess->uid, g_s1);
    klog_event("[ADMIN]", "power action=%s requested by %s", g_s1, sess->user);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"action\":");
    jb_esc(&jb, g_s1);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);

    for (int i = 0; i < 400; i++) {
        net_poll();
        task_sleep_ms(1);
    }
    (void)yam_service_shutdown_all();
    (void)klog_flush_file("/var/log/messages", 65536);
    (void)vfs_sync_all();
    if (is_reboot) {
        power_clean_reset();
    } else {
        (void)power_acpi_s5();
    }
}

static void handle_services_get(int fd) {
    int count = yam_service_count();
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"services\":[");
    bool first = true;
    for (int i = 0; i < count; i++) {
        yam_service_status_t st;
        if (!yam_service_status(i, &st)) continue;
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, st.name);
        jb_raw(&jb, ",\"state\":"); jb_esc(&jb, st.state);
        jb_raw(&jb, ",\"running\":"); jb_bool(&jb, strcmp(st.state, "running") == 0);
        jb_raw(&jb, ",\"enabled\":"); jb_bool(&jb, st.enabled);
        jb_raw(&jb, ",\"autostart\":"); jb_bool(&jb, st.autostart);
        jb_raw(&jb, ",\"critical\":"); jb_bool(&jb, st.critical);
        jb_raw(&jb, ",\"pid\":"); jb_u64(&jb, st.pid);
        jb_raw(&jb, ",\"restarts\":"); jb_u64(&jb, st.restarts);
        jb_raw(&jb, ",\"policy\":"); jb_esc(&jb, st.policy);
        jb_raw(&jb, ",\"readiness\":"); jb_esc(&jb, st.readiness);
        jb_raw(&jb, ",\"last_exit_code\":"); jb_i64(&jb, st.last_exit_code);
        jb_raw(&jb, ",\"last_signal\":"); jb_i64(&jb, st.last_signal);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_services_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "name", g_s1, sizeof(g_s1)) ||
        !json_get_str(req->body, "action", g_s2, sizeof(g_s2))) {
        reply_err(fd, "400 Bad Request", "name and action required");
        return;
    }
    bool force = false;
    (void)json_get_bool(req->body, "force", &force);
    int rc = -1;
    if (strcmp(g_s2, "start") == 0) {
        rc = yam_service_start(g_s1);
    } else if (strcmp(g_s2, "stop") == 0) {
        if (!force && (strcmp(g_s1, "httpd") == 0 || strcmp(g_s1, "shell") == 0)) {
            reply_err(fd, "400 Bad Request", "Refusing to stop httpd/shell without force:true");
            return;
        }
        rc = yam_service_stop(g_s1);
    } else if (strcmp(g_s2, "restart") == 0) {
        rc = yam_service_restart(g_s1);
    } else if (strcmp(g_s2, "enable") == 0) {
        rc = yam_service_set_enabled(g_s1, true);
    } else if (strcmp(g_s2, "disable") == 0) {
        rc = yam_service_set_enabled(g_s1, false);
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }
    if (rc == 0 && (strcmp(g_s2, "start") == 0 || strcmp(g_s2, "stop") == 0 || strcmp(g_s2, "restart") == 0)) {
        for (int i = 0; i < 12; i++) {
            net_poll();
            task_sleep_ms(10);
        }
    }
    ksnprintf(g_s3, sizeof(g_s3), "%s:%s rc=%d", g_s2, g_s1, rc);
    audit_log("ADMIN_SVC", 0, sess->uid, g_s3);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, rc == 0);
    jb_raw(&jb, ",\"rc\":"); jb_i64(&jb, rc);
    jb_raw(&jb, ",\"name\":"); jb_esc(&jb, g_s1);
    jb_raw(&jb, ",\"action\":"); jb_esc(&jb, g_s2);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, rc == 0 ? "200 OK" : "400 Bad Request", "", jb.buf, jb.len);
}

static void handle_tasks_get(int fd) {
    sched_info_t si;
    memset(&si, 0, sizeof(si));
    sched_get_info(&si);
    u32 n = sched_snapshot_tasks(g_tasks, 128);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"summary\":{\"cpus\":"); jb_u64(&jb, si.schedulable_cpus ? si.schedulable_cpus : si.detected_cpus);
    jb_raw(&jb, ",\"total\":"); jb_u64(&jb, si.total_tasks);
    jb_raw(&jb, ",\"running\":"); jb_u64(&jb, si.running_tasks);
    jb_raw(&jb, ",\"switches\":"); jb_u64(&jb, si.total_switches);
    jb_raw(&jb, "},\"tasks\":[");
    for (u32 i = 0; i < n; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"pid\":"); jb_u64(&jb, g_tasks[i].pid);
        jb_raw(&jb, ",\"ppid\":"); jb_u64(&jb, g_tasks[i].ppid);
        jb_raw(&jb, ",\"uid\":"); jb_u64(&jb, g_tasks[i].uid);
        jb_raw(&jb, ",\"cpu\":"); jb_u64(&jb, g_tasks[i].cpu);
        jb_raw(&jb, ",\"nice\":"); jb_i64(&jb, (i64)g_tasks[i].nice);
        jb_raw(&jb, ",\"state\":"); jb_esc(&jb, task_state_str(g_tasks[i].state));
        jb_raw(&jb, ",\"is_user\":"); jb_bool(&jb, g_tasks[i].is_user != 0);
        jb_raw(&jb, ",\"name\":"); jb_esc(&jb, g_tasks[i].name);
        jb_raw(&jb, ",\"rss_kb\":"); jb_u64(&jb, g_tasks[i].rss_pages * 4ULL);
        jb_raw(&jb, ",\"ticks\":"); jb_u64(&jb, g_tasks[i].cpu_ticks);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_tasks_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    i64 pid = 0;
    if (!json_get_i64(req->body, "pid", &pid) ||
        !json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "pid and action required");
        return;
    }
    if (pid <= 2) {
        reply_err(fd, "403 Forbidden", "Protected system task (pid <= 2)");
        return;
    }
    if (strcmp(g_s1, "kill") == 0) {
        sched_kill_task((u64)pid);
    } else if (strcmp(g_s1, "signal") == 0) {
        i64 sig = 15;
        (void)json_get_i64(req->body, "sig", &sig);
        if (sig <= 0 || sig >= 64) sig = 15;
        sched_send_signal((u64)pid, (u32)sig);
    } else if (strcmp(g_s1, "nice") == 0) {
        i64 nv = 0;
        if (!json_get_i64(req->body, "nice", &nv) || nv < -20 || nv > 19) {
            reply_err(fd, "400 Bad Request", "nice must be between -20 and 19");
            return;
        }
        task_t *t = sched_find_task_by_pid((u64)pid);
        if (!t) {
            reply_err(fd, "404 Not Found", "task not found");
            return;
        }
        sched_set_nice(t, (i8)nv);
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }
    ksnprintf(g_s2, sizeof(g_s2), "%s pid=%ld", g_s1, (long)pid);
    audit_log("ADMIN_TASK", (u64)pid, sess->uid, g_s2);
    static const char ok[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
}

static void handle_net_get(int fd) {
    net_hw_stats_t hw;
    memset(&hw, 0, sizeof(hw));
    bool has_hw = false;
    if (g_net_iface.stats) {
        g_net_iface.stats(&hw);
        has_hw = true;
    }
    yam_net_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    bool has_cfg = yam_net_cfg_load(&cfg);
    char mac[24];
    ksnprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
              g_net_iface.mac_addr[0], g_net_iface.mac_addr[1], g_net_iface.mac_addr[2],
              g_net_iface.mac_addr[3], g_net_iface.mac_addr[4], g_net_iface.mac_addr[5]);

    int n = net_tcp_snapshot(g_socks, 48);
    if (n < 64) n += net_udp_snapshot(g_socks + n, 64 - n);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"iface\":{\"up\":"); jb_bool(&jb, g_net_iface.is_up);
    jb_raw(&jb, ",\"driver\":"); jb_esc(&jb, g_net_iface.name ? g_net_iface.name : "none");
    jb_raw(&jb, ",\"mac\":"); jb_esc(&jb, mac);
    jb_raw(&jb, ",\"ip\":"); jb_ip(&jb, g_net_iface.ip_addr);
    jb_raw(&jb, ",\"mask\":"); jb_ip(&jb, g_net_iface.netmask);
    jb_raw(&jb, ",\"gateway\":"); jb_ip(&jb, g_net_iface.gateway);
    jb_raw(&jb, ",\"dns\":"); jb_ip(&jb, g_net_iface.dns_server);
    jb_raw(&jb, ",\"dhcp\":"); jb_bool(&jb, g_net_iface.dhcp_done);
    jb_raw(&jb, ",\"has_stats\":"); jb_bool(&jb, has_hw);
    jb_raw(&jb, ",\"rx_packets\":"); jb_u64(&jb, hw.rx_packets);
    jb_raw(&jb, ",\"rx_bytes\":"); jb_u64(&jb, hw.rx_bytes);
    jb_raw(&jb, ",\"rx_errors\":"); jb_u64(&jb, hw.rx_errors);
    jb_raw(&jb, ",\"tx_packets\":"); jb_u64(&jb, hw.tx_packets);
    jb_raw(&jb, ",\"tx_errors\":"); jb_u64(&jb, hw.tx_errors);
    jb_raw(&jb, "},\"config\":{\"present\":"); jb_bool(&jb, has_cfg);
    jb_raw(&jb, ",\"mode\":"); jb_esc(&jb, (has_cfg && cfg.mode == YAM_NET_STATIC) ? "static" : "dhcp");
    jb_raw(&jb, ",\"ip\":"); jb_ip(&jb, cfg.ip);
    jb_raw(&jb, ",\"prefix\":"); jb_u64(&jb, cfg.prefix);
    jb_raw(&jb, ",\"gateway\":"); jb_ip(&jb, cfg.gateway);
    jb_raw(&jb, ",\"dns\":"); jb_ip(&jb, cfg.dns);
    jb_raw(&jb, "},\"sockets\":[");
    for (int i = 0; i < n; i++) {
        if (i > 0) jb_ch(&jb, ',');
        const char *st = g_socks[i].proto == IP_PROTO_TCP
                         ? net_sock_state_name(g_socks[i].state)
                         : (g_socks[i].listening ? "LISTEN" : "UNCONN");
        jb_raw(&jb, "{\"proto\":"); jb_esc(&jb, net_proto_name(g_socks[i].proto));
        jb_raw(&jb, ",\"local_ip\":"); jb_ip(&jb, g_socks[i].local_ip);
        jb_raw(&jb, ",\"local_port\":"); jb_u64(&jb, g_socks[i].local_port);
        jb_raw(&jb, ",\"remote_ip\":"); jb_ip(&jb, g_socks[i].remote_ip);
        jb_raw(&jb, ",\"remote_port\":"); jb_u64(&jb, g_socks[i].remote_port);
        jb_raw(&jb, ",\"state\":"); jb_esc(&jb, st);
        jb_raw(&jb, ",\"rx_queued\":"); jb_u64(&jb, g_socks[i].rx_queued);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_net_config_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "mode", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "mode required (dhcp|static)");
        return;
    }
    yam_net_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (strcmp(g_s1, "dhcp") == 0) {
        cfg.mode = YAM_NET_DHCP;
    } else if (strcmp(g_s1, "static") == 0) {
        cfg.mode = YAM_NET_STATIC;
        json_get_str(req->body, "ip", g_s2, sizeof(g_s2));
        json_get_str(req->body, "gateway", g_s3, sizeof(g_s3));
        json_get_str(req->body, "dns", g_s4, sizeof(g_s4));
        i64 pfx = 24;
        (void)json_get_i64(req->body, "prefix", &pfx);
        if (pfx < 0 || pfx > 32) {
            reply_err(fd, "400 Bad Request", "prefix must be 0..32");
            return;
        }
        if (!parse_ipv4_host(g_s2, &cfg.ip)) {
            reply_err(fd, "400 Bad Request", "invalid IPv4 address");
            return;
        }
        cfg.prefix = (u8)pfx;
        if (g_s3[0] && !parse_ipv4_host(g_s3, &cfg.gateway)) {
            reply_err(fd, "400 Bad Request", "invalid gateway address");
            return;
        }
        if (g_s4[0] && !parse_ipv4_host(g_s4, &cfg.dns)) {
            reply_err(fd, "400 Bad Request", "invalid DNS address");
            return;
        }
    } else {
        reply_err(fd, "400 Bad Request", "invalid mode");
        return;
    }
    if (!yam_net_cfg_save(&cfg)) {
        reply_err(fd, "500 Internal Server Error", "failed to save net.conf");
        return;
    }
    if (cfg.mode == YAM_NET_STATIC) {
        g_net_iface.ip_addr = cfg.ip;
        g_net_iface.netmask = cfg.prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - cfg.prefix));
        if (cfg.gateway) g_net_iface.gateway = cfg.gateway;
        if (cfg.dns) g_net_iface.dns_server = cfg.dns;
        g_net_iface.dhcp_done = false;
    }
    audit_log("ADMIN_NET", 0, sess->uid, g_s1);
    static const char ok[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
}

static void handle_firewall_get(int fd) {
    yam_yfw_ctl_arg_t st;
    memset(&st, 0, sizeof(st));
    yamfilter_get_stats(&st);
    int n = yamfilter_list_rules(g_yfw_rules, YFW_MAX_RULES);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"stats\":{\"inspected\":"); jb_u64(&jb, st.packets_inspected);
    jb_raw(&jb, ",\"dropped\":"); jb_u64(&jb, st.packets_dropped);
    jb_raw(&jb, ",\"ratelimited\":"); jb_u64(&jb, st.packets_ratelimited);
    jb_raw(&jb, ",\"spoof_dropped\":"); jb_u64(&jb, st.packets_spoof_dropped);
    jb_raw(&jb, ",\"masqueraded\":"); jb_u64(&jb, st.packets_masqueraded);
    jb_raw(&jb, ",\"conntrack\":"); jb_u64(&jb, st.conntrack_entries);
    jb_raw(&jb, ",\"rule_count\":"); jb_u64(&jb, st.rule_count);
    jb_raw(&jb, "},\"rules\":[");
    for (int i = 0; i < n; i++) {
        if (i > 0) jb_ch(&jb, ',');
        const yam_yfw_rule_t *r = &g_yfw_rules[i];
        jb_raw(&jb, "{\"id\":"); jb_u64(&jb, r->id);
        jb_raw(&jb, ",\"action\":"); jb_u64(&jb, r->action);
        jb_raw(&jb, ",\"dir\":"); jb_u64(&jb, r->dir);
        jb_raw(&jb, ",\"proto\":"); jb_u64(&jb, r->proto);
        jb_raw(&jb, ",\"src_ip\":"); jb_ip(&jb, r->src_ip);
        jb_raw(&jb, ",\"src_mask\":"); jb_ip(&jb, r->src_mask);
        jb_raw(&jb, ",\"dst_ip\":"); jb_ip(&jb, r->dst_ip);
        jb_raw(&jb, ",\"dst_mask\":"); jb_ip(&jb, r->dst_mask);
        jb_raw(&jb, ",\"dst_port\":"); jb_u64(&jb, r->dst_port);
        jb_raw(&jb, ",\"rate_pps\":"); jb_u64(&jb, r->rate_pps);
        jb_raw(&jb, ",\"burst\":"); jb_u64(&jb, r->burst);
        jb_raw(&jb, ",\"hits\":"); jb_u64(&jb, r->hits);
        jb_raw(&jb, ",\"drops\":"); jb_u64(&jb, r->drops);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_firewall_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required (add|del|flush)");
        return;
    }
    if (strcmp(g_s1, "flush") == 0) {
        yamfilter_flush();
        audit_log("ADMIN_YFW", 0, sess->uid, "flush");
        static const char ok[] = "{\"ok\":true}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    if (strcmp(g_s1, "del") == 0) {
        i64 id = 0;
        if (!json_get_i64(req->body, "id", &id) || id <= 0) {
            reply_err(fd, "400 Bad Request", "valid rule id required");
            return;
        }
        int rc = yamfilter_del_rule((u32)id);
        ksnprintf(g_s2, sizeof(g_s2), "del id=%ld rc=%d", (long)id, rc);
        audit_log("ADMIN_YFW", 0, sess->uid, g_s2);
        if (rc != 0) {
            reply_err(fd, "404 Not Found", "rule not found");
            return;
        }
        static const char ok[] = "{\"ok\":true}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    if (strcmp(g_s1, "add") == 0) {
        yam_yfw_rule_t r;
        memset(&r, 0, sizeof(r));
        r.vlan_id = 0xFFFFu;
        i64 v = 0;
        if (json_get_i64(req->body, "rule_action", &v)) r.action = (u8)v;
        if (json_get_i64(req->body, "dir", &v))         r.dir = (u8)v;
        if (json_get_i64(req->body, "proto", &v))       r.proto = (u8)v;
        if (json_get_i64(req->body, "dst_port", &v))    r.dst_port = (u16)v;
        if (json_get_i64(req->body, "rate_pps", &v))    r.rate_pps = (u16)v;
        if (json_get_i64(req->body, "burst", &v))       r.burst = (u32)v;
        if (json_get_str(req->body, "src_ip", g_s2, sizeof(g_s2)) && g_s2[0]) {
            if (!parse_ipv4_host(g_s2, &r.src_ip)) {
                reply_err(fd, "400 Bad Request", "invalid src_ip");
                return;
            }
        }
        if (json_get_str(req->body, "src_mask", g_s3, sizeof(g_s3)) && g_s3[0]) {
            if (!parse_ipv4_host(g_s3, &r.src_mask)) {
                reply_err(fd, "400 Bad Request", "invalid src_mask");
                return;
            }
        }
        if (json_get_str(req->body, "dst_ip", g_s4, sizeof(g_s4)) && g_s4[0]) {
            if (!parse_ipv4_host(g_s4, &r.dst_ip)) {
                reply_err(fd, "400 Bad Request", "invalid dst_ip");
                return;
            }
        }
        if (json_get_str(req->body, "dst_mask", g_s5, sizeof(g_s5)) && g_s5[0]) {
            if (!parse_ipv4_host(g_s5, &r.dst_mask)) {
                reply_err(fd, "400 Bad Request", "invalid dst_mask");
                return;
            }
        }
        if (r.src_ip != 0 && r.src_mask == 0) r.src_mask = 0xFFFFFFFFu;
        if (r.dst_ip != 0 && r.dst_mask == 0) r.dst_mask = 0xFFFFFFFFu;
        int id = yamfilter_add_rule(&r);
        if (id < 0) {
            reply_err(fd, "400 Bad Request", "failed to add rule (table full?)");
            return;
        }
        ksnprintf(g_s6, sizeof(g_s6), "add id=%d act=%u dir=%u proto=%u port=%u",
                  id, (unsigned)r.action, (unsigned)r.dir, (unsigned)r.proto, (unsigned)r.dst_port);
        audit_log("ADMIN_YFW", 0, sess->uid, g_s6);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"id\":");
        jb_i64(&jb, id);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }
    reply_err(fd, "400 Bad Request", "unknown action");
}

static void handle_storage_get(int fd) {
    u32 bcount = block_device_count();
    int mcount = vfs_mount_list(g_mounts, 24);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"blocks\":[");
    for (u32 i = 0; i < bcount; i++) {
        block_device_t *d = block_device_at(i);
        if (!d) continue;
        if (i > 0) jb_ch(&jb, ',');
        u64 size_mb = (d->sector_count * (u64)d->sector_size) / (1024ULL * 1024ULL);
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, d->name);
        jb_raw(&jb, ",\"kind\":"); jb_esc(&jb, block_kind_str(d->kind));
        jb_raw(&jb, ",\"sectors\":"); jb_u64(&jb, d->sector_count);
        jb_raw(&jb, ",\"sector_size\":"); jb_u64(&jb, d->sector_size);
        jb_raw(&jb, ",\"size_mb\":"); jb_u64(&jb, size_mb);
        jb_raw(&jb, ",\"read_only\":"); jb_bool(&jb, d->read_only);
        jb_raw(&jb, ",\"encrypted\":"); jb_bool(&jb, block_crypto_enabled(d));
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "],\"mounts\":[");
    for (int i = 0; i < mcount; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"mount_point\":"); jb_esc(&jb, g_mounts[i].mount_point);
        jb_raw(&jb, ",\"root_dir\":"); jb_esc(&jb, g_mounts[i].root_dir);
        jb_raw(&jb, ",\"fs_type\":"); jb_esc(&jb, g_mounts[i].fs_type);
        jb_raw(&jb, ",\"device\":"); jb_esc(&jb, g_mounts[i].device);
        jb_raw(&jb, ",\"block_backed\":"); jb_bool(&jb, g_mounts[i].block_backed);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_fs_list(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "path", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        strcpy(g_s1, "/");
    }
    if (!admin_path_safe(g_s1, false)) {
        reply_err(fd, "403 Forbidden", "Invalid or protected path");
        return;
    }
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"path\":"); jb_esc(&jb, g_s1);
    jb_raw(&jb, ",\"entries\":[");
    vfs_dirent_t de;
    for (u32 i = 0; i < 128; i++) {
        if (sys_readdir(g_s1, i, &de) != 0) break;
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, de.name);
        jb_raw(&jb, ",\"size\":"); jb_u64(&jb, de.size);
        jb_raw(&jb, ",\"is_dir\":"); jb_bool(&jb, de.is_dir);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_fs_read(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "path", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "path query parameter required");
        return;
    }
    if (!admin_path_safe(g_s1, false)) {
        reply_err(fd, "403 Forbidden", "Invalid or protected path");
        return;
    }
    int rfd = sys_open(g_s1, VFS_O_RDONLY);
    if (rfd < 0) {
        reply_err(fd, "404 Not Found", "Cannot open file");
        return;
    }
    usize tot = 0;
    bool truncated = false;
    while (tot < ADMIN_FS_READ_MAX) {
        isize n = sys_read(rfd, g_fs_buf + tot, ADMIN_FS_READ_MAX - tot);
        if (n <= 0) break;
        tot += (usize)n;
    }
    if (tot == ADMIN_FS_READ_MAX) {
        u8 extra = 0;
        if (sys_read(rfd, &extra, 1) > 0) truncated = true;
    }
    sys_close(rfd);
    g_fs_buf[tot] = 0;

    bool is_binary = false;
    usize ctrl = 0;
    for (usize i = 0; i < tot; i++) {
        unsigned char c = (unsigned char)g_fs_buf[i];
        if (c == 0) { is_binary = true; break; }
        if (c < 0x20u && c != '\t' && c != '\r' && c != '\n') ctrl++;
    }
    if (!is_binary && tot > 0 && ctrl * 10 > tot) is_binary = true;

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"path\":"); jb_esc(&jb, g_s1);
    jb_raw(&jb, ",\"size\":"); jb_u64(&jb, tot);
    jb_raw(&jb, ",\"truncated\":"); jb_bool(&jb, truncated);
    jb_raw(&jb, ",\"is_binary\":"); jb_bool(&jb, is_binary);
    jb_raw(&jb, ",\"content\":");
    if (is_binary) jb_raw(&jb, "\"\"");
    else jb_esc_len(&jb, g_fs_buf, tot);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_fs_write(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "path", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "path required");
        return;
    }
    if (!admin_path_safe(g_s1, true)) {
        reply_err(fd, "403 Forbidden", "Invalid or protected path");
        return;
    }
    if (!json_get_str(req->body, "content", g_content_in, sizeof(g_content_in))) {
        g_content_in[0] = 0;
    }
    int wfd = sys_open(g_s1, VFS_O_WRONLY | VFS_O_CREAT | VFS_O_TRUNC);
    if (wfd < 0) {
        reply_err(fd, "500 Internal Server Error", "Cannot open file for writing");
        return;
    }
    usize clen = strlen(g_content_in);
    usize off = 0;
    while (off < clen) {
        isize n = sys_write(wfd, g_content_in + off, clen - off);
        if (n <= 0) {
            sys_close(wfd);
            reply_err(fd, "500 Internal Server Error", "Write failed");
            return;
        }
        off += (usize)n;
    }
    sys_close(wfd);
    audit_log("ADMIN_FS_WRITE", 0, sess->uid, g_s1);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"bytes\":"); jb_u64(&jb, off);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_fs_mkdir(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "path", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "path required");
        return;
    }
    if (!admin_path_safe(g_s1, true)) {
        reply_err(fd, "403 Forbidden", "Invalid or protected path");
        return;
    }
    int rc = sys_mkdir(g_s1, 0755);
    if (rc != 0) {
        reply_err(fd, "400 Bad Request", "mkdir failed");
        return;
    }
    audit_log("ADMIN_FS_MKDIR", 0, sess->uid, g_s1);
    static const char ok[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
}

static void handle_fs_delete(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "path", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "path required");
        return;
    }
    if (!admin_path_safe(g_s1, true) || strcmp(g_s1, "/") == 0) {
        reply_err(fd, "403 Forbidden", "Protected path");
        return;
    }
    int rc = sys_unlink(g_s1);
    if (rc != 0) {
        reply_err(fd, "400 Bad Request", "delete failed");
        return;
    }
    audit_log("ADMIN_FS_DEL", 0, sess->uid, g_s1);
    static const char ok[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
}

static void handle_users_get(int fd) {
    int n = yam_account_list(g_accts, 32);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"users\":[");
    for (int i = 0; i < n; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, g_accts[i].name);
        jb_raw(&jb, ",\"uid\":"); jb_u64(&jb, g_accts[i].uid);
        jb_raw(&jb, ",\"gid\":"); jb_u64(&jb, g_accts[i].gid);
        jb_raw(&jb, ",\"home\":"); jb_esc(&jb, g_accts[i].home);
        jb_raw(&jb, ",\"admin\":"); jb_bool(&jb, g_accts[i].admin);
        jb_raw(&jb, ",\"must_change\":"); jb_bool(&jb, g_accts[i].must_change);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static bool username_valid(const char *u) {
    if (!u || !u[0]) return false;
    usize n = strlen(u);
    if (n > 31) return false;
    char c0 = u[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_')) return false;
    for (usize i = 1; i < n; i++) {
        char c = u[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static void handle_users_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1)) ||
        !json_get_str(req->body, "user", g_s2, sizeof(g_s2)) || !g_s2[0]) {
        reply_err(fd, "400 Bad Request", "action and user required");
        return;
    }
    if (!username_valid(g_s2)) {
        reply_err(fd, "400 Bad Request", "invalid username (use letters, digits, _, -, .)");
        return;
    }
    if (strcmp(g_s1, "create") == 0 || strcmp(g_s1, "passwd") == 0) {
        if (!json_get_str(req->body, "password", g_pw, sizeof(g_pw)) || strlen(g_pw) < 4) {
            secure_zero(g_pw, sizeof(g_pw));
            reply_err(fd, "400 Bad Request", "password must be >= 4 chars");
            return;
        }
        bool is_admin = false;
        bool must_chg = false;
        if (strcmp(g_s1, "passwd") == 0) {
            yam_account_t cur;
            if (yam_account_lookup(g_s2, &cur)) is_admin = cur.admin;
        }
        (void)json_get_bool(req->body, "admin", &is_admin);
        (void)json_get_bool(req->body, "must_change", &must_chg);
        bool ok = yam_account_set_ex(g_s2, g_pw, is_admin, must_chg);
        secure_zero(g_pw, sizeof(g_pw));
        if (!ok) {
            reply_err(fd, "500 Internal Server Error", "failed to update user");
            return;
        }
    } else if (strcmp(g_s1, "sshkey") == 0) {
        if (!json_get_str(req->body, "pubkey_hex", g_s3, sizeof(g_s3)) || strlen(g_s3) != 64) {
            reply_err(fd, "400 Bad Request", "pubkey_hex must be 64 hex chars (Ed25519)");
            return;
        }
        if (!yam_account_set_sshkey(g_s2, g_s3)) {
            reply_err(fd, "500 Internal Server Error", "failed to save ssh key");
            return;
        }
    } else if (strcmp(g_s1, "delete") == 0) {
        if (strcmp(g_s2, "root") == 0 || strcmp(g_s2, sess->user) == 0) {
            reply_err(fd, "403 Forbidden", "Cannot delete root or current user");
            return;
        }
        if (!yam_account_delete(g_s2)) {
            reply_err(fd, "400 Bad Request", "failed to delete user");
            return;
        }
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }
    ksnprintf(g_s4, sizeof(g_s4), "%s user=%s", g_s1, g_s2);
    audit_log("ADMIN_USER", 0, sess->uid, g_s4);
    static const char ok[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
}

static void handle_packages_get(int fd) {
    g_pkg_count = 0;
    int rc = ypkg_index_each(pkg_collect_cb, NULL);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"index_ready\":"); jb_bool(&jb, rc >= 0);
    jb_raw(&jb, ",\"packages\":[");
    for (u32 i = 0; i < g_pkg_count; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, g_pkgs[i].name);
        jb_raw(&jb, ",\"version\":"); jb_esc(&jb, g_pkgs[i].version);
        jb_raw(&jb, ",\"install_path\":"); jb_esc(&jb, g_pkgs[i].install_path);
        jb_raw(&jb, ",\"manifest_url\":"); jb_esc(&jb, g_pkgs[i].manifest_url);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_packages_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required (remove|refresh)");
        return;
    }
    int rc = -1;
    g_s3[0] = 0;
    if (strcmp(g_s1, "install") == 0) {
        if (!json_get_str(req->body, "name", g_s2, sizeof(g_s2)) || !g_s2[0]) {
            reply_err(fd, "400 Bad Request", "package name required");
            return;
        }
        ypkg_index_row_t row;
        memset(&row, 0, sizeof(row));
        rc = ypkg_index_lookup(g_s2, &row);
        if (rc == 0) {
            if (ypkg_split_https_url(row.manifest_url, g_s4, sizeof(g_s4), g_s5, sizeof(g_s5)) == 0) {
                u32 lerr = 0;
                rc = ypkg_install(g_s4, g_s5, NULL, row.install_path, &lerr, g_s3, sizeof(g_s3));
            } else {
                rc = -1;
                strncpy(g_s3, "invalid manifest URL in index", sizeof(g_s3) - 1);
            }
        } else {
            strncpy(g_s3, "package not found in index", sizeof(g_s3) - 1);
        }
    } else if (strcmp(g_s1, "remove") == 0) {
        if (!json_get_str(req->body, "name", g_s2, sizeof(g_s2)) || !g_s2[0]) {
            reply_err(fd, "400 Bad Request", "package name required");
            return;
        }
        rc = ypkg_remove(g_s2, g_s3, sizeof(g_s3));
    } else if (strcmp(g_s1, "refresh") == 0) {
        if (!json_get_str(req->body, "url", g_s2, sizeof(g_s2)) || !g_s2[0]) {
            reply_err(fd, "400 Bad Request", "index url required");
            return;
        }
        rc = ypkg_index_fetch(g_s2, g_s3, sizeof(g_s3));
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }
    audit_log("ADMIN_PKG", 0, sess->uid, g_s1);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, rc >= 0);
    jb_raw(&jb, ",\"rc\":"); jb_i64(&jb, rc);
    jb_raw(&jb, ",\"message\":"); jb_esc(&jb, g_s3);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, rc >= 0 ? "200 OK" : "400 Bad Request", "", jb.buf, jb.len);
}

static void handle_logs_get(int fd) {
    int total = klog_count();
    int start = total > 180 ? (total - 180) : 0;
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"total\":"); jb_u64(&jb, (u64)total);
    jb_raw(&jb, ",\"lines\":[");
    bool first = true;
    for (int i = start; i < total; i++) {
        u64 ms = 0;
        const char *txt = NULL;
        if (!klog_get(i, &ms, &txt) || !txt) continue;
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"ms\":"); jb_u64(&jb, ms);
        jb_raw(&jb, ",\"text\":"); jb_esc(&jb, txt);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_logs_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required (clear|flush)");
        return;
    }
    int bytes = 0;
    if (strcmp(g_s1, "clear") == 0) {
        klog_clear();
        audit_log("ADMIN_LOGS", 0, sess->uid, "clear");
    } else if (strcmp(g_s1, "flush") == 0) {
        bytes = klog_flush_file("/var/log/messages", 65536);
        audit_log("ADMIN_LOGS", 0, sess->uid, "flush");
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"bytes\":"); jb_i64(&jb, bytes);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_audit_get(int fd) {
    usize n = read_small_file(AUDIT_LOG_PATH, g_audit_buf, sizeof(g_audit_buf));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"path\":"); jb_esc(&jb, AUDIT_LOG_PATH);
    jb_raw(&jb, ",\"lines\":[");
    bool first = true;
    char *p = g_audit_buf;
    while (n > 0 && *p) {
        char *eol = p;
        while (*eol && *eol != '\n') eol++;
        usize ll = (usize)(eol - p);
        if (ll > 0 && p[ll - 1] == '\r') ll--;
        if (ll > 0) {
            if (!first) jb_ch(&jb, ',');
            first = false;
            jb_esc_len(&jb, p, ll);
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static bool has_bad_meta(const char *s) {
    for (; *s; s++) {
        if (*s == ';' || *s == '|' || *s == '&' || *s == '`' || *s == '$') return true;
    }
    return false;
}

static bool prog_name_safe(const char *s) {
    if (!s || !*s) return false;
    if (strstr(s, "..") != NULL) return false;
    for (; *s; s++) {
        char c = *s;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                  c == '-' || c == '/';
        if (!ok) return false;
    }
    return true;
}

static void handle_exec_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "cmd", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "cmd required");
        return;
    }
    char *cmd = g_s1;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    if (!*cmd) {
        reply_err(fd, "400 Bad Request", "empty command");
        return;
    }
    if (has_bad_meta(cmd)) {
        reply_err(fd, "400 Bad Request", "shell metacharacters not supported");
        return;
    }
    audit_log("ADMIN_EXEC", 0, sess->uid, cmd);

    i64 exit_code = 0;
    bool timed_out = false;
    g_exec_buf[0] = 0;

    if (strcmp(cmd, "help") == 0) {
        ksnprintf(g_exec_buf, sizeof(g_exec_buf),
                  "Built-ins:\n"
                  "  help              Show this help\n"
                  "  ver | uname -a    OS version and kernel banner\n"
                  "  uptime | hostname System uptime / hostname\n"
                  "  whoami | mem      Current user / physical RAM\n"
                  "  ps | services     Running tasks / manifest services\n"
                  "  net | df          Network interface / block devices & mounts\n"
                  "  ls [path]         List directory (default /)\n"
                  "  cat <path>        Print text file (protected files blocked)\n"
                  "  mounts            Show VFS mount table\n"
                  "Or run any /bin/* binary (e.g. spid3r-hello, yaudit --verify, yamwebctl site list).\n");
    } else if (strcmp(cmd, "ver") == 0) {
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "YamOS v%s (%s, %s)\n",
                  YAMOS_VERSION, YAMOS_ARCH, YAMOS_MODEL);
    } else if (strcmp(cmd, "uname") == 0 || strcmp(cmd, "uname -a") == 0) {
        char host[96] = "yamos";
        (void)yam_hostname_get(host, sizeof(host));
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "YamOS %s %s %s YamGraph\n",
                  host, YAMOS_VERSION, YAMOS_ARCH);
    } else if (strcmp(cmd, "uptime") == 0) {
        u64 ms = pit_uptime_ms();
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "up %lu.%03lu s\n",
                  (unsigned long)(ms / 1000), (unsigned long)(ms % 1000));
    } else if (strcmp(cmd, "hostname") == 0) {
        char host[96] = "yamos";
        (void)yam_hostname_get(host, sizeof(host));
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "%s\n", host);
    } else if (strcmp(cmd, "whoami") == 0) {
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "%s (uid=%u)\n", sess->user, (unsigned)sess->uid);
    } else if (strcmp(cmd, "mem") == 0) {
        u64 tot = pmm_total_memory();
        u64 fre = pmm_free_memory();
        u64 usd = tot > fre ? tot - fre : 0;
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "total=%lu MB used=%lu MB free=%lu MB\n",
                  (unsigned long)(tot / (1024 * 1024)),
                  (unsigned long)(usd / (1024 * 1024)),
                  (unsigned long)(fre / (1024 * 1024)));
    } else if (strcmp(cmd, "mounts") == 0) {
        int mc = vfs_mount_list(g_mounts, 24);
        usize off = 0;
        for (int i = 0; i < mc && off + 64 < sizeof(g_exec_buf); i++) {
            int w = ksnprintf(g_exec_buf + off, sizeof(g_exec_buf) - off,
                              "%-14s %-8s %s\n", g_mounts[i].mount_point,
                              g_mounts[i].fs_type, g_mounts[i].device);
            if (w <= 0) break;
            off += (usize)w;
        }
    } else if (strcmp(cmd, "ps") == 0) {
        u32 n = sched_snapshot_tasks(g_tasks, 64);
        usize off = 0;
        int w = ksnprintf(g_exec_buf, sizeof(g_exec_buf), "%-5s %-5s %-10s %-5s %s\n",
                          "PID", "PPID", "STATE", "CPU", "NAME");
        if (w > 0) off += (usize)w;
        for (u32 i = 0; i < n && off + 64 < sizeof(g_exec_buf); i++) {
            w = ksnprintf(g_exec_buf + off, sizeof(g_exec_buf) - off,
                          "%-5lu %-5lu %-10s %-5lu %s\n",
                          (unsigned long)g_tasks[i].pid, (unsigned long)g_tasks[i].ppid,
                          task_state_str(g_tasks[i].state), (unsigned long)g_tasks[i].cpu,
                          g_tasks[i].name);
            if (w <= 0) break;
            off += (usize)w;
        }
    } else if (strcmp(cmd, "services") == 0) {
        int cnt = yam_service_count();
        usize off = 0;
        for (int i = 0; i < cnt && off + 64 < sizeof(g_exec_buf); i++) {
            yam_service_status_t st;
            if (!yam_service_status(i, &st)) continue;
            int w = ksnprintf(g_exec_buf + off, sizeof(g_exec_buf) - off,
                              "%-14s %-12s en=%d pid=%lu\n",
                              st.name, st.state, st.enabled ? 1 : 0, (unsigned long)st.pid);
            if (w <= 0) break;
            off += (usize)w;
        }
    } else if (strcmp(cmd, "net") == 0) {
        int sc = net_tcp_snapshot(g_socks, 48);
        sc += net_udp_snapshot(g_socks + sc, 64 - sc);
        ksnprintf(g_exec_buf, sizeof(g_exec_buf),
                  "iface=%s up=%s ip=%u.%u.%u.%u mask=%u.%u.%u.%u gw=%u.%u.%u.%u sockets=%d\n",
                  g_net_iface.name ? g_net_iface.name : "none",
                  g_net_iface.is_up ? "yes" : "no",
                  (unsigned)((g_net_iface.ip_addr >> 24) & 0xFF), (unsigned)((g_net_iface.ip_addr >> 16) & 0xFF),
                  (unsigned)((g_net_iface.ip_addr >> 8) & 0xFF),  (unsigned)(g_net_iface.ip_addr & 0xFF),
                  (unsigned)((g_net_iface.netmask >> 24) & 0xFF), (unsigned)((g_net_iface.netmask >> 16) & 0xFF),
                  (unsigned)((g_net_iface.netmask >> 8) & 0xFF),  (unsigned)(g_net_iface.netmask & 0xFF),
                  (unsigned)((g_net_iface.gateway >> 24) & 0xFF), (unsigned)((g_net_iface.gateway >> 16) & 0xFF),
                  (unsigned)((g_net_iface.gateway >> 8) & 0xFF),  (unsigned)(g_net_iface.gateway & 0xFF),
                  sc);
    } else if (strcmp(cmd, "df") == 0) {
        u32 bc = block_device_count();
        usize off = 0;
        for (u32 i = 0; i < bc && off + 64 < sizeof(g_exec_buf); i++) {
            block_device_t *d = block_device_at(i);
            if (!d) continue;
            u64 mb = (d->sector_count * (u64)d->sector_size) / (1024ULL * 1024ULL);
            int w = ksnprintf(g_exec_buf + off, sizeof(g_exec_buf) - off,
                              "blk %-10s %-8s %lu MiB\n", d->name, block_kind_str(d->kind), (unsigned long)mb);
            if (w <= 0) break;
            off += (usize)w;
        }
        int mc = vfs_mount_list(g_mounts, 24);
        for (int i = 0; i < mc && off + 64 < sizeof(g_exec_buf); i++) {
            int w = ksnprintf(g_exec_buf + off, sizeof(g_exec_buf) - off,
                              "mnt %-14s %-8s %s\n", g_mounts[i].mount_point,
                              g_mounts[i].fs_type, g_mounts[i].device);
            if (w <= 0) break;
            off += (usize)w;
        }
    } else if (strcmp(cmd, "ls") == 0 || strncmp(cmd, "ls ", 3) == 0) {
        const char *dir = (strcmp(cmd, "ls") == 0) ? "/" : (cmd + 3);
        while (*dir == ' ' || *dir == '\t') dir++;
        if (!*dir) dir = "/";
        if (!admin_path_safe(dir, false)) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "ls: protected or invalid path: %s\n", dir);
            exit_code = 1;
        } else {
            vfs_dirent_t de;
            usize off = 0;
            u32 cnt = 0;
            for (u32 i = 0; i < 128 && off + 64 < sizeof(g_exec_buf); i++) {
                if (sys_readdir(dir, i, &de) != 0) break;
                int w = ksnprintf(g_exec_buf + off, sizeof(g_exec_buf) - off,
                                  "%s %-24s %lu\n", de.is_dir ? "d" : "-", de.name, (unsigned long)de.size);
                if (w <= 0) break;
                off += (usize)w;
                cnt++;
            }
            if (cnt == 0) ksnprintf(g_exec_buf, sizeof(g_exec_buf), "(empty or not a directory)\n");
        }
    } else if (strncmp(cmd, "cat ", 4) == 0) {
        const char *fp = cmd + 4;
        while (*fp == ' ' || *fp == '\t') fp++;
        if (!admin_path_safe(fp, false)) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "cat: protected or invalid path: %s\n", fp);
            exit_code = 1;
        } else {
            usize n = read_small_file(fp, g_exec_buf, sizeof(g_exec_buf));
            if (n == 0) {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "cat: cannot read or empty: %s\n", fp);
                exit_code = 1;
            }
        }
    } else {
        /* Tokenize argv[0..15] in-place into g_s2 */
        strncpy(g_s2, cmd, sizeof(g_s2) - 1);
        g_s2[sizeof(g_s2) - 1] = 0;
        const char *argv[17];
        int argc = 0;
        char *p = g_s2;
        while (*p && argc < 16) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = 0;
        }
        argv[argc] = NULL;
        if (argc == 0 || !prog_name_safe(argv[0])) {
            reply_err(fd, "400 Bad Request", "invalid command name");
            return;
        }
        (void)sys_unlink(ADMIN_EXEC_PATH);
        i64 pid = elf_spawn_resolved_capture(argv[0], argc, argv, ADMIN_EXEC_PATH);
        if (pid < 0) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "command not found or failed: %s\n", argv[0]);
            exit_code = 127;
        } else {
            i32 status = 0;
            u64 deadline = pit_uptime_ms() + 5000ULL;
            bool reaped = false;
            while (pit_uptime_ms() < deadline) {
                i64 wr = sched_waitpid(pid, &status, 1 /* WNOHANG */);
                if (wr > 0) {
                    exit_code = (status >> 8) & 0xFF;
                    reaped = true;
                    break;
                }
                if (wr < 0) {
                    exit_code = -1;
                    reaped = true;
                    break;
                }
                net_poll();
                task_sleep_ms(10);
            }
            if (!reaped) {
                timed_out = true;
                sched_kill_task((u64)pid);
                (void)sched_waitpid(pid, &status, 0);
                exit_code = 124;
            }
            (void)read_small_file(ADMIN_EXEC_PATH, g_exec_buf, sizeof(g_exec_buf));
            (void)sys_unlink(ADMIN_EXEC_PATH);
        }
    }

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"exit_code\":"); jb_i64(&jb, exit_code);
    jb_raw(&jb, ",\"timed_out\":"); jb_bool(&jb, timed_out);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_exec_buf);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ============================================================================
 * YamDB Studio (SQLite 3 / PG16 / MySQL 8.4 / YSBASE) & Spid3rWeb Apps Manager
 * ============================================================================ */

static void ensure_dir_ok(const char *path) {
    (void)sys_mkdir(path, 0755);
}

static bool write_whole_file(const char *path, const char *data, usize len) {
    int wfd = sys_open(path, VFS_O_WRONLY | VFS_O_CREAT | VFS_O_TRUNC);
    if (wfd < 0) return false;
    usize off = 0;
    while (off < len) {
        isize n = sys_write(wfd, data + off, len - off);
        if (n <= 0) {
            sys_close(wfd);
            return false;
        }
        off += (usize)n;
    }
    sys_close(wfd);
    return true;
}

static i32 run_bin_capture(const char *prog, int argc, const char **argv,
                           const char *out_path, char *out_buf, usize out_cap,
                           u64 timeout_ms, bool *timed_out) {
    if (timed_out) *timed_out = false;
    if (out_cap > 0) out_buf[0] = 0;
    (void)sys_unlink(out_path);
    i64 pid = elf_spawn_resolved_capture(prog, argc, argv, out_path);
    if (pid < 0) return -127;

    i32 exit_code = 0;
    i32 status = 0;
    u64 deadline = pit_uptime_ms() + timeout_ms;
    bool reaped = false;
    while (pit_uptime_ms() < deadline) {
        i64 wr = sched_waitpid(pid, &status, 1 /* WNOHANG */);
        if (wr > 0) {
            exit_code = (status >> 8) & 0xFF;
            reaped = true;
            break;
        }
        if (wr < 0) {
            exit_code = -1;
            reaped = true;
            break;
        }
        net_poll();
        task_sleep_ms(10);
    }
    if (!reaped) {
        if (timed_out) *timed_out = true;
        sched_kill_task((u64)pid);
        (void)sched_waitpid(pid, &status, 0);
        exit_code = 124;
    }
    (void)read_small_file(out_path, out_buf, out_cap);
    (void)sys_unlink(out_path);
    return exit_code;
}

static bool has_suffix_ci(const char *s, const char *suf) {
    usize sl = strlen(s), xl = strlen(suf);
    if (sl < xl) return false;
    const char *p = s + sl - xl;
    for (usize i = 0; i < xl; i++) {
        if (admin_tolower(p[i]) != admin_tolower(suf[i])) return false;
    }
    return true;
}

static bool db_path_allowed(const char *p, bool for_write) {
    if (!admin_path_safe(p, for_write)) return false;
    bool pfx_ok = (strncmp(p, "/var/lib/sqlite/", 16) == 0) ||
                  (strncmp(p, "/mnt/yamfs/", 11) == 0) ||
                  (strncmp(p, "/var/www/", 9) == 0) ||
                  (strncmp(p, "/tmp/", 5) == 0);
    if (!pfx_ok) return false;
    return has_suffix_ci(p, ".db") || has_suffix_ci(p, ".sqlite");
}

static bool sql_ident_valid(const char *s) {
    if (!s || !s[0]) return false;
    usize n = strlen(s);
    if (n > 64) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  c == '_' || (i > 0 && c >= '0' && c <= '9');
        if (!ok) return false;
    }
    return true;
}

static bool site_host_valid(const char *h) {
    if (!h || !h[0]) return false;
    usize n = strlen(h);
    if (n > 90) return false;
    if (h[0] == '.' || h[0] == '-' || h[n - 1] == '.' || h[n - 1] == '-') return false;
    for (usize i = 0; i < n; i++) {
        char c = h[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '-';
        if (!ok) return false;
        if (c == '.' && h[i + 1] == '.') return false;
    }
    return true;
}

static bool snap_name_valid(const char *s) {
    if (!s || !s[0]) return false;
    usize n = strlen(s);
    if (n > 48) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

static bool db_engine_valid(const char *e) {
    return strcmp(e, "sqlite") == 0 || strcmp(e, "pg16") == 0 ||
           strcmp(e, "mysql") == 0 || strcmp(e, "ysbase") == 0;
}

static bool toml_get_val(const char *toml, const char *key, char *out, usize cap) {
    out[0] = 0;
    usize klen = strlen(key);
    const char *p = toml;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        if (*p != '#' && *p != '[' && strncmp(p, key, klen) == 0) {
            const char *q = p + klen;
            while (q < eol && (*q == ' ' || *q == '\t')) q++;
            if (q < eol && *q == '=') {
                q++;
                while (q < eol && (*q == ' ' || *q == '\t')) q++;
                const char *end = eol;
                while (end > q && (end[-1] == ' ' || end[-1] == '\t')) end--;
                if (end - q >= 2 && *q == '"' && end[-1] == '"') {
                    q++;
                    end--;
                }
                usize n = (usize)(end - q);
                if (n >= cap) n = cap - 1;
                memcpy(out, q, n);
                out[n] = 0;
                return true;
            }
        }
        p = eol;
    }
    return false;
}

static void ysbase_load_conf(char *host, usize hcap, u32 *port,
                             char *user, usize ucap, char *db, usize dcap) {
    strncpy(host, "127.0.0.1", hcap - 1); host[hcap - 1] = 0;
    *port = 5433u;
    strncpy(user, "ysbase", ucap - 1); user[ucap - 1] = 0;
    strncpy(db, "ysbase", dcap - 1); db[dcap - 1] = 0;

    if (read_small_file(ADMIN_YSBASE_CONF, g_toml_buf, sizeof(g_toml_buf)) == 0) return;
    char tmp[96];
    if (toml_get_val(g_toml_buf, "host", tmp, sizeof(tmp)) && site_host_valid(tmp)) {
        strncpy(host, tmp, hcap - 1); host[hcap - 1] = 0;
    }
    if (toml_get_val(g_toml_buf, "port", tmp, sizeof(tmp)) && tmp[0]) {
        u32 pv = 0;
        bool ok = true;
        for (const char *c = tmp; *c; c++) {
            if (*c < '0' || *c > '9') { ok = false; break; }
            pv = pv * 10u + (u32)(*c - '0');
        }
        if (ok && pv >= 1u && pv <= 65535u) *port = pv;
    }
    if (toml_get_val(g_toml_buf, "user", tmp, sizeof(tmp)) && sql_ident_valid(tmp)) {
        strncpy(user, tmp, ucap - 1); user[ucap - 1] = 0;
    }
    if (toml_get_val(g_toml_buf, "database", tmp, sizeof(tmp)) && sql_ident_valid(tmp)) {
        strncpy(db, tmp, dcap - 1); db[dcap - 1] = 0;
    }
}

static void svc_status_json(jbuf_t *jb, const char *name) {
    int idx = yam_service_find(name);
    yam_service_status_t st;
    memset(&st, 0, sizeof(st));
    bool ok = (idx >= 0) && yam_service_status(idx, &st);
    jb_raw(jb, "{\"name\":"); jb_esc(jb, name);
    jb_raw(jb, ",\"exists\":"); jb_bool(jb, ok);
    jb_raw(jb, ",\"running\":"); jb_bool(jb, ok && strcmp(st.state, "running") == 0);
    jb_raw(jb, ",\"enabled\":"); jb_bool(jb, ok && st.enabled);
    jb_raw(jb, ",\"state\":"); jb_esc(jb, ok ? st.state : "missing");
    jb_ch(jb, '}');
}

static bool yamfs_is_mounted(void) {
    int mc = vfs_mount_list(g_mounts, 24);
    for (int i = 0; i < mc; i++) {
        if (strcmp(g_mounts[i].mount_point, "/mnt/yamfs") == 0) return true;
    }
    return false;
}

static void write_reload_sentinel(void) {
    ensure_dir_ok("/etc");
    ensure_dir_ok("/etc/yamos");
    char ts[32];
    int n = ksnprintf(ts, sizeof(ts), "%lu\n", (unsigned long)(pit_uptime_ms() / 1000ULL));
    if (n > 0) (void)write_whole_file(ADMIN_YAMWEB_RELOAD, ts, (usize)n);
}

static bool file_exists_readable(const char *path) {
    int f = sys_open(path, VFS_O_RDONLY);
    if (f < 0) return false;
    sys_close(f);
    return true;
}

static void handle_db_status(int fd) {
    u32 yport = 5433u;
    ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yport,
                     g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
    ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yport);

    const char *argv[14];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "status";
    argv[argc++] = "--ysbase-host"; argv[argc++] = g_ys_host;
    argv[argc++] = "--ysbase-port"; argv[argc++] = g_ys_port_str;
    argv[argc++] = "--ysbase-user"; argv[argc++] = g_ys_user;
    argv[argc++] = "--ysbase-db";   argv[argc++] = g_ys_db;
    int pg_idx = yam_service_find("pg16d");
    yam_service_status_t pg_st;
    memset(&pg_st, 0, sizeof(pg_st));
    if (pg_idx < 0 || !yam_service_status(pg_idx, &pg_st) || strcmp(pg_st.state, "running") != 0) {
        argv[argc++] = "--skip-pg16";
    }
    int my_idx = yam_service_find("mysqld");
    yam_service_status_t my_st;
    memset(&my_st, 0, sizeof(my_st));
    if (my_idx < 0 || !yam_service_status(my_idx, &my_st) || strcmp(my_st.state, "running") != 0) {
        argv[argc++] = "--skip-mysql";
    }
    argv[argc] = NULL;
    bool to = false;
    (void)run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                          g_db_out, sizeof(g_db_out), 6000ULL, &to);
    bool have_json = (g_db_out[0] == '{');

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"services\":{\"pg16d\":"); svc_status_json(&jb, "pg16d");
    jb_raw(&jb, ",\"mysqld\":"); svc_status_json(&jb, "mysqld");
    jb_raw(&jb, "},\"yamfs_mounted\":"); jb_bool(&jb, yamfs_is_mounted());
    jb_raw(&jb, ",\"ysbase_profile\":{\"host\":"); jb_esc(&jb, g_ys_host);
    jb_raw(&jb, ",\"port\":"); jb_u64(&jb, (u64)yport);
    jb_raw(&jb, ",\"user\":"); jb_esc(&jb, g_ys_user);
    jb_raw(&jb, ",\"database\":"); jb_esc(&jb, g_ys_db);
    jb_raw(&jb, "},\"probe\":");
    if (have_json) jb_raw(&jb, g_db_out);
    else jb_raw(&jb, "{\"ok\":false,\"sqlite_ok\":false,\"sqlite_dbs\":[],\"pg16\":{\"up\":false,\"port\":5432,\"version\":\"\",\"shm\":\"\"},\"mysql\":{\"up\":false,\"port\":3306,\"version\":\"\",\"shm\":\"\"},\"ysbase\":{\"up\":false,\"version\":\"\"}}");
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_db_setup(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required");
        return;
    }

    if (strcmp(g_s1, "engine_start") == 0 || strcmp(g_s1, "engine_stop") == 0 ||
        strcmp(g_s1, "engine_enable") == 0 || strcmp(g_s1, "engine_disable") == 0) {
        if (!json_get_str(req->body, "engine", g_s2, sizeof(g_s2))) {
            reply_err(fd, "400 Bad Request", "engine required");
            return;
        }
        if (strcmp(g_s2, "pg16d") != 0 && strcmp(g_s2, "mysqld") != 0) {
            reply_err(fd, "400 Bad Request", "engine must be pg16d or mysqld");
            return;
        }
        int rc = 0;
        if (strcmp(g_s1, "engine_start") == 0) {
            rc = yam_service_start(g_s2);
            if (rc == -2) rc = 0;
        } else if (strcmp(g_s1, "engine_stop") == 0) {
            rc = yam_service_stop(g_s2);
            if (rc == -3) rc = 0;
        } else if (strcmp(g_s1, "engine_enable") == 0) {
            rc = yam_service_set_enabled(g_s2, true);
        } else {
            rc = yam_service_set_enabled(g_s2, false);
        }
        if (rc != 0) {
            reply_err(fd, "500 Internal Server Error", "service operation failed");
            return;
        }
        audit_log("ADMIN_DB_SVC", 0, sess->uid, g_s2);
        static const char ok[] = "{\"ok\":true}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }

    if (strcmp(g_s1, "sqlite_create") == 0) {
        if (!json_get_str(req->body, "db", g_db_file, sizeof(g_db_file)) || !g_db_file[0]) {
            reply_err(fd, "400 Bad Request", "db path required");
            return;
        }
        if (!db_path_allowed(g_db_file, true)) {
            reply_err(fd, "403 Forbidden", "Invalid or disallowed SQLite path");
            return;
        }
        ensure_dir_ok("/var");
        ensure_dir_ok("/var/lib");
        ensure_dir_ok("/var/lib/sqlite");
        g_s3[0] = 0;
        (void)json_get_str(req->body, "seed", g_s3, sizeof(g_s3));
        const char *argv[10];
        int argc = 0;
        argv[argc++] = "yamdbctl";
        argv[argc++] = "init";
        argv[argc++] = "--engine";
        argv[argc++] = "sqlite";
        argv[argc++] = "--db";
        argv[argc++] = g_db_file;
        if (strcmp(g_s3, "spid3rweb") == 0) {
            argv[argc++] = "--seed";
            argv[argc++] = "spid3rweb";
        }
        argv[argc] = NULL;
        bool to = false;
        i32 ec = run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                                 g_db_out, sizeof(g_db_out), 5000ULL, &to);
        audit_log("ADMIN_DB_INIT", 0, sess->uid, g_db_file);
        if (g_db_out[0] == '{') {
            httpd_reply_json(fd, ec == 0 ? "200 OK" : "500 Internal Server Error",
                             "", g_db_out, strlen(g_db_out));
        } else {
            reply_err(fd, "500 Internal Server Error", "yamdbctl init failed");
        }
        return;
    }

    if (strcmp(g_s1, "ysbase_profile") == 0) {
        if (!json_get_str(req->body, "host", g_ys_host, sizeof(g_ys_host)) ||
            !site_host_valid(g_ys_host)) {
            reply_err(fd, "400 Bad Request", "Valid host required");
            return;
        }
        i64 port = 5433;
        (void)json_get_i64(req->body, "port", &port);
        if (port < 1 || port > 65535) {
            reply_err(fd, "400 Bad Request", "port must be 1..65535");
            return;
        }
        if (!json_get_str(req->body, "user", g_ys_user, sizeof(g_ys_user)) ||
            !sql_ident_valid(g_ys_user)) {
            strncpy(g_ys_user, "ysbase", sizeof(g_ys_user) - 1);
        }
        if (!json_get_str(req->body, "database", g_ys_db, sizeof(g_ys_db)) ||
            !sql_ident_valid(g_ys_db)) {
            strncpy(g_ys_db, "ysbase", sizeof(g_ys_db) - 1);
        }
        ensure_dir_ok("/etc");
        ensure_dir_ok("/etc/yamos");
        int n = ksnprintf(g_toml_buf, sizeof(g_toml_buf),
                          "host = \"%s\"\nport = %ld\nuser = \"%s\"\ndatabase = \"%s\"\n",
                          g_ys_host, (long)port, g_ys_user, g_ys_db);
        if (n <= 0 || !write_whole_file(ADMIN_YSBASE_CONF, g_toml_buf, (usize)n)) {
            reply_err(fd, "500 Internal Server Error", "Failed saving ysbase.conf");
            return;
        }
        audit_log("ADMIN_DB_YSBASE", 0, sess->uid, g_ys_host);
        static const char ok[] = "{\"ok\":true}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }

    if (strcmp(g_s1, "snapshot") == 0 || strcmp(g_s1, "rollback") == 0) {
        if (!yamfs_is_mounted()) {
            reply_err(fd, "400 Bad Request", "/mnt/yamfs is not mounted");
            return;
        }
        if (!json_get_str(req->body, "name", g_s2, sizeof(g_s2)) || !snap_name_valid(g_s2)) {
            reply_err(fd, "400 Bad Request", "Invalid snapshot name");
            return;
        }
        const char *argv[] = { "yamwebctl", "db", g_s1, g_s2, "/mnt/yamfs", NULL };
        bool to = false;
        i32 ec = run_bin_capture("yamwebctl", 5, argv, ADMIN_DB_OUT_PATH,
                                 g_db_out, sizeof(g_db_out), 8000ULL, &to);
        audit_log("ADMIN_DB_SNAP", 0, sess->uid, g_s2);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ec == 0 && !to);
        jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, ec == 0 ? "200 OK" : "500 Internal Server Error", "", jb.buf, jb.len);
        return;
    }

    reply_err(fd, "400 Bad Request", "Unknown setup action");
}

static void handle_db_tables(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "engine", g_db_engine, sizeof(g_db_engine))) {
        strcpy(g_db_engine, "sqlite");
    }
    if (!db_engine_valid(g_db_engine)) {
        reply_err(fd, "400 Bad Request", "Invalid engine");
        return;
    }
    const char *argv[14];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "tables";
    argv[argc++] = "--engine";
    argv[argc++] = g_db_engine;

    if (strcmp(g_db_engine, "sqlite") == 0) {
        if (!query_get_param(req->query, "db", g_db_file, sizeof(g_db_file)) || !g_db_file[0]) {
            strcpy(g_db_file, "/var/lib/sqlite/yamos.db");
        }
        if (!db_path_allowed(g_db_file, false)) {
            reply_err(fd, "403 Forbidden", "Invalid or disallowed SQLite path");
            return;
        }
        argv[argc++] = "--db";
        argv[argc++] = g_db_file;
    } else if (strcmp(g_db_engine, "ysbase") == 0) {
        u32 yp = 5433u;
        ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                         g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
        ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
        argv[argc++] = "--host"; argv[argc++] = g_ys_host;
        argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
        argv[argc++] = "--user"; argv[argc++] = g_ys_user;
        argv[argc++] = "--database"; argv[argc++] = g_ys_db;
    }
    argv[argc] = NULL;

    bool to = false;
    (void)run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                          g_db_out, sizeof(g_db_out), 6000ULL, &to);
    if (g_db_out[0] == '{') {
        httpd_reply_json(fd, "200 OK", "", g_db_out, strlen(g_db_out));
    } else {
        reply_err(fd, "500 Internal Server Error", "yamdbctl tables failed");
    }
}

static void handle_db_browse(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "engine", g_db_engine, sizeof(g_db_engine))) {
        strcpy(g_db_engine, "sqlite");
    }
    if (!db_engine_valid(g_db_engine)) {
        reply_err(fd, "400 Bad Request", "Invalid engine");
        return;
    }
    if (!query_get_param(req->query, "table", g_db_table, sizeof(g_db_table)) ||
        !sql_ident_valid(g_db_table)) {
        reply_err(fd, "400 Bad Request", "Valid table name required");
        return;
    }
    if (!query_get_param(req->query, "limit", g_lim_str, sizeof(g_lim_str))) strcpy(g_lim_str, "50");
    if (!query_get_param(req->query, "offset", g_off_str, sizeof(g_off_str))) strcpy(g_off_str, "0");

    const char *argv[20];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "browse";
    argv[argc++] = "--engine"; argv[argc++] = g_db_engine;
    argv[argc++] = "--table";  argv[argc++] = g_db_table;
    argv[argc++] = "--limit";  argv[argc++] = g_lim_str;
    argv[argc++] = "--offset"; argv[argc++] = g_off_str;

    if (strcmp(g_db_engine, "sqlite") == 0) {
        if (!query_get_param(req->query, "db", g_db_file, sizeof(g_db_file)) || !g_db_file[0]) {
            strcpy(g_db_file, "/var/lib/sqlite/yamos.db");
        }
        if (!db_path_allowed(g_db_file, false)) {
            reply_err(fd, "403 Forbidden", "Invalid or disallowed SQLite path");
            return;
        }
        argv[argc++] = "--db"; argv[argc++] = g_db_file;
    } else if (strcmp(g_db_engine, "ysbase") == 0) {
        u32 yp = 5433u;
        ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                         g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
        ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
        argv[argc++] = "--host"; argv[argc++] = g_ys_host;
        argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
        argv[argc++] = "--user"; argv[argc++] = g_ys_user;
        argv[argc++] = "--database"; argv[argc++] = g_ys_db;
    }
    argv[argc] = NULL;

    bool to = false;
    (void)run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                          g_db_out, sizeof(g_db_out), 6000ULL, &to);
    if (g_db_out[0] == '{') {
        httpd_reply_json(fd, "200 OK", "", g_db_out, strlen(g_db_out));
    } else {
        reply_err(fd, "500 Internal Server Error", "yamdbctl browse failed");
    }
}

static void handle_db_query(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "engine", g_db_engine, sizeof(g_db_engine))) {
        strcpy(g_db_engine, "sqlite");
    }
    if (!db_engine_valid(g_db_engine)) {
        reply_err(fd, "400 Bad Request", "Invalid engine");
        return;
    }
    if (!json_get_str(req->body, "sql", g_sql_in, sizeof(g_sql_in)) || !g_sql_in[0]) {
        reply_err(fd, "400 Bad Request", "sql required");
        return;
    }
    usize slen = strlen(g_sql_in);
    if (slen > ADMIN_SQL_IN_MAX) {
        reply_err(fd, "413 Payload Too Large", "SQL query too large");
        return;
    }

    const char *argv[16];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "query";
    argv[argc++] = "--engine"; argv[argc++] = g_db_engine;
    argv[argc++] = "--sql-file"; argv[argc++] = ADMIN_SQL_IN_PATH;

    if (strcmp(g_db_engine, "sqlite") == 0) {
        if (!json_get_str(req->body, "db", g_db_file, sizeof(g_db_file)) || !g_db_file[0]) {
            strcpy(g_db_file, "/var/lib/sqlite/yamos.db");
        }
        if (!db_path_allowed(g_db_file, true)) {
            reply_err(fd, "403 Forbidden", "Invalid or disallowed SQLite path");
            return;
        }
        argv[argc++] = "--db"; argv[argc++] = g_db_file;
    } else if (strcmp(g_db_engine, "ysbase") == 0) {
        u32 yp = 5433u;
        ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                         g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
        ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
        argv[argc++] = "--host"; argv[argc++] = g_ys_host;
        argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
        argv[argc++] = "--user"; argv[argc++] = g_ys_user;
        argv[argc++] = "--database"; argv[argc++] = g_ys_db;
    }
    argv[argc] = NULL;

    if (!write_whole_file(ADMIN_SQL_IN_PATH, g_sql_in, slen)) {
        reply_err(fd, "500 Internal Server Error", "Cannot stage SQL input");
        return;
    }
    bool to = false;
    (void)run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                          g_db_out, sizeof(g_db_out), 6000ULL, &to);
    (void)sys_unlink(ADMIN_SQL_IN_PATH);
    audit_log("ADMIN_DB_QUERY", 0, sess->uid, g_db_engine);

    if (g_db_out[0] == '{') {
        httpd_reply_json(fd, "200 OK", "", g_db_out, strlen(g_db_out));
    } else {
        reply_err(fd, "500 Internal Server Error", to ? "Query timed out" : "yamdbctl query failed");
    }
}

static void handle_apps_get(int fd) {
    int nbins = 0;
    strcpy(g_app_bins[nbins++], "/bin/yamweb-app");
    vfs_dirent_t de;
    for (u32 i = 0; i < 32 && nbins < 16; i++) {
        if (sys_readdir("/opt/apps", i, &de) != 0) break;
        if (de.is_dir || !has_suffix_ci(de.name, ".elf")) continue;
        ksnprintf(g_app_bins[nbins++], sizeof(g_app_bins[0]), "/opt/apps/%s", de.name);
    }

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"stack\":{\"yamweb\":"); svc_status_json(&jb, "yamweb");
    jb_raw(&jb, ",\"yamweb_app\":"); svc_status_json(&jb, "yamweb-app");
    jb_raw(&jb, ",\"pg16d\":"); svc_status_json(&jb, "pg16d");
    jb_raw(&jb, ",\"mysqld\":"); svc_status_json(&jb, "mysqld");
    jb_raw(&jb, "},\"binaries\":[");
    for (int i = 0; i < nbins; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_esc(&jb, g_app_bins[i]);
    }
    jb_raw(&jb, "],\"sites\":[");

    int emitted = 0;
    for (u32 i = 0; i < 64 && emitted < 32; i++) {
        if (sys_readdir(ADMIN_SITES_DIR, i, &de) != 0) break;
        if (de.is_dir || !has_suffix_ci(de.name, ".toml")) continue;
        ksnprintf(g_site_toml, sizeof(g_site_toml), "%s/%s", ADMIN_SITES_DIR, de.name);
        if (read_small_file(g_site_toml, g_toml_buf, sizeof(g_toml_buf)) == 0) continue;

        toml_get_val(g_toml_buf, "host", g_site_host, sizeof(g_site_host));
        toml_get_val(g_toml_buf, "app", g_site_app, sizeof(g_site_app));
        toml_get_val(g_toml_buf, "doc_root", g_site_doc, sizeof(g_site_doc));
        toml_get_val(g_toml_buf, "upstream", g_site_up, sizeof(g_site_up));
        toml_get_val(g_toml_buf, "db_driver", g_site_drv, sizeof(g_site_drv));
        toml_get_val(g_toml_buf, "db_dsn", g_site_dsn, sizeof(g_site_dsn));
        toml_get_val(g_toml_buf, "tls", g_site_tls, sizeof(g_site_tls));
        toml_get_val(g_toml_buf, "waf", g_site_waf, sizeof(g_site_waf));
        toml_get_val(g_toml_buf, "rate_limit_rps", g_site_rl, sizeof(g_site_rl));

        if (!g_site_host[0]) {
            usize dl = strlen(de.name);
            if (dl > 5) {
                memcpy(g_site_host, de.name, dl - 5);
                g_site_host[dl - 5] = 0;
            }
        }
        if (!g_site_doc[0]) {
            ksnprintf(g_site_doc, sizeof(g_site_doc), "/var/www/%s", g_site_host);
        }
        ksnprintf(g_site_env, sizeof(g_site_env), "%s/.env", g_site_doc);
        bool has_env = file_exists_readable(g_site_env);
        ksnprintf(g_site_env, sizeof(g_site_env), "%s/spider.toml", g_site_doc);
        bool has_spider = file_exists_readable(g_site_env);

        if (emitted > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"host\":"); jb_esc(&jb, g_site_host);
        jb_raw(&jb, ",\"toml\":"); jb_esc(&jb, g_site_toml);
        jb_raw(&jb, ",\"app\":"); jb_esc(&jb, g_site_app);
        jb_raw(&jb, ",\"doc_root\":"); jb_esc(&jb, g_site_doc);
        jb_raw(&jb, ",\"upstream\":"); jb_esc(&jb, g_site_up);
        jb_raw(&jb, ",\"db_driver\":"); jb_esc(&jb, g_site_drv[0] ? g_site_drv : "sqlite");
        jb_raw(&jb, ",\"db_dsn\":"); jb_esc(&jb, g_site_dsn);
        jb_raw(&jb, ",\"tls\":"); jb_esc(&jb, g_site_tls[0] ? g_site_tls : "local");
        jb_raw(&jb, ",\"waf\":"); jb_esc(&jb, g_site_waf[0] ? g_site_waf : "on");
        jb_raw(&jb, ",\"rate_limit_rps\":"); jb_esc(&jb, g_site_rl[0] ? g_site_rl : "1000");
        jb_raw(&jb, ",\"has_env\":"); jb_bool(&jb, has_env);
        jb_raw(&jb, ",\"has_spider_toml\":"); jb_bool(&jb, has_spider);
        jb_ch(&jb, '}');
        emitted++;
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_apps_install(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "host", g_site_host, sizeof(g_site_host)) ||
        !site_host_valid(g_site_host)) {
        reply_err(fd, "400 Bad Request", "Valid hostname required");
        return;
    }
    if (!json_get_str(req->body, "app", g_site_app, sizeof(g_site_app)) || !g_site_app[0]) {
        strcpy(g_site_app, "/bin/yamweb-app");
    }
    if (!admin_path_safe(g_site_app, false)) {
        reply_err(fd, "403 Forbidden", "Invalid app binary path");
        return;
    }
    if (!json_get_str(req->body, "upstream", g_site_up, sizeof(g_site_up)) || !g_site_up[0]) {
        strcpy(g_site_up, "127.0.0.1:9001");
    }
    if (!json_get_str(req->body, "db_driver", g_site_drv, sizeof(g_site_drv)) || !g_site_drv[0]) {
        strcpy(g_site_drv, "sqlite");
    }
    if (!db_engine_valid(g_site_drv)) {
        reply_err(fd, "400 Bad Request", "db_driver must be sqlite, pg16, mysql, or ysbase");
        return;
    }
    if (!json_get_str(req->body, "tls", g_site_tls, sizeof(g_site_tls)) ||
        (strcmp(g_site_tls, "local") != 0 && strcmp(g_site_tls, "acme") != 0)) {
        strcpy(g_site_tls, "local");
    }
    if (!json_get_str(req->body, "waf", g_site_waf, sizeof(g_site_waf)) ||
        (strcmp(g_site_waf, "on") != 0 && strcmp(g_site_waf, "off") != 0)) {
        strcpy(g_site_waf, "on");
    }
    i64 rl = 1000;
    (void)json_get_i64(req->body, "rate_limit_rps", &rl);
    if (rl < 10) rl = 10;
    if (rl > 100000) rl = 100000;
    bool start_stack = true;
    (void)json_get_bool(req->body, "start_stack", &start_stack);

    ensure_dir_ok("/etc");
    ensure_dir_ok("/etc/yamos");
    ensure_dir_ok(ADMIN_SITES_DIR);
    ensure_dir_ok("/etc/yamos/certs");
    ensure_dir_ok("/var");
    ensure_dir_ok("/var/www");
    ensure_dir_ok("/var/lib");
    ensure_dir_ok("/var/lib/sqlite");

    ksnprintf(g_site_doc, sizeof(g_site_doc), "/var/www/%s", g_site_host);
    ensure_dir_ok(g_site_doc);
    ksnprintf(g_s2, sizeof(g_s2), "%s/storage", g_site_doc);
    ensure_dir_ok(g_s2);
    ksnprintf(g_s2, sizeof(g_s2), "%s/storage/database", g_site_doc);
    ensure_dir_ok(g_s2);

    u8 rnd[16];
    devfs_rng_bytes(rnd, sizeof(rnd));
    bytes_to_hex(rnd, sizeof(rnd), g_site_key);

    g_site_sqlpath[0] = 0;
    if (strcmp(g_site_drv, "sqlite") == 0) {
        if (!json_get_str(req->body, "db_path", g_site_sqlpath, sizeof(g_site_sqlpath)) || !g_site_sqlpath[0]) {
            ksnprintf(g_site_sqlpath, sizeof(g_site_sqlpath), "/var/lib/sqlite/%s.db", g_site_host);
        }
        if (!db_path_allowed(g_site_sqlpath, true)) {
            reply_err(fd, "403 Forbidden", "Invalid SQLite db_path");
            return;
        }
        ksnprintf(g_site_dsn, sizeof(g_site_dsn), "sqlite://%s", g_site_sqlpath);
        const char *argv[] = { "yamdbctl", "init", "--engine", "sqlite", "--db", g_site_sqlpath, "--seed", "spid3rweb", NULL };
        bool to = false;
        (void)run_bin_capture("yamdbctl", 8, argv, ADMIN_DB_OUT_PATH,
                              g_db_out, sizeof(g_db_out), 5000ULL, &to);
        ksnprintf(g_env_buf, sizeof(g_env_buf),
                  "APP_NAME=%s\nAPP_ENV=production\nAPP_KEY=%s\n"
                  "SPID3R_DB_DRIVER=sqlite\nSPID3R_DB_PATH=%s\n"
                  "SPID3R_SESSION_COOKIE=spid3r_session\nSPID3R_LOG_LEVEL=info\n",
                  g_site_host, g_site_key, g_site_sqlpath);
    } else if (strcmp(g_site_drv, "pg16") == 0) {
        strcpy(g_site_dsn, "postgres://postgres@127.0.0.1:5432/yamos?sslmode=disable");
        ksnprintf(g_env_buf, sizeof(g_env_buf),
                  "APP_NAME=%s\nAPP_ENV=production\nAPP_KEY=%s\n"
                  "SPID3R_DB_DRIVER=postgres\nSPID3R_PG_HOST=127.0.0.1\nSPID3R_PG_PORT=5432\n"
                  "SPID3R_PG_USER=postgres\nSPID3R_PG_DATABASE=yamos\n"
                  "SPID3R_SESSION_COOKIE=spid3r_session\nSPID3R_LOG_LEVEL=info\n",
                  g_site_host, g_site_key);
    } else if (strcmp(g_site_drv, "ysbase") == 0) {
        u32 yp = 5433u;
        ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                         g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
        ksnprintf(g_site_dsn, sizeof(g_site_dsn), "postgres://%s@%s:%u/%s?sslmode=disable",
                  g_ys_user, g_ys_host, (unsigned)yp, g_ys_db);
        ksnprintf(g_env_buf, sizeof(g_env_buf),
                  "APP_NAME=%s\nAPP_ENV=production\nAPP_KEY=%s\n"
                  "SPID3R_DB_DRIVER=postgres\nSPID3R_PG_HOST=%s\nSPID3R_PG_PORT=%u\n"
                  "SPID3R_PG_USER=%s\nSPID3R_PG_DATABASE=%s\n"
                  "SPID3R_SESSION_COOKIE=spid3r_session\nSPID3R_LOG_LEVEL=info\n",
                  g_site_host, g_site_key, g_ys_host, (unsigned)yp, g_ys_user, g_ys_db);
    } else {
        strcpy(g_site_dsn, "mysql://root@127.0.0.1:3306/yamos?ssl=disable");
        ksnprintf(g_env_buf, sizeof(g_env_buf),
                  "APP_NAME=%s\nAPP_ENV=production\nAPP_KEY=%s\n"
                  "SPID3R_DB_DRIVER=mysql\nSPID3R_MYSQL_HOST=127.0.0.1\nSPID3R_MYSQL_PORT=3306\n"
                  "SPID3R_MYSQL_USER=root\nSPID3R_MYSQL_DATABASE=yamos\n"
                  "SPID3R_SESSION_COOKIE=spid3r_session\nSPID3R_LOG_LEVEL=info\n",
                  g_site_host, g_site_key);
    }

    ksnprintf(g_site_env, sizeof(g_site_env), "%s/.env", g_site_doc);
    if (!write_whole_file(g_site_env, g_env_buf, strlen(g_env_buf))) {
        reply_err(fd, "500 Internal Server Error", "Failed writing .env");
        return;
    }

    int sl = ksnprintf(g_toml_buf, sizeof(g_toml_buf),
                       "[package]\nname = \"%s\"\nversion = \"2.0.0\"\nentry = \"server.mt\"\n",
                       g_site_host);
    ksnprintf(g_s3, sizeof(g_s3), "%s/spider.toml", g_site_doc);
    if (sl > 0) (void)write_whole_file(g_s3, g_toml_buf, (usize)sl);

    int il = ksnprintf(g_toml_buf, sizeof(g_toml_buf),
                       "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                       "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                       "<title>%s — Spid3rWeb on YamOS</title>"
                       "<link rel=\"icon\" type=\"image/png\" href=\"http://127.0.0.1:8081/assets/yamos-app-icon.png\">"
                       "<style>"
                       "*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.5}"
                       ".wrap{max-width:760px;margin:36px auto;padding:0 16px}"
                       ".card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;margin-bottom:16px}"
                       "h1{margin:0 0 6px;font-size:24px;color:#f8fafc}h2{margin:0 0 12px;font-size:16px;color:#f8fafc}"
                       ".sub{margin:0;color:#94a3b8;font-size:14px}"
                       ".row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}"
                       ".bdg{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600;background:#334155;color:#cbd5e1}"
                       ".ok{background:#065f46;color:#d1fae5}.off{background:#7c2d12;color:#ffedd5}"
                       "input,select,button{font:inherit;font-size:14px;padding:8px 11px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc}"
                       "button{cursor:pointer;background:#2563eb;border-color:#2563eb;font-weight:600}"
                       "button.alt{background:#334155;border-color:#475569}button.del{background:#991b1b;border-color:#991b1b;padding:4px 9px;font-size:12px}"
                       ".task{display:flex;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid #334155}"
                       ".task:last-child{border-bottom:none}.done{text-decoration:line-through;color:#64748b}"
                       "a{color:#60a5fa;text-decoration:none}a:hover{text-decoration:underline}"
                       "pre{background:#0f172a;border:1px solid #334155;border-radius:8px;padding:10px;font-size:12px;overflow:auto;margin:10px 0 0}"
                       "</style></head><body><div class=\"wrap\">"
                       "<div class=\"card\"><div class=\"row\" style=\"justify-content:space-between\">"
                       "<div class=\"row\" style=\"gap:12px\"><img src=\"http://127.0.0.1:8081/assets/yamos-logo.png\" width=\"38\" height=\"38\" alt=\"YamOS\" style=\"display:block;flex-shrink:0\"><div><h1>%s</h1><p class=\"sub\">Spid3rWeb App hosted on YamOS &middot; YamWeb (:8080) &middot; Driver: <b>%s</b></p></div></div>"
                       "<a href=\"http://127.0.0.1:8081/admin/apps\">&larr; Admin Dashboard</a></div>"
                       "<div id=\"badges\" class=\"row\" style=\"margin-top:12px\"><span class=\"bdg\">Checking /api/health...</span></div></div>"
                       "<div class=\"card\"><h2>Spid3rWeb Task Manager</h2>"
                       "<form id=\"tf\" class=\"row\" style=\"margin-bottom:12px\">"
                       "<input id=\"ti\" placeholder=\"Add a new task...\" required maxlength=\"160\" style=\"flex:1;min-width:180px\">"
                       "<select id=\"tp\"><option value=\"1\">Normal</option><option value=\"2\">High</option><option value=\"3\">Urgent</option></select>"
                       "<button type=\"submit\">Add Task</button></form>"
                       "<div id=\"tl\"><p class=\"sub\">Loading tasks...</p></div></div>"
                       "<div class=\"card\"><h2>Database Transaction Probe</h2>"
                       "<div class=\"row\"><button id=\"txb\" type=\"button\" class=\"alt\">Test ACID Transaction (/api/tx)</button>"
                       "<a href=\"/api/health\" target=\"_blank\" rel=\"noopener\">/api/health</a> &middot; "
                       "<a href=\"/api/tasks\" target=\"_blank\" rel=\"noopener\">/api/tasks</a> &middot; "
                       "<a href=\"/api/tx\" target=\"_blank\" rel=\"noopener\">/api/tx</a></div>"
                       "<pre id=\"txo\" style=\"display:none\"></pre></div>"
                       "</div><script>"
                       "function el(id){return document.getElementById(id)}"
                       "function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;')}"
                       "async function loadHealth(){"
                       "try{var r=await fetch('/api/health');var d=await r.json();"
                       "el('badges').innerHTML='<span class=\"bdg '+(d.sqlite3?'ok':'off')+'\">SQLite 3: '+(d.sqlite3?'ON':'OFF')+'</span>'"
                       "+'<span class=\"bdg '+(d.pg16?'ok':'off')+'\">PG16: '+(d.pg16?'ON':'OFF')+'</span>'"
                       "+'<span class=\"bdg '+(d.mysql84?'ok':'off')+'\">MySQL 8.4: '+(d.mysql84?'ON':'OFF')+'</span>';"
                       "}catch(e){el('badges').innerHTML='<span class=\"bdg off\">Worker unreachable</span>'}}"
                       "async function loadTasks(){"
                       "try{var r=await fetch('/api/tasks');var d=await r.json();var arr=d.tasks||[];"
                       "if(!arr.length){el('tl').innerHTML='<p class=\"sub\">No tasks yet. Add one above!</p>';return}"
                       "el('tl').innerHTML=arr.map(function(t){var ck=t.done?'checked':'';var dc=t.done?'done':'';"
                       "var pl=['','Normal','High','Urgent'][t.priority]||'Normal';"
                       "return '<div class=\"task\"><input type=\"checkbox\" '+ck+' onchange=\"tog('+t.id+')\">'"
                       "+'<span class=\"'+dc+'\" style=\"flex:1\">'+esc(t.title)+'</span>'"
                       "+'<span class=\"bdg\">'+pl+'</span>'"
                       "+'<button type=\"button\" class=\"del\" onclick=\"del('+t.id+')\">Delete</button></div>';}).join('');"
                       "}catch(e){el('tl').innerHTML='<p class=\"sub\">Failed loading /api/tasks</p>'}}"
                       "async function tog(id){await fetch('/api/tasks/toggle',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id})});loadTasks()}"
                       "async function del(id){await fetch('/api/tasks/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id})});loadTasks()}"
                       "el('tf').onsubmit=async function(e){e.preventDefault();var t=el('ti').value.trim();if(!t)return;"
                       "var r=await fetch('/api/tasks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:t,priority:Number(el('tp').value)})});"
                       "if(r.ok){el('ti').value='';loadTasks()}};"
                       "el('txb').onclick=async function(){var o=el('txo');o.style.display='block';o.textContent='Running /api/tx...';"
                       "try{var r=await fetch('/api/tx');o.textContent=JSON.stringify(await r.json(),null,2)}catch(e){o.textContent='Error: '+e.message}};"
                       "loadHealth();loadTasks();"
                       "</script></body></html>\n",
                       g_site_host, g_site_host, g_site_drv);
    if (il >= (int)sizeof(g_toml_buf)) il = (int)sizeof(g_toml_buf) - 1;
    ksnprintf(g_s3, sizeof(g_s3), "%s/index.html", g_site_doc);
    if (il > 0) (void)write_whole_file(g_s3, g_toml_buf, (usize)il);
    bool set_default = true;
    (void)json_get_bool(req->body, "set_default", &set_default);
    if (set_default && il > 0) {
        ensure_dir_ok("/var/www/default");
        (void)write_whole_file("/var/www/default/index.html", g_toml_buf, (usize)il);
    }

    ksnprintf(g_site_toml, sizeof(g_site_toml), "%s/%s.toml", ADMIN_SITES_DIR, g_site_host);
    int tl = ksnprintf(g_toml_buf, sizeof(g_toml_buf),
                       "[site]\n"
                       "host = \"%s\"\n"
                       "app = \"%s\"\n"
                       "doc_root = \"%s\"\n"
                       "upstream = \"%s\"\n"
                       "db_driver = \"%s\"\n"
                       "db_dsn = \"%s\"\n"
                       "tls = \"%s\"\n"
                       "waf = \"%s\"\n"
                       "rate_limit_rps = %ld\n",
                       g_site_host, g_site_app, g_site_doc, g_site_up,
                       g_site_drv, g_site_dsn, g_site_tls, g_site_waf, (long)rl);
    if (tl <= 0 || !write_whole_file(g_site_toml, g_toml_buf, (usize)tl)) {
        reply_err(fd, "500 Internal Server Error", "Failed writing site manifest");
        return;
    }

    write_reload_sentinel();

    if (start_stack) {
        if (strcmp(g_site_drv, "pg16") == 0) {
            (void)yam_service_set_enabled("pg16d", true);
            (void)yam_service_start("pg16d");
        }
        if (strcmp(g_site_drv, "mysql") == 0) {
            (void)yam_service_set_enabled("mysqld", true);
            (void)yam_service_start("mysqld");
        }
        (void)yam_service_set_enabled("yamweb-app", true);
        (void)yam_service_set_enabled("yamweb", true);
        (void)yam_service_start("yamweb-app");
        (void)yam_service_start("yamweb");
    }

    audit_log("ADMIN_APP_INSTALL", 0, sess->uid, g_site_host);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"host\":"); jb_esc(&jb, g_site_host);
    jb_raw(&jb, ",\"toml\":"); jb_esc(&jb, g_site_toml);
    jb_raw(&jb, ",\"doc_root\":"); jb_esc(&jb, g_site_doc);
    jb_raw(&jb, ",\"env_path\":"); jb_esc(&jb, g_site_env);
    jb_raw(&jb, ",\"db_driver\":"); jb_esc(&jb, g_site_drv);
    jb_raw(&jb, ",\"db_dsn\":"); jb_esc(&jb, g_site_dsn);
    jb_raw(&jb, ",\"db_path\":"); jb_esc(&jb, g_site_sqlpath);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_apps_env_get(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "host", g_site_host, sizeof(g_site_host)) ||
        !site_host_valid(g_site_host)) {
        reply_err(fd, "400 Bad Request", "Valid host required");
        return;
    }
    ksnprintf(g_site_env, sizeof(g_site_env), "/var/www/%s/.env", g_site_host);
    if (!admin_path_safe(g_site_env, false)) {
        reply_err(fd, "403 Forbidden", "Disallowed path");
        return;
    }
    usize n = read_small_file(g_site_env, g_env_buf, sizeof(g_env_buf));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"host\":"); jb_esc(&jb, g_site_host);
    jb_raw(&jb, ",\"path\":"); jb_esc(&jb, g_site_env);
    jb_raw(&jb, ",\"content\":"); jb_esc_len(&jb, g_env_buf, n);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_apps_env_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "host", g_site_host, sizeof(g_site_host)) ||
        !site_host_valid(g_site_host)) {
        reply_err(fd, "400 Bad Request", "Valid host required");
        return;
    }
    if (!json_get_str(req->body, "content", g_env_buf, sizeof(g_env_buf))) {
        g_env_buf[0] = 0;
    }
    ksnprintf(g_site_env, sizeof(g_site_env), "/var/www/%s/.env", g_site_host);
    if (!admin_path_safe(g_site_env, true)) {
        reply_err(fd, "403 Forbidden", "Disallowed path");
        return;
    }
    usize len = strlen(g_env_buf);
    if (!write_whole_file(g_site_env, g_env_buf, len)) {
        reply_err(fd, "500 Internal Server Error", "Failed writing .env");
        return;
    }
    audit_log("ADMIN_APP_ENV", 0, sess->uid, g_site_host);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"bytes\":"); jb_u64(&jb, (u64)len);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_apps_action(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required");
        return;
    }
    if (strcmp(g_s1, "reload") == 0) {
        write_reload_sentinel();
        audit_log("ADMIN_APP_RELOAD", 0, sess->uid, "yamweb");
        static const char ok[] = "{\"ok\":true,\"message\":\"YamWeb reload queued\"}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    if (strcmp(g_s1, "start_stack") == 0) {
        (void)yam_service_set_enabled("yamweb-app", true);
        (void)yam_service_set_enabled("yamweb", true);
        (void)yam_service_start("yamweb-app");
        (void)yam_service_start("yamweb");
        for (int i = 0; i < 15; i++) { net_poll(); task_sleep_ms(10); }
        audit_log("ADMIN_APP_STACK", 0, sess->uid, "start");
        static const char ok[] = "{\"ok\":true,\"message\":\"YamWeb stack start requested\"}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    if (strcmp(g_s1, "stop_stack") == 0) {
        (void)yam_service_stop("yamweb");
        (void)yam_service_stop("yamweb-app");
        for (int i = 0; i < 12; i++) { net_poll(); task_sleep_ms(10); }
        audit_log("ADMIN_APP_STACK", 0, sess->uid, "stop");
        static const char ok[] = "{\"ok\":true,\"message\":\"YamWeb stack stopped\"}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    if (strcmp(g_s1, "health") == 0) {
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"yamweb\":"); svc_status_json(&jb, "yamweb");
        jb_raw(&jb, ",\"yamweb_app\":"); svc_status_json(&jb, "yamweb-app");
        jb_raw(&jb, ",\"pg16d\":"); svc_status_json(&jb, "pg16d");
        jb_raw(&jb, ",\"mysqld\":"); svc_status_json(&jb, "mysqld");
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }
    if (strcmp(g_s1, "delete") == 0) {
        if (!json_get_str(req->body, "host", g_site_host, sizeof(g_site_host)) ||
            !site_host_valid(g_site_host)) {
            reply_err(fd, "400 Bad Request", "Valid host required");
            return;
        }
        ksnprintf(g_site_toml, sizeof(g_site_toml), "%s/%s.toml", ADMIN_SITES_DIR, g_site_host);
        if (!admin_path_safe(g_site_toml, true)) {
            reply_err(fd, "403 Forbidden", "Disallowed path");
            return;
        }
        (void)sys_unlink(g_site_toml);
        write_reload_sentinel();
        audit_log("ADMIN_APP_DEL", 0, sess->uid, g_site_host);
        static const char ok[] = "{\"ok\":true}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    reply_err(fd, "400 Bad Request", "Unknown apps action");
}

/* ---- Main router ---- */

void admin_api_handle(int fd, const httpd_req_t *req) {
    const char *path = req->path;
    bool is_get  = strcmp(req->method, "GET") == 0;
    bool is_post = strcmp(req->method, "POST") == 0;

    const char *deny_reason = NULL;
    if (!admin_access_allowed(req, &deny_reason)) {
        reply_err(fd, "403 Forbidden", deny_reason ? deny_reason : "Forbidden");
        return;
    }
    if (!rate_allow_request(req->client_ip)) {
        reply_err(fd, "429 Too Many Requests", "Rate limit exceeded");
        return;
    }
    if (is_post && !origin_matches_host(req->origin, req->host)) {
        audit_log("ADMIN_ORIGIN_DENY", 0, 0, req->origin);
        reply_err(fd, "403 Forbidden", "Cross-origin POST rejected");
        return;
    }

    admin_session_t *sess = session_lookup(req->cookie_sid, req->client_ip);

    /* Public session/bootstrap routes */
    if (strcmp(path, "/api/admin/session") == 0 && is_get) {
        handle_session(fd, sess);
        return;
    }
    if (strcmp(path, "/api/admin/setup") == 0 && is_post) {
        handle_setup(fd, req);
        return;
    }
    if (strcmp(path, "/api/admin/login") == 0 && is_post) {
        handle_login(fd, req);
        return;
    }

    /* Everything below requires an authenticated admin session */
    if (!sess) {
        reply_err(fd, "401 Unauthorized", "Authentication required");
        return;
    }

    /* Every POST requires a valid CSRF token bound to the session */
    if (is_post && !ct_streq(req->csrf_token, sess->csrf)) {
        audit_log("ADMIN_CSRF_DENY", 0, sess->uid, path);
        reply_err(fd, "403 Forbidden", "Invalid CSRF token");
        return;
    }

    if (strcmp(path, "/api/admin/logout") == 0 && is_post)      handle_logout(fd, sess);
    else if (strcmp(path, "/api/admin/overview") == 0 && is_get) handle_overview(fd);
    else if (strcmp(path, "/api/admin/hostname") == 0 && is_post) handle_hostname_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/power") == 0 && is_post)   handle_power_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/services") == 0 && is_get) handle_services_get(fd);
    else if (strcmp(path, "/api/admin/services") == 0 && is_post) handle_services_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/tasks") == 0 && is_get)    handle_tasks_get(fd);
    else if (strcmp(path, "/api/admin/tasks") == 0 && is_post)   handle_tasks_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/net") == 0 && is_get)      handle_net_get(fd);
    else if (strcmp(path, "/api/admin/net/config") == 0 && is_post) handle_net_config_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/firewall") == 0 && is_get) handle_firewall_get(fd);
    else if (strcmp(path, "/api/admin/firewall") == 0 && is_post) handle_firewall_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/storage") == 0 && is_get)  handle_storage_get(fd);
    else if (strcmp(path, "/api/admin/fs/list") == 0 && is_get)  handle_fs_list(fd, req);
    else if (strcmp(path, "/api/admin/fs/read") == 0 && is_get)  handle_fs_read(fd, req);
    else if (strcmp(path, "/api/admin/fs/write") == 0 && is_post) handle_fs_write(fd, sess, req);
    else if (strcmp(path, "/api/admin/fs/mkdir") == 0 && is_post) handle_fs_mkdir(fd, sess, req);
    else if (strcmp(path, "/api/admin/fs/delete") == 0 && is_post) handle_fs_delete(fd, sess, req);
    else if (strcmp(path, "/api/admin/users") == 0 && is_get)    handle_users_get(fd);
    else if (strcmp(path, "/api/admin/users") == 0 && is_post)   handle_users_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/packages") == 0 && is_get) handle_packages_get(fd);
    else if (strcmp(path, "/api/admin/packages") == 0 && is_post) handle_packages_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/logs") == 0 && is_get)     handle_logs_get(fd);
    else if (strcmp(path, "/api/admin/logs") == 0 && is_post)    handle_logs_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/audit") == 0 && is_get)    handle_audit_get(fd);
    else if (strcmp(path, "/api/admin/exec") == 0 && is_post)    handle_exec_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/status") == 0 && is_get)  handle_db_status(fd);
    else if (strcmp(path, "/api/admin/db/setup") == 0 && is_post)  handle_db_setup(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/tables") == 0 && is_get)  handle_db_tables(fd, req);
    else if (strcmp(path, "/api/admin/db/browse") == 0 && is_get)  handle_db_browse(fd, req);
    else if (strcmp(path, "/api/admin/db/query") == 0 && is_post)  handle_db_query(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps") == 0 && is_get)       handle_apps_get(fd);
    else if (strcmp(path, "/api/admin/apps/install") == 0 && is_post) handle_apps_install(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps/env") == 0 && is_get)   handle_apps_env_get(fd, req);
    else if (strcmp(path, "/api/admin/apps/env") == 0 && is_post)  handle_apps_env_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps/action") == 0 && is_post) handle_apps_action(fd, sess, req);
    else reply_err(fd, "404 Not Found", "Unknown admin endpoint");
}
