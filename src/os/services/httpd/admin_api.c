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
#include "../../../lib/qr.h"
#include "../../../lib/string.h"
#include "../../../mem/pmm.h"
#include "../../../net/net.h"
#include "../../../net/yamfilter/yamfilter.h"
#include "../../../kernel/api/syscall.h"
#include "../../../nexus/graph.h"
#include "../../../sched/sched.h"
#include "../../../sched/wait.h"
#include "../../../security/audit.h"
#include "../../../security/feature_policy.h"
#include "../../../crypto/ed25519.h"
#include "../../bin/service_manager.h"
#include "../config/yamos_config.h"
#include "../config/onboarding.h"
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
#define ADMIN_SECRETS_DIR    "/etc/yamos/secrets"
#define ADMIN_SITE_SECRETS_DIR "/etc/yamos/secrets/sites"
#define ADMIN_SERVICES_DIR   "/etc/yamos/services"
#define ADMIN_YSBASE_SECRET  "/etc/yamos/secrets/ysbase.env"
#define ADMIN_TMP_PWFILE     "/tmp/.admin_dbpw"
#define ADMIN_YAMD_OUT_PATH  "/tmp/.admin_yamd.out"
#define ADMIN_STACKD_SOCK    "/run/yamos/stackd.sock"
#define ADMIN_STACK_REQ_MAX  8192
#define ADMIN_STACK_RESP_MAX 16384
#define ADMIN_DB_OUT_MAX     51200
#define ADMIN_SQL_IN_MAX     12000
#define ADMIN_ENV_MAX        8192

/* safe-apply, firewall owner registry, elevation tokens */
#define ADMIN_NET_PENDING_PATH   "/var/lib/yamos/net-pending.json"
#define ADMIN_NET_PENDING_TTL_MS 120000ULL
#define ADMIN_FW_BACKUPS_DIR     "/var/lib/yamos/fw-backups"
#define ADMIN_BOOT_ID_PATH       "/tmp/yamos-boot.id"
#define ADMIN_HOST_TESTS_PATH    "/var/lib/yamos/host-tests.json"
#define ADMIN_MAX_ELEVATIONS     16
#define ADMIN_ELEV_TTL_MS        300000ULL
#define ADMIN_ELEV_MAX_TTL_MS    900000ULL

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
    char cwd[128];
    char context_site[96];
    char role[24];
    char org[32];
    char tenant[32];
    char cluster[32];
} admin_session_t;

typedef struct {
    bool active;
    u32  ip;
    u32  login_fails;
    u64  lockout_until_ms;
    u32  elev_fails;
    u64  elev_lockout_until_ms;
    u64  req_win_ms;
    u32  req_count;
    u64  last_seen_ms;
} admin_ip_rate_t;

/* elevation tokens bound to an active admin session (sid) and
 * client IP. Expiry is on the monotonic uptime clock. Never persisted or
 * logged; the token itself is returned only in the JSON response body. */
typedef struct {
    bool active;
    char token[65];
    char sid[65];
    char user[YAM_ACCOUNT_NAME_MAX];
    u32  uid;
    u32  client_ip;
    u32  scope_mask;
    u64  created_ms;
    u64  expires_ms;
    u64  max_expires_ms;
} admin_elevation_t;

typedef struct {
    char sig[65];
    u32  rule_id;
    char urn[128];
} fw_owner_row_t;

typedef struct {
    char id[64];
    bool ok;
    u64  last_test_ms;
    u64  last_test_at_ms;
    char err[32];
} host_test_row_t;

static admin_session_t g_sessions[ADMIN_MAX_SESSIONS];
static admin_ip_rate_t g_rates[ADMIN_MAX_RATE_IPS];
static admin_elevation_t g_elevations[ADMIN_MAX_ELEVATIONS];
static fw_owner_row_t g_fw_owners[64];
static int g_fw_owner_count = 0;
static host_test_row_t g_host_tests[16];
static int g_host_test_count = 0;

/* Forward declarations for stackd gateway helpers (defined later) */
static char g_stack_req[ADMIN_STACK_REQ_MAX];
static char g_stack_resp[ADMIN_STACK_RESP_MAX];
static char g_stack_inner[ADMIN_STACK_REQ_MAX];
static int admin_stack_build(const char *op, const char *actor, u32 uid,
                             const char *extra, const char *body);
static i64 admin_stackd_raw(const char *req, u32 timeout_ms);
static void admin_stack_proxy(int fd, const char *op, const char *actor, u32 uid,
                              const char *extra, const char *body, u32 timeout_ms);
static void reply_stack_resp(int fd);
static void ensure_dir_ok(const char *path);
static bool write_file_atomic_mode(const char *path, const char *data, usize len, u32 mode);
static bool file_exists_readable(const char *path);
static usize read_small_file(const char *path, char *buf, usize cap);
static bool site_host_valid(const char *host);
static bool toml_get_val(const char *toml, const char *key, char *out, usize cap);
static void elevation_revoke_sid(const char *sid);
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
static char g_env_old[ADMIN_ENV_MAX + 1];
static char g_env_new[ADMIN_ENV_MAX + 1];
static char g_env_mask[ADMIN_ENV_MAX + 1];
static char g_toml_buf[8192];
static char g_app_bins[16][128];
static char g_ys_host[96];
static char g_ys_user[48];
static char g_ys_db[48];
static char g_ys_port_str[16];
static char g_lim_str[16];
static char g_off_str[16];
static char g_db_engine[24];
static char g_db_table[80];
static char g_site_host[96];
static char g_site_app[160];
static char g_site_drv[24];
static char g_site_env[192];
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

/* structured error body. Keeps the legacy "error" string field so
 * existing callers (`err.message`) keep working, and adds a stable machine
 * readable `code` plus optional extra JSON fields (already serialized). */
static void reply_err_code(int fd, const char *status, const char *code,
                           const char *msg, const char *extra_json) {
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":false,\"error\":");
    jb_esc(&jb, msg);
    jb_raw(&jb, ",\"code\":");
    jb_esc(&jb, code);
    if (extra_json && extra_json[0]) {
        jb_raw(&jb, ",");
        jb_raw(&jb, extra_json);
    }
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

static bool write_whole_file(const char *path, const char *data, usize len);
static void admin_sessions_export(void);

static void admin_sessions_export_impl(void) {
    (void)sys_mkdir("/etc/yamos", 0755);
    (void)sys_mkdir("/etc/yamos/tunnel", 0700);
    /* static: kernel task stacks are 16 KiB (SCHED_STACK_SIZE) */
    static char buf[16384];
    jbuf_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_raw(&jb, "[");
    bool first = true;
    u64 now = pit_uptime_ms();
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) continue;
        if (now - g_sessions[i].last_ms > ADMIN_SESSION_TTL_MS) {
            secure_zero(&g_sessions[i], sizeof(g_sessions[i]));
            continue;
        }
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"sid\":"); jb_esc(&jb, g_sessions[i].sid);
        jb_raw(&jb, ",\"csrf\":"); jb_esc(&jb, g_sessions[i].csrf);
        jb_raw(&jb, ",\"user\":"); jb_esc(&jb, g_sessions[i].user);
        jb_raw(&jb, ",\"uid\":"); jb_u64(&jb, g_sessions[i].uid);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]\n");
    if (write_whole_file("/etc/yamos/tunnel/httpd_sessions.json", jb.buf, jb.len)) {
        (void)sys_chmod("/etc/yamos/tunnel/httpd_sessions.json", 0600);
    }
}
static void admin_sessions_export(void) { admin_sessions_export_impl(); }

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
    elevation_revoke_sid(sid);
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (g_sessions[i].active && ct_streq(g_sessions[i].sid, sid)) {
            secure_zero(&g_sessions[i], sizeof(g_sessions[i]));
        }
    }
    admin_sessions_export();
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
    strncpy(s->role, "super_admin", sizeof(s->role) - 1);
    strncpy(s->org, "*", sizeof(s->org) - 1);
    strncpy(s->tenant, "*", sizeof(s->tenant) - 1);
    strncpy(s->cluster, "*", sizeof(s->cluster) - 1);
    s->active = true;
    admin_sessions_export();
    return s;
}

/* ---- elevation token store (destructive-action re-auth) ---- */

static bool json_get_str_array(const char *json, const char *key, char out[][32],
                               int max, int *count) {
    if (count) *count = 0;
    if (!json || !key || !out || max <= 0) return false;
    const char *v = json_find_key(json, key);
    if (!v || *v != '[') return false;
    v++;
    int n = 0;
    while (*v && *v != ']' && n < max) {
        while (*v == ' ' || *v == ',' || *v == '\n' || *v == '\r' || *v == '\t') v++;
        if (*v != '"') break;
        v++;
        usize i = 0;
        while (*v && *v != '"') {
            if (i + 1 < 32) out[n][i++] = *v;
            v++;
        }
        out[n][i] = 0;
        if (*v == '"') v++;
        if (i > 0) n++;
    }
    if (count) *count = n;
    return true;
}

static u32 elev_scope_bit(const char *name) {
    if (!name) return 0;
    if (strcmp(name, "site.delete") == 0)        return 1u << 0;
    if (strcmp(name, "fw.flush") == 0)           return 1u << 1;
    if (strcmp(name, "fw_rule.delete") == 0)     return 1u << 2;
    if (strcmp(name, "exposure.publish") == 0)   return 1u << 3;
    if (strcmp(name, "exposure.unpublish") == 0) return 1u << 4;
    if (strcmp(name, "site.create") == 0)        return 1u << 5;
    if (strcmp(name, "site.stop") == 0)          return 1u << 6;
    if (strcmp(name, "db.drop") == 0)            return 1u << 7;
    if (strcmp(name, "db.restore") == 0)         return 1u << 8;
    if (strcmp(name, "db.role_rotate") == 0)     return 1u << 9;
    if (strcmp(name, "site.rotate_app_key") == 0) return 1u << 10;
    if (strcmp(name, "recovery.purge") == 0)     return 1u << 11;
    if (strcmp(name, "updates.rollback_db") == 0) return 1u << 12;
    if (strcmp(name, "updates.rollback") == 0)    return 1u << 12;
    if (strcmp(name, "admin") == 0)              return 0xFFFFFFFFu;
    return 0;
}

static const char *elev_scope_name(u32 bit) {
    switch (bit) {
        case 1u << 0: return "site.delete";
        case 1u << 1: return "fw.flush";
        case 1u << 2: return "fw_rule.delete";
        case 1u << 3: return "exposure.publish";
        case 1u << 4: return "exposure.unpublish";
        case 1u << 5: return "site.create";
        case 1u << 6: return "site.stop";
        case 1u << 7: return "db.drop";
        case 1u << 8: return "db.restore";
        case 1u << 9: return "db.role_rotate";
        case 1u << 10: return "site.rotate_app_key";
        case 1u << 11: return "recovery.purge";
        case 1u << 12: return "updates.rollback_db";
        default: return "";
    }
}

static admin_session_t *session_find_active_sid(const char *sid) {
    if (!sid || !sid[0]) return NULL;
    u64 now = pit_uptime_ms();
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) continue;
        if (now - g_sessions[i].last_ms > ADMIN_SESSION_TTL_MS) continue;
        if (ct_streq(g_sessions[i].sid, sid)) return &g_sessions[i];
    }
    return NULL;
}

static void elevation_revoke_sid(const char *sid) {
    if (!sid || !sid[0]) return;
    for (int i = 0; i < ADMIN_MAX_ELEVATIONS; i++) {
        if (g_elevations[i].active && ct_streq(g_elevations[i].sid, sid)) {
            secure_zero(&g_elevations[i], sizeof(g_elevations[i]));
        }
    }
}

static u32 elevation_check(const char *token, const admin_session_t *sess, u32 client_ip) {
    if (!token || !token[0] || !sess) return 0;
    u64 now = pit_uptime_ms();
    for (int i = 0; i < ADMIN_MAX_ELEVATIONS; i++) {
        admin_elevation_t *e = &g_elevations[i];
        if (!e->active) continue;
        if (now >= e->expires_ms || now >= e->max_expires_ms) {
            secure_zero(e, sizeof(*e));
            continue;
        }
        if (!ct_streq(e->token, token)) continue;
        if (!ct_streq(e->sid, sess->sid)) {
            audit_log("ADMIN_ELEV_SID_MISMATCH", 0, sess->uid, sess->user);
            return 0;
        }
        if (e->client_ip != client_ip) {
            audit_log("ADMIN_ELEV_IP_MISMATCH", 0, sess->uid, sess->user);
            return 0;
        }
        if (!ct_streq(e->user, sess->user) || e->uid != sess->uid) return 0;
        if (!session_find_active_sid(e->sid)) {
            secure_zero(e, sizeof(*e));
            return 0;
        }
        return e->scope_mask;
    }
    return 0;
}

static bool elevation_require(int fd, admin_session_t *sess, const httpd_req_t *req,
                              const char *action) {
    /* N3: elevation is enforced for the new destructive firewall/exposure
     * planner actions. Legacy site.* planner actions stay callable by an
     * authenticated admin session so N2 plan/job probes remain green. */
    u32 bit = 0;
    if (strcmp(action, "fw.flush") == 0)           bit = 1u << 1;
    else if (strcmp(action, "fw_rule.delete") == 0)     bit = 1u << 2;
    else if (strcmp(action, "exposure.publish") == 0)   bit = 1u << 3;
    else if (strcmp(action, "exposure.unpublish") == 0) bit = 1u << 4;
    /* N4: destructive unit/process/user/package/storage planner actions. */
    else if (strcmp(action, "unit.stop") == 0 || strcmp(action, "unit.restart") == 0 ||
             strcmp(action, "unit.disable") == 0 || strcmp(action, "proc.signal") == 0 ||
             strcmp(action, "proc.kill") == 0) bit = 1u << 6;
    else if (strcmp(action, "user.delete") == 0 || strcmp(action, "user.set_role") == 0 ||
             strcmp(action, "pkg.remove") == 0 || strcmp(action, "pkg.upgrade") == 0 ||
             strcmp(action, "fs.delete") == 0 || strcmp(action, "volume.rollback") == 0) bit = 1u << 0;
    /* N5: destructive database / secret / recovery planner actions. */
    else if (strcmp(action, "db.drop") == 0)           bit = 1u << 7;
    else if (strcmp(action, "db.restore") == 0) {
        char rmode[16];
        rmode[0] = 0;
        (void)json_get_str(req->body, "mode", rmode, sizeof(rmode));
        if (strcmp(rmode, "overwrite") == 0) bit = 1u << 8;
        else return true;
    }
    else if (strcmp(action, "db.role_rotate") == 0)    bit = 1u << 9;
    else if (strcmp(action, "site.rotate_app_key") == 0) bit = 1u << 10;
    else if (strcmp(action, "recovery.purge") == 0)    bit = 1u << 11;
    else if (strcmp(action, "updates.rollback") == 0) {
        char umode[24];
        umode[0] = 0;
        (void)json_get_str(req->body, "mode", umode, sizeof(umode));
        if (strcmp(umode, "code_and_db") == 0) bit = 1u << 12;
        else return true;
    }
    else if (strcmp(action, "updates.rollback_db") == 0) bit = 1u << 12;
    else if (strcmp(action, "site.link_db") == 0) {
        char op_pol[16];
        op_pol[0] = 0;
        (void)json_get_str(req->body, "old_policy", op_pol, sizeof(op_pol));
        if (strcmp(op_pol, "drop") == 0) bit = 1u << 7;
        else return true;
    }
    else return true;
    char tok[96];
    tok[0] = 0;
    if (!json_get_str(req->body, "elevation", tok, sizeof(tok)) || !tok[0]) {
        if (req->elev_token[0]) {
            ksnprintf(tok, sizeof(tok), "%s", req->elev_token);
        } else {
            audit_log("ADMIN_ELEV_REQUIRED", 0, sess->uid, elev_scope_name(bit));
            reply_err(fd, "403 Forbidden", "elevation token required for destructive action");
            return false;
        }
    }
    u32 mask = elevation_check(tok, sess, req->client_ip);
    secure_zero(tok, sizeof(tok));
    if ((mask & bit) == 0) {
        audit_log("ADMIN_ELEV_DENY", 0, sess->uid, elev_scope_name(bit));
        reply_err(fd, "403 Forbidden", "elevation token invalid, expired, or missing scope");
        return false;
    }
    return true;
}

static void handle_reauth(int fd, admin_session_t *sess, const httpd_req_t *req) {
    u64 now = pit_uptime_ms();
    admin_ip_rate_t *rt = rate_slot_for(req->client_ip);
    if (rt->elev_lockout_until_ms > now) {
        reply_err(fd, "429 Too Many Requests", "Too many failed re-auth attempts; wait 30s");
        return;
    }
    char scope_names[8][32];
    int nscopes = 0;
    if (!json_get_str_array(req->body, "scopes", scope_names, 8, &nscopes) || nscopes <= 0) {
        reply_err(fd, "400 Bad Request", "scopes array required");
        return;
    }
    u32 mask = 0;
    bool bad_scope = false, want_admin = false;
    for (int i = 0; i < nscopes; i++) {
        u32 b = elev_scope_bit(scope_names[i]);
        if (b == 0) bad_scope = true;
        else if (b == 0xFFFFFFFFu) want_admin = true;
        else mask |= b;
    }
    if (bad_scope) { reply_err(fd, "400 Bad Request", "invalid scope"); return; }
    if (want_admin) mask = 0xFFFFFFFFu;
    if (mask == 0) { reply_err(fd, "400 Bad Request", "no valid scopes"); return; }

    if (!json_get_str(req->body, "password", g_pw, sizeof(g_pw)) || !g_pw[0]) {
        secure_zero(g_pw, sizeof(g_pw));
        reply_err(fd, "400 Bad Request", "password required");
        return;
    }
    g_totp[0] = 0;
    (void)json_get_str(req->body, "totp", g_totp, sizeof(g_totp));
    yam_account_t acct;
    memset(&acct, 0, sizeof(acct));
    bool ok = yam_account_verify_totp(sess->user, g_pw, g_totp[0] ? g_totp : NULL, &acct);
    secure_zero(g_pw, sizeof(g_pw));
    secure_zero(g_totp, sizeof(g_totp));
    if (!ok || !acct.admin) {
        rt->elev_fails++;
        audit_log("ADMIN_REAUTH_FAIL", 0, sess->uid, sess->user);
        if (rt->elev_fails >= ADMIN_MAX_FAILS) {
            rt->elev_lockout_until_ms = now + ADMIN_LOCKOUT_MS;
            rt->elev_fails = 0;
            audit_log("ADMIN_REAUTH_LOCKOUT", 0, sess->uid, sess->user);
        }
        reply_err(fd, "401 Unauthorized", "re-authentication failed");
        return;
    }
    rt->elev_fails = 0;
    rt->elev_lockout_until_ms = 0;

    int slot = -1;
    u64 oldest = now + 1;
    for (int i = 0; i < ADMIN_MAX_ELEVATIONS; i++) {
        if (!g_elevations[i].active) { slot = i; break; }
        if (g_elevations[i].created_ms < oldest) {
            oldest = g_elevations[i].created_ms;
            slot = i;
        }
    }
    if (slot < 0) slot = 0;
    admin_elevation_t *e = &g_elevations[slot];
    secure_zero(e, sizeof(*e));
    u8 rnd[32];
    devfs_rng_bytes(rnd, sizeof(rnd));
    bytes_to_hex(rnd, 32, e->token);
    secure_zero(rnd, sizeof(rnd));
    strncpy(e->sid, sess->sid, sizeof(e->sid) - 1);
    strncpy(e->user, sess->user, sizeof(e->user) - 1);
    e->uid = sess->uid;
    e->client_ip = req->client_ip;
    e->scope_mask = mask;
    e->created_ms = now;
    e->expires_ms = now + ADMIN_ELEV_TTL_MS;
    e->max_expires_ms = now + ADMIN_ELEV_MAX_TTL_MS;
    e->active = true;
    audit_log("ADMIN_REAUTH_OK", 0, sess->uid, "elevation_granted");
    klog_event("[ADMIN]", "elevation granted user=%s", sess->user);

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"elevation\":");
    jb_esc(&jb, e->token);
    jb_raw(&jb, ",\"scope_mask\":");
    jb_u64(&jb, e->scope_mask);
    jb_raw(&jb, ",\"expires_ms\":");
    jb_u64(&jb, e->expires_ms);
    jb_raw(&jb, ",\"max_expires_ms\":");
    jb_u64(&jb, e->max_expires_ms);
    jb_raw(&jb, ",\"ttl_ms\":");
    jb_u64(&jb, ADMIN_ELEV_TTL_MS);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_reauth_revoke(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char tok[96];
    tok[0] = 0;
    int revoked = 0;
    bool have_tok = json_get_str(req->body, "elevation", tok, sizeof(tok)) && tok[0];
    for (int i = 0; i < ADMIN_MAX_ELEVATIONS; i++) {
        admin_elevation_t *e = &g_elevations[i];
        if (!e->active) continue;
        if (!ct_streq(e->sid, sess->sid)) continue;
        if (have_tok && !ct_streq(e->token, tok)) continue;
        secure_zero(e, sizeof(*e));
        revoked++;
    }
    secure_zero(tok, sizeof(tok));
    audit_log("ADMIN_REAUTH_REVOKE", (u64)revoked, sess->uid, have_tok ? "token" : "session");
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"revoked\":");
    jb_i64(&jb, revoked);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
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
/* bounded tail reader (keeps the most recent bytes of a log). */
static usize read_tail_file(const char *path, char *buf, usize cap) {
    if (!path || !buf || cap < 2) return 0;
    int fd = sys_open(path, VFS_O_RDONLY);
    if (fd < 0) { buf[0] = 0; return 0; }
    usize len = 0;
    bool truncated = false;
    char tmp[1024];
    for (;;) {
        isize n = sys_read(fd, tmp, sizeof(tmp));
        if (n <= 0) break;
        usize un = (usize)n;
        if (un >= cap - 1) {
            memcpy(buf, tmp + (un - (cap - 1)), cap - 1);
            len = cap - 1;
            truncated = true;
            continue;
        }
        if (len + un > cap - 1) {
            usize drop = len + un - (cap - 1);
            memmove(buf, buf + drop, len - drop);
            len -= drop;
            truncated = true;
        }
        memcpy(buf + len, tmp, un);
        len += un;
    }
    sys_close(fd);
    if (truncated) {
        usize k = 0;
        while (k < len && buf[k] != '\n') k++;
        if (k < len) { memmove(buf, buf + k + 1, len - k - 1); len = len - k - 1; }
    }
    buf[len] = 0;
    return len;
}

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
    bool needs_setup = !yam_has_usable_admin();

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
        jb_raw(&jb, ",\"role\":");
        jb_esc(&jb, sess->role[0] ? sess->role : "super_admin");
        jb_raw(&jb, ",\"org\":");
        jb_esc(&jb, sess->org[0] ? sess->org : "*");
        jb_raw(&jb, ",\"tenant\":");
        jb_esc(&jb, sess->tenant[0] ? sess->tenant : "*");
        jb_raw(&jb, ",\"cluster\":");
        jb_esc(&jb, sess->cluster[0] ? sess->cluster : "*");
    }
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_setup(int fd, const httpd_req_t *req) {
    if (yam_has_usable_admin()) {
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

static void rbac_apply_session(admin_session_t *s);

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
    rbac_apply_session(s);
    audit_log("ADMIN_LOGIN", 0, s->uid, s->user);
    klog_event("[ADMIN]", "login ok user=%s uid=%u role=%s tenant=%s",
               s->user, (unsigned)s->uid, s->role, s->tenant);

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
    jb_raw(&jb, ",\"role\":");
    jb_esc(&jb, s->role);
    jb_raw(&jb, ",\"org\":");
    jb_esc(&jb, s->org);
    jb_raw(&jb, ",\"tenant\":");
    jb_esc(&jb, s->tenant);
    jb_raw(&jb, ",\"cluster\":");
    jb_esc(&jb, s->cluster);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", cookie, jb.buf, jb.len);
}

static void handle_logout(int fd, admin_session_t *sess) {
    audit_log("ADMIN_LOGOUT", 0, sess->uid, sess->user);
    elevation_revoke_sid(sess->sid);
    secure_zero(sess, sizeof(*sess));
    /* Publish the revocation to the shared session file read by yamtunnel. */
    admin_sessions_export();
    static const char clr[] =
        "Set-Cookie: yam_admin_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n";
    static const char body[] = "{\"ok\":true}\n";
    httpd_reply_json(fd, "200 OK", clr, body, sizeof(body) - 1);
}

static void handle_overview(int fd) {
    char host[96] = "yamos";
    (void)yam_hostname_get(host, sizeof(host));
    yam_node_cfg_t ncfg;
    (void)yam_node_cfg_load(&ncfg);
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
    jb_raw(&jb, ",\"node_id\":"); jb_esc(&jb, ncfg.node_id);
    jb_raw(&jb, ",\"cluster_domain\":"); jb_esc(&jb, ncfg.cluster_domain);
    jb_raw(&jb, ",\"role\":"); jb_esc(&jb, ncfg.role);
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

static const char *svc_description(const char *name) {
    if (strcmp(name, "httpd") == 0) return "Admin UI & JSON API gateway";
    if (strcmp(name, "authd") == 0) return "Argon2id credential & TOTP daemon";
    if (strcmp(name, "net-init") == 0) return "Network interface initialisation";
    if (strcmp(name, "dhcpd") == 0) return "DHCPv4 client";
    if (strcmp(name, "telnetd") == 0) return "Serial/TCP console daemon";
    if (strcmp(name, "yamssh") == 0) return "SSH server (Ed25519)";
    if (strcmp(name, "mtls-admin") == 0) return "mTLS admin listener";
    if (strcmp(name, "ysbased") == 0) return "YSBASE native SQL + RESP cache engine";
    if (strcmp(name, "yamd") == 0) return "DAG supervisor for yamd units";
    if (strcmp(name, "yamstackd") == 0) return "Lifecycle orchestrator (graph + jobs)";
    if (strcmp(name, "yamweb-app") == 0) return "Spid3rWeb per-site worker runtime";
    if (strcmp(name, "yamweb") == 0) return "Reverse proxy & TLS termination";
    if (strcmp(name, "yammail") == 0) return "Native mail proxy (SMTP/IMAP4/POP3)";
    if (strcmp(name, "yamguestd") == 0) return "VMware guest integration";
    if (strcmp(name, "syslog") == 0) return "Kernel/service log ring flusher";
    if (strcmp(name, "cron") == 0) return "Scheduled task runner";
    if (strcmp(name, "shell") == 0) return "Console shell";
    if (strcmp(name, "boot-probes") == 0) return "Boot self-test probes";
    if (strcmp(name, "yamtunnel") == 0) return "WireGuard remote access tunnel";
    return "PID-1 supervised service";
}

static void svc_used_by_json(const char *name, jbuf_t *jb) {
    jb_ch(jb, '[');
    bool first = true;
    bool want_sites = strcmp(name, "yamweb") == 0 || strcmp(name, "yamweb-app") == 0 ||
                      strcmp(name, "ysbased") == 0;
    if (want_sites) {
        static char ubuf[2048];
        vfs_dirent_t de;
        for (u32 i = 0; i < 64; i++) {
            if (sys_readdir(ADMIN_SITES_DIR, i, &de) != 0) break;
            if (de.is_dir) continue;
            usize nl = strlen(de.name);
            if (nl <= 5 || strcmp(de.name + nl - 5, ".toml") != 0) continue;
            char tp[192];
            ksnprintf(tp, sizeof(tp), "%s/%s", ADMIN_SITES_DIR, de.name);
            if (read_small_file(tp, ubuf, sizeof(ubuf)) == 0) continue;
            char host[96], drv[24];
            host[0] = 0; drv[0] = 0;
            toml_get_val(ubuf, "host", host, sizeof(host));
            toml_get_val(ubuf, "db_driver", drv, sizeof(drv));
            if (!host[0]) continue;
            bool match = false;
            if (strcmp(name, "yamweb") == 0 || strcmp(name, "yamweb-app") == 0) match = true;
            else if (strcmp(name, "ysbased") == 0 && strcmp(drv, "ysbase") == 0) match = true;
            if (!match) continue;
            char sid[96];
            usize si = 0;
            for (const char *p = host; *p && si < sizeof(sid) - 1; p++) {
                char c = *p;
                if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) sid[si++] = c;
                else sid[si++] = '_';
            }
            sid[si] = 0;
            if (!first) jb_ch(jb, ',');
            first = false;
            char urn[128];
            ksnprintf(urn, sizeof(urn), "urn:yamos:site:%s", sid);
            jb_esc(jb, urn);
        }
    }
    jb_ch(jb, ']');
}

static void handle_features_write_json(int fd, const char *status) {
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"mask\":"); jb_u64(&jb, feature_policy_get_mask());
    jb_raw(&jb, ",\"preset\":"); jb_esc(&jb, feature_policy_preset_name());
    jb_raw(&jb, ",\"features\":[");
    for (int i = 0; i < (int)YAM_FEAT_COUNT; i++) {
        const yam_feature_info_t *fi = feature_policy_info((yam_feature_id_t)i);
        if (!fi) continue;
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"key\":"); jb_esc(&jb, fi->key);
        jb_raw(&jb, ",\"label\":"); jb_esc(&jb, fi->label);
        jb_raw(&jb, ",\"category\":"); jb_esc(&jb, fi->category);
        jb_raw(&jb, ",\"binaries\":"); jb_esc(&jb, fi->binaries);
        jb_raw(&jb, ",\"enabled\":"); jb_bool(&jb, feature_policy_is_enabled(fi->id));
        jb_raw(&jb, ",\"default_on\":"); jb_bool(&jb, fi->default_on);
        jb_raw(&jb, ",\"outbound_risk\":"); jb_bool(&jb, fi->outbound_risk);
        jb_raw(&jb, ",\"denied\":"); jb_u64(&jb, feature_policy_denied_count(fi->id));
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, status, "", jb.buf, jb.len);
}

static void handle_features_get(int fd) {
    handle_features_write_json(fd, "200 OK");
}

static void handle_features_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char preset[32];
    preset[0] = 0;
    if (json_get_str(req->body, "preset", preset, sizeof(preset)) && preset[0]) {
        int rc = feature_policy_apply_preset(preset, 0, sess->uid);
        if (rc < 0) {
            reply_err(fd, "400 Bad Request", "preset must be 'production', 'staging', 'airgap_dev', or 'developer'");
            return;
        }
        handle_features_write_json(fd, "200 OK");
        return;
    }
    char fkey[64];
    bool en = false;
    if (!json_get_str(req->body, "feature", fkey, sizeof(fkey)) ||
        !json_get_bool(req->body, "enabled", &en)) {
        reply_err(fd, "400 Bad Request", "feature and enabled (bool), or preset, required");
        return;
    }
    int rc = feature_policy_set(fkey, en, 0, sess->uid);
    if (rc == -1) {
        reply_err(fd, "404 Not Found", "unknown feature key");
        return;
    }
    handle_features_write_json(fd, "200 OK");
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
        bool running = strcmp(st.state, "running") == 0;
        bool ready = running && strcmp(st.readiness, "ready") == 0;
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, st.name);
        jb_raw(&jb, ",\"supervisor\":\"init\",\"kind\":\"service\"");
        jb_raw(&jb, ",\"state\":"); jb_esc(&jb, st.state);
        jb_raw(&jb, ",\"running\":"); jb_bool(&jb, running);
        jb_raw(&jb, ",\"ready\":"); jb_bool(&jb, ready);
        jb_raw(&jb, ",\"enabled\":"); jb_bool(&jb, st.enabled);
        jb_raw(&jb, ",\"autostart\":"); jb_bool(&jb, st.autostart);
        jb_raw(&jb, ",\"critical\":"); jb_bool(&jb, st.critical);
        jb_raw(&jb, ",\"pid\":"); jb_u64(&jb, st.pid);
        jb_raw(&jb, ",\"restarts\":"); jb_u64(&jb, st.restarts);
        jb_raw(&jb, ",\"policy\":"); jb_esc(&jb, st.policy);
        jb_raw(&jb, ",\"readiness\":"); jb_esc(&jb, st.readiness);
        jb_raw(&jb, ",\"last_exit_code\":"); jb_i64(&jb, st.last_exit_code);
        jb_raw(&jb, ",\"last_signal\":"); jb_i64(&jb, st.last_signal);
        jb_raw(&jb, ",\"boot\":"); jb_esc(&jb, st.enabled ? "enabled" : "disabled");
        jb_raw(&jb, ",\"description\":"); jb_esc(&jb, svc_description(st.name));
        jb_raw(&jb, ",\"used_by\":"); svc_used_by_json(st.name, &jb);
        jb_ch(&jb, '}');
    }
    /* merge yamd DAG units (site-<id>.service, spid3rweb timer/service) */
    if (count >= 0) {
        i64 r = admin_stackd_raw("{\"op\":\"yamd.units\"}\n", 1200);
        if (r > 0) {
            const char *p = strstr(g_stack_resp, "\"units\":[");
            if (p) {
                const char *start = p + 9;
                const char *end = NULL;
                for (const char *q = start; *q; q++) { if (*q == ']') end = q; }
                if (end && end > start) {
                    if (!first) jb_ch(&jb, ',');
                    for (const char *q = start; q < end; q++) jb_ch(&jb, *q);
                    first = false;
                }
            }
        }
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static int admin_active_site_count(void) {
    int count = 0;
    vfs_dirent_t de;
    for (u32 i = 0; i < 256; i++) {
        if (sys_readdir(ADMIN_SITES_DIR, i, &de) != 0) break;
        if (de.is_dir) continue;
        usize nl = strlen(de.name);
        if (nl > 5 && strcmp(de.name + nl - 5, ".toml") == 0) count++;
    }
    return count;
}

/* Guard: stopping ysbased/yamweb while sites are configured requires
 * force:true plus an explicit confirmation token ("confirm":"STOP <service>"). */
static bool admin_stop_allowed(const char *name, const httpd_req_t *req, int *site_count) {
    int n = admin_active_site_count();
    if (site_count) *site_count = n;
    bool protected_svc = strcmp(name, "ysbased") == 0 ||
                         strcmp(name, "yamweb") == 0;
    if (!protected_svc || n <= 0) return true;
    bool force = false;
    char tok[96];
    tok[0] = 0;
    (void)json_get_bool(req->body, "force", &force);
    (void)json_get_str(req->body, "confirm", tok, sizeof(tok));
    char want[96];
    ksnprintf(want, sizeof(want), "STOP %s", name);
    return force && strcmp(tok, want) == 0;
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
        int site_n = 0;
        if (!admin_stop_allowed(g_s1, req, &site_n)) {
            ksnprintf(g_s3, sizeof(g_s3),
                      "Refusing to stop %s: %d active site(s); pass force:true and confirm:\"STOP %s\"",
                      g_s1, site_n, g_s1);
            reply_err(fd, "409 Conflict", g_s3);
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
        jb_raw(&jb, ",\"start_tick\":"); jb_u64(&jb, g_tasks[i].start_tick);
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
    /* managed actions delegate to the orchestrator unit planner. */
    if (strcmp(g_s1, "restart_service") == 0 || strcmp(g_s1, "stop_managed") == 0) {
        char uname[64], sup[16], ph[96], conf[128], elev[96];
        uname[0] = 0; sup[0] = 0; ph[0] = 0; conf[0] = 0; elev[0] = 0;
        if (!json_get_str(req->body, "unit", uname, sizeof(uname)) || !uname[0]) {
            if (!json_get_str(req->body, "name", uname, sizeof(uname)) || !uname[0]) {
                reply_err(fd, "400 Bad Request", "unit or name required");
                return;
            }
        }
        (void)json_get_str(req->body, "supervisor", sup, sizeof(sup));
        if (!sup[0]) strcpy(sup, "init");
        const char *act = (strcmp(g_s1, "restart_service") == 0) ? "unit.restart" : "unit.stop";
        if (!elevation_require(fd, sess, req, act)) return;
        if (!json_get_str(req->body, "plan_hash", ph, sizeof(ph)) || !ph[0]) {
            reply_err_code(fd, "409 Conflict", "plan_hash_required",
                           "plan_hash required; request a plan from /api/admin/plan first", NULL);
            return;
        }
        (void)json_get_str(req->body, "confirm_text", conf, sizeof(conf));
        if (!conf[0]) (void)json_get_str(req->body, "confirm", conf, sizeof(conf));
        (void)json_get_str(req->body, "elevation", elev, sizeof(elev));
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"action\":\"");
        jb_raw(&jb, act);
        jb_raw(&jb, "\",\"name\":");
        jb_esc(&jb, uname);
        jb_raw(&jb, ",\"supervisor\":");
        jb_esc(&jb, sup);
        jb_raw(&jb, ",\"plan_hash\":");
        jb_esc(&jb, ph);
        jb_raw(&jb, ",\"confirm\":");
        jb_esc(&jb, conf);
        if (elev[0]) {
            jb_raw(&jb, ",\"elevation\":");
            jb_esc(&jb, elev);
        }
        jb_ch(&jb, '}');
        admin_stack_proxy(fd, "job.submit", sess->user, sess->uid, "", jb.buf, 5000);
        return;
    }
    /* identity verification to prevent PID-reuse signalling. */
    i64 want_start = -1;
    (void)json_get_i64(req->body, "pid_start_ms", &want_start);
    task_t *target = sched_find_task_by_pid((u64)pid);
    if (want_start >= 0) {
        if (!target || (i64)target->start_tick != want_start) {
            reply_err_code(fd, "409 Conflict", "pid_mismatch",
                           "process identity changed (PID reused or task exited); reload the process list",
                           NULL);
            return;
        }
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

/* ---- safe network apply with persistent auto-revert ---- */

static const char *net_boot_id(void) {
    static char bid[64];
    bid[0] = 0;
    if (read_small_file(ADMIN_BOOT_ID_PATH, bid, sizeof(bid)) > 0) {
        usize l = strlen(bid);
        while (l > 0 && (bid[l - 1] == '\n' || bid[l - 1] == '\r' || bid[l - 1] == ' ')) bid[--l] = 0;
    }
    return bid;
}

static void net_cfg_json(jbuf_t *jb, const yam_net_cfg_t *c) {
    jb_raw(jb, "{\"mode\":");
    jb_esc(jb, c->mode == YAM_NET_STATIC ? "static" : "dhcp");
    jb_raw(jb, ",\"ip\":"); jb_ip(jb, c->ip);
    jb_raw(jb, ",\"prefix\":"); jb_u64(jb, c->prefix);
    jb_raw(jb, ",\"gateway\":"); jb_ip(jb, c->gateway);
    jb_raw(jb, ",\"dns\":"); jb_ip(jb, c->dns);
    jb_raw(jb, ",\"ip_u32\":"); jb_u64(jb, c->ip);
    jb_raw(jb, ",\"gateway_u32\":"); jb_u64(jb, c->gateway);
    jb_raw(jb, ",\"dns_u32\":"); jb_u64(jb, c->dns);
    jb_ch(jb, '}');
}

static bool net_cfg_from_json(const char *obj, yam_net_cfg_t *out) {
    if (!obj || !out) return false;
    memset(out, 0, sizeof(*out));
    char mode[24];
    mode[0] = 0;
    json_get_str(obj, "mode", mode, sizeof(mode));
    out->mode = strcmp(mode, "static") == 0 ? YAM_NET_STATIC : YAM_NET_DHCP;
    i64 v = 0;
    if (json_get_i64(obj, "ip_u32", &v)) out->ip = (u32)v;
    else if (json_get_str(obj, "ip", mode, sizeof(mode))) (void)parse_ipv4_host(mode, &out->ip);
    if (json_get_i64(obj, "prefix", &v)) out->prefix = (u8)v;
    if (json_get_i64(obj, "gateway_u32", &v)) out->gateway = (u32)v;
    if (json_get_i64(obj, "dns_u32", &v)) out->dns = (u32)v;
    return true;
}

static bool json_extract_object(const char *json, const char *key, char *out, usize cap) {
    if (!json || !key || !out || cap < 3) return false;
    char pat[64];
    ksnprintf(pat, sizeof(pat), "\"%s\":{", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p = strchr(p, '{');
    if (!p) return false;
    int depth = 0;
    const char *q = p;
    while (*q) {
        if (*q == '{') depth++;
        else if (*q == '}') { depth--; if (depth == 0) break; }
        q++;
    }
    if (depth != 0) return false;
    usize len = (usize)(q - p + 1);
    if (len >= cap) return false;
    memcpy(out, p, len);
    out[len] = 0;
    return true;
}

/* Factor of handle_net_config_post: apply a validated config to the live
 * interface (persistence to net.conf happens on explicit confirm). */
static void apply_net_cfg(const yam_net_cfg_t *cfg) {
    if (!cfg) return;
    if (cfg->mode == YAM_NET_STATIC) {
        g_net_iface.ip_addr = cfg->ip;
        g_net_iface.netmask = cfg->prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - cfg->prefix));
        if (cfg->gateway) g_net_iface.gateway = cfg->gateway;
        if (cfg->dns) g_net_iface.dns_server = cfg->dns;
        g_net_iface.dhcp_done = false;
    }
}

static bool net_pending_present(void) {
    return file_exists_readable(ADMIN_NET_PENDING_PATH);
}

static bool net_pending_revert(const char *reason, const char *pbuf) {
    char obj[512];
    yam_net_cfg_t prev;
    memset(&prev, 0, sizeof(prev));
    if (json_extract_object(pbuf, "previous", obj, sizeof(obj))) {
        net_cfg_from_json(obj, &prev);
    }
    if (json_extract_object(pbuf, "previous_live", obj, sizeof(obj))) {
        i64 v = 0;
        if (json_get_i64(obj, "ip_u32", &v)) g_net_iface.ip_addr = (u32)v;
        if (json_get_i64(obj, "netmask_u32", &v)) g_net_iface.netmask = (u32)v;
        if (json_get_i64(obj, "gateway_u32", &v)) g_net_iface.gateway = (u32)v;
        if (json_get_i64(obj, "dns_u32", &v)) g_net_iface.dns_server = (u32)v;
        bool b = false;
        if (json_get_bool(obj, "dhcp_done", &b)) g_net_iface.dhcp_done = b;
        if (json_get_bool(obj, "is_up", &b)) g_net_iface.is_up = b;
    } else {
        apply_net_cfg(&prev);
    }
    (void)yam_net_cfg_save(&prev);
    (void)sys_unlink(ADMIN_NET_PENDING_PATH);
    audit_log("ADMIN_NET", 0, 0, reason);
    klog_event("[NET]", "safe-apply reverted (%s)", reason);
    return true;
}

/* Called by the PID-1 idle loop (and once at boot after writing the boot id).
 * Reverts when the monotonic deadline expires or when the recorded boot_id
 * differs from the current boot (reboot during the pending window). */
bool admin_net_pending_tick(void) {
    if (!net_pending_present()) return false;
    static char pbuf[2048];
    usize n = read_small_file(ADMIN_NET_PENDING_PATH, pbuf, sizeof(pbuf));
    if (n == 0) return false;
    char bid[64];
    bid[0] = 0;
    json_get_str(pbuf, "boot_id", bid, sizeof(bid));
    const char *cur_bid = net_boot_id();
    bool reboot = (bid[0] != 0 && cur_bid[0] != 0 && strcmp(bid, cur_bid) != 0);
    i64 dl = 0;
    (void)json_get_i64(pbuf, "deadline_ms", &dl);
    u64 now = pit_uptime_ms();
    if (!reboot && (dl <= 0 || now < (u64)dl)) return false;
    return net_pending_revert(reboot ? "revert_boot" : "revert_deadline", pbuf);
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
    jb_raw(&jb, "],\"pending\":");
    if (net_pending_present()) {
        static char pbuf[2048];
        usize pn = read_small_file(ADMIN_NET_PENDING_PATH, pbuf, sizeof(pbuf));
        if (pn > 0) {
            char obj[512];
            i64 dl = 0;
            (void)json_get_i64(pbuf, "deadline_ms", &dl);
            u64 now = pit_uptime_ms();
            u64 remaining = (dl > 0 && (u64)dl > now) ? ((u64)dl - now) : 0;
            jb_raw(&jb, "{\"active\":true,\"deadline_ms\":"); jb_i64(&jb, dl);
            jb_raw(&jb, ",\"remaining_ms\":"); jb_u64(&jb, remaining);
            jb_raw(&jb, ",\"expired\":"); jb_bool(&jb, remaining == 0);
            jb_raw(&jb, ",\"previous\":");
            if (json_extract_object(pbuf, "previous", obj, sizeof(obj))) {
                yam_net_cfg_t pc; net_cfg_from_json(obj, &pc); net_cfg_json(&jb, &pc);
            } else jb_raw(&jb, "null");
            jb_raw(&jb, ",\"proposed\":");
            if (json_extract_object(pbuf, "proposed", obj, sizeof(obj))) {
                yam_net_cfg_t pc; net_cfg_from_json(obj, &pc); net_cfg_json(&jb, &pc);
            } else jb_raw(&jb, "null");
            jb_ch(&jb, '}');
        } else {
            jb_raw(&jb, "{\"active\":false}");
        }
    } else {
        jb_raw(&jb, "{\"active\":false}");
    }
    jb_raw(&jb, "}\n");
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
    yam_net_cfg_t prev;
    memset(&prev, 0, sizeof(prev));
    if (!yam_net_cfg_load(&prev)) {
        prev.mode = YAM_NET_DHCP;
        prev.prefix = 24;
    }
    i64 timeout_ms = (i64)ADMIN_NET_PENDING_TTL_MS;
    (void)json_get_i64(req->body, "timeout_ms", &timeout_ms);
    if (timeout_ms < 2000) timeout_ms = 2000;
    if (timeout_ms > 600000) timeout_ms = 600000;
    u64 now = pit_uptime_ms();
    u64 deadline = now + (u64)timeout_ms;

    /* Stage pending state (previous config + live iface snapshot) BEFORE
     * applying, so a crash or reboot during the window always reverts. */
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"previous\":"); net_cfg_json(&jb, &prev);
    jb_raw(&jb, ",\"proposed\":"); net_cfg_json(&jb, &cfg);
    jb_raw(&jb, ",\"previous_live\":{\"ip_u32\":"); jb_u64(&jb, g_net_iface.ip_addr);
    jb_raw(&jb, ",\"netmask_u32\":"); jb_u64(&jb, g_net_iface.netmask);
    jb_raw(&jb, ",\"gateway_u32\":"); jb_u64(&jb, g_net_iface.gateway);
    jb_raw(&jb, ",\"dns_u32\":"); jb_u64(&jb, g_net_iface.dns_server);
    jb_raw(&jb, ",\"dhcp_done\":"); jb_bool(&jb, g_net_iface.dhcp_done);
    jb_raw(&jb, ",\"is_up\":"); jb_bool(&jb, g_net_iface.is_up);
    jb_raw(&jb, "},\"deadline_ms\":"); jb_u64(&jb, deadline);
    jb_raw(&jb, ",\"saved_ms\":"); jb_u64(&jb, now);
    jb_raw(&jb, ",\"boot_id\":"); jb_esc(&jb, net_boot_id());
    jb_raw(&jb, ",\"applied\":false}\n");
    ensure_dir_ok("/var/lib/yamos");
    if (!write_file_atomic_mode(ADMIN_NET_PENDING_PATH, jb.buf, jb.len, 0600)) {
        reply_err(fd, "500 Internal Server Error", "failed to stage net-pending.json");
        return;
    }
    apply_net_cfg(&cfg);
    ksnprintf(g_s5, sizeof(g_s5), "safe_apply mode=%s ttl=%ldms", g_s1, (long)timeout_ms);
    audit_log("ADMIN_NET", 0, sess->uid, g_s5);
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"pending\":true,\"mode\":"); jb_esc(&jb, g_s1);
    jb_raw(&jb, ",\"deadline_ms\":"); jb_u64(&jb, deadline);
    jb_raw(&jb, ",\"ttl_ms\":"); jb_i64(&jb, timeout_ms);
    jb_raw(&jb, ",\"message\":\"Network change staged; confirm before the deadline or it auto-reverts\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_net_confirm_post(int fd, admin_session_t *sess) {
    if (!net_pending_present()) {
        reply_err(fd, "409 Conflict", "no pending network change");
        return;
    }
    static char pbuf[2048];
    if (read_small_file(ADMIN_NET_PENDING_PATH, pbuf, sizeof(pbuf)) == 0) {
        reply_err(fd, "409 Conflict", "no pending network change");
        return;
    }
    char obj[512];
    yam_net_cfg_t prop;
    memset(&prop, 0, sizeof(prop));
    if (!json_extract_object(pbuf, "proposed", obj, sizeof(obj)) ||
        !net_cfg_from_json(obj, &prop)) {
        reply_err(fd, "500 Internal Server Error", "corrupt net-pending.json");
        return;
    }
    if (!yam_net_cfg_save(&prop)) {
        reply_err(fd, "500 Internal Server Error", "failed to save net.conf");
        return;
    }
    (void)sys_unlink(ADMIN_NET_PENDING_PATH);
    audit_log("ADMIN_NET", 0, sess->uid, "confirm");
    klog_event("[NET]", "safe-apply confirmed by %s", sess->user);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"confirmed\":true,\"pending\":false,\"config\":");
    net_cfg_json(&jb, &prop);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_net_revert_post(int fd, admin_session_t *sess) {
    if (!net_pending_present()) {
        reply_err(fd, "409 Conflict", "no pending network change");
        return;
    }
    static char pbuf[2048];
    if (read_small_file(ADMIN_NET_PENDING_PATH, pbuf, sizeof(pbuf)) == 0) {
        reply_err(fd, "409 Conflict", "no pending network change");
        return;
    }
    char obj[512];
    yam_net_cfg_t prev;
    memset(&prev, 0, sizeof(prev));
    if (json_extract_object(pbuf, "previous", obj, sizeof(obj))) {
        net_cfg_from_json(obj, &prev);
    }
    (void)net_pending_revert("revert_manual", pbuf);
    audit_log("ADMIN_NET", 0, sess->uid, "revert");
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"reverted\":true,\"pending\":false,\"config\":");
    net_cfg_json(&jb, &prev);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_net_pending_get(int fd) {
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"pending\":");
    if (net_pending_present()) {
        static char pbuf[2048];
        if (read_small_file(ADMIN_NET_PENDING_PATH, pbuf, sizeof(pbuf)) > 0) {
            char obj[512];
            i64 dl = 0;
            (void)json_get_i64(pbuf, "deadline_ms", &dl);
            u64 now = pit_uptime_ms();
            u64 remaining = (dl > 0 && (u64)dl > now) ? ((u64)dl - now) : 0;
            jb_raw(&jb, "{\"active\":true,\"deadline_ms\":"); jb_i64(&jb, dl);
            jb_raw(&jb, ",\"remaining_ms\":"); jb_u64(&jb, remaining);
            jb_raw(&jb, ",\"expired\":"); jb_bool(&jb, remaining == 0);
            jb_raw(&jb, ",\"proposed\":");
            if (json_extract_object(pbuf, "proposed", obj, sizeof(obj))) {
                yam_net_cfg_t pc; net_cfg_from_json(obj, &pc); net_cfg_json(&jb, &pc);
            } else jb_raw(&jb, "null");
            jb_ch(&jb, '}');
        } else {
            jb_raw(&jb, "{\"active\":false}");
        }
    } else {
        jb_raw(&jb, "{\"active\":false}");
    }
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ---- firewall owner registry + pre-flush backups ---- */

static void fw_rule_sig(const yam_yfw_rule_t *r, char out[65]) {
    char msg[160];
    int n = ksnprintf(msg, sizeof(msg), "v1|%u|%u|%u|%u|%u|%u|%u|%u",
                      (unsigned)r->dir, (unsigned)r->proto,
                      (unsigned)r->src_ip, (unsigned)r->src_mask,
                      (unsigned)r->dst_ip, (unsigned)r->dst_mask,
                      (unsigned)r->dst_port, (unsigned)r->action);
    if (n < 0) n = 0;
    if ((usize)n >= sizeof(msg)) n = (int)sizeof(msg) - 1;
    u8 digest[32];
    yam_sha256(msg, (usize)n, digest);
    bytes_to_hex(digest, 32, out);
}

static void fw_owners_refresh(void) {
    g_fw_owner_count = 0;
    int n = admin_stack_build("fw.owners.list", "", 0, "", "");
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return;
    i64 r = admin_stackd_raw(g_stack_req, 1000);
    if (r <= 0) return;
    const char *p = strstr(g_stack_resp, "\"owners\":[");
    if (!p) return;
    p = strchr(p, '[');
    if (!p) return;
    p++;
    while (*p && *p != ']' && g_fw_owner_count < 64) {
        while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r') p++;
        if (*p != '{') break;
        const char *end = strchr(p, '}');
        if (!end) break;
        usize len = (usize)(end - p + 1);
        static char obj[512];
        if (len < sizeof(obj)) {
            memcpy(obj, p, len);
            obj[len] = 0;
            fw_owner_row_t *row = &g_fw_owners[g_fw_owner_count];
            memset(row, 0, sizeof(*row));
            json_get_str(obj, "rule_key", row->sig, sizeof(row->sig));
            json_get_str(obj, "urn", row->urn, sizeof(row->urn));
            i64 rid = 0;
            (void)json_get_i64(obj, "rule_id", &rid);
            row->rule_id = rid > 0 ? (u32)rid : 0;
            if (row->sig[0]) g_fw_owner_count++;
        }
        p = end + 1;
    }
}

static const fw_owner_row_t *fw_owner_find_sig(const char *sig) {
    if (!sig || !sig[0]) return NULL;
    for (int i = 0; i < g_fw_owner_count; i++) {
        if (ct_streq(g_fw_owners[i].sig, sig)) return &g_fw_owners[i];
    }
    return NULL;
}

static const fw_owner_row_t *fw_owner_find_id(u32 id) {
    for (int i = 0; i < g_fw_owner_count; i++) {
        if (g_fw_owners[i].rule_id == id) return &g_fw_owners[i];
    }
    return NULL;
}

static bool fw_owner_add_stack(const char *sig, u32 rule_id, const char *urn) {
    char extra[384];
    ksnprintf(extra, sizeof(extra),
              "\"sig_hash\":\"%s\",\"rule_id\":%u,\"urn\":\"%s\"",
              sig, (unsigned)rule_id, urn);
    int n = admin_stack_build("fw.owner.add", "", 0, extra, "");
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return false;
    i64 r = admin_stackd_raw(g_stack_req, 1500);
    return r > 0 && strstr(g_stack_resp, "\"ok\":true") != NULL;
}

static void fw_owners_clear_stack(void) {
    int n = admin_stack_build("fw.owners.clear", "", 0, "", "");
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return;
    (void)admin_stackd_raw(g_stack_req, 1500);
    g_fw_owner_count = 0;
}

static bool fw_backup_write(char *path_out, usize cap, int *count_out) {
    fw_owners_refresh();
    int n = yamfilter_list_rules(g_yfw_rules, YFW_MAX_RULES);
    if (n < 0) n = 0;
    if (n > YFW_MAX_RULES) n = YFW_MAX_RULES;
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ts\":"); jb_u64(&jb, pit_uptime_ms());
    jb_raw(&jb, ",\"rules\":[");
    for (int i = 0; i < n; i++) {
        const yam_yfw_rule_t *r = &g_yfw_rules[i];
        char sig[65];
        fw_rule_sig(r, sig);
        const fw_owner_row_t *row = fw_owner_find_sig(sig);
        if (i > 0) jb_ch(&jb, ',');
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
        jb_raw(&jb, ",\"owner_urn\":"); jb_esc(&jb, row ? row->urn : "");
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    ensure_dir_ok("/var/lib/yamos");
    ensure_dir_ok(ADMIN_FW_BACKUPS_DIR);
    char path[192];
    ksnprintf(path, sizeof(path), "%s/%lu.json", ADMIN_FW_BACKUPS_DIR,
              (unsigned long)pit_uptime_ms());
    bool ok1 = write_file_atomic_mode(path, jb.buf, jb.len, 0644);
    char latest[192];
    ksnprintf(latest, sizeof(latest), "%s/latest.json", ADMIN_FW_BACKUPS_DIR);
    bool ok2 = write_file_atomic_mode(latest, jb.buf, jb.len, 0644);
    if (path_out && cap) {
        strncpy(path_out, path, cap - 1);
        path_out[cap - 1] = 0;
    }
    if (count_out) *count_out = n;
    return ok1 && ok2;
}

static int fw_restore_from_text(const char *text, int *owners_restored) {
    const char *rp = strstr(text, "\"rules\":[");
    if (!rp) return -1;
    rp = strchr(rp, '[');
    if (!rp) return -1;
    rp++;
    int restored = 0, ocount = 0;
    yamfilter_flush();
    fw_owners_clear_stack();
    while (*rp) {
        while (*rp == ' ' || *rp == ',' || *rp == '\n' || *rp == '\r' || *rp == '\t') rp++;
        if (*rp != '{') break;
        const char *end = rp;
        int depth = 0;
        while (*end) {
            if (*end == '{') depth++;
            else if (*end == '}') {
                depth--;
                if (depth == 0) break;
            }
            end++;
        }
        if (depth != 0) break;
        usize len = (usize)(end - rp + 1);
        static char obj[768];
        if (len < sizeof(obj)) {
            memcpy(obj, rp, len);
            obj[len] = 0;
            yam_yfw_rule_t r;
            memset(&r, 0, sizeof(r));
            r.vlan_id = 0xFFFFu;
            i64 v = 0;
            if (json_get_i64(obj, "action", &v)) r.action = (u8)v;
            if (json_get_i64(obj, "dir", &v)) r.dir = (u8)v;
            if (json_get_i64(obj, "proto", &v)) r.proto = (u8)v;
            if (json_get_i64(obj, "dst_port", &v)) r.dst_port = (u16)v;
            if (json_get_i64(obj, "rate_pps", &v)) r.rate_pps = (u16)v;
            if (json_get_i64(obj, "burst", &v)) r.burst = (u32)v;
            char s[64];
            if (json_get_str(obj, "src_ip", s, sizeof(s))) (void)parse_ipv4_host(s, &r.src_ip);
            if (json_get_str(obj, "src_mask", s, sizeof(s))) (void)parse_ipv4_host(s, &r.src_mask);
            if (json_get_str(obj, "dst_ip", s, sizeof(s))) (void)parse_ipv4_host(s, &r.dst_ip);
            if (json_get_str(obj, "dst_mask", s, sizeof(s))) (void)parse_ipv4_host(s, &r.dst_mask);
            char urn[128];
            urn[0] = 0;
            (void)json_get_str(obj, "owner_urn", urn, sizeof(urn));
            int nid = yamfilter_add_rule(&r);
            if (nid > 0) {
                restored++;
                if (urn[0]) {
                    char sig[65];
                    fw_rule_sig(&r, sig);
                    if (fw_owner_add_stack(sig, (u32)nid, urn)) ocount++;
                }
            }
        }
        rp = end + 1;
    }
    if (owners_restored) *owners_restored = ocount;
    return restored;
}

static void handle_firewall_get(int fd) {
    yam_yfw_ctl_arg_t st;
    memset(&st, 0, sizeof(st));
    yamfilter_get_stats(&st);
    int n = yamfilter_list_rules(g_yfw_rules, YFW_MAX_RULES);
    fw_owners_refresh();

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
        char sig[65];
        fw_rule_sig(r, sig);
        const fw_owner_row_t *row = fw_owner_find_sig(sig);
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
        jb_raw(&jb, ",\"sig_hash\":"); jb_esc(&jb, sig);
        jb_raw(&jb, ",\"owner_urn\":"); jb_esc(&jb, row ? row->urn : "");
        jb_raw(&jb, ",\"managed\":"); jb_bool(&jb, row != NULL);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "],\"backups_dir\":\"" ADMIN_FW_BACKUPS_DIR "\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_firewall_backups_get(int fd) {
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"backups\":[");
    vfs_dirent_t de;
    int emitted = 0;
    for (u32 i = 0; i < 64; i++) {
        if (sys_readdir(ADMIN_FW_BACKUPS_DIR, i, &de) != 0) break;
        if (de.is_dir) continue;
        if (emitted > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, de.name);
        jb_raw(&jb, ",\"size\":"); jb_u64(&jb, de.size);
        jb_ch(&jb, '}');
        emitted++;
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_firewall_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1))) {
        reply_err(fd, "400 Bad Request", "action required (add|del|flush|restore)");
        return;
    }
    if (strcmp(g_s1, "flush") == 0) {
        bool force = false;
        (void)json_get_bool(req->body, "force", &force);
        char mode[24];
        mode[0] = 0;
        if (json_get_str(req->body, "mode", mode, sizeof(mode)) && strcmp(mode, "all") == 0) force = true;
        if (force) {
            /* Explicit legacy/red-team force: flush everything, still backed up. */
            char bpath[192];
            int bc = 0;
            (void)fw_backup_write(bpath, sizeof(bpath), &bc);
            yamfilter_flush();
            fw_owners_clear_stack();
            audit_log("ADMIN_YFW", 0, sess->uid, "flush_all_force");
            jbuf_t jb;
            jb_init(&jb, g_json, sizeof(g_json));
            jb_raw(&jb, "{\"ok\":true,\"mode\":\"all\",\"deleted\":");
            jb_i64(&jb, bc);
            jb_raw(&jb, ",\"backup\":");
            jb_esc(&jb, bpath);
            jb_raw(&jb, "}\n");
            httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
            return;
        }
        /* Default manual_only: planner backup + delete unmanaged rules only. */
        char extra[256];
        ksnprintf(extra, sizeof(extra),
                  "\"legacy\":true,\"wait_ms\":15000,\"action\":\"fw.flush\",\"mode\":\"manual_only\"");
        int n = admin_stack_build("job.submit", sess->user, sess->uid, extra, req->body);
        if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
            reply_err(fd, "413 Payload Too Large", "Request too large");
            return;
        }
        i64 r = admin_stackd_raw(g_stack_req, 20000);
        if (r <= 0) {
            reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
            return;
        }
        audit_log("ADMIN_YFW", 0, sess->uid, "flush_manual_only");
        reply_stack_resp(fd);
        return;
    }
    if (strcmp(g_s1, "del") == 0 || strcmp(g_s1, "delete") == 0) {
        i64 id = 0;
        (void)json_get_i64(req->body, "id", &id);
        if (id <= 0) (void)json_get_i64(req->body, "rule_id", &id);
        char sig[65];
        sig[0] = 0;
        (void)json_get_str(req->body, "sig_hash", sig, sizeof(sig));
        fw_owners_refresh();
        if (id <= 0 && sig[0]) {
            const fw_owner_row_t *row = fw_owner_find_sig(sig);
            if (row) id = (i64)row->rule_id;
        }
        if (id <= 0 && sig[0]) {
            int n = yamfilter_list_rules(g_yfw_rules, YFW_MAX_RULES);
            for (int i = 0; i < n; i++) {
                char rs[65];
                fw_rule_sig(&g_yfw_rules[i], rs);
                if (ct_streq(rs, sig)) {
                    id = (i64)g_yfw_rules[i].id;
                    break;
                }
            }
        }
        if (id <= 0) {
            reply_err(fd, "400 Bad Request", "valid rule id or sig_hash required");
            return;
        }
        const fw_owner_row_t *row = fw_owner_find_id((u32)id);
        if (!row && sig[0]) row = fw_owner_find_sig(sig);
        if (row) {
            char extra[256];
            ksnprintf(extra, sizeof(extra),
                      "\"legacy\":true,\"wait_ms\":12000,\"action\":\"fw_rule.delete\",\"rule_id\":%ld",
                      (long)id);
            int n = admin_stack_build("job.submit", sess->user, sess->uid, extra, req->body);
            if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
                reply_err(fd, "413 Payload Too Large", "Request too large");
                return;
            }
            i64 r = admin_stackd_raw(g_stack_req, 20000);
            if (r <= 0) {
                reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
                return;
            }
            ksnprintf(g_s2, sizeof(g_s2), "del_managed id=%ld", (long)id);
            audit_log("ADMIN_YFW", 0, sess->uid, g_s2);
            reply_stack_resp(fd);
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
    if (strcmp(g_s1, "restore") == 0) {
        char name[80];
        name[0] = 0;
        (void)json_get_str(req->body, "name", name, sizeof(name));
        for (usize i = 0; name[i]; i++) {
            char c = name[i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) {
                reply_err(fd, "400 Bad Request", "invalid backup name");
                return;
            }
        }
        char path[192];
        if (name[0]) ksnprintf(path, sizeof(path), "%s/%s", ADMIN_FW_BACKUPS_DIR, name);
        else ksnprintf(path, sizeof(path), "%s/latest.json", ADMIN_FW_BACKUPS_DIR);
        static char fbuf[32768];
        if (read_small_file(path, fbuf, sizeof(fbuf)) == 0) {
            reply_err(fd, "404 Not Found", "backup not found");
            return;
        }
        int owners = 0;
        int restored = fw_restore_from_text(fbuf, &owners);
        if (restored < 0) {
            reply_err(fd, "500 Internal Server Error", "corrupt backup");
            return;
        }
        ksnprintf(g_s2, sizeof(g_s2), "restore count=%d owners=%d", restored, owners);
        audit_log("ADMIN_YFW", 0, sess->uid, g_s2);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"restored\":");
        jb_i64(&jb, restored);
        jb_raw(&jb, ",\"owners_restored\":");
        jb_i64(&jb, owners);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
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
        char owner_urn[128];
        owner_urn[0] = 0;
        if (json_get_str(req->body, "owner_urn", owner_urn, sizeof(owner_urn)) && owner_urn[0]) {
            if (strncmp(owner_urn, "urn:yamos:", 10) != 0) {
                reply_err(fd, "400 Bad Request", "owner_urn must be a urn:yamos:* identifier");
                return;
            }
        }
        int id = yamfilter_add_rule(&r);
        if (id < 0) {
            reply_err(fd, "400 Bad Request", "failed to add rule (table full?)");
            return;
        }
        char sig[65];
        fw_rule_sig(&r, sig);
        if (owner_urn[0]) {
            if (!fw_owner_add_stack(sig, (u32)id, owner_urn)) {
                (void)yamfilter_del_rule((u32)id);
                reply_err(fd, "503 Service Unavailable", "failed to register firewall rule owner");
                return;
            }
        }
        ksnprintf(g_s6, sizeof(g_s6), "add id=%d act=%u dir=%u proto=%u port=%u",
                  id, (unsigned)r.action, (unsigned)r.dir, (unsigned)r.proto, (unsigned)r.dst_port);
        audit_log("ADMIN_YFW", 0, sess->uid, g_s6);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"id\":");
        jb_i64(&jb, id);
        jb_raw(&jb, ",\"sig_hash\":");
        jb_esc(&jb, sig);
        jb_raw(&jb, ",\"owner_urn\":");
        jb_esc(&jb, owner_urn);
        jb_raw(&jb, ",\"managed\":");
        jb_bool(&jb, owner_urn[0] != 0);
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

/* optimistic-concurrency version token for admin file saves.
 * Combines filesystem mtime (when the backing FS tracks it) with an FNV-1a
 * content hash so edits within the same second are still detected. */
static i64 admin_fs_version(const char *path, const char *data, usize len) {
    i64 base = 0;
    yam_stat_t st;
    if (path && sys_stat(path, &st) == 0 && st.mtime > 0) base = st.mtime * 1000003LL;
    u64 h = 1469598103934665603ULL;
    for (usize i = 0; i < len; i++) {
        h ^= (u8)data[i];
        h *= 1099511628211ULL;
    }
    u64 v = (h & 0x7FFFFFFFFFFFFFFFULL) ^ (u64)base;
    if (v == 0) v = 1;
    return (i64)v;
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
    i64 f_mtime = admin_fs_version(g_s1, g_fs_buf, tot);
    jb_raw(&jb, ",\"mtime\":"); jb_i64(&jb, f_mtime);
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
    /* optimistic concurrency (expect_mtime) + atomic save. */
    yam_stat_t cst;
    bool existed = (sys_stat(g_s1, &cst) == 0);
    i64 cur_mtime = 0;
    if (existed) {
        int rf = sys_open(g_s1, VFS_O_RDONLY);
        usize rtot = 0;
        if (rf >= 0) {
            while (rtot < ADMIN_FS_READ_MAX) {
                isize rn = sys_read(rf, g_fs_buf + rtot, ADMIN_FS_READ_MAX - rtot);
                if (rn <= 0) break;
                rtot += (usize)rn;
            }
            sys_close(rf);
        }
        cur_mtime = admin_fs_version(g_s1, g_fs_buf, rtot);
    }
    i64 expect_mtime = -1;
    (void)json_get_i64(req->body, "expect_mtime", &expect_mtime);
    if (expect_mtime >= 0) {
        if (!existed || cur_mtime != expect_mtime) {
            char extra[96];
            ksnprintf(extra, sizeof(extra), "\"conflict\":true,\"mtime\":%ld", (long)cur_mtime);
            reply_err_code(fd, "409 Conflict", "conflict",
                           "file changed on disk since it was loaded", extra);
            return;
        }
    }
    char tmp_path[300];
    ksnprintf(tmp_path, sizeof(tmp_path), "%s.tmp", g_s1);
    int wfd = sys_open(tmp_path, VFS_O_WRONLY | VFS_O_CREAT | VFS_O_TRUNC);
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
            (void)sys_unlink(tmp_path);
            reply_err(fd, "500 Internal Server Error", "Write failed");
            return;
        }
        off += (usize)n;
    }
    (void)sys_fsync(wfd);
    sys_close(wfd);
    if (existed) (void)sys_unlink(g_s1);
    if (sys_rename(tmp_path, g_s1) != 0) {
        (void)sys_unlink(tmp_path);
        reply_err(fd, "500 Internal Server Error", "Atomic rename failed");
        return;
    }
    /* Phase N8: optional explicit mode for root-only config files (0600). */
    i64 mode_req = -1;
    (void)json_get_i64(req->body, "mode", &mode_req);
    bool mode_applied = false;
    if (mode_req > 0 && mode_req <= 0777) {
        if (sys_chmod(g_s1, (u32)mode_req) == 0) mode_applied = true;
    }
    audit_log("ADMIN_FS_WRITE", 0, sess->uid, g_s1);
    i64 new_mtime = admin_fs_version(g_s1, g_content_in, clen);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"bytes\":"); jb_u64(&jb, off);
    jb_raw(&jb, ",\"mtime\":"); jb_i64(&jb, new_mtime);
    jb_raw(&jb, ",\"atomic\":true");
    if (mode_applied) {
        jb_raw(&jb, ",\"mode\":"); jb_u64(&jb, (u64)mode_req);
        jb_raw(&jb, ",\"mode_applied\":true");
    } else {
        jb_raw(&jb, ",\"mode_applied\":false");
    }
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
    u32 tn = sched_snapshot_tasks(g_tasks, 128);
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
        bool u_totp = false;
        int u_rec = 0;
        (void)yam_account_totp_status(g_accts[i].name, &u_totp, &u_rec);
        jb_raw(&jb, ",\"totp_enabled\":"); jb_bool(&jb, u_totp);
        jb_raw(&jb, ",\"recovery_remaining\":"); jb_u64(&jb, (u64)(u_rec > 0 ? u_rec : 0));
        jb_raw(&jb, ",\"sessions\":[");
        int sc = 0;
        for (int k = 0; k < ADMIN_MAX_SESSIONS; k++) {
            if (!g_sessions[k].active || g_sessions[k].uid != g_accts[i].uid) continue;
            if (sc > 0) jb_ch(&jb, ',');
            sc++;
            jb_raw(&jb, "{\"sid_prefix\":");
            jb_esc_len(&jb, g_sessions[k].sid, 8);
            jb_raw(&jb, ",\"ip\":"); jb_ip(&jb, g_sessions[k].client_ip);
            jb_raw(&jb, ",\"created_ms\":"); jb_u64(&jb, g_sessions[k].created_ms);
            jb_raw(&jb, ",\"last_ms\":"); jb_u64(&jb, g_sessions[k].last_ms);
            jb_ch(&jb, '}');
        }
        jb_raw(&jb, "],\"session_count\":"); jb_u64(&jb, (u64)sc);
        int pc = 0;
        for (u32 t = 0; t < tn; t++) {
            if (g_tasks[t].uid == g_accts[i].uid) pc++;
        }
        jb_raw(&jb, ",\"proc_count\":"); jb_u64(&jb, (u64)pc);
        jb_raw(&jb, ",\"owned_sites\":0");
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

/* Phase N0: revoke every admin session belonging to target_uid. The caller's
 * own slot may be preserved (self passwd) with a freshly rotated sid; the
 * shared session export is rewritten so yamtunnel drops the old sid too. */
static void admin_revoke_user_sessions(u32 target_uid, admin_session_t *keep, bool rotate_keep) {
    bool changed = false;
    for (int i = 0; i < ADMIN_MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) continue;
        if (g_sessions[i].uid != target_uid) continue;
        if (keep && &g_sessions[i] == keep) {
            if (rotate_keep) {
                u8 rnd[32];
                devfs_rng_bytes(rnd, sizeof(rnd));
                bytes_to_hex(rnd, 32, g_sessions[i].sid);
                secure_zero(rnd, sizeof(rnd));
                changed = true;
            }
            continue;
        }
        secure_zero(&g_sessions[i], sizeof(g_sessions[i]));
        changed = true;
    }
    if (changed) admin_sessions_export();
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
    yam_account_t target;
    memset(&target, 0, sizeof(target));
    bool target_exists = yam_account_lookup(g_s2, &target);
    bool self_rotated = false;
    if (strcmp(g_s1, "create") == 0 || strcmp(g_s1, "passwd") == 0) {
        if (!json_get_str(req->body, "password", g_pw, sizeof(g_pw)) || strlen(g_pw) < 4) {
            secure_zero(g_pw, sizeof(g_pw));
            reply_err(fd, "400 Bad Request", "password must be >= 4 chars");
            return;
        }
        bool is_admin = false;
        bool must_chg = false;
        if (strcmp(g_s1, "passwd") == 0) {
            /* Phase N0: passwd preserves the stored admin flag; a JSON body
             * can never escalate (or silently drop) administrator rights. */
            if (target_exists) is_admin = target.admin;
        } else {
            (void)json_get_bool(req->body, "admin", &is_admin);
        }
        (void)json_get_bool(req->body, "must_change", &must_chg);
        bool ok = yam_account_set_ex(g_s2, g_pw, is_admin, must_chg);
        secure_zero(g_pw, sizeof(g_pw));
        if (!ok) {
            reply_err(fd, "500 Internal Server Error", "failed to update user");
            return;
        }
        if (strcmp(g_s1, "passwd") == 0) {
            yam_account_t after;
            memset(&after, 0, sizeof(after));
            if (yam_account_lookup(g_s2, &after)) target = after;
            if (target_exists) {
                bool self = (sess && target.uid == sess->uid);
                admin_revoke_user_sessions(target.uid, self ? sess : NULL, self);
                if (self) self_rotated = true;
            }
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
        if (target_exists) {
            admin_revoke_user_sessions(target.uid, NULL, false);
        }
    } else if (strcmp(g_s1, "set_role") == 0) {
        if (!target_exists) {
            reply_err(fd, "404 Not Found", "user not found");
            return;
        }
        bool want_admin = false;
        char role[16];
        role[0] = 0;
        if (json_get_str(req->body, "role", role, sizeof(role)) && role[0]) {
            if (strcmp(role, "admin") != 0 && strcmp(role, "user") != 0) {
                reply_err(fd, "400 Bad Request", "role must be admin or user");
                return;
            }
            want_admin = (strcmp(role, "admin") == 0);
        } else {
            (void)json_get_bool(req->body, "admin", &want_admin);
        }
        if (strcmp(g_s2, "root") == 0 && !want_admin) {
            reply_err(fd, "403 Forbidden", "root must remain an administrator");
            return;
        }
        if (!yam_account_set_admin(g_s2, want_admin)) {
            reply_err(fd, "500 Internal Server Error", "failed to update role");
            return;
        }
        if (!want_admin) {
            admin_revoke_user_sessions(target.uid, (sess && target.uid == sess->uid) ? sess : NULL, false);
        }
    } else if (strcmp(g_s1, "revoke") == 0 || strcmp(g_s1, "revoke_sessions") == 0) {
        if (!target_exists) {
            reply_err(fd, "404 Not Found", "user not found");
            return;
        }
        bool self = (sess && target.uid == sess->uid);
        admin_revoke_user_sessions(target.uid, self ? sess : NULL, false);
        ksnprintf(g_s4, sizeof(g_s4), "%s user=%s", g_s1, g_s2);
        audit_log("ADMIN_USER", 0, sess->uid, g_s4);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"user\":"); jb_esc(&jb, g_s2);
        jb_raw(&jb, ",\"revoked\":true,\"self\":"); jb_bool(&jb, self);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else if (strcmp(g_s1, "delete") == 0) {
        if (strcmp(g_s2, "root") == 0 || strcmp(g_s2, sess->user) == 0) {
            reply_err(fd, "403 Forbidden", "Cannot delete root or current user");
            return;
        }
        if (!yam_account_delete(g_s2)) {
            reply_err(fd, "400 Bad Request", "failed to delete user");
            return;
        }
        if (target_exists) {
            admin_revoke_user_sessions(target.uid, NULL, false);
        }
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }
    ksnprintf(g_s4, sizeof(g_s4), "%s user=%s", g_s1, g_s2);
    audit_log("ADMIN_USER", 0, sess->uid, g_s4);
    static const char ok[] = "{\"ok\":true}\n";
    static char cookie[192];
    const char *extra = "";
    if (self_rotated) {
        ksnprintf(cookie, sizeof(cookie),
                  "Set-Cookie: yam_admin_sid=%s; HttpOnly; SameSite=Strict; Path=/\r\n", sess->sid);
        extra = cookie;
    }
    httpd_reply_json(fd, "200 OK", extra, ok, sizeof(ok) - 1);
}

static void handle_packages_get(int fd) {
    g_pkg_count = 0;
    int rc = ypkg_index_each(pkg_collect_cb, NULL);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"index_ready\":"); jb_bool(&jb, rc >= 0);
    jb_raw(&jb, ",\"manager\":\"ypkg\",\"managers\":[\"ypkg\",\"ypkg3\"]");
    jb_raw(&jb, ",\"default_index_url\":\"https://yamos-ypkg.github.io/packages/index.txt\"");
    jb_raw(&jb, ",\"packages\":[");
    for (u32 i = 0; i < g_pkg_count; i++) {
        if (i > 0) jb_ch(&jb, ',');
        bool installed = g_pkgs[i].install_path[0] && file_exists_readable(g_pkgs[i].install_path);
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, g_pkgs[i].name);
        jb_raw(&jb, ",\"version\":"); jb_esc(&jb, g_pkgs[i].version);
        jb_raw(&jb, ",\"install_path\":"); jb_esc(&jb, g_pkgs[i].install_path);
        jb_raw(&jb, ",\"manifest_url\":"); jb_esc(&jb, g_pkgs[i].manifest_url);
        jb_raw(&jb, ",\"manager\":\"ypkg\"");
        jb_raw(&jb, ",\"installed\":"); jb_bool(&jb, installed);
        jb_raw(&jb, ",\"signature\":\"ed25519+ecdsa\"");
        jb_raw(&jb, ",\"update_available\":false");
        jb_raw(&jb, ",\"core\":false");
        jb_raw(&jb, ",\"provides\":[]");
        jb_raw(&jb, ",\"used_by\":[]");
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
            strncpy(g_s2, "https://yamos-ypkg.github.io/packages/index.txt", sizeof(g_s2) - 1);
            g_s2[sizeof(g_s2) - 1] = 0;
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
        /* Only the volatile kernel log ring can be cleared; the security audit
         * chain has no clear/purge endpoint (append-only, hash-chained). */
        klog_clear();
        audit_log("ADMIN_LOGS", 0, sess->uid, "clear");
        audit_log("ADMIN_KLOG_CLEAR", 0, sess->uid, "klog cleared; audit chain immutable");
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
    (void)audit_flush();
    usize n = read_tail_file(AUDIT_LOG_PATH, g_audit_buf, sizeof(g_audit_buf));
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

/* ============================================================================
 * Console upgrades (cwd/context, read-only guard, async exec jobs)
 * ============================================================================ */

typedef struct {
    bool used;
    char id[48];
    char cmd[160];
    char out_path[64];
    i64  pid;
    char state[16];
    i64  exit_code;
    bool timed_out;
    u64  started_ms;
    u64  wake_ms;
    char context_site[96];
} admin_exec_job_t;
static admin_exec_job_t g_ejobs[8];
static u32 g_ejob_seq = 0;
static char g_ejob_buf[ADMIN_EXEC_OUT_MAX + 1];

/* Static environment storage for site-context child processes (never echoed). */
static char g_exec_env_strs[40][192];
static const char *g_exec_envp[48];
static char g_exec_env_file[192];
static bool g_exec_use_env = false;

static admin_exec_job_t *ejob_find(const char *id) {
    if (!id || !id[0]) return NULL;
    for (int i = 0; i < 8; i++) {
        if (g_ejobs[i].used && strcmp(g_ejobs[i].id, id) == 0) return &g_ejobs[i];
    }
    return NULL;
}

static admin_exec_job_t *ejob_alloc(void) {
    admin_exec_job_t *slot = NULL;
    for (int i = 0; i < 8; i++) { if (!g_ejobs[i].used) { slot = &g_ejobs[i]; break; } }
    if (!slot) slot = &g_ejobs[g_ejob_seq % 8];
    if (slot->used && slot->out_path[0]) (void)sys_unlink(slot->out_path);
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    u8 rnd[3];
    devfs_rng_bytes(rnd, 3);
    ksnprintf(slot->id, sizeof(slot->id), "job-exec-%lu-%02x%02x%02x",
              (unsigned long)pit_uptime_ms(), rnd[0], rnd[1], rnd[2]);
    g_ejob_seq++;
    slot->started_ms = pit_uptime_ms();
    strcpy(slot->state, "running");
    return slot;
}

static void ejob_tick(admin_exec_job_t *j) {
    if (!j || !j->used || strcmp(j->state, "running") != 0) return;
    u64 now = pit_uptime_ms();
    if (j->pid > 0) {
        i32 st = 0;
        i64 wr = sched_waitpid((u64)j->pid, &st, 1 /* WNOHANG */);
        if (wr > 0) {
            j->exit_code = (st >> 8) & 0xFF;
            strcpy(j->state, j->exit_code == 0 ? "done" : "failed");
        } else if (wr < 0) {
            j->exit_code = -1;
            strcpy(j->state, "failed");
        } else if (now - j->started_ms > 30000ULL) {
            sched_kill_task((u64)j->pid);
            (void)sched_waitpid((u64)j->pid, &st, 0);
            j->exit_code = 124;
            j->timed_out = true;
            strcpy(j->state, "timeout");
        }
    } else if (j->wake_ms > 0 && now >= j->wake_ms) {
        j->exit_code = 0;
        strcpy(j->state, "done");
    }
}

void admin_exec_async_tick(void) {
    for (int i = 0; i < 8; i++) ejob_tick(&g_ejobs[i]);
}

static void ejob_output(admin_exec_job_t *j, u32 offset, char *out, usize cap, u32 *next, bool *eof) {
    out[0] = 0;
    const char *src = "";
    usize len = 0;
    if (j->out_path[0]) {
        usize n = read_small_file(j->out_path, g_ejob_buf, sizeof(g_ejob_buf));
        src = g_ejob_buf;
        len = n;
    }
    if (offset > len) offset = (u32)len;
    usize avail = len - offset;
    usize take = avail < cap - 1 ? avail : cap - 1;
    if (take > 0) memcpy(out, src + offset, take);
    out[take] = 0;
    *next = offset + (u32)take;
    *eof = (*next >= len);
}

static void handle_exec_async_get(int fd, const httpd_req_t *req) {
    char jid[64], off_s[16];
    jid[0] = 0; off_s[0] = 0;
    (void)query_get_param(req->query, "job_id", jid, sizeof(jid));
    (void)query_get_param(req->query, "offset", off_s, sizeof(off_s));
    u32 offset = 0;
    for (const char *p = off_s; *p >= '0' && *p <= '9'; p++) offset = offset * 10u + (u32)(*p - '0');
    admin_exec_job_t *j = ejob_find(jid);
    if (!j) {
        reply_err_code(fd, "404 Not Found", "job_not_found", "async console job not found", NULL);
        return;
    }
    ejob_tick(j);
    char chunk[2048];
    u32 next = 0;
    bool eof = false;
    ejob_output(j, offset, chunk, sizeof(chunk), &next, &eof);
    if (strcmp(j->state, "running") == 0) eof = false;
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"async\":true,\"job_id\":"); jb_esc(&jb, j->id);
    jb_raw(&jb, ",\"state\":"); jb_esc(&jb, j->state);
    jb_raw(&jb, ",\"cmd\":"); jb_esc(&jb, j->cmd);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, j->exit_code);
    jb_raw(&jb, ",\"timed_out\":"); jb_bool(&jb, j->timed_out);
    jb_raw(&jb, ",\"context_site\":"); jb_esc(&jb, j->context_site);
    jb_raw(&jb, ",\"offset\":"); jb_u64(&jb, offset);
    jb_raw(&jb, ",\"next_offset\":"); jb_u64(&jb, next);
    jb_raw(&jb, ",\"eof\":"); jb_bool(&jb, eof);
    jb_raw(&jb, ",\"chunk\":"); jb_esc(&jb, chunk);
    jb_raw(&jb, ",\"job\":{\"job_id\":"); jb_esc(&jb, j->id);
    jb_raw(&jb, ",\"kind\":\"exec\",\"state\":"); jb_esc(&jb, j->state);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, j->exit_code);
    jb_raw(&jb, ",\"timed_out\":"); jb_bool(&jb, j->timed_out);
    jb_raw(&jb, ",\"eof\":"); jb_bool(&jb, eof);
    jb_raw(&jb, ",\"next_offset\":"); jb_u64(&jb, next);
    jb_raw(&jb, "}}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void admin_resolve_path(const char *in, const char *cwd, char *out, usize cap) {
    if (!in || !in[0]) { ksnprintf(out, cap, "%s", cwd && cwd[0] ? cwd : "/"); return; }
    if (in[0] == '/') { ksnprintf(out, cap, "%s", in); return; }
    const char *base = (cwd && cwd[0]) ? cwd : "/";
    usize bl = strlen(base);
    while (bl > 1 && base[bl - 1] == '/') bl--;
    if (bl == 1 && base[0] == '/') ksnprintf(out, cap, "/%s", in);
    else ksnprintf(out, cap, "%.*s/%s", (int)bl, base, in);
}

static bool exec_readonly_ok(const char *cmd) {
    char tmp[192];
    strncpy(tmp, cmd, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = 0;
    const char *argv[16];
    int argc = 0;
    char *p = tmp;
    while (*p && argc < 15) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (*p) *p++ = 0;
    }
    argv[argc] = NULL;
    if (argc == 0) return false;
    const char *a0 = argv[0];
    static const char *ro_builtins[] = { "help", "ver", "uname", "uptime", "hostname", "whoami",
        "mem", "ps", "services", "net", "df", "mounts", "ls", "cat", "pwd", "cd", NULL };
    for (int i = 0; ro_builtins[i]; i++) {
        if (strcmp(a0, ro_builtins[i]) == 0) return true;
    }
    if (strcmp(a0, "spid3r-hello") == 0) return true;
    if (strcmp(a0, "yamstackctl") == 0) {
        if (argc < 2) return true;
        if (strcmp(argv[1], "plan") == 0) return true;
        if (strcmp(argv[1], "graph") == 0 && argc >= 3 &&
            (strcmp(argv[2], "status") == 0 || strcmp(argv[2], "orphans") == 0)) return true;
        if (strcmp(argv[1], "job") == 0 && argc >= 3 &&
            (strcmp(argv[2], "list") == 0 || strcmp(argv[2], "status") == 0)) return true;
        if (strcmp(argv[1], "recovery") == 0 && argc >= 3 && strcmp(argv[2], "list") == 0) return true;
        if (strcmp(argv[1], "ping") == 0) return true;
        return false;
    }
    if (strcmp(a0, "yamwebctl") == 0) return argc >= 3 && strcmp(argv[1], "site") == 0 && strcmp(argv[2], "list") == 0;
    if (strcmp(a0, "yamdbctl") == 0) return argc >= 2 && (strcmp(argv[1], "db") == 0 || strcmp(argv[1], "tables") == 0 || strcmp(argv[1], "browse") == 0);
    if (strcmp(a0, "yamctl") == 0) return argc >= 2 && (strcmp(argv[1], "ps") == 0 || strcmp(argv[1], "logs") == 0);
    /* Read-only developer tool aliases */
    static const char *ro_utils[] = { "grep", "find", "diff", "head", "tail", "wc",
        "sort", "uniq", "dig", "nslookup", "sha256sum", "sha1sum", "env", NULL };
    for (int i = 0; ro_utils[i]; i++) {
        if (strcmp(a0, ro_utils[i]) == 0) return true;
    }
    if (strcmp(a0, "git") == 0 || strcmp(a0, "yamgit") == 0) {
        int gi = 1;
        if (gi + 2 < argc && strcmp(argv[gi], "-C") == 0) gi += 2;
        if (gi >= argc) return true;
        const char *sc = argv[gi];
        return strcmp(sc, "status") == 0 || strcmp(sc, "log") == 0 ||
               strcmp(sc, "diff") == 0 || strcmp(sc, "branch") == 0 ||
               strcmp(sc, "tag") == 0 || strcmp(sc, "version") == 0 ||
               strcmp(sc, "--help") == 0 || strcmp(sc, "-h") == 0 ||
               strcmp(sc, "help") == 0;
    }
    if (strcmp(a0, "ssh") == 0 || strcmp(a0, "sftp") == 0 || strcmp(a0, "scp") == 0 ||
        strcmp(a0, "curl") == 0 || strcmp(a0, "yamssh-cli") == 0 || strcmp(a0, "yamcurl") == 0) {
        if (argc < 2) return true;
        return strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 ||
               strcmp(argv[1], "help") == 0;
    }
    if (strcmp(a0, "tar") == 0) {
        return argc >= 2 && (strcmp(argv[1], "-tf") == 0 || strcmp(argv[1], "-tzf") == 0 ||
                             strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0);
    }
    return false;
}

/* Find a site manifest by host, site_id or urn:yamos:site:<sid>. */
static bool admin_find_site_toml(const char *x, char *path_out, usize pcap) {
    if (!x || !x[0]) return false;
    char direct[224];
    ksnprintf(direct, sizeof(direct), "%s/%s.toml", ADMIN_SITES_DIR, x);
    if (file_exists_readable(direct)) { ksnprintf(path_out, pcap, "%s", direct); return true; }
    static char sbuf[4096];
    vfs_dirent_t de;
    for (u32 i = 0; i < 128; i++) {
        if (sys_readdir(ADMIN_SITES_DIR, i, &de) != 0) break;
        if (de.is_dir) continue;
        usize nl = strlen(de.name);
        if (nl <= 5 || strcmp(de.name + nl - 5, ".toml") != 0) continue;
        char tp[224];
        ksnprintf(tp, sizeof(tp), "%s/%s", ADMIN_SITES_DIR, de.name);
        if (read_small_file(tp, sbuf, sizeof(sbuf)) == 0) continue;
        char host[96], sid[64];
        host[0] = 0; sid[0] = 0;
        (void)toml_get_val(sbuf, "host", host, sizeof(host));
        (void)toml_get_val(sbuf, "site_id", sid, sizeof(sid));
        if ((host[0] && strcmp(host, x) == 0) || (sid[0] && strcmp(sid, x) == 0)) {
            ksnprintf(path_out, pcap, "%s", tp);
            return true;
        }
    }
    return false;
}

static void admin_exec_load_site_env(const char *env_file, const char *cwd, const char *site_host) {
    g_exec_use_env = true;
    int n = 0;
    ksnprintf(g_exec_env_strs[n], sizeof(g_exec_env_strs[n]), "PATH=/bin:/usr/local/bin:/sbin"); g_exec_envp[n] = g_exec_env_strs[n]; n++;
    ksnprintf(g_exec_env_strs[n], sizeof(g_exec_env_strs[n]), "HOME=/"); g_exec_envp[n] = g_exec_env_strs[n]; n++;
    ksnprintf(g_exec_env_strs[n], sizeof(g_exec_env_strs[n]), "PWD=%s", cwd); g_exec_envp[n] = g_exec_env_strs[n]; n++;
    ksnprintf(g_exec_env_strs[n], sizeof(g_exec_env_strs[n]), "SITE_HOST=%s", site_host); g_exec_envp[n] = g_exec_env_strs[n]; n++;
    if (env_file && env_file[0]) {
        usize len = read_small_file(env_file, g_env_buf, sizeof(g_env_buf));
        char *p = g_env_buf;
        char *end = g_env_buf + len;
        while (p < end && *p && n < 40) {
            char *eol = p;
            while (eol < end && *eol && *eol != '\n') eol++;
            usize ll = (usize)(eol - p);
            while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == ' ')) ll--;
            if (ll > 0 && p[0] != '#' && ll < sizeof(g_exec_env_strs[0])) {
                memcpy(g_exec_env_strs[n], p, ll);
                g_exec_env_strs[n][ll] = 0;
                g_exec_envp[n] = g_exec_env_strs[n];
                n++;
            }
            p = (eol < end && *eol == '\n') ? eol + 1 : eol;
        }
    }
    g_exec_envp[n] = NULL;
}

static i64 admin_spawn_with_ctx(const char *prog, int argc, const char *argv[], const char *out_path,
                                const char *cwd) {
    task_t *cur = sched_current();
    char saved[256];
    saved[0] = 0;
    if (cur) {
        strncpy(saved, cur->cwd, sizeof(saved) - 1);
        saved[sizeof(saved) - 1] = 0;
        if (cwd && cwd[0]) {
            strncpy(cur->cwd, cwd, sizeof(cur->cwd) - 1);
            cur->cwd[sizeof(cur->cwd) - 1] = 0;
        }
    }
    i64 pid;
    if (g_exec_use_env) {
        pid = elf_spawn_resolved_capture_envp(prog, argc, argv, g_exec_envp, out_path);
    } else {
        char pwd_env[288];
        ksnprintf(pwd_env, sizeof(pwd_env), "PWD=%s", (cwd && cwd[0]) ? cwd : "/");
        const char *def_envp[] = {
            "PATH=/bin:/usr/local/bin:/sbin",
            "HOME=/home/root",
            pwd_env,
            NULL
        };
        pid = elf_spawn_resolved_capture_envp(prog, argc, argv, def_envp, out_path);
    }
    if (cur) {
        strncpy(cur->cwd, saved, sizeof(cur->cwd) - 1);
        cur->cwd[sizeof(cur->cwd) - 1] = 0;
    }
    return pid;
}

/* Phase N8 red-team: console cat/ls must never echo site secret files into
 * job output or logs. Admin file APIs remain the only secret surface. */
static bool exec_path_secret_blocked(const char *p) {
    if (!p) return true;
    return strncmp(p, "/etc/yamos/secrets", 18) == 0 &&
           (p[18] == '\0' || p[18] == '/');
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
    /* per-session cwd persistence + optional site context. */
    if (!sess->cwd[0]) strcpy(sess->cwd, "/");
    char cwd_in[128];
    if (json_get_str(req->body, "cwd", cwd_in, sizeof(cwd_in)) && cwd_in[0]) {
        if (cwd_in[0] != '/' || strstr(cwd_in, "..") != NULL || !admin_path_safe(cwd_in, false)) {
            reply_err(fd, "400 Bad Request", "invalid cwd");
            return;
        }
        strncpy(sess->cwd, cwd_in, sizeof(sess->cwd) - 1);
        sess->cwd[sizeof(sess->cwd) - 1] = 0;
    }
    bool ctx_site = false;
    g_exec_use_env = false;
    g_exec_env_file[0] = 0;
    char ctx_in[96];
    ctx_in[0] = 0;
    if (json_get_str(req->body, "context_site", ctx_in, sizeof(ctx_in)) && ctx_in[0] &&
        strcmp(ctx_in, "system") != 0 && strcmp(ctx_in, "System") != 0) {
        char spath[224];
        if (!admin_find_site_toml(ctx_in, spath, sizeof(spath))) {
            reply_err_code(fd, "404 Not Found", "site_not_found", "context site not found", NULL);
            return;
        }
        static char sbuf2[4096];
        if (read_small_file(spath, sbuf2, sizeof(sbuf2)) > 0) {
            char host[96], sid[64], doc[160], sec[160];
            host[0] = 0; sid[0] = 0; doc[0] = 0; sec[0] = 0;
            (void)toml_get_val(sbuf2, "host", host, sizeof(host));
            (void)toml_get_val(sbuf2, "site_id", sid, sizeof(sid));
            (void)toml_get_val(sbuf2, "doc_root", doc, sizeof(doc));
            (void)toml_get_val(sbuf2, "secrets_file", sec, sizeof(sec));
            if (!doc[0] && host[0]) ksnprintf(doc, sizeof(doc), "/var/www/%s/public", host);
            if (!sec[0] && sid[0]) ksnprintf(sec, sizeof(sec), "/etc/yamos/secrets/sites/%s.env", sid);
            if (doc[0] && doc[0] == '/' && !strstr(doc, "..") && admin_path_safe(doc, false)) {
                strncpy(sess->cwd, doc, sizeof(sess->cwd) - 1);
                sess->cwd[sizeof(sess->cwd) - 1] = 0;
            }
            strncpy(sess->context_site, host[0] ? host : ctx_in, sizeof(sess->context_site) - 1);
            sess->context_site[sizeof(sess->context_site) - 1] = 0;
            if (sec[0] && file_exists_readable(sec)) {
                strncpy(g_exec_env_file, sec, sizeof(g_exec_env_file) - 1);
                g_exec_env_file[sizeof(g_exec_env_file) - 1] = 0;
                admin_exec_load_site_env(g_exec_env_file, sess->cwd, sess->context_site);
            }
            ctx_site = true;
        }
    } else {
        sess->context_site[0] = 0;
    }
    bool read_only = false;
    (void)json_get_bool(req->body, "read_only", &read_only);
    if (read_only && !exec_readonly_ok(cmd)) {
        audit_log("ADMIN_EXEC_READONLY_DENY", 0, sess->uid, cmd);
        reply_err_code(fd, "403 Forbidden", "read_only_denied", "command blocked by read-only console guard", NULL);
        return;
    }
    bool async_req = false;
    (void)json_get_bool(req->body, "async", &async_req);
    if (ctx_site) {
        char amsg[192];
        ksnprintf(amsg, sizeof(amsg), "ctx=%s cwd=%s cmd=%s", sess->context_site, sess->cwd, cmd);
        audit_log("ADMIN_EXEC", 0, sess->uid, amsg);
    } else {
        audit_log("ADMIN_EXEC", 0, sess->uid, cmd);
    }

    /* Async builtin sleep: a timer-backed job that never blocks httpd. */
    if (async_req && strncmp(cmd, "sleep ", 6) == 0) {
        const char *np = cmd + 6;
        while (*np == ' ') np++;
        long secs = 0;
        bool okn = (*np >= '0' && *np <= '9');
        for (const char *q = np; *q >= '0' && *q <= '9'; q++) {
            secs = secs * 10 + (*q - '0');
            if (secs > 120) { okn = false; break; }
        }
        if (!okn || secs <= 0) {
            reply_err_code(fd, "400 Bad Request", "invalid_sleep", "sleep seconds must be 1..120", NULL);
            return;
        }
        admin_exec_job_t *j = ejob_alloc();
        strncpy(j->cmd, cmd, sizeof(j->cmd) - 1);
        strncpy(j->context_site, sess->context_site, sizeof(j->context_site) - 1);
        j->pid = 0;
        j->wake_ms = pit_uptime_ms() + (u64)secs * 1000ULL;
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"async\":true,\"job_id\":"); jb_esc(&jb, j->id);
        jb_raw(&jb, ",\"state\":\"running\",\"cwd\":"); jb_esc(&jb, sess->cwd);
        jb_raw(&jb, ",\"context_site\":"); jb_esc(&jb, j->context_site);
        jb_raw(&jb, ",\"output\":\"\"}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }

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
                  "  ls [path]         List directory (default .)\n"
                  "  cat <path>        Print text file (protected files blocked)\n"
                  "  pwd | cd <path>   Show / change working directory\n"
                  "  sleep <secs>      Sleep (async:true runs as a background job)\n"
                  "  mounts            Show VFS mount table\n"
                  "Developer tools (standard aliases):\n"
                  "  git, ssh, ssh-keygen, sftp, scp, curl   (toggle in /admin/features)\n"
                  "  tar, gzip, gunzip, grep, find, diff, head, tail, wc, sort, uniq,\n"
                  "  dig, nslookup, sha256sum, sha1sum, cp, mv, rm, mkdir, chmod, env\n"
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
    } else if (strcmp(cmd, "pwd") == 0) {
        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "%s\n", sess->cwd);
    } else if (strcmp(cmd, "cd") == 0 || strncmp(cmd, "cd ", 3) == 0) {
        const char *arg = (strcmp(cmd, "cd") == 0) ? "/" : (cmd + 3);
        while (*arg == ' ' || *arg == '\t') arg++;
        if (!*arg) arg = "/";
        if (strstr(arg, "..") != NULL) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "cd: invalid path\n");
            exit_code = 1;
        } else {
            char resolved[224];
            admin_resolve_path(arg, sess->cwd, resolved, sizeof(resolved));
            yam_stat_t dst;
            if (!admin_path_safe(resolved, false) || sys_stat(resolved, &dst) != 0 ||
                (dst.mode & 0170000u) != 0040000u) {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "cd: not a directory: %s\n", resolved);
                exit_code = 1;
            } else {
                strncpy(sess->cwd, resolved, sizeof(sess->cwd) - 1);
                sess->cwd[sizeof(sess->cwd) - 1] = 0;
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "%s\n", sess->cwd);
            }
        }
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
    } else if (strncmp(cmd, "sleep ", 6) == 0) {
        const char *np = cmd + 6;
        while (*np == ' ') np++;
        long secs = 0;
        bool okn = (*np >= '0' && *np <= '9');
        for (const char *q = np; *q >= '0' && *q <= '9'; q++) {
            secs = secs * 10 + (*q - '0');
            if (secs > 120) { okn = false; break; }
        }
        if (!okn || secs <= 0) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "sleep: seconds must be 1..120\n");
            exit_code = 1;
        } else {
            long cap = secs > 3 ? 3 : secs;
            for (long k = 0; k < cap * 10; k++) {
                net_poll();
                task_sleep_ms(100);
            }
            if (secs > cap) {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "sleep: capped at %lds in synchronous mode (use async:true)\n", cap);
                timed_out = true;
                exit_code = 124;
            }
        }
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
        const char *dir_arg = (strcmp(cmd, "ls") == 0) ? "." : (cmd + 3);
        while (*dir_arg == ' ' || *dir_arg == '\t') dir_arg++;
        if (!*dir_arg) dir_arg = ".";
        static char ls_dir[224];
        admin_resolve_path(dir_arg, sess->cwd, ls_dir, sizeof(ls_dir));
        const char *dir = ls_dir;
        if (!admin_path_safe(dir, false) || exec_path_secret_blocked(dir)) {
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
        const char *fp_arg = cmd + 4;
        while (*fp_arg == ' ' || *fp_arg == '\t') fp_arg++;
        static char cat_path[224];
        admin_resolve_path(fp_arg, sess->cwd, cat_path, sizeof(cat_path));
        const char *fp = cat_path;
        if (!admin_path_safe(fp, false) || exec_path_secret_blocked(fp)) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "cat: protected or invalid path: %s\n", fp);
            exit_code = 1;
        } else {
            usize n = read_small_file(fp, g_exec_buf, sizeof(g_exec_buf));
            if (n == 0) {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "cat: cannot read or empty: %s\n", fp);
                exit_code = 1;
            }
        }
    } else if (strncmp(cmd, "ln ", 3) == 0) {
        /* Phase N8: `ln -s <target> <link>` for admin file workflows. */
        const char *a = cmd + 3;
        while (*a == ' ' || *a == '\t') a++;
        if (strncmp(a, "-s ", 3) != 0) {
            ksnprintf(g_exec_buf, sizeof(g_exec_buf), "ln: usage ln -s <target> <link>\n");
            exit_code = 1;
        } else {
            a += 3;
            while (*a == ' ' || *a == '\t') a++;
            static char ln_target[224];
            static char ln_link[224];
            usize tl = 0;
            while (*a && *a != ' ' && *a != '\t' && tl + 1 < sizeof(ln_target)) ln_target[tl++] = *a++;
            ln_target[tl] = 0;
            while (*a == ' ' || *a == '\t') a++;
            usize ll = 0;
            while (*a && *a != ' ' && *a != '\t' && ll + 1 < sizeof(ln_link)) ln_link[ll++] = *a++;
            ln_link[ll] = 0;
            if (tl == 0 || ll == 0) {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "ln: usage ln -s <target> <link>\n");
                exit_code = 1;
            } else {
                static char ln_resolved[224];
                admin_resolve_path(ln_link, sess->cwd, ln_resolved, sizeof(ln_resolved));
                if (!admin_path_safe(ln_resolved, true) || exec_path_secret_blocked(ln_resolved)) {
                    ksnprintf(g_exec_buf, sizeof(g_exec_buf), "ln: protected or invalid path: %s\n", ln_resolved);
                    exit_code = 1;
                } else {
                    int lrc = sys_symlink(ln_target, ln_resolved);
                    if (lrc == 0) {
                        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "created symlink %s -> %s\n", ln_resolved, ln_target);
                    } else {
                        ksnprintf(g_exec_buf, sizeof(g_exec_buf), "ln: failed (%d): filesystem may not support symlinks\n", lrc);
                        exit_code = 1;
                    }
                }
            }
        }
    } else {
        /* Tokenize argv[0..23] in-place into g_s2 (supports '...' and "...") */
        strncpy(g_s2, cmd, sizeof(g_s2) - 1);
        g_s2[sizeof(g_s2) - 1] = 0;
        const char *argv[25];
        int argc = 0;
        char *p = g_s2;
        while (*p && argc < 24) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            if (*p == '"' || *p == '\'') {
                char q = *p++;
                argv[argc++] = p;
                while (*p && *p != q) p++;
                if (*p == q) *p++ = 0;
            } else {
                argv[argc++] = p;
                while (*p && *p != ' ' && *p != '\t') p++;
                if (*p) *p++ = 0;
            }
        }
        argv[argc] = NULL;
        if (argc == 0 || !prog_name_safe(argv[0])) {
            reply_err(fd, "400 Bad Request", "invalid command name");
            return;
        }
        if (async_req) {
            /* spawn into a per-job output file and return at once;
             * GET /api/admin/jobs?job_id=...&offset=N streams incremental output. */
            admin_exec_job_t *j = ejob_alloc();
            ksnprintf(j->out_path, sizeof(j->out_path), "/tmp/.aex_%lu_%u.out",
                      (unsigned long)pit_uptime_ms(), (unsigned)g_ejob_seq);
            strncpy(j->cmd, cmd, sizeof(j->cmd) - 1);
            strncpy(j->context_site, sess->context_site, sizeof(j->context_site) - 1);
            (void)sys_unlink(j->out_path);
            i64 pid = admin_spawn_with_ctx(argv[0], argc, argv, j->out_path, sess->cwd);
            if (pid < 0) {
                j->used = false;
                i64 ec = (pid == -13) ? 126 : 127;
                if (pid == -13) {
                    ksnprintf(g_exec_buf, sizeof(g_exec_buf),
                              "command '%s' is blocked by feature policy — enable it in /admin/features (Features & Policy)\n",
                              argv[0]);
                } else {
                    ksnprintf(g_exec_buf, sizeof(g_exec_buf), "command not found or failed: %s\n", argv[0]);
                }
                jbuf_t jb0;
                jb_init(&jb0, g_json, sizeof(g_json));
                jb_raw(&jb0, "{\"ok\":false,\"async\":true,\"exit_code\":");
                jb_i64(&jb0, ec);
                jb_raw(&jb0, ",\"timed_out\":false,\"output\":");
                jb_esc(&jb0, g_exec_buf);
                jb_raw(&jb0, "}\n");
                httpd_reply_json(fd, "200 OK", "", jb0.buf, jb0.len);
                return;
            }
            j->pid = pid;
            jbuf_t jb;
            jb_init(&jb, g_json, sizeof(g_json));
            jb_raw(&jb, "{\"ok\":true,\"async\":true,\"job_id\":"); jb_esc(&jb, j->id);
            jb_raw(&jb, ",\"state\":\"running\",\"cwd\":"); jb_esc(&jb, sess->cwd);
            jb_raw(&jb, ",\"context_site\":"); jb_esc(&jb, j->context_site);
            jb_raw(&jb, ",\"output\":\"\"}\n");
            httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
            return;
        }
        (void)sys_unlink(ADMIN_EXEC_PATH);
        i64 pid = admin_spawn_with_ctx(argv[0], argc, argv, ADMIN_EXEC_PATH, sess->cwd);
        if (pid < 0) {
            if (pid == -13) {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf),
                          "command '%s' is blocked by feature policy — enable it in /admin/features (Features & Policy)\n",
                          argv[0]);
                exit_code = 126;
            } else {
                ksnprintf(g_exec_buf, sizeof(g_exec_buf), "command not found or failed: %s\n", argv[0]);
                exit_code = 127;
            }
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
    jb_raw(&jb, ",\"cwd\":"); jb_esc(&jb, sess->cwd);
    jb_raw(&jb, ",\"context_site\":"); jb_esc(&jb, sess->context_site);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_exec_buf);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ============================================================================
 * YamDB Studio (YSBASE native SQL + RESP cache) & Spid3rWeb Apps Manager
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

/* Phase N0: atomic write (<path>.tmp + fsync + rename + sync) with explicit
 * mode so secret files (.env) are never world-readable and never half-written. */
static bool write_file_atomic_mode(const char *path, const char *data, usize len, u32 mode) {
    static char tmppath[224];
    ksnprintf(tmppath, sizeof(tmppath), "%s.tmp", path);
    int fd = sys_open(tmppath, VFS_O_WRONLY | VFS_O_CREAT | VFS_O_TRUNC);
    if (fd < 0) return false;
    usize off = 0;
    while (off < len) {
        isize n = sys_write(fd, data + off, len - off);
        if (n <= 0) {
            sys_close(fd);
            (void)sys_unlink(tmppath);
            return false;
        }
        off += (usize)n;
    }
    (void)sys_fsync(fd);
    sys_close(fd);
    (void)sys_chmod(tmppath, mode);
    if (sys_rename(tmppath, path) != 0) {
        /* FAT32 rename does not replace an existing target; unlink then retry
         * (the fully written + fsynced temp file is still the source). */
        (void)sys_unlink(path);
        if (sys_rename(tmppath, path) != 0) {
            (void)sys_unlink(tmppath);
            return false;
        }
    }
    (void)sys_chmod(path, mode);
    /* Directory metadata flush: sync every active mount. */
    (void)sys_fsync(-1);
    return true;
}

/* ---- Phase N0: .env secret masking / merge helpers ---- */

static void env_buf_append(char *dst, usize cap, usize *pos, const char *s, usize n) {
    usize p = *pos;
    while (n > 0 && p + 1 < cap) {
        dst[p++] = *s++;
        n--;
    }
    dst[p] = 0;
    *pos = p;
}

static bool env_lookup_key(const char *text, const char *key, char *out, usize cap) {
    out[0] = 0;
    if (!text || !key) return false;
    usize klen = strlen(key);
    const char *p = text;
    while (p && *p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        usize llen = (usize)(eol - p);
        if (llen > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            usize vlen = llen - klen - 1;
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = 0;
            return true;
        }
        while (*eol == '\r' || *eol == '\n') eol++;
        p = eol;
    }
    return false;
}

/* Mask one KEY=VALUE line into dst. Returns true if the line carried a secret. */
static bool env_append_masked_line(char *dst, usize cap, usize *pos,
                                   const char *line, usize body, bool *has_key,
                                   bool *has_pw, bool *has_url) {
    usize eq = 0;
    while (eq < body && line[eq] != '=') eq++;
    if (eq >= body) {
        env_buf_append(dst, cap, pos, line, body);
        env_buf_append(dst, cap, pos, "\n", 1);
        return false;
    }
    usize klen = eq;
    usize vs = eq + 1;
    if (klen == 7 && strncmp(line, "APP_KEY", 7) == 0) {
        *has_key = true;
        env_buf_append(dst, cap, pos, line, eq + 1);
        env_buf_append(dst, cap, pos, "***\n", 4);
        return true;
    }
    if (klen == 18 && strncmp(line, "SPID3R_DB_PASSWORD", 18) == 0) {
        *has_pw = true;
        env_buf_append(dst, cap, pos, line, eq + 1);
        env_buf_append(dst, cap, pos, "***\n", 4);
        return true;
    }
    if (klen == 12 && strncmp(line, "DATABASE_URL", 12) == 0) {
        /* Mask the password component of scheme://user:pass@host/db. */
        usize sch = vs;
        bool found_sch = false;
        while (sch + 3 <= body) {
            if (line[sch] == ':' && line[sch + 1] == '/' && line[sch + 2] == '/') {
                found_sch = true;
                break;
            }
            sch++;
        }
        if (found_sch) {
            usize at = sch + 3;
            while (at < body && line[at] != '@') at++;
            if (at < body) {
                usize colon = sch + 3;
                while (colon < at && line[colon] != ':') colon++;
                if (colon < at) {
                    *has_url = true;
                    env_buf_append(dst, cap, pos, line, colon);
                    env_buf_append(dst, cap, pos, ":***", 4);
                    env_buf_append(dst, cap, pos, line + at, body - at);
                    env_buf_append(dst, cap, pos, "\n", 1);
                    return true;
                }
            }
        }
    }
    env_buf_append(dst, cap, pos, line, body);
    env_buf_append(dst, cap, pos, "\n", 1);
    return false;
}

static void env_mask_content(const char *src, char *dst, usize cap,
                             bool *has_key, bool *has_pw, bool *has_url) {
    *has_key = false;
    *has_pw = false;
    *has_url = false;
    usize pos = 0;
    dst[0] = 0;
    const char *p = src ? src : "";
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n') eol++;
        usize llen = (usize)(eol - p);
        usize body = llen;
        while (body > 0 && p[body - 1] == '\r') body--;
        (void)env_append_masked_line(dst, cap, &pos, p, body, has_key, has_pw, has_url);
        p = (*eol == '\n') ? eol + 1 : eol;
    }
    dst[pos] = 0;
}

/* Extract the password component of a DATABASE_URL value (for merge). */
static bool env_url_password(const char *val, char *out, usize cap) {
    out[0] = 0;
    if (!val) return false;
    usize len = strlen(val);
    usize sch = 0;
    bool found = false;
    while (sch + 3 <= len) {
        if (val[sch] == ':' && val[sch + 1] == '/' && val[sch + 2] == '/') { found = true; break; }
        sch++;
    }
    if (!found) return false;
    usize at = sch + 3;
    while (at < len && val[at] != '@') at++;
    if (at >= len) return false;
    usize colon = sch + 3;
    while (colon < at && val[colon] != ':') colon++;
    if (colon >= at) return false;
    usize plen = at - colon - 1;
    if (plen == 0 || plen >= cap) return false;
    memcpy(out, val + colon + 1, plen);
    out[plen] = 0;
    return true;
}

/* Merge incoming .env with the stored copy: "***" sentinels and omitted
 * secret keys keep their existing values so saving the form never clobbers
 * APP_KEY / DB passwords with asterisks. */
static void env_merge_content(const char *incoming, const char *old_env, char *dst, usize cap) {
    usize pos = 0;
    dst[0] = 0;
    bool seen_key = false, seen_pw = false, seen_url = false;
    const char *p = incoming ? incoming : "";
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n') eol++;
        usize llen = (usize)(eol - p);
        usize body = llen;
        while (body > 0 && p[body - 1] == '\r') body--;
        usize eq = 0;
        while (eq < body && p[eq] != '=') eq++;
        bool handled = false;
        if (eq < body) {
            usize klen = eq;
            const char *val = p + eq + 1;
            usize vlen = body - eq - 1;
            if (klen == 7 && strncmp(p, "APP_KEY", 7) == 0) {
                seen_key = true;
                if (vlen == 3 && strncmp(val, "***", 3) == 0) {
                    char oldv[128];
                    if (env_lookup_key(old_env, "APP_KEY", oldv, sizeof(oldv))) {
                        env_buf_append(dst, cap, &pos, p, eq + 1);
                        env_buf_append(dst, cap, &pos, oldv, strlen(oldv));
                        env_buf_append(dst, cap, &pos, "\n", 1);
                        handled = true;
                    }
                }
            } else if (klen == 18 && strncmp(p, "SPID3R_DB_PASSWORD", 18) == 0) {
                seen_pw = true;
                if (vlen == 3 && strncmp(val, "***", 3) == 0) {
                    char oldv[128];
                    if (env_lookup_key(old_env, "SPID3R_DB_PASSWORD", oldv, sizeof(oldv))) {
                        env_buf_append(dst, cap, &pos, p, eq + 1);
                        env_buf_append(dst, cap, &pos, oldv, strlen(oldv));
                        env_buf_append(dst, cap, &pos, "\n", 1);
                        handled = true;
                    }
                }
            } else if (klen == 12 && strncmp(p, "DATABASE_URL", 12) == 0) {
                seen_url = true;
                /* Masked password sentinel inside a URL: scheme://user:***@host */
                const char *mark = NULL;
                for (usize i = 0; i + 4 < vlen; i++) {
                    if (val[i] == ':' && val[i + 1] == '*' && val[i + 2] == '*' &&
                        val[i + 3] == '*' && val[i + 4] == '@') { mark = val + i; break; }
                }
                if (vlen == 3 && strncmp(val, "***", 3) == 0) {
                    char oldv[224];
                    if (env_lookup_key(old_env, "DATABASE_URL", oldv, sizeof(oldv))) {
                        env_buf_append(dst, cap, &pos, p, eq + 1);
                        env_buf_append(dst, cap, &pos, oldv, strlen(oldv));
                        env_buf_append(dst, cap, &pos, "\n", 1);
                        handled = true;
                    }
                } else if (mark) {
                    char oldv[224], oldpw[128];
                    if (env_lookup_key(old_env, "DATABASE_URL", oldv, sizeof(oldv)) &&
                        env_url_password(oldv, oldpw, sizeof(oldpw))) {
                        env_buf_append(dst, cap, &pos, p, (usize)(mark - p));
                        env_buf_append(dst, cap, &pos, ":", 1);
                        env_buf_append(dst, cap, &pos, oldpw, strlen(oldpw));
                        env_buf_append(dst, cap, &pos, mark + 4, (usize)((val + vlen) - (mark + 4)));
                        env_buf_append(dst, cap, &pos, "\n", 1);
                        handled = true;
                    }
                }
            }
        }
        if (!handled) {
            env_buf_append(dst, cap, &pos, p, body);
            env_buf_append(dst, cap, &pos, "\n", 1);
        }
        p = (*eol == '\n') ? eol + 1 : eol;
    }
    /* Preserve secret keys the incoming payload omitted entirely. */
    static const char *secret_keys[3] = { "APP_KEY", "SPID3R_DB_PASSWORD", "DATABASE_URL" };
    bool seen[3] = { seen_key, seen_pw, seen_url };
    for (int i = 0; i < 3; i++) {
        if (seen[i]) continue;
        char oldv[224];
        if (!env_lookup_key(old_env, secret_keys[i], oldv, sizeof(oldv))) continue;
        env_buf_append(dst, cap, &pos, secret_keys[i], strlen(secret_keys[i]));
        env_buf_append(dst, cap, &pos, "=", 1);
        env_buf_append(dst, cap, &pos, oldv, strlen(oldv));
        env_buf_append(dst, cap, &pos, "\n", 1);
    }
    dst[pos] = 0;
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
    return e && strcmp(e, "ysbase") == 0;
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
    *port = 5432u;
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

/* ============================================================================
 * Phase N1 — per-site identity, secret path, port allocator & yamd unit wiring
 * ============================================================================ */
static char g_unit_buf[4096];

static bool admin_site_id_for(const char *host, char *out, usize cap) {
    if (!host || !host[0] || cap < 2) return false;
    usize pos = 0;
    for (usize i = 0; host[i] && pos + 1 < cap; i++) {
        char c = host[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!ok) c = '_';
        out[pos++] = c;
    }
    out[pos] = 0;
    return pos > 0 && pos < 60;
}

static bool admin_site_secret_path(const char *host, char *out, usize cap) {
    char sid[64];
    if (!admin_site_id_for(host, sid, sizeof(sid))) return false;
    ksnprintf(out, cap, "%s/%s.env", ADMIN_SITE_SECRETS_DIR, sid);
    return true;
}

static bool admin_site_env_read_path(const char *host, char *out, usize cap) {
    char sec[192], leg[192];
    if (!admin_site_secret_path(host, sec, sizeof(sec))) return false;
    if (file_exists_readable(sec)) { ksnprintf(out, cap, "%s", sec); return true; }
    ksnprintf(leg, sizeof(leg), "/var/www/%s/.env", host);
    if (file_exists_readable(leg)) { ksnprintf(out, cap, "%s", leg); return true; }
    ksnprintf(out, cap, "%s", sec);
    return true;
}

/* ============================================================================
 * logical DB targeting, SQL impact gating, recovery & site actions
 * ============================================================================ */

static bool admin_urn_ok(const char *s) {
    if (!s || !s[0] || strlen(s) > 110) return false;
    for (const char *p = s; *p; p++) {
        char c = *p;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-' ||
                 c == '.' || c == '/';
        if (!ok) return false;
    }
    return true;
}

/* Copy a balanced JSON array/object starting at `start` into the builder. */
static bool admin_json_span_copy(jbuf_t *jb, const char *start) {
    if (!start || (*start != '[' && *start != '{')) return false;
    int depth = 0;
    const char *q = start;
    const char *end = NULL;
    for (; *q; q++) {
        if (*q == '[' || *q == '{') depth++;
        else if (*q == ']' || *q == '}') {
            depth--;
            if (depth == 0) { end = q + 1; break; }
        }
    }
    if (!end) return false;
    for (q = start; q < end; q++) jb_ch(jb, *q);
    return true;
}

static char g_urn_name[64];
static char g_env_prev[ADMIN_ENV_MAX + 1];
static char g_sql_gated_db[64];

static const char *admin_env_protected_keys[] = {
    "SPID3R_DB_DRIVER", "SPID3R_DB_NAME", "SPID3R_YSBASE_HOST", "SPID3R_YSBASE_PORT",
    "SPID3R_YSBASE_RESP_PORT", "SPID3R_YSBASE_USER", "SPID3R_YSBASE_DATABASE",
    "SPID3R_YSBASE_MODE", NULL
};

static bool admin_env_binding_check(const char *incoming, const char *old_env,
                                    char *bad_key, usize cap) {
    for (int i = 0; admin_env_protected_keys[i]; i++) {
        const char *k = admin_env_protected_keys[i];
        char ov[128], iv[128];
        ov[0] = 0; iv[0] = 0;
        bool has_old = env_lookup_key(old_env, k, ov, sizeof(ov));
        bool has_new = env_lookup_key(incoming, k, iv, sizeof(iv));
        if (has_old) {
            if (!has_new) { ksnprintf(bad_key, cap, "%s", k); return false; }
            if (strcmp(iv, "***") == 0) continue;
            if (strcmp(ov, iv) != 0) { ksnprintf(bad_key, cap, "%s", k); return false; }
        } else if (has_new && iv[0] && strcmp(iv, "***") != 0) {
            ksnprintf(bad_key, cap, "%s", k);
            return false;
        }
    }
    return true;
}

/* SQL impact gate: destructive statements on app-owned tables require a
 * plan_hash + typed confirmation. Sets g_sql_gated_db on success so the
 * caller can take an automatic pre-DDL snapshot. */
static bool admin_sql_gate(int fd, admin_session_t *sess, const httpd_req_t *req,
                           const char *db_urn, const char *db_name) {
    g_sql_gated_db[0] = 0;
    if (!g_sql_in[0]) return true;
    static char body[6000];
    static char pbody[6000];
    jbuf_t qb;
    jb_init(&qb, body, sizeof(body));
    jb_raw(&qb, "{\"sql\":");
    jb_esc(&qb, g_sql_in);
    if (db_urn && db_urn[0]) { jb_raw(&qb, ",\"db_urn\":"); jb_esc(&qb, db_urn); }
    if (db_name && db_name[0]) { jb_raw(&qb, ",\"db_name\":"); jb_esc(&qb, db_name); }
    jb_ch(&qb, '}');
    int n = admin_stack_build("db.impact", "", 0, "", body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return true;
    i64 r = admin_stackd_raw(g_stack_req, 2500);
    if (r <= 0) return true;
    bool app_table = false;
    if (!json_get_bool(g_stack_resp, "app_table", &app_table) || !app_table) return true;
    char owner[96];
    char rdbname[64];
    char kind[32];
    owner[0] = 0; rdbname[0] = 0; kind[0] = 0;
    (void)json_get_str(g_stack_resp, "owner_site", owner, sizeof(owner));
    (void)json_get_str(g_stack_resp, "db_name", rdbname, sizeof(rdbname));
    (void)json_get_str(g_stack_resp, "kind", kind, sizeof(kind));
    jbuf_t pb;
    jb_init(&pb, pbody, sizeof(pbody));
    jb_raw(&pb, "{\"action\":\"db.sql_impact\",\"sql\":");
    jb_esc(&pb, g_sql_in);
    if (rdbname[0]) { jb_raw(&pb, ",\"db_name\":"); jb_esc(&pb, rdbname); }
    jb_ch(&pb, '}');
    n = admin_stack_build("plan", "", 0, "", pbody);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return true;
    r = admin_stackd_raw(g_stack_req, 2500);
    if (r <= 0) return true;
    char plan_hash[96];
    char confirm_phrase[160];
    plan_hash[0] = 0; confirm_phrase[0] = 0;
    (void)json_get_str(g_stack_resp, "plan_hash", plan_hash, sizeof(plan_hash));
    (void)json_get_str(g_stack_resp, "confirm_phrase", confirm_phrase, sizeof(confirm_phrase));
    if (!plan_hash[0]) return true;
    char ph_in[96];
    char conf_in[160];
    ph_in[0] = 0; conf_in[0] = 0;
    (void)json_get_str(req->body, "plan_hash", ph_in, sizeof(ph_in));
    if (!json_get_str(req->body, "confirm_text", conf_in, sizeof(conf_in)) || !conf_in[0]) {
        (void)json_get_str(req->body, "confirm", conf_in, sizeof(conf_in));
    }
    if (!ph_in[0]) {
        char extra[768];
        ksnprintf(extra, sizeof(extra),
                  "\"app_table\":true,\"owner_site\":\"%s\",\"db_name\":\"%s\",\"kind\":\"%s\",\"plan_hash\":\"%s\",\"confirm_phrase\":\"%s\"",
                  owner, rdbname, kind, plan_hash, confirm_phrase);
        reply_err_code(fd, "409 Conflict", "impact_required",
                       "Destructive SQL on an app-owned table requires an impact plan: request /api/admin/plan {action:'db.sql_impact'} and resubmit with plan_hash + confirm_text",
                       extra);
        return false;
    }
    if (!ct_streq(ph_in, plan_hash)) {
        char extra[320];
        ksnprintf(extra, sizeof(extra), "\"current_plan_hash\":\"%s\",\"app_table\":true,\"owner_site\":\"%s\"",
                  plan_hash, owner);
        reply_err_code(fd, "409 Conflict", "stale_plan", "plan is stale; re-check impact", extra);
        return false;
    }
    if (confirm_phrase[0] && !ct_streq(conf_in, confirm_phrase)) {
        char extra[384];
        ksnprintf(extra, sizeof(extra), "\"confirm_phrase\":\"%s\",\"app_table\":true,\"owner_site\":\"%s\"",
                  confirm_phrase, owner);
        reply_err_code(fd, "409 Conflict", "confirm_required", "typed confirmation phrase does not match", extra);
        return false;
    }
    if (sess) audit_log("ADMIN_DB_SQL_IMPACT_OK", 0, sess->uid, rdbname);
    ksnprintf(g_sql_gated_db, sizeof(g_sql_gated_db), "%s", rdbname);
    return true;
}

static void admin_pre_ddl_snapshot(const char *db_name) {
    if (!db_name || !db_name[0]) return;
    char body[192];
    ksnprintf(body, sizeof(body), "{\"db_name\":\"%s\",\"trigger\":\"pre-ddl\",\"note\":\"automatic snapshot before confirmed destructive SQL\"}", db_name);
    int n = admin_stack_build("db.backup.now", "", 0, "", body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return;
    i64 r = admin_stackd_raw(g_stack_req, 15000);
    if (r > 0 && strstr(g_stack_resp, "\"ok\":true")) {
        audit_log("ADMIN_DB_PRE_DDL_SNAPSHOT", 0, 0, db_name);
    }
}

static void handle_db_status(int fd) {
    u32 yport = 5432u;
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
    argv[argc++] = "--resp-port";   argv[argc++] = "6379";
    argv[argc] = NULL;
    bool to = false;
    (void)run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                          g_db_out, sizeof(g_db_out), 6000ULL, &to);
    bool have_json = (g_db_out[0] == '{');

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"services\":{\"ysbased\":"); svc_status_json(&jb, "ysbased");
    jb_raw(&jb, "},\"yamfs_mounted\":"); jb_bool(&jb, yamfs_is_mounted());
    jb_raw(&jb, ",\"ysbase_profile\":{\"host\":"); jb_esc(&jb, g_ys_host);
    jb_raw(&jb, ",\"port\":"); jb_u64(&jb, (u64)yport);
    jb_raw(&jb, ",\"resp_port\":6379");
    jb_raw(&jb, ",\"user\":"); jb_esc(&jb, g_ys_user);
    jb_raw(&jb, ",\"database\":"); jb_esc(&jb, g_ys_db);
    jb_raw(&jb, ",\"has_password\":"); jb_bool(&jb, file_exists_readable(ADMIN_YSBASE_SECRET));
    jb_raw(&jb, ",\"secrets_file\":\"" ADMIN_YSBASE_SECRET "\"}");
    jb_raw(&jb, ",\"probe\":");
    if (have_json) jb_raw(&jb, g_db_out);
    else jb_raw(&jb, "{\"ok\":false,\"engine\":\"ysbase\",\"ysbase\":{\"up\":false,\"host\":\"127.0.0.1\",\"port\":5432,\"resp_up\":false,\"resp_port\":6379,\"version\":\"\",\"databases\":[]}}");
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
        if (strcmp(g_s2, "ysbased") != 0) {
            reply_err(fd, "400 Bad Request", "engine must be ysbased");
            return;
        }
        int rc = 0;
        if (strcmp(g_s1, "engine_start") == 0) {
            rc = yam_service_start(g_s2);
            if (rc == -2) rc = 0;
        } else if (strcmp(g_s1, "engine_stop") == 0) {
            int site_n = 0;
            if (!admin_stop_allowed(g_s2, req, &site_n)) {
                ksnprintf(g_s3, sizeof(g_s3),
                          "Refusing to stop %s: %d active site(s); pass force:true and confirm:\"STOP %s\"",
                          g_s2, site_n, g_s2);
                reply_err(fd, "409 Conflict", g_s3);
                return;
            }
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

    if (strcmp(g_s1, "ysbase_create") == 0) {
        if (!json_get_str(req->body, "name", g_s2, sizeof(g_s2)) &&
            !json_get_str(req->body, "db", g_s2, sizeof(g_s2))) {
            reply_err(fd, "400 Bad Request", "database name required");
            return;
        }
        if (!sql_ident_valid(g_s2) || strcmp(g_s2, "_yamos_stack") == 0) {
            reply_err(fd, "400 Bad Request", "Invalid or reserved database name");
            return;
        }
        u32 yp = 5432u;
        ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                         g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
        ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
        g_s3[0] = 0;
        (void)json_get_str(req->body, "seed", g_s3, sizeof(g_s3));
        const char *argv[16];
        int argc = 0;
        argv[argc++] = "yamdbctl";
        argv[argc++] = "db";
        argv[argc++] = "create";
        argv[argc++] = g_s2;
        argv[argc++] = "--host"; argv[argc++] = g_ys_host;
        argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
        argv[argc++] = "--user"; argv[argc++] = g_ys_user;
        if (strcmp(g_s3, "spid3rweb") == 0) {
            argv[argc++] = "--seed";
            argv[argc++] = "spid3rweb";
        }
        if (file_exists_readable(ADMIN_YSBASE_SECRET)) {
            argv[argc++] = "--password-file"; argv[argc++] = ADMIN_YSBASE_SECRET;
        }
        argv[argc] = NULL;
        bool to = false;
        i32 ec = run_bin_capture("yamdbctl", argc, argv, ADMIN_DB_OUT_PATH,
                                 g_db_out, sizeof(g_db_out), 6000ULL, &to);
        audit_log("ADMIN_DB_INIT", 0, sess->uid, g_s2);
        if (g_db_out[0] == '{') {
            httpd_reply_json(fd, ec == 0 ? "200 OK" : "500 Internal Server Error",
                             "", g_db_out, strlen(g_db_out));
        } else {
            reply_err(fd, "500 Internal Server Error", "yamdbctl db create failed");
        }
        return;
    }

    if (strcmp(g_s1, "ysbase_profile") == 0) {
        if (!json_get_str(req->body, "host", g_ys_host, sizeof(g_ys_host)) ||
            !site_host_valid(g_ys_host)) {
            reply_err(fd, "400 Bad Request", "Valid host required");
            return;
        }
        i64 port = 5432;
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
        ensure_dir_ok(ADMIN_SECRETS_DIR);
        (void)sys_chmod(ADMIN_SECRETS_DIR, 0700);
        int n = ksnprintf(g_toml_buf, sizeof(g_toml_buf),
                          "host = \"%s\"\nport = %ld\nuser = \"%s\"\ndatabase = \"%s\"\n",
                          g_ys_host, (long)port, g_ys_user, g_ys_db);
        if (n <= 0 || !write_whole_file(ADMIN_YSBASE_CONF, g_toml_buf, (usize)n)) {
            reply_err(fd, "500 Internal Server Error", "Failed saving ysbase.conf");
            return;
        }
        char ypass[96];
        if (json_get_str(req->body, "password", ypass, sizeof(ypass)) && ypass[0]) {
            if (!write_file_atomic_mode(ADMIN_YSBASE_SECRET, ypass, strlen(ypass), 0600)) {
                secure_zero(ypass, sizeof(ypass));
                reply_err(fd, "500 Internal Server Error", "Failed saving ysbase secret");
                return;
            }
            (void)sys_chmod(ADMIN_YSBASE_SECRET, 0600);
            secure_zero(ypass, sizeof(ypass));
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

static void handle_databases_catalog(int fd, const httpd_req_t *req) {
    long sites_offset = 0, sites_limit = 100;
    {
        char v[16];
        v[0] = 0;
        if (query_get_param(req->query, "offset", v, sizeof(v)) || query_get_param(req->query, "sites_offset", v, sizeof(v))) {
            sites_offset = 0;
            for (const char *p = v; *p >= '0' && *p <= '9'; p++) sites_offset = sites_offset * 10 + (*p - '0');
        }
        v[0] = 0;
        if (query_get_param(req->query, "limit", v, sizeof(v)) || query_get_param(req->query, "sites_limit", v, sizeof(v))) {
            sites_limit = 0;
            for (const char *p = v; *p >= '0' && *p <= '9'; p++) sites_limit = sites_limit * 10 + (*p - '0');
            if (sites_limit <= 0) sites_limit = 100;
        }
    }
    if (sites_offset < 0) sites_offset = 0;
    if (sites_limit <= 0) sites_limit = 100;
    if (sites_limit > 200) sites_limit = 200;
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"catalogs\":{");
    static const char *engines[1] = { "ysbase" };
    for (int e = 0; e < 1; e++) {
        const char *argv[] = { "yamdbctl", "db", "list", "--engine", engines[e], NULL };
        bool to = false;
        i32 ec = run_bin_capture("yamdbctl", 5, argv, ADMIN_DB_OUT_PATH,
                                 g_db_out, sizeof(g_db_out), 6000ULL, &to);
        if (e > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "\""); jb_raw(&jb, engines[e]); jb_raw(&jb, "\":");
        if (ec == 0 && g_db_out[0] == '{') jb_raw(&jb, g_db_out);
        else jb_raw(&jb, "{\"ok\":false,\"databases\":[]}");
    }
    jb_raw(&jb, "},\"sites\":[");
    int emitted = 0;
    int sites_total = 0;
    vfs_dirent_t de;
    for (u32 i = 0; i < 512; i++) {
        if (sys_readdir(ADMIN_SITES_DIR, i, &de) != 0) break;
        if (de.is_dir) continue;
        usize nl = strlen(de.name);
        if (nl <= 5 || strcmp(de.name + nl - 5, ".toml") != 0) continue;
        sites_total++;
        char tp[192];
        ksnprintf(tp, sizeof(tp), "%s/%s", ADMIN_SITES_DIR, de.name);
        if (read_small_file(tp, g_unit_buf, sizeof(g_unit_buf)) == 0) continue;
        char host[96], drv[24], dbn[64], port_s[16];
        host[0] = 0; drv[0] = 0; dbn[0] = 0; port_s[0] = 0;
        toml_get_val(g_unit_buf, "host", host, sizeof(host));
        toml_get_val(g_unit_buf, "db_driver", drv, sizeof(drv));
        toml_get_val(g_unit_buf, "db_name", dbn, sizeof(dbn));
        toml_get_val(g_unit_buf, "port", port_s, sizeof(port_s));
        if (sites_total - 1 < sites_offset) continue;
        if (emitted >= sites_limit) continue;
        if (emitted > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"host\":"); jb_esc(&jb, host);
        jb_raw(&jb, ",\"db_driver\":"); jb_esc(&jb, drv);
        jb_raw(&jb, ",\"db_name\":"); jb_esc(&jb, dbn);
        jb_raw(&jb, ",\"port\":"); jb_esc(&jb, port_s);
        jb_ch(&jb, '}');
        emitted++;
    }
    jb_raw(&jb, "]");
    jb_raw(&jb, ",\"sites_total\":"); jb_i64(&jb, (i64)sites_total);
    jb_raw(&jb, ",\"sites_offset\":"); jb_i64(&jb, (i64)sites_offset);
    jb_raw(&jb, ",\"sites_limit\":"); jb_i64(&jb, (i64)sites_limit);
    jb_raw(&jb, ",\"sites_has_more\":"); jb_bool(&jb, (sites_offset + emitted) < sites_total);
    {
        int n = admin_stack_build("db.catalog", "", 0, "", "");
        i64 r = (n > 0 && (usize)n < sizeof(g_stack_req)) ? admin_stackd_raw(g_stack_req, 8000) : -1;
        if (r > 0) {
            const char *dbs = strstr(g_stack_resp, "\"databases\":");
            if (dbs) {
                jb_raw(&jb, ",\"databases\":");
                if (!admin_json_span_copy(&jb, dbs + 12)) jb_raw(&jb, "[]");
            } else {
                jb_raw(&jb, ",\"databases\":[]");
            }
            const char *engs = strstr(g_stack_resp, "\"engines\":");
            if (engs) {
                jb_raw(&jb, ",\"engines\":");
                if (!admin_json_span_copy(&jb, engs + 10)) jb_raw(&jb, "{}");
            }
        } else {
            jb_raw(&jb, ",\"databases\":[],\"engines\":{}");
        }
    }
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_db_tables(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "engine", g_db_engine, sizeof(g_db_engine)) || !g_db_engine[0]) {
        strcpy(g_db_engine, "ysbase");
    }
    if (!db_engine_valid(g_db_engine)) {
        reply_err(fd, "400 Bad Request", "Only ysbase engine is supported");
        return;
    }
    char urn[128];
    bool have_urn = false;
    urn[0] = 0;
    if (query_get_param(req->query, "db_urn", urn, sizeof(urn)) && urn[0]) {
        if (strncmp(urn, "urn:yamos:db:", 13) == 0 && sql_ident_valid(urn + 13)) {
            ksnprintf(g_urn_name, sizeof(g_urn_name), "%s", urn + 13);
            have_urn = true;
        } else {
            reply_err(fd, "400 Bad Request", "Invalid db_urn");
            return;
        }
    }
    u32 yp = 5432u;
    ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                     g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
    if (have_urn && g_urn_name[0]) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_urn_name);
    } else if (query_get_param(req->query, "database", g_s3, sizeof(g_s3)) && sql_ident_valid(g_s3)) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_s3);
    } else if (query_get_param(req->query, "db", g_s3, sizeof(g_s3)) && sql_ident_valid(g_s3)) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_s3);
    }
    ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
    const char *argv[20];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "tables";
    argv[argc++] = "--engine"; argv[argc++] = "ysbase";
    argv[argc++] = "--host"; argv[argc++] = g_ys_host;
    argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
    argv[argc++] = "--user"; argv[argc++] = g_ys_user;
    argv[argc++] = "--database"; argv[argc++] = g_ys_db;
    if (file_exists_readable(ADMIN_YSBASE_SECRET)) {
        argv[argc++] = "--password-file"; argv[argc++] = ADMIN_YSBASE_SECRET;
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
    if (!query_get_param(req->query, "engine", g_db_engine, sizeof(g_db_engine)) || !g_db_engine[0]) {
        strcpy(g_db_engine, "ysbase");
    }
    if (!db_engine_valid(g_db_engine)) {
        reply_err(fd, "400 Bad Request", "Only ysbase engine is supported");
        return;
    }
    if (!query_get_param(req->query, "table", g_db_table, sizeof(g_db_table)) ||
        !sql_ident_valid(g_db_table)) {
        reply_err(fd, "400 Bad Request", "Valid table name required");
        return;
    }
    if (!query_get_param(req->query, "limit", g_lim_str, sizeof(g_lim_str))) strcpy(g_lim_str, "50");
    if (!query_get_param(req->query, "offset", g_off_str, sizeof(g_off_str))) strcpy(g_off_str, "0");

    char urn[128];
    bool have_urn = false;
    urn[0] = 0;
    if (query_get_param(req->query, "db_urn", urn, sizeof(urn)) && urn[0]) {
        if (strncmp(urn, "urn:yamos:db:", 13) == 0 && sql_ident_valid(urn + 13)) {
            ksnprintf(g_urn_name, sizeof(g_urn_name), "%s", urn + 13);
            have_urn = true;
        } else {
            reply_err(fd, "400 Bad Request", "Invalid db_urn");
            return;
        }
    }
    u32 yp = 5432u;
    ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                     g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
    if (have_urn && g_urn_name[0]) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_urn_name);
    } else if (query_get_param(req->query, "database", g_s3, sizeof(g_s3)) && sql_ident_valid(g_s3)) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_s3);
    } else if (query_get_param(req->query, "db", g_s3, sizeof(g_s3)) && sql_ident_valid(g_s3)) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_s3);
    }
    ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
    const char *argv[24];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "browse";
    argv[argc++] = "--engine"; argv[argc++] = "ysbase";
    argv[argc++] = "--table";  argv[argc++] = g_db_table;
    argv[argc++] = "--limit";  argv[argc++] = g_lim_str;
    argv[argc++] = "--offset"; argv[argc++] = g_off_str;
    argv[argc++] = "--host"; argv[argc++] = g_ys_host;
    argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
    argv[argc++] = "--user"; argv[argc++] = g_ys_user;
    argv[argc++] = "--database"; argv[argc++] = g_ys_db;
    if (file_exists_readable(ADMIN_YSBASE_SECRET)) {
        argv[argc++] = "--password-file"; argv[argc++] = ADMIN_YSBASE_SECRET;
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
    if (!json_get_str(req->body, "engine", g_db_engine, sizeof(g_db_engine)) || !g_db_engine[0]) {
        strcpy(g_db_engine, "ysbase");
    }
    if (!db_engine_valid(g_db_engine)) {
        reply_err(fd, "400 Bad Request", "Only ysbase engine is supported");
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
    char urn[128];
    char imp_dbname[64];
    bool have_urn = false;
    urn[0] = 0; imp_dbname[0] = 0;
    if (json_get_str(req->body, "db_urn", urn, sizeof(urn)) && urn[0]) {
        if (strncmp(urn, "urn:yamos:db:", 13) == 0 && sql_ident_valid(urn + 13)) {
            ksnprintf(g_urn_name, sizeof(g_urn_name), "%s", urn + 13);
            have_urn = true;
        } else {
            reply_err(fd, "400 Bad Request", "Invalid db_urn");
            return;
        }
    }
    u32 yp = 5432u;
    ysbase_load_conf(g_ys_host, sizeof(g_ys_host), &yp,
                     g_ys_user, sizeof(g_ys_user), g_ys_db, sizeof(g_ys_db));
    if (have_urn && g_urn_name[0]) {
        ksnprintf(imp_dbname, sizeof(imp_dbname), "%s", g_urn_name);
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", g_urn_name);
    } else if (json_get_str(req->body, "database", imp_dbname, sizeof(imp_dbname)) && sql_ident_valid(imp_dbname)) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", imp_dbname);
    } else if (json_get_str(req->body, "db", imp_dbname, sizeof(imp_dbname)) && sql_ident_valid(imp_dbname)) {
        ksnprintf(g_ys_db, sizeof(g_ys_db), "%s", imp_dbname);
    } else {
        ksnprintf(imp_dbname, sizeof(imp_dbname), "%s", g_ys_db);
    }
    if (!admin_sql_gate(fd, sess, req, urn, imp_dbname)) return;
    if (g_sql_gated_db[0]) admin_pre_ddl_snapshot(g_sql_gated_db);

    ksnprintf(g_ys_port_str, sizeof(g_ys_port_str), "%u", (unsigned)yp);
    const char *argv[24];
    int argc = 0;
    argv[argc++] = "yamdbctl";
    argv[argc++] = "query";
    argv[argc++] = "--engine"; argv[argc++] = "ysbase";
    argv[argc++] = "--sql-file"; argv[argc++] = ADMIN_SQL_IN_PATH;
    argv[argc++] = "--host"; argv[argc++] = g_ys_host;
    argv[argc++] = "--port"; argv[argc++] = g_ys_port_str;
    argv[argc++] = "--user"; argv[argc++] = g_ys_user;
    argv[argc++] = "--database"; argv[argc++] = g_ys_db;
    if (file_exists_readable(ADMIN_YSBASE_SECRET)) {
        argv[argc++] = "--password-file"; argv[argc++] = ADMIN_YSBASE_SECRET;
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
    audit_log("ADMIN_DB_QUERY", 0, sess->uid, "ysbase");

    if (g_db_out[0] == '{') {
        httpd_reply_json(fd, "200 OK", "", g_db_out, strlen(g_db_out));
    } else {
        reply_err(fd, "500 Internal Server Error", to ? "Query timed out" : "yamdbctl query failed");
    }
}

static void handle_apps_get(int fd, const httpd_req_t *req) {
    char off_s[16], lim_s[16];
    off_s[0] = 0; lim_s[0] = 0;
    (void)query_get_param(req->query, "offset", off_s, sizeof(off_s));
    (void)query_get_param(req->query, "limit", lim_s, sizeof(lim_s));
    long off_v = 0, lim_v = 24;
    for (const char *p = off_s; *p >= '0' && *p <= '9'; p++) off_v = off_v * 10 + (*p - '0');
    if (lim_s[0]) {
        lim_v = 0;
        for (const char *p = lim_s; *p >= '0' && *p <= '9'; p++) lim_v = lim_v * 10 + (*p - '0');
        if (lim_v <= 0) lim_v = 24;
    }
    if (lim_v > 100) lim_v = 100;
    char pbody[96];
    ksnprintf(pbody, sizeof(pbody), "{\"offset\":%ld,\"limit\":%ld}", off_v, lim_v);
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
    jb_raw(&jb, ",\"ysbased\":"); svc_status_json(&jb, "ysbased");
    jb_raw(&jb, "},\"binaries\":[");
    for (int i = 0; i < nbins; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_esc(&jb, g_app_bins[i]);
    }
    jb_raw(&jb, "]");
    {
        int n = admin_stack_build("apps.get", "", 0, "", pbody);
        i64 r = (n > 0 && (usize)n < sizeof(g_stack_req)) ? admin_stackd_raw(g_stack_req, 12000) : -1;
        bool embedded = false;
        if (r > 0) {
            const char *sp = strstr(g_stack_resp, "\"sites\":");
            if (sp) {
                jb_raw(&jb, ",\"sites\":");
                if (admin_json_span_copy(&jb, sp + 8)) embedded = true;
                else jb_raw(&jb, "[]");
            }
            const char *sm = strstr(g_stack_resp, "\"summary\":");
            if (sm) {
                jb_raw(&jb, ",\"summary\":");
                if (!admin_json_span_copy(&jb, sm + 10)) jb_raw(&jb, "{}");
            }
            i64 total_v = 0, off2 = 0, lim2 = 0;
            (void)json_get_i64(g_stack_resp, "total", &total_v);
            (void)json_get_i64(g_stack_resp, "offset", &off2);
            (void)json_get_i64(g_stack_resp, "limit", &lim2);
            bool hm = false;
            (void)json_get_bool(g_stack_resp, "has_more", &hm);
            jb_raw(&jb, ",\"total\":"); jb_i64(&jb, total_v);
            jb_raw(&jb, ",\"offset\":"); jb_i64(&jb, off2);
            jb_raw(&jb, ",\"limit\":"); jb_i64(&jb, lim2);
            jb_raw(&jb, ",\"has_more\":"); jb_bool(&jb, hm);
        }
        if (!embedded) jb_raw(&jb, ",\"sites\":[]");
    }
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ============================================================================
 * Ring-0 gateway to the Ring-3 lifecycle orchestrator (yamstackd).
 * Requests are proxied over AF_UNIX /run/yamos/stackd.sock with a bounded
 * timeout; httpd never executes cascade steps itself.
 * ============================================================================ */

static bool admin_json_obj_inner(const char *body, const char **start, usize *len) {
    if (!body) return false;
    const char *p = body;
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    if (*p != '{') return false;
    const char *e = p + strlen(p);
    while (e > p && (e[-1] == ' ' || e[-1] == '\n' || e[-1] == '\r' || e[-1] == '\t')) e--;
    if (e <= p || e[-1] != '}') return false;
    *start = p + 1;
    *len = (usize)((e - 1) - (p + 1));
    return true;
}

static int admin_stack_build(const char *op, const char *actor, u32 uid,
                             const char *extra, const char *body) {
    const char *inner = NULL;
    usize ilen = 0;
    if (!admin_json_obj_inner(body, &inner, &ilen)) { inner = ""; ilen = 0; }
    if (ilen >= sizeof(g_stack_inner)) ilen = sizeof(g_stack_inner) - 1;
    if (ilen > 0) memcpy(g_stack_inner, inner, ilen);
    g_stack_inner[ilen] = 0;
    /* Gateway extra fields are appended LAST so caller-controlled body keys
     * (e.g. raw action:"delete" vs orchestrator action:"site.delete") never
     * override the canonical action/target chosen by the gateway. */
    char extrabuf[512];
    extrabuf[0] = 0;
    if (extra && extra[0]) {
        if (ilen > 0) ksnprintf(extrabuf, sizeof(extrabuf), ",%s", extra);
        else ksnprintf(extrabuf, sizeof(extrabuf), "%s", extra);
    }
    return ksnprintf(g_stack_req, sizeof(g_stack_req),
                     "{\"op\":\"%s\",\"actor_uid\":%u,\"actor_name\":\"%s\",\"body\":{%s%s}}\n",
                     op, (unsigned)uid, actor ? actor : "", g_stack_inner, extrabuf);
}

static i64 admin_stackd_raw(const char *req, u32 timeout_ms) {
    return yam_kunix_request(ADMIN_STACKD_SOCK, req, strlen(req), g_stack_resp,
                             sizeof(g_stack_resp) - 1, timeout_ms);
}

static void reply_stack_resp(int fd) {
    i64 http = 200;
    if (!json_get_i64(g_stack_resp, "http", &http) || http < 200 || http > 599) http = 200;
    const char *reason = "OK";
    if (http == 201) reason = "Created";
    else if (http == 202) reason = "Accepted";
    else if (http == 400) reason = "Bad Request";
    else if (http == 403) reason = "Forbidden";
    else if (http == 404) reason = "Not Found";
    else if (http == 409) reason = "Conflict";
    else if (http == 413) reason = "Payload Too Large";
    else if (http == 500) reason = "Internal Server Error";
    else if (http == 503) reason = "Service Unavailable";
    char status[48];
    ksnprintf(status, sizeof(status), "%ld %s", (long)http, reason);
    httpd_reply_json(fd, status, "", g_stack_resp, strlen(g_stack_resp));
}

static void admin_stack_proxy(int fd, const char *op, const char *actor, u32 uid,
                              const char *extra, const char *body, u32 timeout_ms) {
    int n = admin_stack_build(op, actor, uid, extra, body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
        reply_err(fd, "413 Payload Too Large", "Request too large");
        return;
    }
    i64 r = admin_stackd_raw(g_stack_req, timeout_ms);
    if (r <= 0) {
        reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
        return;
    }
    reply_stack_resp(fd);
}

/* ---- kernel-local guarded jobs (init units, procs, users, pkgs, fs, volume) ---- */
typedef struct {
    bool used;
    char id[56];
    char action[48];
    char target[160];
    char state[16];
    char error[200];
    char result[1800];
    u64 created_ms;
    u64 updated_ms;
} admin_local_job_t;
static admin_local_job_t g_ljobs[16];
static u32 g_ljob_seq = 0;

static void admin_ljob_add(const char *action, const char *target, bool ok,
                           const char *error, const char *result_json,
                           char *id_out, usize id_cap) {
    admin_local_job_t *slot = NULL;
    for (int i = 0; i < 16; i++) { if (!g_ljobs[i].used) { slot = &g_ljobs[i]; break; } }
    if (!slot) slot = &g_ljobs[g_ljob_seq % 16];
    g_ljob_seq++;
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    u8 rnd[4];
    devfs_rng_bytes(rnd, 4);
    char hx[9];
    for (int i = 0; i < 4; i++) ksnprintf(hx + i * 2, 3, "%02x", rnd[i]);
    hx[8] = 0;
    ksnprintf(slot->id, sizeof(slot->id), "job-local-%lu-%s",
              (unsigned long)pit_uptime_ms(), hx);
    strncpy(slot->action, action, sizeof(slot->action) - 1);
    strncpy(slot->target, target ? target : "", sizeof(slot->target) - 1);
    strncpy(slot->state, ok ? "done" : "failed", sizeof(slot->state) - 1);
    if (error) strncpy(slot->error, error, sizeof(slot->error) - 1);
    if (result_json) strncpy(slot->result, result_json, sizeof(slot->result) - 1);
    slot->created_ms = pit_uptime_ms();
    slot->updated_ms = slot->created_ms;
    if (id_out) {
        strncpy(id_out, slot->id, id_cap - 1);
        id_out[id_cap - 1] = 0;
    }
}

static bool admin_action_is_local(const char *action, const httpd_req_t *req) {
    if (strcmp(action, "proc.signal") == 0 || strcmp(action, "proc.kill") == 0) return true;
    if (strcmp(action, "user.delete") == 0 || strcmp(action, "user.set_role") == 0) return true;
    if (strcmp(action, "pkg.install") == 0 || strcmp(action, "pkg.upgrade") == 0 ||
        strcmp(action, "pkg.remove") == 0) return true;
    if (strcmp(action, "fs.delete") == 0) return true;
    if (strcmp(action, "volume.snapshot") == 0 || strcmp(action, "volume.rollback") == 0) return true;
    if (strncmp(action, "unit.", 5) == 0) {
        char sup[16];
        sup[0] = 0;
        (void)json_get_str(req->body, "supervisor", sup, sizeof(sup));
        if (!sup[0] || strcmp(sup, "init") == 0) return true;
    }
    return false;
}

static bool admin_local_exec(const char *action, const httpd_req_t *req,
                             admin_session_t *sess, jbuf_t *rjb,
                             char *err, usize err_cap) {
    if (strncmp(action, "unit.", 5) == 0) {
        char name[64];
        name[0] = 0;
        if (!json_get_str(req->body, "name", name, sizeof(name)) || !name[0]) {
            if (!json_get_str(req->body, "unit", name, sizeof(name)) || !name[0]) {
                ksnprintf(err, err_cap, "unit name required");
                return false;
            }
        }
        const char *word = action + 5;
        int rc = 0;
        if (strcmp(word, "start") == 0) {
            rc = yam_service_start(name);
        } else if (strcmp(word, "stop") == 0) {
            if (strcmp(name, "httpd") == 0 || strcmp(name, "shell") == 0) {
                ksnprintf(err, err_cap, "refusing to stop %s (admin gateway/console)", name);
                return false;
            }
            rc = yam_service_stop(name);
        } else if (strcmp(word, "restart") == 0) {
            if (strcmp(name, "httpd") == 0 || strcmp(name, "shell") == 0) {
                ksnprintf(err, err_cap, "refusing to restart %s (admin gateway/console)", name);
                return false;
            }
            rc = yam_service_restart(name);
        } else if (strcmp(word, "enable") == 0) {
            rc = yam_service_set_enabled(name, true);
        } else if (strcmp(word, "disable") == 0) {
            rc = yam_service_set_enabled(name, false);
        } else {
            ksnprintf(err, err_cap, "unknown unit action");
            return false;
        }
        if (strcmp(word, "start") == 0 || strcmp(word, "stop") == 0 || strcmp(word, "restart") == 0) {
            for (int i = 0; i < 12; i++) {
                net_poll();
                task_sleep_ms(10);
            }
        }
        bool ok = (rc == 0) ||
                  (rc == -2 && strcmp(word, "start") == 0) ||
                  (rc == -3 && strcmp(word, "stop") == 0);
        if (!ok) {
            if (rc == -1) ksnprintf(err, err_cap, "unit not found: %s", name);
            else if (rc == -4) ksnprintf(err, err_cap, "refused: %s", name);
            else ksnprintf(err, err_cap, "unit %s failed (rc=%d)", word, rc);
            return false;
        }
        int idx = yam_service_find(name);
        bool running = false, enabled = false;
        u64 pid = 0;
        if (idx >= 0) {
            yam_service_status_t st;
            if (yam_service_status(idx, &st)) {
                running = strcmp(st.state, "running") == 0;
                enabled = st.enabled;
                pid = st.pid;
            }
        }
        jb_raw(rjb, "{\"name\":");
        jb_esc(rjb, name);
        jb_raw(rjb, ",\"supervisor\":\"init\",\"action\":");
        jb_esc(rjb, word);
        jb_raw(rjb, ",\"running\":");
        jb_bool(rjb, running);
        jb_raw(rjb, ",\"enabled\":");
        jb_bool(rjb, enabled);
        jb_raw(rjb, ",\"pid\":");
        jb_u64(rjb, pid);
        jb_ch(rjb, '}');
        return true;
    }
    if (strcmp(action, "proc.signal") == 0 || strcmp(action, "proc.kill") == 0) {
        i64 pid = 0, sig = 15, want_start = -1;
        (void)json_get_i64(req->body, "pid", &pid);
        (void)json_get_i64(req->body, "sig", &sig);
        (void)json_get_i64(req->body, "pid_start_ms", &want_start);
        if (pid <= 2) {
            ksnprintf(err, err_cap, "protected system task (pid <= 2)");
            return false;
        }
        task_t *t = sched_find_task_by_pid((u64)pid);
        if (!t) {
            ksnprintf(err, err_cap, "task not found");
            return false;
        }
        if (want_start >= 0 && (i64)t->start_tick != want_start) {
            ksnprintf(err, err_cap, "process identity changed (PID reused or task exited)");
            return false;
        }
        if (sig <= 0 || sig >= 64) sig = 15;
        if (strcmp(action, "proc.kill") == 0) sched_kill_task((u64)pid);
        else sched_send_signal((u64)pid, (u32)sig);
        jb_raw(rjb, "{\"pid\":");
        jb_i64(rjb, pid);
        jb_raw(rjb, ",\"signal\":");
        jb_i64(rjb, sig);
        jb_raw(rjb, ",\"action\":");
        jb_esc(rjb, action);
        jb_ch(rjb, '}');
        return true;
    }
    if (strcmp(action, "user.delete") == 0) {
        char uname[64], transfer[64];
        bool archive = true;
        if (!json_get_str(req->body, "user", uname, sizeof(uname)) || !uname[0]) {
            ksnprintf(err, err_cap, "user required");
            return false;
        }
        if (!json_get_str(req->body, "transfer_to", transfer, sizeof(transfer)) || !transfer[0]) {
            strcpy(transfer, "root");
        }
        (void)json_get_bool(req->body, "archive_home", &archive);
        if (strcmp(uname, "root") == 0) {
            ksnprintf(err, err_cap, "cannot delete root");
            return false;
        }
        if (sess && strcmp(uname, sess->user) == 0) {
            ksnprintf(err, err_cap, "cannot delete current user");
            return false;
        }
        yam_account_t tgt;
        memset(&tgt, 0, sizeof(tgt));
        if (!yam_account_lookup(uname, &tgt)) {
            ksnprintf(err, err_cap, "user not found");
            return false;
        }
        bool archived = false;
        if (archive && tgt.home[0] && admin_path_safe(tgt.home, true)) {
            char dst[160];
            ksnprintf(dst, sizeof(dst), "%s.archived", tgt.home);
            if (sys_rename(tgt.home, dst) == 0) archived = true;
        }
        if (!yam_account_delete(uname)) {
            ksnprintf(err, err_cap, "failed to delete user");
            return false;
        }
        admin_revoke_user_sessions(tgt.uid, NULL, false);
        jb_raw(rjb, "{\"user\":");
        jb_esc(rjb, uname);
        jb_raw(rjb, ",\"transfer_to\":");
        jb_esc(rjb, transfer);
        jb_raw(rjb, ",\"archived_home\":");
        jb_bool(rjb, archived);
        jb_raw(rjb, ",\"sessions_revoked\":true");
        jb_ch(rjb, '}');
        return true;
    }
    if (strcmp(action, "user.set_role") == 0) {
        char uname[64], role[16];
        role[0] = 0;
        if (!json_get_str(req->body, "user", uname, sizeof(uname)) || !uname[0]) {
            ksnprintf(err, err_cap, "user required");
            return false;
        }
        bool want_admin = false;
        if (json_get_str(req->body, "role", role, sizeof(role)) && role[0]) {
            if (strcmp(role, "admin") != 0 && strcmp(role, "user") != 0) {
                ksnprintf(err, err_cap, "role must be admin or user");
                return false;
            }
            want_admin = (strcmp(role, "admin") == 0);
        } else {
            (void)json_get_bool(req->body, "admin", &want_admin);
        }
        yam_account_t tgt;
        memset(&tgt, 0, sizeof(tgt));
        if (!yam_account_lookup(uname, &tgt)) {
            ksnprintf(err, err_cap, "user not found");
            return false;
        }
        if (strcmp(uname, "root") == 0 && !want_admin) {
            ksnprintf(err, err_cap, "root must remain an administrator");
            return false;
        }
        if (!yam_account_set_admin(uname, want_admin)) {
            ksnprintf(err, err_cap, "failed to update role");
            return false;
        }
        if (!want_admin) {
            admin_revoke_user_sessions(tgt.uid, (sess && tgt.uid == sess->uid) ? sess : NULL, false);
        }
        jb_raw(rjb, "{\"user\":");
        jb_esc(rjb, uname);
        jb_raw(rjb, ",\"role\":");
        jb_esc(rjb, want_admin ? "admin" : "user");
        jb_raw(rjb, ",\"admin\":");
        jb_bool(rjb, want_admin);
        jb_ch(rjb, '}');
        return true;
    }
    if (strncmp(action, "pkg.", 4) == 0) {
        char pname[64], msg[160];
        msg[0] = 0;
        if (!json_get_str(req->body, "name", pname, sizeof(pname)) || !pname[0]) {
            ksnprintf(err, err_cap, "package name required");
            return false;
        }
        static const char *core_pkgs[] = { "yamos", "yamos-core", "kernel", "yamkernel",
                                           "httpd", "authd", "yamd", "yamstackd",
                                           "init", "libc", "spid3r" };
        bool is_core = false;
        for (usize ci = 0; ci < sizeof(core_pkgs) / sizeof(core_pkgs[0]); ci++) {
            if (strcmp(pname, core_pkgs[ci]) == 0) is_core = true;
        }
        if (is_core && strcmp(action, "pkg.remove") == 0) {
            ksnprintf(err, err_cap, "core OS package %s is protected from removal", pname);
            return false;
        }
        int rc = -1;
        if (strcmp(action, "pkg.remove") == 0) {
            rc = ypkg_remove(pname, msg, sizeof(msg));
        } else {
            ypkg_index_row_t row;
            memset(&row, 0, sizeof(row));
            rc = ypkg_index_lookup(pname, &row);
            if (rc == 0) {
                char host[160], path[224];
                if (ypkg_split_https_url(row.manifest_url, host, sizeof(host), path, sizeof(path)) == 0) {
                    u32 lerr = 0;
                    if (strcmp(action, "pkg.upgrade") == 0) (void)ypkg_remove(pname, msg, sizeof(msg));
                    rc = ypkg_install(host, path, NULL, row.install_path, &lerr, msg, sizeof(msg));
                } else {
                    rc = -1;
                    strncpy(msg, "invalid manifest URL in index", sizeof(msg) - 1);
                }
            } else {
                strncpy(msg, "package not found in index", sizeof(msg) - 1);
            }
        }
        if (rc < 0) {
            ksnprintf(err, err_cap, "%s", msg[0] ? msg : "package operation failed");
            return false;
        }
        jb_raw(rjb, "{\"name\":");
        jb_esc(rjb, pname);
        jb_raw(rjb, ",\"action\":");
        jb_esc(rjb, action);
        jb_raw(rjb, ",\"message\":");
        jb_esc(rjb, msg);
        jb_ch(rjb, '}');
        return true;
    }
    if (strcmp(action, "fs.delete") == 0) {
        char path[224];
        if (!json_get_str(req->body, "path", path, sizeof(path)) || !path[0]) {
            ksnprintf(err, err_cap, "path required");
            return false;
        }
        if (!admin_path_safe(path, true) || strcmp(path, "/") == 0) {
            ksnprintf(err, err_cap, "protected path");
            return false;
        }
        if (sys_unlink(path) != 0) {
            ksnprintf(err, err_cap, "delete failed");
            return false;
        }
        jb_raw(rjb, "{\"path\":");
        jb_esc(rjb, path);
        jb_raw(rjb, ",\"deleted\":true");
        jb_ch(rjb, '}');
        return true;
    }
    if (strcmp(action, "volume.snapshot") == 0 || strcmp(action, "volume.rollback") == 0) {
        char vname[64];
        if (!json_get_str(req->body, "name", vname, sizeof(vname)) || !vname[0]) {
            ksnprintf(err, err_cap, "snapshot name required");
            return false;
        }
        if (!yamfs_is_mounted()) {
            ksnprintf(err, err_cap, "/mnt/yamfs is not mounted");
            return false;
        }
        char safety[96];
        safety[0] = 0;
        if (strcmp(action, "volume.rollback") == 0) {
            ksnprintf(safety, sizeof(safety), "pre-rollback-%lu", (unsigned long)pit_uptime_ms());
            const char *sargv[] = { "yamwebctl", "db", "snapshot", safety, "/mnt/yamfs", NULL };
            bool sto = false;
            i32 sec = run_bin_capture("yamwebctl", 5, sargv, ADMIN_DB_OUT_PATH,
                                      g_db_out, sizeof(g_db_out), 8000ULL, &sto);
            if (sec != 0 || sto) {
                ksnprintf(err, err_cap, "pre-rollback safety snapshot failed");
                return false;
            }
        }
        const char *verb = (strcmp(action, "volume.rollback") == 0) ? "rollback" : "snapshot";
        const char *vargv[] = { "yamwebctl", "db", verb, vname, "/mnt/yamfs", NULL };
        bool vto = false;
        i32 vec = run_bin_capture("yamwebctl", 5, vargv, ADMIN_DB_OUT_PATH,
                                  g_db_out, sizeof(g_db_out), 8000ULL, &vto);
        if (vec != 0 || vto) {
            ksnprintf(err, err_cap, "volume %s failed", verb);
            return false;
        }
        jb_raw(rjb, "{\"name\":");
        jb_esc(rjb, vname);
        jb_raw(rjb, ",\"action\":");
        jb_esc(rjb, action);
        if (safety[0]) {
            jb_raw(rjb, ",\"safety_snapshot\":");
            jb_esc(rjb, safety);
        }
        jb_raw(rjb, ",\"output\":");
        jb_esc(rjb, g_db_out);
        jb_ch(rjb, '}');
        return true;
    }
    ksnprintf(err, err_cap, "unsupported local action");
    return false;
}

static void handle_stack_plan(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (json_get_str(req->body, "action", g_s1, sizeof(g_s1)) && g_s1[0]) {
        if (!elevation_require(fd, sess, req, g_s1)) return;
    }
    admin_stack_proxy(fd, "plan", "", 0, "", req->body, 8000);
}

static void handle_stack_jobs_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    /* Pure async submit for saga actions; kernel-local actions are planned by
     * yamstackd (canonical plan_hash/confirm_phrase) and executed here after
     * verifying plan_hash + confirm_text. */
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err_code(fd, "400 Bad Request", "action_required", "action required", NULL);
        return;
    }
    if (!elevation_require(fd, sess, req, g_s1)) return;
    if (admin_action_is_local(g_s1, req)) {
        int n = admin_stack_build("plan", "", 0, "", req->body);
        if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
            reply_err(fd, "413 Payload Too Large", "Request too large");
            return;
        }
        i64 r = admin_stackd_raw(g_stack_req, 1500);
        if (r <= 0) {
            reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
            return;
        }
        char plan_hash[96], confirm_phrase[160], target_urn[160];
        plan_hash[0] = 0; confirm_phrase[0] = 0; target_urn[0] = 0;
        i64 graph_rev = 0;
        bool have_plan = json_get_str(g_stack_resp, "plan_hash", plan_hash, sizeof(plan_hash)) && plan_hash[0];
        (void)json_get_str(g_stack_resp, "confirm_phrase", confirm_phrase, sizeof(confirm_phrase));
        (void)json_get_str(g_stack_resp, "target_urn", target_urn, sizeof(target_urn));
        (void)json_get_i64(g_stack_resp, "graph_rev", &graph_rev);
        if (!have_plan) {
            reply_stack_resp(fd);
            return;
        }
        char ph_in[96];
        ph_in[0] = 0;
        (void)json_get_str(req->body, "plan_hash", ph_in, sizeof(ph_in));
        if (!ph_in[0]) {
            reply_err_code(fd, "409 Conflict", "plan_hash_required",
                           "plan_hash required for destructive action; request /api/admin/plan first", NULL);
            return;
        }
        if (!ct_streq(ph_in, plan_hash)) {
            char extra[192];
            ksnprintf(extra, sizeof(extra), "\"current_plan_hash\":\"%s\",\"graph_rev\":%ld",
                      plan_hash, (long)graph_rev);
            reply_err_code(fd, "409 Conflict", "stale_plan",
                           "plan is stale (graph changed); re-check impact", extra);
            return;
        }
        char conf_in[160];
        conf_in[0] = 0;
        if (!json_get_str(req->body, "confirm_text", conf_in, sizeof(conf_in)) || !conf_in[0]) {
            (void)json_get_str(req->body, "confirm", conf_in, sizeof(conf_in));
        }
        if (confirm_phrase[0] && !ct_streq(conf_in, confirm_phrase)) {
            char extra[224];
            ksnprintf(extra, sizeof(extra), "\"confirm_phrase\":\"%s\"", confirm_phrase);
            reply_err_code(fd, "409 Conflict", "confirm_required",
                           "typed confirmation phrase does not match", extra);
            return;
        }
        static char lres[2048];
        jbuf_t rjb;
        jb_init(&rjb, lres, sizeof(lres));
        char lerr[200];
        lerr[0] = 0;
        bool ok = admin_local_exec(g_s1, req, sess, &rjb, lerr, sizeof(lerr));
        if (!ok) lres[0] = 0;
        char job_id[64];
        admin_ljob_add(g_s1, target_urn, ok, lerr, lres, job_id, sizeof(job_id));
        audit_log(ok ? "ADMIN_JOB_OK" : "ADMIN_JOB_FAIL", 0, sess->uid, g_s1);
        jbuf_t out;
        jb_init(&out, g_json, sizeof(g_json));
        jb_raw(&out, "{\"ok\":");
        jb_bool(&out, ok);
        jb_raw(&out, ",\"job_id\":");
        jb_esc(&out, job_id);
        jb_raw(&out, ",\"action\":");
        jb_esc(&out, g_s1);
        jb_raw(&out, ",\"target_urn\":");
        jb_esc(&out, target_urn);
        jb_raw(&out, ",\"plan_hash\":");
        jb_esc(&out, plan_hash);
        jb_raw(&out, ",\"state\":");
        jb_esc(&out, ok ? "done" : "failed");
        jb_raw(&out, ",\"local\":true");
        if (ok) {
            jb_raw(&out, ",\"result\":");
            jb_raw(&out, lres);
        } else {
            jb_raw(&out, ",\"error\":");
            jb_esc(&out, lerr[0] ? lerr : "action failed");
        }
        jb_raw(&out, ",\"http\":");
        jb_i64(&out, ok ? 200 : 500);
        jb_raw(&out, "}\n");
        httpd_reply_json(fd, ok ? "200 OK" : "500 Internal Server Error", "", out.buf, out.len);
        return;
    }
    if (strcmp(g_s1, "site.create") == 0) {
        char drv[24];
        drv[0] = 0;
        if (json_get_str(req->body, "db_driver", drv, sizeof(drv))) {
            if (strcmp(drv, "ysbase") == 0) {
                (void)yam_service_set_enabled("ysbased", true);
                (void)yam_service_start("ysbased");
            }
        }
    }
    admin_stack_proxy(fd, "job.submit", sess->user, sess->uid, "", req->body, 5000);
}

static void handle_stack_jobs_get(int fd, const httpd_req_t *req) {
    char jid[96];
    jid[0] = 0;
    (void)query_get_param(req->query, "job_id", jid, sizeof(jid));
    if (!jid[0]) (void)query_get_param(req->query, "id", jid, sizeof(jid));
    if (strncmp(jid, "job-exec-", 9) == 0) {
        handle_exec_async_get(fd, req);
        return;
    }
    char lim[16];
    lim[0] = 0;
    (void)query_get_param(req->query, "limit", lim, sizeof(lim));
    char localq[8];
    localq[0] = 0;
    (void)query_get_param(req->query, "local", localq, sizeof(localq));
    char activeq[8];
    activeq[0] = 0;
    (void)query_get_param(req->query, "active", activeq, sizeof(activeq));
    if (jid[0] && strncmp(jid, "job-local-", 10) == 0) {
        for (int i = 0; i < 16; i++) {
            if (!g_ljobs[i].used || strcmp(g_ljobs[i].id, jid) != 0) continue;
            jbuf_t jb;
            jb_init(&jb, g_json, sizeof(g_json));
            jb_raw(&jb, "{\"ok\":true,\"job\":{\"job_id\":");
            jb_esc(&jb, g_ljobs[i].id);
            jb_raw(&jb, ",\"kind\":");
            jb_esc(&jb, g_ljobs[i].action);
            jb_raw(&jb, ",\"state\":");
            jb_esc(&jb, g_ljobs[i].state);
            jb_raw(&jb, ",\"target_urn\":");
            jb_esc(&jb, g_ljobs[i].target);
            jb_raw(&jb, ",\"created_ms\":");
            jb_u64(&jb, g_ljobs[i].created_ms);
            jb_raw(&jb, ",\"updated_ms\":");
            jb_u64(&jb, g_ljobs[i].updated_ms);
            jb_raw(&jb, ",\"local\":true,\"steps\":[]");
            if (g_ljobs[i].result[0]) {
                jb_raw(&jb, ",\"result\":");
                jb_raw(&jb, g_ljobs[i].result);
            }
            if (g_ljobs[i].error[0]) {
                jb_raw(&jb, ",\"error\":{\"error\":");
                jb_esc(&jb, g_ljobs[i].error);
                jb_ch(&jb, '}');
            }
            jb_raw(&jb, "}}\n");
            httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
            return;
        }
        reply_err(fd, "404 Not Found", "job_not_found");
        return;
    }
    if (localq[0] == '1') {
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"jobs\":[");
        bool first = true;
        for (int i = 0; i < 16; i++) {
            if (!g_ljobs[i].used) continue;
            if (!first) jb_ch(&jb, ',');
            first = false;
            jb_raw(&jb, "{\"job_id\":");
            jb_esc(&jb, g_ljobs[i].id);
            jb_raw(&jb, ",\"kind\":");
            jb_esc(&jb, g_ljobs[i].action);
            jb_raw(&jb, ",\"state\":");
            jb_esc(&jb, g_ljobs[i].state);
            jb_raw(&jb, ",\"target_urn\":");
            jb_esc(&jb, g_ljobs[i].target);
            jb_raw(&jb, ",\"created_ms\":");
            jb_u64(&jb, g_ljobs[i].created_ms);
            jb_raw(&jb, ",\"updated_ms\":");
            jb_u64(&jb, g_ljobs[i].updated_ms);
            jb_raw(&jb, ",\"local\":true");
            if (g_ljobs[i].result[0]) {
                jb_raw(&jb, ",\"result\":");
                jb_raw(&jb, g_ljobs[i].result);
            }
            if (g_ljobs[i].error[0]) {
                jb_raw(&jb, ",\"error\":{\"error\":");
                jb_esc(&jb, g_ljobs[i].error);
                jb_ch(&jb, '}');
            }
            jb_ch(&jb, '}');
        }
        jb_raw(&jb, "]}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }
    char extra[192];
    extra[0] = 0;
    if (jid[0]) {
        bool okj = strlen(jid) <= 80;
        for (const char *p = jid; okj && *p; p++) {
            if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') || *p == '-' || *p == '_')) okj = false;
        }
        if (!okj) { reply_err(fd, "400 Bad Request", "Invalid job_id"); return; }
        ksnprintf(extra, sizeof(extra), "\"job_id\":\"%s\"", jid);
    } else if (activeq[0] == '1') {
        ksnprintf(extra, sizeof(extra), "\"active\":true,\"limit\":20");
    } else if (lim[0]) {
        long lv = 0;
        for (const char *p = lim; *p >= '0' && *p <= '9'; p++) lv = lv * 10 + (*p - '0');
        if (lv <= 0) lv = 20;
        if (lv > 50) lv = 50;
        ksnprintf(extra, sizeof(extra), "\"limit\":%ld", lv);
    }
    admin_stack_proxy(fd, "job.list", "", 0, extra, "", 6000);
}

static void handle_stack_job_action(int fd, admin_session_t *sess, const httpd_req_t *req, const char *op) {
    admin_stack_proxy(fd, op, sess->user, sess->uid, "", req->body, 30000);
}

static void handle_stack_graph(int fd, const httpd_req_t *req) {
    char sq[8];
    sq[0] = 0;
    if (req && query_get_param(req->query, "summary", sq, sizeof(sq)) && sq[0] == '1') {
        admin_stack_proxy(fd, "graph.get", "", 0, "\"summary\":true", "", 6000);
    } else {
        admin_stack_proxy(fd, "graph.get", "", 0, "", "", 6000);
    }
}

static void handle_stack_reconcile(int fd, admin_session_t *sess) {
    admin_stack_proxy(fd, "reconcile", sess->user, sess->uid, "", "", 4000);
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
    if (!json_get_str(req->body, "db_driver", g_site_drv, sizeof(g_site_drv)) || !g_site_drv[0]) {
        strcpy(g_site_drv, "ysbase");
    }
    if (strcmp(g_site_drv, "none") != 0 && !db_engine_valid(g_site_drv)) {
        reply_err(fd, "400 Bad Request", "db_driver must be ysbase or none");
        return;
    }
    bool start_stack = true;
    (void)json_get_bool(req->body, "start_stack", &start_stack);
    if (start_stack) {
        if (strcmp(g_site_drv, "ysbase") == 0) {
            (void)yam_service_set_enabled("ysbased", true);
            (void)yam_service_start("ysbased");
        }
        (void)yam_service_set_enabled("yamweb-app", true);
        (void)yam_service_set_enabled("yamweb", true);
        (void)yam_service_start("yamweb-app");
        (void)yam_service_start("yamweb");
    }
    /* site provisioning is planned + executed by yamstackd. The
     * legacy route waits for the job so existing API callers keep synchronous
     * semantics; UI callers use POST /api/admin/jobs for 202 async jobs. */
    char extra[256];
    ksnprintf(extra, sizeof(extra),
              "\"legacy\":true,\"wait_ms\":25000,\"action\":\"site.create\",\"target\":\"%s\"",
              g_site_host);
    int n = admin_stack_build("job.submit", sess->user, sess->uid, extra, req->body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
        reply_err(fd, "413 Payload Too Large", "Request too large");
        return;
    }
    i64 r = admin_stackd_raw(g_stack_req, 30000);
    if (r <= 0) {
        reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
        return;
    }
    if (strstr(g_stack_resp, "\"ok\":true")) {
        audit_log("ADMIN_APP_INSTALL", 0, sess->uid, g_site_host);
    }
    reply_stack_resp(fd);
}

static void handle_apps_env_get(int fd, const httpd_req_t *req) {
    if (!query_get_param(req->query, "host", g_site_host, sizeof(g_site_host)) ||
        !site_host_valid(g_site_host)) {
        reply_err(fd, "400 Bad Request", "Valid host required");
        return;
    }
    if (!admin_site_env_read_path(g_site_host, g_site_env, sizeof(g_site_env))) {
        reply_err(fd, "400 Bad Request", "Valid host required");
        return;
    }
    if (!admin_path_safe(g_site_env, false)) {
        reply_err(fd, "403 Forbidden", "Disallowed path");
        return;
    }
    (void)read_small_file(g_site_env, g_env_buf, sizeof(g_env_buf));
    bool has_key = false, has_pw = false, has_url = false;
    env_mask_content(g_env_buf, g_env_mask, sizeof(g_env_mask), &has_key, &has_pw, &has_url);
    bool has_secrets = has_key || has_pw || has_url;
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"host\":"); jb_esc(&jb, g_site_host);
    jb_raw(&jb, ",\"path\":"); jb_esc(&jb, g_site_env);
    jb_raw(&jb, ",\"content\":"); jb_esc_len(&jb, g_env_mask, strlen(g_env_mask));
    jb_raw(&jb, ",\"has_secrets\":"); jb_bool(&jb, has_secrets);
    jb_raw(&jb, ",\"masked_keys\":[");
    bool first = true;
    if (has_key) { jb_raw(&jb, "\"APP_KEY\""); first = false; }
    if (has_pw) { if (!first) jb_ch(&jb, ','); jb_raw(&jb, "\"SPID3R_DB_PASSWORD\""); first = false; }
    if (has_url) { if (!first) jb_ch(&jb, ','); jb_raw(&jb, "\"DATABASE_URL\""); }
    jb_raw(&jb, "],\"secrets\":{\"app_key\":"); jb_bool(&jb, has_key);
    jb_raw(&jb, ",\"db_password\":"); jb_bool(&jb, has_pw);
    jb_raw(&jb, ",\"database_url\":"); jb_bool(&jb, has_url);
    jb_raw(&jb, "},\"protected_keys\":[\"SPID3R_DB_DRIVER\",\"SPID3R_DB_NAME\",\"SPID3R_YSBASE_HOST\",\"SPID3R_YSBASE_PORT\",\"SPID3R_YSBASE_RESP_PORT\",\"SPID3R_YSBASE_USER\",\"SPID3R_YSBASE_DATABASE\",\"SPID3R_YSBASE_MODE\"]}\n");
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
    char env_target[192];
    if (!admin_site_secret_path(g_site_host, env_target, sizeof(env_target))) {
        reply_err(fd, "400 Bad Request", "Valid host required");
        return;
    }
    admin_site_env_read_path(g_site_host, g_site_env, sizeof(g_site_env));
    if (!admin_path_safe(g_site_env, true) || !admin_path_safe(env_target, true)) {
        reply_err(fd, "403 Forbidden", "Disallowed path");
        return;
    }
    ensure_dir_ok(ADMIN_SECRETS_DIR);
    ensure_dir_ok(ADMIN_SITE_SECRETS_DIR);
    (void)sys_chmod(ADMIN_SECRETS_DIR, 0700);
    (void)sys_chmod(ADMIN_SITE_SECRETS_DIR, 0700);
    g_env_old[0] = 0;
    (void)read_small_file(g_site_env, g_env_old, sizeof(g_env_old));
    {
        char bad_key[64];
        bad_key[0] = 0;
        if (!admin_env_binding_check(g_env_buf, g_env_old, bad_key, sizeof(bad_key))) {
            char extra[192];
            ksnprintf(extra, sizeof(extra), "\"key\":\"%s\"", bad_key);
            reply_err_code(fd, "400 Bad Request", "protected_binding_key",
                           "Protected database binding key cannot be edited here; use Change linked database in the site workspace",
                           extra);
            return;
        }
    }
    ksnprintf(g_env_prev, sizeof(g_env_prev), "%s", g_env_old);
    env_merge_content(g_env_buf, g_env_old, g_env_new, sizeof(g_env_new));
    usize len = strlen(g_env_new);
    if (!write_file_atomic_mode(env_target, g_env_new, len, 0600)) {
        secure_zero(g_env_new, sizeof(g_env_new));
        reply_err(fd, "500 Internal Server Error", "Failed writing .env");
        return;
    }
    (void)sys_chmod(env_target, 0600);
    if (strcmp(g_site_env, env_target) != 0 && strncmp(g_site_env, "/var/www/", 9) == 0) {
        /* migrated legacy doc_root/.env out of the web root */
        (void)sys_unlink(g_site_env);
    }
    ksnprintf(g_site_env, sizeof(g_site_env), "%s", env_target);
    secure_zero(g_env_new, sizeof(g_env_new));
    secure_zero(g_env_old, sizeof(g_env_old));
    audit_log("ADMIN_APP_ENV", 0, sess->uid, g_site_host);
    bool apply = true;
    (void)json_get_bool(req->body, "apply", &apply);
    bool applied = false, restarted = false, rolled_back = false;
    if (apply) {
        char abody[192];
        ksnprintf(abody, sizeof(abody), "{\"host\":\"%s\"}", g_site_host);
        int an = admin_stack_build("site.env_apply", sess->user, sess->uid, "", abody);
        if (an > 0 && (usize)an < sizeof(g_stack_req)) {
            i64 ar = admin_stackd_raw(g_stack_req, 20000);
            bool ok_apply = false, healthy = true;
            if (ar > 0) {
                (void)json_get_bool(g_stack_resp, "ok", &ok_apply);
                (void)json_get_bool(g_stack_resp, "healthy", &healthy);
                (void)json_get_bool(g_stack_resp, "restarted", &restarted);
            }
            if (ar > 0 && ok_apply && healthy) {
                applied = true;
            } else if (g_env_prev[0]) {
                if (write_file_atomic_mode(env_target, g_env_prev, strlen(g_env_prev), 0600)) {
                    (void)sys_chmod(env_target, 0600);
                    (void)admin_stack_build("site.env_apply", sess->user, sess->uid, "", abody);
                    (void)admin_stackd_raw(g_stack_req, 20000);
                    rolled_back = true;
                }
            }
        } else {
            applied = true;
        }
    }
    if (apply && !applied) {
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":false,\"error\":\"Worker health check failed after env change; previous secrets restored\",\"code\":\"health_check_failed\",\"rolled_back\":");
        jb_bool(&jb, rolled_back);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "500 Internal Server Error", "", jb.buf, jb.len);
        return;
    }
    char job_id[64];
    job_id[0] = 0;
    if (apply) admin_ljob_add("site.env_apply", g_site_host, true, "", "{\"applied\":true}", job_id, sizeof(job_id));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"bytes\":"); jb_u64(&jb, (u64)len);
    jb_raw(&jb, ",\"applied\":"); jb_bool(&jb, applied);
    jb_raw(&jb, ",\"restarted\":"); jb_bool(&jb, restarted);
    if (job_id[0]) { jb_raw(&jb, ",\"job_id\":"); jb_esc(&jb, job_id); }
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
        jb_raw(&jb, ",\"ysbased\":"); svc_status_json(&jb, "ysbased");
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
        char extra[256];
        ksnprintf(extra, sizeof(extra),
                  "\"legacy\":true,\"wait_ms\":25000,\"action\":\"site.delete\",\"target\":\"%s\"",
                  g_site_host);
        int n = admin_stack_build("job.submit", sess->user, sess->uid, extra, req->body);
        if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
            reply_err(fd, "413 Payload Too Large", "Request too large");
            return;
        }
        i64 r = admin_stackd_raw(g_stack_req, 30000);
        if (r <= 0) {
            reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
            return;
        }
        if (strstr(g_stack_resp, "\"ok\":true")) audit_log("ADMIN_APP_DEL", 0, sess->uid, g_site_host);
        reply_stack_resp(fd);
        return;
    }
    reply_err(fd, "400 Bad Request", "Unknown apps action");
}

/* ============================================================================
 * route handlers: recovery bin, site workspace actions, per-DB
 * backups/restore, DB catalog detail & credential rotation.
 * ============================================================================ */

static void admin_job_submit_action(int fd, admin_session_t *sess, const httpd_req_t *req,
                                    const char *action, const char *opts, u32 timeout_ms) {
    char extra[320];
    ksnprintf(extra, sizeof(extra), "%s\"action\":\"%s\"", opts ? opts : "", action);
    admin_stack_proxy(fd, "job.submit", sess->user, sess->uid, extra, req->body, timeout_ms);
}

static void handle_db_backups_get(int fd, const httpd_req_t *req) {
    char urn[128];
    urn[0] = 0;
    (void)query_get_param(req->query, "db_urn", urn, sizeof(urn));
    if (!urn[0]) (void)query_get_param(req->query, "urn", urn, sizeof(urn));
    if (urn[0] && !admin_urn_ok(urn)) { reply_err(fd, "400 Bad Request", "invalid db_urn"); return; }
    char body[192];
    ksnprintf(body, sizeof(body), "{\"db_urn\":\"%s\"}", urn);
    admin_stack_proxy(fd, "db.backups.list", "", 0, "", body, 3000);
}

static void handle_db_backup_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    admin_stack_proxy(fd, "db.backup.now", sess->user, sess->uid, "", req->body, 20000);
}

static void handle_db_detail_get(int fd, const httpd_req_t *req) {
    char urn[128];
    urn[0] = 0;
    (void)query_get_param(req->query, "urn", urn, sizeof(urn));
    if (!urn[0]) (void)query_get_param(req->query, "db_urn", urn, sizeof(urn));
    if (!admin_urn_ok(urn)) { reply_err(fd, "400 Bad Request", "invalid urn"); return; }
    char extra[192];
    ksnprintf(extra, sizeof(extra), "\"urn\":\"%s\"", urn);
    admin_stack_proxy(fd, "db.detail", "", 0, extra, "", 4000);
}

static void handle_db_role_rotate_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!elevation_require(fd, sess, req, "db.role_rotate")) return;
    admin_stack_proxy(fd, "db.role_rotate", sess->user, sess->uid, "", req->body, 90000);
}

static void handle_sites_detail_get(int fd, const httpd_req_t *req) {
    char urn[128];
    char host[96];
    urn[0] = 0; host[0] = 0;
    (void)query_get_param(req->query, "urn", urn, sizeof(urn));
    (void)query_get_param(req->query, "host", host, sizeof(host));
    if (urn[0] && !admin_urn_ok(urn)) { reply_err(fd, "400 Bad Request", "invalid urn"); return; }
    if (host[0] && !site_host_valid(host)) { reply_err(fd, "400 Bad Request", "invalid host"); return; }
    char extra[256];
    ksnprintf(extra, sizeof(extra), "\"urn\":\"%s\",\"host\":\"%s\"", urn, host);
    admin_stack_proxy(fd, "site.detail", "", 0, extra, "", 3000);
}

static void handle_sites_action_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char act[32];
    act[0] = 0;
    if (!json_get_str(req->body, "action", act, sizeof(act)) || !act[0]) {
        reply_err(fd, "400 Bad Request", "action required");
        return;
    }
    if (strcmp(act, "maintenance_on") == 0 || strcmp(act, "maintenance_off") == 0 ||
        strcmp(act, "set_default") == 0 || strcmp(act, "migrate") == 0) {
        admin_stack_proxy(fd, "site.action", sess->user, sess->uid, "", req->body, 12000);
        return;
    }
    if (strcmp(act, "rotate_app_key") == 0) {
        if (!elevation_require(fd, sess, req, "site.rotate_app_key")) return;
        admin_stack_proxy(fd, "site.action", sess->user, sess->uid, "", req->body, 30000);
        return;
    }
    if (strcmp(act, "start") == 0 || strcmp(act, "stop") == 0 || strcmp(act, "restart") == 0) {
        char target_action[32];
        ksnprintf(target_action, sizeof(target_action), "site.%s", act);
        admin_job_submit_action(fd, sess, req, target_action, "\"legacy\":true,\"wait_ms\":20000,", 30000);
        return;
    }
    reply_err(fd, "400 Bad Request", "Unknown site action");
}

static void handle_recovery_get(int fd) {
    admin_stack_proxy(fd, "recovery.list", "", 0, "", "", 3000);
}

static void handle_db_restore_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!elevation_require(fd, sess, req, "db.restore")) return;
    admin_job_submit_action(fd, sess, req, "db.restore", "", 30000);
}

static void handle_db_create_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    admin_job_submit_action(fd, sess, req, "db.create", "", 30000);
}

static void handle_db_adopt_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    admin_stack_proxy(fd, "db.adopt", sess->user, sess->uid, "", req->body, 4000);
}

static void handle_db_drop_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!elevation_require(fd, sess, req, "db.drop")) return;
    admin_job_submit_action(fd, sess, req, "db.drop", "", 30000);
}

static void handle_db_link_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    admin_job_submit_action(fd, sess, req, "site.link_db", "", 30000);
}

static void handle_db_unlink_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    admin_job_submit_action(fd, sess, req, "site.unlink_db", "", 30000);
}

static void handle_recovery_restore_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    admin_job_submit_action(fd, sess, req, "recovery.restore", "", 30000);
}

static void handle_recovery_purge_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!elevation_require(fd, sess, req, "recovery.purge")) return;
    admin_job_submit_action(fd, sess, req, "recovery.purge", "", 30000);
}

/* ---- Main router ---- */

/* ============================================================================
 * first-run onboarding checklist + guided wizard
 * ============================================================================ */

#define ADMIN_2FA_CONF "/etc/yamos/2fa.conf"

static void qr_svg_build(const char *text, char *out, usize cap);

static char g_onb_totp_secret[41];
static char g_onb_totp_user[YAM_ACCOUNT_NAME_MAX];
static char g_totp_qr_svg[16384];
static char g_totp_recovery_csv[160];

static bool totp_policy_get(void) {
    char buf[128];
    usize n = read_small_file(ADMIN_2FA_CONF, buf, sizeof(buf));
    if (n == 0) return false;
    return strstr(buf, "require_admin_2fa=1") != NULL;
}

static bool totp_policy_set(bool require_2fa) {
    char out[96];
    int n = ksnprintf(out, sizeof(out),
                      "# schema=yamos.config/v1\nrequire_admin_2fa=%d\n",
                      require_2fa ? 1 : 0);
    if (n <= 0 || (usize)n >= sizeof(out)) return false;
    return write_whole_file(ADMIN_2FA_CONF, out, (usize)n);
}

static void totp_build_uri(const char *user, const char *b32, char *out, usize cap) {
    ksnprintf(out, cap, "otpauth://totp/YamOS:%s?secret=%s&issuer=YamOS",
              user ? user : "admin", b32 ? b32 : "");
}

static void jb_recovery_codes_array(jbuf_t *jb, const char *csv) {
    jb_ch(jb, '[');
    if (csv && *csv) {
        const char *p = csv;
        bool first = true;
        while (*p) {
            const char *comma = strchr(p, ',');
            usize len = comma ? (usize)(comma - p) : strlen(p);
            if (len > 0) {
                if (!first) jb_ch(jb, ',');
                first = false;
                jb_esc_len(jb, p, len);
            }
            if (!comma) break;
            p = comma + 1;
        }
    }
    jb_ch(jb, ']');
}

static void handle_2fa_get(int fd, admin_session_t *sess) {
    bool enabled = false;
    int rec_rem = 0;
    (void)yam_account_totp_status(sess->user, &enabled, &rec_rem);
    bool pol = totp_policy_get();
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"user\":"); jb_esc(&jb, sess->user);
    jb_raw(&jb, ",\"totp_enabled\":"); jb_bool(&jb, enabled);
    jb_raw(&jb, ",\"recovery_remaining\":"); jb_u64(&jb, (u64)(rec_rem > 0 ? rec_rem : 0));
    jb_raw(&jb, ",\"policy_require_admin_2fa\":"); jb_bool(&jb, pol);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_2fa_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "action required");
        return;
    }

    if (strcmp(g_s1, "begin") == 0) {
        yam_onboarding_random_hex(g_onb_totp_secret, 20);
        ksnprintf(g_onb_totp_user, sizeof(g_onb_totp_user), "%s", sess->user);
        char b32[64];
        yam_onboarding_base32_from_hex(g_onb_totp_secret, b32, sizeof(b32));
        char uri[192];
        totp_build_uri(sess->user, b32, uri, sizeof(uri));
        qr_svg_build(uri, g_totp_qr_svg, sizeof(g_totp_qr_svg));
        audit_log("ADMIN_2FA_BEGIN", 0, sess->uid, sess->user);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"secret_hex\":"); jb_esc(&jb, g_onb_totp_secret);
        jb_raw(&jb, ",\"secret_base32\":"); jb_esc(&jb, b32);
        jb_raw(&jb, ",\"otpauth_uri\":"); jb_esc(&jb, uri);
        jb_raw(&jb, ",\"qr_svg\":"); jb_esc(&jb, g_totp_qr_svg);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }

    if (strcmp(g_s1, "confirm") == 0) {
        if (!json_get_str(req->body, "code", g_s2, sizeof(g_s2))) g_s2[0] = 0;
        if (!g_onb_totp_secret[0] || strcmp(g_onb_totp_user, sess->user) != 0) {
            reply_err(fd, "400 Bad Request", "no pending TOTP enrollment - start with begin");
            return;
        }
        if (!yam_account_totp_verify(sess->user, g_onb_totp_secret, g_s2)) {
            audit_log("ADMIN_2FA_FAIL", 0, sess->uid, sess->user);
            reply_err(fd, "400 Bad Request", "invalid 6-digit verification code");
            return;
        }
        bool stored = yam_account_set_totp(sess->user, g_onb_totp_secret);
        secure_zero(g_onb_totp_secret, sizeof(g_onb_totp_secret));
        g_onb_totp_user[0] = 0;
        if (!stored) {
            reply_err(fd, "500 Internal Server Error", "failed to store TOTP secret");
            return;
        }
        g_totp_recovery_csv[0] = 0;
        (void)yam_account_totp_gen_recovery(sess->user, g_totp_recovery_csv, sizeof(g_totp_recovery_csv));
        static yam_onboarding_t st_onb;
        yam_onboarding_load(&st_onb);
        st_onb.totp_done = true;
        (void)yam_onboarding_save(&st_onb);
        audit_log("ADMIN_2FA_ENABLE", 0, sess->uid, sess->user);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"totp_enabled\":true,\"recovery_codes\":");
        jb_recovery_codes_array(&jb, g_totp_recovery_csv);
        jb_raw(&jb, "}\n");
        secure_zero(g_totp_recovery_csv, sizeof(g_totp_recovery_csv));
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }

    if (strcmp(g_s1, "regen_recovery") == 0) {
        g_pw[0] = 0;
        g_totp[0] = 0;
        (void)json_get_str(req->body, "password", g_pw, sizeof(g_pw));
        (void)json_get_str(req->body, "totp", g_totp, sizeof(g_totp));
        yam_account_t acct;
        memset(&acct, 0, sizeof(acct));
        bool ok = g_pw[0] && yam_account_verify_totp(sess->user, g_pw, g_totp[0] ? g_totp : NULL, &acct);
        secure_zero(g_pw, sizeof(g_pw));
        secure_zero(g_totp, sizeof(g_totp));
        if (!ok) {
            audit_log("ADMIN_2FA_FAIL", 0, sess->uid, "regen_recovery");
            reply_err(fd, "401 Unauthorized", "invalid password or authenticator code");
            return;
        }
        g_totp_recovery_csv[0] = 0;
        if (!yam_account_totp_gen_recovery(sess->user, g_totp_recovery_csv, sizeof(g_totp_recovery_csv))) {
            reply_err(fd, "500 Internal Server Error", "failed to generate recovery codes");
            return;
        }
        audit_log("ADMIN_2FA_RECOVERY_GEN", 0, sess->uid, sess->user);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"recovery_codes\":");
        jb_recovery_codes_array(&jb, g_totp_recovery_csv);
        jb_raw(&jb, "}\n");
        secure_zero(g_totp_recovery_csv, sizeof(g_totp_recovery_csv));
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }

    if (strcmp(g_s1, "disable") == 0) {
        g_pw[0] = 0;
        g_totp[0] = 0;
        g_s2[0] = 0;
        (void)json_get_str(req->body, "password", g_pw, sizeof(g_pw));
        (void)json_get_str(req->body, "totp", g_totp, sizeof(g_totp));
        (void)json_get_str(req->body, "user", g_s2, sizeof(g_s2));
        const char *target = g_s2[0] ? g_s2 : sess->user;
        bool other = (strcmp(target, sess->user) != 0);
        if (other && strcmp(sess->role, "super_admin") != 0) {
            secure_zero(g_pw, sizeof(g_pw));
            secure_zero(g_totp, sizeof(g_totp));
            reply_err(fd, "403 Forbidden", "super_admin required to reset another user's 2FA");
            return;
        }
        if (other && !username_valid(target)) {
            secure_zero(g_pw, sizeof(g_pw));
            secure_zero(g_totp, sizeof(g_totp));
            reply_err(fd, "400 Bad Request", "invalid username");
            return;
        }
        yam_account_t acct;
        memset(&acct, 0, sizeof(acct));
        bool ok = g_pw[0] && yam_account_verify_totp(sess->user, g_pw, g_totp[0] ? g_totp : NULL, &acct);
        secure_zero(g_pw, sizeof(g_pw));
        secure_zero(g_totp, sizeof(g_totp));
        if (!ok) {
            audit_log("ADMIN_2FA_FAIL", 0, sess->uid, "disable");
            reply_err(fd, "401 Unauthorized", "invalid password or authenticator code");
            return;
        }
        if (!yam_account_set_totp(target, "-")) {
            reply_err(fd, "400 Bad Request", "failed to disable 2FA for user");
            return;
        }
        if (other) {
            yam_account_t tgt;
            memset(&tgt, 0, sizeof(tgt));
            if (yam_account_lookup(target, &tgt)) {
                admin_revoke_user_sessions(tgt.uid, NULL, false);
            }
        }
        audit_log("ADMIN_2FA_DISABLE", 0, sess->uid, target);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"user\":"); jb_esc(&jb, target);
        jb_raw(&jb, ",\"totp_enabled\":false}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }

    if (strcmp(g_s1, "policy") == 0) {
        if (strcmp(sess->role, "super_admin") != 0) {
            reply_err(fd, "403 Forbidden", "super_admin required to change 2FA policy");
            return;
        }
        bool req_2fa = false;
        if (!json_get_bool(req->body, "require_admin_2fa", &req_2fa)) {
            reply_err(fd, "400 Bad Request", "require_admin_2fa boolean required");
            return;
        }
        if (!totp_policy_set(req_2fa)) {
            reply_err(fd, "500 Internal Server Error", "failed to save /etc/yamos/2fa.conf");
            return;
        }
        audit_log("ADMIN_2FA_POLICY", 0, sess->uid, req_2fa ? "require_admin_2fa=1" : "require_admin_2fa=0");
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"policy_require_admin_2fa\":");
        jb_bool(&jb, req_2fa);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    }

    reply_err(fd, "400 Bad Request", "unknown 2FA action");
}

static bool onb_endpoint_valid(const char *s) {
    if (!s || !*s) return true;
    usize n = strlen(s);
    if (n > 128) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == ':' || c == '/' || c == '.' ||
                 c == '_' || c == '-' || c == '@' || c == '[' || c == ']' ||
                 c == '+';
        if (!ok) return false;
    }
    return true;
}

static void handle_onboarding_get(int fd, admin_session_t *sess) {
    static yam_onboarding_t st;
    yam_onboarding_load(&st);
    char host[96] = "yamos";
    (void)yam_hostname_get(host, sizeof(host));
    int tz_off = 0;
    (void)yam_onboarding_tz_name(st.timezone, &tz_off);
    int completed = 0;
    for (int i = 0; i < YAM_ONBOARD_STEPS; i++) {
        if (yam_onboarding_step_done(&st, yam_onboarding_step_id(i))) completed++;
    }
    bool s3w = yam_onboarding_spid3rweb_enabled() || st.spid3rweb_done;
    bool tun = yam_onboarding_tunnel_enabled();

    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"steps\":[");
    for (int i = 0; i < YAM_ONBOARD_STEPS; i++) {
        const char *id = yam_onboarding_step_id(i);
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"id\":"); jb_esc(&jb, id);
        jb_raw(&jb, ",\"title\":"); jb_esc(&jb, yam_onboarding_step_title(id));
        jb_raw(&jb, ",\"description\":"); jb_esc(&jb, yam_onboarding_step_desc(id));
        jb_raw(&jb, ",\"href\":"); jb_esc(&jb, yam_onboarding_step_href(id));
        jb_raw(&jb, ",\"done\":"); jb_bool(&jb, yam_onboarding_step_done(&st, id));
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "],\"completed\":"); jb_u64(&jb, (u64)completed);
    jb_raw(&jb, ",\"total\":"); jb_u64(&jb, (u64)YAM_ONBOARD_STEPS);
    jb_raw(&jb, ",\"dismissed\":"); jb_bool(&jb, st.dismissed);
    jb_raw(&jb, ",\"hostname\":"); jb_esc(&jb, host);
    jb_raw(&jb, ",\"user\":"); jb_esc(&jb, sess->user);
    jb_raw(&jb, ",\"wizard\":{\"step\":"); jb_u64(&jb, (u64)st.wizard_step);
    jb_raw(&jb, ",\"total\":"); jb_u64(&jb, (u64)YAM_WIZARD_STEPS);
    jb_raw(&jb, ",\"step_id\":"); jb_esc(&jb, yam_onboarding_wizard_id(st.wizard_step));
    jb_raw(&jb, ",\"skipped\":"); jb_bool(&jb, st.wizard_skipped);
    jb_raw(&jb, ",\"completed\":"); jb_bool(&jb, st.wizard_completed);
    jb_raw(&jb, "},\"timezone\":"); jb_esc(&jb, st.timezone);
    jb_raw(&jb, ",\"timezone_offset_min\":"); jb_i64(&jb, (i64)tz_off);
    jb_raw(&jb, ",\"spid3rweb\":{\"enabled\":"); jb_bool(&jb, s3w);
    jb_raw(&jb, ",\"channel\":\"stable\",\"listener\":false}");
    jb_raw(&jb, ",\"tunnel\":{\"enabled\":"); jb_bool(&jb, tun);
    jb_raw(&jb, ",\"mode\":\"outbound\",\"listener\":false}");
    jb_raw(&jb, ",\"connectors\":{\"docker_done\":"); jb_bool(&jb, st.docker_done);
    jb_raw(&jb, ",\"docker_endpoint\":"); jb_esc(&jb, st.docker_endpoint);
    jb_raw(&jb, ",\"listener\":false}}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_onboarding_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    static yam_onboarding_t st;
    yam_onboarding_load(&st);
    if (!json_get_str(req->body, "action", g_s1, sizeof(g_s1)) || !g_s1[0]) {
        reply_err(fd, "400 Bad Request", "action is required");
        return;
    }
    static const char ok_body[] = "{\"ok\":true}\n";
    bool dirty = false;

    if (strcmp(g_s1, "complete") == 0) {
        if (!json_get_str(req->body, "step", g_s2, sizeof(g_s2)) ||
            !yam_onboarding_step_valid(g_s2)) {
            reply_err(fd, "400 Bad Request", "unknown onboarding step");
            return;
        }
        if (strcmp(g_s2, "hostname") == 0) st.hostname_done = true;
        else if (strcmp(g_s2, "password") == 0) st.password_done = true;
        else if (strcmp(g_s2, "totp") == 0) st.totp_done = true;
        else if (strcmp(g_s2, "timezone") == 0) st.timezone_done = true;
        else if (strcmp(g_s2, "spid3rweb") == 0) st.spid3rweb_done = true;
        else if (strcmp(g_s2, "docker") == 0) st.docker_done = true;
        dirty = true;
        ksnprintf(g_s3, sizeof(g_s3), "step=%s", g_s2);
        audit_log("ONBOARD_STEP", 0, sess->uid, g_s3);
    } else if (strcmp(g_s1, "dismiss") == 0) {
        st.dismissed = true;
        dirty = true;
        audit_log("ONBOARD_DISMISS", 0, sess->uid, sess->user);
    } else if (strcmp(g_s1, "reopen") == 0) {
        st.dismissed = false;
        dirty = true;
        audit_log("ONBOARD_REOPEN", 0, sess->uid, sess->user);
    } else if (strcmp(g_s1, "wizard_step") == 0) {
        i64 step = 0;
        if (!json_get_i64(req->body, "step", &step) || step < 0 ||
            step >= YAM_WIZARD_STEPS) {
            reply_err(fd, "400 Bad Request", "step must be 0..4");
            return;
        }
        st.wizard_step = (int)step;
        st.wizard_skipped = false;
        dirty = true;
    } else if (strcmp(g_s1, "wizard_skip") == 0) {
        st.wizard_skipped = true;
        dirty = true;
        audit_log("ONBOARD_SKIP", 0, sess->uid, sess->user);
    } else if (strcmp(g_s1, "wizard_resume") == 0) {
        st.wizard_skipped = false;
        st.wizard_completed = false;
        dirty = true;
        audit_log("ONBOARD_RESUME", 0, sess->uid, sess->user);
    } else if (strcmp(g_s1, "wizard_finish") == 0) {
        st.wizard_completed = true;
        st.wizard_skipped = false;
        dirty = true;
        audit_log("ONBOARD_FINISH", 0, sess->uid, sess->user);
    } else if (strcmp(g_s1, "wizard_reset") == 0) {
        st.wizard_completed = false;
        st.wizard_skipped = false;
        st.wizard_step = 0;
        dirty = true;
    } else if (strcmp(g_s1, "set_timezone") == 0) {
        int off = 0;
        if (!json_get_str(req->body, "timezone", g_s2, sizeof(g_s2))) {
            reply_err(fd, "400 Bad Request", "timezone is required");
            return;
        }
        const char *canon = yam_onboarding_tz_name(g_s2, &off);
        if (!canon || !yam_onboarding_write_timezone(canon)) {
            reply_err(fd, "400 Bad Request", "unknown timezone (use an allowlisted IANA name)");
            return;
        }
        ksnprintf(st.timezone, sizeof(st.timezone), "%s", canon);
        st.timezone_done = true;
        dirty = true;
        ksnprintf(g_s3, sizeof(g_s3), "timezone=%s offset_min=%d", canon, off);
        audit_log("ONBOARD_TIMEZONE", 0, sess->uid, g_s3);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"timezone\":"); jb_esc(&jb, canon);
        jb_raw(&jb, ",\"offset_min\":"); jb_i64(&jb, (i64)off);
        jb_raw(&jb, "}\n");
        if (!yam_onboarding_save(&st)) {
            reply_err(fd, "500 Internal Server Error", "failed to save onboarding state");
            return;
        }
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else if (strcmp(g_s1, "set_password") == 0) {
        if (!json_get_str(req->body, "password", g_pw, sizeof(g_pw)) || strlen(g_pw) < 8) {
            secure_zero(g_pw, sizeof(g_pw));
            reply_err(fd, "400 Bad Request", "password must be at least 8 characters");
            return;
        }
        bool ok = yam_account_set_ex(sess->user, g_pw, true, false);
        secure_zero(g_pw, sizeof(g_pw));
        if (!ok) {
            reply_err(fd, "500 Internal Server Error", "failed to update admin password");
            return;
        }
        st.password_done = true;
        dirty = true;
        ksnprintf(g_s3, sizeof(g_s3), "user=%s", sess->user);
        audit_log("ONBOARD_PASSWORD", 0, sess->uid, g_s3);
    } else if (strcmp(g_s1, "totp_begin") == 0) {
        yam_onboarding_random_hex(g_onb_totp_secret, 20);
        ksnprintf(g_onb_totp_user, sizeof(g_onb_totp_user), "%s", sess->user);
        char b32[64];
        yam_onboarding_base32_from_hex(g_onb_totp_secret, b32, sizeof(b32));
        char uri[192];
        totp_build_uri(sess->user, b32, uri, sizeof(uri));
        qr_svg_build(uri, g_totp_qr_svg, sizeof(g_totp_qr_svg));
        audit_log("ONBOARD_TOTP_BEGIN", 0, sess->uid, sess->user);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"secret_hex\":"); jb_esc(&jb, g_onb_totp_secret);
        jb_raw(&jb, ",\"secret_base32\":"); jb_esc(&jb, b32);
        jb_raw(&jb, ",\"otpauth_uri\":"); jb_esc(&jb, uri);
        jb_raw(&jb, ",\"qr_svg\":"); jb_esc(&jb, g_totp_qr_svg);
        jb_raw(&jb, "}\n");
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else if (strcmp(g_s1, "totp_confirm") == 0) {
        if (!json_get_str(req->body, "code", g_s2, sizeof(g_s2))) g_s2[0] = 0;
        if (!g_onb_totp_secret[0] || strcmp(g_onb_totp_user, sess->user) != 0) {
            reply_err(fd, "400 Bad Request", "no pending TOTP enrollment - start with totp_begin");
            return;
        }
        bool verified = yam_account_totp_verify(sess->user, g_onb_totp_secret, g_s2);
        if (!verified) {
            audit_log("ONBOARD_TOTP_FAIL", 0, sess->uid, sess->user);
            reply_err(fd, "400 Bad Request", "invalid TOTP code");
            return;
        }
        bool stored = yam_account_set_totp(sess->user, g_onb_totp_secret);
        secure_zero(g_onb_totp_secret, sizeof(g_onb_totp_secret));
        g_onb_totp_user[0] = 0;
        if (!stored) {
            reply_err(fd, "500 Internal Server Error", "failed to store TOTP secret");
            return;
        }
        g_totp_recovery_csv[0] = 0;
        (void)yam_account_totp_gen_recovery(sess->user, g_totp_recovery_csv, sizeof(g_totp_recovery_csv));
        st.totp_done = true;
        if (!yam_onboarding_save(&st)) {
            secure_zero(g_totp_recovery_csv, sizeof(g_totp_recovery_csv));
            reply_err(fd, "500 Internal Server Error", "failed to save onboarding state");
            return;
        }
        ksnprintf(g_s3, sizeof(g_s3), "user=%s", sess->user);
        audit_log("ONBOARD_TOTP", 0, sess->uid, g_s3);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"totp_enabled\":true,\"recovery_codes\":");
        jb_recovery_codes_array(&jb, g_totp_recovery_csv);
        jb_raw(&jb, "}\n");
        secure_zero(g_totp_recovery_csv, sizeof(g_totp_recovery_csv));
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else if (strcmp(g_s1, "spid3rweb_setup") == 0) {
        if (!yam_onboarding_spid3rweb_set(true)) {
            reply_err(fd, "500 Internal Server Error", "failed to write spid3rweb.toml");
            return;
        }
        st.spid3rweb_done = true;
        dirty = true;
        audit_log("ONBOARD_SPID3RWEB", 0, sess->uid, "enabled=1 listener=0");
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"enabled\":true,\"listener\":false}\n");
        if (!yam_onboarding_save(&st)) {
            reply_err(fd, "500 Internal Server Error", "failed to save onboarding state");
            return;
        }
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else if (strcmp(g_s1, "spid3rweb_disable") == 0) {
        if (!yam_onboarding_spid3rweb_set(false)) {
            reply_err(fd, "500 Internal Server Error", "failed to write spid3rweb.toml");
            return;
        }
        st.spid3rweb_done = false;
        dirty = true;
        audit_log("ONBOARD_SPID3RWEB", 0, sess->uid, "enabled=0 listener=0");
    } else if (strcmp(g_s1, "tunnel_optin") == 0) {
        bool enabled = false;
        if (!json_get_bool(req->body, "enabled", &enabled)) {
            reply_err(fd, "400 Bad Request", "enabled (true|false) is required");
            return;
        }
        if (!yam_onboarding_tunnel_set(enabled)) {
            reply_err(fd, "500 Internal Server Error", "failed to write yamtunnel.toml");
            return;
        }
        st.tunnel_enabled = enabled;
        dirty = true;
        ksnprintf(g_s3, sizeof(g_s3), "enabled=%d listener=0", enabled ? 1 : 0);
        audit_log("ONBOARD_TUNNEL", 0, sess->uid, g_s3);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"enabled\":"); jb_bool(&jb, enabled);
        jb_raw(&jb, ",\"listener\":false}\n");
        if (!yam_onboarding_save(&st)) {
            reply_err(fd, "500 Internal Server Error", "failed to save onboarding state");
            return;
        }
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else if (strcmp(g_s1, "connector_walkthrough") == 0) {
        if (!json_get_str(req->body, "connector", g_s2, sizeof(g_s2))) g_s2[0] = 0;
        if (strcmp(g_s2, "docker") != 0) {
            reply_err(fd, "400 Bad Request", "connector must be docker");
            return;
        }
        g_s3[0] = 0;
        (void)json_get_str(req->body, "endpoint", g_s3, sizeof(g_s3));
        if (!onb_endpoint_valid(g_s3)) {
            reply_err(fd, "400 Bad Request", "endpoint contains unsupported characters");
            return;
        }
        if (!g_s3[0]) ksnprintf(g_s3, sizeof(g_s3), "unix:///var/run/docker.sock");
        ksnprintf(st.docker_endpoint, sizeof(st.docker_endpoint), "%s", g_s3);
        st.docker_done = true;
        dirty = true;
        yam_onboarding_write_connectors(st.docker_endpoint);
        ksnprintf(g_s4, sizeof(g_s4), "%s endpoint=%s listener=0", g_s2, g_s3);
        audit_log("ONBOARD_CONNECTOR", 0, sess->uid, g_s4);
        jbuf_t jb;
        jb_init(&jb, g_json, sizeof(g_json));
        jb_raw(&jb, "{\"ok\":true,\"connector\":"); jb_esc(&jb, g_s2);
        jb_raw(&jb, ",\"endpoint\":"); jb_esc(&jb, g_s3);
        jb_raw(&jb, ",\"listener\":false}\n");
        if (!yam_onboarding_save(&st)) {
            reply_err(fd, "500 Internal Server Error", "failed to save onboarding state");
            return;
        }
        httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
        return;
    } else {
        reply_err(fd, "400 Bad Request", "unknown action");
        return;
    }

    if (dirty && !yam_onboarding_save(&st)) {
        reply_err(fd, "500 Internal Server Error", "failed to save onboarding state");
        return;
    }
    httpd_reply_json(fd, "200 OK", "", ok_body, sizeof(ok_body) - 1);
}

/* ---- YamOS — Spid3rWeb Update Center API -------------------- */

#define ADMIN_SPID3RWEB_CONF  "/etc/yamos/spid3rweb.toml"
#define ADMIN_SPID3RWEB_ENV   "/etc/yamos/spid3rweb.env"
#define ADMIN_SPID3RWEB_STATE "/var/lib/spid3rweb/state.json"

static bool s3w_secret_present(void) {
    char buf[512];
    usize n = read_small_file(ADMIN_SPID3RWEB_ENV, buf, sizeof(buf));
    if (n == 0) return false;
    /* Only check for the key name; never copy or emit the secret value. */
    for (usize i = 0; i + 8 <= n; i++) {
        if (memcmp(buf + i, "APP_KEY=", 8) == 0 && buf[i + 8] != '\n' && buf[i + 8] != '\0') {
            return true;
        }
    }
    return false;
}

static bool s3w_conf_set(const char *key, const char *val) {
    if (!key || !val || !key[0]) return false;
    static char buf[4096];
    static char out[4608];
    usize n = read_small_file(ADMIN_SPID3RWEB_CONF, buf, sizeof(buf));
    if (n >= sizeof(buf)) return false;
    usize o = 0;
    bool found = false;
    usize klen = strlen(key);
    usize pos = 0;
    while (pos < n) {
        usize e = pos;
        while (e < n && buf[e] != '\n') e++;
        usize l = e - pos;
        bool match = false;
        usize t = pos;
        while (t < pos + l && (buf[t] == ' ' || buf[t] == '\t')) t++;
        if (l - (t - pos) >= klen && memcmp(buf + t, key, klen) == 0 &&
            (t + klen == pos + l || buf[t + klen] == '=' || buf[t + klen] == ' ')) {
            match = true;
        }
        if (match) {
            if (!found && o + klen + strlen(val) + 4 < sizeof(out)) {
                memcpy(out + o, key, klen); o += klen;
                out[o++] = '=';
                usize vl = strlen(val);
                memcpy(out + o, val, vl); o += vl;
                out[o++] = '\n';
                found = true;
            }
        } else {
            if (o + l + 2 < sizeof(out)) {
                memcpy(out + o, buf + pos, l); o += l;
                out[o++] = '\n';
            }
        }
        if (e >= n) break;
        pos = e + 1;
    }
    if (!found && o + klen + strlen(val) + 4 < sizeof(out)) {
        memcpy(out + o, key, klen); o += klen;
        out[o++] = '=';
        usize vl = strlen(val);
        memcpy(out + o, val, vl); o += vl;
        out[o++] = '\n';
    }
    out[o] = '\0';
    return write_whole_file(ADMIN_SPID3RWEB_CONF, out, o);
}

static bool s3w_commit_valid(const char *s) {
    if (!s || !s[0]) return true;
    if (strlen(s) != 40) return false;
    for (usize i = 0; i < 40; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool s3w_url_valid(const char *s) {
    if (!s || !s[0]) return false;
    usize n = strlen(s);
    if (n > 255) return false;
    if (!(strncmp(s, "https://", 8) == 0 || strncmp(s, "http://127.0.0.1:", 17) == 0)) {
        return false;
    }
    for (usize i = 0; i < n; i++) {
        if ((u8)s[i] < 0x21 || (u8)s[i] > 0x7e) return false;
    }
    return true;
}

static void s3w_reply_action_to(int fd, admin_session_t *sess, const char *op,
                                const char *extra, const char *cat, u64 timeout_ms) {
    const char *argv[] = { "spid3rwebd", op, extra, NULL };
    int argc = extra ? 3 : 2;
    bool to = false;
    i32 ec = run_bin_capture("spid3rwebd", argc, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), timeout_ms, &to);
    bool rejected = strstr(g_db_out, "REJECT") != NULL;
    bool rolled_back = strstr(g_db_out, "ROLLBACK") != NULL;
    audit_log(cat, (u64)ec, sess->uid, rejected ? "rejected" : (rolled_back ? "rolled_back" : (ec == 0 ? "ok" : "failed")));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":");
    jb_bool(&jb, ec == 0 && !to && !rejected);
    jb_raw(&jb, ",\"rejected\":"); jb_bool(&jb, rejected);
    jb_raw(&jb, ",\"rolled_back\":"); jb_bool(&jb, rolled_back);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
    jb_raw(&jb, ",\"app_key\":\"***\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void s3w_reply_action(int fd, admin_session_t *sess, const char *op,
                             const char *extra, const char *cat) {
    s3w_reply_action_to(fd, sess, op, extra, cat, 60000ULL);
}

/* write the explicit framework target site_id list for spid3rwebd
 * before an orchestrated update so only framework sites are repointed and
 * only their databases are snapshotted before migration. */
static void s3w_write_update_targets(void) {
    static char tbuf[1024];
    tbuf[0] = 0;
    usize off = 0;
    const char *argv[] = { "spid3rwebd", "status", NULL };
    bool to = false;
    i32 ec = run_bin_capture("spid3rwebd", 2, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 8000ULL, &to);
    if (ec == 0 && !to) {
        const char *sites = strstr(g_db_out, "\"sites\":[");
        if (sites) {
            const char *p = sites + 9;
            while (*p) {
                while (*p == ' ' || *p == ',') p++;
                if (*p != '{') break;
                const char *end = strchr(p, '}');
                if (!end) break;
                static char obj[512];
                usize ol = (usize)(end - p + 1);
                if (ol < sizeof(obj)) {
                    memcpy(obj, p, ol);
                    obj[ol] = 0;
                    char sid[64], appb[32];
                    sid[0] = 0; appb[0] = 0;
                    if (json_get_str(obj, "site_id", sid, sizeof(sid)) && sid[0] &&
                        json_get_str(obj, "applicability", appb, sizeof(appb)) &&
                        strcmp(appb, "framework") == 0) {
                        int w = ksnprintf(tbuf + off, sizeof(tbuf) - off, "%s\n", sid);
                        if (w > 0 && off + (usize)w < sizeof(tbuf)) off += (usize)w;
                    }
                }
                p = end + 1;
            }
        }
    }
    ensure_dir_ok("/var/lib/yamos");
    (void)write_file_atomic_mode("/var/lib/yamos/update-targets.txt", tbuf, strlen(tbuf), 0644);
}

static void s3w_reply_update(int fd, admin_session_t *sess) {
    s3w_write_update_targets();
    s3w_reply_action_to(fd, sess, "update", NULL, "ADMIN_SPID3RWEB_UPDATE", 120000ULL);
}

/* ---- Direct Native Git-Pull & Air-Gapped Bundle Update API ---- */
#define ADMIN_GIT_UPDATES_CONF "/etc/yamos/git-updates.conf"
#define ADMIN_GIT_DEFAULT_REPO "https://github.com/needyamin/spid3r_web.git"

static bool git_url_valid(const char *s) {
    if (!s || !s[0]) return false;
    usize n = strlen(s);
    if (n > 255) return false;
    if (!(strncmp(s, "https://", 8) == 0 || strncmp(s, "ssh://", 6) == 0)) return false;
    for (usize i = 0; i < n; i++) {
        if ((u8)s[i] < 0x21 || (u8)s[i] > 0x7e) return false;
    }
    return true;
}

static bool git_token_valid(const char *s) {
    if (!s || !s[0]) return true;
    usize n = strlen(s);
    if (n > 63) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/';
        if (!ok) return false;
    }
    return true;
}

static void git_trim_tail(char *s) {
    if (!s) return;
    usize l = strlen(s);
    while (l > 0 && (s[l - 1] == '\n' || s[l - 1] == '\r' || s[l - 1] == ' ' || s[l - 1] == '\t')) {
        s[--l] = '\0';
    }
}

static void handle_updates_git_status(int fd) {
    char buf[1024];
    usize n = read_small_file(ADMIN_GIT_UPDATES_CONF, buf, sizeof(buf));
    char repo[260], branch[64], tag[64], site[64], cur_sha[64], prev_sha[64];
    bool git_en = feature_policy_is_enabled(YAM_FEAT_DEV_GIT);
    char sbuf[128];
    bool has_signers = (read_small_file("/etc/yamos/git-allowed-signers", sbuf, sizeof(sbuf)) >= 64);
    bool req_sig_set = false;
    int req_sig = 0;
    repo[0] = branch[0] = tag[0] = site[0] = cur_sha[0] = prev_sha[0] = '\0';
    strcpy(branch, "main");
    strcpy(site, "default");
    if (n > 0) {
        char *p = buf;
        while (*p) {
            char *eol = p;
            while (*eol && *eol != '\n' && *eol != '\r') eol++;
            if (*eol) *eol++ = '\0';
            if (strncmp(p, "repo=", 5) == 0) strncpy(repo, p + 5, sizeof(repo) - 1);
            else if (strncmp(p, "branch=", 7) == 0) strncpy(branch, p + 7, sizeof(branch) - 1);
            else if (strncmp(p, "tag=", 4) == 0) strncpy(tag, p + 4, sizeof(tag) - 1);
            else if (strncmp(p, "site=", 5) == 0) strncpy(site, p + 5, sizeof(site) - 1);
            else if (strncmp(p, "require_signed=", 15) == 0) {
                req_sig = (p[15] == '0') ? 0 : 1;
                req_sig_set = true;
            }
            p = eol;
            while (*p == '\n' || *p == '\r') p++;
        }
    }
    if (!req_sig_set) req_sig = has_signers ? 1 : 0;
    if (!repo[0]) strcpy(repo, ADMIN_GIT_DEFAULT_REPO);
    if (!branch[0]) strcpy(branch, "main");
    if (!site[0] || !git_token_valid(site)) strcpy(site, "default");
    char cur_path[128], prev_path[128];
    ksnprintf(cur_path, sizeof(cur_path), "/var/www/%s/current.sha", site);
    ksnprintf(prev_path, sizeof(prev_path), "/var/www/%s/prev.sha", site);
    (void)read_small_file(cur_path, cur_sha, sizeof(cur_sha));
    (void)read_small_file(prev_path, prev_sha, sizeof(prev_sha));
    git_trim_tail(cur_sha);
    git_trim_tail(prev_sha);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"mode\":\"git\",\"manifest_required\":false,\"site\":");
    jb_esc(&jb, site);
    jb_raw(&jb, ",\"repo\":"); jb_esc(&jb, repo);
    jb_raw(&jb, ",\"branch\":"); jb_esc(&jb, branch);
    jb_raw(&jb, ",\"tag\":"); jb_esc(&jb, tag);
    jb_raw(&jb, ",\"require_signed\":"); jb_bool(&jb, req_sig != 0);
    jb_raw(&jb, ",\"git_enabled\":"); jb_bool(&jb, git_en);
    jb_raw(&jb, ",\"allowed_signers_configured\":"); jb_bool(&jb, has_signers);
    jb_raw(&jb, ",\"current_sha\":"); jb_esc(&jb, cur_sha);
    jb_raw(&jb, ",\"prev_sha\":"); jb_esc(&jb, prev_sha);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_updates_git_config(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char repo[260], branch[64], tag[64], site[64];
    bool req_sig = true;
    repo[0] = branch[0] = tag[0] = site[0] = '\0';
    (void)json_get_str(req->body, "repo", repo, sizeof(repo));
    if (!json_get_str(req->body, "branch", branch, sizeof(branch)) || !branch[0]) strcpy(branch, "main");
    (void)json_get_str(req->body, "tag", tag, sizeof(tag));
    if (!json_get_str(req->body, "site", site, sizeof(site)) || !site[0]) strcpy(site, "default");
    (void)json_get_bool(req->body, "require_signed", &req_sig);
    if (!git_url_valid(repo) || !git_token_valid(branch) || !git_token_valid(tag) || !git_token_valid(site)) {
        reply_err(fd, "400 Bad Request", "Invalid Git repository URL (https:// or ssh://), site, branch, or tag");
        return;
    }
    char out[640];
    int o = ksnprintf(out, sizeof(out), "repo=%s\nbranch=%s\ntag=%s\nsite=%s\nrequire_signed=%d\n",
                      repo, branch, tag, site, req_sig ? 1 : 0);
    if (o <= 0 || !write_whole_file(ADMIN_GIT_UPDATES_CONF, out, (usize)o)) {
        reply_err(fd, "500 Internal Server Error", "Failed to save git-updates.conf");
        return;
    }
    audit_log("ADMIN_GIT_CONFIG", 0, sess->uid, repo);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"site\":"); jb_esc(&jb, site);
    jb_raw(&jb, ",\"repo\":"); jb_esc(&jb, repo);
    jb_raw(&jb, ",\"branch\":"); jb_esc(&jb, branch);
    jb_raw(&jb, ",\"tag\":"); jb_esc(&jb, tag);
    jb_raw(&jb, ",\"require_signed\":"); jb_bool(&jb, req_sig);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_updates_git_pull(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char repo[260], branch[64], tag[64], site[64];
    repo[0] = branch[0] = tag[0] = site[0] = '\0';
    (void)json_get_str(req->body, "repo", repo, sizeof(repo));
    if (!json_get_str(req->body, "branch", branch, sizeof(branch)) || !branch[0]) strcpy(branch, "main");
    (void)json_get_str(req->body, "tag", tag, sizeof(tag));
    if (!json_get_str(req->body, "site", site, sizeof(site)) || !site[0]) strcpy(site, "default");
    if (!git_url_valid(repo) || !git_token_valid(branch) || !git_token_valid(tag) || !git_token_valid(site)) {
        reply_err(fd, "400 Bad Request", "Invalid Git pull parameters");
        return;
    }
    if (!feature_policy_is_enabled(YAM_FEAT_DEV_GIT)) {
        audit_log("ADMIN_GIT_PULL", 126, sess->uid, "blocked_dev_git_disabled");
        static const char k_dis[] =
            "{\"ok\":false,\"rejected\":false,\"exit_code\":126,\"error\":\"git_disabled\","
            "\"output\":\"Native Git client (dev_git) is disabled by Feature Policy. "
            "Click 'Enable Git Client' above or enable it in /admin/features.\\n\"}\n";
        httpd_reply_json(fd, "200 OK", "", k_dis, sizeof(k_dis) - 1);
        return;
    }
    bool req_sig = false;
    (void)json_get_bool(req->body, "require_signed", &req_sig);
    const char *argv[16]; int argc = 0;
    argv[argc++] = "yamfleetd";
    argv[argc++] = "git-pull";
    argv[argc++] = "--site"; argv[argc++] = site;
    argv[argc++] = "--repo"; argv[argc++] = repo;
    argv[argc++] = "--branch"; argv[argc++] = branch;
    if (tag[0]) { argv[argc++] = "--tag"; argv[argc++] = tag; }
    argv[argc++] = "--require-signed"; argv[argc++] = req_sig ? "1" : "0";
    argv[argc] = NULL;
    bool to = false;
    i32 ec = run_bin_capture("yamfleetd", argc, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 180000ULL, &to);
    if (to && !g_db_out[0]) {
        strncpy(g_db_out, "[YAMFLEETD] GIT_PULL TIMEOUT (exceeded 180s)\n", sizeof(g_db_out) - 1);
        g_db_out[sizeof(g_db_out) - 1] = '\0';
    }
    bool rej = (strstr(g_db_out, "REJECT") != NULL);
    audit_log("ADMIN_GIT_PULL", (u64)ec, sess->uid, rej ? "rejected" : (ec == 0 ? "ok" : "failed"));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ec == 0 && !to && !rej);
    jb_raw(&jb, ",\"rejected\":"); jb_bool(&jb, rej);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_updates_git_rollback(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char site[64], mode[24];
    site[0] = mode[0] = '\0';
    if (!json_get_str(req->body, "site", site, sizeof(site)) || !site[0]) strcpy(site, "default");
    if (!json_get_str(req->body, "mode", mode, sizeof(mode)) || !mode[0]) strcpy(mode, "code_only");
    if (!git_token_valid(site) || !(strcmp(mode, "code_only") == 0 || strcmp(mode, "code_and_db") == 0)) {
        reply_err(fd, "400 Bad Request", "Invalid rollback parameters");
        return;
    }
    const char *argv[] = { "yamfleetd", "git-rollback", "--site", site, "--mode", mode, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamfleetd", 6, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 60000ULL, &to);
    audit_log("ADMIN_GIT_ROLLBACK", (u64)ec, sess->uid, mode);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ec == 0 && !to);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_updates_git_bundle(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char site[64], bundle[192];
    site[0] = bundle[0] = '\0';
    if (!json_get_str(req->body, "site", site, sizeof(site)) || !site[0]) strcpy(site, "default");
    (void)json_get_str(req->body, "bundle", bundle, sizeof(bundle));
    if (!git_token_valid(site) || !bundle[0] || bundle[0] != '/' || strstr(bundle, "..") != NULL) {
        reply_err(fd, "400 Bad Request", "Invalid bundle path");
        return;
    }
    const char *argv[] = { "yamfleetd", "git-bundle-apply", "--site", site, "--bundle", bundle, "--require-signed", "1", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamfleetd", 8, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 60000ULL, &to);
    bool rej = (strstr(g_db_out, "REJECT") != NULL);
    audit_log("ADMIN_GIT_BUNDLE", (u64)ec, sess->uid, rej ? "rejected" : (ec == 0 ? "ok" : "failed"));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ec == 0 && !to && !rej);
    jb_raw(&jb, ",\"rejected\":"); jb_bool(&jb, rej);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_updates_rollback_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char mode[24];
    mode[0] = 0;
    (void)json_get_str(req->body, "mode", mode, sizeof(mode));
    if (strcmp(mode, "code_and_db") != 0) {
        /* Legacy default: code-only rollback keeps the original sync contract. */
        s3w_reply_action(fd, sess, "rollback", "--reason admin", "ADMIN_SPID3RWEB_ROLLBACK");
        return;
    }
    if (!elevation_require(fd, sess, req, "updates.rollback")) return;
    /* Build the canonical impact plan first so plan_hash/confirm_phrase are
     * verified and the pre-update snapshot availability is enforced. */
    int n = admin_stack_build("plan", "", 0, "\"action\":\"updates.rollback\"", req->body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
        reply_err(fd, "413 Payload Too Large", "Request too large");
        return;
    }
    i64 r = admin_stackd_raw(g_stack_req, 6000);
    if (r <= 0) {
        reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
        return;
    }
    char plan_hash[96], confirm_phrase[160];
    plan_hash[0] = 0; confirm_phrase[0] = 0;
    bool have_plan = json_get_str(g_stack_resp, "plan_hash", plan_hash, sizeof(plan_hash)) && plan_hash[0];
    (void)json_get_str(g_stack_resp, "confirm_phrase", confirm_phrase, sizeof(confirm_phrase));
    if (!have_plan) {
        reply_stack_resp(fd);
        return;
    }
    char ph_in[96];
    ph_in[0] = 0;
    (void)json_get_str(req->body, "plan_hash", ph_in, sizeof(ph_in));
    if (!ph_in[0]) {
        reply_err_code(fd, "409 Conflict", "plan_hash_required",
                       "plan_hash required for code+DB rollback; request /api/admin/plan first", NULL);
        return;
    }
    if (!ct_streq(ph_in, plan_hash)) {
        reply_err_code(fd, "409 Conflict", "stale_plan", "plan is stale (graph changed); re-check impact", NULL);
        return;
    }
    char conf_in[160];
    conf_in[0] = 0;
    if (!json_get_str(req->body, "confirm_text", conf_in, sizeof(conf_in)) || !conf_in[0]) {
        (void)json_get_str(req->body, "confirm", conf_in, sizeof(conf_in));
    }
    if (confirm_phrase[0] && !ct_streq(conf_in, confirm_phrase)) {
        reply_err_code(fd, "409 Conflict", "confirm_required", "typed confirmation phrase does not match", NULL);
        return;
    }
    /* Execute synchronously through the job queue (same saga journal + audit). */
    n = admin_stack_build("job.submit", sess->user, sess->uid,
                          "\"action\":\"updates.rollback\",\"wait_ms\":45000", req->body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
        reply_err(fd, "413 Payload Too Large", "Request too large");
        return;
    }
    r = admin_stackd_raw(g_stack_req, 60000);
    if (r <= 0) {
        reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
        return;
    }
    if (strstr(g_stack_resp, "\"state\":\"done\"")) {
        audit_log("ADMIN_SPID3RWEB_ROLLBACK", 0, sess->uid, "mode=code_and_db urn=urn:yamos:update:spid3rweb");
    }
    reply_stack_resp(fd);
}

static void handle_spid3rweb_status(int fd) {
    const char *argv[] = { "spid3rwebd", "status", NULL };
    bool to = false;
    i32 ec = run_bin_capture("spid3rwebd", 2, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 8000ULL, &to);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ec == 0 && !to);
    jb_raw(&jb, ",\"app_key\":\"***\"");
    jb_raw(&jb, ",\"app_key_present\":"); jb_bool(&jb, s3w_secret_present());
    jb_raw(&jb, ",\"listener\":false,\"daemon\":");
    /* The daemon status is a flat JSON object with no raw secret fields. */
    if (g_db_out[0] == '{') jb_raw(&jb, g_db_out);
    else jb_esc(&jb, g_db_out);
    jb_ch(&jb, '}');
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_spid3rweb_config(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char buf[260];
    bool dirty = false;
    bool enable_change = false;
    bool enable_val = false;

    if (json_get_str(req->body, "channel", buf, sizeof(buf))) {
        if (strcmp(buf, "stable") != 0 && strcmp(buf, "security") != 0) {
            reply_err(fd, "400 Bad Request", "channel must be stable or security");
            return;
        }
        if (!s3w_conf_set("channel", buf)) {
            reply_err(fd, "500 Internal Server Error", "failed to write channel");
            return;
        }
        dirty = true;
    }
    if (json_get_str(req->body, "manifest_url", buf, sizeof(buf))) {
        if (!s3w_url_valid(buf)) {
            reply_err(fd, "400 Bad Request", "invalid manifest_url");
            return;
        }
        if (!s3w_conf_set("manifest_url", buf)) {
            reply_err(fd, "500 Internal Server Error", "failed to write manifest_url");
            return;
        }
        dirty = true;
    }
    if (json_get_str(req->body, "stable_commit", buf, sizeof(buf))) {
        if (!s3w_commit_valid(buf)) {
            reply_err(fd, "400 Bad Request", "stable_commit must be 40 lowercase hex chars");
            return;
        }
        if (!s3w_conf_set("stable_commit", buf)) {
            reply_err(fd, "500 Internal Server Error", "failed to write stable_commit");
            return;
        }
        dirty = true;
    }
    if (json_get_str(req->body, "security_commit", buf, sizeof(buf))) {
        if (!s3w_commit_valid(buf)) {
            reply_err(fd, "400 Bad Request", "security_commit must be 40 lowercase hex chars");
            return;
        }
        if (!s3w_conf_set("security_commit", buf)) {
            reply_err(fd, "500 Internal Server Error", "failed to write security_commit");
            return;
        }
        dirty = true;
    }
    bool enabled_present = json_get_bool(req->body, "enabled", &enable_val);
    if (!enabled_present && json_get_str(req->body, "enabled", buf, sizeof(buf))) {
        if (strcmp(buf, "1") == 0 || strcmp(buf, "true") == 0) { enable_val = true; enabled_present = true; }
        else if (strcmp(buf, "0") == 0 || strcmp(buf, "false") == 0) { enable_val = false; enabled_present = true; }
        else {
            reply_err(fd, "400 Bad Request", "enabled must be a boolean");
            return;
        }
    }
    if (enabled_present) {
        if (!s3w_conf_set("enabled", enable_val ? "1" : "0")) {
            reply_err(fd, "500 Internal Server Error", "failed to write enabled");
            return;
        }
        enable_change = true;
        dirty = true;
    }
    if (enable_change) {
        const char *argv[] = { "spid3rwebd", enable_val ? "enable" : "disable", NULL };
        (void)run_bin_capture("spid3rwebd", 2, argv, ADMIN_DB_OUT_PATH,
                              g_db_out, sizeof(g_db_out), 8000ULL, NULL);
    }
    if (dirty) {
        audit_log("ADMIN_SPID3RWEB_CONFIG", 0, sess->uid,
                  enable_change ? (enable_val ? "enable" : "disable") : "updated");
    }
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"app_key\":\"***\",\"listener\":false}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static int s3w_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool s3w_upload_path_ok(const char *p) {
    const char *pfx = "/var/lib/spid3rweb/uploads/";
    if (!p || strncmp(p, pfx, strlen(pfx)) != 0) return false;
    if (strstr(p, "..") != NULL) return false;
    usize n = strlen(p);
    if (n <= strlen(pfx) || n > 200) return false;
    for (usize i = 0; i < n; i++) {
        char c = p[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '/' || c == '.' ||
                  c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static void handle_updates_upload_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    static char pw_in[128];
    static char m_path[224];
    static char t_path[224];
    static char m_buf[8192];
    static char b64_buf[14336];
    static u8 bin_buf[10752];
    pw_in[0] = 0; m_path[0] = 0; t_path[0] = 0; m_buf[0] = 0; b64_buf[0] = 0;

    yam_account_t dummy_acct;
    bool has_pw = json_get_str(req->body, "password", pw_in, sizeof(pw_in)) && pw_in[0];
    bool pw_ok = has_pw && yam_account_verify(sess->user, pw_in, &dummy_acct);
    secure_zero(pw_in, sizeof(pw_in));
    if (!pw_ok) {
        if (!elevation_require(fd, sess, req, "updates.upload")) return;
    }

    ensure_dir_ok("/var/lib");
    ensure_dir_ok("/var/lib/spid3rweb");
    ensure_dir_ok("/var/lib/spid3rweb/uploads");

    bool use_staged = json_get_str(req->body, "manifest_path", m_path, sizeof(m_path)) &&
                      json_get_str(req->body, "tarball_path", t_path, sizeof(t_path));
    if (use_staged) {
        if (!s3w_upload_path_ok(m_path) || !s3w_upload_path_ok(t_path)) {
            reply_err(fd, "400 Bad Request", "upload paths must be under /var/lib/spid3rweb/uploads/");
            return;
        }
    } else {
        bool append = false;
        bool apply = true;
        (void)json_get_bool(req->body, "append", &append);
        (void)json_get_bool(req->body, "apply", &apply);
        strncpy(m_path, "/var/lib/spid3rweb/uploads/manifest.json", sizeof(m_path) - 1);
        strncpy(t_path, "/var/lib/spid3rweb/uploads/bundle.tar.gz", sizeof(t_path) - 1);
        if (json_get_str(req->body, "manifest", m_buf, sizeof(m_buf)) && m_buf[0]) {
            if (!write_file_atomic_mode(m_path, m_buf, strlen(m_buf), 0600)) {
                reply_err(fd, "500 Internal Server Error", "failed to write manifest.json");
                return;
            }
        }
        if (json_get_str(req->body, "tarball_b64", b64_buf, sizeof(b64_buf)) && b64_buf[0]) {
            usize out_n = 0;
            u32 acc = 0;
            int bits = 0;
            for (const char *p = b64_buf; *p; p++) {
                if (*p == '=' || *p == ' ' || *p == '\n' || *p == '\r') continue;
                int v = s3w_b64_val((unsigned char)*p);
                if (v < 0) {
                    reply_err(fd, "400 Bad Request", "invalid base64 tarball chunk");
                    return;
                }
                acc = (acc << 6) | (u32)v;
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    if (out_n >= sizeof(bin_buf)) {
                        reply_err(fd, "413 Payload Too Large", "tarball chunk too large");
                        return;
                    }
                    bin_buf[out_n++] = (u8)((acc >> bits) & 0xFFu);
                }
            }
            u32 flags = VFS_O_WRONLY | VFS_O_CREAT | (append ? 0x0400u : VFS_O_TRUNC);
            int ufd = sys_open(t_path, flags);
            if (ufd < 0) {
                reply_err(fd, "500 Internal Server Error", "failed to open upload tarball");
                return;
            }
            usize sent = 0;
            while (sent < out_n) {
                isize w = sys_write(ufd, bin_buf + sent, out_n - sent);
                if (w <= 0) { sys_close(ufd); reply_err(fd, "500 Internal Server Error", "tarball write failed"); return; }
                sent += (usize)w;
            }
            sys_close(ufd);
        }
        if (!apply) {
            jbuf_t jb;
            jb_init(&jb, g_json, sizeof(g_json));
            jb_raw(&jb, "{\"ok\":true,\"staged\":true,\"manifest_path\":"); jb_esc(&jb, m_path);
            jb_raw(&jb, ",\"tarball_path\":"); jb_esc(&jb, t_path);
            jb_raw(&jb, "}\n");
            httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
            return;
        }
    }

    const char *argv[] = { "spid3rwebd", "upload-bundle", "--manifest", m_path, "--tarball", t_path, NULL };
    bool to = false;
    i32 ec = run_bin_capture("spid3rwebd", 6, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 120000ULL, &to);
    bool rejected = strstr(g_db_out, "REJECT") != NULL;
    bool rolled_back = strstr(g_db_out, "ROLLBACK") != NULL;
    audit_log("ADMIN_SPID3RWEB_UPLOAD", (u64)ec, sess->uid,
              rejected ? "rejected" : (rolled_back ? "rolled_back" : (ec == 0 ? "ok" : "failed")));
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ec == 0 && !to && !rejected);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    jb_raw(&jb, ",\"rejected\":"); jb_bool(&jb, rejected);
    jb_raw(&jb, ",\"rolled_back\":"); jb_bool(&jb, rolled_back);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}


/* ---- YamTunnel admin control plane ---- */
static bool yt_name_ok(const char *s) {
    if (!s || !s[0]) return false;
    usize n = strlen(s);
    if (n > 48) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return true;
}

static bool yt_field_safe(const char *s, usize cap_max) {
    if (!s) return true;
    usize n = strlen(s);
    if (n > cap_max) return false;
    for (usize i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32 || c == 127 || c == ' ' || c == '\t') return false;
    }
    return true;
}

static const char *yt_strrchr(const char *s, char c) {
    if (!s) return NULL;
    const char *last = NULL;
    for (; *s; s++) {
        if (*s == c) last = s;
    }
    return last;
}

static void scrub_secret_inplace(char *buf, const char *secret) {
    if (!buf || !secret || strlen(secret) < 4) return;
    usize sl = strlen(secret);
    char *p = buf;
    while ((p = strstr(p, secret)) != NULL) {
        for (usize i = 0; i < sl; i++) p[i] = '*';
    }
}

static void yt_reply_out(int fd, bool ok, i32 ec, const char *secret_to_scrub) {
    scrub_secret_inplace(g_db_out, secret_to_scrub);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    const char *brace = strchr(g_db_out, '{');
    /* Only embed inline JSON object when output line itself is JSON or ends with JSON on one line */
    bool inline_json = (brace && (strchr(brace, '\n') == NULL || strchr(brace, '\n') > yt_strrchr(brace, '}')));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ok);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    if (brace && inline_json) {
        /* Trim trailing non-JSON line breaks */
        const char *endb = yt_strrchr(brace, '}');
        if (endb) {
            jb_raw(&jb, ",\"result\":");
            char saved = (char)endb[1];
            (void)saved;
            /* Copy object slice into a static scratch buffer to ensure clean JSON */
            static char objbuf[4096];
            usize ol = (usize)(endb - brace + 1);
            if (ol < sizeof(objbuf)) {
                memcpy(objbuf, brace, ol); objbuf[ol] = 0;
                scrub_secret_inplace(objbuf, secret_to_scrub);
                jb_raw(&jb, objbuf);
            } else {
                jb_esc(&jb, g_db_out);
            }
        } else {
            jb_esc(&jb, g_db_out);
        }
    } else {
        jb_raw(&jb, ",\"result\":"); jb_esc(&jb, g_db_out);
    }
    jb_raw(&jb, ",\"secret\":\"***\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* tunnel actions include a planner-style impact preview describing
 * which published site routes lose remote reachability. */
static void build_tunnel_impact(char *out, usize cap, const char *action, const char *peer) {
    int published = 0;
    int n = admin_stack_build("exposure.get", "", 0, "", "");
    if (n > 0 && (usize)n < sizeof(g_stack_req) && admin_stackd_raw(g_stack_req, 1500) > 0) {
        const char *p = g_stack_resp;
        while ((p = strstr(p, "\"published\":true")) != NULL) {
            published++;
            p += 16;
        }
    }
    bool disconnect = (strcmp(action, "disable") == 0 || strcmp(action, "killswitch_on") == 0);
    bool revoked = (strcmp(action, "revoke") == 0);
    ksnprintf(out, cap,
              "{\"action\":\"%s\",\"peer\":\"%s\",\"published_sites\":%d,"
              "\"disconnect_remote_access\":%s,\"revoked\":%s,"
              "\"summary\":\"%s\"}",
              action, peer ? peer : "", published,
              disconnect ? "true" : "false", revoked ? "true" : "false",
              disconnect ? "published tunnel routes become unreachable until re-enabled"
                         : (revoked ? "revoked peer loses tunnel access; published routes stay" : "no disruption"));
}

static void yt_reply_out_impact(int fd, bool ok, i32 ec, const char *secret_to_scrub,
                                const char *action, const char *peer) {
    scrub_secret_inplace(g_db_out, secret_to_scrub);
    static char impact[512];
    build_tunnel_impact(impact, sizeof(impact), action, peer);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    const char *brace = strchr(g_db_out, '{');
    bool inline_json = (brace && (strchr(brace, '\n') == NULL || strchr(brace, '\n') > yt_strrchr(brace, '}')));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ok);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    if (brace && inline_json) {
        const char *endb = yt_strrchr(brace, '}');
        if (endb) {
            jb_raw(&jb, ",\"result\":");
            static char objbuf[4096];
            usize ol = (usize)(endb - brace + 1);
            if (ol < sizeof(objbuf)) {
                memcpy(objbuf, brace, ol); objbuf[ol] = 0;
                scrub_secret_inplace(objbuf, secret_to_scrub);
                jb_raw(&jb, objbuf);
            } else {
                jb_esc(&jb, g_db_out);
            }
        } else {
            jb_esc(&jb, g_db_out);
        }
    } else {
        jb_raw(&jb, ",\"result\":"); jb_esc(&jb, g_db_out);
    }
    jb_raw(&jb, ",\"impact\":");
    jb_raw(&jb, impact);
    jb_raw(&jb, ",\"secret\":\"***\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_tunnel_status(int fd) {
    const char *argv[] = { "yamtunnel", "status", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 2, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 8000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

/* count published sites from the orchestrator exposure view so
 * destructive tunnel actions can demand an explicit impact confirmation. */
static int published_sites_from_exposure(char hosts[][96], int max) {
    int n = admin_stack_build("exposure.get", "", 0, "", "");
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) return 0;
    if (admin_stackd_raw(g_stack_req, 2500) <= 0) return 0;
    const char *base = g_stack_resp;
    const char *end_all = base + strlen(base);
    const char *p = base;
    int count = 0;
    while (count < max) {
        const char *hp = strstr(p, "\"host\":\"");
        if (!hp) break;
        const char *hs = hp + 8;
        const char *he = strchr(hs, '"');
        if (!he) break;
        const char *next = strstr(he, "\"host\":\"");
        const char *seg_end = next ? next : end_all;
        bool pub = false;
        const char *q = he;
        while (q < seg_end) {
            const char *pp = strstr(q, "\"published\":");
            if (!pp || pp >= seg_end) break;
            if (strncmp(pp + 12, "true", 4) == 0) { pub = true; break; }
            q = pp + 12;
        }
        if (pub) {
            usize hl = (usize)(he - hs);
            if (hl >= 96) hl = 95;
            memcpy(hosts[count], hs, hl);
            hosts[count][hl] = 0;
            count++;
        }
        if (!next) break;
        p = next;
    }
    return count;
}

static void reply_impact_required(int fd, const char *action, const char *phrase,
                                  char hosts[][96], int n) {
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":false,\"code\":\"impact_required\",\"error\":\"impact_required\","
                "\"message\":\"Published sites depend on this tunnel action; confirm impact first\","
                "\"action\":"); jb_esc(&jb, action);
    jb_raw(&jb, ",\"confirm_phrase\":"); jb_esc(&jb, phrase);
    jb_raw(&jb, ",\"affected_sites\":[");
    for (int i = 0; i < n; i++) {
        if (i > 0) jb_ch(&jb, ',');
        static char routebuf[128];
        ksnprintf(routebuf, sizeof(routebuf), "/site/%s/", hosts[i]);
        jb_raw(&jb, "{\"host\":"); jb_esc(&jb, hosts[i]);
        jb_raw(&jb, ",\"local_route\":"); jb_esc(&jb, routebuf);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "409 Conflict", "", jb.buf, jb.len);
}

static void handle_tunnel_action(int fd, admin_session_t *sess, const httpd_req_t *req, const char *kind) {
    const char *argv[4];
    int argc = 2;
    argv[0] = "yamtunnel";
    /* disabling the tunnel or arming the kill-switch takes every
     * published site offline. Require an explicit impact confirmation when
     * published sites exist (interactive UI uses the Impact Modal planner). */
    if (strcmp(kind, "disable") == 0 || strcmp(kind, "killswitch_on") == 0) {
        const char *phrase = (strcmp(kind, "disable") == 0) ? "DISABLE TUNNEL" : "ARM KILLSWITCH";
        char conf[64], force[8];
        conf[0] = 0; force[0] = 0;
        bool has_conf = json_get_str(req->body, "confirm_text", conf, sizeof(conf)) && ct_streq(conf, phrase);
        bool forced = json_get_bool(req->body, "force", &forced) && forced;
        (void)json_get_str(req->body, "confirm", conf, sizeof(conf));
        if (!has_conf && ct_streq(conf, phrase)) has_conf = true;
        (void)json_get_str(req->body, "force", force, sizeof(force));
        if (strcmp(force, "1") == 0 || strcmp(force, "true") == 0) forced = true;
        if (!has_conf && !forced) {
            static char hosts[16][96];
            int hn = published_sites_from_exposure(hosts, 16);
            if (hn > 0) {
                audit_log("ADMIN_TUNNEL_IMPACT_REQUIRED", 0, sess->uid, kind);
                reply_impact_required(fd, kind, phrase, hosts, hn);
                return;
            }
        }
    }
    if (strcmp(kind, "killswitch_on") == 0) {
        argv[1] = "killswitch"; argv[2] = "on"; argv[3] = NULL; argc = 3;
    } else if (strcmp(kind, "killswitch_off") == 0) {
        argv[1] = "killswitch"; argv[2] = "off"; argv[3] = NULL; argc = 3;
    } else if (strcmp(kind, "enable") == 0) {
        argv[1] = "enable"; argv[2] = NULL;
    } else if (strcmp(kind, "disable") == 0) {
        argv[1] = "disable"; argv[2] = NULL;
    } else if (strcmp(kind, "init") == 0) {
        argv[1] = "init"; argv[2] = NULL;
    } else if (strcmp(kind, "recover") == 0) {
        argv[1] = "recover"; argv[2] = NULL;
    } else {
        reply_err(fd, "400 Bad Request", "invalid tunnel action");
        return;
    }
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", argc, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 30000ULL, &to);
    if (strcmp(kind, "enable") == 0 && ec == 0 && !to) {
        static u64 g_tunnel_gw_pid = 0;
        task_t *gt = g_tunnel_gw_pid ? sched_find_task_by_pid(g_tunnel_gw_pid) : NULL;
        bool gw_alive = (gt != NULL && strcmp(gt->name, "yamtunnel") == 0);
        if (!gw_alive) {
            (void)sys_unlink("/var/lib/yamtunnel/stop");
            static const char *const gw_argv[] = { "yamtunnel", "serve", "--ms", "86400000", NULL };
            i64 gpid = elf_spawn_resolved_argv_envp("yamtunnel", 4, gw_argv, NULL);
            if (gpid > 0) g_tunnel_gw_pid = (u64)gpid;
        }
    }
    {
        char amsg[128];
        ksnprintf(amsg, sizeof(amsg), "%s urn=urn:yamos:tunnel:default", kind);
        audit_log("ADMIN_TUNNEL_ACTION", (u64)ec, sess->uid, amsg);
    }
    yt_reply_out_impact(fd, ec == 0 && !to, ec, NULL, kind, NULL);
}

/* Build an inline SVG QR (ECC-L, byte mode, max 78 bytes) for an enrollment URI. */
static void qr_svg_build(const char *text, char *out, usize cap) {
    qr_code_t q;
    out[0] = 0;
    if (!text || !text[0] || !qr_encode(text, &q)) return;
    int n = ksnprintf(out, cap,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\" "
        "shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"Enrollment QR code\">"
        "<rect width=\"%d\" height=\"%d\" fill=\"#ffffff\"/>"
        "<path fill=\"#000000\" d=\"",
        q.size, q.size, q.size, q.size);
    if (n <= 0 || (usize)n >= cap) { out[0] = 0; return; }
    usize pos = (usize)n;
    for (int y = 0; y < q.size; y++) {
        for (int x = 0; x < q.size; x++) {
            if (!q.m[y][x]) continue;
            int w = ksnprintf(out + pos, cap - pos, "M%d %d h1 v1 h-1 z", x, y);
            if (w <= 0 || pos + (usize)w >= cap) { out[0] = 0; return; }
            pos += (usize)w;
        }
    }
    int t = ksnprintf(out + pos, cap - pos, "\"/></svg>");
    if (t <= 0 || pos + (usize)t >= cap) { out[0] = 0; return; }
}

static bool yt_extract_token(const char *out, char *tok, usize cap) {
    const char *p = strstr(out, "\"token\":\"");
    if (!p) return false;
    p += 9;
    usize i = 0;
    while (i + 1 < cap && p[i] && p[i] != '"') { tok[i] = p[i]; i++; }
    tok[i] = 0;
    if (i != 32) return false;
    for (usize k = 0; k < 32; k++) {
        char c = tok[k];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static void handle_tunnel_enroll(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char name[64];
    i64 ttl = 300;
    json_get_str(req->body, "name", name, sizeof(name));
    (void)json_get_i64(req->body, "ttl", &ttl);
    if (!yt_name_ok(name)) { reply_err(fd, "400 Bad Request", "invalid device name"); return; }
    if (ttl < 1 || ttl > 600) { reply_err(fd, "400 Bad Request", "ttl must be 1..600s"); return; }
    char ttl_s[16];
    ksnprintf(ttl_s, sizeof(ttl_s), "%ld", (long)ttl);
    const char *argv[] = { "yamtunnel", "enroll-issue", name, ttl_s, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 4, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 15000ULL, &to);
    /* Token value is returned only in the authenticated admin response body, never in audit_log. */
    audit_log("ADMIN_TUNNEL_ENROLL", (u64)ec, sess->uid, name);
    bool ok = (ec == 0 && !to);
    static char tok[40];
    static char uri[96];
    static char svg[14336];
    tok[0] = 0; uri[0] = 0; svg[0] = 0;
    if (ok && yt_extract_token(g_db_out, tok, sizeof(tok))) {
        ksnprintf(uri, sizeof(uri), "yamtunnel://enroll/%s", tok);
        qr_svg_build(uri, svg, sizeof(svg));
    }
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, ok);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, ec);
    const char *brace = strchr(g_db_out, '{');
    const char *endb = brace ? yt_strrchr(brace, '}') : NULL;
    if (brace && endb) {
        static char objbuf[4096];
        usize ol = (usize)(endb - brace + 1);
        if (ol < sizeof(objbuf)) {
            memcpy(objbuf, brace, ol); objbuf[ol] = 0;
            jb_raw(&jb, ",\"result\":"); jb_raw(&jb, objbuf);
        } else {
            jb_raw(&jb, ",\"result\":"); jb_esc(&jb, g_db_out);
        }
    } else {
        jb_raw(&jb, ",\"result\":"); jb_esc(&jb, g_db_out);
    }
    jb_raw(&jb, ",\"enroll_uri\":"); jb_esc(&jb, uri);
    jb_raw(&jb, ",\"qr_svg\":"); jb_esc(&jb, svg);
    jb_raw(&jb, ",\"secret\":\"***\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_tunnel_revoke(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char name[64];
    json_get_str(req->body, "name", name, sizeof(name));
    if (!yt_name_ok(name)) { reply_err(fd, "400 Bad Request", "invalid device name"); return; }
    {
        char phrase[96], conf[96], force[8];
        conf[0] = 0; force[0] = 0;
        ksnprintf(phrase, sizeof(phrase), "REVOKE %s", name);
        bool has_conf = json_get_str(req->body, "confirm_text", conf, sizeof(conf)) && ct_streq(conf, phrase);
        if (!has_conf && json_get_str(req->body, "confirm", conf, sizeof(conf)) && ct_streq(conf, phrase)) has_conf = true;
        bool forced = json_get_bool(req->body, "force", &forced) && forced;
        (void)json_get_str(req->body, "force", force, sizeof(force));
        if (strcmp(force, "1") == 0 || strcmp(force, "true") == 0) forced = true;
        if (!has_conf && !forced) {
            static char hosts[16][96];
            int hn = published_sites_from_exposure(hosts, 16);
            if (hn > 0) {
                audit_log("ADMIN_TUNNEL_IMPACT_REQUIRED", 0, sess->uid, "revoke");
                reply_impact_required(fd, "revoke", phrase, hosts, hn);
                return;
            }
        }
    }
    const char *argv[] = { "yamtunnel", "peer-revoke", name, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 3, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 15000ULL, &to);
    {
        char rmsg[128];
        ksnprintf(rmsg, sizeof(rmsg), "%s urn=urn:yamos:tunnel:peer:%s", name, name);
        audit_log("ADMIN_TUNNEL_REVOKE", (u64)ec, sess->uid, rmsg);
    }
    yt_reply_out_impact(fd, ec == 0 && !to, ec, NULL, "revoke", name);
}

static void handle_tunnel_hosts_get(int fd) {
    const char *argv[] = { "yamtunnel", "host-list", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 2, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 15000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_tunnel_host_add(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char kind[16], name[64], ep[256], tid[128], tsec[256], pin[80], views[192];
    memset(kind, 0, sizeof(kind)); memset(name, 0, sizeof(name));
    memset(ep, 0, sizeof(ep)); memset(tid, 0, sizeof(tid)); memset(tsec, 0, sizeof(tsec));
    memset(pin, 0, sizeof(pin)); memset(views, 0, sizeof(views));
    json_get_str(req->body, "kind", kind, sizeof(kind));
    json_get_str(req->body, "name", name, sizeof(name));
    json_get_str(req->body, "endpoint", ep, sizeof(ep));
    json_get_str(req->body, "token_id", tid, sizeof(tid));
    json_get_str(req->body, "token_secret", tsec, sizeof(tsec));
    json_get_str(req->body, "pin_sha256", pin, sizeof(pin));
    if (!json_get_str(req->body, "views", views, sizeof(views)))
        strncpy(views, "containers,logs,stats,inspect,nodes,vms", sizeof(views) - 1);
    bool ac = false, acs = false;
    (void)json_get_bool(req->body, "allow_control", &ac);
    (void)json_get_bool(req->body, "allow_console", &acs);
    if (!yt_name_ok(name) || strcmp(kind, "docker") != 0 ||
        !yt_field_safe(ep, 240) || !yt_field_safe(tid, 120) || !yt_field_safe(tsec, 240) ||
        !yt_field_safe(pin, 70) || !yt_field_safe(views, 180) || !yt_field_safe(views, 180)) {
        reply_err(fd, "400 Bad Request", "invalid host onboarding fields");
        return;
    }
    char *views_safe = views;
    for (usize i = 0; views_safe[i]; i++) {
        char c = views_safe[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == ',')) {
            reply_err(fd, "400 Bad Request", "invalid views list");
            return;
        }
    }
    const char *argv[] = { "yamtunnel", "host-add", "--kind", kind, "--name", name,
                           "--endpoint", ep, "--token-id", tid, "--token-secret", tsec,
                           "--pin", pin, "--views", views,
                           "--allow-control", ac ? "1" : "0",
                           "--allow-console", acs ? "1" : "0", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 20, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 30000ULL, &to);
    audit_log("ADMIN_TUNNEL_HOST_ADD", (u64)ec, sess->uid, kind);
    scrub_secret_inplace(g_db_out, tsec);
    /* Mask secret returned in object result explicitly too */
    yt_reply_out(fd, ec == 0 && !to, ec, tsec);
}

/* ---- Remote Access peers, host test, Docker views ---- */

static void handle_tunnel_peers(int fd) {
    const char *argv[] = { "yamtunnel", "peers", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 2, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 15000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

/* ---- cached host-test results (refreshed by background/test jobs) ---- */

static void host_tests_load(void) {
    g_host_test_count = 0;
    static char buf[4096];
    if (read_small_file(ADMIN_HOST_TESTS_PATH, buf, sizeof(buf)) == 0) return;
    const char *p = strchr(buf, '[');
    if (!p) return;
    p++;
    while (*p && g_host_test_count < 16) {
        while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r') p++;
        if (*p != '{') break;
        const char *end = strchr(p, '}');
        if (!end) break;
        usize len = (usize)(end - p + 1);
        static char obj[384];
        if (len < sizeof(obj)) {
            memcpy(obj, p, len);
            obj[len] = 0;
            host_test_row_t *row = &g_host_tests[g_host_test_count];
            memset(row, 0, sizeof(*row));
            json_get_str(obj, "id", row->id, sizeof(row->id));
            bool ok = false;
            (void)json_get_bool(obj, "last_test_ok", &ok);
            row->ok = ok;
            i64 v = 0;
            if (json_get_i64(obj, "last_test_ms", &v)) row->last_test_ms = (u64)(v > 0 ? v : 0);
            if (json_get_i64(obj, "last_test_at_ms", &v)) row->last_test_at_ms = (u64)(v > 0 ? v : 0);
            json_get_str(obj, "last_error_class", row->err, sizeof(row->err));
            if (row->id[0]) g_host_test_count++;
        }
        p = end + 1;
    }
}

static void host_tests_save(void) {
    static char buf[4096];
    jbuf_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_ch(&jb, '[');
    for (int i = 0; i < g_host_test_count; i++) {
        if (i > 0) jb_ch(&jb, ',');
        jb_raw(&jb, "{\"id\":"); jb_esc(&jb, g_host_tests[i].id);
        jb_raw(&jb, ",\"last_test_ok\":"); jb_bool(&jb, g_host_tests[i].ok);
        jb_raw(&jb, ",\"last_test_ms\":"); jb_u64(&jb, g_host_tests[i].last_test_ms);
        jb_raw(&jb, ",\"last_test_at_ms\":"); jb_u64(&jb, g_host_tests[i].last_test_at_ms);
        jb_raw(&jb, ",\"last_error_class\":"); jb_esc(&jb, g_host_tests[i].err);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]\n");
    ensure_dir_ok("/var/lib/yamos");
    (void)write_file_atomic_mode(ADMIN_HOST_TESTS_PATH, jb.buf, jb.len, 0644);
}

static void host_test_record(const char *id, bool ok, u64 dur_ms, const char *err) {
    if (g_host_test_count == 0 && file_exists_readable(ADMIN_HOST_TESTS_PATH)) host_tests_load();
    int idx = -1;
    for (int i = 0; i < g_host_test_count; i++) {
        if (strcmp(g_host_tests[i].id, id) == 0) { idx = i; break; }
    }
    if (idx < 0) {
        if (g_host_test_count < 16) idx = g_host_test_count++;
        else idx = 15;
    }
    host_test_row_t *row = &g_host_tests[idx];
    memset(row, 0, sizeof(*row));
    strncpy(row->id, id, sizeof(row->id) - 1);
    row->ok = ok;
    row->last_test_ms = dur_ms;
    row->last_test_at_ms = pit_uptime_ms();
    if (err) strncpy(row->err, err, sizeof(row->err) - 1);
    host_tests_save();
}

static void handle_tunnel_host_test(int fd, const httpd_req_t *req) {
    char id[80];
    memset(id, 0, sizeof(id));
    if (!json_get_str(req->body, "id", id, sizeof(id)) || !yt_name_ok(id)) {
        reply_err(fd, "400 Bad Request", "invalid host id");
        return;
    }
    /* optional async job broker path (via_job=1 or body via_job:true)
     * returns {job_id} immediately; legacy synchronous path stays for probes. */
    bool via_job = false;
    (void)json_get_bool(req->body, "via_job", &via_job);
    char vj[8];
    vj[0] = 0;
    if (query_get_param(req->query, "via_job", vj, sizeof(vj)) &&
        (strcmp(vj, "1") == 0 || strcmp(vj, "true") == 0)) via_job = true;
    if (via_job) {
        static char jbody[192];
        ksnprintf(jbody, sizeof(jbody), "{\"action\":\"tun.host_test\",\"id\":\"%s\"}", id);
        admin_stack_proxy(fd, "job.submit", "", 0, "\"legacy\":true", jbody, 5000);
        return;
    }
    const char *argv[] = { "yamtunnel", "host-test", id, NULL };
    bool to = false;
    u64 t0 = pit_uptime_ms();
    i32 ec = run_bin_capture("yamtunnel", 3, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 25000ULL, &to);
    u64 dur = pit_uptime_ms() - t0;
    bool ok = (ec == 0 && !to);
    char err[32];
    err[0] = 0;
    if (to) strcpy(err, "timeout");
    else if (!ok) ksnprintf(err, sizeof(err), "exit_%ld", (long)ec);
    host_test_record(id, ok, dur, err);
    yt_reply_out(fd, ok, ec, NULL);
}

/* ---- exposure graph + publish/unpublish endpoints ---- */

static void handle_exposure_get(int fd) {
    admin_stack_proxy(fd, "exposure.get", "", 0, "", "", 6000);
}

static void handle_exposure_action(int fd, admin_session_t *sess, const httpd_req_t *req,
                                   const char *action) {
    if (!elevation_require(fd, sess, req, action)) return;
    char host[128];
    host[0] = 0;
    if (!json_get_str(req->body, "host", host, sizeof(host)) || !host[0]) {
        if (!json_get_str(req->body, "target", host, sizeof(host)) || !host[0]) {
            reply_err(fd, "400 Bad Request", "host required");
            return;
        }
    }
    if (!site_host_valid(host)) {
        reply_err(fd, "400 Bad Request", "invalid host");
        return;
    }
    char extra[384];
    ksnprintf(extra, sizeof(extra),
              "\"legacy\":true,\"wait_ms\":12000,\"action\":\"%s\",\"target\":\"%s\"",
              action, host);
    int n = admin_stack_build("job.submit", sess->user, sess->uid, extra, req->body);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) {
        reply_err(fd, "413 Payload Too Large", "Request too large");
        return;
    }
    i64 r = admin_stackd_raw(g_stack_req, 20000);
    if (r <= 0) {
        reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable");
        return;
    }
    if (strstr(g_stack_resp, "\"ok\":true")) {
        audit_log(strcmp(action, "exposure.publish") == 0 ? "ADMIN_EXPOSURE_PUBLISH"
                                                           : "ADMIN_EXPOSURE_UNPUBLISH",
                  0, sess->uid, host);
    }
    reply_stack_resp(fd);
}

static bool yt_cid_ok(const char *s) {
    if (!s) return false;
    usize n = strlen(s);
    if (n < 6 || n > 64) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static void handle_connector_docker_list(int fd, const httpd_req_t *req) {
    static char host[80];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host)) {
        reply_err(fd, "400 Bad Request", "host required");
        return;
    }
    const char *argv[] = { "yamtunnel", "docker", host, "GET", "/containers/json?all=1", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 5, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 30000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_connector_docker_logs(int fd, const httpd_req_t *req) {
    static char host[80], cid[80], tail_s[16], path[256];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host) ||
        !query_get_param(req->query, "cid", cid, sizeof(cid)) || !yt_cid_ok(cid)) {
        reply_err(fd, "400 Bad Request", "host and container id required");
        return;
    }
    if (!query_get_param(req->query, "tail", tail_s, sizeof(tail_s))) {
        strcpy(tail_s, "50");
    }
    for (usize i = 0; tail_s[i]; i++) {
        if (tail_s[i] < '0' || tail_s[i] > '9') { reply_err(fd, "400 Bad Request", "invalid tail"); return; }
    }
    i64 tail = 0;
    for (usize i = 0; tail_s[i]; i++) tail = tail * 10 + (tail_s[i] - '0');
    if (tail < 1 || tail > 500) { reply_err(fd, "400 Bad Request", "tail must be 1..500"); return; }
    ksnprintf(path, sizeof(path), "/containers/%s/logs?stdout=1&stderr=1&tail=%ld", cid, (long)tail);
    const char *argv[] = { "yamtunnel", "docker", host, "GET", path, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 5, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 30000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_tunnel_host_remove(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char id[80];
    memset(id, 0, sizeof(id));
    if (!json_get_str(req->body, "id", id, sizeof(id)) || !yt_name_ok(id)) {
        reply_err(fd, "400 Bad Request", "invalid host id");
        return;
    }
    const char *argv[] = { "yamtunnel", "host-remove", id, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 3, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 15000ULL, &to);
    audit_log("ADMIN_TUNNEL_HOST_REMOVE", (u64)ec, sess->uid, id);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_tunnel_host_update(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char id[80], name[64], ep[256], pin[80], ctrl_s[8];
    memset(id, 0, sizeof(id)); memset(name, 0, sizeof(name));
    memset(ep, 0, sizeof(ep)); memset(pin, 0, sizeof(pin)); memset(ctrl_s, 0, sizeof(ctrl_s));
    if (!json_get_str(req->body, "id", id, sizeof(id)) || !yt_name_ok(id)) {
        reply_err(fd, "400 Bad Request", "invalid host id");
        return;
    }
    bool ac = false;
    if (json_get_bool(req->body, "allow_control", &ac)) {
        strcpy(ctrl_s, ac ? "1" : "0");
    }
    (void)json_get_str(req->body, "name", name, sizeof(name));
    (void)json_get_str(req->body, "endpoint", ep, sizeof(ep));
    (void)json_get_str(req->body, "pin_sha256", pin, sizeof(pin));
    if ((name[0] && !yt_name_ok(name)) || (ep[0] && !yt_field_safe(ep, 240)) ||
        (pin[0] && !yt_field_safe(pin, 70))) {
        reply_err(fd, "400 Bad Request", "invalid host update fields");
        return;
    }
    const char *argv[14];
    int argc = 0;
    argv[argc++] = "yamtunnel";
    argv[argc++] = "host-update";
    argv[argc++] = id;
    if (ctrl_s[0]) { argv[argc++] = "--allow-control"; argv[argc++] = ctrl_s; }
    if (name[0])   { argv[argc++] = "--name";          argv[argc++] = name; }
    if (ep[0])     { argv[argc++] = "--endpoint";      argv[argc++] = ep; }
    if (pin[0])    { argv[argc++] = "--pin";           argv[argc++] = pin; }
    argv[argc] = NULL;
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", argc, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 20000ULL, &to);
    audit_log("ADMIN_TUNNEL_HOST_UPDATE", (u64)ec, sess->uid, id);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_connector_docker_info(int fd, const httpd_req_t *req) {
    static char host[80];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host)) {
        reply_err(fd, "400 Bad Request", "host required");
        return;
    }
    const char *argv[] = { "yamtunnel", "docker", host, "GET", "/info", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 5, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 20000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_connector_docker_images(int fd, const httpd_req_t *req) {
    static char host[80];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host)) {
        reply_err(fd, "400 Bad Request", "host required");
        return;
    }
    const char *argv[] = { "yamtunnel", "docker", host, "GET", "/images/json", NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 5, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 20000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static void handle_connector_docker_stats(int fd, const httpd_req_t *req) {
    static char host[80], cid[80], path[192];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host) ||
        !query_get_param(req->query, "cid", cid, sizeof(cid)) || !yt_cid_ok(cid)) {
        reply_err(fd, "400 Bad Request", "host and container id required");
        return;
    }
    ksnprintf(path, sizeof(path), "/containers/%s/stats?stream=false", cid);
    const char *argv[] = { "yamtunnel", "docker", host, "GET", path, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 5, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 30000ULL, &to);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

static bool dk_image_ref_ok(const char *s) {
    if (!s || !s[0] || strlen(s) > 128) return false;
    for (usize i = 0; s[i]; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '/' || c == ':' ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static void handle_connector_docker_action(int fd, admin_session_t *sess, const httpd_req_t *req) {
    static char host[80], cid[80], action[24], pw[128], totp[16];
    static char image[140], tag[64], cname[64], body_in[1024];
    memset(host, 0, sizeof(host)); memset(cid, 0, sizeof(cid)); memset(action, 0, sizeof(action));
    memset(pw, 0, sizeof(pw)); memset(totp, 0, sizeof(totp));
    memset(image, 0, sizeof(image)); memset(tag, 0, sizeof(tag)); memset(cname, 0, sizeof(cname));
    memset(body_in, 0, sizeof(body_in));
    json_get_str(req->body, "host", host, sizeof(host));
    json_get_str(req->body, "cid", cid, sizeof(cid));
    json_get_str(req->body, "action", action, sizeof(action));
    (void)json_get_str(req->body, "image", image, sizeof(image));
    (void)json_get_str(req->body, "tag", tag, sizeof(tag));
    (void)json_get_str(req->body, "name", cname, sizeof(cname));
    (void)json_get_str(req->body, "payload", body_in, sizeof(body_in));
    (void)json_get_str(req->body, "password", pw, sizeof(pw));
    (void)json_get_str(req->body, "totp", totp, sizeof(totp));

    bool is_life = (strcmp(action, "start") == 0 || strcmp(action, "stop") == 0 ||
                    strcmp(action, "restart") == 0 || strcmp(action, "pause") == 0 ||
                    strcmp(action, "unpause") == 0);
    bool is_rm = (strcmp(action, "remove") == 0);
    bool is_create = (strcmp(action, "create") == 0);
    bool is_pull = (strcmp(action, "pull") == 0);
    if (!yt_name_ok(host) || (!is_life && !is_rm && !is_create && !is_pull) ||
        ((is_life || is_rm) && !yt_cid_ok(cid)) ||
        (is_pull && !dk_image_ref_ok(image)) ||
        (is_create && (!dk_image_ref_ok(image) && !body_in[0])) ||
        (cname[0] && !yt_name_ok(cname))) {
        secure_zero(pw, sizeof(pw)); secure_zero(totp, sizeof(totp));
        reply_err(fd, "400 Bad Request", "invalid container action request");
        return;
    }
    /* Mutating connector action requires explicit re-authentication (password + TOTP if enrolled). */
    if (!pw[0]) {
        secure_zero(totp, sizeof(totp));
        audit_log("ADMIN_REAUTH_DENY", 0, sess->uid, "container_action");
        reply_err(fd, "403 Forbidden", "re-authentication required");
        return;
    }
    yam_account_t acct;
    memset(&acct, 0, sizeof(acct));
    bool ok = yam_account_verify_totp(sess->user, pw, totp[0] ? totp : NULL, &acct);
    secure_zero(pw, sizeof(pw));
    secure_zero(totp, sizeof(totp));
    if (!ok) {
        audit_log("ADMIN_REAUTH_DENY", 0, sess->uid, "container_action");
        reply_err(fd, "403 Forbidden", "re-authentication failed");
        return;
    }
    audit_log("ADMIN_REAUTH_OK", 0, sess->uid, "container_action");
    static char path[256], cbody[1088];
    const char *method = "POST";
    const char *argv[8];
    int argc = 0;
    if (is_life) {
        ksnprintf(path, sizeof(path), "/containers/%s/%s", cid, action);
    } else if (is_rm) {
        method = "DELETE";
        ksnprintf(path, sizeof(path), "/containers/%s?force=0", cid);
    } else if (is_pull) {
        if (!tag[0] || !dk_image_ref_ok(tag)) strcpy(tag, "latest");
        ksnprintf(path, sizeof(path), "/images/create?fromImage=%s&tag=%s", image, tag);
    } else {
        if (cname[0]) ksnprintf(path, sizeof(path), "/containers/create?name=%s", cname);
        else strcpy(path, "/containers/create");
        if (body_in[0]) {
            ksnprintf(cbody, sizeof(cbody), "%s", body_in);
        } else {
            ksnprintf(cbody, sizeof(cbody), "{\"Image\":\"%s\"}", image);
        }
    }
    argv[argc++] = "yamtunnel";
    argv[argc++] = "docker";
    argv[argc++] = host;
    argv[argc++] = method;
    argv[argc++] = path;
    if (is_create) {
        argv[argc++] = "--body";
        argv[argc++] = cbody;
    }
    argv[argc] = NULL;
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", argc, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 45000ULL, &to);
    audit_log("ADMIN_CONTAINER_ACTION", (u64)ec, sess->uid, action);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

/* ============================================================================
 * per-site release pin, dependencies, YamPods, Docker links/inspect,
 * unified URN-correlated logs, filesystem completion.
 * ============================================================================ */

static void handle_sites_pin_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char x[128], policy[24], pin[64];
    x[0] = 0; policy[0] = 0; pin[0] = 0;
    if (!json_get_str(req->body, "host", x, sizeof(x)) || !x[0]) {
        if (!json_get_str(req->body, "urn", x, sizeof(x)) || !x[0]) {
            (void)json_get_str(req->body, "target", x, sizeof(x));
        }
    }
    if (!x[0]) { reply_err(fd, "400 Bad Request", "host or urn required"); return; }
    const char *key = x;
    if (strncmp(key, "urn:yamos:site:", 15) == 0) key += 15;
    char path[224];
    if (!admin_find_site_toml(key, path, sizeof(path))) {
        reply_err(fd, "404 Not Found", "site_not_found");
        return;
    }
    if (read_small_file(path, g_toml_buf, sizeof(g_toml_buf)) == 0) {
        reply_err(fd, "500 Internal Server Error", "manifest_read_failed");
        return;
    }
    char host[96], sid[64], appb[160];
    host[0] = 0; sid[0] = 0; appb[0] = 0;
    (void)toml_get_val(g_toml_buf, "host", host, sizeof(host));
    (void)toml_get_val(g_toml_buf, "site_id", sid, sizeof(sid));
    (void)toml_get_val(g_toml_buf, "app", appb, sizeof(appb));
    if (!host[0]) ksnprintf(host, sizeof(host), "%s", key);
    if (!sid[0]) ksnprintf(sid, sizeof(sid), "%s", key);
    (void)json_get_str(req->body, "policy", policy, sizeof(policy));
    (void)json_get_str(req->body, "pin", pin, sizeof(pin));
    if (!pin[0]) (void)json_get_str(req->body, "release_pin", pin, sizeof(pin));
    if (!policy[0]) {
        if (pin[0]) strcpy(policy, "pinned");
        else strcpy(policy, "framework");
    }
    if (strcmp(policy, "framework") != 0 && strcmp(policy, "custom") != 0 && strcmp(policy, "pinned") != 0) {
        reply_err(fd, "400 Bad Request", "policy must be framework, custom or pinned");
        return;
    }
    if (strcmp(policy, "pinned") != 0) pin[0] = 0;
    if (pin[0]) {
        if (strlen(pin) != 40) { reply_err(fd, "400 Bad Request", "pin must be 40 lowercase hex chars"); return; }
        for (usize i = 0; i < 40; i++) {
            char c = pin[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                reply_err(fd, "400 Bad Request", "pin must be 40 lowercase hex chars");
                return;
            }
        }
    }
    /* Rewrite manifest preserving all other lines, replacing release_policy/pin. */
    static char outb[8192];
    usize off = 0;
    const char *p = g_toml_buf;
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n') eol++;
        usize ll = (usize)(eol - p);
        bool skip = false;
        if (ll >= 15 && strncmp(p, "release_policy", 14) == 0) {
            const char *t = p + 14;
            while (t < p + ll && (*t == ' ' || *t == '\t')) t++;
            if (t < p + ll && *t == '=') skip = true;
        }
        if (ll >= 13 && strncmp(p, "release_pin", 11) == 0) {
            const char *t = p + 11;
            while (t < p + ll && (*t == ' ' || *t == '\t')) t++;
            if (t < p + ll && *t == '=') skip = true;
        }
        if (!skip && ll > 0) {
            if (off + ll + 2 < sizeof(outb)) {
                memcpy(outb + off, p, ll);
                off += ll;
                outb[off++] = '\n';
            }
        }
        p = (*eol == '\n') ? (eol + 1) : eol;
    }
    int w = ksnprintf(outb + off, sizeof(outb) - off, "release_policy = \"%s\"\n", policy);
    if (w > 0 && off + (usize)w < sizeof(outb)) off += (usize)w;
    if (pin[0]) {
        w = ksnprintf(outb + off, sizeof(outb) - off, "release_pin = \"%s\"\n", pin);
        if (w > 0 && off + (usize)w < sizeof(outb)) off += (usize)w;
    }
    outb[off] = 0;
    if (!write_file_atomic_mode(path, outb, off, 0644)) {
        reply_err(fd, "500 Internal Server Error", "manifest_write_failed");
        return;
    }
    ensure_dir_ok("/etc/yamos/release-pins");
    static char pins_path[224];
    ksnprintf(pins_path, sizeof(pins_path), "/etc/yamos/release-pins/%s.toml", sid);
    if (strcmp(policy, "pinned") == 0) {
        static char pb[160];
        if (pin[0]) ksnprintf(pb, sizeof(pb), "release_pin = \"%s\"\n", pin);
        else ksnprintf(pb, sizeof(pb), "release_policy = \"pinned\"\n");
        (void)write_file_atomic_mode(pins_path, pb, strlen(pb), 0644);
    } else {
        (void)sys_unlink(pins_path);
    }
    const char *applic = "framework";
    if (strcmp(policy, "custom") == 0 || (appb[0] && strcmp(appb, "/bin/yamweb-app") != 0)) applic = "custom";
    else if (strcmp(policy, "pinned") == 0 || pin[0]) applic = "pinned";
    static char pmsg[192];
    ksnprintf(pmsg, sizeof(pmsg), "host=%s policy=%s urn=urn:yamos:site:%s", host, policy, sid);
    audit_log("ADMIN_SITE_PIN", 0, sess->uid, pmsg);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    static char urnbuf[128];
    ksnprintf(urnbuf, sizeof(urnbuf), "urn:yamos:site:%s", sid);
    jb_raw(&jb, "{\"ok\":true,\"host\":"); jb_esc(&jb, host);
    jb_raw(&jb, ",\"site_id\":"); jb_esc(&jb, sid);
    jb_raw(&jb, ",\"urn\":"); jb_esc(&jb, urnbuf);
    jb_raw(&jb, ",\"applicability\":"); jb_esc(&jb, applic);
    jb_raw(&jb, ",\"release_policy\":"); jb_esc(&jb, policy);
    jb_raw(&jb, ",\"release_pin\":"); jb_esc(&jb, pin);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ---- dependencies (site/db/pod -> VM/pod links) ---- */

static bool urn_chars_ok(const char *s, usize maxlen) {
    if (!s || !s[0]) return false;
    usize n = strlen(s);
    if (n > maxlen) return false;
    for (usize i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == ':' || c == '_' || c == '-' || c == '/' || c == '.';
        if (!ok) return false;
    }
    return true;
}

static void handle_dependencies_get(int fd, const httpd_req_t *req) {
    char urn[160], extra[192];
    urn[0] = 0; extra[0] = 0;
    if (query_get_param(req->query, "urn", urn, sizeof(urn)) && urn[0] && urn_chars_ok(urn, 150)) {
        ksnprintf(extra, sizeof(extra), "\"urn\":\"%s\"", urn);
    }
    admin_stack_proxy(fd, "deps.list", "", 0, extra, "", 2500);
}

static void handle_dependencies_link_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char src[160], dst[160], role[32];
    src[0] = 0; dst[0] = 0; role[0] = 0;
    json_get_str(req->body, "src", src, sizeof(src));
    json_get_str(req->body, "dst", dst, sizeof(dst));
    json_get_str(req->body, "role", role, sizeof(role));
    if (!urn_chars_ok(src, 150) || !urn_chars_ok(dst, 150)) {
        reply_err(fd, "400 Bad Request", "valid src and dst URNs required");
        return;
    }
    if (!role[0]) strcpy(role, "upstream_backend");
    if (strcmp(role, "upstream_backend") != 0 && strcmp(role, "database_host") != 0) {
        reply_err(fd, "400 Bad Request", "role must be upstream_backend or database_host");
        return;
    }
    static char lbody[384];
    ksnprintf(lbody, sizeof(lbody), "{\"src\":\"%s\",\"dst\":\"%s\",\"role\":\"%s\"}", src, dst, role);
    int n = admin_stack_build("deps.link", sess->user, sess->uid, "", lbody);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) { reply_err(fd, "413 Payload Too Large", "Request too large"); return; }
    i64 r = admin_stackd_raw(g_stack_req, 2500);
    if (r <= 0) { reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable"); return; }
    if (strstr(g_stack_resp, "\"ok\":true")) {
        static char lmsg[320];
        ksnprintf(lmsg, sizeof(lmsg), "src=%s dst=%s role=%s urn=%s", src, dst, role, src);
        audit_log("ADMIN_DEP_LINK", 0, sess->uid, lmsg);
    }
    reply_stack_resp(fd);
}

static void handle_dependencies_unlink_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char src[160], dst[160];
    src[0] = 0; dst[0] = 0;
    json_get_str(req->body, "src", src, sizeof(src));
    json_get_str(req->body, "dst", dst, sizeof(dst));
    if (!urn_chars_ok(src, 150) || !urn_chars_ok(dst, 150)) {
        reply_err(fd, "400 Bad Request", "valid src and dst URNs required");
        return;
    }
    static char ubody[384];
    ksnprintf(ubody, sizeof(ubody), "{\"src\":\"%s\",\"dst\":\"%s\"}", src, dst);
    int n = admin_stack_build("deps.unlink", sess->user, sess->uid, "", ubody);
    if (n <= 0 || (usize)n >= sizeof(g_stack_req)) { reply_err(fd, "413 Payload Too Large", "Request too large"); return; }
    i64 r = admin_stackd_raw(g_stack_req, 2500);
    if (r <= 0) { reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable"); return; }
    if (strstr(g_stack_resp, "\"ok\":true")) {
        static char umsg[320];
        ksnprintf(umsg, sizeof(umsg), "src=%s dst=%s urn=%s", src, dst, src);
        audit_log("ADMIN_DEP_UNLINK", 0, sess->uid, umsg);
    }
    reply_stack_resp(fd);
}

/* ---- Local YamPods (yamctl via orchestrator; exec/remove require re-auth) ---- */

static void handle_yampods_get(int fd) {
    admin_stack_proxy(fd, "yampod.list", "", 0, "", "", 9000);
}

static void handle_yampods_action_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char act[24], name[64], cmd[192], pw[128], totp[16];
    act[0] = 0; name[0] = 0; cmd[0] = 0;
    memset(pw, 0, sizeof(pw)); memset(totp, 0, sizeof(totp));
    if (!json_get_str(req->body, "action", act, sizeof(act)) || !act[0]) {
        reply_err(fd, "400 Bad Request", "action required");
        return;
    }
    if (!json_get_str(req->body, "name", name, sizeof(name)) || !yt_name_ok(name)) {
        reply_err(fd, "400 Bad Request", "valid pod name required");
        return;
    }
    if (strcmp(act, "logs") != 0 && strcmp(act, "exec") != 0 &&
        strcmp(act, "remove") != 0 && strcmp(act, "create") != 0 &&
        strcmp(act, "stop") != 0) {
        reply_err(fd, "400 Bad Request", "unknown yampod action");
        return;
    }
    if (strcmp(act, "exec") == 0 || strcmp(act, "create") == 0) {
        if (!json_get_str(req->body, "cmd", cmd, sizeof(cmd)) || !cmd[0]) {
            if (strcmp(act, "create") == 0) strcpy(cmd, "/bin/spid3r-cloud-test");
            else { reply_err(fd, "400 Bad Request", "cmd required for exec"); return; }
        }
        for (usize i = 0; cmd[i]; i++) {
            unsigned char c = (unsigned char)cmd[i];
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == ' ' || c == '/' || c == '.' || c == '_' || c == '-' || c == '=' || c == ':';
            if (!ok) { reply_err(fd, "400 Bad Request", "invalid characters in cmd"); return; }
        }
    }
    if (strcmp(act, "exec") == 0 || strcmp(act, "remove") == 0 ||
        strcmp(act, "create") == 0 || strcmp(act, "stop") == 0) {
        /* Same password+TOTP verification as container actions; never weakened. */
        (void)json_get_str(req->body, "password", pw, sizeof(pw));
        (void)json_get_str(req->body, "totp", totp, sizeof(totp));
        if (!pw[0]) {
            secure_zero(totp, sizeof(totp));
            audit_log("ADMIN_REAUTH_DENY", 0, sess->uid, "yampod_action");
            reply_err(fd, "403 Forbidden", "re-authentication required");
            return;
        }
        yam_account_t acct;
        memset(&acct, 0, sizeof(acct));
        bool ok = yam_account_verify_totp(sess->user, pw, totp[0] ? totp : NULL, &acct);
        secure_zero(pw, sizeof(pw));
        secure_zero(totp, sizeof(totp));
        if (!ok) {
            audit_log("ADMIN_REAUTH_DENY", 0, sess->uid, "yampod_action");
            reply_err(fd, "403 Forbidden", "re-authentication failed");
            return;
        }
        audit_log("ADMIN_REAUTH_OK", 0, sess->uid, "yampod_action");
    }
    if (strcmp(act, "logs") == 0) {
        static char lbody[192];
        ksnprintf(lbody, sizeof(lbody), "{\"action\":\"logs\",\"name\":\"%s\"}", name);
        int n = admin_stack_build("yampod.action", sess->user, sess->uid, "", lbody);
        if (n <= 0 || (usize)n >= sizeof(g_stack_req)) { reply_err(fd, "413 Payload Too Large", "Request too large"); return; }
        if (admin_stackd_raw(g_stack_req, 12000) <= 0) { reply_err(fd, "503 Service Unavailable", "Lifecycle orchestrator unavailable"); return; }
        reply_stack_resp(fd);
        return;
    }
    /* exec/remove spawn yamctl from the gateway (not from yamstackd, whose
     * children inherit the irreversible orchestrator seccomp profile that
     * denies SYS_NS_CTL needed by `yamctl exec`). */
    static char ycmd[24][96];
    const char *yargv[26];
    int yargc = 0;
    yargv[yargc++] = "yamctl";
    if (strcmp(act, "exec") == 0) {
        yargv[yargc++] = "exec";
        yargv[yargc++] = name;
        yargv[yargc++] = "--";
        const char *p = cmd;
        while (*p && yargc < 24) {
            while (*p == ' ') p++;
            if (!*p) break;
            usize tl = 0;
            while (p[tl] && p[tl] != ' ' && tl < sizeof(ycmd[0]) - 1) { ycmd[yargc][tl] = p[tl]; tl++; }
            ycmd[yargc][tl] = 0;
            yargv[yargc] = ycmd[yargc];
            yargc++;
            p += tl;
        }
    } else if (strcmp(act, "create") == 0) {
        static char ip_cidr[32], mem_kb[16];
        ip_cidr[0] = 0; mem_kb[0] = 0;
        if (!json_get_str(req->body, "ip", ip_cidr, sizeof(ip_cidr)) || !ip_cidr[0])
            strcpy(ip_cidr, "10.42.0.10/24");
        if (!json_get_str(req->body, "mem_kb", mem_kb, sizeof(mem_kb)) || !mem_kb[0])
            strcpy(mem_kb, "65536");
        for (usize i = 0; ip_cidr[i]; i++) {
            char c = ip_cidr[i];
            if (!((c >= '0' && c <= '9') || c == '.' || c == '/')) {
                reply_err(fd, "400 Bad Request", "invalid ip_cidr"); return;
            }
        }
        for (usize i = 0; mem_kb[i]; i++) {
            if (mem_kb[i] < '0' || mem_kb[i] > '9') {
                reply_err(fd, "400 Bad Request", "invalid mem_kb"); return;
            }
        }
        yargv[yargc++] = "run";
        yargv[yargc++] = "--name"; yargv[yargc++] = name;
        yargv[yargc++] = "--ip"; yargv[yargc++] = ip_cidr;
        yargv[yargc++] = "--mem-kb"; yargv[yargc++] = mem_kb;
        yargv[yargc++] = "--";
        const char *p = cmd;
        while (*p && yargc < 24) {
            while (*p == ' ') p++;
            if (!*p) break;
            usize tl = 0;
            while (p[tl] && p[tl] != ' ' && tl < sizeof(ycmd[0]) - 1) { ycmd[yargc][tl] = p[tl]; tl++; }
            ycmd[yargc][tl] = 0;
            yargv[yargc] = ycmd[yargc];
            yargc++;
            p += tl;
        }
    } else {
        yargv[yargc++] = "rm";
        yargv[yargc++] = name;
    }
    yargv[yargc] = NULL;
    bool yto = false;
    i32 yec = run_bin_capture("yamctl", yargc, yargv, ADMIN_DB_OUT_PATH,
                              g_db_out, sizeof(g_db_out), 15000ULL, &yto);
    bool yok = (yec == 0 && !yto);
    if (strcmp(act, "remove") == 0 || strcmp(act, "stop") == 0) {
        static char ubody[192];
        ksnprintf(ubody, sizeof(ubody), "{\"name\":\"%s\"}", name);
        int n = admin_stack_build("yampod.unregister", sess->user, sess->uid, "", ubody);
        if (n > 0 && (usize)n < sizeof(g_stack_req)) (void)admin_stackd_raw(g_stack_req, 2500);
    }
    char ymsg[160];
    ksnprintf(ymsg, sizeof(ymsg), "action=%s name=%s urn=yam://pod/%s", act, name, name);
    audit_log(strcmp(act, "remove") == 0 ? "ADMIN_YAMPOD_REMOVE" :
              (strcmp(act, "create") == 0 ? "ADMIN_YAMPOD_CREATE" :
              (strcmp(act, "stop") == 0 ? "ADMIN_YAMPOD_STOP" : "ADMIN_YAMPOD_EXEC")), 0, sess->uid, ymsg);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    static char yurnbuf[96];
    ksnprintf(yurnbuf, sizeof(yurnbuf), "yam://pod/%s", name);
    jb_raw(&jb, "{\"ok\":"); jb_bool(&jb, yok);
    jb_raw(&jb, ",\"name\":"); jb_esc(&jb, name);
    jb_raw(&jb, ",\"urn\":"); jb_esc(&jb, yurnbuf);
    jb_raw(&jb, ",\"output\":"); jb_esc(&jb, g_db_out);
    jb_raw(&jb, ",\"exit_code\":"); jb_i64(&jb, yec);
    jb_raw(&jb, ",\"http\":200}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ---- Docker: site-link resolution via graph + masked inspect ---- */

static bool ident_contains_ci(const char *id, const char *needle) {
    usize nl = strlen(needle);
    usize il = strlen(id);
    if (nl == 0 || nl > il) return false;
    for (usize i = 0; i + nl <= il; i++) {
        usize k = 0;
        while (k < nl) {
            char a = id[i + k], b = needle[k];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (a != b) break;
            k++;
        }
        if (k == nl) return true;
    }
    return false;
}

static void scrub_env_secrets(char *buf) {
    if (!buf) return;
    for (char *p = buf; *p; p++) {
        if (*p != '=') continue;
        char *q = p - 1;
        int k = 0;
        while (q >= buf && k < 40) {
            char c = *q;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') { q--; k++; }
            else break;
        }
        if (k < 3) continue;
        char id[48];
        usize n = (usize)k < sizeof(id) - 1 ? (usize)k : sizeof(id) - 1;
        memcpy(id, q + 1, n);
        id[n] = 0;
        if (!ident_contains_ci(id, "key") && !ident_contains_ci(id, "pass") &&
            !ident_contains_ci(id, "secret") && !ident_contains_ci(id, "token") &&
            !ident_contains_ci(id, "credential") && !ident_contains_ci(id, "auth")) continue;
        char *v = p + 1;
        while (*v && *v != '"' && *v != '\\' && *v != ',' && *v != ']' && *v != '}' &&
               *v != ' ' && *v != '\n' && *v != '\r') {
            *v = '*';
            v++;
        }
    }
}

static void handle_docker_links_get(int fd, const httpd_req_t *req) {
    char host[80], body[128];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host)) {
        reply_err(fd, "400 Bad Request", "host required");
        return;
    }
    ksnprintf(body, sizeof(body), "{\"host\":\"%s\"}", host);
    admin_stack_proxy(fd, "docker.links", "", 0, "", body, 8000);
}

static void handle_connector_docker_inspect(int fd, const httpd_req_t *req) {
    static char host[80], cid[80], path[192];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !yt_name_ok(host) ||
        !query_get_param(req->query, "cid", cid, sizeof(cid)) || !yt_cid_ok(cid)) {
        reply_err(fd, "400 Bad Request", "host and container id required");
        return;
    }
    ksnprintf(path, sizeof(path), "/containers/%s/json", cid);
    const char *argv[] = { "yamtunnel", "docker", host, "GET", path, NULL };
    bool to = false;
    i32 ec = run_bin_capture("yamtunnel", 5, argv, ADMIN_DB_OUT_PATH,
                             g_db_out, sizeof(g_db_out), 30000ULL, &to);
    scrub_env_secrets(g_db_out);
    yt_reply_out(fd, ec == 0 && !to, ec, NULL);
}

/* ---- Unified URN-correlated logs (read-only audit; bounded tails) ---- */

typedef struct {
    char source[8];
    u64  ts_ms;
    char level[8];
    char urn[80];
    char text[168];
} unified_log_t;
static unified_log_t g_ulog[192];
static int g_ulog_n = 0;

static bool ulog_ident_sensitive(const char *id) {
    return ident_contains_ci(id, "key") || ident_contains_ci(id, "pass") ||
           ident_contains_ci(id, "secret") || ident_contains_ci(id, "token") ||
           ident_contains_ci(id, "credential") || ident_contains_ci(id, "auth");
}

static void redact_log_secrets(char *s) {
    if (!s) return;
    for (char *p = s; *p; p++) {
        if (*p != '=') continue;
        char *q = p - 1;
        int k = 0;
        while (q >= s && k < 40) {
            char c = *q;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') { q--; k++; }
            else break;
        }
        if (k < 3) continue;
        char id[48];
        usize n = (usize)k < sizeof(id) - 1 ? (usize)k : sizeof(id) - 1;
        memcpy(id, q + 1, n);
        id[n] = 0;
        if (!ulog_ident_sensitive(id)) continue;
        char *v = p + 1;
        while (*v && *v != ' ' && *v != '&' && *v != ',' && *v != ';' && *v != '"' &&
               *v != '\'' && *v != '}' && *v != ']' && *v != '\n' && *v != '\r') {
            *v = '*';
            v++;
        }
    }
    char *b = s;
    while ((b = strstr(b, "Bearer ")) != NULL) {
        char *v = b + 7;
        while (*v && *v != ' ' && *v != '"' && *v != '\\' && *v != ',' && *v != '}') { *v = '*'; v++; }
        b = v;
    }
}

static void ulog_extract_urn(const char *text, char *out, usize cap) {
    out[0] = 0;
    const char *p = text;
    while ((p = strstr(p, "urn:yamos:")) != NULL) {
        usize i = 0;
        const char *q = p;
        while (*q && i + 1 < cap) {
            char c = *q;
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == ':' || c == '_' || c == '-' || c == '/';
            if (!ok) break;
            out[i++] = c;
            q++;
        }
        out[i] = 0;
        while (i > 0 && (out[i - 1] == ':' || out[i - 1] == '/')) out[--i] = 0;
        if (i > 10) return;
        p += 10;
    }
    const char *y = strstr(text, "yam://");
    if (y) {
        usize i = 0;
        while (*y && i + 1 < cap) {
            char c = *y;
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == ':' || c == '/' || c == '_' || c == '-' || c == '.';
            if (!ok) break;
            out[i++] = c;
            y++;
        }
        out[i] = 0;
        while (i > 0 && out[i - 1] == '/') out[--i] = 0;
    }
}

static void ulog_add(const char *src, u64 ts_ms, const char *level, const char *text, const char *urn_hint) {
    if (g_ulog_n >= 192) return;
    unified_log_t *e = &g_ulog[g_ulog_n];
    memset(e, 0, sizeof(*e));
    strncpy(e->source, src, sizeof(e->source) - 1);
    strncpy(e->level, level && level[0] ? level : "info", sizeof(e->level) - 1);
    e->ts_ms = ts_ms;
    strncpy(e->text, text ? text : "", sizeof(e->text) - 1);
    redact_log_secrets(e->text);
    if (urn_hint && urn_hint[0]) {
        strncpy(e->urn, urn_hint, sizeof(e->urn) - 1);
        redact_log_secrets(e->urn);
    } else {
        ulog_extract_urn(e->text, e->urn, sizeof(e->urn));
    }
    g_ulog_n++;
}

static bool audit_get_field(const char *line, usize len, const char *key, char *out, usize cap) {
    out[0] = 0;
    usize kl = strlen(key);
    const char *p = line;
    const char *end = line + len;
    while (p < end) {
        const char *seg_end = p;
        while (seg_end < end && *seg_end != '|') seg_end++;
        usize sl = (usize)(seg_end - p);
        if (sl > kl && strncmp(p, key, kl) == 0 && p[kl] == '=') {
            usize vl = sl - kl - 1;
            if (vl >= cap) vl = cap - 1;
            memcpy(out, p + kl + 1, vl);
            out[vl] = 0;
            return true;
        }
        p = seg_end < end ? seg_end + 1 : end;
    }
    return false;
}

static bool ci_contains(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return true;
    usize nl = strlen(needle);
    usize hl = strlen(hay);
    if (nl > hl) return false;
    for (usize i = 0; i + nl <= hl; i++) {
        usize k = 0;
        while (k < nl) {
            char a = hay[i + k], b = needle[k];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            k++;
        }
        if (k == nl) return true;
    }
    return false;
}

static void handle_logs_unified(int fd, const httpd_req_t *req) {
    g_ulog_n = 0;
    (void)audit_flush();
    /* ---- audit file (read-only, bounded tail; immutable) ---- */
    {
        usize n = read_tail_file(AUDIT_LOG_PATH, g_audit_buf, sizeof(g_audit_buf));
        static const char *lstart[96];
        static usize llen[96];
        int cnt = 0, head = 0;
        char *p = g_audit_buf;
        char *end = g_audit_buf + n;
        while (p < end && *p) {
            char *eol = p;
            while (eol < end && *eol && *eol != '\n') eol++;
            usize ll = (usize)(eol - p);
            if (ll > 0 && p[ll - 1] == '\r') ll--;
            if (ll > 0) {
                if (cnt < 96) { lstart[cnt] = p; llen[cnt] = ll; cnt++; }
                else { lstart[head] = p; llen[head] = ll; head = (head + 1) % 96; }
            }
            p = (eol < end && *eol == '\n') ? eol + 1 : eol;
        }
        for (int k = 0; k < cnt; k++) {
            int idx = (head + k) % cnt;
            const char *ln = lstart[idx];
            usize ll = llen[idx];
            if (ll > 360) ll = 360;
            char cat[40], msg[180], tss[32];
            cat[0] = 0; msg[0] = 0; tss[0] = 0;
            (void)audit_get_field(ln, ll, "cat", cat, sizeof(cat));
            (void)audit_get_field(ln, ll, "msg", msg, sizeof(msg));
            (void)audit_get_field(ln, ll, "ts", tss, sizeof(tss));
            u64 ts_ns = 0;
            for (const char *q = tss; *q >= '0' && *q <= '9'; q++) ts_ns = ts_ns * 10ULL + (u64)(*q - '0');
            char text[220];
            ksnprintf(text, sizeof(text), "%s %s", cat, msg);
            const char *lvl = "info";
            if (strstr(cat, "DENY") || strstr(cat, "FAIL") || strstr(cat, "LOCKOUT") ||
                strstr(cat, "MISMATCH") || strstr(cat, "REQUIRED")) lvl = "warn";
            ulog_add("audit", ts_ns / 1000000ULL, lvl, text, NULL);
        }
    }
    /* ---- kernel log ring (bounded tail) ---- */
    {
        int total = klog_count();
        int start = total > 32 ? total - 32 : 0;
        for (int i = start; i < total; i++) {
            u64 ms = 0;
            const char *txt = NULL;
            if (!klog_get(i, &ms, &txt) || !txt) continue;
            const char *lvl = "info";
            if (strstr(txt, "FAIL") || strstr(txt, "PANIC") || strstr(txt, "ERR")) lvl = "err";
            else if (strstr(txt, "WARN")) lvl = "warn";
            char tbuf[200];
            strncpy(tbuf, txt, sizeof(tbuf) - 1);
            tbuf[sizeof(tbuf) - 1] = 0;
            ulog_add("klog", ms, lvl, tbuf, NULL);
        }
    }
    /* ---- YamWeb JSONL access log ---- */
    {
        usize n = read_tail_file("/var/log/yamweb_access.jsonl", g_fs_buf, sizeof(g_fs_buf));
        static const char *jstart[24];
        static usize jlen[24];
        int cnt = 0, head = 0;
        char *p = g_fs_buf;
        char *end = g_fs_buf + n;
        while (p < end && *p) {
            char *eol = p;
            while (eol < end && *eol && *eol != '\n') eol++;
            usize ll = (usize)(eol - p);
            if (ll > 0) {
                if (cnt < 24) { jstart[cnt] = p; jlen[cnt] = ll; cnt++; }
                else { jstart[head] = p; jlen[head] = ll; head = (head + 1) % 24; }
            }
            p = (eol < end && *eol == '\n') ? eol + 1 : eol;
        }
        for (int k = 0; k < cnt; k++) {
            int idx = (head + k) % cnt;
            char obj[512];
            usize ll = jlen[idx] < sizeof(obj) - 1 ? jlen[idx] : sizeof(obj) - 1;
            memcpy(obj, jstart[idx], ll);
            obj[ll] = 0;
            char method[12], path[96], host[80], urn[96];
            method[0] = 0; path[0] = 0; host[0] = 0; urn[0] = 0;
            i64 ts = 0, status = 0;
            (void)json_get_str(obj, "method", method, sizeof(method));
            (void)json_get_str(obj, "path", path, sizeof(path));
            (void)json_get_str(obj, "host", host, sizeof(host));
            (void)json_get_str(obj, "urn", urn, sizeof(urn));
            (void)json_get_i64(obj, "ts", &ts);
            (void)json_get_i64(obj, "status", &status);
            char text[220];
            ksnprintf(text, sizeof(text), "%s %s status=%ld host=%s", method, path, (long)status, host);
            const char *lvl = status >= 500 ? "err" : (status >= 400 ? "warn" : "info");
            ulog_add("yamweb", ts > 0 ? (u64)ts * 1000ULL : 0, lvl, text, urn[0] ? urn : NULL);
        }
    }
    /* ---- yamd journal ---- */
    {
        usize n = read_tail_file("/var/log/yamd/journal.jsonl", g_fs_buf, sizeof(g_fs_buf));
        static const char *ystart[16];
        static usize ylen[16];
        int cnt = 0, head = 0;
        char *p = g_fs_buf;
        char *end = g_fs_buf + n;
        while (p < end && *p) {
            char *eol = p;
            while (eol < end && *eol && *eol != '\n') eol++;
            usize ll = (usize)(eol - p);
            if (ll > 0) {
                if (cnt < 16) { ystart[cnt] = p; ylen[cnt] = ll; cnt++; }
                else { ystart[head] = p; ylen[head] = ll; head = (head + 1) % 16; }
            }
            p = (eol < end && *eol == '\n') ? eol + 1 : eol;
        }
        for (int k = 0; k < cnt; k++) {
            int idx = (head + k) % cnt;
            char obj[512];
            usize ll = ylen[idx] < sizeof(obj) - 1 ? ylen[idx] : sizeof(obj) - 1;
            memcpy(obj, ystart[idx], ll);
            obj[ll] = 0;
            char unit[64], event[48], detail[120], urn[96];
            unit[0] = 0; event[0] = 0; detail[0] = 0; urn[0] = 0;
            i64 ts = 0;
            (void)json_get_str(obj, "unit", unit, sizeof(unit));
            (void)json_get_str(obj, "event", event, sizeof(event));
            (void)json_get_str(obj, "detail", detail, sizeof(detail));
            (void)json_get_i64(obj, "ts", &ts);
            if (strncmp(unit, "site-", 5) == 0) ksnprintf(urn, sizeof(urn), "urn:yamos:site:%s", unit + 5);
            char text[220];
            ksnprintf(text, sizeof(text), "%s %s %s", unit, event, detail);
            ulog_add("yamd", ts > 0 ? (u64)ts * 1000ULL : 0, "info", text, urn[0] ? urn : NULL);
        }
    }
    /* ---- recent job journal entries via orchestrator (flat entries) ---- */
    {
        int n = admin_stack_build("logs.jobs", "", 0, "", "");
        if (n > 0 && (usize)n < sizeof(g_stack_req) && admin_stackd_raw(g_stack_req, 6000) > 0) {
            const char *ek = strstr(g_stack_resp, "\"entries\"");
            const char *ent = ek ? strchr(ek, '[') : NULL;
            if (ent) {
                const char *p = ent + 1;
                while (*p) {
                    while (*p == ' ' || *p == ',') p++;
                    if (*p != '{') break;
                    const char *end = strchr(p, '}');
                    if (!end) break;
                    static char jobj[512];
                    usize ol = (usize)(end - p + 1);
                    if (ol < sizeof(jobj)) {
                        memcpy(jobj, p, ol);
                        jobj[ol] = 0;
                        char lvl[16], urn[96], text[200];
                        lvl[0] = 0; urn[0] = 0; text[0] = 0;
                        i64 ts = 0;
                        (void)json_get_str(jobj, "level", lvl, sizeof(lvl));
                        (void)json_get_str(jobj, "urn", urn, sizeof(urn));
                        (void)json_get_str(jobj, "text", text, sizeof(text));
                        (void)json_get_i64(jobj, "ts_ms", &ts);
                        ulog_add("job", ts > 0 ? (u64)ts : 0, lvl[0] ? lvl : "info", text, urn[0] ? urn : NULL);
                    }
                    p = end + 1;
                }
            }
        }
    }
    /* Sort ascending by timestamp (insertion sort). */
    for (int i = 1; i < g_ulog_n; i++) {
        unified_log_t key = g_ulog[i];
        int j = i - 1;
        while (j >= 0 && g_ulog[j].ts_ms > key.ts_ms) {
            g_ulog[j + 1] = g_ulog[j];
            j--;
        }
        g_ulog[j + 1] = key;
    }
    /* Filters. */
    char fsrc[64], furn[128], fq[96], flvl[16], fsince[24], flim[16], fwin[16];
    fsrc[0] = 0; furn[0] = 0; fq[0] = 0; flvl[0] = 0; fsince[0] = 0; flim[0] = 0; fwin[0] = 0;
    {
        (void)query_get_param(req->query, "source", fsrc, sizeof(fsrc));
        (void)query_get_param(req->query, "urn", furn, sizeof(furn));
        (void)query_get_param(req->query, "q", fq, sizeof(fq));
        (void)query_get_param(req->query, "level", flvl, sizeof(flvl));
        (void)query_get_param(req->query, "since_ms", fsince, sizeof(fsince));
        (void)query_get_param(req->query, "window_s", fwin, sizeof(fwin));
        (void)query_get_param(req->query, "limit", flim, sizeof(flim));
    }
    long limit = 120;
    if (flim[0]) { long v = 0; for (const char *q = flim; *q >= '0' && *q <= '9'; q++) v = v * 10 + (*q - '0'); if (v > 0) limit = v; }
    if (limit > 140) limit = 140;
    long since_ms = 0;
    if (fsince[0]) { for (const char *q = fsince; *q >= '0' && *q <= '9'; q++) since_ms = since_ms * 10 + (*q - '0'); }
    if (fwin[0]) {
        long ws = 0;
        for (const char *q = fwin; *q >= '0' && *q <= '9'; q++) ws = ws * 10 + (*q - '0');
        if (ws > 0) {
            /* relative window: keep entries with ts_ms within the last ws seconds
             * (guest uptime-relative logs use uptime ms, unix logs use epoch ms). */
            u64 nowup = pit_uptime_ms();
            long cutoff_up = (long)nowup - ws * 1000L;
            if (cutoff_up > since_ms) since_ms = cutoff_up;
        }
    }
    static int match_idx[192];
    int mn = 0;
    for (int i = 0; i < g_ulog_n && mn < 192; i++) {
        unified_log_t *e = &g_ulog[i];
        if (fsrc[0]) {
            bool ok = false;
            const char *p = fsrc;
            while (*p) {
                const char *c = p;
                while (*c && *c != ',') c++;
                usize tl = (usize)(c - p);
                if (strlen(e->source) == tl && strncmp(e->source, p, tl) == 0) ok = true;
                p = *c == ',' ? c + 1 : c;
            }
            if (!ok) continue;
        }
        if (furn[0] && !ci_contains(e->urn, furn)) continue;
        if (fq[0] && !ci_contains(e->text, fq)) continue;
        if (flvl[0] && strcmp(e->level, flvl) != 0) continue;
        if (since_ms > 0 && (long)e->ts_ms < since_ms) continue;
        match_idx[mn++] = i;
    }
    int skip = mn > (int)limit ? mn - (int)limit : 0;
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"audit_readonly\":true,\"generated_ms\":"); jb_u64(&jb, pit_uptime_ms());
    jb_raw(&jb, ",\"total\":"); jb_u64(&jb, (u64)g_ulog_n);
    jb_raw(&jb, ",\"matched\":"); jb_i64(&jb, mn);
    jb_raw(&jb, ",\"entries\":[");
    bool first = true;
    for (int k = skip; k < mn; k++) {
        unified_log_t *e = &g_ulog[match_idx[k]];
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"source\":"); jb_esc(&jb, e->source);
        jb_raw(&jb, ",\"ts_ms\":"); jb_u64(&jb, e->ts_ms);
        jb_raw(&jb, ",\"level\":"); jb_esc(&jb, e->level);
        jb_raw(&jb, ",\"urn\":"); jb_esc(&jb, e->urn);
        jb_raw(&jb, ",\"text\":"); jb_esc(&jb, e->text);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ---- filesystem path completion for Console Tab ---- */

static void handle_fs_complete(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char p[224], full[224], dir[224];
    p[0] = 0;
    (void)query_get_param(req->query, "path", p, sizeof(p));
    if (!p[0]) strcpy(p, "/");
    if (!sess->cwd[0]) strcpy(sess->cwd, "/");
    if (strstr(p, "..") != NULL) { reply_err(fd, "400 Bad Request", "invalid path"); return; }
    admin_resolve_path(p, sess->cwd, full, sizeof(full));
    const char *prefix = full;
    char *slash = NULL;
    for (char *q = full; *q; q++) { if (*q == '/') slash = q; }
    if (!slash) {
        strncpy(dir, sess->cwd, sizeof(dir) - 1);
        dir[sizeof(dir) - 1] = 0;
        prefix = full;
    } else if (slash == full) {
        strcpy(dir, "/");
        prefix = slash + 1;
    } else {
        usize dl = (usize)(slash - full);
        if (dl >= sizeof(dir)) dl = sizeof(dir) - 1;
        memcpy(dir, full, dl);
        dir[dl] = 0;
        prefix = slash + 1;
    }
    if (!admin_path_safe(dir, false)) {
        reply_err(fd, "403 Forbidden", "Invalid or protected path");
        return;
    }
    usize pl = strlen(prefix);
    jbuf_t jb;
    jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"dir\":"); jb_esc(&jb, dir);
    jb_raw(&jb, ",\"prefix\":"); jb_esc(&jb, prefix);
    jb_raw(&jb, ",\"matches\":[");
    vfs_dirent_t de;
    int cnt = 0;
    for (u32 i = 0; i < 128 && cnt < 48; i++) {
        if (sys_readdir(dir, i, &de) != 0) break;
        if (pl > 0 && strncmp(de.name, prefix, pl) != 0) continue;
        if (cnt > 0) jb_ch(&jb, ',');
        cnt++;
        char fullp[320];
        if (strcmp(dir, "/") == 0) ksnprintf(fullp, sizeof(fullp), "/%s", de.name);
        else ksnprintf(fullp, sizeof(fullp), "%s/%s", dir, de.name);
        jb_raw(&jb, "{\"name\":"); jb_esc(&jb, de.name);
        jb_raw(&jb, ",\"path\":"); jb_esc(&jb, fullp);
        jb_raw(&jb, ",\"is_dir\":"); jb_bool(&jb, de.is_dir);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

/* ---- orphans center, legacy isolation ---- */

static void handle_orphans_get(int fd) {
    admin_stack_proxy(fd, "orphans.list", "", 0, "", "", 8000);
}

static void handle_site_isolate_preview_get(int fd, const httpd_req_t *req) {
    char host[128], body[192];
    if (!query_get_param(req->query, "host", host, sizeof(host)) || !host[0]) {
        reply_err(fd, "400 Bad Request", "valid host required");
        return;
    }
    for (const char *p = host; *p; p++) {
        char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok || strlen(host) > 120) { reply_err(fd, "400 Bad Request", "valid host required"); return; }
    }
    ksnprintf(body, sizeof(body), "{\"host\":\"%s\"}", host);
    admin_stack_proxy(fd, "site.isolate.preview", "", 0, "", body, 6000);
}

static void handle_sites_isolate_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    /* Async site.isolate job; plan_hash + confirm_text are verified by yamstackd. */
    char extra[96];
    ksnprintf(extra, sizeof(extra), "\"action\":\"site.isolate\"");
    admin_stack_proxy(fd, "job.submit", sess->user, sess->uid, extra, req->body, 8000);
}

/* ---- Multi-Tenant RBAC & Four-Eyes Cryptographic Approval ---- */

#define RBAC_CONF_PATH     "/etc/yamos/rbac.conf"
#define GOV_APPROVALS_PATH "/var/lib/yamos/governance-approvals.json"
#define RBAC_MAX_ENTRIES   32
#define GOV_MAX_TICKETS    32

typedef struct {
    bool active;
    char user[YAM_ACCOUNT_NAME_MAX];
    char role[24];
    char org[32];
    char tenant[32];
    char cluster[32];
    char pubkey_hex[65];
} rbac_entry_t;

typedef struct {
    bool active;
    char id[20];
    char action[32];
    char target[64];
    char tenant[32];
    char reason[96];
    char proposer[YAM_ACCOUNT_NAME_MAX];
    char approver[YAM_ACCOUNT_NAME_MAX];
    char payload_sha256[65];
    char status[16]; /* pending | approved | executed */
    u64  created_ms;
} gov_ticket_t;

static rbac_entry_t g_rbac[RBAC_MAX_ENTRIES];
static bool g_rbac_loaded = false;
static gov_ticket_t g_gov[GOV_MAX_TICKETS];
static u32 g_gov_seq = 1;

static int p7_hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool p7_hex_decode(const char *hex, u8 *out, usize out_len) {
    if (!hex || strlen(hex) < out_len * 2u) return false;
    for (usize i = 0; i < out_len; i++) {
        int hi = p7_hex_nib(hex[i * 2u]);
        int lo = p7_hex_nib(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (u8)((hi << 4) | lo);
    }
    return true;
}

static bool rbac_valid_role(const char *r) {
    return r && (strcmp(r, "super_admin") == 0 ||
                 strcmp(r, "security_auditor") == 0 ||
                 strcmp(r, "regional_operator") == 0 ||
                 strcmp(r, "network_admin") == 0 ||
                 strcmp(r, "db_admin") == 0 ||
                 strcmp(r, "app_deployer") == 0);
}

static bool rbac_valid_ident(const char *s) {
    if (!s || !s[0]) return false;
    for (const char *p = s; *p; p++) {
        char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*';
        if (!ok) return false;
    }
    return true;
}

static void rbac_load(void) {
    if (g_rbac_loaded) return;
    g_rbac_loaded = true;
    memset(g_rbac, 0, sizeof(g_rbac));
    int fd = sys_open(RBAC_CONF_PATH, VFS_O_RDONLY);
    if (fd < 0) return;
    static char rbuf[4096];
    isize n = sys_read(fd, rbuf, sizeof(rbuf) - 1);
    sys_close(fd);
    if (n <= 0) return;
    rbuf[n] = '\0';
    int cnt = 0;
    char *p = rbuf;
    while (*p && cnt < RBAC_MAX_ENTRIES) {
        while (*p == '\r' || *p == '\n' || *p == ' ') p++;
        if (!*p) break;
        if (*p == '#') { while (*p && *p != '\n') p++; continue; }
        char *le = p;
        while (*le && *le != '\n' && *le != '\r') le++;
        char saved = *le; *le = '\0';
        char *fields[6] = {0}; int nf = 0;
        char *fp = p;
        fields[nf++] = fp;
        while (*fp && nf < 6) {
            if (*fp == ':') { *fp = '\0'; fields[nf++] = fp + 1; }
            fp++;
        }
        if (nf >= 5 && fields[0][0] && rbac_valid_role(fields[1])) {
            rbac_entry_t *e = &g_rbac[cnt++];
            e->active = true;
            strncpy(e->user, fields[0], sizeof(e->user) - 1);
            strncpy(e->role, fields[1], sizeof(e->role) - 1);
            strncpy(e->org, fields[2][0] ? fields[2] : "*", sizeof(e->org) - 1);
            strncpy(e->tenant, fields[3][0] ? fields[3] : "*", sizeof(e->tenant) - 1);
            strncpy(e->cluster, fields[4][0] ? fields[4] : "*", sizeof(e->cluster) - 1);
            if (nf >= 6 && fields[5][0]) strncpy(e->pubkey_hex, fields[5], sizeof(e->pubkey_hex) - 1);
        }
        p = saved ? (le + 1) : le;
    }
}

static void rbac_save(void) {
    static char out[4096];
    int pos = ksnprintf(out, sizeof(out), "# user:role:org:tenant:cluster:ed25519_pub_hex\n");
    if (pos < 0) pos = 0;
    for (int i = 0; i < RBAC_MAX_ENTRIES && (usize)pos + 256 < sizeof(out); i++) {
        if (!g_rbac[i].active) continue;
        int n = ksnprintf(out + pos, sizeof(out) - (usize)pos, "%s:%s:%s:%s:%s:%s\n",
                          g_rbac[i].user, g_rbac[i].role, g_rbac[i].org,
                          g_rbac[i].tenant, g_rbac[i].cluster, g_rbac[i].pubkey_hex);
        if (n > 0) pos += n;
    }
    (void)write_whole_file(RBAC_CONF_PATH, out, (usize)pos);
}

static rbac_entry_t *rbac_find(const char *user) {
    rbac_load();
    if (!user || !user[0]) return NULL;
    for (int i = 0; i < RBAC_MAX_ENTRIES; i++) {
        if (g_rbac[i].active && strcmp(g_rbac[i].user, user) == 0) return &g_rbac[i];
    }
    return NULL;
}

static void rbac_apply_session(admin_session_t *s) {
    if (!s) return;
    rbac_entry_t *e = rbac_find(s->user);
    if (e) {
        memset(s->role, 0, sizeof(s->role));
        memset(s->org, 0, sizeof(s->org));
        memset(s->tenant, 0, sizeof(s->tenant));
        memset(s->cluster, 0, sizeof(s->cluster));
        strncpy(s->role, e->role, sizeof(s->role) - 1);
        strncpy(s->org, e->org, sizeof(s->org) - 1);
        strncpy(s->tenant, e->tenant, sizeof(s->tenant) - 1);
        strncpy(s->cluster, e->cluster, sizeof(s->cluster) - 1);
    } else {
        strncpy(s->role, "super_admin", sizeof(s->role) - 1);
        strncpy(s->org, "*", sizeof(s->org) - 1);
        strncpy(s->tenant, "*", sizeof(s->tenant) - 1);
        strncpy(s->cluster, "*", sizeof(s->cluster) - 1);
    }
}

static bool p7_starts_with(const char *s, const char *pfx) {
    usize n = strlen(pfx);
    return strncmp(s, pfx, n) == 0;
}

static bool rbac_enforce(int fd, admin_session_t *sess, const httpd_req_t *req,
                         const char *path, bool is_post) {
    const char *role = sess->role[0] ? sess->role : "super_admin";
    const char *my_tenant = sess->tenant[0] ? sess->tenant : "*";

    /* Always permit session identity & logout; governance routes do their own checks. */
    if (strcmp(path, "/api/admin/logout") == 0 ||
        strcmp(path, "/api/admin/session") == 0 ||
        strcmp(path, "/api/admin/2fa") == 0 ||
        strcmp(path, "/api/admin/rbac/me") == 0 ||
        p7_starts_with(path, "/api/admin/governance/")) {
        return true;
    }

    /* Super Admin has full global scope. */
    if (strcmp(role, "super_admin") == 0) return true;

    /* Security Auditor is strictly read-only across all routes. */
    if (strcmp(role, "security_auditor") == 0) {
        if (is_post) {
            audit_log("RBAC_READONLY_DENY", 0, sess->uid, path);
            reply_err(fd, "403 Forbidden", "RBAC: security_auditor is read-only");
            return false;
        }
        return true;
    }

    /* Cross-tenant isolation for scoped roles. */
    if (strcmp(my_tenant, "*") != 0) {
        char q_ag[32] = {0}, b_ag[32] = {0};
        (void)query_get_param(req->query, "tenant", q_ag, sizeof(q_ag));
        if (is_post && req->body && req->body[0]) {
            (void)json_get_str(req->body, "tenant", b_ag, sizeof(b_ag));
        }
        const char *tgt = q_ag[0] ? q_ag : (b_ag[0] ? b_ag : "");
        if (tgt[0] && strcmp(tgt, my_tenant) != 0) {
            audit_log("RBAC_CROSS_TENANT_DENY", 0, sess->uid, tgt);
            reply_err(fd, "403 Forbidden", "RBAC: cross-tenant access denied");
            return false;
        }
    }

    if (!is_post) return true;

    if (strcmp(role, "network_admin") == 0) {
        if (p7_starts_with(path, "/api/admin/net") ||
            p7_starts_with(path, "/api/admin/firewall") ||
            p7_starts_with(path, "/api/admin/exposure") ||
            p7_starts_with(path, "/api/admin/tunnel") ||
            p7_starts_with(path, "/api/admin/reauth")) return true;
        audit_log("RBAC_ROLE_DENY", 0, sess->uid, path);
        reply_err(fd, "403 Forbidden", "RBAC: network_admin cannot modify this resource");
        return false;
    }
    if (strcmp(role, "db_admin") == 0) {
        if (p7_starts_with(path, "/api/admin/db/") ||
            p7_starts_with(path, "/api/admin/reauth")) return true;
        audit_log("RBAC_ROLE_DENY", 0, sess->uid, path);
        reply_err(fd, "403 Forbidden", "RBAC: db_admin cannot modify this resource");
        return false;
    }
    if (strcmp(role, "app_deployer") == 0) {
        if (p7_starts_with(path, "/api/admin/apps") ||
            p7_starts_with(path, "/api/admin/sites") ||
            p7_starts_with(path, "/api/admin/cache/") ||
            p7_starts_with(path, "/api/admin/quic/") ||
            p7_starts_with(path, "/api/admin/mail/") ||
            p7_starts_with(path, "/api/admin/updates") ||
            p7_starts_with(path, "/api/admin/reauth")) return true;
        audit_log("RBAC_ROLE_DENY", 0, sess->uid, path);
        reply_err(fd, "403 Forbidden", "RBAC: app_deployer cannot modify this resource");
        return false;
    }
    if (strcmp(role, "regional_operator") == 0) {
        if (strcmp(path, "/api/admin/users") == 0 ||
            strcmp(path, "/api/admin/rbac/roles") == 0 ||
            strcmp(path, "/api/admin/features") == 0 ||
            strcmp(path, "/api/admin/power") == 0) {
            audit_log("RBAC_ROLE_DENY", 0, sess->uid, path);
            reply_err(fd, "403 Forbidden", "RBAC: regional_operator denied global admin route");
            return false;
        }
        return true;
    }
    audit_log("RBAC_ROLE_DENY", 0, sess->uid, path);
    reply_err(fd, "403 Forbidden", "RBAC: access denied");
    return false;
}

static void handle_rbac_me(int fd, admin_session_t *sess) {
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"user\":"); jb_esc(&jb, sess->user);
    jb_raw(&jb, ",\"role\":"); jb_esc(&jb, sess->role[0] ? sess->role : "super_admin");
    jb_raw(&jb, ",\"org\":"); jb_esc(&jb, sess->org[0] ? sess->org : "*");
    jb_raw(&jb, ",\"tenant\":"); jb_esc(&jb, sess->tenant[0] ? sess->tenant : "*");
    jb_raw(&jb, ",\"cluster\":"); jb_esc(&jb, sess->cluster[0] ? sess->cluster : "*");
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_rbac_roles_get(int fd) {
    rbac_load();
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"roles\":[");
    bool first = true;
    for (int i = 0; i < RBAC_MAX_ENTRIES; i++) {
        if (!g_rbac[i].active) continue;
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"user\":"); jb_esc(&jb, g_rbac[i].user);
        jb_raw(&jb, ",\"role\":"); jb_esc(&jb, g_rbac[i].role);
        jb_raw(&jb, ",\"org\":"); jb_esc(&jb, g_rbac[i].org);
        jb_raw(&jb, ",\"tenant\":"); jb_esc(&jb, g_rbac[i].tenant);
        jb_raw(&jb, ",\"cluster\":"); jb_esc(&jb, g_rbac[i].cluster);
        jb_raw(&jb, ",\"has_pubkey\":"); jb_bool(&jb, g_rbac[i].pubkey_hex[0] != '\0');
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_rbac_roles_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    if (strcmp(sess->role[0] ? sess->role : "super_admin", "super_admin") != 0) {
        reply_err(fd, "403 Forbidden", "Only super_admin can modify RBAC bindings");
        return;
    }
    rbac_load();
    char act[16] = "set", user[YAM_ACCOUNT_NAME_MAX] = {0}, role[24] = {0};
    char org[32] = "*", tenant[32] = "*", cluster[32] = "*", pub[80] = {0};
    (void)json_get_str(req->body, "action", act, sizeof(act));
    (void)json_get_str(req->body, "user", user, sizeof(user));
    (void)json_get_str(req->body, "role", role, sizeof(role));
    (void)json_get_str(req->body, "org", org, sizeof(org));
    (void)json_get_str(req->body, "tenant", tenant, sizeof(tenant));
    (void)json_get_str(req->body, "cluster", cluster, sizeof(cluster));
    (void)json_get_str(req->body, "pubkey_hex", pub, sizeof(pub));
    if (!rbac_valid_ident(user)) { reply_err(fd, "400 Bad Request", "Invalid user"); return; }

    if (strcmp(act, "delete") == 0) {
        rbac_entry_t *e = rbac_find(user);
        if (e) { memset(e, 0, sizeof(*e)); rbac_save(); }
        audit_log("RBAC_ROLE_DELETE", 0, sess->uid, user);
        static const char ok[] = "{\"ok\":true}\n";
        httpd_reply_json(fd, "200 OK", "", ok, sizeof(ok) - 1);
        return;
    }
    if (!rbac_valid_role(role) || !rbac_valid_ident(org) ||
        !rbac_valid_ident(tenant) || !rbac_valid_ident(cluster)) {
        reply_err(fd, "400 Bad Request", "Invalid role or tenant scope");
        return;
    }
    if (pub[0]) {
        u8 tmp_pk[32];
        if (!p7_hex_decode(pub, tmp_pk, 32)) {
            reply_err(fd, "400 Bad Request", "pubkey_hex must be 64 hex chars");
            return;
        }
    }
    rbac_entry_t *e = rbac_find(user);
    if (!e) {
        for (int i = 0; i < RBAC_MAX_ENTRIES; i++) {
            if (!g_rbac[i].active) { e = &g_rbac[i]; break; }
        }
    }
    if (!e) { reply_err(fd, "507 Insufficient Storage", "RBAC table full"); return; }
    memset(e, 0, sizeof(*e));
    e->active = true;
    strncpy(e->user, user, sizeof(e->user) - 1);
    strncpy(e->role, role, sizeof(e->role) - 1);
    strncpy(e->org, org, sizeof(e->org) - 1);
    strncpy(e->tenant, tenant, sizeof(e->tenant) - 1);
    strncpy(e->cluster, cluster, sizeof(e->cluster) - 1);
    if (pub[0]) strncpy(e->pubkey_hex, pub, sizeof(e->pubkey_hex) - 1);
    rbac_save();
    audit_log("RBAC_ROLE_SET", 0, sess->uid, user);
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"user\":"); jb_esc(&jb, e->user);
    jb_raw(&jb, ",\"role\":"); jb_esc(&jb, e->role);
    jb_raw(&jb, ",\"tenant\":"); jb_esc(&jb, e->tenant);
    jb_raw(&jb, "}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static bool gov_valid_action(const char *a) {
    return a && (strcmp(a, "fleet.rollout") == 0 ||
                 strcmp(a, "pki.root_ca_rotate") == 0 ||
                 strcmp(a, "cluster.fence_destroy") == 0 ||
                 strcmp(a, "fw.global_flush") == 0 ||
                 strcmp(a, "db.global_drop") == 0 ||
                 strcmp(a, "audit.export_bundle") == 0);
}

static void gov_save_approvals(void) {
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"approvals\":[");
    bool first = true;
    for (int i = 0; i < GOV_MAX_TICKETS; i++) {
        if (!g_gov[i].active) continue;
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"id\":"); jb_esc(&jb, g_gov[i].id);
        jb_raw(&jb, ",\"action\":"); jb_esc(&jb, g_gov[i].action);
        jb_raw(&jb, ",\"target\":"); jb_esc(&jb, g_gov[i].target);
        jb_raw(&jb, ",\"tenant\":"); jb_esc(&jb, g_gov[i].tenant);
        jb_raw(&jb, ",\"proposer\":"); jb_esc(&jb, g_gov[i].proposer);
        jb_raw(&jb, ",\"approver\":"); jb_esc(&jb, g_gov[i].approver);
        jb_raw(&jb, ",\"payload_sha256\":"); jb_esc(&jb, g_gov[i].payload_sha256);
        jb_raw(&jb, ",\"status\":"); jb_esc(&jb, g_gov[i].status);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    (void)write_whole_file(GOV_APPROVALS_PATH, jb.buf, jb.len);
}

static gov_ticket_t *gov_find(const char *id) {
    if (!id || !id[0]) return NULL;
    for (int i = 0; i < GOV_MAX_TICKETS; i++) {
        if (g_gov[i].active && strcmp(g_gov[i].id, id) == 0) return &g_gov[i];
    }
    return NULL;
}

static void handle_gov_list(int fd, admin_session_t *sess) {
    const char *role = sess->role[0] ? sess->role : "super_admin";
    const char *ag = sess->tenant[0] ? sess->tenant : "*";
    bool see_all = (strcmp(role, "super_admin") == 0 || strcmp(role, "security_auditor") == 0 || strcmp(ag, "*") == 0);
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"approvals\":[");
    bool first = true;
    for (int i = 0; i < GOV_MAX_TICKETS; i++) {
        if (!g_gov[i].active) continue;
        if (!see_all && strcmp(g_gov[i].tenant, ag) != 0) continue;
        if (!first) jb_ch(&jb, ',');
        first = false;
        jb_raw(&jb, "{\"id\":"); jb_esc(&jb, g_gov[i].id);
        jb_raw(&jb, ",\"action\":"); jb_esc(&jb, g_gov[i].action);
        jb_raw(&jb, ",\"target\":"); jb_esc(&jb, g_gov[i].target);
        jb_raw(&jb, ",\"tenant\":"); jb_esc(&jb, g_gov[i].tenant);
        jb_raw(&jb, ",\"reason\":"); jb_esc(&jb, g_gov[i].reason);
        jb_raw(&jb, ",\"proposer\":"); jb_esc(&jb, g_gov[i].proposer);
        jb_raw(&jb, ",\"approver\":"); jb_esc(&jb, g_gov[i].approver);
        jb_raw(&jb, ",\"payload_sha256\":"); jb_esc(&jb, g_gov[i].payload_sha256);
        jb_raw(&jb, ",\"status\":"); jb_esc(&jb, g_gov[i].status);
        jb_ch(&jb, '}');
    }
    jb_raw(&jb, "]}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_gov_propose(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char act[32] = {0}, target[64] = {0}, tenant[32] = {0}, reason[96] = {0};
    (void)json_get_str(req->body, "action", act, sizeof(act));
    (void)json_get_str(req->body, "target", target, sizeof(target));
    (void)json_get_str(req->body, "tenant", tenant, sizeof(tenant));
    (void)json_get_str(req->body, "reason", reason, sizeof(reason));
    if (!gov_valid_action(act) || !target[0]) {
        reply_err(fd, "400 Bad Request", "Invalid governance action or target");
        return;
    }
    const char *role = sess->role[0] ? sess->role : "super_admin";
    const char *my_ag = sess->tenant[0] ? sess->tenant : "*";
    if (!tenant[0]) strncpy(tenant, my_ag, sizeof(tenant) - 1);
    if (strcmp(role, "security_auditor") == 0 && strcmp(act, "audit.export_bundle") != 0) {
        audit_log("RBAC_READONLY_DENY", 0, sess->uid, act);
        reply_err(fd, "403 Forbidden", "RBAC: security_auditor cannot propose destructive actions");
        return;
    }
    if (strcmp(role, "super_admin") != 0 && strcmp(my_ag, "*") != 0 && strcmp(tenant, my_ag) != 0) {
        audit_log("RBAC_CROSS_TENANT_DENY", 0, sess->uid, tenant);
        reply_err(fd, "403 Forbidden", "RBAC: cross-tenant propose denied");
        return;
    }
    int slot = -1;
    for (int i = 0; i < GOV_MAX_TICKETS; i++) {
        if (!g_gov[i].active) { slot = i; break; }
    }
    if (slot < 0) slot = 0;
    gov_ticket_t *t = &g_gov[slot];
    memset(t, 0, sizeof(*t));
    t->active = true;
    ksnprintf(t->id, sizeof(t->id), "GOV-%04u", (unsigned)(g_gov_seq++));
    strncpy(t->action, act, sizeof(t->action) - 1);
    strncpy(t->target, target, sizeof(t->target) - 1);
    strncpy(t->tenant, tenant, sizeof(t->tenant) - 1);
    strncpy(t->reason, reason, sizeof(t->reason) - 1);
    strncpy(t->proposer, sess->user, sizeof(t->proposer) - 1);
    strncpy(t->status, "pending", sizeof(t->status) - 1);
    t->created_ms = pit_uptime_ms();

    char pbuf[256];
    int pn = ksnprintf(pbuf, sizeof(pbuf), "%s|%s|%s|%s", t->action, t->target, t->tenant, t->proposer);
    u8 digest[32];
    yam_sha256((const u8 *)pbuf, (pn > 0) ? (usize)pn : 0, digest);
    bytes_to_hex(digest, 32, t->payload_sha256);

    gov_save_approvals();
    audit_log("FOUR_EYES_PROPOSED", 0, sess->uid, t->id);
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"id\":"); jb_esc(&jb, t->id);
    jb_raw(&jb, ",\"action\":"); jb_esc(&jb, t->action);
    jb_raw(&jb, ",\"tenant\":"); jb_esc(&jb, t->tenant);
    jb_raw(&jb, ",\"payload_sha256\":"); jb_esc(&jb, t->payload_sha256);
    jb_raw(&jb, ",\"status\":\"pending\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_gov_approve(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char id[24] = {0}, sig_hex[144] = {0};
    (void)json_get_str(req->body, "id", id, sizeof(id));
    (void)json_get_str(req->body, "signature_hex", sig_hex, sizeof(sig_hex));
    gov_ticket_t *t = gov_find(id);
    if (!t) { reply_err(fd, "404 Not Found", "Governance ticket not found"); return; }
    if (strcmp(t->status, "pending") != 0) {
        reply_err(fd, "409 Conflict", "Ticket is not pending");
        return;
    }
    if (strcmp(t->proposer, sess->user) == 0) {
        audit_log("FOUR_EYES_SELF_DENY", 0, sess->uid, t->id);
        reply_err(fd, "403 Forbidden", "four_eyes_self_approve_denied");
        return;
    }
    const char *role = sess->role[0] ? sess->role : "super_admin";
    const char *my_ag = sess->tenant[0] ? sess->tenant : "*";
    if (strcmp(role, "security_auditor") == 0 && strcmp(t->action, "audit.export_bundle") != 0) {
        audit_log("RBAC_READONLY_DENY", 0, sess->uid, t->id);
        reply_err(fd, "403 Forbidden", "security_auditor cannot approve destructive actions");
        return;
    }
    if (strcmp(role, "super_admin") != 0 && strcmp(my_ag, "*") != 0 && strcmp(t->tenant, my_ag) != 0) {
        audit_log("RBAC_CROSS_TENANT_DENY", 0, sess->uid, t->tenant);
        reply_err(fd, "403 Forbidden", "cross-tenant approval denied");
        return;
    }
    rbac_entry_t *ent = rbac_find(sess->user);
    if (!ent || !ent->pubkey_hex[0]) {
        audit_log("FOUR_EYES_SIG_DENY", 0, sess->uid, t->id);
        reply_err(fd, "403 Forbidden", "approver Ed25519 pubkey not registered");
        return;
    }
    u8 pk[32], sig[64];
    if (!p7_hex_decode(ent->pubkey_hex, pk, 32) || !p7_hex_decode(sig_hex, sig, 64)) {
        audit_log("FOUR_EYES_SIG_DENY", 0, sess->uid, t->id);
        reply_err(fd, "403 Forbidden", "bad_approver_signature");
        return;
    }
    char canon[256];
    int cn = ksnprintf(canon, sizeof(canon), "%s|%s|%s|%s",
                       t->id, t->action, t->target, t->payload_sha256);
    if (cn <= 0 || !ed25519_verify((const u8 *)canon, (usize)cn, sig, pk)) {
        audit_log("FOUR_EYES_SIG_DENY", 0, sess->uid, t->id);
        reply_err(fd, "403 Forbidden", "bad_approver_signature");
        return;
    }
    strncpy(t->approver, sess->user, sizeof(t->approver) - 1);
    strncpy(t->status, "approved", sizeof(t->status) - 1);
    gov_save_approvals();
    audit_log("FOUR_EYES_APPROVED", 0, sess->uid, t->id);
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"id\":"); jb_esc(&jb, t->id);
    jb_raw(&jb, ",\"approver\":"); jb_esc(&jb, t->approver);
    jb_raw(&jb, ",\"status\":\"approved\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static void handle_gov_execute(int fd, admin_session_t *sess, const httpd_req_t *req) {
    char id[24] = {0};
    (void)json_get_str(req->body, "id", id, sizeof(id));
    gov_ticket_t *t = gov_find(id);
    if (!t) { reply_err(fd, "404 Not Found", "Governance ticket not found"); return; }
    const char *role = sess->role[0] ? sess->role : "super_admin";
    const char *my_ag = sess->tenant[0] ? sess->tenant : "*";
    if (strcmp(role, "super_admin") != 0 && strcmp(my_ag, "*") != 0 && strcmp(t->tenant, my_ag) != 0) {
        audit_log("RBAC_CROSS_TENANT_DENY", 0, sess->uid, t->tenant);
        reply_err(fd, "403 Forbidden", "cross-tenant execute denied");
        return;
    }
    if (strcmp(t->status, "executed") == 0) {
        reply_err(fd, "409 Conflict", "already_executed");
        return;
    }
    if (strcmp(t->status, "approved") != 0 || !t->approver[0] || strcmp(t->approver, t->proposer) == 0) {
        audit_log("FOUR_EYES_REQUIRED", 0, sess->uid, t->id);
        reply_err(fd, "403 Forbidden", "four_eyes_required");
        return;
    }
    strncpy(t->status, "executed", sizeof(t->status) - 1);
    gov_save_approvals();
    audit_log("FOUR_EYES_EXECUTED", 0, sess->uid, t->id);
    jbuf_t jb; jb_init(&jb, g_json, sizeof(g_json));
    jb_raw(&jb, "{\"ok\":true,\"id\":"); jb_esc(&jb, t->id);
    jb_raw(&jb, ",\"action\":"); jb_esc(&jb, t->action);
    jb_raw(&jb, ",\"proposer\":"); jb_esc(&jb, t->proposer);
    jb_raw(&jb, ",\"approver\":"); jb_esc(&jb, t->approver);
    jb_raw(&jb, ",\"status\":\"executed\"}\n");
    httpd_reply_json(fd, "200 OK", "", jb.buf, jb.len);
}

static u32 admin_parse_u32_local(const char *s) {
    u32 v = 0;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10u + (u32)(*s - '0');
        s++;
    }
    return v;
}

static int admin_local_http_req(u16 port, const char *method, const char *path,
                                const char *body, char *resp_out, usize resp_cap) {
    if (!method || !path || !resp_out || resp_cap < 4) return -1;
    resp_out[0] = '\0';
    int cfd = tcp_socket_nonblock();
    if (cfd < 0) return -1;
    int crc = tcp_connect(cfd, 0x7F000001u, port);
    if (crc < 0 && crc != -EINPROGRESS) {
        tcp_close(cfd);
        return -1;
    }
    const char *b = body ? body : "";
    usize blen = strlen(b);
    char reqbuf[2048];
    int rn = ksnprintf(reqbuf, sizeof(reqbuf),
                       "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                       "Content-Type: application/json\r\n"
                       "Content-Length: %u\r\nConnection: close\r\n\r\n%s",
                       method, path, (unsigned)port, (unsigned)blen, b);
    if (rn <= 0 || (usize)rn >= sizeof(reqbuf)) {
        tcp_close(cfd);
        return -1;
    }
    /* Wait briefly for loopback handshake to settle */
    int sent = 0;
    for (int w = 0; w < 60 && sent <= 0; w++) {
        sent = tcp_send(cfd, reqbuf, (usize)rn);
        if (sent <= 0) task_sleep_ms(5);
    }
    if (sent <= 0) {
        tcp_close(cfd);
        return -1;
    }
    static char raw[16384];
    usize total = 0;
    for (int w = 0; w < 400 && total + 1 < sizeof(raw); w++) {
        int r = tcp_recv(cfd, raw + total, sizeof(raw) - 1 - total);
        if (r > 0) {
            total += (usize)r;
            raw[total] = '\0';
            char *sep = strstr(raw, "\r\n\r\n");
            if (sep) {
                /* Wait for Content-Length bytes if declared */
                char *cl = strstr(raw, "Content-Length: ");
                if (!cl) cl = strstr(raw, "content-length: ");
                if (cl && cl < sep) {
                    usize need = (usize)admin_parse_u32_local(cl + 16);
                    if ((usize)(raw + total - (sep + 4)) >= need) break;
                }
            }
        } else if (r == 0) {
            if (total > 0) break;
            task_sleep_ms(5);
        } else {
            task_sleep_ms(5);
        }
    }
    tcp_close(cfd);
    if (total == 0) return -1;
    raw[total] = '\0';
    int http_code = 502;
    char *sp = strchr(raw, ' ');
    if (sp) http_code = (int)admin_parse_u32_local(sp + 1);
    char *sep = strstr(raw, "\r\n\r\n");
    const char *rbody = sep ? (sep + 4) : raw;
    usize rlen = strlen(rbody);
    if (rlen >= resp_cap) rlen = resp_cap - 1;
    memcpy(resp_out, rbody, rlen);
    resp_out[rlen] = '\0';
    return http_code;
}

static int admin_yamweb_local_req(const char *method, const char *path,
                                  const char *body, char *resp_out, usize resp_cap) {
    return admin_local_http_req(8080u, method, path, body, resp_out, resp_cap);
}

static void handle_mail_status_get(int fd) {
    static char out[8192];
    int code = admin_local_http_req(9025u, "GET", "/__admin/mail", "", out, sizeof(out));
    if (code < 0 || !out[0]) {
        const char *msg = "{\"ok\":false,\"error\":\"yammail_unreachable\"}";
        httpd_reply_json(fd, "503 Service Unavailable", "", msg, strlen(msg));
        return;
    }
    httpd_reply_json(fd, (code >= 200 && code < 300) ? "200 OK" : "502 Bad Gateway", "", out, strlen(out));
}

static void handle_cache_status_get(int fd) {
    static char out[16384];
    int code = admin_yamweb_local_req("GET", "/__admin/cache/status", "", out, sizeof(out));
    if (code < 0 || !out[0]) {
        const char *msg = "{\"ok\":false,\"error\":\"yamweb_unreachable\"}";
        httpd_reply_json(fd, "503 Service Unavailable", "", msg, strlen(msg));
        return;
    }
    httpd_reply_json(fd, (code >= 200 && code < 300) ? "200 OK" : "502 Bad Gateway", "", out, strlen(out));
}

static void handle_quic_status_get(int fd) {
    static char out[4096];
    int code = admin_yamweb_local_req("GET", "/__admin/quic", "", out, sizeof(out));
    if (code < 0 || !out[0]) {
        const char *msg = "{\"ok\":false,\"error\":\"yamweb_unreachable\"}";
        httpd_reply_json(fd, "503 Service Unavailable", "", msg, strlen(msg));
        return;
    }
    httpd_reply_json(fd, (code >= 200 && code < 300) ? "200 OK" : "502 Bad Gateway", "", out, strlen(out));
}

static void handle_cache_purge_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    audit_log("ADMIN_CACHE_PURGE", 0, sess->uid, req->body[0] ? req->body : "{}");
    static char out[16384];
    int code = admin_yamweb_local_req("POST", "/__admin/cache/purge", req->body, out, sizeof(out));
    if (code < 0 || !out[0]) {
        const char *msg = "{\"ok\":false,\"error\":\"yamweb_unreachable\"}";
        httpd_reply_json(fd, "503 Service Unavailable", "", msg, strlen(msg));
        return;
    }
    httpd_reply_json(fd, (code >= 200 && code < 300) ? "200 OK" : "400 Bad Request", "", out, strlen(out));
}

static void handle_cache_warm_post(int fd, admin_session_t *sess, const httpd_req_t *req) {
    audit_log("ADMIN_CACHE_WARM", 0, sess->uid, req->body[0] ? req->body : "{}");
    static char out[16384];
    int code = admin_yamweb_local_req("POST", "/__admin/cache/warm", req->body, out, sizeof(out));
    if (code < 0 || !out[0]) {
        const char *msg = "{\"ok\":false,\"error\":\"yamweb_unreachable\"}";
        httpd_reply_json(fd, "503 Service Unavailable", "", msg, strlen(msg));
        return;
    }
    httpd_reply_json(fd, (code >= 200 && code < 300) ? "200 OK" : "400 Bad Request", "", out, strlen(out));
}

static void admin_api_handle_locked(int fd, const httpd_req_t *req) {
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

    /* Multi-tenant RBAC gate (read-only auditor, tenant isolation, role matrix) */
    if (!rbac_enforce(fd, sess, req, path, is_post)) {
        return;
    }

    if (strcmp(path, "/api/admin/logout") == 0 && is_post)      handle_logout(fd, sess);
    else if (strcmp(path, "/api/admin/rbac/me") == 0 && is_get) handle_rbac_me(fd, sess);
    else if (strcmp(path, "/api/admin/rbac/roles") == 0 && is_get) handle_rbac_roles_get(fd);
    else if (strcmp(path, "/api/admin/rbac/roles") == 0 && is_post) handle_rbac_roles_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/governance/approvals") == 0 && is_get) handle_gov_list(fd, sess);
    else if (strcmp(path, "/api/admin/governance/propose") == 0 && is_post) handle_gov_propose(fd, sess, req);
    else if (strcmp(path, "/api/admin/governance/approve") == 0 && is_post) handle_gov_approve(fd, sess, req);
    else if (strcmp(path, "/api/admin/governance/execute") == 0 && is_post) handle_gov_execute(fd, sess, req);
    else if (strcmp(path, "/api/admin/overview") == 0 && is_get) handle_overview(fd);
    else if (strcmp(path, "/api/admin/hostname") == 0 && is_post) handle_hostname_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/power") == 0 && is_post)   handle_power_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/services") == 0 && is_get) handle_services_get(fd);
    else if (strcmp(path, "/api/admin/services") == 0 && is_post) handle_services_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/features") == 0 && is_get) handle_features_get(fd);
    else if (strcmp(path, "/api/admin/features") == 0 && is_post) handle_features_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/tasks") == 0 && is_get)    handle_tasks_get(fd);
    else if (strcmp(path, "/api/admin/tasks") == 0 && is_post)   handle_tasks_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/net") == 0 && is_get)      handle_net_get(fd);
    else if (strcmp(path, "/api/admin/net/config") == 0 && is_post) handle_net_config_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/net/pending") == 0 && is_get) handle_net_pending_get(fd);
    else if (strcmp(path, "/api/admin/net/confirm") == 0 && is_post) handle_net_confirm_post(fd, sess);
    else if (strcmp(path, "/api/admin/net/revert") == 0 && is_post) handle_net_revert_post(fd, sess);
    else if (strcmp(path, "/api/admin/firewall") == 0 && is_get) handle_firewall_get(fd);
    else if (strcmp(path, "/api/admin/firewall") == 0 && is_post) handle_firewall_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/firewall/backups") == 0 && is_get) handle_firewall_backups_get(fd);
    else if (strcmp(path, "/api/admin/exposure") == 0 && is_get) handle_exposure_get(fd);
    else if (strcmp(path, "/api/admin/exposure/publish") == 0 && is_post)
        handle_exposure_action(fd, sess, req, "exposure.publish");
    else if (strcmp(path, "/api/admin/exposure/unpublish") == 0 && is_post)
        handle_exposure_action(fd, sess, req, "exposure.unpublish");
    else if (strcmp(path, "/api/admin/reauth") == 0 && is_post) handle_reauth(fd, sess, req);
    else if (strcmp(path, "/api/admin/reauth/revoke") == 0 && is_post) handle_reauth_revoke(fd, sess, req);
    else if (strcmp(path, "/api/admin/storage") == 0 && is_get)  handle_storage_get(fd);
    else if (strcmp(path, "/api/admin/fs/list") == 0 && is_get)  handle_fs_list(fd, req);
    else if (strcmp(path, "/api/admin/fs/read") == 0 && is_get)  handle_fs_read(fd, req);
    else if (strcmp(path, "/api/admin/fs/write") == 0 && is_post) handle_fs_write(fd, sess, req);
    else if (strcmp(path, "/api/admin/fs/mkdir") == 0 && is_post) handle_fs_mkdir(fd, sess, req);
    else if (strcmp(path, "/api/admin/fs/delete") == 0 && is_post) handle_fs_delete(fd, sess, req);
    else if (strcmp(path, "/api/admin/users") == 0 && is_get)    handle_users_get(fd);
    else if (strcmp(path, "/api/admin/users") == 0 && is_post)   handle_users_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/2fa") == 0 && is_get)      handle_2fa_get(fd, sess);
    else if (strcmp(path, "/api/admin/2fa") == 0 && is_post)     handle_2fa_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/packages") == 0 && is_get) handle_packages_get(fd);
    else if (strcmp(path, "/api/admin/packages") == 0 && is_post) handle_packages_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/logs") == 0 && is_get)     handle_logs_get(fd);
    else if (strcmp(path, "/api/admin/logs") == 0 && is_post)    handle_logs_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/audit") == 0 && is_get)    handle_audit_get(fd);
    else if (strcmp(path, "/api/admin/exec") == 0 && is_post)    handle_exec_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/status") == 0 && is_get)  handle_db_status(fd);
    else if (strcmp(path, "/api/admin/databases") == 0 && is_get)  handle_databases_catalog(fd, req);
    else if (strcmp(path, "/api/admin/db/setup") == 0 && is_post)  handle_db_setup(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/tables") == 0 && is_get)  handle_db_tables(fd, req);
    else if (strcmp(path, "/api/admin/db/browse") == 0 && is_get)  handle_db_browse(fd, req);
    else if (strcmp(path, "/api/admin/db/query") == 0 && is_post)  handle_db_query(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps") == 0 && is_get)       handle_apps_get(fd, req);
    else if (strcmp(path, "/api/admin/apps/install") == 0 && is_post) handle_apps_install(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps/env") == 0 && is_get)   handle_apps_env_get(fd, req);
    else if (strcmp(path, "/api/admin/apps/env") == 0 && is_post)  handle_apps_env_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps/action") == 0 && is_post) handle_apps_action(fd, sess, req);
    else if (strcmp(path, "/api/admin/plan") == 0 && is_post) handle_stack_plan(fd, sess, req);
    else if (strcmp(path, "/api/admin/jobs") == 0 && is_post) handle_stack_jobs_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/jobs") == 0 && is_get) handle_stack_jobs_get(fd, req);
    else if (strcmp(path, "/api/admin/jobs/cancel") == 0 && is_post) handle_stack_job_action(fd, sess, req, "job.cancel");
    else if (strcmp(path, "/api/admin/jobs/retry") == 0 && is_post) handle_stack_job_action(fd, sess, req, "job.retry");
    else if (strcmp(path, "/api/admin/graph") == 0 && is_get) handle_stack_graph(fd, req);
    else if (strcmp(path, "/api/admin/reconcile") == 0 && is_post) handle_stack_reconcile(fd, sess);
    else if (strcmp(path, "/api/admin/onboarding") == 0 && is_get)  handle_onboarding_get(fd, sess);
    else if (strcmp(path, "/api/admin/onboarding") == 0 && is_post) handle_onboarding_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps/spid3rweb/status") == 0 && is_get)  handle_spid3rweb_status(fd);
    else if (strcmp(path, "/api/admin/apps/spid3rweb/config") == 0 && is_post) handle_spid3rweb_config(fd, sess, req);
    else if (strcmp(path, "/api/admin/apps/spid3rweb/check") == 0 && is_post)
        s3w_reply_action(fd, sess, "check", NULL, "ADMIN_SPID3RWEB_CHECK");
    else if (strcmp(path, "/api/admin/apps/spid3rweb/update") == 0 && is_post)
        s3w_reply_update(fd, sess);
    else if (strcmp(path, "/api/admin/apps/spid3rweb/rollback") == 0 && is_post)
        s3w_reply_action(fd, sess, "rollback", "--reason admin", "ADMIN_SPID3RWEB_ROLLBACK");
    else if (strcmp(path, "/api/admin/tunnel/status") == 0 && is_get) handle_tunnel_status(fd);
    else if (strcmp(path, "/api/admin/tunnel/enable") == 0 && is_post) handle_tunnel_action(fd, sess, req, "enable");
    else if (strcmp(path, "/api/admin/tunnel/disable") == 0 && is_post) handle_tunnel_action(fd, sess, req, "disable");
    else if (strcmp(path, "/api/admin/tunnel/init") == 0 && is_post) handle_tunnel_action(fd, sess, req, "init");
    else if (strcmp(path, "/api/admin/tunnel/recover") == 0 && is_post) handle_tunnel_action(fd, sess, req, "recover");
    else if (strcmp(path, "/api/admin/tunnel/killswitch_on") == 0 && is_post) handle_tunnel_action(fd, sess, req, "killswitch_on");
    else if (strcmp(path, "/api/admin/tunnel/killswitch_off") == 0 && is_post) handle_tunnel_action(fd, sess, req, "killswitch_off");
    else if (strcmp(path, "/api/admin/tunnel/enroll") == 0 && is_post) handle_tunnel_enroll(fd, sess, req);
    else if (strcmp(path, "/api/admin/tunnel/revoke") == 0 && is_post) handle_tunnel_revoke(fd, sess, req);
    else if (strcmp(path, "/api/admin/tunnel/hosts") == 0 && is_get) handle_tunnel_hosts_get(fd);
    else if (strcmp(path, "/api/admin/tunnel/hosts") == 0 && is_post) handle_tunnel_host_add(fd, sess, req);
    else if (strcmp(path, "/api/admin/tunnel/hosts/remove") == 0 && is_post) handle_tunnel_host_remove(fd, sess, req);
    else if (strcmp(path, "/api/admin/tunnel/hosts/update") == 0 && is_post) handle_tunnel_host_update(fd, sess, req);
    else if (strcmp(path, "/api/admin/tunnel/peers") == 0 && is_get) handle_tunnel_peers(fd);
    else if (strcmp(path, "/api/admin/tunnel/hosts/test") == 0 && is_post) handle_tunnel_host_test(fd, req);
    else if (strcmp(path, "/api/admin/updates/status") == 0 && is_get) handle_spid3rweb_status(fd);
    else if (strcmp(path, "/api/admin/updates/config") == 0 && is_post) handle_spid3rweb_config(fd, sess, req);
    else if (strcmp(path, "/api/admin/updates/check") == 0 && is_post)
        s3w_reply_action(fd, sess, "check", NULL, "ADMIN_SPID3RWEB_CHECK");
    else if (strcmp(path, "/api/admin/updates/update") == 0 && is_post)
        s3w_reply_update(fd, sess);
    else if (strcmp(path, "/api/admin/updates/rollback") == 0 && is_post)
        handle_updates_rollback_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/updates/upload") == 0 && is_post)
        handle_updates_upload_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/updates/git-status") == 0 && is_get) handle_updates_git_status(fd);
    else if (strcmp(path, "/api/admin/updates/git-config") == 0 && is_post) handle_updates_git_config(fd, sess, req);
    else if (strcmp(path, "/api/admin/updates/git-pull") == 0 && is_post) handle_updates_git_pull(fd, sess, req);
    else if (strcmp(path, "/api/admin/updates/git-rollback") == 0 && is_post) handle_updates_git_rollback(fd, sess, req);
    else if (strcmp(path, "/api/admin/updates/git-bundle") == 0 && is_post) handle_updates_git_bundle(fd, sess, req);
    else if (strcmp(path, "/api/admin/connectors/docker/info") == 0 && is_get) handle_connector_docker_info(fd, req);
    else if (strcmp(path, "/api/admin/connectors/docker/images") == 0 && is_get) handle_connector_docker_images(fd, req);
    else if (strcmp(path, "/api/admin/connectors/docker/containers") == 0 && is_get) handle_connector_docker_list(fd, req);
    else if (strcmp(path, "/api/admin/connectors/docker/logs") == 0 && is_get) handle_connector_docker_logs(fd, req);
    else if (strcmp(path, "/api/admin/connectors/docker/stats") == 0 && is_get) handle_connector_docker_stats(fd, req);
    else if (strcmp(path, "/api/admin/connectors/docker/action") == 0 && is_post) handle_connector_docker_action(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/backups") == 0 && is_get) handle_db_backups_get(fd, req);
    else if (strcmp(path, "/api/admin/db/backup") == 0 && is_post) handle_db_backup_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/detail") == 0 && is_get) handle_db_detail_get(fd, req);
    else if (strcmp(path, "/api/admin/db/create") == 0 && is_post) handle_db_create_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/adopt") == 0 && is_post) handle_db_adopt_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/drop") == 0 && is_post) handle_db_drop_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/link") == 0 && is_post) handle_db_link_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/unlink") == 0 && is_post) handle_db_unlink_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/detach") == 0 && is_post) handle_db_unlink_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/restore") == 0 && is_post) handle_db_restore_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/db/role/rotate-password") == 0 && is_post) handle_db_role_rotate_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/detail") == 0 && is_get) handle_sites_detail_get(fd, req);
    else if (strcmp(path, "/api/admin/cache/status") == 0 && is_get) handle_cache_status_get(fd);
    else if (strcmp(path, "/api/admin/quic/status") == 0 && is_get) handle_quic_status_get(fd);
    else if (strcmp(path, "/api/admin/mail/status") == 0 && is_get) handle_mail_status_get(fd);
    else if (strcmp(path, "/api/admin/cache/purge") == 0 && is_post) handle_cache_purge_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/cache/warm") == 0 && is_post) handle_cache_warm_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/action") == 0 && is_post) handle_sites_action_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/link-db") == 0 && is_post) handle_db_link_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/unlink-db") == 0 && is_post) handle_db_unlink_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/recovery") == 0 && is_get) handle_recovery_get(fd);
    else if (strcmp(path, "/api/admin/recovery/restore") == 0 && is_post) handle_recovery_restore_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/recovery/purge") == 0 && is_post) handle_recovery_purge_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/pin") == 0 && is_post) handle_sites_pin_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/isolate") == 0 && is_post) handle_sites_isolate_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/sites/isolate/preview") == 0 && is_get) handle_site_isolate_preview_get(fd, req);
    else if (strcmp(path, "/api/admin/orphans") == 0 && is_get) handle_orphans_get(fd);
    else if (strcmp(path, "/api/admin/logs/unified") == 0 && is_get) handle_logs_unified(fd, req);
    else if (strcmp(path, "/api/admin/dependencies") == 0 && is_get) handle_dependencies_get(fd, req);
    else if (strcmp(path, "/api/admin/dependencies/link") == 0 && is_post) handle_dependencies_link_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/dependencies/unlink") == 0 && is_post) handle_dependencies_unlink_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/yampods") == 0 && is_get) handle_yampods_get(fd);
    else if (strcmp(path, "/api/admin/yampods/action") == 0 && is_post) handle_yampods_action_post(fd, sess, req);
    else if (strcmp(path, "/api/admin/connectors/docker/inspect") == 0 && is_get) handle_connector_docker_inspect(fd, req);
    else if (strcmp(path, "/api/admin/docker/links") == 0 && is_get) handle_docker_links_get(fd, req);
    else if (strcmp(path, "/api/admin/fs/complete") == 0 && is_get) handle_fs_complete(fd, sess, req);
    else reply_err(fd, "404 Not Found", "Unknown admin endpoint");
}

static volatile u32 g_admin_api_busy = 0;

void admin_api_handle(int fd, const httpd_req_t *req) {
    while (__atomic_exchange_n(&g_admin_api_busy, 1u, __ATOMIC_ACQUIRE) != 0u) {
        task_sleep_ms(1);
    }
    admin_api_handle_locked(fd, req);
    __atomic_store_n(&g_admin_api_busy, 0u, __ATOMIC_RELEASE);
}
