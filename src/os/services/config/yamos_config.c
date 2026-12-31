/* ============================================================================
 * YamKernel — Persistent System Configuration implementation
 * ============================================================================ */

#include "yamos_config.h"
#include "../../../lib/string.h"
#include "../../../lib/kprintf.h"
#include "../../../fs/vfs.h"
#include "../../../nexus/graph.h"
#include "../../../nexus/channel.h"
#include "../../../sched/sched.h"
#include "../../../sched/wait.h"
#include "../../../cpu/percpu.h"
#include "../../../mem/heap.h"
#include "../../../security/audit.h"

/* File open flags matching the syscall ABI (see shell.c SH_O_*) */
#define CFG_O_RDONLY 0x0000u
#define CFG_O_WRONLY 0x0001u
#define CFG_O_CREAT  0x0040u
#define CFG_O_TRUNC  0x0200u

#define CFG_BUF 2048

/* ---- Small file helpers ---- */

static bool cfg_read(const char *path, char *buf, usize cap, usize *len_out) {
    int fd = sys_open(path, CFG_O_RDONLY);
    if (fd < 0) return false;
    isize n = sys_read(fd, buf, cap - 1);
    sys_close(fd);
    if (n < 0) return false;
    buf[n] = 0;
    if (len_out) *len_out = (usize)n;
    return true;
}

static bool cfg_write_atomic(const char *path, const char *buf, usize len) {
    sys_mkdir(YAM_CFG_DIR, 0755);   /* no-op when the FAT32 alias is mounted */
    char tmp[160], bak[160];
    ksnprintf(tmp, sizeof(tmp), "%s.tmp", path);
    ksnprintf(bak, sizeof(bak), "%s.bak", path);
    int fd = sys_open(tmp, CFG_O_CREAT | CFG_O_TRUNC | CFG_O_WRONLY);
    if (fd < 0) return false;
    isize n = sys_write(fd, buf, len);
    int s_rc = sys_fsync(fd);
    sys_close(fd);
    if (n != (isize)len || s_rc < 0) {
        (void)sys_unlink(tmp);
        return false;
    }
    /* Keep previous valid copy in .bak for safe swap across power loss. */
    (void)sys_unlink(bak);
    (void)sys_rename(path, bak);
    if (sys_rename(tmp, path) != 0) {
        (void)sys_rename(bak, path);
        (void)sys_unlink(tmp);
        return false;
    }
    return true;
}

static bool cfg_write(const char *path, const char *buf, usize len) {
    return cfg_write_atomic(path, buf, len);
}

bool yam_cfg_valid_schema(const char *buf, usize len) {
    if (!buf || len == 0) return false;
    if (strncmp(buf, "# schema=yamos.config/v1", 24) == 0) return true;
    /* Legacy unheaded configs remain readable until next save. */
    return true;
}

/* ---- Secure zeroization ---- */

static void cfg_secure_zero(void *p, usize n) {
    volatile u8 *v = (volatile u8 *)p;
    while (n--) *v++ = 0;
}

/* ---- Hostname ---- */

bool yam_hostname_get(char *out, usize cap) {
    char buf[128];
    usize len = 0;
    if (!cfg_read(YAM_CFG_HOSTNAME, buf, sizeof(buf), &len) || len == 0) return false;

    usize n = 0;
    while (n < len && buf[n] != '\n' && buf[n] != '\r' && n + 1 < cap) {
        out[n] = buf[n];
        n++;
    }
    out[n] = 0;
    return n > 0;
}

bool yam_hostname_set(const char *name) {
    if (!name || !*name) return false;
    char line[96];
    int n = ksnprintf(line, sizeof(line), "%s\n", name);
    if (n <= 0) return false;
    return cfg_write(YAM_CFG_HOSTNAME, line, (usize)n);
}

/* ---- Account records ---- */

/* Parse one "name:salt:hash:uid:gid:home:admin" line into out. */
static bool cfg_parse_record(char *line, yam_account_t *out, char *salt_hex, char *hash_hex) {
    /* Parse a private copy: callers such as cfg_rewrite() still need the
     * original text after asking "is this the record to drop?". Splitting the
     * caller's buffer in place used to turn every ':' into NUL, and the
     * rewritten passwd file came back with one field per line. */
    char work[256];
    usize wlen = strlen(line);
    if (wlen >= sizeof(work)) return false;
    memcpy(work, line, wlen + 1);

    char *fields[7];
    int nf = 0;
    char *p = work;
    while (nf < 7) {
        fields[nf++] = p;
        char *sep = strchr(p, ':');
        if (!sep) break;
        *sep = 0;
        p = sep + 1;
    }
    if (nf < 7) return false;

    usize nl = strlen(fields[0]);
    if (nl == 0 || nl >= YAM_ACCOUNT_NAME_MAX) return false;
    strcpy(out->name, fields[0]);

    strcpy(salt_hex, fields[1]);
    strcpy(hash_hex, fields[2]);

    out->uid = (u32)0;
    for (const char *q = fields[3]; *q >= '0' && *q <= '9'; q++) out->uid = out->uid * 10 + (u32)(*q - '0');
    out->gid = (u32)0;
    for (const char *q = fields[4]; *q >= '0' && *q <= '9'; q++) out->gid = out->gid * 10 + (u32)(*q - '0');

    usize hl = strlen(fields[5]);
    if (hl >= YAM_ACCOUNT_HOME_MAX) hl = YAM_ACCOUNT_HOME_MAX - 1;
    memcpy(out->home, fields[5], hl);
    out->home[hl] = 0;

    out->admin = (fields[6][0] == '1');
    return true;
}

/* Walk the passwd file line by line. Returns the matching record, or false. */
static bool cfg_find_account(const char *user, yam_account_t *out,
                            char *salt_hex, char *hash_hex) {
    char buf[CFG_BUF];
    usize len = 0;
    if (!cfg_read(YAM_CFG_PASSWD, buf, sizeof(buf), &len)) return false;

    char line[256];
    usize pos = 0;
    for (usize i = 0; i <= len; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            if (pos > 0 && line[0] != '#') {
                yam_account_t rec;
                char s[64], h[128];
                if (cfg_parse_record(line, &rec, s, h) && strcmp(rec.name, user) == 0) {
                    if (out) *out = rec;
                    if (salt_hex) strcpy(salt_hex, s);
                    if (hash_hex) strcpy(hash_hex, h);
                    return true;
                }
            }
            pos = 0;
        } else if (c != '\r' && pos + 1 < sizeof(line)) {
            line[pos++] = c;
        }
    }
    return false;
}

bool yam_accounts_exist(void) {
    char buf[8];
    usize len = 0;
    return cfg_read(YAM_CFG_PASSWD, buf, sizeof(buf), &len) && len > 0;
}

bool yam_account_lookup(const char *user, yam_account_t *out) {
    return cfg_find_account(user, out, NULL, NULL);
}

/* ---- Route credential verification & updates through Ring-3 authd IPC ---- */

static bool cfg_authd_rpc(const char *req, char *rep_out, usize rep_cap) {
    if (!req || !rep_out || rep_cap == 0) return false;
    rep_out[0] = 0;

    yam_node_id_t auth_id = yamgraph_find_node_by_name("auth_channel");
    yam_channel_t *auth_chan = auth_id ? channel_get(auth_id) : NULL;
    task_t *cur = sched_current();
    if (!auth_chan || !cur || cur->graph_node == 0 || cur->graph_node == TASK_GRAPH_NODE_INVALID) {
        return false;
    }

    char rname[48];
    ksnprintf(rname, sizeof(rname), "auth_rep_%lu", (unsigned long)cur->id);
    yam_node_id_t rep_id = yamgraph_find_node_by_name(rname);
    yam_channel_t *rep_chan = rep_id ? channel_get(rep_id) : NULL;
    if (!rep_chan) {
        char *heap_name = (char *)kmalloc(strlen(rname) + 1);
        if (!heap_name) return false;
        strcpy(heap_name, rname);
        rep_chan = channel_create(heap_name, cur->graph_node, auth_chan->endpoint_a);
        if (!rep_chan) {
            kfree(heap_name);
            return false;
        }
    }

    char wire[CHANNEL_MSG_MAX_SIZE];
    int wn = ksnprintf(wire, sizeof(wire), "%lu|%s", (unsigned long)rep_chan->node_id, req);
    if (wn <= 0 || (usize)wn >= sizeof(wire)) return false;

    if (!channel_send(auth_chan, cur->graph_node, 1, wire, (u32)wn)) return false;

    for (u32 spin = 0; spin < 400; spin++) {
        yam_message_t msg;
        if (channel_recv(rep_chan, cur->graph_node, &msg)) {
            usize n = msg.length;
            if (n >= rep_cap) n = rep_cap - 1;
            memcpy(rep_out, msg.data, n);
            rep_out[n] = 0;
            return strncmp(rep_out, "OK|", 3) == 0;
        }
        task_sleep_ms(10);
    }
    return false;
}

static bool cfg_parse_auth_ok(const char *user, const char *rep, yam_account_t *out) {
    if (!rep || strncmp(rep, "OK|", 3) != 0) return false;
    if (!out) return true;
    memset(out, 0, sizeof(*out));
    usize nl = strlen(user);
    if (nl >= YAM_ACCOUNT_NAME_MAX) nl = YAM_ACCOUNT_NAME_MAX - 1;
    memcpy(out->name, user, nl);
    out->name[nl] = 0;

    char work[256];
    usize wl = strlen(rep + 3);
    if (wl >= sizeof(work)) wl = sizeof(work) - 1;
    memcpy(work, rep + 3, wl);
    work[wl] = 0;

    char *f[5] = {0, 0, 0, 0, 0};
    int nf = 0;
    char *p = work;
    while (nf < 5) {
        f[nf++] = p;
        char *sep = strchr(p, '|');
        if (!sep) break;
        *sep = 0;
        p = sep + 1;
    }
    if (nf < 4) return false;
    for (const char *q = f[0]; *q >= '0' && *q <= '9'; q++) out->uid = out->uid * 10u + (u32)(*q - '0');
    for (const char *q = f[1]; *q >= '0' && *q <= '9'; q++) out->gid = out->gid * 10u + (u32)(*q - '0');
    usize hl = strlen(f[2]);
    if (hl >= YAM_ACCOUNT_HOME_MAX) hl = YAM_ACCOUNT_HOME_MAX - 1;
    memcpy(out->home, f[2], hl);
    out->home[hl] = 0;
    out->admin = (f[3][0] == '1');
    out->must_change = (nf >= 5 && f[4][0] == '1');
    return true;
}

bool yam_account_verify_totp(const char *user, const char *password, const char *totp_code, yam_account_t *out) {
    if (!user || !*user || !password) return false;
    char req[220], rep[256];
    const char *code = (totp_code && *totp_code) ? totp_code : "-";
    ksnprintf(req, sizeof(req), "VERIFY_TOTP|%s|%s|%s", user, password, code);
    bool ok = false;
    if (cfg_authd_rpc(req, rep, sizeof(rep))) {
        ok = cfg_parse_auth_ok(user, rep, out);
    }
    cfg_secure_zero(req, sizeof(req));
    cfg_secure_zero(rep, sizeof(rep));
    return ok;
}

bool yam_account_verify(const char *user, const char *password, yam_account_t *out) {
    if (!user || !*user || !password) return false;
    char req[220], rep[256];
    ksnprintf(req, sizeof(req), "VERIFY|%s|%s", user, password);
    bool ok = false;
    if (cfg_authd_rpc(req, rep, sizeof(rep))) {
        ok = cfg_parse_auth_ok(user, rep, out);
    }
    cfg_secure_zero(req, sizeof(req));
    cfg_secure_zero(rep, sizeof(rep));
    return ok;
}

bool yam_has_usable_admin(void) {
    char rep[64];
    if (cfg_authd_rpc("HAS_USABLE_ADMIN|1", rep, sizeof(rep))) {
        return strncmp(rep, "OK|1", 4) == 0;
    }
    return yam_accounts_exist();
}

u32 yam_account_next_uid(void) {
    char buf[CFG_BUF];
    usize len = 0;
    u32 max_uid = 999;   /* first regular user becomes 1000 */

    if (cfg_read(YAM_CFG_PASSWD, buf, sizeof(buf), &len)) {
        char line[256];
        usize pos = 0;
        for (usize i = 0; i <= len; i++) {
            char c = (i < len) ? buf[i] : '\n';
            if (c == '\n' || c == 0) {
                line[pos] = 0;
                yam_account_t rec;
                char s[64], h[128];
                if (pos > 0 && cfg_parse_record(line, &rec, s, h) && rec.uid > max_uid)
                    max_uid = rec.uid;
                pos = 0;
            } else if (c != '\r' && pos + 1 < sizeof(line)) {
                line[pos++] = c;
            }
        }
    }
    return max_uid + 1;
}

bool yam_account_set_ex(const char *user, const char *password, bool admin, bool must_change) {
    if (!user || !*user || !password || !*password) return false;

    /* all credential writes go through authd (Argon2id). There is no
     * local SHA-256 or cleartext fallback — fail closed if authd is down. */
    char req[240], rep[256];
    ksnprintf(req, sizeof(req), "SET|%s|%s|%d|%d",
              user, password, admin ? 1 : 0, must_change ? 1 : 0);
    bool ok = cfg_authd_rpc(req, rep, sizeof(rep));
    cfg_secure_zero(req, sizeof(req));
    cfg_secure_zero(rep, sizeof(rep));
    if (!ok) {
        audit_log("AUTH_FAIL", sched_current() ? sched_current()->id : 0ULL,
                  sched_current() ? sched_current()->uid : 0u,
                  "credential update rejected: authd unavailable");
        return false;
    }
    return true;
}

bool yam_account_set_admin(const char *user, bool admin) {
    if (!user || !*user) return false;
    char req[160], rep[128];
    ksnprintf(req, sizeof(req), "SETROLE|%s|%d", user, admin ? 1 : 0);
    bool ok = cfg_authd_rpc(req, rep, sizeof(rep));
    if (!ok) {
        audit_log("AUTH_FAIL", sched_current() ? sched_current()->id : 0ULL,
                  sched_current() ? sched_current()->uid : 0u,
                  "role update rejected: authd unavailable");
    }
    return ok;
}

bool yam_account_set(const char *user, const char *password, bool admin) {
    return yam_account_set_ex(user, password, admin, false);
}

bool yam_account_set_totp(const char *user, const char *secret_hex) {
    if (!user || !*user) return false;
    char req[220], rep[256];
    ksnprintf(req, sizeof(req), "TOTP_SET|%s|%s", user, (secret_hex && *secret_hex) ? secret_hex : "-");
    return cfg_authd_rpc(req, rep, sizeof(rep));
}

bool yam_account_totp_verify(const char *user, const char *secret_hex, const char *code) {
    if (!user || !*user || !secret_hex || !code) return false;
    usize sl = strlen(secret_hex), cl = strlen(code);
    if (sl != 40 || cl != 6) return false;
    for (usize i = 0; i < sl; i++) {
        char c = secret_hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    for (usize i = 0; i < cl; i++) {
        if (code[i] < '0' || code[i] > '9') return false;
    }
    char req[160], rep[128];
    ksnprintf(req, sizeof(req), "TOTP_VERIFY|%s|%s|%s", user, secret_hex, code);
    bool ok = false;
    if (cfg_authd_rpc(req, rep, sizeof(rep))) {
        ok = (strncmp(rep, "OK|", 3) == 0);
    }
    cfg_secure_zero(req, sizeof(req));
    cfg_secure_zero(rep, sizeof(rep));
    return ok;
}

bool yam_account_totp_status(const char *user, bool *out_enabled, int *out_recovery_remaining) {
    if (out_enabled) *out_enabled = false;
    if (out_recovery_remaining) *out_recovery_remaining = 0;
    if (!user || !*user) return false;
    char req[128], rep[128];
    ksnprintf(req, sizeof(req), "TOTP_STATUS|%s", user);
    if (!cfg_authd_rpc(req, rep, sizeof(rep)) || strncmp(rep, "OK|", 3) != 0) {
        return false;
    }
    const char *p = rep + 3;
    if (out_enabled) *out_enabled = (*p == '1');
    const char *bar = strchr(p, '|');
    if (out_recovery_remaining && bar) {
        int val = 0;
        for (const char *q = bar + 1; *q >= '0' && *q <= '9'; q++) {
            val = val * 10 + (*q - '0');
        }
        *out_recovery_remaining = val;
    }
    return true;
}

bool yam_account_totp_gen_recovery(const char *user, char *out_csv, usize cap) {
    if (!user || !*user || !out_csv || cap < 16) return false;
    out_csv[0] = 0;
    char req[128], rep[256];
    ksnprintf(req, sizeof(req), "TOTP_RECOVERY_GEN|%s", user);
    bool ok = false;
    if (cfg_authd_rpc(req, rep, sizeof(rep)) && strncmp(rep, "OK|", 3) == 0) {
        usize n = strlen(rep + 3);
        if (n + 1 <= cap) {
            memcpy(out_csv, rep + 3, n + 1);
            ok = true;
        }
    }
    cfg_secure_zero(req, sizeof(req));
    cfg_secure_zero(rep, sizeof(rep));
    return ok;
}

bool yam_account_set_sshkey(const char *user, const char *pubkey_hex) {
    if (!user || !*user) return false;
    char req[220], rep[256];
    ksnprintf(req, sizeof(req), "SSHKEY_SET|%s|%s", user, (pubkey_hex && *pubkey_hex) ? pubkey_hex : "-");
    return cfg_authd_rpc(req, rep, sizeof(rep));
}

bool yam_account_delete(const char *user) {
    if (!user || !*user) return false;
    if (strcmp(user, "root") == 0) return false;
    char req[128], rep[128];
    ksnprintf(req, sizeof(req), "DEL|%s", user);
    return cfg_authd_rpc(req, rep, sizeof(rep));
}

int yam_account_list(yam_account_t *out, int max) {
    char buf[CFG_BUF];
    usize len = 0;
    int count = 0;
    if (!cfg_read(YAM_CFG_PASSWD, buf, sizeof(buf), &len)) return 0;

    char line[256];
    usize pos = 0;
    for (usize i = 0; i <= len && count < max; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            if (pos > 0 && line[0] != '#') {
                yam_account_t rec;
                char s[64], h[128];
                if (cfg_parse_record(line, &rec, s, h)) out[count++] = rec;
            }
            pos = 0;
        } else if (c != '\r' && pos + 1 < sizeof(line)) {
            line[pos++] = c;
        }
    }
    return count;
}

/* ---- services.conf ---- */

bool yam_service_cfg_enabled(const char *name, bool fallback) {
    char buf[512];
    usize len = 0;
    if (!name || !cfg_read(YAM_CFG_SERVICES, buf, sizeof(buf), &len)) return fallback;

    usize nlen = strlen(name);
    char line[128];
    usize pos = 0;
    for (usize i = 0; i <= len; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\n' || c == 0) {
            line[pos] = 0;
            if (pos > nlen && strncmp(line, name, nlen) == 0 && line[nlen] == '=')
                return line[nlen + 1] == '1';
            pos = 0;
        } else if (c != '\r' && pos + 1 < sizeof(line)) {
            line[pos++] = c;
        }
    }
    return fallback;
}

bool yam_service_cfg_set(const char *name, bool enabled) {
    if (!name || !*name) return false;

    /* Read the current map, replace the key, write it back. */
    char buf[512];
    usize len = 0;
    char out[640];
    usize pos = (usize)ksnprintf(out, sizeof(out), "%s", YAM_CFG_SCHEMA_V1);
    usize nlen = strlen(name);
    bool replaced = false;

    if (cfg_read(YAM_CFG_SERVICES, buf, sizeof(buf), &len)) {
        char line[128];
        usize lpos = 0;
        for (usize i = 0; i <= len; i++) {
            char c = (i < len) ? buf[i] : '\n';
            if (c == '\n' || c == 0) {
                line[lpos] = 0;
                if (lpos > 0 && line[0] != '#') {
                    if (lpos > nlen && strncmp(line, name, nlen) == 0 && line[nlen] == '=') {
                        pos += (usize)ksnprintf(out + pos, sizeof(out) - pos, "%s=%d\n",
                                                name, enabled ? 1 : 0);
                        replaced = true;
                    } else if (pos + lpos + 2 < sizeof(out)) {
                        memcpy(out + pos, line, lpos);
                        pos += lpos;
                        out[pos++] = '\n';
                        out[pos] = 0;
                    }
                }
                lpos = 0;
            } else if (c != '\r' && lpos + 1 < sizeof(line)) {
                line[lpos++] = c;
            }
        }
    }
    if (!replaced)
        pos += (usize)ksnprintf(out + pos, sizeof(out) - pos, "%s=%d\n", name, enabled ? 1 : 0);

    return cfg_write(YAM_CFG_SERVICES, out, pos);
}

/* ============================================================================
 * Network configuration (/etc/yamos/net.conf)
 *
 * Format, one key=value per line:
 *   mode=dhcp|static
 *   address=10.0.2.15/24
 *   gateway=10.0.2.2
 *   dns=10.0.2.3
 *
 * `mode=dhcp` is the default and the only thing a fresh disk needs to write.
 * ============================================================================ */

static bool cfg_parse_ipv4(const char *s, u32 *out, const char **end_out) {
    u32 addr = 0;
    int part = 0;
    const char *p = s;
    while (part < 4) {
        if (*p < '0' || *p > '9') return false;
        u32 v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (u32)(*p - '0');
            p++;
            if (++digits > 3) return false;
        }
        if (v > 255) return false;
        addr = (addr << 8) | v;
        part++;
        if (part < 4) {
            if (*p != '.') return false;
            p++;
        }
    }
    *out = addr;
    if (end_out) *end_out = p;
    return true;
}

bool yam_net_cfg_load(yam_net_cfg_t *out) {
    if (!out) return false;
    out->mode    = YAM_NET_DHCP;
    out->ip      = 0;
    out->prefix  = 24;
    out->gateway = 0;
    out->dns     = 0;

    char buf[512];
    usize len = 0;
    if (!cfg_read(YAM_CFG_NET, buf, sizeof(buf), &len)) return false;

    bool saw_mode = false;
    char line[128];
    usize lpos = 0;
    for (usize i = 0; i <= len; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\n' || c == 0) {
            line[lpos] = 0;
            if (lpos > 0) {
                char *eq = line;
                while (*eq && *eq != '=') eq++;
                if (*eq == '=') {
                    *eq = 0;
                    const char *key = line;
                    const char *val = eq + 1;
                    if (strcmp(key, "mode") == 0) {
                        if (strcmp(val, "static") == 0) out->mode = YAM_NET_STATIC;
                        else if (strcmp(val, "dhcp") == 0) out->mode = YAM_NET_DHCP;
                        saw_mode = true;
                    } else if (strcmp(key, "address") == 0) {
                        u32 ip = 0;
                        const char *end = NULL;
                        if (cfg_parse_ipv4(val, &ip, &end)) {
                            out->ip = ip;
                            if (end && *end == '/') {
                                u32 pfx = 0;
                                const char *q = end + 1;
                                while (*q >= '0' && *q <= '9') {
                                    pfx = pfx * 10 + (u32)(*q - '0');
                                    q++;
                                }
                                if (pfx <= 32) out->prefix = (u8)pfx;
                            }
                        }
                    } else if (strcmp(key, "gateway") == 0) {
                        u32 gw = 0;
                        if (cfg_parse_ipv4(val, &gw, NULL)) out->gateway = gw;
                    } else if (strcmp(key, "dns") == 0) {
                        u32 dns = 0;
                        if (cfg_parse_ipv4(val, &dns, NULL)) out->dns = dns;
                    }
                }
            }
            lpos = 0;
        } else if (c != '\r' && lpos + 1 < sizeof(line)) {
            line[lpos++] = c;
        }
    }
    return saw_mode || out->ip != 0;
}

bool yam_net_cfg_save(const yam_net_cfg_t *cfg) {
    if (!cfg) return false;
    char out[320];
    usize pos = (usize)ksnprintf(out, sizeof(out), "%smode=%s\n",
                               YAM_CFG_SCHEMA_V1,
                               cfg->mode == YAM_NET_STATIC ? "static" : "dhcp");
    if (cfg->mode == YAM_NET_STATIC) {
        pos += (usize)ksnprintf(out + pos, sizeof(out) - pos,
                                "address=%u.%u.%u.%u/%u\n",
                                (cfg->ip >> 24) & 0xFF, (cfg->ip >> 16) & 0xFF,
                                (cfg->ip >> 8) & 0xFF, cfg->ip & 0xFF,
                                (unsigned)cfg->prefix);
        if (cfg->gateway)
            pos += (usize)ksnprintf(out + pos, sizeof(out) - pos,
                                    "gateway=%u.%u.%u.%u\n",
                                    (cfg->gateway >> 24) & 0xFF, (cfg->gateway >> 16) & 0xFF,
                                    (cfg->gateway >> 8) & 0xFF, cfg->gateway & 0xFF);
        if (cfg->dns)
            pos += (usize)ksnprintf(out + pos, sizeof(out) - pos,
                                    "dns=%u.%u.%u.%u\n",
                                    (cfg->dns >> 24) & 0xFF, (cfg->dns >> 16) & 0xFF,
                                    (cfg->dns >> 8) & 0xFF, cfg->dns & 0xFF);
    }
    return cfg_write(YAM_CFG_NET, out, pos);
}

/* ---- Node identity configuration (/etc/yamos/node.conf) ---- */

static bool cfg_valid_ident(const char *s, usize max_len) {
    if (!s || !s[0]) return false;
    usize len = strlen(s);
    if (len >= max_len) return false;
    for (usize i = 0; i < len; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return true;
}

bool yam_node_cfg_load(yam_node_cfg_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    char host[64];
    if (!yam_hostname_get(host, sizeof(host))) strcpy(host, "yamos");
    strncpy(out->node_id, host, sizeof(out->node_id) - 1);
    strncpy(out->cluster_domain, "local", sizeof(out->cluster_domain) - 1);
    strncpy(out->role, "standalone", sizeof(out->role) - 1);

    char buf[512];
    usize len = 0;
    if (!cfg_read(YAM_CFG_NODE, buf, sizeof(buf), &len)) return false;
    char line[160];
    usize lpos = 0;
    for (usize i = 0; i <= len; i++) {
        char c = (i < len) ? buf[i] : '\n';
        if (c == '\n' || c == 0) {
            line[lpos] = 0;
            if (lpos > 0 && line[0] != '#') {
                char *eq = strchr(line, '=');
                if (eq) {
                    *eq = 0;
                    const char *k = line, *v = eq + 1;
                    if (strcmp(k, "node_id") == 0 && cfg_valid_ident(v, sizeof(out->node_id)))
                        strncpy(out->node_id, v, sizeof(out->node_id) - 1);
                    else if (strcmp(k, "cluster_domain") == 0 && cfg_valid_ident(v, sizeof(out->cluster_domain)))
                        strncpy(out->cluster_domain, v, sizeof(out->cluster_domain) - 1);
                    else if (strcmp(k, "role") == 0 && cfg_valid_ident(v, sizeof(out->role)))
                        strncpy(out->role, v, sizeof(out->role) - 1);
                }
            }
            lpos = 0;
        } else if (c != '\r' && lpos + 1 < sizeof(line)) {
            line[lpos++] = c;
        }
    }
    return true;
}

bool yam_node_cfg_save(const yam_node_cfg_t *cfg) {
    if (!cfg) return false;
    if (!cfg_valid_ident(cfg->node_id, sizeof(cfg->node_id)) ||
        !cfg_valid_ident(cfg->cluster_domain, sizeof(cfg->cluster_domain)) ||
        !cfg_valid_ident(cfg->role, sizeof(cfg->role))) {
        return false;
    }
    char out[256];
    int n = ksnprintf(out, sizeof(out),
                      "%snode_id=%s\ncluster_domain=%s\nrole=%s\n",
                      YAM_CFG_SCHEMA_V1, cfg->node_id, cfg->cluster_domain, cfg->role);
    if (n <= 0 || (usize)n >= sizeof(out)) return false;
    return cfg_write_atomic(YAM_CFG_NODE, out, (usize)n);
}
