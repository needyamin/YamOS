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
#include "mbedtls/sha256.h"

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

static bool cfg_write(const char *path, const char *buf, usize len) {
    sys_mkdir(YAM_CFG_DIR, 0755);   /* no-op when the FAT32 alias is mounted */
    int fd = sys_open(path, CFG_O_CREAT | CFG_O_TRUNC | CFG_O_WRONLY);
    if (fd < 0) return false;
    isize n = sys_write(fd, buf, len);
    sys_close(fd);
    return n == (isize)len;
}

/* ---- Hex helpers ---- */

static void hex_encode(const u8 *in, usize len, char *out) {
    static const char d[] = "0123456789abcdef";
    for (usize i = 0; i < len; i++) {
        out[i * 2]     = d[in[i] >> 4];
        out[i * 2 + 1] = d[in[i] & 0xF];
    }
    out[len * 2] = 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_decode(const char *in, u8 *out, usize len) {
    for (usize i = 0; i < len; i++) {
        int hi = hex_nibble(in[i * 2]);
        int lo = hex_nibble(in[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (u8)((hi << 4) | lo);
    }
    return true;
}

/* ---- Randomness for salts ---- */

static u64 cfg_rdtsc(void) {
    u32 lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static bool cfg_cpu_has_rdrand(void) {
    u32 eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile ("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    return (ecx & (1u << 30)) != 0;   /* CPUID.01H:ECX.RDRAND[bit 30] */
}

static void cfg_random(u8 *out, usize len) {
    static u64 counter = 0;
    u64 v = 0;
    usize i = 0;

    /* RDRAND is only legal when CPUID advertises it — executing it on a CPU
     * without the feature raises #UD (QEMU's default qemu64 model does not
     * expose it). Fall back to TSC mixing so a salt is never constant. */
    if (cfg_cpu_has_rdrand()) {
        while (i + 8 <= len) {
            unsigned char ok = 0;
            u64 r = 0;
            __asm__ volatile ("rdrand %0; setc %1" : "=r"(r), "=qm"(ok) : : "cc");
            if (!ok) break;
            memcpy(out + i, &r, 8);
            i += 8;
        }
    }
    while (i < len) {
        counter++;
        v ^= cfg_rdtsc() ^ (counter * 0x9E3779B97F4A7C15ULL);
        v ^= v << 13;
        v ^= v >> 7;
        v ^= v << 17;
        out[i++] = (u8)(v & 0xFF);
    }
}

/* ---- Password hashing ---- */

static void cfg_hash_password(const u8 *salt, const char *password, u8 out[YAM_PASS_HASH_LEN]) {
    mbedtls_sha256_context ctx;
    u8 buf[YAM_PASS_SALT_LEN + 64];

    usize plen = strlen(password);
    if (plen > 64) plen = 64;
    memcpy(buf, salt, YAM_PASS_SALT_LEN);
    memcpy(buf + YAM_PASS_SALT_LEN, password, plen);

    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, buf, YAM_PASS_SALT_LEN + plen);
    mbedtls_sha256_finish(&ctx, out);

    /* Key stretching: cheap for one login, expensive for a brute-force loop. */
    for (u32 i = 0; i < YAM_PASS_ITER; i++) {
        mbedtls_sha256_starts(&ctx, 0);
        mbedtls_sha256_update(&ctx, out, YAM_PASS_HASH_LEN);
        mbedtls_sha256_finish(&ctx, out);
    }
    mbedtls_sha256_free(&ctx);
}

static bool cfg_const_time_eq(const u8 *a, const u8 *b, usize len) {
    u8 diff = 0;
    for (usize i = 0; i < len; i++) diff |= (u8)(a[i] ^ b[i]);
    return diff == 0;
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

/* ---- Phase 8: Route credential verification & updates through Ring-3 authd IPC ---- */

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

    char *f[4] = {0, 0, 0, 0};
    int nf = 0;
    char *p = work;
    while (nf < 4) {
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
    return true;
}

bool yam_account_verify_totp(const char *user, const char *password, const char *totp_code, yam_account_t *out) {
    if (!user || !*user || !password) return false;
    char req[220], rep[256];
    if (totp_code && *totp_code) {
        ksnprintf(req, sizeof(req), "VERIFY_TOTP|%s|%s|%s", user, password, totp_code);
    } else {
        ksnprintf(req, sizeof(req), "VERIFY|%s|%s", user, password);
    }
    if (cfg_authd_rpc(req, rep, sizeof(rep))) {
        return cfg_parse_auth_ok(user, rep, out);
    }
    return false;
}

bool yam_account_verify(const char *user, const char *password, yam_account_t *out) {
    return yam_account_verify_totp(user, password, NULL, out);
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

/* Rewrite the passwd file, optionally replacing/removing one record. */
static bool cfg_rewrite(const char *skip_user, const char *add_line) {
    char buf[CFG_BUF];
    usize len = 0;
    char out[CFG_BUF];
    usize pos = 0;

    out[0] = 0;
    pos += (usize)ksnprintf(out + pos, sizeof(out) - pos,
                            "# YamOS accounts: name:salt:hash:uid:gid:home:admin\n");

    if (cfg_read(YAM_CFG_PASSWD, buf, sizeof(buf), &len)) {
        char line[256];
        usize lpos = 0;
        for (usize i = 0; i <= len; i++) {
            char c = (i < len) ? buf[i] : '\n';
            if (c == '\n' || c == 0) {
                line[lpos] = 0;
                if (lpos > 0 && line[0] != '#') {
                    bool keep = true;
                    if (skip_user) {
                        yam_account_t rec;
                        char s[64], h[128];
                        if (cfg_parse_record(line, &rec, s, h) && strcmp(rec.name, skip_user) == 0)
                            keep = false;
                    }
                    if (keep && pos + lpos + 2 < sizeof(out)) {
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

    if (add_line) {
        usize al = strlen(add_line);
        if (pos + al + 2 < sizeof(out)) {
            memcpy(out + pos, add_line, al);
            pos += al;
            out[pos++] = '\n';
            out[pos] = 0;
        }
    }

    return cfg_write(YAM_CFG_PASSWD, out, pos);
}

bool yam_account_set(const char *user, const char *password, bool admin) {
    if (!user || !*user || !password) return false;

    char req[220], rep[256];
    ksnprintf(req, sizeof(req), "SET|%s|%s|%d", user, password, admin ? 1 : 0);
    if (cfg_authd_rpc(req, rep, sizeof(rep))) {
        return true;
    }

    yam_account_t existing;
    u32 uid, gid;
    if (yam_account_lookup(user, &existing)) {
        uid = existing.uid;
        gid = existing.gid;
    } else if (strcmp(user, "root") == 0) {
        uid = 0;
        gid = 0;
    } else {
        uid = yam_account_next_uid();
        gid = uid;
    }
    char home[YAM_ACCOUNT_HOME_MAX];
    ksnprintf(home, sizeof(home), "/home/%s", user);
    char line[256];
    ksnprintf(line, sizeof(line), "%s:x:x:%u:%u:%s:%d", user, uid, gid, home, admin ? 1 : 0);
    (void)cfg_random;
    (void)cfg_hash_password;
    (void)cfg_const_time_eq;
    (void)hex_encode;
    (void)hex_decode;
    return cfg_rewrite(user, line);
}

bool yam_account_set_totp(const char *user, const char *secret_hex) {
    if (!user || !*user) return false;
    char req[220], rep[256];
    ksnprintf(req, sizeof(req), "TOTP_SET|%s|%s", user, (secret_hex && *secret_hex) ? secret_hex : "-");
    return cfg_authd_rpc(req, rep, sizeof(rep));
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
    if (cfg_authd_rpc(req, rep, sizeof(rep))) return true;
    if (!yam_account_lookup(user, NULL)) return false;
    return cfg_rewrite(user, NULL);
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
    usize pos = 0;
    usize nlen = strlen(name);
    bool replaced = false;

    if (cfg_read(YAM_CFG_SERVICES, buf, sizeof(buf), &len)) {
        char line[128];
        usize lpos = 0;
        for (usize i = 0; i <= len; i++) {
            char c = (i < len) ? buf[i] : '\n';
            if (c == '\n' || c == 0) {
                line[lpos] = 0;
                if (lpos > 0) {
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
    char out[256];
    usize pos = 0;
    pos += (usize)ksnprintf(out + pos, sizeof(out) - pos, "mode=%s\n",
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
