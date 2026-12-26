/* ============================================================================
 * YamOS Phase N6 — /bin/yamstackctl: CLI parity for the yamstackd orchestrator
 *
 * Speaks the same AF_UNIX JSON protocol as the admin gateway so `plan` computes
 * the byte-identical plan_hash for the same graph_rev and `job run` submits to
 * the same durable queue with audit attribution actor=cli:<uid>.
 *
 * Kept as a tiny C/libyam binary (instead of a 4 MB Spid3r runtime module) so
 * adding /bin/yamstackctl does not increase boot-module memory pressure.
 * ========================================================================== */
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include "../../os/lib/libyam/syscall.h"

#define SOCK_PATH "/run/yamos/stackd.sock"

/* ---- tiny freestanding libc (keeps the boot module ~15 KB instead of ~280 KB) ---- */
size_t strlen(const char *s) { size_t n = 0; if (!s) return 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (int)(unsigned char)*a - (int)(unsigned char)*b; }
int strncmp(const char *a, const char *b, size_t n) { while (n && *a && *a == *b) { a++; b++; n--; } return n ? (int)(unsigned char)*a - (int)(unsigned char)*b : 0; }
char *strncpy(char *d, const char *s, size_t n) { size_t i = 0; for (; i < n && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; return d; }
char *strstr(const char *h, const char *nd) {
    if (!h || !nd) return NULL;
    size_t nl = strlen(nd);
    if (nl == 0) return (char *)h;
    for (; *h; h++) if (strncmp(h, nd, nl) == 0) return (char *)h;
    return NULL;
}
char *strchr(const char *s, int c) { for (; *s; s++) if (*s == (char)c) return (char *)s; return c == 0 ? (char *)s : NULL; }
void *memcpy(void *d, const void *s, size_t n) { unsigned char *a = (unsigned char *)d; const unsigned char *b = (const unsigned char *)s; for (size_t i = 0; i < n; i++) a[i] = b[i]; return d; }
void *memset(void *d, int c, size_t n) { unsigned char *a = (unsigned char *)d; for (size_t i = 0; i < n; i++) a[i] = (unsigned char)c; return d; }
void *memchr(const void *s, int c, size_t n) { const unsigned char *a = (const unsigned char *)s; for (size_t i = 0; i < n; i++) if (a[i] == (unsigned char)c) return (void *)(a + i); return NULL; }

static int kvsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    size_t o = 0;
    if (cap == 0) return 0;
    for (; *fmt && o + 1 < cap; fmt++) {
        if (*fmt != '%') { buf[o++] = *fmt; continue; }
        fmt++;
        if (*fmt == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "";
            while (*s && o + 1 < cap) buf[o++] = *s++;
        } else if (*fmt == 'd' || *fmt == 'l' || *fmt == 'u') {
            long v = 0; unsigned long uv = 0; int uns = 0;
            if (*fmt == 'l') { fmt++; v = va_arg(ap, long); }
            else if (*fmt == 'u') { uns = 1; uv = va_arg(ap, unsigned int); }
            else v = (long)va_arg(ap, int);
            char tmp[32]; int t = 0;
            if (uns) {
                if (uv == 0) tmp[t++] = '0';
                while (uv > 0) { tmp[t++] = (char)('0' + (uv % 10)); uv /= 10; }
            } else {
                unsigned long mag;
                if (v < 0) { if (o + 1 < cap) buf[o++] = '-'; mag = (unsigned long)(-v); } else mag = (unsigned long)v;
                if (mag == 0) tmp[t++] = '0';
                while (mag > 0) { tmp[t++] = (char)('0' + (mag % 10)); mag /= 10; }
            }
            while (t > 0 && o + 1 < cap) buf[o++] = tmp[--t];
        } else if (*fmt == 'c') {
            char c = (char)va_arg(ap, int);
            if (o + 1 < cap) buf[o++] = c;
        } else if (*fmt == '%') {
            if (o + 1 < cap) buf[o++] = '%';
        }
    }
    buf[o] = 0;
    return (int)o;
}
static int ksnprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = kvsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}
static void kpf(int fd, const char *fmt, ...) {
    char buf[2048];
    va_list ap; va_start(ap, fmt);
    int n = kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) syscall3(SYS_WRITE_FD, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)n);
}

static char g_req[8192];
static char g_resp[60000];
static char g_plan[60000];

static long j_uid(void) { return (long)syscall0(SYS_GETUID); }

static int sock_request(const char *req, char *out, size_t cap) {
    int fd = (int)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, 1 | 0x800 | 0x80000 /* STREAM|NONBLOCK|CLOEXEC */, 0);
    if (fd < 0) return -1;
    struct { uint16_t family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    sa.family = 1;
    strncpy(sa.path, SOCK_PATH, sizeof(sa.path) - 1);
    if ((int64_t)syscall3(SYS_CONNECT, (uint64_t)fd, (uint64_t)(uintptr_t)&sa, sizeof(sa)) < 0) {
        syscall1(SYS_CLOSE, (uint64_t)fd);
        return -2;
    }
    size_t rlen = strlen(req), sent = 0;
    int idle = 0;
    while (sent < rlen) {
        int64_t w = (int64_t)syscall6(SYS_SENDTO, (uint64_t)fd, (uint64_t)(uintptr_t)(req + sent), rlen - sent, 0, 0, 0);
        if (w > 0) { sent += (size_t)w; idle = 0; continue; }
        syscall2(SYS_SLEEPMS, 1, 0);
        if (++idle > 2000) { syscall1(SYS_CLOSE, (uint64_t)fd); return -3; }
    }
    size_t tot = 0;
    int spins = 0;
    idle = 0;
    out[0] = 0;
    while (tot + 1 < cap) {
        char tmp[4096];
        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)fd, (uint64_t)(uintptr_t)tmp, sizeof(tmp), 0, 0, 0);
        if (n > 0) {
            size_t copy = (size_t)n;
            if (copy > cap - 1 - tot) copy = cap - 1 - tot;
            memcpy(out + tot, tmp, copy);
            tot += copy;
            out[tot] = 0;
            if (memchr(out, '\n', tot) != NULL) break;
            spins = 0; idle = 0;
        } else if (n == 0) {
            break;
        } else {
            if (++spins < 20000 && idle < 3000) syscall1(SYS_YIELD, 0);
            else { syscall2(SYS_SLEEPMS, 1, 0); if (++idle >= 3000) break; }
        }
    }
    syscall1(SYS_CLOSE, (uint64_t)fd);
    return (int)tot;
}

static void sleep_ms(long ms) { syscall2(SYS_SLEEPMS, (uint64_t)ms, 0); }

/* ------------------------------ tiny JSON ------------------------------- */

static void jesc(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) s = "";
    for (; *s && *pos + 2 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { dst[(*pos)++] = '\\'; dst[(*pos)++] = (char)c; }
        else if (c == '\n') { if (*pos + 2 < cap) { dst[(*pos)++] = '\\'; dst[(*pos)++] = 'n'; } }
        else if (c == '\r') { if (*pos + 2 < cap) { dst[(*pos)++] = '\\'; dst[(*pos)++] = 'r'; } }
        else if (c < 0x20) { dst[(*pos)++] = ' '; }
        else dst[(*pos)++] = (char)c;
    }
    if (cap > 0) dst[*pos < cap ? *pos : cap - 1] = 0;
}

static const char *jkey(const char *s, const char *key) {
    char pat[96];
    ksnprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(s, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return NULL;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static int jget_str(const char *s, const char *key, char *out, size_t cap) {
    out[0] = 0;
    const char *p = jkey(s, key);
    if (!p || *p != '"') return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) {
            p++;
            char c = *p;
            if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 't') c = '\t';
            out[i++] = c;
            p++;
        } else {
            out[i++] = *p++;
        }
    }
    out[i] = 0;
    return 1;
}

static long jget_int(const char *s, const char *key, long dflt) {
    const char *p = jkey(s, key);
    if (!p) return dflt;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return dflt;
    long v = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
    return neg ? -v : v;
}

static int jget_bool(const char *s, const char *key, int dflt) {
    const char *p = jkey(s, key);
    if (!p) return dflt;
    if (strncmp(p, "true", 4) == 0) return 1;
    if (strncmp(p, "false", 5) == 0) return 0;
    return dflt;
}

/* Find the array value for key; returns pointers to '[' and matching ']'. */
static int jarray(const char *s, const char *key, const char **a, const char **b) {
    const char *p = jkey(s, key);
    if (!p || *p != '[') return 0;
    const char *start = p;
    int depth = 0; int instr = 0;
    for (; *p; p++) {
        char c = *p;
        if (instr) {
            if (c == '\\' && p[1]) { p++; continue; }
            if (c == '"') instr = 0;
        } else if (c == '"') instr = 1;
        else if (c == '[') depth++;
        else if (c == ']') { depth--; if (depth == 0) { *a = start; *b = p; return 1; } }
    }
    return 0;
}

/* Iterate objects inside an array slice [a,b); returns next object start or NULL. */
static const char *jobj_next(const char *p, const char *end, const char **obj_end) {
    while (p < end && (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
    if (p >= end || *p != '{') return NULL;
    const char *q = p;
    int depth = 0; int instr = 0;
    for (; q <= end; q++) {
        char c = *q;
        if (instr) {
            if (c == '\\' && q + 1 <= end) { q++; continue; }
            if (c == '"') instr = 0;
        } else if (c == '"') instr = 1;
        else if (c == '{') depth++;
        else if (c == '}') { depth--; if (depth == 0) { *obj_end = q + 1; return p; } }
    }
    return NULL;
}

static int jarray_count(const char *s, const char *key) {
    const char *a, *b;
    if (!jarray(s, key, &a, &b)) return 0;
    const char *p = a + 1;
    int n = 0;
    while (p < b) {
        while (p < b && (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
        if (p >= b) break;
        if (*p == '{') {
            const char *oe = NULL;
            const char *os = jobj_next(p, b, &oe);
            if (!os) break;
            p = oe; n++;
        } else if (*p == '"') {
            p++;
            while (p < b && *p != '"') { if (*p == '\\' && p + 1 < b) p++; p++; }
            if (p < b) p++;
            n++;
        } else {
            while (p < b && *p != ',') p++;
            n++;
        }
    }
    return n;
}

/* --------------------------- request building --------------------------- */

static size_t append_body_str(char *buf, size_t cap, size_t pos, const char *k, const char *v, int *first) {
    char tmp[512];
    size_t tp = 0;
    if (!*first) { if (pos + 1 < cap) buf[pos++] = ','; }
    *first = 0;
    if (pos + 1 < cap) buf[pos++] = '"';
    jesc(buf, cap, &pos, k);
    if (pos + 2 < cap) { buf[pos++] = '"'; buf[pos++] = ':'; }
    if (pos + 1 < cap) buf[pos++] = '"';
    (void)tmp; (void)tp;
    jesc(buf, cap, &pos, v);
    if (pos + 1 < cap) buf[pos++] = '"';
    buf[pos < cap ? pos : cap - 1] = 0;
    return pos;
}

static int is_host_action(const char *a) {
    return strcmp(a, "site.delete") == 0 || strcmp(a, "site.stop") == 0 ||
           strcmp(a, "site.start") == 0 || strcmp(a, "site.restart") == 0 ||
           strcmp(a, "site.link_db") == 0 || strcmp(a, "site.unlink_db") == 0 ||
           strncmp(a, "exposure.", 9) == 0 || strcmp(a, "docker.container_stop") == 0;
}

static int is_name_action(const char *a) {
    return strcmp(a, "db.create") == 0 || strcmp(a, "pkg.install") == 0 ||
           strcmp(a, "pkg.upgrade") == 0 || strcmp(a, "pkg.remove") == 0 ||
           strncmp(a, "unit.", 5) == 0 || strcmp(a, "volume.snapshot") == 0 ||
           strcmp(a, "volume.rollback") == 0;
}

static int is_db_action(const char *a) {
    return strcmp(a, "db.drop") == 0 || strcmp(a, "db.restore") == 0 || strcmp(a, "db.sql_impact") == 0;
}

static void build_base_body(char *buf, size_t cap, const char *action, const char *target) {
    int first = 1;
    size_t pos = 0;
    buf[pos++] = '{';
    pos = append_body_str(buf, cap, pos, "action", action, &first);
    int urnish = strncmp(target, "urn:", 4) == 0 || strncmp(target, "yam://", 6) == 0;
    if (target[0] && (urnish || is_host_action(action)))
        pos = append_body_str(buf, cap, pos, "target", target, &first);
    if (strncmp(target, "urn:yamos:db:", 13) == 0)
        pos = append_body_str(buf, cap, pos, "db_urn", target, &first);
    else if (strncmp(target, "urn:yamos:", 10) == 0 || strncmp(target, "yam://", 6) == 0)
        pos = append_body_str(buf, cap, pos, "urn", target, &first);
    if (target[0] && !urnish) {
        if (is_host_action(action)) pos = append_body_str(buf, cap, pos, "host", target, &first);
        if (is_name_action(action)) pos = append_body_str(buf, cap, pos, "name", target, &first);
        if (is_db_action(action)) pos = append_body_str(buf, cap, pos, "db_urn", target, &first);
        if (strcmp(action, "recovery.restore") == 0 || strcmp(action, "recovery.purge") == 0)
            pos = append_body_str(buf, cap, pos, "urn", target, &first);
        if (strcmp(action, "updates.rollback") == 0) pos = append_body_str(buf, cap, pos, "mode", "code_and_db", &first);
    }
    if (strcmp(action, "updates.rollback") == 0 && !strstr(buf, "\"mode\""))
        pos = append_body_str(buf, cap, pos, "mode", "code_and_db", &first);
    if (pos + 1 < cap) buf[pos++] = '}';
    buf[pos < cap ? pos : cap - 1] = 0;
}

static int rpc(const char *op, const char *body_json, char *out, size_t outcap) {
    size_t pos = 0;
    int n = ksnprintf(g_req, sizeof(g_req), "{\"op\":\"%s\",\"actor_uid\":%ld,\"actor_name\":\"cli:%ld\",\"body\":%s}\n",
                     op, j_uid(), j_uid(), body_json);
    if (n <= 0 || (size_t)n >= sizeof(g_req)) return -1;
    pos = (size_t)n;
    (void)pos;
    int r = sock_request(g_req, out, outcap);
    if (r <= 0) {
        ksnprintf(out, outcap, "{\"ok\":false,\"error\":\"stackd_unavailable\"}");
        return -1;
    }
    return r;
}

static void print_json_trimmed(const char *s) {
    char tmp[60000];
    strncpy(tmp, s, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = 0;
    size_t l = strlen(tmp);
    while (l > 0 && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' || tmp[l - 1] == ' ')) tmp[--l] = 0;
    kpf(1, "%s\n", tmp);
}

static void print_plan(const char *p) {
    char action[64], target[192], summary[512], conf[192], scope[64], hash[96];
    jget_str(p, "action", action, sizeof(action));
    jget_str(p, "target_urn", target, sizeof(target));
    jget_str(p, "plan_hash", hash, sizeof(hash));
    jget_str(p, "summary", summary, sizeof(summary));
    jget_str(p, "confirm_phrase", conf, sizeof(conf));
    jget_str(p, "reauth_scope", scope, sizeof(scope));
    kpf(1, "PLAN action=%s target=%s\n", action, target);
    kpf(1, "  graph_rev=%ld plan_hash=%s\n", jget_int(p, "graph_rev", 0), hash);
    kpf(1, "  summary: %s\n", summary);
    if (conf[0]) kpf(1, "  confirm_phrase: %s\n", conf);
    if (scope[0]) kpf(1, "  reauth_scope: %s\n", scope);
    const char *a, *b;
    if (jarray(p, "steps", &a, &b)) {
        const char *cur = a + 1;
        while (cur < b) {
            const char *oe = NULL;
            const char *os = jobj_next(cur, b, &oe);
            if (!os) break;
            char step[2048];
            size_t sl = (size_t)(oe - os);
            if (sl >= sizeof(step)) sl = sizeof(step) - 1;
            memcpy(step, os, sl); step[sl] = 0;
            char op[64], label[256];
            jget_str(step, "op", op, sizeof(op));
            jget_str(step, "label", label, sizeof(label));
            kpf(1, "  %ld. %s - %s%s\n", jget_int(step, "seq", 0), op, label,
                   jget_bool(step, "irreversible", 0) ? " [irreversible]" : "");
            cur = oe;
        }
    }
}

/* ------------------------------- commands ------------------------------- */

static int cmd_plan(int argc, char **argv, const char *action, const char *target, int as_json, const char *options,
                    char *body_out, size_t body_cap, int *plan_ok) {
    (void)argc; (void)argv;
    build_base_body(body_out, body_cap, action, target);
    if (options && options[0]) {
        size_t pos = strlen(body_out);
        if (pos > 0 && body_out[pos - 1] == '}') pos--;
        if (pos + 1 < body_cap) body_out[pos++] = ',';
        size_t ol = strlen(options);
        if (pos + ol + 2 < body_cap) { memcpy(body_out + pos, options, ol); pos += ol; }
        if (pos + 1 < body_cap) body_out[pos++] = '}';
        body_out[pos] = 0;
    }
    rpc("plan", body_out, g_resp, sizeof(g_resp));
    *plan_ok = strstr(g_resp, "\"plan_hash\"") != NULL;
    if (as_json) { print_json_trimmed(g_resp); return *plan_ok ? 0 : 1; }
    if (!*plan_ok) {
        char err[64], msg[256];
        jget_str(g_resp, "error", err, sizeof(err));
        jget_str(g_resp, "message", msg, sizeof(msg));
        kpf(2, "PLAN ERROR %s %s\n", err[0] ? err : "unknown", msg);
        return 1;
    }
    print_plan(g_resp);
    return 0;
}

static int cmd_job_run(const char *action, const char *target, int yes, int as_json, const char *options) {
    char body[4096];
    build_base_body(body, sizeof(body), action, target);
    if (options && options[0]) {
        size_t pos = strlen(body);
        if (pos > 0 && body[pos - 1] == '}') pos--;
        if (pos + 1 < sizeof(body)) body[pos++] = ',';
        size_t ol = strlen(options);
        if (pos + ol + 2 < sizeof(body)) { memcpy(body + pos, options, ol); pos += ol; }
        if (pos + 1 < sizeof(body)) body[pos++] = '}';
        body[pos] = 0;
    }
    rpc("plan", body, g_resp, sizeof(g_resp));
    if (!strstr(g_resp, "\"plan_hash\"")) {
        if (as_json) { print_json_trimmed(g_resp); return 1; }
        char err[64], msg[256];
        jget_str(g_resp, "error", err, sizeof(err));
        jget_str(g_resp, "message", msg, sizeof(msg));
        kpf(2, "PLAN ERROR %s %s\n", err[0] ? err : "unknown", msg);
        return 1;
    }
    strncpy(g_plan, g_resp, sizeof(g_plan) - 1);
    g_plan[sizeof(g_plan) - 1] = 0;
    char hash[96], conf[192], target_urn[192];
    jget_str(g_plan, "plan_hash", hash, sizeof(hash));
    jget_str(g_plan, "confirm_phrase", conf, sizeof(conf));
    jget_str(g_plan, "target_urn", target_urn, sizeof(target_urn));
    if (conf[0] && !yes) {
        if (!as_json) print_plan(g_plan);
        kpf(2, "CONFIRM REQUIRED: pass --yes to execute (phrase: %s)\n", conf);
        return 2;
    }
    /* append plan_hash + confirm_text inside the body object */
    char sb[4608];
    size_t bl = strlen(body);
    if (bl > 0 && body[bl - 1] == '}') bl--;
    if (bl > sizeof(sb) - 400) bl = sizeof(sb) - 400;
    memcpy(sb, body, bl);
    size_t sp = bl;
    const char *ph = ",\"plan_hash\":\"";
    size_t phl = strlen(ph);
    memcpy(sb + sp, ph, phl); sp += phl;
    size_t hl = strlen(hash);
    memcpy(sb + sp, hash, hl); sp += hl;
    if (conf[0]) {
        const char *ct = "\",\"confirm_text\":\"";
        size_t ctl = strlen(ct);
        memcpy(sb + sp, ct, ctl); sp += ctl;
        size_t cl = strlen(conf);
        memcpy(sb + sp, conf, cl); sp += cl;
    }
    sb[sp++] = '"';
    sb[sp++] = '}';
    sb[sp] = 0;
    rpc("job.submit", sb, g_resp, sizeof(g_resp));
    char jid[96], state[32];
    jget_str(g_resp, "job_id", jid, sizeof(jid));
    jget_str(g_resp, "state", state, sizeof(state));
    if (!jid[0]) {
        if (as_json) { print_json_trimmed(g_resp); return 1; }
        char err[64], msg[256];
        jget_str(g_resp, "error", err, sizeof(err));
        jget_str(g_resp, "message", msg, sizeof(msg));
        kpf(2, "JOB ERROR %s %s\n", err[0] ? err : "submit_failed", msg);
        return 1;
    }
    char last[60000];
    strncpy(last, g_resp, sizeof(last) - 1);
    last[sizeof(last) - 1] = 0;
    for (int tries = 0; tries < 480; tries++) {
        if (strcmp(state, "done") == 0 || strcmp(state, "failed") == 0 || strcmp(state, "rolled_back") == 0 ||
            strcmp(state, "needs_attention") == 0 || strcmp(state, "cancelled") == 0) break;
        sleep_ms(250);
        char jb[256];
        ksnprintf(jb, sizeof(jb), "{\"job_id\":\"%s\"}", jid);
        rpc("job.get", jb, g_resp, sizeof(g_resp));
        if (jget_bool(g_resp, "ok", 0)) {
            strncpy(last, g_resp, sizeof(last) - 1);
            last[sizeof(last) - 1] = 0;
            const char *jp = strstr(g_resp, "\"job\"");
            char ns[32];
            if (jp && jget_str(jp, "state", ns, sizeof(ns))) strncpy(state, ns, sizeof(state) - 1);
            state[sizeof(state) - 1] = 0;
        }
    }
    if (as_json) { print_json_trimmed(last); }
    else {
        kpf(1, "JOB %s action=%s state=%s target=%s\n", jid, action, state, target_urn);
        if (strcmp(state, "done") != 0) {
            const char *jp = strstr(last, "\"job\"");
            const char *ep = strstr(jp ? jp : last, "\"error\"");
            if (ep) kpf(2, "  error: %.240s\n", ep);
        }
    }
    return strcmp(state, "done") == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        kpf(1, "usage: yamstackctl <command> [args]\n");
        kpf(1, "  graph status [--json]\n  graph orphans [--json]\n  plan <action> <target> [--json] [--option k=v]\n");
        kpf(1, "  job run <action> <target> --yes [--option k=v] [--json]\n  job list [--json]\n  job status <job-id> [--json]\n");
        kpf(1, "  reconcile now [--json]\n  recovery list | restore <urn> --yes [--json]\n  ping [--json]\n");
        return 0;
    }
    const char *c0 = argv[1];
    int as_json = 0;
    for (int i = 2; i < argc; i++) if (strcmp(argv[i], "--json") == 0) as_json = 1;

    if (strcmp(c0, "help") == 0 || strcmp(c0, "--help") == 0 || strcmp(c0, "-h") == 0) {
        char *av[] = { argv[0] };
        argv = av; argc = 1;
        (void)argv; (void)argc;
        kpf(1, "usage: yamstackctl <command> [args]\n");
        return 0;
    }
    if (strcmp(c0, "ping") == 0) {
        rpc("ping", "{}", g_resp, sizeof(g_resp));
        if (as_json) { print_json_trimmed(g_resp); return 0; }
        char svc[64];
        jget_str(g_resp, "service", svc, sizeof(svc));
        if (jget_bool(g_resp, "ok", 0)) { kpf(1, "PONG service=%s graph_rev=%ld\n", svc, jget_int(g_resp, "graph_rev", 0)); return 0; }
        kpf(2, "PING ERROR unavailable\n");
        return 1;
    }
    if (strcmp(c0, "graph") == 0) {
        const char *sub = argc >= 3 ? argv[2] : "status";
        if (strcmp(sub, "status") == 0) {
            rpc("graph.get", "{\"summary\":true}", g_resp, sizeof(g_resp));
            if (as_json) { print_json_trimmed(g_resp); return jget_bool(g_resp, "ok", 0) ? 0 : 1; }
            if (!jget_bool(g_resp, "ok", 0)) { kpf(2, "yamstackctl: graph_unavailable\n"); return 1; }
            int nn = jarray_count(g_resp, "nodes"), ne = jarray_count(g_resp, "edges"), nr = jarray_count(g_resp, "recovery");
            kpf(1, "GRAPH rev=%ld nodes=%d edges=%d recovery=%d\n", jget_int(g_resp, "graph_rev", 0), nn, ne, nr);
            const char *a, *b;
            int c_site = 0, c_db = 0, c_tunnel = 0, c_unit = 0, c_cert = 0, c_pod = 0, c_fw = 0;
            if (jarray(g_resp, "nodes", &a, &b)) {
                const char *cur = a + 1;
                while (cur < b) {
                    const char *oe = NULL;
                    const char *os = jobj_next(cur, b, &oe);
                    if (!os) break;
                    char obj[2048], kind[32];
                    size_t ol = (size_t)(oe - os);
                    if (ol >= sizeof(obj)) ol = sizeof(obj) - 1;
                    memcpy(obj, os, ol); obj[ol] = 0;
                    jget_str(obj, "kind", kind, sizeof(kind));
                    if (strcmp(kind, "site") == 0) c_site++;
                    else if (strcmp(kind, "db") == 0) c_db++;
                    else if (strcmp(kind, "tunnel") == 0) c_tunnel++;
                    else if (strcmp(kind, "unit") == 0) c_unit++;
                    else if (strcmp(kind, "cert") == 0) c_cert++;
                    else if (strcmp(kind, "pod") == 0) c_pod++;
                    else if (strcmp(kind, "firewall") == 0) c_fw++;
                    cur = oe;
                }
            }
            if (c_site) kpf(1, "  site: %d\n", c_site);
            if (c_db) kpf(1, "  db: %d\n", c_db);
            if (c_tunnel) kpf(1, "  tunnel: %d\n", c_tunnel);
            if (c_unit) kpf(1, "  unit: %d\n", c_unit);
            if (c_cert) kpf(1, "  cert: %d\n", c_cert);
            if (c_pod) kpf(1, "  pod: %d\n", c_pod);
            if (c_fw) kpf(1, "  firewall: %d\n", c_fw);
            return 0;
        }
        if (strcmp(sub, "orphans") == 0) {
            rpc("graph.orphans", "{}", g_resp, sizeof(g_resp));
            if (as_json) { print_json_trimmed(g_resp); return jget_bool(g_resp, "ok", 0) ? 0 : 1; }
            if (!jget_bool(g_resp, "ok", 0)) { kpf(2, "yamstackctl: orphans_failed\n"); return 1; }
            const char *a, *b;
            if (!jarray(g_resp, "orphans", &a, &b) || a + 1 >= b) { kpf(1, "ORPHANS none\n"); return 0; }
            const char *cur = a + 1;
            while (cur < b) {
                const char *oe = NULL;
                const char *os = jobj_next(cur, b, &oe);
                if (!os) break;
                char obj[1024], urn[160], kind[32], label[96], reason[64];
                size_t ol = (size_t)(oe - os);
                if (ol >= sizeof(obj)) ol = sizeof(obj) - 1;
                memcpy(obj, os, ol); obj[ol] = 0;
                jget_str(obj, "urn", urn, sizeof(urn));
                jget_str(obj, "kind", kind, sizeof(kind));
                jget_str(obj, "label", label, sizeof(label));
                jget_str(obj, "reason", reason, sizeof(reason));
                kpf(1, "ORPHAN %s kind=%s label=%s reason=%s\n", urn, kind, label, reason);
                cur = oe;
            }
            return 0;
        }
        kpf(2, "yamstackctl: usage: yamstackctl graph status|orphans [--json]\n");
        return 2;
    }
    if (strcmp(c0, "plan") == 0) {
        if (argc < 4) { kpf(2, "usage: yamstackctl plan <action> <target> [--json] [--option k=v]\n"); return 2; }
        char opts[2048]; opts[0] = 0;
        size_t op = 0;
        for (int i = 4; i + 1 < argc; i++) {
            if (strcmp(argv[i], "--option") == 0) {
                const char *kv = argv[i + 1];
                const char *eq = strchr(kv, '=');
                if (eq && eq > kv) {
                    char k[96]; size_t kl = (size_t)(eq - kv);
                    if (kl >= sizeof(k)) kl = sizeof(k) - 1;
                    memcpy(k, kv, kl); k[kl] = 0;
                    if (op > 0 && op + 1 < sizeof(opts)) opts[op++] = ',';
                    if (op + 1 < sizeof(opts)) opts[op++] = '"';
                    jesc(opts, sizeof(opts), &op, k);
                    if (op + 2 < sizeof(opts)) { opts[op++] = '"'; opts[op++] = ':'; }
                    if (op + 1 < sizeof(opts)) opts[op++] = '"';
                    jesc(opts, sizeof(opts), &op, eq + 1);
                    if (op + 1 < sizeof(opts)) opts[op++] = '"';
                }
                i++;
            }
        }
        opts[op < sizeof(opts) ? op : sizeof(opts) - 1] = 0;
        char body[4096];
        int plan_ok = 0;
        return cmd_plan(argc, argv, argv[2], argv[3], as_json, opts, body, sizeof(body), &plan_ok);
    }
    if (strcmp(c0, "job") == 0) {
        if (argc < 3) { kpf(2, "usage: yamstackctl job run|list|status ...\n"); return 2; }
        const char *sub = argv[2];
        if (strcmp(sub, "list") == 0) {
            rpc("job.list", "{\"limit\":20}", g_resp, sizeof(g_resp));
            if (as_json) { print_json_trimmed(g_resp); return jget_bool(g_resp, "ok", 0) ? 0 : 1; }
            const char *a, *b;
            if (!jarray(g_resp, "jobs", &a, &b) || a + 1 >= b) { kpf(1, "JOBS none\n"); return 0; }
            const char *cur = a + 1;
            while (cur < b) {
                const char *oe = NULL;
                const char *os = jobj_next(cur, b, &oe);
                if (!os) break;
                char obj[4096], jid[96], kind[48], state[32], target[192];
                size_t ol = (size_t)(oe - os);
                if (ol >= sizeof(obj)) ol = sizeof(obj) - 1;
                memcpy(obj, os, ol); obj[ol] = 0;
                jget_str(obj, "job_id", jid, sizeof(jid));
                jget_str(obj, "kind", kind, sizeof(kind));
                jget_str(obj, "state", state, sizeof(state));
                jget_str(obj, "target_urn", target, sizeof(target));
                kpf(1, "JOB %s %s state=%s target=%s\n", jid, kind, state, target);
                cur = oe;
            }
            return 0;
        }
        if (strcmp(sub, "status") == 0) {
            if (argc < 4) { kpf(2, "usage: yamstackctl job status <job-id>\n"); return 2; }
            char jb[256];
            ksnprintf(jb, sizeof(jb), "{\"job_id\":\"%s\"}", argv[3]);
            rpc("job.get", jb, g_resp, sizeof(g_resp));
            if (as_json) { print_json_trimmed(g_resp); return jget_bool(g_resp, "ok", 0) ? 0 : 1; }
            if (!jget_bool(g_resp, "ok", 0)) { kpf(2, "JOB ERROR not_found\n"); return 1; }
            const char *jp = strstr(g_resp, "\"job\"");
            if (!jp) { kpf(2, "JOB ERROR not_found\n"); return 1; }
            char jid[96], kind[48], state[32], target[192];
            jget_str(jp, "job_id", jid, sizeof(jid));
            jget_str(jp, "kind", kind, sizeof(kind));
            jget_str(jp, "state", state, sizeof(state));
            jget_str(jp, "target_urn", target, sizeof(target));
            kpf(1, "JOB %s kind=%s state=%s target=%s\n", jid, kind, state, target);
            const char *a, *b;
            if (jarray(jp, "steps", &a, &b)) {
                const char *cur = a + 1;
                while (cur < b) {
                    const char *oe = NULL;
                    const char *os = jobj_next(cur, b, &oe);
                    if (!os) break;
                    char obj[2048], op[64], st[24];
                    size_t ol = (size_t)(oe - os);
                    if (ol >= sizeof(obj)) ol = sizeof(obj) - 1;
                    memcpy(obj, os, ol); obj[ol] = 0;
                    jget_str(obj, "op", op, sizeof(op));
                    jget_str(obj, "state", st, sizeof(st));
                    kpf(1, "  %ld. %s %s\n", jget_int(obj, "seq", 0), op, st);
                    cur = oe;
                }
            }
            return 0;
        }
        if (strcmp(sub, "run") == 0) {
            if (argc < 5) { kpf(2, "usage: yamstackctl job run <action> <target> --yes [--option k=v]\n"); return 2; }
            int yes = 0;
            char opts[2048]; opts[0] = 0; size_t op = 0;
            for (int i = 5; i < argc; i++) {
                if (strcmp(argv[i], "--yes") == 0) yes = 1;
                else if (strcmp(argv[i], "--option") == 0 && i + 1 < argc) {
                    const char *kv = argv[i + 1];
                    const char *eq = strchr(kv, '=');
                    if (eq && eq > kv) {
                        char k[96]; size_t kl = (size_t)(eq - kv);
                        if (kl >= sizeof(k)) kl = sizeof(k) - 1;
                        memcpy(k, kv, kl); k[kl] = 0;
                        if (op > 0 && op + 1 < sizeof(opts)) opts[op++] = ',';
                        if (op + 1 < sizeof(opts)) opts[op++] = '"';
                        jesc(opts, sizeof(opts), &op, k);
                        if (op + 2 < sizeof(opts)) { opts[op++] = '"'; opts[op++] = ':'; }
                        if (op + 1 < sizeof(opts)) opts[op++] = '"';
                        jesc(opts, sizeof(opts), &op, eq + 1);
                        if (op + 1 < sizeof(opts)) opts[op++] = '"';
                    }
                    i++;
                }
            }
            opts[op < sizeof(opts) ? op : sizeof(opts) - 1] = 0;
            return cmd_job_run(argv[3], argv[4], yes, as_json, opts);
        }
        kpf(2, "yamstackctl: unknown job subcommand\n");
        return 2;
    }
    if (strcmp(c0, "reconcile") == 0) {
        rpc("reconcile", "{}", g_resp, sizeof(g_resp));
        if (as_json) { print_json_trimmed(g_resp); return jget_bool(g_resp, "ok", 0) ? 0 : 1; }
        if (!jget_bool(g_resp, "ok", 0)) { kpf(2, "RECONCILE ERROR failed\n"); return 1; }
        int nf = jarray_count(g_resp, "findings");
        kpf(1, "RECONCILE ok findings=%d graph_rev=%ld\n", nf, jget_int(g_resp, "graph_rev", 0));
        const char *a, *b;
        if (jarray(g_resp, "findings", &a, &b)) {
            const char *cur = a + 1;
            while (cur < b) {
                const char *oe = NULL;
                const char *os = jobj_next(cur, b, &oe);
                if (!os) break;
                char obj[1024], kind[48], urn[160], detail[160];
                size_t ol = (size_t)(oe - os);
                if (ol >= sizeof(obj)) ol = sizeof(obj) - 1;
                memcpy(obj, os, ol); obj[ol] = 0;
                jget_str(obj, "kind", kind, sizeof(kind));
                jget_str(obj, "urn", urn, sizeof(urn));
                jget_str(obj, "detail", detail, sizeof(detail));
                kpf(1, "  FINDING kind=%s urn=%s %s\n", kind, urn, detail);
                cur = oe;
            }
        }
        return 0;
    }
    if (strcmp(c0, "recovery") == 0) {
        const char *sub = argc >= 3 ? argv[2] : "";
        if (strcmp(sub, "list") == 0) {
            rpc("recovery.list", "{}", g_resp, sizeof(g_resp));
            if (as_json) { print_json_trimmed(g_resp); return jget_bool(g_resp, "ok", 0) ? 0 : 1; }
            const char *a, *b;
            if (!jarray(g_resp, "recovery", &a, &b) || a + 1 >= b) { kpf(1, "RECOVERY none\n"); return 0; }
            const char *cur = a + 1;
            while (cur < b) {
                const char *oe = NULL;
                const char *os = jobj_next(cur, b, &oe);
                if (!os) break;
                char obj[2048], urn[160], host[96];
                size_t ol = (size_t)(oe - os);
                if (ol >= sizeof(obj)) ol = sizeof(obj) - 1;
                memcpy(obj, os, ol); obj[ol] = 0;
                jget_str(obj, "urn", urn, sizeof(urn));
                jget_str(obj, "orig_host", host, sizeof(host));
                kpf(1, "RECOVERY %s host=%s has_db_backup=%s expires_ms=%ld\n", urn, host,
                       jget_bool(obj, "has_db_backup", 0) ? "true" : "false", jget_int(obj, "expires_ms", 0));
                cur = oe;
            }
            return 0;
        }
        if (strcmp(sub, "restore") == 0) {
            if (argc < 4) { kpf(2, "usage: yamstackctl recovery restore <urn> --yes\n"); return 2; }
            int yes = 0;
            for (int i = 4; i < argc; i++) if (strcmp(argv[i], "--yes") == 0) yes = 1;
            return cmd_job_run("recovery.restore", argv[3], yes, as_json, "");
        }
        kpf(2, "yamstackctl: unknown recovery subcommand\n");
        return 2;
    }
    kpf(2, "yamstackctl: unknown command '%s'\n", c0);
    return 2;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    syscall1(SYS_EXIT, (uint64_t)main(argc, argv));
    for (;;) syscall0(SYS_YIELD);
}
