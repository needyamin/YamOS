/* ============================================================================
 * Native YamOS Developer Coreutils (pure C11, zero Linux compat)
 * Commands: diff (Myers O(ND)), grep (bounded regex), find, head, tail, wc,
 *           sort, uniq, dig, nslookup, sha256sum, sha1sum, cp, mv, rm, mkdir,
 *           chmod, env
 * ============================================================================ */
#include "yam_utils.h"
#include "../yamgit/yam_git.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/stat.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
extern char **environ;
#else
#include "../libyam/syscall.h"
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
void  *malloc(size_t size);
void  *calloc(size_t nmemb, size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
int64_t yam_pal_net_resolve_ipv4(const char *host);
#endif

#include "mbedtls/sha256.h"
#include "mbedtls/sha1.h"

static void u_err(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    if (!msg) msg = "";
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

static int u_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static int u_isdigit(int c) { return c >= '0' && c <= '9'; }
static int u_isspace(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }
static int u_isword(int c)  { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }

static int u_parse_int(const char *s, int def) {
    if (!s || !s[0]) return def;
    int neg = 0, v = 0;
    if (*s == '-') { neg = 1; s++; }
    if (!u_isdigit(*s)) return def;
    while (u_isdigit(*s)) { v = v * 10 + (*s++ - '0'); }
    return neg ? -v : v;
}

static void u_append_u64(yam_strbuf_t *sb, uint64_t v) {
    char rev[24];
    int n = 0;
    if (v == 0) { (void)yam_sb_append(sb, "0", 1u); return; }
    while (v > 0) { rev[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    char out[24];
    for (int i = 0; i < n; i++) out[i] = rev[n - 1 - i];
    (void)yam_sb_append(sb, out, (size_t)n);
}

static void u_append_i64(yam_strbuf_t *sb, int64_t v) {
    if (v < 0) {
        (void)yam_sb_append(sb, "-", 1u);
        u_append_u64(sb, (uint64_t)(-(v + 1)) + 1u);
    } else {
        u_append_u64(sb, (uint64_t)v);
    }
}

static int u_join(const char *a, const char *b, char *out, size_t cap) {
    size_t la = strlen(a);
    while (la > 1u && a[la - 1u] == '/') la--;
    size_t lb = strlen(b);
    if (la + 1u + lb + 1u > cap) return -1;
    memcpy(out, a, la);
    if (la == 1u && a[0] == '/') {
        memcpy(out + 1u, b, lb + 1u);
    } else {
        out[la] = '/';
        memcpy(out + la + 1u, b, lb + 1u);
    }
    return 0;
}

static const char *u_basename(const char *p) {
    size_t n = strlen(p);
    while (n > 1u && p[n - 1u] == '/') n--;
    size_t i = n;
    while (i > 0 && p[i - 1u] != '/') i--;
    return p + i;
}

static void u_hex(const uint8_t *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2u]      = hx[in[i] >> 4];
        out[i * 2u + 1u] = hx[in[i] & 0xFu];
    }
    out[n * 2u] = '\0';
}

/* Simple glob matcher (*, ?) */
static int u_glob_match(const char *pat, const char *s, int icase) {
    while (*pat && *s) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            while (*s) {
                if (u_glob_match(pat, s, icase)) return 1;
                s++;
            }
            return 0;
        }
        if (*pat == '?') { pat++; s++; continue; }
        int a = icase ? u_tolower((unsigned char)*pat) : (unsigned char)*pat;
        int b = icase ? u_tolower((unsigned char)*s)   : (unsigned char)*s;
        if (a != b) return 0;
        pat++; s++;
    }
    while (*pat == '*') pat++;
    return (*pat == '\0' && *s == '\0');
}

/* ============================================================================
 * 1. Myers O(ND) Unified Diff (used by `diff -u` and `git diff`)
 * ============================================================================ */
typedef struct {
    const char *ptr;
    size_t len;
} diff_line_t;

static int split_lines(const uint8_t *buf, size_t len, diff_line_t **out, size_t *count) {
    *out = NULL;
    *count = 0;
    if (!len) return 0;
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\n') n++;
    }
    if (buf[len - 1u] != '\n') n++;
    diff_line_t *arr = (diff_line_t *)malloc(n * sizeof(diff_line_t));
    if (!arr) return -1;
    size_t idx = 0, start = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\n') {
            size_t ll = i - start;
            if (ll > 0 && buf[start + ll - 1u] == '\r') ll--;
            arr[idx].ptr = (const char *)(buf + start);
            arr[idx].len = ll;
            idx++;
            start = i + 1u;
        }
    }
    if (start < len) {
        size_t ll = len - start;
        if (ll > 0 && buf[start + ll - 1u] == '\r') ll--;
        arr[idx].ptr = (const char *)(buf + start);
        arr[idx].len = ll;
        idx++;
    }
    *out = arr;
    *count = idx;
    return 0;
}

static int line_eq(const diff_line_t *a, const diff_line_t *b) {
    return a->len == b->len && (a->len == 0 || memcmp(a->ptr, b->ptr, a->len) == 0);
}

typedef struct {
    char op;   /* ' ', '-', '+' */
    int  ai;   /* 1-based line in A (if op != '+') */
    int  bi;   /* 1-based line in B (if op != '-') */
    const char *ptr;
    size_t len;
} edit_op_t;

static int append_edit(edit_op_t **ops, size_t *n, size_t *cap,
                       char op, int ai, int bi, const diff_line_t *ln) {
    if (*n == *cap) {
        size_t nc = *cap ? (*cap * 2u) : 64u;
        edit_op_t *na = (edit_op_t *)realloc(*ops, nc * sizeof(edit_op_t));
        if (!na) return -1;
        *ops = na; *cap = nc;
    }
    (*ops)[*n].op = op;
    (*ops)[*n].ai = ai;
    (*ops)[*n].bi = bi;
    (*ops)[*n].ptr = ln->ptr;
    (*ops)[*n].len = ln->len;
    (*n)++;
    return 0;
}

int yam_diff_unified(const char *label_a, const uint8_t *a, size_t alen,
                     const char *label_b, const uint8_t *b, size_t blen,
                     int ctx_lines, char **out_buf, size_t *out_len) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (ctx_lines < 0) ctx_lines = 3;

    if (alen == blen && (alen == 0 || memcmp(a, b, alen) == 0)) return 0;

    diff_line_t *la = NULL, *lb = NULL;
    size_t na = 0, nb = 0;
    if (split_lines(a, alen, &la, &na) != 0 || split_lines(b, blen, &lb, &nb) != 0) {
        free(la); free(lb); return -1;
    }

    /* Trim common prefix/suffix to keep Myers DP compact and fast */
    size_t pre = 0;
    while (pre < na && pre < nb && line_eq(&la[pre], &lb[pre])) pre++;
    size_t suf = 0;
    while (suf < (na - pre) && suf < (nb - pre) &&
           line_eq(&la[na - 1u - suf], &lb[nb - 1u - suf])) suf++;

    int N = (int)(na - pre - suf);
    int M = (int)(nb - pre - suf);
    int maxD = N + M;

    edit_op_t *ops = NULL;
    size_t n_ops = 0, cap_ops = 0;
    for (size_t i = 0; i < pre; i++) {
        (void)append_edit(&ops, &n_ops, &cap_ops, ' ', (int)i + 1, (int)i + 1, &la[i]);
    }

    const int HARD_MAX_D = 1024;
    if (N == 0 && M > 0) {
        for (int j = 0; j < M; j++)
            (void)append_edit(&ops, &n_ops, &cap_ops, '+', 0, (int)pre + j + 1, &lb[pre + (size_t)j]);
    } else if (M == 0 && N > 0) {
        for (int i = 0; i < N; i++)
            (void)append_edit(&ops, &n_ops, &cap_ops, '-', (int)pre + i + 1, 0, &la[pre + (size_t)i]);
    } else if (maxD > 0) {
        int limitD = maxD < HARD_MAX_D ? maxD : HARD_MAX_D;
        int off = limitD + 1;
        size_t stride = (size_t)(2 * limitD + 3);
        int *trace = (int *)malloc((size_t)(limitD + 1) * stride * sizeof(int));
        int *v = (int *)calloc(stride, sizeof(int));
        int found_d = -1;

        if (trace && v) {
            for (int d = 0; d <= limitD; d++) {
                memcpy(trace + (size_t)d * stride, v, stride * sizeof(int));
                for (int k = -d; k <= d; k += 2) {
                    int x;
                    if (k == -d || (k != d && v[off + k - 1] < v[off + k + 1])) {
                        x = v[off + k + 1];
                    } else {
                        x = v[off + k - 1] + 1;
                    }
                    int y = x - k;
                    while (x < N && y < M &&
                           line_eq(&la[pre + (size_t)x], &lb[pre + (size_t)y])) {
                        x++; y++;
                    }
                    v[off + k] = x;
                    if (x >= N && y >= M) { found_d = d; break; }
                }
                if (found_d >= 0) break;
            }
        }

        if (found_d >= 0 && trace) {
            edit_op_t *rev = NULL;
            size_t nr = 0, cr = 0;
            int x = N, y = M;
            for (int d = found_d; d > 0; d--) {
                int *vp = trace + (size_t)d * stride;
                int k = x - y;
                int prev_k;
                if (k == -d || (k != d && vp[off + k - 1] < vp[off + k + 1])) {
                    prev_k = k + 1;
                } else {
                    prev_k = k - 1;
                }
                int prev_x = vp[off + prev_k];
                int prev_y = prev_x - prev_k;
                while (x > prev_x && y > prev_y) {
                    x--; y--;
                    (void)append_edit(&rev, &nr, &cr, ' ', (int)pre + x + 1, (int)pre + y + 1, &la[pre + (size_t)x]);
                }
                if (x == prev_x) {
                    y--;
                    (void)append_edit(&rev, &nr, &cr, '+', 0, (int)pre + y + 1, &lb[pre + (size_t)y]);
                } else {
                    x--;
                    (void)append_edit(&rev, &nr, &cr, '-', (int)pre + x + 1, 0, &la[pre + (size_t)x]);
                }
            }
            while (x > 0 && y > 0) {
                x--; y--;
                (void)append_edit(&rev, &nr, &cr, ' ', (int)pre + x + 1, (int)pre + y + 1, &la[pre + (size_t)x]);
            }
            for (size_t i = nr; i > 0; i--) {
                diff_line_t dl = { rev[i - 1u].ptr, rev[i - 1u].len };
                (void)append_edit(&ops, &n_ops, &cap_ops, rev[i - 1u].op,
                                  rev[i - 1u].ai, rev[i - 1u].bi, &dl);
            }
            free(rev);
        } else {
            /* Fallback when edit distance exceeds HARD_MAX_D: emit block replace */
            for (int i = 0; i < N; i++)
                (void)append_edit(&ops, &n_ops, &cap_ops, '-', (int)pre + i + 1, 0, &la[pre + (size_t)i]);
            for (int j = 0; j < M; j++)
                (void)append_edit(&ops, &n_ops, &cap_ops, '+', 0, (int)pre + j + 1, &lb[pre + (size_t)j]);
        }
        free(trace);
        free(v);
    }

    for (size_t i = 0; i < suf; i++) {
        size_t ai = na - suf + i;
        size_t bi = nb - suf + i;
        (void)append_edit(&ops, &n_ops, &cap_ops, ' ', (int)ai + 1, (int)bi + 1, &la[ai]);
    }

    yam_strbuf_t sb = {0};
    (void)yam_sb_append_str(&sb, "--- ");
    (void)yam_sb_append_str(&sb, label_a ? label_a : "a");
    (void)yam_sb_append_str(&sb, "\n+++ ");
    (void)yam_sb_append_str(&sb, label_b ? label_b : "b");
    (void)yam_sb_append_str(&sb, "\n");

    size_t i = 0;
    int any_hunk = 0;
    while (i < n_ops) {
        if (ops[i].op == ' ') { i++; continue; }
        any_hunk = 1;
        size_t hs = (i > (size_t)ctx_lines) ? (i - (size_t)ctx_lines) : 0u;
        size_t he = i;
        while (he < n_ops) {
            if (ops[he].op != ' ') { he++; continue; }
            size_t run = 0;
            while (he + run < n_ops && ops[he + run].op == ' ') run++;
            if (he + run < n_ops && run <= (size_t)(ctx_lines * 2)) {
                he += run;
            } else {
                size_t take = run < (size_t)ctx_lines ? run : (size_t)ctx_lines;
                he += take;
                break;
            }
        }
        int a_start = 0, a_cnt = 0, b_start = 0, b_cnt = 0;
        for (size_t k = hs; k < he; k++) {
            if (ops[k].op != '+') {
                if (a_start == 0) a_start = ops[k].ai;
                a_cnt++;
            }
            if (ops[k].op != '-') {
                if (b_start == 0) b_start = ops[k].bi;
                b_cnt++;
            }
        }
        if (a_start == 0) a_start = 1;
        if (b_start == 0) b_start = 1;
        (void)yam_sb_append_str(&sb, "@@ -");
        u_append_i64(&sb, a_start);
        (void)yam_sb_append_str(&sb, ",");
        u_append_i64(&sb, a_cnt);
        (void)yam_sb_append_str(&sb, " +");
        u_append_i64(&sb, b_start);
        (void)yam_sb_append_str(&sb, ",");
        u_append_i64(&sb, b_cnt);
        (void)yam_sb_append_str(&sb, " @@\n");
        for (size_t k = hs; k < he; k++) {
            (void)yam_sb_append(&sb, &ops[k].op, 1u);
            (void)yam_sb_append(&sb, ops[k].ptr, ops[k].len);
            (void)yam_sb_append(&sb, "\n", 1u);
        }
        i = he;
    }

    free(ops);
    free(la);
    free(lb);

    if (!any_hunk) { yam_sb_free(&sb); return 0; }
    if (out_buf) *out_buf = sb.data;
    else yam_sb_free(&sb);
    if (out_len) *out_len = sb.len;
    return 1;
}

/* ============================================================================
 * 2. Bounded Regex Engine for `grep`
 * Supports: ^, $, ., *, +, ?, [abc], [a-z], [^...], \d, \w, \s, escapes
 * ============================================================================ */
static int rx_match_atom(const char *p, size_t *step_out, char ch, int icase) {
    unsigned char uc = (unsigned char)ch;
    int c = icase ? u_tolower(uc) : uc;
    if (*p == '\\' && p[1]) {
        *step_out = 2u;
        char e = p[1];
        if (e == 'd') return u_isdigit(uc);
        if (e == 'w') return u_isword(uc);
        if (e == 's') return u_isspace(uc);
        int ec = icase ? u_tolower((unsigned char)e) : (unsigned char)e;
        return c == ec;
    }
    if (*p == '.') {
        *step_out = 1u;
        return ch != '\n';
    }
    if (*p == '[') {
        const char *q = p + 1;
        int neg = 0, matched = 0;
        if (*q == '^') { neg = 1; q++; }
        while (*q && *q != ']') {
            if (q[1] == '-' && q[2] && q[2] != ']') {
                int lo = icase ? u_tolower((unsigned char)q[0]) : (unsigned char)q[0];
                int hi = icase ? u_tolower((unsigned char)q[2]) : (unsigned char)q[2];
                if (c >= lo && c <= hi) matched = 1;
                q += 3;
            } else if (*q == '\\' && q[1]) {
                int qc = icase ? u_tolower((unsigned char)q[1]) : (unsigned char)q[1];
                if (c == qc) matched = 1;
                q += 2;
            } else {
                int qc = icase ? u_tolower((unsigned char)*q) : (unsigned char)*q;
                if (c == qc) matched = 1;
                q++;
            }
        }
        if (*q == ']') {
            *step_out = (size_t)(q - p) + 1u;
            return neg ? !matched : matched;
        }
    }
    *step_out = 1u;
    int pc = icase ? u_tolower((unsigned char)*p) : (unsigned char)*p;
    return c == pc;
}

static size_t rx_atom_len(const char *p) {
    if (*p == '\\' && p[1]) return 2u;
    if (*p == '[') {
        const char *q = p + 1;
        if (*q == '^') q++;
        while (*q && *q != ']') {
            if (*q == '\\' && q[1]) q += 2;
            else q++;
        }
        if (*q == ']') return (size_t)(q - p) + 1u;
    }
    return 1u;
}

static int rx_match_here(const char *p, const char *s, const char *end, int icase, int depth) {
    if (depth > 256) return 0;
    if (!*p) return 1;
    if (*p == '$' && !p[1]) return s == end;

    size_t al = rx_atom_len(p);
    char q = p[al];
    if (q == '*' || q == '+' || q == '?') {
        const char *rest = p + al + 1u;
        size_t min_rep = (q == '+') ? 1u : 0u;
        size_t max_rep = (q == '?') ? 1u : (size_t)(end - s);
        size_t rep = 0;
        while (rep < max_rep) {
            size_t dummy = 0;
            if (!rx_match_atom(p, &dummy, s[rep], icase)) break;
            rep++;
        }
        if (rep < min_rep) return 0;
        for (size_t k = rep + 1u; k > min_rep; k--) {
            if (rx_match_here(rest, s + k - 1u, end, icase, depth + 1)) return 1;
        }
        return 0;
    }
    if (s >= end) return 0;
    size_t dummy = 0;
    if (!rx_match_atom(p, &dummy, *s, icase)) return 0;
    return rx_match_here(p + al, s + 1, end, icase, depth + 1);
}

static int rx_search(const char *pat, const char *line, size_t len, int icase, int fixed) {
    if (fixed) {
        size_t pl = strlen(pat);
        if (pl == 0) return 1;
        if (pl > len) return 0;
        for (size_t i = 0; i <= len - pl; i++) {
            int ok = 1;
            for (size_t j = 0; j < pl; j++) {
                int a = icase ? u_tolower((unsigned char)pat[j]) : (unsigned char)pat[j];
                int b = icase ? u_tolower((unsigned char)line[i + j]) : (unsigned char)line[i + j];
                if (a != b) { ok = 0; break; }
            }
            if (ok) return 1;
        }
        return 0;
    }
    const char *end = line + len;
    if (*pat == '^') return rx_match_here(pat + 1, line, end, icase, 0);
    for (const char *s = line; s <= end; s++) {
        if (rx_match_here(pat, s, end, icase, 0)) return 1;
    }
    return 0;
}

typedef struct {
    const char *pat;
    int icase, lnum, invert, recurs, count_only, list_files, fixed, multi;
    int found_any;
} grep_opts_t;

static void grep_file(const char *path, const grep_opts_t *o, yam_strbuf_t *out) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) return;
    diff_line_t *lines = NULL;
    size_t nl = 0;
    if (split_lines(buf, len, &lines, &nl) != 0) { free(buf); return; }
    uint64_t hits = 0;
    for (size_t i = 0; i < nl; i++) {
        int m = rx_search(o->pat, lines[i].ptr, lines[i].len, o->icase, o->fixed);
        if (o->invert) m = !m;
        if (m) {
            hits++;
            if (o->list_files) {
                (void)yam_sb_append_str(out, path);
                (void)yam_sb_append_str(out, "\n");
                break;
            }
            if (!o->count_only) {
                if (o->multi) { (void)yam_sb_append_str(out, path); (void)yam_sb_append_str(out, ":"); }
                if (o->lnum)  { u_append_u64(out, i + 1u); (void)yam_sb_append_str(out, ":"); }
                (void)yam_sb_append(out, lines[i].ptr, lines[i].len);
                (void)yam_sb_append_str(out, "\n");
            }
        }
    }
    if (hits > 0) ((grep_opts_t *)o)->found_any = 1;
    if (o->count_only) {
        if (o->multi) { (void)yam_sb_append_str(out, path); (void)yam_sb_append_str(out, ":"); }
        u_append_u64(out, hits);
        (void)yam_sb_append_str(out, "\n");
    }
    free(lines);
    free(buf);
}

static void grep_walk(const char *path, grep_opts_t *o, yam_strbuf_t *out, int depth) {
    if (depth > 32) return;
    uint32_t sz = 0, mt = 0, mode = 0, ino = 0;
    if (yam_fs_stat_info(path, &sz, &mt, &mode, &ino) != 0) return;
    if ((mode & 0170000u) == 0040000u) {
        if (!o->recurs) return;
        char **names = NULL; size_t cnt = 0;
        if (yam_fs_listdir(path, &names, &cnt) != 0) return;
        for (size_t i = 0; i < cnt; i++) {
            if (strcmp(names[i], ".git") == 0) continue;
            char child[1024];
            if (u_join(path, names[i], child, sizeof(child)) == 0) {
                grep_walk(child, o, out, depth + 1);
            }
        }
        yam_fs_free_list(names, cnt);
    } else {
        grep_file(path, o, out);
    }
}

static int cmd_grep(int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    grep_opts_t o;
    memset(&o, 0, sizeof(o));
    const char *paths[64];
    int np = 0;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (a[0] == '-' && a[1] && !o.pat) {
            for (const char *f = a + 1; *f; f++) {
                if (*f == 'i') o.icase = 1;
                else if (*f == 'n') o.lnum = 1;
                else if (*f == 'v') o.invert = 1;
                else if (*f == 'r' || *f == 'R') o.recurs = 1;
                else if (*f == 'c') o.count_only = 1;
                else if (*f == 'l') o.list_files = 1;
                else if (*f == 'F') o.fixed = 1;
            }
        } else if (!o.pat) {
            o.pat = a;
        } else if (np < 64) {
            paths[np++] = a;
        }
    }
    if (!o.pat) { u_err(err, ecap, "usage: grep [-invrclF] <pattern> <path...>"); return 2; }
    if (np == 0) paths[np++] = ".";
    o.multi = (np > 1 || o.recurs);
    for (int i = 0; i < np; i++) grep_walk(paths[i], &o, out, 0);
    return o.found_any ? 0 : 1;
}

/* ============================================================================
 * 3. `find <dir> [-name glob] [-type f|d] [-maxdepth N]`
 * ============================================================================ */
typedef struct {
    const char *name_glob;
    char type_filter; /* 0, 'f', 'd' */
    int maxdepth;
} find_opts_t;

static void find_walk(const char *path, const find_opts_t *o, int depth, yam_strbuf_t *out) {
    uint32_t sz = 0, mt = 0, mode = 0, ino = 0;
    if (yam_fs_stat_info(path, &sz, &mt, &mode, &ino) != 0) return;
    int is_dir = ((mode & 0170000u) == 0040000u);
    int type_ok = (!o->type_filter) || (o->type_filter == 'd' && is_dir) || (o->type_filter == 'f' && !is_dir);
    int name_ok = (!o->name_glob) || u_glob_match(o->name_glob, u_basename(path), 0);
    if (type_ok && name_ok) {
        (void)yam_sb_append_str(out, path);
        (void)yam_sb_append_str(out, "\n");
    }
    if (is_dir && depth < o->maxdepth) {
        char **names = NULL; size_t cnt = 0;
        if (yam_fs_listdir(path, &names, &cnt) != 0) return;
        for (size_t i = 0; i < cnt; i++) {
            char child[1024];
            if (u_join(path, names[i], child, sizeof(child)) == 0) {
                find_walk(child, o, depth + 1, out);
            }
        }
        yam_fs_free_list(names, cnt);
    }
}

static int cmd_find(int argc, const char **argv, yam_strbuf_t *out) {
    const char *root = ".";
    find_opts_t o = { NULL, 0, 32 };
    int i = 1;
    if (i < argc && argv[i][0] != '-') root = argv[i++];
    for (; i < argc; i++) {
        if (strcmp(argv[i], "-name") == 0 && i + 1 < argc) o.name_glob = argv[++i];
        else if (strcmp(argv[i], "-type") == 0 && i + 1 < argc) o.type_filter = argv[++i][0];
        else if (strcmp(argv[i], "-maxdepth") == 0 && i + 1 < argc) o.maxdepth = u_parse_int(argv[++i], 32);
    }
    find_walk(root, &o, 0, out);
    return 0;
}

/* ============================================================================
 * 4. `head`, `tail`, `wc`, `sort`, `uniq`
 * ============================================================================ */
static int cmd_head_tail(int is_tail, int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    int n_lines = 10, n_bytes = -1;
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) n_lines = u_parse_int(argv[++i], 10);
        else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) n_bytes = u_parse_int(argv[++i], 0);
        else if (argv[i][0] == '-' && u_isdigit(argv[i][1])) n_lines = u_parse_int(argv[i] + 1, 10);
        else path = argv[i];
    }
    if (!path) { u_err(err, ecap, is_tail ? "usage: tail [-n N|-c N] <file>" : "usage: head [-n N|-c N] <file>"); return 2; }
    uint8_t *buf = NULL; size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) { u_err(err, ecap, "cannot read file"); return 1; }
    if (n_bytes >= 0) {
        size_t nb = (size_t)n_bytes;
        if (nb > len) nb = len;
        if (is_tail) (void)yam_sb_append(out, (const char *)(buf + len - nb), nb);
        else         (void)yam_sb_append(out, (const char *)buf, nb);
    } else {
        diff_line_t *lines = NULL; size_t nl = 0;
        if (split_lines(buf, len, &lines, &nl) == 0) {
            size_t start = 0, end = nl;
            if (is_tail) {
                start = ((size_t)n_lines < nl) ? (nl - (size_t)n_lines) : 0u;
            } else {
                end = ((size_t)n_lines < nl) ? (size_t)n_lines : nl;
            }
            for (size_t i = start; i < end; i++) {
                (void)yam_sb_append(out, lines[i].ptr, lines[i].len);
                (void)yam_sb_append_str(out, "\n");
            }
            free(lines);
        }
    }
    free(buf);
    return 0;
}

static int cmd_wc(int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    int want_l = 0, want_w = 0, want_c = 0;
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '-' && argv[i][1]) {
            for (const char *f = argv[i] + 1; *f; f++) {
                if (*f == 'l') want_l = 1;
                else if (*f == 'w') want_w = 1;
                else if (*f == 'c') want_c = 1;
            }
        } else path = argv[i];
    }
    if (!want_l && !want_w && !want_c) { want_l = want_w = want_c = 1; }
    if (!path) { u_err(err, ecap, "usage: wc [-lwc] <file>"); return 2; }
    uint8_t *buf = NULL; size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) { u_err(err, ecap, "cannot read file"); return 1; }
    uint64_t lc = 0, wc = 0;
    int in_word = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\n') lc++;
        if (u_isspace(buf[i])) in_word = 0;
        else if (!in_word) { in_word = 1; wc++; }
    }
    int first = 1;
    if (want_l) { u_append_u64(out, lc); first = 0; }
    if (want_w) { if (!first) (void)yam_sb_append_str(out, " "); u_append_u64(out, wc); first = 0; }
    if (want_c) { if (!first) (void)yam_sb_append_str(out, " "); u_append_u64(out, len); }
    (void)yam_sb_append_str(out, " ");
    (void)yam_sb_append_str(out, path);
    (void)yam_sb_append_str(out, "\n");
    free(buf);
    return 0;
}

static int64_t line_to_i64(const diff_line_t *l) {
    size_t i = 0;
    while (i < l->len && u_isspace((unsigned char)l->ptr[i])) i++;
    int neg = 0;
    if (i < l->len && l->ptr[i] == '-') { neg = 1; i++; }
    int64_t v = 0;
    while (i < l->len && u_isdigit((unsigned char)l->ptr[i])) {
        v = v * 10 + (l->ptr[i++] - '0');
    }
    return neg ? -v : v;
}

static int cmp_lines(const diff_line_t *a, const diff_line_t *b, int numeric, int rev) {
    int c = 0;
    if (numeric) {
        int64_t va = line_to_i64(a), vb = line_to_i64(b);
        c = (va < vb) ? -1 : (va > vb) ? 1 : 0;
    } else {
        size_t ml = a->len < b->len ? a->len : b->len;
        if (ml > 0) c = memcmp(a->ptr, b->ptr, ml);
        if (c == 0) c = (a->len < b->len) ? -1 : (a->len > b->len) ? 1 : 0;
    }
    return rev ? -c : c;
}

static int cmd_sort(int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    int rev = 0, numeric = 0, uniq = 0;
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '-' && argv[i][1]) {
            for (const char *f = argv[i] + 1; *f; f++) {
                if (*f == 'r') rev = 1;
                else if (*f == 'n') numeric = 1;
                else if (*f == 'u') uniq = 1;
            }
        } else path = argv[i];
    }
    if (!path) { u_err(err, ecap, "usage: sort [-rnu] <file>"); return 2; }
    uint8_t *buf = NULL; size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) { u_err(err, ecap, "cannot read file"); return 1; }
    diff_line_t *lines = NULL; size_t nl = 0;
    if (split_lines(buf, len, &lines, &nl) != 0) { free(buf); return 1; }
    /* Simple insertion/shell sort — freestanding, zero qsort global state */
    for (size_t gap = nl / 2u; gap > 0; gap /= 2u) {
        for (size_t i = gap; i < nl; i++) {
            diff_line_t tmp = lines[i];
            size_t j = i;
            while (j >= gap && cmp_lines(&lines[j - gap], &tmp, numeric, rev) > 0) {
                lines[j] = lines[j - gap];
                j -= gap;
            }
            lines[j] = tmp;
        }
    }
    for (size_t i = 0; i < nl; i++) {
        if (uniq && i > 0 && line_eq(&lines[i], &lines[i - 1u])) continue;
        (void)yam_sb_append(out, lines[i].ptr, lines[i].len);
        (void)yam_sb_append_str(out, "\n");
    }
    free(lines);
    free(buf);
    return 0;
}

static int cmd_uniq(int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    int show_cnt = 0, dup_only = 0;
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '-' && argv[i][1]) {
            for (const char *f = argv[i] + 1; *f; f++) {
                if (*f == 'c') show_cnt = 1;
                else if (*f == 'd') dup_only = 1;
            }
        } else path = argv[i];
    }
    if (!path) { u_err(err, ecap, "usage: uniq [-cd] <file>"); return 2; }
    uint8_t *buf = NULL; size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) != 0) { u_err(err, ecap, "cannot read file"); return 1; }
    diff_line_t *lines = NULL; size_t nl = 0;
    if (split_lines(buf, len, &lines, &nl) != 0) { free(buf); return 1; }
    size_t i = 0;
    while (i < nl) {
        size_t j = i + 1u;
        while (j < nl && line_eq(&lines[i], &lines[j])) j++;
        uint64_t cnt = (uint64_t)(j - i);
        if (!dup_only || cnt > 1u) {
            if (show_cnt) { u_append_u64(out, cnt); (void)yam_sb_append_str(out, " "); }
            (void)yam_sb_append(out, lines[i].ptr, lines[i].len);
            (void)yam_sb_append_str(out, "\n");
        }
        i = j;
    }
    free(lines);
    free(buf);
    return 0;
}

/* ============================================================================
 * 5. `sha256sum` / `sha1sum` (mbedTLS + `-c` verify)
 * ============================================================================ */
static void compute_hash(int is_sha1, const uint8_t *data, size_t len, char *hex_out) {
    if (is_sha1) {
        uint8_t d[20];
        mbedtls_sha1(data, len, d);
        u_hex(d, 20u, hex_out);
    } else {
        uint8_t d[32];
        mbedtls_sha256(data, len, d, 0);
        u_hex(d, 32u, hex_out);
    }
}

static int cmd_hashsum(int is_sha1, int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    int check = 0;
    const char *files[32];
    int nf = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0) check = 1;
        else if (nf < 32) files[nf++] = argv[i];
    }
    if (nf == 0) { u_err(err, ecap, "usage: sha256sum [-c] <file...>"); return 2; }
    int fails = 0;
    if (check) {
        uint8_t *buf = NULL; size_t len = 0;
        if (yam_fs_read_file(files[0], &buf, &len) != 0) { u_err(err, ecap, "cannot read checksum file"); return 1; }
        diff_line_t *lines = NULL; size_t nl = 0;
        if (split_lines(buf, len, &lines, &nl) == 0) {
            size_t hlen = is_sha1 ? 40u : 64u;
            for (size_t i = 0; i < nl; i++) {
                if (lines[i].len < hlen + 2u) continue;
                size_t p = hlen;
                while (p < lines[i].len && (lines[i].ptr[p] == ' ' || lines[i].ptr[p] == '*')) p++;
                char fpath[512];
                size_t fl = lines[i].len - p;
                if (fl == 0 || fl >= sizeof(fpath)) continue;
                memcpy(fpath, lines[i].ptr + p, fl); fpath[fl] = '\0';
                uint8_t *fb = NULL; size_t fbl = 0;
                char got[65];
                int ok = 0;
                if (yam_fs_read_file(fpath, &fb, &fbl) == 0) {
                    compute_hash(is_sha1, fb, fbl, got);
                    free(fb);
                    ok = (strncmp(got, lines[i].ptr, hlen) == 0);
                }
                (void)yam_sb_append_str(out, fpath);
                (void)yam_sb_append_str(out, ok ? ": OK\n" : ": FAILED\n");
                if (!ok) fails++;
            }
            free(lines);
        }
        free(buf);
        return fails ? 1 : 0;
    }
    for (int i = 0; i < nf; i++) {
        uint8_t *buf = NULL; size_t len = 0;
        if (yam_fs_read_file(files[i], &buf, &len) != 0) { fails++; continue; }
        char hex[65];
        compute_hash(is_sha1, buf, len, hex);
        free(buf);
        (void)yam_sb_append_str(out, hex);
        (void)yam_sb_append_str(out, "  ");
        (void)yam_sb_append_str(out, files[i]);
        (void)yam_sb_append_str(out, "\n");
    }
    return fails ? 1 : 0;
}

/* ============================================================================
 * 6. `dig` / `nslookup`
 * ============================================================================ */
static int cmd_dns(int argc, const char **argv, yam_strbuf_t *out, char *err, size_t ecap) {
    const char *host = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '+' || argv[i][0] == '@' || argv[i][0] == '-') continue;
        host = argv[i];
        break;
    }
    if (!host) { u_err(err, ecap, "usage: dig <hostname>"); return 2; }
#ifdef YAM_HOST_TEST
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
        u_err(err, ecap, "DNS lookup failed");
        return 1;
    }
    struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
    char ip[32];
    inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
    freeaddrinfo(res);
    (void)yam_sb_append_str(out, host);
    (void)yam_sb_append_str(out, "  IN  A  ");
    (void)yam_sb_append_str(out, ip);
    (void)yam_sb_append_str(out, "\n");
    return 0;
#else
    int64_t ipv4 = yam_pal_net_resolve_ipv4(host);
    if (ipv4 == -13) { u_err(err, ecap, "DNS lookup blocked by policy (dev_dns_lookup)"); return 13; }
    if (ipv4 <= 0) { u_err(err, ecap, "DNS lookup failed"); return 1; }
    uint32_t ip = (uint32_t)ipv4;
    (void)yam_sb_append_str(out, host);
    (void)yam_sb_append_str(out, "  IN  A  ");
    u_append_u64(out, (ip >> 24) & 0xFFu); (void)yam_sb_append_str(out, ".");
    u_append_u64(out, (ip >> 16) & 0xFFu); (void)yam_sb_append_str(out, ".");
    u_append_u64(out, (ip >> 8)  & 0xFFu); (void)yam_sb_append_str(out, ".");
    u_append_u64(out, ip & 0xFFu);
    (void)yam_sb_append_str(out, "\n");
    return 0;
#endif
}

/* ============================================================================
 * 7. File ops: `cp`, `mv`, `rm`, `mkdir`, `chmod`, `env`
 * ============================================================================ */
static int copy_rec(const char *src, const char *dst, int recurs) {
    uint32_t sz = 0, mt = 0, mode = 0, ino = 0;
    if (yam_fs_stat_info(src, &sz, &mt, &mode, &ino) != 0) return -1;
    if ((mode & 0170000u) == 0040000u) {
        if (!recurs) return -1;
        (void)yam_fs_mkdir_p(dst, 0755u);
        char **names = NULL; size_t cnt = 0;
        if (yam_fs_listdir(src, &names, &cnt) != 0) return -1;
        int rc = 0;
        for (size_t i = 0; i < cnt; i++) {
            char cs[1024], cd[1024];
            if (u_join(src, names[i], cs, sizeof(cs)) != 0 || u_join(dst, names[i], cd, sizeof(cd)) != 0) { rc = -1; break; }
            if (copy_rec(cs, cd, 1) != 0) { rc = -1; break; }
        }
        yam_fs_free_list(names, cnt);
        return rc;
    }
    uint8_t *buf = NULL; size_t len = 0;
    if (yam_fs_read_file(src, &buf, &len) != 0) return -1;
    int rc = yam_fs_write_file_atomic(dst, buf, len, (mode & 0777u) ? (mode & 0777u) : 0644u);
    free(buf);
    return rc;
}

static int rm_rec(const char *path, int recurs) {
    uint32_t sz = 0, mt = 0, mode = 0, ino = 0;
    if (yam_fs_stat_info(path, &sz, &mt, &mode, &ino) != 0) return -1;
    if ((mode & 0170000u) == 0040000u) {
        if (!recurs) return -1;
        char **names = NULL; size_t cnt = 0;
        if (yam_fs_listdir(path, &names, &cnt) == 0) {
            for (size_t i = 0; i < cnt; i++) {
                char c[1024];
                if (u_join(path, names[i], c, sizeof(c)) == 0) (void)rm_rec(c, 1);
            }
            yam_fs_free_list(names, cnt);
        }
#ifdef YAM_HOST_TEST
        return rmdir(path);
#endif
    }
    return yam_fs_unlink(path);
}

static int u_chmod(const char *path, uint32_t mode) {
#ifdef YAM_HOST_TEST
    return chmod(path, (mode_t)mode);
#else
    return (int)(int64_t)syscall2(SYS_CHMOD, (u64)path, (u64)mode);
#endif
}

int yam_utils_run_argv(int argc, const char **argv,
                       char **out_buf, size_t *out_len,
                       char *err, size_t err_cap) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (err && err_cap) err[0] = '\0';
    if (argc < 1 || !argv[0]) { u_err(err, err_cap, "missing utility name"); return 2; }

    const char *cmd = u_basename(argv[0]);
    yam_strbuf_t sb = {0};
    int rc = 0;

    if (strcmp(cmd, "grep") == 0) rc = cmd_grep(argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "find") == 0) rc = cmd_find(argc, argv, &sb);
    else if (strcmp(cmd, "head") == 0) rc = cmd_head_tail(0, argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "tail") == 0) rc = cmd_head_tail(1, argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "wc") == 0) rc = cmd_wc(argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "sort") == 0) rc = cmd_sort(argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "uniq") == 0) rc = cmd_uniq(argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "sha256sum") == 0) rc = cmd_hashsum(0, argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "sha1sum") == 0) rc = cmd_hashsum(1, argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "dig") == 0 || strcmp(cmd, "nslookup") == 0) rc = cmd_dns(argc, argv, &sb, err, err_cap);
    else if (strcmp(cmd, "diff") == 0) {
        const char *fa = NULL, *fb = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "-u") == 0) continue;
            if (!fa) fa = argv[i]; else if (!fb) fb = argv[i];
        }
        if (!fa || !fb) { u_err(err, err_cap, "usage: diff [-u] <fileA> <fileB>"); rc = 2; }
        else {
            uint8_t *ba = NULL, *bb = NULL; size_t la = 0, lb = 0;
            if (yam_fs_read_file(fa, &ba, &la) != 0 || yam_fs_read_file(fb, &bb, &lb) != 0) {
                free(ba); free(bb);
                u_err(err, err_cap, "cannot read input file");
                rc = 2;
            } else {
                char *dout = NULL; size_t dlen = 0;
                rc = yam_diff_unified(fa, ba, la, fb, bb, lb, 3, &dout, &dlen);
                free(ba); free(bb);
                if (dout) { (void)yam_sb_append(&sb, dout, dlen); free(dout); }
            }
        }
    } else if (strcmp(cmd, "cp") == 0) {
        int rec = 0; const char *s = NULL, *d = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "-R") == 0 || strcmp(argv[i], "-a") == 0) rec = 1;
            else if (!s) s = argv[i]; else if (!d) d = argv[i];
        }
        if (!s || !d) { u_err(err, err_cap, "usage: cp [-r] <src> <dst>"); rc = 2; }
        else if (copy_rec(s, d, rec) != 0) { u_err(err, err_cap, "cp failed"); rc = 1; }
    } else if (strcmp(cmd, "mv") == 0) {
        if (argc < 3) { u_err(err, err_cap, "usage: mv <src> <dst>"); rc = 2; }
        else {
            if (copy_rec(argv[1], argv[2], 1) == 0 && rm_rec(argv[1], 1) == 0) rc = 0;
            else { u_err(err, err_cap, "mv failed"); rc = 1; }
        }
    } else if (strcmp(cmd, "rm") == 0) {
        int rec = 0, force = 0;
        for (int i = 1; i < argc; i++) {
            if (argv[i][0] == '-') {
                for (const char *f = argv[i] + 1; *f; f++) {
                    if (*f == 'r' || *f == 'R') rec = 1;
                    else if (*f == 'f') force = 1;
                }
            } else {
                if (rm_rec(argv[i], rec) != 0 && !force) { u_err(err, err_cap, "rm failed"); rc = 1; }
            }
        }
    } else if (strcmp(cmd, "mkdir") == 0) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "-p") == 0) continue;
            if (yam_fs_mkdir_p(argv[i], 0755u) != 0) { u_err(err, err_cap, "mkdir failed"); rc = 1; }
        }
    } else if (strcmp(cmd, "chmod") == 0) {
        if (argc < 3) { u_err(err, err_cap, "usage: chmod <octal> <path>"); rc = 2; }
        else {
            uint32_t m = 0;
            for (const char *p = argv[1]; *p >= '0' && *p <= '7'; p++) m = (m << 3) | (uint32_t)(*p - '0');
            if (u_chmod(argv[2], m) != 0) { u_err(err, err_cap, "chmod failed"); rc = 1; }
        }
    } else if (strcmp(cmd, "env") == 0) {
#ifdef YAM_HOST_TEST
        if (environ) {
            for (char **e = environ; *e; e++) {
                (void)yam_sb_append_str(&sb, *e);
                (void)yam_sb_append_str(&sb, "\n");
            }
        }
#else
        (void)yam_sb_append_str(&sb, "OS=YamOS\nSHELL=/bin/ysh\nHOME=/home/root\nPATH=/bin\n");
#endif
    } else {
        u_err(err, err_cap, "unknown yamutils command");
        rc = 2;
    }

    if (out_buf) *out_buf = sb.data;
    else yam_sb_free(&sb);
    if (out_len) *out_len = sb.len;
    return rc;
}
