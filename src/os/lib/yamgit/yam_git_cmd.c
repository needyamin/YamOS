/* ============================================================================
 * Native YamGit — Command Dispatcher
 * Commands: init, config, remote, status, add, commit, log, branch,
 *           checkout, clone, fetch, pull, push
 * ============================================================================ */
#include "yam_git.h"
#include "../yamutils/yam_utils.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#else
#ifndef SIZE_MAX
#define SIZE_MAX (~(size_t)0)
#endif
void  *malloc(size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
#endif

static int join_p(const char *a, const char *b, char *out, size_t cap) {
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

static size_t fmt_i64(int64_t v, char *out) {
    if (v == 0) { out[0] = '0'; out[1] = '\0'; return 1u; }
    int neg = v < 0;
    uint64_t uv = neg ? ((uint64_t)(-(v + 1)) + 1u) : (uint64_t)v;
    char rev[24];
    int r = 0;
    while (uv > 0) { rev[r++] = (char)('0' + (uv % 10u)); uv /= 10u; }
    size_t p = 0;
    if (neg) out[p++] = '-';
    while (r > 0) out[p++] = rev[--r];
    out[p] = '\0';
    return p;
}

static int find_repo(const char *start_dir, char *workdir_out, size_t wcap,
                     char *gitdir_out, size_t gcap) {
    char cur[1024];
    size_t len = strlen(start_dir);
    if (len == 0 || len >= sizeof(cur)) return -1;
    memcpy(cur, start_dir, len + 1u);
    while (len > 1u && cur[len - 1u] == '/') cur[--len] = '\0';

    for (int depth = 0; depth < 32; depth++) {
        char gd[1040];
        if (join_p(cur, ".git", gd, sizeof(gd)) == 0 && yam_fs_exists(gd)) {
            size_t cl = strlen(cur), gl = strlen(gd);
            if (cl >= wcap || gl >= gcap) return -1;
            memcpy(workdir_out, cur, cl + 1u);
            memcpy(gitdir_out, gd, gl + 1u);
            return 0;
        }
        if (len <= 1u) break;
        while (len > 1u && cur[len - 1u] != '/') len--;
        if (len > 1u) len--;
        cur[len] = '\0';
    }
    return -1;
}

static int do_init(const char *target_dir, yam_git_ctx_t *ctx) {
    char gd[1024], p[1040];
    if (yam_fs_mkdir_p(target_dir, 0755u) != 0) {
        yam_git_set_err(ctx, "cannot create repository directory");
        return 1;
    }
    if (join_p(target_dir, ".git", gd, sizeof(gd)) != 0) return 1;
    (void)yam_fs_mkdir_p(gd, 0755u);
    if (join_p(gd, "objects", p, sizeof(p)) == 0) (void)yam_fs_mkdir_p(p, 0755u);
    if (join_p(gd, "refs/heads", p, sizeof(p)) == 0) (void)yam_fs_mkdir_p(p, 0755u);
    if (join_p(gd, "refs/remotes/origin", p, sizeof(p)) == 0) (void)yam_fs_mkdir_p(p, 0755u);
    if (join_p(gd, "refs/tags", p, sizeof(p)) == 0) (void)yam_fs_mkdir_p(p, 0755u);
    if (join_p(gd, "HEAD", p, sizeof(p)) == 0 && !yam_fs_exists(p)) {
        (void)yam_git_write_symref(gd, "HEAD", "refs/heads/main");
    }
    if (join_p(gd, "config", p, sizeof(p)) == 0 && !yam_fs_exists(p)) {
        static const char def_cfg[] =
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n";
        (void)yam_fs_write_file_atomic(p, (const uint8_t *)def_cfg, sizeof(def_cfg) - 1u, 0644u);
    }
    (void)yam_sb_append_str(ctx->out, "Initialized empty YamGit repository in ");
    (void)yam_sb_append_str(ctx->out, gd);
    (void)yam_sb_append_str(ctx->out, "\n");
    return 0;
}

/* ============================================================================
 * .gitignore parser (comments, *, ?, trailing /, leading /, negation !)
 * ============================================================================ */
typedef struct {
    char **pats;
    size_t count;
} yam_gitignore_t;

static int gi_glob(const char *pat, const char *s) {
    while (*pat && *s) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return 1;
            while (*s) {
                if (gi_glob(pat, s)) return 1;
                s++;
            }
            return 0;
        }
        if (*pat == '?') { pat++; s++; continue; }
        if (*pat != *s) return 0;
        pat++; s++;
    }
    while (*pat == '*') pat++;
    return (*pat == '\0' && *s == '\0');
}

static void gi_load(const char *workdir, yam_gitignore_t *gi) {
    gi->pats = NULL;
    gi->count = 0;
    char p[1040];
    if (join_p(workdir, ".gitignore", p, sizeof(p)) != 0) return;
    uint8_t *buf = NULL; size_t len = 0;
    if (yam_fs_read_file(p, &buf, &len) != 0 || !buf) return;
    size_t cap = 0, start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || buf[i] == '\n') {
            size_t s = start, e = i;
            while (e > s && (buf[e - 1u] == '\r' || buf[e - 1u] == ' ' || buf[e - 1u] == '\t')) e--;
            while (s < e && (buf[s] == ' ' || buf[s] == '\t')) s++;
            if (e > s && buf[s] != '#') {
                size_t pl = e - s;
                char *dup = (char *)malloc(pl + 1u);
                if (dup) {
                    memcpy(dup, buf + s, pl);
                    dup[pl] = '\0';
                    if (gi->count == cap) {
                        size_t nc = cap ? (cap * 2u) : 16u;
                        char **np = (char **)realloc(gi->pats, nc * sizeof(char *));
                        if (!np) { free(dup); }
                        else { gi->pats = np; cap = nc; gi->pats[gi->count++] = dup; }
                    } else {
                        gi->pats[gi->count++] = dup;
                    }
                }
            }
            start = i + 1u;
        }
    }
    free(buf);
}

static void gi_free(yam_gitignore_t *gi) {
    for (size_t i = 0; i < gi->count; i++) free(gi->pats[i]);
    free(gi->pats);
    gi->pats = NULL;
    gi->count = 0;
}

static int gi_match_rel(const yam_gitignore_t *gi, const char *rel, int is_dir) {
    int ignored = 0;
    /* Find basename of rel */
    const char *base = rel;
    for (const char *q = rel; *q; q++) if (*q == '/') base = q + 1;
    for (size_t i = 0; i < gi->count; i++) {
        const char *pat = gi->pats[i];
        int neg = 0, dir_only = 0, anchored = 0;
        if (*pat == '!') { neg = 1; pat++; }
        if (*pat == '/') { anchored = 1; pat++; }
        size_t pl = strlen(pat);
        if (pl == 0) continue;
        char tmp[256];
        if (pl >= sizeof(tmp)) continue;
        memcpy(tmp, pat, pl + 1u);
        if (tmp[pl - 1u] == '/') { dir_only = 1; tmp[--pl] = '\0'; }
        int m = 0;
        if (dir_only) {
            if (is_dir) {
                m = anchored ? gi_glob(tmp, rel) : (gi_glob(tmp, base) || gi_glob(tmp, rel));
            } else {
                /* Match if any parent directory component equals/globs tmp */
                size_t rl = strlen(rel);
                if (anchored) {
                    if (rl > pl && strncmp(rel, tmp, pl) == 0 && rel[pl] == '/') m = 1;
                } else {
                    const char *seg = rel;
                    while (*seg) {
                        const char *sl = seg;
                        while (*sl && *sl != '/') sl++;
                        if (*sl == '/') {
                            size_t slen = (size_t)(sl - seg);
                            if (slen == pl && strncmp(seg, tmp, pl) == 0) { m = 1; break; }
                            seg = sl + 1;
                        } else {
                            break;
                        }
                    }
                }
            }
        } else if (anchored) {
            m = gi_glob(tmp, rel);
        } else {
            m = gi_glob(tmp, base) || gi_glob(tmp, rel);
        }
        if (m) ignored = neg ? 0 : 1;
    }
    return ignored;
}

static int stage_recursive(const char *workdir, const char *gitdir,
                           const char *rel, yam_git_index_t *idx,
                           const yam_gitignore_t *gi) {
    char full[1024];
    if (rel && rel[0]) {
        if (!yam_git_is_safe_relpath(rel)) return 0;
        if (join_p(workdir, rel, full, sizeof(full)) != 0) return -1;
    } else {
        size_t wl = strlen(workdir);
        if (wl >= sizeof(full)) return -1;
        memcpy(full, workdir, wl + 1u);
    }
    uint32_t sz = 0, mtime = 0, mode = 0, ino = 0;
    if (yam_fs_stat_info(full, &sz, &mtime, &mode, &ino) != 0) return -1;
    int is_dir = ((mode & 0170000u) == 0040000u);
    if (gi && rel && rel[0] && gi_match_rel(gi, rel, is_dir)) return 0;

    if (is_dir) {
        char **names = NULL;
        size_t count = 0;
        if (yam_fs_listdir(full, &names, &count) != 0) return -1;
        int rc = 0;
        for (size_t i = 0; i < count; i++) {
            if (strcmp(names[i], ".git") == 0) continue;
            char child[1024];
            if (rel && rel[0]) {
                if (join_p(rel, names[i], child, sizeof(child)) != 0) { rc = -1; break; }
            } else {
                size_t nl = strlen(names[i]);
                if (nl >= sizeof(child)) { rc = -1; break; }
                memcpy(child, names[i], nl + 1u);
            }
            if (stage_recursive(workdir, gitdir, child, idx, gi) != 0) { rc = -1; break; }
        }
        yam_fs_free_list(names, count);
        return rc;
    }

    if (!rel || !rel[0]) return 0;
    uint8_t *data = NULL;
    size_t len = 0;
    if (yam_fs_read_file(full, &data, &len) != 0) return -1;
    yam_oid_t oid;
    int rc = yam_git_odb_write(gitdir, YAM_OBJ_BLOB, data, len, &oid);
    free(data);
    if (rc != 0) return -1;
    uint32_t gmode = (mode & 0111u) ? 0100755u : 0100644u;
    return yam_git_index_add_entry(idx, rel, gmode, &oid, (uint32_t)len, mtime, ino);
}

static int do_add(const char *workdir, const char *gitdir, int argc, const char **argv,
                  yam_git_ctx_t *ctx) {
    if (argc < 1) { yam_git_set_err(ctx, "usage: git add <path|.|--all>"); return 1; }
    yam_git_index_t idx;
    (void)yam_git_index_read(gitdir, &idx);
    yam_gitignore_t gi;
    gi_load(workdir, &gi);
    int rc = 0;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, ".") == 0 || strcmp(a, "-A") == 0 || strcmp(a, "--all") == 0) {
            rc = stage_recursive(workdir, gitdir, "", &idx, &gi);
        } else {
            while (a[0] == '.' && a[1] == '/') a += 2;
            rc = stage_recursive(workdir, gitdir, a, &idx, NULL);
        }
        if (rc != 0) {
            yam_git_set_err(ctx, "failed staging path");
            break;
        }
    }
    gi_free(&gi);
    if (rc == 0) rc = yam_git_index_write(gitdir, &idx);
    yam_git_index_free(&idx);
    return rc == 0 ? 0 : 1;
}

static int do_commit(const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    const char *msg = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) {
            msg = argv[++i];
        }
    }
    if (!msg || !msg[0]) {
        yam_git_set_err(ctx, "usage: git commit -m <message>");
        return 1;
    }

    yam_git_index_t idx;
    if (yam_git_index_read(gitdir, &idx) != 0 || idx.count == 0) {
        yam_git_index_free(&idx);
        yam_git_set_err(ctx, "nothing staged to commit (run git add first)");
        return 1;
    }
    yam_oid_t tree_oid;
    if (yam_git_write_tree_from_index(gitdir, &idx, &tree_oid) != 0) {
        yam_git_index_free(&idx);
        yam_git_set_err(ctx, "failed writing tree object");
        return 1;
    }
    yam_git_index_free(&idx);

    char branch_ref[160];
    yam_oid_t parent_oid;
    (void)yam_git_resolve_head(gitdir, branch_ref, sizeof(branch_ref), &parent_oid);

    char name[128], email[128];
    if (yam_git_config_get(gitdir, "user", NULL, "name", name, sizeof(name)) != 0) {
        memcpy(name, "YamOS", 6u);
    }
    if (yam_git_config_get(gitdir, "user", NULL, "email", email, sizeof(email)) != 0) {
        memcpy(email, "root@yamos.local", 17u);
    }
    char ts_buf[32];
    (void)fmt_i64(yam_fs_unix_time(), ts_buf);

    char thex[41], phex[41];
    yam_oid_to_hex(&tree_oid, thex);

    yam_strbuf_t cb = {0};
    (void)yam_sb_append_str(&cb, "tree ");
    (void)yam_sb_append_str(&cb, thex);
    (void)yam_sb_append_str(&cb, "\n");
    if (!yam_oid_is_zero(&parent_oid)) {
        yam_oid_to_hex(&parent_oid, phex);
        (void)yam_sb_append_str(&cb, "parent ");
        (void)yam_sb_append_str(&cb, phex);
        (void)yam_sb_append_str(&cb, "\n");
    }
    (void)yam_sb_append_str(&cb, "author ");
    (void)yam_sb_append_str(&cb, name);
    (void)yam_sb_append_str(&cb, " <");
    (void)yam_sb_append_str(&cb, email);
    (void)yam_sb_append_str(&cb, "> ");
    (void)yam_sb_append_str(&cb, ts_buf);
    (void)yam_sb_append_str(&cb, " +0000\ncommitter ");
    (void)yam_sb_append_str(&cb, name);
    (void)yam_sb_append_str(&cb, " <");
    (void)yam_sb_append_str(&cb, email);
    (void)yam_sb_append_str(&cb, "> ");
    (void)yam_sb_append_str(&cb, ts_buf);
    (void)yam_sb_append_str(&cb, " +0000\n\n");
    (void)yam_sb_append_str(&cb, msg);
    (void)yam_sb_append_str(&cb, "\n");

    yam_oid_t commit_oid;
    int rc = yam_git_odb_write(gitdir, YAM_OBJ_COMMIT, (const uint8_t *)cb.data, cb.len, &commit_oid);
    yam_sb_free(&cb);
    if (rc != 0) {
        yam_git_set_err(ctx, "failed writing commit object");
        return 1;
    }

    const char *target = branch_ref[0] ? branch_ref : "HEAD";
    if (yam_git_write_ref(gitdir, target, &commit_oid) != 0) {
        yam_git_set_err(ctx, "failed updating branch ref");
        return 1;
    }

    char chex[41];
    yam_oid_to_hex(&commit_oid, chex);
    chex[7] = '\0';
    (void)yam_sb_append_str(ctx->out, "[");
    (void)yam_sb_append_str(ctx->out, strncmp(branch_ref, "refs/heads/", 11u) == 0 ? (branch_ref + 11) : "detached");
    (void)yam_sb_append_str(ctx->out, " ");
    (void)yam_sb_append_str(ctx->out, chex);
    (void)yam_sb_append_str(ctx->out, "] ");
    (void)yam_sb_append_str(ctx->out, msg);
    (void)yam_sb_append_str(ctx->out, "\n");
    return 0;
}

static int do_log(const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    int max_n = 20;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            int v = 0;
            const char *s = argv[++i];
            while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
            if (v > 0) max_n = v;
        }
    }
    char bref[160];
    yam_oid_t cur;
    if (yam_git_resolve_head(gitdir, bref, sizeof(bref), &cur) != 0 || yam_oid_is_zero(&cur)) {
        (void)yam_sb_append_str(ctx->out, "(no commits yet)\n");
        return 0;
    }
    for (int i = 0; i < max_n; i++) {
        int type = 0;
        uint8_t *buf = NULL;
        size_t len = 0;
        if (yam_git_odb_read(gitdir, &cur, &type, &buf, &len) != 0 || type != YAM_OBJ_COMMIT) {
            if (buf) free(buf);
            break;
        }
        char hex[41];
        yam_oid_to_hex(&cur, hex);
        (void)yam_sb_append_str(ctx->out, "commit ");
        (void)yam_sb_append_str(ctx->out, hex);
        (void)yam_sb_append_str(ctx->out, "\n");

        /* Author + message summary */
        size_t pos = 0;
        while (pos < len) {
            size_t le = pos;
            while (le < len && buf[le] != '\n') le++;
            if (le == pos) { pos++; break; }
            if (le - pos > 7u && memcmp(buf + pos, "author ", 7u) == 0) {
                (void)yam_sb_append_str(ctx->out, "Author: ");
                (void)yam_sb_append(ctx->out, (const char *)(buf + pos + 7u), le - pos - 7u);
                (void)yam_sb_append_str(ctx->out, "\n");
            }
            pos = (le < len) ? (le + 1u) : len;
        }
        (void)yam_sb_append_str(ctx->out, "\n    ");
        if (pos < len) {
            size_t ml = len - pos;
            while (ml > 0 && (buf[pos + ml - 1u] == '\n' || buf[pos + ml - 1u] == '\r')) ml--;
            (void)yam_sb_append(ctx->out, (const char *)(buf + pos), ml);
        }
        (void)yam_sb_append_str(ctx->out, "\n\n");

        yam_oid_t parent;
        int hp = yam_git_parse_commit_parent(buf, len, &parent);
        free(buf);
        if (hp != 0) break;
        cur = parent;
    }
    return 0;
}

static void collect_work_files(const char *workdir, const char *rel,
                               char ***out, size_t *n, size_t *cap) {
    char full[1024];
    if (rel[0]) { if (join_p(workdir, rel, full, sizeof(full)) != 0) return; }
    else { size_t wl = strlen(workdir); if (wl >= sizeof(full)) return; memcpy(full, workdir, wl + 1u); }
    char **names = NULL;
    size_t cnt = 0;
    if (yam_fs_listdir(full, &names, &cnt) != 0) return;
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(names[i], ".git") == 0) continue;
        char child[1024];
        if (rel[0]) { if (join_p(rel, names[i], child, sizeof(child)) != 0) continue; }
        else { size_t nl = strlen(names[i]); if (nl >= sizeof(child)) continue; memcpy(child, names[i], nl + 1u); }
        char cfull[1024];
        if (join_p(workdir, child, cfull, sizeof(cfull)) != 0) continue;
        uint32_t sz = 0, mt = 0, mode = 0, ino = 0;
        if (yam_fs_stat_info(cfull, &sz, &mt, &mode, &ino) != 0) continue;
        if ((mode & 0170000u) == 0040000u) {
            collect_work_files(workdir, child, out, n, cap);
        } else {
            if (*n == *cap) {
                size_t nc = *cap ? (*cap * 2u) : 32u;
                char **nl = (char **)realloc(*out, nc * sizeof(char *));
                if (!nl) continue;
                *out = nl; *cap = nc;
            }
            size_t cl = strlen(child);
            char *dup = (char *)malloc(cl + 1u);
            if (!dup) continue;
            memcpy(dup, child, cl + 1u);
            (*out)[(*n)++] = dup;
        }
    }
    yam_fs_free_list(names, cnt);
}

static int do_status(const char *workdir, const char *gitdir, yam_git_ctx_t *ctx) {
    char bref[160];
    yam_oid_t head_oid;
    (void)yam_git_resolve_head(gitdir, bref, sizeof(bref), &head_oid);
    (void)yam_sb_append_str(ctx->out, "On branch ");
    (void)yam_sb_append_str(ctx->out, (strncmp(bref, "refs/heads/", 11u) == 0) ? (bref + 11) : "detached");
    (void)yam_sb_append_str(ctx->out, "\n");

    yam_git_index_t idx;
    (void)yam_git_index_read(gitdir, &idx);

    yam_git_tree_list_t head_tree = {0};
    if (!yam_oid_is_zero(&head_oid)) {
        int t = 0; uint8_t *cb = NULL; size_t cl = 0;
        if (yam_git_odb_read(gitdir, &head_oid, &t, &cb, &cl) == 0 && t == YAM_OBJ_COMMIT) {
            yam_oid_t toid;
            if (yam_git_parse_commit_tree(cb, cl, &toid) == 0) {
                (void)yam_git_read_tree_recursive(gitdir, &toid, "", &head_tree);
            }
            free(cb);
        }
    }

    int any_staged = 0, any_mod = 0, any_untracked = 0;
    for (size_t i = 0; i < idx.count; i++) {
        int in_head = 0, same = 0;
        for (size_t j = 0; j < head_tree.count; j++) {
            if (strcmp(head_tree.items[j].path, idx.entries[i].path) == 0) {
                in_head = 1;
                same = (yam_oid_cmp(&head_tree.items[j].oid, &idx.entries[i].oid) == 0);
                break;
            }
        }
        if (!in_head || !same) {
            if (!any_staged) {
                (void)yam_sb_append_str(ctx->out, "\nChanges to be committed:\n");
                any_staged = 1;
            }
            (void)yam_sb_append_str(ctx->out, in_head ? "\tmodified:   " : "\tnew file:   ");
            (void)yam_sb_append_str(ctx->out, idx.entries[i].path);
            (void)yam_sb_append_str(ctx->out, "\n");
        }
    }
    yam_git_tree_list_free(&head_tree);

    char **wfiles = NULL;
    size_t n_wf = 0, cap_wf = 0;
    collect_work_files(workdir, "", &wfiles, &n_wf, &cap_wf);

    yam_gitignore_t gi;
    gi_load(workdir, &gi);
    for (size_t i = 0; i < n_wf; i++) {
        int found = -1;
        for (size_t j = 0; j < idx.count; j++) {
            if (strcmp(idx.entries[j].path, wfiles[i]) == 0) { found = (int)j; break; }
        }
        if (found < 0) {
            if (gi_match_rel(&gi, wfiles[i], 0)) continue;
            if (!any_untracked) {
                (void)yam_sb_append_str(ctx->out, "\nUntracked files:\n");
                any_untracked = 1;
            }
            (void)yam_sb_append_str(ctx->out, "\t");
            (void)yam_sb_append_str(ctx->out, wfiles[i]);
            (void)yam_sb_append_str(ctx->out, "\n");
        } else {
            char full[1024];
            if (join_p(workdir, wfiles[i], full, sizeof(full)) == 0) {
                uint8_t *buf = NULL; size_t bl = 0;
                if (yam_fs_read_file(full, &buf, &bl) == 0) {
                    yam_oid_t woid;
                    (void)yam_git_hash_object(YAM_OBJ_BLOB, buf, bl, &woid);
                    free(buf);
                    if (yam_oid_cmp(&woid, &idx.entries[found].oid) != 0) {
                        if (!any_mod) {
                            (void)yam_sb_append_str(ctx->out, "\nChanges not staged for commit:\n");
                            any_mod = 1;
                        }
                        (void)yam_sb_append_str(ctx->out, "\tmodified:   ");
                        (void)yam_sb_append_str(ctx->out, wfiles[i]);
                        (void)yam_sb_append_str(ctx->out, "\n");
                    }
                }
            }
        }
    }
    gi_free(&gi);
    yam_fs_free_list(wfiles, n_wf);
    yam_git_index_free(&idx);

    if (!any_staged && !any_mod && !any_untracked) {
        (void)yam_sb_append_str(ctx->out, "nothing to commit, working tree clean\n");
    }
    return 0;
}

static void derive_clone_dir(const char *url, char *out, size_t cap) {
    yam_git_remote_url_t u;
    const char *p = (yam_git_parse_url(url, &u) == 0) ? u.path : url;
    size_t len = strlen(p);
    while (len > 0 && p[len - 1] == '/') len--;
    size_t start = len;
    while (start > 0 && p[start - 1] != '/') start--;
    size_t n = len - start;
    if (n > 4u && memcmp(p + start + n - 4u, ".git", 4u) == 0) n -= 4u;
    if (n == 0) { memcpy(out, "repo", 5u); return; }
    if (n >= cap) n = cap - 1u;
    memcpy(out, p + start, n);
    out[n] = '\0';
}

static int parse_pos_int(const char *s) {
    int v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') {
        if (v > 1000000) break;
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

static int do_clone(int argc, const char **argv, yam_git_ctx_t *ctx) {
    const char *url = NULL;
    const char *dir = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) { ctx->key_path = argv[++i]; }
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) { ctx->ca_path = argv[++i]; }
        else if (strcmp(argv[i], "--depth") == 0 && i + 1 < argc) { ctx->depth = parse_pos_int(argv[++i]); }
        else if (strcmp(argv[i], "--accept-new") == 0) { ctx->hk_policy = 1; }
        else if (strcmp(argv[i], "--known-hosts") == 0 && i + 1 < argc) { ctx->known_hosts_path = argv[++i]; }
        else if (!url) url = argv[i];
        else if (!dir) dir = argv[i];
    }
    if (!url) { yam_git_set_err(ctx, "usage: git clone <url> [dir]"); return 1; }

    char dname[256];
    if (!dir) {
        derive_clone_dir(url, dname, sizeof(dname));
        dir = dname;
    }
    if (do_init(dir, ctx) != 0) return 1;

    char gd[1024], cfg[1040];
    if (join_p(dir, ".git", gd, sizeof(gd)) != 0) return 1;
    if (join_p(gd, "config", cfg, sizeof(cfg)) == 0) {
        (void)yam_git_config_set(cfg, "remote", "origin", "url", url);
        (void)yam_git_config_set(cfg, "remote", "origin", "fetch",
                                 "+refs/heads/*:refs/remotes/origin/*");
    }

    yam_git_remote_ref_t *refs = NULL;
    size_t n_refs = 0;
    char head_sym[160];
    if (yam_git_remote_fetch_pack(gd, url, NULL, 0u, &refs, &n_refs,
                                  head_sym, sizeof(head_sym), ctx) != 0) {
        return 1;
    }

    yam_oid_t head_oid;
    memset(&head_oid, 0, sizeof(head_oid));
    char target_ref[160];
    target_ref[0] = '\0';
    if (head_sym[0]) {
        size_t sl = strlen(head_sym);
        if (sl >= sizeof(target_ref)) sl = sizeof(target_ref) - 1u;
        memcpy(target_ref, head_sym, sl + 1u);
    }

    for (size_t i = 0; i < n_refs; i++) {
        if (strcmp(refs[i].name, "HEAD") == 0) {
            head_oid = refs[i].oid;
        } else if (strncmp(refs[i].name, "refs/heads/", 11u) == 0) {
            char rref[200];
            memcpy(rref, "refs/remotes/origin/", 20u);
            size_t bl = strlen(refs[i].name + 11u);
            if (20u + bl < sizeof(rref)) {
                memcpy(rref + 20u, refs[i].name + 11u, bl + 1u);
                (void)yam_git_write_ref(gd, rref, &refs[i].oid);
            }
            if (!target_ref[0] && (strcmp(refs[i].name, "refs/heads/main") == 0 ||
                                   strcmp(refs[i].name, "refs/heads/master") == 0)) {
                size_t nl = strlen(refs[i].name);
                memcpy(target_ref, refs[i].name, nl + 1u);
                head_oid = refs[i].oid;
            }
        }
    }
    if (target_ref[0]) {
        for (size_t i = 0; i < n_refs; i++) {
            if (strcmp(refs[i].name, target_ref) == 0) {
                head_oid = refs[i].oid;
                break;
            }
        }
    }
    free(refs);

    if (target_ref[0]) {
        (void)yam_git_write_symref(gd, "HEAD", target_ref);
        if (!yam_oid_is_zero(&head_oid)) {
            (void)yam_git_write_ref(gd, target_ref, &head_oid);
            if (yam_git_checkout_commit(dir, gd, &head_oid, ctx->err, sizeof(ctx->err)) != 0) {
                return 1;
            }
        }
    }
    (void)yam_sb_append_str(ctx->out, "Cloned ");
    (void)yam_sb_append_str(ctx->out, url);
    (void)yam_sb_append_str(ctx->out, " into ");
    (void)yam_sb_append_str(ctx->out, dir);
    (void)yam_sb_append_str(ctx->out, "\n");
    return 0;
}

static int resolve_any_ref(const char *gitdir, const char *spec, yam_oid_t *out) {
    if (!spec || strcmp(spec, "HEAD") == 0) {
        return yam_git_resolve_head(gitdir, NULL, 0u, out);
    }
    if (yam_oid_from_hex(spec, out) == 0) return 0;
    char rbuf[220];
    if (strncmp(spec, "refs/", 5u) == 0 && yam_git_read_ref(gitdir, spec, out) == 0) return 0;
    size_t sl = strlen(spec);
    if (11u + sl < sizeof(rbuf)) {
        memcpy(rbuf, "refs/heads/", 11u); memcpy(rbuf + 11u, spec, sl + 1u);
        if (yam_git_read_ref(gitdir, rbuf, out) == 0) return 0;
    }
    if (10u + sl < sizeof(rbuf)) {
        memcpy(rbuf, "refs/tags/", 10u); memcpy(rbuf + 10u, spec, sl + 1u);
        if (yam_git_read_ref(gitdir, rbuf, out) == 0) return 0;
    }
    return -1;
}

static int do_diff(const char *workdir, const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    int cached = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--cached") == 0 || strcmp(argv[i], "--staged") == 0) cached = 1;
    }
    yam_git_index_t idx;
    (void)yam_git_index_read(gitdir, &idx);

    if (cached) {
        yam_oid_t head_oid;
        (void)yam_git_resolve_head(gitdir, NULL, 0u, &head_oid);
        yam_git_tree_list_t ht = {0};
        if (!yam_oid_is_zero(&head_oid)) {
            int t = 0; uint8_t *cb = NULL; size_t cl = 0;
            if (yam_git_odb_read(gitdir, &head_oid, &t, &cb, &cl) == 0 && t == YAM_OBJ_COMMIT) {
                yam_oid_t toid;
                if (yam_git_parse_commit_tree(cb, cl, &toid) == 0) {
                    (void)yam_git_read_tree_recursive(gitdir, &toid, "", &ht);
                }
                free(cb);
            }
        }
        for (size_t i = 0; i < idx.count; i++) {
            const uint8_t *abuf = NULL; uint8_t *aalloc = NULL; size_t alen = 0;
            for (size_t j = 0; j < ht.count; j++) {
                if (strcmp(ht.items[j].path, idx.entries[i].path) == 0) {
                    if (yam_oid_cmp(&ht.items[j].oid, &idx.entries[i].oid) == 0) goto next_cached;
                    int tt = 0;
                    if (yam_git_odb_read(gitdir, &ht.items[j].oid, &tt, &aalloc, &alen) == 0) abuf = aalloc;
                    break;
                }
            }
            int tt2 = 0; uint8_t *bbuf = NULL; size_t blen = 0;
            if (yam_git_odb_read(gitdir, &idx.entries[i].oid, &tt2, &bbuf, &blen) == 0) {
                char la[512], lb[512];
                la[0] = 'a'; la[1] = '/'; size_t pl = strlen(idx.entries[i].path);
                if (pl + 3u < sizeof(la)) { memcpy(la + 2u, idx.entries[i].path, pl + 1u); memcpy(lb, "b/", 2u); memcpy(lb + 2u, idx.entries[i].path, pl + 1u); }
                else { memcpy(la, "a", 2u); memcpy(lb, "b", 2u); }
                char *dout = NULL; size_t dlen = 0;
                if (yam_diff_unified(la, abuf ? abuf : (const uint8_t *)"", alen, lb, bbuf, blen, 3, &dout, &dlen) == 1 && dout) {
                    (void)yam_sb_append(ctx->out, dout, dlen);
                    free(dout);
                }
                free(bbuf);
            }
            free(aalloc);
        next_cached:
            ;
        }
        yam_git_tree_list_free(&ht);
    } else {
        for (size_t i = 0; i < idx.count; i++) {
            char full[1024];
            if (join_p(workdir, idx.entries[i].path, full, sizeof(full)) != 0) continue;
            uint8_t *wbuf = NULL; size_t wlen = 0;
            if (yam_fs_read_file(full, &wbuf, &wlen) != 0) continue;
            yam_oid_t woid;
            (void)yam_git_hash_object(YAM_OBJ_BLOB, wbuf, wlen, &woid);
            if (yam_oid_cmp(&woid, &idx.entries[i].oid) != 0) {
                int tt = 0; uint8_t *ibuf = NULL; size_t ilen = 0;
                if (yam_git_odb_read(gitdir, &idx.entries[i].oid, &tt, &ibuf, &ilen) == 0) {
                    char la[512], lb[512];
                    size_t pl = strlen(idx.entries[i].path);
                    if (pl + 3u < sizeof(la)) {
                        memcpy(la, "a/", 2u); memcpy(la + 2u, idx.entries[i].path, pl + 1u);
                        memcpy(lb, "b/", 2u); memcpy(lb + 2u, idx.entries[i].path, pl + 1u);
                    } else { memcpy(la, "a", 2u); memcpy(lb, "b", 2u); }
                    char *dout = NULL; size_t dlen = 0;
                    if (yam_diff_unified(la, ibuf, ilen, lb, wbuf, wlen, 3, &dout, &dlen) == 1 && dout) {
                        (void)yam_sb_append(ctx->out, dout, dlen);
                        free(dout);
                    }
                    free(ibuf);
                }
            }
            free(wbuf);
        }
    }
    yam_git_index_free(&idx);
    return 0;
}

static int do_tag(const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    if (argc == 0) {
        char tdir[1040];
        if (join_p(gitdir, "refs/tags", tdir, sizeof(tdir)) == 0) {
            char **names = NULL; size_t cnt = 0;
            if (yam_fs_listdir(tdir, &names, &cnt) == 0) {
                for (size_t i = 0; i < cnt; i++) {
                    (void)yam_sb_append_str(ctx->out, names[i]);
                    (void)yam_sb_append_str(ctx->out, "\n");
                }
                yam_fs_free_list(names, cnt);
            }
        }
        return 0;
    }
    int annot = 0;
    const char *tname = NULL, *msg = NULL, *ref_spec = "HEAD";
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-a") == 0 && i + 1 < argc) { annot = 1; tname = argv[++i]; }
        else if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) { msg = argv[++i]; }
        else if (!tname) tname = argv[i];
        else ref_spec = argv[i];
    }
    if (!tname || !tname[0]) { yam_git_set_err(ctx, "usage: git tag [-a <name> -m <msg>] | <name> [ref]"); return 1; }
    yam_oid_t target;
    if (resolve_any_ref(gitdir, ref_spec, &target) != 0 || yam_oid_is_zero(&target)) {
        yam_git_set_err(ctx, "target ref not found");
        return 1;
    }
    yam_oid_t final_oid = target;
    if (annot) {
        char ohex[41], name[128], email[128], ts[32];
        yam_oid_to_hex(&target, ohex);
        if (yam_git_config_get(gitdir, "user", NULL, "name", name, sizeof(name)) != 0) memcpy(name, "YamOS", 6u);
        if (yam_git_config_get(gitdir, "user", NULL, "email", email, sizeof(email)) != 0) memcpy(email, "root@yamos.local", 17u);
        (void)fmt_i64(yam_fs_unix_time(), ts);
        yam_strbuf_t tb = {0};
        (void)yam_sb_append_str(&tb, "object "); (void)yam_sb_append_str(&tb, ohex);
        (void)yam_sb_append_str(&tb, "\ntype commit\ntag "); (void)yam_sb_append_str(&tb, tname);
        (void)yam_sb_append_str(&tb, "\ntagger "); (void)yam_sb_append_str(&tb, name);
        (void)yam_sb_append_str(&tb, " <"); (void)yam_sb_append_str(&tb, email);
        (void)yam_sb_append_str(&tb, "> "); (void)yam_sb_append_str(&tb, ts);
        (void)yam_sb_append_str(&tb, " +0000\n\n");
        (void)yam_sb_append_str(&tb, msg ? msg : tname);
        (void)yam_sb_append_str(&tb, "\n");
        int rc = yam_git_odb_write(gitdir, YAM_OBJ_TAG, (const uint8_t *)tb.data, tb.len, &final_oid);
        yam_sb_free(&tb);
        if (rc != 0) { yam_git_set_err(ctx, "failed writing tag object"); return 1; }
    }
    char tref[220];
    size_t tl = strlen(tname);
    if (10u + tl >= sizeof(tref)) return 1;
    memcpy(tref, "refs/tags/", 10u);
    memcpy(tref + 10u, tname, tl + 1u);
    return yam_git_write_ref(gitdir, tref, &final_oid) == 0 ? 0 : 1;
}

static int do_reset(const char *workdir, const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    int hard = 0;
    const char *spec = "HEAD";
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--hard") == 0) hard = 1;
        else if (strcmp(argv[i], "--soft") == 0) hard = 0;
        else spec = argv[i];
    }
    yam_oid_t target;
    if (resolve_any_ref(gitdir, spec, &target) != 0 || yam_oid_is_zero(&target)) {
        yam_git_set_err(ctx, "reset target commit not found");
        return 1;
    }
    char bref[160];
    (void)yam_git_resolve_head(gitdir, bref, sizeof(bref), NULL);
    (void)yam_git_write_ref(gitdir, bref[0] ? bref : "HEAD", &target);
    if (hard) {
        if (yam_git_checkout_commit(workdir, gitdir, &target, ctx->err, sizeof(ctx->err)) != 0) return 1;
    }
    char hex[41]; yam_oid_to_hex(&target, hex); hex[7] = '\0';
    (void)yam_sb_append_str(ctx->out, hard ? "HEAD is now at " : "HEAD softly reset to ");
    (void)yam_sb_append_str(ctx->out, hex);
    (void)yam_sb_append_str(ctx->out, "\n");
    return 0;
}

static int do_restore(const char *workdir, const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    if (argc < 1) { yam_git_set_err(ctx, "usage: git restore <file...>"); return 1; }
    yam_git_index_t idx;
    if (yam_git_index_read(gitdir, &idx) != 0) return 1;
    int rc = 0;
    for (int i = 0; i < argc; i++) {
        const char *rel = argv[i];
        int found = -1;
        for (size_t j = 0; j < idx.count; j++) {
            if (strcmp(idx.entries[j].path, rel) == 0) { found = (int)j; break; }
        }
        if (found < 0) { yam_git_set_err(ctx, "pathspec did not match any tracked file"); rc = 1; break; }
        int t = 0; uint8_t *buf = NULL; size_t len = 0;
        if (yam_git_odb_read(gitdir, &idx.entries[found].oid, &t, &buf, &len) != 0) { rc = 1; break; }
        char full[1024];
        if (join_p(workdir, rel, full, sizeof(full)) == 0) {
            rc = yam_fs_write_file_atomic(full, buf, len, idx.entries[found].mode & 0777u);
        } else rc = 1;
        free(buf);
        if (rc != 0) break;
    }
    yam_git_index_free(&idx);
    return rc == 0 ? 0 : 1;
}

static int do_fetch_or_pull(const char *workdir, const char *gitdir, int is_pull,
                            int argc, const char **argv, yam_git_ctx_t *ctx) {
    const char *remote = "origin";
    const char *branch = NULL;
    int have_remote = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) ctx->key_path = argv[++i];
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ctx->ca_path = argv[++i];
        else if (strcmp(argv[i], "--depth") == 0 && i + 1 < argc) ctx->depth = parse_pos_int(argv[++i]);
        else if (strcmp(argv[i], "--accept-new") == 0) ctx->hk_policy = 1;
        else if (strcmp(argv[i], "--known-hosts") == 0 && i + 1 < argc) ctx->known_hosts_path = argv[++i];
        else if (!have_remote) { remote = argv[i]; have_remote = 1; }
        else if (!branch) branch = argv[i];
    }

    char url[512];
    if (yam_git_config_get(gitdir, "remote", remote, "url", url, sizeof(url)) != 0) {
        yam_git_set_err(ctx, "remote URL not configured");
        return 1;
    }

    char cur_ref[160];
    yam_oid_t cur_oid;
    (void)yam_git_resolve_head(gitdir, cur_ref, sizeof(cur_ref), &cur_oid);

    yam_oid_t haves[1];
    size_t nh = 0;
    if (!yam_oid_is_zero(&cur_oid)) { haves[0] = cur_oid; nh = 1u; }

    yam_git_remote_ref_t *refs = NULL;
    size_t n_refs = 0;
    char head_sym[160];
    if (yam_git_remote_fetch_pack(gitdir, url, haves, nh, &refs, &n_refs,
                                  head_sym, sizeof(head_sym), ctx) != 0) {
        return 1;
    }

    char want_ref[160];
    if (branch && branch[0]) {
        memcpy(want_ref, "refs/heads/", 11u);
        size_t bl = strlen(branch);
        if (11u + bl >= sizeof(want_ref)) { free(refs); return 1; }
        memcpy(want_ref + 11u, branch, bl + 1u);
    } else if (cur_ref[0]) {
        memcpy(want_ref, cur_ref, strlen(cur_ref) + 1u);
    } else {
        memcpy(want_ref, "refs/heads/main", 16u);
    }

    int found = 0;
    yam_oid_t remote_oid;
    memset(&remote_oid, 0, sizeof(remote_oid));
    for (size_t i = 0; i < n_refs; i++) {
        if (strncmp(refs[i].name, "refs/heads/", 11u) == 0) {
            char rr[200];
            memcpy(rr, "refs/remotes/origin/", 20u);
            size_t bl = strlen(refs[i].name + 11u);
            if (20u + bl < sizeof(rr)) {
                memcpy(rr + 20u, refs[i].name + 11u, bl + 1u);
                (void)yam_git_write_ref(gitdir, rr, &refs[i].oid);
            }
        }
        if (strcmp(refs[i].name, want_ref) == 0) {
            remote_oid = refs[i].oid;
            found = 1;
        }
    }
    free(refs);

    if (!is_pull) {
        (void)yam_sb_append_str(ctx->out, "Fetched ");
        (void)yam_sb_append_str(ctx->out, remote);
        (void)yam_sb_append_str(ctx->out, "\n");
        return 0;
    }
    if (!found) {
        yam_git_set_err(ctx, "remote branch not found during pull");
        return 1;
    }
    if (!yam_oid_is_zero(&cur_oid) && yam_oid_cmp(&cur_oid, &remote_oid) == 0) {
        (void)yam_sb_append_str(ctx->out, "Already up to date.\n");
        return 0;
    }
    if (ctx->depth <= 0 && !yam_oid_is_zero(&cur_oid) && !yam_git_is_ancestor(gitdir, &cur_oid, &remote_oid)) {
        yam_git_set_err(ctx, "branches have diverged (non-fast-forward pull)");
        return 1;
    }
    (void)yam_git_write_ref(gitdir, want_ref, &remote_oid);
    if (yam_git_checkout_commit(workdir, gitdir, &remote_oid, ctx->err, sizeof(ctx->err)) != 0) {
        return 1;
    }
    char rhex[41];
    yam_oid_to_hex(&remote_oid, rhex);
    rhex[7] = '\0';
    (void)yam_sb_append_str(ctx->out, "Fast-forward to ");
    (void)yam_sb_append_str(ctx->out, rhex);
    (void)yam_sb_append_str(ctx->out, "\n");
    return 0;
}

static int do_push(const char *gitdir, int argc, const char **argv, yam_git_ctx_t *ctx) {
    const char *remote = "origin";
    const char *branch = NULL;
    int have_remote = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) ctx->key_path = argv[++i];
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ctx->ca_path = argv[++i];
        else if (strcmp(argv[i], "--depth") == 0 && i + 1 < argc) ctx->depth = parse_pos_int(argv[++i]);
        else if (strcmp(argv[i], "--accept-new") == 0) ctx->hk_policy = 1;
        else if (strcmp(argv[i], "--known-hosts") == 0 && i + 1 < argc) ctx->known_hosts_path = argv[++i];
        else if (!have_remote) { remote = argv[i]; have_remote = 1; }
        else if (!branch) branch = argv[i];
    }

    char url[512];
    if (yam_git_config_get(gitdir, "remote", remote, "url", url, sizeof(url)) != 0) {
        yam_git_set_err(ctx, "remote URL not configured");
        return 1;
    }

    char cur_ref[160];
    yam_oid_t cur_oid;
    if (yam_git_resolve_head(gitdir, cur_ref, sizeof(cur_ref), &cur_oid) != 0 ||
        yam_oid_is_zero(&cur_oid)) {
        yam_git_set_err(ctx, "nothing to push (HEAD has no commits)");
        return 1;
    }
    char target_ref[160];
    if (branch && branch[0]) {
        memcpy(target_ref, "refs/heads/", 11u);
        size_t bl = strlen(branch);
        if (11u + bl >= sizeof(target_ref)) return 1;
        memcpy(target_ref + 11u, branch, bl + 1u);
    } else if (cur_ref[0]) {
        memcpy(target_ref, cur_ref, strlen(cur_ref) + 1u);
    } else {
        memcpy(target_ref, "refs/heads/main", 16u);
    }

    if (yam_git_remote_push_ref(gitdir, url, target_ref, &cur_oid, ctx) != 0) {
        return 1;
    }
    (void)yam_sb_append_str(ctx->out, "Pushed ");
    (void)yam_sb_append_str(ctx->out, target_ref);
    (void)yam_sb_append_str(ctx->out, " -> ");
    (void)yam_sb_append_str(ctx->out, remote);
    (void)yam_sb_append_str(ctx->out, "\n");
    return 0;
}

int yam_git_run_argv(const char *cwd_in, int argc, const char **argv, yam_git_ctx_t *ctx) {
    char cwd[1024];
    if (cwd_in && cwd_in[0]) {
        size_t l = strlen(cwd_in);
        if (l >= sizeof(cwd)) return 1;
        memcpy(cwd, cwd_in, l + 1u);
    } else {
        if (yam_fs_getcwd(cwd, sizeof(cwd)) != 0) {
            memcpy(cwd, "/", 2u);
        }
    }

    int idx = 0;
    while (idx < argc && strcmp(argv[idx], "-C") == 0 && idx + 1 < argc) {
        size_t l = strlen(argv[idx + 1]);
        if (l >= sizeof(cwd)) return 1;
        memcpy(cwd, argv[idx + 1], l + 1u);
        idx += 2;
    }
    if (idx >= argc) {
        yam_git_set_err(ctx, "usage: git <init|clone|status|add|commit|log|branch|checkout|remote|config|fetch|pull|push>");
        return 2;
    }

    const char *cmd = argv[idx++];
    const char **rest = argv + idx;
    int rargc = argc - idx;

    if (strcmp(cmd, "init") == 0) {
        return do_init(rargc > 0 ? rest[0] : cwd, ctx);
    }
    if (strcmp(cmd, "clone") == 0) {
        return do_clone(rargc, rest, ctx);
    }
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0) {
        (void)yam_sb_append_str(ctx->out, "yamgit version 1.1.0 (native YamOS, zero Linux compat)\n");
        return 0;
    }
    if (strcmp(cmd, "config") == 0 && rargc >= 2 && strcmp(rest[0], "--global") == 0) {
        const char *key = rest[1];
        const char *dot = key;
        while (*dot && *dot != '.') dot++;
        if (*dot != '.') return 1;
        char sec[64], k[64];
        size_t sl = (size_t)(dot - key);
        if (sl >= sizeof(sec)) return 1;
        memcpy(sec, key, sl); sec[sl] = '\0';
        size_t kl = strlen(dot + 1);
        if (kl >= sizeof(k)) return 1;
        memcpy(k, dot + 1, kl + 1u);
        const char *home = yam_fs_getenv("HOME");
        if (!home || !home[0]) home = "/home/root";
        char gcfg[512];
        if (join_p(home, ".yamgitconfig", gcfg, sizeof(gcfg)) != 0) return 1;
        if (rargc >= 3) return yam_git_config_set(gcfg, sec, NULL, k, rest[2]) == 0 ? 0 : 1;
        char val[256];
        if (yam_git_config_get("", sec, NULL, k, val, sizeof(val)) == 0) {
            (void)yam_sb_append_str(ctx->out, val);
            (void)yam_sb_append_str(ctx->out, "\n");
            return 0;
        }
        return 1;
    }

    char workdir[1024], gitdir[1040];
    if (find_repo(cwd, workdir, sizeof(workdir), gitdir, sizeof(gitdir)) != 0) {
        yam_git_set_err(ctx, "not a yamgit repository (or any parent directory): .git");
        return 128;
    }

    if (strcmp(cmd, "add") == 0) return do_add(workdir, gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "commit") == 0) return do_commit(gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "log") == 0) return do_log(gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "status") == 0) return do_status(workdir, gitdir, ctx);
    if (strcmp(cmd, "diff") == 0) return do_diff(workdir, gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "tag") == 0) return do_tag(gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "reset") == 0) return do_reset(workdir, gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "restore") == 0) return do_restore(workdir, gitdir, rargc, rest, ctx);
    if (strcmp(cmd, "fetch") == 0) return do_fetch_or_pull(workdir, gitdir, 0, rargc, rest, ctx);
    if (strcmp(cmd, "pull") == 0) return do_fetch_or_pull(workdir, gitdir, 1, rargc, rest, ctx);
    if (strcmp(cmd, "push") == 0) return do_push(gitdir, rargc, rest, ctx);

    if (strcmp(cmd, "config") == 0 && rargc >= 1) {
        const char *key = rest[0];
        const char *dot = key;
        while (*dot && *dot != '.') dot++;
        if (*dot != '.') return 1;
        char sec[64], k[64], cfg[1040];
        size_t sl = (size_t)(dot - key);
        if (sl >= sizeof(sec)) return 1;
        memcpy(sec, key, sl); sec[sl] = '\0';
        size_t kl = strlen(dot + 1);
        if (kl >= sizeof(k)) return 1;
        memcpy(k, dot + 1, kl + 1u);
        if (join_p(gitdir, "config", cfg, sizeof(cfg)) != 0) return 1;
        if (rargc >= 2) return yam_git_config_set(cfg, sec, NULL, k, rest[1]) == 0 ? 0 : 1;
        char val[256];
        if (yam_git_config_get(gitdir, sec, NULL, k, val, sizeof(val)) == 0) {
            (void)yam_sb_append_str(ctx->out, val);
            (void)yam_sb_append_str(ctx->out, "\n");
            return 0;
        }
        return 1;
    }

    if (strcmp(cmd, "remote") == 0) {
        char cfg[1040];
        if (join_p(gitdir, "config", cfg, sizeof(cfg)) != 0) return 1;
        if (rargc >= 3 && (strcmp(rest[0], "add") == 0 || strcmp(rest[0], "set-url") == 0)) {
            return yam_git_config_set(cfg, "remote", rest[1], "url", rest[2]) == 0 ? 0 : 1;
        }
        char url[512];
        if (yam_git_config_get(gitdir, "remote", "origin", "url", url, sizeof(url)) == 0) {
            (void)yam_sb_append_str(ctx->out, "origin\t");
            (void)yam_sb_append_str(ctx->out, url);
            (void)yam_sb_append_str(ctx->out, "\n");
        }
        return 0;
    }

    if (strcmp(cmd, "branch") == 0) {
        if (rargc >= 1) {
            char bref[160];
            yam_oid_t cur;
            if (yam_git_resolve_head(gitdir, bref, sizeof(bref), &cur) != 0 || yam_oid_is_zero(&cur)) {
                yam_git_set_err(ctx, "HEAD has no commits");
                return 1;
            }
            char nref[200];
            memcpy(nref, "refs/heads/", 11u);
            size_t bl = strlen(rest[0]);
            if (11u + bl >= sizeof(nref)) return 1;
            memcpy(nref + 11u, rest[0], bl + 1u);
            return yam_git_write_ref(gitdir, nref, &cur) == 0 ? 0 : 1;
        }
        char bref[160];
        (void)yam_git_resolve_head(gitdir, bref, sizeof(bref), NULL);
        char hdir[1040];
        if (join_p(gitdir, "refs/heads", hdir, sizeof(hdir)) == 0) {
            char **names = NULL; size_t cnt = 0;
            if (yam_fs_listdir(hdir, &names, &cnt) == 0) {
                for (size_t i = 0; i < cnt; i++) {
                    int is_cur = (strncmp(bref, "refs/heads/", 11u) == 0 &&
                                  strcmp(bref + 11u, names[i]) == 0);
                    (void)yam_sb_append_str(ctx->out, is_cur ? "* " : "  ");
                    (void)yam_sb_append_str(ctx->out, names[i]);
                    (void)yam_sb_append_str(ctx->out, "\n");
                }
                yam_fs_free_list(names, cnt);
            }
        }
        return 0;
    }

    if (strcmp(cmd, "checkout") == 0 && rargc >= 1) {
        int create = 0;
        const char *target = rest[0];
        if (strcmp(rest[0], "-b") == 0 && rargc >= 2) {
            create = 1;
            target = rest[1];
        }
        char nref[200];
        memcpy(nref, "refs/heads/", 11u);
        size_t tl = strlen(target);
        if (11u + tl >= sizeof(nref)) return 1;
        memcpy(nref + 11u, target, tl + 1u);

        if (create) {
            yam_oid_t cur;
            if (yam_git_resolve_head(gitdir, NULL, 0u, &cur) == 0 && !yam_oid_is_zero(&cur)) {
                (void)yam_git_write_ref(gitdir, nref, &cur);
            }
            (void)yam_git_write_symref(gitdir, "HEAD", nref);
            return 0;
        }
        yam_oid_t toid;
        if (yam_git_read_ref(gitdir, nref, &toid) == 0) {
            (void)yam_git_write_symref(gitdir, "HEAD", nref);
            return yam_git_checkout_commit(workdir, gitdir, &toid, ctx->err, sizeof(ctx->err)) == 0 ? 0 : 1;
        }
        if (yam_oid_from_hex(target, &toid) == 0) {
            (void)yam_git_write_ref(gitdir, "HEAD", &toid);
            return yam_git_checkout_commit(workdir, gitdir, &toid, ctx->err, sizeof(ctx->err)) == 0 ? 0 : 1;
        }
        yam_git_set_err(ctx, "branch or commit not found");
        return 1;
    }

    yam_git_set_err(ctx, "unknown yamgit command");
    return 2;
}
