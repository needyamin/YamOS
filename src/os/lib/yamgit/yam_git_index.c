/* ============================================================================
 * Native YamGit — Index v2 (DIRC), Recursive Tree Builder & Hardened Checkout
 * ============================================================================ */
#include "yam_git.h"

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

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static int join_p(const char *a, const char *b, char *out, size_t cap) {
    size_t la = strlen(a), lb = strlen(b);
    if (la + 1u + lb + 1u > cap) return -1;
    memcpy(out, a, la);
    out[la] = '/';
    memcpy(out + la + 1u, b, lb + 1u);
    return 0;
}

void yam_git_index_free(yam_git_index_t *idx) {
    if (!idx) return;
    for (size_t i = 0; i < idx->count; i++) {
        free(idx->entries[i].path);
    }
    free(idx->entries);
    idx->entries = NULL;
    idx->count = 0;
    idx->cap = 0;
}

static int idx_sort_cmp(const yam_git_index_entry_t *a, const yam_git_index_entry_t *b) {
    return strcmp(a->path, b->path);
}

static void idx_sort(yam_git_index_t *idx) {
    for (size_t i = 1; i < idx->count; i++) {
        yam_git_index_entry_t tmp = idx->entries[i];
        size_t j = i;
        while (j > 0 && idx_sort_cmp(&idx->entries[j - 1], &tmp) > 0) {
            idx->entries[j] = idx->entries[j - 1];
            j--;
        }
        idx->entries[j] = tmp;
    }
}

int yam_git_index_add_entry(yam_git_index_t *idx, const char *relpath,
                            uint32_t mode, const yam_oid_t *oid,
                            uint32_t size, uint32_t mtime, uint32_t ino) {
    if (!yam_git_is_safe_relpath(relpath)) return -1;
    for (size_t i = 0; i < idx->count; i++) {
        if (strcmp(idx->entries[i].path, relpath) == 0) {
            idx->entries[i].mode = mode;
            idx->entries[i].oid = *oid;
            idx->entries[i].size = size;
            idx->entries[i].mtime_sec = mtime;
            idx->entries[i].ctime_sec = mtime;
            idx->entries[i].ino = ino;
            return 0;
        }
    }
    if (idx->count == idx->cap) {
        size_t nc = idx->cap ? idx->cap * 2u : 32u;
        yam_git_index_entry_t *ne = (yam_git_index_entry_t *)realloc(
            idx->entries, nc * sizeof(yam_git_index_entry_t));
        if (!ne) return -1;
        idx->entries = ne;
        idx->cap = nc;
    }
    size_t pl = strlen(relpath);
    char *dup = (char *)malloc(pl + 1u);
    if (!dup) return -1;
    memcpy(dup, relpath, pl + 1u);
    yam_git_index_entry_t *e = &idx->entries[idx->count++];
    memset(e, 0, sizeof(*e));
    e->ctime_sec = mtime;
    e->mtime_sec = mtime;
    e->ino = ino;
    e->mode = mode;
    e->size = size;
    e->oid = *oid;
    e->path = dup;
    return 0;
}

int yam_git_index_read(const char *gitdir, yam_git_index_t *idx) {
    memset(idx, 0, sizeof(*idx));
    char ipath[1024];
    if (join_p(gitdir, "index", ipath, sizeof(ipath)) != 0) return -1;
    if (!yam_fs_exists(ipath)) return 0; /* empty index */

    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_fs_read_file(ipath, &buf, &len) != 0) return -1;
    if (len < 32u || memcmp(buf, "DIRC", 4u) != 0) { free(buf); return -1; }
    uint32_t ver = get_be32(buf + 4u);
    uint32_t count = get_be32(buf + 8u);
    if (ver != 2u && ver != 3u) { free(buf); return -1; }

    uint8_t sha[20];
    yam_sha1_bytes(buf, len - 20u, sha);
    if (memcmp(sha, buf + len - 20u, 20u) != 0) { free(buf); return -1; }

    size_t pos = 12u;
    size_t limit = len - 20u;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 62u > limit) { yam_git_index_free(idx); free(buf); return -1; }
        size_t estart = pos;
        uint32_t ctime = get_be32(buf + pos);
        uint32_t mtime = get_be32(buf + pos + 8u);
        uint32_t dev   = get_be32(buf + pos + 16u);
        uint32_t ino   = get_be32(buf + pos + 20u);
        uint32_t mode  = get_be32(buf + pos + 24u);
        uint32_t uid   = get_be32(buf + pos + 28u);
        uint32_t gid   = get_be32(buf + pos + 32u);
        uint32_t sz    = get_be32(buf + pos + 36u);
        yam_oid_t oid;
        memcpy(oid.b, buf + pos + 40u, 20u);
        uint16_t flags = (uint16_t)(((uint16_t)buf[pos + 60u] << 8) | buf[pos + 61u]);
        pos += 62u;
        if (ver == 3u && (flags & 0x4000u)) {
            if (pos + 2u > limit) { yam_git_index_free(idx); free(buf); return -1; }
            pos += 2u;
        }
        size_t nstart = pos;
        while (pos < limit && buf[pos] != '\0') pos++;
        if (pos >= limit) { yam_git_index_free(idx); free(buf); return -1; }
        const char *name = (const char *)(buf + nstart);
        pos++; /* NUL */
        size_t elen = pos - estart;
        size_t pad = (8u - (elen % 8u)) % 8u;
        pos += pad;

        if (yam_git_index_add_entry(idx, name, mode, &oid, sz, mtime, ino) == 0) {
            yam_git_index_entry_t *e = &idx->entries[idx->count - 1];
            e->ctime_sec = ctime;
            e->dev = dev;
            e->uid = uid;
            e->gid = gid;
        }
    }
    free(buf);
    return 0;
}

int yam_git_index_write(const char *gitdir, yam_git_index_t *idx) {
    idx_sort(idx);
    uint8_t *buf = NULL;
    size_t len = 0, cap = 4096u;
    buf = (uint8_t *)malloc(cap);
    if (!buf) return -1;

    memcpy(buf, "DIRC", 4u);
    put_be32(buf + 4u, 2u);
    put_be32(buf + 8u, (uint32_t)idx->count);
    len = 12u;

    for (size_t i = 0; i < idx->count; i++) {
        const yam_git_index_entry_t *e = &idx->entries[i];
        size_t pl = strlen(e->path);
        size_t raw_ent = 62u + pl + 1u;
        size_t pad = (8u - (raw_ent % 8u)) % 8u;
        size_t tot = raw_ent + pad;
        if (len + tot + 20u > cap) {
            while (cap < len + tot + 20u) cap *= 2u;
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); return -1; }
            buf = nb;
        }
        uint8_t *dst = buf + len;
        memset(dst, 0, tot);
        put_be32(dst + 0u,  e->ctime_sec);
        put_be32(dst + 8u,  e->mtime_sec);
        put_be32(dst + 16u, e->dev);
        put_be32(dst + 20u, e->ino);
        put_be32(dst + 24u, e->mode);
        put_be32(dst + 28u, e->uid);
        put_be32(dst + 32u, e->gid);
        put_be32(dst + 36u, e->size);
        memcpy(dst + 40u, e->oid.b, 20u);
        uint16_t fl = (pl < 0xFFFu) ? (uint16_t)pl : 0xFFFu;
        dst[60u] = (uint8_t)((fl >> 8) & 0xFFu);
        dst[61u] = (uint8_t)(fl & 0xFFu);
        memcpy(dst + 62u, e->path, pl);
        len += tot;
    }

    uint8_t sha[20];
    yam_sha1_bytes(buf, len, sha);
    memcpy(buf + len, sha, 20u);
    len += 20u;

    char ipath[1024];
    int rc = -1;
    if (join_p(gitdir, "index", ipath, sizeof(ipath)) == 0) {
        rc = yam_fs_write_file_atomic(ipath, buf, len, 0644u);
    }
    free(buf);
    return rc;
}

/* ============================================================================
 * Recursive Tree Builder (Canonical Git tree sorting: dirs compare with '/')
 * ============================================================================ */
typedef struct {
    char *name;
    int is_dir;
    uint32_t mode;
    yam_oid_t oid;
} tnode_t;

static int tnode_cmp(const tnode_t *a, const tnode_t *b) {
    size_t la = strlen(a->name), lb = strlen(b->name);
    size_t m = la < lb ? la : lb;
    int c = memcmp(a->name, b->name, m);
    if (c != 0) return c;
    int ca = (la > m) ? (unsigned char)a->name[m] : (a->is_dir ? '/' : 0);
    int cb = (lb > m) ? (unsigned char)b->name[m] : (b->is_dir ? '/' : 0);
    return ca - cb;
}

static int write_tree_prefix(const char *gitdir, const yam_git_index_t *idx,
                             const char *prefix, yam_oid_t *tree_oid) {
    size_t plen = strlen(prefix);
    tnode_t *nodes = NULL;
    size_t n = 0, cap = 0;

    for (size_t i = 0; i < idx->count; i++) {
        const char *p = idx->entries[i].path;
        if (plen > 0 && (strncmp(p, prefix, plen) != 0 || p[plen] != '/')) continue;
        const char *rest = plen > 0 ? (p + plen + 1u) : p;
        const char *sl = rest;
        while (*sl && *sl != '/') sl++;
        int is_dir = (*sl == '/');
        size_t namelen = (size_t)(sl - rest);

        int dup = 0;
        for (size_t j = 0; j < n; j++) {
            if (strlen(nodes[j].name) == namelen &&
                memcmp(nodes[j].name, rest, namelen) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;

        if (n == cap) {
            size_t nc = cap ? cap * 2u : 16u;
            tnode_t *nn = (tnode_t *)realloc(nodes, nc * sizeof(tnode_t));
            if (!nn) {
                for (size_t k = 0; k < n; k++) free(nodes[k].name);
                free(nodes);
                return -1;
            }
            nodes = nn; cap = nc;
        }
        nodes[n].name = (char *)malloc(namelen + 1u);
        if (!nodes[n].name) {
            for (size_t k = 0; k < n; k++) free(nodes[k].name);
            free(nodes);
            return -1;
        }
        memcpy(nodes[n].name, rest, namelen);
        nodes[n].name[namelen] = '\0';
        nodes[n].is_dir = is_dir;
        if (is_dir) {
            char sub[1024];
            if (plen > 0) {
                if (join_p(prefix, nodes[n].name, sub, sizeof(sub)) != 0) return -1;
            } else {
                memcpy(sub, nodes[n].name, namelen + 1u);
            }
            nodes[n].mode = 040000u;
            if (write_tree_prefix(gitdir, idx, sub, &nodes[n].oid) != 0) {
                for (size_t k = 0; k <= n; k++) free(nodes[k].name);
                free(nodes);
                return -1;
            }
        } else {
            nodes[n].mode = (idx->entries[i].mode & 0111u) ? 0100755u : 0100644u;
            nodes[n].oid = idx->entries[i].oid;
        }
        n++;
    }

    for (size_t i = 1; i < n; i++) {
        tnode_t tmp = nodes[i];
        size_t j = i;
        while (j > 0 && tnode_cmp(&nodes[j - 1], &tmp) > 0) {
            nodes[j] = nodes[j - 1];
            j--;
        }
        nodes[j] = tmp;
    }

    uint8_t *tbuf = NULL;
    size_t tlen = 0, tcap = 256u;
    tbuf = (uint8_t *)malloc(tcap);
    if (!tbuf) {
        for (size_t k = 0; k < n; k++) free(nodes[k].name);
        free(nodes);
        return -1;
    }

    for (size_t i = 0; i < n; i++) {
        const char *mstr = nodes[i].is_dir ? "40000" :
                           (nodes[i].mode == 0100755u ? "100755" : "100644");
        size_t ml = strlen(mstr), nl = strlen(nodes[i].name);
        size_t add = ml + 1u + nl + 1u + 20u;
        if (tlen + add > tcap) {
            while (tcap < tlen + add) tcap *= 2u;
            uint8_t *nb = (uint8_t *)realloc(tbuf, tcap);
            if (!nb) {
                free(tbuf);
                for (size_t k = 0; k < n; k++) free(nodes[k].name);
                free(nodes);
                return -1;
            }
            tbuf = nb;
        }
        memcpy(tbuf + tlen, mstr, ml); tlen += ml;
        tbuf[tlen++] = ' ';
        memcpy(tbuf + tlen, nodes[i].name, nl); tlen += nl;
        tbuf[tlen++] = '\0';
        memcpy(tbuf + tlen, nodes[i].oid.b, 20u); tlen += 20u;
    }

    int rc = yam_git_odb_write(gitdir, YAM_OBJ_TREE, tbuf, tlen, tree_oid);
    free(tbuf);
    for (size_t k = 0; k < n; k++) free(nodes[k].name);
    free(nodes);
    return rc;
}

int yam_git_write_tree_from_index(const char *gitdir, const yam_git_index_t *idx,
                                  yam_oid_t *tree_oid) {
    return write_tree_prefix(gitdir, idx, "", tree_oid);
}

/* ============================================================================
 * Recursive Tree Reader & Hardened Checkout
 * ============================================================================ */
void yam_git_tree_list_free(yam_git_tree_list_t *tl) {
    if (!tl) return;
    for (size_t i = 0; i < tl->count; i++) free(tl->items[i].path);
    free(tl->items);
    tl->items = NULL;
    tl->count = 0;
    tl->cap = 0;
}

static uint32_t parse_octal(const uint8_t *s, size_t n) {
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] >= '0' && s[i] <= '7') v = (v << 3) | (uint32_t)(s[i] - '0');
    }
    return v;
}

int yam_git_read_tree_recursive(const char *gitdir, const yam_oid_t *tree_oid,
                                const char *prefix, yam_git_tree_list_t *out) {
    int type = 0;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_git_odb_read(gitdir, tree_oid, &type, &buf, &len) != 0 || type != YAM_OBJ_TREE) {
        if (buf) free(buf);
        return -1;
    }
    size_t pos = 0;
    int rc = 0;
    while (pos < len) {
        size_t sp = pos;
        while (sp < len && buf[sp] != ' ') sp++;
        if (sp >= len) { rc = -1; break; }
        uint32_t mode = parse_octal(buf + pos, sp - pos);
        size_t nul = sp + 1u;
        while (nul < len && buf[nul] != '\0') nul++;
        if (nul + 21u > len) { rc = -1; break; }
        const char *name = (const char *)(buf + sp + 1u);
        yam_oid_t eoid;
        memcpy(eoid.b, buf + nul + 1u, 20u);
        pos = nul + 21u;

        char full[1024];
        if (prefix && prefix[0]) {
            if (join_p(prefix, name, full, sizeof(full)) != 0) { rc = -1; break; }
        } else {
            size_t nl = strlen(name);
            if (nl >= sizeof(full)) { rc = -1; break; }
            memcpy(full, name, nl + 1u);
        }

        if (!yam_git_is_safe_relpath(full)) { rc = -1; break; }

        if ((mode & 0170000u) == 0040000u) {
            rc = yam_git_read_tree_recursive(gitdir, &eoid, full, out);
            if (rc != 0) break;
        } else {
            if (out->count == out->cap) {
                size_t nc = out->cap ? out->cap * 2u : 32u;
                yam_git_tree_item_t *ni = (yam_git_tree_item_t *)realloc(
                    out->items, nc * sizeof(yam_git_tree_item_t));
                if (!ni) { rc = -1; break; }
                out->items = ni; out->cap = nc;
            }
            size_t fl = strlen(full);
            char *dup = (char *)malloc(fl + 1u);
            if (!dup) { rc = -1; break; }
            memcpy(dup, full, fl + 1u);
            out->items[out->count].mode = mode;
            out->items[out->count].oid = eoid;
            out->items[out->count].path = dup;
            out->count++;
        }
    }
    free(buf);
    return rc;
}

static void set_c_err(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

int yam_git_checkout_tree(const char *workdir, const char *gitdir,
                          const yam_oid_t *tree_oid, char *err, size_t err_cap) {
    yam_git_tree_list_t tl = {0};
    if (yam_git_read_tree_recursive(gitdir, tree_oid, "", &tl) != 0) {
        yam_git_tree_list_free(&tl);
        set_c_err(err, err_cap, "rejected invalid or unsafe tree path");
        return -1;
    }

    yam_git_index_t new_idx = {0};
    int rc = 0;
    for (size_t i = 0; i < tl.count; i++) {
        const yam_git_tree_item_t *it = &tl.items[i];
        if (!yam_git_is_safe_relpath(it->path)) {
            set_c_err(err, err_cap, "blocked unsafe path traversal during checkout");
            rc = -1;
            break;
        }
        int otype = 0;
        uint8_t *blob = NULL;
        size_t blen = 0;
        if (yam_git_odb_read(gitdir, &it->oid, &otype, &blob, &blen) != 0 ||
            otype != YAM_OBJ_BLOB) {
            if (blob) free(blob);
            set_c_err(err, err_cap, "missing blob object during checkout");
            rc = -1;
            break;
        }
        char full[1024];
        if (join_p(workdir, it->path, full, sizeof(full)) != 0) {
            free(blob);
            rc = -1;
            break;
        }
        uint32_t fmode = (it->mode == 0100755u) ? 0755u : 0644u;
        if (yam_fs_write_file_atomic(full, blob, blen, fmode) != 0) {
            free(blob);
            set_c_err(err, err_cap, "failed writing checked-out file");
            rc = -1;
            break;
        }
        free(blob);
        uint32_t sz = (uint32_t)blen, mtime = 0, stmode = 0, ino = 0;
        (void)yam_fs_stat_info(full, &sz, &mtime, &stmode, &ino);
        (void)yam_git_index_add_entry(&new_idx, it->path,
                                      (it->mode == 0100755u) ? 0100755u : 0100644u,
                                      &it->oid, sz, mtime, ino);
    }
    yam_git_tree_list_free(&tl);
    if (rc == 0) rc = yam_git_index_write(gitdir, &new_idx);
    yam_git_index_free(&new_idx);
    return rc;
}

int yam_git_checkout_commit(const char *workdir, const char *gitdir,
                            const yam_oid_t *commit_oid, char *err, size_t err_cap) {
    int type = 0;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_git_odb_read(gitdir, commit_oid, &type, &buf, &len) != 0 ||
        type != YAM_OBJ_COMMIT) {
        if (buf) free(buf);
        set_c_err(err, err_cap, "commit object not found");
        return -1;
    }
    yam_oid_t tree;
    int trc = yam_git_parse_commit_tree(buf, len, &tree);
    free(buf);
    if (trc != 0) {
        set_c_err(err, err_cap, "malformed commit object (missing tree)");
        return -1;
    }
    return yam_git_checkout_tree(workdir, gitdir, &tree, err, err_cap);
}
