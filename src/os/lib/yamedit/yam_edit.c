/* ============================================================================
 * Native YamEdit — VT100 Line-Array Terminal Text Editor (pure C11)
 * Supports arrows/Home/End/PgUp/PgDn, Ctrl+W search, Ctrl+O/Ctrl+S save,
 * Ctrl+X quit-guard, and `--script "<ops>" <file>` non-interactive mode.
 * ============================================================================ */
#include "yam_edit.h"
#include "../yamgit/yam_git.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#else
void  *malloc(size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
#endif

typedef struct {
    char  *text;
    size_t len;
    size_t cap;
} ed_line_t;

typedef struct {
    ed_line_t *lines;
    size_t     count;
    size_t     cap;
    size_t     cx, cy;
    size_t     rowoff;
    int        dirty;
    int        quit_warn;
    char       status[128];
    const char *path;
} ed_doc_t;

static void ed_err(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    if (!msg) msg = "";
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

static void ed_set_status(ed_doc_t *d, const char *msg) {
    size_t n = msg ? strlen(msg) : 0u;
    if (n >= sizeof(d->status)) n = sizeof(d->status) - 1u;
    if (n) memcpy(d->status, msg, n);
    d->status[n] = '\0';
}

static int ed_insert_line(ed_doc_t *d, size_t idx, const char *text, size_t len) {
    if (idx > d->count) idx = d->count;
    if (d->count == d->cap) {
        size_t nc = d->cap ? (d->cap * 2u) : 32u;
        ed_line_t *nl = (ed_line_t *)realloc(d->lines, nc * sizeof(ed_line_t));
        if (!nl) return -1;
        d->lines = nl;
        d->cap = nc;
    }
    for (size_t i = d->count; i > idx; i--) d->lines[i] = d->lines[i - 1u];
    char *buf = (char *)malloc(len + 1u);
    if (!buf) return -1;
    if (len) memcpy(buf, text, len);
    buf[len] = '\0';
    d->lines[idx].text = buf;
    d->lines[idx].len = len;
    d->lines[idx].cap = len + 1u;
    d->count++;
    return 0;
}

static void ed_delete_line(ed_doc_t *d, size_t idx) {
    if (idx >= d->count) return;
    free(d->lines[idx].text);
    for (size_t i = idx; i + 1u < d->count; i++) d->lines[i] = d->lines[i + 1u];
    d->count--;
}

static int ed_replace_line(ed_doc_t *d, size_t idx, const char *text, size_t len) {
    if (idx >= d->count) return -1;
    char *buf = (char *)malloc(len + 1u);
    if (!buf) return -1;
    if (len) memcpy(buf, text, len);
    buf[len] = '\0';
    free(d->lines[idx].text);
    d->lines[idx].text = buf;
    d->lines[idx].len = len;
    d->lines[idx].cap = len + 1u;
    return 0;
}

static void ed_free(ed_doc_t *d) {
    for (size_t i = 0; i < d->count; i++) free(d->lines[i].text);
    free(d->lines);
    d->lines = NULL;
    d->count = d->cap = 0;
}

static int ed_load(ed_doc_t *d, const char *path) {
    d->path = path;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (yam_fs_read_file(path, &buf, &len) == 0 && len > 0) {
        size_t start = 0;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] == '\n') {
                size_t ll = i - start;
                if (ll > 0 && buf[start + ll - 1u] == '\r') ll--;
                (void)ed_insert_line(d, d->count, (const char *)(buf + start), ll);
                start = i + 1u;
            }
        }
        if (start < len) {
            size_t ll = len - start;
            if (ll > 0 && buf[start + ll - 1u] == '\r') ll--;
            (void)ed_insert_line(d, d->count, (const char *)(buf + start), ll);
        }
        free(buf);
    }
    if (d->count == 0) (void)ed_insert_line(d, 0, "", 0);
    return 0;
}

static int ed_save(ed_doc_t *d) {
    yam_strbuf_t sb = {0};
    for (size_t i = 0; i < d->count; i++) {
        if (d->lines[i].len > 0) (void)yam_sb_append(&sb, d->lines[i].text, d->lines[i].len);
        (void)yam_sb_append(&sb, "\n", 1u);
    }
    int rc = yam_fs_write_file_atomic(d->path, (const uint8_t *)(sb.data ? sb.data : ""), sb.len, 0644u);
    yam_sb_free(&sb);
    if (rc == 0) {
        d->dirty = 0;
        d->quit_warn = 0;
        ed_set_status(d, "Saved");
    } else {
        ed_set_status(d, "Save failed!");
    }
    return rc;
}

static int ed_line_insert_char(ed_line_t *ln, size_t pos, char ch) {
    if (pos > ln->len) pos = ln->len;
    if (ln->len + 2u > ln->cap) {
        size_t nc = ln->cap ? (ln->cap * 2u) : 32u;
        char *nb = (char *)realloc(ln->text, nc);
        if (!nb) return -1;
        ln->text = nb;
        ln->cap = nc;
    }
    for (size_t i = ln->len; i > pos; i--) ln->text[i] = ln->text[i - 1u];
    ln->text[pos] = ch;
    ln->len++;
    ln->text[ln->len] = '\0';
    return 0;
}

static void ed_line_del_char(ed_line_t *ln, size_t pos) {
    if (pos >= ln->len) return;
    for (size_t i = pos; i + 1u < ln->len; i++) ln->text[i] = ln->text[i + 1u];
    ln->len--;
    ln->text[ln->len] = '\0';
}

static int ed_find_substr(const char *hay, size_t hlen, const char *ndl, size_t nlen) {
    if (nlen == 0 || nlen > hlen) return -1;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (memcmp(hay + i, ndl, nlen) == 0) return (int)i;
    }
    return -1;
}

static int ed_parse_u(const char *s) {
    int v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static void ed_append_num(yam_strbuf_t *sb, size_t v) {
    char rev[24]; int n = 0;
    if (v == 0) { (void)yam_sb_append(sb, "0", 1u); return; }
    while (v > 0) { rev[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    char out[24];
    for (int i = 0; i < n; i++) out[i] = rev[n - 1 - i];
    (void)yam_sb_append(sb, out, (size_t)n);
}

static int ed_run_script(ed_doc_t *d, const char *script, yam_strbuf_t *out, char *err, size_t ecap) {
    size_t sl = strlen(script);
    char *copy = (char *)malloc(sl + 1u);
    if (!copy) return 1;
    memcpy(copy, script, sl + 1u);

    int rc = 0;
    char *p = copy;
    while (p && *p) {
        char *semi = p;
        while (*semi && *semi != ';') semi++;
        if (*semi == ';') *semi++ = '\0';
        else semi = NULL;

        if (p[0] == 'i' && p[1] == ':') {
            const char *txt = p + 2;
            if (d->count == 1 && d->lines[0].len == 0 && !d->dirty) {
                (void)ed_replace_line(d, 0, txt, strlen(txt));
            } else {
                (void)ed_insert_line(d, d->count, txt, strlen(txt));
            }
            d->dirty = 1;
        } else if (p[0] == 'a' && p[1] == ':') {
            char *c2 = p + 2;
            while (*c2 && *c2 != ':') c2++;
            if (*c2 == ':') {
                *c2++ = '\0';
                int ln = ed_parse_u(p + 2);
                size_t idx = (ln > 0) ? (size_t)(ln - 1) : 0u;
                (void)ed_insert_line(d, idx, c2, strlen(c2));
                d->dirty = 1;
            }
        } else if (p[0] == 'r' && p[1] == ':') {
            char *c2 = p + 2;
            while (*c2 && *c2 != ':') c2++;
            if (*c2 == ':') {
                *c2++ = '\0';
                int ln = ed_parse_u(p + 2);
                if (ln > 0 && (size_t)(ln - 1) < d->count) {
                    (void)ed_replace_line(d, (size_t)(ln - 1), c2, strlen(c2));
                    d->dirty = 1;
                }
            }
        } else if (p[0] == 'd' && p[1] == ':') {
            int ln = ed_parse_u(p + 2);
            if (ln > 0 && (size_t)(ln - 1) < d->count) {
                ed_delete_line(d, (size_t)(ln - 1));
                if (d->count == 0) (void)ed_insert_line(d, 0, "", 0);
                d->dirty = 1;
            }
        } else if (p[0] == 's' && p[1] == ':') {
            char *fnd = p + 2;
            char *c2 = fnd;
            while (*c2 && *c2 != ':') c2++;
            if (*c2 == ':') {
                *c2++ = '\0';
                const char *rpl = c2;
                size_t fl = strlen(fnd), rl = strlen(rpl);
                for (size_t i = 0; i < d->count; i++) {
                    int pos = ed_find_substr(d->lines[i].text, d->lines[i].len, fnd, fl);
                    if (pos >= 0) {
                        yam_strbuf_t nb = {0};
                        (void)yam_sb_append(&nb, d->lines[i].text, (size_t)pos);
                        (void)yam_sb_append(&nb, rpl, rl);
                        size_t tail = (size_t)pos + fl;
                        (void)yam_sb_append(&nb, d->lines[i].text + tail, d->lines[i].len - tail);
                        (void)ed_replace_line(d, i, nb.data ? nb.data : "", nb.len);
                        yam_sb_free(&nb);
                        d->dirty = 1;
                    }
                }
            }
        } else if (p[0] == 'f' && p[1] == ':') {
            const char *pat = p + 2;
            size_t pl = strlen(pat);
            for (size_t i = 0; i < d->count; i++) {
                int pos = ed_find_substr(d->lines[i].text, d->lines[i].len, pat, pl);
                if (pos >= 0) {
                    ed_append_num(out, i + 1u);
                    (void)yam_sb_append_str(out, ":");
                    ed_append_num(out, (size_t)pos + 1u);
                    (void)yam_sb_append_str(out, ":");
                    (void)yam_sb_append(out, d->lines[i].text, d->lines[i].len);
                    (void)yam_sb_append_str(out, "\n");
                }
            }
        } else if (p[0] == 'w' && p[1] == '\0') {
            if (ed_save(d) != 0) {
                ed_err(err, ecap, "failed saving file");
                rc = 1;
                break;
            }
        } else if (p[0] == 'q' && p[1] == '\0') {
            break;
        }
        p = semi;
    }
    free(copy);
    return rc;
}

static void ed_write_all(const char *s, size_t n) {
    size_t off = 0;
    while (off < n) {
        int64_t w = (int64_t)write(1, s + off, n - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
}

static void ed_render(ed_doc_t *d, int rows, int cols) {
    yam_strbuf_t sb = {0};
    if (d->cy < d->rowoff) d->rowoff = d->cy;
    int body_rows = rows - 2;
    if (body_rows < 1) body_rows = 1;
    if (d->cy >= d->rowoff + (size_t)body_rows) d->rowoff = d->cy - (size_t)body_rows + 1u;

    (void)yam_sb_append_str(&sb, "\x1b[?25l\x1b[H");
    for (int r = 0; r < body_rows; r++) {
        size_t idx = d->rowoff + (size_t)r;
        if (idx < d->count) {
            size_t len = d->lines[idx].len;
            if (len > (size_t)cols) len = (size_t)cols;
            if (len > 0) (void)yam_sb_append(&sb, d->lines[idx].text, len);
        } else {
            (void)yam_sb_append_str(&sb, "~");
        }
        (void)yam_sb_append_str(&sb, "\x1b[K\r\n");
    }
    /* Status bar */
    (void)yam_sb_append_str(&sb, "\x1b[7m YamEdit: ");
    (void)yam_sb_append_str(&sb, d->path ? d->path : "[new]");
    (void)yam_sb_append_str(&sb, d->dirty ? " [+] " : " ");
    ed_append_num(&sb, d->cy + 1u);
    (void)yam_sb_append_str(&sb, ":");
    ed_append_num(&sb, d->cx + 1u);
    (void)yam_sb_append_str(&sb, "  ");
    (void)yam_sb_append_str(&sb, d->status);
    (void)yam_sb_append_str(&sb, "\x1b[K\x1b[m\r\n^S/^O Save  ^W Find  ^X Quit\x1b[K");

    /* Cursor position */
    (void)yam_sb_append_str(&sb, "\x1b[");
    ed_append_num(&sb, (d->cy - d->rowoff) + 1u);
    (void)yam_sb_append_str(&sb, ";");
    ed_append_num(&sb, d->cx + 1u);
    (void)yam_sb_append_str(&sb, "H\x1b[?25h");

    if (sb.data && sb.len > 0) ed_write_all(sb.data, sb.len);
    yam_sb_free(&sb);
}

static int ed_read_key(void) {
    unsigned char c = 0;
    if (read(0, &c, 1u) != 1) return -1;
    if (c == 0x1B) {
        unsigned char s[2] = {0, 0};
        if (read(0, &s[0], 1u) != 1) return 0x1B;
        if (s[0] == '[') {
            if (read(0, &s[1], 1u) != 1) return 0x1B;
            if (s[1] == 'A') return 1001; /* Up */
            if (s[1] == 'B') return 1002; /* Down */
            if (s[1] == 'C') return 1003; /* Right */
            if (s[1] == 'D') return 1004; /* Left */
            if (s[1] == 'H') return 1005; /* Home */
            if (s[1] == 'F') return 1006; /* End */
            if (s[1] == '5' || s[1] == '6') {
                unsigned char t = 0;
                if (read(0, &t, 1u) != 1) return 0x1B;
                return (s[1] == '5') ? 1007 : 1008; /* PgUp / PgDn */
            }
        }
        return 0x1B;
    }
    return (int)c;
}

int yam_edit_run(const char *path, const char *script,
                 char **out_buf, size_t *out_len,
                 char *err, size_t err_cap) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    if (err && err_cap) err[0] = '\0';
    if (!path || !path[0]) { ed_err(err, err_cap, "usage: edit [--script ops] <file>"); return 2; }

    ed_doc_t doc;
    memset(&doc, 0, sizeof(doc));
    (void)ed_load(&doc, path);
    ed_set_status(&doc, "Ready");

    yam_strbuf_t sb = {0};
    int rc = 0;
    if (script) {
        rc = ed_run_script(&doc, script, &sb, err, err_cap);
    } else {
        const int rows = 24, cols = 80;
        for (;;) {
            ed_render(&doc, rows, cols);
            int k = ed_read_key();
            if (k < 0) break;
            if (k == 17 || k == 24) { /* Ctrl+Q or Ctrl+X */
                if (doc.dirty && !doc.quit_warn) {
                    doc.quit_warn = 1;
                    ed_set_status(&doc, "Unsaved changes! Press ^X again to discard or ^S to save");
                    continue;
                }
                break;
            }
            doc.quit_warn = 0;
            if (k == 19 || k == 15) { /* Ctrl+S or Ctrl+O */
                (void)ed_save(&doc);
            } else if (k == 23) { /* Ctrl+W search */
                char q[64]; size_t ql = 0;
                const char *prompt = "\x1b[23;1H\x1b[KFind: ";
                ed_write_all(prompt, strlen(prompt));
                while (ql + 1u < sizeof(q)) {
                    int ch = ed_read_key();
                    if (ch < 0 || ch == '\r' || ch == '\n') break;
                    if (ch == 127 || ch == 8) { if (ql > 0) ql--; continue; }
                    if (ch >= 32 && ch < 127) {
                        q[ql++] = (char)ch;
                        char echo = (char)ch;
                        ed_write_all(&echo, 1u);
                    }
                }
                q[ql] = '\0';
                if (ql > 0) {
                    int found = 0;
                    for (size_t i = 0; i < doc.count; i++) {
                        size_t row = (doc.cy + i) % doc.count;
                        int pos = ed_find_substr(doc.lines[row].text, doc.lines[row].len, q, ql);
                        if (pos >= 0) {
                            doc.cy = row; doc.cx = (size_t)pos; found = 1;
                            ed_set_status(&doc, "Match found");
                            break;
                        }
                    }
                    if (!found) ed_set_status(&doc, "Not found");
                }
            } else if (k == 1001) { if (doc.cy > 0) doc.cy--; if (doc.cx > doc.lines[doc.cy].len) doc.cx = doc.lines[doc.cy].len; }
            else if (k == 1002) { if (doc.cy + 1u < doc.count) doc.cy++; if (doc.cx > doc.lines[doc.cy].len) doc.cx = doc.lines[doc.cy].len; }
            else if (k == 1003) { if (doc.cx < doc.lines[doc.cy].len) doc.cx++; }
            else if (k == 1004) { if (doc.cx > 0) doc.cx--; }
            else if (k == 1005) { doc.cx = 0; }
            else if (k == 1006) { doc.cx = doc.lines[doc.cy].len; }
            else if (k == 1007) { doc.cy = (doc.cy > 10u) ? (doc.cy - 10u) : 0u; if (doc.cx > doc.lines[doc.cy].len) doc.cx = doc.lines[doc.cy].len; }
            else if (k == 1008) { doc.cy = (doc.cy + 10u < doc.count) ? (doc.cy + 10u) : (doc.count - 1u); if (doc.cx > doc.lines[doc.cy].len) doc.cx = doc.lines[doc.cy].len; }
            else if (k == '\r' || k == '\n') {
                ed_line_t *cur = &doc.lines[doc.cy];
                const char *tail = cur->text + doc.cx;
                size_t tlen = cur->len - doc.cx;
                (void)ed_insert_line(&doc, doc.cy + 1u, tail, tlen);
                doc.lines[doc.cy].len = doc.cx;
                doc.lines[doc.cy].text[doc.cx] = '\0';
                doc.cy++; doc.cx = 0; doc.dirty = 1;
            } else if (k == 127 || k == 8) {
                if (doc.cx > 0) {
                    ed_line_del_char(&doc.lines[doc.cy], doc.cx - 1u);
                    doc.cx--; doc.dirty = 1;
                } else if (doc.cy > 0) {
                    size_t prev_len = doc.lines[doc.cy - 1u].len;
                    ed_line_t *cur = &doc.lines[doc.cy];
                    for (size_t i = 0; i < cur->len; i++) (void)ed_line_insert_char(&doc.lines[doc.cy - 1u], prev_len + i, cur->text[i]);
                    ed_delete_line(&doc, doc.cy);
                    doc.cy--; doc.cx = prev_len; doc.dirty = 1;
                }
            } else if (k >= 32 && k < 127) {
                (void)ed_line_insert_char(&doc.lines[doc.cy], doc.cx, (char)k);
                doc.cx++; doc.dirty = 1;
            }
        }
        const char *clr = "\x1b[2J\x1b[H";
        ed_write_all(clr, strlen(clr));
    }

    ed_free(&doc);
    if (out_buf) *out_buf = sb.data;
    else yam_sb_free(&sb);
    if (out_len) *out_len = sb.len;
    return rc;
}
