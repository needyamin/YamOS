/* ============================================================================
 * Native Outbound SFTP v3 & SCP Client (pure C11, over ssh_client.c)
 * Zero Linux compat, zero libssh2, zero OpenSSH binaries.
 * ============================================================================ */
#include "ssh_xfer.h"
#include "../yamgit/yam_git.h"

#ifdef YAM_HOST_TEST
#include <stdlib.h>
#include <string.h>
#else
void  *malloc(size_t size);
void  *realloc(void *ptr, size_t new_size);
void   free(void *ptr);
void  *memset(void *dst, int c, size_t n);
void  *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
#endif

/* SFTP v3 packet types */
#define FX_INIT          1u
#define FX_VERSION       2u
#define FX_OPEN          3u
#define FX_CLOSE         4u
#define FX_READ          5u
#define FX_WRITE         6u
#define FX_OPENDIR       11u
#define FX_READDIR       12u
#define FX_REMOVE        13u
#define FX_MKDIR         14u
#define FX_RENAME        18u
#define FX_STATUS        101u
#define FX_HANDLE        102u
#define FX_DATA          103u
#define FX_NAME          104u

#define FXF_READ         0x00000001u
#define FXF_WRITE        0x00000002u
#define FXF_CREAT        0x00000008u
#define FXF_TRUNC        0x00000010u
#define FX_OK            0u
#define FX_EOF           1u

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu); p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);  p[3] = (uint8_t)(v & 0xFFu);
}

static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void xfer_err(char *err, size_t cap, const char *msg) {
    if (!err || !cap) return;
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1u;
    memcpy(err, msg, n);
    err[n] = '\0';
}

static int ch_read_exact(yam_ssh_client_t *ssh, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int is_err = 0;
        int n = yam_ssh_channel_read(ssh, buf + got, len - got, &is_err);
        if (n <= 0) return -1;
        if (is_err) continue;
        got += (size_t)n;
    }
    return 0;
}

static int fx_send(yam_sftp_t *s, const uint8_t *payload, size_t len) {
    uint8_t l4[4];
    put_be32(l4, (uint32_t)len);
    if (yam_ssh_channel_write(s->ssh, l4, 4u) != YAM_SSH_OK) return -1;
    return yam_ssh_channel_write(s->ssh, payload, len) == YAM_SSH_OK ? 0 : -1;
}

static int fx_recv(yam_sftp_t *s, uint8_t **out, size_t *len_out) {
    uint8_t l4[4];
    if (ch_read_exact(s->ssh, l4, 4u) != 0) return -1;
    uint32_t plen = get_be32(l4);
    if (plen == 0 || plen > 1024u * 1024u) return -1;
    uint8_t *buf = (uint8_t *)malloc(plen);
    if (!buf) return -1;
    if (ch_read_exact(s->ssh, buf, plen) != 0) { free(buf); return -1; }
    *out = buf;
    *len_out = plen;
    return 0;
}

static int fx_status_code(const uint8_t *p, size_t len, uint32_t *code_out) {
    if (len < 9u || p[0] != FX_STATUS) return -1;
    *code_out = get_be32(p + 5u);
    return 0;
}

int yam_sftp_open_session(yam_sftp_t *sftp, yam_ssh_client_t *ssh) {
    memset(sftp, 0, sizeof(*sftp));
    sftp->ssh = ssh;
    sftp->next_id = 1u;
    if (yam_ssh_channel_open_subsystem(ssh, "sftp") != YAM_SSH_OK) {
        xfer_err(sftp->err, sizeof(sftp->err), "failed opening sftp subsystem");
        return -1;
    }
    uint8_t init[5];
    init[0] = FX_INIT;
    put_be32(init + 1u, 3u);
    if (fx_send(sftp, init, 5u) != 0) return -1;

    uint8_t *rep = NULL; size_t rlen = 0;
    if (fx_recv(sftp, &rep, &rlen) != 0 || rlen < 5u || rep[0] != FX_VERSION) {
        if (rep) free(rep);
        xfer_err(sftp->err, sizeof(sftp->err), "SFTP VERSION handshake failed");
        return -1;
    }
    sftp->server_ver = get_be32(rep + 1u);
    free(rep);
    return 0;
}

static int fx_close_handle(yam_sftp_t *s, const uint8_t *h, uint32_t hlen) {
    uint8_t *pkt = (uint8_t *)malloc(9u + hlen);
    if (!pkt) return -1;
    pkt[0] = FX_CLOSE;
    put_be32(pkt + 1u, s->next_id++);
    put_be32(pkt + 5u, hlen);
    memcpy(pkt + 9u, h, hlen);
    int rc = fx_send(s, pkt, 9u + hlen);
    free(pkt);
    if (rc != 0) return -1;
    uint8_t *rep = NULL; size_t rlen = 0;
    if (fx_recv(s, &rep, &rlen) != 0) return -1;
    free(rep);
    return 0;
}

int yam_sftp_ls(yam_sftp_t *s, const char *remote_dir, char **out_buf, size_t *out_len) {
    *out_buf = NULL; *out_len = 0;
    if (!remote_dir || !remote_dir[0]) remote_dir = ".";
    size_t dl = strlen(remote_dir);
    uint8_t *req = (uint8_t *)malloc(9u + dl);
    if (!req) return -1;
    req[0] = FX_OPENDIR;
    put_be32(req + 1u, s->next_id++);
    put_be32(req + 5u, (uint32_t)dl);
    memcpy(req + 9u, remote_dir, dl);
    int rc = fx_send(s, req, 9u + dl);
    free(req);
    if (rc != 0) return -1;

    uint8_t *rep = NULL; size_t rlen = 0;
    if (fx_recv(s, &rep, &rlen) != 0 || rlen < 9u || rep[0] != FX_HANDLE) {
        if (rep) free(rep);
        xfer_err(s->err, sizeof(s->err), "sftp opendir failed");
        return -1;
    }
    uint32_t hlen = get_be32(rep + 5u);
    if (9u + hlen > rlen) { free(rep); return -1; }
    uint8_t *handle = (uint8_t *)malloc(hlen);
    if (!handle) { free(rep); return -1; }
    memcpy(handle, rep + 9u, hlen);
    free(rep);

    yam_strbuf_t sb = {0};
    for (;;) {
        uint8_t *rd = (uint8_t *)malloc(9u + hlen);
        if (!rd) break;
        rd[0] = FX_READDIR;
        put_be32(rd + 1u, s->next_id++);
        put_be32(rd + 5u, hlen);
        memcpy(rd + 9u, handle, hlen);
        rc = fx_send(s, rd, 9u + hlen);
        free(rd);
        if (rc != 0) break;

        uint8_t *nr = NULL; size_t nrlen = 0;
        if (fx_recv(s, &nr, &nrlen) != 0) break;
        if (nr[0] == FX_STATUS) { free(nr); break; }
        if (nr[0] == FX_NAME && nrlen >= 9u) {
            uint32_t cnt = get_be32(nr + 5u);
            size_t off = 9u;
            for (uint32_t i = 0; i < cnt && off + 4u <= nrlen; i++) {
                uint32_t fl = get_be32(nr + off); off += 4u;
                if (off + fl > nrlen) break;
                (void)yam_sb_append(&sb, (const char *)(nr + off), fl);
                (void)yam_sb_append_str(&sb, "\n");
                off += fl;
                /* Skip longname + attrs */
                if (off + 4u > nrlen) break;
                uint32_t ll = get_be32(nr + off); off += 4u;
                if (off + ll > nrlen) break;
                off += ll;
                if (off + 4u > nrlen) break;
                uint32_t flags = get_be32(nr + off); off += 4u;
                if (flags & 0x01u) off += 8u; /* size */
                if (flags & 0x02u) off += 8u; /* uid/gid */
                if (flags & 0x04u) off += 4u; /* perms */
                if (flags & 0x08u) off += 8u; /* atime/mtime */
                if (flags & 0x80000000u) {
                    if (off + 4u > nrlen) break;
                    uint32_t ec = get_be32(nr + off); off += 4u;
                    for (uint32_t k = 0; k < ec && off + 8u <= nrlen; k++) {
                        uint32_t kl = get_be32(nr + off); off += 4u + kl;
                        uint32_t vl = get_be32(nr + off); off += 4u + vl;
                    }
                }
            }
        }
        free(nr);
    }
    (void)fx_close_handle(s, handle, hlen);
    free(handle);
    *out_buf = sb.data;
    *out_len = sb.len;
    return 0;
}

int yam_sftp_get(yam_sftp_t *s, const char *remote_path, const char *local_path) {
    size_t pl = strlen(remote_path);
    uint8_t *req = (uint8_t *)malloc(17u + pl);
    if (!req) return -1;
    req[0] = FX_OPEN;
    put_be32(req + 1u, s->next_id++);
    put_be32(req + 5u, (uint32_t)pl);
    memcpy(req + 9u, remote_path, pl);
    put_be32(req + 9u + pl, FXF_READ);
    put_be32(req + 13u + pl, 0u);
    int rc = fx_send(s, req, 17u + pl);
    free(req);
    if (rc != 0) return -1;

    uint8_t *rep = NULL; size_t rlen = 0;
    if (fx_recv(s, &rep, &rlen) != 0 || rlen < 9u || rep[0] != FX_HANDLE) {
        if (rep) free(rep);
        xfer_err(s->err, sizeof(s->err), "sftp open (read) failed");
        return -1;
    }
    uint32_t hlen = get_be32(rep + 5u);
    uint8_t *handle = (uint8_t *)malloc(hlen);
    if (!handle || 9u + hlen > rlen) { free(handle); free(rep); return -1; }
    memcpy(handle, rep + 9u, hlen);
    free(rep);

    uint8_t *data = NULL;
    size_t dlen = 0, dcap = 0;
    uint64_t off = 0;
    int err = 0;
    for (;;) {
        uint8_t *rd = (uint8_t *)malloc(21u + hlen);
        if (!rd) { err = 1; break; }
        rd[0] = FX_READ;
        put_be32(rd + 1u, s->next_id++);
        put_be32(rd + 5u, hlen);
        memcpy(rd + 9u, handle, hlen);
        put_be64(rd + 9u + hlen, off);
        put_be32(rd + 17u + hlen, 32768u);
        rc = fx_send(s, rd, 21u + hlen);
        free(rd);
        if (rc != 0) { err = 1; break; }

        uint8_t *dr = NULL; size_t drlen = 0;
        if (fx_recv(s, &dr, &drlen) != 0) { err = 1; break; }
        if (dr[0] == FX_STATUS) {
            uint32_t code = 0;
            (void)fx_status_code(dr, drlen, &code);
            free(dr);
            if (code != FX_EOF) err = 1;
            break;
        }
        if (dr[0] == FX_DATA && drlen >= 9u) {
            uint32_t chunk = get_be32(dr + 5u);
            if (9u + chunk > drlen) { free(dr); err = 1; break; }
            if (chunk == 0) { free(dr); break; }
            if (dlen + chunk > dcap) {
                size_t nc = dcap ? dcap * 2u : 32768u;
                while (nc < dlen + chunk) nc *= 2u;
                uint8_t *nd = (uint8_t *)realloc(data, nc);
                if (!nd) { free(dr); err = 1; break; }
                data = nd; dcap = nc;
            }
            memcpy(data + dlen, dr + 9u, chunk);
            dlen += chunk;
            off += chunk;
        }
        free(dr);
    }
    (void)fx_close_handle(s, handle, hlen);
    free(handle);
    if (!err) {
        err = yam_fs_write_file_atomic(local_path, data ? data : (const uint8_t *)"", dlen, 0644u) != 0;
    }
    free(data);
    return err ? -1 : 0;
}

int yam_sftp_put(yam_sftp_t *s, const char *local_path, const char *remote_path) {
    uint8_t *data = NULL; size_t dlen = 0;
    if (yam_fs_read_file(local_path, &data, &dlen) != 0) {
        xfer_err(s->err, sizeof(s->err), "cannot read local file for sftp put");
        return -1;
    }
    size_t pl = strlen(remote_path);
    uint8_t *req = (uint8_t *)malloc(17u + pl);
    if (!req) { free(data); return -1; }
    req[0] = FX_OPEN;
    put_be32(req + 1u, s->next_id++);
    put_be32(req + 5u, (uint32_t)pl);
    memcpy(req + 9u, remote_path, pl);
    put_be32(req + 9u + pl, FXF_WRITE | FXF_CREAT | FXF_TRUNC);
    put_be32(req + 13u + pl, 0u);
    int rc = fx_send(s, req, 17u + pl);
    free(req);
    if (rc != 0) { free(data); return -1; }

    uint8_t *rep = NULL; size_t rlen = 0;
    if (fx_recv(s, &rep, &rlen) != 0 || rlen < 9u || rep[0] != FX_HANDLE) {
        if (rep) free(rep);
        free(data);
        xfer_err(s->err, sizeof(s->err), "sftp open (write) failed");
        return -1;
    }
    uint32_t hlen = get_be32(rep + 5u);
    uint8_t *handle = (uint8_t *)malloc(hlen);
    if (!handle || 9u + hlen > rlen) { free(handle); free(rep); free(data); return -1; }
    memcpy(handle, rep + 9u, hlen);
    free(rep);

    size_t off = 0;
    int err = 0;
    while (off < dlen) {
        size_t chunk = dlen - off;
        if (chunk > 16384u) chunk = 16384u;
        uint8_t *wr = (uint8_t *)malloc(21u + hlen + chunk);
        if (!wr) { err = 1; break; }
        wr[0] = FX_WRITE;
        put_be32(wr + 1u, s->next_id++);
        put_be32(wr + 5u, hlen);
        memcpy(wr + 9u, handle, hlen);
        put_be64(wr + 9u + hlen, (uint64_t)off);
        put_be32(wr + 17u + hlen, (uint32_t)chunk);
        memcpy(wr + 21u + hlen, data + off, chunk);
        rc = fx_send(s, wr, 21u + hlen + chunk);
        free(wr);
        if (rc != 0) { err = 1; break; }

        uint8_t *sr = NULL; size_t srlen = 0;
        uint32_t code = 99u;
        if (fx_recv(s, &sr, &srlen) != 0 || fx_status_code(sr, srlen, &code) != 0 || code != FX_OK) {
            if (sr) free(sr);
            err = 1;
            break;
        }
        free(sr);
        off += chunk;
    }
    free(data);
    (void)fx_close_handle(s, handle, hlen);
    free(handle);
    return err ? -1 : 0;
}

static int fx_simple_path_op(yam_sftp_t *s, uint8_t op, const char *path, int with_attrs) {
    size_t pl = strlen(path);
    size_t sz = 9u + pl + (with_attrs ? 4u : 0u);
    uint8_t *req = (uint8_t *)malloc(sz);
    if (!req) return -1;
    req[0] = op;
    put_be32(req + 1u, s->next_id++);
    put_be32(req + 5u, (uint32_t)pl);
    memcpy(req + 9u, path, pl);
    if (with_attrs) put_be32(req + 9u + pl, 0u);
    int rc = fx_send(s, req, sz);
    free(req);
    if (rc != 0) return -1;
    uint8_t *rep = NULL; size_t rlen = 0;
    uint32_t code = 99u;
    if (fx_recv(s, &rep, &rlen) != 0 || fx_status_code(rep, rlen, &code) != 0 || code != FX_OK) {
        if (rep) free(rep);
        return -1;
    }
    free(rep);
    return 0;
}

int yam_sftp_mkdir(yam_sftp_t *s, const char *remote_path) { return fx_simple_path_op(s, FX_MKDIR, remote_path, 1); }
int yam_sftp_rm(yam_sftp_t *s, const char *remote_path)    { return fx_simple_path_op(s, FX_REMOVE, remote_path, 0); }

int yam_sftp_rename(yam_sftp_t *s, const char *old_path, const char *new_path) {
    size_t l1 = strlen(old_path), l2 = strlen(new_path);
    uint8_t *req = (uint8_t *)malloc(13u + l1 + l2);
    if (!req) return -1;
    req[0] = FX_RENAME;
    put_be32(req + 1u, s->next_id++);
    put_be32(req + 5u, (uint32_t)l1);
    memcpy(req + 9u, old_path, l1);
    put_be32(req + 9u + l1, (uint32_t)l2);
    memcpy(req + 13u + l1, new_path, l2);
    int rc = fx_send(s, req, 13u + l1 + l2);
    free(req);
    if (rc != 0) return -1;
    uint8_t *rep = NULL; size_t rlen = 0;
    uint32_t code = 99u;
    if (fx_recv(s, &rep, &rlen) != 0 || fx_status_code(rep, rlen, &code) != 0 || code != FX_OK) {
        if (rep) free(rep);
        return -1;
    }
    free(rep);
    return 0;
}

/* ============================================================================
 * OpenSSH SCP Wire Protocol (`scp -f` download / `scp -t` upload)
 * ============================================================================ */
static int scp_read_ack(yam_ssh_client_t *ssh, char *err, size_t err_cap) {
    uint8_t b = 0;
    if (ch_read_exact(ssh, &b, 1u) != 0) return -1;
    if (b == 0u) return 0;
    char line[256]; size_t p = 0;
    while (p + 1u < sizeof(line)) {
        uint8_t c = 0;
        if (ch_read_exact(ssh, &c, 1u) != 0 || c == '\n') break;
        line[p++] = (char)c;
    }
    line[p] = '\0';
    xfer_err(err, err_cap, p ? line : "remote scp error");
    return -1;
}

int yam_scp_put(yam_ssh_client_t *ssh, const char *local_path, const char *remote_path,
                char *err, size_t err_cap) {
    uint8_t *data = NULL; size_t dlen = 0;
    if (yam_fs_read_file(local_path, &data, &dlen) != 0) {
        xfer_err(err, err_cap, "cannot read local source file");
        return -1;
    }
    char cmd[640];
    size_t rl = strlen(remote_path);
    if (rl + 12u >= sizeof(cmd)) { free(data); return -1; }
    memcpy(cmd, "scp -t ", 7u);
    memcpy(cmd + 7u, remote_path, rl + 1u);
    if (yam_ssh_channel_open_exec(ssh, cmd) != YAM_SSH_OK || scp_read_ack(ssh, err, err_cap) != 0) {
        free(data);
        return -1;
    }

    const char *base = local_path;
    for (const char *p = local_path; *p; p++) if (*p == '/') base = p + 1;
    char hdr[320];
    char sbuf[24]; size_t v = dlen; char rev[24]; int ri = 0;
    if (v == 0) rev[ri++] = '0';
    while (v > 0) { rev[ri++] = (char)('0' + (v % 10u)); v /= 10u; }
    for (int i = 0; i < ri; i++) sbuf[i] = rev[ri - 1 - i];
    sbuf[ri] = '\0';
    size_t pos = 0;
    memcpy(hdr + pos, "C0644 ", 6u); pos += 6u;
    memcpy(hdr + pos, sbuf, (size_t)ri); pos += (size_t)ri;
    hdr[pos++] = ' ';
    size_t bl = strlen(base);
    memcpy(hdr + pos, base, bl); pos += bl;
    hdr[pos++] = '\n';

    int rc = -1;
    uint8_t zero = 0u;
    if (yam_ssh_channel_write(ssh, (const uint8_t *)hdr, pos) == YAM_SSH_OK &&
        scp_read_ack(ssh, err, err_cap) == 0 &&
        (dlen == 0 || yam_ssh_channel_write(ssh, data, dlen) == YAM_SSH_OK) &&
        yam_ssh_channel_write(ssh, &zero, 1u) == YAM_SSH_OK &&
        scp_read_ack(ssh, err, err_cap) == 0) {
        rc = 0;
    }
    free(data);
    (void)yam_ssh_channel_send_eof(ssh);
    return rc;
}

int yam_scp_get(yam_ssh_client_t *ssh, const char *remote_path, const char *local_path,
                char *err, size_t err_cap) {
    char cmd[640];
    size_t rl = strlen(remote_path);
    if (rl + 12u >= sizeof(cmd)) return -1;
    memcpy(cmd, "scp -f ", 7u);
    memcpy(cmd + 7u, remote_path, rl + 1u);
    if (yam_ssh_channel_open_exec(ssh, cmd) != YAM_SSH_OK) {
        xfer_err(err, err_cap, "failed executing remote scp -f");
        return -1;
    }
    uint8_t zero = 0u;
    if (yam_ssh_channel_write(ssh, &zero, 1u) != YAM_SSH_OK) return -1;

    char line[512]; size_t p = 0;
    while (p + 1u < sizeof(line)) {
        uint8_t c = 0;
        if (ch_read_exact(ssh, &c, 1u) != 0 || c == '\n') break;
        line[p++] = (char)c;
    }
    line[p] = '\0';
    if (line[0] != 'C') {
        xfer_err(err, err_cap, line[0] ? (line + 1) : "unexpected scp header");
        return -1;
    }
    /* Parse "C<mode> <size> <name>" */
    char *q = line + 1;
    while (*q && *q != ' ') q++;
    while (*q == ' ') q++;
    size_t fsz = 0;
    while (*q >= '0' && *q <= '9') { fsz = fsz * 10u + (size_t)(*q - '0'); q++; }

    if (yam_ssh_channel_write(ssh, &zero, 1u) != YAM_SSH_OK) return -1;
    uint8_t *buf = (uint8_t *)malloc(fsz ? fsz : 1u);
    if (!buf) return -1;
    int rc = (fsz == 0 || ch_read_exact(ssh, buf, fsz) == 0) ? 0 : -1;
    if (rc == 0) rc = scp_read_ack(ssh, err, err_cap);
    if (rc == 0) (void)yam_ssh_channel_write(ssh, &zero, 1u);
    if (rc == 0) rc = yam_fs_write_file_atomic(local_path, buf, fsz, 0644u) == 0 ? 0 : -1;
    free(buf);
    (void)yam_ssh_channel_send_eof(ssh);
    return rc;
}
