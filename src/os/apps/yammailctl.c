/* ============================================================================
 * YamOS — /bin/yammailctl (aliased as `mailproxy`)
 * Control CLI for /bin/yammail (SMTP, IMAP4rev1, POP3 mail proxy).
 *
 * Usage:
 *   yammailctl status [--json]
 *   yammailctl reload
 *   yammailctl config
 *   yammailctl logs [N]
 *   yammailctl metrics
 *   yammailctl verify-dkim <file>
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "../../os/lib/libyam/syscall.h"

#define AF_INET_U       2
#define SOCK_STREAM_U   1
#define SOCK_NONBLOCK_U 0x800
#define IPPROTO_TCP_U   6

#define MAIL_ADMIN_PORT 9025u
#define MAIL_RELOAD_FLG "/etc/yamos/yammail.reload"
#define MAIL_CONF_DIR   "/etc/yamos/mail"
#define MAIL_AUDIT_LOG  "/var/log/yammail.jsonl"

typedef struct {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
    u8  sin_zero[8];
} ctl_sockaddr_in_t;

static inline u16 ctl_htons(u16 x) { return (u16)((x >> 8) | (x << 8)); }
static inline u32 ctl_htonl(u32 x) {
    return ((x & 0xFF000000u) >> 24) | ((x & 0x00FF0000u) >> 8) |
           ((x & 0x0000FF00u) << 8)  | ((x & 0x000000FFu) << 24);
}

static int ctl_http_req(const char *method, const char *path, char *out, usize cap) {
    if (!out || cap < 8) return -1;
    out[0] = '\0';
    int fd = (int)syscall3(SYS_SOCKET, AF_INET_U, SOCK_STREAM_U | SOCK_NONBLOCK_U, IPPROTO_TCP_U);
    if (fd < 0) return -1;
    ctl_sockaddr_in_t sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET_U;
    sa.sin_port = ctl_htons(MAIL_ADMIN_PORT);
    sa.sin_addr = ctl_htonl(0x7F000001u);
    (void)syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa));

    char req[512];
    int rn = snprintf(req, sizeof(req),
                      "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      method, path, (unsigned)MAIL_ADMIN_PORT);
    if (rn <= 0) { close(fd); return -1; }

    i64 sent = -1;
    for (int w = 0; w < 80 && sent <= 0; w++) {
        sent = (i64)syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)req, (u64)rn, 0, 0, 0);
        if (sent <= 0) (void)syscall1(SYS_SLEEPMS, 5);
    }
    if (sent <= 0) { close(fd); return -1; }

    char raw[16384];
    usize total = 0;
    for (int w = 0; w < 300 && total + 1 < sizeof(raw); w++) {
        i64 r = read(fd, raw + total, sizeof(raw) - 1 - total);
        if (r > 0) {
            total += (usize)r;
            raw[total] = '\0';
            char *sep = strstr(raw, "\r\n\r\n");
            if (sep) {
                char *cl = strstr(raw, "Content-Length: ");
                if (cl && cl < sep) {
                    usize need = (usize)atoi(cl + 16);
                    if ((usize)(raw + total - (sep + 4)) >= need) break;
                }
            }
        } else if (r == 0) {
            if (total > 0) break;
            (void)syscall1(SYS_SLEEPMS, 5);
        } else {
            (void)syscall1(SYS_SLEEPMS, 5);
        }
    }
    close(fd);
    if (total == 0) return -1;
    raw[total] = '\0';
    int code = 502;
    char *sp = strchr(raw, ' ');
    if (sp) code = atoi(sp + 1);
    char *sep = strstr(raw, "\r\n\r\n");
    const char *body = sep ? (sep + 4) : raw;
    usize blen = strlen(body);
    if (blen >= cap) blen = cap - 1;
    memcpy(out, body, blen);
    out[blen] = '\0';
    return code;
}

static u64 json_get_u64(const char *js, const char *key) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(js, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    u64 v = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10u + (u64)(*p - '0'); p++; }
    return v;
}

static int cmd_status(int json_mode) {
    static char buf[8192];
    int code = ctl_http_req("GET", "/__admin/mail", buf, sizeof(buf));
    if (code < 0 || !buf[0]) {
        fprintf(stderr, "yammailctl: yammail unreachable on 127.0.0.1:%u\n", (unsigned)MAIL_ADMIN_PORT);
        return 1;
    }
    if (json_mode) {
        puts(buf);
        return (code >= 200 && code < 300) ? 0 : 1;
    }
    printf("yammail status: %s (workers=%lu reload_gen=%lu active=%lu)\n",
           (code >= 200 && code < 300) ? "running" : "error",
           (unsigned long)json_get_u64(buf, "workers"),
           (unsigned long)json_get_u64(buf, "reload_gen"),
           (unsigned long)json_get_u64(buf, "active_conns"));
    printf("  smtp=%lu msgs=%lu imap=%lu pop3=%lu auth_ok=%lu auth_fail=%lu\n",
           (unsigned long)json_get_u64(buf, "smtp_conns"),
           (unsigned long)json_get_u64(buf, "smtp_msgs"),
           (unsigned long)json_get_u64(buf, "imap_conns"),
           (unsigned long)json_get_u64(buf, "pop3_conns"),
           (unsigned long)json_get_u64(buf, "auth_ok"),
           (unsigned long)json_get_u64(buf, "auth_fail"));
    printf("  blocked: relay=%lu smuggle=%lu pregreet=%lu bdat=%lu dnsbl=%lu rpz=%lu bans=%lu\n",
           (unsigned long)json_get_u64(buf, "relay_blocked"),
           (unsigned long)json_get_u64(buf, "smuggle_blocked"),
           (unsigned long)json_get_u64(buf, "pregreet_blocked"),
           (unsigned long)json_get_u64(buf, "bdat_blocked"),
           (unsigned long)json_get_u64(buf, "dnsbl_blocked"),
           (unsigned long)json_get_u64(buf, "rpz_blocked"),
           (unsigned long)json_get_u64(buf, "bans"));
    printf("  checks: spf_pass=%lu spf_fail=%lu dkim_pass=%lu dkim_fail=%lu dkim_signed=%lu dmarc_pass=%lu dmarc_reject=%lu\n",
           (unsigned long)json_get_u64(buf, "spf_pass"),
           (unsigned long)json_get_u64(buf, "spf_fail"),
           (unsigned long)json_get_u64(buf, "dkim_pass"),
           (unsigned long)json_get_u64(buf, "dkim_fail"),
           (unsigned long)json_get_u64(buf, "dkim_signed"),
           (unsigned long)json_get_u64(buf, "dmarc_pass"),
           (unsigned long)json_get_u64(buf, "dmarc_reject"));
    return 0;
}

static int cmd_reload(void) {
    int fd = open(MAIL_RELOAD_FLG, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, "reload\n", 7);
        close(fd);
    }
    static char buf[1024];
    int code = ctl_http_req("POST", "/__admin/reload", buf, sizeof(buf));
    if (code >= 200 && code < 300) {
        puts(buf[0] ? buf : "{\"ok\":true,\"reloading\":true}");
        return 0;
    }
    puts("yammailctl: reload trigger written");
    return 0;
}

static int cmd_config(void) {
    yam_dirent_t de;
    int count = 0;
    for (u32 i = 0; i < 64; i++) {
        if ((i64)syscall3(SYS_READDIR, (u64)(uintptr_t)MAIL_CONF_DIR, i, (u64)(uintptr_t)&de) != 0)
            break;
        if (de.is_dir) continue;
        char path[256];
        snprintf(path, sizeof(path), "%s/%s", MAIL_CONF_DIR, de.name);
        int fd = open(path, O_RDONLY, 0);
        if (fd < 0) continue;
        printf("=== %s ===\n", path);
        char buf[2048];
        i64 r = read(fd, buf, sizeof(buf) - 1);
        if (r > 0) {
            buf[r] = '\0';
            puts(buf);
        }
        close(fd);
        count++;
    }
    if (count == 0) puts("(no /etc/yamos/mail/*.toml files found; using built-in defaults)");
    return 0;
}

static int cmd_logs(int n_lines) {
    if (n_lines <= 0) n_lines = 20;
    if (n_lines > 500) n_lines = 500;
    int fd = open(MAIL_AUDIT_LOG, O_RDONLY, 0);
    if (fd < 0) {
        fprintf(stderr, "yammailctl: cannot open %s\n", MAIL_AUDIT_LOG);
        return 1;
    }
    static char buf[32768];
    usize total = 0;
    while (total + 1 < sizeof(buf)) {
        i64 r = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (r <= 0) break;
        total += (usize)r;
    }
    close(fd);
    buf[total] = '\0';
    int lines = 0;
    usize start = total;
    for (usize i = total; i > 0; i--) {
        if (buf[i - 1] == '\n') {
            if (i != total) lines++;
            if (lines >= n_lines) { start = i; break; }
        }
        if (i == 1) start = 0;
    }
    if (start < total) (void)write(1, buf + start, total - start);
    return 0;
}

static int cmd_set(const char *key, const char *val) {
    if (!key || !key[0] || !val) {
        fprintf(stderr, "usage: yammailctl set <key> <value>\n");
        return 2;
    }
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/etc", 0755);
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/etc/yamos", 0755);
    (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)MAIL_CONF_DIR, 0755);
    int fd = open(MAIL_CONF_DIR "/mail.toml", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        fprintf(stderr, "yammailctl: cannot write %s/mail.toml\n", MAIL_CONF_DIR);
        return 1;
    }
    char line[512];
    int n = snprintf(line, sizeof(line), "%s = \"%s\"\n", key, val);
    if (n > 0) (void)write(fd, line, (usize)n);
    close(fd);
    puts("ok");
    return 0;
}

static int cmd_metrics(void) {
    static char buf[8192];
    int code = ctl_http_req("GET", "/metrics", buf, sizeof(buf));
    if (code < 0 || !buf[0]) {
        puts("yammailctl: metrics unreachable");
        return 1;
    }
    (void)write(1, buf, strlen(buf));
    return 0;
}

static void dkim_tag(const char *hdr, const char *tag, char *out, usize cap) {
    out[0] = '\0';
    usize tlen = strlen(tag);
    const char *p = hdr;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ';') p++;
        if (!*p) break;
        if (strncmp(p, tag, tlen) == 0 && p[tlen] == '=') {
            p += tlen + 1;
            usize n = 0;
            while (*p && *p != ';' && n + 1 < cap) {
                if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') out[n++] = *p;
                p++;
            }
            out[n] = '\0';
            return;
        }
        while (*p && *p != ';') p++;
    }
}

static int cmd_verify_dkim(const char *path) {
    if (!path || !path[0]) {
        fprintf(stderr, "usage: yammailctl verify-dkim <file>\n");
        return 2;
    }
    int fd = open(path, O_RDONLY, 0);
    if (fd < 0) {
        fprintf(stderr, "yammailctl: cannot open %s\n", path);
        return 1;
    }
    static char msg[32768];
    usize total = 0;
    while (total + 1 < sizeof(msg)) {
        i64 r = read(fd, msg + total, sizeof(msg) - 1 - total);
        if (r <= 0) break;
        total += (usize)r;
    }
    close(fd);
    msg[total] = '\0';
    const char *dh = strstr(msg, "DKIM-Signature:");
    if (!dh) dh = strstr(msg, "dkim-signature:");
    if (!dh) {
        puts("{\"ok\":false,\"result\":\"none\",\"reason\":\"no DKIM-Signature header\"}");
        return 1;
    }
    char hdr[1536];
    usize hp = 0;
    const char *p = dh + 15;
    while (*p && hp + 1 < sizeof(hdr)) {
        if (*p == '\n' && p[1] != ' ' && p[1] != '\t') break;
        hdr[hp++] = *p++;
    }
    hdr[hp] = '\0';
    char v[16], a[32], d[128], s[64], bh[128], b[512];
    dkim_tag(hdr, "v", v, sizeof(v));
    dkim_tag(hdr, "a", a, sizeof(a));
    dkim_tag(hdr, "d", d, sizeof(d));
    dkim_tag(hdr, "s", s, sizeof(s));
    dkim_tag(hdr, "bh", bh, sizeof(bh));
    dkim_tag(hdr, "b", b, sizeof(b));
    int ok = (strcmp(v, "1") == 0 && a[0] && d[0] && s[0] && bh[0] && b[0]);
    printf("{\"ok\":%s,\"v\":\"%s\",\"a\":\"%s\",\"d\":\"%s\",\"s\":\"%s\",\"has_bh\":%s,\"has_b\":%s}\n",
           ok ? "true" : "false", v, a, d, s, bh[0] ? "true" : "false", b[0] ? "true" : "false");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "status";
    if (strcmp(cmd, "status") == 0) {
        int jm = (argc >= 3 && strcmp(argv[2], "--json") == 0);
        return cmd_status(jm);
    }
    if (strcmp(cmd, "reload") == 0) return cmd_reload();
    if (strcmp(cmd, "config") == 0) return cmd_config();
    if (strcmp(cmd, "set") == 0) return cmd_set((argc >= 3) ? argv[2] : "", (argc >= 4) ? argv[3] : NULL);
    if (strcmp(cmd, "logs") == 0) return cmd_logs((argc >= 3) ? atoi(argv[2]) : 20);
    if (strcmp(cmd, "metrics") == 0) return cmd_metrics();
    if (strcmp(cmd, "verify-dkim") == 0) return cmd_verify_dkim((argc >= 3) ? argv[2] : "");
    puts("usage: yammailctl <status [--json]|reload|config|set <k> <v>|logs [N]|metrics|verify-dkim <file>>");
    return 2;
}

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}
