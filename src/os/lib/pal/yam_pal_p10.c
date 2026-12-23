/* ============================================================================
 * YamOS Phase 10 PAL Bridges for Spid3r AOT
 *   - YamPods Namespaces (PID/MNT/NET/IPC/UTS/USER), chroot & ns_enter
 *   - Socket-activated daemon spawn & service/pod supervisor helpers
 *   - Pipeline shell executor (`cmd1 | cmd2 > out`)
 *   - Ed25519 signature verification (RFC 8032 via src/crypto/ed25519.c)
 *   - Atomic YamFS A/B boot state (`SYS_BOOT_CTL`) & YamFS snapshot/clone CTL
 *   - Directory listing (`SYS_READDIR`), file copy/unlink & live telemetry JSON
 * ============================================================================ */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "../libyam/syscall.h"
#include "../../../crypto/ed25519.h"

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
char *strncpy(char *dst, const char *src, size_t n);
int close(int fd);

static char *p10_buf_ensure(size_t need) {
    static char *g_buf = NULL;
    static size_t g_cap = 0;
    if (need + 1u > g_cap) {
        size_t nc = (need + 4096u) & ~4095u;
        char *nb = (char *)malloc(nc);
        if (!nb) return NULL;
        if (g_buf) free(g_buf);
        g_buf = nb;
        g_cap = nc;
    }
    return g_buf;
}

static size_t p10_u64_dec(u64 v, char *out) {
    if (v == 0) { out[0] = '0'; return 1; }
    char rev[24];
    int n = 0;
    while (v > 0 && n < 24) { rev[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    for (int i = 0; i < n; i++) out[i] = rev[n - 1 - i];
    return (size_t)n;
}

static size_t p10_append(char *dst, size_t pos, size_t cap, const char *src) {
    if (!src) return pos;
    while (*src && pos + 1 < cap) dst[pos++] = *src++;
    dst[pos] = '\0';
    return pos;
}

static size_t p10_append_u64(char *dst, size_t pos, size_t cap, u64 v) {
    char tmp[32];
    size_t n = p10_u64_dec(v, tmp);
    for (size_t i = 0; i < n && pos + 1 < cap; i++) dst[pos++] = tmp[i];
    dst[pos] = '\0';
    return pos;
}

static uint32_t p10_parse_ipv4_host(const char *s, uint8_t *prefix_out) {
    if (prefix_out) *prefix_out = 24;
    if (!s || !s[0]) return 0;
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0;
    uint32_t cur = 0;
    bool has = false;
    const char *p = s;
    for (; *p && *p != '/'; p++) {
        if (*p >= '0' && *p <= '9') {
            cur = cur * 10u + (uint32_t)(*p - '0');
            if (cur > 255u) return 0;
            has = true;
        } else if (*p == '.') {
            if (!has || idx >= 3) return 0;
            parts[idx++] = cur;
            cur = 0;
            has = false;
        } else {
            return 0;
        }
    }
    if (!has || idx != 3) return 0;
    parts[3] = cur;
    if (*p == '/' && prefix_out) {
        p++;
        uint32_t pfx = 0;
        while (*p >= '0' && *p <= '9') {
            pfx = pfx * 10u + (uint32_t)(*p - '0');
            p++;
        }
        if (pfx >= 8u && pfx <= 32u) *prefix_out = (uint8_t)pfx;
    }
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
}

static int p10_split_argv(char *buf, size_t max_buf, const char *cmd, char **argv, int max_args, char *prog_buf) {
    size_t i = 0;
    while (cmd[i] && i + 1 < max_buf) {
        buf[i] = cmd[i];
        i++;
    }
    buf[i] = '\0';
    int argc = 0;
    size_t pos = 0;
    while (pos < i && argc < max_args - 1) {
        while (pos < i && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\n' || buf[pos] == '\r')) {
            buf[pos++] = '\0';
        }
        if (pos >= i) break;
        if (buf[pos] == '"' || buf[pos] == '\'') {
            char q = buf[pos++];
            argv[argc++] = &buf[pos];
            while (pos < i && buf[pos] != q) pos++;
            if (pos < i) buf[pos++] = '\0';
        } else {
            argv[argc++] = &buf[pos];
            while (pos < i && buf[pos] != ' ' && buf[pos] != '\t' && buf[pos] != '\n' && buf[pos] != '\r') {
                pos++;
            }
        }
    }
    if (argc == 0) return 0;
    argv[argc] = NULL;

    bool has_slash = false;
    for (int k = 0; argv[0][k]; k++) {
        if (argv[0][k] == '/') { has_slash = true; break; }
    }
    if (!has_slash && prog_buf) {
        size_t plen = 0;
        const char *pfx = "/bin/";
        for (; pfx[plen]; plen++) prog_buf[plen] = pfx[plen];
        for (size_t k = 0; argv[0][k] && plen + 1 < 256u; k++) prog_buf[plen++] = argv[0][k];
        prog_buf[plen] = '\0';
        argv[0] = prog_buf;
    }
    return argc;
}

static char g_p10_last_output[16384];
static char g_p10_last_boot_json[1024];

const char *yam_pal_p10_last_output(void) {
    return g_p10_last_output;
}

/* ---- Namespaces, UTS & Root Isolation ---- */

int64_t yam_pal_p10_ns_unshare(int64_t flags, const char *root_dir, const char *hostname,
                                 const char *ifname, const char *ip_cidr) {
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.flags = (u32)flags;
    if (root_dir && root_dir[0]) strncpy(arg.root_dir, root_dir, sizeof(arg.root_dir) - 1);
    if (hostname && hostname[0]) strncpy(arg.hostname, hostname, sizeof(arg.hostname) - 1);
    if (ifname && ifname[0])     strncpy(arg.net_if_name, ifname, sizeof(arg.net_if_name) - 1);
    if (ip_cidr && ip_cidr[0]) {
        uint8_t pfx = 24;
        arg.ipv4 = p10_parse_ipv4_host(ip_cidr, &pfx);
        arg.prefix = pfx;
        if (arg.ipv4) arg.gateway = (arg.ipv4 & 0xFFFFFF00u) | 1u;
    }
    return (int64_t)syscall2(SYS_NS_CTL, YAM_NS_OP_UNSHARE, (u64)(uintptr_t)&arg);
}

int64_t yam_pal_p10_ns_enter(int64_t ns_id) {
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.ns_id = (u32)ns_id;
    return (int64_t)syscall2(SYS_NS_CTL, YAM_NS_OP_ENTER, (u64)(uintptr_t)&arg);
}

int64_t yam_pal_p10_ns_chroot(const char *root_dir) {
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (root_dir && root_dir[0]) strncpy(arg.root_dir, root_dir, sizeof(arg.root_dir) - 1);
    return (int64_t)syscall2(SYS_NS_CTL, YAM_NS_OP_CHROOT, (u64)(uintptr_t)&arg);
}

int64_t yam_pal_p10_ns_sethostname(const char *hostname) {
    if (!hostname || !hostname[0]) return -1;
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    strncpy(arg.hostname, hostname, sizeof(arg.hostname) - 1);
    return (int64_t)syscall2(SYS_NS_CTL, YAM_NS_OP_SETHOSTNAME, (u64)(uintptr_t)&arg);
}

const char *yam_pal_p10_ns_info(void) {
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if ((int64_t)syscall2(SYS_NS_CTL, YAM_NS_OP_INFO, (u64)(uintptr_t)&arg) != 0) {
        return "ERR";
    }
    char *out = p10_buf_ensure(512);
    if (!out) return "ERR";
    out[0] = '\0';
    size_t p = 0;
    p = p10_append(out, p, 512, "pid_ns=");  p = p10_append_u64(out, p, 512, arg.pid_ns_id);
    p = p10_append(out, p, 512, "|vpid=");   p = p10_append_u64(out, p, 512, arg.vpid);
    p = p10_append(out, p, 512, "|real_pid="); p = p10_append_u64(out, p, 512, arg.real_pid);
    p = p10_append(out, p, 512, "|net_ns="); p = p10_append_u64(out, p, 512, arg.net_ns_id);
    p = p10_append(out, p, 512, "|ipc_ns="); p = p10_append_u64(out, p, 512, arg.ipc_ns_id);
    p = p10_append(out, p, 512, "|uts_ns="); p = p10_append_u64(out, p, 512, arg.uts_ns_id);
    p = p10_append(out, p, 512, "|root=");   p = p10_append(out, p, 512, arg.root_dir);
    p = p10_append(out, p, 512, "|host=");   p = p10_append(out, p, 512, arg.hostname);
    return out;
}

const char *yam_pal_p10_uname_str(void) {
    yam_utsname_t u;
    memset(&u, 0, sizeof(u));
    if ((int64_t)syscall1(SYS_UNAME, (u64)(uintptr_t)&u) != 0) return "YamOS unknown";
    char *out = p10_buf_ensure(320);
    if (!out) return "YamOS";
    out[0] = '\0';
    size_t p = 0;
    p = p10_append(out, p, 320, u.sysname);
    p = p10_append(out, p, 320, " ");
    p = p10_append(out, p, 320, u.nodename);
    p = p10_append(out, p, 320, " ");
    p = p10_append(out, p, 320, u.release);
    p = p10_append(out, p, 320, " ");
    p = p10_append(out, p, 320, u.machine);
    return out;
}

/* ---- Daemon & Pod Process Spawners ---- */

static void p10_redirect_log_fd(const char *log_path) {
    if (!log_path || !log_path[0]) return;
    int lfd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)log_path, 0x0401 | 0x0040 /* WRONLY|APPEND|CREAT */);
    if (lfd >= 0) {
        syscall2(SYS_DUP2, (u64)lfd, 1);
        syscall2(SYS_DUP2, (u64)lfd, 2);
        if (lfd > 2) syscall1(SYS_CLOSE, (u64)lfd);
    }
}

int64_t yam_pal_p10_spawn_service(const char *cmd, int64_t cg_id, int64_t listen_fd, const char *log_path) {
    if (!cmd || !cmd[0]) return -1;
    int64_t pid = (int64_t)syscall0(SYS_FORK);
    if (pid < 0) return -1;
    if (pid == 0) {
        if (cg_id > 0) {
            int64_t me = (int64_t)syscall0(SYS_GETPID);
            syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg_id, (u64)me);
        }
        if (listen_fd >= 0) {
            if (listen_fd != 3) syscall2(SYS_DUP2, (u64)listen_fd, 3);
        }
        p10_redirect_log_fd(log_path);
        char buf[1024], prog[256];
        char *argv[24];
        if (p10_split_argv(buf, sizeof(buf), cmd, argv, 24, prog) <= 0) syscall1(SYS_EXIT, 127);
        const char *envp_sock[3] = { "PATH=/sbin:/bin:/usr/local/bin", "LISTEN_FDS=1", NULL };
        const char *envp_plain[2] = { "PATH=/sbin:/bin:/usr/local/bin", NULL };
        syscall3(SYS_EXECVE, (u64)(uintptr_t)argv[0], (u64)(uintptr_t)argv,
                 (u64)(uintptr_t)(listen_fd >= 0 ? envp_sock : envp_plain));
        syscall1(SYS_EXIT, 127);
    }
    return pid;
}

int64_t yam_pal_p10_waitpid_status(int64_t pid) {
    int st = 0;
    int64_t r = (int64_t)syscall3(SYS_WAITPID, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 1 /* WNOHANG */);
    if (r <= 0) return r;
    return (int64_t)(0x10000 | (st & 0xFFFF));
}

int64_t yam_pal_p10_spawn_pod(const char *cmd, int64_t ns_flags, const char *root_dir,
                                const char *hostname, const char *ifname, const char *ip_cidr,
                                int64_t cg_id, int64_t drop_caps_mask, const char *log_path) {
    g_p10_last_output[0] = '\0';
    if (!cmd || !cmd[0]) return -1;
    int pfd[2] = { -1, -1 };
    if ((int64_t)syscall1(SYS_PIPE, (u64)(uintptr_t)pfd) != 0) return -1;

    int64_t pid = (int64_t)syscall0(SYS_FORK);
    if (pid < 0) {
        syscall1(SYS_CLOSE, (u64)pfd[0]);
        syscall1(SYS_CLOSE, (u64)pfd[1]);
        return -1;
    }
    if (pid == 0) {
        syscall1(SYS_CLOSE, (u64)pfd[0]);
        if (cg_id > 0) {
            int64_t me = (int64_t)syscall0(SYS_GETPID);
            syscall3(SYS_CGROUP_CTL, YAM_CG_ATTACH, (u64)cg_id, (u64)me);
        }
        /* Open host pod log BEFORE chrooting root_dir! */
        p10_redirect_log_fd(log_path);

        int64_t ns_id = yam_pal_p10_ns_unshare(ns_flags, root_dir, hostname, ifname, ip_cidr);
        if (drop_caps_mask != 0) {
            for (u32 slot = 0; slot < 16u; slot++) {
                if ((drop_caps_mask & (1LL << slot)) != 0) {
                    syscall4(SYS_CAP_CTL, YAM_CAP_OP_DROP, slot, 0xFF, 0);
                }
            }
        }
        yam_ns_arg_t info;
        memset(&info, 0, sizeof(info));
        syscall2(SYS_NS_CTL, YAM_NS_OP_INFO, (u64)(uintptr_t)&info);

        char msg[128];
        msg[0] = '\0';
        size_t p = 0;
        p = p10_append_u64(msg, p, sizeof(msg), (u64)(ns_id > 0 ? ns_id : 0));
        p = p10_append(msg, p, sizeof(msg), "|");
        p = p10_append_u64(msg, p, sizeof(msg), info.vpid);
        p = p10_append(msg, p, sizeof(msg), "|");
        p = p10_append_u64(msg, p, sizeof(msg), info.real_pid);
        syscall3(SYS_WRITE_FD, (u64)pfd[1], (u64)(uintptr_t)msg, p);
        syscall1(SYS_CLOSE, (u64)pfd[1]);

        char buf[1024], prog[256];
        char *argv[24];
        if (p10_split_argv(buf, sizeof(buf), cmd, argv, 24, prog) <= 0) syscall1(SYS_EXIT, 127);
        const char *envp[3] = { "PATH=/bin:/usr/bin:/usr/local/bin", "YAMPOD=1", NULL };
        syscall3(SYS_EXECVE, (u64)(uintptr_t)argv[0], (u64)(uintptr_t)argv, (u64)(uintptr_t)envp);
        syscall1(SYS_EXIT, 127);
    }

    syscall1(SYS_CLOSE, (u64)pfd[1]);
    size_t got = 0;
    while (got + 1 < sizeof(g_p10_last_output)) {
        int64_t r = (int64_t)syscall3(SYS_READ, (u64)pfd[0], (u64)(uintptr_t)(g_p10_last_output + got),
                                      sizeof(g_p10_last_output) - 1u - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    g_p10_last_output[got] = '\0';
    syscall1(SYS_CLOSE, (u64)pfd[0]);
    return pid;
}

int64_t yam_pal_p10_exec_in_pod(int64_t ns_id, const char *cmd) {
    g_p10_last_output[0] = '\0';
    if (!cmd || !cmd[0]) return -1;
    int pfd[2] = { -1, -1 };
    if ((int64_t)syscall1(SYS_PIPE, (u64)(uintptr_t)pfd) != 0) return -1;
    int64_t pid = (int64_t)syscall0(SYS_FORK);
    if (pid < 0) {
        syscall1(SYS_CLOSE, (u64)pfd[0]);
        syscall1(SYS_CLOSE, (u64)pfd[1]);
        return -1;
    }
    if (pid == 0) {
        syscall1(SYS_CLOSE, (u64)pfd[0]);
        syscall2(SYS_DUP2, (u64)pfd[1], 1);
        syscall2(SYS_DUP2, (u64)pfd[1], 2);
        if (pfd[1] > 2) syscall1(SYS_CLOSE, (u64)pfd[1]);
        if (ns_id > 0 && yam_pal_p10_ns_enter(ns_id) < 0) syscall1(SYS_EXIT, 126);
        char buf[1024], prog[256];
        char *argv[24];
        if (p10_split_argv(buf, sizeof(buf), cmd, argv, 24, prog) <= 0) syscall1(SYS_EXIT, 127);
        const char *envp[2] = { "PATH=/bin:/usr/bin:/usr/local/bin", NULL };
        syscall3(SYS_EXECVE, (u64)(uintptr_t)argv[0], (u64)(uintptr_t)argv, (u64)(uintptr_t)envp);
        syscall1(SYS_EXIT, 127);
    }
    syscall1(SYS_CLOSE, (u64)pfd[1]);
    size_t got = 0;
    while (got + 1 < sizeof(g_p10_last_output)) {
        int64_t r = (int64_t)syscall3(SYS_READ, (u64)pfd[0], (u64)(uintptr_t)(g_p10_last_output + got),
                                      sizeof(g_p10_last_output) - 1u - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    g_p10_last_output[got] = '\0';
    syscall1(SYS_CLOSE, (u64)pfd[0]);
    int st = 0;
    syscall3(SYS_WAITPID, (u64)pid, (u64)(uintptr_t)&st, 0);
    return (int64_t)((st >> 8) & 0xFF);
}

/* Multi-stage POSIX pipeline (`cmd1 | cmd2 | cmd3`, optional stdout redirect) */
int64_t yam_pal_p10_spawn_pipeline(const char *cmdline, const char *redir_out, int64_t append) {
    g_p10_last_output[0] = '\0';
    if (!cmdline || !cmdline[0]) return -1;

    static char copy[2048];
    strncpy(copy, cmdline, sizeof(copy) - 1);
    copy[sizeof(copy) - 1] = '\0';

    char *stages[8];
    int nstages = 0;
    char *p = copy;
    stages[nstages++] = p;
    while (*p && nstages < 8) {
        if (*p == '|') {
            *p = '\0';
            stages[nstages++] = p + 1;
        }
        p++;
    }

    int prev_read = -1;
    int cap_pipe[2] = { -1, -1 };
    if (!redir_out || !redir_out[0]) {
        if ((int64_t)syscall1(SYS_PIPE, (u64)(uintptr_t)cap_pipe) != 0) return -1;
    }

    int64_t pids[8];
    for (int i = 0; i < nstages; i++) pids[i] = -1;

    for (int s = 0; s < nstages; s++) {
        int next_pipe[2] = { -1, -1 };
        bool is_last = (s == nstages - 1);
        if (!is_last) {
            if ((int64_t)syscall1(SYS_PIPE, (u64)(uintptr_t)next_pipe) != 0) {
                if (prev_read >= 0) close(prev_read);
                if (cap_pipe[0] >= 0) { close(cap_pipe[0]); close(cap_pipe[1]); }
                return -1;
            }
        }

        int64_t pid = (int64_t)syscall0(SYS_FORK);
        if (pid == 0) {
            if (prev_read >= 0) {
                syscall2(SYS_DUP2, (u64)prev_read, 0);
                close(prev_read);
            }
            if (!is_last) {
                close(next_pipe[0]);
                syscall2(SYS_DUP2, (u64)next_pipe[1], 1);
                close(next_pipe[1]);
            } else if (redir_out && redir_out[0]) {
                u64 flg = 0x0001 | 0x0040 | (append ? 0x0400 : 0x0200);
                int rfd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)redir_out, flg);
                if (rfd >= 0) {
                    syscall2(SYS_DUP2, (u64)rfd, 1);
                    if (rfd > 2) close(rfd);
                } else {
                    syscall1(SYS_EXIT, 1);
                }
            } else if (cap_pipe[1] >= 0) {
                close(cap_pipe[0]);
                syscall2(SYS_DUP2, (u64)cap_pipe[1], 1);
                syscall2(SYS_DUP2, (u64)cap_pipe[1], 2);
                close(cap_pipe[1]);
            }

            char sbuf[1024], prog[256];
            char *argv[24];
            if (p10_split_argv(sbuf, sizeof(sbuf), stages[s], argv, 24, prog) <= 0) syscall1(SYS_EXIT, 127);
            const char *envp[2] = { "PATH=/sbin:/bin:/usr/local/bin", NULL };
            syscall3(SYS_EXECVE, (u64)(uintptr_t)argv[0], (u64)(uintptr_t)argv, (u64)(uintptr_t)envp);
            syscall1(SYS_EXIT, 127);
        }

        pids[s] = pid;
        if (prev_read >= 0) close(prev_read);
        if (!is_last) {
            close(next_pipe[1]);
            prev_read = next_pipe[0];
        } else {
            prev_read = -1;
        }
    }

    if (cap_pipe[1] >= 0) close(cap_pipe[1]);
    if (cap_pipe[0] >= 0) {
        size_t got = 0;
        while (got + 1 < sizeof(g_p10_last_output)) {
            int64_t r = (int64_t)syscall3(SYS_READ, (u64)cap_pipe[0], (u64)(uintptr_t)(g_p10_last_output + got),
                                          sizeof(g_p10_last_output) - 1u - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        g_p10_last_output[got] = '\0';
        close(cap_pipe[0]);
    }

    int last_code = 0;
    for (int s = 0; s < nstages; s++) {
        if (pids[s] > 0) {
            int st = 0;
            syscall3(SYS_WAITPID, (u64)pids[s], (u64)(uintptr_t)&st, 0);
            if (s == nstages - 1) last_code = (st >> 8) & 0xFF;
        }
    }
    return (int64_t)last_code;
}

/* ---- Ed25519 Verification & Atomic YamFS A/B Boot ---- */

static int p10_hex_nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool p10_hex_decode(const char *hex, uint8_t *out, size_t bytes) {
    if (!hex) return false;
    for (size_t i = 0; i < bytes; i++) {
        int hi = p10_hex_nib(hex[i * 2]);
        int lo = p10_hex_nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return hex[bytes * 2] == '\0';
}

const char *yam_pal_p10_ed25519_trusted_pub_hex(void) {
    return "164cde3efee9b183f93e93ff2bd8656943b751ad7184bf80f1aed2264fec0a4c";
}

int64_t yam_pal_p10_ed25519_verify_hex(const char *msg, const char *sig_hex, const char *pub_hex) {
    if (!msg || !sig_hex) return 0;
    const char *pk_hex = (pub_hex && pub_hex[0]) ? pub_hex : yam_pal_p10_ed25519_trusted_pub_hex();
    uint8_t sig[ED25519_SIG_BYTES];
    uint8_t pk[ED25519_PUBKEY_BYTES];
    if (!p10_hex_decode(sig_hex, sig, ED25519_SIG_BYTES)) return 0;
    if (!p10_hex_decode(pk_hex, pk, ED25519_PUBKEY_BYTES)) return 0;
    return ed25519_verify((const u8 *)msg, strlen(msg), sig, pk) ? 1 : 0;
}

int64_t yam_pal_p10_boot_ctl(int64_t op, const char *version, const char *snap_name) {
    yam_boot_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    if (version && version[0])   strncpy(arg.version, version, sizeof(arg.version) - 1);
    if (snap_name && snap_name[0]) strncpy(arg.snap_b, snap_name, sizeof(arg.snap_b) - 1);
    int64_t rc = (int64_t)syscall2(SYS_BOOT_CTL, (u64)op, (u64)(uintptr_t)&arg);

    g_p10_last_boot_json[0] = '\0';
    size_t p = 0;
    char slot_a[2] = { arg.active_slot ? arg.active_slot : 'A', '\0' };
    char slot_t[2] = { arg.try_slot ? arg.try_slot : '-', '\0' };
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), "{\"active_slot\":\"");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), slot_a);
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), "\",\"try_slot\":\"");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), slot_t);
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), "\",\"confirmed\":");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), arg.confirmed ? "true" : "false");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), ",\"health_fail\":");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), arg.health_fail ? "true" : "false");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), ",\"boot_attempts\":");
    p = p10_append_u64(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), arg.boot_attempts);
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), ",\"rollback_count\":");
    p = p10_append_u64(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), arg.rollback_count);
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), ",\"version\":\"");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), arg.version);
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), "\",\"last_event\":\"");
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), arg.last_event);
    p = p10_append(g_p10_last_boot_json, p, sizeof(g_p10_last_boot_json), "\"}");
    return rc;
}

const char *yam_pal_p10_last_boot_json(void) {
    return g_p10_last_boot_json;
}

int64_t yam_pal_p10_yamfs_ctl(int64_t op, const char *vol, const char *name1, const char *name2) {
    yamfs_ctl_arg_t ctl;
    memset(&ctl, 0, sizeof(ctl));
    if (vol && vol[0])     strncpy(ctl.volume, vol, sizeof(ctl.volume) - 1);
    if (name1 && name1[0]) strncpy(ctl.name, name1, sizeof(ctl.name) - 1);
    if (name2 && name2[0]) strncpy(ctl.name2, name2, sizeof(ctl.name2) - 1);
    return (int64_t)syscall4(SYS_YAMFS_CTL, (u64)op, (u64)(uintptr_t)&ctl, 0, 0);
}

/* ---- Filesystem, Cgroup & Telemetry Helpers ---- */

const char *yam_pal_p10_readdir_csv(const char *dir_path) {
    if (!dir_path || !dir_path[0]) return "";
    char *out = p10_buf_ensure(4096);
    if (!out) return "";
    out[0] = '\0';
    size_t pos = 0;
    yam_dirent_t dent;
    for (u32 idx = 0; idx < 128u; idx++) {
        memset(&dent, 0, sizeof(dent));
        if ((int64_t)syscall3(SYS_READDIR, (u64)(uintptr_t)dir_path, (u64)idx, (u64)(uintptr_t)&dent) < 0) {
            break;
        }
        if (pos > 0) pos = p10_append(out, pos, 4096, ",");
        pos = p10_append(out, pos, 4096, dent.name);
        if (dent.is_dir) pos = p10_append(out, pos, 4096, "/");
    }
    return out;
}

int64_t yam_pal_p10_unlink(const char *path) {
    if (!path || !path[0]) return -1;
    return (int64_t)syscall1(SYS_UNLINK, (u64)(uintptr_t)path);
}

int64_t yam_pal_p10_append_line(const char *path, const char *line) {
    if (!path || !path[0] || !line) return -1;
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)path, 0x0401 | 0x0040 /* WRONLY|APPEND|CREAT */);
    if (fd < 0) return -1;
    size_t n = strlen(line);
    int64_t w = (n > 0) ? (int64_t)syscall3(SYS_WRITE_FD, (u64)fd, (u64)(uintptr_t)line, (u64)n) : 0;
    close(fd);
    return w;
}

int64_t yam_pal_p10_symlink(const char *target, const char *linkpath) {
    if (!target || !linkpath) return -1;
    return (int64_t)syscall2(SYS_SYMLINK, (u64)(uintptr_t)target, (u64)(uintptr_t)linkpath);
}

int64_t yam_pal_p10_copy_file(const char *src, const char *dst) {
    if (!src || !dst) return -1;
    int sfd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)src, 0);
    if (sfd < 0) return -1;
    int dfd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)dst, 0x0001 | 0x0040 | 0x0200);
    if (dfd < 0) {
        close(sfd);
        return -1;
    }
    size_t bsz = 65536u;
    char *buf = (char *)malloc(bsz);
    if (!buf) { close(sfd); close(dfd); return -1; }
    int64_t total = 0;
    for (;;) {
        int64_t n = (int64_t)syscall3(SYS_READ, (u64)sfd, (u64)(uintptr_t)buf, bsz);
        if (n <= 0) break;
        int64_t w = (int64_t)syscall3(SYS_WRITE_FD, (u64)dfd, (u64)(uintptr_t)buf, (u64)n);
        if (w != n) { free(buf); close(sfd); close(dfd); return -1; }
        total += w;
    }
    free(buf);
    close(sfd);
    close(dfd);
    /* Ensure copied binaries/libraries carry execute permission for exec DAC. */
    (void)syscall2(SYS_CHMOD, (u64)(uintptr_t)dst, 0755u);
    return total;
}

int64_t yam_pal_p10_cgroup_destroy(int64_t cg_id) {
    if (cg_id <= 0) return -1;
    return (int64_t)syscall3(SYS_CGROUP_CTL, YAM_CG_DESTROY, (u64)cg_id, 0);
}

const char *yam_pal_p10_telemetry_json(void) {
    yam_sched_info_t sc;
    yam_mem_info_t mi;
    yam_psi_info_t psi;
    yamfs_ctl_arg_t yfs;
    memset(&sc, 0, sizeof(sc));
    memset(&mi, 0, sizeof(mi));
    memset(&psi, 0, sizeof(psi));
    memset(&yfs, 0, sizeof(yfs));
    strncpy(yfs.volume, "/mnt/yamfs", sizeof(yfs.volume) - 1);

    syscall1(SYS_SCHED_INFO, (u64)(uintptr_t)&sc);
    syscall1(SYS_MEM_INFO, (u64)(uintptr_t)&mi);
    syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_PSI, (u64)(uintptr_t)&psi, 0);
    syscall4(SYS_YAMFS_CTL, YAMFS_CTL_INFO, (u64)(uintptr_t)&yfs, 0, 0);

    char *out = p10_buf_ensure(1024);
    if (!out) return "{}";
    out[0] = '\0';
    size_t p = 0;
    p = p10_append(out, p, 1024, "{\"cpus\":");          p = p10_append_u64(out, p, 1024, sc.schedulable_cpus);
    p = p10_append(out, p, 1024, ",\"tasks\":");        p = p10_append_u64(out, p, 1024, sc.total_tasks);
    p = p10_append(out, p, 1024, ",\"ticks\":");        p = p10_append_u64(out, p, 1024, sc.ticks);
    p = p10_append(out, p, 1024, ",\"mem_total\":");    p = p10_append_u64(out, p, 1024, mi.total_bytes);
    p = p10_append(out, p, 1024, ",\"mem_free\":");     p = p10_append_u64(out, p, 1024, mi.free_bytes);
    p = p10_append(out, p, 1024, ",\"pc_hits\":");      p = p10_append_u64(out, p, 1024, mi.pagecache_hits);
    p = p10_append(out, p, 1024, ",\"pc_dirty\":");     p = p10_append_u64(out, p, 1024, mi.pagecache_dirty);
    p = p10_append(out, p, 1024, ",\"psi_cpu_us\":");   p = p10_append_u64(out, p, 1024, psi.cpu_some_us);
    p = p10_append(out, p, 1024, ",\"psi_mem_us\":");   p = p10_append_u64(out, p, 1024, psi.mem_some_us);
    p = p10_append(out, p, 1024, ",\"yamfs_gen\":");    p = p10_append_u64(out, p, 1024, yfs.gen);
    p = p10_append(out, p, 1024, ",\"yamfs_snaps\":");  p = p10_append_u64(out, p, 1024, yfs.snap_count);
    p = p10_append(out, p, 1024, "}");
    return out;
}

int64_t yam_pal_p10_mono_us(void) {
    yam_timespec_t ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (syscall2(SYS_CLOCK_GETTIME, 1 /* CLOCK_MONOTONIC */, (uint64_t)(uintptr_t)&ts) != 0) {
        return 0;
    }
    return (int64_t)(ts.tv_sec * 1000000LL + ts.tv_nsec / 1000LL);
}

int64_t yam_pal_p10_madvise_soak(int64_t kb) {
    if (kb <= 0) kb = 256;
    if (kb > 65536) kb = 65536;
    size_t bytes = ((size_t)kb * 1024u + 4095u) & ~4095u;
    int64_t base = (int64_t)syscall6(SYS_MMAP, 0, (uint64_t)bytes, 0x3, 0x22, (uint64_t)-1, 0);
    if (base <= 0 || base < 0x1000) return -1;
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)base;
    for (size_t off = 0; off < bytes; off += 4096u) {
        p[off] = (uint8_t)((off >> 12) ^ 0xA5u);
    }
    (void)syscall3(SYS_MADVISE, (uint64_t)base, (uint64_t)bytes, MADV_FREE);
    (void)syscall2(SYS_MUNMAP, (uint64_t)base, (uint64_t)bytes);
    return (int64_t)(bytes / 4096u);
}
