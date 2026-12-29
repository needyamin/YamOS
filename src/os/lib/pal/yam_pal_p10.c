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

#ifndef YAM_S_IFLNK
#define YAM_S_IFLNK 0120000
#endif
#include "../../../crypto/ed25519.h"
#include "../../../security/update_verify.h"

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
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

    /* Native YamOS CLI aliases (zero Linux compat) */
    if (strcmp(argv[0], "git") == 0) {
        argv[0] = "yamgit";
    } else if (strcmp(argv[0], "ssh") == 0) {
        argv[0] = "yamssh-cli";
    } else if (strcmp(argv[0], "ssh-keygen") == 0 && argc < max_args - 1) {
        for (int k = argc; k >= 1; k--) argv[k + 1] = argv[k];
        argv[0] = "yamssh-cli";
        argv[1] = "keygen";
        argc++;
        argv[argc] = NULL;
    } else if ((strcmp(argv[0], "sftp") == 0 || strcmp(argv[0], "scp") == 0) && argc < max_args - 1) {
        char *sub = argv[0];
        for (int k = argc; k >= 1; k--) argv[k + 1] = argv[k];
        argv[0] = "yamssh-cli";
        argv[1] = sub;
        argc++;
        argv[argc] = NULL;
    } else if (strcmp(argv[0], "curl") == 0) {
        argv[0] = "yamcurl";
    } else if ((strcmp(argv[0], "tar") == 0 || strcmp(argv[0], "gzip") == 0 ||
                strcmp(argv[0], "gunzip") == 0) && argc < max_args - 1) {
        char *sub = argv[0];
        for (int k = argc; k >= 1; k--) argv[k + 1] = argv[k];
        argv[0] = "yamtar";
        argv[1] = sub;
        argc++;
        argv[argc] = NULL;
    } else if (strcmp(argv[0], "edit") == 0 || strcmp(argv[0], "nano") == 0) {
        argv[0] = "yamedit";
    } else if (argc < max_args - 1 && (
                strcmp(argv[0], "grep") == 0 || strcmp(argv[0], "find") == 0 ||
                strcmp(argv[0], "diff") == 0 || strcmp(argv[0], "head") == 0 ||
                strcmp(argv[0], "tail") == 0 || strcmp(argv[0], "wc") == 0 ||
                strcmp(argv[0], "sort") == 0 || strcmp(argv[0], "uniq") == 0 ||
                strcmp(argv[0], "dig") == 0 || strcmp(argv[0], "nslookup") == 0 ||
                strcmp(argv[0], "sha256sum") == 0 || strcmp(argv[0], "sha1sum") == 0 ||
                strcmp(argv[0], "cp") == 0 || strcmp(argv[0], "mv") == 0 ||
                strcmp(argv[0], "rm") == 0 || strcmp(argv[0], "mkdir") == 0 ||
                strcmp(argv[0], "chmod") == 0 || strcmp(argv[0], "env") == 0)) {
        char *sub = argv[0];
        for (int k = argc; k >= 1; k--) argv[k + 1] = argv[k];
        argv[0] = "yamutils";
        argv[1] = sub;
        argc++;
        argv[argc] = NULL;
    }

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

/* ---- Phase 1: spid3r_web signed update manifest verification ----------- */

/* Slurp a file through raw syscalls into a NUL-terminated heap buffer. */
static char *p10_slurp(const char *path, size_t max_bytes, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!path || !path[0] || max_bytes == 0) return NULL;
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)path, 0);
    if (fd < 0) return NULL;
    size_t cap = 4096, len = 0;
    char *buf = (char *)malloc(cap + 1);
    if (!buf) { close(fd); return NULL; }
    for (;;) {
        if (len == cap) {
            if (cap >= max_bytes) { free(buf); close(fd); return NULL; }
            size_t nc = cap * 2;
            if (nc > max_bytes) nc = max_bytes;
            char *nb = (char *)malloc(nc + 1);
            if (!nb) { free(buf); close(fd); return NULL; }
            memcpy(nb, buf, len);
            free(buf);
            buf = nb;
            cap = nc;
        }
        int64_t r = (int64_t)syscall3(SYS_READ, (u64)fd, (u64)(uintptr_t)(buf + len),
                                      (u64)(cap - len));
        if (r < 0) { free(buf); close(fd); return NULL; }
        if (r == 0) break;
        len += (size_t)r;
    }
    close(fd);
    buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}

const char *yam_pal_p10_update_anchor_hex(void) {
    return yam_update_anchor_hex();
}

const char *yam_pal_p10_update_reason(int64_t code) {
    return yam_update_reason((int)code);
}

const char *yam_pal_p10_update_audit_reason(int64_t code) {
    return yam_update_audit_reason((int)code);
}

int64_t yam_pal_p10_update_verify_manifest(const char *manifest_json,
                                           const char *installed_version,
                                           const char *installed_commit,
                                           const char *yamos_version) {
    return (int64_t)yam_update_verify_manifest_json(manifest_json, installed_version,
                                                    installed_commit, yamos_version);
}

int64_t yam_pal_p10_update_verify_tarball_file(const char *path,
                                               const char *expected_sha256_hex) {
    if (!path || !expected_sha256_hex) return YAM_UPDATE_ERR_ARG;
    size_t len = 0;
    char *buf = p10_slurp(path, 128u * 1024u * 1024u, &len);
    if (!buf) return YAM_UPDATE_ERR_ARG;
    int rc = yam_update_verify_tarball_bytes((const u8 *)buf, (usize)len, expected_sha256_hex);
    free(buf);
    return (int64_t)rc;
}

int64_t yam_pal_p10_update_trust_load(const char *path) {
    if (!path || !path[0]) return YAM_UPDATE_ERR_ARG;
    size_t len = 0;
    char *buf = p10_slurp(path, 64u * 1024u, &len);
    if (!buf) return YAM_UPDATE_ERR_ARG;
    int rc = yam_update_trust_load_text(buf);
    free(buf);
    return (int64_t)rc;
}

int64_t yam_pal_p10_update_trust_add(int64_t key_id, const char *name, const char *pub_hex) {
    if (key_id <= 0 || key_id > 0xFFFFFFFFLL || !pub_hex) return YAM_UPDATE_ERR_ARG;
    uint8_t pub[ED25519_PUBKEY_BYTES];
    if (!p10_hex_decode(pub_hex, pub, ED25519_PUBKEY_BYTES)) return YAM_UPDATE_ERR_ARG;
    return (int64_t)yam_update_trust_add((u32)key_id, name, pub);
}

int64_t yam_pal_p10_update_trust_rotate(int64_t old_id, int64_t new_id,
                                        const char *name, const char *pub_hex) {
    if (old_id <= 0 || new_id <= 0 || old_id > 0xFFFFFFFFLL || new_id > 0xFFFFFFFFLL ||
        !pub_hex) {
        return YAM_UPDATE_ERR_ARG;
    }
    uint8_t pub[ED25519_PUBKEY_BYTES];
    if (!p10_hex_decode(pub_hex, pub, ED25519_PUBKEY_BYTES)) return YAM_UPDATE_ERR_ARG;
    return (int64_t)yam_update_trust_rotate((u32)old_id, (u32)new_id, name, pub);
}

int64_t yam_pal_p10_update_trust_revoke(int64_t key_id) {
    if (key_id <= 0 || key_id > 0xFFFFFFFFLL) return YAM_UPDATE_ERR_ARG;
    return (int64_t)yam_update_trust_revoke((u32)key_id);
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

/* Phase N1: AF_UNIX control sockets for the yamd supervisor (/run/yamos/yamd.sock). */
int64_t yam_pal_p10_unix_listen(const char *path) {
    if (!path || !path[0]) return -1;
    /* SOCK_CLOEXEC: fork+exec children (yamd/yamstackd spawn helpers) must not
     * inherit the control listener, or a dead daemon's socket stays bound. */
    int fd = (int)(int64_t)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, 1 | 0x800 | 0x80000 /* STREAM|NONBLOCK|CLOEXEC */, 0);
    if (fd < 0) return -1;
    (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)path);
    struct { uint16_t family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    sa.family = 1;
    size_t sl = strlen(path);
    if (sl > 107) { close(fd); return -1; }
    memcpy(sa.path, path, sl + 1);
    if ((int64_t)syscall3(SYS_BIND, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    if ((int64_t)syscall3(SYS_LISTEN, (u64)fd, 16, 0) < 0) {
        close(fd);
        return -1;
    }
    (void)syscall2(SYS_CHMOD, (u64)(uintptr_t)path, 0660);
    return fd;
}

int64_t yam_pal_p10_unix_accept(int64_t lfd) {
    /* SOCK_CLOEXEC prevents fork+exec'd services (e.g. from yamd RELOAD) from
     * inheriting the control socket and keeping ref_count > 1 after close. */
    return (int64_t)syscall4(SYS_ACCEPT4, (u64)lfd, 0, 0, 0x800 | 0x80000);
}

int64_t yam_pal_p10_unix_connect(const char *path) {
    if (!path || !path[0]) return -1;
    int fd = (int)(int64_t)syscall3(SYS_SOCKET, 1 /* AF_UNIX */, 1 /* STREAM */, 0);
    if (fd < 0) return -1;
    struct { uint16_t family; char path[108]; } sa;
    memset(&sa, 0, sizeof(sa));
    sa.family = 1;
    size_t sl = strlen(path);
    if (sl > 107) { close(fd); return -1; }
    memcpy(sa.path, path, sl + 1);
    if ((int64_t)syscall3(SYS_CONNECT, (u64)fd, (u64)(uintptr_t)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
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

/* ---- YamOS 1.1 Phase 2: VMware guest agent bridge (SYS_GUEST_CTL) ----
 * yamguestd (YAM_PROFILE_GUEST) reaches the kernel's bounded backdoor driver
 * through these calls only. The mock helpers exist for /bin/vmware-probe and
 * are refused by the kernel unless the caller also holds YAM_CAP_PROC write. */

static int64_t guest_arg_call(uint32_t op, yam_guest_arg_t *a) {
    return (int64_t)syscall2(SYS_GUEST_CTL, (uint64_t)op, (uint64_t)(uintptr_t)a);
}

int64_t yam_pal_guest_probe(void) {
    return (int64_t)syscall2(SYS_GUEST_CTL, (uint64_t)YAM_GUEST_OP_PROBE, 0);
}

int64_t yam_pal_guest_info_set(const char *key, const char *value) {
    if (!key || !value) return -1;
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.key, key, sizeof(a.key) - 1);
    strncpy(a.value, value, sizeof(a.value) - 1);
    return guest_arg_call(YAM_GUEST_OP_INFO_SET, &a);
}

const char *yam_pal_guest_info_get(const char *key) {
    static char out[YAM_GUEST_VAL_MAX];
    out[0] = '\0';
    if (!key) return out;
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    strncpy(a.key, key, sizeof(a.key) - 1);
    if (guest_arg_call(YAM_GUEST_OP_INFO_GET, &a) != 0) return out;
    strncpy(out, a.value, sizeof(out) - 1);
    out[sizeof(out) - 1] = '\0';
    return out;
}

int64_t yam_pal_guest_host_time(void) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    int64_t rc = guest_arg_call(YAM_GUEST_OP_HOST_TIME, &a);
    return rc == 0 ? (int64_t)a.aux : rc;
}

int64_t yam_pal_guest_host_time_usec(void) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    int64_t rc = guest_arg_call(YAM_GUEST_OP_HOST_TIME, &a);
    return rc == 0 ? (int64_t)a.result : rc;
}

int64_t yam_pal_guest_clock_set(int64_t epoch_sec) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = (uint64_t)epoch_sec;
    return guest_arg_call(YAM_GUEST_OP_CLOCK_SET, &a);
}

int64_t yam_pal_guest_host_req(void) {
    return (int64_t)syscall2(SYS_GUEST_CTL, (uint64_t)YAM_GUEST_OP_HOST_REQ, 0);
}

int64_t yam_pal_guest_power(int64_t action) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = (uint64_t)action;
    return guest_arg_call(YAM_GUEST_OP_POWER, &a);
}

const char *yam_pal_guest_os_version(void) {
    yam_utsname_t u;
    memset(&u, 0, sizeof(u));
    if (syscall1(SYS_UNAME, (uint64_t)(uintptr_t)&u) != 0) return "YamOS";
    char *out = p10_buf_ensure(256);
    if (!out) return "YamOS";
    out[0] = '\0';
    size_t p = 0;
    p = p10_append(out, p, 256, u.sysname);
    p = p10_append(out, p, 256, " ");
    p = p10_append(out, p, 256, u.release);
    p = p10_append(out, p, 256, " ");
    p = p10_append(out, p, 256, u.machine);
    return out;
}

int64_t yam_pal_guest_mock_enable(int64_t on) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = YAM_GUEST_MOCK_ENABLE;
    a.result = on ? 1 : 0;
    return guest_arg_call(YAM_GUEST_OP_MOCK, &a);
}

int64_t yam_pal_guest_mock_reset(void) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = YAM_GUEST_MOCK_RESET;
    return guest_arg_call(YAM_GUEST_OP_MOCK, &a);
}

int64_t yam_pal_guest_mock_set_info(const char *key, const char *value) {
    if (!key || !value) return -1;
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = YAM_GUEST_MOCK_SET_INFO;
    strncpy(a.key, key, sizeof(a.key) - 1);
    strncpy(a.value, value, sizeof(a.value) - 1);
    return guest_arg_call(YAM_GUEST_OP_MOCK, &a);
}

int64_t yam_pal_guest_mock_set_time(int64_t epoch_sec) {
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = YAM_GUEST_MOCK_SET_TIME;
    a.result = epoch_sec;
    return guest_arg_call(YAM_GUEST_OP_MOCK, &a);
}

const char *yam_pal_guest_mock_dump(void) {
    static char out[YAM_GUEST_VAL_MAX];
    out[0] = '\0';
    yam_guest_arg_t a;
    memset(&a, 0, sizeof(a));
    a.aux = YAM_GUEST_MOCK_DUMP;
    if (guest_arg_call(YAM_GUEST_OP_MOCK, &a) < 0) return out;
    strncpy(out, a.value, sizeof(out) - 1);
    out[sizeof(out) - 1] = '\0';
    return out;
}

/* ---- YamOS 1.1 Phase 4: exact binary file I/O for signed source bundles -- */

const char *yam_pal_p10_read_hex_file(const char *path, int64_t max_bytes) {
    if (!path || !path[0] || max_bytes <= 0) return "EOF";
    if (max_bytes > 2 * 1024 * 1024) max_bytes = 2 * 1024 * 1024;
    char *data = p10_slurp(path, (size_t)max_bytes, NULL);
    if (!data) return "EOF";
    size_t n = strlen(data);
    char *out = p10_buf_ensure(n * 2u + 8u);
    if (!out) { free(data); return "EOF"; }
    out[0] = 'O'; out[1] = 'K'; out[2] = ':';
    for (size_t i = 0; i < n; i++) {
        out[3 + i * 2u] = "0123456789abcdef"[(uint8_t)data[i] >> 4];
        out[4 + i * 2u] = "0123456789abcdef"[(uint8_t)data[i] & 15u];
    }
    out[3 + n * 2u] = '\0';
    free(data);
    return out;
}

int64_t yam_pal_p10_chmod(const char *path, int64_t mode) {
    if (!path || !path[0] || mode < 0) return -1;
    return (int64_t)syscall2(SYS_CHMOD, (u64)(uintptr_t)path, (u64)mode);
}

int64_t yam_pal_p10_file_mode(const char *path) {
    if (!path || !path[0]) return -1;
    yam_stat_t st;
    memset(&st, 0, sizeof(st));
    if ((int64_t)syscall2(SYS_STAT, (u64)(uintptr_t)path, (u64)(uintptr_t)&st) != 0) return -1;
    return (int64_t)(st.mode & 0777u);
}

int64_t yam_pal_p10_write_hex_file(const char *path, const char *hex) {
    if (!path || !path[0] || !hex) return -1;
    size_t hlen = strlen(hex);
    if (hlen == 0) return 0;
    if ((hlen & 1u) != 0) return -1;
    size_t n = hlen / 2u;
    if (n > 2 * 1024 * 1024) return -1;
    uint8_t *buf = (uint8_t *)malloc(n);
    if (!buf) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = p10_hex_nib(hex[i * 2u]);
        int lo = p10_hex_nib(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) { free(buf); return -1; }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)path,
                                    0x0001 | 0x0040 | 0x0200 /* WRONLY|CREAT|TRUNC */);
    if (fd < 0) { free(buf); return -1; }
    size_t sent = 0;
    while (sent < n) {
        int64_t w = (int64_t)syscall3(SYS_WRITE_FD, (u64)fd,
                                      (u64)(uintptr_t)(buf + sent), (u64)(n - sent));
        if (w <= 0) { free(buf); close(fd); return -1; }
        sent += (size_t)w;
    }
    free(buf);
    close(fd);
    return (int64_t)n;
}

/* ============================================================================
 * Phase N2 — orchestrator helpers: atomic file write, exact-argv child capture
 * and confined recursive tree removal. No shell is ever involved.
 * ============================================================================ */

int64_t yam_pal_stack_write_atomic(const char *path, const char *content, int64_t mode) {
    if (!path || !path[0] || !content) return -1;
    static char tmp[512];
    size_t pl = strlen(path);
    if (pl + 6u >= sizeof(tmp)) return -1;
    memcpy(tmp, path, pl);
    tmp[pl] = 0;
    memcpy(tmp + pl, ".tmp", 5);
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)tmp, 0x0001 | 0x0040 | 0x0200);
    if (fd < 0) return -1;
    size_t n = strlen(content);
    size_t sent = 0;
    while (sent < n) {
        int64_t w = (int64_t)syscall3(SYS_WRITE_FD, (u64)fd,
                                      (u64)(uintptr_t)(content + sent), (u64)(n - sent));
        if (w <= 0) { close(fd); (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)tmp); return -1; }
        sent += (size_t)w;
    }
    (void)syscall1(SYS_FSYNC, (u64)fd);
    close(fd);
    (void)syscall2(SYS_CHMOD, (u64)(uintptr_t)tmp, (u64)(mode > 0 ? mode : 0644));
    if ((int64_t)syscall2(SYS_RENAME, (u64)(uintptr_t)tmp, (u64)(uintptr_t)path) != 0) {
        /* The VFS rename refuses to replace an existing destination (POSIX
         * rename-over-existing is not implemented). Fall back to unlink+rename
         * so re-writes of an existing secret/manifest/unit file still work. */
        (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)path);
        if ((int64_t)syscall2(SYS_RENAME, (u64)(uintptr_t)tmp, (u64)(uintptr_t)path) != 0) {
            (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)tmp);
            return -1;
        }
    }
    return 0;
}

/* Run an exact argv (one argument per line in argv_file; first line is the
 * executable path). stdout+stderr are redirected to out_path (truncated).
 * Returns the child exit code (0-255), -2 on timeout (child SIGKILLed), or -1. */
int64_t yam_pal_stack_run_argv(const char *argv_file, const char *out_path, int64_t timeout_ms) {
    if (!argv_file || !argv_file[0]) return -1;
    int afd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)argv_file, 0);
    if (afd < 0) return -1;
    static char fbuf[4096];
    isize n = (isize)syscall3(SYS_READ, (u64)afd, (u64)(uintptr_t)fbuf, sizeof(fbuf) - 1);
    close(afd);
    if (n <= 0) return -1;
    fbuf[n] = 0;
    char *argv[32];
    int argc = 0;
    char *p = fbuf;
    while (*p && argc < 31) {
        while (*p == '\n' || *p == '\r') p++;
        if (!*p) break;
        char *start = p;
        while (*p && *p != '\n') p++;
        if (*p == '\n') { *p = 0; p++; }
        size_t l = strlen(start);
        while (l > 0 && start[l - 1] == '\r') start[--l] = 0;
        if (l > 0) argv[argc++] = start;
    }
    argv[argc] = NULL;
    if (argc == 0) return -1;

    int64_t pid = (int64_t)syscall0(SYS_FORK);
    if (pid < 0) return -1;
    if (pid == 0) {
        if (out_path && out_path[0]) {
            int ofd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)out_path,
                                             0x0001 | 0x0040 | 0x0200);
            if (ofd >= 0) {
                (void)syscall2(SYS_DUP2, (u64)ofd, 1);
                (void)syscall2(SYS_DUP2, (u64)ofd, 2);
                if (ofd > 2) close(ofd);
            }
        }
        const char *envp[2] = { "PATH=/sbin:/bin:/usr/local/bin", NULL };
        (void)syscall3(SYS_EXECVE, (u64)(uintptr_t)argv[0], (u64)(uintptr_t)argv, (u64)(uintptr_t)envp);
        (void)syscall1(SYS_EXIT, 127);
    }
    int st = 0;
    u64 loops = (u64)(timeout_ms > 0 ? timeout_ms : 5000) / 5u + 1u;
    for (u64 i = 0; i < loops; i++) {
        int64_t r = (int64_t)syscall3(SYS_WAITPID, (u64)pid, (u64)(uintptr_t)&st, 1);
        if (r == pid) return (int64_t)((st >> 8) & 0xFF);
        (void)syscall1(SYS_SLEEPMS, 5);
    }
    (void)syscall2(SYS_KILL, (u64)pid, 9);
    (void)syscall3(SYS_WAITPID, (u64)pid, (u64)(uintptr_t)&st, 0);
    return -2;
}

static bool p10_path_under(const char *path, const char *root) {
    if (!path || !root || !root[0]) return false;
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0) return false;
    return path[rl] == '/' || path[rl] == 0;
}

static bool p10_path_protected(const char *path) {
    static const char *prot[] = {
        "/", "/etc", "/etc/yamos", "/etc/yamos/sites", "/etc/yamos/services",
        "/etc/yamos/secrets", "/etc/yamos/secrets/sites", "/var", "/var/lib",
        "/var/lib/yamos", "/var/lib/sqlite", "/var/lib/yamd", "/var/log",
        "/var/www", "/mnt", "/mnt/yamfs", "/run", "/run/yamos", NULL
    };
    for (int i = 0; prot[i]; i++) {
        if (strcmp(path, prot[i]) == 0) return true;
    }
    return false;
}

static int64_t p10_rm_rf_inner(const char *path, int depth) {
    if (depth > 24) return -1;
    /* Never follow a symlink at any level: if the path itself is a symlink,
     * unlink the link only (lstat does not follow). This blocks doc-root
     * symlink escapes such as /var/www/<host> -> /etc. */
    yam_stat_t lst;
    memset(&lst, 0, sizeof(lst));
    if ((int64_t)syscall2(SYS_LSTAT, (u64)(uintptr_t)path, (u64)(uintptr_t)&lst) == 0 &&
        (lst.mode & YAM_S_IFMT) == YAM_S_IFLNK) {
        return (int64_t)syscall1(SYS_UNLINK, (u64)(uintptr_t)path);
    }
    /* Try directory listing; on failure treat as a file. */
    yam_dirent_t dent;
    bool any = false;
    for (u32 idx = 0; idx < 256u; idx++) {
        memset(&dent, 0, sizeof(dent));
        if ((int64_t)syscall3(SYS_READDIR, (u64)(uintptr_t)path, (u64)idx, (u64)(uintptr_t)&dent) < 0) break;
        any = true;
        if (strcmp(dent.name, ".") == 0 || strcmp(dent.name, "..") == 0) continue;
        char child[512];
        size_t pl = strlen(path);
        size_t nl = strlen(dent.name);
        if (pl + 1u + nl + 1u >= sizeof(child)) continue;
        memcpy(child, path, pl);
        child[pl] = '/';
        memcpy(child + pl + 1, dent.name, nl + 1);
        if (dent.is_dir) {
            (void)p10_rm_rf_inner(child, depth + 1);
        } else {
            /* Symlinks are reported as files by the VFS; unlink removes the
             * link itself and never follows its target. */
            (void)syscall1(SYS_UNLINK, (u64)(uintptr_t)child);
        }
    }
    (void)any;
    return (int64_t)syscall1(SYS_UNLINK, (u64)(uintptr_t)path);
}

/* Recursively remove path only when it is strictly inside allowed_root and is
 * not a protected system directory itself. */
int64_t yam_pal_stack_rm_rf(const char *path, const char *allowed_root) {
    if (!path || !path[0] || !allowed_root || !allowed_root[0]) return -1;
    if (strcmp(path, allowed_root) == 0) return -1;
    if (!p10_path_under(path, allowed_root)) return -1;
    if (p10_path_protected(path)) return -1;
    return p10_rm_rf_inner(path, 0);
}

/* Phase N8: deterministic fault-injection arming gate. The orchestrator reads
 * /etc/yamos/stack-test.conf only when this returns 1: regular file, owned by
 * root (uid 0), mode exactly 0600. On filesystems that cannot represent
 * ownership/modes (FAT32 always reports 0644/root) the config stays inert. */
int64_t yam_pal_stack_test_conf_ok(const char *path) {
    if (!path || !path[0]) return 0;
    yam_stat_t st;
    memset(&st, 0, sizeof(st));
    if ((int64_t)syscall2(SYS_LSTAT, (u64)(uintptr_t)path, (u64)(uintptr_t)&st) != 0) return 0;
    if ((st.mode & YAM_S_IFMT) != YAM_S_IFREG) return 0;
    if (st.uid != 0) return 0;
    if ((st.mode & 07777u) != 0600u) return 0;
    return 1;
}

/* Terminate the current process with an exit code (used by yamstackd's crash
 * recovery hook and self-tests). */
int64_t yam_pal_stack_exit(int64_t code) {
    (void)syscall1(SYS_EXIT, (u64)(code & 0xFF));
    return 0;
}

/* ============================================================================
 * YamOS 1.1 Phase 5 — Proper HTTP/1.1 streaming client (redirects, status
 * codes, SSRF checks, raw-byte chunked decoding) + RFC 1952 gzip / RFC 1951
 * DEFLATE + safe POSIX ustar archive extraction.
 * ============================================================================ */

extern int64_t yam_pal_tls_cli_connect(const char *ip_str, int64_t port,
                                       const char *sni, const char *ca_path);
extern int64_t yam_pal_tls_write_str(int64_t ssl_id, const char *s);
extern int64_t yam_pal_tls_read_bin(int64_t ssl_id, uint8_t *dst, int64_t max_bytes);
extern int64_t yam_pal_tls_close(int64_t ssl_id);
extern int64_t yam_pal_tcp_connect_fd(const char *ip_str, int64_t port);

static int p10_ascii_lower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static bool p10_hdr_eq_ci(const char *s, size_t slen, const char *lit) {
    size_t i = 0;
    while (i < slen && lit[i]) {
        if (p10_ascii_lower((unsigned char)s[i]) != p10_ascii_lower((unsigned char)lit[i])) {
            return false;
        }
        i++;
    }
    return i == slen && lit[i] == '\0';
}

static bool p10_contains_ci(const uint8_t *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || hlen < nlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && p10_ascii_lower(hay[i + j]) == p10_ascii_lower((unsigned char)needle[j])) j++;
        if (j == nlen) return true;
    }
    return false;
}

static bool p10_parse_url(const char *url, bool *is_tls, char *host, size_t hcap,
                          int64_t *port, char *path, size_t pcap) {
    if (!url || !url[0]) return false;
    for (const char *q = url; *q; q++) {
        unsigned char c = (unsigned char)*q;
        if (c < 0x21u || c > 0x7eu) return false;
    }
    if (strncmp(url, "https://", 8) == 0) {
        *is_tls = true;
        *port = 443;
        url += 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        *is_tls = false;
        *port = 80;
        url += 7;
    } else {
        return false;
    }
    const char *slash = NULL;
    for (const char *q = url; *q; q++) {
        if (*q == '/') { slash = q; break; }
    }
    size_t hplen = slash ? (size_t)(slash - url) : strlen(url);
    if (hplen == 0 || hplen >= 200) return false;
    const char *col = NULL;
    for (size_t i = 0; i < hplen; i++) {
        if (url[i] == ':') { col = url + i; break; }
    }
    size_t hostlen = col ? (size_t)(col - url) : hplen;
    if (hostlen == 0 || hostlen >= hcap) return false;
    memcpy(host, url, hostlen);
    host[hostlen] = '\0';
    if (col) {
        int64_t p = 0;
        size_t plen = (size_t)((url + hplen) - (col + 1));
        if (plen == 0) return false;
        for (size_t i = 0; i < plen; i++) {
            char c = col[1 + i];
            if (c < '0' || c > '9') return false;
            p = p * 10 + (c - '0');
            if (p > 65535) return false;
        }
        if (p < 1) return false;
        *port = p;
    }
    if (slash) {
        size_t pl = strlen(slash);
        if (pl >= pcap) return false;
        memcpy(path, slash, pl + 1);
    } else {
        if (pcap < 2) return false;
        path[0] = '/';
        path[1] = '\0';
    }
    return true;
}

static bool p10_host_ssrf_blocked(const char *host) {
    if (!host || !host[0]) return true;
    uint8_t dummy = 0;
    /* Check if host parses as dotted-quad IPv4 */
    bool all_ip = true;
    int dots = 0;
    for (const char *p = host; *p; p++) {
        if (*p == '.') dots++;
        else if (*p < '0' || *p > '9') { all_ip = false; break; }
    }
    if (all_ip && dots == 3) {
        uint32_t ip = p10_parse_ipv4_host(host, &dummy);
        uint32_t a = (ip >> 24) & 0xFFu;
        uint32_t b = (ip >> 16) & 0xFFu;
        if (a == 0u) return true;                    /* 0.0.0.0/8 */
        if (a == 169u && b == 254u) return true;     /* link-local / cloud metadata */
        if (a == 255u) return true;                  /* broadcast */
    }
    return false;
}

static size_t p10_find_hdr_end(const uint8_t *raw, size_t len) {
    if (len < 4) return 0;
    for (size_t i = 0; i + 3 < len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' &&
            raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            return i + 4;
        }
    }
    return 0;
}

static int p10_parse_http_status(const uint8_t *raw, size_t hdr_end) {
    if (hdr_end < 12) return -1;
    if (raw[0] != 'H' || raw[1] != 'T' || raw[2] != 'T' || raw[3] != 'P' || raw[4] != '/') {
        return -1;
    }
    size_t i = 5;
    while (i < hdr_end && raw[i] != ' ' && raw[i] != '\r') i++;
    while (i < hdr_end && raw[i] == ' ') i++;
    if (i + 3 > hdr_end) return -1;
    if (raw[i] < '0' || raw[i] > '9' ||
        raw[i + 1] < '0' || raw[i + 1] > '9' ||
        raw[i + 2] < '0' || raw[i + 2] > '9') {
        return -1;
    }
    return (raw[i] - '0') * 100 + (raw[i + 1] - '0') * 10 + (raw[i + 2] - '0');
}

static bool p10_get_header_val(const uint8_t *raw, size_t hdr_end, const char *name,
                               char *out, size_t ocap) {
    out[0] = '\0';
    size_t i = 0;
    while (i < hdr_end && raw[i] != '\n') i++;
    if (i < hdr_end) i++;
    while (i < hdr_end) {
        size_t ls = i;
        while (i < hdr_end && raw[i] != '\n') i++;
        size_t le = i;
        if (i < hdr_end) i++;
        while (le > ls && (raw[le - 1] == '\r' || raw[le - 1] == ' ' || raw[le - 1] == '\t')) le--;
        if (le == ls) break;
        size_t col = ls;
        while (col < le && raw[col] != ':') col++;
        if (col >= le) continue;
        if (p10_hdr_eq_ci((const char *)(raw + ls), col - ls, name)) {
            size_t vs = col + 1;
            while (vs < le && (raw[vs] == ' ' || raw[vs] == '\t')) vs++;
            size_t vl = le - vs;
            if (vl >= ocap) return false;
            memcpy(out, raw + vs, vl);
            out[vl] = '\0';
            return true;
        }
    }
    return false;
}

static bool p10_decode_chunked_bin(const uint8_t *src, size_t slen,
                                   uint8_t *dst, size_t dcap, size_t *out_len) {
    size_t pos = 0, w = 0;
    for (;;) {
        if (pos >= slen) return false;
        size_t line_end = pos;
        while (line_end + 1 < slen && !(src[line_end] == '\r' && src[line_end + 1] == '\n')) {
            line_end++;
        }
        if (line_end + 1 >= slen) return false;
        size_t csz = 0;
        bool any = false;
        for (size_t i = pos; i < line_end; i++) {
            char c = (char)src[i];
            if (c == ';') break;
            if (c == ' ' || c == '\t') continue;
            int nib = p10_hex_nib(c);
            if (nib < 0) return false;
            if (csz > (dcap >> 4) + 16u) return false;
            csz = (csz << 4) | (size_t)nib;
            any = true;
        }
        if (!any) return false;
        pos = line_end + 2;
        if (csz == 0) {
            *out_len = w;
            return true;
        }
        if (pos + csz + 2 > slen) return false;
        if (w + csz > dcap) return false;
        memcpy(dst + w, src + pos, csz);
        w += csz;
        pos += csz;
        if (src[pos] != '\r' || src[pos + 1] != '\n') return false;
        pos += 2;
    }
}

static bool p10_http_body_complete(const uint8_t *raw, size_t len) {
    size_t hend = p10_find_hdr_end(raw, len);
    if (hend == 0) return false;
    char te[64];
    if (p10_get_header_val(raw, hend, "Transfer-Encoding", te, sizeof(te)) &&
        p10_contains_ci((const uint8_t *)te, strlen(te), "chunked")) {
        /* Check terminal chunk 0\r\n...\r\n */
        if (len >= hend + 5) {
            const uint8_t *body = raw + hend;
            size_t blen = len - hend;
            if (blen >= 5 && body[blen - 5] == '0' && body[blen - 4] == '\r' &&
                body[blen - 3] == '\n' && body[blen - 2] == '\r' && body[blen - 1] == '\n') {
                return true;
            }
            if (blen >= 7 && body[blen - 2] == '\r' && body[blen - 1] == '\n') {
                for (size_t i = blen - 5; i + 4 < blen; i++) {
                    if (body[i] == '\r' && body[i + 1] == '\n' &&
                        body[i + 2] == '0' && body[i + 3] == '\r' && body[i + 4] == '\n') {
                        return true;
                    }
                }
            }
        }
        return false;
    }
    char cl[64];
    if (p10_get_header_val(raw, hend, "Content-Length", cl, sizeof(cl))) {
        size_t need = 0;
        for (const char *p = cl; *p >= '0' && *p <= '9'; p++) {
            need = need * 10u + (size_t)(*p - '0');
        }
        return (len - hend) >= need;
    }
    return false;
}

static int64_t p10_write_all_file(const char *path, const uint8_t *data, size_t len) {
    int fd = (int)(int64_t)syscall2(SYS_OPEN, (u64)(uintptr_t)path,
                                    0x0001 | 0x0040 | 0x0200 /* WRONLY|CREAT|TRUNC */);
    if (fd < 0) return -1;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > 65536u) chunk = 65536u;
        int64_t w = (int64_t)syscall3(SYS_WRITE_FD, (u64)fd,
                                      (u64)(uintptr_t)(data + sent), (u64)chunk);
        if (w <= 0) { close(fd); return -1; }
        sent += (size_t)w;
    }
    (void)syscall1(SYS_FSYNC, (u64)fd);
    close(fd);
    return (int64_t)sent;
}

/* HTTP/1.1 fetch with status enforcement, up to 4 redirects, SSRF check per
 * hop, no HTTPS->HTTP downgrade, binary chunked decode, and streaming save.
 * Returns:
 *   "OK:200:<bytes>"  when out_path is non-empty
 *   "OK:200:<body>"   when out_path is empty
 *   "ERR:http_<code>" on non-200 HTTP response
 *   "ERR:<reason>"    on transport/policy/decode failure */
const char *yam_pal_p10_http_fetch_file(const char *url, const char *ca_path,
                                        const char *out_path, int64_t max_bytes) {
    if (!url || !url[0]) return "ERR:arg";
    if (max_bytes <= 0) max_bytes = 2 * 1024 * 1024;
    if (max_bytes > 8 * 1024 * 1024) max_bytes = 8 * 1024 * 1024;
    size_t cap = (size_t)max_bytes + 65536u;

    static char cur_url[512];
    static char host[160];
    static char path[384];
    static char req[768];
    static char loc[512];
    static char err_buf[64];
    size_t ulen = strlen(url);
    if (ulen >= sizeof(cur_url)) return "ERR:url_len";
    memcpy(cur_url, url, ulen + 1);

    bool ever_tls = false;
    for (int hop = 0; hop < 5; hop++) {
        bool is_tls = false;
        int64_t port = 80;
        if (!p10_parse_url(cur_url, &is_tls, host, sizeof(host), &port, path, sizeof(path))) {
            return "ERR:bad_url";
        }
        if (ever_tls && !is_tls) {
            return "ERR:redirect_downgrade";
        }
        if (is_tls) ever_tls = true;
        if (p10_host_ssrf_blocked(host)) {
            return "ERR:ssrf_blocked";
        }

        size_t rp = 0;
        rp = p10_append(req, rp, sizeof(req), "GET ");
        rp = p10_append(req, rp, sizeof(req), path);
        rp = p10_append(req, rp, sizeof(req), " HTTP/1.1\r\nHost: ");
        rp = p10_append(req, rp, sizeof(req), host);
        if ((is_tls && port != 443) || (!is_tls && port != 80)) {
            rp = p10_append(req, rp, sizeof(req), ":");
            rp = p10_append_u64(req, rp, sizeof(req), (u64)port);
        }
        rp = p10_append(req, rp, sizeof(req),
                        "\r\nUser-Agent: YamOS-spid3rwebd/1.1\r\nConnection: close\r\n\r\n");

        uint8_t *raw = (uint8_t *)malloc(cap);
        if (!raw) return "ERR:oom";
        size_t tot = 0;
        bool conn_ok = false;

        if (is_tls) {
            int64_t ssl = yam_pal_tls_cli_connect(host, port, host, ca_path ? ca_path : "");
            if (ssl > 0) {
                conn_ok = true;
                int64_t w = yam_pal_tls_write_str(ssl, req);
                if (w > 0) {
                    int idle = 0;
                    while (tot < cap && idle < 6000) {
                        uint8_t tmp[8192];
                        int64_t n = yam_pal_tls_read_bin(ssl, tmp, (int64_t)sizeof(tmp));
                        if (n > 0) {
                            size_t copy = (size_t)n;
                            if (tot + copy > cap) copy = cap - tot;
                            memcpy(raw + tot, tmp, copy);
                            tot += copy;
                            idle = 0;
                            if (p10_http_body_complete(raw, tot)) break;
                        } else if (n == 0) {
                            break;
                        } else if (n == -11 || n == -65536) {
                            idle++;
                            if (idle > 120) syscall2(SYS_SLEEPMS, 2, 0);
                            else syscall1(SYS_YIELD, 0);
                        } else {
                            break;
                        }
                    }
                }
                yam_pal_tls_close(ssl);
            }
        } else {
            int fd = (int)yam_pal_tcp_connect_fd(host, port);
            if (fd >= 0) {
                conn_ok = true;
                size_t sent = 0;
                int wg = 0;
                while (sent < rp && wg++ < 2000) {
                    int64_t w = (int64_t)syscall6(SYS_SENDTO, (u64)fd, (u64)(uintptr_t)(req + sent),
                                                  rp - sent, 0, 0, 0);
                    if (w > 0) { sent += (size_t)w; wg = 0; }
                    else syscall2(SYS_SLEEPMS, 2, 0);
                }
                if (sent == rp) {
                    int idle = 0;
                    while (tot < cap && idle < 4000) {
                        uint8_t tmp[8192];
                        int64_t n = (int64_t)syscall6(SYS_RECVFROM, (u64)fd, (u64)(uintptr_t)tmp,
                                                      sizeof(tmp), 0, 0, 0);
                        if (n > 0) {
                            size_t copy = (size_t)n;
                            if (tot + copy > cap) copy = cap - tot;
                            memcpy(raw + tot, tmp, copy);
                            tot += copy;
                            idle = 0;
                            if (p10_http_body_complete(raw, tot)) break;
                        } else if (n == 0) {
                            break;
                        } else {
                            idle++;
                            if (idle > 120) syscall2(SYS_SLEEPMS, 2, 0);
                            else syscall1(SYS_YIELD, 0);
                        }
                    }
                }
                close(fd);
            }
        }

        if (!conn_ok) { free(raw); return "ERR:connect"; }
        size_t hend = p10_find_hdr_end(raw, tot);
        if (hend == 0) { free(raw); return "ERR:bad_http"; }
        int status = p10_parse_http_status(raw, hend);
        if (status == 301 || status == 302 || status == 307 || status == 308) {
            if (hop >= 4) { free(raw); return "ERR:too_many_redirects"; }
            if (!p10_get_header_val(raw, hend, "Location", loc, sizeof(loc)) || !loc[0]) {
                free(raw);
                return "ERR:bad_redirect";
            }
            free(raw);
            if (strncmp(loc, "http://", 7) == 0 || strncmp(loc, "https://", 8) == 0) {
                if (strlen(loc) >= sizeof(cur_url)) return "ERR:url_len";
                memcpy(cur_url, loc, strlen(loc) + 1);
            } else if (loc[0] == '/') {
                size_t np = 0;
                np = p10_append(cur_url, np, sizeof(cur_url), is_tls ? "https://" : "http://");
                np = p10_append(cur_url, np, sizeof(cur_url), host);
                if ((is_tls && port != 443) || (!is_tls && port != 80)) {
                    np = p10_append(cur_url, np, sizeof(cur_url), ":");
                    np = p10_append_u64(cur_url, np, sizeof(cur_url), (u64)port);
                }
                np = p10_append(cur_url, np, sizeof(cur_url), loc);
            } else {
                return "ERR:bad_redirect";
            }
            continue;
        }
        if (status != 200) {
            free(raw);
            size_t ep = 0;
            ep = p10_append(err_buf, ep, sizeof(err_buf), "ERR:http_");
            ep = p10_append_u64(err_buf, ep, sizeof(err_buf), (u64)(status > 0 ? status : 0));
            return err_buf;
        }

        const uint8_t *body_ptr = raw + hend;
        size_t body_len = tot - hend;
        uint8_t *decoded = NULL;
        char te[64];
        if (p10_get_header_val(raw, hend, "Transfer-Encoding", te, sizeof(te)) &&
            p10_contains_ci((const uint8_t *)te, strlen(te), "chunked")) {
            decoded = (uint8_t *)malloc((size_t)max_bytes + 16u);
            if (!decoded) { free(raw); return "ERR:oom"; }
            size_t dlen = 0;
            if (!p10_decode_chunked_bin(body_ptr, body_len, decoded, (size_t)max_bytes, &dlen)) {
                free(decoded);
                free(raw);
                return "ERR:bad_chunked";
            }
            body_ptr = decoded;
            body_len = dlen;
        } else {
            char cl[64];
            if (p10_get_header_val(raw, hend, "Content-Length", cl, sizeof(cl))) {
                size_t want = 0;
                for (const char *p = cl; *p >= '0' && *p <= '9'; p++) {
                    want = want * 10u + (size_t)(*p - '0');
                }
                if (want > (size_t)max_bytes) { free(raw); return "ERR:too_large"; }
                if (body_len > want) body_len = want;
            } else if (body_len > (size_t)max_bytes) {
                free(raw);
                return "ERR:too_large";
            }
        }

        if (out_path && out_path[0]) {
            int64_t wr = p10_write_all_file(out_path, body_ptr, body_len);
            if (decoded) free(decoded);
            free(raw);
            if (wr < 0) return "ERR:write";
            size_t op = 0;
            op = p10_append(err_buf, op, sizeof(err_buf), "OK:200:");
            op = p10_append_u64(err_buf, op, sizeof(err_buf), (u64)wr);
            return err_buf;
        } else {
            size_t ret_cap = body_len;
            if (ret_cap > 262144u) ret_cap = 262144u;
            char *out = p10_buf_ensure(ret_cap + 16u);
            if (!out) { if (decoded) free(decoded); free(raw); return "ERR:oom"; }
            memcpy(out, "OK:200:", 7);
            if (ret_cap > 0) memcpy(out + 7, body_ptr, ret_cap);
            out[7 + ret_cap] = '\0';
            if (decoded) free(decoded);
            free(raw);
            return out;
        }
    }
    return "ERR:too_many_redirects";
}

/* ---- Pure-integer RFC 1952 gzip + RFC 1951 DEFLATE inflater -------------- */

typedef struct {
    const uint8_t *src;
    size_t         len;
    size_t         pos;
    uint32_t       bitbuf;
    int            bitcnt;
} p10_br_t;

typedef struct {
    int count[16];
    int first[16];
    int sym[320];
    int nsym;
} p10_huff_t;

static uint32_t p10_crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static bool p10_br_need(p10_br_t *br, int n) {
    while (br->bitcnt < n) {
        if (br->pos >= br->len) return false;
        br->bitbuf |= ((uint32_t)br->src[br->pos++]) << br->bitcnt;
        br->bitcnt += 8;
    }
    return true;
}

static int p10_br_bits(p10_br_t *br, int n) {
    if (n == 0) return 0;
    if (!p10_br_need(br, n)) return -1;
    int v = (int)(br->bitbuf & ((1u << n) - 1u));
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return v;
}

static void p10_br_align(p10_br_t *br) {
    int drop = br->bitcnt & 7;
    if (drop > 0) {
        br->bitbuf >>= drop;
        br->bitcnt -= drop;
    }
}

static bool p10_huff_build(p10_huff_t *ht, const int *lens, int n) {
    int offs[16];
    memset(ht, 0, sizeof(*ht));
    if (n > 320) return false;
    for (int i = 0; i < n; i++) {
        if (lens[i] < 0 || lens[i] > 15) return false;
        ht->count[lens[i]]++;
    }
    ht->count[0] = 0;
    int left = 1;
    int code = 0;
    for (int len = 1; len <= 15; len++) {
        left <<= 1;
        left -= ht->count[len];
        if (left < 0) return false;
        ht->first[len] = code;
        code = (code + ht->count[len]) << 1;
    }
    offs[1] = 0;
    for (int len = 1; len < 15; len++) {
        offs[len + 1] = offs[len] + ht->count[len];
    }
    for (int sym = 0; sym < n; sym++) {
        int l = lens[sym];
        if (l != 0) {
            ht->sym[offs[l]++] = sym;
        }
    }
    ht->nsym = n;
    return true;
}

static int p10_huff_decode(p10_br_t *br, const p10_huff_t *ht) {
    int code = 0;
    int idx = 0;
    for (int len = 1; len <= 15; len++) {
        int bit = p10_br_bits(br, 1);
        if (bit < 0) return -1;
        code |= bit;
        int cnt = ht->count[len];
        if (code - cnt < ht->first[len]) {
            return ht->sym[idx + (code - ht->first[len])];
        }
        idx += cnt;
        code <<= 1;
    }
    return -1;
}

static bool p10_inflate_block_codes(p10_br_t *br, const p10_huff_t *lit, const p10_huff_t *dist,
                                    uint8_t *out, size_t ocap, size_t *opos) {
    static const int lbase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const int lext[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const int dbase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const int dext[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    for (;;) {
        int sym = p10_huff_decode(br, lit);
        if (sym < 0) return false;
        if (sym < 256) {
            if (*opos >= ocap) return false;
            out[(*opos)++] = (uint8_t)sym;
        } else if (sym == 256) {
            return true;
        } else {
            int li = sym - 257;
            if (li < 0 || li >= 29) return false;
            int ex = p10_br_bits(br, lext[li]);
            if (ex < 0) return false;
            size_t mlen = (size_t)(lbase[li] + ex);
            int dsym = p10_huff_decode(br, dist);
            if (dsym < 0 || dsym >= 30) return false;
            int dex = p10_br_bits(br, dext[dsym]);
            if (dex < 0) return false;
            size_t mdist = (size_t)(dbase[dsym] + dex);
            if (mdist == 0 || mdist > *opos || *opos + mlen > ocap) return false;
            for (size_t k = 0; k < mlen; k++) {
                out[*opos] = out[*opos - mdist];
                (*opos)++;
            }
        }
    }
}

static bool p10_gunzip(const uint8_t *gz, size_t gz_len,
                       uint8_t **out_buf, size_t *out_len, size_t max_out) {
    if (gz_len < 18 || gz[0] != 0x1fu || gz[1] != 0x8bu || gz[2] != 0x08u) return false;
    uint8_t flg = gz[3];
    size_t pos = 10;
    if (flg & 0x04u) { /* FEXTRA */
        if (pos + 2 > gz_len) return false;
        size_t xlen = (size_t)gz[pos] | ((size_t)gz[pos + 1] << 8);
        pos += 2 + xlen;
    }
    if (flg & 0x08u) { /* FNAME */
        while (pos < gz_len && gz[pos] != 0) pos++;
        pos++;
    }
    if (flg & 0x10u) { /* FCOMMENT */
        while (pos < gz_len && gz[pos] != 0) pos++;
        pos++;
    }
    if (flg & 0x02u) { /* FHCRC */
        pos += 2;
    }
    if (pos + 8 >= gz_len) return false;

    size_t dlen = gz_len - 8;
    uint32_t exp_crc = (uint32_t)gz[dlen] | ((uint32_t)gz[dlen + 1] << 8) |
                       ((uint32_t)gz[dlen + 2] << 16) | ((uint32_t)gz[dlen + 3] << 24);
    uint32_t exp_isize = (uint32_t)gz[dlen + 4] | ((uint32_t)gz[dlen + 5] << 8) |
                         ((uint32_t)gz[dlen + 6] << 16) | ((uint32_t)gz[dlen + 7] << 24);

    size_t ocap = (exp_isize > 0 && exp_isize <= max_out) ? (size_t)exp_isize : 262144u;
    if (ocap > max_out) ocap = max_out;
    uint8_t *out = (uint8_t *)malloc(ocap + 1u);
    if (!out) return false;
    size_t opos = 0;

    p10_br_t br;
    memset(&br, 0, sizeof(br));
    br.src = gz;
    br.len = dlen;
    br.pos = pos;

    static const int cl_order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    int bfinal = 0;
    while (!bfinal) {
        bfinal = p10_br_bits(&br, 1);
        int btype = p10_br_bits(&br, 2);
        if (bfinal < 0 || btype < 0) { free(out); return false; }

        if (btype == 0) {
            p10_br_align(&br);
            if (br.pos + 4 > br.len) { free(out); return false; }
            size_t len = (size_t)br.src[br.pos] | ((size_t)br.src[br.pos + 1] << 8);
            size_t nlen = (size_t)br.src[br.pos + 2] | ((size_t)br.src[br.pos + 3] << 8);
            br.pos += 4;
            if ((len ^ nlen) != 0xFFFFu || br.pos + len > br.len || opos + len > ocap) {
                /* Attempt single growth if output exceeded initial cap */
                if (ocap < max_out && opos + len <= max_out) {
                    size_t nc = opos + len + 65536u;
                    if (nc > max_out) nc = max_out;
                    uint8_t *nb = (uint8_t *)malloc(nc + 1u);
                    if (!nb) { free(out); return false; }
                    if (opos > 0) memcpy(nb, out, opos);
                    free(out);
                    out = nb;
                    ocap = nc;
                } else {
                    free(out);
                    return false;
                }
            }
            if ((len ^ nlen) != 0xFFFFu || br.pos + len > br.len) { free(out); return false; }
            memcpy(out + opos, br.src + br.pos, len);
            br.pos += len;
            opos += len;
        } else if (btype == 1) {
            int lit_lens[288], dist_lens[32];
            for (int i = 0; i <= 143; i++) lit_lens[i] = 8;
            for (int i = 144; i <= 255; i++) lit_lens[i] = 9;
            for (int i = 256; i <= 279; i++) lit_lens[i] = 7;
            for (int i = 280; i <= 287; i++) lit_lens[i] = 8;
            for (int i = 0; i < 32; i++) dist_lens[i] = 5;
            p10_huff_t lh, dh;
            if (!p10_huff_build(&lh, lit_lens, 288) || !p10_huff_build(&dh, dist_lens, 32) ||
                !p10_inflate_block_codes(&br, &lh, &dh, out, ocap, &opos)) {
                free(out);
                return false;
            }
        } else if (btype == 2) {
            int hlit_b = p10_br_bits(&br, 5);
            int hdist_b = p10_br_bits(&br, 5);
            int hclen_b = p10_br_bits(&br, 4);
            if (hlit_b < 0 || hdist_b < 0 || hclen_b < 0) { free(out); return false; }
            int hlit = hlit_b + 257;
            int hdist = hdist_b + 1;
            int hclen = hclen_b + 4;
            if (hlit > 286 || hdist > 30) { free(out); return false; }
            int cl_lens[19];
            memset(cl_lens, 0, sizeof(cl_lens));
            for (int i = 0; i < hclen; i++) {
                int v = p10_br_bits(&br, 3);
                if (v < 0) { free(out); return false; }
                cl_lens[cl_order[i]] = v;
            }
            p10_huff_t clh;
            if (!p10_huff_build(&clh, cl_lens, 19)) { free(out); return false; }
            int lens[320];
            memset(lens, 0, sizeof(lens));
            int i = 0;
            int total = hlit + hdist;
            while (i < total) {
                int sym = p10_huff_decode(&br, &clh);
                if (sym < 0) { free(out); return false; }
                if (sym < 16) {
                    lens[i++] = sym;
                } else if (sym == 16) {
                    if (i == 0) { free(out); return false; }
                    int rep_b = p10_br_bits(&br, 2);
                    if (rep_b < 0) { free(out); return false; }
                    int rep = 3 + rep_b;
                    int prev = lens[i - 1];
                    while (rep-- > 0) {
                        if (i >= total) { free(out); return false; }
                        lens[i++] = prev;
                    }
                } else if (sym == 17) {
                    int rep_b = p10_br_bits(&br, 3);
                    if (rep_b < 0) { free(out); return false; }
                    int rep = 3 + rep_b;
                    while (rep-- > 0) {
                        if (i >= total) { free(out); return false; }
                        lens[i++] = 0;
                    }
                } else if (sym == 18) {
                    int rep_b = p10_br_bits(&br, 7);
                    if (rep_b < 0) { free(out); return false; }
                    int rep = 11 + rep_b;
                    while (rep-- > 0) {
                        if (i >= total) { free(out); return false; }
                        lens[i++] = 0;
                    }
                } else {
                    free(out);
                    return false;
                }
            }
            p10_huff_t lh, dh;
            if (!p10_huff_build(&lh, lens, hlit) || !p10_huff_build(&dh, lens + hlit, hdist) ||
                !p10_inflate_block_codes(&br, &lh, &dh, out, ocap, &opos)) {
                free(out);
                return false;
            }
        } else {
            free(out);
            return false;
        }
    }

    uint32_t got_crc = p10_crc32_ieee(out, opos);
    if (got_crc != exp_crc || (uint32_t)(opos & 0xFFFFFFFFu) != exp_isize) {
        free(out);
        return false;
    }
    *out_buf = out;
    *out_len = opos;
    return true;
}

static int64_t p10_octal_parse(const uint8_t *buf, size_t n) {
    int64_t v = 0;
    size_t i = 0;
    while (i < n && (buf[i] == ' ' || buf[i] == '\0')) i++;
    for (; i < n && buf[i] != '\0' && buf[i] != ' '; i++) {
        if (buf[i] < '0' || buf[i] > '7') return -1;
        v = (v << 3) | (int64_t)(buf[i] - '0');
    }
    return v;
}

static bool p10_tar_name_safe(const char *name) {
    if (!name || !name[0]) return false;
    if (name[0] == '/') return false;
    size_t n = strlen(name);
    if (n > 255) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '\\' || c < 0x20u || c == 0x7fu) return false;
        if (name[i] == '.' && name[i + 1] == '.' &&
            (i == 0 || name[i - 1] == '/') &&
            (name[i + 2] == '\0' || name[i + 2] == '/')) {
            return false;
        }
    }
    return true;
}

static void p10_mkdir_parents(const char *full_path) {
    char tmp[512];
    size_t n = strlen(full_path);
    if (n >= sizeof(tmp)) return;
    memcpy(tmp, full_path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)tmp, 0755);
            tmp[i] = '/';
        }
    }
}

/* Extract a `.tar.gz` (RFC 1952/1951) or uncompressed `.tar` (POSIX ustar)
 * archive into dest_dir. Rejects absolute paths, `..`, backslashes, symlinks,
 * hardlinks, devices, oversized entries, and CRC/ISIZE mismatches.
 * Returns number of extracted regular files, or -1 on error. */
int64_t yam_pal_p10_extract_archive(const char *archive_path, const char *dest_dir) {
    if (!archive_path || !archive_path[0] || !dest_dir || !dest_dir[0]) return -1;
    size_t raw_len = 0;
    uint8_t *raw = (uint8_t *)p10_slurp(archive_path, 8u * 1024u * 1024u, &raw_len);
    if (!raw || raw_len < 18u) { if (raw) free(raw); return -1; }

    uint8_t *tar = raw;
    size_t tar_len = raw_len;
    uint8_t *gunzipped = NULL;
    if (raw_len >= 18u && raw[0] == 0x1fu && raw[1] == 0x8bu && raw[2] == 0x08u) {
        if (!p10_gunzip(raw, raw_len, &gunzipped, &tar_len, 16u * 1024u * 1024u)) {
            free(raw);
            return -1;
        }
        tar = gunzipped;
    }
    if (tar_len < 512u) {
        if (gunzipped) free(gunzipped);
        free(raw);
        return -1;
    }

    int64_t files = 0;
    size_t total_written = 0;
    size_t off = 0;
    char full[512];
    char entry_name[260];

    while (off + 512u <= tar_len) {
        const uint8_t *hdr = tar + off;
        bool all_zero = true;
        for (size_t k = 0; k < 512u; k++) {
            if (hdr[k] != 0) { all_zero = false; break; }
        }
        if (all_zero) break;

        int64_t size = p10_octal_parse(hdr + 124, 12);
        if (size < 0 || size > 4 * 1024 * 1024) goto fail;
        size_t padded = (((size_t)size + 511u) / 512u) * 512u;
        if (off + 512u + padded > tar_len) goto fail;

        uint8_t tf = hdr[156];
        if (tf == 'x' || tf == 'g') {
            off += 512u + padded;
            continue;
        }
        if (tf != '\0' && tf != '0' && tf != '5') {
            /* Refuse symlinks, hardlinks, FIFOs, char/block devices. */
            goto fail;
        }

        size_t pfx_len = 0;
        while (pfx_len < 155 && hdr[345 + pfx_len] != '\0') pfx_len++;
        size_t nam_len = 0;
        while (nam_len < 100 && hdr[nam_len] != '\0') nam_len++;
        size_t ep = 0;
        if (pfx_len > 0) {
            if (pfx_len + 1 + nam_len >= sizeof(entry_name)) goto fail;
            memcpy(entry_name, hdr + 345, pfx_len);
            ep = pfx_len;
            entry_name[ep++] = '/';
        } else if (nam_len >= sizeof(entry_name)) {
            goto fail;
        }
        memcpy(entry_name + ep, hdr, nam_len);
        entry_name[ep + nam_len] = '\0';

        if (!p10_tar_name_safe(entry_name)) goto fail;
        size_t dl = strlen(dest_dir);
        size_t el = strlen(entry_name);
        if (dl + 1 + el + 1 >= sizeof(full)) goto fail;
        memcpy(full, dest_dir, dl);
        full[dl] = '/';
        memcpy(full + dl + 1, entry_name, el + 1);

        if (tf == '5') {
            p10_mkdir_parents(full);
            (void)syscall2(SYS_MKDIR, (u64)(uintptr_t)full, 0755);
        } else {
            total_written += (size_t)size;
            if (total_written > 16u * 1024u * 1024u) goto fail;
            p10_mkdir_parents(full);
            if (p10_write_all_file(full, tar + off + 512u, (size_t)size) < 0) goto fail;
            files++;
        }
        off += 512u + padded;
    }

    if (gunzipped) free(gunzipped);
    free(raw);
    return files;

fail:
    if (gunzipped) free(gunzipped);
    free(raw);
    return -1;
}
