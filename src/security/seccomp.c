/* ============================================================================
 * YamKernel — Seccomp-lite per-task syscall sandbox
 * ============================================================================ */
#include "seccomp.h"
#include "audit.h"
#include <nexus/errno.h>
#include "lib/kprintf.h"
#include "lib/string.h"
#include "sched/sched.h"

extern void kpanic(const char *msg);

#define SECCOMP_ERRNO_DEFAULT EPERM

/* Syscalls allowed for every confined service: the normal Ring-3 runtime
 * surface used by libc/PAL (memory, fds, filesystem, sockets, IPC, threads,
 * signals, timers, epoll). Privileged/driver/admin calls are deliberately
 * absent: the default action is ERRNO(EPERM). */
static const u32 g_base_allowed[] = {
    SYS_WRITE, SYS_EXIT, SYS_GETPID, SYS_YIELD, SYS_SLEEPMS,
    SYS_OPEN, SYS_CLOSE, SYS_READ, SYS_WRITE_FD,
    SYS_MMAP, SYS_MUNMAP, SYS_PIPE, SYS_POLL,
    SYS_FORK, SYS_WAITPID, SYS_BRK, SYS_MPROTECT,
    SYS_CLOCK_GETTIME, SYS_GETRUSAGE,
    SYS_LSEEK, SYS_MKDIR, SYS_UNLINK, SYS_READDIR, SYS_CHDIR, SYS_GETCWD,
    SYS_SCHED_SETAFFINITY, SYS_SCHED_GETAFFINITY, SYS_FUTEX,
    SYS_KILL, SYS_GETPPID, SYS_DUP, SYS_DUP2, SYS_SCHED_INFO,
    SYS_CHANNEL_CREATE, SYS_CHANNEL_SEND, SYS_CHANNEL_RECV, SYS_CHANNEL_LOOKUP,
    SYS_CLIPBOARD_SET, SYS_CLIPBOARD_GET,
    SYS_OS_INFO, SYS_APP_REGISTER, SYS_APP_QUERY,
    SYS_SOCKET, SYS_BIND, SYS_CONNECT, SYS_LISTEN, SYS_ACCEPT,
    SYS_SENDTO, SYS_RECVFROM, SYS_SPAWN,
    SYS_STAT, SYS_FSTAT, SYS_FTRUNCATE, SYS_RENAME,
    SYS_OPENAT, SYS_FSTATAT, SYS_MKDIRAT, SYS_UNLINKAT, SYS_RENAMEAT,
    SYS_THREAD_CREATE, SYS_THREAD_EXIT,
    SYS_SIGACTION, SYS_SIGPROCMASK, SYS_SIGRETURN,
    SYS_SELECT, SYS_FCNTL, SYS_EXECVE,
    SYS_EXIT_GROUP, SYS_SET_ROBUST_LIST, SYS_SIGALTSTACK,
    SYS_GETRLIMIT, SYS_SETRLIMIT, SYS_ARCH_PRCTL,
    SYS_MEM_INFO, SYS_MADVISE,
    SYS_SYMLINK, SYS_READLINK, SYS_LINK, SYS_CHMOD, SYS_CHOWN,
    SYS_FSYNC, SYS_FDATASYNC, SYS_FLOCK, SYS_LSTAT,
    SYS_SETXATTR, SYS_GETXATTR, SYS_LISTXATTR, SYS_REMOVEXATTR,
    SYS_SETSOCKOPT, SYS_GETSOCKOPT, SYS_SHUTDOWN,
    SYS_GETSOCKNAME, SYS_GETPEERNAME, SYS_ACCEPT4,
    SYS_EPOLL_CREATE1, SYS_EPOLL_CTL, SYS_EPOLL_WAIT,
    SYS_SENDFILE, SYS_GETUID,
    SYS_SOCKETPAIR, SYS_SENDMSG, SYS_RECVMSG,
    SYS_PREAD64, SYS_PWRITE64, SYS_MSYNC, SYS_UNAME,
    SYS_IOCTL, SYS_PTY_CTL, SYS_INOTIFY_CTL, SYS_PIDFD_CTL,
    SYS_PERSONALITY, SYS_JOB_CTL,
    SYS_STATVFS, SYS_UTIMENSAT, SYS_MKFIFO, SYS_WAITID,
    SYS_COPY_FILE_RANGE, SYS_SPLICE,
    SYS_AUDIT_LOG, /* append-only hash-chained audit records */
    SYS_SECCOMP_CTL, /* introspection only: SET/SEAL are refused once sealed */
};

static const u32 g_yamssh_extra[] = { SYS_SETUID, SYS_CAP_CTL };
static const u32 g_yamweb_extra[] = { SYS_SHM_CTL, SYS_YAMRING_SETUP, SYS_YAMRING_ENTER,
                                      SYS_YAMRING_CTL, SYS_SETUID };
static const u32 g_mtls_extra[] = { SYS_SETUID, SYS_AUDIT_LOG };
/* YamOS 1.1: guest runs on the base runtime + SYS_GUEST_CTL only; updater runs
 * on the base runtime surface only. The tunnel gateway adds shared-memory/ring
 * calls plus SYS_NET_CTL and SYS_YFW_CTL — syscall.c enforces narrow sub-op
 * allowlists (WireGuard-only WG_* ops and YFW ADD/DEL/TEST_PKT only) whenever
 * cur->seccomp.profile == YAM_SECCOMP_PROFILE_TUNNEL. */
static const u32 g_tunnel_extra[] = { SYS_SHM_CTL, SYS_YAMRING_SETUP, SYS_YAMRING_ENTER,
                                      SYS_YAMRING_CTL, SYS_SETUID, SYS_NET_CTL, SYS_YFW_CTL };
/* YamOS — yamguestd talks to the bounded VMware backdoor bridge
 * through SYS_GUEST_CTL only (no port I/O, no MMIO, no NET). */
static const u32 g_guest_extra[] = { SYS_GUEST_CTL };
/* YamOS — the Ring-3 lifecycle orchestrator (yamstackd) needs the
 * supervisor surface: cgroup control for worker units, read-only engine SHM
 * stats, and the YamFilter control plane for owner-tagged firewall rules
 * . Raw MMIO, /dev/mem, boot control
 * and network reconfiguration remain denied by the base profile. */
static const u32 g_orchestrator_extra[] = { SYS_CGROUP_CTL, SYS_SHM_CTL, SYS_YFW_CTL };
static const u32 g_ntpd_extra[] = { SYS_CLOCK_SETTIME };
static const u32 g_mailproxy_extra[] = { SYS_SHM_CTL, SYS_SETUID };

/* High-risk syscalls that are actively lethal inside a confined service. */
static const u32 g_kill_rules[] = {
    SYS_IOPORT_READ, SYS_IOPORT_WRITE, SYS_MAP_MMIO, SYS_PCI_CONFIG_READ,
    SYS_JIT_CAP, SYS_BOOT_CTL, SYS_NS_CTL, SYS_KEYRING_CTL,
};

static u64 g_allowed_total;
static u64 g_denied_total;
static u64 g_killed_total;
static u64 g_audited_total;

static void sec_bit_set(u64 bits[4], u32 nr) {
    if (nr < YAM_SECCOMP_NR_MAX) bits[nr >> 6] |= (1ULL << (nr & 63u));
}

static bool sec_bit_test(const u64 bits[4], u32 nr) {
    if (nr >= YAM_SECCOMP_NR_MAX) return false;
    return (bits[nr >> 6] & (1ULL << (nr & 63u))) != 0;
}

const char *seccomp_profile_name(u32 profile_id) {
    switch (profile_id) {
        case YAM_SECCOMP_PROFILE_STRICT:     return "strict";
        case YAM_SECCOMP_PROFILE_AUTHD:      return "authd";
        case YAM_SECCOMP_PROFILE_YAMSSH:     return "yamssh";
        case YAM_SECCOMP_PROFILE_YAMWEB:     return "yamweb";
        case YAM_SECCOMP_PROFILE_MTLS_ADMIN: return "mtls-admin";
        case YAM_SECCOMP_PROFILE_GUEST:      return "guest";
        case YAM_SECCOMP_PROFILE_UPDATER:    return "updater";
        case YAM_SECCOMP_PROFILE_TUNNEL:     return "tunnel";
        case YAM_SECCOMP_PROFILE_ORCHESTRATOR: return "orchestrator";
        case YAM_SECCOMP_PROFILE_NTPD:         return "ntpd";
        case YAM_SECCOMP_PROFILE_MAILPROXY:    return "mailproxy";
        default:                             return "none";
    }
}

u32 seccomp_profile_for_service(const char *name) {
    if (!name) return YAM_SECCOMP_PROFILE_NONE;
    if (strcmp(name, "authd") == 0) return YAM_SECCOMP_PROFILE_AUTHD;
    if (strcmp(name, "yamssh") == 0) return YAM_SECCOMP_PROFILE_YAMSSH;
    if (strcmp(name, "yamweb") == 0) return YAM_SECCOMP_PROFILE_YAMWEB;
    if (strcmp(name, "mtls-admin") == 0) return YAM_SECCOMP_PROFILE_MTLS_ADMIN;
    if (strcmp(name, "yamguestd") == 0) return YAM_SECCOMP_PROFILE_GUEST;
    if (strcmp(name, "spid3rwebd") == 0) return YAM_SECCOMP_PROFILE_UPDATER;
    if (strcmp(name, "yamtunnel") == 0) return YAM_SECCOMP_PROFILE_TUNNEL;
    if (strcmp(name, "yamstackd") == 0) return YAM_SECCOMP_PROFILE_ORCHESTRATOR;
    if (strcmp(name, "yamntpd") == 0) return YAM_SECCOMP_PROFILE_NTPD;
    if (strcmp(name, "yammail") == 0) return YAM_SECCOMP_PROFILE_MAILPROXY;
    return YAM_SECCOMP_PROFILE_NONE;
}

static bool seccomp_valid_act(u32 act) {
    return act == YAM_SECCOMP_ACT_ALLOW || act == YAM_SECCOMP_ACT_ERRNO ||
           act == YAM_SECCOMP_ACT_KILL || act == YAM_SECCOMP_ACT_AUDIT;
}

void seccomp_init(void) {
    g_allowed_total = g_denied_total = g_killed_total = g_audited_total = 0;
    kprintf("[SECCOMP] seccomp-lite sandbox core initialized (allow bitmap + ERRNO/KILL/AUDIT rules)\n");
}

static int seccomp_install(task_t *t, const u64 bits[4],
                           const yam_seccomp_rule_t *rules, u32 count,
                           u32 default_act, u32 flags, u32 profile_id) {
    if (!t) return -EINVAL;
    if (t->seccomp.sealed) return -EPERM;
    if (!seccomp_valid_act(default_act)) return -EINVAL;
    if (count > YAM_SECCOMP_MAX_RULES) return -EINVAL;
    if (count > 0 && !rules) return -EINVAL;
    if ((flags & YAM_SECCOMP_FLAG_SEAL) && !(flags & YAM_SECCOMP_FLAG_NNP) &&
        !t->seccomp.no_new_privs) {
        return -EPERM; /* sealing requires no_new_privs */
    }

    bool had_nnp = t->seccomp.no_new_privs != 0;
    memset(&t->seccomp, 0, sizeof(t->seccomp));
    for (u32 i = 0; i < 4; i++) t->seccomp.allow_bits[i] = bits ? bits[i] : 0;
    for (u32 i = 0; i < count; i++) {
        if (rules[i].nr >= YAM_SECCOMP_NR_MAX || !seccomp_valid_act(rules[i].action)) {
            return -EINVAL;
        }
        if (rules[i].action == YAM_SECCOMP_ACT_ALLOW) {
            sec_bit_set(t->seccomp.allow_bits, rules[i].nr);
            continue;
        }
        /* explicit non-ALLOW rule overrides any bitmap bit */
        u32 word = rules[i].nr >> 6;
        u32 bit = rules[i].nr & 63u;
        t->seccomp.allow_bits[word] &= ~(1ULL << bit);
        t->seccomp.rules[t->seccomp.rule_count] = rules[i];
        if (t->seccomp.rules[t->seccomp.rule_count].err == 0 &&
            rules[i].action == YAM_SECCOMP_ACT_ERRNO) {
            t->seccomp.rules[t->seccomp.rule_count].err = SECCOMP_ERRNO_DEFAULT;
        }
        t->seccomp.rule_count++;
    }
    t->seccomp.active = 1;
    t->seccomp.default_act = (u8)default_act;
    t->seccomp.profile = profile_id;
    t->seccomp.generation++;
    if (had_nnp || (flags & YAM_SECCOMP_FLAG_NNP)) t->seccomp.no_new_privs = 1;
    if (flags & YAM_SECCOMP_FLAG_SEAL) t->seccomp.sealed = 1;
    return 0;
}

int seccomp_set_rules(const yam_seccomp_rule_t *rules, u32 count, u32 default_act, u32 flags) {
    task_t *t = sched_current();
    if (!t) return -EINVAL;
    if (t->seccomp.sealed) {
        audit_log("SECCOMP_DENY", t->id, t->uid, "attempt to modify sealed policy");
        return -EPERM;
    }
    u64 bits[4] = { 0, 0, 0, 0 };
    for (u32 i = 0; i < count && rules; i++) {
        if (rules[i].action == YAM_SECCOMP_ACT_ALLOW && rules[i].nr < YAM_SECCOMP_NR_MAX) {
            sec_bit_set(bits, rules[i].nr);
        }
    }
    return seccomp_install(t, bits, rules, count, default_act, flags, YAM_SECCOMP_PROFILE_NONE);
}

int seccomp_apply_profile_to(task_t *t, u32 profile_id, u32 flags) {
    if (profile_id == YAM_SECCOMP_PROFILE_NONE) return -EINVAL;
    if (profile_id > YAM_SECCOMP_PROFILE_MAILPROXY) return -EINVAL;
    if (!t) return -EINVAL;

    u64 bits[4] = { 0, 0, 0, 0 };
    for (usize i = 0; i < sizeof(g_base_allowed) / sizeof(g_base_allowed[0]); i++) {
        sec_bit_set(bits, g_base_allowed[i]);
    }
    if (profile_id == YAM_SECCOMP_PROFILE_YAMSSH) {
        for (usize i = 0; i < sizeof(g_yamssh_extra) / sizeof(g_yamssh_extra[0]); i++) {
            sec_bit_set(bits, g_yamssh_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_YAMWEB) {
        for (usize i = 0; i < sizeof(g_yamweb_extra) / sizeof(g_yamweb_extra[0]); i++) {
            sec_bit_set(bits, g_yamweb_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_MTLS_ADMIN) {
        for (usize i = 0; i < sizeof(g_mtls_extra) / sizeof(g_mtls_extra[0]); i++) {
            sec_bit_set(bits, g_mtls_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_TUNNEL) {
        for (usize i = 0; i < sizeof(g_tunnel_extra) / sizeof(g_tunnel_extra[0]); i++) {
            sec_bit_set(bits, g_tunnel_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_GUEST) {
        for (usize i = 0; i < sizeof(g_guest_extra) / sizeof(g_guest_extra[0]); i++) {
            sec_bit_set(bits, g_guest_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_ORCHESTRATOR) {
        for (usize i = 0; i < sizeof(g_orchestrator_extra) / sizeof(g_orchestrator_extra[0]); i++) {
            sec_bit_set(bits, g_orchestrator_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_NTPD) {
        for (usize i = 0; i < sizeof(g_ntpd_extra) / sizeof(g_ntpd_extra[0]); i++) {
            sec_bit_set(bits, g_ntpd_extra[i]);
        }
    } else if (profile_id == YAM_SECCOMP_PROFILE_MAILPROXY) {
        for (usize i = 0; i < sizeof(g_mailproxy_extra) / sizeof(g_mailproxy_extra[0]); i++) {
            sec_bit_set(bits, g_mailproxy_extra[i]);
        }
    }
    /* YAM_SECCOMP_PROFILE_UPDATER runs on the base runtime surface only. */

    yam_seccomp_rule_t rules[YAM_SECCOMP_MAX_RULES];
    u32 n = 0;
    for (usize i = 0; i < sizeof(g_kill_rules) / sizeof(g_kill_rules[0]) &&
                     n < YAM_SECCOMP_MAX_RULES; i++) {
        rules[n].nr = g_kill_rules[i];
        rules[n].action = YAM_SECCOMP_ACT_KILL;
        rules[n].err = 0;
        rules[n]._pad = 0;
        n++;
    }

    /* Service profiles always run under no_new_privs and are sealed. */
    u32 eff_flags = flags | YAM_SECCOMP_FLAG_NNP | YAM_SECCOMP_FLAG_SEAL;
    int rc = seccomp_install(t, bits, rules, n, YAM_SECCOMP_ACT_ERRNO, eff_flags, profile_id);
    if (rc != 0) return rc;

    u32 allow_count = 0;
    for (u32 i = 0; i < YAM_SECCOMP_NR_MAX; i++) {
        if (sec_bit_test(bits, i)) allow_count++;
    }
    char msg[96];
    ksnprintf(msg, sizeof(msg), "profile=%s allow=%u kill_rules=%u sealed=1 nnp=1",
              seccomp_profile_name(profile_id), allow_count, n);
    if (t->id != 0) {
        kprintf_color(0xFF00DDFF, "[SECCOMP] profile applied: %s pid=%lu (%s)\n",
                      seccomp_profile_name(profile_id), t->id, msg);
        audit_log("SECCOMP_PROFILE", t->id, t->uid, msg);
    }
    return 0;
}

int seccomp_apply_profile(u32 profile_id, u32 flags) {
    task_t *t = sched_current();
    if (!t) return -EINVAL;
    return seccomp_apply_profile_to(t, profile_id, flags);
}

int seccomp_seal(void) {
    task_t *t = sched_current();
    if (!t) return -EINVAL;
    if (!t->seccomp.active) return -EINVAL;
    if (t->seccomp.sealed) return 0;
    if (!t->seccomp.no_new_privs) return -EPERM;
    t->seccomp.sealed = 1;
    audit_log("SECCOMP_SEAL", t->id, t->uid, "policy sealed");
    return 0;
}

int seccomp_set_no_new_privs(void) {
    task_t *t = sched_current();
    if (!t) return -EINVAL;
    t->seccomp.no_new_privs = 1;
    return 0;
}

void seccomp_get_info(yam_seccomp_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    task_t *t = sched_current();
    if (t) {
        out->active = t->seccomp.active;
        out->sealed = t->seccomp.sealed;
        out->default_act = t->seccomp.default_act;
        out->no_new_privs = t->seccomp.no_new_privs;
        out->rule_count = t->seccomp.rule_count;
        out->generation = t->seccomp.generation;
        out->profile = t->seccomp.profile;
    }
    out->allowed = g_allowed_total;
    out->denied = g_denied_total;
    out->killed = g_killed_total;
    out->audited = g_audited_total;
}

i64 seccomp_check_syscall(u64 nr) {
    task_t *t = sched_current();
    if (!t || !t->seccomp.active) return 0;

    /* Exit paths are always allowed so a confined task can terminate. */
    if (nr == SYS_EXIT || nr == SYS_EXIT_GROUP || nr == SYS_THREAD_EXIT) {
        g_allowed_total++;
        return 0;
    }

    u32 act = t->seccomp.default_act;
    i32 err = SECCOMP_ERRNO_DEFAULT;
    bool matched_rule = false;
    for (u32 i = 0; i < t->seccomp.rule_count; i++) {
        if (t->seccomp.rules[i].nr == (u32)nr) {
            act = t->seccomp.rules[i].action;
            err = t->seccomp.rules[i].err ? t->seccomp.rules[i].err : SECCOMP_ERRNO_DEFAULT;
            matched_rule = true;
            break;
        }
    }
    if (!matched_rule && nr < YAM_SECCOMP_NR_MAX && sec_bit_test(t->seccomp.allow_bits, (u32)nr)) {
        act = YAM_SECCOMP_ACT_ALLOW;
    }

    if (act == YAM_SECCOMP_ACT_ALLOW) {
        g_allowed_total++;
        return 0;
    }

    char msg[96];
    const char *act_name = act == YAM_SECCOMP_ACT_KILL ? "KILL" :
                           act == YAM_SECCOMP_ACT_AUDIT ? "AUDIT" : "ERRNO";
    ksnprintf(msg, sizeof(msg), "nr=%lu act=%s profile=%s",
              nr, act_name, seccomp_profile_name(t->seccomp.profile));

    if (act == YAM_SECCOMP_ACT_AUDIT) {
        g_audited_total++;
        audit_log("SECCOMP_AUDIT", t->id, t->uid, msg);
        kprintf_color(0xFFFFCC44, "[SECCOMP] AUDIT pid=%lu %s\n", t->id, msg);
        return 0;
    }
    if (act == YAM_SECCOMP_ACT_KILL) {
        g_killed_total++;
        audit_log("SECCOMP_KILL", t->id, t->uid, msg);
        kprintf_color(0xFFFF5555, "[SECCOMP] KILL pid=%lu %s\n", t->id, msg);
        t->pending_kill = 1;
        return -EPERM;
    }
    g_denied_total++;
    audit_log("SECCOMP_DENY", t->id, t->uid, msg);
    kprintf_color(0xFFFF5555, "[SECCOMP] DENY pid=%lu %s errno=%d\n", t->id, msg, err);
    return -(i64)err;
}

void seccomp_self_test(void) {
    task_t *t = sched_current();
    if (!t) return;
    task_seccomp_t saved = t->seccomp;
    volatile u8 saved_kill = t->pending_kill;

    u64 bits[4] = { 0, 0, 0, 0 };
    sec_bit_set(bits, SYS_GETPID);
    sec_bit_set(bits, SYS_WRITE);
    yam_seccomp_rule_t rules[2];
    memset(rules, 0, sizeof(rules));
    rules[0].nr = SYS_IOPORT_READ;
    rules[0].action = YAM_SECCOMP_ACT_ERRNO;
    rules[0].err = EPERM;
    rules[1].nr = SYS_MAP_MMIO;
    rules[1].action = YAM_SECCOMP_ACT_KILL;

    if (seccomp_install(t, bits, rules, 2, YAM_SECCOMP_ACT_ERRNO,
                        YAM_SECCOMP_FLAG_NNP | YAM_SECCOMP_FLAG_SEAL,
                        YAM_SECCOMP_PROFILE_STRICT) != 0) {
        kpanic("[SECCOMP] self-test: install failed");
    }
    if (seccomp_check_syscall(SYS_GETPID) != 0) {
        kpanic("[SECCOMP] self-test: allow-listed syscall denied");
    }
    if (seccomp_check_syscall(SYS_IOPORT_READ) != -EPERM) {
        kpanic("[SECCOMP] self-test: ERRNO rule did not return -EPERM");
    }
    if (seccomp_check_syscall(SYS_CLOCK_GETTIME) != -EPERM) {
        kpanic("[SECCOMP] self-test: default ERRNO did not deny unlisted syscall");
    }
    if (seccomp_set_rules(rules, 1, YAM_SECCOMP_ACT_ALLOW, 0) != -EPERM) {
        kpanic("[SECCOMP] self-test: sealed policy accepted relaxation");
    }
    if (seccomp_apply_profile(YAM_SECCOMP_PROFILE_AUTHD, 0) != -EPERM) {
        kpanic("[SECCOMP] self-test: sealed policy accepted profile replace");
    }
    (void)seccomp_check_syscall(SYS_MAP_MMIO);
    if (!t->pending_kill) {
        kpanic("[SECCOMP] self-test: KILL rule did not queue task kill");
    }

    t->pending_kill = saved_kill;
    t->seccomp = saved;

    /* Verify every service profile builds, allows its service-specific
     * syscalls and still denies unlisted privileged calls. */
    static const u32 service_profiles[] = {
        YAM_SECCOMP_PROFILE_AUTHD, YAM_SECCOMP_PROFILE_YAMSSH,
        YAM_SECCOMP_PROFILE_YAMWEB, YAM_SECCOMP_PROFILE_MTLS_ADMIN,
        YAM_SECCOMP_PROFILE_GUEST, YAM_SECCOMP_PROFILE_UPDATER,
        YAM_SECCOMP_PROFILE_TUNNEL, YAM_SECCOMP_PROFILE_ORCHESTRATOR,
        YAM_SECCOMP_PROFILE_NTPD, YAM_SECCOMP_PROFILE_MAILPROXY,
    };
    bool prof_ok = true;
    /* YamOS — the three new daemons must resolve to their own
     * sealed profiles by service name before any of them may spawn. */
    if (seccomp_profile_for_service("yamguestd") != YAM_SECCOMP_PROFILE_GUEST) prof_ok = false;
    if (seccomp_profile_for_service("spid3rwebd") != YAM_SECCOMP_PROFILE_UPDATER) prof_ok = false;
    if (seccomp_profile_for_service("yamtunnel") != YAM_SECCOMP_PROFILE_TUNNEL) prof_ok = false;
    if (seccomp_profile_for_service("yamstackd") != YAM_SECCOMP_PROFILE_ORCHESTRATOR) prof_ok = false;
    if (seccomp_profile_for_service("yamntpd") != YAM_SECCOMP_PROFILE_NTPD) prof_ok = false;
    if (seccomp_profile_for_service("yammail") != YAM_SECCOMP_PROFILE_MAILPROXY) prof_ok = false;
    for (usize i = 0; i < sizeof(service_profiles) / sizeof(service_profiles[0]) && prof_ok; i++) {
        u32 p = service_profiles[i];
        t->seccomp = saved; /* reset sealed state between synthetic test profiles */
        if (seccomp_apply_profile_to(t, p, 0) != 0) { prof_ok = false; break; }
        if (seccomp_check_syscall(SYS_MEM_RECLAIM) != -EPERM) prof_ok = false;
        if (seccomp_check_syscall(SYS_TPM_CTL) != -EPERM) prof_ok = false;
        if (seccomp_check_syscall(SYS_AUDIT_LOG) != 0) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_AUTHD &&
            seccomp_check_syscall(SYS_CHANNEL_CREATE) != 0) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_YAMSSH) {
            if (seccomp_check_syscall(SYS_SETUID) != 0) prof_ok = false;
            if (seccomp_check_syscall(SYS_CAP_CTL) != 0) prof_ok = false;
            if (seccomp_check_syscall(SYS_CHANNEL_CREATE) != 0) prof_ok = false;
        }
        if (p == YAM_SECCOMP_PROFILE_YAMWEB &&
            seccomp_check_syscall(SYS_SHM_CTL) != 0) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_MTLS_ADMIN &&
            seccomp_check_syscall(SYS_AUDIT_LOG) != 0) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_AUTHD &&
            seccomp_check_syscall(SYS_SETUID) != -EPERM) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_GUEST &&
            (seccomp_check_syscall(SYS_GUEST_CTL) != 0 ||
             seccomp_check_syscall(SYS_NET_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_SETUID) != -EPERM ||
             seccomp_check_syscall(SYS_IOPORT_READ) != -EPERM)) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_UPDATER &&
            (seccomp_check_syscall(SYS_SOCKET) != 0 ||
             seccomp_check_syscall(SYS_NET_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_CAP_CTL) != -EPERM)) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_TUNNEL &&
            (seccomp_check_syscall(SYS_SHM_CTL) != 0 ||
             seccomp_check_syscall(SYS_NET_CTL) != 0 ||
             seccomp_check_syscall(SYS_YFW_CTL) != 0 ||
             seccomp_check_syscall(SYS_CAP_CTL) != -EPERM)) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_ORCHESTRATOR &&
            (seccomp_check_syscall(SYS_CGROUP_CTL) != 0 ||
             seccomp_check_syscall(SYS_SHM_CTL) != 0 ||
             seccomp_check_syscall(SYS_BOOT_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_NET_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_MAP_MMIO) != -EPERM)) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_NTPD &&
            (seccomp_check_syscall(SYS_CLOCK_SETTIME) != 0 ||
             seccomp_check_syscall(SYS_SOCKET) != 0 ||
             seccomp_check_syscall(SYS_BOOT_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_CAP_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_MAP_MMIO) != -EPERM)) prof_ok = false;
        if (p == YAM_SECCOMP_PROFILE_MAILPROXY &&
            (seccomp_check_syscall(SYS_SHM_CTL) != 0 ||
             seccomp_check_syscall(SYS_SETUID) != 0 ||
             seccomp_check_syscall(SYS_SOCKET) != 0 ||
             seccomp_check_syscall(SYS_NET_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_BOOT_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_CAP_CTL) != -EPERM ||
             seccomp_check_syscall(SYS_MAP_MMIO) != -EPERM)) prof_ok = false;
        if (!prof_ok) break;
    }
    t->pending_kill = saved_kill;
    t->seccomp = saved;
    if (!prof_ok) kpanic("[SECCOMP] self-test: service profile matrix failed");

    kprintf_color(0xFF00FF88,
                  "[SECCOMP] seccomp-lite policy/seal self-test: PASS "
                  "(allow=ok errno=EPERM kill=queued sealed=irreversible "
                  "profiles=authd,yamssh,yamweb,mtls-admin,guest,updater,tunnel,orchestrator,ntpd,mailproxy)\n");
}
