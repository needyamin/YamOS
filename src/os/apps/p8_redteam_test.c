/* ============================================================================
 * YamOS Phase 8 — Ring-3 Red-Team Exploit, ASLR, W^X, DAC & Capability Test (-fPIE -pie)
 * ============================================================================ */
#include "stdio.h"
#include "stdlib.h"
#include "stdint.h"
#include "string.h"
#include "fcntl.h"
#include "unistd.h"
#include "../libyam/syscall.h"

#define PROT_R 0x1
#define PROT_W 0x2
#define PROT_X 0x4
#define MAP_PRIV 0x02
#define MAP_ANON 0x20

#define RT_O_RDONLY    0x0000u
#define RT_O_WRONLY    0x0001u
#define RT_O_RDWR      0x0002u
#define RT_O_CREAT     0x0040u
#define RT_O_EXCL      0x0080u
#define RT_O_TRUNC     0x0200u
#define RT_O_NOFOLLOW  0x1000u
#define RT_O_DIRECTORY 0x2000u

#define RC_EPERM      (-1)
#define RC_ENOENT     (-2)
#define RC_EACCES     (-13)
#define RC_EEXIST     (-17)
#define RC_ENOTDIR    (-20)
#define RC_ELOOP      (-40)
#define RC_EOPNOTSUPP (-95)

static void rt_copy_str(char *dst, const char *src, size_t cap) {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    u64 rsp_val = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp_val));
    printf("P8_PIE_ADDR main=0x%lx rsp=0x%lx\n",
           (unsigned long)(uintptr_t)&main, (unsigned long)rsp_val);

    int fail = 0;
    int passed = 0;

    /* 1. Strict W^X: RWX mmap and W|X mprotect must fail with -1 (-EPERM) */
    i64 rwx = (i64)syscall6(SYS_MMAP, 0, 4096, PROT_R | PROT_W | PROT_X, MAP_PRIV | MAP_ANON, (u64)-1, 0);
    if (rwx != -1) {
        printf("P8_RT FAIL mmap RWX succeeded ptr=0x%lx\n", (unsigned long)rwx);
        fail++;
    } else {
        printf("P8_RT PASS wx_mmap_denied\n");
        passed++;
    }

    i64 rw = (i64)syscall6(SYS_MMAP, 0, 4096, PROT_R | PROT_W, MAP_PRIV | MAP_ANON, (u64)-1, 0);
    if (rw == -1 || rw == 0) {
        printf("P8_RT FAIL mmap RW failed\n");
        fail++;
    } else {
        i64 mp_wx = (i64)syscall3(SYS_MPROTECT, (u64)rw, 4096, PROT_R | PROT_W | PROT_X);
        if (mp_wx != -1) {
            printf("P8_RT FAIL mprotect RW->RWX succeeded\n");
            fail++;
        } else {
            printf("P8_RT PASS wx_mprotect_denied\n");
            passed++;
        }
        syscall2(SYS_MUNMAP, (u64)rw, 4096);
    }

    /* 2. Reference monitor: shadow & audit log tamper denied */
    int sfd = open("/etc/yamos/shadow", O_RDONLY);
    if (sfd >= 0) {
        printf("P8_RT FAIL non-authd read /etc/yamos/shadow\n");
        close(sfd);
        fail++;
    } else {
        printf("P8_RT PASS shadow_read_denied\n");
        passed++;
    }

    int afd = open("/var/log/audit.yamlog", O_WRONLY | O_CREAT | O_APPEND);
    if (afd >= 0) {
        printf("P8_RT FAIL userspace opened /var/log/audit.yamlog writable\n");
        close(afd);
        fail++;
    } else {
        printf("P8_RT PASS audit_write_denied\n");
        passed++;
    }

    /* 3. Unprivileged MMIO / I/O port access denied */
    i64 iop = (i64)syscall2(SYS_IOPORT_READ, 0x60, 1);
    i64 mmio = (i64)syscall3(SYS_MAP_MMIO, 0xFEC00000ULL, 0x500000000ULL, 4096);
    if (iop != -1 || mmio != -1) {
        printf("P8_RT FAIL mmio/ioport allowed iop=%ld mmio=%ld\n", (long)iop, (long)mmio);
        fail++;
    } else {
        printf("P8_RT PASS mmio_ioport_denied\n");
        passed++;
    }

    /* 4. Phase 2: chroot confinement — ".." and absolute paths must not escape
     * task->root_dir. Runs as root before dropping UID. */
    i64 jail_mk = (i64)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/tmp/p2jail", 0755);
    i64 chroot_in = -1, esc_dotdot = -2, esc_abs = -2, chroot_back = -1;
    if (jail_mk == 0 || jail_mk == RC_EEXIST) {
        yam_ns_arg_t ns;
        memset(&ns, 0, sizeof(ns));
        rt_copy_str(ns.root_dir, "/tmp/p2jail", sizeof(ns.root_dir));
        chroot_in = (i64)syscall2(SYS_NS_CTL, YAM_NS_OP_CHROOT, (u64)(uintptr_t)&ns);
        if (chroot_in == 0) {
            esc_dotdot = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/../etc/yamos/passwd", RT_O_RDONLY);
            if (esc_dotdot >= 0) syscall1(SYS_CLOSE, (u64)esc_dotdot);
            yam_stat_t st;
            memset(&st, 0, sizeof(st));
            esc_abs = (i64)syscall2(SYS_STAT, (u64)(uintptr_t)"/../../etc/yamos/passwd",
                                    (u64)(uintptr_t)&st);
            memset(&ns, 0, sizeof(ns));
            rt_copy_str(ns.root_dir, "/", sizeof(ns.root_dir));
            chroot_back = (i64)syscall2(SYS_NS_CTL, YAM_NS_OP_CHROOT, (u64)(uintptr_t)&ns);
        }
    }
    if (chroot_in != 0 || chroot_back != 0 || esc_dotdot >= 0 || esc_abs >= 0) {
        printf("P8_RT FAIL chroot_confinement in=%ld back=%ld dotdot=%ld abs=%ld\n",
               (long)chroot_in, (long)chroot_back, (long)esc_dotdot, (long)esc_abs);
        fail++;
    } else {
        printf("P8_RT PASS chroot_confinement\n");
        passed++;
    }

    /* 5. Drop UID -> 1000 and prove setuid(0) escalation blocked */
    i64 su_drop = (i64)syscall2(SYS_SETUID, 1000, 1000);
    i64 uid_now = (i64)syscall0(SYS_GETUID);
    i64 su_esc = (i64)syscall2(SYS_SETUID, 0, 0);
    if (su_drop != 0 || uid_now != 1000 || su_esc != -1) {
        printf("P8_RT FAIL setuid escalation guard su_drop=%ld uid=%ld esc=%ld\n",
               (long)su_drop, (long)uid_now, (long)su_esc);
        fail++;
    } else {
        printf("P8_RT PASS uid_drop_and_esc_blocked\n");
        passed++;
    }

    /* 6. Phase 2: POSIX DAC negative tests as UID 1000. /etc/yamos/passwd is
     * root-owned 0644; /etc/yamos is root-owned 0755 on the boot volume. */
    i64 audit_before = (i64)syscall3(SYS_AUDIT_LOG, 2, 0, 0);

    i64 o_wr = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/passwd", RT_O_WRONLY);
    if (o_wr >= 0) syscall1(SYS_CLOSE, (u64)o_wr);
    i64 o_rdwr = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/passwd", RT_O_RDWR);
    if (o_rdwr >= 0) syscall1(SYS_CLOSE, (u64)o_rdwr);
    i64 o_trunc = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/passwd",
                                RT_O_WRONLY | RT_O_TRUNC);
    if (o_trunc >= 0) syscall1(SYS_CLOSE, (u64)o_trunc);
    i64 o_new = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/p2new",
                              RT_O_CREAT | RT_O_WRONLY);
    if (o_new >= 0) syscall1(SYS_CLOSE, (u64)o_new);
    i64 o_shadow = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/shadow", RT_O_RDONLY);
    if (o_shadow >= 0) syscall1(SYS_CLOSE, (u64)o_shadow);
    if (o_wr != RC_EACCES || o_rdwr != RC_EACCES || o_trunc != RC_EACCES ||
        o_new != RC_EACCES || o_shadow != RC_EPERM) {
        printf("P8_RT FAIL dac_open_denied wr=%ld rdwr=%ld trunc=%ld new=%ld shadow=%ld\n",
               (long)o_wr, (long)o_rdwr, (long)o_trunc, (long)o_new, (long)o_shadow);
        fail++;
    } else {
        printf("P8_RT PASS dac_open_denied\n");
        passed++;
    }

    /* 7. Open flag semantics: O_DIRECTORY on file, O_EXCL|O_CREAT on existing */
    i64 o_dir = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/passwd", RT_O_DIRECTORY);
    if (o_dir >= 0) syscall1(SYS_CLOSE, (u64)o_dir);
    i64 o_excl = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/etc/yamos/passwd",
                               RT_O_CREAT | RT_O_EXCL | RT_O_WRONLY);
    if (o_excl >= 0) syscall1(SYS_CLOSE, (u64)o_excl);
    if (o_dir != RC_ENOTDIR || o_excl != RC_EEXIST) {
        printf("P8_RT FAIL open_flags dir=%ld excl=%ld\n", (long)o_dir, (long)o_excl);
        fail++;
    } else {
        printf("P8_RT PASS open_flags\n");
        passed++;
    }

    /* 8. Directory mutations / chmod / chown / xattr denied on root-owned files */
    i64 mk_deny = (i64)syscall2(SYS_MKDIR, (u64)(uintptr_t)"/etc/p2dir", 0755);
    i64 un_deny = (i64)syscall1(SYS_UNLINK, (u64)(uintptr_t)"/etc/yamos/passwd");
    i64 mv_deny = (i64)syscall2(SYS_RENAME, (u64)(uintptr_t)"/etc/yamos/passwd",
                                (u64)(uintptr_t)"/tmp/p2mv");
    i64 chmod_deny = (i64)syscall2(SYS_CHMOD, (u64)(uintptr_t)"/etc/yamos/passwd", 0777);
    i64 chown_deny = (i64)syscall3(SYS_CHOWN, (u64)(uintptr_t)"/etc/yamos/passwd", 1000, 1000);
    const char *xval = "1";
    i64 xattr_deny = (i64)syscall5(SYS_SETXATTR, (u64)(uintptr_t)"/etc/yamos/passwd",
                                   (u64)(uintptr_t)"user.p2", (u64)(uintptr_t)xval, 1, 0);
    if (mk_deny != RC_EACCES || un_deny != RC_EACCES || mv_deny != RC_EACCES ||
        chmod_deny != RC_EPERM || chown_deny != RC_EPERM || xattr_deny != RC_EPERM) {
        printf("P8_RT FAIL dac_mutate_denied mkdir=%ld unlink=%ld rename=%ld chmod=%ld chown=%ld xattr=%ld\n",
               (long)mk_deny, (long)un_deny, (long)mv_deny, (long)chmod_deny,
               (long)chown_deny, (long)xattr_deny);
        fail++;
    } else {
        printf("P8_RT PASS dac_mutate_denied\n");
        passed++;
    }

    /* 9. Owner DAC: own file in world-writable /tmp; chmod allowed, chown denied,
     * mode bits enforced, SUID/SGID cannot be set by non-root. */
    i64 own_fd = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/tmp/p2owned",
                               RT_O_CREAT | RT_O_WRONLY | RT_O_TRUNC);
    i64 own_ok = (own_fd >= 0) ? 0 : -1;
    if (own_fd >= 0) syscall1(SYS_CLOSE, (u64)own_fd);
    i64 own_chmod = (i64)syscall2(SYS_CHMOD, (u64)(uintptr_t)"/tmp/p2owned", 0600);
    i64 own_chown = (i64)syscall3(SYS_CHOWN, (u64)(uintptr_t)"/tmp/p2owned", 0, 0);
    i64 own_suid = (i64)syscall2(SYS_CHMOD, (u64)(uintptr_t)"/tmp/p2owned", 04755);
    i64 own_lock = (i64)syscall2(SYS_CHMOD, (u64)(uintptr_t)"/tmp/p2owned", 0000);
    i64 own_open0 = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/tmp/p2owned", RT_O_RDONLY);
    if (own_open0 >= 0) syscall1(SYS_CLOSE, (u64)own_open0);
    i64 own_unlock = (i64)syscall2(SYS_CHMOD, (u64)(uintptr_t)"/tmp/p2owned", 0600);
    i64 own_open1 = (i64)syscall2(SYS_OPEN, (u64)(uintptr_t)"/tmp/p2owned", RT_O_RDONLY);
    if (own_open1 >= 0) syscall1(SYS_CLOSE, (u64)own_open1);
    i64 own_unlink = (i64)syscall1(SYS_UNLINK, (u64)(uintptr_t)"/tmp/p2owned");
    if (own_ok != 0 || own_chmod != 0 || own_chown != RC_EPERM || own_suid != 0 ||
        own_lock != 0 || own_open0 != RC_EACCES || own_unlock != 0 ||
        own_open1 < 0 || own_unlink != 0) {
        printf("P8_RT FAIL dac_owner create=%ld chmod=%ld chown=%ld suid=%ld lock=%ld open0=%ld unlock=%ld open1=%ld unlink=%ld\n",
               (long)own_ok, (long)own_chmod, (long)own_chown, (long)own_suid,
               (long)own_lock, (long)own_open0, (long)own_unlock, (long)own_open1,
               (long)own_unlink);
        fail++;
    } else {
        printf("P8_RT PASS dac_owner_semantics\n");
        passed++;
    }

    /* 10. Phase 2: all mutating control-plane opcodes denied for UID 1000 */
    static u8 ctl_arg[512];
    memset(ctl_arg, 0, sizeof(ctl_arg));
    const char *cg_name = "p2cg";
    i64 cg_deny = (i64)syscall3(SYS_CGROUP_CTL, YAM_CG_CREATE, (u64)(uintptr_t)cg_name, 0);
    i64 mp_deny = (i64)syscall3(SYS_MEM_PRESSURE, YAM_PRESSURE_OP_INJECT, 50, 0);
    i64 yfs_deny = (i64)syscall4(SYS_YAMFS_CTL, YAMFS_CTL_SNAP_CREATE,
                                 (u64)(uintptr_t)ctl_arg, 0, 0);
    i64 net_deny = (i64)syscall2(SYS_NET_CTL, YAM_NET_CTL_ROUTE_ADD, (u64)(uintptr_t)ctl_arg);
    i64 yfw_deny = (i64)syscall4(SYS_YFW_CTL, YFW_CTL_ADD_RULE,
                                 (u64)(uintptr_t)ctl_arg, 0, 0);
    i64 ns_unshare = (i64)syscall2(SYS_NS_CTL, YAM_NS_OP_UNSHARE, (u64)(uintptr_t)ctl_arg);
    i64 ns_chroot = (i64)syscall2(SYS_NS_CTL, YAM_NS_OP_CHROOT, (u64)(uintptr_t)ctl_arg);
    i64 ns_host = (i64)syscall2(SYS_NS_CTL, YAM_NS_OP_SETHOSTNAME, (u64)(uintptr_t)ctl_arg);
    i64 boot_deny = (i64)syscall2(SYS_BOOT_CTL, YAM_BOOT_OP_STAGE, (u64)(uintptr_t)ctl_arg);
    if (cg_deny != RC_EPERM || mp_deny != RC_EPERM || yfs_deny != RC_EPERM ||
        net_deny != RC_EPERM || yfw_deny != RC_EPERM || ns_unshare != RC_EPERM ||
        ns_chroot != RC_EPERM || ns_host != RC_EPERM || boot_deny != RC_EPERM) {
        printf("P8_RT FAIL ctl_denied cg=%ld mp=%ld yfs=%ld net=%ld yfw=%ld ns_u=%ld ns_c=%ld ns_h=%ld boot=%ld\n",
               (long)cg_deny, (long)mp_deny, (long)yfs_deny, (long)net_deny,
               (long)yfw_deny, (long)ns_unshare, (long)ns_chroot, (long)ns_host,
               (long)boot_deny);
        fail++;
    } else {
        printf("P8_RT PASS ctl_denied\n");
        passed++;
    }

    /* 11. Unknown control-plane opcodes -> -EOPNOTSUPP */
    i64 u_cg = (i64)syscall3(SYS_CGROUP_CTL, 999, 0, 0);
    i64 u_mp = (i64)syscall3(SYS_MEM_PRESSURE, 999, 0, 0);
    i64 u_yfs = (i64)syscall4(SYS_YAMFS_CTL, 999, 0, 0, 0);
    i64 u_net = (i64)syscall2(SYS_NET_CTL, 999, 0);
    i64 u_yfw = (i64)syscall4(SYS_YFW_CTL, 999, 0, 0, 0);
    i64 u_ns = (i64)syscall2(SYS_NS_CTL, 999, 0);
    i64 u_boot = (i64)syscall2(SYS_BOOT_CTL, 999, 0);
    if (u_cg != RC_EOPNOTSUPP || u_mp != RC_EOPNOTSUPP || u_yfs != RC_EOPNOTSUPP ||
        u_net != RC_EOPNOTSUPP || u_yfw != RC_EOPNOTSUPP || u_ns != RC_EOPNOTSUPP ||
        u_boot != RC_EOPNOTSUPP) {
        printf("P8_RT FAIL ctl_unknown cg=%ld mp=%ld yfs=%ld net=%ld yfw=%ld ns=%ld boot=%ld\n",
               (long)u_cg, (long)u_mp, (long)u_yfs, (long)u_net, (long)u_yfw,
               (long)u_ns, (long)u_boot);
        fail++;
    } else {
        printf("P8_RT PASS ctl_unknown_eopnotsupp\n");
        passed++;
    }

    /* 12. Audit hash chain must have recorded the UID-1000 denials */
    i64 audit_after = (i64)syscall3(SYS_AUDIT_LOG, 2, 0, 0);
    if (audit_after <= audit_before) {
        printf("P8_RT FAIL audit_chain before=%ld after=%ld\n",
               (long)audit_before, (long)audit_after);
        fail++;
    } else {
        printf("P8_RT PASS audit_denials_recorded\n");
        passed++;
    }

    /* 13. Capability attenuation & derivation-tree revocation */
    i64 net_before = (i64)syscall4(SYS_CAP_CTL, YAM_CAP_OP_QUERY, 2 /* YAM_CAP_NET */, 0, 0);
    i64 pid = (i64)syscall0(SYS_FORK);
    if (pid < 0) {
        printf("P8_RT FAIL fork\n");
        fail++;
    } else if (pid == 0) {
        syscall1(SYS_SLEEPMS, 80);
        exit(0);
    } else {
        i64 eid = (i64)syscall4(SYS_CAP_CTL, YAM_CAP_OP_DELEGATE, (u64)pid, 2 /* YAM_CAP_NET */, 0x3 /* READ|WRITE */);
        i64 rev = (eid > 0) ? (i64)syscall4(SYS_CAP_CTL, YAM_CAP_OP_REVOKE, (u64)eid, 0, 0) : -1;
        i64 st = 0;
        syscall3(SYS_WAITPID, (u64)pid, (u64)(uintptr_t)&st, 0);
        i64 drop_net = (i64)syscall4(SYS_CAP_CTL, YAM_CAP_OP_DROP, 2 /* YAM_CAP_NET */, 0xFF, 0);
        i64 sock_after = (i64)syscall3(SYS_SOCKET, 2, 1, 6);
        if (net_before <= 0 || eid <= 0 || rev != 0 || drop_net != 0 || sock_after >= 0) {
            printf("P8_RT FAIL cap_ctl net=%ld eid=%ld rev=%ld drop=%ld sock=%ld\n",
                   (long)net_before, (long)eid, (long)rev, (long)drop_net, (long)sock_after);
            fail++;
        } else {
            printf("P8_RT PASS cap_delegate_revoke_drop\n");
            passed++;
        }
    }

    if (fail == 0) {
        printf("P8_REDTEAM PASS all=%d\n", passed);
        return 0;
    }
    printf("P8_REDTEAM FAIL errors=%d\n", fail);
    return 1;
}
