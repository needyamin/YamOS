/* ============================================================================
 * YamOS Phase 8 — Ring-3 Red-Team Exploit, ASLR, W^X & Capability Test (-fPIE -pie)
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

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    u64 rsp_val = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp_val));
    printf("P8_PIE_ADDR main=0x%lx rsp=0x%lx\n",
           (unsigned long)(uintptr_t)&main, (unsigned long)rsp_val);

    int fail = 0;

    /* 1. Strict W^X: RWX mmap and W|X mprotect must fail with -1 (-EPERM) */
    i64 rwx = (i64)syscall6(SYS_MMAP, 0, 4096, PROT_R | PROT_W | PROT_X, MAP_PRIV | MAP_ANON, (u64)-1, 0);
    if (rwx != -1) {
        printf("P8_RT FAIL mmap RWX succeeded ptr=0x%lx\n", (unsigned long)rwx);
        fail++;
    } else {
        printf("P8_RT PASS wx_mmap_denied\n");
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
    }

    int afd = open("/var/log/audit.yamlog", O_WRONLY | O_CREAT | O_APPEND);
    if (afd >= 0) {
        printf("P8_RT FAIL userspace opened /var/log/audit.yamlog writable\n");
        close(afd);
        fail++;
    } else {
        printf("P8_RT PASS audit_write_denied\n");
    }

    /* 3. Unprivileged MMIO / I/O port access denied */
    i64 iop = (i64)syscall2(SYS_IOPORT_READ, 0x60, 1);
    i64 mmio = (i64)syscall3(SYS_MAP_MMIO, 0xFEC00000ULL, 0x500000000ULL, 4096);
    if (iop != -1 || mmio != -1) {
        printf("P8_RT FAIL mmio/ioport allowed iop=%ld mmio=%ld\n", (long)iop, (long)mmio);
        fail++;
    } else {
        printf("P8_RT PASS mmio_ioport_denied\n");
    }

    /* 4. Drop UID -> 1000 and prove setuid(0) escalation blocked */
    i64 su_drop = (i64)syscall2(SYS_SETUID, 1000, 1000);
    i64 uid_now = (i64)syscall0(SYS_GETUID);
    i64 su_esc = (i64)syscall2(SYS_SETUID, 0, 0);
    if (su_drop != 0 || uid_now != 1000 || su_esc != -1) {
        printf("P8_RT FAIL setuid escalation guard su_drop=%ld uid=%ld esc=%ld\n",
               (long)su_drop, (long)uid_now, (long)su_esc);
        fail++;
    } else {
        printf("P8_RT PASS uid_drop_and_esc_blocked\n");
    }

    /* 5. Capability attenuation & derivation-tree revocation */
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
        }
    }

    if (fail == 0) {
        printf("P8_REDTEAM PASS all=5\n");
        return 0;
    }
    printf("P8_REDTEAM FAIL errors=%d\n", fail);
    return 1;
}
