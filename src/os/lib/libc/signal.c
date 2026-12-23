/* ============================================================================
 * YamKernel — POSIX signal (User-Space libc)
 * ============================================================================ */
#include "signal.h"
#include "errno.h"
#include "unistd.h"

__attribute__((naked)) static void __yam_sigreturn_trampoline(void) {
    __asm__ volatile(
        "mov %0, %%rax\n\t"
        "syscall\n\t"
        :
        : "i"(SYS_SIGRETURN)
    );
}

int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact) {
    yam_sigaction_t yact, yold;
    yam_sigaction_t *pact = NULL;
    yam_sigaction_t *pold = NULL;

    if (act) {
        yact.sa_handler = (u64)act->sa_handler;
        yact.sa_mask = (u64)act->sa_mask;
        yact.sa_flags = (u32)act->sa_flags | SA_RESTORER;
        yact._pad = 0;
        yact.sa_sigaction = (u64)act->sa_sigaction;
        yact.sa_restorer = (u64)__yam_sigreturn_trampoline;
        pact = &yact;
    }
    
    if (oldact) {
        pold = &yold;
    }

    int rc = (int)syscall3(SYS_SIGACTION, (u64)signum, (u64)pact, (u64)pold);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }

    if (oldact) {
        oldact->sa_handler = (void (*)(int))yold.sa_handler;
        oldact->sa_mask = (sigset_t)yold.sa_mask;
        oldact->sa_flags = (int)yold.sa_flags;
        oldact->sa_sigaction = (void (*)(int, siginfo_t *, void *))yold.sa_sigaction;
    }

    return 0;
}

void (*signal(int signum, void (*handler)(int)))(int) {
    struct sigaction act, old;
    act.sa_handler = handler;
    act.sa_mask = 0;
    act.sa_flags = SA_RESTART;
    
    if (sigaction(signum, &act, &old) < 0) {
        return SIG_ERR;
    }
    return old.sa_handler;
}

int raise(int sig) {
    return kill(getpid(), sig);
}

int sigemptyset(sigset_t *set) {
    if (set) *set = 0;
    return 0;
}

int sigfillset(sigset_t *set) {
    if (set) *set = ~0UL;
    return 0;
}

int sigaddset(sigset_t *set, int signum) {
    if (set && signum > 0 && signum < 32) {
        *set |= (1UL << signum);
        return 0;
    }
    errno = EINVAL;
    return -1;
}

int sigdelset(sigset_t *set, int signum) {
    if (set && signum > 0 && signum < 32) {
        *set &= ~(1UL << signum);
        return 0;
    }
    errno = EINVAL;
    return -1;
}

int sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    u64 kset = 0, kold = 0;
    if (set) kset = (u64)*set;
    i64 rc = (i64)syscall3(SYS_SIGPROCMASK, (u64)how,
                           set ? (u64)&kset : 0,
                           oldset ? (u64)&kold : 0);
    if (rc < 0) {
        __yam_errno_ret((long)rc);
        return -1;
    }
    if (oldset) *oldset = (sigset_t)kold;
    return 0;
}

int sigaltstack(const stack_t *ss, stack_t *old_ss) {
    yam_stack_t yss, yold;
    if (ss) {
        yss.ss_sp = (u64)ss->ss_sp;
        yss.ss_flags = ss->ss_flags;
        yss._pad = 0;
        yss.ss_size = (u64)ss->ss_size;
    }
    i64 rc = (i64)syscall2(SYS_SIGALTSTACK,
                           ss ? (u64)&yss : 0,
                           old_ss ? (u64)&yold : 0);
    if (rc < 0) {
        errno = (int)(-rc);
        return -1;
    }
    if (old_ss) {
        old_ss->ss_sp = (void *)(usize)yold.ss_sp;
        old_ss->ss_flags = yold.ss_flags;
        old_ss->ss_size = (usize)yold.ss_size;
    }
    return 0;
}
