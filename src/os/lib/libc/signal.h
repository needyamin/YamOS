#ifndef _LIBC_SIGNAL_H
#define _LIBC_SIGNAL_H

#include <nexus/types.h>
#include "sys/types.h"
#include "../libyam/syscall.h"
#include "errno.h"

typedef int sig_atomic_t;
typedef unsigned long sigset_t;

typedef struct {
    int si_signo;
    int si_code;
    int si_errno;
    long si_band;
} siginfo_t;

typedef struct {
    void *ss_sp;
    int ss_flags;
    usize ss_size;
} stack_t;

struct sigaction {
    void (*sa_handler)(int);
    sigset_t sa_mask;
    int sa_flags;
    void (*sa_sigaction)(int, siginfo_t *, void *);
};

#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)
#define SIG_ERR ((void (*)(int))-1)

#define SIGHUP  1
#define SIGINT  2
#define SIGQUIT 3
#define SIGILL  4
#define SIGTRAP 5
#define SIGABRT 6
#define SIGBUS  7
#define SIGFPE  8
#define SIGKILL 9
#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGTERM 15
#define SIGSTOP 17
#define SIGCONT 18
#define SIGCHLD 20
#define SIGTTIN 21
#define SIGTSTP 22
#define SIGTTOU 23
#define SIGWINCH 28
#define SIGUSR1_ALT 30
#define SIGSTKSZ 8192
#define SA_SIGINFO  0x00000004
#define SA_RESTORER 0x04000000
#define SA_ONSTACK  0x08000000
#define SA_NODEFER  0x40000000
#define SA_RESTART  0x10000000

#define SS_ONSTACK  1
#define SS_DISABLE  2

#define SIG_BLOCK   0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2

typedef yam_mcontext_t mcontext_t;
typedef yam_ucontext_t ucontext_t;

int sigemptyset(sigset_t *set);
int sigfillset(sigset_t *set);
int sigaddset(sigset_t *set, int signum);
int sigdelset(sigset_t *set, int signum);
int sigprocmask(int how, const sigset_t *set, sigset_t *oldset);
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
void (*signal(int signum, void (*handler)(int)))(int);
int raise(int sig);
int sigaltstack(const stack_t *ss, stack_t *old_ss);
static inline int kill(pid_t pid, int sig) {
    return (int)__yam_errno_ret((long)syscall2(SYS_KILL, (u64)pid, (u64)sig));
}

#endif
