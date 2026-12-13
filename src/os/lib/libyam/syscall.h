#ifndef _YAM_SYSCALL_H
#define _YAM_SYSCALL_H

#include <nexus/types.h>

#define SYS_WRITE             1
#define SYS_EXIT              2
#define SYS_GETPID            3
#define SYS_YIELD             4
#define SYS_SLEEPMS           5
#define SYS_OPEN              6
#define SYS_CLOSE             7
#define SYS_READ              8
#define SYS_WRITE_FD          9
#define SYS_MMAP              10
#define SYS_MUNMAP            11
#define SYS_PIPE              12
#define SYS_POLL              13
#define SYS_FORK              14
#define SYS_WAITPID           15
#define SYS_BRK               16
#define SYS_MPROTECT          17
#define SYS_CLOCK_GETTIME     18
#define SYS_GETRUSAGE         19

/* 20-23 retired: Wayland surface syscalls removed with the compositor (Phase 2) */
#define SYS_LSEEK             24
#define SYS_MKDIR             25
#define SYS_UNLINK            26
#define SYS_READDIR           27
#define SYS_CHDIR             28
#define SYS_GETCWD            29

#define SYS_SCHED_SETAFFINITY 40
#define SYS_SCHED_GETAFFINITY 41
#define SYS_FUTEX             42
#define SYS_KILL              43
#define SYS_GETPPID           44
#define SYS_DUP               45
#define SYS_DUP2              46
#define SYS_SCHED_INFO        47

#define SYS_CHANNEL_SEND      60
#define SYS_CHANNEL_RECV      61
#define SYS_CHANNEL_LOOKUP    62
#define SYS_CLIPBOARD_SET     63
#define SYS_CLIPBOARD_GET     64
#define SYS_INSTALLER_STATUS  65
#define SYS_INSTALLER_REQUEST 66
#define SYS_OS_INFO           67
#define SYS_APP_REGISTER      68
#define SYS_APP_QUERY         69
#define SYS_SOCKET            70
#define SYS_BIND              71
#define SYS_CONNECT           72
#define SYS_LISTEN            73
#define SYS_ACCEPT            74
#define SYS_SENDTO            75
#define SYS_RECVFROM          76
#define SYS_SPAWN             77
#define SYS_STAT              78
#define SYS_FSTAT             79
#define SYS_FTRUNCATE         80
#define SYS_RENAME            81
#define SYS_OPENAT            82
#define SYS_FSTATAT           83
#define SYS_MKDIRAT           84
#define SYS_UNLINKAT          85
#define SYS_RENAMEAT          86
#define SYS_THREAD_CREATE     87
#define SYS_THREAD_EXIT       88
#define SYS_SIGACTION         89
#define SYS_SIGPROCMASK       90
#define SYS_SIGRETURN         91
/* Phase 3: Non-blocking I/O */
#define SYS_SELECT            92
#define SYS_FCNTL             93
#define SYS_EXECVE            94

#define YAM_OS_FLAG_VFS_SPAWN    (1u << 7)
#define YAM_OS_FLAG_THREADS      (1u << 8)
#define YAM_OS_FLAG_NONBLOCK_IO  (1u << 9)
#define YAM_OS_FLAG_PTHREAD_ABI  (1u << 10)  /* futex-backed mutex/cond/keys live */
#define YAM_OS_FLAG_SIGNALS      (1u << 11)  /* sigaction/sigprocmask wired */

/* Futex operation codes */
#define FUTEX_WAIT  0
#define FUTEX_WAKE  1
#define FUTEX_WAKE_PRIVATE  128
#define FUTEX_WAIT_PRIVATE  129

#ifndef YAM_STAT_T_DEFINED
#define YAM_STAT_T_DEFINED
typedef struct {
    u64 dev;
    u64 ino;
    u32 mode;
    u32 nlink;
    u32 uid;
    u32 gid;
    u64 rdev;
    i64 size;
    i64 blksize;
    i64 blocks;
    i64 atime;
    i64 mtime;
    i64 ctime;
} yam_stat_t;
#endif

#ifndef YAM_SIGACTION_T_DEFINED
#define YAM_SIGACTION_T_DEFINED
typedef struct {
    u64 sa_handler;
    u64 sa_mask;
    u32 sa_flags;
    u64 sa_sigaction;
} yam_sigaction_t;
#endif

#ifndef YAM_TIMESPEC_T_DEFINED
#define YAM_TIMESPEC_T_DEFINED
typedef struct {
    i64 tv_sec;
    i64 tv_nsec;
} yam_timespec_t;
#endif

#define YAM_CLOCK_REALTIME  0
#define YAM_CLOCK_MONOTONIC 1

static inline u64 syscall0(u64 num) {
    u64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num) : "rcx", "r11", "memory");
    return ret;
}

static inline u64 syscall1(u64 num, u64 arg1) {
    u64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num), "D"(arg1) : "rcx", "r11", "memory");
    return ret;
}

static inline u64 syscall2(u64 num, u64 arg1, u64 arg2) {
    u64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num), "D"(arg1), "S"(arg2) : "rcx", "r11", "memory");
    return ret;
}

static inline u64 syscall3(u64 num, u64 arg1, u64 arg2, u64 arg3) {
    u64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num), "D"(arg1), "S"(arg2), "d"(arg3) : "rcx", "r11", "memory");
    return ret;
}

static inline u64 syscall4(u64 num, u64 arg1, u64 arg2, u64 arg3, u64 arg4) {
    u64 ret;
    register u64 r10 __asm__("r10") = arg4;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num), "D"(arg1), "S"(arg2), "d"(arg3), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static inline u64 syscall5(u64 num, u64 arg1, u64 arg2, u64 arg3, u64 arg4, u64 arg5) {
    u64 ret;
    register u64 r10 __asm__("r10") = arg4;
    register u64 r8  __asm__("r8")  = arg5;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num), "D"(arg1), "S"(arg2), "d"(arg3), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return ret;
}

static inline u64 syscall6(u64 num, u64 arg1, u64 arg2, u64 arg3, u64 arg4, u64 arg5, u64 arg6) {
    u64 ret;
    register u64 r10 __asm__("r10") = arg4;
    register u64 r8  __asm__("r8")  = arg5;
    register u64 r9  __asm__("r9")  = arg6;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(num), "D"(arg1), "S"(arg2), "d"(arg3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}

#endif
