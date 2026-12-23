/* ============================================================================
 * YamKernel — POSIX unistd.h (User-Space libc)
 * ============================================================================ */
#pragma once
#include "../libyam/syscall.h"
#include "../libyam/posix.h"
#include "errno.h"

typedef long   ssize_t;
typedef unsigned long size_t;
typedef long   off_t;
typedef int    pid_t;
typedef unsigned int mode_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;

/* File descriptor constants */
#define STDIN_FILENO  0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2

/* File access mode flags (for open) */
#define O_RDONLY   0x0000
#define O_WRONLY   0x0001
#define O_RDWR     0x0002
#define O_CREAT    0x0040
#define O_EXCL     0x0080
#define O_TRUNC    0x0200
#define O_APPEND   0x0400
#define O_NONBLOCK 0x0800
#define O_NOFOLLOW 0x1000
#define O_DIRECTORY 0x2000
#define O_CLOEXEC  0x8000

/* lseek origins */
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

#define WNOHANG 1
#define WEXITSTATUS(status) (((status) >> 8) & 0xff)
#define WIFEXITED(status)   (1)

#define _SC_PAGESIZE 1
#define _SC_PAGE_SIZE _SC_PAGESIZE
#define _SC_OPEN_MAX 2
#define _SC_TTY_NAME_MAX 3

/* Syscall wrappers */
static inline ssize_t read(int fd, void *buf, size_t count) {
    return (ssize_t)__yam_errno_ret((long)syscall3(SYS_READ, (u64)fd, (u64)buf, (u64)count));
}
static inline ssize_t write(int fd, const void *buf, size_t count) {
    return (ssize_t)__yam_errno_ret((long)syscall3(SYS_WRITE_FD, (u64)fd, (u64)buf, (u64)count));
}
static inline int close(int fd) {
    return (int)__yam_errno_ret((long)syscall1(SYS_CLOSE, (u64)fd));
}
static inline int open(const char *path, int flags, ...) {
    return (int)__yam_errno_ret((long)syscall2(SYS_OPEN, (u64)path, (u64)flags));
}
static inline int openat(int dirfd, const char *path, int flags, ...) {
    return (int)__yam_errno_ret((long)syscall3(SYS_OPENAT, (u64)dirfd, (u64)path, (u64)flags));
}
static inline off_t lseek(int fd, off_t offset, int whence) {
    return (off_t)__yam_errno_ret((long)syscall3(SYS_LSEEK, (u64)fd, (u64)offset, (u64)whence));
}
static inline int mkdir(const char *path, mode_t mode) {
    return (int)__yam_errno_ret((long)syscall2(SYS_MKDIR, (u64)path, (u64)mode));
}
static inline int mkdirat(int dirfd, const char *path, mode_t mode) {
    return (int)__yam_errno_ret((long)syscall3(SYS_MKDIRAT, (u64)dirfd, (u64)path, (u64)mode));
}
static inline int ftruncate(int fd, off_t length) {
    return (int)__yam_errno_ret((long)syscall2(SYS_FTRUNCATE, (u64)fd, (u64)length));
}
static inline pid_t getpid(void) {
    return (pid_t)syscall0(SYS_GETPID);
}
static inline pid_t getppid(void) {
    return (pid_t)syscall0(SYS_GETPPID);
}
static inline uid_t getuid(void) {
    return (uid_t)syscall0(SYS_GETUID);
}
static inline uid_t geteuid(void) {
    return (uid_t)syscall0(SYS_GETUID);
}
static inline ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
    return (ssize_t)__yam_errno_ret((long)syscall4(SYS_PREAD64, (u64)fd, (u64)buf, (u64)count, (u64)offset));
}
static inline ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) {
    return (ssize_t)__yam_errno_ret((long)syscall4(SYS_PWRITE64, (u64)fd, (u64)buf, (u64)count, (u64)offset));
}
static inline void _exit(int status) {
    syscall1(SYS_EXIT, (u64)status);
    __builtin_unreachable();
}
static inline unsigned int sleep(unsigned int seconds) {
    syscall1(SYS_SLEEPMS, (u64)(seconds * 1000));
    return 0;
}
static inline int usleep(unsigned int usec) {
    syscall1(SYS_SLEEPMS, (u64)(usec / 1000));
    return 0;
}
static inline int pause(void) {
    syscall1(SYS_SLEEPMS, 1000);
    return -1;
}
static inline int execve(const char *path, char *const argv[], char *const envp[]) {
    return (int)__yam_errno_ret((long)syscall3(SYS_EXECVE, (u64)path, (u64)argv, (u64)envp));
}
static inline pid_t spawn(const char *path) {
    return (pid_t)__yam_errno_ret((long)syscall3(SYS_SPAWN, (u64)path, 0, 0));
}
static inline pid_t spawnv(const char *path, char *const argv[]) {
    return (pid_t)__yam_errno_ret((long)syscall3(SYS_SPAWN, (u64)path, (u64)argv, 0));
}
static inline pid_t spawnve(const char *path, char *const argv[], char *const envp[]) {
    return (pid_t)__yam_errno_ret((long)syscall3(SYS_SPAWN, (u64)path, (u64)argv, (u64)envp));
}
static inline pid_t fork(void) {
    return (pid_t)__yam_errno_ret((long)syscall0(SYS_FORK));
}
static inline pid_t setpgid(pid_t pid, pid_t pgid) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_SETPGID, (u64)(i64)pid, (u64)(i64)pgid);
    if (rc < 0) { errno = (int)(-rc); return -1; }
    return 0;
}
static inline pid_t getpgid(pid_t pid) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_GETPGRP, 0, 0);
    (void)pid;
    if (rc < 0) { errno = (int)(-rc); return -1; }
    return (pid_t)rc;
}
static inline pid_t getpgrp(void) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_GETPGRP, 0, 0);
    if (rc < 0) { errno = (int)(-rc); return -1; }
    return (pid_t)rc;
}
static inline pid_t setsid(void) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_SETSID, 0, 0);
    if (rc < 0) { errno = (int)(-rc); return -1; }
    return (pid_t)rc;
}
static inline pid_t getsid(pid_t pid) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_GETSID, (u64)(i64)pid, 0);
    if (rc < 0) { errno = (int)(-rc); return -1; }
    return (pid_t)rc;
}
static inline pid_t waitpid(pid_t pid, int *status, int options) {
    return (pid_t)__yam_errno_ret((long)syscall3(SYS_WAITPID, (u64)pid, (u64)status, (u64)options));
}
static inline pid_t wait(int *status) {
    return waitpid(-1, status, 0);
}

char   *getcwd(char *buf, size_t size);
int     chdir(const char *path);
int     access(const char *path, int mode);
int     isatty(int fd);
int     gethostname(char *name, size_t len);
int     sethostname(const char *name, size_t len);
int     truncate(const char *path, off_t length);
static inline int dup(int fd) {
    return (int)__yam_errno_ret((long)syscall1(SYS_DUP, (u64)fd));
}
static inline int dup2(int oldfd, int newfd) {
    return (int)__yam_errno_ret((long)syscall2(SYS_DUP2, (u64)oldfd, (u64)newfd));
}
static inline ssize_t readlink(const char *path, char *buf, size_t bufsiz) {
    return (ssize_t)__yam_errno_ret((long)syscall3(SYS_READLINK, (u64)path, (u64)buf, (u64)bufsiz));
}
static inline int symlink(const char *target, const char *linkpath) {
    return (int)__yam_errno_ret((long)syscall2(SYS_SYMLINK, (u64)target, (u64)linkpath));
}
static inline int link(const char *oldpath, const char *newpath) {
    return (int)__yam_errno_ret((long)syscall2(SYS_LINK, (u64)oldpath, (u64)newpath));
}
static inline int fsync(int fd) {
    return (int)__yam_errno_ret((long)syscall1(SYS_FSYNC, (u64)fd));
}
static inline int fdatasync(int fd) {
    return (int)__yam_errno_ret((long)syscall1(SYS_FDATASYNC, (u64)fd));
}
static inline int close_range(unsigned int first, unsigned int last, int flags) {
    (void)flags;
    for (unsigned int fd = first; fd <= last && fd < 64; fd++) close((int)fd);
    return 0;
}
static inline void closefrom(int lowfd) {
    for (int fd = lowfd; fd < 64; fd++) close(fd);
}
static inline int ttyname_r(int fd, char *buf, size_t buflen) {
    (void)fd;
    const char *name = "/dev/console";
    size_t i = 0;
    if (!buf || buflen == 0) return -1;
    for (; i + 1 < buflen && name[i]; i++) buf[i] = name[i];
    buf[i] = 0;
    return 0;
}
static inline char *ctermid(char *s) {
    static char term[] = "/dev/console";
    if (!s) return term;
    for (int i = 0; term[i]; i++) s[i] = term[i];
    return s;
}
static inline int chown(const char *path, uid_t owner, gid_t group) {
    return (int)__yam_errno_ret((long)syscall3(SYS_CHOWN, (u64)path, (u64)owner, (u64)group));
}
static inline int fchown(int fd, uid_t owner, gid_t group) { (void)fd; (void)owner; (void)group; return 0; }
static inline int lchown(const char *path, uid_t owner, gid_t group) { return chown(path, owner, group); }
static inline int fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flags) {
    (void)dirfd; (void)flags; return chown(path, owner, group);
}
static inline void sync(void) { (void)syscall1(SYS_FSYNC, (u64)-1); }
static inline int nice(int inc) { (void)inc; return 0; }
static inline int rename(const char *oldpath, const char *newpath) {
    return (int)__yam_errno_ret((long)syscall2(SYS_RENAME, (u64)oldpath, (u64)newpath));
}
static inline int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    return (int)__yam_errno_ret((long)syscall4(SYS_RENAMEAT, (u64)olddirfd, (u64)oldpath, (u64)newdirfd, (u64)newpath));
}
static inline int unlink(const char *path) {
    return (int)__yam_errno_ret((long)syscall1(SYS_UNLINK, (u64)path));
}
static inline int unlinkat(int dirfd, const char *path, int flags) {
    return (int)__yam_errno_ret((long)syscall3(SYS_UNLINKAT, (u64)dirfd, (u64)path, (u64)flags));
}
static inline int rmdir(const char *path) { return unlink(path); }
static inline mode_t umask(mode_t mask) { (void)mask; return 0; }
static inline long sysconf(int name) {
    if (name == _SC_PAGESIZE || name == _SC_PAGE_SIZE) return 4096;
    if (name == _SC_OPEN_MAX) return 64;
    if (name == _SC_TTY_NAME_MAX) return 64;
    errno = EINVAL;
    return -1;
}
static inline int getpagesize(void) { return 4096; }

#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
