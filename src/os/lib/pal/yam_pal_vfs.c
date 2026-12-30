#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>

#include "../libyam/syscall.h"
#include "../libyam/posix.h"

#define PAL_EPERM        1
#define PAL_ENOENT       2
#define PAL_EIO          5
#define PAL_EBADF        9
#define PAL_EAGAIN       11
#define PAL_ENOMEM       12
#define PAL_EACCES       13
#define PAL_EFAULT       14
#define PAL_EEXIST       17
#define PAL_ENODEV       19
#define PAL_ENOTDIR      20
#define PAL_EISDIR       21
#define PAL_EINVAL       22
#define PAL_ENFILE       23
#define PAL_EMFILE       24
#define PAL_ENOTTY       25
#define PAL_ESPIPE       29
#define PAL_EROFS        30
#define PAL_EPIPE        32
#define PAL_ERANGE       34
#define PAL_ENAMETOOLONG 36
#define PAL_ENOSYS       38
#define PAL_ENOTEMPTY    39

int *__errno_location(void);
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
char *strncpy(char *dst, const char *src, size_t n);

/* Linux x86_64 O_* flags */
#define LINUX_O_RDONLY    00
#define LINUX_O_WRONLY    01
#define LINUX_O_RDWR      02
#define LINUX_O_CREAT     0100
#define LINUX_O_EXCL      0200
#define LINUX_O_TRUNC     01000
#define LINUX_O_APPEND    02000
#define LINUX_O_NONBLOCK  04000
#define LINUX_O_DIRECTORY 0200000
#define LINUX_O_NOFOLLOW  0400000
#define LINUX_O_CLOEXEC   02000000

/* YamOS VFS flags */
#define YAM_O_RDONLY   0x0000
#define YAM_O_WRONLY   0x0001
#define YAM_O_RDWR     0x0002
#define YAM_O_CREAT    0x0040
#define YAM_O_EXCL     0x0080
#define YAM_O_TRUNC    0x0200
#define YAM_O_APPEND   0x0400
#define YAM_O_NONBLOCK 0x0800
/* YAM_O_NOFOLLOW / YAM_O_DIRECTORY / YAM_O_CLOEXEC come from libyam/syscall.h */

#define LINUX_AT_FDCWD      (-100)
#define LINUX_AT_REMOVEDIR  0x200

/* Exact Linux x86_64 struct stat (144 bytes) */
struct linux_stat64 {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    int32_t  __pad0;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime;
    int64_t  st_atime_nsec;
    int64_t  st_mtime;
    int64_t  st_mtime_nsec;
    int64_t  st_ctime;
    int64_t  st_ctime_nsec;
    int64_t  __reserved[3];
};

_Static_assert(sizeof(struct linux_stat64) == 144, "Linux x86_64 struct stat size");
_Static_assert(__builtin_offsetof(struct linux_stat64, st_mode) == 24, "st_mode offset");
_Static_assert(__builtin_offsetof(struct linux_stat64, st_size) == 48, "st_size offset");

struct linux_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[256];
};

#define PAL_DT_DIR 4
#define PAL_DT_REG 8

int unlink(const char *path);

static uint32_t translate_linux_open_flags(int flags) {
    uint32_t y = (uint32_t)(flags & 3);
    if (flags & LINUX_O_CREAT)    y |= YAM_O_CREAT;
    if (flags & LINUX_O_EXCL)     y |= YAM_O_EXCL;
    if (flags & LINUX_O_TRUNC)    y |= YAM_O_TRUNC;
    if (flags & LINUX_O_APPEND)   y |= YAM_O_APPEND;
    if (flags & LINUX_O_NONBLOCK) y |= YAM_O_NONBLOCK;
    if (flags & LINUX_O_NOFOLLOW) y |= YAM_O_NOFOLLOW;
    if (flags & LINUX_O_DIRECTORY) y |= YAM_O_DIRECTORY;
    if (flags & LINUX_O_CLOEXEC) y |= YAM_O_CLOEXEC;
    return y;
}

static void fill_linux_stat64(struct linux_stat64 *dst, const yam_stat_t *src) {
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = src->dev;
    dst->st_ino = src->ino;
    dst->st_nlink = src->nlink ? src->nlink : 1;
    dst->st_mode = src->mode;
    dst->st_uid = src->uid;
    dst->st_gid = src->gid;
    dst->st_rdev = src->rdev;
    dst->st_size = src->size;
    dst->st_blksize = src->blksize ? src->blksize : 512;
    dst->st_blocks = src->blocks;
    dst->st_atime = src->atime;
    dst->st_mtime = src->mtime;
    dst->st_ctime = src->ctime;
}

static int pal_errno_from_rc(int64_t rc) {
    int err = (int)(-rc);
    if (err <= 0 || err > 133) err = PAL_EIO;
    return err;
}

int open64(const char *path, int oflag, ...) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    uint32_t yf = translate_linux_open_flags(oflag);
    int64_t rc = (int64_t)syscall2(SYS_OPEN, (uint64_t)(uintptr_t)path, yf);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    int fd = (int)rc;
    if (oflag & LINUX_O_CLOEXEC) {
        syscall3(SYS_FCNTL, (uint64_t)fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
    }
    if (oflag & LINUX_O_DIRECTORY) {
        yam_stat_t yst;
        if ((int64_t)syscall2(SYS_FSTAT, (uint64_t)fd, (uint64_t)(uintptr_t)&yst) < 0 ||
            (yst.mode & YAM_S_IFMT) != YAM_S_IFDIR) {
            syscall1(SYS_CLOSE, (uint64_t)fd);
            *__errno_location() = PAL_ENOTDIR;
            return -1;
        }
    }
    return fd;
}

int open(const char *path, int oflag, ...) {
    return open64(path, oflag);
}

int openat64(int dirfd, const char *path, int oflag, ...) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    uint32_t yf = translate_linux_open_flags(oflag);
    int64_t rc = (int64_t)syscall3(SYS_OPENAT, (uint64_t)dirfd, (uint64_t)(uintptr_t)path, yf);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    int fd = (int)rc;
    if (oflag & LINUX_O_CLOEXEC) {
        syscall3(SYS_FCNTL, (uint64_t)fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
    }
    return fd;
}

int close(int fd) {
    int rc = (int)syscall1(SYS_CLOSE, (uint64_t)fd);
    if (rc < 0) {
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    return 0;
}

int64_t read(int fd, void *buf, size_t count) {
    if (count == 0) return 0;
    if (!buf) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall3(SYS_READ, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)count);
    if (rc < 0) {
        *__errno_location() = (rc == -11 || rc == -1) ? PAL_EAGAIN : (int)(-rc);
        if (rc == -1) *__errno_location() = PAL_EBADF;
        return -1;
    }
    return rc;
}

int64_t write(int fd, const void *buf, size_t count) {
    if (count == 0) return 0;
    if (!buf) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall3(SYS_WRITE_FD, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)count);
    if (rc < 0) {
        if (fd == 1 || fd == 2) {
            return (int64_t)syscall3(SYS_WRITE, (uint64_t)fd, (uint64_t)(uintptr_t)buf, (uint64_t)count);
        }
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    return rc;
}

struct pal_iovec {
    void *iov_base;
    size_t iov_len;
};

int64_t readv(int fd, const struct pal_iovec *iov, int iovcnt) {
    if (!iov || iovcnt < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    int64_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len == 0) continue;
        int64_t r = read(fd, iov[i].iov_base, iov[i].iov_len);
        if (r < 0) return total > 0 ? total : -1;
        total += r;
        if ((size_t)r < iov[i].iov_len) break;
    }
    return total;
}

int64_t writev(int fd, const struct pal_iovec *iov, int iovcnt) {
    if (!iov || iovcnt < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    int64_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len == 0) continue;
        int64_t w = write(fd, iov[i].iov_base, iov[i].iov_len);
        if (w < 0) return total > 0 ? total : -1;
        total += w;
        if ((size_t)w < iov[i].iov_len) break;
    }
    return total;
}

int64_t lseek64(int fd, int64_t offset, int whence) {
    int64_t rc = (int64_t)syscall3(SYS_LSEEK, (uint64_t)fd, (uint64_t)offset, (uint64_t)whence);
    if (rc < 0) {
        *__errno_location() = PAL_ESPIPE;
        return -1;
    }
    return rc;
}

int64_t pread64(int fd, void *buf, size_t count, int64_t offset) {
    if (fd < 0 || offset < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    if (count > 0 && !buf) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall4(SYS_PREAD64, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                                   (uint64_t)count, (uint64_t)offset);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return rc;
}

int64_t pwrite64(int fd, const void *buf, size_t count, int64_t offset) {
    if (fd < 0 || offset < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    if (count > 0 && !buf) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall4(SYS_PWRITE64, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                                   (uint64_t)count, (uint64_t)offset);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return rc;
}

int64_t preadv(int fd, const struct pal_iovec *iov, int iovcnt, int64_t offset) {
    int64_t cur = lseek64(fd, 0, 1);
    if (cur < 0) return -1;
    if (lseek64(fd, offset, 0) < 0) return -1;
    int64_t n = readv(fd, iov, iovcnt);
    lseek64(fd, cur, 0);
    return n;
}

int64_t pwritev(int fd, const struct pal_iovec *iov, int iovcnt, int64_t offset) {
    int64_t cur = lseek64(fd, 0, 1);
    if (cur < 0) return -1;
    if (lseek64(fd, offset, 0) < 0) return -1;
    int64_t n = writev(fd, iov, iovcnt);
    lseek64(fd, cur, 0);
    return n;
}

int stat64(const char *path, struct linux_stat64 *st) {
    if (!path || !st) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    yam_stat_t yst;
    int64_t rc = (int64_t)syscall2(SYS_STAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&yst);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    fill_linux_stat64(st, &yst);
    return 0;
}

int lstat64(const char *path, struct linux_stat64 *st) {
    if (!path || !st) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    yam_stat_t yst;
    int64_t rc = (int64_t)syscall2(SYS_LSTAT, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&yst);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    fill_linux_stat64(st, &yst);
    return 0;
}

int fstat64(int fd, struct linux_stat64 *st) {
    if (!st || fd < 0) {
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    yam_stat_t yst;
    if ((int64_t)syscall2(SYS_FSTAT, (uint64_t)fd, (uint64_t)(uintptr_t)&yst) < 0) {
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    fill_linux_stat64(st, &yst);
    return 0;
}

int fstatat64(int dirfd, const char *path, struct linux_stat64 *st, int flags) {
    if (!path || !st) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    yam_stat_t yst;
    int64_t rc = (int64_t)syscall4(SYS_FSTATAT, (uint64_t)dirfd, (uint64_t)(uintptr_t)path,
                                   (uint64_t)(uintptr_t)&yst, (uint64_t)flags);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    fill_linux_stat64(st, &yst);
    return 0;
}

int ftruncate64(int fd, int64_t length) {
    int64_t rc = (int64_t)syscall2(SYS_FTRUNCATE, (uint64_t)fd, (uint64_t)length);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int fsync(int fd) {
    if (fd < 0) {
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    int rc = (int)syscall1(SYS_FSYNC, (uint64_t)fd);
    if (rc < 0) {
        *__errno_location() = PAL_EIO;
        return -1;
    }
    return 0;
}

int fdatasync(int fd) {
    if (fd < 0) {
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    int rc = (int)syscall1(SYS_FDATASYNC, (uint64_t)fd);
    if (rc < 0) {
        *__errno_location() = PAL_EIO;
        return -1;
    }
    return 0;
}

int mkdir(const char *path, uint32_t mode) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall2(SYS_MKDIR, (uint64_t)(uintptr_t)path, mode);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int rmdir(const char *path) {
    return unlink(path);
}

int unlink(const char *path) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall1(SYS_UNLINK, (uint64_t)(uintptr_t)path);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int unlinkat(int dirfd, const char *path, int flags) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    if (flags & LINUX_AT_REMOVEDIR) {
        /* YamOS unlink handles directories too if empty, or translate path */
        flags = 0;
    }
    int64_t rc = (int64_t)syscall3(SYS_UNLINKAT, (uint64_t)dirfd, (uint64_t)(uintptr_t)path, (uint64_t)flags);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int rename(const char *oldpath, const char *newpath) {
    if (!oldpath || !newpath) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall2(SYS_RENAME, (uint64_t)(uintptr_t)oldpath, (uint64_t)(uintptr_t)newpath);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    int64_t rc = (int64_t)syscall4(SYS_RENAMEAT, (uint64_t)olddirfd, (uint64_t)(uintptr_t)oldpath,
                                   (uint64_t)newdirfd, (uint64_t)(uintptr_t)newpath);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int chdir(const char *path) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall1(SYS_CHDIR, (uint64_t)(uintptr_t)path);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

char *getcwd(char *buf, size_t size) {
    char *target = buf;
    size_t sz = size;
    if (!target) {
        sz = size ? size : 256;
        target = (char *)malloc(sz);
        if (!target) {
            *__errno_location() = PAL_ENOMEM;
            return NULL;
        }
    }
    int64_t rc = (int64_t)syscall2(SYS_GETCWD, (uint64_t)(uintptr_t)target, (uint64_t)sz);
    if (rc < 0) {
        if (!buf) free(target);
        *__errno_location() = PAL_ERANGE;
        return NULL;
    }
    return target;
}

int dup(int oldfd) {
    int rc = (int)syscall1(SYS_DUP, (uint64_t)oldfd);
    if (rc < 0) *__errno_location() = PAL_EBADF;
    return rc;
}

int dup2(int oldfd, int newfd) {
    int rc = (int)syscall2(SYS_DUP2, (uint64_t)oldfd, (uint64_t)newfd);
    if (rc < 0) *__errno_location() = PAL_EBADF;
    return rc;
}

int pipe(int pipefd[2]) {
    int rc = (int)syscall1(SYS_PIPE, (uint64_t)(uintptr_t)pipefd);
    if (rc < 0) *__errno_location() = PAL_ENFILE;
    return rc;
}

int pipe2(int pipefd[2], int flags) {
    int rc = pipe(pipefd);
    if (rc == 0 && (flags & LINUX_O_CLOEXEC)) {
        syscall3(SYS_FCNTL, (uint64_t)pipefd[0], 2, 1);
        syscall3(SYS_FCNTL, (uint64_t)pipefd[1], 2, 1);
    }
    return rc;
}

int fcntl(int fd, int cmd, ...) {
    va_list ap;
    va_start(ap, cmd);
    uint64_t arg = va_arg(ap, uint64_t);
    va_end(ap);
    /* LINUX F_DUPFD_CLOEXEC (1030) -> dup + F_SETFD */
    if (cmd == 1030 || cmd == 0 /* F_DUPFD */) {
        int nfd = dup(fd);
        if (nfd >= 0 && cmd == 1030) {
            syscall3(SYS_FCNTL, (uint64_t)nfd, 2, 1);
        }
        return nfd;
    }
    /* F_GETFD=1, F_SETFD=2, F_GETFL=3, F_SETFL=4 */
    int rc = (int)syscall3(SYS_FCNTL, (uint64_t)fd, (uint64_t)cmd, arg);
    if (rc < 0) {
        *__errno_location() = PAL_EBADF;
        return -1;
    }
    return rc;
}

int ioctl(int fd, unsigned long request, ...) {
    if (request == YAM_TCGETS || request == YAM_TCSETS || request == YAM_TCSETSW ||
        request == YAM_TCSETSF || request == YAM_TIOCGWINSZ ||
        request == YAM_TIOCSWINSZ || request == YAM_TIOCGPGRP ||
        request == YAM_TIOCSPGRP || request == YAM_TIOCSCTTY ||
        request == YAM_TIOCNOTTY || request == YAM_FIONREAD) {
        va_list ap;
        va_start(ap, request);
        void *arg = va_arg(ap, void *);
        va_end(ap);
        long rc = (long)syscall3(SYS_IOCTL, (uint64_t)(int64_t)fd,
                                 (uint64_t)request, (uint64_t)(uintptr_t)arg);
        if (rc < 0) {
            int err = (int)(-rc);
            if (err <= 0 || err > 133) err = PAL_EIO;
            *__errno_location() = err;
            return -1;
        }
        return (int)rc;
    }
    if (request == 0x5421UL /* FIONBIO */) {
        va_list ap;
        va_start(ap, request);
        int *nb = va_arg(ap, int *);
        va_end(ap);
        int fl = fcntl(fd, 3 /* F_GETFL */, 0);
        if (fl < 0) fl = 0;
        if (nb && *nb) fl |= 0x800;
        else fl &= ~0x800;
        return (fcntl(fd, 4 /* F_SETFL */, (long)fl) < 0) ? -1 : 0;
    }
    if (request == 0x5451UL /* FIOCLEX */) {
        return (fcntl(fd, 2 /* F_SETFD */, 1) < 0) ? -1 : 0;
    }
    if (request == 0x5450UL /* FIONCLEX */) {
        return (fcntl(fd, 2 /* F_SETFD */, 0) < 0) ? -1 : 0;
    }
    if (request == (unsigned long)YAM_FBIO_QUERY) {
        va_list ap;
        va_start(ap, request);
        void *arg = va_arg(ap, void *);
        va_end(ap);
        int64_t rc = (int64_t)syscall3(SYS_FB_CTL, (uint64_t)(int64_t)fd,
                                       (uint64_t)YAM_FB_OP_QUERY,
                                       (uint64_t)(uintptr_t)arg);
        if (rc < 0) {
            int err = (int)(-rc);
            if (err <= 0 || err > 133) err = PAL_EIO;
            *__errno_location() = err;
            return -1;
        }
        return 0;
    }
    *__errno_location() = PAL_ENOTTY;
    return -1;
}

struct pal_pollfd {
    int fd;
    short events;
    short revents;
};

int poll(struct pal_pollfd *fds, unsigned long nfds, int timeout) {
    int rc = (int)syscall3(SYS_POLL, (uint64_t)(uintptr_t)fds, (uint64_t)nfds, (uint64_t)(int64_t)timeout);
    if (rc < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    return rc;
}

int isatty(int fd) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_IS_MASTER, (uint64_t)(int64_t)fd, 0, 0);
    if (rc == 1) return 1;
    rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_IS_SLAVE, (uint64_t)(int64_t)fd, 0, 0);
    if (rc == 1) return 1;
    return (fd >= 0 && fd <= 2) ? 1 : 0;
}

typedef struct {
    int fd;
    char path[256];
    uint32_t index;
    struct linux_dirent64 ent;
} PAL_DIR;

PAL_DIR *opendir(const char *name) {
    if (!name) {
        *__errno_location() = PAL_EFAULT;
        return NULL;
    }
    struct linux_stat64 st;
    if (stat64(name, &st) < 0) return NULL;
    if ((st.st_mode & YAM_S_IFMT) != YAM_S_IFDIR) {
        *__errno_location() = PAL_ENOTDIR;
        return NULL;
    }
    PAL_DIR *d = (PAL_DIR *)calloc(1, sizeof(PAL_DIR));
    if (!d) {
        *__errno_location() = PAL_ENOMEM;
        return NULL;
    }
    d->fd = open64(name, LINUX_O_RDONLY);
    strncpy(d->path, name, sizeof(d->path) - 1);
    d->index = 0;
    return d;
}

PAL_DIR *fdopendir(int fd) {
    if (fd < 0) {
        *__errno_location() = PAL_EBADF;
        return NULL;
    }
    PAL_DIR *d = (PAL_DIR *)calloc(1, sizeof(PAL_DIR));
    if (!d) return NULL;
    d->fd = fd;
    strncpy(d->path, "/", sizeof(d->path) - 1);
    d->index = 0;
    return d;
}

struct linux_dirent64 *readdir64(PAL_DIR *dirp) {
    if (!dirp) return NULL;
    yam_dirent_t yd;
    if ((int64_t)syscall3(SYS_READDIR, (uint64_t)(uintptr_t)dirp->path, dirp->index,
                          (uint64_t)(uintptr_t)&yd) < 0) {
        return NULL;
    }
    dirp->index++;
    memset(&dirp->ent, 0, sizeof(dirp->ent));
    dirp->ent.d_ino = dirp->index + 100u;
    dirp->ent.d_off = (int64_t)dirp->index;
    dirp->ent.d_reclen = (uint16_t)sizeof(dirp->ent);
    dirp->ent.d_type = yd.is_dir ? PAL_DT_DIR : PAL_DT_REG;
    strncpy(dirp->ent.d_name, yd.name, sizeof(dirp->ent.d_name) - 1);
    return &dirp->ent;
}

int closedir(PAL_DIR *dirp) {
    if (!dirp) return 0;
    if (dirp->fd >= 0) close(dirp->fd);
    free(dirp);
    return 0;
}

int dirfd(PAL_DIR *dirp) {
    return dirp ? dirp->fd : -1;
}

char *realpath(const char *path, char *resolved_path) {
    if (!path) {
        *__errno_location() = PAL_EINVAL;
        return NULL;
    }
    char *out = resolved_path ? resolved_path : (char *)malloc(256);
    if (!out) {
        *__errno_location() = PAL_ENOMEM;
        return NULL;
    }
    if (path[0] == '/') {
        strncpy(out, path, 255);
        out[255] = '\0';
    } else {
        char cwd[256];
        if (!getcwd(cwd, sizeof(cwd))) {
            if (!resolved_path) free(out);
            return NULL;
        }
        size_t clen = strlen(cwd);
        if (clen == 1 && cwd[0] == '/') {
            out[0] = '/';
            strncpy(out + 1, path, 254);
            out[255] = '\0';
        } else {
            strncpy(out, cwd, 255);
            out[255] = '\0';
            if (clen + 1 < 255) {
                out[clen] = '/';
                strncpy(out + clen + 1, path, 255 - clen - 1);
                out[255] = '\0';
            }
        }
    }
    struct linux_stat64 st;
    if (stat64(out, &st) < 0) {
        int saved = *__errno_location();
        if (!resolved_path) free(out);
        *__errno_location() = saved;
        return NULL;
    }
    return out;
}

int64_t readlink(const char *path, char *buf, size_t bufsiz) {
    if (!path || !buf) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    int64_t rc = (int64_t)syscall3(SYS_READLINK, (uint64_t)(uintptr_t)path,
                                   (uint64_t)(uintptr_t)buf, (uint64_t)bufsiz);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return rc;
}

int symlink(const char *target, const char *linkpath) {
    if (!target || !linkpath) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    int64_t rc = (int64_t)syscall2(SYS_SYMLINK, (uint64_t)(uintptr_t)target, (uint64_t)(uintptr_t)linkpath);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    (void)olddirfd; (void)newdirfd; (void)flags;
    if (!oldpath || !newpath) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    int64_t rc = (int64_t)syscall2(SYS_LINK, (uint64_t)(uintptr_t)oldpath, (uint64_t)(uintptr_t)newpath);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}

int chmod(const char *path, uint32_t mode) {
    if (!path) { *__errno_location() = PAL_EFAULT; return -1; }
    int64_t rc = (int64_t)syscall2(SYS_CHMOD, (uint64_t)(uintptr_t)path, (uint64_t)mode);
    if (rc < 0) { *__errno_location() = pal_errno_from_rc(rc); return -1; }
    return 0;
}
int fchmod(int fd, uint32_t mode) { (void)fd; (void)mode; return 0; }
int fchmodat(int dirfd, const char *path, uint32_t mode, int flags) {
    (void)dirfd; (void)flags; return chmod(path, mode);
}
int chown(const char *path, uint32_t owner, uint32_t group) {
    if (!path) { *__errno_location() = PAL_EFAULT; return -1; }
    int64_t rc = (int64_t)syscall3(SYS_CHOWN, (uint64_t)(uintptr_t)path, (uint64_t)owner, (uint64_t)group);
    if (rc < 0) { *__errno_location() = pal_errno_from_rc(rc); return -1; }
    return 0;
}
int fchown(int fd, uint32_t owner, uint32_t group) { (void)fd; (void)owner; (void)group; return 0; }
int lchown(const char *path, uint32_t owner, uint32_t group) { return chown(path, owner, group); }
int flock(int fd, int op) {
    int rc = (int)syscall2(SYS_FLOCK, (uint64_t)fd, (uint64_t)op);
    if (rc < 0) {
        *__errno_location() = (rc == -PAL_EAGAIN) ? PAL_EAGAIN : PAL_EBADF;
        return -1;
    }
    return 0;
}
int futimens(int fd, const void *times) {
    int64_t rc = (int64_t)syscall4(SYS_UTIMENSAT, (uint64_t)(int64_t)fd, 0,
                                   (uint64_t)(uintptr_t)times, 0);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}
int utimensat(int dirfd, const char *path, const void *times, int flags) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall4(SYS_UTIMENSAT, (uint64_t)(int64_t)dirfd,
                                   (uint64_t)(uintptr_t)path,
                                   (uint64_t)(uintptr_t)times, (uint64_t)(uint32_t)flags);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}
int mkfifo(const char *path, uint32_t mode) {
    if (!path) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    int64_t rc = (int64_t)syscall2(SYS_MKFIFO, (uint64_t)(uintptr_t)path, (uint64_t)mode);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}
int statvfs(const char *path, void *buf) {
    if (!path || !buf) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    int64_t rc = (int64_t)syscall2(SYS_STATVFS, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)buf);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return 0;
}
int64_t copy_file_range(int fd_in, int64_t *off_in, int fd_out, int64_t *off_out, size_t len, unsigned int flags) {
    int64_t rc = (int64_t)syscall6(SYS_COPY_FILE_RANGE, (uint64_t)(int64_t)fd_in,
                                   (uint64_t)(uintptr_t)off_in, (uint64_t)(int64_t)fd_out,
                                   (uint64_t)(uintptr_t)off_out, (uint64_t)len, (uint64_t)flags);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return rc;
}
extern int64_t sendfile(int out_fd, int in_fd, int64_t *offset, size_t count);
int64_t sendfile64(int out_fd, int in_fd, int64_t *offset, size_t count) {
    return sendfile(out_fd, in_fd, offset, count);
}
int64_t splice(int fd_in, int64_t *off_in, int fd_out, int64_t *off_out, size_t len, unsigned int flags) {
    int64_t rc = (int64_t)syscall6(SYS_SPLICE, (uint64_t)(int64_t)fd_in,
                                   (uint64_t)(uintptr_t)off_in, (uint64_t)(int64_t)fd_out,
                                   (uint64_t)(uintptr_t)off_out, (uint64_t)len, (uint64_t)flags);
    if (rc < 0) {
        *__errno_location() = pal_errno_from_rc(rc);
        return -1;
    }
    return rc;
}

/* ---- Phase 5 (p5-t3): Positional binary disk I/O PAL wrappers ---- */
int64_t yam_pal_pread_bin(int64_t fd, uint8_t *buf, int64_t len, int64_t offset) {
    if (fd < 0 || len < 0 || offset < 0) return -PAL_EINVAL;
    if (len > 0 && !buf) return -PAL_EFAULT;
    return (int64_t)syscall4(SYS_PREAD64, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)len, (uint64_t)offset);
}

int64_t yam_pal_pwrite_bin(int64_t fd, const uint8_t *buf, int64_t len, int64_t offset) {
    if (fd < 0 || len < 0 || offset < 0) return -PAL_EINVAL;
    if (len > 0 && !buf) return -PAL_EFAULT;
    return (int64_t)syscall4(SYS_PWRITE64, (uint64_t)fd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)len, (uint64_t)offset);
}

int64_t yam_pal_ftruncate(int64_t fd, int64_t length) {
    if (fd < 0 || length < 0) return -PAL_EINVAL;
    return (int64_t)syscall2(SYS_FTRUNCATE, (uint64_t)fd, (uint64_t)length);
}

int64_t yam_pal_fdatasync(int64_t fd) {
    if (fd < 0) return -PAL_EBADF;
    return (int64_t)syscall1(SYS_FDATASYNC, (uint64_t)fd);
}
