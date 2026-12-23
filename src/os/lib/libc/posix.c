#include "unistd.h"
#include "string.h"
#include "errno.h"
#include "sys/stat.h"
#include "sys/uio.h"
#include "sys/utsname.h"
#include "locale.h"
#include "../libyam/posix.h"

char *getcwd(char *buf, size_t size) {
    if (!buf || size < 2) {
        errno = EINVAL;
        return NULL;
    }
    long rc = (long)syscall2(SYS_GETCWD, (u64)buf, (u64)size);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return NULL;
    }
    return buf;
}

int chdir(const char *path) {
    if (!path || !*path) {
        errno = ENOENT;
        return -1;
    }
    return (int)__yam_errno_ret((long)syscall1(SYS_CHDIR, (u64)path));
}

int access(const char *path, int mode) {
    (void)mode;
    if (!path || !*path) {
        errno = ENOENT;
        return -1;
    }
    yam_stat_t yst;
    long rc = (long)syscall2(SYS_STAT, (u64)path, (u64)&yst);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    return 0;
}

int nanosleep(const void *req_v, void *rem_v) {
    (void)rem_v;
    const struct { long tv_sec; long tv_nsec; } *req = req_v;
    if (req) {
        u64 ms = (u64)req->tv_sec * 1000ULL + (u64)(req->tv_nsec / 1000000L);
        if (ms == 0 && req->tv_nsec > 0) ms = 1;
        if (ms > 0) syscall1(SYS_SLEEPMS, ms);
    }
    return 0;
}

int shmget(int key, size_t size, int shmflg) {
    yam_shm_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.key = key;
    arg.size = (u64)size;
    if (shmflg & 01000) arg.flags |= YAM_SHM_CREATE;
    if (shmflg & 04000) arg.flags |= YAM_SHM_HUGETLB;
    int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_GET, (u64)&arg, 0, 0);
    if (rc < 0) { errno = -rc; return -1; }
    return rc;
}

void *shmat(int shmid, const void *shmaddr, int shmflg) {
    (void)shmaddr;
    u32 prot = (shmflg & 010000) ? 0x1u : 0x3u;
    i64 rc = (i64)syscall4(SYS_SHM_CTL, YAM_SHM_OP_ATTACH, (u64)shmid, (u64)prot, 0);
    if (rc <= 0) { errno = (rc < 0) ? (int)(-rc) : ENOMEM; return (void *)-1; }
    return (void *)rc;
}

int shmdt(const void *shmaddr) {
    int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_DETACH, (u64)shmaddr, 0, 0);
    if (rc < 0) { errno = -rc; return -1; }
    return 0;
}

int shmctl(int shmid, int cmd, void *buf) {
    if (cmd == 0) {
        int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_UNLINK, (u64)shmid, 0, 0);
        if (rc < 0) { errno = -rc; return -1; }
        return 0;
    }
    if (cmd == 2 && buf) {
        yam_shm_arg_t arg;
        memset(&arg, 0, sizeof(arg));
        int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (u64)shmid, (u64)&arg, 0);
        if (rc < 0) { errno = -rc; return -1; }
        memcpy(buf, &arg, sizeof(arg));
        return 0;
    }
    return 0;
}

__attribute__((weak)) int inet_pton(int af, const char *src, void *dst) {
    if (af != 2 || !src || !dst) return 0;
    u32 parts[4];
    int idx = 0;
    u32 val = 0;
    int has_digit = 0;
    for (const char *p = src; ; p++) {
        if (*p >= '0' && *p <= '9') {
            val = val * 10u + (u32)(*p - '0');
            if (val > 255u) return 0;
            has_digit = 1;
        } else if (*p == '.' || *p == '\0') {
            if (!has_digit || idx >= 4) return 0;
            parts[idx++] = val;
            val = 0;
            has_digit = 0;
            if (*p == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    u8 *b = (u8 *)dst;
    b[0] = (u8)parts[0]; b[1] = (u8)parts[1]; b[2] = (u8)parts[2]; b[3] = (u8)parts[3];
    return 1;
}

int isatty(int fd) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_IS_MASTER, (u64)(i64)fd, 0, 0);
    if (rc == 1) return 1;
    rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_IS_SLAVE, (u64)(i64)fd, 0, 0);
    if (rc == 1) return 1;
    return fd >= 0 && fd <= 2;
}

static void copy_yam_stat(struct stat *st, const yam_stat_t *yst) {
    memset(st, 0, sizeof(*st));
    st->st_dev = yst->dev;
    st->st_ino = yst->ino;
    st->st_mode = yst->mode;
    st->st_nlink = yst->nlink;
    st->st_uid = yst->uid;
    st->st_gid = yst->gid;
    st->st_rdev = yst->rdev;
    st->st_size = yst->size;
    st->st_blksize = yst->blksize;
    st->st_blocks = yst->blocks;
    st->st_atime = yst->atime;
    st->st_mtime = yst->mtime;
    st->st_ctime = yst->ctime;
}

int stat(const char *path, struct stat *st) {
    if (!path || !st) {
        errno = EINVAL;
        return -1;
    }
    yam_stat_t yst;
    long rc = (long)syscall2(SYS_STAT, (u64)path, (u64)&yst);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    copy_yam_stat(st, &yst);
    return 0;
}

/* Per-thread errno slot lives at offset 24 of the TLS control block:
 *   self(0), dtv(8), tid(16), err_no(24)  -- shared by the kernel static TCB,
 *   ldso's main TCB, pthread tls_block_t and PAL's pal_tcb_t. */
int *__errno_location(void) {
    u64 fs = 0;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(fs));
    if (fs >= 0x1000ULL && fs < 0x0000800000000000ULL) {
        u64 self = *(volatile u64 *)(usize)fs;
        if (self == fs) return (int *)(usize)(fs + 24);
    }
    static int fallback_errno = 0;
    return &fallback_errno;
}

int lstat(const char *path, struct stat *st) {
    if (!path || !st) {
        errno = EINVAL;
        return -1;
    }
    yam_stat_t yst;
    long rc = (long)syscall2(SYS_LSTAT, (u64)path, (u64)&yst);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    copy_yam_stat(st, &yst);
    return 0;
}

int fstat(int fd, struct stat *st) {
    if (!st || fd < 0) {
        errno = EBADF;
        return -1;
    }
    yam_stat_t yst;
    long rc = (long)syscall2(SYS_FSTAT, (u64)fd, (u64)&yst);
    if (rc < 0) {
        __yam_errno_ret(rc);
        return -1;
    }
    copy_yam_stat(st, &yst);
    return 0;
}

int gethostname(char *name, size_t len) {
    if (!name || len == 0) { errno = EINVAL; return -1; }
    struct utsname u;
    if (uname(&u) < 0) { errno = EFAULT; return -1; }
    size_t n = strlen(u.nodename);
    if (n >= len) n = len - 1;
    memcpy(name, u.nodename, n);
    name[n] = '\0';
    return 0;
}

int sethostname(const char *name, size_t len) {
    if (!name || len == 0 || len >= 64) { errno = EINVAL; return -1; }
    yam_ns_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    memcpy(arg.hostname, name, len);
    arg.hostname[len] = '\0';
    i64 rc = (i64)syscall2(SYS_NS_CTL, YAM_NS_OP_SETHOSTNAME, (u64)(uintptr_t)&arg);
    if (rc < 0) { errno = (int)(-rc); return -1; }
    return 0;
}

int truncate(const char *path, off_t length) {
    if (!path || length < 0) { errno = EINVAL; return -1; }
    int fd = open(path, O_WRONLY, 0);
    if (fd < 0) return -1; /* errno set by open() */
    int rc = ftruncate(fd, length);
    int saved = errno;
    close(fd);
    if (rc < 0) errno = saved;
    return rc;
}

static ssize_t posix_rwv_common(int fd, const struct iovec *iov, int iovcnt, off_t offset,
                              int use_off, int is_write) {
    if (!iov || iovcnt <= 0) { errno = EINVAL; return -1; }
    ssize_t total = 0;
    off_t cur_off = offset;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len == 0) continue;
        ssize_t n;
        if (is_write) {
            n = use_off ? pwrite(fd, iov[i].iov_base, iov[i].iov_len, cur_off)
                        : write(fd, iov[i].iov_base, iov[i].iov_len);
        } else {
            n = use_off ? pread(fd, iov[i].iov_base, iov[i].iov_len, cur_off)
                        : read(fd, iov[i].iov_base, iov[i].iov_len);
        }
        if (n < 0) return total > 0 ? total : -1;
        total += n;
        cur_off += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
    return total;
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
    return posix_rwv_common(fd, iov, iovcnt, 0, 0, 0);
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt) {
    return posix_rwv_common(fd, iov, iovcnt, 0, 0, 1);
}

ssize_t preadv(int fd, const struct iovec *iov, int iovcnt, off_t offset) {
    return posix_rwv_common(fd, iov, iovcnt, offset, 1, 0);
}

ssize_t pwritev(int fd, const struct iovec *iov, int iovcnt, off_t offset) {
    return posix_rwv_common(fd, iov, iovcnt, offset, 1, 1);
}

struct __yam_locale {
    int mask;
    char name[32];
};

static struct __yam_locale g_c_locale = { LC_ALL_MASK, "C.UTF-8" };
static struct __yam_locale g_cur_locale = { LC_ALL_MASK, "C.UTF-8" };
static locale_t g_thread_locale = LC_GLOBAL_LOCALE;
static struct __yam_locale g_loc_pool[8];

static int locale_name_valid(const char *loc) {
    if (!loc || !*loc) return 1;
    return strcmp(loc, "C") == 0 || strcmp(loc, "POSIX") == 0 ||
           strcmp(loc, "C.UTF-8") == 0 || strcmp(loc, "en_US.UTF-8") == 0;
}

char *setlocale(int category, const char *locale) {
    (void)category;
    if (!locale) return g_cur_locale.name;
    if (!locale_name_valid(locale)) { errno = ENOENT; return NULL; }
    if (!*locale || strcmp(locale, "C.UTF-8") == 0 || strcmp(locale, "en_US.UTF-8") == 0) {
        strcpy(g_cur_locale.name, "C.UTF-8");
    } else {
        strcpy(g_cur_locale.name, locale);
    }
    return g_cur_locale.name;
}

struct lconv *localeconv(void) {
    static struct lconv c_lconv = {
        ".", "", "", "", "", ".", "", "", "", "",
        127, 127, 127, 127, 127, 127, 127, 127
    };
    return &c_lconv;
}

locale_t newlocale(int category_mask, const char *locale, locale_t base) {
    if (!locale_name_valid(locale)) { errno = ENOENT; return NULL; }
    if (base && base != LC_GLOBAL_LOCALE) {
        base->mask |= category_mask;
        if (locale && *locale) strcpy(base->name, locale);
        return base;
    }
    for (int i = 0; i < 8; i++) {
        if (g_loc_pool[i].mask == 0) {
            g_loc_pool[i].mask = category_mask ? category_mask : LC_ALL_MASK;
            strcpy(g_loc_pool[i].name, (locale && *locale) ? locale : "C.UTF-8");
            return &g_loc_pool[i];
        }
    }
    return &g_c_locale;
}

locale_t duplocale(locale_t locobj) {
    if (!locobj || locobj == LC_GLOBAL_LOCALE) return newlocale(LC_ALL_MASK, g_cur_locale.name, NULL);
    return newlocale(locobj->mask, locobj->name, NULL);
}

void freelocale(locale_t locobj) {
    if (!locobj || locobj == LC_GLOBAL_LOCALE || locobj == &g_c_locale) return;
    locobj->mask = 0;
}

locale_t uselocale(locale_t newloc) {
    locale_t prev = g_thread_locale;
    if (newloc) g_thread_locale = newloc;
    return prev;
}
