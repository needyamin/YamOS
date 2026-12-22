/* ============================================================================
 * YamOS Ring-3 SQLite 3.46.1 Compilation Wrapper
 * ============================================================================ */
#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "ctype.h"
#include "errno.h"
extern int *__errno_location(void);
#undef errno
#define errno (*__errno_location())
#include "fcntl.h"
#include "unistd.h"
#include "time.h"
#include "sys/stat.h"
#include "sys/mman.h"
#include "sys/time.h"

#ifndef FILENAME_MAX
#define FILENAME_MAX 256
#endif

#ifndef SQLITE_MAX_PATHLEN
#define SQLITE_MAX_PATHLEN 256
#endif

#ifndef O_LARGEFILE
#define O_LARGEFILE 0
#endif

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0x1000
#endif

#ifndef _SC_PAGESIZE
#define _SC_PAGESIZE 30
#endif

#ifndef PROT_READ
#define PROT_READ 0x1
#endif

static int yam_utimes(const char *path, const struct timeval times[2]) {
    (void)path; (void)times;
    return 0;
}
static int yam_fchmod(int fd, unsigned int mode) {
    (void)fd; (void)mode;
    return 0;
}

#define utimes yam_utimes
#define fchmod yam_fchmod

#ifndef SQLITE_OMIT_LOAD_EXTENSION
#define SQLITE_OMIT_LOAD_EXTENSION 1
#endif

#ifndef SQLITE_THREADSAFE
#define SQLITE_THREADSAFE 0
#endif

#ifndef SQLITE_TEMP_STORE
#define SQLITE_TEMP_STORE 2
#endif

#ifndef SQLITE_MAX_MMAP_SIZE
#define SQLITE_MAX_MMAP_SIZE 0
#endif

#ifndef SQLITE_DISABLE_LFS
#define SQLITE_DISABLE_LFS 1
#endif

/* Avoid ABI layout mismatch between libc struct stat (96B) and PAL linux_stat64 (144B) */
static void yam_sq_fill_stat(struct stat *dst, const yam_stat_t *src) {
    dst->st_dev     = (dev_t)src->dev;
    dst->st_ino     = (ino_t)src->ino;
    dst->st_mode    = (mode_t)src->mode;
    dst->st_nlink   = (u32)(src->nlink ? src->nlink : 1u);
    dst->st_uid     = (u32)src->uid;
    dst->st_gid     = (u32)src->gid;
    dst->st_rdev    = (dev_t)src->rdev;
    dst->st_size    = (off_t)src->size;
    dst->st_blksize = (long)(src->blksize ? src->blksize : 512u);
    dst->st_blocks  = (long)src->blocks;
    dst->st_atime   = (time_t)src->atime;
    dst->st_mtime   = (time_t)src->mtime;
    dst->st_ctime   = (time_t)src->ctime;
}

static int yam_sq_stat(const char *path, struct stat *st) {
    if (!path || !st) { errno = EINVAL; return -1; }
    yam_stat_t yst;
    if ((i64)syscall2(SYS_STAT, (u64)(uintptr_t)path, (u64)(uintptr_t)&yst) < 0) {
        errno = ENOENT;
        return -1;
    }
    yam_sq_fill_stat(st, &yst);
    return 0;
}

static int yam_sq_lstat(const char *path, struct stat *st) {
    if (!path || !st) { errno = EINVAL; return -1; }
    yam_stat_t yst;
    if ((i64)syscall2(SYS_LSTAT, (u64)(uintptr_t)path, (u64)(uintptr_t)&yst) < 0) {
        errno = ENOENT;
        return -1;
    }
    yam_sq_fill_stat(st, &yst);
    return 0;
}

static int yam_sq_fstat(int fd, struct stat *st) {
    if (fd < 0 || !st) { errno = EBADF; return -1; }
    yam_stat_t yst;
    if ((i64)syscall2(SYS_FSTAT, (u64)fd, (u64)(uintptr_t)&yst) < 0) {
        errno = EBADF;
        return -1;
    }
    yam_sq_fill_stat(st, &yst);
    return 0;
}

static int yam_sq_open(const char *path, int flags, ...) {
    if (!path) { errno = EFAULT; return -1; }
    int fd = (int)syscall2(SYS_OPEN, (u64)(uintptr_t)path, (u64)flags);
    if (fd < 0) {
        errno = ((flags & O_CREAT) && (flags & O_EXCL)) ? EEXIST : ENOENT;
        return -1;
    }
    return fd;
}

/* Avoid type name collision between <nexus/types.h> and sqlite3 internal aliases */
#define i8  sqlite_i8_alias
#define u8  sqlite_u8_alias
#define i16 sqlite_i16_alias
#define u16 sqlite_u16_alias
#define u32 sqlite_u32_alias
#define i64 sqlite_i64_alias
#define u64 sqlite_u64_alias

#define stat(p, s)  yam_sq_stat((p), (s))
#define lstat(p, s) yam_sq_lstat((p), (s))
#define fstat(f, s) yam_sq_fstat((f), (s))
#define open        yam_sq_open

#include "../../../../third_party/sqlite3/sqlite3.c"
