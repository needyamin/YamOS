#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>

#include "../libyam/syscall.h"

/* Linux x86_64 errno values expected by Rust std (x86_64-unknown-linux-gnu) */
#define PAL_EPERM        1
#define PAL_ENOENT       2
#define PAL_ESRCH        3
#define PAL_EINTR        4
#define PAL_EIO          5
#define PAL_EBADF        9
#define PAL_ECHILD       10
#define PAL_EAGAIN       11
#define PAL_ENOMEM       12
#define PAL_EACCES       13
#define PAL_EFAULT       14
#define PAL_EBUSY        16
#define PAL_EEXIST       17
#define PAL_EXDEV        18
#define PAL_ENODEV       19
#define PAL_ENOTDIR      20
#define PAL_EISDIR       21
#define PAL_EINVAL       22
#define PAL_EMFILE       24
#define PAL_ENOTTY       25
#define PAL_ENOSPC       28
#define PAL_ESPIPE       29
#define PAL_EROFS        30
#define PAL_EPIPE        32
#define PAL_ERANGE       34
#define PAL_ENAMETOOLONG 36
#define PAL_ENOSYS       38
#define PAL_ENOTEMPTY    39
#define PAL_ENOTSOCK     88
#define PAL_EOPNOTSUPP   95
#define PAL_EADDRINUSE   98
#define PAL_ECONNABORTED 103
#define PAL_ECONNRESET   104
#define PAL_ETIMEDOUT    110
#define PAL_ECONNREFUSED 111
#define PAL_EINPROGRESS  115

int *__errno_location(void);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);

typedef struct pal_alloc_hdr {
    size_t total_size;
    uint32_t magic;
    uint32_t _pad;
    size_t usable_size;
    void *raw_base;
} pal_alloc_hdr_t;

#define PAL_ALLOC_MAGIC 0x59414D4Du /* "YAMM" */

static volatile int g_arena_lock = 0;
static uint8_t *g_arena_ptr = NULL;
static size_t g_arena_rem = 0;

typedef struct pal_free_blk {
    size_t size;
    struct pal_free_blk *next;
} pal_free_blk_t;

static pal_free_blk_t *g_free_lists[12];

static int size_class_for(size_t sz) {
    size_t s = 32;
    for (int i = 0; i < 11; i++, s <<= 1) {
        if (sz <= s) return i;
    }
    return -1; /* >= 64 KiB -> direct mmap */
}

static size_t class_size_at(int cls) {
    return (size_t)32u << (unsigned)cls;
}

static void *raw_mmap_anon(size_t len) {
    size_t aligned = (len + 4095u) & ~(size_t)4095u;
    int64_t rc = (int64_t)syscall6(SYS_MMAP, 0, (uint64_t)aligned, 0x3, 0x22, (uint64_t)-1, 0);
    if (rc <= 0 || rc == -1) return NULL;
    return (void *)(uintptr_t)rc;
}

static void arena_lock(void) {
    while (__atomic_test_and_set(&g_arena_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause");
    }
}

static void arena_unlock(void) {
    __atomic_clear(&g_arena_lock, __ATOMIC_RELEASE);
}

void *malloc(size_t size) {
    if (size == 0) size = 1;
    int cls = size_class_for(size);
    if (cls >= 0) {
        size_t block_payload = class_size_at(cls);
        size_t hdr_sz = (sizeof(pal_alloc_hdr_t) + 15u) & ~(size_t)15u;
        size_t total = hdr_sz + block_payload;

        arena_lock();
        pal_free_blk_t *blk = g_free_lists[cls];
        if (blk) {
            g_free_lists[cls] = blk->next;
            arena_unlock();
            pal_alloc_hdr_t *h = (pal_alloc_hdr_t *)blk;
            h->magic = PAL_ALLOC_MAGIC;
            h->total_size = 0; /* pooled */
            h->usable_size = block_payload;
            h->raw_base = (void *)(uintptr_t)cls;
            return (uint8_t *)h + hdr_sz;
        }
        if (g_arena_rem < total) {
            size_t slab_sz = 256u * 1024u;
            void *slab = raw_mmap_anon(slab_sz);
            if (!slab) {
                arena_unlock();
                *__errno_location() = PAL_ENOMEM;
                return NULL;
            }
            g_arena_ptr = (uint8_t *)slab;
            g_arena_rem = slab_sz;
        }
        uint8_t *p = g_arena_ptr;
        g_arena_ptr += total;
        g_arena_rem -= total;
        arena_unlock();

        pal_alloc_hdr_t *h = (pal_alloc_hdr_t *)p;
        h->magic = PAL_ALLOC_MAGIC;
        h->total_size = 0; /* pooled */
        h->usable_size = block_payload;
        h->raw_base = (void *)(uintptr_t)cls;
        return p + hdr_sz;
    }

    size_t hdr_sz = (sizeof(pal_alloc_hdr_t) + 15u) & ~(size_t)15u;
    size_t total = (hdr_sz + size + 4095u) & ~(size_t)4095u;
    void *base = raw_mmap_anon(total);
    if (!base) {
        *__errno_location() = PAL_ENOMEM;
        return NULL;
    }
    pal_alloc_hdr_t *h = (pal_alloc_hdr_t *)base;
    h->magic = PAL_ALLOC_MAGIC;
    h->total_size = total;
    h->usable_size = total - hdr_sz;
    h->raw_base = base;
    return (uint8_t *)base + hdr_sz;
}

void free(void *ptr) {
    if (!ptr) return;
    size_t hdr_sz = (sizeof(pal_alloc_hdr_t) + 15u) & ~(size_t)15u;
    pal_alloc_hdr_t *h = (pal_alloc_hdr_t *)((uint8_t *)ptr - hdr_sz);
    if (h->magic != PAL_ALLOC_MAGIC) return;
    if (h->total_size == 0) {
        int cls = (int)(uintptr_t)h->raw_base;
        if (cls >= 0 && cls < 12) {
            pal_free_blk_t *blk = (pal_free_blk_t *)h;
            arena_lock();
            blk->next = g_free_lists[cls];
            g_free_lists[cls] = blk;
            arena_unlock();
        }
        return;
    }
    if (h->raw_base) {
        syscall2(SYS_MUNMAP, (uint64_t)(uintptr_t)h->raw_base, (uint64_t)h->total_size);
    }
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb && size > ((size_t)-1) / nmemb) {
        *__errno_location() = PAL_ENOMEM;
        return NULL;
    }
    size_t total = nmemb * size;
    void *p = malloc(total);
    if (p) memset(p, 0, total);
    return p;
}

void *realloc(void *ptr, size_t new_size) {
    if (!ptr) return malloc(new_size);
    if (new_size == 0) {
        free(ptr);
        return NULL;
    }
    size_t hdr_sz = (sizeof(pal_alloc_hdr_t) + 15u) & ~(size_t)15u;
    pal_alloc_hdr_t *h = (pal_alloc_hdr_t *)((uint8_t *)ptr - hdr_sz);
    if (h->magic == PAL_ALLOC_MAGIC && h->usable_size >= new_size) {
        return ptr;
    }
    void *np = malloc(new_size);
    if (!np) return NULL;
    size_t copy_n = (h->magic == PAL_ALLOC_MAGIC && h->usable_size < new_size)
                        ? h->usable_size
                        : new_size;
    memcpy(np, ptr, copy_n);
    free(ptr);
    return np;
}

int posix_memalign(void **memptr, size_t alignment, size_t size) {
    if (!memptr || alignment < sizeof(void *) || (alignment & (alignment - 1)) != 0) {
        return PAL_EINVAL;
    }
    if (alignment <= 16) {
        void *p = malloc(size);
        if (!p) return PAL_ENOMEM;
        *memptr = p;
        return 0;
    }
    size_t hdr_sz = (sizeof(pal_alloc_hdr_t) + 15u) & ~(size_t)15u;
    size_t total = (size + alignment + hdr_sz + 4095u) & ~(size_t)4095u;
    void *base = raw_mmap_anon(total);
    if (!base) return PAL_ENOMEM;
    uintptr_t raw = (uintptr_t)base + hdr_sz;
    uintptr_t aligned = (raw + alignment - 1u) & ~(uintptr_t)(alignment - 1u);
    pal_alloc_hdr_t *h = (pal_alloc_hdr_t *)(aligned - hdr_sz);
    h->magic = PAL_ALLOC_MAGIC;
    h->total_size = total;
    h->usable_size = (size_t)(((uintptr_t)base + total) - aligned);
    h->raw_base = base;
    *memptr = (void *)aligned;
    return 0;
}

void *mmap64(void *addr, size_t len, int prot, int flags, int fd, int64_t offset) {
    int64_t rc = (int64_t)syscall6(SYS_MMAP, (uint64_t)(uintptr_t)addr, (uint64_t)len,
                                   (uint64_t)(uint32_t)prot, (uint64_t)(uint32_t)flags,
                                   (uint64_t)(int64_t)fd, (uint64_t)offset);
    if (rc == -1) {
        *__errno_location() = ((prot & 0x4) != 0) ? PAL_EPERM : PAL_ENOMEM;
        return (void *)(intptr_t)-1;
    }
    return (void *)(uintptr_t)rc;
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, int64_t offset) {
    return mmap64(addr, len, prot, flags, fd, offset);
}

int munmap(void *addr, size_t len) {
    int rc = (int)syscall2(SYS_MUNMAP, (uint64_t)(uintptr_t)addr, (uint64_t)len);
    if (rc < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    return 0;
}

int mprotect(void *addr, size_t len, int prot) {
    int rc = (int)syscall3(SYS_MPROTECT, (uint64_t)(uintptr_t)addr, (uint64_t)len,
                           (uint64_t)(uint32_t)prot);
    if (rc < 0) {
        *__errno_location() = (rc == -1) ? PAL_EPERM : PAL_EINVAL;
        return -1;
    }
    return 0;
}

int madvise(void *addr, size_t len, int advice) {
    int rc = (int)syscall3(SYS_MADVISE, (uint64_t)(uintptr_t)addr, (uint64_t)len,
                           (uint64_t)(uint32_t)advice);
    if (rc < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    return 0;
}

/* ---- SysV & POSIX Shared Memory (+ 2 MiB HugePage Buffers) ---- */
int shmget(int key, size_t size, int shmflg) {
    yam_shm_arg_t arg;
    memset(&arg, 0, sizeof(arg));
    arg.key = key;
    arg.size = (uint64_t)size;
    if (shmflg & 01000 /* IPC_CREAT */) arg.flags |= YAM_SHM_CREATE;
    if (shmflg & 04000 /* SHM_HUGETLB */) arg.flags |= YAM_SHM_HUGETLB;
    int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_GET, (uint64_t)(uintptr_t)&arg, 0, 0);
    if (rc < 0) {
        *__errno_location() = -rc;
        return -1;
    }
    return rc;
}

void *shmat(int shmid, const void *shmaddr, int shmflg) {
    (void)shmaddr;
    uint32_t prot = (shmflg & 010000 /* SHM_RDONLY */) ? 0x1u : 0x3u;
    int64_t rc = (int64_t)syscall4(SYS_SHM_CTL, YAM_SHM_OP_ATTACH, (uint64_t)shmid, (uint64_t)prot, 0);
    if (rc <= 0) {
        *__errno_location() = (rc < 0) ? (int)(-rc) : PAL_ENOMEM;
        return (void *)(intptr_t)-1;
    }
    return (void *)(uintptr_t)rc;
}

int shmdt(const void *shmaddr) {
    int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_DETACH, (uint64_t)(uintptr_t)shmaddr, 0, 0);
    if (rc < 0) {
        *__errno_location() = -rc;
        return -1;
    }
    return 0;
}

int shmctl(int shmid, int cmd, void *buf) {
    if (cmd == 0 /* IPC_RMID */) {
        int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_UNLINK, (uint64_t)shmid, 0, 0);
        if (rc < 0) { *__errno_location() = -rc; return -1; }
        return 0;
    }
    if (cmd == 2 /* IPC_STAT */ && buf) {
        yam_shm_arg_t arg;
        memset(&arg, 0, sizeof(arg));
        int rc = (int)syscall4(SYS_SHM_CTL, YAM_SHM_OP_STAT, (uint64_t)shmid, (uint64_t)(uintptr_t)&arg, 0);
        if (rc < 0) { *__errno_location() = -rc; return -1; }
        memcpy(buf, &arg, sizeof(arg));
        return 0;
    }
    return 0;
}
