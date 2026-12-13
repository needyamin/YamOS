#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>

#include "../libyam/syscall.h"

#define PAL_EPERM        1
#define PAL_ESRCH        3
#define PAL_EINTR        4
#define PAL_EAGAIN       11
#define PAL_ENOMEM       12
#define PAL_EFAULT       14
#define PAL_EINVAL       22
#define PAL_ENOSYS       38
#define PAL_ETIMEDOUT    110

#define PAL_PTHREAD_KEYS_MAX 128

extern uint8_t __yam_tdata_start[];
extern uint8_t __yam_tdata_end[];
extern uint8_t __yam_tbss_end[];

void *malloc(size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
void *mmap64(void *addr, size_t len, int prot, int flags, int fd, int64_t offset);
int munmap(void *addr, size_t len);
int *__errno_location(void);
int open64(const char *path, int oflag, ...);
int64_t read(int fd, void *buf, size_t count);
int close(int fd);

typedef struct pal_dtor_entry {
    void (*dtor)(void *);
    void *obj;
    struct pal_dtor_entry *next;
} pal_dtor_entry_t;

typedef struct pal_tcb {
    struct pal_tcb *self;       /* offset 0: required by %fs:0 */
    void *dtv;                  /* offset 8 */
    uint64_t tid;               /* kernel thread id */
    int err_no;                 /* per-thread errno */
    int detached;
    void *stack_base;
    size_t stack_size;
    void *retval;
    uint32_t join_futex;        /* 0=running, 1=exited */
    void *raw_alloc;
    size_t raw_alloc_size;
    void *specific[PAL_PTHREAD_KEYS_MAX];
    pal_dtor_entry_t *cxa_dtors;
    struct pal_tcb *next;
} pal_tcb_t;

typedef struct {
    size_t stack_size;
    int detach_state;
} pal_pthread_attr_t;

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} pal_timespec_t;

static volatile int g_tls_lock = 0;
static pal_tcb_t *g_main_tcb = NULL;
static void (*g_key_dtors[PAL_PTHREAD_KEYS_MAX])(void *);
static uint8_t g_key_used[PAL_PTHREAD_KEYS_MAX];

static inline void pal_tls_lock(void) {
    while (__atomic_test_and_set(&g_tls_lock, __ATOMIC_ACQUIRE)) __asm__ volatile("pause");
}

static inline void pal_tls_unlock(void) {
    __atomic_clear(&g_tls_lock, __ATOMIC_RELEASE);
}

static size_t static_tls_size(void) {
    uintptr_t s = (uintptr_t)__yam_tdata_start;
    uintptr_t e = (uintptr_t)__yam_tbss_end;
    if (e <= s) return 0;
    size_t raw = (size_t)(e - s);
    return (raw + 63u) & ~(size_t)63u;
}

static pal_tcb_t *alloc_tcb_with_tls(void) {
    size_t tls_sz = static_tls_size();
    size_t total = (tls_sz + sizeof(pal_tcb_t) + 63u) & ~(size_t)63u;
    void *raw = mmap64(NULL, total, 0x3, 0x22, -1, 0);
    if (raw == (void *)(intptr_t)-1 || !raw) return NULL;
    memset(raw, 0, total);
    uint8_t *base = (uint8_t *)raw;
    pal_tcb_t *tcb = (pal_tcb_t *)(base + tls_sz);
    size_t tdata_sz = (uintptr_t)__yam_tdata_end > (uintptr_t)__yam_tdata_start
                          ? (size_t)((uintptr_t)__yam_tdata_end - (uintptr_t)__yam_tdata_start)
                          : 0;
    if (tdata_sz > 0 && tdata_sz <= tls_sz) {
        memcpy(base + tls_sz - tls_sz, __yam_tdata_start, tdata_sz);
    }
    tcb->self = tcb;
    tcb->raw_alloc = raw;
    tcb->raw_alloc_size = total;
    return tcb;
}

static inline pal_tcb_t *current_tcb(void) {
    uint64_t fs = 0;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(fs));
    if (fs >= 0x1000ULL && fs < 0x0000800000000000ULL) {
        pal_tcb_t *p = (pal_tcb_t *)(uintptr_t)fs;
        if (p->self == p) return p;
    }
    return g_main_tcb;
}

int *__errno_location(void) {
    pal_tcb_t *tcb = current_tcb();
    if (tcb) return &tcb->err_no;
    static int fallback_errno = 0;
    return &fallback_errno;
}

typedef struct {
    uintptr_t ti_module;
    uintptr_t ti_offset;
} tls_index_t;

void *__tls_get_addr(tls_index_t *ti) {
    pal_tcb_t *tcb = current_tcb();
    if (!tcb) return NULL;
    size_t tls_sz = static_tls_size();
    uint8_t *tbase = (uint8_t *)tcb - tls_sz;
    return tbase + (ti ? ti->ti_offset : 0);
}

int __cxa_thread_atexit_impl(void (*dtor)(void *), void *obj, void *dso_symbol) {
    (void)dso_symbol;
    pal_tcb_t *tcb = current_tcb();
    if (!tcb || !dtor) return 0;
    pal_dtor_entry_t *ent = (pal_dtor_entry_t *)malloc(sizeof(pal_dtor_entry_t));
    if (!ent) return -1;
    ent->dtor = dtor;
    ent->obj = obj;
    ent->next = tcb->cxa_dtors;
    tcb->cxa_dtors = ent;
    return 0;
}

void __yam_pal_thread_init(void) {
    pal_tcb_t *tcb = alloc_tcb_with_tls();
    if (!tcb) return;
    tcb->tid = syscall0(SYS_GETPID);
    g_main_tcb = tcb;
    syscall2(SYS_ARCH_PRCTL, YAM_ARCH_SET_FS, (uint64_t)(uintptr_t)tcb);
}

static void run_thread_destructors(pal_tcb_t *tcb) {
    if (!tcb) return;
    while (tcb->cxa_dtors) {
        pal_dtor_entry_t *ent = tcb->cxa_dtors;
        tcb->cxa_dtors = ent->next;
        void (*fn)(void *) = ent->dtor;
        void *obj = ent->obj;
        free(ent);
        if (fn) fn(obj);
    }
    for (int pass = 0; pass < 4; pass++) {
        int any = 0;
        for (int k = 0; k < PAL_PTHREAD_KEYS_MAX; k++) {
            void *val = tcb->specific[k];
            if (val && g_key_used[k] && g_key_dtors[k]) {
                tcb->specific[k] = NULL;
                g_key_dtors[k](val);
                any = 1;
            }
        }
        if (!any) break;
    }
}

typedef struct {
    void *(*start_routine)(void *);
    void *arg;
    pal_tcb_t *tcb;
} pal_thread_start_t;

static void pal_thread_trampoline(pal_thread_start_t *bs) {
    void *(*fn)(void *) = bs->start_routine;
    void *arg = bs->arg;
    pal_tcb_t *tcb = bs->tcb;
    free(bs);

    tcb->tid = syscall0(SYS_GETPID);
    void *ret = fn(arg);
    tcb->retval = ret;
    run_thread_destructors(tcb);
    __atomic_store_n(&tcb->join_futex, 1u, __ATOMIC_RELEASE);
    syscall6(SYS_FUTEX, (uint64_t)(uintptr_t)&tcb->join_futex, FUTEX_WAKE, 0x7FFFFFFF, 0, 0, 0);
    if (__atomic_load_n(&tcb->detached, __ATOMIC_ACQUIRE)) {
        if (tcb->stack_base && tcb->stack_size) {
            /* Stack is still in use while calling SYS_THREAD_EXIT; kernel leaves stack clean */
        }
    }
    syscall1(SYS_THREAD_EXIT, 0);
    for (;;) syscall0(SYS_YIELD);
}

int pthread_create(uintptr_t *thread, const void *attr,
                   void *(*start_routine)(void *), void *arg) {
    if (!thread || !start_routine) return PAL_EINVAL;
    size_t stack_size = 2u * 1024u * 1024u;
    int detached = 0;
    if (attr) {
        const pal_pthread_attr_t *pa = (const pal_pthread_attr_t *)attr;
        if (pa->stack_size >= 64u * 1024u) {
            stack_size = (pa->stack_size + 4095u) & ~(size_t)4095u;
        }
        detached = pa->detach_state;
    }
    void *stack = mmap64(NULL, stack_size, 0x3, 0x22, -1, 0);
    if (stack == (void *)(intptr_t)-1 || !stack) return PAL_ENOMEM;

    pal_tcb_t *tcb = alloc_tcb_with_tls();
    if (!tcb) {
        munmap(stack, stack_size);
        return PAL_ENOMEM;
    }
    tcb->stack_base = stack;
    tcb->stack_size = stack_size;
    tcb->detached = detached;
    tcb->join_futex = 0;

    pal_thread_start_t *bs = (pal_thread_start_t *)malloc(sizeof(pal_thread_start_t));
    if (!bs) {
        munmap(tcb->raw_alloc, tcb->raw_alloc_size);
        munmap(stack, stack_size);
        return PAL_ENOMEM;
    }
    bs->start_routine = start_routine;
    bs->arg = arg;
    bs->tcb = tcb;

    uintptr_t top = ((uintptr_t)stack + stack_size) & ~(uintptr_t)15u;
    top -= 8u; /* SysV ABI misaligned-before-call entry simulation */

    int64_t tid = (int64_t)syscall4(SYS_THREAD_CREATE,
                                    (uint64_t)(uintptr_t)pal_thread_trampoline,
                                    (uint64_t)top,
                                    (uint64_t)(uintptr_t)bs,
                                    (uint64_t)(uintptr_t)tcb);
    if (tid < 0) {
        free(bs);
        munmap(tcb->raw_alloc, tcb->raw_alloc_size);
        munmap(stack, stack_size);
        return PAL_EAGAIN;
    }
    tcb->tid = (uint64_t)tid;
    *thread = (uintptr_t)tcb;
    return 0;
}

int pthread_join(uintptr_t thread, void **retval) {
    pal_tcb_t *tcb = (pal_tcb_t *)thread;
    if (!tcb || tcb->self != tcb) return PAL_ESRCH;
    while (__atomic_load_n(&tcb->join_futex, __ATOMIC_ACQUIRE) == 0) {
        syscall6(SYS_FUTEX, (uint64_t)(uintptr_t)&tcb->join_futex, FUTEX_WAIT, 0, 0, 0, 0);
    }
    if (retval) *retval = tcb->retval;
    if (tcb->stack_base && tcb->stack_size) {
        munmap(tcb->stack_base, tcb->stack_size);
    }
    if (tcb->raw_alloc && tcb->raw_alloc_size) {
        munmap(tcb->raw_alloc, tcb->raw_alloc_size);
    }
    return 0;
}

int pthread_detach(uintptr_t thread) {
    pal_tcb_t *tcb = (pal_tcb_t *)thread;
    if (!tcb) return PAL_ESRCH;
    __atomic_store_n(&tcb->detached, 1, __ATOMIC_RELEASE);
    return 0;
}

uintptr_t pthread_self(void) {
    return (uintptr_t)current_tcb();
}

int pthread_attr_init(void *attr) {
    if (!attr) return PAL_EINVAL;
    pal_pthread_attr_t *pa = (pal_pthread_attr_t *)attr;
    pa->stack_size = 2u * 1024u * 1024u;
    pa->detach_state = 0;
    return 0;
}

int pthread_attr_destroy(void *attr) {
    (void)attr;
    return 0;
}

int pthread_attr_setstacksize(void *attr, size_t stacksize) {
    if (!attr) return PAL_EINVAL;
    ((pal_pthread_attr_t *)attr)->stack_size = stacksize;
    return 0;
}

int pthread_attr_getstack(const void *attr, void **stackaddr, size_t *stacksize) {
    const pal_pthread_attr_t *pa = (const pal_pthread_attr_t *)attr;
    pal_tcb_t *tcb = current_tcb();
    if (stackaddr) *stackaddr = tcb ? tcb->stack_base : NULL;
    if (stacksize) *stacksize = pa && pa->stack_size ? pa->stack_size
                                                     : (tcb ? tcb->stack_size : 1024u * 1024u);
    return 0;
}

int pthread_attr_getguardsize(const void *attr, size_t *guardsize) {
    (void)attr;
    if (guardsize) *guardsize = 4096;
    return 0;
}

int pthread_getattr_np(uintptr_t thread, void *attr) {
    pal_tcb_t *tcb = (pal_tcb_t *)thread;
    if (!attr) return PAL_EINVAL;
    pal_pthread_attr_t *pa = (pal_pthread_attr_t *)attr;
    pa->stack_size = (tcb && tcb->stack_size) ? tcb->stack_size : 1024u * 1024u;
    pa->detach_state = (tcb && tcb->detached) ? 1 : 0;
    return 0;
}

int pthread_key_create(unsigned int *key, void (*destructor)(void *)) {
    if (!key) return PAL_EINVAL;
    pal_tls_lock();
    for (unsigned int i = 0; i < PAL_PTHREAD_KEYS_MAX; i++) {
        if (!g_key_used[i]) {
            g_key_used[i] = 1;
            g_key_dtors[i] = destructor;
            pal_tls_unlock();
            *key = i;
            return 0;
        }
    }
    pal_tls_unlock();
    return PAL_EAGAIN;
}

int pthread_key_delete(unsigned int key) {
    if (key >= PAL_PTHREAD_KEYS_MAX) return PAL_EINVAL;
    pal_tls_lock();
    g_key_used[key] = 0;
    g_key_dtors[key] = NULL;
    pal_tls_unlock();
    return 0;
}

int pthread_setspecific(unsigned int key, const void *value) {
    if (key >= PAL_PTHREAD_KEYS_MAX) return PAL_EINVAL;
    pal_tcb_t *tcb = current_tcb();
    if (!tcb) return PAL_EINVAL;
    tcb->specific[key] = (void *)value;
    return 0;
}

void *pthread_getspecific(unsigned int key) {
    if (key >= PAL_PTHREAD_KEYS_MAX) return NULL;
    pal_tcb_t *tcb = current_tcb();
    return tcb ? tcb->specific[key] : NULL;
}

int pthread_setname_np(uintptr_t thread, const char *name) {
    (void)thread; (void)name;
    return 0;
}

int sched_yield(void) {
    syscall0(SYS_YIELD);
    return 0;
}

int sched_getaffinity(int pid, size_t cpusetsize, void *mask) {
    (void)pid;
    if (!mask || cpusetsize == 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    memset(mask, 0, cpusetsize);
    yam_sched_info_t sinfo;
    uint32_t cpus = 1;
    if (syscall1(SYS_SCHED_INFO, (uint64_t)(uintptr_t)&sinfo) == 0 && sinfo.schedulable_cpus > 0) {
        cpus = sinfo.schedulable_cpus;
    }
    uint8_t *b = (uint8_t *)mask;
    for (uint32_t c = 0; c < cpus && (c >> 3) < cpusetsize; c++) {
        b[c >> 3] |= (uint8_t)(1u << (c & 7u));
    }
    return 0;
}

int gettid(void) {
    return (int)syscall0(SYS_GETPID);
}

/* Linux x86_64 raw syscall numbers used by Rust std (futex, getrandom, gettid, statx) */
#define LINUX_SYS_read       0
#define LINUX_SYS_write      1
#define LINUX_SYS_gettid     186
#define LINUX_SYS_futex      202
#define LINUX_SYS_getrandom  318
#define LINUX_SYS_statx      332

int getrandom(void *buf, size_t buflen, unsigned int flags) {
    (void)flags;
    if (!buf && buflen > 0) {
        *__errno_location() = PAL_EFAULT;
        return -1;
    }
    if (buflen == 0) return 0;
    int fd = open64("/dev/urandom", 0);
    if (fd < 0) {
        *__errno_location() = PAL_ENOSYS;
        return -1;
    }
    size_t done = 0;
    while (done < buflen) {
        int64_t r = read(fd, (uint8_t *)buf + done, buflen - done);
        if (r <= 0) break;
        done += (size_t)r;
    }
    close(fd);
    if (done == 0) {
        *__errno_location() = PAL_EAGAIN;
        return -1;
    }
    return (int)done;
}

long syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    uint64_t a1 = va_arg(ap, uint64_t);
    uint64_t a2 = va_arg(ap, uint64_t);
    uint64_t a3 = va_arg(ap, uint64_t);
    uint64_t a4 = va_arg(ap, uint64_t);
    uint64_t a5 = va_arg(ap, uint64_t);
    uint64_t a6 = va_arg(ap, uint64_t);
    va_end(ap);

    switch (number) {
    case LINUX_SYS_gettid:
        return (long)syscall0(SYS_GETPID);
    case LINUX_SYS_futex: {
        int op = (int)(uint32_t)a2;
        int cmd = op & ~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
        uint64_t to_arg = a4;
        pal_timespec_t abs_ts;
        /* In Rust std FUTEX_WAIT uses a relative timeout; YamOS FUTEX_WAIT handles relative ts.
         * Translate FUTEX_WAIT_BITSET with CLOCK_MONOTONIC(0) to FUTEX_CLOCK_REALTIME if needed. */
        if (cmd == FUTEX_WAIT_BITSET && !(op & FUTEX_CLOCK_REALTIME) && a4 != 0) {
            const pal_timespec_t *in_ts = (const pal_timespec_t *)(uintptr_t)a4;
            abs_ts = *in_ts;
            to_arg = (uint64_t)(uintptr_t)&abs_ts;
        }
        int64_t rc = (int64_t)syscall6(SYS_FUTEX, a1, a2, a3, to_arg, a5, a6);
        if (rc < 0) {
            *__errno_location() = (int)(-rc);
            return -1;
        }
        return (long)rc;
    }
    case LINUX_SYS_getrandom:
        return (long)getrandom((void *)(uintptr_t)a1, (size_t)a2, (unsigned int)a3);
    case LINUX_SYS_statx:
        *__errno_location() = PAL_ENOSYS;
        return -1;
    default:
        *__errno_location() = PAL_ENOSYS;
        return -1;
    }
}
