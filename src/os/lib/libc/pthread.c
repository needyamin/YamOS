/* ============================================================================
 * YamKernel — POSIX pthread (User-Space libc) — Phase 1.1 hardening
 * Mutex: futex-backed spinlock.
 * Condvar: futex-backed wait/wake.
 * TLS keys: per-thread table stored in FS-segment TLS block.
 * ============================================================================ */
#include "pthread.h"
#include "stdlib.h"
#include "errno.h"
#include "unistd.h"
#include "../libyam/syscall.h"

/* ---- Internal futex helpers ------------------------------------------------ */

static inline void futex_wait(volatile int *addr, int expected) {
    syscall6(SYS_FUTEX, (u64)(usize)addr, FUTEX_WAIT, (u64)(unsigned)expected, 0, 0, 0);
}

static inline int futex_wait_abstime(volatile int *addr, int expected,
                                     const struct timespec *abstime) {
    yam_timespec_t yts;
    u64 ts_ptr = 0;
    if (abstime) {
        yts.tv_sec = abstime->tv_sec;
        yts.tv_nsec = abstime->tv_nsec;
        ts_ptr = (u64)(usize)&yts;
    }
    return (int)(i64)syscall6(SYS_FUTEX, (u64)(usize)addr,
                              FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                              (u64)(unsigned)expected, ts_ptr, 0,
                              FUTEX_BITSET_MATCH_ANY);
}

static inline void futex_wake(volatile int *addr, int count) {
    syscall6(SYS_FUTEX, (u64)(usize)addr, FUTEX_WAKE, (u64)(unsigned)count, 0, 0, 0);
}

/* ---- TLS block (stored at FS base) ----------------------------------------
 * When a thread is created via pthread_create, we allocate a tls_block_t
 * and pass its address as tls_base to SYS_THREAD_CREATE.  The kernel writes
 * it to IA32_FS_BASE so that  __builtin_thread_pointer() / %fs:0  returns it.
 *
 * Layout keeps the self pointer at offset 0 (glibc-compatible).
 * -------------------------------------------------------------------------*/
#define PTHREAD_KEYS_MAX_IMPL 128

typedef struct tls_block {
    struct tls_block  *self;          /* offset 0: must be first */
    void             **dtv;           /* offset 8: dynamic thread vector */
    u64                tid;           /* kernel thread id */
    int                err_no;        /* offset 24: per-thread errno */
    int                cancelled;
    int                detached;
    void              *stack_base;
    size_t             stack_size;
    void              *retval;
    void              *tls_alloc;
    size_t             tls_alloc_size;
    struct tls_block  *next;
    void              *specific[PTHREAD_KEYS_MAX_IMPL]; /* pthread_key values */
} tls_block_t;

__attribute__((weak)) void *__yam_ldso_alloc_thread_tls(usize tcb_size, void **out_alloc, usize *out_alloc_sz);
__attribute__((weak)) void  __yam_ldso_free_thread_tls(void *alloc, usize alloc_sz);

static volatile int g_tls_reg_lock = 0;
static tls_block_t *g_tls_reg_head = NULL;

static inline void tls_reg_lock(void) {
    while (__atomic_test_and_set(&g_tls_reg_lock, __ATOMIC_ACQUIRE))
        __asm__ volatile("pause");
}

static inline void tls_reg_unlock(void) {
    __atomic_clear(&g_tls_reg_lock, __ATOMIC_RELEASE);
}

/* Global key destructor table */
static void (*key_dtors[PTHREAD_KEYS_MAX_IMPL])(void *);
static int   key_used[PTHREAD_KEYS_MAX_IMPL];

/* ---- Inline TLS read -------------------------------------------------------*/
static inline tls_block_t *tls_self(void) {
    tls_block_t *p;
    /* Read %fs:0 — the self pointer */
    __asm__ volatile("movq %%fs:0, %0" : "=r"(p));
    return p;
}

/* ---- Thread bootstrap -------------------------------------------------------*/
typedef struct {
    void *(*func)(void *);
    void *arg;
    tls_block_t *tls;
} thread_bootstrap_t;

static void thread_wrapper(thread_bootstrap_t *bs) {
    /* TLS is already live (kernel wrote FS base before first instruction) */
    void *(*func)(void *) = bs->func;
    void *arg             = bs->arg;
    free(bs);

    void *ret = func(arg);
    pthread_exit(ret);
}

/* ---- pthread_create --------------------------------------------------------*/
int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*start_routine)(void *), void *arg) {
    (void)attr;

    /* Allocate stack via mmap so pthread_join returns 100% of pages to kernel */
    size_t stack_size = 64 * 1024; /* 64 KB demand-paged user stack */
    i64 mapped = (i64)syscall6(SYS_MMAP, 0, (u64)stack_size, 0x3 /* RW */,
                               0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, (u64)-1, 0);
    if (mapped == -1 || mapped == 0) return ENOMEM;
    void *stack = (void *)(usize)mapped;

    tls_block_t *tls = NULL;
    void *tls_alloc = NULL;
    usize tls_alloc_sz = 0;
    if (__yam_ldso_alloc_thread_tls) {
        tls = (tls_block_t *)__yam_ldso_alloc_thread_tls(sizeof(tls_block_t),
                                                         &tls_alloc, &tls_alloc_sz);
        if (!tls) { syscall2(SYS_MUNMAP, (u64)mapped, (u64)stack_size); return ENOMEM; }
    } else {
        tls = (tls_block_t *)malloc(sizeof(tls_block_t));
        if (!tls) { syscall2(SYS_MUNMAP, (u64)mapped, (u64)stack_size); return ENOMEM; }
        tls->dtv = NULL;
    }
    for (int i = 0; i < PTHREAD_KEYS_MAX_IMPL; i++) tls->specific[i] = NULL;
    tls->self           = tls;
    tls->tid            = 0;
    tls->err_no         = 0;
    tls->cancelled      = 0;
    tls->detached       = 0;
    tls->stack_base     = stack;
    tls->stack_size     = stack_size;
    tls->retval         = NULL;
    tls->tls_alloc      = tls_alloc;
    tls->tls_alloc_size = tls_alloc_sz;
    tls->next           = NULL;

    /* Thread bootstrap args */
    thread_bootstrap_t *bs = (thread_bootstrap_t *)malloc(sizeof(thread_bootstrap_t));
    if (!bs) { free(tls); syscall2(SYS_MUNMAP, (u64)mapped, (u64)stack_size); return ENOMEM; }
    bs->func = start_routine;
    bs->arg  = arg;
    bs->tls  = tls;

    u64 stack_top = (u64)(usize)stack + stack_size;
    stack_top &= ~15ULL; /* 16-byte align */
    stack_top -= 8;      /* SysV ABI: RSP % 16 == 8 on function call */

    i64 tid = syscall4(SYS_THREAD_CREATE,
                       (u64)(usize)thread_wrapper,
                       stack_top,
                       (u64)(usize)bs,
                       (u64)(usize)tls);
    if (tid < 0) {
        free(bs); free(tls);
        syscall2(SYS_MUNMAP, (u64)mapped, (u64)stack_size);
        return EAGAIN;
    }

    tls->tid = (u64)tid;
    tls_reg_lock();
    tls->next = g_tls_reg_head;
    g_tls_reg_head = tls;
    tls_reg_unlock();

    if (thread) *thread = (pthread_t)(usize)tid;
    return 0;
}

/* ---- pthread_join / detach -------------------------------------------------*/
int pthread_join(pthread_t thread, void **value_ptr) {
    int status = 0;
    i64 rc = (i64)syscall3(SYS_WAITPID, (u64)(usize)thread, (u64)(usize)&status, 0);
    if (rc < 0) return EINVAL;

    tls_block_t *found = NULL;
    tls_reg_lock();
    tls_block_t **pp = &g_tls_reg_head;
    while (*pp) {
        if ((*pp)->tid == (u64)(usize)thread) {
            found = *pp;
            *pp = found->next;
            break;
        }
        pp = &(*pp)->next;
    }
    tls_reg_unlock();

    if (found) {
        if (value_ptr) *value_ptr = found->retval;
        if (found->stack_base && found->stack_size) {
            syscall2(SYS_MUNMAP, (u64)(usize)found->stack_base, (u64)found->stack_size);
        }
        if (found->tls_alloc && __yam_ldso_free_thread_tls) {
            __yam_ldso_free_thread_tls(found->tls_alloc, found->tls_alloc_size);
        } else {
            free(found);
        }
    } else if (value_ptr) {
        *value_ptr = NULL;
    }
    return 0;
}

int pthread_detach(pthread_t thread) {
    (void)thread;
    return 0; /* detached cleanup deferred to process exit_group */
}

void pthread_exit(void *retval) {
    tls_block_t *tls = tls_self();
    if (tls && (u64)(usize)tls >= 0x1000ULL && (u64)(usize)tls < 0x0000800000000000ULL) {
        tls->retval = retval;
    }
    syscall1(SYS_THREAD_EXIT, 0);
    __builtin_unreachable();
}

pthread_t pthread_self(void) {
    tls_block_t *tls = tls_self();
    if (tls) return (pthread_t)(usize)tls->tid;
    return (pthread_t)(usize)syscall0(SYS_GETPID);
}

int pthread_getname_np(pthread_t thread, char *name, size_t len) {
    (void)thread;
    if (name && len) name[0] = 0;
    return 0;
}

/* ---- pthread_attr ---------------------------------------------------------*/
int pthread_attr_init(pthread_attr_t *attr)               { (void)attr; return 0; }
int pthread_attr_setstacksize(pthread_attr_t *attr, size_t sz) { (void)attr; (void)sz; return 0; }
int pthread_attr_destroy(pthread_attr_t *attr)            { (void)attr; return 0; }

/* ---- Mutex (futex-backed) --------------------------------------------------
 *  mutex->__x is used as the futex word:
 *    0 = unlocked
 *    1 = locked, no waiters
 *    2 = locked, waiters present
 * -------------------------------------------------------------------------*/
int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) {
    (void)attr;
    volatile int *word = (volatile int *)&mutex->__x;
    *word = 0;
    return 0;
}

int pthread_mutex_destroy(pthread_mutex_t *mutex) {
    (void)mutex;
    return 0;
}

int pthread_mutex_trylock(pthread_mutex_t *mutex) {
    volatile int *word = (volatile int *)&mutex->__x;
    int expected = 0;
    if (__atomic_compare_exchange_n((int *)word, &expected, 1,
                                    0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return 0;
    return EBUSY;
}

int pthread_mutex_lock(pthread_mutex_t *mutex) {
    volatile int *word = (volatile int *)&mutex->__x;
    int c;
    /* Fast path: try CAS 0 -> 1 */
    int z = 0;
    if (__atomic_compare_exchange_n((int *)word, &z, 1,
                                    0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return 0;
    /* Contended: set to 2 (waiters), sleep */
    c = __atomic_exchange_n((int *)word, 2, __ATOMIC_ACQUIRE);
    while (c != 0) {
        futex_wait(word, 2);
        c = __atomic_exchange_n((int *)word, 2, __ATOMIC_ACQUIRE);
    }
    return 0;
}

int pthread_mutex_unlock(pthread_mutex_t *mutex) {
    volatile int *word = (volatile int *)&mutex->__x;
    /* If word was 2 (waiters), wake one */
    int prev = __atomic_fetch_sub((int *)word, 1, __ATOMIC_RELEASE);
    if (prev != 1) {
        __atomic_store_n((int *)word, 0, __ATOMIC_RELEASE);
        futex_wake(word, 1);
    }
    return 0;
}

/* ---- Condition variable (futex-backed) -------------------------------------
 *  cond->__x is a sequence counter incremented on every signal/broadcast.
 * -------------------------------------------------------------------------*/
int pthread_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr) {
    (void)attr;
    volatile int *seq = (volatile int *)&cond->__x;
    *seq = 0;
    return 0;
}

int pthread_cond_destroy(pthread_cond_t *cond) {
    (void)cond;
    return 0;
}

int pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex) {
    volatile int *seq = (volatile int *)&cond->__x;
    int val = __atomic_load_n((int *)seq, __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(mutex);
    futex_wait(seq, val);
    pthread_mutex_lock(mutex);
    return 0;
}

int pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex,
                            const struct timespec *abstime) {
    if (!abstime) return pthread_cond_wait(cond, mutex);
    volatile int *seq = (volatile int *)&cond->__x;
    int val = __atomic_load_n((int *)seq, __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(mutex);
    int rc = futex_wait_abstime(seq, val, abstime);
    pthread_mutex_lock(mutex);
    return (rc == -ETIMEDOUT) ? ETIMEDOUT : 0;
}

int pthread_cond_signal(pthread_cond_t *cond) {
    volatile int *seq = (volatile int *)&cond->__x;
    __atomic_fetch_add((int *)seq, 1, __ATOMIC_RELEASE);
    futex_wake(seq, 1);
    return 0;
}

int pthread_cond_broadcast(pthread_cond_t *cond) {
    volatile int *seq = (volatile int *)&cond->__x;
    __atomic_fetch_add((int *)seq, 1, __ATOMIC_RELEASE);
    futex_wake(seq, 0x7fffffff);
    return 0;
}

int pthread_condattr_init(pthread_condattr_t *attr) { (void)attr; return 0; }
int pthread_condattr_setclock(pthread_condattr_t *attr, int clock_id) {
    (void)attr; (void)clock_id; return 0;
}

/* ---- TLS keys (pthread_key_t) ---------------------------------------------*/
int pthread_key_create(pthread_key_t *key, void (*destructor)(void *)) {
    for (int i = 0; i < PTHREAD_KEYS_MAX_IMPL; i++) {
        if (!key_used[i]) {
            key_used[i] = 1;
            key_dtors[i] = destructor;
            *key = (pthread_key_t)i;
            return 0;
        }
    }
    return EAGAIN;
}

int pthread_key_delete(pthread_key_t key) {
    if (key >= PTHREAD_KEYS_MAX_IMPL) return EINVAL;
    key_used[key] = 0;
    key_dtors[key] = NULL;
    return 0;
}

void *pthread_getspecific(pthread_key_t key) {
    if (key >= PTHREAD_KEYS_MAX_IMPL) return NULL;
    tls_block_t *tls = tls_self();
    if (!tls) return NULL;
    return tls->specific[key];
}

int pthread_setspecific(pthread_key_t key, const void *value) {
    if (key >= PTHREAD_KEYS_MAX_IMPL) return EINVAL;
    tls_block_t *tls = tls_self();
    if (!tls) return EINVAL;
    tls->specific[key] = (void *)value;
    return 0;
}
