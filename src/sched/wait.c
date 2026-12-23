/* YamKernel — Wait queues, sleep/wake, mutex, rwlock, semaphore, 256-bucket futex
 * v0.4.0 */
#include "wait.h"
#include "sched.h"
#include "../cpu/msr.h"
#include "../cpu/percpu.h"
#include "../cpu/tsc.h"
#include "../drivers/timer/pit.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"

/* ---- Wait Queue ---- */
void wq_init(wait_queue_t *wq) { wq->head = NULL; spin_init_ranked(&wq->lock, LOCK_RANK_WQ, "wq"); }

void wq_sleep(wait_queue_t *wq) {
    cli();
    spin_lock(&wq->lock);
    task_t *cur = sched_current();
    cur->state = TASK_BLOCKED;
    cur->wait_next = wq->head;
    wq->head = cur;
    spin_unlock(&wq->lock);
    sched_yield();
}

void wq_wake_one(wait_queue_t *wq) {
    u64 f = spin_lock_irqsave(&wq->lock);
    task_t *t = wq->head;
    if (t) { wq->head = t->wait_next; t->wait_next = NULL; }
    spin_unlock_irqrestore(&wq->lock, f);
    if (t) sched_unblock(t);
}

void wq_wake_all(wait_queue_t *wq) {
    u64 f = spin_lock_irqsave(&wq->lock);
    task_t *list = wq->head; wq->head = NULL;
    spin_unlock_irqrestore(&wq->lock, f);
    while (list) {
        task_t *n = list->wait_next; list->wait_next = NULL;
        sched_unblock(list);
        list = n;
    }
}

void task_sleep_ms(u64 ms) {
    u64 ticks = (ms + 9) / 10;
    if (ticks == 0) ticks = 1;
    sched_sleep_until(pit_get_ticks() + ticks);
}

/* ---- Mutex ---- */
void mutex_init(mutex_t *m) { m->locked = 0; wq_init(&m->waiters); }

void mutex_lock(mutex_t *m) {
    while (__atomic_exchange_n(&m->locked, 1, __ATOMIC_ACQUIRE) != 0)
        wq_sleep(&m->waiters);
}

void mutex_unlock(mutex_t *m) {
    __atomic_store_n(&m->locked, 0, __ATOMIC_RELEASE);
    wq_wake_one(&m->waiters);
}

/* ---- RW Lock ---- */
void rwlock_init(rwlock_t *rw) {
    rw->readers = 0; rw->write_locked = 0;
    wq_init(&rw->read_waiters); wq_init(&rw->write_waiters);
    spin_init(&rw->lock);
}

void rwlock_read_lock(rwlock_t *rw) {
    for (;;) {
        u64 f = spin_lock_irqsave(&rw->lock);
        if (!rw->write_locked && rw->readers >= 0) {
            rw->readers++;
            spin_unlock_irqrestore(&rw->lock, f);
            return;
        }
        spin_unlock_irqrestore(&rw->lock, f);
        wq_sleep(&rw->read_waiters);
    }
}

void rwlock_read_unlock(rwlock_t *rw) {
    u64 f = spin_lock_irqsave(&rw->lock);
    rw->readers--;
    bool wake = (rw->readers == 0);
    spin_unlock_irqrestore(&rw->lock, f);
    if (wake) wq_wake_one(&rw->write_waiters);
}

void rwlock_write_lock(rwlock_t *rw) {
    for (;;) {
        u64 f = spin_lock_irqsave(&rw->lock);
        if (!rw->write_locked && rw->readers == 0) {
            rw->write_locked = 1; rw->readers = -1;
            spin_unlock_irqrestore(&rw->lock, f);
            return;
        }
        spin_unlock_irqrestore(&rw->lock, f);
        wq_sleep(&rw->write_waiters);
    }
}

void rwlock_write_unlock(rwlock_t *rw) {
    u64 f = spin_lock_irqsave(&rw->lock);
    rw->write_locked = 0; rw->readers = 0;
    spin_unlock_irqrestore(&rw->lock, f);
    wq_wake_one(&rw->write_waiters);
    wq_wake_all(&rw->read_waiters);
}

/* ---- Semaphore ---- */
void sem_init(semaphore_t *s, i32 initial) {
    s->count = initial; wq_init(&s->waiters);
    spin_init(&s->lock);
}

void sem_wait(semaphore_t *s) {
    for (;;) {
        u64 f = spin_lock_irqsave(&s->lock);
        if (s->count > 0) {
            s->count--;
            spin_unlock_irqrestore(&s->lock, f);
            return;
        }
        spin_unlock_irqrestore(&s->lock, f);
        wq_sleep(&s->waiters);
    }
}

void sem_post(semaphore_t *s) {
    u64 f = spin_lock_irqsave(&s->lock);
    s->count++;
    spin_unlock_irqrestore(&s->lock, f);
    wq_wake_one(&s->waiters);
}

bool sem_trywait(semaphore_t *s) {
    u64 f = spin_lock_irqsave(&s->lock);
    if (s->count > 0) {
        s->count--;
        spin_unlock_irqrestore(&s->lock, f);
        return true;
    }
    spin_unlock_irqrestore(&s->lock, f);
    return false;
}

/* ---- 256-Bucket Futex + Timeouts + Requeue + Robust List ---- */
typedef struct futex_waiter {
    struct futex_waiter *prev;
    struct futex_waiter *next;
    task_t              *task;
    u64                  key;
    u64                  space;
    u32                  bitset;
    volatile u8          woken;
} futex_waiter_t;

typedef struct {
    futex_waiter_t *head;
    futex_waiter_t *tail;
    spinlock_t      lock;
} futex_bucket_t;

static futex_bucket_t futex_table[FUTEX_HASH_SIZE];
static volatile u32   futex_init_state = 0;

static void futex_ensure_init(void) {
    if (__atomic_load_n(&futex_init_state, __ATOMIC_ACQUIRE) == 2) return;
    u32 zero = 0;
    if (__atomic_compare_exchange_n(&futex_init_state, &zero, 1, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        for (int i = 0; i < FUTEX_HASH_SIZE; i++) {
            futex_table[i].head = NULL;
            futex_table[i].tail = NULL;
            spin_init_ranked(&futex_table[i].lock, LOCK_RANK_FUTEX, "futex_bkt");
        }
        __atomic_store_n(&futex_init_state, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&futex_init_state, __ATOMIC_ACQUIRE) != 2) {
            __asm__ volatile("pause");
        }
    }
}

static inline u64 futex_space_for(task_t *t) {
    return (t && t->mm) ? (u64)(uintptr_t)t->mm : 0ULL;
}

static inline u32 futex_hash(u64 addr, u64 space) {
    u64 h = (addr >> 2) ^ (space >> 6);
    h ^= h >> 16;
    h *= 0x9e3779b1u;
    return (u32)(h & (FUTEX_HASH_SIZE - 1u));
}

static inline bool futex_user_ptr_mapped(task_t *t, u64 ptr, usize len) {
    if (!t || !t->mm || !t->mm->pml4 || len == 0) return false;
    if (ptr < 0x1000ULL || ptr + len <= ptr || ptr + len > 0x0000800000000000ULL) return false;
    u64 start_pg = ptr & ~0xFFFULL;
    u64 end_pg = (ptr + len - 1) & ~0xFFFULL;
    for (u64 pg = start_pg; pg <= end_pg; pg += PAGE_SIZE) {
        if (!vmm_virt_to_phys(t->mm->pml4, pg)) return false;
    }
    return true;
}

static bool futex_read_u32(task_t *t, const u32 *uaddr, u32 *out) {
    if (!futex_user_ptr_mapped(t, (u64)(uintptr_t)uaddr, sizeof(u32))) return false;
    if (((u64)(uintptr_t)uaddr & 3ULL) != 0) return false;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile("stac");
    *out = __atomic_load_n(uaddr, __ATOMIC_ACQUIRE);
    if (smap) __asm__ volatile("clac");
    return true;
}

static bool futex_write_u32(task_t *t, u32 *uaddr, u32 val) {
    if (!futex_user_ptr_mapped(t, (u64)(uintptr_t)uaddr, sizeof(u32))) return false;
    if (((u64)(uintptr_t)uaddr & 3ULL) != 0) return false;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile("stac");
    __atomic_store_n(uaddr, val, __ATOMIC_RELEASE);
    if (smap) __asm__ volatile("clac");
    return true;
}

static bool futex_read_user_bytes(task_t *t, u64 uaddr, void *dst, usize len) {
    if (!futex_user_ptr_mapped(t, uaddr, len)) return false;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    if (smap) __asm__ volatile("stac");
    memcpy(dst, (const void *)(uintptr_t)uaddr, len);
    if (smap) __asm__ volatile("clac");
    return true;
}

static void futex_bucket_append(futex_bucket_t *b, futex_waiter_t *w) {
    w->prev = b->tail;
    w->next = NULL;
    if (b->tail) b->tail->next = w;
    else b->head = w;
    b->tail = w;
}

static void futex_bucket_remove(futex_bucket_t *b, futex_waiter_t *w) {
    if (w->prev) w->prev->next = w->next;
    else if (b->head == w) b->head = w->next;
    if (w->next) w->next->prev = w->prev;
    else if (b->tail == w) b->tail = w->prev;
    w->prev = NULL;
    w->next = NULL;
}

static u64 futex_now_ns(bool use_realtime) {
    return use_realtime ? clock_realtime_ns() : clock_monotonic_ns();
}

static i64 futex_wake_key(u64 key, u64 space, u32 idx, u32 count, u32 bitset) {
    if (count == 0 || bitset == 0) return 0;
    futex_bucket_t *b = &futex_table[idx];
    i64 total_woken = 0;

    for (;;) {
        task_t *to_wake[64];
        u32 nw = 0;

        u64 f = spin_lock_irqsave(&b->lock);
        futex_waiter_t *w = b->head;
        while (w && total_woken + (i64)nw < (i64)count && nw < 64) {
            futex_waiter_t *next = w->next;
            if (w->key == key && w->space == space && (w->bitset & bitset) != 0) {
                futex_bucket_remove(b, w);
                w->woken = 1;
                to_wake[nw++] = w->task;
            }
            w = next;
        }
        spin_unlock_irqrestore(&b->lock, f);

        for (u32 i = 0; i < nw; i++) {
            sched_unblock(to_wake[i]);
        }
        total_woken += (i64)nw;
        if (nw < 64 || total_woken >= (i64)count) break;
    }
    return total_woken;
}

i64 sys_futex(u32 *uaddr, int op, u32 val, u64 timeout_or_val2, u32 *uaddr2, u32 val3) {
    futex_ensure_init();
    task_t *cur = sched_current();
    if (!cur) return -1;

    bool use_realtime = (op & FUTEX_CLOCK_REALTIME) != 0;
    int cmd = op & ~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    u64 key = (u64)(uintptr_t)uaddr;
    u64 space = futex_space_for(cur);
    u32 idx = futex_hash(key, space);

    if (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET) {
        u32 bitset = (cmd == FUTEX_WAIT) ? FUTEX_BITSET_MATCH_ANY : val3;
        if (bitset == 0) return -22; /* -EINVAL */

        bool has_timeout = false;
        u64 deadline_ns = 0;
        if (timeout_or_val2 != 0) {
            yam_timespec_t ts;
            if (!futex_read_user_bytes(cur, timeout_or_val2, &ts, sizeof(ts))) return -14; /* -EFAULT */
            if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) return -22;
            u64 ns = (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;
            if (cmd == FUTEX_WAIT) {
                deadline_ns = clock_monotonic_ns() + ns;
                use_realtime = false;
            } else {
                deadline_ns = ns;
            }
            has_timeout = true;
        }

        futex_bucket_t *b = &futex_table[idx];
        futex_waiter_t waiter;
        waiter.task = cur;
        waiter.key = key;
        waiter.space = space;
        waiter.bitset = bitset;
        waiter.woken = 0;
        waiter.prev = NULL;
        waiter.next = NULL;

        for (;;) {
            if (__atomic_load_n(&cur->pending_kill, __ATOMIC_ACQUIRE)) return -4; /* -EINTR */
            if (has_timeout && futex_now_ns(use_realtime) >= deadline_ns) return -110; /* -ETIMEDOUT */

            cli();
            spin_lock(&b->lock);

            u32 cur_val = 0;
            if (!futex_read_u32(cur, uaddr, &cur_val)) {
                spin_unlock(&b->lock);
                sti();
                return -14; /* -EFAULT */
            }
            if (cur_val != val) {
                spin_unlock(&b->lock);
                sti();
                return -11; /* -EAGAIN */
            }

            waiter.woken = 0;
            futex_bucket_append(b, &waiter);
            __atomic_store_n(&cur->state, TASK_BLOCKED, __ATOMIC_RELEASE);

            if (has_timeout) {
                u64 now_ns = futex_now_ns(use_realtime);
                if (now_ns >= deadline_ns) {
                    futex_bucket_remove(b, &waiter);
                    __atomic_store_n(&cur->state, TASK_RUNNING, __ATOMIC_RELEASE);
                    spin_unlock(&b->lock);
                    sti();
                    return -110; /* -ETIMEDOUT */
                }
                u64 rem_ns = deadline_ns - now_ns;
                u64 rem_ms = (rem_ns + 999999ULL) / 1000000ULL;
                u64 ticks = (rem_ms + 9ULL) / 10ULL;
                if (ticks == 0) ticks = 1;
                sched_add_sleep_waiter(cur, pit_get_ticks() + ticks);
            }

            spin_unlock(&b->lock);

            /* Switch away atomically while IF=0; returns with IF=1 */
            sched_park_blocked(has_timeout);

            u64 bf = spin_lock_irqsave(&b->lock);
            bool was_woken = (waiter.woken != 0);
            if (!was_woken) {
                futex_bucket_remove(b, &waiter);
            }
            spin_unlock_irqrestore(&b->lock, bf);

            if (was_woken) return 0;
            if (__atomic_load_n(&cur->pending_kill, __ATOMIC_ACQUIRE) ||
                (__atomic_load_n(&cur->signal_pending, __ATOMIC_ACQUIRE) & (1u << SIGKILL))) {
                return -4; /* -EINTR */
            }
            if (has_timeout && futex_now_ns(use_realtime) >= deadline_ns) {
                return -110; /* -ETIMEDOUT */
            }
            /* Spurious wake before deadline: re-check *uaddr == val cleanly */
        }
    }

    if (cmd == FUTEX_WAKE || cmd == FUTEX_WAKE_BITSET) {
        u32 bitset = (cmd == FUTEX_WAKE) ? FUTEX_BITSET_MATCH_ANY : val3;
        if (bitset == 0) return -22;
        return futex_wake_key(key, space, idx, val, bitset);
    }

    if (cmd == FUTEX_WAKE_OP) {
        u64 key2 = (u64)(uintptr_t)uaddr2;
        u32 idx2 = futex_hash(key2, space);
        u32 encoded = val3;
        u32 opc = (encoded >> 28) & 0xFu;
        u32 cmp = (encoded >> 24) & 0xFu;
        u32 oparg = (encoded >> 12) & 0xFFFu;
        u32 cmparg = encoded & 0xFFFu;

        if (opc & FUTEX_OP_OPARG_SHIFT) {
            opc &= ~(u32)FUTEX_OP_OPARG_SHIFT;
            oparg = (oparg < 32u) ? (1u << oparg) : 0u;
        }
        if (opc > FUTEX_OP_XOR || cmp > FUTEX_OP_CMP_GE) return -22; /* -EINVAL */

        u32 oldval = 0;
        if (!futex_read_u32(cur, uaddr2, &oldval)) return -14; /* -EFAULT */
        u32 newval;
        switch (opc) {
            case FUTEX_OP_SET:  newval = oparg; break;
            case FUTEX_OP_ADD:  newval = oldval + oparg; break;
            case FUTEX_OP_OR:   newval = oldval | oparg; break;
            case FUTEX_OP_ANDN: newval = oldval & ~oparg; break;
            case FUTEX_OP_XOR:  newval = oldval ^ oparg; break;
            default: return -22;
        }
        if (!futex_write_u32(cur, uaddr2, newval)) return -14; /* -EFAULT */

        i32 os = (i32)oldval;
        i32 cs = (i32)cmparg;
        bool cond;
        switch (cmp) {
            case FUTEX_OP_CMP_EQ: cond = (os == cs); break;
            case FUTEX_OP_CMP_NE: cond = (os != cs); break;
            case FUTEX_OP_CMP_LT: cond = (os <  cs); break;
            case FUTEX_OP_CMP_LE: cond = (os <= cs); break;
            case FUTEX_OP_CMP_GT: cond = (os >  cs); break;
            case FUTEX_OP_CMP_GE: cond = (os >= cs); break;
            default: return -22;
        }

        i64 woken = 0;
        if (cond) woken += futex_wake_key(key, space, idx, val, FUTEX_BITSET_MATCH_ANY);
        woken += futex_wake_key(key2, space, idx2, (u32)timeout_or_val2,
                                FUTEX_BITSET_MATCH_ANY);
        return woken;
    }

    if (cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE) {
        u64 key2 = (u64)(uintptr_t)uaddr2;
        u32 idx2 = futex_hash(key2, space);
        u32 lo = idx < idx2 ? idx : idx2;
        u32 hi = idx < idx2 ? idx2 : idx;

        u32 max_wake = val;
        u32 max_requeue = (u32)timeout_or_val2;

        task_t *to_wake[64];
        u32 nw = 0;
        i64 total_ops = 0;

        u64 f1 = spin_lock_irqsave(&futex_table[lo].lock);
        u64 f2 = (lo != hi) ? spin_lock_irqsave_nested(&futex_table[hi].lock) : 0;

        if (cmd == FUTEX_CMP_REQUEUE) {
            u32 cur_val = 0;
            if (!futex_read_u32(cur, uaddr, &cur_val)) {
                if (lo != hi) spin_unlock_irqrestore(&futex_table[hi].lock, f2);
                spin_unlock_irqrestore(&futex_table[lo].lock, f1);
                return -14;
            }
            if (cur_val != val3) {
                if (lo != hi) spin_unlock_irqrestore(&futex_table[hi].lock, f2);
                spin_unlock_irqrestore(&futex_table[lo].lock, f1);
                return -11; /* -EAGAIN */
            }
        }

        futex_bucket_t *b1 = &futex_table[idx];
        futex_bucket_t *b2 = &futex_table[idx2];
        u32 woken_cnt = 0;
        u32 req_cnt = 0;

        futex_waiter_t *w = b1->head;
        while (w) {
            futex_waiter_t *next = w->next;
            if (w->key == key && w->space == space) {
                if (woken_cnt < max_wake && nw < 64) {
                    futex_bucket_remove(b1, w);
                    w->woken = 1;
                    to_wake[nw++] = w->task;
                    woken_cnt++;
                    total_ops++;
                } else if (req_cnt < max_requeue) {
                    if (b1 != b2) {
                        futex_bucket_remove(b1, w);
                        w->key = key2;
                        futex_bucket_append(b2, w);
                    } else {
                        w->key = key2;
                    }
                    req_cnt++;
                    total_ops++;
                } else {
                    break;
                }
            }
            w = next;
        }

        if (lo != hi) spin_unlock_irqrestore(&futex_table[hi].lock, f2);
        spin_unlock_irqrestore(&futex_table[lo].lock, f1);

        for (u32 i = 0; i < nw; i++) {
            sched_unblock(to_wake[i]);
        }
        return total_ops;
    }

    return -38; /* -ENOSYS */
}

static void robust_handle_entry(task_t *t, u64 uaddr) {
    if (!futex_user_ptr_mapped(t, uaddr, sizeof(u32)) || (uaddr & 3ULL) != 0) return;
    bool smap = (read_cr4() & CR4_SMAP) != 0;
    u32 *ptr = (u32 *)(uintptr_t)uaddr;

    if (smap) __asm__ volatile("stac");
    u32 val = __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
    if ((val & FUTEX_TID_MASK) == (u32)t->id) {
        __atomic_store_n(ptr, (val & ~FUTEX_TID_MASK) | FUTEX_OWNER_DIED, __ATOMIC_RELEASE);
        if (smap) __asm__ volatile("clac");
        sys_futex(ptr, FUTEX_WAKE, 1, 0, NULL, 0);
        return;
    }
    if (smap) __asm__ volatile("clac");
}

void futex_exit_robust_list(struct task *t) {
    if (!t || !t->robust_list_head || !t->mm || !t->mm->pml4) return;

    yam_robust_list_head_t head;
    if (!futex_read_user_bytes(t, t->robust_list_head, &head, sizeof(head))) {
        t->robust_list_head = 0;
        return;
    }

    if (head.list_op_pending) {
        u64 uaddr = (u64)((i64)head.list_op_pending + head.futex_offset);
        robust_handle_entry(t, uaddr);
    }

    u64 curr = head.list.next;
    u32 limit = 1024;
    while (curr && curr != t->robust_list_head && limit-- > 0) {
        yam_robust_list_t node;
        if (!futex_read_user_bytes(t, curr, &node, sizeof(node))) break;
        u64 next = node.next;
        if (curr != head.list_op_pending) {
            u64 uaddr = (u64)((i64)curr + head.futex_offset);
            robust_handle_entry(t, uaddr);
        }
        if (next == curr) break;
        curr = next;
    }

    t->robust_list_head = 0;
    t->robust_list_len = 0;
}
