/* ============================================================================
 * YamKernel — Kernel log ring implementation (lockless per-CPU staging)
 * ============================================================================ */
#include "klog.h"
#include "kprintf.h"
#include "string.h"

#include "../cpu/percpu.h"
#include "../drivers/timer/pit.h"
#include "../fs/vfs.h"
#include <nexus/errno.h>

#define KLOG_O_CREAT  0x0040u
#define KLOG_O_TRUNC  0x0200u
#define KLOG_O_WRONLY 0x0001u
#define KLOG_MAX_CPUS 256u

typedef struct {
    volatile u64 seq;
    u64          ms;
    char         text[KLOG_LINE_MAX];
} klog_entry_t;

typedef struct {
    char          partial[KLOG_LINE_MAX];
    usize         partial_len;
    volatile bool in_klog;
} klog_cpu_stage_t;

static klog_entry_t     g_ring[KLOG_RING_LINES];
static klog_cpu_stage_t g_cpu_stage[KLOG_MAX_CPUS];
static volatile u64     g_write_seq = 0;
static volatile u64     g_clear_seq = 0;
static volatile u32     g_suspend = 0;
static volatile u64     g_flushed_seq = 0;   /* next absolute seq to persist */

static inline u64 klog_irq_save(void) {
    u64 flags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

static inline void klog_irq_restore(u64 flags) {
    if (flags & (1ULL << 9)) {
        __asm__ volatile ("sti" ::: "memory");
    }
}

static u64 klog_now_ms(void) {
    /* pit_uptime_ms() is safe before the timer is programmed (reads 0). */
    return pit_uptime_ms();
}

static void klog_push_lockless(const char *text, usize len) {
    if (len == 0) return;
    if (len >= KLOG_LINE_MAX) len = KLOG_LINE_MAX - 1;

    u64 seq = __atomic_fetch_add(&g_write_seq, 1, __ATOMIC_ACQ_REL);
    u32 slot = (u32)(seq % KLOG_RING_LINES);
    klog_entry_t *e = &g_ring[slot];

    e->ms = klog_now_ms();
    memcpy(e->text, text, len);
    e->text[len] = 0;
    __atomic_store_n(&e->seq, seq + 1, __ATOMIC_RELEASE);
}

static void klog_stage_flush(klog_cpu_stage_t *st) {
    if (st->partial_len == 0) return;
    klog_push_lockless(st->partial, st->partial_len);
    st->partial_len = 0;
}

static void klog_stage_accumulate(klog_cpu_stage_t *st, const char *s, bool flush_tail) {
    while (*s) {
        if (*s == '\n') {
            if (st->partial_len && st->partial[st->partial_len - 1] == '\r')
                st->partial_len--;
            klog_stage_flush(st);
            s++;
            continue;
        }
        if (st->partial_len + 1 >= KLOG_LINE_MAX)
            klog_stage_flush(st);
        st->partial[st->partial_len++] = *s++;
    }
    if (flush_tail) klog_stage_flush(st);
}

static klog_cpu_stage_t *klog_this_stage(void) {
    u32 cpu = percpu_current_id();
    if (cpu >= KLOG_MAX_CPUS) cpu = 0;
    return &g_cpu_stage[cpu];
}

void klog_append(const char *s) {
    if (!s || !*s) return;
    if (__atomic_load_n(&g_suspend, __ATOMIC_ACQUIRE) != 0) return;

    u64 flags = klog_irq_save();
    klog_cpu_stage_t *st = klog_this_stage();
    if (!st->in_klog && __atomic_load_n(&g_suspend, __ATOMIC_ACQUIRE) == 0) {
        st->in_klog = true;
        klog_stage_accumulate(st, s, false);
        st->in_klog = false;
    }
    klog_irq_restore(flags);
}

static void klog_append_forced(const char *s) {
    if (!s || !*s) return;

    u64 flags = klog_irq_save();
    klog_cpu_stage_t *st = klog_this_stage();
    if (!st->in_klog) {
        st->in_klog = true;
        klog_stage_flush(st);
        klog_stage_accumulate(st, s, true);
        st->in_klog = false;
    }
    klog_irq_restore(flags);
}

void klog_suspend(void) {
    u64 flags = klog_irq_save();
    if (__atomic_fetch_add(&g_suspend, 1, __ATOMIC_ACQ_REL) == 0) {
        klog_this_stage()->partial_len = 0;
    }
    klog_irq_restore(flags);
}

void klog_resume(void) {
    u64 flags = klog_irq_save();
    u32 prev = __atomic_load_n(&g_suspend, __ATOMIC_ACQUIRE);
    while (prev > 0 && !__atomic_compare_exchange_n(&g_suspend, &prev, prev - 1,
                                                     false, __ATOMIC_ACQ_REL,
                                                     __ATOMIC_ACQUIRE)) {
    }
    klog_irq_restore(flags);
}

bool klog_suspended(void) {
    return __atomic_load_n(&g_suspend, __ATOMIC_ACQUIRE) != 0;
}

void klog_event(const char *tag, const char *fmt, ...) {
    char line[KLOG_LINE_MAX];
    usize pos = 0;

    if (tag && *tag) {
        usize tl = strlen(tag);
        if (tl > 24) tl = 24;
        memcpy(line, tag, tl);
        pos = tl;
        if (pos + 1 < sizeof(line)) line[pos++] = ' ';
    }

    va_list ap;
    va_start(ap, fmt);
    int n = kvsnprintf(line + pos, sizeof(line) - pos, fmt, ap);
    va_end(ap);
    if (n < 0) return;

    klog_append_forced(line);

    klog_suspend();
    kprintf("%s\n", line);
    klog_resume();
}

int klog_count(void) {
    u64 w = __atomic_load_n(&g_write_seq, __ATOMIC_ACQUIRE);
    u64 c = __atomic_load_n(&g_clear_seq, __ATOMIC_ACQUIRE);
    u64 avail = (w > c) ? (w - c) : 0;
    if (avail > KLOG_RING_LINES) avail = KLOG_RING_LINES;
    return (int)avail;
}

bool klog_get(int index, u64 *ms_out, const char **text_out) {
    if (index < 0) return false;
    u64 w = __atomic_load_n(&g_write_seq, __ATOMIC_ACQUIRE);
    u64 c = __atomic_load_n(&g_clear_seq, __ATOMIC_ACQUIRE);
    u64 avail = (w > c) ? (w - c) : 0;
    u64 cnt = (avail > KLOG_RING_LINES) ? KLOG_RING_LINES : avail;
    if ((u64)index >= cnt) return false;

    u64 seq = (w - cnt) + (u64)index;
    u32 slot = (u32)(seq % KLOG_RING_LINES);
    klog_entry_t *e = &g_ring[slot];
    if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) != seq + 1) return false;
    if (ms_out) *ms_out = e->ms;
    if (text_out) *text_out = e->text;
    return true;
}

u64 klog_last_ms(void) {
    u64 w = __atomic_load_n(&g_write_seq, __ATOMIC_ACQUIRE);
    u64 c = __atomic_load_n(&g_clear_seq, __ATOMIC_ACQUIRE);
    if (w <= c) return 0;
    u32 slot = (u32)((w - 1) % KLOG_RING_LINES);
    return g_ring[slot].ms;
}

void klog_clear(void) {
    u64 flags = klog_irq_save();
    u64 w = __atomic_load_n(&g_write_seq, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_clear_seq, w, __ATOMIC_RELEASE);
    for (u32 i = 0; i < KLOG_MAX_CPUS; i++) {
        g_cpu_stage[i].partial_len = 0;
    }
    __atomic_store_n(&g_flushed_seq, w, __ATOMIC_RELEASE);
    klog_irq_restore(flags);
}

/* ---- Persistence ---- */

static const char *klog_level_for(const char *text) {
    if (!text) return "INFO";
    if (strncmp(text, "[ FAIL ]", 8) == 0 || strncmp(text, "[ ERROR ]", 9) == 0)
        return "ERR";
    if (strncmp(text, "[ WARN ]", 8) == 0)
        return "WARN";
    if (strncmp(text, "[  OK  ]", 8) == 0)
        return "OK";
    return "INFO";
}

static void klog_format_line(char *out, usize cap, u64 ms, const char *text) {
    u64 sec = ms / 1000;
    u64 frac = ms % 1000;
    ksnprintf(out, cap, "[%6lu.%03lu] [%s] %s\n", (unsigned long)sec,
              (unsigned long)frac, klog_level_for(text), text);
}

/* Phase 4 t3: ENOSPC-safe, atomic-rotation syslog flush.
 *
 * Writes only complete lines and advances the sequence watermark per line, so
 * a full or short-writing volume never drops or duplicates entries: the flush
 * stops at the first failed line and the remainder is retried on the next
 * call. Rotation moves the full file to "<path>.<uptime_ms>" atomically
 * (rename); if rename fails the file is truncated in place instead of being
 * deleted. Returns bytes written (>= 0), -ENOSPC if nothing could be written,
 * or -1 on argument/open errors. */
int klog_flush_file(const char *path, usize rotate_at) {
    if (!path || !*path) return -1;

    u64 w = __atomic_load_n(&g_write_seq, __ATOMIC_ACQUIRE);
    u64 c = __atomic_load_n(&g_clear_seq, __ATOMIC_ACQUIRE);
    u64 avail = (w > c) ? (w - c) : 0;
    if (avail > KLOG_RING_LINES) avail = KLOG_RING_LINES;
    if (avail == 0) return 0;
    u64 base = w - avail;
    u64 fseq = __atomic_load_n(&g_flushed_seq, __ATOMIC_ACQUIRE);
    if (fseq < base) fseq = base;      /* older lines lost to ring wrap */
    if (fseq >= w) return 0;

    bool truncated = false;
    yam_stat_t st;
    if (sys_stat(path, &st) == 0 && st.size >= 0 && (usize)st.size >= rotate_at) {
        char old_path[128];
        ksnprintf(old_path, sizeof(old_path), "%s.%lu", path,
                  (unsigned long)klog_now_ms());
        sys_unlink(old_path);
        if (sys_rename(path, old_path) != 0) {
            /* Keep the existing file and truncate it instead of unlinking. */
            truncated = true;
        }
    }

    u32 flags = KLOG_O_CREAT | KLOG_O_WRONLY;
    if (truncated) flags |= KLOG_O_TRUNC;
    int fd = sys_open(path, flags);
    if (fd < 0) return -ENOSPC;
    if (!truncated && sys_lseek(fd, 0, 2) < 0) { sys_close(fd); return -1; }

    char line[KLOG_LINE_MAX + 40];
    int written = 0;
    for (u64 seq = fseq; seq < w; seq++) {
        u64 ms = 0;
        const char *text = NULL;
        if (!klog_get((int)(seq - base), &ms, &text)) break;
        klog_format_line(line, sizeof(line), ms, text);
        usize len = strlen(line);
        isize n = sys_write(fd, line, len);
        if (n != (isize)len) {
            sys_close(fd);
            __atomic_store_n(&g_flushed_seq, seq, __ATOMIC_RELEASE);
            return (written > 0) ? written : -ENOSPC;
        }
        written += (int)n;
        __atomic_store_n(&g_flushed_seq, seq + 1, __ATOMIC_RELEASE);
    }
    sys_close(fd);
    return written;
}
