/* ============================================================================
 * YamKernel — Kernel log ring implementation
 * ============================================================================ */
#include "klog.h"
#include "kprintf.h"
#include "string.h"
#include "spinlock.h"

#include "../drivers/timer/pit.h"
#include "../fs/vfs.h"

#define KLOG_O_CREAT  0x0040u
#define KLOG_O_TRUNC  0x0200u
#define KLOG_O_WRONLY 0x0001u

typedef struct {
    u64  ms;
    char text[KLOG_LINE_MAX];
} klog_entry_t;

static klog_entry_t g_ring[KLOG_RING_LINES];
static u32  g_head;        /* next slot to write */
static u32  g_count;       /* valid entries, saturates at KLOG_RING_LINES */
static u64  g_flushed_ms;  /* high-water mark for klog_flush_file */
static u32  g_suspend;     /* nesting depth of klog_suspend() */
static bool g_in_klog;     /* recursion guard: kprintf -> klog_append -> ... */
static spinlock_t g_klog_lock = SPINLOCK_INIT;

/* Half-written line. kprintf_color() emits one kprintf() per colour run, so a
 * single visible line such as "  YamGraph-Powered x86_64 OS. Type help ..."
 * arrives as three separate calls. Pushing each call as its own ring entry
 * shredded every coloured line into fragments; accumulate until the newline. */
static char  g_partial[KLOG_LINE_MAX];
static usize g_partial_len;

static u64 klog_now_ms(void) {
    /* pit_uptime_ms() is safe before the timer is programmed (reads 0). */
    return pit_uptime_ms();
}

static void klog_push_locked(const char *text, usize len) {
    if (len == 0) return;
    if (len >= KLOG_LINE_MAX) len = KLOG_LINE_MAX - 1;

    klog_entry_t *e = &g_ring[g_head];
    e->ms = klog_now_ms();
    memcpy(e->text, text, len);
    e->text[len] = 0;

    g_head = (g_head + 1) % KLOG_RING_LINES;
    if (g_count < KLOG_RING_LINES) g_count++;
}

/* Push whatever has accumulated as one entry and start a fresh line. */
static void klog_partial_flush_locked(void) {
    if (g_partial_len == 0) return;
    klog_push_locked(g_partial, g_partial_len);
    g_partial_len = 0;
}

/* Appends `s` to the pending line, pushing on every newline. With flush_tail
 * the remainder is pushed too (klog_event passes a complete line with no
 * trailing newline). */
static void klog_accumulate_locked(const char *s, bool flush_tail) {
    while (*s) {
        if (*s == '\n') {
            if (g_partial_len && g_partial[g_partial_len - 1] == '\r')
                g_partial_len--;
            klog_partial_flush_locked();
            s++;
            continue;
        }
        /* Over-long line: split rather than silently drop the tail. */
        if (g_partial_len + 1 >= KLOG_LINE_MAX)
            klog_partial_flush_locked();
        g_partial[g_partial_len++] = *s++;
    }
    if (flush_tail) klog_partial_flush_locked();
}

void klog_append(const char *s) {
    if (!s || !*s) return;
    if (g_suspend) return;      /* console is showing user output, not events */
    if (g_in_klog) return;      /* never re-enter from a log-triggered print */

    u64 flags = spin_lock_irqsave(&g_klog_lock);
    g_in_klog = true;
    klog_accumulate_locked(s, false);
    g_in_klog = false;
    spin_unlock_irqrestore(&g_klog_lock, flags);
}

/* Same as klog_append but ignores the suspend counter. Only klog_event uses
 * this: an explicit event must survive even while the shell is printing. */
static void klog_append_forced(const char *s) {
    if (!s || !*s) return;
    if (g_in_klog) return;

    u64 flags = spin_lock_irqsave(&g_klog_lock);
    g_in_klog = true;
    /* An event is a whole line by definition: never glue it onto a console
     * line that is still being printed. */
    klog_partial_flush_locked();
    klog_accumulate_locked(s, true);
    g_in_klog = false;
    spin_unlock_irqrestore(&g_klog_lock, flags);
}

void klog_suspend(void) {
    u64 flags = spin_lock_irqsave(&g_klog_lock);
    if (g_suspend == 0) g_partial_len = 0;  /* drop any half-captured line */
    g_suspend++;
    spin_unlock_irqrestore(&g_klog_lock, flags);
}

void klog_resume(void) {
    u64 flags = spin_lock_irqsave(&g_klog_lock);
    if (g_suspend) g_suspend--;
    spin_unlock_irqrestore(&g_klog_lock, flags);
}

bool klog_suspended(void) { return g_suspend != 0; }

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

    /* Ring first, explicitly: the console copy below is suppressed while the
     * shell is printing, but this event must not be. */
    klog_append_forced(line);

    /* Mirror to the console so service events are visible during boot. */
    klog_suspend();
    kprintf("%s\n", line);
    klog_resume();
}

int klog_count(void) { return (int)g_count; }

bool klog_get(int index, u64 *ms_out, const char **text_out) {
    if (index < 0 || index >= (int)g_count) return false;
    u32 start = (g_count < KLOG_RING_LINES) ? 0 : g_head;
    u32 slot = (start + (u32)index) % KLOG_RING_LINES;
    if (ms_out) *ms_out = g_ring[slot].ms;
    if (text_out) *text_out = g_ring[slot].text;
    return true;
}

u64 klog_last_ms(void) {
    if (g_count == 0) return 0;
    u32 slot = (g_head + KLOG_RING_LINES - 1) % KLOG_RING_LINES;
    return g_ring[slot].ms;
}

void klog_clear(void) {
    u64 flags = spin_lock_irqsave(&g_klog_lock);
    g_head = 0;
    g_count = 0;
    g_partial_len = 0;
    g_flushed_ms = klog_now_ms();
    spin_unlock_irqrestore(&g_klog_lock, flags);
}

/* ---- Persistence ---- */

static void klog_format_line(char *out, usize cap, u64 ms, const char *text) {
    u64 sec = ms / 1000;
    u64 frac = ms % 1000;
    ksnprintf(out, cap, "[%6lu.%03lu] %s\n", (unsigned long)sec,
              (unsigned long)frac, text);
}

int klog_flush_file(const char *path, usize rotate_at) {
    if (!path || !*path) return -1;

    /* Nothing new since the last flush: do not touch the disk at all. */
    u64 newest = klog_last_ms();
    if (g_count == 0 || newest <= g_flushed_ms) return 0;

    /* Rotation by size. Rename keeps the previous file as <path>.1 so a crash
     * never loses the last log. */
    yam_stat_t st;
    if (sys_stat(path, &st) == 0 && st.size >= 0 && (usize)st.size >= rotate_at) {
        char old_path[96];
        ksnprintf(old_path, sizeof(old_path), "%s.1", path);
        sys_unlink(old_path);
        if (sys_rename(path, old_path) != 0) {
            /* Rename can fail across mounts; truncating is the fallback. */
            sys_unlink(path);
        }
    }

    int fd = sys_open(path, KLOG_O_CREAT | KLOG_O_WRONLY);
    if (fd < 0) return -1;
    if (sys_lseek(fd, 0, 2) < 0) { sys_close(fd); return -1; }

    char line[KLOG_LINE_MAX + 32];
    int written = 0;
    for (int i = 0; i < (int)g_count; i++) {
        u64 ms = 0;
        const char *text = NULL;
        if (!klog_get(i, &ms, &text)) break;
        if (ms <= g_flushed_ms) continue;   /* already on disk */
        klog_format_line(line, sizeof(line), ms, text);
        isize n = sys_write(fd, line, strlen(line));
        if (n <= 0) break;
        written += (int)n;
    }
    sys_close(fd);

    g_flushed_ms = newest;
    return written;
}
