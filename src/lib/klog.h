/* ============================================================================
 * YamKernel — Kernel log ring (dmesg + /var/log/messages)
 *
 * Every kprintf/kprintf_color line is mirrored into a fixed-size ring, so the
 * boot and service history is still readable long after it scrolled off the
 * console. The ring is a static array: it must work before the heap exists,
 * because the first thing the kernel does is print.
 *
 * The syslog service drains it into /var/log/messages (see klog_flush_file).
 * ============================================================================ */
#ifndef _LIB_KLOG_H
#define _LIB_KLOG_H

#include <nexus/types.h>

#define KLOG_RING_LINES 256
#define KLOG_LINE_MAX   160

/* Append raw text, splitting on newlines. Called by kprintf; must not print. */
void klog_append(const char *s);

/* Structured event with a level tag, e.g. "[  OK  ]", "[ FAIL ]".
 *
 * This bypasses klog_suspend(): an explicit event is by definition worth
 * keeping, even while the console is busy printing a command's output. */
void klog_event(const char *tag, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/* Suppress the implicit capture of kprintf output (nesting counter).
 *
 * The shell prints everything — prompts, `ls` listings, help text — through
 * kprintf, exactly like the kernel does. Without this, a couple of commands
 * would evict the entire boot history from the 256-line ring and `dmesg`
 * would show nothing but user output. The shell brackets its own printing
 * with suspend/resume; service events use klog_event and still land. */
void klog_suspend(void);
void klog_resume(void);
bool klog_suspended(void);

/* Oldest-first access to the ring. Returns false past the end. */
int  klog_count(void);
bool klog_get(int index, u64 *ms_out, const char **text_out);
u64  klog_last_ms(void);
void klog_clear(void);

/* Appends every line produced since the previous flush to `path`, rotating to
 * "<path>.<uptime_ms>" once the file is at least `rotate_at` bytes. Lines carry
 * a severity tag (ERR/WARN/OK/INFO). Flush is ENOSPC-safe: complete lines are
 * written one at a time and the watermark advances per line, so a full volume
 * never loses or duplicates entries. Returns bytes written (>= 0), -ENOSPC if
 * the volume is full and nothing was written, or -1 on argument/open errors.
 * Safe to call with nothing new (writes nothing, returns 0). */
int klog_flush_file(const char *path, usize rotate_at);

#endif
