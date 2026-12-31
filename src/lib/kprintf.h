/* ============================================================================
 * YamKernel — Kernel Printf
 * ============================================================================ */

#ifndef _LIB_KPRINTF_H
#define _LIB_KPRINTF_H

#include <nexus/types.h>
#include <stdarg.h>

/* Printf to both serial and framebuffer */
void kprintf(const char *fmt, ...);

/* Printf with color (framebuffer only, serial gets plain text) */
void kprintf_color(u32 color, const char *fmt, ...);

/* Background diagnostic printf: writes to serial, debug ring, and dmesg log
 * buffer, but omits the interactive framebuffer TTY so runtime traces never
 * clutter the user console. */
void kprintf_bg(const char *fmt, ...);
void kprintf_bg_color(u32 color, const char *fmt, ...);

/* Emit an already-formatted NUL-terminated string atomically under the
 * console lock without the 512-byte kprintf formatting buffer cap. */
void kputs_color_atomic(u32 color, const char *s);

/* Force-unlock console locks on panic/lockdep failure */
void kprintf_panic_unlock(void);

/* Serial-only diagnostic: no framebuffer, no remote-console mirror, no kernel
 * log ring. Safe to call from those paths without recursing. */
void kserial_printf(const char *fmt, ...);

/* Low-level: printf to a buffer */
int ksnprintf(char *buf, usize size, const char *fmt, ...);

/* Va-list variant (also used by mbedTLS libc shims). */
int kvsnprintf(char *buf, usize size, const char *fmt, va_list ap);

/* Boot self-test validating width and precision specifiers. */
void kprintf_self_test(void);

#endif /* _LIB_KPRINTF_H */
