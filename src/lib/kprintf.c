/* ============================================================================
 * YamKernel — Kernel Printf Implementation
 * Supports: %d, %i, %u, %x, %X, %p, %s, %c, %%, %ld,%lu,%lx, %llx, %[0..]xu
 * ============================================================================ */

#include "kprintf.h"
#include "string.h"
#include <stdarg.h>
#include "../drivers/serial/serial.h"
#include "../drivers/video/framebuffer.h"
#include "kdebug.h"
#include "klog.h"
#include "../net/remote_console.h"

/* ---- Number to string conversion ---- */

static int uint_to_str(char *buf, u64 val, int base, int uppercase) {
    const char *digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[20];
    int i = 0;

    if (val == 0) {
        buf[0] = '0';
        buf[1] = 0;
        return 1;
    }

    while (val > 0) {
        tmp[i++] = digits[val % base];
        val /= base;
    }

    int len = i;
    for (int j = 0; j < len; j++) {
        buf[j] = tmp[len - 1 - j];
    }
    buf[len] = 0;
    return len;
}

static int int_to_str(char *buf, i64 val) {
    if (val < 0) {
        buf[0] = '-';
        return 1 + uint_to_str(buf + 1, (u64)(-val), 10, 0);
    }
    return uint_to_str(buf, (u64)val, 10, 0);
}

/* ---- Core vsnprintf ---- */

int kvsnprintf(char *buf, usize size, const char *fmt, va_list ap) {
    usize pos = 0;

    #define PUT(c) do { if (pos < size - 1) buf[pos] = (c); pos++; } while(0)

    while (*fmt) {
        if (*fmt != '%') {
            PUT(*fmt++);
            continue;
        }
        fmt++; /* skip '%' */

        int width = -1;
        char pad = ' ';
        bool left = false;
        /* Left-align flag: %-24s pads on the right */
        if (*fmt == '-') {
            left = true;
            fmt++;
        }
        /* Optional field width (%2d %04x ...) */
        if (*fmt == '0' && fmt[1] >= '1' && fmt[1] <= '9') {
            pad = '0';
            fmt++;
            width = 0;
            while (*fmt >= '0' && *fmt <= '9')
                width = width * 10 + (int)(*fmt++ - '0');
        } else if (*fmt >= '1' && *fmt <= '9') {
            width = 0;
            pad = ' ';
            while (*fmt >= '0' && *fmt <= '9')
                width = width * 10 + (int)(*fmt++ - '0');
        }

        int is_long = 0;
        int is_ll = 0;
        if (*fmt == 'l' && fmt[1] == 'l') {
            is_ll = 1;
            fmt += 2;
        } else if (*fmt == 'l') {
            is_long = 1;
            fmt++;
        }

        char tmp[32];
        int len;

        switch (*fmt) {
            case 'd':
            case 'i': {
                i64 val;
                if (is_ll) val = (i64)va_arg(ap, i64);
                else if (is_long) val = (i64)va_arg(ap, long);
                else val = (i64)va_arg(ap, int);
                len = int_to_str(tmp, val);
                if (width > 0 && len < width && !left) {
                    for (int i = 0; i < width - len; i++) PUT(pad);
                }
                for (int i = 0; i < len; i++) PUT(tmp[i]);
                if (width > 0 && len < width && left) {
                    for (int i = 0; i < width - len; i++) PUT(' ');
                }
                break;
            }
            case 'u': {
                u64 val;
                if (is_ll) val = va_arg(ap, u64);
                else if (is_long) val = (u64)va_arg(ap, unsigned long);
                else val = (u64)(unsigned int)va_arg(ap, unsigned);
                len = uint_to_str(tmp, val, 10, 0);
                if (width > 0 && len < width && !left) {
                    for (int i = 0; i < width - len; i++) PUT(pad);
                }
                for (int i = 0; i < len; i++) PUT(tmp[i]);
                if (width > 0 && len < width && left) {
                    for (int i = 0; i < width - len; i++) PUT(' ');
                }
                break;
            }
            case 'x': {
                u64 val;
                if (is_ll) val = va_arg(ap, u64);
                else if (is_long) val = (u64)va_arg(ap, unsigned long);
                else val = (u64)(unsigned int)va_arg(ap, unsigned);
                len = uint_to_str(tmp, val, 16, 0);
                if (width > 0 && len < width && !left) {
                    for (int i = 0; i < width - len; i++) PUT(pad);
                }
                for (int i = 0; i < len; i++) PUT(tmp[i]);
                if (width > 0 && len < width && left) {
                    for (int i = 0; i < width - len; i++) PUT(' ');
                }
                break;
            }
            case 'X': {
                u64 val;
                if (is_ll) val = va_arg(ap, u64);
                else if (is_long) val = (u64)va_arg(ap, unsigned long);
                else val = (u64)(unsigned int)va_arg(ap, unsigned);
                len = uint_to_str(tmp, val, 16, 1);
                if (width > 0 && len < width && !left) {
                    for (int i = 0; i < width - len; i++) PUT(pad);
                }
                for (int i = 0; i < len; i++) PUT(tmp[i]);
                if (width > 0 && len < width && left) {
                    for (int i = 0; i < width - len; i++) PUT(' ');
                }
                break;
            }
            case 'p': {
                u64 val = (u64)va_arg(ap, void*);
                PUT('0'); PUT('x');
                len = uint_to_str(tmp, val, 16, 0);
                /* Pad to 16 hex digits */
                for (int i = 0; i < 16 - len; i++) PUT('0');
                for (int i = 0; i < len; i++) PUT(tmp[i]);
                break;
            }
            case 's': {
                const char *s = va_arg(ap, const char*);
                if (!s) s = "(null)";
                int slen = 0;
                while (s[slen]) slen++;
                if (width > 0 && slen < width && !left) {
                    for (int i = 0; i < width - slen; i++) PUT(pad);
                }
                while (*s) PUT(*s++);
                if (width > 0 && slen < width && left) {
                    for (int i = 0; i < width - slen; i++) PUT(' ');
                }
                break;
            }
            case 'c': {
                char c = (char)va_arg(ap, int);
                PUT(c);
                break;
            }
            case '%':
                PUT('%');
                break;
            default:
                PUT('%');
                PUT(*fmt);
                break;
        }
        fmt++;
    }

    #undef PUT

    if (pos < size) buf[pos] = 0;
    else if (size > 0) buf[size - 1] = 0;

    return (int)pos;
}

/* ---- Public API ---- */

static u32 g_kprintf_color = FB_COLOR_WHITE;

/* Single emit path: console (serial + framebuffer), then the kernel ring that
 * backs `dmesg` and /var/log/messages. klog_append() is a no-op while the
 * shell has capture suspended, so command output does not flood the ring.
 * A remote console client (phase 7) is mirrored here too — rc_sink_write only
 * queues bytes, it never touches the network stack from this context. */
static void kprintf_emit(const char *buf, u32 color) {
    serial_write(buf);
    fb_write(buf, color);
    rc_sink_write(buf);
    kdebug_push_raw(buf);
    klog_append(buf);
}

void kprintf(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_emit(buf, g_kprintf_color);
}

void kprintf_color(u32 color, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_emit(buf, color);
}

/* Serial-only diagnostic. Bypasses the remote-console sink and the kernel log
 * ring, so it can be called from inside those paths (and from the network
 * stack) without recursing into them or polluting `dmesg`. */
void kserial_printf(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    serial_write(buf);
}

int ksnprintf(char *buf, usize size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int result = kvsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return result;
}
