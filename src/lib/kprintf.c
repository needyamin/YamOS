/* ============================================================================
 * YamKernel — Kernel Printf Implementation
 * Supports flags (-, +, space, 0, #), width (* or N), precision (.* or .N),
 * length (hh, h, l, ll, z, t), and %d/%i/%u/%x/%X/%o/%p/%s/%c/%%.
 * ============================================================================ */

#include "kprintf.h"
#include "string.h"
#include <stdarg.h>
#include "../drivers/serial/serial.h"
#include "../drivers/video/framebuffer.h"
#include "kdebug.h"
#include "klog.h"
#include "spinlock.h"
#include "../net/remote_console.h"

/* ---- Number to string conversion ---- */

static int uint_to_str(char *buf, u64 val, int base, int uppercase) {
    const char *digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[24];
    int i = 0;

    if (val == 0) {
        buf[0] = '0';
        buf[1] = 0;
        return 1;
    }

    while (val > 0) {
        tmp[i++] = digits[val % (u64)base];
        val /= (u64)base;
    }

    int len = i;
    for (int j = 0; j < len; j++) {
        buf[j] = tmp[len - 1 - j];
    }
    buf[len] = 0;
    return len;
}

typedef enum {
    LEN_NONE = 0,
    LEN_HH,
    LEN_H,
    LEN_L,
    LEN_LL,
    LEN_Z,
    LEN_T
} len_mod_t;

static i64 read_signed_arg(va_list *ap, len_mod_t lm) {
    switch (lm) {
        case LEN_HH: return (i64)(signed char)va_arg(*ap, int);
        case LEN_H:  return (i64)(short)va_arg(*ap, int);
        case LEN_L:  return (i64)va_arg(*ap, long);
        case LEN_LL: return (i64)va_arg(*ap, long long);
        case LEN_Z:  return (i64)va_arg(*ap, isize);
        case LEN_T:  return (i64)va_arg(*ap, long);
        default:     return (i64)va_arg(*ap, int);
    }
}

static u64 read_unsigned_arg(va_list *ap, len_mod_t lm) {
    switch (lm) {
        case LEN_HH: return (u64)(unsigned char)va_arg(*ap, unsigned int);
        case LEN_H:  return (u64)(unsigned short)va_arg(*ap, unsigned int);
        case LEN_L:  return (u64)va_arg(*ap, unsigned long);
        case LEN_LL: return (u64)va_arg(*ap, unsigned long long);
        case LEN_Z:  return (u64)va_arg(*ap, usize);
        case LEN_T:  return (u64)va_arg(*ap, unsigned long);
        default:     return (u64)va_arg(*ap, unsigned int);
    }
}

/* ---- Core vsnprintf ---- */

int kvsnprintf(char *buf, usize size, const char *fmt, va_list ap) {
    usize pos = 0;
    va_list args;
    va_copy(args, ap);

    #define PUT(c) do { if (size > 0 && pos + 1 < size) buf[pos] = (c); pos++; } while (0)

    while (*fmt) {
        if (*fmt != '%') {
            PUT(*fmt++);
            continue;
        }
        fmt++; /* skip '%' */

        /* Flags */
        bool left = false;
        bool plus = false;
        bool space = false;
        bool zero = false;
        bool alt = false;
        for (;;) {
            if (*fmt == '-')      left = true;
            else if (*fmt == '+') plus = true;
            else if (*fmt == ' ') space = true;
            else if (*fmt == '0') zero = true;
            else if (*fmt == '#') alt = true;
            else break;
            fmt++;
        }
        if (left) zero = false;

        /* Width */
        int width = 0;
        if (*fmt == '*') {
            fmt++;
            width = va_arg(args, int);
            if (width < 0) {
                left = true;
                zero = false;
                width = -width;
            }
        } else {
            while (*fmt >= '0' && *fmt <= '9') {
                width = width * 10 + (int)(*fmt++ - '0');
            }
        }

        /* Precision */
        int precision = -1;
        if (*fmt == '.') {
            fmt++;
            if (*fmt == '*') {
                fmt++;
                precision = va_arg(args, int);
                if (precision < 0) precision = -1;
            } else {
                precision = 0;
                while (*fmt >= '0' && *fmt <= '9') {
                    precision = precision * 10 + (int)(*fmt++ - '0');
                }
            }
        }

        /* Length modifier */
        len_mod_t lm = LEN_NONE;
        if (fmt[0] == 'h' && fmt[1] == 'h')      { lm = LEN_HH; fmt += 2; }
        else if (fmt[0] == 'h')                  { lm = LEN_H;  fmt += 1; }
        else if (fmt[0] == 'l' && fmt[1] == 'l') { lm = LEN_LL; fmt += 2; }
        else if (fmt[0] == 'l')                  { lm = LEN_L;  fmt += 1; }
        else if (fmt[0] == 'z')                  { lm = LEN_Z;  fmt += 1; }
        else if (fmt[0] == 't')                  { lm = LEN_T;  fmt += 1; }

        char spec = *fmt;
        if (!spec) break;

        if (spec == 'd' || spec == 'i' || spec == 'u' ||
            spec == 'x' || spec == 'X' || spec == 'o') {
            char tmp[24];
            char prefix[2];
            int plen = 0;
            int base = 10;
            int upper = 0;
            u64 uval = 0;

            if (spec == 'd' || spec == 'i') {
                i64 sval = read_signed_arg(&args, lm);
                if (sval < 0) {
                    prefix[plen++] = '-';
                    uval = (u64)(-(sval + 1)) + 1ULL;
                } else {
                    if (plus) prefix[plen++] = '+';
                    else if (space) prefix[plen++] = ' ';
                    uval = (u64)sval;
                }
            } else {
                uval = read_unsigned_arg(&args, lm);
                if (spec == 'x')      { base = 16; upper = 0; }
                else if (spec == 'X') { base = 16; upper = 1; }
                else if (spec == 'o') { base = 8;  upper = 0; }
                if (alt && uval != 0) {
                    if (spec == 'x')      { prefix[plen++] = '0'; prefix[plen++] = 'x'; }
                    else if (spec == 'X') { prefix[plen++] = '0'; prefix[plen++] = 'X'; }
                    else if (spec == 'o') { prefix[plen++] = '0'; }
                }
            }

            int dlen = uint_to_str(tmp, uval, base, upper);
            if (precision == 0 && uval == 0) {
                dlen = 0;
            }
            int zpad = 0;
            if (precision > dlen) {
                zpad = precision - dlen;
            } else if (precision < 0 && zero && !left && width > plen + dlen) {
                zpad = width - plen - dlen;
            }
            if (spec == 'o' && alt && uval == 0 && precision == 0) {
                dlen = 1;
                tmp[0] = '0';
            }

            int total = plen + zpad + dlen;
            int spad = (width > total) ? (width - total) : 0;

            if (!left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
            for (int i = 0; i < plen; i++) PUT(prefix[i]);
            for (int i = 0; i < zpad; i++) PUT('0');
            for (int i = 0; i < dlen; i++) PUT(tmp[i]);
            if (left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
        } else if (spec == 'p') {
            char tmp[24];
            u64 val = (u64)va_arg(args, void *);
            int len = uint_to_str(tmp, val, 16, 0);
            int total = 2 + 16;
            int spad = (width > total) ? (width - total) : 0;
            if (!left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
            PUT('0'); PUT('x');
            for (int i = 0; i < 16 - len; i++) PUT('0');
            for (int i = 0; i < len; i++) PUT(tmp[i]);
            if (left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
        } else if (spec == 's') {
            const char *s = va_arg(args, const char *);
            if (!s) s = "(null)";
            int slen = 0;
            while (s[slen] && (precision < 0 || slen < precision)) slen++;
            int spad = (width > slen) ? (width - slen) : 0;
            if (!left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
            for (int i = 0; i < slen; i++) PUT(s[i]);
            if (left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
        } else if (spec == 'c') {
            char c = (char)va_arg(args, int);
            int spad = (width > 1) ? (width - 1) : 0;
            if (!left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
            PUT(c);
            if (left) {
                for (int i = 0; i < spad; i++) PUT(' ');
            }
        } else if (spec == '%') {
            PUT('%');
        } else {
            PUT('%');
            PUT(spec);
        }
        fmt++;
    }

    #undef PUT
    va_end(args);

    if (size > 0) {
        if (pos < size) buf[pos] = 0;
        else buf[size - 1] = 0;
    }

    return (int)pos;
}

/* ---- Public API ---- */

static u32 g_kprintf_color = FB_COLOR_WHITE;
static spinlock_t g_kprintf_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_CONSOLE, "kprintf");

void kprintf_panic_unlock(void) {
    __atomic_clear(&g_kprintf_lock.locked, __ATOMIC_RELEASE);
    serial_panic_unlock();
    fb_panic_unlock();
}

/* Single emit path: console (serial + framebuffer), then the kernel ring that
 * backs `dmesg` and /var/log/messages. klog_append() is a no-op while the
 * shell has capture suspended, so command output does not flood the ring.
 * A remote console client is mirrored here too — rc_sink_write only
 * queues bytes, it never touches the network stack from this context. */
static void kprintf_emit(const char *buf, u32 color) {
    u64 f = spin_lock_irqsave(&g_kprintf_lock);
    serial_write(buf);
    fb_write(buf, color);
    rc_sink_write(buf);
    kdebug_push_raw(buf);
    klog_append(buf);
    spin_unlock_irqrestore(&g_kprintf_lock, f);
}

void kprintf(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_emit(buf, g_kprintf_color);
}

static void kprintf_emit_bg(const char *buf) {
    u64 f = spin_lock_irqsave(&g_kprintf_lock);
    serial_write(buf);
    rc_sink_write(buf);
    kdebug_push_raw(buf);
    klog_append(buf);
    spin_unlock_irqrestore(&g_kprintf_lock, f);
}

void kprintf_bg(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_emit_bg(buf);
}

void kprintf_bg_color(u32 color, const char *fmt, ...) {
    (void)color;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_emit_bg(buf);
}

void kprintf_color(u32 color, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    kvsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    kprintf_emit(buf, color);
}

void kputs_color_atomic(u32 color, const char *s) {
    if (!s || !*s) return;
    kprintf_emit(s, color);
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

void kprintf_self_test(void) {
    char b[64];
    bool ok = true;

    ksnprintf(b, sizeof(b), "%.4s", "YamOS");
    if (strcmp(b, "YamO") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%8.4s", "YamOS");
    if (strcmp(b, "    YamO") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%-8.4s", "YamOS");
    if (strcmp(b, "YamO    ") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%.0s", "YamOS");
    if (strcmp(b, "") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%.*s", 3, "YamOS");
    if (strcmp(b, "Yam") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%016lx", (unsigned long)0x1234abcdULL);
    if (strcmp(b, "000000001234abcd") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%06d", -42);
    if (strcmp(b, "-00042") != 0) ok = false;

    ksnprintf(b, sizeof(b), "%lld", (long long)(-9223372036854775807LL - 1LL));
    if (strcmp(b, "-9223372036854775808") != 0) ok = false;

    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[KPRINTF] Precision/width self-test: %s\n",
                  ok ? "PASS" : "[ FAIL ]");
}
