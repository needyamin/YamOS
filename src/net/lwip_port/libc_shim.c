/* ============================================================================
 * YamOS — the few libc functions lwIP needs and the kernel does not have
 *
 * Kept in the port directory on purpose: these exist to satisfy lwIP, not to
 * become a kernel libc. If something else starts needing strtol, that is a
 * signal to put it in src/lib instead.
 * ============================================================================ */
#include <nexus/types.h>
#include "libc/stdlib.h"

unsigned long strtoul(const char *s, char **end, int base) {
    unsigned long v = 0;
    int neg = 0, any = 0;
    const char *p = s;

    while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;

    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }

    if ((base == 0 || base == 16) && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        base = 16;
    } else if (base == 0 && p[0] == '0') {
        base = 8;
    } else if (base == 0) {
        base = 10;
    }

    for (;; p++) {
        int c = (unsigned char)*p;
        int d;
        if (c >= '0' && c <= '9')      d = c - '0';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'Z') d = c - 'A' + 10;
        else break;
        if (d >= base) break;
        v = v * (unsigned long)base + (unsigned long)d;
        any = 1;
    }

    if (end) *end = (char *)(any ? p : s);
    return neg ? (unsigned long)(-(long)v) : v;
}

long strtol(const char *s, char **end, int base) {
    return (long)strtoul(s, end, base);
}

int atoi(const char *s) {
    return (int)strtol(s, NULL, 10);
}
