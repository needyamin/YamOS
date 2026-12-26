/* ============================================================================
 * YamKernel — Minimal QR Code encoder (Phase 2, p2-6)
 *
 * Byte mode, ECC level L, versions 1..4 (21x21 .. 33x33), fixed mask 0.
 * Enough for console URLs such as https://192.168.1.50/admin (max 78 bytes).
 * Pure integer; no heap, no floating point.
 * ============================================================================ */
#ifndef _LIB_QR_H
#define _LIB_QR_H

#include <nexus/types.h>

#define QR_MAX_SIZE 33

typedef struct {
    int size;                    /* 21, 25, 29 or 33 */
    u8  m[QR_MAX_SIZE][QR_MAX_SIZE]; /* 1 = dark module, 0 = light */
} qr_code_t;

/* Encode text (NUL-terminated, <= 78 bytes) into out. Returns false if the
 * text is too long or empty. */
bool qr_encode(const char *text, qr_code_t *out);

/* Kernel self-test: structure + known-answer check ("YamOS"). */
void qr_selftest(void);

#endif /* _LIB_QR_H */
