/* Minimal freestanding PIC libc.so for AArch64 / RISC-V 64 Ring-3 verification */
#include <stddef.h>
#include <stdint.h>

void *yam_libc_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *yam_libc_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

size_t yam_libc_strlen(const char *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

int yam_libc_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int yam_libc_abi_version(void) {
    return 110; /* YamOS 1.1.0 */
}
