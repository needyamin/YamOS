/* ============================================================================
 * YamKernel — Stack Smashing Protector (-fstack-protector-strong)
 * ============================================================================ */
#include <nexus/types.h>
#include "../lib/kprintf.h"

uintptr_t __stack_chk_guard = (uintptr_t)0x59414D4F53535350ULL;

extern void kpanic(const char *msg) NORETURN;

__attribute__((no_stack_protector))
void ssp_init(void) {
    u32 eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile ("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));

    u64 entropy = 0;
    if (ecx & (1u << 30)) {
        unsigned char ok = 0;
        u64 r = 0;
        __asm__ volatile ("rdrand %0; setc %1" : "=r"(r), "=qm"(ok) : : "cc");
        if (ok) entropy = r;
    }
    if (!entropy) {
        u32 lo = 0, hi = 0;
        __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
        entropy = (((u64)hi << 32) | lo) ^ 0x9E3779B97F4A7C15ULL;
        entropy ^= entropy >> 30;
        entropy *= 0xBF58476D1CE4E5B9ULL;
        entropy ^= entropy >> 27;
        entropy *= 0x94D049BB133111EBULL;
        entropy ^= entropy >> 31;
    }
    /* Keep low byte 0 (terminator armor against C string overflows) while staying randomized */
    entropy &= ~0xFFULL;
    if (entropy == 0) entropy = 0x59414D4F53535300ULL;
    __atomic_store_n(&__stack_chk_guard, (uintptr_t)entropy, __ATOMIC_RELEASE);
}

NORETURN void __stack_chk_fail(void) {
    kpanic("[SSP] Kernel stack canary corruption detected!");
    for (;;) hlt();
}
