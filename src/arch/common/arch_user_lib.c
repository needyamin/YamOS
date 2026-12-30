/* ============================================================================
 * YamOS Multi-Arch Shared Library Fixture (libyamtest.so)
 * Verified under AArch64 EL0 and RISC-V 64 U-mode via /lib/ld-yamos.so.
 * ============================================================================ */
#include <stdint.h>

static int g_init_ran = 0;
__thread int g_lib_tls_val = 41;

__attribute__((constructor))
static void yamtest_ctor(void) {
    g_init_ran = 7;
}

int yam_lib_init_flag(void) {
    return g_init_ran;
}

int yam_lib_add_tls(int delta) {
    g_lib_tls_val += delta;
    return g_lib_tls_val;
}

int yam_lib_compute(int a, int b) {
    return (a * 3) + b + g_init_ran;
}
