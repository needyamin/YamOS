/* ============================================================================
 * YamKernel — Early-Boot CPU Microcode Inspection & Update Loader (Intel/AMD)
 * ============================================================================ */
#ifndef _CPU_UCODE_H
#define _CPU_UCODE_H

#include <nexus/types.h>

typedef struct {
    char vendor[16];
    u32  cpuid_sig;
    u32  current_rev;
    u32  loaded_rev;
    bool updated;
    bool selftest_ok;
} ucode_info_t;

void ucode_init(const void *blob, usize len);
void ucode_get_info(ucode_info_t *out);
void ucode_self_test(void);

#endif /* _CPU_UCODE_H */
