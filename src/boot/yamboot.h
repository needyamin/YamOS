/* ============================================================================
 * YamBoot — Custom pre-kernel boot stage (runs after Limine, before kernel_main)
 * ============================================================================ */
#ifndef _BOOT_YAMBOOT_H
#define _BOOT_YAMBOOT_H

#include <nexus/types.h>

typedef enum {
    YAMBOOT_NORMAL = 1,
    YAMBOOT_SAFE   = 2,
    YAMBOOT_REBOOT = 3,
    YAMBOOT_INSTALLER = 4,
} yamboot_choice_t;

extern int g_yamboot_safe;
extern int g_yamboot_installer;

yamboot_choice_t yamboot_show(void);

/* Measured-boot evidence value for the boot mode chosen in YamBoot:
 * 1 = normal, 2 = safe. Extended into TPM PCR 19 (event kind 4). */
u32 yamboot_boot_mode(void);

#endif
