/* ============================================================================
 * YamOS — Atomic YamFS A/B Boot Environments & Health Rollback
 * ============================================================================ */
#ifndef _YAMOS_AB_BOOT_H
#define _YAMOS_AB_BOOT_H

#include <nexus/types.h>
#include "../../kernel/api/syscall.h"

void yam_ab_boot_init(void);
i64  yam_ab_boot_ctl(u32 op, yam_boot_arg_t *arg);

#endif
