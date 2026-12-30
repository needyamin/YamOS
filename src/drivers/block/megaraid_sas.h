/* ============================================================================
 * YamKernel — Broadcom/LSI MegaRAID SAS HBA Driver (SAS1078/2108/2208/3108/3508)
 * ============================================================================ */
#ifndef YAM_DRIVERS_BLOCK_MEGARAID_SAS_H
#define YAM_DRIVERS_BLOCK_MEGARAID_SAS_H

#include <nexus/types.h>

void megaraid_sas_init_all(void);
u32  megaraid_controller_count(void);
u32  megaraid_ld_count(void);
bool megaraid_get_info(u32 idx, char *name_out, usize cap, u32 *fw_state, u64 *io_ok, u64 *errors);

#endif /* YAM_DRIVERS_BLOCK_MEGARAID_SAS_H */
