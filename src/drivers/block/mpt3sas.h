/* ============================================================================
 * YamKernel — Broadcom/LSI SAS HBA Driver (MPT3SAS SAS3008/3408 + MPT1068)
 * ============================================================================ */
#ifndef YAM_DRIVERS_BLOCK_MPT3SAS_H
#define YAM_DRIVERS_BLOCK_MPT3SAS_H

#include <nexus/types.h>

void mpt3sas_init_all(void);
u32  mpt3sas_controller_count(void);
u32  mpt3sas_device_count(void);
bool mpt3sas_get_info(u32 idx, char *name_out, usize cap, u16 *dev_id, u64 *io_ok, u64 *errors);

#endif /* YAM_DRIVERS_BLOCK_MPT3SAS_H */
