/* ============================================================================
 * YamKernel — CPU/Memory RAS (#MC MCE, EDAC, Bad-Page Offlining, PCIe AER)
 * ============================================================================ */
#ifndef _CPU_RAS_H
#define _CPU_RAS_H

#include <nexus/types.h>
#include "idt.h"

typedef struct {
    bool mce_supported;
    bool mca_supported;
    u32  bank_count;
    u64  mce_total;
    u64  edac_ce_count;
    u64  edac_ue_count;
    u64  pages_offlined;
    u64  last_poison_phys;
    u32  aer_devices;
    u64  aer_correctable;
    u64  aer_uncorrectable;
    u64  aer_resets;
} ras_stats_t;

void ras_init(void);
void ras_handle_mce(interrupt_frame_t *frame);
int  ras_inject_ecc(u64 phys_addr, bool uncorrectable);
void ras_aer_poll(void);
void ras_get_stats(ras_stats_t *out);

#endif /* _CPU_RAS_H */
