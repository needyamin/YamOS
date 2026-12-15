/* ============================================================================
 * YamKernel — IOMMU Driver (Intel VT-d DMAR & AMD-Vi IVRS DMA Isolation)
 * ============================================================================ */
#ifndef _DRIVERS_IOMMU_H
#define _DRIVERS_IOMMU_H

#include <nexus/types.h>

typedef struct {
    bool vtd_active;
    bool ivrs_detected;
    bool hardware_tested;
    bool rogue_dma_faulted;
    u64  drhd_base;
    u64  cap_reg;
    u64  ecap_reg;
    u32  agaw_bits;
    u32  fault_reason;
    u64  fault_addr;
    u16  fault_sid;
} iommu_status_t;

void iommu_init(void);
void iommu_self_test(void);
void iommu_get_status(iommu_status_t *out);

/* Map/unmap a 4 KiB IOVA -> phys page in the isolated sandbox domain (domain 2) */
bool iommu_sandbox_map_page(u64 iova, u64 phys, bool writable);
void iommu_sandbox_unmap_page(u64 iova);

#endif
