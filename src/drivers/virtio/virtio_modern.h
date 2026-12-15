/* ============================================================================
 * YamKernel — Modern VirtIO 1.2 PCI Transport (Capability-Based MMIO + MSI-X)
 * ============================================================================ */
#ifndef YAM_DRIVERS_VIRTIO_MODERN_H
#define YAM_DRIVERS_VIRTIO_MODERN_H

#include <nexus/types.h>
#include "../bus/pci.h"
#include "virtio_pci.h"

#define VIRTIO_TYPE_SCSI              8
#define VIRTIO_LEGACY_ID_SCSI         0x1004
#define VIRTIO_MODERN_ID_SCSI         VIRTIO_MODERN_ID(VIRTIO_TYPE_SCSI)

#define VIRTIO_PCI_CAP_ID             0x09
#define VIRTIO_PCI_CAP_COMMON_CFG     1
#define VIRTIO_PCI_CAP_NOTIFY_CFG     2
#define VIRTIO_PCI_CAP_ISR_CFG        3
#define VIRTIO_PCI_CAP_DEVICE_CFG     4
#define VIRTIO_PCI_CAP_PCI_CFG        5

#define VIRTIO_F_VERSION_1            (1ULL << 32)
#define VIRTIO_MSI_NO_VECTOR          0xFFFFu

typedef struct {
    pci_device_t *pci;
    volatile u8  *bar_va[6];
    u64           bar_size[6];
    volatile u8  *common_cfg;
    volatile u8  *notify_cfg;
    u32           notify_off_multiplier;
    volatile u8  *isr_cfg;
    volatile u8  *device_cfg;
    u32           device_cfg_len;
    bool          msix_enabled;
    u16           msix_vectors;
    u8            msix_idt_vecs[16];
    volatile u64  irq_count;
} virtio_modern_dev_t;

/* Inspect PCI capabilities for VirtIO 1.x MMIO regions. Returns false on legacy-only devices. */
bool virtio_modern_probe(pci_device_t *pci, virtio_modern_dev_t *out);

/* Full reset + ACKNOWLEDGE | DRIVER + 64-bit feature negotiation (enforces VIRTIO_F_VERSION_1). */
bool virtio_modern_init_features(virtio_modern_dev_t *m, u64 wanted_features, u64 *negotiated_out);

/* Configure MSI-X vectors on the device (up to 8 entries). Optional if polling/INTx is used. */
bool virtio_modern_setup_msix(virtio_modern_dev_t *m, u16 vector_count, void (*handler)(u8 vec));

/* Allocate and register one split virtqueue using MMIO common_cfg. */
bool virtio_modern_setup_queue(virtio_modern_dev_t *m, u16 qidx, virtq_t *q,
                               u16 msix_entry, volatile u16 **notify_addr_out);

void virtio_modern_set_status(virtio_modern_dev_t *m, u8 status);
u8   virtio_modern_get_status(virtio_modern_dev_t *m);
void virtio_modern_driver_ok(virtio_modern_dev_t *m);
void virtio_modern_notify(volatile u16 *notify_addr, u16 qidx);
u8   virtio_modern_read_isr(virtio_modern_dev_t *m);

/* Device-specific MMIO config accessors */
u8   virtio_modern_dev_read8(virtio_modern_dev_t *m, u32 off);
u16  virtio_modern_dev_read16(virtio_modern_dev_t *m, u32 off);
u32  virtio_modern_dev_read32(virtio_modern_dev_t *m, u32 off);
u64  virtio_modern_dev_read64(virtio_modern_dev_t *m, u32 off);
void virtio_modern_dev_write16(virtio_modern_dev_t *m, u32 off, u16 val);
void virtio_modern_dev_write32(virtio_modern_dev_t *m, u32 off, u32 val);

#endif /* YAM_DRIVERS_VIRTIO_MODERN_H */
