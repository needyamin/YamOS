/* ============================================================================
 * YamKernel — legacy/transitional virtio PCI transport, shared definitions
 *
 * Two drivers speak this: virtio-blk (the persistent disk) and virtio-net.
 * The register layout, the split-ring structures and the status handshake are
 * identical between device types; only the device-specific config space and the
 * queue meanings differ, so those stay in the drivers.
 *
 * This is the LEGACY interface: IO BAR0, port I/O, PFN-based queue setup, and a
 * device-specific config block at offset 0x14. A modern (virtio 1.x) device
 * uses the PCI capability list and MMIO instead — see plan2 Phase 4. Do not add
 * modern support by growing this header; it is a different transport.
 * ============================================================================ */
#ifndef YAM_DRIVERS_VIRTIO_PCI_H
#define YAM_DRIVERS_VIRTIO_PCI_H

#include <nexus/types.h>

#define VIRTIO_PCI_VENDOR            0x1AF4

/* ---- Device IDs ----
 * MODERN (virtio 1.0+) IDs are linear: 0x1040 + device type, so net is 0x1041
 * and block is 0x1042.
 *
 * LEGACY IDs ARE NOT LINEAR. The legacy sequence starts at network and does not
 * follow the type number at all: net is 0x1000 but block is 0x1001 even though
 * block's type is 2. Deriving them as 0x1000 + type is off by one and silently
 * binds the WRONG device — a virtio-net probe that asks for 0x1001 finds the
 * block disk, writes FAILED into its status register, and the root filesystem
 * vanishes mid-boot. Named constants only; do not "simplify" this back into an
 * arithmetic expression. */
#define VIRTIO_LEGACY_ID_NET         0x1000
#define VIRTIO_LEGACY_ID_BLOCK       0x1001

#define VIRTIO_TYPE_NET              1
#define VIRTIO_TYPE_BLOCK            2

#define VIRTIO_MODERN_ID(type)       (0x1040u + (type))

/* ---- Legacy PCI register window (IO BAR0) ---- */
#define VIRTIO_PCI_DEVICE_FEATURES   0x00   /* u32 read  */
#define VIRTIO_PCI_GUEST_FEATURES    0x04   /* u32 write */
#define VIRTIO_PCI_QUEUE_PFN         0x08   /* u32 write: queue_phys / PAGE_SIZE */
#define VIRTIO_PCI_QUEUE_SIZE        0x0C   /* u16 read  */
#define VIRTIO_PCI_QUEUE_SEL         0x0E   /* u16 write */
#define VIRTIO_PCI_QUEUE_NOTIFY      0x10   /* u16 write: queue index */
#define VIRTIO_PCI_STATUS            0x12   /* u8        */
#define VIRTIO_PCI_ISR               0x13   /* u8 read: clears the interrupt */
#define VIRTIO_PCI_CONFIG            0x14   /* device-specific config (no MSI-X) */

/* ---- Status handshake, in this order ---- */
#define VIRTIO_STATUS_ACKNOWLEDGE    0x01
#define VIRTIO_STATUS_DRIVER         0x02
#define VIRTIO_STATUS_DRIVER_OK      0x04
#define VIRTIO_STATUS_FEATURES_OK    0x08
#define VIRTIO_STATUS_FAILED         0x80

/* ---- Ring feature bits we must actively refuse ---- */
#define VIRTIO_RING_F_INDIRECT_DESC  (1u << 28)
#define VIRTIO_RING_F_EVENT_IDX      (1u << 29)

/* ---- Descriptor flags ---- */
#define VRING_DESC_F_NEXT            1
#define VRING_DESC_F_WRITE           2

typedef struct PACKED {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
} virtq_desc_t;

typedef struct PACKED {
    u16 flags;
    u16 idx;
    u16 ring[];
} virtq_avail_t;

typedef struct PACKED {
    u32 id;
    u32 len;
} virtq_used_elem_t;

typedef struct PACKED {
    u16 flags;
    u16 idx;
    virtq_used_elem_t ring[];
} virtq_used_t;

/* One page-aligned allocation holds desc[], avail and used. `used` must start
 * on its own page, which is what align_up_u64(desc+avail, PAGE_SIZE) below
 * computes. Getting this wrong makes the device write completions into the
 * middle of the descriptor table, which looks like random corruption. */
typedef struct {
    u64   phys;
    usize bytes;
    virtq_desc_t  *desc;
    virtq_avail_t *avail;
    virtq_used_t  *used;
    u16   size;          /* entries, from the device */
} virtq_t;

static inline u64 virtio_align_up(u64 value, u64 align) {
    return (value + align - 1) & ~(align - 1);
}

/* Byte size of a ring allocation for `size` entries. */
static inline usize virtio_ring_bytes(u16 size) {
    u64 desc_bytes  = (u64)sizeof(virtq_desc_t) * size;
    u64 avail_bytes = 6 + (u64)sizeof(u16) * size;
    u64 used_off    = virtio_align_up(desc_bytes + avail_bytes, 0x1000);
    u64 used_bytes  = 6 + (u64)sizeof(virtq_used_elem_t) * size;
    return (usize)virtio_align_up(used_off + used_bytes, 0x1000);
}

#endif /* YAM_DRIVERS_VIRTIO_PCI_H */
