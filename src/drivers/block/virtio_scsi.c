/* ============================================================================
 * YamKernel — VirtIO-SCSI (VirtIO 1.2 Modern PCI + MSI-X) Block Driver
 * Supports multi-target GCE Persistent Disks, Proxmox SCSI, and QEMU scsi-hd.
 * ============================================================================ */
#include "virtio_scsi.h"
#include "block.h"
#include "../bus/pci.h"
#include "../virtio/virtio_pci.h"
#include "../virtio/virtio_modern.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

#define VSCSI_Q_CONTROL        0
#define VSCSI_Q_EVENT          1
#define VSCSI_Q_REQUEST        2

#define VSCSI_S_OK             0
#define VSCSI_CDB_SIZE         32
#define VSCSI_SENSE_SIZE       96
#define VSCSI_MAX_CTRL         4
#define VSCSI_MAX_TARGETS      8
#define VSCSI_MAX_DISKS        8
#define VSCSI_BOUNCE_PAGES     16
#define VSCSI_BOUNCE_BYTES     (VSCSI_BOUNCE_PAGES * PAGE_SIZE)

/* Device config offsets (VirtIO spec v1.2 §5.6.4) */
#define VSCSI_CFG_NUM_QUEUES   0
#define VSCSI_CFG_SEG_MAX      4
#define VSCSI_CFG_MAX_SECTORS  8
#define VSCSI_CFG_MAX_TARGET   24

typedef struct PACKED {
    u8  lun[8];
    u64 tag;
    u8  task_attr;
    u8  prio;
    u8  crn;
    u8  cdb[VSCSI_CDB_SIZE];
} virtio_scsi_req_t;

typedef struct PACKED {
    u32 sense_len;
    u32 residual;
    u16 status_qualifier;
    u8  status;
    u8  response;
    u8  sense[VSCSI_SENSE_SIZE];
} virtio_scsi_resp_t;

typedef struct {
    pci_device_t       *pci;
    virtio_modern_dev_t mod;
    virtq_t             ctrlq;
    virtq_t             eventq;
    virtq_t             reqq;
    volatile u16       *ctrl_notify;
    volatile u16       *event_notify;
    volatile u16       *req_notify;
    u16                 req_avail_idx;
    u16                 req_used_seen;
    u64                 tag_seq;
    u64                 req_phys;
    virtio_scsi_req_t  *req_buf;
    u64                 resp_phys;
    virtio_scsi_resp_t *resp_buf;
    u64                 bounce_phys;
    u8                 *bounce;
    spinlock_t          lock;
} virtio_scsi_ctrl_t;

typedef struct {
    virtio_scsi_ctrl_t *ctrl;
    u8                  target;
    u16                 lun;
    u32                 sector_size;
    u64                 sector_count;
    char                name[BLOCK_DEVICE_NAME_MAX];
} virtio_scsi_disk_t;

static virtio_scsi_ctrl_t g_vscsi_ctrl[VSCSI_MAX_CTRL];
static u32 g_vscsi_ctrl_count = 0;
static virtio_scsi_disk_t g_vscsi_disks[VSCSI_MAX_DISKS];
static u32 g_vscsi_disk_count = 0;

static inline u32 be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static inline u64 be64(const u8 *p) {
    return ((u64)be32(p) << 32) | (u64)be32(p + 4);
}

static inline void put_be32(u8 *p, u32 v) {
    p[0] = (u8)((v >> 24) & 0xFF);
    p[1] = (u8)((v >> 16) & 0xFF);
    p[2] = (u8)((v >> 8) & 0xFF);
    p[3] = (u8)(v & 0xFF);
}

static inline void put_be64(u8 *p, u64 v) {
    put_be32(p, (u32)(v >> 32));
    put_be32(p + 4, (u32)(v & 0xFFFFFFFFu));
}

static int vscsi_exec(virtio_scsi_ctrl_t *c, u8 target, u16 lun,
                      const u8 *cdb, u8 cdb_len,
                      void *data, u32 data_len, bool write_dir) {
    if (!c || !cdb || cdb_len == 0 || cdb_len > VSCSI_CDB_SIZE) return -1;
    if (data_len > VSCSI_BOUNCE_BYTES) return -1;
    if (data_len > 0 && !data) return -1;

    u64 flags = spin_lock_irqsave(&c->lock);
    memset(c->req_buf, 0, sizeof(*c->req_buf));
    memset(c->resp_buf, 0, sizeof(*c->resp_buf));
    c->req_buf->lun[0] = 1;
    c->req_buf->lun[1] = target;
    c->req_buf->lun[2] = (u8)((lun >> 8) & 0x3Fu);
    c->req_buf->lun[3] = (u8)(lun & 0xFFu);
    c->req_buf->tag = ++c->tag_seq;
    memcpy(c->req_buf->cdb, cdb, cdb_len);
    c->resp_buf->response = 0xFF;
    c->resp_buf->status = 0xFF;

    if (write_dir && data_len > 0) {
        memcpy(c->bounce, data, data_len);
    }

    /* VirtIO-SCSI rule (§5.6.6): all device-readable descriptors MUST precede
     * all device-writable descriptors. */
    u16 idx = 0;
    c->reqq.desc[idx].addr  = c->req_phys;
    c->reqq.desc[idx].len   = sizeof(virtio_scsi_req_t);
    c->reqq.desc[idx].flags = VRING_DESC_F_NEXT;
    c->reqq.desc[idx].next  = (u16)(idx + 1);
    idx++;

    if (write_dir && data_len > 0) {
        c->reqq.desc[idx].addr  = c->bounce_phys;
        c->reqq.desc[idx].len   = data_len;
        c->reqq.desc[idx].flags = VRING_DESC_F_NEXT;
        c->reqq.desc[idx].next  = (u16)(idx + 1);
        idx++;
    }

    c->reqq.desc[idx].addr  = c->resp_phys;
    c->reqq.desc[idx].len   = sizeof(virtio_scsi_resp_t);
    c->reqq.desc[idx].flags = VRING_DESC_F_WRITE |
                              ((!write_dir && data_len > 0) ? VRING_DESC_F_NEXT : 0);
    c->reqq.desc[idx].next  = (!write_dir && data_len > 0) ? (u16)(idx + 1) : 0;
    idx++;

    if (!write_dir && data_len > 0) {
        c->reqq.desc[idx].addr  = c->bounce_phys;
        c->reqq.desc[idx].len   = data_len;
        c->reqq.desc[idx].flags = VRING_DESC_F_WRITE;
        c->reqq.desc[idx].next  = 0;
    }

    u16 slot = c->req_avail_idx % c->reqq.size;
    c->reqq.avail->ring[slot] = 0;
    __asm__ volatile ("mfence" ::: "memory");
    c->req_avail_idx++;
    c->reqq.avail->idx = c->req_avail_idx;
    __asm__ volatile ("mfence" ::: "memory");
    virtio_modern_notify(c->req_notify, VSCSI_Q_REQUEST);

    for (u32 spin = 0; spin < 10000000; spin++) {
        if (__atomic_load_n(&c->reqq.used->idx, __ATOMIC_ACQUIRE) != c->req_used_seen) {
            c->req_used_seen = c->reqq.used->idx;
            if (!c->mod.msix_enabled) (void)virtio_modern_read_isr(&c->mod);
            if (c->resp_buf->response != VSCSI_S_OK || c->resp_buf->status != 0x00) {
                spin_unlock_irqrestore(&c->lock, flags);
                return -1;
            }
            if (!write_dir && data_len > 0) {
                memcpy(data, c->bounce, data_len);
            }
            spin_unlock_irqrestore(&c->lock, flags);
            return 0;
        }
        __asm__ volatile ("pause");
    }

    spin_unlock_irqrestore(&c->lock, flags);
    return -1;
}

static int vscsi_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    virtio_scsi_disk_t *d = (virtio_scsi_disk_t *)dev->driver_data;
    if (!d || !buf || count == 0 || lba + count > d->sector_count) return -1;
    u32 bytes = count * d->sector_size;
    if (lba <= 0xFFFFFFFFULL && count <= 0xFFFFu) {
        u8 cdb[10];
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = 0x28; /* READ(10) */
        put_be32(cdb + 2, (u32)lba);
        cdb[7] = (u8)((count >> 8) & 0xFFu);
        cdb[8] = (u8)(count & 0xFFu);
        return vscsi_exec(d->ctrl, d->target, d->lun, cdb, 10, buf, bytes, false);
    } else {
        u8 cdb[16];
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = 0x88; /* READ(16) */
        put_be64(cdb + 2, lba);
        put_be32(cdb + 10, count);
        return vscsi_exec(d->ctrl, d->target, d->lun, cdb, 16, buf, bytes, false);
    }
}

static int vscsi_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    virtio_scsi_disk_t *d = (virtio_scsi_disk_t *)dev->driver_data;
    if (!d || !buf || count == 0 || lba + count > d->sector_count) return -1;
    u32 bytes = count * d->sector_size;
    if (lba <= 0xFFFFFFFFULL && count <= 0xFFFFu) {
        u8 cdb[10];
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = 0x2A; /* WRITE(10) */
        put_be32(cdb + 2, (u32)lba);
        cdb[7] = (u8)((count >> 8) & 0xFFu);
        cdb[8] = (u8)(count & 0xFFu);
        return vscsi_exec(d->ctrl, d->target, d->lun, cdb, 10, (void *)buf, bytes, true);
    } else {
        u8 cdb[16];
        memset(cdb, 0, sizeof(cdb));
        cdb[0] = 0x8A; /* WRITE(16) */
        put_be64(cdb + 2, lba);
        put_be32(cdb + 10, count);
        return vscsi_exec(d->ctrl, d->target, d->lun, cdb, 16, (void *)buf, bytes, true);
    }
}

static int vscsi_flush(block_device_t *dev) {
    virtio_scsi_disk_t *d = (virtio_scsi_disk_t *)dev->driver_data;
    if (!d) return -1;
    u8 cdb[10];
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x35; /* SYNCHRONIZE CACHE(10) */
    return vscsi_exec(d->ctrl, d->target, d->lun, cdb, 10, NULL, 0, false);
}

static void vscsi_scan_targets(virtio_scsi_ctrl_t *c, u16 max_target) {
    if (max_target >= VSCSI_MAX_TARGETS) max_target = VSCSI_MAX_TARGETS - 1;
    for (u16 tgt = 0; tgt <= max_target && g_vscsi_disk_count < VSCSI_MAX_DISKS; tgt++) {
        u8 inq[36];
        u8 cdb_inq[6] = { 0x12, 0, 0, 0, sizeof(inq), 0 };
        if (vscsi_exec(c, (u8)tgt, 0, cdb_inq, 6, inq, sizeof(inq), false) != 0) {
            continue;
        }
        u8 periph_type = (u8)(inq[0] & 0x1Fu);
        if (periph_type != 0x00) continue; /* Only direct-access SBC disks */

        /* Kick TEST UNIT READY once in case unit attention is pending */
        u8 cdb_tur[6] = { 0, 0, 0, 0, 0, 0 };
        (void)vscsi_exec(c, (u8)tgt, 0, cdb_tur, 6, NULL, 0, false);

        u8 cap10[8];
        u8 cdb_cap10[10];
        memset(cdb_cap10, 0, sizeof(cdb_cap10));
        cdb_cap10[0] = 0x25; /* READ CAPACITY(10) */
        if (vscsi_exec(c, (u8)tgt, 0, cdb_cap10, 10, cap10, sizeof(cap10), false) != 0) {
            continue;
        }

        u32 last_lba32 = be32(cap10 + 0);
        u32 blk_sz = be32(cap10 + 4);
        u64 sec_cnt = (u64)last_lba32 + 1ULL;

        if (last_lba32 == 0xFFFFFFFFu) {
            u8 cap16[32];
            u8 cdb_cap16[16];
            memset(cdb_cap16, 0, sizeof(cdb_cap16));
            cdb_cap16[0] = 0x9E;
            cdb_cap16[1] = 0x10; /* READ CAPACITY(16) */
            put_be32(cdb_cap16 + 10, sizeof(cap16));
            if (vscsi_exec(c, (u8)tgt, 0, cdb_cap16, 16, cap16, sizeof(cap16), false) == 0) {
                sec_cnt = be64(cap16 + 0) + 1ULL;
                blk_sz  = be32(cap16 + 8);
            }
        }
        if (blk_sz == 0) blk_sz = 512;
        if (sec_cnt == 0) continue;

        virtio_scsi_disk_t *d = &g_vscsi_disks[g_vscsi_disk_count];
        memset(d, 0, sizeof(*d));
        d->ctrl = c;
        d->target = (u8)tgt;
        d->lun = 0;
        d->sector_size = blk_sz;
        d->sector_count = sec_cnt;
        ksnprintf(d->name, sizeof(d->name), "sd%u", g_vscsi_disk_count);

        block_device_t bdev;
        memset(&bdev, 0, sizeof(bdev));
        strncpy(bdev.name, d->name, sizeof(bdev.name) - 1);
        bdev.kind = BLOCK_DEVICE_SCSI;
        bdev.sector_count = sec_cnt;
        bdev.sector_size = blk_sz;
        bdev.read_only = false;
        bdev.driver_data = d;
        bdev.read = vscsi_read;
        bdev.write = vscsi_write;
        bdev.flush = vscsi_flush;

        if (block_register(bdev) >= 0) {
            kprintf("[VSCSI] %s target=%u lun=0 sectors=%lu sector_size=%u msix=%s vec=%u\n",
                    d->name, tgt, sec_cnt, blk_sz,
                    c->mod.msix_enabled ? "on" : "off",
                    c->mod.msix_enabled ? c->mod.msix_idt_vecs[0] : 0u);
            g_vscsi_disk_count++;
        }
    }
}

static bool vscsi_probe(pci_device_t *pci) {
    if (g_vscsi_ctrl_count >= VSCSI_MAX_CTRL) return false;
    virtio_scsi_ctrl_t *c = &g_vscsi_ctrl[g_vscsi_ctrl_count];
    memset(c, 0, sizeof(*c));
    spin_init_ranked(&c->lock, LOCK_RANK_VSCSI, "virtio_scsi");
    c->pci = pci;

    if (!virtio_modern_probe(pci, &c->mod)) return false;

    u64 feat = 0;
    if (!virtio_modern_init_features(&c->mod, 0, &feat)) return false;
    (void)virtio_modern_setup_msix(&c->mod, 3, NULL);

    if (!virtio_modern_setup_queue(&c->mod, VSCSI_Q_CONTROL, &c->ctrlq, 0, &c->ctrl_notify) ||
        !virtio_modern_setup_queue(&c->mod, VSCSI_Q_EVENT, &c->eventq, 1, &c->event_notify) ||
        !virtio_modern_setup_queue(&c->mod, VSCSI_Q_REQUEST, &c->reqq, 2, &c->req_notify)) {
        virtio_modern_set_status(&c->mod, VIRTIO_STATUS_FAILED);
        return false;
    }

    c->req_phys    = pmm_alloc_page();
    c->resp_phys   = pmm_alloc_page();
    c->bounce_phys = pmm_alloc_pages(VSCSI_BOUNCE_PAGES);
    if (!c->req_phys || !c->resp_phys || !c->bounce_phys) {
        virtio_modern_set_status(&c->mod, VIRTIO_STATUS_FAILED);
        return false;
    }
    c->req_buf  = (virtio_scsi_req_t *)vmm_phys_to_virt(c->req_phys);
    c->resp_buf = (virtio_scsi_resp_t *)vmm_phys_to_virt(c->resp_phys);
    c->bounce   = (u8 *)vmm_phys_to_virt(c->bounce_phys);

    virtio_modern_driver_ok(&c->mod);

    u16 max_target = virtio_modern_dev_read16(&c->mod, VSCSI_CFG_MAX_TARGET);
    if (max_target == 0 || max_target >= VSCSI_MAX_TARGETS) max_target = VSCSI_MAX_TARGETS - 1;
    vscsi_scan_targets(c, max_target);

    g_vscsi_ctrl_count++;
    return true;
}

void virtio_scsi_init_all(void) {
    g_vscsi_ctrl_count = 0;
    g_vscsi_disk_count = 0;
    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *dev = pci_device_at(i);
        if (!dev || dev->vendor_id != VIRTIO_PCI_VENDOR) continue;
        if (dev->device_id != VIRTIO_MODERN_ID_SCSI &&
            dev->device_id != VIRTIO_LEGACY_ID_SCSI) {
            continue;
        }
        (void)vscsi_probe(dev);
    }
}
