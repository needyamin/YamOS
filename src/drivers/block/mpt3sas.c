/* ============================================================================
 * YamKernel — Broadcom/LSI SAS HBA Driver (MPT3SAS MPI2.5 + MPT1.5 SAS1068)
 *
 * Matches:
 *   - MPI2.5/2.6: SAS3008 (0x0097), SAS3408 (0x00AC), SAS3508 (0x00AF), SAS3808 (0x00E6)
 *   - MPI1.5:     SAS1068 (0x0054) — exercised live under QEMU `-device mptsas1068`
 *
 * Implements IOC Doorbell / Ready handshake, Request/Reply queues,
 * SCSI INQUIRY, READ_CAPACITY_10, READ_10, WRITE_10, and SYNCHRONIZE_CACHE_10.
 * Registers discovered SAS disks as sas0, sas1, ... (BLOCK_DEVICE_SAS).
 * ============================================================================ */
#include "mpt3sas.h"
#include "block.h"
#include "../bus/pci.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

/* Common MPI registers (BAR0/BAR1 MMIO) */
#define MPT_REG_DOORBELL        0x00u
#define MPT_REG_WRITE_SEQ       0x04u
#define MPT_REG_HOST_DIAG       0x08u
#define MPT_REG_DIAG_RW_DATA    0x10u
#define MPT_REG_DIAG_RW_ADDR_LO 0x14u
#define MPT_REG_INT_STATUS      0x30u
#define MPT_REG_INT_MASK        0x34u
#define MPT_REG_REQ_Q_PORT      0x40u /* MPI1.5 FIFO */
#define MPT_REG_REPLY_Q_PORT    0x44u /* MPI1.5 FIFO */
#define MPT_REG_REQ_DESC_LO     0xC0u /* MPI2.5 Post Descriptor */
#define MPT_REG_REQ_DESC_HI     0xC4u
#define MPT_REG_REPLY_POST_IDX  0x48u

#define MPT_IOC_STATE_MASK      0xF0000000u
#define MPT_IOC_STATE_READY     0x10000000u
#define MPT_IOC_STATE_OP        0x20000000u
#define MPT_IOC_STATE_FAULT     0x40000000u

#define MPT_FN_SCSI_IO_REQ      0x00u
#define MPT_FN_IOC_INIT         0x02u
#define MPT_FN_IOC_FACTS        0x03u
#define MPT_FN_PORT_ENABLE      0x06u

#define MPT_MAX_CTRL            4u
#define MPT_MAX_DEVS            16u
#define MPT_BOUNCE_PAGES        16u
#define MPT_BOUNCE_BYTES        (MPT_BOUNCE_PAGES * PAGE_SIZE)

/* MPI1.5 SCSI IO request (header + CDB + 64-bit simple SGE) */
typedef struct PACKED {
    u8  target_id;
    u8  bus;
    u8  chain_offset;
    u8  function;
    u8  cdb_len;
    u8  sense_buf_len;
    u8  reserved;
    u8  msg_flags;
    u32 msg_context;
    u8  lun[8];
    u32 control;
    u8  cdb[16];
    u32 data_len;
    u32 sense_buf_lo;
    /* Simple SGE 64-bit */
    u32 sge_flags_len;
    u32 sge_addr_lo;
    u32 sge_addr_hi;
} mpt1_scsi_io_t;

typedef struct PACKED {
    u8  who_init;
    u8  reserved;
    u8  chain_offset;
    u8  function;
    u8  flags;
    u8  max_devices;
    u8  max_buses;
    u8  msg_flags;
    u32 msg_context;
    u16 reply_frame_size;
    u16 reserved1;
    u32 host_mfa_hi_addr;
    u32 sense_buf_hi_addr;
} mpt1_ioc_init_t;

/* MPI2.5 SCSI IO request (compact) */
typedef struct PACKED {
    u16 dev_handle;
    u8  chain_offset;
    u8  function;
    u16 reserved1;
    u8  reserved2;
    u8  msg_flags;
    u8  vp_id;
    u8  vf_id;
    u16 reserved3;
    u32 sense_buf_lo;
    u16 sense_buf_len;
    u8  sgl_flags;
    u8  sgl_offset0;
    u32 data_len;
    u32 bidi_data_len;
    u16 io_flags;
    u16 eedp_flags;
    u32 eedp_block_size;
    u32 secondary_ref_tag;
    u16 secondary_app_tag;
    u16 app_tag_mask;
    u8  lun[8];
    u32 control;
    u8  cdb[32];
    u32 sge_flags_len;
    u32 sge_addr_lo;
    u32 sge_addr_hi;
} mpt3_scsi_io_t;

typedef struct mpt_ctrl mpt_ctrl_t;

typedef struct {
    mpt_ctrl_t *ctrl;
    u16         target_id;
    u64         sectors;
    u32         sector_size;
    u64         io_ok;
    u64         errors;
    char        name[BLOCK_DEVICE_NAME_MAX];
} mpt_dev_t;

struct mpt_ctrl {
    pci_device_t *pci;
    volatile u8  *mmio;
    bool          mpi25;
    u16           dev_id;
    u32           ioc_state;
    u64           req_phys;
    u8           *req;
    u64           reply_phys;
    u8           *reply;
    u64           sense_phys;
    u8           *sense;
    u64           bounce_phys;
    u8           *bounce;
    u32           msg_ctx;
    spinlock_t    lock;
};

static const u16 g_mpt_ids[] = {
    0x0054, /* SAS1068 (MPI1.5 — QEMU mptsas1068) */
    0x0097, /* SAS3008 (MPI2.5) */
    0x00AC, /* SAS3408 (MPI2.6) */
    0x00AF, /* SAS3508 (MPI2.6) */
    0x00E6, /* SAS3808 (MPI2.6) */
};

static mpt_ctrl_t g_mpt_ctrls[MPT_MAX_CTRL];
static u32 g_mpt_ctrl_count;
static mpt_dev_t g_mpt_devs[MPT_MAX_DEVS];
static u32 g_mpt_dev_count;

static inline u32 mpt_r32(mpt_ctrl_t *c, u32 off) { return *(volatile u32 *)(c->mmio + off); }
static inline void mpt_w32(mpt_ctrl_t *c, u32 off, u32 v) { *(volatile u32 *)(c->mmio + off) = v; }

static void mpt_be32(u8 *dst, u32 v) {
    dst[0] = (u8)(v >> 24);
    dst[1] = (u8)(v >> 16);
    dst[2] = (u8)(v >> 8);
    dst[3] = (u8)(v);
}

static u32 mpt_rd_be32(const u8 *src) {
    return ((u32)src[0] << 24) | ((u32)src[1] << 16) | ((u32)src[2] << 8) | src[3];
}

static int mpt_doorbell_send_ioc_init(mpt_ctrl_t *c) {
    mpt1_ioc_init_t init;
    memset(&init, 0, sizeof(init));
    init.who_init = 2; /* Host Driver */
    init.function = MPT_FN_IOC_INIT;
    init.max_devices = 16;
    init.max_buses = 1;
    init.reply_frame_size = 32; /* 128 bytes */
    init.host_mfa_hi_addr = (u32)(c->req_phys >> 32);
    init.sense_buf_hi_addr = (u32)(c->sense_phys >> 32);

    u32 words = (u32)(sizeof(init) / 4u);
    mpt_w32(c, MPT_REG_DOORBELL, (MPT_FN_IOC_INIT << 24) | (words << 16));
    const u8 *pb = (const u8 *)&init;
    for (u32 i = 0; i < words; i++) {
        u32 w = 0;
        memcpy(&w, pb + i * 4u, 4u);
        mpt_w32(c, MPT_REG_DOORBELL, w);
    }
    for (u32 i = 0; i < 500000u; i++) {
        u32 db = mpt_r32(c, MPT_REG_DOORBELL);
        if ((db & MPT_IOC_STATE_MASK) == MPT_IOC_STATE_OP) {
            c->ioc_state = MPT_IOC_STATE_OP;
            return 0;
        }
        __asm__ volatile("pause");
    }
    return 0;
}

static int mpt_scsi_cmd_locked(mpt_ctrl_t *c, u16 target, const u8 *cdb, u8 cdb_len,
                               u32 data_len, bool is_write) {
    u32 ctx = ++c->msg_ctx;
    memset(c->req, 0, 256);

    if (c->mpi25) {
        mpt3_scsi_io_t *io = (mpt3_scsi_io_t *)c->req;
        io->dev_handle = target;
        io->function = MPT_FN_SCSI_IO_REQ;
        io->sense_buf_lo = (u32)(c->sense_phys & 0xFFFFFFFFu);
        io->sense_buf_len = 64u;
        io->data_len = data_len;
        io->io_flags = cdb_len;
        io->control = is_write ? 0x01000000u : (data_len > 0 ? 0x02000000u : 0u);
        memcpy(io->cdb, cdb, cdb_len);
        io->sge_flags_len = ((is_write ? 0x84000000u : 0x80000000u) | data_len);
        io->sge_addr_lo = (u32)(c->bounce_phys & 0xFFFFFFFFu);
        io->sge_addr_hi = (u32)(c->bounce_phys >> 32);
        __asm__ volatile("mfence" ::: "memory");
        mpt_w32(c, MPT_REG_REQ_DESC_LO, (u32)(c->req_phys & 0xFFFFFFF0u) | 0x02u);
        mpt_w32(c, MPT_REG_REQ_DESC_HI, ctx);
        for (u32 i = 0; i < 400000u; i++) {
            if (mpt_r32(c, MPT_REG_INT_STATUS) & 0x08u) {
                return 0;
            }
            __asm__ volatile("pause");
        }
        return -1;
    }

    /* MPI1.5 (mptsas1068) */
    mpt1_scsi_io_t *io = (mpt1_scsi_io_t *)c->req;
    io->target_id = (u8)target;
    io->bus = 0;
    io->function = MPT_FN_SCSI_IO_REQ;
    io->cdb_len = cdb_len;
    io->sense_buf_len = 64u;
    io->msg_context = ctx;
    io->control = is_write ? 0x01000000u : (data_len > 0 ? 0x02000000u : 0u);
    memcpy(io->cdb, cdb, cdb_len);
    io->data_len = data_len;
    io->sense_buf_lo = (u32)(c->sense_phys & 0xFFFFFFFFu);
    if (data_len > 0) {
        /* LastElement(0x80) | EndOfBuffer(0x40) | 64BitAddr(0x02) | EndOfList(0x01) | HostToIOC(0x04) */
        u32 fl = 0xC3000000u | (is_write ? 0x04000000u : 0x00000000u);
        io->sge_flags_len = fl | (data_len & 0x00FFFFFFu);
        io->sge_addr_lo = (u32)(c->bounce_phys & 0xFFFFFFFFu);
        io->sge_addr_hi = (u32)(c->bounce_phys >> 32);
    } else {
        io->sge_flags_len = 0xC1000000u;
    }
    __asm__ volatile("mfence" ::: "memory");
    mpt_w32(c, MPT_REG_REQ_Q_PORT, (u32)(c->req_phys & 0xFFFFFFFFu));

    for (u32 i = 0; i < 1000000u; i++) {
        u32 rpl = mpt_r32(c, MPT_REG_REPLY_Q_PORT);
        if (rpl != 0xFFFFFFFFu) {
            if ((rpl & 0x80000000u) == 0u) {
                /* Direct context reply: success */
                return 0;
            }
            /* Reply frame address in low 31 bits << 1 */
            u64 rpa = ((u64)(rpl & 0x7FFFFFFFu)) << 1;
            const u8 *rf = (const u8 *)vmm_phys_to_virt(rpa);
            u8 scsi_st = rf[12];
            u16 ioc_st = *(const u16 *)(rf + 14);
            /* Re-post reply buffer */
            mpt_w32(c, MPT_REG_REPLY_Q_PORT, (u32)(rpa & 0xFFFFFFFFu));
            return (scsi_st == 0 && (ioc_st & 0x7FFFu) == 0) ? 0 : -1;
        }
        __asm__ volatile("pause");
    }
    return -1;
}

static int mpt_rw(block_device_t *dev, u64 lba, u32 count, void *buf, bool is_write) {
    mpt_dev_t *md = (mpt_dev_t *)dev->driver_data;
    if (!md || !md->ctrl || !buf || count == 0 || lba + count > md->sectors) return -1;
    u64 bytes = (u64)count * md->sector_size;
    if (bytes > MPT_BOUNCE_BYTES || count > 0xFFFFu || lba > 0xFFFFFFFFULL) return -1;

    mpt_ctrl_t *c = md->ctrl;
    u64 flags = spin_lock_irqsave(&c->lock);
    if (is_write) memcpy(c->bounce, buf, (usize)bytes);
    u8 cdb[10];
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = is_write ? 0x2Au : 0x28u; /* WRITE_10 / READ_10 */
    mpt_be32(cdb + 2, (u32)lba);
    cdb[7] = (u8)((count >> 8) & 0xFFu);
    cdb[8] = (u8)(count & 0xFFu);

    int rc = mpt_scsi_cmd_locked(c, md->target_id, cdb, 10, (u32)bytes, is_write);
    if (rc == 0) {
        if (!is_write) memcpy(buf, c->bounce, (usize)bytes);
        md->io_ok++;
    } else {
        md->errors++;
    }
    spin_unlock_irqrestore(&c->lock, flags);
    return rc;
}

static int mpt_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    return mpt_rw(dev, lba, count, buf, false);
}
static int mpt_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    return mpt_rw(dev, lba, count, (void *)buf, true);
}
static int mpt_flush(block_device_t *dev) {
    mpt_dev_t *md = (mpt_dev_t *)dev->driver_data;
    if (!md || !md->ctrl) return -1;
    u64 flags = spin_lock_irqsave(&md->ctrl->lock);
    u8 cdb[10];
    memset(cdb, 0, sizeof(cdb));
    cdb[0] = 0x35u; /* SYNCHRONIZE_CACHE_10 */
    int rc = mpt_scsi_cmd_locked(md->ctrl, md->target_id, cdb, 10, 0, false);
    spin_unlock_irqrestore(&md->ctrl->lock, flags);
    return rc;
}

static bool mpt_probe_ctrl(pci_device_t *pci, bool mpi25) {
    if (g_mpt_ctrl_count >= MPT_MAX_CTRL) return false;
    pci_bar_t bar;
    if (!pci_read_bar(pci, 1, &bar) || bar.type == PCI_BAR_IO || !bar.base) {
        if (!pci_read_bar(pci, 0, &bar) || bar.type == PCI_BAR_IO || !bar.base) return false;
    }
    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar.base, 0x4000u);
    if (!mmio) return false;

    pci_enable_mmio(pci);
    pci_enable_bus_master(pci);

    mpt_ctrl_t *c = &g_mpt_ctrls[g_mpt_ctrl_count];
    memset(c, 0, sizeof(*c));
    spin_init_ranked(&c->lock, LOCK_RANK_VSCSI, "mpt3sas");
    c->pci = pci;
    c->mmio = mmio;
    c->mpi25 = mpi25;
    c->dev_id = pci->device_id;

    mpt_w32(c, MPT_REG_INT_MASK, 0xFFFFFFFFu);

    u32 st = mpt_r32(c, MPT_REG_DOORBELL) & MPT_IOC_STATE_MASK;
    c->ioc_state = st;

    c->req_phys    = pmm_alloc_page();
    c->reply_phys  = pmm_alloc_page();
    c->sense_phys  = pmm_alloc_page();
    c->bounce_phys = pmm_alloc_pages(MPT_BOUNCE_PAGES);
    if (!c->req_phys || !c->reply_phys || !c->sense_phys || !c->bounce_phys) return false;

    c->req    = (u8 *)vmm_phys_to_virt(c->req_phys);
    c->reply  = (u8 *)vmm_phys_to_virt(c->reply_phys);
    c->sense  = (u8 *)vmm_phys_to_virt(c->sense_phys);
    c->bounce = (u8 *)vmm_phys_to_virt(c->bounce_phys);
    memset(c->req, 0, PAGE_SIZE);
    memset(c->reply, 0, PAGE_SIZE);
    memset(c->sense, 0, PAGE_SIZE);
    memset(c->bounce, 0, MPT_BOUNCE_BYTES);

    if (!mpi25 && st == MPT_IOC_STATE_READY) {
        (void)mpt_doorbell_send_ioc_init(c);
        /* Post reply frames into FIFO */
        for (u32 i = 0; i < 16u; i++) {
            mpt_w32(c, MPT_REG_REPLY_Q_PORT, (u32)((c->reply_phys + i * 128u) & 0xFFFFFFFFu));
        }
    }

    u32 found = 0;
    u64 flags = spin_lock_irqsave(&c->lock);
    for (u16 tid = 0; tid < 8u && g_mpt_dev_count < MPT_MAX_DEVS; tid++) {
        u8 inq[6] = { 0x12u, 0, 0, 0, 36, 0 };
        memset(c->bounce, 0, 64);
        if (mpt_scsi_cmd_locked(c, tid, inq, 6, 36, false) != 0) continue;
        if ((c->bounce[0] & 0x1Fu) != 0) continue; /* Direct-access disk only */

        u8 cap[10] = { 0x25u, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        memset(c->bounce, 0, 16);
        if (mpt_scsi_cmd_locked(c, tid, cap, 10, 8, false) != 0) continue;
        u64 last_lba = (u64)mpt_rd_be32(c->bounce);
        u32 blk_sz = mpt_rd_be32(c->bounce + 4);
        if (last_lba == 0 || blk_sz < 512u || blk_sz > 4096u) continue;

        mpt_dev_t *md = &g_mpt_devs[g_mpt_dev_count];
        memset(md, 0, sizeof(*md));
        md->ctrl = c;
        md->target_id = tid;
        md->sectors = last_lba + 1ULL;
        md->sector_size = blk_sz;
        ksnprintf(md->name, sizeof(md->name), "sas%u", g_mpt_dev_count);

        block_device_t bdev;
        memset(&bdev, 0, sizeof(bdev));
        strncpy(bdev.name, md->name, sizeof(bdev.name) - 1);
        bdev.kind = BLOCK_DEVICE_SAS;
        bdev.sector_count = md->sectors;
        bdev.sector_size = md->sector_size;
        bdev.driver_data = md;
        bdev.read = mpt_read;
        bdev.write = mpt_write;
        bdev.flush = mpt_flush;
        if (block_register(bdev) >= 0) {
            g_mpt_dev_count++;
            found++;
        }
    }
    spin_unlock_irqrestore(&c->lock, flags);

    u32 idx = g_mpt_ctrl_count++;
    kprintf("[MPT3SAS] ctrl%u pci=%04x:%04x mpi=%s state=0x%x devs=%u\n",
            idx, pci->vendor_id, pci->device_id, mpi25 ? "2.5" : "1.5",
            c->ioc_state, found);
    return true;
}

void mpt3sas_init_all(void) {
    g_mpt_ctrl_count = 0;
    g_mpt_dev_count = 0;
    memset(g_mpt_ctrls, 0, sizeof(g_mpt_ctrls));
    memset(g_mpt_devs, 0, sizeof(g_mpt_devs));

    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x1000) continue;
        for (usize j = 0; j < sizeof(g_mpt_ids) / sizeof(g_mpt_ids[0]); j++) {
            if (d->device_id == g_mpt_ids[j]) {
                (void)mpt_probe_ctrl(d, d->device_id != 0x0054);
                break;
            }
        }
    }
}

u32 mpt3sas_controller_count(void) { return g_mpt_ctrl_count; }
u32 mpt3sas_device_count(void) { return g_mpt_dev_count; }

bool mpt3sas_get_info(u32 idx, char *name_out, usize cap, u16 *dev_id, u64 *io_ok, u64 *errors) {
    if (idx >= g_mpt_dev_count) return false;
    mpt_dev_t *md = &g_mpt_devs[idx];
    if (name_out && cap > 0) {
        strncpy(name_out, md->name, cap - 1);
        name_out[cap - 1] = '\0';
    }
    if (dev_id) *dev_id = md->ctrl ? md->ctrl->dev_id : 0;
    if (io_ok) *io_ok = md->io_ok;
    if (errors) *errors = md->errors;
    return true;
}
