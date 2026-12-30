/* ============================================================================
 * YamKernel — Broadcom/LSI MegaRAID SAS HBA Driver
 *
 * Implements MFI register interface (SAS1078/megasas, SAS2108/megasas-gen2,
 * SAS2208, SAS3108, SAS3508) for PERC / SmartArray / MegaRAID controllers:
 *   - Firmware ready handshake via OUTBOUND_SCRATCH_PAD (MFI_STATE_READY)
 *   - MFI_CMD_INIT queue initialization (reply queue + producer/consumer)
 *   - MFI_CMD_DCMD: MR_DCMD_LD_GET_LIST + MR_DCMD_LD_GET_INFO + FLUSH
 *   - MFI_CMD_LD_READ / MFI_CMD_LD_WRITE with 64-bit SGL (sgl64)
 *   - Registers logical drives as raid0, raid1, ... (BLOCK_DEVICE_RAID)
 * ============================================================================ */
#include "megaraid_sas.h"
#include "block.h"
#include "../bus/pci.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

/* MFI registers (Gen1/Gen2) */
#define MFI_REG_IB_QPORT       0x40u
#define MFI_REG_OB_STATUS      0x30u
#define MFI_REG_OB_MASK        0x34u
#define MFI_REG_OB_DBELL       0xA0u
#define MFI_REG_OB_SCRATCH0    0xB0u /* Gen1 (1078) / Gen2 (2108) */
#define MFI_REG_OB_SCRATCH_G2  0xB0u
#define MFI_REG_IB_DBELL       0x00u

#define MFI_STATE_MASK         0xF0000000u
#define MFI_STATE_READY        0xB0000000u
#define MFI_STATE_OPERATIONAL  0xC0000000u
#define MFI_STATE_FAULT        0xF0000000u

/* MFI opcodes */
#define MFI_CMD_INIT           0x00u
#define MFI_CMD_LD_READ        0x01u
#define MFI_CMD_LD_WRITE       0x02u
#define MFI_CMD_DCMD           0x05u

/* MFI frame flags */
#define MFI_FRAME_SGL64        0x0002u
#define MFI_FRAME_DIR_WRITE    0x0008u
#define MFI_FRAME_DIR_READ     0x0010u
#define MFI_FRAME_DONT_POST    0x0001u

/* DCMD opcodes */
#define MR_DCMD_LD_GET_LIST    0x03010000u
#define MR_DCMD_LD_GET_INFO    0x03020000u
#define MR_DCMD_CTRL_FLUSH     0x01050100u

#define MFI_STAT_OK            0x00u
#define MFI_STAT_INVALID_CMD   0xFFu

#define MR_MAX_CTRL            4u
#define MR_MAX_LD              16u
#define MR_BOUNCE_PAGES        16u
#define MR_BOUNCE_BYTES        (MR_BOUNCE_PAGES * PAGE_SIZE)

typedef struct PACKED {
    u64 phys_addr;
    u32 length;
} mfi_sge64_t;

typedef struct PACKED {
    u8  cmd;
    u8  sense_len;
    u8  cmd_status;
    u8  scsi_status;
    u8  target_id;
    u8  lun;
    u8  cdb_len;
    u8  sge_count;
    u32 context;
    u32 pad_0;
    u16 flags;
    u16 timeout;
    u32 data_xfer_len;
    u32 opcode;
    u8  mbox[12];
    mfi_sge64_t sgl[2];
} mfi_dcmd_frame_t;

typedef struct PACKED {
    u8  cmd;
    u8  sense_len;
    u8  cmd_status;
    u8  scsi_status;
    u8  target_id;
    u8  lun;
    u8  cdb_len;
    u8  sge_count;
    u32 context;
    u32 pad_0;
    u16 flags;
    u16 timeout;
    u32 data_xfer_len;
    u32 lba_count;
    u32 start_lba_lo;
    u32 start_lba_hi;
    mfi_sge64_t sgl[2];
} mfi_io_frame_t;

typedef struct PACKED {
    u32 flags;
    u32 reply_q_entries;
    u32 reply_q_start_pa_lo;
    u32 reply_q_start_pa_hi;
    u32 producer_idx_pa_lo;
    u32 producer_idx_pa_hi;
    u32 consumer_idx_pa_lo;
    u32 consumer_idx_pa_hi;
    u32 reserved[8];
} mfi_init_qinfo_t;

typedef struct mr_ctrl mr_ctrl_t;

typedef struct {
    mr_ctrl_t *ctrl;
    u8         target_id;
    u64        sectors;
    u32        sector_size;
    u64        io_ok;
    u64        errors;
    char       name[BLOCK_DEVICE_NAME_MAX];
} mr_ld_t;

struct mr_ctrl {
    pci_device_t *pci;
    volatile u8  *mmio;
    bool          gen2;
    u32           fw_state;
    u64           frame_phys;
    u8           *frame;
    u64           qinfo_phys;
    mfi_init_qinfo_t *qinfo;
    u64           reply_phys;
    u32          *reply_q;
    u64           prod_phys;
    u32          *prod;
    u64           cons_phys;
    u32          *cons;
    u64           bounce_phys;
    u8           *bounce;
    u64           io_ok;
    u64           errors;
    spinlock_t    lock;
};

static const u16 g_mr_ids[] = {
    0x0060, /* SAS1078 (megasas) */
    0x0079, /* SAS2108 (megasas-gen2) */
    0x005B, /* SAS2208 */
    0x005D, /* SAS3108 */
    0x0014, /* SAS3508 */
    0x0016, /* SAS3408 MR */
};

static mr_ctrl_t g_mr_ctrls[MR_MAX_CTRL];
static u32 g_mr_ctrl_count;
static mr_ld_t g_mr_lds[MR_MAX_LD];
static u32 g_mr_ld_count;

static inline u32 mr_r32(mr_ctrl_t *c, u32 off) { return *(volatile u32 *)(c->mmio + off); }
static inline void mr_w32(mr_ctrl_t *c, u32 off, u32 v) { *(volatile u32 *)(c->mmio + off) = v; }

static int mr_submit_frame_locked(mr_ctrl_t *c, u32 frame_byte_len) {
    u32 frame_count_code = (frame_byte_len + 63u) / 64u;
    if (frame_count_code > 0) frame_count_code--;
    if (frame_count_code > 7u) frame_count_code = 7u;

    /* Set cmd_status to sentinel 0xFF before posting */
    c->frame[2] = MFI_STAT_INVALID_CMD;
    __asm__ volatile("mfence" ::: "memory");

    /* Inbound Queue Port: frame phys | (frame_count_code << 1) | 1 (polled) */
    u32 qport = (u32)(c->frame_phys & 0xFFFFFFF0u) | (frame_count_code << 1);
    mr_w32(c, MFI_REG_IB_QPORT, qport);

    for (u32 i = 0; i < 4000000u; i++) {
        u8 st = __atomic_load_n(&c->frame[2], __ATOMIC_ACQUIRE);
        if (st != MFI_STAT_INVALID_CMD) {
            return (st == MFI_STAT_OK) ? 0 : -1;
        }
        __asm__ volatile("pause");
    }
    return -1;
}

static int mr_dcmd_locked(mr_ctrl_t *c, u32 opcode, u8 *mbox, usize mbox_len, u32 data_len, bool is_read) {
    memset(c->frame, 0, 256);
    mfi_dcmd_frame_t *f = (mfi_dcmd_frame_t *)c->frame;
    f->cmd = MFI_CMD_DCMD;
    f->target_id = 0;
    f->lun = 0;
    f->sge_count = (data_len > 0) ? 1u : 0u;
    f->flags = MFI_FRAME_DONT_POST | MFI_FRAME_SGL64 |
               (is_read ? MFI_FRAME_DIR_READ : (data_len > 0 ? MFI_FRAME_DIR_WRITE : 0u));
    f->timeout = 15;
    f->data_xfer_len = data_len;
    f->opcode = opcode;
    if (mbox && mbox_len > 0 && mbox_len <= sizeof(f->mbox)) {
        memcpy(f->mbox, mbox, mbox_len);
    }
    if (data_len > 0) {
        f->sgl[0].phys_addr = c->bounce_phys;
        f->sgl[0].length = data_len;
    }
    return mr_submit_frame_locked(c, (u32)sizeof(*f));
}

static int mr_ld_rw(block_device_t *dev, u64 lba, u32 count, void *buf, bool is_write) {
    mr_ld_t *ld = (mr_ld_t *)dev->driver_data;
    if (!ld || !ld->ctrl || !buf || count == 0) return -1;
    if (lba + count > ld->sectors) return -1;
    u64 bytes = (u64)count * ld->sector_size;
    if (bytes > MR_BOUNCE_BYTES) return -1;

    mr_ctrl_t *c = ld->ctrl;
    u64 flags = spin_lock_irqsave(&c->lock);
    if (is_write) memcpy(c->bounce, buf, (usize)bytes);

    memset(c->frame, 0, 256);
    mfi_io_frame_t *f = (mfi_io_frame_t *)c->frame;
    f->cmd = is_write ? MFI_CMD_LD_WRITE : MFI_CMD_LD_READ;
    f->target_id = ld->target_id;
    f->sge_count = 1;
    f->flags = MFI_FRAME_DONT_POST | MFI_FRAME_SGL64 |
               (is_write ? MFI_FRAME_DIR_WRITE : MFI_FRAME_DIR_READ);
    f->timeout = 15;
    f->data_xfer_len = (u32)bytes;
    f->lba_count = count;
    f->start_lba_lo = (u32)(lba & 0xFFFFFFFFu);
    f->start_lba_hi = (u32)(lba >> 32);
    f->sgl[0].phys_addr = c->bounce_phys;
    f->sgl[0].length = (u32)bytes;

    int rc = mr_submit_frame_locked(c, (u32)sizeof(*f));
    if (rc == 0) {
        if (!is_write) memcpy(buf, c->bounce, (usize)bytes);
        ld->io_ok++;
        c->io_ok++;
    } else {
        ld->errors++;
        c->errors++;
    }
    spin_unlock_irqrestore(&c->lock, flags);
    return rc;
}

static int mr_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    return mr_ld_rw(dev, lba, count, buf, false);
}
static int mr_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    return mr_ld_rw(dev, lba, count, (void *)buf, true);
}
static int mr_flush(block_device_t *dev) {
    mr_ld_t *ld = (mr_ld_t *)dev->driver_data;
    if (!ld || !ld->ctrl) return -1;
    u64 flags = spin_lock_irqsave(&ld->ctrl->lock);
    int rc = mr_dcmd_locked(ld->ctrl, MR_DCMD_CTRL_FLUSH, NULL, 0, 0, false);
    spin_unlock_irqrestore(&ld->ctrl->lock, flags);
    return rc;
}

static bool mr_probe_ctrl(pci_device_t *pci, bool gen2) {
    if (g_mr_ctrl_count >= MR_MAX_CTRL) return false;
    pci_bar_t bar;
    if (!pci_read_bar(pci, 0, &bar) || bar.type == PCI_BAR_IO || !bar.base) {
        if (!pci_read_bar(pci, 1, &bar) || bar.type == PCI_BAR_IO || !bar.base) return false;
    }
    usize map_len = (bar.size >= 0x4000u) ? (usize)bar.size : 0x4000u;
    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar.base, map_len);
    if (!mmio) return false;

    pci_enable_mmio(pci);
    pci_enable_bus_master(pci);

    mr_ctrl_t *c = &g_mr_ctrls[g_mr_ctrl_count];
    memset(c, 0, sizeof(*c));
    spin_init_ranked(&c->lock, LOCK_RANK_VSCSI, "megaraid");
    c->pci = pci;
    c->mmio = mmio;
    c->gen2 = gen2;

    /* Mask outbound interrupts (we use polled MFI completion) */
    mr_w32(c, MFI_REG_OB_MASK, 0xFFFFFFFFu);

    /* Wait for firmware READY or OPERATIONAL state */
    u32 st = 0;
    for (u32 i = 0; i < 2000000u; i++) {
        st = mr_r32(c, MFI_REG_OB_SCRATCH0) & MFI_STATE_MASK;
        if (st == MFI_STATE_READY || st == MFI_STATE_OPERATIONAL) break;
        if (st == MFI_STATE_FAULT) break;
        __asm__ volatile("pause");
    }
    c->fw_state = st;
    if (st != MFI_STATE_READY && st != MFI_STATE_OPERATIONAL) {
        kprintf("[MEGARAID] %04x:%04x fw not ready (state=0x%x)\n",
                pci->vendor_id, pci->device_id, st);
        return false;
    }

    c->frame_phys  = pmm_alloc_page();
    c->qinfo_phys  = pmm_alloc_page();
    c->reply_phys  = pmm_alloc_page();
    c->prod_phys   = pmm_alloc_page();
    c->cons_phys   = pmm_alloc_page();
    c->bounce_phys = pmm_alloc_pages(MR_BOUNCE_PAGES);
    if (!c->frame_phys || !c->qinfo_phys || !c->reply_phys ||
        !c->prod_phys || !c->cons_phys || !c->bounce_phys) {
        return false;
    }
    c->frame   = (u8 *)vmm_phys_to_virt(c->frame_phys);
    c->qinfo   = (mfi_init_qinfo_t *)vmm_phys_to_virt(c->qinfo_phys);
    c->reply_q = (u32 *)vmm_phys_to_virt(c->reply_phys);
    c->prod    = (u32 *)vmm_phys_to_virt(c->prod_phys);
    c->cons    = (u32 *)vmm_phys_to_virt(c->cons_phys);
    c->bounce  = (u8 *)vmm_phys_to_virt(c->bounce_phys);
    memset(c->frame, 0, PAGE_SIZE);
    memset(c->qinfo, 0, PAGE_SIZE);
    memset(c->reply_q, 0, PAGE_SIZE);
    memset(c->prod, 0, PAGE_SIZE);
    memset(c->cons, 0, PAGE_SIZE);
    memset(c->bounce, 0, MR_BOUNCE_BYTES);

    /* MFI_CMD_INIT */
    c->qinfo->reply_q_entries = 64u;
    c->qinfo->reply_q_start_pa_lo = (u32)(c->reply_phys & 0xFFFFFFFFu);
    c->qinfo->reply_q_start_pa_hi = (u32)(c->reply_phys >> 32);
    c->qinfo->producer_idx_pa_lo  = (u32)(c->prod_phys & 0xFFFFFFFFu);
    c->qinfo->producer_idx_pa_hi  = (u32)(c->prod_phys >> 32);
    c->qinfo->consumer_idx_pa_lo  = (u32)(c->cons_phys & 0xFFFFFFFFu);
    c->qinfo->consumer_idx_pa_hi  = (u32)(c->cons_phys >> 32);

    u64 flags = spin_lock_irqsave(&c->lock);
    memset(c->frame, 0, 128);
    c->frame[0] = MFI_CMD_INIT;
    c->frame[16] = MFI_FRAME_DONT_POST; /* flags lo */
    *(u32 *)(c->frame + 24) = (u32)(c->qinfo_phys & 0xFFFFFFFFu);
    *(u32 *)(c->frame + 28) = (u32)(c->qinfo_phys >> 32);
    (void)mr_submit_frame_locked(c, 64u);

    /* Enumerate logical drives via MR_DCMD_LD_GET_LIST */
    memset(c->bounce, 0, 4096);
    u32 ld_found = 0;
    if (mr_dcmd_locked(c, MR_DCMD_LD_GET_LIST, NULL, 0, 512, true) == 0) {
        u32 ld_count = *(u32 *)(c->bounce + 0);
        if (ld_count > 64u) ld_count = 64u;
        u8 targets[64];
        for (u32 i = 0; i < ld_count; i++) {
            /* Each ld_list entry is 8 bytes: target_id(1), reserved(1), seq(2), state(1), pad(3), size(8) in full structs */
            targets[i] = c->bounce[8 + i * 16];
        }
        for (u32 i = 0; i < ld_count && g_mr_ld_count < MR_MAX_LD; i++) {
            u8 tid = targets[i];
            u8 mbox[1] = { tid };
            memset(c->bounce, 0, 1024);
            u64 sectors = 0;
            if (mr_dcmd_locked(c, MR_DCMD_LD_GET_INFO, mbox, 1, 512, true) == 0) {
                /* Offset 48 in megasas_ld_info is size in 512-byte sectors (u64) */
                memcpy(&sectors, c->bounce + 48, 8);
                if (sectors == 0) {
                    memcpy(&sectors, c->bounce + 32, 8);
                }
            }
            if (sectors == 0) continue;

            mr_ld_t *ld = &g_mr_lds[g_mr_ld_count];
            memset(ld, 0, sizeof(*ld));
            ld->ctrl = c;
            ld->target_id = tid;
            ld->sectors = sectors;
            ld->sector_size = 512u;
            ksnprintf(ld->name, sizeof(ld->name), "raid%u", g_mr_ld_count);

            block_device_t bdev;
            memset(&bdev, 0, sizeof(bdev));
            strncpy(bdev.name, ld->name, sizeof(bdev.name) - 1);
            bdev.kind = BLOCK_DEVICE_RAID;
            bdev.sector_count = sectors;
            bdev.sector_size = 512u;
            bdev.driver_data = ld;
            bdev.read = mr_read;
            bdev.write = mr_write;
            bdev.flush = mr_flush;
            if (block_register(bdev) >= 0) {
                g_mr_ld_count++;
                ld_found++;
            }
        }
    }
    spin_unlock_irqrestore(&c->lock, flags);

    u32 idx = g_mr_ctrl_count++;
    kprintf("[MEGARAID] ctrl%u pci=%04x:%04x fw=0x%x lds=%u\n",
            idx, pci->vendor_id, pci->device_id, c->fw_state, ld_found);
    return true;
}

void megaraid_sas_init_all(void) {
    g_mr_ctrl_count = 0;
    g_mr_ld_count = 0;
    memset(g_mr_ctrls, 0, sizeof(g_mr_ctrls));
    memset(g_mr_lds, 0, sizeof(g_mr_lds));

    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x1000) continue;
        for (usize j = 0; j < sizeof(g_mr_ids) / sizeof(g_mr_ids[0]); j++) {
            if (d->device_id == g_mr_ids[j]) {
                (void)mr_probe_ctrl(d, d->device_id != 0x0060);
                break;
            }
        }
    }
}

u32 megaraid_controller_count(void) { return g_mr_ctrl_count; }
u32 megaraid_ld_count(void) { return g_mr_ld_count; }

bool megaraid_get_info(u32 idx, char *name_out, usize cap, u32 *fw_state, u64 *io_ok, u64 *errors) {
    if (idx >= g_mr_ld_count) return false;
    mr_ld_t *ld = &g_mr_lds[idx];
    if (name_out && cap > 0) {
        strncpy(name_out, ld->name, cap - 1);
        name_out[cap - 1] = '\0';
    }
    if (fw_state) *fw_state = ld->ctrl ? ld->ctrl->fw_state : 0;
    if (io_ok) *io_ok = ld->io_ok;
    if (errors) *errors = ld->errors;
    return true;
}
