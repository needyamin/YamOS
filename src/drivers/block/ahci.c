/* ============================================================================
 * YamKernel — PCI AHCI (Serial ATA) Host Controller Driver
 * ============================================================================
 * Phase 8 t4: AHCI 1.3 HBA driver.
 *   - HBA reset + global enable (GHC.AE), implemented-port scan (PI)
 *   - Per-port command engine start/stop, command list + FIS receive + command
 *     table DMA memory, bounce buffer for sector transfers
 *   - ATA IDENTIFY DEVICE (0xEC), READ DMA EXT (0x25), WRITE DMA EXT (0x35),
 *     FLUSH CACHE EXT (0xEA)
 *   - Hotplug attach and surprise removal without panicking: I/O against a
 *     detached port fails cleanly with -1 and the port is marked offline.
 * ============================================================================ */
#include "ahci.h"
#include "block.h"
#include "../bus/pci.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

#define AHCI_MAX_CTRL        4
#define AHCI_MAX_PORTS       32
#define AHCI_BOUNCE_PAGES    16
#define AHCI_BOUNCE_BYTES    (AHCI_BOUNCE_PAGES * PAGE_SIZE)
#define AHCI_MAX_PRDT        1

/* HBA registers */
#define AHCI_REG_CAP         0x00
#define AHCI_REG_GHC         0x04
#define AHCI_REG_IS          0x08
#define AHCI_REG_PI          0x0C
#define AHCI_REG_VS          0x10

#define AHCI_GHC_AE          (1u << 31)
#define AHCI_GHC_IE          (1u << 1)
#define AHCI_GHC_HR          (1u << 0)

/* Port registers (relative to port base 0x100 + port*0x80) */
#define AHCI_P_CLB           0x00
#define AHCI_P_CLBU          0x04
#define AHCI_P_FB            0x08
#define AHCI_P_FBU           0x0C
#define AHCI_P_IS            0x10
#define AHCI_P_IE            0x14
#define AHCI_P_CMD           0x18
#define AHCI_P_TFD           0x20
#define AHCI_P_SIG           0x24
#define AHCI_P_SSTS          0x28
#define AHCI_P_SCTL          0x2C
#define AHCI_P_SERR          0x30
#define AHCI_P_SACT          0x34
#define AHCI_P_CI            0x38

#define AHCI_CMD_ST          (1u << 0)
#define AHCI_CMD_SUD         (1u << 1)
#define AHCI_CMD_POD         (1u << 2)
#define AHCI_CMD_CLO         (1u << 3)
#define AHCI_CMD_FRE         (1u << 4)
#define AHCI_CMD_FR          (1u << 14)
#define AHCI_CMD_CR          (1u << 15)

#define AHCI_IS_TFES         (1u << 30)
#define AHCI_IS_HBDS         (1u << 29)
#define AHCI_IS_IFS          (1u << 28)
#define AHCI_IS_ERR_MASK     (AHCI_IS_TFES | AHCI_IS_HBDS | AHCI_IS_IFS)

#define AHCI_SSTS_DET_MASK   0x0Fu
#define AHCI_SSTS_DET_PRESENT 3u

#define AHCI_SIG_ATA_DISK    0x00000101u

/* ATA commands */
#define ATA_CMD_IDENTIFY         0xECu
#define ATA_CMD_READ_DMA_EXT     0x25u
#define ATA_CMD_WRITE_DMA_EXT    0x35u
#define ATA_CMD_READ_FPDMA       0x60u
#define ATA_CMD_WRITE_FPDMA      0x61u
#define ATA_CMD_SMART            0xB0u
#define ATA_SMART_READ_DATA      0xD0u
#define ATA_SMART_RETURN_STATUS  0xDAu
#define ATA_CMD_FLUSH_EXT        0xEAu
#define AHCI_CAP_SNCQ            (1u << 30)

#define AHCI_SPIN_SHORT      200000u
#define AHCI_SPIN_CMD        40000000u

typedef struct PACKED {
    u16 flags;      /* bits 0-4 CFL, 5 ATAPI, 6 W, 7 P, 8 R, 9 B, 10 C */
    u16 prdtl;
    u32 prdbc;
    u32 ctba_lo;
    u32 ctba_hi;
    u32 reserved[4];
} ahci_cmd_hdr_t;

typedef struct PACKED {
    u8  fis_type;   /* 0x27 = Register H2D */
    u8  pmport_c;   /* bit7 C = 1 */
    u8  command;
    u8  featurel;
    u8  lba0;
    u8  lba1;
    u8  lba2;
    u8  device;
    u8  lba3;
    u8  lba4;
    u8  lba5;
    u8  featureh;
    u8  countl;
    u8  counth;
    u8  icc;
    u8  control;
    u8  reserved[4];
} ahci_fis_h2d_t;

typedef struct PACKED {
    u32 dba;
    u32 dbau;
    u32 reserved;
    u32 dbc;        /* bit31 I, bits 0-21 byte count - 1 */
} ahci_prdt_t;

typedef struct PACKED {
    u8 cfis[64];
    u8 acmd[16];
    u8 reserved[48];
    ahci_prdt_t prdt[AHCI_MAX_PRDT];
} ahci_cmd_tbl_t;

typedef struct ahci_ctrl ahci_ctrl_t;

typedef struct {
    bool used;
    bool present;
    bool registered;
    bool online;
    bool ncq_enabled;
    u8   ncq_depth;
    u8   ncq_next_slot;
    u8   port;
    u16  sig;
    u32  sector_size;
    u64  sectors;
    u32  dev_seq;
    u32  base;
    ahci_ctrl_t *ctrl;
    u64  clb_phys;
    u64  fb_phys;
    u64  ctba_phys;
    u64  bounce_phys;
    u8  *clb;
    u8  *fb;
    ahci_cmd_tbl_t *ctba;
    u8  *bounce;
    u64  io_count;
    u64  errors;
    ahci_smart_t smart;
    spinlock_t lock;
} ahci_port_t;

struct ahci_ctrl {
    pci_device_t *pci;
    volatile u8  *mmio;
    u32           cap;
    u32           pi;
    u32           ncs;
    u32           vs;
    u32           port_count;
    ahci_port_t   ports[AHCI_MAX_PORTS];
};

static ahci_ctrl_t g_ahci_ctrls[AHCI_MAX_CTRL];
static u32 g_ahci_ctrl_count;
static u32 g_ahci_dev_seq;
static u64 g_ahci_io_count;
static u64 g_ahci_error_count;
static u64 g_ahci_hotplug_events;

static inline u32 ahci_r32(volatile u8 *mmio, u32 off) {
    return *(volatile u32 *)(mmio + off);
}

static inline void ahci_w32(volatile u8 *mmio, u32 off, u32 val) {
    *(volatile u32 *)(mmio + off) = val;
}

static inline void ahci_mfence(void) {
    __asm__ volatile ("mfence" ::: "memory");
}

static bool ahci_wait_bits(volatile u8 *mmio, u32 off, u32 mask, u32 want, u32 spins) {
    for (u32 i = 0; i < spins; i++) {
        if ((ahci_r32(mmio, off) & mask) == want) return true;
        __asm__ volatile ("pause");
    }
    return false;
}

static bool ahci_port_detached(ahci_port_t *p) {
    u32 ssts = ahci_r32(p->ctrl->mmio, p->base + AHCI_P_SSTS);
    return (ssts & AHCI_SSTS_DET_MASK) != AHCI_SSTS_DET_PRESENT;
}

static void ahci_port_mark_offline(ahci_port_t *p, const char *why) {
    if (!p->present && !p->online) return;
    p->present = false;
    p->online = false;
    p->errors++;
    kprintf("[AHCI] port %u%s %s\n",
            (unsigned)p->port, p->registered ? " (registered)" : "", why);
}

static bool ahci_port_alloc_dma(ahci_port_t *p) {
    if (p->clb && p->fb && p->ctba && p->bounce) return true;
    if (!p->clb) {
        p->clb_phys = pmm_alloc_page();
        if (!p->clb_phys) return false;
        p->clb = (u8 *)vmm_phys_to_virt(p->clb_phys);
        memset(p->clb, 0, PAGE_SIZE);
    }
    if (!p->fb) {
        p->fb_phys = pmm_alloc_page();
        if (!p->fb_phys) return false;
        p->fb = (u8 *)vmm_phys_to_virt(p->fb_phys);
        memset(p->fb, 0, PAGE_SIZE);
    }
    if (!p->ctba) {
        /* 32 command tables * 256B = 8 KiB (2 contiguous pages) for full NCQ depth */
        p->ctba_phys = pmm_alloc_pages(2);
        if (!p->ctba_phys) return false;
        p->ctba = (ahci_cmd_tbl_t *)vmm_phys_to_virt(p->ctba_phys);
        memset(p->ctba, 0, PAGE_SIZE * 2);
    }
    if (!p->bounce) {
        p->bounce_phys = pmm_alloc_pages(AHCI_BOUNCE_PAGES);
        if (!p->bounce_phys) return false;
        p->bounce = (u8 *)vmm_phys_to_virt(p->bounce_phys);
        memset(p->bounce, 0, AHCI_BOUNCE_BYTES);
    }
    return true;
}

/* Build and submit a single-slot DMA command. Returns 0 on success. */
static int ahci_port_exec(ahci_port_t *p, u8 ata_cmd, u64 lba, u32 sectors,
                          bool is_write, u32 bytes, bool use_prdt) {
    volatile u8 *mmio = p->ctrl->mmio;
    u32 base = p->base;

    if (!ahci_port_alloc_dma(p)) return -1;
    if (ahci_port_detached(p)) {
        ahci_port_mark_offline(p, "surprise removal detected");
        return -1;
    }

    memset(p->clb, 0, PAGE_SIZE);
    memset(p->ctba, 0, PAGE_SIZE);

    ahci_cmd_hdr_t *hdr = (ahci_cmd_hdr_t *)p->clb;
    hdr->flags   = (u16)(5u | (is_write ? (1u << 6) : 0u));
    hdr->prdtl   = use_prdt ? (u16)AHCI_MAX_PRDT : 0u;
    hdr->prdbc   = 0;
    hdr->ctba_lo = (u32)(p->ctba_phys & 0xFFFFFFFFu);
    hdr->ctba_hi = (u32)(p->ctba_phys >> 32);

    ahci_fis_h2d_t *fis = (ahci_fis_h2d_t *)p->ctba->cfis;
    fis->fis_type = 0x27;
    fis->pmport_c = 0x80;
    fis->command  = ata_cmd;
    fis->lba0     = (u8)(lba & 0xFFu);
    fis->lba1     = (u8)((lba >> 8) & 0xFFu);
    fis->lba2     = (u8)((lba >> 16) & 0xFFu);
    fis->device   = 0x40;
    fis->lba3     = (u8)((lba >> 24) & 0xFFu);
    fis->lba4     = (u8)((lba >> 32) & 0xFFu);
    fis->lba5     = (u8)((lba >> 40) & 0xFFu);
    fis->countl   = (u8)(sectors & 0xFFu);
    fis->counth   = (u8)((sectors >> 8) & 0xFFu);

    if (use_prdt) {
        ahci_prdt_t *prd = &p->ctba->prdt[0];
        prd->dba      = (u32)(p->bounce_phys & 0xFFFFFFFFu);
        prd->dbau     = (u32)(p->bounce_phys >> 32);
        prd->reserved = 0;
        prd->dbc      = (bytes - 1u) | (1u << 31);
    }

    /* Clear stale status bits and make DMA descriptors visible before CI. */
    ahci_w32(mmio, base + AHCI_P_IS, 0xFFFFFFFFu);
    ahci_w32(mmio, base + AHCI_P_SERR, 0xFFFFFFFFu);
    ahci_mfence();
    ahci_w32(mmio, base + AHCI_P_CI, 1u);

    bool done = false;
    for (u32 i = 0; i < AHCI_SPIN_CMD; i++) {
        if ((ahci_r32(mmio, base + AHCI_P_CI) & 1u) == 0) { done = true; break; }
        __asm__ volatile ("pause");
    }
    if (!done) {
        p->errors++;
        g_ahci_error_count++;
        kprintf("[AHCI] port %u command 0x%02x timeout\n",
                (unsigned)p->port, (unsigned)ata_cmd);
        return -1;
    }

    u32 is = ahci_r32(mmio, base + AHCI_P_IS);
    u32 tfd = ahci_r32(mmio, base + AHCI_P_TFD);
    if ((is & AHCI_IS_ERR_MASK) || (tfd & 0x01u) || (tfd & (1u << 8))) {
        p->errors++;
        g_ahci_error_count++;
        if (ahci_port_detached(p)) {
            ahci_port_mark_offline(p, "surprise removal during I/O");
        } else {
            kprintf("[AHCI] port %u command 0x%02x error is=0x%x tfd=0x%x\n",
                    (unsigned)p->port, (unsigned)ata_cmd, is, tfd);
        }
        return -1;
    }
    return 0;
}

static int ahci_port_exec_ncq(ahci_port_t *p, u64 lba, u32 sectors,
                              bool is_write, u32 bytes) {
    volatile u8 *mmio = p->ctrl->mmio;
    u32 base = p->base;
    if (!ahci_port_alloc_dma(p)) return -1;
    if (ahci_port_detached(p)) {
        ahci_port_mark_offline(p, "surprise removal detected");
        return -1;
    }
    u8 slot = p->ncq_next_slot;
    p->ncq_next_slot = (u8)((slot + 1u) % (p->ncq_depth ? p->ncq_depth : 1u));
    ahci_cmd_hdr_t *hdr = &((ahci_cmd_hdr_t *)p->clb)[slot];
    ahci_cmd_tbl_t *tbl = &p->ctba[slot];
    u64 tbl_phys = p->ctba_phys + ((u64)slot * sizeof(ahci_cmd_tbl_t));

    memset(hdr, 0, sizeof(*hdr));
    memset(tbl, 0, sizeof(*tbl));
    hdr->flags   = (u16)(5u | (is_write ? (1u << 6) : 0u));
    hdr->prdtl   = (u16)AHCI_MAX_PRDT;
    hdr->prdbc   = 0;
    hdr->ctba_lo = (u32)(tbl_phys & 0xFFFFFFFFu);
    hdr->ctba_hi = (u32)(tbl_phys >> 32);

    ahci_fis_h2d_t *fis = (ahci_fis_h2d_t *)tbl->cfis;
    fis->fis_type = 0x27;
    fis->pmport_c = 0x80;
    fis->command  = is_write ? ATA_CMD_WRITE_FPDMA : ATA_CMD_READ_FPDMA;
    fis->featurel = (u8)(sectors & 0xFFu);
    fis->featureh = (u8)((sectors >> 8) & 0xFFu);
    fis->lba0     = (u8)(lba & 0xFFu);
    fis->lba1     = (u8)((lba >> 8) & 0xFFu);
    fis->lba2     = (u8)((lba >> 16) & 0xFFu);
    fis->device   = 0x40;
    fis->lba3     = (u8)((lba >> 24) & 0xFFu);
    fis->lba4     = (u8)((lba >> 32) & 0xFFu);
    fis->lba5     = (u8)((lba >> 40) & 0xFFu);
    fis->countl   = (u8)(slot << 3);

    ahci_prdt_t *prd = &tbl->prdt[0];
    prd->dba  = (u32)(p->bounce_phys & 0xFFFFFFFFu);
    prd->dbau = (u32)(p->bounce_phys >> 32);
    prd->dbc  = (bytes - 1u) | (1u << 31);

    u32 mask = 1u << slot;
    ahci_w32(mmio, base + AHCI_P_IS, 0xFFFFFFFFu);
    ahci_w32(mmio, base + AHCI_P_SERR, 0xFFFFFFFFu);
    ahci_mfence();
    /* AHCI spec §5.5.4: write SACT before CI for NCQ commands */
    ahci_w32(mmio, base + AHCI_P_SACT, mask);
    ahci_mfence();
    ahci_w32(mmio, base + AHCI_P_CI, mask);

    bool done = false;
    for (u32 i = 0; i < AHCI_SPIN_CMD; i++) {
        if ((ahci_r32(mmio, base + AHCI_P_SACT) & mask) == 0u &&
            (ahci_r32(mmio, base + AHCI_P_CI) & mask) == 0u) {
            done = true;
            break;
        }
        __asm__ volatile("pause");
    }
    if (!done) {
        p->errors++;
        g_ahci_error_count++;
        return -1;
    }
    u32 is = ahci_r32(mmio, base + AHCI_P_IS);
    u32 tfd = ahci_r32(mmio, base + AHCI_P_TFD);
    if ((is & AHCI_IS_ERR_MASK) || (tfd & 0x01u) || (tfd & (1u << 8))) {
        p->errors++;
        g_ahci_error_count++;
        return -1;
    }
    return 0;
}

static bool ahci_port_poll_smart(ahci_port_t *p) {
    if (!p || !p->online || !p->present || !ahci_port_alloc_dma(p)) return false;
    volatile u8 *mmio = p->ctrl->mmio;
    u32 base = p->base;
    memset(p->clb, 0, sizeof(ahci_cmd_hdr_t));
    memset(p->ctba, 0, sizeof(ahci_cmd_tbl_t));
    memset(p->bounce, 0, 512);
    ahci_cmd_hdr_t *hdr = (ahci_cmd_hdr_t *)p->clb;
    hdr->flags = 5u;
    hdr->prdtl = 0;
    hdr->ctba_lo = (u32)(p->ctba_phys & 0xFFFFFFFFu);
    hdr->ctba_hi = (u32)(p->ctba_phys >> 32);
    ahci_fis_h2d_t *fis = (ahci_fis_h2d_t *)p->ctba->cfis;
    fis->fis_type = 0x27;
    fis->pmport_c = 0x80;
    fis->command  = ATA_CMD_SMART;
    fis->featurel = ATA_SMART_RETURN_STATUS;
    fis->lba1     = 0x4Fu;
    fis->lba2     = 0xC2u;
    ahci_w32(mmio, base + AHCI_P_IS, 0xFFFFFFFFu);
    ahci_mfence();
    ahci_w32(mmio, base + AHCI_P_CI, 1u);
    for (u32 i = 0; i < AHCI_SPIN_CMD / 4; i++) {
        if ((ahci_r32(mmio, base + AHCI_P_CI) & 1u) == 0u) break;
        __asm__ volatile("pause");
    }
    u32 tfd = ahci_r32(mmio, base + AHCI_P_TFD);
    if (tfd & 0x01u) return false;
    p->smart.valid = 1;
    p->smart.health_ok = 1;
    /* Read SMART data attributes (0xD0) best-effort */
    memset(p->ctba, 0, sizeof(ahci_cmd_tbl_t));
    hdr->prdtl = 1;
    fis = (ahci_fis_h2d_t *)p->ctba->cfis;
    fis->fis_type = 0x27;
    fis->pmport_c = 0x80;
    fis->command  = ATA_CMD_SMART;
    fis->featurel = ATA_SMART_READ_DATA;
    fis->lba1     = 0x4Fu;
    fis->lba2     = 0xC2u;
    fis->countl   = 1u;
    p->ctba->prdt[0].dba = (u32)(p->bounce_phys & 0xFFFFFFFFu);
    p->ctba->prdt[0].dbau = (u32)(p->bounce_phys >> 32);
    p->ctba->prdt[0].dbc = 511u | (1u << 31);
    ahci_w32(mmio, base + AHCI_P_IS, 0xFFFFFFFFu);
    ahci_mfence();
    ahci_w32(mmio, base + AHCI_P_CI, 1u);
    for (u32 i = 0; i < AHCI_SPIN_CMD / 4; i++) {
        if ((ahci_r32(mmio, base + AHCI_P_CI) & 1u) == 0u) break;
        __asm__ volatile("pause");
    }
    if ((ahci_r32(mmio, base + AHCI_P_TFD) & 0x01u) == 0u) {
        const u8 *b = p->bounce + 2; /* 30 x 12-byte SMART attribute entries */
        for (int i = 0; i < 30; i++, b += 12) {
            u8 id = b[0];
            if (id == 0) continue;
            u32 raw = (u32)b[5] | ((u32)b[6] << 8) | ((u32)b[7] << 16) | ((u32)b[8] << 24);
            if (id == 5) p->smart.reallocated_sectors = raw;
            if (id == 9) p->smart.power_on_hours = raw;
            if (id == 194 || id == 190) p->smart.temp_c = (i16)(b[5]);
        }
    }
    return true;
}

static bool ahci_port_identify(ahci_port_t *p) {
    if (!ahci_port_alloc_dma(p)) return false;
    memset(p->bounce, 0, 512);
    if (ahci_port_exec(p, ATA_CMD_IDENTIFY, 0, 1, false, 512, true) != 0)
        return false;
    const u16 *id = (const u16 *)p->bounce;
    u64 lba48 = (u64)id[100] | ((u64)id[101] << 16) |
                ((u64)id[102] << 32) | ((u64)id[103] << 48);
    u64 lba28 = (u64)id[60] | ((u64)id[61] << 16);
    u64 sectors = lba48 ? lba48 : lba28;
    if (sectors == 0) return false;
    u32 ssz = 512;
    if ((id[106] & (1u << 14)) != 0) {
        u32 words = (u32)id[117] | ((u32)id[118] << 16);
        if (words != 0) ssz = words * 2u;
    }
    if (ssz < 512 || ssz > 4096) ssz = 512;
    p->sector_size = ssz;
    p->sectors = sectors;
    /* Detect NCQ (CAP.SNCQ + IDENTIFY word 76 bit 8, depth in word 75 bits 4:0) */
    if ((p->ctrl->cap & AHCI_CAP_SNCQ) && (id[76] & (1u << 8))) {
        u32 dev_q = (u32)(id[75] & 0x1Fu) + 1u;
        u32 hba_q = p->ctrl->ncs ? p->ctrl->ncs : 1u;
        u32 q = (dev_q < hba_q) ? dev_q : hba_q;
        if (q > 32u) q = 32u;
        p->ncq_enabled = (q > 1u);
        p->ncq_depth = (u8)q;
    } else {
        p->ncq_enabled = false;
        p->ncq_depth = 1u;
    }
    return true;
}

static int ahci_rw(block_device_t *dev, u64 lba, u32 count, void *buf, bool is_write) {
    ahci_port_t *p = (ahci_port_t *)dev->driver_data;
    if (!p || !p->ctrl || !buf || count == 0) return -1;
    if (!p->online || !p->present) return -1;
    if (p->sector_size == 0 || lba + (u64)count > p->sectors) return -1;
    u64 bytes = (u64)count * p->sector_size;
    if (bytes > AHCI_BOUNCE_BYTES) return -1;

    u64 flags = spin_lock_irqsave(&p->lock);
    if (!p->online || !p->present) {
        spin_unlock_irqrestore(&p->lock, flags);
        return -1;
    }
    if (is_write) memcpy(p->bounce, buf, (usize)bytes);
    int rc = p->ncq_enabled
        ? ahci_port_exec_ncq(p, lba, count, is_write, (u32)bytes)
        : ahci_port_exec(p, is_write ? ATA_CMD_WRITE_DMA_EXT : ATA_CMD_READ_DMA_EXT,
                         lba, count, is_write, (u32)bytes, true);
    if (rc != 0 && p->ncq_enabled && p->online && p->present) {
        /* Fallback cleanly to legacy DMA EXT if device rejects FPDMA */
        p->ncq_enabled = false;
        rc = ahci_port_exec(p, is_write ? ATA_CMD_WRITE_DMA_EXT : ATA_CMD_READ_DMA_EXT,
                            lba, count, is_write, (u32)bytes, true);
    }
    if (rc == 0) {
        if (!is_write) memcpy(buf, p->bounce, (usize)bytes);
        p->io_count++;
        g_ahci_io_count++;
    }
    spin_unlock_irqrestore(&p->lock, flags);
    return rc;
}

static int ahci_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    return ahci_rw(dev, lba, count, buf, false);
}

static int ahci_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    return ahci_rw(dev, lba, count, (void *)buf, true);
}

static int ahci_flush(block_device_t *dev) {
    ahci_port_t *p = (ahci_port_t *)dev->driver_data;
    if (!p || !p->online || !p->present) return -1;
    u64 flags = spin_lock_irqsave(&p->lock);
    int rc = ahci_port_exec(p, ATA_CMD_FLUSH_EXT, 0, 0, false, 0, false);
    if (rc == 0) p->io_count++;
    spin_unlock_irqrestore(&p->lock, flags);
    return rc;
}

static bool ahci_port_start(ahci_port_t *p) {
    volatile u8 *mmio = p->ctrl->mmio;
    u32 base = p->base;
    if (!ahci_port_alloc_dma(p)) return false;

    u32 cmd = ahci_r32(mmio, base + AHCI_P_CMD);
    cmd &= ~(AHCI_CMD_ST | AHCI_CMD_SUD);
    ahci_w32(mmio, base + AHCI_P_CMD, cmd);
    if (!ahci_wait_bits(mmio, base + AHCI_P_CMD, AHCI_CMD_CR, 0, AHCI_SPIN_SHORT))
        return false;
    cmd &= ~AHCI_CMD_FRE;
    ahci_w32(mmio, base + AHCI_P_CMD, cmd);
    if (!ahci_wait_bits(mmio, base + AHCI_P_CMD, AHCI_CMD_FR, 0, AHCI_SPIN_SHORT))
        return false;

    ahci_w32(mmio, base + AHCI_P_CLB, (u32)(p->clb_phys & 0xFFFFFFFFu));
    ahci_w32(mmio, base + AHCI_P_CLBU, (u32)(p->clb_phys >> 32));
    ahci_w32(mmio, base + AHCI_P_FB, (u32)(p->fb_phys & 0xFFFFFFFFu));
    ahci_w32(mmio, base + AHCI_P_FBU, (u32)(p->fb_phys >> 32));
    ahci_w32(mmio, base + AHCI_P_IE, 0);
    ahci_w32(mmio, base + AHCI_P_IS, 0xFFFFFFFFu);
    ahci_w32(mmio, base + AHCI_P_SERR, 0xFFFFFFFFu);

    cmd |= AHCI_CMD_FRE | AHCI_CMD_POD | AHCI_CMD_SUD | AHCI_CMD_ST;
    ahci_w32(mmio, base + AHCI_P_CMD, cmd);
    ahci_mfence();
    return ahci_wait_bits(mmio, base + AHCI_P_CMD, AHCI_CMD_CR, AHCI_CMD_CR, AHCI_SPIN_SHORT);
}

static void ahci_port_register_block(ahci_ctrl_t *c, ahci_port_t *p, u32 ctrl_idx) {
    if (p->registered) return;
    char name[BLOCK_DEVICE_NAME_MAX];
    ksnprintf(name, sizeof(name), "ahci%u", (unsigned)g_ahci_dev_seq);
    p->dev_seq = g_ahci_dev_seq;

    block_device_t bdev;
    memset(&bdev, 0, sizeof(bdev));
    strncpy(bdev.name, name, sizeof(bdev.name) - 1);
    bdev.kind         = BLOCK_DEVICE_AHCI;
    bdev.sector_count = p->sectors;
    bdev.sector_size  = p->sector_size;
    bdev.read_only    = false;
    bdev.driver_data  = p;
    bdev.read         = ahci_read;
    bdev.write        = ahci_write;
    bdev.flush        = ahci_flush;
    if (block_register(bdev) >= 0) {
        p->registered = true;
        g_ahci_dev_seq++;
        kprintf("[AHCI] ctrl%u port%u attached %s sig=0x%x sectors=%lu sec_sz=%u\n",
                ctrl_idx, (unsigned)p->port, name, (unsigned)p->sig,
                p->sectors, p->sector_size);
    }
    (void)c;
}

/* Bring up a port with a freshly detected SATA disk. Returns true if ready. */
static bool ahci_port_attach(ahci_ctrl_t *c, ahci_port_t *p, u32 ctrl_idx, bool hotplug) {
    volatile u8 *mmio = c->mmio;
    u32 base = p->base;
    u32 ssts = ahci_r32(mmio, base + AHCI_P_SSTS);
    if ((ssts & AHCI_SSTS_DET_MASK) != AHCI_SSTS_DET_PRESENT) return false;

    p->sig = (u16)ahci_r32(mmio, base + AHCI_P_SIG);
    if (p->sig != AHCI_SIG_ATA_DISK) {
        if (hotplug)
            kprintf("[AHCI] ctrl%u port%u non-disk signature 0x%x ignored\n",
                    ctrl_idx, (unsigned)p->port, (unsigned)p->sig);
        return false;
    }

    /* COMRESET then wait for DET=3 */
    u32 sctl = ahci_r32(mmio, base + AHCI_P_SCTL);
    ahci_w32(mmio, base + AHCI_P_SCTL, (sctl & ~0xFu) | 1u);
    for (u32 i = 0; i < AHCI_SPIN_SHORT; i++) __asm__ volatile ("pause");
    ahci_w32(mmio, base + AHCI_P_SCTL, sctl & ~0xFu);
    bool det_ok = false;
    for (u32 i = 0; i < AHCI_SPIN_CMD / 4; i++) {
        if ((ahci_r32(mmio, base + AHCI_P_SSTS) & AHCI_SSTS_DET_MASK) ==
            AHCI_SSTS_DET_PRESENT) { det_ok = true; break; }
        __asm__ volatile ("pause");
    }
    if (!det_ok) {
        kprintf("[AHCI] ctrl%u port%u link did not come up\n", ctrl_idx, (unsigned)p->port);
        return false;
    }

    if (!ahci_port_start(p)) {
        kprintf("[AHCI] ctrl%u port%u engine start failed\n", ctrl_idx, (unsigned)p->port);
        return false;
    }
    if (!ahci_port_identify(p)) {
        kprintf("[AHCI] ctrl%u port%u IDENTIFY failed\n", ctrl_idx, (unsigned)p->port);
        return false;
    }

    p->present = true;
    p->online  = true;
    (void)ahci_port_poll_smart(p);
    ahci_port_register_block(c, p, ctrl_idx);
    if (hotplug) {
        g_ahci_hotplug_events++;
        kprintf("[AHCI] hotplug attach ctrl%u port%u sectors=%lu\n",
                ctrl_idx, (unsigned)p->port, p->sectors);
    }
    return true;
}

static bool ahci_probe_ctrl(pci_device_t *pci) {
    if (g_ahci_ctrl_count >= AHCI_MAX_CTRL) return false;

    pci_bar_t bar;
    if (!pci_read_bar(pci, 5, &bar) || bar.type == PCI_BAR_IO || !bar.base)
        return false;
    usize map_len = bar.size >= 0x1100 ? (usize)bar.size : 0x1100;
    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar.base, map_len);
    if (!mmio) return false;

    pci_enable_mmio(pci);
    pci_enable_bus_master(pci);

    /* Reset HBA if AHCI mode is not yet enabled. */
    u32 ghc = ahci_r32(mmio, AHCI_REG_GHC);
    if (!(ghc & AHCI_GHC_AE)) {
        ahci_w32(mmio, AHCI_REG_GHC, ghc | AHCI_GHC_HR);
        (void)ahci_wait_bits(mmio, AHCI_REG_GHC, AHCI_GHC_HR, 0, 1000000u);
        ghc = ahci_r32(mmio, AHCI_REG_GHC);
    }
    ahci_w32(mmio, AHCI_REG_GHC, ghc | AHCI_GHC_AE);
    ahci_w32(mmio, AHCI_REG_IS, 0xFFFFFFFFu);

    ahci_ctrl_t *c = &g_ahci_ctrls[g_ahci_ctrl_count];
    memset(c, 0, sizeof(*c));
    c->pci  = pci;
    c->mmio = mmio;
    c->cap  = ahci_r32(mmio, AHCI_REG_CAP);
    c->vs   = ahci_r32(mmio, AHCI_REG_VS);
    c->pi   = ahci_r32(mmio, AHCI_REG_PI);
    c->ncs  = ((c->cap >> 8) & 0x1Fu) + 1u;
    u32 nports = (c->cap & 0x1Fu) + 1u;
    if (nports > AHCI_MAX_PORTS) nports = AHCI_MAX_PORTS;

    u32 ctrl_idx = g_ahci_ctrl_count++;
    u32 implemented = 0, attached = 0;
    for (u32 port = 0; port < nports; port++) {
        if (!(c->pi & (1u << port))) continue;
        ahci_port_t *p = &c->ports[port];
        p->used  = true;
        p->port  = (u8)port;
        p->base  = 0x100u + port * 0x80u;
        p->ctrl  = c;
        spin_init_ranked(&p->lock, LOCK_RANK_VBLK, "ahci_port");
        implemented++;
        if (ahci_port_attach(c, p, ctrl_idx, false)) attached++;
    }
    c->port_count = implemented;
    kprintf("[AHCI] ctrl%u pci=%02x:%02x.%u vs=%u.%u ports=%u attached=%u pi=0x%x\n",
            ctrl_idx, pci->bus, pci->slot, pci->func,
            (c->vs >> 16) & 0xFFFFu, (c->vs >> 8) & 0xFFu,
            implemented, attached, c->pi);
    return true;
}

void ahci_init_all(void) {
    g_ahci_ctrl_count = 0;
    g_ahci_dev_seq = 0;
    g_ahci_io_count = 0;
    g_ahci_error_count = 0;
    g_ahci_hotplug_events = 0;
    memset(g_ahci_ctrls, 0, sizeof(g_ahci_ctrls));

    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *dev = pci_device_at(i);
        if (!dev) continue;
        if (dev->class_id == 0x01 && dev->subclass_id == 0x06 && dev->prog_if == 0x01) {
            (void)ahci_probe_ctrl(dev);
        }
    }
}

void ahci_hotplug_poll(void) {
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) {
        ahci_ctrl_t *c = &g_ahci_ctrls[ci];
        for (u32 port = 0; port < AHCI_MAX_PORTS; port++) {
            ahci_port_t *p = &c->ports[port];
            if (!p->used) continue;
            bool det = !ahci_port_detached(p);
            if (p->present && !det) {
                u64 flags = spin_lock_irqsave(&p->lock);
                ahci_port_mark_offline(p, "surprise removal");
                spin_unlock_irqrestore(&p->lock, flags);
                g_ahci_hotplug_events++;
            } else if (!p->present && det) {
                /* Skip known non-SATA-disk signatures (e.g. ATAPI CD-ROM) and
                 * ports that already failed COMRESET/IDENTIFY during boot. */
                u32 sig = ahci_r32(c->mmio, p->base + AHCI_P_SIG);
                if (sig != AHCI_SIG_ATA_DISK || p->errors > 0) continue;
                u64 flags = spin_lock_irqsave(&p->lock);
                bool ok = ahci_port_attach(c, p, ci, true);
                if (!ok) p->present = false;
                spin_unlock_irqrestore(&p->lock, flags);
            }
        }
    }
}

u32 ahci_controller_count(void) { return g_ahci_ctrl_count; }

u32 ahci_port_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) n += g_ahci_ctrls[ci].port_count;
    return n;
}

u32 ahci_device_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) {
        for (u32 port = 0; port < AHCI_MAX_PORTS; port++) {
            if (g_ahci_ctrls[ci].ports[port].used &&
                g_ahci_ctrls[ci].ports[port].present) n++;
        }
    }
    return n;
}

u32 ahci_online_ports(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) {
        for (u32 port = 0; port < AHCI_MAX_PORTS; port++) {
            if (g_ahci_ctrls[ci].ports[port].used &&
                g_ahci_ctrls[ci].ports[port].online) n++;
        }
    }
    return n;
}

u64 ahci_io_count(void) { return g_ahci_io_count; }
u64 ahci_error_count(void) { return g_ahci_error_count; }
u64 ahci_hotplug_events(void) { return g_ahci_hotplug_events; }

u32 ahci_port_info_count(void) {
    u32 n = 0;
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) {
        for (u32 port = 0; port < AHCI_MAX_PORTS; port++) {
            if (g_ahci_ctrls[ci].ports[port].used) n++;
        }
    }
    return n;
}

bool ahci_port_info_at(u32 index, ahci_port_info_t *out) {
    if (!out) return false;
    u32 n = 0;
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) {
        for (u32 port = 0; port < AHCI_MAX_PORTS; port++) {
            ahci_port_t *p = &g_ahci_ctrls[ci].ports[port];
            if (!p->used) continue;
            if (n == index) {
                memset(out, 0, sizeof(*out));
                out->ctrl = (u8)ci;
                out->port = p->port;
                out->present = p->present ? 1 : 0;
                out->online = p->online ? 1 : 0;
                out->ncq_enabled = p->ncq_enabled ? 1 : 0;
                out->ncq_depth = p->ncq_depth ? p->ncq_depth : 1;
                out->sig = p->sig;
                out->sector_size = p->sector_size;
                out->sectors = p->sectors;
                out->io_count = p->io_count;
                out->errors = p->errors;
                ksnprintf(out->dev_name, sizeof(out->dev_name), "ahci%u",
                          (unsigned)p->dev_seq);
                return true;
            }
            n++;
        }
    }
    return false;
}

bool ahci_get_smart(u32 index, ahci_smart_t *out) {
    if (!out) return false;
    u32 n = 0;
    for (u32 ci = 0; ci < g_ahci_ctrl_count; ci++) {
        for (u32 port = 0; port < AHCI_MAX_PORTS; port++) {
            ahci_port_t *p = &g_ahci_ctrls[ci].ports[port];
            if (!p->used) continue;
            if (n == index) {
                if (p->online && p->present && !p->smart.valid) {
                    u64 flags = spin_lock_irqsave(&p->lock);
                    (void)ahci_port_poll_smart(p);
                    spin_unlock_irqrestore(&p->lock, flags);
                }
                *out = p->smart;
                return p->smart.valid != 0;
            }
            n++;
        }
    }
    return false;
}
