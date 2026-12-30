/* ============================================================================
 * YamKernel — Lockless Multi-Queue PCIe NVMe 1.4/2.0 Driver + MSI-X
 * Supports PRP1/PRP2/PRP-list DMA, per-CPU I/O SQ/CQ, Flush, and DSM TRIM.
 * ============================================================================ */
#include "nvme.h"
#include "block.h"
#include "../bus/pci.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../cpu/percpu.h"
#include "../../cpu/smp.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

/* NVMe controller registers (NVMe spec v1.4/2.0 §3.1) */
#define NVME_REG_CAP        0x0000
#define NVME_REG_VS         0x0008
#define NVME_REG_INTMS      0x000C
#define NVME_REG_INTMC      0x0010
#define NVME_REG_CC         0x0014
#define NVME_REG_CSTS       0x001C
#define NVME_REG_AQA        0x0024
#define NVME_REG_ASQ        0x0028
#define NVME_REG_ACQ        0x0030

#define NVME_CC_EN          (1u << 0)
#define NVME_CSTS_RDY       (1u << 0)

/* Admin opcodes */
#define NVME_ADM_GET_LOG_PAGE 0x02
#define NVME_ADM_CREATE_SQ    0x01
#define NVME_ADM_CREATE_CQ    0x05
#define NVME_ADM_IDENTIFY     0x06
#define NVME_ADM_SET_FEAT     0x09

/* NVM I/O opcodes */
#define NVME_CMD_FLUSH        0x00
#define NVME_CMD_WRITE        0x01
#define NVME_CMD_READ         0x02
#define NVME_CMD_DSM          0x09
#define NVME_RW_FUA           (1u << 30)
#define NVME_CSTS_CFS         (1u << 1)

#define NVME_MAX_CTRL       4
#define NVME_MAX_IO_QUEUES  16
#define NVME_MAX_NS         16
#define NVME_AQ_DEPTH       32
#define NVME_IOQ_DEPTH      64
#define NVME_BOUNCE_PAGES   16
#define NVME_BOUNCE_BYTES   (NVME_BOUNCE_PAGES * PAGE_SIZE)

typedef struct PACKED {
    u8  opcode;
    u8  flags;
    u16 cid;
    u32 nsid;
    u64 rsvd1;
    u64 mptr;
    u64 prp1;
    u64 prp2;
    u32 cdw10;
    u32 cdw11;
    u32 cdw12;
    u32 cdw13;
    u32 cdw14;
    u32 cdw15;
} nvme_sqe_t;

typedef struct PACKED {
    u32 dw0;
    u32 rsvd;
    u16 sq_head;
    u16 sq_id;
    u16 cid;
    u16 status;
} nvme_cqe_t;

typedef struct {
    u16          qid;
    u16          depth;
    u16          sq_tail;
    u16          cq_head;
    u8           cq_phase;
    u16          next_cid;
    u64          sq_phys;
    u64          cq_phys;
    u64          prp_phys;
    u64          bounce_phys;
    nvme_sqe_t  *sq;
    nvme_cqe_t  *cq;
    u64         *prp_list;
    u8          *bounce;
    volatile u32 *sq_db;
    volatile u32 *cq_db;
    spinlock_t   lock;
} nvme_queue_t;

typedef struct nvme_ctrl nvme_ctrl_t;

typedef struct {
    nvme_ctrl_t *ctrl;
    u32          nsid;
    u32          sector_size;
    u64          sector_count;
    char         name[BLOCK_DEVICE_NAME_MAX];
} nvme_ns_t;

struct nvme_ctrl {
    pci_device_t *pci;
    volatile u8  *mmio;
    u64           cap;
    u32           vs;
    u32           dstrd_bytes;
    u32           max_entries;
    u32           num_namespaces;
    bool          online;
    bool          has_vwc;
    bool          msix_enabled;
    u16           msix_vectors;
    u8            msix_idt_vecs[NVME_MAX_IO_QUEUES + 1];
    volatile u64  irq_count;
    u32           io_queue_count;
    nvme_queue_t  adminq;
    nvme_queue_t  ioq[NVME_MAX_IO_QUEUES];
    u64           ident_phys;
    u8           *ident_buf;
    nvme_smart_t  smart;
};

static nvme_ctrl_t g_nvme_ctrls[NVME_MAX_CTRL];
static u32 g_nvme_ctrl_count = 0;
static nvme_ns_t g_nvme_ns[NVME_MAX_NS];
static u32 g_nvme_ns_count = 0;

static struct {
    u8 vector;
    nvme_ctrl_t *ctrl;
} g_nvme_irq_map[32];

static void nvme_irq_handler(interrupt_frame_t *f) {
    u8 vec = (u8)f->int_no;
    for (u32 i = 0; i < 32; i++) {
        if (g_nvme_irq_map[i].ctrl && g_nvme_irq_map[i].vector == vec) {
            __atomic_fetch_add(&g_nvme_irq_map[i].ctrl->irq_count, 1u, __ATOMIC_RELAXED);
            break;
        }
    }
}

static inline u32 nvme_r32(nvme_ctrl_t *c, u32 off) {
    return *(volatile u32 *)(c->mmio + off);
}

static inline u64 nvme_r64(nvme_ctrl_t *c, u32 off) {
    u64 lo = *(volatile u32 *)(c->mmio + off);
    u64 hi = *(volatile u32 *)(c->mmio + off + 4);
    return lo | (hi << 32);
}

static inline void nvme_w32(nvme_ctrl_t *c, u32 off, u32 val) {
    *(volatile u32 *)(c->mmio + off) = val;
}

static inline void nvme_w64(nvme_ctrl_t *c, u32 off, u64 val) {
    nvme_w32(c, off, (u32)(val & 0xFFFFFFFFu));
    nvme_w32(c, off + 4, (u32)(val >> 32));
}

static bool nvme_init_queue_struct(nvme_ctrl_t *c, nvme_queue_t *q, u16 qid, u16 depth, const char *lname) {
    memset(q, 0, sizeof(*q));
    spin_init_ranked(&q->lock, LOCK_RANK_NVME, lname);
    q->qid = qid;
    q->depth = depth;
    q->cq_phase = 1;
    q->next_cid = 1;

    usize sq_bytes = ((usize)depth * sizeof(nvme_sqe_t) + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);
    usize cq_bytes = ((usize)depth * sizeof(nvme_cqe_t) + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);
    q->sq_phys     = pmm_alloc_pages(sq_bytes / PAGE_SIZE);
    q->cq_phys     = pmm_alloc_pages(cq_bytes / PAGE_SIZE);
    q->prp_phys    = pmm_alloc_page();
    q->bounce_phys = pmm_alloc_pages(NVME_BOUNCE_PAGES);
    if (!q->sq_phys || !q->cq_phys || !q->prp_phys || !q->bounce_phys) return false;

    q->sq = (nvme_sqe_t *)vmm_phys_to_virt(q->sq_phys);
    q->cq = (nvme_cqe_t *)vmm_phys_to_virt(q->cq_phys);
    q->prp_list = (u64 *)vmm_phys_to_virt(q->prp_phys);
    q->bounce = (u8 *)vmm_phys_to_virt(q->bounce_phys);
    memset(q->sq, 0, sq_bytes);
    memset(q->cq, 0, cq_bytes);
    memset(q->prp_list, 0, PAGE_SIZE);
    memset(q->bounce, 0, NVME_BOUNCE_BYTES);

    q->sq_db = (volatile u32 *)(c->mmio + 0x1000u + ((u32)(2u * qid) * c->dstrd_bytes));
    q->cq_db = (volatile u32 *)(c->mmio + 0x1000u + ((u32)(2u * qid + 1u) * c->dstrd_bytes));
    return true;
}

static void nvme_setup_prp(nvme_queue_t *q, nvme_sqe_t *cmd, u64 phys, u32 byte_len) {
    cmd->prp1 = phys;
    if (byte_len <= PAGE_SIZE) {
        cmd->prp2 = 0;
        return;
    }
    u32 pages = (byte_len + PAGE_SIZE - 1) / PAGE_SIZE;
    if (pages == 2) {
        cmd->prp2 = phys + PAGE_SIZE;
        return;
    }
    for (u32 i = 0; i + 1 < pages && i < 512; i++) {
        q->prp_list[i] = phys + ((u64)(i + 1) * PAGE_SIZE);
    }
    cmd->prp2 = q->prp_phys;
}

static int nvme_submit_sync(nvme_queue_t *q, nvme_sqe_t *cmd, u32 *dw0_out) {
    u64 flags = spin_lock_irqsave(&q->lock);

    u16 cid = q->next_cid++;
    if (q->next_cid == 0) q->next_cid = 1;
    cmd->cid = cid;

    u16 slot = q->sq_tail;
    q->sq[slot] = *cmd;
    q->sq_tail = (u16)((q->sq_tail + 1u) % q->depth);

    __asm__ volatile ("mfence" ::: "memory");
    *q->sq_db = q->sq_tail;

    for (u32 spin = 0; spin < 20000000; spin++) {
        volatile nvme_cqe_t *cqe = &q->cq[q->cq_head];
        u16 status = __atomic_load_n(&cqe->status, __ATOMIC_ACQUIRE);
        if ((status & 1u) == q->cq_phase) {
            u16 sc_sct = (u16)(status >> 1);
            u32 dw0 = cqe->dw0;
            q->cq_head = (u16)((q->cq_head + 1u) % q->depth);
            if (q->cq_head == 0) q->cq_phase ^= 1u;
            __asm__ volatile ("mfence" ::: "memory");
            *q->cq_db = q->cq_head;
            if (dw0_out) *dw0_out = dw0;
            spin_unlock_irqrestore(&q->lock, flags);
            return (sc_sct == 0) ? 0 : -1;
        }
        __asm__ volatile ("pause");
    }

    spin_unlock_irqrestore(&q->lock, flags);
    kprintf("[NVME] cmd timeout qid=%u opcode=0x%x\n", q->qid, cmd->opcode);
    return -1;
}

static nvme_queue_t *nvme_pick_io_queue(nvme_ctrl_t *c) {
    u32 nq = c->io_queue_count;
    if (nq == 0) return &c->adminq;
    u32 cpu = percpu_current_id();
    return &c->ioq[cpu % nq];
}

static bool nvme_ctrl_gone(nvme_ctrl_t *c) {
    if (!c || !c->online) return true;
    u32 csts = nvme_r32(c, NVME_REG_CSTS);
    if (csts == 0xFFFFFFFFu || (csts & NVME_CSTS_CFS)) {
        c->online = false;
        kprintf("[NVME] controller offline/removed (csts=0x%x)\n", csts);
        return true;
    }
    return false;
}

static bool nvme_refresh_smart(nvme_ctrl_t *c) {
    if (!c || !c->online || !c->ident_buf) return false;
    memset(c->ident_buf, 0, 512);
    nvme_sqe_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_ADM_GET_LOG_PAGE;
    cmd.nsid   = 0xFFFFFFFFu;
    cmd.prp1   = c->ident_phys;
    cmd.cdw10  = 0x02u | (127u << 16); /* LID=0x02 SMART, NUMDL=127 (512 bytes) */
    if (nvme_submit_sync(&c->adminq, &cmd, NULL) != 0) return false;

    const u8 *b = c->ident_buf;
    c->smart.valid = 1;
    c->smart.critical_warning = b[0];
    u16 temp_k = (u16)b[1] | ((u16)b[2] << 8);
    c->smart.temp_c = (temp_k > 0) ? (i16)((int)temp_k - 273) : 0;
    c->smart.avail_spare = b[3];
    c->smart.spare_thresh = b[4];
    c->smart.percent_used = b[5];
    memcpy(&c->smart.data_units_read, b + 32, 8);
    memcpy(&c->smart.data_units_written, b + 48, 8);
    memcpy(&c->smart.power_on_hours, b + 128, 8);
    memcpy(&c->smart.unsafe_shutdowns, b + 144, 8);
    memcpy(&c->smart.media_errors, b + 160, 8);
    return true;
}

static int nvme_rw(block_device_t *dev, u64 lba, u32 count, void *buf, bool is_write) {
    nvme_ns_t *ns = (nvme_ns_t *)dev->driver_data;
    if (!ns || !ns->ctrl || !buf || count == 0) return -1;
    if (nvme_ctrl_gone(ns->ctrl)) return -1;
    if (lba + count > ns->sector_count) return -1;

    u64 bytes = (u64)count * ns->sector_size;
    if (bytes > NVME_BOUNCE_BYTES) return -1;

    nvme_queue_t *q = nvme_pick_io_queue(ns->ctrl);
    u64 flags = spin_lock_irqsave(&q->lock);

    if (is_write) memcpy(q->bounce, buf, bytes);

    nvme_sqe_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = is_write ? NVME_CMD_WRITE : NVME_CMD_READ;
    cmd.nsid   = ns->nsid;
    nvme_setup_prp(q, &cmd, q->bounce_phys, (u32)bytes);
    cmd.cdw10  = (u32)(lba & 0xFFFFFFFFu);
    cmd.cdw11  = (u32)(lba >> 32);
    cmd.cdw12  = (count - 1u) | ((is_write && ns->ctrl->has_vwc) ? NVME_RW_FUA : 0u);

    u16 cid = q->next_cid++;
    if (q->next_cid == 0) q->next_cid = 1;
    cmd.cid = cid;

    u16 slot = q->sq_tail;
    q->sq[slot] = cmd;
    q->sq_tail = (u16)((q->sq_tail + 1u) % q->depth);
    __asm__ volatile ("mfence" ::: "memory");
    *q->sq_db = q->sq_tail;

    for (u32 spin = 0; spin < 20000000; spin++) {
        volatile nvme_cqe_t *cqe = &q->cq[q->cq_head];
        u16 status = __atomic_load_n(&cqe->status, __ATOMIC_ACQUIRE);
        if ((status & 1u) == q->cq_phase) {
            u16 sc_sct = (u16)(status >> 1);
            q->cq_head = (u16)((q->cq_head + 1u) % q->depth);
            if (q->cq_head == 0) q->cq_phase ^= 1u;
            __asm__ volatile ("mfence" ::: "memory");
            *q->cq_db = q->cq_head;
            if (sc_sct != 0) {
                spin_unlock_irqrestore(&q->lock, flags);
                return -1;
            }
            if (!is_write) memcpy(buf, q->bounce, bytes);
            spin_unlock_irqrestore(&q->lock, flags);
            return 0;
        }
        __asm__ volatile ("pause");
    }

    spin_unlock_irqrestore(&q->lock, flags);
    kprintf("[NVME] %s timeout %s qid=%u lba=%lu count=%u\n",
            is_write ? "write" : "read", ns->name, q->qid, lba, count);
    return -1;
}

static int nvme_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    return nvme_rw(dev, lba, count, buf, false);
}

static int nvme_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    return nvme_rw(dev, lba, count, (void *)buf, true);
}

static int nvme_flush(block_device_t *dev) {
    nvme_ns_t *ns = (nvme_ns_t *)dev->driver_data;
    if (!ns || !ns->ctrl) return -1;
    nvme_queue_t *q = nvme_pick_io_queue(ns->ctrl);
    nvme_sqe_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_FLUSH;
    cmd.nsid   = ns->nsid;
    return nvme_submit_sync(q, &cmd, NULL);
}

static int nvme_trim(block_device_t *dev, u64 lba, u32 count) {
    nvme_ns_t *ns = (nvme_ns_t *)dev->driver_data;
    if (!ns || !ns->ctrl || count == 0 || lba + count > ns->sector_count) return -1;
    nvme_queue_t *q = nvme_pick_io_queue(ns->ctrl);

    u64 flags = spin_lock_irqsave(&q->lock);
    struct PACKED { u32 attr; u32 nlb; u64 slba; } *rng = (void *)q->bounce;
    rng->attr = 0;
    rng->nlb  = count;
    rng->slba = lba;

    nvme_sqe_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = NVME_CMD_DSM;
    cmd.nsid   = ns->nsid;
    cmd.prp1   = q->bounce_phys;
    cmd.cdw10  = 0;        /* 1 range (0-based) */
    cmd.cdw11  = (1u << 2);/* AD: Deallocate */

    u16 cid = q->next_cid++;
    if (q->next_cid == 0) q->next_cid = 1;
    cmd.cid = cid;
    u16 slot = q->sq_tail;
    q->sq[slot] = cmd;
    q->sq_tail = (u16)((q->sq_tail + 1u) % q->depth);
    __asm__ volatile ("mfence" ::: "memory");
    *q->sq_db = q->sq_tail;

    for (u32 spin = 0; spin < 20000000; spin++) {
        volatile nvme_cqe_t *cqe = &q->cq[q->cq_head];
        u16 status = __atomic_load_n(&cqe->status, __ATOMIC_ACQUIRE);
        if ((status & 1u) == q->cq_phase) {
            u16 sc_sct = (u16)(status >> 1);
            q->cq_head = (u16)((q->cq_head + 1u) % q->depth);
            if (q->cq_head == 0) q->cq_phase ^= 1u;
            __asm__ volatile ("mfence" ::: "memory");
            *q->cq_db = q->cq_head;
            spin_unlock_irqrestore(&q->lock, flags);
            return (sc_sct == 0) ? 0 : -1;
        }
        __asm__ volatile ("pause");
    }
    spin_unlock_irqrestore(&q->lock, flags);
    return -1;
}

static bool nvme_wait_ready(nvme_ctrl_t *c, bool want_ready) {
    for (u32 i = 0; i < 5000000; i++) {
        bool rdy = (nvme_r32(c, NVME_REG_CSTS) & NVME_CSTS_RDY) != 0;
        if (rdy == want_ready) return true;
        __asm__ volatile ("pause");
    }
    return false;
}

static bool nvme_probe_ctrl(pci_device_t *pci) {
    if (g_nvme_ctrl_count >= NVME_MAX_CTRL) return false;

    pci_bar_t bar0;
    if (!pci_read_bar(pci, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) {
        return false;
    }
    usize map_len = bar0.size >= 0x4000 ? (usize)bar0.size : 0x4000;
    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar0.base, map_len);
    if (!mmio) return false;

    nvme_ctrl_t *c = &g_nvme_ctrls[g_nvme_ctrl_count];
    memset(c, 0, sizeof(*c));
    c->pci  = pci;
    c->mmio = mmio;

    pci_enable_mmio(pci);
    pci_enable_bus_master(pci);

    c->cap         = nvme_r64(c, NVME_REG_CAP);
    c->vs          = nvme_r32(c, NVME_REG_VS);
    c->dstrd_bytes = 4u << (u32)((c->cap >> 32) & 0xFu);
    c->max_entries = (u32)(c->cap & 0xFFFFu) + 1u;

    /* Reset controller */
    u32 cc = nvme_r32(c, NVME_REG_CC);
    if (cc & NVME_CC_EN) {
        nvme_w32(c, NVME_REG_CC, cc & ~NVME_CC_EN);
        if (!nvme_wait_ready(c, false)) return false;
    }

    if (!nvme_init_queue_struct(c, &c->adminq, 0, NVME_AQ_DEPTH, "nvme_admin")) return false;
    c->ident_phys = pmm_alloc_page();
    if (!c->ident_phys) return false;
    c->ident_buf = (u8 *)vmm_phys_to_virt(c->ident_phys);
    memset(c->ident_buf, 0, PAGE_SIZE);

    nvme_w32(c, NVME_REG_AQA, ((NVME_AQ_DEPTH - 1u) << 16) | (NVME_AQ_DEPTH - 1u));
    nvme_w64(c, NVME_REG_ASQ, c->adminq.sq_phys);
    nvme_w64(c, NVME_REG_ACQ, c->adminq.cq_phys);

    u32 new_cc = (4u << 20) | (6u << 16) | NVME_CC_EN; /* 16B CQE, 64B SQE, 4K pages, EN */
    nvme_w32(c, NVME_REG_CC, new_cc);
    if (!nvme_wait_ready(c, true)) {
        kprintf("[NVME] controller %02x:%02x.%u failed CSTS.RDY=1\n",
                pci->bus, pci->slot, pci->func);
        return false;
    }

    /* Setup per-CPU MSI-X vectors (entry 0 Admin, entries 1..N I/O queues) */
    u32 cpus = smp_cpu_count();
    if (cpus == 0) cpus = 1;
    if (cpus > NVME_MAX_IO_QUEUES) cpus = NVME_MAX_IO_QUEUES;

    if (pci_has_msix(pci)) {
        u16 tbl = pci_msix_table_size(pci);
        u16 want_vecs = (u16)(cpus + 1u);
        if (want_vecs > tbl) want_vecs = tbl;
        if (want_vecs > NVME_MAX_IO_QUEUES + 1u) want_vecs = NVME_MAX_IO_QUEUES + 1u;

        u32 dests[NVME_MAX_IO_QUEUES + 1];
        for (u16 v = 0; v < want_vecs; v++) {
            u8 vec = apic_alloc_msi_vector();
            c->msix_idt_vecs[v] = vec;
            dests[v] = 0; /* Target BSP LAPIC cleanly */
            idt_register_handler(vec, nvme_irq_handler);
            for (u32 m = 0; m < 32; m++) {
                if (!g_nvme_irq_map[m].ctrl) {
                    g_nvme_irq_map[m].vector = vec;
                    g_nvme_irq_map[m].ctrl = c;
                    break;
                }
            }
        }
        if (pci_enable_msix(pci, want_vecs, c->msix_idt_vecs, dests)) {
            c->msix_enabled = true;
            c->msix_vectors = want_vecs;
        }
    }

    /* Identify Controller (CNS=1) */
    nvme_sqe_t id_ctrl;
    memset(&id_ctrl, 0, sizeof(id_ctrl));
    id_ctrl.opcode = NVME_ADM_IDENTIFY;
    id_ctrl.prp1   = c->ident_phys;
    id_ctrl.cdw10  = 1;
    if (nvme_submit_sync(&c->adminq, &id_ctrl, NULL) != 0) {
        kprintf("[NVME] Identify Controller failed\n");
        return false;
    }
    c->num_namespaces = *(u32 *)(c->ident_buf + 516);
    c->has_vwc = (c->ident_buf[525] & 0x01u) != 0;
    c->online = true;
    if (c->num_namespaces == 0) c->num_namespaces = 1;
    if (c->num_namespaces > NVME_MAX_NS) c->num_namespaces = NVME_MAX_NS;

    /* Set Features: Number of Queues (FID=7) */
    u32 req_ioq = cpus;
    nvme_sqe_t set_q;
    memset(&set_q, 0, sizeof(set_q));
    set_q.opcode = NVME_ADM_SET_FEAT;
    set_q.cdw10  = 0x07;
    set_q.cdw11  = ((req_ioq - 1u) << 16) | (req_ioq - 1u);
    u32 q_dw0 = 0;
    if (nvme_submit_sync(&c->adminq, &set_q, &q_dw0) == 0) {
        u32 avail_sq = (q_dw0 & 0xFFFFu) + 1u;
        u32 avail_cq = ((q_dw0 >> 16) & 0xFFFFu) + 1u;
        u32 avail = avail_sq < avail_cq ? avail_sq : avail_cq;
        if (avail < req_ioq) req_ioq = avail;
    } else {
        req_ioq = 1;
    }
    if (req_ioq == 0) req_ioq = 1;

    u16 qdepth = c->max_entries < NVME_IOQ_DEPTH ? (u16)c->max_entries : NVME_IOQ_DEPTH;
    if (qdepth < 2) qdepth = 2;

    c->io_queue_count = 0;
    for (u32 q = 0; q < req_ioq; q++) {
        u16 qid = (u16)(q + 1u);
        nvme_queue_t *ioq = &c->ioq[q];
        if (!nvme_init_queue_struct(c, ioq, qid, qdepth, "nvme_ioq")) break;

        u16 iv = c->msix_enabled ? (u16)((q + 1u) % c->msix_vectors) : 0u;
        nvme_sqe_t ccq;
        memset(&ccq, 0, sizeof(ccq));
        ccq.opcode = NVME_ADM_CREATE_CQ;
        ccq.prp1   = ioq->cq_phys;
        ccq.cdw10  = ((u32)(qdepth - 1u) << 16) | qid;
        ccq.cdw11  = ((u32)iv << 16) | (c->msix_enabled ? (1u << 1) : 0u) | 1u; /* IEN | PC */
        if (nvme_submit_sync(&c->adminq, &ccq, NULL) != 0) break;

        nvme_sqe_t csq;
        memset(&csq, 0, sizeof(csq));
        csq.opcode = NVME_ADM_CREATE_SQ;
        csq.prp1   = ioq->sq_phys;
        csq.cdw10  = ((u32)(qdepth - 1u) << 16) | qid;
        csq.cdw11  = ((u32)qid << 16) | 1u; /* CQID | PC */
        if (nvme_submit_sync(&c->adminq, &csq, NULL) != 0) break;

        c->io_queue_count++;
    }

    if (c->io_queue_count == 0) {
        kprintf("[NVME] Failed to create any I/O queue pair\n");
        return false;
    }

    u32 ctrl_idx = g_nvme_ctrl_count++;
    (void)nvme_refresh_smart(c);
    kprintf("[NVME] ctrl%u pci=%02x:%02x.%u vs=%u.%u queues=%u qdepth=%u msix=%s vwc=%u temp=%dC spare=%u%% wear=%u%%\n",
            ctrl_idx, pci->bus, pci->slot, pci->func,
            (c->vs >> 16) & 0xFFFFu, (c->vs >> 8) & 0xFFu,
            c->io_queue_count, qdepth, c->msix_enabled ? "on" : "off",
            c->has_vwc ? 1u : 0u,
            c->smart.valid ? (int)c->smart.temp_c : 0,
            c->smart.valid ? (unsigned)c->smart.avail_spare : 0u,
            c->smart.valid ? (unsigned)c->smart.percent_used : 0u);

    /* Discover active namespaces via CNS=0x02 list with fallback to 1..NN */
    u32 nsids[NVME_MAX_NS];
    u32 nsid_found = 0;
    memset(c->ident_buf, 0, PAGE_SIZE);
    nvme_sqe_t id_list;
    memset(&id_list, 0, sizeof(id_list));
    id_list.opcode = NVME_ADM_IDENTIFY;
    id_list.nsid   = 0;
    id_list.prp1   = c->ident_phys;
    id_list.cdw10  = 2; /* CNS=2 Active Namespace ID List */
    if (nvme_submit_sync(&c->adminq, &id_list, NULL) == 0) {
        const u32 *arr = (const u32 *)c->ident_buf;
        for (u32 k = 0; k < NVME_MAX_NS && arr[k] != 0; k++) {
            nsids[nsid_found++] = arr[k];
        }
    }
    if (nsid_found == 0) {
        for (u32 nsid = 1; nsid <= c->num_namespaces && nsid_found < NVME_MAX_NS; nsid++) {
            nsids[nsid_found++] = nsid;
        }
    }

    for (u32 ni = 0; ni < nsid_found && g_nvme_ns_count < NVME_MAX_NS; ni++) {
        u32 nsid = nsids[ni];
        memset(c->ident_buf, 0, PAGE_SIZE);
        nvme_sqe_t id_ns;
        memset(&id_ns, 0, sizeof(id_ns));
        id_ns.opcode = NVME_ADM_IDENTIFY;
        id_ns.nsid   = nsid;
        id_ns.prp1   = c->ident_phys;
        id_ns.cdw10  = 0; /* CNS=0 Identify Namespace */
        if (nvme_submit_sync(&c->adminq, &id_ns, NULL) != 0) continue;

        u64 nsze = *(u64 *)(c->ident_buf + 0);
        if (nsze == 0) continue;
        u8 flbas = (u8)(c->ident_buf[26] & 0x0Fu);
        u32 lbaf = *(u32 *)(c->ident_buf + 128 + ((usize)flbas * 4u));
        u8 lbads = (u8)((lbaf >> 16) & 0xFFu);
        u32 sec_sz = (lbads >= 9 && lbads <= 12) ? (1u << lbads) : 512u;

        nvme_ns_t *ns = &g_nvme_ns[g_nvme_ns_count];
        memset(ns, 0, sizeof(*ns));
        ns->ctrl         = c;
        ns->nsid         = nsid;
        ns->sector_size  = sec_sz;
        ns->sector_count = nsze;
        ksnprintf(ns->name, sizeof(ns->name), "nvme%un%u", ctrl_idx, nsid);

        block_device_t bdev;
        memset(&bdev, 0, sizeof(bdev));
        strncpy(bdev.name, ns->name, sizeof(bdev.name) - 1);
        bdev.kind         = BLOCK_DEVICE_NVME;
        bdev.sector_count = nsze;
        bdev.sector_size  = sec_sz;
        bdev.read_only    = false;
        bdev.driver_data  = ns;
        bdev.read         = nvme_read;
        bdev.write        = nvme_write;
        bdev.flush        = nvme_flush;
        bdev.trim         = nvme_trim;

        if (block_register(bdev) >= 0) {
            u8 probe[4096];
            if (sec_sz <= sizeof(probe) && nvme_read(&bdev, 0, 1, probe) == 0) {
                kprintf("[NVME] %s nsid=%u sectors=%lu sec_sz=%u lba0_sig=%02x%02x\n",
                        ns->name, nsid, nsze, sec_sz, probe[510], probe[511]);
            }
            g_nvme_ns_count++;
        }
    }

    return true;
}

void nvme_init_all(void) {
    g_nvme_ctrl_count = 0;
    g_nvme_ns_count = 0;
    memset(g_nvme_irq_map, 0, sizeof(g_nvme_irq_map));

    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *dev = pci_device_at(i);
        if (!dev) continue;
        if (dev->class_id == 0x01 && dev->subclass_id == 0x08 && dev->prog_if == 0x02) {
            (void)nvme_probe_ctrl(dev);
        }
    }
}

void nvme_hotplug_poll(void) {
    for (u32 i = 0; i < g_nvme_ctrl_count; i++) {
        (void)nvme_ctrl_gone(&g_nvme_ctrls[i]);
    }
}

u32 nvme_controller_count(void) { return g_nvme_ctrl_count; }
u32 nvme_queue_count(u32 ctrl_idx) {
    return (ctrl_idx < g_nvme_ctrl_count) ? g_nvme_ctrls[ctrl_idx].io_queue_count : 0;
}
u64 nvme_irq_count(u32 ctrl_idx) {
    return (ctrl_idx < g_nvme_ctrl_count)
         ? __atomic_load_n(&g_nvme_ctrls[ctrl_idx].irq_count, __ATOMIC_RELAXED)
         : 0;
}
u32 nvme_namespace_count(u32 ctrl_idx) {
    u32 n = 0;
    for (u32 i = 0; i < g_nvme_ns_count; i++) {
        if (g_nvme_ns[i].ctrl == &g_nvme_ctrls[ctrl_idx]) n++;
    }
    return n;
}
bool nvme_ctrl_online(u32 ctrl_idx) {
    return (ctrl_idx < g_nvme_ctrl_count) && g_nvme_ctrls[ctrl_idx].online;
}
bool nvme_ctrl_has_vwc(u32 ctrl_idx) {
    return (ctrl_idx < g_nvme_ctrl_count) && g_nvme_ctrls[ctrl_idx].has_vwc;
}
bool nvme_get_smart(u32 ctrl_idx, nvme_smart_t *out) {
    if (!out || ctrl_idx >= g_nvme_ctrl_count) return false;
    nvme_ctrl_t *c = &g_nvme_ctrls[ctrl_idx];
    if (c->online) (void)nvme_refresh_smart(c);
    *out = c->smart;
    return c->smart.valid != 0;
}
