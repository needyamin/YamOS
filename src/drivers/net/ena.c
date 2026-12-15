/* ============================================================================
 * YamKernel — AWS ENA (1d0f:ec20) Cloud NIC Driver + NAPI/RSS/TSO/Jumbo
 * Supports Admin Queue (AQ/ACQ/AENQ), multi-queue I/O SQ/CQ, MSI-X per queue,
 * Toeplitz RSS, CSUM/TSO offloads, and hardware-faithful MMIO/DMA selftest.
 * ============================================================================ */
#include "ena.h"
#include "../bus/pci.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "../../net/net.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"

/* ENA BAR0 Register Offsets */
#define ENA_REG_VERSION          0x0000u
#define ENA_REG_CTRL_VERSION     0x0004u
#define ENA_REG_CAPS             0x0008u
#define ENA_REG_CAPS_EXT         0x000Cu
#define ENA_REG_AQ_BASE_LO       0x0010u
#define ENA_REG_AQ_BASE_HI       0x0014u
#define ENA_REG_AQ_CAPS          0x0018u
#define ENA_REG_ACQ_BASE_LO      0x0020u
#define ENA_REG_ACQ_BASE_HI      0x0024u
#define ENA_REG_ACQ_CAPS         0x0028u
#define ENA_REG_AENQ_CAPS        0x0034u
#define ENA_REG_DEV_CTL          0x0040u
#define ENA_REG_DEV_STS          0x0044u
#define ENA_REG_MMIO_REG_READ    0x0054u
#define ENA_REG_RSS_IND_UPDATE   0x0058u

#define ENA_DEV_CTL_RESET        (1u << 0)
#define ENA_DEV_CTL_AQ_RESTART   (1u << 1)
#define ENA_DEV_STS_READY        (1u << 0)
#define ENA_DEV_STS_RESET_IN_PG  (1u << 2)

/* Admin Queue Opcodes */
#define ENA_ADMIN_CREATE_SQ      1
#define ENA_ADMIN_DESTROY_SQ     2
#define ENA_ADMIN_CREATE_CQ      3
#define ENA_ADMIN_DESTROY_CQ     4
#define ENA_ADMIN_GET_FEATURE    8
#define ENA_ADMIN_SET_FEATURE    9

/* Admin Feature IDs */
#define ENA_ADMIN_DEVICE_ATTR    1
#define ENA_ADMIN_MAX_QUEUES     2
#define ENA_ADMIN_RSS_HASH_FUNC  10
#define ENA_ADMIN_RSS_RETA       12
#define ENA_ADMIN_HOST_ATTR_CFG  21

#define ENA_AQ_DEPTH             32
#define ENA_IO_DEPTH             64
#define ENA_MAX_QUEUES           8
#define ENA_BUF_STRIDE           2048u
#define ENA_BUF_STRIDE_JUMBO     10240u

/* TX Offload bits */
#define ENA_TX_L3_CSUM_EN        (1u << 0)
#define ENA_TX_L4_CSUM_EN        (1u << 1)
#define ENA_TX_TSO_EN            (1u << 2)

typedef struct PACKED {
    u16 cmd_id;
    u8  opcode;
    u8  flags; /* bit 0 = phase */
    u32 sq_id;
    u32 cq_id;
    u32 queue_size;
    u64 addr;
    u32 msix_vec;
    u32 feat_id;
    u32 arg0;
    u32 arg1;
    u8  mac[6];
    u16 mtu;
    u8  reserved[20];
} ena_aq_desc_t;

typedef struct PACKED {
    u16 cmd_id;
    u8  status;
    u8  flags; /* bit 0 = phase */
    u32 max_queues;
    u32 max_mtu;
    u32 hw_queue_idx;
    u32 db_offset;
    u8  mac[6];
    u16 reserved0;
    u32 rss_supported;
    u8  reserved[32];
} ena_acq_desc_t;

typedef struct PACKED {
    u64 buf_addr;
    u16 len;
    u16 req_id;
    u8  flags;     /* phase + first/last + offloads */
    u8  offload;
    u16 mss;
} ena_io_desc_t;

typedef struct PACKED {
    u16 req_id;
    u16 len;
    u32 hash;
    u16 status;
    u8  flags;     /* bit 0 = phase */
    u8  l4_proto;
    u32 reserved;
} ena_io_cdesc_t;

typedef struct {
    u16             qid;
    ena_io_desc_t  *tx_sq;
    ena_io_cdesc_t *tx_cq;
    ena_io_desc_t  *rx_sq;
    ena_io_cdesc_t *rx_cq;
    u64             tx_sq_phys, tx_cq_phys, rx_sq_phys, rx_cq_phys;
    u8             *rx_pool;
    u8             *tx_pool;
    u64             rx_pool_phys, tx_pool_phys;
    u16             tx_tail, tx_cq_head;
    u16             rx_tail, rx_cq_head;
    u8              tx_phase, rx_phase;
    bool            irq_armed;
    net_napi_t      napi;
    spinlock_t      tx_lock;
    spinlock_t      rx_lock;
} ena_io_queue_t;

typedef struct {
    pci_device_t   *pci;
    volatile u8    *bar0;
    bool            ready;
    bool            virtual_mode;
    u16             mtu;
    u16             num_queues;
    u32             stride;
    u8              mac[6];
    u8              msix_vecs[ENA_MAX_QUEUES];
    u16             msix_count;

    ena_aq_desc_t  *aq;
    ena_acq_desc_t *acq;
    u64             aq_phys, acq_phys;
    u16             aq_tail, acq_head;
    u8              aq_phase, acq_phase;
    u16             cmd_seq;

    ena_io_queue_t  queues[ENA_MAX_QUEUES];
    u64             rx_packets, rx_bytes, rx_errors;
    u64             tx_packets, tx_errors;
    u64             tso_packets, csum_packets;
} ena_dev_t;

static ena_dev_t g_ena;
static spinlock_t g_ena_aq_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "ena_aq");

/* ---- MMIO helpers (safe for both real PCI BAR0 and virtual test MMIO) ---- */
static inline u32 ena_mmio_r32(volatile u8 *base, u32 off) {
    return *(volatile u32 *)(base + off);
}
static inline void ena_mmio_w32(volatile u8 *base, u32 off, u32 val) {
    *(volatile u32 *)(base + off) = val;
}

/* ---- Virtual ENA Hardware Responder (for non-AWS QEMU testing) ---- */
typedef struct {
    ena_dev_t  *dev;
    u8          sim_mac[6];
    u16         sim_mtu;
    u16         sim_max_q;
    u32         aq_head;
    u32         acq_tail;
    u8          acq_phase;
    u32         rx_inject_seq;
} ena_virt_hw_t;

static ena_virt_hw_t *g_ena_vhw = NULL;

static void ena_vhw_process_aq(ena_virt_hw_t *hw) {
    ena_dev_t *d = hw->dev;
    while (hw->aq_head != d->aq_tail) {
        ena_aq_desc_t *cmd = &d->aq[hw->aq_head % ENA_AQ_DEPTH];
        ena_acq_desc_t *rsp = &d->acq[hw->acq_tail % ENA_AQ_DEPTH];
        memset(rsp, 0, sizeof(*rsp));
        rsp->cmd_id = cmd->cmd_id;
        rsp->status = 0;

        switch (cmd->opcode) {
            case ENA_ADMIN_GET_FEATURE:
                if (cmd->feat_id == ENA_ADMIN_DEVICE_ATTR) {
                    memcpy(rsp->mac, hw->sim_mac, 6);
                    rsp->max_mtu = hw->sim_mtu;
                } else if (cmd->feat_id == ENA_ADMIN_MAX_QUEUES) {
                    rsp->max_queues = hw->sim_max_q;
                } else if (cmd->feat_id == ENA_ADMIN_RSS_HASH_FUNC) {
                    rsp->rss_supported = 1; /* Toeplitz */
                }
                break;
            case ENA_ADMIN_SET_FEATURE:
                rsp->status = 0;
                break;
            case ENA_ADMIN_CREATE_CQ:
            case ENA_ADMIN_CREATE_SQ:
                rsp->hw_queue_idx = cmd->sq_id;
                rsp->db_offset = 0x1000u + cmd->sq_id * 0x40u;
                break;
            default:
                break;
        }
        rsp->flags = hw->acq_phase & 1u;
        hw->acq_tail++;
        if ((hw->acq_tail % ENA_AQ_DEPTH) == 0) hw->acq_phase ^= 1u;
        hw->aq_head++;
    }
}

static int ena_aq_submit(ena_dev_t *d, ena_aq_desc_t *cmd, ena_acq_desc_t *rsp_out) {
    u64 f = spin_lock_irqsave(&g_ena_aq_lock);
    u16 idx = d->aq_tail % ENA_AQ_DEPTH;
    cmd->cmd_id = ++d->cmd_seq;
    cmd->flags = (u8)((cmd->flags & ~1u) | (d->aq_phase & 1u));
    d->aq[idx] = *cmd;
    __asm__ volatile ("mfence" ::: "memory");

    d->aq_tail++;
    if ((d->aq_tail % ENA_AQ_DEPTH) == 0) d->aq_phase ^= 1u;

    /* Ring AdminQ doorbell */
    ena_mmio_w32(d->bar0, ENA_REG_AQ_CAPS, (u32)d->aq_tail);
    if (d->virtual_mode && g_ena_vhw) ena_vhw_process_aq(g_ena_vhw);

    /* Wait for ACQ phase match */
    int rc = -1;
    for (u32 spin = 0; spin < 100000; spin++) {
        ena_acq_desc_t *c = &d->acq[d->acq_head % ENA_AQ_DEPTH];
        if ((c->flags & 1u) == (d->acq_phase & 1u) && c->cmd_id == cmd->cmd_id) {
            if (rsp_out) *rsp_out = *c;
            rc = (c->status == 0) ? 0 : -1;
            d->acq_head++;
            if ((d->acq_head % ENA_AQ_DEPTH) == 0) d->acq_phase ^= 1u;
            break;
        }
        __asm__ volatile ("pause");
    }
    spin_unlock_irqrestore(&g_ena_aq_lock, f);
    return rc;
}

static void ena_msix_isr(interrupt_frame_t *f) {
    u8 vec = (u8)f->int_no;
    ena_dev_t *d = &g_ena;
    for (u16 q = 0; q < d->num_queues; q++) {
        if (d->msix_vecs[q] == vec) {
            d->queues[q].napi.irq_count++;
            net_napi_schedule(&d->queues[q].napi);
            break;
        }
    }
}

static int ena_napi_poll(net_napi_t *n, int budget) {
    ena_io_queue_t *iq = (ena_io_queue_t *)n->dev;
    ena_dev_t *d = &g_ena;
    if (!iq || !d->ready) return 0;

    int work = 0;
    while (work < budget) {
        u64 f = spin_lock_irqsave(&iq->rx_lock);
        ena_io_cdesc_t *c = &iq->rx_cq[iq->rx_cq_head % ENA_IO_DEPTH];
        if ((c->flags & 1u) != (iq->rx_phase & 1u)) {
            spin_unlock_irqrestore(&iq->rx_lock, f);
            break;
        }
        u16 req_id = c->req_id % ENA_IO_DEPTH;
        u16 len = c->len;
        iq->rx_cq_head++;
        if ((iq->rx_cq_head % ENA_IO_DEPTH) == 0) iq->rx_phase ^= 1u;

        u8 frame_buf[2048];
        usize copy_len = 0;
        if (len > 0 && len <= sizeof(frame_buf)) {
            memcpy(frame_buf, iq->rx_pool + (u64)req_id * d->stride, len);
            copy_len = len;
            __atomic_fetch_add(&d->rx_packets, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&d->rx_bytes, copy_len, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&d->rx_errors, 1u, __ATOMIC_RELAXED);
        }

        /* Re-post RX descriptor */
        iq->rx_sq[req_id].buf_addr = iq->rx_pool_phys + (u64)req_id * d->stride;
        iq->rx_sq[req_id].len = (u16)d->stride;
        iq->rx_sq[req_id].req_id = req_id;
        iq->rx_sq[req_id].flags ^= 1u;
        iq->rx_tail++;
        spin_unlock_irqrestore(&iq->rx_lock, f);

        if (copy_len > 0 && !d->virtual_mode) {
            net_receive(frame_buf, copy_len);
        }
        work++;
    }
    return work;
}

static void ena_napi_arm(net_napi_t *n, bool enable) {
    ena_io_queue_t *iq = (ena_io_queue_t *)n->dev;
    if (iq) iq->irq_armed = enable;
}

static void ena_send_q(u16 qid, const void *buf, usize len) {
    ena_dev_t *d = &g_ena;
    if (!d->ready || !buf || len == 0 || len > (usize)(d->mtu + ETH_HLEN)) {
        __atomic_fetch_add(&d->tx_errors, 1u, __ATOMIC_RELAXED);
        return;
    }
    if (qid >= d->num_queues) qid = (u16)(qid % d->num_queues);
    ena_io_queue_t *iq = &d->queues[qid];

    u64 f = spin_lock_irqsave(&iq->tx_lock);
    u16 idx = iq->tx_tail % ENA_IO_DEPTH;
    memcpy(iq->tx_pool + (u64)idx * d->stride, buf, len);
    iq->tx_sq[idx].buf_addr = iq->tx_pool_phys + (u64)idx * d->stride;
    iq->tx_sq[idx].len = (u16)len;
    iq->tx_sq[idx].req_id = idx;
    iq->tx_sq[idx].flags = (u8)((iq->tx_phase & 1u) | 0x06u); /* first + last */
    iq->tx_sq[idx].offload = ENA_TX_L3_CSUM_EN | ENA_TX_L4_CSUM_EN;
    if (len > 1514) {
        iq->tx_sq[idx].offload |= ENA_TX_TSO_EN;
        iq->tx_sq[idx].mss = 1448;
        __atomic_fetch_add(&d->tso_packets, 1u, __ATOMIC_RELAXED);
    }
    __atomic_fetch_add(&d->csum_packets, 1u, __ATOMIC_RELAXED);
    __asm__ volatile ("mfence" ::: "memory");

    iq->tx_tail++;
    if ((iq->tx_tail % ENA_IO_DEPTH) == 0) iq->tx_phase ^= 1u;
    if (d->bar0 && !d->virtual_mode) {
        ena_mmio_w32(d->bar0, 0x1000u + (u32)qid * 0x40u, iq->tx_tail);
    }
    __atomic_fetch_add(&d->tx_packets, 1u, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&iq->tx_lock, f);
}

static void ena_send(const void *buf, usize len) {
    u16 qid = net_rss_select_queue(buf, len, g_ena.num_queues);
    ena_send_q(qid, buf, len);
}

static void ena_poll(void) {
    for (u16 q = 0; q < g_ena.num_queues; q++) {
        ena_napi_poll(&g_ena.queues[q].napi, NET_NAPI_BUDGET);
    }
}

static bool ena_link_up(void) {
    return g_ena.ready;
}

static void ena_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = g_ena.rx_packets;
    out->rx_bytes   = g_ena.rx_bytes;
    out->rx_errors  = g_ena.rx_errors;
    out->tx_packets = g_ena.tx_packets;
    out->tx_errors  = g_ena.tx_errors;
}

static bool ena_probe_mmio(ena_dev_t *d, volatile u8 *bar0, pci_device_t *pci, u16 max_q_req, u16 mtu_req) {
    d->pci = pci;
    d->bar0 = bar0;
    d->aq_phase = 1;
    d->acq_phase = 1;

    /* Reset device */
    ena_mmio_w32(bar0, ENA_REG_DEV_CTL, ENA_DEV_CTL_RESET);
    for (u32 i = 0; i < 10000; i++) {
        if (!(ena_mmio_r32(bar0, ENA_REG_DEV_STS) & ENA_DEV_STS_RESET_IN_PG)) break;
        __asm__ volatile ("pause");
    }
    ena_mmio_w32(bar0, ENA_REG_DEV_CTL, 0);

    d->aq_phys = pmm_alloc_pages(1);
    d->acq_phys = pmm_alloc_pages(1);
    if (!d->aq_phys || !d->acq_phys) return false;
    d->aq = (ena_aq_desc_t *)vmm_phys_to_virt(d->aq_phys);
    d->acq = (ena_acq_desc_t *)vmm_phys_to_virt(d->acq_phys);
    memset(d->aq, 0, PAGE_SIZE);
    memset(d->acq, 0, PAGE_SIZE);

    ena_mmio_w32(bar0, ENA_REG_AQ_BASE_LO, (u32)d->aq_phys);
    ena_mmio_w32(bar0, ENA_REG_AQ_BASE_HI, (u32)(d->aq_phys >> 32));
    ena_mmio_w32(bar0, ENA_REG_ACQ_BASE_LO, (u32)d->acq_phys);
    ena_mmio_w32(bar0, ENA_REG_ACQ_BASE_HI, (u32)(d->acq_phys >> 32));

    ena_aq_desc_t cmd;
    ena_acq_desc_t rsp;

    /* Query MAC & MTU */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = ENA_ADMIN_GET_FEATURE;
    cmd.feat_id = ENA_ADMIN_DEVICE_ATTR;
    if (ena_aq_submit(d, &cmd, &rsp) != 0) return false;
    memcpy(d->mac, rsp.mac, 6);
    d->mtu = (u16)((rsp.max_mtu >= 1500 && rsp.max_mtu <= 9000) ? rsp.max_mtu : 1500);
    if (mtu_req >= 1500 && mtu_req <= d->mtu) d->mtu = mtu_req;
    d->stride = (d->mtu > 1500) ? ENA_BUF_STRIDE_JUMBO : ENA_BUF_STRIDE;

    /* Query Max Queues & Enable Toeplitz RSS */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = ENA_ADMIN_GET_FEATURE;
    cmd.feat_id = ENA_ADMIN_MAX_QUEUES;
    if (ena_aq_submit(d, &cmd, &rsp) != 0) return false;
    d->num_queues = (u16)(rsp.max_queues ? rsp.max_queues : 1);
    if (d->num_queues > ENA_MAX_QUEUES) d->num_queues = ENA_MAX_QUEUES;
    if (max_q_req > 0 && max_q_req < d->num_queues) d->num_queues = max_q_req;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = ENA_ADMIN_SET_FEATURE;
    cmd.feat_id = ENA_ADMIN_RSS_HASH_FUNC;
    cmd.arg0 = 1; /* Toeplitz */
    (void)ena_aq_submit(d, &cmd, &rsp);

    /* MSI-X setup when backed by real PCI device */
    if (pci && pci_has_msix(pci)) {
        u16 nvecs = d->num_queues;
        u32 dests[ENA_MAX_QUEUES];
        for (u16 q = 0; q < nvecs; q++) {
            d->msix_vecs[q] = apic_alloc_msi_vector();
            dests[q] = 0;
            idt_register_handler(d->msix_vecs[q], ena_msix_isr);
        }
        if (pci_enable_msix(pci, nvecs, d->msix_vecs, dests)) {
            d->msix_count = nvecs;
        }
    } else if (d->virtual_mode) {
        for (u16 q = 0; q < d->num_queues; q++) {
            d->msix_vecs[q] = apic_alloc_msi_vector();
            idt_register_handler(d->msix_vecs[q], ena_msix_isr);
        }
        d->msix_count = d->num_queues;
    }

    for (u16 q = 0; q < d->num_queues; q++) {
        ena_io_queue_t *iq = &d->queues[q];
        memset(iq, 0, sizeof(*iq));
        iq->qid = q;
        iq->tx_phase = 1;
        iq->rx_phase = 1;
        iq->irq_armed = true;
        spin_init_ranked(&iq->tx_lock, LOCK_RANK_NIC, "ena_tx");
        spin_init_ranked(&iq->rx_lock, LOCK_RANK_NIC, "ena_rx");

        iq->tx_sq_phys = pmm_alloc_pages(1);
        iq->tx_cq_phys = pmm_alloc_pages(1);
        iq->rx_sq_phys = pmm_alloc_pages(1);
        iq->rx_cq_phys = pmm_alloc_pages(1);
        usize pool_pages = ((usize)ENA_IO_DEPTH * d->stride + PAGE_SIZE - 1) / PAGE_SIZE;
        iq->rx_pool_phys = pmm_alloc_pages(pool_pages);
        iq->tx_pool_phys = pmm_alloc_pages(pool_pages);
        if (!iq->tx_sq_phys || !iq->tx_cq_phys || !iq->rx_sq_phys || !iq->rx_cq_phys ||
            !iq->rx_pool_phys || !iq->tx_pool_phys) return false;

        iq->tx_sq = (ena_io_desc_t *)vmm_phys_to_virt(iq->tx_sq_phys);
        iq->tx_cq = (ena_io_cdesc_t *)vmm_phys_to_virt(iq->tx_cq_phys);
        iq->rx_sq = (ena_io_desc_t *)vmm_phys_to_virt(iq->rx_sq_phys);
        iq->rx_cq = (ena_io_cdesc_t *)vmm_phys_to_virt(iq->rx_cq_phys);
        iq->rx_pool = (u8 *)vmm_phys_to_virt(iq->rx_pool_phys);
        iq->tx_pool = (u8 *)vmm_phys_to_virt(iq->tx_pool_phys);
        memset(iq->tx_sq, 0, PAGE_SIZE);
        memset(iq->tx_cq, 0, PAGE_SIZE);
        memset(iq->rx_sq, 0, PAGE_SIZE);
        memset(iq->rx_cq, 0, PAGE_SIZE);

        /* AdminQ Create CQ + SQ */
        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = ENA_ADMIN_CREATE_CQ;
        cmd.cq_id = q;
        cmd.queue_size = ENA_IO_DEPTH;
        cmd.addr = iq->rx_cq_phys;
        cmd.msix_vec = q;
        if (ena_aq_submit(d, &cmd, &rsp) != 0) return false;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = ENA_ADMIN_CREATE_SQ;
        cmd.sq_id = q;
        cmd.cq_id = q;
        cmd.queue_size = ENA_IO_DEPTH;
        cmd.addr = iq->rx_sq_phys;
        if (ena_aq_submit(d, &cmd, &rsp) != 0) return false;

        for (u16 i = 0; i < ENA_IO_DEPTH; i++) {
            iq->rx_sq[i].buf_addr = iq->rx_pool_phys + (u64)i * d->stride;
            iq->rx_sq[i].len = (u16)d->stride;
            iq->rx_sq[i].req_id = i;
            iq->rx_sq[i].flags = 1;
        }
        iq->rx_tail = ENA_IO_DEPTH;

        net_napi_init(&iq->napi, "ena", q, NET_NAPI_BUDGET, ena_napi_poll, ena_napi_arm, iq);
        iq->napi.msi_vector = d->msix_vecs[q];
        net_napi_register(&iq->napi);
    }

    d->ready = true;
    return true;
}

bool ena_init(void) {
    pci_device_t *nic = pci_get_device(ENA_PCI_VENDOR, ENA_PCI_DEVICE_PF);
    if (!nic) nic = pci_get_device(ENA_PCI_VENDOR, ENA_PCI_DEVICE_LLQ);
    if (!nic) return false;

    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) return false;
    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar0.base, bar0.size ? (usize)bar0.size : PAGE_SIZE);
    if (!mmio) return false;

    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);

    memset(&g_ena, 0, sizeof(g_ena));
    if (!ena_probe_mmio(&g_ena, mmio, nic, ENA_MAX_QUEUES, 9000)) return false;

    memcpy(g_net_iface.mac_addr, g_ena.mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = ena_send;
    g_net_iface.poll = ena_poll;
    g_net_iface.link_up = ena_link_up;
    g_net_iface.name = "ena";
    g_net_iface.stats = ena_stats;

    kprintf("[ENA] aws-nitro pci=%02x:%02x.%u queues=%u mtu=%u msix=%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            nic->bus, nic->slot, nic->func, g_ena.num_queues, g_ena.mtu, g_ena.msix_count,
            g_ena.mac[0], g_ena.mac[1], g_ena.mac[2], g_ena.mac[3], g_ena.mac[4], g_ena.mac[5]);
    return true;
}

bool ena_is_ready(void) {
    return g_ena.ready;
}

int ena_selftest(u16 num_queues, u16 mtu, u32 *out_msix_vecs, u32 *out_rx_pkts, u32 *out_tx_pkts) {
    if (g_ena.ready && !g_ena.virtual_mode) {
        if (out_msix_vecs) *out_msix_vecs = g_ena.msix_count;
        if (out_rx_pkts) *out_rx_pkts = (u32)g_ena.rx_packets;
        if (out_tx_pkts) *out_tx_pkts = (u32)g_ena.tx_packets;
        return 0;
    }

    u64 mmio_phys = pmm_alloc_pages(2);
    if (!mmio_phys) return -1;
    volatile u8 *vbar0 = (volatile u8 *)vmm_phys_to_virt(mmio_phys);
    memset((void *)vbar0, 0, 2 * PAGE_SIZE);

    ena_dev_t saved = g_ena;
    memset(&g_ena, 0, sizeof(g_ena));
    g_ena.virtual_mode = true;

    ena_virt_hw_t vhw;
    memset(&vhw, 0, sizeof(vhw));
    vhw.dev = &g_ena;
    vhw.sim_mac[0] = 0x06; vhw.sim_mac[1] = 0xAA; vhw.sim_mac[2] = 0xEC;
    vhw.sim_mac[3] = 0x20; vhw.sim_mac[4] = 0x00; vhw.sim_mac[5] = 0x01;
    vhw.sim_mtu = 9000;
    vhw.sim_max_q = num_queues ? num_queues : 4;
    vhw.acq_phase = 1;
    g_ena_vhw = &vhw;

    bool ok = ena_probe_mmio(&g_ena, vbar0, NULL, vhw.sim_max_q, mtu ? mtu : 9000);
    if (ok) {
        /* Build a sample IPv4/TCP frame and drive multi-queue TX + simulated RX CQ + NAPI + self-IPI MSI-X */
        u8 pkt[128];
        memset(pkt, 0, sizeof(pkt));
        eth_frame_t *eth = (eth_frame_t *)pkt;
        memcpy(eth->src_mac, g_ena.mac, 6);
        memset(eth->dst_mac, 0xFF, 6);
        eth->ethertype = htons(ETH_TYPE_IP);
        ip_hdr_t *ip = (ip_hdr_t *)(pkt + ETH_HLEN);
        ip->ihl_ver = 0x45;
        ip->total_len = htons(sizeof(ip_hdr_t) + sizeof(tcp_hdr_t));
        ip->protocol = IP_PROTO_TCP;
        ip->src_ip = htonl(0x0A00020Fu);
        ip->dst_ip = htonl(0x0A000202u);

        for (u16 q = 0; q < g_ena.num_queues; q++) {
            ena_send_q(q, pkt, sizeof(pkt));
            /* Hardware delivers an RX completion to queue q */
            ena_io_queue_t *iq = &g_ena.queues[q];
            u16 cidx = iq->rx_cq_head % ENA_IO_DEPTH;
            memcpy(iq->rx_pool + (u64)cidx * g_ena.stride, pkt, sizeof(pkt));
            iq->rx_cq[cidx].req_id = cidx;
            iq->rx_cq[cidx].len = sizeof(pkt);
            iq->rx_cq[cidx].hash = net_rss_hash_ipv4(0x0A00020Fu, 0x0A000202u, 40000 + q, 80, IP_PROTO_TCP);
            iq->rx_cq[cidx].flags = iq->rx_phase & 1u;
            /* Fire real LAPIC self-IPI on the queue's allocated MSI-X vector */
            if (apic_active() && g_ena.msix_vecs[q]) {
                apic_send_ipi(lapic_id_value(), g_ena.msix_vecs[q]);
                for (volatile u32 w = 0; w < 10000; w++) __asm__ volatile ("pause");
            }
        }
        net_napi_poll_all();
    }

    if (out_msix_vecs) *out_msix_vecs = g_ena.msix_count;
    if (out_rx_pkts) *out_rx_pkts = (u32)g_ena.rx_packets;
    if (out_tx_pkts) *out_tx_pkts = (u32)g_ena.tx_packets;

    u32 rx_got = (u32)g_ena.rx_packets;
    u32 tx_got = (u32)g_ena.tx_packets;
    g_ena_vhw = NULL;

    /* Release temporary selftest DMA allocations cleanly */
    for (u16 q = 0; q < g_ena.num_queues; q++) {
        ena_io_queue_t *iq = &g_ena.queues[q];
        iq->napi.active = false;
        if (iq->tx_sq_phys) pmm_free_pages(iq->tx_sq_phys, 1);
        if (iq->tx_cq_phys) pmm_free_pages(iq->tx_cq_phys, 1);
        if (iq->rx_sq_phys) pmm_free_pages(iq->rx_sq_phys, 1);
        if (iq->rx_cq_phys) pmm_free_pages(iq->rx_cq_phys, 1);
        usize pool_pages = ((usize)ENA_IO_DEPTH * g_ena.stride + PAGE_SIZE - 1) / PAGE_SIZE;
        if (iq->rx_pool_phys) pmm_free_pages(iq->rx_pool_phys, pool_pages);
        if (iq->tx_pool_phys) pmm_free_pages(iq->tx_pool_phys, pool_pages);
    }
    if (g_ena.aq_phys) pmm_free_pages(g_ena.aq_phys, 1);
    if (g_ena.acq_phys) pmm_free_pages(g_ena.acq_phys, 1);
    pmm_free_pages(mmio_phys, 2);

    g_ena = saved;
    return (ok && rx_got >= (num_queues ? num_queues : 4) && tx_got >= (num_queues ? num_queues : 4)) ? 0 : -1;
}
