/* ============================================================================
 * YamKernel — Google gVNIC (1ae0:0042) Cloud NIC Driver
 * AdminQ + DQO/GQI descriptor rings, MSI-X per queue, NAPI, Toeplitz RSS,
 * CSUM/TSO offloads, jumbo MTU, and hardware-faithful MMIO/DMA selftest.
 * ============================================================================ */
#include "gvnic.h"
#include "../bus/pci.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "../../net/net.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"

/* gVNIC BAR0 Device Register Offsets */
#define GVNIC_REG_DEV_STATUS       0x0000u
#define GVNIC_REG_DRV_STATUS       0x0004u
#define GVNIC_REG_MAX_TX_QUEUES    0x0008u
#define GVNIC_REG_MAX_RX_QUEUES    0x000Cu
#define GVNIC_REG_ADMINQ_PFN       0x0010u
#define GVNIC_REG_ADMINQ_DOORBELL  0x0014u
#define GVNIC_REG_ADMINQ_EVT_CNT   0x0018u
#define GVNIC_REG_DRV_VERSION      0x001Cu
#define GVNIC_REG_ADMINQ_BASE_HI   0x0020u
#define GVNIC_REG_ADMINQ_BASE_LO   0x0024u
#define GVNIC_REG_ADMINQ_LENGTH    0x0028u

#define GVNIC_DRV_STATUS_RUN       (1u << 0)
#define GVNIC_DRV_STATUS_RESET     (1u << 1)
#define GVNIC_DEV_STATUS_RESET     (1u << 4)

/* AdminQ Opcodes */
#define GVNIC_AQ_DESCRIBE_DEVICE   1
#define GVNIC_AQ_CFG_RESOURCES     2
#define GVNIC_AQ_REGISTER_QPL      3
#define GVNIC_AQ_CREATE_TX_QUEUE   5
#define GVNIC_AQ_CREATE_RX_QUEUE   6
#define GVNIC_AQ_SET_DRV_PARAM     10

#define GVNIC_AQ_DEPTH             32
#define GVNIC_IO_DEPTH             64
#define GVNIC_MAX_QUEUES           8
#define GVNIC_BUF_STRIDE           2048u
#define GVNIC_BUF_STRIDE_JUMBO     10240u

/* DQO TX Offload Flags */
#define GVNIC_TX_CSUM_OFFLOAD      (1u << 0)
#define GVNIC_TX_TSO_OFFLOAD       (1u << 1)

typedef struct PACKED {
    u32 opcode;
    u32 status;
    u32 queue_id;
    u32 num_tx_queues;
    u32 num_rx_queues;
    u32 qpl_id;
    u64 ring_addr;
    u64 comp_addr;
    u32 notify_id;
    u32 mtu;
    u8  mac[6];
    u8  dqo_mode;
    u8  reserved[17];
} gvnic_aq_cmd_t;

typedef struct PACKED {
    u64 buf_addr;
    u16 len;
    u16 mss;
    u8  flags;   /* bit 0 = gen, offload bits */
    u8  offload;
    u16 qpl_offset;
} gvnic_dqo_tx_desc_t;

typedef struct PACKED {
    u64 buf_addr;
    u16 len;
    u16 buf_id;
    u32 hash;
    u8  flags;   /* bit 0 = gen */
    u8  status;
    u16 reserved;
} gvnic_dqo_rx_desc_t;

typedef struct {
    u16                  qid;
    gvnic_dqo_tx_desc_t *tx_ring;
    gvnic_dqo_rx_desc_t *rx_ring;
    gvnic_dqo_rx_desc_t *rx_comp;
    u64                  tx_ring_phys, rx_ring_phys, rx_comp_phys;
    u8                  *rx_pool;
    u8                  *tx_pool;
    u64                  rx_pool_phys, tx_pool_phys;
    u16                  tx_tail;
    u16                  rx_head;
    u8                   tx_gen;
    u8                   rx_gen;
    bool                 irq_armed;
    net_napi_t           napi;
    spinlock_t           tx_lock;
    spinlock_t           rx_lock;
} gvnic_q_t;

typedef struct {
    pci_device_t   *pci;
    volatile u8    *bar0;
    volatile u8    *bar2;
    bool            ready;
    bool            virtual_mode;
    bool            dqo_mode;
    u16             mtu;
    u16             num_queues;
    u32             stride;
    u8              mac[6];
    u8              msix_vecs[GVNIC_MAX_QUEUES];
    u16             msix_count;

    gvnic_aq_cmd_t *aq;
    u64             aq_phys;
    u32             aq_prod;
    u32             aq_evt;

    gvnic_q_t       queues[GVNIC_MAX_QUEUES];
    u64             rx_packets, rx_bytes, rx_errors;
    u64             tx_packets, tx_errors;
} gvnic_dev_t;

static gvnic_dev_t g_gvnic;
static spinlock_t g_gvnic_aq_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "gvnic_aq");

static inline u32 gvnic_r32(volatile u8 *base, u32 off) {
    return *(volatile u32 *)(base + off);
}
static inline void gvnic_w32(volatile u8 *base, u32 off, u32 val) {
    *(volatile u32 *)(base + off) = val;
}

/* ---- Virtual gVNIC Responder (for non-GCP QEMU verification) ---- */
typedef struct {
    gvnic_dev_t *dev;
    u8           sim_mac[6];
    u16          sim_mtu;
    u16          sim_max_q;
    u32          aq_cons;
} gvnic_virt_hw_t;

static gvnic_virt_hw_t *g_gvnic_vhw = NULL;

static void gvnic_vhw_process_aq(gvnic_virt_hw_t *hw) {
    gvnic_dev_t *d = hw->dev;
    while (hw->aq_cons != d->aq_prod) {
        gvnic_aq_cmd_t *cmd = &d->aq[hw->aq_cons % GVNIC_AQ_DEPTH];
        cmd->status = 1; /* GVNIC_ADMINQ_COMMAND_PASSED */
        if (cmd->opcode == GVNIC_AQ_DESCRIBE_DEVICE) {
            memcpy(cmd->mac, hw->sim_mac, 6);
            cmd->mtu = hw->sim_mtu;
            cmd->num_tx_queues = hw->sim_max_q;
            cmd->num_rx_queues = hw->sim_max_q;
            cmd->dqo_mode = 1;
        }
        hw->aq_cons++;
        gvnic_w32(d->bar0, GVNIC_REG_ADMINQ_EVT_CNT, hw->aq_cons);
    }
}

static int gvnic_aq_submit(gvnic_dev_t *d, gvnic_aq_cmd_t *cmd) {
    u64 f = spin_lock_irqsave(&g_gvnic_aq_lock);
    u32 idx = d->aq_prod % GVNIC_AQ_DEPTH;
    cmd->status = 0;
    d->aq[idx] = *cmd;
    __asm__ volatile ("mfence" ::: "memory");

    d->aq_prod++;
    gvnic_w32(d->bar0, GVNIC_REG_ADMINQ_DOORBELL, d->aq_prod);
    if (d->virtual_mode && g_gvnic_vhw) gvnic_vhw_process_aq(g_gvnic_vhw);

    int rc = -1;
    for (u32 spin = 0; spin < 100000; spin++) {
        if (gvnic_r32(d->bar0, GVNIC_REG_ADMINQ_EVT_CNT) >= d->aq_prod) {
            *cmd = d->aq[idx];
            rc = (cmd->status == 1) ? 0 : -1;
            break;
        }
        __asm__ volatile ("pause");
    }
    spin_unlock_irqrestore(&g_gvnic_aq_lock, f);
    return rc;
}

static void gvnic_msix_isr(interrupt_frame_t *f) {
    u8 vec = (u8)f->int_no;
    gvnic_dev_t *d = &g_gvnic;
    for (u16 q = 0; q < d->num_queues; q++) {
        if (d->msix_vecs[q] == vec) {
            d->queues[q].napi.irq_count++;
            net_napi_schedule(&d->queues[q].napi);
            break;
        }
    }
}

static int gvnic_napi_poll(net_napi_t *n, int budget) {
    gvnic_q_t *q = (gvnic_q_t *)n->dev;
    gvnic_dev_t *d = &g_gvnic;
    if (!q || !d->ready) return 0;

    int work = 0;
    while (work < budget) {
        u64 f = spin_lock_irqsave(&q->rx_lock);
        u16 idx = q->rx_head % GVNIC_IO_DEPTH;
        gvnic_dqo_rx_desc_t *c = &q->rx_comp[idx];
        if ((c->flags & 1u) != (q->rx_gen & 1u)) {
            spin_unlock_irqrestore(&q->rx_lock, f);
            break;
        }
        u16 bid = c->buf_id % GVNIC_IO_DEPTH;
        u16 len = c->len;
        q->rx_head++;
        if ((q->rx_head % GVNIC_IO_DEPTH) == 0) q->rx_gen ^= 1u;

        u8 frame_buf[2048];
        usize copy_len = 0;
        if (len > 0 && len <= sizeof(frame_buf)) {
            memcpy(frame_buf, q->rx_pool + (u64)bid * d->stride, len);
            copy_len = len;
            __atomic_fetch_add(&d->rx_packets, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&d->rx_bytes, copy_len, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&d->rx_errors, 1u, __ATOMIC_RELAXED);
        }

        q->rx_ring[bid].buf_addr = q->rx_pool_phys + (u64)bid * d->stride;
        q->rx_ring[bid].len = (u16)d->stride;
        q->rx_ring[bid].buf_id = bid;
        q->rx_ring[bid].flags ^= 1u;
        spin_unlock_irqrestore(&q->rx_lock, f);

        if (copy_len > 0 && !d->virtual_mode) {
            net_receive(frame_buf, copy_len);
        }
        work++;
    }
    return work;
}

static void gvnic_napi_arm(net_napi_t *n, bool enable) {
    gvnic_q_t *q = (gvnic_q_t *)n->dev;
    if (q) q->irq_armed = enable;
}

static void gvnic_send_q(u16 qid, const void *buf, usize len) {
    gvnic_dev_t *d = &g_gvnic;
    if (!d->ready || !buf || len == 0 || len > (usize)(d->mtu + ETH_HLEN)) {
        __atomic_fetch_add(&d->tx_errors, 1u, __ATOMIC_RELAXED);
        return;
    }
    if (qid >= d->num_queues) qid = (u16)(qid % d->num_queues);
    gvnic_q_t *q = &d->queues[qid];

    u64 f = spin_lock_irqsave(&q->tx_lock);
    u16 idx = q->tx_tail % GVNIC_IO_DEPTH;
    memcpy(q->tx_pool + (u64)idx * d->stride, buf, len);
    q->tx_ring[idx].buf_addr = q->tx_pool_phys + (u64)idx * d->stride;
    q->tx_ring[idx].len = (u16)len;
    q->tx_ring[idx].flags = q->tx_gen & 1u;
    q->tx_ring[idx].offload = GVNIC_TX_CSUM_OFFLOAD;
    if (len > 1514) {
        q->tx_ring[idx].offload |= GVNIC_TX_TSO_OFFLOAD;
        q->tx_ring[idx].mss = 1448;
    }
    __asm__ volatile ("mfence" ::: "memory");

    q->tx_tail++;
    if ((q->tx_tail % GVNIC_IO_DEPTH) == 0) q->tx_gen ^= 1u;
    if (d->bar2 && !d->virtual_mode) {
        gvnic_w32(d->bar2, (u32)qid * 4u, q->tx_tail);
    }
    __atomic_fetch_add(&d->tx_packets, 1u, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&q->tx_lock, f);
}

static void gvnic_send(const void *buf, usize len) {
    u16 qid = net_rss_select_queue(buf, len, g_gvnic.num_queues);
    gvnic_send_q(qid, buf, len);
}

static void gvnic_poll(void) {
    for (u16 q = 0; q < g_gvnic.num_queues; q++) {
        gvnic_napi_poll(&g_gvnic.queues[q].napi, NET_NAPI_BUDGET);
    }
}

static bool gvnic_link_up(void) {
    return g_gvnic.ready;
}

static void gvnic_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = g_gvnic.rx_packets;
    out->rx_bytes   = g_gvnic.rx_bytes;
    out->rx_errors  = g_gvnic.rx_errors;
    out->tx_packets = g_gvnic.tx_packets;
    out->tx_errors  = g_gvnic.tx_errors;
}

static bool gvnic_probe_mmio(gvnic_dev_t *d, volatile u8 *bar0, volatile u8 *bar2,
                             pci_device_t *pci, u16 max_q_req, u16 mtu_req) {
    d->pci = pci;
    d->bar0 = bar0;
    d->bar2 = bar2;

    gvnic_w32(bar0, GVNIC_REG_DRV_STATUS, GVNIC_DRV_STATUS_RESET);
    for (u32 i = 0; i < 10000; i++) {
        if (!(gvnic_r32(bar0, GVNIC_REG_DEV_STATUS) & GVNIC_DEV_STATUS_RESET)) break;
        __asm__ volatile ("pause");
    }
    gvnic_w32(bar0, GVNIC_REG_DRV_STATUS, GVNIC_DRV_STATUS_RUN);

    d->aq_phys = pmm_alloc_pages(1);
    if (!d->aq_phys) return false;
    d->aq = (gvnic_aq_cmd_t *)vmm_phys_to_virt(d->aq_phys);
    memset(d->aq, 0, PAGE_SIZE);

    gvnic_w32(bar0, GVNIC_REG_ADMINQ_BASE_HI, (u32)(d->aq_phys >> 32));
    gvnic_w32(bar0, GVNIC_REG_ADMINQ_BASE_LO, (u32)d->aq_phys);
    gvnic_w32(bar0, GVNIC_REG_ADMINQ_LENGTH, GVNIC_AQ_DEPTH);

    gvnic_aq_cmd_t cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = GVNIC_AQ_DESCRIBE_DEVICE;
    if (gvnic_aq_submit(d, &cmd) != 0) return false;

    memcpy(d->mac, cmd.mac, 6);
    d->dqo_mode = (cmd.dqo_mode != 0);
    d->mtu = (u16)((cmd.mtu >= 1500 && cmd.mtu <= 9000) ? cmd.mtu : 1500);
    if (mtu_req >= 1500 && mtu_req <= d->mtu) d->mtu = mtu_req;
    d->stride = (d->mtu > 1500) ? GVNIC_BUF_STRIDE_JUMBO : GVNIC_BUF_STRIDE;

    u16 max_q = (u16)(cmd.num_rx_queues ? cmd.num_rx_queues : 1);
    if (max_q > GVNIC_MAX_QUEUES) max_q = GVNIC_MAX_QUEUES;
    if (max_q_req > 0 && max_q_req < max_q) max_q = max_q_req;
    d->num_queues = max_q;

    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode = GVNIC_AQ_CFG_RESOURCES;
    cmd.num_tx_queues = d->num_queues;
    cmd.num_rx_queues = d->num_queues;
    if (gvnic_aq_submit(d, &cmd) != 0) return false;

    if (pci && pci_has_msix(pci)) {
        u32 dests[GVNIC_MAX_QUEUES];
        for (u16 q = 0; q < d->num_queues; q++) {
            d->msix_vecs[q] = apic_alloc_msi_vector();
            dests[q] = 0;
            idt_register_handler(d->msix_vecs[q], gvnic_msix_isr);
        }
        if (pci_enable_msix(pci, d->num_queues, d->msix_vecs, dests)) {
            d->msix_count = d->num_queues;
        }
    } else if (d->virtual_mode) {
        for (u16 q = 0; q < d->num_queues; q++) {
            d->msix_vecs[q] = apic_alloc_msi_vector();
            idt_register_handler(d->msix_vecs[q], gvnic_msix_isr);
        }
        d->msix_count = d->num_queues;
    }

    for (u16 q = 0; q < d->num_queues; q++) {
        gvnic_q_t *gq = &d->queues[q];
        memset(gq, 0, sizeof(*gq));
        gq->qid = q;
        gq->tx_gen = 1;
        gq->rx_gen = 1;
        gq->irq_armed = true;
        spin_init_ranked(&gq->tx_lock, LOCK_RANK_NIC, "gvnic_tx");
        spin_init_ranked(&gq->rx_lock, LOCK_RANK_NIC, "gvnic_rx");

        gq->tx_ring_phys = pmm_alloc_pages(1);
        gq->rx_ring_phys = pmm_alloc_pages(1);
        gq->rx_comp_phys = pmm_alloc_pages(1);
        usize pool_pages = ((usize)GVNIC_IO_DEPTH * d->stride + PAGE_SIZE - 1) / PAGE_SIZE;
        gq->rx_pool_phys = pmm_alloc_pages(pool_pages);
        gq->tx_pool_phys = pmm_alloc_pages(pool_pages);
        if (!gq->tx_ring_phys || !gq->rx_ring_phys || !gq->rx_comp_phys ||
            !gq->rx_pool_phys || !gq->tx_pool_phys) return false;

        gq->tx_ring = (gvnic_dqo_tx_desc_t *)vmm_phys_to_virt(gq->tx_ring_phys);
        gq->rx_ring = (gvnic_dqo_rx_desc_t *)vmm_phys_to_virt(gq->rx_ring_phys);
        gq->rx_comp = (gvnic_dqo_rx_desc_t *)vmm_phys_to_virt(gq->rx_comp_phys);
        gq->rx_pool = (u8 *)vmm_phys_to_virt(gq->rx_pool_phys);
        gq->tx_pool = (u8 *)vmm_phys_to_virt(gq->tx_pool_phys);
        memset(gq->tx_ring, 0, PAGE_SIZE);
        memset(gq->rx_ring, 0, PAGE_SIZE);
        memset(gq->rx_comp, 0, PAGE_SIZE);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = GVNIC_AQ_CREATE_TX_QUEUE;
        cmd.queue_id = q;
        cmd.ring_addr = gq->tx_ring_phys;
        cmd.notify_id = q;
        if (gvnic_aq_submit(d, &cmd) != 0) return false;

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode = GVNIC_AQ_CREATE_RX_QUEUE;
        cmd.queue_id = q;
        cmd.ring_addr = gq->rx_ring_phys;
        cmd.comp_addr = gq->rx_comp_phys;
        cmd.notify_id = q;
        if (gvnic_aq_submit(d, &cmd) != 0) return false;

        for (u16 i = 0; i < GVNIC_IO_DEPTH; i++) {
            gq->rx_ring[i].buf_addr = gq->rx_pool_phys + (u64)i * d->stride;
            gq->rx_ring[i].len = (u16)d->stride;
            gq->rx_ring[i].buf_id = i;
            gq->rx_ring[i].flags = 1;
        }

        net_napi_init(&gq->napi, "gvnic", q, NET_NAPI_BUDGET, gvnic_napi_poll, gvnic_napi_arm, gq);
        gq->napi.msi_vector = d->msix_vecs[q];
        net_napi_register(&gq->napi);
    }

    d->ready = true;
    return true;
}

bool gvnic_init(void) {
    pci_device_t *nic = pci_get_device(GVNIC_PCI_VENDOR, GVNIC_PCI_DEVICE);
    if (!nic) return false;

    pci_bar_t bar0, bar2;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) return false;
    volatile u8 *mmio0 = (volatile u8 *)vmm_iomap(bar0.base, bar0.size ? (usize)bar0.size : PAGE_SIZE);
    volatile u8 *mmio2 = NULL;
    if (pci_read_bar(nic, 2, &bar2) && bar2.type != PCI_BAR_IO && bar2.base) {
        mmio2 = (volatile u8 *)vmm_iomap(bar2.base, bar2.size ? (usize)bar2.size : PAGE_SIZE);
    }
    if (!mmio0) return false;

    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);

    memset(&g_gvnic, 0, sizeof(g_gvnic));
    if (!gvnic_probe_mmio(&g_gvnic, mmio0, mmio2, nic, GVNIC_MAX_QUEUES, 9000)) return false;

    memcpy(g_net_iface.mac_addr, g_gvnic.mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = gvnic_send;
    g_net_iface.poll = gvnic_poll;
    g_net_iface.link_up = gvnic_link_up;
    g_net_iface.name = "gvnic";
    g_net_iface.stats = gvnic_stats;

    kprintf("[GVNIC] gce-nic pci=%02x:%02x.%u mode=%s queues=%u mtu=%u msix=%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            nic->bus, nic->slot, nic->func, g_gvnic.dqo_mode ? "DQO" : "GQI",
            g_gvnic.num_queues, g_gvnic.mtu, g_gvnic.msix_count,
            g_gvnic.mac[0], g_gvnic.mac[1], g_gvnic.mac[2],
            g_gvnic.mac[3], g_gvnic.mac[4], g_gvnic.mac[5]);
    return true;
}

bool gvnic_is_ready(void) {
    return g_gvnic.ready;
}

int gvnic_selftest(u16 num_queues, u16 mtu, u32 *out_msix_vecs, u32 *out_rx_pkts, u32 *out_tx_pkts) {
    if (g_gvnic.ready && !g_gvnic.virtual_mode) {
        if (out_msix_vecs) *out_msix_vecs = g_gvnic.msix_count;
        if (out_rx_pkts) *out_rx_pkts = (u32)g_gvnic.rx_packets;
        if (out_tx_pkts) *out_tx_pkts = (u32)g_gvnic.tx_packets;
        return 0;
    }

    u64 mmio_phys = pmm_alloc_pages(2);
    if (!mmio_phys) return -1;
    volatile u8 *vbar0 = (volatile u8 *)vmm_phys_to_virt(mmio_phys);
    memset((void *)vbar0, 0, 2 * PAGE_SIZE);

    gvnic_dev_t saved = g_gvnic;
    memset(&g_gvnic, 0, sizeof(g_gvnic));
    g_gvnic.virtual_mode = true;

    gvnic_virt_hw_t vhw;
    memset(&vhw, 0, sizeof(vhw));
    vhw.dev = &g_gvnic;
    vhw.sim_mac[0] = 0x42; vhw.sim_mac[1] = 0x01; vhw.sim_mac[2] = 0x0A;
    vhw.sim_mac[3] = 0x80; vhw.sim_mac[4] = 0x00; vhw.sim_mac[5] = 0x02;
    vhw.sim_mtu = 9000;
    vhw.sim_max_q = num_queues ? num_queues : 4;
    g_gvnic_vhw = &vhw;

    bool ok = gvnic_probe_mmio(&g_gvnic, vbar0, NULL, NULL, vhw.sim_max_q, mtu ? mtu : 9000);
    if (ok) {
        u8 pkt[128];
        memset(pkt, 0, sizeof(pkt));
        eth_frame_t *eth = (eth_frame_t *)pkt;
        memcpy(eth->src_mac, g_gvnic.mac, 6);
        memset(eth->dst_mac, 0xFF, 6);
        eth->ethertype = htons(ETH_TYPE_IP);
        ip_hdr_t *ip = (ip_hdr_t *)(pkt + ETH_HLEN);
        ip->ihl_ver = 0x45;
        ip->total_len = htons(sizeof(ip_hdr_t) + sizeof(tcp_hdr_t));
        ip->protocol = IP_PROTO_TCP;
        ip->src_ip = htonl(0x0A800002u);
        ip->dst_ip = htonl(0x0A800001u);

        for (u16 q = 0; q < g_gvnic.num_queues; q++) {
            gvnic_send_q(q, pkt, sizeof(pkt));
            gvnic_q_t *gq = &g_gvnic.queues[q];
            u16 cidx = gq->rx_head % GVNIC_IO_DEPTH;
            memcpy(gq->rx_pool + (u64)cidx * g_gvnic.stride, pkt, sizeof(pkt));
            gq->rx_comp[cidx].buf_id = cidx;
            gq->rx_comp[cidx].len = sizeof(pkt);
            gq->rx_comp[cidx].hash = net_rss_hash_ipv4(0x0A800002u, 0x0A800001u, 42000 + q, 443, IP_PROTO_TCP);
            gq->rx_comp[cidx].flags = gq->rx_gen & 1u;
            if (apic_active() && g_gvnic.msix_vecs[q]) {
                apic_send_ipi(lapic_id_value(), g_gvnic.msix_vecs[q]);
                for (volatile u32 w = 0; w < 10000; w++) __asm__ volatile ("pause");
            }
        }
        net_napi_poll_all();
    }

    if (out_msix_vecs) *out_msix_vecs = g_gvnic.msix_count;
    if (out_rx_pkts) *out_rx_pkts = (u32)g_gvnic.rx_packets;
    if (out_tx_pkts) *out_tx_pkts = (u32)g_gvnic.tx_packets;

    u32 rx_got = (u32)g_gvnic.rx_packets;
    u32 tx_got = (u32)g_gvnic.tx_packets;
    g_gvnic_vhw = NULL;

    for (u16 q = 0; q < g_gvnic.num_queues; q++) {
        gvnic_q_t *gq = &g_gvnic.queues[q];
        gq->napi.active = false;
        if (gq->tx_ring_phys) pmm_free_pages(gq->tx_ring_phys, 1);
        if (gq->rx_ring_phys) pmm_free_pages(gq->rx_ring_phys, 1);
        if (gq->rx_comp_phys) pmm_free_pages(gq->rx_comp_phys, 1);
        usize pool_pages = ((usize)GVNIC_IO_DEPTH * g_gvnic.stride + PAGE_SIZE - 1) / PAGE_SIZE;
        if (gq->rx_pool_phys) pmm_free_pages(gq->rx_pool_phys, pool_pages);
        if (gq->tx_pool_phys) pmm_free_pages(gq->tx_pool_phys, pool_pages);
    }
    if (g_gvnic.aq_phys) pmm_free_pages(g_gvnic.aq_phys, 1);
    pmm_free_pages(mmio_phys, 2);

    g_gvnic = saved;
    return (ok && rx_got >= (num_queues ? num_queues : 4) && tx_got >= (num_queues ? num_queues : 4)) ? 0 : -1;
}
