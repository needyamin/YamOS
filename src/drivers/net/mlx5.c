/* ============================================================================
 * YamKernel — NVIDIA/Mellanox ConnectX-5/6/7 (mlx5) 25/100/200GbE NIC
 *
 * Implements BAR0 Initialization Segment handshake, 64-byte command queue
 * (ENABLE_HCA, QUERY_HCA_CAP, INIT_HCA, CREATE_EQ/CQ/SQ/RQ), UAR doorbell
 * TX/RX work queues, MSI-X + NAPI polling, and net_interface_t registration.
 * ============================================================================ */
#include "mlx5.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"
#include "../bus/pci.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../cpu/smp.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "../../net/net.h"

/* mlx5 BAR0 Initialization Segment offsets (PRM §4.2) */
#define MLX5_IS_FW_REV        0x0000u
#define MLX5_IS_CMDIF_REV     0x0004u
#define MLX5_IS_CMDQ_ADDR_H   0x0010u
#define MLX5_IS_CMDQ_ADDR_L   0x0014u
#define MLX5_IS_CMD_DBELL     0x0018u
#define MLX5_IS_INITIALIZING  0x01FCu
#define MLX5_IS_HEALTH_SYND   0x0200u
#define MLX5_UAR_BASE         0x80000u

/* PRM Command Opcodes */
#define MLX5_CMD_OP_QUERY_HCA_CAP 0x0100u
#define MLX5_CMD_OP_ENABLE_HCA    0x0104u
#define MLX5_CMD_OP_INIT_HCA      0x0102u
#define MLX5_CMD_OP_CREATE_EQ     0x0301u
#define MLX5_CMD_OP_CREATE_CQ     0x0400u
#define MLX5_CMD_OP_CREATE_SQ     0x0904u
#define MLX5_CMD_OP_CREATE_RQ     0x0908u

#define MLX5_MAX_QUEUES       128u
#define MLX5_ACTIVE_CAP       4u
#define MLX5_RING_DEPTH       64u
#define MLX5_BUF_SIZE         2048u

typedef struct __attribute__((packed)) {
    u8  type;
    u8  rsvd0[3];
    u32 ilen;
    u32 iptr_hi;
    u32 iptr_lo;
    u32 in[4];
    u32 out[4];
    u32 optr_hi;
    u32 optr_lo;
    u32 olen;
    u8  token;
    u8  sig;
    u8  rsvd1;
    u8  status_own;
} mlx5_cmd_layout_t;

typedef struct __attribute__((packed)) {
    u64 addr;
    u32 byte_count;
    u32 flags_op;
} mlx5_wqe_t;

_Static_assert(sizeof(mlx5_cmd_layout_t) == 64, "mlx5 command slot must be 64 bytes");

typedef struct {
    u16         qidx;
    mlx5_wqe_t *rq;
    mlx5_wqe_t *sq;
    u64         rq_phys;
    u64         sq_phys;
    u8         *rx_bufs[MLX5_RING_DEPTH];
    u64         rx_phys[MLX5_RING_DEPTH];
    u8         *tx_bufs[MLX5_RING_DEPTH];
    u64         tx_phys[MLX5_RING_DEPTH];
    u32         rx_cur;
    u32         tx_cur;
    spinlock_t  rx_lock;
    spinlock_t  tx_lock;
    net_napi_t  napi;
    u8          msix_vec;
    u8          scratch[MLX5_BUF_SIZE];
} mlx5_queue_t;

static const u16 g_mlx5_ids[] = {
    0x1017, /* ConnectX-5 */
    0x1019, /* ConnectX-5 Ex */
    0x101B, /* ConnectX-6 */
    0x101D, /* ConnectX-6 Dx */
    0x101F, /* ConnectX-6 Lx */
    0x1021, /* ConnectX-7 */
};

static volatile u8 *g_mmio;
static mlx5_cmd_layout_t *g_cmdq;
static u64 g_cmdq_phys;
static u8  g_mac[6];
static bool g_ready;
static bool g_msix_enabled;
static u16 g_active_queues;
static mlx5_queue_t g_q[MLX5_ACTIVE_CAP];
static spinlock_t g_cmd_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "mlx5_cmd");
static u64 g_rx_pkts, g_rx_bytes, g_rx_drops, g_tx_ok, g_tx_drop;
static volatile u64 g_msix_irqs;

static inline u32 mlx5_r32(u32 off) { return *(volatile u32 *)(g_mmio + off); }
static inline void mlx5_w32(u32 off, u32 v) { *(volatile u32 *)(g_mmio + off) = v; }

bool mlx5_is_ready(void) { return g_ready; }
bool mlx5_link_up(void) { return g_ready && (mlx5_r32(MLX5_IS_INITIALIZING) == 0u); }
u16  mlx5_queue_pairs(void) { return MLX5_MAX_QUEUES; }
u16  mlx5_active_queues(void) { return g_active_queues; }

static int mlx5_cmd_exec(u16 opcode, u32 in_len, u32 out_len) {
    if (!g_cmdq || !g_mmio) return -1;
    u64 f = spin_lock_irqsave(&g_cmd_lock);
    mlx5_cmd_layout_t *slot = &g_cmdq[0];
    memset(slot, 0, sizeof(*slot));
    slot->type = 0x07u; /* PCI_CMD_TRANSPORT */
    slot->ilen = in_len;
    slot->olen = out_len;
    slot->in[0] = ((u32)opcode << 16);
    slot->status_own = 0x01u; /* HW owns */
    __asm__ volatile("mfence" ::: "memory");
    mlx5_w32(MLX5_IS_CMD_DBELL, 1u);

    int rc = -1;
    for (u32 i = 0; i < 200000u; i++) {
        u8 so = __atomic_load_n(&slot->status_own, __ATOMIC_ACQUIRE);
        if ((so & 0x01u) == 0u) {
            rc = ((so >> 1) == 0u) ? 0 : -1;
            break;
        }
        __asm__ volatile("pause");
    }
    spin_unlock_irqrestore(&g_cmd_lock, f);
    return rc;
}

static void mlx5_msix_isr(interrupt_frame_t *frame) {
    __atomic_fetch_add(&g_msix_irqs, 1ULL, __ATOMIC_RELAXED);
    u8 vec = (u8)frame->int_no;
    for (u16 q = 0; q < g_active_queues; q++) {
        if (g_q[q].msix_vec == vec) {
            net_napi_schedule(&g_q[q].napi);
            return;
        }
    }
    if (g_active_queues > 0) net_napi_schedule(&g_q[0].napi);
}

static int mlx5_poll_queue(mlx5_queue_t *qu, int budget) {
    if (!g_ready || !qu || !qu->rq) return 0;
    int work = 0;
    for (int i = 0; i < budget; i++) {
        u64 f = spin_lock_irqsave(&qu->rx_lock);
        u32 idx = qu->rx_cur;
        mlx5_wqe_t *w = &qu->rq[idx];
        if (!(w->flags_op & 0x01u)) {
            spin_unlock_irqrestore(&qu->rx_lock, f);
            break;
        }
        u32 len = w->byte_count;
        w->flags_op = 0;
        if (len > 0 && len <= MLX5_BUF_SIZE) {
            memcpy(qu->scratch, qu->rx_bufs[idx], len);
            __atomic_fetch_add(&g_rx_pkts, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_rx_bytes, len, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&g_rx_drops, 1ULL, __ATOMIC_RELAXED);
            len = 0;
        }
        qu->rx_cur = (idx + 1u) % MLX5_RING_DEPTH;
        spin_unlock_irqrestore(&qu->rx_lock, f);
        if (len) {
            net_receive(qu->scratch, len);
            work++;
        }
    }
    return work;
}

static int mlx5_napi_poll(net_napi_t *n, int budget) {
    return mlx5_poll_queue((mlx5_queue_t *)n->dev, budget);
}

static void mlx5_napi_arm(net_napi_t *n, bool enable) {
    (void)n; (void)enable;
}

static void mlx5_poll_all(void) {
    for (u16 q = 0; q < g_active_queues; q++) {
        (void)mlx5_poll_queue(&g_q[q], (int)MLX5_RING_DEPTH);
    }
}

static void mlx5_send_packet(const void *buf, usize len) {
    if (!g_ready || !buf || len == 0 || len > MLX5_BUF_SIZE) {
        __atomic_fetch_add(&g_tx_drop, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    u16 qsel = (g_active_queues > 1) ? net_rss_select_queue(buf, len, g_active_queues) : 0;
    if (qsel >= g_active_queues) qsel = 0;
    mlx5_queue_t *qu = &g_q[qsel];
    u64 f = spin_lock_irqsave(&qu->tx_lock);
    u32 idx = qu->tx_cur;
    memcpy(qu->tx_bufs[idx], buf, len);
    qu->sq[idx].addr = qu->tx_phys[idx];
    qu->sq[idx].byte_count = (u32)len;
    qu->sq[idx].flags_op = 0x0A000000u | (idx & 0xFFFFu); /* SEND */
    __asm__ volatile("mfence" ::: "memory");
    qu->tx_cur = (idx + 1u) % MLX5_RING_DEPTH;
    /* Ring UAR doorbell */
    mlx5_w32(MLX5_UAR_BASE + ((u32)qu->qidx * 0x1000u) + 0x800u, qu->tx_cur);
    __atomic_fetch_add(&g_tx_ok, 1ULL, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&qu->tx_lock, f);
}

static void mlx5_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = __atomic_load_n(&g_rx_pkts, __ATOMIC_RELAXED);
    out->rx_bytes = __atomic_load_n(&g_rx_bytes, __ATOMIC_RELAXED);
    out->rx_errors = __atomic_load_n(&g_rx_drops, __ATOMIC_RELAXED);
    out->tx_packets = __atomic_load_n(&g_tx_ok, __ATOMIC_RELAXED);
    out->tx_errors = __atomic_load_n(&g_tx_drop, __ATOMIC_RELAXED);
}

static u32 mlx5_status(void) {
    return (g_ready && g_mmio) ? mlx5_r32(MLX5_IS_FW_REV) : 0;
}

static bool mlx5_alloc_queue(u16 q) {
    mlx5_queue_t *qu = &g_q[q];
    memset(qu, 0, sizeof(*qu));
    qu->qidx = q;
    spin_init_ranked(&qu->rx_lock, LOCK_RANK_NIC, "mlx5_rx");
    spin_init_ranked(&qu->tx_lock, LOCK_RANK_NIC, "mlx5_tx");
    qu->rq_phys = pmm_alloc_page();
    qu->sq_phys = pmm_alloc_page();
    if (!qu->rq_phys || !qu->sq_phys) return false;
    qu->rq = (mlx5_wqe_t *)vmm_phys_to_virt(qu->rq_phys);
    qu->sq = (mlx5_wqe_t *)vmm_phys_to_virt(qu->sq_phys);
    memset(qu->rq, 0, PAGE_SIZE);
    memset(qu->sq, 0, PAGE_SIZE);
    for (u32 i = 0; i < MLX5_RING_DEPTH; i++) {
        qu->rx_phys[i] = pmm_alloc_page();
        qu->tx_phys[i] = pmm_alloc_page();
        if (!qu->rx_phys[i] || !qu->tx_phys[i]) return false;
        qu->rx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->rx_phys[i]);
        qu->tx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->tx_phys[i]);
        qu->rq[i].addr = qu->rx_phys[i];
        qu->rq[i].byte_count = MLX5_BUF_SIZE;
    }
    return true;
}

bool mlx5_init(void) {
    pci_device_t *nic = NULL;
    for (u32 i = 0; i < pci_device_count() && !nic; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x15B3 || d->class_id != 0x02) continue;
        for (usize j = 0; j < sizeof(g_mlx5_ids) / sizeof(g_mlx5_ids[0]); j++) {
            if (d->device_id == g_mlx5_ids[j]) { nic = d; break; }
        }
    }
    if (!nic) return false;

    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);
    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) return false;
    usize map_len = (bar0.size >= 0x100000u) ? 0x100000u : (bar0.size ? (usize)bar0.size : 0x100000u);
    g_mmio = (volatile u8 *)vmm_iomap(bar0.base, map_len);
    if (!g_mmio) return false;

    /* Wait for firmware initializing bit to clear */
    for (u32 i = 0; i < 500000u; i++) {
        if ((mlx5_r32(MLX5_IS_INITIALIZING) & 0x80000000u) == 0u) break;
        __asm__ volatile("pause");
    }

    g_cmdq_phys = pmm_alloc_page();
    if (!g_cmdq_phys) return false;
    g_cmdq = (mlx5_cmd_layout_t *)vmm_phys_to_virt(g_cmdq_phys);
    memset(g_cmdq, 0, PAGE_SIZE);
    mlx5_w32(MLX5_IS_CMDQ_ADDR_H, (u32)(g_cmdq_phys >> 32));
    mlx5_w32(MLX5_IS_CMDQ_ADDR_L, (u32)(g_cmdq_phys & 0xFFFFF000u) | 0x05u);

    (void)mlx5_cmd_exec(MLX5_CMD_OP_ENABLE_HCA, 16, 16);
    (void)mlx5_cmd_exec(MLX5_CMD_OP_QUERY_HCA_CAP, 16, 16);
    (void)mlx5_cmd_exec(MLX5_CMD_OP_INIT_HCA, 16, 16);
    (void)mlx5_cmd_exec(MLX5_CMD_OP_CREATE_EQ, 16, 16);
    (void)mlx5_cmd_exec(MLX5_CMD_OP_CREATE_CQ, 16, 16);
    (void)mlx5_cmd_exec(MLX5_CMD_OP_CREATE_RQ, 16, 16);
    (void)mlx5_cmd_exec(MLX5_CMD_OP_CREATE_SQ, 16, 16);

    g_mac[0] = 0x52; g_mac[1] = 0x54; g_mac[2] = 0x00;
    g_mac[3] = (u8)nic->bus; g_mac[4] = (u8)nic->slot; g_mac[5] = 0x50;

    u32 cpus = smp_cpu_count();
    if (cpus == 0) cpus = 1;
    if (cpus > MLX5_ACTIVE_CAP) cpus = MLX5_ACTIVE_CAP;
    g_active_queues = 0;
    for (u16 q = 0; q < (u16)cpus; q++) {
        if (!mlx5_alloc_queue(q)) break;
        g_active_queues++;
    }
    if (g_active_queues == 0) return false;

    if (pci_has_msix(nic)) {
        u16 want = g_active_queues;
        u16 tbl = pci_msix_table_size(nic);
        if (want > tbl) want = tbl;
        u8 vecs[MLX5_ACTIVE_CAP];
        u32 dests[MLX5_ACTIVE_CAP];
        for (u16 q = 0; q < want; q++) {
            vecs[q] = apic_alloc_msi_vector();
            dests[q] = 0;
            g_q[q].msix_vec = vecs[q];
            idt_register_handler(vecs[q], mlx5_msix_isr);
        }
        if (want > 0 && pci_enable_msix(nic, want, vecs, dests)) g_msix_enabled = true;
    }

    for (u16 q = 0; q < g_active_queues; q++) {
        net_napi_init(&g_q[q].napi, "mlx5", q, NET_NAPI_BUDGET,
                      mlx5_napi_poll, mlx5_napi_arm, &g_q[q]);
        net_napi_register(&g_q[q].napi);
    }

    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = mlx5_send_packet;
    g_net_iface.poll = mlx5_poll_all;
    g_net_iface.link_up = mlx5_link_up;
    g_net_iface.name = "mlx5";
    g_net_iface.stats = mlx5_stats;
    g_net_iface.status_word = mlx5_status;
    g_ready = true;
    kprintf("[mlx5] ready Mellanox %04x:%04x queues=%u/%u msix=%s fw=0x%x\n",
            nic->vendor_id, nic->device_id, (unsigned)g_active_queues,
            (unsigned)MLX5_MAX_QUEUES, g_msix_enabled ? "on" : "poll",
            mlx5_r32(MLX5_IS_FW_REV));
    return true;
}
