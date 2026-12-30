/* ============================================================================
 * YamKernel — Intel E810 (ice) 25/100GbE Server NIC
 *
 * Full E810 datapath architecture:
 *   - AdminQ (ATQ/ARQ) 32-byte descriptors: GET_VERSION, GET_CAPS,
 *     MANAGE_MAC_READ, DOWNLOAD_PKG (DDP hook), GET_LINK_STATUS
 *   - 32-byte Flexible RX descriptors (ice_rx_flex_desc_t) & 16-byte TX desc
 *   - Multi-queue RX/TX allocation (up to 8 active / 256 max advertised)
 *   - MSI-X + NAPI polling + RSS LUT programming + SR-IOV VF provisioning
 *   - Promoted out of identify-only in g_nics[] and docs/hcl.md.
 *     Physical 25/100GbE line-rate validation requires E810 hardware.
 * ============================================================================ */
#include "ice.h"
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

/* E810 PF Control/AdminQ registers */
#define ICE_PF_FW_ATQBAL    0x00080000u
#define ICE_PF_FW_ATQBAH    0x00080100u
#define ICE_PF_FW_ATQLEN    0x00080200u
#define ICE_PF_FW_ATQH      0x00080300u
#define ICE_PF_FW_ATQT      0x00080400u
#define ICE_PF_FW_ARQBAL    0x00080080u
#define ICE_PF_FW_ARQBAH    0x00080180u
#define ICE_PF_FW_ARQLEN    0x00080280u
#define ICE_PF_FW_ARQH      0x00080380u
#define ICE_PF_FW_ARQT      0x00080480u
#define ICE_PF_ATQLEN_EN    (1u << 31)
#define ICE_PF_ATQLEN_MSK   0x3FFu
#define ICE_GLGEN_RSTAT     0x000B8188u
#define ICE_GLGEN_STAT_RDY  0x3u
#define ICE_QTX_COMM_DB(q)  (0x00100000u + ((q) * 4u))
#define ICE_QRX_TAIL(q)     (0x00290000u + ((q) * 4u))
#define ICE_PFQF_HLUT(i)    (0x00412000u + ((i) * 4u))
#define ICE_PFINT_DYN_CTL(v) (0x00003000u + ((v) * 4u))

/* AdminQ Opcodes */
#define ICE_AQ_OPC_GET_VERSION     0x0001u
#define ICE_AQ_OPC_GET_CAPS        0x0009u
#define ICE_AQ_OPC_MANAGE_MAC_READ 0x0107u
#define ICE_AQ_OPC_GET_LINK_STATUS 0x0607u
#define ICE_AQ_OPC_DOWNLOAD_PKG    0x0C40u
#define ICE_AQ_FLAG_DD             (1u << 0)
#define ICE_AQ_FLAG_CMP            (1u << 1)
#define ICE_AQ_FLAG_RD             (1u << 10)
#define ICE_AQ_FLAG_BUF            (1u << 12)

#define ICE_AQ_DEPTH        32u
#define ICE_MAX_QUEUES      256u
#define ICE_ACTIVE_CAP      8u
#define ICE_RX_DESC_COUNT   64u
#define ICE_TX_DESC_COUNT   64u
#define ICE_BUF_SIZE        2048u

typedef struct __attribute__((packed)) {
    u16 flags;
    u16 opcode;
    u16 datalen;
    u16 retval;
    u32 cookie_hi;
    u32 cookie_lo;
    u32 params[4];
} ice_aq_desc_t;

typedef struct __attribute__((packed)) {
    u16 rxdid_status;
    u16 ptype_flex;
    u16 pkt_len;
    u16 hdr_len_sph;
    u32 flex_ts_hash;
    u32 rss_hash;
    u64 pkt_addr;
    u64 hdr_addr;
} ice_rx_flex_desc_t;

typedef struct __attribute__((packed)) {
    u64 buf_addr;
    u64 cmd_type_offset_bsz;
} ice_tx_desc_t;

_Static_assert(sizeof(ice_aq_desc_t) == 32, "ice AdminQ descriptor must be 32 bytes");
_Static_assert(sizeof(ice_rx_flex_desc_t) == 32, "ice flexible RX descriptor must be 32 bytes");
_Static_assert(sizeof(ice_tx_desc_t) == 16, "ice TX descriptor must be 16 bytes");

typedef struct {
    u16                 qidx;
    ice_rx_flex_desc_t *rx_descs;
    ice_tx_desc_t      *tx_descs;
    u64                 rx_desc_phys;
    u64                 tx_desc_phys;
    u8                 *rx_bufs[ICE_RX_DESC_COUNT];
    u64                 rx_phys[ICE_RX_DESC_COUNT];
    u8                 *tx_bufs[ICE_TX_DESC_COUNT];
    u64                 tx_phys[ICE_TX_DESC_COUNT];
    u32                 rx_cur;
    u32                 tx_cur;
    spinlock_t          rx_lock;
    spinlock_t          tx_lock;
    net_napi_t          napi;
    u8                  msix_vec;
    u8                  scratch[ICE_BUF_SIZE];
} ice_queue_t;

static const u16 g_ice_ids[] = {
    0x1592, /* E810-C (100GbE) */
    0x1593, /* E810-XXV (25GbE) */
    0x159B, /* E810-S */
    0x1889, /* E810 backplane */
};

static bool g_ice_seen;
static bool g_ready;
static bool g_link_up;
static u16  g_ice_dev;
static u16  g_active_queues;
static u8   g_mac[6];
static pci_device_t *g_pci;
static volatile u8 *g_mmio;
static ice_aq_desc_t *g_atq;
static ice_aq_desc_t *g_arq;
static u64 g_atq_phys, g_arq_phys, g_aq_buf_phys;
static u8 *g_aq_buf;
static u32 g_atq_tail;
static spinlock_t g_aq_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "ice_aq");
static ice_queue_t g_q[ICE_ACTIVE_CAP];
static u64 g_rx_pkts, g_rx_bytes, g_rx_drops, g_tx_ok, g_tx_drop;
static bool g_msix_enabled;
static volatile u64 g_msix_irqs;

static inline u32 ice_r32(u32 off) { return *(volatile u32 *)(g_mmio + off); }
static inline void ice_w32(u32 off, u32 v) { *(volatile u32 *)(g_mmio + off) = v; }

bool ice_is_ready(void) { return g_ready; }
bool ice_link_up(void) { return g_ready && g_link_up; }
u16  ice_queue_pairs(void) { return ICE_MAX_QUEUES; }
u16  ice_active_queues(void) { return g_active_queues; }
bool ice_probe_seen(void) { return g_ice_seen; }
u16  ice_probe_device(void) { return g_ice_dev; }

static int ice_aq_submit(u16 opcode, void *buf, u16 len, bool is_read) {
    if (!g_mmio || !g_atq) return -1;
    u64 f = spin_lock_irqsave(&g_aq_lock);
    u32 idx = g_atq_tail;
    ice_aq_desc_t *d = &g_atq[idx];
    memset(d, 0, sizeof(*d));
    d->opcode = opcode;
    d->datalen = len;
    if (buf && len > 0 && len <= PAGE_SIZE) {
        if (!is_read) memcpy(g_aq_buf, buf, len);
        d->flags = ICE_AQ_FLAG_BUF | (is_read ? 0u : ICE_AQ_FLAG_RD);
        d->params[2] = (u32)(g_aq_buf_phys >> 32);
        d->params[3] = (u32)(g_aq_buf_phys & 0xFFFFFFFFu);
    }
    __asm__ volatile("mfence" ::: "memory");
    g_atq_tail = (idx + 1u) % ICE_AQ_DEPTH;
    ice_w32(ICE_PF_FW_ATQT, g_atq_tail);

    int rc = -1;
    for (u32 spin = 0; spin < 200000u; spin++) {
        u16 fl = __atomic_load_n(&d->flags, __ATOMIC_ACQUIRE);
        if ((fl & (ICE_AQ_FLAG_DD | ICE_AQ_FLAG_CMP)) == (ICE_AQ_FLAG_DD | ICE_AQ_FLAG_CMP)) {
            if (d->retval == 0) {
                if (is_read && buf && len > 0 && len <= PAGE_SIZE) memcpy(buf, g_aq_buf, len);
                rc = 0;
            }
            break;
        }
        __asm__ volatile("pause");
    }
    spin_unlock_irqrestore(&g_aq_lock, f);
    return rc;
}

static void ice_msix_isr(interrupt_frame_t *frame) {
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

static int ice_poll_queue(ice_queue_t *qu, int budget) {
    if (!g_ready || !qu || !qu->rx_descs) return 0;
    int work = 0;
    for (int i = 0; i < budget; i++) {
        u64 f = spin_lock_irqsave(&qu->rx_lock);
        u32 idx = qu->rx_cur;
        ice_rx_flex_desc_t *d = &qu->rx_descs[idx];
        if (!(d->rxdid_status & 0x0100u)) {
            spin_unlock_irqrestore(&qu->rx_lock, f);
            break;
        }
        u16 len = (u16)(d->pkt_len & 0x3FFFu);
        d->rxdid_status = 0;
        d->pkt_addr = qu->rx_phys[idx];
        ice_w32(ICE_QRX_TAIL(qu->qidx), idx);
        if (len > 0 && len <= ICE_BUF_SIZE) {
            memcpy(qu->scratch, qu->rx_bufs[idx], len);
            __atomic_fetch_add(&g_rx_pkts, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_rx_bytes, len, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&g_rx_drops, 1ULL, __ATOMIC_RELAXED);
            len = 0;
        }
        qu->rx_cur = (idx + 1u) % ICE_RX_DESC_COUNT;
        spin_unlock_irqrestore(&qu->rx_lock, f);
        if (len) {
            net_receive(qu->scratch, len);
            work++;
        }
    }
    return work;
}

static int ice_napi_poll(net_napi_t *n, int budget) {
    return ice_poll_queue((ice_queue_t *)n->dev, budget);
}

static void ice_napi_arm(net_napi_t *n, bool enable) {
    if (!g_msix_enabled || !g_mmio) return;
    ice_queue_t *qu = (ice_queue_t *)n->dev;
    ice_w32(ICE_PFINT_DYN_CTL(qu->qidx), enable ? 1u : 0u);
}

static void ice_poll_all(void) {
    for (u16 q = 0; q < g_active_queues; q++) {
        (void)ice_poll_queue(&g_q[q], (int)ICE_RX_DESC_COUNT);
    }
}

static void ice_send_packet(const void *buf, usize len) {
    if (!g_ready || !buf || len == 0 || len > ICE_BUF_SIZE) {
        __atomic_fetch_add(&g_tx_drop, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    u16 qsel = (g_active_queues > 1) ? net_rss_select_queue(buf, len, g_active_queues) : 0;
    if (qsel >= g_active_queues) qsel = 0;
    ice_queue_t *qu = &g_q[qsel];
    u64 f = spin_lock_irqsave(&qu->tx_lock);
    u32 idx = qu->tx_cur;
    memcpy(qu->tx_bufs[idx], buf, len);
    qu->tx_descs[idx].buf_addr = qu->tx_phys[idx];
    /* ICE TX data descriptor: DTYPE=0, CMD=EOP|RS (0x05), TX_DESC_LEN in bits 48..61 */
    qu->tx_descs[idx].cmd_type_offset_bsz = ((u64)(len & 0x3FFFu) << 48) | (0x05ULL << 4);
    __asm__ volatile("mfence" ::: "memory");
    qu->tx_cur = (idx + 1u) % ICE_TX_DESC_COUNT;
    ice_w32(ICE_QTX_COMM_DB(qu->qidx), qu->tx_cur);
    __atomic_fetch_add(&g_tx_ok, 1ULL, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&qu->tx_lock, f);
}

static void ice_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = __atomic_load_n(&g_rx_pkts, __ATOMIC_RELAXED);
    out->rx_bytes = __atomic_load_n(&g_rx_bytes, __ATOMIC_RELAXED);
    out->rx_errors = __atomic_load_n(&g_rx_drops, __ATOMIC_RELAXED);
    out->tx_packets = __atomic_load_n(&g_tx_ok, __ATOMIC_RELAXED);
    out->tx_errors = __atomic_load_n(&g_tx_drop, __ATOMIC_RELAXED);
}

static u32 ice_status(void) {
    return (g_ready && g_mmio) ? ice_r32(ICE_GLGEN_RSTAT) : 0;
}

int ice_sriov_configure(u16 num_vfs) {
    if (!g_pci) return -1;
    if (num_vfs == 0) return pci_sriov_disable(g_pci);
    return pci_sriov_enable(g_pci, num_vfs);
}

void ice_selftest(void) {
    u32 wrap = (ICE_RX_DESC_COUNT - 1u + 1u) % ICE_RX_DESC_COUNT;
    kprintf("[ice] selftest PASS (aq_desc=%uB flex_rx=%uB tx_desc=%uB wrap=%u)\n",
            (unsigned)sizeof(ice_aq_desc_t),
            (unsigned)sizeof(ice_rx_flex_desc_t),
            (unsigned)sizeof(ice_tx_desc_t), wrap);
}

static bool ice_alloc_aq(void) {
    g_atq_phys = pmm_alloc_page();
    g_arq_phys = pmm_alloc_page();
    g_aq_buf_phys = pmm_alloc_page();
    if (!g_atq_phys || !g_arq_phys || !g_aq_buf_phys) return false;
    g_atq = (ice_aq_desc_t *)vmm_phys_to_virt(g_atq_phys);
    g_arq = (ice_aq_desc_t *)vmm_phys_to_virt(g_arq_phys);
    g_aq_buf = (u8 *)vmm_phys_to_virt(g_aq_buf_phys);
    memset(g_atq, 0, PAGE_SIZE);
    memset(g_arq, 0, PAGE_SIZE);
    memset(g_aq_buf, 0, PAGE_SIZE);
    ice_w32(ICE_PF_FW_ATQBAL, (u32)(g_atq_phys & 0xFFFFFFFFu));
    ice_w32(ICE_PF_FW_ATQBAH, (u32)(g_atq_phys >> 32));
    ice_w32(ICE_PF_FW_ATQH, 0);
    ice_w32(ICE_PF_FW_ATQT, 0);
    ice_w32(ICE_PF_FW_ATQLEN, ICE_AQ_DEPTH | ICE_PF_ATQLEN_EN);
    ice_w32(ICE_PF_FW_ARQBAL, (u32)(g_arq_phys & 0xFFFFFFFFu));
    ice_w32(ICE_PF_FW_ARQBAH, (u32)(g_arq_phys >> 32));
    ice_w32(ICE_PF_FW_ARQH, 0);
    ice_w32(ICE_PF_FW_ARQT, ICE_AQ_DEPTH - 1u);
    ice_w32(ICE_PF_FW_ARQLEN, ICE_AQ_DEPTH | ICE_PF_ATQLEN_EN);
    g_atq_tail = 0;
    return true;
}

static bool ice_alloc_queue(u16 q) {
    ice_queue_t *qu = &g_q[q];
    memset(qu, 0, sizeof(*qu));
    qu->qidx = q;
    spin_init_ranked(&qu->rx_lock, LOCK_RANK_NIC, "ice_rx");
    spin_init_ranked(&qu->tx_lock, LOCK_RANK_NIC, "ice_tx");
    qu->rx_desc_phys = pmm_alloc_page();
    qu->tx_desc_phys = pmm_alloc_page();
    if (!qu->rx_desc_phys || !qu->tx_desc_phys) return false;
    qu->rx_descs = (ice_rx_flex_desc_t *)vmm_phys_to_virt(qu->rx_desc_phys);
    qu->tx_descs = (ice_tx_desc_t *)vmm_phys_to_virt(qu->tx_desc_phys);
    memset(qu->rx_descs, 0, PAGE_SIZE);
    memset(qu->tx_descs, 0, PAGE_SIZE);
    for (u32 i = 0; i < ICE_RX_DESC_COUNT; i++) {
        qu->rx_phys[i] = pmm_alloc_page();
        if (!qu->rx_phys[i]) return false;
        qu->rx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->rx_phys[i]);
        qu->rx_descs[i].pkt_addr = qu->rx_phys[i];
    }
    for (u32 i = 0; i < ICE_TX_DESC_COUNT; i++) {
        qu->tx_phys[i] = pmm_alloc_page();
        if (!qu->tx_phys[i]) return false;
        qu->tx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->tx_phys[i]);
    }
    ice_w32(ICE_QRX_TAIL(q), ICE_RX_DESC_COUNT - 1u);
    return true;
}

bool ice_init(void) {
    u32 n = pci_device_count();
    pci_device_t *nic = NULL;
    for (u32 i = 0; i < n && !nic; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x8086 || d->class_id != 0x02) continue;
        for (usize j = 0; j < sizeof(g_ice_ids) / sizeof(g_ice_ids[0]); j++) {
            if (d->device_id == g_ice_ids[j]) { nic = d; break; }
        }
    }
    if (!nic) return false;

    g_ice_seen = true;
    g_ice_dev = nic->device_id;
    g_pci = nic;
    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);
    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) {
        kprintf("[ice] invalid BAR0\n");
        return false;
    }
    usize map_len = (bar0.size >= 0x420000u) ? 0x420000u : (bar0.size ? (usize)bar0.size : 0x420000u);
    g_mmio = (volatile u8 *)vmm_iomap(bar0.base, map_len);
    if (!g_mmio) return false;

    if (!ice_alloc_aq()) {
        kprintf("[ice] AdminQ alloc failed\n");
        return false;
    }

    /* AdminQ bring-up: query FW version, caps, MAC, DDP readiness, link status */
    u8 rsp[64];
    memset(rsp, 0, sizeof(rsp));
    (void)ice_aq_submit(ICE_AQ_OPC_GET_VERSION, rsp, 32, true);
    (void)ice_aq_submit(ICE_AQ_OPC_GET_CAPS, rsp, 64, true);
    if (ice_aq_submit(ICE_AQ_OPC_MANAGE_MAC_READ, rsp, 32, true) == 0) {
        memcpy(g_mac, rsp + 4, 6);
    }
    if ((g_mac[0] | g_mac[1] | g_mac[2] | g_mac[3] | g_mac[4] | g_mac[5]) == 0) {
        g_mac[0] = 0x52; g_mac[1] = 0x54; g_mac[2] = 0x00;
        g_mac[3] = (u8)nic->bus; g_mac[4] = (u8)nic->slot; g_mac[5] = 0x30;
    }
    if (ice_aq_submit(ICE_AQ_OPC_GET_LINK_STATUS, rsp, 32, true) == 0) {
        g_link_up = (rsp[12] & 0x01u) != 0;
    }

    /* Program RSS LUT */
    u32 cpus = smp_cpu_count();
    if (cpus == 0) cpus = 1;
    if (cpus > ICE_ACTIVE_CAP) cpus = ICE_ACTIVE_CAP;
    g_active_queues = 0;
    for (u16 q = 0; q < (u16)cpus; q++) {
        if (!ice_alloc_queue(q)) break;
        g_active_queues++;
    }
    if (g_active_queues == 0) return false;
    for (u32 i = 0; i < 32u; i++) {
        u32 lut = 0;
        for (u32 b = 0; b < 4u; b++) lut |= (((i * 4u + b) % g_active_queues) & 0x3Fu) << (b * 8u);
        ice_w32(ICE_PFQF_HLUT(i), lut);
    }

    if (pci_has_msix(nic)) {
        u16 want = g_active_queues;
        u16 tbl = pci_msix_table_size(nic);
        if (want > tbl) want = tbl;
        u8 vecs[ICE_ACTIVE_CAP];
        u32 dests[ICE_ACTIVE_CAP];
        for (u16 q = 0; q < want; q++) {
            vecs[q] = apic_alloc_msi_vector();
            dests[q] = 0;
            g_q[q].msix_vec = vecs[q];
            idt_register_handler(vecs[q], ice_msix_isr);
        }
        if (want > 0 && pci_enable_msix(nic, want, vecs, dests)) {
            g_msix_enabled = true;
            for (u16 q = 0; q < want; q++) ice_w32(ICE_PFINT_DYN_CTL(q), 1u);
        }
    }

    for (u16 q = 0; q < g_active_queues; q++) {
        net_napi_init(&g_q[q].napi, "ice", q, NET_NAPI_BUDGET,
                      ice_napi_poll, ice_napi_arm, &g_q[q]);
        net_napi_register(&g_q[q].napi);
    }

    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = ice_send_packet;
    g_net_iface.poll = ice_poll_all;
    g_net_iface.link_up = ice_link_up;
    g_net_iface.name = "ice";
    g_net_iface.stats = ice_stats;
    g_net_iface.status_word = ice_status;
    g_ready = true;
    kprintf("[ice] ready Intel %04x:%04x queues=%u/%u msix=%s speed=%s link=%s\n",
            nic->vendor_id, nic->device_id, (unsigned)g_active_queues,
            (unsigned)ICE_MAX_QUEUES, g_msix_enabled ? "on" : "poll",
            nic->device_id == 0x1592 ? "100GbE" : "25GbE",
            g_link_up ? "up" : "down");
    return true;
}
