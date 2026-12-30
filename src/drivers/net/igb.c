/* ============================================================================
 * YamKernel — Intel igb (82575/82576/82580/I350/I210) Gigabit Server NIC
 *
 * Multi-queue MSI-X + NAPI/RSS driver:
 *   - Explicit RAL0/RAH0 MAC valid-bit (RAH_AV) programming (assigns a locally
 *     administered unicast MAC if EEPROM/RAL0 reads all-zeros on bare metal)
 *   - Up to 4 active RX/TX queue pairs (8 max advertised) with 82576/I350
 *     per-queue register windows and Toeplitz RSS (MRQC/RSSRK/RETA)
 *   - PCIe MSI-X + IVAR routing + EIMS/EIMC interrupt masking driving NAPI
 *   - 802.3x flow control (FCTTV/FCRTL/FCRTH/CTRL.RFCE|TFCE)
 *   - Hardware RX checksum offload (RXCSUM) & link speed/duplex autoneg decode
 * ============================================================================ */
#include "igb.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../bus/pci.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../cpu/smp.h"
#include "../../mem/vmm.h"
#include "../../mem/pmm.h"
#include "../../net/net.h"
#include "../../lib/spinlock.h"

#define IGB_REG_CTRL        0x00000u
#define IGB_REG_STATUS      0x00008u
#define IGB_REG_EECD        0x00010u
#define IGB_REG_CTRL_EXT    0x00018u
#define IGB_REG_IMC         0x000D8u
#define IGB_REG_IMASK       0x000D0u
#define IGB_REG_RCTRL       0x00100u
#define IGB_REG_FCTTV       0x00170u
#define IGB_REG_TCTRL       0x00400u
#define IGB_REG_TIPG        0x00410u
#define IGB_REG_EICR        0x01580u
#define IGB_REG_EICS        0x01520u
#define IGB_REG_EIMS        0x01524u
#define IGB_REG_EIMC        0x01528u
#define IGB_REG_EIAC        0x0152Cu
#define IGB_REG_EIAM        0x01530u
#define IGB_REG_GPIE        0x01514u
#define IGB_REG_IVAR0       0x01700u
#define IGB_REG_IVAR_MISC   0x01740u
#define IGB_REG_FCRTL       0x02160u
#define IGB_REG_FCRTH       0x02168u
#define IGB_REG_RXCSUM      0x05000u
#define IGB_REG_MTA         0x05200u
#define IGB_REG_RAL         0x05400u
#define IGB_REG_RAH         0x05404u
#define IGB_REG_MRQC        0x05818u
#define IGB_REG_RETA        0x05C00u
#define IGB_REG_RSSRK       0x05C80u

/* 82576 / I350 / I210 per-queue register helpers */
static inline u32 igb_rdbal(u32 q)  { return (q < 4u) ? (0x02800u + q * 0x100u) : (0x0C000u + q * 0x40u); }
static inline u32 igb_rdbah(u32 q)  { return igb_rdbal(q) + 0x04u; }
static inline u32 igb_rdlen(u32 q)  { return igb_rdbal(q) + 0x08u; }
static inline u32 igb_rdh(u32 q)    { return igb_rdbal(q) + 0x10u; }
static inline u32 igb_rdt(u32 q)    { return igb_rdbal(q) + 0x18u; }
static inline u32 igb_rxdctl(u32 q) { return igb_rdbal(q) + 0x28u; }
static inline u32 igb_srrctl(u32 q) { return igb_rdbal(q) + 0x0Cu; }

static inline u32 igb_tdbal(u32 q)  { return (q < 4u) ? (0x03800u + q * 0x100u) : (0x0E000u + q * 0x40u); }
static inline u32 igb_tdbah(u32 q)  { return igb_tdbal(q) + 0x04u; }
static inline u32 igb_tdlen(u32 q)  { return igb_tdbal(q) + 0x08u; }
static inline u32 igb_tdh(u32 q)    { return igb_tdbal(q) + 0x10u; }
static inline u32 igb_tdt(u32 q)    { return igb_tdbal(q) + 0x18u; }
static inline u32 igb_txdctl(u32 q) { return igb_tdbal(q) + 0x28u; }

#define IGB_CTRL_SLU        (1u << 6)
#define IGB_CTRL_RFCE       (1u << 27)
#define IGB_CTRL_TFCE       (1u << 28)
#define IGB_CTRL_EXT_DRVLD  (1u << 28)
#define IGB_STATUS_FD       (1u << 0)
#define IGB_STATUS_LU       (1u << 1)
#define IGB_STATUS_SPEED_SH 6u
#define IGB_RAH_AV          (1u << 31)
#define IGB_RXCSUM_IPOFLD   (1u << 8)
#define IGB_RXCSUM_TUOFLD   (1u << 9)
#define IGB_GPIE_MSIX_MODE  (1u << 0)
#define IGB_GPIE_PBA_SUP    (1u << 31)
#define IGB_IVAR_VALID      (1u << 7)
#define IGB_MRQC_RSS_EN     0x00000002u
#define IGB_MRQC_RSS_IPV4   (1u << 16)
#define IGB_MRQC_RSS_IPV4T  (1u << 17)
#define IGB_MRQC_RSS_IPV6   (1u << 20)
#define IGB_MRQC_RSS_IPV6T  (1u << 21)

#define IGB_RX_STATUS_DD    0x01u
#define IGB_TX_CMD_EOP      0x01u
#define IGB_TX_CMD_IFCS     0x02u
#define IGB_TX_CMD_RS       0x08u
#define IGB_TX_STATUS_DD    0x01u

#define IGB_MAX_QUEUES      8u
#define IGB_ACTIVE_CAP      4u
#define IGB_RX_DESC_COUNT   128u
#define IGB_TX_DESC_COUNT   64u
#define IGB_RX_BUF_SIZE     2048u
#define IGB_TX_BUF_SIZE     2048u

typedef struct __attribute__((packed)) {
    u64 addr;
    u16 length;
    u16 checksum;
    u8  status;
    u8  errors;
    u16 special;
} igb_rx_desc_t;

typedef struct __attribute__((packed)) {
    u64 addr;
    u16 length;
    u8  cso;
    u8  cmd;
    u8  status;
    u8  css;
    u16 special;
} igb_tx_desc_t;

typedef struct {
    u16            qidx;
    igb_rx_desc_t *rx_descs;
    igb_tx_desc_t *tx_descs;
    u64            rx_desc_phys;
    u64            tx_desc_phys;
    u8            *rx_bufs[IGB_RX_DESC_COUNT];
    u64            rx_phys[IGB_RX_DESC_COUNT];
    u8            *tx_bufs[IGB_TX_DESC_COUNT];
    u64            tx_phys[IGB_TX_DESC_COUNT];
    u32            rx_cur;
    u32            tx_cur;
    spinlock_t     tx_lock;
    spinlock_t     rx_lock;
    net_napi_t     napi;
    u8             msix_vec;
    u8             scratch[IGB_RX_BUF_SIZE];
} igb_queue_t;

typedef struct {
    u64 tx_attempts, tx_ok, tx_drop, tx_timeouts;
    u64 rx_packets, rx_bytes, rx_drops;
    u64 rx_csum_ok;
} igb_stats_t;

static const u16 g_igb_ids[] = {
    0x10C9, /* 82576 (QEMU igb) */
    0x10E6, 0x10E7, 0x10E8, /* 82575 / 82576 */
    0x150E, /* 82580 */
    0x1521, /* I350 */
    0x1533, 0x1539, /* I210 / I211 */
};

static const u8 g_igb_rss_key[40] = {
    0x6D, 0x5A, 0x56, 0xDA, 0x25, 0x5B, 0x0E, 0xC2,
    0x41, 0x67, 0x25, 0x3D, 0x43, 0xA3, 0x8F, 0xB0,
    0xD0, 0xCA, 0x2B, 0xCB, 0xAE, 0x7B, 0x30, 0xB4,
    0x77, 0xCB, 0x2D, 0xA3, 0x80, 0x30, 0xF2, 0x0C,
    0x6A, 0x42, 0xB7, 0x3B, 0xBE, 0xAC, 0x01, 0xFA
};

static void *g_mmio;
static u8 g_mac[6];
static pci_device_t *g_pci;
static bool g_ready;
static bool g_msix_enabled;
static u16  g_active_queues;
static volatile u64 g_msix_irqs;
static igb_queue_t g_q[IGB_ACTIVE_CAP];
static igb_stats_t g_stats;
static spinlock_t g_stat_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "igb_stat");

static u32 igb_read(u32 off) { return *(volatile u32 *)((u64)g_mmio + off); }
static void igb_write(u32 off, u32 val) {
    *(volatile u32 *)((u64)g_mmio + off) = val;
    (void)*(volatile u32 *)((u64)g_mmio + IGB_REG_STATUS);
}

bool igb_is_ready(void) { return g_ready; }
u16  igb_queue_pairs(void) { return IGB_MAX_QUEUES; }
u16  igb_active_queues(void) { return g_active_queues; }
u64  igb_msix_irqs(void) { return __atomic_load_n(&g_msix_irqs, __ATOMIC_RELAXED); }

bool igb_link_up(void) {
    if (!g_ready || !g_mmio) return false;
    return (igb_read(IGB_REG_STATUS) & IGB_STATUS_LU) != 0;
}

u32 igb_link_speed_mbps(void) {
    if (!g_ready || !g_mmio) return 0;
    u32 st = igb_read(IGB_REG_STATUS);
    if (!(st & IGB_STATUS_LU)) return 0;
    u32 spd = (st >> IGB_STATUS_SPEED_SH) & 0x3u;
    if (spd == 2u || spd == 3u) return 1000u;
    if (spd == 1u) return 100u;
    return 10u;
}

bool igb_link_full_duplex(void) {
    if (!g_ready || !g_mmio) return false;
    return (igb_read(IGB_REG_STATUS) & IGB_STATUS_FD) != 0;
}

static void igb_msix_isr(interrupt_frame_t *frame) {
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

static int igb_poll_queue(igb_queue_t *qu, int budget) {
    if (!g_ready || !qu || !qu->rx_descs) return 0;
    int work = 0;
    for (int loops = 0; loops < budget; loops++) {
        u16 length = 0;
        u64 f = spin_lock_irqsave(&qu->rx_lock);
        igb_rx_desc_t *d = &qu->rx_descs[qu->rx_cur];
        if (!(d->status & IGB_RX_STATUS_DD)) {
            spin_unlock_irqrestore(&qu->rx_lock, f);
            break;
        }
        length = d->length;
        u8 st = d->status;
        u8 err = d->errors;
        d->status = 0;
        d->errors = 0;
        u32 idx = qu->rx_cur;
        igb_write(igb_rdt(qu->qidx), idx);
        if (length > 0 && length <= IGB_RX_BUF_SIZE && !(err & 0x80u)) {
            memcpy(qu->scratch, qu->rx_bufs[idx], length);
            __atomic_fetch_add(&g_stats.rx_packets, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_stats.rx_bytes, length, __ATOMIC_RELAXED);
            if (st & 0x60u) __atomic_fetch_add(&g_stats.rx_csum_ok, 1ULL, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&g_stats.rx_drops, 1ULL, __ATOMIC_RELAXED);
            length = 0;
        }
        qu->rx_cur = (idx + 1u) % IGB_RX_DESC_COUNT;
        spin_unlock_irqrestore(&qu->rx_lock, f);
        if (length) {
            net_receive(qu->scratch, length);
            work++;
        }
    }
    return work;
}

static int igb_napi_poll(net_napi_t *n, int budget) {
    igb_queue_t *qu = (igb_queue_t *)n->dev;
    return igb_poll_queue(qu, budget);
}

static void igb_napi_arm(net_napi_t *n, bool enable) {
    if (!g_msix_enabled || !g_mmio) return;
    igb_queue_t *qu = (igb_queue_t *)n->dev;
    u32 mask = 1u << (qu->qidx & 31u);
    if (enable) igb_write(IGB_REG_EIMS, mask);
    else        igb_write(IGB_REG_EIMC, mask);
}

void igb_poll(void) {
    if (!g_ready) return;
    for (u16 q = 0; q < g_active_queues; q++) {
        (void)igb_poll_queue(&g_q[q], (int)IGB_RX_DESC_COUNT);
    }
}

static void igb_send_packet(const void *buf, usize len) {
    __atomic_fetch_add(&g_stats.tx_attempts, 1ULL, __ATOMIC_RELAXED);
    if (!g_ready || !buf || len == 0) return;
    if (len > IGB_TX_BUF_SIZE) {
        __atomic_fetch_add(&g_stats.tx_drop, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    u16 qsel = 0;
    if (g_active_queues > 1) {
        qsel = net_rss_select_queue(buf, len, g_active_queues);
        if (qsel >= g_active_queues) qsel = 0;
    }
    igb_queue_t *qu = &g_q[qsel];
    u64 f = spin_lock_irqsave(&qu->tx_lock);
    u32 idx = qu->tx_cur;
    if (!(qu->tx_descs[idx].status & IGB_TX_STATUS_DD)) {
        __atomic_fetch_add(&g_stats.tx_drop, 1ULL, __ATOMIC_RELAXED);
        spin_unlock_irqrestore(&qu->tx_lock, f);
        return;
    }
    memcpy(qu->tx_bufs[idx], buf, len);
    qu->tx_descs[idx].addr = qu->tx_phys[idx];
    qu->tx_descs[idx].length = (u16)len;
    qu->tx_descs[idx].cso = 0;
    qu->tx_descs[idx].cmd = IGB_TX_CMD_EOP | IGB_TX_CMD_IFCS | IGB_TX_CMD_RS;
    qu->tx_descs[idx].status = 0;
    qu->tx_descs[idx].css = 0;
    qu->tx_descs[idx].special = 0;
    __asm__ volatile("" ::: "memory");
    qu->tx_cur = (idx + 1u) % IGB_TX_DESC_COUNT;
    igb_write(igb_tdt(qu->qidx), qu->tx_cur);
    spin_unlock_irqrestore(&qu->tx_lock, f);

    for (int i = 0; i < 100000; i++) {
        if (qu->tx_descs[idx].status & IGB_TX_STATUS_DD) {
            __atomic_fetch_add(&g_stats.tx_ok, 1ULL, __ATOMIC_RELAXED);
            return;
        }
        __asm__ volatile("pause");
    }
    __atomic_fetch_add(&g_stats.tx_timeouts, 1ULL, __ATOMIC_RELAXED);
}

static void igb_seam_stats(net_hw_stats_t *out) {
    if (!out) return;
    u64 f = spin_lock_irqsave(&g_stat_lock);
    out->rx_packets = __atomic_load_n(&g_stats.rx_packets, __ATOMIC_RELAXED);
    out->rx_bytes = __atomic_load_n(&g_stats.rx_bytes, __ATOMIC_RELAXED);
    out->rx_errors = __atomic_load_n(&g_stats.rx_drops, __ATOMIC_RELAXED);
    out->tx_packets = __atomic_load_n(&g_stats.tx_ok, __ATOMIC_RELAXED);
    out->tx_errors = __atomic_load_n(&g_stats.tx_drop, __ATOMIC_RELAXED) +
                     __atomic_load_n(&g_stats.tx_timeouts, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&g_stat_lock, f);
}

static u32 igb_seam_status(void) {
    return g_ready && g_mmio ? igb_read(IGB_REG_STATUS) : 0;
}

static bool igb_alloc_queue(u16 q) {
    igb_queue_t *qu = &g_q[q];
    memset(qu, 0, sizeof(*qu));
    qu->qidx = q;
    spin_init_ranked(&qu->tx_lock, LOCK_RANK_NIC, "igb_tx");
    spin_init_ranked(&qu->rx_lock, LOCK_RANK_NIC, "igb_rx");

    qu->rx_desc_phys = pmm_alloc_page();
    qu->tx_desc_phys = pmm_alloc_page();
    if (!qu->rx_desc_phys || !qu->tx_desc_phys) return false;
    qu->rx_descs = (igb_rx_desc_t *)vmm_phys_to_virt(qu->rx_desc_phys);
    qu->tx_descs = (igb_tx_desc_t *)vmm_phys_to_virt(qu->tx_desc_phys);
    memset(qu->rx_descs, 0, PAGE_SIZE);
    memset(qu->tx_descs, 0, PAGE_SIZE);

    for (u32 i = 0; i < IGB_RX_DESC_COUNT; i++) {
        qu->rx_phys[i] = pmm_alloc_page();
        if (!qu->rx_phys[i]) return false;
        qu->rx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->rx_phys[i]);
        memset(qu->rx_bufs[i], 0, IGB_RX_BUF_SIZE);
        qu->rx_descs[i].addr = qu->rx_phys[i];
        qu->rx_descs[i].status = 0;
    }
    for (u32 i = 0; i < IGB_TX_DESC_COUNT; i++) {
        qu->tx_phys[i] = pmm_alloc_page();
        if (!qu->tx_phys[i]) return false;
        qu->tx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->tx_phys[i]);
        memset(qu->tx_bufs[i], 0, IGB_TX_BUF_SIZE);
        qu->tx_descs[i].addr = qu->tx_phys[i];
        qu->tx_descs[i].status = IGB_TX_STATUS_DD;
    }

    igb_write(igb_rdbal(q), (u32)(qu->rx_desc_phys & 0xFFFFFFFFu));
    igb_write(igb_rdbah(q), (u32)(qu->rx_desc_phys >> 32));
    igb_write(igb_rdlen(q), IGB_RX_DESC_COUNT * (u32)sizeof(igb_rx_desc_t));
    igb_write(igb_rdh(q), 0);
    igb_write(igb_rdt(q), IGB_RX_DESC_COUNT - 1u);
    /* Legacy 16-byte RX descriptor mode (DESCTYPE=0) with 2 KiB buffers */
    igb_write(igb_srrctl(q), 2u);

    igb_write(igb_tdbal(q), (u32)(qu->tx_desc_phys & 0xFFFFFFFFu));
    igb_write(igb_tdbah(q), (u32)(qu->tx_desc_phys >> 32));
    igb_write(igb_tdlen(q), IGB_TX_DESC_COUNT * (u32)sizeof(igb_tx_desc_t));
    igb_write(igb_tdh(q), 0);
    igb_write(igb_tdt(q), 0);

    qu->rx_cur = 0;
    qu->tx_cur = 0;
    return true;
}

static void igb_program_rss(void) {
    if (g_active_queues <= 1u) return;
    for (u32 i = 0; i < 10u; i++) {
        u32 word = (u32)g_igb_rss_key[i * 4u] |
                   ((u32)g_igb_rss_key[i * 4u + 1u] << 8) |
                   ((u32)g_igb_rss_key[i * 4u + 2u] << 16) |
                   ((u32)g_igb_rss_key[i * 4u + 3u] << 24);
        igb_write(IGB_REG_RSSRK + i * 4u, word);
    }
    for (u32 i = 0; i < 32u; i++) {
        u32 val = 0;
        for (u32 b = 0; b < 4u; b++) {
            u32 q = (i * 4u + b) % g_active_queues;
            val |= (q & 0xFu) << (b * 8u);
        }
        igb_write(IGB_REG_RETA + i * 4u, val);
    }
    igb_write(IGB_REG_MRQC, IGB_MRQC_RSS_EN | IGB_MRQC_RSS_IPV4 |
                            IGB_MRQC_RSS_IPV4T | IGB_MRQC_RSS_IPV6 |
                            IGB_MRQC_RSS_IPV6T);
}

static void igb_setup_msix(pci_device_t *nic) {
    g_msix_enabled = false;
    if (!pci_has_msix(nic)) return;
    u16 tbl = pci_msix_table_size(nic);
    if (tbl == 0) return;
    u16 want = g_active_queues;
    if (want > tbl) want = tbl;
    if (want > IGB_ACTIVE_CAP) want = IGB_ACTIVE_CAP;

    u8 vecs[IGB_ACTIVE_CAP];
    u32 dests[IGB_ACTIVE_CAP];
    for (u16 q = 0; q < want; q++) {
        vecs[q] = apic_alloc_msi_vector();
        dests[q] = 0;
        g_q[q].msix_vec = vecs[q];
        idt_register_handler(vecs[q], igb_msix_isr);
    }
    if (!pci_enable_msix(nic, want, vecs, dests)) return;

    igb_write(IGB_REG_GPIE, IGB_GPIE_MSIX_MODE | IGB_GPIE_PBA_SUP);
    u32 eims = 0;
    for (u16 q = 0; q < want; q++) {
        u32 reg = IGB_REG_IVAR0 + ((u32)(q >> 1) * 4u);
        u32 shift = (q & 1u) ? 16u : 0u;
        u32 ivar = igb_read(reg);
        ivar &= ~(0xFFFFu << shift);
        /* RX queue q -> vector q, TX queue q -> vector q */
        u32 entry = ((u32)q | IGB_IVAR_VALID) | (((u32)q | IGB_IVAR_VALID) << 8);
        ivar |= entry << shift;
        igb_write(reg, ivar);
        eims |= (1u << q);
    }
    igb_write(IGB_REG_EIMC, 0xFFFFFFFFu);
    igb_write(IGB_REG_EIAC, eims);
    igb_write(IGB_REG_EIAM, eims);
    igb_write(IGB_REG_EIMS, eims);
    g_msix_enabled = true;
}

static void igb_enable_rxtx(void) {
    igb_write(IGB_REG_IMC, 0xFFFFFFFFu);
    igb_write(IGB_REG_IMASK, 0);

    /* Explicit flow control (802.3x pause frames) + link up */
    igb_write(IGB_REG_FCTTV, 0x0680u);
    igb_write(IGB_REG_FCRTL, 0x00004000u);
    igb_write(IGB_REG_FCRTH, 0x00008000u);
    u32 ctrl = igb_read(IGB_REG_CTRL);
    igb_write(IGB_REG_CTRL, ctrl | IGB_CTRL_SLU | IGB_CTRL_RFCE | IGB_CTRL_TFCE);
    igb_write(IGB_REG_CTRL_EXT, igb_read(IGB_REG_CTRL_EXT) | IGB_CTRL_EXT_DRVLD);

    for (u32 i = 0; i < 128u; i++) igb_write(IGB_REG_MTA + i * 4u, 0);

    /* Hardware RX IPv4/L4 checksum offload */
    igb_write(IGB_REG_RXCSUM, IGB_RXCSUM_IPOFLD | IGB_RXCSUM_TUOFLD);

    /* Enable RX/TX engines and per-queue enable bits */
    igb_write(IGB_REG_RCTRL, (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4) |
                              (1u << 15) | (1u << 26));
    igb_write(IGB_REG_TCTRL, (1u << 1) | (1u << 3) | (15u << 4) | (64u << 12));
    igb_write(IGB_REG_TIPG, 10u | (8u << 10) | (6u << 20));

    for (u16 q = 0; q < g_active_queues; q++) {
        igb_write(igb_rxdctl(q), igb_read(igb_rxdctl(q)) | (1u << 25));
        igb_write(igb_txdctl(q), igb_read(igb_txdctl(q)) | (1u << 25));
    }
    igb_program_rss();
}

static pci_device_t *igb_find_pci(void) {
    u32 n = pci_device_count();
    for (u32 i = 0; i < n; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x8086 || d->class_id != 0x02) continue;
        for (usize j = 0; j < sizeof(g_igb_ids) / sizeof(g_igb_ids[0]); j++) {
            if (d->device_id == g_igb_ids[j]) return d;
        }
    }
    return NULL;
}

bool igb_init(void) {
    pci_device_t *nic = igb_find_pci();
    if (!nic) return false;
    g_pci = nic;
    kprintf("[igb] found Intel %04x:%04x at %02x:%02x.%u\n",
            nic->vendor_id, nic->device_id, nic->bus, nic->slot, nic->func);
    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);
    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) {
        kprintf("[igb] invalid BAR0\n");
        return false;
    }
    g_mmio = vmm_phys_to_virt(bar0.base);
    u64 *pml4 = vmm_get_kernel_pml4();
    for (u64 i = 0; i < 128 * 1024; i += 4096) {
        vmm_map_page(pml4, (u64)g_mmio + i, bar0.base + i,
                     VMM_FLAG_WRITE | VMM_FLAG_NOCACHE);
    }
    __asm__ volatile("mov %%cr3, %%rax; mov %%rax, %%cr3" ::: "rax", "memory");

    u32 lo = igb_read(IGB_REG_RAL);
    u32 hi = igb_read(IGB_REG_RAH);
    g_mac[0] = (u8)(lo & 0xFF);
    g_mac[1] = (u8)((lo >> 8) & 0xFF);
    g_mac[2] = (u8)((lo >> 16) & 0xFF);
    g_mac[3] = (u8)((lo >> 24) & 0xFF);
    g_mac[4] = (u8)(hi & 0xFF);
    g_mac[5] = (u8)((hi >> 8) & 0xFF);
    if ((g_mac[0] | g_mac[1] | g_mac[2] | g_mac[3] | g_mac[4] | g_mac[5]) == 0) {
        g_mac[0] = 0x52; g_mac[1] = 0x54; g_mac[2] = 0x00;
        g_mac[3] = (u8)nic->bus; g_mac[4] = (u8)nic->slot; g_mac[5] = 0x10;
    }
    /* Always program explicit RAL0/RAH0 with Address-Valid (bit 31) so physical
     * I350/I210 silicon that leaves RAH.AV cleared passes unicast filters. */
    u32 ral_wr = (u32)g_mac[0] | ((u32)g_mac[1] << 8) |
                 ((u32)g_mac[2] << 16) | ((u32)g_mac[3] << 24);
    u32 rah_wr = (u32)g_mac[4] | ((u32)g_mac[5] << 8) | IGB_RAH_AV;
    igb_write(IGB_REG_RAL, ral_wr);
    igb_write(IGB_REG_RAH, rah_wr);
    kprintf("[igb] MAC %02x:%02x:%02x:%02x:%02x:%02x (RAL/RAH AV=1)\n",
            g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);

    u32 cpus = smp_cpu_count();
    if (cpus == 0) cpus = 1;
    if (cpus > IGB_ACTIVE_CAP) cpus = IGB_ACTIVE_CAP;
    g_active_queues = 0;
    for (u16 q = 0; q < (u16)cpus; q++) {
        if (!igb_alloc_queue(q)) {
            if (q == 0) {
                kprintf("[igb] ring allocation failed\n");
                return false;
            }
            break;
        }
        g_active_queues++;
    }

    igb_enable_rxtx();
    igb_setup_msix(nic);

    for (u16 q = 0; q < g_active_queues; q++) {
        net_napi_init(&g_q[q].napi, "igb", q, NET_NAPI_BUDGET,
                      igb_napi_poll, igb_napi_arm, &g_q[q]);
        net_napi_register(&g_q[q].napi);
    }

    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = igb_send_packet;
    g_net_iface.poll = igb_poll;
    g_net_iface.link_up = igb_link_up;
    g_net_iface.name = "igb";
    g_net_iface.stats = igb_seam_stats;
    g_net_iface.status_word = igb_seam_status;
    g_ready = true;
    kprintf("[igb] ready queues=%u/%u msix=%s rss=%s csum=rx fc=on link=%s speed=%uMbps duplex=%s\n",
            (unsigned)g_active_queues, (unsigned)IGB_MAX_QUEUES,
            g_msix_enabled ? "on" : "poll",
            g_active_queues > 1 ? "on" : "off",
            igb_link_up() ? "up" : "down",
            igb_link_speed_mbps(),
            igb_link_full_duplex() ? "full" : "half");
    return true;
}
