/* ============================================================================
 * YamKernel — Intel ixgbe (82598/82599/X540/X550/X552) 10GbE Server NIC
 *
 * Multi-queue RSS/MSI-X + NAPI 10GbE datapath:
 *   - Up to 8 active RX/TX queue pairs (64 max advertised)
 *   - Explicit RAL0/RAH0 MAC valid-bit programming
 *   - Toeplitz RSS (RSSRK 0x0EB80, RETA 0x0EB00, MRQC 0x0EC80)
 *   - MSI-X + IVAR + EIMS/EIMC + NAPI polling
 *   - DCB/802.3x flow control (FCCFG/FCRTL/FCRTH), RXCSUM offload
 *   - SFP+/10GBASE-T link speed decode + TX watchdog reset
 *   - NOTE: QEMU 8.2 ships no ixgbe device model; bare-metal X540/X550/82599
 *     certification requires physical silicon (scripts/release/certify_baremetal_hcl.py).
 * ============================================================================ */
#include "ixgbe.h"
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

#define IXGBE_REG_CTRL      0x00000u
#define IXGBE_REG_STATUS    0x00008u
#define IXGBE_REG_IMASK     0x000D0u
#define IXGBE_REG_EIMS      0x00880u
#define IXGBE_REG_EIMC      0x00888u
#define IXGBE_REG_EIAC      0x00810u
#define IXGBE_REG_EIAM      0x00890u
#define IXGBE_REG_GPIE      0x00898u
#define IXGBE_REG_IVAR(n)   (0x00900u + ((n) * 4u))
#define IXGBE_REG_RCTL      0x03000u
#define IXGBE_REG_FCRTL(n)  (0x03220u + ((n) * 4u))
#define IXGBE_REG_FCRTH(n)  (0x03260u + ((n) * 4u))
#define IXGBE_REG_FCCFG     0x03D00u
#define IXGBE_REG_TCTL      0x00600u
#define IXGBE_REG_TIPG      0x00620u
#define IXGBE_REG_LINKS     0x042A4u
#define IXGBE_REG_RXCSUM    0x05000u
#define IXGBE_REG_MTA       0x05200u
#define IXGBE_REG_RAL       0x05400u
#define IXGBE_REG_RAH       0x05404u
#define IXGBE_REG_RETA      0x0EB00u
#define IXGBE_REG_RSSRK     0x0EB80u
#define IXGBE_REG_MRQC      0x0EC80u

static inline u32 ixgbe_rdbal(u32 q)  { return 0x01000u + q * 0x40u; }
static inline u32 ixgbe_rdbah(u32 q)  { return 0x01004u + q * 0x40u; }
static inline u32 ixgbe_rdlen(u32 q)  { return 0x01008u + q * 0x40u; }
static inline u32 ixgbe_rdh(u32 q)    { return 0x01010u + q * 0x40u; }
static inline u32 ixgbe_rdt(u32 q)    { return 0x01018u + q * 0x40u; }
static inline u32 ixgbe_rxdctl(u32 q) { return 0x01028u + q * 0x40u; }
static inline u32 ixgbe_srrctl(u32 q) { return 0x02100u + q * 0x40u; }
static inline u32 ixgbe_tdbal(u32 q)  { return 0x06000u + q * 0x40u; }
static inline u32 ixgbe_tdbah(u32 q)  { return 0x06004u + q * 0x40u; }
static inline u32 ixgbe_tdlen(u32 q)  { return 0x06008u + q * 0x40u; }
static inline u32 ixgbe_tdh(u32 q)    { return 0x06010u + q * 0x40u; }
static inline u32 ixgbe_tdt(u32 q)    { return 0x06018u + q * 0x40u; }
static inline u32 ixgbe_txdctl(u32 q) { return 0x06028u + q * 0x40u; }

#define IXGBE_CTRL_RST      (1u << 26)
#define IXGBE_CTRL_SLU      (1u << 6)
#define IXGBE_STATUS_LU     (1u << 1)
#define IXGBE_LINKS_UP      (1u << 7)
#define IXGBE_LINKS_SPEED_M (3u << 28)
#define IXGBE_LINKS_10G     (3u << 28)
#define IXGBE_LINKS_1G      (2u << 28)
#define IXGBE_LINKS_100M    (1u << 28)
#define IXGBE_RAH_AV        (1u << 31)
#define IXGBE_GPIE_MSIX     (1u << 0)
#define IXGBE_IVAR_VALID    (1u << 7)
#define IXGBE_FCCFG_TFCE    (1u << 3)
#define IXGBE_RXCSUM_IPPCSE (1u << 12)
#define IXGBE_MRQC_RSSEN    0x00000001u
#define IXGBE_MRQC_RSS_IPV4 (1u << 16)
#define IXGBE_MRQC_RSS_TCP4 (1u << 17)
#define IXGBE_MRQC_RSS_IPV6 (1u << 20)
#define IXGBE_MRQC_RSS_TCP6 (1u << 21)

#define IXGBE_RX_DD         0x01u
#define IXGBE_TX_EOP        0x01u
#define IXGBE_TX_IFCS       0x02u
#define IXGBE_TX_RS         0x08u
#define IXGBE_TX_DD         0x01u

#define IXGBE_MAX_QUEUES    64u
#define IXGBE_ACTIVE_CAP    8u
#define IXGBE_RX_DESC_COUNT 128u
#define IXGBE_TX_DESC_COUNT 64u
#define IXGBE_RX_BUF_SIZE   2048u
#define IXGBE_TX_BUF_SIZE   2048u

typedef struct __attribute__((packed)) {
    u64 addr;
    u16 length;
    u16 checksum;
    u8  status;
    u8  errors;
    u16 vlan;
} ixgbe_rx_desc_t;

typedef struct __attribute__((packed)) {
    u64 addr;
    u16 length;
    u8  cso;
    u8  cmd;
    u8  status;
    u8  css;
    u16 special;
} ixgbe_tx_desc_t;

typedef struct {
    u16              qidx;
    ixgbe_rx_desc_t *rx_descs;
    ixgbe_tx_desc_t *tx_descs;
    u64              rx_desc_phys;
    u64              tx_desc_phys;
    u8              *rx_bufs[IXGBE_RX_DESC_COUNT];
    u64              rx_phys[IXGBE_RX_DESC_COUNT];
    u8              *tx_bufs[IXGBE_TX_DESC_COUNT];
    u64              tx_phys[IXGBE_TX_DESC_COUNT];
    u32              rx_cur;
    u32              tx_cur;
    spinlock_t       tx_lock;
    spinlock_t       rx_lock;
    net_napi_t       napi;
    u8               msix_vec;
    u8               scratch[IXGBE_RX_BUF_SIZE];
} ixgbe_queue_t;

typedef struct {
    u64 tx_attempts, tx_ok, tx_drop, tx_timeouts;
    u64 rx_packets, rx_bytes, rx_drops;
    u64 watchdog_resets;
} ixgbe_stats_t;

static const u16 g_ixgbe_ids[] = {
    0x10B6, 0x10DB,         /* 82598 */
    0x10FB, 0x10FC,         /* 82599ES / 82599EN */
    0x1528,                 /* X540-AT2 */
    0x1563,                 /* X550-AT2 */
    0x15AC, 0x15AD, 0x15AE, /* X552 / X553 */
};

static const u8 g_ixgbe_rss_key[40] = {
    0x6D, 0x5A, 0x56, 0xDA, 0x25, 0x5B, 0x0E, 0xC2,
    0x41, 0x67, 0x25, 0x3D, 0x43, 0xA3, 0x8F, 0xB0,
    0xD0, 0xCA, 0x2B, 0xCB, 0xAE, 0x7B, 0x30, 0xB4,
    0x77, 0xCB, 0x2D, 0xA3, 0x80, 0x30, 0xF2, 0x0C,
    0x6A, 0x42, 0xB7, 0x3B, 0xBE, 0xAC, 0x01, 0xFA
};

static void *g_mmio;
static u8 g_mac[6];
static bool g_ready;
static bool g_msix_enabled;
static u16  g_active_queues;
static volatile u64 g_msix_irqs;
static ixgbe_queue_t g_q[IXGBE_ACTIVE_CAP];
static ixgbe_stats_t g_stats;

static u32 ixgbe_read(u32 off) { return *(volatile u32 *)((u64)g_mmio + off); }
static void ixgbe_write(u32 off, u32 val) {
    *(volatile u32 *)((u64)g_mmio + off) = val;
    (void)*(volatile u32 *)((u64)g_mmio + IXGBE_REG_STATUS);
}

bool ixgbe_is_ready(void) { return g_ready; }
u16  ixgbe_queue_pairs(void) { return IXGBE_MAX_QUEUES; }
u16  ixgbe_active_queues(void) { return g_active_queues; }

bool ixgbe_link_up(void) {
    if (!g_ready || !g_mmio) return false;
    if (ixgbe_read(IXGBE_REG_LINKS) & IXGBE_LINKS_UP) return true;
    return (ixgbe_read(IXGBE_REG_STATUS) & IXGBE_STATUS_LU) != 0;
}

u32 ixgbe_link_speed_mbps(void) {
    if (!g_ready || !g_mmio) return 0;
    u32 lk = ixgbe_read(IXGBE_REG_LINKS);
    if (!(lk & IXGBE_LINKS_UP)) return 0;
    u32 spd = lk & IXGBE_LINKS_SPEED_M;
    if (spd == IXGBE_LINKS_10G) return 10000u;
    if (spd == IXGBE_LINKS_1G) return 1000u;
    if (spd == IXGBE_LINKS_100M) return 100u;
    return 10000u;
}

static void ixgbe_msix_isr(interrupt_frame_t *frame) {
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

static int ixgbe_poll_queue(ixgbe_queue_t *qu, int budget) {
    if (!g_ready || !qu || !qu->rx_descs) return 0;
    int work = 0;
    for (int loops = 0; loops < budget; loops++) {
        u16 length = 0;
        u64 f = spin_lock_irqsave(&qu->rx_lock);
        ixgbe_rx_desc_t *d = &qu->rx_descs[qu->rx_cur];
        if (!(d->status & IXGBE_RX_DD)) {
            spin_unlock_irqrestore(&qu->rx_lock, f);
            break;
        }
        length = d->length;
        d->status = 0;
        d->errors = 0;
        u32 idx = qu->rx_cur;
        ixgbe_write(ixgbe_rdt(qu->qidx), idx);
        if (length > 0 && length <= IXGBE_RX_BUF_SIZE) {
            memcpy(qu->scratch, qu->rx_bufs[idx], length);
            __atomic_fetch_add(&g_stats.rx_packets, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_stats.rx_bytes, length, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&g_stats.rx_drops, 1ULL, __ATOMIC_RELAXED);
            length = 0;
        }
        qu->rx_cur = (idx + 1u) % IXGBE_RX_DESC_COUNT;
        spin_unlock_irqrestore(&qu->rx_lock, f);
        if (length) {
            net_receive(qu->scratch, length);
            work++;
        }
    }
    return work;
}

static int ixgbe_napi_poll(net_napi_t *n, int budget) {
    return ixgbe_poll_queue((ixgbe_queue_t *)n->dev, budget);
}

static void ixgbe_napi_arm(net_napi_t *n, bool enable) {
    if (!g_msix_enabled || !g_mmio) return;
    ixgbe_queue_t *qu = (ixgbe_queue_t *)n->dev;
    u32 mask = 1u << (qu->qidx & 31u);
    if (enable) ixgbe_write(IXGBE_REG_EIMS, mask);
    else        ixgbe_write(IXGBE_REG_EIMC, mask);
}

void ixgbe_poll(void) {
    if (!g_ready) return;
    for (u16 q = 0; q < g_active_queues; q++) {
        (void)ixgbe_poll_queue(&g_q[q], (int)IXGBE_RX_DESC_COUNT);
    }
}

void ixgbe_watchdog_reset(void) {
    if (!g_ready || !g_mmio) return;
    __atomic_fetch_add(&g_stats.watchdog_resets, 1ULL, __ATOMIC_RELAXED);
    kprintf("[ixgbe] watchdog reset triggered (resets=%lu)\n",
            (unsigned long)g_stats.watchdog_resets);
    ixgbe_write(IXGBE_REG_CTRL, ixgbe_read(IXGBE_REG_CTRL) | IXGBE_CTRL_RST);
    for (u32 i = 0; i < 100000u; i++) {
        if (!(ixgbe_read(IXGBE_REG_CTRL) & IXGBE_CTRL_RST)) break;
        __asm__ volatile("pause");
    }
    for (u16 q = 0; q < g_active_queues; q++) {
        ixgbe_write(ixgbe_rdh(q), 0);
        ixgbe_write(ixgbe_rdt(q), IXGBE_RX_DESC_COUNT - 1u);
        ixgbe_write(ixgbe_tdh(q), 0);
        ixgbe_write(ixgbe_tdt(q), 0);
        g_q[q].rx_cur = 0;
        g_q[q].tx_cur = 0;
        ixgbe_write(ixgbe_rxdctl(q), 0x01000000u);
        ixgbe_write(ixgbe_txdctl(q), 0x01000000u);
    }
}

static void ixgbe_send_packet(const void *buf, usize len) {
    __atomic_fetch_add(&g_stats.tx_attempts, 1ULL, __ATOMIC_RELAXED);
    if (!g_ready || !buf || len == 0 || len > IXGBE_TX_BUF_SIZE) {
        __atomic_fetch_add(&g_stats.tx_drop, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    u16 qsel = 0;
    if (g_active_queues > 1) {
        qsel = net_rss_select_queue(buf, len, g_active_queues);
        if (qsel >= g_active_queues) qsel = 0;
    }
    ixgbe_queue_t *qu = &g_q[qsel];
    u64 f = spin_lock_irqsave(&qu->tx_lock);
    u32 idx = qu->tx_cur;
    if (!(qu->tx_descs[idx].status & IXGBE_TX_DD)) {
        __atomic_fetch_add(&g_stats.tx_drop, 1ULL, __ATOMIC_RELAXED);
        spin_unlock_irqrestore(&qu->tx_lock, f);
        return;
    }
    memcpy(qu->tx_bufs[idx], buf, len);
    qu->tx_descs[idx].addr = qu->tx_phys[idx];
    qu->tx_descs[idx].length = (u16)len;
    qu->tx_descs[idx].cso = 0;
    qu->tx_descs[idx].cmd = IXGBE_TX_EOP | IXGBE_TX_IFCS | IXGBE_TX_RS;
    qu->tx_descs[idx].status = 0;
    qu->tx_descs[idx].css = 0;
    qu->tx_descs[idx].special = 0;
    __asm__ volatile("" ::: "memory");
    qu->tx_cur = (idx + 1u) % IXGBE_TX_DESC_COUNT;
    ixgbe_write(ixgbe_tdt(qu->qidx), qu->tx_cur);
    spin_unlock_irqrestore(&qu->tx_lock, f);
    for (int i = 0; i < 100000; i++) {
        if (qu->tx_descs[idx].status & IXGBE_TX_DD) {
            __atomic_fetch_add(&g_stats.tx_ok, 1ULL, __ATOMIC_RELAXED);
            return;
        }
        __asm__ volatile("pause");
    }
    __atomic_fetch_add(&g_stats.tx_timeouts, 1ULL, __ATOMIC_RELAXED);
    if ((__atomic_load_n(&g_stats.tx_timeouts, __ATOMIC_RELAXED) % 8ULL) == 0ULL) {
        ixgbe_watchdog_reset();
    }
}

static void ixgbe_seam_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = __atomic_load_n(&g_stats.rx_packets, __ATOMIC_RELAXED);
    out->rx_bytes = __atomic_load_n(&g_stats.rx_bytes, __ATOMIC_RELAXED);
    out->rx_errors = __atomic_load_n(&g_stats.rx_drops, __ATOMIC_RELAXED);
    out->tx_packets = __atomic_load_n(&g_stats.tx_ok, __ATOMIC_RELAXED);
    out->tx_errors = __atomic_load_n(&g_stats.tx_drop, __ATOMIC_RELAXED) +
                     __atomic_load_n(&g_stats.tx_timeouts, __ATOMIC_RELAXED);
}

static u32 ixgbe_seam_status(void) {
    return g_ready && g_mmio ? ixgbe_read(IXGBE_REG_STATUS) : 0;
}

static bool ixgbe_alloc_queue(u16 q) {
    ixgbe_queue_t *qu = &g_q[q];
    memset(qu, 0, sizeof(*qu));
    qu->qidx = q;
    spin_init_ranked(&qu->tx_lock, LOCK_RANK_NIC, "ixgbe_tx");
    spin_init_ranked(&qu->rx_lock, LOCK_RANK_NIC, "ixgbe_rx");
    qu->rx_desc_phys = pmm_alloc_page();
    qu->tx_desc_phys = pmm_alloc_page();
    if (!qu->rx_desc_phys || !qu->tx_desc_phys) return false;
    qu->rx_descs = (ixgbe_rx_desc_t *)vmm_phys_to_virt(qu->rx_desc_phys);
    qu->tx_descs = (ixgbe_tx_desc_t *)vmm_phys_to_virt(qu->tx_desc_phys);
    memset(qu->rx_descs, 0, PAGE_SIZE);
    memset(qu->tx_descs, 0, PAGE_SIZE);
    for (u32 i = 0; i < IXGBE_RX_DESC_COUNT; i++) {
        qu->rx_phys[i] = pmm_alloc_page();
        if (!qu->rx_phys[i]) return false;
        qu->rx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->rx_phys[i]);
        memset(qu->rx_bufs[i], 0, IXGBE_RX_BUF_SIZE);
        qu->rx_descs[i].addr = qu->rx_phys[i];
    }
    for (u32 i = 0; i < IXGBE_TX_DESC_COUNT; i++) {
        qu->tx_phys[i] = pmm_alloc_page();
        if (!qu->tx_phys[i]) return false;
        qu->tx_bufs[i] = (u8 *)vmm_phys_to_virt(qu->tx_phys[i]);
        memset(qu->tx_bufs[i], 0, IXGBE_TX_BUF_SIZE);
        qu->tx_descs[i].addr = qu->tx_phys[i];
        qu->tx_descs[i].status = IXGBE_TX_DD;
    }
    ixgbe_write(ixgbe_srrctl(q), 0);
    ixgbe_write(ixgbe_rdbal(q), (u32)(qu->rx_desc_phys & 0xFFFFFFFFu));
    ixgbe_write(ixgbe_rdbah(q), (u32)(qu->rx_desc_phys >> 32));
    ixgbe_write(ixgbe_rdlen(q), IXGBE_RX_DESC_COUNT * (u32)sizeof(ixgbe_rx_desc_t));
    ixgbe_write(ixgbe_rdh(q), 0);
    ixgbe_write(ixgbe_rdt(q), IXGBE_RX_DESC_COUNT - 1u);
    ixgbe_write(ixgbe_tdbal(q), (u32)(qu->tx_desc_phys & 0xFFFFFFFFu));
    ixgbe_write(ixgbe_tdbah(q), (u32)(qu->tx_desc_phys >> 32));
    ixgbe_write(ixgbe_tdlen(q), IXGBE_TX_DESC_COUNT * (u32)sizeof(ixgbe_tx_desc_t));
    ixgbe_write(ixgbe_tdh(q), 0);
    ixgbe_write(ixgbe_tdt(q), 0);
    return true;
}

static void ixgbe_program_rss(void) {
    if (g_active_queues <= 1u) return;
    for (u32 i = 0; i < 10u; i++) {
        u32 word = (u32)g_ixgbe_rss_key[i * 4u] |
                   ((u32)g_ixgbe_rss_key[i * 4u + 1u] << 8) |
                   ((u32)g_ixgbe_rss_key[i * 4u + 2u] << 16) |
                   ((u32)g_ixgbe_rss_key[i * 4u + 3u] << 24);
        ixgbe_write(IXGBE_REG_RSSRK + i * 4u, word);
    }
    for (u32 i = 0; i < 32u; i++) {
        u32 val = 0;
        for (u32 b = 0; b < 4u; b++) {
            u32 q = (i * 4u + b) % g_active_queues;
            val |= (q & 0xFu) << (b * 8u);
        }
        ixgbe_write(IXGBE_REG_RETA + i * 4u, val);
    }
    ixgbe_write(IXGBE_REG_MRQC, IXGBE_MRQC_RSSEN | IXGBE_MRQC_RSS_IPV4 |
                                IXGBE_MRQC_RSS_TCP4 | IXGBE_MRQC_RSS_IPV6 |
                                IXGBE_MRQC_RSS_TCP6);
}

static void ixgbe_setup_msix(pci_device_t *nic) {
    g_msix_enabled = false;
    if (!pci_has_msix(nic)) return;
    u16 tbl = pci_msix_table_size(nic);
    if (tbl == 0) return;
    u16 want = g_active_queues;
    if (want > tbl) want = tbl;
    if (want > IXGBE_ACTIVE_CAP) want = IXGBE_ACTIVE_CAP;
    u8 vecs[IXGBE_ACTIVE_CAP];
    u32 dests[IXGBE_ACTIVE_CAP];
    for (u16 q = 0; q < want; q++) {
        vecs[q] = apic_alloc_msi_vector();
        dests[q] = 0;
        g_q[q].msix_vec = vecs[q];
        idt_register_handler(vecs[q], ixgbe_msix_isr);
    }
    if (!pci_enable_msix(nic, want, vecs, dests)) return;
    ixgbe_write(IXGBE_REG_GPIE, IXGBE_GPIE_MSIX);
    u32 eims = 0;
    for (u16 q = 0; q < want; q++) {
        u32 reg = IXGBE_REG_IVAR(q >> 1);
        u32 shift = (q & 1u) ? 16u : 0u;
        u32 v = ixgbe_read(reg) & ~(0xFFFFu << shift);
        v |= (((u32)q | IXGBE_IVAR_VALID) | (((u32)q | IXGBE_IVAR_VALID) << 8)) << shift;
        ixgbe_write(reg, v);
        eims |= (1u << q);
    }
    ixgbe_write(IXGBE_REG_EIMC, 0xFFFFFFFFu);
    ixgbe_write(IXGBE_REG_EIAC, eims);
    ixgbe_write(IXGBE_REG_EIAM, eims);
    ixgbe_write(IXGBE_REG_EIMS, eims);
    g_msix_enabled = true;
}

static void ixgbe_enable_rxtx(void) {
    ixgbe_write(IXGBE_REG_IMASK, 0);
    ixgbe_write(IXGBE_REG_CTRL, ixgbe_read(IXGBE_REG_CTRL) | IXGBE_CTRL_SLU);
    for (u32 i = 0; i < 128u; i++) ixgbe_write(IXGBE_REG_MTA + i * 4u, 0);
    /* DCB/802.3x flow control */
    ixgbe_write(IXGBE_REG_FCRTL(0), 0x00008000u | (1u << 31));
    ixgbe_write(IXGBE_REG_FCRTH(0), 0x00010000u | (1u << 31));
    ixgbe_write(IXGBE_REG_FCCFG, IXGBE_FCCFG_TFCE);
    ixgbe_write(IXGBE_REG_RXCSUM, IXGBE_RXCSUM_IPPCSE);
    ixgbe_write(IXGBE_REG_RCTL, (1u << 1) | (1u << 3) | (1u << 4) |
                                (1u << 15) | (1u << 26));
    ixgbe_write(IXGBE_REG_TCTL, (1u << 1) | (1u << 3) | (15u << 4) | (64u << 12));
    ixgbe_write(IXGBE_REG_TIPG, 10u | (8u << 10) | (6u << 20));
    for (u16 q = 0; q < g_active_queues; q++) {
        ixgbe_write(ixgbe_rxdctl(q), 0x01000000u);
        ixgbe_write(ixgbe_txdctl(q), 0x01000000u);
    }
    ixgbe_program_rss();
}

static pci_device_t *ixgbe_find_pci(void) {
    u32 n = pci_device_count();
    for (u32 i = 0; i < n; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x8086 || d->class_id != 0x02) continue;
        for (usize j = 0; j < sizeof(g_ixgbe_ids) / sizeof(g_ixgbe_ids[0]); j++) {
            if (d->device_id == g_ixgbe_ids[j]) return d;
        }
    }
    return NULL;
}

bool ixgbe_init(void) {
    pci_device_t *nic = ixgbe_find_pci();
    if (!nic) return false;
    kprintf("[ixgbe] found Intel %04x:%04x at %02x:%02x.%u\n",
            nic->vendor_id, nic->device_id, nic->bus, nic->slot, nic->func);
    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);
    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type == PCI_BAR_IO || !bar0.base) {
        kprintf("[ixgbe] invalid BAR0\n");
        return false;
    }
    g_mmio = vmm_phys_to_virt(bar0.base);
    u64 *pml4 = vmm_get_kernel_pml4();
    for (u64 i = 0; i < 512 * 1024; i += 4096) {
        vmm_map_page(pml4, (u64)g_mmio + i, bar0.base + i,
                     VMM_FLAG_WRITE | VMM_FLAG_NOCACHE);
    }
    __asm__ volatile("mov %%cr3, %%rax; mov %%rax, %%cr3" ::: "rax", "memory");

    u32 lo = ixgbe_read(IXGBE_REG_RAL);
    u32 hi = ixgbe_read(IXGBE_REG_RAH);
    g_mac[0] = (u8)(lo & 0xFF);
    g_mac[1] = (u8)((lo >> 8) & 0xFF);
    g_mac[2] = (u8)((lo >> 16) & 0xFF);
    g_mac[3] = (u8)((lo >> 24) & 0xFF);
    g_mac[4] = (u8)(hi & 0xFF);
    g_mac[5] = (u8)((hi >> 8) & 0xFF);
    if ((g_mac[0] | g_mac[1] | g_mac[2] | g_mac[3] | g_mac[4] | g_mac[5]) == 0) {
        g_mac[0] = 0x52; g_mac[1] = 0x54; g_mac[2] = 0x00;
        g_mac[3] = (u8)nic->bus; g_mac[4] = (u8)nic->slot; g_mac[5] = 0x20;
    }
    ixgbe_write(IXGBE_REG_RAL, (u32)g_mac[0] | ((u32)g_mac[1] << 8) |
                               ((u32)g_mac[2] << 16) | ((u32)g_mac[3] << 24));
    ixgbe_write(IXGBE_REG_RAH, (u32)g_mac[4] | ((u32)g_mac[5] << 8) | IXGBE_RAH_AV);
    kprintf("[ixgbe] MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
            g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);

    u32 cpus = smp_cpu_count();
    if (cpus == 0) cpus = 1;
    if (cpus > IXGBE_ACTIVE_CAP) cpus = IXGBE_ACTIVE_CAP;
    g_active_queues = 0;
    for (u16 q = 0; q < (u16)cpus; q++) {
        if (!ixgbe_alloc_queue(q)) {
            if (q == 0) {
                kprintf("[ixgbe] ring allocation failed\n");
                return false;
            }
            break;
        }
        g_active_queues++;
    }
    ixgbe_enable_rxtx();
    ixgbe_setup_msix(nic);
    for (u16 q = 0; q < g_active_queues; q++) {
        net_napi_init(&g_q[q].napi, "ixgbe", q, NET_NAPI_BUDGET,
                      ixgbe_napi_poll, ixgbe_napi_arm, &g_q[q]);
        net_napi_register(&g_q[q].napi);
    }

    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = ixgbe_send_packet;
    g_net_iface.poll = ixgbe_poll;
    g_net_iface.link_up = ixgbe_link_up;
    g_net_iface.name = "ixgbe";
    g_net_iface.stats = ixgbe_seam_stats;
    g_net_iface.status_word = ixgbe_seam_status;
    g_ready = true;
    kprintf("[ixgbe] ready queues=%u/%u msix=%s rss=%s fc=on link=%s speed=%uMbps\n",
            (unsigned)g_active_queues, (unsigned)IXGBE_MAX_QUEUES,
            g_msix_enabled ? "on" : "poll",
            g_active_queues > 1 ? "on" : "off",
            ixgbe_link_up() ? "up" : "down",
            ixgbe_link_speed_mbps());
    return true;
}
