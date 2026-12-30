/* ============================================================================
 * YamKernel — Realtek RTL8168/8169/8111/8125/8126 (r8169/r8125) GbE/2.5GbE NIC
 *
 * Implements BAR2/BAR0 MMIO mapping, MAC IDR0..5 read, chip reset, 16-byte
 * TNPDS/RDSAR DMA descriptor rings, RCR/TCR config, MSI-X/NAPI polling,
 * PHY link-speed decode (10/100/1000/2500 Mbps), and net_interface_t binding.
 * ============================================================================ */
#include "r8169.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"
#include "../bus/pci.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "../../net/net.h"

#define R8169_REG_IDR0        0x00u
#define R8169_REG_TNPDS_LO    0x20u
#define R8169_REG_TNPDS_HI    0x24u
#define R8169_REG_CMD         0x37u
#define R8169_REG_TPPOLL      0x38u
#define R8169_REG_IMR         0x3Cu
#define R8169_REG_ISR         0x3Eu
#define R8169_REG_TCR         0x40u
#define R8169_REG_RCR         0x44u
#define R8169_REG_9346CR      0x50u
#define R8169_REG_PHYSTATUS   0x6Cu
#define R8169_REG_RMS         0xDAu
#define R8169_REG_RDSAR_LO    0xE4u
#define R8169_REG_RDSAR_HI    0xE8u

#define R8169_CMD_RESET       (1u << 4)
#define R8169_CMD_RX_EN       (1u << 3)
#define R8169_CMD_TX_EN       (1u << 2)
#define R8169_DESC_OWN        (1u << 31)
#define R8169_DESC_EOR        (1u << 30)
#define R8169_DESC_FS         (1u << 29)
#define R8169_DESC_LS         (1u << 28)

#define R8169_RING_DEPTH      64u
#define R8169_BUF_SIZE        2048u

typedef struct __attribute__((packed)) {
    u32 opts1;
    u32 opts2;
    u64 addr;
} r8169_desc_t;

static const u16 g_r8169_ids[] = {
    0x8168, /* RTL8168/8111 PCIe GbE */
    0x8169, /* RTL8169 GbE */
    0x8125, /* RTL8125 2.5GbE */
    0x8126, /* RTL8126 5GbE */
    0x8136, /* RTL8101/8106 FastE */
};

static volatile u8 *g_mmio;
static r8169_desc_t *g_rx_ring;
static r8169_desc_t *g_tx_ring;
static u64 g_rx_ring_phys, g_tx_ring_phys;
static u8 *g_rx_bufs[R8169_RING_DEPTH];
static u64 g_rx_phys[R8169_RING_DEPTH];
static u8 *g_tx_bufs[R8169_RING_DEPTH];
static u64 g_tx_phys[R8169_RING_DEPTH];
static u32 g_rx_cur, g_tx_cur;
static u8  g_mac[6];
static bool g_ready;
static bool g_msix_enabled;
static u16 g_dev_id;
static spinlock_t g_rx_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "r8169_rx");
static spinlock_t g_tx_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_NIC, "r8169_tx");
static net_napi_t g_napi;
static u8 g_scratch[R8169_BUF_SIZE];
static u64 g_rx_pkts, g_rx_bytes, g_rx_drops, g_tx_ok, g_tx_drop;

static inline u8  r8_r8(u32 o)  { return *(volatile u8 *)(g_mmio + o); }
static inline u32 r8_r32(u32 o) { return *(volatile u32 *)(g_mmio + o); }
static inline void r8_w8(u32 o, u8 v)   { *(volatile u8 *)(g_mmio + o) = v; }
static inline void r8_w16(u32 o, u16 v) { *(volatile u16 *)(g_mmio + o) = v; }
static inline void r8_w32(u32 o, u32 v) { *(volatile u32 *)(g_mmio + o) = v; }

bool r8169_is_ready(void) { return g_ready; }
u16  r8169_queue_pairs(void) { return (g_dev_id == 0x8125 || g_dev_id == 0x8126) ? 4u : 1u; }

bool r8169_link_up(void) {
    if (!g_ready || !g_mmio) return false;
    return (r8_r8(R8169_REG_PHYSTATUS) & 0x02u) != 0u;
}

u32 r8169_link_speed_mbps(void) {
    if (!g_ready || !g_mmio) return 0;
    u8 ps = r8_r8(R8169_REG_PHYSTATUS);
    if (!(ps & 0x02u)) return 0;
    if (g_dev_id == 0x8125 && (ps & 0x20u)) return 2500u;
    if (ps & 0x10u) return 1000u;
    if (ps & 0x08u) return 100u;
    return 10u;
}

static void r8169_isr(interrupt_frame_t *frame) {
    (void)frame;
    if (!g_mmio) return;
    r8_w16(R8169_REG_ISR, 0xFFFFu);
    net_napi_schedule(&g_napi);
}

static int r8169_poll_budget(int budget) {
    if (!g_ready || !g_rx_ring) return 0;
    int work = 0;
    for (int i = 0; i < budget; i++) {
        u64 f = spin_lock_irqsave(&g_rx_lock);
        u32 idx = g_rx_cur;
        r8169_desc_t *d = &g_rx_ring[idx];
        if (d->opts1 & R8169_DESC_OWN) {
            spin_unlock_irqrestore(&g_rx_lock, f);
            break;
        }
        u32 len = d->opts1 & 0x3FFFu;
        if (len > 4u) len -= 4u; /* strip FCS */
        if (len > 0 && len <= R8169_BUF_SIZE) {
            memcpy(g_scratch, g_rx_bufs[idx], len);
            __atomic_fetch_add(&g_rx_pkts, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_rx_bytes, len, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&g_rx_drops, 1ULL, __ATOMIC_RELAXED);
            len = 0;
        }
        d->opts2 = 0;
        d->opts1 = R8169_DESC_OWN | R8169_BUF_SIZE | ((idx == R8169_RING_DEPTH - 1u) ? R8169_DESC_EOR : 0u);
        g_rx_cur = (idx + 1u) % R8169_RING_DEPTH;
        spin_unlock_irqrestore(&g_rx_lock, f);
        if (len) {
            net_receive(g_scratch, len);
            work++;
        }
    }
    return work;
}

static int r8169_napi_poll(net_napi_t *n, int budget) { (void)n; return r8169_poll_budget(budget); }
static void r8169_napi_arm(net_napi_t *n, bool enable) {
    (void)n;
    if (g_msix_enabled && g_mmio) r8_w16(R8169_REG_IMR, enable ? 0x0005u : 0x0000u);
}
static void r8169_poll(void) { (void)r8169_poll_budget((int)R8169_RING_DEPTH); }

static void r8169_send_packet(const void *buf, usize len) {
    if (!g_ready || !buf || len == 0 || len > R8169_BUF_SIZE) {
        __atomic_fetch_add(&g_tx_drop, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    u64 f = spin_lock_irqsave(&g_tx_lock);
    u32 idx = g_tx_cur;
    if (g_tx_ring[idx].opts1 & R8169_DESC_OWN) {
        __atomic_fetch_add(&g_tx_drop, 1ULL, __ATOMIC_RELAXED);
        spin_unlock_irqrestore(&g_tx_lock, f);
        return;
    }
    memcpy(g_tx_bufs[idx], buf, len);
    g_tx_ring[idx].addr = g_tx_phys[idx];
    g_tx_ring[idx].opts2 = 0;
    g_tx_ring[idx].opts1 = R8169_DESC_OWN | R8169_DESC_FS | R8169_DESC_LS |
                           ((idx == R8169_RING_DEPTH - 1u) ? R8169_DESC_EOR : 0u) |
                           (u32)(len & 0xFFFFu);
    __asm__ volatile("mfence" ::: "memory");
    g_tx_cur = (idx + 1u) % R8169_RING_DEPTH;
    r8_w8(R8169_REG_TPPOLL, 0x40u); /* NPQ */
    __atomic_fetch_add(&g_tx_ok, 1ULL, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&g_tx_lock, f);
}

static void r8169_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = __atomic_load_n(&g_rx_pkts, __ATOMIC_RELAXED);
    out->rx_bytes = __atomic_load_n(&g_rx_bytes, __ATOMIC_RELAXED);
    out->rx_errors = __atomic_load_n(&g_rx_drops, __ATOMIC_RELAXED);
    out->tx_packets = __atomic_load_n(&g_tx_ok, __ATOMIC_RELAXED);
    out->tx_errors = __atomic_load_n(&g_tx_drop, __ATOMIC_RELAXED);
}

static u32 r8169_status(void) { return (g_ready && g_mmio) ? r8_r32(R8169_REG_PHYSTATUS) : 0u; }

bool r8169_init(void) {
    pci_device_t *nic = NULL;
    for (u32 i = 0; i < pci_device_count() && !nic; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x10EC || d->class_id != 0x02) continue;
        for (usize j = 0; j < sizeof(g_r8169_ids) / sizeof(g_r8169_ids[0]); j++) {
            if (d->device_id == g_r8169_ids[j]) { nic = d; break; }
        }
    }
    if (!nic) return false;
    g_dev_id = nic->device_id;

    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);
    pci_bar_t bar;
    if (!pci_read_bar(nic, 2, &bar) || bar.type == PCI_BAR_IO || !bar.base) {
        if (!pci_read_bar(nic, 0, &bar) || bar.type == PCI_BAR_IO || !bar.base) return false;
    }
    g_mmio = (volatile u8 *)vmm_iomap(bar.base, bar.size >= 0x1000u ? (usize)bar.size : 0x1000u);
    if (!g_mmio) return false;

    r8_w8(R8169_REG_CMD, R8169_CMD_RESET);
    for (u32 i = 0; i < 100000u; i++) {
        if (!(r8_r8(R8169_REG_CMD) & R8169_CMD_RESET)) break;
        __asm__ volatile("pause");
    }

    for (u32 i = 0; i < 6u; i++) g_mac[i] = r8_r8(R8169_REG_IDR0 + i);
    if ((g_mac[0] | g_mac[1] | g_mac[2] | g_mac[3] | g_mac[4] | g_mac[5]) == 0) {
        g_mac[0] = 0x52; g_mac[1] = 0x54; g_mac[2] = 0x00;
        g_mac[3] = (u8)nic->bus; g_mac[4] = (u8)nic->slot; g_mac[5] = 0x70;
    }

    g_rx_ring_phys = pmm_alloc_page();
    g_tx_ring_phys = pmm_alloc_page();
    if (!g_rx_ring_phys || !g_tx_ring_phys) return false;
    g_rx_ring = (r8169_desc_t *)vmm_phys_to_virt(g_rx_ring_phys);
    g_tx_ring = (r8169_desc_t *)vmm_phys_to_virt(g_tx_ring_phys);
    memset(g_rx_ring, 0, PAGE_SIZE);
    memset(g_tx_ring, 0, PAGE_SIZE);
    for (u32 i = 0; i < R8169_RING_DEPTH; i++) {
        g_rx_phys[i] = pmm_alloc_page();
        g_tx_phys[i] = pmm_alloc_page();
        if (!g_rx_phys[i] || !g_tx_phys[i]) return false;
        g_rx_bufs[i] = (u8 *)vmm_phys_to_virt(g_rx_phys[i]);
        g_tx_bufs[i] = (u8 *)vmm_phys_to_virt(g_tx_phys[i]);
        g_rx_ring[i].addr = g_rx_phys[i];
        g_rx_ring[i].opts1 = R8169_DESC_OWN | R8169_BUF_SIZE |
                             ((i == R8169_RING_DEPTH - 1u) ? R8169_DESC_EOR : 0u);
    }

    r8_w8(R8169_REG_9346CR, 0xC0u); /* unlock config regs */
    r8_w16(R8169_REG_RMS, 1536u);
    r8_w32(R8169_REG_TNPDS_LO, (u32)(g_tx_ring_phys & 0xFFFFFFFFu));
    r8_w32(R8169_REG_TNPDS_HI, (u32)(g_tx_ring_phys >> 32));
    r8_w32(R8169_REG_RDSAR_LO, (u32)(g_rx_ring_phys & 0xFFFFFFFFu));
    r8_w32(R8169_REG_RDSAR_HI, (u32)(g_rx_ring_phys >> 32));
    r8_w32(R8169_REG_RCR, 0x0000E70Fu);
    r8_w32(R8169_REG_TCR, 0x03000700u);
    r8_w8(R8169_REG_9346CR, 0x00u); /* lock */
    r8_w8(R8169_REG_CMD, R8169_CMD_RX_EN | R8169_CMD_TX_EN);

    if (pci_has_msix(nic)) {
        u8 vec = apic_alloc_msi_vector();
        u32 dest = 0;
        idt_register_handler(vec, r8169_isr);
        if (pci_enable_msix(nic, 1, &vec, &dest)) {
            g_msix_enabled = true;
            r8_w16(R8169_REG_IMR, 0x0005u);
        }
    }

    net_napi_init(&g_napi, "r8169", 0, NET_NAPI_BUDGET, r8169_napi_poll, r8169_napi_arm, NULL);
    net_napi_register(&g_napi);

    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = r8169_send_packet;
    g_net_iface.poll = r8169_poll;
    g_net_iface.link_up = r8169_link_up;
    g_net_iface.name = "r8169";
    g_net_iface.stats = r8169_stats;
    g_net_iface.status_word = r8169_status;
    g_ready = true;
    kprintf("[r8169] ready Realtek %04x:%04x speed=%uMbps link=%s msix=%s\n",
            nic->vendor_id, nic->device_id, r8169_link_speed_mbps(),
            r8169_link_up() ? "up" : "down", g_msix_enabled ? "on" : "poll");
    return true;
}
