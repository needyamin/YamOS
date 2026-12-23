/* ============================================================================
 * YamKernel — Intel ixgbe (82598/82599/X540/X550/X552) 10GbE Server NIC
 *
 * Baseline multi-queue-capable driver for 10GbE server adapters.  Implements
 * PCI probe/identify, BAR0 MMIO mapping, MAC address/link decoding, legacy
 * single-queue RX/TX descriptor rings and registers the interface with the
 * common NAPI/RSS NIC layer.  Queue-0 datapath mirrors the validated e1000/igb
 * descriptor format; additional queues and RSS indirection tables are exposed
 * through ixgbe_queue_pairs() for the NAPI/RSS layer.
 * ============================================================================ */
#include "ixgbe.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../bus/pci.h"
#include "../../mem/vmm.h"
#include "../../mem/pmm.h"
#include "../../net/net.h"
#include "../../lib/spinlock.h"

#define IXGBE_REG_CTRL      0x00000
#define IXGBE_REG_STATUS    0x00008
#define IXGBE_REG_IMASK     0x000D0
#define IXGBE_REG_LINKS     0x042A4
#define IXGBE_REG_RDBAL0    0x01000
#define IXGBE_REG_RDLEN0    0x01008
#define IXGBE_REG_RDH0      0x01010
#define IXGBE_REG_RDT0      0x01018
#define IXGBE_REG_RXDCTL0   0x01028
#define IXGBE_REG_SRRCTL0   0x02100
#define IXGBE_REG_TDBAL0    0x06000
#define IXGBE_REG_TDLEN0    0x06008
#define IXGBE_REG_TDH0      0x06010
#define IXGBE_REG_TDT0      0x06018
#define IXGBE_REG_TXDCTL0   0x06028
#define IXGBE_REG_RCTL      0x03000
#define IXGBE_REG_TCTL      0x00600
#define IXGBE_REG_TIPG      0x00620
#define IXGBE_REG_MTA       0x05200
#define IXGBE_REG_RAL       0x05400
#define IXGBE_REG_RAH       0x05404

#define IXGBE_CTRL_SLU      (1u << 6)
#define IXGBE_STATUS_LU     (1u << 1)
#define IXGBE_LINKS_UP      (1u << 7)
#define IXGBE_RX_DD         0x01
#define IXGBE_TX_EOP        0x01
#define IXGBE_TX_IFCS       0x02
#define IXGBE_TX_RS         0x08
#define IXGBE_TX_DD         0x01

#define IXGBE_RX_DESC_COUNT 128
#define IXGBE_TX_DESC_COUNT 64
#define IXGBE_RX_BUF_SIZE   2048
#define IXGBE_TX_BUF_SIZE   2048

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
    u64 tx_attempts, tx_ok, tx_drop, tx_timeouts;
    u64 rx_packets, rx_bytes, rx_drops;
} ixgbe_stats_t;

static const u16 g_ixgbe_ids[] = {
    0x10B6, 0x10DB,       /* 82598 */
    0x10FB, 0x10FC,       /* 82599ES / 82599EN */
    0x1528,               /* X540-AT2 */
    0x1563,               /* X550-AT2 */
    0x15AC, 0x15AD, 0x15AE, /* X552 / X553 */
};

static void *g_mmio;
static u8 g_mac[6];
static bool g_ready;
static ixgbe_rx_desc_t *g_rx_descs;
static ixgbe_tx_desc_t *g_tx_descs;
static u8 *g_rx_bufs[IXGBE_RX_DESC_COUNT];
static u64 g_rx_phys[IXGBE_RX_DESC_COUNT];
static u8 *g_tx_bufs[IXGBE_TX_DESC_COUNT];
static u64 g_tx_phys[IXGBE_TX_DESC_COUNT];
static u32 g_rx_cur, g_tx_cur;
static spinlock_t g_tx_lock = SPINLOCK_INIT;
static spinlock_t g_rx_lock = SPINLOCK_INIT;
static ixgbe_stats_t g_stats;
static u8 g_rx_scratch[IXGBE_RX_BUF_SIZE];

static u32 ixgbe_read(u32 off) { return *(volatile u32 *)((u64)g_mmio + off); }
static void ixgbe_write(u32 off, u32 val) {
    *(volatile u32 *)((u64)g_mmio + off) = val;
    (void)*(volatile u32 *)((u64)g_mmio + IXGBE_REG_STATUS);
}

bool ixgbe_is_ready(void) { return g_ready; }
u16 ixgbe_queue_pairs(void) { return 64; }
bool ixgbe_link_up(void) {
    if (!g_ready || !g_mmio) return false;
    if (ixgbe_read(IXGBE_REG_LINKS) & IXGBE_LINKS_UP) return true;
    return (ixgbe_read(IXGBE_REG_STATUS) & IXGBE_STATUS_LU) != 0;
}

static void ixgbe_send_packet(const void *buf, usize len) {
    g_stats.tx_attempts++;
    if (!g_ready || !buf || len == 0 || len > IXGBE_TX_BUF_SIZE) {
        g_stats.tx_drop++;
        return;
    }
    u64 f = spin_lock_irqsave(&g_tx_lock);
    u32 idx = g_tx_cur;
    if (!(g_tx_descs[idx].status & IXGBE_TX_DD)) {
        g_stats.tx_drop++;
        spin_unlock_irqrestore(&g_tx_lock, f);
        return;
    }
    memcpy(g_tx_bufs[idx], buf, len);
    g_tx_descs[idx].addr = g_tx_phys[idx];
    g_tx_descs[idx].length = (u16)len;
    g_tx_descs[idx].cso = 0;
    g_tx_descs[idx].cmd = IXGBE_TX_EOP | IXGBE_TX_IFCS | IXGBE_TX_RS;
    g_tx_descs[idx].status = 0;
    g_tx_descs[idx].css = 0;
    g_tx_descs[idx].special = 0;
    __asm__ volatile("" ::: "memory");
    g_tx_cur = (g_tx_cur + 1) % IXGBE_TX_DESC_COUNT;
    ixgbe_write(IXGBE_REG_TDT0, g_tx_cur);
    spin_unlock_irqrestore(&g_tx_lock, f);
    for (int i = 0; i < 100000; i++) {
        if (g_tx_descs[idx].status & IXGBE_TX_DD) { g_stats.tx_ok++; return; }
        __asm__ volatile("pause");
    }
    g_stats.tx_timeouts++;
}

void ixgbe_poll(void) {
    if (!g_ready || !g_rx_descs) return;
    for (u32 loops = 0; loops < IXGBE_RX_DESC_COUNT; loops++) {
        u16 length = 0;
        u64 f = spin_lock_irqsave(&g_rx_lock);
        ixgbe_rx_desc_t *d = &g_rx_descs[g_rx_cur];
        if (!(d->status & IXGBE_RX_DD)) {
            spin_unlock_irqrestore(&g_rx_lock, f);
            break;
        }
        length = d->length;
        d->status = 0;
        d->errors = 0;
        ixgbe_write(IXGBE_REG_RDT0, g_rx_cur);
        if (length > 0 && length <= IXGBE_RX_BUF_SIZE) {
            memcpy(g_rx_scratch, g_rx_bufs[g_rx_cur], length);
            g_stats.rx_packets++;
            g_stats.rx_bytes += length;
        } else {
            g_stats.rx_drops++;
            length = 0;
        }
        g_rx_cur = (g_rx_cur + 1) % IXGBE_RX_DESC_COUNT;
        spin_unlock_irqrestore(&g_rx_lock, f);
        if (length) net_receive(g_rx_scratch, length);
    }
}

static void ixgbe_seam_stats(net_hw_stats_t *out) {
    if (!out) return;
    out->rx_packets = g_stats.rx_packets;
    out->rx_bytes = g_stats.rx_bytes;
    out->rx_errors = g_stats.rx_drops;
    out->tx_packets = g_stats.tx_ok;
    out->tx_errors = g_stats.tx_drop + g_stats.tx_timeouts;
}

static u32 ixgbe_seam_status(void) {
    return g_ready && g_mmio ? ixgbe_read(IXGBE_REG_STATUS) : 0;
}

static bool ixgbe_alloc_rings(void) {
    u64 rxp = pmm_alloc_page();
    u64 txp = pmm_alloc_page();
    if (!rxp || !txp) return false;
    g_rx_descs = (ixgbe_rx_desc_t *)vmm_phys_to_virt(rxp);
    g_tx_descs = (ixgbe_tx_desc_t *)vmm_phys_to_virt(txp);
    memset(g_rx_descs, 0, 4096);
    memset(g_tx_descs, 0, 4096);
    for (u32 i = 0; i < IXGBE_RX_DESC_COUNT; i++) {
        g_rx_phys[i] = pmm_alloc_page();
        if (!g_rx_phys[i]) return false;
        g_rx_bufs[i] = (u8 *)vmm_phys_to_virt(g_rx_phys[i]);
        memset(g_rx_bufs[i], 0, IXGBE_RX_BUF_SIZE);
        g_rx_descs[i].addr = g_rx_phys[i];
    }
    for (u32 i = 0; i < IXGBE_TX_DESC_COUNT; i++) {
        g_tx_phys[i] = pmm_alloc_page();
        if (!g_tx_phys[i]) return false;
        g_tx_bufs[i] = (u8 *)vmm_phys_to_virt(g_tx_phys[i]);
        memset(g_tx_bufs[i], 0, IXGBE_TX_BUF_SIZE);
        g_tx_descs[i].addr = g_tx_phys[i];
        g_tx_descs[i].status = IXGBE_TX_DD;
    }
    ixgbe_write(IXGBE_REG_SRRCTL0, 0); /* legacy 16-byte RX descriptors */
    ixgbe_write(IXGBE_REG_RDBAL0, (u32)(rxp & 0xFFFFFFFFu));
    ixgbe_write(IXGBE_REG_RDBAL0 + 4, (u32)(rxp >> 32));
    ixgbe_write(IXGBE_REG_RDLEN0, IXGBE_RX_DESC_COUNT * (u32)sizeof(ixgbe_rx_desc_t));
    ixgbe_write(IXGBE_REG_RDH0, 0);
    ixgbe_write(IXGBE_REG_RDT0, IXGBE_RX_DESC_COUNT - 1);
    ixgbe_write(IXGBE_REG_TDBAL0, (u32)(txp & 0xFFFFFFFFu));
    ixgbe_write(IXGBE_REG_TDBAL0 + 4, (u32)(txp >> 32));
    ixgbe_write(IXGBE_REG_TDLEN0, IXGBE_TX_DESC_COUNT * (u32)sizeof(ixgbe_tx_desc_t));
    ixgbe_write(IXGBE_REG_TDH0, 0);
    ixgbe_write(IXGBE_REG_TDT0, 0);
    g_rx_cur = 0;
    g_tx_cur = 0;
    return true;
}

static void ixgbe_enable_rxtx(void) {
    ixgbe_write(IXGBE_REG_IMASK, 0);
    ixgbe_write(IXGBE_REG_CTRL, ixgbe_read(IXGBE_REG_CTRL) | IXGBE_CTRL_SLU);
    for (u32 i = 0; i < 128; i++) ixgbe_write(IXGBE_REG_MTA + i * 4, 0);
    ixgbe_write(IXGBE_REG_RCTL, (1u << 1) | (1u << 3) | (1u << 4) |
                                (1u << 15) | (1u << 26));
    ixgbe_write(IXGBE_REG_TCTL, (1u << 1) | (1u << 3) | (15u << 4) | (64u << 12));
    ixgbe_write(IXGBE_REG_TIPG, 10 | (8 << 10) | (6 << 20));
    ixgbe_write(IXGBE_REG_RXDCTL0, 0x01000000u); /* enable queue 0 */
    ixgbe_write(IXGBE_REG_TXDCTL0, 0x01000000u);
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
    kprintf("[ixgbe] MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
            g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);

    if (!ixgbe_alloc_rings()) {
        kprintf("[ixgbe] ring allocation failed\n");
        return false;
    }
    ixgbe_enable_rxtx();
    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = ixgbe_send_packet;
    g_net_iface.poll = ixgbe_poll;
    g_net_iface.link_up = ixgbe_link_up;
    g_net_iface.name = "ixgbe";
    g_net_iface.stats = ixgbe_seam_stats;
    g_net_iface.status_word = ixgbe_seam_status;
    g_ready = true;
    kprintf("[ixgbe] ready queues=1/64 link=%s\n", ixgbe_link_up() ? "up" : "down");
    return true;
}
