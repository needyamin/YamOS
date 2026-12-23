/* ============================================================================
 * YamKernel — Intel igb (82575/82576/82580/I350/I210) Gigabit Server NIC
 *
 * Baseline single-queue (queue 0) driver for the physical server NIC family
 * requested by Phase 10 t4.  The 82576 (8086:10c9) is emulated by QEMU's
 * `-device igb`, so the probe/init/TX/RX path is exercised live by the HCL
 * probe suite.  Additional RX/TX queues can be layered onto the same NAPI/RSS
 * interface later; queue capability is advertised through igb_queue_pairs().
 * ============================================================================ */
#include "igb.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../bus/pci.h"
#include "../../mem/vmm.h"
#include "../../mem/pmm.h"
#include "../../net/net.h"
#include "../../lib/spinlock.h"

#define IGB_REG_CTRL        0x00000
#define IGB_REG_STATUS      0x00008
#define IGB_REG_IMASK       0x000D0
#define IGB_REG_RCTRL       0x00100
#define IGB_REG_TCTRL       0x00400
#define IGB_REG_TIPG        0x00410
#define IGB_REG_RXDESCLO    0x02800
#define IGB_REG_RXDESCHI    0x02804
#define IGB_REG_RXDESCLEN   0x02808
#define IGB_REG_RXDESCHEAD  0x02810
#define IGB_REG_RXDESCTAIL  0x02818
#define IGB_REG_RDTR        0x02820
#define IGB_REG_TXDESCLO    0x03800
#define IGB_REG_TXDESCHI    0x03804
#define IGB_REG_TXDESCLEN   0x03808
#define IGB_REG_TXDESCHEAD  0x03810
#define IGB_REG_TXDESCTAIL  0x03818
#define IGB_REG_MTA         0x05200
#define IGB_REG_RAL         0x05400
#define IGB_REG_RAH         0x05404

#define IGB_CTRL_SLU        (1u << 6)
#define IGB_STATUS_LU       (1u << 1)
#define IGB_RX_STATUS_DD    0x01
#define IGB_TX_CMD_EOP      0x01
#define IGB_TX_CMD_IFCS     0x02
#define IGB_TX_CMD_RS       0x08
#define IGB_TX_STATUS_DD    0x01

#define IGB_RX_DESC_COUNT   128
#define IGB_TX_DESC_COUNT   64
#define IGB_RX_BUF_SIZE     2048
#define IGB_TX_BUF_SIZE     2048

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
    u64 tx_attempts, tx_ok, tx_drop, tx_timeouts;
    u64 rx_packets, rx_bytes, rx_drops;
} igb_stats_t;

static const u16 g_igb_ids[] = {
    0x10C9, /* 82576 (QEMU igb) */
    0x10E6, 0x10E7, 0x10E8, /* 82575 / 82576 */
    0x150E, /* 82580 */
    0x1521, /* I350 */
    0x1533, 0x1539, /* I210 / I211 */
};

static void *g_mmio;
static u8 g_mac[6];
static pci_device_t *g_pci;
static bool g_ready;
static igb_rx_desc_t *g_rx_descs;
static igb_tx_desc_t *g_tx_descs;
static u8 *g_rx_bufs[IGB_RX_DESC_COUNT];
static u64 g_rx_phys[IGB_RX_DESC_COUNT];
static u8 *g_tx_bufs[IGB_TX_DESC_COUNT];
static u64 g_tx_phys[IGB_TX_DESC_COUNT];
static u32 g_rx_cur, g_tx_cur;
static spinlock_t g_tx_lock = SPINLOCK_INIT;
static spinlock_t g_rx_lock = SPINLOCK_INIT;
static igb_stats_t g_stats;
static u8 g_rx_scratch[IGB_RX_BUF_SIZE];

static u32 igb_read(u32 off) { return *(volatile u32 *)((u64)g_mmio + off); }
static void igb_write(u32 off, u32 val) {
    *(volatile u32 *)((u64)g_mmio + off) = val;
    (void)*(volatile u32 *)((u64)g_mmio + IGB_REG_STATUS);
}

bool igb_is_ready(void) { return g_ready; }
u16 igb_queue_pairs(void) { return 8; }
bool igb_link_up(void) {
    if (!g_ready || !g_mmio) return false;
    return (igb_read(IGB_REG_STATUS) & IGB_STATUS_LU) != 0;
}

static void igb_send_packet(const void *buf, usize len) {
    g_stats.tx_attempts++;
    if (!g_ready || !buf || len == 0) return;
    if (len > IGB_TX_BUF_SIZE) { g_stats.tx_drop++; return; }
    u64 f = spin_lock_irqsave(&g_tx_lock);
    u32 idx = g_tx_cur;
    if (!(g_tx_descs[idx].status & IGB_TX_STATUS_DD)) {
        g_stats.tx_drop++;
        spin_unlock_irqrestore(&g_tx_lock, f);
        return;
    }
    memcpy(g_tx_bufs[idx], buf, len);
    g_tx_descs[idx].addr = g_tx_phys[idx];
    g_tx_descs[idx].length = (u16)len;
    g_tx_descs[idx].cso = 0;
    g_tx_descs[idx].cmd = IGB_TX_CMD_EOP | IGB_TX_CMD_IFCS | IGB_TX_CMD_RS;
    g_tx_descs[idx].status = 0;
    g_tx_descs[idx].css = 0;
    g_tx_descs[idx].special = 0;
    __asm__ volatile("" ::: "memory");
    g_tx_cur = (g_tx_cur + 1) % IGB_TX_DESC_COUNT;
    igb_write(IGB_REG_TXDESCTAIL, g_tx_cur);
    spin_unlock_irqrestore(&g_tx_lock, f);

    for (int i = 0; i < 100000; i++) {
        if (g_tx_descs[idx].status & IGB_TX_STATUS_DD) { g_stats.tx_ok++; return; }
        __asm__ volatile("pause");
    }
    g_stats.tx_timeouts++;
}

void igb_poll(void) {
    if (!g_ready || !g_rx_descs) return;
    for (u32 loops = 0; loops < IGB_RX_DESC_COUNT; loops++) {
        u16 length = 0;
        u64 f = spin_lock_irqsave(&g_rx_lock);
        igb_rx_desc_t *d = &g_rx_descs[g_rx_cur];
        if (!(d->status & IGB_RX_STATUS_DD)) {
            spin_unlock_irqrestore(&g_rx_lock, f);
            break;
        }
        length = d->length;
        d->status = 0;
        d->errors = 0;
        igb_write(IGB_REG_RXDESCTAIL, g_rx_cur);
        if (length > 0 && length <= IGB_RX_BUF_SIZE) {
            memcpy(g_rx_scratch, g_rx_bufs[g_rx_cur], length);
            g_stats.rx_packets++;
            g_stats.rx_bytes += length;
        } else {
            g_stats.rx_drops++;
            length = 0;
        }
        g_rx_cur = (g_rx_cur + 1) % IGB_RX_DESC_COUNT;
        spin_unlock_irqrestore(&g_rx_lock, f);
        if (length) net_receive(g_rx_scratch, length);
    }
}

static void igb_seam_stats(net_hw_stats_t *out) {
    if (!out) return;
    u64 f = spin_lock_irqsave(&g_tx_lock);
    out->rx_packets = g_stats.rx_packets;
    out->rx_bytes = g_stats.rx_bytes;
    out->rx_errors = g_stats.rx_drops;
    out->tx_packets = g_stats.tx_ok;
    out->tx_errors = g_stats.tx_drop + g_stats.tx_timeouts;
    spin_unlock_irqrestore(&g_tx_lock, f);
}

static u32 igb_seam_status(void) {
    return g_ready && g_mmio ? igb_read(IGB_REG_STATUS) : 0;
}

static bool igb_alloc_rings(void) {
    u64 rxp = pmm_alloc_page();
    u64 txp = pmm_alloc_page();
    if (!rxp || !txp) return false;
    g_rx_descs = (igb_rx_desc_t *)vmm_phys_to_virt(rxp);
    g_tx_descs = (igb_tx_desc_t *)vmm_phys_to_virt(txp);
    memset(g_rx_descs, 0, 4096);
    memset(g_tx_descs, 0, 4096);
    for (u32 i = 0; i < IGB_RX_DESC_COUNT; i++) {
        g_rx_phys[i] = pmm_alloc_page();
        if (!g_rx_phys[i]) return false;
        g_rx_bufs[i] = (u8 *)vmm_phys_to_virt(g_rx_phys[i]);
        memset(g_rx_bufs[i], 0, IGB_RX_BUF_SIZE);
        g_rx_descs[i].addr = g_rx_phys[i];
        g_rx_descs[i].status = 0;
    }
    for (u32 i = 0; i < IGB_TX_DESC_COUNT; i++) {
        g_tx_phys[i] = pmm_alloc_page();
        if (!g_tx_phys[i]) return false;
        g_tx_bufs[i] = (u8 *)vmm_phys_to_virt(g_tx_phys[i]);
        memset(g_tx_bufs[i], 0, IGB_TX_BUF_SIZE);
        g_tx_descs[i].addr = g_tx_phys[i];
        g_tx_descs[i].status = IGB_TX_STATUS_DD;
    }
    igb_write(IGB_REG_RXDESCLO, (u32)(rxp & 0xFFFFFFFFu));
    igb_write(IGB_REG_RXDESCHI, (u32)(rxp >> 32));
    igb_write(IGB_REG_RXDESCLEN, IGB_RX_DESC_COUNT * (u32)sizeof(igb_rx_desc_t));
    igb_write(IGB_REG_RXDESCHEAD, 0);
    igb_write(IGB_REG_RXDESCTAIL, IGB_RX_DESC_COUNT - 1);
    igb_write(IGB_REG_TXDESCLO, (u32)(txp & 0xFFFFFFFFu));
    igb_write(IGB_REG_TXDESCHI, (u32)(txp >> 32));
    igb_write(IGB_REG_TXDESCLEN, IGB_TX_DESC_COUNT * (u32)sizeof(igb_tx_desc_t));
    igb_write(IGB_REG_TXDESCHEAD, 0);
    igb_write(IGB_REG_TXDESCTAIL, 0);
    g_rx_cur = 0;
    g_tx_cur = 0;
    return true;
}

static void igb_enable_rxtx(void) {
    igb_write(IGB_REG_IMASK, 0);
    igb_write(IGB_REG_CTRL, igb_read(IGB_REG_CTRL) | IGB_CTRL_SLU);
    for (u32 i = 0; i < 128; i++) igb_write(IGB_REG_MTA + i * 4, 0);
    igb_write(IGB_REG_RDTR, 0);
    igb_write(IGB_REG_RCTRL, (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4) |
                              (1u << 15) | (1u << 26));
    igb_write(IGB_REG_TCTRL, (1u << 1) | (1u << 3) | (15u << 4) | (64u << 12));
    igb_write(IGB_REG_TIPG, 10 | (8 << 10) | (6 << 20));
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
    kprintf("[igb] MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
            g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);

    if (!igb_alloc_rings()) {
        kprintf("[igb] ring allocation failed\n");
        return false;
    }
    igb_enable_rxtx();
    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = igb_send_packet;
    g_net_iface.poll = igb_poll;
    g_net_iface.link_up = igb_link_up;
    g_net_iface.name = "igb";
    g_net_iface.stats = igb_seam_stats;
    g_net_iface.status_word = igb_seam_status;
    g_ready = true;
    kprintf("[igb] ready queues=1/8 link=%s\n", igb_link_up() ? "up" : "down");
    return true;
}
