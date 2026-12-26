/* ============================================================================
 * YamKernel — VMware vmxnet3 Paravirtual NIC Driver (Phase 2, p2-1)
 *
 * Polled single-queue driver (1 TX + 1 RX queue) behind net_interface_t.
 * BAR0 = PT registers (IMR/TXPROD/RXPROD), BAR1 = VD registers
 * (VRRS/UVRS/DSAL/DSAH/CMD/MACL/MACH). All 25 interrupt lines are masked and
 * the completion rings are drained from poll() / send().
 * ============================================================================ */
#include "vmxnet3.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../bus/pci.h"
#include "../../mem/vmm.h"
#include "../../mem/pmm.h"
#include "../../net/net.h"
#include "../../lib/spinlock.h"

#define VMX3_TX_RING_SIZE  64u
#define VMX3_RX_RING_SIZE  64u
#define VMX3_RX_BUF_SIZE   2048u
#define VMX3_TX_BUF_SIZE   4096u
#define VMX3_RX_DEPTH      16u

static volatile u8 *g_pt;          /* BAR0: PT registers */
static volatile u8 *g_vd;          /* BAR1: VD registers */
static bool g_ready;
static u8   g_mac[6];
static u32  g_link_status;

static vmx3_driver_shared_t   *g_shared;
static vmx3_tx_queue_desc_t   *g_txq;
static vmx3_rx_queue_desc_t   *g_rxq;
static vmx3_tx_desc_t         *g_tx_ring;
static vmx3_comp_desc_t       *g_tx_comp;
static vmx3_rx_desc_t         *g_rx_ring;
static vmx3_comp_desc_t       *g_rx_comp;

static u8  *g_tx_bufs[VMX3_TX_RING_SIZE];
static u64  g_tx_buf_pa[VMX3_TX_RING_SIZE];
static u8  *g_rx_bufs[VMX3_RX_RING_SIZE];
static u64  g_rx_buf_pa[VMX3_RX_RING_SIZE];

static u32 g_tx_next2fill;
static u32 g_tx_gen;
static u32 g_tx_comp_idx;
static u32 g_tx_comp_gen;
static u32 g_tx_in_flight;

static u32 g_rx_next2fill;
static u32 g_rx_gen;
static u32 g_rx_comp_idx;
static u32 g_rx_comp_gen;

static spinlock_t g_tx_lock  = SPINLOCK_INIT;
static spinlock_t g_rx_lock  = SPINLOCK_INIT;
static spinlock_t g_cmd_lock = SPINLOCK_INIT;

static net_hw_stats_t g_stats;

/* Per-nesting RX scratch: net_receive() can re-enter poll() (ARP miss reply),
 * so the frame must not be parsed in the shared ring buffer or in a single
 * shared scratch. Same scheme e1000 uses. */
static u8 g_rx_scratch[VMX3_RX_DEPTH][VMX3_RX_BUF_SIZE];
static volatile u32 g_rx_slot_mask;

static inline void vmx3_wr32(volatile u8 *base, u32 off, u32 val) {
    *(volatile u32 *)(base + off) = val;
}

static inline u32 vmx3_rd32(volatile u8 *base, u32 off) {
    return *(volatile u32 *)(base + off);
}

static u32 vmx3_cmd(u32 cmd) {
    vmx3_wr32(g_vd, VMX3_REG_CMD, cmd);
    return vmx3_rd32(g_vd, VMX3_REG_CMD);
}

static int vmx3_alloc_rx_slot(void) {
    u32 cur = __atomic_load_n(&g_rx_slot_mask, __ATOMIC_RELAXED);
    for (;;) {
        int slot = -1;
        for (u32 i = 0; i < VMX3_RX_DEPTH; i++) {
            if (!(cur & (1u << i))) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) return -1;
        u32 next = cur | (1u << (u32)slot);
        if (__atomic_compare_exchange_n(&g_rx_slot_mask, &cur, next, false,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return slot;
        }
    }
}

static void vmx3_tx_drain_locked(void) {
    for (u32 n = 0; n < VMX3_TX_RING_SIZE; n++) {
        vmx3_comp_desc_t *cd = &g_tx_comp[g_tx_comp_idx];
        u32 gen = (cd->dword[3] >> 31) & 1u;
        if (gen != g_tx_comp_gen) break;
        g_tx_comp_idx++;
        if (g_tx_comp_idx >= VMX3_TX_RING_SIZE) {
            g_tx_comp_idx = 0;
            g_tx_comp_gen ^= 1u;
        }
        if (g_tx_in_flight) g_tx_in_flight--;
        g_stats.tx_packets++;
    }
}

static void vmxnet3_send_packet(const void *buf, usize len) {
    if (!g_ready || !buf || len == 0) return;

    u64 f = spin_lock_irqsave(&g_tx_lock);
    if (len > VMX3_TX_BUF_SIZE) {
        g_stats.tx_errors++;
        spin_unlock_irqrestore(&g_tx_lock, f);
        return;
    }
    vmx3_tx_drain_locked();
    if (g_tx_in_flight >= VMX3_TX_RING_SIZE - 1) {
        g_stats.tx_errors++;
        spin_unlock_irqrestore(&g_tx_lock, f);
        return;
    }

    u32 idx = g_tx_next2fill;
    u32 before = g_tx_in_flight;
    memcpy(g_tx_bufs[idx], buf, len);
    g_tx_ring[idx].addr = g_tx_buf_pa[idx];
    g_tx_ring[idx].val1 = ((u32)len & 0x3FFFu) | (g_tx_gen << 14);
    g_tx_ring[idx].val2 = (1u << 12) | (1u << 13); /* eop | cq, no offloads */
    __asm__ volatile("" ::: "memory");

    g_tx_next2fill++;
    if (g_tx_next2fill >= VMX3_TX_RING_SIZE) {
        g_tx_next2fill = 0;
        g_tx_gen ^= 1u;
    }
    g_tx_in_flight++;
    vmx3_wr32(g_pt, VMX3_REG_TXPROD, g_tx_next2fill);

    /* QEMU completes inside the TXPROD MMIO write; real hardware may be
     * asynchronous and leave the completion to poll(). */
    for (u32 spin = 0; spin < 50000 && g_tx_in_flight > before; spin++) {
        vmx3_tx_drain_locked();
        __asm__ volatile("pause");
    }
    spin_unlock_irqrestore(&g_tx_lock, f);
}

void vmxnet3_poll(void) {
    if (!g_ready) return;

    u64 tf = spin_lock_irqsave(&g_tx_lock);
    vmx3_tx_drain_locked();
    spin_unlock_irqrestore(&g_tx_lock, tf);

    int slot = vmx3_alloc_rx_slot();
    if (slot < 0) return;
    u8 *scratch = g_rx_scratch[slot];

    for (u32 loops = 0; loops < VMX3_RX_RING_SIZE; loops++) {
        u32 len = 0;
        bool deliver = false;
        u64 f = spin_lock_irqsave(&g_rx_lock);

        vmx3_comp_desc_t *cd = &g_rx_comp[g_rx_comp_idx];
        u32 gen = (cd->dword[3] >> 31) & 1u;
        if (gen != g_rx_comp_gen) {
            spin_unlock_irqrestore(&g_rx_lock, f);
            break;
        }

        u32 d0 = cd->dword[0];
        u32 d2 = cd->dword[2];
        u32 rxd_idx = d0 & 0xFFFu;
        u32 eop = (d0 >> 14) & 1u;
        u32 sop = (d0 >> 15) & 1u;
        u32 rlen = d2 & 0x3FFFu;
        u32 err = (d2 >> 14) & 1u;

        g_rx_comp_idx++;
        if (g_rx_comp_idx >= VMX3_RX_RING_SIZE) {
            g_rx_comp_idx = 0;
            g_rx_comp_gen ^= 1u;
        }

        /* Keep exactly one descriptor unarmed so the device never sees a
         * "full" ring: refill at next2fill (the previously unarmed slot). */
        u32 ridx = g_rx_next2fill;
        g_rx_ring[ridx].addr = g_rx_buf_pa[ridx];
        g_rx_ring[ridx].val1 = VMX3_RX_BUF_SIZE | (g_rx_gen << 31);
        g_rx_ring[ridx].ext1 = 0;
        __asm__ volatile("" ::: "memory");
        g_rx_next2fill++;
        if (g_rx_next2fill >= VMX3_RX_RING_SIZE) {
            g_rx_next2fill = 0;
            g_rx_gen ^= 1u;
        }
        vmx3_wr32(g_pt, VMX3_REG_RXPROD, g_rx_next2fill);

        if (!err && sop && eop && rlen > 0 && rlen <= VMX3_RX_BUF_SIZE &&
            rxd_idx < VMX3_RX_RING_SIZE) {
            memcpy(scratch, g_rx_bufs[rxd_idx], rlen);
            g_stats.rx_packets++;
            g_stats.rx_bytes += rlen;
            len = rlen;
            deliver = true;
        } else {
            g_stats.rx_errors++;
        }
        spin_unlock_irqrestore(&g_rx_lock, f);

        if (deliver) net_receive(scratch, len);
    }

    __atomic_fetch_and(&g_rx_slot_mask, ~(1u << (u32)slot), __ATOMIC_RELEASE);
}

bool vmxnet3_is_ready(void) { return g_ready; }

bool vmxnet3_link_up(void) {
    if (!g_ready) return false;
    u64 f = spin_lock_irqsave(&g_cmd_lock);
    u32 v = vmx3_cmd(VMX3_CMD_GET_LINK);
    g_link_status = v;
    spin_unlock_irqrestore(&g_cmd_lock, f);
    return (v & 1u) != 0;
}

static void vmxnet3_seam_stats(net_hw_stats_t *out) {
    if (!out) return;
    u64 f = spin_lock_irqsave(&g_tx_lock);
    u64 txp = g_stats.tx_packets;
    u64 txe = g_stats.tx_errors;
    spin_unlock_irqrestore(&g_tx_lock, f);

    f = spin_lock_irqsave(&g_rx_lock);
    u64 rxp = g_stats.rx_packets;
    u64 rxb = g_stats.rx_bytes;
    u64 rxe = g_stats.rx_errors;
    spin_unlock_irqrestore(&g_rx_lock, f);

    out->rx_packets = rxp;
    out->rx_bytes   = rxb;
    out->rx_errors  = rxe;
    out->tx_packets = txp;
    out->tx_errors  = txe;
}

static u32 vmxnet3_status_word(void) {
    return g_link_status;
}

static volatile u8 *vmx3_map_bar(pci_device_t *dev, u8 idx) {
    pci_bar_t bar;
    if (!pci_read_bar(dev, idx, &bar)) return NULL;
    if (bar.type == PCI_BAR_IO || bar.type == PCI_BAR_NONE || !bar.base) return NULL;

    u64 map_len = bar.size ? bar.size : 4096ULL;
    if (map_len < 4096ULL) map_len = 4096ULL;
    if (map_len > 16384ULL) map_len = 16384ULL;
    map_len = (map_len + 4095ULL) & ~4095ULL;

    u64 virt = (u64)vmm_phys_to_virt(bar.base);
    u64 *pml4 = vmm_get_kernel_pml4();
    for (u64 off = 0; off < map_len; off += 4096ULL) {
        vmm_map_page(pml4, virt + off, bar.base + off,
                     VMM_FLAG_WRITE | VMM_FLAG_NOCACHE);
    }
    __asm__ volatile("mov %%cr3, %%rax; mov %%rax, %%cr3" ::: "rax", "memory");
    return (volatile u8 *)virt;
}

static void *vmx3_alloc_page(u64 *pa_out) {
    u64 pa = pmm_alloc_page();
    if (!pa) return NULL;
    void *va = vmm_phys_to_virt(pa);
    if (!va) {
        pmm_free_page(pa);
        return NULL;
    }
    memset(va, 0, 4096);
    if (pa_out) *pa_out = pa;
    return va;
}

bool vmxnet3_init(void) {
    pci_device_t *nic = pci_get_device(VMXNET3_VENDOR_ID, VMXNET3_DEVICE_ID);
    if (!nic) return false;

    kprintf("[vmxnet3] VMware NIC at %02x:%02x.%u\n", nic->bus, nic->slot, nic->func);

    spin_init_ranked(&g_tx_lock, LOCK_RANK_NIC, "vmx3_tx");
    spin_init_ranked(&g_rx_lock, LOCK_RANK_NIC, "vmx3_rx");
    spin_init_ranked(&g_cmd_lock, LOCK_RANK_NIC, "vmx3_cmd");

    pci_enable_mmio(nic);
    pci_enable_bus_master(nic);

    g_pt = vmx3_map_bar(nic, 0);
    g_vd = vmx3_map_bar(nic, 1);
    if (!g_pt || !g_vd) {
        kprintf("[vmxnet3] ERROR: BAR0/BAR1 mapping failed\n");
        return false;
    }

    /* Revision negotiation: require vmxnet3 rev 1 and UPT rev 1. */
    u32 vrrs = vmx3_rd32(g_vd, VMX3_REG_VRRS);
    if (!(vrrs & 1u)) {
        kprintf("[vmxnet3] ERROR: no rev1 support (VRRS=0x%x)\n", vrrs);
        return false;
    }
    vmx3_wr32(g_vd, VMX3_REG_VRRS, 1u);
    u32 uvrs = vmx3_rd32(g_vd, VMX3_REG_UVRS);
    if (uvrs & 1u) vmx3_wr32(g_vd, VMX3_REG_UVRS, 1u);

    (void)vmx3_cmd(VMX3_CMD_RESET_DEV);

    u64 shared_pa = 0, qdesc_pa = 0, tx_ring_pa = 0, tx_comp_pa = 0;
    u64 rx_ring_pa = 0, rx_ring1_pa = 0, rx_comp_pa = 0;
    memset(g_tx_buf_pa, 0, sizeof(g_tx_buf_pa));
    memset(g_rx_buf_pa, 0, sizeof(g_rx_buf_pa));

    g_shared = (vmx3_driver_shared_t *)vmx3_alloc_page(&shared_pa);
    void *qdesc_va = vmx3_alloc_page(&qdesc_pa);
    g_tx_ring = (vmx3_tx_desc_t *)vmx3_alloc_page(&tx_ring_pa);
    g_tx_comp = (vmx3_comp_desc_t *)vmx3_alloc_page(&tx_comp_pa);
    g_rx_ring = (vmx3_rx_desc_t *)vmx3_alloc_page(&rx_ring_pa);
    void *rx_ring1_va = vmx3_alloc_page(&rx_ring1_pa);
    g_rx_comp = (vmx3_comp_desc_t *)vmx3_alloc_page(&rx_comp_pa);
    (void)rx_ring1_va;
    if (!g_shared || !qdesc_va || !g_tx_ring || !g_tx_comp || !g_rx_ring ||
        !rx_ring1_va || !g_rx_comp) {
        kprintf("[vmxnet3] ERROR: ring allocation failed\n");
        goto fail;
    }

    for (u32 i = 0; i < VMX3_TX_RING_SIZE; i++) {
        g_tx_bufs[i] = (u8 *)vmx3_alloc_page(&g_tx_buf_pa[i]);
        if (!g_tx_bufs[i]) { kprintf("[vmxnet3] ERROR: tx buffers\n"); goto fail; }
    }
    for (u32 i = 0; i < VMX3_RX_RING_SIZE; i++) {
        g_rx_bufs[i] = (u8 *)vmx3_alloc_page(&g_rx_buf_pa[i]);
        if (!g_rx_bufs[i]) { kprintf("[vmxnet3] ERROR: rx buffers\n"); goto fail; }
    }

    g_txq = (vmx3_tx_queue_desc_t *)qdesc_va;
    g_rxq = (vmx3_rx_queue_desc_t *)((u8 *)qdesc_va + sizeof(vmx3_tx_queue_desc_t));

    /* DriverShared */
    g_shared->magic = VMX3_REV1_MAGIC;
    g_shared->devRead.misc.driverInfo.version = 0x01000000u;
    g_shared->devRead.misc.driverInfo.gos =
        VMX3_GOS_BITS_64 | (VMX3_GOS_TYPE_LINUX << 2);
    g_shared->devRead.misc.driverInfo.vmxnet3RevSpt = 1;
    g_shared->devRead.misc.driverInfo.uptVerSpt = 1;
    g_shared->devRead.misc.uptFeatures = 0;
    g_shared->devRead.misc.ddPA = 0;
    g_shared->devRead.misc.ddLen = 0;
    g_shared->devRead.misc.queueDescPA = qdesc_pa;
    g_shared->devRead.misc.queueDescLen =
        (u32)(sizeof(vmx3_tx_queue_desc_t) + sizeof(vmx3_rx_queue_desc_t));
    g_shared->devRead.misc.mtu = 1500;
    g_shared->devRead.misc.maxNumRxSG = 1;
    g_shared->devRead.misc.numTxQueues = 1;
    g_shared->devRead.misc.numRxQueues = 1;

    g_shared->devRead.intrConf.autoMask = 0;
    g_shared->devRead.intrConf.numIntrs = 1;
    g_shared->devRead.intrConf.eventIntrIdx = 0;
    g_shared->devRead.intrConf.intrCtrl = VMX3_IC_DISABLE_ALL;

    g_shared->devRead.rxFilterConf.rxMode =
        VMX3_RXM_UCAST | VMX3_RXM_BCAST | VMX3_RXM_ALL_MULTI | VMX3_RXM_PROMISC;

    /* Queue descriptors */
    g_txq->conf.txRingBasePA = tx_ring_pa;
    g_txq->conf.dataRingBasePA = 0;
    g_txq->conf.compRingBasePA = tx_comp_pa;
    g_txq->conf.ddPA = 0;
    g_txq->conf.txRingSize = VMX3_TX_RING_SIZE;
    g_txq->conf.dataRingSize = 0;
    g_txq->conf.compRingSize = VMX3_TX_RING_SIZE;
    g_txq->conf.ddLen = 0;
    g_txq->conf.intrIdx = 0;

    g_rxq->conf.rxRingBasePA[0] = rx_ring_pa;
    g_rxq->conf.rxRingBasePA[1] = rx_ring1_pa;
    g_rxq->conf.compRingBasePA = rx_comp_pa;
    g_rxq->conf.ddPA = 0;
    g_rxq->conf.rxRingSize[0] = VMX3_RX_RING_SIZE;
    g_rxq->conf.rxRingSize[1] = 0;
    g_rxq->conf.compRingSize = VMX3_RX_RING_SIZE;
    g_rxq->conf.ddLen = 0;
    g_rxq->conf.intrIdx = 0;
    g_rxq->updateRxProd = 0;

    /* Arm RX ring 0: all HEAD descriptors except one slot left unarmed. */
    g_rx_next2fill = 0;
    g_rx_gen = VMX3_INIT_GEN;
    g_rx_comp_idx = 0;
    g_rx_comp_gen = VMX3_INIT_GEN;
    for (u32 i = 0; i < VMX3_RX_RING_SIZE - 1; i++) {
        g_rx_ring[i].addr = g_rx_buf_pa[i];
        g_rx_ring[i].val1 = VMX3_RX_BUF_SIZE | (g_rx_gen << 31);
        g_rx_ring[i].ext1 = 0;
        g_rx_next2fill++;
    }
    /* last descriptor stays gen=0 (unarmed) */

    g_tx_next2fill = 0;
    g_tx_gen = VMX3_INIT_GEN;
    g_tx_comp_idx = 0;
    g_tx_comp_gen = VMX3_INIT_GEN;
    g_tx_in_flight = 0;
    memset(&g_stats, 0, sizeof(g_stats));
    g_rx_slot_mask = 0;

    __asm__ volatile("" ::: "memory");

    vmx3_wr32(g_vd, VMX3_REG_DSAL, (u32)(shared_pa & 0xFFFFFFFFu));
    vmx3_wr32(g_vd, VMX3_REG_DSAH, (u32)(shared_pa >> 32));

    u32 st = vmx3_cmd(VMX3_CMD_ACTIVATE_DEV);
    if (st != 0) {
        kprintf("[vmxnet3] ERROR: ACTIVATE_DEV failed status=%u\n", st);
        goto fail;
    }

    /* Mask every interrupt line; polled mode only. */
    for (u32 l = 0; l < VMX3_MAX_INTRS; l++) {
        vmx3_wr32(g_pt, VMX3_REG_IMR + l * 8u, 1u);
    }
    (void)vmx3_cmd(VMX3_CMD_UPDATE_RX_MODE);

    vmx3_wr32(g_pt, VMX3_REG_RXPROD, g_rx_next2fill);
    vmx3_wr32(g_pt, VMX3_REG_RXPROD2, 0);

    u32 macl = vmx3_rd32(g_vd, VMX3_REG_MACL);
    u32 mach = vmx3_rd32(g_vd, VMX3_REG_MACH);
    g_mac[0] = (u8)(macl & 0xFF);
    g_mac[1] = (u8)((macl >> 8) & 0xFF);
    g_mac[2] = (u8)((macl >> 16) & 0xFF);
    g_mac[3] = (u8)((macl >> 24) & 0xFF);
    g_mac[4] = (u8)(mach & 0xFF);
    g_mac[5] = (u8)((mach >> 8) & 0xFF);

    g_link_status = vmx3_cmd(VMX3_CMD_GET_LINK);
    if (!(g_link_status & 1u)) {
        /* QEMU always reports the link up; real hosts may attach later. */
        kprintf("[vmxnet3] link not up yet (status=0x%x)\n", g_link_status);
    }

    memcpy(g_net_iface.mac_addr, g_mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = vmxnet3_send_packet;
    g_net_iface.poll = vmxnet3_poll;
    g_net_iface.link_up = vmxnet3_link_up;
    g_net_iface.name = "vmxnet3";
    g_net_iface.stats = vmxnet3_seam_stats;
    g_net_iface.status_word = vmxnet3_status_word;

    g_ready = true;
    kprintf("[vmxnet3] MAC %02x:%02x:%02x:%02x:%02x:%02x link=%s\n",
            g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5],
            (g_link_status & 1u) ? "up" : "down");
    return true;

fail:
    if (g_vd) {
        vmx3_wr32(g_vd, VMX3_REG_DSAL, 0u);
        vmx3_wr32(g_vd, VMX3_REG_DSAH, 0u);
    }
    for (u32 i = 0; i < VMX3_TX_RING_SIZE; i++) {
        if (g_tx_buf_pa[i]) { pmm_free_page(g_tx_buf_pa[i]); g_tx_buf_pa[i] = 0; }
        g_tx_bufs[i] = NULL;
    }
    for (u32 i = 0; i < VMX3_RX_RING_SIZE; i++) {
        if (g_rx_buf_pa[i]) { pmm_free_page(g_rx_buf_pa[i]); g_rx_buf_pa[i] = 0; }
        g_rx_bufs[i] = NULL;
    }
    if (shared_pa)   pmm_free_page(shared_pa);
    if (qdesc_pa)    pmm_free_page(qdesc_pa);
    if (tx_ring_pa)  pmm_free_page(tx_ring_pa);
    if (tx_comp_pa)  pmm_free_page(tx_comp_pa);
    if (rx_ring_pa)  pmm_free_page(rx_ring_pa);
    if (rx_ring1_pa) pmm_free_page(rx_ring1_pa);
    if (rx_comp_pa)  pmm_free_page(rx_comp_pa);
    g_shared = NULL; g_txq = NULL; g_rxq = NULL;
    g_tx_ring = NULL; g_tx_comp = NULL; g_rx_ring = NULL; g_rx_comp = NULL;
    return false;
}
