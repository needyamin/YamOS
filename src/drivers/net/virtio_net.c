/* ============================================================================
 * YamKernel — virtio-net, legacy/transitional PCI transport
 *
 * The device BareMetal's hardware list names, and the one QEMU offers with
 * `-device virtio-net-pci,disable-modern=on`. Two virtqueues, no interrupts
 * (this build polls), no mergeable RX buffers, no GSO, no checksum offload.
 *
 * THE 10-BYTE HEADER IS MANDATORY.
 * Every buffer handed to a legacy virtio-net device — in both directions —
 * starts with `struct virtio_net_hdr`. Without MRG_RXBUF negotiated the device
 * writes exactly 10 bytes of it before the Ethernet frame, and on TX it reads
 * 10 bytes before the frame. Skip it on RX and every packet is parsed 10 bytes
 * early (the stack sees a MAC address made of header bytes and an EtherType
 * that is part of the destination MAC); skip it on TX and the wire sees a frame
 * that starts with two bytes of garbage.
 *
 * The RX ring is pre-posted and recycled. A descriptor is only rewritten after
 * the frame has been copied out of it, and the frame is handed to the stack
 * after the descriptor is back with the device — never while the device might
 * still own it.
 * ============================================================================ */
#include "virtio_net.h"
#include "../virtio/virtio_pci.h"
#include "../bus/pci.h"
#include "../../net/net.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

#define VIRTIO_NET_LEGACY_DEVICE   VIRTIO_LEGACY_ID_NET
#define VIRTIO_NET_MODERN_DEVICE   VIRTIO_MODERN_ID(VIRTIO_TYPE_NET)

#define VIRTIO_NET_F_MAC           (1u << 5)
#define VIRTIO_NET_F_STATUS        (1u << 16)
#define VIRTIO_NET_S_LINK_UP       1

/* Legacy virtio_net_config: mac[6], status u16, max_virtqueue_pairs u16 ... */
#define VNET_CFG_MAC               0
#define VNET_CFG_STATUS            6

#define VNET_QUEUE_RX              0
#define VNET_QUEUE_TX              1

/* sizeof(struct virtio_net_hdr) without MRG_RXBUF: flags, gso_type, hdr_len,
 * gso_size, csum_start, csum_offset. */
#define VNET_HDR_LEN               10
#define VNET_BUF_SIZE              2048
#define VNET_TX_FRAME_MAX          1514

/* Ring slots we actually post. The device's queue may be larger; posting a
 * subset is legal and keeps the buffer pool small. NOTE: only the number of
 * DESCRIPTORS we own may be smaller — the ring layout itself must always use
 * the device's QueueSize, because the device derives the address of `avail`
 * from it (base + 16 * QueueSize). Sizing the ring to a smaller number puts
 * `avail` where the device does not look, so it sees an empty queue and the
 * card is silent: no TX ever leaves and no RX ever completes. */
#define VNET_RX_BUFS               64
#define VNET_TX_BUFS               32

/* Two scratch frames so a re-entrant poll cannot overwrite the buffer the outer
 * loop is still parsing. Mirrors e1000's rx_depth guard; the same recursion
 * happens here because an ARP miss in net_receive() re-enters the poll. */
#define VNET_RX_DEPTH              2

typedef struct {
    pci_device_t *pci;
    u16 io_base;
    u32 features;
    bool ready;
    u8  mac[6];

    virtq_t rx;
    virtq_t tx;
    u16 rx_avail_idx, rx_used_seen;
    u16 tx_avail_idx, tx_used_seen;
    u16 tx_cur;
    u32 tx_inflight;

    u64 rx_pool_phys;
    u8 *rx_pool;
    u64 tx_pool_phys;
    u8 *tx_pool;
    u32 rx_bufs;
    u32 tx_bufs;

    /* Counters the console reads through g_net_iface.stats. Kept here rather
     * than in a global so a second device could be added without renaming. */
    u64 rx_packets, rx_bytes, rx_errors;
    u64 tx_packets, tx_errors;
} virtio_net_dev_t;

static virtio_net_dev_t g_vnet;
static volatile u32 g_vnet_slot_mask;
static u8 g_vnet_scratch[16][VNET_BUF_SIZE];
static spinlock_t g_vnet_rx_lock = SPINLOCK_INIT;

static void vnet_status_write(virtio_net_dev_t *d, u8 v) {
    outb(d->io_base + VIRTIO_PCI_STATUS, v);
}
static u8 vnet_status_read(virtio_net_dev_t *d) {
    return inb(d->io_base + VIRTIO_PCI_STATUS);
}
static void vnet_notify(virtio_net_dev_t *d, u16 queue) {
    outw(d->io_base + VIRTIO_PCI_QUEUE_NOTIFY, queue);
}

/* ---- Ring setup ---- */

static bool vnet_ring_alloc(virtq_t *q, u16 queue_sel) {
    outw(g_vnet.io_base + VIRTIO_PCI_QUEUE_SEL, queue_sel);
    u16 size = inw(g_vnet.io_base + VIRTIO_PCI_QUEUE_SIZE);
    /* The ring is laid out for exactly `size` entries. It cannot be shrunk:
     * the device computes the `avail` and `used` addresses from this number. */
    if (size < 2 || size > 4096) return false;

    usize bytes = virtio_ring_bytes(size);
    u64 phys = pmm_alloc_pages(bytes / PAGE_SIZE);
    if (!phys) return false;

    void *base = vmm_phys_to_virt(phys);
    memset(base, 0, bytes);

    u64 desc_bytes  = (u64)sizeof(virtq_desc_t) * size;
    u64 avail_bytes = 6 + (u64)sizeof(u16) * size;
    u64 used_off    = virtio_align_up(desc_bytes + avail_bytes, PAGE_SIZE);

    q->phys  = phys;
    q->bytes = bytes;
    q->size  = size;
    q->desc  = (virtq_desc_t *)base;
    q->avail = (virtq_avail_t *)((u8 *)base + desc_bytes);
    q->used  = (virtq_used_t *)((u8 *)base + used_off);

    outl(g_vnet.io_base + VIRTIO_PCI_QUEUE_PFN, (u32)(phys / PAGE_SIZE));
    return true;
}

/* ---- RX ---- */

static void vnet_rx_post(virtio_net_dev_t *d, u16 id) {
    d->rx.desc[id].addr  = d->rx_pool_phys + (u64)id * VNET_BUF_SIZE;
    d->rx.desc[id].len   = VNET_BUF_SIZE;
    d->rx.desc[id].flags = VRING_DESC_F_WRITE;   /* device writes into it */
    d->rx.desc[id].next  = 0;

    /* Publish the descriptor before the index that makes it visible. */
    __asm__ volatile ("" ::: "memory");
    d->rx.avail->ring[d->rx_avail_idx % d->rx.size] = id;
    __asm__ volatile ("" ::: "memory");
    d->rx.avail->idx = ++d->rx_avail_idx;
    __asm__ volatile ("" ::: "memory");
}

static void vnet_rx_fill(virtio_net_dev_t *d) {
    for (u32 i = 0; i < d->rx_bufs; i++) vnet_rx_post(d, (u16)i);
    vnet_notify(d, VNET_QUEUE_RX);
}

/* ---- TX ---- */

/* Reclaim completed descriptors. Called before every send and every poll, so
 * the ring cannot fill up from the stack's point of view. */
static void vnet_tx_drain(virtio_net_dev_t *d) {
    while (d->tx_used_seen != d->tx.used->idx) {
        d->tx_used_seen++;
        if (d->tx_inflight) d->tx_inflight--;
    }
}

static void vnet_send(const void *buf, usize len) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready || !buf || len == 0) return;
    if (len > VNET_TX_FRAME_MAX) {
        d->tx_errors++;
        kprintf("[vnet] TX drop oversize len=%lu\n", len);
        return;
    }

    vnet_tx_drain(d);
    if (d->tx_inflight >= d->tx_bufs) {
        d->tx_errors++;
        kprintf("[vnet] TX ring full, dropping len=%lu\n", len);
        return;
    }

    u16 idx = d->tx_cur;
    u8 *p = d->tx_pool + (u64)idx * VNET_BUF_SIZE;
    memset(p, 0, VNET_HDR_LEN);            /* flags/gso/csum all zero: no offload */
    memcpy(p + VNET_HDR_LEN, buf, len);

    d->tx.desc[idx].addr  = d->tx_pool_phys + (u64)idx * VNET_BUF_SIZE;
    d->tx.desc[idx].len   = (u32)(VNET_HDR_LEN + len);
    d->tx.desc[idx].flags = 0;             /* device reads */
    d->tx.desc[idx].next  = 0;
    __asm__ volatile ("" ::: "memory");

    d->tx.avail->ring[d->tx_avail_idx % d->tx.size] = idx;
    __asm__ volatile ("" ::: "memory");
    d->tx.avail->idx = ++d->tx_avail_idx;
    __asm__ volatile ("" ::: "memory");

    vnet_notify(d, VNET_QUEUE_TX);

    d->tx_cur = (u16)((d->tx_cur + 1) % d->tx_bufs);
    d->tx_inflight++;
    d->tx_packets++;
}

/* ---- Poll ---- */

static int vnet_alloc_rx_slot(void) {
    u32 cur = __atomic_load_n(&g_vnet_slot_mask, __ATOMIC_RELAXED);
    for (;;) {
        int slot = -1;
        for (u32 i = 0; i < 16; i++) {
            if (!(cur & (1u << i))) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) return -1;
        u32 next = cur | (1u << (u32)slot);
        if (__atomic_compare_exchange_n(&g_vnet_slot_mask, &cur, next, false,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return slot;
        }
    }
}

static void vnet_poll(void) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready) return;

    int slot = vnet_alloc_rx_slot();
    if (slot < 0) return;
    u8 *scratch = g_vnet_scratch[slot];

    for (u32 loops = 0; loops < 128; loops++) {
        u64 f = spin_lock_irqsave(&g_vnet_rx_lock);
        vnet_tx_drain(d);

        if (d->rx_used_seen == d->rx.used->idx) {
            spin_unlock_irqrestore(&g_vnet_rx_lock, f);
            break;
        }
        virtq_used_elem_t *e = &d->rx.used->ring[d->rx_used_seen % d->rx.size];
        d->rx_used_seen++;

        u32 id = e->id;
        u32 len = e->len;
        if (id >= d->rx_bufs) {
            d->rx_errors++;
            spin_unlock_irqrestore(&g_vnet_rx_lock, f);
            continue;
        }

        usize frame_len = 0;
        if (len > VNET_HDR_LEN && len <= VNET_BUF_SIZE) {
            frame_len = len - VNET_HDR_LEN;
            if (frame_len > VNET_BUF_SIZE) frame_len = VNET_BUF_SIZE;
            /* Copy out while the descriptor still refers to the frame, then
             * hand the descriptor back. Parsing in place after re-posting
             * would race the device refilling it. */
            memcpy(scratch, d->rx_pool + (u64)id * VNET_BUF_SIZE + VNET_HDR_LEN, frame_len);
        } else if (len <= VNET_HDR_LEN) {
            d->rx_errors++;      /* runt: header only, no frame */
        } else {
            d->rx_errors++;      /* device overran the posted buffer */
        }

        vnet_rx_post(d, (u16)id);
        vnet_notify(d, VNET_QUEUE_RX);

        if (frame_len) {
            d->rx_packets++;
            d->rx_bytes += frame_len;
        }
        spin_unlock_irqrestore(&g_vnet_rx_lock, f);

        /* Lock released before net_receive() so outbound ARP replies can re-enter. */
        if (frame_len) {
            net_receive(scratch, frame_len);
        }
    }

    __atomic_fetch_and(&g_vnet_slot_mask, ~(1u << (u32)slot), __ATOMIC_RELEASE);
}

static bool vnet_link_up(void) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready) return false;
    /* Without VIRTIO_NET_F_STATUS there is no status byte to read, and a
     * virtio-net device that is present is connected. */
    if (!(d->features & VIRTIO_NET_F_STATUS)) return true;
    return (inb(d->io_base + VIRTIO_PCI_CONFIG + VNET_CFG_STATUS) & VIRTIO_NET_S_LINK_UP) != 0;
}

static void vnet_stats(net_hw_stats_t *out) {
    if (!out) return;
    const virtio_net_dev_t *d = &g_vnet;
    out->rx_packets = d->rx_packets;
    out->rx_bytes   = d->rx_bytes;
    out->rx_errors  = d->rx_errors;
    out->tx_packets = d->tx_packets;
    out->tx_errors  = d->tx_errors;
}

/* virtio has no equivalent of e1000's STATUS register; the closest honest
 * answer is the device status byte (ACK|DRIVER|DRIVER_OK|FEATURES_OK = 0x0F
 * on a healthy device). */
static u32 vnet_status_word(void) {
    if (!g_vnet.ready) return 0;
    return vnet_status_read(&g_vnet);
}

/* ---- Probe ---- */

bool virtio_net_init(void) {
    pci_device_t *nic = pci_get_device(VIRTIO_PCI_VENDOR, VIRTIO_NET_LEGACY_DEVICE);
    if (!nic) {
        kprintf("[vnet] no legacy virtio-net (1af4:%04x) present\n", VIRTIO_NET_LEGACY_DEVICE);
        return false;
    }

    /* Refuse to touch anything that is not a network controller. Writing the
     * virtio status register resets the device, so a wrong match is not
     * harmless: it would take a disk offline mid-boot. This check makes an
     * ID mistake fail loudly instead of destroying an unrelated device. */
    if (nic->class_id != 0x02) {
        kprintf("[vnet] 1af4:%04x is class %02x, not a network controller; refusing\n",
                VIRTIO_NET_LEGACY_DEVICE, nic->class_id);
        return false;
    }

    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type != PCI_BAR_IO || !bar0.base) {
        kprintf("[vnet] %02x:%02x.%u has no IO BAR0; legacy transport not available\n",
                nic->bus, nic->slot, nic->func);
        return false;
    }

    virtio_net_dev_t *d = &g_vnet;
    memset(d, 0, sizeof(*d));
    d->pci = nic;
    d->io_base = (u16)bar0.base;

    pci_enable_io(nic);
    pci_enable_bus_master(nic);

    vnet_status_write(d, 0);
    vnet_status_write(d, VIRTIO_STATUS_ACKNOWLEDGE);
    vnet_status_write(d, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);

    u32 offered = inl(d->io_base + VIRTIO_PCI_DEVICE_FEATURES);
    u32 wanted = offered & (VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS);
    wanted &= ~(VIRTIO_RING_F_INDIRECT_DESC | VIRTIO_RING_F_EVENT_IDX);
    outl(d->io_base + VIRTIO_PCI_GUEST_FEATURES, wanted);

    u8 status = vnet_status_read(d) | VIRTIO_STATUS_FEATURES_OK;
    vnet_status_write(d, status);
    if (!(vnet_status_read(d) & VIRTIO_STATUS_FEATURES_OK)) {
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        kprintf("[vnet] device refused the feature set 0x%x\n", wanted);
        return false;
    }
    d->features = wanted;

    /* MAC from device config space. A device without VIRTIO_NET_F_MAC has no
     * stable address to read, and inventing one would collide on a real LAN. */
    if (wanted & VIRTIO_NET_F_MAC) {
        for (u32 i = 0; i < 6; i++)
            d->mac[i] = inb(d->io_base + VIRTIO_PCI_CONFIG + VNET_CFG_MAC + i);
    } else {
        kprintf("[vnet] device offers no MAC feature; not binding\n");
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        return false;
    }

    if (!vnet_ring_alloc(&d->rx, VNET_QUEUE_RX) || !vnet_ring_alloc(&d->tx, VNET_QUEUE_TX)) {
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        kprintf("[vnet] queue setup failed\n");
        return false;
    }
    /* Descriptor budget is ours to choose; it must fit inside the ring. */
    d->rx_bufs = d->rx.size < VNET_RX_BUFS ? d->rx.size : VNET_RX_BUFS;
    d->tx_bufs = d->tx.size < VNET_TX_BUFS ? d->tx.size : VNET_TX_BUFS;

    usize rx_pool_bytes = (usize)d->rx_bufs * VNET_BUF_SIZE;
    usize tx_pool_bytes = (usize)d->tx_bufs * VNET_BUF_SIZE;
    d->rx_pool_phys = pmm_alloc_pages(rx_pool_bytes / PAGE_SIZE);
    d->tx_pool_phys = pmm_alloc_pages(tx_pool_bytes / PAGE_SIZE);
    if (!d->rx_pool_phys || !d->tx_pool_phys) {
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        kprintf("[vnet] buffer pool allocation failed\n");
        return false;
    }
    d->rx_pool = (u8 *)vmm_phys_to_virt(d->rx_pool_phys);
    d->tx_pool = (u8 *)vmm_phys_to_virt(d->tx_pool_phys);
    memset(d->rx_pool, 0, rx_pool_bytes);
    memset(d->tx_pool, 0, tx_pool_bytes);

    vnet_status_write(d, vnet_status_read(d) | VIRTIO_STATUS_DRIVER_OK);
    d->ready = true;

    /* Buffers must be posted after DRIVER_OK: before that the device ignores
     * the queue entirely, and the first poll would see an empty ring. */
    vnet_rx_fill(d);

    memcpy(g_net_iface.mac_addr, d->mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = vnet_send;
    g_net_iface.poll = vnet_poll;
    g_net_iface.link_up = vnet_link_up;
    g_net_iface.name = "virtio-net";
    g_net_iface.stats = vnet_stats;
    g_net_iface.status_word = vnet_status_word;

    kprintf("[vnet] legacy pci=%02x:%02x.%u io=0x%x ring=%u/%u desc=%u/%u features=0x%x mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            nic->bus, nic->slot, nic->func, d->io_base, d->rx.size, d->tx.size,
            d->rx_bufs, d->tx_bufs,
            d->features, d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
    return true;
}

bool virtio_net_is_ready(void) {
    return g_vnet.ready;
}
