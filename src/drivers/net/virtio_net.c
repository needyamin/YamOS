/* ============================================================================
 * YamKernel — virtio-net (Modern VirtIO 1.2 Multi-Queue + MSI-X + NAPI/RSS)
 * ============================================================================ */
#include "virtio_net.h"
#include "../virtio/virtio_pci.h"
#include "../virtio/virtio_modern.h"
#include "../bus/pci.h"
#include "../../net/net.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

#define VIRTIO_NET_LEGACY_DEVICE   VIRTIO_LEGACY_ID_NET
#define VIRTIO_NET_MODERN_DEVICE   VIRTIO_MODERN_ID(VIRTIO_TYPE_NET)

#define VIRTIO_NET_F_CSUM          (1ULL << 0)
#define VIRTIO_NET_F_GUEST_CSUM    (1ULL << 1)
#define VIRTIO_NET_F_MTU           (1ULL << 3)
#define VIRTIO_NET_F_MAC           (1ULL << 5)
#define VIRTIO_NET_F_STATUS        (1ULL << 16)
#define VIRTIO_NET_F_CTRL_VQ       (1ULL << 17)
#define VIRTIO_NET_F_MQ            (1ULL << 22)

#define VIRTIO_NET_S_LINK_UP       1
#define VRING_AVAIL_F_NO_INTERRUPT 1

/* Control VQ commands (VirtIO spec §5.1.6.5) */
#define VIRTIO_NET_CTRL_MQ         4
#define VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET 0
#define VIRTIO_NET_OK              0

/* virtio_net_config offsets */
#define VNET_CFG_MAC               0
#define VNET_CFG_STATUS            6
#define VNET_CFG_MAX_VQ_PAIRS      8
#define VNET_CFG_MTU               10

#define VNET_HDR_LEN_LEGACY        10
#define VNET_HDR_LEN_MODERN        12
#define VNET_BUF_SIZE_STD          2048
#define VNET_BUF_SIZE_JUMBO        10240
#define VNET_TX_FRAME_MAX          9014

#define VNET_RX_BUFS               64
#define VNET_TX_BUFS               32
#define VNET_MAX_QUEUES            8

typedef struct PACKED {
    u8 cls;
    u8 cmd;
} vnet_ctrl_hdr_t;

typedef struct {
    virtq_t       rx;
    virtq_t       tx;
    volatile u16 *rx_notify;
    volatile u16 *tx_notify;
    u16           rx_avail_idx;
    u16           rx_used_seen;
    u16           tx_avail_idx;
    u16           tx_used_seen;
    u16           tx_cur;
    u32           tx_inflight;

    u64 rx_pool_phys;
    u8 *rx_pool;
    u64 tx_pool_phys;
    u8 *tx_pool;
    u32 rx_bufs;
    u32 tx_bufs;

    spinlock_t rx_lock;
    spinlock_t tx_lock;
    volatile u32 rx_polling;
    net_napi_t napi;
    u16        qidx;
} vnet_qpair_t;

typedef struct {
    pci_device_t *pci;
    bool modern;
    virtio_modern_dev_t mod;
    u16 io_base;
    u64 features;
    u32 hdr_len;
    u16 mtu;
    u32 buf_stride;
    bool ready;
    u8  mac[6];

    u16 queue_pairs;
    vnet_qpair_t qp[VNET_MAX_QUEUES];

    /* Control virtqueue (for MQ negotiation) */
    bool          has_ctrl_vq;
    u16           ctrl_qidx;
    virtq_t       ctrlq;
    volatile u16 *ctrl_notify;
    u16           ctrl_avail_idx;
    u16           ctrl_used_seen;

    u64 rx_packets, rx_bytes, rx_errors;
    u64 tx_packets, tx_errors;
    u64 msix_irqs;
} virtio_net_dev_t;

static virtio_net_dev_t g_vnet;
static volatile u32 g_vnet_slot_mask;
static u8 g_vnet_scratch[16][VNET_BUF_SIZE_JUMBO];

static void vnet_status_write(virtio_net_dev_t *d, u8 v) {
    if (d->modern) virtio_modern_set_status(&d->mod, v);
    else           outb(d->io_base + VIRTIO_PCI_STATUS, v);
}

static u8 vnet_status_read(virtio_net_dev_t *d) {
    if (d->modern) return virtio_modern_get_status(&d->mod);
    return inb(d->io_base + VIRTIO_PCI_STATUS);
}

static void vnet_notify_q(virtio_net_dev_t *d, volatile u16 *na, u16 qid) {
    if (d->modern) virtio_modern_notify(na, qid);
    else           outw(d->io_base + VIRTIO_PCI_QUEUE_NOTIFY, qid);
}

static bool vnet_ring_alloc_legacy(virtq_t *q, u16 queue_sel) {
    outw(g_vnet.io_base + VIRTIO_PCI_QUEUE_SEL, queue_sel);
    u16 size = inw(g_vnet.io_base + VIRTIO_PCI_QUEUE_SIZE);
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

static void vnet_rx_post(virtio_net_dev_t *d, vnet_qpair_t *qp, u16 id) {
    qp->rx.desc[id].addr  = qp->rx_pool_phys + (u64)id * d->buf_stride;
    qp->rx.desc[id].len   = d->buf_stride;
    qp->rx.desc[id].flags = VRING_DESC_F_WRITE;
    qp->rx.desc[id].next  = 0;

    __asm__ volatile ("" ::: "memory");
    qp->rx.avail->ring[qp->rx_avail_idx % qp->rx.size] = id;
    __asm__ volatile ("" ::: "memory");
    qp->rx.avail->idx = ++qp->rx_avail_idx;
    __asm__ volatile ("mfence" ::: "memory");
}

static void vnet_rx_fill(virtio_net_dev_t *d, vnet_qpair_t *qp) {
    for (u32 i = 0; i < qp->rx_bufs; i++) vnet_rx_post(d, qp, (u16)i);
    vnet_notify_q(d, qp->rx_notify, (u16)(qp->qidx * 2u));
}

static void vnet_tx_drain(vnet_qpair_t *qp) {
    while (qp->tx_used_seen != qp->tx.used->idx) {
        qp->tx_used_seen++;
        if (qp->tx_inflight) qp->tx_inflight--;
    }
}

static void vnet_send_on_queue(u16 qid, const void *buf, usize len) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready || !buf || len == 0) return;
    if (len > (usize)(d->mtu + ETH_HLEN) && len > 1514) {
        if (len > VNET_TX_FRAME_MAX) {
            __atomic_fetch_add(&d->tx_errors, 1u, __ATOMIC_RELAXED);
            return;
        }
    }
    if (qid >= d->queue_pairs) qid = (u16)(qid % d->queue_pairs);
    vnet_qpair_t *qp = &d->qp[qid];

    u64 f = spin_lock_irqsave(&qp->tx_lock);
    vnet_tx_drain(qp);
    if (qp->tx_inflight >= qp->tx_bufs) {
        __atomic_fetch_add(&d->tx_errors, 1u, __ATOMIC_RELAXED);
        spin_unlock_irqrestore(&qp->tx_lock, f);
        return;
    }

    u16 idx = qp->tx_cur;
    u8 *p = qp->tx_pool + (u64)idx * d->buf_stride;
    memset(p, 0, d->hdr_len);
    memcpy(p + d->hdr_len, buf, len);

    qp->tx.desc[idx].addr  = qp->tx_pool_phys + (u64)idx * d->buf_stride;
    qp->tx.desc[idx].len   = (u32)(d->hdr_len + len);
    qp->tx.desc[idx].flags = 0;
    qp->tx.desc[idx].next  = 0;
    __asm__ volatile ("" ::: "memory");

    qp->tx.avail->ring[qp->tx_avail_idx % qp->tx.size] = idx;
    __asm__ volatile ("" ::: "memory");
    qp->tx.avail->idx = ++qp->tx_avail_idx;
    __asm__ volatile ("mfence" ::: "memory");

    vnet_notify_q(d, qp->tx_notify, (u16)(qid * 2u + 1u));

    qp->tx_cur = (u16)((qp->tx_cur + 1) % qp->tx_bufs);
    qp->tx_inflight++;
    __atomic_fetch_add(&d->tx_packets, 1u, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&qp->tx_lock, f);
}

static void vnet_send(const void *buf, usize len) {
    u16 qid = net_rss_select_queue(buf, len, g_vnet.queue_pairs);
    vnet_send_on_queue(qid, buf, len);
}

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

static int vnet_poll_qpair(vnet_qpair_t *qp, int budget) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready || !qp) return 0;

    if (__atomic_test_and_set(&qp->rx_polling, __ATOMIC_ACQUIRE)) {
        return 0;
    }

    int slot = vnet_alloc_rx_slot();
    if (slot < 0) {
        __atomic_clear(&qp->rx_polling, __ATOMIC_RELEASE);
        return 0;
    }
    u8 *scratch = g_vnet_scratch[slot];
    int work = 0;

    while (work < budget) {
        u64 f = spin_lock_irqsave(&qp->rx_lock);
        if (qp->rx_used_seen == qp->rx.used->idx) {
            spin_unlock_irqrestore(&qp->rx_lock, f);
            break;
        }
        virtq_used_elem_t *e = &qp->rx.used->ring[qp->rx_used_seen % qp->rx.size];
        qp->rx_used_seen++;

        u32 id = e->id;
        u32 len = e->len;
        if (id >= qp->rx_bufs) {
            __atomic_fetch_add(&d->rx_errors, 1u, __ATOMIC_RELAXED);
            spin_unlock_irqrestore(&qp->rx_lock, f);
            continue;
        }

        usize frame_len = 0;
        if (len > d->hdr_len && len <= d->buf_stride) {
            frame_len = len - d->hdr_len;
            if (frame_len > d->buf_stride) frame_len = d->buf_stride;
            memcpy(scratch, qp->rx_pool + (u64)id * d->buf_stride + d->hdr_len, frame_len);
        } else {
            __atomic_fetch_add(&d->rx_errors, 1u, __ATOMIC_RELAXED);
        }

        vnet_rx_post(d, qp, (u16)id);
        vnet_notify_q(d, qp->rx_notify, (u16)(qp->qidx * 2u));

        if (frame_len) {
            __atomic_fetch_add(&d->rx_packets, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&d->rx_bytes, frame_len, __ATOMIC_RELAXED);
        }
        spin_unlock_irqrestore(&qp->rx_lock, f);

        if (frame_len) {
            net_receive(scratch, frame_len);
            work++;
        }
    }

    __atomic_fetch_and(&g_vnet_slot_mask, ~(1u << (u32)slot), __ATOMIC_RELEASE);
    __atomic_clear(&qp->rx_polling, __ATOMIC_RELEASE);
    return work;
}

static int vnet_napi_poll(net_napi_t *n, int budget) {
    vnet_qpair_t *qp = (vnet_qpair_t *)n->dev;
    return vnet_poll_qpair(qp, budget);
}

static void vnet_napi_arm(net_napi_t *n, bool enable) {
    vnet_qpair_t *qp = (vnet_qpair_t *)n->dev;
    if (!qp || !qp->rx.avail) return;
    if (enable) {
        qp->rx.avail->flags &= (u16)~VRING_AVAIL_F_NO_INTERRUPT;
    } else {
        qp->rx.avail->flags |= VRING_AVAIL_F_NO_INTERRUPT;
    }
    __asm__ volatile ("mfence" ::: "memory");
}

static void vnet_msix_handler(u8 vec) {
    virtio_net_dev_t *d = &g_vnet;
    __atomic_fetch_add(&d->msix_irqs, 1u, __ATOMIC_RELAXED);
    for (u16 i = 0; i < d->queue_pairs; i++) {
        if (d->qp[i].napi.msi_vector == vec || i == 0) {
            d->qp[i].napi.irq_count++;
            net_napi_schedule(&d->qp[i].napi);
        }
    }
}

static void vnet_poll(void) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready) return;
    for (u16 i = 0; i < d->queue_pairs; i++) {
        vnet_poll_qpair(&d->qp[i], NET_NAPI_BUDGET);
    }
}

static bool vnet_link_up(void) {
    virtio_net_dev_t *d = &g_vnet;
    if (!d->ready) return false;
    if (!(d->features & VIRTIO_NET_F_STATUS)) return true;
    if (d->modern) {
        return (virtio_modern_dev_read16(&d->mod, VNET_CFG_STATUS) & VIRTIO_NET_S_LINK_UP) != 0;
    }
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

static u32 vnet_status_word(void) {
    if (!g_vnet.ready) return 0;
    return vnet_status_read(&g_vnet);
}

static bool vnet_send_ctrl_mq(virtio_net_dev_t *d, u16 pairs) {
    if (!d->has_ctrl_vq || !d->ctrlq.desc || pairs <= 1) return true;
    u64 phys = pmm_alloc_pages(1);
    if (!phys) return false;
    u8 *buf = (u8 *)vmm_phys_to_virt(phys);
    memset(buf, 0, PAGE_SIZE);

    vnet_ctrl_hdr_t *hdr = (vnet_ctrl_hdr_t *)buf;
    hdr->cls = VIRTIO_NET_CTRL_MQ;
    hdr->cmd = VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET;
    u16 *arg = (u16 *)(buf + 2);
    *arg = pairs;
    u8 *ack = buf + 64;
    *ack = 0xFFu;

    d->ctrlq.desc[0].addr  = phys;
    d->ctrlq.desc[0].len   = 2;
    d->ctrlq.desc[0].flags = VRING_DESC_F_NEXT;
    d->ctrlq.desc[0].next  = 1;

    d->ctrlq.desc[1].addr  = phys + 2;
    d->ctrlq.desc[1].len   = 2;
    d->ctrlq.desc[1].flags = VRING_DESC_F_NEXT;
    d->ctrlq.desc[1].next  = 2;

    d->ctrlq.desc[2].addr  = phys + 64;
    d->ctrlq.desc[2].len   = 1;
    d->ctrlq.desc[2].flags = VRING_DESC_F_WRITE;
    d->ctrlq.desc[2].next  = 0;

    d->ctrlq.avail->ring[d->ctrl_avail_idx % d->ctrlq.size] = 0;
    __asm__ volatile ("" ::: "memory");
    d->ctrlq.avail->idx = ++d->ctrl_avail_idx;
    __asm__ volatile ("mfence" ::: "memory");

    vnet_notify_q(d, d->ctrl_notify, d->ctrl_qidx);

    for (u32 i = 0; i < 200000; i++) {
        if (d->ctrl_used_seen != d->ctrlq.used->idx) {
            d->ctrl_used_seen++;
            break;
        }
        __asm__ volatile ("pause");
    }
    bool ok = (*ack == VIRTIO_NET_OK);
    pmm_free_pages(phys, 1);
    return ok;
}

static bool vnet_finish_init(virtio_net_dev_t *d) {
    if (d->queue_pairs == 0) d->queue_pairs = 1;
    d->buf_stride = (d->mtu > 1500) ? VNET_BUF_SIZE_JUMBO : VNET_BUF_SIZE_STD;

    for (u16 q = 0; q < d->queue_pairs; q++) {
        vnet_qpair_t *qp = &d->qp[q];
        qp->qidx = q;
        spin_init_ranked(&qp->rx_lock, LOCK_RANK_NIC, "vnet_rx");
        spin_init_ranked(&qp->tx_lock, LOCK_RANK_NIC, "vnet_tx");
        qp->rx_bufs = qp->rx.size < VNET_RX_BUFS ? qp->rx.size : VNET_RX_BUFS;
        qp->tx_bufs = qp->tx.size < VNET_TX_BUFS ? qp->tx.size : VNET_TX_BUFS;

        usize rx_bytes = (usize)qp->rx_bufs * d->buf_stride;
        usize tx_bytes = (usize)qp->tx_bufs * d->buf_stride;
        usize rx_pages = (rx_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        usize tx_pages = (tx_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        qp->rx_pool_phys = pmm_alloc_pages(rx_pages);
        qp->tx_pool_phys = pmm_alloc_pages(tx_pages);
        if (!qp->rx_pool_phys || !qp->tx_pool_phys) {
            vnet_status_write(d, VIRTIO_STATUS_FAILED);
            return false;
        }
        qp->rx_pool = (u8 *)vmm_phys_to_virt(qp->rx_pool_phys);
        qp->tx_pool = (u8 *)vmm_phys_to_virt(qp->tx_pool_phys);
        memset(qp->rx_pool, 0, rx_pages * PAGE_SIZE);
        memset(qp->tx_pool, 0, tx_pages * PAGE_SIZE);

        net_napi_init(&qp->napi, "virtio-net", q, NET_NAPI_BUDGET,
                      vnet_napi_poll, vnet_napi_arm, qp);
        if (d->modern && d->mod.msix_enabled && q < d->mod.msix_vectors) {
            qp->napi.msi_vector = d->mod.msix_idt_vecs[q];
        }
        net_napi_register(&qp->napi);
    }

    if (d->modern) virtio_modern_driver_ok(&d->mod);
    else           vnet_status_write(d, (u8)(vnet_status_read(d) | VIRTIO_STATUS_DRIVER_OK));
    d->ready = true;

    if (d->modern && (d->features & VIRTIO_NET_F_MQ) && d->queue_pairs > 1) {
        vnet_send_ctrl_mq(d, d->queue_pairs);
    }

    for (u16 q = 0; q < d->queue_pairs; q++) {
        vnet_rx_fill(d, &d->qp[q]);
    }

    memcpy(g_net_iface.mac_addr, d->mac, 6);
    g_net_iface.is_up = true;
    g_net_iface.send = vnet_send;
    g_net_iface.poll = vnet_poll;
    g_net_iface.link_up = vnet_link_up;
    g_net_iface.name = "virtio-net";
    g_net_iface.stats = vnet_stats;
    g_net_iface.status_word = vnet_status_word;
    return true;
}

bool virtio_net_init(void) {
    pci_device_t *nic = pci_get_device(VIRTIO_PCI_VENDOR, VIRTIO_NET_MODERN_DEVICE);
    if (!nic) nic = pci_get_device(VIRTIO_PCI_VENDOR, VIRTIO_NET_LEGACY_DEVICE);
    if (!nic) {
        kprintf("[vnet] no virtio-net (1af4:1000/1041) present\n");
        return false;
    }
    if (nic->class_id != 0x02) {
        kprintf("[vnet] 1af4:%04x is class %02x, not a network controller; refusing\n",
                nic->device_id, nic->class_id);
        return false;
    }

    virtio_net_dev_t *d = &g_vnet;
    memset(d, 0, sizeof(*d));
    d->pci = nic;
    d->mtu = 1500;
    d->queue_pairs = 1;

    if (virtio_modern_probe(nic, &d->mod)) {
        d->modern = true;
        d->hdr_len = VNET_HDR_LEN_MODERN;
        u64 wanted = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_NET_F_MQ |
                     VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MTU |
                     VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM;
        if (!virtio_modern_init_features(&d->mod, wanted, &d->features)) return false;

        if (d->features & VIRTIO_NET_F_MTU) {
            u16 dev_mtu = virtio_modern_dev_read16(&d->mod, VNET_CFG_MTU);
            if (dev_mtu >= 576 && dev_mtu <= 9000) d->mtu = dev_mtu;
        }
        if ((d->features & VIRTIO_NET_F_MQ) && (d->features & VIRTIO_NET_F_CTRL_VQ)) {
            u16 max_qp = virtio_modern_dev_read16(&d->mod, VNET_CFG_MAX_VQ_PAIRS);
            if (max_qp >= 1) {
                d->queue_pairs = max_qp > VNET_MAX_QUEUES ? VNET_MAX_QUEUES : max_qp;
            }
            d->has_ctrl_vq = true;
            d->ctrl_qidx = (u16)(max_qp * 2u);
        }

        u16 nvecs = (u16)(d->queue_pairs * 2u);
        if (nvecs > 16) nvecs = 16;
        (void)virtio_modern_setup_msix(&d->mod, nvecs, vnet_msix_handler);
        if (!(d->features & VIRTIO_NET_F_MAC)) {
            vnet_status_write(d, VIRTIO_STATUS_FAILED);
            return false;
        }
        for (u32 i = 0; i < 6; i++) d->mac[i] = virtio_modern_dev_read8(&d->mod, VNET_CFG_MAC + i);

        for (u16 q = 0; q < d->queue_pairs; q++) {
            u16 rx_vec = d->mod.msix_enabled ? (u16)(q % d->mod.msix_vectors) : 0;
            u16 tx_vec = d->mod.msix_enabled ? (u16)((d->queue_pairs + q) % d->mod.msix_vectors) : 0;
            if (!virtio_modern_setup_queue(&d->mod, (u16)(q * 2u), &d->qp[q].rx, rx_vec, &d->qp[q].rx_notify) ||
                !virtio_modern_setup_queue(&d->mod, (u16)(q * 2u + 1u), &d->qp[q].tx, tx_vec, &d->qp[q].tx_notify)) {
                if (q == 0) {
                    vnet_status_write(d, VIRTIO_STATUS_FAILED);
                    return false;
                }
                d->queue_pairs = q;
                break;
            }
        }
        if (d->has_ctrl_vq) {
            if (!virtio_modern_setup_queue(&d->mod, d->ctrl_qidx, &d->ctrlq, 0, &d->ctrl_notify)) {
                d->has_ctrl_vq = false;
            }
        }

        if (!vnet_finish_init(d)) return false;
        kprintf("[vnet] modern(1.2) pci=%02x:%02x.%u qp=%u mtu=%u ring=%u/%u msix=%s(%u vecs) mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
                nic->bus, nic->slot, nic->func, d->queue_pairs, d->mtu,
                d->qp[0].rx.size, d->qp[0].tx.size,
                d->mod.msix_enabled ? "on" : "off", d->mod.msix_vectors,
                d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
        return true;
    }

    /* Fallback: legacy IO BAR0 transport */
    if (nic->device_id != VIRTIO_NET_LEGACY_DEVICE) return false;
    pci_bar_t bar0;
    if (!pci_read_bar(nic, 0, &bar0) || bar0.type != PCI_BAR_IO || !bar0.base) {
        kprintf("[vnet] %02x:%02x.%u has no IO BAR0; legacy transport not available\n",
                nic->bus, nic->slot, nic->func);
        return false;
    }

    d->modern = false;
    d->hdr_len = VNET_HDR_LEN_LEGACY;
    d->io_base = (u16)bar0.base;

    pci_enable_io(nic);
    pci_enable_bus_master(nic);

    vnet_status_write(d, 0);
    vnet_status_write(d, VIRTIO_STATUS_ACKNOWLEDGE);
    vnet_status_write(d, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);

    u32 offered = inl(d->io_base + VIRTIO_PCI_DEVICE_FEATURES);
    u32 wanted = offered & ((u32)(VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS));
    wanted &= ~(VIRTIO_RING_F_INDIRECT_DESC | VIRTIO_RING_F_EVENT_IDX);
    outl(d->io_base + VIRTIO_PCI_GUEST_FEATURES, wanted);

    vnet_status_write(d, (u8)(vnet_status_read(d) | VIRTIO_STATUS_FEATURES_OK));
    if (!(vnet_status_read(d) & VIRTIO_STATUS_FEATURES_OK)) {
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        return false;
    }
    d->features = wanted;
    if (!(wanted & VIRTIO_NET_F_MAC)) {
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        return false;
    }
    for (u32 i = 0; i < 6; i++) d->mac[i] = inb(d->io_base + VIRTIO_PCI_CONFIG + VNET_CFG_MAC + i);
    if (!vnet_ring_alloc_legacy(&d->qp[0].rx, 0) ||
        !vnet_ring_alloc_legacy(&d->qp[0].tx, 1)) {
        vnet_status_write(d, VIRTIO_STATUS_FAILED);
        return false;
    }
    if (!vnet_finish_init(d)) return false;

    kprintf("[vnet] legacy pci=%02x:%02x.%u io=0x%x ring=%u/%u desc=%u/%u features=0x%lx mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
            nic->bus, nic->slot, nic->func, d->io_base, d->qp[0].rx.size, d->qp[0].tx.size,
            d->qp[0].rx_bufs, d->qp[0].tx_bufs,
            d->features, d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
    return true;
}

bool virtio_net_is_ready(void) {
    return g_vnet.ready;
}

u16 virtio_net_queue_pairs(void) {
    return g_vnet.ready ? g_vnet.queue_pairs : 0;
}

u64 virtio_net_msix_irqs(void) {
    return g_vnet.msix_irqs;
}
