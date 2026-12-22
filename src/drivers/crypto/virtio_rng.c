/* ============================================================================
 * YamKernel — VirtIO-RNG PCI Driver (VirtIO 1.2 Modern + Legacy fallback)
 * ============================================================================ */
#include "virtio_rng.h"
#include "../bus/pci.h"
#include "../virtio/virtio_pci.h"
#include "../virtio/virtio_modern.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

#define VRNG_BUF_SIZE PAGE_SIZE

static struct {
    pci_device_t       *pci;
    bool                present;
    bool                modern;
    virtio_modern_dev_t mod;
    volatile u16       *notify_addr;
    u16                 io_base;
    u16                 queue_size;
    u16                 avail_idx;
    u16                 used_seen;
    u64                 queue_phys;
    usize               queue_bytes;
    virtq_desc_t       *desc;
    virtq_avail_t      *avail;
    virtq_used_t       *used;
    u64                 buf_phys;
    u8                 *buf;
    bool                health_ok;
    u64                 bytes_drawn;
    u64                 requests_ok;
    u64                 health_failures;
} g_vrng;

static spinlock_t g_vrng_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VBLK, "virtio_rng");

static bool vrng_check_sample_health(const u8 *buf, usize len) {
    if (!buf || len < 16) return len > 0;
    /* NIST SP 800-90B style repetition-count + diversity sanity gate:
     * reject all-zero / all-0xFF / stuck single-byte streams. */
    usize max_run = 1, cur_run = 1;
    bool seen[256];
    memset(seen, 0, sizeof(seen));
    seen[buf[0]] = true;
    usize unique = 1;
    for (usize i = 1; i < len; i++) {
        if (buf[i] == buf[i - 1]) {
            cur_run++;
            if (cur_run > max_run) max_run = cur_run;
        } else {
            cur_run = 1;
        }
        if (!seen[buf[i]]) {
            seen[buf[i]] = true;
            unique++;
        }
    }
    if (max_run >= 8) return false;
    if (len >= 32 && unique < 8) return false;
    return true;
}

static bool vrng_alloc_buf(void) {
    g_vrng.buf_phys = pmm_alloc_page();
    if (!g_vrng.buf_phys) return false;
    g_vrng.buf = (u8 *)vmm_phys_to_virt(g_vrng.buf_phys);
    memset(g_vrng.buf, 0, VRNG_BUF_SIZE);
    return true;
}

static bool vrng_alloc_legacy_queue(void) {
    if (g_vrng.queue_size == 0 || !vrng_alloc_buf()) return false;
    usize bytes = virtio_ring_bytes(g_vrng.queue_size);
    usize pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    u64 phys = pmm_alloc_pages(pages);
    if (!phys) return false;
    u8 *va = (u8 *)vmm_phys_to_virt(phys);
    memset(va, 0, pages * PAGE_SIZE);

    u64 desc_bytes  = (u64)sizeof(virtq_desc_t) * g_vrng.queue_size;
    u64 avail_bytes = 6 + (u64)sizeof(u16) * g_vrng.queue_size;
    u64 used_off    = virtio_align_up(desc_bytes + avail_bytes, PAGE_SIZE);

    g_vrng.queue_phys  = phys;
    g_vrng.queue_bytes = pages * PAGE_SIZE;
    g_vrng.desc        = (virtq_desc_t *)va;
    g_vrng.avail       = (virtq_avail_t *)(va + desc_bytes);
    g_vrng.used        = (virtq_used_t *)(va + used_off);
    return true;
}

static bool vrng_probe_modern(pci_device_t *pci) {
    memset(&g_vrng, 0, sizeof(g_vrng));
    g_vrng.pci = pci;
    g_vrng.modern = true;

    if (!virtio_modern_probe(pci, &g_vrng.mod)) return false;

    u64 feats = 0;
    if (!virtio_modern_init_features(&g_vrng.mod, 0, &feats)) return false;
    (void)feats;
    (void)virtio_modern_setup_msix(&g_vrng.mod, 1, NULL);

    virtq_t vq;
    memset(&vq, 0, sizeof(vq));
    if (!virtio_modern_setup_queue(&g_vrng.mod, 0, &vq, 0, &g_vrng.notify_addr) ||
        !vrng_alloc_buf()) {
        virtio_modern_set_status(&g_vrng.mod, VIRTIO_STATUS_FAILED);
        return false;
    }

    g_vrng.queue_size  = vq.size;
    g_vrng.queue_phys  = vq.phys;
    g_vrng.queue_bytes = vq.bytes;
    g_vrng.desc        = vq.desc;
    g_vrng.avail       = vq.avail;
    g_vrng.used        = vq.used;

    virtio_modern_driver_ok(&g_vrng.mod);
    g_vrng.present = true;
    return true;
}

static bool vrng_probe_legacy(pci_device_t *pci) {
    pci_bar_t bar0;
    if (!pci_read_bar(pci, 0, &bar0) || bar0.type != PCI_BAR_IO || !bar0.base) {
        return false;
    }

    memset(&g_vrng, 0, sizeof(g_vrng));
    g_vrng.pci = pci;
    g_vrng.modern = false;
    g_vrng.io_base = (u16)bar0.base;

    pci_enable_io(pci);
    pci_enable_bus_master(pci);

    outb(g_vrng.io_base + VIRTIO_PCI_STATUS, 0);
    outb(g_vrng.io_base + VIRTIO_PCI_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
    outb(g_vrng.io_base + VIRTIO_PCI_STATUS,
         VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);

    u32 dev_feat = inl(g_vrng.io_base + VIRTIO_PCI_DEVICE_FEATURES);
    (void)dev_feat;
    outl(g_vrng.io_base + VIRTIO_PCI_GUEST_FEATURES, 0);

    outw(g_vrng.io_base + VIRTIO_PCI_QUEUE_SEL, 0);
    g_vrng.queue_size = inw(g_vrng.io_base + VIRTIO_PCI_QUEUE_SIZE);
    if (g_vrng.queue_size == 0 || !vrng_alloc_legacy_queue()) {
        outb(g_vrng.io_base + VIRTIO_PCI_STATUS, VIRTIO_STATUS_FAILED);
        return false;
    }
    outl(g_vrng.io_base + VIRTIO_PCI_QUEUE_PFN, (u32)(g_vrng.queue_phys / PAGE_SIZE));

    u8 st = inb(g_vrng.io_base + VIRTIO_PCI_STATUS);
    outb(g_vrng.io_base + VIRTIO_PCI_STATUS, st | VIRTIO_STATUS_DRIVER_OK);
    g_vrng.present = true;
    return true;
}

usize virtio_rng_read(void *out, usize len) {
    if (!g_vrng.present || !out || len == 0) return 0;

    u8 *dst = (u8 *)out;
    usize got = 0;

    u64 flags = spin_lock_irqsave(&g_vrng_lock);
    while (got < len) {
        usize chunk = len - got;
        if (chunk > VRNG_BUF_SIZE) chunk = VRNG_BUF_SIZE;

        g_vrng.desc[0].addr  = g_vrng.buf_phys;
        g_vrng.desc[0].len   = (u32)chunk;
        g_vrng.desc[0].flags = VRING_DESC_F_WRITE;
        g_vrng.desc[0].next  = 0;

        u16 slot = (u16)(g_vrng.avail_idx % g_vrng.queue_size);
        g_vrng.avail->ring[slot] = 0;
        __asm__ volatile ("mfence" ::: "memory");
        g_vrng.avail_idx++;
        g_vrng.avail->idx = g_vrng.avail_idx;
        __asm__ volatile ("mfence" ::: "memory");

        if (g_vrng.modern) {
            virtio_modern_notify(g_vrng.notify_addr, 0);
        } else {
            outw(g_vrng.io_base + VIRTIO_PCI_QUEUE_NOTIFY, 0);
        }

        usize nread = 0;
        for (u32 spin = 0; spin < 5000000u; spin++) {
            __asm__ volatile ("lfence" ::: "memory");
            if (g_vrng.used->idx != g_vrng.used_seen) {
                u16 uidx = (u16)(g_vrng.used_seen % g_vrng.queue_size);
                u32 ulen = g_vrng.used->ring[uidx].len;
                g_vrng.used_seen++;
                if (ulen > chunk) ulen = (u32)chunk;
                nread = ulen;
                break;
            }
            __asm__ volatile ("pause");
        }
        if (nread == 0) break;

        if (!vrng_check_sample_health(g_vrng.buf, nread)) {
            g_vrng.health_failures++;
            g_vrng.health_ok = false;
            break;
        }
        g_vrng.health_ok = true;
        memcpy(dst + got, g_vrng.buf, nread);
        memset(g_vrng.buf, 0, nread);
        got += nread;
        g_vrng.bytes_drawn += nread;
        g_vrng.requests_ok++;
    }
    spin_unlock_irqrestore(&g_vrng_lock, flags);
    return got;
}

void virtio_rng_init(void) {
    for (u32 i = 0; i < pci_device_count(); i++) {
        pci_device_t *dev = pci_device_at(i);
        if (!dev || dev->vendor_id != VIRTIO_PCI_VENDOR) continue;
        if (dev->device_id != VIRTIO_LEGACY_ID_RNG &&
            dev->device_id != VIRTIO_MODERN_ID_RNG) {
            continue;
        }
        bool ok = vrng_probe_modern(dev);
        if (!ok && dev->device_id == VIRTIO_LEGACY_ID_RNG) {
            ok = vrng_probe_legacy(dev);
        }
        if (!ok) continue;

        u8 seed[64];
        usize drawn = virtio_rng_read(seed, sizeof(seed));
        memset(seed, 0, sizeof(seed));
        kprintf_color(drawn > 0 && g_vrng.health_ok ? 0xFF00FF88 : 0xFFFFAA33,
                      "[VIRTIO-RNG] ready mode=%s msix=%s seeded=%luB health=%s\n",
                      g_vrng.modern ? "modern(1.2)" : "legacy",
                      g_vrng.mod.msix_enabled ? "on" : "off",
                      (unsigned long)drawn,
                      g_vrng.health_ok ? "PASS" : "FAIL");
        return;
    }
    kprintf_color(0xFF888888, "[VIRTIO-RNG] no virtio-rng PCI device present (using RDRAND/RDSEED/TSC)\n");
}

bool virtio_rng_present(void) {
    return g_vrng.present;
}

bool virtio_rng_health_ok(void) {
    return g_vrng.present && g_vrng.health_ok;
}

void virtio_rng_get_stats(virtio_rng_stats_t *out) {
    if (!out) return;
    out->present = g_vrng.present;
    out->modern = g_vrng.modern;
    out->msix_enabled = g_vrng.mod.msix_enabled;
    out->health_ok = g_vrng.health_ok;
    out->bytes_drawn = g_vrng.bytes_drawn;
    out->requests_ok = g_vrng.requests_ok;
    out->health_failures = g_vrng.health_failures;
}
