/* ============================================================================
 * YamKernel — Unified Block Cache (Phase 4)
 * Backed by the shared radix-tree Page Cache (address_space) and clean
 * LRU page reclaim in src/mem/reclaim.c instead of a fixed 1 MiB array.
 * ============================================================================ */

#include "bcache.h"
#include "../mem/reclaim.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"

#define BCACHE_PAGE_SIZE 4096u

static int bdev_readpage(address_space_t *as, u64 pgoff, page_t *pg) {
    if (!as || !as->bdev || !as->bdev->read) return -1;
    u32 sec_sz = as->bdev->sector_size ? as->bdev->sector_size : 512u;
    u32 sectors_per_page = BCACHE_PAGE_SIZE / sec_sz;
    if (sectors_per_page == 0) sectors_per_page = 1;
    u64 lba = pgoff * (u64)sectors_per_page;
    return as->bdev->read(as->bdev, lba, sectors_per_page,
                          vmm_phys_to_virt(page_to_phys(pg)));
}

static int bdev_writepage(address_space_t *as, u64 pgoff, page_t *pg) {
    if (!as || !as->bdev || !as->bdev->write) return -1;
    u32 sec_sz = as->bdev->sector_size ? as->bdev->sector_size : 512u;
    u32 sectors_per_page = BCACHE_PAGE_SIZE / sec_sz;
    if (sectors_per_page == 0) sectors_per_page = 1;
    u64 lba = pgoff * (u64)sectors_per_page;
    return as->bdev->write(as->bdev, lba, sectors_per_page,
                           vmm_phys_to_virt(page_to_phys(pg)));
}

void bcache_init(void) {
    kprintf_color(0xFF00FF88,
                  "[BCACHE] Unified radix page-cache block layer active (dynamic LRU)\n");
}

int bcache_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    if (!dev || !dev->read || !buf) return -1;
    u32 sec_sz = dev->sector_size ? dev->sector_size : 512u;
    u32 sectors_per_page = BCACHE_PAGE_SIZE / sec_sz;
    if (sectors_per_page == 0) sectors_per_page = 1;

    address_space_t *as = pagecache_get_bdev_as(dev, bdev_readpage, bdev_writepage);
    if (!as) return -1;

    u8 *p = (u8 *)buf;
    u64 current_lba = lba;
    u32 remaining = count;

    while (remaining > 0) {
        u64 pgoff = current_lba / sectors_per_page;
        u32 offset_sectors = (u32)(current_lba % sectors_per_page);
        u32 chunk_sectors = sectors_per_page - offset_sectors;
        if (chunk_sectors > remaining) chunk_sectors = remaining;

        bool hit = false;
        page_t *pg = pagecache_get_or_read(as, pgoff, &hit);
        if (!pg) {
            pagecache_put_as(as);
            return -1;
        }
        u8 *data = (u8 *)vmm_phys_to_virt(page_to_phys(pg));
        memcpy(p, data + offset_sectors * sec_sz, chunk_sectors * sec_sz);
        pmm_page_unref(page_to_phys(pg));

        p += chunk_sectors * sec_sz;
        current_lba += chunk_sectors;
        remaining -= chunk_sectors;
    }

    pagecache_put_as(as);
    return (int)count;
}

int bcache_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    if (!dev || !dev->write || !buf) return -1;
    u32 sec_sz = dev->sector_size ? dev->sector_size : 512u;
    u32 sectors_per_page = BCACHE_PAGE_SIZE / sec_sz;
    if (sectors_per_page == 0) sectors_per_page = 1;

    address_space_t *as = pagecache_get_bdev_as(dev, bdev_readpage, bdev_writepage);
    if (!as) return -1;

    const u8 *p = (const u8 *)buf;
    u64 current_lba = lba;
    u32 remaining = count;

    while (remaining > 0) {
        u64 pgoff = current_lba / sectors_per_page;
        u32 offset_sectors = (u32)(current_lba % sectors_per_page);
        u32 chunk_sectors = sectors_per_page - offset_sectors;
        if (chunk_sectors > remaining) chunk_sectors = remaining;

        bool hit = false;
        page_t *pg = pagecache_get_or_read(as, pgoff, &hit);
        if (!pg) {
            pagecache_put_as(as);
            return -1;
        }
        u8 *data = (u8 *)vmm_phys_to_virt(page_to_phys(pg));
        memcpy(data + offset_sectors * sec_sz, p, chunk_sectors * sec_sz);
        pagecache_mark_dirty(as, pg);
        pmm_page_unref(page_to_phys(pg));

        p += chunk_sectors * sec_sz;
        current_lba += chunk_sectors;
        remaining -= chunk_sectors;
    }

    pagecache_put_as(as);
    return (int)count;
}

void bcache_flush(block_device_t *dev) {
    if (dev) {
        address_space_t *as = pagecache_get_bdev_as(dev, bdev_readpage, bdev_writepage);
        if (as) {
            (void)pagecache_writeback_as(as);
            pagecache_put_as(as);
        }
        if (dev->flush) dev->flush(dev);
    } else {
        (void)pagecache_writeback_all();
    }
}

int bcache_sync_all(void) {
    int rc = pagecache_writeback_all();
    u32 ndev = block_device_count();
    for (u32 i = 0; i < ndev; i++) {
        block_device_t *dev = block_device_at(i);
        if (!dev) continue;
        bcache_flush(dev);
    }
    return rc < 0 ? rc : 0;
}
