/* ============================================================================
 * YamOS — FatFs disk I/O layer
 *
 * Maps FatFs "physical drives" onto YamOS block devices plus a starting LBA.
 * The offset matters: vfs mounts the FAT32 volume at the first LBA of a GPT
 * partition, and FatFs only ever sees sector 0 of the drive it is given.
 * ============================================================================ */
#include <nexus/types.h>
#include <lib/string.h>
#include <mem/heap.h>

#include "ff.h"
#include "diskio.h"

#include "../../drivers/block/block.h"
#include "../../drivers/timer/rtc.h"

#define FATFS_MAX_DRIVES FF_VOLUMES

typedef struct {
    block_device_t *dev;
    u64             start_lba;
    u64             limit_sectors;   /* 0 = to end of device; set while formatting a partition */
    bool            mounted;
} fatfs_drive_t;

static fatfs_drive_t g_drives[FATFS_MAX_DRIVES];

/* ---- Registration (called by the VFS when it mounts a volume) ---------- */

int fatfs_disk_register(block_device_t *dev, u64 start_lba) {
    int i;
    if (!dev) return -1;

    /* Reuse an entry for the same device+offset so remounts do not leak slots. */
    for (i = 0; i < FATFS_MAX_DRIVES; i++) {
        if (g_drives[i].dev == dev && g_drives[i].start_lba == start_lba) {
            g_drives[i].mounted = true;
            return i;
        }
    }
    for (i = 0; i < FATFS_MAX_DRIVES; i++) {
        if (!g_drives[i].dev) {
            g_drives[i].dev = dev;
            g_drives[i].start_lba = start_lba;
            g_drives[i].mounted = true;
            return i;
        }
    }
    return -1;
}

void fatfs_disk_unregister(int pdrv) {
    if (pdrv < 0 || pdrv >= FATFS_MAX_DRIVES) return;
    g_drives[pdrv].dev = NULL;
    g_drives[pdrv].start_lba = 0;
    g_drives[pdrv].limit_sectors = 0;
    g_drives[pdrv].mounted = false;
}

void fatfs_disk_set_limit(int pdrv, u64 sectors) {
    if (pdrv < 0 || pdrv >= FATFS_MAX_DRIVES) return;
    g_drives[pdrv].limit_sectors = sectors;
}

/* ---- FatFs entry points ------------------------------------------------ */

DSTATUS disk_status(BYTE pdrv) {
    if (pdrv >= FATFS_MAX_DRIVES || !g_drives[pdrv].dev) return STA_NOINIT;
    return 0;
}

DSTATUS disk_initialize(BYTE pdrv) {
    if (pdrv >= FATFS_MAX_DRIVES || !g_drives[pdrv].dev) return STA_NOINIT;
    return 0;
}

DRESULT disk_read(BYTE pdrv, BYTE *buff, LBA_t sector, UINT count) {
    fatfs_drive_t *d;

    if (pdrv >= FATFS_MAX_DRIVES || !g_drives[pdrv].dev || !buff || count == 0)
        return RES_PARERR;

    d = &g_drives[pdrv];
    if (!d->dev->read) return RES_ERROR;

    if (d->dev->read(d->dev, d->start_lba + (u64)sector, count, buff) != 0)
        return RES_ERROR;

    return RES_OK;
}

DRESULT disk_write(BYTE pdrv, const BYTE *buff, LBA_t sector, UINT count) {
    fatfs_drive_t *d;

    if (pdrv >= FATFS_MAX_DRIVES || !g_drives[pdrv].dev || !buff || count == 0)
        return RES_PARERR;

    d = &g_drives[pdrv];
    if (d->dev->read_only || !d->dev->write) return RES_WRPRT;

    if (d->dev->write(d->dev, d->start_lba + (u64)sector, count, buff) != 0)
        return RES_ERROR;
    return RES_OK;
}

DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *buff) {
    fatfs_drive_t *d;

    if (pdrv >= FATFS_MAX_DRIVES || !g_drives[pdrv].dev) return RES_PARERR;
    d = &g_drives[pdrv];

    switch (cmd) {
    case CTRL_SYNC:
        /* Writes are synchronous through block_device_t; nothing to flush. */
        return RES_OK;

    case GET_SECTOR_COUNT:
        if (!buff) return RES_PARERR;
        if (d->limit_sectors) {
            *(LBA_t *)buff = (LBA_t)d->limit_sectors;
        } else {
            u64 avail = (d->dev->sector_count > d->start_lba)
                            ? (d->dev->sector_count - d->start_lba) : 0;
            *(LBA_t *)buff = (LBA_t)avail;
        }
        return RES_OK;

    case GET_SECTOR_SIZE:
        if (!buff) return RES_PARERR;
        *(WORD *)buff = (WORD)(d->dev->sector_size ? d->dev->sector_size : 512);
        return RES_OK;

    case GET_BLOCK_SIZE:
        /* Erase block size in sectors; 1 is always safe for a raw image. */
        if (!buff) return RES_PARERR;
        *(DWORD *)buff = 1;
        return RES_OK;

    default:
        return RES_PARERR;
    }
}

/* FatFs wants a DOS timestamp packed as: bits 31-25 year-1980, 24-21 month,
 * 20-16 day, 15-11 hour, 10-5 minute, 4-0 second/2. */
DWORD get_fattime(void) {
    rtc_time_t t;
    u32 year;

    rtc_read(&t);

    if (t.year < 1980 || t.year > 2107 || t.month < 1 || t.month > 12 ||
        t.day < 1 || t.day > 31) {
        /* RTC not set: fall back to the FAT epoch rather than a random date. */
        return ((DWORD)(1980 - 1980) << 25) | ((DWORD)1 << 21) | ((DWORD)1 << 16);
    }

    year = (u32)t.year - 1980;
    return ((DWORD)year << 25) |
           ((DWORD)(t.month & 0x0F) << 21) |
           ((DWORD)(t.day & 0x1F) << 16) |
           ((DWORD)(t.hour & 0x1F) << 11) |
           ((DWORD)(t.minute & 0x3F) << 5) |
           ((DWORD)((t.second / 2) & 0x1F));
}

/* ---- Heap hooks for the long-filename work buffer (FF_USE_LFN == 3) ----- */

void *ff_memalloc(UINT msize) {
    return kmalloc((usize)msize);
}

void ff_memfree(void *mblock) {
    kfree(mblock);
}
