/* ============================================================================
 * YamOS — FatFs volume adapter
 *
 * Every entry point takes the VFS's absolute path ("/etc/yamos/passwd") and
 * prefixes it with the FatFs drive the volume was registered as ("0:"), so the
 * rest of the kernel never has to know about drive letters.
 * ============================================================================ */
#include <nexus/types.h>
#include <lib/string.h>
#include <lib/kprintf.h>
#include <lib/spinlock.h>

#include "fatfs.h"
#include "diskio.h"
#include "../../drivers/block/block.h"

static spinlock_t g_fatfs_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_FATFS, "fatfs");

/* 1-entry sequential FIL cursor cache so page-by-page pagecache_get_or_read()
 * on large FAT32 binaries/staticlibs avoids O(N^2) cluster-chain re-walks. */
static struct {
    bool         valid;
    fatfs_vol_t *vol;
    char         fpath[300];
    FIL          fil;
    usize        pos;
} g_fatfs_rcache;

static void fatfs_rcache_invalidate_locked(void) {
    if (g_fatfs_rcache.valid) {
        f_close(&g_fatfs_rcache.fil);
        g_fatfs_rcache.valid = false;
        g_fatfs_rcache.vol = NULL;
        g_fatfs_rcache.pos = 0;
    }
}

/* Declared in diskio.c */
int  fatfs_disk_register(struct block_device *dev, u64 start_lba);
void fatfs_disk_unregister(int pdrv);
void fatfs_disk_set_limit(int pdrv, u64 sectors);

/* Phase 10 t1: format a FAT32 partition in place (installer ESP). */
static BYTE g_fatfs_mkfs_work[8192];

bool fatfs_format(struct block_device *dev, u64 start_lba, u64 sector_count) {
    if (!dev || !dev->write || dev->read_only || sector_count < 1024) return false;
    int pdrv = fatfs_disk_register(dev, start_lba);
    if (pdrv < 0) return false;
    fatfs_disk_set_limit(pdrv, sector_count);

    char root[8];
    root[0] = (char)('0' + (pdrv % 10));
    root[1] = ':';
    root[2] = '/';
    root[3] = 0;

    MKFS_PARM opt;
    memset(&opt, 0, sizeof(opt));
    /* FM_SFD: format the partition itself (super-floppy layout). Without it
     * f_mkfs would create a partition table inside the partition and shift the
     * volume by 63 sectors, which UEFI/Limine cannot mount. */
    opt.fmt = FM_FAT32 | FM_SFD;
    opt.n_fat = 2;
    opt.align = 0;
    opt.n_root = 0;
    opt.au_size = 0;

    FRESULT fr = f_mkfs(root, &opt, g_fatfs_mkfs_work, sizeof(g_fatfs_mkfs_work));
    fatfs_disk_set_limit(pdrv, 0);
    fatfs_disk_unregister(pdrv);
    kprintf("[FATFS] format %s lba=%lu sectors=%lu -> fr=%d\n",
            dev->name, start_lba, sector_count, (int)fr);
    return fr == FR_OK;
}

/* Build "N:/path". FatFs rejects paths without a drive when FF_VOLUMES > 1. */
static bool build_path(fatfs_vol_t *vol, const char *path, char *out, usize cap) {
    char drive[4];
    usize dl, pl;

    if (!vol || !vol->mounted || !path) return false;

    drive[0] = (char)('0' + (vol->pdrv % 10));
    drive[1] = ':';
    drive[2] = 0;
    dl = 2;

    pl = strlen(path);
    if (dl + pl + 1 > cap) return false;

    memcpy(out, drive, dl);
    memcpy(out + dl, path, pl + 1);
    return true;
}

/* Copy the final component of an absolute path into name. */
static void base_name(const char *path, char *out, usize cap) {
    const char *last = path;
    usize n = 0;

    for (const char *p = path; *p; p++) if (*p == '/') last = p + 1;
    while (last[n] && n + 1 < cap) { out[n] = last[n]; n++; }
    out[n] = 0;
}

/* FatFs R0.16 no longer exposes the start cluster in FILINFO, so stat's inode
 * is an FNV-1a hash of the absolute path instead of the on-disk cluster. It is
 * stable for a given path and distinct between paths, which is what the VFS
 * uses it for; it is deliberately NOT a cluster number. */
static u32 inode_from_path(const char *path) {
    u32 h = 2166136261u;
    if (!path) return 1;
    while (*path) { h ^= (u8)*path++; h *= 16777619u; }
    return h ? h : 1;
}

/* ---- Mount / unmount --------------------------------------------------- */

bool fatfs_mount(struct block_device *dev, u64 start_lba, fatfs_vol_t *vol) {
    FRESULT fr;
    int pdrv;
    char root[8];

    if (!dev || !vol) return false;

    memset(vol, 0, sizeof(*vol));

    pdrv = fatfs_disk_register(dev, start_lba);
    if (pdrv < 0) {
        kprintf("[FATFS] no free drive slot\n");
        return false;
    }
    vol->pdrv = pdrv;

    root[0] = (char)('0' + (pdrv % 10));
    root[1] = ':';
    root[2] = '/';
    root[3] = 0;

    /* f_mount with opt=1 mounts immediately, so a bad BPB is reported here
     * instead of on the first file operation. */
    fr = f_mount(&vol->fs, root, 1);
    if (fr != FR_OK) {
        kprintf("[FATFS] mount %s failed: fr=%d\n", root, (int)fr);
        fatfs_disk_unregister(pdrv);
        vol->pdrv = -1;
        return false;
    }

    vol->mounted = true;
    return true;
}

void fatfs_unmount(fatfs_vol_t *vol) {
    char root[8];

    if (!vol || !vol->mounted) return;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    if (g_fatfs_rcache.valid && g_fatfs_rcache.vol == vol) {
        fatfs_rcache_invalidate_locked();
    }
    spin_unlock_irqrestore(&g_fatfs_lock, lf);

    root[0] = (char)('0' + (vol->pdrv % 10));
    root[1] = ':';
    root[2] = '/';
    root[3] = 0;

    f_mount(NULL, root, 0);
    fatfs_disk_unregister(vol->pdrv);
    vol->mounted = false;
    vol->pdrv = -1;
}

/* ---- Metadata ---------------------------------------------------------- */

static i64 fat_datetime_to_epoch(WORD fdate, WORD ftime) {
    if (fdate == 0) return 0;
    i64 year = (i64)((fdate >> 9) & 0x7Fu) + 1980;
    i64 month = (i64)((fdate >> 5) & 0x0Fu);
    i64 day = (i64)(fdate & 0x1Fu);
    if (month < 1 || month > 12) month = 1;
    if (day < 1 || day > 31) day = 1;
    i64 hour = (i64)((ftime >> 11) & 0x1Fu);
    i64 min = (i64)((ftime >> 5) & 0x3Fu);
    i64 sec = (i64)((ftime & 0x1Fu) * 2u);
    i64 y = year - (month <= 2 ? 1 : 0);
    i64 era = (y >= 0 ? y : y - 399) / 400;
    i64 yoe = y - era * 400;
    i64 mp = month + (month > 2 ? -3 : 9);
    i64 doy = (153 * mp + 2) / 5 + day - 1;
    i64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64 days = era * 146097 + doe - 719468;
    return days * 86400 + hour * 3600 + min * 60 + sec;
}

static void epoch_to_fat_datetime(i64 epoch, WORD *fdate_out, WORD *ftime_out) {
    if (epoch < 315532800LL) epoch = 315532800LL; /* 1980-01-01 */
    i64 days = epoch / 86400;
    i64 rem = epoch % 86400;
    if (rem < 0) { rem += 86400; days -= 1; }
    i64 hour = rem / 3600;
    i64 min = (rem % 3600) / 60;
    i64 sec = rem % 60;
    i64 z = days + 719468;
    i64 era = (z >= 0 ? z : z - 146096) / 146097;
    i64 doe = z - era * 146097;
    i64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    i64 y = yoe + era * 400;
    i64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    i64 mp = (5 * doy + 2) / 153;
    i64 d = doy - (153 * mp + 2) / 5 + 1;
    i64 m = mp + (mp < 10 ? 3 : -9);
    y += (m <= 2);
    if (y < 1980) { y = 1980; m = 1; d = 1; }
    if (y > 2107) { y = 2107; m = 12; d = 31; }
    *fdate_out = (WORD)(((y - 1980) << 9) | (m << 5) | d);
    *ftime_out = (WORD)((hour << 11) | (min << 5) | (sec / 2));
}

bool fatfs_lookup(fatfs_vol_t *vol, const char *path, fatfs_fileinfo_t *info) {
    char fpath[300];
    FILINFO fno;
    FRESULT fr;

    if (!info || !build_path(vol, path, fpath, sizeof(fpath))) return false;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fr = f_stat(fpath, &fno);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    if (fr != FR_OK) return false;

    info->first_cluster = inode_from_path(path);
    info->file_size = (u32)fno.fsize;
    info->mtime = fat_datetime_to_epoch(fno.fdate, fno.ftime);
    info->is_dir = (fno.fattrib & AM_DIR) != 0;
    base_name(path, info->name, sizeof(info->name));
    return true;
}

int fatfs_readdir(fatfs_vol_t *vol, const char *path, fatfs_fileinfo_t *out,
                  int max_entries) {
    char fpath[300];
    DIR dir;
    FILINFO fno;
    FRESULT fr;
    int n = 0;

    if (!out || max_entries <= 0 || !build_path(vol, path, fpath, sizeof(fpath)))
        return 0;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fr = f_opendir(&dir, fpath);
    if (fr != FR_OK) { spin_unlock_irqrestore(&g_fatfs_lock, lf); return 0; }

    while (n < max_entries) {
        char child[300];
        usize i = 0;

        fr = f_readdir(&dir, &fno);
        if (fr != FR_OK || fno.fname[0] == 0) break;

        while (fno.fname[i] && i + 1 < sizeof(out[n].name)) {
            out[n].name[i] = fno.fname[i];
            i++;
        }
        out[n].name[i] = 0;

        /* Hash the full child path so an entry's inode matches what
         * fatfs_lookup() reports for the same file. */
        if (strcmp(path, "/") == 0) ksnprintf(child, sizeof(child), "/%s", out[n].name);
        else                        ksnprintf(child, sizeof(child), "%s/%s", path, out[n].name);

        out[n].first_cluster = inode_from_path(child);
        out[n].file_size = (u32)fno.fsize;
        out[n].is_dir = (fno.fattrib & AM_DIR) != 0;
        n++;
    }

    f_closedir(&dir);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return n;
}

static bool ascii_ieq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return *a == 0 && *b == 0;
}

int fatfs_readdir_index(fatfs_vol_t *vol, const char *path, u32 index,
                        fatfs_fileinfo_t *out, u32 *total_out) {
    char fpath[300];
    DIR dir;
    FILINFO fno;
    FRESULT fr;
    u32 seen = 0;

    if (total_out) *total_out = 0;
    if (!out || !build_path(vol, path, fpath, sizeof(fpath)))
        return -1;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fr = f_opendir(&dir, fpath);
    if (fr != FR_OK) { spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }

    for (;;) {
        fr = f_readdir(&dir, &fno);
        if (fr != FR_OK || fno.fname[0] == 0) {
            f_closedir(&dir);
            spin_unlock_irqrestore(&g_fatfs_lock, lf);
            if (total_out) *total_out = seen;
            return -1;
        }
        if (seen == index) {
            char child[300];
            usize i = 0;
            while (fno.fname[i] && i + 1 < sizeof(out->name)) {
                out->name[i] = fno.fname[i];
                i++;
            }
            out->name[i] = 0;
            if (strcmp(path, "/") == 0) ksnprintf(child, sizeof(child), "/%s", out->name);
            else                        ksnprintf(child, sizeof(child), "%s/%s", path, out->name);
            out->first_cluster = inode_from_path(child);
            out->file_size = (u32)fno.fsize;
            out->is_dir = (fno.fattrib & AM_DIR) != 0;
            f_closedir(&dir);
            spin_unlock_irqrestore(&g_fatfs_lock, lf);
            return 0;
        }
        seen++;
    }
}

bool fatfs_dir_has_entry(fatfs_vol_t *vol, const char *path, const char *name) {
    char fpath[300];
    DIR dir;
    FILINFO fno;
    FRESULT fr;

    if (!name || !*name || !build_path(vol, path, fpath, sizeof(fpath)))
        return false;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fr = f_opendir(&dir, fpath);
    if (fr != FR_OK) { spin_unlock_irqrestore(&g_fatfs_lock, lf); return false; }

    for (;;) {
        fr = f_readdir(&dir, &fno);
        if (fr != FR_OK || fno.fname[0] == 0) break;
        if (ascii_ieq(fno.fname, name)) {
            f_closedir(&dir);
            spin_unlock_irqrestore(&g_fatfs_lock, lf);
            return true;
        }
    }
    f_closedir(&dir);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return false;
}

/* ---- Data -------------------------------------------------------------- */

isize fatfs_read_at(fatfs_vol_t *vol, const char *path, void *buf, usize count, usize offset) {
    char fpath[300];
    FRESULT fr;
    UINT got = 0;
    isize total = 0;

    if (!buf && count) return -1;
    if (!build_path(vol, path, fpath, sizeof(fpath))) return -1;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    if (!g_fatfs_rcache.valid || g_fatfs_rcache.vol != vol ||
        strcmp(g_fatfs_rcache.fpath, fpath) != 0) {
        fatfs_rcache_invalidate_locked();
        fr = f_open(&g_fatfs_rcache.fil, fpath, FA_READ);
        if (fr != FR_OK) { spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
        g_fatfs_rcache.valid = true;
        g_fatfs_rcache.vol = vol;
        strncpy(g_fatfs_rcache.fpath, fpath, sizeof(g_fatfs_rcache.fpath) - 1);
        g_fatfs_rcache.fpath[sizeof(g_fatfs_rcache.fpath) - 1] = '\0';
        g_fatfs_rcache.pos = 0;
    }

    FSIZE_t fsz = f_size(&g_fatfs_rcache.fil);
    if ((FSIZE_t)offset >= fsz || count == 0) {
        spin_unlock_irqrestore(&g_fatfs_lock, lf);
        return 0;
    }

    if (offset != g_fatfs_rcache.pos) {
        fr = f_lseek(&g_fatfs_rcache.fil, (FSIZE_t)offset);
        if (fr != FR_OK) {
            fatfs_rcache_invalidate_locked();
            spin_unlock_irqrestore(&g_fatfs_lock, lf);
            return -1;
        }
        g_fatfs_rcache.pos = offset;
    }

    while ((usize)total < count) {
        UINT want = (UINT)((count - (usize)total) > 0xFFFFFFFFu
                           ? 0xFFFFFFFFu : (count - (usize)total));
        fr = f_read(&g_fatfs_rcache.fil, (u8 *)buf + total, want, &got);
        if (fr != FR_OK) {
            fatfs_rcache_invalidate_locked();
            spin_unlock_irqrestore(&g_fatfs_lock, lf);
            return -1;
        }
        if (got == 0) break;
        total += (isize)got;
        g_fatfs_rcache.pos += (usize)got;
    }

    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return total;
}

isize fatfs_write_at(fatfs_vol_t *vol, const char *path, const void *data, usize count, usize offset) {
    char fpath[300];
    FIL fil;
    FRESULT fr;
    UINT put = 0;
    isize total = 0;

    if (!data && count) return -1;
    if (!build_path(vol, path, fpath, sizeof(fpath))) return -1;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fatfs_rcache_invalidate_locked();
    fr = f_open(&fil, fpath, FA_WRITE | FA_OPEN_ALWAYS);
    if (fr != FR_OK) {
        spin_unlock_irqrestore(&g_fatfs_lock, lf);
        kprintf("[FATFS] open for write_at failed: fr=%d path=%s\n", (int)fr, fpath);
        return -1;
    }

    FSIZE_t cur_sz = f_size(&fil);
    if ((FSIZE_t)offset > cur_sz) {
        fr = f_lseek(&fil, cur_sz);
        if (fr != FR_OK) { f_close(&fil); spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
        u8 zeros[128];
        memset(zeros, 0, sizeof(zeros));
        usize gap = (usize)((FSIZE_t)offset - cur_sz);
        while (gap > 0) {
            UINT chunk = (UINT)(gap > sizeof(zeros) ? sizeof(zeros) : gap);
            fr = f_write(&fil, zeros, chunk, &put);
            if (fr != FR_OK || put == 0) { f_close(&fil); spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
            gap -= put;
        }
    } else {
        fr = f_lseek(&fil, (FSIZE_t)offset);
        if (fr != FR_OK) { f_close(&fil); spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
    }

    while ((usize)total < count) {
        UINT want = (UINT)((count - (usize)total) > 0xFFFFFFFFu
                           ? 0xFFFFFFFFu : (count - (usize)total));
        fr = f_write(&fil, (const u8 *)data + total, want, &put);
        if (fr != FR_OK || put == 0) { f_close(&fil); spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
        total += (isize)put;
    }

    fr = f_close(&fil);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    if (fr != FR_OK) return -1;
    return total;
}

isize fatfs_read_file(fatfs_vol_t *vol, const char *path, void *buf, usize buf_size) {
    char fpath[300];
    FIL fil;
    FRESULT fr;
    UINT got = 0;
    isize total = 0;

    if (!buf || !build_path(vol, path, fpath, sizeof(fpath))) return -1;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fr = f_open(&fil, fpath, FA_READ);
    if (fr != FR_OK) { spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }

    while (total < (isize)buf_size) {
        UINT want = (UINT)((buf_size - (usize)total) > 0xFFFFFFFFu
                           ? 0xFFFFFFFFu : (buf_size - (usize)total));
        fr = f_read(&fil, (u8 *)buf + total, want, &got);
        if (fr != FR_OK) { f_close(&fil); spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
        if (got == 0) break;
        total += (isize)got;
    }

    f_close(&fil);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return total;
}

isize fatfs_write_file(fatfs_vol_t *vol, const char *path, const void *data,
                       usize size) {
    char fpath[300];
    FIL fil;
    FRESULT fr;
    UINT put = 0;
    isize total = 0;

    if (!data && size) return -1;
    if (!build_path(vol, path, fpath, sizeof(fpath))) return -1;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fatfs_rcache_invalidate_locked();
    /* FA_CREATE_ALWAYS truncates, which matches the old fat32_write_file
     * contract (it freed the whole chain and rewrote). */
    fr = f_open(&fil, fpath, FA_WRITE | FA_CREATE_ALWAYS);
    if (fr != FR_OK) {
        spin_unlock_irqrestore(&g_fatfs_lock, lf);
        kprintf("[FATFS] open for write failed: fr=%d path=%s\n", (int)fr, fpath);
        return -1;
    }

    while (total < (isize)size) {
        UINT want = (UINT)((size - (usize)total) > 0xFFFFFFFFu
                           ? 0xFFFFFFFFu : (size - (usize)total));
        fr = f_write(&fil, (const u8 *)data + total, want, &put);
        if (fr != FR_OK || put == 0) { f_close(&fil); spin_unlock_irqrestore(&g_fatfs_lock, lf); return -1; }
        total += (isize)put;
    }

    fr = f_close(&fil);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    if (fr != FR_OK) return -1;
    return total;
}

/* ---- Namespace --------------------------------------------------------- */

bool fatfs_mkdir(fatfs_vol_t *vol, const char *path) {
    char fpath[300];
    FRESULT fr;

    if (!build_path(vol, path, fpath, sizeof(fpath))) return false;

    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fr = f_mkdir(fpath);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    /* FR_EXIST is success from the VFS's point of view: the directory is there. */
    return fr == FR_OK || fr == FR_EXIST;
}

bool fatfs_unlink(fatfs_vol_t *vol, const char *path) {
    char fpath[300];
    if (!build_path(vol, path, fpath, sizeof(fpath))) return false;
    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fatfs_rcache_invalidate_locked();
    FRESULT fr = f_unlink(fpath);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return fr == FR_OK;
}

bool fatfs_rename(fatfs_vol_t *vol, const char *oldpath, const char *newpath) {
    char fold[300];
    char fnew[300];

    if (!build_path(vol, oldpath, fold, sizeof(fold))) return false;
    if (!build_path(vol, newpath, fnew, sizeof(fnew))) return false;

    /* f_rename rewrites the directory entry; it does not touch the cluster
     * chain. That is why it is the right primitive here and why the old VFS
     * read-the-whole-file-into-the-heap-and-write-it-back was not: the copy
     * needed file_size bytes of kernel heap, reset the timestamps, and left a
     * duplicate behind if the unlink half failed. */
    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    fatfs_rcache_invalidate_locked();
    FRESULT fr = f_rename(fold, fnew);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return fr == FR_OK;
}

bool fatfs_statvfs(fatfs_vol_t *vol, u64 *bsize_out, u64 *blocks_out, u64 *bfree_out) {
    if (!vol || !vol->mounted) return false;
    char root[8];
    root[0] = (char)('0' + (vol->pdrv % 10));
    root[1] = ':';
    root[2] = '/';
    root[3] = 0;
    DWORD free_clust = 0;
    FATFS *fs_ptr = NULL;
    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    FRESULT fr = f_getfree(root, &free_clust, &fs_ptr);
    u64 bsize = 512, total = 0, bfree = 0;
    if (fr == FR_OK && fs_ptr) {
        u64 csize = (u64)fs_ptr->csize;
        if (csize == 0) csize = 1;
        bsize = csize * 512ULL;
        total = (fs_ptr->n_fatent >= 2) ? (u64)(fs_ptr->n_fatent - 2) : 0ULL;
        bfree = (u64)free_clust;
    }
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    if (fr != FR_OK || !fs_ptr) return false;
    if (bsize_out) *bsize_out = bsize;
    if (blocks_out) *blocks_out = total;
    if (bfree_out) *bfree_out = bfree;
    return true;
}

bool fatfs_utimens(fatfs_vol_t *vol, const char *path, i64 mtime_sec) {
    char fpath[300];
    if (!build_path(vol, path, fpath, sizeof(fpath))) return false;
    FILINFO fno;
    memset(&fno, 0, sizeof(fno));
    epoch_to_fat_datetime(mtime_sec, &fno.fdate, &fno.ftime);
    u64 lf = spin_lock_irqsave(&g_fatfs_lock);
    FRESULT fr = f_utime(fpath, &fno);
    spin_unlock_irqrestore(&g_fatfs_lock, lf);
    return fr == FR_OK;
}
