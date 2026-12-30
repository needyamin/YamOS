/* ============================================================================
 * YamOS — FatFs-backed FAT32/exFAT volume (replaces src/fs/fat32.c)
 *
 * The API mirrors the old fat32_* surface on purpose: the VFS keeps its shape
 * and only the names change. What is new underneath is real long-filename
 * support -- the old code forced every name through 8.3 -- plus a true
 * truncating rewrite instead of the old free-the-whole-chain-and-rewrite.
 * ============================================================================ */
#ifndef _FS_FATFS_H
#define _FS_FATFS_H

#include <nexus/types.h>
#include "ff.h"

/* ff.h defines FS_FAT12/FS_FAT16/FS_FAT32/FS_EXFAT as object-like macros, and
 * YamOS's vfs.c has an fs_type_e member also called FS_FAT32. Left alone, the
 * macro rewrites that enum constant (and breaks the enum declaration itself) in
 * any translation unit that sees both headers. FatFs only needs those names
 * inside ff.c, which never includes vfs.h, so dropping them here is safe. */
#undef FS_FAT32
#undef FS_FAT16
#undef FS_FAT12
#undef FS_EXFAT

struct block_device;

typedef struct {
    FATFS   fs;          /* FatFs volume object (one per mount) */
    int     pdrv;        /* physical drive index registered in diskio.c */
    bool    mounted;
} fatfs_vol_t;

typedef struct {
    u32  first_cluster;  /* inode for stat; a path hash, not the FAT cluster */
    u32  file_size;
    i64  mtime;          /* Unix epoch seconds decoded from FAT fdate/ftime */
    bool is_dir;
    char name[256];      /* FF_MAX_LFN is 255 */
} fatfs_fileinfo_t;

bool fatfs_mount(struct block_device *dev, u64 start_lba, fatfs_vol_t *vol);
bool fatfs_format(struct block_device *dev, u64 start_lba, u64 sector_count);
void fatfs_unmount(fatfs_vol_t *vol);

/* Returns bytes read, or -1 on error */
isize fatfs_read_file(fatfs_vol_t *vol, const char *path, void *buf, usize buf_size);
isize fatfs_read_at(fatfs_vol_t *vol, const char *path, void *buf, usize count, usize offset);
/* Returns bytes written, or -1 on error */
isize fatfs_write_file(fatfs_vol_t *vol, const char *path, const void *data, usize size);
isize fatfs_write_at(fatfs_vol_t *vol, const char *path, const void *data, usize count, usize offset);

bool fatfs_lookup(fatfs_vol_t *vol, const char *path, fatfs_fileinfo_t *info);
bool fatfs_mkdir(fatfs_vol_t *vol, const char *path);
bool fatfs_unlink(fatfs_vol_t *vol, const char *path);

/* Moves the directory entry in place (f_rename): no file data is copied, the
 * timestamps survive, and the move either fully happens or not at all. Fails
 * with false if newpath already exists, matching what the VFS used to enforce. */
bool fatfs_rename(fatfs_vol_t *vol, const char *oldpath, const char *newpath);

/* Read at most max_entries directory entries from path into out[] */
int  fatfs_readdir(fatfs_vol_t *vol, const char *path, fatfs_fileinfo_t *out, int max_entries);
/* Streaming directory entry access (0 on success, -1 on end/error;
 * when total_out != NULL and index is past end, sets *total_out to entry count) */
int  fatfs_readdir_index(fatfs_vol_t *vol, const char *path, u32 index,
                         fatfs_fileinfo_t *out, u32 *total_out);
bool fatfs_dir_has_entry(fatfs_vol_t *vol, const char *path, const char *name);
bool fatfs_statvfs(fatfs_vol_t *vol, u64 *bsize_out, u64 *blocks_out, u64 *bfree_out);
bool fatfs_utimens(fatfs_vol_t *vol, const char *path, i64 mtime_sec);

#endif /* _FS_FATFS_H */
