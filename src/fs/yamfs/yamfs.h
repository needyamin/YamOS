/* ============================================================================
 * YamFS — Crash-Safe CoW B+Tree Server Filesystem (Spid3r --profile=kernel)
 * ============================================================================ */
#ifndef YAM_FS_YAMFS_H
#define YAM_FS_YAMFS_H

#include <nexus/types.h>
#include "../../drivers/block/block.h"
#include "../../kernel/api/syscall.h"

#define YAMFS_MAGIC          0x31305F53464D4159ULL /* "YAMFS_01" */
#define YAMFS_BLOCK_SIZE     4096u
#define YAMFS_MAX_SNAPSHOTS  32
#define YAMFS_MAX_NAME       192

typedef struct PACKED {
    u64 id;
    u64 root_tree_block;
    u64 bitmap_index_block;
    u64 next_ino;
    u64 gen;
    u64 created_tick;
    u64 used_blocks;
    char name[64];
} yamfs_snap_entry_t;

typedef struct {
    u64 magic;
    u64 gen;
    u64 total_blocks;
    u64 free_blocks;
    u64 root_tree_block;
    u64 next_ino;
    u32 snap_count;
    u32 active_sb_slot;
    u64 crc_errors;
    u64 lz4_saved_bytes;
} yamfs_info_t;

typedef struct yamfs_vol yamfs_vol_t;

/* Probe a block device range for an existing YamFS superblock */
bool yamfs_probe(block_device_t *dev, u64 part_start_lba, u64 part_sectors);

/* Format a block device range with a fresh YamFS CoW filesystem */
bool yamfs_format(block_device_t *dev, u64 part_start_lba, u64 part_sectors);

/* Mount / unmount YamFS volume (picks highest valid CRC32C superblock in < 1 ms) */
bool yamfs_mount(block_device_t *dev, u64 part_start_lba, u64 part_sectors, yamfs_vol_t **out);
void yamfs_unmount(yamfs_vol_t *vol);

/* Metadata & POSIX operations (paths relative to volume root, e.g. "/home/a.txt") */
bool  yamfs_stat(yamfs_vol_t *vol, const char *path, yam_stat_t *out, bool follow_last_link);
int   yamfs_readdir(yamfs_vol_t *vol, const char *path, u32 index,
                    char *name_out, usize name_cap, usize *size_out, bool *is_dir_out);
bool  yamfs_mkdir(yamfs_vol_t *vol, const char *path, u32 mode, u32 uid, u32 gid);
bool  yamfs_create(yamfs_vol_t *vol, const char *path, u32 mode, u32 uid, u32 gid);
bool  yamfs_unlink(yamfs_vol_t *vol, const char *path);
bool  yamfs_rename(yamfs_vol_t *vol, const char *oldpath, const char *newpath);
bool  yamfs_symlink(yamfs_vol_t *vol, const char *target, const char *linkpath, u32 uid, u32 gid);
isize yamfs_readlink(yamfs_vol_t *vol, const char *path, char *buf, usize cap);
bool  yamfs_link(yamfs_vol_t *vol, const char *oldpath, const char *newpath);
bool  yamfs_chmod(yamfs_vol_t *vol, const char *path, u32 mode);
bool  yamfs_chown(yamfs_vol_t *vol, const char *path, u32 uid, u32 gid);
int   yamfs_utimens(yamfs_vol_t *vol, const char *path, i64 atime_sec, i64 mtime_sec);
int   yamfs_truncate(yamfs_vol_t *vol, const char *path, u64 new_size);

/* Extended attributes */
int   yamfs_setxattr(yamfs_vol_t *vol, const char *path, const char *name, const void *val, usize size);
isize yamfs_getxattr(yamfs_vol_t *vol, const char *path, const char *name, void *val, usize size);
isize yamfs_listxattr(yamfs_vol_t *vol, const char *path, char *list, usize size);
int   yamfs_removexattr(yamfs_vol_t *vol, const char *path, const char *name);

/* Data I/O (supports >16 TiB sparse offsets, inline LZ4 compression, O_DIRECT WAL, CRC32C) */
isize yamfs_read_at(yamfs_vol_t *vol, const char *path, void *buf, usize count, u64 offset);
isize yamfs_write_at(yamfs_vol_t *vol, const char *path, const void *buf, usize count, u64 offset, bool direct_io);
int   yamfs_sync(yamfs_vol_t *vol);

/* O(1) Subvolumes & Snapshots (<1 ms root capture, atomic CoW clone/rollback) */
int   yamfs_snapshot_create(yamfs_vol_t *vol, const char *name);
int   yamfs_snapshot_clone(yamfs_vol_t *vol, const char *src_snap, const char *dst_snap);
int   yamfs_snapshot_rollback(yamfs_vol_t *vol, const char *name);
int   yamfs_snapshot_list(yamfs_vol_t *vol, yamfs_snap_entry_t *out, int max);
int   yamfs_find_snap(yamfs_vol_t *vol, const char *name);
void  yamfs_select_subvol(yamfs_vol_t *vol, int snap_idx);

/* Telemetry & verification helpers */
void  yamfs_get_info(yamfs_vol_t *vol, yamfs_info_t *out);
int   yamfs_corrupt_extent_for_test(yamfs_vol_t *vol, const char *path, u64 offset);
int   yamfs_scrub(yamfs_vol_t *vol, u64 *checked_blocks_out, u64 *errors_out);
/* Phase 8 t2 + Phase 5: multi-device pools (mirror / RAID-Z1/Z2/Z3 / RAID-10),
 * continuous scrub with 1-2 disk bit-rot repair, hot-spare auto-rebuild,
 * per-agency quotas, online fsck, and WORM snapshot retention locks. */
#define YAMFS_POOL_SINGLE      0u
#define YAMFS_POOL_MIRROR      1u
#define YAMFS_POOL_RAIDZ       2u
#define YAMFS_POOL_RAIDZ2      3u
#define YAMFS_POOL_RAIDZ3      4u
#define YAMFS_POOL_RAID10      5u
#define YAMFS_POOL_MAX_MEMBERS 8u
#define YAMFS_MAX_QUOTAS       16u

typedef struct {
    u32  mode;
    u32  members;
    u32  online;
    u32  degraded_reads;
    u64  repairs;
    u64  errors;
    u64  scrub_runs;
    char hot_spare[32];
    char member_names[YAMFS_POOL_MAX_MEMBERS][32];
} yamfs_pool_info_t;

int   yamfs_pool_format(block_device_t **devs, u32 ndevs, u32 mode);
bool  yamfs_pool_mount(block_device_t **devs, u32 ndevs, u32 mode, yamfs_vol_t **out);
int   yamfs_pool_scrub(yamfs_vol_t *vol, u64 *checked, u64 *repaired, u64 *errors);
int   yamfs_pool_rebuild(yamfs_vol_t *vol, u32 slot, block_device_t *newdev);
int   yamfs_pool_set_spare(yamfs_vol_t *vol, block_device_t *spare);
int   yamfs_pool_corrupt_raw(yamfs_vol_t *vol, u32 slot, u64 raw_blk);
void  yamfs_pool_get_info(yamfs_vol_t *vol, yamfs_pool_info_t *out);
usize yamfs_pool_format_proc(yamfs_vol_t *vol, char *buf, usize cap);
block_device_t *yamfs_volume_device(yamfs_vol_t *vol);
int   yamfs_volume_set_member_offline(yamfs_vol_t *vol, u32 slot);

/* Phase 5: per-agency quotas, online fsck, and WORM snapshot locks */
int   yamfs_quota_set(yamfs_vol_t *vol, const char *prefix, u64 limit_bytes, u64 reserve_bytes);
int   yamfs_quota_get(yamfs_vol_t *vol, const char *prefix, u64 *limit_out, u64 *reserve_out, u64 *used_out);
int   yamfs_fsck(yamfs_vol_t *vol, u64 *nodes_out, u64 *inodes_out, u64 *errors_out);
int   yamfs_snapshot_set_worm(yamfs_vol_t *vol, const char *name, u64 days);

/* Phase 5 corpus fuzz harness: parse an untrusted 4 KiB block in memory. */
int   yamfs_fuzz_parse(const u8 *data, usize len);

/* Phase 7 t4: authenticated encrypted volumes (block-layer ChaCha20-Poly1305).
 * Keys come from the kernel keyring (access controlled, zeroized on lock). */
bool  yamfs_format_encrypted(block_device_t *dev, u64 part_start_lba, u64 part_sectors,
                             const u8 key[32]);
bool  yamfs_mount_encrypted(block_device_t *dev, u64 part_start_lba, u64 part_sectors,
                            const u8 key[32], yamfs_vol_t **out);
int   yamfs_volume_unlock_passphrase(block_device_t *dev, const char *volume,
                                     const char *passphrase, u32 uid);
int   yamfs_volume_unlock_keyring(block_device_t *dev, const char *volume, u32 uid);
int   yamfs_volume_unlock_tpm_pcr(block_device_t *dev, const char *volume,
                                  const u8 sealed_blob[64], u32 uid);
int   yamfs_volume_lock(block_device_t *dev, const char *volume);
bool  yamfs_volume_is_encrypted(const yamfs_vol_t *vol);
void  yamfs_volume_bind_keyring(yamfs_vol_t *vol, const char *volume);
void  yamfs_crypto_self_test(void);

#endif /* YAM_FS_YAMFS_H */
