/* ============================================================================
 * YamKernel — ext4 + JBD2 filesystem interoperability driver (Phase 8 t3)
 * ============================================================================
 * Extent-based ext4 reader/writer: directories, regular files, fast/slow
 * symlinks, in-inode/external xattrs, POSIX mode/uid/gid, and a JBD2 journal
 * (descriptor/data/commit records with crash replay) for crash-safe writes.
 * ============================================================================ */
#ifndef YAM_FS_EXT4_H
#define YAM_FS_EXT4_H

#include <nexus/types.h>
#include "../../drivers/block/block.h"
#include "../../kernel/api/syscall.h"

typedef struct ext4_vol ext4_vol_t;

/* One-time subsystem banner (called from kernel main). */
void ext4_init(void);

/* Mount/unmount a block device range. start_lba is in 512-byte sectors. */
bool ext4_mount(block_device_t *dev, u64 start_lba, u64 sectors, bool rw,
                ext4_vol_t **out);
void ext4_unmount(ext4_vol_t *vol);
int  ext4_sync(ext4_vol_t *vol);
bool ext4_is_rw(const ext4_vol_t *vol);

/* POSIX operations relative to the volume root (paths like "/dir/file"). */
bool  ext4_stat(ext4_vol_t *vol, const char *path, yam_stat_t *out, bool follow);
int   ext4_readdir(ext4_vol_t *vol, const char *path, u32 index,
                   char *name_out, usize name_cap, usize *size_out,
                   bool *is_dir_out);
bool  ext4_create(ext4_vol_t *vol, const char *path, u32 mode, u32 uid, u32 gid);
bool  ext4_mkdir(ext4_vol_t *vol, const char *path, u32 mode, u32 uid, u32 gid);
bool  ext4_unlink(ext4_vol_t *vol, const char *path);
bool  ext4_rename(ext4_vol_t *vol, const char *oldpath, const char *newpath);
bool  ext4_symlink(ext4_vol_t *vol, const char *target, const char *linkpath,
                   u32 uid, u32 gid);
isize ext4_readlink(ext4_vol_t *vol, const char *path, char *buf, usize cap);
bool  ext4_chmod(ext4_vol_t *vol, const char *path, u32 mode);
bool  ext4_chown(ext4_vol_t *vol, const char *path, u32 uid, u32 gid);
int   ext4_utimens(ext4_vol_t *vol, const char *path, i64 atime_sec, i64 mtime_sec);
int   ext4_truncate(ext4_vol_t *vol, const char *path, u64 new_size);
isize ext4_read_at(ext4_vol_t *vol, const char *path, void *buf, usize count,
                   u64 offset);
isize ext4_write_at(ext4_vol_t *vol, const char *path, const void *buf,
                    usize count, u64 offset);
bool  ext4_link(ext4_vol_t *vol, const char *oldpath, const char *newpath);

/* Extended attributes (user.* in-inode set; in-inode + external block get). */
int   ext4_setxattr(ext4_vol_t *vol, const char *path, const char *name,
                    const void *val, usize size);
isize ext4_getxattr(ext4_vol_t *vol, const char *path, const char *name,
                    void *val, usize size);
isize ext4_listxattr(ext4_vol_t *vol, const char *path, char *list, usize size);
int   ext4_removexattr(ext4_vol_t *vol, const char *path, const char *name);

/* Control plane backing SYS_EXT4_CTL. */
int   ext4_ctl(u32 op, yam_ext4_ctl_arg_t *arg);
int   ext4_statfs(ext4_vol_t *vol, yam_ext4_ctl_arg_t *arg);
void  ext4_self_test(void);

#endif /* YAM_FS_EXT4_H */
