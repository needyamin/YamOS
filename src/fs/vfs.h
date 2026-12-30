/* ============================================================================
 * YamKernel — Virtual File System (VFS)
 * Defines the skeleton interfaces for FAT32, ext4, NTFS.
 * ============================================================================ */
#ifndef _FS_VFS_H
#define _FS_VFS_H

#include <nexus/types.h>
#include "kernel/api/syscall.h"
#include "../lib/spinlock.h"

/* POSIX Standard VFS Types */
struct file;
struct inode;
struct dentry;
struct task;
struct address_space;

#define FD_CHUNK_SHIFT   8
#define FD_CHUNK_SIZE    (1u << FD_CHUNK_SHIFT)   /* 256 FDs per chunk */
#define FD_MAX_CHUNKS    4096u                     /* 4096 * 256 = 1,048,576 FDs */
#define FD_MAX_LIMIT     (FD_MAX_CHUNKS * FD_CHUNK_SIZE)
#define FD_DEFAULT_LIMIT 65536u

typedef struct file_operations {
    isize (*read)(struct file *file, void *buf, usize count);
    isize (*write)(struct file *file, const void *buf, usize count);
    int   (*mmap)(struct file *file, u64 *phys_addr, usize size, usize offset);
    int   (*poll)(struct file *file);
    int   (*close)(struct file *file);
    /* Filesystem-level sync / close hooks optional; fops->close runs on last ref */
} file_operations_t;

typedef struct inode {
    u32               ino;
    u32               mode;
    u32               uid;
    u32               gid;
    usize             size;
    file_operations_t *fops;
    void              *private_data; /* fs-specific data */
} inode_t;

typedef struct dentry {
    char            name[256];
    inode_t         *inode;
    struct dentry   *parent;
    struct dentry   *next_child;
    struct dentry   *first_child;
} dentry_t;

typedef struct file {
    dentry_t          *dentry;
    file_operations_t *fops;
    usize             offset;       /* current seek position */
    usize             pos;          /* alias kept for compatibility */
    u32               flags;        /* O_RDONLY, O_WRONLY, O_NONBLOCK */
    volatile u32      ref_count;
    int               mount_idx;   /* which VFS mount this file belongs to */
    char              path[256];    /* full absolute path */
    void              *private_data; /* pipe/socket specific data */
    u16               fd_cap_slot;   /* YamGraph cap slot governing this FD (P8-2) */
    u32               fd_cap_perms;  /* Cached required perms at open() time */
    u64               fd_cap_epoch;  /* Global cap_epoch when FD perms were validated */
} file_t;

typedef struct fd_chunk {
    file_t *files[FD_CHUNK_SIZE];
    u8      flags[FD_CHUNK_SIZE];
    u64     used_bitmap[FD_CHUNK_SIZE / 64u];
    u16     used_count;
} fd_chunk_t;

typedef struct files_struct {
    volatile i32 refcount;
    spinlock_t   lock;
    u32          rlimit_nofile;
    u32          rlimit_nofile_max;
    u32          cap_chunks;
    u32          next_free_hint;
    fd_chunk_t **chunks;
} files_struct_t;

typedef struct {
    char name[192];
    usize size;
    bool is_dir;
} vfs_dirent_t;

/* Read-only view of one mount, for `mounts`. */
typedef struct {
    char mount_point[128];
    char root_dir[64];      /* subtree alias inside the volume, "" if none */
    char fs_type[16];       /* "fat32" / "ramfs" / "initrd" / "devfs" / ... */
    char device[32];        /* "vd0" / "ram" / "-" */
    bool block_backed;      /* backed by a real block device (survives reboot) */
} vfs_mount_info_t;

/* Fills out[0..count) with the active mounts. Returns the mount count. */
int vfs_mount_list(vfs_mount_info_t *out, int max);
int vfs_mount_list_unlocked(vfs_mount_info_t *out, int max);

void vfs_init(void);

void vfs_mount(const char *device, const char *mount_point, const char *fs_type);
void vfs_unmount(const char *mount_point);

/* Phase 8 t3: mount a pre-opened ext4 volume at mount_point. */
struct block_device;
bool vfs_mount_ext4_block(struct block_device *dev, u64 start_lba, u64 sectors,
                          const char *mount_point, void *vol);

/* File Descriptor & files_struct APIs */
file_t         *vfs_file_alloc(void);
void            vfs_file_retain(file_t *file);
void            vfs_file_release(file_t *file);
files_struct_t *files_create(void);
files_struct_t *files_get(files_struct_t *fs);
bool            files_put(files_struct_t *fs);
files_struct_t *files_clone(files_struct_t *src);
int             files_get_rlimit(struct task *t, u64 *cur, u64 *max);
int             files_set_rlimit(struct task *t, u64 cur, u64 max);

int fd_alloc(file_t *file);
file_t *fd_get(int fd);
file_t *fd_get_ref(int fd);
file_t *vfs_file_get_for_mmap(int fd, struct address_space **as_out);
/* Phase 4: returns true when fd is /dev/fb0 backed by a live GOP framebuffer. */
bool vfs_fb_mmap_info(int fd, u64 *phys_out, usize *size_out);
void fd_free(int fd);
int fd_get_flags(int fd);
int fd_set_flags(int fd, u32 flags);
void vfs_task_retain_fds(struct task *t);
bool vfs_task_close_fds(struct task *t);
void vfs_task_close_cloexec_fds(struct task *t);

/* Kernel object lifetime counters (Phase 3 t4 leak assertions) */
void vfs_get_object_stats(u64 *file_allocs, u64 *file_frees,
                          u64 *files_allocs, u64 *files_frees);

int    vfs_canonicalize_path_public(const char *pathname, bool follow_last,
                                   char *out, usize out_cap);
int    sys_open(const char *pathname, u32 flags);
int    sys_close(int fd);
int    sys_dup(int fd);
int    sys_dup2(int oldfd, int newfd);
int    sys_mkdir(const char *pathname, u32 mode);
int    sys_unlink(const char *pathname);
int    sys_rename(const char *oldpath, const char *newpath);
int    sys_readdir(const char *pathname, u32 index, vfs_dirent_t *out);
int    sys_stat(const char *pathname, yam_stat_t *out);
int    sys_lstat(const char *pathname, yam_stat_t *out);
int    sys_fstat(int fd, yam_stat_t *out);
int    sys_ftruncate(int fd, isize length);
int    sys_symlink(const char *target, const char *linkpath);
isize  sys_readlink(const char *pathname, char *buf, usize bufsiz);
int    sys_link(const char *oldpath, const char *newpath);
int    sys_chmod(const char *pathname, u32 mode);
int    sys_chown(const char *pathname, u32 uid, u32 gid);
int    sys_exec_check(const char *pathname);
int    sys_fsync(int fd);
int    sys_fdatasync(int fd);
/* Phase 4 t4: sync all active mounts (YamFS transactions + block-backed FAT32). */
int    vfs_sync_all(void);
int    sys_flock(int fd, int operation);
int    vfs_fcntl_flock(int fd, int cmd, yam_flock_t *fl);
int    sys_setxattr(const char *pathname, const char *name, const void *val, usize size, int flags);
isize  sys_getxattr(const char *pathname, const char *name, void *val, usize size);
isize  sys_listxattr(const char *pathname, char *list, usize size);
int    sys_removexattr(const char *pathname, const char *name);
int    sys_statvfs(const char *pathname, yam_statvfs_t *out);
int    sys_utimensat(int dirfd, const char *pathname, const yam_timespec_t times[2], int flags);
int    sys_mkfifo(const char *pathname, u32 mode);
i64    sys_yamfs_ctl(u32 op, yamfs_ctl_arg_t *arg, void *extra, usize extra_len);
/* Phase 10 t1: installer partition format/mount helpers */
i64    vfs_installer_mkfs(const char *devname, u64 start_lba, u64 sectors,
                          const char *mp, bool fat32, bool encrypt,
                          const char *passphrase);
i64    vfs_installer_unmount(const char *mp);
isize  vfs_installer_read_secret(const char *path, void *buf, usize cap);
int    sys_chdir(const char *pathname);
isize  sys_getcwd(char *buf, usize size);
isize  sys_read(int fd, void *buf, usize count);
isize  sys_write(int fd, const void *buf, usize count);
isize  sys_pread64(int fd, void *buf, usize count, u64 offset);
isize  sys_pwrite64(int fd, const void *buf, usize count, u64 offset);
isize  sys_lseek(int fd, isize offset, int whence);

/* fb console output for stdout/stderr */
void fb_puts_user(const char *s, usize len);

/* Filesystem skeletons */
void ext4_init(void);
void ntfs_init(void);

#endif
