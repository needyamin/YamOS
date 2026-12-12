/* ============================================================================
 * YamKernel — Virtual File System (VFS)
 * Defines the skeleton interfaces for FAT32, ext4, NTFS.
 * ============================================================================ */
#ifndef _FS_VFS_H
#define _FS_VFS_H

#include <nexus/types.h>
#include "kernel/api/syscall.h"

/* POSIX Standard VFS Types */
struct file;
struct inode;
struct dentry;
struct task;

typedef struct file_operations {
    isize (*read)(struct file *file, void *buf, usize count);
    isize (*write)(struct file *file, const void *buf, usize count);
    int   (*mmap)(struct file *file, u64 *phys_addr, usize size, usize offset);
    int   (*poll)(struct file *file);
    int   (*close)(struct file *file);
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
    u32               ref_count;
    int               mount_idx;   /* which VFS mount this file belongs to */
    char              path[256];    /* full absolute path */
    void              *private_data; /* pipe/socket specific data */
} file_t;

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

void vfs_init(void);

void vfs_mount(const char *device, const char *mount_point, const char *fs_type);
void vfs_unmount(const char *mount_point);

/* File Descriptor APIs */
int fd_alloc(file_t *file);
file_t *fd_get(int fd);
void fd_free(int fd);
int fd_get_flags(int fd);
int fd_set_flags(int fd, u32 flags);
void vfs_task_retain_fds(struct task *t);
void vfs_task_close_fds(struct task *t);
void vfs_task_close_cloexec_fds(struct task *t);

int    sys_open(const char *pathname, u32 flags);
int    sys_close(int fd);
int    sys_dup(int fd);
int    sys_dup2(int oldfd, int newfd);
int    sys_mkdir(const char *pathname, u32 mode);
int    sys_unlink(const char *pathname);
int    sys_rename(const char *oldpath, const char *newpath);
int    sys_readdir(const char *pathname, u32 index, vfs_dirent_t *out);
int    sys_stat(const char *pathname, yam_stat_t *out);
int    sys_fstat(int fd, yam_stat_t *out);
int    sys_ftruncate(int fd, isize length);
int    sys_chdir(const char *pathname);
isize  sys_getcwd(char *buf, usize size);
isize  sys_read(int fd, void *buf, usize count);
isize  sys_write(int fd, const void *buf, usize count);
isize  sys_lseek(int fd, isize offset, int whence);

/* fb console output for stdout/stderr */
void fb_puts_user(const char *s, usize len);

/* Filesystem skeletons */
void fat32_init(void);
void ext4_init(void);
void ntfs_init(void);

#endif
