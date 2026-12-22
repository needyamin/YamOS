/* ============================================================================
 * YamKernel — Virtual File System (VFS) — Full Implementation
 * Real mount table, path resolution, file descriptor routing.
 * ============================================================================ */
#include "vfs.h"
#include "initrd.h"
#include "fatfs.h"
#include "bcache.h"
#include "yamfs/yamfs.h"
#include "../drivers/block/block.h"
#include "../drivers/block/gpt.h"
#include "../drivers/serial/serial.h"
#include "../cpu/msr.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../mem/slab.h"
#include "../mem/reclaim.h"
#include "../mem/vmm.h"
#include "../sched/sched.h"
#include "../nexus/graph.h"

/* ---- Mount Table ---- */
#define VFS_MAX_MOUNTS 24

typedef enum { FS_NONE=0, FS_INITRD, FS_FAT32, FS_DEVFS, FS_PROCFS, FS_RAMFS, FS_YAMFS } fs_type_e;

#define VFS_BLOCK_FAT32_MAX_BYTES (64 * 1024 * 1024)
#define VFS_O_CREAT   0x0040
#define VFS_O_EXCL    0x0080
#define VFS_O_TRUNC   0x0200
#define VFS_O_APPEND  0x0400
#define VFS_O_DIRECT  YAM_O_DIRECT

#define RAMFS_MAX_FILES 128
#define RAMFS_MAX_DATA  (32 * 1024 * 1024)

typedef struct {
    char name[192];
    u8  *data;
    usize size;
    usize cap;
    u32  mode;
    u32  uid;
    u32  gid;
    bool is_dir;
    bool used;
} ramfs_node_t;

typedef struct {
    ramfs_node_t nodes[RAMFS_MAX_FILES];
    usize bytes_used;
} ramfs_t;

typedef struct {
    char        mount_point[128];
    /* Subtree alias: when set, this mount is backed by <volume>/<root_dir>
     * instead of the volume root. Lets /home, /var, /usr/local and /etc/yamos
     * share one persistent FAT32 volume without sharing one directory. */
    char        root_dir[64];
    fs_type_e   type;
    void       *priv;    /* fs-specific data (fatfs_vol_t*, etc.) */
    block_device_t *block_dev;
    u8         *block_image;
    u64         block_start_lba;
    u64         block_sector_count;
    int         snap_idx; /* -1 = main YamFS root, >= 0 = CoW snapshot subvol */
    bool        block_backed;
    bool        active;
} vfs_mount_t;

static vfs_mount_t g_mounts[VFS_MAX_MOUNTS];
static int g_mount_count = 0;
static ramfs_t g_ramfs_tmp;
static ramfs_t g_ramfs_var;
static ramfs_t g_ramfs_usr_local;
static ramfs_t g_ramfs_opt;
static ramfs_t g_ramfs_home;
static ramfs_t g_ramfs_mnt;
static vfs_mount_t *g_primary_block_fat32_mount;
static vfs_mount_t *g_primary_yamfs_mount;
static bool g_has_esp_mount = false;
static spinlock_t g_vfs_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VFS, "vfs");

static inline void vfs_yamfs_select(const vfs_mount_t *m) {
    if (m && m->type == FS_YAMFS && m->priv) {
        yamfs_select_subvol((yamfs_vol_t *)m->priv, m->snap_idx);
    }
}

/* ---- Read-only mount table view (backs the `mounts` command) ---- */

static const char *vfs_type_name(fs_type_e t) {
    switch (t) {
        case FS_FAT32:  return "fat32";
        case FS_INITRD: return "initrd";
        case FS_DEVFS:  return "devfs";
        case FS_PROCFS: return "procfs";
        case FS_RAMFS:  return "ramfs";
        case FS_YAMFS:  return "yamfs";
        default:        return "none";
    }
}

static void vfs_copy_str(char *dst, usize cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) src = "";
    usize i = 0;
    for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}

int vfs_mount_list_unlocked(vfs_mount_info_t *out, int max) {
    if (!out || max <= 0) return 0;
    int n = 0;
    for (int i = 0; i < VFS_MAX_MOUNTS && n < max; i++) {
        if (!g_mounts[i].active) continue;
        memset(&out[n], 0, sizeof(out[n]));
        vfs_copy_str(out[n].mount_point, sizeof(out[n].mount_point),
                     g_mounts[i].mount_point);
        vfs_copy_str(out[n].root_dir, sizeof(out[n].root_dir),
                     g_mounts[i].root_dir);
        vfs_copy_str(out[n].fs_type, sizeof(out[n].fs_type),
                     vfs_type_name(g_mounts[i].type));
        vfs_copy_str(out[n].device, sizeof(out[n].device),
                     g_mounts[i].block_backed
                         ? (g_mounts[i].block_dev ? g_mounts[i].block_dev->name : "blk")
                         : "ram");
        out[n].block_backed = g_mounts[i].block_backed;
        n++;
    }
    return n;
}

int vfs_mount_list(vfs_mount_info_t *out, int max) {
    if (!out || max <= 0) return 0;
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    int n = vfs_mount_list_unlocked(out, max);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return n;
}

typedef struct PACKED {
    u8 status;
    u8 chs_first[3];
    u8 type;
    u8 chs_last[3];
    u32 lba_first;
    u32 sector_count;
} mbr_partition_t;

typedef struct PACKED {
    u8 bootstrap[446];
    mbr_partition_t part[4];
    u16 signature;
} mbr_t;

typedef struct PACKED {
    u8 signature[8];
    u32 revision;
    u32 header_size;
    u32 header_crc32;
    u32 reserved;
    u64 current_lba;
    u64 backup_lba;
    u64 first_usable_lba;
    u64 last_usable_lba;
    u8 disk_guid[16];
    u64 part_entry_lba;
    u32 part_entry_count;
    u32 part_entry_size;
    u32 part_array_crc32;
} gpt_header_t;

typedef struct PACKED {
    u8 type_guid[16];
    u8 unique_guid[16];
    u64 first_lba;
    u64 last_lba;
    u64 attrs;
    u16 name[36];
} gpt_entry_t;

static bool is_abs_path(const char *path) {
    return path && path[0] == '/';
}

static void path_normalize(const char *input, char *out, usize cap) {
    char temp[256];
    const char *parts[32];
    u32 count = 0;
    if (!out || cap == 0) return;
    out[0] = 0;
    if (!input || !*input) {
        strncpy(out, "/", cap - 1);
        out[cap - 1] = 0;
        return;
    }

    strncpy(temp, input, sizeof(temp) - 1);
    temp[sizeof(temp) - 1] = 0;
    char *p = temp;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char *start = p;
        while (*p && *p != '/') p++;
        if (*p) *p++ = 0;
        if (strcmp(start, ".") == 0) continue;
        if (strcmp(start, "..") == 0) {
            if (count > 0) count--;
            continue;
        }
        if (count < sizeof(parts) / sizeof(parts[0])) parts[count++] = start;
    }

    usize n = 0;
    out[n++] = '/';
    out[n] = 0;
    for (u32 i = 0; i < count && n + 1 < cap; i++) {
        if (i > 0 && n + 1 < cap) out[n++] = '/';
        const char *s = parts[i];
        while (*s && n + 1 < cap) out[n++] = *s++;
        out[n] = 0;
    }
}

static void vfs_normalize_path(const char *path, char *norm, usize cap) {
    char joined[256];
    task_t *t = sched_current();
    if (!path || !*path) {
        path_normalize(t && t->cwd[0] ? t->cwd : "/", norm, cap);
        return;
    }
    if (is_abs_path(path)) {
        path_normalize(path, norm, cap);
        return;
    }
    const char *cwd = (t && t->cwd[0]) ? t->cwd : "/";
    if (strcmp(cwd, "/") == 0) ksnprintf(joined, sizeof(joined), "/%s", path);
    else ksnprintf(joined, sizeof(joined), "%s/%s", cwd, path);
    path_normalize(joined, norm, cap);
}

static void vfs_resolve_path(const char *path, char *out, usize cap) {
    char norm[256];
    task_t *t = sched_current();
    vfs_normalize_path(path, norm, sizeof(norm));
    if (t && t->root_dir[0] && strcmp(t->root_dir, "/") != 0) {
        if (strcmp(norm, "/dev/urandom") == 0 ||
            strcmp(norm, "/dev/null") == 0 ||
            strcmp(norm, "/dev/zero") == 0) {
            ksnprintf(out, cap, "%s", norm);
            return;
        }
        if (strcmp(norm, "/") == 0) ksnprintf(out, cap, "%s", t->root_dir);
        else ksnprintf(out, cap, "%s%s", t->root_dir, norm);
        return;
    }
    ksnprintf(out, cap, "%s", norm);
}

/* ---- Forward declarations for devfs/procfs ---- */
extern isize devfs_read(const char *path, void *buf, usize count, usize offset);
extern isize devfs_write(const char *path, const void *buf, usize count);
extern bool  devfs_exists(const char *path);
extern isize procfs_read(const char *path, void *buf, usize count);
extern isize procfs_read_at(const char *path, void *buf, usize count, usize offset);

/* ---- Mount point resolution ---- */

static void path_parent(const char *path, char *parent, usize parent_cap,
                        char *base, usize base_cap);
static int block_rw_all(block_device_t *dev, bool write, u64 lba, u32 sectors, void *buf);
static bool vfs_mount_fat32_block(block_device_t *dev, u64 start_lba,
                                  u64 sector_count, const char *mount_point);
static void vfs_promote_home_to_block(vfs_mount_t *source);
static void vfs_promote_var_to_block(vfs_mount_t *source);
static void vfs_promote_usr_local_to_block(vfs_mount_t *source);
static void vfs_promote_etc_yamos_to_block(vfs_mount_t *source);

/* Find the best-matching mount for a given path.
 * Returns the mount index and sets *rel_path to the path relative to the mount.
 *
 * A mount may be a subtree alias (root_dir != ""), i.e. backed by a directory
 * inside the volume rather than by the volume root. In that case the returned
 * relative path is prefixed with root_dir — /home/alice on a volume whose
 * /home lives at <vol>/home becomes "/home/alice", not "/alice". The joined
 * path is written into rel_buf, which must outlive the call. */
static int vfs_find_mount(const char *path, const char **rel_path,
                          char *rel_buf, usize rel_cap) {
    int best = -1;
    usize best_len = 0;
    for (int i = 0; i < g_mount_count; i++) {
        if (!g_mounts[i].active) continue;
        usize mplen = strlen(g_mounts[i].mount_point);
        if (strncmp(path, g_mounts[i].mount_point, mplen) == 0 &&
            (mplen == 1 || path[mplen] == '\0' || path[mplen] == '/')) {
            if (mplen > best_len) {
                best_len = mplen;
                best = i;
            }
        }
    }
    if (best < 0) return -1;
    if (!rel_path) return best;

    const char *p = path + best_len;
    const char *raw;
    if (best_len == 1) raw = (*p == '\0') ? "/" : path;
    else               raw = (*p == '\0') ? "/" : p;
    if (!raw || raw[0] == '\0') raw = "/";

    const char *root = g_mounts[best].root_dir;
    if (!root[0] || strcmp(root, "/") == 0) {
        *rel_path = raw;
        return best;
    }

    usize rl = strlen(root);
    while (rl > 1 && root[rl - 1] == '/') rl--;
    usize n = 0;
    for (usize i = 0; i < rl && n + 1 < rel_cap; i++) rel_buf[n++] = root[i];
    if (strcmp(raw, "/") != 0) {
        for (usize i = 0; raw[i] && n + 1 < rel_cap; i++) rel_buf[n++] = raw[i];
    }
    rel_buf[n] = '\0';
    *rel_path = rel_buf;
    return best;
}

static bool vfs_ascii_ieq(const char *a, const char *b) {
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

static bool mount_child_at(const char *parent, u32 index, vfs_dirent_t *out) {
    if (!parent || !out) return false;
    u32 seen = 0;

    for (int i = 0; i < g_mount_count; i++) {
        vfs_mount_t *m = &g_mounts[i];
        if (!m->active || strcmp(m->mount_point, "/") == 0) continue;

        char mount_parent[128];
        char mount_name[128];
        path_parent(m->mount_point, mount_parent, sizeof(mount_parent),
                    mount_name, sizeof(mount_name));
        if (strcmp(mount_parent, parent) != 0 || !mount_name[0]) continue;

        bool dup = false;
        for (int j = 0; j < i; j++) {
            if (!g_mounts[j].active || strcmp(g_mounts[j].mount_point, "/") == 0) continue;
            if (strcmp(g_mounts[j].mount_point, m->mount_point) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) continue;

        if (seen == index) {
            memset(out, 0, sizeof(*out));
            strncpy(out->name, mount_name, sizeof(out->name) - 1);
            out->is_dir = true;
            return true;
        }
        seen++;
    }
    return false;
}

static bool mount_has_child(const char *parent) {
    vfs_dirent_t scratch;
    return mount_child_at(parent, 0, &scratch);
}

static bool vfs_is_child_mount(const char *parent_abs, const char *child_name,
                               bool case_insensitive) {
    if (!parent_abs || !child_name || !child_name[0]) return false;
    char full[256];
    if (strcmp(parent_abs, "/") == 0) ksnprintf(full, sizeof(full), "/%s", child_name);
    else                              ksnprintf(full, sizeof(full), "%s/%s", parent_abs, child_name);

    for (int i = 0; i < g_mount_count; i++) {
        if (!g_mounts[i].active) continue;
        if (case_insensitive ? vfs_ascii_ieq(g_mounts[i].mount_point, full)
                             : (strcmp(g_mounts[i].mount_point, full) == 0)) {
            return true;
        }
    }
    return false;
}

static bool mbr_type_is_fat32(u8 type) {
    return type == 0x0B || type == 0x0C || type == 0x1B || type == 0x1C;
}

static int block_rw_all(block_device_t *dev, bool write, u64 lba, u32 sectors, void *buf) {
    if (!dev || !buf) return -1;
    u32 max_chunk = 128;
    u8 *p = (u8 *)buf;
    while (sectors > 0) {
        u32 chunk = sectors > max_chunk ? max_chunk : sectors;
        int rc = write ? (dev->write ? dev->write(dev, lba, chunk, p) : -1)
                       : dev->read(dev, lba, chunk, p);
        if (rc < 0) return -1;
        lba += chunk;
        sectors -= chunk;
        p += (usize)chunk * dev->sector_size;
    }
    return 0;
}

static int vfs_flush_block_mount(vfs_mount_t *m) {
    if (!m || !m->block_backed || !m->block_dev) return 0;
    bcache_flush(m->block_dev);
    return 0;
}

static bool vfs_mount_fat32_block(block_device_t *dev, u64 start_lba,
                                  u64 sector_count, const char *mount_point) {
    if (!dev || !mount_point || g_mount_count >= VFS_MAX_MOUNTS) return false;
    if (dev->sector_size == 0 || sector_count == 0) return false;

    fatfs_vol_t *vol = (fatfs_vol_t *)kmalloc(sizeof(fatfs_vol_t));
    if (!vol) return false;

    memset(vol, 0, sizeof(*vol));
    if (!fatfs_mount(dev, start_lba, vol)) {
        kfree(vol);
        return false;
    }

    vfs_mount_t *m = &g_mounts[g_mount_count++];
    memset(m, 0, sizeof(*m));
    strncpy(m->mount_point, mount_point, sizeof(m->mount_point) - 1);
    m->type = FS_FAT32;
    m->priv = vol;
    m->block_dev = dev;
    m->block_image = NULL;
    m->block_start_lba = start_lba;
    m->block_sector_count = sector_count;
    m->block_backed = true;
    m->active = true;
    if (!g_primary_block_fat32_mount) g_primary_block_fat32_mount = m;

    kprintf("[VFS] Mounted block FAT32 %s lba=%lu sectors=%lu at '%s'\n",
            dev->name, start_lba, sector_count, mount_point);
    return true;
}

static bool fatfs_ensure_dir(fatfs_vol_t *vol, const char *path) {
    fatfs_fileinfo_t info;
    if (!vol || !path) return false;
    if (fatfs_lookup(vol, path, &info)) return info.is_dir;
    return fatfs_mkdir(vol, path);
}

static bool fatfs_ensure_dir_path(fatfs_vol_t *vol, const char *path) {
    if (!vol || !path || path[0] != '/') return false;
    if (strcmp(path, "/") == 0) return true;

    char cur[256];
    usize n = 0;
    cur[n++] = '/';
    cur[n] = 0;
    const char *p = path + 1;
    bool ok = true;
    while (*p && n + 1 < sizeof(cur)) {
        while (*p == '/') p++;
        while (*p && *p != '/' && n + 1 < sizeof(cur)) {
            cur[n++] = *p++;
            cur[n] = 0;
        }
        if (strlen(cur) > 1 && !fatfs_ensure_dir(vol, cur)) ok = false;
        if (*p == '/' && n + 1 < sizeof(cur)) {
            cur[n++] = '/';
            cur[n] = 0;
        }
    }
    return ok;
}

static vfs_mount_t *vfs_replace_mount_with_block_alias(const char *mount_point,
                                                       vfs_mount_t *source,
                                                       const char *root_dir) {
    if (!mount_point || !source || source->type != FS_FAT32 || !source->priv) return NULL;
    vfs_mount_t *alias = NULL;
    for (int i = 0; i < g_mount_count; i++) {
        if (g_mounts[i].active && strcmp(g_mounts[i].mount_point, mount_point) == 0) {
            alias = &g_mounts[i];
            break;
        }
    }
    if (!alias) {
        if (g_mount_count >= VFS_MAX_MOUNTS) return NULL;
        alias = &g_mounts[g_mount_count++];
    }

    memset(alias, 0, sizeof(*alias));
    strncpy(alias->mount_point, mount_point, sizeof(alias->mount_point) - 1);
    if (root_dir) strncpy(alias->root_dir, root_dir, sizeof(alias->root_dir) - 1);
    alias->type = FS_FAT32;
    alias->priv = source->priv;
    alias->block_dev = source->block_dev;
    alias->block_image = source->block_image;
    alias->block_start_lba = source->block_start_lba;
    alias->block_sector_count = source->block_sector_count;
    alias->block_backed = source->block_backed;
    alias->active = true;
    return alias;
}

static void vfs_promote_home_to_block(vfs_mount_t *source) {
    if (!source || source->type != FS_FAT32 || !source->priv) return;

    fatfs_vol_t *vol = (fatfs_vol_t *)source->priv;
    bool changed = false;
    changed |= fatfs_ensure_dir_path(vol, "/home/root");
    changed |= fatfs_ensure_dir_path(vol, "/home/guest");
    changed |= fatfs_ensure_dir_path(vol, "/home/yamuser");
    if (changed && source->block_backed) (void)vfs_flush_block_mount(source);

    if (!vfs_replace_mount_with_block_alias("/home", source, "/home")) return;

    kprintf("[VFS] Promoted /home to persistent FAT32 volume %s (subdir /home)\n",
            source->block_dev ? source->block_dev->name : "(unknown)");
}

static void vfs_promote_var_to_block(vfs_mount_t *source) {
    if (!source || source->type != FS_FAT32 || !source->priv) return;

    fatfs_vol_t *vol = (fatfs_vol_t *)source->priv;
    bool changed = false;
    changed |= fatfs_ensure_dir_path(vol, "/var/cache/yamos/downloads");
    changed |= fatfs_ensure_dir_path(vol, "/var/cache/yamos/ypkg");
    changed |= fatfs_ensure_dir_path(vol, "/var/lib/yamos/packages");
    changed |= fatfs_ensure_dir_path(vol, "/var/log");
    if (changed && source->block_backed) (void)vfs_flush_block_mount(source);

    if (!vfs_replace_mount_with_block_alias("/var", source, "/var")) return;

    kprintf("[VFS] Promoted /var to persistent FAT32 volume %s (subdir /var)\n",
            source->block_dev ? source->block_dev->name : "(unknown)");
}

static void vfs_promote_usr_local_to_block(vfs_mount_t *source) {
    if (!source || source->type != FS_FAT32 || !source->priv) return;

    fatfs_vol_t *vol = (fatfs_vol_t *)source->priv;
    bool changed = false;
    changed |= fatfs_ensure_dir_path(vol, "/usr/local/bin");
    changed |= fatfs_ensure_dir_path(vol, "/usr/local/lib");
    changed |= fatfs_ensure_dir_path(vol, "/usr/local/share");
    if (changed && source->block_backed) (void)vfs_flush_block_mount(source);

    if (!vfs_replace_mount_with_block_alias("/usr/local", source, "/usr/local")) return;

    kprintf("[VFS] Promoted /usr/local to persistent FAT32 volume %s (subdir /usr/local)\n",
            source->block_dev ? source->block_dev->name : "(unknown)");
}

/* /etc/yamos holds hostname, passwd and services.conf. It is backed by the
 * FAT32 volume's own /etc/yamos so the config survives reboot, while the
 * initrd's /etc (motd, fstab, the read-only sample passwd) stays visible
 * underneath. */
static void vfs_promote_etc_yamos_to_block(vfs_mount_t *source) {
    if (!source || source->type != FS_FAT32 || !source->priv) return;

    fatfs_vol_t *vol = (fatfs_vol_t *)source->priv;
    bool changed = false;
    changed |= fatfs_ensure_dir_path(vol, "/etc/yamos");
    if (changed && source->block_backed) (void)vfs_flush_block_mount(source);

    if (!vfs_replace_mount_with_block_alias("/etc/yamos", source, "/etc/yamos")) return;
    kprintf("[VFS] Promoted /etc/yamos to persistent FAT32 volume %s (subdir /etc/yamos)\n",
            source->block_dev ? source->block_dev->name : "(unknown)");
}

static void vfs_promote_usr_tree_to_block(vfs_mount_t *source) {
    if (!source || source->type != FS_FAT32 || !source->priv) return;
    fatfs_vol_t *vol = (fatfs_vol_t *)source->priv;
    fatfs_fileinfo_t fi;
    if (!fatfs_lookup(vol, "/usr/bin", &fi) || !fi.is_dir) return;

    if (vfs_replace_mount_with_block_alias("/usr/bin", source, "/usr/bin")) {
        kprintf("[VFS] Promoted /usr/bin to FAT32 volume %s (subdir /usr/bin)\n",
                source->block_dev ? source->block_dev->name : "(unknown)");
    }
    if (fatfs_lookup(vol, "/usr/lib", &fi) && fi.is_dir &&
        vfs_replace_mount_with_block_alias("/usr/lib", source, "/usr/lib")) {
        kprintf("[VFS] Promoted /usr/lib to FAT32 volume %s (subdir /usr/lib)\n",
                source->block_dev ? source->block_dev->name : "(unknown)");
    }
    if (fatfs_lookup(vol, "/usr/share", &fi) && fi.is_dir &&
        vfs_replace_mount_with_block_alias("/usr/share", source, "/usr/share")) {
        kprintf("[VFS] Promoted /usr/share to FAT32 volume %s (subdir /usr/share)\n",
                source->block_dev ? source->block_dev->name : "(unknown)");
    }
}

static bool vfs_mount_yamfs_block(block_device_t *dev, u64 start_lba,
                                  u64 sector_count, const char *mount_point,
                                  int snap_idx, yamfs_vol_t *existing_vol) {
    if (!dev || !mount_point || g_mount_count >= VFS_MAX_MOUNTS) return false;
    yamfs_vol_t *vol = existing_vol;
    if (!vol) {
        if (!yamfs_mount(dev, start_lba, sector_count, &vol) || !vol) return false;
    }
    vfs_mount_t *m = &g_mounts[g_mount_count++];
    memset(m, 0, sizeof(*m));
    strncpy(m->mount_point, mount_point, sizeof(m->mount_point) - 1);
    m->type               = FS_YAMFS;
    m->priv               = vol;
    m->block_dev          = dev;
    m->block_start_lba    = start_lba;
    m->block_sector_count = sector_count;
    m->snap_idx           = snap_idx;
    m->block_backed       = true;
    m->active             = true;
    if (!g_primary_yamfs_mount && snap_idx < 0) g_primary_yamfs_mount = m;
    kprintf("[VFS] Mounted block YamFS %s lba=%lu sectors=%lu snap=%d at '%s'\n",
            dev->name, start_lba, sector_count, snap_idx, mount_point);
    return true;
}

static bool yamfs_ensure_dir_path(yamfs_vol_t *vol, const char *path) {
    if (!vol || !path || path[0] != '/') return false;
    if (strcmp(path, "/") == 0) return true;
    char cur[256];
    usize n = 0;
    cur[n++] = '/';
    cur[n] = 0;
    const char *p = path + 1;
    while (*p && n + 1 < sizeof(cur)) {
        while (*p == '/') p++;
        while (*p && *p != '/' && n + 1 < sizeof(cur)) {
            cur[n++] = *p++;
            cur[n] = 0;
        }
        yam_stat_t st;
        if (!yamfs_stat(vol, cur, &st, true)) {
            (void)yamfs_mkdir(vol, cur, 0755, 0, 0);
        }
        if (*p == '/' && n + 1 < sizeof(cur)) {
            cur[n++] = '/';
            cur[n] = 0;
        }
    }
    return true;
}

static vfs_mount_t *vfs_replace_mount_with_yamfs_alias(const char *mount_point,
                                                       vfs_mount_t *source,
                                                       const char *root_dir) {
    if (!mount_point || !source || source->type != FS_YAMFS || !source->priv) return NULL;
    vfs_mount_t *alias = NULL;
    for (int i = 0; i < g_mount_count; i++) {
        if (g_mounts[i].active && strcmp(g_mounts[i].mount_point, mount_point) == 0) {
            alias = &g_mounts[i];
            break;
        }
    }
    if (!alias) {
        if (g_mount_count >= VFS_MAX_MOUNTS) return NULL;
        alias = &g_mounts[g_mount_count++];
    }
    memset(alias, 0, sizeof(*alias));
    strncpy(alias->mount_point, mount_point, sizeof(alias->mount_point) - 1);
    if (root_dir) strncpy(alias->root_dir, root_dir, sizeof(alias->root_dir) - 1);
    alias->type               = FS_YAMFS;
    alias->priv               = source->priv;
    alias->block_dev          = source->block_dev;
    alias->block_start_lba    = source->block_start_lba;
    alias->block_sector_count = source->block_sector_count;
    alias->snap_idx           = source->snap_idx;
    alias->block_backed       = true;
    alias->active             = true;
    return alias;
}

static void vfs_promote_server_tree_to_yamfs(vfs_mount_t *src) {
    if (!src || src->type != FS_YAMFS || !src->priv) return;
    yamfs_vol_t *vol = (yamfs_vol_t *)src->priv;
    yamfs_select_subvol(vol, -1);
    (void)yamfs_ensure_dir_path(vol, "/home/root");
    (void)yamfs_ensure_dir_path(vol, "/home/guest");
    (void)yamfs_ensure_dir_path(vol, "/home/yamuser");
    (void)yamfs_ensure_dir_path(vol, "/var/cache/yamos/downloads");
    (void)yamfs_ensure_dir_path(vol, "/var/cache/yamos/ypkg");
    (void)yamfs_ensure_dir_path(vol, "/var/lib/yamos/packages");
    (void)yamfs_ensure_dir_path(vol, "/var/log");
    (void)yamfs_ensure_dir_path(vol, "/usr/local/bin");
    (void)yamfs_ensure_dir_path(vol, "/usr/local/lib");
    (void)yamfs_ensure_dir_path(vol, "/usr/local/share");
    (void)yamfs_ensure_dir_path(vol, "/etc/yamos");
    (void)vfs_replace_mount_with_yamfs_alias("/home", src, "/home");
    (void)vfs_replace_mount_with_yamfs_alias("/var", src, "/var");
    (void)vfs_replace_mount_with_yamfs_alias("/usr/local", src, "/usr/local");
    (void)vfs_replace_mount_with_yamfs_alias("/etc/yamos", src, "/etc/yamos");
    kprintf("[VFS] Promoted /home, /var, /usr/local, /etc/yamos to POSIX YamFS (%s)\n",
            src->block_dev ? src->block_dev->name : "blk");
}

static void vfs_mount_block_devices(void) {
    u8 sector[512];
    char mount_point[32];
    u32 mounted = 0;

    for (u32 i = 0; i < block_device_count(); i++) {
        block_device_t *dev = block_device_at(i);
        if (!dev || dev->sector_size < 512 || dev->sector_count == 0) continue;

        /* 1. Try IEEE-802.3 CRC32-verified GPT partition scan first */
        gpt_table_t gpt;
        if (gpt_scan_device(dev, &gpt) && gpt.valid) {
            bool any_gpt = false;
            u32 yam_idx = 0;
            for (u32 p = 0; p < gpt.count; p++) {
                const gpt_part_info_t *part = &gpt.parts[p];
                if (part->kind == GPT_PART_ESP) {
                    /* Strict Phase 6 rule: FatFs scoped exclusively to /boot/efi */
                    if (!g_has_esp_mount &&
                        vfs_mount_fat32_block(dev, part->first_lba, part->sector_count, "/boot/efi")) {
                        g_has_esp_mount = true;
                        any_gpt = true;
                        mounted++;
                        kprintf("[VFS] Scoped FatFs ESP partition %u on %s strictly to /boot/efi\n",
                                p + 1, dev->name);
                    }
                    continue;
                }
                if (yamfs_probe(dev, part->first_lba, part->sector_count)) {
                    if (yam_idx == 0) ksnprintf(mount_point, sizeof(mount_point), "/mnt/%s", dev->name);
                    else              ksnprintf(mount_point, sizeof(mount_point), "/mnt/%sp%u", dev->name, p + 1);
                    if (vfs_mount_yamfs_block(dev, part->first_lba, part->sector_count, mount_point, -1, NULL)) {
                        yam_idx++;
                        any_gpt = true;
                        mounted++;
                    }
                    continue;
                }
                if (part->kind == GPT_PART_YAMFS) {
                    if (yamfs_format(dev, part->first_lba, part->sector_count)) {
                        if (yam_idx == 0) ksnprintf(mount_point, sizeof(mount_point), "/mnt/%s", dev->name);
                        else              ksnprintf(mount_point, sizeof(mount_point), "/mnt/%sp%u", dev->name, p + 1);
                        if (vfs_mount_yamfs_block(dev, part->first_lba, part->sector_count, mount_point, -1, NULL)) {
                            yam_idx++;
                            any_gpt = true;
                            mounted++;
                        }
                    }
                    continue;
                }
                if (part->kind == GPT_PART_BASIC_DATA && !g_has_esp_mount) {
                    ksnprintf(mount_point, sizeof(mount_point), "/mnt/%s", dev->name);
                    if (vfs_mount_fat32_block(dev, part->first_lba, part->sector_count, mount_point)) {
                        any_gpt = true;
                        mounted++;
                    }
                }
            }
            if (any_gpt) continue;
        }

        /* 2. Raw unpartitioned YamFS superblock on block device */
        ksnprintf(mount_point, sizeof(mount_point), "/mnt/%s", dev->name);
        if (yamfs_probe(dev, 0, dev->sector_count) &&
            vfs_mount_yamfs_block(dev, 0, dev->sector_count, mount_point, -1, NULL)) {
            mounted++;
            continue;
        }

        /* 3. Legacy MBR/FAT32 compatibility for small existing test disks */
        if (dev->sector_size != 512 || dev->sector_count > 0xFFFFFFFFULL) continue;
        if (block_rw_all(dev, false, 0, 1, sector) < 0) continue;

        mbr_t *mbr = (mbr_t *)sector;
        bool did_mount = false;
        if (mbr->signature == 0xAA55) {
            for (u32 p = 0; p < 4; p++) {
                mbr_partition_t *part = &mbr->part[p];
                if (!mbr_type_is_fat32(part->type) || part->sector_count == 0) continue;
                if ((u64)part->lba_first + part->sector_count > dev->sector_count) continue;
                if (vfs_mount_fat32_block(dev, part->lba_first, part->sector_count, mount_point)) {
                    did_mount = true;
                    mounted++;
                    break;
                }
            }
        }

        if (!did_mount && vfs_mount_fat32_block(dev, 0, dev->sector_count, mount_point)) {
            mounted++;
        }
    }

    if (mounted == 0) {
        kprintf("[VFS] No block volumes mounted\n");
    } else {
        vfs_dirent_t probe;
        if (mount_child_at("/mnt", 0, &probe)) {
            kprintf("[VFS] /mnt exposes mounted volume '%s'\n", probe.name);
        }
    }

    if (g_primary_yamfs_mount) {
        vfs_promote_server_tree_to_yamfs(g_primary_yamfs_mount);
    } else if (g_primary_block_fat32_mount && !g_has_esp_mount) {
        vfs_promote_home_to_block(g_primary_block_fat32_mount);
        vfs_promote_var_to_block(g_primary_block_fat32_mount);
        vfs_promote_usr_local_to_block(g_primary_block_fat32_mount);
        vfs_promote_etc_yamos_to_block(g_primary_block_fat32_mount);
        vfs_promote_usr_tree_to_block(g_primary_block_fat32_mount);
    }
}

/* ---- VFS Public API ---- */

void vfs_mount(const char *device, const char *mount_point, const char *fs_type) {
    if (g_mount_count >= VFS_MAX_MOUNTS) {
        kprintf_color(0xFFFF3333, "[VFS] Mount table full!\n");
        return;
    }
    vfs_mount_t *m = &g_mounts[g_mount_count];
    strncpy(m->mount_point, mount_point, 127);
    m->active = true;

    if (strcmp(fs_type, "initrd") == 0) {
        m->type = FS_INITRD;
        m->priv = NULL;
        kprintf_color(0xFF00FF88, "[VFS] Mounted initrd at '%s'\n", mount_point);
    } else if (strcmp(fs_type, "devfs") == 0) {
        m->type = FS_DEVFS;
        m->priv = NULL;
        kprintf_color(0xFF00FF88, "[VFS] Mounted devfs at '%s'\n", mount_point);
    } else if (strcmp(fs_type, "procfs") == 0) {
        m->type = FS_PROCFS;
        m->priv = NULL;
        kprintf_color(0xFF00FF88, "[VFS] Mounted procfs at '%s'\n", mount_point);
    } else if (strcmp(fs_type, "ramfs") == 0) {
        m->type = FS_RAMFS;
        m->priv = (void *)device;
        kprintf_color(0xFF00FF88, "[VFS] Mounted ramfs at '%s'\n", mount_point);
    } else if (strcmp(fs_type, "fat32") == 0) {
        /* device is treated as a pointer to disk data (for ramdisk scenario) */
        fatfs_vol_t *vol = (fatfs_vol_t *)kmalloc(sizeof(fatfs_vol_t));
        if (vol && device) {
            /* device points to disk image address (uintptr cast) */
            /* For now, mark as available but not yet backed */
            memset(vol, 0, sizeof(*vol));
            m->type = FS_FAT32;
            m->priv = vol;
        }
        kprintf_color(0xFF00FF88, "[VFS] FAT32 registered at '%s'\n", mount_point);
    } else {
        kprintf_color(0xFFFF8800, "[VFS] Unknown fs type: %s\n", fs_type);
        m->active = false;
        return;
    }
    g_mount_count++;
}

static void ramfs_init(ramfs_t *fs) {
    memset(fs, 0, sizeof(*fs));
    fs->nodes[0].used = true;
    fs->nodes[0].is_dir = true;
    strncpy(fs->nodes[0].name, "/", sizeof(fs->nodes[0].name) - 1);
}

static ramfs_node_t *ramfs_find(ramfs_t *fs, const char *path) {
    if (!fs || !path || !*path) return NULL;
    for (int i = 0; i < RAMFS_MAX_FILES; i++) {
        if (fs->nodes[i].used && strcmp(fs->nodes[i].name, path) == 0) {
            return &fs->nodes[i];
        }
    }
    return NULL;
}

static ramfs_node_t *ramfs_create(ramfs_t *fs, const char *path, bool is_dir) {
    if (!fs || !path || !*path) return NULL;
    ramfs_node_t *existing = ramfs_find(fs, path);
    if (existing) return existing;
    for (int i = 0; i < RAMFS_MAX_FILES; i++) {
        if (!fs->nodes[i].used) {
            ramfs_node_t *n = &fs->nodes[i];
            memset(n, 0, sizeof(*n));
            n->used = true;
            n->is_dir = is_dir;
            n->mode = is_dir ? (YAM_S_IFDIR | 0755u) : (YAM_S_IFREG | 0644u);
            n->uid = 0;
            n->gid = 0;
            strncpy(n->name, path, sizeof(n->name) - 1);
            return n;
        }
    }
    return NULL;
}

static void path_parent(const char *path, char *parent, usize parent_cap, char *base, usize base_cap) {
    if (parent_cap) parent[0] = 0;
    if (base_cap) base[0] = 0;
    if (!path || path[0] != '/') return;

    usize last = 0;
    for (usize i = 1; path[i]; i++) {
        if (path[i] == '/') last = i;
    }
    if (last == 0) {
        strncpy(parent, "/", parent_cap - 1);
        parent[parent_cap - 1] = 0;
        strncpy(base, path + 1, base_cap - 1);
        base[base_cap - 1] = 0;
        return;
    }
    usize n = last;
    if (n >= parent_cap) n = parent_cap - 1;
    memcpy(parent, path, n);
    parent[n] = 0;
    strncpy(base, path + last + 1, base_cap - 1);
    base[base_cap - 1] = 0;
}

static void ramfs_mkdir_p(ramfs_t *fs, const char *path) {
    if (!fs || !path || path[0] != '/') return;
    char cur[192];
    usize n = 0;
    cur[n++] = '/';
    cur[n] = 0;
    ramfs_create(fs, "/", true);

    const char *p = path + 1;
    while (*p && n + 1 < sizeof(cur)) {
        while (*p == '/') p++;
        while (*p && *p != '/' && n + 1 < sizeof(cur)) {
            cur[n++] = *p++;
            cur[n] = 0;
        }
        ramfs_create(fs, cur, true);
        if (*p == '/' && n + 1 < sizeof(cur)) {
            cur[n++] = '/';
            cur[n] = 0;
        }
    }
}

static isize ramfs_read(ramfs_t *fs, const char *path, void *buf, usize count, usize offset) {
    ramfs_node_t *n = ramfs_find(fs, path);
    if (!n || n->is_dir) return -1;
    if (offset >= n->size) return 0;
    usize avail = n->size - offset;
    if (avail > count) avail = count;
    memcpy(buf, n->data + offset, avail);
    return (isize)avail;
}

static isize ramfs_write(ramfs_t *fs, const char *path, const void *buf, usize count, usize offset) {
    ramfs_node_t *n = ramfs_create(fs, path, false);
    if (!n || n->is_dir) return -1;
    usize end = offset + count;
    if (end > n->cap) {
        usize newcap = n->cap ? n->cap : 256;
        while (newcap < end) newcap *= 2;
        if (fs->bytes_used - n->cap + newcap > RAMFS_MAX_DATA) return -1;
        u8 *newdata = (u8 *)kmalloc(newcap);
        if (!newdata) return -1;
        memset(newdata, 0, newcap);
        if (n->data && n->size) memcpy(newdata, n->data, n->size);
        if (n->data) kfree(n->data);
        fs->bytes_used = fs->bytes_used - n->cap + newcap;
        n->data = newdata;
        n->cap = newcap;
    }
    memcpy(n->data + offset, buf, count);
    if (end > n->size) n->size = end;
    return (isize)count;
}

static bool ramfs_truncate(ramfs_t *fs, const char *path) {
    ramfs_node_t *n = ramfs_create(fs, path, false);
    if (!n || n->is_dir) return false;
    n->size = 0;
    return true;
}

static bool ramfs_resize(ramfs_t *fs, const char *path, usize size) {
    ramfs_node_t *n = ramfs_create(fs, path, false);
    if (!n || n->is_dir) return false;
    if (size > n->cap) {
        usize newcap = n->cap ? n->cap : 256;
        while (newcap < size) newcap *= 2;
        if (fs->bytes_used - n->cap + newcap > RAMFS_MAX_DATA) return false;
        u8 *newdata = (u8 *)kmalloc(newcap);
        if (!newdata) return false;
        memset(newdata, 0, newcap);
        if (n->data && n->size) memcpy(newdata, n->data, n->size < size ? n->size : size);
        if (n->data) kfree(n->data);
        fs->bytes_used = fs->bytes_used - n->cap + newcap;
        n->data = newdata;
        n->cap = newcap;
    }
    if (n->data && size > n->size) memset(n->data + n->size, 0, size - n->size);
    n->size = size;
    return true;
}

static int ramfs_unlink(ramfs_t *fs, const char *path) {
    ramfs_node_t *n = ramfs_find(fs, path);
    if (!n || strcmp(path, "/") == 0) return -1;
    usize plen = strlen(path);
    for (int i = 0; i < RAMFS_MAX_FILES; i++) {
        if (!fs->nodes[i].used || &fs->nodes[i] == n) continue;
        if (strncmp(fs->nodes[i].name, path, plen) == 0 && fs->nodes[i].name[plen] == '/') {
            if (fs->nodes[i].data) kfree(fs->nodes[i].data);
            fs->bytes_used -= fs->nodes[i].cap;
            memset(&fs->nodes[i], 0, sizeof(fs->nodes[i]));
        }
    }
    if (n->data) kfree(n->data);
    fs->bytes_used -= n->cap;
    memset(n, 0, sizeof(*n));
    return 0;
}

static int ramfs_rename(ramfs_t *fs, const char *oldpath, const char *newpath) {
    ramfs_node_t *n = ramfs_find(fs, oldpath);
    if (!n || strcmp(oldpath, "/") == 0 || ramfs_find(fs, newpath)) return -1;
    usize old_len = strlen(oldpath);
    usize new_len = strlen(newpath);
    if (new_len >= sizeof(n->name)) return -1;

    strncpy(n->name, newpath, sizeof(n->name) - 1);
    n->name[sizeof(n->name) - 1] = 0;
    if (!n->is_dir) return 0;

    for (int i = 0; i < RAMFS_MAX_FILES; i++) {
        ramfs_node_t *child = &fs->nodes[i];
        if (!child->used || child == n) continue;
        if (strncmp(child->name, oldpath, old_len) != 0 || child->name[old_len] != '/') continue;
        char renamed[192];
        if (new_len + strlen(child->name + old_len) >= sizeof(renamed)) return -1;
        ksnprintf(renamed, sizeof(renamed), "%s%s", newpath, child->name + old_len);
        strncpy(child->name, renamed, sizeof(child->name) - 1);
        child->name[sizeof(child->name) - 1] = 0;
    }
    return 0;
}

static int ramfs_readdir(ramfs_t *fs, const char *path, u32 index, vfs_dirent_t *out) {
    if (!fs || !path || !out) return -1;
    char parent[192];
    char base[192];
    u32 seen = 0;

    for (int i = 0; i < RAMFS_MAX_FILES; i++) {
        ramfs_node_t *n = &fs->nodes[i];
        if (!n->used || strcmp(n->name, "/") == 0) continue;
        path_parent(n->name, parent, sizeof(parent), base, sizeof(base));
        if (strcmp(parent, path) != 0) continue;
        if (seen == index) {
            memset(out, 0, sizeof(*out));
            strncpy(out->name, base, sizeof(out->name) - 1);
            out->size = n->size;
            out->is_dir = n->is_dir;
            return 0;
        }
        seen++;
    }
    return -1;
}

void vfs_unmount(const char *mount_point) {
    for (int i = 0; i < g_mount_count; i++) {
        if (strcmp(g_mounts[i].mount_point, mount_point) == 0) {
            g_mounts[i].active = false;
            kprintf_color(0xFF888888, "[VFS] Unmounted '%s'\n", mount_point);
            return;
        }
    }
}

/* ---- File Operations ---- */

static isize vfs_do_read(int mount_idx, const char *rel_path, void *buf, usize count, usize offset) {
    vfs_mount_t *m = &g_mounts[mount_idx];
    switch (m->type) {
        case FS_INITRD: {
            usize size;
            void *data = initrd_lookup(rel_path, &size);
            if (!data) return -1;
            if (offset >= size) return 0;
            usize avail = size - offset;
            if (avail > count) avail = count;
            memcpy(buf, (u8 *)data + offset, avail);
            return (isize)avail;
        }
        case FS_FAT32: {
            fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
            if (!vol || !vol->mounted) return -1;
            return fatfs_read_at(vol, rel_path, buf, count, offset);
        }
        case FS_DEVFS:
            return devfs_read(rel_path, buf, count, offset);
        case FS_PROCFS:
            return procfs_read_at(rel_path, buf, count, offset);
        case FS_RAMFS:
            return ramfs_read((ramfs_t *)m->priv, rel_path, buf, count, offset);
        case FS_YAMFS:
            vfs_yamfs_select(m);
            return yamfs_read_at((yamfs_vol_t *)m->priv, rel_path, buf, count, (u64)offset);
        default:
            return -1;
    }
}

static isize vfs_do_write(int mount_idx, const char *rel_path, const void *buf, usize count) {
    vfs_mount_t *m = &g_mounts[mount_idx];
    isize n;
    switch (m->type) {
        case FS_FAT32: {
            fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
            if (!vol || !vol->mounted) return -1;
            n = fatfs_write_file(vol, rel_path, buf, count);
            if (n >= 0 && m->block_backed && vfs_flush_block_mount(m) < 0) return -1;
            return n;
        }
        case FS_DEVFS:
            return devfs_write(rel_path, buf, count);
        case FS_RAMFS:
            return ramfs_write((ramfs_t *)m->priv, rel_path, buf, count, 0);
        case FS_YAMFS:
            vfs_yamfs_select(m);
            return yamfs_write_at((yamfs_vol_t *)m->priv, rel_path, buf, count, 0, false);
        case FS_INITRD:
            return -1; /* Read-only */
        default:
            return -1;
    }
}

static bool procfs_exists(const char *path) {
    if (!path) return false;
    if (path[0] == '/') path++;
    return strcmp(path, "cpuinfo") == 0 ||
           strcmp(path, "meminfo") == 0 ||
           strcmp(path, "version") == 0 ||
           strcmp(path, "uptime") == 0 ||
           strcmp(path, "loadavg") == 0 ||
           strcmp(path, "procs") == 0 ||
           strcmp(path, "net") == 0 ||
           strcmp(path, "mounts") == 0 ||
           strcmp(path, "hypervisor") == 0 ||
           strcmp(path, "timer_stats") == 0 ||
           strcmp(path, "entropy") == 0 ||
           strcmp(path, "pressure") == 0 ||
           strcmp(path, "pressure/cpu") == 0 ||
           strcmp(path, "pressure/memory") == 0 ||
           strcmp(path, "pressure/io") == 0;
}

static bool vfs_path_exists_for_open(int mount_idx, const char *rel_path) {
    if (mount_idx < 0 || mount_idx >= g_mount_count) return false;
    vfs_mount_t *m = &g_mounts[mount_idx];
    switch (m->type) {
        case FS_INITRD: {
            usize size = 0;
            return initrd_lookup(rel_path, &size) != NULL || initrd_is_dir(rel_path);
        }
        case FS_FAT32: {
            fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
            fatfs_fileinfo_t info;
            if (!vol || !vol->mounted) return false;
            if (!rel_path || rel_path[0] == 0 || strcmp(rel_path, "/") == 0) return true;
            return fatfs_lookup(vol, rel_path, &info);
        }
        case FS_DEVFS:
            return devfs_exists(rel_path);
        case FS_PROCFS:
            return procfs_exists(rel_path);
        case FS_RAMFS:
            return ramfs_find((ramfs_t *)m->priv, rel_path) != NULL;
        case FS_YAMFS: {
            yam_stat_t yst;
            vfs_yamfs_select(m);
            return yamfs_stat((yamfs_vol_t *)m->priv, rel_path, &yst, true);
        }
        default:
            return false;
    }
}

/* ---- Advisory flock / fcntl Byte-Range Lock Table ---- */
#define VFS_MAX_FLOCKS 256

typedef struct {
    bool    used;
    bool    is_flock;
    i16     type;     /* YAM_F_RDLCK / YAM_F_WRLCK */
    int     midx;
    u64     ino;
    u64     pid;
    file_t *owner_file;
    i64     start;
    i64     end;      /* inclusive; INT64_MAX for to-EOF */
} vfs_lock_entry_t;

static vfs_lock_entry_t g_flocks[VFS_MAX_FLOCKS];
static spinlock_t       g_flock_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_PIPE, "vfs_flock");

static void vfs_flock_release_file(file_t *f) {
    if (!f) return;
    u64 lf = spin_lock_irqsave(&g_flock_lock);
    for (u32 i = 0; i < VFS_MAX_FLOCKS; i++) {
        if (g_flocks[i].used && g_flocks[i].owner_file == f) {
            memset(&g_flocks[i], 0, sizeof(g_flocks[i]));
        }
    }
    spin_unlock_irqrestore(&g_flock_lock, lf);
}

static void vfs_fill_stat(yam_stat_t *out, u32 mode, i64 size, u64 ino) {
    memset(out, 0, sizeof(*out));
    out->dev = 1;
    out->ino = ino;
    out->mode = mode;
    out->nlink = ((mode & YAM_S_IFMT) == YAM_S_IFDIR) ? 2 : 1;
    out->uid = 0;
    out->gid = 0;
    out->size = size;
    out->blksize = 512;
    out->blocks = size > 0 ? (size + 511) / 512 : 0;
}

/* ---- File Descriptor & Slab-Backed files_struct Layer ---- */

static kmem_cache_t *g_file_cache = NULL;
static kmem_cache_t *g_fd_chunk_cache = NULL;
static kmem_cache_t *g_files_struct_cache = NULL;
static spinlock_t    g_vfs_slab_init_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VFS, "vfs_slab_init");

static void vfs_ensure_caches(void) {
    if (__atomic_load_n(&g_file_cache, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_fd_chunk_cache, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_files_struct_cache, __ATOMIC_ACQUIRE)) {
        return;
    }
    u64 f = spin_lock_irqsave(&g_vfs_slab_init_lock);
    if (!g_file_cache)         g_file_cache = kmem_cache_create("file_t", sizeof(file_t), 16);
    if (!g_fd_chunk_cache)     g_fd_chunk_cache = kmem_cache_create("fd_chunk_t", sizeof(fd_chunk_t), 16);
    if (!g_files_struct_cache) g_files_struct_cache = kmem_cache_create("files_struct_t", sizeof(files_struct_t), 16);
    spin_unlock_irqrestore(&g_vfs_slab_init_lock, f);
}

file_t *vfs_file_alloc(void) {
    vfs_ensure_caches();
    file_t *f = g_file_cache ? (file_t *)kmem_cache_alloc(g_file_cache)
                             : (file_t *)kmalloc(sizeof(file_t));
    if (f) {
        memset(f, 0, sizeof(*f));
        f->fd_cap_slot = YAM_CAP_VFS;
        f->fd_cap_perms = YAM_PERM_ALL;
        f->fd_cap_epoch = yamgraph_cap_epoch();
    }
    return f;
}

void vfs_file_retain(file_t *f) {
    if (!f) return;
    __atomic_fetch_add(&f->ref_count, 1, __ATOMIC_RELAXED);
}

void vfs_file_release(file_t *f) {
    if (!f) return;
    u32 prev = __atomic_fetch_sub(&f->ref_count, 1, __ATOMIC_ACQ_REL);
    if (prev > 1) return;
    vfs_flock_release_file(f);
    if (f->fops && f->fops->close) f->fops->close(f);
    if (g_file_cache) kmem_cache_free(g_file_cache, f);
    else kfree(f);
}

static fd_chunk_t *fd_chunk_alloc(void) {
    vfs_ensure_caches();
    fd_chunk_t *c = g_fd_chunk_cache ? (fd_chunk_t *)kmem_cache_alloc(g_fd_chunk_cache)
                                     : (fd_chunk_t *)kmalloc(sizeof(fd_chunk_t));
    if (c) memset(c, 0, sizeof(*c));
    return c;
}

static void fd_chunk_free(fd_chunk_t *c) {
    if (!c) return;
    if (g_fd_chunk_cache) kmem_cache_free(g_fd_chunk_cache, c);
    else kfree(c);
}

files_struct_t *files_create(void) {
    vfs_ensure_caches();
    files_struct_t *fs = g_files_struct_cache ? (files_struct_t *)kmem_cache_alloc(g_files_struct_cache)
                                              : (files_struct_t *)kmalloc(sizeof(files_struct_t));
    if (!fs) return NULL;
    memset(fs, 0, sizeof(*fs));
    fs->refcount = 1;
    spin_init_ranked(&fs->lock, LOCK_RANK_FILES, "files_struct");
    fs->rlimit_nofile = FD_DEFAULT_LIMIT;
    fs->rlimit_nofile_max = FD_MAX_LIMIT;
    fs->cap_chunks = 4;
    fs->next_free_hint = 0;
    fs->chunks = (fd_chunk_t **)kmalloc(sizeof(fd_chunk_t *) * fs->cap_chunks);
    if (!fs->chunks) {
        if (g_files_struct_cache) kmem_cache_free(g_files_struct_cache, fs);
        else kfree(fs);
        return NULL;
    }
    memset(fs->chunks, 0, sizeof(fd_chunk_t *) * fs->cap_chunks);
    return fs;
}

files_struct_t *files_get(files_struct_t *fs) {
    if (!fs) return NULL;
    __atomic_fetch_add(&fs->refcount, 1, __ATOMIC_RELAXED);
    return fs;
}

bool files_put(files_struct_t *fs) {
    if (!fs) return false;
    if (__atomic_sub_fetch(&fs->refcount, 1, __ATOMIC_ACQ_REL) > 0) return false;

    for (u32 c = 0; c < fs->cap_chunks; c++) {
        fd_chunk_t *ch = fs->chunks[c];
        if (!ch) continue;
        for (u32 i = 0; i < FD_CHUNK_SIZE; i++) {
            if (ch->files[i]) {
                file_t *f = ch->files[i];
                ch->files[i] = NULL;
                ch->flags[i] = 0;
                vfs_file_release(f);
            }
        }
        fd_chunk_free(ch);
        fs->chunks[c] = NULL;
    }
    if (fs->chunks) {
        kfree(fs->chunks);
        fs->chunks = NULL;
    }
    if (g_files_struct_cache) kmem_cache_free(g_files_struct_cache, fs);
    else kfree(fs);
    return true;
}

files_struct_t *files_clone(files_struct_t *src) {
    if (!src) return files_create();

    files_struct_t *dst = files_create();
    if (!dst) return NULL;

    u64 f = spin_lock_irqsave(&src->lock);
    dst->rlimit_nofile = src->rlimit_nofile;
    dst->rlimit_nofile_max = src->rlimit_nofile_max;
    dst->next_free_hint = src->next_free_hint;

    u32 needed_chunks = 0;
    for (u32 c = 0; c < src->cap_chunks; c++) {
        if (src->chunks[c] && src->chunks[c]->used_count > 0) needed_chunks = c + 1;
    }
    if (needed_chunks > dst->cap_chunks) {
        fd_chunk_t **new_arr = (fd_chunk_t **)kmalloc(sizeof(fd_chunk_t *) * needed_chunks);
        if (!new_arr) {
            spin_unlock_irqrestore(&src->lock, f);
            files_put(dst);
            return NULL;
        }
        memset(new_arr, 0, sizeof(fd_chunk_t *) * needed_chunks);
        kfree(dst->chunks);
        dst->chunks = new_arr;
        dst->cap_chunks = needed_chunks;
    }

    for (u32 c = 0; c < needed_chunks; c++) {
        fd_chunk_t *sch = src->chunks[c];
        if (!sch || sch->used_count == 0) continue;
        fd_chunk_t *dch = fd_chunk_alloc();
        if (!dch) {
            spin_unlock_irqrestore(&src->lock, f);
            files_put(dst);
            return NULL;
        }
        memcpy(dch, sch, sizeof(fd_chunk_t));
        for (u32 i = 0; i < FD_CHUNK_SIZE; i++) {
            if (dch->files[i]) vfs_file_retain(dch->files[i]);
        }
        dst->chunks[c] = dch;
    }
    spin_unlock_irqrestore(&src->lock, f);
    return dst;
}

static files_struct_t *task_ensure_files(task_t *t) {
    if (!t) return NULL;
    files_struct_t *fs = __atomic_load_n(&t->files, __ATOMIC_ACQUIRE);
    if (fs) return fs;
    files_struct_t *created = files_create();
    if (!created) return NULL;
    files_struct_t *expected = NULL;
    if (!__atomic_compare_exchange_n(&t->files, &expected, created, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        files_put(created);
        return expected;
    }
    return created;
}

static bool files_ensure_chunk_locked(files_struct_t *fs, u32 chunk_idx) {
    if (chunk_idx >= FD_MAX_CHUNKS) return false;
    if (chunk_idx >= fs->cap_chunks) {
        u32 new_cap = fs->cap_chunks ? fs->cap_chunks : 4;
        while (new_cap <= chunk_idx) new_cap *= 2u;
        if (new_cap > FD_MAX_CHUNKS) new_cap = FD_MAX_CHUNKS;
        fd_chunk_t **new_arr = (fd_chunk_t **)kmalloc(sizeof(fd_chunk_t *) * new_cap);
        if (!new_arr) return false;
        memset(new_arr, 0, sizeof(fd_chunk_t *) * new_cap);
        if (fs->chunks) {
            memcpy(new_arr, fs->chunks, sizeof(fd_chunk_t *) * fs->cap_chunks);
            kfree(fs->chunks);
        }
        fs->chunks = new_arr;
        fs->cap_chunks = new_cap;
    }
    if (!fs->chunks[chunk_idx]) {
        fs->chunks[chunk_idx] = fd_chunk_alloc();
        if (!fs->chunks[chunk_idx]) return false;
    }
    return true;
}

static int fd_alloc_from(file_t *file, int start) {
    task_t *t = sched_current();
    files_struct_t *fs = task_ensure_files(t);
    if (!fs || !file) return -1;
    if (start < 0) start = 0;

    u64 f = spin_lock_irqsave(&fs->lock);
    u32 limit = fs->rlimit_nofile;
    if (limit > FD_MAX_LIMIT) limit = FD_MAX_LIMIT;
    u32 search_start = (u32)start;
    if (search_start == 0 && fs->next_free_hint > 0 && fs->next_free_hint < limit)
        search_start = fs->next_free_hint;

    for (u32 fd = search_start; fd < limit; ) {
        u32 c = fd >> FD_CHUNK_SHIFT;
        u32 off = fd & (FD_CHUNK_SIZE - 1u);
        if (!files_ensure_chunk_locked(fs, c)) {
            spin_unlock_irqrestore(&fs->lock, f);
            return -1;
        }
        fd_chunk_t *ch = fs->chunks[c];
        if (ch->used_count == FD_CHUNK_SIZE) {
            fd = (c + 1u) << FD_CHUNK_SHIFT;
            continue;
        }
        u32 w = off >> 6;
        u32 b = off & 63u;
        u64 free_bits = (~ch->used_bitmap[w]) & (~0ULL << b);
        if (free_bits == 0) {
            u32 next_w = w + 1u;
            while (next_w < (FD_CHUNK_SIZE / 64u) && ~ch->used_bitmap[next_w] == 0ULL) next_w++;
            if (next_w >= (FD_CHUNK_SIZE / 64u)) {
                fd = (c + 1u) << FD_CHUNK_SHIFT;
                continue;
            }
            w = next_w;
            free_bits = ~ch->used_bitmap[w];
        }
        u32 bit = (u32)__builtin_ctzll(free_bits);
        u32 idx = (w << 6) | bit;
        u32 found_fd = (c << FD_CHUNK_SHIFT) | idx;
        if (found_fd >= limit) break;

        ch->used_bitmap[w] |= (1ULL << bit);
        ch->used_count++;
        ch->files[idx] = file;
        ch->flags[idx] = 0;
        if (start <= 3) fs->next_free_hint = found_fd + 1u;
        spin_unlock_irqrestore(&fs->lock, f);
        return (int)found_fd;
    }

    spin_unlock_irqrestore(&fs->lock, f);
    return -1;
}

int fd_alloc(file_t *file) {
    /* Reserve 0/1/2 (stdin/stdout/stderr) so open()/socket()/pipe() never
     * hijack console stdout/stderr before explicit dup2(). */
    return fd_alloc_from(file, 3);
}

file_t *fd_get(int fd) {
    if (fd < 0) return NULL;
    task_t *t = sched_current();
    files_struct_t *fs = t ? t->files : NULL;
    if (!fs) return NULL;
    u32 ufd = (u32)fd;
    u32 c = ufd >> FD_CHUNK_SHIFT;
    u32 idx = ufd & (FD_CHUNK_SIZE - 1u);

    u64 f = spin_lock_irqsave(&fs->lock);
    file_t *res = (c < fs->cap_chunks && fs->chunks[c]) ? fs->chunks[c]->files[idx] : NULL;
    spin_unlock_irqrestore(&fs->lock, f);
    return res;
}

file_t *fd_get_ref(int fd) {
    if (fd < 0) return NULL;
    task_t *t = sched_current();
    files_struct_t *fs = t ? t->files : NULL;
    if (!fs) return NULL;
    u32 ufd = (u32)fd;
    u32 c = ufd >> FD_CHUNK_SHIFT;
    u32 idx = ufd & (FD_CHUNK_SIZE - 1u);

    u64 f = spin_lock_irqsave(&fs->lock);
    file_t *res = (c < fs->cap_chunks && fs->chunks[c]) ? fs->chunks[c]->files[idx] : NULL;
    if (res) vfs_file_retain(res);
    spin_unlock_irqrestore(&fs->lock, f);
    return res;
}

static file_t *fd_detach(int fd) {
    if (fd < 0) return NULL;
    task_t *t = sched_current();
    files_struct_t *fs = t ? t->files : NULL;
    if (!fs) return NULL;
    u32 ufd = (u32)fd;
    u32 c = ufd >> FD_CHUNK_SHIFT;
    u32 idx = ufd & (FD_CHUNK_SIZE - 1u);

    u64 f = spin_lock_irqsave(&fs->lock);
    file_t *res = NULL;
    if (c < fs->cap_chunks && fs->chunks[c] && fs->chunks[c]->files[idx]) {
        fd_chunk_t *ch = fs->chunks[c];
        res = ch->files[idx];
        ch->files[idx] = NULL;
        ch->flags[idx] = 0;
        ch->used_bitmap[idx >> 6] &= ~(1ULL << (idx & 63u));
        if (ch->used_count > 0) ch->used_count--;
        if (ufd < fs->next_free_hint) fs->next_free_hint = ufd;
    }
    spin_unlock_irqrestore(&fs->lock, f);
    return res;
}

void fd_free(int fd) {
    (void)fd_detach(fd);
}

int fd_get_flags(int fd) {
    if (fd < 0) return -1;
    task_t *t = sched_current();
    files_struct_t *fs = t ? t->files : NULL;
    if (!fs) return -1;
    u32 ufd = (u32)fd;
    u32 c = ufd >> FD_CHUNK_SHIFT;
    u32 idx = ufd & (FD_CHUNK_SIZE - 1u);

    u64 f = spin_lock_irqsave(&fs->lock);
    int res = -1;
    if (c < fs->cap_chunks && fs->chunks[c] && fs->chunks[c]->files[idx]) {
        res = (int)fs->chunks[c]->flags[idx];
    }
    spin_unlock_irqrestore(&fs->lock, f);
    return res;
}

int fd_set_flags(int fd, u32 flags) {
    if (fd < 0) return -1;
    task_t *t = sched_current();
    files_struct_t *fs = t ? t->files : NULL;
    if (!fs) return -1;
    u32 ufd = (u32)fd;
    u32 c = ufd >> FD_CHUNK_SHIFT;
    u32 idx = ufd & (FD_CHUNK_SIZE - 1u);

    u64 f = spin_lock_irqsave(&fs->lock);
    int res = -1;
    if (c < fs->cap_chunks && fs->chunks[c] && fs->chunks[c]->files[idx]) {
        fs->chunks[c]->flags[idx] = (u8)flags;
        res = 0;
    }
    spin_unlock_irqrestore(&fs->lock, f);
    return res;
}

void vfs_task_retain_fds(task_t *t) {
    if (!t || !t->files) return;
    (void)files_get(t->files);
}

bool vfs_task_close_fds(task_t *t) {
    if (!t || !t->files) return false;
    files_struct_t *fs = t->files;
    t->files = NULL;
    return files_put(fs);
}

void vfs_task_close_cloexec_fds(task_t *t) {
    if (!t || !t->files) return;
    files_struct_t *fs = t->files;
    file_t *to_release[64];
    u32 rel_count = 0;

    for (;;) {
        rel_count = 0;
        u64 f = spin_lock_irqsave(&fs->lock);
        for (u32 c = 0; c < fs->cap_chunks && rel_count < 64u; c++) {
            fd_chunk_t *ch = fs->chunks[c];
            if (!ch || ch->used_count == 0) continue;
            for (u32 i = 0; i < FD_CHUNK_SIZE && rel_count < 64u; i++) {
                if (!ch->files[i] || !(ch->flags[i] & 1u)) continue;
                to_release[rel_count++] = ch->files[i];
                ch->files[i] = NULL;
                ch->flags[i] = 0;
                ch->used_bitmap[i >> 6] &= ~(1ULL << (i & 63u));
                if (ch->used_count > 0) ch->used_count--;
                u32 fd = (c << FD_CHUNK_SHIFT) | i;
                if (fd < fs->next_free_hint) fs->next_free_hint = fd;
            }
        }
        spin_unlock_irqrestore(&fs->lock, f);
        if (rel_count == 0) break;
        for (u32 i = 0; i < rel_count; i++) vfs_file_release(to_release[i]);
    }
}

static int fd_install_at(file_t *file, int fd) {
    task_t *t = sched_current();
    files_struct_t *fs = task_ensure_files(t);
    if (!fs || !file || fd < 0) return -1;
    u32 ufd = (u32)fd;

    u64 f = spin_lock_irqsave(&fs->lock);
    if (ufd >= fs->rlimit_nofile || ufd >= FD_MAX_LIMIT) {
        spin_unlock_irqrestore(&fs->lock, f);
        return -1;
    }
    u32 c = ufd >> FD_CHUNK_SHIFT;
    u32 idx = ufd & (FD_CHUNK_SIZE - 1u);
    if (!files_ensure_chunk_locked(fs, c)) {
        spin_unlock_irqrestore(&fs->lock, f);
        return -1;
    }
    fd_chunk_t *ch = fs->chunks[c];
    if (!ch->files[idx]) {
        ch->used_bitmap[idx >> 6] |= (1ULL << (idx & 63u));
        ch->used_count++;
    }
    ch->files[idx] = file;
    ch->flags[idx] = 0;
    spin_unlock_irqrestore(&fs->lock, f);
    return fd;
}

int files_get_rlimit(struct task *t, u64 *cur, u64 *max) {
    files_struct_t *fs = task_ensure_files((task_t *)t);
    if (!fs) return -1;
    u64 f = spin_lock_irqsave(&fs->lock);
    if (cur) *cur = fs->rlimit_nofile;
    if (max) *max = fs->rlimit_nofile_max;
    spin_unlock_irqrestore(&fs->lock, f);
    return 0;
}

int files_set_rlimit(struct task *t, u64 cur, u64 max) {
    files_struct_t *fs = task_ensure_files((task_t *)t);
    if (!fs) return -1;
    if (max > FD_MAX_LIMIT) max = FD_MAX_LIMIT;
    if (cur > max) return -1;
    u64 f = spin_lock_irqsave(&fs->lock);
    fs->rlimit_nofile = (u32)cur;
    fs->rlimit_nofile_max = (u32)max;
    spin_unlock_irqrestore(&fs->lock, f);
    return 0;
}

static file_t *stdio_file_create(int fd) {
    if (fd < 0 || fd > 2) return NULL;
    file_t *f = vfs_file_alloc();
    if (!f) return NULL;
    f->flags = (fd == 0) ? 0 : 1;
    f->ref_count = 1;
    f->mount_idx = -1;
    strncpy(f->path, "/dev/console", sizeof(f->path) - 1);
    return f;
}

static file_t *fd_get_or_stdio(int fd, bool *created) {
    file_t *f = fd_get_ref(fd);
    if (f) {
        if (created) *created = false;
        return f;
    }
    if (fd >= 0 && fd <= 2) {
        if (created) *created = true;
        return stdio_file_create(fd);
    }
    if (created) *created = false;
    return NULL;
}

/* ---- Syscall Handlers ---- */

static bool vfs_is_shadow_path(const char *abs) {
    if (!abs) return false;
    return strcmp(abs, "/etc/yamos/shadow") == 0 ||
           strncmp(abs, "/etc/yamos/shadow.", 18) == 0 ||
           strcmp(abs, "/mnt/etc/yamos/shadow") == 0;
}

static bool vfs_is_audit_log_path(const char *abs) {
    if (!abs) return false;
    return strcmp(abs, "/var/log/audit.yamlog") == 0 ||
           strncmp(abs, "/var/log/audit.yamlog.", 22) == 0 ||
           strcmp(abs, "/mnt/var/log/audit.yamlog") == 0;
}

static bool vfs_check_path_cap(const char *abs, yam_perm_t need, yam_cap_slot_t *slot_out) {
    task_t *cur = sched_current();
    yam_cap_slot_t slot = YAM_CAP_VFS;
    if (vfs_is_shadow_path(abs)) {
        slot = YAM_CAP_SHADOW;
    } else if (vfs_is_audit_log_path(abs) && (need & (YAM_PERM_WRITE | YAM_PERM_CREATE | YAM_PERM_DESTROY))) {
        slot = YAM_CAP_AUDIT;
        if (percpu_is_ready() && this_cpu()->audit_bypass) {
            if (slot_out) *slot_out = slot;
            return true;
        }
    } else if ((strcmp(abs, "/var") == 0 || strcmp(abs, "/var/log") == 0) &&
               percpu_is_ready() && this_cpu()->audit_bypass) {
        if (slot_out) *slot_out = YAM_CAP_AUDIT;
        return true;
    }
    if (slot_out) *slot_out = slot;
    if (!yamgraph_task_check_cap(cur, slot, need)) {
        kprintf_color(0xFFFF5555,
                      "[SEC-AUDIT] cap_deny path='%s' slot=%u need=0x%x pid=%lu uid=%u\n",
                      abs ? abs : "(null)", (unsigned)slot, (unsigned)need,
                      cur ? cur->id : 0ULL, cur ? cur->uid : 0u);
        return false;
    }
    return true;
}

static bool vfs_check_fd_cap(file_t *f, int fd, yam_perm_t need) {
    if (!f || fd < 3) return true;
    if (f->fd_cap_slot == YAM_CAP_AUDIT && percpu_is_ready() && this_cpu()->audit_bypass) return true;
    task_t *cur = sched_current();
    if (!cur || !cur->cap_enforced) return true;
    u64 ep = yamgraph_cap_epoch();
    if (f->fd_cap_epoch == ep) {
        if ((f->fd_cap_perms & need) == need) return true;
    } else {
        yam_cap_slot_t slot = (yam_cap_slot_t)f->fd_cap_slot;
        if (slot < YAM_CAP_SLOT_COUNT && yamgraph_task_check_cap(cur, slot, need)) {
            f->fd_cap_perms = yamgraph_task_get_caps(cur, slot);
            f->fd_cap_epoch = ep;
            return true;
        }
    }
    kprintf_color(0xFFFF5555,
                  "[SEC-AUDIT] cap_deny fd=%d path='%s' need=0x%x pid=%lu (revoked)\n",
                  fd, f->path, (unsigned)need, cur->id);
    return false;
}

int sys_open(const char *pathname, u32 flags) {
    if (!pathname) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));

    u32 acc = flags & 0x3u;
    yam_perm_t need = 0;
    if (acc == 0u) need |= YAM_PERM_READ;
    else if (acc == 1u) need |= YAM_PERM_WRITE;
    else if (acc == 2u) need |= (YAM_PERM_READ | YAM_PERM_WRITE);
    if (flags & (VFS_O_CREAT | VFS_O_TRUNC | VFS_O_APPEND)) need |= YAM_PERM_WRITE;
    if (need == 0) need = YAM_PERM_READ;

    yam_cap_slot_t cap_slot = YAM_CAP_VFS;
    if (!vfs_check_path_cap(abs, need, &cap_slot)) {
        return -1; /* -EPERM */
    }

    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    if (midx < 0) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
    bool exists = vfs_path_exists_for_open(midx, rel);
    bool create = (flags & VFS_O_CREAT) != 0;
    bool excl = (flags & VFS_O_EXCL) != 0;
    bool trunc = (flags & VFS_O_TRUNC) != 0;

    if (!exists && !create) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
    if (exists && create && excl) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }

    if (g_mounts[midx].type == FS_RAMFS && create) {
        if (!ramfs_create((ramfs_t *)g_mounts[midx].priv, rel, false)) {
            spin_unlock_irqrestore(&g_vfs_lock, vflags);
            return -1;
        }
        exists = true;
    }
    if (g_mounts[midx].type == FS_RAMFS && trunc) {
        if (!ramfs_truncate((ramfs_t *)g_mounts[midx].priv, rel)) {
            spin_unlock_irqrestore(&g_vfs_lock, vflags);
            return -1;
        }
    }
    if (g_mounts[midx].type == FS_YAMFS && (create || trunc)) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (!yvol) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
        if (!exists && create) {
            if (!yamfs_create(yvol, rel, 0644, 0, 0)) {
                spin_unlock_irqrestore(&g_vfs_lock, vflags);
                return -1;
            }
            exists = true;
        }
        if (trunc) {
            if (yamfs_truncate(yvol, rel, 0) < 0) {
                spin_unlock_irqrestore(&g_vfs_lock, vflags);
                return -1;
            }
            pagecache_invalidate_file(midx, rel);
        }
    } else if (g_mounts[midx].type == FS_FAT32 && (create || trunc)) {
        fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
        char empty = 0;
        if (!vol || !vol->mounted) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
        if (!exists || trunc) {
            if (fatfs_write_file(vol, rel, &empty, 0) < 0) {
                spin_unlock_irqrestore(&g_vfs_lock, vflags);
                return -1;
            }
            if (trunc) pagecache_invalidate_file(midx, rel);
            if (g_mounts[midx].block_backed && vfs_flush_block_mount(&g_mounts[midx]) < 0) {
                spin_unlock_irqrestore(&g_vfs_lock, vflags);
                return -1;
            }
        }
    } else if (!exists && create) {
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return -1;
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);

    /* Allocate a file_t */
    file_t *f = vfs_file_alloc();
    if (!f) return -1;
    f->offset = 0;
    f->flags  = flags;
    f->ref_count = 1;
    strncpy(f->path, abs, 255);
    f->mount_idx = midx;
    f->fd_cap_slot = (u16)cap_slot;
    f->fd_cap_perms = yamgraph_task_get_caps(sched_current(), cap_slot);
    f->fd_cap_epoch = yamgraph_cap_epoch();

    int fd = fd_alloc(f);
    if (fd < 0) { vfs_file_release(f); return -1; }
    return fd;
}

int sys_unlink(const char *pathname) {
    if (!pathname) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    if (!vfs_check_path_cap(abs, YAM_PERM_WRITE | YAM_PERM_DESTROY, NULL)) return -1;
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0) {
        if (g_mounts[midx].type == FS_RAMFS) {
            rc = ramfs_unlink((ramfs_t *)g_mounts[midx].priv, rel);
        } else if (g_mounts[midx].type == FS_YAMFS) {
            yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
            vfs_yamfs_select(&g_mounts[midx]);
            if (yvol && yamfs_unlink(yvol, rel)) {
                pagecache_invalidate_file(midx, rel);
                rc = 0;
            }
        } else if (g_mounts[midx].type == FS_FAT32) {
            fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
            if (vol && fatfs_unlink(vol, rel)) {
                pagecache_invalidate_file(midx, rel);
                if (!g_mounts[midx].block_backed || vfs_flush_block_mount(&g_mounts[midx]) >= 0)
                    rc = 0;
            }
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_rename(const char *oldpath, const char *newpath) {
    if (!oldpath || !newpath) return -1;
    char old_abs[256];
    char new_abs[256];
    vfs_resolve_path(oldpath, old_abs, sizeof(old_abs));
    vfs_resolve_path(newpath, new_abs, sizeof(new_abs));
    if (!vfs_check_path_cap(old_abs, YAM_PERM_WRITE | YAM_PERM_DESTROY, NULL)) return -1;
    if (!vfs_check_path_cap(new_abs, YAM_PERM_WRITE, NULL)) return -1;
    if (strcmp(old_abs, "/") == 0 || strcmp(new_abs, "/") == 0) return -1;

    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *old_rel;
    const char *new_rel;
    char old_relbuf[256];
    char new_relbuf[256];
    int old_midx = vfs_find_mount(old_abs, &old_rel, old_relbuf, sizeof(old_relbuf));
    int new_midx = vfs_find_mount(new_abs, &new_rel, new_relbuf, sizeof(new_relbuf));
    int rc = -1;
    if (old_midx >= 0 && old_midx == new_midx) {
        if (g_mounts[old_midx].type == FS_RAMFS) {
            rc = ramfs_rename((ramfs_t *)g_mounts[old_midx].priv, old_rel, new_rel);
        } else if (g_mounts[old_midx].type == FS_YAMFS) {
            yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[old_midx].priv;
            vfs_yamfs_select(&g_mounts[old_midx]);
            if (yvol && yamfs_rename(yvol, old_rel, new_rel)) {
                pagecache_invalidate_file(old_midx, old_rel);
                pagecache_invalidate_file(new_midx, new_rel);
                rc = 0;
            }
        } else if (g_mounts[old_midx].type == FS_FAT32) {
            fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[old_midx].priv;
            fatfs_fileinfo_t info;
            if (vol && fatfs_lookup(vol, old_rel, &info) && !info.is_dir &&
                fatfs_rename(vol, old_rel, new_rel)) {
                pagecache_invalidate_file(old_midx, old_rel);
                pagecache_invalidate_file(new_midx, new_rel);
                if (!g_mounts[old_midx].block_backed || vfs_flush_block_mount(&g_mounts[old_midx]) >= 0)
                    rc = 0;
            }
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

static bool vfs_dir_has_native_entry(int midx, const char *abs, const char *rel,
                                     const char *ramfs_lookup, const char *name) {
    vfs_mount_t *m = &g_mounts[midx];
    if (m->type == FS_RAMFS) {
        ramfs_t *fs = (ramfs_t *)m->priv;
        vfs_dirent_t scratch;
        for (u32 i = 0; ramfs_readdir(fs, ramfs_lookup, i, &scratch) == 0; i++) {
            if (strcmp(scratch.name, name) == 0) return true;
        }
        return false;
    }
    if (m->type == FS_INITRD) {
        initrd_entry_t e;
        for (u32 i = 0; initrd_readdir_index(abs, i, &e) == 0; i++) {
            const char *base = e.name;
            for (const char *q = e.name; *q; q++) {
                if (*q == '/') base = q + 1;
            }
            if (strcmp(base, name) == 0) return true;
        }
        return false;
    }
    if (m->type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
        return vol && fatfs_dir_has_entry(vol, rel, name);
    }
    if (m->type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)m->priv;
        char full[256];
        vfs_yamfs_select(m);
        if (strcmp(rel, "/") == 0) ksnprintf(full, sizeof(full), "/%s", name);
        else                       ksnprintf(full, sizeof(full), "%s/%s", rel, name);
        yam_stat_t yst;
        return yvol && yamfs_stat(yvol, full, &yst, false);
    }
    return false;
}

static bool mount_child_unique_at(int midx, const char *abs, const char *rel,
                                  const char *ramfs_lookup, u32 index,
                                  vfs_dirent_t *out) {
    vfs_dirent_t cand;
    u32 unique_idx = 0;
    for (u32 k = 0; mount_child_at(abs, k, &cand); k++) {
        if (vfs_dir_has_native_entry(midx, abs, rel, ramfs_lookup, cand.name)) {
            continue;
        }
        if (unique_idx == index) {
            *out = cand;
            return true;
        }
        unique_idx++;
    }
    return false;
}

static int sys_readdir_unlocked(const char *pathname, u32 index, vfs_dirent_t *out) {
    if (!pathname || !out) return -1;
    memset(out, 0, sizeof(*out));
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));

    if (strcmp(abs, "/") == 0) {
        static const char *roots[] = { "bin", "dev", "etc", "home", "lib", "mnt", "opt", "proc", "tmp", "usr", "var" };
        if (index >= sizeof(roots) / sizeof(roots[0])) return -1;
        strncpy(out->name, roots[index], sizeof(out->name) - 1);
        out->is_dir = true;
        return 0;
    }

    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    if (midx < 0) return -1;
    if (g_mounts[midx].type == FS_RAMFS) {
        ramfs_t *fs = (ramfs_t *)g_mounts[midx].priv;
        vfs_dirent_t probe;
        const char *lookup = rel;
        if (ramfs_readdir(fs, rel, 0, &probe) != 0 && strcmp(rel, abs) != 0)
            lookup = abs;
        if (ramfs_readdir(fs, lookup, index, out) == 0) {
            if (vfs_is_child_mount(abs, out->name, false)) {
                out->is_dir = true;
                out->size = 0;
            }
            return 0;
        }
        u32 native_count = 0;
        vfs_dirent_t scratch;
        while (ramfs_readdir(fs, lookup, native_count, &scratch) == 0) {
            native_count++;
        }
        if (index >= native_count &&
            mount_child_unique_at(midx, abs, rel, lookup, index - native_count, out)) {
            return 0;
        }
        return -1;
    }
    if (g_mounts[midx].type == FS_INITRD) {
        /* The initrd is a flat {full path, data, size} table mounted at "/",
         * so directory listing has to be derived from the paths. */
        initrd_entry_t e;
        if (initrd_readdir_index(abs, index, &e) == 0) {
            const char *base = e.name;
            for (const char *q = e.name; *q; q++) {
                if (*q == '/') base = q + 1;
            }
            strncpy(out->name, base, sizeof(out->name) - 1);
            out->size = e.size;
            out->is_dir = e.is_dir;
            if (vfs_is_child_mount(abs, out->name, false)) {
                out->is_dir = true;
                out->size = 0;
            }
            return 0;
        }
        u32 native_count = 0;
        while (initrd_readdir_index(abs, native_count, &e) == 0) {
            native_count++;
        }
        if (index >= native_count &&
            mount_child_unique_at(midx, abs, rel, NULL, index - native_count, out)) {
            return 0;
        }
        return -1;
    }
    if (g_mounts[midx].type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
        fatfs_fileinfo_t fi;
        u32 native_count = 0;
        if (!vol) return -1;
        if (fatfs_readdir_index(vol, rel, index, &fi, &native_count) == 0) {
            strncpy(out->name, fi.name, sizeof(out->name) - 1);
            out->size = fi.file_size;
            out->is_dir = fi.is_dir;
            if (vfs_is_child_mount(abs, out->name, true)) {
                out->is_dir = true;
                out->size = 0;
            }
            return 0;
        }
        if (index >= native_count &&
            mount_child_unique_at(midx, abs, rel, NULL, index - native_count, out)) {
            return 0;
        }
        return -1;
    }
    if (g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (!yvol) return -1;
        if (yamfs_readdir(yvol, rel, index, out->name, sizeof(out->name),
                          &out->size, &out->is_dir) == 0) {
            if (vfs_is_child_mount(abs, out->name, false)) {
                out->is_dir = true;
                out->size = 0;
            }
            return 0;
        }
        u32 native_count = 0;
        char dummy[192];
        while (yamfs_readdir(yvol, rel, native_count, dummy, sizeof(dummy), NULL, NULL) == 0) {
            native_count++;
        }
        if (index >= native_count &&
            mount_child_unique_at(midx, abs, rel, NULL, index - native_count, out)) {
            return 0;
        }
        return -1;
    }
    return -1;
}

int sys_readdir(const char *pathname, u32 index, vfs_dirent_t *out) {
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    int rc = sys_readdir_unlocked(pathname, index, out);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

static int sys_stat_abs_unlocked(const char *abs, yam_stat_t *out) {
    if (!abs || !out) return -1;

    if (strcmp(abs, "/") == 0 || mount_has_child(abs)) {
        vfs_fill_stat(out, YAM_S_IFDIR | YAM_S_IRUSR | YAM_S_IWUSR | YAM_S_IXUSR, 0, 1);
        return 0;
    }
    for (int i = 0; i < g_mount_count; i++) {
        if (g_mounts[i].active && strcmp(g_mounts[i].mount_point, abs) == 0) {
            vfs_fill_stat(out, YAM_S_IFDIR | YAM_S_IRUSR | YAM_S_IWUSR | YAM_S_IXUSR, 0, (u64)(i + 2));
            return 0;
        }
    }

    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    if (midx < 0) return -1;
    vfs_mount_t *m = &g_mounts[midx];
    if (m->type == FS_RAMFS) {
        ramfs_node_t *n = ramfs_find((ramfs_t *)m->priv, rel);
        if (!n) return -1;
        vfs_fill_stat(out, n->mode ? n->mode : ((n->is_dir ? YAM_S_IFDIR | YAM_S_IXUSR : YAM_S_IFREG) | YAM_S_IRUSR | YAM_S_IWUSR),
                      (i64)n->size, (u64)(n - ((ramfs_t *)m->priv)->nodes + 1000));
        out->uid = n->uid;
        out->gid = n->gid;
        return 0;
    }
    if (m->type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)m->priv;
        vfs_yamfs_select(m);
        return (yvol && yamfs_stat(yvol, rel, out, true)) ? 0 : -1;
    }
    if (m->type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
        fatfs_fileinfo_t info;
        if (!vol || !fatfs_lookup(vol, rel, &info)) return -1;
        u32 kind = info.is_dir ? YAM_S_IFDIR | YAM_S_IXUSR : YAM_S_IFREG;
        vfs_fill_stat(out, kind | YAM_S_IRUSR | YAM_S_IWUSR, (i64)info.file_size, info.first_cluster);
        return 0;
    }
    if (m->type == FS_INITRD) {
        usize size = 0;
        void *data = initrd_lookup(rel, &size);
        if (data) {
            vfs_fill_stat(out, YAM_S_IFREG | YAM_S_IRUSR, (i64)size, 2000);
            return 0;
        }
        if (initrd_is_dir(rel)) {
            vfs_fill_stat(out, YAM_S_IFDIR | YAM_S_IRUSR | YAM_S_IXUSR, 0, 2001);
            return 0;
        }
        return -1;
    }
    if (m->type == FS_DEVFS) {
        if (!devfs_exists(rel)) return -1;
        vfs_fill_stat(out, YAM_S_IFCHR | YAM_S_IRUSR | YAM_S_IWUSR, 0, 3000);
        return 0;
    }
    if (m->type == FS_PROCFS) {
        if (!procfs_exists(rel)) return -1;
        char tmp[2048];
        isize n = procfs_read(rel, tmp, sizeof(tmp));
        vfs_fill_stat(out, YAM_S_IFREG | YAM_S_IRUSR, n > 0 ? n : 0, 4000);
        return 0;
    }
    return -1;
}

static int sys_stat_unlocked(const char *pathname, yam_stat_t *out) {
    if (!pathname || !out) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    return sys_stat_abs_unlocked(abs, out);
}

static int sys_stat_abs(const char *abs, yam_stat_t *out) {
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    int rc = sys_stat_abs_unlocked(abs, out);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_stat(const char *pathname, yam_stat_t *out) {
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    int rc = sys_stat_unlocked(pathname, out);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_lstat(const char *pathname, yam_stat_t *out) {
    if (!pathname || !out) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        int rc = (yvol && yamfs_stat(yvol, rel, out, false)) ? 0 : -1;
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    int rc = sys_stat_unlocked(pathname, out);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_fstat(int fd, yam_stat_t *out) {
    if (!out || fd < 0) return -1;
    if (fd <= 2 && !fd_get(fd)) {
        vfs_fill_stat(out, YAM_S_IFCHR | YAM_S_IRUSR | YAM_S_IWUSR, 0, (u64)(3000 + fd));
        return 0;
    }
    file_t *f = fd_get(fd);
    if (!f) return -1;
    if (f->mount_idx < 0) {
        vfs_fill_stat(out, YAM_S_IFCHR | YAM_S_IRUSR | YAM_S_IWUSR, 0, (u64)(5000 + fd));
        return 0;
    }
    return sys_stat_abs(f->path, out);
}

int sys_ftruncate(int fd, isize length) {
    if (fd < 0 || length < 0) return -1;
    file_t *f = fd_get(fd);
    if (!f || f->mount_idx < 0) return -1;
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(f->path, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0) {
        usize size = (usize)length;
        if (g_mounts[midx].type == FS_RAMFS) {
            if (ramfs_resize((ramfs_t *)g_mounts[midx].priv, rel, size)) {
                if (f->offset > size) f->offset = size;
                rc = 0;
            }
        } else if (g_mounts[midx].type == FS_YAMFS) {
            yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
            vfs_yamfs_select(&g_mounts[midx]);
            if (yvol && yamfs_truncate(yvol, rel, (u64)length) == 0) {
                pagecache_invalidate_file(midx, rel);
                if (f->offset > (usize)length) f->offset = (usize)length;
                rc = 0;
            }
        } else if (g_mounts[midx].type == FS_FAT32) {
            u8 *tmp = (u8 *)kmalloc(size ? size : 1);
            if (tmp) {
                memset(tmp, 0, size ? size : 1);
                if (size > 0) (void)vfs_do_read(midx, rel, tmp, size, 0);
                isize n = vfs_do_write(midx, rel, tmp, size);
                kfree(tmp);
                if (n >= 0 && (!g_mounts[midx].block_backed || vfs_flush_block_mount(&g_mounts[midx]) >= 0)) {
                    pagecache_invalidate_file(midx, rel);
                    if (f->offset > size) f->offset = size;
                    rc = 0;
                }
            }
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

static bool vfs_path_is_dir(const char *pathname);

int sys_mkdir(const char *pathname, u32 mode) {
    (void)mode;
    if (!pathname) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    if (!vfs_check_path_cap(abs, YAM_PERM_WRITE, NULL)) return -1;

    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    if (strcmp(abs, "/") == 0) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return 0; }
    for (int i = 0; i < g_mount_count; i++) {
        if (g_mounts[i].active && strcmp(g_mounts[i].mount_point, abs) == 0) {
            spin_unlock_irqrestore(&g_vfs_lock, vflags);
            return 0;
        }
    }
    if (vfs_path_is_dir(abs)) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return 0; }

    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    if (midx < 0) {
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        kprintf("[VFS] mkdir '%s': no mount covers it\n", abs);
        return -1;
    }

    int rc = -1;
    if (g_mounts[midx].type == FS_RAMFS) {
        ramfs_node_t *n = ramfs_create((ramfs_t *)g_mounts[midx].priv, rel, true);
        rc = n ? 0 : -1;
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        if (rc < 0) kprintf("[VFS] mkdir '%s': ramfs_create('%s') failed\n", abs, rel);
        return rc;
    }
    if (g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        rc = (yvol && yamfs_mkdir(yvol, rel, mode ? mode : 0755, 0, 0)) ? 0 : -1;
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    if (g_mounts[midx].type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
        if (vol && vol->mounted && fatfs_mkdir(vol, rel)) {
            if (!g_mounts[midx].block_backed || vfs_flush_block_mount(&g_mounts[midx]) >= 0)
                rc = 0;
        }
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        if (rc < 0) kprintf("[VFS] mkdir '%s': fatfs_mkdir('%s') failed\n", abs, rel);
        return rc;
    }
    int mtype = (int)g_mounts[midx].type;
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    kprintf("[VFS] mkdir '%s': mount type %d cannot create directories\n", abs, mtype);
    return -1;
}

static bool vfs_path_is_dir(const char *pathname) {
    if (!pathname) return false;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    if (strcmp(abs, "/") == 0 || mount_has_child(abs)) return true;
    for (int i = 0; i < g_mount_count; i++) {
        if (g_mounts[i].active && strcmp(g_mounts[i].mount_point, abs) == 0) return true;
    }
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    if (midx < 0) return false;
    if (g_mounts[midx].type == FS_RAMFS) {
        ramfs_node_t *n = ramfs_find((ramfs_t *)g_mounts[midx].priv, rel);
        return n && n->is_dir;
    }
    if (g_mounts[midx].type == FS_PROCFS) {
        const char *p = rel;
        if (p[0] == '/') p++;
        return strcmp(rel, "/") == 0 || strcmp(p, "pressure") == 0;
    }
    if (g_mounts[midx].type == FS_DEVFS) {
        return strcmp(rel, "/") == 0;
    }
    if (g_mounts[midx].type == FS_FAT32) {
        fatfs_fileinfo_t info;
        fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
        return vol && fatfs_lookup(vol, rel, &info) && info.is_dir;
    }
    if (g_mounts[midx].type == FS_YAMFS) {
        yam_stat_t yst;
        vfs_yamfs_select(&g_mounts[midx]);
        return g_mounts[midx].priv &&
               yamfs_stat((yamfs_vol_t *)g_mounts[midx].priv, rel, &yst, true) &&
               (yst.mode & YAM_S_IFMT) == YAM_S_IFDIR;
    }
    return false;
}

int sys_chdir(const char *pathname) {
    if (!pathname) return -1;
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    bool isdir = vfs_path_is_dir(pathname);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    if (!isdir) return -1;
    task_t *t = sched_current();
    if (!t) return -1;
    vfs_normalize_path(pathname, t->cwd, sizeof(t->cwd));
    return 0;
}

isize sys_getcwd(char *buf, usize size) {
    if (!buf || size == 0) return -1;
    task_t *t = sched_current();
    const char *cwd = (t && t->cwd[0]) ? t->cwd : "/";
    usize len = strlen(cwd);
    if (len + 1 > size) return -1;
    memcpy(buf, cwd, len + 1);
    return (isize)len;
}

int sys_close(int fd) {
    file_t *f = fd_detach(fd);
    if (!f) return -1;
    vfs_file_release(f);
    return 0;
}

int sys_dup(int fd) {
    bool created_stdio_file = false;
    file_t *f = fd_get_or_stdio(fd, &created_stdio_file);
    if (!f) return -1;

    int newfd = fd_alloc_from(f, fd <= 2 ? 3 : 0);
    if (newfd < 0) {
        vfs_file_release(f);
        return -1;
    }
    (void)created_stdio_file;
    return newfd;
}

int sys_dup2(int oldfd, int newfd) {
    if (newfd < 0 || (u32)newfd >= FD_MAX_LIMIT) return -1;
    if (oldfd == newfd) return fd_get(oldfd) || (oldfd >= 0 && oldfd <= 2) ? newfd : -1;

    bool created_stdio_file = false;
    file_t *f = fd_get_or_stdio(oldfd, &created_stdio_file);
    if (!f) return -1;

    if (fd_get(newfd)) sys_close(newfd);
    if (fd_install_at(f, newfd) < 0) {
        vfs_file_release(f);
        return -1;
    }
    (void)created_stdio_file;
    return newfd;
}

static int vfs_as_readpage(address_space_t *as, u64 pgoff, page_t *pg) {
    if (!as || !pg || as->mount_idx < 0 || as->mount_idx >= g_mount_count) return -1;
    vfs_mount_t *m = &g_mounts[as->mount_idx];
    void *dst = vmm_phys_to_virt(page_to_phys(pg));
    u64 off = pgoff * PAGE_SIZE;

    if (m->type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
        if (!vol || !vol->mounted) return -1;
        isize got = fatfs_read_at(vol, as->path, dst, PAGE_SIZE, (usize)off);
        return (got < 0) ? -1 : 0;
    }
    if (m->type == FS_INITRD) {
        usize sz = 0;
        void *data = initrd_lookup(as->path, &sz);
        if (!data) return -1;
        if (off < sz) {
            usize avail = sz - (usize)off;
            if (avail > PAGE_SIZE) avail = PAGE_SIZE;
            memcpy(dst, (const u8 *)data + off, avail);
        }
        return 0;
    }
    if (m->type == FS_RAMFS) {
        (void)ramfs_read((ramfs_t *)m->priv, as->path, dst, PAGE_SIZE, (usize)off);
        return 0;
    }
    if (m->type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)m->priv;
        vfs_yamfs_select(m);
        isize got = yamfs_read_at(yvol, as->path, dst, PAGE_SIZE, off);
        return (got < 0) ? -1 : 0;
    }
    return -1;
}

static int vfs_as_writepage(address_space_t *as, u64 pgoff, page_t *pg) {
    if (!as || !pg || as->mount_idx < 0 || as->mount_idx >= g_mount_count) return -1;
    vfs_mount_t *m = &g_mounts[as->mount_idx];
    if (m->type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)m->priv;
        vfs_yamfs_select(m);
        u64 off = pgoff * PAGE_SIZE;
        if (!yvol || off >= as->file_size) return 0;
        usize wlen = PAGE_SIZE;
        if (off + wlen > as->file_size) wlen = as->file_size - (usize)off;
        isize put = yamfs_write_at(yvol, as->path, vmm_phys_to_virt(page_to_phys(pg)), wlen, off, false);
        return (put < 0) ? -1 : 0;
    }
    if (m->type != FS_FAT32) return 0;

    fatfs_vol_t *vol = (fatfs_vol_t *)m->priv;
    if (!vol || !vol->mounted) return -1;
    u64 off = pgoff * PAGE_SIZE;
    if (off >= as->file_size) return 0;
    usize wlen = PAGE_SIZE;
    if (off + wlen > as->file_size) wlen = as->file_size - (usize)off;

    isize put = fatfs_write_at(vol, as->path, vmm_phys_to_virt(page_to_phys(pg)),
                               wlen, (usize)off);
    if (put < 0) return -1;
    if (m->block_backed && m->block_dev && m->block_dev->flush) {
        m->block_dev->flush(m->block_dev);
    }
    return 0;
}

file_t *vfs_file_get_for_mmap(int fd, address_space_t **as_out) {
    if (as_out) *as_out = NULL;
    file_t *f = fd_get_ref(fd);
    if (!f) return NULL;
    if (f->mount_idx < 0 || !f->path[0]) {
        vfs_file_release(f);
        return NULL;
    }

    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(f->path, &rel, relbuf, sizeof(relbuf));
    if (midx < 0 ||
        (g_mounts[midx].type != FS_FAT32 &&
         g_mounts[midx].type != FS_INITRD &&
         g_mounts[midx].type != FS_RAMFS &&
         g_mounts[midx].type != FS_YAMFS)) {
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        vfs_file_release(f);
        return NULL;
    }

    yam_stat_t st;
    usize fsz = 0;
    if (sys_stat_abs_unlocked(f->path, &st) == 0 && st.size >= 0) {
        fsz = (usize)st.size;
    }
    address_space_t *as = pagecache_get_file_as(midx, rel,
                                                vfs_as_readpage, vfs_as_writepage, fsz);
    spin_unlock_irqrestore(&g_vfs_lock, vflags);

    if (!as) {
        vfs_file_release(f);
        return NULL;
    }
    if (as_out) *as_out = as;
    return f;
}

static isize vfs_read_at_offset(file_t *f, int fd, void *buf, usize count,
                                  usize *off_inout, bool advance_off) {
    if (!f || !off_inout) return -1;
    if (!vfs_check_fd_cap(f, fd, YAM_PERM_READ)) return -1;
    if (f->fops && f->fops->read) return f->fops->read(f, buf, count);

    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(f->path, &rel, relbuf, sizeof(relbuf));
    if (midx >= 0 && g_mounts[midx].type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
        fatfs_fileinfo_t fi;
        if (!vol || !vol->mounted || !fatfs_lookup(vol, rel, &fi) || fi.is_dir) {
            spin_unlock_irqrestore(&g_vfs_lock, vflags);
            return -1;
        }
        usize fsz = (usize)fi.file_size;
        usize base_off = *off_inout;
        if (base_off >= fsz || count == 0) {
            spin_unlock_irqrestore(&g_vfs_lock, vflags);
            return 0;
        }
        usize want = count;
        if (base_off + want > fsz) want = fsz - base_off;
        address_space_t *as = pagecache_get_file_as(midx, rel,
                                                    vfs_as_readpage, vfs_as_writepage, fsz);
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        if (!as) return -1;

        u8 *dst = (u8 *)buf;
        usize done = 0;
        usize cur_off = base_off;
        while (done < want) {
            u64 pgoff = (u64)(cur_off >> PAGE_SHIFT);
            usize pg_off = cur_off & (PAGE_SIZE - 1);
            usize chunk = PAGE_SIZE - pg_off;
            if (chunk > (want - done)) chunk = want - done;

            bool hit = false;
            page_t *pg = pagecache_get_or_read(as, pgoff, &hit);
            if (!pg) {
                pagecache_put_as(as);
                return (done > 0) ? (isize)done : -1;
            }
            const u8 *src = (const u8 *)vmm_phys_to_virt(page_to_phys(pg));
            memcpy(dst + done, src + pg_off, chunk);
            pmm_page_unref(page_to_phys(pg));

            done += chunk;
            cur_off += chunk;
        }
        if (advance_off) *off_inout += done;
        pagecache_put_as(as);
        return (isize)done;
    }

    isize n = -1;
    if (midx >= 0) {
        n = vfs_do_read(midx, rel, buf, count, *off_inout);
        if (n > 0 && advance_off) *off_inout += (usize)n;
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return n;
}

isize sys_read(int fd, void *buf, usize count) {
    file_t *f = fd_get(fd);
    if (!f) return -1;
    return vfs_read_at_offset(f, fd, buf, count, &f->offset, true);
}

isize sys_pread64(int fd, void *buf, usize count, u64 offset) {
    file_t *f = fd_get(fd);
    if (!f) return -1;
    usize tmp_off = (usize)offset;
    return vfs_read_at_offset(f, fd, buf, count, &tmp_off, false);
}

static isize vfs_write_at_offset(file_t *f, int fd, const void *buf, usize count,
                                   usize *off_inout, bool advance_off, bool honor_append) {
    if (!f || !off_inout) return -1;
    if (!vfs_check_fd_cap(f, fd, YAM_PERM_WRITE)) return -1;
    if (f->fops && f->fops->write) return f->fops->write(f, buf, count);
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(f->path, &rel, relbuf, sizeof(relbuf));
    if (midx < 0) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
    if (honor_append && (f->flags & VFS_O_APPEND)) {
        yam_stat_t st;
        if (sys_stat_abs_unlocked(f->path, &st) == 0 && st.size >= 0) *off_inout = (usize)st.size;
    }
    isize n = -1;
    if (g_mounts[midx].type == FS_RAMFS) {
        n = ramfs_write((ramfs_t *)g_mounts[midx].priv, rel, buf, count, *off_inout);
        if (n > 0 && advance_off) *off_inout += (usize)n;
    } else if (g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        bool dio = (f->flags & VFS_O_DIRECT) != 0;
        n = yvol ? yamfs_write_at(yvol, rel, buf, count, (u64)*off_inout, dio) : -1;
        if (n > 0) {
            if (!dio) pagecache_invalidate_file(midx, rel);
            if (advance_off) *off_inout += (usize)n;
        }
    } else if (g_mounts[midx].type == FS_FAT32) {
        fatfs_vol_t *vol = (fatfs_vol_t *)g_mounts[midx].priv;
        if (vol && vol->mounted) {
            usize write_off = *off_inout;
            isize w = fatfs_write_at(vol, rel, buf, count, write_off);
            if (w >= 0 && (!g_mounts[midx].block_backed || vfs_flush_block_mount(&g_mounts[midx]) >= 0)) {
                usize new_end = write_off + (usize)w;
                address_space_t *as = pagecache_get_file_as(midx, rel,
                                                            vfs_as_readpage, vfs_as_writepage,
                                                            new_end);
                if (as) {
                    if (new_end > as->file_size) as->file_size = new_end;
                    const u8 *src = (const u8 *)buf;
                    usize done = 0;
                    while (done < (usize)w) {
                        usize cur_off = write_off + done;
                        u64 pgoff = (u64)(cur_off >> PAGE_SHIFT);
                        usize pg_off = cur_off & (PAGE_SIZE - 1);
                        usize chunk = PAGE_SIZE - pg_off;
                        if (chunk > ((usize)w - done)) chunk = (usize)w - done;
                        page_t *pg = pagecache_find_get_page(as, pgoff);
                        if (pg) {
                            u8 *dst = (u8 *)vmm_phys_to_virt(page_to_phys(pg));
                            memcpy(dst + pg_off, src + done, chunk);
                            pmm_page_unref(page_to_phys(pg));
                        }
                        done += chunk;
                    }
                    pagecache_put_as(as);
                }
                if (advance_off) *off_inout += (usize)w;
                n = w;
            }
        }
    } else {
        n = vfs_do_write(midx, rel, buf, count);
        if (n > 0 && advance_off) *off_inout += (usize)n;
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return n;
}

isize sys_write(int fd, const void *buf, usize count) {
    file_t *f = fd_get(fd);
    if (!f) {
        /* fd 1 and 2 are stdout/stderr — write to framebuffer + serial console */
        if (fd == 1 || fd == 2) {
            extern void fb_puts_user(const char *s, usize len);
            if (!buf && count > 0) return -1;
            const char *ubuf = (const char *)buf;
            char kbuf[256];
            bool smap = (read_cr4() & CR4_SMAP) != 0;
            usize done = 0;
            while (done < count) {
                usize chunk = count - done;
                if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
                if (smap) __asm__ volatile("stac" ::: "memory");
                for (usize i = 0; i < chunk; i++) kbuf[i] = ubuf[done + i];
                if (smap) __asm__ volatile("clac" ::: "memory");
                fb_puts_user(kbuf, chunk);
                serial_write_raw_n(kbuf, chunk);
                done += chunk;
            }
            return (isize)count;
        }
        return -1;
    }
    return vfs_write_at_offset(f, fd, buf, count, &f->offset, true, true);
}

isize sys_pwrite64(int fd, const void *buf, usize count, u64 offset) {
    file_t *f = fd_get(fd);
    if (!f) return -1;
    usize tmp_off = (usize)offset;
    return vfs_write_at_offset(f, fd, buf, count, &tmp_off, false, false);
}

isize sys_lseek(int fd, isize offset, int whence) {
    file_t *f = fd_get(fd);
    if (!f) return -1;
    isize base = 0;
    if (whence == 0) {
        base = 0;
    } else if (whence == 1) {
        base = (isize)f->offset;
    } else if (whence == 2) {
        yam_stat_t st;
        if (sys_fstat(fd, &st) < 0) return -1;
        base = (isize)st.size;
    } else {
        return -1;
    }
    isize next = base + offset;
    if (next < 0) return -1;
    f->offset = (usize)next;
    return next;
}

/* ---- VFS Init ---- */

void vfs_init(void) {
    kprintf_color(0xFF00DDFF, "[VFS] Initializing Virtual File System...\n");
    memset(g_mounts, 0, sizeof(g_mounts));
    g_mount_count = 0;

    /* Initialize and mount initrd as root */
    initrd_init();
    ramfs_init(&g_ramfs_tmp);
    ramfs_init(&g_ramfs_var);
    ramfs_init(&g_ramfs_usr_local);
    ramfs_init(&g_ramfs_opt);
    ramfs_init(&g_ramfs_home);
    ramfs_init(&g_ramfs_mnt);

    ramfs_mkdir_p(&g_ramfs_var, "/cache/yamos/downloads");
    ramfs_mkdir_p(&g_ramfs_var, "/cache/yamos/ypkg");
    ramfs_mkdir_p(&g_ramfs_var, "/lib/yamos/packages");
    ramfs_mkdir_p(&g_ramfs_var, "/log");
    ramfs_mkdir_p(&g_ramfs_usr_local, "/bin");
    ramfs_mkdir_p(&g_ramfs_usr_local, "/lib");
    ramfs_mkdir_p(&g_ramfs_usr_local, "/share");
    ramfs_mkdir_p(&g_ramfs_opt, "/yamos/packages");
    ramfs_mkdir_p(&g_ramfs_home, "/root");
    ramfs_mkdir_p(&g_ramfs_home, "/guest");

    vfs_mount("initrd", "/", "initrd");
    vfs_mount("devfs",  "/dev",  "devfs");
    vfs_mount("procfs", "/proc", "procfs");
    vfs_mount((const char *)&g_ramfs_tmp, "/tmp", "ramfs");
    vfs_mount((const char *)&g_ramfs_var, "/var", "ramfs");
    vfs_mount((const char *)&g_ramfs_usr_local, "/usr/local", "ramfs");
    vfs_mount((const char *)&g_ramfs_opt, "/opt", "ramfs");
    vfs_mount((const char *)&g_ramfs_home, "/home", "ramfs");
    vfs_mount((const char *)&g_ramfs_mnt, "/mnt", "ramfs");
    vfs_mount_block_devices();

    /* Register in YamGraph */
    yam_node_id_t vfs_node = yamgraph_node_create(YAM_NODE_NAMESPACE, "fs", NULL);
    yamgraph_edge_link(0, vfs_node, YAM_EDGE_OWNS, YAM_PERM_ALL);

    kprintf_color(0xFF00FF88, "[VFS] Ready: %d mount points active\n", g_mount_count);
}

/* ---- Phase 6: POSIX Semantics (Locks, Symlinks, Hardlinks, Perms, Sync, Xattrs) & YamFS Ctl ---- */

static bool vfs_file_identity(file_t *f, int *midx_out, u64 *ino_out, i64 *sz_out) {
    if (!f || f->mount_idx < 0 || !f->path[0]) return false;
    yam_stat_t st;
    if (sys_stat_abs(f->path, &st) < 0) return false;
    if (midx_out) *midx_out = f->mount_idx;
    if (ino_out)  *ino_out  = st.ino;
    if (sz_out)   *sz_out   = st.size;
    return true;
}

static bool vfs_range_overlaps(i64 s1, i64 e1, i64 s2, i64 e2) {
    return s1 <= e2 && s2 <= e1;
}

static int vfs_apply_lock_locked(int midx, u64 ino, u64 pid, file_t *owner_file,
                                 bool is_flock, i16 ltype, i64 start, i64 end,
                                 bool blocking, yam_flock_t *getlk_out) {
    for (;;) {
        u64 lf = spin_lock_irqsave(&g_flock_lock);
        if (ltype == YAM_F_UNLCK) {
            for (u32 i = 0; i < VFS_MAX_FLOCKS; i++) {
                vfs_lock_entry_t *e = &g_flocks[i];
                if (!e->used || e->midx != midx || e->ino != ino || e->is_flock != is_flock) continue;
                bool same_owner = is_flock ? (e->owner_file == owner_file) : (e->pid == pid);
                if (same_owner && vfs_range_overlaps(e->start, e->end, start, end)) {
                    memset(e, 0, sizeof(*e));
                }
            }
            spin_unlock_irqrestore(&g_flock_lock, lf);
            return 0;
        }

        vfs_lock_entry_t *conflict = NULL;
        for (u32 i = 0; i < VFS_MAX_FLOCKS; i++) {
            vfs_lock_entry_t *e = &g_flocks[i];
            if (!e->used || e->midx != midx || e->ino != ino || e->is_flock != is_flock) continue;
            bool same_owner = is_flock ? (e->owner_file == owner_file) : (e->pid == pid);
            if (same_owner) continue;
            if (!vfs_range_overlaps(e->start, e->end, start, end)) continue;
            if (ltype == YAM_F_WRLCK || e->type == YAM_F_WRLCK) {
                conflict = e;
                break;
            }
        }

        if (getlk_out) {
            if (conflict) {
                getlk_out->l_type  = conflict->type;
                getlk_out->l_start = conflict->start;
                getlk_out->l_len   = (conflict->end == 0x7FFFFFFFFFFFFFFFLL) ? 0 : (conflict->end - conflict->start + 1);
                getlk_out->l_pid   = (i64)conflict->pid;
            } else {
                getlk_out->l_type = YAM_F_UNLCK;
            }
            spin_unlock_irqrestore(&g_flock_lock, lf);
            return 0;
        }

        if (!conflict) {
            int slot = -1;
            for (u32 i = 0; i < VFS_MAX_FLOCKS; i++) {
                vfs_lock_entry_t *e = &g_flocks[i];
                bool same_owner = (e->is_flock == is_flock) &&
                                  (is_flock ? (e->owner_file == owner_file) : (e->pid == pid));
                if (e->used && e->midx == midx && e->ino == ino && same_owner &&
                    e->start == start && e->end == end) {
                    slot = (int)i;
                    break;
                }
                if (!e->used && slot < 0) slot = (int)i;
            }
            if (slot < 0) {
                spin_unlock_irqrestore(&g_flock_lock, lf);
                return -1;
            }
            g_flocks[slot].used       = true;
            g_flocks[slot].is_flock   = is_flock;
            g_flocks[slot].type       = ltype;
            g_flocks[slot].midx       = midx;
            g_flocks[slot].ino        = ino;
            g_flocks[slot].pid        = pid;
            g_flocks[slot].owner_file = owner_file;
            g_flocks[slot].start      = start;
            g_flocks[slot].end        = end;
            spin_unlock_irqrestore(&g_flock_lock, lf);
            return 0;
        }

        spin_unlock_irqrestore(&g_flock_lock, lf);
        if (!blocking) return -1;
        task_t *cur = sched_current();
        if (cur && __atomic_load_n(&cur->pending_kill, __ATOMIC_ACQUIRE)) return -1;
        sched_yield();
    }
}

int sys_flock(int fd, int operation) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -1;
    int midx = -1;
    u64 ino = 0;
    if (!vfs_file_identity(f, &midx, &ino, NULL)) {
        vfs_file_release(f);
        return -1;
    }
    bool blocking = (operation & YAM_LOCK_NB) == 0;
    int op = operation & ~YAM_LOCK_NB;
    i16 ltype = YAM_F_UNLCK;
    if (op == YAM_LOCK_SH) ltype = YAM_F_RDLCK;
    else if (op == YAM_LOCK_EX) ltype = YAM_F_WRLCK;
    else if (op == YAM_LOCK_UN) ltype = YAM_F_UNLCK;
    else { vfs_file_release(f); return -1; }

    task_t *cur = sched_current();
    u64 pid = cur ? cur->id : 0;
    int rc = vfs_apply_lock_locked(midx, ino, pid, f, true, ltype, 0, 0x7FFFFFFFFFFFFFFFLL, blocking, NULL);
    vfs_file_release(f);
    return rc;
}

int vfs_fcntl_flock(int fd, int cmd, yam_flock_t *fl) {
    if (!fl) return -1;
    file_t *f = fd_get_ref(fd);
    if (!f) return -1;
    int midx = -1;
    u64 ino = 0;
    i64 sz = 0;
    if (!vfs_file_identity(f, &midx, &ino, &sz)) {
        vfs_file_release(f);
        return -1;
    }
    i64 base = 0;
    if (fl->l_whence == 0) base = 0;
    else if (fl->l_whence == 1) base = (i64)f->offset;
    else if (fl->l_whence == 2) base = sz;
    else { vfs_file_release(f); return -1; }

    i64 start = base + fl->l_start;
    if (start < 0) { vfs_file_release(f); return -1; }
    i64 end = (fl->l_len == 0) ? 0x7FFFFFFFFFFFFFFFLL : (start + fl->l_len - 1);
    if (end < start) { vfs_file_release(f); return -1; }

    task_t *cur = sched_current();
    u64 pid = cur ? cur->id : 0;
    bool blocking = (cmd == YAM_F_SETLKW);
    yam_flock_t *get_out = (cmd == YAM_F_GETLK) ? fl : NULL;
    int rc = vfs_apply_lock_locked(midx, ino, pid, f, false, fl->l_type, start, end, blocking, get_out);
    vfs_file_release(f);
    return rc;
}

int sys_symlink(const char *target, const char *linkpath) {
    if (!target || !linkpath || !*target) return -1;
    char abs[256];
    vfs_resolve_path(linkpath, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (yvol && yamfs_symlink(yvol, target, rel, 0, 0)) rc = 0;
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

isize sys_readlink(const char *pathname, char *buf, usize bufsiz) {
    if (!pathname || !buf || bufsiz == 0) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    isize rc = -1;
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (yvol) rc = yamfs_readlink(yvol, rel, buf, bufsiz);
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_link(const char *oldpath, const char *newpath) {
    if (!oldpath || !newpath) return -1;
    char old_abs[256], new_abs[256];
    vfs_resolve_path(oldpath, old_abs, sizeof(old_abs));
    vfs_resolve_path(newpath, new_abs, sizeof(new_abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *old_rel, *new_rel;
    char orb[256], nrb[256];
    int om = vfs_find_mount(old_abs, &old_rel, orb, sizeof(orb));
    int nm = vfs_find_mount(new_abs, &new_rel, nrb, sizeof(nrb));
    int rc = -1;
    if (om >= 0 && om == nm && g_mounts[om].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[om].priv;
        vfs_yamfs_select(&g_mounts[om]);
        if (yvol && yamfs_link(yvol, old_rel, new_rel)) rc = 0;
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_chmod(const char *pathname, u32 mode) {
    if (!pathname) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0) {
        if (g_mounts[midx].type == FS_YAMFS) {
            yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
            vfs_yamfs_select(&g_mounts[midx]);
            if (yvol && yamfs_chmod(yvol, rel, mode)) rc = 0;
        } else if (g_mounts[midx].type == FS_RAMFS) {
            ramfs_node_t *n = ramfs_find((ramfs_t *)g_mounts[midx].priv, rel);
            if (n) {
                n->mode = (n->mode & YAM_S_IFMT) | (mode & 07777u);
                rc = 0;
            }
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_chown(const char *pathname, u32 uid, u32 gid) {
    if (!pathname) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0) {
        if (g_mounts[midx].type == FS_YAMFS) {
            yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
            vfs_yamfs_select(&g_mounts[midx]);
            if (yvol && yamfs_chown(yvol, rel, uid, gid)) rc = 0;
        } else if (g_mounts[midx].type == FS_RAMFS) {
            ramfs_node_t *n = ramfs_find((ramfs_t *)g_mounts[midx].priv, rel);
            if (n) {
                if (uid != 0xFFFFFFFFu) n->uid = uid;
                if (gid != 0xFFFFFFFFu) n->gid = gid;
                rc = 0;
            }
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_fsync(int fd) {
    if (fd == -1) {
        u64 vflags = spin_lock_irqsave(&g_vfs_lock);
        for (int i = 0; i < g_mount_count; i++) {
            if (!g_mounts[i].active) continue;
            if (g_mounts[i].type == FS_YAMFS && g_mounts[i].priv) {
                vfs_yamfs_select(&g_mounts[i]);
                (void)yamfs_sync((yamfs_vol_t *)g_mounts[i].priv);
            } else if (g_mounts[i].type == FS_FAT32 && g_mounts[i].block_backed) {
                (void)vfs_flush_block_mount(&g_mounts[i]);
            }
        }
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return 0;
    }
    file_t *f = fd_get(fd);
    if (!f || f->mount_idx < 0) return -1;
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(f->path, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0) {
        if (g_mounts[midx].type == FS_YAMFS && g_mounts[midx].priv) {
            vfs_yamfs_select(&g_mounts[midx]);
            rc = yamfs_sync((yamfs_vol_t *)g_mounts[midx].priv);
        } else if (g_mounts[midx].type == FS_FAT32) {
            rc = vfs_flush_block_mount(&g_mounts[midx]);
        } else {
            rc = 0;
        }
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_fdatasync(int fd) {
    return sys_fsync(fd);
}

int sys_setxattr(const char *pathname, const char *name, const void *val, usize size, int flags) {
    (void)flags;
    if (!pathname || !name) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (yvol) rc = yamfs_setxattr(yvol, rel, name, val, size);
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

isize sys_getxattr(const char *pathname, const char *name, void *val, usize size) {
    if (!pathname || !name) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    isize rc = -1;
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (yvol) rc = yamfs_getxattr(yvol, rel, name, val, size);
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

isize sys_listxattr(const char *pathname, char *list, usize size) {
    if (!pathname) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    isize rc = -1;
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (yvol) rc = yamfs_listxattr(yvol, rel, list, size);
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

int sys_removexattr(const char *pathname, const char *name) {
    if (!pathname || !name) return -1;
    char abs[256];
    vfs_resolve_path(pathname, abs, sizeof(abs));
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);
    const char *rel;
    char relbuf[256];
    int midx = vfs_find_mount(abs, &rel, relbuf, sizeof(relbuf));
    int rc = -1;
    if (midx >= 0 && g_mounts[midx].type == FS_YAMFS) {
        yamfs_vol_t *yvol = (yamfs_vol_t *)g_mounts[midx].priv;
        vfs_yamfs_select(&g_mounts[midx]);
        if (yvol) rc = yamfs_removexattr(yvol, rel, name);
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return rc;
}

static vfs_mount_t *vfs_find_yamfs_mount_by_hint(const char *vol_hint) {
    if (vol_hint && vol_hint[0]) {
        for (int i = 0; i < g_mount_count; i++) {
            if (!g_mounts[i].active || g_mounts[i].type != FS_YAMFS) continue;
            if (strcmp(g_mounts[i].mount_point, vol_hint) == 0 ||
                (g_mounts[i].block_dev && strcmp(g_mounts[i].block_dev->name, vol_hint) == 0)) {
                return &g_mounts[i];
            }
        }
    }
    return g_primary_yamfs_mount;
}

i64 sys_yamfs_ctl(u32 op, yamfs_ctl_arg_t *arg, void *extra, usize extra_len) {
    if (!arg) return -1;
    u64 vflags = spin_lock_irqsave(&g_vfs_lock);

    if (op == YAMFS_CTL_MKFS) {
        block_device_t *dev = arg->volume[0] ? block_find(arg->volume) : NULL;
        if (!dev) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
        const char *mp = arg->name[0] ? arg->name : NULL;
        char mp_buf[64];
        if (!mp) {
            ksnprintf(mp_buf, sizeof(mp_buf), "/mnt/%s", dev->name);
            mp = mp_buf;
        }
        for (int i = 0; i < g_mount_count; i++) {
            if (g_mounts[i].active && strcmp(g_mounts[i].mount_point, mp) == 0) {
                g_mounts[i].active = false;
            }
        }
        bool ok = yamfs_format(dev, 0, dev->sector_count) &&
                  vfs_mount_yamfs_block(dev, 0, dev->sector_count, mp, -1, NULL);
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return ok ? 0 : -1;
    }

    vfs_mount_t *m = vfs_find_yamfs_mount_by_hint(arg->volume);
    if (!m || !m->priv) { spin_unlock_irqrestore(&g_vfs_lock, vflags); return -1; }
    yamfs_vol_t *yvol = (yamfs_vol_t *)m->priv;
    vfs_yamfs_select(m);

    if (op == YAMFS_CTL_INFO) {
        yamfs_info_t info;
        yamfs_get_info(yvol, &info);
        arg->gen             = info.gen;
        arg->total_blocks    = info.total_blocks;
        arg->free_blocks     = info.free_blocks;
        arg->root_tree_block = info.root_tree_block;
        arg->crc_errors      = info.crc_errors;
        arg->lz4_saved_bytes = info.lz4_saved_bytes;
        arg->snap_count      = info.snap_count;
        arg->active_sb_slot  = info.active_sb_slot;
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return 0;
    }
    if (op == YAMFS_CTL_SNAP_CREATE) {
        int rc = yamfs_snapshot_create(yvol, arg->name);
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    if (op == YAMFS_CTL_SNAP_CLONE) {
        int rc = yamfs_snapshot_clone(yvol, arg->name, arg->name2);
        if (rc == 0) {
            int sidx = yamfs_find_snap(yvol, arg->name2);
            if (sidx >= 0) {
                char mp[128];
                ksnprintf(mp, sizeof(mp), "/mnt/%s", arg->name2);
                (void)vfs_mount_yamfs_block(m->block_dev, m->block_start_lba,
                                            m->block_sector_count, mp, sidx, yvol);
            }
        }
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    if (op == YAMFS_CTL_SNAP_ROLLBACK) {
        int rc = yamfs_snapshot_rollback(yvol, arg->name);
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    if (op == YAMFS_CTL_SNAP_LIST) {
        int max = (int)(extra_len / sizeof(yamfs_snap_entry_t));
        int n = (extra && max > 0) ? yamfs_snapshot_list(yvol, (yamfs_snap_entry_t *)extra, max) : 0;
        arg->snap_count = (u32)n;
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return n;
    }
    if (op == YAMFS_CTL_SCRUB) {
        u64 checked = 0, errs = 0;
        int rc = yamfs_scrub(yvol, &checked, &errs);
        arg->uarg1 = checked;
        arg->uarg2 = errs;
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    if (op == YAMFS_CTL_CORRUPT_TEST) {
        int rc = yamfs_corrupt_extent_for_test(yvol, arg->name, arg->uarg1);
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    if (op == YAMFS_CTL_SYNC) {
        int rc = yamfs_sync(yvol);
        spin_unlock_irqrestore(&g_vfs_lock, vflags);
        return rc;
    }
    spin_unlock_irqrestore(&g_vfs_lock, vflags);
    return -1;
}
