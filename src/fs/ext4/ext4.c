/* ============================================================================
 * YamKernel — ext4 + JBD2 filesystem driver (Phase 8 t3)
 * ============================================================================
 * Extent-based ext4 reader/writer with a JBD2 journal for crash-safe metadata
 * and data writes.  Supports directories, regular files, fast/slow symlinks,
 * in-inode and external xattrs, POSIX mode/uid/gid, and journal replay on
 * mount.  Images are validated with host `e2fsck -fn` in the Phase 8 gate.
 * ============================================================================ */
#include "ext4.h"
#include <nexus/panic.h>
#include <nexus/errno.h>
#include "../../cpu/tsc.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"
#include "../../lib/spinlock.h"
#include "../../mem/heap.h"
#include "../../drivers/block/block.h"
#include "../../fs/vfs.h"

#define EXT4_MAGIC              0xEF53u
#define EXT4_ROOT_INO           2u
#define EXT4_EXTENTS_FL         0x00080000u
#define EXT4_EXT_MAGIC          0xF30Au
#define EXT4_XATTR_MAGIC        0xEA020000u
#define EXT4_JBD2_MAGIC         0xC03B3998u
#define EXT4_JBD2_DESCRIPTOR    1u
#define EXT4_JBD2_COMMIT        2u
#define EXT4_JBD2_SUPER_V1      3u
#define EXT4_JBD2_SUPER_V2      4u
#define EXT4_JBD2_FLAG_ESCAPE   0x1u
#define EXT4_JBD2_FLAG_LAST_TAG 0x8u

#define EXT4_FEATURE_COMPAT_HAS_JOURNAL  0x0004u
#define EXT4_FEATURE_INCOMPAT_FILETYPE   0x0002u
#define EXT4_FEATURE_INCOMPAT_RECOVER    0x0004u
#define EXT4_FEATURE_INCOMPAT_EXTENTS    0x0040u
#define EXT4_FEATURE_INCOMPAT_64BIT      0x0080u
#define EXT4_FEATURE_INCOMPAT_FLEX_BG    0x0200u
#define EXT4_FEATURE_RO_COMPAT_SPARSE    0x0001u
#define EXT4_FEATURE_RO_COMPAT_GDT_CSUM  0x0010u
#define EXT4_FEATURE_RO_COMPAT_QUOTA     0x0100u
#define EXT4_FEATURE_RO_COMPAT_BIGALLOC  0x0200u
#define EXT4_FEATURE_RO_COMPAT_CSUM      0x0400u

#define EXT4_TXN_MAX 128

typedef struct {
    u64 blk;
    u8 *data;
} ext4_txn_ent_t;

struct ext4_vol {
    block_device_t *dev;
    u64 part_start_lba;
    u64 part_sectors;
    u32 block_size;
    u32 sectors_per_block;
    u64 dev_blocks;
    u64 blocks_count;
    u64 free_blocks;
    u64 inodes_count;
    u64 free_inodes;
    u32 inodes_per_group;
    u32 blocks_per_group;
    u32 first_data_block;
    u32 inode_size;
    u32 desc_size;
    u32 group_count;
    u32 feature_compat;
    u32 feature_incompat;
    u32 feature_ro_compat;
    u32 journal_inum;
    bool has_journal;
    bool journal_active;
    bool rw;
    bool mounted;
    u32 sb_block;
    u32 sb_off;
    u32 gdt_start;
    u32 gdt_bytes;
    u8 *sb_buf;
    u8 *gdt;
    u64 *jmap;
    u32 jmaxlen;
    u32 jfirst;
    u32 journal_seq;
    u32 alloc_group_hint;
    ext4_txn_ent_t txn[EXT4_TXN_MAX];
    u32 txn_count;
    u64 files;
    u64 dirs;
    u64 bytes_written;
    u64 bytes_read;
    u64 journal_txns;
    u64 journal_replays;
    u64 extents_read;
    u64 xattrs_read;
    char mount_point[64];
    spinlock_t lock;
};

#define EXT4_MAX_MOUNTS 8
static struct {
    ext4_vol_t *vol;
    char mount_point[64];
} g_ext4_mounts[EXT4_MAX_MOUNTS];
static spinlock_t g_ext4_reg_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VFS, "ext4_reg");

/* ---- little/big endian helpers ------------------------------------------ */

static inline u16 rd16(const u8 *p) { u16 v; memcpy(&v, p, 2); return v; }
static inline u32 rd32(const u8 *p) { u32 v; memcpy(&v, p, 4); return v; }
static inline void wr16(u8 *p, u16 v) { memcpy(p, &v, 2); }
static inline void wr32(u8 *p, u32 v) { memcpy(p, &v, 4); }
static inline u16 be16(const u8 *p) { u16 v; memcpy(&v, p, 2); return __builtin_bswap16(v); }
static inline u32 be32(const u8 *p) { u32 v; memcpy(&v, p, 4); return __builtin_bswap32(v); }
static inline void put_be16(u8 *p, u16 v) { v = __builtin_bswap16(v); memcpy(p, &v, 2); }
static inline void put_be32(u8 *p, u32 v) { v = __builtin_bswap32(v); memcpy(p, &v, 4); }

static u32 ext4_now(void) {
    return (u32)(clock_monotonic_ns() / 1000000000ULL);
}

/* ---- raw block I/O ------------------------------------------------------ */

static int ext4_raw_read(ext4_vol_t *v, u64 blk, void *buf) {
    if (!v || !v->dev || !v->dev->read) return -1;
    if (blk >= v->dev_blocks) return -1;
    u64 lba = v->part_start_lba + blk * v->sectors_per_block;
    return v->dev->read(v->dev, lba, v->sectors_per_block, buf) == 0 ? 0 : -1;
}

static int ext4_raw_write(ext4_vol_t *v, u64 blk, const void *buf) {
    if (!v || !v->dev || !v->dev->write) return -1;
    if (blk >= v->dev_blocks) return -1;
    u64 lba = v->part_start_lba + blk * v->sectors_per_block;
    return v->dev->write(v->dev, lba, v->sectors_per_block, buf) == 0 ? 0 : -1;
}

static void ext4_flush_dev(ext4_vol_t *v) {
    if (v && v->dev && v->dev->flush) (void)v->dev->flush(v->dev);
}

static ext4_txn_ent_t *ext4_txn_find(ext4_vol_t *v, u64 blk) {
    for (u32 i = 0; i < v->txn_count; i++) {
        if (v->txn[i].blk == blk) return &v->txn[i];
    }
    return NULL;
}

static int ext4_commit(ext4_vol_t *v);

/* Read a block, seeing uncommitted transaction data first. */
static int ext4_bread(ext4_vol_t *v, u64 blk, void *buf) {
    ext4_txn_ent_t *e = ext4_txn_find(v, blk);
    if (e) { memcpy(buf, e->data, v->block_size); return 0; }
    return ext4_raw_read(v, blk, buf);
}

/* Write a block: through the JBD2 journal when active, else directly. */
static int ext4_bwrite(ext4_vol_t *v, u64 blk, const void *buf) {
    if (!v || !v->rw) return -1;
    if (blk >= v->blocks_count && blk != v->sb_block) return -1;
    if (!v->journal_active) return ext4_raw_write(v, blk, buf);
    ext4_txn_ent_t *e = ext4_txn_find(v, blk);
    if (e) {
        memcpy(e->data, buf, v->block_size);
        return 0;
    }
    if (v->txn_count >= EXT4_TXN_MAX) {
        if (ext4_commit(v) != 0) return -1;
    }
    u8 *copy = (u8 *)kmalloc(v->block_size);
    if (!copy) return -1;
    memcpy(copy, buf, v->block_size);
    v->txn[v->txn_count].blk = blk;
    v->txn[v->txn_count].data = copy;
    v->txn_count++;
    return 0;
}

/* ---- JBD2 journal ------------------------------------------------------- */

static int ext4_jwrite_block(ext4_vol_t *v, u32 jblk, const void *buf) {
    if (!v->jmap || jblk >= v->jmaxlen) return -1;
    return ext4_raw_write(v, v->jmap[jblk], buf);
}

static int ext4_jread_block(ext4_vol_t *v, u32 jblk, void *buf) {
    if (!v->jmap || jblk >= v->jmaxlen) return -1;
    return ext4_raw_read(v, v->jmap[jblk], buf);
}

static void ext4_commit_free_txn(ext4_vol_t *v) {
    for (u32 i = 0; i < v->txn_count; i++) {
        if (v->txn[i].data) kfree(v->txn[i].data);
        v->txn[i].data = NULL;
        v->txn[i].blk = 0;
    }
    v->txn_count = 0;
}

/* Flush the pending transaction through the JBD2 journal:
 *   1. descriptor + data + commit blocks written to the journal log
 *   2. journal superblock updated (s_sequence, s_start = first)
 *   3. checkpoint: blocks written to their final locations
 *   4. journal superblock reset (s_start = 0, s_sequence = seq + 1) */
static int ext4_commit(ext4_vol_t *v) {
    if (v->txn_count == 0) return 0;
    if (!v->rw) return -1;
    if (!v->journal_active) {
        for (u32 i = 0; i < v->txn_count; i++) {
            if (ext4_raw_write(v, v->txn[i].blk, v->txn[i].data) != 0) {
                ext4_commit_free_txn(v);
                return -1;
            }
        }
        ext4_flush_dev(v);
        ext4_commit_free_txn(v);
        return 0;
    }

    u32 bs = v->block_size;
    u32 n = v->txn_count;
    if (v->jfirst + n + 2 > v->jmaxlen) {
        /* Journal too small for one batch: checkpoint directly. */
        for (u32 i = 0; i < n; i++) {
            if (ext4_raw_write(v, v->txn[i].blk, v->txn[i].data) != 0) {
                ext4_commit_free_txn(v);
                return -1;
            }
        }
        ext4_flush_dev(v);
        ext4_commit_free_txn(v);
        return 0;
    }

    u8 *jb = (u8 *)kmalloc(bs);
    u8 *cb = (u8 *)kmalloc(bs);
    u8 *jsb = (u8 *)kmalloc(bs);
    if (!jb || !cb || !jsb) {
        if (jb) kfree(jb);
        if (cb) kfree(cb);
        if (jsb) kfree(jsb);
        return -1;
    }
    if (ext4_jread_block(v, 0, jsb) != 0) {
        kfree(jb); kfree(cb); kfree(jsb);
        return -1;
    }
    u32 seq = v->journal_seq + 1;
    u32 jstart = v->jfirst;

    memset(jb, 0, bs);
    put_be32(jb + 0, EXT4_JBD2_MAGIC);
    put_be32(jb + 4, EXT4_JBD2_DESCRIPTOR);
    put_be32(jb + 8, seq);
    u32 off = 12;
    for (u32 i = 0; i < n; i++) {
        if (off + 8 > bs) break;
        put_be32(jb + off, (u32)v->txn[i].blk);
        put_be16(jb + off + 4, 0);
        put_be16(jb + off + 6, (i == n - 1) ? EXT4_JBD2_FLAG_LAST_TAG : 0);
        off += 8;
    }
    bool ok = ext4_jwrite_block(v, jstart, jb) == 0;
    for (u32 i = 0; ok && i < n; i++) {
        ok = ext4_jwrite_block(v, jstart + 1 + i, v->txn[i].data) == 0;
    }
    if (ok) {
        memset(cb, 0, bs);
        put_be32(cb + 0, EXT4_JBD2_MAGIC);
        put_be32(cb + 4, EXT4_JBD2_COMMIT);
        put_be32(cb + 8, seq);
        ok = ext4_jwrite_block(v, jstart + 1 + n, cb) == 0;
    }
    if (ok) {
        /* Journal superblock: sequence = seq, start = jstart. */
        put_be32(jsb + 24, seq);
        put_be32(jsb + 28, jstart);
        ok = ext4_jwrite_block(v, 0, jsb) == 0;
    }
    if (ok) {
        ext4_flush_dev(v);
        /* Checkpoint all blocks to their final locations. */
        for (u32 i = 0; i < n; i++) {
            if (ext4_raw_write(v, v->txn[i].blk, v->txn[i].data) != 0) {
                ok = false;
                break;
            }
        }
        ext4_flush_dev(v);
    }
    if (ok) {
        put_be32(jsb + 24, seq + 1);
        put_be32(jsb + 28, 0);
        if (ext4_jwrite_block(v, 0, jsb) != 0) ok = false;
        ext4_flush_dev(v);
    }
    kfree(jb);
    kfree(cb);
    kfree(jsb);
    if (!ok) return -1;
    v->journal_seq = seq;
    v->journal_txns++;
    ext4_commit_free_txn(v);
    return 0;
}

static u32 ext4_jtag_bytes(u32 incompat) {
    if (incompat & 0x10u) return 16; /* CSUM_V3 */
    if (incompat & 0x2u) return 12;  /* 64BIT */
    return 8;
}

/* Replay committed transactions from the journal starting at s_start. */
static int ext4_journal_replay(ext4_vol_t *v, u32 incompat) {
    u32 bs = v->block_size;
    u8 *buf = (u8 *)kmalloc(bs);
    u8 *jsb = (u8 *)kmalloc(bs);
    if (!buf || !jsb) {
        if (buf) kfree(buf);
        if (jsb) kfree(jsb);
        return -1;
    }
    if (ext4_jread_block(v, 0, jsb) != 0) {
        kfree(buf); kfree(jsb);
        return -1;
    }
    u32 seq = be32(jsb + 24);
    u32 start = be32(jsb + 28);
    u32 tag_sz = ext4_jtag_bytes(incompat);
    u32 replayed = 0;
    u32 p = start;
    u32 guard = 0;
    while (p < v->jmaxlen && guard++ < v->jmaxlen) {
        if (ext4_jread_block(v, p, buf) != 0) break;
        if (be32(buf) != EXT4_JBD2_MAGIC || be32(buf + 4) != EXT4_JBD2_DESCRIPTOR) break;
        if (be32(buf + 8) != seq) break;
        u32 data = p + 1;
        u32 off = 12;
        u32 nblocks = 0;
        bool last = false;
        while (off + tag_sz <= bs && !last) {
            u32 blocknr = be32(buf + off);
            u16 flags = (tag_sz == 16) ? (u16)(be32(buf + off + 4) & 0xFFFFu)
                                       : be16(buf + off + 6);
            if (tag_sz == 12) blocknr |= (u32)be16(buf + off + 8) << 0; /* low 32 only */
            if (blocknr < v->dev_blocks && data + nblocks < v->jmaxlen) {
                if (ext4_jread_block(v, data + nblocks, jsb) == 0) {
                    const u8 *src = jsb;
                    if (flags & EXT4_JBD2_FLAG_ESCAPE) {
                        src = jsb + 4;
                    }
                    u8 *tmp = (u8 *)kmalloc(bs);
                    if (tmp) {
                        memset(tmp, 0, bs);
                        if (flags & EXT4_JBD2_FLAG_ESCAPE)
                            memcpy(tmp, src, bs - 4);
                        else
                            memcpy(tmp, src, bs);
                        (void)ext4_raw_write(v, blocknr, tmp);
                        kfree(tmp);
                    }
                }
            }
            nblocks++;
            if (flags & EXT4_JBD2_FLAG_LAST_TAG) last = true;
            off += tag_sz;
        }
        u32 cpos = data + nblocks;
        if (cpos >= v->jmaxlen) break;
        if (ext4_jread_block(v, cpos, buf) != 0) break;
        if (be32(buf) != EXT4_JBD2_MAGIC || be32(buf + 4) != EXT4_JBD2_COMMIT ||
            be32(buf + 8) != seq) break;
        replayed++;
        seq++;
        p = cpos + 1;
    }
    ext4_flush_dev(v);
    put_be32(jsb + 24, seq);
    put_be32(jsb + 28, 0);
    (void)ext4_jwrite_block(v, 0, jsb);
    ext4_flush_dev(v);
    v->journal_seq = seq;
    v->journal_replays += replayed;
    kfree(buf);
    kfree(jsb);
    return 0;
}

/* ---- superblock / group descriptors ------------------------------------ */

static u8 *ext4_sb(ext4_vol_t *v) { return v->sb_buf + v->sb_off; }

static u64 ext4_gd_u64(const u8 *gd, u32 lo_off, u32 hi_off, bool is64) {
    u64 val = rd32(gd + lo_off);
    if (is64 && hi_off) val |= (u64)rd32(gd + hi_off) << 32;
    return val;
}

static bool ext4_is64(const ext4_vol_t *v) {
    return (v->feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
}

static u8 *ext4_gd_ptr(ext4_vol_t *v, u32 group) {
    if (group >= v->group_count) return NULL;
    return v->gdt + (u64)group * v->desc_size;
}

static u64 ext4_gd_block_bitmap(ext4_vol_t *v, u32 g) {
    u8 *gd = ext4_gd_ptr(v, g);
    if (!gd) return 0;
    return ext4_gd_u64(gd, 0, 32, ext4_is64(v));
}
static u64 ext4_gd_inode_bitmap(ext4_vol_t *v, u32 g) {
    u8 *gd = ext4_gd_ptr(v, g);
    if (!gd) return 0;
    return ext4_gd_u64(gd, 4, 36, ext4_is64(v));
}
static u64 ext4_gd_inode_table(ext4_vol_t *v, u32 g) {
    u8 *gd = ext4_gd_ptr(v, g);
    if (!gd) return 0;
    return ext4_gd_u64(gd, 8, 40, ext4_is64(v));
}

static int ext4_gd_sync(ext4_vol_t *v, u32 g) {
    u8 *gd = ext4_gd_ptr(v, g);
    if (!gd) return -1;
    u64 byte_off = (u64)g * v->desc_size;
    u64 blk_idx = byte_off / v->block_size;
    u64 blk = (u64)v->gdt_start + blk_idx;
    return ext4_bwrite(v, blk, v->gdt + blk_idx * v->block_size);
}

static int ext4_sb_write(ext4_vol_t *v) {
    u8 *sb = ext4_sb(v);
    wr32(sb + 12, (u32)v->free_blocks);
    wr32(sb + 16, (u32)v->free_inodes);
    wr32(sb + 48, ext4_now());
    if (ext4_is64(v)) wr32(sb + 344, (u32)(v->free_blocks >> 32));
    return ext4_bwrite(v, v->sb_block, v->sb_buf);
}

/* ---- inode access ------------------------------------------------------- */


static u64 ext4_ino_size64(const u8 *ibuf) {
    u32 mode = rd16(ibuf);
    u64 lo = rd32(ibuf + 4);
    if ((mode & 0xF000u) == 0x8000u) {
        return lo | ((u64)rd32(ibuf + 108) << 32);
    }
    return lo;
}

static void ext4_ino_set_size(u8 *ibuf, u64 size) {
    u32 mode = rd16(ibuf);
    wr32(ibuf + 4, (u32)size);
    if ((mode & 0xF000u) == 0x8000u) wr32(ibuf + 108, (u32)(size >> 32));
}

static int ext4_inode_read(ext4_vol_t *v, u32 ino, u8 *ibuf) {
    if (!v || ino == 0 || ino > v->inodes_count) return -1;
    u32 g = (ino - 1) / v->inodes_per_group;
    u32 idx = (ino - 1) % v->inodes_per_group;
    u64 itable = ext4_gd_inode_table(v, g);
    if (!itable) return -1;
    u64 byte_off = (u64)idx * v->inode_size;
    u64 blk = itable + byte_off / v->block_size;
    u32 off = (u32)(byte_off % v->block_size);
    u8 *blkbuf = (u8 *)kmalloc(v->block_size);
    if (!blkbuf) return -1;
    int rc = ext4_bread(v, blk, blkbuf);
    if (rc == 0) memcpy(ibuf, blkbuf + off, v->inode_size);
    kfree(blkbuf);
    return rc;
}

static int ext4_inode_write(ext4_vol_t *v, u32 ino, const u8 *ibuf) {
    if (!v || ino == 0 || ino > v->inodes_count) return -1;
    if (!v->rw) return -1;
    u32 g = (ino - 1) / v->inodes_per_group;
    u32 idx = (ino - 1) % v->inodes_per_group;
    u64 itable = ext4_gd_inode_table(v, g);
    if (!itable) return -1;
    u64 byte_off = (u64)idx * v->inode_size;
    u64 blk = itable + byte_off / v->block_size;
    u32 off = (u32)(byte_off % v->block_size);
    u8 *blkbuf = (u8 *)kmalloc(v->block_size);
    if (!blkbuf) return -1;
    int rc = ext4_bread(v, blk, blkbuf);
    if (rc == 0) {
        memcpy(blkbuf + off, ibuf, v->inode_size);
        rc = ext4_bwrite(v, blk, blkbuf);
    }
    kfree(blkbuf);
    return rc;
}

static void ext4_fill_stat(ext4_vol_t *v, u32 ino, const u8 *ibuf, yam_stat_t *out) {
    memset(out, 0, sizeof(*out));
    out->dev = v->dev ? (u64)(uintptr_t)v->dev : 0;
    out->ino = ino;
    out->mode = rd16(ibuf);
    out->nlink = rd16(ibuf + 26);
    out->uid = (u32)rd16(ibuf + 2) | ((u32)rd16(ibuf + 120) << 16);
    out->gid = (u32)rd16(ibuf + 24) | ((u32)rd16(ibuf + 122) << 16);
    out->size = (i64)ext4_ino_size64(ibuf);
    out->blksize = (i64)v->block_size;
    out->blocks = (i64)rd32(ibuf + 28);
    out->atime = rd32(ibuf + 8);
    out->ctime = rd32(ibuf + 12);
    out->mtime = rd32(ibuf + 16);
}

/* ---- extent tree mapping ------------------------------------------------ */

static int ext4_extent_walk(ext4_vol_t *v, const u8 *hdr, u32 lblk, u64 *pblk, int level) {
    if (level > 5) return -1;
    if (rd16(hdr) != EXT4_EXT_MAGIC) return 0;
    u32 depth = rd16(hdr + 6);
    u32 entries = rd16(hdr + 2);
    u32 max_entries = (v->block_size - 12u) / 12u;
    if (depth == 0) {
        if (entries > max_entries) entries = max_entries;
        for (u32 i = 0; i < entries; i++) {
            const u8 *e = hdr + 12 + i * 12;
            u32 eb = rd32(e);
            u32 raw = rd16(e + 4);
            bool uninit = raw > 32768u;
            u32 len = uninit ? raw - 32768u : raw;
            if (lblk >= eb && lblk < eb + len) {
                if (uninit) return 0;
                u64 start = ((u64)rd16(e + 6) << 32) | rd32(e + 8);
                *pblk = start + (lblk - eb);
                return 1;
            }
        }
        return 0;
    }
    if (depth > 1) {
        /* General descent for deeper trees. */
        u32 best = 0;
        bool found = false;
        for (u32 i = 0; i < entries && i < max_entries; i++) {
            const u8 *ix = hdr + 12 + i * 12;
            if (rd32(ix) <= lblk) { best = i; found = true; }
        }
        if (!found) return 0;
        const u8 *ix = hdr + 12 + best * 12;
        u64 child = ((u64)rd16(ix + 8) << 32) | rd32(ix + 4);
        u8 *blk = (u8 *)kmalloc(v->block_size);
        if (!blk) return -1;
        int rc = ext4_bread(v, child, blk);
        if (rc == 0) rc = ext4_extent_walk(v, blk, lblk, pblk, level + 1);
        kfree(blk);
        return rc;
    }
    /* depth == 1: pick the index covering lblk */
    u32 best = 0;
    bool found = false;
    for (u32 i = 0; i < entries && i < 4; i++) {
        const u8 *ix = hdr + 12 + i * 12;
        if (rd32(ix) <= lblk) { best = i; found = true; }
    }
    if (!found) return 0;
    const u8 *ix = hdr + 12 + best * 12;
    u64 child = ((u64)rd16(ix + 8) << 32) | rd32(ix + 4);
    u8 *blk = (u8 *)kmalloc(v->block_size);
    if (!blk) return -1;
    int rc = ext4_bread(v, child, blk);
    if (rc == 0) rc = ext4_extent_walk(v, blk, lblk, pblk, level + 1);
    kfree(blk);
    return rc;
}

static int ext4_map_lblk(ext4_vol_t *v, const u8 *ibuf, u32 lblk, u64 *pblk) {
    u32 flags = rd32(ibuf + 32);
    if (flags & EXT4_EXTENTS_FL) {
        int rc = ext4_extent_walk(v, ibuf + 40, lblk, pblk, 0);
        if (rc == 1) v->extents_read++;
        return rc;
    }
    /* Legacy block map: direct + single + double indirect. */
    const u8 *iob = ibuf + 40;
    if (lblk < 12) {
        u32 p = rd32(iob + lblk * 4);
        if (!p) return 0;
        *pblk = p;
        return 1;
    }
    u32 ppb = v->block_size / 4;
    u32 idx = lblk - 12;
    if (idx < ppb) {
        u32 ind = rd32(iob + 12 * 4);
        if (!ind) return 0;
        u8 *blk = (u8 *)kmalloc(v->block_size);
        if (!blk) return -1;
        int rc = ext4_bread(v, ind, blk);
        if (rc == 0) {
            u32 p = rd32(blk + idx * 4);
            if (!p) rc = 0; else { *pblk = p; rc = 1; }
        }
        kfree(blk);
        return rc;
    }
    idx -= ppb;
    if (idx < ppb * ppb) {
        u32 dind = rd32(iob + 13 * 4);
        if (!dind) return 0;
        u8 *blk = (u8 *)kmalloc(v->block_size);
        u8 *blk2 = (u8 *)kmalloc(v->block_size);
        if (!blk || !blk2) { if (blk) kfree(blk); if (blk2) kfree(blk2); return -1; }
        int rc = ext4_bread(v, dind, blk);
        if (rc == 0) {
            u32 ind = rd32(blk + (idx / ppb) * 4);
            if (!ind) rc = 0;
            else {
                rc = ext4_bread(v, ind, blk2);
                if (rc == 0) {
                    u32 p = rd32(blk2 + (idx % ppb) * 4);
                    if (!p) rc = 0; else { *pblk = p; rc = 1; }
                }
            }
        }
        kfree(blk);
        kfree(blk2);
        return rc;
    }
    return 0;
}

/* ---- allocation --------------------------------------------------------- */

static u64 ext4_alloc_block(ext4_vol_t *v) {
    if (!v->rw || v->free_blocks == 0) return 0;
    u8 *bm = (u8 *)kmalloc(v->block_size);
    if (!bm) return 0;
    for (u32 pass = 0; pass < 2; pass++) {
        u32 gstart = (pass == 0) ? (v->alloc_group_hint % v->group_count) : 0;
        u32 gend   = (pass == 0) ? v->group_count : (v->alloc_group_hint % v->group_count);
        for (u32 g = gstart; g < gend; g++) {
            u8 *gd = ext4_gd_ptr(v, g);
            if (!gd) continue;
            u16 gfree = rd16(gd + 12);
            if (gfree == 0) continue;
            u64 bmp_blk = ext4_gd_block_bitmap(v, g);
            if (!bmp_blk || ext4_bread(v, bmp_blk, bm) != 0) continue;
            u64 group_base = (u64)v->first_data_block + (u64)g * v->blocks_per_group;
            u32 limit = v->blocks_per_group;
            if (group_base + limit > v->blocks_count) limit = (u32)(v->blocks_count - group_base);
            for (u32 b = 0; b < limit; b++) {
                if (bm[b >> 3] & (u8)(1u << (b & 7u))) continue;
                bm[b >> 3] |= (u8)(1u << (b & 7u));
                if (ext4_bwrite(v, bmp_blk, bm) != 0) break;
                wr16(gd + 12, (u16)(gfree - 1));
                if (v->free_blocks > 0) v->free_blocks--;
                (void)ext4_gd_sync(v, g);
                v->alloc_group_hint = g;
                kfree(bm);
                return group_base + b;
            }
        }
    }
    kfree(bm);
    return 0;
}

static void ext4_free_block(ext4_vol_t *v, u64 blk) {
    if (!v->rw || blk < v->first_data_block || blk >= v->blocks_count) return;
    u64 rel = blk - v->first_data_block;
    u32 g = (u32)(rel / v->blocks_per_group);
    u32 b = (u32)(rel % v->blocks_per_group);
    if (g >= v->group_count) return;
    u64 bmp_blk = ext4_gd_block_bitmap(v, g);
    if (!bmp_blk) return;
    u8 *bm = (u8 *)kmalloc(v->block_size);
    if (!bm) return;
    if (ext4_bread(v, bmp_blk, bm) == 0) {
        if (bm[b >> 3] & (u8)(1u << (b & 7u))) {
            bm[b >> 3] &= (u8)~(1u << (b & 7u));
            if (ext4_bwrite(v, bmp_blk, bm) == 0) {
                u8 *gd = ext4_gd_ptr(v, g);
                if (gd) {
                    wr16(gd + 12, (u16)(rd16(gd + 12) + 1));
                    (void)ext4_gd_sync(v, g);
                }
                v->free_blocks++;
            }
        }
    }
    kfree(bm);
}

static u32 ext4_alloc_inode(ext4_vol_t *v) {
    if (!v->rw || v->free_inodes == 0) return 0;
    u8 *bm = (u8 *)kmalloc(v->block_size);
    if (!bm) return 0;
    for (u32 g = 0; g < v->group_count; g++) {
        u8 *gd = ext4_gd_ptr(v, g);
        if (!gd) continue;
        u16 gfree = rd16(gd + 14);
        if (gfree == 0) continue;
        u64 bmp_blk = ext4_gd_inode_bitmap(v, g);
        if (!bmp_blk || ext4_bread(v, bmp_blk, bm) != 0) continue;
        u32 limit = v->inodes_per_group;
        for (u32 b = 0; b < limit; b++) {
            if (bm[b >> 3] & (u8)(1u << (b & 7u))) continue;
            u32 ino = g * v->inodes_per_group + b + 1;
            if (ino < 11 && ino != 2) continue; /* reserved inodes */
            if (ino < 11) continue;
            bm[b >> 3] |= (u8)(1u << (b & 7u));
            if (ext4_bwrite(v, bmp_blk, bm) != 0) break;
            wr16(gd + 14, (u16)(gfree - 1));
            if (v->free_inodes > 0) v->free_inodes--;
            (void)ext4_gd_sync(v, g);
            kfree(bm);
            return ino;
        }
    }
    kfree(bm);
    return 0;
}

static void ext4_free_inode_num(ext4_vol_t *v, u32 ino) {
    if (!v->rw || ino < 12 || ino > v->inodes_count) return;
    u32 g = (ino - 1) / v->inodes_per_group;
    u32 b = (ino - 1) % v->inodes_per_group;
    u64 bmp_blk = ext4_gd_inode_bitmap(v, g);
    if (!bmp_blk) return;
    u8 *bm = (u8 *)kmalloc(v->block_size);
    if (!bm) return;
    if (ext4_bread(v, bmp_blk, bm) == 0) {
        if (bm[b >> 3] & (u8)(1u << (b & 7u))) {
            bm[b >> 3] &= (u8)~(1u << (b & 7u));
            if (ext4_bwrite(v, bmp_blk, bm) == 0) {
                u8 *gd = ext4_gd_ptr(v, g);
                if (gd) {
                    wr16(gd + 14, (u16)(rd16(gd + 14) + 1));
                    (void)ext4_gd_sync(v, g);
                }
                v->free_inodes++;
            }
        }
    }
    kfree(bm);
}

/* ---- extent insertion --------------------------------------------------- */

static void ext4_leaf_init(u8 *hdr, u32 max_entries) {
    wr16(hdr + 0, EXT4_EXT_MAGIC);
    wr16(hdr + 2, 0);
    wr16(hdr + 4, (u16)max_entries);
    wr16(hdr + 6, 0);
    wr32(hdr + 8, 0);
}

static u32 ext4_ext_len(u16 raw) { return raw > 32768u ? raw - 32768u : raw; }
static u64 ext4_ext_start(const u8 *e) {
    return ((u64)rd16(e + 6) << 32) | rd32(e + 8);
}
static void ext4_ext_set(u8 *e, u32 eb, u32 len, u64 start) {
    wr32(e, eb);
    wr16(e + 4, (u16)len);
    wr16(e + 6, (u16)(start >> 32));
    wr32(e + 8, (u32)start);
}

/* Insert (lblk, pblk) into a leaf header. Returns 0 on success, -1 if full. */
static int ext4_leaf_insert(u8 *hdr, u32 max_entries, u32 lblk, u64 pblk) {
    u32 entries = rd16(hdr + 2);
    if (entries > max_entries) return -1;
    /* Try to merge with an adjacent extent. */
    for (u32 i = 0; i < entries; i++) {
        u8 *e = hdr + 12 + i * 12;
        u32 eb = rd32(e);
        u16 raw = rd16(e + 4);
        if (raw > 32768u) continue;
        u32 len = raw;
        u64 start = ext4_ext_start(e);
        if (eb + len == lblk && start + len == pblk && len + 1 <= 32768u) {
            wr16(e + 4, (u16)(len + 1));
            return 0;
        }
        if (lblk + 1 == eb && pblk + 1 == start && len + 1 <= 32768u) {
            ext4_ext_set(e, lblk, len + 1, pblk);
            return 0;
        }
    }
    if (entries >= max_entries) return -1;
    u32 pos = entries;
    for (u32 i = 0; i < entries; i++) {
        if (rd32(hdr + 12 + i * 12) > lblk) { pos = i; break; }
    }
    if (pos < entries) {
        memmove(hdr + 12 + (pos + 1) * 12, hdr + 12 + pos * 12, (entries - pos) * 12);
    }
    ext4_ext_set(hdr + 12 + pos * 12, lblk, 1, pblk);
    wr16(hdr + 2, (u16)(entries + 1));
    return 0;
}

static int ext4_extent_add(ext4_vol_t *v, u8 *ibuf, u32 lblk, u64 pblk) {
    u8 *root = ibuf + 40;
    if (rd16(root) != EXT4_EXT_MAGIC) {
        ext4_leaf_init(root, 4);
    }
    u32 depth = rd16(root + 6);
    u32 bs = v->block_size;
    u32 leaf_max = (bs - 12u) / 12u;

    if (depth == 0) {
        if (ext4_leaf_insert(root, 4, lblk, pblk) == 0) return 0;
        /* Grow: move the 4 root extents into a leaf block, root becomes depth 1. */
        u8 *leaf = (u8 *)kmalloc(bs);
        if (!leaf) return -1;
        memset(leaf, 0, bs);
        ext4_leaf_init(leaf, leaf_max);
        u32 n = rd16(root + 2);
        if (n > 4) n = 4;
        memcpy(leaf + 12, root + 12, n * 12);
        wr16(leaf + 2, (u16)n);
        u64 nb = ext4_alloc_block(v);
        if (!nb) { kfree(leaf); return -1; }
        u32 first_eb = rd32(leaf + 12);
        if (ext4_leaf_insert(leaf, leaf_max, lblk, pblk) != 0) {
            /* Split the leaf. */
            u64 nb2 = ext4_alloc_block(v);
            if (!nb2) { kfree(leaf); return -1; }
            u8 *leaf2 = (u8 *)kmalloc(bs);
            if (!leaf2) { kfree(leaf); return -1; }
            memset(leaf2, 0, bs);
            ext4_leaf_init(leaf2, leaf_max);
            u32 half = n / 2;
            u32 move = n - half;
            memcpy(leaf2 + 12, leaf + 12 + half * 12, move * 12);
            wr16(leaf2 + 2, (u16)move);
            wr16(leaf + 2, (u16)half);
            u32 first2 = rd32(leaf2 + 12);
            int irc = (lblk >= first2) ? ext4_leaf_insert(leaf2, leaf_max, lblk, pblk)
                                       : ext4_leaf_insert(leaf, leaf_max, lblk, pblk);
            if (irc != 0) { kfree(leaf); kfree(leaf2); return -1; }
            if (ext4_bwrite(v, nb2, leaf2) != 0 || ext4_bwrite(v, nb, leaf) != 0) {
                kfree(leaf); kfree(leaf2); return -1;
            }
            kfree(leaf2);
            /* Build depth-1 root with two indexes. */
            ext4_leaf_init(root, 4);
            wr16(root + 6, 1);
            u8 *ix0 = root + 12;
            wr32(ix0 + 0, first_eb);
            wr32(ix0 + 4, (u32)nb);
            wr16(ix0 + 8, (u16)(nb >> 32));
            wr16(ix0 + 10, 0);
            u8 *ix1 = root + 24;
            wr32(ix1 + 0, first2);
            wr32(ix1 + 4, (u32)nb2);
            wr16(ix1 + 8, (u16)(nb2 >> 32));
            wr16(ix1 + 10, 0);
            wr16(root + 2, 2);
            kfree(leaf);
            return 0;
        }
        if (ext4_bwrite(v, nb, leaf) != 0) { kfree(leaf); return -1; }
        kfree(leaf);
        ext4_leaf_init(root, 4);
        wr16(root + 6, 1);
        u8 *ix = root + 12;
        wr32(ix + 0, first_eb);
        wr32(ix + 4, (u32)nb);
        wr16(ix + 8, (u16)(nb >> 32));
        wr16(ix + 10, 0);
        wr16(root + 2, 1);
        return 0;
    }

    if (depth == 1) {
        u32 entries = rd16(root + 2);
        if (entries == 0 || entries > 4) return -1;
        u32 idx = 0;
        for (u32 i = 1; i < entries; i++) {
            if (rd32(root + 12 + i * 12) <= lblk) idx = i;
        }
        u8 *ix = root + 12 + idx * 12;
        u64 child = ((u64)rd16(ix + 8) << 32) | rd32(ix + 4);
        u8 *leaf = (u8 *)kmalloc(bs);
        if (!leaf) return -1;
        if (ext4_bread(v, child, leaf) != 0) { kfree(leaf); return -1; }
        if (ext4_leaf_insert(leaf, leaf_max, lblk, pblk) == 0) {
            int rc = ext4_bwrite(v, child, leaf);
            kfree(leaf);
            return rc;
        }
        /* Leaf full: split it into two leaves and add an index. */
        if (entries >= 4) { kfree(leaf); return -1; }
        u64 nb2 = ext4_alloc_block(v);
        if (!nb2) { kfree(leaf); return -1; }
        u8 *leaf2 = (u8 *)kmalloc(bs);
        if (!leaf2) { kfree(leaf); return -1; }
        memset(leaf2, 0, bs);
        ext4_leaf_init(leaf2, leaf_max);
        u32 n = rd16(leaf + 2);
        if (n > leaf_max) n = leaf_max;
        u32 half = n / 2;
        u32 move = n - half;
        memcpy(leaf2 + 12, leaf + 12 + half * 12, move * 12);
        wr16(leaf2 + 2, (u16)move);
        wr16(leaf + 2, (u16)half);
        u32 first2 = rd32(leaf2 + 12);
        int irc = (lblk >= first2) ? ext4_leaf_insert(leaf2, leaf_max, lblk, pblk)
                                   : ext4_leaf_insert(leaf, leaf_max, lblk, pblk);
        if (irc != 0) { kfree(leaf); kfree(leaf2); return -1; }
        if (ext4_bwrite(v, child, leaf) != 0 || ext4_bwrite(v, nb2, leaf2) != 0) {
            kfree(leaf); kfree(leaf2); return -1;
        }
        kfree(leaf);
        kfree(leaf2);
        /* Shift root indexes to make room after idx. */
        memmove(root + 12 + (idx + 2) * 12, root + 12 + (idx + 1) * 12,
                (entries - idx - 1) * 12);
        u8 *nix = root + 12 + (idx + 1) * 12;
        wr32(nix + 0, first2);
        wr32(nix + 4, (u32)nb2);
        wr16(nix + 8, (u16)(nb2 >> 32));
        wr16(nix + 10, 0);
        wr16(root + 2, (u16)(entries + 1));
        return 0;
    }
    return -1;
}

/* ---- extent tree freeing / truncation ---------------------------------- */

static void ext4_extent_free_all(ext4_vol_t *v, u8 *hdr, u32 depth) {
    if (rd16(hdr) != EXT4_EXT_MAGIC) return;
    u32 entries = rd16(hdr + 2);
    u32 max_entries = (v->block_size - 12u) / 12u;
    if (entries > max_entries) entries = max_entries;
    if (depth == 0) {
        for (u32 i = 0; i < entries; i++) {
            u8 *e = hdr + 12 + i * 12;
            u32 len = ext4_ext_len(rd16(e + 4));
            u64 start = ext4_ext_start(e);
            for (u32 k = 0; k < len; k++) ext4_free_block(v, start + k);
        }
    } else {
        for (u32 i = 0; i < entries; i++) {
            u8 *ix = hdr + 12 + i * 12;
            u64 child = ((u64)rd16(ix + 8) << 32) | rd32(ix + 4);
            u8 *blk = (u8 *)kmalloc(v->block_size);
            if (!blk) continue;
            if (ext4_bread(v, child, blk) == 0) {
                ext4_extent_free_all(v, blk, depth - 1);
            }
            kfree(blk);
            ext4_free_block(v, child);
        }
    }
}

/* Free blocks with logical index >= nblk; returns number of blocks freed. */
static u32 ext4_extent_truncate(ext4_vol_t *v, u8 *hdr, u32 nblk, u32 depth) {
    if (rd16(hdr) != EXT4_EXT_MAGIC) return 0;
    u32 entries = rd16(hdr + 2);
    u32 max_entries = (v->block_size - 12u) / 12u;
    if (entries > max_entries) entries = max_entries;
    if (depth == 0) {
        u32 kept = 0, freed = 0;
        for (u32 i = 0; i < entries; i++) {
            u8 *e = hdr + 12 + i * 12;
            u32 eb = rd32(e);
            u32 len = ext4_ext_len(rd16(e + 4));
            u64 start = ext4_ext_start(e);
            if (eb >= nblk) {
                for (u32 k = 0; k < len; k++) ext4_free_block(v, start + k);
                freed += len;
                continue;
            }
            if (eb + len > nblk) {
                u32 keep = nblk - eb;
                for (u32 k = keep; k < len; k++) ext4_free_block(v, start + k);
                freed += len - keep;
                wr16(e + 4, (u16)keep);
                len = keep;
            }
            if (kept != i) {
                memmove(hdr + 12 + kept * 12, e, 12);
            }
            kept++;
        }
        wr16(hdr + 2, (u16)kept);
        return freed;
    }
    if (depth == 1) {
        u32 kept = 0, freed = 0;
        for (u32 i = 0; i < entries; i++) {
            u8 *ix = hdr + 12 + i * 12;
            u64 child = ((u64)rd16(ix + 8) << 32) | rd32(ix + 4);
            u8 *blk = (u8 *)kmalloc(v->block_size);
            if (!blk) continue;
            u32 sub_freed = 0;
            if (ext4_bread(v, child, blk) == 0) {
                sub_freed = ext4_extent_truncate(v, blk, nblk, depth - 1);
                if (rd16(blk + 2) == 0) {
                    ext4_free_block(v, child);
                } else {
                    (void)ext4_bwrite(v, child, blk);
                }
            }
            freed += sub_freed;
            if (rd16(blk + 2) != 0) {
                if (kept != i) memmove(hdr + 12 + kept * 12, ix, 12);
                kept++;
            }
            kfree(blk);
        }
        wr16(hdr + 2, (u16)kept);
        return freed;
    }
    return 0;
}

/* ---- directory helpers -------------------------------------------------- */

static u32 ext4_dirent_len(u8 name_len) {
    return (8u + name_len + 3u) & ~3u;
}

static void ext4_put_dirent(u8 *p, u32 ino, u16 rec_len, const char *name, u8 ftype) {
    u8 nlen = (u8)strlen(name);
    wr32(p, ino);
    wr16(p + 4, rec_len);
    p[6] = nlen;
    p[7] = ftype;
    memcpy(p + 8, name, nlen);
}

static bool ext4_dir_lookup(ext4_vol_t *v, u32 dir_ino, const u8 *dibuf,
                            const char *name, u32 *ino_out, u8 *ftype_out) {
    (void)dir_ino;
    u32 bs = v->block_size;
    u64 dsize = ext4_ino_size64(dibuf);
    if (dsize == 0) return false;
    u32 nblk = (u32)((dsize + bs - 1) / bs);
    usize nlen = strlen(name);
    u8 *blk = (u8 *)kmalloc(bs);
    if (!blk) return false;
    bool found = false;
    for (u32 lb = 0; lb < nblk && !found; lb++) {
        u64 pblk = 0;
        if (ext4_map_lblk(v, dibuf, lb, &pblk) != 1) continue;
        if (ext4_bread(v, pblk, blk) != 0) continue;
        u32 pos = 0;
        while (pos + 8 <= bs) {
            u32 ino = rd32(blk + pos);
            u16 rec = rd16(blk + pos + 4);
            if (rec < 8 || pos + rec > bs) break;
            if (ino != 0) {
                u8 elen = blk[pos + 6];
                if (elen <= rec - 8 && elen == nlen &&
                    memcmp(blk + pos + 8, name, nlen) == 0) {
                    if (ino_out) *ino_out = ino;
                    if (ftype_out) *ftype_out = blk[pos + 7];
                    found = true;
                    break;
                }
            }
            pos += rec;
        }
    }
    kfree(blk);
    return found;
}

/* Add a directory entry; updates dibuf (size, blocks, extent root) in memory. */
static bool ext4_dir_add(ext4_vol_t *v, u32 dir_ino, u8 *dibuf,
                         const char *name, u32 child_ino, u8 ftype) {
    (void)dir_ino;
    u32 bs = v->block_size;
    usize nlen_full = strlen(name);
    if (nlen_full == 0 || nlen_full > 255) return false;
    u8 nlen = (u8)nlen_full;
    u16 need = (u16)ext4_dirent_len(nlen);
    u64 dsize = ext4_ino_size64(dibuf);
    u32 nblk = (u32)(dsize / bs);
    u8 *blk = (u8 *)kmalloc(bs);
    if (!blk) return false;

    for (u32 lb = 0; lb < nblk; lb++) {
        u64 pblk = 0;
        if (ext4_map_lblk(v, dibuf, lb, &pblk) != 1) continue;
        if (ext4_bread(v, pblk, blk) != 0) continue;
        u32 pos = 0;
        while (pos + 8 <= bs) {
            u32 ino = rd32(blk + pos);
            u16 rec = rd16(blk + pos + 4);
            if (rec < 8 || pos + rec > bs) break;
            if (ino == 0) {
                if (rec >= need) {
                    ext4_put_dirent(blk + pos, child_ino, rec, name, ftype);
                    bool ok = ext4_bwrite(v, pblk, blk) == 0;
                    kfree(blk);
                    return ok;
                }
            } else {
                u8 elen = blk[pos + 6];
                u16 actual = (u16)ext4_dirent_len(elen);
                if (actual < 8 || actual > rec) actual = rec;
                if (rec - actual >= need) {
                    wr16(blk + pos + 4, actual);
                    u32 npos = pos + actual;
                    ext4_put_dirent(blk + npos, child_ino, (u16)(rec - actual), name, ftype);
                    bool ok = ext4_bwrite(v, pblk, blk) == 0;
                    kfree(blk);
                    return ok;
                }
            }
            pos += rec;
        }
    }
    /* No space: allocate a new directory block. */
    u64 pblk = ext4_alloc_block(v);
    if (!pblk) { kfree(blk); return false; }
    memset(blk, 0, bs);
    ext4_put_dirent(blk, child_ino, (u16)bs, name, ftype);
    if (ext4_bwrite(v, pblk, blk) != 0) { kfree(blk); return false; }
    kfree(blk);
    u32 lblk = (u32)nblk;
    if (ext4_extent_add(v, dibuf, lblk, pblk) != 0) return false;
    ext4_ino_set_size(dibuf, dsize + bs);
    wr32(dibuf + 28, rd32(dibuf + 28) + v->sectors_per_block);
    return true;
}

static bool ext4_dir_remove(ext4_vol_t *v, u8 *dibuf, const char *name) {
    u32 bs = v->block_size;
    u64 dsize = ext4_ino_size64(dibuf);
    u32 nblk = (u32)((dsize + bs - 1) / bs);
    usize nlen = strlen(name);
    u8 *blk = (u8 *)kmalloc(bs);
    if (!blk) return false;
    bool removed = false;
    for (u32 lb = 0; lb < nblk && !removed; lb++) {
        u64 pblk = 0;
        if (ext4_map_lblk(v, dibuf, lb, &pblk) != 1) continue;
        if (ext4_bread(v, pblk, blk) != 0) continue;
        u32 pos = 0, prev = 0;
        while (pos + 8 <= bs) {
            u32 ino = rd32(blk + pos);
            u16 rec = rd16(blk + pos + 4);
            if (rec < 8 || pos + rec > bs) break;
            if (ino != 0) {
                u8 elen = blk[pos + 6];
                if (elen <= rec - 8 && elen == nlen &&
                    memcmp(blk + pos + 8, name, nlen) == 0) {
                    if (pos == 0) {
                        wr32(blk + pos, 0);
                    } else {
                        wr16(blk + prev + 4, (u16)(rd16(blk + prev + 4) + rec));
                    }
                    removed = (ext4_bwrite(v, pblk, blk) == 0);
                    break;
                }
            }
            prev = pos;
            pos += rec;
        }
    }
    kfree(blk);
    return removed;
}

/* ---- path resolution ---------------------------------------------------- */

static isize ext4_readlink_inode(ext4_vol_t *v, u32 ino, const u8 *ibuf,
                                 char *buf, usize cap);

static bool ext4_resolve_rec(ext4_vol_t *v, u32 start, const char *path,
                             bool follow_last, u32 *out, int depth) {
    if (depth > 8) return false;
    u32 cur = start;
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char comp[256];
        usize n = 0;
        while (*p && *p != '/' && n + 1 < sizeof(comp)) comp[n++] = *p++;
        comp[n] = 0;
        const char *rest = p;
        const char *q = rest;
        while (*q == '/') q++;
        bool is_last = (*q == '\0');
        if (strcmp(comp, ".") == 0) continue;
        u8 *ibuf = (u8 *)kmalloc(v->inode_size);
        if (!ibuf) return false;
        if (ext4_inode_read(v, cur, ibuf) != 0) { kfree(ibuf); return false; }
        if ((rd16(ibuf) & 0xF000u) != 0x4000u) { kfree(ibuf); return false; }
        u32 next = 0;
        u8 ft = 0;
        bool found;
        if (strcmp(comp, "..") == 0) {
            found = ext4_dir_lookup(v, cur, ibuf, "..", &next, &ft);
            if (!found) { kfree(ibuf); return false; }
        } else {
            found = ext4_dir_lookup(v, cur, ibuf, comp, &next, &ft);
        }
        kfree(ibuf);
        if (!found) return false;
        u8 *nib = (u8 *)kmalloc(v->inode_size);
        if (!nib) return false;
        if (ext4_inode_read(v, next, nib) != 0) { kfree(nib); return false; }
        if ((rd16(nib) & 0xF000u) == 0xA000u && (!is_last || follow_last)) {
            char target[512];
            isize tl = ext4_readlink_inode(v, next, nib, target, sizeof(target) - 1);
            kfree(nib);
            if (tl <= 0) return false;
            target[tl] = 0;
            if (is_last) {
                if (target[0] == '/') return ext4_resolve_rec(v, EXT4_ROOT_INO, target, true, out, depth + 1);
                return ext4_resolve_rec(v, cur, target, true, out, depth + 1);
            }
            char combined[768];
            ksnprintf(combined, sizeof(combined), "%s%s", target, rest);
            if (target[0] == '/') return ext4_resolve_rec(v, EXT4_ROOT_INO, combined, follow_last, out, depth + 1);
            return ext4_resolve_rec(v, cur, combined, follow_last, out, depth + 1);
        }
        kfree(nib);
        if (is_last) { *out = next; return true; }
        cur = next;
    }
    *out = cur;
    return true;
}

static bool ext4_resolve(ext4_vol_t *v, const char *path, bool follow_last, u32 *ino) {
    if (!v || !path || path[0] != '/') return false;
    return ext4_resolve_rec(v, EXT4_ROOT_INO, path, follow_last, ino, 0);
}

static bool ext4_split_parent(const char *path, char *parent, usize pcap,
                              char *base, usize bcap) {
    if (!path || path[0] != '/') return false;
    char tmp[512];
    usize len = strlen(path);
    if (len >= sizeof(tmp)) return false;
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = 0;
    if (len == 1) { base[0] = 0; return false; }
    usize slash = len;
    while (slash > 0 && tmp[slash - 1] != '/') slash--;
    usize blen = len - slash;
    if (blen == 0 || blen >= bcap) return false;
    memcpy(base, tmp + slash, blen + 1);
    usize plen = slash;
    while (plen > 1 && tmp[plen - 1] == '/') plen--;
    if (plen >= pcap) return false;
    if (plen == 0) { parent[0] = '/'; parent[1] = 0; }
    else { memcpy(parent, tmp, plen); parent[plen] = 0; }
    return true;
}

/* ---- inode allocation / free ------------------------------------------- */

static bool ext4_inode_init_new(ext4_vol_t *v, u32 ino, u32 mode, u32 uid, u32 gid,
                                u8 *ibuf, u16 links) {
    memset(ibuf, 0, v->inode_size);
    wr16(ibuf + 0, (u16)mode);
    wr16(ibuf + 2, (u16)uid);
    wr32(ibuf + 4, 0);
    u32 now = ext4_now();
    wr32(ibuf + 8, now);
    wr32(ibuf + 12, now);
    wr32(ibuf + 16, now);
    wr16(ibuf + 24, (u16)gid);
    wr16(ibuf + 26, links);
    wr32(ibuf + 28, 0);
    wr32(ibuf + 32, EXT4_EXTENTS_FL);
    if (v->inode_size > 128) {
        u16 extra = (u16)(v->inode_size - 128);
        if (extra > 32) extra = 32;
        wr16(ibuf + 128, extra);
    }
    ext4_leaf_init(ibuf + 40, 4);
    if (uid >> 16) wr16(ibuf + 120, (u16)(uid >> 16));
    if (gid >> 16) wr16(ibuf + 122, (u16)(gid >> 16));
    return ext4_inode_write(v, ino, ibuf) == 0;
}

static void ext4_free_inode_blocks(ext4_vol_t *v, u32 ino, u8 *ibuf) {
    u32 mode = rd16(ibuf);
    if ((mode & 0xF000u) == 0xA000u && rd32(ibuf + 28) == 0) {
        /* Fast symlink: no data blocks. */
    } else if (rd32(ibuf + 32) & EXT4_EXTENTS_FL) {
        u8 *root = ibuf + 40;
        if (rd16(root) == EXT4_EXT_MAGIC) {
            u32 depth = rd16(root + 6);
            if (depth <= 1) ext4_extent_free_all(v, root, depth);
        }
    } else {
        const u8 *iob = ibuf + 40;
        for (u32 i = 0; i < 12; i++) {
            u32 p = rd32(iob + i * 4);
            if (p) ext4_free_block(v, p);
        }
        u32 ind = rd32(iob + 12 * 4);
        if (ind) {
            u8 *blk = (u8 *)kmalloc(v->block_size);
            if (blk && ext4_bread(v, ind, blk) == 0) {
                u32 ppb = v->block_size / 4;
                for (u32 k = 0; k < ppb; k++) {
                    u32 p = rd32(blk + k * 4);
                    if (p) ext4_free_block(v, p);
                }
            }
            if (blk) kfree(blk);
            ext4_free_block(v, ind);
        }
    }
    u32 xacl = rd32(ibuf + 104);
    if (xacl) ext4_free_block(v, xacl);
    (void)ino;
    wr32(ibuf + 28, 0);
    wr32(ibuf + 4, 0);
    wr32(ibuf + 108, 0);
    wr32(ibuf + 104, 0);
}

/* ---- file data I/O ------------------------------------------------------ */

static isize ext4_file_read(ext4_vol_t *v, u8 *ibuf, void *buf, usize count, u64 offset) {
    u64 size = ext4_ino_size64(ibuf);
    if (offset >= size) return 0;
    if (offset + count > size) count = (usize)(size - offset);
    u32 bs = v->block_size;
    u8 *blk = (u8 *)kmalloc(bs);
    if (!blk) return -1;
    u8 *out = (u8 *)buf;
    usize done = 0;
    while (done < count) {
        u64 pos = offset + done;
        u32 lblk = (u32)(pos / bs);
        u32 boff = (u32)(pos % bs);
        usize chunk = count - done;
        if (chunk > bs - boff) chunk = bs - boff;
        u64 pblk = 0;
        int rc = ext4_map_lblk(v, ibuf, lblk, &pblk);
        if (rc == 1) {
            if (ext4_bread(v, pblk, blk) != 0) { kfree(blk); return -1; }
            memcpy(out + done, blk + boff, chunk);
        } else if (rc == 0) {
            memset(out + done, 0, chunk);
        } else {
            kfree(blk);
            return -1;
        }
        done += chunk;
    }
    kfree(blk);
    return (isize)done;
}

static isize ext4_file_write(ext4_vol_t *v, u32 ino, u8 *ibuf, const void *buf,
                             usize count, u64 offset) {
    if (!v->rw) return -1;
    u64 old_size = ext4_ino_size64(ibuf);
    u32 bs = v->block_size;
    u8 *blk = (u8 *)kmalloc(bs);
    if (!blk) return -1;
    const u8 *in = (const u8 *)buf;
    usize done = 0;

    /* Zero-fill a gap when writing past the current end of file. */
    if (offset > old_size) {
        u64 pos = old_size;
        while (pos < offset) {
            u32 lblk = (u32)(pos / bs);
            u32 boff = (u32)(pos % bs);
            usize chunk = (usize)(offset - pos);
            if (chunk > bs - boff) chunk = bs - boff;
            u64 pblk = 0;
            int rc = ext4_map_lblk(v, ibuf, lblk, &pblk);
            if (rc == 0) {
                pblk = ext4_alloc_block(v);
                if (!pblk) { kfree(blk); return -1; }
                memset(blk, 0, bs);
                if (ext4_bwrite(v, pblk, blk) != 0) { kfree(blk); return -1; }
                if (ext4_extent_add(v, ibuf, lblk, pblk) != 0) { kfree(blk); return -1; }
                wr32(ibuf + 28, rd32(ibuf + 28) + v->sectors_per_block);
            } else if (rc == 1) {
                if (ext4_bread(v, pblk, blk) != 0) { kfree(blk); return -1; }
                memset(blk + boff, 0, chunk);
                if (ext4_bwrite(v, pblk, blk) != 0) { kfree(blk); return -1; }
            } else {
                kfree(blk);
                return -1;
            }
            pos += chunk;
        }
    }

    while (done < count) {
        u64 pos = offset + done;
        u32 lblk = (u32)(pos / bs);
        u32 boff = (u32)(pos % bs);
        usize chunk = count - done;
        if (chunk > bs - boff) chunk = bs - boff;
        u64 pblk = 0;
        int rc = ext4_map_lblk(v, ibuf, lblk, &pblk);
        if (rc == 0) {
            pblk = ext4_alloc_block(v);
            if (!pblk) { kfree(blk); return done > 0 ? (isize)done : -1; }
            memset(blk, 0, bs);
            if (offset > old_size && pos == offset && boff > 0) {
                /* bytes before boff in this newly allocated block are gap zeros */
            }
            memcpy(blk + boff, in + done, chunk);
            if (ext4_bwrite(v, pblk, blk) != 0) { kfree(blk); return -1; }
            if (ext4_extent_add(v, ibuf, lblk, pblk) != 0) { kfree(blk); return -1; }
            wr32(ibuf + 28, rd32(ibuf + 28) + v->sectors_per_block);
        } else if (rc == 1) {
            if (ext4_bread(v, pblk, blk) != 0) { kfree(blk); return -1; }
            if (offset > old_size && pos == offset && boff > 0 && pos >= old_size) {
                /* The gap zero-fill above already handled this block. */
            }
            memcpy(blk + boff, in + done, chunk);
            if (ext4_bwrite(v, pblk, blk) != 0) { kfree(blk); return -1; }
        } else {
            kfree(blk);
            return -1;
        }
        done += chunk;
    }
    u64 new_end = offset + count;
    if (new_end > old_size) ext4_ino_set_size(ibuf, new_end);
    u32 now = ext4_now();
    wr32(ibuf + 12, now);
    wr32(ibuf + 16, now);
    (void)ino;
    if (ext4_inode_write(v, ino, ibuf) != 0) { kfree(blk); return -1; }
    kfree(blk);
    v->bytes_written += count;
    return (isize)count;
}

/* ---- symlink inode read ------------------------------------------------- */

static isize ext4_readlink_inode(ext4_vol_t *v, u32 ino, const u8 *ibuf,
                                 char *buf, usize cap) {
    (void)ino;
    if ((rd16(ibuf) & 0xF000u) != 0xA000u) return -1;
    u64 size = ext4_ino_size64(ibuf);
    if (size > cap) size = cap;
    if (rd32(ibuf + 28) == 0 && size <= 60) {
        memcpy(buf, ibuf + 40, (usize)size);
        return (isize)size;
    }
    return ext4_file_read(v, (u8 *)ibuf, buf, (usize)size, 0);
}

/* ---- xattr helpers ------------------------------------------------------ */

typedef struct {
    char name[256];
    u8 index;
    u32 value_size;
    const u8 *value;
} ext4_xa_t;

static u8 ext4_xa_index(const char *name, const char **stripped) {
    static const struct { const char *prefix; u8 index; } map[] = {
        { "user.", 1 }, { "trusted.", 4 }, { "security.", 6 }, { "system.", 7 },
    };
    for (u32 i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        usize pl = strlen(map[i].prefix);
        if (strncmp(name, map[i].prefix, pl) == 0) {
            *stripped = name + pl;
            return map[i].index;
        }
    }
    *stripped = name;
    return 0;
}

static const char *ext4_xa_prefix(u8 index) {
    switch (index) {
        case 1: return "user.";
        case 4: return "trusted.";
        case 6: return "security.";
        case 7: return "system.";
        default: return "";
    }
}

/* Parse in-inode xattrs into a list (values point into ibuf). */
static u32 ext4_xa_parse_inode(ext4_vol_t *v, u8 *ibuf, ext4_xa_t *list, u32 max) {
    if (v->inode_size <= 128) return 0;
    u16 extra = rd16(ibuf + 128);
    u32 start = 128u + extra;
    if (start + 4 > v->inode_size) return 0;
    if (rd32(ibuf + start) != EXT4_XATTR_MAGIC) return 0;
    u32 pos = start + 4;
    u32 count = 0;
    while (pos + 16 <= v->inode_size && count < max) {
        const u8 *e = ibuf + pos;
        u8 nlen = e[0];
        if (nlen == 0) break;
        u8 index = e[1];
        u16 voff = rd16(e + 2);
        u32 vsize = rd32(e + 8);
        if (pos + 16 + nlen > v->inode_size) break;
        if (start + voff + vsize > v->inode_size) break;
        memcpy(list[count].name, e + 16, nlen);
        list[count].name[nlen] = 0;
        list[count].index = index;
        list[count].value_size = vsize;
        list[count].value = ibuf + start + voff;
        count++;
        pos += 16 + ((nlen + 3u) & ~3u);
    }
    return count;
}

static bool ext4_xa_rebuild_inode(ext4_vol_t *v, u8 *ibuf, ext4_xa_t *list, u32 count,
                                  u8 **valbufs) {
    if (v->inode_size <= 128) return false;
    u16 extra = rd16(ibuf + 128);
    u32 start = 128u + extra;
    if (start + 4 > v->inode_size) return false;
    u32 region = v->inode_size - start;
    u32 entries_bytes = 4;
    for (u32 i = 0; i < count; i++) {
        entries_bytes += 16 + ((strlen(list[i].name) + 3u) & ~3u);
    }
    u32 values_bytes = 0;
    for (u32 i = 0; i < count; i++) values_bytes += (list[i].value_size + 3u) & ~3u;
    if (entries_bytes + values_bytes > region) return false;

    memset(ibuf + start, 0, region);
    wr32(ibuf + start, EXT4_XATTR_MAGIC);
    u32 epos = start + 4;
    u32 vtop = v->inode_size;
    for (u32 i = 0; i < count; i++) {
        u32 vsz = list[i].value_size;
        u32 aligned = (vsz + 3u) & ~3u;
        vtop -= aligned;
        if (valbufs && valbufs[i] && vsz > 0) memcpy(ibuf + vtop, valbufs[i], vsz);
        else if (vsz > 0 && list[i].value) memcpy(ibuf + vtop, list[i].value, vsz);
        u8 *e = ibuf + epos;
        u8 nlen = (u8)strlen(list[i].name);
        e[0] = nlen;
        e[1] = list[i].index;
        wr16(e + 2, (u16)(vtop - start));
        wr32(e + 4, 0);
        wr32(e + 8, vsz);
        wr32(e + 12, 0);
        memcpy(e + 16, list[i].name, nlen);
        epos += 16 + ((nlen + 3u) & ~3u);
    }
    return true;
}


/* ---- public operations -------------------------------------------------- */

bool ext4_is_rw(const ext4_vol_t *vol) { return vol && vol->rw; }

bool ext4_stat(ext4_vol_t *vol, const char *path, yam_stat_t *out, bool follow) {
    if (!vol || !path || !out) return false;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, follow, &ino)) return false;
    u8 *ibuf = (u8 *)kmalloc(vol->inode_size);
    if (!ibuf) return false;
    bool ok = ext4_inode_read(vol, ino, ibuf) == 0;
    if (ok) ext4_fill_stat(vol, ino, ibuf, out);
    kfree(ibuf);
    return ok;
}

int ext4_readdir(ext4_vol_t *vol, const char *path, u32 index, char *name_out,
                 usize name_cap, usize *size_out, bool *is_dir_out) {
    if (!vol || !path || !name_out) return -1;
    u32 dir_ino = 0;
    if (!ext4_resolve(vol, path, true, &dir_ino)) return -1;
    u8 *dibuf = (u8 *)kmalloc(vol->inode_size);
    if (!dibuf) return -1;
    if (ext4_inode_read(vol, dir_ino, dibuf) != 0 ||
        (rd16(dibuf) & 0xF000u) != 0x4000u) {
        kfree(dibuf);
        return -1;
    }
    u32 bs = vol->block_size;
    u64 dsize = ext4_ino_size64(dibuf);
    u32 nblk = (u32)((dsize + bs - 1) / bs);
    u8 *blk = (u8 *)kmalloc(bs);
    if (!blk) { kfree(dibuf); return -1; }
    u32 seen = 0;
    int rc = -1;
    for (u32 lb = 0; lb < nblk && rc != 0; lb++) {
        u64 pblk = 0;
        if (ext4_map_lblk(vol, dibuf, lb, &pblk) != 1) continue;
        if (ext4_bread(vol, pblk, blk) != 0) continue;
        u32 pos = 0;
        while (pos + 8 <= bs) {
            u32 ino = rd32(blk + pos);
            u16 rec = rd16(blk + pos + 4);
            if (rec < 8 || pos + rec > bs) break;
            if (ino != 0) {
                u8 elen = blk[pos + 6];
                if (elen <= rec - 8 && !(elen == 1 && blk[pos + 8] == '.') &&
                    !(elen == 2 && blk[pos + 8] == '.' && blk[pos + 9] == '.')) {
                    if (seen == index) {
                        usize clen = elen;
                        if (clen >= name_cap) clen = name_cap - 1;
                        memcpy(name_out, blk + pos + 8, clen);
                        name_out[clen] = 0;
                        bool isdir = (blk[pos + 7] == 2);
                        u64 fsize = 0;
                        if (!isdir && blk[pos + 7] != 1) {
                            u8 *cib = (u8 *)kmalloc(vol->inode_size);
                            if (cib) {
                                if (ext4_inode_read(vol, ino, cib) == 0) {
                                    isdir = (rd16(cib) & 0xF000u) == 0x4000u;
                                    fsize = ext4_ino_size64(cib);
                                }
                                kfree(cib);
                            }
                        } else if (!isdir) {
                            u8 *cib = (u8 *)kmalloc(vol->inode_size);
                            if (cib) {
                                if (ext4_inode_read(vol, ino, cib) == 0)
                                    fsize = ext4_ino_size64(cib);
                                kfree(cib);
                            }
                        }
                        if (size_out) *size_out = (usize)fsize;
                        if (is_dir_out) *is_dir_out = isdir;
                        rc = 0;
                        break;
                    }
                    seen++;
                }
            }
            pos += rec;
        }
    }
    kfree(blk);
    kfree(dibuf);
    return rc;
}

bool ext4_create(ext4_vol_t *vol, const char *path, u32 mode, u32 uid, u32 gid) {
    if (!vol || !vol->rw || !path) return false;
    char parent[256], base[256];
    if (!ext4_split_parent(path, parent, sizeof(parent), base, sizeof(base))) return false;
    u32 pino = 0;
    if (!ext4_resolve(vol, parent, true, &pino)) return false;
    u8 *pib = (u8 *)kmalloc(vol->inode_size);
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!pib || !ib) { if (pib) kfree(pib); if (ib) kfree(ib); return false; }
    if (ext4_inode_read(vol, pino, pib) != 0 ||
        (rd16(pib) & 0xF000u) != 0x4000u) {
        kfree(pib); kfree(ib);
        return false;
    }
    u32 existing = 0;
    if (ext4_dir_lookup(vol, pino, pib, base, &existing, NULL)) {
        kfree(pib); kfree(ib);
        return false;
    }
    u32 ino = ext4_alloc_inode(vol);
    if (!ino) { kfree(pib); kfree(ib); return false; }
    bool ok = ext4_inode_init_new(vol, ino, 0x8000u | (mode & 07777u), uid, gid, ib, 1);
    if (ok) ok = ext4_dir_add(vol, pino, pib, base, ino, 1);
    if (ok) {
        wr32(pib + 12, ext4_now());
        wr32(pib + 16, ext4_now());
        ok = ext4_inode_write(vol, pino, pib) == 0;
    }
    if (ok) vol->files++;
    kfree(pib);
    kfree(ib);
    return ok;
}

bool ext4_mkdir(ext4_vol_t *vol, const char *path, u32 mode, u32 uid, u32 gid) {
    if (!vol || !vol->rw || !path) return false;
    char parent[256], base[256];
    if (!ext4_split_parent(path, parent, sizeof(parent), base, sizeof(base))) return false;
    u32 pino = 0;
    if (!ext4_resolve(vol, parent, true, &pino)) return false;
    u8 *pib = (u8 *)kmalloc(vol->inode_size);
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    u8 *blk = (u8 *)kmalloc(vol->block_size);
    if (!pib || !ib || !blk) {
        if (pib) kfree(pib);
        if (ib) kfree(ib);
        if (blk) kfree(blk);
        return false;
    }
    if (ext4_inode_read(vol, pino, pib) != 0 ||
        (rd16(pib) & 0xF000u) != 0x4000u) {
        kfree(pib); kfree(ib); kfree(blk);
        return false;
    }
    u32 existing = 0;
    if (ext4_dir_lookup(vol, pino, pib, base, &existing, NULL)) {
        kfree(pib); kfree(ib); kfree(blk);
        return false;
    }
    u32 ino = ext4_alloc_inode(vol);
    if (!ino) { kfree(pib); kfree(ib); kfree(blk); return false; }
    bool ok = ext4_inode_init_new(vol, ino, 0x4000u | (mode & 07777u), uid, gid, ib, 2);
    u64 pblk = 0;
    if (ok) pblk = ext4_alloc_block(vol);
    if (ok && !pblk) ok = false;
    if (ok) {
        memset(blk, 0, vol->block_size);
        ext4_put_dirent(blk, ino, 12, ".", 2);
        ext4_put_dirent(blk + 12, pino, (u16)(vol->block_size - 12), "..", 2);
        if (ext4_bwrite(vol, pblk, blk) != 0) ok = false;
    }
    if (ok) {
        ext4_leaf_init(ib + 40, 4);
        if (ext4_extent_add(vol, ib, 0, pblk) != 0) ok = false;
        if (ok) {
            ext4_ino_set_size(ib, vol->block_size);
            wr32(ib + 28, vol->sectors_per_block);
            ok = ext4_inode_write(vol, ino, ib) == 0;
        }
    }
    if (ok) {
        ok = ext4_dir_add(vol, pino, pib, base, ino, 2);
        if (ok) {
            wr16(pib + 26, (u16)(rd16(pib + 26) + 1));
            u32 g = (pino - 1) / vol->inodes_per_group;
            u8 *gd = ext4_gd_ptr(vol, g);
            if (gd) {
                wr16(gd + 16, (u16)(rd16(gd + 16) + 1));
                (void)ext4_gd_sync(vol, g);
            }
            wr32(pib + 12, ext4_now());
            wr32(pib + 16, ext4_now());
            ok = ext4_inode_write(vol, pino, pib) == 0;
        }
    }
    if (ok) vol->dirs++;
    kfree(pib);
    kfree(ib);
    kfree(blk);
    return ok;
}

bool ext4_unlink(ext4_vol_t *vol, const char *path) {
    if (!vol || !vol->rw || !path) return false;
    char parent[256], base[256];
    if (!ext4_split_parent(path, parent, sizeof(parent), base, sizeof(base))) return false;
    u32 pino = 0;
    if (!ext4_resolve(vol, parent, true, &pino)) return false;
    u8 *pib = (u8 *)kmalloc(vol->inode_size);
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!pib || !ib) { if (pib) kfree(pib); if (ib) kfree(ib); return false; }
    if (ext4_inode_read(vol, pino, pib) != 0) { kfree(pib); kfree(ib); return false; }
    u32 ino = 0;
    if (!ext4_dir_lookup(vol, pino, pib, base, &ino, NULL) || !ino) {
        kfree(pib); kfree(ib);
        return false;
    }
    if (ext4_inode_read(vol, ino, ib) != 0) { kfree(pib); kfree(ib); return false; }
    if ((rd16(ib) & 0xF000u) == 0x4000u) { kfree(pib); kfree(ib); return false; }
    bool ok = ext4_dir_remove(vol, pib, base);
    if (ok) {
        u16 links = rd16(ib + 26);
        if (links > 0) links--;
        wr16(ib + 26, links);
        if (links == 0) {
            ext4_free_inode_blocks(vol, ino, ib);
            wr16(ib, 0);
            wr32(ib + 20, ext4_now());
            (void)ext4_inode_write(vol, ino, ib);
            ext4_free_inode_num(vol, ino);
            if (vol->files > 0) vol->files--;
        } else {
            ok = ext4_inode_write(vol, ino, ib) == 0;
        }
    }
    if (ok) {
        wr32(pib + 12, ext4_now());
        wr32(pib + 16, ext4_now());
        (void)ext4_inode_write(vol, pino, pib);
    }
    kfree(pib);
    kfree(ib);
    return ok;
}

bool ext4_symlink(ext4_vol_t *vol, const char *target, const char *linkpath,
                  u32 uid, u32 gid) {
    if (!vol || !vol->rw || !target || !linkpath) return false;
    usize tlen = strlen(target);
    if (tlen == 0 || tlen > 400) return false;
    char parent[256], base[256];
    if (!ext4_split_parent(linkpath, parent, sizeof(parent), base, sizeof(base))) return false;
    u32 pino = 0;
    if (!ext4_resolve(vol, parent, true, &pino)) return false;
    u8 *pib = (u8 *)kmalloc(vol->inode_size);
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!pib || !ib) { if (pib) kfree(pib); if (ib) kfree(ib); return false; }
    if (ext4_inode_read(vol, pino, pib) != 0) { kfree(pib); kfree(ib); return false; }
    u32 existing = 0;
    if (ext4_dir_lookup(vol, pino, pib, base, &existing, NULL)) {
        kfree(pib); kfree(ib);
        return false;
    }
    u32 ino = ext4_alloc_inode(vol);
    if (!ino) { kfree(pib); kfree(ib); return false; }
    bool ok = ext4_inode_init_new(vol, ino, 0xA000u | 0777u, uid, gid, ib, 1);
    if (ok) {
        ext4_ino_set_size(ib, tlen);
        if (tlen <= 60) {
            memset(ib + 40, 0, 60);
            memcpy(ib + 40, target, tlen);
            ok = ext4_inode_write(vol, ino, ib) == 0;
        } else {
            ext4_leaf_init(ib + 40, 4);
            ok = ext4_inode_write(vol, ino, ib) == 0;
            if (ok) {
                isize wr = ext4_file_write(vol, ino, ib, target, tlen, 0);
                ok = wr == (isize)tlen;
            }
        }
    }
    if (ok) ok = ext4_dir_add(vol, pino, pib, base, ino, 7);
    if (ok) {
        wr32(pib + 12, ext4_now());
        wr32(pib + 16, ext4_now());
        ok = ext4_inode_write(vol, pino, pib) == 0;
    }
    kfree(pib);
    kfree(ib);
    return ok;
}

isize ext4_readlink(ext4_vol_t *vol, const char *path, char *buf, usize cap) {
    if (!vol || !path || !buf || cap == 0) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, false, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    isize rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) rc = ext4_readlink_inode(vol, ino, ib, buf, cap);
    kfree(ib);
    return rc;
}

bool ext4_link(ext4_vol_t *vol, const char *oldpath, const char *newpath) {
    if (!vol || !vol->rw || !oldpath || !newpath) return false;
    u32 oino = 0;
    if (!ext4_resolve(vol, oldpath, false, &oino)) return false;
    u8 *oib = (u8 *)kmalloc(vol->inode_size);
    if (!oib) return false;
    if (ext4_inode_read(vol, oino, oib) != 0) { kfree(oib); return false; }
    if ((rd16(oib) & 0xF000u) == 0x4000u) { kfree(oib); return false; }
    char parent[256], base[256];
    if (!ext4_split_parent(newpath, parent, sizeof(parent), base, sizeof(base))) {
        kfree(oib);
        return false;
    }
    u32 pino = 0;
    if (!ext4_resolve(vol, parent, true, &pino)) { kfree(oib); return false; }
    u8 *pib = (u8 *)kmalloc(vol->inode_size);
    if (!pib) { kfree(oib); return false; }
    if (ext4_inode_read(vol, pino, pib) != 0) {
        kfree(oib); kfree(pib);
        return false;
    }
    u32 existing = 0;
    if (ext4_dir_lookup(vol, pino, pib, base, &existing, NULL)) {
        kfree(oib); kfree(pib);
        return false;
    }
    u32 mode = rd16(oib);
    u8 ftype = (mode & 0xF000u) == 0xA000u ? 7 : 1;
    bool ok = ext4_dir_add(vol, pino, pib, base, oino, ftype);
    if (ok) {
        wr16(oib + 26, (u16)(rd16(oib + 26) + 1));
        wr32(oib + 12, ext4_now());
        ok = ext4_inode_write(vol, oino, oib) == 0;
    }
    if (ok) {
        wr32(pib + 12, ext4_now());
        wr32(pib + 16, ext4_now());
        ok = ext4_inode_write(vol, pino, pib) == 0;
    }
    kfree(oib);
    kfree(pib);
    return ok;
}

bool ext4_rename(ext4_vol_t *vol, const char *oldpath, const char *newpath) {
    if (!vol || !vol->rw || !oldpath || !newpath) return false;
    u32 oino = 0;
    if (!ext4_resolve(vol, oldpath, false, &oino)) return false;
    char oparent[256], obase[256], nparent[256], nbase[256];
    if (!ext4_split_parent(oldpath, oparent, sizeof(oparent), obase, sizeof(obase))) return false;
    if (!ext4_split_parent(newpath, nparent, sizeof(nparent), nbase, sizeof(nbase))) return false;
    u32 opino = 0, npino = 0;
    if (!ext4_resolve(vol, oparent, true, &opino)) return false;
    if (!ext4_resolve(vol, nparent, true, &npino)) return false;
    u8 *oib = (u8 *)kmalloc(vol->inode_size);
    u8 *opib = (u8 *)kmalloc(vol->inode_size);
    u8 *npib = (u8 *)kmalloc(vol->inode_size);
    if (!oib || !opib || !npib) {
        if (oib) kfree(oib);
        if (opib) kfree(opib);
        if (npib) kfree(npib);
        return false;
    }
    bool ok = ext4_inode_read(vol, oino, oib) == 0 &&
              ext4_inode_read(vol, opino, opib) == 0 &&
              ext4_inode_read(vol, npino, npib) == 0;
    u32 mode = ok ? rd16(oib) : 0;
    bool isdir = (mode & 0xF000u) == 0x4000u;
    u32 tino = 0;
    if (ok && ext4_dir_lookup(vol, npino, npib, nbase, &tino, NULL)) {
        if (tino == oino) { ok = false; }
        else {
            u8 *tib = (u8 *)kmalloc(vol->inode_size);
            if (!tib || ext4_inode_read(vol, tino, tib) != 0) {
                if (tib) kfree(tib);
                ok = false;
            } else {
                bool tdir = (rd16(tib) & 0xF000u) == 0x4000u;
                if (tdir != isdir) { ok = false; }
                else {
                    ok = ext4_dir_remove(vol, npib, nbase);
                    if (ok) {
                        u16 links = rd16(tib + 26);
                        if (links > 0) links--;
                        wr16(tib + 26, links);
                        if (links == 0) {
                            ext4_free_inode_blocks(vol, tino, tib);
                            wr16(tib, 0);
                            wr32(tib + 20, ext4_now());
                            (void)ext4_inode_write(vol, tino, tib);
                            ext4_free_inode_num(vol, tino);
                        } else {
                            (void)ext4_inode_write(vol, tino, tib);
                        }
                    }
                }
                kfree(tib);
            }
        }
    }
    u8 ftype = isdir ? 2 : ((mode & 0xF000u) == 0xA000u ? 7 : 1);
    if (ok) ok = ext4_dir_add(vol, npino, npib, nbase, oino, ftype);
    if (ok) ok = ext4_dir_remove(vol, opib, obase);
    if (ok && isdir && opino != npino) {
        /* Update ".." inside the moved directory. */
        u8 *dib = (u8 *)kmalloc(vol->inode_size);
        if (dib && ext4_inode_read(vol, oino, dib) == 0) {
            u64 dsize = ext4_ino_size64(dib);
            u32 nblk = (u32)((dsize + vol->block_size - 1) / vol->block_size);
            u8 *blk = (u8 *)kmalloc(vol->block_size);
            if (blk) {
                for (u32 lb = 0; lb < nblk; lb++) {
                    u64 pblk = 0;
                    if (ext4_map_lblk(vol, dib, lb, &pblk) != 1) continue;
                    if (ext4_bread(vol, pblk, blk) != 0) continue;
                    u32 pos = 0;
                    while (pos + 8 <= vol->block_size) {
                        u16 rec = rd16(blk + pos + 4);
                        if (rec < 8) break;
                        u8 elen = blk[pos + 6];
                        if (rd32(blk + pos) != 0 && elen == 2 &&
                            blk[pos + 8] == '.' && blk[pos + 9] == '.') {
                            wr32(blk + pos, npino);
                            (void)ext4_bwrite(vol, pblk, blk);
                            break;
                        }
                        pos += rec;
                    }
                }
                kfree(blk);
            }
        }
        if (dib) kfree(dib);
        wr16(npib + 26, (u16)(rd16(npib + 26) + 1));
        if (rd16(opib + 26) > 2) wr16(opib + 26, (u16)(rd16(opib + 26) - 1));
        ok = ext4_inode_write(vol, npino, npib) == 0;
    }
    if (ok) {
        wr32(npib + 12, ext4_now());
        wr32(npib + 16, ext4_now());
        (void)ext4_inode_write(vol, npino, npib);
        if (opino != npino) {
            wr32(opib + 12, ext4_now());
            wr32(opib + 16, ext4_now());
            (void)ext4_inode_write(vol, opino, opib);
        }
    }
    kfree(oib);
    kfree(opib);
    kfree(npib);
    return ok;
}

bool ext4_chmod(ext4_vol_t *vol, const char *path, u32 mode) {
    if (!vol || !vol->rw || !path) return false;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return false;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return false;
    bool ok = ext4_inode_read(vol, ino, ib) == 0;
    if (ok) {
        u16 old = rd16(ib);
        wr16(ib, (u16)((old & 0xF000u) | (mode & 07777u)));
        wr32(ib + 12, ext4_now());
        ok = ext4_inode_write(vol, ino, ib) == 0;
    }
    kfree(ib);
    return ok;
}


bool ext4_chown(ext4_vol_t *vol, const char *path, u32 uid, u32 gid) {
    if (!vol || !vol->rw || !path) return false;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return false;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return false;
    bool ok = ext4_inode_read(vol, ino, ib) == 0;
    if (ok) {
        wr16(ib + 2, (u16)uid);
        wr16(ib + 24, (u16)gid);
        wr16(ib + 120, (u16)(uid >> 16));
        wr16(ib + 122, (u16)(gid >> 16));
        wr32(ib + 12, ext4_now());
        ok = ext4_inode_write(vol, ino, ib) == 0;
    }
    kfree(ib);
    return ok;
}

int ext4_utimens(ext4_vol_t *vol, const char *path, i64 atime_sec, i64 mtime_sec) {
    if (!vol || !vol->rw || !path) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    int rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) {
        if (atime_sec >= 0) wr32(ib + 8, (u32)atime_sec);
        if (mtime_sec >= 0) wr32(ib + 16, (u32)mtime_sec);
        wr32(ib + 12, ext4_now());
        rc = (ext4_inode_write(vol, ino, ib) == 0) ? 0 : -1;
    }
    kfree(ib);
    return rc;
}

int ext4_truncate(ext4_vol_t *vol, const char *path, u64 new_size) {
    if (!vol || !vol->rw || !path) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    if (ext4_inode_read(vol, ino, ib) != 0) { kfree(ib); return -1; }
    u32 mode = rd16(ib);
    if ((mode & 0xF000u) != 0x8000u) { kfree(ib); return -1; }
    u64 old_size = ext4_ino_size64(ib);
    u32 bs = vol->block_size;
    u32 new_nblk = (u32)((new_size + bs - 1) / bs);
    u32 old_nblk = (u32)((old_size + bs - 1) / bs);
    if (new_nblk < old_nblk) {
        u32 freed = 0;
        if (rd32(ib + 32) & EXT4_EXTENTS_FL) {
            u8 *root = ib + 40;
            if (rd16(root) == EXT4_EXT_MAGIC) {
                u32 depth = rd16(root + 6);
                if (depth <= 1) freed = ext4_extent_truncate(vol, root, new_nblk, depth);
            }
        } else {
            for (u32 b = new_nblk; b < old_nblk; b++) {
                u64 pblk = 0;
                if (ext4_map_lblk(vol, ib, b, &pblk) == 1) {
                    ext4_free_block(vol, pblk);
                    freed++;
                }
            }
        }
        u32 sectors = rd32(ib + 28);
        u32 sub = freed * vol->sectors_per_block;
        wr32(ib + 28, sectors > sub ? sectors - sub : 0);
    }
    ext4_ino_set_size(ib, new_size);
    if (new_size > 0 && (new_size % bs) != 0) {
        u32 lblk = (u32)(new_size / bs);
        u64 pblk = 0;
        if (ext4_map_lblk(vol, ib, lblk, &pblk) == 1) {
            u8 *blk = (u8 *)kmalloc(bs);
            if (blk) {
                if (ext4_bread(vol, pblk, blk) == 0) {
                    memset(blk + (new_size % bs), 0, bs - (u32)(new_size % bs));
                    (void)ext4_bwrite(vol, pblk, blk);
                }
                kfree(blk);
            }
        }
    }
    wr32(ib + 12, ext4_now());
    wr32(ib + 16, ext4_now());
    int rc = ext4_inode_write(vol, ino, ib) == 0 ? 0 : -1;
    kfree(ib);
    return rc;
}

isize ext4_read_at(ext4_vol_t *vol, const char *path, void *buf, usize count, u64 offset) {
    if (!vol || !path || !buf) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    isize rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) {
        u32 mode = rd16(ib);
        if ((mode & 0xF000u) == 0x8000u || (mode & 0xF000u) == 0xA000u) {
            rc = ext4_file_read(vol, ib, buf, count, offset);
            if (rc > 0) vol->bytes_read += (u64)rc;
        }
    }
    kfree(ib);
    return rc;
}

isize ext4_write_at(ext4_vol_t *vol, const char *path, const void *buf,
                    usize count, u64 offset) {
    if (!vol || !vol->rw || !path || !buf) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    isize rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0 && (rd16(ib) & 0xF000u) == 0x8000u) {
        rc = ext4_file_write(vol, ino, ib, buf, count, offset);
    }
    kfree(ib);
    return rc;
}

/* ---- xattr public ------------------------------------------------------- */

isize ext4_getxattr(ext4_vol_t *vol, const char *path, const char *name,
                    void *val, usize size) {
    if (!vol || !path || !name) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    const char *stripped = name;
    u8 want_index = ext4_xa_index(name, &stripped);
    usize slen = strlen(stripped);
    int rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) {
        ext4_xa_t list[16];
        u32 n = ext4_xa_parse_inode(vol, ib, list, 16);
        vol->xattrs_read++;
        for (u32 i = 0; i < n; i++) {
            if (list[i].index == want_index && strlen(list[i].name) == slen &&
                memcmp(list[i].name, stripped, slen) == 0) {
                rc = (int)list[i].value_size;
                if (val && size > 0) {
                    usize c = size < list[i].value_size ? size : list[i].value_size;
                    memcpy(val, list[i].value, c);
                }
                break;
            }
        }
        if (rc < 0) {
            u32 xblk = rd32(ib + 104);
            if (xblk && xblk < vol->blocks_count) {
                u8 *blk = (u8 *)kmalloc(vol->block_size);
                if (blk && ext4_bread(vol, xblk, blk) == 0 &&
                    rd32(blk) == EXT4_XATTR_MAGIC) {
                    u32 pos = 32;
                    while (pos + 16 <= vol->block_size) {
                        const u8 *e = blk + pos;
                        u8 nlen = e[0];
                        if (nlen == 0) break;
                        u8 index = e[1];
                        u16 voff = rd16(e + 2);
                        u32 vsize = rd32(e + 8);
                        if (pos + 16 + nlen > vol->block_size) break;
                        if (index == want_index && nlen == slen &&
                            memcmp(e + 16, stripped, slen) == 0 &&
                            (u32)voff + vsize <= vol->block_size) {
                            rc = (int)vsize;
                            if (val && size > 0) {
                                usize c = size < vsize ? size : vsize;
                                memcpy(val, blk + voff, c);
                            }
                            break;
                        }
                        pos += 16 + ((nlen + 3u) & ~3u);
                    }
                }
                if (blk) kfree(blk);
            }
        }
    }
    kfree(ib);
    return rc;
}

int ext4_setxattr(ext4_vol_t *vol, const char *path, const char *name,
                  const void *val, usize size) {
    if (!vol || !vol->rw || !path || !name) return -1;
    if (size > 2048) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    int rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) {
        const char *stripped = name;
        u8 index = ext4_xa_index(name, &stripped);
        if (index == 0) { kfree(ib); return -1; }
        ext4_xa_t list[16];
        u32 n = ext4_xa_parse_inode(vol, ib, list, 16);
        char namecopy[16][256];
        for (u32 i = 0; i < n; i++) {
            memcpy(namecopy[i], list[i].name, sizeof(namecopy[i]));
            list[i].name[0] = 0;
            memcpy(list[i].name, namecopy[i], strlen(namecopy[i]) + 1);
        }
        bool replaced = false;
        for (u32 i = 0; i < n; i++) {
            if (list[i].index == index && strcmp(list[i].name, stripped) == 0) {
                list[i].value_size = (u32)size;
                list[i].value = (const u8 *)val;
                replaced = true;
                break;
            }
        }
        if (!replaced && n < 16) {
            if (strlen(stripped) >= sizeof(list[n].name)) { kfree(ib); return -1; }
            strcpy(list[n].name, stripped);
            list[n].index = index;
            list[n].value_size = (u32)size;
            list[n].value = (const u8 *)val;
            n++;
        }
        if (ext4_xa_rebuild_inode(vol, ib, list, n, NULL)) {
            wr32(ib + 12, ext4_now());
            rc = ext4_inode_write(vol, ino, ib) == 0 ? 0 : -1;
        }
    }
    kfree(ib);
    return rc;
}

isize ext4_listxattr(ext4_vol_t *vol, const char *path, char *list, usize size) {
    if (!vol || !path) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    isize rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) {
        ext4_xa_t listv[16];
        u32 n = ext4_xa_parse_inode(vol, ib, listv, 16);
        usize total = 0;
        for (u32 i = 0; i < n; i++) total += strlen(ext4_xa_prefix(listv[i].index)) + strlen(listv[i].name) + 1;
        rc = (isize)total;
        if (list && size > 0) {
            usize off = 0;
            for (u32 i = 0; i < n; i++) {
                const char *pre = ext4_xa_prefix(listv[i].index);
                usize pl = strlen(pre), nl = strlen(listv[i].name);
                if (off + pl + nl + 1 > size) break;
                memcpy(list + off, pre, pl); off += pl;
                memcpy(list + off, listv[i].name, nl); off += nl;
                list[off++] = 0;
            }
        }
    }
    kfree(ib);
    return rc;
}

int ext4_removexattr(ext4_vol_t *vol, const char *path, const char *name) {
    if (!vol || !vol->rw || !path || !name) return -1;
    u32 ino = 0;
    if (!ext4_resolve(vol, path, true, &ino)) return -1;
    u8 *ib = (u8 *)kmalloc(vol->inode_size);
    if (!ib) return -1;
    int rc = -1;
    if (ext4_inode_read(vol, ino, ib) == 0) {
        const char *stripped = name;
        u8 index = ext4_xa_index(name, &stripped);
        ext4_xa_t list[16];
        u32 n = ext4_xa_parse_inode(vol, ib, list, 16);
        u32 kept = 0;
        bool found = false;
        for (u32 i = 0; i < n; i++) {
            if (list[i].index == index && strcmp(list[i].name, stripped) == 0) {
                found = true;
                continue;
            }
            if (kept != i) list[kept] = list[i];
            kept++;
        }
        if (found && ext4_xa_rebuild_inode(vol, ib, list, kept, NULL)) {
            wr32(ib + 12, ext4_now());
            rc = ext4_inode_write(vol, ino, ib) == 0 ? 0 : -1;
        } else if (!found) {
            rc = -1;
        }
    }
    kfree(ib);
    return rc;
}

/* ---- mount / unmount / sync -------------------------------------------- */

static bool ext4_journal_init(ext4_vol_t *v) {
    v->has_journal = false;
    v->journal_active = false;
    v->jmap = NULL;
    if (!(v->feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL)) return true;
    if (!v->journal_inum) return true;
    u8 *jib = (u8 *)kmalloc(v->inode_size);
    if (!jib) return false;
    if (ext4_inode_read(v, v->journal_inum, jib) != 0) { kfree(jib); return false; }
    u64 jsize = ext4_ino_size64(jib);
    u32 maxlen = (u32)(jsize / v->block_size);
    if (maxlen < 16) { kfree(jib); return false; }
    v->jmap = (u64 *)kmalloc(sizeof(u64) * maxlen);
    if (!v->jmap) { kfree(jib); return false; }
    /* ext4_jread_block validates against jmaxlen, so publish the journal
     * length before reading the JBD2 superblock through it. */
    v->jmaxlen = maxlen;
    for (u32 i = 0; i < maxlen; i++) {
        u64 p = 0;
        if (ext4_map_lblk(v, jib, i, &p) != 1) {
            kfree(v->jmap); v->jmap = NULL;
            kfree(jib);
            return false;
        }
        v->jmap[i] = p;
    }
    kfree(jib);
    u8 *jsb = (u8 *)kmalloc(v->block_size);
    if (!jsb) { kfree(v->jmap); v->jmap = NULL; return false; }
    if (ext4_jread_block(v, 0, jsb) != 0) {
        kfree(jsb); kfree(v->jmap); v->jmap = NULL;
        return false;
    }
    if (be32(jsb) != EXT4_JBD2_MAGIC) {
        kfree(jsb); kfree(v->jmap); v->jmap = NULL;
        return false;
    }
    u32 btype = be32(jsb + 4);
    u32 jbs = be32(jsb + 12);
    u32 jmax = be32(jsb + 16);
    u32 jfirst = be32(jsb + 20);
    u32 jstart = be32(jsb + 28);
    u32 incompat = be32(jsb + 40);
    if ((btype != EXT4_JBD2_SUPER_V1 && btype != EXT4_JBD2_SUPER_V2) ||
        jbs != v->block_size || jmax != maxlen || jfirst == 0 || jfirst >= maxlen) {
        kfree(jsb); kfree(v->jmap); v->jmap = NULL;
        return false;
    }
    v->jfirst = jfirst;
    v->journal_seq = be32(jsb + 24);
    v->has_journal = true;
    if (jstart != 0) {
        if (!v->rw) {
            kfree(jsb); kfree(v->jmap); v->jmap = NULL;
            return false;
        }
        if (ext4_journal_replay(v, incompat) != 0) {
            kfree(jsb); kfree(v->jmap); v->jmap = NULL;
            return false;
        }
        v->feature_incompat &= ~EXT4_FEATURE_INCOMPAT_RECOVER;
    }
    if (v->rw) {
        /* We only emit basic v1 journal records; normalize feature flags. */
        if (incompat != 0) {
            put_be32(jsb + 40, 0);
            (void)ext4_jwrite_block(v, 0, jsb);
        }
        v->journal_active = (v->jmaxlen >= EXT4_TXN_MAX + 8);
    }
    kfree(jsb);
    return true;
}

static int ext4_load_super(ext4_vol_t *v) {
    /* The probe read below pulls a full device block (up to 4 KiB for 4K-block
     * filesystems), and the superblock sits at offset 1024 inside it. */
    u8 raw[4096];
    if (v->dev->sector_size != 512 && v->dev->sector_size != 4096) return -1;
    u32 spb = v->sectors_per_block;
    if (v->dev->read(v->dev, v->part_start_lba, spb, raw) != 0) return -1;
    const u8 *sb0 = raw + 1024;
    if (rd16(sb0 + 56) != EXT4_MAGIC) return -1;
    u32 log_bs = rd32(sb0 + 24);
    if (log_bs > 2) return -1;
    v->block_size = 1024u << log_bs;
    v->sectors_per_block = v->block_size / 512u;
    if (v->block_size != 1024 && v->block_size != 2048 && v->block_size != 4096) return -1;
    v->dev_blocks = v->part_sectors / v->sectors_per_block;
    if (v->dev_blocks == 0) return -1;
    v->sb_block = (v->block_size == 1024) ? 1 : 0;
    v->sb_off = (v->block_size == 1024) ? 0 : 1024;
    v->sb_buf = (u8 *)kmalloc(v->block_size);
    if (!v->sb_buf) return -1;
    if (ext4_raw_read(v, v->sb_block, v->sb_buf) != 0) return -1;
    u8 *sb = ext4_sb(v);
    if (rd16(sb + 56) != EXT4_MAGIC) return -1;

    v->inodes_count = rd32(sb + 0);
    v->blocks_count = rd32(sb + 4);
    v->free_blocks = rd32(sb + 12);
    v->free_inodes = rd32(sb + 16);
    v->first_data_block = rd32(sb + 20);
    v->blocks_per_group = rd32(sb + 32);
    v->inodes_per_group = rd32(sb + 40);
    v->feature_compat = rd32(sb + 92);
    v->feature_incompat = rd32(sb + 96);
    v->feature_ro_compat = rd32(sb + 100);
    v->journal_inum = rd32(sb + 224);
    u16 inode_size = rd16(sb + 88);
    v->inode_size = inode_size ? inode_size : 128;
    if (ext4_is64(v)) {
        v->blocks_count |= (u64)rd32(sb + 336) << 32;
        v->free_blocks |= (u64)rd32(sb + 344) << 32;
    }
    if (v->blocks_count == 0 || v->inodes_per_group == 0 || v->blocks_per_group == 0 ||
        v->blocks_count > v->dev_blocks) return -1;
    if (v->inode_size < 128 || v->inode_size > v->block_size) return -1;

    u32 bad_incompat = 0x0001u /*COMPRESSION*/ | 0x0008u /*JOURNAL_DEV*/ |
                       0x0010u /*META_BG*/ | 0x0100u /*MMP*/ | 0x0400u /*EA_INODE*/ |
                       0x1000u /*DIRDATA*/ | 0x2000u /*CSUM_SEED*/ | 0x4000u /*LARGEDIR*/ |
                       0x8000u /*INLINE_DATA*/ | 0x10000u /*ENCRYPT*/ | 0x20000u /*CASEFOLD*/;
    if (v->feature_incompat & bad_incompat) return -1;

    v->desc_size = ext4_is64(v) ? 64 : 32;
    u16 sdesc = rd16(sb + 254);
    if (ext4_is64(v) && sdesc >= 64) v->desc_size = sdesc;
    if (v->desc_size < 32) return -1;
    u64 groups = (v->blocks_count - v->first_data_block + v->blocks_per_group - 1) / v->blocks_per_group;
    if (groups > 1024) return -1;
    v->group_count = (u32)groups;
    v->gdt_start = v->first_data_block + 1;
    v->gdt_bytes = v->group_count * v->desc_size;
    u32 gdt_alloc = (v->gdt_bytes + v->block_size - 1) & ~(v->block_size - 1);
    v->gdt = (u8 *)kmalloc(gdt_alloc);
    if (!v->gdt) return -1;
    memset(v->gdt, 0, gdt_alloc);
    for (u32 i = 0; i < gdt_alloc / v->block_size; i++) {
        if (ext4_raw_read(v, (u64)v->gdt_start + i, v->gdt + i * v->block_size) != 0)
            return -1;
    }

    /* Read-only mounts are safe with any ro_compat feature; read-write needs
     * metadata checksums / quota / bigalloc disabled. */
    if (v->rw) {
        u32 ro_bad = EXT4_FEATURE_RO_COMPAT_GDT_CSUM | EXT4_FEATURE_RO_COMPAT_QUOTA |
                     EXT4_FEATURE_RO_COMPAT_BIGALLOC | EXT4_FEATURE_RO_COMPAT_CSUM;
        if (v->feature_ro_compat & ro_bad) v->rw = false;
    }
    return 0;
}

bool ext4_mount(block_device_t *dev, u64 start_lba, u64 sectors, bool rw,
                ext4_vol_t **out) {
    if (!dev || !out) return false;
    ext4_vol_t *v = (ext4_vol_t *)kmalloc(sizeof(*v));
    if (!v) return false;
    memset(v, 0, sizeof(*v));
    v->dev = dev;
    v->part_start_lba = start_lba;
    v->part_sectors = sectors;
    v->rw = rw;
    v->sectors_per_block = 8;
    v->lock = (spinlock_t)SPINLOCK_NAMED_INIT(LOCK_RANK_FATFS, "ext4");

    if (ext4_load_super(v) != 0) {
        if (v->sb_buf) kfree(v->sb_buf);
        if (v->gdt) kfree(v->gdt);
        kfree(v);
        return false;
    }
    if (!ext4_journal_init(v)) {
        if (v->sb_buf) kfree(v->sb_buf);
        if (v->gdt) kfree(v->gdt);
        kfree(v);
        return false;
    }
    if (v->rw) {
        u8 *sb = ext4_sb(v);
        wr16(sb + 52, (u16)(rd16(sb + 52) + 1)); /* s_mnt_count */
        wr32(sb + 48, ext4_now());
        wr16(sb + 58, (u16)(rd16(sb + 58) & ~1u)); /* clear VALID_FS while mounted */
        if (v->feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) {
            wr32(sb + 96, v->feature_incompat & ~EXT4_FEATURE_INCOMPAT_RECOVER);
            v->feature_incompat &= ~EXT4_FEATURE_INCOMPAT_RECOVER;
        }
        (void)ext4_sb_write(v);
        if (ext4_commit(v) != 0) {
            if (v->jmap) kfree(v->jmap);
            if (v->sb_buf) kfree(v->sb_buf);
            if (v->gdt) kfree(v->gdt);
            kfree(v);
            return false;
        }
    }
    v->mounted = true;
    *out = v;
    kprintf_color(0xFF00FF88,
        "[EXT4] Mounted %s: blocks=%lu free=%lu inodes=%lu/%lu bsize=%u inode=%u journal=%s%s\n",
        dev->name, (unsigned long)v->blocks_count, (unsigned long)v->free_blocks,
        (unsigned long)(v->inodes_count - v->free_inodes), (unsigned long)v->inodes_count,
        v->block_size, v->inode_size,
        v->has_journal ? (v->journal_active ? "jbd2" : "ro") : "none",
        v->rw ? " rw" : " ro");
    return true;
}

int ext4_sync(ext4_vol_t *v) {
    if (!v || !v->mounted) return -1;
    if (!v->rw) return 0;
    (void)ext4_sb_write(v);
    int rc = ext4_commit(v);
    ext4_flush_dev(v);
    return rc;
}

void ext4_unmount(ext4_vol_t *v) {
    if (!v) return;
    if (v->rw && v->mounted) {
        (void)ext4_sync(v);
        u8 *sb = ext4_sb(v);
        wr16(sb + 58, (u16)(rd16(sb + 58) | 1u)); /* set VALID_FS */
        wr32(sb + 48, ext4_now());
        wr32(sb + 12, (u32)v->free_blocks);
        wr32(sb + 16, (u32)v->free_inodes);
        (void)ext4_raw_write(v, v->sb_block, v->sb_buf);
        ext4_flush_dev(v);
    }
    v->mounted = false;
    if (v->jmap) kfree(v->jmap);
    if (v->sb_buf) kfree(v->sb_buf);
    if (v->gdt) kfree(v->gdt);
    kfree(v);
}

int ext4_statfs(ext4_vol_t *vol, yam_ext4_ctl_arg_t *arg) {
    if (!vol || !arg) return -1;
    arg->blocks = vol->blocks_count;
    arg->free_blocks = vol->free_blocks;
    arg->inodes = vol->inodes_count;
    arg->free_inodes = vol->free_inodes;
    arg->block_size = vol->block_size;
    arg->rw = vol->rw ? 1u : 0u;
    arg->journal_present = vol->has_journal ? 1u : 0u;
    arg->files = vol->files;
    arg->dirs = vol->dirs;
    arg->bytes_written = vol->bytes_written;
    arg->bytes_read = vol->bytes_read;
    arg->journal_txns = vol->journal_txns;
    arg->journal_replays = vol->journal_replays;
    arg->extents_read = vol->extents_read;
    arg->xattrs_read = vol->xattrs_read;
    arg->state = vol->mounted ? 1u : 0u;
    return 0;
}

/* ---- control plane ------------------------------------------------------ */

static ext4_vol_t *ext4_find_mount(const char *hint) {
    if (!hint || !hint[0]) return NULL;
    for (int i = 0; i < EXT4_MAX_MOUNTS; i++) {
        if (!g_ext4_mounts[i].vol) continue;
        if (strcmp(g_ext4_mounts[i].mount_point, hint) == 0) return g_ext4_mounts[i].vol;
        if (g_ext4_mounts[i].vol->dev &&
            strcmp(g_ext4_mounts[i].vol->dev->name, hint) == 0) return g_ext4_mounts[i].vol;
    }
    return NULL;
}

int ext4_ctl(u32 op, yam_ext4_ctl_arg_t *arg) {
    if (!arg) return -1;
    arg->volume[sizeof(arg->volume) - 1] = 0;
    arg->name[sizeof(arg->name) - 1] = 0;
    if (op == YAM_EXT4_CTL_MOUNT) {
        block_device_t *dev = block_find(arg->volume);
        if (!dev) return -1;
        const char *mp = arg->name[0] ? arg->name : "/mnt/ext4";
        if (ext4_find_mount(mp)) return -1;
        bool rw = (arg->uarg1 != 0);
        ext4_vol_t *vol = NULL;
        if (!ext4_mount(dev, 0, dev->sector_count, rw, &vol)) return -1;
        if (!vfs_mount_ext4_block(dev, 0, dev->sector_count, mp, vol)) {
            ext4_unmount(vol);
            return -1;
        }
        int slot = -1;
        for (int i = 0; i < EXT4_MAX_MOUNTS; i++) {
            if (!g_ext4_mounts[i].vol) { slot = i; break; }
        }
        if (slot < 0) {
            vfs_unmount(mp);
            ext4_unmount(vol);
            return -1;
        }
        u64 flags = spin_lock_irqsave(&g_ext4_reg_lock);
        g_ext4_mounts[slot].vol = vol;
        strncpy(g_ext4_mounts[slot].mount_point, mp, sizeof(g_ext4_mounts[slot].mount_point) - 1);
        strncpy(vol->mount_point, mp, sizeof(vol->mount_point) - 1);
        spin_unlock_irqrestore(&g_ext4_reg_lock, flags);
        return ext4_statfs(vol, arg);
    }
    ext4_vol_t *vol = ext4_find_mount(arg->name[0] ? arg->name : arg->volume);
    if (!vol) return -1;
    if (op == YAM_EXT4_CTL_INFO || op == YAM_EXT4_CTL_STATFS) {
        return ext4_statfs(vol, arg);
    }
    if (op == YAM_EXT4_CTL_SYNC) {
        return ext4_sync(vol);
    }
    if (op == YAM_EXT4_CTL_UMOUNT) {
        char mp[64];
        strncpy(mp, vol->mount_point, sizeof(mp) - 1);
        mp[sizeof(mp) - 1] = 0;
        int slot = -1;
        for (int i = 0; i < EXT4_MAX_MOUNTS; i++) {
            if (g_ext4_mounts[i].vol == vol) { slot = i; break; }
        }
        if (slot >= 0) {
            u64 flags = spin_lock_irqsave(&g_ext4_reg_lock);
            g_ext4_mounts[slot].vol = NULL;
            g_ext4_mounts[slot].mount_point[0] = 0;
            spin_unlock_irqrestore(&g_ext4_reg_lock, flags);
        }
        vfs_unmount(mp);
        ext4_unmount(vol);
        return 0;
    }
    return -EOPNOTSUPP;
}

void ext4_init(void) {
    memset(g_ext4_mounts, 0, sizeof(g_ext4_mounts));
    kprintf_color(0xFF00FF88,
        "[EXT4] driver ready: extents, JBD2 journal, dirs/symlinks, xattrs, POSIX perms\n");
}

void ext4_self_test(void) {
    /* Pure in-memory sanity checks for the codec helpers. */
    u8 hdr[60];
    ext4_leaf_init(hdr, 4);
    bool ok = rd16(hdr) == EXT4_EXT_MAGIC && rd16(hdr + 6) == 0;
    if (ok) {
        ok = ext4_leaf_insert(hdr, 4, 0, 1000) == 0 && rd16(hdr + 2) == 1;
    }
    if (ok) {
        ok = ext4_leaf_insert(hdr, 4, 1, 1001) == 0 && rd16(hdr + 2) == 1 &&
             rd16(hdr + 12 + 4) == 2;
    }
    if (!ok) kpanic("[EXT4] self-test failed");
    kprintf_color(0xFF00FF88, "[EXT4] extent helper self-test: PASS\n");
}
