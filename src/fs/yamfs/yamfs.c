/* ============================================================================
 * YamFS — Crash-Safe Copy-on-Write B+Tree Server Filesystem
 * Block/VFS I/O seam paired with freestanding Spid3r (`--profile=kernel`)
 * functions in src/kernel/yamfs_engine.matrix (CRC32C, LZ4, SB/block seal).
 * ============================================================================ */
#include "yamfs.h"
#include "../../drivers/crypto/tpm2.h"
#include "../../crypto/aes_gcm_siv.h"
#include "../../cpu/tsc.h"
#include "../../drivers/timer/rtc.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/heap.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "../../security/keyring.h"
#include <nexus/errno.h>

extern void kpanic(const char *msg);

/* External Spid3r Ring-0 (`--profile=kernel`) symbols from yamfs_engine.o */
extern i64 yamfs_k_crc32c(i64 buf_addr, i64 len, i64 seed);
extern i64 yamfs_k_name_hash(i64 buf_addr, i64 len);
extern i64 yamfs_k_superblock_seal(i64 sb_addr);
extern i64 yamfs_k_superblock_verify(i64 sb_addr);
extern i64 yamfs_k_pick_superblock(i64 sb0_addr, i64 sb1_addr);
extern i64 yamfs_k_block_seal(i64 blk_addr);
extern i64 yamfs_k_block_verify(i64 blk_addr, i64 expected_gen);
extern i64 yamfs_k_key_cmp(i64 a_addr, i64 b_addr);
extern i64 yamfs_k_lz4_compress(i64 src_addr, i64 src_len, i64 dst_addr, i64 dst_cap);
extern i64 yamfs_k_lz4_decompress(i64 src_addr, i64 src_len, i64 dst_addr, i64 dst_cap);

#define YAMFS_NODE_MAGIC      0x594E4F44u /* "YNOD" */
#define YAMFS_SB_SLOT0_BLK    1ULL
#define YAMFS_SB_SLOT1_BLK    2ULL
#define YAMFS_MIN_BLOCKS      64ULL
#define YAMFS_BITS_PER_BLK    (YAMFS_BLOCK_SIZE * 8u)
#define YAMFS_MAX_BMP_BLOCKS  512u
#define YAMFS_ROOT_INO        1ULL

#define YAMFS_KEY_INODE       1u
#define YAMFS_KEY_DIR         2u
#define YAMFS_KEY_EXTENT      3u
#define YAMFS_KEY_XATTR       4u

#define YAMFS_EXT_LZ4         (1u << 0)
#define YAMFS_EXT_DIRECT      (1u << 1)

#define YAMFS_MAX_INTERNAL_KEYS 126u

typedef struct PACKED {
    u64 magic;
    u32 version;
    u32 block_size;
    u64 gen;
    u64 total_blocks;
    u64 free_blocks;
    u64 root_tree_block;
    u64 snap_table_block;
    u64 bitmap_index_block;
    u64 next_ino;
    u64 flags;
    u64 root_ino;
    u8  pad[32];
    u32 crc32c;
    u32 rsvd2;
    u8  tail[YAMFS_BLOCK_SIZE - 128];
} yamfs_sb_t;

_Static_assert(sizeof(yamfs_sb_t) == YAMFS_BLOCK_SIZE, "superblock must be 4096 B");
_Static_assert(__builtin_offsetof(yamfs_sb_t, crc32c) == 120, "crc32c offset must be 120");

typedef struct PACKED {
    u32 magic;
    u32 level;
    u32 nr_items;
    u32 crc32c;
    u64 gen;
    u64 self_block;
} yamfs_node_hdr_t;

typedef struct PACKED {
    u64 objectid;
    u8  type;
    u8  pad[7];
    u64 offset;
} yamfs_key_t;

typedef struct PACKED {
    yamfs_key_t key;
    u64         child_block;
} yamfs_key_ptr_t;

typedef struct PACKED {
    yamfs_key_t key;
    u16         data_off;
    u16         data_len;
    u32         reserved;
} yamfs_leaf_item_t;

typedef struct PACKED {
    u64 ino;
    u32 mode;
    u32 nlink;
    u32 uid;
    u32 gid;
    u64 size;
    u64 blocks;
    i64 atime;
    i64 mtime;
    i64 ctime;
    u16 target_len;
    u8  pad[6];
} yamfs_inode_val_t;

typedef struct PACKED {
    u64 child_ino;
    u8  file_type;
    u8  name_len;
    char name[];
} yamfs_dir_val_t;

typedef struct PACKED {
    u64 disk_block;
    u32 raw_len;
    u32 disk_len;
    u32 flags;
    u32 data_crc32c;
} yamfs_extent_val_t;

typedef struct PACKED {
    u8  name_len;
    u8  rsvd;
    u16 val_len;
    u8  payload[];
} yamfs_xattr_val_t;

typedef struct PACKED {
    yamfs_node_hdr_t hdr;
    u64              ptrs[(YAMFS_BLOCK_SIZE - sizeof(yamfs_node_hdr_t)) / 8u];
} yamfs_bmp_index_t;

typedef struct PACKED {
    yamfs_node_hdr_t   hdr;
    yamfs_snap_entry_t entries[YAMFS_MAX_SNAPSHOTS];
    u8                 pad[YAMFS_BLOCK_SIZE - sizeof(yamfs_node_hdr_t) -
                           YAMFS_MAX_SNAPSHOTS * sizeof(yamfs_snap_entry_t)];
} yamfs_snap_blk_t;

_Static_assert(sizeof(yamfs_bmp_index_t) == YAMFS_BLOCK_SIZE, "bmp index must be 4096 B");
_Static_assert(sizeof(yamfs_snap_blk_t) == YAMFS_BLOCK_SIZE, "snap blk must be 4096 B");

#define YAMFS_POOL_MAX_DEVS    8
#define YAMFS_POOL_FLAG_MIRROR (1ULL << 8)
#define YAMFS_POOL_FLAG_RAIDZ  (1ULL << 9)
#define YAMFS_POOL_FLAG_RAIDZ2 (1ULL << 10)
#define YAMFS_POOL_FLAG_RAIDZ3 (1ULL << 11)
#define YAMFS_POOL_FLAG_RAID10 (1ULL << 12)

typedef struct {
    char prefix[64];
    u64  limit_bytes;
    u64  reserve_bytes;
    u64  used_bytes;
    bool active;
} yamfs_quota_t;

typedef struct {
    block_device_t *dev;
    u64             start_lba;
    u64             sectors;
    bool            online;
} yamfs_pool_member_t;

struct yamfs_vol {
    block_device_t    *dev;
    block_device_t    *hot_spare;
    yamfs_pool_member_t members[YAMFS_POOL_MAX_DEVS];
    u32                member_count;
    u32                pool_mode; /* YAMFS_POOL_SINGLE/MIRROR/RAIDZ/RAIDZ2/RAIDZ3/RAID10 */
    u64                pool_degraded_reads;
    u64                pool_repairs;
    u64                pool_errors;
    u64                scrub_runs;
    u64                part_start_lba;
    u64                part_sectors;
    u32                sec_per_blk;
    u64                total_blocks;
    u64                free_blocks;
    u64                gen;
    u64                root_tree_block;
    u64                snap_table_block;
    u64                bitmap_index_block;
    u64                next_ino;
    u32                active_sb_slot;
    u32                bmp_blk_count;
    u8                *live_bmp;
    u8                *pre_tx_bmp;
    u8                *snap_pin_bmp;
    yamfs_snap_entry_t snaps[YAMFS_MAX_SNAPSHOTS];
    i64                snap_worm_until[YAMFS_MAX_SNAPSHOTS];
    bool               snap_worm_locked[YAMFS_MAX_SNAPSHOTS];
    u32                snap_count;
    yamfs_quota_t      quotas[YAMFS_MAX_QUOTAS];
    u64                crc_errors;
    u64                lz4_saved_bytes;
    u64                alloc_cursor;
    int                active_subvol;
    bool               tx_dirty;
    bool               mounted;
    bool               encrypted;
    char               crypto_volume[32];
    spinlock_t         lock;
};

static inline u64 yamfs_cur_root(const yamfs_vol_t *v) {
    if (v->active_subvol >= 0 && (u32)v->active_subvol < v->snap_count) {
        return v->snaps[v->active_subvol].root_tree_block;
    }
    return v->root_tree_block;
}

static inline void yamfs_set_cur_root(yamfs_vol_t *v, u64 blk) {
    if (v->active_subvol >= 0 && (u32)v->active_subvol < v->snap_count) {
        v->snaps[v->active_subvol].root_tree_block = blk;
    } else {
        v->root_tree_block = blk;
    }
}

static inline i64 saddr(const void *p) { return (i64)(uintptr_t)p; }

static i64 yamfs_now_sec(void) {
    rtc_time_t t;
    rtc_read(&t);
    if (t.year >= 1970) {
        return (i64)((t.year - 1970) * 31536000LL + t.month * 2592000LL + t.day * 86400LL +
                     t.hour * 3600LL + t.minute * 60LL + t.second);
    }
    return (i64)(clock_monotonic_ns() / 1000000000ULL);
}

static bool yamfs_member_read(yamfs_vol_t *v, u32 idx, u64 blk, void *buf) {
    if (!v || idx >= v->member_count) return false;
    yamfs_pool_member_t *m = &v->members[idx];
    if (!m->online || !m->dev || !m->dev->read) return false;
    u64 lba = m->start_lba + blk * v->sec_per_blk;
    return m->dev->read(m->dev, lba, v->sec_per_blk, buf) == 0;
}

static bool yamfs_member_write(yamfs_vol_t *v, u32 idx, u64 blk, const void *buf) {
    if (!v || idx >= v->member_count) return false;
    yamfs_pool_member_t *m = &v->members[idx];
    if (!m->online || !m->dev || !m->dev->write || m->dev->read_only) return false;
    u64 lba = m->start_lba + blk * v->sec_per_blk;
    return m->dev->write(m->dev, lba, v->sec_per_blk, buf) == 0;
}

/* ---- Phase 5: GF(256) Reed-Solomon engine (primitive poly 0x11D, g=2) ---- */
static u8   g_gf_exp[512];
static u8   g_gf_log[256];
static bool g_gf_ready = false;

static void gf_init(void) {
    if (g_gf_ready) return;
    u32 x = 1u;
    for (u32 i = 0; i < 255u; i++) {
        g_gf_exp[i] = (u8)x;
        g_gf_log[x] = (u8)i;
        x <<= 1;
        if (x & 0x100u) x ^= 0x11Du;
    }
    for (u32 i = 255u; i < 512u; i++) g_gf_exp[i] = g_gf_exp[i - 255u];
    g_gf_log[0] = 0;
    g_gf_ready = true;
}

static inline u8 gf_mul(u8 a, u8 b) {
    if (a == 0 || b == 0) return 0;
    return g_gf_exp[(u32)g_gf_log[a] + (u32)g_gf_log[b]];
}

static inline u8 gf_inv(u8 a) {
    if (a == 0) return 0;
    return g_gf_exp[255u - (u32)g_gf_log[a]];
}

static inline u8 gf_pow2(u32 e) {
    return g_gf_exp[e % 255u];
}

static inline bool yamfs_mode_is_raidz(u32 mode) {
    return mode == YAMFS_POOL_RAIDZ || mode == YAMFS_POOL_RAIDZ2 || mode == YAMFS_POOL_RAIDZ3;
}

static inline u32 yamfs_raidz_parity_count(u32 mode) {
    if (mode == YAMFS_POOL_RAIDZ3) return 3u;
    if (mode == YAMFS_POOL_RAIDZ2) return 2u;
    if (mode == YAMFS_POOL_RAIDZ)  return 1u;
    return 0u;
}

static inline u32 yamfs_pool_min_devs(u32 mode) {
    if (mode == YAMFS_POOL_RAIDZ3) return 5u;
    if (mode == YAMFS_POOL_RAIDZ2) return 4u;
    if (mode == YAMFS_POOL_RAIDZ)  return 3u;
    if (mode == YAMFS_POOL_RAID10) return 4u;
    return 2u;
}

static const char *yamfs_pool_mode_name(u32 mode) {
    switch (mode) {
    case YAMFS_POOL_MIRROR: return "mirror";
    case YAMFS_POOL_RAIDZ:  return "raidz";
    case YAMFS_POOL_RAIDZ2: return "raidz2";
    case YAMFS_POOL_RAIDZ3: return "raidz3";
    case YAMFS_POOL_RAID10: return "raid10";
    default:                return "single";
    }
}

static bool gf_inv3x3(const u8 m[3][3], u8 inv[3][3]) {
    u8 a[3][6];
    for (int r = 0; r < 3; r++) {
        for (int c = 0; c < 3; c++) {
            a[r][c] = m[r][c];
            a[r][c + 3] = (r == c) ? 1u : 0u;
        }
    }
    for (int col = 0; col < 3; col++) {
        int piv = -1;
        for (int r = col; r < 3; r++) {
            if (a[r][col] != 0) { piv = r; break; }
        }
        if (piv < 0) return false;
        if (piv != col) {
            for (int c = 0; c < 6; c++) { u8 t = a[col][c]; a[col][c] = a[piv][c]; a[piv][c] = t; }
        }
        u8 sc = gf_inv(a[col][col]);
        for (int c = 0; c < 6; c++) a[col][c] = gf_mul(a[col][c], sc);
        for (int r = 0; r < 3; r++) {
            if (r == col || a[r][col] == 0) continue;
            u8 f = a[r][col];
            for (int c = 0; c < 6; c++) a[r][c] ^= gf_mul(f, a[col][c]);
        }
    }
    for (int r = 0; r < 3; r++)
        for (int c = 0; c < 3; c++) inv[r][c] = a[r][c + 3];
    return true;
}

static void gf_xor_scale(u8 *dst, const u8 *src, u8 coeff) {
    if (coeff == 0) return;
    if (coeff == 1u) {
        for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) dst[k] ^= src[k];
        return;
    }
    for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) dst[k] ^= gf_mul(src[k], coeff);
}

static void yamfs_rs_solve2(u32 a, u32 b, const u8 *s0, const u8 *s1, u8 *out_a, u8 *out_b) {
    gf_init();
    u8 ga = gf_pow2(a);
    u8 gb = gf_pow2(b);
    u8 inv_d = gf_inv((u8)(ga ^ gb));
    for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) {
        u8 num = (u8)(s1[k] ^ gf_mul(ga, s0[k]));
        u8 db = gf_mul(num, inv_d);
        out_b[k] = db;
        out_a[k] = (u8)(s0[k] ^ db);
    }
}

static bool yamfs_rs_solve3(u32 a, u32 b, u32 c,
                            const u8 *s0, const u8 *s1, const u8 *s2,
                            u8 *out_a, u8 *out_b, u8 *out_c) {
    gf_init();
    u8 ga = gf_pow2(a), gb = gf_pow2(b), gc = gf_pow2(c);
    u8 m[3][3] = {
        { 1u, 1u, 1u },
        { ga, gb, gc },
        { gf_mul(ga, ga), gf_mul(gb, gb), gf_mul(gc, gc) },
    };
    u8 inv[3][3];
    if (!gf_inv3x3(m, inv)) return false;
    for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) {
        u8 v0 = s0[k], v1 = s1[k], v2 = s2[k];
        out_a[k] = (u8)(gf_mul(inv[0][0], v0) ^ gf_mul(inv[0][1], v1) ^ gf_mul(inv[0][2], v2));
        out_b[k] = (u8)(gf_mul(inv[1][0], v0) ^ gf_mul(inv[1][1], v1) ^ gf_mul(inv[1][2], v2));
        out_c[k] = (u8)(gf_mul(inv[2][0], v0) ^ gf_mul(inv[2][1], v1) ^ gf_mul(inv[2][2], v2));
    }
    return true;
}

static bool yamfs_rs_reconstruct_stripe(u32 data, u32 pcount,
                                        u8 **data_bufs, bool *okd,
                                        u8 **par_bufs, const bool *okp) {
    gf_init();
    u32 miss[3];
    u32 nmiss = 0;
    for (u32 j = 0; j < data; j++) {
        if (!okd[j]) {
            if (nmiss >= pcount || nmiss >= 3u) return false;
            miss[nmiss++] = j;
        }
    }
    if (nmiss == 0) return true;
    u8 *s0 = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *s1 = (pcount >= 2) ? (u8 *)kmalloc(YAMFS_BLOCK_SIZE) : NULL;
    u8 *s2 = (pcount >= 3) ? (u8 *)kmalloc(YAMFS_BLOCK_SIZE) : NULL;
    if (!s0 || (pcount >= 2 && !s1) || (pcount >= 3 && !s2)) {
        if (s0) kfree(s0);
        if (s1) kfree(s1);
        if (s2) kfree(s2);
        return false;
    }
    bool ok = false;
    if (nmiss == 1) {
        u32 a = miss[0];
        if (okp[0]) {
            memcpy(s0, par_bufs[0], YAMFS_BLOCK_SIZE);
            for (u32 j = 0; j < data; j++) if (j != a) gf_xor_scale(s0, data_bufs[j], 1u);
            memcpy(data_bufs[a], s0, YAMFS_BLOCK_SIZE);
            okd[a] = true;
            ok = true;
        } else if (pcount >= 2 && okp[1] && s1) {
            memcpy(s1, par_bufs[1], YAMFS_BLOCK_SIZE);
            for (u32 j = 0; j < data; j++) if (j != a) gf_xor_scale(s1, data_bufs[j], gf_pow2(j));
            u8 ig = gf_inv(gf_pow2(a));
            for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) data_bufs[a][k] = gf_mul(s1[k], ig);
            okd[a] = true;
            ok = true;
        } else if (pcount >= 3 && okp[2] && s2) {
            memcpy(s2, par_bufs[2], YAMFS_BLOCK_SIZE);
            for (u32 j = 0; j < data; j++) if (j != a) gf_xor_scale(s2, data_bufs[j], gf_pow2(2u * j));
            u8 ig = gf_inv(gf_pow2(2u * a));
            for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) data_bufs[a][k] = gf_mul(s2[k], ig);
            okd[a] = true;
            ok = true;
        }
    } else if (nmiss == 2 && pcount >= 2 && okp[0] && okp[1] && s1) {
        u32 a = miss[0], b = miss[1];
        memcpy(s0, par_bufs[0], YAMFS_BLOCK_SIZE);
        memcpy(s1, par_bufs[1], YAMFS_BLOCK_SIZE);
        for (u32 j = 0; j < data; j++) {
            if (j == a || j == b) continue;
            gf_xor_scale(s0, data_bufs[j], 1u);
            gf_xor_scale(s1, data_bufs[j], gf_pow2(j));
        }
        yamfs_rs_solve2(a, b, s0, s1, data_bufs[a], data_bufs[b]);
        okd[a] = true;
        okd[b] = true;
        ok = true;
    } else if (nmiss == 3 && pcount >= 3 && okp[0] && okp[1] && okp[2] && s1 && s2) {
        u32 a = miss[0], b = miss[1], c = miss[2];
        memcpy(s0, par_bufs[0], YAMFS_BLOCK_SIZE);
        memcpy(s1, par_bufs[1], YAMFS_BLOCK_SIZE);
        memcpy(s2, par_bufs[2], YAMFS_BLOCK_SIZE);
        for (u32 j = 0; j < data; j++) {
            if (j == a || j == b || j == c) continue;
            gf_xor_scale(s0, data_bufs[j], 1u);
            gf_xor_scale(s1, data_bufs[j], gf_pow2(j));
            gf_xor_scale(s2, data_bufs[j], gf_pow2(2u * j));
        }
        ok = yamfs_rs_solve3(a, b, c, s0, s1, s2, data_bufs[a], data_bufs[b], data_bufs[c]);
        if (ok) { okd[a] = true; okd[b] = true; okd[c] = true; }
    }
    kfree(s0);
    if (s1) kfree(s1);
    if (s2) kfree(s2);
    return ok;
}

static bool yamfs_raidz_read_stripe_slot(yamfs_vol_t *v, u64 stripe, u32 target_idx, void *buf) {
    u32 n = v->member_count;
    u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
    u32 data = n - pcount;
    if (target_idx >= data) return false;
    if (yamfs_member_read(v, target_idx, stripe, buf)) return true;
    if (v->members[target_idx].online) {
        v->members[target_idx].online = false;
        v->pool_errors++;
    }
    u8 *dbufs[YAMFS_POOL_MAX_DEVS];
    u8 *pbufs[3] = { NULL, NULL, NULL };
    bool okd[YAMFS_POOL_MAX_DEVS];
    bool okp[3] = { false, false, false };
    memset(dbufs, 0, sizeof(dbufs));
    memset(okd, 0, sizeof(okd));
    bool alloc_ok = true;
    for (u32 j = 0; j < data; j++) {
        dbufs[j] = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        if (!dbufs[j]) alloc_ok = false;
    }
    for (u32 p = 0; p < pcount; p++) {
        pbufs[p] = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        if (!pbufs[p]) alloc_ok = false;
    }
    bool ok = false;
    if (alloc_ok) {
        for (u32 j = 0; j < data; j++) {
            if (j == target_idx) { okd[j] = false; continue; }
            u64 b = stripe * data + j;
            if (b >= v->total_blocks) { memset(dbufs[j], 0, YAMFS_BLOCK_SIZE); okd[j] = true; continue; }
            okd[j] = yamfs_member_read(v, j, stripe, dbufs[j]);
            if (!okd[j] && v->members[j].online) { v->members[j].online = false; v->pool_errors++; }
        }
        for (u32 p = 0; p < pcount; p++) {
            okp[p] = yamfs_member_read(v, data + p, stripe, pbufs[p]);
            if (!okp[p] && v->members[data + p].online) {
                v->members[data + p].online = false;
                v->pool_errors++;
            }
        }
        ok = yamfs_rs_reconstruct_stripe(data, pcount, dbufs, okd, pbufs, okp);
        if (ok) {
            memcpy(buf, dbufs[target_idx], YAMFS_BLOCK_SIZE);
            v->pool_degraded_reads++;
        }
    }
    for (u32 j = 0; j < data; j++) if (dbufs[j]) kfree(dbufs[j]);
    for (u32 p = 0; p < pcount; p++) if (pbufs[p]) kfree(pbufs[p]);
    return ok;
}

static bool yamfs_raidz_read_blk(yamfs_vol_t *v, u64 blk, void *buf) {
    u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
    u32 data = v->member_count - pcount;
    return yamfs_raidz_read_stripe_slot(v, blk / data, (u32)(blk % data), buf);
}

static bool yamfs_raidz_write_blk(yamfs_vol_t *v, u64 blk, const void *buf) {
    gf_init();
    u32 n = v->member_count;
    u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
    u32 data = n - pcount;
    u64 stripe = blk / data;
    u32 idx = (u32)(blk % data);

    u8 *pbufs[3] = { NULL, NULL, NULL };
    u8 *tmp = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    bool alloc_ok = (tmp != NULL);
    for (u32 p = 0; p < pcount; p++) {
        pbufs[p] = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        if (!pbufs[p]) alloc_ok = false;
    }
    if (!alloc_ok) {
        if (tmp) kfree(tmp);
        for (u32 p = 0; p < pcount; p++) if (pbufs[p]) kfree(pbufs[p]);
        return false;
    }
    for (u32 p = 0; p < pcount; p++) memset(pbufs[p], 0, YAMFS_BLOCK_SIZE);

    bool sib_ok = true;
    for (u32 j = 0; j < data; j++) {
        const u8 *src = NULL;
        if (j == idx) {
            src = (const u8 *)buf;
        } else {
            u64 sb = stripe * data + j;
            if (sb >= v->total_blocks) {
                memset(tmp, 0, YAMFS_BLOCK_SIZE);
            } else if (!yamfs_raidz_read_stripe_slot(v, stripe, j, tmp)) {
                sib_ok = false;
                break;
            }
            src = tmp;
        }
        gf_xor_scale(pbufs[0], src, 1u);
        if (pcount >= 2) gf_xor_scale(pbufs[1], src, gf_pow2(j));
        if (pcount >= 3) gf_xor_scale(pbufs[2], src, gf_pow2(2u * j));
    }

    bool ok = false;
    if (sib_ok) {
        bool dok = yamfs_member_write(v, idx, stripe, buf);
        if (!dok && v->members[idx].online) {
            v->members[idx].online = false;
            v->pool_errors++;
        }
        u32 pok_cnt = 0;
        for (u32 p = 0; p < pcount; p++) {
            if (yamfs_member_write(v, data + p, stripe, pbufs[p])) {
                pok_cnt++;
            } else if (v->members[data + p].online) {
                v->members[data + p].online = false;
                v->pool_errors++;
            }
        }
        ok = dok || (pok_cnt >= 1u);
    }

    kfree(tmp);
    for (u32 p = 0; p < pcount; p++) kfree(pbufs[p]);
    return ok;
}

static bool yamfs_dev_read_blk(yamfs_vol_t *v, u64 blk, void *buf) {
    if (!v || blk >= v->total_blocks) return false;
    if (v->member_count > 1 && v->pool_mode != 0) {
        if (yamfs_mode_is_raidz(v->pool_mode) && blk >= 4)
            return yamfs_raidz_read_blk(v, blk, buf);
        if (v->pool_mode == YAMFS_POOL_RAID10 && blk >= 4) {
            u32 pairs = v->member_count / 2u;
            u32 pair = (u32)(blk % pairs);
            u64 pblk = blk / pairs;
            for (u32 side = 0; side < 2u; side++) {
                u32 idx = pair * 2u + side;
                if (!v->members[idx].online) continue;
                if (yamfs_member_read(v, idx, pblk, buf)) return true;
                v->members[idx].online = false;
                v->pool_errors++;
            }
            return false;
        }
        for (u32 i = 0; i < v->member_count; i++) {
            if (!v->members[i].online) continue;
            if (yamfs_member_read(v, i, blk, buf)) return true;
            v->members[i].online = false;
            v->pool_errors++;
        }
        return false;
    }
    if (!v->dev || !v->dev->read) return false;
    u64 lba = v->part_start_lba + blk * v->sec_per_blk;
    return v->dev->read(v->dev, lba, v->sec_per_blk, buf) == 0;
}

static bool yamfs_dev_write_blk(yamfs_vol_t *v, u64 blk, const void *buf) {
    if (!v || blk >= v->total_blocks) return false;
    if (v->member_count > 1 && v->pool_mode != 0) {
        if (yamfs_mode_is_raidz(v->pool_mode) && blk >= 4)
            return yamfs_raidz_write_blk(v, blk, buf);
        if (v->pool_mode == YAMFS_POOL_RAID10 && blk >= 4) {
            u32 pairs = v->member_count / 2u;
            u32 pair = (u32)(blk % pairs);
            u64 pblk = blk / pairs;
            bool any = false;
            for (u32 side = 0; side < 2u; side++) {
                u32 idx = pair * 2u + side;
                if (!v->members[idx].online) continue;
                if (yamfs_member_write(v, idx, pblk, buf)) any = true;
                else { v->members[idx].online = false; v->pool_errors++; }
            }
            return any;
        }
        bool any = false;
        for (u32 i = 0; i < v->member_count; i++) {
            if (!v->members[i].online) continue;
            if (yamfs_member_write(v, i, blk, buf)) any = true;
            else {
                v->members[i].online = false;
                v->pool_errors++;
            }
        }
        return any;
    }
    if (!v->dev || !v->dev->write || v->dev->read_only) return false;
    u64 lba = v->part_start_lba + blk * v->sec_per_blk;
    return v->dev->write(v->dev, lba, v->sec_per_blk, buf) == 0;
}

static void yamfs_dev_flush(yamfs_vol_t *v) {
    if (!v) return;
    if (v->member_count > 1 && v->pool_mode != 0) {
        for (u32 i = 0; i < v->member_count; i++) {
            if (v->members[i].online && v->members[i].dev && v->members[i].dev->flush)
                (void)v->members[i].dev->flush(v->members[i].dev);
        }
        return;
    }
    if (v->dev && v->dev->flush) (void)v->dev->flush(v->dev);
}

static inline bool bmp_get(const u8 *bmp, u64 b) {
    return (bmp[b >> 3] & (1u << (b & 7u))) != 0;
}
static inline void bmp_set(u8 *bmp, u64 b) {
    bmp[b >> 3] |= (u8)(1u << (b & 7u));
}
static inline void bmp_clr(u8 *bmp, u64 b) {
    bmp[b >> 3] &= (u8)~(1u << (b & 7u));
}

static u64 yamfs_alloc_blk(yamfs_vol_t *v) {
    if (!v || v->free_blocks == 0) return 0;
    u64 start = v->alloc_cursor < 4 ? 4 : v->alloc_cursor;
    for (u64 pass = 0; pass < 2; pass++) {
        u64 lo = (pass == 0) ? start : 4;
        u64 hi = (pass == 0) ? v->total_blocks : start;
        for (u64 b = lo; b < hi; b++) {
            if (!bmp_get(v->live_bmp, b) &&
                !bmp_get(v->pre_tx_bmp, b) &&
                !bmp_get(v->snap_pin_bmp, b)) {
                bmp_set(v->live_bmp, b);
                v->free_blocks--;
                v->alloc_cursor = (b + 1 < v->total_blocks) ? (b + 1) : 4;
                v->tx_dirty = true;
                return b;
            }
        }
    }
    return 0;
}

static void yamfs_free_blk(yamfs_vol_t *v, u64 b) {
    if (!v || b < 4 || b >= v->total_blocks) return;
    if (bmp_get(v->live_bmp, b)) {
        bmp_clr(v->live_bmp, b);
        v->free_blocks++;
        v->tx_dirty = true;
    }
}

/* Snapshot pinning marks live blocks so snapshots stay immutable under CoW */
static void yamfs_recompute_snap_pins(yamfs_vol_t *v) {
    usize bmp_bytes = (usize)v->bmp_blk_count * YAMFS_BLOCK_SIZE;
    memset(v->snap_pin_bmp, 0, bmp_bytes);
    yamfs_bmp_index_t *idx = (yamfs_bmp_index_t *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *tmp = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!idx || !tmp) {
        if (idx) kfree(idx);
        if (tmp) kfree(tmp);
        return;
    }
    for (u32 s = 0; s < v->snap_count; s++) {
        u64 idx_blk = v->snaps[s].bitmap_index_block;
        if (!idx_blk || idx_blk >= v->total_blocks) continue;
        if (!yamfs_dev_read_blk(v, idx_blk, idx)) continue;
        if (!yamfs_k_block_verify(saddr(idx), 0)) continue;
        bmp_set(v->snap_pin_bmp, idx_blk);
        for (u32 i = 0; i < v->bmp_blk_count && i < 508; i++) {
            if (idx->ptrs[i] == 0) continue;
            bmp_set(v->snap_pin_bmp, idx->ptrs[i]);
            if (yamfs_dev_read_blk(v, idx->ptrs[i], tmp)) {
                usize off = (usize)i * YAMFS_BLOCK_SIZE;
                for (usize k = 0; k < YAMFS_BLOCK_SIZE && (off + k) < bmp_bytes; k++) {
                    v->snap_pin_bmp[off + k] |= tmp[k];
                }
            }
        }
    }
    kfree(tmp);
    kfree(idx);
}

static bool yamfs_commit_tx(yamfs_vol_t *v) {
    if (!v || !v->mounted) return false;
    if (!v->tx_dirty) return true;

    u64 new_gen = v->gen + 1ULL;

    /* 1. CoW allocate and write snapshot table */
    yamfs_snap_blk_t *sblk = (yamfs_snap_blk_t *)kmalloc(YAMFS_BLOCK_SIZE);
    yamfs_bmp_index_t *bidx = (yamfs_bmp_index_t *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *bmp_chunk = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    yamfs_sb_t *sb = (yamfs_sb_t *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!sblk || !bidx || !bmp_chunk || !sb) {
        if (sblk) kfree(sblk);
        if (bidx) kfree(bidx);
        if (bmp_chunk) kfree(bmp_chunk);
        if (sb) kfree(sb);
        return false;
    }

    if (v->snap_table_block >= 4) yamfs_free_blk(v, v->snap_table_block);
    if (v->bitmap_index_block >= 4) yamfs_free_blk(v, v->bitmap_index_block);

    /* Reuse bidx briefly to free previous bitmap chunks, avoiding stack allocation */
    memset(bidx, 0, YAMFS_BLOCK_SIZE);
    if (v->bitmap_index_block >= 4 &&
        yamfs_dev_read_blk(v, v->bitmap_index_block, bidx) &&
        yamfs_k_block_verify(saddr(bidx), 0)) {
        for (u32 i = 0; i < v->bmp_blk_count && i < 508; i++) {
            if (bidx->ptrs[i] >= 4) yamfs_free_blk(v, bidx->ptrs[i]);
        }
    }

    u64 new_snap_blk = yamfs_alloc_blk(v);
    u64 new_bidx_blk = yamfs_alloc_blk(v);
    u64 *new_bmp_blks = (u64 *)bmp_chunk;
    memset(new_bmp_blks, 0, YAMFS_MAX_BMP_BLOCKS * sizeof(u64));
    bool alloc_ok = (new_snap_blk != 0 && new_bidx_blk != 0);
    for (u32 i = 0; i < v->bmp_blk_count && alloc_ok; i++) {
        new_bmp_blks[i] = yamfs_alloc_blk(v);
        if (!new_bmp_blks[i]) alloc_ok = false;
    }
    if (!alloc_ok) {
        kfree(sblk); kfree(bidx); kfree(bmp_chunk); kfree(sb);
        return false;
    }

    memset(sblk, 0, YAMFS_BLOCK_SIZE);
    sblk->hdr.magic = YAMFS_NODE_MAGIC;
    sblk->hdr.nr_items = v->snap_count;
    sblk->hdr.gen = new_gen;
    sblk->hdr.self_block = new_snap_blk;
    for (u32 i = 0; i < v->snap_count && i < YAMFS_MAX_SNAPSHOTS; i++) {
        sblk->entries[i] = v->snaps[i];
    }
    (void)yamfs_k_block_seal(saddr(sblk));

    memset(bidx, 0, YAMFS_BLOCK_SIZE);
    bidx->hdr.magic = YAMFS_NODE_MAGIC;
    bidx->hdr.nr_items = v->bmp_blk_count;
    bidx->hdr.gen = new_gen;
    bidx->hdr.self_block = new_bidx_blk;
    for (u32 i = 0; i < v->bmp_blk_count; i++) {
        bidx->ptrs[i] = new_bmp_blks[i];
    }
    (void)yamfs_k_block_seal(saddr(bidx));

    /* Write CoW bitmap chunks (read block numbers from bidx since bmp_chunk is overwritten) */
    for (u32 i = 0; i < v->bmp_blk_count; i++) {
        memcpy(bmp_chunk, v->live_bmp + (usize)i * YAMFS_BLOCK_SIZE, YAMFS_BLOCK_SIZE);
        if (!yamfs_dev_write_blk(v, bidx->ptrs[i], bmp_chunk)) {
            kfree(sblk); kfree(bidx); kfree(bmp_chunk); kfree(sb);
            return false;
        }
    }
    if (!yamfs_dev_write_blk(v, new_bidx_blk, bidx) ||
        !yamfs_dev_write_blk(v, new_snap_blk, sblk)) {
        kfree(sblk); kfree(bidx); kfree(bmp_chunk); kfree(sb);
        return false;
    }

    /* Barrier 1 before alternating superblock root flip */
    yamfs_dev_flush(v);

    memset(sb, 0, YAMFS_BLOCK_SIZE);
    sb->magic              = YAMFS_MAGIC;
    sb->version            = 1;
    sb->block_size         = YAMFS_BLOCK_SIZE;
    sb->gen                = new_gen;
    sb->total_blocks       = v->total_blocks;
    sb->free_blocks        = v->free_blocks;
    sb->root_tree_block    = v->root_tree_block;
    sb->snap_table_block   = new_snap_blk;
    sb->bitmap_index_block = new_bidx_blk;
    sb->next_ino           = v->next_ino;
    sb->root_ino           = YAMFS_ROOT_INO;
    (void)yamfs_k_superblock_seal(saddr(sb));

    u64 sb_blk = (new_gen & 1ULL) ? YAMFS_SB_SLOT0_BLK : YAMFS_SB_SLOT1_BLK;
    bool sb_ok = yamfs_dev_write_blk(v, sb_blk, sb);
    yamfs_dev_flush(v);

    kfree(sblk); kfree(bidx); kfree(bmp_chunk); kfree(sb);
    if (!sb_ok) return false;

    v->gen                = new_gen;
    v->snap_table_block   = new_snap_blk;
    v->bitmap_index_block = new_bidx_blk;
    v->active_sb_slot     = (u32)((new_gen & 1ULL) ? 0u : 1u);
    memcpy(v->pre_tx_bmp, v->live_bmp, (usize)v->bmp_blk_count * YAMFS_BLOCK_SIZE);
    v->tx_dirty = false;
    return true;
}

/* ---- CoW B+Tree Engine ---- */

/* Structural validation for a B+tree node block. CRC32C proves the block was
 * not corrupted in transit, but a hostile/corrupted image can still contain a
 * correctly-sealed block whose nr_items or leaf data offsets point outside the
 * 4096-byte block. Validate every count/offset before iterating. */
static bool yamfs_validate_node_block(const u8 *node, usize len) {
    if (!node || len < YAMFS_BLOCK_SIZE) return false;
    const yamfs_node_hdr_t *hdr = (const yamfs_node_hdr_t *)node;
    if (hdr->magic != YAMFS_NODE_MAGIC) return false;
    usize item_base = sizeof(yamfs_node_hdr_t);
    if (hdr->level == 0) {
        if (hdr->nr_items > (YAMFS_BLOCK_SIZE - item_base) / sizeof(yamfs_leaf_item_t)) return false;
        const yamfs_leaf_item_t *items = (const yamfs_leaf_item_t *)(node + item_base);
        for (u32 i = 0; i < hdr->nr_items; i++) {
            u32 off = items[i].data_off;
            u32 dlen = items[i].data_len;
            if (dlen == 0) continue;
            if (off < item_base || off >= YAMFS_BLOCK_SIZE) return false;
            if (dlen > YAMFS_BLOCK_SIZE - off) return false;
        }
        return true;
    }
    if (hdr->level > 8) return false;
    if (hdr->nr_items > (YAMFS_BLOCK_SIZE - item_base) / sizeof(yamfs_key_ptr_t)) return false;
    return true;
}

static bool btree_read_verify(yamfs_vol_t *v, u64 blk, u8 *buf) {
    if (!v || !blk || !yamfs_dev_read_blk(v, blk, buf)) return false;
    if (!yamfs_k_block_verify(saddr(buf), (i64)v->gen + 1LL)) {
        v->crc_errors++;
        kprintf("[YAMFS] CRC32C metadata mismatch on block=%lu\n", blk);
        return false;
    }
    if (!yamfs_validate_node_block(buf, YAMFS_BLOCK_SIZE)) {
        v->crc_errors++;
        kprintf("[YAMFS] malformed B+tree node on block=%lu\n", blk);
        return false;
    }
    return true;
}

/* Phase 5 fuzz harness entry point: run superblock/block seal verification,
 * structural B+tree node validation, and LZ4 decompression over an untrusted
 * block image without touching any on-disk state. Returns the number of parser
 * checks exercised (always > 0 on success). */
int yamfs_fuzz_parse(const u8 *data, usize len) {
    if (!data || len == 0) return -1;
    u8 *blk = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *out = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!blk || !out) {
        if (blk) kfree(blk);
        if (out) kfree(out);
        return -1;
    }
    memset(blk, 0, YAMFS_BLOCK_SIZE);
    usize n = len < YAMFS_BLOCK_SIZE ? len : YAMFS_BLOCK_SIZE;
    memcpy(blk, data, n);

    int checks = 0;
    (void)yamfs_k_superblock_verify(saddr(blk));
    checks++;
    (void)yamfs_k_block_verify(saddr(blk), 0);
    (void)yamfs_k_block_verify(saddr(blk), 1);
    (void)yamfs_k_block_verify(saddr(blk), -1);
    checks++;
    (void)yamfs_validate_node_block(blk, YAMFS_BLOCK_SIZE);
    checks++;
    (void)yamfs_k_lz4_decompress(saddr(blk), (i64)n, saddr(out), (i64)YAMFS_BLOCK_SIZE);
    checks++;

    kfree(blk);
    kfree(out);
    return checks;
}

static bool btree_lookup_exact(yamfs_vol_t *v, const yamfs_key_t *key,
                               void *val_out, u16 *len_out) {
    u64 root_blk = v ? yamfs_cur_root(v) : 0;
    if (!v || !key || !root_blk) return false;
    u8 *node = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!node) return false;

    u64 blk = root_blk;
    for (u32 depth = 0; depth < 16; depth++) {
        if (!btree_read_verify(v, blk, node)) {
            kfree(node);
            return false;
        }
        yamfs_node_hdr_t *hdr = (yamfs_node_hdr_t *)node;
        if (hdr->level == 0) {
            yamfs_leaf_item_t *items = (yamfs_leaf_item_t *)(node + sizeof(yamfs_node_hdr_t));
            for (u32 i = 0; i < hdr->nr_items; i++) {
                i64 c = yamfs_k_key_cmp(saddr(&items[i].key), saddr(key));
                if (c == 0) {
                    if (val_out && items[i].data_len > 0) {
                        u16 copy = items[i].data_len;
                        if (len_out && *len_out < copy) copy = *len_out;
                        memcpy(val_out, node + items[i].data_off, copy);
                    }
                    if (len_out) *len_out = items[i].data_len;
                    kfree(node);
                    return true;
                }
                if (c > 0) break;
            }
            kfree(node);
            return false;
        }
        yamfs_key_ptr_t *ptrs = (yamfs_key_ptr_t *)(node + sizeof(yamfs_node_hdr_t));
        if (hdr->nr_items == 0) {
            kfree(node);
            return false;
        }
        u32 child_idx = 0;
        for (u32 i = 1; i < hdr->nr_items; i++) {
            if (yamfs_k_key_cmp(saddr(&ptrs[i].key), saddr(key)) <= 0) child_idx = i;
            else break;
        }
        blk = ptrs[child_idx].child_block;
    }

    kfree(node);
    return false;
}

/* Enumerate leaves in sorted key order starting >= min_key; callback stops if returns false */
typedef bool (*btree_iter_cb)(const yamfs_key_t *key, const void *val, u16 len, void *ctx);

static bool btree_walk_node(yamfs_vol_t *v, u64 blk, const yamfs_key_t *min_key,
                            const yamfs_key_t *max_key, btree_iter_cb cb, void *ctx, bool *stop) {
    if (*stop || !blk) return true;
    u8 *node = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!node) return false;
    if (!btree_read_verify(v, blk, node)) {
        kfree(node);
        return false;
    }
    yamfs_node_hdr_t *hdr = (yamfs_node_hdr_t *)node;
    if (hdr->level == 0) {
        yamfs_leaf_item_t *items = (yamfs_leaf_item_t *)(node + sizeof(yamfs_node_hdr_t));
        for (u32 i = 0; i < hdr->nr_items && !*stop; i++) {
            if (min_key && yamfs_k_key_cmp(saddr(&items[i].key), saddr(min_key)) < 0) continue;
            if (max_key && yamfs_k_key_cmp(saddr(&items[i].key), saddr(max_key)) > 0) {
                *stop = true;
                break;
            }
            if (!cb(&items[i].key, node + items[i].data_off, items[i].data_len, ctx)) {
                *stop = true;
                break;
            }
        }
        kfree(node);
        return true;
    }

    yamfs_key_ptr_t *ptrs = (yamfs_key_ptr_t *)(node + sizeof(yamfs_node_hdr_t));
    for (u32 i = 0; i < hdr->nr_items && !*stop; i++) {
        if (max_key && i > 0 && yamfs_k_key_cmp(saddr(&ptrs[i].key), saddr(max_key)) > 0) {
            *stop = true;
            break;
        }
        if (min_key && i + 1 < hdr->nr_items &&
            yamfs_k_key_cmp(saddr(&ptrs[i + 1].key), saddr(min_key)) <= 0) {
            continue;
        }
        if (!btree_walk_node(v, ptrs[i].child_block, min_key, max_key, cb, ctx, stop)) {
            kfree(node);
            return false;
        }
    }
    kfree(node);
    return true;
}

typedef struct {
    yamfs_key_t key;
    u16         len;
    u8         *data;
} leaf_mem_item_t;

static bool leaf_write_packed(yamfs_vol_t *v, leaf_mem_item_t *items, u32 start, u32 count,
                              u64 *out_blk, yamfs_key_t *out_min_key) {
    u8 *buf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!buf) return false;
    memset(buf, 0, YAMFS_BLOCK_SIZE);

    u64 b = yamfs_alloc_blk(v);
    if (!b) { kfree(buf); return false; }

    yamfs_node_hdr_t *hdr = (yamfs_node_hdr_t *)buf;
    hdr->magic      = YAMFS_NODE_MAGIC;
    hdr->level      = 0;
    hdr->nr_items   = count;
    hdr->gen        = v->gen + 1ULL;
    hdr->self_block = b;

    yamfs_leaf_item_t *slots = (yamfs_leaf_item_t *)(buf + sizeof(yamfs_node_hdr_t));
    u32 tail = YAMFS_BLOCK_SIZE;
    for (u32 i = 0; i < count; i++) {
        leaf_mem_item_t *it = &items[start + i];
        tail -= it->len;
        slots[i].key      = it->key;
        slots[i].data_off = (u16)tail;
        slots[i].data_len = it->len;
        if (it->len > 0 && it->data) memcpy(buf + tail, it->data, it->len);
    }

    if (out_min_key && count > 0) *out_min_key = items[start].key;
    (void)yamfs_k_block_seal(saddr(buf));
    bool ok = yamfs_dev_write_blk(v, b, buf);
    kfree(buf);
    if (!ok) { yamfs_free_blk(v, b); return false; }
    *out_blk = b;
    return true;
}

static bool btree_cow_upsert_node(yamfs_vol_t *v, u64 blk, const yamfs_key_t *key,
                                  const void *val, u16 val_len,
                                  u64 *out_blk, yamfs_key_t *out_min_key,
                                  u64 *split_blk, yamfs_key_t *split_key) {
    *split_blk = 0;
    u8 *node = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!node) return false;
    if (!btree_read_verify(v, blk, node)) { kfree(node); return false; }

    yamfs_node_hdr_t *hdr = (yamfs_node_hdr_t *)node;
    if (hdr->level == 0) {
        u32 n = hdr->nr_items;
        leaf_mem_item_t *arr = (leaf_mem_item_t *)kmalloc((usize)(n + 1u) * sizeof(leaf_mem_item_t));
        if (!arr) { kfree(node); return false; }
        memset(arr, 0, (usize)(n + 1u) * sizeof(leaf_mem_item_t));

        yamfs_leaf_item_t *slots = (yamfs_leaf_item_t *)(node + sizeof(yamfs_node_hdr_t));
        bool replaced = false;
        u32 out_n = 0;
        usize total_payload = val_len;
        for (u32 i = 0; i < n; i++) {
            i64 cmp = yamfs_k_key_cmp(saddr(&slots[i].key), saddr(key));
            if (cmp == 0) {
                arr[out_n].key  = *key;
                arr[out_n].len  = val_len;
                arr[out_n].data = (u8 *)val;
                out_n++;
                replaced = true;
            } else {
                if (!replaced && cmp > 0) {
                    arr[out_n].key  = *key;
                    arr[out_n].len  = val_len;
                    arr[out_n].data = (u8 *)val;
                    out_n++;
                    replaced = true;
                }
                arr[out_n].key  = slots[i].key;
                arr[out_n].len  = slots[i].data_len;
                arr[out_n].data = node + slots[i].data_off;
                total_payload += slots[i].data_len;
                out_n++;
            }
        }
        if (!replaced) {
            arr[out_n].key  = *key;
            arr[out_n].len  = val_len;
            arr[out_n].data = (u8 *)val;
            out_n++;
        }

        usize need = sizeof(yamfs_node_hdr_t) + (usize)out_n * sizeof(yamfs_leaf_item_t) + total_payload;
        bool ok = false;
        if (need <= YAMFS_BLOCK_SIZE) {
            ok = leaf_write_packed(v, arr, 0, out_n, out_blk, out_min_key);
        } else if (out_n >= 2) {
            u32 mid = out_n / 2u;
            /* Ensure left fits cleanly within 4096 B */
            while (mid > 1) {
                usize lsz = sizeof(yamfs_node_hdr_t) + (usize)mid * sizeof(yamfs_leaf_item_t);
                for (u32 k = 0; k < mid; k++) lsz += arr[k].len;
                if (lsz <= YAMFS_BLOCK_SIZE) break;
                mid--;
            }
            if (leaf_write_packed(v, arr, 0, mid, out_blk, out_min_key) &&
                leaf_write_packed(v, arr, mid, out_n - mid, split_blk, split_key)) {
                ok = true;
            }
        }
        kfree(arr);
        kfree(node);
        if (ok) yamfs_free_blk(v, blk);
        return ok;
    }

    /* Internal node CoW */
    yamfs_key_ptr_t *ptrs = (yamfs_key_ptr_t *)(node + sizeof(yamfs_node_hdr_t));
    u32 n = hdr->nr_items;
    u32 cidx = 0;
    for (u32 i = 1; i < n; i++) {
        if (yamfs_k_key_cmp(saddr(&ptrs[i].key), saddr(key)) <= 0) cidx = i;
        else break;
    }

    u64 child_new = 0, child_split_blk = 0;
    yamfs_key_t child_min_key, child_split_key;
    memset(&child_min_key, 0, sizeof(child_min_key));
    memset(&child_split_key, 0, sizeof(child_split_key));

    if (!btree_cow_upsert_node(v, ptrs[cidx].child_block, key, val, val_len,
                               &child_new, &child_min_key, &child_split_blk, &child_split_key)) {
        kfree(node);
        return false;
    }

    yamfs_key_ptr_t *np = (yamfs_key_ptr_t *)kmalloc((usize)(n + 1u) * sizeof(yamfs_key_ptr_t));
    if (!np) { kfree(node); return false; }

    u32 out_n = 0;
    for (u32 i = 0; i < n; i++) {
        if (i == cidx) {
            np[out_n].key = child_min_key;
            np[out_n].child_block = child_new;
            out_n++;
            if (child_split_blk) {
                np[out_n].key = child_split_key;
                np[out_n].child_block = child_split_blk;
                out_n++;
            }
        } else {
            np[out_n++] = ptrs[i];
        }
    }

    bool ok = false;
    if (out_n <= YAMFS_MAX_INTERNAL_KEYS) {
        u8 *nbuf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        u64 nb = yamfs_alloc_blk(v);
        if (nbuf && nb) {
            memset(nbuf, 0, YAMFS_BLOCK_SIZE);
            yamfs_node_hdr_t *nh = (yamfs_node_hdr_t *)nbuf;
            nh->magic = YAMFS_NODE_MAGIC;
            nh->level = hdr->level;
            nh->nr_items = out_n;
            nh->gen = v->gen + 1ULL;
            nh->self_block = nb;
            memcpy(nbuf + sizeof(yamfs_node_hdr_t), np, (usize)out_n * sizeof(yamfs_key_ptr_t));
            (void)yamfs_k_block_seal(saddr(nbuf));
            if (yamfs_dev_write_blk(v, nb, nbuf)) {
                *out_blk = nb;
                if (out_min_key) *out_min_key = np[0].key;
                ok = true;
            }
        }
        if (nbuf) kfree(nbuf);
    } else {
        u32 mid = out_n / 2u;
        u8 *lb = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        u8 *rb = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        u64 lnum = yamfs_alloc_blk(v);
        u64 rnum = yamfs_alloc_blk(v);
        if (lb && rb && lnum && rnum) {
            memset(lb, 0, YAMFS_BLOCK_SIZE);
            memset(rb, 0, YAMFS_BLOCK_SIZE);
            yamfs_node_hdr_t *lh = (yamfs_node_hdr_t *)lb;
            lh->magic = YAMFS_NODE_MAGIC; lh->level = hdr->level; lh->nr_items = mid;
            lh->gen = v->gen + 1ULL; lh->self_block = lnum;
            memcpy(lb + sizeof(yamfs_node_hdr_t), np, (usize)mid * sizeof(yamfs_key_ptr_t));
            (void)yamfs_k_block_seal(saddr(lb));

            yamfs_node_hdr_t *rh = (yamfs_node_hdr_t *)rb;
            rh->magic = YAMFS_NODE_MAGIC; rh->level = hdr->level; rh->nr_items = out_n - mid;
            rh->gen = v->gen + 1ULL; rh->self_block = rnum;
            memcpy(rb + sizeof(yamfs_node_hdr_t), np + mid, (usize)(out_n - mid) * sizeof(yamfs_key_ptr_t));
            (void)yamfs_k_block_seal(saddr(rb));

            if (yamfs_dev_write_blk(v, lnum, lb) && yamfs_dev_write_blk(v, rnum, rb)) {
                *out_blk = lnum;
                if (out_min_key) *out_min_key = np[0].key;
                *split_blk = rnum;
                *split_key = np[mid].key;
                ok = true;
            }
        }
        if (lb) kfree(lb);
        if (rb) kfree(rb);
    }

    kfree(np);
    kfree(node);
    if (ok) yamfs_free_blk(v, blk);
    return ok;
}

static bool btree_upsert(yamfs_vol_t *v, const yamfs_key_t *key, const void *val, u16 val_len) {
    u64 new_root = 0, split_blk = 0;
    yamfs_key_t min_k, split_k;
    memset(&min_k, 0, sizeof(min_k));
    memset(&split_k, 0, sizeof(split_k));

    if (!btree_cow_upsert_node(v, yamfs_cur_root(v), key, val, val_len,
                               &new_root, &min_k, &split_blk, &split_k)) {
        return false;
    }

    if (split_blk == 0) {
        yamfs_set_cur_root(v, new_root);
        return true;
    }

    /* Promote root height */
    u8 *rbuf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u64 rblk = yamfs_alloc_blk(v);
    if (!rbuf || !rblk) {
        if (rbuf) kfree(rbuf);
        return false;
    }
    u32 old_lvl = 0;
    if (yamfs_dev_read_blk(v, new_root, rbuf)) {
        old_lvl = ((yamfs_node_hdr_t *)rbuf)->level;
    }
    memset(rbuf, 0, YAMFS_BLOCK_SIZE);
    yamfs_node_hdr_t *rh = (yamfs_node_hdr_t *)rbuf;
    rh->magic      = YAMFS_NODE_MAGIC;
    rh->level      = old_lvl + 1u;
    rh->nr_items   = 2;
    rh->gen        = v->gen + 1ULL;
    rh->self_block = rblk;
    yamfs_key_ptr_t *ptrs = (yamfs_key_ptr_t *)(rbuf + sizeof(yamfs_node_hdr_t));
    ptrs[0].key = min_k;   ptrs[0].child_block = new_root;
    ptrs[1].key = split_k; ptrs[1].child_block = split_blk;
    (void)yamfs_k_block_seal(saddr(rbuf));
    bool ok = yamfs_dev_write_blk(v, rblk, rbuf);
    kfree(rbuf);
    if (ok) yamfs_set_cur_root(v, rblk);
    return ok;
}

static bool btree_cow_delete_node(yamfs_vol_t *v, u64 blk, const yamfs_key_t *key,
                                  bool *deleted, u64 *out_blk, yamfs_key_t *out_min_key) {
    u8 *node = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!node) return false;
    if (!btree_read_verify(v, blk, node)) { kfree(node); return false; }

    yamfs_node_hdr_t *hdr = (yamfs_node_hdr_t *)node;
    if (hdr->level == 0) {
        u32 n = hdr->nr_items;
        leaf_mem_item_t *arr = (leaf_mem_item_t *)kmalloc((usize)(n + 1u) * sizeof(leaf_mem_item_t));
        if (!arr) { kfree(node); return false; }
        yamfs_leaf_item_t *slots = (yamfs_leaf_item_t *)(node + sizeof(yamfs_node_hdr_t));
        u32 out_n = 0;
        for (u32 i = 0; i < n; i++) {
            if (yamfs_k_key_cmp(saddr(&slots[i].key), saddr(key)) == 0) {
                *deleted = true;
                continue;
            }
            arr[out_n].key  = slots[i].key;
            arr[out_n].len  = slots[i].data_len;
            arr[out_n].data = node + slots[i].data_off;
            out_n++;
        }
        bool ok = true;
        if (*deleted) {
            ok = leaf_write_packed(v, arr, 0, out_n, out_blk, out_min_key);
            if (ok) yamfs_free_blk(v, blk);
        } else {
            *out_blk = blk;
        }
        kfree(arr);
        kfree(node);
        return ok;
    }

    yamfs_key_ptr_t *ptrs = (yamfs_key_ptr_t *)(node + sizeof(yamfs_node_hdr_t));
    u32 n = hdr->nr_items;
    u32 cidx = 0;
    for (u32 i = 1; i < n; i++) {
        if (yamfs_k_key_cmp(saddr(&ptrs[i].key), saddr(key)) <= 0) cidx = i;
        else break;
    }
    u64 child_new = ptrs[cidx].child_block;
    yamfs_key_t cmin;
    memset(&cmin, 0, sizeof(cmin));
    if (!btree_cow_delete_node(v, ptrs[cidx].child_block, key, deleted, &child_new, &cmin)) {
        kfree(node);
        return false;
    }
    if (!*deleted) {
        *out_blk = blk;
        kfree(node);
        return true;
    }

    u8 *nbuf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u64 nb = yamfs_alloc_blk(v);
    if (!nbuf || !nb) {
        if (nbuf) kfree(nbuf);
        kfree(node);
        return false;
    }
    memcpy(nbuf, node, YAMFS_BLOCK_SIZE);
    yamfs_node_hdr_t *nh = (yamfs_node_hdr_t *)nbuf;
    nh->gen = v->gen + 1ULL;
    nh->self_block = nb;
    yamfs_key_ptr_t *nptrs = (yamfs_key_ptr_t *)(nbuf + sizeof(yamfs_node_hdr_t));
    nptrs[cidx].child_block = child_new;
    (void)yamfs_k_block_seal(saddr(nbuf));
    bool ok = yamfs_dev_write_blk(v, nb, nbuf);
    kfree(nbuf);
    kfree(node);
    if (ok) {
        yamfs_free_blk(v, blk);
        *out_blk = nb;
        if (out_min_key) *out_min_key = nptrs[0].key;
    }
    return ok;
}

static bool btree_delete(yamfs_vol_t *v, const yamfs_key_t *key) {
    bool deleted = false;
    u64 cur_root = yamfs_cur_root(v);
    u64 new_root = cur_root;
    yamfs_key_t mk;
    memset(&mk, 0, sizeof(mk));
    if (!btree_cow_delete_node(v, cur_root, key, &deleted, &new_root, &mk)) return false;
    if (deleted) yamfs_set_cur_root(v, new_root);
    return deleted;
}

/* ---- POSIX Path / Inode / Dir Helpers ---- */

static inline yamfs_key_t make_inode_key(u64 ino) {
    yamfs_key_t k;
    memset(&k, 0, sizeof(k));
    k.objectid = ino;
    k.type     = YAMFS_KEY_INODE;
    return k;
}

static inline yamfs_key_t make_extent_key(u64 ino, u64 aligned_off) {
    yamfs_key_t k;
    memset(&k, 0, sizeof(k));
    k.objectid = ino;
    k.type     = YAMFS_KEY_EXTENT;
    k.offset   = aligned_off;
    return k;
}

typedef struct {
    const char *name;
    usize       name_len;
    bool        found;
    yamfs_key_t found_key;
    u64         child_ino;
    u8          file_type;
    u64         max_seq_plus1;
} dir_find_ctx_t;

static bool dir_find_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    dir_find_ctx_t *ctx = (dir_find_ctx_t *)p;
    if (len < sizeof(yamfs_dir_val_t)) return true;
    const yamfs_dir_val_t *dv = (const yamfs_dir_val_t *)val;
    u64 seq = key->offset & 0xFFULL;
    if (seq + 1ULL > ctx->max_seq_plus1) ctx->max_seq_plus1 = seq + 1ULL;
    if (dv->name_len == ctx->name_len &&
        memcmp(dv->name, ctx->name, ctx->name_len) == 0) {
        ctx->found     = true;
        ctx->found_key = *key;
        ctx->child_ino = dv->child_ino;
        ctx->file_type = dv->file_type;
        return false;
    }
    return true;
}

static bool yamfs_dir_lookup_child(yamfs_vol_t *v, u64 dir_ino, const char *name,
                                   u64 *child_ino_out, yamfs_key_t *key_out,
                                   u64 *next_free_offset_out) {
    usize nlen = strlen(name);
    u64 h = (u64)yamfs_k_name_hash(saddr(name), (i64)nlen) & ~0xFFULL;
    yamfs_key_t lo, hi;
    memset(&lo, 0, sizeof(lo));
    memset(&hi, 0, sizeof(hi));
    lo.objectid = dir_ino; lo.type = YAMFS_KEY_DIR; lo.offset = h;
    hi.objectid = dir_ino; hi.type = YAMFS_KEY_DIR; hi.offset = h | 0xFFULL;

    dir_find_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.name     = name;
    ctx.name_len = nlen;
    bool stop = false;
    if (!btree_walk_node(v, yamfs_cur_root(v), &lo, &hi, dir_find_cb, &ctx, &stop)) return false;
    if (next_free_offset_out) *next_free_offset_out = h | (ctx.max_seq_plus1 & 0xFFULL);
    if (!ctx.found) return false;
    if (child_ino_out) *child_ino_out = ctx.child_ino;
    if (key_out) *key_out = ctx.found_key;
    return true;
}

static bool yamfs_get_inode_full(yamfs_vol_t *v, u64 ino, yamfs_inode_val_t *iv,
                                 char *target_out, usize target_cap) {
    u8 buf[384];
    u16 len = sizeof(buf);
    yamfs_key_t k = make_inode_key(ino);
    if (!btree_lookup_exact(v, &k, buf, &len) || len < sizeof(yamfs_inode_val_t)) return false;
    memcpy(iv, buf, sizeof(*iv));
    if (target_out && target_cap > 0) {
        u16 tlen = iv->target_len;
        if ((u16)(sizeof(*iv) + tlen) > len) tlen = (u16)(len - sizeof(*iv));
        if ((usize)tlen + 1u > target_cap) tlen = (u16)(target_cap - 1u);
        if (tlen > 0) memcpy(target_out, buf + sizeof(*iv), tlen);
        target_out[tlen] = 0;
    }
    return true;
}

static bool yamfs_put_inode_full(yamfs_vol_t *v, const yamfs_inode_val_t *iv, const char *target) {
    u8 buf[384];
    u16 tlen = (target && iv->target_len > 0) ? iv->target_len : 0;
    if (sizeof(*iv) + tlen > sizeof(buf)) tlen = (u16)(sizeof(buf) - sizeof(*iv));
    yamfs_inode_val_t tmp = *iv;
    tmp.target_len = tlen;
    memcpy(buf, &tmp, sizeof(tmp));
    if (tlen > 0) memcpy(buf + sizeof(tmp), target, tlen);
    yamfs_key_t k = make_inode_key(iv->ino);
    return btree_upsert(v, &k, buf, (u16)(sizeof(tmp) + tlen));
}

static bool yamfs_put_dir_entry(yamfs_vol_t *v, u64 parent_ino, const char *name, u64 child_ino, u8 ftype) {
    u64 free_off = 0;
    u64 existing = 0;
    if (yamfs_dir_lookup_child(v, parent_ino, name, &existing, NULL, &free_off)) return false;
    usize nlen = strlen(name);
    if (nlen == 0 || nlen >= YAMFS_MAX_NAME) return false;
    u8 buf[256];
    yamfs_dir_val_t *dv = (yamfs_dir_val_t *)buf;
    dv->child_ino = child_ino;
    dv->file_type = ftype;
    dv->name_len  = (u8)nlen;
    memcpy(dv->name, name, nlen);
    yamfs_key_t k;
    memset(&k, 0, sizeof(k));
    k.objectid = parent_ino;
    k.type     = YAMFS_KEY_DIR;
    k.offset   = free_off;
    return btree_upsert(v, &k, buf, (u16)(sizeof(yamfs_dir_val_t) + nlen));
}

static void split_parent_base(const char *path, char *parent, usize pcap, char *base, usize bcap) {
    parent[0] = 0; base[0] = 0;
    if (!path || path[0] != '/') return;
    usize len = strlen(path);
    while (len > 1 && path[len - 1] == '/') len--;
    usize last = 0;
    for (usize i = 1; i < len; i++) {
        if (path[i] == '/') last = i;
    }
    if (last == 0) {
        strncpy(parent, "/", pcap - 1); parent[pcap - 1] = 0;
        usize blen = len - 1;
        if (blen >= bcap) blen = bcap - 1;
        memcpy(base, path + 1, blen); base[blen] = 0;
        return;
    }
    usize plen = last < pcap - 1 ? last : pcap - 1;
    memcpy(parent, path, plen); parent[plen] = 0;
    usize blen = len - last - 1;
    if (blen >= bcap) blen = bcap - 1;
    memcpy(base, path + last + 1, blen); base[blen] = 0;
}

static bool yamfs_resolve_locked(yamfs_vol_t *v, const char *path, bool follow_last,
                                 u64 *ino_out, u64 *parent_ino_out, int depth) {
    if (!v || !path || path[0] != '/' || depth > 8) return false;
    if (strcmp(path, "/") == 0) {
        if (ino_out) *ino_out = YAMFS_ROOT_INO;
        if (parent_ino_out) *parent_ino_out = YAMFS_ROOT_INO;
        return true;
    }

    u64 cur = YAMFS_ROOT_INO;
    u64 par = YAMFS_ROOT_INO;
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char comp[YAMFS_MAX_NAME];
        usize n = 0;
        while (*p && *p != '/' && n + 1 < sizeof(comp)) comp[n++] = *p++;
        comp[n] = 0;
        while (*p && *p != '/') p++;
        bool is_last = true;
        for (const char *q = p; *q; q++) {
            if (*q != '/') { is_last = false; break; }
        }
        if (strcmp(comp, ".") == 0) continue;
        par = cur;
        u64 child = 0;
        if (!yamfs_dir_lookup_child(v, cur, comp, &child, NULL, NULL)) return false;

        yamfs_inode_val_t iv;
        char target[256];
        if (!yamfs_get_inode_full(v, child, &iv, target, sizeof(target))) return false;
        if ((iv.mode & YAM_S_IFMT) == YAM_S_IFLNK && (!is_last || follow_last)) {
            char next_path[384];
            if (target[0] == '/') {
                ksnprintf(next_path, sizeof(next_path), "%s%s", target, p);
            } else {
                /* Relative symlink against current path prefix up to parent */
                usize prefix_len = (usize)(p - path) - n;
                if (prefix_len >= sizeof(next_path)) prefix_len = sizeof(next_path) - 1;
                memcpy(next_path, path, prefix_len);
                next_path[prefix_len] = 0;
                ksnprintf(next_path + prefix_len, sizeof(next_path) - prefix_len, "%s%s", target, p);
            }
            u64 resolved = 0, rpar = 0;
            if (!yamfs_resolve_locked(v, next_path, follow_last, &resolved, &rpar, depth + 1)) {
                return false;
            }
            cur = resolved;
            par = rpar;
            break;
        }
        cur = child;
    }

    if (ino_out) *ino_out = cur;
    if (parent_ino_out) *parent_ino_out = par;
    return true;
}

/* ---- Probe / Format / Mount / Unmount ---- */

bool yamfs_probe(block_device_t *dev, u64 part_start_lba, u64 part_sectors) {
    if (!dev || !dev->read || dev->sector_size == 0) return false;
    u32 spb = YAMFS_BLOCK_SIZE / dev->sector_size;
    if (spb == 0) spb = 1;
    if (part_sectors / spb < YAMFS_MIN_BLOCKS) return false;

    u8 *b0 = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *b1 = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!b0 || !b1) {
        if (b0) kfree(b0);
        if (b1) kfree(b1);
        return false;
    }
    bool ok0 = dev->read(dev, part_start_lba + YAMFS_SB_SLOT0_BLK * spb, spb, b0) == 0;
    bool ok1 = dev->read(dev, part_start_lba + YAMFS_SB_SLOT1_BLK * spb, spb, b1) == 0;
    i64 pick = -1;
    if (ok0 && ok1) pick = yamfs_k_pick_superblock(saddr(b0), saddr(b1));
    else if (ok0 && yamfs_k_superblock_verify(saddr(b0)) > 0) pick = 0;
    else if (ok1 && yamfs_k_superblock_verify(saddr(b1)) > 0) pick = 1;

    kfree(b0);
    kfree(b1);
    return pick >= 0;
}

bool yamfs_format(block_device_t *dev, u64 part_start_lba, u64 part_sectors) {
    if (!dev || !dev->write || !dev->read || dev->read_only || dev->sector_size == 0) return false;
    u32 spb = YAMFS_BLOCK_SIZE / dev->sector_size;
    if (spb == 0) spb = 1;
    u64 total_blocks = part_sectors / spb;
    if (total_blocks < YAMFS_MIN_BLOCKS) return false;

    u32 bmp_blks = (u32)((total_blocks + YAMFS_BITS_PER_BLK - 1ULL) / YAMFS_BITS_PER_BLK);
    if (bmp_blks == 0) bmp_blks = 1;
    if (bmp_blks > YAMFS_MAX_BMP_BLOCKS) bmp_blks = YAMFS_MAX_BMP_BLOCKS;

    usize bmp_bytes = (usize)bmp_blks * YAMFS_BLOCK_SIZE;
    u8 *bmp = (u8 *)kmalloc(bmp_bytes);
    yamfs_sb_t *sb = (yamfs_sb_t *)kmalloc(YAMFS_BLOCK_SIZE);
    yamfs_snap_blk_t *sblk = (yamfs_snap_blk_t *)kmalloc(YAMFS_BLOCK_SIZE);
    yamfs_bmp_index_t *bidx = (yamfs_bmp_index_t *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *root_node = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!bmp || !sb || !sblk || !bidx || !root_node) {
        if (bmp) kfree(bmp);
        if (sb) kfree(sb);
        if (sblk) kfree(sblk);
        if (bidx) kfree(bidx);
        if (root_node) kfree(root_node);
        return false;
    }

    memset(bmp, 0, bmp_bytes);
    /* Reserve blocks 0 (boot/PMBR), 1 (SB0), 2 (SB1) */
    bmp_set(bmp, 0);
    bmp_set(bmp, YAMFS_SB_SLOT0_BLK);
    bmp_set(bmp, YAMFS_SB_SLOT1_BLK);

    u64 cur_blk = 4;
    u64 root_tree_blk  = cur_blk++;
    u64 snap_tbl_blk   = cur_blk++;
    u64 bmp_idx_blk    = cur_blk++;
    for (u64 b = 4; b < cur_blk + bmp_blks; b++) bmp_set(bmp, b);

    /* Root leaf containing root directory inode 1 */
    memset(root_node, 0, YAMFS_BLOCK_SIZE);
    yamfs_node_hdr_t *nh = (yamfs_node_hdr_t *)root_node;
    nh->magic = YAMFS_NODE_MAGIC;
    nh->level = 0;
    nh->nr_items = 1;
    nh->gen = 1;
    nh->self_block = root_tree_blk;

    yamfs_inode_val_t root_iv;
    memset(&root_iv, 0, sizeof(root_iv));
    root_iv.ino   = YAMFS_ROOT_INO;
    root_iv.mode  = YAM_S_IFDIR | 0755;
    root_iv.nlink = 2;
    root_iv.atime = root_iv.mtime = root_iv.ctime = yamfs_now_sec();

    u32 tail = YAMFS_BLOCK_SIZE - sizeof(root_iv);
    memcpy(root_node + tail, &root_iv, sizeof(root_iv));
    yamfs_leaf_item_t *slot0 = (yamfs_leaf_item_t *)(root_node + sizeof(yamfs_node_hdr_t));
    slot0->key      = make_inode_key(YAMFS_ROOT_INO);
    slot0->data_off = (u16)tail;
    slot0->data_len = sizeof(root_iv);
    (void)yamfs_k_block_seal(saddr(root_node));

    memset(sblk, 0, YAMFS_BLOCK_SIZE);
    sblk->hdr.magic = YAMFS_NODE_MAGIC;
    sblk->hdr.gen   = 1;
    sblk->hdr.self_block = snap_tbl_blk;
    (void)yamfs_k_block_seal(saddr(sblk));

    memset(bidx, 0, YAMFS_BLOCK_SIZE);
    bidx->hdr.magic = YAMFS_NODE_MAGIC;
    bidx->hdr.nr_items = bmp_blks;
    bidx->hdr.gen = 1;
    bidx->hdr.self_block = bmp_idx_blk;
    for (u32 i = 0; i < bmp_blks; i++) bidx->ptrs[i] = cur_blk + i;
    (void)yamfs_k_block_seal(saddr(bidx));

    u64 used = 3ULL + (cur_blk - 4ULL) + bmp_blks;
    u64 free_b = total_blocks - used;

    memset(sb, 0, YAMFS_BLOCK_SIZE);
    sb->magic              = YAMFS_MAGIC;
    sb->version            = 1;
    sb->block_size         = YAMFS_BLOCK_SIZE;
    sb->gen                = 1;
    sb->total_blocks       = total_blocks;
    sb->free_blocks        = free_b;
    sb->root_tree_block    = root_tree_blk;
    sb->snap_table_block   = snap_tbl_blk;
    sb->bitmap_index_block = bmp_idx_blk;
    sb->next_ino           = 2;
    sb->root_ino           = YAMFS_ROOT_INO;
    (void)yamfs_k_superblock_seal(saddr(sb));

    bool ok = true;
    ok &= dev->write(dev, part_start_lba + root_tree_blk * spb, spb, root_node) == 0;
    ok &= dev->write(dev, part_start_lba + snap_tbl_blk * spb, spb, sblk) == 0;
    ok &= dev->write(dev, part_start_lba + bmp_idx_blk * spb, spb, bidx) == 0;
    for (u32 i = 0; i < bmp_blks && ok; i++) {
        ok &= dev->write(dev, part_start_lba + (cur_blk + i) * spb, spb,
                         bmp + (usize)i * YAMFS_BLOCK_SIZE) == 0;
    }
    if (dev->flush) (void)dev->flush(dev);
    ok &= dev->write(dev, part_start_lba + YAMFS_SB_SLOT0_BLK * spb, spb, sb) == 0;
    /* Clear slot 1 so stale prior images cannot compete */
    memset(sb, 0, YAMFS_BLOCK_SIZE);
    ok &= dev->write(dev, part_start_lba + YAMFS_SB_SLOT1_BLK * spb, spb, sb) == 0;
    if (dev->flush) (void)dev->flush(dev);

    kfree(bmp); kfree(sb); kfree(sblk); kfree(bidx); kfree(root_node);
    if (ok) {
        kprintf("[YAMFS] Formatted %s lba=%lu blocks=%lu free=%lu (CoW B+tree + CRC32C + LZ4)\n",
                dev->name, part_start_lba, total_blocks, free_b);
    }
    return ok;
}

bool yamfs_mount(block_device_t *dev, u64 part_start_lba, u64 part_sectors, yamfs_vol_t **out) {
    if (!dev || !dev->read || !out || dev->sector_size == 0) return false;
    u32 spb = YAMFS_BLOCK_SIZE / dev->sector_size;
    if (spb == 0) spb = 1;
    u64 total_blocks = part_sectors / spb;
    if (total_blocks < YAMFS_MIN_BLOCKS) return false;

    yamfs_sb_t *sb0 = (yamfs_sb_t *)kmalloc(YAMFS_BLOCK_SIZE);
    yamfs_sb_t *sb1 = (yamfs_sb_t *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!sb0 || !sb1) {
        if (sb0) kfree(sb0);
        if (sb1) kfree(sb1);
        return false;
    }
    bool r0 = dev->read(dev, part_start_lba + YAMFS_SB_SLOT0_BLK * spb, spb, sb0) == 0;
    bool r1 = dev->read(dev, part_start_lba + YAMFS_SB_SLOT1_BLK * spb, spb, sb1) == 0;
    i64 pick = -1;
    if (r0 && r1) pick = yamfs_k_pick_superblock(saddr(sb0), saddr(sb1));
    else if (r0 && yamfs_k_superblock_verify(saddr(sb0)) > 0) pick = 0;
    else if (r1 && yamfs_k_superblock_verify(saddr(sb1)) > 0) pick = 1;

    if (pick < 0) {
        kfree(sb0); kfree(sb1);
        return false;
    }

    const yamfs_sb_t *chosen = (pick == 0) ? sb0 : sb1;
    yamfs_vol_t *v = (yamfs_vol_t *)kmalloc(sizeof(yamfs_vol_t));
    if (!v) { kfree(sb0); kfree(sb1); return false; }
    memset(v, 0, sizeof(*v));
    spin_init_ranked(&v->lock, LOCK_RANK_FATFS, "yamfs");

    v->dev                = dev;
    v->part_start_lba     = part_start_lba;
    v->part_sectors       = part_sectors;
    v->sec_per_blk        = spb;
    v->total_blocks       = chosen->total_blocks <= total_blocks ? chosen->total_blocks : total_blocks;
    v->free_blocks        = chosen->free_blocks;
    v->gen                = chosen->gen;
    v->root_tree_block    = chosen->root_tree_block;
    v->snap_table_block   = chosen->snap_table_block;
    v->bitmap_index_block = chosen->bitmap_index_block;
    v->next_ino           = chosen->next_ino;
    v->active_sb_slot     = (u32)pick;

    u32 bmp_blks = (u32)((v->total_blocks + YAMFS_BITS_PER_BLK - 1ULL) / YAMFS_BITS_PER_BLK);
    if (bmp_blks == 0) bmp_blks = 1;
    if (bmp_blks > YAMFS_MAX_BMP_BLOCKS) bmp_blks = YAMFS_MAX_BMP_BLOCKS;
    v->bmp_blk_count = bmp_blks;

    usize bmp_bytes = (usize)bmp_blks * YAMFS_BLOCK_SIZE;
    v->live_bmp     = (u8 *)kmalloc(bmp_bytes);
    v->pre_tx_bmp   = (u8 *)kmalloc(bmp_bytes);
    v->snap_pin_bmp = (u8 *)kmalloc(bmp_bytes);
    if (!v->live_bmp || !v->pre_tx_bmp || !v->snap_pin_bmp) {
        yamfs_unmount(v);
        kfree(sb0); kfree(sb1);
        return false;
    }
    memset(v->live_bmp, 0, bmp_bytes);

    yamfs_bmp_index_t *bidx = (yamfs_bmp_index_t *)sb0;
    if (!yamfs_dev_read_blk(v, v->bitmap_index_block, bidx) ||
        !yamfs_k_block_verify(saddr(bidx), (i64)v->gen + 1LL)) {
        yamfs_unmount(v);
        kfree(sb0); kfree(sb1);
        return false;
    }
    for (u32 i = 0; i < bmp_blks && i < 508; i++) {
        if (!bidx->ptrs[i] ||
            !yamfs_dev_read_blk(v, bidx->ptrs[i], v->live_bmp + (usize)i * YAMFS_BLOCK_SIZE)) {
            yamfs_unmount(v);
            kfree(sb0); kfree(sb1);
            return false;
        }
    }
    memcpy(v->pre_tx_bmp, v->live_bmp, bmp_bytes);

    yamfs_snap_blk_t *sblk = (yamfs_snap_blk_t *)kmalloc(YAMFS_BLOCK_SIZE);
    if (sblk && yamfs_dev_read_blk(v, v->snap_table_block, sblk) &&
        yamfs_k_block_verify(saddr(sblk), (i64)v->gen + 1LL)) {
        v->snap_count = sblk->hdr.nr_items < YAMFS_MAX_SNAPSHOTS ? sblk->hdr.nr_items : YAMFS_MAX_SNAPSHOTS;
        for (u32 s = 0; s < v->snap_count; s++) v->snaps[s] = sblk->entries[s];
    }
    if (sblk) kfree(sblk);

    yamfs_recompute_snap_pins(v);
    v->active_subvol = -1;
    v->encrypted = block_crypto_enabled(dev);
    v->mounted = true;
    kfree(sb0);
    kfree(sb1);

    kprintf("[YAMFS] Mounted %s lba=%lu gen=%lu sb_slot=%u root_blk=%lu snaps=%u free=%lu/%lu\n",
            dev->name, part_start_lba, v->gen, v->active_sb_slot, v->root_tree_block,
            v->snap_count, v->free_blocks, v->total_blocks);
    *out = v;
    return true;
}

void yamfs_unmount(yamfs_vol_t *v) {
    if (!v) return;
    if (v->mounted && v->tx_dirty) (void)yamfs_commit_tx(v);
    if (v->encrypted && v->dev && v->dev->crypto_enabled) {
        (void)block_crypto_disable(v->dev);
    }
    if (v->crypto_volume[0]) {
        (void)keyring_volume_key_zeroize(v->crypto_volume);
        v->crypto_volume[0] = 0;
    }
    if (v->live_bmp) kfree(v->live_bmp);
    if (v->pre_tx_bmp) kfree(v->pre_tx_bmp);
    if (v->snap_pin_bmp) kfree(v->snap_pin_bmp);
    kfree(v);
}

/* ---- Phase 7 t4: encrypted volume unlock / lock / format helpers ---- */

static void yamfs_zeroize_local(void *p, usize n) {
    volatile u8 *v = (volatile u8 *)p;
    while (n--) *v++ = 0;
}

bool yamfs_format_encrypted(block_device_t *dev, u64 part_start_lba, u64 part_sectors,
                            const u8 key[32]) {
    if (!dev || !key) return false;
    bool was_enabled = dev->crypto_enabled;
    if (!was_enabled && block_crypto_enable(dev, key) != 0) return false;
    u64 sectors = part_sectors ? part_sectors : dev->sector_count;
    bool ok = yamfs_format(dev, part_start_lba, sectors);
    if (!was_enabled && dev->crypto_enabled) (void)block_crypto_disable(dev);
    return ok;
}

bool yamfs_mount_encrypted(block_device_t *dev, u64 part_start_lba, u64 part_sectors,
                           const u8 key[32], yamfs_vol_t **out) {
    if (!dev || !key || !out) return false;
    if (!dev->crypto_enabled && block_crypto_enable(dev, key) != 0) return false;
    u64 sectors = part_sectors ? part_sectors : dev->sector_count;
    bool ok = yamfs_mount(dev, part_start_lba, sectors, out);
    if (!ok && dev->crypto_enabled) (void)block_crypto_disable(dev);
    return ok;
}

int yamfs_volume_unlock_passphrase(block_device_t *dev, const char *volume,
                                   const char *passphrase, u32 uid) {
    if (!dev || !volume || !volume[0] || !passphrase) return -1;
    if (dev->crypto_enabled) return -1;
    u8 key[32];
    if (block_crypto_derive_key(passphrase, volume, key) != 0) return -1;
    int rc = keyring_volume_key_set(volume, key, uid);
    if (rc == 0) rc = block_crypto_enable(dev, key);
    if (rc != 0) (void)keyring_volume_key_zeroize(volume);
    yamfs_zeroize_local(key, sizeof(key));
    return rc == 0 ? 0 : -1;
}

int yamfs_volume_unlock_keyring(block_device_t *dev, const char *volume, u32 uid) {
    if (!dev || !volume || !volume[0]) return -1;
    if (dev->crypto_enabled) return -1;
    u8 key[32];
    int grc = keyring_volume_key_get(volume, uid, key);
    if (grc != 0) return grc == -2 ? -13 : -2; /* -EACCES : -ENOENT */
    int rc = block_crypto_enable(dev, key);
    yamfs_zeroize_local(key, sizeof(key));
    return rc == 0 ? 0 : -1;
}

int yamfs_volume_lock(block_device_t *dev, const char *volume) {
    int rc = 0;
    if (dev && dev->crypto_enabled) rc = block_crypto_disable(dev);
    if (volume && volume[0] && keyring_volume_key_present(volume)) {
        (void)keyring_volume_key_zeroize(volume);
    }
    return rc;
}

bool yamfs_volume_is_encrypted(const yamfs_vol_t *vol) {
    return vol && vol->encrypted;
}

void yamfs_volume_bind_keyring(yamfs_vol_t *vol, const char *volume) {
    if (!vol || !volume) return;
    usize i = 0;
    for (; i + 1 < sizeof(vol->crypto_volume) && volume[i]; i++) {
        vol->crypto_volume[i] = volume[i];
    }
    vol->crypto_volume[i] = 0;
}

/* ---- Phase 7 t4 self-test: format/mount/IO/remount on a RAM device ---- */

typedef struct {
    u8 *data;
    u64 sectors;
    u32 sector_size;
} yamfs_ram_disk_t;

static int yamfs_ram_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    yamfs_ram_disk_t *d = (yamfs_ram_disk_t *)dev->driver_data;
    if (!d || lba >= d->sectors || (u64)count > d->sectors - lba) return -5;
    memcpy(buf, d->data + lba * d->sector_size, (usize)count * d->sector_size);
    return 0;
}

static int yamfs_ram_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    yamfs_ram_disk_t *d = (yamfs_ram_disk_t *)dev->driver_data;
    if (!d || lba >= d->sectors || (u64)count > d->sectors - lba) return -5;
    memcpy(d->data + lba * d->sector_size, buf, (usize)count * d->sector_size);
    return 0;
}

void yamfs_crypto_self_test(void) {
    enum { YCD_SECTORS = 1024, YCD_SECSZ = 512 };
    u8 *backing = (u8 *)kmalloc((usize)YCD_SECTORS * YCD_SECSZ);
    if (!backing) kpanic("[CRYPTO] yamfs crypto self-test: OOM");
    memset(backing, 0, (usize)YCD_SECTORS * YCD_SECSZ);

    yamfs_ram_disk_t disk = { .data = backing, .sectors = YCD_SECTORS, .sector_size = YCD_SECSZ };
    block_device_t dev;
    memset(&dev, 0, sizeof(dev));
    for (usize i = 0; i < sizeof(dev.name) - 1 && "ramcrypt"[i]; i++) dev.name[i] = "ramcrypt"[i];
    dev.kind = BLOCK_DEVICE_RAM;
    dev.sector_count = YCD_SECTORS;
    dev.sector_size = YCD_SECSZ;
    dev.driver_data = &disk;
    dev.read = yamfs_ram_read;
    dev.write = yamfs_ram_write;

    const char *volname = "selftest-vol";
    const char *pass = "yamos-volume-passphrase";
    u8 key[32], wrong[32];
    if (block_crypto_derive_key(pass, volname, key) != 0 ||
        block_crypto_derive_key("wrong-passphrase", volname, wrong) != 0) {
        kpanic("[CRYPTO] yamfs crypto self-test: KDF failed");
    }

    if (!yamfs_format_encrypted(&dev, 0, 0, key)) {
        kpanic("[CRYPTO] yamfs crypto self-test: encrypted format failed");
    }
    if (dev.crypto_enabled) {
        kpanic("[CRYPTO] yamfs crypto self-test: format left volume unlocked");
    }

    /* Unlock through the keyring with the admin passphrase, mount, write, read. */
    if (yamfs_volume_unlock_passphrase(&dev, volname, pass, 0) != 0) {
        kpanic("[CRYPTO] yamfs crypto self-test: passphrase unlock failed");
    }
    if (!keyring_volume_key_present(volname)) {
        kpanic("[CRYPTO] yamfs crypto self-test: volume key missing from keyring");
    }
    yamfs_vol_t *vol = NULL;
    if (!yamfs_mount(&dev, 0, dev.sector_count, &vol) || !vol ||
        !yamfs_volume_is_encrypted(vol)) {
        kpanic("[CRYPTO] yamfs crypto self-test: mount failed");
    }
    yamfs_volume_bind_keyring(vol, volname);

    static const char payload[] = "YAMOS-ENCRYPTED-YAMFS-PAYLOAD-0123456789";
    if (!yamfs_create(vol, "/secret.txt", 0644, 0, 0) ||
        yamfs_write_at(vol, "/secret.txt", payload, sizeof(payload) - 1, 0, false) !=
            (isize)(sizeof(payload) - 1)) {
        kpanic("[CRYPTO] yamfs crypto self-test: write failed");
    }
    char rbuf[64];
    memset(rbuf, 0, sizeof(rbuf));
    if (yamfs_read_at(vol, "/secret.txt", rbuf, sizeof(payload) - 1, 0) !=
            (isize)(sizeof(payload) - 1) ||
        memcmp(rbuf, payload, sizeof(payload) - 1) != 0) {
        kpanic("[CRYPTO] yamfs crypto self-test: readback mismatch");
    }
    (void)yamfs_sync(vol);

    /* Raw disk must not contain the plaintext payload. */
    bool leaked = false;
    for (usize off = 0; off + sizeof(payload) - 1 <= (usize)YCD_SECTORS * YCD_SECSZ; off += 8) {
        if (memcmp(backing + off, payload, sizeof(payload) - 1) == 0) {
            leaked = true;
            break;
        }
    }
    if (leaked) kpanic("[CRYPTO] yamfs crypto self-test: plaintext leaked to disk");

    yamfs_unmount(vol);
    if (dev.crypto_enabled || keyring_volume_key_present(volname)) {
        kpanic("[CRYPTO] yamfs crypto self-test: unmount did not lock/zeroize");
    }

    /* Wrong key must be rejected on remount. */
    yamfs_vol_t *bad = NULL;
    if (yamfs_mount_encrypted(&dev, 0, 0, wrong, &bad) || bad) {
        kpanic("[CRYPTO] yamfs crypto self-test: wrong key accepted");
    }
    if (dev.crypto_enabled) {
        kpanic("[CRYPTO] yamfs crypto self-test: failed unlock left crypto enabled");
    }

    /* Correct key remounts and reads the payload back. */
    if (!yamfs_mount_encrypted(&dev, 0, 0, key, &vol) || !vol) {
        kpanic("[CRYPTO] yamfs crypto self-test: remount failed");
    }
    memset(rbuf, 0, sizeof(rbuf));
    if (yamfs_read_at(vol, "/secret.txt", rbuf, sizeof(payload) - 1, 0) !=
            (isize)(sizeof(payload) - 1) ||
        memcmp(rbuf, payload, sizeof(payload) - 1) != 0) {
        kpanic("[CRYPTO] yamfs crypto self-test: remount readback mismatch");
    }
    yamfs_unmount(vol);

    yamfs_zeroize_local(key, sizeof(key));
    yamfs_zeroize_local(wrong, sizeof(wrong));
    kfree(backing);

    kprintf_color(0xFF00FF88,
                  "[CRYPTO] YamFS encrypted volume self-test: PASS "
                  "(format/mount/write/read/remount, wrong key rejected, plaintext absent at rest, unmount zeroized)\n");
    /* Phase 4 lifecycle self-test: AES-256-GCM-SIV KAT + TPM PCR seal/unseal + key rotation + crypto-shred */
    if (aes256_gcm_siv_selftest() != 0) {
        kpanic("[CRYPTO] AES-256-GCM-SIV RFC 8452 self-test failed");
    }
    u8 *p4_backing = (u8 *)kmalloc(64u * 512u);
    if (!p4_backing) kpanic("[CRYPTO] Phase 4 lifecycle self-test: OOM");
    memset(p4_backing, 0, 64u * 512u);
    yamfs_ram_disk_t p4_disk = { .data = p4_backing, .sectors = 64, .sector_size = 512 };
    block_device_t p4_dev;
    memset(&p4_dev, 0, sizeof(p4_dev));
    strncpy(p4_dev.name, "ramcrypt-p4", sizeof(p4_dev.name) - 1);
    p4_dev.kind = BLOCK_DEVICE_RAM;
    p4_dev.sector_count = 64;
    p4_dev.sector_size = 512;
    p4_dev.driver_data = &p4_disk;
    p4_dev.read = yamfs_ram_read;
    p4_dev.write = yamfs_ram_write;
    u8 k1[32], k2[32], sealed[YAM_TPM_SEALED_KEY_BYTES], unsealed[32];
    u8 sec_in[512], sec_out[512];
    for (int i = 0; i < 32; i++) { k1[i] = (u8)(0x41 + i); k2[i] = (u8)(0xB1 + i); }
    for (int i = 0; i < 512; i++) sec_in[i] = (u8)(0x33 ^ i);
    if (block_crypto_enable_cipher(&p4_dev, k1, BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV) != 0 ||
        p4_dev.write(&p4_dev, 1, 1, sec_in) != 0 ||
        p4_dev.read(&p4_dev, 1, 1, sec_out) != 0 ||
        memcmp(sec_in, sec_out, 512) != 0) {
        kpanic("[CRYPTO] AES-256-GCM-SIV volume R/W failed");
    }
    if (block_crypto_rotate_key(&p4_dev, k2) != 0 ||
        p4_dev.read(&p4_dev, 1, 1, sec_out) != 0 ||
        memcmp(sec_in, sec_out, 512) != 0) {
        kpanic("[CRYPTO] online key rotation failed");
    }
    if (tpm2_pcr_seal_key(0x0000F000u, k2, sealed) != 0 ||
        tpm2_pcr_unseal_key(sealed, unsealed) != 0 ||
        memcmp(k2, unsealed, 32) != 0) {
        kpanic("[CRYPTO] TPM PCR-bound seal/unseal failed");
    }
    sealed[10] ^= 0x01u;
    if (tpm2_pcr_unseal_key(sealed, unsealed) == 0) {
        kpanic("[CRYPTO] TPM PCR-bound tampered blob accepted");
    }
    if (block_crypto_shred(&p4_dev, NULL) != 0 || p4_dev.crypto_enabled) {
        kpanic("[CRYPTO] instant crypto-shred failed");
    }
    if (block_crypto_enable_cipher(&p4_dev, k2, BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV) == 0 &&
        p4_dev.read(&p4_dev, 1, 1, sec_out) == 0) {
        kpanic("[CRYPTO] shredded sector remained readable");
    }
    if (p4_dev.crypto_enabled) (void)block_crypto_disable(&p4_dev);
    yamfs_zeroize_local(k1, sizeof(k1));
    yamfs_zeroize_local(k2, sizeof(k2));
    yamfs_zeroize_local(unsealed, sizeof(unsealed));
    kfree(p4_backing);
    kprintf_color(0xFF00FF88,
                  "[CRYPTO] Phase 4 lifecycle self-test: PASS "
                  "(AES-256-GCM-SIV, online rotate, TPM PCR seal/unseal, crypto-shred)\n");
}

int yamfs_volume_unlock_tpm_pcr(block_device_t *dev, const char *volume,
                                const u8 sealed_blob[64], u32 uid) {
    if (!dev || !volume || !sealed_blob) return -1;
    u8 key[32];
    if (tpm2_pcr_unseal_key(sealed_blob, key) != 0) return -13;
    int rc = keyring_volume_key_set(volume, key, uid);
    if (rc == 0) rc = block_crypto_enable_cipher(dev, key, BLOCK_CRYPTO_CIPHER_AES256_GCM_SIV);
    yamfs_zeroize_local(key, sizeof(key));
    return rc;
}

/* ---- Public VFS / POSIX Operations ---- */

bool yamfs_stat(yamfs_vol_t *v, const char *path, yam_stat_t *out, bool follow_last_link) {
    if (!v || !path || !out) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    bool ok = yamfs_resolve_locked(v, path, follow_last_link, &ino, NULL, 0) &&
              yamfs_get_inode_full(v, ino, &iv, NULL, 0);
    spin_unlock_irqrestore(&v->lock, f);
    if (!ok) return false;

    memset(out, 0, sizeof(*out));
    out->dev     = 2;
    out->ino     = iv.ino;
    out->mode    = iv.mode;
    out->nlink   = iv.nlink;
    out->uid     = iv.uid;
    out->gid     = iv.gid;
    out->size    = (i64)iv.size;
    out->blksize = YAMFS_BLOCK_SIZE;
    out->blocks  = (i64)((iv.size + 511ULL) / 512ULL);
    out->atime   = iv.atime;
    out->mtime   = iv.mtime;
    out->ctime   = iv.ctime;
    return true;
}

typedef struct {
    u32   target_idx;
    u32   seen;
    bool  found;
    char *name_out;
    usize name_cap;
    usize *size_out;
    bool  *is_dir_out;
    yamfs_vol_t *vol;
} readdir_ctx_t;

static bool readdir_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    (void)key;
    readdir_ctx_t *ctx = (readdir_ctx_t *)p;
    if (len < sizeof(yamfs_dir_val_t)) return true;
    const yamfs_dir_val_t *dv = (const yamfs_dir_val_t *)val;
    if (ctx->seen == ctx->target_idx) {
        usize n = dv->name_len;
        if (n + 1 > ctx->name_cap) n = ctx->name_cap - 1;
        memcpy(ctx->name_out, dv->name, n);
        ctx->name_out[n] = 0;
        yamfs_inode_val_t child_iv;
        bool is_d = (dv->file_type == 4);
        usize sz = 0;
        if (yamfs_get_inode_full(ctx->vol, dv->child_ino, &child_iv, NULL, 0)) {
            is_d = ((child_iv.mode & YAM_S_IFMT) == YAM_S_IFDIR);
            sz   = (usize)child_iv.size;
        }
        if (ctx->size_out) *ctx->size_out = sz;
        if (ctx->is_dir_out) *ctx->is_dir_out = is_d;
        ctx->found = true;
        return false;
    }
    ctx->seen++;
    return true;
}

int yamfs_readdir(yamfs_vol_t *v, const char *path, u32 index,
                  char *name_out, usize name_cap, usize *size_out, bool *is_dir_out) {
    if (!v || !path || !name_out || name_cap == 0) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, NULL, 0) ||
        (iv.mode & YAM_S_IFMT) != YAM_S_IFDIR) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }

    yamfs_key_t lo, hi;
    memset(&lo, 0, sizeof(lo));
    memset(&hi, 0, sizeof(hi));
    lo.objectid = ino; lo.type = YAMFS_KEY_DIR; lo.offset = 0;
    hi.objectid = ino; hi.type = YAMFS_KEY_DIR; hi.offset = 0xFFFFFFFFFFFFFFFFULL;

    readdir_ctx_t ctx = { index, 0, false, name_out, name_cap, size_out, is_dir_out, v };
    bool stop = false;
    (void)btree_walk_node(v, yamfs_cur_root(v), &lo, &hi, readdir_cb, &ctx, &stop);
    spin_unlock_irqrestore(&v->lock, f);
    return ctx.found ? 0 : -1;
}

static bool yamfs_create_obj(yamfs_vol_t *v, const char *path, u32 mode, u32 uid, u32 gid,
                             const char *sym_target) {
    char parent[256], base[YAMFS_MAX_NAME];
    split_parent_base(path, parent, sizeof(parent), base, sizeof(base));
    if (!base[0]) return false;

    u64 par_ino = 0;
    if (!yamfs_resolve_locked(v, parent, true, &par_ino, NULL, 0)) return false;
    u64 exist = 0;
    if (yamfs_dir_lookup_child(v, par_ino, base, &exist, NULL, NULL)) return false;

    u64 new_ino = v->next_ino++;
    i64 now = yamfs_now_sec();
    yamfs_inode_val_t iv;
    memset(&iv, 0, sizeof(iv));
    iv.ino   = new_ino;
    iv.mode  = mode;
    iv.nlink = ((mode & YAM_S_IFMT) == YAM_S_IFDIR) ? 2 : 1;
    iv.uid   = uid;
    iv.gid   = gid;
    iv.atime = iv.mtime = iv.ctime = now;
    if (sym_target) {
        usize slen = strlen(sym_target);
        if (slen > 255) slen = 255;
        iv.size       = slen;
        iv.target_len = (u16)slen;
    }

    u8 ftype = ((mode & YAM_S_IFMT) == YAM_S_IFDIR) ? 4 :
               ((mode & YAM_S_IFMT) == YAM_S_IFLNK) ? 10 : 8;
    bool ok = yamfs_put_inode_full(v, &iv, sym_target) &&
              yamfs_put_dir_entry(v, par_ino, base, new_ino, ftype) &&
              yamfs_commit_tx(v);
    return ok;
}

bool yamfs_mkdir(yamfs_vol_t *v, const char *path, u32 mode, u32 uid, u32 gid) {
    if (!v || !path) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    bool ok = yamfs_create_obj(v, path, YAM_S_IFDIR | (mode ? (mode & 07777u) : 0755u), uid, gid, NULL);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

bool yamfs_create(yamfs_vol_t *v, const char *path, u32 mode, u32 uid, u32 gid) {
    if (!v || !path) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    bool ok = yamfs_create_obj(v, path, YAM_S_IFREG | (mode ? (mode & 07777u) : 0644u), uid, gid, NULL);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

bool yamfs_symlink(yamfs_vol_t *v, const char *target, const char *linkpath, u32 uid, u32 gid) {
    if (!v || !target || !linkpath) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    bool ok = yamfs_create_obj(v, linkpath, YAM_S_IFLNK | 0777u, uid, gid, target);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

isize yamfs_readlink(yamfs_vol_t *v, const char *path, char *buf, usize cap) {
    if (!v || !path || !buf || cap == 0) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_resolve_locked(v, path, false, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, target, sizeof(target)) ||
        (iv.mode & YAM_S_IFMT) != YAM_S_IFLNK) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    spin_unlock_irqrestore(&v->lock, f);
    usize len = strlen(target);
    if (len > cap) len = cap;
    memcpy(buf, target, len);
    if (len < cap) buf[len] = 0;
    return (isize)len;
}

bool yamfs_link(yamfs_vol_t *v, const char *oldpath, const char *newpath) {
    if (!v || !oldpath || !newpath) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 target_ino = 0, par_ino = 0;
    yamfs_inode_val_t iv;
    char parent[256], base[YAMFS_MAX_NAME];
    split_parent_base(newpath, parent, sizeof(parent), base, sizeof(base));
    if (!base[0] ||
        !yamfs_resolve_locked(v, oldpath, false, &target_ino, NULL, 0) ||
        !yamfs_get_inode_full(v, target_ino, &iv, NULL, 0) ||
        (iv.mode & YAM_S_IFMT) == YAM_S_IFDIR ||
        !yamfs_resolve_locked(v, parent, true, &par_ino, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }
    iv.nlink++;
    iv.ctime = yamfs_now_sec();
    bool ok = yamfs_put_dir_entry(v, par_ino, base, target_ino, 8) &&
              yamfs_put_inode_full(v, &iv, NULL) &&
              yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

typedef struct {
    yamfs_vol_t *vol;
    yamfs_key_t  keys[64];
    u64          blks[64];
    u32          count;
} collect_keys_t;

static bool collect_item_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    collect_keys_t *ck = (collect_keys_t *)p;
    if (ck->count < 64) {
        ck->keys[ck->count] = *key;
        if (key->type == YAMFS_KEY_EXTENT && len >= sizeof(yamfs_extent_val_t)) {
            ck->blks[ck->count] = ((const yamfs_extent_val_t *)val)->disk_block;
        } else {
            ck->blks[ck->count] = 0;
        }
        ck->count++;
    }
    return ck->count < 64;
}

static int quota_find_match(const yamfs_vol_t *v, const char *path);

bool yamfs_unlink(yamfs_vol_t *v, const char *path) {
    if (!v || !path || strcmp(path, "/") == 0) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    char parent[256], base[YAMFS_MAX_NAME];
    split_parent_base(path, parent, sizeof(parent), base, sizeof(base));
    u64 par_ino = 0, child_ino = 0;
    yamfs_key_t dkey;
    if (!base[0] ||
        !yamfs_resolve_locked(v, parent, true, &par_ino, NULL, 0) ||
        !yamfs_dir_lookup_child(v, par_ino, base, &child_ino, &dkey, NULL)) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }

    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_get_inode_full(v, child_ino, &iv, target, sizeof(target))) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }
    if (!btree_delete(v, &dkey)) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }

    if (iv.nlink > 1) {
        iv.nlink--;
        iv.ctime = yamfs_now_sec();
        (void)yamfs_put_inode_full(v, &iv, target);
    } else {
        /* Free extents & inode key */
        for (;;) {
            yamfs_key_t lo, hi;
            memset(&lo, 0, sizeof(lo)); memset(&hi, 0, sizeof(hi));
            lo.objectid = child_ino; lo.type = YAMFS_KEY_EXTENT; lo.offset = 0;
            hi.objectid = child_ino; hi.type = YAMFS_KEY_XATTR;  hi.offset = 0xFFFFFFFFFFFFFFFFULL;
            collect_keys_t ck;
            memset(&ck, 0, sizeof(ck));
            ck.vol = v;
            bool stop = false;
            (void)btree_walk_node(v, yamfs_cur_root(v), &lo, &hi, collect_item_cb, &ck, &stop);
            if (ck.count == 0) break;
            for (u32 i = 0; i < ck.count; i++) {
                if (ck.blks[i] >= 4) yamfs_free_blk(v, ck.blks[i]);
                (void)btree_delete(v, &ck.keys[i]);
            }
        }
        yamfs_key_t ik = make_inode_key(child_ino);
        (void)btree_delete(v, &ik);
    }

    if (iv.nlink <= 1) {
        int qslot = quota_find_match(v, path);
        if (qslot >= 0) {
            if (v->quotas[qslot].used_bytes > iv.size) v->quotas[qslot].used_bytes -= iv.size;
            else v->quotas[qslot].used_bytes = 0;
        }
    }
    bool ok = yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

bool yamfs_rename(yamfs_vol_t *v, const char *oldpath, const char *newpath) {
    if (!v || !oldpath || !newpath) return false;
    if (strcmp(oldpath, newpath) == 0) return true;
    u64 f = spin_lock_irqsave(&v->lock);

    char opar_s[256], obase[YAMFS_MAX_NAME], npar_s[256], nbase[YAMFS_MAX_NAME];
    split_parent_base(oldpath, opar_s, sizeof(opar_s), obase, sizeof(obase));
    split_parent_base(newpath, npar_s, sizeof(npar_s), nbase, sizeof(nbase));

    u64 opar = 0, npar = 0, child_ino = 0;
    yamfs_key_t old_dkey;
    if (!obase[0] || !nbase[0] ||
        !yamfs_resolve_locked(v, opar_s, true, &opar, NULL, 0) ||
        !yamfs_dir_lookup_child(v, opar, obase, &child_ino, &old_dkey, NULL) ||
        !yamfs_resolve_locked(v, npar_s, true, &npar, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }

    /* Unlink destination if it exists */
    u64 dst_ino = 0;
    yamfs_key_t dst_dkey;
    if (yamfs_dir_lookup_child(v, npar, nbase, &dst_ino, &dst_dkey, NULL)) {
        (void)btree_delete(v, &dst_dkey);
    }

    yamfs_inode_val_t iv;
    u8 ftype = 8;
    if (yamfs_get_inode_full(v, child_ino, &iv, NULL, 0)) {
        ftype = ((iv.mode & YAM_S_IFMT) == YAM_S_IFDIR) ? 4 :
                ((iv.mode & YAM_S_IFMT) == YAM_S_IFLNK) ? 10 : 8;
    }

    bool ok = yamfs_put_dir_entry(v, npar, nbase, child_ino, ftype) &&
              btree_delete(v, &old_dkey) &&
              yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

bool yamfs_chmod(yamfs_vol_t *v, const char *path, u32 mode) {
    if (!v || !path) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, target, sizeof(target))) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }
    iv.mode = (iv.mode & YAM_S_IFMT) | (mode & 07777u);
    iv.ctime = yamfs_now_sec();
    bool ok = yamfs_put_inode_full(v, &iv, target) && yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

bool yamfs_chown(yamfs_vol_t *v, const char *path, u32 uid, u32 gid) {
    if (!v || !path) return false;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_resolve_locked(v, path, false, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, target, sizeof(target))) {
        spin_unlock_irqrestore(&v->lock, f);
        return false;
    }
    if (uid != 0xFFFFFFFFu) iv.uid = uid;
    if (gid != 0xFFFFFFFFu) iv.gid = gid;
    iv.ctime = yamfs_now_sec();
    bool ok = yamfs_put_inode_full(v, &iv, target) && yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok;
}

int yamfs_utimens(yamfs_vol_t *v, const char *path, i64 atime_sec, i64 mtime_sec) {
    if (!v || !path) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, target, sizeof(target))) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    if (atime_sec >= 0) iv.atime = atime_sec;
    if (mtime_sec >= 0) iv.mtime = mtime_sec;
    iv.ctime = yamfs_now_sec();
    bool ok = yamfs_put_inode_full(v, &iv, target) && yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

int yamfs_truncate(yamfs_vol_t *v, const char *path, u64 new_size) {
    if (!v || !path) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, target, sizeof(target)) ||
        (iv.mode & YAM_S_IFMT) == YAM_S_IFDIR) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    if (new_size < iv.size) {
        u64 drop_from = (new_size + YAMFS_BLOCK_SIZE - 1ULL) & ~(u64)(YAMFS_BLOCK_SIZE - 1ULL);
        yamfs_key_t lo = make_extent_key(ino, drop_from);
        yamfs_key_t hi = make_extent_key(ino, 0xFFFFFFFFFFFFFFFFULL);
        collect_keys_t ck;
        memset(&ck, 0, sizeof(ck));
        ck.vol = v;
        bool stop = false;
        (void)btree_walk_node(v, yamfs_cur_root(v), &lo, &hi, collect_item_cb, &ck, &stop);
        for (u32 i = 0; i < ck.count; i++) {
            if (ck.blks[i] >= 4) yamfs_free_blk(v, ck.blks[i]);
            (void)btree_delete(v, &ck.keys[i]);
        }
    }
    u64 old_sz = iv.size;
    iv.size = new_size;
    iv.mtime = iv.ctime = yamfs_now_sec();
    bool ok = yamfs_put_inode_full(v, &iv, target) && yamfs_commit_tx(v);
    if (ok) {
        int qslot = quota_find_match(v, path);
        if (qslot >= 0) {
            if (new_size < old_sz) {
                u64 dec = old_sz - new_size;
                v->quotas[qslot].used_bytes = (v->quotas[qslot].used_bytes > dec)
                    ? (v->quotas[qslot].used_bytes - dec) : 0;
            } else {
                v->quotas[qslot].used_bytes += (new_size - old_sz);
            }
        }
    }
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

/* ---- Xattrs ---- */

int yamfs_setxattr(yamfs_vol_t *v, const char *path, const char *name, const void *val, usize size) {
    if (!v || !path || !name || size > 256) return -1;
    usize nlen = strlen(name);
    if (nlen == 0 || nlen > 64) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    u8 buf[sizeof(yamfs_xattr_val_t) + 64 + 256];
    yamfs_xattr_val_t *xv = (yamfs_xattr_val_t *)buf;
    xv->name_len = (u8)nlen;
    xv->rsvd     = 0;
    xv->val_len  = (u16)size;
    memcpy(xv->payload, name, nlen);
    if (size > 0 && val) memcpy(xv->payload + nlen, val, size);
    yamfs_key_t k;
    memset(&k, 0, sizeof(k));
    k.objectid = ino;
    k.type     = YAMFS_KEY_XATTR;
    k.offset   = (u64)yamfs_k_name_hash(saddr(name), (i64)nlen);
    bool ok = btree_upsert(v, &k, buf, (u16)(sizeof(*xv) + nlen + size)) && yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

isize yamfs_getxattr(yamfs_vol_t *v, const char *path, const char *name, void *val, usize size) {
    if (!v || !path || !name) return -1;
    usize nlen = strlen(name);
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    yamfs_key_t k;
    memset(&k, 0, sizeof(k));
    k.objectid = ino;
    k.type     = YAMFS_KEY_XATTR;
    k.offset   = (u64)yamfs_k_name_hash(saddr(name), (i64)nlen);
    u8 buf[sizeof(yamfs_xattr_val_t) + 64 + 256];
    u16 blen = sizeof(buf);
    if (!btree_lookup_exact(v, &k, buf, &blen) || blen < sizeof(yamfs_xattr_val_t)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    yamfs_xattr_val_t *xv = (yamfs_xattr_val_t *)buf;
    isize res = (isize)xv->val_len;
    if (val && size > 0) {
        usize c = xv->val_len < size ? xv->val_len : size;
        memcpy(val, xv->payload + xv->name_len, c);
    }
    spin_unlock_irqrestore(&v->lock, f);
    return res;
}

typedef struct {
    char *dst;
    usize cap;
    usize used;
} listxattr_ctx_t;

static bool listxattr_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    (void)key;
    listxattr_ctx_t *ctx = (listxattr_ctx_t *)p;
    if (len < sizeof(yamfs_xattr_val_t)) return true;
    const yamfs_xattr_val_t *xv = (const yamfs_xattr_val_t *)val;
    if (ctx->dst && ctx->used + xv->name_len + 1 <= ctx->cap) {
        memcpy(ctx->dst + ctx->used, xv->payload, xv->name_len);
        ctx->dst[ctx->used + xv->name_len] = 0;
    }
    ctx->used += xv->name_len + 1;
    return true;
}

isize yamfs_listxattr(yamfs_vol_t *v, const char *path, char *list, usize size) {
    if (!v || !path) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    yamfs_key_t lo, hi;
    memset(&lo, 0, sizeof(lo)); memset(&hi, 0, sizeof(hi));
    lo.objectid = ino; lo.type = YAMFS_KEY_XATTR; lo.offset = 0;
    hi.objectid = ino; hi.type = YAMFS_KEY_XATTR; hi.offset = 0xFFFFFFFFFFFFFFFFULL;
    listxattr_ctx_t ctx = { list, size, 0 };
    bool stop = false;
    (void)btree_walk_node(v, yamfs_cur_root(v), &lo, &hi, listxattr_cb, &ctx, &stop);
    spin_unlock_irqrestore(&v->lock, f);
    return (isize)ctx.used;
}

int yamfs_removexattr(yamfs_vol_t *v, const char *path, const char *name) {
    if (!v || !path || !name) return -1;
    usize nlen = strlen(name);
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    yamfs_key_t k;
    memset(&k, 0, sizeof(k));
    k.objectid = ino;
    k.type     = YAMFS_KEY_XATTR;
    k.offset   = (u64)yamfs_k_name_hash(saddr(name), (i64)nlen);
    bool ok = btree_delete(v, &k) && yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

/* ---- Extent Read / Write (CRC32C + LZ4 + >16 TiB sparse + O_DIRECT) ---- */

static bool yamfs_pool_repair_block(yamfs_vol_t *v, u64 blk, u32 expected_crc, u32 stored_len);

static bool yamfs_read_extent_page(yamfs_vol_t *v, const yamfs_extent_val_t *ev, u8 *page4k) {
    memset(page4k, 0, YAMFS_BLOCK_SIZE);
    u8 *disk_buf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!disk_buf) return false;
    if (!yamfs_dev_read_blk(v, ev->disk_block, disk_buf)) {
        kfree(disk_buf);
        return false;
    }
    u32 stored_len = ev->disk_len <= YAMFS_BLOCK_SIZE ? ev->disk_len : YAMFS_BLOCK_SIZE;
    u32 crc = (u32)yamfs_k_crc32c(saddr(disk_buf), stored_len, 0);
    if (crc != ev->data_crc32c) {
        v->crc_errors++;
        kprintf("[YAMFS] CRC32C data mismatch block=%lu expected=0x%x got=0x%x\n",
                ev->disk_block, ev->data_crc32c, crc);
        /* Phase 8 t2: try to self-repair from a surviving mirror/parity copy. */
        if (v->member_count > 1 && v->pool_mode != 0 &&
            yamfs_pool_repair_block(v, ev->disk_block, ev->data_crc32c, stored_len) &&
            yamfs_dev_read_blk(v, ev->disk_block, disk_buf)) {
            crc = (u32)yamfs_k_crc32c(saddr(disk_buf), stored_len, 0);
        }
        if (crc != ev->data_crc32c) {
            kfree(disk_buf);
            return false;
        }
    }
    if (ev->flags & YAMFS_EXT_LZ4) {
        i64 dlen = yamfs_k_lz4_decompress(saddr(disk_buf), stored_len,
                                          saddr(page4k), YAMFS_BLOCK_SIZE);
        if (dlen < 0) {
            v->crc_errors++;
            kfree(disk_buf);
            return false;
        }
    } else {
        u32 rlen = ev->raw_len <= YAMFS_BLOCK_SIZE ? ev->raw_len : YAMFS_BLOCK_SIZE;
        memcpy(page4k, disk_buf, rlen);
    }
    kfree(disk_buf);
    return true;
}

isize yamfs_read_at(yamfs_vol_t *v, const char *path, void *buf, usize count, u64 offset) {
    if (!v || !path || (!buf && count > 0)) return -1;
    if (count == 0) return 0;

    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, NULL, 0)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    if (offset >= iv.size) {
        spin_unlock_irqrestore(&v->lock, f);
        return 0;
    }
    usize avail = (iv.size - offset < count) ? (usize)(iv.size - offset) : count;
    u8 *page4k = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!page4k) { spin_unlock_irqrestore(&v->lock, f); return -1; }

    u8 *dst = (u8 *)buf;
    usize done = 0;
    while (done < avail) {
        u64 cur_off = offset + done;
        u64 blk_off = cur_off & ~(u64)(YAMFS_BLOCK_SIZE - 1u);
        usize in_blk = (usize)(cur_off & (YAMFS_BLOCK_SIZE - 1u));
        usize chunk = YAMFS_BLOCK_SIZE - in_blk;
        if (chunk > avail - done) chunk = avail - done;

        yamfs_key_t ek = make_extent_key(ino, blk_off);
        yamfs_extent_val_t ev;
        u16 elen = sizeof(ev);
        if (btree_lookup_exact(v, &ek, &ev, &elen) && elen == sizeof(ev)) {
            if (!yamfs_read_extent_page(v, &ev, page4k)) {
                kfree(page4k);
                spin_unlock_irqrestore(&v->lock, f);
                return -5; /* -EIO on CRC32C checksum failure */
            }
            memcpy(dst + done, page4k + in_blk, chunk);
        } else {
            /* Sparse unwritten hole */
            memset(dst + done, 0, chunk);
        }
        done += chunk;
    }
    kfree(page4k);
    spin_unlock_irqrestore(&v->lock, f);
    return (isize)done;
}

static bool quota_prefix_match(const char *path, const char *prefix) {
    if (!path || !prefix || !prefix[0]) return false;
    usize plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return false;
    return path[plen] == '\0' || path[plen] == '/' || prefix[plen - 1] == '/';
}

static int quota_find_match(const yamfs_vol_t *v, const char *path) {
    int best = -1;
    usize best_len = 0;
    for (u32 i = 0; i < YAMFS_MAX_QUOTAS; i++) {
        if (!v->quotas[i].active) continue;
        if (quota_prefix_match(path, v->quotas[i].prefix)) {
            usize pl = strlen(v->quotas[i].prefix);
            if (pl >= best_len) { best = (int)i; best_len = pl; }
        }
    }
    return best;
}

int yamfs_quota_set(yamfs_vol_t *v, const char *prefix, u64 limit_bytes, u64 reserve_bytes) {
    if (!v || !prefix || !prefix[0]) return -EINVAL;
    u64 f = spin_lock_irqsave(&v->lock);
    int slot = -1;
    for (u32 i = 0; i < YAMFS_MAX_QUOTAS; i++) {
        if (v->quotas[i].active && strcmp(v->quotas[i].prefix, prefix) == 0) {
            slot = (int)i; break;
        }
        if (!v->quotas[i].active && slot < 0) slot = (int)i;
    }
    if (slot < 0) { spin_unlock_irqrestore(&v->lock, f); return -ENOSPC; }
    if (!v->quotas[slot].active) v->quotas[slot].used_bytes = 0;
    strncpy(v->quotas[slot].prefix, prefix, sizeof(v->quotas[slot].prefix) - 1);
    v->quotas[slot].prefix[sizeof(v->quotas[slot].prefix) - 1] = '\0';
    v->quotas[slot].limit_bytes = limit_bytes;
    v->quotas[slot].reserve_bytes = reserve_bytes;
    v->quotas[slot].active = (limit_bytes > 0 || reserve_bytes > 0);
    spin_unlock_irqrestore(&v->lock, f);
    return 0;
}

int yamfs_quota_get(yamfs_vol_t *v, const char *prefix, u64 *limit_out, u64 *reserve_out, u64 *used_out) {
    if (!v || !prefix || !prefix[0]) return -EINVAL;
    u64 f = spin_lock_irqsave(&v->lock);
    int slot = -1;
    for (u32 i = 0; i < YAMFS_MAX_QUOTAS; i++) {
        if (v->quotas[i].active && strcmp(v->quotas[i].prefix, prefix) == 0) {
            slot = (int)i; break;
        }
    }
    if (slot < 0) {
        if (limit_out) *limit_out = 0;
        if (reserve_out) *reserve_out = 0;
        if (used_out) *used_out = 0;
        spin_unlock_irqrestore(&v->lock, f);
        return -ENOENT;
    }
    if (limit_out) *limit_out = v->quotas[slot].limit_bytes;
    if (reserve_out) *reserve_out = v->quotas[slot].reserve_bytes;
    if (used_out) *used_out = v->quotas[slot].used_bytes;
    spin_unlock_irqrestore(&v->lock, f);
    return 0;
}

isize yamfs_write_at(yamfs_vol_t *v, const char *path, const void *buf, usize count, u64 offset, bool direct_io) {
    if (!v || !path || (!buf && count > 0) || !v->dev || v->dev->read_only) return -1;
    if (count == 0) return 0;

    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_inode_val_t iv;
    char target[256];
    if (!yamfs_resolve_locked(v, path, true, &ino, NULL, 0) ||
        !yamfs_get_inode_full(v, ino, &iv, target, sizeof(target)) ||
        (iv.mode & YAM_S_IFMT) == YAM_S_IFDIR) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }

    int qslot = quota_find_match(v, path);
    u64 orig_size = iv.size;
    u64 end_off = offset + (u64)count;
    u64 q_delta = (end_off > orig_size) ? (end_off - orig_size) : 0ULL;
    if (qslot >= 0 && v->quotas[qslot].limit_bytes > 0 &&
        v->quotas[qslot].used_bytes + q_delta > v->quotas[qslot].limit_bytes) {
        spin_unlock_irqrestore(&v->lock, f);
        return -ENOSPC;
    }

    u8 *raw4k = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *comp4k = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!raw4k || !comp4k) {
        if (raw4k) kfree(raw4k);
        if (comp4k) kfree(comp4k);
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }

    const u8 *src = (const u8 *)buf;
    usize done = 0;
    bool io_err = false;
    while (done < count) {
        u64 cur_off = offset + done;
        u64 blk_off = cur_off & ~(u64)(YAMFS_BLOCK_SIZE - 1u);
        usize in_blk = (usize)(cur_off & (YAMFS_BLOCK_SIZE - 1u));
        usize chunk = YAMFS_BLOCK_SIZE - in_blk;
        if (chunk > count - done) chunk = count - done;

        yamfs_key_t ek = make_extent_key(ino, blk_off);
        yamfs_extent_val_t old_ev, new_ev;
        u16 elen = sizeof(old_ev);
        bool had_old = btree_lookup_exact(v, &ek, &old_ev, &elen) && elen == sizeof(old_ev);

        memset(raw4k, 0, YAMFS_BLOCK_SIZE);
        if (chunk < YAMFS_BLOCK_SIZE && had_old) {
            if (!yamfs_read_extent_page(v, &old_ev, raw4k)) {
                io_err = true;
                break;
            }
        }
        memcpy(raw4k + in_blk, src + done, chunk);

        u32 raw_len = YAMFS_BLOCK_SIZE;
        u64 dst_blk = yamfs_alloc_blk(v);
        if (!dst_blk) { io_err = true; break; }

        memset(&new_ev, 0, sizeof(new_ev));
        new_ev.disk_block = dst_blk;
        new_ev.raw_len    = raw_len;

        i64 clen = -1;
        if (!direct_io) {
            clen = yamfs_k_lz4_compress(saddr(raw4k), raw_len, saddr(comp4k), YAMFS_BLOCK_SIZE);
        }
        if (clen > 0 && clen < (i64)raw_len) {
            u32 c32 = (u32)clen;
            if (c32 < YAMFS_BLOCK_SIZE) memset(comp4k + c32, 0, YAMFS_BLOCK_SIZE - c32);
            new_ev.disk_len    = c32;
            new_ev.flags       = YAMFS_EXT_LZ4;
            new_ev.data_crc32c = (u32)yamfs_k_crc32c(saddr(comp4k), c32, 0);
            if (!yamfs_dev_write_blk(v, dst_blk, comp4k)) { io_err = true; break; }
            v->lz4_saved_bytes += (u64)(raw_len - c32);
        } else {
            new_ev.disk_len    = raw_len;
            new_ev.flags       = direct_io ? YAMFS_EXT_DIRECT : 0u;
            new_ev.data_crc32c = (u32)yamfs_k_crc32c(saddr(raw4k), raw_len, 0);
            if (!yamfs_dev_write_blk(v, dst_blk, raw4k)) { io_err = true; break; }
        }

        if (!btree_upsert(v, &ek, &new_ev, sizeof(new_ev))) {
            io_err = true;
            break;
        }
        if (had_old && old_ev.disk_block >= 4) yamfs_free_blk(v, old_ev.disk_block);
        done += chunk;
    }

    kfree(raw4k);
    kfree(comp4k);
    if (io_err) {
        spin_unlock_irqrestore(&v->lock, f);
        return -5;
    }

    if (offset + done > iv.size) iv.size = offset + done;
    iv.blocks = (iv.size + YAMFS_BLOCK_SIZE - 1ULL) / YAMFS_BLOCK_SIZE;
    iv.mtime = iv.ctime = yamfs_now_sec();
    bool ok = yamfs_put_inode_full(v, &iv, target) && yamfs_commit_tx(v);
    if (ok && qslot >= 0 && iv.size > orig_size) {
        v->quotas[qslot].used_bytes += (iv.size - orig_size);
    }
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? (isize)done : -1;
}

int yamfs_sync(yamfs_vol_t *v) {
    if (!v) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    bool ok = yamfs_commit_tx(v);
    yamfs_dev_flush(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

/* ---- O(1) Snapshots & CoW Clones ---- */

int yamfs_snapshot_create(yamfs_vol_t *v, const char *name) {
    if (!v || !name || !name[0]) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    if (v->snap_count >= YAMFS_MAX_SNAPSHOTS) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    for (u32 i = 0; i < v->snap_count; i++) {
        if (strcmp(v->snaps[i].name, name) == 0) {
            spin_unlock_irqrestore(&v->lock, f);
            return -1;
        }
    }
    if (!yamfs_commit_tx(v)) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    yamfs_snap_entry_t *s = &v->snaps[v->snap_count++];
    memset(s, 0, sizeof(*s));
    s->id                 = v->snap_count;
    s->root_tree_block    = v->root_tree_block;
    s->bitmap_index_block = v->bitmap_index_block;
    s->next_ino           = v->next_ino;
    s->gen                = v->gen;
    s->created_tick       = clock_monotonic_ns() / 1000000ULL;
    s->used_blocks        = v->total_blocks - v->free_blocks;
    strncpy(s->name, name, sizeof(s->name) - 1);

    yamfs_recompute_snap_pins(v);
    v->tx_dirty = true;
    bool ok = yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

int yamfs_snapshot_clone(yamfs_vol_t *v, const char *src_snap, const char *dst_snap) {
    if (!v || !src_snap || !dst_snap || !src_snap[0] || !dst_snap[0]) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    if (v->snap_count >= YAMFS_MAX_SNAPSHOTS) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    int src_idx = -1;
    for (u32 i = 0; i < v->snap_count; i++) {
        if (strcmp(v->snaps[i].name, src_snap) == 0) src_idx = (int)i;
        if (strcmp(v->snaps[i].name, dst_snap) == 0) {
            spin_unlock_irqrestore(&v->lock, f);
            return -1;
        }
    }
    if (src_idx < 0) {
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    yamfs_snap_entry_t *d = &v->snaps[v->snap_count++];
    *d = v->snaps[src_idx];
    d->id = v->snap_count;
    d->created_tick = clock_monotonic_ns() / 1000000ULL;
    memset(d->name, 0, sizeof(d->name));
    strncpy(d->name, dst_snap, sizeof(d->name) - 1);
    yamfs_recompute_snap_pins(v);
    v->tx_dirty = true;
    bool ok = yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

int yamfs_snapshot_set_worm(yamfs_vol_t *v, const char *name, u64 days) {
    if (!v || !name || !name[0] || days == 0) return -EINVAL;
    u64 f = spin_lock_irqsave(&v->lock);
    int idx = -1;
    for (u32 i = 0; i < v->snap_count; i++) {
        if (strcmp(v->snaps[i].name, name) == 0) { idx = (int)i; break; }
    }
    if (idx < 0) { spin_unlock_irqrestore(&v->lock, f); return -ENOENT; }
    i64 until = yamfs_now_sec() + (i64)days * 86400LL;
    if (v->snap_worm_locked[idx] && until < v->snap_worm_until[idx]) {
        spin_unlock_irqrestore(&v->lock, f);
        return -EPERM; /* cannot shorten active WORM retention */
    }
    v->snap_worm_locked[idx] = true;
    v->snap_worm_until[idx] = until;
    spin_unlock_irqrestore(&v->lock, f);
    return 0;
}

int yamfs_snapshot_rollback(yamfs_vol_t *v, const char *name) {
    if (!v || !name || !name[0]) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    int idx = -1;
    for (u32 i = 0; i < v->snap_count; i++) {
        if (strcmp(v->snaps[i].name, name) == 0) { idx = (int)i; break; }
    }
    if (idx < 0) { spin_unlock_irqrestore(&v->lock, f); return -1; }
    i64 now = yamfs_now_sec();
    for (u32 i = (u32)idx; i < v->snap_count; i++) {
        if (v->snap_worm_locked[i] && v->snap_worm_until[i] > now) {
            spin_unlock_irqrestore(&v->lock, f);
            return -EPERM;
        }
    }

    /* Restore snapshot bitmap so rolled-back blocks stay allocated */
    u64 bidx_blk = v->snaps[idx].bitmap_index_block;
    if (bidx_blk >= 4 && bidx_blk < v->total_blocks) {
        yamfs_bmp_index_t *bidx = (yamfs_bmp_index_t *)kmalloc(YAMFS_BLOCK_SIZE);
        u8 *tmp = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        if (bidx && tmp && yamfs_dev_read_blk(v, bidx_blk, bidx) &&
            yamfs_k_block_verify(saddr(bidx), 0)) {
            for (u32 i = 0; i < v->bmp_blk_count && i < 508; i++) {
                if (bidx->ptrs[i] && yamfs_dev_read_blk(v, bidx->ptrs[i], tmp)) {
                    usize off = (usize)i * YAMFS_BLOCK_SIZE;
                    for (usize k = 0; k < YAMFS_BLOCK_SIZE; k++) {
                        v->live_bmp[off + k] |= tmp[k];
                    }
                }
            }
        }
        if (tmp) kfree(tmp);
        if (bidx) kfree(bidx);
    }

    v->root_tree_block = v->snaps[idx].root_tree_block;
    v->next_ino        = v->snaps[idx].next_ino;
    v->active_subvol   = -1;
    v->tx_dirty        = true;
    bool ok = yamfs_commit_tx(v);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

int yamfs_snapshot_list(yamfs_vol_t *v, yamfs_snap_entry_t *out, int max) {
    if (!v || !out || max <= 0) return 0;
    u64 f = spin_lock_irqsave(&v->lock);
    int n = (int)v->snap_count < max ? (int)v->snap_count : max;
    for (int i = 0; i < n; i++) out[i] = v->snaps[i];
    spin_unlock_irqrestore(&v->lock, f);
    return n;
}

int yamfs_find_snap(yamfs_vol_t *v, const char *name) {
    if (!v || !name) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    int res = -1;
    for (u32 i = 0; i < v->snap_count; i++) {
        if (strcmp(v->snaps[i].name, name) == 0) { res = (int)i; break; }
    }
    spin_unlock_irqrestore(&v->lock, f);
    return res;
}

void yamfs_select_subvol(yamfs_vol_t *v, int snap_idx) {
    if (!v) return;
    u64 f = spin_lock_irqsave(&v->lock);
    v->active_subvol = snap_idx;
    spin_unlock_irqrestore(&v->lock, f);
}

void yamfs_get_info(yamfs_vol_t *v, yamfs_info_t *out) {
    if (!v || !out) return;
    u64 f = spin_lock_irqsave(&v->lock);
    out->magic           = YAMFS_MAGIC;
    out->gen             = v->gen;
    out->total_blocks    = v->total_blocks;
    out->free_blocks     = v->free_blocks;
    out->root_tree_block = v->root_tree_block;
    out->next_ino        = v->next_ino;
    out->snap_count      = v->snap_count;
    out->active_sb_slot  = v->active_sb_slot;
    out->crc_errors      = v->crc_errors;
    out->lz4_saved_bytes = v->lz4_saved_bytes;
    spin_unlock_irqrestore(&v->lock, f);
}

int yamfs_corrupt_extent_for_test(yamfs_vol_t *v, const char *path, u64 offset) {
    if (!v || !path) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 ino = 0;
    yamfs_extent_val_t ev;
    u16 elen = sizeof(ev);
    yamfs_key_t ek;
    u8 *blk = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!blk ||
        !yamfs_resolve_locked(v, path, true, &ino, NULL, 0)) {
        if (blk) kfree(blk);
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    ek = make_extent_key(ino, offset & ~(u64)(YAMFS_BLOCK_SIZE - 1u));
    if (!btree_lookup_exact(v, &ek, &ev, &elen) ||
        !yamfs_dev_read_blk(v, ev.disk_block, blk)) {
        kfree(blk);
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }
    /* Deliberate 1-bit flip in stored extent sector without updating CRC32C */
    blk[0] ^= 0x01u;
    bool ok = yamfs_dev_write_blk(v, ev.disk_block, blk);
    yamfs_dev_flush(v);
    kfree(blk);
    spin_unlock_irqrestore(&v->lock, f);
    return ok ? 0 : -1;
}

typedef struct {
    yamfs_vol_t *vol;
    u64          checked;
    u64          errors;
} scrub_ctx_t;

static bool scrub_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    scrub_ctx_t *ctx = (scrub_ctx_t *)p;
    if (key->type == YAMFS_KEY_EXTENT && len >= sizeof(yamfs_extent_val_t)) {
        const yamfs_extent_val_t *ev = (const yamfs_extent_val_t *)val;
        u8 *page = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        if (page) {
            ctx->checked++;
            if (!yamfs_read_extent_page(ctx->vol, ev, page)) ctx->errors++;
            kfree(page);
        }
    }
    return true;
}

int yamfs_scrub(yamfs_vol_t *v, u64 *checked_blocks_out, u64 *errors_out) {
    if (!v) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    scrub_ctx_t ctx = { v, 0, 0 };
    bool stop = false;
    (void)btree_walk_node(v, yamfs_cur_root(v), NULL, NULL, scrub_cb, &ctx, &stop);
    spin_unlock_irqrestore(&v->lock, f);
    if (checked_blocks_out) *checked_blocks_out = ctx.checked;
    if (errors_out) *errors_out = ctx.errors;
    return (ctx.errors == 0) ? 0 : -1;
}

/* ============================================================================
 * Phase 8 t2: Multi-device YamFS pools (2-way/3-way mirror + RAID-Z1)
 * ============================================================================
 * Layout:
 *  - Mirror: every logical block is written identically to all members.
 *  - RAID-Z: logical blocks are striped across N-1 data members, with a XOR
 *    parity block on the last member. Superblock slots (blocks 1..3) are
 *    mirrored on every member so any surviving device can be mounted.
 * Reads degrade (reconstruct from mirror/parity) when a member fails; scrub
 * verifies mirrors/parity and heals bad copies; rebuild hot-replaces a member.
 * ============================================================================ */

static bool yamfs_raw_member_read(block_device_t *dev, u64 lba0, u32 spb, u64 blk, void *buf) {
    if (!dev || !dev->read) return false;
    return dev->read(dev, lba0 + blk * spb, spb, buf) == 0;
}

static bool yamfs_raw_member_write(block_device_t *dev, u64 lba0, u32 spb, u64 blk, const void *buf) {
    if (!dev || !dev->write || dev->read_only) return false;
    return dev->write(dev, lba0 + blk * spb, spb, buf) == 0;
}

static bool yamfs_pool_block_ok(const u8 *buf, u64 blk) {
    if (blk == YAMFS_SB_SLOT0_BLK || blk == YAMFS_SB_SLOT1_BLK)
        return yamfs_k_superblock_verify(saddr(buf)) > 0;
    const yamfs_node_hdr_t *h = (const yamfs_node_hdr_t *)buf;
    if (h->magic == YAMFS_NODE_MAGIC)
        return yamfs_k_block_verify(saddr(buf), 0) > 0;
    return true;
}

/* Repair one logical block whose stored data failed CRC32C validation. Caller
 * holds v->lock. Returns true when a valid copy was found/derived and written. */
static bool yamfs_pool_repair_block(yamfs_vol_t *v, u64 blk, u32 expected_crc, u32 stored_len) {
    if (!v || v->member_count <= 1 || v->pool_mode == 0 || blk >= v->total_blocks) return false;
    if (stored_len == 0 || stored_len > YAMFS_BLOCK_SIZE) stored_len = YAMFS_BLOCK_SIZE;
    u8 *buf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *tmp = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!buf || !tmp) { if (buf) kfree(buf); if (tmp) kfree(tmp); return false; }
    bool fixed = false;
    if (v->pool_mode == YAMFS_POOL_MIRROR || blk < 4) {
        int good = -1;
        for (u32 i = 0; i < v->member_count; i++) {
            if (!yamfs_member_read(v, i, blk, buf)) continue;
            u32 crc = (u32)yamfs_k_crc32c(saddr(buf), stored_len, 0);
            if (crc == expected_crc) { good = (int)i; break; }
        }
        if (good >= 0) {
            for (u32 i = 0; i < v->member_count; i++) {
                if ((int)i == good) continue;
                if (!yamfs_member_read(v, i, blk, tmp) ||
                    memcmp(tmp, buf, YAMFS_BLOCK_SIZE) != 0) {
                    if (yamfs_raw_member_write(v->members[i].dev, v->members[i].start_lba,
                                               v->sec_per_blk, blk, buf)) {
                        v->members[i].online = true;
                        v->pool_repairs++;
                    }
                }
            }
            fixed = true;
        }
    } else {
        u32 n = v->member_count, data = n - 1u;
        u64 stripe = blk / data;
        u32 idx = (u32)(blk % data);
        if (yamfs_member_read(v, data, stripe, buf)) {
            bool ok = true;
            for (u32 j = 0; j < data && ok; j++) {
                if (j == idx) continue;
                if (!yamfs_member_read(v, j, stripe, tmp)) { ok = false; break; }
                for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) buf[k] ^= tmp[k];
            }
            if (ok) {
                u32 crc = (u32)yamfs_k_crc32c(saddr(buf), stored_len, 0);
                if (crc == expected_crc &&
                    yamfs_raw_member_write(v->members[idx].dev, v->members[idx].start_lba,
                                           v->sec_per_blk, stripe, buf)) {
                    v->members[idx].online = true;
                    v->pool_repairs++;
                    fixed = true;
                }
            }
        }
    }
    kfree(buf);
    kfree(tmp);
    return fixed;
}

/* Collect live extents with CRC mismatches for multi-disk silent bit-rot repair */
typedef struct {
    u64 disk_block;
    u32 stored_len;
    u32 expected_crc;
} bad_ext_t;

typedef struct {
    yamfs_vol_t *vol;
    bad_ext_t   *bad;
    u32          bad_count;
    u32          bad_cap;
} ext_scan_ctx_t;

static bool ext_scan_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    ext_scan_ctx_t *ctx = (ext_scan_ctx_t *)p;
    if (key->type != YAMFS_KEY_EXTENT || len < sizeof(yamfs_extent_val_t)) return true;
    const yamfs_extent_val_t *ev = (const yamfs_extent_val_t *)val;
    yamfs_vol_t *v = ctx->vol;
    if (ev->disk_block < 4 || ev->disk_block >= v->total_blocks) return true;
    u32 stored_len = (ev->disk_len > 0 && ev->disk_len <= YAMFS_BLOCK_SIZE) ? ev->disk_len : YAMFS_BLOCK_SIZE;
    u8 *page = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!page) return true;
    bool raw_ok = false;
    if (yamfs_mode_is_raidz(v->pool_mode)) {
        u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
        u32 data = v->member_count - pcount;
        raw_ok = yamfs_raw_member_read(v->members[ev->disk_block % data].dev,
                                       v->members[ev->disk_block % data].start_lba,
                                       v->sec_per_blk, ev->disk_block / data, page);
    } else if (v->pool_mode == YAMFS_POOL_RAID10) {
        u32 pairs = v->member_count / 2u;
        u32 pair = (u32)(ev->disk_block % pairs);
        raw_ok = yamfs_raw_member_read(v->members[pair * 2u].dev,
                                       v->members[pair * 2u].start_lba,
                                       v->sec_per_blk, ev->disk_block / pairs, page);
    } else {
        raw_ok = yamfs_raw_member_read(v->members[0].dev, v->members[0].start_lba,
                                       v->sec_per_blk, ev->disk_block, page);
    }
    bool crc_ok = raw_ok && ((u32)yamfs_k_crc32c(saddr(page), stored_len, 0) == ev->data_crc32c);
    kfree(page);
    if (!crc_ok && ctx->bad_count < ctx->bad_cap) {
        ctx->bad[ctx->bad_count].disk_block = ev->disk_block;
        ctx->bad[ctx->bad_count].stored_len = stored_len;
        ctx->bad[ctx->bad_count].expected_crc = ev->data_crc32c;
        ctx->bad_count++;
    }
    return true;
}

/* Also find the first live file extent located on a given RAID-Z data slot */
typedef struct {
    u32  data_disks;
    u32  target_slot;
    bool found;
    u64  found_stripe;
    u64  found_blk;
} find_slot_ctx_t;

static bool find_slot_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    find_slot_ctx_t *ctx = (find_slot_ctx_t *)p;
    if (ctx->found) return false;
    if (key->type != YAMFS_KEY_EXTENT || len < sizeof(yamfs_extent_val_t)) return true;
    const yamfs_extent_val_t *ev = (const yamfs_extent_val_t *)val;
    if (ev->disk_block < 4) return true;
    if (ctx->data_disks == 0 || (ev->disk_block % ctx->data_disks) == ctx->target_slot) {
        ctx->found = true;
        ctx->found_blk = ev->disk_block;
        ctx->found_stripe = (ctx->data_disks > 0) ? (ev->disk_block / ctx->data_disks) : ev->disk_block;
        return false;
    }
    return true;
}

bool yamfs_pool_mount(block_device_t **devs, u32 ndevs, u32 mode, yamfs_vol_t **out) {
    if (!devs || !out || ndevs < 2 || ndevs > YAMFS_POOL_MAX_DEVS) return false;
    block_device_t *primary = NULL;
    for (u32 i = 0; i < ndevs; i++) {
        if (devs[i]) { primary = devs[i]; break; }
    }
    if (!primary || !primary->read || primary->sector_size == 0) return false;
    u32 spb = YAMFS_BLOCK_SIZE / primary->sector_size;
    if (spb == 0) spb = 1;
    u64 total_blocks = primary->sector_count / spb;
    if (total_blocks < YAMFS_MIN_BLOCKS) return false;

    yamfs_sb_t *sb0 = (yamfs_sb_t *)kmalloc(YAMFS_BLOCK_SIZE);
    yamfs_sb_t *sb1 = (yamfs_sb_t *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!sb0 || !sb1) {
        if (sb0) kfree(sb0);
        if (sb1) kfree(sb1);
        return false;
    }
    int pick = -1;
    block_device_t *sb_dev = NULL;
    for (u32 i = 0; i < ndevs && pick < 0; i++) {
        if (!devs[i]) continue;
        u32 sp = YAMFS_BLOCK_SIZE / devs[i]->sector_size;
        if (sp == 0) sp = 1;
        bool r0 = devs[i]->read(devs[i], YAMFS_SB_SLOT0_BLK * sp, sp, sb0) == 0;
        bool r1 = devs[i]->read(devs[i], YAMFS_SB_SLOT1_BLK * sp, sp, sb1) == 0;
        if (r0 && r1) {
            i64 p = yamfs_k_pick_superblock(saddr(sb0), saddr(sb1));
            if (p >= 0) { pick = (int)p; sb_dev = devs[i]; }
        } else if (r0 && yamfs_k_superblock_verify(saddr(sb0)) > 0) {
            pick = 0; sb_dev = devs[i];
        } else if (r1 && yamfs_k_superblock_verify(saddr(sb1)) > 0) {
            pick = 1; sb_dev = devs[i];
        }
    }
    if (pick < 0 || !sb_dev) { kfree(sb0); kfree(sb1); return false; }
    const yamfs_sb_t *chosen = (pick == 0) ? sb0 : sb1;
    if (mode == 0) {
        if (chosen->flags & YAMFS_POOL_FLAG_RAIDZ3) mode = YAMFS_POOL_RAIDZ3;
        else if (chosen->flags & YAMFS_POOL_FLAG_RAIDZ2) mode = YAMFS_POOL_RAIDZ2;
        else if (chosen->flags & YAMFS_POOL_FLAG_RAID10) mode = YAMFS_POOL_RAID10;
        else if (chosen->flags & YAMFS_POOL_FLAG_RAIDZ)  mode = YAMFS_POOL_RAIDZ;
        else if (chosen->flags & YAMFS_POOL_FLAG_MIRROR) mode = YAMFS_POOL_MIRROR;
    }
    if (mode < YAMFS_POOL_MIRROR || mode > YAMFS_POOL_RAID10 || ndevs < yamfs_pool_min_devs(mode)) {
        kfree(sb0); kfree(sb1); return false;
    }
    if (mode == YAMFS_POOL_RAID10 && (ndevs & 1u) != 0) {
        kfree(sb0); kfree(sb1); return false;
    }

    yamfs_vol_t *v = (yamfs_vol_t *)kmalloc(sizeof(yamfs_vol_t));
    if (!v) { kfree(sb0); kfree(sb1); return false; }
    memset(v, 0, sizeof(*v));
    spin_init_ranked(&v->lock, LOCK_RANK_FATFS, "yamfs");
    v->dev = primary;
    v->part_start_lba = 0;
    v->part_sectors = primary->sector_count;
    v->sec_per_blk = spb;
    v->total_blocks = chosen->total_blocks <= total_blocks ? chosen->total_blocks : total_blocks;
    v->free_blocks = chosen->free_blocks;
    v->gen = chosen->gen;
    v->root_tree_block = chosen->root_tree_block;
    v->snap_table_block = chosen->snap_table_block;
    v->bitmap_index_block = chosen->bitmap_index_block;
    v->next_ino = chosen->next_ino;
    v->active_sb_slot = (u32)pick;
    v->pool_mode = mode;
    v->member_count = ndevs;
    for (u32 i = 0; i < ndevs; i++) {
        v->members[i].dev = devs[i];
        v->members[i].start_lba = 0;
        v->members[i].sectors = devs[i] ? devs[i]->sector_count : 0;
        v->members[i].online = (devs[i] != NULL);
    }
    for (u32 i = 0; i < ndevs; i++) {
        if (v->members[i].online) { v->dev = v->members[i].dev; break; }
    }

    u32 bmp_blks = (u32)((v->total_blocks + YAMFS_BITS_PER_BLK - 1ULL) / YAMFS_BITS_PER_BLK);
    if (bmp_blks == 0) bmp_blks = 1;
    if (bmp_blks > YAMFS_MAX_BMP_BLOCKS) bmp_blks = YAMFS_MAX_BMP_BLOCKS;
    v->bmp_blk_count = bmp_blks;
    usize bmp_bytes = (usize)bmp_blks * YAMFS_BLOCK_SIZE;
    v->live_bmp = (u8 *)kmalloc(bmp_bytes);
    v->pre_tx_bmp = (u8 *)kmalloc(bmp_bytes);
    v->snap_pin_bmp = (u8 *)kmalloc(bmp_bytes);
    if (!v->live_bmp || !v->pre_tx_bmp || !v->snap_pin_bmp) {
        yamfs_unmount(v);
        kfree(sb0); kfree(sb1);
        return false;
    }
    memset(v->live_bmp, 0, bmp_bytes);
    yamfs_bmp_index_t *bidx = (yamfs_bmp_index_t *)sb0;
    if (!yamfs_dev_read_blk(v, v->bitmap_index_block, bidx) ||
        !yamfs_k_block_verify(saddr(bidx), (i64)v->gen + 1LL)) {
        yamfs_unmount(v);
        kfree(sb0); kfree(sb1);
        return false;
    }
    for (u32 i = 0; i < bmp_blks && i < 508; i++) {
        if (!bidx->ptrs[i] ||
            !yamfs_dev_read_blk(v, bidx->ptrs[i], v->live_bmp + (usize)i * YAMFS_BLOCK_SIZE)) {
            yamfs_unmount(v);
            kfree(sb0); kfree(sb1);
            return false;
        }
    }
    memcpy(v->pre_tx_bmp, v->live_bmp, bmp_bytes);
    yamfs_snap_blk_t *sblk = (yamfs_snap_blk_t *)kmalloc(YAMFS_BLOCK_SIZE);
    if (sblk && yamfs_dev_read_blk(v, v->snap_table_block, sblk) &&
        yamfs_k_block_verify(saddr(sblk), (i64)v->gen + 1LL)) {
        v->snap_count = sblk->hdr.nr_items < YAMFS_MAX_SNAPSHOTS ? sblk->hdr.nr_items : YAMFS_MAX_SNAPSHOTS;
        for (u32 s = 0; s < v->snap_count; s++) v->snaps[s] = sblk->entries[s];
    }
    if (sblk) kfree(sblk);
    yamfs_recompute_snap_pins(v);
    v->active_subvol = -1;
    v->encrypted = false;
    v->mounted = true;
    kfree(sb0);
    kfree(sb1);
    kprintf("[YAMFS] Mounted %s pool mode=%s members=%u degraded=%u gen=%lu free=%lu/%lu\n",
            v->dev->name, yamfs_pool_mode_name(mode),
            v->member_count, v->pool_degraded_reads, v->gen, v->free_blocks, v->total_blocks);
    *out = v;
    return true;
}

int yamfs_pool_format(block_device_t **devs, u32 ndevs, u32 mode) {
    if (!devs || ndevs < 2 || ndevs > YAMFS_POOL_MAX_DEVS) return -1;
    if (mode < YAMFS_POOL_MIRROR || mode > YAMFS_POOL_RAID10 || ndevs < yamfs_pool_min_devs(mode)) return -1;
    if (mode == YAMFS_POOL_RAID10 && (ndevs & 1u) != 0) return -1;
    for (u32 i = 0; i < ndevs; i++) {
        if (!devs[i] || !yamfs_format(devs[i], 0, devs[i]->sector_count)) return -1;
    }
    yamfs_vol_t *v = NULL;
    if (!yamfs_mount(devs[0], 0, devs[0]->sector_count, &v)) return -1;
    u64 tb = v->total_blocks;
    u32 spb = v->sec_per_blk;
    u64 used = 0;
    for (u64 b = 0; b < tb; b++)
        if (b < 4 || bmp_get(v->live_bmp, b)) used++;
    if (used == 0 || used > 8192) { yamfs_unmount(v); return -1; }
    u8 *saved = (u8 *)kmalloc((usize)used * YAMFS_BLOCK_SIZE);
    u64 *saved_blk = (u64 *)kmalloc((usize)used * sizeof(u64));
    if (!saved || !saved_blk) {
        if (saved) kfree(saved);
        if (saved_blk) kfree(saved_blk);
        yamfs_unmount(v);
        return -1;
    }
    u64 k = 0;
    for (u64 b = 0; b < tb && k < used; b++) {
        if (!(b < 4 || bmp_get(v->live_bmp, b))) continue;
        if (!yamfs_raw_member_read(devs[0], 0, spb, b, saved + k * YAMFS_BLOCK_SIZE)) {
            kfree(saved); kfree(saved_blk); yamfs_unmount(v); return -1;
        }
        saved_blk[k++] = b;
    }
    u64 flag = YAMFS_POOL_FLAG_MIRROR;
    if (mode == YAMFS_POOL_RAIDZ)  flag = YAMFS_POOL_FLAG_RAIDZ;
    if (mode == YAMFS_POOL_RAIDZ2) flag = YAMFS_POOL_FLAG_RAIDZ2;
    if (mode == YAMFS_POOL_RAIDZ3) flag = YAMFS_POOL_FLAG_RAIDZ3;
    if (mode == YAMFS_POOL_RAID10) flag = YAMFS_POOL_FLAG_RAID10;
    for (u64 i = 0; i < k; i++) {
        if (saved_blk[i] == YAMFS_SB_SLOT0_BLK || saved_blk[i] == YAMFS_SB_SLOT1_BLK) {
            yamfs_sb_t *sb = (yamfs_sb_t *)(saved + i * YAMFS_BLOCK_SIZE);
            sb->flags |= flag;
            (void)yamfs_k_superblock_seal(saddr(sb));
        }
    }
    v->member_count = ndevs;
    v->pool_mode = mode;
    for (u32 i = 0; i < ndevs; i++) {
        v->members[i].dev = devs[i];
        v->members[i].start_lba = 0;
        v->members[i].sectors = devs[i]->sector_count;
        v->members[i].online = true;
    }
    u8 *zero = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!zero) { kfree(saved); kfree(saved_blk); yamfs_unmount(v); return -1; }
    memset(zero, 0, YAMFS_BLOCK_SIZE);
    for (u32 i = 0; i < ndevs; i++) {
        for (u64 b = 0; b < tb; b++) {
            if (!yamfs_raw_member_write(devs[i], 0, spb, b, zero)) {
                kfree(zero); kfree(saved); kfree(saved_blk); yamfs_unmount(v); return -1;
            }
        }
    }
    kfree(zero);
    bool ok = true;
    for (u64 i = 0; i < k && ok; i++)
        ok = yamfs_dev_write_blk(v, saved_blk[i], saved + i * YAMFS_BLOCK_SIZE);
    yamfs_dev_flush(v);
    kfree(saved);
    kfree(saved_blk);
    yamfs_unmount(v);
    return ok ? 0 : -1;
}

int yamfs_pool_scrub(yamfs_vol_t *v, u64 *checked_out, u64 *repaired_out, u64 *errors_out) {
    if (!v || v->member_count <= 1 || v->pool_mode == 0) return -1;
    gf_init();
    u64 f = spin_lock_irqsave(&v->lock);
    u64 chk = 0, rep = 0, err = 0;
    u8 *bufs[YAMFS_POOL_MAX_DEVS];
    memset(bufs, 0, sizeof(bufs));
    u8 *s0 = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *s1 = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    u8 *s2 = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    bool alloc_ok = (s0 && s1 && s2);
    for (u32 i = 0; i < v->member_count; i++) {
        bufs[i] = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        if (!bufs[i]) alloc_ok = false;
    }
    if (!alloc_ok) {
        for (u32 i = 0; i < v->member_count; i++) if (bufs[i]) kfree(bufs[i]);
        if (s0) kfree(s0);
        if (s1) kfree(s1);
        if (s2) kfree(s2);
        spin_unlock_irqrestore(&v->lock, f);
        return -1;
    }

    if (v->pool_mode == YAMFS_POOL_MIRROR || v->pool_mode == YAMFS_POOL_RAID10) {
        if (v->pool_mode == YAMFS_POOL_MIRROR) {
            for (u64 blk = 0; blk < v->total_blocks; blk++) {
                chk++;
                bool okm[YAMFS_POOL_MAX_DEVS];
                for (u32 i = 0; i < v->member_count; i++)
                    okm[i] = yamfs_raw_member_read(v->members[i].dev, v->members[i].start_lba,
                                                   v->sec_per_blk, blk, bufs[i]);
                int good = -1;
                for (u32 i = 0; i < v->member_count; i++) {
                    if (okm[i] && yamfs_pool_block_ok(bufs[i], blk)) { good = (int)i; break; }
                }
                if (good < 0) {
                    for (u32 i = 0; i < v->member_count; i++) if (okm[i]) { good = (int)i; break; }
                }
                if (good < 0) { err++; continue; }
                for (u32 i = 0; i < v->member_count; i++) {
                    if ((int)i == good) continue;
                    if (!okm[i] || memcmp(bufs[i], bufs[good], YAMFS_BLOCK_SIZE) != 0) {
                        if (yamfs_raw_member_write(v->members[i].dev, v->members[i].start_lba,
                                                   v->sec_per_blk, blk, bufs[good])) {
                            v->members[i].online = true;
                            rep++;
                        } else err++;
                    }
                }
            }
        } else {
            u32 pairs = v->member_count / 2u;
            u64 pblks = (v->total_blocks + pairs - 1u) / pairs;
            for (u64 pb = 0; pb < pblks; pb++) {
                for (u32 p = 0; p < pairs; p++) {
                    chk++;
                    u32 m0 = p * 2u, m1 = p * 2u + 1u;
                    bool o0 = yamfs_raw_member_read(v->members[m0].dev, v->members[m0].start_lba, v->sec_per_blk, pb, bufs[0]);
                    bool o1 = yamfs_raw_member_read(v->members[m1].dev, v->members[m1].start_lba, v->sec_per_blk, pb, bufs[1]);
                    u64 lblk = pb * pairs + p;
                    if (o0 && o1 && memcmp(bufs[0], bufs[1], YAMFS_BLOCK_SIZE) == 0) continue;
                    int good = (o0 && yamfs_pool_block_ok(bufs[0], lblk)) ? 0 : (o1 ? 1 : (o0 ? 0 : -1));
                    if (good < 0) { err++; continue; }
                    u32 dst = (good == 0) ? m1 : m0;
                    if (yamfs_raw_member_write(v->members[dst].dev, v->members[dst].start_lba, v->sec_per_blk, pb, bufs[good])) {
                        v->members[dst].online = true;
                        rep++;
                    } else err++;
                }
            }
        }
    } else {
        u32 n = v->member_count;
        u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
        u32 data = n - pcount;

        /* Pass 1: Extent-CRC-assisted silent bit-rot repair (handles 1 or 2 corrupt
         * disks in the same stripe for RAID-Z2/Z3 using exact RS erasure solving). */
        const u32 bad_cap = 128u;
        bad_ext_t *bad_list = (bad_ext_t *)kmalloc(bad_cap * sizeof(bad_ext_t));
        if (bad_list) {
            ext_scan_ctx_t sctx = { v, bad_list, 0, bad_cap };
            bool stop = false;
            (void)btree_walk_node(v, yamfs_cur_root(v), NULL, NULL, ext_scan_cb, &sctx, &stop);
            bool handled[128];
            memset(handled, 0, sizeof(handled));
            for (u32 bi = 0; bi < sctx.bad_count; bi++) {
                if (handled[bi]) continue;
                u64 stripe = bad_list[bi].disk_block / data;
                u32 slots[3];
                u32 slens[3];
                u32 ecrcs[3];
                u32 nbad = 0;
                for (u32 bj = bi; bj < sctx.bad_count && nbad < 3u; bj++) {
                    if (handled[bj]) continue;
                    if (bad_list[bj].disk_block / data == stripe) {
                        slots[nbad] = (u32)(bad_list[bj].disk_block % data);
                        slens[nbad] = bad_list[bj].stored_len;
                        ecrcs[nbad] = bad_list[bj].expected_crc;
                        handled[bj] = true;
                        nbad++;
                    }
                }
                u8 *db[YAMFS_POOL_MAX_DEVS];
                u8 *pb[3];
                bool okd[YAMFS_POOL_MAX_DEVS];
                bool okp[3] = { false, false, false };
                for (u32 j = 0; j < data; j++) {
                    db[j] = bufs[j];
                    u64 blk = stripe * data + j;
                    if (blk >= v->total_blocks) { memset(db[j], 0, YAMFS_BLOCK_SIZE); okd[j] = true; continue; }
                    okd[j] = yamfs_raw_member_read(v->members[j].dev, v->members[j].start_lba, v->sec_per_blk, stripe, db[j]);
                }
                for (u32 p = 0; p < pcount; p++) {
                    pb[p] = bufs[data + p];
                    okp[p] = yamfs_raw_member_read(v->members[data + p].dev, v->members[data + p].start_lba, v->sec_per_blk, stripe, pb[p]);
                }
                for (u32 k = 0; k < nbad; k++) okd[slots[k]] = false;
                if (nbad <= pcount && yamfs_rs_reconstruct_stripe(data, pcount, db, okd, pb, okp)) {
                    for (u32 k = 0; k < nbad; k++) {
                        u32 sl = slots[k];
                        u32 c = (u32)yamfs_k_crc32c(saddr(db[sl]), slens[k], 0);
                        if (c == ecrcs[k] &&
                            yamfs_raw_member_write(v->members[sl].dev, v->members[sl].start_lba, v->sec_per_blk, stripe, db[sl])) {
                            v->members[sl].online = true;
                            rep++;
                        } else {
                            err++;
                        }
                    }
                }
            }
            kfree(bad_list);
        }

        /* Pass 2: Full stripe-parity syndrome scan across all stripes. */
        u64 stripes = (v->total_blocks + data - 1u) / data;
        for (u64 s = 0; s < stripes; s++) {
            chk++;
            bool okd[YAMFS_POOL_MAX_DEVS];
            bool okp[3] = { false, false, false };
            u32 failed = 0;
            for (u32 j = 0; j < data; j++) {
                u64 blk = s * data + j;
                if (blk >= v->total_blocks) { memset(bufs[j], 0, YAMFS_BLOCK_SIZE); okd[j] = true; continue; }
                okd[j] = yamfs_raw_member_read(v->members[j].dev, v->members[j].start_lba,
                                               v->sec_per_blk, s, bufs[j]);
                if (!okd[j]) failed++;
            }
            for (u32 p = 0; p < pcount; p++) {
                okp[p] = yamfs_raw_member_read(v->members[data + p].dev, v->members[data + p].start_lba,
                                               v->sec_per_blk, s, bufs[data + p]);
            }
            if (failed > pcount) { err++; continue; }
            if (failed > 0) {
                u8 *db[YAMFS_POOL_MAX_DEVS];
                u8 *pb[3] = { NULL, NULL, NULL };
                bool was_ok[YAMFS_POOL_MAX_DEVS];
                for (u32 j = 0; j < data; j++) { db[j] = bufs[j]; was_ok[j] = okd[j]; }
                for (u32 p = 0; p < pcount; p++) pb[p] = bufs[data + p];
                if (yamfs_rs_reconstruct_stripe(data, pcount, db, okd, pb, okp)) {
                    for (u32 j = 0; j < data; j++) {
                        if (!was_ok[j]) {
                            if (yamfs_raw_member_write(v->members[j].dev, v->members[j].start_lba,
                                                       v->sec_per_blk, s, db[j])) {
                                v->members[j].online = true;
                                rep++;
                            } else err++;
                        }
                    }
                } else err++;
                continue;
            }
            /* Compute syndromes s0 (P), s1 (Q), s2 (R) */
            memset(s0, 0, YAMFS_BLOCK_SIZE);
            memset(s1, 0, YAMFS_BLOCK_SIZE);
            memset(s2, 0, YAMFS_BLOCK_SIZE);
            for (u32 j = 0; j < data; j++) {
                gf_xor_scale(s0, bufs[j], 1u);
                if (pcount >= 2) gf_xor_scale(s1, bufs[j], gf_pow2(j));
                if (pcount >= 3) gf_xor_scale(s2, bufs[j], gf_pow2(2u * j));
            }
            bool p_match = okp[0] && (memcmp(s0, bufs[data], YAMFS_BLOCK_SIZE) == 0);
            bool q_match = (pcount < 2) || (okp[1] && (memcmp(s1, bufs[data + 1], YAMFS_BLOCK_SIZE) == 0));
            bool r_match = (pcount < 3) || (okp[2] && (memcmp(s2, bufs[data + 2], YAMFS_BLOCK_SIZE) == 0));
            if (p_match && q_match && r_match) continue;

            if (pcount >= 2 && okp[0] && okp[1] && !p_match && !q_match) {
                /* Compute diff syndromes: ds0 = s0^P, ds1 = s1^Q */
                for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) {
                    s0[k] ^= bufs[data][k];
                    s1[k] ^= bufs[data + 1][k];
                }
                int bad = -1;
                for (u32 j = 0; j < data; j++) {
                    u8 gj = gf_pow2(j);
                    bool hit = true;
                    for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) {
                        if (gf_mul(s0[k], gj) != s1[k]) { hit = false; break; }
                    }
                    if (hit) { bad = (int)j; break; }
                }
                if (bad >= 0) {
                    for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) bufs[bad][k] ^= s0[k];
                    if (yamfs_raw_member_write(v->members[bad].dev, v->members[bad].start_lba,
                                               v->sec_per_blk, s, bufs[bad])) {
                        v->members[bad].online = true;
                        rep++;
                    } else err++;
                    continue;
                }
                /* Recompute clean parity if not single-disk data corruption */
                memset(s0, 0, YAMFS_BLOCK_SIZE);
                memset(s1, 0, YAMFS_BLOCK_SIZE);
                memset(s2, 0, YAMFS_BLOCK_SIZE);
                for (u32 j = 0; j < data; j++) {
                    gf_xor_scale(s0, bufs[j], 1u);
                    gf_xor_scale(s1, bufs[j], gf_pow2(j));
                    if (pcount >= 3) gf_xor_scale(s2, bufs[j], gf_pow2(2u * j));
                }
            }
            /* Heal corrupt metadata/data disk for RAID-Z1 or mismatched parity disks */
            if (!p_match && pcount == 1) {
                int bad = -1;
                for (u32 j = 0; j < data; j++) {
                    u64 blk = s * data + j;
                    if (blk >= v->total_blocks) continue;
                    if (!yamfs_pool_block_ok(bufs[j], blk)) { bad = (int)j; break; }
                }
                if (bad >= 0 && okp[0]) {
                    for (u32 k = 0; k < YAMFS_BLOCK_SIZE; k++) bufs[bad][k] ^= (u8)(s0[k] ^ bufs[data][k]);
                    if (yamfs_raw_member_write(v->members[bad].dev, v->members[bad].start_lba,
                                               v->sec_per_blk, s, bufs[bad])) rep++;
                    else err++;
                    continue;
                }
            }
            if (!p_match) {
                if (yamfs_raw_member_write(v->members[data].dev, v->members[data].start_lba, v->sec_per_blk, s, s0)) {
                    v->members[data].online = true; rep++;
                } else err++;
            }
            if (pcount >= 2 && !q_match) {
                if (yamfs_raw_member_write(v->members[data + 1].dev, v->members[data + 1].start_lba, v->sec_per_blk, s, s1)) {
                    v->members[data + 1].online = true; rep++;
                } else err++;
            }
            if (pcount >= 3 && !r_match) {
                if (yamfs_raw_member_write(v->members[data + 2].dev, v->members[data + 2].start_lba, v->sec_per_blk, s, s2)) {
                    v->members[data + 2].online = true; rep++;
                } else err++;
            }
        }
    }
    v->pool_repairs += rep;
    v->pool_errors += err;
    v->scrub_runs++;
    for (u32 i = 0; i < v->member_count; i++) kfree(bufs[i]);
    kfree(s0); kfree(s1); kfree(s2);
    spin_unlock_irqrestore(&v->lock, f);
    if (checked_out) *checked_out = chk;
    if (repaired_out) *repaired_out = rep;
    if (errors_out) *errors_out = err;
    return err == 0 ? 0 : -1;
}

int yamfs_pool_rebuild(yamfs_vol_t *v, u32 slot, block_device_t *newdev) {
    if (!v || slot >= v->member_count || !newdev || !newdev->write || newdev->sector_size == 0)
        return -1;
    if (v->member_count <= 1 || v->pool_mode == 0) return -1;
    gf_init();
    u32 spb = YAMFS_BLOCK_SIZE / newdev->sector_size;
    if (spb == 0) spb = 1;
    if (newdev->sector_count / spb < v->total_blocks) return -1;
    u64 f = spin_lock_irqsave(&v->lock);
    u8 *buf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!buf) { spin_unlock_irqrestore(&v->lock, f); return -1; }
    bool ok = true;
    u64 rebuilt = 0;
    if (v->pool_mode == YAMFS_POOL_MIRROR) {
        for (u64 blk = 0; blk < v->total_blocks && ok; blk++) {
            bool got = false;
            for (u32 i = 0; i < v->member_count && !got; i++) {
                if (i == slot || !v->members[i].online) continue;
                if (yamfs_raw_member_read(v->members[i].dev, v->members[i].start_lba,
                                          v->sec_per_blk, blk, buf)) got = true;
            }
            if (!got || !yamfs_raw_member_write(newdev, 0, spb, blk, buf)) ok = false;
            else rebuilt++;
        }
    } else if (v->pool_mode == YAMFS_POOL_RAID10) {
        u32 peer = slot ^ 1u;
        u32 pairs = v->member_count / 2u;
        u64 pblks = (v->total_blocks + pairs - 1u) / pairs;
        for (u64 pb = 0; pb < pblks && ok; pb++) {
            if (!yamfs_raw_member_read(v->members[peer].dev, v->members[peer].start_lba, v->sec_per_blk, pb, buf) ||
                !yamfs_raw_member_write(newdev, 0, spb, pb, buf)) ok = false;
            else rebuilt++;
        }
    } else {
        u32 n = v->member_count;
        u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
        u32 data = n - pcount;
        u64 stripes = (v->total_blocks + data - 1u) / data;
        u8 *db[YAMFS_POOL_MAX_DEVS];
        u8 *pb[3] = { NULL, NULL, NULL };
        memset(db, 0, sizeof(db));
        for (u32 j = 0; j < data; j++) db[j] = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        for (u32 p = 0; p < pcount; p++) pb[p] = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
        for (u64 s = 0; s < stripes && ok; s++) {
            bool okd[YAMFS_POOL_MAX_DEVS];
            bool okp[3] = { false, false, false };
            for (u32 j = 0; j < data; j++) {
                if (j == slot) { okd[j] = false; continue; }
                u64 blk = s * data + j;
                if (blk >= v->total_blocks) { memset(db[j], 0, YAMFS_BLOCK_SIZE); okd[j] = true; continue; }
                okd[j] = v->members[j].online &&
                         yamfs_raw_member_read(v->members[j].dev, v->members[j].start_lba, v->sec_per_blk, s, db[j]);
            }
            for (u32 p = 0; p < pcount; p++) {
                if (data + p == slot) { okp[p] = false; continue; }
                okp[p] = v->members[data + p].online &&
                         yamfs_raw_member_read(v->members[data + p].dev, v->members[data + p].start_lba, v->sec_per_blk, s, pb[p]);
            }
            if (!yamfs_rs_reconstruct_stripe(data, pcount, db, okd, pb, okp)) { ok = false; break; }
            if (slot < data) {
                if (!yamfs_raw_member_write(newdev, 0, spb, s, db[slot])) ok = false;
                else rebuilt++;
            } else {
                u32 pi = slot - data;
                memset(buf, 0, YAMFS_BLOCK_SIZE);
                for (u32 j = 0; j < data; j++) {
                    u8 c = (pi == 0) ? 1u : (pi == 1 ? gf_pow2(j) : gf_pow2(2u * j));
                    gf_xor_scale(buf, db[j], c);
                }
                if (!yamfs_raw_member_write(newdev, 0, spb, s, buf)) ok = false;
                else rebuilt++;
            }
        }
        for (u32 j = 0; j < data; j++) if (db[j]) kfree(db[j]);
        for (u32 p = 0; p < pcount; p++) if (pb[p]) kfree(pb[p]);
    }
    if (ok) {
        v->members[slot].dev = newdev;
        v->members[slot].start_lba = 0;
        v->members[slot].sectors = newdev->sector_count;
        v->members[slot].online = true;
        v->pool_repairs++;
        if (newdev->flush) (void)newdev->flush(newdev);
        if (slot == 0) v->dev = newdev;
    }
    kfree(buf);
    spin_unlock_irqrestore(&v->lock, f);
    kprintf("[YAMFS] Pool rebuild slot=%u dev=%s -> %s (blocks=%lu)\n",
            slot, newdev->name, ok ? "PASS" : "FAIL", rebuilt);
    return ok ? 0 : -1;
}

int yamfs_pool_set_spare(yamfs_vol_t *v, block_device_t *spare) {
    if (!v || !spare || !spare->write) return -EINVAL;
    u64 f = spin_lock_irqsave(&v->lock);
    v->hot_spare = spare;
    spin_unlock_irqrestore(&v->lock, f);
    kprintf("[YAMFS-POOL] armed hot-spare=%s\n", spare->name);
    return 0;
}

int yamfs_pool_corrupt_raw(yamfs_vol_t *v, u32 slot, u64 raw_blk) {
    if (!v || slot >= v->member_count || !v->members[slot].dev) return -EINVAL;
    u64 f = spin_lock_irqsave(&v->lock);
    u64 target = raw_blk;
    if (target == 0xFFFFFFFFFFFFFFFFULL) {
        find_slot_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        if (yamfs_mode_is_raidz(v->pool_mode)) {
            u32 pcount = yamfs_raidz_parity_count(v->pool_mode);
            ctx.data_disks = v->member_count - pcount;
            ctx.target_slot = (slot < ctx.data_disks) ? slot : 0u;
        }
        bool stop = false;
        (void)btree_walk_node(v, yamfs_cur_root(v), NULL, NULL, find_slot_cb, &ctx, &stop);
        target = ctx.found ? ctx.found_stripe : 4ULL;
    }
    u8 *buf = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (!buf) { spin_unlock_irqrestore(&v->lock, f); return -ENOMEM; }
    bool ok = yamfs_raw_member_read(v->members[slot].dev, v->members[slot].start_lba, v->sec_per_blk, target, buf);
    if (ok) {
        for (u32 i = 0; i < 8; i++) buf[i] ^= 0xA5u;
        ok = yamfs_raw_member_write(v->members[slot].dev, v->members[slot].start_lba, v->sec_per_blk, target, buf);
        if (v->members[slot].dev->flush) (void)v->members[slot].dev->flush(v->members[slot].dev);
    }
    kfree(buf);
    spin_unlock_irqrestore(&v->lock, f);
    kprintf("[YAMFS-POOL] raw bit-rot injected slot=%u raw_blk=%lu ok=%d\n",
            slot, (unsigned long)target, ok ? 1 : 0);
    return ok ? 0 : -EIO;
}

typedef struct {
    yamfs_vol_t *vol;
    u64          nodes;
    u64          inodes;
    u64          errors;
} fsck_ctx_t;

static bool fsck_cb(const yamfs_key_t *key, const void *val, u16 len, void *p) {
    fsck_ctx_t *ctx = (fsck_ctx_t *)p;
    if (key->type == YAMFS_KEY_INODE) {
        ctx->inodes++;
    } else if (key->type == YAMFS_KEY_EXTENT && len >= sizeof(yamfs_extent_val_t)) {
        const yamfs_extent_val_t *ev = (const yamfs_extent_val_t *)val;
        ctx->nodes++;
        if (ev->disk_block < 4 || ev->disk_block >= ctx->vol->total_blocks ||
            !bmp_get(ctx->vol->live_bmp, ev->disk_block)) {
            ctx->errors++;
        }
    }
    return true;
}

int yamfs_fsck(yamfs_vol_t *v, u64 *nodes_out, u64 *inodes_out, u64 *errors_out) {
    if (!v) return -EINVAL;
    u64 f = spin_lock_irqsave(&v->lock);
    fsck_ctx_t ctx = { v, 0, 0, 0 };
    u8 *sb = (u8 *)kmalloc(YAMFS_BLOCK_SIZE);
    if (sb) {
        if (!yamfs_dev_read_blk(v, v->active_sb_slot == 0 ? YAMFS_SB_SLOT0_BLK : YAMFS_SB_SLOT1_BLK, sb) ||
            yamfs_k_superblock_verify(saddr(sb)) <= 0) {
            ctx.errors++;
        }
        kfree(sb);
    }
    bool stop = false;
    (void)btree_walk_node(v, yamfs_cur_root(v), NULL, NULL, fsck_cb, &ctx, &stop);
    spin_unlock_irqrestore(&v->lock, f);
    if (nodes_out) *nodes_out = ctx.nodes;
    if (inodes_out) *inodes_out = ctx.inodes;
    if (errors_out) *errors_out = ctx.errors;
    return ctx.errors == 0 ? 0 : -EIO;
}

void yamfs_pool_get_info(yamfs_vol_t *v, yamfs_pool_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!v) return;
    out->mode = v->pool_mode;
    out->members = v->member_count;
    for (u32 i = 0; i < v->member_count && i < YAMFS_POOL_MAX_DEVS; i++) {
        out->member_names[i][0] = 0;
        if (v->members[i].dev) {
            strncpy(out->member_names[i], v->members[i].dev->name,
                    sizeof(out->member_names[i]) - 1);
            if (v->members[i].online) out->online++;
        }
    }
    out->degraded_reads = v->pool_degraded_reads;
    out->repairs = v->pool_repairs;
    out->errors = v->pool_errors;
    out->scrub_runs = v->scrub_runs;
    if (v->hot_spare) {
        strncpy(out->hot_spare, v->hot_spare->name, sizeof(out->hot_spare) - 1);
    }
}

usize yamfs_pool_format_proc(yamfs_vol_t *v, char *buf, usize cap) {
    if (!buf || cap == 0) return 0;
    if (!v || v->member_count <= 1) {
        int n = ksnprintf(buf, cap, "pools=0\n");
        return (n > 0) ? ((usize)n >= cap ? cap - 1 : (usize)n) : 0;
    }
    yamfs_pool_info_t pi;
    yamfs_pool_get_info(v, &pi);
    int n = ksnprintf(buf, cap,
                      "mode=%s members=%u online=%u spare=%s degraded=%u repairs=%lu scrubs=%lu errors=%lu\n",
                      yamfs_pool_mode_name(pi.mode), pi.members, pi.online,
                      pi.hot_spare[0] ? pi.hot_spare : "none",
                      pi.degraded_reads, (unsigned long)pi.repairs,
                      (unsigned long)pi.scrub_runs, (unsigned long)pi.errors);
    return (n > 0) ? ((usize)n >= cap ? cap - 1 : (usize)n) : 0;
}

block_device_t *yamfs_volume_device(yamfs_vol_t *v) {
    return v ? v->dev : NULL;
}

int yamfs_volume_set_member_offline(yamfs_vol_t *v, u32 slot) {
    if (!v || slot >= v->member_count) return -1;
    v->members[slot].online = false;
    block_device_t *spare = v->hot_spare;
    if (spare) {
        v->hot_spare = NULL;
        int rc = yamfs_pool_rebuild(v, slot, spare);
        kprintf("[YAMFS-POOL] hot-spare auto-rebuild slot=%u -> %s %s\n",
                slot, spare->name, rc == 0 ? "PASS" : "FAIL");
        return rc;
    }
    return 0;
}
