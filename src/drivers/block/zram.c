/* ============================================================================
 * YamKernel — zram0: LZ4-lite integer-only compressed RAM swap (Phase 8 t1)
 * ============================================================================
 * The compressor emits standard LZ4 block tokens (literal-length nibble,
 * 2-byte little-endian match offsets, 4-byte minimum matches, extended
 * lengths for >=15). Everything is pure integer so the ring-0 build keeps
 * -mno-sse -mno-sse2. Pages that do not shrink are stored raw with a flag
 * byte in front of the payload. The device is also registered as a block
 * device so it is visible in the normal block inventory as `zram0`.
 */
#include <nexus/panic.h>
#include "zram.h"
#include "block.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/heap.h"

#define ZRAM_SLOT_MAGIC 0x5A52414Du /* "ZRAM" */

typedef struct {
    u8  *data;       /* kmalloc'd payload: [magic u32][raw_len u32][is_comp u8][payload] */
    u32  stored_len; /* payload bytes after 9-byte header */
    u8   used;
    u8   compressed;
} zram_slot_t;

static zram_slot_t *g_slots = NULL;
static spinlock_t g_zram_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VBLK, "zram");
static u32 g_slot_count = ZRAM_MAX_SLOTS;
static u64 g_stat_pages_stored = 0;
static u64 g_stat_pages_loaded = 0;
static u64 g_stat_bytes_in = 0;
static u64 g_stat_bytes_stored = 0;
static u64 g_stat_compressions = 0;
static u64 g_stat_raw_fallbacks = 0;
static u64 g_stat_decompress_errors = 0;
static u64 g_used_slots = 0;

/* ---- LZ4-lite integer-only codec ---- */

#define ZRAM_HASH_LOG   12u
#define ZRAM_HASH_SIZE  (1u << ZRAM_HASH_LOG)
#define ZRAM_HASH_MASK  (ZRAM_HASH_SIZE - 1u)
#define ZRAM_NO_POS     0xFFFFFFFFu
#define ZRAM_MIN_MATCH  4

static inline u32 zram_read_u32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline u32 zram_hash4(const u8 *p) {
    u32 v = zram_read_u32(p);
    return (v * 2654435761u) >> (32u - ZRAM_HASH_LOG);
}

int zram_lz4_lite_compress(const u8 *src, int src_len, u8 *dst, int dst_cap) {
    if (!src || !dst || src_len <= 0 || dst_cap <= 0) return 0;
    if (src_len > (int)ZRAM_PAGE_SIZE) return 0;
    if (dst_cap < 16 || src_len < 13) return 0;

    u32 *table = (u32 *)kmalloc(sizeof(u32) * ZRAM_HASH_SIZE);
    if (!table) return 0;
    for (u32 i = 0; i < ZRAM_HASH_SIZE; i++) table[i] = ZRAM_NO_POS;

    int ip = 0;
    int anchor = 0;
    int op = 0;
    int limit = src_len - 5;

    while (ip < limit) {
        u32 h = zram_hash4(src + ip);
        u32 ref = table[h];
        table[h] = (u32)ip;

        if (ref != ZRAM_NO_POS && (u32)ip > ref && ((u32)ip - ref) <= 65535u &&
            ip - (int)ref >= 1 &&
            src[ref] == src[ip] && src[ref + 1] == src[ip + 1] &&
            src[ref + 2] == src[ip + 2] && src[ref + 3] == src[ip + 3]) {
            int mlen = ZRAM_MIN_MATCH;
            int max_mlen = src_len - 5 - ip;
            while (mlen < max_mlen && src[(int)ref + mlen] == src[ip + mlen]) mlen++;
            int litlen = ip - anchor;
            int token_pos = op++;
            if (op >= dst_cap) { kfree(table); return 0; }
            u8 token = 0;
            if (litlen >= 15) {
                token |= 0xF0u;
                int extra = litlen - 15;
                int extra_bytes = extra / 255 + 2;
                if (op + extra_bytes + litlen + 3 >= dst_cap) { kfree(table); return 0; }
                while (extra >= 255) { dst[op++] = 255; extra -= 255; }
                dst[op++] = (u8)extra;
            } else {
                token |= (u8)(litlen << 4);
            }
            memcpy(dst + op, src + anchor, (usize)litlen);
            op += litlen;
            u32 off = (u32)ip - ref;
            if (op + 2 >= dst_cap) { kfree(table); return 0; }
            dst[op++] = (u8)(off & 0xFFu);
            dst[op++] = (u8)((off >> 8) & 0xFFu);
            int mcode = mlen - ZRAM_MIN_MATCH;
            if (mcode >= 15) {
                token |= 0x0Fu;
                int extra = mcode - 15;
                if (op + extra + 1 >= dst_cap) { kfree(table); return 0; }
                while (extra >= 255) { dst[op++] = 255; extra -= 255; }
                dst[op++] = (u8)extra;
            } else {
                token |= (u8)mcode;
            }
            dst[token_pos] = token;
            ip += mlen;
            anchor = ip;
            if (ip < limit) {
                /* Seed the hash for the next position so repeated runs stay fast. */
                table[zram_hash4(src + ip)] = (u32)ip;
            }
            continue;
        }
        ip++;
    }

    /* Final literals. */
    int litlen = src_len - anchor;
    if (op + 1 >= dst_cap) { kfree(table); return 0; }
    u8 token = 0;
    if (litlen >= 15) {
        token = 0xF0u;
        int extra = litlen - 15;
        int extra_bytes = extra / 255 + 2;
        if (op + 1 + extra_bytes + litlen >= dst_cap) { kfree(table); return 0; }
        dst[op++] = token;
        while (extra >= 255) { dst[op++] = 255; extra -= 255; }
        dst[op++] = (u8)extra;
    } else {
        dst[op++] = (u8)(litlen << 4);
    }
    memcpy(dst + op, src + anchor, (usize)litlen);
    op += litlen;
    kfree(table);
    if (op <= 0 || op >= src_len || op > dst_cap) return 0;
    return op;
}

int zram_lz4_lite_decompress(const u8 *src, int src_len, u8 *dst, int dst_cap) {
    if (!src || !dst || src_len <= 0 || dst_cap <= 0) return -1;
    int ip = 0;
    int op = 0;
    while (ip < src_len) {
        u8 token = src[ip++];
        int litlen = token >> 4;
        if (litlen == 15) {
            int extra;
            do {
                if (ip >= src_len) return -1;
                extra = src[ip++];
                litlen += extra;
                if (litlen > dst_cap) return -1;
            } while (extra == 255);
        }
        if (ip + litlen > src_len || op + litlen > dst_cap) return -1;
        if (litlen > 0) {
            memcpy(dst + op, src + ip, (usize)litlen);
            ip += litlen;
            op += litlen;
        }
        if (ip >= src_len) break;
        if (ip + 2 > src_len) return -1;
        u32 off = (u32)src[ip] | ((u32)src[ip + 1] << 8);
        ip += 2;
        if (off == 0 || (int)off > op) return -1;
        int mlen = token & 0x0F;
        if (mlen == 15) {
            int extra;
            do {
                if (ip >= src_len) return -1;
                extra = src[ip++];
                mlen += extra;
                if (mlen > dst_cap) return -1;
            } while (extra == 255);
        }
        mlen += ZRAM_MIN_MATCH;
        if (op + mlen > dst_cap) return -1;
        int ref = op - (int)off;
        for (int i = 0; i < mlen; i++) {
            dst[op + i] = dst[ref + i];
        }
        op += mlen;
    }
    return op;
}

/* ---- Slot storage ---- */

static bool zram_slot_bounds(u32 slot) {
    return g_slots != NULL && slot < g_slot_count;
}

int zram_slot_write(u32 slot, const void *page) {
    if (!page || !zram_slot_bounds(slot)) return -1;
    const u8 *src = (const u8 *)page;
    u8 *comp = (u8 *)kmalloc(ZRAM_MAX_COMP_SIZE);
    if (!comp) return -1;
    int clen = zram_lz4_lite_compress(src, (int)ZRAM_PAGE_SIZE, comp, (int)ZRAM_MAX_COMP_SIZE);
    bool is_comp = (clen > 0 && clen < (int)ZRAM_PAGE_SIZE);
    u32 payload_len = is_comp ? (u32)clen : ZRAM_PAGE_SIZE;
    u8 *blob = (u8 *)kmalloc(payload_len + 9u);
    if (!blob) {
        kfree(comp);
        return -1;
    }
    u32 magic = ZRAM_SLOT_MAGIC;
    u32 raw_len = ZRAM_PAGE_SIZE;
    memcpy(blob + 0, &magic, 4);
    memcpy(blob + 4, &raw_len, 4);
    blob[8] = is_comp ? 1u : 0u;
    memcpy(blob + 9, is_comp ? comp : src, payload_len);
    kfree(comp);

    u8 *old = NULL;
    u64 f = spin_lock_irqsave(&g_zram_lock);
    if (!g_slots[slot].used) {
        g_used_slots++;
    } else {
        old = g_slots[slot].data;
    }
    g_slots[slot].data = blob;
    g_slots[slot].stored_len = payload_len;
    g_slots[slot].used = 1;
    g_slots[slot].compressed = is_comp ? 1u : 0u;
    g_stat_pages_stored++;
    g_stat_bytes_in += ZRAM_PAGE_SIZE;
    g_stat_bytes_stored += payload_len;
    if (is_comp) g_stat_compressions++;
    else g_stat_raw_fallbacks++;
    spin_unlock_irqrestore(&g_zram_lock, f);
    if (old) kfree(old);
    return 0;
}

int zram_slot_read(u32 slot, void *page) {
    if (!page || !zram_slot_bounds(slot)) return -1;
    /* Allocate the staging buffer outside the zram lock: kmalloc takes the
     * heap/heap_bucket locks, which rank below zram (lockdep inversion). */
    u8 *tmp = (u8 *)kmalloc(ZRAM_PAGE_SIZE + 9u);
    if (!tmp) return -1;
    u32 stored = 0;
    u8 comp_flag = 0;
    u64 f = spin_lock_irqsave(&g_zram_lock);
    if (!g_slots[slot].used || !g_slots[slot].data) {
        spin_unlock_irqrestore(&g_zram_lock, f);
        kfree(tmp);
        return -1;
    }
    stored = g_slots[slot].stored_len;
    comp_flag = g_slots[slot].compressed;
    memcpy(tmp, g_slots[slot].data, stored + 9u);
    g_stat_pages_loaded++;
    spin_unlock_irqrestore(&g_zram_lock, f);

    u32 magic = 0, raw_len = 0;
    memcpy(&magic, tmp, 4);
    memcpy(&raw_len, tmp + 4, 4);
    if (magic != ZRAM_SLOT_MAGIC || raw_len != ZRAM_PAGE_SIZE) {
        kfree(tmp);
        __atomic_fetch_add(&g_stat_decompress_errors, 1, __ATOMIC_RELAXED);
        return -1;
    }
    int rc = 0;
    if (comp_flag) {
        int dlen = zram_lz4_lite_decompress(tmp + 9, (int)stored, (u8 *)page, (int)ZRAM_PAGE_SIZE);
        if (dlen != (int)ZRAM_PAGE_SIZE) {
            __atomic_fetch_add(&g_stat_decompress_errors, 1, __ATOMIC_RELAXED);
            rc = -1;
        }
    } else {
        memcpy(page, tmp + 9, ZRAM_PAGE_SIZE);
    }
    kfree(tmp);
    return rc;
}

void zram_slot_free(u32 slot) {
    if (!zram_slot_bounds(slot)) return;
    u8 *old = NULL;
    u64 f = spin_lock_irqsave(&g_zram_lock);
    if (g_slots[slot].used) {
        old = g_slots[slot].data;
        g_slots[slot].data = NULL;
        g_slots[slot].stored_len = 0;
        g_slots[slot].used = 0;
        g_slots[slot].compressed = 0;
        if (g_used_slots > 0) g_used_slots--;
    }
    spin_unlock_irqrestore(&g_zram_lock, f);
    if (old) kfree(old);
}

bool zram_slot_used(u32 slot) {
    if (!zram_slot_bounds(slot)) return false;
    return g_slots[slot].used != 0;
}

void zram_get_stats(zram_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    u64 f = spin_lock_irqsave(&g_zram_lock);
    out->slots_total = g_slot_count;
    out->slots_used = g_used_slots;
    spin_unlock_irqrestore(&g_zram_lock, f);
    out->pages_stored = g_stat_pages_stored;
    out->pages_loaded = g_stat_pages_loaded;
    out->bytes_in = g_stat_bytes_in;
    out->bytes_stored = g_stat_bytes_stored;
    out->compressions = g_stat_compressions;
    out->raw_fallbacks = g_stat_raw_fallbacks;
    out->decompress_errors = g_stat_decompress_errors;
}

/* ---- Block device façade (zram0) ---- */

static int zram_bdev_read(block_device_t *dev, u64 lba, u32 count, void *buf) {
    if (!dev || !buf || count == 0) return -1;
    u8 *page = (u8 *)kmalloc(ZRAM_PAGE_SIZE);
    if (!page) return -1;
    u8 *dst = (u8 *)buf;
    int rc = 0;
    for (u32 i = 0; i < count; i++) {
        u64 cur = lba + i;
        u32 slot = (u32)(cur / ZRAM_SECTORS_PER_PAGE);
        u32 sec = (u32)(cur % ZRAM_SECTORS_PER_PAGE);
        if (sec == 0) {
            if (zram_slot_used(slot)) {
                if (zram_slot_read(slot, page) != 0) { rc = -1; break; }
            } else {
                memset(page, 0, ZRAM_PAGE_SIZE);
            }
        }
        memcpy(dst + (usize)i * 512u, page + sec * 512u, 512u);
    }
    kfree(page);
    return rc;
}

static int zram_bdev_write(block_device_t *dev, u64 lba, u32 count, const void *buf) {
    if (!dev || !buf || count == 0) return -1;
    u8 *page = (u8 *)kmalloc(ZRAM_PAGE_SIZE);
    if (!page) return -1;
    const u8 *src = (const u8 *)buf;
    int rc = 0;
    for (u32 i = 0; i < count; i++) {
        u64 cur = lba + i;
        u32 slot = (u32)(cur / ZRAM_SECTORS_PER_PAGE);
        u32 sec = (u32)(cur % ZRAM_SECTORS_PER_PAGE);
        if (sec == 0 && i + ZRAM_SECTORS_PER_PAGE <= count) {
            if (zram_slot_write(slot, src + (usize)i * 512u) != 0) { rc = -1; break; }
            i += ZRAM_SECTORS_PER_PAGE - 1;
            continue;
        }
        if (zram_slot_used(slot)) {
            if (zram_slot_read(slot, page) != 0) memset(page, 0, ZRAM_PAGE_SIZE);
        } else {
            memset(page, 0, ZRAM_PAGE_SIZE);
        }
        memcpy(page + sec * 512u, src + (usize)i * 512u, 512u);
        if (zram_slot_write(slot, page) != 0) { rc = -1; break; }
    }
    kfree(page);
    return rc;
}

static int zram_bdev_flush(block_device_t *dev) {
    (void)dev;
    return 0;
}

void zram_init(void) {
    if (!g_slots) {
        g_slots = (zram_slot_t *)kmalloc(sizeof(zram_slot_t) * g_slot_count);
        if (!g_slots) {
            kprintf_color(0xFFFF3333, "[ZRAM] failed to allocate %u slot descriptors\n", g_slot_count);
            return;
        }
        memset(g_slots, 0, sizeof(zram_slot_t) * g_slot_count);
    }
    if (block_find("zram0")) return;

    block_device_t dev;
    memset(&dev, 0, sizeof(dev));
    strncpy(dev.name, "zram0", sizeof(dev.name) - 1);
    dev.kind = BLOCK_DEVICE_RAM;
    dev.sector_size = 512;
    dev.sector_count = (u64)g_slot_count * ZRAM_SECTORS_PER_PAGE;
    dev.driver_data = g_slots;
    dev.read = zram_bdev_read;
    dev.write = zram_bdev_write;
    dev.flush = zram_bdev_flush;
    (void)block_register(dev);
    kprintf_color(0xFF00FF88,
                  "[ZRAM] zram0 registered: slots=%u logical=%lu MiB (LZ4-lite integer codec)\n",
                  g_slot_count, (unsigned long)((u64)g_slot_count * 4ULL / 1024ULL));
}

void zram_self_test(void) {
    if (!g_slots) return;
    u8 *src = (u8 *)kmalloc(ZRAM_PAGE_SIZE);
    u8 *dst = (u8 *)kmalloc(ZRAM_PAGE_SIZE);
    u8 *comp = (u8 *)kmalloc(ZRAM_MAX_COMP_SIZE);
    if (!src || !dst || !comp) {
        if (src) kfree(src);
        if (dst) kfree(dst);
        if (comp) kfree(comp);
        kpanic("[ZRAM] self-test OOM");
    }
    /* Pattern 1: highly compressible text-ish page */
    for (u32 i = 0; i < ZRAM_PAGE_SIZE; i++) src[i] = (u8)('A' + ((i / 32u) % 16u));
    memset(dst, 0, ZRAM_PAGE_SIZE);
    int clen = zram_lz4_lite_compress(src, (int)ZRAM_PAGE_SIZE, comp, (int)ZRAM_MAX_COMP_SIZE);
    if (clen <= 0 || clen >= (int)ZRAM_PAGE_SIZE) {
        kpanic("[ZRAM] self-test: compressible page did not shrink");
    }
    int dlen = zram_lz4_lite_decompress(comp, clen, dst, (int)ZRAM_PAGE_SIZE);
    if (dlen != (int)ZRAM_PAGE_SIZE || memcmp(src, dst, ZRAM_PAGE_SIZE) != 0) {
        kpanic("[ZRAM] self-test: LZ4-lite roundtrip mismatch");
    }
    /* Slot roundtrip through the block-device page path. */
    if (zram_slot_write(0, src) != 0 || zram_slot_read(0, dst) != 0 ||
        memcmp(src, dst, ZRAM_PAGE_SIZE) != 0) {
        kpanic("[ZRAM] self-test: slot roundtrip failed");
    }
    zram_slot_free(0);
    if (zram_slot_used(0)) kpanic("[ZRAM] self-test: slot free failed");

    /* Pattern 2: incompressible pseudo-random page must fall back to raw. */
    u32 x = 0x12345678u;
    for (u32 i = 0; i < ZRAM_PAGE_SIZE; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        src[i] = (u8)(x & 0xFFu);
    }
    if (zram_slot_write(1, src) != 0 || zram_slot_read(1, dst) != 0 ||
        memcmp(src, dst, ZRAM_PAGE_SIZE) != 0) {
        kpanic("[ZRAM] self-test: raw fallback roundtrip failed");
    }
    zram_slot_free(1);

    kprintf_color(0xFF00FF88,
                  "[ZRAM] LZ4-lite self-test: PASS (compressed=%d/4096 bytes, raw fallback + slot free OK)\n",
                  clen);
    kfree(src);
    kfree(dst);
    kfree(comp);
}
