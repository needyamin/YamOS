/* ============================================================================
 * YamKernel — zram0 compressed RAM swap device (Phase 8 t1)
 * Integer-only LZ4-lite compressor (no floating point / SSE) backed by a
 * fixed slot table. Exposed both as a page-granular swap backend and as a
 * block device (sector_size=512, 8 sectors per 4096-byte page).
 * ============================================================================ */
#ifndef _DRIVERS_BLOCK_ZRAM_H
#define _DRIVERS_BLOCK_ZRAM_H

#include <nexus/types.h>

#define ZRAM_PAGE_SIZE      4096u
#define ZRAM_SECTORS_PER_PAGE 8u
#define ZRAM_MAX_SLOTS      65536u  /* 256 MiB logical compressed swap */
#define ZRAM_MAX_COMP_SIZE  (ZRAM_PAGE_SIZE + 64u)

typedef struct {
    u64 slots_total;
    u64 slots_used;
    u64 pages_stored;
    u64 pages_loaded;
    u64 bytes_in;
    u64 bytes_stored;
    u64 compressions;
    u64 raw_fallbacks;
    u64 decompress_errors;
} zram_stats_t;

/* Register zram0 block device + allocate the slot table. Call after block_init(). */
void zram_init(void);
void zram_self_test(void);

/* Page-slot API used by the swap layer. Slots are 0..ZRAM_MAX_SLOTS-1. */
int  zram_slot_write(u32 slot, const void *page);
int  zram_slot_read(u32 slot, void *page);
void zram_slot_free(u32 slot);
bool zram_slot_used(u32 slot);
void zram_get_stats(zram_stats_t *out);

/* Integer-only LZ4-lite block codec (returns compressed bytes, 0 if incompressible
 * or destination too small; decompressor returns raw bytes or <0 on error). */
int  zram_lz4_lite_compress(const u8 *src, int src_len, u8 *dst, int dst_cap);
int  zram_lz4_lite_decompress(const u8 *src, int src_len, u8 *dst, int dst_cap);

#endif /* _DRIVERS_BLOCK_ZRAM_H */
