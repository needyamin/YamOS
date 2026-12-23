/* ============================================================================
 * YamOS Phase 9 t5 — fuel/memory-bounded Wasm edge worker interpreter
 * ============================================================================ */
#ifndef _NETP9_WASM_MINI_H
#define _NETP9_WASM_MINI_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define WASM_MINI_MAX_PAGES   16
#define WASM_MINI_PAGE_SIZE   65536
#define WASM_MINI_MAX_LOCALS  16

typedef struct {
    uint64_t fuel;          /* instruction budget remaining */
    uint32_t mem_pages;     /* memory limit (pages) */
    uint32_t caps;          /* capability mask granted to worker */
    uint32_t used_fuel;
    uint32_t traps;         /* 1=fuel 2=oob 3=bad-opcode 4=bad-module 5=cap */
} wasm_worker_t;

/* Execute a self-contained Wasm module exporting `handle(i32)->i32`.
 * Returns 0 on success and stores result in *out; negative on trap. */
int wasm_run_worker(const uint8_t *mod, size_t len, int32_t arg,
                    wasm_worker_t *w, int32_t *out);

/* Execute module exporting `memory_roundtrip(i32)->i32` for bounds tests. */
int wasm_selftest(uint64_t *out_mask, uint32_t *out_fuel_used);

#endif
