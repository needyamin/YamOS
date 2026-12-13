# Memory Management

Four layers, each in its own file. The unusual one is the physical allocator,
which is a **cell tree**, not a bitmap and not a free list.

## Physical memory: the cell allocator

`src/mem/pmm.c` divides all usable physical memory into a binary buddy tree of
*cell nodes*, each describing a power-of-two run of pages:

```c
typedef enum { CELL_FREE, CELL_SPLIT, CELL_USED, CELL_RESERVED } cell_state_t;
#define CELL_POOL_SIZE 65530
```

Three zones, matching the DMA constraints of real hardware:

| Zone | Range | Why |
| --- | --- | --- |
| `ZONE_DMA` | 0 – 16 MB | ISA DMA-capable |
| `ZONE_DMA32` | 0 – 4 GB | 32-bit DMA-capable |
| `ZONE_NORMAL` | 4 GB+ | Everything else |

API: `pmm_alloc_page()`, `pmm_alloc_pages(count)`, `pmm_free_page(s)`, plus
`_zone` variants. Reference counting (`pmm_page_ref` / `pmm_page_unref`) is
layered on top so copy-on-write and shared mappings can share a page.

### The cell pool trap

`CELL_POOL_SIZE` (65530) is a cap on quad-tree cell nodes, and `cell_alloc_node()`
reuses merged nodes through `cell_free_list`. Each allocated `page_t` tracks its
`cell_idx` for O(1) lookup on `pmm_free_pages()`, and allocation guards prevent a
split-pool exhaustion from handing out an unsplit multi-page root block to a
smaller request.

`pmm_debug_dump_cells()` dumps the tree, but only on allocation failure. It is
kept deliberately: it is the only way to see the tree at the moment it breaks.

## Virtual memory: `src/mem/vmm.c`

A four-level x86_64 page table manager. Flags mirror the hardware bits plus two
OS-defined ones:

| Flag | Meaning |
| --- | --- |
| `VMM_FLAG_COW` | Bit 9 — copy-on-write, handled by the page fault path |
| `VMM_FLAG_DONT_FREE` | Bit 10 — unmap without freeing the physical page (MMIO) |
| `VMM_FLAG_HUGE` | PS bit — 2 MB page at PDE level |
| `VMM_FLAG_NX` | Bit 63 |

All physical memory is also reachable through the HHDM offset from Limine, which
is why driver code can touch an MMIO address as `phys + hhdm_offset`.

Anonymous `MAP_ANONYMOUS` mappings demand-page cleanly on `#PF`, while
`sys_mprotect()` splits sub-range VMAs cleanly. Address spaces are owned by
refcounted `mm_struct_t` objects (`mm_users` / `mm_count`) tagged with 12-bit
PCIDs (`1..4095`), active/loaded CPU bitmasks (`active_cpus[4]` / `loaded_cpus[4]`),
and synchronous batched IPI TLB shootdowns (`APIC_VEC_TLB` with `INVPCID` / `CR3`
reload).

## Heap: `src/mem/heap.c` and `src/mem/slab.c`

`kmalloc`/`kfree` serve kernel allocations; the slab allocator backs fixed-size
object caches where the churn matters (tasks, file descriptors, graph nodes).

**`memset()` must return the original pointer.** The kernel's `memset` once
returned `dest + count` because `rep stosb` advances `rdi`. mbed TLS uses
`memset`'s return value as a multiply destination, so every bignum multiply
wrote past its buffer. The symptom was not a memory error — it was an infinite
loop inside `ecp_modp()`. Anything in `src/lib/string.c` that returns a pointer
is worth re-reading before blaming a caller.

## Out of memory: `src/mem/oom.c`

`oom_init()` registers a pressure callback interface
(`mem_pressure_cb_t(zone, free_pages)`). The OOM path is a last resort that
logs and refuses rather than silently overcommitting.

## Accounting invariant (fixed in Phase 0)

Root cells are split at `ZONE_DMA_LIMIT` and `ZONE_DMA32_LIMIT` so every cell
belongs to a single zone, and `zones[z].free_pages` is updated strictly on leaf
`CELL_FREE <-> CELL_USED` transitions. `pmm_audit_zones()` verifies 0-page drift
across 1,000 random split/merge cycles at boot.

## Files

| File | Role |
| --- | --- |
| `src/mem/pmm.c` | Zones, cell tree, page refcounts |
| `src/mem/vmm.c` | Page tables, mapping, copy-on-write faults |
| `src/mem/heap.c` | `kmalloc`/`kfree` |
| `src/mem/slab.c` | Fixed-size object caches |
| `src/mem/oom.c` | Pressure callbacks, last-resort handling |
