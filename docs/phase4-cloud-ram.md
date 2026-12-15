# Phase 4: Cloud Huge-RAM (64 TiB vmemmap, Buddy + PCP, Demand Paging & Radix Page Cache)

Phase 4 replaces YamOS's fixed-size physical memory bitmaps and quad-tree allocator with a production 64-bit kernel memory hierarchy scaling cleanly up to 64 GiB+ live QEMU guests and 64 TiB physical address apertures.

## Key Subsystems

- **Sparse 64 TiB `vmemmap` (`src/mem/pmm.{h,c}`)**:
  - Maps 64-byte cache-line-aligned `page_t` descriptors on demand in 2 MiB sections at `VMEMMAP_BASE = 0xFFFFD00000000000ULL`, backed by a 64 KiB section-presence bitmap (`VMEMMAP_MAX_SECTIONS = 524,288`) and O(1) `pfn_to_page(pfn)` / `page_to_pfn(pg)` arithmetic.
  - Skips physical RAM holes and large firmware/MMIO gaps so `.bss` and page-table overhead scales only with populated memory (`~1.0 GiB` mapped via `513 x 2 MiB` huge descriptors on a 64 GiB guest, plus runtime-verified 4 TiB sparse high-PFN registration with zero leaks on teardown).
- **Per-Zone Order-0..11 Binary Buddy & Lockless Per-CPU PCP (`src/mem/pmm.{h,c}`)**:
  - Per-zone (`ZONE_DMA`, `ZONE_DMA32`, `ZONE_NORMAL`) order-0..11 (`4 KiB .. 8 MiB`) free lists with automatic splitting and XOR buddy coalescing audited under a 1,000-cycle alloc/free stress test with zero drift.
  - Interrupt-safe per-CPU page-frame caches (`o0` high/batch 64/32, `o2` high/batch 16/8) eliminate global `zone_locks[]` contention under 64-thread concurrent `mmap`/`munmap` bursts.
- **Unbounded `vmalloc`, Per-CPU SLUB Magazines & `#PF` Demand Paging (`src/mem/heap.{h,c}`, `src/mem/slab.{h,c}`, `src/mem/vmm.{h,c}`)**:
  - Non-contiguous `vmalloc()` / `vfree()` across `0xFFFFE20000000000..0xFFFFEA0000000000` with trailing unmapped guard pages and VA range coalescing (kernel heap arenas expand dynamically with virtual-contiguity coalescing checks in `kfree()`).
  - Per-CPU SLUB object magazines (`MAGAZINE_SIZE = 32`, `MAGAZINE_BATCH = 16`) backed by `page_t`-embedded slab metadata.
  - Lazy `#PF` demand paging (`vmm_handle_page_fault`): shared read-only zero page + CoW write promotion, `MAP_GROWSDOWN` guard-page stack growth up to `STACK_MAX_GROW_BYTES` (`8 MiB`) with `#PF` termination upon crossing the guard boundary, explicit `2 MiB` `MAP_HUGETLB` huge pages with fork CoW split/promote, hierarchical subtree-skipping `munmap`/`mprotect`, per-process `VMM_MAX_VMAS_PER_MM` (`65536`), and atomic `cgroup_charge_memory()` / `cgroup_uncharge_memory()` accounting for allocated user page-table pages.
- **Unified 64-ary Radix/XArray Page Cache & Clean Reclaim (`src/mem/reclaim.{h,c}`, `src/fs/bcache.c`, `src/fs/vfs.c`, `src/fs/fatfs_port/fatfs.c`)**:
  - Single unified 64-ary radix tree (`address_space_t`) indexing both block buffers and FAT32/VFS files under `g_fatfs_lock` (`LOCK_RANK_FATFS = 72`), coherent across `read()`, `write()`, `unlink()`, `rename()`, `ftruncate()`, and `MAP_SHARED` `mmap(fd)` (`page_mkwrite` write-dirty tracking).
  - Two-list second-chance Active/Inactive LRU with background `kwritebackd` async dirty writeback and low-memory clean eviction (`SYS_MEM_INFO = 104`, `SYS_MEM_RECLAIM = 105`), exposed live via `/proc/meminfo` (`Cached`, `Active`, `Inactive`, `Dirty`, `Slab`, `VmallocUsed`, `VmemmapUsed`).

## Verification Summary (`make verify-p4`)

Executed via [scripts/p4_probe.py](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/scripts/p4_probe.py) and [src/os/apps/p4_mm_test.c](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/src/os/apps/p4_mm_test.c) on QEMU `-m 64G` (`-smp 4` and `-smp 8`) under `-Wall -Wextra -Werror -DYAM_LOCKDEP`:

- **64 GiB + 4 TiB Sparse `vmemmap` (`p4_boot_64g_vmemmap`)**: `64481 MB` detected, `1050624 KB` sparse `vmemmap` (`513 x 2 MiB`), 4 TiB sparse region registration/teardown O(1) verified, 1,000-cycle buddy zone audit & kernel radix cache selftest (`96%` hit rate, `32` clean evicted) passing.
- **64-Thread PCP Contention (`p4_pcp_64threads`)**: `9,600` concurrent `mmap`/`munmap` ops across `64` pthreads (`9,950` PCP fast allocs, `9,920` PCP fast frees, `9–11` buddy refills).
- **16 GiB Lazy Anon + CoW (`p4_anon_16g_zeropage`)**: `33–36 us` TCG `mmap` latency, shared zero-page reads + isolated CoW write promotion.
- **48 GiB Multi-Thread Fault + 2 MiB HugePage (`p4_fault_48g_huge`)**: `24,576` read faults + `256` CoW write promotions across 8 threads (`48 GiB` VA), plus `4 MiB` `MAP_HUGETLB` fork CoW verification.
- **Stack Expansion + Guard Fault (`p4_growsdown_guard`)**: `64 KiB` downward auto-growth (`stack_grow=2`) and deterministic child termination (`#14`) on crossing the 8 MiB stack guard boundary.
- **Unified Page Cache + Clean Reclaim (`p4_pagecache_reclaim`)**: `97%` read hit rate (`1248/1280`) over `/home/p4_cache_test.bin`, `MAP_SHARED` `mmap(fd)` `page_mkwrite` dirtying + writeback (`writebacks=2`), clean eviction (`evicted=37`), and durable disk verification.
