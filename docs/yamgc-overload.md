# Kernel-Cooperative YamGC 3.0 & Extreme Overload Control Plane

The overload control plane connects YamOS's kernel memory-management subsystem directly to the Spid3r runtime and adds cgroup v2 resource isolation, Pressure Stall Information (PSI), and deterministic cgroup-scoped OOM reaping.

## Key Subsystems

- **Kernel `SYS_MADVISE` & Lazy `MADV_FREE` Reclamation (`src/mem/vmm.{h,c}`, `src/mem/reclaim.c`, `src/cpu/syscall.c`)**:
  - `SYS_MADVISE (106)` supports `MADV_NORMAL`, `MADV_WILLNEED`, `MADV_DONTNEED`, `MADV_FREE`, `MADV_HUGEPAGE`, and `MADV_NOHUGEPAGE`.
  - `MADV_FREE` clears the hardware PTE Dirty bit and marks `VMM_FLAG_MADV_FREE`; writing to a reused page re-dirties it in hardware with `0` page faults, while memory pressure reclaims clean un-dirtied `MADV_FREE` pages via `vmm_reclaim_madv_free()` across `g_mm_list` (`LOCK_RANK_MM_LIST = 18`).
- **`YAM_NODE_MEMORY` Cooperative Pressure Channel (`src/mem/oom.{h,c}`, `src/cpu/syscall.c`, `src/os/lib/pal/yam_pal_yamos.c`)**:
  - Registers the `"memory.pressure"` (`YAM_NODE_MEMORY`) YamGraph node and `"yam.memory.pressure"` channel, with `SYS_MEM_PRESSURE (108)` operations (`subscribe`, `poll`, `inject`, `stats`) delivering `YAM_PRESSURE_NONE (0)`, `YAM_PRESSURE_LOW (1)`, and `YAM_PRESSURE_CRITICAL (2)`.
  - Spid3r's runtime pressure bridge (`spid3r_on_memory_pressure`, `spid3r_set_os_pressure_hook`, and `yamos_gc_handle_pressure` in `spid3r/stdlib/yamos.matrix`) responds to pressure watermarks by running `collect_full` + `madvise` reclamation (`MADV_FREE` on low pressure, `MADV_DONTNEED` on critical pressure).
- **YamGC 3.0 & Off-Heap Zero-GC Buffers (`spid3r/src/value/gc.rs`, `spid3r/src/value/mod.rs`, `spid3r/src/value/collections/{seq.rs,mod.rs}`, `spid3r/src/native/rt.rs`)**:
  - 512-byte Card-Table byte-map write barrier (`CARD_SHIFT = 9`, `card_write_barrier`, `drain_dirty_cards`) across Tenured container mutations (including VM `VecData::try_push_item`) plus SATB pre-write barrier (`satb_pre_write_barrier`).
  - Split `collect_full()` into a micro-STW snapshot handshake (`LAST_STW_US`/`MAX_STW_US`), concurrent multi-core CSR + SATB marking, and incremental 256-cell paced sweeping (`maybe_collect_mt_highwater()` runs only the initial step inside `try_stw_collect`).
  - `2 MiB` regional `SuperSlab` (`512 x 4 KiB` sub-slabs) in `spid3r/src/native/rt.rs` with `MADV_FREE`/`MADV_DONTNEED` return paths.
  - Off-heap zero-GC `IoBuf` and request-scoped `ArenaSlice` backed by `OffHeapSlab` (`mmap`/`munmap`/`madvise`), living outside YamGC's cycle registry and wired into `tcp_write_bytes`.
- **Cgroup v2 Quotas, PSI (`/proc/pressure/*`) & Deterministic OOM Reaper (`src/sched/cgroup.{h,c}`, `src/sched/sched.{h,c}`, `src/mem/oom.{h,c}`, `src/os/proc/procfs.c`, `src/fs/vfs.c`)**:
  - Enforces `memory.high` (pressure + reclaim wakeup), `memory.max` (`vmm.c` & `oom_kill_cgroup`), `cpu.max` (`cpu_quota_us` / `cpu_period_us` throttling in `sched_maybe_preempt()`), `pids.max` (`cgroup_on_fork_attach`), and `io.max` (`vfs.c` write throttling).
  - Tracks `some`/`full` microseconds and EWMA `avg10`/`avg60`/`avg300` basis points in `/proc/pressure/{cpu,memory,io}`, plus `MadvFree`, `MadvReclaimed`, and `OomKills` in `/proc/meminfo` (`SYS_MEM_INFO = 104`).
  - Deterministic cgroup-scoped OOM reaper (`oom_kill_cgroup` / `oom_kill_worst`, `LOCK_RANK_OOM = 32`) scores non-essential tasks and protects PID `<= 2`, `init`, `kwritebackd`, and `compositor`.

## Verification Summary (`make verify-p5`)

Executed via [scripts/p5_probe.py](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/scripts/p5_probe.py), [src/os/apps/p5_overload_test.c](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/src/os/apps/p5_overload_test.c), and [src/os/apps/spid3r_p5_test.matrix](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/src/os/apps/spid3r_p5_test.matrix) under `-Wall -Wextra -Werror -DYAM_LOCKDEP`:

- **`p5_madvise_reclaim`**: `P5_MADVISE PASS reuse_pf=0 madv_reaped=4032 rss_drop=99% peak_kb=32832` (`MADV_FREE` reuse triggered `0` page faults; pressure reaped `4032` un-dirtied pages).
- **`p5_kernel_pressure`**: `P5_PRESSURE PASS chan=38 msg_type=2 seq=1 reaped=4096 rec=100% oom=0` (critical watermark delivered over `yam.memory.pressure`, cooperative user reclaim recovered `4096` pages with `0` OOM kills).
- **`p5_cgroup_psi_oom`**: `P5_CGROUP PASS pids_max=ok cpu_thr=40000us cg_b_oom=1 bomb_reap=88ms tenant_a_alive=ok psi_cpu=50000us psi_mem=271000us` (`pids.max`, `cpu.max`, and `memory.max` enforced; Tenant B memory bomb reaped cleanly while Tenant A stayed alive).
- **`p5_spid3r_yamgc3`**: `P5_SPID3R PASS iobuf_gc_delta=0 card_marks=2 stw_us=381 pressure_seq=260 | P5_VM_SPID3R PASS gc_delta=0 card_marks=1 stw_us=385` (both AOT and `spvm` VM ran with `0` GC cell churn on `IoBuf`, active card-table barriers, sub-millisecond STW snapshot times, and live `YAM_NODE_MEMORY` pressure trimming).
- **`p5_proc_telemetry`**: Verified live `/proc/meminfo` (`MadvFree`, `MadvReclaimed`, `OomKills`) and `/proc/pressure/{cpu,memory,io}` telemetry with zero `PANIC`, `EXCEPTION`, or `[LOCKDEP]` diagnostics.
