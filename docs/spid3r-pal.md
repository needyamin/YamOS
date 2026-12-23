# Spid3r Target Triple, YamOS PAL & Freestanding Kernel Dialect

This subsystem connects the Spid3r compiler toolchain (`x86_64-unknown-yamos`) to both YamOS Ring-3 userland and Ring-0 kernel code while preserving a strict no-SSE, zero-GC kernel ABI.

## Compiler Target & Sysroot (`x86_64-unknown-yamos`)

- `spid3r/src/native/llvm.rs`: Registers `x86_64-unknown-yamos` (mapped to SysV ELF64 `x86_64-unknown-elf`), adding `EmitProfile::{Standard, Kernel}` and `emit_object_with_profile`. Under `EmitProfile::Kernel`, codegen forces `RelocMode::Static`, `CodeModel::Kernel`, `-mmx,-sse,-sse2,-avx,-avx2,+soft-float`, and disables loop/SLP vectorization.
- `spid3r/src/native/link.rs` & `spid3r/selfhost/link.matrix`: Adds `--profile <standard|kernel>`, prevents host `.exe` suffix mangling on cross ELF outputs, and links Ring-3 executables via `ld.lld` / `x86_64-elf-ld` using `<sysroot>/lib/{yamos.ld, crt0.o, libspid3r_lang.a, libyam_pal.a, libgcc.a}`.

## YamOS Platform Abstraction Layer (`src/os/lib/pal/`)

`make sysroot-pal` builds `build/sysroot/lib/{crt0.o, libyam_pal.a, yamos.ld}` backing `libspid3r_lang.a`:

- `crt0.asm`: Forwards YamOS static ELF handoff registers (`rdi = argc`, `rsi = argv`, `rdx = envp`) with 16-byte SysV alignment to `__yam_pal_init` and `main`, exiting cleanly via `_exit`.
- `yam_pal_mem.c`: TLS arena/size-class allocator over `SYS_MMAP`/`SYS_MUNMAP`/`SYS_MPROTECT` plus `posix_memalign`.
- `yam_pal_thread.c`: TLS TCB runtime support, `getrandom` backed by `/dev/urandom`, `SYS_THREAD_CREATE`/`SYS_THREAD_EXIT`, and `SYS_FUTEX` synchronization primitives (`mutex`, `condvar`, `rwlock`, `once`).
- `yam_pal_vfs.c`: Linux x86_64 `struct stat64` (144-byte static-asserted layout) and `dirent64`, `open64`/`openat64`/`read`/`write`/`lseek64`/`pread64`/`pwrite64`/`ftruncate64`/`stat64`/`fstat64`/`readdir64`/`dup`/`dup2`/`pipe`/`fcntl`. Unredirected stdout/stderr in `src/fs/vfs.c` (`sys_write`) mirrors both framebuffer console and serial output via SMAP-safe chunk copies.
- `yam_pal_net.c`: `clock_gettime`/`clock_nanosleep`, environment & host helpers, `sysconf(_SC_NPROCESSORS_ONLN)`, socket wrappers, and `fork`/`waitpid`/`execvp`.
- `yam_pal_yamos.c` & `spid3r/stdlib/yamos.matrix`: Typed Spid3r bindings (`import "yamos";`) exposing `yamos_getpid`/`yamos_getppid`/`yamos_yield`/`yamos_sleep_ms`, `os_info_*`, `sched_*`, capability-checked `YamGraph` channel syscalls (`SYS_CHANNEL_CREATE`, `SYS_CHANNEL_LOOKUP`, `SYS_CHANNEL_SEND`, `SYS_CHANNEL_RECV`), MMIO/port/IRQ syscalls, and `yamos_rlimit_nofile`.

## Ring-0 Freestanding Dialect (`--profile=kernel`)

- `spid3r/src/native/ir.rs` & `spid3r/src/semantic/mod.rs`: `validate_kernel_ast` rejects GC-tracked heap allocations (`Expr::List`, `Expr::Str`, closures, managed builtins, `try`/`throw`/`spawn`/`yield`/`for-in`, cyclic classes) at compile time (exit code `2`). `build_kernel_module` lowers scalar/POD C-ABI functions with `noredzone`/`no-red-zone`, volatile MMIO (`mmio_read8/16/32/64`, `mmio_write8/16/32/64`), port I/O (`port_in8/16/32`, `port_out8/16/32`), MSR (`rdmsr`, `wrmsr`), `cpu_pause()`, and `memory_barrier()`.
- `src/kernel/spid3r_khelper.matrix`: Links into `build/yamkernel.elf` and runs `spid3r_kernel_selftest` during boot (`[SPID3R-R0] kernel module selftest PASS`), verified by `nm -u` and `objdump -d` to contain zero SSE/AVX instructions, zero red-zone accesses, and zero GC runtime trampolines.

## Ring-3 XSAVE/AVX2 Context Switching & `/dev/urandom`

- `src/arch/x86_64/cpuid.{h,c}`, `src/arch/x86_64/security.c`, `src/sched/context.asm`, `src/sched/sched.{h,c}`: Probes CPUID for `XSAVE`/`XSAVEOPT`/`AVX`/`AVX2`/`RDRAND`, enables `CR4.OSXSAVE` and `XCR0` (`[SEC] AVX2 & XSAVE enabled` on Haswell, `[SEC] FXSAVE enabled` fallback on `qemu64`), and saves/restores 64-byte aligned per-task FPU/SSE/AVX buffers across context switches and `sched_fork`.
- `src/os/dev/devfs.c`: Provides a spinlock-guarded ChaCha20 `/dev/urandom` & `/dev/random` CSPRNG seeded from `tsc_read()`, `clock_monotonic_ns()`, and `RDRAND`.

## Build & Verification

- `Makefile` & `tools/ypkg/make-package.sh`: First-class `.matrix`/`.mt` Ring-0/Ring-3 rules and ECDSA P-256 `YAMOSYPKG2` packaging.
- `scripts/extract_p2_conformance.py`, `src/os/apps/p2_conformance_runner.c`, `scripts/p2_probe.py`: `make verify-p2` audits `spid3r_khelper.o`, verifies 8-core AVX2/XSAVE + `qemu64` FXSAVE fallback (`p2-xsave-test`), runs Ring-3 Spid3r programs (`spid3r-hello`, `spid3r-svc`, `spid3r-ipc-test`, `spid3r-simd-test`), and validates all 76 `aot: true` cases from `spid3r/tests/engines/engine_matrix.rs` byte-for-byte against `spid3r run --engine tree`.
