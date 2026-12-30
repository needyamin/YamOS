# YamOS 5-Year Standard / 10-Year National LTS ABI Stability Contract

This document defines the locked binary compatibility guarantee for YamOS `1.x`:

- **Support windows:** **5 years** Standard Enterprise / **10 years** National LTS.
- **Covered surfaces:**
  1. **Kernel syscall ABI (`src/kernel/api/syscall.h`)** — append-only numbering (`0..176` frozen in `configs/abi-lts-v1.lock.json`). Existing syscall numbers and names are never reused, renumbered, or deleted.
  2. **`libc.so`** — every locked exported symbol remains present with stable calling convention.
  3. **`ld-yamos.so`** — dynamic loader entry/runtime symbols remain stable for PIE agency binaries.
  4. **`libyam_pal.a`** — Spid3r runtime PAL linkage symbols remain backwards compatible.

## CI Enforcement
- Run `make check-abi` to execute negative self-tests and verify live syscalls and ELF exports against `configs/abi-lts-v1.lock.json`.
- Run `make verify-abi-compat` to execute a PIE binary linked against `libc.so` and `ld-yamos.so` inside YamOS QEMU.

Any breaking ABI change requires a major release bump (`2.0`) and a minimum 24-month dual-ABI deprecation window.
