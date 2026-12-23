# Self-Hosted Spid3r Toolchain, Tiered VM/JIT & Native `.matrixc` Execution

This subsystem brings native Spid3r bytecode execution, kernel `binfmt` dispatch, `SEC-B` cryptographic runtime pinning, offline Stage-3 self-hosted compilation, `W^X`-gated Tier-1 x86-64 JIT execution, and memory-safe Spid3r AOT CLI utilities onto YamOS.

## Native Spid3r CLI/VM & Kernel `binfmt`

- `src/os/apps/spid3r_cli_entry.c`, `build/spid3r.elf`, `/usr/bin/spid3r`, `/usr/bin/spvm`: Native Ring-3 Spid3r compiler/VM driver linked against `libspid3r_lang.a` (`--jit-x86`), `libyam_pal.a`, `crt0.o`, and `libgcc.a`. Passes all `25/25` Spid3r language examples (`examples/*.matrix`) natively on YamOS with identical stdout and exit codes to the host toolchain.
- `src/fs/elf.c` (`binfmt_try_rewrite`): Recognizes Spid3r `.matrixc` (`SPID3R` header) and `#!` shebang scripts directly in `SYS_EXECVE`, rewriting `argv` into `/usr/bin/spvm exec <script> [-- args...]` or `<interp> [opt_arg] <script> [args...]` cleanly with preserved arguments and capability inheritance.
- `src/cpu/syscall.c` (`sys_read_user`, `sys_write_user`): Bounces user `SYS_READ` and `SYS_WRITE_FD` buffers through kernel bounce slabs so VFS/FatFs/`virtio_blk` spinlocks never touch lazily-mapped user pages directly (`[LOCKDEP]` rank-order safe).
- `src/mem/pmm.c`: Adds an O(1) 1 MiB-carved 4 KiB page cache (`PMM_PAGE_CACHE_MARKER = 0xFFFEu`) above the quad-tree allocator with full `pmm_audit_zones()` accounting so self-hosting compiler workloads (`446+ MiB` peak) execute without `CELL_POOL_SIZE` exhaustion.

## `SEC-B` Ed25519 Keyring & `W^X` / `YAM_PERM_EXEC` Gate

- `src/crypto/ed25519.{h,c}` & `src/security/keyring.{h,c}`: Pure integer (`-mno-sse`) RFC 8032 Ed25519 + FIPS 180-4 SHA-512 keyring verifier pinned with `tools/ypkg/spid3r-runtime-ed25519.pub` (public only; the matching private seed is materialised under `build/keys/` at build time, never committed) and validated by `keyring_self_test()` at boot.
- `SYS_KEYRING_VERIFY` (`102`) & `spid3r verify-runtime`: Defaults `SPID3R_RUNTIME_REQUIRE_PIN=1` on `x86_64-unknown-yamos`. Verifies both SHA-256 checksum of `/usr/lib/libspid3r_lang.a` and the `SEC-B` Ed25519 signature in `runtime-manifest.json`; any 1-byte library or signature tamper exits `4` (`error[corrupt]`) and emits a `[SEC-AUDIT]` kernel event.
- `src/mem/vmm.{h,c}` & `SYS_JIT_CAP` (`103`): Enforces strict `W^X` (`PROT_WRITE | PROT_EXEC` always rejected with `-EPERM`) and `YAM_PERM_EXEC` capability checks in `YamGraph` (`src/sched/sched.{h,c}`, `src/os/apps/p3_wx_test.c`).

## Tier-1 Native x86-64 JIT (`jit-x86`) & Offline Stage-3 Self-Hosting

- `spid3r/src/vm/jit_x86_64.rs` & `spid3r/src/vm/{jit.rs,mod.rs}`: Emits native SysV x86-64 code with strict `RW -> mprotect(RX)` transitions gated by `YAM_PERM_EXEC`, plus clean OSR/deoptimization back to Tier-0. Running with `--sandbox --jit=eager` triggers `[SEC-AUDIT]` lock denial and falls back transparently to Tier-0.
- `spid3r/selfhost/vm_main.matrix` & `scripts/build_spid3r_p3.ps1`: Offline Stage-1 `spid3r-self.matrixc` compiles `vm_main.matrix` -> `/tmp/stage2.matrixc`, and kernel `.matrixc` `binfmt` executes `/tmp/stage2.matrixc compile vm_main.matrix -o /tmp/stage3.matrixc` offline inside YamOS, producing identical 5,795,127-byte artifacts (`SHA256 = f6a32b9f932a6fddd0c8d8637058c60fb21932cfff8bc17656382da4d05a5c32`, `MATCH=1`).

## Native Spid3r AOT System Utilities & `/proc` Offset EOF

- `src/os/proc/procfs.c` (`procfs_read_at`) & `src/os/lib/pal/yam_pal_net.c` (`.init_array` `(argc, argv, envp)` forwarding): Seven standalone Spid3r AOT utilities (`yps`, `ytop`, `ynet`, `ymem`, `ylog`, `yconf`, `yamtool`) run in Ring-3 with `--json` structured telemetry over `/proc/*`, `/etc/yamos/*`, `/var/log/*`, and `SYS_SCHED_INFO`.

## Verification Summary (`make verify-p3`)

All 7 probes in `scripts/p3_probe.py` pass inside QEMU (`-smp 4 -cpu Haswell -m 1536M`) alongside zero warnings under `-Wall -Wextra -Werror -DYAM_LOCKDEP`, zero panics, and full P0–P2 / TLS / IRQ regression passes:

| Probe | Measured Result |
| --- | --- |
| `p3_keyring_wx_cap` | `W^X` (`mmap`/`mprotect`), `YAM_PERM_EXEC` grant/revoke/sandbox lock & Ed25519 keyring PASS |
| `p3_examples_25` | `25/25` `examples/*.matrix` match host stdout & exit codes identically |
| `p3_binfmt_exec` | Direct `SYS_EXECVE` of `.matrixc` and `#!/usr/bin/spid3r` shebang scripts + `argv` PASS |
| `p3_sec_b_manifest` | Valid (`0`), 1-byte tampered `libspid3r_lang.a` (`4`, `error[corrupt]`), 1-byte tampered sig (`4`, `[SEC-AUDIT]`) |
| `p3_selfhost_stage3` | Offline Stage-2 (`73.8s`) -> Stage-3 via `.matrixc` `binfmt`, `5,795,127` bytes, `MATCH=1` |
| `p3_jit_tier1` | `jit_fib` `1.84x` (`2.15s -> 1.17s`), `jit_loops` `2.51x` (`97.9ms -> 39.0ms`), `--sandbox` `[SEC-AUDIT]` fallback |
| `p3_cli_tools` | `7/7` native Spid3r AOT utilities (`yps`, `ytop`, `ynet`, `ymem`, `ylog`, `yconf`, `yamtool`) `--json` PASS |
