# Stub & Unsupported Error Contract

This document is the single checked-in inventory of deliberately unsupported
syscalls, device stubs, libc/PAL placeholders, and intentional no-op shims in
YamOS. It is checked automatically by `tools/ci/check_kernel_contracts.py`
(`make check-contracts`).

**Contract rule:** unsupported operations must return `-ENOSYS` (`-38`) in
kernel code or `-1` / `NULL` with `errno = ENOSYS` (`38`) / `ENOTTY` (`25`) in
userspace wrappers. No unimplemented path may silently report success. Only
documented compatibility no-ops (listed separately below) return `0`.

## Kernel Syscalls (`src/kernel/api/syscall.h`, `src/cpu/syscall.c`)

`SYS_MAX = 169` (`0..168`): `147` implemented syscall handlers, `4` explicit
`-ENOSYS` entries, and `18` reserved/retired slots (`0`, `20–23`, `35–39`,
`48–55`, `59`, `167`). Unknown numbers hit `default: return -ENOSYS;`.

Seven implemented syscalls occupy the `152..158` range:
`SYS_FB_CTL`, `SYS_IOCTL`, `SYS_PTY_CTL`, `SYS_INOTIFY_CTL`, `SYS_PIDFD_CTL`,
`SYS_PERSONALITY`, and `SYS_JOB_CTL` (all dispatched in `src/cpu/syscall.c`).
Nine implemented syscalls occupy the `159..168` range:
`SYS_SECCOMP_CTL` (`159`), `SYS_KEYRING_CTL` (`160`), `SYS_TPM_CTL` (`161`),
`SYS_SWAP_CTL` (`162`), `SYS_BUS_CTL` (`163`), `SYS_ACPI_CTL` (`164`),
`SYS_EXT4_CTL` (`165`), `SYS_METRICS_CTL` (`166`), and `SYS_INSTALLER_CTL` (`168`)
(slot `167` reserved; all dispatched in `src/cpu/syscall.c`).

| Syscall / Location | Current Return | Errno | Classification | Status / Scope |
| --- | --- | --- | --- | --- |
| `SYS_IRQ_SUBSCRIBE` (`32`) in `src/cpu/syscall.c` | `-ENOSYS` (`-38`) | `ENOSYS` | Unsupported syscall | Post-1.0 userspace driver ABI |
| `SYS_TOUCH_CALIBRATE` (`56`) in `src/cpu/syscall.c` | `-ENOSYS` (`-38`) | `ENOSYS` | Unsupported syscall | Post-1.0 input ABI |
| `SYS_TOUCH_GET_SLOTS` (`57`) in `src/cpu/syscall.c` | `-ENOSYS` (`-38`) | `ENOSYS` | Unsupported syscall | Post-1.0 input ABI |
| `SYS_GESTURE_CONFIG` (`58`) in `src/cpu/syscall.c` | `-ENOSYS` (`-38`) | `ENOSYS` | Unsupported syscall | Post-1.0 input ABI |
| Unknown `nr` (`default:`) in `src/cpu/syscall.c` | `-ENOSYS` (`-38`) | `ENOSYS` | ABI guard | Permanent contract |

Verified on every boot by `syscall_abi_selftest()` (`[ABI] Syscall -ENOSYS contract self-test: PASS`).

## Kernel Subsystems

| File | Symbol / Operation | Current Return | Errno | Classification | Status / Scope |
| --- | --- | --- | --- | --- | --- |
| `src/sched/wait.c:461` | Unsupported `sys_futex` opcodes | `-38` (`-ENOSYS`) | `ENOSYS` | Unsupported opcode | Post-1.0 extended futex opcodes |
| `src/os/dev/devfs.c` | `devfb_read`, `devfb_write` (`/dev/fb0`) | Wired to Limine/GOP framebuffer; `-ENODEV` (`-19`) on headless serial boot | `ENODEV` | Hardware-backed device (no stub) | GOP/Limine `/dev/fb0` framebuffer device |

## Userspace libc (`src/os/lib/libc/`)

| File | Symbol | Current Return | Errno | Classification | Status / Scope |
| --- | --- | --- | --- | --- | --- |
| `src/os/lib/libc/time.c:63` | `clock_settime()` | `-1` | `ENOSYS` | Stub | Post-1.0 privileged RTC/NTP |

`system()` and `popen()` are implemented via `/bin/ysh -c` using
`fork`/`execve`/`waitpid`; they are no longer stubs.

## Spid3r PAL (`src/os/lib/pal/`)

| File | Symbol | Current Return | Errno | Classification | Status / Scope |
| --- | --- | --- | --- | --- | --- |
| `src/os/lib/pal/yam_pal_net.c` | `waitid()` | `-1` | `ENOSYS` | Stub | Post-1.0 full `siginfo_t` wait ABI |
| `src/os/lib/pal/yam_pal_net.c` | `dlopen()`, `dlsym()`, `dlclose()` | `NULL` / `-1` | `ENOSYS` | PAL fallback only; overridden by strong `ld-yamos.so` `dlopen`/`dlsym`/`dlclose` | Overridden by dynamic linker runtime `dlopen` |
| `src/os/lib/pal/yam_pal_vfs.c` | `mkfifo()` | `-1` | `ENOSYS` | Stub | Post-1.0 POSIX FIFO |
| `src/os/lib/pal/yam_pal_vfs.c` | `copy_file_range()`, `splice()` | `-1` | `ENOSYS` | Stub | Post-1.0 zero-copy VFS |
| `src/os/lib/pal/yam_pal_thread.c` | `syscall(LINUX_SYS_statx / unknown)` | `-1` | `ENOSYS` | Stub (Rust `std` syscall wrapper) | Post-1.0 Rust `std` statx |

Implemented and no longer stubs: `inotify_init1()`/`inotify_init()`/
`inotify_add_watch()`/`inotify_rm_watch()`, `pidfd_open()`/`pidfd_send_signal()`/
`pidfd_getpid()`, `posix_spawn()`/`posix_spawnp()`/`pidfd_spawn()`/`pidfd_spawnp()`,
`posix_spawn_file_actions_addopen/_addclose/_adddup2/_addchdir/_addchdir_np()`,
`posix_openpt()`/`grantpt()`/`unlockpt()`/`ptsname()`/`ptsname_r()`,
`tcgetattr()`/`tcsetattr()`/`tcgetpgrp()`/`tcsetpgrp()`, `setpgid()`/`getpgrp()`/
`getpgid()`/`setsid()`/`getsid()`, `fork()`/`waitpid()`/`execvp()`/`kill()`
(`src/os/lib/pal/yam_pal_net.c`), and `ioctl()` termios/winsize routing
(`src/os/lib/pal/yam_pal_vfs.c`).

## Intentional Compatibility No-Op Shims

These symbols intentionally return `0` without failing so static Rust/SQLite
runtimes stay link- and boot-compatible until full kernel support lands:

| File | Symbol | Return | Rationale |
| --- | --- | --- | --- |
| `src/os/lib/libc/stdlib.c` | `atexit()` | `0` | Process exit runs kernel FD/MM teardown directly |
| `src/os/lib/pal/yam_pal_net.c` | `posix_spawnattr_*()`, `posix_spawn_file_actions_{init,destroy,adddup2,addopen,addclose,addchdir}()` | `0` | Attribute/action setup helpers backed by real `posix_spawn()`/`posix_spawnp()` |
| `src/os/lib/pal/yam_pal_vfs.c` | `futimens()`, `utimensat()` | `0` | Timestamp updates ignored by FAT32/RAMFS shims |
| `src/os/lib/pal/yam_pal_vfs.c` | `statvfs()` | `0` (zeroed struct) | Allows Rust `std` / SQLite probes without crashing |
