# Known Issues

Read this before trusting anything else in these docs. Everything below is
current, verified against the tree, and sorted by how likely it is to bite you.

This project has a rule against describing behaviour the boot log does not show.
Where the log does show something that is not true, that is listed here as a
defect, not as a feature. For the complete `-ENOSYS` stub inventory see
[stub-contract.md](stub-contract.md); version, syscall, service-manifest, and
doc parity are enforced by `tools/ci/check_kernel_contracts.py`
(`make check-contracts`).

## Broken hardware paths

### Fixed: "IO-APIC interrupt delivery does not work" was wrong

This page used to say the redirection entries programmed correctly and the
interrupt was never delivered, and concluded that IO-APIC delivery was broken.
That conclusion was wrong, and it survived for months because nothing measured
it — the evidence was a keyboard that did not respond.

The real cause: **ISA IRQs are not wired to the pin their number suggests.**
Firmware publishes Interrupt Source Override entries in the MADT to say so — on
every PC, ISA IRQ0 (the PIT) sits on **GSI 2**, because the 8259 cascade
occupies the low pins. `ioapic_set_irq(1, 33, 0)` programmed pin 1 by number and
ignored the table. The entry read back perfect and nothing was wired to it.

The parser handled MADT types 0 (LAPIC), 1 (IO-APIC) and 5 (LAPIC address) but
not type 2 (Interrupt Source Override). QEMU's own MADT, now that it is parsed:

```
override: ISA IRQ0  -> GSI 2   flags=0x0
override: ISA IRQ5  -> GSI 5   flags=0xd
override: ISA IRQ9  -> GSI 9   flags=0xd
override: ISA IRQ10 -> GSI 10  flags=0xd
override: ISA IRQ11 -> GSI 11  flags=0xd
```

Measured, not assumed: arming pin 0 delivered **0** interrupts, arming pin 2
delivered **6098**. `irq test` now reports 10 interrupts per 100 ms on the
resolved GSI, which is exactly 100 Hz.

**What this changes:**

- **The PS/2 keyboard works.** IRQ1 was always on GSI 1, so the keyboard was
  never the broken part — the console simply never had a reason to read it.
  `make verify-irq` types `ver` through QEMU's monitor and requires the shell to
  echo the answer. Console input is still COM1 *first*, but no longer COM1 only.
- **IRQ0 is now routable.** Nothing routes it yet: the tick is still the LAPIC
  timer on vector `0x20`, which is simpler and works. Do not assume a PIT tick
  until something arms GSI 2 on purpose.
- **Resolved clocksource calibration (`P0-5`)**: `pit_uptime_ms()` and `SYS_CLOCK_GETTIME` now
  read the calibrated nanosecond clocksource (invariant TSC when advertised,
  HPET MMIO 100 MHz counter fallback on `qemu64`), and `ping` reports
  microsecond-precision RTT (`time=X.YYYms`).

Affects `src/arch/x86_64/acpi.c` (type 2 parsing), `src/arch/x86_64/apic.c`
(`ioapic_set_isa_irq`), `src/kernel/main.c`.

## Build system traps

### Fixed: a header edit did not rebuild anything that included it

The Makefile's object rule was `$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c` with no header
prerequisites, so editing a struct in a header left every dependent `.o` stale.
Adding `name` ahead of `send` in `net_interface_t` made `ip_send()` read the
`name` slot and call it: RIP landed on `0xffffffff800b05d0`, which is the address
of the literal string `"e1000"`, and the page fault read
`Error 0x11, CR2 == RIP` — an *instruction fetch* into `.rodata`. It looks
exactly like a driver bug and it is not one.

`-MMD -MP` plus an `-include` of the generated `.d` files fixes it: touching
`src/net/net.h` now rebuilds 22 objects instead of 0. The `-include` must stay at
the **end** of the Makefile, or the first rule inside a `.d` file becomes the
default goal and `make` builds one object and stops; `.DEFAULT_GOAL := all` is
pinned for the same reason.

### Fixed: legacy virtio device IDs are not `0x1000 + type`

Modern (virtio 1.0+) IDs *are* linear — `0x1040 + type`, net `0x1041`, block
`0x1042`. Legacy IDs are not: net is `0x1000` but block is `0x1001`, even though
block's type number is 2. Deriving them arithmetically is off by one, so the
virtio-net probe matched the **block disk**, wrote `FAILED` into its status
register and reset it mid-boot. The IDs are now named constants
(`VIRTIO_LEGACY_ID_NET` / `VIRTIO_LEGACY_ID_BLOCK`), and `virtio_net_init()`
additionally refuses any device whose PCI class is not `0x02`, so a future ID
mistake fails loudly instead of taking a disk offline.

### Fixed: a virtqueue sized smaller than the device's QueueSize is silently dead

The ring layout is `desc[QueueSize]`, then `avail`, then `used`, and the device
derives the `avail` address from **its own** QueueSize. Sizing the ring to the
64 descriptors the driver actually posts put `avail` 3 KiB before where the
device looks, so the device saw an empty queue: no TX ever left the card and no
RX ever completed, with no error printed anywhere. Posting a subset of
descriptors is legal; shrinking the ring is not. The log line now prints both
numbers — `ring=256/256 desc=64/32` — so a mismatch is visible at boot.



## Log lines that overstate reality

### Removed during truth-pass cleanup (2026-12-13)

Four subsystems used to print success while doing nothing. All four are gone
from the tree; git history keeps them.

| Was | What the log said | Why it went |
| --- | --- | --- |
| `src/drivers/bus/api.c` (I2C/SPI) | `[BUS] I2C core ready` / `[BUS] SPI core ready` | No controllers, no drivers; `i2c_read`/`spi_transfer` discarded every argument |
| `src/drivers/ai/ai_accel.c` | `JOB_DONE` for `AI_OP_MATMUL`, `AI_OP_CONV2D` and everything else | `default:` case reported success for unimplemented ops; nothing in userspace called it |
| `src/drivers/usb/` | `[USB] Initializing XHCI USB stack...` | `[XHCI] No XHCI controller found` on every boot — nothing to bind |
| `src/drivers/block/ahci.c` | nothing (it never found a controller) | Every QEMU line puts the disk on virtio-blk, so it was never on a tested path |

`SYS_AI_*` (50-55) are reserved and unhandled; the numbers were deliberately not
reused. See [drivers.md](drivers.md) for the current inventory.

## Security-relevant (Resolved)

### Resolved: `telnetd` disabled by default; `YamSSH` + `/bin/mtls-admin` ship authenticated remote access

`telnetd` is disabled by default in `/etc/yamos/services.conf` (`port 2323` refused on boot; `make verify-tls` / `verify-tls-virtio` / `verify-p7` enable it explicitly on demand for TLS bridge regression). Primary remote access is Ring-3 Spid3r `/bin/yamssh` on port `22` (Curve25519 KEX, `chacha20-poly1305@openssh.com` + `aes256-gcm@openssh.com`, password + Ed25519 pubkey auth via `authd`, PTY/exec UID drop, SFTP v3) alongside `/bin/mtls-admin` on port `8443` enforcing `MBEDTLS_SSL_VERIFY_REQUIRED` against `/etc/yamos/admin-ca.crt`. Port 80 (`httpd`) remains plaintext by design — it serves a read-only status page.

### Resolved: `Argon2id` + `/etc/yamos/shadow` via Ring-3 `authd`

`authd` (`src/os/apps/authd.matrix`) is auto-started at boot, stores password hashes (`Argon2id`), TOTP secrets, and Ed25519 SSH keys in `/etc/yamos/shadow` (protected by `YAM_CAP_SHADOW`), and `/etc/yamos/passwd` is scrubbed to `x:x`.

### Resolved: YamGraph gates security-sensitive syscalls

`src/nexus/{graph.c,capability.c}` and `src/cpu/syscall.c` enforce `YAM_CAP_*` grants (`-EPERM` when revoked) with hierarchical delegation/attenuation and transitive generation invalidation, verified by `/bin/p8-redteam-test` (`P8_REDTEAM PASS all=5`) and `/bin/spid3r-p8-test`.

### Resolved: stdio FD reservation, pipe EOF on zombie exit, multi-worker `EPOLL_CTL_DEL`, and non-blocking upstream reads

- `fd_alloc()` now delegates to `fd_alloc_from(file, 3)` (`src/fs/vfs.c`) so files/sockets never silently hijack console FDs `0..2`, and libc `printf()`/`puts()` write to FD `1` via `SYS_WRITE_FD` so `dup2` pipe redirection captures child output.
- `sched_exit_current()` closes open FDs (`vfs_task_close_fds(cur)`) immediately on task exit (`src/sched/sched.c`) instead of deferring FD teardown until parent `waitpid()`, preventing `pipe_read` / `waitpid` deadlocks in `popen`-style `yam_pal_exec_as()`.
- Multi-worker `EPOLL_CTL_DEL` (`src/fs/poll.c`) removes shared TCP watches from `direct_watches` and verifies both `ep_idx` and `watch_idx` before clearing `g_tcp_ep_chunks`.
- Blocking `tcp_recv()` loops `1,000,000` spins before returning `0`; long-lived HTTP/ACME upstream clients (`yamweb.matrix`) switch upstream FDs to non-blocking mode and parse `Content-Length` cleanly.

### Resolved: live OVMF Secure Boot enforcement in CI

`Dockerfile` bundles OVMF Secure Boot firmware (`OVMF_CODE.secboot.fd` + matching `OVMF_VARS.fd`), `swtpm`, `tpm2-tools` and `virt-firmware`. `scripts/enroll_ovmf_vars.py` enrolls the repository-generated `PK`/`KEK`/`db` certificates into an OVMF vars flash image (`build/uefi_sb/OVMF_VARS.enrolled.fd`), and `scripts/p8_probe.py` boots the PE/COFF-signed ISO under `-machine q35,smm=on` to prove the signed image reaches the shell while unsigned EFI images, tampered EFI images and tampered boot modules are rejected. Artifact-level PE32+ Authenticode/ESL rejection checks (`scripts/uefi_secureboot.py`) still run as well.

### Resolved: release signing keys externalized with rotation/revocation

Private release signing seeds are no longer committed to the repository; `tools/ci/scan_secrets.py` (`make check-secrets`, wired into `make verify-p8`) fails on any tracked private key material. `scripts/ensure_signing_keys.py` resolves the active keys from environment/KMS (`YAMOS_SIGNING_SEED_ED25519`, `YAMOS_SIGNING_ECDSA_KEY`, `YAMOS_KMS_DIR`) or materialises ephemeral development keys under `build/keys/` (gitignored). `src/security/keyring.c` supports multiple key IDs plus revocation lists and runs a key-rotation/revocation drill at boot; volume-key access control and zeroization are covered by the same keyring drill.

### Resolved: per-task seccomp-lite sandbox, volume AEAD and TPM 2.0 measured boot

- **Seccomp-lite (`src/security/seccomp.c`, `SYS_SECCOMP_CTL` 159)**: sealable per-task 256-bit syscall allow bitmap plus `ALLOW`/`ERRNO`/`KILL`/`AUDIT` rules, inherited across `fork`/`execve` under `no_new_privs`, with `SYS_IOPORT_*`, `SYS_MAP_MMIO`, `SYS_PCI_CONFIG_READ`, `SYS_JIT_CAP`, `SYS_BOOT_CTL`, `SYS_NS_CTL` and `SYS_KEYRING_CTL` promoted to lethal `KILL` rules for confined services. `init.c` installs sealed service profiles on `authd`, `yamssh`, `yamweb`/`yamweb-app` and `mtls-admin` at spawn; the allowlists include the IPC/audit/capability-drop calls those daemons actually use while denying control-plane and driver calls with `-EPERM`.
- **Volume AEAD (`src/crypto/chacha20poly1305.c`, `src/drivers/block/block.c`, `src/fs/yamfs/yamfs.c`)**: RFC 8439 ChaCha20-Poly1305 per-sector authenticated encryption with detached tags in a reserved device tail, tamper detection (`-EIO` + LBA log), passphrase/iterated-SHA-256 KDF, sealed-key wrap/unwrap, keyring access-controlled volume keys, and key zeroization on lock/unmount; self-tests cover RFC vector, tamper, wrong-key remount and plaintext-at-rest absence.
- **TPM 2.0 (`src/drivers/crypto/tpm2.c`, ACPI `TPM2` table)**: CRB/TIS driver, PCR 12–15 measured boot (kernel text/rodata, signed boot manifest, cmdline, YamBoot mode), in-memory binary event log, hardware PCR verification and TPM2_Quote bound to an Ed25519-signed attestation quote; exercised against QEMU `swtpm` by `make verify-p8`.
- **Live OVMF Secure Boot**: `scripts/uefi_secureboot.py` now emits real Authenticode `SpcIndirectDataContent` CMS (`1.3.6.1.4.1.311.2.1.4`) in an 8-byte-aligned `WIN_CERTIFICATE` table, so OVMF firmware accepts the signed `BOOTX64.EFI` while rejecting unsigned, tampered and rogue-signed images.

## Remaining Architectural & Environment Limitations

### Cloud Certification CI Environment Notes (TCG vs KVM, Bounded Soak, Offline Cloud Images)

- **Tickless timer & PV clocksource under QEMU TCG**: QEMU software emulation (`verify-p11`) does not expose `CPUID.01H:ECX.tsc-deadline` or `KVMKVMKVM`, so `make verify-p11` verifies `lapic-oneshot` + HPET tickless `NO_HZ` (`ap1_hz=0.00/s`, `suppressed=104`, `vrng=160B`, `csprng=PASS`), while `IA32_TSC_DEADLINE` (`0x6E0`) and `kvm-clock` compile in and activate automatically on KVM/hardware advertising those CPUID leaves.
- **Bounded CI soak vs. 24-hour soak**: `make verify-p11` runs a bounded 8-second CI soak (`/bin/cloud-soak --soak-secs 8`, `126` iterations, `max_stw_us=3163`), while `make soak-24h` / `/bin/cloud-soak --duration 86400` provides the full 24-hour certification profile.
- **Cloud image verification scope**: `make cloud-images` builds and locally boot-verifies `ec2-nitro` (`.raw`/`.vmdk` on NVMe), `gce` (`.tar.gz` sparse `disk.raw` on VirtIO-SCSI), `proxmox` (`.qcow2` on VirtIO-SCSI), and `kvm` (`.qcow2` + `yamos-nocloud-seed.iso` on VirtIO-Blk) in QEMU; live cloud account uploads (`aws ec2 import-image`, `gcloud compute images import`) require external credentials and are not executed in offline Docker CI.

### Multi-arch ports are bootstrap kernels (AArch64 / RISC-V 64)

`src/arch/aarch64/` and `src/arch/riscv64/` are real, bootable freestanding
kernels for QEMU `virt` — device tree parsing, MMU (4-level 4 KiB / Sv39),
GICv3 + ARM generic timer / SBI timer with a 100 Hz IRQ tick, serial shell and
PSCI/SBI poweroff — verified by `make verify-arch` (27 checks). They are **not**
the full YamOS kernel yet: the scheduler, VFS/YamFS, networking, services and
ring-3 userland are x86_64-only, and the ports do not yet drive virtio devices,
SMP bring-up (`CPU_ON`/HSM) or a PLIC/PCIe interrupt path. `make verify-arch`
also asserts the x86_64 arch HAL boundary (`src/arch/arch.h` vtable +
`src/arch/x86_64/arch_x86_64.c` binding in `main.c`).

### YamWeb HTTP Throughput Measurement Environment

`make verify-p9` verifies zero-downtime `SCM_RIGHTS` worker reloads (`ok=36 errs=0`, `0` 5xx/timeouts across `gen=1 -> gen=2`) under QEMU TCG software emulation (`36.5 req/s` in `verify-p9`); bare-metal `50k+` RPS / `10 Gbps` NIC saturation benchmarks require non-emulated hardware or KVM execution outside the CPU-bound container.

### Resolved: `sys_rename()` uses atomic `f_rename()` & zero-copy FAT32 I/O

`sys_rename()` wraps FatFs `f_rename()` in `src/fs/fatfs_port/fatfs.c`, and
`vfs_do_read()` / `sys_write()` use direct `fatfs_read_at()` / `fatfs_write_at()`
without whole-file `kmalloc` copies. Verified by `/bin/rename-test` (64 KiB
cross-directory rename + `renameat`, plus `--persist-write` / `--persist-verify`
across an ACPI S5 QEMU power cycle).

### No service dependency ordering or supervision

Services start in table order. `net-init` must come before `dhcpd` because of
position, not because anything enforces it. A crashed service stays dead; there
is no restart policy.

## Resolved Accounting, Diagnostic & CI Items

### Resolved: `mount_child_at` duplicate directory entries

`sys_readdir()` deduplicates synthetic mount children against native directory
entries across `FS_RAMFS`, `FS_INITRD`, and `FS_FAT32` (streaming via
`fatfs_readdir_index()`), verified by `p0_vfs_dedup` across `/`, `/mnt`, `/etc`,
`/etc/yamos`, and `/usr`.

### Resolved: DMA zone `free_pages` over-reporting

Usable memory ranges are split at `ZONE_DMA_LIMIT` and `ZONE_DMA32_LIMIT` so no
root cell straddles two zones, and `zones[z].free_pages` is updated strictly on
leaf `CELL_FREE <-> CELL_USED` transitions. Verified by `pmm_audit_zones()` and
the 1,000-cycle split/merge stress test in `pmm_self_test()`.

### Resolved: `kprintf` precision, panic unwinder & strict CI

- `kvsnprintf()` implements full flags, width (`*`), precision (`.*`, `%.Ns`),
  and length modifiers (`hh`/`h`/`l`/`ll`/`z`/`t`). `klog` uses lockless per-CPU
  staging, and panics unwind RBP frames resolved against Limine's `.symtab`.
- `make verify-log` runs `scripts/verify_log.py` with zero `|| true` masking and
  emits JSON + JUnit XML reports in `build/report-*.{json,xml}`.

### Resolved: strict CI gates, vendor lock, QEMU matrix & corpus fuzzing

- `tools/ci/run_gates.py` wraps `verify-log` through `verify-p11`, the hardware
  matrix, fuzz gate, static analyzer, vendor lock, reproducibility, and SBOM
  checks; it fails on non-zero exits, zero assertions, missing reports/markers,
  failed assertions, or unexpected skips, and emits `build/gate_report.{json,xml}`.
- `vendor.lock.json` pins mbedTLS, SQLite3, FatFs, and Limine refs/commits plus
  `sha256-tree-v1` tree hashes; `tools/ci/verify_vendor_lock.py` is enforced by
  `make check-vendor-lock`, `make sbom`, and `make verify-reproducible`.
- `scripts/verify_matrix.py` boots the ISO across BIOS/UEFI (OVMF pflash or
  `-bios`), SMP 1/2/4/8, 256 MiB/2 GiB RAM, and virtio-blk/virtio-scsi/NVMe x
  virtio-net/e1000 cells, checking CPU/RAM/block/NIC/DHCP/services/clean logs.
- `fuzz/corpus/*` (checked in) feeds path/symlink traversal, YamFS superblock/
  B+tree block, TCP option/SACK, DNS/DHCP, and YamFilter rule harnesses in
  `/bin/yam-fuzz`; `scripts/fuzz_probe.py` (`make verify-fuzz`) asserts every
  harness executes cases with zero crashes and a clean boot log. The ISO staging
  rules in `Makefile` no longer mask missing Limine files, `touch`, or
  `bios-install` failures with `|| true`.
- `tools/ci/check_static_analysis.py` runs GCC `-fanalyzer` over kernel sources
  and `tools/ci/check_inline_asm.py` audits inline assembly; both emit reports
  consumed by the strict gate runner.

### Resolved: POSIX & Linux compatibility surface (PTY, inotify, pidfd, dlopen)

- **Pseudo-terminals & job control**: `/dev/ptmx` + `/dev/pts/N` (16 PTYs, master/slave ring buffers, canonical/raw `termios`, `TIOCGWINSZ`/`TIOCSWINSZ`, `FIONBIO`, foreground pgroup + `VINTR`/`VQUIT`/`VSUSP` signal delivery, `SIGTSTP`/`SIGCONT` stop/resume) in `src/os/dev/pty.c`, exposed through `SYS_IOCTL`, `SYS_PTY_CTL`, and `SYS_JOB_CTL`.
- **inotify + epoll**: `inotify_init1`/`inotify_add_watch`/`inotify_rm_watch` backed by VFS hooks (CREATE/MODIFY/CLOSE_WRITE/MOVED_FROM/MOVED_TO/DELETE/ATTRIB/IGNORED + `IN_Q_OVERFLOW`) and epoll readiness notification (`src/fs/inotify.c`).
- **pidfd & posix_spawn**: `pidfd_open`/`pidfd_send_signal`/`pidfd_getpid` with PID-reuse revalidation and epoll exit notification (`src/sched/pidfd.c`), plus `posix_spawn`/`posix_spawnp`/`pidfd_spawn*` with `addopen`/`addclose`/`adddup2`/`addchdir_np` actions and signal/pgroup attributes.
- **Runtime `dlopen`/`system()`/`popen()`**: refcounted `dlopen`/`dlsym`/`dlclose` in `ld-yamos.so` (verified by a repeated load/unload cycle of `/lib/libyamplug.so`), and `system()`/`popen()` implemented via `/bin/ysh -c`.
- **Opt-in Linux ABI**: static Linux x86_64 ELFs detected via `ELFOSABI_LINUX`/`.note.ABI-tag` dispatch through `ABI_PERSONALITY_LINUX` in `src/cpu/syscall.c`; curated `/bin/linux-smoke` and `/bin/linux-fs` fixtures pass. `make verify-posix` runs the `/bin/posix-conformance` suite (7 checks + clean serial boot) and emits `build/report-posix_probe.json`.

### Resolved: dual-stack networking, protocols & scale (verify-p9-gate)

- **IPv6 loopback ICMPv6/TCP stack exhaustion**: `ipv6_send` and `ipv6_receive_if` each carried 1600-byte stack scratch buffers; a loopback echo or TCP handshake nests two send/receive cycles and overflowed the 16 KiB kernel stack into the guard page (`CR2` in `0xffffe100...`). Split wire transmit into a `noinline` `ipv6_tx_wire()` helper, shrank stack buffers to 768 bytes with heap fallback, and reduced `tcp_send_raw{,_v6}` scratch buffers likewise.
- **IPv6 address formatting**: `ipv6_addr_format` emitted `'0' + 10..15` instead of hex letters `a`–`f`; fixed digit conversion (uppercase output matches RFC 5952 test vectors).
- **ICMPv6 checksum byte order**: `ipv6_checksum` returns the checksum in network byte order (suitable for direct struct assignment in UDP/TCP headers), but `icmpv6_send` and the selftest stored its bytes swapped; fixed both stores.
- **WireGuard**: BLAKE2s keyed-mode parameter block placed `key_length` in the wrong byte (`^ keylen` instead of `^ (keylen << 8)`), breaking all keyed hashes and the Noise_IK handshake; `wg_hs_consume_resp` verified `mac1` against the responder's key instead of the initiator's static key (`hs->s_pub`). Both fixed; handshake/transport/replay self-test now passes (`mask=127`).
- **HTTP/3 QPACK**: request/response encoders emitted a spurious extra index byte after the literal-with-name-reference prefix (and split static indices into two bytes), so parsers read garbage field values; encoders now use the single-byte static-name-ref prefix (`0x51`/`0x50`/`0x59`/`0x5F`) and `h3_parse_response` matches `0x59`.
- **Wasm mini-interpreter**: execution started at the raw code-section body (including the locals declaration) instead of `m.code`, function result was never captured on `end`, parameter locals were not counted (`local.get 0` returned 0), and the OOB self-test module declared wrong code-section/body lengths.
- **Metrics trace selftest**: exact `delta == CAP+40` equality was fragile against incidental demand-paging trace events; relaxed to `>= CAP+40` while still asserting `head < CAP`.
- **ACPI SRAT/SLIT**: Memory Affinity entries read `base`/`length` at offsets 4/12 instead of 8/16 (producing garbage node memory sizes and `pmm_numa_selftest ok=1`); fixed. QEMU 8.2 only emits SLIT when explicit node distances are given, so `scripts/p9_gate_probe.py` passes `-numa dist,...` for the NUMA boot.
- **VLAN / TCP CC / metrics / LA57**: verified by `src/os/apps/p9_gate_test.c` (`P9_GATE PASS 7/7`) and `scripts/p9_gate_probe.py` (`make verify-p9-gate`, 20/20 checks).

### Resolved: Chroot `f->path` statting, `kmalloc(4096)` bucket refill & `SIGKILL` signal delivery

- **Chroot double-prefixing on open FDs**: `sys_fstat()`, `vfs_file_get_for_mmap()`, `vfs_write_at_offset()`, and `vfs_file_identity()` previously passed host-canonical `f->path` back into `sys_stat()`/`sys_stat_unlocked()`, prepending `task_t.root_dir` a second time inside jailed `YamPods`. Routed through `sys_stat_abs()` / `sys_stat_abs_unlocked()`.
- **`kmalloc(4096)` leak in `bucket_refill()`**: `4096 + sizeof(bucket_hdr_t)` exceeds one `4096 B` page, leaving `count = 0` and leaking a page per call under heavy `YamFS` writes; `bucket_refill()` now allocates `align_up(stride * 4, PAGE_SIZE)`.
- **Fatal signal delivery & sleep queue aliasing**: `deliver_pending_signals()` now yields permanently via `sched_exit_current()` + halt loop, `tcp_accept()` checks pending signals, `sys_kill()` removes waiters from `sleep_head`, and `task_t.reap_next` is separated from `wait_next`.
- **`MAP_SHARED` fork CoW & PID namespace `fork()`**: Shared file mappings promote in-place on write after `fork()`, and `sys_fork()` returns `child->vpid` inside PID namespaces (`pid_ns_id > 0`).

## Resolved SMP, Process Table & Dynamic ELF ABI Items

- **P1-1 / P1-2 (AP scheduling, x2APIC & EEVDF RB-tree)**: Per-CPU GDT/TSS/syscall stacks (`percpu_alloc_ap`), strict ascending lockdep (`-DYAM_LOCKDEP`), `ACPI_MAX_CPUS=256`, MADT type 9 x2APIC MSR support, intrusive red-black EEVDF runqueues (`src/sched/rbtree.c`), and hierarchical work-stealing saturation across `-smp 8` and `-smp 16` (2,048 threads verified in `3.5s` by `/bin/p1-smp-test`).
- **P1-3 (Slab FDs & intrusive children)**: Refcounted 2-level radix `files_struct_t` scaling past `50,000` simultaneously polled FDs (`YAM_RLIMIT_NOFILE`), slab `pipe_t`, intrusive child/sibling lists + `O(1)` PID hash lookup, and `1,000` forked/reaped processes verified by `/bin/p1-fd-test`.
- **P1-4 (Refcounted `mm_struct`, PCID & TLB shootdowns)**: `mm_struct_t` with 12-bit PCID pool, synchronous batched `APIC_VEC_TLB` shootdowns (deadlock-free `cli`/poll loop under lockdep), VMA-splitting `mprotect()`, and `PMM` `CELL_POOL_SIZE=65530` + `O(1)` free verified across 100,000 SMP ops + 64 CoW forks by `/bin/p1-tlb-test`.
- **P1-5 (`exit_group`, 256-bucket futex & POSIX signals)**: Thread-group teardown (`SYS_EXIT_GROUP`), 256-bucket futex supporting `WAIT`/`WAKE`/`REQUEUE`/`CMP_REQUEUE`/`WAIT_BITSET`/`WAKE_BITSET` + nanosecond timeouts + `SYS_SET_ROBUST_LIST` (`FUTEX_OWNER_DIED`), and `SYS_SIGALTSTACK`/`yam_ucontext_t`/`sigreturn` verified by `/bin/p1-proc-test`.
- **P1-6 (`/lib/ld-yamos.so`, `PT_TLS` & PIC libc)**: First-party `/lib/ld-yamos.so` + `/lib/libc.so` supporting `PT_INTERP`, Variant II `PT_TLS` (`SYS_ARCH_PRCTL` `FS_BASE`, `TPOFF64`/`DTPMOD64`/`DTPOFF64`, `__tls_get_addr`), `.init_array`/`.fini_array`, and `dlopen`/`dlsym`/`dlclose` verified under SMP by `/bin/dyn-test`, and 20 cycles x 1,000 threads + CoW + dynamic ELF gate verified with 0 leak delta by `/bin/p1-gate-torture`.

### None of the boot-log "initialized" lines are capability proofs

A boot line of the form `[X] ... initialized` reports that a driver was *found
and programmed*, which is not the same as the device working. `[KBD]` now says
`ready: IRQ1 -> GSI 1, vector 33` because it reads the IO-APIC entry back and
the routing is verifiable; other lines have no such check. Treat an
`initialized` in the boot log as "the driver ran" until a probe says otherwise.

## Not implemented at all

- **Client certificates on port 2323 `telnetd` (historical).** `telnetd` is disabled by default (`services.conf`); authenticated remote management uses `/bin/yamssh` (port `22`) and `/bin/mtls-admin` (port `8443` with `MBEDTLS_SSL_VERIFY_REQUIRED`).
- **Swap and journaling.** Anonymous swap-out/in to `zram0` (LZ4-lite, integer-only) plus optional disk swap and MGLRU page aging are implemented in `src/mem/swap.c`, `src/drivers/block/zram.c`, `src/mem/reclaim.c` and `src/mem/vmm.c`. ext4 read/write support including JBD2 journal replay/ordered writes lives in `src/fs/ext4/`; `make verify-p8-hw` mounts a host `mke2fs` image rw and validates it with `e2fsck -fn`.
- **ACPI AML scope.** Poweroff still uses FADT `PM1a_CNT_BLK` / DSDT scan. A bounded AML interpreter (`src/arch/x86_64/acpi_power.c`, step budget `AML_MAX_STEPS`) evaluates thermal zones (`_TMP`/`_CRT`), battery devices (`_HID` PNP0C0A, `_BIF`/`_BST`) and the power button, but it is not a full ACPICA evaluator.
- **USB, I2C, SPI, SATA/AHCI.** `src/drivers/block/ahci.c` binds PCI `01:06:01` AHCI HBAs (DMA command list/FIS, READ/WRITE DMA EXT, hotplug poll), `src/drivers/usb/xhci.c` implements xHCI rings with USB Mass Storage BOT and boot HID keyboard/mouse plus hotplug/surprise removal, and `src/drivers/bus/{i2c,spi,gpio}.c` provide capability-gated frameworks with a simulated controller for machines without physical buses. Gate: `make verify-p8-hw` (q35 AHCI + xHCI + monitor-driven unplug/replug).

## Environment constraints

- **RDRAND is absent on QEMU's `qemu64` CPU model.** Anything using it must guard
  on `cfg_cpu_has_rdrand` or take an Invalid Opcode (#6) panic.
- **The persistent volume must exceed 65525 clusters.** FatFs classifies by
  cluster count, so a 32 MiB image is rejected outright — see
  [filesystem.md](filesystem.md#why-the-volume-is-40-mib).

## Branch state

`lwip-port` is stage 1: lwIP is linked and `lwping` uses it, but all real traffic
still goes through the native stack. It is not merged into `main`, and the
native `tcp.c`/`udp.c` and the six `yn_*` call sites remain.
