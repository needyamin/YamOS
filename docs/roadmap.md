# Roadmap

The **server pivot** turned a desktop OS into a headless one. It ran across
nine milestones, each with a gate. The detailed tracker lived in `plan.html`,
which is now retired: every milestone closed, so this page is the record. The
subsequent body of work was hardware parity (`plan2.html`), followed by the
full cloud-server stack in `master_plan.html`.

| Milestone | What it did | Status |
| --- | --- | --- |
| 0 | Baseline audit, tag `gui-freeze-v0.5` | **done** |
| 1 | Console-first: text shell becomes the primary UI | **done** |
| 2 | Remove the compositor and all GUI apps | **done** |
| 3 | Remove GUI-only drivers, input and boot assets | **done** |
| 4 | Server init, users and config | **done** |
| 5 | Networking CLI | **done** |
| 6 | Packages, logging and persistence | **done** |
| 7 | Remote access | **done** (TLS on port 2323) |
| 8 | Docs, version, final verification | **done** (gate met) |

## Remote Access & TLS Termination — complete

Stage A and B landed in commit `9401cba`:

- `httpd` serving `GET /status` on port 80 from live kernel state.
- `telnetd` bridging port 2323 to the console session.
- `scripts/remote_probe.py` covering both.

**Stage C — TLS on the 2323 listener — landed last.** It needed two things, and
neither turned out to need lwIP:

1. Certificate provisioning: `openssl` generates a self-signed RSA-2048 pair at
   build time, `xxd` embeds it, and `init` seeds `/etc/yamos/server.{crt,key}`
   when they are absent.
2. A TLS server: `src/net/tls_server.c` drives mbed TLS over the **native** TCP
   stack, exactly as `https.c` does for the client side. The `altcp_tls` route
   the plan assumed would have required merging the half-finished `lwip-port`
   migration to reach a library that was never the blocker.

Port 2323 is TLS-only now and a plaintext client is refused. `make verify-tls`
drives a real `openssl s_client` handshake and asserts the negotiated suite, the
verified subject, a console reply through the tunnel, and the plaintext refusal.
See [tls.md](tls.md) and [remote-access.md](remote-access.md).

Client authentication is still missing — TLS authenticates the server, and
`login` remains the only thing between a client and a shell. That is tracked in
[known-issues.md](known-issues.md), not as unfinished stage C.

## Post-roadmap work

Two adoptions that were not in the original plan, both now settled:

| Work | What | State |
| --- | --- | --- |
| `fatfs-acpi` | FatFs R0.16 behind the VFS; ACPI FADT + S5 poweroff | Fast-forwarded into `main`, branch deleted |
| `lwip-port` | lwIP 2.2.0 alongside the native stack | Stage 1 only — `lwping` uses lwIP, real traffic does not |

`lwip-port` is preserved as tag `lwip-stage1` and rebased onto `main`; it is
deliberately **not** merged, because stage 1 is a seam, not a cutover — the trunk
keeps exactly one serving stack. Merging it would leave the kernel with two live
stacks and a half-migrated call surface.

## What "done" meant for the Server Pivot Gate

The gate was: docs match reality, one version string, verify gate green. It was
met as follows, and this is the standard the rest of the project is held to:

- The only version token any transcript prints is `v0.6.0-server`, three times
  (kernel banner, boot-complete, REPL banner).
- `make verify-log` exits non-zero unless every server assertion holds — it used
  to end in `|| true` and always succeed.
- One uninterrupted session covers boot → login → network → `ypkg` → remote.
- Remaining gaps were written down rather than hidden.

## plan2 progress

`plan2.html` tracked early hardware-parity work; three milestones landed before the full cloud stack:

| Milestone | Result | Gate |
| --- | --- | --- |
| 0 — truth pass | USB, AHCI, I2C/SPI and the AI accelerator deleted; `ver` reads the one version header | `make verify-log` PASS, 4 driver records |
| 1 — interrupt delivery | The recorded "IO-APIC delivery is dead" was wrong: the MADT Interrupt Source Override table was ignored, so ISA IRQ0 was programmed onto pin 0 instead of GSI 2. Fixed; the PS/2 keyboard works | `make verify-irq` PASS |
| 2 — NIC seam + virtio-net | `net_interface_t` carries `poll`/`stats`/`status_word`; virtio-net binds ahead of e1000 and neither is named above the driver layer | `make verify-tls-virtio` PASS, `make verify-tls` PASS, `make verify-log NIC=virtio-net` PASS |

Later releases re-added AHCI SATA, xHCI USB (MSC + HID), I2C/SPI/GPIO, bounded
ACPI AML and swap/zram/MGLRU on top of this base; see `make verify-p8-hw`.

The NIC seam milestone also closed a build-system hole that had nothing to do with networking:
the Makefile tracked no header dependencies, so a struct change left stale
objects calling through the wrong slot. See
[known-issues.md](known-issues.md#build-system-traps).

## Early Roadmap Notes (Historical)

1. Client authentication for the TLS console (superseded by `YamSSH` and `mtls-admin`).
2. Making PS/2 keyboard primary input rather than secondary to COM1.
3. MSI-X & Modern VirtIO transport (implemented in [cloud-storage-yamfs.md](cloud-storage-yamfs.md)).

`lwip-port` (214168d, local only) is no longer pursued: it is a seam, not a
cutover, and the native stack serves everything the roadmap asks for. Keep it
rebased or drop it; do not merge it to reach `altcp_tls`.

## Master Engineering Verification Matrix

| Area | Result | Gate |
| --- | --- | --- |
| Truth Pass & Clock | Zero-drift PMM accounting, atomic `f_rename()`, monotonic clock calibration, panic symbolication | `make verify-p0` PASS (`71.14 ppm` drift, 4 panic frames) |
| SMP & POSIX ABI | All APs online up to 256 CPUs / x2APIC, EEVDF RB-tree runqueues, dynamic FD tables, IPI TLB shootdown + PCID, `/lib/ld-yamos.so` + `PT_TLS` | `make verify-p1` PASS (`-smp 4/8/16`, `20000` threads, `leak_delta=0`) |
| Spid3r Triple & PAL | `x86_64-unknown-yamos` target, `libyam_pal.a` sysroot, `--profile=kernel` Ring-0 helper, `stdlib/yamos.matrix`, XSAVE/AVX2 + FXSAVE fallback, `/dev/urandom` CSPRNG | `make verify-p2` PASS (`76/76` conformance parity + Ring-0 audit) |
| Self-Hosted Spid3r & Tier-1 JIT | Native `/usr/bin/{spid3r,spvm}`, kernel `.matrixc`/`#!` `binfmt`, `SEC-B` Ed25519 keyring pinning, `W^X`-gated `jit-x86` Tier-1 JIT, offline Stage-3 `spid3r-self` fixed point, `yps`/`ytop`/`ynet`/`ymem`/`ylog`/`yconf`/`yamtool` AOT CLI suite, O(1) PMM 4 KiB page cache & `procfs_read_at` | `make verify-p3` PASS (`7/7` probes, `25/25` examples, Stage-3 `MATCH=1`, `fib 1.84x` / `loops 2.51x`) |
| Cloud Huge-RAM & Page Cache | Sparse `64 TiB` `vmemmap`, buddy + per-CPU PCP, `#PF` demand paging (`64G` boot), radix page cache & writeback | `make verify-p4` PASS (`7/7` probes, `p4_pcp_64threads`, `48G` huge fault, `97%` cache hit) |
| YamGC 3.0 & Cgroup/PSI | `SYS_MADVISE` (`MADV_FREE`), YamGC 3.0 card tables & off-heap `IoBuf`, `YAM_NODE_MEMORY` pressure channel, cgroup v2 & PSI | `make verify-p5` PASS (`5/5` probes) |
| Cloud Storage & YamFS | PCIe ECAM + MSI-X, Modern VirtIO 1.2, NVMe + CRC32 GPT + `/boot/efi`, CoW B+tree `YamFS` | `make verify-p6` PASS (`5/5` probes, NVMe/vSCSI `SIGKILL` crash gate) |
| Cloud Networking & YamFilter | Multi-queue `virtio-net` / `ENA` / `gVNIC`, NAPI/RSS, `131k` TCP (CUBIC/SACK/SYN cookies), O(1) `epoll`/`YamRing`, Ring-3 `/bin/tls-worker`, `YamFilter`/`yfw` | `make verify-p7` PASS (`14/14` probes, `100k` sockets `0%` wait overhead, `verify-tls` + `verify-tls-virtio`) |
| Zero-Trust & Hardening | Mandatory `YamGraph` Ring-0 monitor, Spid3r `authd` + `/etc/yamos/shadow` (`Argon2id`), default-disabled `telnetd` + `YamSSH`/SFTP v3 + `/bin/mtls-admin`, SMEP/SMAP/UMIP/KASLR/PIE/SSP/VT-d IOMMU, signed boot manifest, `YAMOSYPKG3` Ed25519, `/var/log/audit.yamlog` (`yaudit`), live OVMF Secure Boot CI, keyring rotation/revocation, per-task seccomp-lite sandbox, ChaCha20-Poly1305 volume encryption, TPM 2.0 CRB measured boot + signed quotes | `make verify-p8` PASS (`27/27` probes, `P8_REDTEAM PASS all=5`, `P8_SPID3R PASS`) |
| YamWeb & Database Stack | Multi-worker Spid3r `YamWeb` (`HTTP/1.1`, `h2`, `TLS 1.3`, `ACMEv2` `http-01`/`tls-alpn-01`/`dns-01`, `FastCGI`, `WS`/`SSE`, zero-downtime `SCM_RIGHTS` reload), `pg16d` (PG 16.4 + 2M SHM), `mysqld` (MySQL 8.4.3-YamOS + 2M SHM), `SQLite 3.45.2`, `/bin/yamweb-app`, `/bin/yamwebctl`, `YamFS` PIT snapshot/rollback | `make verify-p9` PASS (`11/11` probes, `ok=36 errs=0`, `rps=36.5` in QEMU TCG) |
| Cloud Ops, `yamd`, `YamPods`, DB POSIX & `cloud-init` | `/sbin/yamd` DAG service supervisor (`40 ms` backoff restart, socket/timer activation, cgroup v2), `/bin/ypkg3` SAT solver + Ed25519 + atomic `YamFS` A/B boot rollback, `/bin/yamctl` `YamPods` (PID/MNT/NET/IPC/UTS/USER namespaces + chroot + `veth`/`podbr0`), musl DB POSIX (`dladdr`, locales, `preadv`/`pwritev`, `MAP_SHARED`+`msync` across `fork`, `uname`), `/bin/cloud-init` (EC2 IMDSv2 / GCE / NoCloud), `/bin/ysh` pipelines & `/bin/yamlog` Prometheus `/metrics` | `make verify-p10` PASS (`9/9` probes across 2 QEMU boots in `90.72s`) |
| Cloud Certification, Reproducible Builds, SBOMs & `1.0.0-LTS` | Tickless `NO_HZ` + `IA32_TSC_DEADLINE`/`lapic-oneshot` + `kvm-clock` + `virtio-rng` ChaCha20 CSPRNG (`/proc/{mounts,hypervisor,timer_stats,entropy}`), `make cloud-images` (EC2 Nitro `.raw`/`.vmdk`, GCE `.tar.gz`, Proxmox/KVM `.qcow2` + NoCloud ISO + signed `SHA256SUMS`), `/bin/yam-fuzz`, `/bin/cloud-soak` (`make soak-24h` + CI bounded soak), `SOURCE_DATE_EPOCH` bit-for-bit reproducible builds, Ed25519-signed SPDX 2.3 / CycloneDX 1.5 SBOMs, `YAMOS_VERSION` `"1.0.0-LTS"` | `make verify-p11` PASS (`10/10` probes across 5 QEMU boots in `127.37s`) |
| Dual-Stack Networking & Scale | IPv6/ICMPv6/NDP/SLAAC/DHCPv6, 802.1Q VLAN, WireGuard `wg0`, pluggable TCP CC + integer BBRv2, QUIC/HTTP/3 + fuel/memory-bounded Wasm workers, `/proc/metrics` histograms + trace ring, periodic active-CPU balancer, LA57 paging, SRAT/SLIT NUMA node-local PMM | `make verify-p9-gate` PASS (`20/20` checks across 3 QEMU boots: default, `-cpu max,la57=on`, 2-node NUMA with SRAT+SLIT) |
| Installer, Cloud Publication, Soak, NIC HCL & Multi-Arch | Interactive TUI + unattended answer-file installer (GPT, Limine BIOS/UEFI, FatFs ESP, YamFS + optional ChaCha20-Poly1305, Argon2id admin, opt-in profiles), signed cloud image publication dry-run with tamper self-tests, bounded/full mixed-workload soak with RSS/slab/FD/p99 drift analyzer, Intel `igb` server NIC baseline + `docs/hcl.md`, arch HAL boundary (`src/arch/arch.h`) + AArch64 & RISC-V 64 QEMU `virt` bootstrap kernels (DTB, MMU, GICv3/generic timer, Sv39/SBI timer, serial shell) | `make verify-p10-gate` PASS (`79/79` assertions: installer `18/18`, cloud-publish `14/14`, soak `11/11`, HCL `9/9`, arch `27/27`) |
