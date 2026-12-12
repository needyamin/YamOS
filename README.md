# YamOS

A hobby x86_64 kernel that boots into a server console.

YamOS is not Linux and not a Unix clone. The scheduler, the cell-based physical
memory manager, the VFS, the TCP/IP stack, the service manager, the package
manager and the shell are all written here. [Limine](https://github.com/limine-bootloader/limine)
boots it, [mbed TLS](https://github.com/Mbed-TLS/mbedtls) 3.6.2 supplies the TLS
client, [FatFs](https://elm-chan.org/fsw/ff/) supplies the FAT32 format, and
`libgcc` provides compiler runtime helpers. Everything else between the boot
handoff and the prompt is in this tree.

The project began as a desktop OS and, with the **server pivot**, became an
Ubuntu-Server-style headless system. The graphical line is frozen at
[`gui-freeze-v0.5`](https://github.com/needyamin/YamOS/tree/gui-freeze-v0.5).

![YamOS system architecture: Limine, CPU and architecture, drivers, subsystems, kernel services, the syscall boundary and ring 3, with console, storage, network and vendored dependencies](docs/architecture.svg)

*The whole system on one page. Red boxes are real defects, not roadmap items —
they are listed with the rest in [docs/known-issues.md](docs/known-issues.md).
Source: [`docs/architecture.svg`](docs/architecture.svg) · narrative version in
[docs/architecture.md](docs/architecture.md).*

## What it does today

- **Console first.** A kernel REPL on VTTY 0, mirrored to COM1. → [shell.md](docs/shell.md)
- **Real services.** PID 1 runs `net-init`, `dhcpd`, `syslog`, `cron`, `httpd`,
  `telnetd`, `shell` and `boot-probes`, with a `service status` that tells the
  truth. → [services.md](docs/services.md)
- **Accounts that persist.** Salted SHA-256 in `/etc/yamos/passwd`, on a real
  40 MiB FAT32 volume written through FatFs. → [filesystem.md](docs/filesystem.md)
- **Networks like a server.** virtio-net or e1000 behind one driver seam,
  ARP/IP/ICMP/UDP/TCP, DHCP, `ip`, `netstat`, `ping`, static addresses that
  survive reboot. → [networking.md](docs/networking.md)
- **TLS inside the kernel.** mbed TLS 3.6.2 with ISRG Root X1 compiled in and
  peer verification required; `ypkg` fetches through it. → [tls.md](docs/tls.md)
- **Reachable from another machine.** `httpd` serves `/status` on 80; `telnetd`
  bridges 2323 to the console. Both plaintext. → [remote-access.md](docs/remote-access.md)
- **Signed packages.** SHA-256 plus ECDSA P-256 against a key compiled into the
  kernel. → [ypkg.md](docs/ypkg.md)
- **A real poweroff.** `shutdown` walks the ACPI FADT and writes S5; QEMU's
  process exits. → [acpi.md](docs/acpi.md)

A complete build is a **6.9 MB ISO**, and the boot log ends with
`[INIT] System ready - 8/8 services started`.

## Quick Start

**Requirements:** Linux (or WSL2) with `git`, `make`, `gcc`, `nasm`, `xorriso`,
`mtools`, `qemu-system-x86`, `ovmf`, `xxd`, `curl` and `python3`.

```bash
# 1. Toolchain + Limine + pinned FatFs source
make setup

# 2. mbed TLS 3.6.2 — the kernel links its static libraries
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

# 3. Build and run
make iso          # build/yamkernel.iso (~6.9 MB)
make run          # boot it in QEMU (window)
make run-serial-only   # headless, console on COM1
make verify-log   # bounded boot; exits non-zero if the gate fails
make verify-tls   # real TLS 1.3 handshake against port 2323 (e1000)
make verify-tls-virtio   # same probe on virtio-net
make verify-irq   # types through QEMU's monitor to prove IRQ1 delivery
```

`third_party/` is gitignored, so every clone brings its own mbed TLS. Skipping
step 2 fails at the kernel **link**, not at compile time.

`make verify-log` **asserts**: it exits non-zero unless the log contains both
probe passes, all 8 services, `httpd: serving /status`, `telnetd: listening on`,
`dhcpd: leased` and a TLS line, and contains no `PANIC`, `Kernel EXCEPTION` or
`[ FAIL ]`. Every QEMU target takes `NIC=virtio-net` to swap the network card:
`make verify-log NIC=virtio-net`. Full details in [docs/build.md](docs/build.md).

## Documentation

Everything is in [`docs/`](docs/README.md), one page per subsystem.

| Page | Covers |
| --- | --- |
| [architecture.md](docs/architecture.md) | Layers, the 11-step boot order, first-party vs vendored |
| [build.md](docs/build.md) | Toolchain, every make target, the verify gate, vendoring policy |
| [boot-and-cpu.md](docs/boot-and-cpu.md) | Limine handoff, GDT/IDT, LAPIC/IO-APIC, SMP, syscalls |
| [acpi.md](docs/acpi.md) | Table walk, FADT, S5 poweroff |
| [memory.md](docs/memory.md) | Zones, the cell allocator, VMM, heap, slab |
| [scheduler.md](docs/scheduler.md) | Weight-based CFS, cgroups, wait queues |
| [filesystem.md](docs/filesystem.md) | VFS, subtree aliases, the FatFs port, ELF loading |
| [networking.md](docs/networking.md) | e1000, the stack, TCP rules, sockets, lwIP status |
| [tls.md](docs/tls.md) | mbed TLS port, the HTTPS client, what is missing |
| [remote-access.md](docs/remote-access.md) | `httpd`, `telnetd`, the console bridge |
| [ypkg.md](docs/ypkg.md) | Manifests, signing, install |
| [shell.md](docs/shell.md) | The REPL and the full command reference |
| [services.md](docs/services.md) | PID 1, service manager, accounts, `/etc/yamos` |
| [yamgraph.md](docs/yamgraph.md) | Nodes, edges, permissions, channels |
| [drivers.md](docs/drivers.md) | PCI, virtio-blk, virtio-net, e1000, timers, framebuffer, input, serial |
| [probes.md](docs/probes.md) | The four probe scripts |
| [known-issues.md](docs/known-issues.md) | **Everything broken, stubbed or deferred** |
| [roadmap.md](docs/roadmap.md) | The server-pivot phases and their real status |

Read [known-issues.md](docs/known-issues.md) before trusting anything else. The
short version: storage is virtio-blk on the legacy transport only (no USB, I2C,
SPI or SATA driver exists), networking is polled rather than interrupt-driven by
choice, and port 2323 serves a TLS console that still does not authenticate the
client. Either NIC works — `virtio-net` and `e1000` sit behind one seam and both
pass `make verify-tls`. Interrupt routing works — including the PS/2 keyboard, proven by
`make verify-irq`.

## Repository Map

| Path | What it is |
| --- | --- |
| `src/kernel/` | Syscall dispatch, the REPL shell, panic handling |
| `src/sched/` | Weight-based CFS scheduler |
| `src/mem/` | Zone-aware PMM with the cell allocator, VMM, heap, slab |
| `src/fs/` | VFS with subtree aliases, FatFs port, bcache, ELF loader |
| `src/cpu/` | GDT/IDT, LAPIC + IO-APIC, SMP, syscalls, ACPI, S5 |
| `src/net/` | ARP/IP/ICMP/UDP/TCP, DHCP, DNS, mbed TLS port, HTTPS |
| `src/nexus/` | **YamGraph** — resource graph, channels, capabilities |
| `src/drivers/` | virtio-net, e1000, virtio-blk, PCI, serial, PIT/HPET/RTC, framebuffer, PS/2 |
| `src/os/bin/` | PID 1 and the service table |
| `src/os/services/` | `ypkg`, installer, config, `httpd`, `telnetd`, app registry |
| `src/os/apps/` | Ring-3 ELFs: `hello`, `exec-test`, `orphan-test`, `yamtool` |
| `packages/` | Signed package index and the `yamtool` manifest |
| `tools/ypkg/` | `make-package.sh` and the development signing key |
| `scripts/` | `console_probe`, `remote_probe`, `shutdown_probe`, `verify_fat32` |
| `docs/` | This documentation, one page per subsystem |
| `plan2.html` | Hardware-parity plan (BareMetal class), live task checklist |

## Contributing

Fork, branch, and open a pull request. Keep the gate green: `make verify-log`
must boot and assert. For user-visible changes, paste the relevant boot-log lines
into the pull request — this project has a rule against claiming what the log
does not show, and it applies to pull requests too.

If you change a subsystem, update its page in `docs/`. A stale page is treated as
a bug.

## Security Vulnerabilities

Report security issues through a private GitHub security advisory rather than a
public issue. Accepted trade-offs are documented where they are made — see
[docs/known-issues.md](docs/known-issues.md) for the full list. The ones that
matter most:

- Password stretching is SHA-256 based with 4096 rounds, not a modern KDF.
- `telnetd` on port 2323 is TLS, but hands out a console to any client that
  completes a handshake — the server is authenticated, the client is not.
- YamGraph exists and is inspectable, but does not gate syscalls.

## License

YamOS is open-sourced software licensed under the [MIT license](LICENSE).
