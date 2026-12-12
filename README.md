<p align="center">
  <h1 align="center">YamOS</h1>
  <p align="center"><strong>The hobby OS that grew up to be a server.</strong></p>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/platform-x86__64-blue.svg" alt="Platform">
  <img src="https://img.shields.io/badge/ISO-6.7%20MB-orange.svg" alt="ISO size">
  <img src="https://img.shields.io/badge/server%20pivot-phase%206%20of%208-amber.svg" alt="Roadmap">
  <a href="https://github.com/needyamin/YamOS/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs welcome"></a>
</p>

## About YamOS

YamOS is an operating system written from scratch for x86_64 — its own boot path,
scheduler, memory manager, VFS, network stack, TLS client, package manager and
shell. There is no Linux kernel underneath, no BusyBox, and no borrowed
userland: every line between the reset vector and the prompt belongs to this
tree.

The project began as a desktop OS and, with the **server pivot**, is becoming an
Ubuntu-Server-style headless system. The graphical line is frozen at
[`gui-freeze-v0.5`](https://github.com/needyamin/YamOS/tree/gui-freeze-v0.5);
what you are reading now boots into a console, supervises services, keeps
accounts on a real disk and installs signed packages.

Everything the kernel owns is tracked in **YamGraph** (`src/nexus`), a
capability-graph object model: resources are nodes, access is a channel, and
`graph` dumps the live topology from the shell.

### What it does today

- **Console first.** A kernel REPL on VTTY 0, mirrored to COM1. `help` is the
  full index; `login`, `service`, `ip`, `dmesg` and `ypkg` are the verbs.
- **Real services.** PID 1 is a small service manager running `net-init`,
  `dhcpd`, `syslog`, `cron`, `shell` and `boot-probes`, each with honest
  `[  OK  ]` / `[ FAIL ]` boot lines and a `service status` that tells the truth.
- **Accounts that persist.** `/etc/yamos/passwd` lives on the FAT32 volume:
  salted SHA-256 stretched over 4096 rounds, constant-time comparison,
  per-user home directories, `useradd` / `passwd` / `userdel` / `su`.
- **Networks like a server.** Intel e1000, ARP/IP/ICMP/UDP/TCP, DHCP as a
  managed service, `ip link/addr/route`, `netstat`, `ping`, and static
  addresses that survive a reboot in `/etc/yamos/net.conf`.
- **TLS inside the kernel.** mbed TLS 3.6.2 (TLS 1.2/1.3) over the kernel TCP
  stack, with the ISRG Root X1 anchor compiled in — `https_get` verifies the
  chain instead of trusting it.
- **Logs you can read.** A 256-line kernel ring behind `dmesg`, drained by the
  `syslog` service into `/var/log/messages`, rotated at 32 KB with the previous
  file kept as `.1`.

A complete build is a **6.7 MB ISO**, and the boot log ends with
`[INIT] System ready - 6/6 services started`.

## Quick Start

**Requirements:** Linux (or WSL2) with `git`, `make`, `gcc`, `nasm`, `xorriso`,
`mtools`, `qemu-system-x86`, `ovmf`, `xxd` and `python3`. `make setup` installs
them on Debian/Ubuntu and clones the Limine bootloader.

```bash
# 1. Toolchain + Limine
make setup

# 2. mbed TLS 3.6.2 — the kernel links its static libraries
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

# 3. Build and run
make iso          # build/yamkernel.iso (~6.7 MB)
make run          # boot it in QEMU (window)
make run-serial   # headless, console on COM1
make verify-log   # bounded boot -> build/verify.log
```

`third_party/` is gitignored, so every clone has to bring its own mbed TLS.
Skipping step 2 fails at the kernel link, not at compile time.

`make verify-log` **always exits 0** by design — the recipe ends with `|| true`.
The verdict is in `build/verify.log`: look for `Process ABI probe PASS` and
`Orphan cleanup probe PASS`.

## Using the Console

Boot lands on the kernel REPL (VTTY 0, mirrored to COM1):

```text
[  OK  ] hostname: yambox
[  OK  ] accounts: 2 user(s) in /etc/yamos/passwd
[  OK  ] Started net-init
[  OK  ] Started dhcpd
[  OK  ] Started syslog
[  OK  ] Started cron
[  OK  ] Started shell
[  OK  ] Started boot-probes
[INIT] System ready - 6/6 services started

  yam@kernel ~ %
```

The shell lives in `src/kernel/shell.c`. Alongside the server commands below it
speaks `ls`, `cat`, `mkdir`, `touch`, `rm`, `write`, `cd`, `pwd`, `run`,
`sched`, `graph`, `pci`/`lspci`, `mem`, `cpu`, `uptime`, `reboot` and
`shutdown`.

### Services

```bash
service list                       # NAME / STATE / AUTOSTART / POLICY
service status dhcpd               # stopped — the lease is still applied
service restart dhcpd              # a real DHCP renew
```

Services are declared in `src/os/bin/init.c`; autostart is per boot, in
`/etc/yamos/services.conf`.

### Users & configuration

```bash
setup yambox yam hunter2           # first boot only
login yam                          # or `login root`
useradd dev hunter2                # creates /home/dev on the persistent disk
su dev
hostname yambox                    # persisted to /etc/yamos/hostname
```

Identity comes from `/etc/yamos/passwd` through `yam_account_lookup()`;
`root` is special-cased to uid/gid 0.

### Networking

```bash
ip addr                            # inet 10.0.2.15/24 (dhcp) — or (static)
ip addr set 10.0.2.77/24           # persisted to /etc/yamos/net.conf
ip route set default via 10.0.2.2
ip addr dhcp                       # back to DHCP; then `service restart dhcpd`
netstat                            # live TCP/UDP tables, listeners marked
ping 10.0.2.2 2
```

`dhcpd` exits once the lease is applied, which is why `service status dhcpd`
reports `stopped` while the address is still up. Ping reports reachability, not
latency: a slirp round trip is shorter than one PIT tick.

### Logging

```bash
dmesg                              # kernel ring: 256 timestamped lines
dmesg -c                           # drain it
cat /var/log/messages              # syslog output, rotated at 32 KB
write /etc/yamos/crontab 30 /usr/local/bin/yamtool   # cron-lite, every 30 s
```

`/etc/yamos/crontab` is one `<interval_seconds> <program>` per line. Entries run
a program, not a shell line — re-entering the REPL from a timer would fight the
console for input. `service restart cron` re-reads the table.

### Packages

```bash
ypkg                               # overview + active index URL
ypkg update                        # fetch the index into /var/cache/yamos/ypkg/index
ypkg list                          # indexed packages + install state
ypkg install yamtool               # manifest -> SHA-256 + ECDSA P-256 -> /usr/local/bin
ypkg remove yamtool
```

A manifest (`YAMOSYPKG2`) carries a payload URL, a SHA-256 digest and a detached
ECDSA P-256 signature. Both checks are mandatory, and the public key is compiled
into the kernel — an unsigned or tampered package cannot install. Build and sign
your own with `tools/ypkg/make-package.sh`; `packages/` holds the `yamtool`
reference package.

> **Open item (Phase 6).** The HTTPS transfer itself is not finished: the
> handshake stalls inside the first `mbedtls_ssl_handshake` call, so `ypkg
> update` and `ypkg install` cannot complete a download yet. The CLI, index
> cache, manifest parser and signature gate are in place and exercised offline.
> Per project rule, no package is faked to hide this.

## Repository Map

| Path | What it is |
| --- | --- |
| `src/kernel/` | Syscall dispatch, the REPL shell, panic handling, syscall ABI |
| `src/sched/` | Weight-based CFS scheduler (nice-to-weight, load tracking) |
| `src/mem/` | Zone-aware PMM with the cell allocator, VMM, heap, slab |
| `src/fs/` | VFS (with subtree aliases), FAT32, bcache, ELF loader, poll |
| `src/net/` | ARP/IP/ICMP/UDP/TCP/DHCP/DNS, mbed TLS port, HTTPS client |
| `src/nexus/` | **YamGraph** — resource graph, channels, capabilities |
| `src/drivers/` | e1000, PS/2 keyboard, PIT, PCI, virtio-blk, AHCI, serial |
| `src/os/bin/` | PID 1 and the service table (`init.c`) |
| `src/os/services/` | `ypkg`, the installer, config (`/etc/yamos`), app registry |
| `src/os/apps/` | Ring-3 ELFs: `hello`, `exec-test`, `orphan-test`, `yamtool` |
| `packages/` | Signed package index and the `yamtool` manifest |
| `tools/ypkg/` | `make-package.sh` and the development signing key |
| `scripts/console_probe.py` | Drives the console over COM1 for automated gates |
| `plan.html` | Server-pivot roadmap, phase by phase, with gates |

## Roadmap

The server pivot runs in eight phases, tracked with their gates in `plan.html`:

- [x] **0–5** — console-first boot, compositor and GUI driver removal, server
      init with users and config, networking CLI
- [ ] **6 — Packages, logging & persistence** *(in progress, 5 of 6 items)*:
      `ypkg` CLI, `dmesg`, `syslog` + rotation, `cron`-lite, `mounts` and the
      persistence audit have landed; the HTTPS transfer gate is open
- [ ] **7 — Remote access**: TCP shell listener, `/status` HTTP server, TLS
      upgrade of the listener
- [ ] **8 — Docs, version & final verification**: one version constant, honest
      banners everywhere, end-to-end checklist

## Contributing

Fork, branch, and open a pull request. Keep the gates green: `make verify-log`
must boot and both probes must report `PASS`. For user-visible changes, paste
the relevant boot-log lines into the pull request — this project has a rule
against claiming what the log does not show.

## Security Vulnerabilities

Please report security issues through a private GitHub security advisory rather
than a public issue. Accepted trade-offs are documented where they are made:
password stretching is SHA-256 based rather than a modern KDF, `dhcpd` blocks
inside its own task while waiting for a lease, and the remote-access stages in
Phase 7 are lab-only until TLS lands.

## License

YamOS is open-sourced software licensed under the [MIT license](LICENSE).
