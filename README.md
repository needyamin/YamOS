<p align="center">
  <h1 align="center">YamOS</h1>
  <p align="center"><strong>The hobby OS that grew up to be a server.</strong></p>
</p>

<p align="center">
  <a href="https://github.com/needyamin/YamOS/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License"></a>
  <a href="https://github.com/needyamin/YamOS/actions"><img src="https://img.shields.io/badge/platform-x86__64-blue.svg" alt="Platform"></a>
  <img src="https://img.shields.io/badge/ISO-6.7%20MB-orange.svg" alt="ISO size">
  <img src="https://img.shields.io/badge/server%20pivot-5%2F8%20phases-amber.svg" alt="Roadmap">
  <a href="https://github.com/needyamin/YamOS/pulls"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs welcome"></a>
</p>

> **Note**
> YamOS is in active development on the *server pivot* — the desktop GUI line is
> frozen at [`gui-freeze-v0.5`](https://github.com/needyamin/YamOS/tree/gui-freeze-v0.5)
> and the tree is now an Ubuntu-Server-style, headless OS: a kernel REPL console,
> real multi-user accounts, managed services and a package manager.

## About YamOS

YamOS is a from-scratch x86_64 operating system. It boots with
[Limine](https://github.com/limine-bootloader/limine), schedules tasks with a
weight-based CFS planner, tracks every resource in **YamGraph** — a
capability-graph kernel object model (`src/nexus`) — and today boots straight
into a server console instead of a desktop.

- **Kernel REPL first.** One console, six VTTYs, serial mirror. `login`, `su`,
  `service`, `ip`, `ypkg` — the shell *is* the system.
- **Honest services.** PID 1 is a tiny service manager: `net-init`, `dhcpd`,
  `syslog`, `cron`, `shell`, `boot-probes`, each with real `[  OK  ]` /
  `[ FAIL ]` boot lines and `service status` that tells the truth.
- **Accounts that persist.** `/etc/yamos/passwd` on a FAT32 disk: salted
  SHA-256 stretched over 4096 rounds, constant-time comparison, per-user home
  directories, `useradd` / `passwd` / `userdel` / `su`.
- **Networks like a server.** Intel e1000, ARP/IP/ICMP/UDP/TCP, DHCP as a
  managed service, `ip addr/link/route`, `netstat`, `ping`, and static
  addresses that survive a reboot in `/etc/yamos/net.conf`.
- **TLS in the kernel.** mbed TLS 3.6.2 client (TLS 1.2/1.3) over the kernel
  TCP stack, with the ISRG Root X1 anchor compiled in — `ypkg install` refuses
  anything it cannot verify (ECDSA P-256 signatures are mandatory).
- **Small and honest.** The whole thing fits in a 6.7 MB ISO and the boot log
  ends with `[INIT] System ready`.

## Quick Start

> **Requirements:** Linux (or WSL2) with `make`, `git`, QEMU. The build needs
> mbed TLS 3.6.x static libraries under `third_party/mbedtls` — see below.

```bash
# 1. Toolchain + Limine bootloader
make setup

# 2. mbed TLS 3.6.2 (kernel links against its static libs)
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

# 3. Build, verify, run
make iso          # produces build/yamkernel.iso (~6.7 MB)
make verify-log   # bounded QEMU boot -> build/verify.log, greps boot evidence
make run          # windowed QEMU boot
make run-serial   # headless, console on COM1
```

**Docker:** if you don't want to install a cross-toolchain, build the kernel in
the `yamos-build` container image (Ubuntu 24.04 + full toolchain) and mount the
repo at `/ws`:

```bash
docker run --rm -v "$(pwd)":/ws yamos-build bash -c "cd /ws && make verify-log"
```

`make verify-log` always exits 0 by design — check `build/verify.log` for
`probe PASS` lines (`Process ABI probe PASS`, `Orphan cleanup probe PASS`).

## Exploring the Console

Boot lands you on the kernel REPL (VTTY 0, mirrored to COM1):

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

  yam@kernel ~ % help
```

The shell (`src/kernel/shell.c`) speaks `ls`, `cat`, `mkdir`, `touch`, `rm`,
`write`, `cd`, `pwd`, `run`, `sched`, `pci`/`lspci`, `mem`, `cpu`, `uptime`,
`reboot`/`shutdown`, and the server commands below. `help` is the full index.

### Services

```bash
service list                       # NAME / STATE / AUTOSTART / POLICY table
service status dhcpd               # stopped — the lease is still applied
service restart dhcpd              # a real DHCP renew
```

Services live in `src/os/bin/init.c`; enable/disable them per boot in
`/etc/yamos/services.conf`.

### Users & config

```bash
login root                         # or setup <computer> <user> <password> on first boot
useradd yam <password>             # creates /home/yam on the persistent disk
su yam
hostname yambox                    # persisted to /etc/yamos/hostname
```

### Networking

```bash
ip addr                            # inet 10.0.2.15/24 (dhcp) — or (static)
ip addr set 10.0.2.77/24           # persisted to /etc/yamos/net.conf
ip route set default via 10.0.2.2
service restart dhcpd              # switch back: ip addr dhcp
netstat                            # live TCP/UDP tables, listeners marked
ping 10.0.2.2 2
```

### Logging

```bash
dmesg                              # kernel ring: 256 timestamped lines
dmesg -c                           # drain it
cat /var/log/messages              # syslog rotates it at 32 KB (.1 kept)
write /etc/yamos/crontab 30 /bin/yamtool   # cron-lite: run every 30 s
```

### Package management

```bash
ypkg                               # overview + active index URL
ypkg update                        # fetch index over HTTPS -> /var/cache/yamos/ypkg/index
ypkg list                          # indexed packages + install state
ypkg install yamtool               # fetch -> verify SHA-256 + ECDSA P-256 -> /usr/local/bin
ypkg remove yamtool
```

Package manifests (`YAMOSYPKG2`) carry a SHA-256 and a detached ECDSA P-256
signature; both are mandatory and the signature is checked against the public
key compiled into the kernel. Build and sign your own with
`tools/ypkg/make-package.sh`.

## Repository Map

| Path | What it is |
| --- | --- |
| `src/kernel/` | Scheduler-facing kernel core, the REPL shell, syscall dispatch |
| `src/nexus/` | **YamGraph** — the resource graph, channels, capabilities |
| `src/net/` | ARP/IP/ICMP/UDP/TCP/DHCP/DNS, mbed TLS port, HTTPS client |
| `src/fs/` | VFS, FAT32, bcache, ELF loader, poll |
| `src/os/bin/` | PID 1 service manager + service table |
| `src/os/services/` | ypkg, installer, config (`/etc/yamos`), accounts |
| `src/os/apps/` | User-space ELFs (`hello`, `exec-test`, `orphan-test`, `yamtool`) |
| `src/mem/` | Zone-aware PMM (cell allocator), VMM, heap, slab |
| `scripts/console_probe.py` | Drives the console over COM1 for automated gates |
| `plan.html` / `plan.txt` | Server-pivot roadmap and per-phase evidence |

## Roadmap

The server pivot runs in eight phases (tracked in `plan.html`):

- [x] **0–5** Console-first, compositor removal, GUI driver removal, server
      init/users/config, networking CLI
- [x] **6** Packages, logging & persistence — *in progress*: ypkg CLI,
      `dmesg`, syslog + rotation, `cron`, `mounts`, persistence audit land
      here; the HTTPS install gate is the remaining item
- [ ] **7** Remote access — TCP shell listener, status HTTP server, TLS upgrade
- [ ] **8** Docs & version string cleanup (one constant, honest banners)

## Contributing

Fork, branch, and open a PR. Keep the gates green: `make verify-log` must boot
and both probes must `PASS`. Boot-log evidence for user-visible changes goes in
`plan.txt` — that file is the project's changelog-of-record.

## Security Vulnerabilities

If you discover a security issue, please open a private security advisory via
GitHub rather than a public issue. Known accepted trade-offs (weak password
stretching, lab-only remote shell stages) are documented in `plan.txt`.

## License

YamOS is open-sourced under the [MIT license](LICENSE).
