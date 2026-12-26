<p><img src="assets/yamos-logo-256.png" alt="YamOS Logo" width="64"></p>

# YamOS Documentation

One file per subsystem. Each page is written against the code in this tree, not
against a plan: if a page and the source disagree, the source is right and the
page is a bug.

## Start here

[`html/doc.html`](html/doc.html) is the single-page developer reference covering everything YamOS can and cannot do. [`assets/svg/architecture.svg`](assets/svg/architecture.svg) shows the whole system as one diagram — the
layers, the boot order, what is vendored, and which paths are verified. Everything
below is the prose version of some part of it.

| Page | Read it when you want to know |
| --- | --- |
| [architecture.md](architecture.md) | What the kernel is, how the layers stack, and the exact boot order |
| [build.md](build.md) | How to build, what each `make` target does, and what the verify gate asserts |

## Subsystems

| Page | Covers |
| --- | --- |
| [boot-and-cpu.md](boot-and-cpu.md) | Limine handoff, GDT/IDT/ISR, LAPIC + IO-APIC, SMP, TSC, syscall entry |
| [acpi.md](acpi.md) | ACPI table walk, FADT, and the S5 poweroff behind `shutdown` |
| [memory.md](memory.md) | Zone-aware PMM with the cell allocator, VMM, heap, slab, OOM |
| [scheduler.md](scheduler.md) | Weight-based CFS, nice mapping, cgroups, wait queues |
| [filesystem.md](filesystem.md) | VFS, subtree aliases, the FatFs port, ELF loading, initrd |
| [networking.md](networking.md) | NIC seam (virtio-net / e1000), ARP/IP/ICMP/UDP/TCP, DHCP, DNS, sockets, lwIP status |
| [tls.md](tls.md) | mbed TLS port, the HTTPS client, trust anchors |
| [remote-access.md](remote-access.md) | `httpd` on 80, `telnetd` on 2323, the console bridge |
| [vmware.md](vmware.md) | VMware guest integration: vmxnet3, bounded backdoor (0x5658), `yamguestd`, boot splash/banner, storage caveats |
| [first-run.md](first-run.md) | Phase 3 first-run UX: step-based installer TUI + safe defaults, boot volume unlock prompt, console/`/admin` wizard, onboarding checklist API, brand tokens & accessibility |
| [yamtunnel.md](yamtunnel.md) | YamTunnel: outbound WireGuard `wg0`, one-time enrollment, TLS 1.3 gateway on wg0, Docker Engine allowlist connector, TLS pinning, kill-switch, console recovery |
| [ypkg.md](ypkg.md) | Package manifests, signing, install/remove, the index |
| [shell.md](shell.md) | The REPL, VTTY/COM1 consoles, full command reference |
| [services.md](services.md) | PID 1, the service manager, accounts, `/etc/yamos` |
| [yamgraph.md](yamgraph.md) | The resource graph: nodes, edges, permissions, channels |
| [spid3r-pal.md](spid3r-pal.md) | `x86_64-unknown-yamos`, PAL sysroot, `--profile=kernel`, `stdlib/yamos.matrix`, XSAVE/AVX2 |
| [selfhost-jit.md](selfhost-jit.md) | Self-hosted `spvm`/`spid3r`, kernel `.matrixc`/`#!` `binfmt`, `SEC-B` Ed25519 pins, `jit-x86` (`W^X`), Stage-3, CLI tools |
| [cloud-ram.md](cloud-ram.md) | 64 TiB sparse `vmemmap`, binary buddy + PCP, `#PF` demand paging, unified radix Page Cache |
| [yamgc-overload.md](yamgc-overload.md) | `SYS_MADVISE` (`MADV_FREE`), YamGC 3.0 (2 MiB super-slabs, card tables, concurrent mark), `IoBuf`/`ArenaSlice`, `YAM_NODE_MEMORY`, cgroup v2 & PSI |
| [cloud-storage-yamfs.md](cloud-storage-yamfs.md) | PCIe ECAM + MSI-X, Modern VirtIO 1.2 (`blk`/`scsi`/`net`), PCIe NVMe + CRC32 GPT, POSIX VFS + `/boot/efi` ESP, `YamFS` CoW B+tree (Spid3r `--profile=kernel`) |
| [cloud-networking.md](cloud-networking.md) | Cloud NIC Trio (`virtio-net` MQ, `ENA`, `gVNIC`), `lo`/LPM/NetNS/Bridge/`veth`, NAPI/RSS, 131k TCP/CUBIC/SACK/SYN cookies, O(1) `epoll`/`YamRing`, Ring-3 TLS worker & `YamFilter`/`yfw` |
| [zero-trust.md](zero-trust.md) | `YamGraph` mandatory reference monitor, `authd` (`Argon2id` + `/etc/yamos/shadow`), `YamSSH` + SFTP v3, `/bin/mtls-admin`, SMEP/SMAP/UMIP/KASLR/PIE/VT-d, Ed25519 boot manifest & `YAMOSYPKG3`, `/var/log/audit.yamlog` |
| [yamweb-databases.md](yamweb-databases.md) | `YamWeb` (`HTTP/1.1`, `h2`, `TLS 1.3`, `ACMEv2`, `FastCGI`, `WS`/`SSE`, rolling reload), `pg16d`, `mysqld`, `SQLite 3`, `yamwebctl`, `2 MiB` SHM & `YamFS` PIT snapshots |
| [cloud-ops-yampods.md](cloud-ops-yampods.md) | `/sbin/yamd` DAG supervisor, `/bin/ypkg3` + atomic `YamFS` A/B boot rollback, `/bin/yamctl` `YamPods` namespaces, musl DB POSIX SDK, `/bin/cloud-init`, `/bin/ysh`, `/bin/yamlog` |
| [cloud-certification-lts.md](cloud-certification-lts.md) | `1.0.0-LTS`: `NO_HZ` + `kvm-clock` + `virtio-rng` ChaCha20 CSPRNG, `make cloud-images` (EC2/GCE/Proxmox/KVM), `/bin/yam-fuzz`, `/bin/cloud-soak`, `SOURCE_DATE_EPOCH` reproducible builds & signed SPDX/CycloneDX SBOMs |
| [security/README.md](security/README.md) | YamOS 1.1 Phase 0 security contract: threat model, key lifecycle, audit event schema, default-off rules |
| [spid3rweb.md](spid3rweb.md) | YamOS 1.1 Phase 1 signed `spid3r_web` updates: manifest schema, canonical signing bytes, pinned/rotated trust store, `ypkg3 update-verify`, upstream release contract, `make verify-spid3rweb` |
| [drivers.md](drivers.md) | PCI, virtio-blk, serial, timers, framebuffer, input, AHCI/xHCI, I2C/SPI/GPIO, `igb` NIC baseline |
| [hcl.md](hcl.md) | Versioned NIC Hardware Compatibility List and `make verify-hcl` probe contract |
| [probes.md](probes.md) | The four probe scripts and how to add another |

## Honesty

| Page | Covers |
| --- | --- |
| [known-issues.md](known-issues.md) | Everything currently broken, stubbed, or deliberately deferred |
| [stub-contract.md](stub-contract.md) | Complete inventory of `-ENOSYS` syscalls, stubs, and no-op shims |
| [roadmap.md](roadmap.md) | Implemented milestones and verification history |

`known-issues.md` is not an appendix — it is the page to read before trusting
anything else here. This project has a rule against describing behaviour the
boot log does not show.

One page deliberately lives outside this folder: [`src/os/README.md`](../src/os/README.md)
documents the OS personality layer (libc, libyam, service contracts) from inside
the tree it describes.

## Conventions used in these pages

- **Bold** on a phrase means it is a trap: something that cost real debugging
  time and will cost it again.
- File paths are relative to the repository root.
- "Verified" means a script or boot log in this tree demonstrates it. "Not
  verified" means the code exists but nothing exercises it — see
  `known-issues.md`.
