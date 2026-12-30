<p align="center">
  <img src="docs/assets/yamos-logo-256.png" alt="YamOS" width="112">
</p>

<h1 align="center">YamOS</h1>

<p align="center">
  A clean-slate server operating system built with C11, Assembly, and Spid3r.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/YamOS-1.1.0-D92D20?style=flat-square" alt="YamOS 1.1.0">
  <img src="https://img.shields.io/badge/Arch-x86__64%20%7C%20AArch64%20%7C%20RISC--V%2064-18181B?style=flat-square" alt="Architectures">
  <img src="https://img.shields.io/badge/Syscalls-0--176-0F766E?style=flat-square" alt="Syscalls">
  <img src="https://img.shields.io/badge/License-MIT-16A34A?style=flat-square" alt="MIT License">
</p>

<p align="center">
  <a href="docs/html/doc.html">Developer Guide</a> &middot;
  <a href="docs/architecture.md">Architecture</a> &middot;
  <a href="docs/build.md">Build &amp; Gates</a> &middot;
  <a href="docs/known-issues.md">Known Issues</a>
</p>

<p align="center">
  <img src="docs/assets/svg/arch.svg" alt="YamOS Architecture" width="100%">
</p>

## About

YamOS is an original, headless server OS centered on the **YamGraph** capability model, pure-integer Ring-0 code, and native **Spid3r** applications — paired with **YSBASE** for SQL (`:5432`) and cache (`:6379`).

## Highlights

- **Runtime:** SMP (up to 256 CPUs), EEVDF scheduler, `NO_HZ` tickless timer, sparse `vmemmap`, dynamic ELF64 (`ld-yamos.so` + `libc.so`), and a locked 5y/10y ABI.
- **Storage & DR:** CoW `YamFS` (RAID-Z2, quotas, WORM snapshots, encrypted `send`/`recv`), `ext4`/JBD2, NVMe, AHCI, Raft clustering, and dual-VM Geo-DR.
- **Networking:** Dual-stack IPv4/IPv6, WireGuard, VRF/LACP/ECMP, `yamrouted` (BGP/RPKI/OSPF/BFD), `yamdnsd` (DNSSEC/DoT/DoH), `YamFilter`, and Ring-3 TLS 1.3.
- **Security:** SMEP/SMAP/KASLR/W^X, VT-d IOMMU, `seccomp-lite`, MAC compartments, PQC (ML-KEM-768 / ML-DSA-65), PKCS#11/KMIP HSM, TPM 2.0 attestation, and RBAC with four-eyes approvals.
- **Apps & Ops:** Native `Spid3r` & C11 apps, `YamWeb` + `Spid3rWeb`, direct signed `git pull` deploys, `YamPods`, `yamd`, `ypkg3` A/B rollback, `yamobsd`/`kdump`, and a responsive `/admin` UI.

## Quick Start

Build the PAL sysroot and bootable ISO (Docker recommended):

```bash
docker run --rm -v "${PWD}:/work" -w /work yamos-ci:xarch \
  bash -c 'set -euo pipefail; make sysroot-pal iso'
```

Or natively on Linux/WSL2:

```bash
make setup
# Build third_party/mbedtls v3.6.2 (see docs/build.md)
make sysroot-pal iso
```

Run headless in QEMU:

```bash
make run-serial-only
```

With standard dev ports forwarded (`yamos-live`): `8080` Admin (`/admin/`), `8081` YamWeb, `2222` YamSSH, `5432` YSBASE SQL, `6379` YSBASE RESP.

## Verify

```bash
make check-contracts check-abi check-secrets check-vendor-lock analyze
make verify-log verify-posix verify-admin verify-ui-shell
make verify-chaos-matrix verify-soak verify-rollout-readiness
```

See [docs/build.md](docs/build.md) for the full list of `make verify-*` targets.

## Documentation

- [**Developer Guide (`docs/html/doc.html`)**](docs/html/doc.html) — App cookbook (Spid3r, C11, Web, YamPods), kernel rules, syscall map, and `/proc` reference.
- [**Subsystem Index (`docs/README.md`)**](docs/README.md) — Architecture, networking, storage, security, fleet, and compliance docs.
- [**Known Issues (`docs/known-issues.md`)**](docs/known-issues.md) — Current limits, open items, and honest QEMU vs. bare-metal boundaries.

## Contributing

Keep kernel code pure integer (`-mno-sse -mno-red-zone -mcmodel=kernel`), warning-free under `-Wall -Wextra -Werror -DYAM_LOCKDEP`, and follow the repo boundaries and naming rules in [AGENTS.md](AGENTS.md).

## License

Released under the [MIT License](LICENSE).
