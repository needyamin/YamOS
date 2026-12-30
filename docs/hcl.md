# YamOS Hardware Compatibility List (HCL)

**HCL version:** 1.1.0
**Kernel:** YamKernel `1.1.0` — x86_64
**Machine-readable source:** the NIC catalog in `src/net/net.c` (`g_nics[]`),
exposed to userspace through `SYS_NET_CTL` opcodes `YAM_NET_CTL_HCL_COUNT` (37)
and `YAM_NET_CTL_HCL_GET` (38), and printed by `/bin/hcl-probe`.

> This list records what the kernel actually binds and what has actually been
> executed. Zero entries remain `identify-only` in the server NIC catalog.
> Drivers not backed by a QEMU 8.2 device model are honestly labeled as
> **datapath implemented & static-analyzed; awaiting physical bare-metal certification**
> — nothing in this document passes off emulation as bare-metal line-rate certification.

## 1. Network adapters (1.1.0 baseline — 0 `identify-only`)

Probe order is the order below: the first driver whose PCI vendor/device ID
matches a present device binds.

| Driver | Family | PCI vendor:device IDs | Link speed | Queues | Support | Live-verified |
| --- | --- | --- | --- | --- | --- | --- |
| `virtio-net` | VirtIO 1.x (modern + transitional) | `1af4:1000`, `1af4:1041` | 10 Gb/s | 8 | datapath | QEMU (`verify-net`, `verify-net-scale`, `verify-matrix`) |
| `vmxnet3` | VMware Paravirtualized Ethernet v3 | `15ad:07b0` | 10 Gb/s | 1 | datapath | QEMU `-device vmxnet3` (`verify-vmware`); physical ESXi pending |
| `ena` | AWS Elastic Network Adapter (Nitro) | `1d0f:ec20`, `1d0f:ec21` | 25 Gb/s | 8 | datapath | Cloud image smoke (`verify-lts`) |
| `gvnic` | Google VirtIO NIC (gVNIC) | `1ae0:0042` | 10 Gb/s | 8 | datapath | Cloud image smoke (`verify-lts`) |
| `e1000` | Intel 82540EM/82545EM/82574-compatible | `8086:100e`, `8086:100f`, `8086:1004` | 1 Gb/s | 1 | datapath | QEMU (`verify-log`, `verify-matrix`, `verify-hcl`) |
| `igb` | Intel 82575/82576/82580/I350/I210/I211 | `8086:10c9`, `10e6`, `10e7`, `10e8`, `150e`, `1521`, `1533`, `1539` | 1 Gb/s | 8 (up to 4 active, MSI-X+NAPI+RSS, explicit `RAL/RAH AV`) | datapath | QEMU `-device igb` (`verify-hcl`); physical I350/I210 pending |
| `ixgbe` | Intel 82598/82599/X540/X550/X552 | `8086:10b6`, `10db`, `10fb`, `10fc`, `1528`, `1563`, `15ac`, `15ad`, `15ae` | 10 Gb/s | 64 (up to 8 active, MSI-X+NAPI+RSS+DCB+WDT) | datapath | Datapath implemented & `-fanalyzer` clean; physical X540/X550/82599 pending (no QEMU 8.2 model) |
| `ice` | Intel E810 (C/XXV/S/backplane) | `8086:1592`, `1593`, `159b`, `1889` | 25/100 Gb/s | 256 (up to 8 active, AdminQ + 32B flexible RX + SR-IOV) | datapath | AdminQ/flex-desc selftest (`verify-storage-hba`) & `-fanalyzer` clean; physical E810 pending |
| `mlx5` | NVIDIA/Mellanox ConnectX-5/6/7 | `15b3:1017`, `1019`, `101b`, `101d`, `101f`, `1021` | 25/100/200 Gb/s | 128 (up to 4 active, HCA cmdq + UAR + MSI-X+NAPI) | datapath | Datapath implemented & `-fanalyzer` clean; physical ConnectX pending |
| `bnxt` | Broadcom NetXtreme-E | `14e4:16d7`, `16d8`, `16de`, `1750`, `1751` | 10/25/100 Gb/s | 64 (up to 4 active, HWRM + MSI-X+NAPI) | datapath | Datapath implemented & `-fanalyzer` clean; physical NetXtreme-E pending |
| `r8169` | Realtek RTL8168/8169/8111/8125/8126 | `10ec:8168`, `8169`, `8125`, `8126`, `8136` | 1/2.5 Gb/s | 4 (MSI-X+NAPI+PHY speed decode) | datapath | Datapath implemented & `-fanalyzer` clean; physical Realtek pending |

## 2. Storage, HBAs, RAS, BMC, Watchdogs & Platform

| Class | Devices / Subsystems | Gate | Status |
| --- | --- | --- | --- |
| Block / NVMe | Multi-NS NVMe (`CNS=0x02`), per-CPU SQ/CQ, MSI-X, SMART (`LID=0x02`), VWC/FUA, hotplug removal, NVMe-oF/TCP initiator | `verify-storage`, `verify-storage-hba`, `verify-matrix` | QEMU live-verified (NVMe-oF/TCP selftest) |
| Block / SATA | AHCI 1.3 with 32-deep NCQ (`FPDMA QUEUED`) + DMA EXT fallback + ATA SMART | `verify-hw`, `verify-storage-hba` | QEMU live-verified |
| Block / RAID & SAS | MegaRAID SAS (`megasas`/`megasas-gen2`/2208/3108/3508) & MPT3SAS (`mptsas1068`/SAS3008/3408/3508/3808) | `verify-storage-hba` | QEMU `megasas-gen2` + `mptsas1068` probed; bare-metal pending |
| RAS | `#MC` (vector 18, IST=1), EDAC CE/UE decode, PMM `PAGE_FLAG_HWPOISON` bad-page offlining, PCIe AER + FLR recovery (`/proc/ras`) | `verify-ras` | QEMU live MCE/inject + AER verified |
| BMC & Watchdogs | IPMI KCS (`0xCA2/0xCA3` & PCI), `/bin/yam-bmc` Redfish TLS client, `i6300esb` / `ipmi-wdt` / `iTCO_wdt` / `sp5100_tco`, `/dev/watchdog`, COM2 SOL mirror | `verify-ras` | QEMU `ipmi-bmc-sim` + `i6300esb` reset verified |
| Scaling & Firmware | `ACPI_MAX_CPUS=1024`, `ACPI_MAX_NUMA=64`, x2APIC SRAT type 2, SR-IOV VF helpers, ACPI thermal/fan (`/proc/thermal`), early-boot Intel/AMD microcode loader | `verify-ras`, `verify-matrix` | Unit/QEMU verified; >256-CPU bare-metal pending |

## 3. Certification Probes & Dossiers

```sh
make verify-hcl verify-hw verify-ras verify-storage-hba verify-matrix
python3 scripts/release/certify_baremetal_hcl.py --mode qemu-preview
```

See [hcl-certification.md](hcl-certification.md) for the physical bare-metal certification procedure across Dell PowerEdge, HPE ProLiant, and Supermicro/Lenovo Intel Xeon & AMD EPYC server families.
