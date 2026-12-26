# YamOS Hardware Compatibility List (HCL)

**HCL version:** 1.0.0-LTS
**Kernel:** YamKernel `1.0.0-LTS` — x86_64
**Machine-readable source:** the NIC catalog in `src/net/net.c` (`g_nics[]`),
exposed to userspace through `SYS_NET_CTL` opcodes `YAM_NET_CTL_HCL_COUNT` (37)
and `YAM_NET_CTL_HCL_GET` (38), and printed by `/bin/hcl-probe`.

> This list records what the kernel actually binds and what has actually been
> executed. An entry marked **identify-only** is inventoried and reported but
> does not carry a datapath yet; it is never advertised as supported for
> production traffic. Nothing in this document is a marketing claim.

## 1. Network adapters (1.0.0-LTS baseline)

Probe order is the order below: the first driver whose PCI vendor/device ID
matches a present device binds, and the remaining entries stay in the catalog
with `bound=0`.

| Driver | Family | PCI vendor:device IDs | Link speed | Queues | Support | Live-verified |
| --- | --- | --- | --- | --- | --- | --- |
| `virtio-net` | VirtIO 1.x (modern + transitional) | `1af4:1000`, `1af4:1041` | 10 Gb/s | 8 | datapath | QEMU (`verify-net`, `verify-net-scale`, matrix) |
| `vmxnet3` | VMware Paravirtualized Ethernet v3 | `15ad:07b0` | 10 Gb/s | 1 | datapath | QEMU `-device vmxnet3` (`verify-vmware`: bind + link + DHCP); real ESXi not exercised in CI |
| `ena` | AWS Elastic Network Adapter (Nitro) | `1d0f:ec20`, `1d0f:ec21` | 25 Gb/s | 8 | datapath | Cloud image smoke (`verify-lts`) |
| `gvnic` | Google VirtIO NIC (gVNIC) | `1ae0:0042` | 10 Gb/s | 8 | datapath | Cloud image smoke (`verify-lts`) |
| `e1000` | Intel 82540EM/82545EM/82574-compatible | `8086:100e`, `8086:100f`, `8086:1004` | 1 Gb/s | 1 | datapath | QEMU (`verify-log`, `verify-matrix`, `verify-hcl`) |
| `igb` | Intel 82575/82576/82580/I350/I210/I211 | `8086:10c9`, `10e6`, `10e7`, `10e8`, `150e`, `1521`, `1533`, `1539` | 1 Gb/s | 8 (queue-0 active) | datapath | QEMU `-device igb` (`verify-hcl`) |
| `ixgbe` | Intel 82598/82599/X540/X550/X552 | `8086:10b6`, `10db`, `10fb`, `10fc`, `1528`, `1563`, `15ac`, `15ad`, `15ae` | 10 Gb/s | 64 (queue-0 active) | datapath | QEMU `-device igb` catalog + code review; **not yet exercised on QEMU** (QEMU 8.2 has no ixgbe model) or bare metal |
| `ice` | Intel E810 (C/XXV/S/backplane) | `8086:1592`, `1593`, `159b`, `1889` | 25/100 Gb/s | 256 | **identify-only** | catalog only; no datapath bound |

### Notes and known limitations

- `vmxnet3` binds ahead of `e1000` (after `virtio-net`) via the same
  `net_interface_t` seam (`poll`/`stats`/`status_word`), PCI ID `15ad:07b0`.
  It is polled (all 25 interrupt lines masked) with one TX/RX queue pair and
  64-entry rings. Live-verified under QEMU `-device vmxnet3` (link up + DHCP);
  real ESXi/Workstation traffic is not part of CI (see `docs/vmware.md`).
- `igb`, `ixgbe`, `ice` share the NAPI/RSS seam in `src/net/net.c`
  (`net_if_t` `send`/`poll`/`link_up`/`stats`/`status_word`) and report queue
  capabilities through `igb_queue_pairs()`, `ixgbe_queue_pairs()` and
  `ice_queue_pairs()`. The `igb` and `ixgbe` datapaths use descriptor queue 0
  (legacy single-queue rings); additional queues are advertised for the RSS
  layer but not yet enabled. This is a baseline, not a 100 Gb/s line-rate
  claim.
- `ixgbe` has no QEMU device model in QEMU 8.2, so the automated HCL gate
  verifies its catalog presence and the shared probe path, not live 10GbE
  traffic. Hardware certification for X550/X540 requires a bare-metal run of
  the probe image (`scripts/hcl_probe.py` logic ported to the live image).
- `ice` (E810) performs PCI identify, BAR0 sizing and capability reporting
  only (`ice_init()` returns `false` so it never binds). Enabling its 32-byte
  flexible-descriptor datapath is tracked as follow-up work.
- On `igb`, RAL/RAH are read directly after BAR mapping; the QEMU 82576 model
  pre-populates them from the netdev MAC, which the gate checks is non-zero.
  Physical adapters that leave RAH.ADDR valid unset may need an explicit
  `RAL/RAH` write before the first TX; treat that as a bare-metal bring-up
  item rather than a verified behavior.

## 2. Storage, buses and platform (summary)

These are covered by their own gates; see `docs/drivers.md` and
`docs/known-issues.md` for the full matrix.

| Class | Devices | Gate |
| --- | --- | --- |
| Block | VirtIO-blk, VirtIO-SCSI, NVMe, AHCI SATA, xHCI USB MSC | `verify-storage`, `verify-hw` |
| Platform | q35 + ACPI FADT/DSDT AML, HPET/APIC, I2C/SPI/GPIO, zram/swap/MGLRU | `verify-hw` |
| Firmware | Limine BIOS + UEFI (OVMF Secure Boot, swtpm TPM 2.0) | `verify-net` / `verify-security` |
| Input | xHCI HID boot keyboard/mouse, PS/2 keyboard | `verify-hw`, `verify-irq` |

## 3. Certification probe

```sh
make verify-hcl
```

runs `scripts/hcl_probe.py`, which:

1. Boots with `-device igb,netdev=net0` and asserts the kernel logs
   `[NET] nic bound: igb` and `/bin/hcl-probe` reports `HCL_PROBE PASS` with
   `igb` bound, `link=1`, `speed=1000`, `support=0`, a non-zero MAC, and the
   full 8-entry catalog (including `ixgbe` 10000/64 and `ice` 100000/256
   identify-only).
2. Re-boots with `-device e1000,netdev=net0` as a regression check that the
   legacy driver still binds and the catalog reports `e1000` bound.
3. Verifies this document is present and lists every catalogued driver.

The gate writes `build/report-verify-hcl.json` / `.xml` and
`build/hcl_probe.json`, and prints `[HCL] RESULT: PASS 9/9 ...`.

## 4. Versioning policy

- Adding or changing a driver ID, speed, queue count or support level requires
  updating `g_nics[]` in `src/net/net.c`, this document, and the gate
  expectations in `scripts/hcl_probe.py` in the same change.
- A driver moves from **identify-only** to **datapath** only after its
  probe/init/TX/RX path passes `make verify-hcl` on an emulated device (or a
  documented bare-metal certification run is attached to the change).
