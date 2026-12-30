# YamOS 1.1 — VMware Guest Integration & Boot Experience (Phase 2)

This document covers what Phase 2 implements, how it is verified without an ESXi
host in CI, and which parts are deliberately out of scope.

## 1. What ships

| Component | Where | Purpose |
| --- | --- | --- |
| `vmxnet3` NIC driver | `src/drivers/net/vmxnet3.{c,h}` | VMware paravirtual NIC (PCI `15ad:07b0`) behind the `net_interface_t` seam |
| VMware backdoor transport | `src/drivers/vmware/backdoor.{c,h}` | Bounded kernel access to I/O port `0x5658` (magic `0x564D5868`) |
| `SYS_GUEST_CTL` | `src/kernel/api/syscall.h`, `src/cpu/syscall.c` | Narrow syscall surface for the guest agent (ops listed below) |
| `yamguestd` | `src/os/apps/yamguestd.matrix` | Ring-3 Spid3r guest agent (`YAM_PROFILE_GUEST` + `YAM_SECCOMP_PROFILE_GUEST`) |
| Boot splash | `src/drivers/video/splash.{c,h}` | Framebuffer logo + `kernel → init → services ready` progress, ESC to skip |
| First-boot banner | `src/os/bin/init.c`, `src/lib/qr.{c,h}` | Hostname, IP, dashboard URL and a QR code to `http://<ip>/admin` |
| Probe helper | `src/os/apps/vmware_probe.matrix` | `/bin/vmware-probe`: backdoor probe + verify-only mock-host control |
| Gate | `scripts/probes/boot/vmware_probe.py` → `make verify-vmware` | Boots QEMU with `-device vmxnet3` and asserts every item below |

### 1.1 vmxnet3

- Probe order in `src/net/net.c`: `virtio-net` → `vmxnet3` → `ena` → `gvnic` →
  `e1000` → `igb` → `ixgbe` → `ice`; the first matching PCI device binds.
- Polled single-queue datapath (1 TX + 1 RX queue, 64-entry rings, 2 KiB RX
  buffers). All 25 interrupt lines are masked; completions are drained from
  `poll()` / `send()`.
- BAR0 = PT registers (`IMR`, `TXPROD`, `RXPROD`, `RXPROD2`), BAR1 = VD
  registers (`VRRS`, `UVRS`, `DSAL`, `DSAH`, `CMD`, `MACL`, `MACH`).
- Fills `g_net_iface` (`name="vmxnet3"`, `send`, `poll`, `link_up`, `stats`,
  `status_word`) and registers a `net_if_t` like the other NICs.
- QEMU 8.2 does not implement `UPDATE_RX_MODE` (`0xCAFE0003`) and logs it to
  stderr; the shared `rxFilterConf` already carries the unicast/broadcast/promisc
  mode, and the command is kept for real ESXi compatibility.

### 1.2 VMware backdoor transport (bounded)

The kernel driver talks to I/O port `0x5658` with magic `0x564D5868` using the
standard `EAX=magic, ECX=command, EDX=port` register ABI. Only three commands
are implemented, and there is **no arbitrary command execution path**:

| Command | Number | Use |
| --- | --- | --- |
| `GETVERSION` | 10 | hypervisor presence + version (`EBX == 0x564D5868`) |
| `GETTIMEFULL` | 46 | host wall clock: seconds `(ESI<<32)\|EDX`, usec `EBX`, success = `EAX` still magic |
| `MESSAGE` | 30 | GuestRPC/RPCI (`0x49435052` `'RPCI'`) message channel: open/send/recv/close |

Guestinfo requests are built in the kernel and restricted by an allow-list:

- `info-get <key>`: only keys starting with `guestinfo.` (≤ 47 bytes,
  `[A-Za-z0-9._-]`) — used for `guestinfo.yamos.hostname` at boot and for
  polling `guestinfo.yamos.power`.
- `info-set <key> <value>`: only `guestinfo.ip`, `guestinfo.hostname`,
  `guestinfo.os`, `guestinfo.yamos.version`, `guestinfo.yamos.tools`. Values
  are printable ASCII only (no control characters, no leading/trailing spaces,
  ≤ 191 bytes). Secrets cannot be published through this path (threat model
  T-12), and `guestinfo.yamos.*` config is parsed as data only — it is never
  shell-evaluated (T-11).

`SYS_GUEST_CTL` (syscall 169, mirrored in `src/os/lib/libyam/syscall.h`) exposes:

| Op | Meaning |
| --- | --- |
| `YAM_GUEST_OP_PROBE` | backdoor version or `-ENODEV` |
| `YAM_GUEST_OP_INFO_GET` / `INFO_SET` | allow-listed guestinfo bridge |
| `YAM_GUEST_OP_HOST_TIME` | host wall clock via `GETTIMEFULL` |
| `YAM_GUEST_OP_HOST_REQ` | ACPI power-button request bitmask |
| `YAM_GUEST_OP_POWER` | audited clean shutdown (1) or reboot (2) |
| `YAM_GUEST_OP_CLOCK_SET` | step the realtime offset from host time |
| `YAM_GUEST_OP_MOCK` | verify-only mock host (requires root + `YAM_CAP_PROC` write + one-way boot lock via `/etc/yamos/vmware-mock.enable`, `/mnt/vd0/vmware-mock.enable`, or `/vmware-mock.enable`) |

`YAM_PROFILE_GUEST` grants only VFS + IPC (no NET, no MMIO, no SHADOW) and
`YAM_SECCOMP_PROFILE_GUEST` adds only `SYS_GUEST_CTL` to the base runtime
surface; port I/O, MMIO, PCI config and `NET_CTL`/`SETUID` are denied or lethal.
The mock ops are refused for `yamguestd` because its profile lacks
`YAM_CAP_PROC` write.

### 1.3 yamguestd

`/bin/yamguestd` is a Ring-3 Spid3r daemon started by PID 1 as service
`yamguestd` (no network listener). On non-VMware machines the kernel probe
fails and the service stays idle. When the backdoor answers it:

- audits `GUEST_AGENT_START backdoor=0x…` and prints it to the console;
- reads optional `guestinfo.yamos.hostname` (validated `[a-z0-9-]{1,63}`) and
  writes `/etc/yamos/hostname` — data only, never executed;
- syncs the wall clock from `GETTIMEFULL` when the delta exceeds 1.5 s and
  audits `GUEST_TIMESYNC delta_ms=…`;
- publishes (once a DHCP address exists) `guestinfo.ip`,
  `guestinfo.hostname`, `guestinfo.os`, `guestinfo.yamos.version` and
  `guestinfo.yamos.tools=running`, auditing each `GUESTINFO_SET key=… value=…`;
- polls `guestinfo.yamos.power` (`shutdown` / `reboot`) and the ACPI power
  button. A request audits `GUEST_SHUTDOWN_REQ action=…` and performs a clean
  ordered service shutdown, filesystem sync and ACPI S5 / clean reset through
  the kernel (`[VMWARE] host power request: … (clean)`).

### 1.4 Boot experience

- **Splash** (`splash_show()` after YamBoot): framebuffer gradient, brand mark,
  `YamOS` title, version and a 3-stage progress bar (`kernel` → `init` →
  `services ready`). Press **ESC** (or Enter) to skip; it also auto-dismisses
  after 20 s or when PID 1 reports services ready. While active the framebuffer
  text console is disabled, so serial logs and probe output are completely
  unchanged. Headless boots (no GOP framebuffer) are a no-op.
- **First-boot banner**: on the first boot of an installation (marker
  `/var/lib/yamos/firstboot.done`) a styled console welcome shows the hostname,
  IP address, `http://<ip>/admin` and an ASCII QR code for that URL (matching
  kernel `httpd` on port 80). The QR encoder (`src/lib/qr.c`) is byte-mode
  ECC-L versions 1–4, mask 0, and is covered by a known-answer self-test at
  boot and by the gate's extraction check against the expected 25×25 matrix for
  `http://10.0.2.15/admin`.

## 2. Storage & firmware coverage

| Controller | Driver | Install + boot validation |
| --- | --- | --- |
| SATA AHCI (q35 ICH9 AHCI) | `src/drivers/block/ahci.c` | **Verified** by `verify-vmware`: unattended install to `ahci0`, then BIOS (Limine) and UEFI (OVMF) boot with signed modules + YamFS mount |
| NVMe | `src/drivers/block/nvme.c` | Supported by the kernel block layer; not exercised by the Phase 2 gate |
| LSI Logic SAS (`mptsas1068` / `mptsas`) | none | **Not supported** — no driver in this release; VMware guests configured with LSI Logic SAS will not see a disk |
| PVSCSI (`pvscsi`) | none | **Not supported** (planned follow-up; listed as "if feasible" in the plan) |

For a VMware VM use a **SATA AHCI** or **NVMe** virtual disk controller with
the existing GPT + Limine BIOS/UEFI install path. The installer probe's BIOS
and UEFI checks continue to cover virtio-blk.

## 3. Real ESXi caveats

CI cannot run ESXi, and QEMU is not a VMware hypervisor. The gate is honest
about what is and is not exercised:

- **QEMU `vmport` implements only** `GETVERSION` (10), `GETRAMSIZE` (14),
  `GETBIOSUUID` (19), `GETHZ` (45) and `GET_VCPU_INFO` (68). It does **not**
  implement `MESSAGE`/RPCI (`info-get`/`info-set`) or `GETTIMEFULL`. On plain
  QEMU the agent therefore logs `GUESTINFO_SKIP rc=-19` (once) and
  `TIMESYNC_SKIP host_time=-95` after the real `GETVERSION` probe succeeds.
- **Verify-only mock host**: to exercise the guestinfo, time-sync and shutdown
  paths end to end, the kernel contains a mock RPCI host that is disabled by
  default and can only be enabled through `YAM_GUEST_OP_MOCK` (root +
  `YAM_CAP_PROC` write) — i.e. by the `/bin/vmware-probe` test helper, never by
  `yamguestd`. Every activation logs `[VMWARE] mock host enabled
  (verify-vmware test harness)`. On real ESXi the same daemon code reaches the
  real RPCI/GETTIMEFULL commands through port `0x5658`.
- **Host-initiated "Shut Down Guest"** through VMware Tools' toolbox RPC
  channel is not implemented (no open-vm-tools parity). Shutdown/reboot
  requests are honoured via the ACPI power button (QEMU `system_powerdown`,
  ESXi power button) and the documented `guestinfo.yamos.power` control key.
- **Not implemented** (non-goals): clipboard, drag-and-drop, HGFS shared
  folders, memory ballooning, VMCI/vsock, automatic VMware Tools upgrade.
- **Real ESXi** was not part of this CI run. Treat vmxnet3 traffic, RPCI
  `info-set`/`info-get`, `GETTIMEFULL` and ACPI S5 on ESXi as design-verified
  against the open-vm-tools ABI and QEMU-mock-verified, not hardware-certified.

## 4. Verification

```sh
make verify-vmware
```

runs `scripts/probes/boot/vmware_probe.py`, which boots QEMU with `-device vmxnet3` and
asserts: vmxnet3 bind/link/DHCP; live backdoor `GETVERSION`; `yamguestd`
confinement and start; guestinfo publish of exactly the five allow-listed keys
(host-side view); host time sync; clean shutdown and reboot; first-boot banner
and QR known-answer; splash static invariants and boot-log integrity; AHCI
SATA install + BIOS/UEFI boot; docs and static security checks.

The Phase 2 gate also requires `make verify-log` and `make verify-installer` to
keep passing.

## 5. Reproducible VMware OVA (`make vmware-ova`)

```sh
make vmware-ova
```

runs `scripts/release/build_vmware_ova.py` and writes `build/yamos-1.1.0-vmware.ova`
with strict OVF 1.0 tar member order (`.ovf`, `.mf`, `.vmdk`), a `VmxNet3`
NIC, a `vmware.sata.ahci` SATA controller, deterministic `SOURCE_DATE_EPOCH`
metadata, a `streamOptimized` VMDK converted via `qemu-img`, and a SHA-256
`.mf` manifest covering both `.ovf` and `.vmdk`.
