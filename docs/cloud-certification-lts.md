# Cloud Hardware Certification, Hardening & LTS (`1.0.0-LTS`)

YamOS `1.0.0-LTS` (`YAMOS_VERSION`) is hardened for production cloud hypervisors, deterministic builds, continuous fuzzing/soak testing, and signed software bills of materials.

## `P11-1` — Hypervisor Runtime (`NO_HZ`, `kvm-clock`, `virtio-rng`)

- **CPUID & KVM PV detection** (`src/arch/x86_64/cpuid.h`, `src/arch/x86_64/cpuid.c`): detects `in_hypervisor`, `KVMKVMKVM` leaves (`0x40000000..0x40000100`: `has_kvm_clock`, `has_kvm_clock2`, `has_kvm_nop_iodelay`, `has_kvm_pv_eoi`, `has_kvm_clock_stable`), and `RDSEED` (`has_rdseed`).
- **Paravirtual clocksource** (`src/arch/x86_64/tsc.h`, `src/arch/x86_64/tsc.c`): implements `kvmclock_init_bsp()`, `kvmclock_init_ap()`, seq-locked `pvclock_vcpu_time_info` reads, and `CLKSRC_KVMCLOCK` with HPET/TSC fallback (`clock_kvm_active()`, `clock_hypervisor_name()`).
- **Tickless `NO_HZ` & one-shot timers** (`src/arch/x86_64/apic.h`, `src/arch/x86_64/apic.c`, `src/sched/sched.h`, `src/sched/sched.c`, `src/drivers/timer/pit.h`, `src/drivers/timer/pit.c`):
  - Uses `IA32_TSC_DEADLINE` (`0x6E0`) one-shot mode when advertised by CPUID, falling back cleanly to `lapic-oneshot` under QEMU TCG.
  - Advances PIT ticks atomically across `NO_HZ` idle sleeps (`pit_tick_advance()`, `pit_sync_ticks_at_least()`), ensures active task timers on `switch_to()` (`apic_timer_ensure_active()`), pins `init_shell_task` to CPU 0 (`src/os/bin/init.c`), and avoids busy spin-yielding in `net_coop_yield()` (`src/net/net.c`).
- **`virtio-rng` & ChaCha20 CSPRNG** (`src/drivers/crypto/virtio_rng.h`, `src/drivers/crypto/virtio_rng.c`, `src/os/dev/devfs.c`):
  - Modern (`0x1044`) and Legacy (`0x1005`) VirtIO-RNG PCI driver with NIST SP 800-90B style repetition-count and diversity health checks.
  - Mixes `virtio-rng`, `RDRAND`, `RDSEED`, and TSC entropy into the ChaCha20 CSPRNG with `devfs_rng_get_stats()` telemetry.
- **Diagnostics**: `/proc/mounts`, `/proc/hypervisor`, `/proc/timer_stats`, `/proc/entropy` (`src/os/proc/procfs.c`, `vfs_mount_list_unlocked()` in `src/fs/vfs.c`) and the `hypervisor` / `clock` shell commands (`src/kernel/shell.c`).

> **TCG vs. KVM note:** QEMU TCG does not expose `CPUID.01H:ECX.tsc-deadline` or `KVMKVMKVM`, so `make verify-p11` exercises the `lapic-oneshot` + HPET `NO_HZ` path (`ap1_hz=0.00/s`, `suppressed=104`, `vrng=160B`, `csprng=PASS`), while `tsc-deadline` and `kvm-clock` compile in and activate automatically on KVM or hardware advertising those features.

## `P11-2` — Reproducible Cloud Image Pipeline

`make cloud-images` invokes `scripts/cloud_images/build_cloud_images.py` to emit deterministic GPT + Limine BIOS/UEFI + FAT32 ESP + YamFS Part 3 images with Ed25519-signed `SHA256SUMS`:

| Target | Output Artifacts | Verified Local Boot Bus |
| --- | --- | --- |
| `ec2-nitro` | `.raw` + `monolithicSparse` `.vmdk` | `nvme` |
| `gce` | `.tar.gz` containing sparse `disk.raw` | `virtio-scsi` |
| `proxmox` | sparse `QCOW2` v3 + `.conf` | `virtio-scsi` |
| `kvm` | sparse `QCOW2` v3 + `yamos-nocloud-seed.iso` | `virtio-blk` |

External cloud account uploads (`aws ec2 import-image`, `gcloud compute images import`) require external cloud credentials and are not run in offline Docker CI.

## `P11-3` — Fuzzing & Cloud Soak Engine

- **In-guest fuzzer (`/bin/yam-fuzz`)**: `fuzz/yam_fuzz.c` fuzzes syscall argument boundaries (`copy_user_string()`, `uaccess_copy_safe` + canonical bounds in `src/cpu/syscall.c` and `src/fs/poll.c`) plus UDP, `socketpair`, and `YamFilter` packet paths (`cases=2048 net_pkts=384 crashes=0`).
- **Cloud soak harness (`/bin/cloud-soak`)**: `scripts/cloud_soak.matrix` exercises `YamGC`, `SQLite`, and `madvise` soak helpers (`yam_pal_p10_mono_us`, `yam_pal_p10_madvise_soak` in `src/os/lib/pal/yam_pal_p10.c`).
- **Bounded CI vs. 24-hour soak**: `make verify-p11` runs a bounded CI soak (`--soak-secs 8`, `CLOUD_SOAK PASS iters=126 pages=16128 max_stw_us=3163`); `make soak-24h` (`--duration 86400`) runs the full 24-hour certification profile.

## `P11-4` — `1.0.0-LTS`, Bit-for-Bit Reproducibility & Signed SBOMs

- **Release version**: `YAMOS_VERSION` set to `"1.0.0-LTS"` in `src/include/yamos_version.h`.
- **Reproducible builds** (`Makefile`, `limine.conf`, `scripts/verify_reproducible.py`, `make verify-reproducible`): pins `SOURCE_DATE_EPOCH ?= 1766400000`, `-frandom-seed`, `-fdebug-prefix-map`, FAT32 directory/VolID timestamps, and `xorriso --modification-date`.
- **Signed SBOMs** (`scripts/generate_sbom.py`, `make sbom`): generates Ed25519-signed SPDX 2.3 (`build/sbom/yamos-1.0.0-lts.spdx.json`) and CycloneDX 1.5 (`build/sbom/yamos-1.0.0-lts.cdx.json`) manifests.
- **Gate (`make verify-p11`, `scripts/p11_probe.py`)**: 10-probe end-to-end verification across clean QEMU boots.
