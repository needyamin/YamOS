# Building and Verifying

## Requirements

A Linux host (or WSL2) with `git`, `make`, `gcc`, `nasm`, `xorriso`, `mtools`,
`dosfstools`, `qemu-system-x86`, `ovmf`, `swtpm`, `tpm2-tools`, `openssl`,
`python3` (`cryptography`), `virt-firmware`, `xxd` and `curl`. The multi-arch
gate additionally needs `gcc-aarch64-linux-gnu`, `gcc-riscv64-linux-gnu`,
`qemu-system-arm` and `qemu-system-misc`. `make setup` installs these on
Debian/Ubuntu.

The repository ships a `Dockerfile` (Ubuntu 24.04 with the toolchain, OVMF
Secure Boot firmware, `swtpm`, `tpm2-tools`, `virt-firmware`, Limine and mbed TLS
3.6.2 pre-built) for reproducible CI runs:

```bash
docker build -t yamos-build:latest .
docker run --rm yamos-build:latest make verify-security
```

`verify-security` (`make verify-security`) boots the PE/COFF-signed ISO under live OVMF Secure Boot firmware
with an enrolled `PK`/`KEK`/`db` vars image (`scripts/signing/enroll_ovmf_vars.py`) and
attaches a `swtpm` TPM 2.0 device to the main QEMU boot.

## First build

```bash
make setup      # apt packages + Limine + pinned FatFs source

# mbed TLS 3.6.2 — the kernel links its static libraries
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

make iso        # build/yamkernel.iso
```

`make setup` is idempotent: each fetch is guarded by a file-existence test, so
re-running it will not re-clone Limine or re-download FatFs.

## Targets

| Target | What it does |
| --- | --- |
| `make` / `make all` | Builds the kernel ELF only — **no ISO** |
| `make iso` | Builds the bootable ISO (also builds the disk image) |
| `make run` | Boots in QEMU with a window, serial to stdio |
| `make debug` | Same, plus `-s -S` (gdbstub, stopped at reset) |
| `make run-uefi` | Boots the same ISO through OVMF instead of BIOS |
| `make run-serial` | Boots with serial going to `build/serial.log` |
| `make run-serial-only` | Headless, no window — the fastest way to iterate |
| `make verify-log` | Bounded boot, then asserts on `build/verify.log` |
| `make setup` | Installs dependencies, clones Limine, fetches FatFs |
| `make clean` | Removes `build/` |

**`make` alone does not produce a bootable image.** `build/yamkernel.elf` is
linked but there is no ISO to boot, so running QEMU directly after a plain
`make` boots whatever ISO was there before. Use `make iso` or `make run`.

## The verify gate

`make verify-log` boots the ISO under a bounded timeout with the persistent disk
attached, writes `build/verify.log`, then **asserts and exits non-zero** unless
the log contains all of:

- `Process ABI probe PASS`
- `Orphan cleanup probe PASS`
- `services started`
- `httpd: serving /status on port`
- `telnetd: listening on`
- `dhcpd: leased`
- a `TLS` line (twice)

and contains none of: `PANIC`, `Kernel EXCEPTION`, `[ FAIL ]`.

It prints a per-cue tally and `[VERIFY] PASS` at the end. A pass means the
kernel booted, the probes ran, all eight services started and the network stack
answered — it does not mean the log is free of warnings. Read
`build/verify.log` for substance.

This gate used to end in `|| true` and always succeed. It now fails, which is
the only reason it is worth running.

## Multi-arch bootstrap (AArch64 / RISC-V 64)

`make verify-arch` runs `scripts/probes/boot/multiarch_smoke_probe.py`, which compiles both bootstrap
kernels with the cross toolchains, boots each on its QEMU `virt` machine,
drives the serial shell (`arch`, `mem`, `uname`, `echo`, `ticks`, `halt`) and
checks the bring-up markers and that timer interrupts actually tick:

```bash
make verify-arch        # 27 checks, writes build/report-verify-arch.json
```

Manual build/run of the same images (equivalent to what the script does):

```bash
# AArch64: ELF + flat arm64 Image (QEMU loads the Image with a generated DTB)
aarch64-linux-gnu-gcc -ffreestanding -nostdlib -static -mgeneral-regs-only \
    -mno-outline-atomics -O2 -Wall -Wextra -Werror -Isrc/arch \
    -Wl,--build-id=none -Wl,-T,src/arch/aarch64/linker.ld \
    -o build/yamarch-aarch64.elf \
    src/arch/aarch64/start.S src/arch/aarch64/vectors.S src/arch/aarch64/arch_aarch64.c
aarch64-linux-gnu-objcopy -O binary build/yamarch-aarch64.elf build/yamarch-aarch64.img
qemu-system-aarch64 -M virt,gic-version=3 -cpu cortex-a72 -m 256M -smp 1 \
    -display none -serial stdio -monitor none -kernel build/yamarch-aarch64.img

# RISC-V 64: OpenSBI S-mode payload
riscv64-linux-gnu-gcc -march=rv64imac_zicsr -mabi=lp64 -mcmodel=medany -mno-relax \
    -ffreestanding -nostdlib -static -O2 -Wall -Wextra -Werror -Isrc/arch \
    -Wl,--build-id=none -Wl,-T,src/arch/riscv64/linker.ld \
    -o build/yamarch-riscv64.elf \
    src/arch/riscv64/start.S src/arch/riscv64/trap.S src/arch/riscv64/arch_riscv64.c
qemu-system-riscv64 -M virt -m 256M -smp 1 -display none -serial stdio \
    -monitor none -bios default -kernel build/yamarch-riscv64.elf
```

The cloud/installer/soak/HCL/multi-arch exit gate runs the full suite:

```bash
make verify-cloud-gate # = verify-installer + verify-cloud-publish + verify-soak + verify-hcl + verify-arch
make soak-24h           # full 86400s mixed-workload soak (same analyzer as verify-soak)
```

## Vendored dependencies

`third_party/` is gitignored, so every clone brings its own.

| Dependency | How it arrives | Why pinned |
| --- | --- | --- |
| mbed TLS 3.6.2 | **Manual** clone + build (above) | Not fetched by `make setup` |
| FatFs R0.16 | `make setup`, 6 files from `abbrev/fatfs@ab992fc` | Upstream `ff16.zip` ships plain R0.16 without patch 2 |
| lwIP 2.2.0 | `make setup` on the `lwip-port` branch only | Not on `main` |

FatFs is fetched by commit, not by tag or "latest", because the canonical
`elm-chan.org/fsw/ff/arc/ff16.zip` currently ships R0.16 **without** patch 2 and
would silently change `ff.c` underneath a build. The vendor `ffconf.h` and
`diskio.c` are deliberately **not** fetched — `src/fs/fatfs_port/` owns both.

Skipping the mbed TLS step fails at the **kernel link**, not at compile time,
which is a confusing error if you have not read this page.

## Version

The version string lives in exactly one place: `src/include/yamos_version.h`.

```c
#define YAMOS_NAME          "YamOS"
#define YAMOS_VERSION       "1.1.0"
#define YAMOS_ARCH          "x86_64"
#define YAMOS_MODEL         "YamGraph resource graph"
#define YAMOS_VERSION_LINE  YAMOS_NAME " v" YAMOS_VERSION
```

`main.c` (boot banner), `shell.c` (`help`, welcome, `uname`), `syscall.c`
(`SYS_UNAME`), and the initrd's `/etc/motd` all consume it. Do not hardcode a
version string anywhere else — `tools/ci/check_kernel_contracts.py` enforces
this invariant.

## The disk image

`build/yamos-fat32.disk` is a **40 MiB** FAT32 volume created by the
`$(DISK_IMG)` rule, formatted with `mkfs.fat -F 32 -s 1` when available and
`mformat -F -c 1` otherwise.

The size is load-bearing, not arbitrary: FatFs classifies a volume by cluster
count, and FAT32 needs more than 65525 clusters. See
[filesystem.md](filesystem.md#why-the-volume-is-40-mib) for the full story.
`scripts/build/verify_fat32.py` runs as part of that rule and fails the build if an
image's geometry disagrees with its own BPB.

Deleting the image is safe — it is a build artifact — but it holds the
persistent filesystem, so deleting it discards accounts, `/home`, `/var/log` and
anything installed with `ypkg`.
