# Building and Verifying

## Requirements

A Linux host (or WSL2) with `git`, `make`, `gcc`, `nasm`, `xorriso`, `mtools`,
`qemu-system-x86`, `ovmf`, `xxd`, `curl` and `python3`. `make setup` installs
these on Debian/Ubuntu.

There is no Dockerfile in this repository. If you build in a container, bring
your own image with that tool list — the build assumes no host state beyond the
packages above.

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
#define YAMOS_VERSION       "0.6.0-server"
#define YAMOS_ARCH          "x86_64"
#define YAMOS_MODEL         "YamGraph resource graph"
#define YAMOS_VERSION_LINE  YAMOS_NAME " v" YAMOS_VERSION
```

`main.c` (boot banner), `shell.c` (`help`, welcome, `uname`) and the initrd's
`/etc/motd` all consume it. Do not hardcode a version string anywhere else —
that is how the tree ended up printing a stale `v0.3.0` on every boot once
already.

## The disk image

`build/yamos-fat32.disk` is a **40 MiB** FAT32 volume created by the
`$(DISK_IMG)` rule, formatted with `mkfs.fat -F 32 -s 1` when available and
`mformat -F -c 1` otherwise.

The size is load-bearing, not arbitrary: FatFs classifies a volume by cluster
count, and FAT32 needs more than 65525 clusters. See
[filesystem.md](filesystem.md#why-the-volume-is-40-mib) for the full story.
`scripts/verify_fat32.py` runs as part of that rule and fails the build if an
image's geometry disagrees with its own BPB.

Deleting the image is safe — it is a build artifact — but it holds the
persistent filesystem, so deleting it discards accounts, `/home`, `/var/log` and
anything installed with `ypkg`.
