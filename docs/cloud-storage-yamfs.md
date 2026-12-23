# Cloud Storage Drivers (ECAM/MSI-X, VirtIO 1.2, PCIe NVMe) & Crash-Safe YamFS

The cloud storage stack moves YamOS beyond legacy 40 MiB FAT32 test disks and `disable-modern=on` VirtIO 0.9.5 devices onto native PCIe ECAM + MSI-X, Modern VirtIO 1.2 (`virtio-blk`, `virtio-net`, `virtio-scsi`), multi-queue PCIe NVMe + CRC32-verified GPT, full POSIX VFS semantics (`symlink`/`readlink`/`link`/`chmod`/`chown`/xattrs/`flock`/`fcntl`/`fsync`/`O_DIRECT`), FatFs strictly scoped to `/boot/efi`, and YamFS — a freestanding zero-GC CoW B+tree server filesystem written in Spid3r `--profile=kernel` + C.

## Key Subsystems

- **PCIe ECAM (`> 0xFF`) & MSI / MSI-X Interrupt Routing (`src/arch/x86_64/acpi.{h,c}`, `src/mem/vmm.{h,c}`, `src/arch/x86_64/{isr.asm,idt.c,apic.h,apic.c}`, `src/drivers/bus/pci.{h,c}`)**:
  - `vmm_iomap(u64 phys, usize bytes)` maps uncacheable MMIO apertures monotonically in `0xFFFFF00000000000ULL` (`PML4[480..495]`).
  - ACPI `MCFG` allocation records populate per-bus lazy ECAM mappings for `pci_read_ext_{32,16,8}`, `pci_write_ext_{32,16}`, and `pci_find_ext_capability` (`>= 0x100`), keeping `0xCF8`/`0xCFC` fallback for legacy buses.
  - IDT vectors `48..127` (`isr_msi_stub_table`) back `apic_alloc_msi_vector()`, `apic_msi_address()`, `apic_msi_data()`, `pci_msix_table_size()`, `pci_enable_msix()`, and `pci_enable_msi()`.
- **Modern VirtIO 1.2 Transport & `virtio-scsi` (`src/drivers/virtio/virtio_modern.{h,c}`, `src/drivers/block/{virtio_blk.c,virtio_scsi.h,virtio_scsi.c,block.h,block.c}`, `src/drivers/net/virtio_net.c`, `src/drivers/core/driver_manager.c`)**:
  - Shared capability parser (`VIRTIO_PCI_CAP_{COMMON,NOTIFY,ISR,DEVICE}_CFG`) with 64-bit feature negotiation and per-queue MSI-X routing.
  - Ported `virtio_blk` and `virtio_net` (`12`-byte `VNET_HDR_LEN_MODERN` when modern is active, keeping legacy fallback) and added `virtio_scsi` (`BLOCK_DEVICE_SCSI`, `LOCK_RANK_VSCSI = 91`) while removing `,disable-modern=on` across `Makefile` and verification scripts.
- **Multi-Queue PCIe NVMe & CRC32 GPT Scanner (`src/drivers/block/nvme.{h,c}`, `src/drivers/block/gpt.{h,c}`)**:
  - Per-CPU NVMe queues (`percpu_current_id() % io_queue_count`, `LOCK_RANK_NVME = 91`), PRP1/PRP2/PRP-list DMA, Read/Write/Flush/DSM-TRIM (`block_trim_fn`), and Admin + I/O MSI-X completion handling.
  - Protective-MBR + IEEE 802.3 CRC32 header and partition-array verification (`gpt_scan_device`, primary + backup fallback, ESP / YamFS / Linux / Basic Data GUID classification).
- **Full POSIX VFS & Strict `/boot/efi` ESP Scoping (`src/fs/vfs.{h,c}`, `src/fs/fatfs_port/{diskio.c,fatfs.c}`, `src/cpu/syscall.c`, `src/kernel/api/syscall.h`, `src/os/lib/{libyam/syscall.h,libc/fcntl.h,libc/unistd.h,libc/sys/stat.h,libc/posix.c}`)**:
  - Syscalls `109..122` (`SYS_SYMLINK`, `SYS_READLINK`, `SYS_LINK`, `SYS_CHMOD`, `SYS_CHOWN`, `SYS_FSYNC`, `SYS_FDATASYNC`, `SYS_FLOCK`, `SYS_LSTAT`, `SYS_SETXATTR`, `SYS_GETXATTR`, `SYS_LISTXATTR`, `SYS_REMOVEXATTR`, `SYS_YAMFS_CTL`) plus `fcntl(F_GETLK/F_SETLK/F_SETLKW)` with separate `flock`/`fcntl` advisory namespaces released automatically on `vfs_file_release()`.
  - FatFs is restricted strictly to the GPT EFI System Partition mounted at `/boot/efi`, while GPT YamFS promotes `/home`, `/var`, `/usr/local`, and `/etc/yamos` to persistent POSIX storage (retaining legacy MBR/FAT32 compatibility only for small P0–P5 test disks without GPT ESP/YamFS).
- **YamFS CoW B+Tree Engine (`src/kernel/yamfs_engine.matrix`, `src/fs/yamfs/yamfs.{h,c}`, `src/kernel/shell.c`, `src/lib/spinlock.h`)**:
  - Freestanding `--profile=kernel` Spid3r module (`yamfs_k_crc32c`, `yamfs_k_name_hash`, `yamfs_k_superblock_{seal,verify}`, `yamfs_k_pick_superblock`, `yamfs_k_block_{seal,verify}`, `yamfs_k_key_cmp`, `yamfs_k_lz4_{compress,decompress}`), verified zero SSE/AVX/GC/red-zone.
  - Alternating dual CRC32C superblocks, triple-bitmap (`live_bmp`/`pre_tx_bmp`/`snap_pin_bmp`) CoW allocation with double FLUSH barriers, `O(1)` subvolume snapshots/clones/rollback (`yamfs` shell CLI), `yamfs_scrub()`, `>16 TiB` sparse files, inline LZ4 compression, `O_DIRECT` WAL barriers, and SMP TLB shootdown servicing in `spinlock.h` wait loops.

## Verification Summary (`make verify-p6`)

Executed via [scripts/p6_probe.py](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/scripts/p6_probe.py) and [src/os/apps/p6_storage_test.c](file:///c:/Users/needyamin/OneDrive/Desktop/YamOS/src/os/apps/p6_storage_test.c) under `-Wall -Wextra -Werror -DYAM_LOCKDEP`:

- **`p6_pcie_ecam_msix`**: `passed=True (ecam=True nvme_msix=True vscsi_msix=True vblk_modern=True)` on `q35 -smp 4` with simultaneous NVMe, VirtIO-SCSI, and Modern VirtIO-blk.
- **`p6_virtio12_nontransitional`**: `passed=True (vblk12=True vscsi12=True vnet12=True)` with `*-pci-non-transitional` (zero legacy IO BAR0).
- **`p6_nvme_gpt_fatfs_scope`**: `passed=True (gpt=True esp_efi=True yamfs_home=True scsi_mkfs=True)` confirming GPT CRC32 validation, `/boot/efi` FatFs isolation, YamFS `/home`/`/var`/`/usr/local`/`/etc/yamos` promotion, and `yamfs mkfs sd0`.
- **`p6_posix_yamfs_suite`**: `passed=True (P6_STORAGE PASS posix=ok sparse_17t=ok lz4_saved=632243 snap_us=11957 clone_us=16497 cow=ok crc_bitflip=caught)` covering symlinks, hardlinks, `chmod`/`chown`/`lstat`, xattrs, `flock`/`fcntl`, `17 TiB` sparse offset readback, inline LZ4, `O_DIRECT` + `fdatasync`, snapshot/clone CoW isolation, and deliberate sector bit-flip CRC32C rejection.
- **`p6_sigkill_crash_gate`**: `passed=True (nvme: yam@kernel ~ % P6_CRASH_VERIFY PASS files=6 scrub_blks=62 errors=0 rollback=ok us=190526 | vscsi: yam@kernel ~ % P6_CRASH_VERIFY PASS files=6 scrub_blks=75 errors=0 rollback=ok us=190754)` across repeated mid-write QEMU `SIGKILL` crashes on both NVMe and VirtIO-SCSI YamFS volumes (`5/5` passed in `165.9s`).
