# Filesystem

Two things live here: a VFS that composes several filesystems into one tree, and
the FatFs port that provides the only persistent one.

## The VFS

`src/fs/vfs.c` owns a fixed mount table and dispatches every operation on the
`fs_type_e` of the mount the path resolves to:

| Type | Backing | Where it appears |
| --- | --- | --- |
| `FS_INITRD` | Modules embedded in the ISO | `/` |
| `FS_RAMFS` | Heap | `/tmp`, `/var`, `/usr/local`, `/opt`, `/home`, `/mnt` |
| `FS_DEVFS` | Device registry | `/dev` |
| `FS_PROCFS` | Live kernel state | `/proc` |
| `FS_FAT32` | FatFs on a block device | `/mnt/vd0`, then promoted |

### Subtree aliases — the part that is easy to get wrong

`/home`, `/var`, `/usr/local` and `/etc/yamos` are **not** four filesystems.
They are four aliases onto one FAT32 volume, each with its own root directory:

```c
typedef struct {
    char        mount_point[64];
    char        root_dir[64];   /* "" = volume root, else "<vol>/<path>" */
    fs_type_e   type;
    void       *priv;           /* fatfs_vol_t* */
    ...
} vfs_mount_t;
```

`vfs_find_mount(path, &rel, relbuf, cap)` resolves an absolute path to the
owning mount and rewrites it relative to that mount's `root_dir`.

**Without `root_dir`, every alias resolves to the volume root.** That is not a
cosmetic bug: `ls /home` would list `passwd`, `hostname` and `services.conf`
from `/etc/yamos`, because they are all the same directory. Every alias must
carry a `root_dir`.

### `sys_readdir` needs a branch per filesystem

`sys_readdir()` switches on the mount type: `initrd_readdir_index()` for
`FS_INITRD`, a ramfs walk for `FS_RAMFS`, `fatfs_readdir()` for `FS_FAT32`. A
missing branch does not error — `ls` simply reports the directory as **empty**,
which is the most misleading possible failure mode.

## The FatFs port

`src/fs/fatfs_port/` wraps ChaN's FatFs R0.16 (patch 2). The hand-written
`src/fs/fat32.c` that used to live here is gone; the port deliberately keeps the
old call shapes under new names (`fat32_*` → `fatfs_*`) so `vfs.c` changed only
names.

| File | Role |
| --- | --- |
| `fatfs.c` | Adapter: maps `/etc/yamos/passwd` → `0:/etc/yamos/passwd` |
| `fatfs.h` | `fatfs_vol_t`, `fatfs_fileinfo_t`, the public API |
| `diskio.c` | `disk_read`/`disk_write`/`disk_ioctl`/`get_fattime`, plus `ff_memalloc`/`ff_memfree` |
| `ffconf.h` | The authoritative FatFs configuration |

The vendor `ffconf.h` and `diskio.c` are **not** fetched into `third_party` — the
port owns both. If a vendor copy ever appears next to `ff.h`, it wins, because
`ff.h` does `#include "ffconf.h"` with quotes.

### Three non-obvious details

**`fatfs.h` `#undef`s `FS_FAT12`, `FS_FAT16`, `FS_FAT32`, `FS_EXFAT`.** `ff.h`
defines those as object-like macros. `vfs.c` has an `fs_type_e` enum whose
constants are also called `FS_FAT32` — left alone, the macro rewrites the enum
constant, and breaks the enum declaration itself, in any translation unit that
sees both headers. FatFs only needs those names inside `ff.c`, which never
includes `vfs.h`.

**Long filenames use the kernel heap.** `FF_USE_LFN 3` means FatFs allocates its
name buffer with `ff_memalloc`/`ff_memfree`, which `diskio.c` maps onto
`kmalloc`/`kfree`. LFN is proven, not assumed: creating a 29-character account
name and reading the image back with `mtools` shows

```
AVERYL~1     <DIR>     averylongusernamethatneedslfn
```

i.e. the 8.3 short name plus the LFN directory entry, as the spec requires.

**stat's inode is a hash, not a cluster.** FatFs R0.16 dropped `FILINFO.fclust`,
so `fatfs_lookup()` reports an FNV-1a hash of the absolute path as the inode. It
is stable for a path and distinct between paths, which is what the VFS uses it
for — it is **not** a cluster number, and two different paths can collide in
principle.

### Why the volume is 40 MiB

This is the trap that produced a silent `FR_NO_FILESYSTEM` (13) and made the
entire filesystem disappear.

**FatFs picks the FAT sub-type from the cluster count, not from
`BS_FilSysType32`.** A volume needs **more than 65525 clusters** to be FAT32.
The original 32 MiB image, formatted `-F 32`, has only **64496** clusters:

```
nclst = 64496  <=  MAX_FAT16 (65525)   → FatFs decides this is FAT16
if (fs->n_rootdir == 0) return FR_NO_FILESYSTEM;   ← BPB_RootEntCnt is 0 on FAT32
```

Windows, Linux and the old `fat32.c` all identify FAT32 by `BPB_FATSz16 == 0`,
so the image looked fine everywhere except FatFs. The VBR itself was textbook
valid — jump byte `0xEB`, signature `0xAA55`, `bps=0x0200`, `spc=1`,
`rsvd=32`, `nfat=2`, `rootent=0`, `"FAT32   "` at offset 82 — which is why the
boot sector looked innocent.

The fix is a 40 MiB image with **512-byte clusters pinned** (`-s 1` for
`mkfs.fat`, `-c 1` for `mformat`) → **80628 clusters**. Pinning matters: mtools
otherwise chooses 2-sector clusters at 128 MiB, which drops back into FAT16
territory.

`scripts/build/verify_fat32.py` now runs as part of the `$(DISK_IMG)` rule and fails
the build if an image's cluster count disagrees with its own BPB. It was
verified against the old 32 MiB image, which it rejects:

```
NOT FAT32 -- nclst=64496 ... only 64496 clusters, FAT32 needs > 65525
```

### Directory creation

`fatfs_mkdir()` refuses a path with an empty name component. An empty 8.3 name
writes eleven spaces into the parent directory entry and **corrupts it** — this
once broke `useradd`'s home directory creation in a way that only showed up on
the next boot.

## ELF loading

`src/fs/elf.c` loads ring-3 programs. Anything the shell does not recognise as a
builtin is resolved against a fixed search path and run in the foreground:

```
/bin  /usr/local/bin  /opt/yamos/apps  /opt/yamos/packages  /home/root/bin
```

`elf_spawn_resolved_argv_envp()` maps the program headers, builds a user stack
with guards, pushes `argc`/`argv`/`envp`, and transitions through
`enter_user.asm`. `sched_waitpid()` blocks the caller until the child exits, so
an installed package runs synchronously from the shell.

## initrd

`src/fs/initrd.c` exposes the modules Limine embedded in the ISO as a
read-only filesystem at `/`, with 16 entries including `/etc/passwd`, `/etc/motd`
and `/etc/fstab`. It is the fallback view of `/etc` before the FAT32 volume is
promoted over `/etc/yamos`.

## Block cache

`src/fs/bcache.c` caches sectors for block devices. The FAT32 mount writes
through it, which is why `vfs_flush_block_mount()` exists — anything that
changes the volume and needs durability calls it.

## Files

| File | Role |
| --- | --- |
| `src/fs/vfs.c` / `vfs.h` | Mount table, path resolution, subtree aliases, syscalls |
| `src/fs/fatfs_port/*` | FatFs adapter (see above) |
| `src/fs/elf.c` | ELF64 loader, user stack, spawn |
| `src/fs/initrd.c` | Boot modules as a read-only filesystem |
| `src/fs/bcache.c` | Block cache |
| `src/fs/poll.c` | `poll`/`select` over file descriptors |
