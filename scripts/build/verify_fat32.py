#!/usr/bin/env python3
"""Assert that a disk image is a *genuine* FAT32 volume.

Why this exists: `mkfs.fat -F 32` and `mformat -F` will both happily stamp a
FAT32-looking BPB (BS_FilSysType32 == "FAT32   ", BPB_FATSz16 == 0,
BPB_RootEntCnt == 0) onto a volume that has fewer than the 65525 clusters the
FAT32 specification requires.  Windows, Linux and the old hand-written
fat32.c all identify FAT32 by BPB_FATSz16 == 0, so such an image looks fine
everywhere except in FatFs, which classifies the volume by cluster count and
then rejects the FAT16-shaped result because BPB_RootEntCnt is 0.

That mismatch produced a silent `f_mount` failure with FR_NO_FILESYSTEM (13),
so the build now refuses to ship an image whose geometry does not agree with
its own BPB.

Usage: verify_fat32.py IMAGE [IMAGE...]
Exit 0 if every image is a real FAT32, 1 otherwise.
"""

import struct
import sys

FAT32_MIN_CLUSTERS = 65525  # FAT32 spec lower bound


def check(path):
    """Return (ok, message) for one image."""
    with open(path, "rb") as fh:
        bs = fh.read(512)

    if len(bs) < 512:
        return False, "short read (not a 512-byte boot sector)"

    if bs[510] != 0x55 or bs[511] != 0xAA:
        return False, "missing 0xAA55 boot signature"

    if bs[0] not in (0xEB, 0xE9, 0xE8):
        return False, "invalid jump byte 0x%02X" % bs[0]

    byts_per_sec, sec_per_clus, rsvd, n_fats, root_ent = struct.unpack_from(
        "<HBHBH", bs, 11
    )
    tot_sec16 = struct.unpack_from("<H", bs, 19)[0]
    fat_sz16 = struct.unpack_from("<H", bs, 22)[0]
    tot_sec32 = struct.unpack_from("<I", bs, 32)[0]
    fat_sz32 = struct.unpack_from("<I", bs, 36)[0]
    fs_ver32 = struct.unpack_from("<H", bs, 42)[0]
    fstype32 = bs[82:90]

    if byts_per_sec == 0 or byts_per_sec & (byts_per_sec - 1):
        return False, "BPB_BytsPerSec=%d is not a power of two" % byts_per_sec
    if sec_per_clus == 0 or sec_per_clus & (sec_per_clus - 1):
        return False, "BPB_SecPerClus=%d is not a power of two" % sec_per_clus

    fat_sz = fat_sz16 or fat_sz32
    tot_sec = tot_sec16 or tot_sec32
    if fat_sz == 0:
        return False, "BPB_FATSz is zero"
    if tot_sec == 0:
        return False, "BPB_TotSec is zero"

    dir_secs = root_ent * 32 // byts_per_sec
    sysect = rsvd + n_fats * fat_sz + dir_secs
    if tot_sec <= sysect:
        return False, "volume (%d sectors) smaller than its metadata (%d)" % (
            tot_sec,
            sysect,
        )
    n_clusters = (tot_sec - sysect) // sec_per_clus

    detail = "nclst=%d spc=%d nfat=%d rsvd=%d rootent=%d fat=%d" % (
        n_clusters,
        sec_per_clus,
        n_fats,
        rsvd,
        root_ent,
        fat_sz,
    )

    # FatFs decides the sub-type from the cluster count alone, so a volume
    # with <= 65525 clusters is FAT16 no matter what the BPB claims.
    if n_clusters <= FAT32_MIN_CLUSTERS:
        return False, (
            "%s: only %d clusters, FAT32 needs > %d "
            "(FAT16 by cluster count, so FatFs will reject the "
            "rootent==0 BPB) -- grow the image" % (detail, n_clusters, FAT32_MIN_CLUSTERS)
        )

    if fstype32 != b"FAT32   ":
        return False, "%s: BS_FilSysType32=%r, expected b'FAT32   '" % (
            detail,
            fstype32,
        )
    if fat_sz16 != 0:
        return False, "%s: BPB_FATSz16=%d must be 0 on FAT32" % (detail, fat_sz16)
    if root_ent != 0:
        return False, "%s: BPB_RootEntCnt=%d must be 0 on FAT32" % (detail, root_ent)
    if fs_ver32 != 0:
        return False, "%s: BPB_FSVer32=0x%04X must be 0" % (detail, fs_ver32)

    return True, "FAT32 OK (%s)" % detail


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: verify_fat32.py IMAGE [IMAGE...]\n")
        return 2

    failed = False
    for path in argv[1:]:
        try:
            ok, msg = check(path)
        except OSError as exc:
            ok, msg = False, "cannot read: %s" % exc
        if ok:
            print("[DISK] %s: %s" % (path, msg))
        else:
            sys.stderr.write("[DISK] %s: NOT FAT32 -- %s\n" % (path, msg))
            failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
