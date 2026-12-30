#!/usr/bin/env python3
"""YamOS 1.0-LTS Reproducible Cloud Image Builder (AWS EC2, GCE, Proxmox, KVM)."""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign, ed25519_verify

SECTOR_SIZE = 512
CLUSTER_64K = 65536

GUID_ESP = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
GUID_BIOS_BOOT = bytes.fromhex("4861682149646f6e744e656564454649")
GUID_YAMFS = bytes.fromhex("464d4159005300408000000000000001")

PROVIDERS = [
    {
        "id": "ec2-nitro",
        "label": "AWS EC2 (Nitro ENA + NVMe)",
        "net_driver": "aws-ena",
        "blk_driver": "nvme",
        "metadata": "ec2-imdsv2",
        "imds_url": "http://169.254.169.254",
        "disk_mib": 320,
        "formats": ["raw", "vmdk"],
    },
    {
        "id": "gce",
        "label": "Google Cloud Compute Engine (gVNIC + VirtIO-SCSI)",
        "net_driver": "gcp-gvnic",
        "blk_driver": "virtio-scsi",
        "metadata": "gce",
        "imds_url": "http://169.254.169.254/computeMetadata/v1",
        "disk_mib": 1024,
        "formats": ["tar.gz"],
    },
    {
        "id": "proxmox",
        "label": "Proxmox VE (VirtIO-SCSI + VirtIO-Net + NoCloud)",
        "net_driver": "virtio-net",
        "blk_driver": "virtio-scsi",
        "metadata": "nocloud",
        "imds_url": "cdrom://cidata",
        "disk_mib": 320,
        "formats": ["qcow2"],
    },
    {
        "id": "kvm",
        "label": "KVM VPS (VirtIO-Blk + VirtIO-Net + NoCloud)",
        "net_driver": "virtio-net",
        "blk_driver": "virtio-blk",
        "metadata": "nocloud",
        "imds_url": "cdrom://cidata",
        "disk_mib": 320,
        "formats": ["qcow2"],
    },
]

ARCH_PROVIDERS = {
    "aarch64": [
        {
            "id": "aws-graviton-aarch64",
            "arch": "aarch64",
            "label": "AWS Graviton (AArch64 GICv3 + VirtIO + NoCloud)",
            "net_driver": "virtio-net",
            "blk_driver": "virtio-blk",
            "metadata": "ec2-imdsv2",
            "imds_url": "http://169.254.169.254",
            "disk_mib": 128,
            "formats": ["raw", "qcow2", "iso"],
        },
        {
            "id": "ampere-altra-aarch64",
            "arch": "aarch64",
            "label": "Ampere Altra (AArch64 GICv3 + PCIe + NoCloud)",
            "net_driver": "virtio-net",
            "blk_driver": "virtio-blk",
            "metadata": "nocloud",
            "imds_url": "cdrom://cidata",
            "disk_mib": 128,
            "formats": ["qcow2"],
        },
    ],
    "riscv64": [
        {
            "id": "sifive-riscv64",
            "arch": "riscv64",
            "label": "SiFive / QEMU virt (RISC-V 64 OpenSBI + Sv48 + PLIC)",
            "net_driver": "virtio-net",
            "blk_driver": "virtio-blk",
            "metadata": "nocloud",
            "imds_url": "cdrom://cidata",
            "disk_mib": 128,
            "formats": ["qcow2", "iso"],
        },
    ],
}


def det_guid(tag: str) -> bytes:
    return bytearray_set_uuid_v4_bits(hashlib.sha256(tag.encode("utf-8")).digest()[:16])


def bytearray_set_uuid_v4_bits(raw: bytes) -> bytes:
    b = bytearray(raw)
    b[7] = (b[7] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return bytes(b)


def dos_date_time(epoch: int) -> tuple[int, int]:
    dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
    yr = max(1980, min(2107, dt.year))
    d = ((yr - 1980) << 9) | (dt.month << 5) | dt.day
    t = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return d, t


def normalize_fat32_tree(esp_path: str, epoch: int) -> None:
    """Pin FAT32 volume serial & directory timestamps for reproducible builds."""
    d_dos, t_dos = dos_date_time(epoch)
    with open(esp_path, "r+b") as f:
        bs = bytearray(f.read(SECTOR_SIZE))
        bps = struct.unpack_from("<H", bs, 11)[0]
        spc = bs[13]
        res_secs = struct.unpack_from("<H", bs, 14)[0]
        num_fats = bs[16]
        fatsz32 = struct.unpack_from("<I", bs, 36)[0]
        root_clus = struct.unpack_from("<I", bs, 44)[0]

        # Deterministic BS_VolID (offset 67)
        struct.pack_into("<I", bs, 67, 0x59414D31)
        f.seek(0)
        f.write(bs)
        # Keep backup boot sector 6 synchronized if present
        f.seek(6 * bps)
        f.write(bs)

        fat_start = res_secs * bps
        data_start = (res_secs + num_fats * fatsz32) * bps
        clus_bytes = spc * bps

        f.seek(fat_start)
        fat_raw = f.read(fatsz32 * bps)
        fat = struct.unpack(f"<{len(fat_raw) // 4}I", fat_raw)

        visited = set()

        def norm_dir(start_cluster: int) -> None:
            c = start_cluster
            subdirs = []
            while 2 <= c < len(fat) and c < 0x0FFFFFF8 and c not in visited:
                visited.add(c)
                off = data_start + (c - 2) * clus_bytes
                f.seek(off)
                buf = bytearray(f.read(clus_bytes))
                for e in range(0, clus_bytes, 32):
                    attr = buf[e + 11]
                    first = buf[e]
                    if first == 0x00:
                        break
                    if first == 0xE5 or attr == 0x0F:
                        continue
                    buf[e + 13] = 0
                    struct.pack_into("<HH", buf, e + 14, t_dos, d_dos)
                    struct.pack_into("<H", buf, e + 18, d_dos)
                    struct.pack_into("<HH", buf, e + 22, t_dos, d_dos)
                    if attr & 0x10:
                        name83 = bytes(buf[e:e + 11])
                        if not name83.startswith(b"."):
                            hi = struct.unpack_from("<H", buf, e + 20)[0]
                            lo = struct.unpack_from("<H", buf, e + 26)[0]
                            subc = (hi << 16) | lo
                            if subc >= 2:
                                subdirs.append(subc)
                f.seek(off)
                f.write(buf)
                nxt = fat[c] & 0x0FFFFFFF
                if nxt >= 0x0FFFFFF8 or nxt < 2:
                    break
                c = nxt
            for sc in subdirs:
                norm_dir(sc)

        norm_dir(root_clus)


def build_esp_fat32(esp_path: str, boot_dir: str, provider: dict, epoch: int, version: str) -> int:
    # Collect EFI bootloader + Limine BIOS runtime + modules first to size ESP dynamically
    mcopy_boot = []
    for fname in sorted(os.listdir(boot_dir)):
        fpath = os.path.join(boot_dir, fname)
        if os.path.isfile(fpath) and (
            fname.endswith(".elf") or fname.endswith(".so") or fname == "modules.manifest"
        ):
            mcopy_boot.append(fpath)

    limine_efi = os.path.join(REPO, "limine-git", "BOOTX64.EFI")
    limine_sys = os.path.join(REPO, "limine-git", "limine-bios.sys")
    limine_conf = os.path.join(REPO, "limine.conf")

    payload_bytes = sum(os.path.getsize(fp) for fp in mcopy_boot)
    for fp in (limine_efi, limine_sys, limine_conf):
        payload_bytes += os.path.getsize(fp)
    payload_mib = (payload_bytes + (1024 * 1024 - 1)) // (1024 * 1024)
    esp_mib = max(256, ((payload_mib + 48 + 31) // 32) * 32)

    with open(esp_path, "wb") as f:
        f.truncate(esp_mib * 1024 * 1024)

    subprocess.run(
        ["mformat", "-i", esp_path, "-F", "-c", "2", "-N", "59414D31", "-v", "YAMEFI", "::"],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    for d in ["::/EFI", "::/EFI/BOOT", "::/boot", "::/boot/limine", "::/etc", "::/etc/yamos"]:
        subprocess.run(["mmd", "-i", esp_path, d], check=True)

    for i in range(0, len(mcopy_boot), 16):
        subprocess.run(["mcopy", "-i", esp_path] + mcopy_boot[i:i + 16] + ["::/boot/"], check=True)

    for lf in ["BOOTX64.EFI"]:
        src = os.path.join(REPO, "limine-git", lf)
        subprocess.run(["mcopy", "-i", esp_path, src, f"::/EFI/BOOT/{lf}"], check=True)

    subprocess.run(["mcopy", "-i", esp_path, limine_sys, "::/boot/limine/limine-bios.sys"], check=True)
    subprocess.run(["mcopy", "-i", esp_path, limine_conf, "::/boot/limine/limine.conf"], check=True)

    with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tf:
        tf.write(
            f"provider={provider['id']}\n"
            f"label={provider['label']}\n"
            f"version={version}\n"
            f"net_driver={provider['net_driver']}\n"
            f"blk_driver={provider['blk_driver']}\n"
            f"metadata={provider['metadata']}\n"
            f"imds_url={provider['imds_url']}\n"
            f"root_fs=yamfs\n"
            f"supervisor=/sbin/yamd\n"
        )
        cfg_tmp = tf.name
    try:
        subprocess.run(
            ["mcopy", "-i", esp_path, cfg_tmp, "::/etc/yamos/cloud-provider.conf"], check=True
        )
        subprocess.run(["mcopy", "-i", esp_path, cfg_tmp, "::/cloud-provider.conf"], check=True)
    finally:
        os.unlink(cfg_tmp)

    normalize_fat32_tree(esp_path, epoch)
    return esp_mib


def build_gpt_disk(raw_path: str, esp_path: str, disk_mib: int, provider_id: str, epoch: int) -> int:
    esp_bytes = os.path.getsize(esp_path)
    esp_mib = (esp_bytes + (1024 * 1024 - 1)) // (1024 * 1024)
    disk_mib = max(disk_mib, esp_mib + 128)
    total_bytes = disk_mib * 1024 * 1024
    total_lbas = total_bytes // SECTOR_SIZE
    esp_lbas = esp_bytes // SECTOR_SIZE

    p1_start = 2048
    p1_end = p1_start + esp_lbas - 1
    p2_start = p1_end + 1
    p2_end = p2_start + 2048 - 1  # 1 MiB BIOS Boot Partition
    p3_start = p2_end + 1
    p3_end = total_lbas - 2048 - 1

    part_entries = bytearray(128 * 128)

    def set_part(idx: int, tguid: bytes, uguid: bytes, lba_start: int, lba_end: int, name: str) -> None:
        off = idx * 128
        name_u16 = name.encode("utf-16-le")[:72]
        name_u16 = name_u16 + b"\x00" * (72 - len(name_u16))
        struct.pack_into(
            "<16s16sQQQ72s",
            part_entries,
            off,
            tguid,
            uguid,
            lba_start,
            lba_end,
            0,
            name_u16,
        )

    set_part(0, GUID_ESP, det_guid(f"{provider_id}:esp:{epoch}"), p1_start, p1_end, "YAMOS-ESP")
    set_part(1, GUID_BIOS_BOOT, det_guid(f"{provider_id}:bios:{epoch}"), p2_start, p2_end, "YAMOS-BIOS")
    set_part(2, GUID_YAMFS, det_guid(f"{provider_id}:yamfs:{epoch}"), p3_start, p3_end, "YAMOS-YAMFS")

    part_crc = zlib.crc32(part_entries) & 0xFFFFFFFF
    disk_guid = det_guid(f"{provider_id}:disk:{epoch}")

    def make_hdr(cur_lba: int, bkp_lba: int, pe_lba: int) -> bytes:
        hdr = bytearray(512)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            cur_lba,
            bkp_lba,
            34,
            total_lbas - 34,
            disk_guid,
            pe_lba,
            128,
            128,
            part_crc,
        )
        hcrc = zlib.crc32(hdr[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hcrc)
        return bytes(hdr)

    pmbr = bytearray(512)
    struct.pack_into(
        "<BBBBBBBBII",
        pmbr,
        446,
        0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(0xFFFFFFFF, total_lbas - 1),
    )
    struct.pack_into("<H", pmbr, 510, 0xAA55)

    with open(raw_path, "wb") as f:
        f.truncate(total_bytes)
        f.seek(0)
        f.write(pmbr)
        f.seek(1 * SECTOR_SIZE)
        f.write(make_hdr(1, total_lbas - 1, 2))
        f.seek(2 * SECTOR_SIZE)
        f.write(part_entries)

        # Stream ESP cleanly
        f.seek(p1_start * SECTOR_SIZE)
        with open(esp_path, "rb") as ef:
            while True:
                blk = ef.read(1024 * 1024)
                if not blk:
                    break
                f.write(blk)

        # Backup GPT entries + header
        f.seek((total_lbas - 33) * SECTOR_SIZE)
        f.write(part_entries)
        f.seek((total_lbas - 1) * SECTOR_SIZE)
        f.write(make_hdr(total_lbas - 1, 1, total_lbas - 33))

    limine_bin = os.path.join(REPO, "limine-git", "limine")
    subprocess.run([limine_bin, "bios-install", raw_path, "2", "--quiet"], check=True)
    return disk_mib


def write_qcow2(raw_path: str, qcow2_path: str) -> None:
    """Deterministic QCOW2 v3 sparse writer (64 KiB clusters)."""
    vsize = os.path.getsize(raw_path)
    cluster_bits = 16
    csize = 1 << cluster_bits  # 65536
    l2_entries = csize // 8     # 8192 clusters per L2 (512 MiB)
    total_clusters = (vsize + csize - 1) // csize
    l1_entries = max(1, (total_clusters + l2_entries - 1) // l2_entries)
    l1_clusters = max(1, ((l1_entries * 8) + csize - 1) // csize)

    # First pass: locate non-zero clusters
    nonzero_clusters = []
    with open(raw_path, "rb") as rf:
        for cid in range(total_clusters):
            blk = rf.read(csize)
            if blk and any(blk):
                nonzero_clusters.append(cid)

    l2_used_indices = sorted(set(cid // l2_entries for cid in nonzero_clusters))
    # Layout: [0]=header [1]=reftable [2..2+l1_clusters-1]=L1 [reftable_blk] [l2 tables] [data]
    # Estimate refcount blocks needed (each 64K block covers 32768 clusters = 2 GiB)
    reftable_cluster = 1
    l1_start_cluster = 2
    refblock_start = l1_start_cluster + l1_clusters
    max_total_clusters = refblock_start + 1 + len(l2_used_indices) + len(nonzero_clusters) + 4
    num_refblocks = max(1, (max_total_clusters + 32767) // 32768)
    l2_start_cluster = refblock_start + num_refblocks
    data_start_cluster = l2_start_cluster + len(l2_used_indices)

    l2_map = {l2i: (l2_start_cluster + idx) for idx, l2i in enumerate(l2_used_indices)}
    l1_table = bytearray(l1_clusters * csize)
    for l2i, l2_phys_c in l2_map.items():
        struct.pack_into(">Q", l1_table, l2i * 8, (1 << 63) | (l2_phys_c * csize))

    l2_tables = {l2i: bytearray(csize) for l2i in l2_used_indices}
    for idx, cid in enumerate(nonzero_clusters):
        l2i = cid // l2_entries
        l2off = cid % l2_entries
        phys_c = data_start_cluster + idx
        struct.pack_into(">Q", l2_tables[l2i], l2off * 8, (1 << 63) | (phys_c * csize))

    total_allocated = data_start_cluster + len(nonzero_clusters)
    reftable = bytearray(csize)
    for rb in range(num_refblocks):
        struct.pack_into(">Q", reftable, rb * 8, (refblock_start + rb) * csize)

    refblocks = [bytearray(csize) for _ in range(num_refblocks)]
    for pc in range(total_allocated):
        rb_idx = pc // 32768
        rb_ent = pc % 32768
        struct.pack_into(">H", refblocks[rb_idx], rb_ent * 2, 1)

    hdr = bytearray(csize)
    struct.pack_into(
        ">4sIQIIQIIQQIIQ",
        hdr,
        0,
        b"QFI\xfb",          # magic
        3,                   # version
        0,                   # backing_file_offset
        0,                   # backing_file_size
        cluster_bits,        # cluster_bits = 16
        vsize,               # virtual size
        0,                   # crypt_method
        l1_entries,          # l1_size
        l1_start_cluster * csize,   # l1_table_offset
        reftable_cluster * csize,   # refcount_table_offset
        1,                   # refcount_table_clusters
        0,                   # nb_snapshots
        0,                   # snapshots_offset
    )
    struct.pack_into(">QQQII", hdr, 72, 0, 0, 0, 4, 104)  # v3 extension fields

    with open(qcow2_path, "wb") as qf, open(raw_path, "rb") as rf:
        qf.write(hdr)
        qf.write(reftable)
        qf.write(l1_table)
        for rb in refblocks:
            qf.write(rb)
        for l2i in l2_used_indices:
            qf.write(l2_tables[l2i])
        for cid in nonzero_clusters:
            rf.seek(cid * csize)
            blk = rf.read(csize)
            if len(blk) < csize:
                blk = blk + b"\x00" * (csize - len(blk))
            qf.write(blk)


def write_vmdk_sparse(raw_path: str, vmdk_path: str) -> None:
    """Deterministic VMDK monolithicSparse writer (64 KiB grains)."""
    vsize = os.path.getsize(raw_path)
    sectors = vsize // SECTOR_SIZE
    grain_sectors = 128          # 64 KiB grains
    grain_bytes = grain_sectors * SECTOR_SIZE
    gtes_per_gt = 512            # each GT covers 32 MiB
    num_grains = (sectors + grain_sectors - 1) // grain_sectors
    num_gts = max(1, (num_grains + gtes_per_gt - 1) // gtes_per_gt)

    desc_text = (
        "# Disk DescriptorFile\n"
        "version=1\n"
        "encoding=\"UTF-8\"\n"
        "CID=59414d30\n"
        "parentCID=ffffffff\n"
        "createType=\"monolithicSparse\"\n"
        f"RW {sectors} SPARSE \"{os.path.basename(vmdk_path)}\"\n"
        "ddb.adapterType = \"lsilogic\"\n"
        "ddb.virtualHWVersion = \"14\"\n"
    ).encode("utf-8")

    desc_offset = 1
    desc_sectors = 20
    gd_offset = desc_offset + desc_sectors  # sector 21
    gd_sectors = (num_gts * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
    gt_sectors_each = (gtes_per_gt * 4) // SECTOR_SIZE  # 4 sectors per GT

    # Redundant GD + GTs + main GD + GTs
    rgd_offset = gd_offset
    rgt_start = rgd_offset + gd_sectors
    main_gd_offset = rgt_start + num_gts * gt_sectors_each
    main_gt_start = main_gd_offset + gd_sectors
    data_start_sec = ((main_gt_start + num_gts * gt_sectors_each + grain_sectors - 1) // grain_sectors) * grain_sectors

    nonzero_grains = []
    with open(raw_path, "rb") as rf:
        for gid in range(num_grains):
            blk = rf.read(grain_bytes)
            if blk and any(blk):
                nonzero_grains.append(gid)

    rgd = bytearray(gd_sectors * SECTOR_SIZE)
    mgd = bytearray(gd_sectors * SECTOR_SIZE)
    rgts = [bytearray(gt_sectors_each * SECTOR_SIZE) for _ in range(num_gts)]
    mgts = [bytearray(gt_sectors_each * SECTOR_SIZE) for _ in range(num_gts)]

    for gt_idx in range(num_gts):
        struct.pack_into("<I", rgd, gt_idx * 4, rgt_start + gt_idx * gt_sectors_each)
        struct.pack_into("<I", mgd, gt_idx * 4, main_gt_start + gt_idx * gt_sectors_each)

    for pos, gid in enumerate(nonzero_grains):
        gt_idx = gid // gtes_per_gt
        gt_ent = gid % gtes_per_gt
        grain_sec = data_start_sec + pos * grain_sectors
        struct.pack_into("<I", rgts[gt_idx], gt_ent * 4, grain_sec)
        struct.pack_into("<I", mgts[gt_idx], gt_ent * 4, grain_sec)

    hdr = bytearray(512)
    struct.pack_into(
        "<IIIQQQQIQQQB4B",
        hdr,
        0,
        0x564D444B,      # 'KDMV' LE = 0x564d444b
        1,               # version
        3,               # flags: valid newline detection + redundant GT
        sectors,         # capacity
        grain_sectors,   # grainSize
        desc_offset,     # descriptorOffset
        desc_sectors,    # descriptorSize
        gtes_per_gt,     # numGTEsPerGT
        rgd_offset,      # rgdOffset
        main_gd_offset,  # gdOffset
        data_start_sec,  # overHead
        0,               # uncleanShutdown
        ord("\n"), ord(" "), ord("\r"), ord("\n"),
    )

    desc_pad = desc_text + b"\x00" * (desc_sectors * SECTOR_SIZE - len(desc_text))
    with open(vmdk_path, "wb") as vf, open(raw_path, "rb") as rf:
        vf.write(hdr)
        vf.write(desc_pad)
        vf.write(rgd)
        for g in rgts:
            vf.write(g)
        vf.write(mgd)
        for g in mgts:
            vf.write(g)
        cur = vf.tell()
        pad = data_start_sec * SECTOR_SIZE - cur
        if pad > 0:
            vf.write(b"\x00" * pad)
        for gid in nonzero_grains:
            rf.seek(gid * grain_bytes)
            blk = rf.read(grain_bytes)
            if len(blk) < grain_bytes:
                blk = blk + b"\x00" * (grain_bytes - len(blk))
            vf.write(blk)


def build_nocloud_iso(out_iso: str, epoch: int) -> None:
    dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y%m%d%H%M%S00")
    with tempfile.TemporaryDirectory() as td:
        files = {
            "meta-data": "instance-id: yamos-1.0.0-lts-nocloud\nlocal-hostname: yamos-cloud\n",
            "user-data": (
                "#cloud-config\n"
                "hostname: yamos-cloud\n"
                "ssh_authorized_keys:\n"
                "  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIYamosCloudDefaultKeyPlaceholder yamos@cloud\n"
            ),
            "network-config": "version: 2\nethernets:\n  eth0:\n    dhcp4: true\n",
        }
        for name, body in files.items():
            fp = os.path.join(td, name)
            with open(fp, "w", encoding="utf-8", newline="\n") as f:
                f.write(body)
            os.utime(fp, (epoch, epoch))
        os.utime(td, (epoch, epoch))
        env = dict(os.environ)
        env["SOURCE_DATE_EPOCH"] = str(epoch)
        subprocess.run(
            [
                "xorriso", "-as", "mkisofs",
                "-V", "cidata", "-volid", "cidata",
                "-J", "-R",
                "--modification-date=" + dt,
                "-o", out_iso, td,
            ],
            check=True,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def build_arch_esp_fat32(esp_path: str, arch: str, provider: dict, epoch: int, version: str) -> None:
    esp_mib = 32
    with open(esp_path, "wb") as f:
        f.truncate(esp_mib * 1024 * 1024)

    subprocess.run(
        ["mformat", "-i", esp_path, "-F", "-c", "1", "-N", "59414D31", "-v", "YAMEFI", "::"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    for d in ["::/boot", "::/lib", "::/bin", "::/etc", "::/etc/yamos"]:
        subprocess.run(["mmd", "-i", esp_path, d], check=True)

    kfiles = []
    if arch == "aarch64":
        kfiles = [os.path.join(REPO, "build/yamarch-aarch64.elf"),
                  os.path.join(REPO, "build/yamarch-aarch64.img")]
    elif arch == "riscv64":
        kfiles = [os.path.join(REPO, "build/yamarch-riscv64.elf")]
    for kf in kfiles:
        if not os.path.isfile(kf):
            raise FileNotFoundError(f"missing {arch} kernel artifact: {kf}")
        subprocess.run(["mcopy", "-i", esp_path, kf, "::/boot/"], check=True)

    udir = os.path.join(REPO, "build", arch)
    for so in ["ld-yamos.so", "libc.so", "libyamtest.so"]:
        sp = os.path.join(udir, so)
        if os.path.isfile(sp):
            subprocess.run(["mcopy", "-i", esp_path, sp, f"::/lib/{so}"], check=True)
    dt = os.path.join(udir, "dyn-test.elf")
    if os.path.isfile(dt):
        subprocess.run(["mcopy", "-i", esp_path, dt, "::/bin/dyn-test"], check=True)

    with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tf:
        tf.write(
            f"provider={provider['id']}\n"
            f"arch={arch}\n"
            f"label={provider['label']}\n"
            f"version={version}\n"
            f"net_driver={provider['net_driver']}\n"
            f"blk_driver={provider['blk_driver']}\n"
            f"metadata={provider['metadata']}\n"
            f"imds_url={provider['imds_url']}\n"
        )
        cfg_tmp = tf.name
    try:
        subprocess.run(["mcopy", "-i", esp_path, cfg_tmp, "::/etc/yamos/cloud-provider.conf"], check=True)
    finally:
        os.unlink(cfg_tmp)

    normalize_fat32_tree(esp_path, epoch)


def build_arch_gpt_disk(raw_path: str, esp_path: str, disk_mib: int, provider_id: str, epoch: int) -> None:
    total_bytes = disk_mib * 1024 * 1024
    total_lbas = total_bytes // SECTOR_SIZE
    esp_lbas = os.path.getsize(esp_path) // SECTOR_SIZE
    p1_start = 2048
    p1_end = p1_start + esp_lbas - 1
    p2_start = p1_end + 1
    p2_end = total_lbas - 2048 - 1

    part_entries = bytearray(128 * 128)
    def set_part(idx: int, tguid: bytes, uguid: bytes, s: int, e: int, name: str) -> None:
        nm = name.encode("utf-16-le")[:72]
        nm = nm + b"\x00" * (72 - len(nm))
        struct.pack_into("<16s16sQQQ72s", part_entries, idx * 128, tguid, uguid, s, e, 0, nm)

    set_part(0, GUID_ESP, det_guid(f"{provider_id}:esp:{epoch}"), p1_start, p1_end, "YAMOS-ESP")
    set_part(1, GUID_YAMFS, det_guid(f"{provider_id}:yamfs:{epoch}"), p2_start, p2_end, "YAMOS-YAMFS")
    part_crc = zlib.crc32(part_entries) & 0xFFFFFFFF
    disk_guid = det_guid(f"{provider_id}:disk:{epoch}")

    def make_hdr(cur_lba: int, bkp_lba: int, pe_lba: int) -> bytes:
        hdr = bytearray(512)
        struct.pack_into("<8sIIIIQQQQ16sQIII", hdr, 0, b"EFI PART", 0x00010000, 92, 0, 0,
                         cur_lba, bkp_lba, 34, total_lbas - 34, disk_guid, pe_lba, 128, 128, part_crc)
        struct.pack_into("<I", hdr, 16, zlib.crc32(hdr[:92]) & 0xFFFFFFFF)
        return bytes(hdr)

    pmbr = bytearray(512)
    struct.pack_into("<BBBBBBBBII", pmbr, 446, 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1,
                     min(0xFFFFFFFF, total_lbas - 1))
    struct.pack_into("<H", pmbr, 510, 0xAA55)

    with open(raw_path, "wb") as f:
        f.truncate(total_bytes)
        f.seek(0)
        f.write(pmbr)
        f.seek(SECTOR_SIZE)
        f.write(make_hdr(1, total_lbas - 1, 2))
        f.seek(2 * SECTOR_SIZE)
        f.write(part_entries)
        f.seek(p1_start * SECTOR_SIZE)
        with open(esp_path, "rb") as ef:
            while True:
                blk = ef.read(1024 * 1024)
                if not blk:
                    break
                f.write(blk)
        f.seek((total_lbas - 33) * SECTOR_SIZE)
        f.write(part_entries)
        f.seek((total_lbas - 1) * SECTOR_SIZE)
        f.write(make_hdr(total_lbas - 1, 1, total_lbas - 33))


def build_arch_iso(out_iso: str, arch: str, provider: dict, epoch: int, version: str) -> None:
    dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y%m%d%H%M%S00")
    with tempfile.TemporaryDirectory() as td:
        for sub in ["boot", "lib", "bin", "etc/yamos"]:
            os.makedirs(os.path.join(td, sub), exist_ok=True)
        if arch == "aarch64":
            for fn in ["yamarch-aarch64.elf", "yamarch-aarch64.img"]:
                src = os.path.join(REPO, "build", fn)
                if os.path.isfile(src):
                    shutil.copyfile(src, os.path.join(td, "boot", fn))
        else:
            src = os.path.join(REPO, "build", "yamarch-riscv64.elf")
            if os.path.isfile(src):
                shutil.copyfile(src, os.path.join(td, "boot", "yamarch-riscv64.elf"))
        udir = os.path.join(REPO, "build", arch)
        for so in ["ld-yamos.so", "libc.so", "libyamtest.so"]:
            sp = os.path.join(udir, so)
            if os.path.isfile(sp):
                shutil.copyfile(sp, os.path.join(td, "lib", so))
        dsrc = os.path.join(udir, "dyn-test.elf")
        if os.path.isfile(dsrc):
            shutil.copyfile(dsrc, os.path.join(td, "bin", "dyn-test"))
        with open(os.path.join(td, "etc/yamos/cloud-provider.conf"), "w", encoding="utf-8", newline="\n") as cf:
            cf.write(f"provider={provider['id']}\narch={arch}\nversion={version}\n")
        for root, dirs, files in os.walk(td):
            for name in files:
                os.utime(os.path.join(root, name), (epoch, epoch))
            for name in dirs:
                os.utime(os.path.join(root, name), (epoch, epoch))
        os.utime(td, (epoch, epoch))
        env = dict(os.environ)
        env["SOURCE_DATE_EPOCH"] = str(epoch)
        subprocess.run(
            ["xorriso", "-as", "mkisofs", "-V", f"YAMOS_{arch.upper()}", "-J", "-R",
             "--modification-date=" + dt, "-o", out_iso, td],
            check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as rf:
        while True:
            chunk = rf.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", choices=["x86_64", "aarch64", "riscv64", "all"], default="x86_64")
    ap.add_argument("--boot-dir", default=os.path.join(REPO, "build/iso_root/boot"))
    ap.add_argument("--out-dir", default=os.path.join(REPO, "build/cloud"))
    ap.add_argument("--seed-file", default=None,
                    help="Ed25519 seed file (default: build/keys/ via ensure_signing_keys.py)")
    ap.add_argument("--epoch", type=int, default=int(os.environ.get("SOURCE_DATE_EPOCH", "1766400000")))
    ap.add_argument("--version", default="1.0.0-LTS")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    artifacts = []
    arches = ["x86_64", "aarch64", "riscv64"] if args.arch == "all" else [args.arch]
    repo_packages = []

    with tempfile.TemporaryDirectory() as tmp:
        if "x86_64" in arches:
            for p in PROVIDERS:
                pid = p["id"]
                prefix = f"yamos-{args.version.lower()}-{pid}"
                esp_path = os.path.join(tmp, f"{pid}-esp.fat32")
                raw_path = os.path.join(tmp, f"{pid}.raw")

                print(f"[CLOUD-IMG] Building {p['label']}...", flush=True)
                esp_mib = build_esp_fat32(esp_path, args.boot_dir, p, args.epoch, args.version)
                effective_disk_mib = build_gpt_disk(raw_path, esp_path, p["disk_mib"], pid, args.epoch)

                emitted = []
                if "raw" in p["formats"]:
                    dst = os.path.join(args.out_dir, f"{prefix}.raw")
                    shutil.copyfile(raw_path, dst)
                    emitted.append(os.path.basename(dst))
                if "vmdk" in p["formats"]:
                    dst = os.path.join(args.out_dir, f"{prefix}.vmdk")
                    write_vmdk_sparse(raw_path, dst)
                    emitted.append(os.path.basename(dst))
                if "qcow2" in p["formats"]:
                    dst = os.path.join(args.out_dir, f"{prefix}.qcow2")
                    write_qcow2(raw_path, dst)
                    emitted.append(os.path.basename(dst))
                if "tar.gz" in p["formats"]:
                    dst = os.path.join(args.out_dir, f"{prefix}.tar.gz")
                    disk_raw_dir = os.path.join(tmp, f"gce_{pid}")
                    os.makedirs(disk_raw_dir, exist_ok=True)
                    disk_raw = os.path.join(disk_raw_dir, "disk.raw")
                    shutil.move(raw_path, disk_raw)
                    cmd = (
                        f"tar -C {disk_raw_dir} --format=gnu --sparse "
                        f"--mtime=@{args.epoch} --owner=0 --group=0 --numeric-owner "
                        f"-cf - disk.raw | gzip -n > {dst}"
                    )
                    subprocess.run(["bash", "-c", cmd], check=True)
                    emitted.append(os.path.basename(dst))

                if pid == "proxmox":
                    pve_conf = os.path.join(args.out_dir, f"{prefix}.conf")
                    with open(pve_conf, "w", encoding="utf-8", newline="\n") as cf:
                        cf.write(
                            f"# Proxmox VE VM Config for YamOS {args.version}\n"
                            "ostype: l26\n"
                            "machine: q35\n"
                            "scsihw: virtio-scsi-pci\n"
                            f"scsi0: local-lvm:vm-100-disk-0,import-from=/var/lib/vz/images/{prefix}.qcow2\n"
                            "net0: virtio,bridge=vmbr0\n"
                            "rng0: source=/dev/urandom\n"
                            "serial0: socket\n"
                            "vga: serial0\n"
                            "boot: order=scsi0\n"
                        )
                    emitted.append(os.path.basename(pve_conf))

                if pid == "kvm":
                    seed_iso = os.path.join(args.out_dir, "yamos-nocloud-seed.iso")
                    build_nocloud_iso(seed_iso, args.epoch)
                    emitted.append(os.path.basename(seed_iso))

                meta_path = os.path.join(args.out_dir, f"{prefix}.meta.json")
                with open(meta_path, "w", encoding="utf-8", newline="\n") as mf:
                    json.dump(
                        {
                            **p,
                            "disk_mib": effective_disk_mib,
                            "esp_mib": esp_mib,
                            "arch": "x86_64",
                            "version": args.version,
                            "epoch": args.epoch,
                            "files": emitted,
                        },
                        mf,
                        indent=2,
                    )
                    mf.write("\n")
                emitted.append(os.path.basename(meta_path))
                artifacts.extend(emitted)
                for fn in emitted:
                    if not fn.endswith(".meta.json"):
                        repo_packages.append({
                            "name": f"yamos-cloud-{pid}",
                            "arch": "x86_64",
                            "version": args.version,
                            "file": fn,
                            "sha256": sha256_file(os.path.join(args.out_dir, fn)),
                        })

        for arch in ("aarch64", "riscv64"):
            if arch not in arches:
                continue
            for p in ARCH_PROVIDERS[arch]:
                pid = p["id"]
                prefix = f"yamos-{args.version.lower()}-{pid}"
                esp_path = os.path.join(tmp, f"{pid}-esp.fat32")
                raw_path = os.path.join(tmp, f"{pid}.raw")
                print(f"[CLOUD-IMG] Building {p['label']}...", flush=True)
                build_arch_esp_fat32(esp_path, arch, p, args.epoch, args.version)
                build_arch_gpt_disk(raw_path, esp_path, p["disk_mib"], pid, args.epoch)
                emitted = []
                if "raw" in p["formats"]:
                    dst = os.path.join(args.out_dir, f"{prefix}.raw")
                    shutil.copyfile(raw_path, dst)
                    emitted.append(os.path.basename(dst))
                if "qcow2" in p["formats"]:
                    dst = os.path.join(args.out_dir, f"{prefix}.qcow2")
                    write_qcow2(raw_path, dst)
                    emitted.append(os.path.basename(dst))
                if "iso" in p["formats"]:
                    iso_name = f"yamos-{args.version.lower()}-{arch}.iso"
                    dst = os.path.join(args.out_dir, iso_name)
                    build_arch_iso(dst, arch, p, args.epoch, args.version)
                    emitted.append(iso_name)
                meta_path = os.path.join(args.out_dir, f"{prefix}.meta.json")
                with open(meta_path, "w", encoding="utf-8", newline="\n") as mf:
                    json.dump({**p, "version": args.version, "epoch": args.epoch, "files": emitted}, mf, indent=2)
                    mf.write("\n")
                emitted.append(os.path.basename(meta_path))
                artifacts.extend(emitted)
                for fn in emitted:
                    if not fn.endswith(".meta.json"):
                        repo_packages.append({
                            "name": f"yamos-cloud-{pid}",
                            "arch": arch,
                            "version": args.version,
                            "file": fn,
                            "sha256": sha256_file(os.path.join(args.out_dir, fn)),
                        })

    if not args.seed_file:
        sys.path.insert(0, REPO)
        from scripts.signing.ensure_signing_keys import ensure_ed25519
        args.seed_file, _, _ = ensure_ed25519(verbose=False)
    seed = bytes.fromhex(open(args.seed_file, "r", encoding="utf-8").read().strip())
    pub = ed25519_pubkey(seed)

    # Emit signed ypkg3 multi-arch repository index
    repo_index_path = os.path.join(args.out_dir, "ypkg3-repo-index.json")
    repo_doc = {
        "schema": "ypkg3-repo-index/v1",
        "version": args.version,
        "epoch": args.epoch,
        "architectures": arches,
        "packages": sorted(repo_packages, key=lambda x: (x["arch"], x["name"], x["file"])),
    }
    repo_bytes = (json.dumps(repo_doc, indent=2) + "\n").encode("utf-8")
    with open(repo_index_path, "wb") as rf:
        rf.write(repo_bytes)
    repo_sig = ed25519_sign(seed, repo_bytes)
    assert ed25519_verify(pub, repo_bytes, repo_sig)
    with open(repo_index_path + ".sig", "w", encoding="utf-8", newline="\n") as sf:
        sf.write(f"sig|{repo_sig.hex()}\npub|{pub.hex()}\n")
    artifacts.append("ypkg3-repo-index.json")
    artifacts.append("ypkg3-repo-index.json.sig")

    # Write deterministic SHA256SUMS + Ed25519 signature
    sums_lines = [f"{sha256_file(os.path.join(args.out_dir, fn))}  {fn}" for fn in sorted(set(artifacts))]
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    sums_path = os.path.join(args.out_dir, "SHA256SUMS")
    with open(sums_path, "wb") as sf:
        sf.write(sums_bytes)

    sig = ed25519_sign(seed, sums_bytes)
    assert ed25519_verify(pub, sums_bytes, sig)
    with open(sums_path + ".sig", "w", encoding="utf-8", newline="\n") as sigf:
        sigf.write(f"sig|{sig.hex()}\npub|{pub.hex()}\n")

    print(f"[CLOUD-IMG] Built {len(sums_lines)} signed artifacts ({','.join(arches)}) -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
