#!/usr/bin/env python3
"""
YamOS 1.1 — Reproducible VMware OVA Appliance Builder (`make vmware-ova`).

Produces `build/yamos-1.1.0-vmware.ova` containing (in strict OVF tar order):
  1. yamos-1.1.0.ovf   — OVF 1.0 descriptor (VmxNet3 NIC, SATA AHCI disk, EFI/BIOS)
  2. yamos-1.1.0.mf    — SHA-256 manifest covering .ovf and .vmdk
  3. yamos-1.1.0.vmdk  — streamOptimized VMDK converted via `qemu-img`

If `--raw` is omitted, converts an existing installed raw disk (`--disk`) or
creates a deterministic raw disk seeded with `build/yamkernel.iso` attached as a
bootable disk image via `qemu-img convert -O vmdk -o subformat=streamOptimized`.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zlib

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read_version() -> str:
    vh = os.path.join(REPO, "src", "include", "yamos_version.h")
    with open(vh, "r", encoding="utf-8") as f:
        m = re.search(r'#define\s+YAMOS_VERSION\s+"([^"]+)"', f.read())
    return m.group(1) if m else "1.1.0"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_ovf(version: str, vmdk_name: str, vmdk_size: int, capacity_bytes: int,
              mem_mib: int, vcpus: int) -> bytes:
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1"
          xmlns:cim="http://schemas.dmtf.org/wbem/wscim/1/common"
          xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
          xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
          xmlns:vmw="http://www.vmware.com/schema/ovf"
          xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData">
  <References>
    <File ovf:href="{vmdk_name}" ovf:id="file1" ovf:size="{vmdk_size}"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="{capacity_bytes}" ovf:capacityAllocationUnits="byte"
          ovf:diskId="vmdisk1" ovf:fileRef="file1"
          ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"
          ovf:populatedSize="{vmdk_size}"/>
  </DiskSection>
  <NetworkSection>
    <Info>Logical networks used in the package</Info>
    <Network ovf:name="VM Network">
      <Description>Primary guest management and service network (vmxnet3)</Description>
    </Network>
  </NetworkSection>
  <VirtualSystem ovf:id="YamOS-{version}">
    <Info>YamOS {version} cloud-server appliance</Info>
    <Name>YamOS-{version}</Name>
    <OperatingSystemSection ovf:id="100" vmw:osType="otherLinux64Guest">
      <Info>The kind of installed guest operating system</Info>
      <Description>YamOS {version} (x86_64)</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>Virtual hardware requirements</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>YamOS-{version}</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-19</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:Description>Number of Virtual CPUs</rasd:Description>
        <rasd:ElementName>{vcpus} virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>{vcpus}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:Description>Memory Size</rasd:Description>
        <rasd:ElementName>{mem_mib}MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>{mem_mib}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:Description>SATA AHCI Controller</rasd:Description>
        <rasd:ElementName>sataController0</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>vmware.sata.ahci</rasd:ResourceSubType>
        <rasd:ResourceType>20</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>0</rasd:AddressOnParent>
        <rasd:ElementName>disk0</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>1</rasd:AddressOnParent>
        <rasd:AutomaticAllocation>true</rasd:AutomaticAllocation>
        <rasd:Connection>VM Network</rasd:Connection>
        <rasd:Description>VMXNET3 Ethernet adapter</rasd:Description>
        <rasd:ElementName>ethernet0</rasd:ElementName>
        <rasd:InstanceID>5</rasd:InstanceID>
        <rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType>
        <rasd:ResourceType>10</rasd:ResourceType>
      </Item>
      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>
      <vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false"/>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
"""
    data = xml.encode("utf-8")
    ET.fromstring(data)  # fail fast on malformed XML
    return data


def add_bytes(tf: tarfile.TarFile, name: str, data: bytes, epoch: int) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mtime = epoch
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mode = 0o644
    tf.addfile(ti, io.BytesIO(data))


def add_file(tf: tarfile.TarFile, name: str, path: str, epoch: int) -> None:
    st = os.stat(path)
    ti = tarfile.TarInfo(name=name)
    ti.size = st.st_size
    ti.mtime = epoch
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mode = 0o644
    with open(path, "rb") as f:
        tf.addfile(ti, f)


def write_vmdk_stream_optimized(raw_path: str, vmdk_path: str) -> None:
    """Pure-Python deterministic VMware VMDK streamOptimized writer (v3, deflate)."""
    sec_sz = 512
    grain_secs = 128          # 64 KiB grains
    grain_bytes = grain_secs * sec_sz
    gtes_per_gt = 512         # 32 MiB per GT
    vsize = os.path.getsize(raw_path)
    sectors = (vsize + sec_sz - 1) // sec_sz
    # Round capacity up to whole grain multiple so reads stay aligned
    cap_secs = ((sectors + grain_secs - 1) // grain_secs) * grain_secs
    num_grains = cap_secs // grain_secs
    num_gts = max(1, (num_grains + gtes_per_gt - 1) // gtes_per_gt)

    desc_text = (
        "# Disk DescriptorFile\n"
        "version=1\n"
        'encoding="UTF-8"\n'
        "CID=59414d31\n"
        "parentCID=ffffffff\n"
        'createType="streamOptimized"\n'
        f'RW {cap_secs} SPARSE "{os.path.basename(vmdk_path)}"\n'
        'ddb.adapterType = "lsilogic"\n'
        'ddb.virtualHWVersion = "19"\n'
    ).encode("utf-8")
    desc_secs = 20
    desc_pad = desc_text + b"\x00" * (desc_secs * sec_sz - len(desc_text))

    def pack_header(gd_off: int, is_footer: bool = False) -> bytes:
        hdr = bytearray(sec_sz)
        # flags: 0x00001 (newline) | 0x10000 (compressed) | 0x20000 (markers) = 0x30001
        struct.pack_into(
            "<IIIQQQQIQQQB4BH",
            hdr,
            0,
            0x564D444B,           # 'KDMV' LE
            3,                    # version 3 (streamOptimized)
            0x00030001,           # valid newline + compressed + markers
            cap_secs,             # capacity
            grain_secs,           # grainSize
            1,                    # descriptorOffset
            desc_secs,            # descriptorSize
            gtes_per_gt,          # numGTEsPerGT
            0,                    # rgdOffset
            gd_off,               # gdOffset (0xFFFFFFFFFFFFFFFF in initial header)
            1 + desc_secs,        # overHead (will align data cleanly at sector 21)
            0,                    # uncleanShutdown
            ord("\n"), ord(" "), ord("\r"), ord("\n"),
            1,                    # compressAlgorithm = DEFLATE (zlib)
        )
        return bytes(hdr)

    def marker(num_secs: int, mtype: int) -> bytes:
        m = bytearray(sec_sz)
        struct.pack_into("<QII", m, 0, num_secs, 0, mtype)
        return bytes(m)

    def pad_sec(buf: bytes) -> bytes:
        rem = len(buf) % sec_sz
        return buf + (b"\x00" * (sec_sz - rem) if rem else b"")

    MARKER_EOS = 0
    MARKER_GT = 1
    MARKER_GD = 2
    MARKER_FOOTER = 3

    gd_entries = [0] * num_gts
    cur_sec = 0
    with open(raw_path, "rb") as rf, open(vmdk_path, "wb") as vf:
        init_hdr = pack_header(0xFFFFFFFFFFFFFFFF)
        vf.write(init_hdr)
        vf.write(desc_pad)
        cur_sec = 1 + desc_secs

        for gt_idx in range(num_gts):
            gt = [0] * gtes_per_gt
            gt_has_data = False
            for ent in range(gtes_per_gt):
                gid = gt_idx * gtes_per_gt + ent
                if gid >= num_grains:
                    break
                blk = rf.read(grain_bytes)
                if not blk:
                    break
                if len(blk) < grain_bytes:
                    blk += b"\x00" * (grain_bytes - len(blk))
                if not any(blk):
                    continue
                comp = zlib.compress(blk, level=6)
                grain_hdr = struct.pack("<QI", gid * grain_secs, len(comp))
                rec = pad_sec(grain_hdr + comp)
                gt[ent] = cur_sec
                vf.write(rec)
                cur_sec += len(rec) // sec_sz
                gt_has_data = True
            if gt_has_data:
                gt_bytes = struct.pack(f"<{gtes_per_gt}I", *gt)
                gt_secs = len(gt_bytes) // sec_sz
                vf.write(marker(gt_secs, MARKER_GT))
                cur_sec += 1
                gd_entries[gt_idx] = cur_sec
                vf.write(gt_bytes)
                cur_sec += gt_secs

        gd_bytes = pad_sec(struct.pack(f"<{num_gts}I", *gd_entries))
        gd_secs = len(gd_bytes) // sec_sz
        vf.write(marker(gd_secs, MARKER_GD))
        cur_sec += 1
        gd_off = cur_sec
        vf.write(gd_bytes)
        cur_sec += gd_secs
        vf.write(marker(1, MARKER_FOOTER))
        vf.write(pack_header(gd_off, is_footer=True))
        vf.write(marker(0, MARKER_EOS))


def main() -> int:
    ap = argparse.ArgumentParser(description="Build reproducible YamOS VMware OVA appliance")
    ap.add_argument("--iso", default=os.path.join(REPO, "build", "yamkernel.iso"))
    ap.add_argument("--disk", default="", help="Optional raw/qcow2 installed disk image (defaults to --iso)")
    ap.add_argument("--out", default="", help="Output .ova path")
    ap.add_argument("--version", default="")
    ap.add_argument("--epoch", type=int, default=int(os.environ.get("SOURCE_DATE_EPOCH", "1766400000")))
    ap.add_argument("--mem-mib", type=int, default=2048)
    ap.add_argument("--vcpus", type=int, default=2)
    args = ap.parse_args()

    version = args.version or read_version()
    out_ova = args.out or os.path.join(REPO, "build", f"yamos-{version}-vmware.ova")
    src = args.disk or args.iso
    if not os.path.isfile(src):
        print(f"[OVA] ERROR: source image not found: {src}", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(os.path.abspath(out_ova)), exist_ok=True)
    base = f"yamos-{version}"
    ovf_name = f"{base}.ovf"
    mf_name = f"{base}.mf"
    vmdk_name = f"{base}.vmdk"

    tmp = tempfile.mkdtemp(prefix="yamos_ova_")
    try:
        vmdk_path = os.path.join(tmp, vmdk_name)
        fmt = "qcow2" if src.endswith(".qcow2") else "raw"
        if shutil.which("qemu-img"):
            subprocess.run(
                ["qemu-img", "convert", "-f", fmt, "-O", "vmdk",
                 "-o", "subformat=streamOptimized", src, vmdk_path],
                check=True,
            )
            capacity_bytes = os.path.getsize(src)
            if fmt == "qcow2":
                import json
                info = subprocess.check_output(["qemu-img", "info", "--output=json", src], text=True)
                capacity_bytes = int(json.loads(info).get("virtual-size", capacity_bytes))
            writer_note = "qemu-img"
        else:
            if fmt != "raw":
                print("[OVA] ERROR: qcow2 input requires qemu-img in PATH", file=sys.stderr)
                return 1
            write_vmdk_stream_optimized(src, vmdk_path)
            capacity_bytes = os.path.getsize(src)
            writer_note = "pure-python"
        vmdk_size = os.path.getsize(vmdk_path)
        capacity_bytes = max(capacity_bytes, vmdk_size)

        ovf_bytes = build_ovf(version, vmdk_name, vmdk_size, capacity_bytes, args.mem_mib, args.vcpus)
        ovf_sha = hashlib.sha256(ovf_bytes).hexdigest()
        vmdk_sha = sha256_file(vmdk_path)
        mf_bytes = (
            f"SHA256({ovf_name})= {ovf_sha}\n"
            f"SHA256({vmdk_name})= {vmdk_sha}\n"
        ).encode("utf-8")

        # Strict OVF 1.0 package order: .ovf first, .mf second, .vmdk third.
        with tarfile.open(out_ova, "w", format=tarfile.USTAR_FORMAT) as tf:
            add_bytes(tf, ovf_name, ovf_bytes, args.epoch)
            add_bytes(tf, mf_name, mf_bytes, args.epoch)
            add_file(tf, vmdk_name, vmdk_path, args.epoch)

        ova_sha = sha256_file(out_ova)
        ova_size = os.path.getsize(out_ova)
        print(f"[OVA] Built {out_ova} ({ova_size} bytes, writer={writer_note}, sha256={ova_sha[:16]}...)")
        print(f"[OVA] Members: {ovf_name}, {mf_name}, {vmdk_name}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
