#!/usr/bin/env python3
"""End-to-end Phase 6 Cloud Storage & Crash-Safe YamFS verification probes:
  1. p6_pcie_ecam_msix:
     QEMU `-M q35` with ACPI MCFG ECAM (> 0xFF config space), multi-queue PCIe NVMe,
     VirtIO-SCSI (0x1048), and Modern VirtIO-blk (0x1042) with active MSI-X vectors.
  2. p6_virtio12_nontransitional:
     Pure non-transitional VirtIO 1.2 MMIO transport (`virtio-blk-pci-non-transitional`,
     `virtio-scsi-pci-non-transitional`, `virtio-net-pci-non-transitional` -- no IO BAR0).
  3. p6_nvme_gpt_fatfs_scope:
     CRC32-verified GPT on NVMe (`nvme0n1`) containing Partition 1 = EFI System Partition
     (FAT32 strictly scoped to `/boot/efi`) + Partition 2 = POSIX YamFS (`/home`, `/var`,
     `/etc/yamos`, `/usr/local`, `/mnt/nvme0n1`), plus VirtIO-SCSI `sd0`.
  4. p6_posix_yamfs_suite:
     Full POSIX VFS semantics (`symlink`, `readlink`, `lstat`, hardlinks, `chmod`, `chown`,
     xattrs, `flock` & `fcntl` byte-range locks, `O_DIRECT`, `fsync`, `>16 TiB` sparse files,
     inline LZ4 compression, <1 ms O(1) snapshots & CoW clones, deliberate bit-flip CRC32C check).
  5. p6_sigkill_crash_gate (P6-GATE):
     Repeated hard-kill (`SIGKILL`) of QEMU mid-write on BOTH NVMe (`nvme0n1`) and VirtIO-SCSI
     (`sd0`) YamFS volumes, verifying <1 s reboot recovery, 0 corrupted files, clean scrub,
     and working atomic snapshot rollback.
"""
import argparse
import codecs
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.lib.test_report import write_reports

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

GUID_ESP = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
GUID_YAMFS = b"\x46\x4d\x41\x59\x00\x53\x00\x40\x80\x00\x00\x00\x00\x00\x00\x01"


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def make_fat32_esp_blob(size_mb: int = 40) -> bytes:
    tmp_img = f"/tmp/p6-esp-{os.getpid()}.img"
    if os.path.exists(tmp_img):
        os.unlink(tmp_img)
    with open(tmp_img, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)
    if shutil.which("mkfs.fat"):
        subprocess.run(["mkfs.fat", "-F", "32", "-s", "1", "-n", "YAMEFI", tmp_img],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.run(["mformat", "-i", tmp_img, "-F", "-c", "1", "-v", "YAMEFI", "::"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("mmd") and shutil.which("mcopy"):
        marker = f"/tmp/p6-efi-marker-{os.getpid()}.txt"
        with open(marker, "wb") as mf:
            mf.write(b"YAMOS_EFI_ESP_OK\n")
        subprocess.run(["mmd", "-i", tmp_img, "::/EFI"], check=True)
        subprocess.run(["mmd", "-i", tmp_img, "::/EFI/BOOT"], check=True)
        subprocess.run(["mcopy", "-i", tmp_img, marker, "::/EFI/BOOT/UEFI_OK.TXT"], check=True)
        os.unlink(marker)
    with open(tmp_img, "rb") as f:
        data = f.read()
    os.unlink(tmp_img)
    return data


def create_gpt_nvme_disk(path: str, total_mb: int = 128) -> None:
    if os.path.exists(path):
        os.unlink(path)
    total_sectors = (total_mb * 1024 * 1024) // 512
    esp_start = 2048
    esp_sectors = (40 * 1024 * 1024) // 512
    yam_start = esp_start + esp_sectors
    last_usable = total_sectors - 34
    yam_end = last_usable

    esp_blob = make_fat32_esp_blob(40)

    # 128 GPT partition entries * 128 bytes = 16384 bytes (32 sectors)
    entries = bytearray(128 * 128)

    def pack_name(s: str) -> bytes:
        b = s.encode("utf-16-le")
        return b[:72].ljust(72, b"\x00")

    struct.pack_into(
        "<16s16sQQQ72s",
        entries, 0,
        GUID_ESP, uuid.uuid4().bytes_le, esp_start, esp_start + esp_sectors - 1,
        0, pack_name("EFI System")
    )
    struct.pack_into(
        "<16s16sQQQ72s",
        entries, 128,
        GUID_YAMFS, uuid.uuid4().bytes_le, yam_start, yam_end,
        0, pack_name("YamFS Root")
    )
    arr_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def build_gpt_header(cur_lba: int, bak_lba: int, entry_lba: int) -> bytearray:
        hdr = bytearray(512)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr, 0,
            b"EFI PART", 0x00010000, 92, 0, 0,
            cur_lba, bak_lba, 34, last_usable,
            uuid.uuid4().bytes_le, entry_lba, 128, 128, arr_crc
        )
        hcrc = zlib.crc32(hdr[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hcrc)
        return hdr

    hdr_primary = build_gpt_header(1, total_sectors - 1, 2)
    hdr_backup = build_gpt_header(total_sectors - 1, 1, total_sectors - 33)

    pmbr = bytearray(512)
    struct.pack_into("<BBBBBBBBII", pmbr, 446, 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF,
                     1, min(total_sectors - 1, 0xFFFFFFFF))
    struct.pack_into("<H", pmbr, 510, 0xAA55)

    with open(path, "wb") as f:
        f.truncate(total_mb * 1024 * 1024)
        f.seek(0)
        f.write(pmbr)
        f.seek(512)
        f.write(hdr_primary)
        f.seek(1024)
        f.write(entries)
        f.seek(esp_start * 512)
        f.write(esp_blob)
        f.seek((total_sectors - 33) * 512)
        f.write(entries)
        f.seek((total_sectors - 1) * 512)
        f.write(hdr_backup)


def create_raw_disk(path: str, size_mb: int = 48) -> None:
    if os.path.exists(path):
        os.unlink(path)
    with open(path, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)


class QemuSession:
    def __init__(self, qemu_args: list[str], sock_path: str):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 15.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU serial socket did not appear")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        return self

    def close(self, hard_kill: bool = False):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc and self.proc.poll() is None:
            if hard_kill:
                self.proc.kill()
            else:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def __exit__(self, exc_type, exc, tb):
        self.close(hard_kill=False)

    def pump_once(self, timeout_s: float = 0.05) -> str:
        if not self.sock:
            return ""
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, OSError):
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        return decoded

    def wait_boot(self, timeout_s: float = 90.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "Clock probe PASS" in clean and
                (time.monotonic() - last_rx) >= 1.0):
                return True
        return False

    def wait_for(self, marker: str, start_idx: int = 0, timeout_s: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump_once(0.1)
            if marker in strip_ansi(self.text[start_idx:]):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 25.0) -> str:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and (time.monotonic() - last_rx) >= 0.45:
                break
        return strip_ansi(self.text[start_idx:])


def base_qemu_cmd(iso: str, sock_path: str, machine: str = "q35", smp: int = 4, mem: str = "1024M", nic: bool = True) -> list[str]:
    cmd = [
        "qemu-system-x86_64",
        "-M", machine,
        "-cdrom", iso,
        "-serial", f"unix:{sock_path},server=on,wait=off",
        "-display", "none",
        "-m", mem,
        "-smp", str(smp),
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    if nic:
        cmd.extend(["-netdev", "user,id=net0", "-device", "e1000,netdev=net0"])
    return cmd


def check_clean_log(clean: str) -> bool:
    for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"):
        if bad in clean:
            return False
    return True


def run_probes(args) -> int:
    suite_t0 = time.monotonic()
    results = []
    nvme_disk = "/tmp/p6-nvme-gpt.disk"
    scsi_disk = "/tmp/p6-scsi.disk"
    vblk_disk = os.path.join(REPO, "build/yamos-fat32.disk")
    create_gpt_nvme_disk(nvme_disk, total_mb=128)
    create_raw_disk(scsi_disk, size_mb=48)

    try:
        # ---- Probe 1: PCIe MCFG ECAM + MSI-X on q35 (NVMe + VirtIO-SCSI + Modern VirtIO-blk) ----
        t0 = time.monotonic()
        sock = f"/tmp/p6-ecam-{os.getpid()}.sock"
        qemu = base_qemu_cmd(args.iso, sock, machine="q35", smp=4) + [
            "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
            "-device", "nvme,drive=nv0,serial=YAMOSNVME01",
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"file={scsi_disk},format=raw,if=none,id=sd0d",
            "-device", "scsi-hd,drive=sd0d,bus=scsi0.0",
            "-drive", f"file={vblk_disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-snapshot",
        ]
        p1_ok = False
        p1_detail = ""
        with QemuSession(qemu, sock) as q:
            if q.wait_boot(90.0):
                clean = strip_ansi(q.text)
                ecam = "ECAM=yes" in clean and "MCFG=1" in clean
                nvme = "[NVME] ctrl0" in clean and "msix=on" in clean
                vscsi = "[VSCSI] sd0" in clean and "msix=on" in clean
                vblk = "[VBLK] vd0 modern(1.2)" in clean and "msix=on" in clean
                p1_ok = ecam and nvme and vscsi and vblk and check_clean_log(clean)
                p1_detail = f"ecam={ecam} nvme_msix={nvme} vscsi_msix={vscsi} vblk_modern={vblk}"
            else:
                p1_detail = "boot timeout"
        results.append({"name": "p6_pcie_ecam_msix", "passed": p1_ok,
                        "duration_s": round(time.monotonic() - t0, 2), "detail": p1_detail})
        print(f"[P6-STEP] 1/5 p6_pcie_ecam_msix: passed={p1_ok} ({p1_detail})", flush=True)
        if not p1_ok:
            return 1

        # ---- Probe 2: Non-Transitional Pure VirtIO 1.2 (blk + scsi + net, zero IO BAR0) ----
        t0 = time.monotonic()
        sock = f"/tmp/p6-nontrans-{os.getpid()}.sock"
        qemu = base_qemu_cmd(args.iso, sock, machine="pc", smp=2, mem="512M", nic=False) + [
            "-device", "virtio-scsi-pci-non-transitional,id=scsi0",
            "-drive", f"file={scsi_disk},format=raw,if=none,id=sd0d",
            "-device", "scsi-hd,drive=sd0d,bus=scsi0.0",
            "-drive", f"file={vblk_disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci-non-transitional,drive=vd0",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci-non-transitional,netdev=net0",
            "-snapshot",
        ]
        p2_ok = False
        p2_detail = ""
        with QemuSession(qemu, sock) as q:
            if q.wait_boot(90.0):
                clean = strip_ansi(q.text)
                blk_ok = "[VBLK] vd0 modern(1.2)" in clean and "probe read lba=0 ok" in clean
                scsi_ok = "[VSCSI] sd0" in clean
                net_ok = "[vnet] modern(1.2)" in clean
                p2_ok = blk_ok and scsi_ok and net_ok and check_clean_log(clean)
                p2_detail = f"vblk12={blk_ok} vscsi12={scsi_ok} vnet12={net_ok}"
            else:
                p2_detail = "boot timeout"
        results.append({"name": "p6_virtio12_nontransitional", "passed": p2_ok,
                        "duration_s": round(time.monotonic() - t0, 2), "detail": p2_detail})
        print(f"[P6-STEP] 2/5 p6_virtio12_nontransitional: passed={p2_ok} ({p2_detail})", flush=True)
        if not p2_ok:
            return 1

        # ---- Probe 3 & 4: NVMe GPT + FatFs /boot/efi Scope + Full POSIX/YamFS Suite ----
        # Persistent (no -snapshot) first boot formats YamFS Partition 2 on nvme0n1 and scsi disk
        create_gpt_nvme_disk(nvme_disk, total_mb=128)
        create_raw_disk(scsi_disk, size_mb=48)
        t0 = time.monotonic()
        sock = f"/tmp/p6-posix-{os.getpid()}.sock"
        qemu = base_qemu_cmd(args.iso, sock, machine="q35", smp=4) + [
            "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
            "-device", "nvme,drive=nv0,serial=YAMOSNVME02",
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"file={scsi_disk},format=raw,if=none,id=sd0d",
            "-device", "scsi-hd,drive=sd0d,bus=scsi0.0",
        ]
        p3_ok = False
        p4_ok = False
        p3_detail = ""
        p4_detail = ""
        with QemuSession(qemu, sock) as q:
            if not q.wait_boot(90.0):
                p3_detail = "boot timeout"
            else:
                boot_clean = strip_ansi(q.text)
                gpt_ok = "[GPT] nvme0n1: primary CRC32 OK" in boot_clean
                esp_ok = "Scoped FatFs ESP partition 1 on nvme0n1 strictly to /boot/efi" in boot_clean
                yam_prom = ("Promoted /home, /var, /usr/local, /etc/yamos" in boot_clean and
                            "to POSIX YamFS" in boot_clean)
                cat_esp = q.run_cmd("cat /boot/efi/EFI/BOOT/UEFI_OK.TXT", "YAMOS_EFI_ESP_OK")
                mnts = q.run_cmd("mounts", "persistent storage")
                mkfs_sd0 = q.run_cmd("yamfs mkfs sd0 /mnt/sd0", "yamfs mkfs sd0 PASS")
                p3_ok = (gpt_ok and esp_ok and yam_prom and
                         "YAMOS_EFI_ESP_OK" in cat_esp and
                         "/boot/efi" in mnts and "fat32" in mnts and
                         "/home" in mnts and "yamfs" in mnts and
                         "yamfs mkfs sd0 PASS" in mkfs_sd0 and
                         check_clean_log(boot_clean))
                p3_detail = f"gpt={gpt_ok} esp_efi={esp_ok} yamfs_home={yam_prom} scsi_mkfs={'PASS' in mkfs_sd0}"

                t1 = time.monotonic()
                snap_out = q.run_cmd("yamfs snapshot create cli_s0", "yamfs snapshot create cli_s0 PASS")
                clone_out = q.run_cmd("yamfs snapshot clone cli_s0 cli_c0", "yamfs snapshot clone cli_s0 -> cli_c0")
                stor_out = q.run_cmd("run /bin/p6-storage-test --full /home", "P6_STORAGE PASS", timeout_s=45.0)
                p4_ok = ("yamfs snapshot create cli_s0 PASS" in snap_out and
                         "PASS" in clone_out and
                         "P6_STORAGE PASS" in stor_out and
                         check_clean_log(strip_ansi(q.text)))
                for line in stor_out.splitlines():
                    if "P6_STORAGE" in line:
                        p4_detail = line.strip()
                        break
                if not p4_detail:
                    p4_detail = stor_out.strip()[-160:]
        results.append({"name": "p6_nvme_gpt_fatfs_scope", "passed": p3_ok,
                        "duration_s": round(time.monotonic() - t0, 2), "detail": p3_detail})
        results.append({"name": "p6_posix_yamfs_suite", "passed": p4_ok,
                        "duration_s": round(time.monotonic() - t0, 2), "detail": p4_detail})
        print(f"[P6-STEP] 3/5 p6_nvme_gpt_fatfs_scope: passed={p3_ok} ({p3_detail})", flush=True)
        print(f"[P6-STEP] 4/5 p6_posix_yamfs_suite: passed={p4_ok} ({p4_detail})", flush=True)
        if not (p3_ok and p4_ok):
            return 1

        # ---- Probe 5 (P6-GATE): Repeated SIGKILL mid-write crash consistency on NVMe + VirtIO-SCSI ----
        t0 = time.monotonic()
        create_gpt_nvme_disk(nvme_disk, total_mb=128)
        create_raw_disk(scsi_disk, size_mb=48)
        gate_ok = True
        gate_notes = []

        # Initial boot to format nvme0n1 YamFS & sd0 YamFS cleanly
        sock = f"/tmp/p6-init-{os.getpid()}.sock"
        qemu_both = base_qemu_cmd(args.iso, sock, machine="q35", smp=4) + [
            "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
            "-device", "nvme,drive=nv0,serial=YAMOSNVME03",
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"file={scsi_disk},format=raw,if=none,id=sd0d",
            "-device", "scsi-hd,drive=sd0d,bus=scsi0.0",
        ]
        with QemuSession(qemu_both, sock) as q:
            if not q.wait_boot(90.0):
                gate_ok = False
                gate_notes.append("init boot timeout")
            else:
                out = q.run_cmd("yamfs mkfs sd0 /mnt/sd0", "yamfs mkfs sd0 PASS")
                if "PASS" not in out:
                    gate_ok = False
                    gate_notes.append("sd0 mkfs failed")

        for dev_label, target_path, cycles in (("nvme", "/mnt/nvme0n1", 3), ("vscsi", "/mnt/sd0", 2)):
            for cyc in range(1, cycles + 1):
                sock = f"/tmp/p6-crash-{dev_label}-{cyc}-{os.getpid()}.sock"
                qcmd = base_qemu_cmd(args.iso, sock, machine="q35", smp=4) + [
                    "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
                    "-device", "nvme,drive=nv0,serial=YAMOSNVME03",
                    "-device", "virtio-scsi-pci,id=scsi0",
                    "-drive", f"file={scsi_disk},format=raw,if=none,id=sd0d",
                    "-device", "scsi-hd,drive=sd0d,bus=scsi0.0",
                ]
                q = QemuSession(qcmd, sock)
                q.__enter__()
                try:
                    if not q.wait_boot(90.0):
                        print(f"[P6-DBG] {dev_label}-c{cyc} boot tail:\n{strip_ansi(q.text)[-1000:]}", flush=True)
                        gate_ok = False
                        gate_notes.append(f"{dev_label}-c{cyc} boot fail")
                        break
                    start_idx = len(q.text)
                    q.sock.sendall(f"run /bin/p6-storage-test --crash-writer {target_path}\r".encode())
                    if not q.wait_for("P6_CRASH_COMMIT seq=", start_idx=start_idx, timeout_s=30.0):
                        print(f"[P6-DBG] {dev_label}-c{cyc} writer tail:\n{strip_ansi(q.text)[-1000:]}", flush=True)
                        gate_ok = False
                        gate_notes.append(f"{dev_label}-c{cyc} writer didn't reach commit")
                        break
                    # Wait briefly so next commit/write is actively mid-flight, then hard SIGKILL
                    time.sleep(0.08)
                    q.close(hard_kill=True)
                finally:
                    q.close(hard_kill=True)

            # Reboot cleanly and verify <1s recovery, 0 corrupted files, clean scrub, and atomic rollback
            sock_v = f"/tmp/p6-rec-{dev_label}-{os.getpid()}.sock"
            qcmd_v = base_qemu_cmd(args.iso, sock_v, machine="q35", smp=4) + [
                "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
                "-device", "nvme,drive=nv0,serial=YAMOSNVME03",
                "-device", "virtio-scsi-pci,id=scsi0",
                "-drive", f"file={scsi_disk},format=raw,if=none,id=sd0d",
                "-device", "scsi-hd,drive=sd0d,bus=scsi0.0",
            ]
            with QemuSession(qcmd_v, sock_v) as q:
                if not q.wait_boot(90.0):
                    print(f"[P6-DBG] {dev_label} rec boot tail:\n{strip_ansi(q.text)[-1000:]}", flush=True)
                    gate_ok = False
                    gate_notes.append(f"{dev_label} recovery boot timeout")
                else:
                    ver = q.run_cmd(f"run /bin/p6-storage-test --crash-verify {target_path}",
                                    "P6_CRASH_VERIFY", timeout_s=35.0)
                    ok_v = ("P6_CRASH_VERIFY PASS" in ver and "errors=0 rollback=ok" in ver and
                            check_clean_log(strip_ansi(q.text)))
                    if not ok_v:
                        gate_ok = False
                    line = next((ln.strip() for ln in ver.splitlines() if "P6_CRASH_VERIFY" in ln), ver[-120:])
                    gate_notes.append(f"{dev_label}: {line}")

        gate_detail = " | ".join(gate_notes)
        results.append({"name": "p6_sigkill_crash_gate", "passed": gate_ok,
                        "duration_s": round(time.monotonic() - t0, 2), "detail": gate_detail})
        print(f"[P6-STEP] 5/5 p6_sigkill_crash_gate: passed={gate_ok} ({gate_detail})", flush=True)

        total_dt = round(time.monotonic() - suite_t0, 2)
        write_reports("p6_probe", results, total_dt, os.path.join(REPO, "build"))
        passed_n = sum(1 for r in results if r["passed"])
        print(f"[P6] summary: {passed_n}/{len(results)} passed ({total_dt}s)", flush=True)
        return 0 if passed_n == len(results) else 1
    finally:
        if results and not any(r.get("name") == "p6_sigkill_crash_gate" for r in results):
            write_reports("p6_probe", results, round(time.monotonic() - suite_t0, 2),
                          os.path.join(REPO, "build"))
        for p in (nvme_disk, scsi_disk):
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    args = ap.parse_args()
    return run_probes(args)


if __name__ == "__main__":
    raise SystemExit(main())
