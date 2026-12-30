#!/usr/bin/env python3
"""
YamOS Phase 8 Hardware & Storage Automated QEMU Verification Gate
(`make verify-p8-hw` / P8-HW-GATE)

Verifies on a q35 VM with AHCI SATA, xHCI USB (MSC + HID keyboard), extra
virtio-blk scratch disks, and a host-created ext4 image:
  1. t1 Swap/zram/MGLRU: SYS_SWAP_CTL INFO (zram0 slots) + reclaim.
  2. t2 YamFS multi-disk pools:
       - 2-way mirror: format/mount/write/read, member offline -> degraded
         read from surviving replica, hot rebuild onto spare, scrub clean.
       - 3-disk RAID-Z1: same flow with parity reconstruction for degraded read.
  3. t3 ext4 interop: rw mount of a host mke2fs image, file create/write/read,
     sync, umount, then host `e2fsck -fn` must report a clean filesystem.
  4. t4 AHCI/xHCI: real block I/O on ahci0 (YamFS format+file) and usb0
     (USB Mass Storage BOT), xHCI HID keyboard enumerated; hotplug surprise
     removal + re-attach via the QEMU monitor and SYS_BUS_CTL HOTPLUG_POLL.
  5. t5 Low-speed buses + ACPI: I2C/SPI/GPIO selftest & info, ACPI FADT/AML
     table discovery and bounded AML evaluator selftest.
"""
import argparse
import codecs
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.lib.test_report import write_reports

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def make_raw(path: str, size_bytes: int) -> None:
    if os.path.exists(path):
        os.unlink(path)
    with open(path, "wb") as f:
        f.truncate(size_bytes)


def make_ext4(path: str, size_mb: int = 16) -> bool:
    make_raw(path, size_mb * 1024 * 1024)
    tool = shutil.which("mkfs.ext4") or shutil.which("mke2fs")
    if not tool:
        return False
    # The kernel's ext4 driver supports rw mounts on filesystems without
    # metadata checksums (documented ro_compat restriction), so build the
    # interop image with a feature set the guest can actually write.
    if tool.endswith("mke2fs"):
        cmd = [tool, "-t", "ext4", "-F", "-q", "-O", "^metadata_csum", path]
    else:
        cmd = [tool, "-F", "-q", "-O", "^metadata_csum", path]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return res.returncode == 0


class SerialVM:
    def __init__(self, qemu_args: list[str], sock_path: str):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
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

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc and self.proc.poll() is None:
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
        self.close()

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

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "Clock probe PASS" in clean and
                "System ready -" in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 60.0) -> str:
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
            if saw_marker and (time.monotonic() - last_rx) >= 0.6:
                break
        return strip_ansi(self.text[start_idx:])


class Monitor:
    def __init__(self, path: str):
        self.path = path
        self.sock = None

    def connect(self, timeout_s: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if os.path.exists(self.path):
                try:
                    self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.sock.connect(self.path)
                    self.sock.settimeout(0.3)
                    try:
                        self.sock.recv(4096)
                    except Exception:
                        pass
                    return True
                except OSError:
                    time.sleep(0.05)
            time.sleep(0.05)
        return False

    def cmd(self, text: str, wait_s: float = 0.4) -> str:
        if not self.sock:
            return ""
        try:
            self.sock.sendall((text + "\r\n").encode())
        except OSError:
            return ""
        time.sleep(wait_s)
        out = b""
        try:
            while True:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                out += chunk
        except Exception:
            pass
        return out.decode("utf-8", errors="replace")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def marker_line(text: str, name: str) -> str:
    for ln in text.splitlines():
        if f"P8_{name} " in ln:
            return ln.strip()
    return "missing"


def marker_pass(text: str, name: str) -> bool:
    ln = marker_line(text, name)
    return " PASS" in ln


def parse_poll(text: str) -> dict:
    for ln in text.splitlines():
        if "P8_POLL " in ln:
            out = {}
            for tok in ln.split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    try:
                        out[k] = int(v)
                    except ValueError:
                        out[k] = v
            return out
    return {}


def run(args) -> int:
    t0 = time.monotonic()
    checks = []
    fail = 0

    def record(name: str, ok: bool, detail: str):
        nonlocal fail
        status = "PASS" if ok else "FAIL"
        if not ok:
            fail += 1
        checks.append({"name": name, "passed": ok, "detail": detail[:200]})
        print(f"[P8-HW-GATE] {name}: {status} ({detail})")

    sock_path = f"/tmp/yamos-p8hw-{os.getpid()}.sock"
    mon_path = f"/tmp/yamos-p8mon-{os.getpid()}.sock"

    scratch = [f"/tmp/p8-scratch-{i}-{os.getpid()}.img" for i in range(4)]
    for p in scratch:
        make_raw(p, 1024 * 1024)  # 1 MiB (256 x 4 KiB YamFS blocks)
    ext4_img = f"/tmp/p8-ext4-{os.getpid()}.img"
    ahci_img = f"/tmp/p8-ahci-{os.getpid()}.img"
    usb_img = f"/tmp/p8-usb-{os.getpid()}.img"
    make_raw(ahci_img, 4 * 1024 * 1024)
    make_raw(usb_img, 4 * 1024 * 1024)
    ext4_made = make_ext4(ext4_img, 16)
    if not ext4_made:
        record("ext4_image_created", False, "mkfs.ext4/mke2fs not available")

    qemu_args = [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cdrom", args.iso,
        "-drive", f"file={args.disk},format=raw,if=none,id=root",
        "-device", "virtio-blk-pci,drive=root",
    ]
    for i, p in enumerate(scratch):
        qemu_args += ["-drive", f"file={p},format=raw,if=none,id=scr{i}",
                      "-device", f"virtio-blk-pci,drive=scr{i}"]
    qemu_args += [
        "-drive", f"file={ext4_img},format=raw,if=none,id=ext4d",
        "-device", "virtio-blk-pci,drive=ext4d",
        "-drive", f"file={ahci_img},format=raw,if=none,id=sata0",
        "-device", "ide-hd,drive=sata0,bus=ide.0",
        "-device", "qemu-xhci,id=xhci",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-drive", f"file={usb_img},format=raw,if=none,id=usbdisk",
        "-device", "usb-storage,drive=usbdisk,id=usbmsc0,bus=xhci.0",
        "-device", "usb-kbd,id=usbkbd,bus=xhci.0",
        "-serial", f"unix:{sock_path},server=on,wait=off",
        "-monitor", f"unix:{mon_path},server=on,wait=off",
        "-display", "none",
        "-m", "512M",
        "-smp", "2",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]

    full_log = ""
    try:
        with SerialVM(qemu_args, sock_path) as vm:
            booted = vm.wait_boot(timeout_s=120.0)
            record("boot_q35_ahci_xhci", booted,
                   "boot complete" if booted else "boot timeout")
            if not booted:
                full_log = strip_ansi(vm.text)
                print("=== BOOT LOG TAIL ===")
                print(full_log[-3000:])
                return finish(checks, fail, t0, args)
            clean_boot = strip_ansi(vm.text)
            boot_has = all(s in clean_boot for s in ("[AHCI]", "[XHCI]"))
            record("drivers_probed_at_boot", boot_has,
                   "AHCI+xHCI banners" if boot_has else "missing AHCI/XHCI boot banner")

            out = vm.run_cmd(
                "run /bin/p8-hw-test --scratch vd1,vd2,vd3,vd4 --ext4 vd5 "
                "--ahci ahci0 --usb usb0",
                wait_marker="P8_HW_TEST ", timeout_s=240.0)
            record("swap_zram_mglru", marker_pass(out, "SWAP"), marker_line(out, "SWAP"))
            record("yamfs_mirror_pool_degraded_rebuild_scrub",
                   marker_pass(out, "YAMFS_MIRROR"), marker_line(out, "YAMFS_MIRROR"))
            record("yamfs_raidz_pool_degraded_rebuild_scrub",
                   marker_pass(out, "YAMFS_RAIDZ"), marker_line(out, "YAMFS_RAIDZ"))
            record("ext4_rw_mount_io", marker_pass(out, "EXT4"), marker_line(out, "EXT4"))
            record("ahci_sata_io", marker_pass(out, "AHCI"), marker_line(out, "AHCI"))
            record("xhci_usb_msc_hid", marker_pass(out, "XHCI"), marker_line(out, "XHCI"))
            record("bus_i2c_spi_gpio_acpi", marker_pass(out, "BUS_ACPI"),
                   marker_line(out, "BUS_ACPI"))
            record("p8_hw_suite_overall", marker_pass(out, "HW_TEST"),
                   marker_line(out, "HW_TEST"))

            # Hotplug: surprise removal of the USB mass-storage device, then re-attach.
            mon = Monitor(mon_path)
            mon_ok = mon.connect()
            if mon_ok:
                mon.cmd("device_del usbmsc0")
            time.sleep(1.0)
            p1_out = vm.run_cmd("run /bin/p8-hw-test --poll", wait_marker="P8_POLL ",
                                timeout_s=40.0)
            p1 = parse_poll(p1_out)
            removed_ok = (mon_ok and p1.get("xhci_msc") == 0 and
                          p1.get("xhci_hotplug", 0) >= 1 and
                          p1.get("xhci_hid") == 1)
            record("xhci_hotplug_surprise_removal", removed_ok,
                   f"monitor={mon_ok} poll={p1}")

            if mon_ok:
                # device_del drops the -drive if=none backend, so create a
                # fresh backend for the re-attached mass-storage device.
                mon.cmd(f"drive_add 0 if=none,id=usbdisk2,file={usb_img},format=raw")
                mon.cmd("device_add usb-storage,drive=usbdisk2,id=usbmsc0,bus=xhci.0")
            time.sleep(2.0)
            p2_out = vm.run_cmd("run /bin/p8-hw-test --poll", wait_marker="P8_POLL ",
                                timeout_s=40.0)
            p2 = parse_poll(p2_out)
            attached_ok = (mon_ok and p2.get("xhci_msc") == 1 and
                           p2.get("xhci_hotplug", 0) >= 2)
            record("xhci_hotplug_reattach", attached_ok,
                   f"monitor={mon_ok} poll={p2}")
            mon.close()

            full_log = strip_ansi(vm.text)
            faults = sum(full_log.count(bad) for bad in
                         ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"))
            record("zero_kernel_faults", faults == 0, f"faults={faults}")
    finally:
        for p in scratch + [ahci_img, usb_img]:
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    # Host-side e2fsck on the ext4 image written by the guest.
    if ext4_made:
        e2fsck = shutil.which("e2fsck")
        if e2fsck:
            res = subprocess.run([e2fsck, "-fn", ext4_img],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            out_txt = res.stdout.decode("utf-8", errors="replace").strip()
            clean = (res.returncode == 0)
            record("ext4_host_e2fsck_clean", clean,
                   f"rc={res.returncode} {out_txt.splitlines()[-1] if out_txt else ''}")
        else:
            record("ext4_host_e2fsck_clean", False, "e2fsck not available")
    if os.path.exists(ext4_img):
        try:
            os.unlink(ext4_img)
        except OSError:
            pass

    return finish(checks, fail, t0, args)


def finish(checks, fail, t0, args) -> int:
    dt = time.monotonic() - t0
    write_reports("verify-p8-hw", checks, dt, os.path.join(REPO, "build"))
    total = len(checks)
    print(f"[P8-HW-GATE] RESULT: {total - fail}/{total} passed in {dt:.1f}s")
    if fail:
        print(f"[P8-HW-GATE] FAIL ({fail} failing check(s))")
        return 1
    print("[P8-HW-GATE] PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS Phase 8 hardware/storage gate")
    ap.add_argument("--iso", default="build/yamos.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    args = ap.parse_args()
    if not os.path.exists(args.iso):
        print(f"[P8-HW-GATE] ISO not found: {args.iso}", file=sys.stderr)
        return 1
    if not os.path.exists(args.disk):
        print(f"[P8-HW-GATE] disk image not found: {args.disk}", file=sys.stderr)
        return 1
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
