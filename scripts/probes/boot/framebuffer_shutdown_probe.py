#!/usr/bin/env python3
"""Phase 4 exit-gate probe: /dev/fb0 framebuffer + graceful shutdown persistence.

Verifies the Phase 4 exit criteria that need their own QEMU lifecycle:
  1. Graphical QEMU (`-vga std -display none`): boot clean, run
     `/bin/p4-fb-test` and require `P4_FB PASS` (ioctl query + pread/pwrite +
     MAP_SHARED mmap coherence + bounds check).
  2. Write-then-graceful-shutdown: create YamFS on NVMe, write a marker file,
     issue `shutdown`, require QEMU to exit via ACPI S5 and the serial log to
     contain `[SHUTDOWN] ordered stop complete ... dirty_pages=0` with
     `sync=0` and `bcache=0`.
  3. Reboot a fresh QEMU on the same NVMe image and verify the YamFS file
     survived with identical content.
  4. Headless serial boot (`-vga none`): boot stays clean (no `[ FAIL ]`,
     PANIC, LOCKDEP, exception) and `/bin/p4-fb-test` reports
     `P4_FB ENODEV headless-ok`.

usage: fb_shutdown_probe.py [ISO] [DISK]
exit: 0 = all checks passed
"""
import codecs
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class SerialVM:
    def __init__(self, qemu_args, sock_path, log_path):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.log_path = log_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""
        self._log_fp = None

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20.0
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
        self._log_fp = open(self.log_path, "w", encoding="utf-8",
                            errors="replace", buffering=1)
        return self

    def close(self):
        if self._log_fp:
            try:
                self._log_fp.flush()
                self._log_fp.close()
            except OSError:
                pass
            self._log_fp = None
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
        try:
            r, _, _ = select.select([self.sock], [], [], timeout_s)
        except (OSError, ValueError):
            return ""
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, OSError):
            return ""
        if not chunk:
            time.sleep(0.02)
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        if self._log_fp:
            self._log_fp.write(strip_ansi(decoded))
            self._log_fp.flush()
        return decoded

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "System ready -" in clean and
                "Clock probe PASS" in clean and
                "[MTLS-ADMIN]" in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 45.0) -> str:
        start_idx = len(self.text)
        if self.sock:
            try:
                self.sock.sendall((cmd + "\r").encode())
            except OSError:
                pass
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and (time.monotonic() - last_rx) >= 0.7:
                break
        return strip_ansi(self.text[start_idx:])


def make_qemu_args(iso, disk, nvme_disk, sock, headless=False, allow_shutdown=False):
    args = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=yamp4nvme",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-serial", f"unix:{sock},server=on,wait=off",
        "-display", "none",
        "-vga", "none" if headless else "std",
        "-m", "512M",
        "-smp", "2",
        "-boot", "d",
    ]
    if not allow_shutdown:
        args += ["-no-reboot", "-no-shutdown"]
    return args


def clean_log(text: str) -> bool:
    return ("[ FAIL ]" not in text and "PANIC" not in text and
            "[LOCKDEP]" not in text and "Kernel EXCEPTION" not in text)


def main() -> int:
    iso = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build/yamkernel.iso")
    src_disk = sys.argv[2] if len(sys.argv) > 2 else os.path.join(REPO, "build/yamos-fat32.disk")
    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    disk = os.path.join(REPO, "build/p4g_fat32.disk")
    shutil.copyfile(src_disk, disk)
    nvme_disk = os.path.join(REPO, "build/p4g_nvme.disk")
    with open(nvme_disk, "wb") as f:
        f.truncate(64 * 1024 * 1024)

    results = []
    t0 = time.monotonic()

    def record(name: str, ok: bool, detail: str):
        results.append((name, bool(ok), detail))
        print(f"[P4-GATE] {name}: {'PASS' if ok else 'FAIL'} ({detail})")

    pid = os.getpid()
    sock1 = f"/tmp/yamos_p4g_gfx_{pid}.sock"
    sock2 = f"/tmp/yamos_p4g_reboot_{pid}.sock"
    sock3 = f"/tmp/yamos_p4g_headless_{pid}.sock"

    # ---- 1. Graphical QEMU: /dev/fb0 read/write/mmap/ioctl ----
    gfx_fb_ok = False
    shutdown_ok = False
    gfx_boot_ok = False
    try:
        with SerialVM(make_qemu_args(iso, disk, nvme_disk, sock1,
                                     headless=False, allow_shutdown=True),
                      sock1, os.path.join(REPO, "build", "p4_gate_graphical.log")) as q:
            gfx_boot_ok = q.wait_boot(120.0)
            if gfx_boot_ok:
                fb_out = q.run_cmd("/bin/p4-fb-test", wait_marker="P4_FB ", timeout_s=25.0)
                fb_line = next((ln.strip() for ln in fb_out.splitlines() if "P4_FB " in ln), "")
                gfx_fb_ok = ("P4_FB PASS" in fb_out and "mmap=ok" in fb_out and
                             "pwrite=ok" in fb_out and "bounds=ok" in fb_out)
                record("fb0_graphical_read_write_mmap_ioctl", gfx_fb_ok,
                       fb_line if fb_line else "no P4_FB output")
            else:
                record("fb0_graphical_read_write_mmap_ioctl", False, "graphical boot failed")

            if gfx_boot_ok:
                mk = q.run_cmd("yamfs mkfs nvme0n1 /mnt/yamfs", wait_marker="PASS", timeout_s=30.0)
                q.run_cmd('/bin/ysh -c echo p4-persist-ok > /mnt/yamfs/p4-persist.txt',
                          timeout_s=10.0)
                wcheck = q.run_cmd("cat /mnt/yamfs/p4-persist.txt",
                                   wait_marker="p4-persist-ok", timeout_s=10.0)
                q.run_cmd("shutdown", wait_marker="[SHUTDOWN] ordered stop complete",
                          timeout_s=30.0)
                exit_deadline = time.monotonic() + 45.0
                while time.monotonic() < exit_deadline and q.proc.poll() is None:
                    q.pump_once(0.2)
                rc = q.proc.poll()
                log_text = strip_ansi(q.text)
                sd_lines = [ln for ln in log_text.splitlines() if "[SHUTDOWN]" in ln]
                sd_line = sd_lines[-1].strip() if sd_lines else ""
                m_dirty = re.search(r"dirty_pages=(\d+)", sd_line)
                m_sync = re.search(r"sync=(-?\d+)", sd_line)
                m_bc = re.search(r"bcache=(-?\d+)", sd_line)
                acpi_s5 = "[ACPI] S5" in log_text
                shutdown_ok = (
                    "PASS" in mk and "p4-persist-ok" in wcheck and
                    "ordered stop complete" in sd_line and
                    bool(m_dirty and int(m_dirty.group(1)) == 0) and
                    bool(m_sync and int(m_sync.group(1)) == 0) and
                    bool(m_bc and int(m_bc.group(1)) == 0) and
                    acpi_s5 and rc is not None and clean_log(log_text)
                )
                record("graceful_shutdown_zero_dirty_and_s5", shutdown_ok,
                       f"qemu_exit={rc is not None} s5={acpi_s5} "
                       f"dirty={m_dirty.group(1) if m_dirty else 'N/A'} "
                       f"sync={m_sync.group(1) if m_sync else 'N/A'} "
                       f"bcache={m_bc.group(1) if m_bc else 'N/A'}")
            else:
                record("graceful_shutdown_zero_dirty_and_s5", False, "graphical boot failed")
    except Exception as ex:  # noqa: BLE001
        record("fb0_graphical_read_write_mmap_ioctl", False, f"exception: {ex}")
        record("graceful_shutdown_zero_dirty_and_s5", False, f"exception: {ex}")

    # ---- 2. Reboot on the same NVMe image: YamFS file must survive ----
    try:
        with SerialVM(make_qemu_args(iso, disk, nvme_disk, sock2,
                                     headless=False, allow_shutdown=False),
                      sock2, os.path.join(REPO, "build", "p4_gate_reboot.log")) as q:
            boot_ok = q.wait_boot(120.0)
            pers = q.run_cmd("cat /mnt/nvme0n1/p4-persist.txt",
                             wait_marker="p4-persist-ok", timeout_s=15.0) if boot_ok else ""
            log2 = strip_ansi(q.text)
            ok = boot_ok and "p4-persist-ok" in pers and clean_log(log2)
            record("yamfs_persists_across_reboot", ok,
                   f"boot={boot_ok} file={'p4-persist-ok' in pers} clean={clean_log(log2)}")
    except Exception as ex:  # noqa: BLE001
        record("yamfs_persists_across_reboot", False, f"exception: {ex}")

    # ---- 3. Headless serial boot (-vga none): -ENODEV fallback, clean log ----
    try:
        with SerialVM(make_qemu_args(iso, disk, nvme_disk, sock3,
                                     headless=True, allow_shutdown=False),
                      sock3, os.path.join(REPO, "build", "p4_gate_headless.log")) as q:
            boot_ok = q.wait_boot(120.0)
            fb_out = q.run_cmd("/bin/p4-fb-test", wait_marker="P4_FB ", timeout_s=25.0) if boot_ok else ""
            fb_line = next((ln.strip() for ln in fb_out.splitlines() if "P4_FB " in ln), "")
            log3 = strip_ansi(q.text)
            ok = boot_ok and "P4_FB ENODEV headless-ok" in fb_out and clean_log(log3)
            record("fb0_headless_enodev_clean_boot", ok,
                   f"boot={boot_ok} enodev={'P4_FB ENODEV headless-ok' in fb_out} "
                   f"clean={clean_log(log3)} {fb_line}")
    except Exception as ex:  # noqa: BLE001
        record("fb0_headless_enodev_clean_boot", False, f"exception: {ex}")

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n[P4-GATE] RESULT: {passed}/{total} passed in {time.monotonic() - t0:.1f}s")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
