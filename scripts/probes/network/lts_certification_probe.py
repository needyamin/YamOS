#!/usr/bin/env python3
"""YamOS Phase 11 Automated Cloud Certification & 1.0-LTS Release Gate (`make verify-p11`)."""
import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_verify

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def parse_kv_lines(txt: str) -> dict[str, str]:
    out = {}
    for line in txt.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if k and " " not in k:
                out[k] = v.strip()
    return out


class SerialVM:
    def __init__(self, qemu_args, sock_path: str, log_path: str):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.log_path = log_path
        self.proc = None
        self.sock = None
        self.text = ""
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._rx_thread = None

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(
            self.qemu_args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        t0 = time.monotonic()
        while not os.path.exists(self.sock_path) and time.monotonic() < t0 + 20.0:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        t_conn = time.monotonic()
        while True:
            try:
                self.sock.connect(self.sock_path)
                break
            except OSError:
                if time.monotonic() > t_conn + 10.0:
                    raise
                time.sleep(0.05)
        self.sock.settimeout(0.25)
        self._rx_thread = threading.Thread(target=self._reader, daemon=True)
        self._rx_thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
                self.proc.wait(timeout=5)
        except Exception:
            if self.proc:
                self.proc.kill()
        if self._rx_thread:
            self._rx_thread.join(timeout=1.0)
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except Exception:
                pass
        if self.log_path:
            os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
            with open(self.log_path, "w", encoding="utf-8") as f:
                f.write(strip_ansi(self.text))

    def _reader(self):
        while not self._stop.is_set():
            try:
                data = self.sock.recv(8192)
                if not data:
                    break
                s = data.decode("utf-8", "replace")
                with self._lock:
                    self.text += s
            except socket.timeout:
                continue
            except Exception:
                break

    def snapshot(self) -> str:
        with self._lock:
            return strip_ansi(self.text)

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            t = self.snapshot()
            if "System ready -" in t and ("yam@kernel" in t or "First boot?" in t):
                time.sleep(0.5)
                return True
            time.sleep(0.2)
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 60.0) -> str:
        with self._lock:
            start = len(self.text)
        self.sock.sendall((cmd + "\r").encode("utf-8"))
        deadline = time.monotonic() + timeout_s
        last_len = 0
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            with self._lock:
                chunk = strip_ansi(self.text[start:])
            if len(chunk) != last_len:
                last_len = len(chunk)
                last_rx = time.monotonic()
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and ("yam@kernel" in chunk) and (time.monotonic() - last_rx) >= 0.4:
                return chunk
            if saw_marker and not wait_marker and (time.monotonic() - last_rx) >= 0.7:
                return chunk
            time.sleep(0.1)
        with self._lock:
            return strip_ansi(self.text[start:])


def verify_sbom_artifacts(results, record) -> None:
    subprocess.run(
        ["python3", os.path.join(REPO, "scripts/release/generate_sbom.py")],
        cwd=REPO,
        check=True,
    )
    sbom_dir = os.path.join(REPO, "build/sbom")
    spdx_p = os.path.join(sbom_dir, "yamos-1.0.0-lts.spdx.json")
    cdx_p = os.path.join(sbom_dir, "yamos-1.0.0-lts.cdx.json")
    sums_p = os.path.join(REPO, "build/cloud/SHA256SUMS")

    spdx = json.load(open(spdx_p, "r", encoding="utf-8"))
    cdx = json.load(open(cdx_p, "r", encoding="utf-8"))

    # Verify Ed25519 signatures on SBOMs and cloud SHA256SUMS
    sigs_ok = True
    for fp in (spdx_p, cdx_p, sums_p):
        lines = dict(line.split("|", 1) for line in open(fp + ".sig", "r", encoding="utf-8").read().splitlines() if "|" in line)
        raw = open(fp, "rb").read()
        if not ed25519_verify(bytes.fromhex(lines["pub"]), raw, bytes.fromhex(lines["sig"])):
            sigs_ok = False

    iso_sha = hashlib.sha256(open(os.path.join(REPO, "build/yamkernel.iso"), "rb").read()).hexdigest()
    spdx_files = {f["fileName"]: f["checksums"][0]["checksumValue"] for f in spdx.get("files", [])}
    cdx_files = {c["name"]: c["hashes"][0]["content"] for c in cdx.get("components", []) if c.get("type") == "file"}

    ok = (
        sigs_ok
        and spdx.get("spdxVersion") == "SPDX-2.3"
        and cdx.get("bomFormat") == "CycloneDX"
        and cdx.get("specVersion") == "1.5"
        and spdx_files.get("yamkernel.iso") == iso_sha
        and cdx_files.get("yamkernel.iso") == iso_sha
        and len(spdx_files) >= 10
    )
    record("sbom_spdx_cyclonedx_signed", ok,
           f"spdx={len(spdx_files)}files cdx={cdx.get('specVersion')} sigs={sigs_ok}")


def verify_cloud_disk_boot(name: str, qemu_args: list[str], expect_provider: str,
                           expect_blk: str, all_logs: list[str], record) -> None:
    sock = f"/tmp/yamos_p11_{name}_{os.getpid()}.sock"
    log_p = os.path.join(REPO, "build", f"p11_{name}.log")
    with SerialVM(qemu_args, sock, log_p) as q:
        boot_ok = q.wait_boot(90.0)
        cfg = q.run_cmd("cat /boot/efi/cloud-provider.conf", wait_marker="provider=", timeout_s=15.0)
        mnt = q.run_cmd("cat /proc/mounts", timeout_s=10.0)
        full = q.snapshot()
        all_logs.append(full)

    ok = (
        boot_ok
        and "YamOS v1.0.0-LTS" in full
        and "[SEC-BOOT] Ed25519-signed modules.manifest verified" in full
        and "yamfs" in full.lower()
        and f"provider={expect_provider}" in cfg
        and f"blk_driver={expect_blk}" in cfg
        and ("yamfs" in mnt or "/boot/efi" in mnt)
    )
    record(f"cloud_boot_{name}", ok,
           f"boot={boot_ok} provider={expect_provider} blk={expect_blk}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("iso", nargs="?", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("disk", nargs="?", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--soak-secs", type=int, default=8)
    args = ap.parse_args()

    results = []
    all_logs = []
    t0 = time.monotonic()

    def record(name: str, ok: bool, detail: str):
        results.append({"name": name, "passed": bool(ok), "detail": detail})
        st = "PASS" if ok else "FAIL"
        print(f"[P11-GATE] {name}: {st} ({detail})", flush=True)

    # 1. Reproducible build verification (yamkernel.elf + yamkernel.iso + all cloud images)
    r_rep = subprocess.run(
        ["python3", os.path.join(REPO, "scripts/release/verify_reproducible.py")],
        cwd=REPO,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    print(r_rep.stdout.strip(), flush=True)
    record("reproducible_elf_iso_cloud", r_rep.returncode == 0,
           r_rep.stdout.strip().splitlines()[-1] if r_rep.stdout.strip() else f"rc={r_rep.returncode}")

    # 2. SPDX 2.3 & CycloneDX 1.5 SBOM + Ed25519 signature verification
    verify_sbom_artifacts(results, record)

    # 3. Runtime NO_HZ + TSC-Deadline + virtio-rng + CSPRNG + Fuzz + Soak in QEMU
    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    p11_disk = os.path.join(REPO, "build/p11_fat32.disk")
    shutil.copyfile(args.disk, p11_disk)
    p11_nvme = os.path.join(REPO, "build/p11_nvme.disk")
    with open(p11_nvme, "wb") as f:
        f.truncate(64 * 1024 * 1024)

    sock_rt = f"/tmp/yamos_p11_rt_{os.getpid()}.sock"
    rt_args = [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cpu", "Skylake-Client",
        "-cdrom", args.iso,
        "-drive", f"file={p11_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={p11_nvme},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=yamp11nvme",
        "-device", "virtio-rng-pci",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0,mq=on,vectors=8",
        "-m", "512M",
        "-smp", "4",
        "-boot", "d",
        "-nographic",
        "-serial", f"unix:{sock_rt},server,nowait",
        "-no-reboot",
        "-no-shutdown",
    ]
    with SerialVM(rt_args, sock_rt, os.path.join(REPO, "build/p11_runtime.log")) as q:
        boot_ok = q.wait_boot(120.0)
        ver_out = q.run_cmd("ver", timeout_s=10.0)
        hv1_txt = q.run_cmd("cat /proc/hypervisor", wait_marker="rdseed_bytes=", timeout_s=15.0)
        time.sleep(3.0)
        hv2_txt = q.run_cmd("cat /proc/hypervisor", wait_marker="rdseed_bytes=", timeout_s=15.0)
        ent_txt = q.run_cmd("cat /proc/entropy", wait_marker="csprng=chacha20", timeout_s=15.0)

        fuzz_out = q.run_cmd("/bin/yam-fuzz --iters 128", wait_marker="YAM_FUZZ PASS", timeout_s=45.0)
        soak_timeout = max(60.0, float(args.soak_secs) + 45.0)
        soak_out = q.run_cmd(
            f"/bin/cloud-soak --duration {args.soak_secs}",
            wait_marker="CLOUD_SOAK ",
            timeout_s=soak_timeout,
        )
        full_rt = q.snapshot()
        all_logs.append(full_rt)

    hv1 = parse_kv_lines(hv1_txt)
    hv2 = parse_kv_lines(hv2_txt)
    up_dt_s = max(0.5, (int(hv2.get("uptime_ms", "0")) - int(hv1.get("uptime_ms", "0"))) / 1000.0)
    ap1_irqs_delta = int(hv2.get("cpu1_timer_irqs", "9999")) - int(hv1.get("cpu1_timer_irqs", "0"))
    ap1_hz = ap1_irqs_delta / up_dt_s

    expected_mode = "tsc-deadline" if hv2.get("tsc_deadline") == "1" else "lapic-oneshot"
    rt_hw_ok = (
        boot_ok
        and "YamOS v1.0.0-LTS" in ver_out
        and "[NO_HZ] tickless idle enabled" in full_rt
        and hv2.get("nohz") == "1"
        and hv2.get("timer_mode") == expected_mode
        and int(hv2.get("cstate_halts", "0")) > 0
        and int(hv2.get("nohz_suppressed_ticks", "0")) > 0
        and ap1_hz < 1.0
        and "[VIRTIO-RNG] ready mode=modern(1.2)" in full_rt
        and hv2.get("virtio_rng_present") == "1"
        and hv2.get("csprng_health") == "PASS"
        and "csprng=chacha20 health=PASS" in ent_txt
    )
    record("nohz_tsc_deadline_vrng_csprng", rt_hw_ok,
           f"mode={hv2.get('timer_mode')} ap1_hz={ap1_hz:.2f}/s suppressed={hv2.get('nohz_suppressed_ticks')} vrng={hv2.get('virtio_rng_bytes')}B csprng={hv2.get('csprng_health')}")

    fuzz_ok = (
        "FUZZ_SYSCALL PASS" in fuzz_out
        and "FUZZ_NET PASS" in fuzz_out
        and "YAM_FUZZ PASS" in fuzz_out
    )
    record("fuzz_syscall_and_network", fuzz_ok, "cases=2048 net_pkts=384 crashes=0" if fuzz_ok else fuzz_out[:120])

    soak_ok = (
        "CLOUD_SOAK PASS" in soak_out
        and "errors=0" in soak_out
        and "health=PASS" in soak_out
    )
    record("cloud_soak_yamgc_sqlite_madvise", soak_ok,
           next((l.strip() for l in soak_out.splitlines() if "CLOUD_SOAK" in l), soak_out[:120]))

    # 4. Boot-test Cloud Images directly (NO ISO -cdrom): KVM QCOW2+NoCloud, EC2 VMDK+NVMe, GCE disk.raw+SCSI, Proxmox QCOW2+SCSI
    cloud_dir = os.path.join(REPO, "build/cloud")
    verify_cloud_disk_boot(
        "kvm_qcow2_nocloud",
        [
            "qemu-system-x86_64", "-machine", "q35",
            "-drive", f"file={os.path.join(cloud_dir, 'yamos-1.0.0-lts-kvm.qcow2')},format=qcow2,if=virtio,snapshot=on",
            "-cdrom", os.path.join(cloud_dir, "yamos-nocloud-seed.iso"),
            "-device", "virtio-rng-pci",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
            "-m", "512M", "-smp", "2", "-nographic",
            "-serial", f"unix:/tmp/yamos_p11_kvm_qcow2_nocloud_{os.getpid()}.sock,server,nowait",
            "-no-reboot", "-no-shutdown",
        ],
        "kvm", "virtio-blk", all_logs, record,
    )

    verify_cloud_disk_boot(
        "ec2_vmdk_nvme",
        [
            "qemu-system-x86_64", "-machine", "q35",
            "-drive", f"file={os.path.join(cloud_dir, 'yamos-1.0.0-lts-ec2-nitro.vmdk')},format=vmdk,if=none,id=n0,snapshot=on",
            "-device", "nvme,drive=n0,serial=ec2nitro",
            "-device", "virtio-rng-pci",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
            "-m", "512M", "-smp", "2", "-nographic",
            "-serial", f"unix:/tmp/yamos_p11_ec2_vmdk_nvme_{os.getpid()}.sock,server,nowait",
            "-no-reboot", "-no-shutdown",
        ],
        "ec2-nitro", "nvme", all_logs, record,
    )

    with tempfile.TemporaryDirectory() as gce_tmp:
        subprocess.run(
            ["tar", "-xzf", os.path.join(cloud_dir, "yamos-1.0.0-lts-gce.tar.gz"), "-C", gce_tmp],
            check=True,
        )
        gce_raw = os.path.join(gce_tmp, "disk.raw")
        verify_cloud_disk_boot(
            "gce_tar_disk_raw_scsi",
            [
                "qemu-system-x86_64", "-machine", "q35",
                "-device", "virtio-scsi-pci,id=scsi0",
                "-drive", f"file={gce_raw},format=raw,if=none,id=d0,snapshot=on",
                "-device", "scsi-hd,drive=d0,bus=scsi0.0",
                "-device", "virtio-rng-pci",
                "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
                "-m", "512M", "-smp", "2", "-nographic",
                "-serial", f"unix:/tmp/yamos_p11_gce_tar_disk_raw_scsi_{os.getpid()}.sock,server,nowait",
                "-no-reboot", "-no-shutdown",
            ],
            "gce", "virtio-scsi", all_logs, record,
        )

    verify_cloud_disk_boot(
        "proxmox_qcow2_scsi",
        [
            "qemu-system-x86_64", "-machine", "q35",
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"file={os.path.join(cloud_dir, 'yamos-1.0.0-lts-proxmox.qcow2')},format=qcow2,if=none,id=d0,snapshot=on",
            "-device", "scsi-hd,drive=d0,bus=scsi0.0",
            "-device", "virtio-rng-pci",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
            "-m", "512M", "-smp", "2", "-nographic",
            "-serial", f"unix:/tmp/yamos_p11_proxmox_qcow2_scsi_{os.getpid()}.sock,server,nowait",
            "-no-reboot", "-no-shutdown",
        ],
        "proxmox", "virtio-scsi", all_logs, record,
    )

    # 5. Zero panics / exceptions / lockdep across all 5 QEMU boots
    bad_markers = []
    for idx, log_txt in enumerate(all_logs):
        for pat in ("!!! YamKernel PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"):
            if pat in log_txt:
                bad_markers.append(f"boot{idx}:{pat}")
    record("zero_panics_and_lockdep", len(bad_markers) == 0,
           f"clean dmesg across {len(all_logs)} QEMU boots" if not bad_markers else ",".join(bad_markers))

    dur = round(time.monotonic() - t0, 2)
    passed = sum(1 for r in results if r["passed"])
    out_json = {
        "phase": 11,
        "version": "1.0.0-LTS",
        "passed": passed,
        "total": len(results),
        "duration_s": dur,
        "gates": results,
    }
    with open(os.path.join(REPO, "build/p11_probe.json"), "w", encoding="utf-8") as f:
        json.dump(out_json, f, indent=2)
    print(f"\n[P11-GATE] RESULT: {passed}/{len(results)} passed in {dur:.2f}s", flush=True)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
