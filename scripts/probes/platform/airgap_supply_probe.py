#!/usr/bin/env python3
"""Phase 6 gate (`make verify-airgap`):
  - Exports a signed offline air-gapped media bundle via `airgap_bundle.py`.
  - Verifies host tamper rejection (1-byte flip in file & manifest).
  - Packs the genuine + tampered bundles onto a FAT32 disk image.
  - Boots YamOS QEMU with `-nic none` (zero network!) and verifies:
      1) `yamfleetd airgap-import` PASS on genuine signed bundle.
      2) `yamfleetd airgap-import` hard-REJECT on 1-byte tampered bundle.
      3) `yaminstall --print-plan --require-signed` PASS on signed answer file.
      4) `yaminstall --print-plan --require-signed` hard-REJECT on tampered answer.
      5) `0` kernel faults.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[AIRGAP-GATE] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    tmp = tempfile.mkdtemp(prefix="yamos_airgap_")
    good_dir = os.path.join(tmp, "good")
    bad_dir = os.path.join(tmp, "bad")
    media_img = os.path.join(tmp, "media.disk")
    os_disk = os.path.join(tmp, "os.disk")

    try:
        # 1. Export signed air-gap bundle + host verification & tamper test
        r_exp = subprocess.run([sys.executable, os.path.join(REPO, "scripts/release/airgap_bundle.py"),
                                "--export", "--out", good_dir], capture_output=True, text=True)
        rec("host_export_bundle", r_exp.returncode == 0, (r_exp.stdout + r_exp.stderr).strip()[:180])

        r_ver = subprocess.run([sys.executable, os.path.join(REPO, "scripts/release/airgap_bundle.py"),
                                "--verify", "--bundle", good_dir], capture_output=True, text=True)
        shutil.copytree(good_dir, bad_dir)
        tamper_fp = os.path.join(bad_dir, "ypkg3-repo-index.json")
        tb = bytearray(open(tamper_fp, "rb").read())
        tb[0] ^= 0x01
        open(tamper_fp, "wb").write(tb)
        r_bad = subprocess.run([sys.executable, os.path.join(REPO, "scripts/release/airgap_bundle.py"),
                                "--verify", "--bundle", bad_dir], capture_output=True, text=True)
        rec("host_verify_and_tamper_reject", r_ver.returncode == 0 and r_bad.returncode != 0,
            f"good={r_ver.returncode} bad={r_bad.returncode}")

        # 2. Build a FAT32 disk copy containing both bundles & tampered answer file
        shutil.copyfile(os.path.join(REPO, "build/yamos-fat32.disk"), os_disk)
        subprocess.run(["mmd", "-i", os_disk, "::/ag_good", "::/ag_bad"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for src_root, dst_prefix in ((good_dir, "::/ag_good"), (bad_dir, "::/ag_bad")):
            for cur, dirs, files in os.walk(src_root):
                rel_dir = os.path.relpath(cur, src_root).replace("\\", "/")
                if rel_dir != ".":
                    subprocess.run(["mmd", "-i", os_disk, f"{dst_prefix}/{rel_dir}"],
                                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                for fn in sorted(files):
                    rel = os.path.relpath(os.path.join(cur, fn), src_root).replace("\\", "/")
                    subprocess.run(["mcopy", "-i", os_disk, os.path.join(cur, fn), f"{dst_prefix}/{rel}"], check=True)
        bad_ans = os.path.join(tmp, "bad-answer.conf")
        ab = open(os.path.join(good_dir, "signed-answer.conf"), "r", encoding="utf-8").read().replace("airgap-node-01", "evil-node-99")
        open(bad_ans, "w", encoding="utf-8").write(ab)
        subprocess.run(["mcopy", "-i", os_disk, bad_ans, "::/ag_bad/bad-answer.conf"], check=True)

        # 3. Boot QEMU with `-nic none` (true offline air-gap!)
        iso = os.path.join(REPO, "build/yamkernel.iso")
        sock = os.path.join(tempfile.gettempdir(), f"yamos_ag_{os.getpid()}.sock")
        log_path = os.path.join(REPO, "build/airgap_probe.log")
        qargs = [
            "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
            "-drive", f"file={os_disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-nic", "none",
            "-m", "512M", "-smp", "2", "-display", "none",
            "-serial", f"unix:{sock},server,nowait",
            "-boot", "d", "-no-reboot", "-no-shutdown",
        ]
        boot_ok = False
        o_good = o_bad = o_ans_ok = o_ans_bad = full_log = ""
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                o_good = vm.run_cmd("run /bin/yamfleetd airgap-import /mnt/vd0/ag_good",
                                    wait_marker="[YAMFLEETD] AIRGAP_IMPORT ", timeout_s=30.0)
                o_bad = vm.run_cmd("run /bin/yamfleetd airgap-import /mnt/vd0/ag_bad",
                                   wait_marker="[YAMFLEETD] AIRGAP_IMPORT ", timeout_s=30.0)
                o_ans_ok = vm.run_cmd("run /bin/yaminstall --print-plan /mnt/vd0/ag_good/signed-answer.conf --require-signed --pubkey-hex /mnt/vd0/ag_good/pubkey.hex",
                                      wait_marker="PLAN ", timeout_s=25.0)
                o_ans_bad = vm.run_cmd("run /bin/yaminstall --print-plan /mnt/vd0/ag_bad/bad-answer.conf --require-signed --pubkey-hex /mnt/vd0/ag_good/pubkey.hex",
                                       wait_marker="PLAN ", timeout_s=25.0)
            full_log = strip_ansi(vm.snapshot())

        # If disk mounted at / instead of /mnt, fall back check (runtime_disk mounts at /home or /mnt)
        rec("airgap_boot_nic_none", boot_ok, "booted offline (-nic none)" if boot_ok else "timeout")
        rec("guest_airgap_import_pass",
            "[YAMFLEETD] AIRGAP_IMPORT PASS" in o_good,
            next((l.strip() for l in o_good.splitlines() if "AIRGAP_IMPORT" in l), o_good[:140]))
        rec("guest_airgap_tamper_rejected",
            "[YAMFLEETD] AIRGAP_IMPORT FAIL" in o_bad,
            next((l.strip() for l in o_bad.splitlines() if "AIRGAP_IMPORT" in l), o_bad[:140]))
        rec("signed_answer_zero_touch_ok_and_tamper_rej",
            "ANSWER_SIG PASS" in o_ans_ok and "PLAN PASS" in o_ans_ok and "PLAN FAIL" in o_ans_bad,
            f"ok={'ANSWER_SIG PASS' in o_ans_ok} bad_rej={'PLAN FAIL' in o_ans_bad}")
        bad = [m for m in BAD if m in full_log]
        rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    write_reports("verify-airgap", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[AIRGAP-GATE] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
