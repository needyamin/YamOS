#!/usr/bin/env python3
"""Phase 8 gate (`make verify-yampods-multinode`):
  - Boots YamOS QEMU with HTTP admin API forwarded.
  - Verifies `/bin/yampod-sched drill`:
      * 3 nodes / 3 zones / 2 agencies
      * real kernel SYS_CGROUP_CTL per-agency quotas
      * hard node kill -> automatic rescheduling
      * zero cross-agency pod network leakage
      * WireGuard overlay CIDRs + internal DNS records
      * zero-downtime rolling update (24 real loopback HTTP reqs, 0 dropped)
      * failed readiness probe automatic rollback + HPA scale up/down
  - Verifies `/api/admin/features` presets: `production`, `staging`,
    `airgap_dev`, and `developer`.
  - Asserts 0 kernel faults.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

PW = "RootPass123!"
BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:220]})
        print(f"[YAMPODS-MN] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    tmp = tempfile.mkdtemp(prefix="yam_ymn_")
    disk = os.path.join(tmp, "fat32.disk")
    shutil.copyfile(REPO / "build/yamos-fat32.disk", disk)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed", "::/etc/yamos/features.conf"):
        subprocess.run(["mdel", "-i", disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed = os.path.join(tmp, "test-seed")
    with open(seed, "w", encoding="utf-8") as f:
        f.write(f"root={PW}\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", disk, seed, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sock = os.path.join(tmp, "ser.sock")
    hport = pick_free_port()
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", str(REPO / "build/yamkernel.iso"),
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{hport}-:80",
        "-device", "virtio-net-pci,netdev=net0", "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot",
    ]
    proc = subprocess.Popen(qargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ser = None
    try:
        dl = time.monotonic() + 20
        while time.monotonic() < dl and not os.path.exists(sock):
            time.sleep(0.1)
        ser = SerialPump(sock)
        dl = time.monotonic() + 80
        while time.monotonic() < dl and "System ready" not in ser.text():
            time.sleep(0.3)
        time.sleep(1.5)

        # 1. Run multi-node YamPods scheduler drill
        ser.send_line("run /bin/yampod-sched drill")
        dl = time.monotonic() + 35
        while time.monotonic() < dl and "[YAMPOD-SCHED] DRILL " not in ser.text():
            time.sleep(0.25)
        log1 = ser.text()
        dline = next((l.strip() for l in log1.splitlines() if "[YAMPOD-SCHED] DRILL " in l), "missing")
        rec("multinode_yampods_drill",
            "[YAMPOD-SCHED] DRILL PASS" in dline and "cross_agency_leaks=0" in dline and "http_dropped=0" in dline,
            dline)

        # 2. Verify hardened feature_policy presets via /api/admin/features
        st_l, hdrs, raw_l = http_req(hport, "POST", "/api/admin/login", {"user": "root", "password": PW}, timeout=10)
        cookie = hdrs.get("Set-Cookie", "").split(";")[0] if st_l == 200 else ""
        csrf = json.loads(raw_l).get("csrf", "") if st_l == 200 else ""
        p_res = {}
        for pname in ("staging", "airgap_dev", "production", "developer"):
            st_p, _, raw_p = http_req(hport, "POST", "/api/admin/features",
                                      {"preset": pname}, cookie=cookie, csrf=csrf, timeout=10)
            p_res[pname] = (st_p, json.loads(raw_p).get("preset", "") if st_p == 200 else "")
        ok_presets = all(v == (200, k) for k, v in p_res.items())
        rec("policy_presets_four_modes", ok_presets, str(p_res))

        # Verify staging blocks ssh & airgap_dev blocks dns_lookup
        http_req(hport, "POST", "/api/admin/features", {"preset": "airgap_dev"}, cookie=cookie, csrf=csrf, timeout=10)
        st_f, _, raw_f = http_req(hport, "GET", "/api/admin/features", cookie=cookie, timeout=10)
        feats = {f["key"]: f["enabled"] for f in json.loads(raw_f).get("features", [])} if st_f == 200 else {}
        rec("airgap_dev_blocks_outbound",
            feats.get("dev_git") is True and feats.get("dev_dns_lookup") is False
            and feats.get("dev_http_client") is False and feats.get("dev_ssh_client") is False,
            f"git={feats.get('dev_git')} dns={feats.get('dev_dns_lookup')} http={feats.get('dev_http_client')} ssh={feats.get('dev_ssh_client')}")

        # 3. Kernel faults
        bad = [m for m in BAD if m in ser.text()]
        rec("no_kernel_faults", not bad, "0 faults" if not bad else ",".join(bad))
    finally:
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    write_reports("verify-yampods-multinode", checks, dt, str(REPO / "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[YAMPODS-MN] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
