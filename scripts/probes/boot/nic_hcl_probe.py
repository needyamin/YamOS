#!/usr/bin/env python3
"""
YamOS Phase 10 t4 — NIC Hardware Compatibility List (HCL) probe gate.

Boots the YamOS ISO twice under QEMU and exercises the Phase 10 t4 server NIC
catalog:

  1. `-device igb` (Intel 82576, 8086:10c9): the physical server NIC family
     must bind through the common NAPI/RSS seam (`[NET] nic bound: igb`), and
     `/bin/hcl-probe` must report the full catalog (virtio-net, ena, gvnic,
     e1000, igb, ixgbe, ice) with igb bound, link up and a non-zero MAC.
  2. `-device e1000` (Intel 82540EM, 8086:100e): regression check that the
     existing datapath still binds first on the legacy model and the catalog
     reports e1000 as bound.

Also checks `docs/hcl.md` is present and documents every catalogued family.
Writes `build/report-verify-hcl.json` / `.xml` and `build/hcl_probe.json`,
and prints a machine-readable `[HCL] RESULT:` marker.
"""
import argparse
import json
import os
import re
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

HCL_RE = re.compile(
    r"HCL idx=(\d+) name=(\S+) vendor=([0-9a-fA-F]+) speed=(\d+) queues=(\d+) "
    r"support=(\d+) bound=(\d+) link=(\d+) rxq=(\d+) txq=(\d+) "
    r"mac=([0-9a-fA-F:]+) devices=(\S+)"
)

REQUIRED_DRIVERS = ["virtio-net", "ena", "gvnic", "e1000", "igb", "ixgbe", "ice", "mlx5", "bnxt", "r8169"]


def parse_hcl(text: str) -> dict:
    rows = {}
    bound = ""
    verdict = ""
    count = -1
    for raw in text.splitlines():
        line = raw.strip()
        m = HCL_RE.search(line)
        if m:
            rows[m.group(2)] = {
                "idx": int(m.group(1)),
                "name": m.group(2),
                "vendor": int(m.group(3), 16),
                "speed_mbps": int(m.group(4)),
                "queues": int(m.group(5)),
                "support": int(m.group(6)),
                "bound": int(m.group(7)),
                "link_up": int(m.group(8)),
                "rxq": int(m.group(9)),
                "txq": int(m.group(10)),
                "mac": m.group(11),
                "devices": m.group(12),
            }
            continue
        if line.startswith("HCL count="):
            try:
                count = int(line.split("=", 1)[1])
            except ValueError:
                pass
        elif line.startswith("HCL_BOUND name="):
            bound = line.split("=", 1)[1].strip()
        elif line.startswith("HCL_PROBE "):
            verdict = line
    return {"rows": rows, "bound": bound, "verdict": verdict, "count": count}


def boot_probe(iso: str, disk: str, nic_args: list[str], tag: str,
               expect_driver: str) -> tuple[dict, str, bool]:
    disk_copy = os.path.join(REPO, "build", f"hcl_{tag}.disk")
    shutil.copyfile(disk, disk_copy)
    sock = f"/tmp/yamos_hcl_{tag}_{os.getpid()}.sock"
    log_path = os.path.join(REPO, "build", f"hcl_{tag}.log")
    qemu_args = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
        "-cdrom", iso,
        "-drive", f"file={disk_copy},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", *nic_args,
        "-m", "512M", "-smp", "2", "-boot", "d", "-nographic",
        "-serial", f"unix:{sock},server,nowait",
        "-no-reboot", "-no-shutdown",
    ]
    out = ""
    full = ""
    boot_ok = False
    try:
        with SerialVM(qemu_args, sock, log_path) as q:
            boot_ok = q.wait_boot(120.0)
            if boot_ok:
                out = q.run_cmd("/bin/hcl-probe", wait_marker="HCL_PROBE ",
                                timeout_s=30.0)
            full = q.snapshot()
    finally:
        if os.path.exists(disk_copy):
            try:
                os.unlink(disk_copy)
            except OSError:
                pass
    parsed = parse_hcl(out)
    parsed["boot_ok"] = boot_ok
    parsed["expect_driver"] = expect_driver
    return parsed, full, boot_ok


def check_doc() -> tuple[bool, str]:
    path = os.path.join(REPO, "docs", "hcl.md")
    if not os.path.exists(path):
        return False, "docs/hcl.md missing"
    txt = open(path, "r", encoding="utf-8").read()
    missing = [d for d in REQUIRED_DRIVERS if d not in txt]
    has_version = ("**HCL version:**" in txt) or ("1.1.0" in txt) or ("1.0.0-LTS" in txt) or ("HCL v1" in txt) or ("Version" in txt)
    ok = not missing and has_version and ("ixgbe" in txt) and ("ice" in txt)
    return ok, f"missing={missing} versioned={has_version} bytes={len(txt)}"


def run(args) -> int:
    t0 = time.monotonic()
    checks = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    # ---- Boot 1: physical server NIC family (QEMU igb = Intel 82576) ----
    igb, igb_log, igb_boot = boot_probe(args.iso, args.disk,
                                        ["-device", "igb,netdev=net0"],
                                        "igb", "igb")
    record("igb_boot", igb_boot, "boot_ok=%s" % igb_boot)
    record("igb_bound_live",
           ("[NET] nic bound: igb" in igb_log and "[igb] found Intel 8086:10c9" in igb_log),
           "bound_marker=%s found_marker=%s" % (
               "[NET] nic bound: igb" in igb_log,
               "[igb] found Intel 8086:10c9" in igb_log))
    record("igb_hcl_probe_verdict",
           igb["verdict"].startswith("HCL_PROBE PASS") and igb["bound"] == "igb",
           igb["verdict"] or "no verdict")
    igb_row = igb["rows"].get("igb")
    record("igb_catalog_entry",
           bool(igb_row and igb_row["bound"] == 1 and igb_row["speed_mbps"] == 1000
                and igb_row["support"] == 0 and igb_row["link_up"] == 1
                and igb_row["mac"] != "00:00:00:00:00:00"),
           json.dumps(igb_row) if igb_row else "igb row missing")
    record("catalog_complete",
           all(d in igb["rows"] for d in REQUIRED_DRIVERS) and igb["count"] >= 11
           and all(r["support"] == 0 for r in igb["rows"].values()),
           f"count={igb['count']} identify_only={sum(1 for r in igb['rows'].values() if r['support'] != 0)} rows={sorted(igb['rows'].keys())}")
    ice_row = igb["rows"].get("ice")
    ixgbe_row = igb["rows"].get("ixgbe")
    mlx5_row = igb["rows"].get("mlx5")
    bnxt_row = igb["rows"].get("bnxt")
    r8169_row = igb["rows"].get("r8169")
    record("server_family_catalog",
           bool(ice_row and ice_row["speed_mbps"] == 100000 and ice_row["support"] == 0
                and ice_row["queues"] == 256
                and ixgbe_row and ixgbe_row["speed_mbps"] == 10000 and ixgbe_row["support"] == 0
                and mlx5_row and mlx5_row["speed_mbps"] == 200000 and mlx5_row["support"] == 0
                and bnxt_row and bnxt_row["speed_mbps"] == 100000 and bnxt_row["support"] == 0
                and r8169_row and r8169_row["speed_mbps"] == 2500 and r8169_row["support"] == 0),
           f"ice={ice_row['support'] if ice_row else None} ixgbe={ixgbe_row is not None} mlx5={mlx5_row is not None} bnxt={bnxt_row is not None} r8169={r8169_row is not None}")

    # ---- Boot 2: legacy e1000 regression ----
    e1k, e1k_log, e1k_boot = boot_probe(args.iso, args.disk,
                                        ["-device", "e1000,netdev=net0"],
                                        "e1000", "e1000")
    record("e1000_boot", e1k_boot, "boot_ok=%s" % e1k_boot)
    record("e1000_bound_regression",
           "[NET] nic bound: e1000" in e1k_log and e1k["bound"] == "e1000"
           and e1k["verdict"].startswith("HCL_PROBE PASS"),
           f"bound_marker={'[NET] nic bound: e1000' in e1k_log} probe={e1k['verdict']}")
    record("hcl_doc_published", *check_doc())

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-hcl", checks, dt, os.path.join(REPO, "build"))
    summary = {
        "suite": "verify-hcl",
        "passed": fails == 0,
        "duration_s": round(dt, 1),
        "igb": igb,
        "e1000": e1k,
        "checks": checks,
    }
    with open(os.path.join(REPO, "build", "hcl_probe.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    for c in checks:
        print(f"[HCL] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}",
              flush=True)
    total = len(checks)
    if fails == 0:
        print(f"[HCL] RESULT: PASS {total}/{total} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[HCL] RESULT: FAIL {total - fails}/{total} checks in {dt:.1f}s", flush=True)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS NIC HCL probe gate")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    args = ap.parse_args()
    for p in (args.iso, args.disk):
        if not os.path.exists(p):
            print(f"[HCL] missing required artifact: {p}", file=sys.stderr)
            return 1
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
