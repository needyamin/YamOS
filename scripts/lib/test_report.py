#!/usr/bin/env python3
"""Emit structured JSON and JUnit XML test reports into build/."""
import argparse
import json
import os
import sys
import time
import xml.etree.ElementTree as ET


def write_reports(suite: str, checks: list, duration_s: float, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    total = len(checks)
    failures = sum(1 for c in checks if not c.get("passed", False))
    passed = failures == 0 and total > 0

    payload = {
        "suite": suite,
        "passed": passed,
        "total": total,
        "failures": failures,
        "duration_s": round(duration_s, 3),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checks": checks,
    }
    json_path = os.path.join(out_dir, f"report-{suite}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    ts = ET.Element(
        "testsuite",
        {
            "name": suite,
            "tests": str(total),
            "failures": str(failures),
            "errors": "0",
            "time": f"{duration_s:.3f}",
        },
    )
    for c in checks:
        tc = ET.SubElement(
            ts,
            "testcase",
            {
                "classname": suite,
                "name": str(c.get("name", "unnamed")),
                "time": f"{float(c.get('duration_s', 0.0)):.3f}",
            },
        )
        if not c.get("passed", False):
            fail = ET.SubElement(
                tc,
                "failure",
                {"message": str(c.get("detail", "check failed"))},
            )
            fail.text = str(c.get("detail", "check failed"))
    xml_path = os.path.join(out_dir, f"report-{suite}.xml")
    ET.ElementTree(ts).write(xml_path, encoding="utf-8", xml_declaration=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--duration", type=float, default=0.0)
    ap.add_argument("--out-dir", default="build")
    ap.add_argument("--check", action="append", default=[],
                    help="NAME=PASS|FAIL[:detail]")
    args = ap.parse_args()

    checks = []
    for raw in args.check:
        name, rest = raw.split("=", 1)
        if ":" in rest:
            status, detail = rest.split(":", 1)
        else:
            status, detail = rest, ""
        checks.append({
            "name": name,
            "passed": status.strip().upper() == "PASS",
            "detail": detail,
        })
    write_reports(args.suite, checks, args.duration, args.out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
