#!/usr/bin/env python3
"""YamOS cloud image publication pipeline (Phase 10 t2).

Verifies the signed cloud image set produced by
`scripts/release/build_cloud_images.py` and drives provider uploads.

Default mode is a credential-free **dry run**:
  * verifies the Ed25519 signature over `SHA256SUMS`
  * re-hashes every artifact listed in `SHA256SUMS`
  * cross-checks every `<prefix>.meta.json` (provider id, version, epoch,
    file list, per-file SHA-256)
  * validates the required provider matrix (EC2 raw/vmdk, GCE tar.gz,
    Proxmox qcow2+conf, KVM qcow2 + NoCloud seed ISO)
  * prints the exact upload commands that `--upload` would execute

With `--upload <provider>` (repeatable or `all`) the same verification runs
first and then each provider's official CLI is invoked. Missing CLIs or
credentials are reported as SKIPPED (never faked as success).

Exit code: 0 only when all verification checks pass and no requested upload
failed.  Output is machine readable: `[PUBLISH] RESULT: PASS ...`.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_verify  # noqa: E402

PROVIDER_REQUIREMENTS = {
    "ec2-nitro": {
        "formats": ["raw", "vmdk"],
        "meta": "yamos-1.0.0-lts-ec2-nitro.meta.json",
        "net_driver": "aws-ena",
        "blk_driver": "nvme",
    },
    "gce": {
        "formats": ["tar.gz"],
        "meta": "yamos-1.0.0-lts-gce.meta.json",
        "net_driver": "gcp-gvnic",
        "blk_driver": "virtio-scsi",
    },
    "proxmox": {
        "formats": ["qcow2", "conf"],
        "meta": "yamos-1.0.0-lts-proxmox.meta.json",
        "net_driver": "virtio-net",
        "blk_driver": "virtio-scsi",
    },
    "kvm": {
        "formats": ["qcow2"],
        "meta": "yamos-1.0.0-lts-kvm.meta.json",
        "net_driver": "virtio-net",
        "blk_driver": "virtio-blk",
    },
}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def parse_sig_file(path: str) -> tuple[bytes, bytes]:
    kv = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "|" in line:
                k, v = line.split("|", 1)
                kv[k.strip()] = v.strip()
    if "sig" not in kv or "pub" not in kv:
        raise ValueError(f"{path}: missing sig/pub fields")
    return bytes.fromhex(kv["sig"]), bytes.fromhex(kv["pub"])


def parse_sums(path: str) -> list[tuple[str, str]]:
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                raise ValueError(f"malformed SHA256SUMS line: {line!r}")
            digest, name = parts[0], parts[1].lstrip("*")
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"malformed digest for {name}: {digest!r}")
            out.append((digest, name))
    return out


def verify_artifacts(cloud_dir: str, quiet: bool = False) -> tuple[bool, list[dict], dict]:
    """Credential-free verification of the signed cloud artifact directory."""
    checks: list[dict] = []
    sums_path = os.path.join(cloud_dir, "SHA256SUMS")
    sig_path = sums_path + ".sig"

    def check(name: str, ok: bool, detail: str = "") -> bool:
        checks.append({"name": name, "passed": bool(ok), "detail": detail})
        if not quiet:
            print(f"[PUBLISH] {name}: {'PASS' if ok else 'FAIL'}{(' (' + detail + ')') if detail else ''}",
                  flush=True)
        return bool(ok)

    if not os.path.isfile(sums_path) or not os.path.isfile(sig_path):
        check("manifest_present", False, f"missing {sums_path} or .sig")
        return False, checks, {}

    raw_sums = open(sums_path, "rb").read()
    sig, pub = parse_sig_file(sig_path)
    check("sha256sums_signature", ed25519_verify(pub, raw_sums, sig),
          f"ed25519 pub={pub.hex()[:16]}...")

    entries = parse_sums(sums_path)
    listed = {name: digest for digest, name in entries}
    hash_ok = True
    for digest, name in entries:
        fp = os.path.join(cloud_dir, name)
        if not os.path.isfile(fp):
            hash_ok = False
            check(f"hash:{name}", False, "missing file")
            continue
        actual = sha256_file(fp)
        ok = actual == digest
        hash_ok = hash_ok and ok
        if not ok:
            check(f"hash:{name}", False, f"expected={digest[:16]} actual={actual[:16]}")
    if hash_ok:
        check("artifact_hashes", True, f"{len(entries)}/{len(entries)} files match")
    else:
        check("artifact_hashes", False, "one or more artifact hashes mismatch or are missing")

    # Ensure nothing stale/unsigned is sitting in the publish directory.
    on_disk = sorted(
        fn for fn in os.listdir(cloud_dir)
        if os.path.isfile(os.path.join(cloud_dir, fn)) and fn not in ("SHA256SUMS", "SHA256SUMS.sig")
    )
    unsigned = [fn for fn in on_disk if fn not in listed]
    check("no_unsigned_artifacts", not unsigned,
          f"{len(on_disk)} signed" if not unsigned else f"unsigned={unsigned}")

    # Provider matrix + metadata consistency.
    meta_ok = True
    versions = set()
    epochs = set()
    for pid, req in PROVIDER_REQUIREMENTS.items():
        meta_path = os.path.join(cloud_dir, req["meta"])
        if not os.path.isfile(meta_path):
            meta_ok = False
            check(f"provider:{pid}", False, "meta.json missing")
            continue
        try:
            meta = json.load(open(meta_path, "r", encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            meta_ok = False
            check(f"provider:{pid}", False, f"meta parse error: {exc}")
            continue
        versions.add(meta.get("version"))
        epochs.add(meta.get("epoch"))
        files = meta.get("files", [])
        prefix = req["meta"].replace(".meta.json", "")
        expected = [f"{prefix}.{fmt}" for fmt in req["formats"]]
        if pid == "kvm":
            expected.append("yamos-nocloud-seed.iso")
        missing = [f for f in expected if f not in files or f not in listed]
        drv_ok = (meta.get("net_driver") == req["net_driver"] and
                  meta.get("blk_driver") == req["blk_driver"])
        meta_hash_ok = True
        for fn in files:
            if fn not in listed:
                meta_hash_ok = False
                continue
            fp = os.path.join(cloud_dir, fn)
            if not os.path.isfile(fp) or sha256_file(fp) != listed[fn]:
                meta_hash_ok = False
        ok = (meta.get("id") == pid and not missing and drv_ok and meta_hash_ok and
              isinstance(meta.get("epoch"), int))
        meta_ok = meta_ok and ok
        check(f"provider:{pid}", ok,
              f"files={len(files)} net={meta.get('net_driver')} blk={meta.get('blk_driver')}"
              + (f" missing={missing}" if missing else ""))

    check("provider_version_epoch_consistent",
          meta_ok and len(versions) == 1 and len(epochs) == 1,
          f"version={sorted(versions)} epoch={sorted(epochs)}")

    summary = {
        "cloud_dir": cloud_dir,
        "artifacts": len(entries),
        "pubkey": pub.hex(),
        "version": sorted(v for v in versions if v),
        "epoch": sorted(e for e in epochs if isinstance(e, int)),
        "checks": len(checks),
        "passed": sum(1 for c in checks if c["passed"]),
    }
    all_ok = all(c["passed"] for c in checks)
    return all_ok, checks, summary


def upload_plan(cloud_dir: str, version: str) -> dict[str, list[list[str]]]:
    v = version.lower()
    return {
        "ec2-nitro": [
            ["aws", "ec2", "import-snapshot",
             "--disk-container",
             json.dumps({"Description": f"YamOS {version} EC2 Nitro",
                         "Format": "VMDK",
                         "UserBucket": {"S3Bucket": "yamos-cloud-images",
                                        "S3Key": f"yamos-{v}-ec2-nitro.vmdk"}})],
            ["aws", "ec2", "register-image",
             "--name", f"YamOS-{version}-EC2-Nitro",
             "--architecture", "x86_64", "--ena-support",
             "--boot-mode", "uefi",
             "--block-device-mappings", "DeviceName=/dev/sda1,Ebs={SnapshotId=<SNAPSHOT_ID>}"],
        ],
        "gce": [
            ["gcloud", "compute", "images", "create", f"yamos-{v}-gce",
             "--source-uri", f"gs://yamos-cloud-images/yamos-{v}-gce.tar.gz",
             "--guest-os-features", "UEFI_COMPATIBLE,VIRTIO_SCSI_MULTIQUEUE,GVNIC"],
        ],
        "proxmox": [
            ["qm", "create", "100", "--name", f"yamos-{v}",
             "--ostype", "l26", "--machine", "q35", "--scsihw", "virtio-scsi-pci",
             "--net0", "virtio,bridge=vmbr0", "--serial0", "socket"],
            ["qm", "importdisk", "100",
             os.path.join(cloud_dir, f"yamos-{v}-proxmox.qcow2"), "local-lvm"],
            ["qm", "set", "100", "--scsi0", "local-lvm:vm-100-disk-0",
             "--boot", "order=scsi0", "--vga", "serial0"],
        ],
        "kvm": [
            ["cp", os.path.join(cloud_dir, f"yamos-{v}-kvm.qcow2"),
             f"/var/lib/libvirt/images/yamos-{v}-kvm.qcow2"],
            ["cp", os.path.join(cloud_dir, "yamos-nocloud-seed.iso"),
             f"/var/lib/libvirt/images/yamos-{v}-nocloud-seed.iso"],
            ["virt-install", "--name", f"yamos-{v}", "--ram", "1024",
             "--vcpus", "2", "--machine", "q35", "--boot", "uefi",
             "--disk", f"path=/var/lib/libvirt/images/yamos-{v}-kvm.qcow2,format=qcow2,bus=virtio",
             "--disk", f"path=/var/lib/libvirt/images/yamos-{v}-nocloud-seed.iso,device=cdrom",
             "--network", "network=default,model=virtio",
             "--noautoconsole"],
        ],
    }


def tool_available(cmd: list[str]) -> bool:
    exe = cmd[0]
    if os.path.sep in exe:
        return os.path.isfile(exe) and os.access(exe, os.X_OK)
    return shutil.which(exe) is not None


def provider_credentials_present(provider: str) -> tuple[bool, str]:
    if provider == "ec2-nitro":
        if not (os.environ.get("AWS_ACCESS_KEY_ID") or
                os.path.exists(os.path.expanduser("~/.aws/credentials"))):
            return False, "no AWS credentials (AWS_ACCESS_KEY_ID / ~/.aws/credentials)"
        return True, ""
    if provider == "gce":
        if not (os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") or
                os.path.exists(os.path.expanduser("~/.config/gcloud/application_default_credentials.json"))):
            return False, "no GCE credentials"
        return True, ""
    if provider == "proxmox":
        if not shutil.which("qm") or not shutil.which("pvesm"):
            return False, "Proxmox CLI (qm/pvesm) not installed"
        return True, ""
    if provider == "kvm":
        if not os.path.isdir("/var/lib/libvirt/images"):
            return False, "/var/lib/libvirt/images not present (libvirt not installed)"
        return True, ""
    return False, "unknown provider"


def run_upload(provider: str, plan: list[list[str]], execute: bool) -> tuple[str, str]:
    """Returns (status, detail) where status in PASS/SKIPPED/FAIL."""
    for cmd in plan:
        print("[PUBLISH] plan: " + " ".join(cmd), flush=True)
    if not execute:
        return "SKIPPED", "dry-run (no --upload)"
    ok, why = provider_credentials_present(provider)
    if not ok:
        return "SKIPPED", why
    missing = [c[0] for c in plan if not tool_available(c)]
    if missing:
        return "SKIPPED", f"missing CLI: {sorted(set(missing))}"
    for cmd in plan:
        print("[PUBLISH] exec: " + " ".join(cmd), flush=True)
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            return "FAIL", f"{cmd[0]} rc={r.returncode}: {r.stdout.strip()[:160]}"
    return "PASS", f"{len(plan)} command(s) succeeded"


def selftest() -> tuple[bool, list[dict]]:
    """Positive/negative dry-run validation on a synthetic signed artifact set.

    Proves the verifier fails closed: a valid signed set passes, while a
    tampered artifact, a tampered SHA256SUMS manifest, and a missing provider
    meta file are each rejected. Also checks the upload plan matrix and that
    dry-run upload never executes a provider command.
    """
    import tempfile
    from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign

    seed = bytes(range(32))  # deterministic test-only key
    pub = ed25519_pubkey(seed)
    out: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        out.append({"name": f"selftest:{name}", "passed": bool(ok), "detail": detail})
        print(f"[PUBLISH] selftest:{name}: {'PASS' if ok else 'FAIL'}"
              + (f" ({detail})" if detail else ""), flush=True)
        return bool(ok)

    def build(root: str) -> None:
        files: dict[str, bytes] = {}
        for pid, req in PROVIDER_REQUIREMENTS.items():
            prefix = req["meta"].replace(".meta.json", "")
            flist = []
            for fmt in req["formats"]:
                fn = f"{prefix}.{fmt}"
                files[fn] = f"yam-synthetic:{pid}:{fmt}\n".encode() * 8
                flist.append(fn)
            if pid == "kvm":
                files["yamos-nocloud-seed.iso"] = b"yam-synthetic:seed-iso\n" * 8
                flist.append("yamos-nocloud-seed.iso")
            meta = {
                "id": pid, "version": "1.0.0-LTS", "epoch": 1766000000,
                "net_driver": req["net_driver"], "blk_driver": req["blk_driver"],
                "files": flist,
            }
            files[req["meta"]] = (json.dumps(meta, indent=2) + "\n").encode()
        for fn, data in files.items():
            with open(os.path.join(root, fn), "wb") as f:
                f.write(data)
        sums = "".join(f"{hashlib.sha256(files[fn]).hexdigest()}  {fn}\n"
                       for fn in sorted(files))
        sums_bytes = sums.encode()
        with open(os.path.join(root, "SHA256SUMS"), "wb") as f:
            f.write(sums_bytes)
        sig = ed25519_sign(seed, sums_bytes)
        with open(os.path.join(root, "SHA256SUMS.sig"), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write(f"sig|{sig.hex()}\npub|{pub.hex()}\n")

    with tempfile.TemporaryDirectory(prefix="yam_publish_selftest_") as td:
        build(td)
        ok, checks, _ = verify_artifacts(td, quiet=True)
        check("valid_signed_set_passes",
              ok and len(checks) >= 8 and all(c["passed"] for c in checks),
              f"{sum(1 for c in checks if c['passed'])}/{len(checks)} checks")

        with open(os.path.join(td, "yamos-1.0.0-lts-gce.tar.gz"), "ab") as f:
            f.write(b"TAMPER")
        ok2, checks2, _ = verify_artifacts(td, quiet=True)
        check("tampered_artifact_rejected",
              not ok2 and any(c["name"] == "artifact_hashes" and not c["passed"]
                              for c in checks2))

        build(td)
        with open(os.path.join(td, "SHA256SUMS"), "ab") as f:
            f.write(("0" * 64 + "  extra.bin\n").encode())
        ok3, checks3, _ = verify_artifacts(td, quiet=True)
        check("tampered_manifest_signature_rejected",
              not ok3 and any(c["name"] == "sha256sums_signature" and not c["passed"]
                              for c in checks3))

        build(td)
        os.unlink(os.path.join(td, "yamos-1.0.0-lts-proxmox.meta.json"))
        ok4, checks4, _ = verify_artifacts(td, quiet=True)
        check("missing_provider_meta_rejected",
              not ok4 and any(c["name"] == "provider:proxmox" and not c["passed"]
                              for c in checks4))

        plans = upload_plan(td, "1.0.0-LTS")
        check("upload_plan_matrix",
              sorted(plans.keys()) == sorted(PROVIDER_REQUIREMENTS.keys())
              and all(len(v) >= 1 for v in plans.values()),
              f"providers={sorted(plans.keys())}")
        status, detail = run_upload("ec2-nitro", plans["ec2-nitro"], execute=False)
        check("dry_run_never_executes_provider_cli",
              status == "SKIPPED" and "dry-run" in detail, detail)

    return all(c["passed"] for c in out), out


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS cloud image verify & publish pipeline")
    ap.add_argument("--dir", default=os.path.join(REPO, "build/cloud"),
                    help="directory holding signed cloud artifacts")
    ap.add_argument("--upload", action="append", default=[],
                    help="provider to upload (ec2-nitro, gce, proxmox, kvm, or all); repeatable")
    ap.add_argument("--dry-run", action="store_true",
                    help="verify and print upload plan without executing (default)")
    ap.add_argument("--selftest", action="store_true",
                    help="also run positive/negative validation on a synthetic signed set")
    ap.add_argument("--report", default=os.path.join(REPO, "build/publish_report.json"),
                    help="path for the JSON report")
    args = ap.parse_args()

    ok, checks, summary = verify_artifacts(args.dir)
    selftest_checks: list[dict] = []
    if args.selftest:
        st_ok, selftest_checks = selftest()
        ok = ok and st_ok
    version = (summary.get("version") or ["1.0.0-LTS"])[0] if summary else "1.0.0-LTS"
    plans = upload_plan(args.dir, version)

    requested = args.upload
    if "all" in requested:
        requested = list(plans.keys())
    execute = bool(requested) and not args.dry_run

    uploads = {}
    for provider in requested:
        if provider not in plans:
            uploads[provider] = {"status": "FAIL", "detail": "unknown provider"}
            print(f"[PUBLISH] upload:{provider}: FAIL (unknown provider)", flush=True)
            continue
        status, detail = run_upload(provider, plans[provider], execute)
        uploads[provider] = {"status": status, "detail": detail}
        print(f"[PUBLISH] upload:{provider}: {status} ({detail})", flush=True)

    if not requested:
        for provider, plan in plans.items():
            for cmd in plan:
                print("[PUBLISH] plan: " + " ".join(cmd), flush=True)

    failed_uploads = [p for p, r in uploads.items() if r["status"] == "FAIL"]
    all_checks = checks + selftest_checks
    passed_checks = sum(1 for c in all_checks if c["passed"])
    overall = ok and not failed_uploads

    report = {
        "result": "PASS" if overall else "FAIL",
        "dry_run": not execute,
        "summary": summary,
        "checks": all_checks,
        "uploads": uploads,
    }
    try:
        os.makedirs(os.path.dirname(args.report), exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    except OSError:
        pass

    if overall:
        print(f"[PUBLISH] RESULT: PASS checks={passed_checks}/{len(all_checks)} "
              f"artifacts={summary.get('artifacts', 0)} version={version} "
              f"dry_run={not execute} uploads={len(uploads)}", flush=True)
        return 0
    print(f"[PUBLISH] RESULT: FAIL checks={passed_checks}/{len(all_checks)} "
          f"failed_uploads={failed_uploads}", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
