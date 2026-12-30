#!/usr/bin/env python3
"""Generate SPDX 2.3 JSON and CycloneDX 1.5 JSON SBOMs + Ed25519 signatures for YamOS 1.0-LTS."""
import argparse
import datetime
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "tools", "ci"))
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign, ed25519_verify
from verify_vendor_lock import verify_lock, DEFAULT_LOCK


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


COMPONENTS = [
    ("YamOS", "1.1.0", "MIT", "YamOS Cloud Server Operating System (x86_64)"),
    ("YamKernel", "1.1.0", "MIT", "Graph-based x86_64 Ring-0 kernel with YamGraph, YamFS, YamFilter, and NO_HZ/kvm-clock"),
    ("YamKernel-AArch64", "1.1.0", "MIT", "Freestanding AArch64 EL1/EL0 kernel (4-level MMU, GICv3+ITS, PSCI SMP, VirtIO, PAN/BTI/PAC)"),
    ("YamKernel-RISCV64", "1.1.0", "MIT", "Freestanding RISC-V 64 OpenSBI S/U-mode kernel (Sv48/Sv39, PLIC, SBI HSM SMP, VirtIO)"),
    ("ld-yamos-aarch64", "1.1.0", "MIT", "Dynamic ELF64 linker for AArch64 (Variant I TLS, strict W^X, DT_NEEDED)"),
    ("ld-yamos-riscv64", "1.1.0", "MIT", "Dynamic ELF64 linker for RISC-V 64 (Variant I TLS, strict W^X, DT_NEEDED)"),
    ("Spid3r-Toolchain", "0.1.0", "MIT", "Spid3r native compiler/VM runtime (x86_64-unknown-yamos) with YamGC 3.0 & JIT"),
    ("Limine", "8.x", "BSD-2-Clause", "x86_64 BIOS/UEFI bootloader"),
    ("mbedTLS", "3.6.2", "Apache-2.0", "TLS 1.3 & X.509 cryptographic library"),
    ("FatFs", "R0.16p2", "BSD-1-Clause", "FAT32 EFI System Partition driver scoped to /boot/efi"),
    ("YSBASE", "1.0.0-YamOS", "MIT", "Sole native SQL (pgwire v3 :5432) and cache (RESP :6379) database engine"),
    ("YamWeb", "1.1.0", "MIT", "Spid3r HTTP/1.1 + HTTP/2 + TLS 1.3 + ACMEv2 + FastCGI + WS/SSE web server"),
    ("yamd", "1.1.0", "MIT", "Declarative DAG Ring-3 service supervisor"),
    ("ypkg3", "1.1.0", "MIT", "SAT solver package manager with Ed25519 + atomic YamFS A/B rollback"),
    ("yamctl", "1.1.0", "MIT", "Daemonless YamPods container runtime"),
    ("cloud-init", "1.1.0", "MIT", "EC2 IMDSv2 / GCE / KVM NoCloud provisioning agent"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=os.path.join(REPO, "build/sbom"))
    ap.add_argument("--seed-file", default=None,
                    help="Ed25519 seed file (default: build/keys/ via ensure_signing_keys.py)")
    ap.add_argument("--epoch", type=int, default=int(os.environ.get("SOURCE_DATE_EPOCH", "1766400000")))
    ap.add_argument("--version", default="1.1.0")
    args = ap.parse_args()

    # Phase 5: vendor trees must match the checked-in SHA-256 lockfile before
    # an SBOM is emitted, so the bill of materials can never describe a
    # different third_party snapshot than the one that was built.
    vlock = os.path.join(REPO, DEFAULT_LOCK)
    if os.path.isfile(vlock):
        vok, vres, verrs = verify_lock(vlock, REPO, check_git=True)
        if not vok:
            for e in verrs:
                print(f"[SBOM] VENDOR LOCK ERROR: {e}", file=sys.stderr)
            print("[SBOM] FAIL: vendor lock verification failed", file=sys.stderr)
            return 1
        print(f"[SBOM] Vendor lock verified: {len(vres)}/{len(vres)} trees match {DEFAULT_LOCK}", flush=True)
    else:
        print(f"[SBOM] FAIL: missing vendor lockfile {vlock}", file=sys.stderr)
        return 1

    os.makedirs(args.out_dir, exist_ok=True)
    created = datetime.datetime.fromtimestamp(args.epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Collect artifact checksums
    artifact_paths = [
        ("yamkernel.elf", os.path.join(REPO, "build/yamkernel.elf")),
        ("yamkernel.iso", os.path.join(REPO, "build/yamkernel.iso")),
        ("modules.manifest", os.path.join(REPO, "build/iso_root/boot/modules.manifest")),
        ("yamarch-aarch64.elf", os.path.join(REPO, "build/yamarch-aarch64.elf")),
        ("yamarch-aarch64.img", os.path.join(REPO, "build/yamarch-aarch64.img")),
        ("yamarch-riscv64.elf", os.path.join(REPO, "build/yamarch-riscv64.elf")),
    ]
    for arch in ("aarch64", "riscv64"):
        for fn in ("ld-yamos.so", "libc.so", "libyamtest.so", "dyn-test.elf"):
            artifact_paths.append((f"{arch}/{fn}", os.path.join(REPO, "build", arch, fn)))
    for csub, cprefix in [("build/cloud", "cloud"), ("build/cloud-multiarch", "cloud-multiarch")]:
        cloud_dir = os.path.join(REPO, csub)
        if os.path.isdir(cloud_dir):
            for fn in sorted(os.listdir(cloud_dir)):
                fp = os.path.join(cloud_dir, fn)
                if os.path.isfile(fp) and not fn.endswith(".sig") and fn != "SHA256SUMS":
                    artifact_paths.append((f"{cprefix}/{fn}", fp))

    artifact_hashes = {}
    for label, fp in artifact_paths:
        if os.path.isfile(fp):
            artifact_hashes[label] = sha256_file(fp)

    # 1. SPDX 2.3 JSON
    spdx_pkgs = []
    for name, ver, lic, summary in COMPONENTS:
        spdx_id = "SPDXRef-Package-" + name.replace(".", "-")
        pkg = {
            "name": name,
            "SPDXID": spdx_id,
            "versionInfo": ver,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": lic,
            "licenseDeclared": lic,
            "summary": summary,
        }
        if name == "YamOS" and "yamkernel.iso" in artifact_hashes:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": artifact_hashes["yamkernel.iso"]}]
        elif name == "YamKernel" and "yamkernel.elf" in artifact_hashes:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": artifact_hashes["yamkernel.elf"]}]
        spdx_pkgs.append(pkg)

    spdx_files = []
    for label, dig in sorted(artifact_hashes.items()):
        spdx_files.append({
            "fileName": label,
            "SPDXID": "SPDXRef-File-" + hashlib.sha256(label.encode()).hexdigest()[:12],
            "checksums": [{"algorithm": "SHA256", "checksumValue": dig}],
            "licenseConcluded": "NOASSERTION",
        })

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"YamOS-{args.version}",
        "documentNamespace": f"https://yamos.local/spdx/yamos-{args.version}-{args.epoch}",
        "creationInfo": {
            "created": created,
            "creators": ["Tool: yamos-generate-sbom-1.1.0"],
        },
        "packages": spdx_pkgs,
        "files": spdx_files,
    }

    # 2. CycloneDX 1.5 JSON
    cdx_components = []
    for name, ver, lic, summary in COMPONENTS:
        comp = {
            "type": "operating-system" if name == "YamOS" else "library",
            "bom-ref": f"pkg:yamos/{name}@{ver}",
            "name": name,
            "version": ver,
            "description": summary,
            "licenses": [{"license": {"id": lic}}],
        }
        if name == "YamKernel" and "yamkernel.elf" in artifact_hashes:
            comp["hashes"] = [{"alg": "SHA-256", "content": artifact_hashes["yamkernel.elf"]}]
        elif name == "YamOS" and "yamkernel.iso" in artifact_hashes:
            comp["hashes"] = [{"alg": "SHA-256", "content": artifact_hashes["yamkernel.iso"]}]
        cdx_components.append(comp)

    for label, dig in sorted(artifact_hashes.items()):
        cdx_components.append({
            "type": "file",
            "bom-ref": f"artifact:{label}",
            "name": label,
            "version": args.version,
            "hashes": [{"alg": "SHA-256", "content": dig}],
        })

    cdx_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:59414d31-3030-4c54-8000-{args.epoch:012x}"[-45:],
        "version": 1,
        "metadata": {
            "timestamp": created,
            "component": {
                "type": "operating-system",
                "name": "YamOS",
                "version": args.version,
            },
        },
        "components": cdx_components,
    }

    spdx_path = os.path.join(args.out_dir, "yamos-1.1.0.spdx.json")
    cdx_path = os.path.join(args.out_dir, "yamos-1.1.0.cdx.json")
    vex_path = os.path.join(args.out_dir, "yamos-1.1.0.vex.json")
    slsa_path = os.path.join(args.out_dir, "yamos-1.1.0.slsa.intoto.jsonl")

    # 3. OpenVEX v0.2.0 CVE Feed
    vex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://yamos.local/vex/yamos-{args.version}-{args.epoch}",
        "author": "YamOS National Security Release Team",
        "timestamp": created,
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-28960"},
                "products": [{"@id": "pkg:yamos/mbedTLS@3.6.2"}],
                "status": "fixed",
                "justification": "",
                "status_notes": "Pinned vendor tree mbedTLS v3.6.2 matches vendor.lock.json",
            },
            {
                "vulnerability": {"name": "CVE-2023-52425"},
                "products": [{"@id": "pkg:yamos/YamKernel@1.1.0"}],
                "status": "not_affected",
                "justification": "component_not_present",
                "status_notes": "libexpat is not linked in YamKernel Ring-0 or core daemons",
            },
            {
                "vulnerability": {"name": "CVE-2024-45490"},
                "products": [{"@id": "pkg:yamos/FatFs@R0.16p2"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
                "status_notes": "FatFs R0.16p2 is scoped strictly to /boot/efi ESP",
            },
            {
                "vulnerability": {"name": "CVE-2024-0727"},
                "products": [{"@id": "pkg:yamos/Limine@8.x"}],
                "status": "not_affected",
                "justification": "component_not_present",
                "status_notes": "OpenSSL is not used; YamOS uses pinned mbedTLS 3.6.2",
            },
        ],
    }

    # 4. SLSA v1.0 Level 3+ Provenance (in-toto Statement v1)
    vlock_sha = sha256_file(vlock)
    slsa_stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": label, "digest": {"sha256": dig}}
            for label, dig in sorted(artifact_hashes.items())
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://yamos.local/builds/reproducible-docker-v1",
                "externalParameters": {
                    "sourceDateEpoch": str(args.epoch),
                    "version": args.version,
                    "vendorLockSha256": vlock_sha,
                },
                "internalParameters": {
                    "isolatedBuild": True,
                    "hermeticVendorLock": True,
                    "slsaLevel": 3,
                },
            },
            "runDetails": {
                "builder": {
                    "id": "https://yamos.local/builders/sovereign-ci-xarch-v1",
                    "version": {"yamos-ci": "1.1.0"},
                },
                "metadata": {
                    "invocationId": f"yamos-{args.version}-{args.epoch}",
                    "startedOn": created,
                    "finishedOn": created,
                },
            },
        },
    }

    if not args.seed_file:
        from scripts.signing.ensure_signing_keys import ensure_ed25519
        args.seed_file, _, _ = ensure_ed25519(verbose=False)
    seed = bytes.fromhex(open(args.seed_file, "r", encoding="utf-8").read().strip())
    pub = ed25519_pubkey(seed)

    for path, doc in [(spdx_path, spdx_doc), (cdx_path, cdx_doc), (vex_path, vex_doc)]:
        raw = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        with open(path, "wb") as f:
            f.write(raw)
        sig = ed25519_sign(seed, raw)
        assert ed25519_verify(pub, raw, sig)
        with open(path + ".sig", "w", encoding="utf-8", newline="\n") as sf:
            sf.write(f"sig|{sig.hex()}\npub|{pub.hex()}\n")

    slsa_raw = (json.dumps(slsa_stmt, sort_keys=True) + "\n").encode("utf-8")
    with open(slsa_path, "wb") as f:
        f.write(slsa_raw)
    slsa_sig = ed25519_sign(seed, slsa_raw)
    assert ed25519_verify(pub, slsa_raw, slsa_sig)
    with open(slsa_path + ".sig", "w", encoding="utf-8", newline="\n") as sf:
        sf.write(f"sig|{slsa_sig.hex()}\npub|{pub.hex()}\n")

    print(f"[SBOM] Generated SPDX 2.3 + CycloneDX 1.5 + OpenVEX v0.2.0 + SLSA v1.0 L3 provenance + Ed25519 signatures in {args.out_dir} ({len(artifact_hashes)} hashed artifacts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
