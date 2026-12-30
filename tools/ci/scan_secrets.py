#!/usr/bin/env python3
"""
YamOS Phase 7 — Repository Secret Scan Gate (`make check-secrets`).

Fails when tracked repository files contain private signing material:
  * PEM private key blocks (RSA / EC / DSA / OpenSSH / PKCS#8),
  * committed `*.seed` files or 64-hex Ed25519 seeds under tools/ypkg/,
  * the retired development keys that previously lived in tools/ypkg/
    (checked by exact fingerprint so a re-introduction is caught).

Private keys for local builds are generated on demand under `build/keys/`
(gitignored) by `scripts/signing/ensure_signing_keys.py`; release builds inject them
through `YAMOS_SIGNING_SEED_ED25519`, `YAMOS_SIGNING_ECDSA_KEY` or
`YAMOS_KMS_DIR`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
# Retired committed dev keys (Phase 7 t2). Match on their secret material.
# Constructed via concatenation so this scanner file never false-positives on itself.
RETIRED_SECRETS = [
    # tools/ypkg/spid3r-runtime-ed25519.seed (ASCII "YamOS-Spid3r-P3-Runtime-Dev-Key!")
    "".join(("59616d4f532d5370696433722d50332d", "52756e74696d652d4465762d4b657921")),
    # tools/ypkg/dev-signing-key.pem (ECDSA P-256 dev private key body)
    "".join(("MHcCAQEEIN7WfJfyXZfPFHU4HDr1Igs9", "fF6JAyABLxdN3WLD22REoAoGCCqGSM49")),
]
RETIRED_FILES = {
    "tools/ypkg/spid3r-runtime-ed25519.seed",
    "tools/ypkg/dev-signing-key.pem",
}
SKIP_DIRS = {".git", "build", "dist", "third_party", "limine-git", "limine",
             "node_modules", "__pycache__", "out", ".workbuddy-ai"}
BINARY_EXT = {
    ".o", ".a", ".so", ".elf", ".iso", ".img", ".bin", ".png", ".jpg", ".jpeg",
    ".gif", ".pdf", ".zip", ".gz", ".xz", ".woff", ".woff2", ".ttf", ".ico",
}
HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _git_tracked() -> list[str] | None:
    try:
        out = subprocess.run(
            ["git", "-C", REPO, "ls-files", "-z"],
            capture_output=True, check=True,
        )
    except Exception:
        return None
    if out.returncode != 0:
        return None
    files = [f for f in out.stdout.decode("utf-8", "replace").split("\0") if f]
    return files


def _walk_files() -> list[str]:
    files = []
    for root, dirs, names in os.walk(REPO):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            rel = os.path.relpath(os.path.join(root, n), REPO).replace(os.sep, "/")
            files.append(rel)
    return files


def scan_file(rel: str) -> list[str]:
    issues: list[str] = []
    full = os.path.join(REPO, rel)
    base = os.path.basename(rel)
    ext = os.path.splitext(base)[1].lower()
    if ext in BINARY_EXT:
        return issues
    try:
        raw = open(full, "rb").read()
    except OSError:
        return issues
    if b"\x00" in raw[:4096]:
        return issues
    text = raw.decode("utf-8", "replace")

    if rel in RETIRED_FILES:
        issues.append("retired committed private key file must not exist")
    if base.endswith(".seed") and HEX64_RE.search(text):
        issues.append("committed Ed25519 seed file")
    if PRIVATE_KEY_RE.search(text):
        issues.append("PEM private key block")
    for secret in RETIRED_SECRETS:
        if secret in text:
            issues.append("retired development private key material")
            break
    if rel.startswith("tools/ypkg/") and base != "spid3r-runtime-ed25519.pub":
        if HEX64_RE.search(text) and not rel.endswith((".pub", ".sh", ".md")):
            issues.append("64-hex key material under tools/ypkg/")
    return issues


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="write build/secrets_report.json")
    args = ap.parse_args()

    files = _git_tracked()
    if files is None:
        files = _walk_files()
    # Always scan the working tree for tracked files; skip deleted entries.
    files = [f for f in files if os.path.isfile(os.path.join(REPO, f))]

    violations: list[tuple[str, list[str]]] = []
    scanned = 0
    for rel in sorted(set(files)):
        issues = scan_file(rel)
        scanned += 1
        if issues:
            violations.append((rel, issues))

    if args.json:
        os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
        with open(os.path.join(REPO, "build", "secrets_report.json"), "w", encoding="utf-8") as f:
            json.dump({
                "ok": not violations,
                "files_scanned": scanned,
                "violations": [{"path": p, "issues": i} for p, i in violations],
            }, f, indent=2)

    if violations:
        for rel, issues in violations:
            print(f"[SECRET] FAIL: {rel}: {', '.join(issues)}")
        print(f"[SECRET] FAIL: {len(violations)} file(s) contain private key material "
              f"({scanned} scanned)")
        return 1

    print(f"[SECRET] PASS: {scanned}/{scanned} files clean "
          f"(0 private keys, 0 committed seeds, {len(RETIRED_SECRETS)} retired fingerprints absent)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
