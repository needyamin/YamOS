#!/usr/bin/env python3
"""Verify third_party vendor trees against a checked-in SHA-256 lockfile.

The lockfile records the exact upstream tag/commit plus a deterministic tree
digest for each vendored dependency (mbedTLS, SQLite3, FatFs, Limine).

Tree digest (sha256-tree-v1):
  for each file under the vendor root, sorted by POSIX relative path, skipping
  excluded directories (e.g. .git) and build-artifact suffixes:
      sha256(path_utf8 || "\\0" || decimal_size || "\\0" || file_sha256_hex || "\\n")

Run `python3 tools/ci/verify_vendor_lock.py --update` after an intentional
vendor upgrade to refresh the recorded tree hashes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_LOCK = "vendor.lock.json"

DEFAULT_EXCLUDE_DIRS = [".git", "__pycache__", "build", "CMakeFiles", ".github"]
DEFAULT_EXCLUDE_SUFFIXES = [
    ".o", ".a", ".so", ".d", ".pyc", ".pyo", ".gcda", ".gcno", ".obj", ".pdb", ".exe",
]
DEFAULT_EXCLUDE_FILES = [".git", "limine", "seedfile"]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def tree_digest(
    root: str,
    exclude_dirs: list[str] | None = None,
    exclude_suffixes: list[str] | None = None,
    exclude_files: list[str] | None = None,
) -> tuple[str, int, int]:
    """Return (tree_sha256, file_count, byte_count) for a vendor tree."""
    ex_dirs = set(exclude_dirs if exclude_dirs is not None else DEFAULT_EXCLUDE_DIRS)
    ex_sufs = tuple(exclude_suffixes if exclude_suffixes is not None else DEFAULT_EXCLUDE_SUFFIXES)
    ex_files = set(exclude_files if exclude_files is not None else DEFAULT_EXCLUDE_FILES)

    entries: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ex_dirs)
        for fn in filenames:
            if fn in ex_files or fn.endswith(ex_sufs):
                continue
            full = os.path.join(dirpath, fn)
            if not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            entries.append((rel, full))
    entries.sort(key=lambda e: e[0])

    h = hashlib.sha256()
    total_bytes = 0
    for rel, full in entries:
        size = os.path.getsize(full)
        total_bytes += size
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(str(size).encode("ascii"))
        h.update(b"\0")
        h.update(sha256_file(full).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest(), len(entries), total_bytes



def _parse_c_pubkey_hex(path: str) -> str | None:
    """Parse the 32 literal bytes of `#define UPDATE_PINNED_PUBKEY { ... }`."""
    try:
        txt = open(path, "r", encoding="utf-8").read()
    except OSError:
        return None
    m = re.search(r"#define\s+UPDATE_PINNED_PUBKEY\s*\{(.*?)\}", txt, re.S)
    if not m:
        return None
    bs = re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))
    if len(bs) != 32:
        return None
    return "".join(b.lower() for b in bs)


def verify_update_trust(lock: dict, repo: str) -> tuple[list[dict], list[str]]:
    """Verify the pinned spid3r_web update trust anchor against lock + sources.

    Fails CI if the manifest URL stops being HTTPS, the schema/algorithm
    changes, the pinned pubkey hash disagrees, or the C source anchor/key id
    drifts from the lockfile without an explicit lockfile update.
    """
    results: list[dict] = []
    errors: list[str] = []
    entries = lock.get("update_trust", [])
    if not entries:
        errors.append("update_trust: lockfile has no update_trust entries")
        return results, errors

    for e in entries:
        name = e.get("name", "<unnamed>")
        prefix = f"update_trust:{name}"
        before = len(errors)
        res: dict = {
            "name": prefix,
            "path": "update_trust",
            "ref": e.get("manifest_url", ""),
            "commit": e.get("key_id", ""),
            "expected": e.get("pinned_pubkey_sha256", ""),
            "actual": "",
            "files": 1,
            "bytes": 32,
            "ok": False,
        }
        url = e.get("manifest_url", "")
        if not isinstance(url, str) or not url.startswith("https://"):
            errors.append(f"{prefix}: manifest_url must be https://")
        if e.get("manifest_schema") != 1:
            errors.append(f"{prefix}: manifest_schema must be 1")
        if e.get("alg") != "ed25519":
            errors.append(f"{prefix}: alg must be ed25519")
        key_id = str(e.get("key_id", ""))
        if not re.fullmatch(r"0x[0-9a-f]{8}", key_id):
            errors.append(f"{prefix}: key_id must be 0x + 8 lowercase hex digits")
        hexpub = str(e.get("pinned_pubkey_hex", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", hexpub):
            errors.append(f"{prefix}: pinned_pubkey_hex must be 64 lowercase hex chars")
        else:
            actual = hashlib.sha256(bytes.fromhex(hexpub)).hexdigest()
            res["actual"] = actual
            if actual != e.get("pinned_pubkey_sha256"):
                errors.append(
                    f"{prefix}: pinned_pubkey_sha256 mismatch "
                    f"(expected {str(e.get('pinned_pubkey_sha256'))[:16]}..., got {actual[:16]}...)"
                )
            src_rel = e.get("source_anchor", "src/security/update_verify.c")
            src_hex = _parse_c_pubkey_hex(os.path.join(repo, src_rel))
            if src_hex is None:
                errors.append(f"{prefix}: cannot parse UPDATE_PINNED_PUBKEY in {src_rel}")
            elif src_hex != hexpub:
                errors.append(
                    f"{prefix}: trust anchor changed silently in {src_rel} "
                    f"(source {src_hex[:16]}... != lockfile {hexpub[:16]}...)"
                )

        hdr_rel = e.get("source_header", "src/security/update_verify.h")
        macro = e.get("source_keyid_macro", "YAM_UPDATE_KEYID_SPID3RWEB")
        try:
            hdr = open(os.path.join(repo, hdr_rel), "r", encoding="utf-8").read()
        except OSError:
            hdr = ""
        mm = re.search(r"#define\s+" + re.escape(macro) + r"\s+0x([0-9a-fA-F]+)u?", hdr)
        if not mm:
            errors.append(f"{prefix}: cannot find {macro} in {hdr_rel}")
        else:
            src_key = "0x" + mm.group(1).lower().zfill(8)
            if src_key != key_id:
                errors.append(f"{prefix}: key_id {key_id} != {macro} {src_key}")

        pal_rel = e.get("source_pal", "src/os/lib/pal/yam_pal_pods.c")
        try:
            pal = open(os.path.join(repo, pal_rel), "r", encoding="utf-8").read()
        except OSError:
            pal = ""
        for sym in ("yam_pal_p10_update_verify_manifest",
                    "yam_pal_p10_update_verify_tarball_file",
                    "yam_pal_p10_update_anchor_hex"):
            if sym not in pal:
                errors.append(f"{prefix}: PAL helper missing: {sym} in {pal_rel}")

        res["ok"] = len(errors) == before
        results.append(res)
    return results, errors

def git_head(root: str) -> str | None:
    git_marker = os.path.join(root, ".git")
    if not os.path.exists(git_marker):
        return None
    try:
        out = subprocess.run(
            ["git", "-C", root, "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def load_lock(lock_path: str) -> dict:
    with open(lock_path, "r", encoding="utf-8") as f:
        return json.load(f)


def verify_lock(
    lock_path: str,
    repo: str = REPO,
    check_git: bool = True,
) -> tuple[bool, list[dict], list[str]]:
    """Verify every vendor entry in lock_path against the working tree."""
    lock = load_lock(lock_path)
    ex_dirs = lock.get("exclude_dirs", DEFAULT_EXCLUDE_DIRS)
    ex_sufs = lock.get("exclude_suffixes", DEFAULT_EXCLUDE_SUFFIXES)
    ex_files = lock.get("exclude_files", DEFAULT_EXCLUDE_FILES)

    results: list[dict] = []
    errors: list[str] = []
    vendors = lock.get("vendors", [])
    if not vendors:
        errors.append("vendor lockfile has no vendors entries")

    for v in vendors:
        name = v.get("name", "<unnamed>")
        rel_path = v.get("path", "")
        root = os.path.join(repo, rel_path)
        res: dict = {
            "name": name,
            "path": rel_path,
            "ref": v.get("ref", ""),
            "commit": v.get("commit", ""),
            "expected": v.get("tree_sha256", ""),
            "actual": "",
            "files": 0,
            "bytes": 0,
            "ok": False,
        }
        if not rel_path or not os.path.isdir(root):
            errors.append(f"{name}: vendor tree missing at {rel_path or '<empty>'} (run 'make setup')")
            results.append(res)
            continue

        digest, nfiles, nbytes = tree_digest(root, ex_dirs, ex_sufs, ex_files)
        res["actual"] = digest
        res["files"] = nfiles
        res["bytes"] = nbytes

        if v.get("files") is not None and int(v["files"]) != nfiles:
            errors.append(f"{name}: file count mismatch (expected {v['files']}, got {nfiles})")
        if v.get("bytes") is not None and int(v["bytes"]) != nbytes:
            errors.append(f"{name}: byte count mismatch (expected {v['bytes']}, got {nbytes})")
        if not v.get("tree_sha256"):
            errors.append(f"{name}: lockfile entry has no tree_sha256")
        elif digest != v["tree_sha256"]:
            errors.append(
                f"{name}: tree hash mismatch (expected {v['tree_sha256'][:16]}..., got {digest[:16]}...)"
            )

        if check_git and v.get("verify_git"):
            head = git_head(root)
            if head is None:
                res["git"] = "no-git-metadata"
            else:
                res["git"] = head
                if v.get("commit") and head != v["commit"]:
                    errors.append(f"{name}: git HEAD {head[:12]} != locked commit {str(v['commit'])[:12]}")
        if not v.get("ref") or not v.get("commit"):
            errors.append(f"{name}: lockfile entry must record both upstream ref and commit")

        res["ok"] = not any(e.startswith(f"{name}:") for e in errors)
        results.append(res)

    ut_results, ut_errors = verify_update_trust(lock, repo)
    results.extend(ut_results)
    errors.extend(ut_errors)

    return len(errors) == 0, results, errors


def update_lock(lock_path: str, repo: str = REPO) -> int:
    lock = load_lock(lock_path)
    ex_dirs = lock.get("exclude_dirs", DEFAULT_EXCLUDE_DIRS)
    ex_sufs = lock.get("exclude_suffixes", DEFAULT_EXCLUDE_SUFFIXES)
    ex_files = lock.get("exclude_files", DEFAULT_EXCLUDE_FILES)
    for v in lock.get("vendors", []):
        root = os.path.join(repo, v.get("path", ""))
        if not os.path.isdir(root):
            print(f"[VENDOR] ERROR: missing tree for {v.get('name')}: {v.get('path')}", file=sys.stderr)
            return 1
        digest, nfiles, nbytes = tree_digest(root, ex_dirs, ex_sufs, ex_files)
        v["tree_sha256"] = digest
        v["files"] = nfiles
        v["bytes"] = nbytes
        print(f"[VENDOR] Updated {v.get('name')}: {digest} ({nfiles} files, {nbytes} bytes)")
    for e in lock.get("update_trust", []):
        hexpub = str(e.get("pinned_pubkey_hex", ""))
        if re.fullmatch(r"[0-9a-f]{64}", hexpub):
            e["pinned_pubkey_sha256"] = hashlib.sha256(bytes.fromhex(hexpub)).hexdigest()
            print(f"[VENDOR] Updated update_trust:{e.get('name')}: {e['pinned_pubkey_sha256']}")
    with open(lock_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(lock, f, indent=2)
        f.write("\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify vendored third_party trees against SHA-256 lockfile")
    ap.add_argument("--lock", default=os.path.join(REPO, DEFAULT_LOCK))
    ap.add_argument("--repo", default=REPO)
    ap.add_argument("--update", action="store_true", help="refresh tree hashes from the working tree")
    ap.add_argument("--no-git", action="store_true", help="skip git HEAD cross-checks")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    lock_path = args.lock if os.path.isabs(args.lock) else os.path.join(args.repo, args.lock)
    if args.update:
        return update_lock(lock_path, args.repo)

    ok, results, errors = verify_lock(lock_path, args.repo, check_git=not args.no_git)
    if args.json:
        print(json.dumps({"passed": ok, "vendors": results, "errors": errors}, indent=2))
    elif not args.quiet:
        for r in results:
            status = "OK" if r["ok"] else "FAIL"
            print(
                f"[VENDOR] {r['name']}: {status} ref={r['ref']} commit={str(r['commit'])[:12]} "
                f"tree={r['actual'][:16] or '<missing>'} files={r['files']} bytes={r['bytes']}"
            )
        for e in errors:
            print(f"[VENDOR] ERROR: {e}", file=sys.stderr)
        if ok:
            print(f"[VENDOR] PASS: {len(results)}/{len(results)} vendor trees match lockfile")
        else:
            print(f"[VENDOR] FAIL: {len(errors)} lock violation(s)", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
