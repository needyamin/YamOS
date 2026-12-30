#!/usr/bin/env python3
"""
YamOS 1.1 Phase 1 — spid3r_web Update Trust-Chain Gate (`make verify-spid3rweb`)

Proves the signed-update contract from docs/spid3rweb.md end to end without
booting QEMU:

  1. Compiles the host tamper harness (scripts/host/update_verify_host.c) against
     the exact verifier the Ring-3 PAL uses (src/security/update_verify.c).
  2. Signs a good manifest with a deterministic test key, serves good and
     tampered manifests + tarballs from a local HTTP mirror, and feeds them to
     the harness. Accept-on-valid and refuse-on-tamper (1-byte sig/commit
     flip, wrong key, unknown key id, revoked key, truncated/missing fields,
     replay of an older manifest, min_yamos too new, tarball hash mismatch)
     must return the typed code + audit reason.
  3. Exercises the trust store: key add, rotation, revocation, trust-file load
     and refusal to override the built-in pinned anchor.
  4. Mutates vendor.lock.json (http manifest URL, anchor, key id) and asserts
     tools/ci/verify_vendor_lock.py fails closed.
  5. Static wiring: PAL helpers, ypkg3.matrix `update-verify` + audit events,
     build-key header emit, docs and Makefile target.

Exit 0 only if every check passes.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import threading
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.signing.spid3rweb_manifest import canonical_bytes, sign_manifest, verify_manifest  # noqa: E402
from scripts.signing.sign_runtime_manifest import ed25519_pubkey  # noqa: E402

WORK = os.path.join(REPO, "build", "spid3rweb_probe")
HOST_BIN = os.path.join(REPO, "build", "host", "update_verify_host")

KEY_A = 0x7E5700A1
KEY_B = 0x7E5700B2
KEY_UNKNOWN = 0x7E5700FF
SEED_A = hashlib.sha256(b"yamos-spid3rweb-probe-key-a").digest()
SEED_B = hashlib.sha256(b"yamos-spid3rweb-probe-key-b").digest()
PUB_A = ed25519_pubkey(SEED_A).hex()
PUB_B = ed25519_pubkey(SEED_B).hex()
COMMIT = hashlib.sha256(b"spid3r_web-v1.2.0").hexdigest()[:40]
OTHER_COMMIT = "f" * 40
TARBALL_URL = "https://github.com/needyamin/spid3r_web/releases/download/v1.2.0/spid3r_web-1.2.0.tar.gz"
PUBLISHED_AT = 1798000000


def read(rel: str) -> str:
    with open(os.path.join(REPO, rel), "r", encoding="utf-8") as f:
        return f.read()


def build_harness() -> tuple[bool, str]:
    os.makedirs(os.path.dirname(HOST_BIN), exist_ok=True)
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
    if not cc:
        return False, "no host C compiler (cc/gcc) found in PATH"
    cmd = [
        cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-Isrc", "-Isrc/include",
        "scripts/host/update_verify_host.c",
        "src/security/update_verify.c",
        "src/crypto/ed25519.c",
        "src/crypto/pqc_fips202.c",
        "src/crypto/ml_dsa65.c",
        "-o", HOST_BIN,
    ]
    res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
    if res.returncode != 0:
        return False, (res.stderr or res.stdout).strip()[-600:]
    return True, "host harness built"


def run_host(args: list[str]) -> tuple[int, str, str, str]:
    """Run the harness; return (exit_code, code, reason, audit_reason)."""
    res = subprocess.run([HOST_BIN] + args, cwd=REPO, capture_output=True, text=True)
    out = res.stdout.strip()
    code = reason = audit = ""
    for ln in out.splitlines():
        if ln.startswith("RESULT "):
            for part in ln.split()[1:]:
                k, _, v = part.partition("=")
                if k == "code":
                    code = v
                elif k == "reason":
                    reason = v
                elif k == "audit_reason":
                    audit = v
    return res.returncode, code, reason, audit


class Mirror:
    """Local HTTP mirror serving good and tampered update artifacts."""

    def __init__(self, routes: dict[str, bytes]):
        self.routes = routes

    def __enter__(self):
        routes = self.routes

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = routes.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):  # silence probe output
                pass

        class Server(socketserver.TCPServer):
            allow_reuse_address = True

        self.srv = Server(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path: str) -> bytes:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return r.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    ap.add_argument("--keep", action="store_true", help="keep generated fixtures")
    ap.add_argument("--skip-qemu", action="store_true",
                    help="run only the host trust-chain checks (skip QEMU pipeline proof)")
    ap.add_argument("--iso", default=os.path.join(REPO, "build", "yamkernel.iso"),
                    help="ISO for the Phase 4 QEMU local-mirror pipeline")
    args = ap.parse_args()

    if os.path.isdir(WORK) and not args.keep:
        shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK, exist_ok=True)

    results: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        results.append({"name": name, "ok": bool(ok), "detail": detail})
        if not args.json:
            print(("  [PASS] " if ok else "  [FAIL] ") + name +
                  (f" — {detail}" if detail and not ok else ""))
        return bool(ok)

    built, bmsg = build_harness()
    check("host_harness_build", built, bmsg)
    if not built:
        failed = [r for r in results if not r["ok"]]
        if args.json:
            print(json.dumps({"ok": False, "checks": results}, indent=2))
        else:
            print(f"[SPID3RWEB] {len(results) - len(failed)}/{len(results)} checks passed")
        return 1

    # ---- Fixtures ----------------------------------------------------------
    tarball = (b"spid3r_web source tarball payload\n" * 64)
    tarball_sha = hashlib.sha256(tarball).hexdigest()
    tampered_tarball = bytearray(tarball)
    tampered_tarball[len(tampered_tarball) // 2] ^= 0x01
    tampered_tarball = bytes(tampered_tarball)

    good = sign_manifest(
        SEED_A, version="1.2.0", commit=COMMIT, tarball_sha256=tarball_sha,
        tarball_url=TARBALL_URL, min_yamos="1.1.0",
        migration="php artisan migrate --force", published_at=PUBLISHED_AT, key_id=KEY_A,
    )
    good_path = os.path.join(WORK, "spid3rweb-manifest.json")
    good_bytes = (json.dumps(good, indent=2) + "\n").encode()
    open(good_path, "wb").write(good_bytes)
    tarball_path = os.path.join(WORK, "spid3r_web-1.2.0.tar.gz")
    open(tarball_path, "wb").write(tarball)
    tampered_tarball_path = os.path.join(WORK, "spid3r_web-1.2.0-tampered.tar.gz")
    open(tampered_tarball_path, "wb").write(tampered_tarball)

    add_a = ["--add-key", f"0x{KEY_A:08x}", PUB_A]

    def verify_obj(obj_or_bytes, extra: list[str] | None = None, *, name: str = "m.json",
                   add_key: bool = True, installed: str = "", installed_commit: str = "",
                   yamos: str = "1.1.0", tarball_file: str | None = None):
        path = os.path.join(WORK, name)
        data = obj_or_bytes if isinstance(obj_or_bytes, (bytes, bytearray)) else \
            (json.dumps(obj_or_bytes, indent=2) + "\n").encode()
        open(path, "wb").write(data)
        argv = ["verify", "--manifest", path, "--installed", installed,
                "--installed-commit", installed_commit, "--yamos", yamos]
        if add_key:
            argv += add_a
        if tarball_file:
            argv += ["--tarball", tarball_file]
        if extra:
            argv += extra
        rc, code, reason, audit = run_host(argv)
        return rc, code, reason, audit

    def expect(name: str, got, want_code: str, want_reason: str, want_audit: str | None = None):
        rc, code, reason, audit = got
        ok = (code == want_code and reason == want_reason and
              (want_audit is None or audit == want_audit))
        check(name, ok, f"got rc={rc} code={code} reason={reason} audit={audit}; "
                        f"want code={want_code} reason={want_reason} audit={want_audit}")
        return ok

    # ---- Reference verifier agreement + anchor ------------------------------
    ref_ok, ref_reason = verify_manifest(good, PUB_A, installed_version="1.0.0", yamos_version="1.1.0")
    check("reference_verifier_accepts_good", ref_ok and ref_reason == "ok", f"{ref_ok}/{ref_reason}")

    anchor_res = subprocess.run([HOST_BIN, "anchor"], cwd=REPO, capture_output=True, text=True)
    anchor_hex = anchor_res.stdout.strip().split()[-1] if anchor_res.stdout.strip() else ""
    lock = json.load(open(os.path.join(REPO, "vendor.lock.json"), encoding="utf-8"))
    lock_anchor = lock["update_trust"][0]["pinned_pubkey_hex"]
    check("anchor_matches_vendor_lock", anchor_hex == lock_anchor,
          f"harness={anchor_hex[:16]} lock={lock_anchor[:16]}")

    # ---- Accept-on-valid ----------------------------------------------------
    expect("accept_valid_manifest", verify_obj(good), "0", "ok", "ok")
    expect("accept_valid_manifest_and_tarball",
           verify_obj(good, tarball_file=tarball_path), "0", "ok", "ok")
    expect("accept_equal_version_same_commit",
           verify_obj(good, installed="1.2.0", installed_commit=COMMIT), "0", "ok", "ok")

    # ---- 1-byte tamper / wrong key / unknown / revoked ----------------------
    bad = dict(good)
    bad["sig"] = ("0" if good["sig"][0] != "0" else "1") + good["sig"][1:]
    expect("reject_1byte_sig_tamper", verify_obj(bad, name="bad-sig.json"), "-5", "sig", "sig")

    bad = dict(good)
    bad["commit"] = ("0" if COMMIT[0] != "0" else "1") + COMMIT[1:]
    expect("reject_1byte_commit_tamper", verify_obj(bad, name="bad-commit.json"), "-5", "sig", "sig")

    expect("reject_1byte_tarball_tamper",
           verify_obj(good, tarball_file=tampered_tarball_path), "-6", "hash", "hash")

    wrong = sign_manifest(
        SEED_B, version="1.2.0", commit=COMMIT, tarball_sha256=tarball_sha,
        tarball_url=TARBALL_URL, min_yamos="1.1.0", migration="", published_at=PUBLISHED_AT,
        key_id=KEY_A,  # claims key A but signed by key B
    )
    expect("reject_wrong_key_signature", verify_obj(wrong, name="wrong-key.json"), "-5", "sig", "sig")

    unknown = sign_manifest(
        SEED_A, version="1.2.0", commit=COMMIT, tarball_sha256=tarball_sha,
        tarball_url=TARBALL_URL, min_yamos="1.1.0", migration="", published_at=PUBLISHED_AT,
        key_id=KEY_UNKNOWN,
    )
    expect("reject_unknown_key_id", verify_obj(unknown, name="unknown-key.json"), "-3", "key", "key")

    expect("reject_revoked_key",
           verify_obj(good, extra=["--revoke", f"0x{KEY_A:08x}"], name="revoked.json"),
           "-4", "revoked", "key")

    # ---- Malformed / truncated manifests -----------------------------------
    expect("reject_truncated_manifest",
           verify_obj(good_bytes[: len(good_bytes) // 2], name="truncated.json"),
           "-2", "manifest", "manifest")

    missing = dict(good)
    del missing["sig"]
    expect("reject_missing_sig_field", verify_obj(missing, name="missing-sig.json"),
           "-2", "manifest", "manifest")

    dup = good_bytes.decode().replace('"version": "1.2.0"', '"version": "1.2.0", "version": "9.9.9"', 1)
    expect("reject_duplicate_field", verify_obj(dup.encode(), name="dup.json"),
           "-2", "manifest", "manifest")

    bad_name = sign_manifest(
        SEED_A, version="1.2.0", commit=COMMIT, tarball_sha256=tarball_sha,
        tarball_url=TARBALL_URL, min_yamos="1.1.0", migration="", published_at=PUBLISHED_AT,
        key_id=KEY_A, name="evil_app",
    )
    expect("reject_wrong_package_name", verify_obj(bad_name, name="bad-name.json"),
           "-2", "manifest", "manifest")

    bad_alg = dict(good)
    bad_alg["alg"] = "rsa"
    expect("reject_wrong_alg", verify_obj(bad_alg, name="bad-alg.json"),
           "-2", "manifest", "manifest")

    http_url = sign_manifest(
        SEED_A, version="1.2.0", commit=COMMIT, tarball_sha256=tarball_sha,
        tarball_url="http://github.com/needyamin/spid3r_web/releases/download/v1.2.0/x.tar.gz",
        min_yamos="1.1.0", migration="", published_at=PUBLISHED_AT, key_id=KEY_A,
    )
    expect("reject_http_tarball_url", verify_obj(http_url, name="http-url.json"),
           "-2", "manifest", "manifest")

    # ---- Replay / downgrade + min_yamos ------------------------------------
    expect("reject_replay_older_version",
           verify_obj(good, installed="2.0.0", name="replay.json"), "-7", "stale", "stale")

    expect("reject_same_version_other_commit",
           verify_obj(good, installed="1.2.0", installed_commit=OTHER_COMMIT, name="replay2.json"),
           "-7", "stale", "stale")

    newer_min = sign_manifest(
        SEED_A, version="1.2.0", commit=COMMIT, tarball_sha256=tarball_sha,
        tarball_url=TARBALL_URL, min_yamos="9.0.0", migration="", published_at=PUBLISHED_AT,
        key_id=KEY_A,
    )
    expect("reject_min_yamos_too_new",
           verify_obj(newer_min, yamos="1.1.0", name="min-yamos.json"),
           "-8", "unsupported", "unsupported")

    # ---- Trust store: rotation / revocation / trust file -------------------
    rotated = sign_manifest(
        SEED_B, version="1.3.0", commit=OTHER_COMMIT, tarball_sha256=tarball_sha,
        tarball_url=TARBALL_URL, min_yamos="1.1.0", migration="", published_at=PUBLISHED_AT + 10,
        key_id=KEY_B,
    )
    expect("accept_rotated_key_via_add_key",
           verify_obj(rotated, add_key=False,
                      extra=["--add-key", f"0x{KEY_B:08x}", PUB_B], name="rotated.json"),
           "0", "ok", "ok")

    trust_file = os.path.join(WORK, "spid3rweb-ed25519.pub")
    open(trust_file, "w", encoding="utf-8").write(
        "# YamOS update trust store\n"
        f"key_id=0x{KEY_A:08x} name=test-a pub={PUB_A}\n"
        f"key_id=0x{KEY_B:08x} name=test-b pub={PUB_B}\n"
        f"revoked=0x{KEY_B:08x}\n"
    )
    expect("trust_file_adds_key_a",
           verify_obj(good, add_key=False, extra=["--trust-file", trust_file], name="trust-a.json"),
           "0", "ok", "ok")
    expect("trust_file_revokes_key_b",
           verify_obj(rotated, add_key=False, extra=["--trust-file", trust_file], name="trust-b.json"),
           "-4", "revoked", "key")

    bad_trust = os.path.join(WORK, "bad-trust.pub")
    open(bad_trust, "w", encoding="utf-8").write(
        f"key_id=0x53505742 pub={'00' * 32}\n"
    )
    res = subprocess.run([HOST_BIN, "verify", "--manifest", good_path, "--trust-file", bad_trust,
                          "--add-key", f"0x{KEY_A:08x}", PUB_A],
                         cwd=REPO, capture_output=True, text=True)
    check("trust_file_cannot_override_pinned_anchor",
          res.returncode != 0 and "TRUST_LOAD code=-2" in res.stdout,
          f"rc={res.returncode} out={res.stdout.strip()}")

    # ---- Local HTTP mirror harness -----------------------------------------
    tampered_sig = dict(good)
    tampered_sig["sig"] = ("0" if good["sig"][0] != "0" else "1") + good["sig"][1:]
    replay_manifest = sign_manifest(
        SEED_A, version="1.0.0", commit=OTHER_COMMIT, tarball_sha256=tarball_sha,
        tarball_url="https://github.com/needyamin/spid3r_web/releases/download/v1.0.0/spid3r_web-1.0.0.tar.gz",
        min_yamos="1.0.0", migration="", published_at=PUBLISHED_AT - 1000, key_id=KEY_A,
    )
    routes = {
        "/spid3rweb-manifest.json": good_bytes,
        "/tampered.json": (json.dumps(tampered_sig, indent=2) + "\n").encode(),
        "/replay.json": (json.dumps(replay_manifest, indent=2) + "\n").encode(),
        "/spid3r_web-1.2.0.tar.gz": tarball,
        "/spid3r_web-1.2.0-tampered.tar.gz": tampered_tarball,
    }
    with Mirror(routes) as mirror:
        mirror_good = mirror.get("/spid3rweb-manifest.json")
        mirror_bad = mirror.get("/tampered.json")
        mirror_replay = mirror.get("/replay.json")
        mirror_tar = mirror.get("/spid3r_web-1.2.0.tar.gz")
        mirror_tar_bad = mirror.get("/spid3r_web-1.2.0-tampered.tar.gz")

        mpath = os.path.join(WORK, "mirror-tarball.tar.gz")
        mbad = os.path.join(WORK, "mirror-tarball-bad.tar.gz")
        open(mpath, "wb").write(mirror_tar)
        open(mbad, "wb").write(mirror_tar_bad)

        expect("mirror_good_manifest_accepted",
               verify_obj(mirror_good, tarball_file=mpath, name="mirror-good.json"),
               "0", "ok", "ok")
        expect("mirror_tampered_manifest_refused",
               verify_obj(mirror_bad, name="mirror-bad.json"), "-5", "sig", "sig")
        expect("mirror_replay_manifest_refused",
               verify_obj(mirror_replay, installed="1.2.0", name="mirror-replay.json"),
               "-7", "stale", "stale")
        expect("mirror_tampered_tarball_refused",
               verify_obj(mirror_good, tarball_file=mbad, name="mirror-tar-bad.json"),
               "-6", "hash", "hash")

    # ---- vendor.lock.json fail-closed mutation checks ----------------------
    vlock = os.path.join(REPO, "tools", "ci", "verify_vendor_lock.py")
    lock_src = json.load(open(os.path.join(REPO, "vendor.lock.json"), encoding="utf-8"))

    def mutate_lock(mutate, expect_substr: str) -> bool:
        doc = json.loads(json.dumps(lock_src))
        mutate(doc["update_trust"][0])
        tmp = os.path.join(WORK, "mutated-lock.json")
        json.dump(doc, open(tmp, "w", encoding="utf-8"), indent=2)
        r = subprocess.run([sys.executable, vlock, "--lock", tmp, "--repo", REPO, "--no-git"],
                           capture_output=True, text=True)
        return r.returncode != 0 and expect_substr in (r.stderr + r.stdout)

    check("vendor_lock_rejects_http_manifest_url",
          mutate_lock(lambda e: e.__setitem__("manifest_url", "http://example.invalid/m.json"),
                      "manifest_url must be https://"))
    check("vendor_lock_rejects_changed_anchor_hash",
          mutate_lock(lambda e: e.__setitem__("pinned_pubkey_hex", "00" * 32),
                      "trust anchor changed silently"))
    check("vendor_lock_rejects_changed_key_id",
          mutate_lock(lambda e: e.__setitem__("key_id", "0x53505799"),
                      "key_id"))

    # ---- Static wiring ------------------------------------------------------
    doc = read("docs/spid3rweb.md")
    doc_needles = [
        "spid3rweb-manifest.json", "SPID3RWEB-UPDATE-V1", "tarball_sha256", "min_yamos",
        "Ed25519", "TLS 1.3", "Upstream release contract", "refuse", "key_id",
        "0x53505742", "UPDATE_VERIFY_FAIL",
    ]
    missing = [n for n in doc_needles if n not in doc]
    check("docs_spid3rweb_contract_complete", not missing, "missing: " + ", ".join(missing))

    pal = read("src/os/lib/pal/yam_pal_p10.c")
    pal_syms = [
        "yam_pal_p10_update_verify_manifest", "yam_pal_p10_update_verify_tarball_file",
        "yam_pal_p10_update_trust_load", "yam_pal_p10_update_anchor_hex",
        "yam_pal_p10_update_reason",
    ]
    missing = [s for s in pal_syms if s not in pal]
    check("pal_update_helpers_present", not missing, "missing: " + ", ".join(missing))

    yp = read("src/os/apps/cli/ypkg3.matrix")
    yp_needles = [
        "extern fn yam_pal_p10_update_verify_manifest",
        "extern fn yam_pal_p10_update_verify_tarball_file",
        "extern fn yam_pal_p10_update_reason",
        "update-verify",
        'yamos_audit_log("UPDATE_VERIFY_FAIL"',
        'yamos_audit_log("UPDATE_CHECK"',
        "yamos_tls_cli_connect",
    ]
    missing = [n for n in yp_needles if n not in yp]
    check("ypkg3_update_verify_wired_with_audit", not missing, "missing: " + ", ".join(missing))

    ens = read("scripts/signing/ensure_signing_keys.py")
    check("build_header_emits_spid3rweb_anchor",
          "YAMOS_BUILD_SPID3RWEB_ED25519_PUBKEY" in ens and
          "YAMOS_BUILD_SPID3RWEB_KEYID" in ens,
          "ensure_signing_keys.py does not emit spid3rweb anchor defines")

    mk = read("Makefile")
    check("makefile_verify_spid3rweb_target",
          "verify-spid3rweb:" in mk and "scripts/probes/platform/spid3rweb_update_probe.py" in mk and
          "verify-p8: verify-phase0 verify-spid3rweb" in mk,
          "Makefile missing verify-spid3rweb target or verify-p8 prerequisite")

    vv = read("tools/ci/verify_vendor_lock.py")
    check("vendor_lock_verifies_update_trust",
          "def verify_update_trust" in vv and "pinned_pubkey_sha256" in vv,
          "verify_vendor_lock.py missing update_trust checks")

    # Phase 4 static wiring checks (spid3rwebd + units + CLI + admin API).
    daemon = read("src/os/apps/spid3rwebd.matrix")
    daemon_needles = [
        "yam_pal_p10_update_verify_manifest",
        "yam_pal_p10_update_verify_tarball_file",
        "yam_pal_p10_update_trust_load",
        "yam_pal_p10_update_audit_reason",
        'audit("SPID3RWEB_STAGE"',
        'audit("SPID3RWEB_SWITCH"',
        'audit("SPID3RWEB_ROLLBACK"',
        'audit("SPID3RWEB_HEALTH_FAIL"',
        'audit("SPID3RWEB_VERIFY_FAIL"',
        "/bin/yamwebctl reload",
        "/bin/yamfsctl snapshot /mnt/yamfs",
        "/bin/yamfsctl rollback /mnt/yamfs",
        "ensure_secret",
        "stable_commit", "security_commit",
        "yam_pal_p10_spawn_service",
    ]
    missing = [n for n in daemon_needles if n not in daemon]
    check("spid3rwebd_state_machine_wired", not missing, "missing: " + ", ".join(missing))

    wctl = read("src/os/apps/cli/yamwebctl.matrix")
    check("yamwebctl_spid3rweb_subcommand",
          'if c0 == "spid3rweb"' in wctl and '"/bin/spid3rwebd "' in wctl,
          "yamwebctl.matrix missing spid3rweb subcommand")

    adm = read("src/os/services/httpd/admin_api.c")
    api_routes = [
        "/api/admin/apps/spid3rweb/status",
        "/api/admin/apps/spid3rweb/check",
        "/api/admin/apps/spid3rweb/update",
        "/api/admin/apps/spid3rweb/rollback",
        "/api/admin/apps/spid3rweb/config",
    ]
    missing = [r for r in api_routes if r not in adm]
    check("admin_spid3rweb_api_wired",
          not missing and '\\"app_key\\":\\"***\\"' in adm and
          "ADMIN_SPID3RWEB_ROLLBACK" in adm,
          "missing: " + ", ".join(missing))

    units = [read("src/os/services/config/units/" + u) for u in
             ("spid3rweb.timer", "spid3rweb.service")]
    check("yamd_units_default_off",
          all('critical = false' in u and 'spid3rwebd' in u for u in units) and
          "jitter_ms" in units[0] and "backoff_ms" in units[1],
          "missing jitter/backoff or critical=true in unit templates")

    if not args.skip_qemu:
        qemu_probe = os.path.join(REPO, "scripts", "probes", "platform", "spid3rweb_qemu_probe.py")
        cmd = [sys.executable, qemu_probe, "--iso", args.iso]
        if args.json:
            cmd.append("--json")
        res = subprocess.run(cmd, cwd=REPO)
        check("qemu_local_mirror_pipeline", res.returncode == 0,
              "spid3rweb_qemu_probe.py exited " + str(res.returncode))

    failed = [r for r in results if not r["ok"]]
    if args.json:
        print(json.dumps({"ok": not failed, "checks": results}, indent=2))
    else:
        print(f"[SPID3RWEB] {len(results) - len(failed)}/{len(results)} checks passed")
        if failed:
            print("[SPID3RWEB] FAIL: " + ", ".join(r["name"] for r in failed))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
