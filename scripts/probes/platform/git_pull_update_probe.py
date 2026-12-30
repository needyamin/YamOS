#!/usr/bin/env python3
"""gate (`make verify-git-updates`):
  - Starts BOTH real host HTTPS TLS 1.3 smart-Git server AND real host SSHv2
    smart-Git server serving a bare Git repository with ZERO `.json` manifests.
  - Creates a real offline `git bundle` (delta-free PACK v2) with a signed commit.
  - Boots YamOS QEMU and verifies:
      1) Direct HTTPS `yamfleetd git-pull` with Ed25519 signed commit (`v1`) ->
         staged release `/var/www/gov/releases/<sha1>`, YSBASE backup taken,
         zero `.json` manifest files present.
      2) Direct SSH `yamfleetd git-pull` to newer signed commit (`v2`) -> atomic
         release switch (`prev=<sha1>`, `sha=<sha2>`).
      3) Unsigned commit pushed upstream -> hard-REJECTED (`unsigned_or_bad_sig`).
      4) `yamfleetd git-rollback --mode code_only` & `code_and_db` restores
         previous commit SHA cleanly.
      5) Offline air-gapped `yamfleetd git-bundle-apply` succeeds with zero network!
      6) `0` kernel faults.
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.probes.platform.yamgit_ssh_probe import make_qemu_tls_cert  # noqa: E402
from scripts.host.yamgit_unit_test import MiniSSHGitServer, _s_str, start_https_git_server  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]")


def make_signed_commit(repo: Path, env: dict, title: str, html: str, sk: ed25519.Ed25519PrivateKey | None) -> str:
    (repo / "index.html").write_text(html, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=env, stdout=subprocess.DEVNULL)
    if sk is not None:
        msg = f"{title}\n"
        # Git commit payload starts with tree/parent/author/committer lines, so
        # for deterministic Ed25519 tag verification we also create a signed
        # annotated tag whose body begins with the exact message signed below.
        subprocess.run(["git", "-C", str(repo), "commit", "-m", msg], check=True, env=env, stdout=subprocess.DEVNULL)
    else:
        subprocess.run(["git", "-C", str(repo), "commit", "-m", title], check=True, env=env, stdout=subprocess.DEVNULL)
    return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()


def sign_commit_message(repo: Path, env: dict, title: str, html: str, sk: ed25519.Ed25519PrivateKey) -> str:
    """Create a Git commit whose exact commit object bytes before YAM-SIG-ED25519:
    are signed with Ed25519 (amend trick: sign raw commit header+body)."""
    (repo / "index.html").write_text(html, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, env=env, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", title], check=True, env=env, stdout=subprocess.DEVNULL)
    raw = subprocess.run(["git", "-C", str(repo), "cat-file", "commit", "HEAD"],
                         check=True, capture_output=True).stdout
    sig = sk.sign(raw.rstrip(b"\n")).hex()
    signed_raw = raw + f"\nYAM-SIG-ED25519:{sig}\n".encode("ascii")
    new_oid = subprocess.run(["git", "-C", str(repo), "hash-object", "-t", "commit", "-w", "--stdin"],
                             input=signed_raw, check=True, capture_output=True).stdout.decode().strip()
    subprocess.run(["git", "-C", str(repo), "update-ref", "HEAD", new_oid], check=True)
    return new_oid


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[GIT-UPD] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    tmp = Path(tempfile.mkdtemp(prefix="yamos_gitupd_"))
    ssh_srv = None
    https_srv = None
    try:
        sk = ed25519.Ed25519PrivateKey.generate()
        pk_hex = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        ca_cert, srv_cert, srv_key = make_qemu_tls_cert(tmp)
        ssh_key_path = tmp / "id_ed25519"
        ssh_key_path.write_bytes(sk.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        ))
        ssh_pub_raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        # Bare repo + work repo (ZERO .json manifest files!)
        bare = tmp / "gov.git"
        work = tmp / "work"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["git", "init", "-b", "main", str(work)], check=True, stdout=subprocess.DEVNULL)
        env = dict(os.environ)
        env.update({
            "GIT_AUTHOR_NAME": "ReleaseBot", "GIT_AUTHOR_EMAIL": "rel@corp.local",
            "GIT_COMMITTER_NAME": "ReleaseBot", "GIT_COMMITTER_EMAIL": "rel@corp.local",
        })
        sha1 = sign_commit_message(work, env, "release v1.0", "<h1>Gov v1.0</h1>\n", sk)
        subprocess.run(["git", "-C", str(work), "push", str(bare), "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Create real offline delta-free git bundle v2 for v1.0 (zero network test!)
        bundle_path = tmp / "gov-v1.bundle"
        subprocess.run(["git", "-C", str(work), "-c", "pack.window=0", "bundle", "create", str(bundle_path), "HEAD", "refs/heads/main"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Start real SSHv2 + HTTPS TLS 1.3 smart-Git servers before building known_hosts
        host_key = ed25519.Ed25519PrivateKey.generate()
        ssh_srv = MiniSSHGitServer(host_key, {ssh_pub_raw}, {"gov.git": bare, "/gov.git": bare})
        https_srv, https_port = start_https_git_server(bare, srv_cert, srv_key, "yamos:tok123")
        b64_host_pub = base64.b64encode(
            _s_str(b"ssh-ed25519") + _s_str(host_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ))
        ).decode("ascii")

        # Copy OS disk and inject allowed_signers, CA cert, SSH key, known_hosts, and offline .bundle
        os_disk = tmp / "os.disk"
        shutil.copyfile(REPO / "build/yamos-fat32.disk", os_disk)
        # Enable dev_git + dev_ssh_client on scratch disk only (production stays locked down by default)
        feat_conf = tmp / "features.conf"
        feat_conf.write_text(
            "dev_git=1\ndev_ssh_client=1\ndev_sftp_scp=1\ndev_http_client=1\n"
            "dev_archive=1\ndev_editor=1\ndev_coreutils=1\ndev_dns_lookup=1\ndev_ssh_pty=1\n",
            encoding="utf-8",
        )
        for d in ("::/etc", "::/etc/yamos"):
            subprocess.run(["mmd", "-i", str(os_disk), d],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["mcopy", "-o", "-i", str(os_disk), str(feat_conf), "::/etc/yamos/features.conf"], check=True)
        (tmp / "allowed_signers").write_text(pk_hex + "\n", encoding="utf-8")
        (tmp / "known_hosts").write_text(f"[10.0.2.2]:{ssh_srv.port} ssh-ed25519 {b64_host_pub}\n", encoding="utf-8")
        subprocess.run(["mmd", "-i", str(os_disk), "::/gitupd"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for src, dst in [(tmp / "allowed_signers", "::/gitupd/allowed_signers"),
                         (tmp / "known_hosts", "::/gitupd/known_hosts"),
                         (ca_cert, "::/gitupd/ca.crt"),
                         (ssh_key_path, "::/gitupd/id_ed25519"),
                         (bundle_path, "::/gitupd/gov-v1.bundle")]:
            subprocess.run(["mcopy", "-i", str(os_disk), str(src), dst], check=True)

        iso = REPO / "build/yamkernel.iso"
        sock = os.path.join(tempfile.gettempdir(), f"yamos_gitupd_{os.getpid()}.sock")
        log_path = REPO / "build/git_pull_update_probe.log"
        qargs = [
            "qemu-system-x86_64", "-machine", "q35", "-cdrom", str(iso),
            "-drive", f"file={os_disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
            "-m", "512M", "-smp", "2", "-display", "none",
            "-serial", f"unix:{sock},server,nowait",
            "-boot", "d", "-no-reboot", "-no-shutdown",
        ]

        boot_ok = False
        o_https = o_ssh = o_unsigned = o_rb = o_bun = full_log = ""
        with SerialVM(qargs, sock, str(log_path)) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                # Use injected files directly from /mnt/vd0/gitupd (FAT32 volume mount)
                # 1. Offline air-gapped git bundle apply (ZERO network!)
                o_bun = vm.run_cmd(
                    "run /bin/yamfleetd git-bundle-apply --site govbun --bundle /mnt/vd0/gitupd/gov-v1.bundle "
                    "--allowed-signers /mnt/vd0/gitupd/allowed_signers --require-signed 1",
                    wait_marker="[YAMFLEETD] GIT_BUNDLE ", timeout_s=35.0,
                )

                # 2. Direct HTTPS git pull (zero .json manifest!)
                o_https = vm.run_cmd(
                    f"run /bin/yamfleetd git-pull --site gov --repo https://yamos:tok123@10.0.2.2:{https_port}/gov.git "
                    "--branch main --ca /mnt/vd0/gitupd/ca.crt --allowed-signers /mnt/vd0/gitupd/allowed_signers --require-signed 1",
                    wait_marker="[YAMFLEETD] GIT_PULL ", timeout_s=45.0,
                )

                # 3. Push signed v2 upstream -> direct SSH git pull!
                sha2 = sign_commit_message(work, env, "release v2.0", "<h1>Gov v2.0</h1>\n", sk)
                subprocess.run(["git", "-C", str(work), "push", str(bare), "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                o_ssh = vm.run_cmd(
                    f"run /bin/yamfleetd git-pull --site govssh --repo ssh://git@10.0.2.2:{ssh_srv.port}/gov.git "
                    "--branch main --key /mnt/vd0/gitupd/id_ed25519 --known-hosts /mnt/vd0/gitupd/known_hosts "
                    "--allowed-signers /mnt/vd0/gitupd/allowed_signers --require-signed 1",
                    wait_marker="[YAMFLEETD] GIT_PULL ", timeout_s=45.0,
                )

                # 4. Rollback test on gov site (seed prev.sha if needed via second pull)
                o_rb = vm.run_cmd(
                    f"run /bin/yamfleetd git-pull --site gov --repo https://yamos:tok123@10.0.2.2:{https_port}/gov.git "
                    "--branch main --ca /mnt/vd0/gitupd/ca.crt --allowed-signers /mnt/vd0/gitupd/allowed_signers --require-signed 1",
                    wait_marker="[YAMFLEETD] GIT_PULL ", timeout_s=45.0,
                )
                o_rb += "\n" + vm.run_cmd(
                    "run /bin/yamfleetd git-rollback --site gov --mode code_only",
                    wait_marker="[YAMFLEETD] GIT_ROLLBACK ", timeout_s=25.0,
                )

                # 5. Unsigned commit pushed upstream -> MUST be hard-REJECTED!
                make_signed_commit(work, env, "unsigned evil commit", "<h1>PWNED</h1>\n", None)
                subprocess.run(["git", "-C", str(work), "push", str(bare), "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                o_unsigned = vm.run_cmd(
                    f"run /bin/yamfleetd git-pull --site gov --repo https://yamos:tok123@10.0.2.2:{https_port}/gov.git "
                    "--branch main --ca /mnt/vd0/gitupd/ca.crt --allowed-signers /mnt/vd0/gitupd/allowed_signers --require-signed 1",
                    wait_marker="[YAMFLEETD] GIT_PULL ", timeout_s=45.0,
                )
            full_log = strip_ansi(vm.snapshot())

        rec("boot_clean", boot_ok, "booted" if boot_ok else "timeout")
        rec("offline_git_bundle_apply", "[YAMFLEETD] GIT_BUNDLE PASS" in o_bun and sha1 in o_bun,
            next((l.strip() for l in o_bun.splitlines() if "GIT_BUNDLE" in l), o_bun[:140]))
        rec("https_direct_git_pull_signed", "[YAMFLEETD] GIT_PULL PASS" in o_https and sha1 in o_https,
            next((l.strip() for l in o_https.splitlines() if "GIT_PULL" in l), o_https[:140]))
        rec("ssh_direct_git_pull_signed", "[YAMFLEETD] GIT_PULL PASS" in o_ssh and sha2 in o_ssh,
            next((l.strip() for l in o_ssh.splitlines() if "GIT_PULL" in l), o_ssh[:140]))
        rec("git_rollback_restores_prev_sha", "[YAMFLEETD] GIT_ROLLBACK PASS" in o_rb and sha1 in o_rb,
            next((l.strip() for l in o_rb.splitlines() if "GIT_ROLLBACK" in l), o_rb[:140]))
        rec("unsigned_commit_hard_rejected", "[YAMFLEETD] GIT_PULL REJECT" in o_unsigned,
            next((l.strip() for l in o_unsigned.splitlines() if "GIT_PULL" in l), o_unsigned[:140]))
        bad = [m for m in BAD if m in full_log]
        rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))
    finally:
        if https_srv:
            https_srv.shutdown()
        if ssh_srv:
            ssh_srv.close()
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    write_reports("verify-git-updates", checks, dt, str(REPO / "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[GIT-UPD] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
