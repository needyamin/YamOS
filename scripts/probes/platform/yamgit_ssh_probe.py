#!/usr/bin/env python3
"""Live QEMU End-to-End Probe for Native YamGit & Outbound YamSSH.

Boots build/yamkernel.iso in QEMU against real host-side servers on 10.0.2.2:
  1. Real RFC 4253/4252/4254 SSHv2 server (ChaCha20-Poly1305) executing real
     `/usr/bin/git-upload-pack` and `/usr/bin/git-receive-pack` on a delta-packed
     bare Git repository.
  2. Real TLS 1.3 HTTPS smart-Git server with test CA cert (`10.0.2.2` SAN) and
     Basic Auth token check.

Verifies inside the live YamOS guest (zero Linux compatibility):
  - Boot-seeded `/etc/yamos/certs/ca-bundle.pem` & `/etc/yamos/ssh/known_hosts`
  - `ssh-keygen` -> generates OpenSSH Ed25519 keypair, host authorizes pubkey
  - Strict unknown host-key rejection
  - `accept-new` TOFU + Ed25519 publickey auth + remote command exec
  - MITM host-key mismatch hard rejection
  - (mode=all) SSH `git clone` (delta-packed) -> `status` -> edit -> `add` ->
    `commit` -> `push` -> host `git fsck --full` -> host commit -> `git pull`
  - (mode=all) HTTPS fail-closed untrusted CA rejection + verified CA `clone` ->
    `commit` -> `push` -> host `git fsck --full`
  - `yaudit` records `SSH_CLI_*` and `GIT_*` events
"""
from __future__ import annotations

import argparse
import base64
import datetime
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.host.yamgit_unit_test import MiniSSHGitServer, _s_str, start_https_git_server  # noqa: E402


def make_qemu_tls_cert(tmp: Path) -> tuple[Path, Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "YamGit-QEMU-CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "10.0.2.2")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name).issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.IPv4Address("10.0.2.2")),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_p = tmp / "test-ca.pem"
    cert_p = tmp / "srv.pem"
    key_p = tmp / "srv.key"
    ca_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_p.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(srv_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return ca_p, cert_p, key_p


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=check)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=str(REPO / "build" / "yamkernel.iso"))
    ap.add_argument("--disk", default=str(REPO / "build" / "yamos-fat32.disk"))
    ap.add_argument("--mode", choices=("ssh", "all"), default="all")
    args = ap.parse_args()

    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))
        print(f"[YAMGIT-E2E] {'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

    with tempfile.TemporaryDirectory(prefix="yamos_git_e2e_") as td:
        tmp = Path(td)
        disk_copy = tmp / "disk.img"
        shutil.copy2(args.disk, disk_copy)

        # Build delta-packed bare Git repository
        seed = tmp / "seed"
        bare = tmp / "demo.git"
        run(["git", "init", "--initial-branch=main", str(seed)])
        run(["git", "config", "user.name", "Upstream"], cwd=seed)
        run(["git", "config", "user.email", "up@example.com"], cwd=seed)
        base_txt = "\n".join(f"line {i}: YamOS QEMU native git test" for i in range(250)) + "\n"
        (seed / "big.txt").write_text(base_txt)
        (seed / "README.md").write_text("# YamOS Demo\n")
        run(["git", "add", "."], cwd=seed)
        run(["git", "commit", "-m", "initial"], cwd=seed)
        (seed / "big.txt").write_text(base_txt + "delta QEMU v2\n")
        run(["git", "commit", "-am", "v2"], cwd=seed)
        run(["git", "clone", "--bare", str(seed), str(bare)])
        run(["git", "gc", "--aggressive", "--prune=now"], cwd=bare)

        # Generate TLS test CA + copy into FAT32 image /var/test-ca.pem
        ca_p, cert_p, skey_p = make_qemu_tls_cert(tmp)
        subprocess.run(["mmd", "-i", str(disk_copy), "::/var"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["mcopy", "-o", "-i", str(disk_copy), str(ca_p), "::/var/test-ca.pem"], check=True)

        # Enable Developer Mode on scratch disk only so yamgit/yamssh-cli run
        # (fresh production boots stay locked down by default).
        feat_conf = tmp / "features.conf"
        feat_conf.write_text(
            "dev_git=1\ndev_ssh_client=1\ndev_sftp_scp=1\ndev_http_client=1\n"
            "dev_archive=1\ndev_editor=1\ndev_coreutils=1\ndev_dns_lookup=1\ndev_ssh_pty=1\n"
        )
        for d in ("::/etc", "::/etc/yamos"):
            subprocess.run(["mmd", "-i", str(disk_copy), d],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["mcopy", "-o", "-i", str(disk_copy), str(feat_conf), "::/etc/yamos/features.conf"], check=True)

        # Start SSHv2 + MITM + HTTPS smart-Git servers reachable via 10.0.2.2
        authorized_pubs: set[bytes] = set()
        host_key = ed25519.Ed25519PrivateKey.generate()
        mitm_key = ed25519.Ed25519PrivateKey.generate()
        ssh_srv = MiniSSHGitServer(host_key, authorized_pubs, {"/demo.git": bare, "demo.git": bare})
        mitm_srv = MiniSSHGitServer(mitm_key, authorized_pubs, {"/demo.git": bare})
        httpd, hport = start_https_git_server(bare, cert_p, skey_p, "yamos:tok123")

        sock_path = str(tmp / "serial.sock")
        log_path = str(REPO / "build" / f"yamgit_e2e_{args.mode}.log")
        qemu_args = [
            "qemu-system-x86_64",
            "-cdrom", args.iso,
            "-drive", f"file={disk_copy},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-serial", f"unix:{sock_path},server,nowait",
            "-display", "none",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0",
            "-m", "512M",
            "-smp", "2",
            "-boot", "d",
            "-no-reboot",
            "-no-shutdown",
        ]

        try:
            with SerialVM(qemu_args, sock_path, log_path) as vm:
                if not vm.wait_boot(timeout_s=120.0):
                    record("boot", False, "timed out waiting for YamOS prompt")
                    return 1
                record("boot", True, "YamOS booted with yamgit + yamssh-cli")

                # Wait briefly for DHCP to settle
                time.sleep(2.0)

                # 1. Check boot-seeded trust stores
                out_kh = vm.run_cmd("cat /etc/yamos/ssh/known_hosts", timeout_s=15.0)
                record("seeded_github_known_hosts",
                       "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" in out_kh,
                       "GitHub Ed25519 host key present")
                out_ca = vm.run_cmd("cat /etc/yamos/certs/ca-bundle.pem", timeout_s=15.0)
                record("seeded_ca_bundle", "BEGIN CERTIFICATE" in out_ca, "CA bundle seeded")

                # 2. Generate Ed25519 key inside YamOS & authorize it on host server
                out_kg = vm.run_cmd("ssh-keygen -f /home/root/.ssh/id_ed25519 -C root@yamos", timeout_s=30.0)
                m_pub = re.search(r"(ssh-ed25519\s+[A-Za-z0-9+/=]+(?:\s+\S+)?)", out_kg)
                if not m_pub:
                    record("ssh_keygen", False, f"no pubkey in output: {out_kg[-200:]!r}")
                    return 1
                pub_b64 = m_pub.group(1).split()[1]
                pub_blob = base64.b64decode(pub_b64)
                # Parse ssh-ed25519 blob -> raw 32-byte key
                klen = int.from_bytes(pub_blob[:4], "big")
                raw_off = 4 + klen + 4
                authorized_pubs.add(pub_blob[raw_off:raw_off + 32])
                record("ssh_keygen", True, m_pub.group(1)[:48] + "...")

                # 3. Strict unknown host key rejection
                out_strict = vm.run_cmd(
                    f'ssh -p {ssh_srv.port} git@10.0.2.2 "echo SHOULD_NOT_RUN"',
                    timeout_s=30.0,
                )
                record("ssh_strict_reject_unknown",
                       "SHOULD_NOT_RUN" not in out_strict or "unknown SSH host key" in out_strict,
                       "rejected unknown host key")

                # 4. accept-new TOFU + Ed25519 auth + exec
                out_exec = vm.run_cmd(
                    f'ssh -o StrictHostKeyChecking=accept-new -p {ssh_srv.port} git@10.0.2.2 "echo YAMSSH_QEMU_OK"',
                    wait_marker="YAMSSH_QEMU_OK",
                    timeout_s=40.0,
                )
                record("ssh_exec_tofu", "YAMSSH_QEMU_OK" in out_exec, "Ed25519 auth + remote exec ok")

                # 5. MITM host-key mismatch hard reject
                wrong_pub = base64.b64encode(
                    _s_str(b"ssh-ed25519") + _s_str(host_key.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw))
                ).decode()
                vm.run_cmd(
                    f"ssh known-hosts add 10.0.2.2 {wrong_pub}",
                    timeout_s=15.0,
                )
                # Register mismatch specifically for [10.0.2.2]:mitm_port via ysh redirect
                vm.run_cmd(
                    f'ysh -c "echo [10.0.2.2]:{mitm_srv.port} ssh-ed25519 {wrong_pub} >> /home/root/.ssh/known_hosts"',
                    timeout_s=15.0,
                )
                out_mitm = vm.run_cmd(
                    f'ssh -o StrictHostKeyChecking=accept-new -p {mitm_srv.port} git@10.0.2.2 "echo MITM_FAIL"',
                    timeout_s=30.0,
                )
                record("ssh_mitm_rejected",
                       "IDENTIFICATION HAS CHANGED" in out_mitm,
                       "MITM mismatch blocked")

                if args.mode == "all":
                    # 6. Native YamGit clone / commit / push / pull over SSH
                    out_cl = vm.run_cmd(
                        f"git clone ssh://git@10.0.2.2:{ssh_srv.port}/demo.git /tmp/repo-ssh",
                        wait_marker="Cloned",
                        timeout_s=60.0,
                    )
                    record("yamgit_ssh_clone", "Cloned " in out_cl, out_cl.strip()[-120:])

                    out_cat = vm.run_cmd("cat /tmp/repo-ssh/README.md", timeout_s=15.0)
                    record("yamgit_ssh_checkout", "# YamOS Demo" in out_cat, "checked out README.md")

                    vm.run_cmd('ysh -c "echo yamos-qemu-ssh > /tmp/repo-ssh/yamos_ssh.txt"', timeout_s=15.0)
                    vm.run_cmd("git -C /tmp/repo-ssh config user.name YamOS", timeout_s=15.0)
                    vm.run_cmd("git -C /tmp/repo-ssh config user.email root@yamos", timeout_s=15.0)
                    vm.run_cmd("git -C /tmp/repo-ssh add .", timeout_s=20.0)
                    out_cm = vm.run_cmd('git -C /tmp/repo-ssh commit -m "yamos qemu ssh commit"', timeout_s=20.0)
                    record("yamgit_ssh_commit", "yamos qemu ssh commit" in out_cm, out_cm.strip()[-100:])

                    out_ps = vm.run_cmd("git -C /tmp/repo-ssh push origin main", wait_marker="Pushed", timeout_s=60.0)
                    fsck = run(["git", "fsck", "--full"], cwd=bare, check=False)
                    blog = run(["git", "log", "-1", "--oneline", "main"], cwd=bare, check=False).stdout
                    record("yamgit_ssh_push",
                           "Pushed " in out_ps and fsck.returncode == 0 and "yamos qemu ssh commit" in blog,
                           blog.strip())

                    # Host pushes new commit -> guest pulls
                    host_wt = tmp / "host_wt"
                    run(["git", "clone", str(bare), str(host_wt)])
                    run(["git", "config", "user.name", "Host"], cwd=host_wt)
                    run(["git", "config", "user.email", "host@local"], cwd=host_wt)
                    (host_wt / "host_qemu.txt").write_text("from host to qemu\n")
                    run(["git", "add", "host_qemu.txt"], cwd=host_wt)
                    run(["git", "commit", "-m", "host qemu update"], cwd=host_wt)
                    run(["git", "push", "origin", "main"], cwd=host_wt)

                    out_pl = vm.run_cmd("git -C /tmp/repo-ssh pull origin main", wait_marker="Fast-forward", timeout_s=60.0)
                    out_hf = vm.run_cmd("cat /tmp/repo-ssh/host_qemu.txt", timeout_s=15.0)
                    record("yamgit_ssh_pull",
                           "Fast-forward" in out_pl and "from host to qemu" in out_hf,
                           out_pl.strip()[-80:])

                    # 7. HTTPS fail-closed untrusted CA + verified CA clone/commit/push
                    out_bad = vm.run_cmd(
                        f"git clone https://yamos:tok123@10.0.2.2:{hport}/demo.git /tmp/bad-https",
                        timeout_s=40.0,
                    )
                    record("yamgit_https_fail_closed",
                           "Cloned " not in out_bad and ("TLS" in out_bad or "certificate" in out_bad or "failed" in out_bad),
                           "untrusted cert refused")

                    out_hcl = vm.run_cmd(
                        f"git clone --ca /var/test-ca.pem https://yamos:tok123@10.0.2.2:{hport}/demo.git /tmp/repo-https",
                        wait_marker="Cloned",
                        timeout_s=60.0,
                    )
                    record("yamgit_https_clone", "Cloned " in out_hcl, out_hcl.strip()[-100:])

                    vm.run_cmd('ysh -c "echo yamos-qemu-https > /tmp/repo-https/yamos_https.txt"', timeout_s=15.0)
                    vm.run_cmd("git -C /tmp/repo-https config user.name YamOS", timeout_s=15.0)
                    vm.run_cmd("git -C /tmp/repo-https config user.email root@yamos", timeout_s=15.0)
                    vm.run_cmd("git -C /tmp/repo-https add yamos_https.txt", timeout_s=20.0)
                    vm.run_cmd('git -C /tmp/repo-https commit -m "yamos qemu https commit"', timeout_s=20.0)
                    out_hp = vm.run_cmd("git -C /tmp/repo-https push --ca /var/test-ca.pem origin main", wait_marker="Pushed", timeout_s=60.0)
                    fsck2 = run(["git", "fsck", "--full"], cwd=bare, check=False)
                    blog2 = run(["git", "log", "-1", "--oneline", "main"], cwd=bare, check=False).stdout
                    record("yamgit_https_push",
                           "Pushed " in out_hp and fsck2.returncode == 0 and "yamos qemu https commit" in blog2,
                           blog2.strip())

                # 8. Verify YamGraph audit trail contains SSH_CLI_* (and GIT_*) events
                vm.run_cmd("yaudit flush", timeout_s=15.0)
                out_aud = vm.run_cmd("cat /var/log/audit.yamlog", timeout_s=20.0)
                if "SSH_CLI_" not in out_aud:
                    out_aud = vm.run_cmd("yaudit tail 200", timeout_s=20.0)
                aud_ok = "SSH_CLI_" in out_aud
                if args.mode == "all":
                    aud_ok = aud_ok and "GIT_" in out_aud
                record("audit_events", aud_ok, "SSH_CLI_* / GIT_* recorded")
        finally:
            ssh_srv.close()
            mitm_srv.close()
            httpd.shutdown()

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print(f"[YAMGIT-E2E] RESULT: {'PASS' if passed == total else 'FAIL'} {passed}/{total}", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
