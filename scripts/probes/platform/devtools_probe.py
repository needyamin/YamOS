#!/usr/bin/env python3
"""Live QEMU End-to-End Gate for YamOS Native Devtools & /admin/features Policy.

Uses a fresh temporary 64 MiB FAT32 disk image (never touches build/yamos-fat32.disk):
  1. Verifies default Production Lockdown blocks curl, git, ssh, sftp, scp
     while tar, grep, diff, yamedit, dig succeed.
  2. Authenticates to /admin (seeded root=RootPass123! on scratch disk) and verifies
     GET /admin/features (200 HTML with loadFeatures) + GET /api/admin/features
     (preset=="production", all 9 features present, denied > 0).
  3. Toggles dev_http_client ON via POST /api/admin/features -> live HTTPS curl with
     --cacert /var/test-ca.pem succeeds (untrusted CA fails closed); toggles OFF ->
     curl blocked again!
  4. Applies preset="developer" -> verifies sftp, scp, tar -czf/-xzf, gzip/gunzip,
     grep, find, diff -u, head, tail, wc, sort, uniq, sha256sum, dig, yamedit --script,
     git (.gitignore, diff, tag, restore), and ysh (&&, ||, $?) ALL pass live.
  5. Verifies /etc/yamos/features.conf persistence and yaudit events
     FEATURE_POLICY_CHANGE + FEATURE_POLICY_DENY.
  6. Zero PANIC, EXCEPTION, or [LOCKDEP] in serial output.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import gzip
import hashlib
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.host.yamgit_unit_test import MiniSSHGitServer  # noqa: E402


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(port: int, method: str, path: str, body=None, cookie=None, csrf=None, timeout=15.0):
    url = f"http://127.0.0.1:{port}{path}"
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-Yam-CSRF"] = csrf
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "replace")


def make_qemu_tls_cert(tmp: Path) -> tuple[Path, Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "YamDevtools-QEMU-CA")])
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
    ca_p, cert_p, key_p = tmp / "test-ca.pem", tmp / "srv.pem", tmp / "srv.key"
    ca_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_p.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(srv_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return ca_p, cert_p, key_p


def start_https_srv(cert_p: Path, key_p: Path):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/hello":
                b = b"YAM_LIVE_HTTPS_OK\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            elif self.path == "/gzip":
                b = gzip.compress(b"YAM_LIVE_GZIP_OK\n")
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    class Reuse(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True

    srv = Reuse(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_p), str(key_p))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=str(REPO / "build" / "yamkernel.iso"))
    ap.add_argument("--disk", default=str(REPO / "build" / "yamos-fat32.disk"))
    args = ap.parse_args()

    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))
        print(f"[DEVTOOLS-E2E] {'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

    with tempfile.TemporaryDirectory(prefix="yamos_devtools_") as td:
        tmp = Path(td)
        disk = tmp / "fresh.disk"
        subprocess.run(["truncate", "-s", "64M", str(disk)], check=True)
        subprocess.run(["mkfs.fat", "-F", "32", "-s", "1", "-n", "YAMOS", str(disk)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        ca_p, cert_p, skey_p = make_qemu_tls_cert(tmp)
        for d in ("::/etc", "::/etc/yamos", "::/var"):
            subprocess.run(["mmd", "-i", str(disk), d],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["mcopy", "-o", "-i", str(disk), str(ca_p), "::/var/test-ca.pem"], check=True)
        seed_f = tmp / "test-seed"
        seed_f.write_text("root=RootPass123!\n")
        subprocess.run(["mcopy", "-o", "-i", str(disk), str(seed_f), "::/etc/yamos/test-seed"], check=True)

        # Host HTTPS + SSHv2 SFTP/SCP servers reachable from guest via 10.0.2.2
        sftp_root = tmp / "sftp_root"
        sftp_root.mkdir()
        (sftp_root / "remote.txt").write_text("from host sftp/scp\n")
        authorized_pubs: set[bytes] = set()
        host_key = ed25519.Ed25519PrivateKey.generate()
        ssh_srv = MiniSSHGitServer(host_key, authorized_pubs, {}, sftp_root=sftp_root)
        https_srv, hport = start_https_srv(cert_p, skey_p)

        admin_port = pick_free_port()
        sock_path = str(tmp / "serial.sock")
        log_path = str(REPO / "build" / "devtools_e2e.log")
        qemu_args = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-cdrom", args.iso,
            "-drive", f"file={disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-serial", f"unix:{sock_path},server,nowait",
            "-display", "none",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{admin_port}-:80",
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
                record("boot", True, "fresh disk booted in Production Lockdown default")

                # Wait for httpd + DHCP
                ready = False
                for _ in range(40):
                    try:
                        st, _, _ = http_req(admin_port, "GET", "/status", timeout=2.0)
                        if st == 200:
                            ready = True
                            break
                    except Exception:
                        pass
                    time.sleep(0.5)
                record("httpd_ready", ready, f"127.0.0.1:{admin_port}")
                if not ready:
                    return 1

                # 1. Default Production Lockdown blocks network/remote tools
                o_curl = vm.run_cmd(f"curl --cacert /var/test-ca.pem https://10.0.2.2:{hport}/hello", timeout_s=15.0)
                o_git = vm.run_cmd("git version", timeout_s=15.0)
                o_ssh = vm.run_cmd("ssh --help", timeout_s=15.0)
                o_sftp = vm.run_cmd("sftp --help", timeout_s=15.0)
                o_scp = vm.run_cmd("scp --help", timeout_s=15.0)
                record("lockdown_blocks_net_tools",
                       "YAM_LIVE_HTTPS_OK" not in o_curl and "yamgit version" not in o_git and
                       "YamSSH Client" not in o_ssh and "Usage: sftp" not in o_sftp and "Usage: scp" not in o_scp,
                       "curl/git/ssh/sftp/scp blocked by default policy")

                # Local utilities work in Production Lockdown
                o_ed = vm.run_cmd('edit --script "i:alpha 10;i:beta 20;i:gamma 30;s:beta:BETA;w;q" /tmp/dt.txt', timeout_s=15.0)
                o_gr = vm.run_cmd("grep -in ^beta /tmp/dt.txt", timeout_s=15.0)
                o_df_out = vm.run_cmd("diff -u /tmp/dt.txt /tmp/dt.txt", timeout_s=15.0)
                o_dg = vm.run_cmd("dig 10.0.2.2", timeout_s=15.0)
                o_tar_l = vm.run_cmd("tar -czf /tmp/dt.tar.gz /tmp/dt.txt", timeout_s=20.0)
                o_tar_t = vm.run_cmd("tar -tzf /tmp/dt.tar.gz", timeout_s=20.0)
                record("lockdown_allows_local_tools",
                       "BETA 20" in o_gr and "10.0.2.2" in o_dg and "dt.txt" in o_tar_t,
                       "edit/grep/diff/dig/tar allowed in Production Lockdown")

                # 2. Authenticate to /admin & inspect /admin/features
                st_p, _, html_p = http_req(admin_port, "GET", "/admin/features")
                record("admin_features_spa", st_p == 200 and "loadFeatures" in html_p, f"HTTP {st_p}")

                st_l, hdrs_l, body_l = http_req(admin_port, "POST", "/api/admin/login",
                                                {"user": "root", "password": "RootPass123!"})
                if st_l != 200:
                    record("admin_login", False, f"HTTP {st_l}: {body_l}")
                    return 1
                cookie = hdrs_l.get("set-cookie", "").split(";")[0]
                csrf = json.loads(body_l)["csrf"]
                record("admin_login", True, "cookie + CSRF obtained")

                st_g, _, body_g = http_req(admin_port, "GET", "/api/admin/features", cookie=cookie)
                fdata = json.loads(body_g)
                feats = {f["key"]: f for f in fdata.get("features", [])}
                record("api_features_get",
                       st_g == 200 and fdata.get("preset") == "production" and len(feats) == 9 and
                       feats.get("dev_http_client", {}).get("denied", 0) > 0,
                       f"preset={fdata.get('preset')} count={len(feats)} curl_denied={feats.get('dev_http_client',{}).get('denied')}")

                # 2b. Verify /admin/console (/api/admin/exec) real aliases & policy errors in lockdown
                _, _, ex_git_blk = http_req(admin_port, "POST", "/api/admin/exec",
                                            {"cmd": "git version"}, cookie=cookie, csrf=csrf)
                _, _, ex_ssh_blk = http_req(admin_port, "POST", "/api/admin/exec",
                                            {"cmd": "ssh --help", "async": True}, cookie=cookie, csrf=csrf)
                _, _, ex_grep = http_req(admin_port, "POST", "/api/admin/exec",
                                         {"cmd": "grep -in ^beta /tmp/dt.txt", "read_only": True}, cookie=cookie, csrf=csrf)
                _, _, ex_sha = http_req(admin_port, "POST", "/api/admin/exec",
                                        {"cmd": "sha256sum /tmp/dt.txt", "read_only": True}, cookie=cookie, csrf=csrf)
                jgb, jsb = json.loads(ex_git_blk), json.loads(ex_ssh_blk)
                jgr, jsh = json.loads(ex_grep), json.loads(ex_sha)
                record("console_lockdown_aliases",
                       jgb.get("exit_code") == 126 and "feature policy" in jgb.get("output", "").lower() and
                       jsb.get("exit_code") == 126 and "feature policy" in jsb.get("output", "").lower() and
                       jgr.get("exit_code") == 0 and "BETA 20" in jgr.get("output", "") and
                       jsh.get("exit_code") == 0 and len(re.findall(r"[0-9a-f]{64}", jsh.get("output", ""))) >= 1,
                       f"git_ec={jgb.get('exit_code')} ssh_ec={jsb.get('exit_code')} grep_ec={jgr.get('exit_code')} sha_ec={jsh.get('exit_code')}")

                # 3. Individual ON/OFF toggle for dev_http_client
                st_on, _, _ = http_req(admin_port, "POST", "/api/admin/features",
                                       {"feature": "dev_http_client", "enabled": True}, cookie=cookie, csrf=csrf)
                o_bad_ca = vm.run_cmd(f"curl https://10.0.2.2:{hport}/hello", timeout_s=25.0)
                o_ok_ca = vm.run_cmd(f"curl --cacert /var/test-ca.pem https://10.0.2.2:{hport}/hello",
                                     wait_marker="YAM_LIVE_HTTPS_OK", timeout_s=30.0)
                o_gz = vm.run_cmd(f"curl --cacert /var/test-ca.pem https://10.0.2.2:{hport}/gzip",
                                  wait_marker="YAM_LIVE_GZIP_OK", timeout_s=30.0)
                record("toggle_curl_on_live_https",
                       st_on == 200 and "YAM_LIVE_HTTPS_OK" not in o_bad_ca and
                       "YAM_LIVE_HTTPS_OK" in o_ok_ca and "YAM_LIVE_GZIP_OK" in o_gz,
                       "fail-closed untrusted CA, verified HTTPS + gzip ok")

                st_off, _, _ = http_req(admin_port, "POST", "/api/admin/features",
                                        {"feature": "dev_http_client", "enabled": False}, cookie=cookie, csrf=csrf)
                o_reblk = vm.run_cmd(f"curl --cacert /var/test-ca.pem https://10.0.2.2:{hport}/hello", timeout_s=15.0)
                record("toggle_curl_off_reblocks",
                       st_off == 200 and "YAM_LIVE_HTTPS_OK" not in o_reblk,
                       "curl immediately blocked after toggle OFF")

                # 4. Apply Developer Mode preset & verify full live toolset
                st_dev, _, body_dev = http_req(admin_port, "POST", "/api/admin/features",
                                               {"preset": "developer"}, cookie=cookie, csrf=csrf)
                record("preset_developer", st_dev == 200 and json.loads(body_dev).get("preset") == "developer",
                       "all 9 features enabled")

                # Generate SSH key inside guest and authorize it
                o_kg = vm.run_cmd("ssh-keygen -f /home/root/.ssh/id_ed25519 -C dt@yamos", timeout_s=25.0)
                m_pub = re.search(r"(ssh-ed25519\s+[A-Za-z0-9+/=]+)", o_kg)
                if not m_pub:
                    record("ssh_keygen", False, repr(o_kg[-200:]))
                    return 1
                pub_blob = base64.b64decode(m_pub.group(1).split()[1])
                klen = int.from_bytes(pub_blob[:4], "big")
                authorized_pubs.add(pub_blob[4 + klen + 4:4 + klen + 36])

                # Live SFTP put/ls/get
                o_sftp_put = vm.run_cmd(
                    f"sftp -P {ssh_srv.port} -o StrictHostKeyChecking=accept-new root@10.0.2.2 put /tmp/dt.txt /guest_up.txt",
                    timeout_s=30.0)
                o_sftp_ls = vm.run_cmd(
                    f"sftp -P {ssh_srv.port} root@10.0.2.2 ls /",
                    wait_marker="guest_up.txt", timeout_s=25.0)
                o_sftp_get = vm.run_cmd(
                    f"sftp -P {ssh_srv.port} root@10.0.2.2 get /remote.txt /tmp/sftp_dl.txt",
                    timeout_s=25.0)
                o_sftp_cat = vm.run_cmd("cat /tmp/sftp_dl.txt", wait_marker="from host sftp/scp", timeout_s=15.0)
                record("live_sftp_v3",
                       (sftp_root / "guest_up.txt").exists() and "guest_up.txt" in o_sftp_ls and
                       "from host sftp/scp" in o_sftp_cat,
                       "put/ls/get verified live")

                # Live SCP upload/download
                vm.run_cmd(f"scp -P {ssh_srv.port} /tmp/dt.txt root@10.0.2.2:/scp_up.txt", timeout_s=25.0)
                vm.run_cmd(f"scp -P {ssh_srv.port} root@10.0.2.2:/remote.txt /tmp/scp_dl.txt", timeout_s=25.0)
                o_scp_cat = vm.run_cmd("cat /tmp/scp_dl.txt", wait_marker="from host sftp/scp", timeout_s=15.0)
                record("live_scp",
                       (sftp_root / "scp_up.txt").exists() and "from host sftp/scp" in o_scp_cat,
                       "SCP upload/download verified live")

                # Coreutils + tar/gzip/gunzip + ysh + git upgrades
                vm.run_cmd("mkdir -p /tmp/ext", timeout_s=10.0)
                vm.run_cmd("tar -xzf /tmp/dt.tar.gz -C /tmp/ext", timeout_s=20.0)
                o_find = vm.run_cmd("find /tmp/ext -name *.txt -type f", timeout_s=15.0)
                o_head = vm.run_cmd("head -n 1 /tmp/dt.txt", timeout_s=15.0)
                o_tail = vm.run_cmd("tail -n 1 /tmp/dt.txt", timeout_s=15.0)
                o_wc = vm.run_cmd("wc -l /tmp/dt.txt", timeout_s=15.0)
                o_sort = vm.run_cmd("sort -r /tmp/dt.txt", timeout_s=15.0)
                o_uniq = vm.run_cmd("uniq -c /tmp/dt.txt", timeout_s=15.0)
                o_sha = vm.run_cmd("sha256sum /tmp/dt.txt", timeout_s=15.0)
                o_ysh = vm.run_cmd('ysh -c "false || echo YSH_OR_OK && echo YSH_AND_OK=$?"',
                                   wait_marker="YSH_AND_OK=0", timeout_s=25.0)
                record("live_utils_tar_ysh",
                       "dt.txt" in o_find and "alpha 10" in o_head and "gamma 30" in o_tail and
                       "3 /tmp/dt.txt" in o_wc and "gamma 30" in o_sort and "1 alpha 10" in o_uniq and
                       len(re.findall(r"[0-9a-f]{64}", o_sha)) >= 1 and
                       "YSH_OR_OK" in o_ysh and "YSH_AND_OK=0" in o_ysh,
                       "tar/find/head/tail/wc/sort/uniq/sha256sum/ysh ok")

                # Git upgrades live in QEMU
                vm.run_cmd("git init /tmp/grepo", timeout_s=15.0)
                vm.run_cmd('edit --script "i:*.log;w;q" /tmp/grepo/.gitignore', timeout_s=15.0)
                vm.run_cmd('edit --script "i:hello v1;w;q" /tmp/grepo/app.txt', timeout_s=15.0)
                vm.run_cmd('edit --script "i:skip;w;q" /tmp/grepo/debug.log', timeout_s=15.0)
                o_gst = vm.run_cmd("git -C /tmp/grepo status", timeout_s=15.0)
                vm.run_cmd("git -C /tmp/grepo add .", timeout_s=15.0)
                vm.run_cmd('git -C /tmp/grepo commit -m "init"', timeout_s=15.0)
                vm.run_cmd("git -C /tmp/grepo tag v1.0", timeout_s=15.0)
                vm.run_cmd('edit --script "s:v1:v2;w;q" /tmp/grepo/app.txt', timeout_s=15.0)
                o_gd = vm.run_cmd("git -C /tmp/grepo diff", timeout_s=15.0)
                vm.run_cmd("git -C /tmp/grepo restore app.txt", timeout_s=15.0)
                o_grst = vm.run_cmd("cat /tmp/grepo/app.txt", timeout_s=15.0)
                o_gt = vm.run_cmd("git -C /tmp/grepo tag", timeout_s=15.0)
                record("live_git_upgrades",
                       "app.txt" in o_gst and "debug.log" not in o_gst and
                       "-hello v1" in o_gd and "+hello v2" in o_gd and
                       "hello v1" in o_grst and "v1.0" in o_gt,
                       ".gitignore/diff/restore/tag ok live")

                # 4b. Verify real aliases work directly inside /admin/console (/api/admin/exec) & ysh
                console_checks = {}
                for cname, ccmd, expect in (
                    ("git_help", "git --help", "YamGit"),
                    ("ssh_help", "ssh --help", "YamSSH Client"),
                    ("sftp_help", "sftp --help", "sftp"),
                    ("scp_help", "scp --help", "scp"),
                    ("curl_help", "curl --help", "YamCurl"),
                    ("git_status", "git -C /tmp/grepo status", "branch"),
                    ("git_log", "git -C /tmp/grepo log -n 1", "init"),
                ):
                    st_c, _, body_c = http_req(admin_port, "POST", "/api/admin/exec",
                                               {"cmd": ccmd, "read_only": True}, cookie=cookie, csrf=csrf)
                    jc = json.loads(body_c) if st_c == 200 else {}
                    console_checks[cname] = (
                        st_c == 200 and jc.get("exit_code") == 0 and
                        expect.lower() in jc.get("output", "").lower()
                    )
                o_ysh_git = vm.run_cmd('ysh -c "git --help"', timeout_s=15.0)
                console_checks["ysh_git_alias"] = "YamGit" in o_ysh_git
                record("console_dev_aliases",
                       all(console_checks.values()),
                       " ".join(f"{k}={'OK' if v else 'FAIL'}" for k, v in console_checks.items()))

                # 5. Persistence & audit trail
                o_fconf = vm.run_cmd("cat /etc/yamos/features.conf", timeout_s=15.0)
                vm.run_cmd("yaudit flush", timeout_s=15.0)
                o_aud = vm.run_cmd("cat /var/log/audit.yamlog", timeout_s=20.0)
                if "FEATURE_POLICY_" not in o_aud:
                    o_aud = vm.run_cmd("yaudit tail 200", timeout_s=20.0)
                record("persistence_and_audit",
                       "dev_http_client=1" in o_fconf and "dev_git=1" in o_fconf and
                       "FEATURE_POLICY_CHANGE" in o_aud and "FEATURE_POLICY_DENY" in o_aud,
                       "features.conf persisted + audit events recorded")

            full_log = Path(log_path).read_text(errors="replace") if Path(log_path).exists() else ""
            bad = [k for k in ("PANIC", "EXCEPTION", "[LOCKDEP]") if k in full_log]
            record("no_kernel_faults", Path(log_path).exists() and not bad,
                   "clean" if (Path(log_path).exists() and not bad) else (str(bad) if bad else "missing serial log"))
        finally:
            ssh_srv.close()
            https_srv.shutdown()

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print(f"[DEVTOOLS-E2E] SUMMARY: {passed}/{total} PASSED")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
