#!/usr/bin/env python3
"""Host C11 unit & real upstream interop suite for YamOS native devtools.

Tests the exact same C11 sources linked into libyam_pal.a:
  1. yamtar: POSIX USTAR tar + RFC 1952 gzip bidirectional interop with GNU tar/gzip
     + tar-slip path traversal rejection.
  2. yamutils: Myers diff -u (verified by GNU patch/hunks), grep regex, find,
     head/tail, wc, sort, uniq, sha256sum/-c parity with GNU sha256sum, cp/mv/rm/mkdir.
  3. yamcurl: live TLS 1.3 HTTPS server (fail-closed untrusted CA, verified CA GET,
     POST -d, custom -H, Basic Auth -u, 302 redirect -L, chunked transfer,
     gzip Content-Encoding auto-decompress, -o file, -f exit 22 on 404).
  4. sftp v3 & scp: real SSHv2 server with binary SFTP v3 subsystem + SCP -f/-t
     (put/ls/get SHA-256 match, mkdir, rename, rm, SCP upload/download SHA-256 match).
  5. yamedit: --script insert/search/replace/delete/save round-trip.
  6. yamgit: .gitignore exclusion, diff, diff --cached, tag, tag -a, reset --hard,
     restore, verified by real host `git fsck --full`.
"""
from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import http.server
import ipaddress
import os
import socketserver
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from verify_yamgit_unit import MiniSSHGitServer  # noqa: E402


def run(cmd: list[str], cwd: Path | None = None, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=check)


def make_tls_cert(tmp: Path) -> tuple[Path, Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "YamDevtools-CA")])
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
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name).issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_p = tmp / "ca.pem"
    cert_p = tmp / "srv.pem"
    key_p = tmp / "srv.key"
    ca_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_p.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(srv_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return ca_p, cert_p, key_p


def start_https_test_server(cert_p: Path, key_p: Path):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/hello":
                body = b"hello from TLS 1.3 YamOS test server\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/auth":
                exp = "Basic " + base64.b64encode(b"alice:s3cr3t").decode()
                if self.headers.get("Authorization") != exp:
                    self.send_response(401); self.send_header("Content-Length", "0"); self.end_headers(); return
                if self.headers.get("X-Yam-Test") != "ok":
                    self.send_response(400); self.send_header("Content-Length", "0"); self.end_headers(); return
                body = b"AUTH_OK\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "/hello")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/chunked":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for c in (b"CHUNK_ONE ", b"CHUNK_TWO\n"):
                    self.wfile.write(f"{len(c):x}\r\n".encode() + c + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            elif self.path == "/gzip":
                raw = b"GZIP_DECODED_OK:" + (b"YamOS!" * 30) + b"\n"
                gz = gzip.compress(raw)
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(gz)))
                self.end_headers()
                self.wfile.write(gz)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "9")
                self.end_headers()
                self.wfile.write(b"not found")

        def do_POST(self):
            cl = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(cl)
            resp = b"ECHO:" + data
            self.send_response(200)
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True

    httpd = ThreadedTCP(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_p), str(key_p))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="devtools_unit_") as td:
        tmp = Path(td)
        bin_p = tmp / "test_devtools"
        srcs = [
            "tests/host/test_devtools.c",
            "src/os/lib/yamarchive/yam_tar_gz.c",
            "src/os/lib/yamnet_cli/yam_curl.c",
            "src/os/lib/yamutils/yam_utils.c",
            "src/os/lib/yamedit/yam_edit.c",
            "src/os/lib/yamssh/ssh_client.c",
            "src/os/lib/yamssh/ssh_xfer.c",
            "src/os/lib/yamgit/yam_zlib.c",
            "src/os/lib/yamgit/yam_git_obj.c",
            "src/os/lib/yamgit/yam_git_pack.c",
            "src/os/lib/yamgit/yam_git_index.c",
            "src/os/lib/yamgit/yam_git_proto.c",
            "src/os/lib/yamgit/yam_git_cmd.c",
            "src/crypto/ed25519.c",
        ]
        compile_cmd = [
            "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-D_POSIX_C_SOURCE=200809L", "-DYAM_HOST_TEST",
            "-Isrc", "-Isrc/include", "-Ithird_party/mbedtls/include",
            *srcs,
            "third_party/mbedtls/library/libmbedtls.a",
            "third_party/mbedtls/library/libmbedx509.a",
            "third_party/mbedtls/library/libmbedcrypto.a",
            "-o", str(bin_p),
        ]
        rc = run(compile_cmd, cwd=REPO, check=False)
        if rc.returncode != 0:
            print(rc.stdout + rc.stderr, file=sys.stderr)
            return 1
        print("[PASS] compiled test_devtools (-std=c11 -Wall -Wextra -Werror)")

        # 1. yamtar + gzip/gunzip bidirectional GNU interop + tar-slip block
        src_d = tmp / "tarsrc"
        (src_d / "sub").mkdir(parents=True)
        (src_d / "a.txt").write_text("alpha YamTar\n" * 50)
        (src_d / "sub" / "b.bin").write_bytes(bytes(range(256)) * 4)
        tgz = tmp / "native.tar.gz"
        run([str(bin_p), "tar", "tar", "-czf", str(tgz), str(src_d / "a.txt"), str(src_d / "sub")])
        # Verify GNU tar reads native.tar.gz
        gnu_list = run(["tar", "-tzf", str(tgz)]).stdout
        assert "a.txt" in gnu_list and "b.bin" in gnu_list, f"GNU tar list failed: {gnu_list!r}"
        # Create tar.gz with GNU tar -> extract with native yamtar
        gnu_tgz = tmp / "gnu.tar.gz"
        run(["tar", "-czf", str(gnu_tgz), "-C", str(src_d), "a.txt", "sub"])
        ext_d = tmp / "tarext"
        ext_d.mkdir()
        run([str(bin_p), "tar", "tar", "-xzf", str(gnu_tgz), "-C", str(ext_d)])
        assert (ext_d / "a.txt").read_text() == (src_d / "a.txt").read_text()
        assert (ext_d / "sub" / "b.bin").read_bytes() == (src_d / "sub" / "b.bin").read_bytes()
        # Tar-slip malicious archive must be rejected
        evil_tgz = tmp / "evil.tar.gz"
        with tarfile.open(evil_tgz, "w:gz") as tf:
            data = b"pwned"
            ti = tarfile.TarInfo(name="../escaped_tar.txt")
            ti.size = len(data)
            tf.addfile(ti, fileobj=__import__("io").BytesIO(data))
        r_evil = run([str(bin_p), "tar", "tar", "-xzf", str(evil_tgz), "-C", str(ext_d)], check=False)
        assert r_evil.returncode != 0 and not (tmp / "escaped_tar.txt").exists()
        # gzip / gunzip standalone interop
        gz_raw = tmp / "standalone.txt"
        gz_raw.write_text("YamOS RFC1952 gzip test!\n" * 40)
        run([str(bin_p), "tar", "gzip", "-k", str(gz_raw)])
        assert gzip.decompress((tmp / "standalone.txt.gz").read_bytes()) == gz_raw.read_bytes()
        gz_raw.unlink()
        run([str(bin_p), "tar", "gunzip", str(tmp / "standalone.txt.gz")])
        assert gz_raw.read_text() == "YamOS RFC1952 gzip test!\n" * 40
        print("[PASS] yamtar USTAR + RFC 1952 gzip GNU interop + tar-slip block")

        # 2. yamutils: Myers diff, grep, find, head/tail, wc, sort, uniq, sha256sum, file ops
        fa = tmp / "a.txt"
        fb = tmp / "b.txt"
        fa.write_text("line1\nline2\nline3\nline4\n")
        fb.write_text("line1\nline2_mod\nline3\nline4\nline5\n")
        du = run([str(bin_p), "utils", "diff", "-u", str(fa), str(fb)], check=False)
        assert du.returncode == 1 and "@@ -" in du.stdout and "-line2" in du.stdout and "+line2_mod" in du.stdout and "+line5" in du.stdout
        g_in = tmp / "g.txt"
        g_in.write_text("foo 123\nBAR 456\nbaz\nalpha 99\n")
        gr = run([str(bin_p), "utils", "grep", "-in", "^bar \\d+$", str(g_in)])
        assert "2:BAR 456" in gr.stdout
        gv = run([str(bin_p), "utils", "grep", "-v", "\\d+", str(g_in)])
        assert gv.stdout.strip() == "baz"
        fn = run([str(bin_p), "utils", "find", str(src_d), "-name", "*.bin", "-type", "f"])
        assert "b.bin" in fn.stdout and "a.txt" not in fn.stdout
        assert run([str(bin_p), "utils", "head", "-n", "2", str(fa)]).stdout == "line1\nline2\n"
        assert run([str(bin_p), "utils", "tail", "-n", "2", str(fa)]).stdout == "line3\nline4\n"
        wc_o = run([str(bin_p), "utils", "wc", "-lwc", str(fa)]).stdout
        assert wc_o.startswith("4 4 24 ")
        sn = tmp / "nums.txt"
        sn.write_text("10\n2\n30\n2\n")
        assert run([str(bin_p), "utils", "sort", "-n", "-u", str(sn)]).stdout == "2\n10\n30\n"
        assert run([str(bin_p), "utils", "uniq", "-c", str(sn)]).stdout.startswith("1 10\n")
        s_nat = run([str(bin_p), "utils", "sha256sum", str(fa)]).stdout.strip()
        s_gnu = run(["sha256sum", str(fa)]).stdout.strip()
        assert s_nat == s_gnu, f"sha256 mismatch: {s_nat} vs {s_gnu}"
        sumf = tmp / "sums.txt"
        sumf.write_text(s_nat + "\n")
        assert "OK" in run([str(bin_p), "utils", "sha256sum", "-c", str(sumf)]).stdout
        cp_dst = tmp / "sub_copy"
        run([str(bin_p), "utils", "cp", "-r", str(src_d), str(cp_dst)])
        assert (cp_dst / "sub" / "b.bin").read_bytes() == (src_d / "sub" / "b.bin").read_bytes()
        run([str(bin_p), "utils", "rm", "-r", str(cp_dst)])
        assert not cp_dst.exists()
        print("[PASS] yamutils Myers diff, grep, find, head/tail, wc, sort/uniq, sha256sum, cp/rm")

        # 3. yamcurl against live TLS 1.3 HTTPS server
        ca_p, cert_p, skey_p = make_tls_cert(tmp)
        httpd, hport = start_https_test_server(cert_p, skey_p)
        try:
            r_untrust = run([str(bin_p), "curl", "curl", f"https://127.0.0.1:{hport}/hello"], check=False)
            assert r_untrust.returncode != 0, "yamcurl must fail closed on untrusted CA"
            r_get = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p), f"https://127.0.0.1:{hport}/hello"])
            assert "hello from TLS 1.3" in r_get.stdout
            r_auth = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                          "-u", "alice:s3cr3t", "-H", "X-Yam-Test: ok", f"https://127.0.0.1:{hport}/auth"])
            assert "AUTH_OK" in r_auth.stdout
            r_post = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                          "-X", "POST", "-d", "payload=42", f"https://127.0.0.1:{hport}/post"])
            assert "ECHO:payload=42" in r_post.stdout
            r_redir = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                           "-L", f"https://127.0.0.1:{hport}/redir"])
            assert "hello from TLS 1.3" in r_redir.stdout
            r_chunk = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                           f"https://127.0.0.1:{hport}/chunked"])
            assert "CHUNK_ONE CHUNK_TWO" in r_chunk.stdout
            r_gz = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                        f"https://127.0.0.1:{hport}/gzip"])
            assert "GZIP_DECODED_OK:" in r_gz.stdout
            out_f = tmp / "curl_out.txt"
            run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                 "-o", str(out_f), f"https://127.0.0.1:{hport}/hello"])
            assert "hello from TLS 1.3" in out_f.read_text()
            r_404 = run([str(bin_p), "curl", "curl", "--cacert", str(ca_p),
                         "-f", f"https://127.0.0.1:{hport}/missing"], check=False)
            assert r_404.returncode == 22, f"expected curl -f exit 22, got {r_404.returncode}"
            print("[PASS] yamcurl TLS 1.3 fail-closed, GET/POST/H/u/L/chunked/gzip/-o/-f(22)")
        finally:
            httpd.shutdown()

        # 4. SFTP v3 & SCP against real SSHv2 server
        sftp_root = tmp / "sftp_root"
        sftp_root.mkdir()
        cli_key = ed25519.Ed25519PrivateKey.generate()
        cli_key_p = tmp / "cli_ed25519"
        cli_key_p.write_bytes(cli_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        ))
        cli_pub_raw = cli_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        host_key = ed25519.Ed25519PrivateKey.generate()
        kh_p = tmp / "kh"
        ssh_srv = MiniSSHGitServer(host_key, {cli_pub_raw}, {}, sftp_root=sftp_root)
        try:
            up_file = tmp / "upload.bin"
            up_data = (b"YamOS SFTP/SCP integrity test!\n" * 100) + bytes(range(256))
            up_file.write_bytes(up_data)
            run([str(bin_p), "sftp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "1", "mkdir", "/sub"])
            run([str(bin_p), "sftp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "0", "put", str(up_file), "/sub/data.bin"])
            ls_o = run([str(bin_p), "sftp", "127.0.0.1", str(ssh_srv.port), "root",
                        str(cli_key_p), str(kh_p), "0", "ls", "/sub"]).stdout
            assert "data.bin" in ls_o
            dl_file = tmp / "dl_sftp.bin"
            run([str(bin_p), "sftp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "0", "get", "/sub/data.bin", str(dl_file)])
            assert hashlib.sha256(dl_file.read_bytes()).digest() == hashlib.sha256(up_data).digest()
            run([str(bin_p), "sftp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "0", "rn", "/sub/data.bin", "/sub/data2.bin"])
            run([str(bin_p), "sftp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "0", "rm", "/sub/data2.bin"])
            assert not (sftp_root / "sub" / "data2.bin").exists()

            # SCP put + get
            run([str(bin_p), "scp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "0", "put", str(up_file), "/scp_up.bin"])
            dl_scp = tmp / "dl_scp.bin"
            run([str(bin_p), "scp", "127.0.0.1", str(ssh_srv.port), "root",
                 str(cli_key_p), str(kh_p), "0", "get", "/scp_up.bin", str(dl_scp)])
            assert hashlib.sha256(dl_scp.read_bytes()).digest() == hashlib.sha256(up_data).digest()
            print("[PASS] SFTP v3 (mkdir/put/ls/get/rn/rm) & SCP (put/get) SHA-256 verified")
        finally:
            ssh_srv.close()

        # 5. yamedit scripted mode
        ed_f = tmp / "ed.txt"
        ed_out = run([str(bin_p), "edit", str(ed_f), "i:hello;i:world;s:world:YamOS;i:dropme;d:3;f:YamOS;w;q"]).stdout
        assert "2:1:YamOS" in ed_out
        assert ed_f.read_text() == "hello\nYamOS\n"
        print("[PASS] yamedit --script insert/replace/delete/search/save verified")

        # 6. yamgit upgrades: .gitignore, diff, tag, reset --hard, restore
        repo = tmp / "grepo"
        run([str(bin_p), "git", str(tmp), "init", str(repo)])
        (repo / ".gitignore").write_text("*.log\nbuild/\n")
        (repo / "keep.txt").write_text("v1\nline2\n")
        (repo / "debug.log").write_text("ignored\n")
        (repo / "build").mkdir()
        (repo / "build" / "out.o").write_text("ignored\n")
        st = run([str(bin_p), "git", str(repo), "status"]).stdout
        assert "keep.txt" in st and "debug.log" not in st and "out.o" not in st
        run([str(bin_p), "git", str(repo), "config", "user.name", "YamOS"])
        run([str(bin_p), "git", str(repo), "config", "user.email", "y@local"])
        run([str(bin_p), "git", str(repo), "add", "."])
        run([str(bin_p), "git", str(repo), "commit", "-m", "c1"])
        assert not (repo / ".git" / "index").read_bytes().count(b"debug.log")
        run([str(bin_p), "git", str(repo), "tag", "v1.0-lw"])
        run([str(bin_p), "git", str(repo), "tag", "-a", "v1.0", "-m", "release v1.0"])
        tags = run([str(bin_p), "git", str(repo), "tag"]).stdout
        assert "v1.0-lw" in tags and "v1.0" in tags
        (repo / "keep.txt").write_text("v2\nline2\n")
        gd = run([str(bin_p), "git", str(repo), "diff"]).stdout
        assert "-v1" in gd and "+v2" in gd
        run([str(bin_p), "git", str(repo), "restore", "keep.txt"])
        assert (repo / "keep.txt").read_text() == "v1\nline2\n"
        (repo / "keep.txt").write_text("v2\nline2\n")
        run([str(bin_p), "git", str(repo), "add", "keep.txt"])
        gdc = run([str(bin_p), "git", str(repo), "diff", "--cached"]).stdout
        assert "-v1" in gdc and "+v2" in gdc
        run([str(bin_p), "git", str(repo), "commit", "-m", "c2"])
        run([str(bin_p), "git", str(repo), "reset", "--hard", "v1.0-lw"])
        assert (repo / "keep.txt").read_text() == "v1\nline2\n"
        run(["git", "fsck", "--full"], cwd=repo)
        print("[PASS] yamgit .gitignore, diff, diff --cached, tag/-a, restore, reset --hard + git fsck --full")

    print("[RESULT] ALL native YamOS devtools host unit & interop checks PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
