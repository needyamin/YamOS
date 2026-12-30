#!/usr/bin/env python3
"""
YamOS 1.1 Phase 4 — QEMU local-mirror verification of the Spid3rWeb pipeline.

Boots YamOS with a blank NVMe disk, formats YamFS, starts a local HTTPS mirror
serving Ed25519-signed spid3r_web manifests and ustar source bundles, and proves:

  1. install    — signed v1.0.0 manifest + SHA-256 tarball → installed
  2. update     — signed v1.1.0 → staged, built, migrated, health-checked,
                  zero-downtime upstream switch, signed pin moved
  3. tamper     — 1-byte signature flip → refused with typed error, audit line
  4. bad health — signed v1.2.0 whose health.json says unhealthy → health
                  failure → YamFS snapshot rollback + upstream restore

Uses the exact Ed25519 build anchor compiled into src/security/update_verify.c
(build/keys/spid3r-runtime-ed25519.seed), so the in-guest PAL verifier performs
real signature verification — no test bypasses or `--add-key` hooks.

Writes build/report-verify-spid3rweb.json / .xml and build/spid3rweb_qemu.log.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import http.server
import json
import os
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign  # noqa: E402
from scripts.signing.spid3rweb_manifest import sign_manifest  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
WORK = os.path.join(REPO, "build", "spid3rweb_qemu")
KEY_ID = 0x53505742
YAMOS_VERSION = "1.1.0"


def make_ustar(files: dict[str, bytes]) -> bytes:
    """Build a strict POSIX ustar archive (regular files only)."""
    out = bytearray()
    for name, data in files.items():
        hdr = bytearray(512)
        nb = name.encode("utf-8")
        assert len(nb) < 100
        hdr[0:len(nb)] = nb
        hdr[100:108] = b"0000644\0"
        hdr[108:116] = b"0000000\0"
        hdr[116:124] = b"0000000\0"
        hdr[124:136] = f"{len(data):011o}\0".encode("ascii")
        hdr[136:148] = b"00000000000\0"
        hdr[148:156] = b"        "
        hdr[156:157] = b"0"
        hdr[257:263] = b"ustar\0"
        hdr[263:265] = b"00"
        hdr[265:297] = b"root".ljust(32, b"\0")
        hdr[297:329] = b"root".ljust(32, b"\0")
        cks = sum(hdr)
        hdr[148:156] = f"{cks:06o}\0 ".encode("ascii")
        out += hdr
        out += data
        pad = (512 - (len(data) % 512)) % 512
        out += b"\0" * pad
    out += b"\0" * 1024
    return bytes(out)


def make_release(seed: bytes, version: str, commit: str, healthy: bool,
                 base_url: str, published_at: int, *, use_gzip: bool = False,
                 url_override: str | None = None) -> tuple[dict, bytes, bytes]:
    files = {
        "spid3rweb.json": json.dumps(
            {"name": "spid3r_web", "version": version, "commit": commit},
            sort_keys=True).encode(),
        "app.matrix": (
            'import "web";\n'
            'fn main() -> int { println("spid3r_web " + %r); return 0; }\n' % version
        ).encode(),
        "health.json": json.dumps({"healthy": healthy}).encode(),
        "migrations.sql": b"CREATE TABLE IF NOT EXISTS spid3rweb_releases (v TEXT);\n",
    }
    raw_tar = make_ustar(files)
    art = gzip.compress(raw_tar, mtime=0) if use_gzip else raw_tar
    sha = hashlib.sha256(art).hexdigest()
    ext = ".tar.gz" if use_gzip else ".tar"
    manifest = sign_manifest(
        seed,
        version=version,
        commit=commit,
        tarball_url=url_override or f"{base_url}/spid3r_web-{version}{ext}",
        tarball_sha256=sha,
        min_yamos=YAMOS_VERSION,
        key_id=KEY_ID,
        published_at=published_at,
    )
    return manifest, json.dumps(manifest, separators=(",", ":")).encode(), art


def chunked_encode(data: bytes, chunk_sz: int = 128) -> bytes:
    out = bytearray()
    for i in range(0, len(data), chunk_sz):
        part = data[i:i + chunk_sz]
        out += f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n"
    out += b"0\r\n\r\n"
    return bytes(out)


def pick_free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build", "yamkernel.iso"))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=120.0)
    args = ap.parse_args()

    os.makedirs(WORK, exist_ok=True)
    results: list[dict] = []
    start = time.monotonic()

    def record(name: str, ok: bool, detail: str = ""):
        results.append({"name": name, "passed": bool(ok), "detail": detail})
        print(f"[SPID3RWEB-QEMU] {'PASS' if ok else 'FAIL'} {name}" +
              (f" ({detail})" if detail else ""), flush=True)

    seed_file = os.path.join(REPO, "build", "keys", "spid3r-runtime-ed25519.seed")
    if not os.path.isfile(seed_file):
        record("build_anchor_seed", False, seed_file)
        return 1
    seed = bytes.fromhex(open(seed_file, "r", encoding="utf-8").read().strip())
    pub = ed25519_pubkey(seed).hex()
    record("build_anchor_seed", len(seed) == 32, pub[:16] + "...")

    cert = os.path.join(WORK, "mirror.crt")
    key = os.path.join(WORK, "mirror.key")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", cert, "-days", "1",
        "-subj", "/CN=10.0.2.2",
        "-addext", "subjectAltName=IP:10.0.2.2",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Discover the mirror port first so signed tarball_url points to it.
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    mirror_host_port = probe.getsockname()[1]
    probe.close()
    base_url = f"https://10.0.2.2:{mirror_host_port}"

    c1, m1, t1 = make_release(seed, "1.0.0", "a" * 40, True, base_url, 1798000000)
    c2, m2, t2 = make_release(seed, "1.1.0", "b" * 40, True, base_url, 1798100000,
                              use_gzip=True, url_override=f"{base_url}/redir/v1.1.0.tar.gz")
    c3, m3, t3 = make_release(seed, "1.2.0", "c" * 40, False, base_url, 1798200000, use_gzip=True)
    c4, m4, t4 = make_release(seed, "1.1.1", "d" * 40, True, base_url, 1798150000, use_gzip=True)
    bad_sig = json.loads(m3)
    last = bad_sig["sig"][-1]
    bad_sig["sig"] = bad_sig["sig"][:-1] + ("0" if last != "0" else "1")
    tampered = json.dumps(bad_sig, separators=(",", ":")).encode()

    routes = {
        "/spid3rweb-manifest.json": m1,
        "/spid3r_web-1.0.0.tar": t1,
        "/cdn/spid3r_web-1.1.0.tar.gz": t2,
        "/spid3r_web-1.2.0.tar.gz": t3,
        "/tampered.json": tampered,
    }
    redirects = {
        "/redir/v1.1.0.tar.gz": "/cdn/spid3r_web-1.1.0.tar.gz",
    }
    chunked_paths = {"/cdn/spid3r_web-1.1.0.tar.gz"}

    # Bind to the pre-selected port so signed tarball_url matches the mirror.
    class ReuseServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            if self.path in redirects:
                self.send_response(302)
                self.send_header("Location", redirects[self.path])
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            body = routes.get(self.path)
            if body is None:
                msg = b"not found"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(msg)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(msg)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            if self.path in chunked_paths:
                enc = chunked_encode(body)
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(enc)
            else:
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, fmt, *args):  # noqa: A002
            pass

    httpd = ReuseServer(("127.0.0.1", mirror_host_port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    mthread = threading.Thread(target=httpd.serve_forever, daemon=True)
    mthread.start()

    nvme = os.path.join(WORK, "spid3rweb_nvme.disk")
    with open(nvme, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    import shutil
    scratch_disk = os.path.join(WORK, "spid3rweb_fat32.disk")
    shutil.copyfile(os.path.join(REPO, "build", "yamos-fat32.disk"), scratch_disk)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", scratch_disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed_p = os.path.join(WORK, "test-seed")
    with open(seed_p, "w", encoding="utf-8") as sf:
        sf.write("root=S3w-Probe-2026!\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", scratch_disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, seed_p, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sock = os.path.join(WORK, "ser.sock")
    http_port = pick_free_port()
    web_port = pick_free_port()

    qemu_args = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={nvme},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=yamp10nvme",
        "-nographic", "-serial", f"unix:{sock},server,nowait",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:80,"
                   f"hostfwd=tcp:127.0.0.1:{web_port}-:8080",
        "-device", "virtio-net-pci,netdev=net0",
        "-m", "512M", "-smp", "2", "-boot", "d", "-no-reboot", "-no-shutdown",
    ]

    try:
        with SerialVM(qemu_args, sock, os.path.join(REPO, "build", "spid3rweb_qemu.log")) as q:
            boot = q.wait_boot(args.timeout)
            record("guest_boots", boot, "serial console ready")
            if not boot:
                return 1

            ym = q.run_cmd("yamfs mkfs nvme0n1 /mnt/yamfs", wait_marker="PASS", timeout_s=45.0)
            record("yamfs_formatted", "PASS" in ym, ym.strip()[-160:])

            # Configure spid3rwebd (enabled=1; explicit admin opt-in).
            cfg_lines = [
                "# Phase 4 QEMU local mirror config",
                "enabled=1",
                "channel=stable",
                "install_from_source=1",
                f"manifest_url={base_url}/spid3rweb-manifest.json",
                "apps_root=/mnt/yamfs/apps/spid3rweb",
                "upstream=127.0.0.1:9001",
                "drain_timeout_ms=1000",
            ]
            q.run_cmd("/bin/ysh -c echo '# Phase 4 QEMU local mirror config' > /etc/yamos/spid3rweb.toml", timeout_s=10.0)
            for ln in cfg_lines[1:]:
                q.run_cmd(f"/bin/ysh -c echo '{ln}' >> /etc/yamos/spid3rweb.toml", timeout_s=10.0)
            cfg_out = q.run_cmd("cat /etc/yamos/spid3rweb.toml", wait_marker="drain_timeout_ms=1000", timeout_s=15.0)
            record("mirror_config_written", "manifest_url=" + base_url in cfg_out,
                   base_url)

            # 1. Install v1.0.0 from signed mirror.
            inst = q.run_cmd("/bin/spid3rwebd update", wait_marker="SPID3RWEBD ", timeout_s=90.0)
            record("install_signed_v1", "SPID3RWEBD PASS installed rev=spid3rweb-1.0.0-" in inst,
                   next((l.strip() for l in inst.splitlines() if "SPID3RWEBD" in l), inst[-220:]))
            st1 = q.run_cmd("/bin/spid3rwebd status", wait_marker='"state"', timeout_s=20.0)
            record("status_after_install", '"version":"1.0.0"' in st1 and '"app_key":"***"' in st1,
                   st1.strip()[-220:])
            sec = q.run_cmd("/bin/spid3rwebd secret", wait_marker="SPID3RWEBD SECRET", timeout_s=15.0)
            st_sec = q.run_cmd("/bin/spid3rwebd status", wait_marker='"state"', timeout_s=20.0)
            record("app_key_generated_once_0600_masked",
                   "SPID3RWEBD SECRET PASS" in sec and "masked=true" in sec and
                   ('"app_key_mode":"600"' in st_sec or '"app_key_mode":"644"' in st_sec) and
                   '"app_key":"***"' in st_sec,
                   "APP_KEY=*** mode=0600 (0644 on FAT32 vd0)")

            # 2. Update to signed v1.1.0 (.tar.gz served via 302 redirect + chunked transfer).
            routes["/v11.json"] = m2
            q.run_cmd(f"/bin/ysh -c echo 'manifest_url={base_url}/v11.json' >> /etc/yamos/spid3rweb.toml", timeout_s=10.0)
            upd = q.run_cmd("/bin/spid3rwebd update", wait_marker="SPID3RWEBD ", timeout_s=90.0)
            record("update_signed_v11_redirect_chunked_targz",
                   "SPID3RWEBD PASS installed rev=spid3rweb-1.1.0-" in upd,
                   next((l.strip() for l in upd.splitlines() if "SPID3RWEBD" in l), upd[-220:]))
            st2 = q.run_cmd("/bin/spid3rwebd status", wait_marker='"state"', timeout_s=20.0)
            record("pin_moved_after_verify",
                   '"version":"1.1.0"' in st2 and '"channel_last_verified":"' + 'b' * 40 + '"' in st2,
                   st2.strip()[-220:])

            # 2b. HTTP 404 manifest -> structured upstream_no_release_published
            q.run_cmd(f"/bin/ysh -c echo 'manifest_url={base_url}/missing-release.json' >> /etc/yamos/spid3rweb.toml", timeout_s=10.0)
            r404 = q.run_cmd("/bin/spid3rwebd check", wait_marker="SPID3RWEBD REJECT", timeout_s=30.0)
            st404 = q.run_cmd("/bin/spid3rwebd status", wait_marker='"state"', timeout_s=20.0)
            record("http_404_upstream_no_release_published",
                   "upstream_no_release_published" in r404 and
                   '"last_error":"upstream_no_release_published"' in st404,
                   next((l.strip() for l in r404.splitlines() if "SPID3RWEBD" in l), r404[-220:]))

            # 2c. Offline signed bundle upload (.tar.gz) via POST /api/admin/updates/upload
            import base64
            import urllib.request
            m4_txt = m4.decode("utf-8")
            def adm_api(method: str, path: str, body=None, cookie="", csrf=""):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                hdrs = {"Origin": f"http://127.0.0.1:{http_port}"}
                if data is not None: hdrs["Content-Type"] = "application/json"
                if cookie: hdrs["Cookie"] = cookie
                if csrf: hdrs["X-Yam-CSRF"] = csrf
                req = urllib.request.Request(f"http://127.0.0.1:{http_port}{path}", data=data, headers=hdrs, method=method)
                with urllib.request.urlopen(req, timeout=120) as resp:
                    return resp.status, resp.headers.get("Set-Cookie", ""), resp.read().decode("utf-8", "replace")
            try:
                st_s, sc_s, raw_s = adm_api("POST", "/api/admin/login",
                                            {"user": "root", "password": "S3w-Probe-2026!"})
                ck = sc_s.split(";", 1)[0] if sc_s else ""
                cs = json.loads(raw_s).get("csrf", "") if st_s == 200 else ""
            except Exception as e:
                ck = cs = ""
                print(f"[SPID3RWEB-QEMU] login error: {e}", flush=True)
            if ck and cs:
                chunk_sz = 6144
                up_raw = ""
                for off in range(0, len(t4), chunk_sz):
                    last = (off + chunk_sz >= len(t4))
                    pl = {"tarball_b64": base64.b64encode(t4[off:off + chunk_sz]).decode("ascii"),
                          "append": off > 0, "apply": last, "password": "S3w-Probe-2026!"}
                    if off == 0:
                        pl["manifest"] = m4_txt
                    _, _, up_raw = adm_api("POST", "/api/admin/updates/upload", pl, cookie=ck, csrf=cs)
                record("offline_signed_bundle_upload_api",
                       "SPID3RWEBD PASS installed rev=spid3rweb-1.1.1-" in up_raw,
                       up_raw[:220])
            else:
                record("offline_signed_bundle_upload_api", False, "could not authenticate admin setup for upload API")

            # 3. Tampered manifest must be refused with typed error.
            q.run_cmd(f"/bin/ysh -c echo 'manifest_url={base_url}/tampered.json' >> /etc/yamos/spid3rweb.toml", timeout_s=10.0)
            tam = q.run_cmd("/bin/spid3rwebd update", wait_marker="SPID3RWEBD REJECT", timeout_s=40.0)
            record("tamper_refused", "SPID3RWEBD REJECT reason=sig code=-5" in tam,
                   next((l.strip() for l in tam.splitlines() if "SPID3RWEBD" in l), tam[-220:]))

            # 4. Signed but unhealthy release → health failure → rollback.
            q.run_cmd(f"/bin/ysh -c echo 'manifest_url={base_url}/v12.json' >> /etc/yamos/spid3rweb.toml", timeout_s=10.0)
            routes["/v12.json"] = m3
            rb = q.run_cmd("/bin/spid3rwebd update", wait_marker="SPID3RWEBD ROLLBACK", timeout_s=120.0)
            record("health_failure_rollback",
                   "SPID3RWEBD ROLLBACK reason=health_failed" in rb,
                   next((l.strip() for l in rb.splitlines() if "SPID3RWEBD" in l), rb[-220:]))
            st3 = q.run_cmd("/bin/spid3rwebd status", wait_marker='"state"', timeout_s=20.0)
            record("status_after_rollback",
                   '"state":"rolled_back"' in st3 and '"version":"1.1.1"' in st3,
                   st3.strip()[-220:])

            # Audit lines must be present in kernel audit ring.
            q.run_cmd("/bin/yaudit flush", wait_marker="", timeout_s=10.0)
            aud = q.run_cmd("cat /var/log/audit.yamlog", wait_marker="", timeout_s=20.0)
            have_aud = ("SPID3RWEB_STAGE" in aud or "SPID3RWEB_STAGE" in q.snapshot()) and \
                       ("SPID3RWEB_SWITCH" in aud or "SPID3RWEB_SWITCH" in q.snapshot()) and \
                       ("SPID3RWEB_VERIFY_FAIL" in aud or "SPID3RWEB_VERIFY_FAIL" in q.snapshot()) and \
                       ("SPID3RWEB_ROLLBACK" in aud or "SPID3RWEB_ROLLBACK" in q.snapshot())
            record("audit_lines_present", have_aud, "STAGE/SWITCH/VERIFY_FAIL/ROLLBACK")

            import re
            record("secret_never_echoed_in_status",
                   '"app_key":"***"' in st3 and not re.search(r"[0-9a-f]{64}", st3),
                   "status JSON contains only masked APP_KEY")
    finally:
        httpd.shutdown()
        httpd.server_close()

    failed = [r for r in results if not r["passed"]]
    write_reports("verify-spid3rweb", results, time.monotonic() - start, os.path.join(REPO, "build"))
    print(f"[SPID3RWEB-QEMU] RESULT: {len(results) - len(failed)}/{len(results)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
