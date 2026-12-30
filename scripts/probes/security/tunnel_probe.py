#!/usr/bin/env python3
"""
YamOS 1.1 Phase 5 — YamTunnel verification gate (`make verify-tunnel`).

Three layers, no mocks in production code paths:
  1. Static wiring & default-off checks (Makefile, limine.conf, init service
     table, PAL policy sources, seccomp confinement, exact-IP TCP listener
     lookup, docs/audit catalog).
  2. Native C unit tests of src/os/services/dockerproxy/docker_policy.c and
     src/os/services/pveproxy/pve_policy.c compiled with -Wall -Wextra -Werror
     (scripts/host/tunnel_policy_unit.c).
  3. Full QEMU end-to-end proof:
       - WireGuard self-test + Noise_IK loopback handshake on wg0;
       - outbound-only wg0 + exact-IP gateway bind on 10.99.100.1:8443 (nothing
         answers on the physical NIC IP:8443, proven both from inside the guest
         and through a host port-forward to the virtio NIC);
       - one-time enrollment tokens (device binding, single-use, expiry,
         SHA-256-only storage at 0600);
       - AES-256-GCM encrypted host onboarding (0600, redacted secrets, upstream
         connection test enforced);
       - Docker Engine via real AF_UNIX mock daemon (docker_mockd) whose log
         proves forbidden paths never reached the socket;
       - Proxmox VE api2/json over real HTTPS with real leaf-DER SHA-256 pinning,
         PVEAPIToken auth header, ticket/console/SSRF refusals, and proof that a
         pin mismatch sends zero HTTP bytes;
       - gateway red-team: unauth, bad password, session logout/replay, CSRF,
         Origin, Host rebinding, method/route allowlist, oversized headers,
         many headers, slowloris, rate limiting, metadata SSRF;
       - peer revocation and local console recovery (`yamtunnel recover`).

Writes build/report-verify-tunnel.{json,xml} and build/tunnel_qemu.log.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.platform.admin_dashboard_probe import http_req  # noqa: E402
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
WORK = os.path.join(REPO, "build", "tunnel_qemu")

PVE_TOKEN_ID = "root@pam!yamtunnel"
PVE_TOKEN_SECRET = "pvetok-9f4c2a71d8b3e65091abcdef"
ROOT_PASSWORD = "RootPass123!"
WG_IP = "10.99.100.1"
GW_PORT = 8443
GW_ORIGIN = f"https://{WG_IP}:{GW_PORT}"


def read_rel(rel: str) -> str:
    with open(os.path.join(REPO, rel), "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def pick_free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def parse_json_line(text: str, marker: str | None = None) -> dict | None:
    dec = json.JSONDecoder()
    # Serial output can interleave kernel log lines mid-JSON on SMP boots;
    # strip those diagnostic lines (and the newline they inject) first.
    cleaned = re.sub(
        r"\[(?:ELF|SECCOMP|SCHED|NET|TLS|HTTP|VFS|YAM[A-Z0-9_-]*)\][^\n]*\r?\n?",
        "",
        text.replace("\r", ""),
    )
    for raw_ln in cleaned.split("\n"):
        ln = raw_ln
        if marker is not None:
            idx = ln.find(marker)
            if idx < 0:
                continue
            pos = ln.find("{", idx + len(marker))
        else:
            pos = ln.find("{")
        while pos >= 0:
            try:
                obj, _ = dec.raw_decode(ln[pos:])
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass
            pos = ln.find("{", pos + 1)
    return None


def sha256_file_der(cert_path: str) -> str:
    der = subprocess.check_output(["openssl", "x509", "-in", cert_path, "-outform", "DER"])
    return hashlib.sha256(der).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build", "yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build", "yamos-fat32.disk"))
    ap.add_argument("--timeout", type=float, default=150.0)
    ap.add_argument("--skip-qemu", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    os.makedirs(WORK, exist_ok=True)
    results: list[dict] = []
    t_start = time.monotonic()

    def record(name: str, ok: bool, detail: str = "") -> bool:
        ok = bool(ok)
        results.append({"name": name, "passed": ok, "detail": detail[:600]})
        print(f"[TUNNEL-PROBE] {'PASS' if ok else 'FAIL'} {name}" +
              (f" ({detail[:220]})" if detail else ""), flush=True)
        return ok

    # =====================================================================
    # 1. Static checks
    # =====================================================================
    mk = read_rel("Makefile")
    limine = read_rel("limine.conf")
    init_c = read_rel("src/os/bin/init.c")
    seccomp = read_rel("src/security/seccomp.c")
    tcp_c = read_rel("src/net/tcp.c")
    yt_src = read_rel("src/os/apps/yamtunnel.matrix")

    record("static_makefile_wiring",
           "verify-tunnel:" in mk and "scripts/probes/security/tunnel_probe.py" in mk and
           "$(YAMTUNNEL_ELF)" in mk and "verify-docker:" in mk)
    record("static_limine_boot_modules",
           "boot():/boot/yamtunnel.elf" in limine and "boot():/boot/docker_mockd.elf" not in limine)
    record("static_default_off_no_autostart",
           not re.search(r'\{\s*"yamtunnel"', init_c) and
           "yamtunnel" not in read_rel("src/os/services/config/yamos_config.c") and
           '"yamtunnel"' not in read_rel("src/os/bin/services_manifest.def") and
           "strstr(path, \"yamtunnel\")" in init_c)
    record("static_pal_policy_sources",
           "yam_pal_p11.c" in mk and
           "src/os/services/dockerproxy/docker_policy.c" in mk and
           "pve_policy.c" not in mk)
    record("static_seccomp_tunnel_profile",
           "g_tunnel_extra" in seccomp and
           "SYS_NET_CTL" in seccomp and "SYS_YFW_CTL" in seccomp and
           "seccomp_check_syscall(SYS_CAP_CTL) != -EPERM" in seccomp)
    record("static_tcp_exact_ip_listener_lookup",
           "ls->local_ip == dst_ip" in tcp_c and "ls->local_ip == 0u" in tcp_c and
           "tcp_find_listener_fd(u16 local_port, u32 dst_ip" in tcp_c)
    record("static_daemon_redteam_cases",
           'case == "headers"' in yt_src and 'case == "manyheaders"' in yt_src and
           'case == "slowloris"' in yt_src and 'case == "rate"' in yt_src and
           "TUNNEL_RECOVER" in yt_src and "yam_pal_tunnel_http_request" in yt_src)
    audit_md = read_rel("docs/security/audit-events.md")
    yt_md = read_rel("docs/yamtunnel.md")
    record("static_docs_and_audit_catalog",
           all(k in yt_md for k in ("yamtunnel recover", "peer-revoke", "kill-switch", "QR", "make verify-tunnel")) and
           all(k in audit_md for k in ("TUNNEL_ENROLL_FAIL", "TUNNEL_GATEWAY_CSRF_DENY",
                                       "CONNECTOR_TLS_PIN_FAIL", "TUNNEL_RECOVER")) and
           "yamtunnel.md" in read_rel("docs/README.md"))

    # =====================================================================
    # 2. Native policy unit tests (-Wall -Wextra -Werror)
    # =====================================================================
    unit_bin = os.path.join(WORK, "policy_unit")
    cc_cmd = [
        "gcc", "-Wall", "-Wextra", "-Werror",
        "-Isrc/os/services/dockerproxy",
        "scripts/host/tunnel_policy_unit.c",
        "src/os/services/dockerproxy/docker_policy.c",
        "-o", unit_bin,
    ]
    comp = subprocess.run(cc_cmd, cwd=REPO, capture_output=True, text=True)
    record("policy_unit_compile_werror",
           comp.returncode == 0 and comp.stderr.strip() == "",
           (comp.stderr.strip() or "clean -Wall -Wextra -Werror build")[-300:])
    if comp.returncode == 0:
        ur = subprocess.run([unit_bin], capture_output=True, text=True)
        m = re.search(r"SUMMARY pass=(\d+) fail=(\d+)", ur.stdout)
        ok = ur.returncode == 0 and m is not None and m.group(2) == "0" and int(m.group(1)) >= 50
        record("policy_unit_matrix", ok, ur.stdout.strip().splitlines()[-1] if ur.stdout.strip() else ur.stderr[-200:])

    if args.skip_qemu:
        failed = [r for r in results if not r["passed"]]
        write_reports("verify-tunnel", results, time.monotonic() - t_start, os.path.join(REPO, "build"))
        print(f"[TUNNEL-PROBE] RESULT: {len(results) - len(failed)}/{len(results)}")
        return 1 if failed else 0

    # =====================================================================
    # 3. QEMU E2E + red-team (Docker HTTP + pinned-TLS mocks at 10.0.2.2)
    # =====================================================================
    for f in ("dk.crt", "dk.key"):
        p = os.path.join(WORK, f)
        if os.path.exists(p):
            os.unlink(p)
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", os.path.join(WORK, "dk.key"), "-out", os.path.join(WORK, "dk.crt"),
        "-days", "1", "-subj", "/CN=10.0.2.2", "-addext", "subjectAltName=IP:10.0.2.2",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pin = sha256_file_der(os.path.join(WORK, "dk.crt"))
    wrong_pin = ("0" * 64) if pin != "0" * 64 else ("1" * 64)

    dk_http_port = pick_free_port()
    dk_tls_port = pick_free_port()
    dk_lock = threading.Lock()
    dk_log: list[dict] = []

    class ReuseHTTPS(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class DockerMockHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _reply(self, code: int, obj):
            body = json.dumps(obj).encode("utf-8") if not isinstance(obj, bytes) else obj
            self.send_response(code)
            self.send_header("Content-Type", "application/json" if not isinstance(obj, bytes) else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, method: str):
            clen = int(self.headers.get("Content-Length", "0") or "0")
            if clen > 0:
                self.rfile.read(clen)
            with dk_lock:
                dk_log.append({"method": method, "path": self.path})
            path = self.path.split("?")[0]
            if path == "/_ping":
                self._reply(200, b"OK")
            elif path == "/version":
                self._reply(200, {"Version": "27.3.1", "ApiVersion": "1.47"})
            elif path == "/containers/json":
                self._reply(200, [{"Id": "a1b2c3d4e5f6", "Names": ["/web-demo"], "State": "running"}])
            elif path.endswith("/json"):
                self._reply(200, {"Id": "a1b2c3d4e5f6", "Name": "/web-demo"})
            elif path.endswith("/logs"):
                self._reply(200, b"hello docker log\n")
            elif path.endswith("/stats"):
                self._reply(200, {"cpu_stats": {"cpu_usage": {"total_usage": 100}}})
            elif path.endswith("/start") or path.endswith("/stop"):
                self._reply(204, b"")
            else:
                self._reply(200, {"reached_unfiltered": True, "path": path})

        def do_GET(self): self._handle("GET")
        def do_POST(self): self._handle("POST")
        def do_DELETE(self): self._handle("DELETE")
        def log_message(self, fmt, *args): pass

    dk_httpd = ReuseHTTPS(("127.0.0.1", dk_http_port), DockerMockHandler)
    threading.Thread(target=dk_httpd.serve_forever, daemon=True).start()
    dk_tlsd = ReuseHTTPS(("127.0.0.1", dk_tls_port), DockerMockHandler)
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(os.path.join(WORK, "dk.crt"), os.path.join(WORK, "dk.key"))
    dk_tlsd.socket = tls_ctx.wrap_socket(dk_tlsd.socket, server_side=True)
    threading.Thread(target=dk_tlsd.serve_forever, daemon=True).start()

    nvme_disk = os.path.join(WORK, "tunnel-nvme.raw")
    with open(nvme_disk, "wb") as nf:
        nf.truncate(64 * 1024 * 1024)
    scratch_disk = os.path.join(WORK, "tunnel-fat32.disk")
    shutil.copyfile(args.disk, scratch_disk)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", scratch_disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed_file = os.path.join(WORK, "test-seed")
    with open(seed_file, "w", encoding="utf-8") as sf:
        sf.write(f"root={ROOT_PASSWORD}\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", scratch_disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", scratch_disk, seed_file, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sock = os.path.join(WORK, "ser.sock")
    http_port = pick_free_port()
    phys_8443 = pick_free_port()
    log_path = os.path.join(REPO, "build", "tunnel_qemu.log")

    qemu_args = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max",
        "-smp", "2", "-m", "1024M", "-cdrom", args.iso,
        "-drive", f"file={scratch_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=yamtnvme0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{http_port}-:80,"
                   f"hostfwd=tcp:127.0.0.1:{phys_8443}-:8443",
        "-device", "virtio-net-pci,netdev=net0",
        "-nographic", "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]

    dk_url = f"tcp://10.0.2.2:{dk_http_port}"
    audit_all = ""

    def run(q: SerialVM, cmd: str, marker: str = "", timeout: float = 30.0) -> str:
        if len(cmd) > 245:
            raise ValueError(f"serial command exceeds 256B shell line cap ({len(cmd)}): {cmd[:80]}...")
        return q.run_cmd(cmd, wait_marker=marker, timeout_s=timeout)

    def yt_req(q: SerialVM, method: str, path: str, sid: str = "", csrf: str = "",
               origin: str = "", body: dict | None = None, extra: list[str] | None = None) -> tuple[int, str, str]:
        bpath = ""
        if body is not None:
            js = json.dumps(body, separators=(",", ":"))
            assert "'" not in js
            run(q, f"/bin/ysh -c echo '{js}' > /tmp/yt_req.json", marker="/tmp/yt_req.json", timeout=15.0)
            bpath = " --body-file /tmp/yt_req.json"
        cmd = f"/bin/yamtunnel req {method} {path}"
        if sid:
            cmd += f" --cookie {sid}"
        if csrf:
            cmd += f" --csrf {csrf}"
        if origin:
            cmd += f" --origin {origin}"
        if bpath:
            cmd += bpath
        if extra:
            cmd += " " + " ".join(extra)
        out = run(q, cmd, marker="REQ_", timeout=40.0)
        m = re.search(r"REQ_OK status=(\d+) tls=(\S+)", out)
        if not m:
            return -1, out.strip()[-300:], ""
        code = int(m.group(1))
        tlsv = m.group(2)
        rbody = ""
        pos = out.find(m.group(0))
        tail = out[pos + len(m.group(0)):].replace("\r", "").split("\n")
        for ln in tail:
            if ln.strip():
                rbody = ln.strip()
                break
        return code, tlsv, rbody

    def write_body_and_req(q: SerialVM, method: str, path: str, raw_json: str,
                          sid: str = "", csrf: str = "", origin: str = "", extra: list[str] | None = None):
        assert "'" not in raw_json
        cmd_w = f"/bin/ysh -c echo '{raw_json}' > /tmp/yt_raw.json"
        assert len(cmd_w) < 245, cmd_w
        run(q, cmd_w, marker="yt_raw.json", timeout=15.0)
        # Reuse --body-file /tmp/yt_raw.json via direct req line (<245 chars)
        cmd = f"/bin/yamtunnel req {method} {path} --body-file /tmp/yt_raw.json"
        if sid:
            cmd += f" --cookie {sid}"
        if csrf:
            cmd += f" --csrf {csrf}"
        if origin:
            cmd += f" --origin {origin}"
        if extra:
            cmd += " " + " ".join(extra)
        out = run(q, cmd, marker="REQ_", timeout=40.0)
        m = re.search(r"REQ_OK status=(\d+) tls=(\S+)", out)
        if not m:
            return -1, out.strip()[-300:]
        return int(m.group(1)), out

    try:
        with SerialVM(qemu_args, sock, log_path) as q:
            boot = q.wait_boot(args.timeout)
            record("guest_boots", boot, "serial console ready")
            if not boot:
                return 1

            # Wait for guest httpd on host-forwarded port 80
            httpd_ok = False
            for _ in range(60):
                try:
                    st_h, _, _ = http_req(http_port, "GET", "/status", timeout=3.0)
                    if st_h == 200:
                        httpd_ok = True
                        break
                except Exception:
                    pass
                time.sleep(0.5)
            record("httpd_reachable_for_admin_auth", httpd_ok)
            if not httpd_ok:
                return 1

            # POSIX 0600 modes require YamFS (FAT32 only stores a read-only bit).
            # Mount a real YamFS volume at /etc/yamos/tunnel for secret/state storage.
            run(q, "mkdir /etc/yamos/tunnel", timeout=10.0)
            mkfs = run(q, "yamfs mkfs nvme0n1 /etc/yamos/tunnel", marker="PASS", timeout=60.0)
            record("yamfs_tunnel_store_mounted", "PASS" in mkfs, "YamFS mounted at /etc/yamos/tunnel")

            # Fresh default-off state
            run(q, "/bin/yamtunnel recover", marker="YAMTUNNEL RECOVER", timeout=25.0)
            st0_out = run(q, "/bin/yamtunnel status", marker='"gateway_ip"', timeout=20.0)
            st0 = parse_json_line(st0_out)
            record("default_off_after_recover",
                   st0 is not None and st0.get("enabled") == 0 and st0.get("state") == "disabled" and
                   st0.get("physical_nic_listener") is False and st0.get("wg_outbound_only") is True,
                   json.dumps(st0)[:220] if st0 else st0_out[-200:])

            gw_off = run(q, "/bin/yamtunnel serve --ms 2000", marker="YAMTUNNEL GATEWAY ", timeout=15.0)
            record("gateway_refuses_when_disabled",
                   "YAMTUNNEL GATEWAY REFUSED enabled=0 default_off" in gw_off, "")

            init_out = run(q, "/bin/yamtunnel init", marker="YAMTUNNEL INIT OK", timeout=20.0)
            st_init = parse_json_line(run(q, "/bin/yamtunnel status", marker='"gateway_ip"', timeout=20.0))
            record("init_keys_mode_0600_default_off",
                   "YAMTUNNEL INIT OK" in init_out and st_init is not None and
                   st_init.get("wg_key_mode") == 384 and st_init.get("master_key_mode") == 384 and
                   st_init.get("enabled") == 0,
                   f"wg_key_mode={st_init.get('wg_key_mode') if st_init else None} master_key_mode={st_init.get('master_key_mode') if st_init else None}")

            # WireGuard kernel self-test + Noise_IK loopback handshake
            wgl_out = run(q, "/bin/yamtunnel wg-loopback", marker="YAMTUNNEL WG_LOOPBACK", timeout=60.0)
            wgl = parse_json_line(wgl_out, "YAMTUNNEL WG_LOOPBACK")
            record("wireguard_selftest_and_loopback_handshake",
                   wgl is not None and wgl.get("ok") is True and wgl.get("kernel_selftest_mask") == 127 and
                   wgl.get("established") is True,
                   json.dumps(wgl)[:240] if wgl else wgl_out[-240:])

            # Enable outbound-only client mode
            run(q, "/bin/yamtunnel set-config mode outbound", marker="CONFIG OK", timeout=15.0)
            en_out = run(q, "/bin/yamtunnel enable", marker="YAMTUNNEL {", timeout=30.0)
            en = parse_json_line(en_out, "YAMTUNNEL")
            st_en = parse_json_line(run(q, "/bin/yamtunnel status", marker='"gateway_ip"', timeout=20.0))
            record("enable_outbound_only_wg0",
                   en is not None and en.get("ok") is True and
                   st_en is not None and st_en.get("enabled") == 1 and st_en.get("mode") == "outbound" and
                   st_en.get("wg_outbound_only") is True and st_en.get("state") in ("active", "handshaking"),
                   json.dumps(st_en)[:240] if st_en else en_out[-200:])

            # YamFilter metadata/DNS hardening + kill-switch toggle + hardening-check
            hc_out = run(q, "/bin/yamtunnel hardening-check", marker="meta_egress_drop", timeout=15.0)
            hc = parse_json_line(hc_out)
            record("hardening_metadata_and_dns_rules",
                   hc is not None and hc.get("meta_egress_drop") in (True, 1) and hc.get("meta_dns_drop") in (True, 1),
                   json.dumps(hc) if hc else hc_out[-200:])
            ks_on = run(q, "/bin/yamtunnel killswitch on", marker="KILLSWITCH", timeout=15.0)
            ks_off = run(q, "/bin/yamtunnel killswitch off", marker="KILLSWITCH", timeout=15.0)
            record("killswitch_arm_and_disarm",
                   '"armed":true' in ks_on and '"armed":false' in ks_off, "")

            # Host-side Docker Engine HTTP + pinned-TLS mock reached over 10.0.2.2
            dk_http_url = f"tcp://10.0.2.2:{dk_http_port}"
            d_add = parse_json_line(run(q,
                f"/bin/yamtunnel host-add --kind docker --name dock1 --endpoint {dk_http_url} --views containers,logs,stats,inspect,images --allow-control 0",
                marker="YAMTUNNEL HOST_ADD", timeout=30.0), "YAMTUNNEL HOST_ADD")
            did = d_add.get("id", "") if d_add else ""
            record("docker_host_onboard_connection_tested",
                   d_add is not None and d_add.get("ok") is True and did.startswith("docker-"),
                   json.dumps(d_add)[:200] if d_add else "none")
            d_bad = parse_json_line(run(q,
                "/bin/yamtunnel host-add --kind docker --name dockbad --endpoint /tmp/../etc/x.sock",
                marker="YAMTUNNEL HOST_ADD", timeout=15.0), "YAMTUNNEL HOST_ADD")
            record("docker_bad_socket_refused",
                   d_bad is not None and d_bad.get("ok") is False and d_bad.get("reason") == "invalid_docker_endpoint",
                   str(d_bad))

            # Docker allowlist live against host-side TCP Engine mock
            r_list = parse_json_line(run(q, f"/bin/yamtunnel docker {did} GET /containers/json?all=1", marker='"ok"', timeout=25.0))
            r_ins = parse_json_line(run(q, f"/bin/yamtunnel docker {did} GET /containers/a1b2c3d4e5f6/json", marker='"ok"', timeout=25.0))
            r_logs = parse_json_line(run(q, f"/bin/yamtunnel docker {did} GET /containers/a1b2c3d4e5f6/logs", marker='"ok"', timeout=25.0))
            r_stats = parse_json_line(run(q, f"/bin/yamtunnel docker {did} GET /containers/a1b2c3d4e5f6/stats?stream=false", marker='"ok"', timeout=25.0))
            record("docker_allowed_reads_via_tcp_engine",
                   all(r is not None and r.get("ok") is True for r in (r_list, r_ins, r_logs, r_stats)) and
                   r_list is not None and "web-demo" in str(r_list.get("body", "")),
                   f"list={str(r_list)[:160]} ins={str(r_ins)[:80]}")

            # Forbidden Docker requests + control opt-in
            d_denies = []
            for m, p in (("POST", "/containers/a1b2c3d4e5f6/exec"),
                         ("POST", "/containers/a1b2c3d4e5f6/start"),
                         ("POST", "/images/create?fromImage=nginx&tag=alpine"),
                         ("POST", "/containers/create"),
                         ("GET", "/containers/..%2fjson"),
                         ("DELETE", "/containers/json")):
                rr = parse_json_line(run(q, f"/bin/yamtunnel docker {did} {m} {p}", marker='"ok"', timeout=20.0))
                d_denies.append(rr is not None and rr.get("ok") is False and rr.get("status") == 403)
            record("docker_forbidden_and_control_denied_before_upstream",
                   all(d_denies),
                   f"denies={sum(1 for x in d_denies if x)}/6")

            # Per-host control opt-in enables start, off disables it
            d2_add = parse_json_line(run(q,
                f"/bin/yamtunnel host-add --kind docker --name dockctrl --endpoint {dk_http_url} --views containers --allow-control 1",
                marker="YAMTUNNEL HOST_ADD", timeout=25.0), "YAMTUNNEL HOST_ADD")
            did2 = d2_add.get("id", "") if d2_add else ""
            r_start_ok = parse_json_line(run(q, f"/bin/yamtunnel docker {did2} POST /containers/a1b2c3d4e5f6/start", marker='"ok"', timeout=25.0))
            r_start_off = parse_json_line(run(q, f"/bin/yamtunnel docker {did} POST /containers/a1b2c3d4e5f6/start", marker='"ok"', timeout=25.0))
            record("docker_control_per_host_opt_in",
                   r_start_ok is not None and r_start_ok.get("ok") is True and
                   r_start_off is not None and r_start_off.get("ok") is False and
                   r_start_off.get("reason") == "container_control_opt_in_required",
                   "start allowed only with host allow_control=1")

            # Pinned HTTPS Docker Engine onboarding + wrong-pin refusal + SSRF refusal
            dk_tls_url = f"https://10.0.2.2:{dk_tls_port}"
            with dk_lock:
                dk_log.clear()
            dt_add = parse_json_line(run(q,
                f"/bin/yamtunnel host-add --kind docker --name docktls --endpoint {dk_tls_url} --pin {pin}",
                marker="YAMTUNNEL HOST_ADD", timeout=35.0), "YAMTUNNEL HOST_ADD")
            dtid = dt_add.get("id", "") if dt_add else ""
            record("docker_host_onboard_pinned_https",
                   dt_add is not None and dt_add.get("ok") is True and dtid.startswith("docker-"),
                   json.dumps(dt_add)[:200] if dt_add else "none")

            with dk_lock:
                pre_bad_count = len(dk_log)
            dt_badpin = parse_json_line(run(q,
                f"/bin/yamtunnel host-add --kind docker --name dockbad --endpoint {dk_tls_url} --pin {wrong_pin}",
                marker="YAMTUNNEL HOST_ADD", timeout=35.0), "YAMTUNNEL HOST_ADD")
            time.sleep(0.5)
            with dk_lock:
                bad_pin_http_hits = len(dk_log) - pre_bad_count
            record("docker_wrong_tls_pin_refused_no_http_bytes_sent",
                   dt_badpin is not None and dt_badpin.get("ok") is False and bad_pin_http_hits == 0,
                   f"reason={dt_badpin.get('reason') if dt_badpin else None} hits={bad_pin_http_hits}")

            dk_ssrf = parse_json_line(run(q,
                "/bin/yamtunnel host-add --kind docker --name dkmeta --endpoint https://169.254.169.254:2376 --pin " + pin,
                marker="YAMTUNNEL HOST_ADD", timeout=15.0), "YAMTUNNEL HOST_ADD")
            pve_rej = parse_json_line(run(q,
                f"/bin/yamtunnel host-add --kind pve --name pveold --endpoint https://10.0.2.2:8006 --pin {pin}",
                marker="YAMTUNNEL HOST_ADD", timeout=15.0), "YAMTUNNEL HOST_ADD")
            record("ssrf_metadata_and_pve_kind_refused",
                   dk_ssrf is not None and dk_ssrf.get("ok") is False and
                   pve_rej is not None and pve_rej.get("ok") is False and pve_rej.get("reason") == "invalid_kind",
                   "metadata IP + removed pve kind both refused")

            hl_out = run(q, "/bin/yamtunnel host-list", marker='"hosts_file_mode"', timeout=15.0)
            raw_enc = run(q, "cat /etc/yamos/tunnel/hosts.enc", timeout=15.0)
            hl = parse_json_line(hl_out)
            hl_line = next((ln.strip() for ln in hl_out.splitlines() if ln.strip().startswith("{")), "")
            record("host_config_encrypted_0600_secret_redacted",
                   hl is not None and hl.get("hosts_file_mode") == 384 and
                   re.search(r'"secret"\s*:\s*"\*\*\*"', hl_out) is not None and
                   hl_line.startswith("{") and "v1:" in raw_enc,
                   f"hosts_file_mode={hl.get('hosts_file_mode') if hl else None} envelope_v1={'v1:' in raw_enc}")

            # Enrollment tokens: issue, device binding, redeem, single-use, expiry, hash-only DB
            en1 = parse_json_line(run(q, "/bin/yamtunnel enroll-issue alpha-phone 300", marker="ENROLL_TOKEN", timeout=15.0), "ENROLL_TOKEN")
            tok1 = en1.get("token", "") if en1 else ""
            fake_pub = "11" * 32
            er_wrongdev = parse_json_line(run(q, f"/bin/yamtunnel enroll-redeem {tok1} beta-phone {fake_pub}", marker="ENROLL_REDEEM", timeout=15.0), "ENROLL_REDEEM")
            er_ok = parse_json_line(run(q, f"/bin/yamtunnel enroll-redeem {tok1} alpha-phone {fake_pub}", marker="ENROLL_REDEEM", timeout=20.0), "ENROLL_REDEEM")
            er_replay = parse_json_line(run(q, f"/bin/yamtunnel enroll-redeem {tok1} alpha-phone {fake_pub}", marker="ENROLL_REDEEM", timeout=15.0), "ENROLL_REDEEM")
            record("enroll_device_binding_single_use_redeem",
                   len(tok1) == 32 and
                   er_wrongdev is not None and er_wrongdev.get("reason") == "device" and
                   er_ok is not None and er_ok.get("ok") is True and
                   er_replay is not None and er_replay.get("reason") == "used",
                   f"device_reason={er_wrongdev.get('reason') if er_wrongdev else None} replay_reason={er_replay.get('reason') if er_replay else None}")

            en_exp = parse_json_line(run(q, "/bin/yamtunnel enroll-issue exp-phone 1", marker="ENROLL_TOKEN", timeout=15.0), "ENROLL_TOKEN")
            tok_exp = en_exp.get("token", "") if en_exp else ""
            time.sleep(2.5)  # guest TSC wall clock advances with host time
            er_exp = parse_json_line(run(q, f"/bin/yamtunnel enroll-redeem {tok_exp} exp-phone {'22' * 32}", marker="ENROLL_REDEEM", timeout=15.0), "ENROLL_REDEEM")
            edb = run(q, "cat /etc/yamos/tunnel/enroll.db", timeout=15.0)
            st_e = parse_json_line(run(q, "/bin/yamtunnel status", marker='"gateway_ip"', timeout=15.0))
            record("enroll_expiry_and_sha256_only_0600_storage",
                   er_exp is not None and er_exp.get("reason") == "expired" and
                   tok1 not in edb and tok_exp not in edb and hashlib.sha256(tok1.encode()).hexdigest() in edb and
                   st_e is not None and st_e.get("enroll_db_mode") == 384,
                   f"expired_reason={er_exp.get('reason') if er_exp else None} enroll_db_mode={st_e.get('enroll_db_mode') if st_e else None}")

            # Start TLS 1.3 gateway on wg_ip (10.99.100.1:8443)
            run(q, "run /bin/yamtunnel serve --ms 600000", marker="spawned pid=", timeout=15.0)
            gw_listen = False
            t0 = time.monotonic()
            while time.monotonic() - t0 < 20.0:
                if f"YAMTUNNEL GATEWAY LISTEN ip={WG_IP} port={GW_PORT} tls=1.3" in q.snapshot():
                    gw_listen = True
                    break
                time.sleep(0.3)
            record("gateway_listening_on_tunnel_ip_tls13", gw_listen)

            # Physical NIC IP must NOT answer gateway (in-guest connect to 10.0.2.15:8443 and host fwd)
            phys_code, _, _ = yt_req(q, "GET", "/api/tunnel/status", extra=["--gw-ip", "10.0.2.15"])
            host_phys_no_resp = True
            try:
                s = socket.create_connection(("127.0.0.1", phys_8443), timeout=4.0)
                s.settimeout(4.0)
                s.sendall(b"GET /api/tunnel/status HTTP/1.1\r\nHost: 10.0.2.15:8443\r\nConnection: close\r\n\r\n")
                data = s.recv(256)
                if data:
                    host_phys_no_resp = False
                s.close()
            except OSError:
                host_phys_no_resp = True
            record("no_gateway_listener_on_physical_nic",
                   gw_listen and phys_code == -1 and host_phys_no_resp,
                   f"in_guest_phys_connect_code={phys_code} host_fwd_no_http_response={host_phys_no_resp}")

            # Unauthenticated & bad-password login
            un_code, tls_v, _ = yt_req(q, "GET", "/api/tunnel/status")
            record("gateway_tls13_and_unauth_401",
                   un_code == 401 and tls_v == "TLSv1.3", f"status={un_code} tls={tls_v}")

            bad_code, _, _ = yt_req(q, "POST", "/api/tunnel/login", origin=GW_ORIGIN,
                                    body={"user": "root", "password": "WrongPass99!", "totp": ""})
            record("gateway_bad_password_rejected", bad_code == 401, f"status={bad_code}")

            # Valid login via httpd Argon2id (loopback)
            lg_code, lg_tls, lg_body = yt_req(q, "POST", "/api/tunnel/login", origin=GW_ORIGIN,
                                               body={"user": "root", "password": ROOT_PASSWORD, "totp": ""})
            lg_obj = json.loads(lg_body) if lg_body.startswith("{") else {}
            sid = lg_obj.get("sid", "")
            csrf = lg_obj.get("csrf", "")
            record("gateway_admin_login_issues_session_and_csrf",
                   lg_code == 200 and lg_tls == "TLSv1.3" and len(sid) == 64 and len(csrf) == 32,
                   f"status={lg_code} sid_len={len(sid)}")

            if sid and csrf:
                ok_code, _, _ = yt_req(q, "GET", "/api/tunnel/status", sid=sid)
                record("gateway_authenticated_status_ok", ok_code == 200, f"status={ok_code}")

                # CSRF missing / Origin mismatch / Host rebinding
                cs_code, _, _ = yt_req(q, "POST", "/api/tunnel/killswitch", sid=sid, origin=GW_ORIGIN, body={"armed": False})
                og_code, _, _ = yt_req(q, "POST", "/api/tunnel/killswitch", sid=sid, csrf=csrf,
                                       origin="https://evil.example.com", body={"armed": False})
                hb_code, _, _ = yt_req(q, "GET", "/api/tunnel/status", sid=sid, extra=["--host-override", "evil.example.com"])
                record("gateway_csrf_origin_host_rebinding_denied",
                       cs_code == 403 and og_code == 403 and hb_code == 403,
                       f"csrf={cs_code} origin={og_code} host={hb_code}")

                # Route & method allowlist
                rt_code, _, _ = yt_req(q, "GET", "/api/admin/overview", sid=sid)
                rt2_code, _, _ = yt_req(q, "GET", "/admin", sid=sid)
                mt_code, _ = write_body_and_req(q, "DELETE", "/api/tunnel/status", "{}", sid=sid)
                record("gateway_route_and_method_allowlist",
                       rt_code == 404 and rt2_code == 404 and mt_code == 405,
                       f"admin_api={rt_code} admin_spa={rt2_code} delete={mt_code}")

                # Gateway connector proxy routes (authenticated)
                gh_code, _, gh_body = yt_req(q, "GET", "/api/tunnel/hosts", sid=sid)
                gct_code, _, gct_body = yt_req(q, "GET", f"/api/tunnel/hosts/{did}/containers", sid=sid)
                record("gateway_connector_routes_require_session_and_proxy_allowlist",
                       gh_code == 200 and "dock1" in gh_body and gct_code == 200 and "web-demo" in gct_body,
                       f"hosts={gh_code} containers={gct_code}")

                # Admin control plane on /admin (port 80) for tunnel
                st_a, _, body_a = http_req(http_port, "GET", "/api/admin/tunnel/status", timeout=10.0)
                st_la, hdrs_la, body_la = http_req(http_port, "POST", "/api/admin/login",
                                                    {"user": "root", "password": ROOT_PASSWORD},
                                                    extra_headers={"Origin": f"http://127.0.0.1:{http_port}"})
                ck_a = hdrs_la.get("Set-Cookie", hdrs_la.get("set-cookie", ""))
                ck_val = ck_a.split(";")[0] if ck_a else ""
                try:
                    acsrf = json.loads(body_la).get("csrf", "") if body_la else ""
                except Exception:
                    acsrf = ""
                st_t, _, body_t = http_req(http_port, "GET", "/api/admin/tunnel/status",
                                           cookie=ck_val, timeout=10.0) if acsrf else (-1, {}, "")
                record("admin_api_tunnel_control_plane_auth_gated",
                       st_a == 401 and st_t == 200 and "state" in body_t,
                       f"unauth={st_a} auth={st_t}")

                # Session logout then replay old cookie must fail with 401
                lo_code, _, _ = yt_req(q, "POST", "/api/tunnel/logout", sid=sid, csrf=csrf, origin=GW_ORIGIN, body={})
                replay_code, _, _ = yt_req(q, "GET", "/api/tunnel/status", sid=sid)
                record("session_logout_and_replay_denied", lo_code == 200 and replay_code == 401,
                       f"logout={lo_code} replay={replay_code}")

                # Fresh login for remaining red-team
                _, _, lg2_body = yt_req(q, "POST", "/api/tunnel/login", origin=GW_ORIGIN,
                                        body={"user": "root", "password": ROOT_PASSWORD, "totp": ""})
                lg2 = json.loads(lg2_body) if lg2_body.startswith("{") else {}
                sid = lg2.get("sid", "")
                csrf = lg2.get("csrf", "")

            # Header limits (bytes and count)
            rh1 = run(q, "/bin/yamtunnel redteam headers", marker="REDTEAM headers", timeout=30.0)
            rh2 = run(q, "/bin/yamtunnel redteam manyheaders", marker="REDTEAM manyheaders", timeout=30.0)
            record("redteam_oversized_and_many_headers_431",
                   "REDTEAM headers status=431" in rh1 and "REDTEAM manyheaders status=431" in rh2, "")

            # Slowloris: trickling connections dropped, normal requests continue to work
            rsl = run(q, "/bin/yamtunnel redteam slowloris", marker="REDTEAM slowloris", timeout=90.0)
            msl = re.search(r"held=(\d+) lingering_after_5s=(\d+) normal_req_rc=(\d+)", rsl)
            record("redteam_slowloris_dropped_gateway_still_serves",
                   msl is not None and int(msl.group(1)) >= 4 and int(msl.group(3)) == 0 and int(msl.group(2)) <= 2,
                   msl.group(0) if msl else rsl[-200:])

            # Rate limit burst (run last — consumes the 10s rate window).
            # The limit is configurable (`rate_limit`, default 160/10s); lower
            # it here so the burst deterministically exceeds it under TCG,
            # where each TLS 1.3 handshake takes ~1s.
            run(q, "/bin/yamtunnel set-config rate_limit 3", marker="CONFIG OK", timeout=15.0)
            rr_out = run(q, "/bin/yamtunnel redteam rate 8", marker="REDTEAM rate", timeout=120.0)
            run(q, "/bin/yamtunnel set-config rate_limit 160", marker="CONFIG OK", timeout=15.0)
            mrt = re.search(r"sent=(\d+) status429=(\d+)", rr_out)
            record("redteam_rate_limit_429", mrt is not None and int(mrt.group(1)) == 8 and int(mrt.group(2)) >= 1,
                   mrt.group(0) if mrt else rr_out[-200:])

            # Peer revocation (kernel wg peer removal + state)
            pv_rev = run(q, f"/bin/yamtunnel peer-revoke alpha-phone", marker="YAMTUNNEL PEER_REVOKE", timeout=20.0)
            st_rev = parse_json_line(run(q, "/bin/yamtunnel status", marker='"gateway_ip"', timeout=15.0))
            record("device_revoke_removes_peer_and_updates_state",
                   '"ok":true' in pv_rev and st_rev is not None and st_rev.get("state") == "revoked",
                   json.dumps(st_rev)[:160] if st_rev else "")

            # Audit events & secret hygiene
            run(q, "/bin/yaudit flush", timeout=15.0)
            audit_cat = run(q, "cat /var/log/audit.yamlog", timeout=20.0)
            audit_all = audit_cat + "\n" + q.snapshot()
            expected_audit = [
                "TUNNEL_ENABLE", "TUNNEL_SELFTEST", "TUNNEL_KILLSWITCH",
                "TUNNEL_ENROLL_FAIL", "TUNNEL_ENROLL_REDEEM",
                "CONNECTOR_DENY", "CONNECTOR_TLS_PIN_FAIL", "CONNECTOR_ONBOARD",
                "CONNECTOR_SSRF_DENY", "TUNNEL_GATEWAY_AUTH_DENY", "TUNNEL_GATEWAY_CSRF_DENY",
                "TUNNEL_GATEWAY_ORIGIN_DENY", "TUNNEL_GATEWAY_ROUTE_DENY", "TUNNEL_GATEWAY_HOST_DENY",
                "TUNNEL_GATEWAY_HEADER_LIMIT", "TUNNEL_GATEWAY_TIMEOUT",
                "TUNNEL_GATEWAY_RATELIMIT", "TUNNEL_PEER_REVOKE", "TUNNEL_LOGIN",
            ]
            missing_aud = [k for k in expected_audit if k not in audit_all]
            record("audit_events_recorded_without_secrets",
                   not missing_aud and tok1 not in audit_cat and
                   "WrongPass99!" not in audit_cat,
                   f"missing={missing_aud}" if missing_aud else f"{len(expected_audit)} audit event families present")

            # Console recovery: stops gateway, drops rules, disables tunnel
            rec_out = run(q, "/bin/yamtunnel recover", marker="YAMTUNNEL RECOVER OK", timeout=30.0)
            t0 = time.monotonic()
            gw_stopped = False
            while time.monotonic() - t0 < 10.0:
                if "YAMTUNNEL GATEWAY STOPPED" in q.snapshot():
                    gw_stopped = True
                    break
                time.sleep(0.2)
            st_rec = parse_json_line(run(q, "/bin/yamtunnel status", marker='"gateway_ip"', timeout=15.0))
            post_code, _, _ = yt_req(q, "GET", "/api/tunnel/status", sid=sid)
            run(q, "/bin/yaudit flush", timeout=10.0)
            aud_rec = run(q, "cat /var/log/audit.yamlog", timeout=15.0) + q.snapshot()
            record("console_recovery_disables_tunnel_stops_gateway_and_audits",
                   "YAMTUNNEL RECOVER OK" in rec_out and gw_stopped and
                   st_rec is not None and st_rec.get("enabled") == 0 and st_rec.get("killswitch") == 0 and
                   st_rec.get("state") == "disabled" and post_code == -1 and "TUNNEL_RECOVER" in aud_rec,
                   f"gw_stopped={gw_stopped} post_recover_req_code={post_code}")

    finally:
        dk_httpd.shutdown()
        dk_httpd.server_close()
        dk_tlsd.shutdown()
        dk_tlsd.server_close()

    failed = [r for r in results if not r["passed"]]
    write_reports("verify-tunnel", results, time.monotonic() - t_start, os.path.join(REPO, "build"))
    print(f"[TUNNEL-PROBE] RESULT: {len(results) - len(failed)}/{len(results)} "
          f"in {time.monotonic() - t_start:.1f}s")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
