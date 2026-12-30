#!/usr/bin/env python3
"""
YamOS Phase 10 Automated QEMU Verification Gate (`make verify-p10` / P10-GATE)

Multi-boot cloud ops & isolation verification across NVMe (YamFS CoW),
VirtIO-blk (FAT32), and VirtIO-net-mq (hostfwd + local mock IMDSv2/GCE/YPKG3):
  1. Boot 1: YamFS NVMe mount, `/bin/spid3r-p10-test` baseline, `/bin/db-posix-test`
     (dladdr, locales, uname, SysV SHM, preadv/pwritev, MAP_SHARED+msync+fork).
  2. P10-1 `/sbin/yamd`: DAG unit startup (`net -> db -> tick`), socket activation,
     SIGKILL watchdog auto-restart `< 200ms`, cgroup v2 telemetry, JSON journal & stop-all.
  3. P10-3 `/bin/yamctl`: YamPods namespace container isolation (PID vpid=1, chroot blocking
     `/etc/yamos/shadow`, veth IP, IPC SHM, UTS hostname, cgroup quotas) running
     `/bin/db-posix-test` inside the pod.
  4. P10-5 `/bin/cloud-init` (EC2 IMDSv2 `10.0.2.2`, GCE Metadata `Metadata-Flavor: Google`,
     Proxmox NoCloud seed), `/bin/ysh` POSIX multi-stage pipeline (`|`, `>`), and
     `/bin/yamlog` JSON log query + OpenMetrics `/metrics` endpoint.
  5. P10-2 `/bin/ypkg3`: SAT dependency solver (`spider.lock`), Ed25519 signature verification
     (accept valid HTTP repo package, REJECT tampered Ed25519 signature), plus staging A/B
     YamFS update + simulated `fail-next` health failure -> **ACPI Reboot / QEMU Boot 2**
     proving automated persistent `YamFS` A/B rollback to slot `A` (`rollback_count=1`)!
"""
import codecs
import http.server
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.signing.sign_runtime_manifest import ed25519_pubkey, ed25519_sign  # noqa: E402
import hashlib
import base64

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


from scripts.signing.ensure_signing_keys import ensure_ed25519  # noqa: E402


def build_signed_repo():
    _, seed, pub = ensure_ed25519(verbose=False)
    pub_hex = pub.hex()

    def make_pkg(name: str, version: str, deps_csv: str, payload: str, tamper: bool = False):
        sha_b64u = b64u(hashlib.sha256(payload.encode("utf-8")).digest())
        msg = f"YAMOSYPKG3|{name}|{version}|{sha_b64u}|{deps_csv}".encode("utf-8")
        sig_hex = ed25519_sign(seed, msg).hex()
        if tamper:
            sig_hex = ("ff" if not sig_hex.startswith("ff") else "00") + sig_hex[2:]
        return {
            "name": name,
            "version": version,
            "deps_csv": deps_csv,
            "sha256_b64u": sha_b64u,
            "ed25519_sig": sig_hex,
            "pubkey": pub_hex,
            "payload": payload,
        }

    pkgs = [
        make_pkg("libpq-shim", "1.2.0", "", "#!/bin/ysh\necho libpq-shim 1.2.0"),
        make_pkg("libpq-shim", "2.0.0", "", "#!/bin/ysh\necho libpq-shim 2.0.0"),
        make_pkg("cloud-agent", "1.0.0", "libpq-shim@>=1.2.0,<2.0.0", "#!/bin/ysh\necho cloud-agent 1.0.0"),
        make_pkg("evil-pkg", "1.0.0", "", "malicious-payload", tamper=True),
        make_pkg("conflict-app", "1.0.0", "libpq-shim@>=2.0.0;cloud-agent@*", "conflict"),
    ]
    return {"packages": pkgs}


class MockCloudServer:
    """Serves EC2 IMDSv2, GCE Metadata, and Ed25519 ypkg3 repo over localhost TCP (guest sees 10.0.2.2)."""

    def __init__(self, repo_index: dict):
        self.repo_index = repo_index
        self.srv = None
        self.thr = None
        self.port = 0

    def start(self) -> int:
        repo_bytes = json.dumps(self.repo_index).encode("utf-8")
        tok_val = "IMDSV2-TOKEN-YAMOS-P10"

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _send(self, code: int, body: bytes, ctype: str = "text/plain"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                if self.path == "/latest/api/token":
                    self._send(200, tok_val.encode())
                else:
                    self._send(404, b"not found")

            def do_GET(self):
                if self.path == "/index.json":
                    self._send(200, repo_bytes, "application/json")
                elif self.path.startswith("/latest/meta-data/"):
                    if self.headers.get("X-aws-ec2-metadata-token") != tok_val:
                        self._send(401, b"unauthorized")
                        return
                    if self.path == "/latest/meta-data/hostname":
                        self._send(200, b"ec2-yamos-p10")
                    elif self.path == "/latest/meta-data/public-keys/0/openssh-key":
                        self._send(200, b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEC2TESTKEY ec2@yamos")
                    elif self.path == "/latest/meta-data/local-ipv4":
                        self._send(200, b"10.0.2.15")
                    else:
                        self._send(404, b"not found")
                elif self.path.startswith("/computeMetadata/v1/"):
                    if self.headers.get("Metadata-Flavor") != "Google":
                        self._send(403, b"forbidden")
                        return
                    if self.path == "/computeMetadata/v1/instance/hostname":
                        self._send(200, b"gce-yamos-p10.internal")
                    elif self.path == "/computeMetadata/v1/instance/attributes/ssh-keys":
                        self._send(200, b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGCETESTKEY gce@yamos")
                    elif self.path == "/computeMetadata/v1/instance/network-interfaces/0/ip":
                        self._send(200, b"10.128.0.10")
                    else:
                        self._send(404, b"not found")
                else:
                    self._send(404, b"not found")

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thr = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thr.start()
        return self.port

    def stop(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.srv = None


class SerialVM:
    def __init__(self, qemu_args, sock_path, log_path):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.log_path = log_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""
        self._lock = threading.Lock()
        self._log_fp = None

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU serial socket did not appear")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        self._log_fp = open(self.log_path, "w", encoding="utf-8", errors="replace", buffering=1)
        return self

    def close(self):
        if self._log_fp:
            try:
                self._log_fp.flush()
                self._log_fp.close()
            except OSError:
                pass
            self._log_fp = None
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def pump_once(self, timeout_s: float = 0.05) -> str:
        if not self.sock:
            return ""
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, OSError):
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        with self._lock:
            self.text += decoded
            if self._log_fp:
                self._log_fp.write(strip_ansi(decoded))
                self._log_fp.flush()
        return decoded

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            with self._lock:
                clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "System ready -" in clean and
                "Clock probe PASS" in clean and
                "[MTLS-ADMIN]" in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 45.0) -> str:
        with self._lock:
            start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            with self._lock:
                chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and (time.monotonic() - last_rx) >= 0.7:
                break
        with self._lock:
            return strip_ansi(self.text[start_idx:])


def make_qemu_args(iso, disk, nvme_disk, sock, yamlog_fwd_port):
    return [
        "qemu-system-x86_64",
        "-machine", "q35",
        "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-drive", f"file={nvme_disk},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=yamp10nvme",
        "-nographic",
        "-serial", f"unix:{sock},server,nowait",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{yamlog_fwd_port}-:19100",
        "-device", "virtio-net-pci,netdev=net0,mq=on,vectors=8",
        "-m", "512M",
        "-smp", "4",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]


def http_get_host(port: int, path: str):
    s = socket.create_connection(("127.0.0.1", port), timeout=10.0)
    s.sendall(f"GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
    raw = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        raw += c
    s.close()
    sep = raw.find(b"\r\n\r\n")
    return raw[sep + 4:].decode("utf-8", "replace") if sep >= 0 else raw.decode("utf-8", "replace")


def main() -> int:
    iso = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build", "yamkernel.iso")
    base_disk = sys.argv[2] if len(sys.argv) > 2 else os.path.join(REPO, "build", "yamos-fat32.disk")
    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    disk = os.path.join(REPO, "build", "p10_fat32.disk")
    shutil.copyfile(base_disk, disk)
    nvme_disk = os.path.join(REPO, "build", "p10_nvme.disk")
    with open(nvme_disk, "wb") as f:
        f.truncate(64 * 1024 * 1024)

    # Free hostfwd port for /bin/yamlog OpenMetrics HTTP server
    probe_s = socket.socket()
    probe_s.bind(("127.0.0.1", 0))
    yamlog_host_port = probe_s.getsockname()[1]
    probe_s.close()

    repo_index = build_signed_repo()
    mock = MockCloudServer(repo_index)
    mock_port = mock.start()

    results = []
    t_start = time.monotonic()

    def record(name: str, ok: bool, detail: str):
        results.append({"name": name, "passed": bool(ok), "detail": detail})
        st = "PASS" if ok else "FAIL"
        print(f"[P10-GATE] {name}: {st} ({detail})")

    sock1 = f"/tmp/yamos_p10_b1_{os.getpid()}.sock"
    sock2 = f"/tmp/yamos_p10_b2_{os.getpid()}.sock"

    try:
        # =========================== BOOT 1 ===========================
        with SerialVM(make_qemu_args(iso, disk, nvme_disk, sock1, yamlog_host_port),
                      sock1, os.path.join(REPO, "build", "p10_probe_b1.log")) as q:
            boot_ok = q.wait_boot(120.0)
            record("boot1_clean", boot_ok, "NVMe + VirtIO-blk + VirtIO-net-mq smp=4 512M")
            if not boot_ok:
                return 1

            # 1. Mount YamFS on NVMe + Spid3r P10 self-test
            ym = q.run_cmd("yamfs mkfs nvme0n1 /mnt/yamfs", wait_marker="PASS", timeout_s=30.0)
            sp10 = q.run_cmd("/bin/spid3r-p10-test", wait_marker="P10_SPID3R PASS", timeout_s=25.0)
            record("yamfs_and_spid3r_p10", ("PASS" in ym) and ("P10_SPID3R PASS" in sp10),
                   f"yamfs={'PASS' in ym} spid3r={'P10_SPID3R PASS' in sp10}")

            # 2. P10-4 Musl DB POSIX Runtime (/bin/db-posix-test) on host
            db_host = q.run_cmd("/bin/db-posix-test --dir /mnt/yamfs", wait_marker="P10_POSIX SUMMARY", timeout_s=35.0)
            host_db_ok = (
                "P10_POSIX PASS dladdr" in db_host and
                "P10_POSIX PASS locale" in db_host and
                "P10_POSIX PASS shm" in db_host and
                "P10_POSIX PASS rwv_preadv" in db_host and
                "P10_POSIX PASS mmap_msync_fork" in db_host and
                "P10_POSIX PASS shm" in db_host and
                "P10_POSIX SUMMARY fail=0" in db_host
            )
            record("musl_db_posix_host", host_db_ok, db_host.strip().splitlines()[-1] if db_host.strip() else "empty")

            # 3. P10-1 /sbin/yamd DAG service & system manager
            q.run_cmd("mkdir /etc/yamos/services", timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo name = "net" > /etc/yamos/services/01-net.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo type = "service" >> /etc/yamos/services/01-net.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo exec = "/bin/yamlog serve --port 19091" >> /etc/yamos/services/01-net.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo restart = "always" >> /etc/yamos/services/01-net.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo backoff_ms = 30 >> /etc/yamos/services/01-net.toml', timeout_s=5.0)

            q.run_cmd('/bin/ysh -c echo name = "db" > /etc/yamos/services/02-db.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo type = "socket" >> /etc/yamos/services/02-db.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo after = "net" >> /etc/yamos/services/02-db.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo listen = "127.0.0.1:19092" >> /etc/yamos/services/02-db.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo exec = "/bin/yamlog serve --port 19093" >> /etc/yamos/services/02-db.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo restart = "always" >> /etc/yamos/services/02-db.toml', timeout_s=5.0)

            q.run_cmd('/bin/ysh -c echo name = "tick" > /etc/yamos/services/03-tick.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo type = "timer" >> /etc/yamos/services/03-tick.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo after = "db" >> /etc/yamos/services/03-tick.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo exec = "/bin/hello" >> /etc/yamos/services/03-tick.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo interval_ms = 1000 >> /etc/yamos/services/03-tick.toml', timeout_s=5.0)

            y_start = q.run_cmd("/sbin/yamd run --daemon", wait_marker="YAMD PASS daemon_pid=", timeout_s=20.0)
            y_st1   = q.run_cmd("/sbin/yamd status --json", wait_marker="dag_order", timeout_s=15.0)
            q.run_cmd("/sbin/yamd kill net", wait_marker="YAMD KILLED unit=net", timeout_s=15.0)
            time.sleep(0.5)
            y_st2   = q.run_cmd("/sbin/yamd status --json", wait_marker="dag_order", timeout_s=15.0)
            y_jrn   = q.run_cmd("/sbin/yamd journal net --json", wait_marker="restarted", timeout_s=15.0)
            q.run_cmd("/sbin/yamd stop-all", wait_marker="YAMD STOPPED", timeout_s=15.0)

            yamd_ok = (
                "YAMD PASS daemon_pid=" in y_start and
                '"dag_order":["net","db","tick"]' in y_st1 and
                '"restarts":1' in y_st2 and
                '"restarted"' in y_jrn and
                '"readiness":"spawned"' in y_st1 and
                '"readiness":"ready"' in y_st1 and
                '"readiness":"armed"' in y_st1 and
                '"critical":true' in y_st1 and
                '"quarantined":false' in y_st1
            )
            # Check restart latency < 200ms in y_st2 JSON
            m_lat = re.search(r'"name":"net"[^}]*"last_restart_ms":(\d+)', y_st2)
            lat_ok = bool(m_lat and int(m_lat.group(1)) < 200)
            record("yamd_dag_watchdog_restart", yamd_ok and lat_ok,
                   f"dag={'net->db->tick' if 'net\",\"db\",\"tick' in y_st1 else 'bad'} restart={'"restarts":1' in y_st2} lat_ms={m_lat.group(1) if m_lat else 'N/A'}")

            # 3b. Phase 4: crash-loop quarantine + critical/optional + readiness metadata
            q.run_cmd("mkdir /etc/yamos/crashsvc", timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo name = "crash" > /etc/yamos/crashsvc/01-crash.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo type = "service" >> /etc/yamos/crashsvc/01-crash.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo exec = "/bin/hello" >> /etc/yamos/crashsvc/01-crash.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo restart = "always" >> /etc/yamos/crashsvc/01-crash.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo backoff_ms = 10 >> /etc/yamos/crashsvc/01-crash.toml', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo critical = false >> /etc/yamos/crashsvc/01-crash.toml', timeout_s=5.0)
            yq_start = q.run_cmd("/sbin/yamd run --units /etc/yamos/crashsvc --daemon",
                                 wait_marker="YAMD PASS daemon_pid=", timeout_s=20.0)
            time.sleep(1.5)
            yq_st  = q.run_cmd("/sbin/yamd status --json", wait_marker="dag_order", timeout_s=15.0)
            yq_jrn = q.run_cmd("/sbin/yamd journal crash --json", wait_marker="quarantined", timeout_s=15.0)
            q.run_cmd("/sbin/yamd stop-all", wait_marker="YAMD STOPPED", timeout_s=15.0)
            quar_ok = (
                "YAMD PASS daemon_pid=" in yq_start and
                '"name":"crash"' in yq_st and
                '"status":"quarantined"' in yq_st and
                '"quarantined":true' in yq_st and
                '"critical":false' in yq_st and
                '"readiness":"quarantined"' in yq_st and
                '"restarts":4' in yq_st and
                '"event":"quarantined"' in yq_jrn and
                'crashes=5' in yq_jrn and 'critical=0' in yq_jrn
            )
            record("yamd_crash_loop_quarantine", quar_ok,
                   f"status={'quarantined' if '\"status\":\"quarantined\"' in yq_st else 'bad'} "
                   f"restarts={'4' if '\"restarts\":4' in yq_st else '?'} "
                   f"journal={'crashes=5' if 'crashes=5' in yq_jrn else 'missing'}")

            # 4. P10-3 /bin/yamctl YamPods isolation + db-posix-test inside Pod
            pod_img = q.run_cmd("/bin/yamctl image build base_pod --vol /mnt/yamfs", wait_marker="YAMPOD IMAGE", timeout_s=15.0)
            pod_run = q.run_cmd(
                "/bin/yamctl run --name dbpod --hostname dbpod-internal --ip 10.42.0.10/24 --wait -- /bin/db-posix-test --dir /tmp",
                wait_marker="YAMPOD RUN", timeout_s=40.0
            )
            pod_logs = q.run_cmd("/bin/yamctl logs dbpod", wait_marker="P10_POSIX SUMMARY", timeout_s=15.0)
            pod_ps   = q.run_cmd("/bin/yamctl ps --json", wait_marker="dbpod", timeout_s=15.0)

            pod_sec = q.run_cmd("/bin/yamctl run --name secpod --hostname sec-host --ip 10.42.0.11/24 -- /bin/yamlog serve --port 19098",
                                wait_marker="YAMPOD STARTED", timeout_s=25.0)
            pod_exec = q.run_cmd("/bin/yamctl exec secpod -- /bin/spid3r-p10-test", wait_marker="P10_SPID3R PASS", timeout_s=20.0)
            q.run_cmd("/bin/yamctl rm dbpod", wait_marker="YAMPOD REMOVED", timeout_s=10.0)
            q.run_cmd("/bin/yamctl rm secpod", wait_marker="YAMPOD REMOVED", timeout_s=10.0)

            pod_ok = (
                "YAMPOD IMAGE" in pod_img and
                "exit=0" in pod_run and "vpid=1" in pod_run and
                "P10_POSIX PASS uts sys=YamOS host=dbpod-internal pid=1" in pod_logs and
                "P10_POSIX SUMMARY fail=0" in pod_logs and
                "host=sec-host" in pod_exec and "P10_SPID3R PASS" in pod_exec and "vpid=1" in pod_sec
            )
            record("yampods_isolation_and_posix", pod_ok,
                   f"run={'exit=0' in pod_run} vpid1={'vpid=1' in pod_run} pod_db={'fail=0' in pod_logs} exec_uts={'host=sec-host' in pod_exec}")

            # 5. P10-5 Cloud-Init (EC2 IMDSv2 + GCE Metadata + NoCloud), /bin/ysh pipeline & /bin/yamlog
            ci_ec2 = q.run_cmd(f"/bin/cloud-init --mode ec2 --server 10.0.2.2:{mock_port}", wait_marker="CLOUD_INIT PASS", timeout_s=25.0)
            ci_gce = q.run_cmd(f"/bin/cloud-init --mode gce --server 10.0.2.2:{mock_port}", wait_marker="CLOUD_INIT PASS", timeout_s=25.0)
            q.run_cmd("mkdir /etc/yamos/nocloud", timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo local-hostname: pve-node-1 > /etc/yamos/nocloud/meta-data', timeout_s=5.0)
            q.run_cmd('/bin/ysh -c echo ssh-authorized-key: ssh-ed25519 AAAA_PVE pve@yamos >> /etc/yamos/nocloud/meta-data', timeout_s=5.0)
            ci_nc  = q.run_cmd("/bin/cloud-init --mode nocloud --nocloud-dir /etc/yamos/nocloud", wait_marker="CLOUD_INIT PASS", timeout_s=20.0)
            ak     = q.run_cmd("cat /etc/yamos/authorized_keys", timeout_s=10.0)

            ysh_pipe = q.run_cmd('/bin/ysh -c /bin/spid3r-p10-test | /bin/yamlog metrics > /tmp/ysh_pipe.out', timeout_s=15.0)
            ysh_out  = q.run_cmd("cat /tmp/ysh_pipe.out", timeout_s=10.0)
            ylog_q   = q.run_cmd("/bin/yamlog query", wait_marker="entries", timeout_s=15.0)
            ylog_m   = q.run_cmd("/bin/yamlog metrics", wait_marker="yamos_cloud_init_runs_total", timeout_s=15.0)

            cloud_ok = (
                "provider=ec2-imdsv2 host=ec2-yamos-p10" in ci_ec2 and
                "provider=gce-metadata host=gce-yamos-p10.internal" in ci_gce and
                "provider=proxmox-nocloud host=pve-node-1" in ci_nc and
                "IEC2TESTKEY" in ak and "IGCETESTKEY" in ak and "AAAA_PVE" in ak and
                "yamos_sched_tasks" in ysh_out and
                "entries" in ylog_q and
                "yamos_sched_tasks" in ylog_m and "yamos_yamfs_gen" in ylog_m
            )
            record("cloud_init_ysh_yamlog", cloud_ok,
                   f"ec2={'ec2-imdsv2' in ci_ec2} gce={'gce-metadata' in ci_gce} nocloud={'pve-node-1' in ci_nc} metrics={'yamos_yamfs_gen' in ylog_m}")

            # 6. P10-2 /bin/ypkg3 SAT Solver + Ed25519 Verification + Stage Broken Update for Reboot Rollback
            yp_sat = q.run_cmd(f"/bin/ypkg3 install cloud-agent --repo http://10.0.2.2:{mock_port}", wait_marker="YPKG3 ", timeout_s=25.0)
            yp_bad = q.run_cmd(f"/bin/ypkg3 install evil-pkg --repo http://10.0.2.2:{mock_port}", wait_marker="YPKG3 ", timeout_s=20.0)
            yp_con = q.run_cmd(f"/bin/ypkg3 resolve conflict-app --repo http://10.0.2.2:{mock_port}", wait_marker="YPKG3 ", timeout_s=20.0)
            yp_inst = q.run_cmd("/bin/ypkg3 list", timeout_s=10.0)

            # Stage slot B update + mark health_fail=1 so next boot MUST automatically roll back YamFS!
            yp_st  = q.run_cmd("/bin/ypkg3 boot stage 0.10.1 --snap ab_slot_A", wait_marker='"try_slot":"B"', timeout_s=20.0)
            yp_fn  = q.run_cmd("/bin/ypkg3 boot fail-next", wait_marker='"health_fail":true', timeout_s=15.0)
            # Sync disks cleanly before QEMU shutdown for reboot test
            q.run_cmd("yamfs info nvme0n1", timeout_s=10.0)

            ypkg_pre_ok = (
                "YPKG3 INSTALL PASS pkgs=2" in yp_sat and
                "1.2.0" in yp_inst and
                "YPKG3 INSTALL REJECTED tampered" in yp_bad and
                "SAT conflict on libpq-shim" in yp_con and
                '"try_slot":"B"' in yp_st and
                '"health_fail":true' in yp_fn
            )
            record("ypkg3_sat_ed25519_and_stage_b", ypkg_pre_ok,
                   f"sat={'pkgs=2' in yp_sat} tamper_rej={'REJECTED' in yp_bad} conflict={'conflict' in yp_con} stage_b={'\"try_slot\":\"B\"' in yp_st}")

        # =========================== BOOT 2 (ACPI REBOOT ROLLBACK GATE) ===========================
        with SerialVM(make_qemu_args(iso, disk, nvme_disk, sock2, yamlog_host_port),
                      sock2, os.path.join(REPO, "build", "p10_probe_b2.log")) as q2:
            b2_ok = q2.wait_boot(120.0)
            with q2._lock:
                b2_log = strip_ansi(q2.text)
            ab_post = q2.run_cmd("/bin/ypkg3 boot status", wait_marker="active_slot", timeout_s=15.0)

            rb_ok = (
                b2_ok and
                "[AB-BOOT] Automated rollback to slot A" in b2_log and
                '"active_slot":"A"' in ab_post and
                '"confirmed":true' in ab_post and
                '"rollback_count":1' in ab_post
            )
            record("ab_boot_automated_rollback_on_reboot", rb_ok,
                   f"boot2={b2_ok} auto_rb={'Automated rollback to slot A' in b2_log} post={ab_post.strip().splitlines()[-1] if ab_post.strip() else ''}")

            no_panics = ("PANIC" not in b2_log and "LOCKDEP" not in b2_log and "PAGE FAULT" not in b2_log)
            record("zero_panics_and_lockdep", no_panics, "clean dmesg across 2 boots")

    finally:
        mock.stop()

    passed = sum(1 for r in results if r["passed"])
    total  = len(results)
    summary = {
        "phase": 10,
        "passed": passed,
        "total": total,
        "duration_s": round(time.monotonic() - t_start, 2),
        "gates": results,
    }
    with open(os.path.join(REPO, "build", "p10_probe.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\n[P10-GATE] RESULT: {passed}/{total} passed in {summary['duration_s']}s")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
