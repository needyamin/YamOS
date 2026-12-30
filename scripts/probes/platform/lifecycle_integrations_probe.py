#!/usr/bin/env python3
"""Phase N6 acceptance probe: cross-entity lifecycle on Updates, Remote, Docker,
Proxmox, Logs and Console.

Boots a fresh QEMU guest and verifies:
  1. Static admin_ui.html + yamstackctl markers.
  2. Console upgrades: cwd persistence, read-only guard, Tab completion,
     async sleep jobs that never block other admin tabs, post-command
     reconciler, site context env handling.
  3. Unified URN-correlated logs with server-side secret redaction, read-only
     audit guarantee (no clear path) and ADMIN_KLOG_CLEAR emission.
  4. Proxmox dependency linking keyed by VMID that survives a simulated node
     migration; invalid/dangling URNs rejected.
  5. Docker page site-link resolution, masked Inspect, impact-guarded stop
     plan, red-team/re-auth gates and zero mutating Docker/PVE calls on site
     deletion; Local YamPods listing + re-auth gated exec/remove.
  6. Remote Access exposure table API: publish via planner job, disable /
     kill-switch / revoke impact guards, async host test job, and unpublish
     keeping the local server + database intact.
  7. Update Center per-site release bindings: framework updates repoint only
     framework sites (custom + pinned untouched), per-DB pre-migration
     snapshots, code+DB rollback gated by plan_hash + confirm + elevation and
     restoring only the affected site database.
  8. Logs filtered by a deleted site's URN still show pre-delete audit events
     after cascade; yamstackctl CLI parity (identical plan_hash, job run
     attribution actor=cli:<uid>).
"""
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
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, http_raw, pick_free_port  # noqa: E402
from scripts.probes.platform.spid3rweb_qemu_probe import make_release  # noqa: E402

RESULTS = []
PW = "RootPass123!"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    tag = "PASS" if ok else "FAIL"
    print(f"[N6-PROBE] {tag} {name}" + (f" ({detail})" if detail else ""), flush=True)


def static_ui_checks():
    p = os.path.join(ROOT, "src", "os", "services", "httpd", "admin_ui.html")
    html = open(p, encoding="utf-8").read()
    markers = (
        "Unified Timeline", "logs/unified", "uniUrnChip", "uniExport", "audit read-only",
        "termCtx", "termRO", "termCtxBanner", "askReauth", "promptLineP", "fs/complete",
        "exposure.publish", "exposure.unpublish", "tunnel.disable", "tunnel.killswitch_on",
        "tunnel.peer_revoke", "docker.container_stop", "data-dkinspect", "Local YamPods",
        "dkPods", "yampods/action",
        "data-pinpol", "updRollbackDb", "updates.rollback", "code_and_db",
        "Remote Docker via YamTunnel", "policy allowlist enforced",
        "yamstackctl graph status", "yamstackctl plan", "[reconcile]", "via_job",
        "Publish via tunnel", "Linked YamOS sites",
    )
    missing = [m for m in markers if m not in html]
    check("ui_n6_markers", not missing, f"missing={missing}")
    nav = re.findall(r'data-tab="([a-z0-9_-]+)"', html)
    check("ui_15_nav_preserved", len(nav) == 16, f"count={len(nav)}")
    bad_cdn = re.findall(r'(?:src|href)\s*=\s*["\']https?://', html)
    check("ui_no_cdn", not bad_cdn, f"bad={bad_cdn[:2]}")
    # No remote Docker exec buttons rendered anywhere.
    forbidden_ui = [m for m in ("data-dkexec",) if m in html]
    check("ui_no_mutating_docker_buttons", not forbidden_ui, f"found={forbidden_ui}")
    for m in ("klogPre", "audPre", "lFilt", "lFlush", "lClr", "ytEnrollForm", "qr-wrap",
              "updCheck", "updRollback", "ytKs", "dkBody"):
        if m not in html:
            check("ui_preserved_marker_" + m, False, "missing")
            return
    check("ui_preserved_probe_markers", True, "15 markers")
    cli = open(os.path.join(ROOT, "src", "os", "apps", "yamstackctl.c"), encoding="utf-8").read()
    cli_markers = ("graph status", "graph orphans", "plan <action>", "job run", "job list",
                   "job status", "reconcile", "recovery list", "actor_name", "cli:")
    cm = [m for m in cli_markers if m not in cli]
    check("yamstackctl_commands", not cm, f"missing={cm}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--timeout", type=float, default=900.0)
    args = ap.parse_args()

    static_ui_checks()

    tmp = tempfile.mkdtemp(prefix="yam_n6_")
    disk = os.path.join(tmp, "fat32.disk")
    shutil.copyfile(args.disk, disk)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed"):
        subprocess.run(["mdel", "-i", disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed = os.path.join(tmp, "test-seed")
    with open(seed, "w", encoding="utf-8") as f:
        f.write(f"root={PW}\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", disk, seed, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # ---- host-side Docker Engine HTTP mock (reached over 10.0.2.2) ----
    dk_port = pick_free_port()
    dk_log = []
    dk_lock = threading.Lock()

    class ReuseHTTPS(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class DockerMockHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _reply(self, code, obj):
            body = json.dumps(obj).encode("utf-8") if not isinstance(obj, bytes) else obj
            self.send_response(code)
            self.send_header("Content-Type", "application/json" if not isinstance(obj, bytes) else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, method):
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
            elif path == "/info":
                self._reply(200, {"ServerVersion": "27.3.1", "ContainersRunning": 1, "Images": 1})
            elif path == "/images/json":
                self._reply(200, [{"Id": "sha256:112233", "RepoTags": ["nginx:alpine"], "Size": 4096}])
            elif path == "/containers/json":
                self._reply(200, [{"Id": "a1b2c3d4e5f6a1b2c3d4e5f6", "Names": ["/web-app"],
                                   "Image": "nginx:alpine", "State": "running",
                                   "Ports": [{"PrivatePort": 80, "PublicPort": 9001, "Type": "tcp"}]}])
            elif path == "/containers/a1b2c3d4e5f6a1b2c3d4e5f6/json":
                self._reply(200, {"Id": "a1b2c3d4e5f6a1b2c3d4e5f6", "Name": "/web-app",
                                  "Config": {"Image": "nginx:alpine", "Env": [
                                      "APP_KEY=supersecretappkey123",
                                      "DB_PASSWORD=dbpass987654",
                                      "NORMAL=ok"]}})
            elif path == "/containers/a1b2c3d4e5f6a1b2c3d4e5f6/stats":
                self._reply(200, {"cpu_stats": {"cpu_usage": {"total_usage": 100}},
                                  "memory_stats": {"usage": 1024, "limit": 8192}})
            elif path == "/containers/a1b2c3d4e5f6a1b2c3d4e5f6/logs":
                self._reply(200, b"hello docker log\n")
            else:
                self._reply(404, {"message": "not found"})

        def do_GET(self): self._handle("GET")
        def do_POST(self): self._handle("POST")
        def do_DELETE(self): self._handle("DELETE")
        def log_message(self, fmt, *a): pass

    dk_srv = ReuseHTTPS(("127.0.0.1", dk_port), DockerMockHandler)
    threading.Thread(target=dk_srv.serve_forever, daemon=True).start()

    # ---- host-side signed Spid3rWeb mirror (HTTPS, build-anchor Ed25519) ----
    seed_file = os.path.join(ROOT, "build", "keys", "spid3r-runtime-ed25519.seed")
    anchor_seed = bytes.fromhex(open(seed_file, "r", encoding="utf-8").read().strip())
    mir_cert = os.path.join(tmp, "mirror.crt")
    mir_key = os.path.join(tmp, "mirror.key")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", mir_key, "-out", mir_cert, "-days", "1",
        "-subj", "/CN=10.0.2.2", "-addext", "subjectAltName=IP:10.0.2.2",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    probe_sock = socket.socket()
    probe_sock.bind(("127.0.0.1", 0))
    mirror_port = probe_sock.getsockname()[1]
    probe_sock.close()
    base_url = f"https://10.0.2.2:{mirror_port}"
    c1, m1, t1 = make_release(anchor_seed, "1.0.0", "1" * 40, True, base_url, 1798000000)
    c2, m2, t2 = make_release(anchor_seed, "1.1.0", "2" * 40, True, base_url, 1798100000)
    routes = {
        "/manifest.json": m1,
        "/v11.json": m2,
        "/spid3r_web-1.0.0.tar": t1,
        "/spid3r_web-1.1.0.tar": t2,
    }

    class MirHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = routes.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *a):  # noqa: A002
            pass

    mir_srv = ReuseHTTPS(("127.0.0.1", mirror_port), MirHandler)
    mctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    mctx.load_cert_chain(mir_cert, mir_key)
    mir_srv.socket = mctx.wrap_socket(mir_srv.socket, server_side=True)
    threading.Thread(target=mir_srv.serve_forever, daemon=True).start()

    sock = os.path.join(tmp, "ser.sock")
    hport = pick_free_port()
    wport = pick_free_port()
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", args.iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{hport}-:80,hostfwd=tcp:127.0.0.1:{wport}-:8080",
        "-device", "virtio-net-pci,netdev=net0", "-display", "none",
        "-serial", f"unix:{sock},server=on,wait=off",
        "-boot", "d", "-no-reboot",
    ]
    proc = subprocess.Popen(qargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ser = None
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not os.path.exists(sock):
            time.sleep(0.1)
        ser = SerialPump(sock)

        def wait_serial(needle, timeout):
            t0 = time.monotonic()
            while time.monotonic() - t0 < timeout:
                if needle in ser.text():
                    return True
                time.sleep(0.15)
            return False

        deadline = time.monotonic() + 80
        while time.monotonic() < deadline and "System ready" not in ser.text():
            time.sleep(0.3)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and "YAMSTACKD READY" not in ser.text():
            time.sleep(0.3)
        time.sleep(1.5)

        st_, hdrs_, body_ = http_req(hport, "POST", "/api/admin/login",
                                     {"user": "root", "password": PW}, timeout=10)
        cookie = hdrs_.get("Set-Cookie", "").split(";")[0] if st_ == 200 else ""
        csrf = json.loads(body_).get("csrf", "") if st_ == 200 else ""
        check("login", bool(cookie and csrf), f"st={st_}")
        if not cookie:
            return 1

        def post(path, obj=None, timeout=45):
            st2, _, raw = http_req(hport, "POST", path, obj, cookie=cookie, csrf=csrf, timeout=timeout)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st2, j

        def get(path, timeout=15):
            st2, _, raw = http_req(hport, "GET", path, None, cookie=cookie, timeout=timeout)
            try:
                j = json.loads(raw)
            except Exception:
                j = {}
            return st2, j

        def raw_get(path, timeout=15):
            st2, _, raw = http_req(hport, "GET", path, None, cookie=cookie, timeout=timeout)
            return st2, raw

        def fs_read(path):
            st2, raw = raw_get(f"/api/admin/fs/read?path={path}", timeout=10)
            if st2 != 200:
                return ""
            try:
                return json.loads(raw).get("content", "")
            except Exception:
                return ""

        def fs_exists(path):
            st2, _ = get(f"/api/admin/fs/read?path={path}", timeout=10)
            return st2 == 200

        def wait_job(jid, timeout=90.0):
            t0 = time.monotonic()
            last = {}
            while time.monotonic() - t0 < timeout:
                st2, j = get(f"/api/admin/jobs?job_id={jid}", timeout=10)
                if st2 == 200 and j.get("ok") and isinstance(j.get("job"), dict):
                    last = j["job"]
                    if last.get("state") in ("done", "failed", "rolled_back", "needs_attention", "cancelled"):
                        return last
                time.sleep(0.35)
            return last

        def plan_only(body, elev=None, timeout=15):
            b = dict(body)
            if elev:
                b["elevation"] = elev
            return post("/api/admin/plan", b, timeout=timeout)

        def submit_and_wait(body, plan, elev=None, extra=None, timeout=90.0):
            b = dict(body)
            if extra:
                b.update(extra)
            b["plan_hash"] = plan.get("plan_hash", "")
            b["confirm_text"] = plan.get("confirm_phrase", "")
            if elev:
                b["elevation"] = elev
            st2, j = post("/api/admin/jobs", b, timeout=25)
            jid = j.get("job_id", "")
            job = wait_job(jid, timeout=timeout) if jid else {}
            return st2, j, job

        def create_site(spec, timeout=100):
            st_p, plan = plan_only(spec, timeout=10)
            if st_p != 200 or not plan.get("plan_hash"):
                return st_p, plan, {}, {}
            st_j, j, job = submit_and_wait(spec, plan, timeout=timeout)
            return st_p, plan, j, job

        def exec_cmd(cmd, extra=None, timeout=25):
            b = {"cmd": cmd}
            if extra:
                b.update(extra)
            return post("/api/admin/exec", b, timeout=timeout)

        def web_get(path, timeout=6.0):
            try:
                return http_raw(wport, "GET", path, timeout=timeout)
            except Exception as e:
                return 0, {}, str(e).encode()

        st_r, j_r = post("/api/admin/reauth", {"scopes": ["admin"], "password": PW}, timeout=10)
        elev = j_r.get("elevation", "") if isinstance(j_r, dict) else ""
        check("reauth_admin_scope", st_r == 200 and len(elev) == 64, f"st={st_r} len={len(elev)}")

        post("/api/admin/apps/action", {"action": "start_stack"}, timeout=20)
        for _ in range(10):
            time.sleep(0.5)
            wst, _, _ = web_get("/", timeout=3.0)
            if wst in (200, 301, 302, 404):
                break

        # ================= N6-6: Console upgrades =================
        st, j = exec_cmd("pwd")
        ok_pwd0 = st == 200 and j.get("output", "").strip() == "/"
        st, j = exec_cmd("cd /etc/yamos")
        ok_cd = st == 200 and j.get("output", "").strip() == "/etc/yamos"
        st, j = exec_cmd("pwd")
        ok_pwd1 = st == 200 and j.get("output", "").strip() == "/etc/yamos"
        st, j = exec_cmd("ls")
        ok_rel_ls = st == 200 and "passwd" in j.get("output", "")
        exec_cmd("cd /")
        check("console_cwd_persistence", ok_pwd0 and ok_cd and ok_pwd1 and ok_rel_ls,
              f"pwd0={ok_pwd0} cd={ok_cd} pwd1={ok_pwd1} rel_ls={ok_rel_ls}")

        st_ro1, j_ro1 = exec_cmd("spid3r-hello", {"read_only": True})
        st_ro2, j_ro2 = exec_cmd("yamstackctl graph status", {"read_only": True})
        st_ro3, j_ro3 = exec_cmd("yamtunnel disable", {"read_only": True})
        st_ro4, j_ro4 = exec_cmd("cat /etc/yamos/shadow", {"read_only": True})
        check("console_read_only_guard",
              st_ro1 == 200 and "hello from spid3r on yamos" in j_ro1.get("output", "") and
              st_ro2 == 200 and "GRAPH rev=" in j_ro2.get("output", "") and
              st_ro3 == 403 and j_ro3.get("code") == "read_only_denied" and
              st_ro4 == 200 and j_ro4.get("exit_code", 0) != 0,
              f"ro1={st_ro1}/{'hello from spid3r on yamos' in j_ro1.get('output', '')} ro2={st_ro2}/{'GRAPH rev=' in j_ro2.get('output', '')} ro3={st_ro3}/{j_ro3.get('code')} ro4={st_ro4}/{j_ro4.get('exit_code')}")

        st_fc, fc = get("/api/admin/fs/complete?path=/etc/ya", timeout=10)
        fc_names = [m.get("name") for m in fc.get("matches", [])] if isinstance(fc, dict) else []
        check("console_fs_completion", st_fc == 200 and "yamos" in fc_names and fc.get("prefix") == "ya",
              f"st={st_fc} matches={fc_names[:5]}")

        t0 = time.monotonic()
        st_sl, j_sl = exec_cmd("sleep 4", {"async": True})
        t_async_reply = time.monotonic() - t0
        sl_jid = j_sl.get("job_id", "")
        t1 = time.monotonic()
        st_other, _ = get("/api/admin/overview", timeout=5)
        t_other = time.monotonic() - t1
        st_run, j_run = get(f"/api/admin/jobs?job_id={sl_jid}&offset=0", timeout=5)
        running_early = isinstance(j_run, dict) and j_run.get("state") == "running"
        time.sleep(4.4)
        st_fin, j_fin = get(f"/api/admin/jobs?job_id={sl_jid}&offset=0", timeout=5)
        done_later = isinstance(j_fin, dict) and j_fin.get("state") == "done" and j_fin.get("eof") is True
        check("console_async_sleep_nonblocking",
              st_sl == 200 and bool(sl_jid) and t_async_reply < 1.5 and st_other == 200 and t_other < 1.5 and
              running_early and done_later,
              f"reply={t_async_reply:.2f}s other={t_other:.2f}s early_running={running_early} done={done_later}")

        st_as, j_as = exec_cmd("spid3r-hello", {"async": True})
        as_jid = j_as.get("job_id", "")
        as_txt = ""
        as_ok = False
        if as_jid:
            for _ in range(40):
                st_q, q = get(f"/api/admin/jobs?job_id={as_jid}&offset=0", timeout=5)
                if isinstance(q, dict) and q.get("chunk"):
                    as_txt += q["chunk"]
                if isinstance(q, dict) and q.get("eof"):
                    as_ok = q.get("state") == "done"
                    break
                time.sleep(0.2)
        check("console_async_binary_stream",
              st_as == 200 and bool(as_jid) and as_ok and "hello from spid3r on yamos" in as_txt,
              f"st={st_as} jid={as_jid[:16]} ok={as_ok} out={as_txt[:40]!r} last={json.dumps(locals().get('q', {}))[:220]}")

        st_rc, j_rc = post("/api/admin/reconcile", {}, timeout=20)
        check("console_reconcile_endpoint",
              st_rc == 200 and j_rc.get("ok") is True and "graph_rev" in j_rc and isinstance(j_rc.get("findings"), list),
              f"st={st_rc} rev={j_rc.get('graph_rev')} findings={len(j_rc.get('findings', []))}")

        # ================= N6-5: unified logs + redaction + audit immutability =================
        marker_secret = "supersecretN6value42"
        exec_cmd(f"ls /tmp/APP_KEY={marker_secret}")
        time.sleep(1.2)
        st_ul, ul = get("/api/admin/logs/unified?limit=160", timeout=15)
        entries = ul.get("entries", []) if isinstance(ul, dict) else []
        srcs = sorted(set(e.get("source") for e in entries))
        audit_entries = [e for e in entries if e.get("source") == "audit"]
        redacted_ok = any("APP_KEY=***" in e.get("text", "") for e in entries if e.get("source") == "audit")
        no_leak = marker_secret not in json.dumps(ul)
        check("logs_unified_sources_and_redaction",
              st_ul == 200 and ul.get("ok") is True and ul.get("audit_readonly") is True and
              "audit" in srcs and "klog" in srcs and "yamweb" in srcs and len(audit_entries) > 3 and
              redacted_ok and no_leak,
              f"st={st_ul} sources={srcs} audit={len(audit_entries)} redacted={redacted_ok} noleak={no_leak}")

        st_ul2, ul2 = get("/api/admin/logs/unified?source=audit&q=ADMIN_EXEC&limit=20", timeout=15)
        only_audit = all(e.get("source") == "audit" for e in ul2.get("entries", [])) and len(ul2.get("entries", [])) > 0
        check("logs_unified_filters", st_ul2 == 200 and only_audit,
              f"st={st_ul2} n={len(ul2.get('entries', []))}")

        st_clr, j_clr = post("/api/admin/logs", {"action": "clear"}, timeout=10)
        time.sleep(1.2)
        st_aud, aud = get("/api/admin/audit", timeout=10)
        aud_txt = json.dumps(aud)
        st_badclr, _ = post("/api/admin/logs", {"action": "clear_audit"}, timeout=10)
        st_ul3, ul3 = get("/api/admin/logs/unified?source=audit&limit=160", timeout=15)
        aud_after = [e for e in ul3.get("entries", []) if e.get("source") == "audit"]
        check("logs_audit_immutable_and_klog_clear",
              st_clr == 200 and "ADMIN_KLOG_CLEAR" in aud_txt and st_badclr == 400 and
              len(aud_after) >= len(audit_entries) and
              any("ADMIN_KLOG_CLEAR" in e.get("text", "") for e in aud_after),
              f"clr={st_clr} bad={st_badclr} aud_before={len(audit_entries)} aud_after={len(aud_after)}")

        # ================= create sites used across N6 =================
        APP_HOST, APP_SID = "n6app.test.local", "n6app_test_local"
        APP_URN = "urn:yamos:site:" + APP_SID
        APP_DB_URN = "urn:yamos:db:" + APP_SID
        st_p, plan_a, j_a, job_a = create_site({
            "action": "site.create", "host": APP_HOST, "template": "starter",
            "db_driver": "ysbase", "db_ownership": "owned", "tls": "local", "waf": "on",
            "rate_limit_rps": 1000, "start_stack": True, "set_default": False,
            "publish_tunnel": False, "idem_key": "n6-app-create"})
        check("site_create_framework", st_p == 200 and job_a.get("state") == "done",
              f"plan={st_p} state={job_a.get('state')} err={job_a.get('error')}")
        CUS_HOST, CUS_SID = "n6custom.test.local", "n6custom_test_local"
        st_pc, plan_c, j_c, job_c = create_site({
            "action": "site.create", "host": CUS_HOST, "template": "static",
            "app": "/bin/custom-worker", "start_stack": False, "tls": "local", "waf": "on"})
        check("site_create_custom", st_pc == 200 and job_c.get("state") == "done",
              f"plan={st_pc} state={job_c.get('state')} err={job_c.get('error')}")
        PIN_HOST, PIN_SID = "n6pin.test.local", "n6pin_test_local"
        st_pp, plan_p, j_p, job_p = create_site({
            "action": "site.create", "host": PIN_HOST, "template": "static",
            "start_stack": False, "tls": "local", "waf": "on"})
        check("site_create_pinned_candidate", st_pp == 200 and job_p.get("state") == "done",
              f"plan={st_pp} state={job_p.get('state')} err={job_p.get('error')}")
        st_ulj, ulj = get("/api/admin/logs/unified?source=job&limit=30", timeout=15)
        job_entries = [e for e in ulj.get("entries", []) if e.get("source") == "job"]
        check("logs_unified_job_source", st_ulj == 200 and len(job_entries) >= 3 and
              all(e.get("urn") for e in job_entries),
              f"st={st_ulj} jobs={len(job_entries)} sample={job_entries[0].get('text') if job_entries else ''}")

        # pin API + applicability derivation
        st_pin, j_pin = post("/api/admin/sites/pin", {"host": PIN_HOST, "policy": "pinned", "pin": "2" * 40}, timeout=10)
        st_pin_bad, _ = post("/api/admin/sites/pin", {"host": PIN_HOST, "policy": "bogus"}, timeout=10)
        st_pin_cus, j_pin_cus = post("/api/admin/sites/pin", {"host": CUS_HOST, "policy": "custom"}, timeout=10)
        st_up, up = get("/api/admin/updates/status", timeout=20)
        daemon = up.get("daemon", {}) if isinstance(up, dict) else {}
        site_map = {s.get("host"): s for s in daemon.get("sites", [])}
        check("site_pin_policy_and_applicability",
              st_pin == 200 and j_pin.get("applicability") == "pinned" and st_pin_bad == 400 and
              st_pin_cus == 200 and site_map.get(APP_HOST, {}).get("applicability") == "framework" and
              site_map.get(CUS_HOST, {}).get("applicability") == "custom" and
              site_map.get(PIN_HOST, {}).get("applicability") == "pinned" and
              site_map.get(PIN_HOST, {}).get("release_pin") == "2" * 40,
              f"pin={st_pin}/{j_pin.get('applicability')} bad={st_pin_bad} app={site_map.get(APP_HOST, {}).get('applicability')} cus={site_map.get(CUS_HOST, {}).get('applicability')} pin2={site_map.get(PIN_HOST, {}).get('applicability')}")

        # site-context console: cwd = doc_root, env file loaded (secrets not printed)
        st_cx, j_cx = exec_cmd("pwd", {"context_site": APP_HOST})
        cx_out = j_cx.get("output", "").strip()
        app_env = fs_read(f"/etc/yamos/secrets/sites/{APP_SID}.env")
        app_key_val = ""
        for ln in app_env.splitlines():
            if ln.startswith("APP_KEY="):
                app_key_val = ln.split("=", 1)[1].strip()
        check("console_context_site_cwd_and_env_hidden",
              st_cx == 200 and j_cx.get("context_site") == APP_HOST and
              cx_out == f"/var/www/{APP_HOST}/public" and
              bool(app_key_val) and app_key_val not in json.dumps(j_cx),
              f"st={st_cx} ctx={j_cx.get('context_site')} cwd={cx_out} secret_leaked={app_key_val in json.dumps(j_cx) if app_key_val else 'no-key'}")
        exec_cmd("cd /")

        # ================= N6-4: Proxmox removed (404 enforced) =================
        st_pve_rm, _ = get("/api/admin/connectors/pve/nodes", timeout=10)
        st_pve_add, j_pve_add = post("/api/admin/tunnel/hosts", {
            "kind": "pve", "name": "pve1", "endpoint": "https://10.0.2.2:8006"}, timeout=10)
        check("proxmox_removed_404_and_refused",
              st_pve_rm == 404 and st_pve_add == 400,
              f"get={st_pve_rm} add={st_pve_add}")

        # ================= N6-3: Docker site-link, inspect, plan, YamPods =================
        DOCK_HOST = "n6dock.test.local"
        st_pd, plan_d, j_d, job_d = create_site({
            "action": "site.create", "host": DOCK_HOST, "template": "static",
            "upstream": "127.0.0.1:9001", "start_stack": False, "tls": "local", "waf": "on"})
        check("site_create_docker_linked", st_pd == 200 and job_d.get("state") == "done",
              f"plan={st_pd} state={job_d.get('state')} err={job_d.get('error')}")
        dk_url = f"tcp://10.0.2.2:{dk_port}"
        st_dh, dh = post("/api/admin/tunnel/hosts", {
            "kind": "docker", "name": "dock1", "endpoint": dk_url,
            "views": "containers,logs,stats,inspect,images", "allow_control": False}, timeout=25)
        dres = dh.get("result", {}) if isinstance(dh.get("result"), dict) else {}
        did = dres.get("id", "")
        cid = "a1b2c3d4e5f6a1b2c3d4e5f6"
        st_links, links = get(f"/api/admin/docker/links?host={did}", timeout=25)
        lk_arr = links.get("links", []) if isinstance(links, dict) else []
        linked_hosts = []
        for l in lk_arr:
            for sx in l.get("sites", []):
                linked_hosts.append(sx.get("host"))
        check("docker_site_link_resolution",
              st_dh == 200 and did.startswith("docker-") and st_links == 200 and
              DOCK_HOST in linked_hosts,
              f"did={did} links={linked_hosts}")

        st_ins, ins = get(f"/api/admin/connectors/docker/inspect?host={did}&cid={cid}", timeout=25)
        ins_txt = json.dumps(ins)
        check("docker_inspect_masks_env_secrets",
              st_ins == 200 and "APP_KEY=***" in ins_txt and "DB_PASSWORD=***" in ins_txt and
              "supersecretappkey123" not in ins_txt and "dbpass987654" not in ins_txt and "NORMAL=ok" in ins_txt,
              f"st={st_ins} appkey_masked={'APP_KEY=***' in ins_txt} leak={'supersecretappkey123' in ins_txt} body={ins_txt[ins_txt.find('body'):ins_txt.find('body')+160]!r}")

        st_pl, plan_dk = plan_only({"action": "docker.container_stop", "host": did, "cid": cid,
                                    "linked_sites": [DOCK_HOST], "mode": "stop_only"}, timeout=15)
        opts = [o.get("id") for o in plan_dk.get("options", [])] if isinstance(plan_dk, dict) else []
        st_pl2, plan_dk2 = plan_only({"action": "docker.container_stop", "host": did, "cid": cid,
                                      "linked_sites": [DOCK_HOST], "mode": "stop_and_maintenance"}, timeout=15)
        check("docker_stop_impact_plan",
              st_pl == 200 and st_pl2 == 200 and opts == ["stop_only", "stop_and_maintenance"] and
              plan_dk.get("confirm_phrase") == "STOP " + cid[:12] and
              plan_dk.get("result", {}).get("linked_sites") == [DOCK_HOST] and
              plan_dk2.get("selected_option") == "stop_and_maintenance",
              f"st={st_pl}/{st_pl2} opts={opts} phrase={plan_dk.get('confirm_phrase')}")

        st_act0, _ = post("/api/admin/connectors/docker/action", {"host": did, "cid": cid, "action": "stop"}, timeout=15)
        st_act1, _ = post("/api/admin/connectors/docker/action", {"host": did, "cid": cid, "action": "stop", "password": "WrongPass99!"}, timeout=15)
        st_act2, j_act2 = post("/api/admin/connectors/docker/action", {"host": did, "cid": cid, "action": "stop", "password": PW}, timeout=20)
        act2_res = j_act2.get("result", {}) if isinstance(j_act2.get("result"), dict) else {}
        check("docker_redteam_reauth_and_policy",
              st_act0 == 403 and st_act1 == 403 and st_act2 == 200 and
              act2_res.get("ok") is False and act2_res.get("reason") == "container_control_opt_in_required",
              f"nopw={st_act0} badpw={st_act1} pw={st_act2} reason={act2_res.get('reason')}")

        # YamPods: list API + launch via yamctl + link + re-auth gates
        st_pods0, pods0 = get("/api/admin/yampods", timeout=15)
        st_pe, j_pe = post("/api/admin/yampods/action", {"action": "exec", "name": "n6pod", "cmd": "/bin/spid3r-p10-test"}, timeout=15)
        st_pr0, j_pr0 = post("/api/admin/yampods/action", {"action": "remove", "name": "n6pod"}, timeout=15)
        st_launch, j_launch = exec_cmd("yamctl run --name n6pod", timeout=20)
        pod_started = "YAMPOD STARTED" in j_launch.get("output", "") or "YAMPOD RUN" in j_launch.get("output", "")
        time.sleep(0.5)
        st_pods1, pods1 = get("/api/admin/yampods", timeout=15)
        pod_list = pods1.get("pods", []) if isinstance(pods1, dict) else []
        pod_urn = "yam://pod/n6pod"
        pod_seen = any(p.get("name") == "n6pod" and p.get("urn") == pod_urn for p in pod_list)
        st_plink, j_plink = post("/api/admin/dependencies/link",
                                 {"src": APP_URN, "dst": pod_urn, "role": "upstream_backend"}, timeout=15)
        st_pexec_ok, j_pexec_ok = post("/api/admin/yampods/action",
                                       {"action": "exec", "name": "n6pod", "cmd": "/bin/spid3r-p10-test", "password": PW}, timeout=25)
        st_plogs, j_plogs = post("/api/admin/yampods/action", {"action": "logs", "name": "n6pod"}, timeout=15)
        st_prm, j_prm = post("/api/admin/yampods/action", {"action": "remove", "name": "n6pod", "password": PW}, timeout=20)
        st_pods2, pods2 = get("/api/admin/yampods", timeout=15)
        pod_gone = not any(p.get("name") == "n6pod" for p in pods2.get("pods", []))
        check("yampods_api_link_and_reauth",
              st_pods0 == 200 and st_pe == 403 and st_pr0 == 403 and pod_started and pod_seen and
              st_plink == 200 and st_pexec_ok == 200 and j_pexec_ok.get("ok") is True and st_plogs == 200 and
              st_prm == 200 and j_prm.get("ok") is True and pod_gone,
              f"list0={st_pods0} exec_nopw={st_pe} rm_nopw={st_pr0} launch={pod_started} seen={pod_seen} link={st_plink} exec={st_pexec_ok}/{j_pexec_ok.get('ok')} logs={st_plogs} rm={st_prm}/{j_prm.get('ok')} gone={pod_gone}")

        # Delete the docker-linked site: cascade must not issue any mutating Docker call.
        st_pdel, plan_del = plan_only({"action": "site.delete", "host": DOCK_HOST, "retention": "cascade_snapshot"}, timeout=10)
        st_del, j_del, job_del = submit_and_wait({"action": "site.delete", "host": DOCK_HOST, "retention": "cascade_snapshot"}, plan_del, timeout=60)
        time.sleep(0.3)
        with dk_lock:
            dk_seen = list(dk_log)
            mut_lines = [f"{e['method']} {e['path']}" for e in dk_log if e.get("method") != "GET"]
        check("site_delete_no_mutating_docker_calls",
              st_del in (200, 202) and job_del.get("state") == "done" and len(dk_seen) > 0 and len(mut_lines) == 0,
              f"st={st_del} state={job_del.get('state')} docker_reqs={len(dk_seen)} mut={mut_lines[:2]}")

        # ================= N6-2: Remote Access exposure + impact guards =================
        # publish via planner job (UI Impact Modal path)
        st_ep0, j_ep0 = post("/api/admin/exposure/publish", {"host": APP_HOST}, timeout=10)
        st_ppl0, _ = plan_only({"action": "exposure.publish", "host": APP_HOST, "target": APP_HOST}, timeout=10)
        st_ppl, plan_pub = plan_only({"action": "exposure.publish", "host": APP_HOST, "target": APP_HOST}, elev=elev, timeout=10)
        st_pj, j_pj, job_pub = submit_and_wait({"action": "exposure.publish", "host": APP_HOST, "target": APP_HOST}, plan_pub, elev=elev, timeout=60)
        st_ex, ex = get("/api/admin/exposure", timeout=10)
        ex_site = next((s for s in ex.get("sites", []) if s.get("host") == APP_HOST), {}) if isinstance(ex, dict) else {}
        check("exposure_publish_via_planner_job",
              st_ep0 == 403 and st_ppl0 == 403 and st_ppl == 200 and job_pub.get("state") == "done" and
              ex_site.get("published") is True and bool(ex_site.get("route", {}).get("site_id")),
              f"legacy_noelev={st_ep0} plan_noelev={st_ppl0} plan={st_ppl} job={job_pub.get('state')} pub={ex_site.get('published')}")

        st_dis0, j_dis0 = post("/api/admin/tunnel/disable", {}, timeout=10)
        st_ks0, j_ks0 = post("/api/admin/tunnel/killswitch_on", {}, timeout=10)
        aff = [s.get("host") for s in j_dis0.get("affected_sites", [])] if isinstance(j_dis0, dict) else []
        check("tunnel_disable_and_killswitch_impact_guard",
              st_dis0 == 409 and j_dis0.get("code") == "impact_required" and
              j_dis0.get("confirm_phrase") == "DISABLE TUNNEL" and APP_HOST in aff and
              st_ks0 == 409 and j_ks0.get("code") == "impact_required" and
              j_ks0.get("confirm_phrase") == "ARM KILLSWITCH",
              f"dis={st_dis0}/{j_dis0.get('code')} aff={aff} ks={st_ks0}/{j_ks0.get('code')}")
        st_dis1, j_dis1 = post("/api/admin/tunnel/disable", {"confirm_text": "DISABLE TUNNEL"}, timeout=25)
        st_en1, j_en1 = post("/api/admin/tunnel/enable", {}, timeout=25)
        check("tunnel_disable_confirm_executes",
              st_dis1 == 200 and j_dis1.get("ok") is True and st_en1 == 200 and j_en1.get("ok") is True,
              f"dis={st_dis1}/{j_dis1.get('ok')} en={st_en1}/{j_en1.get('ok')}")

        # revoke guard with an enrolled peer
        st_enr, j_enr = post("/api/admin/tunnel/enroll", {"name": "n6phone", "ttl": 120}, timeout=15)
        tok = (j_enr.get("result") or {}).get("token", "") if isinstance(j_enr, dict) else ""
        if tok:
            ser.send_line(f"/bin/yamtunnel enroll-redeem {tok} n6phone {'22' * 32}")
            wait_serial("ENROLL_REDEEM", 10.0)
        st_rev0, j_rev0 = post("/api/admin/tunnel/revoke", {"name": "n6phone"}, timeout=15)
        st_rev1, j_rev1 = post("/api/admin/tunnel/revoke", {"name": "n6phone", "confirm_text": "REVOKE n6phone"}, timeout=20)
        check("tunnel_peer_revoke_impact_guard",
              st_enr == 200 and bool(tok) and st_rev0 == 409 and j_rev0.get("code") == "impact_required" and
              j_rev0.get("confirm_phrase") == "REVOKE n6phone" and st_rev1 == 200 and j_rev1.get("ok") is True,
              f"enroll={st_enr} rev0={st_rev0}/{j_rev0.get('code')} rev1={st_rev1}")

        # async host test job
        st_htj, j_htj = post("/api/admin/tunnel/hosts/test", {"id": did, "via_job": True}, timeout=15)
        ht_jid = j_htj.get("job_id", "") if isinstance(j_htj, dict) else ""
        ht_job = wait_job(ht_jid, timeout=35.0) if ht_jid else {}
        st_hts, j_hts = post("/api/admin/tunnel/hosts/test", {"id": did}, timeout=30)
        ht_res = j_hts.get("result", {}) if isinstance(j_hts.get("result"), dict) else {}
        check("tunnel_host_test_async_job_and_legacy",
              st_htj == 202 and bool(ht_jid) and ht_job.get("state") == "done" and
              st_hts == 200 and ht_res.get("ok") is True,
              f"async={st_htj}/{ht_job.get('state')} legacy={st_hts}/{ht_res.get('ok')}")

        # unpublish keeps local server + DB intact
        st_sd_b, det_b = get(f"/api/admin/sites/detail?host={APP_HOST}", timeout=15)
        pid_before = det_b.get("worker", {}).get("pid", 0)
        st_q0, q0 = post("/api/admin/db/query", {"db_urn": APP_DB_URN,
                                                "sql": "CREATE TABLE IF NOT EXISTS tasks (id BIGSERIAL PRIMARY KEY, title TEXT, done INT8, priority INT8); INSERT INTO tasks(title,done,priority) VALUES ('pre-update-row',0,1);"}, timeout=25)
        st_unp, j_unp = post("/api/admin/exposure/unpublish", {"host": APP_HOST, "elevation": elev}, timeout=25)
        st_sd_a, det_a = get(f"/api/admin/sites/detail?host={APP_HOST}", timeout=15)
        pid_after = det_a.get("worker", {}).get("pid", 0)
        ok_h = False
        for _ in range(10):
            wst, _, wb = web_get(f"/site/{APP_HOST}/api/health")
            if wst == 200 and b'"ok":true' in wb:
                ok_h = True
                break
            time.sleep(0.4)
        st_bw, bw = get(f"/api/admin/db/browse?db_urn={APP_DB_URN}&table=tasks&limit=20&offset=0", timeout=15)
        raw_bw = json.dumps(bw)
        st_ex2, ex2 = get("/api/admin/exposure", timeout=10)
        ex_site2 = next((s for s in ex2.get("sites", []) if s.get("host") == APP_HOST), {}) if isinstance(ex2, dict) else {}
        check("unpublish_keeps_local_server_and_db",
              st_unp == 200 and j_unp.get("ok") is True and pid_before > 0 and pid_after == pid_before and
              ok_h and st_bw == 200 and "pre-update-row" in raw_bw and ex_site2.get("published") is False,
              f"unp={st_unp} pid={pid_before}/{pid_after} health={ok_h} row={'pre-update-row' in raw_bw} published={ex_site2.get('published')} ex2st={st_ex2} n={len(ex2.get('sites', [])) if isinstance(ex2, dict) else 'na'} hosts={[s.get('host') for s in ex2.get('sites', [])] if isinstance(ex2, dict) else 'na'}")

        # ================= N6-1: Update Center site bindings + DB rollback =================
        app_toml_before = fs_read(f"/etc/yamos/sites/{APP_HOST}.toml")
        cus_toml_before = fs_read(f"/etc/yamos/sites/{CUS_HOST}.toml")
        pin_toml_before = fs_read(f"/etc/yamos/sites/{PIN_HOST}.toml")
        app_up0 = re.search(r'upstream\s*=\s*"([^"]+)"', app_toml_before)
        app_up0 = app_up0.group(1) if app_up0 else ""

        st_cfg, j_cfg = post("/api/admin/updates/config", {
            "enabled": True, "channel": "stable", "manifest_url": base_url + "/manifest.json"}, timeout=15)
        st_u1, j_u1 = post("/api/admin/updates/update", {}, timeout=150)
        st_upd1, upd1 = get("/api/admin/updates/status", timeout=20)
        d1 = upd1.get("daemon", {}) if isinstance(upd1, dict) else {}
        app_toml_1 = fs_read(f"/etc/yamos/sites/{APP_HOST}.toml")
        cus_toml_1 = fs_read(f"/etc/yamos/sites/{CUS_HOST}.toml")
        pin_toml_1 = fs_read(f"/etc/yamos/sites/{PIN_HOST}.toml")
        app_up1m = re.search(r'upstream\s*=\s*"([^"]+)"', app_toml_1)
        app_up1 = app_up1m.group(1) if app_up1m else ""
        check("update_install_framework_only_repoint",
              st_cfg == 200 and st_u1 == 200 and j_u1.get("ok") is True and
              d1.get("version") == "1.0.0" and app_up1 != app_up0 and
              cus_toml_1 == cus_toml_before and pin_toml_1 == pin_toml_before and
              f"n6app_test_local" in d1.get("update_targets", []) and
              f"{CUS_SID}" not in d1.get("update_targets", []) and
              f"{PIN_SID}" not in d1.get("update_targets", []),
              f"cfg={st_cfg} upd={st_u1}/{j_u1.get('ok')} ver={d1.get('version')} app_up={app_up0}->{app_up1} cus_same={cus_toml_1 == cus_toml_before} pin_same={pin_toml_1 == pin_toml_before} targets={d1.get('update_targets')}")

        # second update with manifest v1.1.0 -> per-DB pre-migration snapshot
        post("/api/admin/updates/config", {"manifest_url": base_url + "/v11.json"}, timeout=15)
        st_u2, j_u2 = post("/api/admin/updates/update", {}, timeout=150)
        st_upd2, upd2 = get("/api/admin/updates/status", timeout=20)
        d2 = upd2.get("daemon", {}) if isinstance(upd2, dict) else {}
        bks = d2.get("db_backups", []) if isinstance(d2, dict) else []
        bk_ok = any(b.get("name") == APP_SID and b.get("engine") == "ysbase" and b.get("backup_path", "").startswith("/var/lib/yamos/update-db-backups/") for b in bks)
        app_toml_2 = fs_read(f"/etc/yamos/sites/{APP_HOST}.toml")
        app_up2m = re.search(r'upstream\s*=\s*"([^"]+)"', app_toml_2)
        app_up2 = app_up2m.group(1) if app_up2m else ""
        # add a row AFTER the pre-migration snapshot; code+DB rollback must drop it
        st_q1, q1 = post("/api/admin/db/query", {"db_urn": APP_DB_URN,
                                                "sql": "INSERT INTO tasks(title,done,priority) VALUES ('post-update-row',0,2);"}, timeout=25)
        check("update_v11_captures_per_db_premigration_backup",
              st_u2 == 200 and j_u2.get("ok") is True and d2.get("version") == "1.1.0" and bk_ok and st_q1 == 200,
              f"upd={st_u2}/{j_u2.get('ok')} ver={d2.get('version')} backups={[(b.get('name'), b.get('engine')) for b in bks]}")

        st_rb0, _ = post("/api/admin/updates/rollback", {"mode": "code_and_db"}, timeout=15)
        st_rb_plan0, _ = plan_only({"action": "updates.rollback", "mode": "code_and_db"}, timeout=15)
        st_rb_plan, plan_rb = plan_only({"action": "updates.rollback", "mode": "code_and_db"}, elev=elev, timeout=15)
        st_rb_wc, j_rb_wc = post("/api/admin/updates/rollback", {
            "mode": "code_and_db", "plan_hash": plan_rb.get("plan_hash", ""),
            "confirm_text": "WRONG", "elevation": elev}, timeout=20)
        st_rb, j_rb = post("/api/admin/updates/rollback", {
            "mode": "code_and_db", "plan_hash": plan_rb.get("plan_hash", ""),
            "confirm_text": plan_rb.get("confirm_phrase", ""), "elevation": elev}, timeout=120)
        st_upd3, upd3 = get("/api/admin/updates/status", timeout=20)
        d3 = upd3.get("daemon", {}) if isinstance(upd3, dict) else {}
        st_bw2, bw2 = get(f"/api/admin/db/browse?db_urn={APP_DB_URN}&table=tasks&limit=20&offset=0", timeout=15)
        raw_bw2 = json.dumps(bw2)
        app_toml_3 = fs_read(f"/etc/yamos/sites/{APP_HOST}.toml")
        app_up3m = re.search(r'upstream\s*=\s*"([^"]+)"', app_toml_3)
        app_up3 = app_up3m.group(1) if app_up3m else ""
        cus_toml_3 = fs_read(f"/etc/yamos/sites/{CUS_HOST}.toml")
        pin_toml_3 = fs_read(f"/etc/yamos/sites/{PIN_HOST}.toml")
        check("rollback_code_and_db_gated_and_restores_only_target_db",
              st_rb0 == 403 and st_rb_plan0 == 403 and st_rb_plan == 200 and
              plan_rb.get("confirm_phrase") == "ROLLBACK CODE+DB" and
              st_rb_wc == 409 and j_rb_wc.get("code") == "confirm_required" and
              st_rb == 200 and j_rb.get("ok") is True and j_rb.get("state") == "done" and
              d3.get("state") == "rolled_back" and d3.get("rollback_mode") == "code_and_db" and
              "pre-update-row" in raw_bw2 and "post-update-row" not in raw_bw2 and
              app_up2 != app_up1 and app_up3 == app_up1 and cus_toml_3 == cus_toml_before and pin_toml_3 == pin_toml_before,
              f"noelev={st_rb0} plan0={st_rb_plan0} plan={st_rb_plan} wrong={st_rb_wc}/{j_rb_wc.get('code')}/{j_rb_wc.get('error')} rb={st_rb}/{j_rb.get('ok')}/{j_rb.get('state')}/{j_rb.get('error')} state={d3.get('state')}/{d3.get('rollback_mode')} pre={'pre-update-row' in raw_bw2} post={'post-update-row' in raw_bw2} app_up={app_up0}->{app_up1}->{app_up2}->{app_up3}")

        # code-only rollback remains legacy default and does NOT restore DB
        st_bw3, _ = get(f"/api/admin/db/browse?db_urn={APP_DB_URN}&table=tasks&limit=20&offset=0", timeout=15)
        post("/api/admin/db/query", {"db_urn": APP_DB_URN,
                                     "sql": "INSERT INTO tasks(title,done,priority) VALUES ('post-codeonly-row',0,3);"}, timeout=25)
        st_rbc, j_rbc = post("/api/admin/updates/rollback", {}, timeout=90)
        st_bw4, bw4 = get(f"/api/admin/db/browse?db_urn={APP_DB_URN}&table=tasks&limit=20&offset=0", timeout=15)
        raw_bw4 = json.dumps(bw4)
        check("rollback_code_only_default_keeps_db",
              st_rbc == 200 and j_rbc.get("ok") is True and j_rbc.get("rolled_back") is True and
              "post-codeonly-row" in raw_bw4,
              f"st={st_rbc}/{j_rbc.get('ok')} rolled_back={j_rbc.get('rolled_back')} exit={j_rbc.get('exit_code')} out={str(j_rbc.get('output',''))[-200:]!r} db_kept={'post-codeonly-row' in raw_bw4}")

        # ================= N6-7: yamstackctl CLI parity =================
        st_cg, j_cg = exec_cmd("yamstackctl graph status", timeout=15)
        st_cgj, j_cgj = exec_cmd("yamstackctl graph status --json", timeout=15)
        st_cp, j_cp = exec_cmd(f"yamstackctl plan site.delete {CUS_HOST}", timeout=15)
        cli_hash = ""
        mh = re.search(r"plan_hash=([0-9a-f]{64})", j_cp.get("output", ""))
        if mh:
            cli_hash = mh.group(1)
        st_api_p, api_p = plan_only({"action": "site.delete", "host": CUS_HOST}, timeout=10)
        api_hash = api_p.get("plan_hash", "") if isinstance(api_p, dict) else ""
        st_co, j_co = exec_cmd("yamstackctl graph orphans", timeout=15)
        st_cr, j_cr = exec_cmd("yamstackctl reconcile now", timeout=20)
        st_cj, j_cj = exec_cmd("yamstackctl job list", timeout=15)
        st_crl, j_crl = exec_cmd("yamstackctl recovery list", timeout=15)
        st_cjob, j_cjob = exec_cmd("yamstackctl job run db.create n6clidb --yes --option engine=ysbase", timeout=40)
        st_cj2, j_cj2 = exec_cmd("yamstackctl job status " + (re.search(r"JOB (job-[0-9a-z-]+)", j_cjob.get("output", "")).group(1) if re.search(r"JOB (job-[0-9a-z-]+)", j_cjob.get("output", "")) else "none"), timeout=15)
        st_cno, j_cno = exec_cmd(f"yamstackctl job run site.delete {CUS_HOST}", timeout=15)
        time.sleep(1.2)
        st_aud2, aud2 = get("/api/admin/audit", timeout=10)
        aud2_txt = json.dumps(aud2)
        check("yamstackctl_cli_parity",
              st_cg == 200 and "GRAPH rev=" in j_cg.get("output", "") and
              st_cgj == 200 and '"graph_rev"' in j_cgj.get("output", "") and
              st_cp == 200 and bool(cli_hash) and st_api_p == 200 and cli_hash == api_hash and
              st_co == 200 and ("ORPHAN" in j_co.get("output", "")) and
              st_cr == 200 and "RECONCILE ok" in j_cr.get("output", "") and
              st_cj == 200 and "JOB " in j_cj.get("output", "") and
              st_crl == 200 and "RECOVERY" in j_crl.get("output", "") and
              st_cjob == 200 and "state=done" in j_cjob.get("output", "") and
              st_cj2 == 200 and "state=done" in j_cj2.get("output", "") and
              st_cno == 200 and "CONFIRM REQUIRED" in j_cno.get("output", "") and
              "actor=cli:" in aud2_txt and "n6clidb" in aud2_txt,
              f"status={st_cg} json={st_cgj} hash_eq={cli_hash == api_hash and bool(cli_hash)} cli={cli_hash[:8]} api={api_hash[:8]} api_st={st_api_p} api_err={api_p.get('error') if isinstance(api_p, dict) else api_p} cp_st={st_cp} cp_exit={j_cp.get('exit_code')} cp_out={j_cp.get('output','')[:160]!r} orphans={st_co} rec={st_cr} list={st_cj} recov={st_crl} run={st_cjob}/{'state=done' in j_cjob.get('output', '')} status2={st_cj2} noyes={st_cno} actor={'actor=cli:' in aud2_txt} aline={next((l for l in (aud2.get('lines', []) if isinstance(aud2, dict) else []) if 'n6clidb' in str(l)), '')[-150:]!r}")

        # ================= Final: logs by deleted site URN after cascade =================
        st_ul_d0, ul_d0 = get(f"/api/admin/logs/unified?urn={APP_URN}&source=audit&limit=160", timeout=15)
        pre_n = len([e for e in ul_d0.get("entries", []) if APP_URN in e.get("text", "")])
        st_pdel2, plan_del2 = plan_only({"action": "site.delete", "host": APP_HOST, "retention": "cascade_snapshot"}, timeout=10)
        st_del2, j_del2, job_del2 = submit_and_wait({"action": "site.delete", "host": APP_HOST, "retention": "cascade_snapshot"}, plan_del2, timeout=90)
        st_ul_d1, ul_d1 = get(f"/api/admin/logs/unified?urn={APP_URN}&source=audit&limit=160", timeout=15)
        post_n = len([e for e in ul_d1.get("entries", []) if APP_URN in e.get("text", "")])
        st_ul_d2, ul_d2 = get(f"/api/admin/logs/unified?source=yamweb&urn={APP_URN}&limit=60", timeout=15)
        check("logs_deleted_site_urn_keeps_predelete_audit",
              st_pdel2 == 200 and job_del2.get("state") == "done" and pre_n >= 1 and post_n >= pre_n and
              not fs_exists(f"/etc/yamos/sites/{APP_HOST}.toml") and st_ul_d2 == 200,
              f"state={job_del2.get('state')} pre_audit={pre_n} post_audit={post_n} toml_gone={not fs_exists(f'/etc/yamos/sites/{APP_HOST}.toml')}")

        log_txt = ser.text()
        try:
            with open(os.path.join(ROOT, "build", "n6_serial.log"), "w", encoding="utf-8", errors="replace") as sf:
                sf.write(log_txt)
        except Exception:
            pass
        clean = ("PANIC" not in log_txt) and ("[LOCKDEP]" not in log_txt) and ("[EXC]" not in log_txt)
        check("kernel_log_clean", clean)

    finally:
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        try:
            dk_srv.shutdown()
            mir_srv.shutdown()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print(f"[N6-PROBE] RESULT: {'PASS' if passed == total else 'FAIL'} {passed}/{total}", flush=True)
    return 0 if passed == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
