#!/usr/bin/env python3
"""gate (`make verify-rbac-governance`):
  - Boots YamOS QEMU with HTTP admin API forwarded on localhost.
  - Logs in as `root` (default super_admin) and provisions scoped RBAC accounts
    with Ed25519 keys: auditor1, op_payments, op_finance, netadm, dbadm,
    approver_payments.
  - Red-team verifies:
      1) security_auditor can GET /overview + /audit (200) and is DENIED (403)
         on every mutating POST (/hostname, /firewall).
      2) Cross-tenant access denial: op_payments (tenant=payments) is DENIED (403)
         when targeting tenant=core.
      3) Role boundaries: netadm DENIED /db/create (403); dbadm DENIED
         /firewall (403).
      4) Four-eyes cryptographic approval:
         - unapproved execute -> 403
         - self-approve by proposer -> 403
         - auditor approve destructive action -> 403
         - tampered Ed25519 signature -> 403
         - valid second-operator Ed25519 signature -> 200 approved
         - execute approved ticket -> 200 executed
         - replay execute -> 409 conflict
      5) 0 kernel faults.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.platform.admin_dashboard_probe import SerialPump, http_req, pick_free_port  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

PW = "RootPass123!"
BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:220]})
        print(f"[RBAC-GOV] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    tmp = tempfile.mkdtemp(prefix="yam_rbac_")
    disk = os.path.join(tmp, "fat32.disk")
    shutil.copyfile(os.path.join(REPO, "build/yamos-fat32.disk"), disk)
    for p in ("::/etc/yamos/passwd", "::/etc/yamos/shadow", "::/etc/yamos/test-seed", "::/etc/yamos/rbac.conf"):
        subprocess.run(["mdel", "-i", disk, p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seed = os.path.join(tmp, "test-seed")
    with open(seed, "w", encoding="utf-8") as f:
        f.write(f"root={PW}\n")
    for d in ("::/etc", "::/etc/yamos"):
        subprocess.run(["mmd", "-i", disk, d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mcopy", "-o", "-i", disk, seed, "::/etc/yamos/test-seed"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    sock = os.path.join(tmp, "ser.sock")
    hport = pick_free_port()
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-cdrom", os.path.join(REPO, "build/yamkernel.iso"),
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{hport}-:80",
        "-device", "virtio-net-pci,netdev=net0", "-display", "none",
        "-serial", f"unix:{sock},server=on,wait=off",
        "-boot", "d", "-no-reboot",
    ]
    proc = subprocess.Popen(qargs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ser = None
    try:
        dl = time.monotonic() + 20
        while time.monotonic() < dl and not os.path.exists(sock):
            time.sleep(0.1)
        ser = SerialPump(sock)
        dl = time.monotonic() + 80
        while time.monotonic() < dl and "System ready" not in ser.text():
            time.sleep(0.3)
        time.sleep(2.0)

        def login(user: str):
            st, hdrs, raw = http_req(hport, "POST", "/api/admin/login",
                                     {"user": user, "password": PW}, timeout=10)
            if st != 200:
                return st, "", "", {}
            c = hdrs.get("Set-Cookie", "").split(";")[0]
            j = json.loads(raw)
            return st, c, j.get("csrf", ""), j

        def call(sess_t, method: str, path: str, body=None):
            _, c, csrf, _ = sess_t
            st, _, raw = http_req(hport, method, path, body, cookie=c, csrf=csrf, timeout=15)
            try:
                j = json.loads(raw)
            except Exception:
                j = {"raw": raw[:120]}
            return st, j

        s_root = login("root")
        rec("root_super_admin_login", s_root[0] == 200 and s_root[3].get("role") == "super_admin",
            f"st={s_root[0]} role={s_root[3].get('role')}")
        if s_root[0] != 200:
            return 1

        # Generate Ed25519 keys for approver_payments and op_payments
        sk_app = ed25519.Ed25519PrivateKey.generate()
        pk_app = sk_app.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        sk_op = ed25519.Ed25519PrivateKey.generate()
        pk_op = sk_op.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

        specs = [
            ("auditor1", "security_auditor", "ict", "*", "*", ""),
            ("op_payments", "regional_operator", "payments", "payments", "cluster-a", pk_op),
            ("approver_payments", "regional_operator", "payments", "payments", "cluster-a", pk_app),
            ("netadm", "network_admin", "ict", "noc", "*", ""),
            ("dbadm", "db_admin", "core", "billing", "*", ""),
        ]
        all_prov = True
        for uname, role, min_s, ag_s, cl_s, pk_hex in specs:
            st1, _ = call(s_root, "POST", "/api/admin/users",
                          {"action": "create", "user": uname, "password": PW, "admin": True})
            st2, _ = call(s_root, "POST", "/api/admin/rbac/roles",
                          {"action": "set", "user": uname, "role": role,
                           "org": min_s, "tenant": ag_s, "cluster": cl_s, "pubkey_hex": pk_hex})
            if st1 != 200 or st2 != 200:
                all_prov = False
        rec("rbac_users_provisioned", all_prov, f"count={len(specs)}")

        s_aud = login("auditor1")
        s_op = login("op_payments")
        s_app = login("approver_payments")
        s_net = login("netadm")
        s_db = login("dbadm")

        # 1. Security Auditor read-only enforcement
        st_ov, _ = call(s_aud, "GET", "/api/admin/overview")
        st_au, _ = call(s_aud, "GET", "/api/admin/audit")
        st_hn, _ = call(s_aud, "POST", "/api/admin/hostname", {"hostname": "hacked"})
        st_fw, _ = call(s_aud, "POST", "/api/admin/firewall", {"action": "flush"})
        rec("security_auditor_readonly", st_ov == 200 and st_au == 200 and st_hn == 403 and st_fw == 403,
            f"get={st_ov}/{st_au} post={st_hn}/{st_fw}")

        # 2. Cross-tenant isolation
        st_xg, _ = call(s_op, "GET", "/api/admin/overview?tenant=core")
        st_xp, _ = call(s_op, "POST", "/api/admin/governance/propose",
                        {"action": "fw.global_flush", "target": "core-edge", "tenant": "core", "reason": "bad"})
        rec("cross_tenant_denied_403", st_xg == 403 and st_xp == 403, f"get={st_xg} propose={st_xp}")

        # 3. Role boundaries
        st_nd, _ = call(s_net, "POST", "/api/admin/db/create", {"db": "x", "tenant": "netops"})
        st_df, _ = call(s_db, "POST", "/api/admin/firewall", {"action": "flush", "tenant": "billing"})
        st_op_u, _ = call(s_op, "POST", "/api/admin/users", {"action": "create", "user": "eve", "password": PW})
        rec("role_boundaries_enforced_403", st_nd == 403 and st_df == 403 and st_op_u == 403,
            f"net_db={st_nd} db_fw={st_df} op_users={st_op_u}")

        # 4. Four-eyes cryptographic approval workflow
        st_pr, jp = call(s_op, "POST", "/api/admin/governance/propose",
                         {"action": "fw.global_flush", "target": "pay-edge", "tenant": "payments", "reason": "drill"})
        tid = jp.get("id", "")
        psha = jp.get("payload_sha256", "")
        canon = f"{tid}|fw.global_flush|pay-edge|{psha}".encode("utf-8")
        st_unapp, _ = call(s_op, "POST", "/api/admin/governance/execute", {"id": tid})
        sig_self = sk_op.sign(canon).hex()
        st_self, _ = call(s_op, "POST", "/api/admin/governance/approve", {"id": tid, "signature_hex": sig_self})
        sig_bad = bytearray(sk_app.sign(canon)); sig_bad[0] ^= 0xFF
        st_aud_ap, _ = call(s_aud, "POST", "/api/admin/governance/approve", {"id": tid, "signature_hex": bytes(sig_bad).hex()})
        st_badsig, _ = call(s_app, "POST", "/api/admin/governance/approve", {"id": tid, "signature_hex": bytes(sig_bad).hex()})
        sig_ok = sk_app.sign(canon).hex()
        st_apok, jap = call(s_app, "POST", "/api/admin/governance/approve", {"id": tid, "signature_hex": sig_ok})
        st_ex, jex = call(s_op, "POST", "/api/admin/governance/execute", {"id": tid})
        st_rep, _ = call(s_op, "POST", "/api/admin/governance/execute", {"id": tid})
        rec("four_eyes_crypto_workflow",
            st_pr == 200 and st_unapp == 403 and st_self == 403 and st_aud_ap == 403
            and st_badsig == 403 and st_apok == 200 and jap.get("status") == "approved"
            and st_ex == 200 and jex.get("status") == "executed" and st_rep == 409,
            f"pr={st_pr} unapp={st_unapp} self={st_self} aud={st_aud_ap} badsig={st_badsig} ok={st_apok} ex={st_ex} rep={st_rep}")

        # 5. Kernel health
        log_txt = ser.text()
        bad = [m for m in BAD if m in log_txt]
        rec("no_kernel_faults", not bad, "0 faults" if not bad else ",".join(bad))
    finally:
        if ser:
            ser.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    write_reports("verify-rbac-governance", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[RBAC-GOV] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
