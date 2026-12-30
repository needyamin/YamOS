#!/usr/bin/env python3
"""
YamOS 1.1 Phase 0 — Security Foundation Gate (`make verify-phase0`)

Static, fail-closed verification of the Phase 0 security contract defined in
`docs/security/` and wired into `make verify-security` (verify-p8). It does not
boot QEMU; the live red-team run follows in `scripts/probes/security/security_redteam_probe.py`.

Checks:
  1. Security docs exist and name every feature, actor class and required event.
  2. Kernel and libyam syscall headers agree on the three new seccomp profile IDs.
  3. seccomp.c names, service mappings, extras, bounds check and self-test matrix
     cover yamguestd / spid3rwebd / yamtunnel.
  4. graph.h / graph.c define least-privilege capability profiles for the three
     daemons (no SHADOW, no MMIO) and elf.c maps their binary names.
  5. init.c maps the daemons to their seccomp profiles. `spid3rwebd` and
     `yamtunnel` stay out of the boot service table until their phases land;
     `yamguestd` (Phase 2, landed) must have no network listener and no
     default services.conf entry (default-off: zero new listeners).
  6. admin_api.c keeps the hardening invariants: HttpOnly/SameSite=Strict cookie,
     per-session CSRF on every POST, Origin/Host match, 5-fail lockout, session
     fixation rotation, and audit on deny paths without logging passwords.
  7. security_probe.py expects the full seven-profile self-test line.
"""
import argparse
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def read(rel: str) -> str:
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        return f.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = ap.parse_args()

    results = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        results.append({"name": name, "ok": bool(ok), "detail": detail})
        if not args.json:
            print(("  [PASS] " if ok else "  [FAIL] ") + name +
                  (f" — {detail}" if detail and not ok else ""))
        return bool(ok)

    # ---- 1. Security docs ---------------------------------------------------
    docs = {
        "docs/security/README.md": ["yamguestd", "spid3rwebd", "yamtunnel", "Default-off"],
        "docs/security/threat-model-1.1.md": ["Non-goals", "Residual risks", "T-01", "T-14", "yamguestd"],
        "docs/security/key-lifecycle.md": ["wg.key", "spid3rweb.env", "shadow", "secure_zero", "Rotation"],
        "docs/security/audit-events.md": ["UPDATE_VERIFY_FAIL", "TUNNEL_ENROLL_REDEEM",
                                          "CONNECTOR_DENY", "GUEST_SHUTDOWN_REQ", "prev_hash"],
    }
    missing = []
    for rel, needles in docs.items():
        try:
            txt = read(rel)
        except OSError:
            missing.append(rel)
            continue
        for n in needles:
            if n not in txt:
                missing.append(f"{rel}:{n}")
    check("docs_present_and_complete", not missing, ", ".join(missing))

    # ---- 2. Seccomp profile ID parity (kernel vs libyam mirror) ------------
    k_hdr = read("src/kernel/api/syscall.h")
    u_hdr = read("src/os/lib/libyam/syscall.h")
    want = {"GUEST": "6", "UPDATER": "7", "TUNNEL": "8"}
    pat = re.compile(r"#define\s+YAM_SECCOMP_PROFILE_([A-Z0-9_]+)\s+(\d+)u")
    k_prof = dict(pat.findall(k_hdr))
    u_prof = dict(pat.findall(u_hdr))
    bad = [f"{k}={v}" for k, v in want.items()
           if k_prof.get(k) != v or u_prof.get(k) != v]
    check("seccomp_profile_ids_parity", not bad,
          "mismatch: " + ", ".join(bad) if bad else "guest=6 updater=7 tunnel=8")

    # ---- 3. seccomp.c coverage ---------------------------------------------
    sec = read("src/security/seccomp.c")
    names_ok = all(f'"{n}"' in sec for n in ("guest", "updater", "tunnel"))
    map_pairs = [
        ('"yamguestd"', "YAM_SECCOMP_PROFILE_GUEST"),
        ('"spid3rwebd"', "YAM_SECCOMP_PROFILE_UPDATER"),
        ('"yamtunnel"', "YAM_SECCOMP_PROFILE_TUNNEL"),
    ]
    map_ok = all(re.search(re.escape(s) + r"[^;]*" + re.escape(p), sec) for s, p in map_pairs)
    check("seccomp_profile_names", names_ok, "profile_name missing guest/updater/tunnel")
    check("seccomp_service_mapping", map_ok, "seccomp_profile_for_service missing a daemon mapping")
    check("seccomp_bounds_check", "profile_id > YAM_SECCOMP_PROFILE_NTPD" in sec,
          "apply_profile_to bounds check does not include NTPD")
    check("seccomp_tunnel_extras", "g_tunnel_extra" in sec and "YAM_SECCOMP_PROFILE_TUNNEL" in sec,
          "tunnel extra syscall table missing")
    st_ok = ("YAM_SECCOMP_PROFILE_GUEST" in sec and "YAM_SECCOMP_PROFILE_UPDATER" in sec and
             "YAM_SECCOMP_PROFILE_TUNNEL" in sec and
             "profiles=authd,yamssh,yamweb,mtls-admin,guest,updater,tunnel" in sec)
    check("seccomp_selftest_matrix", st_ok, "self-test does not exercise the three new profiles")
    # The guest/updater profiles must not be granted NET_CTL/SETUID at seccomp level.
    guest_deny_ok = ("seccomp_check_syscall(SYS_NET_CTL) != -EPERM" in sec and
                     "seccomp_check_syscall(SYS_CAP_CTL) != -EPERM" in sec)
    check("seccomp_privileged_calls_denied", guest_deny_ok,
          "self-test does not assert NET_CTL/CAP_CTL denial")

    # ---- 4. Capability profiles -------------------------------------------
    g_h = read("src/nexus/graph.h")
    g_c = read("src/nexus/graph.c")
    elf = read("src/fs/elf.c")
    cap_h_ok = all(x in g_h for x in ("YAM_PROFILE_GUEST", "YAM_PROFILE_UPDATER", "YAM_PROFILE_TUNNEL"))
    check("capability_profile_enum", cap_h_ok, "graph.h missing a 1.1 capability profile")

    cases = {}
    for prof in ("YAM_PROFILE_GUEST", "YAM_PROFILE_UPDATER", "YAM_PROFILE_TUNNEL"):
        m = re.search(r"case\s+" + prof + r":(.*?)break;", g_c, re.S)
        cases[prof] = m.group(1) if m else ""
    cases_ok = all(v.strip() for v in cases.values())
    check("capability_profile_defaults", cases_ok, "graph.c missing a cap_profile_defaults case")
    priv_leak = [p for p, body in cases.items()
                 if "YAM_CAP_SHADOW" in body or "YAM_CAP_MMIO" in body]
    check("capability_least_privilege", not priv_leak,
          "privileged slot granted: " + ", ".join(priv_leak))
    guest_body = cases.get("YAM_PROFILE_GUEST", "")
    check("capability_guest_no_net", "YAM_CAP_NET" not in guest_body,
          "YAM_PROFILE_GUEST must not grant network access")
    check("capability_updater_has_net", "YAM_CAP_NET" in cases.get("YAM_PROFILE_UPDATER", ""),
          "YAM_PROFILE_UPDATER needs NET for HTTPS manifest fetch")
    check("capability_tunnel_has_net", "YAM_CAP_NET" in cases.get("YAM_PROFILE_TUNNEL", ""),
          "YAM_PROFILE_TUNNEL needs NET for WireGuard")
    elf_pairs = [("yamguestd", "YAM_PROFILE_GUEST"),
                 ("spid3rwebd", "YAM_PROFILE_UPDATER"),
                 ("yamtunnel", "YAM_PROFILE_TUNNEL")]
    elf_ok = all(re.search(r'"' + n + r'".*?return\s+' + p, elf, re.S) for n, p in elf_pairs)
    check("elf_capability_mapping", elf_ok, "elf_profile_for_name missing a daemon mapping")

    # ---- 5. init.c mapping + default-off ----------------------------------
    init = read("src/os/bin/init.c")
    init_pairs = [("spid3rwebd", "YAM_SECCOMP_PROFILE_UPDATER"),
                  ("yamguestd", "YAM_SECCOMP_PROFILE_GUEST"),
                  ("yamtunnel", "YAM_SECCOMP_PROFILE_TUNNEL")]
    init_ok = all(re.search(r'strstr\(path,\s*"' + n + r'"\).*' + p, init) for n, p in init_pairs)
    check("init_seccomp_mapping", init_ok, "init_seccomp_profile_for missing a daemon mapping")
    # Default-off: daemons whose phase has not landed stay out of the boot
    # service table. yamguestd landed with Phase 2, but it may not open a
    # network listener (VMware backdoor only) — checked below.
    boot_entries = []
    for n in ("spid3rwebd", "yamtunnel"):
        if re.search(r'\{\s*"' + n + r'"', init):
            boot_entries.append(n)
    check("default_off_no_autostart", not boot_entries,
          "1.1 daemon registered in boot service table before its phase: " + ", ".join(boot_entries))
    try:
        guest_src = read("src/os/apps/yamguestd.matrix")
    except OSError:
        guest_src = ""
    guest_listener = [tok for tok in ("tcp_listen", "tcp_connect", "yamos_socket",
                                      "driver_ioport", "map_mmio")
                      if tok in guest_src]
    check("guest_agent_no_listener", bool(guest_src) and not guest_listener,
          "yamguestd must exist and use only the bounded SYS_GUEST_CTL bridge: " +
          (", ".join(guest_listener) if guest_listener else "missing yamguestd.matrix"))
    cfg = read("src/os/services/config/yamos_config.c")
    cfg_refs = [n for n in ("yamguestd", "spid3rwebd", "yamtunnel") if n in cfg]
    check("default_off_no_services_conf", not cfg_refs,
          "1.1 daemon referenced in default service config: " + ", ".join(cfg_refs))

    # ---- 6. Admin hardening invariants ------------------------------------
    adm = read("src/os/services/httpd/admin_api.c")
    adm_checks = {
        "admin_cookie_flags": adm.count("HttpOnly; SameSite=Strict") >= 3,
        "admin_csrf_per_post": "ct_streq(req->csrf_token, sess->csrf)" in adm and
                               "Invalid CSRF token" in adm,
        "admin_origin_check": "origin_matches_host(req->origin, req->host)" in adm,
        "admin_lockout": "ADMIN_MAX_FAILS" in adm and "ADMIN_LOCKOUT_MS" in adm and
                         '"429 Too Many Requests"' in adm,
        "admin_session_fixation": "session_destroy_sid(req->cookie_sid)" in adm,
        "admin_session_ip_bind": "ADMIN_SID_IP_MISMATCH" in adm,
        "admin_deny_audited": all(x in adm for x in ("ADMIN_LOGIN_FAIL", "ADMIN_LOCKOUT",
                                                     "ADMIN_CSRF_DENY", "ADMIN_ORIGIN_DENY")),
    }
    for name, ok in adm_checks.items():
        check(name, ok, "admin_api.c hardening invariant missing")
    # Passwords must never reach audit_log/klog_event calls.
    pw_leak = []
    for ln in adm.splitlines():
        if ("audit_log(" in ln or "klog_event(" in ln) and re.search(r"\bg_pw\b", ln):
            pw_leak.append(ln.strip())
    check("admin_no_password_in_logs", not pw_leak,
          "password buffer referenced in log call: " + "; ".join(pw_leak[:2]))

    # ---- 7. Live gate expectation -----------------------------------------
    sp = read("scripts/probes/security/security_redteam_probe.py")
    check("security_probe_expects_all_profiles",
          "profiles=authd,yamssh,yamweb,mtls-admin,guest,updater,tunnel" in sp,
          "security_probe.py does not assert the full profile list")
    check("audit_log_single_api",
          "void audit_log(" in read("src/security/audit.h") or "audit_log(" in read("src/security/audit.h"),
          "audit.h missing audit_log declaration")

    failed = [r for r in results if not r["ok"]]
    if args.json:
        print(json.dumps({"ok": not failed, "checks": results}, indent=2))
    else:
        print(f"[PHASE0] {len(results) - len(failed)}/{len(results)} checks passed")
        if failed:
            print("[PHASE0] FAIL: " + ", ".join(r["name"] for r in failed))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
