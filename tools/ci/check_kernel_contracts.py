#!/usr/bin/env python3
"""Automated YamOS kernel contract drift checker.

Verifies:
  1. Single-source version truth against src/include/yamos_version.h.
  2. Complete syscall dispatch coverage (0..SYS_MAX-1) and -ENOSYS default.
  3. Service manifest parity across services_manifest.def, init.c, boot_log_probe.py.
  4. Stub contract normalization (/dev/fb0 -> -ENODEV when headless) and docs/stub-contract.md.
  5. Documentation consistency against live source invariants.

Use --self-test to run in-memory negative tests proving drift is caught.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read_text(rel_path: str) -> str:
    with open(os.path.join(REPO, rel_path), "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def check_version_truth(
    version_h: str,
    syscall_c: str,
    build_md: str,
    sbom_py: str,
    stale_hits: list[str],
) -> list[str]:
    errs: list[str] = []
    m = re.search(r'#define\s+YAMOS_VERSION\s+"([^"]+)"', version_h)
    if not m:
        return ["src/include/yamos_version.h: missing YAMOS_VERSION definition"]
    version = m.group(1)

    m_uname = re.search(r"static i64 sys_uname_user\([^)]*\)\s*\{(.*?)^\}", syscall_c, re.S | re.M)
    if not m_uname or "YAMOS_VERSION" not in m_uname.group(1):
        errs.append("src/cpu/syscall.c: sys_uname_user() must use YAMOS_VERSION macro")

    if f'#define YAMOS_VERSION       "{version}"' not in build_md and f'"{version}"' not in build_md:
        errs.append(f"docs/build.md: missing current YAMOS_VERSION '{version}'")

    m_sbom = re.search(r'--version",\s*default="([^"]+)"', sbom_py)
    if not m_sbom or m_sbom.group(1) != version:
        got = m_sbom.group(1) if m_sbom else "<missing>"
        errs.append(f"scripts/release/generate_sbom.py: default --version '{got}' != YAMOS_VERSION '{version}'")

    for hit in stale_hits:
        errs.append(f"stale hardcoded version literal: {hit}")
    return errs


def scan_stale_version_literals() -> list[str]:
    patterns = [
        re.compile(r"1\.0\.0-p\d+"),
        re.compile(r"0\.6\.0-server"),
        re.compile(r"1\.0\.0-LTS"),
        re.compile(r'const\s+YAMOS_VERSION\s*=\s*"'),
    ]
    hits: list[str] = []
    roots = ["src", os.path.join("docs", "build.md"), os.path.join("docs", "architecture.md")]
    exts = (".c", ".h", ".md", ".matrix")

    def inspect_file(path: str) -> None:
        rel = os.path.relpath(path, REPO).replace("\\", "/")
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for lineno, line in enumerate(f, 1):
                for pat in patterns:
                    if pat.search(line):
                        hits.append(f"{rel}:{lineno}: {line.strip()[:80]}")

    for r in roots:
        full = os.path.join(REPO, r)
        if os.path.isfile(full):
            inspect_file(full)
        elif os.path.isdir(full):
            for dirpath, _, filenames in os.walk(full):
                for fn in filenames:
                    if fn.endswith(exts):
                        inspect_file(os.path.join(dirpath, fn))
    return hits


def check_syscall_abi(syscall_h: str, syscall_c: str) -> list[str]:
    errs: list[str] = []
    m_max = re.search(r"#define\s+SYS_MAX\s+(\d+)", syscall_h)
    if not m_max:
        return ["src/kernel/api/syscall.h: missing SYS_MAX definition"]
    sys_max = int(m_max.group(1))

    defs = [(n, int(v)) for n, v in re.findall(r"#define\s+(SYS_[A-Z0-9_]+)\s+(\d+)", syscall_h) if n != "SYS_MAX"]
    if not defs:
        return ["src/kernel/api/syscall.h: no SYS_* definitions found"]

    seen_nums: dict[int, str] = {}
    for name, num in defs:
        if num in seen_nums:
            errs.append(f"src/kernel/api/syscall.h: duplicate syscall number {num} ({seen_nums[num]}, {name})")
        seen_nums[num] = name
        if num < 0 or num >= sys_max:
            errs.append(f"src/kernel/api/syscall.h: {name}={num} out of bounds [0, {sys_max})")

    m_fn = re.search(r"static i64 syscall_dispatch_inner\([^)]*\)\s*\{(.*?)^\}", syscall_c, re.S | re.M)
    if not m_fn:
        return errs + ["src/cpu/syscall.c: syscall_dispatch_inner() not found"]
    body = m_fn.group(1)

    cases = set(re.findall(r"\bcase\s+(SYS_[A-Z0-9_]+)\s*:", body))
    for name, num in defs:
        if name not in cases:
            errs.append(f"src/cpu/syscall.c: missing dispatch case for {name} ({num})")

    m_def = re.search(r"\bdefault\s*:\s*return\s+(-[A-Za-z0-9_]+)\s*;", body)
    if not m_def or m_def.group(1) != "-ENOSYS":
        got = m_def.group(1) if m_def else "<missing>"
        errs.append(f"src/cpu/syscall.c: syscall_dispatch_inner() default branch returns '{got}', expected '-ENOSYS'")

    return errs


def check_syscall_header_parity(kernel_h: str, user_h: str) -> list[str]:
    errs: list[str] = []
    mk = re.search(r"#define\s+SYS_MAX\s+(\d+)", kernel_h)
    mu = re.search(r"#define\s+SYS_MAX\s+(\d+)", user_h)
    if not mk or not mu:
        return ["missing SYS_MAX in syscall.h or libyam/syscall.h"]
    if mk.group(1) != mu.group(1):
        errs.append(f"SYS_MAX drift: kernel={mk.group(1)} vs libyam={mu.group(1)}")
    kd = dict(re.findall(r"#define\s+(SYS_[A-Z0-9_]+)\s+(\d+)", kernel_h))
    ud = dict(re.findall(r"#define\s+(SYS_[A-Z0-9_]+)\s+(\d+)", user_h))
    for k, v in sorted(kd.items()):
        if k not in ud:
            errs.append(f"libyam/syscall.h missing {k}={v}")
        elif ud[k] != v:
            errs.append(f"syscall drift {k}: kernel={v} vs libyam={ud[k]}")
    for k, v in sorted(ud.items()):
        if k not in kd:
            errs.append(f"kernel syscall.h missing {k}={v}")
    return errs


def check_service_manifest(manifest_def: str, init_c: str, verify_log_py: str) -> list[str]:
    errs: list[str] = []
    entries = re.findall(
        r'YAM_SERVICE\(\s*"([^"]+)"\s*,\s*([A-Za-z0-9_]+)\s*,\s*(true|false)\s*\)',
        manifest_def,
    )
    if not entries:
        return ["src/os/bin/services_manifest.def: no YAM_SERVICE entries found"]
    names = [e[0] for e in entries]
    if len(names) != len(set(names)):
        errs.append("src/os/bin/services_manifest.def: duplicate service names detected")

    # Validate YAM_SERVICE_DEP entries & Kahn's topological sort (0 cycles)
    deps = re.findall(
        r'YAM_SERVICE_DEP\(\s*"([^"]+)"\s*,\s*"([^"]*)"\s*,\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)',
        manifest_def,
    )
    if not deps:
        errs.append("src/os/bin/services_manifest.def: missing YAM_SERVICE_DEP entries")
    else:
        name_set = set(names)
        adj: dict[str, set[str]] = {n: set() for n in names}
        indeg: dict[str, int] = {n: 0 for n in names}
        dep_names = [d[0] for d in deps]
        for dn in dep_names:
            if dn not in name_set:
                errs.append(f"services_manifest.def: YAM_SERVICE_DEP unknown service '{dn}'")
        for dn, req_csv, after_csv, wants_csv in deps:
            if dn not in name_set:
                continue
            for field_name, csv in (("requires", req_csv), ("after", after_csv), ("wants", wants_csv)):
                for tok in (t.strip() for t in csv.split(",") if t.strip()):
                    if tok not in name_set:
                        errs.append(f"services_manifest.def: {dn} {field_name} references unknown '{tok}'")
                    elif field_name in ("requires", "after"):
                        if tok == dn:
                            errs.append(f"services_manifest.def: self-dependency cycle on '{dn}'")
                        elif dn not in adj[tok]:
                            adj[tok].add(dn)
                            indeg[dn] += 1
        q = [n for n in names if indeg[n] == 0]
        placed = 0
        while q:
            u = q.pop(0)
            placed += 1
            for v in adj[u]:
                indeg[v] -= 1
                if indeg[v] == 0:
                    q.append(v)
        if placed != len(names):
            errs.append("services_manifest.def: DAG cycle detected by Kahn topological sort")

    if '#include "services_manifest.def"' not in init_c:
        errs.append('src/os/bin/init.c: must #include "services_manifest.def"')
    if "[INIT] Services manifest:" not in init_c:
        errs.append("src/os/bin/init.c: missing '[INIT] Services manifest:' boot summary line")
    if "service_dag_resolve" not in init_c or "service_dag_selftest" not in init_c:
        errs.append("src/os/bin/init.c: missing service_dag_resolve() / service_dag_selftest()")

    if "services_manifest.def" not in verify_log_py:
        errs.append("scripts/probes/boot/boot_log_probe.py: must load src/os/bin/services_manifest.def")
    if re.search(r'"System ready - \d+/\d+ services started"', verify_log_py):
        errs.append("scripts/probes/boot/boot_log_probe.py: must not hardcode service count in REQUIRED_PATTERNS")
    if "[ABI] Syscall -ENOSYS contract self-test: PASS" not in verify_log_py:
        errs.append("scripts/probes/boot/boot_log_probe.py: missing ABI -ENOSYS self-test assertion")
    return errs


def check_stub_contract(devfs_c: str, stub_md: str) -> list[str]:
    errs: list[str] = []
    for fn in ("devfb_read", "devfb_write"):
        m = re.search(rf"static isize {fn}\([^)]*\)\s*\{{([^}}]*)\}}", devfs_c, re.S)
        if not m:
            errs.append(f"src/os/dev/devfs.c: {fn}() not found")
        elif "return -ENOSYS;" not in m.group(1) and "return -ENODEV;" not in m.group(1):
            errs.append(f"src/os/dev/devfs.c: {fn}() must return -ENODEV (headless) or -ENOSYS")

    required_refs = [
        "src/cpu/syscall.c",
        "src/sched/wait.c",
        "src/os/dev/devfs.c",
        "src/os/lib/libc/stdlib.c",
        "src/os/lib/libc/time.c",
        "src/os/lib/pal/yam_pal_net.c",
        "src/os/lib/pal/yam_pal_vfs.c",
        "src/os/lib/pal/yam_pal_thread.c",
    ]
    for ref in required_refs:
        if ref not in stub_md:
            errs.append(f"docs/stub-contract.md: missing inventory entry for {ref}")
    return errs


def check_docs_consistency(arch_md: str, readme_md: str, known_md: str) -> list[str]:
    errs: list[str] = []
    for stale in ("77 handlers", "No demand paging"):
        if stale in arch_md:
            errs.append(f"docs/architecture.md: contains stale claim '{stale}'")
    if "stub-contract.md" not in arch_md:
        errs.append("docs/architecture.md: must link to stub-contract.md")
    if "stub-contract.md" not in readme_md:
        errs.append("docs/README.md: must link to stub-contract.md")
    if "stub-contract.md" not in known_md:
        errs.append("docs/known-issues.md: must link to stub-contract.md")
    return errs


def collect_pal_defined_symbols() -> set[str]:
    pal_dir = os.path.join(REPO, "src", "os", "lib", "pal")
    syms: set[str] = set()
    if not os.path.isdir(pal_dir):
        return syms
    def_re = re.compile(r"\b(yam_pal_[a-zA-Z0-9_]+)\s*\([^;]*\)\s*\{")
    for fn in os.listdir(pal_dir):
        if not fn.endswith(".c"):
            continue
        with open(os.path.join(pal_dir, fn), "r", encoding="utf-8", errors="replace") as f:
            txt = f.read()
        for m in def_re.finditer(txt):
            syms.add(m.group(1))
    return syms


def check_stdlib_pal_parity(
    stdlib_text: str,
    defined_syms: set[str],
    app_externs: list[tuple[str, str]],
) -> list[str]:
    errs: list[str] = []
    if not stdlib_text.strip():
        return ["stdlib/yamos.matrix: missing or empty canonical YamOS PAL module"]
    decls = re.findall(r"\bextern\s+fn\s+(yam_pal_[a-zA-Z0-9_]+)\s*\(", stdlib_text)
    if not decls:
        errs.append("stdlib/yamos.matrix: no extern fn yam_pal_* declarations found")
    for sym in sorted(set(decls)):
        if sym not in defined_syms:
            errs.append(f"stdlib/yamos.matrix: extern fn {sym} has no definition in src/os/lib/pal/*.c")
    for rel, sym in app_externs:
        if sym not in defined_syms:
            errs.append(f"{rel}: extern fn {sym} has no definition in src/os/lib/pal/*.c")
    return errs


def collect_app_pal_externs() -> list[tuple[str, str]]:
    apps_dir = os.path.join(REPO, "src", "os", "apps")
    out: list[tuple[str, str]] = []
    if not os.path.isdir(apps_dir):
        return out
    ext_re = re.compile(r"\bextern\s+fn\s+(yam_pal_[a-zA-Z0-9_]+)\s*\(")
    for dirpath, _, filenames in os.walk(apps_dir):
        for fn in sorted(filenames):
            if not fn.endswith(".matrix"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, REPO).replace("\\", "/")
            with open(full, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
            for sym in ext_re.findall(txt):
                out.append((rel, sym))
    return out


def run_self_test() -> int:
    failures: list[str] = []

    def expect_caught(label: str, errs: list[str]) -> None:
        if not errs:
            failures.append(f"self-test '{label}' did NOT catch injected drift")
        else:
            print(f"[CONTRACTS-SELFTEST] ok (caught): {label} -> {errs[0]}")

    expect_caught(
        "stale_uname_version",
        check_version_truth(
            '#define YAMOS_VERSION "1.0.0-LTS"',
            'static i64 sys_uname_user(u64 u) {\n strncpy(u.release, "1.0.0-p10", 8);\n}\n',
            '#define YAMOS_VERSION "1.0.0-LTS"',
            '--version", default="1.0.0-LTS"',
            [],
        ),
    )
    expect_caught(
        "missing_syscall_dispatch",
        check_syscall_abi(
            "#define SYS_MAX 40\n#define SYS_FOO 32\n",
            "static i64 syscall_dispatch_inner(void) {\n switch (nr) {\n default: return -ENOSYS;\n }\n}\n",
        ),
    )
    expect_caught(
        "generic_default_minus_one",
        check_syscall_abi(
            "#define SYS_MAX 40\n#define SYS_FOO 32\n",
            "static i64 syscall_dispatch_inner(void) {\n switch (nr) {\n case SYS_FOO: return -ENOSYS;\n default: return -1;\n }\n}\n",
        ),
    )
    expect_caught(
        "hardcoded_verify_log_count",
        check_service_manifest(
            'YAM_SERVICE("authd", init_authd_task, true)\nYAM_SERVICE_DEP("authd", "", "", "")\n',
            '#include "services_manifest.def"\n"[INIT] Services manifest:" service_dag_resolve service_dag_selftest',
            'services_manifest.def\n"System ready - 10/15 services started"\n"[ABI] Syscall -ENOSYS contract self-test: PASS"',
        ),
    )
    expect_caught(
        "service_dag_cycle",
        check_service_manifest(
            'YAM_SERVICE("a", fn_a, true)\nYAM_SERVICE("b", fn_b, true)\n'
            'YAM_SERVICE_DEP("a", "b", "", "")\nYAM_SERVICE_DEP("b", "a", "", "")\n',
            '#include "services_manifest.def"\n"[INIT] Services manifest:" service_dag_resolve service_dag_selftest',
            'services_manifest.def\n"[ABI] Syscall -ENOSYS contract self-test: PASS"',
        ),
    )
    expect_caught(
        "syscall_header_drift",
        check_syscall_header_parity(
            "#define SYS_MAX 177\n#define SYS_FOO 170\n",
            "#define SYS_MAX 176\n#define SYS_FOO 171\n",
        ),
    )
    expect_caught(
        "devfb_returns_minus_one",
        check_stub_contract(
            "static isize devfb_read(void) { return -1; }\nstatic isize devfb_write(void) { return -ENOSYS; }\n",
            "src/cpu/syscall.c src/sched/wait.c src/os/dev/devfs.c src/os/lib/libc/stdlib.c "
            "src/os/lib/libc/time.c src/os/lib/pal/yam_pal_net.c src/os/lib/pal/yam_pal_vfs.c "
            "src/os/lib/pal/yam_pal_thread.c",
        ),
    )
    expect_caught(
        "stale_arch_doc",
        check_docs_consistency("77 handlers stub-contract.md", "stub-contract.md", "stub-contract.md"),
    )
    expect_caught(
        "missing_pal_symbol",
        check_stdlib_pal_parity(
            "extern fn yam_pal_does_not_exist() -> int;\n",
            {"yam_pal_getpid"},
            [],
        ),
    )

    if failures:
        for f in failures:
            print(f"[CONTRACTS-SELFTEST] FAIL: {f}", file=sys.stderr)
        return 1
    print(f"[CONTRACTS-SELFTEST] PASS ({9}/{9} injected drifts caught)")
    return 0


def check_ring0_zero_tls() -> list[str]:
    errs: list[str] = []
    net_dir = os.path.join(REPO, "src", "net")
    if not os.path.isdir(net_dir):
        return errs
    for dirpath, _, filenames in os.walk(net_dir):
        for fn in sorted(filenames):
            if not fn.endswith(".c"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, REPO).replace("\\", "/")
            text = open(full, "r", encoding="utf-8", errors="replace").read()
            if "mbedtls_ssl_handshake(" in text:
                errs.append(f"{rel}: Ring-0 mbedtls_ssl_handshake() forbidden; move TLS to Ring-3 /bin/tls-worker")
    return errs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true", help="run negative drift-injection self-tests")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()

    stdlib_path = os.path.join(REPO, "stdlib", "yamos.matrix")
    stdlib_text = read_text("stdlib/yamos.matrix") if os.path.isfile(stdlib_path) else ""

    suites = [
        ("version_truth", check_version_truth(
            read_text("src/include/yamos_version.h"),
            read_text("src/cpu/syscall.c"),
            read_text("docs/build.md"),
            read_text("scripts/release/generate_sbom.py"),
            scan_stale_version_literals(),
        )),
        ("syscall_abi", check_syscall_abi(
            read_text("src/kernel/api/syscall.h"),
            read_text("src/cpu/syscall.c"),
        )),
        ("syscall_header_parity", check_syscall_header_parity(
            read_text("src/kernel/api/syscall.h"),
            read_text("src/os/lib/libyam/syscall.h"),
        )),
        ("service_manifest", check_service_manifest(
            read_text("src/os/bin/services_manifest.def"),
            read_text("src/os/bin/init.c"),
            read_text("scripts/probes/boot/boot_log_probe.py"),
        )),
        ("stub_contract", check_stub_contract(
            read_text("src/os/dev/devfs.c"),
            read_text("docs/stub-contract.md"),
        )),
        ("docs_consistency", check_docs_consistency(
            read_text("docs/architecture.md"),
            read_text("docs/README.md"),
            read_text("docs/known-issues.md"),
        )),
        ("stdlib_pal_parity", check_stdlib_pal_parity(
            stdlib_text,
            collect_pal_defined_symbols(),
            collect_app_pal_externs(),
        )),
        ("ring0_zero_tls_handshake", check_ring0_zero_tls()),
    ]

    failed = False
    for name, errs in suites:
        if errs:
            failed = True
            print(f"[CONTRACTS] FAIL {name}:", file=sys.stderr)
            for e in errs:
                print(f"  - {e}", file=sys.stderr)
        else:
            print(f"[CONTRACTS] PASS {name}")

    if failed:
        return 1
    print(f"[CONTRACTS] PASS ({len(suites)}/{len(suites)} contract suites clean)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
