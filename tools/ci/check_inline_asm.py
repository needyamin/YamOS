#!/usr/bin/env python3
"""Inline-assembly audit for YamOS kernel/user sources (Phase 5).

Scans every .c/.h under src/ (excluding third_party/build) for inline asm and
enforces:

  1. Statements without output operands must be `volatile` (a compiler may not
     drop or reorder them).
  2. Side-effecting instructions (cli/sti/hlt/out*/in*/wrmsr/lidt/swapgs/...)
     must always be `volatile`, even when they also bind an output.
  3. Templates must be non-empty and parenthesized/braced balanced.
  4. Register-binding `register T x __asm__("reg")` declarations are allowed
     and not treated as inline statements.

Exits non-zero on any violation. `--self-test` runs negative/positive cases
against the validator without touching the tree.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts"))
from test_report import write_reports  # noqa: E402

ASM_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])(__asm__|__asm|asm)(?![A-Za-z0-9_])")
SIDE_EFFECT_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"cli|sti|hlt|outb|outw|outl|inb|inw|inl|wrmsr|rdmsr|lidt|lgdt|ltr|"
    r"invlpg|swapgs|sysret|sysretq|iret|iretq|int|xsetbv|wbinvd|monitor|"
    r"mwait|stac|clac|mfence|lfence|sfence|pause|rdtsc|rdtscp|cpuid|"
    r"rdrand|rdseed|lgdt|ltr|wbinvd"
    r")(?![A-Za-z0-9_])"
)
PURE_READ_RE = re.compile(r"(?<![A-Za-z0-9_])(cpuid|rdtsc|rdtscp|rdrand|rdseed|xgetbv)(?![A-Za-z0-9_])")


def strip_comments(src: str) -> str:
    """Replace // and /* */ comments with spaces, preserving newlines/offsets."""
    out = list(src)
    i = 0
    n = len(src)
    state = "code"
    while i < n:
        c = src[i]
        if state == "code":
            if c == "/" and i + 1 < n and src[i + 1] == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "line"
                continue
            if c == "/" and i + 1 < n and src[i + 1] == "*":
                out[i] = out[i + 1] = " "
                i += 2
                state = "block"
                continue
            if c == '"':
                state = "str"
            elif c == "'":
                state = "char"
            i += 1
        elif state == "line":
            if c == "\n":
                state = "code"
            else:
                out[i] = " "
            i += 1
        elif state == "block":
            if c == "*" and i + 1 < n and src[i + 1] == "/":
                out[i] = out[i + 1] = " "
                i += 2
                state = "code"
                continue
            if c != "\n":
                out[i] = " "
            i += 1
        elif state == "str":
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == '"':
                state = "code"
            i += 1
        elif state == "char":
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == "'":
                state = "code"
            i += 1
    return "".join(out)


def _find_matching(code: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find matching close char starting at open_idx, skipping strings/chars."""
    depth = 0
    i = open_idx
    n = len(code)
    while i < n:
        c = code[i]
        if c == '"' or c == "'":
            q = c
            i += 1
            while i < n:
                if code[i] == "\\":
                    i += 2
                    continue
                if code[i] == q:
                    break
                i += 1
            i += 1
            continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            q = c
            cur.append(c)
            i += 1
            while i < n:
                cur.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    cur.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == q:
                    break
                i += 1
            i += 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def _string_literals(text: str) -> list[str]:
    lits: list[str] = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', text):
        lits.append(m.group(1))
    return lits


def validate_statement(keyword: str, is_volatile: bool, statement: str) -> list[str]:
    """Validate the parenthesized content of an inline asm statement."""
    errs: list[str] = []
    parts = _split_top_level(statement, ":")
    template = "".join(_string_literals(parts[0])).strip()
    clobbers = parts[3] if len(parts) > 3 else ""
    if not template and "memory" not in clobbers:
        errs.append("empty inline asm template without memory clobber")
    outputs = parts[1] if len(parts) > 1 else ""
    has_output = bool(re.search(r'"[^"]*[=+][^"]*"', outputs))
    if not is_volatile and not has_output:
        errs.append("inline asm is neither volatile nor has output operands")
    if not is_volatile and SIDE_EFFECT_RE.search(template) and not PURE_READ_RE.search(template):
        errs.append("side-effecting instruction without volatile")
    if template.count("{") != template.count("}"):
        errs.append("unbalanced braces in inline asm template")
    if template.count("%%") == 0 and "%" in template:
        # single '%' in a template is allowed only as an operand reference (%0..%9)
        for m in re.finditer(r"%(?!%)([0-9A-Za-z])", template):
            if not m.group(1).isdigit() and m.group(1) not in ("b", "h", "w", "k", "q"):
                errs.append(f"suspicious '%{m.group(1)}' in asm template")
                break
    return errs


def audit_source(src: str, label: str = "<src>") -> tuple[int, list[str]]:
    """Return (statement_count, violations) for one source file."""
    code = strip_comments(src)
    violations: list[str] = []
    count = 0
    for m in ASM_TOKEN_RE.finditer(code):
        keyword = m.group(1)
        pos = m.start()
        # Register-binding declarations: `register u64 r10 __asm__("r10") = ...`
        back = code[max(0, pos - 240):pos]
        if re.search(r"\bregister\b[^;{}]*$", back):
            continue
        j = m.end()
        # Skip whitespace and volatile qualifiers between keyword and '('
        between = ""
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        while True:
            vm = re.match(r"(?:__volatile__|volatile)\b", code[j:])
            if not vm:
                break
            between += vm.group(0)
            j += vm.end()
            while j < len(code) and code[j] in " \t\r\n":
                j += 1
        if j >= len(code) or code[j] != "(":
            violations.append(f"{label}: inline asm at offset {pos} missing '('")
            continue
        close = _find_matching(code, j, "(", ")")
        if close < 0:
            violations.append(f"{label}: unbalanced parentheses in inline asm at offset {pos}")
            continue
        statement = code[j + 1:close]
        is_volatile = bool(between)
        # Also accept `asm __volatile__(...)` where volatile is glued after keyword.
        if not is_volatile:
            glued = code[m.end():j]
            is_volatile = "volatile" in glued
        count += 1
        errs = validate_statement(keyword, is_volatile, statement)
        line = code[:pos].count("\n") + 1
        for e in errs:
            violations.append(f"{label}:{line}: {e}")
        if keyword == "asm":
            violations.append(f"{label}:{line}: use __asm__ instead of plain asm in kernel sources")
    return count, violations


def iter_sources(root: str) -> list[str]:
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in ("third_party", "build", "__pycache__", "fixtures"))
        for fn in sorted(filenames):
            if fn.endswith((".c", ".h")):
                files.append(os.path.join(dirpath, fn))
    return files


def run_self_test() -> int:
    cases = [
        ("volatile_hlt", '__asm__ volatile ("hlt");', False),
        ("nonvolatile_pause", '__asm__ ("pause");', True),
        ("memory_clobber", '__asm__ volatile ("sti; hlt" ::: "memory");', False),
        ("compiler_barrier", '__asm__ volatile ("" ::: "memory");', False),
        ("reg_output_pure", '__asm__ ("sqrtsd %1, %0" : "=x"(res) : "x"(x));', False),
        ("reg_binding", 'register u64 r10 __asm__("r10") = a4;', False),
        ("side_effect_output_no_volatile", '__asm__ ("cli" : "=r"(x));', True),
        ("empty_template", '__asm__ volatile ("");', True),
        ("unbalanced_paren", '__asm__ volatile ("cli";', True),
        ("braces_balanced", '__asm__ volatile ("1: jmp 1b" ::: "memory");', False),
        ("plain_asm_keyword", 'asm volatile ("hlt");', True),
    ]
    ok_all = True
    for name, snippet, want_viol in cases:
        _, viols = audit_source(snippet, name)
        good = (len(viols) > 0) == want_viol
        print(f"[INLINE-ASM] self-test {name}: {'PASS' if good else 'FAIL'} violations={viols}")
        if not good:
            ok_all = False
    print(f"[INLINE-ASM] SELF-TEST {'PASS' if ok_all else 'FAIL'} ({len(cases)}/{len(cases)} cases)")
    return 0 if ok_all else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.join(REPO, "src"))
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--out-dir", default=os.path.join(REPO, "build"))
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    t0 = time.monotonic()
    files = iter_sources(args.root)
    checks = []
    total_stmts = 0
    all_viols: list[str] = []
    for path in files:
        rel = os.path.relpath(path, REPO).replace(os.sep, "/")
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            src = f.read()
        n, viols = audit_source(src, rel)
        if n == 0 and not viols:
            continue
        total_stmts += n
        all_viols.extend(viols)
        checks.append({
            "name": rel,
            "passed": len(viols) == 0,
            "detail": f"{n} inline asm statement(s), {len(viols)} violation(s)"
                      + ("" if not viols else ": " + "; ".join(viols[:3])),
        })

    dur = time.monotonic() - t0
    write_reports("inline-asm", checks, dur, args.out_dir)
    passed = sum(1 for c in checks if c["passed"])
    if all_viols:
        print(f"[INLINE-ASM] FAIL: {len(all_viols)} violation(s) across {len(checks)} file(s)", file=sys.stderr)
        for v in all_viols[:40]:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print(f"[INLINE-ASM] PASS: {passed}/{len(checks)} files clean ({total_stmts} inline asm statements audited)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
