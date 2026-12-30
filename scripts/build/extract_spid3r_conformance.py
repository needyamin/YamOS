#!/usr/bin/env python3
"""Extract all `aot: true` conformance cases from Spid3r's tests/engines/engine_matrix.rs,
run each against `spid3r run --engine tree` as reference oracle, cross-compile
for `x86_64-unknown-yamos --sysroot ...`, and emit manifest.json + bins/*.elf.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys


CASE_BLOCK_RE = re.compile(r'Case\s*\{[\s\S]*?\baot:\s*(?:true|false),[\s\S]*?\}', re.MULTILINE)
FIELD_NAME_RE = re.compile(r'\bname:\s*"([^"]+)"')
FIELD_SRC_RE = re.compile(r'\bsrc:\s*("(?:[^"\\]|\\.)*"|r#"[\s\S]*?"#)')
FIELD_OUT_RE = re.compile(r'\bout:\s*("(?:[^"\\]|\\.)*"|r#"[\s\S]*?"#)')
FIELD_CODE_RE = re.compile(r'\bcode:\s*(-?\d+)')
FIELD_ERR_RE = re.compile(r'\berr:\s*(None|Some\("((?:[^"\\]|\\.)*)"\))')
FIELD_AOT_RE = re.compile(r'\baot:\s*(true|false)')


def strip_comments_outside_strings(block: str) -> str:
    out = []
    i = 0
    n = len(block)
    while i < n:
        if block.startswith('r#"', i):
            end = block.find('"#', i + 3)
            end = n if end == -1 else end + 2
            out.append(block[i:end])
            i = end
        elif block[i] == '"':
            j = i + 1
            while j < n:
                if block[j] == '\\' and j + 1 < n:
                    j += 2
                elif block[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(block[i:j])
            i = j
        elif block.startswith('//', i):
            nl = block.find('\n', i)
            i = n if nl == -1 else nl
        else:
            out.append(block[i])
            i += 1
    return ''.join(out)


def parse_cases(text: str):
    cases = []
    for m in CASE_BLOCK_RE.finditer(text):
        cleaned = strip_comments_outside_strings(m.group(0))
        m_aot = FIELD_AOT_RE.search(cleaned)
        if not m_aot or m_aot.group(1) != "true":
            continue
        m_name = FIELD_NAME_RE.search(cleaned)
        m_src = FIELD_SRC_RE.search(cleaned)
        m_out = FIELD_OUT_RE.search(cleaned)
        m_code = FIELD_CODE_RE.search(cleaned)
        m_err = FIELD_ERR_RE.search(cleaned)
        if not (m_name and m_src and m_out and m_code and m_err):
            print(f"WARN: failed to parse Case block: {cleaned[:120]!r}", file=sys.stderr)
            continue
        cases.append({
            "name": m_name.group(1),
            "src": decode_rust_str(m_src.group(1)),
            "expected_out": decode_rust_str(m_out.group(1)),
            "expected_code": int(m_code.group(1)),
            "expected_err": decode_rust_str('"' + m_err.group(2) + '"') if m_err.group(2) else None,
        })
    return cases


def decode_rust_str(lit: str) -> str:
    if lit.startswith('r#"') and lit.endswith('"#') and len(lit) >= 5:
        return lit[3:-2]
    assert lit.startswith('"') and lit.endswith('"')
    s = lit[1:-1]
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt == 'n':
                out.append('\n')
            elif nxt == 'r':
                out.append('\r')
            elif nxt == 't':
                out.append('\t')
            elif nxt == '\\':
                out.append('\\')
            elif nxt == '"':
                out.append('"')
            elif nxt == '0':
                out.append('\0')
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def first_line(text: str) -> str:
    for ln in text.splitlines():
        s = ln.strip()
        if s:
            return s
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--spid3r-bin", required=True)
    ap.add_argument("--engine-matrix", required=True)
    ap.add_argument("--sysroot", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    text = open(args.engine_matrix, "r", encoding="utf-8").read()
    cases = parse_cases(text)

    if len(cases) < 75:
        print(f"ERROR: expected >= 75 aot:true cases in engine_matrix.rs, found {len(cases)}", file=sys.stderr)
        return 1

    src_dir = os.path.abspath(os.path.join(args.out_dir, "src"))
    bin_dir = os.path.abspath(os.path.join(args.out_dir, "bins"))
    run_cwd = os.path.abspath(args.out_dir)
    os.makedirs(src_dir, exist_ok=True)
    os.makedirs(bin_dir, exist_ok=True)
    os.makedirs(os.path.join(run_cwd, "target"), exist_ok=True)

    manifest = {
        "count": len(cases),
        "cases": [],
    }

    for idx, c in enumerate(cases, 1):
        name = c["name"]
        elf_stem = f"c{idx:02d}"
        src_path = os.path.join(src_dir, f"{name}.matrix")
        elf_path = os.path.join(bin_dir, f"{elf_stem}.elf")

        with open(src_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(c["src"])

        # 1. Reference run on `--engine tree`
        tree_res = subprocess.run(
            [args.spid3r_bin, "run", "--engine", "tree", src_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=run_cwd,
            timeout=30,
        )
        tree_out = tree_res.stdout
        tree_err_first = first_line(tree_res.stderr)
        tree_code = tree_res.returncode

        # Sanity check against engine_matrix oracle expectations
        if tree_out.rstrip("\r\n") != c["expected_out"].replace("\r\n", "\n"):
            print(f"[{idx}/{len(cases)}] WARN tree mismatch on {name}: got {tree_out!r}", file=sys.stderr)

        # 2. Cross-compile to x86_64-unknown-yamos ELF64 (incremental if source unchanged)
        build_res = subprocess.run(
            [
                args.spid3r_bin, "build", src_path,
                "--target", "x86_64-unknown-yamos",
                "--sysroot", args.sysroot,
                "--release",
                "-o", elf_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )

        if build_res.returncode != 0:
            if os.path.exists(elf_path):
                os.unlink(elf_path)
            b_err = first_line(build_res.stderr)
            manifest["cases"].append({
                "name": name,
                "elf_stem": elf_stem,
                "compile_error": True,
                "tree_code": tree_code,
                "tree_out": tree_out,
                "tree_err_first": tree_err_first,
                "build_code": build_res.returncode,
                "build_err_first": b_err,
            })
            print(f"[{idx}/{len(cases)}] {name}: compile-time negative (rc={build_res.returncode}) -> {b_err}")
        else:
            sz = os.path.getsize(elf_path)
            manifest["cases"].append({
                "name": name,
                "elf_stem": elf_stem,
                "compile_error": False,
                "elf_name": f"{elf_stem}.elf",
                "elf_size": sz,
                "tree_code": tree_code,
                "tree_out": tree_out,
                "tree_err_first": tree_err_first,
            })
            if idx % 10 == 0 or idx == len(cases):
                print(f"[{idx}/{len(cases)}] compiled {elf_stem}.elf ({name}, {sz} bytes)")

    manifest_path = os.path.join(args.out_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"Wrote {manifest_path} ({len(cases)} AOT conformance cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
