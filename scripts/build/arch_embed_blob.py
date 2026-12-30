#!/usr/bin/env python3
"""Generate a deterministic C header embedding Ring-3 ELF/SO files for AArch64 / RISC-V 64."""
import argparse
import os
import sys


def sym_name(path: str) -> str:
    base = os.path.basename(path)
    return "g_emb_" + "".join(ch if ch.isalnum() else "_" for ch in base)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--entry", action="append", required=True,
                    help="guest_path=host_file")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    lines = [
        "/* Auto-generated deterministic embedded initramfs bundle */",
        "#ifndef YAM_ARCH_INITRD_GEN_H",
        "#define YAM_ARCH_INITRD_GEN_H",
        "#include \"arch_user.h\"",
        "",
    ]
    tbl = []
    for spec in args.entry:
        gpath, hpath = spec.split("=", 1)
        data = open(hpath, "rb").read()
        sname = sym_name(gpath)
        lines.append(f"static const u8 {sname}[] = {{")
        for i in range(0, len(data), 16):
            chunk = ",".join(f"0x{b:02x}" for b in data[i:i + 16])
            lines.append(f"    {chunk},")
        lines.append("};")
        lines.append("")
        tbl.append((gpath, sname, len(data)))

    lines.append("static const arch_initrd_file_t g_arch_initrd_files[] = {")
    for gpath, sname, sz in tbl:
        lines.append(f'    {{ "{gpath}", {sname}, {sz}u }},')
    lines.append("};")
    lines.append(f"static const usize g_arch_initrd_count = {len(tbl)}u;")
    lines.append("#endif")
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
