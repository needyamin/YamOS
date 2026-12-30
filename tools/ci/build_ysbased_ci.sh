#!/usr/bin/env bash
# Cross-compile YSBASE (build/ysbased.elf) for x86_64-unknown-yamos inside CI.
# Requires: `spid3r` in PATH, `build/sysroot/lib/libspid3r_lang.a`, `libyam_pal.a`,
# and `SPID3R_RUNTIME_TRUST_PK` exported by setup-yamos.
set -euo pipefail

REPO_ROOT="$(pwd)"
YSBASE_REPO_URL="${YSBASE_REPO_URL:-https://github.com/needyamin/ysbase.git}"
YSBASE_REF="${YSBASE_REF:-main}"
YSBASE_DIR="${YSBASE_DIR:-${RUNNER_TEMP:-/tmp}/ysbase}"
SYSROOT_DIR="${REPO_ROOT}/build/sysroot"
OUT_ELF="${REPO_ROOT}/build/ysbased.elf"

if [ -f "${OUT_ELF}" ]; then
  echo "[YSBASE-CI] Using existing ${OUT_ELF}"
  exit 0
fi

if ! command -v spid3r >/dev/null 2>&1; then
  echo "error: 'spid3r' not found in PATH" >&2
  exit 1
fi
for f in crt0.o libgcc.a libyam_pal.a libspid3r_lang.a yamos.ld runtime-manifest.json; do
  if [ ! -f "${SYSROOT_DIR}/lib/${f}" ]; then
    echo "error: missing ${SYSROOT_DIR}/lib/${f} (run make sysroot-pal first)" >&2
    exit 1
  fi
done

if [ ! -d "${YSBASE_DIR}/.git" ]; then
  rm -rf "${YSBASE_DIR}"
  echo "[YSBASE-CI] Cloning ${YSBASE_REPO_URL} (${YSBASE_REF}) -> ${YSBASE_DIR}"
  git clone --depth 1 --branch "${YSBASE_REF}" "${YSBASE_REPO_URL}" "${YSBASE_DIR}"
fi

MOD_FILE="${YSBASE_DIR}/src/platform/mod.matrix"
if [ ! -f "${MOD_FILE}" ]; then
  echo "error: missing ${MOD_FILE}" >&2
  exit 1
fi

BACKUP="$(mktemp)"
cp -f "${MOD_FILE}" "${BACKUP}"
restore_mod() {
  cp -f "${BACKUP}" "${MOD_FILE}"
  rm -f "${BACKUP}"
}
trap restore_mod EXIT

python3 - "${MOD_FILE}" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, "r", encoding="utf-8").read()
old = 'import "platform/host" as backend;'
new = 'import "platform/yamos_adapter" as backend;'
if old not in txt:
    raise SystemExit(f"error: expected '{old}' in {p}")
open(p, "w", encoding="utf-8", newline="\n").write(txt.replace(old, new, 1))
PY

echo "[YSBASE-CI] Building build/ysbased.elf (x86_64-unknown-yamos)..."
mkdir -p "$(dirname "${OUT_ELF}")"
SPID3R_PATH="${YSBASE_DIR}/src:${REPO_ROOT}/stdlib" \
SPID3R_RUNTIME_REQUIRE_PIN=1 \
  spid3r build "${YSBASE_DIR}/src/main.matrix" \
    --target x86_64-unknown-yamos \
    --sysroot "${SYSROOT_DIR}" \
    --release \
    -o "${OUT_ELF}"

ls -lh "${OUT_ELF}"
python3 - "${OUT_ELF}" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
    raise SystemExit(f"error: {sys.argv[1]} is not a valid little-endian ELF64")
_, e_machine = struct.unpack_from("<HH", data, 16)
if e_machine != 0x3E:
    raise SystemExit(f"error: {sys.argv[1]} unexpected e_machine=0x{e_machine:x}")
print(f"[YSBASE-CI] Verified ELF64 x86-64: {sys.argv[1]} ({len(data)} bytes)")
PY
