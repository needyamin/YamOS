param(
    [string]$Spid3rBin = "C:\Users\needyamin\OneDrive\Desktop\spid3r\target\release\spid3r.exe",
    [string]$Spid3rRepo = "C:\Users\needyamin\OneDrive\Desktop\spid3r",
    [string]$LldExe = "C:\Program Files\LLVM\bin\ld.lld.exe"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    function Write-Utf8NoBom([string]$Path, [string]$Text) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($Path, $Text.Replace("`r`n", "`n"), $utf8NoBom)
    }

    if (-not (Test-Path $Spid3rBin)) { throw "Missing $Spid3rBin" }
    if (-not (Test-Path $LldExe)) { throw "Missing $LldExe" }

    $Sysroot = Join-Path $RepoRoot "build\sysroot"
    $StaticLib = Join-Path $Sysroot "lib\libspid3r_lang.a"
    $Manifest = Join-Path $Sysroot "lib\runtime-manifest.json"
    if (-not (Test-Path $StaticLib)) { throw "Missing $StaticLib" }
    if (-not (Test-Path $Manifest)) { throw "Missing $Manifest" }
    if (-not (Test-Path "build\pal\spid3r_cli_entry.o")) {
        throw "Missing build\pal\spid3r_cli_entry.o (run make sysroot-pal in yamos-build first)"
    }

    $env:SPID3R_LLVM_BIN_DIR = "C:\Users\needyamin\AppData\Local\Programs\Spid3r"
    $env:SPID3R_LLVM_LIB_DIR = "C:\Users\needyamin\AppData\Local\Programs\Spid3r"

    Write-Host "[P3-LINK] Linking native Ring-3 build\spid3r.elf..."
    & $LldExe -nostdlib -static -z max-page-size=0x1000 --gc-sections `
        -T build\sysroot\lib\yamos.ld build\sysroot\lib\crt0.o build\pal\spid3r_cli_entry.o `
        --start-group build\sysroot\lib\libspid3r_lang.a build\sysroot\lib\libyam_pal.a build\sysroot\lib\libgcc.a --end-group `
        -o build\spid3r.elf
    if ($LASTEXITCODE -ne 0) { throw "ld.lld failed ($LASTEXITCODE)" }
    $elfSize = (Get-Item "build\spid3r.elf").Length
    Write-Host "[P3-LINK] build\spid3r.elf ready ($elfSize bytes)"

    New-Item -ItemType Directory -Force -Path "build\cli" | Out-Null
    $cliTools = @("yps", "ytop", "ynet", "ymem", "ylog", "yconf", "yfw", "yamtool")
    foreach ($tool in $cliTools) {
        Write-Host "[P3-CLI] Building src\os\apps\cli\$tool.matrix -> build\cli\$tool.elf"
        & $Spid3rBin build "src\os\apps\cli\$tool.matrix" --target x86_64-unknown-yamos --sysroot $Sysroot --release -o "build\cli\$tool.elf"
        if ($LASTEXITCODE -ne 0) { throw "Failed building CLI tool $tool" }
    }

    $Stage = Join-Path $RepoRoot "build\p3_disk_stage"
    if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }

    $dirs = @(
        "usr\bin",
        "usr\lib",
        "usr\lib\tampered_lib",
        "usr\lib\tampered_sig",
        "usr\share\spid3r\examples",
        "usr\share\spid3r\examples\freestanding",
        "usr\share\spid3r\selfhost",
        "usr\share\spid3r\p3",
        "etc\yamos"
    )
    foreach ($d in $dirs) {
        New-Item -ItemType Directory -Force -Path (Join-Path $Stage $d) | Out-Null
    }

    Copy-Item "build\spid3r.elf" (Join-Path $Stage "usr\bin\spid3r") -Force
    Copy-Item "build\spid3r.elf" (Join-Path $Stage "usr\bin\spvm") -Force
    foreach ($tool in $cliTools) {
        Copy-Item "build\cli\$tool.elf" (Join-Path $Stage "usr\bin\$tool") -Force
    }

    Copy-Item $StaticLib (Join-Path $Stage "usr\lib\libspid3r_lang.a") -Force
    Copy-Item $Manifest (Join-Path $Stage "usr\lib\runtime-manifest.json") -Force
    if (Test-Path "$Manifest.sha256") {
        Copy-Item "$Manifest.sha256" (Join-Path $Stage "usr\lib\runtime-manifest.json.sha256") -Force
    }

    # Tampered library test case (1-byte flip in libspid3r_lang.a, valid manifest)
    $libBytes = [System.IO.File]::ReadAllBytes($StaticLib)
    $libBytes[64] = $libBytes[64] -bxor 0x01
    [System.IO.File]::WriteAllBytes((Join-Path $Stage "usr\lib\tampered_lib\libspid3r_lang.a"), $libBytes)
    Copy-Item $Manifest (Join-Path $Stage "usr\lib\tampered_lib\runtime-manifest.json") -Force

    # Tampered Ed25519 signature test case (valid lib, 1-hex-char flip in sig_hex)
    Copy-Item $StaticLib (Join-Path $Stage "usr\lib\tampered_sig\libspid3r_lang.a") -Force
    $tamperedSigOut = Join-Path $Stage "usr\lib\tampered_sig\runtime-manifest.json"
    @'
import json, sys
m = json.load(open(sys.argv[1], "r", encoding="utf-8"))
sig = m["sec_b"]["sig_hex"]
flipped = ("1" if sig[0] != "1" else "2") + sig[1:]
m["sec_b"]["sig_hex"] = flipped
open(sys.argv[2], "w", encoding="utf-8", newline="\n").write(json.dumps(m, indent=2) + "\n")
'@ | python - $Manifest $tamperedSigOut
    if ($LASTEXITCODE -ne 0) { throw "Failed generating tampered_sig manifest" }

    # Copy all 25 examples and compute exact host expected output manifest
    Get-ChildItem (Join-Path $Spid3rRepo "examples\*.matrix") | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $Stage "usr\share\spid3r\examples\$($_.Name)") -Force
    }
    Copy-Item (Join-Path $Spid3rRepo "examples\freestanding\hello.matrix") (Join-Path $Stage "usr\share\spid3r\examples\freestanding\hello.matrix") -Force

    Write-Host "[P3-EX] Generating expected stdout manifest for all 25 Spid3r examples..."
    @'
import json, os, subprocess, sys
sp_bin, ex_dir, out_json = sys.argv[1], sys.argv[2], sys.argv[3]
files = []
for root, _, names in os.walk(ex_dir):
    for n in sorted(names):
        if n.endswith(".matrix"):
            full = os.path.join(root, n)
            rel = os.path.relpath(full, ex_dir).replace("\\", "/")
            files.append((rel, full))
files.sort(key=lambda x: x[0])
cases = []
for rel, full in files:
    is_lib = (rel == "math_util.matrix")
    mode = "check" if is_lib else "run"
    cmd = [sp_bin, mode, full]
    res = subprocess.run(cmd, input=b"", capture_output=True)
    out = res.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    out = out.replace(full, f"/usr/share/spid3r/examples/{rel}")
    err = res.stderr.decode("utf-8", errors="replace").replace("\r\n", "\n")
    cases.append({
        "rel": rel,
        "mode": mode,
        "rc": res.returncode,
        "stdout": out,
        "stderr": err,
    })
    if res.returncode != 0:
        raise RuntimeError(f"Example {rel} failed on host (rc={res.returncode}): {err}")
open(out_json, "w", encoding="utf-8", newline="\n").write(json.dumps({"cases": cases}, indent=2) + "\n")
print(f"[P3-EX] Verified {len(cases)}/25 host examples cleanly")
'@ | python - $Spid3rBin (Join-Path $Spid3rRepo "examples") (Join-Path $RepoRoot "build\p3_examples_expected.json")
    if ($LASTEXITCODE -ne 0) { throw "Host example manifest generation failed" }

    # Copy pure-Spid3r selfhost modules + vm_main.matrix + Stage-1 spid3r-self.matrixc
    $selfhostMods = @(
        "token.matrix", "ast.matrix", "lexer.matrix", "lexer_json.matrix",
        "parser.matrix", "semantic.matrix", "lower.matrix", "bytecode_matrix.matrix",
        "vmc.matrix", "flatten.matrix", "vm_main.matrix"
    )
    foreach ($sm in $selfhostMods) {
        Copy-Item (Join-Path $Spid3rRepo "selfhost\$sm") (Join-Path $Stage "usr\share\spid3r\selfhost\$sm") -Force
    }
    $stage1Out = Join-Path $Stage "usr\share\spid3r\selfhost\spid3r-self.matrixc"
    & $Spid3rBin compile (Join-Path $Spid3rRepo "selfhost\vm_main.matrix") -o $stage1Out
    if ($LASTEXITCODE -ne 0) { throw "Failed compiling Stage-1 spid3r-self.matrixc" }

    # Generate binfmt + JIT + sha256 test artifacts in usr/share/spid3r/p3/
    $p3Dir = Join-Path $Stage "usr\share\spid3r\p3"
    $helloBinfmtSrc = Join-Path $p3Dir "hello_binfmt.matrix"
    $helloBinfmtMat = Join-Path $p3Dir "hello_binfmt.matrixc"
    @'
fn main() -> int {
    println("BINFMT_MATRIXC_OK:" + args().join(","));
    return 0;
}
'@ | ForEach-Object { Write-Utf8NoBom $helloBinfmtSrc $_ }
    & $Spid3rBin compile $helloBinfmtSrc -o $helloBinfmtMat
    if ($LASTEXITCODE -ne 0) { throw "Failed compiling hello_binfmt.matrixc" }

    Write-Utf8NoBom (Join-Path $p3Dir "hello_shebang.sp") @"
#!/usr/bin/spid3r run
fn main() -> int {
    println("BINFMT_SHEBANG_OK:" + args().join(","));
    return 0;
}
"@

    Write-Utf8NoBom (Join-Path $p3Dir "jit_fib.matrix") @'
fn fib(n: int) -> int {
    if n <= 1 {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

fn main() -> int {
    let t0 = now_us();
    let r = fib(28);
    let dt = now_us() - t0;
    println("RESULT=" + string(r));
    println("US=" + string(dt));
    return 0;
}
'@

    Write-Utf8NoBom (Join-Path $p3Dir "jit_loops.matrix") @'
fn sum_loop(n: int) -> int {
    let s = 0;
    let i = 1;
    while i <= n {
        s = s + i;
        i = i + 1;
    }
    return s;
}

fn main() -> int {
    let t0 = now_us();
    let r = sum_loop(2000000);
    let dt = now_us() - t0;
    println("RESULT=" + string(r));
    println("US=" + string(dt));
    return 0;
}
'@

    Write-Utf8NoBom (Join-Path $p3Dir "sha256_cmp.matrix") @'
fn main() -> int {
    let a = args();
    if a.len() < 2 {
        eprint("usage: sha256_cmp <f1> <f2>\n");
        return 2;
    }
    let b1 = read_bytes(a[0]).unwrap();
    let b2 = read_bytes(a[1]).unwrap();
    let h1 = sha256(b1);
    let h2 = sha256(b2);
    let m = if h1 == h2 { 1 } else { 0 };
    println("LEN1=" + string(b1.len()) + " LEN2=" + string(b2.len()) + " SHA1=" + h1 + " SHA2=" + h2 + " MATCH=" + string(m));
    return 0;
}
'@

    [System.IO.File]::WriteAllBytes((Join-Path $p3Dir "empty.txt"), [byte[]]@())

    Write-Utf8NoBom (Join-Path $p3Dir "p5_yamgc3.matrix") @'
fn main() -> int {
    let before_cells = gc_live_cells();
    let buf = iobuf(16384);
    let i = 0;
    while i < 100 {
        buf.reset();
        let sl = buf.alloc(64);
        sl.write_str("HTTP/1.1 200 OK");
        i = i + 1;
    }
    let after_cells = gc_live_cells();
    if after_cells != before_cells {
        println("P5_VM_SPID3R FAIL gc_delta=" + string(after_cells - before_cells));
        return 1;
    }
    let a = [1, 2];
    let b = [3, 4];
    a.push(b);
    b.push(a);
    let st0 = gc_stats();
    let _c = gc_collect();
    let st1 = gc_stats();
    if st0["total_card_marks"] <= 0 or st1["concurrent_marks"] < 1 {
        println("P5_VM_SPID3R FAIL card/concurrent");
        return 2;
    }
    println("P5_VM_SPID3R PASS gc_delta=0 card_marks=" + string(st1["total_card_marks"]) + " stw_us=" + string(st1["last_stw_us"]));
    return 0;
}
'@

    Write-Utf8NoBom (Join-Path $Stage "etc\yamos\system.conf") "hostname=yamos-cloud`nrelease=0.6.0-server`njit_policy=wx_capability`nsec_b=ed25519`n"

        Write-Host "[P3-DISK] Packing 320 MiB FAT32 build\p3-toolchain.disk inside yamos-build..."
    docker run --rm -v "${RepoRoot}:/work" -w /work yamos-build bash -c '
        set -euo pipefail
        rm -f build/p3-toolchain.disk
        truncate -s 320M build/p3-toolchain.disk
        if command -v mkfs.fat >/dev/null 2>&1; then
            mkfs.fat -F 32 -s 4 -n YAMP3 build/p3-toolchain.disk >/dev/null
        else
            mformat -i build/p3-toolchain.disk -F -c 4 -v YAMP3 ::
        fi
        python3 scripts/verify_fat32.py build/p3-toolchain.disk
        mcopy -i build/p3-toolchain.disk -s -o build/p3_disk_stage/* ::/
        mdir -i build/p3-toolchain.disk ::/usr/bin ::/usr/lib ::/usr/share/spid3r/selfhost ::/usr/share/spid3r/p3 | head -n 40
    '
    if ($LASTEXITCODE -ne 0) { throw "Failed building p3-toolchain.disk" }
    Write-Host "[P3-DISK] build\p3-toolchain.disk ready!"
}
finally {
    Pop-Location
}
