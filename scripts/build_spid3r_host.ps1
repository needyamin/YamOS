param(
    [string]$Spid3rBin = "C:\Users\needyamin\OneDrive\Desktop\spid3r\target\release\spid3r.exe",
    [string]$Spid3rRepo = "C:\Users\needyamin\OneDrive\Desktop\spid3r",
    [switch]$SkipConformance
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    if (-not (Test-Path $Spid3rBin)) {
        throw "Spid3r compiler binary not found at $Spid3rBin"
    }
    $Sysroot = Join-Path $RepoRoot "build\sysroot"
    if (-not (Test-Path (Join-Path $Sysroot "lib\libspid3r_lang.a"))) {
        throw "Missing $Sysroot\lib\libspid3r_lang.a"
    }
    if (-not (Test-Path (Join-Path $Sysroot "lib\libyam_pal.a"))) {
        throw "Missing $Sysroot\lib\libyam_pal.a (run make sysroot-pal in yamos-build first)"
    }

    $env:SPID3R_LLVM_BIN_DIR = "C:\Users\needyamin\AppData\Local\Programs\Spid3r"
    $env:SPID3R_LLVM_LIB_DIR = "C:\Users\needyamin\AppData\Local\Programs\Spid3r"

    New-Item -ItemType Directory -Force -Path (Join-Path $RepoRoot "build\kernel") | Out-Null

    Write-Host "[SPID3R-R0] Building src/kernel/spid3r_khelper.matrix..."
    & $Spid3rBin build "src\kernel\spid3r_khelper.matrix" --target x86_64-unknown-yamos --profile=kernel --release --emit-obj -o "build\kernel\spid3r_khelper.o"
    if ($LASTEXITCODE -ne 0) { throw "Ring-0 spid3r_khelper build failed ($LASTEXITCODE)" }

    Write-Host "[SPID3R-R0] Building src/kernel/yamfs_engine.matrix..."
    & $Spid3rBin build "src\kernel\yamfs_engine.matrix" --target x86_64-unknown-yamos --profile=kernel --release --emit-obj -o "build\kernel\yamfs_engine.o"
    if ($LASTEXITCODE -ne 0) { throw "Ring-0 yamfs_engine build failed ($LASTEXITCODE)" }

    Write-Host "[SPID3R-R0] Building src/kernel/yamfilter.matrix..."
    & $Spid3rBin build "src\kernel\yamfilter.matrix" --target x86_64-unknown-yamos --profile=kernel --release --emit-obj -o "build\kernel\yamfilter.o"
    if ($LASTEXITCODE -ne 0) { throw "Ring-0 yamfilter build failed ($LASTEXITCODE)" }

    $r3Apps = @(
        @{ Src = "src\os\apps\spid3r_hello.matrix"; Out = "build\spid3r-hello.elf" },
        @{ Src = "src\os\apps\spid3r_svc.matrix"; Out = "build\spid3r-svc.elf" },
        @{ Src = "src\os\apps\spid3r_ipc_test.matrix"; Out = "build\spid3r-ipc-test.elf" },
        @{ Src = "src\os\apps\spid3r_simd_test.matrix"; Out = "build\spid3r-simd-test.elf" },
        @{ Src = "src\os\apps\spid3r_p5_test.matrix"; Out = "build\spid3r-p5-test.elf" },
        @{ Src = "src\os\apps\spid3r_p7_test.matrix"; Out = "build\spid3r-p7-test.elf" },
        @{ Src = "src\os\apps\cli\yfw.matrix"; Out = "build\yfw.elf" }
    )
    foreach ($app in $r3Apps) {
        Write-Host "[SPID3R-R3] Building $($app.Src) -> $($app.Out)"
        & $Spid3rBin build $app.Src --target x86_64-unknown-yamos --sysroot $Sysroot --release -o $app.Out
        if ($LASTEXITCODE -ne 0) { throw "Failed building $($app.Src)" }
    }

    if (-not $SkipConformance) {
        Write-Host "[P2-CONF] Generating all AOT conformance ELFs + tree reference from engine_matrix.rs..."
        $genScript = Join-Path $PSScriptRoot "extract_spid3r_conformance.py"
        python $genScript --spid3r-bin $Spid3rBin --engine-matrix (Join-Path $Spid3rRepo "tests\engines\engine_matrix.rs") --sysroot $Sysroot --out-dir (Join-Path $RepoRoot "build\p2_conformance")
        if ($LASTEXITCODE -ne 0) { throw "Conformance extraction/compilation failed ($LASTEXITCODE)" }
    }
}
finally {
    Pop-Location
}
