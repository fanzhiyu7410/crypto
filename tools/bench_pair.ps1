# 同口径对照：固定 bulk 块 + 最短墙钟时间，先后跑 OpenSSL 与 cryptolib。
# 用法: .\tools\bench_pair.ps1 [bulk_bytes] [min_sec]
param(
    [long]$Bulk = 64MB,
    [double]$MinSec = 3.0
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue

if (-not (Test-Path "build\examples\bench_hw.exe")) {
    cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
}
# 尽量找到 conda/系统 OpenSSL
if ($env:CONDA_PREFIX) {
    $env:OPENSSL_ROOT_DIR = Join-Path $env:CONDA_PREFIX "Library"
}
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release | Out-Null
cmake --build build --config Release --target bench_hw bench_openssl -j 8
if ($LASTEXITCODE -ne 0) {
    cmake --build build --config Release --target bench_hw -j 8
}

$outDir = "build"
$hw = Join-Path $outDir "examples\bench_hw.exe"
$ossl = Join-Path $outDir "examples\bench_openssl.exe"

Write-Host "=== pair: bulk=$Bulk min_sec=$MinSec ==="
Write-Host "NOTE: 请空载运行；非对称现按 min_sec 墙钟计时（勿在 HandBrake 等占满 CPU 时测）"
if (Test-Path $ossl) {
    & $ossl $Bulk $MinSec 2>&1 | Tee-Object (Join-Path $outDir "bench_openssl_out.txt")
} else {
    Write-Host "bench_openssl not built (OpenSSL not found). Only cryptolib."
}
& $hw $Bulk $MinSec 2>&1 | Tee-Object (Join-Path $outDir "bench_out.txt")
Write-Host "Wrote build/bench_openssl_out.txt and build/bench_out.txt"
Write-Host "TODO: 用上述两份输出更新 docs/openssl本机基准.md（OpenSSL+cryptolib 全表）"
