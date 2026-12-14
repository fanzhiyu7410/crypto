# 推送并在已连接 Android 设备上跑 tests / bench_hw，结果拉回 build-android-arm64/。
# 用法: .\tools\adb_bench.ps1 [-Bulk 67108864] [-MinSec 3] [-SkipTests] [-SkipBench] [-TestsOnly]
param(
    [long]$Bulk = 64MB,
    [double]$MinSec = 3.0,
    [switch]$SkipTests,
    [switch]$SkipBench,
    [switch]$TestsOnly  # 只跑单元测试，不跑 bench（docs\优化方案android.md 的验证流程用）
)

# adb 的进度条写 stderr；PowerShell 在 EAP=Stop 下会把重定向后的 stderr 当
# NativeCommandError 抛出（推送明明成功也中断）。这里用 Continue + 退出码判成败。
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($TestsOnly) { $SkipBench = $true }

$buildDir = "build-android-arm64"
$remote = "/data/local/tmp/cryptolib"
$testsBin = Join-Path $buildDir "tests\cryptolib_tests"
$benchBin = Join-Path $buildDir "examples\bench_hw"
$dataSrc = Join-Path $root "tests\data"

if (-not (Test-Path $benchBin)) {
    & "$PSScriptRoot\android_build.ps1"
}

$devs = adb devices | Select-String "`tdevice$"
if (-not $devs) { throw "无已连接的 adb device" }

function Push-Adb([string]$what, [string]$src, [string]$dst) {
    adb push $src $dst 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "adb push 失败: $what ($src)" }
}

adb shell "mkdir -p $remote/tmp $remote/data" | Out-Null
Push-Adb "bench_hw" $benchBin "$remote/bench_hw"
if (Test-Path $testsBin) { Push-Adb "cryptolib_tests" $testsBin "$remote/cryptolib_tests" }
if (Test-Path $dataSrc) { Push-Adb "data" $dataSrc "$remote/" }
adb shell "chmod 755 $remote/bench_hw $remote/cryptolib_tests 2>/dev/null; true" | Out-Null

if (-not $SkipTests -and (Test-Path $testsBin)) {
    Write-Host "=== cryptolib_tests on device ==="
    # 测试数据路径在编译期写死为宿主机路径时，无 OpenSSL 的用例会 SKIP；核心算法仍可跑。
    adb shell "cd $remote; ./cryptolib_tests" 2>&1 |
        Tee-Object (Join-Path $buildDir "tests_out.txt")
    if ($LASTEXITCODE -ne 0) { throw "设备单测失败（退出码 $LASTEXITCODE）" }
}

if (-not $SkipBench) {
    Write-Host "=== bench_hw bulk=$Bulk min_sec=$MinSec ==="
    adb shell "cd $remote; ./bench_hw $Bulk $MinSec" 2>&1 |
        Tee-Object (Join-Path $buildDir "bench_out.txt")
    if ($LASTEXITCODE -ne 0) { throw "bench_hw 失败（退出码 $LASTEXITCODE）" }
    Write-Host "Wrote $buildDir\bench_out.txt"
}
