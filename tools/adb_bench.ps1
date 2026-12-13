# 推送并在已连接 Android 设备上跑 tests / bench_hw，结果拉回 build-android-arm64/。
# 用法: .\tools\adb_bench.ps1 [-Bulk 67108864] [-MinSec 3] [-SkipTests] [-SkipBench]
param(
    [long]$Bulk = 64MB,
    [double]$MinSec = 3.0,
    [switch]$SkipTests,
    [switch]$SkipBench
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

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

adb shell "mkdir -p $remote/tmp $remote/data"
adb push $benchBin "$remote/bench_hw" | Out-Null
if (Test-Path $testsBin) {
    adb push $testsBin "$remote/cryptolib_tests" | Out-Null
}
if (Test-Path $dataSrc) {
    adb push $dataSrc "$remote/" | Out-Null
}
adb shell "chmod 755 $remote/bench_hw $remote/cryptolib_tests 2>/dev/null; true"

if (-not $SkipTests -and (Test-Path $testsBin)) {
    Write-Host "=== cryptolib_tests on device ==="
    # 测试数据路径在编译期写死为宿主机路径时，无 OpenSSL 的用例会 SKIP；核心算法仍可跑。
    adb shell "cd $remote; ./cryptolib_tests" 2>&1 |
        Tee-Object (Join-Path $buildDir "tests_out.txt")
}

if (-not $SkipBench) {
    Write-Host "=== bench_hw bulk=$Bulk min_sec=$MinSec ==="
    adb shell "cd $remote; ./bench_hw $Bulk $MinSec" 2>&1 |
        Tee-Object (Join-Path $buildDir "bench_out.txt")
    Write-Host "Wrote $buildDir\bench_out.txt"
}
