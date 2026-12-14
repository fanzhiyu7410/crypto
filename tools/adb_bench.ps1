# 推送并在已连接 Android 设备上跑 tests / bench_hw，结果拉回 build-android-arm64/。
# 用法: .\tools\adb_bench.ps1 [-Bulk 67108864] [-MinSec 3] [-SkipTests] [-SkipBench] [-TestsOnly] [-Pin]
param(
    [long]$Bulk = 64MB,
    [double]$MinSec = 3.0,
    [switch]$SkipTests,
    [switch]$SkipBench,
    [switch]$TestsOnly, # 只跑单元测试，不跑 bench（docs\优化方案android.md 的验证流程用）
    [switch]$Pin,       # bench_hw -Pin：绑到最后一个最高频核（大小核 SoC 必开）
    [switch]$Json       # bench_hw -Json bench.json：机器可读结果，拉回 build-android-arm64/bench.json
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
$osslBin = Join-Path $buildDir "examples\bench_openssl"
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
if (Test-Path $osslBin) { Push-Adb "bench_openssl" $osslBin "$remote/bench_openssl" }
if (Test-Path $dataSrc) { Push-Adb "data" $dataSrc "$remote/" }
adb shell "chmod 755 $remote/bench_hw $remote/cryptolib_tests $remote/bench_openssl 2>/dev/null; true" | Out-Null

if (-not $SkipTests -and (Test-Path $testsBin)) {
    Write-Host "=== cryptolib_tests on device ==="
    # 测试数据路径在编译期写死为宿主机路径时，无 OpenSSL 的用例会 SKIP；核心算法仍可跑。
    adb shell "cd $remote; ./cryptolib_tests" 2>&1 |
        Tee-Object (Join-Path $buildDir "tests_out.txt")
    if ($LASTEXITCODE -ne 0) { throw "设备单测失败（退出码 $LASTEXITCODE）" }
}

if (-not $SkipBench) {
    # 跑分前尽量固定 governor=performance（方案 P0）；无 root 的生产机写不进去，
    # 此时退化为仅 -Pin 绑核（schedutil 在绑核后也基本稳定在最高频）。
    $gov = adb shell "echo performance > /sys/devices/system/cpu/cpu7/cpufreq/scaling_governor 2>/dev/null; cat /sys/devices/system/cpu/cpu7/cpufreq/scaling_governor" 2>$null
    if ("$gov".Trim() -eq "performance") {
        Write-Host "governor: performance (cpu7)"
    } else {
        Write-Host "governor: $("$gov".Trim())（无 root 不可写，靠 -Pin 固定 CPU）"
    }

    $benchArgs = "$Bulk $MinSec"
    if ($Pin) { $benchArgs += " -Pin" }
    if ($Json) { $benchArgs += " -Json bench.json" }
    Write-Host "=== bench_hw bulk=$Bulk min_sec=$MinSec pin=$Pin json=$Json ==="
    adb shell "cd $remote; ./bench_hw $benchArgs" 2>&1 |
        Tee-Object (Join-Path $buildDir "bench_out.txt")
    if ($LASTEXITCODE -ne 0) { throw "bench_hw 失败（退出码 $LASTEXITCODE）" }
    Write-Host "Wrote $buildDir\bench_out.txt"
    if ($Json) {
        adb pull "$remote/bench.json" (Join-Path $buildDir "bench.json") 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "拉回 bench.json 失败" }
        Write-Host "Wrote $buildDir\bench.json"
    }

    # OpenSSL 侧同口径成对跑（android_build.ps1 -OpenSSL 构建出 bench_openssl 时）
    if (Test-Path $osslBin) {
        $osslArgs = "$Bulk $MinSec"
        if ($Pin) { $osslArgs += " -Pin" }
        Write-Host "=== bench_openssl bulk=$Bulk min_sec=$MinSec pin=$Pin ==="
        adb shell "cd $remote; ./bench_openssl $osslArgs" 2>&1 |
            Tee-Object (Join-Path $buildDir "bench_openssl_out.txt")
        if ($LASTEXITCODE -ne 0) { throw "bench_openssl 失败（退出码 $LASTEXITCODE）" }
        Write-Host "Wrote $buildDir\bench_openssl_out.txt"
    }
}
