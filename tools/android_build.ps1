# NDK 交叉构建 arm64-v8a（软实现 + 可选 Crypto 扩展）。
# 用法: .\tools\android_build.ps1 [-Api 28] [-Clean]
param(
    [int]$Api = 28,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$ndk = $env:ANDROID_NDK_HOME
if (-not $ndk) { $ndk = $env:ANDROID_NDK_ROOT }
if (-not $ndk -or -not (Test-Path $ndk)) {
    $guess = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"
    if (Test-Path $guess) {
        $ndk = (Get-ChildItem $guess -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
    }
}
if (-not $ndk -or -not (Test-Path $ndk)) {
    throw "未找到 NDK：请设置 ANDROID_NDK_HOME"
}

$toolchain = Join-Path $ndk "build\cmake\android.toolchain.cmake"
if (-not (Test-Path $toolchain)) {
    throw "缺少 android.toolchain.cmake: $toolchain"
}

$buildDir = "build-android-arm64"
if ($Clean -and (Test-Path $buildDir)) {
    Remove-Item -Recurse -Force $buildDir
}

Write-Host "NDK=$ndk  API=$Api  ABI=arm64-v8a  build=$buildDir"
cmake -S . -B $buildDir -G Ninja `
    -DCMAKE_TOOLCHAIN_FILE="$toolchain" `
    -DANDROID_ABI=arm64-v8a `
    -DANDROID_PLATFORM="android-$Api" `
    -DANDROID_STL=c++_static `
    -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }

cmake --build $buildDir --config Release --target cryptolib cryptolib_tests bench_hw -j 8
if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

Write-Host "OK: $buildDir\libcryptolib.a"
Write-Host "    $buildDir\tests\cryptolib_tests"
Write-Host "    $buildDir\examples\bench_hw"
