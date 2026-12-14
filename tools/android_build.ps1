# NDK 交叉构建 arm64-v8a（软实现 + 可选 Crypto 扩展）。
# 用法: .\tools\android_build.ps1 [-Api 28] [-Clean] [-MontAsm] [-OpenSSL]
param(
    [int]$Api = 28,
    [switch]$Clean,
    [switch]$MontAsm,  # 启用 mont_arm64.S（默认关；慢于内联 C，仅对比用）
    [switch]$OpenSSL  # 额外构建 bench_openssl（deps/openssl-arm64 缺则先跑 android_openssl.ps1）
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

$montAsmFlag = "OFF"
if ($MontAsm) { $montAsmFlag = "ON" }
Write-Host "NDK=$ndk  API=$Api  ABI=arm64-v8a  build=$buildDir  ARM64_MONT_ASM=$montAsmFlag  OpenSSL=$([bool]$OpenSSL)"
$cmakeArgs = @(
    "-S", ".", "-B", $buildDir, "-G", "Ninja",
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain",
    "-DANDROID_ABI=arm64-v8a",
    "-DANDROID_PLATFORM=android-$Api",
    "-DANDROID_STL=c++_static",
    "-DCMAKE_BUILD_TYPE=Release",
    "-DCRYPTOLIB_ARM64_MONT_ASM=$montAsmFlag"
)
if ($OpenSSL) {
    # bench_openssl 与 bench_hw 同口径跑 OpenSSL 侧；静态 libcrypto 交叉编译见
    # tools/android_openssl.ps1（Strawberry perl + Git sh + gmake 路线）。
    # 注意：NDK toolchain 下 find_path/find_library 会把 Z:\... 重根到 sysroot
    # （Z: 被剥掉拼到 NDK 下）→ NOTFOUND，必须直接预置三个缓存变量。
    $osslPrefix = Join-Path $root "deps\openssl-arm64"
    if (-not (Test-Path (Join-Path $osslPrefix "lib\libcrypto.a"))) {
        & (Join-Path $PSScriptRoot "android_openssl.ps1")
        if ($LASTEXITCODE -ne 0) { throw "android_openssl.ps1 failed" }
    }
    $cmakeArgs += @(
        "-DOPENSSL_ROOT_DIR=$osslPrefix",
        "-DOPENSSL_INCLUDE_DIR=$osslPrefix\include",
        "-DOPENSSL_SSL_LIBRARY=$osslPrefix\lib\libssl.a",
        "-DOPENSSL_CRYPTO_LIBRARY=$osslPrefix\lib\libcrypto.a"
    )
}
& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }

$targets = @("cryptolib", "cryptolib_tests", "bench_hw")
if ($OpenSSL) { $targets += "bench_openssl" }
cmake --build $buildDir --config Release --target $targets -j 8
if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

Write-Host "OK: $buildDir\libcryptolib.a"
Write-Host "    $buildDir\tests\cryptolib_tests"
Write-Host "    $buildDir\examples\bench_hw"
if ($OpenSSL) { Write-Host "    $buildDir\examples\bench_openssl" }
