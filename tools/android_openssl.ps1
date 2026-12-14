# 交叉编译 OpenSSL arm64 静态库，供 bench_openssl 链接（方案 P0 第 2 项）。
# 产物: deps/openssl-arm64/{include,lib/libcrypto.a}
# 路线: 本机 perl（Strawberry）+ gmake + Git 的 sh.exe 跑 OpenSSL 的 unix 风格
# Makefile（WSL 无 make 且 sudo 需密码；android-arm64 目标从 ANDROID_NDK_ROOT
# 自动取 llvm 工具链）。已存在 libcrypto.a 时直接返回。
# 用法: .\tools\android_openssl.ps1 [-Version 3.5.9] [-Clean]
param(
    [string]$Version = "3.5.9",
    [switch]$Clean
)

$ErrorActionPreference = "Continue"  # perl/gmake 走 stderr 会触发 NativeCommandError；改用退出码判成败
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$prefix = Join-Path $root "deps\openssl-arm64"
$libcrypto = Join-Path $prefix "lib\libcrypto.a"
$cache = Join-Path $env:TEMP "opencode"
$srcDir = Join-Path $cache "openssl-$Version"
if ($Clean) {
    if (Test-Path $prefix) { Remove-Item -Recurse -Force $prefix }
    if (Test-Path $srcDir) { Remove-Item -Recurse -Force $srcDir }  # 失败构建会留下空的重定向产物
}
if (Test-Path $libcrypto) {
    Write-Host "OK（已存在）: $libcrypto"
    exit 0
}

# ---- NDK（与 android_build.ps1 同一发现逻辑）----
$ndk = $env:ANDROID_NDK_HOME
if (-not $ndk) { $ndk = $env:ANDROID_NDK_ROOT }
if (-not $ndk -or -not (Test-Path $ndk)) {
    $guess = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk"
    if (Test-Path $guess) {
        $ndk = (Get-ChildItem $guess -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
    }
}
if (-not $ndk -or -not (Test-Path $ndk)) { throw "未找到 NDK：请设置 ANDROID_NDK_HOME" }

# ---- 工具: perl / gmake / sh ----
$perl = (Get-Command perl -ErrorAction SilentlyContinue).Source
if (-not $perl) { throw "未找到 perl（需要 Strawberry Perl）" }
$gmake = (Get-Command gmake -ErrorAction SilentlyContinue).Source
if (-not $gmake) {
    foreach ($c in @("C:\Strawberry\c\bin\gmake.exe")) {
        if (Test-Path $c) { $gmake = $c; break }
    }
}
if (-not $gmake) { throw "未找到 gmake（Strawberry c\bin\gmake.exe）" }
$gitSh = $null
$git = (Get-Command git -ErrorAction SilentlyContinue).Source
if ($git) {
    $cand = Join-Path (Split-Path -Parent (Split-Path -Parent $git)) "usr\bin\sh.exe"
    if (Test-Path $cand) { $gitSh = Split-Path -Parent $cand }
}
if (-not $gitSh) { throw "未找到 sh.exe（需要 Git for Windows 的 usr\bin\sh.exe）" }

# ---- 源码（缓存里解压，跨盘复用）----
$tarball = Join-Path $cache "openssl-$Version.tar.gz"
if (-not (Test-Path $srcDir)) {
    if (-not (Test-Path $tarball)) {
        $url = "https://github.com/openssl/openssl/releases/download/openssl-$Version/openssl-$Version.tar.gz"
        Write-Host "下载 $url"
        Invoke-WebRequest -Uri $url -OutFile $tarball -UseBasicParsing
    }
    Write-Host "解压 $tarball"
    tar -xzf $tarball -C $cache
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $srcDir)) { throw "解压失败" }
}

# ---- Configure + build + install ----
# 注意1: PATH 前置 Git usr\bin（给 gmake 提供 sh.exe）后，其自带的 MSYS perl.exe
#       会遮蔽 Strawberry perl（@INC 是 /usr/lib/perl5，Windows 上不可用）——必须用绝对路径调 perl。
#       且必须用正斜杠调用：$^X 会写进 Makefile 的 $(PERL)，反斜杠会被 sh 当转义符吃掉
#       （C:\Strawberry\... → C:Strawberryperlbinperl.exe: command not found）。
# 注意2: 15-android.conf 用 which("clang") =~ ^$ndk/.*/prebuilt/ 探测工具链：
#       ANDROID_NDK_ROOT 与 PATH 里的 llvm bin 必须是正斜杠，且 llvm bin 要在 PATH 上，
#       否则报 "no NDK aarch64-linux-android-gcc on $PATH"（另见 NoShortPath.pm）。
$llvmHost = (Get-ChildItem (Join-Path $ndk "toolchains\llvm\prebuilt") -Directory |
             Select-Object -First 1).Name
$ndkUnix = ($ndk -replace '\\', '/')
$llvmBin = "$ndkUnix/toolchains/llvm/prebuilt/$llvmHost/bin"
$env:ANDROID_NDK_ROOT = $ndkUnix
$env:PATH = "$llvmBin;$gitSh;$(Split-Path -Parent $gmake);$env:PATH"
$prefixUnix = ($prefix -replace '\\', '/')

Write-Host "NDK=$ndkUnix"
Write-Host "Configure android-arm64 → $prefixUnix"
Push-Location $srcDir
try {
    & ($perl -replace '\\', '/') -I"$root\tools" -MNoShortPath Configure android-arm64 no-shared no-tests no-apps no-zlib no-zstd -D__ANDROID_API__=28 --prefix=$prefixUnix
    if ($LASTEXITCODE -ne 0) { throw "Configure failed" }

    # Windows 反斜杠泄漏（Makefile 由 configdata.pm 子进程生成，不经 -MNoShortPath）：
    # 1. $(PERL)：win32 perl 的 $^X 是反斜杠（GetModuleFileName），被 Git sh 当转义符吃掉
    #    （C:\Strawberry\... → C:Strawberryperlbinperl.exe: command not found）；
    # 2. OPENSSLDIR=Z:\...\ssl：进 -DOPENSSLDIR 的 C 字符串后 \s/\o 成非法转义；
    # 3. 对象路径 providers\...\X.o：recipe 在 sh 下执行，无引号反斜杠被吃掉，
    #    clang 实际 -o 到 providersimplementationsX.o，ar 再报 No such file。
    # 统一转正斜杠：只转「路径字符 \ 路径字符」，\" 转义与行尾续行符不受影响。
    $mkPath = Join-Path $srcDir "Makefile"
    $mkText = [System.IO.File]::ReadAllText($mkPath)
    $mkText = [regex]::Replace($mkText, '([A-Za-z0-9_.:])\\([A-Za-z0-9_.-])', '$1/$2')
    [System.IO.File]::WriteAllText($mkPath, $mkText, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "gmake -j8"
    & $gmake -j8
    if ($LASTEXITCODE -ne 0) { throw "gmake failed" }

    Write-Host "gmake install_sw"
    & $gmake install_sw
    if ($LASTEXITCODE -ne 0) { throw "install_sw failed" }
}
finally {
    Pop-Location
}

if (-not (Test-Path $libcrypto)) { throw "缺少产物: $libcrypto" }
Write-Host "OK: $libcrypto"
