# 绕过 IPC::Cmd::can_run 的 Windows 路径改写（配合 tools/android_openssl.ps1）。
#
# 问题链：
#   1. IPC::Cmd::can_run 在 Win32 上对每个 PATH 目录用 Win32::GetShortPathName
#      转成 8.3 短路径（C:/.../30.0.16248370 → C:\...\300~1.162），随后
#      File::Spec::Win32::catfile 再把分隔符统一成反斜杠；
#   2. OpenSSL Configurations/15-android.conf 用 which() 结果与 $ndk（正斜杠，
#      来自 ANDROID_NDK_ROOT）做 ^$ndk/.*/prebuilt/ 正则来探测 NDK 工具链——
#      短路径/反斜杠永远 NOMATCH → die "no NDK aarch64-linux-android-gcc on $PATH"。
#
# 解法：整体替换 IPC::Cmd::can_run，按 PATH 原样拼接（正斜杠），不做短路径化。
# 另外 15-android.conf 第 40 行 $ndk = canonpath($ndk) 在 Win32 上把
# ANDROID_NDK_ROOT 变成反斜杠，插进正则后 \U/\A/\S 等被当转义符，永远 NOMATCH
# ——File::Spec::Win32::canonpath 也改为输出正斜杠（Functions::canonpath 是
# 运行时派发到该方法的，必须在 File::Spec::Functions 加载前打补丁）。
# 用法: perl -Itools -MNoShortPath Configure android-arm64 ...
package NoShortPath;
use strict;
use warnings;

BEGIN {
    require File::Spec::Win32;
    my $orig_canon = \&File::Spec::Win32::canonpath;
    no warnings 'redefine', 'prototype';
    *File::Spec::Win32::canonpath = sub {
        my $r = $orig_canon->(@_);
        $r =~ s{\\}{/}g if defined $r;
        return $r;
    };

    require Win32;
    *Win32::GetShortPathName = sub { $_[0] };

    require IPC::Cmd;
    *IPC::Cmd::can_run = sub {
        my ($command) = @_;
        require File::Spec;
        my @ext = ('');
        if ($^O eq 'MSWin32') {
            push @ext, split /;/, ($ENV{PATHEXT} || '.EXE;.BAT;.CMD');
            @ext = map { uc } @ext;
        }
        if (File::Spec->file_name_is_absolute($command)) {
            for my $ext (@ext) {
                my $f = $command . $ext;
                return $f if -f $f;
            }
            return;
        }
        for my $dir (File::Spec->path(), File::Spec->curdir()) {
            next unless defined $dir && length $dir && -d $dir;
            for my $ext (@ext) {
                my $abs = $dir;
                $abs =~ s{[\\/]+$}{};
                my $f = "$abs/$command$ext";
                return $f if -f $f;
            }
        }
        return;
    };
}

1;
