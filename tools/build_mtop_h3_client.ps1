$ErrorActionPreference = "Continue"
$root = "C:\Users\pc\IdeaProjects\taobao-search-unidbg"
$vsDevCmd = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
$cmake = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"

# ---------- 1) libevent ----------
$evSrc = "$root\vendor\libevent"
$evBuild = "$evSrc\build-win"
Write-Host "[EV] configure libevent -> $evBuild"
New-Item -ItemType Directory -Force -Path $evBuild | Out-Null

# 清理旧的 shared 配置缓存，强制静态库
if (Test-Path "$evBuild\CMakeCache.txt") { Remove-Item -Force "$evBuild\CMakeCache.txt" }
$evBat = "$root\target\_build_libevent.bat"
$evLines = @(
  "@echo off",
  "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 >nul",
  "`"cmake`" -S `"$evSrc`" -B `"$evBuild`" -G `"Visual Studio 17 2022`" -A x64 -DEVENT__LIBRARY_TYPE=STATIC -DEVENT__DISABLE_OPENSSL=ON -DEVENT__DISABLE_BENCHMARK=ON -DEVENT__DISABLE_TESTS=ON -DEVENT__DISABLE_REGRESS=ON -DEVENT__DISABLE_SAMPLES=ON -DEVENT__DISABLE_MM_REPLACEMENT=ON -DEVENT__DISABLE_THREAD_SUPPORT=OFF",
  "`"cmake`" --build `"$evBuild`" --config Release --target event_core_static event_extra_static -j 4"
)
[System.IO.File]::WriteAllLines($evBat, $evLines)
& cmd.exe /c $evBat 2>&1 | Select-Object -Last 25

$evCore = "$evBuild\lib\Release\event_core.lib"
$evExtra = "$evBuild\lib\Release\event_extra.lib"
$evInc = "$evSrc\include"
if (-not (Test-Path $evCore)) { $evCore = "$evBuild\Release\event_core_static.lib"; $evExtra = "$evBuild\Release\event_extra_static.lib" }
if (-not (Test-Path $evCore)) { Write-Host "[EV] FAILED no event_core.lib"; exit 1 }
Write-Host "[EV] libevent OK"

# ---------- 2) mtop_h3_client ----------
Write-Host "[CLIENT] compile mtop_h3_client"
$xqInc = @(
  "$root\vendor\xquic\include",
  "$root\vendor\xquic\src",
  "$root\vendor\xquic\src\http3",
  "$root\vendor\xquic\tests",
  "$root\vendor\xquic\demo",
  "$root\vendor\xquic\third_party\boringssl\include",
  "$evInc",
  "$root\native-client"
)
$incFlags = ($xqInc | ForEach-Object { "/I`"`$_`"" }) -join " "

$xqLib = "$root\vendor\xquic\build-win\Release\xquic-static.lib"
$bsLib = "$root\vendor\xquic\third_party\boringssl\build-win\Release"
$libs = "`"$xqLib`" `"$bsLib\ssl.lib`" `"$bsLib\crypto.lib`" `"$evCore`" `"$evExtra`" ws2_32.lib crypt32.lib advapi32.lib user32.lib iphlpapi.lib"

$srcs = @(
  "$root\native-client\mtop_h3_client.c",
  "$root\native-client\mtop_h3_client_cb.c",
  "$root\native-client\common.c"
)
$srcFlags = ($srcs | ForEach-Object { "`"`$_`"" }) -join " "

$out = "$root\target\h3-client\mtop_h3_client.exe"
$clBat = "$root\target\_compile_mtop_client.bat"
$clLines = @(
  "@echo off",
  "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 >nul",
  "cl /nologo /MD /O2 /D_CRT_SECURE_NO_WARNINGS /DXQC_SYS_WINDOWS=1 /DXQC_SYS_WINDOWS $incFlags $srcFlags /Fe:`"$out`" /link $libs"
)
[System.IO.File]::WriteAllLines($clBat, $clLines)
& cmd.exe /c $clBat 2>&1 | Select-Object -Last 40

if (Test-Path $out) {
  Write-Host "[CLIENT] OK -> $out ($((Get-Item $out).Length) bytes)"
} else {
  Write-Host "[CLIENT] FAILED"
}
