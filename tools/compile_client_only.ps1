$ErrorActionPreference = "Continue"
$root = "C:\Users\pc\IdeaProjects\taobao-search-unidbg"
$vsDevCmd = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"

$evBuild = "$root\vendor\libevent\build-win"
$evCore = "$evBuild\lib\Release\event_core.lib"
$evExtra = "$evBuild\lib\Release\event_extra.lib"
$evInc = "$root\vendor\libevent\include"
if (-not (Test-Path $evCore)) { Write-Host "[CLIENT] no event_core.lib"; exit 1 }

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
New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
$clBat = "$root\target\_compile_client_only.bat"
$clLines = @(
  "@echo off",
  "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 >nul",
  "cl /nologo /MD /O2 /D_CRT_SECURE_NO_WARNINGS /DXQC_SYS_WINDOWS=1 $incFlags $srcFlags /Fe:`"$out`" /link $libs"
)
[System.IO.File]::WriteAllLines($clBat, $clLines)
& cmd.exe /c $clBat 2>&1 | Select-Object -Last 50

if (Test-Path $out) {
  Write-Host "[CLIENT] OK -> $out ($((Get-Item $out).Length) bytes)"
} else {
  Write-Host "[CLIENT] FAILED"
}
