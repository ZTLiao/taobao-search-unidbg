# 编译 XQUIC 静态库 (Windows x64, BoringSSL)
$ErrorActionPreference = "Stop"
$root = "C:\Users\pc\IdeaProjects\taobao-search-unidbg"
$vsDevCmd = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
$cmake = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"

$xqSrc = "$root\vendor\xquic"
$xqBuild = "$xqSrc\build-win"
$bsDir = "$xqSrc\third_party\boringnet"
$bsInc = "$xqSrc\third_party\boringssl\include"
$bsBuild = "$xqSrc\third_party\boringssl\build-win\Release"
$sslLib = "$bsBuild\ssl.lib"
$cryptoLib = "$bsBuild\crypto.lib"

Write-Host "[XQ] BUILD $xqBuild"
if (Test-Path $xqBuild) { Remove-Item -Recurse -Force $xqBuild }
New-Item -ItemType Directory -Force -Path $xqBuild | Out-Null

# SSL_LIB_PATH 用分号分隔；cmake -D 里分号需转义为 `;
$sslLibPath = "$sslLib;$cryptoLib"
$cfg = @(
  "-S `"$xqSrc`" -B `"$xqBuild`" -G `"Visual Studio 17 2022`" -A x64",
  "-DSSL_TYPE=boringssl",
  "-DSSL_PATH=`"$xqSrc\third_party\boringssl`"",
  "-DSSL_INC_PATH=`"$bsInc`"",
  "-DSSL_LIB_PATH=`"$sslLibPath`"",
  "-DCMAKE_BUILD_TYPE=Release",
  "-DXQC_ENABLE_TESTING=OFF",
  "-DXQC_ENABLE_BBR2=ON",
  "-DXQC_DISABLE_LOG=OFF",
  "-DXQC_ONLY_ERROR_LOG=ON"
)
$cmdline = "`"cmake`" " + ($cfg -join " ")
$bsScript = "$root\target\_build_xquic.bat"
$lines = @("@echo off", "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 >nul", $cmdline,
           "`"cmake`" --build `"$xqBuild`" --config Release -j 4", "exit /b %ERRORLEVEL%")
[System.IO.File]::WriteAllLines($bsScript, $lines)
& cmd.exe /c $bsScript
if ($LASTEXITCODE -ne 0) { Write-Error "XQUIC build failed: $LASTEXITCODE"; exit 1 }
Write-Host "[XQ] XQUIC OK"
