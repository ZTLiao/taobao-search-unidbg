# 用 VS2022 MSVC 编译 BoringSSL + XQUIC（Windows x64）
# 用法：powershell -ExecutionPolicy Bypass -File tools/build_xquic_windows.ps1
$ErrorActionPreference = "Stop"
$root = "C:\Users\pc\IdeaProjects\taobao-search-unidbg"
$vsDevCmd = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
$cmake = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"

# 通过 VsDevCmd 建立 MSVC 环境，然后在同一 shell 里跑 cmake
$bsSrc = "$root\vendor\xquic\third_party\boringssl"
$bsBuild = "$bsSrc\build-win"
$nasmDir = "$root\vendor\nasm\nasm-2.16.01"
Write-Host "[BUILD] BoringSSL -> $bsBuild (NASM=$nasmDir)"
if (Test-Path $bsBuild) { Remove-Item -Recurse -Force $bsBuild }
New-Item -ItemType Directory -Force -Path $bsBuild | Out-Null

$bsCmds = @(
  "set PATH=$nasmDir;%PATH%",
  "`"cmake`" -S `"$bsSrc`" -B `"$bsBuild`" -G `"Visual Studio 17 2022`" -A x64 -DBUILD_SHARED_LIBS=0 -DCMAKE_ASM_NASM_COMPILER=`"$nasmDir\nasm.exe`"",
  "`"cmake`" --build `"$bsBuild`" --config Release --target ssl crypto -j 4"
)
$bsScript = "$root\target\_build_boringssl.bat"
$lines = @("@echo off", "call `"$vsDevCmd`" -arch=x64 -host_arch=x64 >nul")
foreach ($c in $bsCmds) { $lines += $c }
$lines += "exit /b %ERRORLEVEL%"
[System.IO.File]::WriteAllLines($bsScript, $lines)
& cmd.exe /c $bsScript
if ($LASTEXITCODE -ne 0) { Write-Error "BoringSSL build failed: $LASTEXITCODE"; exit 1 }
Write-Host "[BUILD] BoringSSL OK"
