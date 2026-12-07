# 用法（在当前会话里生效）：
#   . .\scripts\env.ps1
#
# 不加 mingw 也能构建（.cargo/config.toml 里写死了 linker 路径），
# 这里加上只是为了手动调 gcc / 跑构建脚本方便。

$root = Split-Path -Parent $PSScriptRoot
$mingw = Join-Path $root ".toolchain\mingw64\bin"

$env:Path = "$env:USERPROFILE\.cargo\bin;$mingw;$env:Path"

Write-Host "cargo : $((cargo --version 2>&1))"
Write-Host "rustc : $((rustc --version 2>&1))"
Write-Host "gcc   : $((& (Join-Path $mingw 'gcc.exe') --version 2>&1 | Select-Object -First 1))"
