#Requires -Version 5.1
<#
  Seep Reverse Lab (OMP) - 根目录快捷健康体检入口
  用法: powershell -ExecutionPolicy Bypass -File .\check.ps1 [-Detailed]
#>
$ompVerify = Join-Path $PSScriptRoot 'setup\verify-omp.ps1'
if (Test-Path -LiteralPath $ompVerify) {
    & $ompVerify @args
} else {
    & (Join-Path $PSScriptRoot 'setup\verify.ps1') @args
}
exit $LASTEXITCODE
