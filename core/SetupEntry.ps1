<#
  微信小程序逆向分析工具箱 —— 运行时安装入口
  作者：北执    QQ：3598620439
  仓库：https://github.com/beizhinb666/wxdecompile/
#>

param()

$ErrorActionPreference = 'Continue'

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

. (Join-Path $here 'Common.ps1')
. (Join-Path $here 'Doctor.ps1')
. (Join-Path $here 'Detect.ps1')
. (Join-Path $here 'Setup.ps1')

Initialize-Toolkit
Write-Banner

try {
    Invoke-SetupRuntime
} catch {
    Write-Host ''
    Write-Err ('安装出错: ' + $_.Exception.Message)
    Write-Log ('SETUP EXCEPTION: ' + $_.Exception.ToString()) 'ERROR'
}

Write-Host ''
Pause-Screen
