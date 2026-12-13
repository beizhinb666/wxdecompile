<#
  ================================================================
   微信小程序逆向分析工具箱  v1.0.0
   作者：北执      QQ：3598620439
  ================================================================
   集成：wedecode 反编译引擎 + 老鹰抓包 TraceEagle + REA 分析引擎
   能力：反编译 / 混淆修复 / 接口抓取 / API 审计 / 敏感信息扫描
  ================================================================
#>

param(
    [string]$Action = ''
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$ToolkitRoot = Split-Path -Parent $here

. (Join-Path $here 'Common.ps1')
. (Join-Path $here 'Doctor.ps1')
. (Join-Path $here 'Detect.ps1')
. (Join-Path $here 'Setup.ps1')
. (Join-Path $here 'Decrypt.ps1')
. (Join-Path $here 'Decompile.ps1')
. (Join-Path $here 'Repair.ps1')
. (Join-Path $here 'Audit.ps1')
. (Join-Path $here 'Capture.ps1')
. (Join-Path $here 'Clean.ps1')
. (Join-Path $here 'Report.ps1')

Initialize-Toolkit
Write-Log '=== session start ==='

function Show-Menu {
    Write-Host '   环境与准备' -ForegroundColor DarkCyan
    Write-Host '     [1]  环境自检 / 修复依赖'
    Write-Host '     [2]  选择微信安装路径 & 小程序缓存目录'
    Write-Host '     [3]  扫描本机小程序包'
    Write-Host ''
    Write-Host '   反编译' -ForegroundColor DarkCyan
    Write-Host '     [4]  一键反编译 + 混淆修复          <<< 推荐' -ForegroundColor Green
    Write-Host '          （自动识别加密方式并解密，明文/加密/V1MMWX 变体全兼容）' -ForegroundColor DarkGray
    Write-Host '     [5]  仅反编译（不做修复）'
    Write-Host '     [6]  仅解包（不还原代码）'
    Write-Host '     [7]  混淆修复（对已有产物）'
    Write-Host ''
    Write-Host '   接口与审计' -ForegroundColor DarkCyan
    Write-Host '     [8]  抓取功能接口（老鹰抓包 / HAR）'
    Write-Host '     [9]  批量分析 API 接口与代码位置'
    Write-Host '     [A]  敏感信息扫描'
    Write-Host '     [B]  生成综合报告'
    Write-Host ''
    Write-Host '   进阶' -ForegroundColor DarkCyan
    Write-Host '     [C]  wedecode 可视化界面'
    Write-Host '     [D]  REA 深度分析联动'
    Write-Host '     [G]  wxapkg 加密还原（V1MMWX）'
    Write-Host '     [H]  一键清理小程序缓存包'
    Write-Host '     [E]  我的产物管理'
    Write-Host '     [F]  清理临时文件'
    Write-Host ''
    Write-Host '     [0]  退出' -ForegroundColor DarkGray
    Write-Host ''
}

function Get-TargetDirInteractive {
    param([string]$ActionName)

    $cfg = Get-Config
    $default = if ($cfg.lastOutput -and (Test-Path -LiteralPath $cfg.lastOutput)) { $cfg.lastOutput } else { '' }

    Write-Section $ActionName
    Write-Host '     [1] 最近一次反编译产物'
    if ($default) { Write-Note $default } else { Write-Note '（无记录）' }
    Write-Host '     [2] 手动指定目录'
    Write-Host '     [0] 返回'
    $c = Read-Text '请选择' $(if ($default) { '1' } else { '2' })

    if ($c -eq '1') {
        if (-not $default) { Write-Err '没有可用的产物记录'; return $null }
        return $default
    }
    if ($c -eq '2') {
        $p = Read-Text '请输入目录路径'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '目录不存在'; return $null }
        return (Resolve-Path -LiteralPath $p).Path
    }
    return $null
}

function Invoke-SensitiveOnly {
    $target = Get-TargetDirInteractive '敏感信息扫描'
    if (-not $target) { return }
    $sec = Invoke-SensitiveScan -Path $target
    if (@($sec).Count -eq 0) {
        Write-Host ''
        Write-Ok '未发现敏感信息'
        return
    }
    $outDir = Join-Path $target '_分析结果'
    if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $csv = Join-Path $outDir '敏感信息.csv'
    $sec | Select-Object Severity, Type, Value, File, Line, Snippet | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    Write-Ok ('结果已导出: ' + $csv)

    Write-Host ''
    Write-Host '   高危项预览：' -ForegroundColor Yellow
    $sec | Where-Object { $_.Severity -eq '高' } | Select-Object -First 15 | ForEach-Object {
        Write-Host ('     · [' + $_.Type + '] ' + $_.Value) -ForegroundColor Red
        Write-Host ('       ' + $_.File + ':' + $_.Line) -ForegroundColor DarkGray
    }
}

function Invoke-ReportOnly {
    $target = Get-TargetDirInteractive '生成综合报告'
    if (-not $target) { return }
    New-FullReport -Path $target
    Write-Host ''
    if (Confirm-Yes '打开产物目录？') { Open-Folder $target }
}

# ================================================================
#  快捷入口：由 一键反编译.cmd 等直接带 -Action 调用
# ================================================================

if ($Action) {
    Write-Banner
    try {
        switch ($Action.ToUpper()) {
            '4' { Invoke-DecompileFlow -Mode Full }
            '5' { Invoke-DecompileFlow -Mode Decompile }
            '6' { Invoke-DecompileFlow -Mode Unpack }
            '7' { Repair-ExistingInteractive }
            '9' { Invoke-AuditInteractive }
            'A' { Invoke-SensitiveOnly }
            'B' { Invoke-ReportOnly }
            'D' { Show-Doctor | Out-Null }
            'G' { Invoke-DecryptInteractive }
            'H' { Invoke-CacheCleanInteractive }
            default { Write-Err ('未知动作: ' + $Action) }
        }
    } catch {
        Write-Host ''
        Write-Err ('执行出错: ' + $_.Exception.Message)
        Write-Log ('EXCEPTION: ' + $_.Exception.ToString()) 'ERROR'
    }
    Write-Host ''
    Pause-Screen
    exit
}

# ================================================================
#  主循环
# ================================================================

$exit = $false
while (-not $exit) {
    Write-Banner
    Show-Menu

    $choice = Read-Text '请输入功能编号'

    try {
        switch ($choice.ToUpper()) {
            '1' { Show-Doctor | Out-Null; Write-Host ''; if (Confirm-Yes '是否自动修复缺失依赖？' $false) { Repair-Environment | Out-Null }; Pause-Screen }
            '2' { Set-WeChatPathInteractive; Pause-Screen }
            '3' {
                Write-Section '扫描本机小程序包'
                Write-Step '正在扫描微信缓存目录...'
                $pkgs = @(Get-AppletPackages)
                Show-PackageList $pkgs | Out-Null
                if ($pkgs.Count -gt 0) {
                    Write-Host ''
                    if (Confirm-Yes '是否把包复制到 work 目录备用？' $false) {
                        $stage = Join-Path $script:WorkDir ('packages_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
                        New-Item -ItemType Directory -Path $stage -Force | Out-Null
                        $n = 0
                        foreach ($p in $pkgs) {
                            if (-not $p.HasMain) { continue }
                            $d = Join-Path $stage ($p.AppId + '_' + $p.Version)
                            New-Item -ItemType Directory -Path $d -Force | Out-Null
                            Get-ChildItem -LiteralPath $p.Dir -Filter '*.wxapkg' -File | ForEach-Object {
                                Copy-Item -LiteralPath $_.FullName -Destination $d -Force
                                $n++
                            }
                        }
                        Write-Ok ('已复制 ' + $n + ' 个包文件到 ' + $stage)
                    }
                }
                Pause-Screen
            }
            '4' { Invoke-DecompileFlow -Mode Full; Pause-Screen }
            '5' { Invoke-DecompileFlow -Mode Decompile; Pause-Screen }
            '6' { Invoke-DecompileFlow -Mode Unpack; Pause-Screen }
            '7' { Repair-ExistingInteractive; Pause-Screen }
            '8' { Invoke-CaptureInteractive; Pause-Screen }
            '9' { Invoke-AuditInteractive; Pause-Screen }
            'A' { Invoke-SensitiveOnly; Pause-Screen }
            'B' { Invoke-ReportOnly; Pause-Screen }
            'C' { Start-WedecodeUi; Pause-Screen }
            'D' { Invoke-ReaAnalyze; Pause-Screen }
            'G' { Invoke-DecryptInteractive; Pause-Screen }
            'H' { Invoke-CacheCleanInteractive; Pause-Screen }
            'E' { Show-OutputList; Pause-Screen }
            'F' { Clear-WorkDir; Pause-Screen }
            '0' { $exit = $true }
            ''  { }
            default {
                Write-Err ('无效编号: ' + $choice)
                Start-Sleep -Milliseconds 800
            }
        }
    } catch {
        Write-Host ''
        Write-Err ('执行出错: ' + $_.Exception.Message)
        Write-Note ('位置: ' + $_.InvocationInfo.PositionMessage)
        Write-Log ('EXCEPTION: ' + $_.Exception.ToString()) 'ERROR'
        Pause-Screen
    }
}

Write-Host ''
Write-Host '   感谢使用，再见。' -ForegroundColor Cyan
Write-Host ('   作者：' + $script:Author + '    QQ：' + $script:AuthorQQ) -ForegroundColor Yellow
Write-Host ''
Write-Log '=== session end ==='
Start-Sleep -Milliseconds 600
