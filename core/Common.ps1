<#
  微信小程序逆向分析工具箱 —— 公共库
  作者：北执    QQ：3598620439
  说明：本文件被 App.ps1 点源加载，提供路径常量、输出着色、配置读写等基础能力。
#>

$script:CoreDir     = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$script:ToolkitRoot = Split-Path -Parent $script:CoreDir
$script:NodeExe     = Join-Path $script:ToolkitRoot 'runtime\node\node.exe'
$script:WedecodeJs  = Join-Path $script:ToolkitRoot 'tools\wedecode\node_modules\wedecode\dist\wedecode.js'
$script:OutputDir   = Join-Path $script:ToolkitRoot 'output'
$script:WorkDir     = Join-Path $script:ToolkitRoot 'work'
$script:LogDir      = Join-Path $script:ToolkitRoot 'logs'
$script:ConfigPath  = Join-Path $script:ToolkitRoot 'config.json'
$script:Author      = '北执'
$script:AuthorQQ    = '3598620439'
$script:Version     = '1.0.0'
$script:BoxWidth    = 72

# ---------------------------------------------------------------- 初始化

function Initialize-Toolkit {
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [Console]::OutputEncoding = $utf8
        $global:OutputEncoding = $utf8
    } catch { }

    foreach ($d in @($script:OutputDir, $script:WorkDir, $script:LogDir)) {
        if (-not (Test-Path -LiteralPath $d)) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
        }
    }
    $script:SessionLog = Join-Path $script:LogDir ("session_{0}.log" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

# ---------------------------------------------------------------- 显示宽度 / 盒子

function Get-DisplayWidth {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return 0 }
    $w = 0
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 0x1100) { $w += 1; continue }
        $wide = (($c -ge 0x1100 -and $c -le 0x115F) -or
                 ($c -ge 0x2E80 -and $c -le 0x303E) -or
                 ($c -ge 0x3041 -and $c -le 0x33FF) -or
                 ($c -ge 0x3400 -and $c -le 0x4DBF) -or
                 ($c -ge 0x4E00 -and $c -le 0x9FFF) -or
                 ($c -ge 0xA000 -and $c -le 0xA4CF) -or
                 ($c -ge 0xAC00 -and $c -le 0xD7A3) -or
                 ($c -ge 0xF900 -and $c -le 0xFAFF) -or
                 ($c -ge 0xFE30 -and $c -le 0xFE6F) -or
                 ($c -ge 0xFF00 -and $c -le 0xFF60) -or
                 ($c -ge 0xFFE0 -and $c -le 0xFFE6) -or
                 ($c -ge 0x20000 -and $c -le 0x3FFFD))
        if ($wide) { $w += 2 } else { $w += 1 }
    }
    return $w
}

function Pad-Display {
    param([string]$Text, [int]$Width)
    if ($null -eq $Text) { $Text = '' }
    $d = Get-DisplayWidth $Text
    if ($d -ge $Width) { return $Text }
    return $Text + (' ' * ($Width - $d))
}

function Format-BoxLine {
    param([string]$Text, [int]$Width = 72, [string]$Color = 'Cyan')
    $pad = $Width - (Get-DisplayWidth $Text)
    if ($pad -lt 0) { $pad = 0 }
    Write-Host ('  ║' + $Text + (' ' * $pad) + '║') -ForegroundColor $Color
}

# ---------------------------------------------------------------- 基础输出

function Write-Banner {
    Clear-Host
    try { $Host.UI.RawUI.WindowTitle = "微信小程序逆向分析工具箱 v$script:Version  |  作者：$script:Author  QQ：$script:AuthorQQ" } catch { }
    $w = $script:BoxWidth
    $top    = '  ╔' + ('═' * $w) + '╗'
    $bottom = '  ╚' + ('═' * $w) + '╝'
    Write-Host ''
    Write-Host $top -ForegroundColor Cyan
    Format-BoxLine ('  ' + ('微 信 小 程 序 逆 向 分 析 工 具 箱   v' + $script:Version)) $w 'Cyan'
    Format-BoxLine '  反编译 / 加密还原 / 混淆修复 / 接口抓取 / API 审计' $w 'Gray'
    Format-BoxLine '' $w
    Format-BoxLine ('  作者：' + $script:Author + '        QQ：' + $script:AuthorQQ) $w 'Yellow'
    Format-BoxLine '  github.com/beizhinb666/wxdecompile' $w 'DarkCyan'
    Format-BoxLine '  MIT 开源 · 完全免费 · 付费购买即为被骗' $w 'Green'
    Write-Host $bottom -ForegroundColor Cyan
    Write-Host ''
}

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Host ('  ── ' + $Text + ' ' + ('─' * [Math]::Max(0, 60 - (Get-DisplayWidth $Text)))) -ForegroundColor Cyan
}

function Write-Ok   { param([string]$T) Write-Host ('   [OK]  ' + $T) -ForegroundColor Green }
function Write-Err  { param([string]$T) Write-Host ('   [!!]  ' + $T) -ForegroundColor Red }
function Write-Warn { param([string]$T) Write-Host ('   [--]  ' + $T) -ForegroundColor Yellow }
function Write-Note { param([string]$T) Write-Host ('         ' + $T) -ForegroundColor DarkGray }
function Write-Step { param([string]$T) Write-Host ('   [>>]  ' + $T) -ForegroundColor Cyan }
function Write-Key  { param([string]$K, [string]$V) Write-Host ('         ' + (Pad-Display $K 22) + ': ' + $V) -ForegroundColor Gray }

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    if (-not $script:SessionLog) { return }
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    try { Add-Content -LiteralPath $script:SessionLog -Value $line -Encoding UTF8 } catch { }
}

function Pause-Screen {
    Write-Host ''
    Write-Host '   按回车键继续...' -ForegroundColor DarkGray -NoNewline
    [void](Read-Host)
}

# ---------------------------------------------------------------- 输入

function Read-Text {
    param([string]$Prompt, [string]$Default = '')
    if ($Default) {
        Write-Host ('   ' + $Prompt + ' [' + $Default + ']: ') -ForegroundColor White -NoNewline
    } else {
        Write-Host ('   ' + $Prompt + ': ') -ForegroundColor White -NoNewline
    }
    $v = Read-Host
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return $v.Trim().Trim('"').Trim("'")
}

function Read-Number {
    param([string]$Prompt, [int]$Min = 0, [int]$Max = 999, [int]$Default = 0)
    while ($true) {
        $raw = Read-Text $Prompt $(if ($Default -gt 0) { [string]$Default } else { '' })
        $n = 0
        if ([int]::TryParse($raw, [ref]$n)) {
            if ($n -ge $Min -and $n -le $Max) { return $n }
        }
        Write-Err ('请输入 ' + $Min + ' ~ ' + $Max + ' 之间的数字')
    }
}

function Confirm-Yes {
    param([string]$Prompt, [bool]$DefaultYes = $true)
    $hint = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
    Write-Host ('   ' + $Prompt + ' ' + $hint + ' ') -ForegroundColor Yellow -NoNewline
    $v = Read-Host
    if ([string]::IsNullOrWhiteSpace($v)) { return $DefaultYes }
    return ($v.Trim().ToLower() -in @('y', 'yes', '是', '1'))
}

# ---------------------------------------------------------------- 配置

function Get-DefaultConfig {
    return [ordered]@{
        version          = $script:Version
        wechatInstall    = ''
        wechatExe        = ''
        appletRoots      = @()
        customPackDir    = ''
        lastAppId        = ''
        lastOutput       = ''
        traceEagleDir    = ''
        reaDir           = ''
        capturePort      = 8787
        usePx            = $false
        keepWork         = $false
        author           = $script:Author
        authorQQ         = $script:AuthorQQ
    }
}

function Get-Config {
    if (-not $script:Config) {
        $script:Config = Get-DefaultConfig
        if (Test-Path -LiteralPath $script:ConfigPath) {
            try {
                $raw = Get-Content -LiteralPath $script:ConfigPath -Raw -Encoding UTF8
                if ($raw.Trim()) {
                    $obj = $raw | ConvertFrom-Json
                    foreach ($p in $obj.PSObject.Properties) {
                        $script:Config[$p.Name] = $p.Value
                    }
                }
            } catch {
                Write-Warn 'config.json 解析失败，已使用默认配置'
            }
        }
    }
    return $script:Config
}

function Save-Config {
    param($Config)
    if ($null -eq $Config) { $Config = $script:Config }
    try {
        $Config | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:ConfigPath -Encoding UTF8
        return $true
    } catch {
        Write-Err ('配置写入失败: ' + $_.Exception.Message)
        return $false
    }
}

function Set-ConfigValue {
    param([string]$Key, $Value)
    $c = Get-Config
    $c[$Key] = $Value
    Save-Config $c | Out-Null
}

# ---------------------------------------------------------------- 工具函数

function Get-RelativePath {
    param([string]$Base, [string]$Target)
    $b = (Resolve-Path -LiteralPath $Base).Path.TrimEnd('\') + '\'
    $t = (Resolve-Path -LiteralPath $Target).Path
    if ($t.StartsWith($b, [StringComparison]::OrdinalIgnoreCase)) {
        return $t.Substring($b.Length)
    }
    return $t
}

function Format-Size {
    param([double]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return ('{0:N0} B' -f $Bytes)
}

function Get-SafeName {
    param([string]$Name)
    $invalid = [System.IO.Path]::GetInvalidFileNameChars()
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Name.ToCharArray()) {
        if ($invalid -contains $ch) { [void]$sb.Append('_') } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-TextFiles {
    param([string]$Path, [string[]]$Extensions)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue
    return $files | Where-Object { $Extensions -contains $_.Extension.ToLower() }
}

function Open-Folder {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $Path + '"')
    } else {
        Write-Err ('目录不存在: ' + $Path)
    }
}
