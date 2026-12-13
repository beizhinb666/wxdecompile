<#
  微信小程序逆向分析工具箱 —— 反编译核心
  作者：北执    QQ：3598620439

  三种模式：
    Full       一键反编译 + 混淆修复（推荐）
    Decompile  仅反编译，不做任何修复
    Unpack     仅解包（--unpack-only），只拆包不还原代码
#>

function Get-AppIdFromDir {
    param([string]$Dir)
    if ($Dir -match '(wx[0-9a-fA-F]{16})') { return $Matches[1] }
    $leaf = Split-Path -Leaf $Dir
    if ($leaf -match '^wx') { return $leaf }
    return $leaf
}

function Invoke-Wedecode {
    param(
        [string]$InputDir,
        [string]$OutDir,
        [string]$AppId,
        [switch]$UnpackOnly,
        [switch]$UsePx
    )

    if (-not (Test-Path -LiteralPath $script:NodeExe)) {
        Write-Err '缺少内置 Node 运行时，无法调用 wedecode'
        return $false
    }
    if (-not (Test-Path -LiteralPath $script:WedecodeJs)) {
        Write-Err '缺少 wedecode，请先执行菜单 [1] 自动修复依赖'
        return $false
    }

    $argList = @($script:WedecodeJs, $InputDir, '-o', $OutDir, '--clear')
    if ($AppId) { $argList += @('--wxid', $AppId) }
    if ($UnpackOnly) { $argList += '--unpack-only' }
    if ($UsePx) { $argList += '--px' }

    Write-Log ('wedecode ' + ($argList -join ' '))
    $logFile = Join-Path $script:LogDir ('wedecode_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $script:NodeExe @argList 2>&1 | Tee-Object -FilePath $logFile | ForEach-Object { Write-Host ('   ' + $_) -ForegroundColor DarkGray }
    $code = $LASTEXITCODE
    $sw.Stop()

    Write-Host ''
    if (Test-Path -LiteralPath $OutDir) {
        $cnt = (Get-ChildItem -LiteralPath $OutDir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object).Count
        Write-Ok ('反编译结束，耗时 ' + [Math]::Round($sw.Elapsed.TotalSeconds, 1) + ' 秒，产出 ' + $cnt + ' 个文件')
        Write-Log ('wedecode done exit=' + $code + ' files=' + $cnt)
        return ($cnt -gt 0)
    } else {
        Write-Err '没有生成输出目录，反编译失败'
        Write-Note ('详细日志: ' + $logFile)
        Write-Log 'wedecode failed, no output dir' 'ERROR'
        return $false
    }
}

function New-OutputDirName {
    param([string]$AppId, [string]$Version)
    $v = if ($Version -and $Version -ne '-') { $Version } else { 'v' }
    return (Get-SafeName ($AppId + '_' + $v + '_' + (Get-Date -Format 'yyyyMMdd_HHmmss')))
}

function Invoke-DecompileFlow {
    param([ValidateSet('Full', 'Decompile', 'Unpack')][string]$Mode = 'Full')

    $modeName = switch ($Mode) {
        'Full'      { '一键反编译 + 混淆修复' }
        'Decompile' { '仅反编译（不修复）' }
        'Unpack'    { '仅解包（不还原代码）' }
    }

    Write-Section ('反编译 · ' + $modeName)

    $env0 = Test-Environment
    if (-not $env0.Node.Ok -or -not $env0.Wedecode.Ok) {
        Write-Err '核心组件缺失，请先执行菜单 [1] 环境自检 / 修复依赖'
        return
    }

    Write-Step '扫描本机小程序包...'
    $packages = @(Get-AppletPackages)
    Write-Host ''

    Write-Host '   目标选择方式：' -ForegroundColor Cyan
    Write-Host '     [1] 从扫描结果中选择'
    Write-Host '     [2] 手动输入 wxapkg 文件或目录路径'
    Write-Host '     [0] 返回'
    $way = Read-Text '请选择' '1'

    $inputDir = ''
    $appId = ''
    $version = ''

    if ($way -eq '2') {
        $p = Read-Text '请输入 .wxapkg 文件路径，或包含 wxapkg 的目录'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) {
            Write-Err '路径不存在'
            return
        }
        $item = Get-Item -LiteralPath $p
        if ($item.PSIsContainer) {
            $inputDir = $item.FullName
        } else {
            $inputDir = $item.DirectoryName
        }
        $appId = Get-AppIdFromDir $inputDir
        $version = Split-Path -Leaf $inputDir
    } else {
        $pkg = Select-Package $packages
        if (-not $pkg) { return }
        $inputDir = $pkg.Dir
        $appId = $pkg.AppId
        $version = $pkg.Version
    }

    # ---------- 准备中转目录（不改动微信缓存） ----------
    $stage = Join-Path $script:WorkDir ('stage_' + (Get-SafeName ($appId + '_' + $version + '_' + (Get-Date -Format 'HHmmss'))))
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    $copied = 0
    Get-ChildItem -LiteralPath $inputDir -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $stage -Force
        $copied++
    }
    if ($copied -eq 0) {
        Write-Err ('目录里没有 .wxapkg 文件: ' + $inputDir)
        return
    }

    Write-Host ''
    Write-Step '自动识别加密方式并解密...'
    Write-Host ''
    $dec = Update-StageDecrypt -StageDir $stage -AppId $appId

    Write-Host ''
    if ($dec.Encrypted -eq 0) {
        Write-Ok ('全部 ' + $dec.Total + ' 个包均为明文，无需解密')
    } else {
        Write-Ok ('识别出加密包 ' + $dec.Encrypted + ' 个 → 已还原 ' + $dec.Decrypted + ' 个')
        if ($dec.Methods.Count -gt 0) {
            foreach ($k in $dec.Methods.Keys) {
                Write-Note ('命中算法：' + $k + ' × ' + $dec.Methods[$k])
            }
        }
        if ($dec.Failed -gt 0) {
            Write-Warn ($dec.Failed.ToString() + ' 个未还原，将交给 wedecode 兜底处理')
        }
    }

    Write-Host ''
    Write-Key 'AppID' $appId
    Write-Key '来源目录' $inputDir
    Write-Key '包文件数' ([string]$copied)
    Write-Key '明文包' ([string]$dec.Plain)
    Write-Key '加密包' ([string]$dec.Encrypted)
    Write-Key '已还原' ([string]$dec.Decrypted)
    if ($dec.Failed -gt 0) { Write-Key '未还原' ([string]$dec.Failed) }
    Write-Key '加密识别' $(if ($dec.Encrypted -gt 0) { '自动识别 + 结构校验择优（5 种候选算法）' } else { '无需解密' })

    # ---------- 输出目录 ----------
    $outDir = Join-Path $script:OutputDir (New-OutputDirName $appId $version)
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null

    Write-Key '输出目录' $outDir
    Write-Host ''
    if (-not (Confirm-Yes '开始反编译？')) { return }

    Write-Host ''
    $ok = Invoke-Wedecode -InputDir $stage -OutDir $outDir -AppId $appId -UnpackOnly:($Mode -eq 'Unpack') -UsePx:([bool](Get-Config).usePx)

    if (-not $ok) { return }

    # ---------- 后续处理 ----------
    if ($Mode -eq 'Full') {
        Write-Host ''
        Invoke-Repair -Path $outDir -AppId $appId | Out-Null
    } elseif ($Mode -eq 'Decompile') {
        Write-Warn '已跳过混淆修复（按你的选择）'
        Write-Note ('如需修复，可对 ' + $outDir + ' 单独执行菜单 [7]')
    }

    # ---------- 记录 ----------
    $cfg = Get-Config
    $cfg['lastAppId'] = $appId
    $cfg['lastOutput'] = $outDir
    Save-Config $cfg | Out-Null

    if (-not (Get-Config).keepWork) {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Host ''
    Write-Host ('   ' + ('-' * 60)) -ForegroundColor DarkGray
    Write-Ok '全部完成'
    Write-Key '产物目录' $outDir
    Write-Host ''
    if (Confirm-Yes '现在打开产物目录？') { Open-Folder $outDir }
}
