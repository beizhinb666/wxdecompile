<#
  微信小程序逆向分析工具箱 —— 综合报告 / REA 联动 / 清理
  作者：北执    QQ：3598620439
#>

function New-FullReport {
    param([string]$Path)

    Write-Section '生成综合报告'

    if (-not (Test-Path -LiteralPath $Path)) { Write-Err ('目录不存在: ' + $Path); return }

    $appId = Get-AppIdFromDir $Path
    $md = New-Object System.Text.StringBuilder

    [void]$md.AppendLine('# 微信小程序逆向分析综合报告')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 项目 | 内容 |')
    [void]$md.AppendLine('| --- | --- |')
    [void]$md.AppendLine('| 生成时间 | ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' |')
    [void]$md.AppendLine('| AppID | `' + $appId + '` |')
    [void]$md.AppendLine('| 产物目录 | `' + $Path + '` |')
    [void]$md.AppendLine('| 分析工具 | 微信小程序逆向分析工具箱 v' + $script:Version + ' |')
    [void]$md.AppendLine('| 作者 | ' + $script:Author + '　QQ：' + $script:AuthorQQ + ' |')
    [void]$md.AppendLine('')

    # ---- 结构概览 ----
    [void]$md.AppendLine('## 一、工程结构概览')
    [void]$md.AppendLine('')
    $appJson = Join-Path $Path 'app.json'
    if (Test-Path -LiteralPath $appJson) {
        try {
            $app = (Get-Content -LiteralPath $appJson -Raw -Encoding UTF8) | ConvertFrom-Json
            $pages = @($app.pages)
            $subs = @()
            if ($app.subPackages) { $subs = @($app.subPackages) }
            [void]$md.AppendLine('- 主包页面数：**' + $pages.Count + '**')
            [void]$md.AppendLine('- 分包数量：**' + $subs.Count + '**')
            if ($app.tabBar -and $app.tabBar.list) {
                [void]$md.AppendLine('- TabBar 项：' + @($app.tabBar.list).Count + ' 个（custom=' + $app.tabBar.custom + '）')
            }
            if ($subs.Count -gt 0) {
                [void]$md.AppendLine('')
                [void]$md.AppendLine('| 分包 root | 页面数 |')
                [void]$md.AppendLine('| --- | --- |')
                foreach ($s in $subs) {
                    [void]$md.AppendLine('| `' + $s.root + '` | ' + @($s.pages).Count + ' |')
                }
            }
        } catch {
            [void]$md.AppendLine('- app.json 解析失败')
        }
    } else {
        [void]$md.AppendLine('- 未找到 app.json')
    }
    [void]$md.AppendLine('')

    # ---- 文件统计 ----
    [void]$md.AppendLine('## 二、文件类型统计')
    [void]$md.AppendLine('')
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue |
             Where-Object { $_.FullName -notmatch '\\_分析结果\\' }
    [void]$md.AppendLine('| 类型 | 数量 | 体积 |')
    [void]$md.AppendLine('| --- | --- | --- |')
    $files | Group-Object { if ($_.Extension) { $_.Extension.ToLower() } else { '(无扩展名)' } } |
        Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {
            $sz = ($_.Group | Measure-Object Length -Sum).Sum
            [void]$md.AppendLine('| `' + $_.Name + '` | ' + $_.Count + ' | ' + (Format-Size $sz) + ' |')
        }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('文件总数：**' + @($files).Count + '**，总体积：**' + (Format-Size (($files | Measure-Object Length -Sum).Sum)) + '**')
    [void]$md.AppendLine('')

    # ---- 接口分析 ----
    [void]$md.AppendLine('## 三、接口分析')
    [void]$md.AppendLine('')
    $auditDir = Join-Path $Path '_分析结果'
    $apiCsv = Join-Path $auditDir '接口清单.csv'
    $sumCsv = Join-Path $auditDir '接口汇总.csv'
    $secCsv = Join-Path $auditDir '敏感信息.csv'

    if (Test-Path -LiteralPath $apiCsv) {
        $api = Import-Csv -LiteralPath $apiCsv -Encoding UTF8
        [void]$md.AppendLine('- 网络请求调用点：**' + @($api).Count + '**')
        [void]$md.AppendLine('- 唯一接口数：**' + @($api | Select-Object -ExpandProperty Url -Unique).Count + '**')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('### 调用类型分布')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 类型 | 次数 |')
        [void]$md.AppendLine('| --- | --- |')
        $api | Group-Object Kind | Sort-Object Count -Descending | ForEach-Object {
            [void]$md.AppendLine('| ' + $_.Name + ' | ' + $_.Count + ' |')
        }
        [void]$md.AppendLine('')
        [void]$md.AppendLine('### 域名排行（Top 20）')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 域名 | 调用次数 |')
        [void]$md.AppendLine('| --- | --- |')
        $api | Where-Object { $_.Url -match '^https?://' } | ForEach-Object {
            if ($_.Url -match '^https?://([^/:]+)') { $Matches[1] }
        } | Group-Object | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object {
            [void]$md.AppendLine('| `' + $_.Name + '` | ' + $_.Count + ' |')
        }
        [void]$md.AppendLine('')
    } else {
        [void]$md.AppendLine('> 尚未执行接口分析。请运行菜单 [9]。')
        [void]$md.AppendLine('')
    }

    # ---- 敏感信息 ----
    [void]$md.AppendLine('## 四、敏感信息')
    [void]$md.AppendLine('')
    if (Test-Path -LiteralPath $secCsv) {
        $sec = Import-Csv -LiteralPath $secCsv -Encoding UTF8
        if (@($sec).Count -gt 0) {
            [void]$md.AppendLine('共命中 **' + @($sec).Count + '** 条。')
            [void]$md.AppendLine('')
            [void]$md.AppendLine('| 级别 | 类型 | 数量 |')
            [void]$md.AppendLine('| --- | --- | --- |')
            $sec | Group-Object Severity, Type | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object {
                $parts = $_.Name -split ', '
                [void]$md.AppendLine('| ' + $parts[0] + ' | ' + $parts[1] + ' | ' + $_.Count + ' |')
            }
            [void]$md.AppendLine('')
            [void]$md.AppendLine('明细见 `_分析结果\敏感信息.csv`。')
        } else {
            [void]$md.AppendLine('未命中敏感信息。')
        }
    } else {
        [void]$md.AppendLine('> 尚未执行敏感信息扫描。请运行菜单 [A]。')
    }
    [void]$md.AppendLine('')

    # ---- 抓包 ----
    [void]$md.AppendLine('## 五、抓包数据')
    [void]$md.AppendLine('')
    $capDirs = Get-ChildItem -LiteralPath $Path -Directory -Filter '抓包结果_*' -ErrorAction SilentlyContinue
    if ($capDirs) {
        foreach ($d in $capDirs) {
            $c = Join-Path $d.FullName '抓包接口明细.csv'
            $n = 0
            if (Test-Path -LiteralPath $c) { $n = @(Import-Csv -LiteralPath $c -Encoding UTF8).Count }
            [void]$md.AppendLine('- `' + $d.Name + '`：' + $n + ' 条请求')
        }
    } else {
        [void]$md.AppendLine('> 尚未导入抓包数据。请运行菜单 [8] -> [3]。')
    }
    [void]$md.AppendLine('')

    # ---- 修复状态 ----
    [void]$md.AppendLine('## 六、混淆修复状态')
    [void]$md.AppendLine('')
    $rep = Join-Path $Path '修复报告.md'
    if (Test-Path -LiteralPath $rep) {
        [void]$md.AppendLine('已执行修复，明细见 `修复报告.md`。')
    } else {
        [void]$md.AppendLine('> 尚未执行混淆修复。请运行菜单 [7]。')
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('---')
    [void]$md.AppendLine('作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)

    $out = Join-Path $Path '综合报告.md'
    [System.IO.File]::WriteAllText($out, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    Write-Ok ('综合报告: ' + $out)
    Write-Log ('report: ' + $out)
}

# ---------------------------------------------------------------- REA 联动

function Get-ReaExe {
    $cfg = Get-Config
    $c = @()
    if ($cfg.reaDir) { $c += (Join-Path $cfg.reaDir 'rea.cmd') }
    $c += (Join-Path $env:LOCALAPPDATA 'Programs\rea\rea.cmd')
    return ($c | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1)
}

function Invoke-ReaAnalyze {
    Write-Section 'REA 深度分析联动'

    $rea = Get-ReaExe
    if (-not $rea) {
        Write-Err '未检测到 REA'
        Write-Note '安装方式: npm install -g rea-agents（或参考 https://github.com/morluto/rea）'
        return
    }

    $cfg = Get-Config
    $default = if ($cfg.lastOutput -and (Test-Path -LiteralPath $cfg.lastOutput)) { $cfg.lastOutput } else { '' }
    if ($default) { Write-Note ('默认目标: ' + $default) }
    $p = Read-Text '请输入要分析的目录' $default
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '目录不存在'; return }
    $p = (Resolve-Path -LiteralPath $p).Path

    Write-Host ''
    Write-Host '     [1] 静态还原 JS 应用（analyze-javascript-application）'
    Write-Host '     [2] 通用概览（analyze）'
    Write-Host '     [3] 环境自检（doctor）'
    Write-Host '     [0] 返回'
    $c = Read-Text '请选择' '1'

    $reaDir = Split-Path -Parent $rea
    $node = Join-Path $reaDir 'node.exe'
    $reaJs = Join-Path $reaDir 'node_modules\rea-agents\scripts\rea.mjs'

    $invoke = {
        param([string[]]$ReaArgs)
        if ((Test-Path -LiteralPath $node) -and (Test-Path -LiteralPath $reaJs)) {
            & $node $reaJs @ReaArgs
        } else {
            & $rea @ReaArgs
        }
    }

    switch ($c) {
        '1' { & $invoke @('analyze-javascript-application', $p) }
        '2' { & $invoke @('analyze', $p) }
        '3' { & $invoke @('doctor') }
        default { return }
    }
}

# ---------------------------------------------------------------- 清理

function Clear-WorkDir {
    Write-Section '清理临时文件'

    if (-not (Test-Path -LiteralPath $script:WorkDir)) {
        Write-Ok '没有临时文件'
        return
    }
    $items = Get-ChildItem -LiteralPath $script:WorkDir -Force -ErrorAction SilentlyContinue
    if (-not $items -or @($items).Count -eq 0) {
        Write-Ok '临时目录已经是空的'
        return
    }

    $size = ($items | Where-Object { -not $_.PSIsContainer } | Measure-Object Length -Sum).Sum
    Write-Key '临时目录' $script:WorkDir
    Write-Key '条目数量' ([string]@($items).Count)

    if (-not (Confirm-Yes '确认清空 work 目录下的全部临时文件？' $false)) {
        Write-Warn '已取消'
        return
    }

    $ok = 0
    $fail = 0
    foreach ($it in $items) {
        try {
            Remove-Item -LiteralPath $it.FullName -Recurse -Force -ErrorAction Stop
            $ok++
        } catch { $fail++ }
    }
    Write-Ok ('清理完成：成功 ' + $ok + ' 项，失败 ' + $fail + ' 项')
    Write-Log ('cleanup work: ok=' + $ok + ' fail=' + $fail)
}

function Show-OutputList {
    Write-Section '已有产物'

    $dirs = Get-ChildItem -LiteralPath $script:OutputDir -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    if (-not $dirs -or @($dirs).Count -eq 0) {
        Write-Warn 'output 目录还是空的'
        return
    }

    $i = 0
    foreach ($d in $dirs) {
        $i++
        $n = (Get-ChildItem -LiteralPath $d.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object).Count
        Write-Host ('   [' + $i + '] ') -ForegroundColor Cyan -NoNewline
        Write-Host ($d.Name.PadRight(42)) -ForegroundColor White -NoNewline
        Write-Host ((Format-Size ((Get-ChildItem -LiteralPath $d.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum)).PadRight(11)) -ForegroundColor Gray -NoNewline
        Write-Host ($n.ToString() + ' 文件') -ForegroundColor DarkGray
    }
    Write-Host ''

    $pick = Read-Number ('选择要操作的产物序号（1-' + @($dirs).Count + '），0 返回') 0 @($dirs).Count 0
    if ($pick -eq 0) { return }
    $target = $dirs[$pick - 1].FullName

    Write-Host ''
    Write-Host '     [1] 打开目录'
    Write-Host '     [2] 对其执行混淆修复'
    Write-Host '     [3] 对其执行接口分析'
    Write-Host '     [4] 生成综合报告'
    Write-Host '     [0] 返回'
    $c = Read-Text '请选择' '1'

    switch ($c) {
        '1' { Open-Folder $target }
        '2' { Invoke-Repair -Path $target | Out-Null }
        '3' {
            $a = Invoke-ApiAudit -Path $target
            if ($a) {
                $s = Invoke-SensitiveScan -Path $target
                Export-AuditResult -Path $target -Audit $a -Sensitive $s | Out-Null
            }
        }
        '4' { New-FullReport -Path $target }
        default { return }
    }

    $cfg = Get-Config
    $cfg['lastOutput'] = $target
    Save-Config $cfg | Out-Null
}

function Start-WedecodeUi {
    Write-Section 'wedecode 可视化界面'

    if (-not (Test-Path -LiteralPath $script:WedecodeJs)) {
        Write-Err 'wedecode 未安装，请先执行菜单 [1]'
        return
    }
    Write-Step '启动本地 Web 服务（默认 http://localhost:3000）...'
    Start-Process -FilePath $script:NodeExe -ArgumentList @($script:WedecodeJs, 'ui') -WorkingDirectory $script:ToolkitRoot
    Start-Sleep -Seconds 3
    try { Start-Process 'http://localhost:3000' } catch { }
    Write-Ok '已启动，浏览器应自动打开。若未打开请手动访问 http://localhost:3000'
    Write-Note '关闭服务：在任务管理器结束 node.exe，或直接关闭对应命令行窗口。'
}
