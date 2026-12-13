<#
  微信小程序逆向分析工具箱 —— 抓取功能接口（对接老鹰抓包 TraceEagle）
  作者：北执    QQ：3598620439

  说明：
    老鹰抓包负责「抓」，本模块负责「取」——
      · 一键启动抓包引擎并给出手机/小程序代理配置参数
      · 导入抓包导出的 HAR，提取全部接口
      · 与反编译源码里的接口做差异比对，找出「源码里没有、但真实请求过」的动态接口
#>

function Get-LocalIP {
    try {
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
               Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
               Select-Object -ExpandProperty IPAddress
        if ($ips) { return @($ips) }
    } catch { }
    try {
        $h = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
             Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
             ForEach-Object { $_.IPAddressToString }
        return @($h)
    } catch { }
    return @('127.0.0.1')
}

function Get-TraceEagleExe {
    $cfg = Get-Config
    $c = @()
    if ($cfg.traceEagleDir) { $c += (Join-Path $cfg.traceEagleDir 'TraceEagle_windows.exe'); $c += (Join-Path $cfg.traceEagleDir 'TraceEagle.exe') }
    $c += (Join-Path $env:LOCALAPPDATA 'Programs\TraceEagle\TraceEagle_windows.exe')
    $c += (Join-Path $env:LOCALAPPDATA 'Programs\TraceEagle\TraceEagle.exe')
    return ($c | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1)
}

function Show-CaptureGuide {
    $cfg = Get-Config
    $port = if ($cfg.capturePort) { $cfg.capturePort } else { 8787 }
    $ips = Get-LocalIP

    Write-Section '抓包前置说明'
    Write-Host '   本机 IP：' -ForegroundColor Cyan -NoNewline
    Write-Host ($ips -join '  /  ') -ForegroundColor White
    Write-Host '   代理端口：' -ForegroundColor Cyan -NoNewline
    Write-Host $port -ForegroundColor White
    Write-Host ''
    Write-Host '   【手机端小程序抓包步骤】' -ForegroundColor Yellow
    Write-Host '     1. 手机与电脑连同一个 Wi-Fi'
    Write-Host ('     2. 手机 Wi-Fi 设置 -> 手动代理 -> 主机 ' + $ips[0] + ' 端口 ' + $port)
    Write-Host '     3. 手机浏览器访问 http://<本机IP>:<端口> 按提示安装根证书'
    Write-Host '     4. 打开目标小程序，正常操作一遍要分析的功能'
    Write-Host '     5. 回到老鹰抓包界面，导出 HAR'
    Write-Host ''
    Write-Host '   【PC 端小程序抓包（推荐，免代理免证书）】' -ForegroundColor Yellow
    Write-Host '     1. 老鹰抓包界面选择「指定程序抓包」'
    Write-Host '     2. 目标程序选 Weixin.exe / WeChatAppEx.exe'
    Write-Host '     3. 开始抓包后操作小程序，HTTPS 自动解密'
    Write-Host ''
    Write-Host '   导出 HAR 后，回到菜单 [8] 选择「导入 HAR 分析」即可。' -ForegroundColor DarkGray
    Write-Host ''
}

function Start-TraceEagle {
    param([switch]$EngineOnly)

    $exe = Get-TraceEagleExe
    if (-not $exe) {
        Write-Err '未检测到老鹰抓包 TraceEagle'
        Write-Note '下载地址: https://www.traceeagle.com/download/'
        Write-Note 'Windows 包解压后把目录填到菜单 [2] 或放到 %LOCALAPPDATA%\Programs\TraceEagle'
        return
    }

    $cfg = Get-Config
    $port = if ($cfg.capturePort) { $cfg.capturePort } else { 8787 }

    Show-CaptureGuide

    if ($EngineOnly) {
        $engine = Join-Path (Split-Path -Parent $exe) 'TraceEagle.exe'
        if (-not (Test-Path -LiteralPath $engine)) { $engine = $exe }
        Write-Step ('启动抓包引擎 127.0.0.1:' + $port + ' ...')
        Start-Process -FilePath $engine -ArgumentList @('-addr', ('127.0.0.1:' + $port), '-open')
        Write-Ok '引擎已启动，浏览器会自动打开控制台'
    } else {
        Write-Step '启动老鹰抓包图形界面 ...'
        Start-Process -FilePath $exe
        Write-Ok '已启动（首次会请求管理员权限，请点「是」）'
    }
    Write-Note '抓完包记得在界面里导出 HAR 文件，再回来用「导入 HAR 分析」。'
}

# ---------------------------------------------------------------- HAR 解析

function Import-HarFile {
    param([string]$HarPath, [switch]$IncludeStatic)

    $out = [pscustomobject]@{ Entries = @(); Error = '' }

    if (-not (Test-Path -LiteralPath $HarPath)) { $out.Error = '文件不存在'; return $out }
    try {
        $raw = [System.IO.File]::ReadAllText($HarPath, [System.Text.Encoding]::UTF8)
        $har = $raw | ConvertFrom-Json
    } catch {
        $out.Error = 'HAR 解析失败: ' + $_.Exception.Message
        return $out
    }

    if (-not $har.log -or -not $har.log.entries) { $out.Error = '不是有效的 HAR 文件'; return $out }

    $staticExt = @('.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.woff', '.woff2', '.ttf', '.ico', '.map', '.webp', '.mp4', '.mp3')

    $list = New-Object System.Collections.ArrayList
    foreach ($e in $har.log.entries) {
        $req = $e.request
        if (-not $req -or -not $req.url) { continue }
        $url = $req.url
        $pathOnly = ($url -replace '[?#].*$', '')
        $ext = [System.IO.Path]::GetExtension($pathOnly).ToLower()

        if (-not $IncludeStatic -and $staticExt -contains $ext) { continue }

        $hostName = ''
        if ($url -match '^https?://([^/:]+)') { $hostName = $Matches[1] }

        $status = ''
        if ($e.response -and $e.response.status) { $status = $e.response.status }
        $mime = ''
        if ($e.response -and $e.response.content -and $e.response.content.mimeType) { $mime = $e.response.content.mimeType }
        $size = 0
        if ($e.response -and $e.response.content -and $e.response.content.size) { $size = $e.response.content.size }

        [void]$list.Add([pscustomobject]@{
            Method   = $req.method
            Url      = $url
            Host     = $hostName
            Path     = (Get-PathOf $url)
            Status   = $status
            MimeType = $mime
            Size     = $size
            Time     = $e.startedDateTime
        })
    }

    $out.Entries = @($list)
    return $out
}

function Export-HarResult {
    param([string]$BaseDir, $Entries, [string]$HarPath)

    $outDir = Join-Path $BaseDir ('抓包结果_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null

    $allCsv = Join-Path $outDir '抓包接口明细.csv'
    $Entries | Select-Object Time, Method, Status, Host, Path, MimeType, Size, Url |
        Export-Csv -LiteralPath $allCsv -NoTypeInformation -Encoding UTF8
    Write-Ok ('接口明细: ' + $allCsv)

    $sumCsv = Join-Path $outDir '抓包接口汇总.csv'
    $summary = $Entries | Group-Object Url | Sort-Object Count -Descending | ForEach-Object {
        $f = $_.Group[0]
        [pscustomobject]@{
            Method = $f.Method
            Status = $f.Status
            Url    = $_.Name
            次数    = $_.Count
        }
    }
    $summary | Export-Csv -LiteralPath $sumCsv -NoTypeInformation -Encoding UTF8
    Write-Ok ('接口汇总: ' + $sumCsv)

    $domCsv = Join-Path $outDir '抓包域名统计.csv'
    $Entries | Where-Object { $_.Host } | Group-Object Host | Sort-Object Count -Descending |
        ForEach-Object {
            [pscustomobject]@{ Host = $_.Name; 请求数 = $_.Count }
        } | Export-Csv -LiteralPath $domCsv -NoTypeInformation -Encoding UTF8
    Write-Ok ('域名统计: ' + $domCsv)

    # Markdown
    $mdPath = Join-Path $outDir '抓包分析报告.md'
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine('# 抓包接口分析报告')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('- 生成时间：' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    [void]$md.AppendLine('- 数据来源：`' + $HarPath + '`')
    [void]$md.AppendLine('- 工具：微信小程序逆向分析工具箱 v' + $script:Version + '　作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## 概览')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 指标 | 数值 |')
    [void]$md.AppendLine('| --- | --- |')
    [void]$md.AppendLine('| 请求总数 | ' + @($Entries).Count + ' |')
    [void]$md.AppendLine('| 唯一 URL | ' + @($Entries | Select-Object -ExpandProperty Url -Unique).Count + ' |')
    [void]$md.AppendLine('| 唯一域名 | ' + @($Entries | Select-Object -ExpandProperty Host -Unique).Count + ' |')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## 域名排行（Top 30）')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 域名 | 请求数 |')
    [void]$md.AppendLine('| --- | --- |')
    $Entries | Where-Object { $_.Host } | Group-Object Host | Sort-Object Count -Descending | Select-Object -First 30 | ForEach-Object {
        [void]$md.AppendLine('| `' + $_.Name + '` | ' + $_.Count + ' |')
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## 接口列表（前 200 条）')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 方法 | 状态 | URL |')
    [void]$md.AppendLine('| --- | --- | --- |')
    $summary | Select-Object -First 200 | ForEach-Object {
        $u = if ($_.Url.Length -gt 110) { $_.Url.Substring(0, 110) + '...' } else { $_.Url }
        [void]$md.AppendLine('| ' + $_.Method + ' | ' + $_.Status + ' | `' + ($u -replace '\|', '\|') + '` |')
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('---')
    [void]$md.AppendLine('作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)
    [System.IO.File]::WriteAllText($mdPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    Write-Ok ('抓包报告: ' + $mdPath)

    return $outDir
}

# ---------------------------------------------------------------- 抓包 vs 源码 差异比对

function Compare-CaptureWithSource {
    param([string]$SourceDir, $HarEntries)

    Write-Section '抓包接口 vs 源码接口 差异比对'

    $auditCsv = Join-Path (Join-Path $SourceDir '_分析结果') '接口清单.csv'
    if (-not (Test-Path -LiteralPath $auditCsv)) {
        Write-Warn '源码里还没有接口分析结果'
        Write-Note '请先对产物执行菜单 [9] 批量分析 API 接口，再回来比对'
        return
    }

    $src = Import-Csv -LiteralPath $auditCsv -Encoding UTF8
    $srcPaths = @{}
    foreach ($r in $src) {
        if ($r.Url -and $r.Url -ne '(动态拼接)' -and $r.Url -match '^https?://') {
            $key = (Get-HostOf $r.Url) + (Get-PathOf $r.Url)
            if (-not $srcPaths.ContainsKey($key)) { $srcPaths[$key] = $r }
        }
    }

    $onlyCapture = New-Object System.Collections.ArrayList
    foreach ($e in $HarEntries) {
        $key = $e.Host + $e.Path
        if (-not $srcPaths.ContainsKey($key)) {
            [void]$onlyCapture.Add([pscustomobject]@{
                Method = $e.Method
                Status = $e.Status
                Host   = $e.Host
                Path   = $e.Path
                Url    = $e.Url
            })
        }
    }

    $dedup = @($onlyCapture | Group-Object Url | ForEach-Object { $_.Group[0] })

    Write-Key '源码接口数' ([string]@($srcPaths.Keys).Count)
    Write-Key '抓包接口数' ([string]@($HarEntries).Count)
    Write-Key '仅抓包存在' ([string]$dedup.Count)

    $outDir = Join-Path $SourceDir '_分析结果'
    if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $csv = Join-Path $outDir '仅抓包出现的接口.csv'
    if ($dedup.Count -gt 0) {
        $dedup | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
        Write-Ok ('差异清单: ' + $csv)
        Write-Note '这些接口在反编译源码里找不到静态调用，通常是动态拼接域名、服务端下发或加密参数生成的。'
    } else {
        Write-Ok '抓包接口全部能在源码中找到静态调用点。'
    }
}

# ---------------------------------------------------------------- 交互

function Invoke-CaptureInteractive {
    Write-Section '抓取功能接口（老鹰抓包）'

    $exe = Get-TraceEagleExe
    if ($exe) { Write-Ok ('老鹰抓包: ' + $exe) } else { Write-Warn '未检测到老鹰抓包，仅可使用「导入 HAR」功能' }

    Write-Host ''
    Write-Host '     [1] 启动老鹰抓包图形界面（推荐）'
    Write-Host '     [2] 仅启动抓包引擎（Web 控制台）'
    Write-Host '     [3] 导入 HAR 文件并提取接口'
    Write-Host '     [4] 抓包接口 vs 源码接口 差异比对'
    Write-Host '     [5] 查看抓包配置说明'
    Write-Host '     [0] 返回'
    Write-Host ''

    $c = Read-Text '请选择' '1'

    switch ($c) {
        '1' { Start-TraceEagle }
        '2' { Start-TraceEagle -EngineOnly }
        '3' {
            $p = Read-Text '请输入 HAR 文件路径（可直接把文件拖进来）'
            if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '文件不存在'; return }
            $p = (Resolve-Path -LiteralPath $p).Path
            $inc = Confirm-Yes '是否包含静态资源（js/css/图片）？' $false

            Write-Host ''
            Write-Step '解析 HAR ...'
            $r = Import-HarFile -HarPath $p -IncludeStatic:$inc
            if ($r.Error) { Write-Err $r.Error; return }
            Write-Ok ('解析到 ' + @($r.Entries).Count + ' 条请求')

            $cfg = Get-Config
            $base = if ($cfg.lastOutput -and (Test-Path -LiteralPath $cfg.lastOutput)) { $cfg.lastOutput } else { $script:OutputDir }
            $outDir = Export-HarResult -BaseDir $base -Entries $r.Entries -HarPath $p

            Write-Host ''
            if (Confirm-Yes '现在与源码接口做差异比对？') {
                Compare-CaptureWithSource -SourceDir $base -HarEntries $r.Entries
            }
            Write-Host ''
            if (Confirm-Yes '打开抓包结果目录？') { Open-Folder $outDir }
        }
        '4' {
            $cfg = Get-Config
            $src = if ($cfg.lastOutput -and (Test-Path -LiteralPath $cfg.lastOutput)) { $cfg.lastOutput } else { '' }
            if (-not $src) { Write-Err '没有可用的反编译产物，请先执行菜单 [4]'; return }
            $p = Read-Text '请输入 HAR 文件路径' ''
            if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '文件不存在'; return }
            $r = Import-HarFile -HarPath ((Resolve-Path -LiteralPath $p).Path)
            if ($r.Error) { Write-Err $r.Error; return }
            Compare-CaptureWithSource -SourceDir $src -HarEntries $r.Entries
        }
        '5' { Show-CaptureGuide }
        default { return }
    }
}
