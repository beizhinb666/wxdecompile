<#
  微信小程序逆向分析工具箱 —— API 接口批量分析 / 敏感信息扫描
  作者：北执    QQ：3598620439

  能力：
    · 批量扫描源码中的网络请求调用（wx.request / uni.request / axios / fetch / WebSocket ...）
    · 关联出每个调用点使用的 URL 与 method
    · 提取全量硬编码 URL，按域名聚合
    · 敏感信息扫描（AppSecret / 密钥 / 手机号 / 身份证 / 内网 IP / 云开发环境 ...）
    · 全部结果带「文件 + 行号 + 列号 + 代码片段」，可直接定位
#>

$script:ApiTriggers = 'wx\.request\s*\(|wx\.uploadFile\s*\(|wx\.downloadFile\s*\(|wx\.connectSocket\s*\(|wx\.cloud\.callFunction\s*\(|uni\.request\s*\(|uni\.uploadFile\s*\(|axios\s*[\.\(]|\$\.(?:ajax|get|post|getJSON)\s*\(|(?<![\.\w])fetch\s*\(|new\s+WebSocket\s*\(|new\s+XMLHttpRequest\s*\('
$script:UrlRegex = 'https?://[^\s''"`\)\]<>,;]+'
$script:UrlFieldRegex = 'url\s*:\s*[''"`]([^''"`]+)[''"`]'
$script:MethodFieldRegex = 'method\s*:\s*[''"](\w+)[''"]'

function Get-ApiKind {
    param([string]$Line)
    if ($Line -match 'wx\.uploadFile')      { return 'wx.uploadFile' }
    if ($Line -match 'wx\.downloadFile')    { return 'wx.downloadFile' }
    if ($Line -match 'wx\.connectSocket')   { return 'wx.connectSocket' }
    if ($Line -match 'wx\.cloud\.callFunction') { return 'wx.cloud.callFunction' }
    if ($Line -match 'wx\.request')         { return 'wx.request' }
    if ($Line -match 'uni\.uploadFile')     { return 'uni.uploadFile' }
    if ($Line -match 'uni\.request')        { return 'uni.request' }
    if ($Line -match 'axios')               { return 'axios' }
    if ($Line -match '\$\.(ajax|get|post|getJSON)') { return 'jQuery.ajax' }
    if ($Line -match '(?<![\.\w])fetch\s*\(') { return 'fetch' }
    if ($Line -match 'new\s+WebSocket')     { return 'WebSocket' }
    if ($Line -match 'new\s+XMLHttpRequest'){ return 'XMLHttpRequest' }
    return '未知'
}

function Get-HostOf {
    param([string]$Url)
    try {
        if ($Url -match '^(?<scheme>https?)://(?<host>[^/:]+)(?::(?<port>\d+))?') {
            return $Matches['host']
        }
    } catch { }
    return ''
}

function Get-PathOf {
    param([string]$Url)
    $clean = $Url -replace '[?#].*$', ''
    if ($clean -match '^https?://[^/]+(?<p>/.*)?$') {
        $p = $Matches['p']
        if (-not $p) { return '/' }
        return $p
    }
    return $clean
}

# ---------------------------------------------------------------- 扫描

function Invoke-ApiAudit {
    param([string]$Path, [switch]$Quiet)

    Write-Section '批量分析 API 接口与代码位置'

    if (-not (Test-Path -LiteralPath $Path)) { Write-Err ('目录不存在: ' + $Path); return $null }

    $exts = @('.js', '.wxml', '.wxs', '.json', '.html', '.ts')
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue |
             Where-Object { $exts -contains $_.Extension.ToLower() -and $_.Length -lt 8MB }

    Write-Key '扫描目录' $Path
    Write-Key '待扫描文件' ([string]@($files).Count)
    Write-Host ''

    $records = New-Object System.Collections.ArrayList
    $urlsAll = New-Object System.Collections.ArrayList
    $idx = 0
    $total = @($files).Count

    foreach ($f in $files) {
        $idx++
        if (-not $Quiet -and ($idx % 50 -eq 0 -or $idx -eq $total)) {
            Write-Host ("   扫描中... $idx / $total") -ForegroundColor DarkGray
        }
        $rel = Get-RelativePath $Path $f.FullName
        try {
            $lines = [System.IO.File]::ReadAllLines($f.FullName, [System.Text.Encoding]::UTF8)
        } catch { continue }

        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ([string]::IsNullOrWhiteSpace($line)) { continue }

            # ---- 网络请求调用 ----
            if ([regex]::IsMatch($line, $script:ApiTriggers)) {
                $kind = Get-ApiKind $line
                $url = ''
                $method = ''

                $m = [regex]::Match($line, $script:UrlFieldRegex)
                if ($m.Success) { $url = $m.Groups[1].Value }
                $mm = [regex]::Match($line, $script:MethodFieldRegex)
                if ($mm.Success) { $method = $mm.Groups[1].Value.ToUpper() }

                if (-not $url) {
                    $look = [Math]::Min($i + 8, $lines.Count - 1)
                    for ($j = $i; $j -le $look; $j++) {
                        $m2 = [regex]::Match($lines[$j], $script:UrlFieldRegex)
                        if ($m2.Success) { $url = $m2.Groups[1].Value; break }
                        $m3 = [regex]::Match($lines[$j], $script:UrlRegex)
                        if ($m3.Success) { $url = $m3.Value; break }
                    }
                }
                if (-not $url) {
                    $m4 = [regex]::Match($line, $script:UrlRegex)
                    if ($m4.Success) { $url = $m4.Value }
                }
                if (-not $url) { $url = '(动态拼接)' }
                if (-not $method) { $method = if ($kind -match 'upload|download') { 'POST/GET' } else { 'GET' } }

                $col = $line.IndexOf('wx.') + 1
                if ($col -le 0) { $col = $line.IndexOf('uni.') + 1 }
                if ($col -le 0) { $col = $line.IndexOf('axios') + 1 }
                if ($col -le 0) { $col = 1 }

                [void]$records.Add([pscustomobject]@{
                    Kind    = $kind
                    Method  = $method
                    Url     = $url
                    File    = $rel
                    Line    = $i + 1
                    Col     = $col
                    Snippet = $line.Trim()
                })
            }

            # ---- 全量硬编码 URL ----
            foreach ($u in [regex]::Matches($line, $script:UrlRegex)) {
                [void]$urlsAll.Add([pscustomobject]@{
                    Url  = $u.Value
                    Host = (Get-HostOf $u.Value)
                    File = $rel
                    Line = $i + 1
                })
            }
        }
    }

    Write-Host ''
    Write-Ok ('发现 ' + $records.Count + ' 个网络请求调用点')
    Write-Ok ('发现 ' + $urlsAll.Count + ' 处硬编码 URL')

    return [pscustomobject]@{ Records = $records; Urls = $urlsAll }
}

# ---------------------------------------------------------------- 敏感信息

function Invoke-SensitiveScan {
    param([string]$Path)

    Write-Section '敏感信息扫描'

    $rules = @(
        @{ Name = 'AppSecret';     Sev = '高'; Re = '(?:app_?secret|appSecret)\s*[:=]\s*[''"]([^''"]{8,})' },
        @{ Name = '私钥文件';       Sev = '高'; Re = '-----BEGIN [A-Z ]*PRIVATE KEY-----' },
        @{ Name = 'AccessKey';     Sev = '高'; Re = '(?:accessKeyId|access_key|secretKey|secret_key)\s*[:=]\s*[''"]([^''"]{8,})' },
        @{ Name = 'API 密钥';       Sev = '高'; Re = '(?:apiKey|api_key|apikey)\s*[:=]\s*[''"]([^''"]{8,})' },
        @{ Name = '身份证号';       Sev = '高'; Re = '(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)' },
        @{ Name = '商户号';         Sev = '中'; Re = 'mch_?id\s*[:=]\s*[''"]?(\d{6,})' },
        @{ Name = '云开发环境';     Sev = '中'; Re = 'env\s*:\s*[''"]([a-zA-Z0-9\-]{4,})[''"]' },
        @{ Name = 'Token';         Sev = '中'; Re = '(?:access_token|refresh_token|auth_?token)\s*[:=]\s*[''"]([A-Za-z0-9_\-\.]{12,})' },
        @{ Name = '密码字段';       Sev = '中'; Re = '(?:password|passwd|pwd)\s*[:=]\s*[''"]([^''"]{3,})' },
        @{ Name = '手机号';         Sev = '中'; Re = '(?<!\d)1[3-9]\d{9}(?!\d)' },
        @{ Name = '内网 IP';        Sev = '低'; Re = '\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b' },
        @{ Name = '长密钥串';       Sev = '中'; Re = '(?:secret|key|salt)\s*[:=]\s*[''"][A-Za-z0-9+/=]{16,}[''"]' }
    )

    $exts = @('.js', '.wxml', '.wxs', '.json', '.html')
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue |
             Where-Object { $exts -contains $_.Extension.ToLower() -and $_.Length -lt 8MB }

    $hits = New-Object System.Collections.ArrayList

    foreach ($f in $files) {
        $rel = Get-RelativePath $Path $f.FullName
        try { $lines = [System.IO.File]::ReadAllLines($f.FullName, [System.Text.Encoding]::UTF8) } catch { continue }
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            foreach ($rule in $rules) {
                $m = [regex]::Match($line, $rule.Re)
                if ($m.Success) {
                    $val = if ($m.Groups.Count -gt 1) { $m.Groups[1].Value } else { $m.Value }
                    if ($val.Length -gt 60) { $val = $val.Substring(0, 60) + '...' }
                    [void]$hits.Add([pscustomobject]@{
                        Type    = $rule.Name
                        Severity = $rule.Sev
                        Value   = $val
                        File    = $rel
                        Line    = $i + 1
                        Snippet = $line.Trim()
                    })
                }
            }
        }
    }

    Write-Ok ('命中 ' + $hits.Count + ' 条敏感信息')
    return $hits
}

# ---------------------------------------------------------------- 输出

function Export-AuditResult {
    param([string]$Path, $Audit, $Sensitive)

    $outDir = Join-Path $Path '_分析结果'
    if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

    # 接口清单
    $apiCsv = Join-Path $outDir '接口清单.csv'
    if ($Audit.Records.Count -gt 0) {
        $Audit.Records | Select-Object Kind, Method, Url, File, Line, Col, Snippet |
            Export-Csv -LiteralPath $apiCsv -NoTypeInformation -Encoding UTF8
        Write-Ok ('接口清单: ' + $apiCsv)
    }

    # 域名统计
    $domainCsv = Join-Path $outDir '域名统计.csv'
    $domains = $Audit.Urls | Where-Object { $_.Host } | Group-Object Host |
               Sort-Object Count -Descending |
               ForEach-Object {
                   [pscustomobject]@{
                       Host    = $_.Name
                       次数     = $_.Count
                       示例路径 = (Get-PathOf ($_.Group[0].Url))
                       首次位置 = ($_.Group[0].File + ':' + $_.Group[0].Line)
                   }
               }
    if ($domains) {
        $domains | Export-Csv -LiteralPath $domainCsv -NoTypeInformation -Encoding UTF8
        Write-Ok ('域名统计: ' + $domainCsv)
    }

    # 接口汇总（按 URL 去重）
    $summaryCsv = Join-Path $outDir '接口汇总.csv'
    $summary = $Audit.Records | Group-Object Url | Sort-Object Count -Descending | ForEach-Object {
        $first = $_.Group[0]
        $locs = ($_.Group | Select-Object -First 5 | ForEach-Object { $_.File + ':' + $_.Line }) -join ' | '
        [pscustomobject]@{
            Url      = $_.Name
            Method   = $first.Method
            调用次数  = $_.Count
            出现位置  = $locs
        }
    }
    if ($summary) {
        $summary | Export-Csv -LiteralPath $summaryCsv -NoTypeInformation -Encoding UTF8
        Write-Ok ('接口汇总: ' + $summaryCsv)
    }

    # 敏感信息
    $secCsv = Join-Path $outDir '敏感信息.csv'
    if ($Sensitive.Count -gt 0) {
        $Sensitive | Select-Object Severity, Type, Value, File, Line, Snippet |
            Export-Csv -LiteralPath $secCsv -NoTypeInformation -Encoding UTF8
        Write-Ok ('敏感信息: ' + $secCsv)
    }

    # Markdown 报告
    $mdPath = Join-Path $outDir 'API分析报告.md'
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine('# 微信小程序 API 接口分析报告')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('- 生成时间：' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    [void]$md.AppendLine('- 分析目录：`' + $Path + '`')
    [void]$md.AppendLine('- 工具：微信小程序逆向分析工具箱 v' + $script:Version + '　作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## 概览')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 指标 | 数值 |')
    [void]$md.AppendLine('| --- | --- |')
    [void]$md.AppendLine('| 网络请求调用点 | ' + $Audit.Records.Count + ' |')
    [void]$md.AppendLine('| 硬编码 URL | ' + $Audit.Urls.Count + ' |')
    [void]$md.AppendLine('| 唯一域名 | ' + @($domains).Count + ' |')
    [void]$md.AppendLine('| 敏感信息命中 | ' + @($Sensitive).Count + ' |')
    [void]$md.AppendLine('')

    [void]$md.AppendLine('## 调用类型分布')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 类型 | 次数 |')
    [void]$md.AppendLine('| --- | --- |')
    $Audit.Records | Group-Object Kind | Sort-Object Count -Descending | ForEach-Object {
        [void]$md.AppendLine('| ' + $_.Name + ' | ' + $_.Count + ' |')
    }
    [void]$md.AppendLine('')

    [void]$md.AppendLine('## 域名排行（Top 30）')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 域名 | 引用次数 |')
    [void]$md.AppendLine('| --- | --- |')
    @($domains) | Select-Object -First 30 | ForEach-Object {
        [void]$md.AppendLine('| `' + $_.Host + '` | ' + $_.次数 + ' |')
    }
    [void]$md.AppendLine('')

    [void]$md.AppendLine('## 接口清单（前 100 条）')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 类型 | 方法 | URL | 位置 |')
    [void]$md.AppendLine('| --- | --- | --- | --- |')
    $Audit.Records | Select-Object -First 100 | ForEach-Object {
        $u = if ($_.Url.Length -gt 90) { $_.Url.Substring(0, 90) + '...' } else { $_.Url }
        [void]$md.AppendLine('| ' + $_.Kind + ' | ' + $_.Method + ' | `' + ($u -replace '\|', '\|') + '` | `' + $_.File + ':' + $_.Line + '` |')
    }
    [void]$md.AppendLine('')

    if (@($Sensitive).Count -gt 0) {
        [void]$md.AppendLine('## 敏感信息（按严重度）')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 级别 | 类型 | 值 | 位置 |')
        [void]$md.AppendLine('| --- | --- | --- | --- |')
        $Sensitive | Sort-Object @{ Expression = { @{ '高' = 0; '中' = 1; '低' = 2 }[$_.Severity] } } |
            Select-Object -First 100 | ForEach-Object {
                $v = $_.Value
                if ($v.Length -gt 40) { $v = $v.Substring(0, 40) + '...' }
                [void]$md.AppendLine('| ' + $_.Severity + ' | ' + $_.Type + ' | `' + ($v -replace '\|', '\|') + '` | `' + $_.File + ':' + $_.Line + '` |')
            }
        [void]$md.AppendLine('')
    }

    [void]$md.AppendLine('---')
    [void]$md.AppendLine('作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)
    [System.IO.File]::WriteAllText($mdPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    Write-Ok ('分析报告: ' + $mdPath)

    return $outDir
}

function Invoke-AuditInteractive {
    Write-Section 'API 接口 / 敏感信息 批量分析'

    $cfg = Get-Config
    $default = ''
    if ($cfg.lastOutput -and (Test-Path -LiteralPath $cfg.lastOutput)) { $default = $cfg.lastOutput }

    Write-Host '     [1] 分析最近一次反编译产物'
    Write-Host '     [2] 手动指定源码目录'
    Write-Host '     [0] 返回'
    $c = Read-Text '请选择' $(if ($default) { '1' } else { '2' })

    $target = ''
    if ($c -eq '1') {
        if (-not $default) { Write-Err '没有可用的最近产物记录'; return }
        $target = $default
    } elseif ($c -eq '2') {
        $p = Read-Text '请输入源码目录'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '目录不存在'; return }
        $target = (Resolve-Path -LiteralPath $p).Path
    } else { return }

    $audit = Invoke-ApiAudit -Path $target
    if (-not $audit) { return }
    $sec = Invoke-SensitiveScan -Path $target
    Write-Host ''
    $outDir = Export-AuditResult -Path $target -Audit $audit -Sensitive $sec

    Write-Host ''
    Write-Ok '分析完成'
    if (Confirm-Yes '打开分析结果目录？') { Open-Folder $outDir }
}
