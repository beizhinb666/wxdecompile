<#
  微信小程序逆向分析工具箱 —— 混淆修复 / 产物矫正
  作者：北执    QQ：3598620439

  修复项：
    1. 编码矫正      BOM 去除、GBK -> UTF-8 转码
    2. JSON 修复     去注释、去尾逗号、补引号、未加引号的 key
    3. app.json 矫正 页面去重、分包 root 规范化、entryPagePath 校验
    4. 组件路径修复  usingComponents 绝对路径 -> 相对路径，并校验目标是否存在
    5. 空壳页面识别  被 wedecode 填了默认模板的页面（多为缺失分包）
    6. 缺失分包检测  subPackages 声明的 root 目录是否真的存在
    7. 补全骨架      app.js / app.wxss / sitemap.json / project.config.json
#>

$script:TextExt = @('.js', '.json', '.wxml', '.wxss', '.wxs', '.html', '.ts', '.wxml.js')

function ConvertTo-JsonString {
    param([string]$Text)
    if ($null -eq $Text) { return '""' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append([char]34)
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        if ($code -eq 34)       { [void]$sb.Append('\"') }
        elseif ($code -eq 92)   { [void]$sb.Append('\\') }
        elseif ($code -eq 8)    { [void]$sb.Append('\b') }
        elseif ($code -eq 12)   { [void]$sb.Append('\f') }
        elseif ($code -eq 10)   { [void]$sb.Append('\n') }
        elseif ($code -eq 13)   { [void]$sb.Append('\r') }
        elseif ($code -eq 9)    { [void]$sb.Append('\t') }
        elseif ($code -lt 32)   { [void]$sb.Append(('\u{0:x4}' -f $code)) }
        else                    { [void]$sb.Append($ch) }
    }
    [void]$sb.Append([char]34)
    return $sb.ToString()
}

function Format-JsonValue {
    param($Value, [int]$Level = 0)

    $pad  = '  ' * $Level
    $pad2 = '  ' * ($Level + 1)

    if ($null -eq $Value) { return 'null' }

    $t = $Value.GetType()
    if ($t -eq [bool])   { if ($Value) { return 'true' } else { return 'false' } }
    if ($t -eq [string]) { return (ConvertTo-JsonString ([string]$Value)) }
    if ($t -eq [int] -or $t -eq [long] -or $t -eq [double] -or $t -eq [decimal] -or $t -eq [single]) {
        return ([string]$Value)
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys)
        if ($keys.Count -eq 0) { return '{}' }
        $lines = foreach ($k in $keys) {
            $pad2 + (ConvertTo-JsonString ([string]$k)) + ': ' + (Format-JsonValue $Value[$k] ($Level + 1))
        }
        return "{`n" + ($lines -join ",`n") + "`n" + $pad + "}"
    }

    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $items = @($Value)
        if ($items.Count -eq 0) { return '[]' }
        $lines = foreach ($v in $items) { $pad2 + (Format-JsonValue $v ($Level + 1)) }
        return "[`n" + ($lines -join ",`n") + "`n" + $pad + "]"
    }

    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $props = @($Value.PSObject.Properties)
        if ($props.Count -eq 0) { return '{}' }
        $lines = foreach ($p in $props) {
            $pad2 + (ConvertTo-JsonString $p.Name) + ': ' + (Format-JsonValue $p.Value ($Level + 1))
        }
        return "{`n" + ($lines -join ",`n") + "`n" + $pad + "}"
    }

    return (ConvertTo-JsonString ([string]$Value))
}

function ConvertTo-JsonText {
    param($Object, [int]$Depth = 100)
    return (Format-JsonValue $Object 0)
}

function Get-RelativePathFrom {
    param([string]$FromDir, [string]$ToPath)
    $from = $FromDir.TrimEnd('\').Split('\')
    $to = $ToPath.TrimEnd('\').Split('\')
    $i = 0
    while ($i -lt $from.Count -and $i -lt $to.Count -and $from[$i] -eq $to[$i]) { $i++ }
    $parts = @()
    for ($j = 0; $j -lt ($from.Count - $i); $j++) { $parts += '..' }
    if ($i -lt $to.Count) { $parts += $to[$i..($to.Count - 1)] }
    return ($parts -join '/')
}

# ---------------------------------------------------------------- 1. 编码矫正

function Repair-Encoding {
    param([string]$Path)
    $fixed = 0
    $bad = @()
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue |
             Where-Object { $script:TextExt -contains $_.Extension.ToLower() }

    $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
    $gbk = [System.Text.Encoding]::GetEncoding(936)

    foreach ($f in $files) {
        try {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            if ($bytes.Length -eq 0) { continue }

            # BOM 去除
            $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
            if ($hasBom) {
                $body = $bytes[3..($bytes.Length - 1)]
                [System.IO.File]::WriteAllBytes($f.FullName, $body)
                $bytes = $body
                $fixed++
                continue
            }

            # UTF-8 校验，失败按 GBK 转码
            try {
                [void]$strictUtf8.GetString($bytes)
            } catch {
                $text = $gbk.GetString($bytes)
                [System.IO.File]::WriteAllBytes($f.FullName, [System.Text.Encoding]::UTF8.GetBytes($text))
                $fixed++
                $bad += (Get-RelativePath $Path $f.FullName)
            }
        } catch {
            $bad += $f.FullName
        }
    }

    return [pscustomobject]@{ Fixed = $fixed; Converted = $bad; Scanned = @($files).Count }
}

# ---------------------------------------------------------------- 2. JSON 修复

function Repair-JsonFiles {
    param([string]$Path)
    $fixed = 0
    $broken = @()
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -Filter '*.json' -ErrorAction SilentlyContinue

    foreach ($f in $files) {
        try {
            $raw = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::UTF8)
        } catch { continue }
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }

        $ok = $true
        try { [void]($raw | ConvertFrom-Json) } catch { $ok = $false }

        if ($ok) { continue }

        $t = $raw
        # 去块注释
        $t = [regex]::Replace($t, '/\*[\s\S]*?\*/', '')
        # 去行注释（避开 http:// 与字符串内的 //）
        $t = [regex]::Replace($t, '(?m)^\s*//.*$', '')
        $t = [regex]::Replace($t, '(?<=[,\{\[\s])//[^\r\n"]*$', '')
        # 去尾逗号
        $t = [regex]::Replace($t, ',(\s*[\}\]])', '$1')
        # 单引号字符串 -> 双引号
        $t = [regex]::Replace($t, "'([^'\\]*(?:\\.[^'\\]*)*)'", '"$1"')
        # 未加引号的 key
        $t = [regex]::Replace($t, '([\{,]\s*)([A-Za-z_$][A-Za-z0-9_$]*)(\s*:)', '$1"$2"$3')
        # 收尾多余逗号
        $t = [regex]::Replace($t, ',(\s*)$', '$1')

        try {
            [void]($t | ConvertFrom-Json)
            [System.IO.File]::WriteAllText($f.FullName, $t, (New-Object System.Text.UTF8Encoding($false)))
            $fixed++
        } catch {
            $broken += (Get-RelativePath $Path $f.FullName)
        }
    }

    return [pscustomobject]@{ Fixed = $fixed; Broken = $broken; Scanned = @($files).Count }
}

# ---------------------------------------------------------------- 3. app.json 矫正

function Repair-AppJson {
    param([string]$Path)

    $appJsonPath = Join-Path $Path 'app.json'
    $r = [pscustomobject]@{
        Ok = $false; Deduped = 0; SubPackages = 0; MissingSubs = @(); Message = ''
    }
    if (-not (Test-Path -LiteralPath $appJsonPath)) {
        $r.Message = 'app.json 不存在'
        return $r
    }

    try {
        $raw = [System.IO.File]::ReadAllText($appJsonPath, [System.Text.Encoding]::UTF8)
        $app = $raw | ConvertFrom-Json
    } catch {
        $r.Message = 'app.json 解析失败'
        return $r
    }

    $changed = $false

    # pages 去重
    if ($app.PSObject.Properties.Name -contains 'pages') {
        $pages = @($app.pages)
        $seen = New-Object System.Collections.ArrayList
        foreach ($p in $pages) {
            if ($p -and -not $seen.Contains($p)) { [void]$seen.Add($p) }
        }
        if ($seen.Count -ne $pages.Count) {
            $r.Deduped = $pages.Count - $seen.Count
            $app.pages = @($seen)
            $changed = $true
        }
    }

    # subpackages -> subPackages
    if (($app.PSObject.Properties.Name -contains 'subpackages') -and -not ($app.PSObject.Properties.Name -contains 'subPackages')) {
        $app | Add-Member -NotePropertyName 'subPackages' -NotePropertyValue $app.subpackages -Force
        $app.PSObject.Properties.Remove('subpackages')
        $changed = $true
    }

    # 分包 root 规范化 + 目录存在性校验
    if ($app.PSObject.Properties.Name -contains 'subPackages') {
        $subs = @($app.subPackages)
        $missing = @()
        foreach ($s in $subs) {
            if ($s.root) {
                $clean = $s.root.Trim().Trim('/').Trim('\')
                if ($clean -ne $s.root) { $s.root = $clean; $changed = $true }
                $dir = Join-Path $Path ($clean -replace '/', '\')
                if (-not (Test-Path -LiteralPath $dir)) { $missing += $clean }
            }
        }
        $r.SubPackages = $subs.Count
        $r.MissingSubs = $missing
    }

    # entryPagePath 校验
    if ($app.PSObject.Properties.Name -contains 'entryPagePath') {
        if ($app.pages -and ($app.pages -notcontains $app.entryPagePath)) {
            $app.PSObject.Properties.Remove('entryPagePath')
            $changed = $true
        }
    }

    # sitemapLocation
    if (-not ($app.PSObject.Properties.Name -contains 'sitemapLocation')) {
        $app | Add-Member -NotePropertyName 'sitemapLocation' -NotePropertyValue 'sitemap.json' -Force
        $changed = $true
    }

    if ($changed) {
        $text = ConvertTo-JsonText $app 100
        [System.IO.File]::WriteAllText($appJsonPath, $text, (New-Object System.Text.UTF8Encoding($false)))
    }

    $r.Ok = $true
    return $r
}

# ---------------------------------------------------------------- 4. usingComponents 路径修复

function Test-ComponentTarget {
    param([string]$BasePath)
    foreach ($ext in @('.json', '.js', '.wxml')) {
        if (Test-Path -LiteralPath ($BasePath + $ext)) { return $true }
    }
    return $false
}

function Repair-UsingComponents {
    param([string]$Path)
    $fixed = 0
    $rewritten = 0
    $missing = @()
    $files = Get-ChildItem -LiteralPath $Path -Recurse -File -Filter '*.json' -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -notin @('app.json', 'app-config.json', 'project.config.json', 'sitemap.json') }

    foreach ($f in $files) {
        try {
            $raw = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::UTF8)
            $obj = $raw | ConvertFrom-Json
        } catch { continue }

        if (-not ($obj.PSObject.Properties.Name -contains 'usingComponents')) { continue }
        $uc = $obj.usingComponents
        if ($null -eq $uc) { continue }

        $dir = Split-Path -Parent $f.FullName
        $changed = $false

        foreach ($prop in @($uc.PSObject.Properties)) {
            $val = [string]$prop.Value
            if (-not $val) { continue }
            if ($val.StartsWith('plugin://') -or $val.StartsWith('weui-miniprogram')) { continue }

            $isAbs = $val.StartsWith('/')
            $relBase = Join-Path $dir (($val.TrimStart('/')) -replace '/', '\')
            $rootBase = Join-Path $Path (($val.TrimStart('/')) -replace '/', '\')

            if ($isAbs) {
                # 已经是根目录绝对路径，只校验
                if (-not (Test-ComponentTarget $rootBase)) {
                    $missing += [pscustomobject]@{
                        File = (Get-RelativePath $Path $f.FullName); Component = $prop.Name; Path = $val
                    }
                }
                continue
            }

            if (Test-ComponentTarget $relBase) { continue }   # 相对路径本来就对

            if (Test-ComponentTarget $rootBase) {
                # wedecode 把根目录相对路径的 '/' 丢了，补回去
                $uc.($prop.Name) = '/' + $val
                $changed = $true
                $rewritten++
                continue
            }

            $missing += [pscustomobject]@{
                File = (Get-RelativePath $Path $f.FullName); Component = $prop.Name; Path = $val
            }
        }

        if ($changed) {
            $text = ConvertTo-JsonText $obj 100
            [System.IO.File]::WriteAllText($f.FullName, $text, (New-Object System.Text.UTF8Encoding($false)))
            $fixed++
        }
    }

    return [pscustomobject]@{ Fixed = $fixed; Rewritten = $rewritten; Missing = $missing }
}

# ---------------------------------------------------------------- 5. 空壳页面识别

function Repair-EmptyShell {
    param([string]$Path)

    $appJsonPath = Join-Path $Path 'app.json'
    if (-not (Test-Path -LiteralPath $appJsonPath)) { return @() }
    try { $app = (Get-Content -LiteralPath $appJsonPath -Raw -Encoding UTF8) | ConvertFrom-Json } catch { return @() }

    $pages = @()
    if ($app.pages) { $pages += @($app.pages) }
    if ($app.subPackages) {
        foreach ($s in @($app.subPackages)) {
            if ($s.root -and $s.pages) {
                foreach ($p in @($s.pages)) { $pages += (($s.root.Trim('/')) + '/' + $p) }
            }
        }
    }

    $shells = @()
    foreach ($p in $pages) {
        $js = Join-Path $Path (($p -replace '/', '\') + '.js')
        if (-not (Test-Path -LiteralPath $js)) {
            $shells += [pscustomobject]@{ Page = $p; Reason = '缺少 .js 文件' }
            continue
        }
        try {
            $code = [System.IO.File]::ReadAllText($js, [System.Text.Encoding]::UTF8)
        } catch { continue }
        $trim = $code.Trim()
        if ($trim -match '^Page\s*\(\s*\{\s*\}\s*\)\s*;?$' -or $trim -match '^Component\s*\(\s*\{\s*\}\s*\)\s*;?$') {
            $shells += [pscustomobject]@{ Page = $p; Reason = '默认空模板（疑似缺失分包）' }
        }
    }
    return $shells
}

# ---------------------------------------------------------------- 6. 骨架补全

function Repair-Skeleton {
    param([string]$Path, [string]$AppId)

    $created = @()

    $appJs = Join-Path $Path 'app.js'
    if (-not (Test-Path -LiteralPath $appJs)) {
        [System.IO.File]::WriteAllText($appJs, "App({`r`n  onLaunch() {},`r`n  globalData: {}`r`n})`r`n", (New-Object System.Text.UTF8Encoding($false)))
        $created += 'app.js'
    }

    $appWxss = Join-Path $Path 'app.wxss'
    if (-not (Test-Path -LiteralPath $appWxss)) {
        [System.IO.File]::WriteAllText($appWxss, "/* 由工具箱补全 */`r`n", (New-Object System.Text.UTF8Encoding($false)))
        $created += 'app.wxss'
    }

    $sitemap = Join-Path $Path 'sitemap.json'
    if (-not (Test-Path -LiteralPath $sitemap)) {
        $obj = [ordered]@{ desc = '由微信小程序逆向分析工具箱生成'; rules = @([ordered]@{ action = 'allow'; page = '*' }) }
        [System.IO.File]::WriteAllText($sitemap, (ConvertTo-JsonText $obj 10), (New-Object System.Text.UTF8Encoding($false)))
        $created += 'sitemap.json'
    }

    $pc = Join-Path $Path 'project.config.json'
    $validId = if ($AppId -match '^wx[0-9a-fA-F]{16}$') { $AppId } else { 'touristappid' }

    if (-not (Test-Path -LiteralPath $pc)) {
        $cfg = [ordered]@{
            appid             = $validId
            projectname       = $validId
            compileType       = 'miniprogram'
            libVersion        = 'latest'
            miniprogramRoot   = './'
            setting           = [ordered]@{
                urlCheck             = $false
                es6                  = $true
                enhance              = $true
                postcss              = $true
                minified             = $false
                minifyWXSS           = $false
                minifyWXML           = $false
                showShadowRootInWxmlPanel = $true
                packNpmManually      = $false
                ignoreUploadUnusedFiles = $true
            }
            condition         = @{}
        }
        [System.IO.File]::WriteAllText($pc, (ConvertTo-JsonText $cfg 10), (New-Object System.Text.UTF8Encoding($false)))
        $created += 'project.config.json'
    } else {
        # wedecode 生成的 project.config.json 常常缺 appid / miniprogramRoot 为空，补齐
        try {
            $pcObj = (Get-Content -LiteralPath $pc -Raw -Encoding UTF8) | ConvertFrom-Json
            $changed = $false
            if (-not ($pcObj.PSObject.Properties.Name -contains 'appid') -or -not $pcObj.appid) {
                $pcObj | Add-Member -NotePropertyName 'appid' -NotePropertyValue $validId -Force
                $changed = $true
            }
            if (-not ($pcObj.PSObject.Properties.Name -contains 'miniprogramRoot') -or -not $pcObj.miniprogramRoot) {
                $pcObj | Add-Member -NotePropertyName 'miniprogramRoot' -NotePropertyValue './' -Force
                $changed = $true
            }
            if (-not ($pcObj.PSObject.Properties.Name -contains 'compileType')) {
                $pcObj | Add-Member -NotePropertyName 'compileType' -NotePropertyValue 'miniprogram' -Force
                $changed = $true
            }
            if ($changed) {
                [System.IO.File]::WriteAllText($pc, (ConvertTo-JsonText $pcObj 20), (New-Object System.Text.UTF8Encoding($false)))
                $created += 'project.config.json(已补全)'
            }
        } catch { }
    }

    return $created
}

# ---------------------------------------------------------------- 主流程

function Invoke-Repair {
    param([string]$Path, [string]$AppId = '')

    Write-Section '混淆修复 / 产物矫正'

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Err ('目录不存在: ' + $Path)
        return $null
    }
    if (-not $AppId) { $AppId = Get-AppIdFromDir $Path }

    $total = (Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue | Measure-Object).Count
    Write-Key '目标目录' $Path
    Write-Key '文件总数' ([string]$total)
    Write-Host ''

    # 1
    Write-Step '[1/7] 编码矫正（BOM / GBK -> UTF-8）...'
    $enc = Repair-Encoding $Path
    if ($enc.Fixed -gt 0) { Write-Ok ('修正 ' + $enc.Fixed + ' 个文件编码') } else { Write-Note '编码无需修正' }

    # 2
    Write-Step '[2/7] JSON 修复（注释 / 尾逗号 / 引号）...'
    $js = Repair-JsonFiles $Path
    if ($js.Fixed -gt 0) { Write-Ok ('修复 ' + $js.Fixed + ' 个损坏 JSON') } else { Write-Note 'JSON 全部合法' }
    if ($js.Broken.Count -gt 0) { Write-Warn ($js.Broken.Count.ToString() + ' 个 JSON 无法自动修复，已记录') }

    # 3
    Write-Step '[3/7] app.json 矫正（页面去重 / 分包规范化）...'
    $app = Repair-AppJson $Path
    if ($app.Ok) {
        if ($app.Deduped -gt 0) { Write-Ok ('去除 ' + $app.Deduped + ' 个重复页面') }
        Write-Ok ('分包数: ' + $app.SubPackages)
        if ($app.MissingSubs.Count -gt 0) {
            Write-Warn ('缺失分包目录 ' + $app.MissingSubs.Count + ' 个: ' + ($app.MissingSubs -join ', '))
            Write-Note '这些分包需要重新抓包补齐，否则对应页面为空模板'
        }
    } else {
        Write-Err ('app.json 处理失败: ' + $app.Message)
    }

    # 4
    Write-Step '[4/7] usingComponents 路径修复...'
    $uc = Repair-UsingComponents $Path
    if ($uc.Rewritten -gt 0) {
        Write-Ok ('补回根目录前缀 ' + $uc.Rewritten + ' 处（涉及 ' + $uc.Fixed + ' 个配置文件）')
        Write-Note 'wedecode 会丢掉组件路径开头的 /，已统一改写为 /components/... 绝对路径'
    } else {
        Write-Note '组件路径无需修正'
    }
    if ($uc.Missing.Count -gt 0) { Write-Warn ($uc.Missing.Count.ToString() + ' 个组件引用找不到目标（多为缺失分包）') }

    # 5
    Write-Step '[5/7] 空壳页面识别...'
    $shells = Repair-EmptyShell $Path
    if ($shells.Count -gt 0) {
        Write-Warn ('发现 ' + $shells.Count + ' 个空壳页面（多为缺失分包导致）')
    } else {
        Write-Ok '未发现空壳页面'
    }

    # 6
    Write-Step '[6/7] 骨架补全（app.js / sitemap / project.config.json）...'
    $created = Repair-Skeleton $Path $AppId
    if ($created.Count -gt 0) { Write-Ok ('补全: ' + ($created -join ', ')) } else { Write-Note '骨架完整' }

    # 7
    Write-Step '[7/7] 生成修复报告...'
    $reportPath = Join-Path $Path '修复报告.md'
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine('# 微信小程序反编译修复报告')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('- 生成时间：' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    [void]$md.AppendLine('- 目标目录：`' + $Path + '`')
    [void]$md.AppendLine('- AppID：`' + $AppId + '`')
    [void]$md.AppendLine('- 文件总数：' + $total)
    [void]$md.AppendLine('- 工具：微信小程序逆向分析工具箱 v' + $script:Version + '　作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## 修复统计')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 项目 | 结果 |')
    [void]$md.AppendLine('| --- | --- |')
    [void]$md.AppendLine('| 编码修正 | ' + $enc.Fixed + ' 个文件 |')
    [void]$md.AppendLine('| JSON 修复 | ' + $js.Fixed + ' 个 / 失败 ' + $js.Broken.Count + ' 个 |')
    [void]$md.AppendLine('| 页面去重 | ' + $app.Deduped + ' 个 |')
    [void]$md.AppendLine('| 分包数量 | ' + $app.SubPackages + ' 个 |')
    [void]$md.AppendLine('| 组件路径修正 | ' + $uc.Rewritten + ' 处 / ' + $uc.Fixed + ' 个文件 |')
    [void]$md.AppendLine('| 空壳页面 | ' + $shells.Count + ' 个 |')
    [void]$md.AppendLine('| 骨架补全 | ' + $(if ($created.Count) { $created -join ', ' } else { '无需补全' }) + ' |')
    [void]$md.AppendLine('')

    if ($app.MissingSubs.Count -gt 0) {
        [void]$md.AppendLine('## 缺失分包（需重新抓包补齐）')
        [void]$md.AppendLine('')
        foreach ($m in $app.MissingSubs) { [void]$md.AppendLine('- `' + $m + '`') }
        [void]$md.AppendLine('')
    }
    if ($shells.Count -gt 0) {
        [void]$md.AppendLine('## 空壳页面清单')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 页面 | 原因 |')
        [void]$md.AppendLine('| --- | --- |')
        foreach ($s in $shells) { [void]$md.AppendLine('| `' + $s.Page + '` | ' + $s.Reason + ' |') }
        [void]$md.AppendLine('')
    }
    if ($uc.Missing.Count -gt 0) {
        [void]$md.AppendLine('## 找不到目标的组件引用')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 配置文件 | 组件名 | 引用路径 |')
        [void]$md.AppendLine('| --- | --- | --- |')
        foreach ($m in $uc.Missing) { [void]$md.AppendLine('| `' + $m.File + '` | ' + $m.Component + ' | `' + $m.Path + '` |') }
        [void]$md.AppendLine('')
    }
    if ($js.Broken.Count -gt 0) {
        [void]$md.AppendLine('## 无法自动修复的 JSON')
        [void]$md.AppendLine('')
        foreach ($b in $js.Broken) { [void]$md.AppendLine('- `' + $b + '`') }
        [void]$md.AppendLine('')
    }
    [void]$md.AppendLine('---')
    [void]$md.AppendLine('作者：' + $script:Author + '　QQ：' + $script:AuthorQQ)

    [System.IO.File]::WriteAllText($reportPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))
    Write-Ok ('修复报告: ' + $reportPath)

    Write-Log ('repair done: enc=' + $enc.Fixed + ' json=' + $js.Fixed + ' shells=' + $shells.Count)

    Write-Host ''
    Write-Ok '混淆修复完成'

    return [pscustomobject]@{
        Encoding   = $enc
        Json       = $js
        AppJson    = $app
        Components = $uc
        Shells     = $shells
        Created    = $created
        ReportPath = $reportPath
    }
}

function Repair-ExistingInteractive {
    Write-Section '混淆修复（对已有产物）'

    $cfg = Get-Config
    $default = ''
    if ($cfg.lastOutput -and (Test-Path -LiteralPath $cfg.lastOutput)) { $default = $cfg.lastOutput }

    Write-Host '   最近一次产物：' -ForegroundColor Cyan
    if ($default) { Write-Note $default } else { Write-Note '（无记录）' }
    Write-Host ''
    Write-Host '     [1] 修复最近一次产物'
    Write-Host '     [2] 手动指定目录'
    Write-Host '     [0] 返回'
    $c = Read-Text '请选择' $(if ($default) { '1' } else { '2' })

    $target = ''
    if ($c -eq '1') {
        if (-not $default) { Write-Err '没有可用的最近产物记录'; return }
        $target = $default
    } elseif ($c -eq '2') {
        $p = Read-Text '请输入反编译产物目录'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '目录不存在'; return }
        $target = (Resolve-Path -LiteralPath $p).Path
    } else { return }

    Invoke-Repair -Path $target | Out-Null
    Write-Host ''
    if (Confirm-Yes '打开产物目录？') { Open-Folder $target }
}
