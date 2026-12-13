<#
  微信小程序逆向分析工具箱 —— 小程序缓存包清理
  作者：北执    QQ：3598620439
  仓库：https://github.com/beizhinb666/wxdecompile/

  设计原则：不做不可逆删除。
    默认把 .wxapkg 移到 work\cache_backup_<时间戳>\ 下（保留原目录结构 + 清单），
    可随时一键还原。只有用户显式选择「永久删除」才会真正删掉。

  能清理的内容：
    · 微信 3.x / 4.x 各账号的小程序包缓存（*.wxapkg）
    · 可选：顺带清空已空的版本目录 / AppID 目录
#>

function Test-WeChatRunning {
    $p = @('Weixin', 'WeChat', 'WeChatAppEx', 'WeChatApp') |
         ForEach-Object { Get-Process -Name $_ -ErrorAction SilentlyContinue } |
         Select-Object -First 1
    return [bool]$p
}

function Get-CacheInventory {
    param([string[]]$Roots)

    if (-not $Roots) { $Roots = Find-AppletRoots }
    $list = New-Object System.Collections.ArrayList

    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $appDirs = Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -like 'wx*' }
        foreach ($appDir in $appDirs) {
            $files = @(Get-ChildItem -LiteralPath $appDir.FullName -Recurse -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue)
            if ($files.Count -eq 0) { continue }
            # 只探测第一个包的魔数，判断是否需要 V1MMWX 解密
            $enc = 0
            foreach ($f in $files) { if (Test-EncryptedWxapkg $f.FullName) { $enc++ } }
            [void]$list.Add([pscustomobject]@{
                AppId     = $appDir.Name
                Root      = $root
                Dir       = $appDir.FullName
                FileCount = $files.Count
                Size      = ($files | Measure-Object Length -Sum).Sum
                Encrypted = $enc
                LastWrite = ($files | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
                Files     = $files
            })
        }
    }
    return @($list | Sort-Object Size -Descending)
}

function Show-CacheInventory {
    param($Items)

    if (-not $Items -or @($Items).Count -eq 0) {
        Write-Warn '没有扫描到任何小程序缓存包。'
        return $false
    }

    $totalSize = ($Items | Measure-Object Size -Sum).Sum
    $totalFiles = ($Items | Measure-Object FileCount -Sum).Sum
    $totalEnc = ($Items | Measure-Object Encrypted -Sum).Sum

    Write-Host ''
    Write-Host ('   ' + (Pad-Display '序号' 5) + (Pad-Display 'AppID' 20) + (Pad-Display '包数' 5) +
                (Pad-Display '体积' 11) + (Pad-Display '加密' 8) + '最后使用') -ForegroundColor DarkCyan
    Write-Host ('   ' + ('-' * 64)) -ForegroundColor DarkGray

    $i = 0
    foreach ($it in $Items) {
        $i++
        $encTxt = if ($it.Encrypted -eq 0) { '明文' } elseif ($it.Encrypted -eq $it.FileCount) { '全加密' } else { '混合' }
        Write-Host ('   ' + (Pad-Display ([string]$i) 5) + (Pad-Display $it.AppId 20) + (Pad-Display ([string]$it.FileCount) 5) +
                    (Pad-Display (Format-Size $it.Size) 11) + (Pad-Display $encTxt 8) + $it.LastWrite.ToString('MM-dd HH:mm')) -ForegroundColor Gray
    }

    Write-Host ''
    Write-Host ('   合计：' + @($Items).Count + ' 个小程序，' + $totalFiles + ' 个包文件，占用 ' + (Format-Size $totalSize)) -ForegroundColor Cyan
    if ($totalEnc -gt 0) {
        Write-Host ('         其中 ' + $totalEnc + ' 个为 V1MMWX 加密包（反编译前会自动解密还原）') -ForegroundColor DarkYellow
    }

    $roots = @($Items | Select-Object -ExpandProperty Root -Unique)
    Write-Host ''
    Write-Host '   缓存目录：' -ForegroundColor DarkCyan
    foreach ($r in $roots) { Write-Host ('     · ' + $r) -ForegroundColor DarkGray }
    return $true
}

# ---------------------------------------------------------------- 执行清理

function Invoke-CacheClean {
    param(
        $Items,
        [switch]$Permanent,
        [switch]$RemoveEmptyDirs
    )

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $backupRoot = Join-Path $script:WorkDir ('cache_backup_' + $stamp)
    $manifest = New-Object System.Collections.ArrayList

    $moved = 0
    $movedBytes = 0
    $failed = 0

    foreach ($it in $Items) {
        foreach ($f in $it.Files) {
            try {
                if ($Permanent) {
                    Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
                    $moved++
                    $movedBytes += $f.Length
                } else {
                    # 按原结构备份：<backup>\<AppID>\<相对路径>
                    $rel = $f.FullName.Substring($it.Dir.Length).TrimStart('\')
                    $dest = Join-Path (Join-Path $backupRoot $it.AppId) $rel
                    $destDir = Split-Path -Parent $dest
                    if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
                    Move-Item -LiteralPath $f.FullName -Destination $dest -Force -ErrorAction Stop
                    [void]$manifest.Add([pscustomobject]@{
                        original = $f.FullName
                        backup   = $dest
                        size     = $f.Length
                    })
                    $moved++
                    $movedBytes += $f.Length
                }
            } catch {
                $failed++
                Write-Log ('cache clean failed: ' + $f.FullName + ' ' + $_.Exception.Message) 'WARN'
            }
        }
    }

    # 清理空目录（只删确实变空的）
    $removedDirs = 0
    if ($RemoveEmptyDirs) {
        foreach ($it in $Items) {
            if (-not (Test-Path -LiteralPath $it.Dir)) { continue }
            Get-ChildItem -LiteralPath $it.Dir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                if ((Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0) {
                    try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $removedDirs++ } catch { }
                }
            }
            if ((Get-ChildItem -LiteralPath $it.Dir -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0) {
                try { Remove-Item -LiteralPath $it.Dir -Force -ErrorAction Stop; $removedDirs++ } catch { }
            }
        }
    }

    if (-not $Permanent -and $manifest.Count -gt 0) {
        $mfPath = Join-Path $backupRoot '_manifest.json'
        $obj = [ordered]@{
            createdAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
            count     = $manifest.Count
            bytes     = $movedBytes
            items     = @($manifest)
        }
        [System.IO.File]::WriteAllText($mfPath, (ConvertTo-JsonText $obj 10), (New-Object System.Text.UTF8Encoding($false)))
    }

    return [pscustomobject]@{
        Moved       = $moved
        Bytes       = $movedBytes
        Failed      = $failed
        RemovedDirs = $removedDirs
        BackupRoot  = if ($Permanent) { '' } else { $backupRoot }
        Permanent   = [bool]$Permanent
    }
}

# ---------------------------------------------------------------- 备份还原

function Get-CacheBackups {
    if (-not (Test-Path -LiteralPath $script:WorkDir)) { return @() }
    return @(Get-ChildItem -LiteralPath $script:WorkDir -Directory -Filter 'cache_backup_*' -ErrorAction SilentlyContinue |
             Sort-Object LastWriteTime -Descending)
}

function Restore-CacheBackup {
    param([int]$Index = 0)      # Index > 0 时跳过交互，直接还原第 N 个备份

    Write-Section '还原缓存包备份'

    $backups = Get-CacheBackups
    if ($backups.Count -eq 0) {
        Write-Warn '没有可还原的备份'
        return $false
    }

    $i = 0
    foreach ($b in $backups) {
        $i++
        $mf = Join-Path $b.FullName '_manifest.json'
        $cnt = 0
        $bytes = 0
        if (Test-Path -LiteralPath $mf) {
            try {
                $o = (Get-Content -LiteralPath $mf -Raw -Encoding UTF8) | ConvertFrom-Json
                $cnt = [int]$o.count
                $bytes = [long]$o.bytes
            } catch { }
        }
        Write-Host ('   [' + $i + '] ' + (Pad-Display $b.Name 34) + (Pad-Display ([string]$cnt + ' 个文件') 12) + (Format-Size $bytes)) -ForegroundColor Gray
    }
    Write-Host ''

    if ($Index -gt 0) {
        $n = $Index
        if ($n -gt $backups.Count) { Write-Err '备份序号超出范围'; return $false }
    } else {
        $n = Read-Number ('请选择要还原的备份（1-' + $backups.Count + '），0 返回') 0 $backups.Count 0
    }
    if ($n -eq 0) { return $false }

    $target = $backups[$n - 1]
    $mf = Join-Path $target.FullName '_manifest.json'
    if (-not (Test-Path -LiteralPath $mf)) { Write-Err '该备份缺少清单文件，无法自动还原'; return $false }

    try {
        $o = (Get-Content -LiteralPath $mf -Raw -Encoding UTF8) | ConvertFrom-Json
    } catch {
        Write-Err '清单解析失败'
        return $false
    }

    $ok = 0
    $fail = 0
    foreach ($it in $o.items) {
        try {
            $dir = Split-Path -Parent $it.original
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            Move-Item -LiteralPath $it.backup -Destination $it.original -Force -ErrorAction Stop
            $ok++
        } catch {
            $fail++
        }
    }

    Write-Ok ('还原完成：成功 ' + $ok + ' 个，失败 ' + $fail + ' 个')
    if ($fail -eq 0) {
        try { Remove-Item -LiteralPath $target.FullName -Recurse -Force } catch { }
        Write-Note '备份目录已自动清理'
    }
    return ($fail -eq 0)
}

# ---------------------------------------------------------------- 交互入口

function Invoke-CacheCleanInteractive {
    Write-Section '一键清理小程序缓存包'

    Write-Host '   说明：清理的是微信本地缓存的 *.wxapkg 包文件。' -ForegroundColor Cyan
    Write-Host '         清理后下次在微信里打开对应小程序会重新下载，不影响微信正常使用。' -ForegroundColor DarkGray
    Write-Host ''

    if (Test-WeChatRunning) {
        Write-Warn '检测到微信正在运行。缓存文件可能被占用，建议先退出微信再清理。'
        Write-Host ''
        if (-not (Confirm-Yes '仍然继续扫描？' $true)) { return }
    }

    Write-Step '扫描小程序缓存...'
    $items = Get-CacheInventory
    if (-not (Show-CacheInventory $items)) { return }

    Write-Host ''
    Write-Host '   清理范围：' -ForegroundColor Cyan
    Write-Host '     [1] 清理全部小程序缓存'
    Write-Host '     [2] 按序号选择要清理的小程序'
    Write-Host '     [3] 只清理超过 N 天没打开过的'
    Write-Host '     [4] 还原上次备份'
    Write-Host '     [0] 返回'
    Write-Host ''

    $choice = Read-Text '请选择' '1'

    if ($choice -eq '4') { Restore-CacheBackup; return }
    if ($choice -eq '0' -or -not $choice) { return }

    $targets = @()
    if ($choice -eq '1') {
        $targets = @($items)
    } elseif ($choice -eq '2') {
        $picked = New-Object System.Collections.ArrayList
        Write-Note '输入序号，多个用逗号分隔，例如 1,3,5'
        $raw = Read-Text '请输入序号'
        foreach ($tok in ($raw -split '[,，\s]+')) {
            $n = 0
            if ([int]::TryParse($tok, [ref]$n) -and $n -ge 1 -and $n -le @($items).Count) {
                $it = $items[$n - 1]
                if (-not ($picked | Where-Object { $_.AppId -eq $it.AppId -and $_.Dir -eq $it.Dir })) {
                    [void]$picked.Add($it)
                }
            }
        }
        if ($picked.Count -eq 0) { Write-Warn '没有有效选择'; return }
        $targets = @($picked)
    } elseif ($choice -eq '3') {
        $days = Read-Number '请输入天数（清理超过多少天未使用的）' 1 3650 7
        $limit = (Get-Date).AddDays(-$days)
        $targets = @($items | Where-Object { $_.LastWrite -lt $limit })
        if ($targets.Count -eq 0) {
            Write-Ok ('没有超过 ' + $days + ' 天未使用的小程序，无需清理。')
            return
        }
    } else {
        return
    }

    $selFiles = ($targets | Measure-Object FileCount -Sum).Sum
    $selSize = ($targets | Measure-Object Size -Sum).Sum

    Write-Host ''
    Write-Host ('   将清理 ' + @($targets).Count + ' 个小程序，共 ' + $selFiles + ' 个包文件，释放 ' + (Format-Size $selSize)) -ForegroundColor Yellow
    foreach ($t in $targets) { Write-Host ('     · ' + (Pad-Display $t.AppId 22) + (Format-Size $t.Size)) -ForegroundColor DarkGray }
    Write-Host ''

    Write-Host '   清理方式：' -ForegroundColor Cyan
    Write-Host '     [1] 移到备份目录（推荐，可还原）'
    Write-Host '     [2] 永久删除（不可恢复）'
    Write-Host ''
    $mode = Read-Text '请选择' '1'

    $permanent = ($mode -eq '2')

    if ($permanent) {
        Write-Host ''
        Write-Host '   ⚠ 你选择了永久删除，删除后无法还原。' -ForegroundColor Red
        Write-Host '   请输入大写 DELETE 确认：' -ForegroundColor Red -NoNewline
        $confirm = Read-Host
        if ($confirm -ne 'DELETE') { Write-Warn '输入不匹配，已取消'; return }
    } else {
        if (-not (Confirm-Yes ('确认清理这 ' + @($targets).Count + ' 个小程序的缓存包？') $false)) {
            Write-Warn '已取消'
            return
        }
    }

    Write-Host ''
    Write-Step '清理中...'
    $r = Invoke-CacheClean -Items $targets -Permanent:$permanent -RemoveEmptyDirs

    Write-Host ''
    Write-Ok ('已处理 ' + $r.Moved + ' 个包文件，释放 ' + (Format-Size $r.Bytes))
    if ($r.Failed -gt 0) { Write-Warn ($r.Failed.ToString() + ' 个文件处理失败（可能被微信占用）') }
    if ($r.RemovedDirs -gt 0) { Write-Note ('顺带清理 ' + $r.RemovedDirs + ' 个空目录') }
    if ($r.BackupRoot) {
        Write-Key '备份目录' $r.BackupRoot
        Write-Note '想恢复就回到菜单 [H] 选 [4] 还原。'
    }
    Write-Host ''
    Write-Note '提示：回到微信重新打开小程序，它会自动重新下载缓存。'
}
