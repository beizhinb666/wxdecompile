<#
  微信小程序逆向分析工具箱 —— 微信路径探测 / 小程序包扫描
  作者：北执    QQ：3598620439
#>

# ---------------------------------------------------------------- 微信安装位置

function Find-WeChatInstall {
    $result = [pscustomobject]@{
        Exe      = ''
        Dir      = ''
        Version  = ''
        DataRoot = ''
        Kind     = ''
    }

    $candidates = @(
        (Join-Path $env:ProgramFiles 'Tencent\Weixin\Weixin.exe'),
        (Join-Path $env:ProgramFiles 'Tencent\WeChat\WeChat.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Tencent\WeChat\WeChat.exe'),
        (Join-Path $env:LOCALAPPDATA 'Tencent\Weixin\Weixin.exe'),
        (Join-Path $env:LOCALAPPDATA 'Tencent\WeChat\WeChat.exe')
    )

    # 注册表补充探测
    $regKeys = @(
        'HKLM:\SOFTWARE\Tencent\Weixin',
        'HKLM:\SOFTWARE\Tencent\WeChat',
        'HKLM:\SOFTWARE\WOW6432Node\Tencent\WeChat',
        'HKCU:\Software\Tencent\Weixin',
        'HKCU:\Software\Tencent\WeChat'
    )
    foreach ($k in $regKeys) {
        try {
            if (Test-Path $k) {
                $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
                foreach ($prop in @('InstallPath', 'InstallDir', 'Path')) {
                    if ($p.$prop) {
                        $exe = Join-Path $p.$prop 'Weixin.exe'
                        if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $p.$prop 'WeChat.exe' }
                        if (Test-Path -LiteralPath $exe) { $candidates += $exe }
                    }
                }
            }
        } catch { }
    }

    # 运行中的进程
    try {
        foreach ($proc in @('Weixin', 'WeChat', 'WeChatAppEx')) {
            $p = Get-Process -Name $proc -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($p -and $p.Path) { $candidates += $p.Path }
        }
    } catch { }

    $exe = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if ($exe) {
        $result.Exe = (Resolve-Path -LiteralPath $exe).Path
        $result.Dir = Split-Path -Parent $result.Exe
        try {
            $vi = (Get-Item -LiteralPath $result.Exe).VersionInfo
            $result.Version = if ($vi.FileVersion) { $vi.FileVersion } else { $vi.ProductVersion }
        } catch { }
        if ($result.Exe -match 'Weixin\.exe$') { $result.Kind = '微信 4.x' } else { $result.Kind = '微信 3.x' }
    }

    # 数据目录
    foreach ($d in @(
        (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'xwechat_files'),
        (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WeChat Files')
    )) {
        if (Test-Path -LiteralPath $d) { $result.DataRoot = $d; break }
    }

    return $result
}

# ---------------------------------------------------------------- 小程序缓存根目录

function Find-AppletRoots {
    $roots = @()
    $cfg = Get-Config

    # 微信 4.x：%APPDATA%\Tencent\xwechat\radium\users\<hash>\applet\packages
    $radiumUsers = Join-Path $env:APPDATA 'Tencent\xwechat\radium\users'
    if (Test-Path -LiteralPath $radiumUsers) {
        Get-ChildItem -LiteralPath $radiumUsers -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Join-Path $_.FullName 'applet\packages'
            if (Test-Path -LiteralPath $p) { $roots += $p }
            $p2 = Join-Path $_.FullName 'applet'
            if ((Test-Path -LiteralPath $p2) -and -not (Test-Path -LiteralPath $p)) { $roots += $p2 }
        }
    }

    # 微信 4.x 其他可能位置
    foreach ($p in @(
        (Join-Path $env:APPDATA 'Tencent\xwechat\radium\Applet\packages'),
        (Join-Path $env:APPDATA 'Tencent\xwechat\radium\applet\packages'),
        (Join-Path $env:APPDATA 'Tencent\WeChat\XPlugin\Plugins\RadiumWMPF')
    )) {
        if (Test-Path -LiteralPath $p) { $roots += $p }
    }

    # 微信 3.x：Documents\WeChat Files\Applet
    foreach ($base in @(
        (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WeChat Files'),
        (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'xwechat_files')
    )) {
        if (Test-Path -LiteralPath $base) {
            Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $p = Join-Path $_.FullName 'Applet'
                if (Test-Path -LiteralPath $p) { $roots += $p }
            }
        }
    }

    # 用户自定义目录
    if ($cfg.customPackDir -and (Test-Path -LiteralPath $cfg.customPackDir)) {
        $roots = @($cfg.customPackDir) + $roots
    }
    if ($cfg.appletRoots) {
        foreach ($p in $cfg.appletRoots) {
            if ($p -and (Test-Path -LiteralPath $p)) { $roots = @($p) + $roots }
        }
    }

    return ($roots | Select-Object -Unique)
}

# ---------------------------------------------------------------- 包扫描

function Test-EncryptedWxapkg {
    param([string]$Path)
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        $buf = New-Object byte[] 6
        $n = $fs.Read($buf, 0, 6)
        $fs.Close()
        if ($n -lt 6) { return $false }
        $magic = [System.Text.Encoding]::ASCII.GetString($buf)
        return ($magic -eq 'V1MMWX')
    } catch {
        return $false
    }
}

function Get-AppletPackages {
    param([string[]]$Roots)

    if (-not $Roots) { $Roots = Find-AppletRoots }
    $list = New-Object System.Collections.ArrayList

    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }

        # 情况 A：root 下直接是 appid 目录（packages / Applet）
        $appDirs = Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -like 'wx*' }

        # 情况 B：root 下直接是 wxapkg 文件（用户手工放的目录）
        $loose = Get-ChildItem -LiteralPath $root -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue
        if ($loose -and $loose.Count -gt 0) {
            $appId = if ($root -match '(wx[0-9a-f]{16})') { $Matches[1] } else { Split-Path -Leaf $root }
            $files = @($loose)
            $enc = $false
            foreach ($f in $files) { if (Test-EncryptedWxapkg $f.FullName) { $enc = $true; break } }
            $hasMain = @($files | Where-Object { $_.Name -eq '__APP__.wxapkg' }).Count -gt 0
            [void]$list.Add([pscustomobject]@{
                AppId     = $appId
                Version   = 'loose'
                Dir       = $root
                FileCount = $files.Count
                Size      = ($files | Measure-Object Length -Sum).Sum
                Encrypted = $enc
                HasMain   = $hasMain
                LastWrite = ($files | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
                Root      = $root
            })
        }

        foreach ($appDir in $appDirs) {
            $verDirs = Get-ChildItem -LiteralPath $appDir.FullName -Directory -ErrorAction SilentlyContinue
            $targets = New-Object System.Collections.ArrayList

            foreach ($vd in $verDirs) {
                $files = Get-ChildItem -LiteralPath $vd.FullName -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue
                if ($files -and $files.Count -gt 0) { [void]$targets.Add([pscustomobject]@{ Dir = $vd.FullName; Files = @($files); Ver = $vd.Name }) }
            }
            # appid 目录下直接放 wxapkg（无版本子目录）
            $direct = Get-ChildItem -LiteralPath $appDir.FullName -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue
            if ($direct -and $direct.Count -gt 0) { [void]$targets.Add([pscustomobject]@{ Dir = $appDir.FullName; Files = @($direct); Ver = '-' }) }

            foreach ($t in $targets) {
                $enc = $false
                foreach ($f in $t.Files) { if (Test-EncryptedWxapkg $f.FullName) { $enc = $true; break } }
                $hasMain = @($t.Files | Where-Object { $_.Name -eq '__APP__.wxapkg' }).Count -gt 0
                [void]$list.Add([pscustomobject]@{
                    AppId     = $appDir.Name
                    Version   = $t.Ver
                    Dir       = $t.Dir
                    FileCount = $t.Files.Count
                    Size      = ($t.Files | Measure-Object Length -Sum).Sum
                    Encrypted = $enc
                    HasMain   = $hasMain
                    LastWrite = ($t.Files | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
                    Root      = $root
                })
            }
        }
    }

    return @($list | Sort-Object LastWrite -Descending)
}

function Show-PackageList {
    param($Packages)

    # 只有一个包时，PowerShell 会把数组展开成单个对象，此时 .Count 为 $null
    $Packages = @($Packages)

    if ($Packages.Count -eq 0) {
        Write-Warn '没有扫描到任何小程序包。'
        Write-Note '请先在微信里打开一次目标小程序，然后回到这里重新扫描。'
        Write-Note '也可以把 .wxapkg 文件放进 work 目录，或使用菜单 [2] 指定自定义目录。'
        return $false
    }

    Write-Host ''
    Write-Host ('   ' + (Pad-Display '序号' 5) + (Pad-Display 'AppID' 21) + (Pad-Display '版本' 8) + (Pad-Display '包数' 5) + (Pad-Display '大小' 10) + (Pad-Display '状态' 12) + '更新时间') -ForegroundColor DarkCyan
    Write-Host ('   ' + ('-' * 76)) -ForegroundColor DarkGray

    $i = 0
    foreach ($p in $Packages) {
        $i++
        $state = @()
        if ($p.Encrypted) { $state += '加密' }
        if ($p.HasMain) { $state += '主包' } else { $state += '分包' }
        $color = if ($p.HasMain) { 'White' } else { 'DarkGray' }
        $row = '   ' + (Pad-Display ([string]$i) 5) + (Pad-Display $p.AppId 21) + (Pad-Display $p.Version 8) +
               (Pad-Display ([string]$p.FileCount) 5) + (Pad-Display (Format-Size $p.Size) 10) +
               (Pad-Display ($state -join '/') 12) + $p.LastWrite.ToString('MM-dd HH:mm')
        Write-Host $row -ForegroundColor $color
    }
    Write-Host ''
    Write-Note ('共 ' + $Packages.Count + ' 个包，按更新时间倒序。带「主包」标记的可以直接完整反编译。')
    return $true
}

function Select-Package {
    param($Packages)

    # 关键：强制转成数组。单个 PSCustomObject 的 .Count 是 $null，
    # 会让 Read-Number 的上限变成 0，出现「请输入 0 ~ 0 之间的数字」。
    $Packages = @($Packages)

    if (-not (Show-PackageList $Packages)) { return $null }

    while ($true) {
        $n = Read-Number ('请输入序号（1-' + $Packages.Count + '），输入 0 返回') 0 $Packages.Count 0
        if ($n -eq 0) { return $null }
        if ($n -ge 1 -and $n -le $Packages.Count) {
            return $Packages[$n - 1]
        }
    }
}

# ---------------------------------------------------------------- 路径设置交互

function Set-WeChatPathInteractive {
    Write-Section '选择微信安装路径 / 小程序缓存目录'

    $wx = Find-WeChatInstall
    $roots = Find-AppletRoots

    Write-Host '   [自动探测结果]' -ForegroundColor Cyan
    if ($wx.Exe) {
        Write-Key '微信安装路径' $wx.Exe
        Write-Key '客户端类型' ($wx.Kind + '  ' + $wx.Version)
        Write-Key '数据目录' $wx.DataRoot
    } else {
        Write-Warn '未自动探测到微信安装路径'
    }

    if ($roots.Count -gt 0) {
        Write-Key '小程序缓存目录' ($roots.Count.ToString() + ' 个')
        $i = 0
        foreach ($r in $roots) { $i++; Write-Host ('                        [' + $i + '] ' + $r) -ForegroundColor DarkGray }
    } else {
        Write-Warn '未自动探测到小程序缓存目录'
    }

    Write-Host ''
    Write-Host '   操作选项：' -ForegroundColor Cyan
    Write-Host '     [1] 采用自动探测结果并保存'
    Write-Host '     [2] 手动指定微信安装目录'
    Write-Host '     [3] 手动指定小程序包目录（自定义 wxapkg 所在目录）'
    Write-Host '     [4] 全部手动指定'
    Write-Host '     [0] 返回'
    Write-Host ''

    $choice = Read-Text '请选择'
    $cfg = Get-Config

    switch ($choice) {
        '1' {
            $cfg['wechatExe'] = $wx.Exe
            $cfg['wechatInstall'] = $wx.Dir
            $cfg['appletRoots'] = @($roots)
            Save-Config $cfg | Out-Null
            Write-Ok '已保存自动探测结果到 config.json'
        }
        '2' {
            $p = Read-Text '请输入微信安装目录（含 Weixin.exe 或 WeChat.exe）'
            if ($p -and (Test-Path -LiteralPath $p)) {
                $exe = @('Weixin.exe', 'WeChat.exe') | ForEach-Object { Join-Path $p $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if ($exe) {
                    $cfg['wechatExe'] = (Resolve-Path -LiteralPath $exe).Path
                    $cfg['wechatInstall'] = (Resolve-Path -LiteralPath $p).Path
                    Save-Config $cfg | Out-Null
                    Write-Ok ('已保存: ' + $cfg['wechatExe'])
                } else {
                    Write-Err '该目录下没有 Weixin.exe / WeChat.exe'
                }
            } else {
                Write-Err '目录不存在'
            }
        }
        '3' {
            $p = Read-Text '请输入小程序包所在目录（wxapkg 文件或其上级目录）'
            if ($p -and (Test-Path -LiteralPath $p)) {
                $cfg['customPackDir'] = (Resolve-Path -LiteralPath $p).Path
                Save-Config $cfg | Out-Null
                Write-Ok ('已保存自定义包目录: ' + $cfg['customPackDir'])
            } else {
                Write-Err '目录不存在'
            }
        }
        '4' {
            $p1 = Read-Text '微信安装目录'
            if ($p1 -and (Test-Path -LiteralPath $p1)) {
                $exe = @('Weixin.exe', 'WeChat.exe') | ForEach-Object { Join-Path $p1 $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if ($exe) { $cfg['wechatExe'] = (Resolve-Path -LiteralPath $exe).Path; $cfg['wechatInstall'] = (Resolve-Path -LiteralPath $p1).Path }
            }
            $p2 = Read-Text '小程序包目录'
            if ($p2 -and (Test-Path -LiteralPath $p2)) { $cfg['customPackDir'] = (Resolve-Path -LiteralPath $p2).Path }
            Save-Config $cfg | Out-Null
            Write-Ok '已保存'
        }
        default { return }
    }

    Write-Host ''
    Write-Step '重新扫描验证...'
    $pkgs = Get-AppletPackages
    if ($pkgs.Count -gt 0) {
        Write-Ok ('扫描到 ' + $pkgs.Count + ' 个可用小程序包')
    } else {
        Write-Warn '仍未扫描到包，请确认微信已登录并打开过小程序'
    }
}
