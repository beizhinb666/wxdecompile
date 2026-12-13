<#
  微信小程序逆向分析工具箱 —— 环境自检
  作者：北执    QQ：3598620439
#>

function Test-Environment {
    $r = [ordered]@{}

    # Node 运行时（工具箱内置）
    if (Test-Path -LiteralPath $script:NodeExe) {
        $ver = & $script:NodeExe -v 2>$null
        $r.Node = [pscustomobject]@{ Ok = $true; Detail = ("内置 " + $ver); Path = $script:NodeExe }
    } else {
        $r.Node = [pscustomobject]@{ Ok = $false; Detail = '缺少 runtime\node\node.exe'; Path = $script:NodeExe }
    }

    # wedecode
    if (Test-Path -LiteralPath $script:WedecodeJs) {
        $pkg = Join-Path $script:ToolkitRoot 'tools\wedecode\node_modules\wedecode\package.json'
        $v = 'unknown'
        if (Test-Path -LiteralPath $pkg) {
            try { $v = (Get-Content -LiteralPath $pkg -Raw -Encoding UTF8 | ConvertFrom-Json).version } catch { }
        }
        $r.Wedecode = [pscustomobject]@{ Ok = $true; Detail = ("v" + $v); Path = $script:WedecodeJs }
    } else {
        $r.Wedecode = [pscustomobject]@{ Ok = $false; Detail = '缺少 tools\wedecode'; Path = $script:WedecodeJs }
    }

    # 老鹰抓包 TraceEagle
    $cfg = Get-Config
    $teCandidates = @()
    if ($cfg.traceEagleDir) { $teCandidates += (Join-Path $cfg.traceEagleDir 'TraceEagle_windows.exe') }
    $teCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\TraceEagle\TraceEagle_windows.exe')
    $teCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\TraceEagle\TraceEagle.exe')
    $te = $teCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($te) {
        $r.TraceEagle = [pscustomobject]@{ Ok = $true; Detail = '已安装'; Path = $te }
    } else {
        $r.TraceEagle = [pscustomobject]@{ Ok = $false; Detail = '未检测到（抓包功能不可用）'; Path = '' }
    }

    # REA
    $reaCandidates = @()
    if ($cfg.reaDir) { $reaCandidates += (Join-Path $cfg.reaDir 'rea.cmd') }
    $reaCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\rea\rea.cmd')
    $rea = $reaCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($rea) {
        $r.REA = [pscustomobject]@{ Ok = $true; Detail = '已安装'; Path = $rea }
    } else {
        $r.REA = [pscustomobject]@{ Ok = $false; Detail = '未检测到（深度分析联动不可用）'; Path = '' }
    }

    # 微信客户端
    $wx = Find-WeChatInstall
    if ($wx.Exe) {
        $r.WeChat = [pscustomobject]@{ Ok = $true; Detail = ('v' + $wx.Version); Path = $wx.Exe }
    } else {
        $r.WeChat = [pscustomobject]@{ Ok = $false; Detail = '未找到微信安装路径'; Path = '' }
    }

    # 小程序包目录
    $roots = Find-AppletRoots
    if ($roots.Count -gt 0) {
        $r.AppletRoots = [pscustomobject]@{ Ok = $true; Detail = ($roots.Count.ToString() + ' 个缓存目录'); Path = ($roots -join '; ') }
    } else {
        $r.AppletRoots = [pscustomobject]@{ Ok = $false; Detail = '未找到小程序缓存目录'; Path = '' }
    }

    # wxapkg 加密还原能力（内置，永远可用）
    $r.Decrypt = [pscustomobject]@{ Ok = $true; Detail = '内置 V1MMWX 解密（PBKDF2-SHA1 + AES-256-CBC + XOR）'; Path = '' }

    # PowerShell 版本
    $r.PowerShell = [pscustomobject]@{ Ok = $true; Detail = ($PSVersionTable.PSVersion.ToString()); Path = '' }

    return $r
}

function Show-Doctor {
    Write-Section '环境自检'
    $env0 = Test-Environment

    $labels = [ordered]@{
        Node       = 'Node 运行时'
        Wedecode   = 'wedecode 反编译引擎'
        Decrypt    = 'wxapkg 加密还原'
        TraceEagle = '老鹰抓包 TraceEagle'
        REA        = 'REA 逆向分析引擎'
        WeChat     = '微信客户端'
        AppletRoots = '小程序缓存目录'
        PowerShell = 'PowerShell'
    }

    foreach ($k in $labels.Keys) {
        $item = $env0[$k]
        $name = $labels[$k]
        if ($item.Ok) {
            Write-Host ('   [OK]  ' + (Pad-Display $name 26) + $item.Detail) -ForegroundColor Green
        } else {
            Write-Host ('   [!!]  ' + (Pad-Display $name 26) + $item.Detail) -ForegroundColor Red
        }
        if ($item.Ok -and $item.Path -and $k -in @('Node', 'Wedecode', 'TraceEagle', 'REA', 'WeChat')) {
            Write-Note $item.Path
        }
    }

    Write-Host ''
    $coreOk = $env0.Node.Ok -and $env0.Wedecode.Ok
    if ($coreOk) {
        Write-Ok '核心反编译链路就绪，可以开始工作。'
    } else {
        Write-Err '核心组件缺失，反编译功能不可用。请运行菜单 [1] 自动修复依赖。'
    }

    if (-not $env0.TraceEagle.Ok) {
        Write-Warn '未装老鹰抓包：菜单 [8] 抓取接口功能不可用（仍可手动导入 HAR 文件）。'
    }
    if (-not $env0.REA.Ok) {
        Write-Warn '未装 REA：菜单 [D] 深度分析联动不可用。'
    }

    return $coreOk
}

function Repair-Environment {
    Write-Section '自动修复依赖'
    $env0 = Test-Environment
    $need = $false

    if (-not $env0.Node.Ok) {
        Write-Warn '缺少内置 Node 运行时，转到自动安装流程...'
        if (Get-Command Invoke-SetupRuntime -ErrorAction SilentlyContinue) {
            Invoke-SetupRuntime
        } else {
            Write-Note '请双击工具箱根目录的「安装运行时.cmd」'
        }
        return $false
    }

    if (-not $env0.Wedecode.Ok) {
        $need = $true
        Write-Step '正在安装 wedecode 反编译引擎（首次约 2-5 分钟）...'
        $prefix = Join-Path $script:ToolkitRoot 'tools\wedecode'
        if (-not (Test-Path -LiteralPath $prefix)) { New-Item -ItemType Directory -Path $prefix -Force | Out-Null }
        $npmCli = Join-Path $script:ToolkitRoot 'runtime\node\node_modules\npm\bin\npm-cli.js'
        if (Test-Path -LiteralPath $npmCli) {
            & $script:NodeExe $npmCli install --prefix $prefix wedecode@0.10.6 --no-fund --no-audit
        } else {
            Write-Warn '未找到内置 npm，尝试使用系统 npm...'
            & npm install --prefix $prefix wedecode@0.10.6 --no-fund --no-audit
        }
        if (Test-Path -LiteralPath $script:WedecodeJs) {
            Write-Ok 'wedecode 安装完成'
        } else {
            Write-Err 'wedecode 安装失败，请检查网络后重试'
            return $false
        }
    }

    if (-not $need) { Write-Ok '依赖完整，无需修复。' }
    return $true
}
