<#
  微信小程序逆向分析工具箱 —— 运行时安装（从源码部署用）
  作者：北执    QQ：3598620439
  仓库：https://github.com/beizhinb666/wxdecompile/

  作用：补齐 .gitignore 排除的两个二进制部分
        1) runtime/node/node.exe   —— Node 便携运行时
        2) tools/wedecode/         —— 反编译引擎
#>

function Invoke-SetupRuntime {
    Write-Section '安装运行时'

    $nodeVer = 'v22.23.4'
    $nodeExe = Join-Path $script:ToolkitRoot 'runtime\node\node.exe'
    $needNode = -not (Test-Path -LiteralPath $nodeExe)
    $needWedecode = -not (Test-Path -LiteralPath $script:WedecodeJs)

    Write-Key 'Node 运行时' $(if ($needNode) { '缺失，需安装' } else { '已就绪' })
    Write-Key 'wedecode 引擎' $(if ($needWedecode) { '缺失，需安装' } else { '已就绪' })
    Write-Host ''

    if (-not $needNode -and -not $needWedecode) {
        Write-Ok '运行时已完整，无需安装。'
        return
    }

    if (-not (Confirm-Yes '开始下载安装？')) { return }

    $tmpRoot = Join-Path $script:WorkDir ('_setup_' + (Get-Date -Format 'HHmmss'))
    New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null

    try {
        if ($needNode) {
            $urls = @(
                ('https://registry.npmmirror.com/-/binary/node/' + $nodeVer + '/node-' + $nodeVer + '-win-x64.zip'),
                ('https://nodejs.org/dist/' + $nodeVer + '/node-' + $nodeVer + '-win-x64.zip')
            )
            $zip = Join-Path $tmpRoot 'node.zip'
            $downloaded = $false

            foreach ($u in $urls) {
                Write-Step ('下载 ' + $u)
                try {
                    $ProgressPreference = 'SilentlyContinue'
                    Invoke-WebRequest -Uri $u -OutFile $zip -UseBasicParsing -TimeoutSec 600 -ErrorAction Stop
                    if ((Test-Path -LiteralPath $zip) -and (Get-Item -LiteralPath $zip).Length -gt 10MB) {
                        $downloaded = $true
                        break
                    }
                } catch {
                    Write-Warn ('该源失败: ' + $_.Exception.Message)
                }
            }

            if (-not $downloaded) {
                Write-Err 'Node 运行时下载失败，请检查网络或手动放置 runtime\node\node.exe'
                return
            }
            Write-Ok ('下载完成 ' + (Format-Size (Get-Item -LiteralPath $zip).Length))

            Write-Step '解压中...'
            $extract = Join-Path $tmpRoot 'node'
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $extract)

            $inner = Get-ChildItem -LiteralPath $extract -Directory | Select-Object -First 1
            if (-not $inner) { Write-Err '解压结构异常'; return }

            $rtDir = Join-Path $script:ToolkitRoot 'runtime\node'
            if (-not (Test-Path -LiteralPath $rtDir)) { New-Item -ItemType Directory -Path $rtDir -Force | Out-Null }
            Copy-Item -LiteralPath (Join-Path $inner.FullName 'node.exe') -Destination $nodeExe -Force
            Write-Ok ('Node 运行时已就位: ' + (& $nodeExe -v))

            if ($needWedecode) {
                $npmCli = Join-Path $inner.FullName 'node_modules\npm\bin\npm-cli.js'
                if (Test-Path -LiteralPath $npmCli) {
                    Write-Step '安装 wedecode 引擎（约 2-5 分钟）...'
                    $prefix = Join-Path $script:ToolkitRoot 'tools\wedecode'
                    if (-not (Test-Path -LiteralPath $prefix)) { New-Item -ItemType Directory -Path $prefix -Force | Out-Null }
                    & $nodeExe $npmCli install --prefix $prefix wedecode@0.10.6 --no-fund --no-audit --loglevel=error
                } else {
                    Write-Warn '压缩包里没找到 npm，跳过 wedecode 安装'
                    Write-Note '请自行执行: npm install --prefix tools/wedecode wedecode@0.10.6'
                }
            }
        } elseif ($needWedecode) {
            $npmCli = Join-Path $script:ToolkitRoot 'runtime\node\node_modules\npm\bin\npm-cli.js'
            $prefix = Join-Path $script:ToolkitRoot 'tools\wedecode'
            if (-not (Test-Path -LiteralPath $prefix)) { New-Item -ItemType Directory -Path $prefix -Force | Out-Null }
            Write-Step '安装 wedecode 引擎...'
            if (Test-Path -LiteralPath $npmCli) {
                & $nodeExe $npmCli install --prefix $prefix wedecode@0.10.6 --no-fund --no-audit --loglevel=error
            } else {
                & npm install --prefix $prefix wedecode@0.10.6 --no-fund --no-audit
            }
        }

        Write-Host ''
        if (Test-Path -LiteralPath $script:WedecodeJs) {
            Write-Ok '全部就绪，可以双击 启动.cmd 使用了。'
        } else {
            Write-Warn 'wedecode 仍未就绪，请在工具箱里按菜单 [1] 重试。'
        }
    } finally {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
