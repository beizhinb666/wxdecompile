<#
  微信小程序逆向分析工具箱 —— wxapkg 加密还原（V1MMWX）
  作者：北执    QQ：3598620439
  仓库：https://github.com/beizhinb666/wxdecompile/

  PC 微信把小程序包加密后，文件头 6 字节固定为 V1MMWX。还原算法：

    1) AES 密钥
         key = PBKDF2-HMAC-SHA1(password = 小程序 AppID,
                                salt     = "saltiest",
                                iterations = 1000,
                                dkLen    = 32) 取前 16 字节
    2) AES 解密
         iv      = "the iv: 16 bytes."（16 字节 ASCII）
         对去掉 6 字节文件头后的 1024 字节做 AES-128-CBC 解密（无填充）
    3) XOR 还原
         取解密结果前 1023 字节作为明文头部
         剩余字节逐字节 XOR，密钥 = AppID 倒数第二个字符的 ASCII 值
    4) 明文校验
         正确还原后的 wxapkg 首字节为 0xBE，随后可完整解析文件索引表

  注意：这里的 AppID 是小程序 ID（wx 开头 18 位），不是登录账号的 wxid。
#>

function Read-U32BE {
    param([byte[]]$Bytes, [int]$Offset)
    $v = [uint32]0
    $v = $v -bor ([uint32]$Bytes[$Offset]     -shl 24)
    $v = $v -bor ([uint32]$Bytes[$Offset + 1] -shl 16)
    $v = $v -bor ([uint32]$Bytes[$Offset + 2] -shl 8)
    $v = $v -bor ([uint32]$Bytes[$Offset + 3])
    return $v
}

function Get-WxapkgMagic {
    param([string]$Path)
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        $buf = New-Object byte[] 6
        $n = $fs.Read($buf, 0, 6)
        $fs.Close()
        if ($n -lt 6) { return '' }
        return [System.Text.Encoding]::ASCII.GetString($buf)
    } catch { return '' }
}

function Test-WxapkgStructure {
    param([string]$Path)

    $r = [pscustomobject]@{ Valid = $false; FileCount = 0; Size = 0; Reason = '' }
    try {
        $b = [System.IO.File]::ReadAllBytes($Path)
    } catch {
        $r.Reason = '读取失败'
        return $r
    }
    $r.Size = $b.Length

    if ($b.Length -lt 18) { $r.Reason = '文件过短'; return $r }
    if ($b[0] -ne 0xBE)  { $r.Reason = ('首字节不是 0xBE，实际 0x{0:X2}' -f $b[0]); return $r }
    if ($b[13] -ne 0xED) { $r.Reason = ('第 13 字节不是 0xED，实际 0x{0:X2}' -f $b[13]); return $r }

    $indexEnd = [long](Read-U32BE $b 5) + 18
    if ($indexEnd -gt $b.Length -or $indexEnd -lt 18) { $r.Reason = '索引区长度异常'; return $r }

    $count = [int](Read-U32BE $b 14)
    if ($count -le 0 -or $count -gt 200000) { $r.Reason = ('文件数异常: ' + $count); return $r }
    $r.FileCount = $count

    $p = 18
    for ($i = 0; $i -lt $count; $i++) {
        if (($p + 4) -gt $b.Length) { $r.Reason = '索引越界(名称长度)'; return $r }
        $nameLen = [int](Read-U32BE $b $p); $p += 4
        if ($nameLen -le 0 -or $nameLen -gt 4096 -or ($p + $nameLen) -gt $b.Length) { $r.Reason = '索引越界(名称)'; return $r }
        $p += $nameLen
        if (($p + 8) -gt $b.Length) { $r.Reason = '索引越界(偏移/长度)'; return $r }
        $off  = [long](Read-U32BE $b $p); $p += 4
        $size = [long](Read-U32BE $b $p); $p += 4
        if (($off + $size) -gt $b.Length) { $r.Reason = '数据区越界'; return $r }
    }

    $r.Valid = $true
    return $r
}

function Invoke-WxapkgDecrypt {
    param(
        [string]$InFile,
        [string]$OutFile,
        [string]$AppId,
        [switch]$KeepOriginalIfPlain
    )

    $res = [pscustomobject]@{ Status = 'fail'; Message = ''; OutFile = ''; FileCount = 0 }

    if (-not (Test-Path -LiteralPath $InFile)) { $res.Message = '文件不存在'; return $res }

    $magic = Get-WxapkgMagic $InFile
    if ($magic -ne 'V1MMWX') {
        # 未加密：直接判定明文
        $st = Test-WxapkgStructure $InFile
        if ($st.Valid) {
            if ($OutFile -and $OutFile -ne $InFile) { Copy-Item -LiteralPath $InFile -Destination $OutFile -Force }
            $res.Status = 'plain'
            $res.OutFile = if ($OutFile) { $OutFile } else { $InFile }
            $res.FileCount = $st.FileCount
            $res.Message = '未加密，可直接使用'
        } else {
            $res.Message = ('不是有效 wxapkg（' + $st.Reason + '）')
        }
        return $res
    }

    if (-not $AppId -or $AppId -notmatch '^wx[0-9a-zA-Z]+$') {
        $res.Message = '需要小程序 AppID（wx 开头）才能解密'
        return $res
    }

    try {
        $bytes = [System.IO.File]::ReadAllBytes($InFile)
        if ($bytes.Length -lt 1030) { $res.Message = '加密文件过短'; return $res }

        $salt = [System.Text.Encoding]::UTF8.GetBytes('saltiest')
        $kdf  = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($AppId, $salt, 1000)
        $key  = $kdf.GetBytes(32)
        $kdf.Dispose()

        $iv = [System.Text.Encoding]::UTF8.GetBytes('the iv: 16 bytes')

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key     = [byte[]]$key          # 32 字节 -> AES-256-CBC
        $aes.IV      = $iv

        $dec  = $aes.CreateDecryptor()
        $head = $dec.TransformFinalBlock($bytes, 6, 1024)
        $dec.Dispose()
        $aes.Dispose()

        $xorKey = [byte][char]$AppId[$AppId.Length - 2]

        $outLen = 1023 + ($bytes.Length - 1030)
        $out = New-Object byte[] $outLen
        [Array]::Copy($head, 0, $out, 0, 1023)
        $j = 1023
        for ($i = 1030; $i -lt $bytes.Length; $i++) {
            $out[$j] = $bytes[$i] -bxor $xorKey
            $j++
        }

        if (-not $OutFile) { $OutFile = $InFile }
        [System.IO.File]::WriteAllBytes($OutFile, $out)

        $st = Test-WxapkgStructure $OutFile
        if ($st.Valid) {
            $res.Status = 'decrypted'
            $res.OutFile = $OutFile
            $res.FileCount = $st.FileCount
            $res.Message = ('解密成功，索引 ' + $st.FileCount + ' 个文件')
        } else {
            $res.Status = 'fail'
            $res.OutFile = $OutFile
            $res.Message = ('解密结果校验失败（' + $st.Reason + '），AppID 可能不对')
        }
        return $res
    } catch {
        $res.Message = ('解密异常: ' + $_.Exception.Message)
        return $res
    }
}

function Invoke-WxapkgDecryptBatch {
    param([string]$Dir, [string]$AppId, [string]$OutDir)

    if (-not (Test-Path -LiteralPath $Dir)) { return @() }
    if (-not $OutDir) { $OutDir = $Dir }
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

    $results = New-Object System.Collections.ArrayList
    foreach ($f in (Get-ChildItem -LiteralPath $Dir -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue)) {
        $dst = Join-Path $OutDir $f.Name
        $r = Invoke-WxapkgDecrypt -InFile $f.FullName -OutFile $dst -AppId $AppId
        [void]$results.Add([pscustomobject]@{
            File      = $f.Name
            Status    = $r.Status
            FileCount = $r.FileCount
            Message   = $r.Message
        })
    }
    return $results
}

# ---------------------------------------------------------------- 反编译前的智能预处理

function Update-StageDecrypt {
    param([string]$StageDir, [string]$AppId)

    $sum = [pscustomobject]@{ Total = 0; Encrypted = 0; Decrypted = 0; Plain = 0; Failed = 0 }
    if (-not (Test-Path -LiteralPath $StageDir)) { return $sum }

    $files = Get-ChildItem -LiteralPath $StageDir -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue
    $sum.Total = @($files).Count

    foreach ($f in $files) {
        $magic = Get-WxapkgMagic $f.FullName
        if ($magic -ne 'V1MMWX') { $sum.Plain++; continue }
        $sum.Encrypted++

        $tmp = $f.FullName + '.plain'
        $r = Invoke-WxapkgDecrypt -InFile $f.FullName -OutFile $tmp -AppId $AppId
        if ($r.Status -eq 'decrypted') {
            # 校验通过才替换，失败保留原文件交给 wedecode 兜底
            Move-Item -LiteralPath $tmp -Destination $f.FullName -Force
            $sum.Decrypted++
        } else {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
            $sum.Failed++
            Write-Log ('pre-decrypt failed: ' + $f.Name + ' ' + $r.Message) 'WARN'
        }
    }
    return $sum
}

# ---------------------------------------------------------------- 交互入口

function Invoke-DecryptInteractive {
    Write-Section 'wxapkg 加密还原（V1MMWX）'

    Write-Host '   本工具内置 PC 微信 wxapkg 解密算法：' -ForegroundColor Cyan
    Write-Host '     PBKDF2-SHA1(AppID, "saltiest", 1000) -> AES-128-CBC 前 1024 字节 -> 余下字节 XOR' -ForegroundColor DarkGray
    Write-Host ''

    Write-Host '     [1] 解密单个文件'
    Write-Host '     [2] 批量解密一个目录'
    Write-Host '     [3] 仅检测加密状态 / 校验明文结构'
    Write-Host '     [0] 返回'
    Write-Host ''
    $c = Read-Text '请选择' '1'

    if ($c -eq '0' -or -not $c) { return }

    if ($c -eq '3') {
        $p = Read-Text '请输入 .wxapkg 文件或目录路径'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '路径不存在'; return }
        $item = Get-Item -LiteralPath $p
        $files = if ($item.PSIsContainer) { Get-ChildItem -LiteralPath $item.FullName -Filter '*.wxapkg' -File } else { @($item) }
        if (@($files).Count -eq 0) { Write-Warn '没找到 .wxapkg 文件'; return }

        Write-Host ''
        foreach ($f in $files) {
            $magic = Get-WxapkgMagic $f.FullName
            if ($magic -eq 'V1MMWX') {
                Write-Host ('   [加密] ' + (Pad-Display $f.Name 40)) -ForegroundColor Yellow -NoNewline
                Write-Host (Format-Size $f.Length) -ForegroundColor Gray
            } else {
                $st = Test-WxapkgStructure $f.FullName
                $tag = if ($st.Valid) { '明文' } else { '异常' }
                $color = if ($st.Valid) { 'Green' } else { 'Red' }
                Write-Host ('   [' + $tag + '] ' + (Pad-Display $f.Name 40)) -ForegroundColor $color -NoNewline
                Write-Host ((Format-Size $f.Length) + '  ' + $(if ($st.Valid) { '索引 ' + $st.FileCount + ' 个文件' } else { $st.Reason })) -ForegroundColor Gray
            }
        }
        return
    }

    if ($c -eq '1') {
        $p = Read-Text '请输入加密 .wxapkg 文件路径'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '文件不存在'; return }
        $p = (Resolve-Path -LiteralPath $p).Path

        $guess = ''
        if ($p -match '(wx[0-9a-zA-Z]{16})') { $guess = $Matches[1] }
        $appId = Read-Text '请输入小程序 AppID' $guess

        $out = [System.IO.Path]::ChangeExtension($p, $null) + '.plain.wxapkg'
        Write-Host ''
        Write-Step '解密中...'
        $r = Invoke-WxapkgDecrypt -InFile $p -OutFile $out -AppId $appId
        if ($r.Status -eq 'decrypted') {
            Write-Ok $r.Message
            Write-Key '输出文件' $r.OutFile
            Write-Key '体积' (Format-Size (Get-Item -LiteralPath $r.OutFile).Length)
        } elseif ($r.Status -eq 'plain') {
            Write-Ok $r.Message
        } else {
            Write-Err $r.Message
        }
        return
    }

    if ($c -eq '2') {
        $p = Read-Text '请输入包含加密包的目录'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '目录不存在'; return }
        $p = (Resolve-Path -LiteralPath $p).Path

        $guess = ''
        if ($p -match '(wx[0-9a-zA-Z]{16})') { $guess = $Matches[1] }
        $appId = Read-Text '请输入小程序 AppID' $guess

        $outDir = Join-Path $p 'decrypted'
        Write-Host ''
        Write-Step '批量解密中...'
        $results = Invoke-WxapkgDecryptBatch -Dir $p -AppId $appId -OutDir $outDir

        Write-Host ''
        foreach ($r in $results) {
            $color = switch ($r.Status) { 'decrypted' { 'Green' } 'plain' { 'Gray' } default { 'Red' } }
            Write-Host ('   [' + $r.Status + '] ' + (Pad-Display $r.File 36) + $r.Message) -ForegroundColor $color
        }
        $ok = @($results | Where-Object { $_.Status -eq 'decrypted' }).Count
        Write-Host ''
        Write-Ok ('成功解密 ' + $ok + ' / ' + @($results).Count + ' 个文件')
        if ($ok -gt 0) { Write-Key '输出目录' $outDir }
        return
    }
}
