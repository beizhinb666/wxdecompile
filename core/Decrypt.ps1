<#
  微信小程序逆向分析工具箱 —— wxapkg 加密识别与还原
  作者：北执    QQ：3598620439
  仓库：https://github.com/beizhinb666/wxdecompile/

  自动识别流程（不靠猜，靠结构校验择优）：

    1) 先判断是否明文        首字节 0xBE + 第 13 字节 0xED + 索引表可完整遍历
    2) 再看文件头魔数        V1MMWX = PC 微信加密
    3) 都不是则进入候选算法  逐个尝试，谁的结果能通过结构校验就用谁

  候选算法（按命中率排序）：
    A. V1MMWX 标准      跳 6 字节头 + AES-256-CBC + 余下 XOR(AppID 倒数第 2 字符)
    B. V1MMWX AES-128   同上，但密钥只取 PBKDF2 前 16 字节（旧版微信）
    C. 无文件头变体     从偏移 0 开始 AES-256-CBC（魔数被抹掉的包）
    D. XOR 末位变体     XOR 密钥改用 AppID 最后一个字符
    E. 无 XOR 变体      只做 AES，不做 XOR

  AES 参数（全变体共用）：
    key = PBKDF2-HMAC-SHA1(password = 小程序 AppID, salt = "saltiest",
                           iterations = 1000, dkLen = 32)
    iv  = "the iv: 16 bytes"（16 字节 ASCII，注意结尾没有句点）
    解密 1024 字节，取前 1023 字节作为明文头部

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

# ---------------------------------------------------------------- 结构校验（流式，只读索引区）

function Test-WxapkgStructure {
    param([string]$Path)

    $r = [pscustomobject]@{ Valid = $false; FileCount = 0; Size = 0; Reason = '' }
    $fs = $null

    try {
        $fi = New-Object System.IO.FileInfo($Path)
        $r.Size = $fi.Length
        if ($fi.Length -lt 18) { $r.Reason = '文件过短'; return $r }

        $fs = [System.IO.File]::OpenRead($Path)
        $head = New-Object byte[] 18
        $n = 0
        while ($n -lt 18) {
            $k = $fs.Read($head, $n, 18 - $n)
            if ($k -le 0) { break }
            $n += $k
        }
        if ($n -lt 18) { $r.Reason = '文件过短'; return $r }

        if ($head[0]  -ne 0xBE) { $r.Reason = ('首字节不是 0xBE，实际 0x{0:X2}' -f $head[0]);  return $r }
        if ($head[13] -ne 0xED) { $r.Reason = ('第 13 字节不是 0xED，实际 0x{0:X2}' -f $head[13]); return $r }

        $indexEnd = [long](Read-U32BE $head 5) + 18
        if ($indexEnd -gt $fi.Length -or $indexEnd -lt 18) { $r.Reason = '索引区长度异常'; return $r }

        $count = [int](Read-U32BE $head 14)
        if ($count -le 0 -or $count -gt 200000) { $r.Reason = ('文件数异常: ' + $count); return $r }
        $r.FileCount = $count

        # 索引区全在文件前部，只读这一段，避免整文件读入内存
        $buf = New-Object byte[] $indexEnd
        $fs.Position = 0
        $read = 0
        while ($read -lt $indexEnd) {
            $k = $fs.Read($buf, $read, $indexEnd - $read)
            if ($k -le 0) { break }
            $read += $k
        }
        if ($read -lt $indexEnd) { $r.Reason = '索引区读取不完整'; return $r }

        $p = 18
        for ($i = 0; $i -lt $count; $i++) {
            if (($p + 4) -gt $indexEnd) { $r.Reason = '索引越界(名称长度)'; return $r }
            $nameLen = [int](Read-U32BE $buf $p); $p += 4
            if ($nameLen -le 0 -or $nameLen -gt 4096 -or ($p + $nameLen) -gt $indexEnd) { $r.Reason = '索引越界(名称)'; return $r }
            $p += $nameLen
            if (($p + 8) -gt $indexEnd) { $r.Reason = '索引越界(偏移/长度)'; return $r }
            $off  = [long](Read-U32BE $buf $p); $p += 4
            $size = [long](Read-U32BE $buf $p); $p += 4
            if (($off + $size) -gt $fi.Length) { $r.Reason = '数据区越界'; return $r }
        }

        $r.Valid = $true
        return $r
    } catch {
        $r.Reason = ('读取失败: ' + $_.Exception.Message)
        return $r
    } finally {
        if ($fs) { try { $fs.Close() } catch { } }
    }
}

# ---------------------------------------------------------------- 加密方式识别

function Get-WxapkgCryptoInfo {
    param([string]$Path)

    $r = [pscustomobject]@{
        Kind      = 'Unknown'   # Plain / V1MMWX / Broken / Unknown
        Label     = '未知'
        Magic     = ''
        Valid     = $false
        FileCount = 0
        Size      = 0
        Reason    = ''
    }

    if (-not (Test-Path -LiteralPath $Path)) { $r.Reason = '文件不存在'; return $r }

    $r.Magic = Get-WxapkgMagic $Path
    $st = Test-WxapkgStructure $Path
    $r.Valid = $st.Valid
    $r.FileCount = $st.FileCount
    $r.Size = $st.Size
    $r.Reason = $st.Reason

    if ($st.Valid) {
        $r.Kind  = 'Plain'
        $r.Label = '明文'
    } elseif ($r.Magic -eq 'V1MMWX') {
        $r.Kind  = 'V1MMWX'
        $r.Label = 'V1MMWX 加密'
    } elseif ($st.Reason -like '首字节不是 0xBE*') {
        # 首字节都不对，说明整个头部被加密过
        $r.Kind  = 'Unknown'
        $r.Label = '加密（未知算法）'
    } else {
        # 首字节对但结构坏 —— 真损坏，或只加密了部分
        $r.Kind  = 'Broken'
        $r.Label = '结构损坏'
    }
    return $r
}

# ---------------------------------------------------------------- 单候选解密

function Invoke-WxapkgTryCandidate {
    param(
        [byte[]]$Bytes,
        [string]$AppId,
        [string]$OutFile,
        [int]$HeadSkip,
        [int]$KeyLen,
        [int]$XorFromEnd        # 2 = AppID 倒数第 2 字符；1 = 最后一个字符；0 = 不做 XOR
    )

    $tailStart = $HeadSkip + 1024
    if ($Bytes.Length -lt $tailStart) { return $false }

    $salt = [System.Text.Encoding]::UTF8.GetBytes('saltiest')
    $kdf  = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($AppId, $salt, 1000)
    $key  = $kdf.GetBytes(32)
    $kdf.Dispose()

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
    $aes.Key     = if ($KeyLen -eq 16) { [byte[]]($key[0..15]) } else { [byte[]]$key }
    $aes.IV      = [System.Text.Encoding]::UTF8.GetBytes('the iv: 16 bytes')

    $dec  = $aes.CreateDecryptor()
    $head = $dec.TransformFinalBlock($Bytes, $HeadSkip, 1024)
    $dec.Dispose()
    $aes.Dispose()

    $outLen = 1023 + ($Bytes.Length - $tailStart)
    $out = New-Object byte[] $outLen
    [Array]::Copy($head, 0, $out, 0, 1023)

    if ($XorFromEnd -gt 0) {
        $xorKey = [byte][char]$AppId[$AppId.Length - $XorFromEnd]
        $j = 1023
        for ($i = $tailStart; $i -lt $Bytes.Length; $i++) {
            $out[$j] = $Bytes[$i] -bxor $xorKey
            $j++
        }
    } elseif ($tailStart -lt $Bytes.Length) {
        [Array]::Copy($Bytes, $tailStart, $out, 1023, $Bytes.Length - $tailStart)
    }

    [System.IO.File]::WriteAllBytes($OutFile, $out)
    return $true
}

# ---------------------------------------------------------------- 自动识别 + 解密

function Invoke-WxapkgAutoDecrypt {
    param(
        [string]$InFile,
        [string]$OutFile,
        [string]$AppId
    )

    $res = [pscustomobject]@{
        Status    = 'fail'
        Kind      = ''
        Method    = ''
        Message   = ''
        OutFile   = ''
        FileCount = 0
    }

    $info = Get-WxapkgCryptoInfo $InFile
    $res.Kind = $info.Kind

    # ---------- 明文：直接可用 ----------
    if ($info.Kind -eq 'Plain') {
        if ($OutFile -and $OutFile -ne $InFile) { Copy-Item -LiteralPath $InFile -Destination $OutFile -Force }
        $res.Status    = 'plain'
        $res.Method    = '明文'
        $res.OutFile   = if ($OutFile) { $OutFile } else { $InFile }
        $res.FileCount = $info.FileCount
        $res.Message   = ('明文，索引 ' + $info.FileCount + ' 个文件')
        return $res
    }

    if (-not $AppId -or $AppId -notmatch '^wx[0-9a-zA-Z]{6,}$') {
        $res.Message = '需要小程序 AppID（wx 开头）才能解密'
        return $res
    }

    if (-not $OutFile) { $OutFile = $InFile }
    $tmp = $OutFile + '.try'

    $bytes = $null
    try {
        $bytes = [System.IO.File]::ReadAllBytes($InFile)
    } catch {
        $res.Message = ('读取失败: ' + $_.Exception.Message)
        return $res
    }

    $candidates = @(
        @{ Name = 'V1MMWX 标准（AES-256 + XOR）'; Skip = 6; KeyLen = 32; Xor = 2 },
        @{ Name = 'V1MMWX AES-128 变体';          Skip = 6; KeyLen = 16; Xor = 2 },
        @{ Name = '无文件头（AES-256 + XOR）';     Skip = 0; KeyLen = 32; Xor = 2 },
        @{ Name = 'V1MMWX XOR 末位变体';           Skip = 6; KeyLen = 32; Xor = 1 },
        @{ Name = 'V1MMWX 无 XOR 变体';            Skip = 6; KeyLen = 32; Xor = 0 }
    )

    $tried = New-Object System.Collections.ArrayList
    foreach ($c in $candidates) {
        try {
            if (-not (Invoke-WxapkgTryCandidate -Bytes $bytes -AppId $AppId -OutFile $tmp `
                        -HeadSkip $c.Skip -KeyLen $c.KeyLen -XorFromEnd $c.Xor)) {
                [void]$tried.Add($c.Name + '：文件过短')
                continue
            }
        } catch {
            [void]$tried.Add($c.Name + '：' + $_.Exception.Message)
            continue
        }

        $st = Test-WxapkgStructure $tmp
        if ($st.Valid) {
            Move-Item -LiteralPath $tmp -Destination $OutFile -Force
            $res.Status    = 'decrypted'
            $res.Method    = $c.Name
            $res.OutFile   = $OutFile
            $res.FileCount = $st.FileCount
            $res.Message   = ('解密成功（' + $c.Name + '），索引 ' + $st.FileCount + ' 个文件')
            return $res
        }
        [void]$tried.Add($c.Name + '：' + $st.Reason)
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }

    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    $res.Status  = 'fail'
    $res.Method  = ''
    $res.Message = ('全部候选算法均未通过结构校验（' + $tried[0] + '）。AppID 可能不对，或不是 PC 微信的包')
    return $res
}

# 兼容旧调用
function Invoke-WxapkgDecrypt {
    param(
        [string]$InFile,
        [string]$OutFile,
        [string]$AppId,
        [switch]$KeepOriginalIfPlain
    )
    return (Invoke-WxapkgAutoDecrypt -InFile $InFile -OutFile $OutFile -AppId $AppId)
}

function Invoke-WxapkgDecryptBatch {
    param([string]$Dir, [string]$AppId, [string]$OutDir)

    if (-not (Test-Path -LiteralPath $Dir)) { return @() }
    if (-not $OutDir) { $OutDir = $Dir }
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

    $results = New-Object System.Collections.ArrayList
    foreach ($f in (Get-ChildItem -LiteralPath $Dir -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue)) {
        $dst = Join-Path $OutDir $f.Name
        $r = Invoke-WxapkgAutoDecrypt -InFile $f.FullName -OutFile $dst -AppId $AppId
        [void]$results.Add([pscustomobject]@{
            File      = $f.Name
            Status    = $r.Status
            Kind      = $r.Kind
            Method    = $r.Method
            FileCount = $r.FileCount
            Message   = $r.Message
        })
    }
    return $results
}

# ---------------------------------------------------------------- 反编译前的自动识别预处理

function Update-StageDecrypt {
    param([string]$StageDir, [string]$AppId)

    $sum = [pscustomobject]@{
        Total     = 0
        Encrypted = 0
        Decrypted = 0
        Plain     = 0
        Broken    = 0
        Failed    = 0
        Methods   = @{}
    }
    if (-not (Test-Path -LiteralPath $StageDir)) { return $sum }

    $files = @(Get-ChildItem -LiteralPath $StageDir -Filter '*.wxapkg' -File -ErrorAction SilentlyContinue)
    $sum.Total = $files.Count
    if ($sum.Total -eq 0) { return $sum }

    foreach ($f in $files) {
        $info = Get-WxapkgCryptoInfo $f.FullName

        # ---------- 明文 ----------
        if ($info.Kind -eq 'Plain') {
            $sum.Plain++
            Write-Host ('      · ' + (Pad-Display $f.Name 30) + '明文  ' + (Format-Size $f.Length) +
                        '  索引 ' + $info.FileCount + ' 个文件') -ForegroundColor DarkGray
            continue
        }

        # ---------- 损坏（首字节对但索引坏） ----------
        if ($info.Kind -eq 'Broken') {
            $sum.Broken++
            $sum.Failed++
            Write-Host ('      · ' + (Pad-Display $f.Name 30) + '结构损坏  ' + $info.Reason + '  已跳过') -ForegroundColor DarkYellow
            Write-Log ('broken wxapkg: ' + $f.Name + ' ' + $info.Reason) 'WARN'
            continue
        }

        # ---------- 加密：自动识别算法并解密 ----------
        $sum.Encrypted++
        $tmp = $f.FullName + '.plain'
        $r = Invoke-WxapkgAutoDecrypt -InFile $f.FullName -OutFile $tmp -AppId $AppId

        if ($r.Status -eq 'decrypted') {
            # 校验通过才替换；失败保留原文件交给 wedecode 兜底
            Move-Item -LiteralPath $tmp -Destination $f.FullName -Force
            $sum.Decrypted++
            if (-not $sum.Methods.ContainsKey($r.Method)) { $sum.Methods[$r.Method] = 0 }
            $sum.Methods[$r.Method] = $sum.Methods[$r.Method] + 1

            Write-Host ('      · ' + (Pad-Display $f.Name 30) + $info.Label + ' -> 已还原  索引 ' +
                        $r.FileCount + ' 个文件') -ForegroundColor Green
            Write-Log ('decrypted ' + $f.Name + ' via ' + $r.Method)
        } else {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
            $sum.Failed++
            Write-Host ('      · ' + (Pad-Display $f.Name 30) + '还原失败  ' + $r.Message) -ForegroundColor Red
            Write-Log ('pre-decrypt failed: ' + $f.Name + ' ' + $r.Message) 'WARN'
        }
    }
    return $sum
}

# ---------------------------------------------------------------- 交互入口

function Invoke-DecryptInteractive {
    Write-Section 'wxapkg 加密识别与还原'

    Write-Host '   自动识别顺序：' -ForegroundColor Cyan
    Write-Host '     1) 明文（0xBE + 0xED + 索引表可遍历）-> 直接用' -ForegroundColor DarkGray
    Write-Host '     2) V1MMWX 文件头 -> 内置解密' -ForegroundColor DarkGray
    Write-Host '     3) 都不是 -> 依次尝试 5 种候选算法，谁能通过结构校验就用谁' -ForegroundColor DarkGray
    Write-Host '   AES 参数：PBKDF2-SHA1(AppID, "saltiest", 1000) + "the iv: 16 bytes"' -ForegroundColor DarkGray
    Write-Host ''

    Write-Host '     [1] 解密单个文件'
    Write-Host '     [2] 批量解密一个目录'
    Write-Host '     [3] 仅识别加密方式 / 校验明文结构'
    Write-Host '     [0] 返回'
    Write-Host ''
    $c = Read-Text '请选择' '1'

    if ($c -eq '0' -or -not $c) { return }

    # ---------- 仅识别 ----------
    if ($c -eq '3') {
        $p = Read-Text '请输入 .wxapkg 文件或目录路径'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '路径不存在'; return }
        $item = Get-Item -LiteralPath $p
        $files = if ($item.PSIsContainer) { @(Get-ChildItem -LiteralPath $item.FullName -Filter '*.wxapkg' -File) } else { @($item) }
        if (@($files).Count -eq 0) { Write-Warn '没找到 .wxapkg 文件'; return }

        Write-Host ''
        Write-Host ('   ' + (Pad-Display '文件' 34) + (Pad-Display '体积' 11) + (Pad-Display '识别结果' 16) + '说明') -ForegroundColor DarkCyan
        Write-Host ('   ' + ('-' * 88)) -ForegroundColor DarkGray
        foreach ($f in $files) {
            $info = Get-WxapkgCryptoInfo $f.FullName
            $color = switch ($info.Kind) {
                'Plain'   { 'Green' }
                'V1MMWX'  { 'Yellow' }
                'Broken'  { 'DarkYellow' }
                default   { 'Red' }
            }
            $note = if ($info.Kind -eq 'Plain') { '索引 ' + $info.FileCount + ' 个文件' } else { $info.Reason }
            Write-Host ('   ' + (Pad-Display $f.Name 34) + (Pad-Display (Format-Size $f.Length) 11) +
                        (Pad-Display $info.Label 16) + $note) -ForegroundColor $color
        }
        return
    }

    # ---------- 单文件 ----------
    if ($c -eq '1') {
        $p = Read-Text '请输入 .wxapkg 文件路径'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '文件不存在'; return }
        $p = (Resolve-Path -LiteralPath $p).Path

        $info = Get-WxapkgCryptoInfo $p
        Write-Host ''
        Write-Key '识别结果' $info.Label

        if ($info.Kind -eq 'Plain') {
            Write-Ok ('明文，无需解密（索引 ' + $info.FileCount + ' 个文件）')
            return
        }

        $guess = ''
        if ($p -match '(wx[0-9a-zA-Z]{16})') { $guess = $Matches[1] }
        $appId = Read-Text '请输入小程序 AppID' $guess

        $out = [System.IO.Path]::ChangeExtension($p, $null) + '.plain.wxapkg'
        Write-Host ''
        Write-Step '自动识别并解密中...'
        $r = Invoke-WxapkgAutoDecrypt -InFile $p -OutFile $out -AppId $appId
        if ($r.Status -eq 'decrypted') {
            Write-Ok $r.Message
            Write-Key '命中算法' $r.Method
            Write-Key '输出文件' $r.OutFile
            Write-Key '体积' (Format-Size (Get-Item -LiteralPath $r.OutFile).Length)
        } else {
            Write-Err $r.Message
        }
        return
    }

    # ---------- 批量 ----------
    if ($c -eq '2') {
        $p = Read-Text '请输入包含加密包的目录'
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { Write-Err '目录不存在'; return }
        $p = (Resolve-Path -LiteralPath $p).Path

        $guess = ''
        if ($p -match '(wx[0-9a-zA-Z]{16})') { $guess = $Matches[1] }
        $appId = Read-Text '请输入小程序 AppID' $guess

        $outDir = Join-Path $p 'decrypted'
        Write-Host ''
        Write-Step '批量识别并解密中...'
        $results = Invoke-WxapkgDecryptBatch -Dir $p -AppId $appId -OutDir $outDir

        Write-Host ''
        foreach ($r in $results) {
            $color = switch ($r.Status) { 'decrypted' { 'Green' } 'plain' { 'Gray' } default { 'Red' } }
            $extra = if ($r.Method) { '  [' + $r.Method + ']' } else { '' }
            Write-Host ('   [' + $r.Status + '] ' + (Pad-Display $r.File 32) + $r.Message + $extra) -ForegroundColor $color
        }
        $ok = @($results | Where-Object { $_.Status -eq 'decrypted' }).Count
        $plain = @($results | Where-Object { $_.Status -eq 'plain' }).Count
        Write-Host ''
        Write-Ok ('解密 ' + $ok + ' 个，明文 ' + $plain + ' 个，共 ' + @($results).Count + ' 个文件')
        if ($ok -gt 0) { Write-Key '输出目录' $outDir }
        return
    }
}
