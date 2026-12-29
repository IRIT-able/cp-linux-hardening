<#
  Forensics helper - READ ONLY, changes nothing.
  Reads every "Forensics Question*" file on the Desktop, pulls the evidence each question points at
  (files it names, hashes, decoded strings, SIDs, accounts), adds a short system summary, and opens it all
  in Notepad so it can be screenshotted and answered.

  Run:  powershell -ExecutionPolicy Bypass -File .\Forensics-Report.ps1
#>
param(
    [string]$QuestionDir = [Environment]::GetFolderPath('Desktop'),
    [string[]]$SearchRoots = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Free -ne $null } | ForEach-Object { $_.Root })
)
$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $QuestionDir ("Forensics-Report-{0:HHmmss}.txt" -f (Get-Date))
$skip = '\\Windows\\(WinSxS|servicing|assembly|Installer)\\|\\AppData\\Local\\(Microsoft|Packages)\\|\\cp-quarantine\\'
$lines = New-Object Collections.Generic.List[string]
# Files under folders given by wildcard paths. "Get-ChildItem 'C:\Users\*\Documents' -Recurse" treats the last part of a wildcard
# path as a name filter and finds nothing below it, so resolve the folders first and recurse into each one by its literal path.
function Get-FilesUnder([string[]]$Path, [string]$Filter = '*', [int]$Depth = -1) {
    foreach ($d in @(Get-Item -Path $Path -Force -ErrorAction SilentlyContinue | Where-Object PSIsContainer)) {
        $a = @{ LiteralPath = $d.FullName; Recurse = $true; File = $true; Force = $true; Filter = $Filter; ErrorAction = 'SilentlyContinue' }
        if ($Depth -ge 0) { $a.Depth = $Depth }
        Get-ChildItem @a
    }
}
function W($t = '') { $lines.Add("$t") }
# Windows installing an update (TiWorker) or a busy Defender scan makes every section slower: say so at the top, change nothing.
function Get-UpdatesBusy {
    $why = @(); if (@(Get-Process -Name TiWorker -ErrorAction SilentlyContinue).Count) { $why += 'TiWorker (Windows installing an update)' }
    $mp = @(Get-Process -Name MsMpEng -ErrorAction SilentlyContinue)
    if ($mp.Count) { $a = ($mp | Measure-Object CPU -Sum).Sum; Start-Sleep -Seconds 2; $b = (@(Get-Process -Name MsMpEng -ErrorAction SilentlyContinue) | Measure-Object CPU -Sum).Sum
        if ($b - $a -ge 1) { $why += 'Defender scanning' } }
    if ($why) { "Windows is installing updates, everything below takes longer ($($why -join ', ') busy)" }
}

function Say($m) { Write-Host "  $m" -ForegroundColor Cyan }

# Full paths of every file on the searched drives except C:\Windows, read once. Folders are read with .NET: Get-ChildItem -Recurse
# took 10+ minutes on a VM, and "cmd /c dir" lost folders with & and every name outside the console's code page. They are opened as
# \\?\C:\...: without that, a folder named "..." or "x." is read as the folder above it or as "x", which goes round for ever.
$script:AllFiles = $null
function Get-AllFiles {
    if ($null -eq $script:AllFiles) {
        $list = New-Object Collections.Generic.List[string]; $stack = New-Object Collections.Generic.Stack[string]
        foreach ($r in $SearchRoots) {
            foreach ($d in @(Get-ChildItem -LiteralPath $r -Force)) {
                if (-not $d.PSIsContainer) { $list.Add($d.FullName); continue }
                if ($d.Name -match '^(Windows|System Volume Information)$' -or $d.LinkType) { continue }
                Say "indexing $($d.FullName) ..."
                $stack.Push($d.FullName); $pre = if ($d.FullName -match '^[A-Za-z]:') { '\\?\' } else { '' }
                while ($stack.Count) {
                    try { $entries = (New-Object IO.DirectoryInfo "$pre$($stack.Pop())").GetFileSystemInfos() } catch { continue }
                    foreach ($e in $entries) {
                        $p = $e.FullName.Substring($pre.Length)
                        if ($e -isnot [IO.DirectoryInfo]) { if ($p -notmatch $skip) { $list.Add($p) } }
                        # links are left out; a OneDrive folder has the same attribute and is none
                        elseif ("$p\" -notmatch $skip -and -not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint -and $e.LinkType)) { $stack.Push($p) }
                    }
                }
            }
        }
        Say "indexed $($list.Count) files"
        $script:AllFiles = $list.ToArray()
    }
    $script:AllFiles
}
# Text from bytes: a byte order mark decides, then UTF-16 without one, then UTF-8 when the bytes are valid UTF-8, else the ANSI code
# page. Get-Content in Windows PowerShell takes every file without a mark for ANSI, which garbles what Notepad saves (UTF-8, no mark).
function ConvertTo-Text([byte[]]$Bytes) {
    if (-not $Bytes) { return '' }
    $sr = New-Object IO.StreamReader((New-Object IO.MemoryStream(, $Bytes)), [Text.Encoding]::GetEncoding(28591), $true)
    $t = $sr.ReadToEnd()
    if ($sr.CurrentEncoding.CodePage -ne 28591) { return $t }
    if ($Bytes.Length % 2 -eq 0 -and $t.Substring(0, [Math]::Min(2000, $t.Length)) -match '^(?:[^\0]\0)+$') { return [Text.Encoding]::Unicode.GetString($Bytes) }
    try { (New-Object Text.UTF8Encoding $false, $true).GetString($Bytes) } catch { [Text.Encoding]::Default.GetString($Bytes) }
}
# Read shared, so a file another program has open can be read too.
function Read-Bytes($Path) {
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try { $ms = New-Object IO.MemoryStream; $fs.CopyTo($ms); , $ms.ToArray() } finally { $fs.Close() }
}
function Read-Text($Path) { try { ConvertTo-Text (Read-Bytes $Path) } catch { '' } }
function Read-Lines($Path) { $t = Read-Text $Path; if ($t) { $t.TrimEnd("`r", "`n") -split "`r?`n" } }
# The longest start of a text that exists as a path, '' when none does. A path in a question can hold spaces and the sentence goes on
# after it ("C:\Program Files\X was changed"), so the end is taken off word by word. -Prefix 'Registry::HKEY_LOCAL_MACHINE' for keys.
function Get-ExistingPath([string]$Text, [string]$Prefix = '') {
    $t = ($Text -split '["<>|?*\r\n]', 2)[0]
    while ($t.Length -gt 3) {
        $t = $t.TrimEnd(' ', "`t", '.', '\')
        foreach ($c in @($t, $t.TrimEnd(',', ';', ':', '!', ')', "'", '.', '\')) | Select-Object -Unique) {
            if ($c.Length -gt 3 -and (Test-Path -LiteralPath "$Prefix$c")) { return $c }
        }
        $cut = $t.LastIndexOfAny([char[]]" `t,;()'"); if ($cut -lt 1) { break }
        $t = $t.Substring(0, $cut)
    }
    ''
}
# Deleted files: the Recycle Bin keeps each one as $R<random> with a record $I<random> beside it (original path, size, time of
# deletion) in a folder named after the SID of the account that deleted it. $Info is the full path of the $I file.
function Read-RecycleInfo($Info) {
    try {
        $b = [IO.File]::ReadAllBytes($Info); if ($b.Length -lt 28) { return }
        $v = [BitConverter]::ToInt64($b, 0)   # 1 = up to Windows 8.1 (fixed 520-byte path), 2 = Windows 10 and later (length, path)
        $at, $len = if ($v -eq 1) { 24, ($b.Length - 24) } elseif ($v -eq 2) { 28, ([BitConverter]::ToInt32($b, 24) * 2) } else { return }
        $path = [Text.Encoding]::Unicode.GetString($b, $at, [Math]::Min($len, $b.Length - $at)).Split([char]0)[0]
        $sid = Split-Path (Split-Path $Info) -Leaf
        $who = try { ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value } catch { "unknown or deleted account $sid" }
        [pscustomobject]@{ Path = $path; Size = [BitConverter]::ToInt64($b, 8); Deleted = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16)); By = $who
                           Kept = Join-Path (Split-Path $Info) ('$R' + (Split-Path $Info -Leaf).Substring(2)) }
    } catch { }
}
$script:Deleted = $null
function Get-DeletedFiles {
    if ($null -eq $script:Deleted) { $script:Deleted = @(@(Get-AllFiles) -match '\\\$Recycle\.Bin\\S-[\d-]+\\\$I[^\\]*$' | ForEach-Object { Read-RecycleInfo $_ } | Sort-Object Deleted) }
    $script:Deleted
}
function Show-DeletedFile($d) { W "    DELETED $($d.Path) ($($d.Size) bytes) deleted $($d.Deleted) by $($d.By), kept as $($d.Kept)$(if (-not (Test-Path -LiteralPath $d.Kept)) { ' (gone)' })" }
# The first lines of a text, and how many there are when some are left out.
function Show-Lines([string[]]$Text, [int]$Max, [string]$Indent) {
    foreach ($l in $Text | Select-Object -First $Max) { W "$Indent$(if ($l.Length -gt 1000) { "$($l.Substring(0, 1000)) ... ($($l.Length) characters in this line)" } else { $l })" }
    if ($Text.Count -gt $Max) { W "$Indent(first $Max of $($Text.Count) lines)" }
}
function Get-Owner($p) { (Get-Acl -LiteralPath $p).Owner }
function Show-File($f, [switch]$Hashes) {
    W "    FILE  $($f.FullName)"
    W "          size $($f.Length) bytes | created $($f.CreationTime) | modified $($f.LastWriteTime) | owner $(Get-Owner $f.FullName)"
    if ($Hashes) { foreach ($a in 'MD5', 'SHA1', 'SHA256', 'SHA384', 'SHA512', 'RIPEMD160') { W ("          {0,-6} {1}" -f $a, (Get-FileHash -LiteralPath $f.FullName -Algorithm $a).Hash) } }
    # Text files: show the contents and decode anything encoded in them (questions like "decode the message in notes.txt").
    $isText = $f.Extension -match '^\.(txt|log|csv|tsv|ini|cfg|conf|config|inf|reg|xml|json|ya?ml|md|cmd|bat|ps1|psm1|vbs|vbe|jse?|wsf|hta|html?|css|php\d?|phtml|aspx?|ashx|jsp|py|pl|rb|sh|sql|url|rdp)$'
    if (($isText -or $f.Extension -match '^(\.(bak|old|dat|out))?$') -and $f.Length -gt 0) {   # the second kind is shown only when it holds text
        $long = $f.Length -ge 20KB
        if ($f.Length -ge 5MB) { if ($isText) { W "          (too long to print: $($f.Length) bytes)" } }
        else {
            $body = Read-Text $f.FullName
            if ($isText -or $body -notmatch '[\x00-\x08\x0E-\x1F]') {
                W '          contents:'; Show-Lines ($body -split "`r?`n") 40 '            '
                $at = $lines.Count; $clock = [Diagnostics.Stopwatch]::StartNew()
                foreach ($e in Get-EncodedRuns $(if ($body.Length -gt 500KB) { $body.Substring(0, 500KB) } else { $body }) $(if ($long) { 16 } else { 8 })) {
                    Show-Decoded $e
                    if ($lines.Count -ge $at + 40) { W '          (more encoded text in this file, not shown)'; break }
                    if ($clock.Elapsed.TotalSeconds -gt 5) { W '          (only the first part of this file was searched for encoded text)'; $clock = $null; break }
                }
                if ($clock -and $body.Length -gt 500KB) { W '          (only the first 500 KB were searched for encoded text)' }
                if (-not $long) {
                    $rot = -join ("$body".ToCharArray() | ForEach-Object { $n = [int]$_; if ($n -ge 65 -and $n -le 90) { [char](($n - 52) % 26 + 65) } elseif ($n -ge 97 -and $n -le 122) { [char](($n - 84) % 26 + 97) } else { $_ } })
                    W "          rot13 of contents: $(($rot -replace '\s+', ' ').Trim())"
                }
            }
        }
    }
    $streams = @(Get-Item -LiteralPath $f.FullName -Stream * | Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier' })
    foreach ($s in $streams) { W "          hidden stream '$($s.Stream)': $((Get-Content -LiteralPath $f.FullName -Stream $s.Stream -Raw) -replace '\s+', ' ')" }
    if (Get-Item -LiteralPath $f.FullName -Stream 'Zone.Identifier') {
        $zone = @(Get-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' | Where-Object { $_ -match '^(HostUrl|ReferrerUrl|HostIpAddress)=' })
        W "          downloaded from: $(if ($zone) { $zone -join ' | ' } else { '(marked as downloaded, no address kept)' })"
    }
    if ($f.Extension -match '^\.(gz|gzip)$') { Show-Gzip $f.FullName }
    if ($f.Extension -eq '.zip') { Show-Zip $f.FullName }
    if ($f.Extension -match '^\.(cer|crt|der|pem)$') { Show-Cert $f.FullName }
    if ($f.Extension -match '^\.(ics|vcs)$') { Show-Calendar $f.FullName }
}
# Compressed logs: the text inside, and the public IP addresses in it (questions ask "from which IP address").
function Show-Gzip($p) {
    $fs = $null
    try {
        $fs = [IO.File]::OpenRead($p); $sr = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)))
        $text = New-Object Collections.Generic.List[string]; $l = $sr.ReadLine()
        while ($null -ne $l -and $text.Count -lt 5000) { $text.Add($l); $l = $sr.ReadLine() }
        W '          decompressed:'; Show-Lines $text 60 '            '
        Show-PublicIps ($text -join "`n")
    } catch { W "          (could not decompress: $($_.Exception.Message))" } finally { if ($fs) { $fs.Close() } }
}
function Show-Zip($p) {
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem; $z = [IO.Compression.ZipFile]::OpenRead($p)
        try {
            foreach ($e in @($z.Entries | Select-Object -First 30)) {
                W "          zip entry $($e.FullName) ($($e.Length) bytes, $($e.LastWriteTime))"
                if ($e.Length -lt 20KB -and $e.Name -match '\.(txt|log|csv|ini|cfg|conf|xml|json|md)$') {
                    $sr = New-Object IO.StreamReader($e.Open()); $t = $sr.ReadToEnd(); $sr.Close()
                    Show-Lines ($t -split "`r?`n") 40 '            '; Show-PublicIps $t
                }
            }
            if ($z.Entries.Count -gt 30) { W "          (first 30 of $($z.Entries.Count) entries)" }
        } finally { $z.Dispose() }
    } catch { W "          (could not open the zip: $($_.Exception.Message))" }
}
function Show-PublicIps([string]$Text) {
    $ips = @([regex]::Matches($Text, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object Value | Sort-Object -Unique |
        Where-Object { $_ -notmatch '^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|255\.)' })
    if ($ips) { W "          public IP addresses: $($ips -join ', ')" }
}
# Certificate files (DER or PEM): who they name.
function Show-Cert($p) {
    try {
        $b = [IO.File]::ReadAllBytes($p); $t = [Text.Encoding]::ASCII.GetString($b)
        if ($t -match '-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----') { $b = [Convert]::FromBase64String(($Matches[1] -replace '\s', '')) }
        $c = [Security.Cryptography.X509Certificates.X509Certificate2]::new($b)
        W "          certificate subject: $($c.Subject)"
        W "          issuer: $($c.Issuer) | valid $($c.NotBefore) - $($c.NotAfter) | thumbprint $($c.Thumbprint)"
    } catch { W "          (not a certificate Windows can read: $($_.Exception.Message))" }
}
# Calendar files (.ics, .vcs): every event with its start, summary, location and description. Folded lines are joined, text escapes
# undone, quoted-printable (vCalendar 1.0) and base64 values read, and a description that is all hex or base64 is decoded.
function Show-Calendar($p) {
    # a line that starts with a space or tab goes on the line before; so does the line after a quoted-printable value that ends in =
    $rows = New-Object Collections.Generic.List[string]; $ev = $null; $n = 0
    foreach ($x in @((Read-Text $p) -split '\r?\n')) {
        $k = $rows.Count - 1; $qp = $k -ge 0 -and $rows[$k].EndsWith('=') -and $rows[$k] -match '^[^:]*;(?i)ENCODING=QUOTED-PRINTABLE'
        if ($qp) { $rows[$k] = $rows[$k].Substring(0, $rows[$k].Length - 1) + ($x -replace '^[ \t]') }
        elseif ($k -ge 0 -and $x -match '^[ \t]') { $rows[$k] += $x.Substring(1) }
        else { $rows.Add($x) }
    }
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $l = $rows[$i]
        if ($l -match '^BEGIN:VEVENT\s*$') { $ev = @{}; continue }
        if ($l -match '^END:VEVENT\s*$' -and $null -ne $ev) {
            $n++; if ($n -eq 1) { W '          calendar events:' }
            W "            event $n | start $($ev.DTSTART) | summary $($ev.SUMMARY) | location $($ev.LOCATION)"
            $d = "$($ev.DESCRIPTION)".Trim()
            if ($d) {
                W "              description: $($d -replace '\r?\n', ' / ')"
                $c = $d -replace '\s'; if (Get-DecodedText $d) { Show-Decoded $d } elseif ($c -ne $d -and (Get-DecodedText $c)) { Show-Decoded $c }
            }
            $ev = $null; continue
        }
        if ($null -eq $ev -or $l -notmatch '^([A-Za-z0-9-]+)((?:;[^:]*)?):(.*)$') { continue }
        $name = $Matches[1].ToUpper(); $par = $Matches[2]; $v = $Matches[3]
        if ($name -notin 'DTSTART', 'SUMMARY', 'DESCRIPTION', 'LOCATION') { continue }
        $cs = if ($par -match '(?i)CHARSET=([\w-]+)') { $Matches[1] } else { '' }
        if ($par -match '(?i)ENCODING=QUOTED-PRINTABLE') { $v = ConvertFrom-MailBytes (ConvertFrom-QuotedPrintable $v) $cs }
        elseif ($par -match '(?i)ENCODING=(B|BASE64)\b') { try { $v = ConvertFrom-MailBytes ([Convert]::FromBase64String($v)) $cs } catch { } }
        else { $v = [regex]::Replace($v, '\\([nN,;\\])', { param($m) if ($m.Groups[1].Value -eq 'n' -or $m.Groups[1].Value -eq 'N') { "`n" } else { $m.Groups[1].Value } }) }
        if ($name -eq 'DTSTART' -and $par) { $v = "$v ($($par.TrimStart(';')))" }
        $ev[$name] = $v
    }
    if (-not $n) { W '          (no calendar events in it)' }
}
# Registry values under a key, and under its subkeys. Subkeys are opened one at a time, nearest first: listing them all beforehand
# stalls the report on a key like HKLM\SOFTWARE\Microsoft\Windows.
function Show-RegValues($Key, [int]$Max = 60) {
    $n = 0; $seen = 0; $queue = New-Object Collections.Generic.Queue[object]
    $k = Get-Item -LiteralPath $Key; if ($k) { $queue.Enqueue($k) }
    while ($queue.Count) {
        $k = $queue.Dequeue()
        foreach ($v in $k.GetValueNames()) {
            if ($n++ -ge $Max) { W '      ... (more values)'; return }
            $val = $k.GetValue($v); W "    REG $($k.Name)\$(if ($v) { $v } else { '(default)' }) = $val"
            if ($val -is [string] -and $val.Length -ge 16) { Show-Decoded $val.Trim() }   # a note stored as hex or base64 text
        }
        foreach ($c in $k.GetSubKeyNames()) {
            if (++$seen -gt 3000) { break }
            try { $o = $k.OpenSubKey($c); if ($o) { $queue.Enqueue($o) } } catch { }   # a key this account may not read
        }
    }
    if ($seen -gt 3000) { W '      ... (more subkeys, not read)' }
    if (-not $n) { W "    REG $Key : (no values)" }
}
function Unprotect-GppPassword([string]$cpassword) {
    try {
        $pad = $cpassword.Replace('_', '/').Replace('-', '+')
        switch ($pad.Length % 4) { 2 { $pad += '==' } 3 { $pad += '=' } }
        $data = [Convert]::FromBase64String($pad)
        $key = [byte[]](0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8, 0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b)
        $aes = New-Object Security.Cryptography.AesCryptoServiceProvider
        $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = $key; $aes.IV = New-Object byte[] 16
        [Text.Encoding]::Unicode.GetString($aes.CreateDecryptor().TransformFinalBlock($data, 0, $data.Length))
    } catch { "(could not decrypt)" }
}
# Encoded runs in a text: binary in groups of 8, hex pairs (0x, \x, spaces or colons between them), long hex, base64 from $Min characters.
function Get-EncodedRuns([string]$Text, [int]$Min = 12) {
    $b = '(?<![A-Za-z0-9+/])'; $e = '(?![A-Za-z0-9+/=])'
    $seen = New-Object 'Collections.Generic.HashSet[string]'
    @([regex]::Matches($Text, "$b[01]{8}(?:[ ,]?[01]{8}){2,}$e|$b(?:0x)?[0-9a-fA-F]{2}(?:[ :,-]{1,2}(?:0x)?[0-9a-fA-F]{2}){3,}$e|(?:\\x[0-9a-fA-F]{2}){4,}|$b(?:0x)?[0-9a-fA-F]{12,}$e|[A-Za-z0-9+/]{$Min,}={0,2}") |
        ForEach-Object { if ($seen.Add($_.Value)) { $_.Value } })
}
# What an encoded run says (Kind, Text), nothing when the bytes are not readable text. UTF-16, as in powershell -EncodedCommand, is read too.
function Get-DecodedText([string]$s) {
    $plain = '^[\x20-\x7E\r\n\t]+$'; $digits = $s -replace '0x|\\x|[\s:,-]'
    if ($digits -match '^(?:[01]{8})+$') { $kind = 'binary'; $n = 8; $base = 2 } elseif ($digits -match '^(?:[0-9a-fA-F]{2})+$') { $kind = 'hex'; $n = 2; $base = 16 } else { $n = 0 }
    if ($n) {
        $bytes = [byte[]]@(for ($i = 0; $i -lt $digits.Length; $i += $n) { [Convert]::ToByte($digits.Substring($i, $n), $base) })
        $t = (ConvertTo-Text $bytes).TrimEnd([char]0)
        if ($t -match $plain) { return [pscustomobject]@{ Kind = $kind; Text = $t } }
        # letters with accents: only as valid UTF-8 with plain letters around them, chance does not make that
        $t = try { (New-Object Text.UTF8Encoding $false, $true).GetString($bytes).TrimEnd([char]0) } catch { '' }
        if ($t -match '^[\x20-\x7E\r\n\t\u00A1-\u024F\u2010-\u2026]+$' -and $t -match '[A-Za-z ]{4}') { return [pscustomobject]@{ Kind = $kind; Text = $t } }
    }
    if ($s -match '^[A-Za-z0-9+/]+={0,2}$' -and $s.Length % 4 -eq 0) {
        $t = try { ConvertTo-Text ([Convert]::FromBase64String($s)) } catch { '' }
        if ($t -match $plain) { [pscustomobject]@{ Kind = 'base64'; Text = $t } }
    }
}
function Show-Decoded($s, [int]$Depth = 0) {
    $d = Get-DecodedText $s; if (-not $d) { return }
    $cut = { param($x) if ($x.Length -gt 4000) { "$($x.Substring(0, 4000)) ... ($($x.Length) characters)" } else { $x } }
    W "    $($d.Kind) '$(& $cut $s)' -> $(& $cut $d.Text)"
    # encoded twice: what came out is itself one encoded run
    $t = $d.Text.Trim(); if ($Depth -lt 4 -and $t.Length -lt 100KB -and @(Get-EncodedRuns $t 8) -contains $t) { Show-Decoded $t ($Depth + 1) }
}
# Text moved along the alphabet (Caesar, ROT13): the quoted or coded line of a question that speaks of decoding, moved back 1 to 25
# letters. The result that reads as English comes first; all 25 are listed when the question names this kind of cipher.
function Get-ShiftedText([string]$Text) {
    $named = $Text -match '(?i)\brot[ -]?\d*\b|caesar|\bcipher(?!\s+suite)|\bshift(s|ed)?\s+(by|cipher|back|forwards?|left|right|\d)|\bshift(s|ed)?\b.{0,40}\b(letters?|alphabet)|\b(letters?|alphabet)\b.{0,40}\bshift'
    if (-not $named -and $Text -notmatch '(?i)\b(decode|decrypt|decipher|unscramble|encoded|encrypted|scrambled)') { return }
    $word = '(?i)\b(the|and|you|your|this|that|with|from|for|are|was|has|not|under|password|file|user|key|flag|secret|admin|what|which|message)\b'
    $cand = @([regex]::Matches($Text, '"([^"\r\n]{4,})"|:\s+(\S[^\r\n]*)') | ForEach-Object { "$($_.Groups[1].Value)$($_.Groups[2].Value)".Trim().Trim('"') })
    $cand += @($Text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $l = $_; -not @($cand | Where-Object { $l.Contains($_) }).Count } | ForEach-Object { "`n$_" })   # whole lines: only when English comes out
    foreach ($c in $cand | Select-Object -Unique) {
        $line = $c.StartsWith("`n"); $c = $c.Trim()
        if ($c -notmatch '(?:[A-Za-z][^A-Za-z]*){4}' -or $c -match $word -or $c -match '\\|\.\w{2,5}$|://' -or (Get-DecodedText $c)) { continue }
        $all = foreach ($k in 1..25) {
            $t = -join ($c.ToCharArray() | ForEach-Object { $n = [int]$_; if ($n -ge 65 -and $n -le 90) { [char](($n - 65 + 26 - $k) % 26 + 65) } elseif ($n -ge 97 -and $n -le 122) { [char](($n - 97 + 26 - $k) % 26 + 97) } else { $_ } })
            [pscustomobject]@{ Shift = $k; Text = $t; Words = [regex]::Matches($t, $word).Count }
        }
        $best = $all | Sort-Object @{ Expression = 'Words'; Descending = $true }, Shift | Select-Object -First 1
        if ($best.Words) { "'$c' moved back $($best.Shift) letters$(if ($best.Shift -eq 13) { ' (ROT13)' }) -> $($best.Text)" }
        if ($named -and -not $line) { "all shifts of '$c':"; $all | ForEach-Object { "  {0,2}  {1}" -f $_.Shift, $_.Text } }
    }
}

# Same as Get-AccountNames / Test-CredentialLines / Get-CredentialDumps in CyberPatriot-Toolkit.ps1 (this script runs on its own):
# the run quarantines the files listed here, and password-hash dumps in the user folders.
$IsDC = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue).ProductType)" -eq 'LanmanNT'   # not from WMI: it may not answer
$TextExt = 'txt', 'csv', 'tsv', 'log', 'ini', 'cfg', 'conf', 'xml', 'json', 'yml', 'yaml', 'md', 'rtf', 'bak', 'old', 'sql'
$CredDumpRoots = 'C:\ProgramData', 'C:\Users\Public', 'C:\Windows\Temp', 'C:\PerfLogs'
$CredDumpTop = 'C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Windows\SysWOW64'
$CredLineRe = '^(?:\[\+\]\s*)?(?:[\w.-]+\\)?([\w.$-]+)\s*(?::\s*\S+|[;,|\t]\s*[^\s;,|]+\s*$)'
function Get-AccountNames {
    $n = @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object Name)
    if ($IsDC) { $n += @(Get-ADUser -Filter * -ErrorAction SilentlyContinue | ForEach-Object SamAccountName) }
    # built-in names also turn up in ordinary logs ("Administrator: ..."), so only people's accounts count
    @($n | Where-Object { $_ -and $_ -notmatch '^(administrator|guest|defaultaccount|wdagutilityaccount|krbtgt)$' } | ForEach-Object { $_.ToLower() } | Sort-Object -Unique)
}
function Test-CredentialLines([string[]]$Lines, [string[]]$Accounts) {
    foreach ($l in $Lines) { if ("$l".Trim() -match $CredLineRe -and $Matches[1].ToLower() -in $Accounts) { return "$l".Trim() } }
}
function Get-CredentialDumps {
    $acc = Get-AccountNames; if (-not $acc) { return }
    $files = @($CredDumpRoots | Where-Object { Test-Path $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Force -ErrorAction SilentlyContinue }) +
             @($CredDumpTop | ForEach-Object { Get-ChildItem -LiteralPath $_ -File -Force -ErrorAction SilentlyContinue })
    $files | Where-Object { $_.Length -gt 0 -and $_.Length -lt 1MB -and $_.Extension.TrimStart('.').ToLower() -in ($TextExt + 'dat', 'out', '') -and
                            $_.FullName -notmatch '\\ProgramData\\(Microsoft|Package Cache|regid\.|USOShared|USOPrivate|ssh\\)|CyberPatriot|CCSClient|Bluefire|cp-quarantine|cp-log-' } |
        ForEach-Object { $l = Test-CredentialLines @(Get-Content -LiteralPath $_.FullName -TotalCount 200 -ErrorAction SilentlyContinue) $acc
                         if ($l) { [pscustomobject]@{ File = $_; Line = $l } } }
}

# Same as Get-QuestionText in CyberPatriot-Toolkit.ps1 (this script runs on its own).
# The question without its ANSWER lines and without example text (CyberPatriot files show an example answer, e.g.
# "EXAMPLE: C:\Windows\System32\cmd.exe" - its path, hash or encoded string must not be solved instead of the real one).
function Get-QuestionText($Text) {
    $out = @(); $inExample = $false
    foreach ($l in $Text -split "`r?`n") {
        if ($l -match '^\s*ANSWER\s*:') { $inExample = $false; continue }
        if ($l -match '(?i)^\s*(examples?|e\.g\.?|for example|sample answer)\s*:?\s*$') { $inExample = $true; continue }   # label alone: example block follows
        if ($inExample) { if ($l.Trim()) { continue } else { $inExample = $false } }
        $l = $l -replace '(?i)\((\s*(e\.g\.?|eg|for example|examples?)\b[^)]*)\)', '' -replace '(?i)\b(examples?|e\.g\.|for example|sample answer)(\s*:|\s+-\s).*$', ''
        $out += $l
    }
    $out -join "`n"
}
# Same as Get-ScoredStart in CyberPatriot-Toolkit.ps1: real CyberPatriot files open with an example question
# (the Lone Ranger's horse, "ANSWER: Silver") above a ruler; only the text below the last ruler is the question.
function Get-ScoredPart($Text) {
    $at = 0
    foreach ($m in [regex]::Matches($Text, '(?im)^[ \t]*(?:[=\-_*#]{20,}|.*\bscored question (?:appears|is|begins|starts) below\b.*)[ \t]*\r?$')) {
        if ($Text.Substring($m.Index + $m.Length) -match '(?im)^[ \t]*ANSWER[ \t]*:') { $at = $m.Index + $m.Length }
    }
    $Text.Substring($at)
}
# A script that a task, Run key or service starts from outside Windows is printed (up to 40 lines of a file up to 16 KB):
# questions ask what it does ("on which port does it listen", "which host does it contact"). -EncodedCommand is decoded.
function Get-StartedScripts([string]$CommandLine) {
    foreach ($m in [regex]::Matches($CommandLine, '(?i)(?:"([^"]+\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py))"|([A-Za-z]:\\[^\s"]+\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py)))')) {
        $f = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        if ($f -notmatch '(?i)^[A-Z]:\\(Windows|Program Files( \(x86\))?|Bluefire)\\') { $f }
    }
}
# The scripts a command starts, printed, and the scripts those start in turn (by full path, or by name beside the script), three deep.
function Show-StartedScript([string]$CommandLine, [int]$Depth = 0, [hashtable]$Seen = @{}, [string]$Dir = '') {
    if ($CommandLine -match '(?i)[-/]e(?:c|n[a-z]*)?\s+"?([A-Za-z0-9+/=]{16,})') {
        try { W "      encoded command: $([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($matches[1])))" } catch { } }
    $ext = 'ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py'
    $files = @(Get-StartedScripts $CommandLine
        if ($Dir) { foreach ($m in [regex]::Matches($CommandLine, "(?i)(?<![\\/:\w.-])([\w.-]+\.(?:$ext))(?![\w.])")) { $p = Join-Path $Dir $m.Groups[1].Value; if (Test-Path -LiteralPath $p -PathType Leaf) { $p } } })
    $pad = '      ' + '    ' * $Depth
    foreach ($f in $files | Select-Object -Unique) {
        if ($Seen.ContainsKey($f.ToLower())) { continue }; $Seen[$f.ToLower()] = $true
        $i = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
        if (-not $i) { W "${pad}script $f (not found)"; continue }
        if ($i.Length -gt 16KB) { W "${pad}script $f ($($i.Length) bytes, too long to print)"; continue }
        W "${pad}script $f ($($i.Length) bytes$(if ($Depth) { ', started by the script above' })):"
        $body = @(Read-Lines $f)
        Show-Lines $body 40 "$pad  "
        if ($Depth -ge 2) { continue }
        # %~dp0 is the script's own folder: the name after it is found beside the script
        foreach ($l in $body) { if ("$l" -notmatch '^\s*(@?rem\b|::|#|'')') { Show-StartedScript ([Environment]::ExpandEnvironmentVariables(("$l" -replace '(?i)%~dp0\\?', ''))) ($Depth + 1) $Seen (Split-Path -Parent $i.FullName) } }
    }
}
# Group Policy startup, shutdown, logon and logoff scripts (scripts.ini and psscripts.ini, hidden files): each entry, then the script
# with its first lines and the scripts it calls in turn (call, start, powershell -File, cscript ...). A script named without a folder
# lies in the Scripts\<Startup|Logon|...> folder beside the file. Dirs: objects with Dir (the Scripts folder) and Scope.
function Show-GpScripts([object[]]$Dirs) {
    $n = 0
    foreach ($d in $Dirs) { foreach ($ini in 'scripts.ini', 'psscripts.ini') {
        $f = Join-Path $d.Dir $ini; if (-not (Test-Path -LiteralPath $f)) { continue }
        $sec = ''; $cmd = [ordered]@{}; $par = @{}
        foreach ($l in @(Read-Lines $f)) {
            $t = "$l".Trim([char]0xFEFF, ' ', "`t")
            if ($t -match '^\[(.+)\]$') { $sec = $Matches[1] } elseif ($t -match '^(\d+)CmdLine=(.*)$') { $cmd["$sec|$($Matches[1])"] = $Matches[2].Trim() } elseif ($t -match '^(\d+)Parameters=(.*)$') { $par["$sec|$($Matches[1])"] = $Matches[2].Trim() }
        }
        foreach ($k in @($cmd.Keys)) {
            $kind = ($k -split '\|')[0]; $c = "$($cmd[$k])".Trim('"'); if (-not $c) { continue }; $n++
            W "  $($d.Scope) $kind ($ini): $c $($par[$k])"
            $dir = Join-Path $d.Dir $kind
            if ($c -match '^(.+)\\([^\\]+)$') { $dir = $Matches[1]; $c = $Matches[2] }   # a full path: its own folder (Windows' folders too)
            Show-StartedScript ([Environment]::ExpandEnvironmentVariables("`"$c`" $($par[$k])")) 0 @{} $dir
        }
    } }
    if (-not $n) { W '  (none)' }
}
# An IIS application pool can start a program when a worker fails (failure orphanActionExe, autoShutdownExe): each such
# command, the pool's rapid-fail protection, and the scripts the command starts.
function Show-IisPoolCommands([string]$File) {
    $x = New-Object Xml; $x.XmlResolver = $null
    try { $x.Load($File) } catch { W "  (could not read $File : $($_.Exception.Message))"; return }
    $n = 0
    foreach ($fl in @($x.SelectNodes('//system.applicationHost/applicationPools/*/failure'))) {
        $p = $fl.ParentNode; $pool = if ($p.LocalName -eq 'add') { "application pool '$($p.GetAttribute('name'))'" } else { 'application pool defaults' }
        $rf = $fl.GetAttribute('rapidFailProtection'); $ow = $fl.GetAttribute('orphanWorkerProcess')
        foreach ($k in 'orphanAction', 'autoShutdown') {
            $exe = $fl.GetAttribute("${k}Exe"); if (-not $exe) { continue }; $n++
            $cmd = "$exe $($fl.GetAttribute("${k}Params"))".Trim()
            W "  $pool : $k command: $cmd   (orphanWorkerProcess '$ow', rapidFailProtection '$rf')"
            $e = [Environment]::ExpandEnvironmentVariables($exe.Trim('"'))
            if (Test-Path -LiteralPath $e -PathType Leaf) { W "      program $e ($((Get-Item -LiteralPath $e -Force).Length) bytes)" } else { W "      program $e (not found)" }
            Show-StartedScript ([Environment]::ExpandEnvironmentVariables($cmd)) 0 @{} (Split-Path -Parent $e)
        }
    }
    if (-not $n) { W '  (no application pool starts a program on failure)' }
}
# What starts a task, and when: "Daily start 2026-01-05T03:15:00, repeats every PT15M".
function Get-TriggerText($t) {
    $x = "$($t.CimClass.CimClassName)" -replace '^MSFT_Task|Trigger$', ''; if (-not $x) { $x = 'Monthly or other' }
    if ($t.UserId) { $x += " of $($t.UserId)" }
    if ($t.StartBoundary) { $x += " start $($t.StartBoundary)" }
    if ($t.DaysInterval -gt 1) { $x += ", every $($t.DaysInterval) days" }
    if ($t.WeeksInterval -gt 1) { $x += ", every $($t.WeeksInterval) weeks" }
    if ($t.DaysOfWeek) { $x += ', on ' + (@(0..6 | Where-Object { $t.DaysOfWeek -band (1 -shl $_) } | ForEach-Object { [DayOfWeek]$_ }) -join ' ') }
    if ($t.Delay) { $x += ", delay $($t.Delay)" }
    if ($t.Repetition.Interval) { $x += ", repeats every $($t.Repetition.Interval)" }
    if ($t.Enabled -eq $false) { $x += ' (switched off)' }
    $x
}
$script:Tasks = $null
function Get-Tasks { if ($null -eq $script:Tasks) { $script:Tasks = @(Get-ScheduledTask) }; $script:Tasks }
function Show-Task($t) {
    # Questions ask "runs as SYSTEM at every logon": show who it runs as and what starts it.
    $trig = ($t.Triggers | ForEach-Object { Get-TriggerText $_ }) -join '; '
    W "  $($t.TaskPath)$($t.TaskName) -> $($t.Actions.Execute) $($t.Actions.Arguments)   [runs as $($t.Principal.UserId)$($t.Principal.GroupId) $($t.Principal.RunLevel); trigger $trig]"
    foreach ($a in @($t.Actions)) { Show-StartedScript "$($a.Execute) $($a.Arguments)" }
}
# A command line that names a file outside Windows and Program Files (Windows' folders anyone may write to count as outside), a file on
# another computer, or an encoded command; also PowerShell and the like, or a web address: none of Windows' own tasks under \Microsoft\ has one.
function Test-OutsideWindows([string]$CommandLine) {
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine)
    foreach ($m in [regex]::Matches($c, '(?i)(?<![A-Z])[A-Z]:\\(?=([^"]*))')) {
        if ($m.Groups[1].Value -notmatch '(?i)^(Windows(?!\\(Temp|Tasks|Tracing|Debug|System32\\Tasks|System32\\spool\\drivers\\color)\\)(\\|\s|$)|Program Files( \(x86\))?\\|ProgramData\\Microsoft\\Windows Defender\\)') { return $true }
    }
    $c -match '(?i)\b(https?|ftp)://|\b(powershell|pwsh|mshta|certutil|bitsadmin|curl|ncat|nc)(\.exe)?\b' -or $c -match '(?<![\w\\:])\\\\[\w.-]+\\' -or $c -match '(?i)[-/]e(?:c|n[a-z]*)?\s+"?[A-Za-z0-9+/=]{16,}'
}
# What is wrong with a TelemetryController Command (CompatTelRunner starts it as SYSTEM): Windows' own run a Microsoft-signed
# program directly in System32 or SysWOW64 with bare DLL names. Windows\Temp, Windows\Tasks and other Windows folders do not count.
function Get-TelemetryOdd([string]$Cmd) {
    $e = [Environment]::ExpandEnvironmentVariables("$Cmd").Trim(); $win = "$env:windir".TrimEnd('\')
    # Most of Windows 11's own entries give only an entry point CompatTelRunner calls in its own DLL (RunUpdate): bare words, no path.
    if ($e -match '^[A-Za-z_][A-Za-z0-9_]*(\s+[A-Za-z0-9_]+)*$' -and -not (Get-Command -CommandType Application -Name ($e -split '\s+')[0] -ErrorAction SilentlyContinue)) { return }
    $first = if ($e -match '^"([^"]+)"') { $Matches[1] } elseif ($e -match '(?i)^(\S+?\.(exe|com|cmd|bat|ps1|vbs|js|dll))(\s|$)') { $Matches[1] } else { ($e -split '\s+')[0] }
    $paths = @(@($first) + @([regex]::Matches($e, '(?i)(?:[a-z]:\\|\\\\)(?:(?![a-z]:\\)[^"<>|*?\r\n])+?\.(exe|dll|com|scr|cmd|bat|ps1|vbs|vbe|js|jse|wsf|hta|cpl|msi)\b') | ForEach-Object { $_.Value }) | Where-Object { $_ } | Select-Object -Unique)
    foreach ($p in $paths) { $q = "$p".Trim('"'); if ($q -notmatch '[\\/]') { $q = "$win\System32\$q" }
        if ($q -notmatch "(?i)^$([regex]::Escape($win))\\(System32|SysWOW64)\\[^\\]+$") { "$p is not in System32"; continue }
        $sg = try { Get-AuthenticodeSignature -LiteralPath $q -ErrorAction Stop } catch { $null }
        if (-not $sg -or "$($sg.Status)" -ne 'Valid' -or "$($sg.SignerCertificate.Subject)" -notmatch 'O=Microsoft') { "$p is not signed by Microsoft" } }
    if ($e -match '(?i)https?://|javascript:|\s-e(nc|ncodedcommand)?\s|frombase64') { 'it downloads or runs inline code' }
}
# Every TelemetryController entry; one that is not Windows' own is marked, and the scripts it starts are printed.
function Show-TelemetryCommands {
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController' -ErrorAction SilentlyContinue)) {
        $c = "$((Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).Command)".Trim(); if (-not $c) { continue }
        $odd = @(Get-TelemetryOdd $c)
        if ($odd) { W "  $($k.PSChildName): Command = $c   <- NOT Windows' own: $($odd -join '; ')"; Show-StartedScript $c } else { W "  $($k.PSChildName): Command = $c" } }
}
# Run, RunOnce and Policies\Explorer\Run of the computer and of every user. Value names come from the key itself: the properties
# of Get-ItemProperty mix in PowerShell's own (PSPath, ...), and leaving out PS* hid values named that way.
function Show-RunKeys {
    $roots = [ordered]@{ 'HKLM' = 'Registry::HKEY_LOCAL_MACHINE' }; $loaded = @()
    foreach ($h in Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' }) {
        $sid = $h.PSChildName; $loaded += $sid
        $who = try { ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value } catch { "unknown account $sid" }
        $roots["HKU $who"] = "Registry::HKEY_USERS\$sid"
    }
    foreach ($r in $roots.Keys) {
        foreach ($s in 'Software\Microsoft', 'Software\WOW6432Node\Microsoft') {
            foreach ($k in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
                $key = Get-Item -LiteralPath "$($roots[$r])\$s\Windows\CurrentVersion\$k"; if (-not $key) { continue }
                foreach ($v in $key.GetValueNames()) { $d = "$($key.GetValue($v))"; W "  $r $k$(if ($s -match 'WOW') { ' (32-bit)' }) : $v = $d"; Show-StartedScript $d }
            }
        }
    }
    $away = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' -and $_.PSChildName -notin $loaded } |
        ForEach-Object { "$($_.GetValue('ProfileImagePath'))".Split('\')[-1] })
    if ($away) { W "  (not signed in, so their own Run keys were not read: $($away -join ', '))" }
}
# Automatic sign-in: the account, and the password Windows keeps for it as plain text.
function Show-AutoLogon {
    $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ("$($w.AutoAdminLogon)" -eq '1' -or $w.DefaultPassword) { W "Automatic sign-in (Winlogon): AutoAdminLogon = $($w.AutoAdminLogon)  DefaultUserName = $($w.DefaultUserName)  DefaultPassword = $($w.DefaultPassword)" }
}
# Every program that listens, also a second one on the same port. A script host says nothing by its path: its command line does.
function Show-ListeningPorts {
    foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort, LocalAddress, OwningProcess -Unique) {
        $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; $cmd = "$((Get-CimInstance Win32_Process -Filter "ProcessId=$($c.OwningProcess)" -ErrorAction SilentlyContinue).CommandLine)"
        W ("  {0,-6} {1,-16} {2,-20} {3}" -f $c.LocalPort, $c.LocalAddress, $p.ProcessName, $(if ($cmd) { $cmd } else { $p.Path }))
    }
}
# Listening sockets (TCP, and UDP) with the command line of the program and of up to three programs above it: a listener a task
# starts through cmd or a script is found by any of them.
$script:ListenRows = $null
function Get-ListenRows {
    if ($null -ne $script:ListenRows) { return $script:ListenRows }
    $procs = @{}; foreach ($w in @(try { Get-CimInstance Win32_Process -ErrorAction Stop } catch { })) { if ($w) { $procs[[int]$w.ProcessId] = $w } }
    $row = { param($proto, $c)
        $id = [int]$c.OwningProcess; $w = $procs[$id]; $cmds = @(); $x = $w; $seen = @{}
        for ($i = 0; $x -and $i -lt 4 -and -not $seen.ContainsKey([int]$x.ProcessId); $i++) {
            $seen[[int]$x.ProcessId] = 1; if ($x.CommandLine) { $cmds += "$($x.CommandLine)" }
            $up = $procs[[int]$x.ParentProcessId]   # a parent made after the child is another program that got the same number
            if ($up -and $up.CreationDate -and $x.CreationDate -and $up.CreationDate -gt $x.CreationDate) { $up = $null }; $x = $up
        }
        [pscustomobject]@{ Proto = $proto; Port = $c.LocalPort; Address = $c.LocalAddress; Pid = $id; Name = "$($w.Name)" -replace '(?i)\.exe$'; Cmd = "$($w.CommandLine)"; Cmds = $cmds } }
    $script:ListenRows = @(
        foreach ($c in @(try { Get-NetTCPConnection -State Listen -ErrorAction Stop } catch { }) | Where-Object { $_ } | Sort-Object LocalPort, LocalAddress, OwningProcess -Unique) { & $row 'TCP' $c }
        foreach ($c in @(try { Get-NetUDPEndpoint -ErrorAction Stop } catch { }) | Where-Object { $_ } | Sort-Object LocalPort, LocalAddress, OwningProcess -Unique) { & $row 'UDP' $c })
    $script:ListenRows
}
function Get-CommandKey([string]$c) { ([Environment]::ExpandEnvironmentVariables($c) -replace '"', '' -replace '\s+', ' ').Trim().ToLower() }
function Get-CommandProgram([string]$c) {
    $c = [Environment]::ExpandEnvironmentVariables($c).Trim(); $e = if ($c -match '^"([^"]+)"') { $Matches[1] } else { ($c -split '\s+', 2)[0] }
    $e = $e.ToLower(); if ($e -notmatch '\.\w+$') { $e += '.exe' }; $e
}
# The scripts a task action names, and the ones those scripts name (by full path or beside them).
function Get-ActionScripts([string]$Execute, [string]$Arguments) {
    $files = @(Get-StartedScripts ([Environment]::ExpandEnvironmentVariables("$Execute $Arguments")))
    $files + @(foreach ($f in $files) { $dir = Split-Path -Parent $f
        foreach ($l in @(Read-Lines $f)) { Get-StartedScripts "$l"
            foreach ($m in [regex]::Matches("$l", '(?i)(?<![\\/:\w.-])([\w.-]+\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py))(?![\w.])')) { $p = Join-Path $dir $m.Groups[1].Value; if (Test-Path -LiteralPath $p -PathType Leaf) { $p } } } })
}
# Is the listener started by this task action? A script of the action (Get-ActionScripts) is in the listener's command line or a
# parent's; without a script the program and its arguments are the same.
function Test-ListenerOfAction([string]$Execute, [string]$Arguments, [string[]]$Files, $Row) {
    $a = Get-CommandKey $Arguments; $prog = Get-CommandProgram $Execute
    foreach ($c in @($Row.Cmds)) {
        $k = Get-CommandKey $c; if (-not $k) { continue }
        if ($Files) { if (@($Files | Where-Object { $k.Contains((Get-CommandKey $_)) }).Count) { return $true }; continue }
        $cp = Get-CommandProgram $c
        $same = if ($prog -match '\\') { $cp -eq $prog } else { ($cp -split '\\')[-1] -eq $prog }
        if ($same -and ($a -and $k.EndsWith(" $a") -or (-not $a -and $prog -match '\\'))) { return $true }
    }
    $false
}
# A question about a task that starts at boot or a script that listens: the tasks that start something at boot from outside Windows,
# and every task whose program listens, each with the script it runs and the listener beside it (port, address, command line).
# -Listen: also the listeners of script hosts no task explains, with their scripts.
function Show-TaskListeners([switch]$Boot, [switch]$Listen) {
    $rows = @(Get-ListenRows); $used = @{}; $n = 0
    foreach ($t in Get-Tasks) {
        $acts = @($t.Actions | Where-Object { $_.Execute })
        if ($t.TaskPath -like '\Microsoft\*' -and -not (Test-OutsideWindows (($acts | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' "" '))) { continue }   # Windows' own
        $atBoot = @($t.Triggers | Where-Object { "$($_.CimClass.CimClassName)" -match 'Boot' }).Count -gt 0
        $acts = @($acts | ForEach-Object { [pscustomobject]@{ Execute = "$($_.Execute)"; Arguments = "$($_.Arguments)"; Files = @(Get-ActionScripts $_.Execute $_.Arguments) } })
        $match = @($rows | Where-Object { $r = $_; @($acts | Where-Object { Test-ListenerOfAction $_.Execute $_.Arguments $_.Files $r }).Count })
        if (-not $match -and -not ($Boot -and $atBoot)) { continue }
        $n++; if ($n -eq 1) { W '    TASKS that start at boot from outside Windows, or whose program listens (the listener found by command line):' }
        Show-Task $t
        foreach ($r in $match) { $used["$($r.Proto) $($r.Port) $($r.Pid)"] = 1; W "      LISTENER $($r.Proto) port $($r.Port) on $($r.Address) - $($r.Name) pid $($r.Pid): $($r.Cmd)" }
        if (-not $match) { W '      (nothing it started listens now)' }
    }
    if (-not $Listen) { return }
    foreach ($r in $rows | Where-Object { -not $used.ContainsKey("$($_.Proto) $($_.Port) $($_.Pid)") -and $_.Cmd -and ($_.Name -match '(?i)^(powershell|pwsh|wscript|cscript|cmd|mshta|python\w*|perl|ruby|node|java|javaw)$' -or @(Get-StartedScripts $_.Cmd).Count) }) {
        W "    LISTENER $($r.Proto) port $($r.Port) on $($r.Address) - $($r.Name) pid $($r.Pid) (no task starts it): $($r.Cmd)"; Show-StartedScript $r.Cmd
    }
}
# A file in a Startup folder: a shortcut's target, the first lines of a script or text, the size of anything else.
function Show-StartupFile($f) {
    if ($f.Extension -eq '.lnk') {
        $l = (New-Object -ComObject WScript.Shell).CreateShortcut($f.FullName); $c = "$($l.TargetPath) $($l.Arguments)".Trim()
        W "  $($f.FullName)   -> $c"; Show-StartedScript $c   # nothing after the arrow: it points to something that is not a file
    }
    elseif ($f.Extension -match '^\.(txt|url|cmd|bat|ps1|psm1|vbs|vbe|js|jse|wsf|hta|py|ini|reg)$') { W "  $($f.FullName)   -> $((Read-Lines $f.FullName | Select-Object -First 5) -join ' | ')" }
    else { W "  $($f.FullName)   ($($f.Length) bytes)" }
}
# Browser history databases store each page's URL with its title right after it (SQLite record), often in the -wal file.
# Rows are read as records (Read-BrowserRows). What is left, such as deleted rows, is shown as raw text: the printable text
# that follows a URL is kept with it, spaces included, up to a sensible length ("Uploaded: recipes.zip" is a page title).
# The encoded parts of an address: percent-encoding and base64 in its path or query (an uploaded file's name, a search, a
# command) are printed in plain text under it.
function Show-UrlDecoded([string]$Url, [string]$Indent = '    ') {
    $plain = $Url -replace '\+', ' '
    if ($Url -match '%[0-9A-Fa-f]{2}') { $u = try { [Uri]::UnescapeDataString($plain) } catch { '' }; if ($u -and $u -ne $Url) { W "$Indent  decoded: $u" } }
    $rest = ($Url -replace '^[a-z]+://[^/?#]*', '')
    foreach ($part in ($rest -split '[/?&=#;]')) {
        $t = try { [Uri]::UnescapeDataString($part) } catch { $part }
        $t = $t -replace '-', '+' -replace '_', '/'
        if ($t.Length -lt 8 -or $t -notmatch '^[A-Za-z0-9+/]+={0,2}$' -or $t -match '^[0-9a-fA-F]+$') { continue }
        $t = $t.TrimEnd('='); $t += '=' * ((4 - $t.Length % 4) % 4)
        $d = Get-DecodedText $t
        if ($d -and $d.Kind -eq 'base64' -and $d.Text.Trim().Length -ge 4) { W "$Indent  base64 '$part' -> $($d.Text.Trim())" }
    }
}
function Get-HistoryEntries([string]$Text) {
    [regex]::Matches($Text, 'https?://[A-Za-z0-9._~:/?#\[\]@!$&''()*+,;=%-]{4,180}[ -~]{0,160}') | ForEach-Object { $_.Value.TrimEnd() }
}
# The columns of moz_places, by name from the table's definition in the file: a places.sqlite made by another program can have fewer
# columns than Firefox's own (url, title, visit_count, last_visit_date in other places).
function Get-MozPlacesColumns([byte[]]$b) {
    $t = [Text.Encoding]::ASCII.GetString($b, 0, [Math]::Min($b.Length, 262144))
    $m = [regex]::Match($t, '(?i)CREATE TABLE\s+["`\[]?moz_places["`\]]?\s*\('); if (-not $m.Success) { return }
    $d = 1; $i = $m.Index + $m.Length; $s = $i
    while ($i -lt $t.Length -and $d -gt 0) { if ($t[$i] -eq '(') { $d++ } elseif ($t[$i] -eq ')') { $d-- } elseif ([int]$t[$i] -lt 9) { return }; $i++ }
    if ($d) { return }
    $cols = @(); $d = 0; $part = ''
    foreach ($ch in $t.Substring($s, $i - 1 - $s).ToCharArray()) { if ($ch -eq '(') { $d++ } elseif ($ch -eq ')') { $d-- }; if ($ch -eq ',' -and -not $d) { $cols += $part; $part = '' } else { $part += $ch } }
    $cols += $part
    $names = @($cols | ForEach-Object { ($_.Trim() -split '\s+')[0].Trim('"', '`', '[', ']') } | Where-Object { $_ -notmatch '(?i)^(PRIMARY|UNIQUE|CHECK|FOREIGN|CONSTRAINT)$' })
    $url = [array]::IndexOf([string[]]$names, 'url'); $last = [array]::IndexOf([string[]]$names, 'last_visit_date'); if ($url -lt 0 -or $last -lt 0) { return }
    @{ Count = $names.Count; Url = $url; Last = $last; Title = [array]::IndexOf([string[]]$names, 'title'); Visits = [array]::IndexOf([string[]]$names, 'visit_count') }
}
# Rows of the tables that matter in a History (Chrome, Edge) or places.sqlite (Firefox) file or its -wal, found by their shape on the
# database's leaf pages. Rows go into $Found; their bytes are cleared, so the raw search afterwards finds only what is not in a row.
function Read-BrowserRows([byte[]]$b, [hashtable]$Found) {
    if ($b.Length -lt 512) { return }
    $wal = $b[0] -eq 0x37 -and $b[1] -eq 0x7F -and $b[2] -eq 0x06
    if ($wal) { $size = $b[8] * 16777216 + $b[9] * 65536 + $b[10] * 256 + $b[11]; $first = 56; $step = $size + 24 }
    elseif ([Text.Encoding]::ASCII.GetString($b, 0, 15) -eq 'SQLite format 3') { $size = $b[16] * 256 + $b[17]; if ($size -eq 1) { $size = 65536 }; $first = 0; $step = $size }
    else { return }
    if ($size -lt 512 -or $size -gt 65536) { return }
    if (-not $wal -and -not $Found.Moz) { $Found.Moz = Get-MozPlacesColumns $b }
    $moz = $Found.Moz
    $clock = [Diagnostics.Stopwatch]::StartNew()
    for ($pg = $first; $pg + $size -le $b.Length; $pg += $step) {
        if ($b[$pg] -ne 13) { continue }   # only leaf pages of tables hold rows
        if ($clock.Elapsed.TotalSeconds -gt 60) { W '    (a very big file: the rest of it is only shown as raw text)'; return }
        # Pages of an earlier round of the log (other salt than its header) are older than the database: they only add rows it lost.
        $old = $wal -and [BitConverter]::ToInt64($b, $pg - 16) -ne [BitConverter]::ToInt64($b, 16)
        $cells = $b[$pg + 3] * 256 + $b[$pg + 4]; if (8 + 2 * $cells -gt $size) { continue }
        for ($i = 0; $i -lt $cells; $i++) {
            $c = $start = $pg + $b[$pg + 8 + 2 * $i] * 256 + $b[$pg + 9 + 2 * $i]
            [long]$len = 0; do { $x = $b[$c++]; $len = ($len -shl 7) -bor ($x -band 127) } while ($x -band 128)
            [long]$row = 0; do { $x = $b[$c++]; $row = ($row -shl 7) -bor ($x -band 127) } while ($x -band 128)
            # a long row keeps only its first part on this page
            $local = $len
            if ($len -gt $size - 35) { $min = [Math]::Floor(($size - 12) * 32 / 255) - 23; $local = $min + ($len - $min) % ($size - 4); if ($local -gt $size - 35) { $local = $min } }
            $end = [Math]::Min($c + $local, $pg + $size); $p = $c
            [long]$hl = 0; do { $x = $b[$p++]; $hl = ($hl -shl 7) -bor ($x -band 127) } while ($x -band 128)
            $he = $c + $hl; if ($hl -lt 4 -or $hl -gt 200 -or $he -gt $end) { continue }
            $types = @(while ($p -lt $he) { [long]$t = 0; do { $x = $b[$p++]; $t = ($t -shl 7) -bor ($x -band 127) } while ($x -band 128 -and $p -lt $he); $t })
            $n = $types.Count
            # a visit row (Firefox moz_historyvisits, Chrome visits) holds numbers only where the others hold text
            $visit = $n -ge 6 -and $types[0] -eq 0 -and -not @($types[1..3] | Where-Object { $_ -ge 12 }).Count
            $place = $moz -and $moz.Count -lt 10 -and $n -le $moz.Count -and $n -gt $moz.Last -and $types[$moz.Url] -ge 13
            if (-not ($n -eq 3 -and $types[2] -ge 13) -and -not ($n -ge 7 -and ($types[1] -ge 13 -or $types[3] -ge 13)) -and -not $visit -and -not $place) { continue }
            $v = @(foreach ($t in $types) {
                $w = if ($t -ge 12) { [Math]::Floor(($t - 12) / 2) } else { (0, 1, 2, 3, 4, 6, 8, 8, 0, 0, 0, 0)[$t] }
                if ($t -ge 13 -and $t % 2) { if ($p -lt $end) { [Text.Encoding]::UTF8.GetString($b, $p, [Math]::Min($w, $end - $p)) } else { '' } }
                elseif ($t -ge 1 -and $t -le 6) { [long]$num = 0; for ($j = $p; $j -lt $p + $w; $j++) { $num = ($num -shl 8) -bor $b[$j] }; $num }
                elseif ($t -eq 7) { $d8 = [byte[]]$b[$p..($p + 7)]; [Array]::Reverse($d8); [long][BitConverter]::ToDouble($d8, 0) }
                elseif ($t -eq 9) { 1 } elseif ($t -eq 8) { 0 } else { $null }
                $p += $w
            })
            $url = '^(https?|ftp|file)://'
            if ($old -and ($Found.Visits["$row $($v[1])"] -or $Found.Downloads["$row $($v[1])"] -or $Found.Saved["$row"] -or ($visit -and $Found.Times["$row"]))) { }
            # a moz_places row of a file whose table is not Firefox's own: its columns by name (last_visit_date counts from 1970)
            elseif ($place -and "$($v[$moz.Url])" -match '^(https?|ftp|file)://.') {
                $lv = $v[$moz.Last]; $Found.Visits["$row $($v[$moz.Url])"] = @{ Url = $v[$moz.Url]; Title = $(if ($moz.Title -ge 0) { $v[$moz.Title] }); Count = $(if ($moz.Visits -ge 0) { $v[$moz.Visits] }); Time = if ($lv -gt 0) { $lv + 11644473600000000 } }; $Found.Places["$row"] = $v[$moz.Url] }
            elseif ($n -in 7, 8 -and "$($v[1])" -match $url) { $Found.Visits["$row $($v[1])"] = @{ Url = $v[1]; Title = $v[2]; Count = $v[3]; Time = $v[5] }; $Found.Places["$row"] = $v[1] }
            elseif ($n -ge 10 -and "$($v[1])" -match $url) { $Found.Visits["$row $($v[1])"] = @{ Url = $v[1]; Title = $v[2]; Count = $v[4]; Time = if ($v[8]) { $v[8] + 11644473600000000 } }; $Found.Places["$row"] = $v[1] }
            elseif ($n -ge 15 -and "$($v[2])|$($v[3])" -match '(^|\|)([A-Za-z]:\\|\\\\)') {
                $Found.Downloads["$row $($v[1])"] = @{ Row = "$row"; Path = $(if ($v[3]) { $v[3] } else { $v[2] }); Time = $v[4]; Pages = @($v | Where-Object { "$_" -match $url } | Select-Object -Unique) } }
            elseif ($n -eq 3 -and "$($v[2])" -match $url) { $Found.Chains["$($v[0])"] = @(@($Found.Chains["$($v[0])"]) + $v[2] | Where-Object { $_ } | Select-Object -Unique) }
            elseif ($n -eq 9 -and "$($v[3])" -match '^file:///') { $Found.Saved["$row"] = @{ Place = "$($v[1])"; Path = $v[3]; Time = if ($v[7]) { $v[7] + 11644473600000000 } } }
            # one visit: Firefox counts microseconds from 1970 (place, time in columns 3 and 4), Chrome from 1601 (address, time in 2 and 3)
            elseif ($visit -and $n -le 9 -and $v[3] -gt 1e15 -and $v[3] -lt 4e15 -and $v[2] -gt 0) { $Found.Times["$row"] = @{ Place = "$($v[2])"; Time = $v[3] + 11644473600000000 } }
            elseif ($visit -and $n -ge 10 -and $v[2] -gt 1.2e16 -and $v[2] -lt 1.5e16 -and $v[1] -gt 0) { $Found.Times["$row"] = @{ Place = "$($v[1])"; Time = $v[2] } }
            else { continue }
            [Array]::Clear($b, $start, $end - $start)
        }
    }
}
# A browser's database is read from a copy in TEMP (the running browser may hold it locked); when no copy can be made, it is read
# shared, and last through a shadow copy (esentutl /vss). The file itself is never opened for writing.
function Read-BrowserBytes([string]$Path) {
    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), "cp-history-$PID-$([guid]::NewGuid().ToString('N'))")
    try {
        try { Copy-Item -LiteralPath $Path -Destination $tmp -Force -ErrorAction Stop; return , (Read-Bytes $tmp) } catch { }
        try { return , (Read-Bytes $Path) } catch { $why = $_.Exception.Message }
        if (Get-Command esentutl.exe -ErrorAction SilentlyContinue) { & esentutl.exe /y $Path /vss /d $tmp 2>&1 | Out-Null; if (Test-Path -LiteralPath $tmp) { return , (Read-Bytes $tmp) } }
        throw "could not read $Path ($why)"
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
# The visited addresses of one History (Chromium) or places.sqlite (Firefox) file and its -wal, each once: the rows with their last
# visit's time (microseconds from 1601), then the addresses only found as raw text (deleted rows), without a time.
function Get-BrowserVisits([string]$Database) {
    $found = @{ Visits = @{}; Downloads = @{}; Chains = @{}; Places = @{}; Saved = @{}; Times = @{} }
    $raw = foreach ($f in @($Database, "$Database-wal")) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try { $b = Read-BrowserBytes $f } catch { continue }
        try { Read-BrowserRows $b $found } catch { }
        Get-HistoryEntries ([Text.Encoding]::ASCII.GetString($b)) }
    $seen = @{}
    foreach ($x in @($found.Visits.Values | Sort-Object { $_.Time } -Descending)) { if (-not $seen[$x.Url]) { $seen[$x.Url] = 1; [pscustomobject]@{ Time = $x.Time; Url = $x.Url } } }
    foreach ($r in @($raw)) { if ("$r" -match '^https?://[A-Za-z0-9._~:/?#\[\]@!$&''()*+,;=%-]+' -and -not $seen[$Matches[0]]) { $seen[$Matches[0]] = 1; [pscustomobject]@{ Time = $null; Url = $Matches[0] } } }
}
# A question about the browser history of an account ("Edge history", "Chrome history", "Firefox history", "browser history"): the
# addresses each of that account's profiles of that browser visited, newest first, at most 60 per file. No account named: every one.
function Show-QuestionBrowserHistory([string]$Body, [string]$Base = $ProfileBase) {
    $all = [ordered]@{ Edge = 'AppData\Local\Microsoft\Edge\User Data\*\History'; Chrome = 'AppData\Local\Google\Chrome\User Data\*\History'; Firefox = 'AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite' }
    $want = @($all.Keys | Where-Object { $Body -match "(?i)\b$_\b" }); if (-not $want) { $want = @($all.Keys) }
    $accounts = @(Get-ChildItem -LiteralPath $Base -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Where-Object { $_ -notin 'Public', 'Default', 'Default User', 'All Users' })
    $named = @($accounts | Where-Object { $Body -match "(?i)(?<![\w.-])$([regex]::Escape($_))(?![\w-])" }); if ($named) { $accounts = $named }
    $when = { param($t) try { if ($t -gt 0) { [DateTime]::FromFileTime($t * 10).ToString('yyyy-MM-dd HH:mm:ss') } else { '(no time)          ' } } catch { '(no time)          ' } }
    foreach ($u in $accounts) {
        $files = @(foreach ($br in $want) { Get-ChildItem -Path "$Base\$u\$($all[$br])" -File -Force -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Browser = $br; Path = $_.FullName } } })
        if (-not $files) { if ($named) { W "    (no $($want -join ' / ') history of $u)" }; continue }
        foreach ($f in $files) {
            $v = @(Get-BrowserVisits $f.Path)
            W "    BROWSER HISTORY of $u ($($f.Browser), $($v.Count) addresses$(if ($v.Count -gt 60) { ', the newest 60 shown' })): $($f.Path)"
            foreach ($x in $v | Select-Object -First 60) { W "      $(& $when $x.Time)  $($x.Url)" }
        }
    }
}
function Show-BrowserHistory([string]$Database) {
    W "  $Database"
    $found = @{ Visits = @{}; Downloads = @{}; Chains = @{}; Places = @{}; Saved = @{}; Times = @{} }
    # Recent visits are often still in the write-ahead log (-wal) or journal beside the database, not in the file itself.
    $raw = foreach ($f in @($Database, "$Database-wal", "$Database-journal")) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try { $b = Read-BrowserBytes $f; try { Read-BrowserRows $b $found } catch { W "    (rows of $(Split-Path $f -Leaf) could not all be read, see the raw text: $($_.Exception.Message))" }; Get-HistoryEntries ([Text.Encoding]::ASCII.GetString($b)) } catch { W "    (could not read $(Split-Path $f -Leaf): $($_.Exception.Message))" }
    }
    # Times count microseconds from 1601 (Firefox: from 1970, converted above).
    $when = { param($t) try { if ($t -gt 0) { [DateTime]::FromFileTime($t * 10).ToString('yyyy-MM-dd HH:mm:ss') } else { '(no time)' } } catch { '(no time)' } }
    foreach ($x in @($found.Visits.Values | Sort-Object { $_.Time }, { $_.Url })) { W "    $(& $when $x.Time)  $($x.Url)   title '$($x.Title)'   visits $($x.Count)"; Show-UrlDecoded $x.Url }
    # every single visit with its time (the line above has only the last one)
    $each = @($found.Times.Values | Where-Object { $found.Places[$_.Place] } | Sort-Object { $_.Time })
    if ($each) { W "    each visit ($($each.Count)$(if ($each.Count -gt 400) { ', the last 400 shown' })):"; $each | Select-Object -Last 400 | ForEach-Object { W "      $(& $when $_.Time)  VISIT $($found.Places[$_.Place])" } }
    foreach ($x in @($found.Downloads.Values | Sort-Object { $_.Time })) {
        $from = @($found.Chains[$x.Row] | Where-Object { $_ }); $pages = @($x.Pages | Where-Object { $_ -notin $from })
        W "    $(& $when $x.Time)  DOWNLOAD $($x.Path)$(if ($from) { "   from $($from -join ' -> ')" })$(if ($pages) { "   on page $($pages -join ', ')" })"
    }
    foreach ($x in @($found.Saved.Values | Sort-Object { $_.Time })) { W "    $(& $when $x.Time)  DOWNLOAD $([Uri]::UnescapeDataString($x.Path))   from $($found.Places[$x.Place])" }
    # Left over: rows that were deleted or lie elsewhere in the file. An index repeats the exact URL, with a few bytes after it.
    $known = New-Object 'Collections.Generic.HashSet[string]'; foreach ($x in $found.Visits.Values) { [void]$known.Add($x.Url) }
    $left = @($raw | Sort-Object -Unique | Where-Object { $e = $_; -not @(0..3 | Where-Object { $e.Length -gt $_ -and $known.Contains($e.Substring(0, $e.Length - $_)) }).Count })
    if ($left) { W '    other addresses in the file (raw text: the page title or other text can follow the address without a space):'; $left | ForEach-Object { W "      $_"; Show-UrlDecoded ($_ -split ' ')[0] '      ' } }
}
function Get-AccountSid([string]$Name) { try { ([Security.Principal.NTAccount]$Name).Translate([Security.Principal.SecurityIdentifier]).Value } catch { '(unknown)' } }
# Every account's PowerShell (PSReadLine) history, and the hosts its URLs name.
function Show-PsHistory([string]$Files = 'C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt') {
    $n = 0
    foreach ($h in Get-ChildItem $Files -Force -ErrorAction SilentlyContinue) {
        $hl = @(Read-Lines $h.FullName); $n++
        W "    HISTORY $((($h.FullName -split '\\Users\\')[-1] -split '\\')[0]) ($($hl.Count) commands$(if ($hl.Count -gt 40) { ', the last 40 shown' }), last written $($h.LastWriteTime)): $($h.FullName)"
        $hl | Select-Object -Last 40 | ForEach-Object { W "      $_" }
        $hosts = @([regex]::Matches(($hl -join "`n"), '(?i)\b(?:https?|ftp|sftp|ftps)://([^/\s"'':]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        if ($hosts) { W "      hosts in URLs: $($hosts -join ', ')" }
    }
    if (-not $n) { W '    (no PowerShell history files)' }
}
# The entries of the hosts file, in the folder Windows is told to read it from.
function Show-HostsFile([string]$Path) {
    if (-not $Path) {
        $d = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DataBasePath).DataBasePath; if (-not $d) { $d = "$env:windir\System32\drivers\etc" }
        $Path = Join-Path ([Environment]::ExpandEnvironmentVariables($d)) 'hosts'
    }
    $e = @(Read-Lines $Path | Where-Object { $_ -match '^\s*[^#\s]' })
    W "    HOSTS FILE $Path ($($e.Count) entries)"
    foreach ($l in $e) { W "      $($l.Trim())" }
}
# Files a business keeps: everything indexed outside Windows' own and programs' folders.
function Get-BusinessFiles { @(Get-AllFiles) -notmatch '(?i)\\(Windows|Program Files( \(x86\))?|ProgramData|\$Recycle\.Bin|AppData)\\' }
# A name for an address the question gives (IPv4 or MAC): the lines that hold it in the hosts file, in DHCP, lease, hosts and
# address files and in every table (CSV, TSV) the business keeps, with the table's header; a MAC found beside the address is
# looked up the same way. The DHCP server's leases and reservations and the neighbour cache are asked too.
function Show-AddressNames([string]$Text) {
    $want = @([regex]::Matches($Text, '(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)|\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b') | ForEach-Object Value | Sort-Object -Unique)
    if (-not $want) { return }
    $d = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name DataBasePath -ErrorAction SilentlyContinue).DataBasePath
    if (-not $d) { $d = "$env:windir\System32\drivers\etc" }
    $files = @(@(Join-Path ([Environment]::ExpandEnvironmentVariables($d)) 'hosts') + @(Get-BusinessFiles | Where-Object {
        $n = ($_ -split '[\\/]')[-1]; $n -match '(?i)\.(csv|tsv)$' -or $n -match '(?i)dhcp|lease|hosts|reserv|address|\bip|inventory|asset|register|network' }) |
        Where-Object { (Test-Path -LiteralPath $_ -PathType Leaf) -and (Get-Item -LiteralPath $_ -Force).Length -lt 2MB } | Select-Object -Unique)
    $done = @{}; $todo = [Collections.Generic.Queue[string]]::new(); foreach ($w in $want) { $todo.Enqueue($w) }
    while ($todo.Count -and $done.Count -lt 12) {
        $w = $todo.Dequeue(); if ($done.ContainsKey($w.ToLower())) { continue }; $done[$w.ToLower()] = $true
        $isMac = $w -match '[:-]'
        $rx = if ($isMac) { '(?i)' + (($w -split '[:-]' | ForEach-Object { [regex]::Escape($_) }) -join '[:-]?') } else { '(?<![\d.])' + [regex]::Escape($w) + '(?![\d]|\.\d)' }
        W "    ADDRESS $w :"; $n = 0
        foreach ($f in $files) {
            $all = @(Read-Lines $f); $hit = @($all | Where-Object { $_ -match $rx -and $_ -notmatch '^\s*#\s*$' })
            if (-not $hit) { continue }; $n++
            W "      in $f$(if ($f -match '(?i)\.(csv|tsv)$' -and $all.Count) { "   (header: $($all[0]))" }):"
            foreach ($h in $hit | Select-Object -First 20) {
                W "        $($h.Trim())"
                if (-not $isMac) { foreach ($m in [regex]::Matches($h, '\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b')) { $todo.Enqueue($m.Value) } }
            }
        }
        if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) {
            foreach ($sc in @(Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
                foreach ($l in @(Get-DhcpServerv4Lease -ScopeId $sc.ScopeId -AllLeases -ErrorAction SilentlyContinue) + @(Get-DhcpServerv4Reservation -ScopeId $sc.ScopeId -ErrorAction SilentlyContinue)) {
                    if ("$($l.IPAddress) $($l.ClientId)" -match $rx) { $n++; W "      DHCP server scope $($sc.ScopeId): $($l.IPAddress)  $($l.ClientId)  name '$($l.HostName)$($l.Name)'  $($l.Description)" } } }
        }
        foreach ($nb in @($(if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) { Get-NetNeighbor -ErrorAction SilentlyContinue }) | Where-Object { "$($_.IPAddress) $($_.LinkLayerAddress)" -match $rx })) { $n++; W "      neighbour cache: $($nb.IPAddress)  $($nb.LinkLayerAddress)" }
        if (-not $n) { W '      (found in no hosts, DHCP, lease or table file)' }
    }
}
# A register the question names by its kind ("the badge register", "the visitor log"): every table or text file the business
# keeps whose name or first line holds that word, printed in full (up to 400 lines), wherever it lies.
function Show-Registers([string]$Text) {
    $kinds = @([regex]::Matches($Text, '(?i)\b([a-z]{3,})[- ](?:register|roster|ledger|log|list|sheet|spreadsheet|records?|inventory|book)s?\b') | ForEach-Object { $_.Groups[1].Value.ToLower() } |
        Where-Object { $_ -notmatch '^(the|this|that|which|what|event|events|security|system|application|setup|audit|error|change|update|access|login|logon)$' } | Sort-Object -Unique)
    foreach ($k in $kinds) {
        $stem = $k -replace '(es|s)$', ''; if ($stem.Length -lt 3) { $stem = $k }
        $hits = @(Get-BusinessFiles | Where-Object { $_ -match '(?i)\.(csv|tsv|txt|log|xlsx?)$' } | Where-Object {
            (($_ -split '[\\/]')[-1]) -match "(?i)$([regex]::Escape($stem))" -or ($_ -match '(?i)\.(csv|tsv)$' -and "$(Get-Content -LiteralPath $_ -TotalCount 1 -ErrorAction SilentlyContinue)" -match "(?i)\b$([regex]::Escape($stem))") } | Select-Object -First 8)
        foreach ($h in $hits) {
            $f = Get-Item -LiteralPath $h -Force -ErrorAction SilentlyContinue; if (-not $f) { continue }
            W "    REGISTER ($k) $($f.FullName)  size $($f.Length) bytes | modified $($f.LastWriteTime)"
            if ($f.Extension -match '^\.xlsx?$') { W '      (a workbook: open it in the spreadsheet program)'; continue }
            if ($f.Length -lt 5MB) { Show-Lines @(Read-Lines $f.FullName) 400 '      ' }
        }
    }
}
function Test-Elevated { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
# The event IDs in a question: "event ID 4720", "event IDs 4720 and 4726", "events 4624, 4625", "4625 events".
function Get-EventIds([string]$Text) {
    $n = '\d{1,5}(?:\s*(?:,\s*(?:and|or)|,|/|&|and|or)\s*(?:(?:event\s*)?id\s*)?\d{2,5}\b)*'
    @([regex]::Matches($Text, "(?i)\b(?:events?(?:\s*(?:ids?|id'?s|codes?|numbers?))?|ids?)\s*(?:(?:is|are|of)\b)?\s*[:#=]?\s*($n)\b|\b(\d{4})\s+events?\b") |
        ForEach-Object { [regex]::Matches($_.Groups[1].Value + $_.Groups[2].Value, '\d+') } | ForEach-Object { [int]$_.Value } | Sort-Object -Unique)
}
# The logs to search: first those the question names as a log ("the System log", "System and Application logs", "Security" in quotes),
# not the word alone ("on this system"); second the others, the operational ones only when the question's words or IDs fit them.
function Get-EventLogsFor([string]$Text, [int[]]$Ids) {
    $main = 'Application', 'System', 'Security', 'Setup', 'Windows PowerShell'; $any = $main -join '|'
    $ops = [ordered]@{ 'Microsoft-Windows-PowerShell/Operational'                                   = @('powershell|script ?block', 4100, 4103, 4104)
                       'Microsoft-Windows-TaskScheduler/Operational'                                = @('\btasks?\b|schedul', 106, 140, 141, 200, 201)
                       'Microsoft-Windows-Windows Defender/Operational'                             = @('defender|malware|virus|quarantin|threat', 1006, 1007, 1116, 1117, 5001, 5007)
                       'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'         = @('remote desktop|\bRDP\b|terminal services', 21, 23, 24, 25)
                       'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'     = @('remote desktop|\bRDP\b|terminal services', 1149) }
    $named = @($main | Where-Object { $Text -match "(?i)`"$_`"|'$_'|\b$_\b(?:\s*(?:,|and|or|&|/)+\s*(?:the\s+)?(?:$any))*\s+(?:event\s*)?logs?\b|\blogs?\s*(?:named|called|:|>|\\|/)?\s*$_\b" })
    $named += @($ops.Keys | Where-Object { $Text -match [regex]::Escape($_) })
    $others = @($main) + @($ops.Keys | Where-Object { $w, $i = $ops[$_]; $Text -match "(?i)$w" -or @($Ids | Where-Object { $_ -in $i }).Count }) | Where-Object { $_ -notin $named }
    , $named; , @($others)
}
# The event sources a question names: in quotes, or the capitalised words just before or after the word "source" ("the ExampleApp
# source", "source named Example Agent", "event source: ExampleApp"). Each is only a guess until the Application log has events of it.
function Get-EventSourceNames([string]$Text) {
    $w = "[A-Z0-9][\w.-]*(?:[ ][A-Z0-9][\w.-]*){0,3}"
    @(@([regex]::Matches($Text, '"([^"]{2,80})"') | ForEach-Object { $_.Groups[1].Value.Trim() }) +
      @([regex]::Matches($Text, "(?i:\bsource)\s*(?:(?i:named|called|is|of)\s+)?[:=]?\s*['`"]?($w)") | ForEach-Object { $_.Groups[1].Value }) +
      @([regex]::Matches($Text, "['`"]?($w)['`"]?\s+(?i:(?:event\s+)?source)\b") | ForEach-Object { $_.Groups[1].Value }) |
        ForEach-Object { "$_".Trim(" .,;:'`"") } | Where-Object { $_ -and $_ -notmatch '^(?i)(the|an?|this|that|which|what|event|events|log)$' } | Select-Object -Unique)
}
# Every event of a source the question names, from the Application log, oldest first: time, ID and message. A name that has no
# events is tried again without its last word ("ExampleApp Agent" -> "ExampleApp"). Returns the sources that had events.
function Show-SourceEvents([string]$Text) {
    foreach ($s in @(Get-EventSourceNames $Text)) {
        $name = $s
        while ($name) {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $name } -MaxEvents 2000 -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
            if ($ev) { break }
            $name = if ($name -match '^(.+)\s+\S+$') { $Matches[1] } else { '' }
        }
        if (-not $ev) { continue }
        W "    All $($ev.Count)$(if ($ev.Count -ge 2000) { ' (or more)' }) events of the source '$name' in the Application log, oldest first:"
        foreach ($e in $ev) { $msg = "$($e.Message)"; if (-not $msg) { $msg = ($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' | ' }
            W "    EVENT Application $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) id $($e.Id) source '$name': $(($msg -replace '\s+', ' ').Trim())" }
        $name }
}
# Mail folders of Thunderbird (mbox files: Inbox, Sent, Drafts...) and other mbox/.eml files in profiles: each message's
# headers and body; base64 and quoted-printable are decoded, part by part when a message has attachments.
function ConvertFrom-MailBytes([byte[]]$Bytes, [string]$Charset) {
    if ($Charset -and $Charset -notmatch '^(utf-?8|us-ascii)$') { try { return [Text.Encoding]::GetEncoding($Charset).GetString($Bytes) } catch { } }
    ConvertTo-Text $Bytes
}
function ConvertFrom-QuotedPrintable([string]$Text) {
    $latin = [Text.Encoding]::GetEncoding(28591); $t = $latin.GetString([Text.Encoding]::UTF8.GetBytes(($Text -replace '=[ \t]*\r?\n', '')))
    , $latin.GetBytes([regex]::Replace($t, '=([0-9A-Fa-f]{2})', { param($x) [char][Convert]::ToByte($x.Groups[1].Value, 16) }))
}
# Header words like =?UTF-8?B?...?=
function ConvertFrom-MailHeader([string]$Value) {
    [regex]::Replace(($Value -replace '\?=\s+=\?', '?==?'), '=\?([\w-]+)(?:\*[\w-]+)?\?([BbQq])\?([^?]*)\?=', {
        param($m) $v = $m.Groups[3].Value
        try { ConvertFrom-MailBytes $(if ($m.Groups[2].Value -eq 'B') { [Convert]::FromBase64String($v) } else { ConvertFrom-QuotedPrintable ($v -replace '_', ' ') }) $m.Groups[1].Value } catch { $m.Value } })
}
# A message or one part of it: its headers, the readable text and the names of the files in it.
function Read-MailPart([string]$Text, [int]$Depth = 0) {
    $head, $body = if ($Text -match '^\r?\n') { '', $Text } else { $Text -split '\r?\n\r?\n', 2 }
    $h = @{}; foreach ($l in ($head -replace '\r?\n[ \t]+', ' ') -split '\r?\n') { if ($l -match '^([\w-]+):\s*(.*)$') { $h[$matches[1].ToLower()] = $matches[2] } }
    $type = "$($h['content-type'])"; $files = @(); $out = "$body"
    if ($type -match '(?i)^multipart/' -and $type -match '(?i)boundary="?([^";]+)"?' -and $Depth -lt 6) {
        $parts = @(@($out -split "(?m)^--$([regex]::Escape($matches[1].Trim()))(?:--)?[ \t]*\r?(?:\n|\z)" | Select-Object -Skip 1 | Where-Object { $_.Trim() }) | ForEach-Object { Read-MailPart $_ ($Depth + 1) })
        # the same text twice, as plain text and as a web page: the plain one
        if ($type -match '(?i)^multipart/alternative') { $plain = @($parts | Where-Object { $_.Type -notmatch '(?i)^text/html' -and $_.Text.Trim() }); if ($plain) { $parts = $plain } }
        return [pscustomobject]@{ Headers = $h; Type = $type; Text = ($parts | ForEach-Object Text) -join "`n"; Files = @($parts | ForEach-Object Files) }
    }
    if ($type -match '(?i)^message/rfc822' -and $Depth -lt 6) { $in = Read-MailPart $out.TrimStart() ($Depth + 1); return [pscustomobject]@{ Headers = $h; Type = $type; Text = "[message inside: $(ConvertFrom-MailHeader $in.Headers['subject'])] $($in.Text)"; Files = $in.Files } }
    $charset = if ($type -match '(?i)charset="?([\w-]+)') { $matches[1] }; $bytes = $null
    switch -Regex ("$($h['content-transfer-encoding'])") {
        '(?i)base64' { try { $bytes = [Convert]::FromBase64String(($out -replace '\s', '')) } catch { } }
        '(?i)quoted-printable' { $bytes = ConvertFrom-QuotedPrintable $out }
    }
    if ($null -ne $bytes) { $out = ConvertFrom-MailBytes $bytes $charset }
    $name = if ("$($h['content-disposition']); $type" -match '(?i)\b(?:file)?name\*(?:0\*)?=[^'';]*''[^'']*''([^;]+)') { [Uri]::UnescapeDataString($matches[1].Trim()) }
            elseif ("$($h['content-disposition']); $type" -match '(?i)\b(?:file)?name="?([^";]+)"?') { ConvertFrom-MailHeader $matches[1].Trim() }
    if ($name) { $files += "$name ($(if ($null -ne $bytes) { $bytes.Length } else { $out.Trim().Length }) bytes)" }
    if ($type -and $type -notmatch '(?i)^text/') { if (-not $name) { $files += "($(($type -split ';')[0]))" }; $out = '' }
    elseif ($type -match '(?i)^text/html') { $out = [Net.WebUtility]::HtmlDecode(($out -replace '(?s)<(style|script)\b.*?</\1>|<!--.*?-->|<[^>]+>', ' ')) }
    if ($name -and $out.Trim()) { $out = "[$name] $out" }
    [pscustomobject]@{ Headers = $h; Type = $type; Text = $out; Files = $files }
}
function Get-MailMessages([string]$Text) {
    foreach ($m in ($Text -split '(?m)^From (?=\S.*\d{4}\s*$)') | Where-Object { $_.Trim() }) {
        $p = Read-MailPart $m; $h = $p.Headers
        [pscustomobject]@{ From = ConvertFrom-MailHeader $h['from']; To = ConvertFrom-MailHeader $h['to']; Date = $h['date']; Subject = ConvertFrom-MailHeader $h['subject']
                           Body = ($p.Text.Trim() -replace '\s+', ' '); Files = $p.Files }
    }
}
function Show-MailFile($f) {
    if ($f.Length -ge 25MB) { W "  $($f.FullName)   (skipped: $([int]($f.Length / 1MB)) MB)"; return }
    $t = Read-Text $f.FullName; if (-not $t -or $t -notmatch '(?im)^(From|Subject|To):') { return }
    W "  $($f.FullName)"
    $msgs = @(Get-MailMessages $t)
    foreach ($msg in $msgs | Select-Object -First 20) {
        W "    $($msg.Date) | from $($msg.From) | to $($msg.To) | $($msg.Subject)"
        if ($msg.Body) { W "      body: $($msg.Body.Substring(0, [Math]::Min(2000, $msg.Body.Length)))$(if ($msg.Body.Length -gt 2000) { " ... (first 2000 of $($msg.Body.Length) characters)" })" }
        if ($msg.Files) { W "      attachments: $($msg.Files -join ', ')" }
    }
    if ($msgs.Count -gt 20) { W "    (first 20 of $($msgs.Count) messages)" }
}
# A question that names an account and asks about its mail: every message of that account's Thunderbird folders (Local Folders and
# each mail account; Inbox, Sent, Drafts, Trash, Archives and folders inside them), with the folder each one is in.
$ProfileBase = "$env:SystemDrive\Users"
function Show-UserMail([string]$User) {
    $tb = [IO.Path]::Combine($ProfileBase, $User, 'AppData', 'Roaming', 'Thunderbird', 'Profiles')
    if (-not (Test-Path -LiteralPath $tb -PathType Container)) { return }
    $found = $false
    foreach ($prof in @(Get-ChildItem -LiteralPath $tb -Directory -Force -ErrorAction SilentlyContinue)) {
        foreach ($kind in 'Mail', 'ImapMail') {
            $top = Join-Path $prof.FullName $kind; if (-not (Test-Path -LiteralPath $top -PathType Container)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $top -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '', '.eml', '.mbox' -and $_.Length -gt 0 } | Sort-Object FullName)) {
                if ($f.Length -ge 25MB) { W "    MAIL $($f.FullName)   (skipped: $([int]($f.Length / 1MB)) MB)"; continue }
                $t = Read-Text $f.FullName; if (-not $t -or $t -notmatch '(?im)^(From|Subject|To):') { continue }
                $folder = $f.FullName.Substring($top.Length).TrimStart('\', '/') -replace '\.sbd(?=[\\/])', ''
                $msgs = @(Get-MailMessages $t); $found = $true
                W "    MAIL of $User, folder $folder ($($msgs.Count) message$(if ($msgs.Count -ne 1) { 's' }); $($f.FullName))"
                foreach ($msg in $msgs | Select-Object -First 200) {
                    W "      Date: $($msg.Date) | From: $($msg.From) | To: $($msg.To) | Subject: $($msg.Subject)"
                    if ($msg.Body) { W "        $($msg.Body.Substring(0, [Math]::Min(4000, $msg.Body.Length)))$(if ($msg.Body.Length -gt 4000) { " ... (first 4000 of $($msg.Body.Length) characters)" })" }
                    if ($msg.Files) { W "        attachments: $($msg.Files -join ', ')" }
                }
                if ($msgs.Count -gt 200) { W "      (first 200 of $($msgs.Count) messages)" }
            }
        }
    }
    if (-not $found) { W "    (no Thunderbird mail of $User)" }
}
$questions = @(Get-ChildItem -LiteralPath $QuestionDir -File | Where-Object { $_.Name -match '^Forensics?\s*Question' } | Sort-Object Name)
if (-not $questions) { Write-Host "No 'Forensics Question' files in $QuestionDir" -ForegroundColor Yellow }
$users = @(Get-LocalUser | ForEach-Object { $_.Name })

foreach ($q in $questions) {
    Say "--- $($q.Name)"
    $text = Get-ScoredPart (Read-Text $q.FullName)
    W ('=' * 100); W $q.Name; W ('=' * 100)
    # The question itself (comment lines kept - they often hold the example answer format).
    $text -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { W "  $_" }
    W ''; W '  EVIDENCE'
    $body = Get-QuestionText $text   # no ANSWER lines, no example answer (its hash would send a whole-drive search)
    # Curly quotes around a name are quotes; a curly apostrophe inside a word stays.
    $body = $body -replace '[\u201C\u201D\u201E\u201F]', '"' -replace '\u2018([^\u2018\r\n]{1,260}?)\u2019(?!\w)', "'`$1'"
    $wantHash = $body -match '(?i)\b(hash|sum|checksum|md5|sha-?1|sha-?256|sha-?384|sha-?512|ripemd-?160)\b'

    # Files and folders the question gives with their full path, C:\Windows included. Folders are listed further down.
    $rest = $body; $given = @()
    foreach ($m in [regex]::Matches($body, '(?<![A-Za-z0-9])[A-Za-z]:\\(?=([^\r\n]+))')) {
        $p = Get-ExistingPath ($m.Value + $m.Groups[1].Value)
        if ($p -and $p -notin $given) { $given += $p; $rest = $rest.Replace($p, '  ') }
    }
    $folders = @($given | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
    foreach ($p in $given) { if ($p -notin $folders) { Show-File (Get-Item -LiteralPath $p -Force) -Hashes:$wantHash } }

    # Files it names without a path: quoted text and anything that looks like name.ext
    $names = @([regex]::Matches($rest, '"([^"\r\n]{2,260})"|(?<!\w)''((?:[^''\r\n]|(?<=\w)''(?=\w)){2,260})''(?!\w)|\b([\w\-]+\.[A-Za-z][A-Za-z0-9]{1,4})\b') |
        ForEach-Object { ($_.Groups[1..3] | Where-Object Success | Select-Object -First 1).Value.Trim() } |
        Where-Object { $_ -match '\.\w{2,5}$' -and $_ -notmatch '^(HK(LM|CU|U|CR|CC|EY_[A-Z_]+):?\\|Registry:)' } | ForEach-Object { ($_ -split '[\\/]')[-1] } | Sort-Object -Unique)
    foreach ($n in $names) {
        Say "looking for files named like '$n'"
        $hits = @(@((Get-AllFiles) -match ('\\[^\\]*' + ([regex]::Escape($n) -replace "'", "['\u2018\u2019]") + '[^\\]*$')) | Where-Object { $_ -notin $given } | Select-Object -First 10)
        foreach ($h in $hits) { Show-File (Get-Item -LiteralPath $h -Force) -Hashes:$wantHash }
        # ...and in the Recycle Bin, by the name it had before it was deleted
        $gone = @(Get-DeletedFiles | Where-Object { ($_.Path -split '\\')[-1] -match ([regex]::Escape($n) -replace "'", "['\u2018\u2019]") } | Select-Object -First 10)
        foreach ($d in $gone) {
            Show-DeletedFile $d
            if ($d.Kept -notin $hits -and (Test-Path -LiteralPath $d.Kept -PathType Leaf)) { Show-File (Get-Item -LiteralPath $d.Kept -Force) -Hashes:$wantHash }
        }
        if (-not $hits -and -not $gone -and -not ($given -match ('\\' + [regex]::Escape($n) + '$'))) { W "    (no file named like '$n' found; C:\Windows was not searched)" }
    }

    # Hashes given IN the question: find the file that has it
    foreach ($m in [regex]::Matches($body, '\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b')) {
        if ($m.Value -match '^[01]+$' -or (Get-DecodedText $m.Value)) { continue }   # not a hash but text in hex or binary: decoded below
        $h = $m.Value; $alg = @{ 32 = 'MD5'; 40 = 'SHA1'; 64 = 'SHA256' }[$h.Length]
        W "    Looking for a file with $alg $h ..."
        # Likeliest places first: user folders, then everything else outside Program Files, then Program Files.
        $paths = @(Get-AllFiles)
        $paths = @($paths -match '\\Users\\') + @($paths -notmatch '\\Users\\|\\Program Files') + @($paths -match '\\Program Files')
        $match = $null; $i = 0
        foreach ($p in $paths) {
            if (++$i % 2000 -eq 0) { Say "hashed $i of $($paths.Count) files..." }
            $f = Get-Item -LiteralPath $p -Force
            if ($f.Length -gt 200MB) { continue }
            if ((Get-FileHash -LiteralPath $p -Algorithm $alg).Hash -eq $h) { $match = $f; break }
        }
        if ($match) { Show-File $match } else { W '    (no file with that hash outside C:\Windows)' }
    }

    # Encoded strings: base64 / hex / binary runs, and text moved along the alphabet
    foreach ($e in Get-EncodedRuns $body) { Show-Decoded $e }
    foreach ($l in @(Get-ShiftedText $body)) { W "    $l" }

    # SIDs
    foreach ($m in [regex]::Matches($body, 'S-1-5-[\d-]+')) {
        W "    SID $($m.Value) = $(try { ([Security.Principal.SecurityIdentifier]$m.Value).Translate([Security.Principal.NTAccount]).Value } catch { 'unknown / deleted account' })"
    }

    # Event log questions: the event ID(s) and/or the source the question names. A log the question names comes first; the others are
    # searched when it holds nothing. Without an ID or a source that exists in the log, nothing is listed (too noisy).
    if ($body -match '(?i)\bevents?\b|event log|event viewer') {
        $ids = @(Get-EventIds $body)
        $quoted = @([regex]::Matches($body, '"([^"]{2,80})"') | ForEach-Object { $_.Groups[1].Value.Trim() })
        $srcShown = @(if ($body -match '(?i)\bsource\b|"') { Show-SourceEvents $body })   # a named source: all its events, not only 8
        $quoted = @($quoted | Where-Object { $_ -notin $srcShown })
        $named, $others = Get-EventLogsFor $body $ids
        foreach ($set in $named, $others) {
            if (-not $ids -and -not $quoted) { break }   # nothing to look for
            $none = @(); $shown = $false
            foreach ($log in $set) {
                $flt = @{ LogName = $log }; if ($ids) { $flt.Id = $ids }; $evErr = $null
                $ev = @(Get-WinEvent -FilterHashtable $flt -MaxEvents 3000 -ErrorAction SilentlyContinue -ErrorVariable evErr)
                if (-not $ev -and "$($evErr | ForEach-Object { $_.FullyQualifiedErrorId })" -match 'NoMatchingLogsFound') { continue }   # no such log here
                $bySrc = @($ev | Where-Object { $evProv = $_.ProviderName; $quoted | Where-Object { $_ -eq $evProv } })
                if ($bySrc) { $ev = $bySrc } elseif (-not $ids) { continue }
                if (-not $ev) { $none += $log; continue }
                $shown = $true; $pick = @($ev | Select-Object -First 8)
                if ($ev.Count -gt 8) { W "    $($ev.Count)$(if ($ev.Count -ge 3000) { ' or more' }) matching events in $log, the newest 8 and the oldest of them:"
                    $first = if ($ev.Count -ge 3000 -and -not $bySrc) { Get-WinEvent -FilterHashtable $flt -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue }
                    $pick += $(if ($first) { $first } else { $ev[-1] }) }
                foreach ($e in $pick) {
                    $msg = "$($e.Message)"; if (-not $msg) { $msg = ($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' | ' }
                    W "    EVENT $log $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) id $($e.Id) source '$($e.ProviderName)': $(($msg -replace '\s+', ' ').Trim())"
                }
            }
            if ($none) { W "    (no matching events in: $($none -join ', '))" }
            # Windows answers "no events" for a Security log it does not let this account read.
            if ('Security' -in $none -and -not (Test-Elevated)) { W '    (the Security log can only be read as administrator: run the report elevated)' }
            if ($shown) { break }
        }
    }

    # Folders the question names: what is in them (compressed logs, certificates, small text files are opened).
    # ...and shares it names by name (NETLOGON = the domain's logon scripts, SYSVOL, or any other share on this machine)
    $named = @(foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Name -notmatch '\$$' })) {
        if ($body -match "(?i)\b$([regex]::Escape($sh.Name))\b" -or ($sh.Name -eq 'NETLOGON' -and $body -match '(?i)logon scripts?')) { $sh.Path } })
    foreach ($d in @($folders + $named | Select-Object -Unique)) {
        if ($d.Length -le 3 -or -not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        W "    FOLDER $d  owner $(Get-Owner $d)"
        $fs = @(Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 26)
        foreach ($f in $fs | Select-Object -First 25) { Show-File $f -Hashes:$wantHash }
        if ($fs.Count -gt 25) { W "    (only the first 25 files of $d are shown)" }
    }

    # A user's profile folder named in words ("brannock's handover note in his Documents folder"): open what is in it.
    $pf = 'Documents|Desktop|Downloads|Pictures|Music|Videos|Favorites'
    if ($body -match "(?i)\b($pf)\b") {
        foreach ($u in $users | Where-Object { $body -match "(?i)\b$([regex]::Escape($_))\b" }) {
            foreach ($fn in @([regex]::Matches($body, "(?i)\b($pf)\b") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)) {
                $d = "$env:SystemDrive\Users\$u\$fn"
                if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
                $fs = @(Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | Select-Object -First 25)
                if ($fs) { W "    FOLDER $d  owner $(Get-Owner $d)"; foreach ($f in $fs) { Show-File $f -Hashes:$wantHash } }
            }
        }
    }

    # Mail of an account the question names (sent, received, a message, Thunderbird)
    if ($body -match '(?i)\b(e-?mails?|mail(s|ed|box)?|messages?|sent|inbox|received|wrote|thunderbird)\b') {
        $profiles = @(Get-ChildItem -LiteralPath $ProfileBase -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Where-Object { $_ -notin 'Public', 'Default', 'Default User', 'All Users' })
        foreach ($u in @(@($users) + $profiles | Where-Object { $_ } | Sort-Object -Unique | Where-Object { $body -match "(?i)(?<![\w.-])$([regex]::Escape($_))(?![\w-])" })) { Show-UserMail $u }
    }

    # Scheduled tasks it names, Windows' own included.
    if ($body -match '(?i)\btasks?\b|schedul') {
        foreach ($t in Get-Tasks | Where-Object { $_.TaskName.Length -gt 3 -and $body -match "(?i)(?<![\w-])$([regex]::Escape($_.TaskName))(?![\w-])" }) { Show-Task $t }
    }

    # A task that starts at boot, or a script that listens for connections: the script it runs and the port it listens on.
    $bootQ = $body -match '(?i)\b(boot|boots|booted|booting|start-?up|system start|computer starts|starts with Windows)\b' -and $body -match '(?i)\btasks?\b|schedul|\bscripts?\b'
    $listenQ = $body -match '(?i)\blisten(s|ed|ing|er|ers)?\b|\b(incoming|inbound) connections?\b|\bbind shell|\breverse shell|\bbackdoor'
    if ($bootQ -or $listenQ) { Show-TaskListeners -Boot:$bootQ -Listen:$listenQ }

    # What every NEW account gets: the Default profile hive (C:\Users\Default\NTUSER.DAT, copied at first sign-in).
    if ($body -match '(?i)new (user )?accounts?|accounts? created|created on this (PC|computer|machine|server)|from now on|default (user )?profile|new users?\b|first sign.?in') {
        $hive = "$env:SystemDrive\Users\Default\NTUSER.DAT"; $m = 'HKU\CP_ReportDefault'
        $loaded = $false
        if (Test-Path -LiteralPath $hive) { for ($i = 0; $i -lt 6 -and -not $loaded; $i++) { & reg.exe load $m $hive 2>&1 | Out-Null; $loaded = $LASTEXITCODE -eq 0; if (-not $loaded) { Start-Sleep 5 } } }
        if ($loaded) {
            try {
                $r = 'Registry::HKEY_USERS\CP_ReportDefault'
                foreach ($k in 'Environment', 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce',
                               'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Control Panel\Desktop') {
                    $p = Get-ItemProperty "$r\$k" -ErrorAction SilentlyContinue; if (-not $p) { continue }
                    foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and ($k -notmatch 'Desktop|Winlogon|Environment|CurrentVersion\\Windows$' -or $_.Name -match '(?i)^(SCRNSAVE\.EXE|ScreenSaverIsSecure|Shell|UserInitMprLogonScript|Load|Run)$' -or ($k -eq 'Environment' -and $_.Name -notmatch '^(TEMP|TMP|Path)$')) }) {
                        W "    DEFAULT PROFILE $k\$($v.Name) = $($v.Value)"
                    }
                }
            } finally { $r = $null; $p = $null; for ($i = 0; $i -lt 5; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload $m 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 } }
        } else { W '    (Default profile hive could not be loaded)' }
    }

    # What every Remote Desktop session starts: rdpwd StartupPrograms (Windows: rdpclip only) and an InitialProgram.
    if ($body -match '(?i)Remote Desktop|\bRDP\b|terminal services' -and $body -match '(?i)\b(start|starts|started|launch|launches|run|runs|program|session)\b') {
        $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        W "    REG $ts\Wds\rdpwd\StartupPrograms = $((Get-ItemProperty "$ts\Wds\rdpwd" -ErrorAction SilentlyContinue).StartupPrograms)   (Windows: rdpclip)"
        foreach ($k in "$ts\WinStations\RDP-Tcp", 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services') {
            $ip = (Get-ItemProperty $k -ErrorAction SilentlyContinue).InitialProgram; if ($ip) { W "    REG $k\InitialProgram = $ip" }
        }
    }

    # Browser history of an account: the addresses it visited (the file's path alone does not answer).
    if ($body -match '(?i)\b(edge|chrome|chromium|firefox|browser|browsing|web)\b[\w\s''-]{0,20}\bhistory\b|\bhistory\b.{0,40}\b(edge|chrome|firefox|browser)\b') { Show-QuestionBrowserHistory $body }

    # Command history: every account's PowerShell (PSReadLine) history, and the hosts its URLs name.
    if ($body -match '(?i)PSReadLine|ConsoleHost_history|command history|commands? (?:that )?(?:were|was) (?:typed|run|entered)' -or
        ($body -match '(?i)powershell' -and $body -match '(?i)\b(history|commands?|typed?|typing|ran|runs?|entered|executed?|download(s|ed)?)\b')) { Show-PsHistory }

    # The hosts file (names given an address on this computer).
    if ($body -match '(?i)\bhosts?[- ]file|\betc\\hosts|\bhosts entr') { Show-HostsFile }

    # A name for an address the question gives, and a register it names by its kind.
    Show-AddressNames $body
    Show-Registers $body

    # Registry keys the question names. A hive root (HKEY_USERS\.DEFAULT, HKLM\SOFTWARE) is too big to list: only its
    # Software subkeys that are not Windows' own are shown.
    foreach ($m in [regex]::Matches($body, '(?i)\b(HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR|HKCC)\b:?(?=(\\[^\r\n]*))')) {
        $root = @{ HKLM = 'HKEY_LOCAL_MACHINE'; HKCU = 'HKEY_CURRENT_USER'; HKU = 'HKEY_USERS'; HKCR = 'HKEY_CLASSES_ROOT'; HKCC = 'HKEY_CURRENT_CONFIG' }[$m.Groups[1].Value.ToUpper()]
        if (-not $root) { $root = $m.Groups[1].Value.ToUpper() }
        # Key names hold spaces ("Windows NT", "Terminal Server"): the longest existing key is taken, and only when the whole key is there.
        $said = ($m.Groups[2].Value -split '(?i)["<>|?]|\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR|HKCC)\b', 2)[0]
        $rel = Get-ExistingPath $said "Registry::$root"
        if (-not $rel -or $said.Substring($rel.Length) -match '^\s+[^\s\\]*\\') {
            $full = ([regex]::Match($said, '^.*\\[^\s\\]*').Value -replace '[\s.,;:!()'']+$').TrimEnd('\')
            $rel = if ($full.LastIndexOf('\') -gt 0) { $full.Substring(0, $full.LastIndexOf('\')) } else { '' }
            if ($full.Length -lt 2) { continue }
            if (($rel -split '\\').Count -lt 3 -or -not (Test-Path -LiteralPath "Registry::$root$rel")) { W "    (registry key $root$full not found)"; continue }
            W "    ($root$full is not a key: the key above it)"   # the last part is often a value's name
        }
        $key = "Registry::$root$rel"; $depth = @($rel -split '\\' | Where-Object { $_ }).Count
        if ($depth -ge 2 -or $rel -eq '\Environment') { Show-RegValues $key; continue }
        $sw = if (Test-Path -LiteralPath "$key\Software") { "$key\Software" } else { $key }
        foreach ($c in Get-ChildItem -LiteralPath $sw -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '^(Microsoft|Classes|Policies|Wow6432Node|AppDataLow|RegisteredApplications|Clients|ODBC|Intel|Realtek|VMware, Inc\.|Red Hat)$' }) {
            Show-RegValues $c.PSPath 30
        }
    }

    # Accounts the question mentions
    foreach ($u in $users | Where-Object { $body -match "\b$([regex]::Escape($_))\b" }) {
        W "    ACCOUNT $u : SID $(Get-AccountSid $u)"
        net user $u | Where-Object { $_ -match 'Full Name|Comment|Account active|Password last set|Last logon|Group Memberships|^\s+\*' } | ForEach-Object { W "      $($_.Trim())" }
    }
    W ''
}

# ---- Short system summary: what most questions end up asking about ----
Say '--- system summary'
W ('=' * 100); W 'SYSTEM SUMMARY'; W ('=' * 100)
W 'Local users (name, enabled, last logon, password last set, SID, description):'
Get-LocalUser | ForEach-Object { W ("  {0,-16} {1,-6} {2,-22} {3,-22} {4}  {5}" -f $_.Name, $_.Enabled, $_.LastLogon, $_.PasswordLastSet, $_.SID, $_.Description) }
W 'Groups with members:'
Get-LocalGroup | ForEach-Object {
    $m = @(([ADSI]"WinNT://$env:COMPUTERNAME/$($_.Name),group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    if ($m) { W ("  {0,-34} {1}" -f $_.Name, ($m -join ', ')) }
}
W 'Shares:'
Get-SmbShare | ForEach-Object { W ("  {0,-14} {1,-30} {2}" -f $_.Name, $_.Path, ((Get-SmbShareAccess -Name $_.Name | ForEach-Object { "$($_.AccountName)=$($_.AccessRight)" }) -join '; ')) }
W 'Scheduled tasks outside \Microsoft\, and those inside it that start something from outside Windows and Program Files, PowerShell or a web address:'
$own = 0
foreach ($t in Get-Tasks) { if ($t.TaskPath -notlike '\Microsoft\*' -or (Test-OutsideWindows (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' "" '))) { Show-Task $t } else { $own++ } }
W "  ($own more under \Microsoft\ name only files of Windows and Program Files, or components)"
Show-AutoLogon
W 'Run keys (computer, and every user whose registry is loaded):'
Show-RunKeys
foreach ($sk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx' | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -ErrorAction SilentlyContinue })) {
    (Get-ItemProperty -LiteralPath $sk.PSPath).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Name -ne '(default)' -and $_.Value -is [string] -and $_.Value.Trim('| ') } |
        ForEach-Object { W "  RunOnceEx\$($sk.PSChildName)\$($_.Name) = $($_.Value)"; Show-StartedScript (($_.Value -replace '^\|+', '').Trim()) }
}
# Questions ask for "the script in the all-users Startup folder" and "the name of the WMI event filter".
W 'Startup folders (all users and each user):'
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*", 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*' -Force |
    Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { Show-StartupFile $_ }
W 'Group Policy startup, shutdown, logon and logoff scripts (scripts.ini / psscripts.ini of the local policy, per-user policies and SYSVOL; Windows sets none):'
$gpDirs = @(foreach ($s in 'Machine', 'User') { [pscustomobject]@{ Dir = "$env:windir\System32\GroupPolicy\$s\Scripts"; Scope = "local policy $s" } }) +
    @(Get-ChildItem "$env:windir\System32\GroupPolicyUsers" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Dir = "$($_.FullName)\User\Scripts"; Scope = "policy of $($_.Name)" } })
$sysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
if ($sysvol) { $gpDirs += @(Get-ChildItem "$sysvol\*\Policies\{*}" -Directory -ErrorAction SilentlyContinue | ForEach-Object { $g = $_; foreach ($s in 'Machine', 'User') { [pscustomobject]@{ Dir = "$($g.FullName)\$s\Scripts"; Scope = "domain policy $($g.Name) $s" } } }) }
Show-GpScripts $gpDirs
W 'WMI event subscriptions (root\subscription; "SCM Event Log" is a Windows default):'
Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | ForEach-Object { W "  filter   $($_.Name)   [$($_.Query)]" }
Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | ForEach-Object { W "  consumer $($_.Name)   [$($_.CommandLineTemplate)$($_.ScriptText)]" }
Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | ForEach-Object { W "  binding  $($_.Filter) -> $($_.Consumer)" }
W 'IFEO debuggers and accessibility-tool hijacks (any entry here is a backdoor; sethc/utilman/osk/Magnify/narrator are the usual targets):'
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
    Get-ChildItem $k -ErrorAction SilentlyContinue | ForEach-Object { $d = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger; if ($d) { W "  $($_.PSChildName) -> Debugger = $d" } }
}
$h = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs'
foreach ($n in 'Debugger', 'ReflectDebugger') { $d = (Get-ItemProperty $h -Name $n -ErrorAction SilentlyContinue).$n; if ($d) { W "  Windows Error Reporting Hangs $n (runs when a program stops responding) = $d" } }
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug') {
    $d = (Get-ItemProperty $k -Name Debugger -ErrorAction SilentlyContinue).Debugger; if ($d -and "$d" -notmatch '(?i)(vsjitdebugger|drwtsn32|WerFault)\.exe') { W "  AeDebug Debugger (runs when a program crashes) = $d" } }
$a = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name AlternateShell -ErrorAction SilentlyContinue).AlternateShell
if ($a -and "$a".Trim() -notmatch '(?i)^cmd\.exe$') { W "  SafeBoot AlternateShell (Safe Mode with Command Prompt starts it; Windows: cmd.exe) = $a" }
$a = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters' -Name AutodialDLL -ErrorAction SilentlyContinue).AutodialDLL
if ($a -and [Environment]::ExpandEnvironmentVariables("$a".Trim().Trim('"')) -notin 'rasadhlp.dll', "$env:windir\System32\rasadhlp.dll") { W "  Winsock AutodialDLL (loaded by every program that resolves a name; Windows: rasadhlp.dll in System32) = $a" }
foreach ($t in 'sethc', 'utilman', 'osk', 'Magnify', 'Narrator', 'DisplaySwitch', 'AtBroker') {
    $f = Get-Item "$env:windir\System32\$t.exe" -ErrorAction SilentlyContinue
    # Windows' own originals differ (utilman2, ScreenMagnifier, SR): flag a shell posing as the tool, or a non-Microsoft file.
    if ($f -and ("$($f.VersionInfo.OriginalFilename)" -match '^(cmd|powershell|pwsh|explorer|taskmgr|conhost|nc|ncat|netcat)\b' -or "$($f.VersionInfo.CompanyName)" -notmatch 'Microsoft')) {
        W "  $($f.FullName) is really '$($f.VersionInfo.OriginalFilename)' ($($f.VersionInfo.FileDescription), $($f.VersionInfo.CompanyName))"
    }
}
W 'Compatibility telemetry commands (AppCompatFlags\TelemetryController; CompatTelRunner starts each as SYSTEM, Windows'' own are Microsoft programs in System32):'
Show-TelemetryCommands
# Domain controller: the State-round questions asked about AD accounts (AS-REP roasting), the DC policy and LSA packages.
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 -and (Get-Module -ListAvailable ActiveDirectory)) {
    Say 'domain controller details'
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $d = Get-ADDomain
    W "DOMAIN $($d.DNSRoot) ($($d.NetBIOSName))  level $($d.DomainMode)"
    W 'Domain users (name, enabled, last logon, password set, SID, flags, description):'
    Get-ADUser -Filter * -Properties LastLogonDate, PasswordLastSet, Description, userAccountControl, adminCount, servicePrincipalName, 'msDS-AllowedToDelegateTo', memberOf, scriptPath, profilePath, homeDirectory, altSecurityIdentities, info, comment |
        Sort-Object SamAccountName | ForEach-Object {
            $u = $_.userAccountControl; $fl = @()
            if ($u -band 0x400000) { $fl += 'NO-PREAUTH (AS-REP roastable)' }; if ($u -band 0x20) { $fl += 'PASSWORD-NOT-REQUIRED' }
            if ($u -band 0x10000) { $fl += 'NEVER-EXPIRES' }; if ($u -band 0x80) { $fl += 'REVERSIBLE' }; if ($u -band 0x80000) { $fl += 'TRUSTED-FOR-DELEGATION' }
            if ($_.servicePrincipalName) { $fl += "SPN(kerberoastable): $($_.servicePrincipalName -join ',')" }
            if ($_.'msDS-AllowedToDelegateTo') { $fl += "delegates-to: $($_.'msDS-AllowedToDelegateTo' -join ',')" }
            if ($_.adminCount -eq 1) { $fl += 'adminCount=1' }
            W ("  {0,-16} {1,-6} {2,-22} {3,-22} {4}  {5}  {6}" -f $_.SamAccountName, $_.Enabled, $_.LastLogonDate, $_.PasswordLastSet, $_.SID, ($fl -join ' '), $_.Description)
            if ($_.scriptPath) { W "      logon script: $($_.scriptPath)" }
            # a roaming profile or home folder on another computer receives the user's sign-in there
            if ($_.profilePath) { W "      roaming profile: $($_.profilePath)" }
            if ($_.homeDirectory) { W "      home folder: $($_.homeDirectory)" }
            foreach ($m in @($_.altSecurityIdentities)) { if ($m) { W "      certificate mapping (altSecurityIdentities): $m" } }
            if ($_.info) { W "      notes (info): $($_.info)" }
            if ($_.comment) { W "      comment: $($_.comment)" }
        }
    W 'Privileged domain groups:'
    foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins', 'Remote Desktop Users', 'Remote Management Users', 'Distributed COM Users', 'Network Configuration Operators', 'Event Log Readers', 'Performance Log Users', 'Cryptographic Operators') {
        $m = @((Get-ADGroup $g -Properties member -ErrorAction SilentlyContinue).member | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' })
        if ($m) { W ("  {0,-30} {1}" -f $g, ($m -join ', ')) }
    }
    $sid = @{}; Get-ADUser -Filter * | ForEach-Object { $sid["*$($_.SID)"] = $_.SamAccountName }; Get-ADGroup -Filter * | ForEach-Object { $sid["*$($_.SID)"] = $_.Name }
    foreach ($gp in Get-ChildItem "$env:windir\SYSVOL\domain\Policies" -Directory -ErrorAction SilentlyContinue) {
        $name = (Get-ADObject -LDAPFilter "(cn=$($gp.Name))" -Properties displayName -ErrorAction SilentlyContinue).displayName
        $inf = Join-Path $gp.FullName 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        if (Test-Path $inf) { W "Policy '$name' $($gp.Name) security template:"
            Get-Content $inf | Where-Object { $_ -match '=' -and $_ -notmatch '^(signature|Revision|Unicode)' } | ForEach-Object {
                $k, $v = $_ -split '\s*=\s*', 2; W "  $k = $((($v -split ',') | ForEach-Object { $x = $_.Trim(); if ($sid[$x]) { $sid[$x] } elseif ($x -like '*S-1-*') { try { ([Security.Principal.SecurityIdentifier]$x.TrimStart('*')).Translate([Security.Principal.NTAccount]).Value } catch { $x } } else { $x } }) -join ', ')" } }
        $csv = Join-Path $gp.FullName 'MACHINE\Microsoft\Windows NT\Audit\audit.csv'
        if (Test-Path $csv) { W "Policy '$name' audit settings:"; Import-Csv $csv | ForEach-Object { W "  $($_.Subcategory) = $($_.'Inclusion Setting')" } }
    }
    if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
        W 'DNS zones (transfers to any server are a finding):'
        Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated } | ForEach-Object { W "  $($_.ZoneName) transfer=$($_.SecureSecondaries) dynamic=$($_.DynamicUpdate)" }
    }
    W "krbtgt password last set: $((Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet)"
}
W 'LSA packages (anything besides the Windows ones sees passwords):'
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
foreach ($k in 'Notification Packages', 'Authentication Packages', 'Security Packages') { W "  $k = $(@($lsa.$k) -join ', ')" }
W "Defender exclusions: paths=$(@((Get-MpPreference).ExclusionPath) -join ', ')  processes=$(@((Get-MpPreference).ExclusionProcess) -join ', ')  extensions=$(@((Get-MpPreference).ExclusionExtension) -join ', ')"
W 'Mail folders (Thunderbird mbox and .eml files in profiles; encoded bodies decoded):'
foreach ($f in @(Get-FilesUnder 'C:\Users\*\AppData\Roaming\Thunderbird\Profiles\*\Mail', 'C:\Users\*\AppData\Roaming\Thunderbird\Profiles\*\ImapMail' |
                 Where-Object { $_.Extension -in '', '.eml' -and $_.Length -gt 0 }) +
              @(Get-FilesUnder 'C:\Users\*\Documents', 'C:\Users\*\Desktop', 'C:\Users\*\Downloads' -Filter *.eml)) { Show-MailFile $f }
W 'Saved Remote Desktop connection files (.rdp) in the user folders (where they connect, and as whom):'
foreach ($f in @(Get-FilesUnder 'C:\Users\*\Documents', 'C:\Users\*\Desktop', 'C:\Users\*\Downloads' -Filter *.rdp -Depth 2)) {
    $l = @(Read-Lines $f.FullName | Where-Object { $_ -match '^(full address|alternate full address|username|gatewayhostname|remoteapplicationprogram|alternate shell)\s*:' })
    W "  $($f.FullName)   $(($l | ForEach-Object { $_.Trim() }) -join ' | ')"
}
$iisCfg = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (Test-Path -LiteralPath $iisCfg) { W 'IIS application pools that start a program when a worker fails (applicationHost.config):'; Show-IisPoolCommands $iisCfg }
W 'Browser history (Edge, Chrome, Firefox, including unused profiles):'
Get-ChildItem 'C:\Users\*\AppData\Local\Microsoft\Edge\User Data\*\History','C:\Users\*\AppData\Local\Google\Chrome\User Data\*\History','C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite' -Force -ErrorAction SilentlyContinue | ForEach-Object { Show-BrowserHistory $_.FullName }
W 'PowerShell history of every account (also of accounts that were deleted, when their profile folder is still there):'
Show-PsHistory
W 'Hosts file entries (Windows ships none):'
Show-HostsFile
W 'Winlogon values (Windows sets Userinit and Shell; Taskman, AppSetup, GinaDLL and per-user Shell are not set by a normal install):'
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
foreach ($n in 'Userinit', 'Shell', 'Taskman', 'AppSetup', 'GinaDLL', 'VMApplet', 'System', 'UIHost') { if ($wl.$n) { W "  $n = $($wl.$n)" } }
W 'Profiler environment variables (a .NET profiler DLL is loaded into every .NET program, PowerShell included):'
$envKeys = @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment') + @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "$($_.PSPath)\Environment" })
foreach ($k in $envKeys) { $e = Get-ItemProperty $k -ErrorAction SilentlyContinue
    foreach ($n in 'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_32', 'COR_PROFILER_PATH_64', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH') {
        if ($e.$n) { W "  $(($k -split '::')[-1]) : $n = $($e.$n)" } } }
W 'Service failure commands (run when a service fails):'
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
    $c = (Get-ItemProperty $_.PSPath -Name FailureCommand -ErrorAction SilentlyContinue).FailureCommand
    if ($c) { W "  $($_.PSChildName): $c"; Show-StartedScript $c }
}
W 'Group Policy preference passwords (cpassword, Microsoft published the key):'
Get-ChildItem 'C:\Windows\SYSVOL','C:\ProgramData\Microsoft\Group Policy\History' -Recurse -Filter *.xml -Force -ErrorAction SilentlyContinue | ForEach-Object {
    foreach ($m in [regex]::Matches((Read-Text $_.FullName), 'cpassword="([^"]+)"')) {
        W "  $($_.FullName) -> $(Unprotect-GppPassword $m.Groups[1].Value)"
    }
}
$extras = Join-Path $PSScriptRoot 'CP-Extras.ps1'
if (Test-Path $extras) {
    . $extras
    W "Extra findings (fixed only when the name is in the config's Fix list):"
    foreach ($f in Get-ExtraFindings) { if ($f.Error) { W "  [$($f.Name)] (could not check: $($f.Error))" }; foreach ($l in $f.Found) { W "  [$($f.Name)] $l" } }
}
# The README names the programs the business needs; anything else listed here (archivers, games, P2P, remote tools) may be prohibited.
W 'Installed programs (non-Microsoft; Edge/OneDrive/Teams/Office-style Microsoft apps kept):'
$uk = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') +
      @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
        ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" })
Get-ItemProperty $uk -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName -and
                   ("$($_.Publisher)" -notmatch '^Microsoft' -or $_.DisplayName -match 'Edge|OneDrive|Teams|Office|365|Skype|Visual Studio Code') } |
    Sort-Object DisplayName, DisplayVersion -Unique | ForEach-Object { W ("  {0,-50} {1,-18} {2}" -f $_.DisplayName, $_.DisplayVersion, $_.Publisher) }
W 'Services not from Windows (unknown names can be backdoors):'
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\(system32|SysWOW64|Microsoft\.NET|servicing)\\|Windows Defender|VMware' } |
    ForEach-Object { W "  $($_.Name) [$($_.State)/$($_.StartMode)] $($_.PathName)" }
W 'Listening TCP ports (port, address, program, command line):'
Show-ListeningPorts
W 'Account:password lines outside the user folders (spray / brute-force output, password logs) - the account is often a forensics answer:'
Say 'looking for account:password lines'
foreach ($h in @(Get-CredentialDumps)) { W "  $($h.File.FullName)  ->  account $(([regex]::Match($h.Line, $CredLineRe)).Groups[1].Value)  ($($h.Line))" }
W ''
W 'Deleted files in the Recycle Bin (all users):'
foreach ($d in @(Get-DeletedFiles)) { Show-DeletedFile $d }
W ''
W 'Files changed in the last 14 days (outside Windows, Program Files, AppData):'
Say 'checking recently changed files'
@(Get-AllFiles) -notmatch '\\(Program Files[^\\]*|ProgramData|Recovery)\\|\\AppData\\|\\Users\\(All Users|Default)\\|Forensics-Report|cp-log-|cp-linux-hardening' | ForEach-Object { Get-Item -LiteralPath $_ -Force } |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } | Sort-Object LastWriteTime -Descending | Select-Object -First 40 | ForEach-Object { W ("  {0:yyyy-MM-dd HH:mm}  {1}" -f $_.LastWriteTime, $_.FullName) }

$busy = Get-UpdatesBusy; if ($busy) { $lines.Insert(0, $busy) }
$lines | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "  Report: $out" -ForegroundColor Green
Start-Process notepad.exe $out
