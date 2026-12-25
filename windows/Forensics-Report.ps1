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

function Say($m) { Write-Host "  $m" -ForegroundColor Cyan }

# Full paths of every file on the searched drives except C:\Windows, read once. "dir /s /b" is many times
# faster than Get-ChildItem -Recurse, which took 10+ minutes on a VM with no output.
$script:AllFiles = $null
function Get-AllFiles {
    if ($null -eq $script:AllFiles) {
        $list = New-Object Collections.Generic.List[string]
        foreach ($r in $SearchRoots) {
            foreach ($d in @(Get-ChildItem -LiteralPath $r -Force)) {
                if (-not $d.PSIsContainer) { $list.Add($d.FullName); continue }
                if ($d.Name -match '^(Windows|System Volume Information)$') { continue }
                Say "indexing $($d.FullName) ..."
                $found = @(cmd /c dir /s /b /a-d $d.FullName 2>$null)
                if ($found) { $list.AddRange([string[]]@($found -notmatch $skip)) }
            }
        }
        Say "indexed $($list.Count) files"
        $script:AllFiles = $list.ToArray()
    }
    $script:AllFiles
}
function Get-Owner($p) { (Get-Acl -LiteralPath $p).Owner }
function Show-File($f, [switch]$Hashes) {
    W "    FILE  $($f.FullName)"
    W "          size $($f.Length) bytes | created $($f.CreationTime) | modified $($f.LastWriteTime) | owner $(Get-Owner $f.FullName)"
    if ($Hashes) { foreach ($a in 'MD5', 'SHA1', 'SHA256', 'SHA384', 'SHA512', 'RIPEMD160') { W ("          {0,-6} {1}" -f $a, (Get-FileHash -LiteralPath $f.FullName -Algorithm $a).Hash) } }
    # Small text files: show the contents and decode anything encoded in them (questions like "decode the message in notes.txt").
    if ($f.Length -lt 20KB -and $f.Extension -match '^\.(txt|log|csv|ini|cfg|conf|xml|json|md|cmd|bat|ps1|vbs|html?)$') {
        $body = Get-Content -LiteralPath $f.FullName -Raw
        W '          contents:'; $body -split "`r?`n" | Select-Object -First 25 | ForEach-Object { W "            $_" }
        foreach ($m in [regex]::Matches("$body", '[A-Za-z0-9+/]{8,}={0,2}|\b[0-9a-fA-F]{16,}\b|\b[01]{8}(?: [01]{8}){3,}')) { Show-Decoded $m.Value }
        $rot = -join ("$body".ToCharArray() | ForEach-Object { $n = [int]$_; if ($n -ge 65 -and $n -le 90) { [char](($n - 52) % 26 + 65) } elseif ($n -ge 97 -and $n -le 122) { [char](($n - 84) % 26 + 97) } else { $_ } })
        W "          rot13 of contents: $(($rot -replace '\s+', ' ').Trim())"
    }
    $streams = @(Get-Item -LiteralPath $f.FullName -Stream * | Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier' })
    foreach ($s in $streams) { W "          hidden stream '$($s.Stream)': $((Get-Content -LiteralPath $f.FullName -Stream $s.Stream -Raw) -replace '\s+', ' ')" }
    if ($f.Extension -match '^\.(gz|gzip)$') { Show-Gzip $f.FullName }
    if ($f.Extension -eq '.zip') { Show-Zip $f.FullName }
    if ($f.Extension -match '^\.(cer|crt|der|pem)$') { Show-Cert $f.FullName }
}
# Compressed logs: the text inside, and the public IP addresses in it (questions ask "from which IP address").
function Show-Gzip($p) {
    $fs = $null
    try {
        $fs = [IO.File]::OpenRead($p); $sr = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)))
        $text = New-Object Collections.Generic.List[string]; $l = $sr.ReadLine()
        while ($null -ne $l -and $text.Count -lt 200) { $text.Add($l); $l = $sr.ReadLine() }
        W '          decompressed:'; $text | Select-Object -First 60 | ForEach-Object { W "            $_" }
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
                    $t -split "`r?`n" | Select-Object -First 20 | ForEach-Object { W "            $_" }; Show-PublicIps $t
                }
            }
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
# Registry values under a key, and under its subkeys.
function Show-RegValues($Key, [int]$Max = 60) {
    $n = 0
    foreach ($k in @(Get-Item -LiteralPath $Key) + @(Get-ChildItem -LiteralPath $Key -Recurse -ErrorAction SilentlyContinue)) {
        foreach ($v in $k.GetValueNames()) {
            if ($n++ -ge $Max) { W '      ... (more values)'; return }
            $val = $k.GetValue($v); W "    REG $($k.Name)\$(if ($v) { $v } else { '(default)' }) = $val"
            if ($val -is [string] -and $val.Length -ge 16) { Show-Decoded $val.Trim() }   # a note stored as hex or base64 text
        }
    }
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
function Show-Decoded($s) {
    try { $t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)); if ($t -match '^[\x20-\x7E\r\n\t]+$') { W "    base64 '$s' -> $t" } } catch { }
    if ($s -match '^([0-9a-fA-F]{2}){8,}$' -and $s.Length -notin 32, 40, 64, 128) { W "    hex '$s' -> $(-join ($s -split '(..)' | Where-Object { $_ } | ForEach-Object { [char][Convert]::ToByte($_, 16) }))" }
    if ($s -match '^[01]{8}( [01]{8})+$') { W "    binary -> $(-join ($s -split ' ' | ForEach-Object { [char][Convert]::ToByte($_, 2) }))" }
}

# Same as Get-AccountNames / Test-CredentialLines / Get-CredentialDumps in CyberPatriot-Toolkit.ps1 (this script runs on its own):
# the run quarantines exactly the files listed here.
$IsDC = (Get-CimInstance Win32_OperatingSystem).ProductType -eq 2
$TextExt = 'txt', 'csv', 'tsv', 'log', 'ini', 'cfg', 'conf', 'xml', 'json', 'yml', 'yaml', 'md', 'rtf', 'bak', 'old', 'sql'
$CredDumpRoots = 'C:\ProgramData', 'C:\Users\Public', 'C:\Windows\Temp', 'C:\PerfLogs'
$CredDumpTop = 'C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Windows\SysWOW64'
$CredLineRe = '^(?:\[\+\]\s*)?(?:[\w.-]+\\)?([\w.$-]+)\s*[:;,|\t]\s*\S+'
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
$questions = @(Get-ChildItem -LiteralPath $QuestionDir -File | Where-Object { $_.Name -match '^Forensics?\s*Question' } | Sort-Object Name)
if (-not $questions) { Write-Host "No 'Forensics Question' files in $QuestionDir" -ForegroundColor Yellow }
$users = @(Get-LocalUser | ForEach-Object { $_.Name })

foreach ($q in $questions) {
    Say "--- $($q.Name)"
    $text = Get-ScoredPart (Get-Content -LiteralPath $q.FullName -Raw)
    W ('=' * 100); W $q.Name; W ('=' * 100)
    # The question itself (comment lines kept - they often hold the example answer format).
    $text -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { W "  $_" }
    W ''; W '  EVIDENCE'
    $body = Get-QuestionText $text   # no ANSWER lines, no example answer (its hash would send a whole-drive search)
    $wantHash = $body -match '(?i)\b(hash|sum|checksum|md5|sha-?1|sha-?256|sha-?384|sha-?512|ripemd-?160)\b'

    # Files the question names: quoted text and anything that looks like name.ext
    $names = @([regex]::Matches($body, '"([^"]{2,80})"|''([^'']{2,80})''|\b([\w\-]+\.[A-Za-z][A-Za-z0-9]{1,4})\b') |
        ForEach-Object { ($_.Groups[1..3] | Where-Object Success | Select-Object -First 1).Value.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($n in $names) {
        if ($n -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $n)) { $hits = @(Get-Item -LiteralPath $n -Force) }
        elseif ($n -match '\.\w{2,5}$') {
            Say "looking for files named like '$n'"
            $hits = @(@((Get-AllFiles) -match ('\\[^\\]*' + [regex]::Escape($n) + '[^\\]*$')) | Select-Object -First 10 | ForEach-Object { Get-Item -LiteralPath $_ -Force })
        }
        else { $hits = @() }
        foreach ($h in $hits) { if ($h -is [IO.FileInfo]) { Show-File $h -Hashes:$wantHash } else { W "    FOLDER $($h.FullName)  owner $(Get-Owner $h.FullName)" } }
        if ($n -match '\.\w{2,5}$' -and -not $hits) { W "    (no file named like '$n' found)" }
    }

    # Hashes given IN the question: find the file that has it
    foreach ($m in [regex]::Matches($body, '\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b')) {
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

    # Encoded strings: long base64 / hex / binary runs
    foreach ($m in [regex]::Matches($body, '[A-Za-z0-9+/]{12,}={0,2}|\b[01]{8}(?: [01]{8}){3,}')) { Show-Decoded $m.Value }

    # SIDs
    foreach ($m in [regex]::Matches($body, 'S-1-5-[\d-]+')) {
        W "    SID $($m.Value) = $(try { ([Security.Principal.SecurityIdentifier]$m.Value).Translate([Security.Principal.NTAccount]).Value } catch { 'unknown / deleted account' })"
    }

    # Event log questions: the event ID(s) and/or the source the question names. Logs named in the question are searched,
    # else Application and System. Without an ID or a source that exists in the log, nothing is listed (too noisy).
    if ($body -match '(?i)\bevents?\b|event log|event viewer') {
        $ids = @([regex]::Matches($body, '(?i)\b(?:event\s*(?:id)?|id)\s*[:#]?\s*(\d{1,5})\b') | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique)
        $quoted = @([regex]::Matches($body, '"([^"]{2,80})"') | ForEach-Object { $_.Groups[1].Value.Trim() })
        $logs = @('Application', 'System', 'Security', 'Windows PowerShell', 'Setup') | Where-Object { $body -match "(?i)\b$([regex]::Escape($_))\b" }
        if (-not $logs) { $logs = @('Application', 'System') }
        foreach ($log in $logs) {
            $flt = @{ LogName = $log }; if ($ids) { $flt.Id = $ids }
            $ev = @(Get-WinEvent -FilterHashtable $flt -MaxEvents 3000 -ErrorAction SilentlyContinue)
            $bySrc = @($ev | Where-Object { $evProv = $_.ProviderName; $quoted | Where-Object { $_ -eq $evProv } })
            if ($bySrc) { $ev = $bySrc } elseif (-not $ids) { continue }
            foreach ($e in $ev | Select-Object -First 8) {
                $msg = "$($e.Message)"; if (-not $msg) { $msg = ($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' | ' }
                W "    EVENT $log $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) id $($e.Id) source '$($e.ProviderName)': $(($msg -replace '\s+', ' ').Trim())"
            }
            if (-not $ev) { W "    (no matching events in $log)" }
        }
    }

    # Folders the question names: what is in them (compressed logs, certificates, small text files are opened).
    # ...and shares it names by name (NETLOGON = the domain's logon scripts, SYSVOL, or any other share on this machine)
    $named = @(foreach ($sh in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Name -notmatch '\$$' })) {
        if ($body -match "(?i)\b$([regex]::Escape($sh.Name))\b" -or ($sh.Name -eq 'NETLOGON' -and $body -match '(?i)logon scripts?')) { $sh.Path } })
    foreach ($d in @(@([regex]::Matches($body, '\b[A-Za-z]:\\[^\s"''<>|?*,;()]+') | ForEach-Object { $_.Value.TrimEnd('.', ':', '\') }) + $named | Select-Object -Unique)) {
        if ($d.Length -le 3 -or -not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        W "    FOLDER $d  owner $(Get-Owner $d)"
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 25)) { Show-File $f -Hashes:$wantHash }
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
                    foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and ($k -notmatch 'Desktop|Winlogon|Environment|CurrentVersion\\Windows$' -or $_.Name -match '(?i)^(SCRNSAVE\.EXE|ScreenSaverIsSecure|Shell|UserInitMprLogonScript|Load|Run)$' -or ($k -eq 'Environment' -and $_.Name -notmatch '^(TEMP|TMP|Path)$')) }) {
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

    # Command history: every account's PowerShell (PSReadLine) history, and the hosts its URLs name.
    if ($body -match '(?i)PowerShell history|PSReadLine|ConsoleHost_history|command history|commands? (?:that )?(?:were|was) (?:typed|run|entered)') {
        foreach ($h in Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt' -Force -ErrorAction SilentlyContinue) {
            $hl = @(Get-Content -LiteralPath $h.FullName -ErrorAction SilentlyContinue)
            W "    HISTORY $(($h.FullName -split '\\')[2]) ($($hl.Count) commands, last written $($h.LastWriteTime)):"
            $hl | Select-Object -Last 40 | ForEach-Object { W "      $_" }
            $hosts = @([regex]::Matches(($hl -join "`n"), '(?i)\b(?:https?|ftp|sftp|ftps)://([^/\s"'':]+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            if ($hosts) { W "      hosts in URLs: $($hosts -join ', ')" }
        }
    }

    # Registry keys the question names. A hive root (HKEY_USERS\.DEFAULT, HKLM\SOFTWARE) is too big to list: only its
    # Software subkeys that are not Windows' own are shown.
    foreach ($m in [regex]::Matches($body, '(?i)\b(HKEY_[A-Z_]+|HKLM|HKCU|HKU|HKCR)(\\[^\s"''<>|?*,;()]*)?')) {
        $root = @{ HKLM = 'HKEY_LOCAL_MACHINE'; HKCU = 'HKEY_CURRENT_USER'; HKU = 'HKEY_USERS'; HKCR = 'HKEY_CLASSES_ROOT' }[$m.Groups[1].Value.ToUpper()]
        if (-not $root) { $root = $m.Groups[1].Value.ToUpper() }
        $rel = $m.Groups[2].Value.TrimEnd('.', '\'); $key = "Registry::$root$rel"; $depth = @($rel -split '\\' | Where-Object { $_ }).Count
        if (-not $depth -or -not (Test-Path -LiteralPath $key)) { if ($depth) { W "    (registry key $root$rel not found)" }; continue }
        if ($depth -ge 2) { Show-RegValues $key; continue }
        $sw = if (Test-Path -LiteralPath "$key\Software") { "$key\Software" } else { $key }
        foreach ($c in Get-ChildItem -LiteralPath $sw -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '^(Microsoft|Classes|Policies|Wow6432Node|AppDataLow|RegisteredApplications|Clients|ODBC|Intel|Realtek|VMware, Inc\.|Red Hat)$' }) {
            Show-RegValues $c.PSPath 30
        }
    }

    # Accounts the question mentions
    foreach ($u in $users | Where-Object { $body -match "\b$([regex]::Escape($_))\b" }) {
        W "    ACCOUNT $u :"
        net user $u | Where-Object { $_ -match 'Full Name|Comment|Account active|Password last set|Last logon|Group Memberships|^\s+\*' } | ForEach-Object { W "      $($_.Trim())" }
    }
    W ''
}

# ---- Short system summary: what most questions end up asking about ----
Say '--- system summary'
W ('=' * 100); W 'SYSTEM SUMMARY'; W ('=' * 100)
W 'Local users (name, enabled, last logon, password last set, description):'
Get-LocalUser | ForEach-Object { W ("  {0,-16} {1,-6} {2,-22} {3,-22} {4}" -f $_.Name, $_.Enabled, $_.LastLogon, $_.PasswordLastSet, $_.Description) }
W 'Groups with members:'
Get-LocalGroup | ForEach-Object {
    $m = @(([ADSI]"WinNT://$env:COMPUTERNAME/$($_.Name),group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    if ($m) { W ("  {0,-34} {1}" -f $_.Name, ($m -join ', ')) }
}
W 'Shares:'
Get-SmbShare | ForEach-Object { W ("  {0,-14} {1,-30} {2}" -f $_.Name, $_.Path, ((Get-SmbShareAccess -Name $_.Name | ForEach-Object { "$($_.AccountName)=$($_.AccessRight)" }) -join '; ')) }
# A script that a task, Run key or service starts from outside Windows is printed (up to 40 lines of a file up to 16 KB):
# questions ask what it does ("on which port does it listen", "which host does it contact"). -EncodedCommand is decoded.
# Browser history databases store each page's URL with its title right after it (SQLite record), often in the -wal file.
# The URL alone can leave out what a question needs (the page title "Uploaded: recipes.zip"), so the printable text that
# follows the URL is kept with it, spaces included, up to a sensible length.
function Get-HistoryEntries([string]$Text) {
    [regex]::Matches($Text, 'https?://[A-Za-z0-9._~:/?#\[\]@!$&''()*+,;=%-]{4,180}[ -~]{0,160}') | ForEach-Object { $_.Value.TrimEnd() }
}
function Get-StartedScripts([string]$CommandLine) {
    foreach ($m in [regex]::Matches($CommandLine, '(?i)(?:"([^"]+\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py))"|([A-Za-z]:\\[^\s"]+\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py)))')) {
        $f = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        if ($f -notmatch '(?i)^[A-Z]:\\(Windows|Program Files( \(x86\))?|Bluefire)\\') { $f }
    }
}
function Show-StartedScript([string]$CommandLine) {
    if ($CommandLine -match '(?i)-e(nc(odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})') {
        try { W "      encoded command: $([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($matches[3])))" } catch { } }
    foreach ($f in @(Get-StartedScripts $CommandLine) | Select-Object -Unique) {
        $i = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
        if (-not $i) { W "      script $f (not found)"; continue }
        if ($i.Length -gt 16KB) { W "      script $f ($($i.Length) bytes, too long to print)"; continue }
        W "      script $f ($($i.Length) bytes):"
        foreach ($l in @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) | Select-Object -First 40) { W "        $l" }
    }
}
W 'Scheduled tasks outside \Microsoft\:'
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
    # Questions ask "runs as SYSTEM at every logon": show who it runs as and what starts it.
    $trig = ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task|Trigger$', '' }) -join ','
    W "  $($_.TaskPath)$($_.TaskName) -> $($_.Actions.Execute) $($_.Actions.Arguments)   [runs as $($_.Principal.UserId) $($_.Principal.RunLevel); trigger $trig]"
    foreach ($a in @($_.Actions)) { Show-StartedScript "$($a.Execute) $($a.Arguments)" }
}
W 'Run keys:'
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { W "  $($_.Name) = $($_.Value)"; Show-StartedScript "$($_.Value)" }
}
foreach ($sk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx' | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -ErrorAction SilentlyContinue })) {
    (Get-ItemProperty -LiteralPath $sk.PSPath).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and $_.Name -ne '(default)' -and $_.Value -is [string] -and $_.Value.Trim('| ') } |
        ForEach-Object { W "  RunOnceEx\$($sk.PSChildName)\$($_.Name) = $($_.Value)"; Show-StartedScript (($_.Value -replace '^\|+', '').Trim()) }
}
# Questions ask for "the script in the all-users Startup folder" and "the name of the WMI event filter".
W 'Startup folders (all users and each user):'
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*", 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*' -Force |
    Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { W "  $($_.FullName)   -> $((Get-Content -LiteralPath $_.FullName -TotalCount 3) -join ' | ')" }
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
foreach ($t in 'sethc', 'utilman', 'osk', 'Magnify', 'Narrator', 'DisplaySwitch', 'AtBroker') {
    $f = Get-Item "$env:windir\System32\$t.exe" -ErrorAction SilentlyContinue
    # Windows' own originals differ (utilman2, ScreenMagnifier, SR): flag a shell posing as the tool, or a non-Microsoft file.
    if ($f -and ("$($f.VersionInfo.OriginalFilename)" -match '^(cmd|powershell|pwsh|explorer|taskmgr|conhost|nc|ncat|netcat)\b' -or "$($f.VersionInfo.CompanyName)" -notmatch 'Microsoft')) {
        W "  $($f.FullName) is really '$($f.VersionInfo.OriginalFilename)' ($($f.VersionInfo.FileDescription), $($f.VersionInfo.CompanyName))"
    }
}
# Domain controller: the State-round questions asked about AD accounts (AS-REP roasting), the DC policy and LSA packages.
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 -and (Get-Module -ListAvailable ActiveDirectory)) {
    Say 'domain controller details'
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $d = Get-ADDomain
    W "DOMAIN $($d.DNSRoot) ($($d.NetBIOSName))  level $($d.DomainMode)"
    W 'Domain users (name, enabled, last logon, password set, flags, description):'
    Get-ADUser -Filter * -Properties LastLogonDate, PasswordLastSet, Description, userAccountControl, adminCount, servicePrincipalName, 'msDS-AllowedToDelegateTo', memberOf, scriptPath, profilePath, homeDirectory, altSecurityIdentities, info, comment |
        Sort-Object SamAccountName | ForEach-Object {
            $u = $_.userAccountControl; $fl = @()
            if ($u -band 0x400000) { $fl += 'NO-PREAUTH (AS-REP roastable)' }; if ($u -band 0x20) { $fl += 'PASSWORD-NOT-REQUIRED' }
            if ($u -band 0x10000) { $fl += 'NEVER-EXPIRES' }; if ($u -band 0x80) { $fl += 'REVERSIBLE' }; if ($u -band 0x80000) { $fl += 'TRUSTED-FOR-DELEGATION' }
            if ($_.servicePrincipalName) { $fl += "SPN(kerberoastable): $($_.servicePrincipalName -join ',')" }
            if ($_.'msDS-AllowedToDelegateTo') { $fl += "delegates-to: $($_.'msDS-AllowedToDelegateTo' -join ',')" }
            if ($_.adminCount -eq 1) { $fl += 'adminCount=1' }
            W ("  {0,-16} {1,-6} {2,-22} {3,-22} {4}  {5}" -f $_.SamAccountName, $_.Enabled, $_.LastLogonDate, $_.PasswordLastSet, ($fl -join ' '), $_.Description)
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
# Mail folders of Thunderbird (mbox files: Inbox, Sent, Drafts...) and other mbox/.eml files in profiles: each message's
# headers and body; a base64 or quoted-printable body is decoded, so a message "sent encoded" can be read.
function Get-MailMessages([string]$Text) {
    foreach ($m in ($Text -split '(?m)^From (?=\S.*\d{4}\s*$)') | Where-Object { $_.Trim() }) {
        $parts = $m -split '\r?\n\r?\n', 2; $head = $parts[0]; $body = if ($parts.Count -gt 1) { $parts[1] } else { '' }
        $h = @{}; foreach ($l in ($head -replace '\r?\n[ \t]+', ' ') -split '\r?\n') { if ($l -match '^([\w-]+):\s*(.*)$') { $h[$matches[1].ToLower()] = $matches[2] } }
        if ("$($h['content-transfer-encoding'])" -match '(?i)base64') { try { $body = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($body -replace '\s', ''))) } catch { } }
        elseif ("$($h['content-transfer-encoding'])" -match '(?i)quoted-printable') { $body = [regex]::Replace(($body -replace '=\r?\n', ''), '=([0-9A-Fa-f]{2})', { param($x) [char][Convert]::ToByte($x.Groups[1].Value, 16) }) }
        [pscustomobject]@{ From = $h['from']; To = $h['to']; Date = $h['date']; Subject = $h['subject']; Body = ($body.Trim() -replace '\s+', ' ') }
    }
}
W 'Mail folders (Thunderbird mbox and .eml files in profiles; encoded bodies decoded):'
foreach ($f in @(Get-FilesUnder 'C:\Users\*\AppData\Roaming\Thunderbird\Profiles\*\Mail', 'C:\Users\*\AppData\Roaming\Thunderbird\Profiles\*\ImapMail' |
                 Where-Object { $_.Extension -in '', '.eml' -and $_.Length -gt 0 -and $_.Length -lt 2MB }) +
              @(Get-FilesUnder 'C:\Users\*\Documents', 'C:\Users\*\Desktop', 'C:\Users\*\Downloads' -Filter *.eml | Where-Object Length -lt 2MB)) {
    $t = try { [IO.File]::ReadAllText($f.FullName) } catch { $null }; if (-not $t -or $t -notmatch '(?im)^(From|Subject|To):') { continue }
    W "  $($f.FullName)"
    foreach ($msg in @(Get-MailMessages $t) | Select-Object -First 20) {
        W "    $($msg.Date) | from $($msg.From) | to $($msg.To) | $($msg.Subject)"
        if ($msg.Body) { W "      body: $($msg.Body.Substring(0, [Math]::Min(300, $msg.Body.Length)))" }
    }
}
W 'Saved Remote Desktop connection files (.rdp) in the user folders (where they connect, and as whom):'
foreach ($f in @(Get-FilesUnder 'C:\Users\*\Documents', 'C:\Users\*\Desktop', 'C:\Users\*\Downloads' -Filter *.rdp -Depth 2)) {
    $l = @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(full address|alternate full address|username|gatewayhostname|remoteapplicationprogram|alternate shell)\s*:' })
    W "  $($f.FullName)   $(($l | ForEach-Object { $_.Trim() }) -join ' | ')"
}
W 'Browser history (Edge, Chrome, Firefox, including unused profiles):' 
Get-ChildItem 'C:\Users\*\AppData\Local\Microsoft\Edge\User Data\*\History','C:\Users\*\AppData\Local\Google\Chrome\User Data\*\History','C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite' -Force -ErrorAction SilentlyContinue | ForEach-Object {
    W "  $($_.FullName)"
    # Recent visits are often still in the write-ahead log (-wal) or journal beside the database, not in the file itself.
    # Read shared, so a browser that is open does not stop it.
    $urls = foreach ($f in @($_.FullName, "$($_.FullName)-wal", "$($_.FullName)-journal")) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite, Delete'); $ms = New-Object IO.MemoryStream; $fs.CopyTo($ms); $fs.Close()
            $text = [Text.Encoding]::ASCII.GetString($ms.ToArray())
            Get-HistoryEntries $text
        } catch { W "    (could not read $(Split-Path $f -Leaf): $($_.Exception.Message))" }
    }
    @($urls) | Sort-Object -Unique | ForEach-Object { W "    $_" }
}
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
    if ($c) {
        W "  $($_.PSChildName): $c"
        foreach ($m in [regex]::Matches($c, '-EncodedCommand\s+(\S+)')) { Show-Decoded $m.Groups[1].Value }
    }
}
W 'Group Policy preference passwords (cpassword, Microsoft published the key):'
Get-ChildItem 'C:\Windows\SYSVOL','C:\ProgramData\Microsoft\Group Policy\History' -Recurse -Filter *.xml -Force -ErrorAction SilentlyContinue | ForEach-Object {
    foreach ($m in [regex]::Matches((Get-Content -LiteralPath $_.FullName -Raw), 'cpassword="([^"]+)"')) {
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
W 'Listening TCP ports:'
Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object { $p = Get-Process -Id $_.OwningProcess; W ("  {0,-6} {1,-20} {2}" -f $_.LocalPort, $p.ProcessName, $p.Path) }
W 'Account:password lines outside the user folders (spray / brute-force output, password logs) - the account is often a forensics answer:'
Say 'looking for account:password lines'
foreach ($h in @(Get-CredentialDumps)) { W "  $($h.File.FullName)  ->  account $(([regex]::Match($h.Line, $CredLineRe)).Groups[1].Value)  ($($h.Line))" }
W ''
W 'Files changed in the last 14 days (outside Windows, Program Files, AppData):'
Say 'checking recently changed files'
@(Get-AllFiles) -notmatch '\\(Program Files[^\\]*|ProgramData|Recovery)\\|\\AppData\\|\\Users\\(All Users|Default)\\|Forensics-Report|cp-log-|cp-linux-hardening' | ForEach-Object { Get-Item -LiteralPath $_ -Force } |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } | Sort-Object LastWriteTime -Descending | Select-Object -First 40 | ForEach-Object { W ("  {0:yyyy-MM-dd HH:mm}  {1}" -f $_.LastWriteTime, $_.FullName) }

$lines | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "  Report: $out" -ForegroundColor Green
Start-Process notepad.exe $out
