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
}
function Show-Decoded($s) {
    try { $t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)); if ($t -match '^[\x20-\x7E\r\n\t]+$') { W "    base64 '$s' -> $t" } } catch { }
    if ($s -match '^([0-9a-fA-F]{2}){8,}$' -and $s.Length -notin 32, 40, 64, 128) { W "    hex '$s' -> $(-join ($s -split '(..)' | Where-Object { $_ } | ForEach-Object { [char][Convert]::ToByte($_, 16) }))" }
    if ($s -match '^[01]{8}( [01]{8})+$') { W "    binary -> $(-join ($s -split ' ' | ForEach-Object { [char][Convert]::ToByte($_, 2) }))" }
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
$questions = @(Get-ChildItem -LiteralPath $QuestionDir -File | Where-Object { $_.Name -match '^Forensics?\s*Question' } | Sort-Object Name)
if (-not $questions) { Write-Host "No 'Forensics Question' files in $QuestionDir" -ForegroundColor Yellow }
$users = @(Get-LocalUser | ForEach-Object { $_.Name })

foreach ($q in $questions) {
    Say "--- $($q.Name)"
    $text = Get-Content -LiteralPath $q.FullName -Raw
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
W 'Scheduled tasks outside \Microsoft\:'
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
    # Questions ask "runs as SYSTEM at every logon": show who it runs as and what starts it.
    $trig = ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task|Trigger$', '' }) -join ','
    W "  $($_.TaskPath)$($_.TaskName) -> $($_.Actions.Execute) $($_.Actions.Arguments)   [runs as $($_.Principal.UserId) $($_.Principal.RunLevel); trigger $trig]"
}
W 'Run keys:'
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { W "  $($_.Name) = $($_.Value)" }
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
foreach ($t in 'sethc', 'utilman', 'osk', 'Magnify', 'Narrator', 'DisplaySwitch', 'AtBroker') {
    $f = Get-Item "$env:windir\System32\$t.exe" -ErrorAction SilentlyContinue
    # Windows' own originals differ (utilman2, ScreenMagnifier, SR): flag a shell posing as the tool, or a non-Microsoft file.
    if ($f -and ("$($f.VersionInfo.OriginalFilename)" -match '^(cmd|powershell|pwsh|explorer|taskmgr|conhost|nc|ncat|netcat)\b' -or "$($f.VersionInfo.CompanyName)" -notmatch 'Microsoft')) {
        W "  $($f.FullName) is really '$($f.VersionInfo.OriginalFilename)' ($($f.VersionInfo.FileDescription), $($f.VersionInfo.CompanyName))"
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
W 'Files changed in the last 14 days (outside Windows, Program Files, AppData):'
Say 'checking recently changed files'
@(Get-AllFiles) -notmatch '\\(Program Files[^\\]*|ProgramData|Recovery)\\|\\AppData\\|\\Users\\(All Users|Default)\\|Forensics-Report|cp-log-|cp-linux-hardening' | ForEach-Object { Get-Item -LiteralPath $_ -Force } |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } | Sort-Object LastWriteTime -Descending | Select-Object -First 40 | ForEach-Object { W ("  {0:yyyy-MM-dd HH:mm}  {1}" -f $_.LastWriteTime, $_.FullName) }

$lines | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "  Report: $out" -ForegroundColor Green
Start-Process notepad.exe $out
