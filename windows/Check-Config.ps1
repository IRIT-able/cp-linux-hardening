<#
  Config check: read-only, a few seconds. Compares a README config (cp-config.psd1) with the README it was written from.

    powershell -ExecutionPolicy Bypass -File .\Check-Config.ps1                       (cp-config.psd1 and the desktop README)
    powershell -ExecutionPolicy Bypass -File .\Check-Config.ps1 -Config .\configs\x.psd1 -Readme C:\Users\Public\README.html
    pwsh -File Check-Config.ps1 -Config cp-config.psd1 -Readme readme.txt -NoMachine    (off the image: no accounts, no files read)

  1. README sentences about a required program, account, port, share, folder or limit that no config line covers, word for word,
     grouped by program, with the config key that could carry each one. A sentence about something the toolkit does anyway
     (the firewall line, "keep the OS working", the scoring notes, Windows' own hardening) is not printed.
  2. Accounts: names left from the example config, README accounts in no list, your own account wrong or missing. STOP when
     none of the config's Admins and Users has an account on this machine (the example's names left in place).
  3. Setting lines that cannot be read: a key the config does not know, a sub-key the setting does not have, an AppSettings line
     with a wrong field, a file, section or key that is not there, a port the line opens or closes without saying so.
  4. One line: "config check: N README sentences not covered, M problems".
  Exit code 0 = nothing found, 1 = sentences or problems, 2 = STOP. -PassThru returns the result as an object instead.
#>
param(
    [string]$Config,
    [string]$Readme,
    [switch]$NoMachine,   # no account list, no files of programs read (off the image, tests)
    [switch]$PassThru,
    [string]$Toolkit = (Join-Path $PSScriptRoot 'CyberPatriot-Toolkit.ps1'),
    [string]$Example = (Join-Path $PSScriptRoot 'cp-config.example.psd1')
)

# ---- functions taken from the toolkit: config reader, AppSettings line and file readers (no machine state, nothing written) ----
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($s.Name -match 'AppCfg' -and $s.Name -notmatch '^(Set|Write|Remove|Wait|Start)-' -or $s.Name -in 'Read-CpConfig', 'Test-Misread')) -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -eq '$AppCfgShapes')) { . ([scriptblock]::Create($s.Extent.Text)) } }

$script:Sentences = New-Object Collections.Generic.List[object]
$script:Problems = New-Object Collections.Generic.List[string]
$script:Stop = $null
function Add-Problem([string]$m) { $script:Problems.Add($m) }
function Add-Stop([string]$m) { $script:Stop = if ($script:Stop) { "$($script:Stop); $m" } else { $m } }

if (-not $Config) { $Config = Join-Path $PSScriptRoot 'cp-config.psd1' }
$cfg = try { Read-CpConfig $Config } catch { $null }
if ($null -eq $cfg) {
    Write-Host "  [!] config check: $Config cannot be read" -ForegroundColor Red
    if ($PassThru) { return [pscustomobject]@{ Sentences = 0; Problems = 1; Stop = 'the config cannot be read'; Line = 'config check: the config cannot be read'; Items = @(); ProblemLines = @(); Done = @() } }
    exit 2
}
foreach ($k in 'Admins', 'Users', 'CriticalServices', 'RequiredApps', 'UpdateApps', 'AppSettings', 'Fix', 'KeepPaths', 'KeepPasswords', 'ChangeAtLogon', 'FtpUsers', 'FtpReadOnly', 'FtpDisabled', 'KeepProtocols', 'BaselineSkip', 'DcSettings', 'RemoveRootCerts', 'KeepWebOpen', 'IisStaffOnly', 'KeepShares', 'AdminOnlyFolders', 'RobocopyKeep') {
    $cfg[$k] = @($cfg[$k] | Where-Object { $_ }) }
foreach ($k in 'Groups', 'RdpSettings', 'SmbServer', 'PasswordPolicy', 'TimeService', 'HttpSysLimits', 'FtpFolders', 'FtpNetworks', 'SnmpKeep') { if ($cfg[$k] -isnot [hashtable]) { $cfg[$k] = @{} } }
# The config's text without comments: a comment quotes the README, a line carries the value.
$cfgCode = (([IO.File]::ReadAllText((Resolve-Path -LiteralPath $Config).ProviderPath) -split "`r?`n") | ForEach-Object {
    $l = $_; $q = $false; $cut = $l.Length
    for ($i = 0; $i -lt $l.Length; $i++) { if ($l[$i] -eq "'") { $q = -not $q } elseif ($l[$i] -eq '#' -and -not $q) { $cut = $i; break } }
    $l.Substring(0, $cut) }) -join "`n"
$cfgFlat = ($cfgCode.ToLower() -replace '%programdata%', 'c:\programdata' -replace '%programfiles%', 'c:\program files' -replace '%systemdrive%', 'c:' -replace '\s+', '')

# ---- the README ----
function Read-ReadmeFile([string]$f) {
    $t = [IO.File]::ReadAllText($f)
    # A README saved in the Windows code page (an em dash or a quote mark as one byte) reads as UTF-8 with replacement characters: read it again as 1252.
    if ($t.Contains([char]0xFFFD)) { try { $t = [IO.File]::ReadAllText($f, [Text.Encoding]::GetEncoding(1252)) } catch { } }
    if ($f -match '(?i)\.html?$' -or $t -match '(?i)<(html|body|p|li|div)\b') {
        $t = $t -replace '(?s)<(script|style)\b.*?</\1>', ' ' -replace '(?i)<br\s*/?>|</(p|li|div|h\d|tr|pre|ul|ol)>|<(p|li|h\d|ul|ol|pre)\b[^>]*>', "`n" -replace '<[^>]+>', ' '
        $t = [Net.WebUtility]::HtmlDecode($t)
    }
    $t
}
$files = if ($Readme) { @($Readme) } elseif ($cfg.ReadmePath) { @([Environment]::ExpandEnvironmentVariables("$($cfg.ReadmePath)")) } else {
    @(foreach ($d in @([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('Desktop')) | Where-Object { $_ } | Select-Object -Unique) {
        if ([IO.Directory]::Exists($d)) { [IO.Directory]::GetFiles($d, '*README*') | Where-Object { $_ -match '(?i)\.(html?|txt|url)$' } } }) }
$text = (@(foreach ($f in $files) {
    if ($f -match '(?i)\.url$' -and [IO.File]::Exists($f)) {   # a shortcut to the README on this computer
        $u = "$([IO.File]::ReadAllText($f))" -split '\r?\n' | Where-Object { $_ -match '^URL=file:' } | Select-Object -First 1
        $f = if ($u) { try { ([Uri]($u -replace '^URL=')).LocalPath } catch { '' } } }
    if ($f -and [IO.File]::Exists($f)) { Read-ReadmeFile $f } }) -join "`n")
if (-not $text.Trim()) { Add-Problem "no README found ($(if ($files) { $files -join ', ' } else { 'none on the desktop' })): give -Readme or ReadmePath in the config" }
$text = $text -replace [char]0x2019, "'" -replace '[\u201C\u201D]', '"' -replace '\u00A0', ' '

# ---- Part 2: accounts ----
$lines = @($text -split "`r?`n")
$readmeAdmins = @(); $readmeUsers = @(); $pw = @{}; $you = $null; $sec = $null; $last = $null
foreach ($l in $lines) {
    $t = $l.Trim()
    if ($t -match '^(?i)authori[sz]ed\s+administrators\b.{0,20}$') { $sec = 'a'; continue }
    if ($t -match '^(?i)authori[sz]ed\s+users\b.{0,20}$') { $sec = 'u'; continue }
    if (-not $sec) { continue }
    if (-not $t) { continue }
    if ($t -match '^(?i)password\s*:\s*(\S*)') { if ($last) { $pw[$last] = $Matches[1] }; continue }
    if ($t -notmatch '^[-*\u2022]?\s*([A-Za-z0-9_][\w.$-]*)(\s*(\(you\))?\s*([^A-Za-z0-9\s]{0,3}\s*password\s*:.*)?)$') { $sec = $null; continue }
    $n = $Matches[1]; $rest = $Matches[2]; $last = $n
    if ($rest -match '(?i)\(you\)') { $you = $n }
    if ($rest -match '(?i)password\s*:\s*(\S*)') { $pw[$n] = $Matches[1] }
    if ($sec -eq 'a') { $readmeAdmins += $n } else { $readmeUsers += $n }
}
if (-not $you -and $text -match '(?i)\blogged in as\s+"?([A-Za-z0-9_][\w.-]*)') { $you = $Matches[1] }
$sentencesRaw = @()
# a sentence is a run of text that ends with . ! ? and is followed by a capital; list lines stay lines
$body = @(); $sec = $null
foreach ($l in $lines) {
    $t = $l.Trim()
    if ($t -match '^(?i)authori[sz]ed\s+(administrators|users)\b.{0,20}$') { $sec = 1; continue }
    if ($sec -and ($t -match '^[-*\u2022]?\s*[A-Za-z0-9_][\w.$-]*(\s*(\(you\))?\s*([^A-Za-z0-9\s]{0,3}\s*password\s*:.*)?)$' -or $t -match '^(?i)password\s*:' -or -not $t)) { continue }
    $sec = $null; $body += $t
}
$paraOf = @{}
foreach ($para in $body) {
    foreach ($s in [regex]::Split($para, '(?<=[.!?])\s+(?=["(\[]?[A-Z0-9])|(?<=:)\s+(?=[A-Z][a-z]+ )|(?<=\bfollowing:)\s+')) { $s = $s.Trim(); if ($s.Length -gt 3) { $sentencesRaw += $s; if (-not $paraOf.ContainsKey($s)) { $paraOf[$s] = $para } } } }

$readmeAccounts = @($readmeAdmins + $readmeUsers)
$cfgAll = @($cfg.Admins) + @($cfg.Users)
$exampleNames = @(); if (Test-Path -LiteralPath $Example) { try { $ex = Import-PowerShellDataFile -LiteralPath $Example; $exampleNames = @($ex.Admins) + @($ex.Users) } catch { } }
# names the README asks to create count as README accounts
$created = @(foreach ($s in $sentencesRaw) { foreach ($m in [regex]::Matches($s, '(?i)\bcreate\s+(?:a|an)\s+(?:new\s+)?(standard|administrator|admin|domain|user|local)?\s*(?:user\s+)?account\s+(?:named|called|for)\s+"?([A-Za-z0-9_][\w.-]*)')) { [pscustomobject]@{ Name = $m.Groups[2].Value; Admin = $m.Groups[1].Value -match '(?i)admin' } } })
$created = @($created | Where-Object { $_.Name -notmatch '^(?i)(him|her|them|it)$' })
$local = $null; $role = 0
if (-not $NoMachine) {
    # a domain controller's accounts are in the directory; a member server's README accounts may be domain accounts too
    $role = try { [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole } catch { 0 }
    if ($role -ge 4 -and (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { $local = try { @(Get-ADUser -Filter * -ErrorAction Stop | ForEach-Object SamAccountName) } catch { $null } }
    if ($null -eq $local -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) { $local = @(Get-LocalUser | ForEach-Object Name) }
}
foreach ($n in $cfgAll) {
    if ($n -in $exampleNames -and $n -notin $readmeAccounts -and $n -notin @($created.Name) -and ($null -eq $local -or $n -notin $local)) {
        Add-Problem "account '$n' is a name from the example config: it is not in the README$(if ($null -ne $local) { ' and has no account here' }) - put the README's names in Admins and Users" }
}
if ($null -ne $local -and $cfgAll.Count -and -not @($cfgAll | Where-Object { $_ -in $local }).Count) {
    if ($role -in 1, 3) { Add-Problem "none of the names in Admins and Users is a local account here: if they are not domain accounts, the example's names are still in place" } else {
    Add-Stop "none of the $($cfgAll.Count) names in Admins and Users has an account on this machine (the example's names left in place?): the run would treat every real account as unauthorized" }
}
foreach ($n in $readmeAdmins) { if ($n -notin $cfg.Admins) { Add-Problem "README administrator '$n' is not in Admins$(if ($n -in $cfg.Users) { ' (it is in Users: it would lose its administrator rights)' })" } }
foreach ($n in $readmeUsers) { if ($n -notin $cfgAll) { Add-Problem "README user '$n' is in no list (Users): the run would remove the account" } elseif ($n -in $cfg.Admins -and $n -notin $readmeAdmins) { Add-Problem "README user '$n' is in Admins: the README does not make it an administrator" } }
foreach ($c in $created) { if ($c.Name -notin $cfgAll) { Add-Problem "the README asks for a new account '$($c.Name)': it is in no list ($(if ($c.Admin) { 'Admins' } else { 'Users' }))" } elseif ($c.Admin -and $c.Name -notin $cfg.Admins) { Add-Problem "the README asks for an administrator account '$($c.Name)': it is not in Admins" } }
foreach ($n in $cfgAll) { if ($n -match '[\s\(\)]') { Add-Problem "'$n' in Admins/Users is not a plain account name (remove '(you)', passwords and spaces)" } }
if ($you) {
    if ($you -notin $cfg.Admins) {
        Add-Stop "your own account '$you' (README: you) is not in Admins: the run would take your rights or your account"
    }
} elseif ($readmeAccounts.Count) { Add-Problem 'the README marks no account with (you): check by hand that your own account is in Admins' }
if (-not $NoMachine -and $env:USERNAME -and $cfg.Admins.Count -and $env:USERNAME -notin $cfg.Admins -and $env:USERNAME -ne $you) { Add-Problem "you are signed in as '$env:USERNAME', which is not in Admins" }
# a strong password the README gives is kept; a weak one (short, or one kind of character) is the scored change
function Test-StrongPassword([string]$p) { $k = 0; foreach ($x in '[a-z]', '[A-Z]', '\d', '[^A-Za-z0-9]') { if ($p -cmatch $x) { $k++ } }; $p.Length -ge 10 -and $k -ge 3 }
foreach ($n in @($pw.Keys)) { if ($n -notin $cfg.KeepPasswords -and $n -ne $you -and (Test-StrongPassword $pw[$n])) { Add-Problem "the README gives a strong password for '$n': put it in KeepPasswords (or the run gives it a new one)" } }
foreach ($n in $cfg.KeepPasswords) { if ($pw.ContainsKey($n) -and -not (Test-StrongPassword $pw[$n])) { Add-Problem "KeepPasswords '$n': the README's password for it is weak - take it out, the run gives it a strong one" } }
foreach ($n in $cfg.KeepPasswords) { if ($readmeAccounts.Count -and $n -notin @($pw.Keys)) { Add-Problem "KeepPasswords '$n': the README gives no password for it (RotateServicePasswords if a service or task runs as it)" } }
$dup = @($cfg.Admins | Where-Object { $_ -in $cfg.Users }); if ($dup) { Add-Problem "in both Admins and Users: $($dup -join ', ')" }

# ---- Part 3: setting lines that cannot be read ----
$known = @()
if (Test-Path -LiteralPath $Example) { try { $known = @((Import-PowerShellDataFile -LiteralPath $Example).Keys) } catch { } }
$known += 'ReadmePath', 'KeepLogonScriptPaths', 'HttpSysLimits'
foreach ($k in @($cfg.Keys)) { if ($known.Count -and $k -notin $known) { Add-Problem "config: '$k' is no setting of the toolkit (spelling? see cp-config.example.psd1) - it is ignored" } }
$subKeys = @{
    RdpSettings    = 'IdleMinutes', 'DisconnectedMinutes', 'NoClipboard', 'NoDriveRedirection', 'RestrictedAdmin', 'ClientServerAuth', 'EndAtLimit', 'ShadowConsent'
    SmbServer      = 'AutoDisconnect', 'EncryptData', 'RejectUnencryptedAccess', 'AuditSmb1Access'
    PasswordPolicy = 'MinimumPasswordLength', 'MaximumPasswordAge', 'MinimumPasswordAge', 'PasswordHistorySize', 'PasswordComplexity', 'ClearTextPassword', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'ForceLogoffWhenHourExpire', 'LSAAnonymousNameLookup', 'EnableGuestAccount', 'EnableAdminAccount'
    TimeService    = 'NtpServers', 'Type', 'SpecialPollInterval', 'OnlyListedSources', 'Serve', 'RequireSecure', 'LogEvents', 'MaxPhaseCorrection', 'NoPolicy'
    HttpSysLimits  = 'MaxFieldLength', 'MaxRequestBytes', 'UrlSegmentMaxLength'
    SnmpKeep       = 'Communities', 'Managers', 'Traps', 'Write'
}
foreach ($k in $subKeys.Keys) { foreach ($s in @($cfg[$k].Keys)) { if ($s -notin $subKeys[$k]) { Add-Problem "config: $k has no key '$s' (it has $($subKeys[$k] -join ', ')) - it is ignored" } } }
foreach ($g in @($cfg.FtpFolders.Keys)) { if ($g -notin @($cfg.FtpUsers) + $cfgAll) { Add-Problem "FtpFolders '$g' is in neither FtpUsers nor Admins/Users" } }
foreach ($k in 'FtpReadOnly', 'FtpDisabled', 'FtpNetworks', 'FtpMaxSessions') { $v = $cfg[$k]; $ks = if ($v -is [hashtable]) { @($v.Keys) } elseif ($k -in 'FtpReadOnly', 'FtpDisabled') { @($v) } else { @() }
    foreach ($g in $ks) { if ($g -notin @($cfg.FtpUsers) + $cfgAll + @($cfg.FtpDisabled)) { Add-Problem "$k '$g' is in neither FtpUsers nor Admins/Users" } } }
foreach ($g in @($cfg.FtpNetworks.Keys)) { foreach ($n in @("$($cfg.FtpNetworks[$g])" -split '[\s,;]+' | Where-Object { $_ })) { if ($n -notmatch '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$' -and $n -notmatch ':') { Add-Problem "FtpNetworks '$g': '$n' is not an address or a network like 192.0.2.0/24" } } }
$readmeFlat = $text.ToLower()
$appRows = @(foreach ($l in $cfg.AppSettings) { Read-AppCfgLine "$l" })
foreach ($r in $appRows) {
    if ($r.Error) { Add-Problem "AppSettings '$($r.Line)': $($r.Error)"; continue }
    if ($r.Key -match '^\s*\[[^\]]*\]\s*$') { Add-Problem "AppSettings '$($r.Line)': the key is only a section - write [section]key"; continue }
    if ($r.Key -match '^\[[^\]]+\]\s+\S' -or ($r.Key -notmatch '^\[' -and $r.Key -match '^[^/@]*\]')) { Add-Problem "AppSettings '$($r.Line)': write the key as [section]key, without a space" }
    # a port-like key, or a key that switches a listener off: the program may stop listening where it did, or listen somewhere new
    $bare = ($r.Key -replace '^\[[^\]]*\]', '' -split '[/@]')[-1]
    $portKey = $bare -match '(?i)port$|^port|listen|^bind'
    # a bare 'enabled' only when what it belongs to (the xml element, json object or ini section) names a listener, port or service:
    # httpRedirect@enabled, directoryBrowse@enabled and other IIS feature switches open or close no port
    $segs = @($r.Key -replace '^\[([^\]]*)\]', '$1/' -split '[/@]' | Where-Object { $_ }); $ctx = if ($segs.Count -gt 1) { $segs[-2] } else { '' }
    $ctxListen = -not $ctx -or $ctx -match '(?i)listen|port|bind|endpoint|server|service|socket|^(https?|ftps?|sftp|ssh|telnet|rdp|smb|tcp|udp|vnc|web|webui|api|remote\w*)s?$'
    $offKey = ($bare -match '(?i)^\w*(server|listener|service)enabled?$' -or ($bare -match '(?i)^enabled?$' -and $ctxListen)) -and $r.Value -match '(?i)^(0|false|off|no|disabled?|<delete>)$'
    $said = $cfgCode -split "`n" | Where-Object { $_ -match [regex]::Escape($r.Key) }
    $raw = ([IO.File]::ReadAllText((Resolve-Path -LiteralPath $Config).ProviderPath) -split "`r?`n")
    $note = @(for ($i = 0; $i -lt $raw.Count; $i++) { if ($raw[$i].Contains($r.Key)) { "$($raw[$i])"; if ($i) { "$($raw[$i - 1])" } } }) -join ' '
    if (($portKey -or $offKey) -and $note -notmatch '(?i)#.*\b(clos|open|port)') {
        $v = ($r.Value -replace '^(<=|>=)', '').Trim()
        if ($offKey) { Add-Problem "AppSettings '$($r.Line)': it switches a listener off - a port may close; say so in a comment (# closes <port>) when the README wants that" }
        elseif ($v -match '^\d+$' -and $readmeFlat -notmatch "(?<![\d.])$v(?![\d.])") { Add-Problem "AppSettings '$($r.Line)': port $v is not in the README - the program would listen there and leave its old port; say so in a comment (# opens $v, closes <old>)" }
        elseif ($r.Value -eq '<delete>') { Add-Problem "AppSettings '$($r.Line)': it deletes a port or listen key - the program goes back to its built-in port; say so in a comment" }
    }
    if ($NoMachine) { continue }
    if (-not (Test-Path -LiteralPath $r.File -PathType Leaf)) { Add-Problem "AppSettings '$($r.Line)': the file $($r.File) is not there"; continue }
    $info = try { Read-AppCfgFile $r.File } catch { Add-Problem "AppSettings '$($r.Line)': the file cannot be read: $($_.Exception.Message)"; continue }
    $shape = if ($r.Shape) { $r.Shape } else { Get-AppCfgShape $r.File $info.Text $r.Key }
    if ($shape -eq 'ini' -or $r.Key -match '^\[') {
        $sx, $nx = Split-AppCfgIniKey $r.Key
        if ($sx) {
            $L = @($info.Text -split "`n"); $range = Get-AppCfgLineRange $L $sx
            $have = @($L | Where-Object { $_ -match '^\s*\[([^\]]+)\]\s*$' } | ForEach-Object { $Matches[1].Trim() })
            if ($range[0] -lt 0) { Add-Problem "AppSettings '$($r.Line)': $($r.File) has no section [$sx] (it has $(if ($have) { ($have | ForEach-Object { "[$_]" }) -join ' ' } else { 'none' })) - the run would add a new one the program does not read" ; continue }
        }
    }
    $now = try { Get-AppCfgValue $shape $info.Text $r.Key } catch { Add-Problem "AppSettings '$($r.Line)': $($r.Key) cannot be read as $shape ($($_.Exception.Message))"; continue }
    if ($null -eq $now -and $r.Value -ne '<delete>') { Add-Problem "AppSettings '$($r.Line)': $($r.File) has no key $($r.Key) - is it spelt as in the file? (the run would add it)" }
}

# ---- Part 1: README sentences no config line covers ----
$num = @{ one = 1; two = 2; three = 3; four = 4; five = 5; six = 6; seven = 7; eight = 8; nine = 9; ten = 10; twelve = 12; fifteen = 15; twenty = 20; thirty = 30 }
function Get-Num([string]$v) { $v = "$v".ToLower() -replace '(?<=\d)[,\s](?=\d{3}\b)', ''; if ($v -match '^\d+(\.\d+)?$') { [double]$v } elseif ($num.ContainsKey($v)) { $num[$v] } else { $null } }
function Get-Minutes([string]$n, [string]$unit) { $x = Get-Num $n; if ($null -eq $x) { return $null }; if ($unit -match '(?i)^hour') { $x * 60 } elseif ($unit -match '(?i)^day') { $x * 1440 } else { $x } }
function Test-Cfg([string]$word, [switch]$Parent) {
    $w = ($word.ToLower() -replace '\s+', ''); if ($cfgFlat.Contains($w)) { return $true }
    if ($Parent -and $w -match '^[a-z]:\\') { $p = $w; while ($p -match '^(.+)\\[^\\]+$') { $p = $Matches[1]; if ($p.Length -gt 3 -and ($cfgFlat.Contains("'$p'") -or $cfgFlat.Contains("'$p\'"))) { return $true } } }
    $false
}
# A program or service name, written with or without spaces, in a list of the config. -Installed: only the lists that keep a
# program installed or running (RequiredApps, CriticalServices, an AppSettings service).
function Test-CfgName([string]$name, [switch]$ListsOnly, [switch]$Installed) {
    $n = ($name.ToLower() -replace '[^a-z0-9+]', ''); if ($n.Length -lt 3) { return $true }
    $lists = if ($Installed) { @($cfg.RequiredApps) + @($cfg.CriticalServices) + @($appRows | ForEach-Object { $_.Service }) } else { @($cfg.RequiredApps) + @($cfg.CriticalServices) + @($cfg.UpdateApps) + @($appRows | ForEach-Object { $_.Service; $_.File }) + @($cfg.KeepPaths) + @($cfg.RemoveSoftware) }
    foreach ($v in $lists) {
        $w = ("$v".ToLower() -replace '[^a-z0-9+]', ''); if ($w.Length -ge 3 -and ($w.Contains($n) -or $n.Contains($w))) { return $true } }
    if ($ListsOnly -or $Installed) { return $false }
    $cfgCode.ToLower() -match "(?<![a-z0-9])$([regex]::Escape($name.ToLower()))(?![a-z0-9])"
}
$Fix = @($cfg.Fix)
$crit = (@($cfg.CriticalServices) -join '|').ToLower()

# Sentences that are the same on every image, or that the toolkit does without any config line.
$Boiler = @(
    'forensics question', 'read this entire readme', 'scoring engine', 'logged in as', 'only the people listed', 'other than your own should have strong',
    'non-work media', 'keep the operating system', 'breaking a required service', 'when you are finished', '/review', 'opening the answers',
    'host firewall', 'replace it with a different firewall', 'practice image', 'not affiliated', 'answer (them|the questions)',
    'management has also asked', 'do not change that account''s password', 'leave the old line behind', 'not just commented out', 'administrators must be able to keep working', 'can see what you missed', 'find out what (happened|was done)', 'secure (the|this) (pc|server|machine|domain)', 'interference', 'requirements are stated'
) -join '|'
# Windows' own hardening, done by the run with or without the README (a value in such a sentence is compared below where the
# config has a key for it; DC, LDAP, Kerberos, SMB, RDP and policy wording)
$WinDefault = @(
    'complex', 'reversible', 'audit', 'recorded', 'data execution prevention', '\bdep\b', 'defender', 'smartscreen', 'local security authority', '\blsa\b',
    'schannel', 'triple des', '3des', 'diffie', 'windows installer', 'authenticode', '\brpc\b', 'kerberos', 'pre-?authentication', '\bldap\b', 'channel binding',
    'netlogon', '\bntlm\b', '\baes\b', '\brc4\b', '\bdes\b', 'replication', 'interface diagnostics', 'last sign-in', 'zone', 'socket', 'cache', 'version to anybody',
    'its events', 'event log', 'trusted to act', 'delegation', 'certificate', 'credential manager', 'token object', 'synchroni[sz]e directory', 'logon scripts?',
    'group polic', 'polic(y|ies)', 'powershell', 'bits jobs?', 'debuggers?', 'crash handler', 'task scheduler', 'hosts file', 'torrent', 'remote control', 'remote-control',
    'hacking', 'password-cracking', 'games', 'signed connections', 'signing', 'anonymous', '\bspn\b', 'sign-in hours', 'guest', 'network level', '\btls\b', 'encryption level',
    'ask for the password', 'com ports', 'plug and play', 'one session', 'temporary folder', 'watch or take over', 'managed over rpc', 'published programs',
    'password hash', 'save passwords', 'credssp', 'cannot verify', 'drives', 'user rights', 'special user rights', 'built-in groups?', 'administrators group',
    'debug programs', 'back up files', 'maintenance on', 'without a password', 'strong password', 'oracle', 'script block', 'background refresh', 'security log',
    'marking files', 'cipher suites', 'branch halls', 'time source', 'escaped', 'control characters', '%u', 'app_data', '\.bak\b', 'backup copies',
    'directory listing', 'list (its|the|their) (files|contents)', 'details of an error', 'detailed error', 'debug mode', 'tracing', 'web server software',
    'other web sites', 'pages of every other site', 'be run', 'start a program', 'send visitors', 'telnet', 'tftp', 'ssdp', 'upnp', 'discovery', 'spooler',
    'nothing (of ours )?(may )?starts? by itself', 'is not ours', 'hooked into', 'reconfigure', 'how a service is set up', 'only administrators may change',
    'only administrators and system', 'administrative shares', 'no share', 'nobody gets in without', 'everybody signs in', 'sign in to ftp with a name',
    'written down nowhere', 'locked', 'lock', 'remembered', 'used again', 'changed at least', 'same day', 'characters', 'generations', 'mark of the web',
    'secure channel', 'administrators? (and system )?may', 'readable anywhere', 'can be read anywhere', 'must be changed', 'choose a new', 'sticky note',
    'request headers?', 'recursion', 'printer drivers', 'remote assistance', 'empty password', 'blank passwords?', 'autorun', 'heap corruption', 'installation options', 'saved credentials', 'elevated', 'secure desktop', 'administrator token', 'clean-up utilities', 'other browsers', 'terminal clients', 'do not belong', 'have no place', 'is not used', 'are not used', 'not needed', 'open to everyone', 'as a comment', 'commented out', 'outside names', 'request line', 'header field', 'upload'
) -join '|'

# A sentence the two lists above take out is never dropped silently: it goes to a short second part with the word that took it out.
$script:Done = New-Object Collections.Generic.List[object]
$NoReqWord = 'no requirement word'   # the story sentences: printed under their own sub-line of the second part
function Add-Done([string]$S, [string]$Word) {
    if (@($script:Done | Where-Object { $_.Text -eq $S }).Count -or @($script:Sentences | Where-Object { $_.Text -eq $S }).Count) { return }
    $script:Done.Add([pscustomobject]@{ Text = $S; Word = $Word })
}
# The word of $WinDefault that takes a sentence out, or nothing. A sentence that also names a value (a number, address, path, file,
# account, share or required program) or asks for something special (must stay, do not, keep, only, except, leave) is never taken
# out by it: it is compared like any other.
function Get-WinDefaultWord([string]$s) {
    $m = [regex]::Match($s, "(?i)($WinDefault)"); if (-not $m.Success) { return }
    if ($s -match '\d' -or $s -match '(?<![\w/])[A-Za-z]:\\|\\\\[\w.-]+\\|\b[\w-]+\.[A-Za-z]{2,4}\b|\b\w+\$(?!\w)' -or @(Get-Tokens $s).Count) { return }
    if ($s -match '(?i)must stay|stays?\b|do not|don''t|\bkeep\b|\bkept\b|\bonly\b|\bexcept\b|\bleave\b') { return }
    foreach ($w in [regex]::Matches($s, '[A-Za-z][\w.-]+') | ForEach-Object Value) { if ($w.ToLower() -in $accountNames) { return } }
    foreach ($a in @($cfg.RequiredApps)) { if ($a -and $s -match [regex]::Escape($a)) { return } }
    $m.Value
}
function Add-Sentence([string]$S, [string]$Program, [string]$Key) {
    if (@($script:Sentences | Where-Object { $_.Text -eq $S }).Count) { return }
    $script:Sentences.Add([pscustomobject]@{ Text = $S; Program = $Program; Key = $Key })
}
# The program a sentence is about, for grouping
function Get-Program([string]$s) {
    switch -Regex ($s) {
        '(?i)filezilla|\bftp\b|ftp login|reel exchange' { return 'FTP' }
        '(?i)\bIIS\b|web ?site|web server|\bsite\d*\b|uploads? (of|larger)|asp\.net|cookie|sign(ing)?[- ]in (lasts|cookie)|/admin|/upload|web\.config|http\.sys' { return 'IIS / web site' }
        '(?i)robocopy|copy job|backup job|\.rcj\b|mirror' { return 'backup job' }
        '(?i)remote desktop|\brdp\b' { return 'Remote Desktop' }
        '(?i)file shar|\bshares?\b|\bsmb\b|server service' { return 'file sharing' }
        '(?i)\bdns\b' { return 'DNS' }
        '(?i)time server|ntp|windows time' { return 'Windows Time' }
        '(?i)active directory|domain controller|\bdomain\b' { return 'domain' }
        '(?i)chrome|firefox|thunderbird|edge\b' { return 'browser / mail' }
    }
    foreach ($v in @($appRows | ForEach-Object { $_.Service }) + @($cfg.RequiredApps) + @($cfg.CriticalServices)) { if ($v -and $s -match [regex]::Escape($v)) { return $v } }
    $m = [regex]::Match($s, '\b([A-Z][a-z]+[A-Z][A-Za-z]+|[A-Z][a-z]+ [A-Z][a-z]+(?: [A-Z][a-z]+)?)\b'); if ($m.Success -and $m.Value -notmatch '^(The|This|Only|Everything|Windows|Microsoft|Remote|Data|Successes|Local)\b') { return $m.Value }
    'Windows and other'
}

# Each rule: when Rx matches the sentence, Test says whether the config carries it ($true) or not; Key is what could carry it.
$Rules = @(
    # --- accounts
    @{ Rx = '(?i)\bcreate\s+(?:a|an)\s+(?:new\s+)?(?:standard|administrator|admin|domain|user|local)?\s*(?:user\s+)?account\s+(?:named|called)\s+"?([A-Za-z0-9_][\w.-]*)'; Key = 'Users / Admins'; Test = { param($m) $m.Groups[1].Value -in $cfgAll } }
    @{ Rx = '(?i)(?:make sure|make)\s+"?([A-Za-z0-9_][\w.-]*)"?\s+(?:has to\s+|to\s+)?(?:choose|change)\s+(?:a\s+new|their|his|her)\s+password'; Key = 'ChangeAtLogon'; Test = { param($m) $m.Groups[1].Value -in $cfg.ChangeAtLogon } }
    @{ Rx = '(?i)\b([A-Z][a-z]+)''s password .{0,80}(choose a new|change (it|their|his|her) password) .{0,30}(next|sign|log)'; Key = 'ChangeAtLogon'; Test = { param($m) $m.Groups[1].Value.ToLower() -in @($cfg.ChangeAtLogon | ForEach-Object { "$_".ToLower() }) } }
    @{ Rx = '(?i)\bgroup\s+(?:called|named)\s+"?([\w -]+?)"?\s+(?:and\s+(?:add|put)|containing|with)\s+(.+?)(?:\s+(?:to|in)\s+it)?(?:[.;]|$)'; Key = 'Groups'; Test = { param($m)
        $g = $m.Groups[1].Value.Trim(); $k = @($cfg.Groups.Keys | Where-Object { $_ -eq $g }); if (-not $k) { return $false }
        $want = @([regex]::Matches($m.Groups[2].Value, '[A-Za-z0-9_][\w.-]*') | ForEach-Object Value | Where-Object { $_ -notmatch '^(?i)(and|in|it|to|them)$' })
        -not @($want | Where-Object { $_ -notin @($cfg.Groups[$k[0]]) }).Count } }
    @{ Rx = '(?i)\b((?:[A-Z][a-z]+|[a-z]+)(?:(?:,\s*|\s+and\s+)(?:[A-Z][a-z]+|[a-z]+))*)\s+(?:keeps?|keep)\s+(?:his|her|their)\s+accounts?\s+but\s+(?:must not be|is no|are no|must no longer be)\s+(?:an\s+)?administrators?'; Key = 'Users (not Admins)'; Test = { param($m)
        $ns = @([regex]::Matches($m.Groups[1].Value, '[A-Za-z]+') | ForEach-Object { $_.Value.ToLower() } | Where-Object { $_ -ne 'and' })
        -not @($ns | Where-Object { $_ -in @($cfg.Admins | ForEach-Object { "$_".ToLower() }) -or $_ -notin @($cfg.Users | ForEach-Object { "$_".ToLower() }) }).Count } }
    @{ Rx = '(?i)\b([A-Za-z][\w.-]*)\s+(?:must|has to|should)\s+choose\s+a\s+new\s+password'; Key = 'ChangeAtLogon'; Test = { param($m) $m.Groups[1].Value.ToLower() -in @($cfg.ChangeAtLogon | ForEach-Object { "$_".ToLower() }) } }
    @{ Rx = '(?i)\b([A-Z][a-z]+)''s password .{0,80}must be changed'; Key = 'ResetPasswords (not in KeepPasswords)'; Test = { param($m) $n = $m.Groups[1].Value.ToLower(); $cfg.ResetPasswords -ne $false -and $n -notin @($cfg.KeepPasswords | ForEach-Object { "$_".ToLower() }) } }
    @{ Rx = '(?i)diffie-hellman keys? (?:shorter than|of at least|below) (\d+)'; Key = '(the run sets 2048 bits)'; Test = { param($m) [int]$m.Groups[1].Value -le 2048 } }
    @{ Rx = '(?i)\b([a-z][\w.-]*)\s+should no longer be an administrator'; Key = 'Users (not Admins)'; Test = { param($m) $m.Groups[1].Value -in $cfg.Users -and $m.Groups[1].Value -notin $cfg.Admins } }
    @{ Rx = '(?i)do not (delete|demote|remove)( or (delete|demote|remove))? (their|his|her|that|the|its) account'; Key = 'Users'; Test = { $ns = @([regex]::Matches($para, '[A-Za-z][\w.-]*') | ForEach-Object { $_.Value.ToLower() } | Where-Object { $_ -in @($readmeAccounts | ForEach-Object { "$_".ToLower() }) }); $ns.Count -gt 0 -and -not @($ns | Where-Object { $_ -notin @($cfgAll | ForEach-Object { "$_".ToLower() }) }).Count } }
    @{ Rx = '(?i)\b([a-z][\w.-]*),?\s+needs an administrator account'; Key = 'Admins'; Test = { param($m) $m.Groups[1].Value -in $cfg.Admins } }
    # --- services and programs that must stay
    @{ Rx = '(?i)remote desktop.{0,60}(must (stay|remain|keep)|available|enabled)|(uses|use|with|over|through) remote desktop\b(?!.{0,30}\b(may|only))|remote desktop host'; Not = '(?i)nobody|no one|not needed|not used|other than remote desktop'; Key = 'CriticalServices RDP, RemoteDesktop'; Test = { "$($cfg.RemoteDesktop)" -match '^(?i)req' -or $crit -match 'rdp|remote desktop|termservice' } }
    @{ Rx = '(?i)(nobody|no one)\s+(uses|connects|needs).{0,40}remote desktop|remote desktop.{0,60}(not needed|should be off|must be (off|disabled))'; Key = 'RemoteDesktop = ''off'''; Test = { "$($cfg.RemoteDesktop)" -match '^(?i)off' } }
    @{ Rx = '(?i)only (?:the )?(administrators|admins|that group|the group \w+)(?: \w+)? may (use|sign in (over|through|with)) remote desktop|nobody else may be in remote desktop users'; Key = 'Groups ''Remote Desktop Users'''; Test = { @($cfg.Groups.Keys) -contains 'Remote Desktop Users' } }
    @{ Rx = '(?i)(file and printer sharing|file shares|file sharing|server service|shared folder|over smb).{0,80}(must|keep|rely|stay)'; Key = 'CriticalServices SMB'; Test = { $crit -match 'smb|lanmanserver|file' -or $cfg.Shares.Count -or "$($cfg.FileSharing)" -match '^(?i)req' } }
    @{ Rx = '(?i)(intranet site|web site|web server|iis|the site)\b.{0,80}(must (stay|keep|remain)|stay online|running)|iis publishes'; Key = 'CriticalServices IIS'; Test = { $crit -match 'iis|w3svc' } }
    @{ Rx = '(?i)\bftp\b.{0,60}(must (stay|keep|remain)|operational)'; Key = 'CriticalServices FTP'; Test = { $crit -match 'ftp|filezilla' } }
    @{ Rx = '(?i)answers dns|dns (server )?(must|for the office)|runs dns|dns must'; Key = 'CriticalServices DNS'; Test = { $crit -match 'dns' -or $text -match '(?i)domain controller' } }
    @{ Rx = '(?i)(print spooler|receipt printer|label printer|spooler service|printer|printing)[^.]{0,60}(must keep|keep working|keep running|must stay (running|installed))'; Not = '(?i)\b(tls|ssl|speaks)\b|file and printer sharing'; Key = 'CriticalServices Print'; Test = { $crit -match 'print|spool' } }
    @{ Rx = '(?i)nothing is printed'; Key = 'CriticalServices (no Print)'; Test = { $crit -notmatch 'print|spool' } }
    @{ Rx = '(?i)\b(winrm|windows remote management|powershell remoting)\b.{0,80}(must|keep|running)'; Key = 'CriticalServices WinRM'; Test = { $crit -match 'winrm|remote management' } }
    @{ Rx = '(?i)must (?:also )?(?:stay|be|remain) installed|to do their jobs|must stay(?=\s*(?:[,.;:)]|$|\s(?:and|but|installed)\b))|which (?:they|we) need|is approved|there on purpose|allowed to keep|they need'; Not = '(?i)\bservices?\b|run value|run key|image file execution|registry|HKLM|\bvalue\b'; Key = 'RequiredApps'; Test = { -not @(Get-Names $s | Where-Object { -not (Test-CfgName $_ -Installed) }).Count }; Names = $true }
    @{ Rx = '(?i)\bservices?\b.{0,120}(must (?:stay|keep|remain)|part of daily operations|are ours|run besides)|(must stay installed|part of daily operations).{0,60}\bservices?\b'; Key = 'CriticalServices'; Test = { $b = @([regex]::Matches($s, '\(([A-Za-z][\w-]{2,})[,)]') | ForEach-Object { $_.Groups[1].Value }); $ns = if ($b.Count) { $b } else { @(Get-Names $s) }
        -not @($ns | Where-Object { -not (Test-CfgName $_ -Installed) }).Count }; Names = $true }
    @{ Rx = '(?i)kept up to date'; Key = 'UpdateApps (winget id)'; Test = { $ids = (@($cfg.UpdateApps) -join ' ').ToLower() -replace '[^a-z0-9+ ]', ''
        -not @(Get-Names $s | Where-Object { $ids -notmatch [regex]::Escape(($_.ToLower() -replace '[^a-z0-9+]', '')) }).Count }; Names = $true }
    @{ Rx = '(?i)\baccounts?\s+((?:[a-z][\w.-]*)(?:(?:,\s*|\s+and\s+)[a-z][\w.-]*)*)\s+(?:are|is)\s+used\b.{0,60}must stay'; Key = 'Users'; Test = { param($m) -not @([regex]::Matches($m.Groups[1].Value, '[a-z][\w.-]*') | ForEach-Object Value | Where-Object { $_ -ne 'and' -and $_ -notin $cfgAll }).Count } }
    @{ Rx = '(?i)pages under (/[\w-]+)|(/[\w-]+) (?:is|are) (?:for|only for) (?:staff|signed-in|employees)'; Key = 'IisStaffOnly'; Test = { param($m) $f = @(@($m.Groups[1].Value, $m.Groups[2].Value) | Where-Object { $_ })[0].Trim('/'); @(@($cfg.IisStaffOnly) | Where-Object { $_ -match "(?i)[\\/]$([regex]::Escape($f))$" }).Count -gt 0 } }
    @{ Rx = '(?i)everything under ([A-Za-z]:\\[^\s,]+?)(?: and ([A-Za-z]:\\[^\s,]+?))? is business data|([A-Za-z]:\\[^\s,]+?) holds .{0,40}must be kept|keep everything under ([A-Za-z]:\\[^\s,:]+)|records under ([A-Za-z]:\\[^\s,]+)'; Key = 'KeepPaths'; Test = { param($m)
        $ps = @(for ($i = 1; $i -lt $m.Groups.Count; $i++) { if ($m.Groups[$i].Value) { $m.Groups[$i].Value.TrimEnd('.', ':') } })
        -not @($ps | Where-Object { $p = $_; -not @(@($cfg.KeepPaths) + @($cfg.Shares | ForEach-Object { $_.Path }) | Where-Object { $_ -and $p.ToLower().StartsWith("$_".ToLower().TrimEnd('\')) }).Count }).Count } }
    # --- browsers and mail (Fix names)
    @{ Rx = '(?i)chrome.{0,80}(safe browsing|save passwords|password manager|safesearch|incognito|web filter)|(safe browsing|save passwords).{0,60}chrome'; Key = 'Fix ChromeSettings'; Test = { 'ChromeSettings' -in $Fix } }
    @{ Rx = '(?i)(supervised|pupils|students|kiosk|web filter).{0,60}(chrome|browser)'; Key = 'ChromeSupervised'; Test = { $cfg.ChromeSupervised -eq $true } }
    @{ Rx = '(?i)(thunderbird|firefox).{0,120}(remote (images|content)|preferences|safe browsing|scam)|remote images in email'; Key = 'Fix MozillaPrefs'; Test = { 'MozillaPrefs' -in $Fix -or 'Firefox' -in $Fix } }
    @{ Rx = '(?i)libreoffice.{0,60}macro'; Key = 'Fix LibreOfficeMacros'; Test = { 'LibreOfficeMacros' -in $Fix } }
    @{ Rx = '(?i)(word|excel|office).{0,40}macro'; Key = 'Fix OfficeMacros'; Test = { 'OfficeMacros' -in $Fix } }
    @{ Rx = '(?i)onedrive.{0,40}(need|must|uses?)|(need|must|uses?).{0,40}onedrive'; Key = 'DisableOneDrive = $false'; Test = { $cfg.DisableOneDrive -eq $false } }
    @{ Rx = '(?i)guest account.{0,40}(must stay|stays|must be) enabled'; Key = 'KeepGuest'; Test = { $cfg.KeepGuest -eq $true } }
    @{ Rx = '(?i)internet explorer.{0,40}(must|need)'; Key = 'RequiredApps Internet Explorer'; Test = { Test-Cfg 'internet explorer' } }
    # --- Windows values the toolkit has a default for: the README's number against the config's or the default
    @{ Rx = '(?i)at least (\d+|\w+) characters|(\d+|\w+) characters (long )?(at least|or more|minimum)|of at least (\d+) characters|passwords? (must be )?at least (\d+)'; Key = 'PasswordPolicy MinimumPasswordLength'; Test = { param($m) $n = Get-Num (@($m.Groups[1], $m.Groups[2], $m.Groups[5], $m.Groups[7]) | Where-Object { $_.Value } | Select-Object -First 1).Value
        $have = if ($cfg.PasswordPolicy.MinimumPasswordLength) { [int]$cfg.PasswordPolicy.MinimumPasswordLength } else { 14 }; $null -eq $n -or $have -ge $n } }
    @{ Rx = '(?i)(?:last|for at least) (\d+|\w+) (?:are remembered|cannot be used again|generations|passwords are remembered)'; Key = 'PasswordPolicy PasswordHistorySize'; Test = { param($m) $n = Get-Num $m.Groups[1].Value; $have = if ($cfg.PasswordPolicy.PasswordHistorySize) { [int]$cfg.PasswordPolicy.PasswordHistorySize } else { 24 }; $null -eq $n -or $have -ge $n } }
    @{ Rx = '(?i)changed at least every (\d+|\w+) days'; Key = 'PasswordPolicy MaximumPasswordAge'; Test = { param($m) $n = Get-Num $m.Groups[1].Value; $have = if ($cfg.PasswordPolicy.MaximumPasswordAge) { [int]$cfg.PasswordPolicy.MaximumPasswordAge } else { 60 }; $null -eq $n -or ($have -le $n -and $have -gt 0) } }
    @{ Rx = '(?i)(?:lock\w*|locked)(?: an account)?(?: out)? after (?:at most |no more than )?(\d+|\w+)|after (?:at most )?(\d+|\w+) wrong (?:tries|attempts)|(\d+|\w+) or fewer bad'; Key = 'PasswordPolicy LockoutBadCount'; Test = { param($m) $n = Get-Num (@($m.Groups[1], $m.Groups[2], $m.Groups[3]) | Where-Object { $_.Value } | Select-Object -First 1).Value
        $have = if ($cfg.PasswordPolicy.LockoutBadCount) { [int]$cfg.PasswordPolicy.LockoutBadCount } else { 5 }; $null -eq $n -or ($have -le $n -and $have -gt 0) } }
    @{ Rx = '(?i)idle (?:remote desktop )?sessions? (?:\w+ ){0,4}(?:after|for) (\d+|\w+) (minutes?|hours?)'; If = '(?i)remote desktop|session is stopped|idle session'; Not = '(?i)file server|smb|connections are cut|idle connections'; Key = 'RdpSettings IdleMinutes'; Test = { param($m) $n = Get-Minutes $m.Groups[1].Value $m.Groups[2].Value; $have = if ($cfg.RdpSettings.IdleMinutes) { Get-Minutes "$($cfg.RdpSettings.IdleMinutes)" 'minutes' } else { 30 }; $null -eq $n -or $have -le $n } }
    @{ Rx = '(?i)disconnected (?:remote desktop )?(?:one|sessions?) (?:\w+ ){0,4}after (?:at most )?(\d+|\w+|an?) (minutes?|hours?)'; Key = 'RdpSettings DisconnectedMinutes'; Test = { param($m) $v = $m.Groups[1].Value -replace '^(?i)an?$', '1'; $n = Get-Minutes $v $m.Groups[2].Value; $c = "$($cfg.RdpSettings.DisconnectedMinutes)"; if (-not $c) { return $false }
        $h = if ($c -match '^(\d+)\s*(\w*)') { Get-Minutes $Matches[1] $Matches[2] }; $null -eq $n -or ($null -ne $h -and $h -le $n) } }
    @{ Rx = '(?i)(reaches its (time )?limit is ended|ended, not (just|only) disconnected|end the session when)'; Key = 'RdpSettings EndAtLimit'; Test = { $cfg.RdpSettings.EndAtLimit -eq $true } }
    @{ Rx = '(?i)no copying through the clipboard|clipboard (must be|is) (off|disabled|blocked)'; Key = 'RdpSettings NoClipboard'; Test = { $cfg.RdpSettings.NoClipboard -eq $true } }
    @{ Rx = '(?i)restricted admin.{0,40}(must stay|available|needed)'; Key = 'RdpSettings RestrictedAdmin'; Test = { $cfg.RdpSettings.RestrictedAdmin -eq $true } }
    @{ Rx = '(?i)(shadow|take over|watch|view|control)\w* (?:\w+ ){0,6}session.{0,80}(without|unless).{0,40}(consent|permission|agree|approv)|shadow\w*\b.{0,60}\b(needs?|requires?|only (with|after)|asks?)\b.{0,40}(consent|permission|agree|approv)'; Key = 'RdpSettings ShadowConsent'; Test = { $cfg.RdpSettings.ShadowConsent -eq $true } }
    @{ Rx = '(?i)must not connect to a server it cannot verify(?! without)'; Key = 'RdpSettings ClientServerAuth = ''refuse'''; Test = { "$($cfg.RdpSettings.ClientServerAuth)" -eq 'refuse' } }
    @{ Rx = '(?i)idle (?:connections|sessions)? ?(?:\w+ ){0,6}(?:cut|disconnected|closed|connected)(?: \w+){0,3} (?:after|for) (?:at most )?([\d,]+|\w+) (minutes?|hours?|days?)'; If = '(?i)file serv|smb|connections are cut|idle connections|file shar'; Key = 'SmbServer AutoDisconnect'; Test = { param($m) $n = Get-Minutes $m.Groups[1].Value $m.Groups[2].Value
        $c = "$($cfg.SmbServer.AutoDisconnect)"; $h = if ($c -match '^([\d,]+)\s*(\w*)') { Get-Minutes $Matches[1] $Matches[2] } else { 15 }
        if ($m.Value -match '(?i)at most') { $null -eq $n -or $h -le $n } else { $null -eq $n -or $h -eq $n } } }
    @{ Rx = '(?i)(old|older) (device|scanner|copier|client|program).{0,80}(share|smb)|windows 7 pc|smb ?2 client|cannot encrypt.{0,40}(uses|use) (a |the )?share'; Key = 'SmbServer EncryptData = $false'; Test = { $cfg.SmbServer.EncryptData -eq $false } }
    @{ Rx = '(?i)(uploads?|upload larger than|size limit for uploads) .{0,40}?(?:up to|of up to|larger than|above) (?:the usual )?([\d,.]+) ?(mb|gb|kb|bytes)'; Key = 'IisMaxContentLength (bytes)'; Test = { param($m) $n = Get-Num ($m.Groups[2].Value -replace ',', ''); $u = $m.Groups[3].Value.ToLower()
        $b = switch ($u) { 'gb' { $n * 1073741824 } 'mb' { $n * 1048576 } 'kb' { $n * 1024 } default { $n } }
        $have = [double]$cfg.IisMaxContentLength; ($have -eq 0 -and $b -le 30000000) -or $have -eq $b -or ($u -eq 'mb' -and $have -eq $n * 1000000) } }
    @{ Rx = '(?i)(http\.sys|request headers?|header field|web server)\D{0,80}?(\d{5,})'; Key = 'HttpSysLimits'; Test = { param($m) $n = [int]$m.Groups[2].Value; $n -le 16384 -or @($cfg.HttpSysLimits.Values | Where-Object { "$_" -eq "$n" }).Count } }
    @{ Rx = '(?i)(time server|ntp server|take their time from this server|serves? time).{0,80}(must stay|stays? on|must keep)'; Key = 'TimeService Serve = $true'; Test = { $cfg.TimeService.Serve -eq $true } }
    @{ Rx = '(?i)(serves?|gives?|hands? out) no time|(is not|is no|not a) (time|ntp) server|no (other )?(machine|computer|client)s? (takes?|gets?) (its |their )?time from (this|it)'; Key = 'TimeService Serve = $false'; Test = { $cfg.TimeService.Serve -eq $false } }
    @{ Rx = '(?i)(credentials?|sign-?ins?|passwords?) (are|is) (handed|passed|delegated|sent) (on )?to no (other )?(machine|computer|server)|no (credential|credssp) delegation'; Key = 'NoCredentialDelegation'; Test = { $cfg.NoCredentialDelegation -eq $true } }
    @{ Rx = '(?i)(winrm|remote management|powershell remoting).{0,80}trusts? no (other )?hosts?|no trusted hosts?'; Key = 'NoTrustedHosts'; Test = { $cfg.NoTrustedHosts -eq $true } }
    @{ Rx = '(?i)dns servers?.{0,80}(from|of|in) the (network )?adapter|dns.{0,60}(set|given) (only )?(on|per|for) (each|the) (network )?adapter'; Key = 'DnsFromAdapter'; Test = { $cfg.DnsFromAdapter -eq $true } }
    @{ Rx = '(?i)\b(TLS 1\.[0-2]|SSL [23]\.0)\b.{0,60}(must stay|stays|switched on|needs?|still)|(nothing newer than|only speaks|needs|still uses) (TLS 1\.[01]|SSL 3\.0)'; Key = 'KeepProtocols'; Test = { param($m) $p = @($m.Groups[1].Value, $m.Groups[4].Value) | Where-Object { $_ }; @($p | Where-Object { $_ -in $cfg.KeepProtocols }).Count -gt 0 } }
    @{ Rx = '(?i)\b(3des|triple des|rc4)\b.{0,40}(must stay|keep|needs?)'; Not = '(?i)switched off|must be off|neither'; Key = 'KeepProtocols'; Test = { $cfg.KeepProtocols.Count -gt 0 } }
    # --- Fix names for findings the README describes
    @{ Rx = '(?i)data execution prevention|\bdep\b'; Key = 'Fix ExploitProtection'; Test = { 'ExploitProtection' -in $Fix } }
    @{ Rx = '(?i)only administrators may (change how a service|reconfigure)|reconfigure any service|which only administrators may reconfigure'; Key = 'Fix ServicePerms'; Test = { 'ServicePerms' -in $Fix } }
    @{ Rx = '(?i)no (account|staff or student account) may be without a password|without a password'; Key = 'Fix PasswordRequired'; Test = { 'PasswordRequired' -in $Fix } }
    @{ Rx = '(?i)no certificate authority|trusts no certificate authority'; Key = 'Fix RootCerts + RemoveRootCerts'; Test = { 'RootCerts' -in $Fix } }
    @{ Rx = '(?i)no powershell profiles?'; Key = 'Fix PsProfile'; Test = { 'PsProfile' -in $Fix } }
    @{ Rx = '(?i)no bits jobs?'; Key = 'Fix BitsJobs'; Test = { 'BitsJobs' -in $Fix } }
    @{ Rx = '(?i)no group policy scripts'; Key = 'Fix GpScripts'; Test = { 'GpScripts' -in $Fix } }
    @{ Rx = '(?i)(need no|no one needs any other|belong in the users group only|need no built-in groups)'; Key = 'Fix PrivGroups'; Test = { 'PrivGroups' -in $Fix } }
    @{ Rx = '(?i)security log .{0,40}(\d+) ?mb'; Key = 'Fix EventLogs'; Test = { 'EventLogs' -in $Fix } }
    # --- backup jobs: the Robocopy fix takes /MIR /PURGE /MOV out and only reports the rest
    @{ Rx = '(?i)(never|must not) (delete|move)|stays there,? even when the original is gone|(mirror|must delete what was removed)'; If = '(?i)job|copy|backup|robocopy'; Key = 'Fix Robocopy / RobocopyKeep'; Test = { param($m) if ($m.Value -match '(?i)mirror|must delete what') { $cfg.RobocopyKeep.Count -gt 0 } else { 'Robocopy' -in $Fix } } }
    @{ Rx = '(?i)(complete files|not empty ones|together with (its|their) permissions|leave out nothing|tried again|try again|retry|log must be continued|continued from night|not started afresh|\/(copy|xf|xd|r|w|log\+?|create)\b)'; If = '(?i)job|copy|backup|robocopy|log'; Key = '(no key: the Robocopy fix only reports these switches - change the job file by hand, or AppSettings for a job file)'; Test = { $false } }
)

# IIS and ASP.NET settings the run does not change by itself (web.config): AppSettings xml lines carry them
$WebRules = @(
    @{ Rx = '(?i)asp\.net version|version header'; Attr = 'enableVersionHeader' }
    @{ Rx = '(?i)sign(ing)?[- ]in lasts|lasts (one|\d+) hours?|forms timeout|sign-in (expires|times out)'; Attr = 'forms@timeout|timeout' }
    @{ Rx = '(?i)good for this site only|passed on to other applications|cross.?app'; Attr = 'enableCrossAppRedirects' }
    @{ Rx = '(?i)encrypted and checked|checked for changes|cookie.{0,40}encrypted'; Attr = 'protection' }
    @{ Rx = '(?i)travel in the address|cookieless'; Attr = 'cookieless' }
    @{ Rx = '(?i)scripts in the browser|read our cookies|httponly'; Attr = 'httpOnlyCookies' }
    @{ Rx = '(?i)cookie.{0,40}(https|secure)|requiressl'; Attr = 'requireSSL' }
    @{ Rx = '(?i)sign its data|sha-?2|machine ?key|validation'; Attr = 'machineKey|validation' }
    @{ Rx = '(?i)pre-4\.5|old(,)? pre|old encryption|compatibility'; Attr = 'compatibilityMode' }
    @{ Rx = '(?i)\btrace requests\b|no trace\b'; Attr = 'verbs|TRACE' }
    @{ Rx = '(?i)form input with script|validaterequest|request validation'; Attr = 'validateRequest|requestValidationMode' }
    @{ Rx = '(?i)hands? out configuration files|configuration files.{0,20}(handed|served)'; Attr = 'fileExtensions|\.config' }
    @{ Rx = '(?i)(no configuration file|connection strings?).{0,60}(holds? a password|password)'; Attr = 'connectionStrings|password' }
    @{ Rx = '(?i)guest sign-?in|guestsignin'; Attr = 'GuestSignIn|guest' }
)
# FileZilla Server logins: what FtpUsers and FtpFolders do not carry
$FtpRules = @(
    @{ Rx = '(?i)only reads|read-only|reads? only'; Attr = 'permission|access|read|write' }
    @{ Rx = '(?i)at most (\d+|\w+) sessions?|sessions? open at once|session limit'; Attr = 'session|limit' }
    @{ Rx = '(?i)only from|connect only from|from the [\w ]+network|\d+\.\d+\.\d+\.\d+/\d+'; Attr = 'ip|address|filter|allowed' }
    @{ Rx = '(?i)switched off|disabled|must be off'; Attr = 'enabled|disabled' }
    @{ Rx = '(?i)not even in a remark|written down nowhere|description|remark'; Attr = 'description|remark' }
)

# Tokens a covering line must hold: ini keys, paths, addresses, identifiers, numbers of two digits or more
# Tokens a covering line must hold: ini keys, paths, addresses, identifiers, numbers of two digits or more
function Get-Tokens([string]$s) {
    $t = @()
    foreach ($m in [regex]::Matches($s, '\[([A-Za-z][\w .-]*)\]\s*((?-i:[A-Z])[\w.]*)?')) { $t += "[$($m.Groups[1].Value)]$($m.Groups[2].Value)" }
    foreach ($m in [regex]::Matches($s, '(?<![\w/])[A-Za-z]:\\[^\s,;"'')]+')) { $t += $m.Value.TrimEnd('.', ':') }
    foreach ($m in [regex]::Matches($s, '\b\d{1,3}(\.\d{1,3}){3}(/\d+)?\b')) { $t += $m.Value }
    foreach ($m in [regex]::Matches($s, '(?-i)\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+\b|\b[a-z]+[A-Z]\w+\b')) { if ($m.Value -notmatch '^(JavaScript|PowerShell|LibreOffice|FileZilla|PuTTY|WinRAR|OneDrive|SmartScreen|BitLocker|AppData|ProgramData|WinRM|NetBIOS|SharePoint|GitHub|YouTube|AutoRun|AutoPlay|SafeSearch|BitLocker|WinHTTP|SysVol|SYSVOL)$' -and $m.Value -notin $accountNames) { $t += $m.Value } }
    $plain = $s -replace '(?i)windows (server )?\d+|server \d{4}|\b(in|since|until|from|by) (19|20)\d\d\b|episode \d+|round \d+|\b\d+(st|nd|rd|th)\b', ' '
    foreach ($m in [regex]::Matches($plain, '(?<![\w.\\/:-])\d{2,}(?![\w.%]|\s?(minutes?|hours?|days?|characters|bytes|mb|gb|kb|seconds|percent|wrong|bad|generations|or fewer|bits)\b)')) { $t += $m.Value }
    @($t | Where-Object { $_ } | Select-Object -Unique)
}
# Program and service names in a sentence: runs of capitalised words, names in brackets, "the x service"
$accountNames = @($readmeAccounts + $cfgAll + @($created | ForEach-Object Name) | ForEach-Object { "$_".ToLower() })
$NameStop = '^(?i)(the|this|that|these|those|it|its|our|we|they|both|all|each|every|staff|employees|scripts|files?|only|everything|apart|nothing|nobody|no|a|an|their|his|her|ordinary|windows|microsoft|users?|departments|local|tasks?|first|second|third|fourth|fifth|sixth|and|or|but|so|also|which|readme|pc|server|machine|domain|company|management|software|program|programs|services?|security|data|employees|people|anyone|somebody|remote|desktop|internet|web|site|page|pages|policy|task|reading|room|office|team|apart|from|since|because|while|when|if|in|on|at|for|to|of|with|by|then|still|keep|must|may|not|none|any|use|used|uses|is|are|be|has|have|had|was|were|will|would|can|could|should|new|old|also|however|however,)$'
function Get-Names([string]$s) {
    $x = $s -replace '(?<![\w/])[A-Za-z]:\\[^\s,;"'')]+', ' ' -replace '"[^"]*"', ' '
    $out = @()
    foreach ($m in [regex]::Matches($x, '\(([A-Za-z][\w-]{2,})[,)]')) { $out += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($x, '(?i)\bthe ([a-z][\w-]+) service(?=\s+(is|must|and|has|runs)\b|[,.;:)])')) { $out += $m.Groups[1].Value }
    $x = $x -replace '\b[\w-]+\.(?:exe|cmd|bat|ps1|vbs|rcj|ini|json|xml|config|ya?ml|txt|log|db|dll|cfg)\b', ' '
    $firstWord = ([regex]::Match($x.TrimStart('"', '(', ' '), '^[\w+.-]+')).Value
    foreach ($m in [regex]::Matches($x, '(?-i)(?<![\w.-])(?:[A-Z0-9][\w+.-]*[\w+]|[A-Z])(?:\s+(?:[A-Z0-9][\w+.-]*[\w+]))*')) {
        $w = @($m.Value -split '\s+' | Where-Object { $_ -notmatch $NameStop -and $_ -cnotmatch '^[A-Z]{4,}$' })
        # a plain word that starts the sentence is a name only when the README writes it with a capital elsewhere too
        if ($w.Count -and $m.Index -le ($x.Length - $x.TrimStart('"', '(', ' ').Length) -and $w[0] -eq $firstWord -and $w[0] -cmatch '^[A-Z][a-z]+(-[a-z]+)*$' -and $text -cnotmatch "[a-z,;] $([regex]::Escape($w[0]))\b") { $w = @($w | Select-Object -Skip 1) }
        if (-not $w.Count) { continue }
        $n = ($w -join ' ').TrimEnd('.')
        if ($n.ToLower() -in $accountNames -or $n -match '^\d+$' -or $n.Length -lt 3) { continue }
        # a name the config does not know counts only where the sentence uses it as a program: "with X", "X is used", "X, which"
        $before = $x.Substring(0, $m.Index); $after = $x.Substring($m.Index + $m.Length)
        if (-not (Test-CfgName $n -ListsOnly) -and $before -notmatch '(?i)\b(with|in|uses?|using|run|runs|of|called|named|program|tool|app|application|client|and|or)\s+$' -and $after -notmatch '(?i)^(,? (which|must|is|are|needs?|should|has|have|keeps?|packs?|stays?)\b|\s+(service|program|app|client|server)\b|\)|;|\.|,)') { continue }
        $out += $n
    }
    @($out | Where-Object { $_ -and $_ -notmatch '^(?i)(IIS|FTP|DNS|SMB|RDP|TLS|SSL|HTTP|HTTPS|NTP|LDAP|SSH|ASP\.NET|Remote Desktop|Active Directory|Kerberos|Group Policy|SYSTEM|Administrators?|Users|Guest|MB|GB|KB|DC|AD|OS|UPnP|SSDP|TFTP|Telnet|Defender|Firewall|Windows Defender Firewall|Wi-Fi|USB|Safe Browsing|SafeSearch|Network Level Authentication|Remote Assistance|AutoRun|File Explorer|Local Group Policy|Windows Installer|SmartScreen|Microsoft Defender SmartScreen|Incognito|COM\d*|README|VPN|E-mail|Email|Task Scheduler|Windows Time|Print Spooler|Spooler|Server|Edge|Microsoft Edge|PowerShell|PowerShell remoting|Windows Remote Management|WinRM|Plug|Play|Data Execution Prevention|Local Security Authority|January|February|March|April|May|June|July|August|September|October|November|December|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)$' } | Select-Object -Unique)
}

$Requirement = '(?i)\bafter (at most )?(\d+|one|two|five|ten|fifteen|thirty)\b|\b(create|add|make sure|make|no|not|must|may not|may only|may be|may have|may connect|only|at most|at least|never|exactly|no longer|not allowed|need|needs|required|keep|kept|stays?|should|has to|have to|is to|are to|do not|don''t|leave|turn|set it|set back|switch|switched|neither|nobody|no one|nothing|accepts?|refuse|lasts|up to)\b'
$adDomains = @([regex]::Matches($text, '(?i)\bdomain (?:is|controller (?:for|of))\s+([\w-]+(?:\.[\w-]+)+)|\bcontroller of ([\w-]+(?:\.[\w-]+)+)') | ForEach-Object { "$($_.Groups[1].Value)$($_.Groups[2].Value)".TrimEnd('.') })
$Strong = '(?i)\b(must|may not|may only|should|never|at most|at least|exactly|has to|have to|is to|are to|turn (it|that|them)|set (it |them )?back|do not|no longer|not allowed)\b'
$SettingWord = '(?i)\b(port|limit|value|setting|settings|file|folder|share|account|password|session|log|key|option|address|minutes?|hours?|days?|bytes|on|off|enabled?|disabled?|installed|running|section|login|logins|group|version|timeout|connections?)\b'
$Change = '(?i)turn (it|that|them)? ?(back )?off|set (it |them )?back|must be off|must be (switched )?off|switch(ed)? (it )?off|must be on again|off again|back off'
foreach ($s in $sentencesRaw) {
    $bw = [regex]::Match($s, "(?i)($Boiler)"); if ($bw.Success) { Add-Done $s $bw.Value; continue }
    if ($s -cnotmatch '[a-z]' -or ($s -notmatch '[.!?]$' -and @($s -split '\s+').Count -le 4)) { continue }   # a heading or a list entry, not a sentence
    if ($s -notmatch $Requirement) { Add-Done $s $NoReqWord; continue }
    $para = "$($paraOf[$s])"
    $hits = @(); $claimed = $false
    foreach ($r in $Rules) {
        $m = [regex]::Match($s, $r.Rx); if (-not $m.Success) { continue }
        if ($r.Not -and $s -match $r.Not) { continue }
        if ($r.If -and $para -notmatch $r.If) { continue }
        if ($r.Names -and -not @(Get-Names $s).Count) { continue }
        $claimed = $true
        $ok = try { & $r.Test $m } catch { $false }
        if (-not $ok) { $hits += $r.Key }
    }
    # a host name or address in a sentence a rule took: the rule's key does not carry it, a line must name it
    if ($claimed) {
        foreach ($h in [regex]::Matches($s, '(?i)\b(?:[a-z0-9][\w-]*\.)+(?:example|internal|local|lan|corp|com|org|net|edu|gov|io)\b|\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b') | ForEach-Object Value) {
            if ($h -notin $adDomains -and -not (Test-Cfg $h)) { $hits += 'KeepHosts / TimeService / AppSettings (the name or address)'; break } }
    }
    $prog = Get-Program $s
    if ($prog -notin 'IIS / web site', 'FTP', 'backup job', 'Remote Desktop', 'file sharing', 'DNS', 'Windows Time', 'domain', 'browser / mail') {
        $first = ([regex]::Split($para, '(?<=[.!?:])\s+'))[0]; $pp = Get-Program $first
        if ($pp -in 'IIS / web site', 'FTP', 'backup job') { $prog = $pp }
    }
    if ($prog -eq 'IIS / web site' -or $s -match '(?i)web\.config|asp\.net') {
        foreach ($w in $WebRules) { if ($s -match $w.Rx) { $claimed = $true
            $have = @($appRows | Where-Object { "$($_.Key) $($_.Value) $($_.File)" -match "(?i)$($w.Attr)" }).Count
            if (-not $have) { $hits += 'AppSettings (web.config, xml)' } } }
    }
    if ($prog -eq 'FTP' -and $s -match '(?i)login|filezilla') {
        foreach ($w in $FtpRules) { if ($s -match $w.Rx) { $claimed = $true
            $have = @($appRows | Where-Object { $_.File -match '(?i)filezilla|users\.xml' -and "$($_.Key) $($_.Value)" -match "(?i)$($w.Attr)" }).Count
            if (-not $have) { $hits += 'AppSettings (FileZilla Server users.xml)' } } }
        $logins = @([regex]::Matches($s, '"([a-z][\w.-]*)"') | ForEach-Object { $_.Groups[1].Value })
        foreach ($l in $logins) { if ($l -notin @($cfg.FtpUsers) + $cfgAll) { $hits += 'FtpUsers' } }
        foreach ($p in [regex]::Matches($s, '(?<=\s)/[a-z][\w-]*(?=[\s,;.])')) { if (-not (Test-Cfg $p.Value)) { $hits += 'FtpFolders' } }
        foreach ($p in [regex]::Matches($s, '(?<![\w/])[A-Za-z]:\\[^\s,;"'')]+')) { if (-not (Test-Cfg $p.Value.TrimEnd('.', ':', ';'))) { $hits += 'FtpFolders (the folder, not only the FTP path)' } }
        $claimed = $true
    }
    if (-not $claimed) {
        # a program's own file, key or registry value: covered when a config line names it with the value
        $toks = @(Get-Tokens $s)
        $keepAsIs = ($s -match '(?i)(must|should) (stay|keep|remain)|must not be changed|do not change|leave (that|it|this|them) alone|never change|must stay as|stays? as|on purpose|is allowed|must keep doing so|\balone\b|do not change either' -or $para -match '(?i)look odd|must stay as they are|must stay as it is') -and $s -notmatch $Change
        $thirdFile = $s -match '(?i)\.(ini|json|xml|ya?ml|conf|cfg|properties|db)\b|\[[\w .-]+\]|HKLM\\SOFTWARE\\(?!Microsoft|Policies)'
        $winVal = $s -match '(?-i)\b(AutoShare\w+|fDisable\w+|LmCompatibilityLevel|RestrictAnonymous\w*|NoLMHash|SMB\d|[A-Z]\w+ = \d)\b' -and $s -notmatch '(?i)HKLM\\SOFTWARE\\(?!Microsoft|Policies)'
        $missing = @($toks | Where-Object { -not (Test-Cfg $_ -Parent:$keepAsIs) })
        $wd = Get-WinDefaultWord $s
        if ($keepAsIs -and $thirdFile -and -not $winVal) {   # the run leaves a program's own files and values alone unless AppSettings names them
            $missing = @()
        } elseif ($keepAsIs -and $s -match '(?i)(run value|run key|image file execution|ifeo|started for everybody|starts? at every sign-in)') { $missing = @() }   # kept because the README names it
        elseif ($keepAsIs -and $winVal) { $missing = @($toks | Where-Object { $_ -notmatch '^\d+$' -and -not (Test-Cfg $_) }); if (-not $toks.Count) { $missing = @('x') } }
        elseif (-not $toks.Count) {
            if ($wd) { Add-Done $s $wd; continue }
            # a Windows word in a sentence that asks for something special or names a value: compared, never dropped
            if ($s -match "(?i)($WinDefault)") { $hits += '(no key: by hand, or check that the run does it)'; Add-Sentence $s $prog (($hits | Select-Object -Unique) -join '; '); continue }
            if ($s -notmatch $Strong) { Add-Done $s '(no must, only or limit)'; continue }
            if ($s -notmatch $SettingWord) { Add-Done $s '(names no setting or value)'; continue }
            if ($s -match '(?i)\b(was|were|had|did)\b' -and $s -notmatch '(?i)\b(must|may|should|has to|have to|is to|are to)\b') { Add-Done $s '(tells what happened)'; continue }
            if ($s -match '^(?i)(it|they|both|this|these)\b' -and $s -match '(?i)(installed|running|working)') { Add-Done $s '(it, they: the sentence before names the program)'; continue }
            $missing = @('x')
        }
        if ($missing.Count) {
            $key = if ($s -match '(?i)\.(ini|json|xml|config|ya?ml|conf|cfg|properties)\b|\[[\w .-]+\]') { 'AppSettings' } elseif ($winVal) { 'BaselineSkip / RdpSettings / SmbServer (a Windows value the run would change)' } elseif ($s -match '(?i)HKLM|HKCU|registry') { '(no key: registry value, by hand)' } else { '(no key: by hand)' }
            $hits += $key
        }
    }
    if ($hits.Count) { Add-Sentence $s $prog (($hits | Select-Object -Unique) -join '; ') }
}

# The README's "Critical Services" list: each entry is a service the config must keep running
$crit2 = @(); $inCrit = $false
foreach ($l in $lines) {
    $x = $l.Trim()
    if ($x -match '^(?i)critical services\s*:?\s*$') { $inCrit = $true; continue }
    if (-not $inCrit) { continue }
    if (-not $x) { if ($crit2.Count) { $inCrit = $false }; continue }
    $x = $x -replace '^[-*\u2022]\s*', ''
    if ($x -match '^(?i)(none|n/a|-)\.?$') { $inCrit = $false; continue }
    if (($x -split '\s+').Count -gt 6 -or $x -match '(?i)^(authori[sz]ed|competition|forensics)') { $inCrit = $false; continue }
    $crit2 += $x
}
$dcReadme = $text -match '(?i)domain controller'
foreach ($c in $crit2) {
    $ok = switch -Regex ($c) {
        '(?i)remote desktop|\brdp\b|terminal' { $crit -match 'rdp|remote desktop|termservice' -or "$($cfg.RemoteDesktop)" -match '^(?i)req'; break }
        '(?i)\bdns\b' { $crit -match 'dns' -or $dcReadme; break }
        '(?i)active directory|kerberos|netlogon|\bntds\b|\badds?\b' { $dcReadme -or $crit -match 'ntds|active directory'; break }
        '(?i)\biis\b|world wide web|w3svc|web server' { $crit -match 'iis|w3svc|web'; break }
        '(?i)\bftp\b' { $crit -match 'ftp|filezilla'; break }
        '(?i)\bsmb\b|file shar|server service|lanmanserver' { $crit -match 'smb|lanmanserver|file' -or $cfg.Shares.Count; break }
        '(?i)print' { $crit -match 'print|spool'; break }
        '(?i)\bssh\b' { $crit -match 'ssh'; break }
        '(?i)winrm|remote management' { $crit -match 'winrm|remote management'; break }
        default { Test-CfgName $c -Installed }
    }
    if (-not $ok) { Add-Sentence "$c (README: Critical Services)" 'critical services' 'CriticalServices' }
}

# ---- output ----
function Write-Out([string]$m, [string]$c = 'Gray') { Write-Host $m -ForegroundColor $c }
Write-Out "`n  CONFIG CHECK - read-only   (config: $Config$(if ($files) { "   README: $($files -join ', ')" }))" White
if ($script:Sentences.Count) {
    Write-Out "`n  --- README sentences no config line covers (part 1: nothing stops because of these; go through each one) ---" White
    foreach ($g in @($script:Sentences | Group-Object Program)) {
        Write-Out "  [$($g.Name)]" Cyan
        foreach ($x in $g.Group) { Write-Out "    `"$($x.Text)`"" Yellow; Write-Out "        -> $($x.Key)" DarkGray }
    }
}
if ($script:Done.Count) {
    Write-Out "`n  --- Taken as done by the scripts anyway, read them once (the word that took each out in brackets) ---" White
    foreach ($x in @($script:Done | Where-Object Word -ne $NoReqWord)) { Write-Out "    [$($x.Word)] $($x.Text)" DarkGray }
    $story = @($script:Done | Where-Object Word -eq $NoReqWord)
    if ($story.Count) { Write-Out "    no requirement word:" DarkGray; foreach ($x in $story) { Write-Out "      $($x.Text)" DarkGray } }
}
if ($script:Problems.Count -or $script:Stop) {
    Write-Out "`n  --- Problems (parts 2 and 3) ---" White
    foreach ($p in $script:Problems) { Write-Out "  [!] $p" Yellow }
    if ($script:Stop) { Write-Out "  [!] STOP: $($script:Stop)" Red }
}
$nP = $script:Problems.Count + [int][bool]$script:Stop
$line = "config check: $($script:Sentences.Count) README sentences not covered, $nP problems, $($script:Done.Count) taken as done anyway$(if ($script:Stop) { ' - STOP' })"
Write-Out "`n  $line" $(if ($script:Sentences.Count -or $nP) { 'Red' } else { 'Green' })
if ($PassThru) { return [pscustomobject]@{ Sentences = $script:Sentences.Count; Problems = $nP; Stop = $script:Stop; Line = $line; Items = $script:Sentences.ToArray(); ProblemLines = $script:Problems.ToArray(); Done = $script:Done.ToArray() } }
if ($script:Stop) { exit 2 } elseif ($script:Sentences.Count -or $nP) { exit 1 } else { exit 0 }
