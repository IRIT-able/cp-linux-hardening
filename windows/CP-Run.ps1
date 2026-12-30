<#
  CyberPatriot - automatic run for Windows 10/11 and Windows Server, driven by a README config.

  1. Copy cp-config.example.psd1 to cp-config.psd1 and fill it in from the README on the desktop.
  2. Check only (changes nothing):   powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Audit
  3. Answer the forensics questions, then set ForensicsDone = $true in the config.
  4. Run:                             powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1

  Another config file:               .\CP-Run.ps1 -Config .\configs\win11-cp19-r2.psd1
  Missed something? CyberPatriot-Toolkit.ps1 is the same code as an interactive menu.

  This replaces the per-round scripts (CP-Round2-Win11.ps1, CP-Round2-Server2022.ps1): everything that was
  typed into those now comes from the config, so a new image needs a new config, not a new script.
#>
param(
    [string]$Config,
    [switch]$Audit,
    [switch]$ForensicsDone,  # same as ForensicsDone = $true in the config, without editing it
    [switch]$Verify          # read-only: re-check the registry values and services the last run set (cp-desired.json) + the final checks
)

$NoOptions = $PSBoundParameters.Count -eq 0   # read now: dot-sourcing the toolkit below resets $PSBoundParameters
# The elevated relaunch starts in System32, so a relative -Config path must be made absolute first.
if ($Config -and (Test-Path -LiteralPath $Config)) { $Config = (Resolve-Path -LiteralPath $Config).Path }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $extra = ''
    if ($Config) { $extra += " -Config `"$Config`"" }
    if ($Audit)  { $extra += ' -Audit' }
    if ($ForensicsDone) { $extra += ' -ForensicsDone' }
    if ($Verify) { $extra += ' -Verify' }
    Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"$extra" -Verb RunAs
    exit
}
$Toolkit = Join-Path $PSScriptRoot 'CyberPatriot-Toolkit.ps1'
if (-not (Test-Path $Toolkit)) { Write-Host "CyberPatriot-Toolkit.ps1 must be in the same folder as this script ($PSScriptRoot)." -ForegroundColor Red; Read-Host; exit 1 }
. $Toolkit
$domain = Join-Path $PSScriptRoot 'CP-Domain.ps1'; if (Test-Path $domain) { . $domain } elseif ($IsDC) { Write-Host 'CP-Domain.ps1 missing - domain controller steps skipped (download the scripts again)' -ForegroundColor Yellow }
$extras = Join-Path $PSScriptRoot 'CP-Extras.ps1'; if (Test-Path $extras) { . $extras } else { Write-Host 'CP-Extras.ps1 missing - extra findings skipped (download the scripts again)' -ForegroundColor Yellow }   # extra findings: shown always, fixed only when named in the config's Fix list

# No options given: a menu, so nothing long has to be typed on the VM.
if ($NoOptions) {
    $cfgs = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'cp-config.psd1' -File) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'configs') -Filter '*.psd1' -File -ErrorAction SilentlyContinue)
    if (-not $cfgs) { Warn 'No config found (cp-config.psd1 or configs\*.psd1).'; Read-Host "`n  Press Enter to close" | Out-Null; exit 1 }
    Say "`n  CYBERPATRIOT AUTOMATIC RUN" White
    if ($cfgs.Count -eq 1) { $Config = $cfgs[0].FullName }
    else {
        for ($i = 0; $i -lt $cfgs.Count; $i++) { Say ("   {0}) {1}" -f ($i + 1), $cfgs[$i].Name) }
        $n = 0; if (-not [int]::TryParse((Read-Host '  Config for this image'), [ref]$n) -or $n -lt 1 -or $n -gt $cfgs.Count) { exit }
        $Config = $cfgs[$n - 1].FullName
    }
    Say "  Config: $Config" DarkGray
    Say '   1) Audit - shows what would change, changes nothing'
    Say '   2) Forensics report - evidence for every Forensics Question (opens Notepad)'
    Say '   3) Answer the Forensics Questions only (config ForensicsAnswers + hash/decode questions it can solve)'
    Say '   4) EVERYTHING: answer the Forensics Questions, then full run'
    Say '   5) Full run without removing anything forensics might need (users, files, programs, backdoors)'
    $choice = Read-Host '  Choose'
    switch ($choice) {
        '1' { $Audit = $true }
        '2' { & (Join-Path $PSScriptRoot 'Forensics-Report.ps1'); Read-Host "`n  Press Enter to close" | Out-Null; exit }
        '3' { }
        '4' { $ForensicsDone = $true }
        '5' { }
        default { exit }
    }
}

if (-not $Config) { $Config = Join-Path $PSScriptRoot 'cp-config.psd1' }
if (-not (Test-Path $Config)) {
    Warn "No config at $Config. Copy cp-config.example.psd1 to cp-config.psd1 and fill it in from the README."
    Read-Host "`n  Press Enter to close" | Out-Null; exit 1
}
try { Use-CpConfig (Resolve-Path $Config).Path } catch { Warn "The config could not be read: $($_.Exception.Message)"; Read-Host "`n  Press Enter to close" | Out-Null; exit 1 }
if ($ForensicsDone) { $Cfg.ForensicsDone = $true }
if ($choice -eq '5') { $Cfg.ForensicsDone = $false }   # "without removing anything", also when the config says ForensicsDone
if ($choice -eq '3') { Head 'Forensics answers'; Set-ForensicsAnswers; Read-Host "`n  Press Enter to close" | Out-Null; exit }
# -Verify: read-only. Points missing or a score that dropped: what the last run set and is no longer in place, with fixes.
if ($Verify) {
    $j = Join-Path $PSScriptRoot 'cp-desired.json'
    if (Test-Path $j) { Read-Desired $j } else { Warn 'No cp-desired.json: run CP-Run.ps1 first. Only the general checks follow.' }
    Say "`n  VERIFY - nothing is changed   ($($Desired.Count) settings from the last run)" White
    $CheckOnly = $true   # the final check only reports, also where a real run would put it right
    Head 'Final check'; Invoke-FinalCheck
    Read-Host "`n  Press Enter to close" | Out-Null; exit
}
if (-not (Test-CpConfig)) {
    Warn 'The config failed its checks (see above). Nothing was changed.'
    Read-Host "`n  Press Enter to close" | Out-Null; exit 1
}
# Config check (read-only, a few seconds): README sentences no config line carries, account and setting-line problems. Its
# sentences never stop the run (the result line comes again at the end); its STOP does, before anything is changed.
$CfgCheck = $null
# Both parts of the config check again, for the Done section: what no config line covers (red), and what was taken as done anyway
function Show-CfgCheck {
    if (-not $CfgCheck) { return }
    foreach ($x in @($CfgCheck.Items)) { Say "  [!] README sentence no config line covers ($($x.Key)): $($x.Text)" Red }
    if (@($CfgCheck.Done).Count) { Say '  Taken as done by the scripts anyway, read them once:' DarkGray; foreach ($x in @($CfgCheck.Done | Where-Object Word -ne 'no requirement word')) { Say "    [$($x.Word)] $($x.Text)" DarkGray }
        $story = @($CfgCheck.Done | Where-Object Word -eq 'no requirement word'); if ($story.Count) { Say '    no requirement word:' DarkGray; foreach ($x in $story) { Say "      $($x.Text)" DarkGray } } }
    Say "  [!] $($CfgCheck.Line)$(if ($CfgCheck.Stop) { " - STOP: $($CfgCheck.Stop)" })" $(if ($CfgCheck.Sentences -or $CfgCheck.Problems) { 'Red' } else { 'DarkGray' })
}
$cc = Join-Path $PSScriptRoot 'Check-Config.ps1'
if (Test-Path -LiteralPath $cc) {
    try { $CfgCheck = & $cc -Config $Config -PassThru } catch { Warn "Config check could not run: $($_.Exception.Message)" }
    if ($CfgCheck) { Add-Content $Log "[*] $($CfgCheck.Line)"; foreach ($x in @($CfgCheck.Items)) { Add-Content $Log "[!] README sentence no config line covers ($($x.Key)): $($x.Text)" }; foreach ($x in @($CfgCheck.ProblemLines)) { Add-Content $Log "[!] config check: $x" }; foreach ($x in @($CfgCheck.Done)) { Add-Content $Log "[!] config check, taken as done anyway (read once) [$($x.Word)]: $($x.Text)" } }
    if ($CfgCheck -and $CfgCheck.Stop -and -not $Audit) {
        Warn "Config check STOP: $($CfgCheck.Stop). Nothing was changed - correct the config and run again."
        Read-Host "`n  Press Enter to close" | Out-Null; exit 1
    }
} else { Warn 'Check-Config.ps1 missing - the config was not compared with the README (download the scripts again)' }

# ------------------------------------------------------------------------------
# -Audit: read-only. Shows what the README config will be compared against and what is on the machine.
# ------------------------------------------------------------------------------
if ($Audit) {
    Say "`n  AUDIT ONLY - nothing is changed   (config: $Config)" White
    Head 'Config'
    Info "Admins: $($Cfg.Admins -join ', ')"
    Info "Users:  $($Cfg.Users -join ', ')"
    Info "Critical services: $($Cfg.CriticalServices -join ', ')   Remote Desktop: $($Cfg.RemoteDesktop)"
    Info "Required apps: $($Cfg.RequiredApps -join ', ')"
    Info "ForensicsDone: $($Cfg.ForensicsDone)"
    if (-not $IsDC) {
        $all = @($Cfg.Admins) + @($Cfg.Users); $needed = Get-NeededAccounts; $runAs = Get-NeededAccounts -AnyDomain
        Head 'Accounts'
        Get-LocalUser | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -notin $all } | ForEach-Object {
            if ($needed[$_.Name]) { Warn "Not in the README, would be kept because $($needed[$_.Name]) logs on with it: $($_.Name)" } else { Warn "Not in the README (would be removed): $($_.Name)" } }
        $all | Where-Object { -not (Get-LocalUser -Name $_ -ErrorAction SilentlyContinue) } | ForEach-Object { Warn "In the README but missing (would be created): $_" }
        Get-GroupMembers $AdminGrp | Where-Object { $_ -notin $Cfg.Admins -and $_ -notmatch '^(Administrator|Domain Admins)$' -and ($_ -in $all -or -not $runAs[$_]) } | ForEach-Object { Warn "Administrator but not a README admin (would be demoted): $_" }
        Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordExpires } | ForEach-Object { Warn "Password never expires: $($_.Name)" }
    } elseif (Get-Command Show-DcAccountPreview -ErrorAction SilentlyContinue) { Show-DcAccountPreview $Cfg.Admins $Cfg.Users }
    Head 'Installed programs flagged as prohibited'
    Get-Installed | Where-Object { ($_.DisplayName -match $BadSoftware -or (Test-RemoveListed $_.DisplayName)) -and -not (Test-Required $_.DisplayName) } | ForEach-Object { Warn "Would be uninstalled: $($_.DisplayName) $($_.DisplayVersion)" }
    Get-Installed | Where-Object { $_.DisplayName -match $BadSoftware -and (Test-Required $_.DisplayName) } | ForEach-Object { Info "Kept (README requires it): $($_.DisplayName)" }
    Head 'Every installed program with its verdict (KEEP = README requires it, REMOVE = would be uninstalled, UNKNOWN = decide by hand)'
    Get-Installed | ForEach-Object {
        $v = Get-ProgramVerdict $_.DisplayName; $line = "{0,-8}{1} {2}" -f $v, $_.DisplayName, $_.DisplayVersion
        if ($v -eq 'REMOVE') { Warn "Would be uninstalled: $line" } elseif ($v -eq 'UNKNOWN') { Warn "UNKNOWN (decide by hand): $line" } else { Info $line }
    }
    Head 'Services that would be stopped'
    foreach ($n in $BadServices.Keys) { $s = Get-Service $n -ErrorAction SilentlyContinue; if ($s -and -not ($s.Status -eq 'Stopped' -and $s.StartType -eq 'Disabled')) { Warn "Would be disabled: $n ($($BadServices[$n])) - now $($s.Status)/$($s.StartType)" } }
    Get-CimInstance Win32_Service | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $RmmPattern -and -not (Test-ServiceNeeded $_) -and -not (Test-ReadmeNamesItem 'service' @("$($_.Name)", "$($_.DisplayName)") "$($_.PathName)") -and -not ($_.State -eq 'Stopped' -and $_.StartMode -eq 'Disabled') } | ForEach-Object { Warn "Would be disabled: $($_.Name) ($($_.DisplayName)), a remote management agent - now $($_.State)/$($_.StartMode)" }
    Get-SuspectServices | ForEach-Object { Warn "Would be removed: service $($_.Name) ($($_.DisplayName)) -> $($_.PathName)" }
    Show-UnsignedServices
    Head 'Shares'
    @(try { Get-SmbShare -ErrorAction Stop } catch { }) | Where-Object { -not (Test-KeptShare $_) } | ForEach-Object { Warn "Would be removed: share $($_.Name) -> $($_.Path)" }
    # Same decisions as the run (shared functions in the toolkit). Forensics evidence often lives here: answer first.
    Head 'Built-in accounts and logon'
    if (-not $IsDC) { Get-LocalUser | Where-Object { $_.SID.Value -match '-(500|501)$' -and $_.Enabled } | ForEach-Object { Warn "Would be disabled: built-in account $($_.Name)" } }
    $al = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ("$($al.AutoAdminLogon)" -eq '1') { Warn "Would be turned off: automatic logon (AutoAdminLogon = 1) of '$($al.DefaultUserName)'" }
    if ($al.DefaultPassword) { Warn "Would be removed: the password of '$($al.DefaultUserName)' stored for automatic logon ('$($al.DefaultPassword)') - write it down, you sign in with it afterwards" }
    Head 'Autoruns, startup items, scheduled tasks, WMI subscriptions'
    Get-RunEntries | Where-Object { Test-SuspectRun $_ } | ForEach-Object { Warn "Would be removed: Run entry $($_.Name) = $($_.Cmd)" }
    Get-StartupItems | ForEach-Object { Warn "Would be quarantined: startup item $($_.FullName)" }
    Get-ScheduledTask | Where-Object { Test-SuspectTask $_ } | ForEach-Object { Warn "Would be deleted: task $($_.TaskPath)$($_.TaskName) -> $($_.Actions.Execute) $($_.Actions.Arguments)" }
    Get-WmiPersistence | ForEach-Object { Warn "Would be removed: WMI $($_.Kind) $($_.Name)" }
    Get-IfeoDebuggers | ForEach-Object { Warn "Would be removed: IFEO debugger on $($_.Exe).exe -> $($_.Debugger)" }
    Get-AccessibilityFakes | ForEach-Object { Warn "Would be restored with sfc /scanfile: $($_.File) is really $($_.Orig)" }
    Head 'Files (whole drive, takes a few minutes)'
    Get-BadFileHits (Get-ScanRoots) $false | Where-Object { $_.File.FullName -notmatch '\\AppData\\' } | ForEach-Object {
        if (Test-AutoDeleteFile $_) { Warn "Would be $(if ($_.Why -eq 'media') { 'deleted' } else { 'quarantined' }): [$($_.Why)] $($_.File.FullName)" } else { Info "Kept, reported: [$($_.Why)] $($_.File.FullName)" }
    }
    $sp = @($Cfg.Shares | ForEach-Object { $_.Path } | Where-Object { $_ })
    $roots = @(@('C:\Users') + $sp + @(Get-IisRoots) | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    Get-SensitiveHits $roots | ForEach-Object {
        $what = if (Test-AutoQuarantineSensitive $_ (@('C:\Users') + $sp)) { 'Would be quarantined' } else { 'Reported only' }
        Warn "${what}: passwords / personal data in $($_.File.FullName)"
    }
    Get-CredentialDumps | ForEach-Object { Warn "$(if (Test-AutoQuarantineDump $_) { 'Would be quarantined' } else { 'Reported only' }): account name and password in $($_.File.FullName)" }
    if ($Cfg.AppSettings.Count) { Head 'Settings the README gives for programs (AppSettings)'; Set-AppSettings -Check }
    foreach ($ao in $Cfg.AdminOnlyFolders) { Head "Only administrators may change $ao"; Repair-AdminOnlyFolder $ao -Check }
    if ($Cfg.AdminOnlyScripts) { foreach ($kp in $Cfg.KeepPaths) { Head "Only administrators may change the scripts in $kp"; Repair-AdminOnlyScripts $kp -Check } }
    Head 'Listening ports (one snapshot)'
    $Auto = $true; $saved = $Cfg.ForensicsDone; $Cfg.ForensicsDone = $false   # CanDestroy is false: nothing below can remove anything
    $rows = @(Get-Listeners 1 0)
    $rows | Where-Object { $_.Scripts.Count -and $_.Flag -eq '!!' } | ForEach-Object { Warn "Would be killed: listener $($_.Name) on port $($_.Port) (pid $($_.ProcId)) running $($_.Scripts -join ', '); its launcher and script would be removed" }
    Show-Listeners 1 0 $rows
    Head 'Extra findings (fixed only when the name is in the config''s Fix list)'
    if (Get-Command Get-ExtraFindings -ErrorAction SilentlyContinue) { foreach ($f in Get-ExtraFindings) { if ($f.Error) { Warn "Extra finding $($f.Name): could not check ($($f.Error))" }; foreach ($l in $f.Found) { Warn "Extra finding [$($f.Name)$(if ($f.Name -in @($Cfg.Fix)) { ' - in Fix, would be fixed' })] $($f.Label): $l" } } }
    $Cfg.ForensicsDone = $saved
    Head 'Done'
    Show-CfgCheck
    Info "Read every [!] line above against the README. Log: $Log"
    Read-Host "`n  Press Enter to close" | Out-Null
    exit
}

# ------------------------------------------------------------------------------
# Automatic run
# ------------------------------------------------------------------------------
$Auto = $true
$AutoPassword = if ($Cfg.NewPassword) { $Cfg.NewPassword } else { 'Afa!' + [guid]::NewGuid().ToString('N').Substring(0, 12) + 'Zq7#' }
# Logged before any account is touched: a run that is closed half way must not leave accounts with a password nobody knows.
Add-Content $Log "[*] New password for every account this run resets or creates: $AutoPassword"
# Errors/warnings from this run and every background window are collected here.
$ErrorReport = Join-Path ([Environment]::GetFolderPath('Desktop')) ("CP-Errors-{0:HHmmss}.txt" -f (Get-Date))

function Set-ReadmeRdp {
    Set-RemoteAccess $Cfg.RemoteDesktop
    if ("$($Cfg.RemoteDesktop)" -notmatch '^(y|req)') { return }
    if (-not $IsDC) { Set-SecPolicy -Section 'Privilege Rights' @{ SeRemoteInteractiveLogonRight = '*S-1-5-32-544,*S-1-5-32-555'; SeDenyRemoteInteractiveLogonRight = '*S-1-5-32-546' } }
    $port = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    if ($port -ne 3389) { Warn "RDP listens on port $port, not 3389 - firewall rule 'Remote Desktop' only covers 3389." }
    Head 'Remote Desktop Users (only README accounts may stay)'
    if (-not $IsDC) {
        $g = (Get-LocalGroup -SID 'S-1-5-32-555').Name; $keep = @($Cfg.Admins) + @($Cfg.Users) + @($Cfg.Groups.Keys); $add = @()
        # README users who get in through Everyone or Authenticated Users are added by name before that entry goes
        $broad = @('S-1-1-0', 'S-1-5-11' | ForEach-Object { ([Security.Principal.SecurityIdentifier]$_).Translate([Security.Principal.NTAccount]).Value -replace '^.*\\' })
        if (@(Get-GroupMembers $g | Where-Object { $_ -in $broad }).Count) { $add = @($Cfg.Users | Where-Object { Get-LocalUser -Name $_ -ErrorAction SilentlyContinue }) }
        Sync-Group $g $add $keep
    }
    elseif (Get-Command Sync-DcRdpGroup -ErrorAction SilentlyContinue) { Sync-DcRdpGroup }
}

# Repair-FolderAcl keeps the entries of the README's accounts and takes every other account's out. It decides by name, and a
# group (CORP\Drafters, CORP\Domain Users) is no README account either: for this call the README's groups, the domain's own
# groups and, with a warning, any other group count as names to keep. A Deny entry of the README's or the domain's own groups
# locks README users out and goes, as before; one of any other group is reported. The old permissions are saved first.
function Repair-KeptFolder($Root, $Pass = 1) {
    if (-not (Test-Path -LiteralPath $Root)) { return }
    $names = @($Cfg.Admins) + @($Cfg.Users) + @($Cfg.Groups.Keys) + $env:USERNAME; $keep = @($Cfg.Groups.Keys); $seen = @{}; $deny = [ordered]@{}
    foreach ($item in @(Get-Item -LiteralPath $Root -Force) + @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue)) {
        foreach ($ace in @((Get-Acl -LiteralPath $item.FullName -ErrorAction SilentlyContinue).Access | Where-Object { $_ -and -not $_.IsInherited })) {
            $ref = $ace.IdentityReference; $isDeny = "$($ace.AccessControlType)" -eq 'Deny'
            if ($isDeny -and $deny.Contains("$ref")) { $deny["$ref"] += $item.FullName; continue }
            $k = "$ref|$($ace.AccessControlType)|$($ace.FileSystemRights)"; if ($seen[$k]) { continue }; $seen[$k] = $true
            $sid = try { $ref.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$ref" }
            $name = "$ref" -replace '^.*\\'
            if ($sid -notmatch '^S-1-5-21-' -or ($name -in $names -and $name -notin @($Cfg.Groups.Keys))) { continue }
            # Domain Admins, Users, Computers, Controllers, Schema and Enterprise Admins; not this computer's own "None" (513), nor a
            # group of a domain that is gone (a bare SID)
            $own = $sid -match '-(512|513|515|516|518|519)$' -and $name -notmatch '^S-1-' -and "$ref" -notlike "$env:COMPUTERNAME\*"
            if (-not $isDeny -and $sid -match '-(513|515)$' -and $own -and "$($ace.FileSystemRights)" -match 'FullControl|ChangePermissions|TakeOwnership') { Warn "$($item.FullName): $ref has $($ace.FileSystemRights) - kept; everybody in the domain can change its permissions, lower it to Modify or Read unless the README says so" }
            if ($name -notin $keep) {
                if ($own) { $keep += $name }
                else {
                    $grp = if ($name -match '^S-1-') { } elseif ($IsDC) { try { Get-ADGroup $sid } catch { } } else { Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue }
                    if (-not $grp) { continue }
                    $keep += $name; Warn "$($item.FullName): group $ref has $($ace.FileSystemRights) and is not in the README - kept; take it out by hand if nobody needs it"
                }
            }
            if ($isDeny -and ($own -or $name -in @($Cfg.Groups.Keys))) { $deny["$ref"] = @($item.FullName) }
            elseif ($isDeny) { Warn "$($item.FullName): group $ref is DENIED $($ace.FileSystemRights) - remove that entry if its members need the folder" }
        }
    }
    $q = 'C:\cp-quarantine'; New-Item -ItemType Directory -Force $q | Out-Null
    $r = if ($Root -match '^[A-Za-z]:\\?$') { $Root } else { $Root.TrimEnd('\') }   # "C:\Work Files\" in quotes would end in \" and lose the quote
    $f = Join-Path $q ("permissions-$($r -replace '[:\\/]+', '_')$(if ($Pass -gt 1) { "-$Pass" }).txt")
    if (-not (Test-Path -LiteralPath $f)) {
        icacls $r /save $f /T /C /Q | Out-Null
        if (Test-Path -LiteralPath $f) { Info "Old permissions of $r saved: icacls `"$(Split-Path $r)`" /restore `"$f`" puts them back" } else { Warn "The old permissions of $r could not be saved" }
    }
    $done = 0
    foreach ($path in @($deny.Values | ForEach-Object { $_ } | Sort-Object -Unique)) {
        $acl = Get-Acl -LiteralPath $path; $n = 0
        foreach ($ace in @($acl.Access | Where-Object { $_ -and -not $_.IsInherited -and "$($_.AccessControlType)" -eq 'Deny' -and $deny.Contains("$($_.IdentityReference)") })) { [void]$acl.RemoveAccessRuleSpecific($ace); $n++; Ok "${path}: removed Deny $($ace.FileSystemRights) for $($ace.IdentityReference) (it locks README users out)" }
        if ($n) { try { Set-Acl -LiteralPath $path $acl -ErrorAction Stop; $done++ } catch { Warn "${path}: $($_.Exception.Message)" } }
    }
    if ($done -and $Pass -lt 5) { Repair-KeptFolder $Root ($Pass + 1); return }   # what was denied may have hidden the files below it
    $Cfg = $Cfg.Clone(); $Cfg.Users = @($Cfg.Users) + $keep   # a copy in this function only; Repair-FolderAcl reads this one
    Repair-FolderAcl $Root
}

# The closing lines about the new password. Accounts the run created have it whatever ResetPasswords and KeepPasswords say.
function Show-NewPassword {
    $made = @(Get-Content -LiteralPath $Log -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\[\+\] Created user account (.+)$' } | ForEach-Object { $matches[1].Trim() } | Sort-Object -Unique)
    $same = @(Get-Content -LiteralPath $Log -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\[!\] Password of (.+?) not changed: ' } | ForEach-Object { $matches[1] } | Sort-Object -Unique)
    $kept = @($Cfg.KeepPasswords | Where-Object { $_ -and $_ -notin $made -and $_ -notin @($Cfg.RotateServicePasswords) })
    if ($Cfg.ResetPasswords -ne $false) { Say "  [*] New password for every README account except you$(if ($kept) { ' and ' + ($kept -join ', ') })$(if ($same) { " and $($same -join ', ') (a required service or task logs on with it)" }): $AutoPassword" Yellow }
    elseif ($made) { Say "  [*] Password of the accounts this run created ($($made -join ', ')): $AutoPassword" Yellow }
    foreach ($n in $made) { if ($n -in @($Cfg.KeepPasswords)) { Warn "$n was missing and got the new password: set the one from the README by hand" } }
}

$t0 = Get-Date
$sharePaths = @($Cfg.Shares | ForEach-Object { $_.Path } | Where-Object { $_ })
Say "`n  CYBERPATRIOT AUTOMATIC RUN - $($OS.Caption)   (config: $Config   log: $Log)" White
if (-not $Cfg.ForensicsDone) {
    Say '  ForensicsDone is $false: users, files, programs and backdoors will NOT be removed this run.' Yellow
    Say '  Answer the forensics questions, set ForensicsDone = $true in the config, and run again.' Yellow
}

Step 'Quarantine folder' { Protect-Quarantine }
Step 'Forensics answers (before anything is fixed)' { Set-ForensicsAnswers }
Step 'VMware copy and paste' { Start-VmwareUserAgent }
if ($Cfg.UpdateApps.Count) { Step 'README app updates (new window)' { Start-NamedAppUpdates $Cfg.UpdateApps } }
Step 'Windows features (new window)' { Start-FeatureRemoval }
Step 'Users and groups' { Invoke-UserAudit $Cfg.Admins $Cfg.Users }
if ($Cfg.Groups.Count) { Step 'Groups the README asks for' { Set-ReadmeGroups } }
Step 'Password + lockout policy' { Set-PasswordPolicy }
Step 'User rights' { if ($IisCritical) { Set-UserRightsIIS } else { Set-UserRights } }
Step 'Security options' { Set-SecurityOptions }
Step 'Firewall, Defender, auditing' { Set-Protection }
Step 'Remote Desktop' { Set-ReadmeRdp }
Step 'File sharing' { Set-FileSharing $Cfg.FileSharing }
Step 'Services' { Set-Services }
if ($Cfg.TimeService.Count) { Step 'Windows Time as the README asks' { Set-TimeService } }
Step 'Prohibited software, unknown program folders, old versions' { Remove-BadSoftware }
Step 'Prohibited files (whole drive)' { Find-BadFiles }
Step 'Files containing passwords or personal data' { Find-SensitiveFiles (@('C:\Users') + $sharePaths + @(Get-IisRoots)) (@('C:\Users') + $sharePaths) }
Step 'Account names and passwords left outside the user folders' { Find-CredentialDumps }
Step 'Backdoors, autoruns, tasks, shares, hosts, listeners' { Invoke-Review }
if (Get-Command Invoke-Extras -ErrorAction SilentlyContinue) { Step 'Extra findings (fixed only if named in the config''s Fix list)' { Invoke-Extras } }
if ($global:DefenderScanPending) { Step 'Defender update + scan (new window, after the WMI cleanup)' { Start-DefenderScan } }
Step 'Network adapters' { Set-NetworkAdapters $KeepBindings }
if ($Cfg.DnsFromAdapter) { Step 'DNS servers from the network adapters only' { Clear-MachineDns } }
if ($IisCritical) { Step 'IIS (critical): directory browsing off + hardening' { Set-IIS } }
if ('ftpsvc' -in $GoodServices) { Step 'FTP (critical): named accounts only' { Set-FtpSecurity } }
foreach ($sh in $Cfg.Shares) { Step "README share $($sh.Name)" { Set-ReadmeShare $sh } }
if ('LanmanServer' -in $GoodServices -or 'Spooler' -in $GoodServices) { Step 'File and printer sharing (critical)' { Enable-FileAndPrinterSharing -Printers:('Spooler' -in $GoodServices) } }
foreach ($kp in @($Cfg.KeepPaths) + $sharePaths) { Step "Planted permissions under $kp" { if (CanDestroy "fix permissions under $kp") { Repair-KeptFolder $kp } } }
Step 'Windows Update policy' { Set-WindowsUpdatePolicy $Cfg.WindowsUpdateMode }
if ($Cfg.InstallWindowsUpdates) { Step 'Windows security updates (new window, no feature updates)' { Start-InNewWindow 'Windows security updates' 'Install-SecurityUpdates' } }
Step 'Action Center' { Set-ActionCenter }
if ($Cfg.DefaultBrowser) { Step "Default browser -> $($Cfg.DefaultBrowser)" { Set-DefaultBrowser $Cfg.DefaultBrowser } }
Step 'Firewall rules left behind by uninstalls' { Remove-StaleFirewallRules }
# last, so the README's values win over what the steps above wrote into a program's files
if ($Cfg.AppSettings.Count) { Step 'Settings the README gives for programs (AppSettings)' { Set-AppSettings } }
foreach ($ao in $Cfg.AdminOnlyFolders) { Step "Only administrators may change $ao" { Repair-AdminOnlyFolder $ao } }
if ($Cfg.AdminOnlyScripts) { foreach ($kp in $Cfg.KeepPaths) { Step "Only administrators may change the scripts in $kp" { Repair-AdminOnlyScripts $kp } } }
if ($IsDC -and (Get-Command Repair-DomainPolicies -ErrorAction SilentlyContinue)) { Step 'Domain policies that would undo the settings above' { Repair-DomainPolicies } }
Step 'Final check' { Invoke-FinalCheck }
Save-Desired   # for CP-Run.ps1 -Verify later

Head 'Done'
Ok "Automatic run finished in $([int]((Get-Date) - $t0).TotalSeconds)s"
Show-CfgCheck
if ($CfgCheck -and ($CfgCheck.Sentences -or $CfgCheck.Problems)) { Add-Content $Log "[!] $($CfgCheck.Line)" }
Show-NewPassword
Save-ErrorReport 'Main run'
Info "Error report: $ErrorReport  <- READ THIS. Every [!] line is something a person has to decide."
Info 'Still running in other windows: app updates, Windows features, Defender scan.'
Info 'Click through any uninstaller windows. Removed files are in C:\cp-quarantine.'
Info 'Wait until the other windows have finished before you restart. Windows may now install updates: a restart can then show'
Info '"Working on updates" for a long time (30 minutes or more). Do not power the PC off while it does. Then read the scoring report.'
Read-Host "`n  Press Enter to close" | Out-Null
