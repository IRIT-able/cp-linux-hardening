<#
  CyberPatriot Hardening Toolkit
  Windows 10/11 and Windows Server 2016+. Native PowerShell 5.1, no modules to install.

  Run:  powershell -ExecutionPolicy Bypass -File .\CyberPatriot-Toolkit.ps1     (interactive menu)
        powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1                  (automatic, driven by cp-config.psd1)
  READ THE README FIRST. Do the forensics questions BEFORE deleting files or users.
  Anything destructive asks first. Every change is written to the log file next to this script.
#>

# --- self-elevate -------------------------------------------------------------
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

$ErrorActionPreference = 'Continue'
$ToolkitPath = $PSCommandPath   # this file, even when dot-sourced - used to load functions into extra windows
$Here = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD.Path }
$Log  = Join-Path $Here ("cp-log-{0:yyyyMMdd-HHmmss}-$PID.txt" -f (Get-Date))   # PID: parallel windows start in the same second
$OS   = Get-CimInstance Win32_OperatingSystem
# The role comes from the registry: WMI may not answer (right after a WMI cleanup), and a domain controller treated as a
# member server loses DNS, SYSVOL sharing and its user rights.
$Role = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue).ProductType)"
if (-not $OS) { $OS = [pscustomobject]@{ ProductType = $(switch ($Role) { 'WinNT' { 1 } 'LanmanNT' { 2 } default { 3 } }); Caption = "$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).ProductName)" } }
$IsDC = if ($Role) { $Role -eq 'LanmanNT' } else { $OS.ProductType -eq 2 }

# --- output helpers -----------------------------------------------------------
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Ok($m)   { Say "  [+] $m" Green;  Add-Content $Log "[+] $m" }
function Warn($m) { Say "  [!] $m" Yellow; Add-Content $Log "[!] $m" }
function Info($m) { Say "  [*] $m" Cyan }
$script:HeadName = $null; $script:HeadSw = [Diagnostics.Stopwatch]::StartNew()
function Head($m) {
    # Sections over 3 s log their time ([t] lines in the run log) so slow spots show up.
    if ($script:HeadName -and $script:HeadSw.Elapsed.TotalSeconds -ge 3 -and $Log) { Add-Content $Log ("[t]   {0}: {1:N0}s" -f $script:HeadName, $script:HeadSw.Elapsed.TotalSeconds) -ErrorAction SilentlyContinue }
    $script:HeadName = $m; $script:HeadSw.Restart()
    Say "`n  --- $m ---" Magenta
}
# Auto mode (set by the round scripts): every prompt takes the default given at its call site, no human input.
$Auto = $false
function Ask($q, $AutoAnswer = $false) {
    if ($Auto) { Say "  [auto] $q -> $(if ($AutoAnswer) { 'yes' } else { 'no' })" DarkGray; return $AutoAnswer }
    (Read-Host "  $q [y/N]") -match '^\s*y'
}
function ConvertTo-PSList($a) { ($a | ForEach-Object { "'$($_ -replace "'", "''")'" }) -join ',' }
function Get-NewPassword {
    if ($Auto) {   # in the log before the first account gets it: a run that is closed half way must not leave accounts nobody can use
        if (-not $script:PasswordLogged) { Add-Content $Log "[*] New password for README accounts: $AutoPassword"; $script:PasswordLogged = $true }
        ConvertTo-SecureString $AutoPassword -AsPlainText -Force
    } else { Read-Host '  Password for new/reset accounts' -AsSecureString }
}

# Runs toolkit code in its own elevated PowerShell window so the menu stays usable (e.g. long app updates).
# Runs one step; any error it throws or prints is turned into a logged [!] warning so it lands in the error report.
function Step($Name, [scriptblock]$Do) {
    Head $Name
    # Config SkipSteps: wildcard patterns of step names (as printed) that this image must not run.
    $skip = @($Cfg.SkipSteps | Where-Object { $_ -and $Name -like $_ })
    if ($skip) { Info "Skipped: config SkipSteps '$($skip[0])'"; Add-Content $Log "[*] Skipped step $Name (SkipSteps '$($skip[0])')" -ErrorAction SilentlyContinue; return }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Do 2>&1 | ForEach-Object {
            if ($_ -is [Management.Automation.ErrorRecord]) { Warn "$Name : $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" } else { $_ }
        }
    } catch { Warn "$Name FAILED: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
    if ($sw.Elapsed.TotalSeconds -ge 5) { $t = "[t] {0}: {1:N0}s" -f $Name, $sw.Elapsed.TotalSeconds; Say "  $t" DarkGray; Add-Content $Log $t -ErrorAction SilentlyContinue }
}

# Appends this window's [!] lines to the error report on the Desktop (set by the automatic scripts).
$ErrorReport = $null
function Save-ErrorReport($Title) {
    if (-not $ErrorReport) { return }
    $all = @(Get-Content $Log -ErrorAction SilentlyContinue)
    $lines = @($all | Where-Object { $_ -like '`[!`]*' })
    # A warned-about file may have been removed a moment later: list removals too, or it looks missed.
    $gone = @($all | Where-Object { $_ -match '^\[\+\] (Removed|Deleted|Killed|Disabled built-in)' })
    $body = @("===== $Title   finished $(Get-Date -Format 'HH:mm:ss')   full log: $Log =====") +
            $(if ($lines) { $lines } else { '(no errors or warnings)' }) +
            $(if ($gone) { @('-- removed / quarantined this run (C:\cp-quarantine) --') + $gone }) + ''
    for ($i = 0; $i -lt 10; $i++) {   # several windows may append at once
        try { Add-Content $ErrorReport $body -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 300 }
    }
}

function Start-InNewWindow($Title, $Code) {
    $cmd = "`$Host.UI.RawUI.WindowTitle = '$Title'; . '$ToolkitPath'; `$Auto = `$$Auto; `$ErrorReport = '$ErrorReport'; " +
           "if ('$CfgPath') { Use-CpConfig '$CfgPath' }; " +
           "Step '$Title' { $Code }; Save-ErrorReport '$Title'; Read-Host '`n  Finished - press Enter to close'"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc"
    Ok "$Title running in a new window - keep using the menu"
}
function Read-List($prompt) {
    @((Read-Host "  $prompt (comma/space separated)") -split '[,;\s]+' | Where-Object { $_ })
}

# Numbered picker: returns the items the user selected ("1,3,5-8", "all", or Enter for none).
# In auto mode it returns the items $AutoPick says yes to (default: none).
function Select-Items($Items, [scriptblock]$Label, [scriptblock]$AutoPick = { $false }) {
    $Items = @($Items | Where-Object { $_ })
    if (-not $Items.Count) { Say '  (none found)' DarkGray; return }
    if ($Auto) {
        $pick = @($Items | Where-Object $AutoPick)
        $pick | ForEach-Object { Say "  [auto] $($_ | ForEach-Object $Label)" DarkGray }
        Say "  [auto] picked $($pick.Count) of $($Items.Count)" DarkGray
        return $pick
    }
    for ($i = 0; $i -lt $Items.Count; $i++) { Say ("  {0,3}) {1}" -f ($i + 1), ($Items[$i] | ForEach-Object $Label)) }
    $s = Read-Host '  Select (e.g. 1,3,5-8 / all / Enter = none)'
    $idx = if ($s -eq 'all') { 0..($Items.Count - 1) } else {
        foreach ($p in $s -split ',') {
            if ($p -match '^\s*(\d+)\s*(?:-\s*(\d+))?\s*$') {
                $a = [int]$matches[1]; $b = if ($matches[2]) { [int]$matches[2] } else { $a }
                ($a - 1)..($b - 1)
            }
        }
    }
    $idx | Where-Object { $_ -ge 0 -and $_ -lt $Items.Count } | Sort-Object -Unique | ForEach-Object { $Items[$_] }
}

# Run $Do again after a short pause when DISM/COM reports it is busy serving another caller (0x80010108 RPC_E_DISCONNECTED,
# 0x800106ba, 0x800f0827 pending servicing operation, "busy"). Any other error, or the last try, is rethrown.
function Invoke-WithRetry([scriptblock]$Do, [string]$What, [int]$Tries = 4, [int]$WaitSec = 10) {
    for ($i = 1; ; $i++) {
        try { return (& $Do) } catch {
            $m = $_.Exception.Message.Trim()
            if ($i -ge $Tries -or $m -notmatch '0x80010108|0x800106ba|0x800f0827|busy') { throw }
            Warn "$What failed ($m) - retrying in $($WaitSec * $i) s ($i/$Tries)"
            Start-Sleep ($WaitSec * $i)
        }
    }
}

function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') {
    $Desired.Add([pscustomobject]@{ Kind = 'reg'; Path = "$Path"; Name = $Name; Value = "$Value"; Type = $Type; Label = $(if ($Label) { $Label } else { "$Name = $Value" }) })
    try {
        if (-not (Test-Path $Path)) { New-Item $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        Ok $(if ($Label) { $Label } else { "$Name = $Value" })
    } catch { Warn "$Name : $($_.Exception.Message)" }
}
# Weak SCHANNEL ciphers (RC4, DES, Triple DES, NULL) and short Diffie-Hellman keys. Their key names hold a slash ("RC4 128/128"), which PowerShell's registry paths
# read as a separator, so the keys are opened through the .NET registry API (Open-LmSubKey) and the name stays one key.
$WeakSchannelCiphers = @('RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128', 'DES 56/56', 'Triple DES 168', 'NULL')
function Open-LmSubKey([string]$SubKey) { [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($SubKey) }
# A protocol or cipher the README keeps (config KeepProtocols = @('TLS 1.1', 'Triple DES 168')) wins over the baseline: it is
# left on, on the server and the client side, and the run says so. 'TLSv1.1', 'tls1.1' and 'SSLv3' are read as 'TLS 1.1'
# and 'SSL 3.0'; a cipher entry keeps every cipher whose name starts with it ('RC4' keeps all four, '3DES' is Triple DES).
function Get-KeptSchannel {
    @(foreach ($k in @($Cfg.KeepProtocols)) { $t = "$k".Trim(); if (-not $t) { continue }
        if ($t -match '(?i)^(TLS|SSL)\s*v?\s*(\d)(?:\.(\d))?$') { '{0} {1}.{2}' -f $Matches[1].ToUpperInvariant(), $Matches[2], $(if ($Matches[3]) { $Matches[3] } else { '0' }) }
        elseif ($t -match '(?i)^3\s*DES') { 'Triple DES' } else { $t } }) }
function Test-KeptCipher([string]$Cipher) { foreach ($k in Get-KeptSchannel) { if ($Cipher -like "$k*") { return $true } }; $false }
function Set-SchannelProtocols {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'; $kept = Get-KeptSchannel
    foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        if ($kept -contains $p) {
            foreach ($side in 'Server', 'Client') {
                Set-Reg "$base\$p\$side" Enabled 1 "SCHANNEL: $p stays on ($($side.ToLowerInvariant()))"
                Set-Reg "$base\$p\$side" DisabledByDefault 0 "SCHANNEL: $p offered by default ($($side.ToLowerInvariant()))" }
            Ok "Kept $p (config)"; continue }
        Set-Reg "$base\$p\Server" Enabled 0 "SCHANNEL: server accepts no $p"
        if ($p -like 'TLS*') { Set-Reg "$base\$p\Server" DisabledByDefault 1 "SCHANNEL: $p not offered by default (server)" } }
}
function Disable-WeakSchannelCiphers {
    foreach ($c in $WeakSchannelCiphers) {
        if (Test-KeptCipher $c) { try { $k = Open-LmSubKey "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$c"
                if ("$($k.GetValue('Enabled'))" -eq '0') { $k.SetValue('Enabled', -1, [Microsoft.Win32.RegistryValueKind]::DWord) }; $k.Close() } catch { Warn "SCHANNEL cipher ${c}: $($_.Exception.Message)" }
            Ok "Kept $c (config)"; continue }
        try {
            $k = Open-LmSubKey "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$c"
            $k.SetValue('Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
            if ("$($k.GetValue('Enabled'))" -eq '0') { Ok "SCHANNEL: cipher $c off" } else { Warn "SCHANNEL: cipher $c is still on" }
            $k.Close()
        } catch { Warn "SCHANNEL cipher ${c}: $($_.Exception.Message)" }
    }
    # the server refuses Diffie-Hellman keys shorter than 2048 bits (Windows accepts 1024); a stronger minimum is kept
    try {
        $k = Open-LmSubKey 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman'
        $n = 0; $have = [int]::TryParse("$($k.GetValue('ServerMinKeyBitLength'))", [ref]$n)
        if (-not $have -or $n -lt 2048) { $k.SetValue('ServerMinKeyBitLength', 2048, [Microsoft.Win32.RegistryValueKind]::DWord) }
        Ok "SCHANNEL: Diffie-Hellman keys of at least $([Math]::Max($n, 2048)) bits"; $k.Close()
    } catch { Warn "SCHANNEL Diffie-Hellman: $($_.Exception.Message)" }
}
# Everything the run set (registry values, disabled services), re-read by Test-Desired at the end of the run and by
# CP-Run.ps1 -Verify later: a setting that something reverted (a policy refresh, an installer, a broken WMI) shows up.
$Desired = [Collections.Generic.List[object]]::new()
function Test-Desired {
    $bad = 0; $seen = @{}
    foreach ($d in $Desired) {
        $k = "$($d.Kind)|$($d.Path)|$($d.Name)"; if ($seen[$k]) { continue }; $seen[$k] = $true
        if ($d.Kind -eq 'reg') {
            $cur = (Get-ItemProperty -LiteralPath $d.Path -Name $d.Name -ErrorAction SilentlyContinue).($d.Name)
            if ("$cur" -ne "$($d.Value)") {
                $bad++; Warn "NOT SET: $($d.Label) ($($d.Path)\$($d.Name) is '$cur', want '$($d.Value)')   fix: New-Item '$($d.Path)' -Force -EA 0 | Out-Null; New-ItemProperty '$($d.Path)' '$($d.Name)' -Value $($d.Value) -PropertyType $($d.Type) -Force | Out-Null"
            }
        } elseif ($d.Kind -eq 'svc') {
            $s = Get-Service $d.Name -ErrorAction SilentlyContinue
            if ($s -and -not ($s.Status -eq 'Stopped' -and $s.StartType -eq 'Disabled')) {
                $bad++; Warn "NOT SET: service $($d.Name) should be stopped and disabled (is $($s.Status)/$($s.StartType))   fix: Stop-Service $($d.Name) -Force; Set-Service $($d.Name) -StartupType Disabled"
            }
        } elseif ($d.Kind -eq 'svcon') {
            $s = Get-Service $d.Name -ErrorAction SilentlyContinue
            if ($s -and "$($s.StartType)" -eq 'Disabled') { $bad++; Warn "NOT SET: service $($d.Name) should not be disabled   fix: Set-Service $($d.Name) -StartupType Manual" }
        }
    }
    if ($bad) { Warn "$bad setting(s) not in place - run the fix commands above" } else { Ok "Checked: all $($seen.Count) settings this run made are still in place" }
}
function Save-Desired { if ($Desired.Count) { $Desired | ConvertTo-Json -Depth 3 | Set-Content (Join-Path $Here 'cp-desired.json') } }
# PowerShell 5.1's ConvertFrom-Json returns a JSON list as ONE object: foreach unpacks it (piping does not).
function Read-Desired($Path) { $items = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json; foreach ($x in $items) { $Desired.Add($x) } }
# WMI can stop answering for a while (seen right after removing a WMI subscription: "The remote procedure call
# failed"), and every CIM-based step after it then fails: network adapters, Defender, the final check, the scoring.
function Start-DefenderScan {
    Start-InNewWindow 'Defender update + scan' 'Update-MpSignature; Start-MpScan -ScanType QuickScan; Get-MpThreat | ForEach-Object { Warn "Threat: $($_.ThreatName)" }; Remove-MpThreat -ErrorAction SilentlyContinue; Ok "Defender scan done"'
}
# WMI answers in every area the run and the scoring engine use: the main namespace, the event subscriptions and
# Defender's provider (Win32_OperatingSystem alone answered while the other two failed).
function Test-WmiHealthy {
    try {
        $null = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $null = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop)
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { $null = Get-MpComputerStatus -ErrorAction Stop }
        $true
    } catch { $false }
}
function Wait-Wmi {
    for ($i = 0; $i -lt 2; $i++) {
        for ($t = 0; $t -lt 12; $t++) {
            if (Test-WmiHealthy) { if ($i -or $t) { Ok 'WMI answers again' }; return $true }
            Start-Sleep 5
        }
        if ($Verify) { break }   # CP-Run.ps1 -Verify changes nothing
        if ($i -eq 0) { Warn 'WMI is not answering - restarting the Windows Management Instrumentation service'; Restart-Service Winmgmt -Force -ErrorAction SilentlyContinue }
    }
    Warn 'WMI still not answering: reboot, then run CP-Run.ps1 -Verify'; $false
}

# Edits one section of the local security policy: [System Access] (password/lockout/guest/anon) or [Privilege Rights].
function Set-SecPolicy([hashtable]$Settings, $Section = 'System Access') {
    $inf = Join-Path $env:TEMP 'cp-secpol.inf'; $sdb = Join-Path $env:TEMP 'cp-secpol.sdb'
    secedit /export /cfg $inf /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    $lines = [Collections.Generic.List[string]](Get-Content $inf)
    # The export carries the security options' registry values too. Importing them would write a weakened one (planted with
    # secpol / secedit) back over the toolkit's setting, so that section stays out: what a template does not name is not touched.
    $at = $lines.IndexOf('[Registry Values]')
    if ($at -ge 0) { $n = 1; while ($at + $n -lt $lines.Count -and $lines[$at + $n] -notmatch '^\s*\[') { $n++ }; $lines.RemoveRange($at, $n) }
    # Lockout also for the built-in Administrator: Windows Server 2022 / 11 and patched older ones know this key. Not while
    # that account runs the script (it could lock its own user out). Config AdministratorLockout = $false leaves it.
    if ($Cfg.AdministratorLockout -ne $false -and "$($me.Identity.User.Value)" -notmatch '-500$' -and $Section -eq 'System Access' -and $Settings.ContainsKey('LockoutBadCount') -and ($lines -match '^AllowAdministratorLockout\s*=')) { $Settings = $Settings + @{ AllowAdministratorLockout = 1 } }
    $at = $lines.IndexOf("[$Section]")
    if ($at -lt 0) { $lines.Add("[$Section]"); $at = $lines.Count - 1 }
    foreach ($k in $Settings.Keys) {
        $line = "$k = $($Settings[$k])"; $found = $false
        for ($j = 0; $j -lt $lines.Count; $j++) { if ($lines[$j] -match "^$([regex]::Escape($k))\s*=") { $lines[$j] = $line; $found = $true; break } }
        if (-not $found) { $lines.Insert($at + 1, $line) }
    }
    $lines | Set-Content $inf -Encoding Unicode
    secedit /configure /db $sdb /cfg $inf /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -eq 0) { $Settings.Keys | ForEach-Object { Ok "$_ = $($Settings[$_])" } } else { Warn "secedit failed ($LASTEXITCODE)" }
    Remove-Item $inf, $sdb -ErrorAction SilentlyContinue
}

# Group names resolved by SID so non-English images work too.
$AdminGrp = (Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue).Name
$UsersGrp = (Get-LocalGroup -SID 'S-1-5-32-545' -ErrorAction SilentlyContinue).Name

# ADSI instead of Get-LocalGroupMember: the latter breaks on orphaned SIDs (common on CP images).
function Get-GroupMembers($g) {
    try {
        @(([ADSI]"WinNT://$env:COMPUTERNAME/$g,group").psbase.Invoke('Members') |
            ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    } catch { @() }
}

function Sync-Group($g, $want, $keep = @()) {
    $have = Get-GroupMembers $g
    foreach ($m in $have) {
        if ($m -notin $want -and $m -notin $keep -and (Ask "'$m' should NOT be in '$g' - remove?" $true)) {
            net localgroup "$g" "$m" /delete | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "Removed $m from $g" } else { Warn "Could not remove $m from $g" }
        }
    }
    foreach ($m in $want) {
        if ($m -notin $have -and (Ask "'$m' is missing from '$g' - add?" $true)) {
            net localgroup "$g" "$m" /add | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "Added $m to $g" } else { Warn "Could not add $m to $g" }
        }
    }
}

# ==============================================================================
# 1. Users
# ==============================================================================
# Local accounts that a required service, a kept task or a required web site's app pool logs on with: account name -> what uses it. Accounts of any other
# service are not listed, so a backdoor's own account is still removed. -AnyDomain adds the domain's accounts (CORP\svc-db, by the
# name alone): on a domain controller or a member of a domain services usually log on with those.
function Get-NeededAccounts([switch]$AnyDomain) {
    $found = @{}; $local = { param($u) if ("$u" -match "^(?:(?:\.|$([regex]::Escape($env:COMPUTERNAME)))\\)?([^\\@]+)$") { $matches[1] } }
    if ($AnyDomain) { $local = { param($u) if ("$u" -notmatch '^(NT AUTHORITY|NT SERVICE|IIS APPPOOL|BUILTIN)\\') { "$u" -replace '^.*\\' -replace '@.*$' } } }
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.StartName -match '^(\.|[^\\]+)\\' -or ($AnyDomain -and $_.StartName -match '@') })) {
        $n = & $local $s.StartName; if ($n -and (Test-ServiceNeeded $s)) { $found[$n] = "the required service $($s.Name)" }
    }
    foreach ($t in @(Get-KeptLogonTasks)) { $n = & $local $t.Principal.UserId; if ($n) { $found[$n] = "the required task $($t.TaskPath)$($t.TaskName)" } }
    # Set-IIS leaves an app pool on its ordinary account: without that account or its password the site answers 503.
    if ($IisCritical -and (Test-Path $AppCmd)) {
        foreach ($p in & $AppCmd list apppool /text:name) {
            if ("$(& $AppCmd list apppool "$p" /text:processModel.identityType)" -ne 'SpecificUser') { continue }
            $u = "$(& $AppCmd list apppool "$p" /text:processModel.userName)"; $n = & $local $u
            if ($n -and -not (Test-AdminAccount $u) -and -not (Test-PoolAccountLost $u)) { $found[$n] = "the IIS app pool '$p'" }
        }
    }
    $found
}
# Tasks the config keeps for which Windows holds an account's password.
# RotateServicePasswords: the README says the password of an account a service or task logs on with is weak or known.
# The account gets the run's new password, and so does every service and scheduled task here that logs on as it, so they
# keep working (a running service is started again). Returns what was changed; warns about what could not be.
function Set-RunAsPassword([string]$Name, [string]$Password) {
    # The same name can be a local account and one of the domain: here only this machine's own account is meant (".", the
    # computer's name, no prefix), on a domain controller the domain's.
    $own = if ($IsDC) { @("$env:USERDOMAIN", "$env:USERDNSDOMAIN", '.', '') } else { @('.', "$env:COMPUTERNAME", '') }
    $is = { param($u) $u = "$u"; if (-not $u -or $u -match '^(NT AUTHORITY|NT SERVICE)\\') { return $false }
        $from = if ($u -match '^(.*)\\') { $matches[1] } elseif ($u -match '@(.*)$') { $matches[1] } else { '' }
        ($u -replace '^.*\\' -replace '@.*$') -eq $Name -and $from -in $own }
    $done = @()
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { & $is $_.StartName })) {
        $r = Invoke-CimMethod -InputObject $s -MethodName Change -Arguments @{ StartName = $s.StartName; StartPassword = $Password } -ErrorAction SilentlyContinue
        if (-not $r -or $r.ReturnValue -ne 0) { Warn "Service $($s.Name): could not give it the new password of $Name (code $($r.ReturnValue)) - set it there by hand"; continue }
        $done += "service $($s.Name)"
        if ($s.State -eq 'Running') {
            Restart-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
            if ("$((Get-Service -Name $s.Name -ErrorAction SilentlyContinue).Status)" -ne 'Running') { Warn "Service $($s.Name) did not start again with the new password of $Name" }
        }
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { (& $is $_.Principal.UserId) -and "$($_.Principal.LogonType)" -eq 'Password' })) {
        try { Set-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -User $t.Principal.UserId -Password $Password -ErrorAction Stop | Out-Null; $done += "task $($t.TaskPath)$($t.TaskName)" }
        catch { Warn "Task $($t.TaskPath)$($t.TaskName): could not give it the new password of ${Name}: $($_.Exception.Message)" }
    }
    $done
}
function Get-KeptLogonTasks {
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) { return }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and "$($_.Principal.LogonType)" -eq 'Password' })) {
        if (@($t.Actions | Where-Object { Test-KeptCommand $t.TaskName "$($_.Execute) $($_.Arguments)" }).Count) { $t }
    }
}
function Test-LockedOut($Name) { try { [bool]([ADSI]"WinNT://$env:COMPUTERNAME/$Name,user").psbase.InvokeGet('IsAccountLocked') } catch { $false } }
# A README account the new lockout policy locked during the run (failed sign-ins from elsewhere count against the new limit)
# is unlocked by the last check, so one run leaves it usable.
function Unlock-ReadmeAccount($Name) {
    if ($CheckOnly) { Warn "README account $Name is locked out   fix: net user $Name /active:yes"; return }   # CP-Run.ps1 -Verify changes nothing
    net user "$Name" /active:yes | Out-Null
    if (Test-LockedOut $Name) { Warn "README account $Name is locked out and could not be unlocked   fix: lusrmgr.msc > $Name > clear 'Account is locked out'" }
    else { Ok "Unlocked README account $Name (locked during the run: failed sign-ins from elsewhere counted against the new lockout limit)" }
}
# The time each account's password was last set by this toolkit: a later run leaves a password it set itself (someone may have
# been told it, and the history rule may refuse it), and only sets one that changed since.
$PasswordMarkKey = 'HKLM:\SOFTWARE\CP-Toolkit\PasswordSet'
function Get-PasswordStamp($When) { if ($When) { ([datetime]$When).ToUniversalTime().ToString('o') } else { '' } }
# 'must-change': the run set the password and then ticked "must change at next logon", which clears the time the password was
# set; while that tick stays, the password is still the one the run set.
function Test-PasswordSetByRun($Name, $When) {
    $m = (Get-ItemProperty -LiteralPath $PasswordMarkKey -Name $Name -ErrorAction SilentlyContinue).$Name
    if (-not ($m -is [string])) { return $false }
    if (-not $When) { return $m -eq 'must-change' }
    $m -eq (Get-PasswordStamp $When)
}
function Set-PasswordMustChangeMark($Name) {
    $m = (Get-ItemProperty -LiteralPath $PasswordMarkKey -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($m -is [string]) { Set-ItemProperty -LiteralPath $PasswordMarkKey -Name $Name -Value 'must-change' -Type String }
}
function Set-PasswordMark($Name, $When) {
    if (-not $When) { return }
    if (-not (Test-Path -LiteralPath $PasswordMarkKey)) { New-Item -Path $PasswordMarkKey -Force | Out-Null }
    Set-ItemProperty -LiteralPath $PasswordMarkKey -Name $Name -Value (Get-PasswordStamp $When) -Type String
}
# Winlogon SpecialAccounts\UserList hides an account from the sign-in screen (value name = account name, 0 = hidden). The entry
# of an account the run removed, and one naming an account that no longer exists here, is taken out (a new account of that name
# would be hidden). Nothing is taken out when the list of accounts could not be read.
function Remove-SignInHiddenEntries([string[]]$Removed, [string[]]$Existing, $Key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList') {
    if (-not @($Existing).Count) { return }
    $k = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue; if (-not $k) { return }
    foreach ($v in @($k.GetValueNames())) {
        if (-not $v -or $Existing -contains $v) { continue }
        $why = if ($Removed -contains $v) { 'its account was removed' } else { 'no account of that name exists' }
        try { Remove-ItemProperty -LiteralPath $Key -Name $v -ErrorAction Stop; Ok "Removed the sign-in screen entry of $v (Winlogon SpecialAccounts\UserList; $why)" }
        catch { Warn "Sign-in screen entry of $v (Winlogon SpecialAccounts\UserList) not removed: $($_.Exception.Message)" }
    }
}
function Invoke-UserAudit($admins, $users) {
    if ($IsDC) {
        if (Get-Command Invoke-DomainUserAudit -ErrorAction SilentlyContinue) { Invoke-DomainUserAudit $admins $users } else { Warn 'Domain controller: manage users with Active Directory Users and Computers (dsa.msc).' }
        return
    }
    Head 'Current local users'
    Get-LocalUser | Format-Table Name, Enabled, PasswordRequired, PasswordExpires, LastLogon, Description -AutoSize | Out-String -Width 220 | Write-Host
    Info "Administrators: $((Get-GroupMembers $AdminGrp) -join ', ')"

    Info "You are '$env:USERNAME' - you are always kept."
    # An empty list is the README's answer in an automatic run: nobody is there to type one.
    if ($admins -or $Auto) { Info "README admins: $(if ($admins) { $admins -join ', ' } else { 'none' })" } else { $admins = Read-List 'Authorized ADMINISTRATORS from README' }
    if ($users -or $Auto)  { Info "README users:  $(if ($users) { $users -join ', ' } else { 'none' })" }  else { $users  = Read-List 'Authorized standard USERS from README' }
    if (-not $CfgPath -and -not $Auto) { $script:Cfg.Admins = @($admins); $script:Cfg.Users = @($users) }   # typed in the menu: the other options know them too
    $all    = @($admins + $users + $env:USERNAME) | Sort-Object -Unique
    $builtin = Get-LocalUser | Where-Object { $_.SID.Value -match '-(500|501|503|504)$' }  # Administrator, Guest, DefaultAccount, WDAG

    $svcUser = Get-NeededAccounts

    Head 'Unauthorized users'
    $removed = @()
    foreach ($u in Get-LocalUser) {
        if ($u.Name -in $all -or $u.Name -in $builtin.Name) { continue }
        if ($svcUser[$u.Name]) { Warn "Kept, check it: account $($u.Name) is not in the README, but $($svcUser[$u.Name]) logs on with it"; continue }
        $act = if ($Auto) { if (CanDestroy "delete unauthorized user $($u.Name)") { 'd' } else { '' } } else { Read-Host "  Unauthorized user '$($u.Name)' - [d]elete / dis[a]ble / Enter = skip" }
        switch -Regex ($act) {
            '^d' { Remove-LocalUser -Name $u.Name; Ok "Removed unauthorized user $($u.Name)"; $removed += $u.Name }
            '^a' { Disable-LocalUser -Name $u.Name; Ok "Disabled unauthorized user $($u.Name)" }
        }
    }
    Remove-SignInHiddenEntries $removed @(Get-LocalUser | ForEach-Object { $_.Name })

    Head 'Missing users'
    $pw = $null
    foreach ($n in $all) {
        if (Get-LocalUser -Name $n -ErrorAction SilentlyContinue) { continue }
        if (Ask "User '$n' is in the README but missing - create?" $true) {
            if (-not $pw) { $pw = Get-NewPassword }
            New-LocalUser -Name $n -Password $pw | Out-Null
            net localgroup "$UsersGrp" "$n" /add | Out-Null
            Ok "Created user account $n"
        }
    }

    Head 'Administrators group'
    $runAs = Get-NeededAccounts -AnyDomain   # also CORP\svc-db on a member of a domain
    foreach ($m in Get-GroupMembers $AdminGrp) { if ($runAs[$m] -and -not $svcUser[$m] -and $m -notin $all) { Warn "Kept, check it: administrator $m is not in the README, but $($runAs[$m]) logs on with it" } }
    Sync-Group $AdminGrp @($admins + $env:USERNAME) @(@($builtin | Where-Object { $_.SID.Value -match '-500$' } | ForEach-Object { $_.Name }) + 'Domain Admins' + @($runAs.Keys | Where-Object { $_ -notin $all }))

    Head 'Guests group (should only contain Guest)'
    $guest = ($builtin | Where-Object { $_.SID.Value -match '-501$' }).Name
    Sync-Group (Get-LocalGroup -SID 'S-1-5-32-546').Name @($guest)

    Head 'Account settings'
    if (Ask 'Set a secure password + fix flags (expires, required, can change) on all authorized users except you?' ($Cfg.ResetPasswords -ne $false)) {
        if (-not $pw) { $pw = Get-NewPassword }
        foreach ($n in $all | Where-Object { $_ -ne $env:USERNAME }) {
            if (-not (Get-LocalUser -Name $n -ErrorAction SilentlyContinue)) { continue }
            # KeepPasswords: the README gave these passwords (admins who must keep working) - fix the flags, keep the password.
            $rotate = $n -in @($Cfg.RotateServicePasswords)   # README: this account's password is weak - change it there too
            if ($svcUser[$n] -and $n -notin @($Cfg.KeepPasswords) -and -not $rotate) {   # the service or task holds the old password and would not start again
                Warn "Password of $n not changed: $($svcUser[$n]) logs on with it. Set a new one on the account AND there by hand (or RotateServicePasswords)."; continue
            }
            if ($n -in @($Cfg.KeepPasswords) -and -not $rotate) { Set-LocalUser -Name $n -PasswordNeverExpires $false -UserMayChangePassword $true }
            elseif (Test-PasswordSetByRun $n (Get-LocalUser -Name $n).PasswordLastSet) {
                Set-LocalUser -Name $n -PasswordNeverExpires $false -UserMayChangePassword $true; Say "  [=] Password of $n was set by an earlier run: kept" DarkGray
            } else {
                Set-LocalUser -Name $n -Password $pw -PasswordNeverExpires $false -UserMayChangePassword $true; Set-PasswordMark $n (Get-LocalUser -Name $n).PasswordLastSet
                if ($rotate) { $what = @(Set-RunAsPassword $n ([Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw)))); if ($what) { Ok "New password of $n given to $($what -join ', ')" } }
            }
            net user "$n" /passwordreq:yes | Out-Null
            Ok "Secured account $n$(if ($n -in @($Cfg.KeepPasswords) -and -not $rotate) { ' (README password kept)' })"
        }
    }
    foreach ($n in @($Cfg.ChangeAtLogon)) {   # README: "make sure X has to choose a new password at next logon"
        net user "$n" /logonpasswordchg:yes | Out-Null
        if ($LASTEXITCODE -eq 0) { Set-PasswordMustChangeMark $n; Ok "$n must change password at next logon (README)" } else { Warn "$n : could not tick 'must change password at next logon'" }
    }
    if (Ask "Tick 'User must change password at next logon' for all authorized users except you?") {
        foreach ($n in $all | Where-Object { $_ -ne $env:USERNAME }) {
            if (-not (Get-LocalUser -Name $n -ErrorAction SilentlyContinue)) { continue }
            net user "$n" /logonpasswordchg:yes | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "$n must change password at next logon" } else { Warn "$n : could not set (password never expires?)" }
        }
    }
    foreach ($n in $all) {
        $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
        if ($u -and -not $u.Enabled -and (Ask "Authorized user '$n' is disabled - enable?" $true)) { Enable-LocalUser $n; Ok "Enabled $n" }
        if ($u.AccountExpires -and $u.AccountExpires -lt (Get-Date) -and (Ask "Authorized user '$n' expired on $($u.AccountExpires.ToString('yyyy-MM-dd')) - clear the date?" $true)) { Set-LocalUser -Name $n -AccountNeverExpires; Ok "Cleared the expiry date of $n ($($u.AccountExpires.ToString('yyyy-MM-dd')))" }
        if ($u -and (Test-LockedOut $n) -and (Ask "Authorized user '$n' is locked out - unlock?" $true)) { net user "$n" /active:yes | Out-Null; if (-not (Test-LockedOut $n)) { Ok "Unlocked $n" } else { Warn "Could not unlock $n - lusrmgr.msc > $n > untick 'Account is locked out'" } }
    }
    foreach ($b in $builtin) {
        if ($Cfg.KeepGuest -and $b.SID.Value -match '-501$') {
            if (-not $b.Enabled) { Enable-LocalUser $b.Name; Ok "Enabled built-in account $($b.Name) (README: guest stays enabled)" } else { Say "  [=] Guest stays enabled (README)" DarkGreen }
            continue
        }
        # the README lists the built-in Administrator as an authorized administrator: it stays enabled
        if ($b.SID.Value -match '-500$' -and $b.Name -in @($admins)) { Say "  [=] Built-in $($b.Name) stays enabled (README lists it as an administrator)" DarkGreen; continue }
        if ($b.Enabled -and $b.Name -ne $env:USERNAME) { Disable-LocalUser $b.Name; Ok "Disabled built-in account $($b.Name)" }
    }
    # Your own account is never changed automatically (an expired password at the next logon would lock the team out).
    $meUser = Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue
    if ($meUser -and -not $meUser.PasswordExpires) { Warn "Your own account '$env:USERNAME' has 'Password never expires' ticked. Untick it by hand in lusrmgr.msc once you know its password." }
}

# ==============================================================================
# 2. Groups
# ==============================================================================
function Edit-Groups {
    if ($IsDC) { Warn 'Domain controller: edit groups in dsa.msc.'; return }
    Get-LocalGroup | ForEach-Object {
        $m = Get-GroupMembers $_.Name
        if ($m) { Say ("  {0,-34} {1}" -f $_.Name, ($m -join ', ')) }
    }
    while ($g = Read-Host "`n  Group to edit (e.g. Remote Desktop Users, Enter = back)") {
        if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) {
            if (Ask "Group '$g' does not exist - create?") { New-LocalGroup -Name $g | Out-Null; Ok "Created group $g" } else { continue }
        }
        Info "Now: $((Get-GroupMembers $g) -join ', ')"
        Sync-Group $g (Read-List "Exact members the README wants in '$g'")
    }
}

# ==============================================================================
# 3. Password + lockout policy
# ==============================================================================
function Set-PasswordPolicy {
    # A domain controller takes its password and lockout policy from the domain, not from the local template.
    if ($IsDC) { if (Get-Command Set-DomainPasswordPolicy -ErrorAction SilentlyContinue) { Set-DomainPasswordPolicy } else { Warn 'DC: set the password policy in gpmc.msc > Default Domain Policy.' } }
    $p = @{
        MinimumPasswordAge    = 1;  MaximumPasswordAge = 60; MinimumPasswordLength = 14
        PasswordComplexity    = 1;  PasswordHistorySize = 24; ClearTextPassword = 0
        LockoutBadCount       = 5;  LockoutDuration = 30; ResetLockoutCount = 30
        EnableGuestAccount    = 0;  LSAAnonymousNameLookup = 0; ForceLogoffWhenHourExpire = 1
    }
    # Don't lock yourself out if you ARE the built-in Administrator.
    # Nor when the README lists the built-in Administrator (by its current name) as an authorized administrator.
    $builtinAdmin = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { "$($_.SID)" -match '-500$' } | ForEach-Object Name)
    if (-not $builtinAdmin) { $builtinAdmin = @('Administrator') }
    $readmeAdmin = @($Cfg.Admins | Where-Object { $_ -in $builtinAdmin })
    if ($me.Identity.User.Value -notmatch '-500$' -and -not $readmeAdmin) { $p.EnableAdminAccount = 0 }
    if ($Cfg.KeepGuest) { $p.EnableGuestAccount = 1 }   # README: the guest account must stay enabled
    # Config PasswordPolicy overrides single values (README asks for e.g. a 10-character minimum or a 90-day maximum age).
    $pp = $Cfg.PasswordPolicy
    if ($pp -is [hashtable]) {
        foreach ($k in @($pp.Keys)) {
            if ($p.ContainsKey($k) -or $k -eq 'EnableAdminAccount') {
                try { $p[$k] = [int]$pp[$k]; Info "PasswordPolicy: $k = $($pp[$k]) (config)" } catch { Warn "config: PasswordPolicy '$k' = '$($pp[$k])' is not a number - $(if ($p.ContainsKey($k)) { "$($p[$k]) is used" } else { 'left as it is' })" }
            }
            else { Warn "config: PasswordPolicy '$k' is not a known setting ($(($p.Keys | Sort-Object) -join ', '))" }
        }
    }
    Set-SecPolicy $p
    net accounts | Write-Host
}

# ==============================================================================
# 16. User rights assignment
# ==============================================================================
# ",*S-1-5-21-..." for each account that a scheduled task the config keeps logs on with: without "Log on as a batch job" the task
# never starts. Administrators have the right anyway.
function Get-TaskLogonSids {
    $adm = if ($IsDC) { @(try { Get-ADGroupMember 'S-1-5-32-544' -Recursive -ErrorAction Stop | ForEach-Object SamAccountName } catch { }) } else { @(Get-GroupMembers $AdminGrp) }
    $done = @{}
    (@(Get-KeptLogonTasks | Sort-Object { "$($_.Principal.UserId)" } | ForEach-Object {
        $u = "$($_.Principal.UserId)"; $n = $u -replace '^.*\\' -replace '@.*$'; if (-not $n -or $n -in $adm) { return }
        $sid = if (-not $IsDC -and $u -match "^((\.|$([regex]::Escape($env:COMPUTERNAME)))\\)?[^\\@]+$") { "$((Get-LocalUser -Name $n -ErrorAction SilentlyContinue).SID.Value)" }
        if (-not $sid) { $sid = try { ([Security.Principal.NTAccount]$u).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }
        if (-not $sid) { Warn "$u may not be able to log on as a batch job, which the required task $($_.TaskPath)$($_.TaskName) needs: the account was not found (secpol.msc > User Rights Assignment)" }
        elseif (-not $done[$sid]) { $done[$sid] = $true; Warn "$n may log on as a batch job: the required task $($_.TaskPath)$($_.TaskName) runs with it"; ",*$sid" } }) -join '')
}
function Set-UserRights {
    # On a domain controller the Default Domain Controllers Policy owns user rights and puts its own back at every refresh.
    if ($IsDC) { if (Get-Command Set-DcUserRights -ErrorAction SilentlyContinue) { Set-DcUserRights } else { Warn 'Domain controller: set these in gpmc.msc (Default Domain Controllers Policy) instead.' }; return }
    $A = '*S-1-5-32-544'; $U = '*S-1-5-32-545'; $G = '*S-1-5-32-546'; $RDU = '*S-1-5-32-555'
    $LS = '*S-1-5-19'; $NS = '*S-1-5-20'; $SVC = '*S-1-5-6'; $DWM = '*S-1-5-90-0'
    $WDI = '*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420'
    $r = @{
        SeTrustedCredManAccessPrivilege = '';           SeNetworkLogonRight = "$A,$U"
        SeTcbPrivilege = '';                            SeIncreaseQuotaPrivilege = "$A,$LS,$NS"
        SeInteractiveLogonRight = "$A,$U";              SeRemoteInteractiveLogonRight = "$A,$RDU"
        SeBackupPrivilege = $A;                         SeSystemtimePrivilege = "$A,$LS"
        SeTimeZonePrivilege = "$A,$LS,$U";              SeCreatePagefilePrivilege = $A
        SeCreateTokenPrivilege = '';                    SeCreateGlobalPrivilege = "$A,$LS,$NS,$SVC"
        SeCreatePermanentPrivilege = '';                SeCreateSymbolicLinkPrivilege = $A
        SeDebugPrivilege = $A;                          SeDenyNetworkLogonRight = $G
        SeDenyBatchLogonRight = $G;                     SeDenyServiceLogonRight = $G
        SeDenyInteractiveLogonRight = $G;               SeDenyRemoteInteractiveLogonRight = $G
        SeEnableDelegationPrivilege = '';               SeRemoteShutdownPrivilege = $A
        SeAuditPrivilege = "$LS,$NS";                   SeImpersonatePrivilege = "$A,$LS,$NS,$SVC"
        SeIncreaseBasePriorityPrivilege = "$A,$DWM";    SeLoadDriverPrivilege = $A
        SeLockMemoryPrivilege = '';                     SeBatchLogonRight = $A
        SeSecurityPrivilege = $A;                       SeRelabelPrivilege = ''
        SeSystemEnvironmentPrivilege = $A;              SeManageVolumePrivilege = $A
        SeProfileSingleProcessPrivilege = $A;           SeSystemProfilePrivilege = "$A,$WDI"
        SeAssignPrimaryTokenPrivilege = "$LS,$NS";      SeRestorePrivilege = $A
        SeShutdownPrivilege = "$A,$U";                  SeTakeOwnershipPrivilege = $A
    }
    if ($Cfg.KeepGuest) {   # README: guest stays enabled - it must still be able to log on at this machine (not over the network)
        $r.SeInteractiveLogonRight = "$A,$U,$G"; $r.SeDenyInteractiveLogonRight = ''
    }
    $r.SeBatchLogonRight += Get-TaskLogonSids
    Set-SecPolicy -Section 'Privilege Rights' $r
    Info 'Check secpol.msc > User Rights Assignment. Remote Desktop Users can still RDP; Everyone was removed from network access.'
}

# ==============================================================================
# 4. Security options (registry)
# ==============================================================================
# The SMB server settings a README asks for (config SmbServer): AutoDisconnect in minutes, EncryptData, RejectUnencryptedAccess,
# AuditSmb1Access. Without a README value the idle disconnect is 15 minutes and the other three are on.
# The README's value may come as written there ('65535 minutes', '65,535', '2 hours', '1 day'): hours and days become minutes;
# a unit the toolkit does not know is warned about and its number taken as minutes.
function Get-ReadmeMinutes($Value, [string]$What) { $v = "$Value" -replace '(?<=\d),(?=\d{3}\b)', ''
    if ($v -notmatch '^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)') { return }
    $n = [double]$Matches[1]; $u = $Matches[2].ToLowerInvariant()
    $f = if ($u -in '', 'm', 'min', 'mins', 'minute', 'minutes') { 1 } elseif ($u -in 'h', 'hr', 'hrs', 'hour', 'hours') { 60 } elseif ($u -in 'd', 'day', 'days') { 1440 }
         else { Warn "config $What '$v': unit '$u' not known - taken as minutes"; 1 }
    [int64][Math]::Round($n * $f) }
function Get-SmbReadmeIdle { Get-ReadmeMinutes $(if ($Cfg.SmbServer -is [hashtable]) { $Cfg.SmbServer.AutoDisconnect }) 'SmbServer.AutoDisconnect' }
function Get-SmbIdleMinutes { $m = Get-SmbReadmeIdle; if ($null -ne $m) { $m } else { 15 } }
function Set-ReadmeSmbServer {
    $c = $Cfg.SmbServer; if ($c -isnot [hashtable]) { $c = @{} }
    # The idle disconnect is also a security option: a value in the local security database would come back over the registry.
    if ($null -ne (Get-SmbReadmeIdle)) {
        $m = Get-SmbIdleMinutes
        Set-SecPolicy @{ 'MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\AutoDisconnect' = "4,$m" } 'Registry Values'
        try { Set-SmbServerConfiguration -AutoDisconnectTimeout $m -Force -ErrorAction Stop } catch { Warn "SMB server idle disconnect: $($_.Exception.Message)" }
    }
    # Encryption, refusing unencrypted clients and SMB1 access auditing are on unless the README says otherwise.
    foreach ($k in 'EncryptData', 'RejectUnencryptedAccess', 'AuditSmb1Access') {   # one at a time: an older Windows lacks AuditSmb1Access
        $v = if ($c.ContainsKey($k)) { [bool]$c[$k] } else { $true }
        $p = @{ $k = $v }
        try { Set-SmbServerConfiguration @p -Force -ErrorAction Stop; Ok "SMB server $k = $v$(if ($c.ContainsKey($k)) { ' (README)' })" } catch { Warn "SMB server $k : $($_.Exception.Message)" }
    }
}
# HTTP.sys: no %u-encoded URLs (an old way past filters), request headers and lines no longer than 16384 bytes and URL segments no
# longer than 260 characters (Windows' defaults; a planted larger limit lets huge requests through, and 0 means the largest value).
# A README value in HttpSysLimits (MaxFieldLength, MaxRequestBytes, UrlSegmentMaxLength) may raise them.
function Set-HttpSysLimits {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'; $c = if ($Cfg.HttpSysLimits -is [hashtable]) { $Cfg.HttpSysLimits } else { @{} }
    Set-Reg $p PercentUAllowed 0 'HTTP.sys refuses %u-encoded URLs'
    $def = @{ MaxFieldLength = 16384; MaxRequestBytes = 16384; UrlSegmentMaxLength = 260 }
    foreach ($n in 'MaxFieldLength', 'MaxRequestBytes', 'UrlSegmentMaxLength') {
        $max = if ("$($c[$n])" -match '^\d+$' -and [int64]$c[$n] -gt 0) { [int64]$c[$n] } else { $def[$n] }
        $have = (Get-ItemProperty $p -Name $n -ErrorAction SilentlyContinue).$n
        $v = if ("$have" -match '^\d+$' -and [int64]$have -gt 0 -and [int64]$have -le $max) { [int64]$have } else { $max }
        Set-Reg $p $n $v "HTTP.sys $n = $v (at most $max$(if ($c.ContainsKey($n)) { ', README' }))" }
}
function Set-SecurityOptions {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $srv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $wks = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $exp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $wl  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    @(
        @($lsa, 'LimitBlankPasswordUse', 1, 'Limit local use of blank passwords to console only'),
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI', 'EnumerateAdministrators', 0, 'Enumerate administrator accounts on elevation: disabled'),
        @($lsa, 'RestrictAnonymousSAM', 1, 'Do not allow anonymous enumeration of SAM accounts'),
        @($lsa, 'RestrictAnonymous', 1, 'Do not allow anonymous enumeration of SAM accounts and shares'),
        @($lsa, 'EveryoneIncludesAnonymous', 0, 'Everyone permissions do not apply to anonymous'),
        @($lsa, 'TurnOffAnonymousBlock', 0, 'Anonymous users cannot translate account names and SIDs (registry side of LSAAnonymousNameLookup)'),
        @($lsa, 'NoLMHash', 1, 'Do not store LAN Manager hash'),
        @($lsa, 'LmCompatibilityLevel', 5, 'NTLMv2 only, refuse LM & NTLM'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 0, 'LLMNR (multicast name resolution) off'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 1, 'Point and Print: only administrators install printer drivers'),
        @($lsa, 'SCENoApplyLegacyAuditPolicy', 1, 'Audit subcategory settings override categories'),
        @($lsa, 'RunAsPPL', 1, 'LSA protection'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 0, 'WDigest plaintext creds off'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager', 'SafeDllSearchMode', 1, 'Safe DLL search mode on'),
        @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'RequireSignedAppInit_DLLs', 1, 'Only signed AppInit DLLs may load'),
        @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'LoadAppInit_DLLs', 0, 'AppInit DLL loading off (the Windows default)'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, 'PowerShell script block logging on'),
        @("$sys\Audit", 'ProcessCreationIncludeCmdLine_Enabled', 1, 'Process creation events include the command line'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel', 'DisableExceptionChainValidation', 0, 'SEHOP (exception chain validation) on'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Print', 'RpcAuthnLevelPrivacyEnabled', 1, 'Print spooler requires RPC packet privacy'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'NoWarningNoElevationOnInstall', 0, 'Point and Print: warn and elevate when installing drivers'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'UpdatePromptSettings', 0, 'Point and Print: warn and elevate when updating drivers'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'AllowDefaultCredentials', 0, 'CredSSP: do not hand default credentials to remote servers'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'AllowSavedCredentialsWhenNTLMOnly', 0, 'CredSSP: do not hand saved credentials to servers that only offer NTLM'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'AllowFreshCredentialsWhenNTLMOnly', 0, 'CredSSP: do not hand typed credentials to servers that only offer NTLM'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoHeapTerminationOnCorruption', 0, 'File Explorer ends on heap corruption (policy)'),
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'ScanWithAntiVirus', 3, 'Attachments are scanned by the antivirus before they open'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI', 'EnumerateAdministrators', 0, 'Elevation prompt does not list administrator accounts (policy)'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'DisableIPSourceRouting', 2, 'IPv4 source routing off'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'DisableIPSourceRouting', 2, 'IPv6 source routing off'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'EnableICMPRedirect', 0, 'ICMP redirects ignored'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NoNameReleaseOnDemand', 1, 'NetBIOS name release protection'),
        # WinRM (policy): no Basic auth, no unencrypted traffic, no stored RunAs credentials. Kerberos/Negotiate keep working,
        # so this is safe when the README needs WinRM.
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowBasic', 0, 'WinRM service: Basic authentication off'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowUnencryptedTraffic', 0, 'WinRM service: unencrypted traffic off'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'DisableRunAs', 1, 'WinRM service: plug-ins may not store RunAs credentials'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowBasic', 0, 'WinRM client: Basic authentication off'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowUnencryptedTraffic', 0, 'WinRM client: unencrypted traffic off'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowDigest', 0, 'WinRM client: Digest authentication off'),
        @($srv, 'RestrictNullSessAccess', 1, 'Restrict anonymous access to pipes/shares'),
        @($srv, 'RequireSecuritySignature', 1, 'SMB server: always sign'),
        @($srv, 'EnableSecuritySignature', 1, 'SMB server: sign if client agrees'),
        @($srv, 'SMB1', 0, 'SMBv1 server off'),
        @($wks, 'RequireSecuritySignature', 1, 'SMB client: always sign'),
        @($wks, 'EnablePlainTextPassword', 0, 'No unencrypted passwords to SMB servers'),
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Folder\Hidden\SHOWALL', 'CheckedValue', 1, 'File Explorer can show hidden files again (SHOWALL)'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security', 'RestrictGuestAccess', 1, 'Guests cannot read the Security log'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System', 'RestrictGuestAccess', 1, 'Guests cannot read the System log'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application', 'RestrictGuestAccess', 1, 'Guests cannot read the Application log'),
        @($wks, 'AllowInsecureGuestAuth', 0, 'SMB client: insecure guest logons blocked'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation', 'AllowInsecureGuestAuth', 0, 'SMB client policy: insecure guest logons blocked'),
        @($sys, 'EnableLUA', 1, 'UAC on'),
        @($sys, 'ConsentPromptBehaviorAdmin', 2, 'UAC: prompt admins on secure desktop'),
        @($sys, 'ConsentPromptBehaviorUser', 0, 'UAC: auto-deny elevation for standard users'),
        @($sys, 'PromptOnSecureDesktop', 1, 'UAC: secure desktop'),
        @($sys, 'EnableInstallerDetection', 1, 'UAC: detect installers'),
        @($sys, 'FilterAdministratorToken', 1, 'UAC: admin approval mode for built-in Administrator'),
        @($sys, 'LocalAccountTokenFilterPolicy', 0, 'Remote UAC filtering on'),
        @($sys, 'DontDisplayLastUserName', 1, 'Do not display last signed-in user'),
        @($sys, 'DisableCAD', 0, 'Require CTRL+ALT+DEL'),
        @($sys, 'InactivityTimeoutSecs', 900, 'Machine inactivity limit 15 min'),
        @($exp, 'NoDriveTypeAutoRun', 255, 'AutoPlay off on all drives'),
        @($exp, 'NoAutorun', 1, 'AutoRun off'),
        @($wl, 'AutoAdminLogon', '0', 'Automatic logon off', 'String'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, 'AlwaysInstallElevated off (HKLM)'),
        @('HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, 'AlwaysInstallElevated off (HKCU)'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableSmartScreen', 1, 'SmartScreen on'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'ShellSmartScreenLevel', 'Warn', 'SmartScreen level: Warn', 'String'),
        # --- Accounts / Devices / Interactive logon
        @($sys, 'NoConnectedUser', 3, "Block Microsoft accounts (can't add or log on)"),
        @($wl, 'AllocateCDRoms', '1', 'CD-ROM access restricted to locally logged-on user', 'String'),
        @($wl, 'AllocateFloppies', '1', 'Floppy access restricted to locally logged-on user', 'String'),
        @($wl, 'AllocateDASD', '2', 'Format/eject removable media: Administrators and Interactive Users', 'String'),
        @($sys, 'UndockWithoutLogon', 0, 'Allow undock without logon: disabled'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers', 'AddPrinterDrivers', 1, 'Prevent users from installing printer drivers'),
        @($sys, 'DontDisplayLockedUserId', 3, 'Locked session: do not display user information'),
        @($wl, 'CachedLogonsCount', '4', 'Cached logons: 4', 'String'),
        @($wl, 'PasswordExpiryWarning', 14, 'Prompt to change password 14 days before expiry'),
        @($wl, 'ForceUnlockLogon', 0, 'Require DC authentication to unlock: disabled'),
        @($sys, 'ScForceOption', 0, 'Require smart card: disabled'),
        @($wl, 'ScRemoveOption', '1', 'Smart card removal: lock workstation', 'String'),
        @($sys, 'ShutdownWithoutLogon', 0, 'Shut down without logon: disabled'),
        @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device', 'DevicePasswordLessBuildVersion', 0, 'netplwiz: users must enter a user name and password'),
        # --- Audit
        @($lsa, 'AuditBaseObjects', 0, 'Audit access of global system objects: disabled'),
        # --- Domain member (secure channel)
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'RequireSignOrSeal', 1, 'Secure channel: encrypt or sign (always)'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'SealSecureChannel', 1, 'Secure channel: encrypt when possible'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'SignSecureChannel', 1, 'Secure channel: sign when possible'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'DisablePasswordChange', 0, 'Machine account password changes: allowed'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'MaximumPasswordAge', 30, 'Machine account password age: 30 days'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'RequireStrongKey', 1, 'Require strong session key'),
        # --- Microsoft network client / server
        @($wks, 'EnableSecuritySignature', 1, 'SMB client: sign if server agrees'),
        @($srv, 'AutoDisconnect', $(Get-SmbIdleMinutes), "SMB server idle disconnect: $(Get-SmbIdleMinutes) min"),
        @($srv, 'EnableForcedLogOff', 1, 'SMB server: disconnect when logon hours expire'),
        @($srv, 'SmbServerNameHardeningLevel', 1, 'SMB server SPN validation: accept if provided by client'),
        # --- Network access
        @($lsa, 'DisableDomainCreds', 1, 'Do not store passwords/credentials for network authentication'),
        @($srv, 'NullSessionPipes', [string[]]@(), 'Anonymous named pipes: none', 'MultiString'),
        @($srv, 'NullSessionShares', [string[]]@(), 'Anonymous shares: none', 'MultiString'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths', 'Machine', [string[]]@(), 'Remotely accessible registry paths: none', 'MultiString'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths', 'Machine', [string[]]@(), 'Remotely accessible registry paths and sub-paths: none', 'MultiString'),
        @($lsa, 'ForceGuest', 0, 'Sharing model: Classic'),
        # --- Network security
        @($lsa, 'UseMachineId', 1, 'LocalSystem uses computer identity for NTLM'),
        @("$lsa\MSV1_0", 'allownullsessionfallback', 0, 'LocalSystem NULL session fallback: disabled'),
        @("$lsa\pku2u", 'AllowOnlineID', 0, 'PKU2U online identities: disabled'),
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters', 'SupportedEncryptionTypes', 2147483640, 'Kerberos: AES128, AES256 and future types only (no DES, no RC4)'),
        @('HKLM:\SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientIntegrity', 1, 'LDAP client signing: negotiate'),
        @("$lsa\MSV1_0", 'NTLMMinClientSec', 537395200, 'NTLM SSP clients: require NTLMv2 + 128-bit'),
        @("$lsa\MSV1_0", 'NTLMMinServerSec', 537395200, 'NTLM SSP servers: require NTLMv2 + 128-bit'),
        # --- Recovery console / shutdown / system
        @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole', 'SecurityLevel', 0, 'Recovery console auto admin logon: disabled'),
        @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole', 'SetCommand', 0, 'Recovery console floppy/all drives: disabled'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'ClearPageFileAtShutdown', 0, 'Clear pagefile at shutdown: disabled'),
        @("$lsa\FIPSAlgorithmPolicy", 'Enabled', 0, 'FIPS algorithms: disabled'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel', 'ObCaseInsensitive', 1, 'Case insensitivity for non-Windows subsystems'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager', 'ProtectionMode', 1, 'Strengthen default permissions of system objects'),
        @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\SubSystems', 'Optional', [string[]]@(), 'Optional subsystems: none', 'MultiString'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers', 'AuthenticodeEnabled', 0, 'Certificate rules for SRP: disabled'),
        # --- UAC (rest)
        @($sys, 'EnableUIADesktopToggle', 0, 'UAC: UIAccess apps cannot skip secure desktop'),
        @($sys, 'ValidateAdminCodeSignatures', 0, 'UAC: only elevate signed executables: disabled'),
        @($sys, 'EnableSecureUIAPaths', 1, 'UAC: UIAccess only from secure locations'),
        @($sys, 'EnableVirtualization', 1, 'UAC: virtualize file/registry write failures'),
        # --- Misc checklist items
        @('HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config', 'AutoConnectAllowedOEM', 0, 'Wi-Fi Sense: no auto-connect to suggested hotspots'),
        @('HKLM:\SOFTWARE\Microsoft\DirectplayNATHelp\DPNHUPnP', 'UPnPMode', 2, 'UPnP port 1900 disabled (UPnPMode=2)'),
        @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'DefaultPopupsSetting', 2, 'Chrome pop-up blocker on'),
        @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'SafeBrowsingProtectionLevel', 1, 'Chrome Safe Browsing on'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'DefaultPopupsSetting', 2, 'Edge pop-up blocker on'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'SmartScreenEnabled', 1, 'Edge SmartScreen on'),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'PasswordManagerEnabled', 0, 'Edge does not save passwords'),
        @('HKLM:\SOFTWARE\Policies\Mozilla\Firefox\PopupBlocking', 'Default', 1, 'Firefox pop-up blocker on')
    ) | ForEach-Object { Set-Reg @_ }

    $al = Get-ItemProperty $wl -ErrorAction SilentlyContinue
    if ($al.DefaultPassword -and (CanDestroy 'remove the stored autologon password (Winlogon\DefaultPassword)')) {   # it may be the only copy of the password
        Warn "Autologon is off now: sign in as '$($al.DefaultUserName)' with the password '$($al.DefaultPassword)' (it was stored in Winlogon\DefaultPassword)"
        Remove-ItemProperty $wl -Name DefaultPassword; Ok 'Removed plaintext autologon password (Winlogon\DefaultPassword)'
    }
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
    Set-ReadmeSmbServer
    # IP forwarding between adapters: off, unless the README needs this machine to route (Routing and Remote Access).
    if (-not (@($Cfg.CriticalServices) -match '(?i)^(RemoteAccess|RRAS|routing)')) {
        Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' IPEnableRouter 0 'IP forwarding between network adapters off'
    }
    # Only administrators may list local accounts and groups over the network. A set value can be planted wide open
    # (O:BAG:BAD:(A;;RC;;;WD) lets Everyone in), so it is written whatever it holds. A DC does not use it.
    if (-not $IsDC) { Set-Reg $lsa RestrictRemoteSAM 'O:BAG:BAD:(A;;RC;;;BA)' 'Remote SAM calls: administrators only' String }
    Set-SchannelProtocols         # SSL 2.0 / 3.0 and TLS 1.0 / 1.1 off on the server side, unless the README keeps one (KeepProtocols)
    Disable-WeakSchannelCiphers   # RC4, DES and NULL ciphers off (SCHANNEL; TLS 1.2 and 1.3 use AES)
    # HTTP.sys (IIS, WinRM, WebDAV) does not name the web server software in its Server header.
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' DisableServerHeader 2 'HTTP.sys sends no Server header'
    # HTTP.sys passes control and other restricted characters in URLs on to the sites only when this is set (0 is Windows' default).
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' AllowRestrictedChars 0 'HTTP.sys refuses URLs with restricted characters'
    Set-HttpSysLimits

    # Screen saver: 10 min + password on resume, for every loaded user profile.
    Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
        $k = "Registry::$($_.Name)\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
        if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
        @{ ScreenSaveActive = '1'; ScreenSaverIsSecure = '1'; ScreenSaveTimeOut = '600' }.GetEnumerator() |
            ForEach-Object { New-ItemProperty $k -Name $_.Key -Value $_.Value -PropertyType String -Force | Out-Null }
    }
    Ok 'Screen saver: 10 min, show logon screen on resume (logged-in users)'

    if (Ask 'Disable OneDrive (only if the README does not need it)?' ($Cfg.DisableOneDrive -ne $false)) {
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' DisableFileSyncNGSC 1 'OneDrive disabled'
        Get-ChildItem Registry::HKEY_USERS | ForEach-Object {
            Remove-ItemProperty "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" -Name OneDrive -ErrorAction SilentlyContinue }
        Ok 'OneDrive removed from startup'
    }
    if (Ask 'Disable SMB compression (ONLY if the README mentions it)?') {
        Set-Reg $srv DisableCompression 1 'SMB compression disabled'
    }
    Head 'CIS baseline: remaining values'
    Set-BaselineOptions
    # Local Group Policy files (computer and user) re-apply what they hold at every refresh and would undo the settings above.
    Sync-PolFiles
    foreach ($pol in @((Get-PolFiles).Values)) { [void](Remove-BadPolEntries 'Security' $pol) }
    Info 'Some options apply after reboot / re-login.'
    if ($IsDC -and (Get-Command Set-DcSecurity -ErrorAction SilentlyContinue)) { Head 'Domain controller security options'; Set-DcSecurity }
}

# Settings from the CIS benchmarks for Windows 11 and Windows Server 2022 that the table in Set-SecurityOptions does not
# hold. Path, name, value, label, type. Left out on purpose: values that cut off something a README may need (IPv6 off,
# camera off, Store off), hold updates back, need a TPM or a virtual-machine host, or stop winget.
# WinRM, printing and domain controllers get fewer: see the conditions. Config BaselineSkip = @('Name', ...) leaves single
# values out, Baseline = $false all of them.
function Get-BaselineOptions([bool]$Dc, [bool]$WinRmNeeded, [bool]$PrintNeeded, [bool]$Client) {
    $pw = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'; $pn = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT'
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; $exp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    $ccs = 'HKLM:\SYSTEM\CurrentControlSet'
    # --- sign-in screen
    , @("$pw\Personalization", 'NoLockScreenCamera', 1, 'Lock screen: no camera')
    , @("$pw\Personalization", 'NoLockScreenSlideshow', 1, 'Lock screen: no slide show')
    , @("$pw\System", 'DontDisplayNetworkSelectionUI', 1, 'Sign-in screen: network choice hidden')
    , @("$pw\System", 'DontEnumerateConnectedUsers', 1, 'Sign-in screen: connected users not listed')
    , @("$pw\System", 'EnumerateLocalUsers', 0, 'Sign-in screen: local users not listed on domain computers')
    , @("$pw\System", 'BlockUserFromShowingAccountDetailsOnSignin', 1, 'Sign-in screen: no account details')
    , @("$pw\System", 'DisableLockScreenAppNotifications', 1, 'Lock screen: no app notifications')
    , @("$pw\System", 'BlockDomainPicturePassword', 1, 'Picture passwords off')
    , @("$pw\System", 'AllowDomainPINLogon', 0, 'Convenience PIN sign-in off')
    , @("$pw\CredUI", 'DisablePasswordReveal', 1, 'Password boxes have no reveal button')
    , @($sys, 'DisableAutomaticRestartSignOn', 1, 'No automatic sign-in after a restart by Windows')
    , @($sys, 'EnableMPR', 0, 'Passwords are not handed to network providers (MPR notifications off)')
    , @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'ScreenSaverGracePeriod', '5', 'Screen saver asks for the password after at most 5 seconds', 'String')
    # --- credentials and remote calls
    , @("$sys\CredSSP\Parameters", 'AllowEncryptionOracle', 0, 'CredSSP: only patched clients and servers (Encryption Oracle Remediation)')
    , @("$pw\CredentialsDelegation", 'AllowProtectedCreds', 1, 'Remote host can take non-exportable credentials (Restricted Admin / Remote Credential Guard)')
    , @("$pw\System", 'AllowCustomSSPsAPs', 0, 'LSASS loads no custom security packages')
    # --- signed files: Authenticode checks the padding of the signature too, in 64-bit and 32-bit programs (WinVerifyTrust, CVE-2013-3900)
    , @('HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, 'Signatures with extra data after them are refused (Wintrust, 64-bit)')
    , @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, 'Signatures with extra data after them are refused (Wintrust, 32-bit)')
    , @("$ccs\Control\Lsa", 'CrashOnAuditFail', 0, 'Audit: do not shut down when the log is full')
    , @("$ccs\Control\SAM", 'RelaxMinimumPasswordLengthLimits', 1, 'Minimum password lengths above 14 allowed')
    , @("$ccs\Control\Lsa\MSV1_0", 'AuditReceivingNTLMTraffic', 2, 'NTLM: incoming sign-ins are audited')
    , @("$ccs\Control\Lsa\MSV1_0", 'RestrictSendingNTLMTraffic', 1, 'NTLM: outgoing sign-ins are audited')
    if ($Dc) { , @("$ccs\Services\Netlogon\Parameters", 'AuditNTLMInDomain', 7, 'NTLM: domain sign-ins are audited') }
    else {   # a domain controller must answer unauthenticated RPC callers
        , @("$pn\Rpc", 'RestrictRemoteClients', 1, 'RPC: unauthenticated remote callers refused')
        , @("$pn\Rpc", 'EnableAuthEpResolution', 1, 'RPC: clients authenticate to the endpoint mapper')
    }
    , @("$pw\NetworkProvider\HardenedPaths", '\\*\NETLOGON', 'RequireMutualAuthentication=1, RequireIntegrity=1', 'Hardened path: NETLOGON shares', 'String')
    , @("$pw\NetworkProvider\HardenedPaths", '\\*\SYSVOL', 'RequireMutualAuthentication=1, RequireIntegrity=1', 'Hardened path: SYSVOL shares', 'String')
    # --- installing, AutoPlay, start of drivers
    , @("$pw\Installer", 'EnableUserControl', 0, 'Windows Installer: users cannot change install options')
    , @("$pw\Installer", 'SafeForScripting', 0, 'Windows Installer: scripts from the web always ask')
    , @("$pw\Explorer", 'NoAutoplayfornonVolume', 1, 'AutoPlay off for phones and cameras')
    , @("$exp", 'PreXPSP2ShellProtocolBehavior', 0, 'Shell protocol runs in protected mode')
    , @("$ccs\Policies\EarlyLaunch", 'DriverLoadPolicy', 3, 'Early launch: known bad boot drivers are not loaded')
    # --- network
    , @("$ccs\Services\Tcpip\Parameters", 'PerformRouterDiscovery', 0, 'IRDP router discovery off')
    , @("$ccs\Services\Tcpip\Parameters", 'KeepAliveTime', 300000, 'TCP keep-alive after 5 minutes')
    , @("$ccs\Services\Tcpip\Parameters", 'TcpMaxDataRetransmissions', 3, 'IPv4: unanswered data sent again at most 3 times')
    , @("$ccs\Services\Tcpip6\Parameters", 'TcpMaxDataRetransmissions', 3, 'IPv6: unanswered data sent again at most 3 times')
    , @("$pn\DNSClient", 'EnableNetbios', 2, 'NetBIOS name resolution off on public networks')
    , @("$pw\LLTD", 'EnableLLTDIO', 0, 'Link-layer topology mapper off')
    , @("$pw\LLTD", 'EnableRspndr', 0, 'Link-layer topology responder off')
    , @("$pw\Network Connections", 'NC_AllowNetBridge_NLA', 0, 'No network bridge')
    , @("$pw\Network Connections", 'NC_ShowSharedAccessUI', 0, 'No Internet Connection Sharing')
    , @("$pw\Network Connections", 'NC_StdDomainUserSetLocation', 1, 'Changing the network location needs an administrator')
    , @("$pw\WcmSvc\GroupPolicy", 'fMinimizeConnections', 3, 'No second connection beside the wired one')
    , @("$pw\WCN\Registrars", 'EnableRegistrars', 0, 'Windows Connect Now off')
    , @("$pw\WCN\UI", 'DisableWcnUi', 1, 'Windows Connect Now wizards off')
    if (-not $WinRmNeeded) {
        , @("$pw\WinRM\Service", 'AllowAutoConfig', 0, 'WinRM: no remote management (README does not need it)')
        , @("$pw\WinRM\Service\WinRS", 'AllowRemoteShellAccess', 0, 'WinRM: no remote shell')
    }
    # --- printing (PrintNightmare)
    , @("$pn\Printers", 'RedirectionGuardPolicy', 1, 'Print spooler: redirection guard on')
    , @("$pn\Printers", 'CopyFilesPolicy', 1, 'Print spooler: queues copy only color profiles')
    if (-not $PrintNeeded) {
        , @("$pn\Printers", 'RegisterSpoolerRemoteRpcEndPoint', 2, 'Print spooler takes no remote connections')
        , @("$pn\Printers", 'DisableWebPnPDownload', 1, 'No printer drivers over HTTP')
        , @("$pn\Printers", 'DisableHTTPPrinting', 1, 'No printing over HTTP')
    }
    # --- what leaves the computer
    , @("$pw\DataCollection", 'AllowTelemetry', 1, 'Diagnostic data: required only')
    , @("$pw\DataCollection", 'DisableOneSettingsDownloads', 1, 'No OneSettings downloads')
    , @("$pw\DataCollection", 'DoNotShowFeedbackNotifications', 1, 'No feedback questions')
    , @("$pw\DataCollection", 'LimitDiagnosticLogCollection', 1, 'Diagnostic logs limited')
    , @("$pw\DataCollection", 'LimitDumpCollection', 1, 'Dump collection limited')
    , @("$pw\PreviewBuilds", 'AllowBuildPreview', 0, 'No preview builds')
    , @("$pw\AdvertisingInfo", 'DisabledByGroupPolicy', 1, 'Advertising ID off')
    , @("$pw\CloudContent", 'DisableConsumerAccountStateContent', 1, 'No consumer account content')
    , @("$pw\CloudContent", 'DisableCloudOptimizedContent', 1, 'No cloud optimized content')
    , @("$pw\CloudContent", 'DisableWindowsConsumerFeatures', 1, 'Windows installs no suggested apps')
    , @("$pw\System", 'UploadUserActivities', 0, 'Activity history is not uploaded')
    , @("$pw\System", 'AllowCrossDeviceClipboard', 0, 'Clipboard is not synced')
    , @('HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows', 'CEIPEnable', 0, 'Customer Experience Improvement Program off')
    , @('HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization', 'AllowInputPersonalization', 0, 'Online speech recognition off')
    , @("$exp", 'AllowOnlineTips', 0, 'No online tips')
    , @("$exp", 'NoWebServices', 1, 'No web publishing wizards')
    , @("$exp", 'NoOnlinePrintsWizard', 1, 'No order-prints wizard')
    , @("$exp", 'NoPublishingWizard', 1, 'No publish-to-web wizard')
    , @('HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds', 'DisableEnclosureDownload', 1, 'RSS feeds download no attachments')
    , @("$pw\Windows Search", 'AllowIndexingEncryptedStoresOrItems', 0, 'Search does not index encrypted files')
    , @("$pw\Windows Search", 'AllowCloudSearch', 0, 'Search: no cloud content')
    , @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace', 'AllowWindowsInkWorkspace', 1, 'Ink Workspace not above the lock screen')
    , @("$ccs\Services\Eventlog\Security", 'WarningLevel', 90, 'Warning when the Security log is 90% full')
    , @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet', 'LocalSettingOverrideSpynetReporting', 0, 'Defender: cloud reporting set by policy')
    , @('HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine', 'EnableFileHashComputation', 1, 'Defender computes file hashes')
    if ($Client) {
        , @("$pw\System", 'NoLocalPasswordResetQuestions', 1, 'No security questions for local accounts')
        , @("$ccs\Services\RasMan\Parameters", 'DisableSavePassword', 1, 'VPN and dial-up passwords are not saved')
        , @("$pw\Windows Search", 'AllowCortanaAboveLock', 0, 'No Cortana above the lock screen')
        , @("$pw\Windows Search", 'AllowSearchToUseLocation', 0, 'Search does not use the location')
        , @("$pw\AppPrivacy", 'LetAppsActivateWithVoiceAboveLock', 2, 'Apps do not listen while the screen is locked')
        , @('HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore', 'AutoDownload', 4, 'Store apps update by themselves')
        , @("$pw\GameDVR", 'AllowGameDVR', 0, 'Game recording off')
        , @('HKLM:\SOFTWARE\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', 0, 'Widgets off')
        foreach ($n in 'ServiceEnabled', 'NotifyMalicious', 'NotifyPasswordReuse', 'NotifyUnsafeApp') { , @("$pw\WTDS\Components", $n, 1, "Enhanced phishing protection: $n") }
    }
}
# The same for each signed-in user (CIS section 19).
$BaselineUser = @(
    @('Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications', 'NoToastApplicationNotificationOnLockScreen', 1),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', 2),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'ScanWithAntiVirus', 3),
    @('Software\Policies\Microsoft\Windows\CloudContent', 'DisableThirdPartySuggestions', 1),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoInplaceSharing', 1),
    @('Software\Policies\Microsoft\WindowsMediaPlayer', 'PreventCodecDownload', 1))
function Set-BaselineOptions {
    if ($Cfg.Baseline -eq $false) { Info 'CIS baseline values not set (config: Baseline = $false)'; return }
    $skip = @($Cfg.BaselineSkip | Where-Object { $_ })
    $print = 'Spooler' -in $GoodServices -or @($Cfg.CriticalServices) -match '(?i)print|spool'
    foreach ($o in Get-BaselineOptions -Dc ([bool]$IsDC) -WinRmNeeded ('WinRM' -in $GoodServices) -PrintNeeded ([bool]$print) -Client ($OS.ProductType -eq 1)) {
        if ($o[1] -in $skip) { Info "Left as it is (config BaselineSkip): $($o[1])"; continue }
        # 0 (security data only) is stricter than 1 on Enterprise and Server
        if ($o[1] -eq 'AllowTelemetry' -and "$((Get-ItemProperty $o[0] -ErrorAction SilentlyContinue).AllowTelemetry)" -eq '0') { continue }
        Set-Reg @o
    }
    # The SMB 1.0 client driver, only where it is installed
    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10') { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' Start 4 'SMBv1 client driver disabled' }
    Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
        foreach ($o in $BaselineUser) { if ($o[1] -notin $skip) { Set-Reg "Registry::$($_.Name)\$($o[0])" $o[1] $o[2] "$($o[1]) = $($o[2]) for $($_.PSChildName)" } }
    }
}

# ==============================================================================
# 5. Firewall, Defender, auditing
# ==============================================================================
# Attack surface reduction rules the CIS benchmark sets to Block. Two rules stay out: "obfuscated scripts" (5beb7efe) can
# stop administration scripts such as this one, and "PSExec and WMI" (d1e49aac) stops remote management.
$AsrRules = [ordered]@{
    '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Office communication app creates child processes'; '3b576869-a4ec-4529-8536-b80a7769e899' = 'Office creates executables'
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'vulnerable signed drivers'; '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Office injects into processes'
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Adobe Reader creates child processes'; '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Win32 API calls from Office macros'
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'credential theft from LSASS'; 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'untrusted programs from USB'
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'executables from mail'; 'd3e037e1-3eb8-44c8-a917-57927947596d' = 'scripts start downloaded programs'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office creates child processes'; 'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'persistence through WMI events'
}
# Defender beyond the main switches: known bad addresses blocked, mail and USB drives scanned, attack surface rules on.
# Config DefenderExtras = $false leaves them.
function Set-DefenderExtras {
    if ($Cfg.DefenderExtras -eq $false) { Info 'Network protection and attack surface rules not set (config: DefenderExtras = $false)'; return }
    try { Set-MpPreference -EnableNetworkProtection Enabled -DisableRemovableDriveScanning $false -DisableEmailScanning $false -ErrorAction Stop; Ok 'Defender: network protection on; USB drives and mail are scanned' }
    catch { Warn "Defender network protection / scan options: $($_.Exception.Message.Trim())" }
    $have = @{}; $p = Get-MpPreference -ErrorAction SilentlyContinue
    $ids = @($p.AttackSurfaceReductionRules_Ids); $act = @($p.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $have["$($ids[$i])".ToLower()] = "$($act[$i])" } }
    $new = @($AsrRules.Keys | Where-Object { $have[$_] -notin '1', 'Enabled' })
    if (-not $new.Count) { Ok "Attack surface reduction: all $($AsrRules.Count) rules block"; return }
    try { Add-MpPreference -AttackSurfaceReductionRules_Ids $new -AttackSurfaceReductionRules_Actions @($new | ForEach-Object { 'Enabled' }) -ErrorAction Stop
        Ok "Attack surface reduction: $($new.Count) rule(s) set to block ($(($new | ForEach-Object { $AsrRules[$_] }) -join '; '))" }
    catch { Warn "Attack surface reduction rules: $($_.Exception.Message.Trim())" }
}
# Whole rule names of Windows' own consumer apps: 'Search' is one, 'Elasticsearch (TCP 9200)' or 'NewsFlow CMS' is not.
$ConsumerRules = '^((Microsoft )?Edge( \(.*)?|Microsoft Edge .*|(Microsoft |Windows )?(Search|Photos|News|Weather|Money|Sports)( \((TCP|UDP|mDNS)[^)]*\))?|MSN( (Money|News|Sports|Weather))?|(Microsoft )?Xbox\b.*|@\{Microsoft\.(Bing|Xbox|MicrosoftEdge|Windows\.(Search|Photos)).*)$'
function Set-Protection {
    sc.exe config MpsSvc start= auto | Out-Null; Start-Service MpsSvc -ErrorAction SilentlyContinue
    Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen True -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384
    Ok 'Firewall protection has been enabled (all profiles)'
    # A policy value wins over the profile settings above.
    foreach ($pr in 'DomainProfile', 'PrivateProfile', 'StandardProfile', 'PublicProfile') {
        $k = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pr"; $v = Get-ItemProperty $k -ErrorAction SilentlyContinue
        foreach ($n in 'EnableFirewall', 'DefaultInboundAction') { if ($null -ne $v.$n -and "$($v.$n)" -ne '1') { Set-Reg $k $n 1 "Firewall policy ($pr): $n = 1 (it was $($v.$n))" } }
    }

    Head 'Inbound firewall rules for consumer apps (Edge, Search, MSN, Photos, Xbox)'
    Select-Items (Get-NetFirewallRule -Direction Inbound -Enabled True | Where-Object { $_.DisplayName -match $ConsumerRules -and -not (Test-Required $_.DisplayName) }) { $_.DisplayName } { $true } |
        ForEach-Object { Disable-NetFirewallRule -Name $_.Name; Ok "Disabled inbound rule $($_.DisplayName)" }

    Head 'Inbound rules left by removed or prohibited programs'
    Remove-StaleFirewallRules

    # Before Defender: a Defender that does not answer must not cost these.
    Head 'Audit policy and exploit protection'
    if ($IsDC -and (Get-Command Set-DcAuditPolicy -ErrorAction SilentlyContinue)) { Set-DcAuditPolicy }   # the DC policy's audit.csv overrides auditpol
    else {
        # A setting of one account's own can leave it out of the auditing whatever the categories say. auditpol lists them by account.
        $peruser = @(auditpol /list /user 2>$null | Where-Object { "$_" -match 'S-1-5-|\\' } | ForEach-Object { "$_".Trim() })
        if ($peruser) { Warn "Accounts with an audit setting of their own (removed): $($peruser -join ', ')"; auditpol /remove /allusers 2>$null | Out-Null }
        auditpol /set /category:* /success:enable /failure:enable | Out-Null; Ok 'Auditing: success + failure for all categories'
    }
    Set-ExploitProtection

    Head 'Microsoft Defender'
    if ($OS.ProductType -ne 1 -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
        # DISM refuses a second caller (0x80010108) while the Windows features window works: retry, and never let it stop this step.
        $f = try { Invoke-WithRetry { Get-WindowsFeature Windows-Defender -ErrorAction Stop } 'Reading the Windows-Defender feature' } catch { Warn "Could not read the Windows-Defender feature: $($_.Exception.Message.Trim())"; $null }
        if ($f -and -not $f.Installed -and (Ask 'Microsoft Defender Antivirus is not installed - install it (needs a restart)?' $true)) {
            Install-WindowsFeature Windows-Defender | Out-Null
            Ok 'Installed Microsoft Defender Antivirus - reboot, then run option 5 again'
        }
    }
    [void](Remove-BadPolEntries 'Defender')
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware, DisableAntiVirus -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -Name DisableRealtimeMonitoring, DisableBehaviorMonitoring, DisableOnAccessProtection, DisableIOAVProtection -ErrorAction SilentlyContinue
    Remove-DefenderPolicyExclusions
    $dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    if ($null -ne (Get-ItemProperty $dp -ErrorAction SilentlyContinue).PUAProtection -and "$((Get-ItemProperty $dp).PUAProtection)" -ne '1') {
        Set-Reg $dp PUAProtection 1 'Defender policy: block potentially unwanted apps' }
    if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
        # Defender answers 0x800106ba while it is busy (its update, or the service starting): a silent failure here left
        # real-time and cloud protection off, so the call is retried and the result read back. With its service off it never answers:
        # start it, and if that fails ask only once.
        $wd = Get-Service WinDefend -ErrorAction SilentlyContinue; $tries = 6
        if ($wd -and $wd.Status -ne 'Running') {
            sc.exe config WinDefend start= auto | Out-Null; Start-Service WinDefend -ErrorAction SilentlyContinue
            if ((Get-Service WinDefend -ErrorAction SilentlyContinue).Status -ne 'Running') { $tries = 1; Warn 'The Defender service (WinDefend) is off and does not start: another antivirus, a policy, or its Start value in the registry (SYSTEM\CurrentControlSet\Services\WinDefend, normally 2). Fix it, restart, run this again.' }
        }
        try {
            Invoke-WithRetry { Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false `
                -DisableScriptScanning $false -PUAProtection Enabled -MAPSReporting Advanced -ErrorAction Stop } 'Switching Defender protection on' $tries 10
        } catch { Warn "Could not switch Defender protection on: $($_.Exception.Message.Trim())" }
        $st = $null; for ($t = 0; $t -lt $tries; $t++) { $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st.RealTimeProtectionEnabled) { break }
            Start-Sleep 10; Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -ErrorAction SilentlyContinue }
        if ($st.RealTimeProtectionEnabled) { Ok 'Defender real-time / behavior / PUA protection on' } else { Warn 'Defender real-time protection still off after switching it on (Tamper Protection, a policy, or the service stopped?)' }
        Set-DefenderExtras
        # busy (0x800106ba) while the Defender update window runs
        $p = try { Invoke-WithRetry { Get-MpPreference -ErrorAction Stop } 'Reading Defender settings' ([Math]::Min($tries, 4)) } catch { Warn "Defender exclusions could not be read: $($_.Exception.Message.Trim())"; $null }
        $ex = foreach ($t in 'Path', 'Process', 'Extension') { foreach ($v in $p."Exclusion$t") { if ($v) { [pscustomobject]@{ Type = $t; Value = $v } } } }
        # The scoring engine lives in C:\CyberPatriot - removing its exclusion can break the image.
        $ex | Where-Object { $_.Value -match 'CyberPatriot|CCSClient|Bluefire' } | ForEach-Object { Say "  [=] Keeping exclusion $($_.Value) (scoring engine)" DarkGreen }
        Head 'Defender exclusions to remove'
        Select-Items ($ex | Where-Object { $_.Value -notmatch 'CyberPatriot|CCSClient|Bluefire' }) { "$($_.Type): $($_.Value)" } { $true } | ForEach-Object {
            $h = @{ "Exclusion$($_.Type)" = $_.Value }; Remove-MpPreference @h; Ok "Removed Defender exclusion $($_.Value)"
        }
        if ($Auto) {
            # Not now: running it while the backdoor review removes WMI subscriptions broke WMI ("Provider load
            # failure", "The remote procedure call failed"). CP-Run.ps1 starts it after that review.
            $global:DefenderScanPending = $true; Info 'Defender update + scan starts after the backdoor review'
        } else { Info 'Updating Defender signatures...'; Update-MpSignature -ErrorAction SilentlyContinue }
        if (-not $Auto -and (Ask 'Run a Defender quick scan now?')) {
            Start-MpScan -ScanType QuickScan; Ok 'Quick scan done'
            $threats = Get-MpThreat -ErrorAction SilentlyContinue
            if ($threats) {
                $threats | ForEach-Object { Warn "Threat: $($_.ThreatName)" }
                if (Ask 'Quarantine/remove these threats?') { Remove-MpThreat; Ok 'Detected threats removed' }
            } else { Say '  [=] No threats found' DarkGreen }
        }
    } else { Warn 'Defender cmdlets not present (Defender removed?).' }

}

# Exploit protection (Windows Security > App & browser control). An image author can switch the system-wide
# mitigations off there; Windows keeps them on by default. bcdedit's nx is the boot-time half of DEP.
function Get-ExploitProtectionOff {
    if (-not (Get-Command Get-ProcessMitigation -ErrorAction SilentlyContinue)) { return }
    $m = Get-ProcessMitigation -System -ErrorAction SilentlyContinue; if (-not $m) { return }
    foreach ($c in @(@('DEP', $m.Dep.Enable), @('SEHOP', $m.SEHOP.Enable), @('BottomUp', $m.Aslr.BottomUp), @('HighEntropy', $m.Aslr.HighEntropy), @('CFG', $m.Cfg.Enable), @('TerminateOnError', $m.Heap.TerminateOnError))) {
        if ("$($c[1])" -eq 'OFF') { $c[0] }
    }
}
function Get-BootNx { $l = @(bcdedit /enum '{current}' 2>$null | Where-Object { $_ -match '^nx\s+(\S+)' }); if ($l) { ($l[0] -split '\s+')[1] } }
function Set-ExploitProtection {
    $off = @(Get-ExploitProtectionOff)
    if ($off) {
        try { Set-ProcessMitigation -System -Enable $off -ErrorAction Stop; Ok "Exploit protection: system-wide $($off -join ', ') switched back on" }
        catch { Warn "Exploit protection ($($off -join ', ')): $($_.Exception.Message) - set them in Windows Security > App & browser control > Exploit protection" }
    }
    $nx = Get-BootNx
    if ($nx -match '^(OptIn|AlwaysOff)$') { bcdedit /set '{current}' nx OptOut | Out-Null; Ok "Data Execution Prevention: boot setting was $nx, now OptOut (on for all programs; takes effect after a restart)" }
}

# Local Group Policy keeps machine policy in Registry.pol and re-applies it at every refresh. An author who turned
# Defender or Windows Update off in gpedit.msc left entries there that put the bad value back after any registry fix.
# Reads the file's entries (key, value name, type, data).
function Read-PolFile($Path) {
    $b = [IO.File]::ReadAllBytes($Path); $u = [Text.Encoding]::Unicode; $list = New-Object System.Collections.Generic.List[object]
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { throw 'not a Registry.pol file' }
    $i = 8
    while ($i + 2 -le $b.Length) {
        if ($b[$i] -ne 0x5B -or $b[$i + 1] -ne 0) { throw "bad entry start at byte $i" }
        $start = $i; $i += 2
        $str = @()
        foreach ($n in 1, 2) {   # key, then value name: each ends with a NUL character followed by ';'
            $j = $i; while ($j + 1 -lt $b.Length -and -not ($b[$j] -eq 0 -and $b[$j + 1] -eq 0)) { $j += 2 }
            $str += $u.GetString($b, $i, $j - $i); $i = $j + 4
        }
        $type = [BitConverter]::ToInt32($b, $i); $size = [BitConverter]::ToInt32($b, $i + 6); $i += 12
        $data = New-Object byte[] $size; [Array]::Copy($b, $i, $data, 0, $size); $i += $size + 2   # data, then ']'
        $raw = New-Object byte[] ($i - $start); [Array]::Copy($b, $start, $raw, 0, $raw.Length)
        $list.Add([pscustomobject]@{ Key = $str[0]; Name = $str[1]; Type = $type; Data = $data; Raw = $raw })
    }
    $list
}
# Entries in a policy file that switch a protection off. $Area: 'Defender', 'Update', 'Security' (any mix).
# $Path: the computer file (default) or the user one, GroupPolicy\User\Registry.pol, which applies to every account.
# 'Security' entries carry .Safe, the value the setting should have once the policy no longer forces it.
# Registry.pol files that apply here: the local policy, and on a domain controller every domain policy in SYSVOL
# (the Default Domain Policy reaches every computer, the Default Domain Controllers Policy this one).
function Get-PolFiles {
    $f = [ordered]@{ computer = "$env:windir\System32\GroupPolicy\Machine\Registry.pol"; user = "$env:windir\System32\GroupPolicy\User\Registry.pol" }
    # policies for one account or for "Non-Administrators"
    foreach ($d in @(Get-ChildItem "$env:windir\System32\GroupPolicyUsers" -ErrorAction SilentlyContinue)) {
        if (Test-Path -LiteralPath "$($d.FullName)\User\Registry.pol") { $f["user policy for $($d.Name)"] = "$($d.FullName)\User\Registry.pol" }
    }
    $sv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
    if ($sv) {
        foreach ($d in @(Get-ChildItem "$sv\*\Policies\{*}" -Directory -ErrorAction SilentlyContinue)) {
            $name = $d.Name
            try { $name = (Get-GPO -Guid $d.Name.Trim('{}') -ErrorAction Stop).DisplayName } catch { }
            foreach ($s in 'Machine', 'User') {
                $p = Join-Path $d.FullName "$s\Registry.pol"
                if (Test-Path -LiteralPath $p) { $f["domain policy '$name' ($(if ($s -eq 'Machine') { 'computer' } else { 'user' }))"] = $p }
            }
        }
    }
    $f
}

function Get-BadPolEntries([string[]]$Area = @('Defender', 'Update'), $Path = "$env:windir\System32\GroupPolicy\Machine\Registry.pol") {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    # key (end of the path), value name, unsafe when the DWORD is (ne = not / eq = equal to) the number, safe value
    $security = @(
        @('\\Policies\\Microsoft\\Windows\\Installer$', '^AlwaysInstallElevated$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows\\WinRM\\(Service|Client)$', '^(AllowUnencryptedTraffic|AllowBasic)$', 'ne', 0, 0),
        # WinRM hands credentials on (CredSSP), or the service also listens on the old compatibility port 80
        @('\\Policies\\Microsoft\\Windows\\WinRM\\(Service|Client)$', '^AllowCredSSP$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows\\WinRM\\Service$', '^HttpCompatibilityListener$', 'ne', 0, 0),
        # the same compatibility listeners (HTTP port 80, HTTPS port 443) by their service setting names; no policy is the default
        @('\\Policies\\Microsoft\\Windows\\WinRM\\Service$', '^EnableCompatibilityHttps?Listener$', 'ne', 0, $null),
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^UserAuthentication$', 'eq', 0, 1),
        # each Remote Desktop session's temporary folder kept after sign-out, or shared between sessions
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^(DeleteTempDirsOnExit|PerSessionTempDir)$', 'eq', 0, 1),
        # Shadow 2 / 4: take over or watch someone's Remote Desktop session without asking them; 1 / 3 ask first
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^Shadow$', 'eq', 2, 1),
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^Shadow$', 'eq', 4, 3),
        # unsolicited Remote Assistance offers; Data Execution Prevention off for File Explorer
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^fAllowUnsolicited$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows\\Explorer$', '^NoDataExecutionPrevention$', 'ne', 0, 0),
        # computers may sign in to file shares as a guest (no password, no signing)
        @('\\Policies\\Microsoft\\Windows\\LanmanWorkstation$', '^AllowInsecureGuestAuth$', 'ne', 0, 0),
        # AutoRun on every drive (0); Windows' own "Turn off AutoPlay" policy writes 255 (all drives) or 181
        @('\\Windows\\CurrentVersion\\Policies\\Explorer$', '^NoDriveTypeAutoRun$', 'eq', 0, 255),
        @('\\Windows\\CurrentVersion\\Policies\\System$', '^EnableLUA$', 'eq', 0, 1),
        @('\\Windows\\CurrentVersion\\Policies\\System$', '^LocalAccountTokenFilterPolicy$', 'ne', 0, 0),
        @('\\Windows\\CurrentVersion\\Policies\\Attachments$', '^SaveZoneInformation$', 'eq', 1, 2),
        # where a downloaded file came from is hidden on its Properties page
        @('\\Windows\\CurrentVersion\\Policies\\Attachments$', '^HideZoneInfoOnProperties$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows\\System$', '^EnableSmartScreen$', 'eq', 0, 1),
        # the user policy that lets screen savers resume without a password, or switches the screen saver off
        @('\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop$', '^(ScreenSaverIsSecure|ScreenSaveActive)$', 'eq', 0, 1),
        @('\\Policies\\Microsoft\\WindowsFirewall\\\w+Profile$', '^(EnableFirewall|DefaultInboundAction)$', 'eq', 0, 1),
        # the firewall ignores the computer's own rules (only the policy's apply)
        @('\\Policies\\Microsoft\\WindowsFirewall\\\w+Profile$', '^AllowLocalPolicyMerge$', 'eq', 0, 1),
        # a firewall log too small to hold a day of dropped connections (KB; Windows' own is 4096, the toolkit's 16384)
        @('\\Policies\\Microsoft\\WindowsFirewall\\\w+Profile\\Logging$', '^LogFileSize$', 'lt', 4096, 16384),
        # name lookups by broadcast, digest sign-ins over WinRM, Defender's cloud, unwanted-app and network protection off
        @('\\Policies\\Microsoft\\Windows NT\\DNSClient$', '^EnableMulticast$', 'ne', 0, 0),
        # a name with dots gets the search suffixes too: lookups of inside names go to the suffixes' (outside) servers
        @('\\Policies\\Microsoft\\Windows NT\\DNSClient$', '^AppendToMultiLabelName$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows\\WinRM\\Client$', '^AllowDigest$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging$', '^EnableScriptBlockLogging$', 'eq', 0, 1),
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^fEncryptRPCTraffic$', 'eq', 0, 1),
        @('\\Policies\\Microsoft\\Windows Defender$', '^PUAProtection$', 'eq', 0, 1),
        @('\\Policies\\Microsoft\\Windows Defender\\Spynet$', '^SpynetReporting$', 'eq', 0, 2),
        @('\\Windows Defender Exploit Guard\\Network Protection$', '^EnableNetworkProtection$', 'eq', 0, 1),
        # Point and Print without a warning or elevation (PrintNightmare), and drivers any user may install
        @('\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint$', '^(NoWarningNoElevationOnInstall|UpdatePromptSettings)$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint$', '^RestrictDriverInstallationToAdministrators$', 'eq', 0, 1),
        # CredSSP: hand the signed-in user's credentials to remote servers without asking
        @('\\Policies\\Microsoft\\Windows\\CredentialsDelegation$', '^(AllowDefaultCredentials|AllowDefCredentialsWhenNTLMOnly|AllowSavedCredentialsWhenNTLMOnly|AllowFreshCredentialsWhenNTLMOnly)$', 'ne', 0, 0),
        # process creation events without their command line
        @('\\Windows\\CurrentVersion\\Policies\\System\\Audit$', '^ProcessCreationIncludeCmdLine_Enabled$', 'eq', 0, 1),
        # File Explorer keeps running after heap corruption (an exploit can retry)
        @('\\Policies\\Microsoft\\Windows\\Explorer$', '^NoHeapTerminationOnCorruption$', 'ne', 0, 0),
        # elevation prompt lists the administrator accounts; attachments not scanned by the antivirus
        @('\\Policies\\Microsoft\\Windows\\CredUI$', '^EnumerateAdministrators$', 'ne', 0, 0),
        @('\\Windows\\CurrentVersion\\Policies\\Attachments$', '^ScanWithAntiVirus$', 'ne', 3, 3),
        # Remote Desktop forced onto the legacy RDP security layer, low encryption, or no password prompt
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^SecurityLayer$', 'eq', 0, 2),
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^MinEncryptionLevel$', 'eq', 1, 3),
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^fPromptForPassword$', 'eq', 0, 1),
        # RemoteApp runs any program, not only the listed ones; the RDP client connects to a server it cannot verify without a warning
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^fAllowUnlistedRemotePrograms$', 'ne', 0, 0),
        @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^AuthenticationLevel$', 'eq', 0, 2),
        # Netlogon accepts the old, weak NT4 encryption from clients
        @('\\Netlogon\\Parameters$', '^AllowNT4Crypto$', 'ne', 0, 0),
        # CredSSP talks to unpatched hosts (Encryption Oracle Remediation "Vulnerable"); policy not applied while a user works
        @('\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters$', '^AllowEncryptionOracle$', 'eq', 2, 0),
        @('\\Windows\\CurrentVersion\\Policies\\System$', '^DisableBkGndGroupPolicy$', 'ne', 0, 0),
        # a domain controller no longer covers sites that have none of their own
        @('\\Policies\\Microsoft\\Netlogon\\Parameters$', '^AutoSiteCoverage$', 'eq', 0, 1),
        # event logs capped below the baseline (KB): Security 196608, the others 32768; lt = unsafe when smaller
        @('\\Policies\\Microsoft\\Windows\\EventLog\\Security$', '^MaxSize$', 'lt', 196608, 196608),
        @('\\Policies\\Microsoft\\Windows\\EventLog\\(Application|System|Setup)$', '^MaxSize$', 'lt', 32768, 32768),
        # BitLocker: Secure Boot not used for the boot check, AES-CBC instead of XTS for the system drive (3 -> 6, 4 -> 7), a short PIN
        @('\\Policies\\Microsoft\\FVE$', '^OSAllowSecureBootForIntegrity$', 'eq', 0, 1),
        @('\\Policies\\Microsoft\\FVE$', '^EncryptionMethodWithXtsOs$', 'eq', 3, 6),
        @('\\Policies\\Microsoft\\FVE$', '^EncryptionMethodWithXtsOs$', 'eq', 4, 7),
        @('\\Policies\\Microsoft\\FVE$', '^MinimumPIN$', 'lt', 6, 6),
        # earlier versions of files hidden, or their restore switched off (a deleted or encrypted file cannot be got back)
        @('\\Policies\\Microsoft\\PreviousVersions$', '^(DisableLocalPage|DisableRemotePage|DisableLocalRestore|DisableRemoteRestore|DisableBackupRestore)$', 'ne', 0, 0),
        # disk quotas switched off by policy: one account can fill the disk; the entry goes, the policy is then not configured
        @('\\Policies\\Microsoft\\Windows NT\\DiskQuota$', '^(Enable|Enforce|LogEventOverLimit|LogEventOverThreshold)$', 'eq', 0, $null))
    # Remote Desktop blocked by policy, only when the README requires it
    if ("$($Cfg.RemoteDesktop)" -match '^(y|req)') { $security += , @('\\Policies\\Microsoft\\Windows NT\\Terminal Services$', '^fDenyTSConnections$', 'ne', 0, 0) }
    # a machine that serves no time (config TimeService Serve = $false): a policy that switches its NTP server on goes back to off
    if ($Cfg.TimeService -is [hashtable] -and $Cfg.TimeService.ContainsKey('Serve') -and $Cfg.TimeService.Serve -eq $false) { $security += , @('\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpServer$', '^Enabled$', 'ne', 0, 0) }
    $all = @(Read-PolFile $Path)
    $scrHome = "(?i)^(%SystemRoot%|%windir%$(if ($env:SystemRoot) { '|' + [regex]::Escape($env:SystemRoot) }))\\(System32|SysWOW64)\\[^\\/]+\.scr$"   # Windows' own screen savers
    # Windows' own event log folder, written with the variable or the full path (a file name with no folder below it)
    $logHome = "(?i)^(%SystemRoot%|%windir%$(if ($env:SystemRoot) { '|' + [regex]::Escape($env:SystemRoot) }))\\System32\\winevt\\Logs\\[^\\/]+$"
    # WinRM may send credentials to any computer: TrustedHosts on with a list that holds '*' (a narrower list stays)
    # ('*' or '*.*', the list split at commas, semicolons or spaces); with config NoTrustedHosts (the README rules out any
    # TrustedHosts list set by policy) every list goes, with TrustedHosts on
    $anyHost = [bool]@($all | Where-Object { $_.Type -in 1, 2 -and $_.Key -match '(?i)\\Policies\\Microsoft\\Windows\\WinRM\\Client$' -and $_.Name -match '(?i)^TrustedHostsList$' -and
        ($Cfg.NoTrustedHosts -or @([Text.Encoding]::Unicode.GetString($_.Data).TrimEnd([char]0) -split '[,;\s]+' | Where-Object { $_.Trim() -match '^\*(\.\*)*$' }).Count) }).Count
    # CredSSP delegation server lists (AllowDefaultCredentials, AllowFreshCredentials, AllowSavedCredentials and their NTLM-only
    # forms): an entry that ends in /* (TERMSRV/*, WSMAN/*, */*) hands the user's credentials to every machine. Such a list's
    # wildcard entries and its switch go; an explicit host stays. With config NoCredentialDelegation (the README: credentials go
    # to no other machine) every list entry and every switch goes.
    $cdList = '(?i)^Allow(Def|Default|Fresh|Saved)Credentials(WhenNTLMOnly)?$'
    $cdWild = @{}; foreach ($e in $all) {
        if ($e.Type -in 1, 2 -and $e.Name -notmatch '^\*\*' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\CredentialsDelegation\\([^\\]+)$' -and $Matches[1] -match $cdList -and
            ($Cfg.NoCredentialDelegation -or [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0).Trim() -match '(^|/)\*$')) { $cdWild[($e.Key -split '\\')[-1].ToLowerInvariant()] = $true } }
    foreach ($e in $all) {
        $dw = if ($e.Type -eq 4 -and $e.Data.Length -ge 4) { [BitConverter]::ToInt32($e.Data, 0) } else { $null }
        if ('Defender' -in $Area -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows Defender(\\|$)' -and (($e.Name -match '(?i)^Disable' -and $dw -ne 0) -or ($e.Key -match '(?i)\\Exclusions(\\|$)' -and $e.Name -notmatch 'CyberPatriot|CCSClient|Bluefire'))) { $e }   # never the scoring engine's exclusion
        elseif ('Time' -in $Area -and $e.Key -match '(?i)\\Policies\\Microsoft\\W32Time(\\|$)') { $e }   # any Windows Time policy (README: none)
        elseif ('Update' -in $Area -and $e.Key -match '(?i)\\WindowsUpdate\\AU$' -and (($e.Name -eq 'NoAutoUpdate' -and $dw -ne 0) -or $e.Name -like '`*`*del.*')) { $e }
        elseif ('Update' -in $Area -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\WindowsUpdate$' -and $e.Name -match '(?i)^(DisableWindowsUpdateAccess|SetDisableUXWUAccess|DoNotConnectToWindowsUpdateInternetLocations|SetAutoRestartNotificationDisable)$' -and $dw -ne 0) { $e }
        elseif ('Security' -in $Area -and $e.Type -in 1, 2 -and $e.Name -notmatch '^\*\*' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\CredentialsDelegation\\([^\\]+)$' -and $cdWild[$Matches[1].ToLowerInvariant()] -and
                ($Cfg.NoCredentialDelegation -or [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0).Trim() -match '(^|/)\*$')) {
            $e   # a delegation list entry for every machine (no safe value: no list is the default)
        }
        elseif ('Security' -in $Area -and $null -ne $dw -and $dw -ne 0 -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\CredentialsDelegation$' -and $e.Name -match $cdList -and ($Cfg.NoCredentialDelegation -or $cdWild[$e.Name.ToLowerInvariant()])) {
            $e   # the switch of such a list (no safe value: not configured is the default)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\WinRM\\Service$' -and $e.Name -match '(?i)^IPv[46]Filter$' -and
                @([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0) -split '[,\s]+' | Where-Object { $_ -eq '*' }).Count) {
            $e   # the WinRM service listens on every address (no safe value: no policy is the default)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Key -match '(?i)\\Policies\\Associations$' -and $e.Name -match '(?i)^LowRiskFileTypes$' -and
                [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0) -match '(?i)\.(exe|bat|cmd|com|ps1|vbs|js|scr|msi|hta)\b') {
            $e   # programs and scripts treated as low-risk downloads: no warning before they run (no safe value: absent is the default)
        }
        elseif ('Security' -in $Area -and $e.Type -in 1, 2 -and $e.Key -match '(?i)\\Policies\\Explorer\\Run$' -and $e.Name -notmatch '^\*\*' -and "$([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0))" -notmatch 'CyberPatriot|CCSClient|Bluefire' -and
                -not ((Get-Command Test-KeptCommand -ErrorAction SilentlyContinue) -and (Test-KeptCommand $e.Name ([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0)))) -and
                -not ((Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem 'policy Run entry' $e.Name ([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0))))) {
            $e   # "Run these programs at user logon": a start-up list in the policy itself (no safe value: an empty list is the default; one the config keeps stays)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2, 7 -and $e.Key -match '(?i)\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002$' -and $e.Name -match '(?i)^(Functions|EccCurves)$' -and
                [Text.Encoding]::Unicode.GetString($e.Data) -match '(?i)_NULL_|_WITH_NULL|NULL_(SHA|MD5)|_anon_|_EXPORT') {
            $e   # a cipher suite order that offers suites without encryption or authentication (removed: Windows' own order then applies)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Name -match '(?i)^SearchList$' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows NT\\DNSClient$') {
            # a DNS suffix search list: short names are looked up under these suffixes. Only the suffixes the README names stay (the
            # safe value); with none named the entry goes and Windows' own list (the computer's domain) applies.
            $sfx = @([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0) -split '[,;\s]+' | Where-Object { $_ })
            $named = @($sfx | Where-Object { (Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem 'DNS suffix' $_ '') })
            if ($sfx.Count -and $named.Count -lt $sfx.Count) { $e | Add-Member -NotePropertyName Safe -NotePropertyValue $(if ($named.Count) { $named -join ',' } else { $null }) -Force; $e }
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Name -notmatch '^\*\*' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\EventLog\\EventForwarding\\SubscriptionManager$' -and
                -not ("$([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0))" -match '(?i)Server\s*=\s*(?:https?://)?([^:/,\s]+)' -and (Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem 'event forwarding collector' $matches[1] ''))) {
            $e   # event logs forwarded to a collector the README does not name (no safe value: no forwarding is the default)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Name -match '(?i)^ChannelAccess$' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\EventLog\\([^\\]+)$' -and
                [Text.Encoding]::Unicode.GetString($e.Data) -match $(if ($matches[1] -eq 'Security') { '(?i)\(A;[^;)]*;[^;)]*;[^;)]*;[^;)]*;(WD|AN|BG|BU|AU|IU|NU|S-1-1-0|S-1-5-7|S-1-5-32-545|S-1-5-11|S-1-5-4)\)' } else { '(?i)\(A;[^;)]*;[^;)]*;[^;)]*;[^;)]*;(WD|AN|BG|S-1-1-0|S-1-5-7)\)' })) {
            $e   # who may read an event log: Everyone, anonymous or guests (and for Security any user) may (no safe value: Windows' own access then applies)
        }
        elseif ('Security' -in $Area -and $anyHost -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\WinRM\\Client$' -and $e.Name -match '(?i)^TrustedHosts(List)?$' -and -not ($e.Name -match '(?i)^TrustedHosts$' -and $dw -eq 0)) {
            $e   # both go (no safe value: no trusted hosts is the default)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Name -match '(?i)^SCRNSAVE\.EXE$' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop$' -and
                ($scr = [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0).Trim().Trim('"')) -match '\\' -and $scr -notmatch $scrHome -and $scr -notmatch 'CyberPatriot|CCSClient|Bluefire' -and
                -not ((Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem 'screen saver' ($scr -split '\\')[-1] $scr))) {
            $e   # a forced screen saver from outside System32 and SysWOW64 runs in every session (no safe value: the user's own choice then applies)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Name -match '(?i)^File$' -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\EventLog\\(Application|System|Security|Setup)$' -and
                [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0).Trim().Trim('"') -notmatch $logHome) {
            $e   # an event log written to a file outside Windows' log folder (no safe value: Windows' own file then applies)
        }
        elseif ('Security' -in $Area -and $null -eq $dw -and $e.Type -in 1, 2 -and $e.Key -match '(?i)\\Policies\\Microsoft\\Windows\\PowerShell$' -and $e.Name -match '(?i)^ExecutionPolicy$' -and
                [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0) -match '(?i)^(Unrestricted|Bypass)$') {
            $e   # every script runs unchecked (removed: the toolkit's own execution policy then applies)
        }
        elseif ('Security' -in $Area -and $null -ne $dw) {
            foreach ($r in $security) {
                if ($e.Key -match "(?i)$($r[0])" -and $e.Name -match "(?i)$($r[1])" -and (($r[2] -eq 'ne' -and $dw -ne $r[3]) -or ($r[2] -eq 'eq' -and $dw -eq $r[3]) -or ($r[2] -eq 'lt' -and $dw -lt $r[3]))) {
                    $e | Add-Member -NotePropertyName Safe -NotePropertyValue $r[4] -Force; $e; break
                }
            }
        }
    }
}
# Every other entry of the local policy files that contradicts what this run set is corrected in place, or the next policy
# refresh brings the old value back. Only values the run wrote itself ($Desired); entries it knows nothing about stay.
function Sync-PolFiles {
    foreach ($scope in 'Machine', 'User') {
        $pol = "$env:windir\System32\GroupPolicy\$scope\Registry.pol"; if (-not (Test-Path -LiteralPath $pol)) { continue }
        [void](Sync-PolFile $pol $scope)
    }
}
# One policy file (the local one, or a domain policy's: CP-Domain raises that one's version): $true when it was changed.
function Sync-PolFile([string]$pol, [string]$scope, [string]$What = "Local Group Policy file ($scope)") {
    $u = [Text.Encoding]::Unicode
    $want = @{}; $root = if ($scope -eq 'Machine') { '^HKLM:\\' } else { '^Registry::HKEY_USERS\\S-1-5-21-[^\\]+\\' }
    foreach ($d in $Desired) { if ($d.Kind -eq 'reg' -and $d.Type -in 'DWord', 'String' -and $d.Path -match $root) { $want["$($d.Path -replace $root)|$($d.Name)"] = $d } }
    if (-not $want.Count) { return $false }
    # An entry the unsafe-entry list knows is left as it is: Remove-BadPolEntries takes it out of the file. Rewritten here
    # to the safe value it would stay in the file and no longer be seen as planted.
    $leave = @{}; foreach ($b in @(try { Get-BadPolEntries 'Security' $pol } catch { })) { $leave["$($b.Key)|$($b.Name)"] = $true }
    try {
        $ms = New-Object IO.MemoryStream; $ms.Write([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0), 0, 8); $fixed = @()
        foreach ($e in (Read-PolFile $pol)) {
            $name = $e.Name -replace '^\*\*del\.'; $d = if ($leave["$($e.Key)|$($e.Name)"]) { $null } else { $want["$($e.Key)|$name"] }; $raw = $e.Raw   # **del.X: the policy removes the value
            if ($d) {
                $type = if ($d.Type -eq 'DWord') { 4 } else { 1 }
                [byte[]]$data = if ($type -eq 4) { [BitConverter]::GetBytes([int]$d.Value) } else { $u.GetBytes("$($d.Value)`0") }
                if ($e.Name -ne $name -or $e.Type -ne $type -or [BitConverter]::ToString($e.Data) -ne [BitConverter]::ToString($data)) {
                    [byte[]]$raw = $u.GetBytes("[$($e.Key)`0;$name`0;") + [BitConverter]::GetBytes([int]$type) + $u.GetBytes(';') + [BitConverter]::GetBytes([int]$data.Length) + $u.GetBytes(';') + $data + $u.GetBytes(']')
                    $fixed += "$name = $($d.Value)"
                }
            }
            $ms.Write($raw, 0, $raw.Length)
        }
        if (-not $fixed) { return $false }
        if (-not (Test-Path -LiteralPath "$pol.cp-backup")) { Copy-Item -LiteralPath $pol "$pol.cp-backup" -Force }
        [IO.File]::WriteAllBytes($pol, $ms.ToArray())
        $script:PolChanged = $true
        Ok "${What}: $($fixed -join ', ') (it held another value and would have put it back)"; return $true
    } catch { Warn "${What}: $($_.Exception.Message) - check it in gpedit.msc"; return $false }
}
function Remove-BadPolEntries([string[]]$Area = @('Defender', 'Update'), $Path = "$env:windir\System32\GroupPolicy\Machine\Registry.pol") {
    $gpo = if ($Path -match '(?i)[\\/]Policies[\\/](\{[0-9A-F-]+\})[\\/](Machine|User)[\\/]Registry\.pol$') { $matches[1] }
    $what = if ($gpo) { "Domain Group Policy $gpo" } else { 'Local Group Policy file' }
    $bad = @(try { Get-BadPolEntries $Area $Path } catch { Warn "${what}: $($_.Exception.Message) - check it in the Group Policy editor by hand"; @() })
    if ('Security' -in $Area) {   # a policy Run entry the config keeps stays: say so
        foreach ($e in @(try { Read-PolFile $Path } catch { }) | Where-Object { $_ -and $_.Type -in 1, 2 -and $_.Key -match '(?i)\\Policies\\Explorer\\Run$' -and $_.Name -notmatch '^\*\*' }) {
            $cmd = [Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0)
            if ($cmd -and $cmd -notmatch 'CyberPatriot|CCSClient|Bluefire' -and (Test-KeptCommand $e.Name $cmd)) { Warn "Kept, check it: $what Run entry $($e.Name) = $cmd (a kept path or a required program in the config)" }
        }
    }
    if (-not $bad) { return $false }
    $user = $Path -match '(?i)[\\/]User[\\/]Registry\.pol$'
    $keep = @(Read-PolFile $Path | Where-Object { $x = $_; -not ($bad | Where-Object { $_.Key -eq $x.Key -and $_.Name -eq $x.Name }) })
    if (-not (Test-Path "$Path.cp-backup")) { Copy-Item -LiteralPath $Path "$Path.cp-backup" -Force }   # the original shows what was planted
    $ms = New-Object IO.MemoryStream; $ms.Write([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0), 0, 8)
    foreach ($e in $keep) { $ms.Write($e.Raw, 0, $e.Raw.Length) }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
    $scope = if ($user) { 'user' } else { 'computer' }
    if ($gpo) {   # a changed domain policy applies only when its version goes up (GPT.INI and the directory must agree)
        $step = if ($user) { 65536 } else { 1 }
        $ini = Join-Path (Split-Path (Split-Path $Path)) 'GPT.INI'
        $txt = Get-Content -LiteralPath $ini -Raw -ErrorAction SilentlyContinue
        if ($txt -match '(?im)^Version=(\d+)') {
            $v = [int64]$matches[1] + $step
            [IO.File]::WriteAllText($ini, ($txt -replace '(?im)^Version=\d+', "Version=$v"))
            try { Import-Module ActiveDirectory -ErrorAction Stop; Set-ADObject "CN=$gpo,CN=Policies,CN=System,$((Get-ADDomain).DistinguishedName)" -Replace @{ versionNumber = [int]$v } }
            catch { Warn "${what}: could not raise its version in the directory ($($_.Exception.Message))" }
        }
    }
    foreach ($e in $bad) { Ok "$what ($scope): removed $($e.Key -replace '^.*\\Policies\\', '')\$($e.Name) (it switched a protection off at every policy refresh)" }
    # a program the policy's Run list started goes the way of any removed start-up (and what its script calls)
    foreach ($e in @($bad | Where-Object { $_.Key -match '(?i)\\Policies\\Explorer\\Run$' })) { Remove-LaunchTarget ([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0)) }
    # the forced screen saver's file goes to the quarantine (a kept one stays)
    foreach ($e in @($bad | Where-Object { $_.Name -eq 'SCRNSAVE.EXE' })) {
        $f = [Environment]::ExpandEnvironmentVariables([Text.Encoding]::Unicode.GetString($e.Data).TrimEnd([char]0).Trim().Trim('"'))
        if (Test-KeptFile $f) { Warn "Kept, check it: screen saver $f (a kept path or a required program in the config)" } else { Move-ToQuarantine $f }
    }
    gpupdate /target:$scope /force | Out-Null
    # The policy no longer forces these: give each setting its safe value where the policy had applied it.
    foreach ($e in @($bad | Where-Object { $null -ne $_.Safe })) {
        $roots = if ($user) { @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::$($_.Name)" }) } else { @('HKLM:') }
        foreach ($r in $roots) { if (Test-Path "$r\$($e.Key)") { Set-ItemProperty "$r\$($e.Key)" $e.Name $e.Safe -Type $(if ($e.Safe -is [string]) { 'String' } else { 'DWord' }) -ErrorAction SilentlyContinue } }
    }
    # ...and an entry with no safe value (absent is the Windows default): remove what the policy had applied.
    foreach ($e in @($bad | Where-Object { $null -eq $_.Safe -and $_.Key -match '(?i)\\Policies\\Associations$|\\Cryptography\\Configuration\\SSL\\00010002$|\\EventLog\\EventForwarding\\SubscriptionManager$|\\Policies\\Microsoft\\Windows\\EventLog\\[^\\]+$|\\Policies\\Microsoft\\Windows NT\\DNSClient$|\\Policies\\Microsoft\\Windows\\WinRM\\(Client|Service)$|\\Policies\\Microsoft\\Windows\\CredentialsDelegation(\\[^\\]+)?$|\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop$' })) {
        $roots = if ($user) { @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::$($_.Name)" }) } else { @('HKLM:') }
        foreach ($r in $roots) { Remove-ItemProperty "$r\$($e.Key)" -Name $e.Name -ErrorAction SilentlyContinue }
    }
    $true
}

# Windows Time as the README describes it (config TimeService). Keys, each only when the README says so:
#   NtpServers = @('192.0.2.1')  the only time sources (Type NTP, flag 0x9: client mode, special poll interval)
#   Type = 'NT5DS'               the domain hierarchy instead     SpecialPollInterval = 900 (seconds)
#   OnlyListedSources = $true    no time from the Hyper-V host, from domain controllers in other sites, or from TLS connections
#   Serve = $true                answer NTP requests and announce as a reliable time server (AnnounceFlags 5)
#   Serve = $false               serve no time: the NTP server off, AnnounceFlags loses "always a (reliable) time server" (1, 4)
#   RequireSecure = $true        refuse time requests that use the old authentication
#   LogEvents = $true            clock jumps, source changes and unreachable sources go to the System log
#   MaxPhaseCorrection = 3600    the clock is never moved by more than this many seconds at once
#   NoPolicy = $true             no Group Policy for time: Windows Time entries go from every policy file (domain ones too)
function Set-TimeService {
    $c = $Cfg.TimeService; if ($c -isnot [hashtable] -or -not $c.Count) { return }
    $b = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
    if ($c.NoPolicy) {
        foreach ($pol in @((Get-PolFiles).Values)) { [void](Remove-BadPolEntries 'Time' $pol) }
        if (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time') { Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time' -Recurse -Force -ErrorAction SilentlyContinue; Ok 'Windows Time: the policy values left in the registry are gone' }
    }
    $peers = @($c.NtpServers | Where-Object { $_ } | ForEach-Object { "$_".Trim() -replace ',0x[0-9a-f]+$' })
    if ($peers) { Set-Reg "$b\Parameters" NtpServer (($peers | ForEach-Object { "$_,0x9" }) -join ' ') "Windows Time: only $($peers -join ', ')" String; Set-Reg "$b\Parameters" Type 'NTP' 'Windows Time: NTP' String }
    elseif ($c.Type) { Set-Reg "$b\Parameters" Type "$($c.Type)" "Windows Time: $($c.Type)" String }
    if ("$($c.SpecialPollInterval)" -match '^\d+$') { Set-Reg "$b\TimeProviders\NtpClient" SpecialPollInterval ([int]$c.SpecialPollInterval) "Windows Time: asks every $($c.SpecialPollInterval) seconds" }
    if ($c.OnlyListedSources) {
        Set-Reg "$b\TimeProviders\VMICTimeProvider" Enabled 0 'Windows Time: no time from the virtual machine host'
        Set-Reg "$b\TimeProviders\NtpClient" CrossSiteSyncFlags 0 'Windows Time: no domain controllers of other sites'
        Set-Reg "$b\Config" UtilizeSslTimeData 0 'Windows Time: no time from TLS connections'
    }
    if ($c.Serve) { Set-Reg "$b\TimeProviders\NtpServer" Enabled 1 'Windows Time: answers NTP requests'; Set-Reg "$b\Config" AnnounceFlags 5 'Windows Time: announced as a reliable time server' }
    elseif ($c.ContainsKey('Serve') -and $c.Serve -eq $false) {   # serves no time: the NTP server off, and no "always a (reliable) time server" flags (1, 4)
        Set-Reg "$b\TimeProviders\NtpServer" Enabled 0 'Windows Time: answers no NTP requests (the README: this machine serves no time)'
        $af = (Get-ItemProperty -LiteralPath "$b\Config" -Name AnnounceFlags -ErrorAction SilentlyContinue).AnnounceFlags
        if ($null -ne $af -and ([int]$af -band 5)) { Set-Reg "$b\Config" AnnounceFlags ([int]$af -band -bnot 5) "Windows Time: no longer announced as a time server (AnnounceFlags $af -> $([int]$af -band -bnot 5))" }
    }
    if ($c.RequireSecure) { Set-Reg "$b\TimeProviders\NtpServer" RequireSecureTimeSyncRequests 1 'Windows Time: requests with the old authentication refused' }
    if ($c.LogEvents) { Set-Reg "$b\Config" EventLogFlags 3 'Windows Time: clock jumps and source changes logged'; Set-Reg "$b\TimeProviders\NtpClient" EventLogFlags 1 'Windows Time: unreachable sources logged' }
    if ("$($c.MaxPhaseCorrection)" -match '^\d+$') { foreach ($n in 'MaxPosPhaseCorrection', 'MaxNegPhaseCorrection') { Set-Reg "$b\Config" $n ([int64]$c.MaxPhaseCorrection) "Windows Time: $n $($c.MaxPhaseCorrection) seconds" } }
    if (Get-Service W32Time -ErrorAction SilentlyContinue) {
        Set-Service W32Time -StartupType Automatic -ErrorAction SilentlyContinue; Restart-Service W32Time -Force -ErrorAction SilentlyContinue
        w32tm /config /update | Out-Null; w32tm /resync /nowait | Out-Null; Ok 'Windows Time restarted with the README settings'
    }
}

# ==============================================================================
# 6. Remote access
# ==============================================================================
# TightVNC kept by the README: it must still ask for a password (connections and the control interface). When the config keeps it
# (RequiredApps, or CriticalServices tvnserver), its other weak settings get the safe value too; only a weak value is written.
# A README sentence about remote viewing (VNC, remote control or screen sharing) that allows one viewer or connection at a time.
function Test-TightVncOneViewer([string]$Text) {
    foreach ($x in @("$Text" -split '(?<=[.!?])\s+|\r?\n')) {
        if ($x -notmatch '(?i)\b(VNC|remote (control|support|viewing|screen)|screen shar\w*|viewers?|connect\w*)\b') { continue }
        if ($x -match '(?i)\b(one|a single|only one)\s+(viewer|person|connection|session|technician|user)\s+at\s+a\s+time\b|\bno\s+(second|other|more than one)\s+(viewer|person|connection)\b|\bnever\s+shared\b|\bnot\s+(be\s+)?shared\s+(with|by)\s+(a\s+)?(second|other|another)\b') { return $true }
    }
    $false
}
function Set-TightVncSettings {
    $tv = 'HKLM:\SOFTWARE\TightVNC\Server'
    if (-not (Test-Path $tv)) { return }
    $p0 = Get-ItemProperty $tv -ErrorAction SilentlyContinue
    $kept = (Test-Required 'TightVNC Server') -or [bool](@($Cfg.CriticalServices) -match '(?i)^\s*(tvnserver|(Tight)?VNC( Server)?)\s*$')
    # name, safe value, TightVNC's own value when the setting is missing (null: missing counts as weak), what the safe value does
    $set = @(@('UseVncAuthentication', 1, $null, 'TightVNC asks for a password before anyone connects'), @('UseControlAuthentication', 1, $null, 'TightVNC control interface asks for a password'))
    if ($kept) { $set += @(@('QueryAcceptOnTimeout', 0, 0, 'TightVNC refuses a viewer when nobody answers its question in time'), @('AllowLoopback', 0, 0, 'TightVNC takes no connections from this PC itself'),
            @('AlwaysShared', 0, 0, 'TightVNC does not let every viewer join a session already open'))
        # NeverShared = 1 goes beyond TightVNC's own default (0): only when the README says one viewer at a time.
        if (Test-TightVncOneViewer (Get-ReadmeText)) { $set += , @('NeverShared', 1, 0, 'TightVNC lets no second viewer join an open session (the README: one viewer at a time)') }
        else { Info 'TightVNC: a second viewer may join an open session only when it asks to share (its default); the README asks for no more' } }
    $changed = 0
    foreach ($x in $set) {
        $v = $p0.($x[0]); $now = if ($null -ne $v) { $v } else { $x[2] }
        if ($null -ne $now -and "$now" -eq "$($x[1])") { continue }
        Set-Reg $tv $x[0] $x[1] "$($x[3]) ($($x[0]) = $($x[1]), was $(if ($null -ne $v) { $v } else { 'not set' }))" 'DWord'; $changed++
        if ($x[0] -eq 'UseVncAuthentication' -and -not $p0.Password) {
            Say '  [!] TightVNC now asks for a password but has none set: set the one the README gives in the TightVNC Server configuration' Red
            Add-Content $Log '[!] TightVNC now asks for a password but has none set: set the one the README gives in the TightVNC Server configuration' -ErrorAction SilentlyContinue }
    }
    if ($changed) { Restart-Service tvnserver -Force -ErrorAction SilentlyContinue }
}
function Set-RemoteAccess($Rdp) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' fAllowToGetHelp 0 'Remote Assistance connections disabled'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' fAllowFullControl 0 'Remote Assistance control disabled'

    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpRules = '@FirewallAPI.dll,-28752'   # "Remote Desktop" rule group, language independent
    $tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    if (-not $Rdp) { $Rdp = Read-Host '  Is Remote Desktop REQUIRED by the README? (y/n/Enter = leave as is)' }
    switch -Regex ($Rdp) {
        '^(y|req)' {
            Set-Reg $ts fDenyTSConnections 0 'Remote Desktop enabled'
            Set-Reg $tsp fDenyTSConnections 0 'Policy no longer blocks Remote Desktop'
            Enable-NetFirewallRule -Group $rdpRules -ErrorAction SilentlyContinue
            sc.exe config TermService start= auto | Out-Null; Start-Service TermService -ErrorAction SilentlyContinue
            Info "Use menu 2 to set 'Remote Desktop Users' to exactly who the README lists."
        }
        '^(n|off)' {
            Set-Reg $ts fDenyTSConnections 1 'Remote Desktop disabled'
            Disable-NetFirewallRule -Group $rdpRules -ErrorAction SilentlyContinue
            # README says Remote Desktop is not needed: the service itself is scored, not only the connection setting.
            if (Ask 'Also stop & disable the Remote Desktop service (TermService)?' $true) {
                Stop-Service TermService -Force -ErrorAction SilentlyContinue; sc.exe config TermService start= disabled | Out-Null; Ok 'TermService disabled'
                $Desired.Add([pscustomobject]@{ Kind = 'svc'; Name = 'TermService' })
            }
        }
    }
    Set-TightVncSettings
    Set-Reg $ts AllowRemoteRPC 0 'Remote Desktop sessions cannot be controlled over remote RPC'
    # Every RDP session starts what rdpwd StartupPrograms lists; Windows lists only the clipboard helper (rdpclip).
    $wds = "$ts\Wds\rdpwd"
    $sp = "$((Get-ItemProperty $wds -ErrorAction SilentlyContinue).StartupPrograms)"
    if ($sp -and $sp -notmatch '(?i)^\s*rdpclip\s*$' -and (CanDestroy "RDP sessions start: $sp (rdpwd StartupPrograms; Windows starts only rdpclip)")) {
        foreach ($x in @($sp -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '(?i)^rdpclip(\.exe)?$' })) {
            $f = [Environment]::ExpandEnvironmentVariables($x.Trim('"'))
            if ($f -notmatch '(?i)^C:\\(Windows|Program Files)' -and (Test-Path -LiteralPath $f)) { if (Test-KeptFile $f) { Warn "Kept, check it: $f" } else { Move-ToQuarantine $f } }
        }
        Set-Reg $wds StartupPrograms 'rdpclip' "RDP sessions start only the clipboard helper again (was: $sp)" 'String'
    }
    Set-Reg $tsp fEncryptRPCTraffic 1 'RDP policy: require secure RPC communication'
    Set-Reg $tsp SecurityLayer 2 'RDP policy: security layer SSL'
    Set-Reg $tsp UserAuthentication 1 'RDP policy: require NLA'
    Set-Reg $tsp MinEncryptionLevel 3 'RDP policy: high encryption'
    Set-Reg $tsp fAllowToGetHelp 0 'Policy: Remote Assistance off'
    Set-RdpLimits $tsp
    Set-Reg $tsp fPromptForPassword 1 'RDP policy: always ask for the password'
    Set-Reg $tsp DisablePasswordSaving 1 'RDP client: passwords are not saved'
    Set-Reg $tsp DeleteTempDirsOnExit 1 'RDP policy: temporary folders deleted at sign-out'
    Set-Reg $tsp PerSessionTempDir 1 'RDP policy: a temporary folder for each session'
    foreach ($r in @('fDisableCcm', 'COM port'), @('fDisableLPT', 'LPT port'), @('fDisablePNPRedir', 'plug and play device'), @('fDisableLocationRedir', 'location')) { Set-Reg $tsp $r[0] 1 "RDP policy: no $($r[1]) redirection" }
    $rdp = "$ts\WinStations\RDP-Tcp"
    Set-Reg $rdp UserAuthentication 1 'RDP network level authentication enabled'
    Set-Reg $rdp SecurityLayer 2 'RDP security layer: TLS'
    Set-Reg $rdp MinEncryptionLevel 3 'RDP encryption: high'
}

# Session limits, redirection, Restricted Admin and the client's check of the server. The README's values (config RdpSettings) win:
# IdleMinutes (else 30), DisconnectedMinutes (else left alone), NoClipboard (else left alone), NoDriveRedirection (else $true),
# RestrictedAdmin ($true when the README needs Restricted Admin sign-ins; else they are refused) and ClientServerAuth ('warn', else
# 'refuse' or 'connect'), which the current user and every new account (the Default profile) get; ShadowConsent ($true when the
# README makes shadowing depend on the user's agreement). One session for each user always.
function Set-RdpLimits($tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services') {
    $c = if ($Cfg.RdpSettings -is [hashtable]) { $Cfg.RdpSettings } else { @{} }
    $idle = Get-ReadmeMinutes $c.IdleMinutes 'RdpSettings.IdleMinutes'; if ($null -eq $idle) { $idle = 30 }
    Set-Reg $tsp MaxIdleTime ([int64]$idle * 60000) "RDP policy: idle sessions end after $idle minutes$(if ($idle -eq 0) { ' (0: never, as the README says)' })"
    $disc = Get-ReadmeMinutes $c.DisconnectedMinutes 'RdpSettings.DisconnectedMinutes'
    if ($null -ne $disc) { Set-Reg $tsp MaxDisconnectionTime ([int64]$disc * 60000) "RDP policy: disconnected sessions end after $disc minutes" }
    $nd = if ($c.ContainsKey('NoDriveRedirection')) { [bool]$c.NoDriveRedirection } else { $true }
    Set-Reg $tsp fDisableCdm ([int]$nd) $(if ($nd) { 'RDP policy: no drive redirection' } else { 'RDP policy: drive redirection allowed (README)' })
    # a session that reaches its idle or connection limit ends instead of staying disconnected (README: "end the session")
    if ($c.ContainsKey('EndAtLimit')) { $ea = [bool]$c.EndAtLimit; Set-Reg $tsp fResetBroken ([int]$ea) $(if ($ea) { 'RDP policy: a session that reaches its time limit ends' } else { 'RDP policy: a session that reaches its time limit is disconnected (README)' }) }
    if ($c.ContainsKey('NoClipboard')) { $nc = [bool]$c.NoClipboard; Set-Reg $tsp fDisableClip ([int]$nc) $(if ($nc) { 'RDP policy: no clipboard redirection' } else { 'RDP policy: clipboard redirection allowed (README)' }) }
    # One session for each user: Windows' own value (1) in the Terminal Server key; 0 lets one account hold several sessions.
    Set-Reg $tsp fSingleSessionPerUser 1 'RDP policy: one session for each user'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fSingleSessionPerUser 1 'Remote Desktop: one session for each user'
    # Shadow 2 / 4 = shadowing with no prompt to the user; 1 = full control, only after the user agrees
    # with consent (the Windows value of RDP-Tcp). A weak value goes back to 1; README "no one may shadow without consent"
    # (RdpSettings ShadowConsent = $true) writes 1 in the policy and in RDP-Tcp.
    foreach ($k in $tsp, 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp') {
        $sh = "$((Get-ItemProperty $k -Name Shadow -ErrorAction SilentlyContinue).Shadow)"
        if ($sh -in '2', '4' -or ($c.ShadowConsent -eq $true -and $sh -ne '1')) { Set-Reg $k Shadow 1 "$(if ($k -eq $tsp) { 'RDP policy' } else { 'RDP-Tcp' }): shadowing asks the user first$(if ($sh) { " (was $sh)" })" }
    }
    $ra = [bool]$c.RestrictedAdmin
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' DisableRestrictedAdmin ([int](-not $ra)) $(if ($ra) { 'Restricted Admin sign-ins over RDP accepted (README)' } else { 'Restricted Admin sign-ins over RDP refused' })
    $a = "$($c.ClientServerAuth)".Trim()
    $auth = switch -Regex ($a) { '^$|^warn|^2$' { 2; break } '^(refuse|block|deny|never)|^1$' { 1; break } '^(connect|allow|off)|^0$' { 0; break } default { Warn "config RdpSettings.ClientServerAuth '$a' is not warn / refuse / connect - warn is set"; 2 } }
    $word = @('connects without a warning', 'does not connect', 'warns')[$auth]
    Set-Reg 'HKCU:\Software\Microsoft\Terminal Server Client' AuthenticationLevelOverride $auth "RDP client of this account $word when it cannot verify the server"
    $hive = "$env:SystemDrive\Users\Default\NTUSER.DAT"
    if (-not (Test-Path -LiteralPath $hive)) { return }
    try {
        Use-UserHive $hive { param($r) $k = "$r\Software\Microsoft\Terminal Server Client"
            if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -LiteralPath $k -Name AuthenticationLevelOverride -Value $auth -PropertyType DWord -Force -ErrorAction Stop | Out-Null }
        Ok "RDP client of every new account $word when it cannot verify the server (Default profile)"
    } catch { Warn "Default profile: RDP client server check not set ($($_.Exception.Message.Trim()))" }
}

# README says nothing is shared from this machine: stop and disable the Server service (LanmanServer) and unbind
# File and Printer Sharing. Never on a domain controller (SYSVOL/NETLOGON need it).
function Set-FileSharing($Mode) {
    if ("$Mode" -ne 'off') { return }
    if ($IsDC) { Warn 'FileSharing = off ignored on a domain controller (SYSVOL/NETLOGON need the Server service)'; return }
    # Shares can only be removed while the Server service runs: remove the non-default ones first.
    @(try { Get-SmbShare -ErrorAction Stop } catch { }) | Where-Object { -not (Test-KeptShare $_) } | ForEach-Object {
        Remove-SmbShare -Name $_.Name -Force -ErrorAction SilentlyContinue; Ok "Removed share $($_.Name) ($($_.Path))"
    }
    Stop-Service LanmanServer -Force -ErrorAction SilentlyContinue
    Set-Service LanmanServer -StartupType Disabled -ErrorAction SilentlyContinue
    Disable-NetAdapterBinding -Name * -ComponentID ms_server -ErrorAction SilentlyContinue
    if ((Get-Service LanmanServer -ErrorAction SilentlyContinue).Status -eq 'Running') { Warn 'Server service (LanmanServer) would not stop' }
    else { Ok 'File sharing off (README): Server service stopped and disabled, File and Printer Sharing unbound' }
}

# ==============================================================================
# 7. Services
# ==============================================================================
$BadServices = [ordered]@{
    ftpsvc = 'FTP'; TlntSvr = 'Telnet'; sshd = 'OpenSSH Server'; SNMP = 'SNMP'; SNMPTRAP = 'SNMP Trap'
    RemoteRegistry = 'Remote Registry'; SSDPSRV = 'SSDP Discovery'; upnphost = 'UPnP Device Host'
    SharedAccess = 'Internet Connection Sharing'; RemoteAccess = 'Routing and Remote Access'; RasAuto = 'RAS Auto Connection'
    simptcp = 'Simple TCP/IP'; W3SVC = 'IIS Web Server'; WMSvc = 'IIS Web Management'; SMTPSVC = 'SMTP'
    WinRM = 'Windows Remote Management'; WebClient = 'WebDAV Client'; Spooler = 'Print Spooler'; Fax = 'Fax'
    icssvc = 'Mobile Hotspot'; lfsvc = 'Geolocation'; MapsBroker = 'Maps Manager'; NetTcpPortSharing = 'Net.Tcp Port Sharing'
    XblAuthManager = 'Xbox Auth'; XblGameSave = 'Xbox Game Save'; XboxNetApiSvc = 'Xbox Networking'; XboxGipSvc = 'Xbox Accessories'
    DNS = 'DNS Server (keep on a domain controller!)'; mnmsrvc = 'NetMeeting Remote Desktop Sharing'; RDSessMgr = 'Remote Desktop Help Session Manager'
    irmon = 'Infrared Monitor'; lltdsvc = 'Link-Layer Topology Discovery Mapper'; RpcLocator = 'Remote Procedure Call Locator'; sacsvr = 'Special Administration Console Helper'
    p2psvc = 'Peer Networking Grouping'; p2pimsvc = 'Peer Networking Identity Manager'; PNRPsvc = 'Peer Name Resolution Protocol'; PNRPAutoReg = 'PNRP Machine Name Publication'
    WMPNetworkSvc = 'Windows Media Player Network Sharing'; wercplsupport = 'Problem Reports Control Panel Support'; PushToInstall = 'Windows PushToInstall'
    NfsService = 'Server for NFS'; LPDSVC = 'LPD Print Service'; TFTPD = 'TFTP Server'; PeerDistSvc = 'BranchCache'; DiagTrack = 'Connected User Experiences and Telemetry'; RetailDemo = 'Retail Demo'
}
$GoodServices = 'WinDefend', 'MpsSvc', 'BFE', 'EventLog', 'Wecsvc', 'wscsvc', 'Dnscache'

# Backdoor services: the binary (or the script cmd.exe/powershell.exe runs) lives outside Windows and Program Files,
# or an executable in those folders is unsigned and not Microsoft's. The run and the -Audit preview both use these.
$ServiceKeep = 'CyberPatriot|CCSClient|Bluefire|VMware|vmtoolsd|vm3dservice|VGAuth|\bvmci\b|\bvmhgfs\b'
$script:SigCache = @{}
function Get-FileTrust($File) {   # Valid + Microsoft, Valid + other, or Unsigned (also: file missing)
    if (-not $script:SigCache.ContainsKey($File)) {
        $sig = if (Test-Path -LiteralPath $File) { Get-AuthenticodeSignature -LiteralPath $File -ErrorAction SilentlyContinue }
        $script:SigCache[$File] = if ($sig -and "$($sig.Status)" -eq 'Valid') { if ("$($sig.SignerCertificate.Subject)" -match 'O=Microsoft') { 'Microsoft' } else { 'Signed' } } else { 'Unsigned' }
    }
    $script:SigCache[$File]
}
function Get-ServiceExe($Path) {
    $p = [Environment]::ExpandEnvironmentVariables("$Path").Trim()
    if ($p -match '^"([^"]+)"') { $matches[1] } elseif ($p -match '^(.+?\.exe)\b') { $matches[1] } else { ($p -split '\s+')[0] }
}
# A service that must keep running: on the required list, critical in the README (service or display name), or part of a required program.
function Test-ServiceNeeded($s) {   # $s: a Win32_Service object
    $crit = @($Cfg.CriticalServices)
    $s.Name -in $GoodServices -or $s.Name -in $crit -or ($s.DisplayName -and $s.DisplayName -in $crit) -or (Test-Required $s.Name) -or (Test-Required $s.DisplayName) -or (Test-Required $s.PathName)
}
function Test-SuspectService($s) {   # $s: a Win32_Service object
    $p = "$($s.PathName)"
    if (-not $p -or "$($s.ServiceType)" -match 'Driver' -or "$($s.Name) $($s.DisplayName) $p" -match $ServiceKeep) { return $false }
    if ((Test-ServiceNeeded $s) -or $s.Name -in $BadServices.Keys) { return $false }   # critical, or already handled as a known-bad service
    if ((Test-KeptCommand $s.Name $p) -or (Test-ReadmeNamesItem 'service' @("$($s.Name)", "$($s.DisplayName)") $p)) { return $false }
    if ((Test-ScriptLauncher $p) -or (Test-HostLaunch $p)) { return $true }
    $exe = Get-ServiceExe $p
    if (-not $exe) { return $false }
    if ($exe -notmatch $LaunchTrusted) { return (Get-FileTrust $exe) -ne 'Microsoft' }   # outside Windows/Program Files: only Microsoft-signed (Defender in ProgramData) passes
    $false   # inside Windows/Program Files: never removed automatically (a vendor's unsigned service may be what the README needs) - see Show-UnsignedServices
}
# Unsigned, non-Microsoft service programs inside Windows/Program Files: reported for a person to decide, never removed.
function Show-UnsignedServices {
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
        $p = "$($_.PathName)"; $exe = Get-ServiceExe $p
        $p -and "$($_.ServiceType)" -notmatch 'Driver' -and "$($_.Name) $($_.DisplayName) $p" -notmatch $ServiceKeep -and
            $exe -and $exe -match $LaunchTrusted -and (Test-Path -LiteralPath $exe) -and (Get-FileTrust $exe) -eq 'Unsigned' -and
            "$((Get-Item -LiteralPath $exe).VersionInfo.CompanyName)" -notmatch 'Microsoft' -and -not (Test-Required $_.DisplayName)
    } | ForEach-Object { Warn "Unsigned service (kept, check it against the README): $($_.Name) ($($_.DisplayName)) $($_.State)/$($_.StartMode) -> $($_.PathName)" }
}
function Get-SuspectServices { Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { Test-SuspectService $_ } }
# Ends a service's own process and whatever runs its files. Never every process of the same program: a service that runs
# powershell.exe -File x.ps1 shares that program with this very run (and with its other windows).
function Stop-LaunchedProcess($ProcId, [string[]]$Files) {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $self = @(); $id = $PID; while ($id -and $id -notin $self) { $self += $id; $id = @($all | Where-Object { $_.ProcessId -eq $id } | ForEach-Object { $_.ParentProcessId })[0] }
    foreach ($x in $all) {
        if ($x.ProcessId -in $self) { continue }
        $mine = $ProcId -and $x.ProcessId -eq $ProcId
        foreach ($f in $Files) { if ($f -and ("$($x.ExecutablePath)" -eq $f -or "$($x.CommandLine)".IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0)) { $mine = $true } }
        if ($mine) { Stop-Process -Id $x.ProcessId -Force -ErrorAction SilentlyContinue }
    }
}
function Remove-SuspectServices {
    Select-Items (Get-SuspectServices) { "$($_.Name)  ($($_.DisplayName))  $($_.State)/$($_.StartMode)  $($_.PathName)" } { CanDestroy } | ForEach-Object {
        $svc = $_; $n = $_.Name
        Stop-Service $n -Force -ErrorAction SilentlyContinue
        sc.exe config $n start= disabled | Out-Null
        $Desired.Add([pscustomobject]@{ Kind = 'svc'; Name = $n })
        sc.exe delete $n | Out-Null
        if ($LASTEXITCODE -eq 0) { Ok "Removed service $n ($($svc.DisplayName)) -> $($svc.PathName)" } else { Warn "Service $n is disabled but sc.exe delete failed" }
        Stop-LaunchedProcess $svc.ProcessId @(Get-LaunchPaths $svc.PathName | Where-Object { -not (Test-KeptFile $_) })
        Start-Sleep -Milliseconds 300
        Remove-LaunchTarget $svc.PathName
    }
}

# Shadow copies (Previous Versions, restore points, backups) need the Volume Shadow Copy and Microsoft Software Shadow Copy
# Provider services; Windows starts both on demand. A disabled one goes back to on demand, and a cap on the number of shadow
# copies kept below Windows' own 64 is raised to 64.
function Repair-ShadowCopies {
    foreach ($name in 'VSS', 'swprv') {
        $s = Get-Service $name -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        if ("$($s.StartType)" -eq 'Disabled') {
            sc.exe config $name start= demand | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "$name (shadow copies) no longer disabled: starts on demand"; $Desired.Add([pscustomobject]@{ Kind = 'svcon'; Name = $name }) } else { Warn "Could not enable $name" }
        } else { Say "  [=] $name (shadow copies) not disabled" DarkGray }
    }
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\VSS\Settings'
    $m = (Get-ItemProperty $k -Name MaxShadowCopies -ErrorAction SilentlyContinue).MaxShadowCopies
    if ("$m" -match '^\d+$' -and [int64]$m -lt 64) { Set-Reg $k MaxShadowCopies 64 'Shadow copies: up to 64 kept per volume (Windows default)' }
}
function Set-Services {
    Info 'Keep anything the README says is a critical service!'
    $stopping = @()
    foreach ($name in $BadServices.Keys) {
        $s = Get-Service $name -ErrorAction SilentlyContinue
        if (-not $s -or ($IsDC -and $name -eq 'DNS')) { continue }   # the domain is found through it (the menu has no config that says so)
        $label = $BadServices[$name]
        if ($s.Status -eq 'Stopped' -and $s.StartType -eq 'Disabled') { Say "  [=] $label already disabled" DarkGray; continue }
        if (Ask "$label ($name) is $($s.Status)/$($s.StartType) - stop & disable?" $true) {
            # Disable now, stop without waiting (sc.exe stop returns at once): one-by-one Stop-Service took ~40 s.
            sc.exe config $name start= disabled | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "$label service has been stopped and disabled"; $Desired.Add([pscustomobject]@{ Kind = 'svc'; Name = $name }) } else { Warn "Could not disable $name" }
            if ($s.Status -ne 'Stopped') { sc.exe stop $name | Out-Null; $stopping += , $name }
        }
    }
    # Then wait for all of them together (20 s at most); a straggler is forced.
    $end = (Get-Date).AddSeconds(20)
    while ($stopping -and (Get-Date) -lt $end) {
        $stopping = @($stopping | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -notin 'Stopped', $null })
        # A service refused while a dependent ran (SSDPSRV before upnphost: error 1051): ask again once the dependent stopped.
        $stopping | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -eq 'Running' } | ForEach-Object { sc.exe stop $_ | Out-Null }
        if ($stopping) { Start-Sleep -Milliseconds 500 }
    }
    foreach ($n in $stopping) { Stop-Service $n -Force -ErrorAction SilentlyContinue; $st = (Get-Service $n -ErrorAction SilentlyContinue).Status; if ($st -and $st -ne 'Stopped') { Warn "Service $n is disabled but still $st" } }
    # FTP server installed but not needed: its service is off now; anonymous logon goes off too.
    if ((Get-Service ftpsvc -ErrorAction SilentlyContinue) -and 'ftpsvc' -notin $GoodServices) { Disable-FtpAnonymous | Out-Null }
    Head 'Remote management / polling agents (README: company uses none)'
    $rmm = @(Get-CimInstance Win32_Service | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $RmmPattern })
    $rmm | Where-Object { Test-ServiceNeeded $_ } | ForEach-Object { Say "  [=] Keeping service $($_.Name) ($($_.DisplayName)) (required by the README)" DarkGreen }
    Select-Items ($rmm | Where-Object { -not (Test-ServiceNeeded $_) -and -not (Test-ReadmeNamesItem 'service' @("$($_.Name)", "$($_.DisplayName)") "$($_.PathName)") }) { "$($_.Name)  ($($_.DisplayName))  $($_.State)" } { $true } |
        ForEach-Object {
            Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; sc.exe config $_.Name start= disabled | Out-Null
            Ok "$($_.DisplayName) service has been stopped and disabled - uninstall it in menu 8"
        }
    Head 'Required services'
    foreach ($name in $GoodServices) {
        $s = Get-Service $name -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        if ($s.StartType -ne 'Automatic') { sc.exe config $name start= auto | Out-Null }   # protected ones (WinDefend) just refuse
        if ($s.Status -ne 'Running') { Start-Service $name -ErrorAction SilentlyContinue }
        $s.Refresh()
        if ($s.Status -eq 'Running') { Say "  [=] $name running" DarkGreen } else { Warn "$name is $($s.Status) - check manually" }
    }
    Repair-ShadowCopies
    Head 'Non-Windows services (look for backdoors / unknown names)'
    Get-CimInstance Win32_Service |
        Where-Object { $_.PathName -and $_.PathName -notmatch '\\Windows\\(system32|SysWOW64|Microsoft\.NET|servicing)\\|Windows Defender' } |
        Format-Table Name, State, StartMode, PathName -AutoSize | Out-String -Width 220 | Write-Host
    Head 'Backdoor services (binary or script outside Windows / Program Files, or unsigned non-Microsoft)'
    Remove-SuspectServices
    Show-UnsignedServices
}

# ==============================================================================
# 8. Software
# ==============================================================================
$BadSoftware = 'wireshark|npcap|winpcap|ccleaner|nmap|zenmap|filezilla server|\bcain\b|john the ripper|hashcat|ophcrack|l0phtcrack|metasploit|' +
    'angry ip|advanced ip scanner|netstumbler|nessus|burp|hydra|netcat|ncat|aircrack|cheat engine|mimikatz|' +
    'utorrent|bittorrent|qbittorrent|vuze|frostwire|limewire|shareaza|deluge|tor browser|' +
    'teamviewer|anydesk|tightvnc|realvnc|ultravnc|ammyy|radmin|remote utilities|' +
    'advanced systemcare|driver booster|pc cleaner|steam|epic games|minecraft|roblox|wildtangent|windirstat'
# Centralized maintenance / polling (RMM, monitoring) tools - every README says the company uses none.
$RmmPattern = 'kaseya|connectwise|screenconnect|labtech|\bltsvc\b|n-able|n-central|solarwinds|ninjarmm|ninjaone|\batera|datto|logmein|' +
    'splashtop|\bpdq|zabbix|nagios|nsclient|\bncpa\b|\bprtg|lansweeper|manageengine|desktop central|puppet|chef-client|chef client|' +
    'salt-minion|salt minion|tactical ?rmm|meshagent|mesh agent|rustdesk|dameware|bomgar|beyondtrust|pulseway|syncro|action1|' +
    'gotoassist|goto resolve|chrome remote desktop|nomachine|remotepc|supremo|zoho assist|ocs ?inventory|glpi'
$BadSoftware += "|$RmmPattern"
# Seen on the Round 2 images but never "installed": HFS (portable web file server), SharpHound, a planted Minesweeper.
$BadSoftware += '|\bhfs\b|http file server|sharphound|bloodhound|powersploit|minesweeper|pinball|solitaire|freecell|mahjong|tetris|sudoku|gog galaxy|battle\.net|itch\.io|supertux|wesnoth|openttd'
# Whole words only (a version number may follow, as in CCleaner64): 'hydra' is not Hydraulic Calculator, 'steam' not Steamship,
# 'ncat' not Concatenate, 'burp' not Burpee Tracker. A capital after a small letter starts a new word too, so names
# written together are still found (HydraGTK, ScreenConnectClient, oclHashcat); HYDRAULIC in capitals is one word.
$BadSoftware = '(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))(?:' + $BadSoftware + ')(?:\d*)(?-i:(?![a-z])(?<![A-Z](?=[A-Z])))'
# KEEP = the README requires it, REMOVE = the run would uninstall it, UNKNOWN = neither: decide by hand (Remove-BadSoftware and -Audit both ask this).
function Get-ProgramVerdict($Name) {
    if (Test-Required $Name) { return 'KEEP' }
    if (Test-RemoveListed $Name) { return 'REMOVE' }
    if ("$Name" -match $BadSoftware) { if (Test-ReadmeNamesItem 'program' $Name '') { return 'KEEP' }; return 'REMOVE' }
    'UNKNOWN'
}
function Test-RemoveListed($Name) {
    # plain text, not a wildcard: [ ] * ? in a name are its own characters
    foreach ($r in @($Cfg.RemoveSoftware)) { if ($r -and "$Name".IndexOf("$r", [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    $false
}

function Get-Installed {
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
        Sort-Object DisplayName -Unique
}

function Remove-BadSoftware {
    $all = Get-Installed
    Head "All installed programs ($(@($all).Count)) - compare with README"
    $all | ForEach-Object { Say ("  {0,-55} {1,-18} {2}" -f $_.DisplayName, $_.DisplayVersion, $_.Publisher) DarkGray }

    Head 'Flagged programs (hacking / P2P / remote / cleaners / games)'
    # Anything the README requires (RequiredApps in the config) is never offered, whatever it is called.
    $all | Where-Object { $_.DisplayName -match $BadSoftware -and (Test-Required $_.DisplayName) } | ForEach-Object { Say "  [=] Keeping $($_.DisplayName) (required by the README)" DarkGreen }
    Select-Items ($all | Where-Object { (Get-ProgramVerdict $_.DisplayName) -eq 'REMOVE' }) { "$($_.DisplayName) $($_.DisplayVersion)" } { CanDestroy } | ForEach-Object { Uninstall-App $_ }

    if (Ask 'Uninstall something else from the full list?') {
        Select-Items $all { "$($_.DisplayName) $($_.DisplayVersion)" } | ForEach-Object { Uninstall-App $_ }
    }
    Head 'Program folders that are not installed programs (portable tools, planted games)'
    Find-UnknownPrograms
    Head 'Older copies of updated programs'
    Remove-OldVersions
    Head 'Firewall rules left behind'
    Remove-StaleFirewallRules
    Head 'Start-up entries of programs that are gone'
    Remove-OrphanRunValues
    Info 'Also check Settings > Apps for Store apps.'
}
# A Run or RunOnce value (the machine's, 64- and 32-bit, and each signed-in account's) whose program lay under Program Files and is
# gone together with its folder: the program was uninstalled and left its start-up entry behind. The value goes. A program that is
# still there, or whose folder still exists, stays for the other checks; so does anything outside Program Files.
function Remove-OrphanRunValues {
    $pf = @(@($env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\Program Files', 'C:\Program Files (x86)') | Where-Object { $_ } | ForEach-Object { "$_".TrimEnd('\') + '\' } | Select-Object -Unique)
    $hives = @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node', 'HKCU:\SOFTWARE') + @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software" })
    $n = 0
    foreach ($k in @(foreach ($h in $hives) { foreach ($r in 'Run', 'RunOnce') { "$h\Microsoft\Windows\CurrentVersion\$r" } })) {
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; if (-not $p) { continue }
        foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Value -is [string] })) {
            $cmd = [Environment]::ExpandEnvironmentVariables("$($v.Value)").Trim()
            $exe = if ($cmd -match '^"([^"]+)"') { $Matches[1] } elseif ($cmd -match '(?i)^([A-Za-z]:\\.+?\.(exe|com|bat|cmd|scr))(?=\s|$)') { $Matches[1] } else { continue }
            if ($exe -match 'CyberPatriot|CCSClient|Bluefire' -or -not @($pf | Where-Object { $exe.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
            $dir = $exe -replace '\\[^\\]*$'
            if (@($pf | Where-Object { "$dir\" -eq $_ }).Count) { continue }   # straight in Program Files: no folder of its own to tell
            if ((Test-Path -LiteralPath $exe) -or (Test-Path -LiteralPath $dir)) { continue }
            # a start-up entry the README names, or a program under a kept folder, stays even when its program is missing
            if ((Get-Command Test-KeptFile -ErrorAction SilentlyContinue) -and (Test-KeptFile $exe)) { Warn "Kept start-up entry $($v.Name) in $($k -replace '^Registry::'): $exe is missing but kept by the config"; continue }
            if ((Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem 'start-up entry' @($v.Name) $cmd)) { Warn "Kept start-up entry $($v.Name) in $($k -replace '^Registry::'): the README names it, but its program $exe is missing: check it"; continue }
            Remove-ItemProperty -LiteralPath $k -Name $v.Name -Force -ErrorAction SilentlyContinue
            Ok "Start-up entry $($v.Name) removed from $($k -replace '^Registry::'): its program $exe and the folder $dir are gone"; $n++
        }
    }
    if (-not $n) { Say '  [=] No start-up entry points at a removed program' DarkGreen }
}

function Uninstall-App($p) {
    $cmd = if ($p.QuietUninstallString) { $p.QuietUninstallString } else { $p.UninstallString }
    # An Add/Remove entry with no uninstall command is still an installed program. Remove the listing.
    if (-not $cmd) {
        if ($p.PSPath) { Remove-Item -LiteralPath $p.PSPath -Recurse -Force -ErrorAction SilentlyContinue }
        if (-not (Get-Installed | Where-Object { $_.DisplayName -eq $p.DisplayName })) { Ok "Removed Add/Remove entry $($p.DisplayName) (it had no uninstaller)" }
        else { Warn "$($p.DisplayName) is still listed after removing its Add/Remove entry" }
        return
    }
    $msi = $cmd -match 'msiexec'
    # WinRAR registers C:\Program Files\WinRAR\uninstall.exe unquoted: cmd /c would run "C:\Program" and nothing happens
    if (-not $msi -and $cmd -notmatch '^\s*"' -and $cmd -match '^\s*(.+?\.exe)(\s.*)?$') { $cmd = "`"$($matches[1])`"$($matches[2])" }
    if ($msi) { $cmd = ($cmd -replace '/I', '/X') + $(if ($Auto) { ' /qn /norestart' } else { ' /qb /norestart' }) }   # /qb can stop at an error box nobody clicks
    elseif ($Auto -and -not $p.QuietUninstallString) {   # silent switches: Inno Setup, NSIS (Wireshark, Npcap, ...), Avast Icarus (CCleaner 7)
        if ($cmd -match 'unins\d+\.exe') { $cmd += ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART' } elseif ($cmd -match 'uninst[^\\]*\.exe') { $cmd += ' /S' }
        elseif ($cmd -match 'icarus\.exe') { $cmd += ' /silent' }   # without it CCleaner 7's uninstaller waits for a click
    }
    Info "Running: $cmd  (finish any uninstaller window that opens)"
    $silent = $p.QuietUninstallString -or $cmd -match '\s/(VERYSILENT|S|silent)(\s|$)'
    if ($Auto -and $msi) {
        # Windows Installer runs one job at a time (exit code 1618 while the app updates install something): wait and try again.
        for ($i = 1; ; $i++) {
            $proc = Start-Process cmd.exe "/c `"$cmd`"" -PassThru; $null = $proc.Handle   # read now, or ExitCode stays empty
            $until = (Get-Date).AddMinutes(10); while ((Get-Date) -lt $until -and -not $proc.HasExited) { Start-Sleep 2 }
            if (-not $proc.HasExited) { Warn "Uninstalling $($p.DisplayName) runs for over 10 minutes - going on without waiting; check it later"; return }
            if ($proc.ExitCode -ne 1618 -or $i -ge 10) { break }
            Info 'Windows Installer is busy with another program - trying again in 30 s'; Start-Sleep 30
        }
        if (Get-Installed | Where-Object { $_.DisplayName -eq $p.DisplayName }) { Warn "$($p.DisplayName) is still installed after its uninstaller (msiexec exit code $($proc.ExitCode)) - remove it by hand" }
        else { Ok "Uninstalled $($p.DisplayName)" }
    } elseif ($Auto -and -not $msi -and $silent) {
        # Run silent uninstallers one at a time: two NSIS uninstallers started together (Wireshark + FileZilla Server)
        # left the second program installed. NSIS hands off to a copy of itself (Au_.exe / Un_*.exe) in %TEMP%, so wait for that too.
        $proc = Start-Process cmd.exe "/c `"$cmd`"" -PassThru
        $until = (Get-Date).AddSeconds(180)
        while ((Get-Date) -lt $until -and (-not $proc.HasExited -or (Get-Process Au_, Un_* -ErrorAction SilentlyContinue))) { Start-Sleep 2 }
        if (Get-Installed | Where-Object { $_.DisplayName -eq $p.DisplayName }) { Warn "$($p.DisplayName) is still installed after its uninstaller - remove it by hand" }
        else { Ok "Uninstalled $($p.DisplayName)" }
    } elseif ($Auto -and -not $msi) {   # GUI uninstallers would block the run - leave their windows open and move on
        Start-Process cmd.exe "/c `"$cmd`""; Ok "Started uninstaller for $($p.DisplayName) - click through its window"
    } else { Start-Process cmd.exe "/c `"$cmd`"" -Wait; Ok "Ran uninstaller for $($p.DisplayName)" }
}

# ==============================================================================
# 9. Prohibited files
# ==============================================================================
$MediaExt   = 'mp3', 'mp4', 'm4a', 'm4v', 'wav', 'wma', 'wmv', 'flac', 'aac', 'ogg', 'avi', 'mkv', 'mov', 'flv', 'webm', 'mpg', 'mpeg', '3gp', 'aiff',
              'aif', 'opus', 'ogv', 'mid', 'midi', 'vob', 'm4b', 'mka', 'm2ts'
$ImageExt   = 'jpg', 'jpeg', 'png', 'gif', 'bmp', 'heic', 'tif', 'tiff'
$SuspectExt = 'exe', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'zip', '7z', 'rar', 'iso', 'torrent', 'pcap', 'pcapng', 'kdbx'
$SuspectName = 'pass(word|wd)?s?|cred|secret|hack|crack|keygen|backdoor|payload|mimikatz|netcat|nc64|exploit|shell|sharphound|bloodhound|rubeus|lazagne|powersploit|pwdump|fgdump|psexec|winpeas|kerbrute|wordlist|brute|passlist|spray|rockyou'

# Auto mode removes media + programs, scripts and archives named like hacking tools (never inside AppData); the rest is only listed.
# Words that ordinary names hold too (Johnson, hydraulic, concatenate, columnmap, payload) count only as a word of their own.
$ToolFilePattern = '\.torrent$|wireshark|zenmap|netcat|mimikatz|hashcat|ophcrack|aircrack|metasploit|nessus|keygen' +
    '|sharphound|bloodhound|rubeus|lazagne|powersploit|pwdump|fgdump|psexec|winpeas|kerbrute|ngrok' +
    '|(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))(?:nmap|nc|ncat|cain|hydra|thc-hydra|crack(?:s|ed|ers?)?|burp|burpsuite|backdoors?|payloads?|exploits?|hfs|seatbelt|chisel)(?:\d*)(?-i:(?![a-z])(?<![A-Z](?=[A-Z])))' +
    '|john[-_ ]?the[-_ ]?ripper|(?<![A-Za-z0-9])john(?:-\d+\.\d|\.exe\b)' +
    # NirSoft-style password recovery tools (mail, browser, network, Wi-Fi passwords): password-cracking tools to a README
    '|mailpv|mailpassview|webbrowserpassview|wbpv|netpass|pstpassword|bulletspassview|chromepass|passwordfox|iepv|pspv|wirelesskeyview|dialupass|vncpassview|routerpassview|mspass|operapassview|nirsoft' +
    # sign-in password capture: network provider loggers (NPPSpy and look-alikes), SSP / password-filter loggers
    '|nppspy|npplog|mimilib|memssp|passwordfilter\.dll' +
    # password guessing: brute-force and spraying scripts or programs, and the best-known password list. A script with
    # "spray" in its name is one; a program (.exe, .jar) only when its name also names logins (SprayLogins.exe), since a
    # firm's own program can be called that (a paint shop's SprayBooth.exe) and its folder would go to quarantine. A
    # paint-spray schedule is a document, not a script. A plain word list (a school's spelling list) is only listed, not deleted
    '|(wordlist|brute|passlist)[^\\]*\.(py|ps1|bat|cmd|vbs|js|exe|pl|rb|sh|jar)$|spray[^\\]*\.(py|ps1|bat|cmd|vbs|js|pl|rb|sh)$' +
    '|(?:^|\\)(?=[^\\]*(?:pass|login|logon|user|account|smb|ftp|ssh|rdp|ldap|kerb|owa|o365|cred)[^\\]*$)[^\\]*spray[^\\]*\.(exe|jar)$' +
    '|brute.?forc|password.?spray|rockyou'

# Never scanned for files: "All Users" and "Default User" are links to ProgramData / Default (which the scan skips, but
# Get-ChildItem follows the link), and these scripts' own folder and download.
$NotScanned = '\\Users\\(All Users|Default User|Default)\\|\\cp-linux-hardening[^\\]*\\|\\Desktop\\cp\.zip$|Forensics-Report'

# Files lying directly in C:\ (the root C:\*, not searched below), then every folder except Windows and the program folders (those are covered by the unknown-program check).
# The first version only looked in C:\Users, which is why C:\HFS and files in C:\inetpub went unseen.
function Get-ScanRoots {
    if (@($Cfg.ScanRoots).Count) { return @($Cfg.ScanRoots) }
    @("$env:SystemDrive\*") + @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '^(Windows|Windows\.old|Program Files|Program Files \(x86\)|\$.*|System Volume Information|Recovery|Config\.Msi|Documents and Settings|cp-quarantine|CyberPatriot.*|Bluefire.*)$' } |
        ForEach-Object { $_.FullName })
}
# README shares, KeepPaths and the scoring engine: listed, never auto-deleted.
function Test-KeptPath($Path, [bool]$SharesToo = $true) {
    if ("$Path" -match 'CyberPatriot|CCSClient|Bluefire|\\cp-quarantine\\') { return $true }
    foreach ($k in @($Cfg.KeepPaths) + $(if ($SharesToo) { @($Cfg.Shares | ForEach-Object { $_.Path }) })) {
        if ($k -and "$Path".StartsWith("$k".TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $false
}
# A program or script file the README keeps: under a kept path, part of a required app, or OneDrive when the README needs it.
# A script in ProgramData, a user folder or Temp needs KeepPaths: a program's name in such a path proves nothing.
function Test-KeptFile($Path) {
    if (Test-KeptPath $Path) { return $true }
    if ($Cfg.DisableOneDrive -eq $false -and "$Path" -match '\\Microsoft\\OneDrive\\(.*\\)?OneDrive\w*\.exe$') { return $true }
    if ("$Path" -match '\\(ProgramData|Users|Temp)\\' -and "$Path" -notmatch '\.exe$') { return $false }
    Test-RequiredPath $Path
}
# Does this path name a required app? At the start of a word: 'Word' is not password.exe, 'IE' not client.exe or C:\Users\annie.
# The words of a name may be apart on disk: 'Google Chrome' is Google\Chrome.
function Test-RequiredPath($Path) {
    foreach ($r in @($Cfg.RequiredApps | Where-Object { $_ })) {
        $w = @("$r" -split '[^A-Za-z0-9]+' | Where-Object { $_ })
        $rx = if ($w.Count -gt 1) { $w -join '[^A-Za-z0-9]*' } else { [regex]::Escape("$r") }
        if ("$r".Length -le 3) { $rx += '(?![A-Za-z])' }
        if ("$Path" -match "(?:(?<![A-Za-z])|(?-i:(?<=[a-z])(?=[A-Z])))$rx") { return $true }
    }
    "$Path" -match '\b(npcap|winpcap)\b' -and (Test-Required $Path)
}
# All files below the roots; a root like C:\* gives only the files directly in it. ProgramData without Windows' own stores.
function Get-RootFiles([string[]]$Roots, $Filter = '*') {
    $top = @($Roots | Where-Object { $_ -match '^[A-Za-z]:\\\*$' }); $deep = @($Roots | Where-Object { $_ -and $_ -notin $top })
    if ($top) { Get-ChildItem $top -File -Force -Filter $Filter -ErrorAction SilentlyContinue }
    if ($deep) { Get-ChildItem $deep -Recurse -File -Force -Filter $Filter -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\ProgramData\\(Microsoft|Package Cache|USOShared|USOPrivate|regid\.)' } }
}
function Get-BadFileHits([string[]]$Roots, [bool]$Images) {
    Get-RootFiles $Roots |
        Where-Object { $_.FullName -notmatch '\\AppData\\Local\\(Microsoft|Packages|Temp\\.+\.tmp)|\\WinSxS\\|\\cp-quarantine\\|CyberPatriot|CCSClient|Bluefire|\\cp-log-|CyberPatriot-Toolkit|CP-Run\.ps1|' + $NotScanned } |
        ForEach-Object {
            $e = $_.Extension.TrimStart('.').ToLower()
            $why = if ($e -in $MediaExt) { 'media' } elseif ($Images -and $e -in $ImageExt) { 'image' }
                   elseif ($_.BaseName -match $SuspectName) { 'name' }
                   # a hacking tool by its own name that no other rule sees (a credential-logger DLL, a capture driver)
                   elseif ($_.Name -match $ToolFilePattern -and $e -match '^(dll|sys|com|scr|jar|py|pl|sh|psm1|js|gz|tgz|tar|bz2|xz)$') { 'tool' }
                   elseif ($e -in 'exe', 'msi', 'zip', '7z', 'rar', 'lnk' -and $_.FullName -match $GamePattern) { 'game' }   # loose games, e.g. C:\Games\Pinball\Pinball.exe
                   elseif ($e -in $SuspectExt) { 'type' }
            # programs keep their own files in ProgramData: only media and tool names count there
            if ($why -in 'name', 'type', 'game', 'tool' -and $_.FullName -match '\\ProgramData\\' -and $_.Name -notmatch $ToolFilePattern) { $why = $null }
            if ($why) { [pscustomobject]@{ Why = $why; File = $_ } }
        } | Sort-Object Why
}
# What the automatic run removes on its own: media, loose games and hacking tools (programs, scripts, archives; a document that
# only has such a word in its name is listed), outside AppData, the program folders, the README's kept paths and required apps.
function Test-AutoDeleteFile($h) {
    $path = $h.File.FullName; $ext = "$($h.File.Name)" -replace '^.*\.'
    if ($path -match '\\AppData\\' -or $path -match $LaunchTrusted -or (Test-KeptPath $path)) { return $false }
    if (Test-ReadmeNamesItem 'file' $h.File.Name $path) { return $false }
    if ($h.Why -eq 'media') {   # not the sounds of a program: a required app's folder, wav / ogg / midi in ProgramData
        return -not (($path -notmatch '\\Users\\' -and (Test-RequiredPath (Split-Path $path))) -or ($path -match '\\ProgramData\\' -and $ext -match '^(wav|ogg|midi?|aiff?)$'))
    }
    if (Test-RequiredPath $path) { return $false }
    $h.Why -eq 'game' -or ($h.File.Name -match $ToolFilePattern -and $ext -match '^(exe|msi|com|scr|dll|bat|cmd|ps1|psm1|vbs|js|jar|py|pl|sh|zip|7z|rar|gz|tgz|tar|bz2|xz|iso|torrent|lnk)$')
}
function Find-BadFiles([string[]]$Roots) {
    if (-not $Roots) { $r = if (-not $Auto) { Read-Host '  Folder to scan [Enter = whole drive except Windows and Program Files]' }; $Roots = if ($r) { $r } else { Get-ScanRoots } }
    Info "Scanning: $($Roots -join ', ')"
    $root = $Roots
    $images = Ask 'Include images (jpg/png/...)?'
    Info 'Scanning...'
    $hits = Get-BadFileHits $root $images
    Info 'Answer forensics questions BEFORE deleting anything they might ask about.'
    Select-Items $hits { "[{0,-5}] {1}  ({2:N0} KB)" -f $_.Why, $_.File.FullName, ($_.File.Length / 1KB) } {
        (CanDestroy) -and (Test-AutoDeleteFile $_) } | ForEach-Object {
        if ($Auto -and $_.Why -ne 'media') { Move-ToQuarantine $_.File.FullName; return }   # recoverable: a name can mislead
        Remove-Item -LiteralPath $_.File.FullName -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $_.File.FullName) { Warn "Could not delete $($_.File.FullName)" } else { Ok "Deleted $($_.File.FullName)" }
    }
    # In auto mode the files that were only listed go into the error report, so a person reads them.
    if ($Auto) { $hits | Where-Object { $_.Why -ne 'image' -and (Test-Path -LiteralPath $_.File.FullName) -and $_.File.FullName -notmatch '\\AppData\\' } | Select-Object -First 60 | ForEach-Object { Warn "Left in place, check it: [$($_.Why)] $($_.File.FullName)" } }
    foreach ($f in @($Cfg.RemoveFiles)) {
        if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
        if (Test-KeptPath $f) { Warn "RemoveFiles: $f is under a kept path - not removed"; continue }
        if (CanDestroy "remove $f") { Move-ToQuarantine $f }
    }
}

# ==============================================================================
# 10. Review: shares, startup, tasks, backdoors, hosts, ports
# ==============================================================================
$KeepShares = '^([A-Z]\$|ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL)$'
# Windows' own share or one the config keeps. The name alone is not enough: S$ on a folder, or NETLOGON on a machine that
# is no domain controller, is somebody's share under a borrowed name. Any other share stays when the README names it or its
# folder (Test-ReadmeNamesItem, with a warning); a hidden one (a name ending in $) only by the config.
function Test-KeptShare($s) {
    if ("$($s.Name)" -notmatch $KeepShares) { return [bool]("$($s.Name)" -notmatch '\$$' -and (Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem 'share' "$($s.Name)" "$($s.Path)")) }
    if ($s.Name -in (@($Cfg.Shares | ForEach-Object { $_.Name }) + @($Cfg.KeepShares))) { return $true }
    if ($s.Name -match '^([A-Z])\$$') { return [bool]$s.Special -or "$($s.Path)".TrimEnd('\') -eq "$($matches[1]):" }
    if ($s.Name -match '^(NETLOGON|SYSVOL)$') { return [bool]$IsDC }
    $true
}
# Auto mode removes autoruns / tasks that look like backdoors or run from outside Windows / Program Files.
$SuspectCmd = '(?<![A-Za-z0-9])nc(64)?\.exe|ncat|netcat|socat|\s-e\s+\S*(cmd|powershell)(\.exe)?\b|\s-l\S*\s+(-p\s*)?\d{2,5}\b|' +   # netcat-style args, even when renamed
    'powershell.*(\s-e(nc|ncodedcommand)?\s|-w(indowstyle)?\s+h|downloadstring|invoke-expression|\biex\b)|' +
    'mshta|wscript|cscript|bitsadmin|certutil|regsvr32|rundll32.*(http|javascript)|\\Users\\Public\\|\\Temp\\|\.(bat|vbs|ps1|cmd)\b'
$TrustedExe = '^"?(%(windir|SystemRoot|ProgramFiles(\(x86\))?)%|C:\\Windows\\|C:\\Program Files)'
# The quarantine folder holds passwords, policies and tools: only administrators and the system may look into it.
function Protect-Quarantine {
    New-Item 'C:\cp-quarantine' -ItemType Directory -Force | Out-Null
    icacls 'C:\cp-quarantine' /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Warn "The permissions of C:\cp-quarantine could not be set (icacls $LASTEXITCODE): ordinary users may be able to read it" }
}
# Moves a file to C:\cp-quarantine (removed from where it was, but recoverable).
function Move-ToQuarantine($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    if (-not (Test-Path -LiteralPath 'C:\cp-quarantine')) { Protect-Quarantine }
    $dest = Join-Path 'C:\cp-quarantine' ($Path -replace '[:\\]', '_')
    try { Move-Item -LiteralPath $Path $dest -Force -ErrorAction Stop; Ok "Removed $Path (moved to $dest)" } catch { Warn "Could not remove $Path : $($_.Exception.Message)" }
}
# A task's definition goes to the quarantine folder before the task is deleted (schtasks /create /xml puts it back).
function Save-TaskDefinition($t) {
    try {
        New-Item 'C:\cp-quarantine' -ItemType Directory -Force | Out-Null
        Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop | Set-Content -LiteralPath (Join-Path 'C:\cp-quarantine' ("task$($t.TaskPath)$($t.TaskName).xml" -replace '[:\\/*?"<>|]', '_')) -Encoding Unicode -ErrorAction Stop
    } catch { Warn "Task $($t.TaskPath)$($t.TaskName): no copy of its definition saved ($($_.Exception.Message.Trim()))" }
}
# Script launchers: cmd.exe / powershell.exe / wscript are trusted themselves, but the script they run is not
# when it lives outside Windows and Program Files. Get-LaunchPaths pulls those paths out of a command line.
$LaunchTrusted = '^[A-Za-z]:\\(Windows|Program Files[^\\]*)\\'
$ScriptExtRx = 'cmd|bat|ps1|vbs|js|wsf|hta'
function Get-LaunchPaths($Cmd, [switch]$ScriptsOnly) {
    $ext = if ($ScriptsOnly) { $ScriptExtRx } else { "$ScriptExtRx|exe|dll|com|scr" }
    $rx = "[A-Za-z]:\\(?:(?![A-Za-z]:\\)[^`"<>|*?\r\n])+?\.($ext)\b(?!\\)"   # a second drive letter starts a new path (cmd.exe /c C:\x.cmd)
    foreach ($m in [regex]::Matches([Environment]::ExpandEnvironmentVariables("$Cmd"), $rx, 'IgnoreCase')) {
        if ($m.Value -notmatch $LaunchTrusted -and $m.Value -notmatch 'CyberPatriot|CCSClient|Bluefire') { $m.Value }
    }
}
function Test-ScriptLauncher($Cmd) { @(Get-LaunchPaths $Cmd -ScriptsOnly).Count -gt 0 }
# cmd /c x.exe, rundll32 x.dll: the program is Windows' own, what it starts lies outside Windows and Program Files.
function Test-HostLaunch($Cmd) {
    (("$(Get-ServiceExe $Cmd)" -split '\\')[-1]) -match '(?i)^(cmd|powershell|pwsh|rundll32|regsvr32|conhost|explorer|forfiles|mshta|wscript|cscript|msiexec|pcalua)(\.exe)?$' -and @(Get-LaunchPaths $Cmd).Count -gt 0
}
function Test-Suspect($exe, $cmdline) { ("$exe $cmdline" -match $SuspectCmd) -or ($exe -and $exe -notmatch $TrustedExe) -or (Test-ScriptLauncher "$exe $cmdline") -or (Test-HostLaunch "$exe $cmdline") }
# An autorun, task or service the README keeps: everything it starts outside Windows is kept (Test-KeptFile), its program
# belongs to a required app, or its own name is written in RequiredApps.
function Test-KeptCommand($Name, $Cmd) {
    if ($Name -and $Name -in @($Cfg.RequiredApps)) { return $true }
    $files = @(Get-LaunchPaths $Cmd)
    if ($files) { return -not @($files | Where-Object { -not (Test-KeptFile $_) }).Count }
    $exe = Get-ServiceExe $Cmd
    [bool]($exe -and $exe -notmatch '(?i)^[a-z]:\\Windows\\' -and $exe -match '\\' -and (Test-KeptFile $exe))
}
# The run and the -Audit preview both decide with these, so the audit shows exactly what the run removes.
function Get-RunEntries {
    foreach ($k in $RunKeys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { [pscustomobject]@{ Key = $k; Name = $_.Name; Cmd = $_.Value } } }
    }
    Get-OtherUserRunEntries
}
# The same three keys of every other user. A signed-out user's registry is read from a copy of NTUSER.DAT, so looking changes nothing.
function Get-OtherUserRunEntries {
    $subs = 'Run', 'RunOnce', 'Policies\Explorer\Run' | ForEach-Object { "Software\Microsoft\Windows\CurrentVersion\$_" }
    $mine = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $read = { param($Root, $User, $Hive) foreach ($s in $subs) {
        $p = Get-ItemProperty -LiteralPath "$Root\$s" -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { [pscustomobject]@{ Key = "$Root\$s"; Name = $_.Name; Cmd = $_.Value; User = $User; Hive = $Hive; Sub = $s } } } } }
    foreach ($pl in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' -and $_.PSChildName -ne $mine })) {
        $sid = $pl.PSChildName; $dir = "$((Get-ItemProperty -LiteralPath $pl.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)"; $user = Split-Path $dir -Leaf
        if (Test-Path "Registry::HKEY_USERS\$sid\Software") { & $read "Registry::HKEY_USERS\$sid" $user $null; continue }
        if (-not $dir -or -not (Test-Path -LiteralPath "$dir\NTUSER.DAT" -ErrorAction SilentlyContinue)) { continue }
        $tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-hive-$PID"
        try {
            New-Item $tmp -ItemType Directory -Force -ErrorAction Stop | Out-Null
            foreach ($n in 'NTUSER.DAT', 'ntuser.dat.LOG1', 'ntuser.dat.LOG2') { if (Test-Path -LiteralPath "$dir\$n") { Copy-Item -LiteralPath "$dir\$n" $tmp -Force -ErrorAction Stop } }
            Use-UserHive "$tmp\NTUSER.DAT" { param($r) & $read $r $user "$dir\NTUSER.DAT" }
        } catch { Warn "Autorun entries of $user could not be read: $($_.Exception.Message.Trim())" }
        finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Get-RunOnceExEntries
}
# RunOnceEx runs each string value of its numbered subkeys at the next sign-in ("dll|function|args" or "||command"); the
# subkey's (default) value is only its title. Windows leaves the key empty, so every entry is checked like a Run entry.
$RunOnceExKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx'
function Get-RunOnceExEntries {
    # Only keys that exist, by literal path: with -Recurse, Windows PowerShell 5.1 takes a missing key's last part as a name
    # filter and walks the whole parent tree (CurrentVersion), which ended a run with a stack overflow.
    foreach ($sk in @($RunOnceExKeys | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -ErrorAction SilentlyContinue })) {
        $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Name -ne '(default)' -and $_.Value -is [string] -and $_.Value.Trim('| ') } |
                ForEach-Object { [pscustomobject]@{ Key = $sk.PSPath; Name = $_.Name; Cmd = ($_.Value -replace '^\|+', '').Trim() } } }
    }
}
# Loads a registry file under HKEY_USERS for the call and unloads it again (the provider keeps handles until they are collected).
function Use-UserHive($File, [scriptblock]$Do) {
    $m = 'HKU\CP_UserHive'
    $o = & reg.exe load $m $File 2>&1; if ($LASTEXITCODE) { throw "could not load $File ($o)" }
    try { & $Do 'Registry::HKEY_USERS\CP_UserHive' }
    finally {
        for ($i = 0; $i -lt 10; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload $m 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }
        if ($LASTEXITCODE) { Warn "$File is still loaded as $m - restart before that user signs in, or run: reg unload $m" }
    }
}
function Remove-RunEntry($r) {
    $who = if ($r.User) { " of user $($r.User)" }
    # A RunOnceEx subkey is saved first; once none of its commands is left (only its title), the subkey goes too.
    $ex = -not $r.Hive -and "$($r.Key)" -match '(?i)\\RunOnceEx\\[^\\]+$'; $copy = if ($ex) { Save-RegKeyCopy $r.Key }
    try {
        if ($r.Hive) { Use-UserHive $r.Hive { param($root) Remove-ItemProperty -LiteralPath "$root\$($r.Sub)" -Name $r.Name -ErrorAction Stop } }
        else { Remove-ItemProperty -LiteralPath $r.Key -Name $r.Name -ErrorAction Stop }
        Ok "Removed autorun $($r.Name)$who"
    } catch { Warn "Could not remove autorun $($r.Name)${who}: $($_.Exception.Message.Trim())"; return }
    if (-not $copy) { return }
    $sub = "$($r.Key)"
    if (@(Get-RunOnceExEntries | Where-Object { "$($_.Key)" -eq $sub -or "$($_.Key)".StartsWith("$sub\", 'OrdinalIgnoreCase') }).Count) { return }   # a command that stays
    try { Remove-Item -LiteralPath $sub -Recurse -Force -ErrorAction Stop; Ok "Removed RunOnceEx subkey $($sub -replace '^.*\\') (copy: $copy)" }
    catch { Warn "Could not remove RunOnceEx subkey $($sub -replace '^.*\\'): $($_.Exception.Message.Trim())" }
}
# A registry key goes to C:\cp-quarantine as a .reg file (reg.exe import puts it back). Gives the file, or nothing when no copy was made.
function Save-RegKeyCopy([string]$Key) {
    $k = $Key -replace '^Microsoft\.PowerShell\.Core\\', '' -replace '^Registry::', '' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCU:', 'HKEY_CURRENT_USER'
    if (-not (Test-Path -LiteralPath 'C:\cp-quarantine')) { Protect-Quarantine }
    $f = 'C:\cp-quarantine\' + "reg_$($k -replace '[:\\/*?"<>|{} ]', '_').$(Get-Date -Format 'yyyyMMdd-HHmmss-fff').reg"
    $o = & reg.exe export $k $f /y 2>&1
    if ($LASTEXITCODE) { Warn "No copy of $k could be saved ($o): the key stays"; return }
    $f
}
function Test-SuspectRun($r) { "$($r.Cmd)" -notmatch 'CyberPatriot|CCSClient|Bluefire' -and (Test-Suspect "$($r.Cmd)" '') -and -not (Test-KeptCommand $r.Name $r.Cmd) -and -not (Test-ReadmeNamesItem 'autorun' $r.Name "$($r.Cmd)") }
# Each action is judged on its own: a second one behind a harmless Windows program counts too. Windows' own tasks lie under
# \Microsoft\ and use script hosts themselves, so there only a file outside Windows / Program Files or an attack-style
# PowerShell or netcat command line counts (saved PowerShell scheduled jobs run hidden: they are listed, not judged).
function Test-SuspectTask($t) {
    if ("$($t.TaskPath)$($t.TaskName) $($t.Actions.Execute)" -match 'CyberPatriot|CCSClient|Bluefire' -or "$($t.TaskPath)" -like '\Microsoft\Windows\PowerShell\ScheduledJobs\*') { return $false }
    foreach ($a in @($t.Actions)) {
        $cmd = "$($a.Execute) $($a.Arguments)".Trim(); if (-not $cmd) { continue }
        $odd = if ("$($t.TaskPath)" -like '\Microsoft\*') {
            @(Get-LaunchPaths $cmd | Where-Object { $_ -notmatch '\\ProgramData\\Microsoft\\Windows Defender\\Platform\\' }).Count -or
                ($cmd -match '(?i)powershell.*\s-w\w*\s+h' -and $cmd -notmatch '(?i)(%windir%|%SystemRoot%|C:\\Windows)\\\S+\.ps1\b') -or   # Windows' SMB1 removal tasks run hidden
                $cmd -match 'powershell.*(\s-e(nc|ncodedcommand)?\s|downloadstring|downloadfile|invoke-expression|\biex\b)|(?<![A-Za-z0-9])(nc(64)?|ncat|netcat)\.exe|\s-e\s+\S*(cmd|powershell)(\.exe)?\b'
        } else { Test-Suspect "$($a.Execute)" "$($a.Arguments)" }
        if ($odd -and -not (Test-KeptCommand $t.TaskName $cmd) -and -not (Test-ReadmeNamesItem 'task' "$($t.TaskName)" $cmd)) { return $true }
    }
    $false
}
# What a shortcut starts, with its arguments; nothing when it cannot be read.
function Get-ShortcutCommand($Path) { try { $l = (New-Object -ComObject WScript.Shell).CreateShortcut("$Path"); "$($l.TargetPath) $($l.Arguments)".Trim() } catch { } }
# Startup folder files the README keeps: below KeepPaths, or a shortcut that starts a required program and nothing else.
function Test-KeptStartup($Path) {
    if (Test-KeptPath $Path) { return $true }
    if ("$Path" -notlike '*.lnk') { return $false }
    $c = Get-ShortcutCommand $Path; [bool]($c -and "$c" -notmatch $SuspectCmd -and (Test-KeptCommand $null $c))
}
function Get-StartupItems {
    Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*", 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*' -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ne 'desktop.ini' -and $_.FullName -notmatch 'CyberPatriot|CCSClient|Bluefire' } |
        Where-Object { if (Test-KeptStartup $_.FullName) { Warn "Kept, check it: startup item $($_.FullName) (a kept path or a required program in the config)"; $false }
            else { -not (Test-ReadmeNamesItem 'startup item' $_.Name "$($_.FullName) $(if ($_.Extension -eq '.lnk') { Get-ShortcutCommand $_.FullName })") } }
}
# A start-up script often only starts the real one: what a script's lines call (call, start, cmd /c, powershell -File, cscript,
# & 'x', or a line that is a path), and what those call, two levels deep. Comments and lines that only name a file do not count.
$ScriptCallRx = '(?i)^\s*@?(call|start|&|\.\s|cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|Start-Process|saps|Invoke-Item|ii|"?[A-Za-z]:\\|%)|\s-f(ile)?\s|\bStart-Process\b|\b(call|start)\s'
function Get-ScriptCallees([string]$File, [int]$Depth = 2) {
    $seen = @{ $File.ToLower() = $true }; $todo = @(@{ Path = $File; Level = 0 })
    while ($todo) {
        $cur, $todo = $todo[0], @($todo | Select-Object -Skip 1)
        if ($cur.Level -ge $Depth -or "$($cur.Path)" -notmatch "\.($ScriptExtRx)$" -or -not (Test-Path -LiteralPath $cur.Path)) { continue }
        $lines = @(Get-Content -LiteralPath $cur.Path -TotalCount 2000 -ErrorAction SilentlyContinue)
        $dir = "$($cur.Path)" -replace '\\[^\\]*$', ''
        foreach ($l in $lines) {
            if ("$l" -match '^\s*(@?rem\b|::|#|'')') { continue }
            $l = Expand-ScriptPathVars "$l" $dir
            if ($l -notmatch $ScriptCallRx -and -not (Test-SecondStageLine $l)) { continue }
            foreach ($c in @(Get-LaunchPaths "$l")) {
                if ($seen.ContainsKey($c.ToLower())) { continue }; $seen[$c.ToLower()] = $true
                [pscustomobject]@{ Path = $c; From = $cur.Path; Level = $cur.Level + 1 }
                $todo += @{ Path = $c; Level = $cur.Level + 1 }
            }
        }
    }
}
# A script's own way of naming a folder: $env:ProgramData, ${env:TEMP}, $PSScriptRoot, %~dp0 (the script's folder) become paths.
function Expand-ScriptPathVars([string]$Line, [string]$Dir) {
    $l = [regex]::Replace($Line, '(?i)\$\{?env:(\w+(?:\(x86\))?)\}?', { param($m) $v = [Environment]::GetEnvironmentVariable($m.Groups[1].Value); if ($v) { $v } else { $m.Value } })
    if ($Dir) { $l = $l -replace '(?i)%~dp0\\?', ($Dir.TrimEnd('\').Replace('$', '$$') + '\') -replace '(?i)\$PSScriptRoot\\', ($Dir.TrimEnd('\').Replace('$', '$$') + '\') }
    $l }
# A second stage: a line that names a program or script in ProgramData, a user's folder or a Temp folder counts as a call even when
# it only sets a variable or copies it (set P=..., $exe = '...'); a line that only prints it (echo, Write-Host) does not.
function Test-SecondStageLine([string]$Line) {
    if ($Line -match '(?i)^\s*@?(echo|Write-(Host|Output|Verbose)|Add-Content|Out-File)\b') { return $false }
    [bool](@(Get-LaunchPaths $Line | Where-Object { $_ -match '(?i)^[a-z]:\\(ProgramData|Users)\\|\\Temp\\' }).Count) }
# What a removed script called goes too when it is from no publisher and the README does not keep it; anything else is reported.
# The files that what stays on this machine still starts: installed services, scheduled tasks and Run entries (what this run
# removed is gone by now). A callee among them is reported, not quarantined: a kept service, task or Run entry would break.
function Get-StillRunPaths {
    $cmds = @(
        @(try { Get-CimInstance Win32_Service -ErrorAction Stop } catch { }) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ By = "service $($_.Name)"; Cmd = "$($_.PathName)" } }
        @(try { Get-ScheduledTask -ErrorAction Stop } catch { }) | Where-Object { $_ } | ForEach-Object { $t = $_; foreach ($a in @($t.Actions | Where-Object { $_ -and $_.Execute })) { [pscustomobject]@{ By = "task $($t.TaskPath)$($t.TaskName)"; Cmd = "$($a.Execute) $($a.Arguments)" } } }
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
            $v = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if ($v) { foreach ($pr in @($v.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) { [pscustomobject]@{ By = "Run entry $($pr.Name)"; Cmd = "$($pr.Value)" } } }
        })
    foreach ($c in $cmds) { foreach ($f in @(Get-LaunchPaths $c.Cmd)) { [pscustomobject]@{ Path = $f; By = $c.By } } }
}
function Remove-ScriptCallees($Callees) {
    $still = $null
    # An empty list can arrive as $null (an if/else assignment unrolls it), and @($null) holds one empty item: skip those.
    foreach ($c in @($Callees | Where-Object { $_ -and $_.Path })) {
        if (-not (Test-Path -LiteralPath $c.Path)) { continue }
        if ($null -eq $still) { $still = @(Get-StillRunPaths) }
        $by = @($still | Where-Object { $_.Path -eq $c.Path } | ForEach-Object { $_.By } | Select-Object -Unique)
        if (Test-KeptFile $c.Path) { Warn "Kept, check it: $($c.Path), called by $($c.From) (a kept path or a required program in the config)" }
        elseif (Test-ReadmeNamesItem 'file' ($c.Path -split '\\')[-1] $c.Path) { }   # warned there
        elseif ($by) { Warn "Left in place, $($by -join ', ') still runs it - check it: $($c.Path), called by $($c.From)" }
        elseif ((Get-FileTrust $c.Path) -ne 'Unsigned') { Warn "Left in place, it is signed - check it: $($c.Path), called by $($c.From)" }
        else { Move-ToQuarantine $c.Path }
    }
}
# After its task / Run entry is removed, the script or program it launched goes to C:\cp-quarantine too
# (left behind, it is still a backdoor and still scored), and so does what that script calls (Remove-ScriptCallees).
# A kept script stays, and what it calls is reported. Never touches Windows, Program Files or the scoring engine.
function Remove-LaunchTarget($CmdLine, [switch]$ScriptsOnly) {
    foreach ($f in @(Get-LaunchPaths $CmdLine -ScriptsOnly:$ScriptsOnly)) {
        $calls = @(Get-ScriptCallees $f)
        $readme = -not (Test-KeptFile $f) -and (Test-ReadmeNamesItem 'file' ($f -split '\\')[-1] $f)
        if ($readme -or (Test-KeptFile $f)) {
            if (-not $readme) { Warn "Kept, check it: $f (a kept path or a required program in the config)" }
            foreach ($c in $calls) { Warn "Kept script $($c.From) calls $($c.Path) - check it against the README" }
        } else { Move-ToQuarantine $f; Remove-ScriptCallees $calls }
    }
}
# WMI filter -> consumer bindings in root\subscription run a command on an event, with no file, task or Run key.
# Windows itself only ships the "SCM Event Log" pair; everything else is removed: the binding first, then the filter
# and consumer it joined. A consumer that runs a command or a script is never Windows' own, whatever it is called.
$WmiDefault = '^SCM Event Log (Filter|Consumer)$'
function Remove-WmiPersistence {
    $items = @(Get-WmiPersistence)
    if (-not $items) { Say '  [=] Only the Windows default WMI subscriptions' DarkGreen; return }
    Select-Items $items { "$($_.Kind): $($_.Name)" } { CanDestroy } | ForEach-Object {
        try { Remove-CimInstance -InputObject $_.Obj -ErrorAction Stop; Ok "Removed WMI $($_.Kind) $($_.Name)" } catch { Warn "WMI $($_.Kind) $($_.Name): $($_.Exception.Message)" }
    }
}
function Get-WmiPersistence {
    $ns = 'root\subscription'
    $name = { param($ref) if ("$ref" -match 'Name\s*=\s*"([^"]+)"') { $matches[1] } else { "$($ref.Name)" } }
    $bind = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
        Where-Object { (& $name $_.Filter) -notmatch $WmiDefault -or (& $name $_.Consumer) -notmatch $WmiDefault -or "$($_.Consumer) $($_.Consumer.CimClass.CimClassName)" -match '(CommandLine|ActiveScript)EventConsumer' })
    $filters = @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $WmiDefault })
    $consumers = @(Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $WmiDefault -or "$($_.CimClass.CimClassName)" -match '^(CommandLine|ActiveScript)' })
    # a consumer the README names stays, and so do its bindings and the filters only it uses
    $kept = @($consumers | Where-Object { Test-ReadmeNamesItem 'WMI consumer' "$($_.Name)" "$($_.CommandLineTemplate) $($_.ExecutablePath) $($_.ScriptFileName)" } | ForEach-Object { "$($_.Name)" })
    $kept += @($filters | Where-Object { Test-ReadmeNamesItem 'WMI filter' "$($_.Name)" '' } | ForEach-Object { "$($_.Name)" })
    if ($kept) {
        $keptBind = @($bind | Where-Object { (& $name $_.Consumer) -in $kept -or (& $name $_.Filter) -in $kept })
        $consumers = @($consumers | Where-Object { "$($_.Name)" -notin $kept })
        $filters = @($filters | Where-Object { $f = "$($_.Name)"; $f -notin $kept -and -not @($keptBind | Where-Object { (& $name $_.Filter) -eq $f }).Count })
        $bind = @($bind | Where-Object { $_ -notin $keptBind })
    }
    $items = @($bind | ForEach-Object { [pscustomobject]@{ Kind = 'binding'; Name = "$(& $name $_.Filter) -> $(& $name $_.Consumer)"; Obj = $_ } }) +
             @($filters | ForEach-Object { [pscustomobject]@{ Kind = 'filter'; Name = "$($_.Name)  [$($_.Query)]"; Obj = $_ } }) +
             @($consumers | ForEach-Object { [pscustomobject]@{ Kind = $_.CimClass.CimClassName; Name = "$($_.Name)  [$($_.CommandLineTemplate)$($_.ScriptText)]"; Obj = $_ } })
    $items | Where-Object { $_.Name -notmatch 'CyberPatriot|CCSClient|Bluefire' }
}
function Get-IfeoDebuggers {
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue |
        ForEach-Object { $d = (Get-ItemProperty $_.PSPath).Debugger; if ($d -and "$d" -notmatch 'CyberPatriot|CCSClient|Bluefire' -and -not (Test-ReadmeNamesItem "IFEO debugger on $($_.PSChildName) ->" $null "$d")) { [pscustomobject]@{ Path = $_.PSPath; Exe = $_.PSChildName; Debugger = "$d" } } }
}
# What else starts this file: a service, task or Run entry (Get-Launchers; a RunOnceEx command only when it starts this very
# file), an Image File Execution Options Debugger (64- and 32-bit view) or a SilentProcessExit MonitorProcess. Asked after the
# value that named it is gone, so only the others count.
function Get-OtherStartPoints($Path) {
    foreach ($l in @(Get-Launchers $Path)) { if ($l.Kind -ne 'run' -or (Test-StartsFile $l.Detail $Path)) { "$($l.Kind) $($l.Name)" } }
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        foreach ($k in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $d = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).Debugger; if ($d -and (Test-StartsFile "$d" $Path)) { "IFEO debugger on $($k.PSChildName)" } } }
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue)) {
        $m = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).MonitorProcess; if ($m -and (Test-StartsFile "$m" $Path)) { "SilentProcessExit monitor for $($k.PSChildName)" } }
}
# The program a removed IFEO Debugger or SilentProcessExit MonitorProcess named (and what its script calls): quarantined when it
# lies outside Windows and Program Files and nothing else starts it. One another start point still names stays with a line; a
# KeepPaths file, a required program's or one the README names stays (Remove-LaunchTarget).
function Remove-DebuggerTarget($CmdLine) {
    foreach ($f in @(Get-LaunchPaths $CmdLine)) {
        $by = @(Get-OtherStartPoints $f)
        if ($by.Count) { Warn "Kept, check it: $f (still started by $($by -join ', '))"; continue }
        Remove-LaunchTarget $f
    }
}
function Remove-IfeoDebugger($d) {
    Remove-ItemProperty $d.Path -Name Debugger; Ok "Removed IFEO debugger on $($d.Exe) -> $($d.Debugger)"
    Remove-DebuggerTarget $d.Debugger
}
# AeDebug Debugger is the post-mortem debugger. Windows uses vsjitdebugger, drwtsn32 or WerFault.
# Anything else is a program registered to run when a process crashes.
function Get-AeDebugHijacks {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug') {
        $d = (Get-ItemProperty $k -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if (-not $d) { continue }
        # a stock name counts only as the file in the Windows folder, or as Visual Studio's signed one
        $f = Get-ServiceExe $d
        if ($f -match '(?i)(^|\\)(vsjitdebugger|drwtsn32|WerFault)(\.exe)?$' -and ($f -notmatch '\\' -or $f -match "(?i)^$([regex]::Escape("$env:windir"))\\(System32|SysWOW64)\\[^\\]+$" -or (Get-FileTrust $f) -eq 'Microsoft')) { continue }
        if (Test-ReadmeNamesItem 'AeDebug debugger' $null "$d") { continue }
        [pscustomobject]@{ Path = $k; Debugger = "$d" }
    }
}
# Programs Windows starts in rare moments: Windows Error Reporting's Hangs Debugger / ReflectDebugger (when a program
# stops responding; Windows sets neither) and the SafeBoot AlternateShell (Safe Mode with Command Prompt; Windows sets cmd.exe).
function Get-RecoveryHijacks {
    $h = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs'
    foreach ($n in 'Debugger', 'ReflectDebugger') { $d = (Get-ItemProperty $h -Name $n -ErrorAction SilentlyContinue).$n
        if ($d -and "$d" -notmatch '(?i)^none$' -and -not (Test-ReadmeNamesItem "Hangs $n =" $null "$d")) { [pscustomobject]@{ Path = $h; Name = $n; Value = "$d"; Safe = $null } } }
    $s = 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot'; $a = (Get-ItemProperty $s -Name AlternateShell -ErrorAction SilentlyContinue).AlternateShell
    if ($a -and "$a".Trim() -notmatch '(?i)^cmd\.exe$' -and -not (Test-ReadmeNamesItem 'SafeBoot AlternateShell =' $null "$a")) { [pscustomobject]@{ Path = $s; Name = 'AlternateShell'; Value = "$a"; Safe = 'cmd.exe' } }
    # Winsock's AutodialDLL is loaded into every program that resolves a name; Windows' own is rasadhlp.dll in System32.
    $w = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'; $d = (Get-ItemProperty $w -Name AutodialDLL -ErrorAction SilentlyContinue).AutodialDLL
    if ($d -and -not (Test-AutodialDllOk $d) -and -not (Test-ReadmeNamesItem 'AutodialDLL =' $null "$d")) { [pscustomobject]@{ Path = $w; Name = 'AutodialDLL'; Value = "$d"; Safe = "$env:windir\System32\rasadhlp.dll"; Dll = [Environment]::ExpandEnvironmentVariables("$d".Trim().Trim('"')) } }
}
function Test-AutodialDllOk([string]$Value) {
    $v = [Environment]::ExpandEnvironmentVariables($Value.Trim().Trim('"'))
    $v -eq 'rasadhlp.dll' -or $v -eq "$env:windir\System32\rasadhlp.dll" -or $v -eq "$env:SystemRoot\System32\rasadhlp.dll"
}
# Print processors other than winprint.dll are loaded by the print spooler. Own: Windows' own entry with another DLL in it (it gets
# winprint.dll back; without the entry nothing prints). Signed: a printer maker's, left for a person. The rest goes.
function Get-ForeignPrintProcessors {
    foreach ($e in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments' -ErrorAction SilentlyContinue) {
        $dir = "$((Get-ItemProperty $e.PSPath -Name Directory -ErrorAction SilentlyContinue).Directory)"
        foreach ($k in Get-ChildItem "$($e.PSPath)\Print Processors" -ErrorAction SilentlyContinue) {
            $d = "$((Get-ItemProperty $k.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver)"; if (-not $d -or $d -match '(?i)^winprint\.dll$') { continue }
            $f = [Environment]::ExpandEnvironmentVariables($d); if ($f -notmatch '^([A-Za-z]:)?\\') { $f = "$env:windir\System32\spool\prtprocs\$dir\$f" }
            $trust = Get-FileTrust $f; $own = $k.PSChildName -eq 'winprint'
            if ($trust -eq 'Microsoft' -and -not $own) { continue }
            if (-not $own -and (Test-ReadmeNamesItem 'print processor' $k.PSChildName $f)) { continue }   # Windows' own entry gets winprint.dll back whatever the README says
            [pscustomobject]@{ Path = $k.PSPath; Name = $k.PSChildName; Driver = $d; Own = $own; Signed = $trust -eq 'Signed' }
        }
    }
}
# VerifierDlls under Image File Execution Options names a DLL loaded into that program. Windows sets none.
function Get-VerifierDlls {
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
        Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
            $v = (Get-ItemProperty $_.PSPath -Name VerifierDlls -ErrorAction SilentlyContinue).VerifierDlls
            $g = (Get-ItemProperty $_.PSPath -Name GlobalFlag -ErrorAction SilentlyContinue).GlobalFlag
            $gv = if ("$g" -match '^\d+$') { [int64]"$g" } elseif ("$g" -match '^0x([0-9a-fA-F]+)$') { [Convert]::ToInt64($matches[1], 16) } else { 0 }
            if ($v -and (Test-ReadmeNamesItem "VerifierDlls on $($_.PSChildName) ->" $null "$v")) { return }
            if ($v -or ($gv -band 0x100)) { [pscustomobject]@{ Path = $_.PSPath; Exe = $_.PSChildName; Dlls = $(if ($v) { "$v" } else { '(GlobalFlag 0x100: Application Verifier on)' }); Flag = $gv } }
        }
    }
}
# Real attack = a shell copied over the accessibility tool. (Magnify/Narrator are ScreenMagnifier/SR internally - fine.)
function Get-AccessibilityFakes {
    foreach ($exe in 'sethc', 'utilman', 'osk', 'Magnify', 'Narrator', 'DisplaySwitch', 'AtBroker') {
        $f = Get-Item "$env:windir\System32\$exe.exe" -ErrorAction SilentlyContinue
        if ($f -and $f.VersionInfo.OriginalFilename -match '^(cmd|powershell|pwsh|explorer|taskmgr|conhost|mmc)\.exe') { [pscustomobject]@{ Exe = $exe; File = $f.FullName; Orig = $f.VersionInfo.OriginalFilename } }
    }
}
# A hosts line the README keeps (config KeepHosts): one of its names or its address is in the list.
function Test-KeptHostsLine($Line, $Keep) {
    $f = @(("$Line" -replace '#.*$', '').Trim() -split '\s+' | Where-Object { $_ })
    if ($f.Count -lt 2) { return $false }
    foreach ($k in @($Keep | Where-Object { $_ })) { if ($f -contains "$k".Trim().TrimEnd('.')) { return $true } }
    $false
}
# The README's text, for checks that keep what it names: the file in config ReadmePath, else README files (.html, .htm, .txt, or a
# .url shortcut to a file on this computer) on the public and the own desktop. Tags are taken out. Read once.
$ReadmeText = $null
function Get-ReadmeText {
    if ($null -ne $script:ReadmeText) { return $script:ReadmeText }
    $files = if ($Cfg.ReadmePath) { @([Environment]::ExpandEnvironmentVariables("$($Cfg.ReadmePath)")) } else {
        @(foreach ($d in @([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('Desktop')) | Where-Object { $_ } | Select-Object -Unique) {
            if ([IO.Directory]::Exists($d)) { [IO.Directory]::GetFiles($d, '*README*') | Where-Object { $_ -match '(?i)\.(html?|txt|url)$' } } }) }
    $parts = foreach ($f in $files) {
        if (-not [IO.File]::Exists($f)) { if ($Cfg.ReadmePath) { Warn "config ReadmePath: $f is not there" }; continue }
        if ($f -match '(?i)\.url$') { $u = "$([IO.File]::ReadAllText($f))" -split '\r?\n' | Where-Object { $_ -match '^URL=file:' } | Select-Object -First 1
            $f = if ($u) { try { ([Uri]($u -replace '^URL=')).LocalPath } catch { '' } }; if (-not $f -or -not [IO.File]::Exists($f)) { continue } }
        [IO.File]::ReadAllText($f) }
    $t = (@($parts) -join "`n") -replace '(?s)<(script|style)\b.*?</\1>', ' ' -replace '<[^>]+>', ' '
    $script:ReadmeText = [Net.WebUtility]::HtmlDecode($t); $script:ReadmeText
}
# The README's words that name a persistence or start-up item (a Run value, task, service, debugger, WMI subscription, start-up
# file, swept file or program): the item's name, each path in its command and each program's file name with and without its
# extension, as whole words. A capital after a small letter starts a word too, and the words of a name may be written apart
# ("ExampleMagnifier" is also "Example Magnifier"); a single plain word only where the README writes it with a capital inside a
# sentence, as a name.
# Nothing is named by a word too short or too common to mean one program
# (windows, update, service, helper ...) or by Windows' own launchers (cmd, powershell, rundll32 ...), nor in a sentence that
# bans or removes it (prohibited, unauthorized, remove, against our policy, violates, suspicious or infected unless a scanner looks
# for it, no longer needed, must not be installed or used ...; or before the name "no <words> such as / like / including / e.g. / : / (", not "no other") unless it says
# not to remove it. An attack-style command (netcat, an encoded or downloaded PowerShell command) is never kept. Returns the README's word, or nothing.
function Get-ReadmeItemWord([string[]]$Name, [string]$Cmd, [string]$Text) {
    if (-not "$Text".Trim() -or "$Name $Cmd" -match '(?i)(?<![A-Za-z0-9])(nc|nc64|ncat|netcat|socat)(\.exe)?(?![A-Za-z0-9])|\s-e\s+\S*(cmd|powershell|sh)(\.exe)?\b|\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}|downloadstring|downloadfile|invoke-expression|\biex\b|frombase64string|mimikatz') { return }
    $launch = '^(notepad|explorer|magnify|magnifier|narrator|sethc|utilman|osk|displayswitch|atbroker|taskmgr|regedit|calc|calculator|mmc|cmd|command|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|conhost|svchost|msiexec|forfiles|schtasks|dllhost|taskhostw|certutil|bitsadmin|wmic|net|reg|sc|python|pythonw|java|javaw|node|perl|defender|firewall|userinit|winlogon|wininit|lsass|csrss|smss|spoolsv|sihost|ctfmon|taskhost|compattelrunner|appraiser)$'   # Windows' own programs: what they start is among the other paths
    # auto, autorun, load: registry setting names (Command Processor AutoRun, Windows Load), not a program's name.
    $stop = '^(auto|autorun|autostart|load|windows|microsoft|system|system32|syswow64|update|updates|updater|service|services|svc|program|programs|programdata|debugger|helper|agent|client|server|host|task|tasks|startup|start|launcher|loader|setup|install|installer|backup|sync|monitor|manager|tool|tools|script|scripts|logon|login|user|users|admin|default|runner|check|checker|scan|scanner|security|network|driver|daemon|application|app|office|file|files|data|test|main|core|local|remote|shell|cleanup|maintenance|report|config|settings|support|public|temp|appdata|roaming|desktop|documents|common|shared|run|exe|dll|bin|new|old|x64|x86|bit|the|and|for)$|' + $launch.TrimStart('^')
    $neg = '(?i)\b(prohibit\w*|unauthori[sz]ed|not\s+(be\s+)?(allowed|permitted|authori[sz]ed|approved)|forbidden|banned|illegal|malicious|malware|backdoors?|hack(ing|ers?)|remov\w*|delet\w*|uninstall\w*|disabl\w*|get\s+rid|against\s+(the|our|company)\s+([\w''-]+\s+){0,2}?(polic(y|ies)|rules)|violat(es?|ed|ing|ions?)|(?<!\b(scan|clean|detect|quarantin|protect|catch|find|block|flag)\w*\s+(for\s+|against\s+)?([\w''-]+\s+){0,3})(suspicious|infected)|no\s+longer\s+(needed|used|supported|allowed)|(must|may|should|shall|do|does)\s+not\s+(be\s+)?(install(s|ed|ing)?|us(e|es|ed|ing)|run(s|ning)?(?!\s+as\b)|play(s|ed|ing)?|ha(ve|s|d|ving)))\b'
    # only before the name: "no torrent clients like NAME", "no games (NAME, ...)", but not "no other remote tool"
    $noLike = '(?i)\bno\s+(?!other\b)([\w''-]+\s+){0,3}[\w''-]+\s*[,;]?\s*(such\s+as|like|including|e\.g\.,?|:|\()\s*([\w.+#''-]+(\s+[\w.+#''-]+){0,2}\s*(,|\bor\b|\band\b|/)\s*)*$'
    $keep = '(?i)\b(do\s+not|don''t|must\s+not|mustn''t|should\s+not|shouldn''t|never|not\s+be|cannot\s+be|can''t\s+be)\s+(\w+\s+){0,3}?(remov|delet|uninstall|disabl|stop|break|touch)'
    $e = [Environment]::ExpandEnvironmentVariables("$Cmd").Trim()
    $paths = @([regex]::Matches($e, '(?i)(?:[a-z]:\\|\\\\)(?:(?![a-z]:\\)[^"<>|*?\r\n,;])+?\.(exe|dll|com|scr|sys|cpl|ocx|cmd|bat|ps1|psm1|vbs|vbe|js|jse|wsf|hta|jar|py|lnk|msi)\b(?!\\)') | ForEach-Object { $_.Value })
    if (-not $paths.Count -and $e) { $paths = @(if ($e -match '^[A-Za-z]:\\[^"<>|*?\r\n]+$') { $e } elseif ($e -match '^"([^"]+)"') { $matches[1] } else { ($e -split '\s+')[0] }) }
    $cand = @(foreach ($p in $paths) { $leaf = ($p -split '[\\/]')[-1]; $base = $leaf -replace '\.[^.]+$', ''
            if (-not $base -or $base -match $launch) { continue }
            if ($p -match '[\\/]') { $p }; $leaf; $base })
    foreach ($n in @($Name | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })) { $cand += $n; $cand += ($n -replace '\.[A-Za-z0-9]{1,4}$', '')
        $cand += ($n -replace '(\s*[\(\[]?(v?\d+([.\-_]\d+)*|x64|x86|(32|64)-?bit)[\)\]]?)+\s*$', '') }   # a program's name without its version
    # the longest first: a path or a whole name before one word of it
    foreach ($c in @($cand | Where-Object { "$_".Trim() } | Select-Object -Unique | Sort-Object { "$_".Length } -Descending)) {
        $plain = $c -cmatch '^[A-Za-z]+$' -and $c -cnotmatch '[a-z][A-Z]'
        if ($c -match '[\\/]') { $rx = '(?<![\w\\/.-])' + [regex]::Escape($c) + '(?![\w-])' }
        else {
            $words = @($c -csplit '(?<=[a-z])(?=[A-Z])|[^A-Za-z0-9]+' | Where-Object { $_ })
            if (-not @($words | Where-Object { $_ -match '[A-Za-z]' -and $_.Length -ge 3 -and $_ -notmatch $stop }).Count) { continue }   # only common words
            $core = (@($words | Where-Object { $_ -notmatch '^(exe|dll|com|scr|sys|cmd|bat|ps1|vbs|js|lnk|msi)$' }) -join '')
            if ($core.Length -lt 4 -or ($core.Length -lt 5 -and $c -cnotmatch '[a-z][A-Z]|\d')) { continue }   # too short to mean one program
            $rx = '(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))' + (($words | ForEach-Object { [regex]::Escape($_) }) -join '[\s_.-]?') + '(?![A-Za-z0-9])'
        }
        foreach ($m in [regex]::Matches($Text, $rx, 'IgnoreCase')) {
            $from = [Math]::Max(0, $m.Index - 300)
            $pre = ($Text.Substring($from, $m.Index - $from) -split '(?<!\b(?:e\.g|i\.e))[.!?](?=\s)|\n')[-1]   # "e.g. NAME" is not a sentence's end
            $s = $pre + (($Text.Substring($m.Index, [Math]::Min(300, $Text.Length - $m.Index)) -split '(?<!\b(?:e\.g|i\.e))[.!?](?=\s)|\n')[0])
            if (($s -match $neg -or $pre -match $noLike) -and $s -notmatch $keep) { continue }   # "unauthorized tools such as ...", "remove ..."
            # one plain word counts as a name (Firefox), not as an ordinary word (notes, or Welcome at the start of a sentence)
            if ($plain -and ($m.Value -cnotmatch '^[A-Z]' -or $pre -notmatch '[A-Za-z0-9]')) { continue }
            return $m.Value
        }
    }
}
# A persistence or start-up item the README names stays, with a warning (once per item): the same rule wherever the run removes
# or switches off such an item (Get-ReadmeItemWord). Without README text nothing is kept by it.
function Test-ReadmeNamesItem([string]$What, [string[]]$Name, [string]$Cmd) {
    $t = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    if (-not $t.Trim()) { return $false }
    $w = Get-ReadmeItemWord $Name $Cmd $t; if (-not $w) { return $false }
    if ($null -eq $script:ReadmeKept) { $script:ReadmeKept = @{} }
    $id = @(@($Name | Where-Object { "$_".Trim() }) + "$Cmd".Trim())[0]
    if (-not $script:ReadmeKept.ContainsKey("$What|$id")) { $script:ReadmeKept["$What|$id"] = $w; Warn "Kept $What ${id}: the README names $w" }
    $true
}
# A hosts line whose address the README text names, or whose name it names while the address is on this network (or blocks the
# name): why it stays. A name the README names that points to an address outside the network is the usual planted redirect: $null.
function Get-ReadmeHostsReason([string]$Line, [string]$Text) {
    $f = @(("$Line" -replace '#.*$', '').Trim() -split '\s+' | Where-Object { $_ }); if ($f.Count -lt 2 -or -not "$Text".Trim()) { return }
    $tok = { param($w) "(?i)(?<![\w.:-])$([regex]::Escape($w.TrimEnd('.')))(?![\w:-]|\.\w)" }
    if ($Text -match (& $tok $f[0])) { return "the README names its address $($f[0])" }
    $near = $f[0] -match '^(10\.|127\.|0\.0\.0\.0$|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1?$|fe80:|f[cd][0-9a-f]{2}:)'
    # A name without a dot, digit or hyphen can be an ordinary word ("mail", "printer"): it counts only beside an address or the word
    # server or host ("the mail server", "files (10.0.0.4)", "host: wiki").
    $sep = '[\s:=,;()\[\]"''/]+'; $mark = '(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}|servers?|hosts?|host\s?names?)'
    $gap = "$sep(?:(?:at|on|in|is|as|via|named|called)$sep){0,2}"
    $word = $null
    foreach ($n in $f[1..($f.Count - 1)]) {
        if ($Text -notmatch (& $tok $n)) { continue }
        $w = [regex]::Escape($n.TrimEnd('.'))
        if ($n -notmatch '[.\d-]' -and $Text -notmatch "(?i)(?<![\w.:-])$mark$gap$w(?![\w:-]|\.\w)" -and $Text -notmatch "(?i)(?<![\w.:-])$w$gap$mark(?![\w-]|\.\d)") { if (-not $word) { $word = $n }; continue }
        if ($near) { return "the README names $n" }; Warn "hosts: the README names $n, but this line sends it to $($f[0]), outside this network - removed; put it in KeepHosts if the README gives that address: $Line"; return
    }
    if ($word) { Warn "hosts: the README writes $word only as an ordinary word (not beside an address or the word server or host) - removed; put it in KeepHosts if the README means this host: $Line" }
}
# Every active line except localhost's own, the ones the README keeps (KeepHosts) and the ones whose host the README names goes; a
# copy of the file is kept first.
function Repair-HostsFile($Path = "$env:windir\System32\drivers\etc\hosts") {
    if (-not (Test-Path -LiteralPath $Path)) { Say '  [=] no hosts file' DarkGreen; return }
    $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop | Where-Object { $_ -match '^\s*[^#\s]' })
    $local = @($lines | Where-Object { $_ -match '^\s*(127\.0\.0\.1|::1)\s+localhost\s*(#.*)?$' -or (Test-KeptHostsLine $_ $Cfg.KeepHosts) })
    @($local | Where-Object { $_ -notmatch '\slocalhost\s*(#.*)?$' }) | ForEach-Object { Say "  [=] hosts: kept for the README: $_" DarkGreen }
    $active = @($lines | Where-Object { $_ -notin $local })
    $readme = if ($active) { Get-ReadmeText }
    foreach ($l in @($active)) { $why = Get-ReadmeHostsReason $l $readme; if ($why) { Warn "hosts: kept, $why (add it to KeepHosts when it is right, or remove the line by hand): $l"; $local += $l } }
    $active = @($active | Where-Object { $_ -notin $local })
    if (-not $active) { Say '  [=] hosts file clean' DarkGreen; return }
    $active | ForEach-Object { Warn "hosts: $_" }
    if (-not (Ask 'Reset hosts file to default?' $true)) { return }
    New-Item 'C:\cp-quarantine' -ItemType Directory -Force | Out-Null
    $copy = Join-Path 'C:\cp-quarantine' (($Path -replace '[:\\]', '_') + '.before'); $n = 1; while (Test-Path -LiteralPath $copy) { $n++; $copy = $copy -replace '\.before\d*$', ".before$n" }
    Copy-Item -LiteralPath $Path $copy -Force -ErrorAction Stop
    [IO.File]::SetAttributes($Path, 'Normal')   # hidden, system or read-only: Get-Item does not even find a hidden file
    [IO.File]::WriteAllLines($Path, [string[]](@('# localhost name resolution is handled within DNS itself.') + $local), [Text.Encoding]::ASCII)
    ipconfig /flushdns | Out-Null; Ok "hosts file reset (the old one: $copy)"
}
# A flagged process that is not killed: its program lies under a kept path or belongs to a required program, or the README names it
# (Test-ReadmeNamesItem: never netcat). Both warn.
function Test-KeptProcess([string]$Name, [string]$File) {
    if (Test-KeptFile $File) { Warn "Kept, check it: process $Name ($File) belongs to a kept path or a required program (config)"; return $true }
    Test-ReadmeNamesItem 'process' $Name $File
}
# Everyone, Anonymous, Authenticated Users, Guests and the Guest account: on a kept share none of them may change anything.
$OpenShareSids = '^(S-1-1-0|S-1-5-7|S-1-5-11|S-1-5-32-546|S-1-5-21-.*-501)$'
$OpenShareNames = '(?i)^(.*\\)?(Everyone|ANONYMOUS LOGON|Authenticated Users|Guests|Guest)$'
# Everyone and Authenticated Users: a Deny for them locks the share's own users out. A Deny for Anonymous or Guests protects it.
$LockOutSids = '^(S-1-1-0|S-1-5-11)$'
$LockOutNames = '(?i)^(.*\\)?(Everyone|Authenticated Users)$'
# The SID of an account (a name or an IdentityReference), or the name itself when it cannot be translated.
function Get-ShareAccountSid($Ref) {
    try { $(if ($Ref -is [string]) { [Security.Principal.NTAccount]$Ref } else { $Ref }).Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$Ref" }
}
function Test-OpenShareAccount($Ref) { (Get-ShareAccountSid $Ref) -match $OpenShareSids -or "$Ref" -match $OpenShareNames }
function Test-LockOutAccount($Ref) { (Get-ShareAccountSid $Ref) -match $LockOutSids -or "$Ref" -match $LockOutNames }
# What the README says about who uses the share: the config's accounts and groups (and this computer's own groups) that a README
# sentence naming the share, or its folder, names too. A read-only sentence ("read-only", "only read", "read access") gives them
# Read, and Everyone keeps Read when it says everyone or all users; another sentence gives them Change ("alice and bob work in the
# Projects share"), unless it keeps them out ("bob must not have access"); "must not lose access" or "do not stop alice" keeps them in,
# and a sentence with except, but or only beside the names takes nobody out and is shown as an error for a person to decide.
function Get-ShareReadmeAccounts($Share) {
    $r = [pscustomobject]@{ Change = @(); Read = @(); Denied = @(); EveryoneRead = $false; ReadOnly = $false }
    $t = "$(if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { Get-ReadmeText })"; if (-not $t.Trim()) { return $r }
    $names = @(@($Cfg.Admins) + @($Cfg.Users) + @(if ($Cfg.Groups -is [Collections.IDictionary]) { $Cfg.Groups.Keys }) +
        @(try { Get-LocalGroup -ErrorAction Stop | Where-Object { "$($_.SID)" -match '^S-1-5-21-' } | ForEach-Object { $_.Name } } catch { }) | Where-Object { "$_".Trim() } | Select-Object -Unique)
    $rx = '(?i)(?<![\w$\\-])' + [regex]::Escape("$($Share.Name)") + '(?![\w$-])'; $path = "$($Share.Path)".TrimEnd('\')
    $neg = '(?i)\b(not|never|no\s+longer)\s+(\w+\s+){0,2}?(have|get|need|use|access|allowed|permitted|given)\b'
    $ro = '(?i)\bread[\s-]?only\b|\bonly\s+(be\s+)?read\b|\bread\s+access\b'
    $keepNeg = '(?i)(\bnot|\bnever|n''t)\s+(\w+\s+){0,2}?(los(e|es|ing|t)|stop\w*|block\w*|prevent\w*|remov\w*|revok\w*)\b'
    foreach ($s in "$t" -split '(?<=[.!?])\s+|\r?\n') {
        if ($s -notmatch $rx -and -not ($path -and $s.IndexOf($path, [StringComparison]::OrdinalIgnoreCase) -ge 0)) { continue }
        $in = @($names | Where-Object { $s -match ('(?i)(?<![\w.\\-])' + [regex]::Escape("$_") + '(?![\w-])') })
        $isRo = $s -match $ro; $bare = $s -replace $ro, ' '   # "read-only" and "only read" are no "only" beside a name
        $near = @($in | Where-Object { $e = [regex]::Escape("$_"); $bare -match "(?i)\b(except|but|only)\s+(\w+\s+){0,2}?$e(?![\w-])|(?<![\w.\\-])$e\s+(\w+\s+){0,2}?(except|but|only)\b" })
        if ($in.Count -and $near.Count) {
            # "nobody except alice", "alice but not bob": who is in and who is out is for a person to decide; nobody is taken out
            Show-ShareError "Share $($Share.Name): a README sentence names $($in -join ', ') with except, but or only - nobody taken out, $(if ($isRo) { 'Read' } else { 'Change' }) for them; decide by hand: $($s.Trim())"
            if ($isRo) { $r.ReadOnly = $true; $r.Read += $in } else { $r.Change += $in }
        }
        elseif ($s -match $keepNeg) { if ($isRo) { $r.ReadOnly = $true; $r.Read += $in } else { $r.Change += $in } }   # "must not lose access": they keep it
        elseif ($s -match $neg) { $r.Denied += $in }
        elseif ($isRo) { $r.ReadOnly = $true; $r.Read += $in; if ($s -match '(?i)\b(everyone|everybody|all\s+(the\s+)?(users|staff|employees))\b') { $r.EveryoneRead = $true } }
        else { $r.Change += $in }
    }
    $r.Denied = @($r.Denied | Select-Object -Unique)
    $r.Change = @($r.Change | Where-Object { $_ -notin $r.Denied } | Select-Object -Unique); $r.Read = @($r.Read | Where-Object { $_ -notin $r.Change -and $_ -notin $r.Denied } | Select-Object -Unique); $r
}
# The accounts a README sentence keeps out of a share ("bob must not have access to it") lose their own Allow entries on the share
# and on its folder and the files in it (inherited ones go with the folder's).
function Remove-ShareDeniedAccounts($Name, $Path, $Access, $Items, [string[]]$Denied) {
    $is = { param($ref) ("$ref" -replace '^.*\\') -in $Denied }
    Warn "Share ${Name}: the README keeps $($Denied -join ', ') out of it - no Change or Read for them, their own entries taken out"
    foreach ($a in @($Access | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and (& $is $_.AccountName) })) {
        Revoke-SmbShareAccess -Name $Name -AccountName $a.AccountName -Force | Out-Null; Ok "Share ${Name}: removed Allow $($a.AccessRight) for $($a.AccountName) (the README keeps them out)"
    }
    foreach ($i in @($Items | Where-Object { $_ })) {
        foreach ($ref in @(@((Get-Acl -LiteralPath $i.FullName -ErrorAction SilentlyContinue).Access) | Where-Object { $_ -and "$($_.AccessControlType)" -eq 'Allow' -and -not $_.IsInherited -and (& $is $_.IdentityReference) } | ForEach-Object { "$($_.IdentityReference)" } | Select-Object -Unique)) {
            icacls $i.FullName /remove:g $ref /Q | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "$($i.FullName): removed the entries of $ref (the README keeps them out)" } else { Warn "$($i.FullName): icacls /remove:g $ref failed ($LASTEXITCODE)" }
        }
    }
}
# The files and folders of a share, without following a junction or symbolic link out of it (a reparse point is skipped).
function Get-ShareTreeItems($Root) {
    $top = Get-Item -LiteralPath $Root -Force -ErrorAction SilentlyContinue; if (-not $top) { return }
    $top; $stack = [Collections.Generic.Stack[string]]::new(); $stack.Push($top.FullName)
    while ($stack.Count) {
        foreach ($c in @(Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction SilentlyContinue)) {
            if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { Info "$($c.FullName): a link (junction or symbolic link) - not followed, its rights not changed"; continue }
            $c; if ($c.PSIsContainer) { $stack.Push($c.FullName) }
        }
    }
}
# The accounts that a required service uses a folder with: the app pool (IIS AppPool\<name>) of each IIS site or application whose
# physical path is in it, the FTP service for an FTP site's root in it, and the account (StartName) of each service that is not
# disabled whose program or command line is in it. They may be able to write there only through Authenticated Users or Everyone.
function Get-FolderServiceAccounts([string]$Folder) {
    $f = $Folder.TrimEnd('\'); $in = { param($p) $p = [Environment]::ExpandEnvironmentVariables("$p").TrimEnd('\'); $p -and ($p -eq $f -or $p.StartsWith("$f\", [StringComparison]::OrdinalIgnoreCase)) }
    $acc = @()
    if (Get-Command $AppCmd -ErrorAction SilentlyContinue) {
        $apps = @(& $AppCmd list app | ForEach-Object { if ("$_" -match '^APP "([^"]+)" \(applicationPool:([^)]+)\)') { [pscustomobject]@{ Name = $matches[1].TrimEnd('/'); Pool = $matches[2] } } })
        $ftp = @(& $AppCmd list site | ForEach-Object { if ("$_" -match '^SITE "([^"]+)".*bindings:[^)]*\bftp/') { $matches[1] } })
        foreach ($l in @(& $AppCmd list vdir)) {
            if ("$l" -notmatch '^VDIR "([^"]+)" \(physicalPath:([^)]+)\)' -or -not (& $in $matches[2])) { continue }
            $v = $matches[1].TrimEnd('/')
            if ($ftp -contains ($v -split '/')[0]) { $acc += 'NT SERVICE\ftpsvc'; continue }
            $app = @($apps | Where-Object { $v -eq $_.Name -or $v.StartsWith("$($_.Name)/") } | Sort-Object { $_.Name.Length } -Descending)[0]
            if ($app) { $acc += "IIS AppPool\$($app.Pool)" }
        }
    }
    foreach ($s in @(@(try { Get-CimInstance Win32_Service -ErrorAction Stop } catch { }) | Where-Object { "$($_.StartMode)" -ne 'Disabled' -and "$($_.StartName)" -and "$($_.StartName)" -notmatch '^(LocalSystem|NT AUTHORITY\\SYSTEM)$' })) {
        $e = [Environment]::ExpandEnvironmentVariables("$($s.PathName)")
        if ($e.IndexOf("$f\", [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $e -match ('(?i)(^|[\s"=])' + [regex]::Escape($f) + '("|\s|$)')) { $acc += "$($s.StartName)" }
    }
    @($acc | Select-Object -Unique)
}
# An error the person has to see: red on screen, [!] in the log and the error report.
function Show-ShareError($m) { Say "  [!] $m" Red; Add-Content $Log "[!] $m" -ErrorAction SilentlyContinue }
# Takes out the Allow entries in $Write (objects with Path, Ace, Sid). A required service's accounts get Modify by name first; when
# that fails, the Everyone and Authenticated Users entries stay.
function Remove-ShareWriteEntries($Root, $Write) {
    $keepBroad = $false
    if (@($Write | Where-Object { Test-LockOutAccount $_.Ace.IdentityReference }).Count) {
        foreach ($u in @(Get-FolderServiceAccounts $Root)) {
            icacls $Root /grant "${u}:(OI)(CI)M" /Q | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "${Root}: $u = Modify (a required service uses this folder)" } else { $keepBroad = $true; Warn "${Root}: could not give $u Modify (icacls $LASTEXITCODE) - the Everyone and Authenticated Users entries stay; the service may write only through them" }
        }
    }
    if (@($Write | Where-Object { $_.Ace.IsInherited -and -not ($keepBroad -and (Test-LockOutAccount $_.Ace.IdentityReference)) }).Count) {
        icacls $Root /inheritance:d /Q | Out-Null
        if ($LASTEXITCODE -eq 0) { Ok "${Root}: inheritance off (the rest copied), the parent folder let Everyone, Anonymous or Guests write" } else { Warn "${Root}: icacls /inheritance:d failed ($LASTEXITCODE)" }
    }
    foreach ($g in @($Write | Group-Object Path, Sid)) {
        $w = $g.Group[0]; $id = if ($w.Sid -match '^S-1-') { "*$($w.Sid)" } else { "$($w.Ace.IdentityReference)" }
        if ($keepBroad -and (Test-LockOutAccount $w.Ace.IdentityReference)) { Warn "$($w.Path): $($w.Ace.IdentityReference) keeps $($w.Ace.FileSystemRights) (a required service may need it)"; continue }
        icacls $w.Path /remove:g $id /Q | Out-Null
        if ($LASTEXITCODE -eq 0) { Ok "$($w.Path): removed $(@($g.Group | ForEach-Object { "$($_.Ace.FileSystemRights)" }) -join ', ') for $($w.Ace.IdentityReference)" } else { Warn "$($w.Path): icacls /remove:g $id failed ($LASTEXITCODE)" }
    }
}
# A share that stays (the README names it, or KeepShares keeps it) whose SHARE permissions give Everyone, Anonymous, Authenticated
# Users or Guests Change or Full stays shared, closed: those accounts go from its share permissions (a Deny only for Everyone or
# Authenticated Users, which locks users out; one for Anonymous or Guests protects and stays) and their write entries from the
# folder (an inherited one: inheritance is turned off first, copying the rest); the accounts or groups the README names for the share
# get Change (Modify on the folder), those a read-only sentence names Read, Everyone keeps Read when that sentence says everyone,
# else the config's Admins and Users get Change (never after a read-only sentence); Administrators keep Full. When only the folder
# lets them write (the share gives them Read or nothing), the share permissions stay and only the folder's own (not inherited)
# write entries of Everyone, Anonymous and Guests go: the smaller of the two rights is what a share user gets. A drive root and
# Windows' own folders keep their rights (only the share's change). Nothing is deleted; the old share permissions go to the log.
# Windows' own shares and printers are left alone, and a share in config Shares is set by Set-ReadmeShare (step 30).
function Repair-OpenKeptShares {
    $readme = @($Cfg.Shares | ForEach-Object { $_.Name } | Where-Object { $_ }); $admins = if ($AdminGrp) { $AdminGrp } else { 'Administrators' }
    $everyone = try { ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value } catch { 'Everyone' }
    $sys = '(?i)^[A-Za-z]:\\((Windows|Program Files|Program Files \(x86\)|ProgramData|Users)\\?)?$'
    $kept = @(@(try { Get-SmbShare -ErrorAction Stop } catch { }) | Where-Object { $_.Path -and "$($_.ShareType)" -notmatch 'Print' -and "$($_.Name)" -notmatch '^([A-Z]\$|ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL)$' -and $_.Name -notin $readme -and (Test-KeptShare $_) })
    if (-not $kept.Count) { return }
    Head 'Kept shares: nobody but their users may change them'
    foreach ($s in $kept) {
        $name = $s.Name; $path = "$($s.Path)"; if ($path -notmatch '^[A-Za-z]:\\$') { $path = $path.TrimEnd('\') }   # "C:" is the drive's current folder, "C:\" its root
        $own = $path -match $sys -or @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $(if ($env:SystemDrive) { "$env:SystemDrive\Users" }) | Where-Object { $_ -and $_.TrimEnd('\') -eq $path.TrimEnd('\') }).Count
        $acc = @(Get-SmbShareAccess -Name $name -ErrorAction SilentlyContinue)
        $open = @($acc | Where-Object { Test-OpenShareAccount "$($_.AccountName)" })
        $shareOpen = @($open | Where-Object { "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -match 'Full|Change' }).Count
        $items = if (-not $own -and (Test-Path -LiteralPath $path)) { @(Get-ShareTreeItems $path) }
        $write = @(foreach ($i in @($items | Where-Object { $_ })) {
            foreach ($ace in @((Get-Acl -LiteralPath $i.FullName -ErrorAction SilentlyContinue).Access)) {
                if ($ace -and "$($ace.AccessControlType)" -eq 'Allow' -and ([int64]$ace.FileSystemRights -band 0x500D0156) -and (Test-OpenShareAccount $ace.IdentityReference) -and
                    (-not $ace.IsInherited -or ($shareOpen -and $i.FullName -eq $items[0].FullName))) { [pscustomobject]@{ Path = $i.FullName; Ace = $ace; Sid = Get-ShareAccountSid $ace.IdentityReference } }
            } })
        $rd = Get-ShareReadmeAccounts $s
        if ($rd.Denied.Count) { Remove-ShareDeniedAccounts $name $path $acc $(if (-not $own) { $items }) $rd.Denied }
        if (-not $shareOpen) {
            # only the folder: its own entries of Everyone, Anonymous and Guests; Authenticated Users writing is Windows' normal folder right
            $write = @($write | Where-Object { -not $_.Ace.IsInherited -and $_.Sid -notmatch '^S-1-5-11$' -and "$($_.Ace.IdentityReference)" -notmatch '(?i)Authenticated Users$' })
            if (-not $write.Count) { Say "  [=] Share $name -> $path : Everyone, Anonymous and Guests cannot change it" DarkGreen; continue }
            Warn "Share $name -> $path : its share permissions give Everyone, Anonymous and Guests no Change, but the folder lets them write - share permissions left as they are, their own write entries in the folder taken out"
            Remove-ShareWriteEntries $path $write; continue
        }
        $old = @($acc | ForEach-Object { "$($_.AccountName) $($_.AccessControlType) $($_.AccessRight)" }) -join ', '
        $who = @($rd.Change); $read = @($rd.Read); $why = 'the README names them for this share'
        if (-not $who.Count -and -not $rd.ReadOnly) { $who = @(@($Cfg.Admins) + @($Cfg.Users) | Where-Object { "$_".Trim() -and $_ -notin $rd.Denied } | Select-Object -Unique); $why = "the README names nobody for it: the config's Admins and Users$(if ($rd.Denied.Count) { " but $($rd.Denied -join ', ')" })" }
        elseif (-not $who.Count) { $why = 'the README says read-only' }
        Warn "Share $name -> $path is kept but Everyone, Anonymous or Guests could change it ($old): closed, Change for $(if ($who.Count) { $who -join ', ' } else { 'nobody' })$(if ($read.Count) { ", Read for $($read -join ', ')" })$(if ($rd.EveryoneRead) { ", Read for $everyone" }) ($why), $admins Full - check that its users can still work in it"
        foreach ($a in $open) {
            if ("$($a.AccessControlType)" -eq 'Deny') {
                if (-not (Test-LockOutAccount "$($a.AccountName)")) { Say "  [=] Share ${name}: Deny $($a.AccessRight) for $($a.AccountName) stays (it protects the share)" DarkGreen; continue }
                Unblock-SmbShareAccess -Name $name -AccountName $a.AccountName -Force | Out-Null
            } else { Revoke-SmbShareAccess -Name $name -AccountName $a.AccountName -Force | Out-Null }
            Ok "Share ${name}: removed $($a.AccessControlType) $($a.AccessRight) for $($a.AccountName)"
        }
        $grants = @($who | ForEach-Object { [pscustomobject]@{ Who = $_; Share = 'Change'; Folder = 'M'; Says = 'Modify' } }) + @($read | ForEach-Object { [pscustomobject]@{ Who = $_; Share = 'Read'; Folder = 'RX'; Says = 'Read' } }) +
            @(if ($rd.EveryoneRead) { [pscustomobject]@{ Who = $everyone; Share = 'Read'; Folder = 'RX'; Says = 'Read'; Id = '*S-1-1-0' } })
        foreach ($g in $grants) {
            try { Grant-SmbShareAccess -Name $name -AccountName $g.Who -AccessRight $g.Share -Force -ErrorAction Stop | Out-Null; Ok "Share ${name}: $($g.Who) = $($g.Share)" } catch { Warn "Share ${name}: could not give $($g.Who) $($g.Share) ($($_.Exception.Message))" }
        }
        Grant-SmbShareAccess -Name $name -AccountName $admins -AccessRight Full -Force | Out-Null; Ok "Share ${name}: $admins = Full"
        if ($own) { Show-ShareError "Share ${name}: its folder $path is a drive root or one of Windows' own folders - only the share permissions were changed, the folder's rights NOT: share a folder of its own instead"; continue }
        if (-not $items) { Warn "Share ${name}: its folder $path is not there"; continue }
        Remove-ShareWriteEntries $path $write
        foreach ($g in $grants) {
            $id = if ($g.Id) { $g.Id } else { $g.Who }
            icacls $path /grant "${id}:(OI)(CI)$($g.Folder)" /Q | Out-Null; if ($LASTEXITCODE -eq 0) { Ok "${path}: $($g.Who) = $($g.Says)" } else { Warn "${path}: could not give $($g.Who) $($g.Says) (icacls $LASTEXITCODE)" }
        }
        icacls $path /grant '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null; if ($LASTEXITCODE -eq 0) { Ok "${path}: Administrators = Full" } else { Warn "${path}: could not give Administrators Full (icacls $LASTEXITCODE)" }
    }
}
function Invoke-Review {
    Head 'Non-default SMB shares'
    # The Server service may be off (FileSharing = 'off'): no shares then, and the rest of the review still runs.
    Select-Items (@(try { Get-SmbShare -ErrorAction Stop } catch { }) | Where-Object { -not (Test-KeptShare $_) }) { "$($_.Name) -> $($_.Path)" } { $true } |
        ForEach-Object {   # folder and permissions go to the log: a forensics question can ask for them
            $acc = @(Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue | ForEach-Object { "$($_.AccountName) $($_.AccessControlType) $($_.AccessRight)" }) -join ', '
            Remove-SmbShare -Name $_.Name -Force; Ok "Removed share $($_.Name) -> $($_.Path) ($acc)"
        }
    Repair-OpenKeptShares

    # !! = netcat by name, or an UNSIGNED program running from C:\Windows (renamed netcat, e.g. System32\mfc.exe).
    Head 'Processes: backdoors (!!) and everything outside C:\Windows'
    $nc = '^(nc|nc64|ncat|netcat|socat)$'; $sig = @{}
    $procs = Get-Process | Where-Object { ($_.Path -and $_.Path -notmatch '\\Windows Defender\\|CyberPatriot|CCSClient|Bluefire') -or $_.ProcessName -match $nc } | ForEach-Object {
        $bad = $_.ProcessName -match $nc
        $path = "$($_.Path)"   # read once: Path is looked up on each access and is empty once the process has exited
        if (-not $bad -and $path -match '^C:\\Windows\\') {
            if (-not $sig.ContainsKey($path)) { $sig[$path] = "$((Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue).Status)" }
            if ($sig[$path] -eq 'Valid') { return }   # signed Windows binary
            $bad = $true
        }
        $_ | Add-Member NoteProperty Bad $bad -PassThru | Add-Member NoteProperty FilePath $path -PassThru
    } | Sort-Object ProcessName
    foreach ($x in @($procs | Where-Object { $_.Bad -and $_.FilePath })) { if (Test-KeptProcess $x.ProcessName $x.FilePath) { $x.Bad = $false } }
    Select-Items $procs { "{0}{1,-28} pid {2,-6} {3}" -f $(if ($_.Bad) { '!! ' } else { '' }), $_.ProcessName, $_.Id, $_.Path } { $_.Bad -and (CanDestroy) } |
        ForEach-Object {
            Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue; Ok "Killed process $($_.ProcessName) ($($_.Id))"
            if ($_.Bad -and $_.FilePath) { Start-Sleep -Milliseconds 300; Move-ToQuarantine $_.FilePath }   # Path is empty once the process is killed
        }

    Head 'Run / RunOnce registry entries'
    $runs = @(Get-RunEntries)
    foreach ($r in $runs) { if ((Test-Suspect "$($r.Cmd)" '') -and (Test-KeptCommand $r.Name $r.Cmd)) { Warn "Kept, check it: autorun $($r.Name) = $($r.Cmd) (a kept path or a required program in the config)" } }
    Select-Items $runs { "$(if ($_.User) { "[$($_.User)] " })$($_.Name) = $($_.Cmd)" } { (CanDestroy) -and (Test-SuspectRun $_) } | ForEach-Object { Remove-RunEntry $_; Remove-LaunchTarget $_.Cmd }

    Head 'Startup folders'
    Select-Items (Get-StartupItems) { $_.FullName } { CanDestroy } | ForEach-Object {
        $item = $_.FullName   # a shortcut's target and what it calls, or what a script in the folder calls
        $calls = if ($_.Extension -eq '.lnk') { @(Get-LaunchPaths (Get-ShortcutCommand $item) | ForEach-Object { [pscustomobject]@{ Path = $_; From = $item; Level = 1 }; Get-ScriptCallees $_ 1 }) } else { @(Get-ScriptCallees $item) }
        Move-ToQuarantine $item; Remove-ScriptCallees $calls }

    Head 'Scheduled tasks: all outside \Microsoft\, and odd ones under it'
    $tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -or $_.TaskPath -like '\Microsoft\Windows\PowerShell\ScheduledJobs\*' -or (Test-SuspectTask $_) })
    foreach ($t in $tasks) {
        if ($t.TaskPath -like '\Microsoft\Windows\PowerShell\ScheduledJobs\*') { Warn "PowerShell scheduled job, check it: $($t.TaskName) (Get-ScheduledJob shows what it runs)" }
        elseif (-not (Test-SuspectTask $t) -and @($t.Actions | Where-Object { @(Get-LaunchPaths "$($_.Execute) $($_.Arguments)").Count }).Count -and "$($t.TaskName) $($t.Actions.Execute)" -notmatch 'CyberPatriot|CCSClient|Bluefire') { Warn "Kept, check it: task $($t.TaskPath)$($t.TaskName) -> $($t.Actions.Execute) $($t.Actions.Arguments) (a kept path or a required program in the config)" }
    }
    Select-Items $tasks {
        "{0}{1}  ->  {2} {3}" -f $_.TaskPath, $_.TaskName, ($_.Actions.Execute -join ';'), ($_.Actions.Arguments -join ';')
    } { (CanDestroy) -and (Test-SuspectTask $_) } | ForEach-Object {
        Save-TaskDefinition $_
        $_ | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue   # piping the object works for root-folder tasks too
        if (Get-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue) { Warn "Could not delete scheduled task $($_.TaskPath)$($_.TaskName)" }
        else { Ok "Deleted scheduled task $($_.TaskPath)$($_.TaskName)"; Remove-LaunchTarget "$($_.Actions.Execute) $($_.Actions.Arguments)" }
    }

    Head 'Image File Execution Options debuggers (sticky-keys style backdoors)'
    Select-Items (Get-IfeoDebuggers) { "$($_.Exe) -> $($_.Debugger)" } { CanDestroy } | ForEach-Object { Remove-IfeoDebugger $_ }
    Head 'AeDebug debugger, print processors, and verifier DLLs'
    Select-Items (Get-AeDebugHijacks) { "AeDebug -> $($_.Debugger)" } { CanDestroy } | ForEach-Object {
        Remove-ItemProperty $_.Path -Name Debugger -ErrorAction SilentlyContinue
        Set-ItemProperty $_.Path -Name Auto -Value '0' -Type String -ErrorAction SilentlyContinue
        Ok "Removed AeDebug Debugger (it was not a Windows post-mortem debugger)"
    }
    Select-Items (Get-RecoveryHijacks) { "$(Split-Path $_.Path -Leaf) $($_.Name) -> $($_.Value)" } { CanDestroy } | ForEach-Object {
        if ($_.Safe) { Set-ItemProperty $_.Path -Name $_.Name -Value $_.Safe -Type String; Ok "$($_.Name) set back to $($_.Safe) (was $($_.Value))" }
        else { Remove-ItemProperty $_.Path -Name $_.Name -ErrorAction SilentlyContinue; Ok "Removed $(Split-Path $_.Path -Leaf) $($_.Name) (was $($_.Value))" }
        Remove-LaunchTarget $_.Value -ScriptsOnly
        if ($_.Dll) { Remove-LaunchTarget $_.Dll }   # the DLL it named, when it lies outside Windows
    }
    Select-Items (Get-ForeignPrintProcessors) { "Print processor $($_.Name) -> $($_.Driver)" } { CanDestroy } | ForEach-Object {
        if ($_.Own) { Set-ItemProperty $_.Path -Name Driver -Value 'winprint.dll' -Type String; Ok "Print processor $($_.Name) uses Windows' own winprint.dll again (was: $($_.Driver)); takes effect after a restart" }
        elseif ($_.Signed) { Warn "Print processor $($_.Name) kept, its DLL is signed by another vendor - check it against the README: $($_.Driver)" }
        else { Remove-Item $_.Path -Recurse -Force; Ok "Removed print processor $($_.Name) ($($_.Driver))" }
    }
    Select-Items (Get-VerifierDlls) { "VerifierDlls on $($_.Exe) -> $($_.Dlls)" } { CanDestroy } | ForEach-Object {
        Remove-ItemProperty $_.Path -Name VerifierDlls -ErrorAction SilentlyContinue; Ok "Removed VerifierDlls on $($_.Exe)"
        if ($_.Flag -band 0x100) { $f = $_.Flag -band (-bnot 0x100)
            if ($f) { Set-ItemProperty $_.Path GlobalFlag ([int]$f) -Type DWord } else { Remove-ItemProperty $_.Path -Name GlobalFlag -ErrorAction SilentlyContinue }
            Ok "Cleared the Application Verifier flag (GlobalFlag 0x100) on $($_.Exe)" }
    }
    Head 'Accessibility tools replaced by a shell (sethc, utilman, osk...)'
    foreach ($f in @(Get-AccessibilityFakes)) {
        Warn "$($f.Exe).exe is really $($f.Orig) (accessibility backdoor)"
        if (CanDestroy "restore $($f.File) with sfc") {
            Info "sfc /scanfile=$($f.File) (can take a minute)"
            sfc.exe "/scanfile=$($f.File)" | Out-Null; $code = $LASTEXITCODE
            if (@(Get-AccessibilityFakes | Where-Object { $_.File -eq $f.File }).Count) { Warn "$($f.Exe).exe is still not the original after sfc (exit $code) - restore it by hand: sfc /scannow" }
            else { Ok "Restored $($f.File) with sfc /scanfile" }
        }
    }

    Head 'WMI event subscriptions (fileless persistence)'
    Remove-WmiPersistence
    [void](Wait-Wmi)

    Head 'hosts file'
    try { Repair-HostsFile } catch { Warn "hosts file: $($_.Exception.Message) - clean it by hand" }   # the checks below still run

    Head 'Renamed tools in the Windows folders (netcat under another name)'
    Find-RenamedTools

    Head 'Listening TCP ports -> program, file, signature (3 snapshots)'
    Show-Listeners
}

# ==============================================================================
# 11. Windows features
# ==============================================================================
$WantFeatures = @()
$BadFeatures = 'SMB1Protocol', 'SMB1Protocol-Client', 'SMB1Protocol-Server', 'TelnetClient', 'TFTP', 'SimpleTCP',
               'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2', 'Internet-Explorer-Optional-amd64',
               'IIS-WebServerRole', 'IIS-WebServer', 'IIS-FTPServer', 'IIS-FTPSvc', 'WorkFolders-Client', 'Printing-Foundation-LPDPrintService',
               'TelnetServer', 'SNMP', 'WMISnmpProvider', 'RasRip', 'ServicesForNFS-ClientOnly', 'ClientForNFS-Infrastructure', 'NFS-Administration'

# A Windows feature the README requires stays: RequiredApps names it as 'feature:TelnetClient' or by its own name ('Telnet
# Client', 'TelnetClient'). Returns the feature list without those.
function Select-NotRequiredFeatures([string[]]$Bad, [string[]]$Required) {
    $want = @($Required | ForEach-Object { ("$_".Trim() -replace '^(?i)(windows\s+)?feature:\s*', '') -replace '[\s-]', '' } | Where-Object { $_ })
    @($Bad | Where-Object { ($_ -replace '-', '') -notin $want })
}

# Runs Disable-BadFeatures in its own window, with this session's (possibly README-edited) feature list.
function Start-FeatureRemoval { Start-InNewWindow 'Windows features' "`$BadFeatures = $(ConvertTo-PSList $BadFeatures); `$WantFeatures = @($(ConvertTo-PSList @($WantFeatures | Where-Object { $_ }))); Disable-BadFeatures" }

function Disable-BadFeatures {
    Info 'Reading optional features (takes a moment)...'
    # DISM serves one caller at a time (0x80010108 when the main run asks at the same moment): retry instead of giving up.
    $on = Invoke-WithRetry { Get-WindowsOptionalFeature -Online -ErrorAction Stop } 'Reading optional features' | Where-Object { $_.State -eq 'Enabled' -and $_.FeatureName -in $BadFeatures }
    Select-Items $on { $_.FeatureName } { $true } | ForEach-Object {
        $name = $_.FeatureName
        try {
            Invoke-WithRetry { Disable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null } "Disabling feature $name"
            Ok "Disabled feature $name"
        } catch { Warn "Could not disable feature ${name}: $($_.Exception.Message.Trim())" }
    }
    # Features the README requires (Internet Explorer): turn them on if they are off.
    foreach ($f in @($WantFeatures | Where-Object { $_ })) {
        $st = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
        if (-not $st) { Warn "README needs feature $f but this Windows does not offer it - install it by hand"; continue }
        if ($st.State -eq 'Enabled') { Say "  [=] $f stays on (README)" DarkGreen; continue }
        Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart -WarningAction SilentlyContinue | Out-Null
        Ok "Enabled feature $f (README requires it; reboot to finish)"
    }
    Info 'Reboot to finish feature changes.'
}

# ==============================================================================
# 17. Network adapters
# ==============================================================================
# DNS servers and search suffixes set for the whole machine (Tcpip\Parameters NameServer, SearchList) win over each adapter's own.
# Config DnsFromAdapter ($true when the README says the adapter's settings alone give the DNS servers): both are emptied, as on a
# fresh Windows, and the run names what they held.
function Clear-MachineDns {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; $n = 0
    foreach ($v in 'NameServer', 'SearchList') {
        $was = "$($p.$v)".Trim(); if (-not $was) { continue }
        Set-Reg $k $v '' "Machine-wide DNS $v emptied (it held $was): the network adapters' own settings apply" String; $n++
    }
    if (-not $n) { Say '  [=] No DNS servers or search suffixes are set for the whole machine' DarkGreen }
}
function Set-NetworkAdapters([string[]]$Keep) {   # $Keep: component IDs auto mode must leave ticked
    # A domain controller serves Group Policy and logon scripts from SYSVOL / NETLOGON over file sharing, registers its
    # own records in DNS and uses IPv6 loopback. Unticking any of that broke the State round image (port 445 closed,
    # dcdiag failing), so nothing is unticked here - and bindings an earlier run removed are put back.
    if ($IsDC) { if (Get-Command Repair-DcSharing -ErrorAction SilentlyContinue) { Repair-DcSharing }; Say '  [=] Domain controller: network components, DNS registration and NetBIOS are left as they are' DarkGreen; return }
    Info 'Unchecking Client for MS Networks / File and Printer Sharing breaks file shares - skip them if the README needs sharing.'
    $comp = [ordered]@{
        ms_msclient = 'Client for Microsoft Networks'; ms_server = 'File and Printer Sharing'; ms_pacer = 'QoS Packet Scheduler'
        ms_implat = 'Network Adapter Multiplexor Protocol'; ms_lldp = 'LLDP Protocol Driver'; ms_lltdio = 'Link-Layer Topology Discovery Mapper I/O'
        ms_rspndr = 'Link-Layer Topology Discovery Responder'; ms_tcpip6 = 'Internet Protocol Version 6'
    }
    # One Disable-NetAdapterBinding per adapter, not per component (each call rebinds the adapter: ~3 s apiece).
    Select-Items (Get-NetAdapterBinding | Where-Object { $_.Enabled -and $comp.Contains($_.ComponentID) }) { "{0,-22} {1}" -f $_.Name, $comp[$_.ComponentID] } { $_.ComponentID -notin $Keep } |
        Group-Object Name | ForEach-Object {
            $ids = @($_.Group | ForEach-Object { $_.ComponentID })
            Disable-NetAdapterBinding -Name $_.Name -ComponentID $ids
            foreach ($id in $ids) { Ok "Unchecked $($comp[$id]) on $($_.Name)" }
        }

    if (Ask "IPv4: untick 'Register this connection's addresses in DNS' and disable NetBIOS over TCP/IP?" $true) {
        Get-NetAdapter | ForEach-Object { Set-DnsClient -InterfaceIndex $_.ifIndex -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue }
        Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' |
            ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } | Out-Null }
        Ok 'DNS registration off, NetBIOS over TCP/IP disabled'
    }
}


# ==============================================================================
# 13. App updates (winget)
# ==============================================================================
function Update-Apps {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        Warn 'winget not found - use the "Install winget" option first, or update apps from Help > About.'
        return
    }
    Info 'Checking for app updates...'
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $out = @(winget upgrade --include-unknown --accept-source-agreements | ForEach-Object { ($_ -split "`r")[-1] })
    # winget prints a fixed-width table; find column starts from the header line.
    $h = [Array]::FindIndex($out, [Predicate[string]] { param($l) $l -match '\bId\b' -and $l -match '\bVersion\b' })
    $apps = if ($h -ge 0) {
        $idCol = $out[$h].IndexOf('Id'); $verCol = $out[$h].IndexOf('Version')
        $out[($h + 2)..($out.Count - 1)] | Where-Object { $_.Length -gt $verCol -and $_ -notmatch 'upgrades? available|explicit targeting' } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Substring(0, $idCol).Trim(); Id = $_.Substring($idCol, $verCol - $idCol).Trim(); Ver = $_.Substring($verCol).Trim() } }
    }
    if (-not $apps) { $out | Write-Host; Info 'Nothing to update (or could not read the list above).'; return }

    Info 'Do NOT update programs you are about to uninstall. Pick what the README needs.'
    $ids = @(Select-Items $apps { "{0,-40} {1,-40} {2}" -f $_.Name, $_.Id, $_.Ver } | ForEach-Object { $_.Id })
    if ($ids) { Start-NamedAppUpdates $ids }
    Info 'Browsers: chrome://settings/help, about:preferences (Firefox), edge://settings/help'
}

# ==============================================================================
# 14. Install winget
# ==============================================================================
function Install-Winget {
    if (Get-Command winget -ErrorAction SilentlyContinue) { Ok "winget already installed ($(winget --version))"; return }
    # Win10/11: App Installer is usually present but not registered for this user.
    Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction SilentlyContinue
    if (Get-Command winget -ErrorAction SilentlyContinue) { Ok 'winget registered'; return }

    # Otherwise install App Installer + the exact frameworks it needs (LTSC / Server have no Store, so none are present).
    # The release's own dependency zip always matches the bundle (VCLibs.140.00, UWPDesktop, WindowsAppRuntime, ...).
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    $rel  = 'https://github.com/microsoft/winget-cli/releases/latest/download'
    $dir  = Join-Path $env:TEMP 'cp-winget'; New-Item $dir -ItemType Directory -Force | Out-Null
    $zipPath = Join-Path $dir 'deps.zip'; $bundle = Join-Path $dir 'winget.msixbundle'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar on PS 5.1
    try {
        Info 'Downloading winget + dependencies (~300 MB)...'
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {   # built into Win10 1803+/Server 2019+, far faster than IWR
            curl.exe -sSLZ --fail --retry 1 --connect-timeout 15 --speed-limit 51200 --speed-time 30 --max-time 900 -o $zipPath "$rel/DesktopAppInstaller_Dependencies.zip" -o $bundle "$rel/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"
            if ($LASTEXITCODE -ne 0) { throw "download failed (curl exit $LASTEXITCODE)" }
        } else {
            Invoke-WebRequest "$rel/DesktopAppInstaller_Dependencies.zip" -OutFile $zipPath -UseBasicParsing -TimeoutSec 900 -ErrorAction Stop
            Invoke-WebRequest "$rel/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle" -OutFile $bundle -UseBasicParsing -TimeoutSec 900 -ErrorAction Stop
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($zipPath)
        try {
            $deps = @(foreach ($en in $zip.Entries | Where-Object { $_.FullName -like "$arch/*.appx" }) {
                $p = Join-Path $dir $en.Name; [IO.Compression.ZipFileExtensions]::ExtractToFile($en, $p, $true); $p })
        } finally { $zip.Dispose() }
        if (-not $deps) { throw "no $arch packages in the dependency zip" }
        foreach ($d in $deps) {
            try { Add-AppxPackage $d -ErrorAction Stop; Ok "Installed framework $(Split-Path $d -Leaf)" }
            catch { if ($_.Exception.Message -notmatch '0x80073D06') { Warn "$(Split-Path $d -Leaf): $($_.Exception.Message)" } }   # 0x80073D06 = newer already installed
        }
        Add-AppxPackage $bundle -ErrorAction Stop
    } catch { Warn "winget install failed: $($_.Exception.Message)"; return }
    finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }

    $env:Path += ";$env:LOCALAPPDATA\Microsoft\WindowsApps"
    if (Get-Command winget -ErrorAction SilentlyContinue) { Ok "winget installed ($(winget --version))" }
    else { Warn 'Installed, but winget is not on PATH yet - restart this script. (Server 2019 and older are not supported.)' }
}

# ==============================================================================
# 15. Forensics toolkit
# ==============================================================================
function Invoke-Forensics {
    while ($true) {
        Say "`n  1 Find file by name     2 Search text in files   3 Hash file / find file by hash"
        Say   "  4 Decode string         5 Alternate data streams 6 Recently modified files"
        Say   "  7 File owner + ACL      8 SID <-> name           9 User details (net user)"
        $c = Read-Host '  Forensics (Enter = back)'
        switch ($c) {
            '' { return }
            '1' {
                $p = Read-Host '  Name pattern (e.g. *secret*)'; $r = Read-Host '  Root [C:\]'; if (-not $r) { $r = 'C:\' }
                Get-ChildItem $r -Recurse -Force -Filter $p -ErrorAction SilentlyContinue | ForEach-Object { Say "  $($_.FullName)   $($_.LastWriteTime)" }
            }
            '2' {
                $t = Read-Host '  Text to find'; $r = Read-Host '  Root [C:\Users]'; if (-not $r) { $r = 'C:\Users' }
                Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 20MB } |
                    Select-String -Pattern $t -SimpleMatch -ErrorAction SilentlyContinue |
                    ForEach-Object { Say "  $($_.Path):$($_.LineNumber)  $($_.Line.Trim())" }
            }
            '3' {
                $f = Read-Host '  File or folder'
                if (Test-Path $f -PathType Leaf) {
                    'MD5', 'SHA1', 'SHA256', 'SHA512' | ForEach-Object { Say ("  {0,-7} {1}" -f $_, (Get-FileHash $f -Algorithm $_).Hash) }
                } else {
                    $h = (Read-Host '  Hash to look for').Trim()
                    $alg = switch ($h.Length) { 32 { 'MD5' } 40 { 'SHA1' } 128 { 'SHA512' } default { 'SHA256' } }
                    Get-ChildItem $f -Recurse -File -Force -ErrorAction SilentlyContinue |
                        Where-Object { (Get-FileHash $_.FullName -Algorithm $alg -ErrorAction SilentlyContinue).Hash -eq $h } |
                        ForEach-Object { Ok "Hash match: $($_.FullName)" }
                }
            }
            '4' {
                $s = Read-Host '  Encoded string'
                try { Say "  base64 : $([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s.Trim())))" } catch {}
                $hex = $s -replace '0x|[\s:]', ''
                if ($hex -match '^([0-9a-fA-F]{2})+$') { Say "  hex    : $(-join ($hex -split '(..)' | Where-Object { $_ } | ForEach-Object { [char][Convert]::ToByte($_, 16) }))" }
                if ($s -match '^[01\s]+$') { Say "  binary : $(-join ($s.Trim() -split '\s+' | ForEach-Object { [char][Convert]::ToByte($_, 2) }))" }
                Say "  rot13  : $(-join ($s.ToCharArray() | ForEach-Object {
                    $n = [int]$_
                    if ($n -ge 65 -and $n -le 90) { [char](($n - 52) % 26 + 65) } elseif ($n -ge 97 -and $n -le 122) { [char](($n - 84) % 26 + 97) } else { $_ } }))"
                try { Say "  url    : $([Uri]::UnescapeDataString($s))" } catch {}
            }
            '5' {
                $r = Read-Host '  Folder [C:\Users]'; if (-not $r) { $r = 'C:\Users' }
                Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | Get-Item -Stream * -ErrorAction SilentlyContinue |
                    Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier', 'SmartScreen' } | ForEach-Object {
                        Warn "$($_.FileName) : stream '$($_.Stream)' ($($_.Length) bytes)"
                        Say "      $((Get-Content -LiteralPath $_.FileName -Stream $_.Stream -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' ' | ForEach-Object { $_.Substring(0, [Math]::Min(200, $_.Length)) })" DarkGray
                    }
            }
            '6' {
                $d = Read-Host '  Days back [3]'; if (-not $d) { $d = 3 }
                $r = Read-Host '  Root [C:\Users]'; if (-not $r) { $r = 'C:\Users' }
                Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-[int]$d) -and $_.FullName -notmatch '\\AppData\\' } |
                    Sort-Object LastWriteTime -Descending | Select-Object -First 100 | ForEach-Object { Say ("  {0:yyyy-MM-dd HH:mm}  {1}" -f $_.LastWriteTime, $_.FullName) }
            }
            '7' { $f = Read-Host '  Path'; Get-Acl $f | Format-List Owner, AccessToString | Out-String | Write-Host }
            '8' {
                $x = Read-Host '  Name or SID'
                try {
                    if ($x -match '^S-1-') { Say "  $(([Security.Principal.SecurityIdentifier]$x).Translate([Security.Principal.NTAccount]).Value)" }
                    else { Say "  $((New-Object Security.Principal.NTAccount $x).Translate([Security.Principal.SecurityIdentifier]).Value)" }
                } catch { Warn 'Could not translate' }
            }
            '9' { net user (Read-Host '  Username') | Write-Host }
        }
    }
}

# ==============================================================================
# 15b. Answer the Forensics Questions on the Desktop
#      Config ForensicsAnswers = @{ 1 = 'answer'; 2 = 'answer' } wins; questions without one are solved here when
#      they are pure mechanics (hash of a named file, decode a named file). Written BEFORE anything is fixed:
#      scoring engines take points off when a fix lands before the matching forensics answer.
# ==============================================================================
function Resolve-QuestionPath($t) {
    # C:\path\file.ext, or ~user/path/file.ext (= C:\Users\user\path\file.ext)
    # (not after a letter or digit: that is a Windows 8.3 short name such as RUNNER~1 or PROGRA~1, part of a C:\ path)
    if ($t -match '(?<![\w~])~([A-Za-z_][\w.\-]*)[/\\]([^\s"?]+)') { return (Join-Path "$env:SystemDrive\Users\$($matches[1])" ($matches[2].TrimEnd('.', ',') -replace '/', '\')) }
    if ($t -match '([A-Za-z]:\\[^"?\r\n]+?\.\w{1,5})\b') { return $matches[1] }
    # Only a file name ("the RIPEMD-160 sum of nina.jpg"): use it when exactly one such file exists outside Windows.
    foreach ($m in [regex]::Matches($t, '\b([\w\-]+\.(?:jpe?g|png|gif|bmp|txt|docx?|xlsx?|pdf|zip|mp3|mp4|wav|csv|exe|dll|ps1|bat|cmd|log|ini|xml|html?))\b', 'IgnoreCase')) {
        $hits = @(Get-RootFiles (Get-ScanRoots) $m.Groups[1].Value |
            Where-Object { $_.FullName -notmatch '\\AppData\\|\\cp-quarantine\\|CyberPatriot|Bluefire' })
        if ($hits.Count -eq 1) { return $hits[0].FullName }
    }
}
# Shares other than Windows' own (C$, ADMIN$, IPC$, print$).
function Get-NonDefaultShares { @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^([A-Z]\$|ADMIN\$|IPC\$|print\$)$' -and $_.Path }) }
function Get-AutoAnswer($Question) {
    # "Someone tried one password against every account ... which user's password did the tool guess?": the account in
    # the tool's output (DOMAIN\user:password), from the same scan the run quarantines (Get-CredentialDumps).
    # Output-named files first (valid, found, cracked, result); only when exactly one account is named.
    if ($Question -match '(?i)\b(guess(ed|es)?|spray(ed|ing)?|brute|crack(ed)?|tried (one|a|the same|every|a common) password)' -and $Question -match '(?i)\b(user|account|username)') {
        $hits = @(Get-CredentialDumps | ForEach-Object { [pscustomobject]@{ Name = $_.File.Name; User = ([regex]::Match($_.Line, $CredLineRe)).Groups[1].Value } } | Where-Object User)
        $pref = @($hits | Where-Object { $_.Name -match '(?i)valid|found|success|crack|hit|result|output|\.out$|cred|pwn|owned' })
        foreach ($set in @(, $pref) + @(, $hits)) { $u = @($set | ForEach-Object User | Sort-Object -Unique); if ($u.Count -eq 1) { return $u[0] } }
    }
    # "The absolute path of the directory being shared" / "the share name": only when exactly one extra share exists.
    # Not when the share is only where a file to hash/decode lives.
    if ($Question -match '(?i)\bshar(e|ed|ing)\b' -and $Question -notmatch '(?i)hash|\bsum\b|sha-?\d|md5|ripemd|decod|encod|base64|\bhex\b|\bowner\b') {
        $sh = @(Get-NonDefaultShares)   # @(): one share comes back as a single object with no .Count in PS 5.1
        if ($sh.Count -eq 1) {
            if ($Question -match '(?i)\bpath\b') { return $sh[0].Path }
            if ($Question -match '(?i)\bname\b') { return $sh[0].Name }
        }
    }
    $path = Resolve-QuestionPath $Question
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    if ($Question -match '(?i)\b(sha-?512|sha-?384|sha-?256|sha-?1|md5|ripemd-?160)\b') {
        $alg = ($matches[1] -replace '-', '').ToUpper()   # RIPEMD160 is in Windows PowerShell 5.1's Get-FileHash
        return (Get-FileHash -LiteralPath $path -Algorithm $alg).Hash.ToLower()
    }
    if ($Question -match '(?i)\b(decode|encoded|base64|hex|rot-?13|url-?(en|de)cod\w*)\b') {
        $s = "$(Get-Content -LiteralPath $path -Raw)".Trim()
        $printable = { param($x) $x -and $x -match '^[\x20-\x7E\r\n\t]+$' }
        # rot13 always "decodes" to letters, so only when the question names it (a Caesar shift is left to a person).
        if ($Question -match '(?i)\brot-?13\b') {
            return (-join ($s.ToCharArray() | ForEach-Object { $n = [int]$_
                if ($n -ge 65 -and $n -le 90) { [char](($n - 52) % 26 + 65) } elseif ($n -ge 97 -and $n -le 122) { [char](($n - 84) % 26 + 97) } else { $_ } })).Trim()
        }
        if ($s -match '%[0-9A-Fa-f]{2}') { $t = [Uri]::UnescapeDataString($s); if ($t -ne $s -and (& $printable $t)) { return $t.Trim() } }
        $t = try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) } catch { $null }
        if (& $printable $t) { return $t.Trim() }
        if ($s -match '^(?:0x)?([0-9a-fA-F]{2}[\s:]?)+$') {
            $t = -join (($s -replace '0x|[\s:]', '') -split '(..)' | Where-Object { $_ } | ForEach-Object { [char][Convert]::ToByte($_, 16) })
            if (& $printable $t) { return $t.Trim() }
        }
        if ($s -match '^[01]{8}(\s+[01]{8})*$') { return (-join ($s -split '\s+' | ForEach-Object { [char][Convert]::ToByte($_, 2) })).Trim() }
        return
    }
    # After decoding: "decode the note the owner left in ..." is a decode question, not an owner one.
    if ($Question -match '(?i)\bwho\s+(owns|is the owner)|\bowner of\b') {
        return ((Get-Acl -LiteralPath $path).Owner -split '\\')[-1]
    }
}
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
# Real CyberPatriot question files open with an instructions block that shows an example question three times, with
# 'ANSWER: <Type Answer Here>', 'ANSWER: Silver' and 'ANSWER: Silver' / 'ANSWER: Dusty', then a line of ===== (or the
# sentence 'The scored question appears below'). Everything above that is not the question: its ANSWER lines must
# never be filled in or counted as unanswered. Returns the index in $Text where the scored part starts (0 = whole file).
function Get-ScoredStart($Text) {
    $at = 0
    foreach ($m in [regex]::Matches($Text, '(?im)^[ \t]*(?:[=\-_*#]{20,}|.*\bscored question (?:appears|is|begins|starts) below\b.*)[ \t]*\r?$')) {
        # A ruler only counts while a question still follows it (an EVIDENCE ruler at the very end of the file does not).
        if ($Text.Substring($m.Index + $m.Length) -match '(?im)^[ \t]*ANSWER[ \t]*:') { $at = $m.Index + $m.Length }
    }
    $at
}
function Set-ForensicsAnswers($Dir = [Environment]::GetFolderPath('Desktop')) {
    $given = if ($Cfg.ForensicsAnswers) { $Cfg.ForensicsAnswers } else { @{} }
    $files = @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Forensics?\s*Question\s*(\d+)' } | Sort-Object Name)
    if (-not $files) { Info "No Forensics Question files on $Dir"; return }
    foreach ($f in $files) {
        $num = [int]([regex]::Match($f.Name, '(\d+)').Value)
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $enc = if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { [Text.Encoding]::Unicode }
               elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { New-Object Text.UTF8Encoding $true }
               else { New-Object Text.UTF8Encoding $false }
        $text = $enc.GetString($bytes); if ($text.Length -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
        $scored = Get-ScoredStart $text
        $all = @([regex]::Matches($text, '(?im)^([ \t]*ANSWER[ \t]*:)[ \t]*([^\r\n]*?)[ \t]*(?=\r?$)') | Where-Object { $_.Index -ge $scored })
        if (-not $all) { Warn "$($f.Name): no 'ANSWER:' line - answer it by hand"; continue }
        # Blank / <Type Answer Here> lines are the ones to fill; an ANSWER line that already has text before them is
        # the example. Several blank lines = a multi-part question: config gives @('a', 'b') and they fill in order.
        $blank = @($all | Where-Object { $_.Groups[2].Value -eq '' -or $_.Groups[2].Value -match '^<.*>$' })
        $answers = @(); $from = ''
        foreach ($k in $given.Keys) { if ([int]"$k" -eq $num) { $answers = @($given[$k] | ForEach-Object { "$_" } | Where-Object { $_ }); $from = 'config' } }
        if (-not $answers -and $blank) {
            $a = try { Get-AutoAnswer (Get-QuestionText $text.Substring($scored)) } catch { $null }; if ($a) { $answers = @($a); $from = 'worked out automatically' }
        }
        $last = $all[-1]
        if (-not $answers) {
            if ($blank) { Warn "$($f.Name): not answered - send the forensics report and put the answer in ForensicsAnswers" } else { Say "  [=] $($f.Name): keeping the answer typed in the file ($($last.Groups[2].Value))" DarkGreen }
            continue
        }
        # Answer 1 belongs to the first ANSWER line of the question, answer 2 to the second... Filled lines right above the first
        # blank one that hold the first answers come from an earlier run (or were typed): they count. Anything else there is the example.
        # No blank line left (a rerun): the answer lines are the last ones in the file.
        $targets = @($all | Select-Object -Last $answers.Count)
        if ($blank) {
            $fb = [array]::IndexOf(@($all | ForEach-Object { $_.Index }), $blank[0].Index); $from1 = $fb
            for ($n = [Math]::Min($fb, $answers.Count); $n -ge 1; $n--) {
                $s = $fb - $n; $same = $true
                for ($i = 0; $i -lt $n; $i++) { if ($all[$s + $i].Groups[2].Value -ne $answers[$i]) { $same = $false } }
                $prev = if ($s) { $all[$s - 1].Index + $all[$s - 1].Length } else { $scored }
                $lead = $text.Substring($prev, $all[$s].Index - $prev)
                if ($same -and $lead -notmatch '(?im)^[ \t]*((examples?|sample)( answers?)?|e\.g\.?|for example)[ \t]*:?[ \t]*\r?$') { $from1 = $s; break }   # not below a line "EXAMPLE:"
            }
            $targets = if ($from1 -eq $fb -and $answers.Count -le $blank.Count) { $blank } else { @($all[$from1..($all.Count - 1)]) }
        }
        $used = @($targets | Select-Object -First $answers.Count | ForEach-Object { $_.Index }); $empty = @($blank | Where-Object { $_.Index -notin $used })
        if ($empty) { Warn "$($f.Name): $($empty.Count) more ANSWER line(s) than answers given ($($answers -join ' | ')) - left blank" }
        if ($answers.Count -gt $targets.Count) { Warn "$($f.Name): $($answers.Count) answers given but only $($targets.Count) ANSWER line(s) to fill - not written: $(($answers | Select-Object -Skip $targets.Count) -join ' | ')" }
        $edits = @(); for ($i = 0; $i -lt [Math]::Min($targets.Count, $answers.Count); $i++) { if ($targets[$i].Groups[2].Value -ne $answers[$i]) { $edits += , @($targets[$i], $answers[$i]) } }
        if (-not $edits) { Say "  [=] $($f.Name): already answered ($($answers -join ' | '))" DarkGreen; continue }
        $new = $text
        foreach ($e in @($edits | Sort-Object { $_[0].Index } -Descending)) {
            $new = $new.Substring(0, $e[0].Index) + "$($e[0].Groups[1].Value) $($e[1])" + $new.Substring($e[0].Index + $e[0].Length)
        }
        [IO.File]::WriteAllBytes($f.FullName, $enc.GetPreamble() + $enc.GetBytes($new))
        Ok "$($f.Name): ANSWER: $(($answers | Select-Object -First $targets.Count) -join ' | ')  ($from)"
    }
}

# ==============================================================================
# 12. Windows automatically CHECKS for updates - never downloads or installs on its own
#     Only writes the "Configure Automatic Updates" policy. No scan, no service changes, no installs.
# ==============================================================================
function Set-UpdateCheckOnly {
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    Set-Reg $au NoAutoUpdate 0 'Configure Automatic Updates: enabled (Windows checks automatically)'
    Set-Reg $au AUOptions 2 'Updates: notify before download - nothing installs on its own'
}

# ==============================================================================
# 18. Action Center / Security Center ("must be enabled and monitoring" in every README)
# ==============================================================================
function Set-ActionCenter {
    $userHives = @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::$($_.Name)" })
    foreach ($h in @('HKLM:') + $userHives) {
        Remove-ItemProperty "$h\SOFTWARE\Policies\Microsoft\Windows\Explorer" -Name DisableNotificationCenter -ErrorAction SilentlyContinue
        Remove-ItemProperty "$h\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name HideSCAHealth, NoTrayItemsDisplay -ErrorAction SilentlyContinue
        Remove-ItemProperty "$h\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications" -Name NoToastApplicationNotification -ErrorAction SilentlyContinue
    }
    foreach ($h in $userHives) { New-ItemProperty "$h\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications" -Name ToastEnabled -Value 1 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null }
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications' -Name DisableNotifications, DisableEnhancedNotifications -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Systray' -Name HideSystray -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender Security Center\Notifications' -Name DisableNotifications -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Security Center' -Name AntiVirusDisableNotify, FirewallDisableNotify, UpdatesDisableNotify, AntiVirusOverride, FirewallOverride -ErrorAction SilentlyContinue
    Ok 'Action Center / notification center / Security Center notifications enabled'
    if (-not (Get-Service wscsvc -ErrorAction SilentlyContinue)) { Info 'No Security Center service on this edition (normal on Windows Server)'; return }
    sc.exe config wscsvc start= delayed-auto | Out-Null; Start-Service wscsvc -ErrorAction SilentlyContinue
    if ((Get-Service wscsvc -ErrorAction SilentlyContinue).Status -eq 'Running') { Ok 'Security Center service (wscsvc) running' } else { Warn 'Security Center service (wscsvc) not running - check services.msc' }
}


# ==============================================================================
# 20. Default browser -> Google Chrome for all users
# ==============================================================================
function Set-DefaultBrowserChrome {
    if (-not (Test-Path 'Registry::HKEY_CLASSES_ROOT\ChromeHTML')) { Warn 'ChromeHTML not registered - install/repair Google Chrome (system-wide) first.'; return }
    $xml = Join-Path $env:ProgramData 'cp-default-browser.xml'
    @('<?xml version="1.0" encoding="UTF-8"?>', '<DefaultAssociations>') +
        ('.htm', '.html', '.shtml', '.xht', '.xhtml', 'http', 'https' | ForEach-Object { "  <Association Identifier=`"$_`" ProgId=`"ChromeHTML`" ApplicationName=`"Google Chrome`" />" }) +
        '</DefaultAssociations>' | Set-Content $xml -Encoding ASCII
    dism.exe /Online /Import-DefaultAppAssociations:"$xml" | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok 'Default app associations imported (new users)' } else { Warn "dism import failed ($LASTEXITCODE)" }
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' DefaultAssociationsConfiguration $xml 'Default browser policy -> Chrome (applied at every sign-in, all users)' 'String'
    Set-Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' DefaultBrowserSettingEnabled 1 'Chrome policy: Chrome is the default browser'
    Info 'Your session picks it up after sign-out. To set it right now: Settings > Apps > Default apps > Google Chrome > Set default.'
    if (-not $Auto) { Start-Process 'ms-settings:defaultapps' -ErrorAction SilentlyContinue }
}

# A config may name an app the way a README does ("Notepad++", "7-Zip") instead of by its winget id. The update step
# only knows ids, so a plain name used to fall straight through to "update it by hand". Known names map to their id.
$AppIdAliases = [ordered]@{
    '^notepad\+\+$' = 'Notepad++.Notepad++'; '^(google )?chrome$' = 'Google.Chrome'; '^(mozilla )?firefox[ -]?esr$' = 'Mozilla.Firefox.ESR'; '^(mozilla )?firefox$' = 'Mozilla.Firefox'
    '^(mozilla )?thunderbird$' = 'Mozilla.Thunderbird'; '^libre ?office$' = 'TheDocumentFoundation.LibreOffice'
    '^7-?zip$' = '7zip.7zip'; '^putty$' = 'PuTTY.PuTTY'
}
function Resolve-AppId([string]$Name) {
    if ($Name -match '\.') { return $Name }
    foreach ($k in $AppIdAliases.Keys) { if ($Name.Trim() -match "(?i)$k") { Info "UpdateApps: '$Name' read as winget id $($AppIdAliases[$k])"; return $AppIdAliases[$k] } }
    Warn "UpdateApps: '$Name' is not a winget id (like Notepad++.Notepad++) - trying it as written"
    $Name
}

# Same as Update-NamedApps, but in a separate window.
function Start-NamedAppUpdates([string[]]$Ids) {
    Start-InNewWindow 'CP app updates' "Update-NamedApps $(ConvertTo-PSList $Ids)"
}

# Updates the README's business apps by winget id (and undoes policies that block their updaters).
function Update-NamedApps([string[]]$Ids) {
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Update' -Name UpdateDefault, AutoUpdateCheckPeriodMinutes, 'Update{8A69D345-D564-463C-AFF1-A69D9E530F96}' -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox', 'HKLM:\SOFTWARE\Policies\Mozilla\Thunderbird' -Name DisableAppUpdate -ErrorAction SilentlyContinue
    foreach ($s in Get-Service gupdate, gupdatem, 'GoogleUpdater*', MozillaMaintenance -ErrorAction SilentlyContinue) {
        if ($s.StartType -eq 'Disabled') { sc.exe config $s.Name start= demand | Out-Null; Ok "Re-enabled updater service $($s.Name)" }
    }
    # Fast path first: the app's own updater or a small official installer. winget only if the image already has it -
    # installing winget is ~300 MB and big installers (Chrome MSI, LibreOffice) stall for minutes on CP VMs.
    $haveWinget = [bool](Get-Command winget -ErrorAction SilentlyContinue)
    foreach ($id in @($Ids | ForEach-Object { Resolve-AppId $_ })) {
        # Firefox ESR is another winget package and another download: updated as Firefox it would get the release channel (or
        # winget finds no Mozilla.Firefox to upgrade). With only the ESR installed, the ESR is updated.
        if ($id -eq 'Mozilla.Firefox') { $ff = @(Get-Installed | Where-Object { $_.DisplayName -match '^Mozilla Firefox\b' })
            if (@($ff | Where-Object { $_.DisplayName -match '^Mozilla Firefox ESR\b' }).Count -and -not @($ff | Where-Object { $_.DisplayName -notmatch '^Mozilla Firefox ESR\b' }).Count) { Info 'UpdateApps: Firefox ESR is installed - updated as Mozilla.Firefox.ESR'; $id = 'Mozilla.Firefox.ESR' } }
        Info "Updating $id..."
        if (Install-Direct $id) { continue }
        $why = 'winget is not on this computer'
        if ($haveWinget) {
            $p = Start-Process winget "upgrade --id $id --exact --silent --include-unknown --accept-package-agreements --accept-source-agreements" -NoNewWindow -PassThru
            if (-not $p.WaitForExit(240000)) { $p | Stop-Process -Force -ErrorAction SilentlyContinue; Warn "${id}: NOT UPDATED - winget took over 4 minutes and was stopped. Update it by hand."; continue }
            if ($p.ExitCode -eq 0) { Ok "$id has been updated (winget)"; continue }
            if ($p.ExitCode -eq -1978335189) { Say "  [=] $id already up to date" DarkGreen; continue }   # UPDATE_NOT_APPLICABLE
            $why = "winget upgrade exit code $($p.ExitCode)$(if ($p.ExitCode -eq -1978335212) { ' (no installed package with this id)' })"
        }
        Warn "${id}: NOT UPDATED ($why; the direct download did not work either) - update it by hand: Help > About, or the vendor site (x64 build, no ads)"
    }
}

# Download that gives up instead of hanging: aborts below 50 KB/s for 30 s, or after $MaxSeconds.
function Get-Download($Url, $Out, $MaxSeconds = 180) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
        curl.exe -sSL --fail --retry 1 --connect-timeout 15 --speed-limit 51200 --speed-time 30 --max-time $MaxSeconds -o $Out $Url
        if ($LASTEXITCODE) { throw "download failed or too slow (curl exit $LASTEXITCODE): $Url" }
    } else { $ProgressPreference = 'SilentlyContinue'; Invoke-WebRequest $Url -OutFile $Out -UseBasicParsing -TimeoutSec $MaxSeconds -ErrorAction Stop }
}

# Small official installers (GitHub releases): winget id -> repo, x64 asset, silent switch, process to close first,
# and the installed-programs name used to read the current version.
$DirectApps = @{
    'Notepad++.Notepad++'   = 'notepad-plus-plus/notepad-plus-plus', 'Installer\.x64\.exe$', '/S', 'notepad++', '^Notepad\+\+'
    '7zip.7zip'             = 'ip7z/7zip', '^7z\d+-x64\.exe$', '/S', '7zFM', '^7-Zip'
    'OpenRocket.OpenRocket' = 'openrocket/openrocket', '(?i)(windows|installer).*\.exe$', '-q', 'OpenRocket', '^OpenRocket'   # install4j: -q = unattended. UNTESTED.
}

# The latest release of a GitHub repo: tag_name and assets (name, browser_download_url). The API answers 403 when too many
# requests come from one address (every PC behind one router); then the public release pages give the same.
function Get-GitHubLatestRelease($Repo) {
    try { return Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -UseBasicParsing -TimeoutSec 20 }
    catch { $apiError = $_.Exception.Message }
    try {
        $r = Invoke-WebRequest "https://github.com/$Repo/releases/latest" -UseBasicParsing -TimeoutSec 20
        $final = if ($r.BaseResponse.ResponseUri) { "$($r.BaseResponse.ResponseUri)" } else { "$($r.BaseResponse.RequestMessage.RequestUri)" }
        $tag = [regex]::Match($final, '/releases/tag/([^/?#]+)').Groups[1].Value
        if (-not $tag) { throw 'no release tag in the page address' }
        $tag = [uri]::UnescapeDataString($tag)
        $page = (Invoke-WebRequest "https://github.com/$Repo/releases/expanded_assets/$tag" -UseBasicParsing -TimeoutSec 20).Content
        $assets = @([regex]::Matches($page, 'href="(/' + [regex]::Escape($Repo) + '/releases/download/[^"]+)"') | ForEach-Object {
            $u = 'https://github.com' + $_.Groups[1].Value
            [pscustomobject]@{ name = [uri]::UnescapeDataString(($u -split '/')[-1]); browser_download_url = $u } } | Sort-Object name -Unique)
        [pscustomobject]@{ tag_name = $tag; assets = $assets }
    } catch { throw "GitHub API: $apiError; release page: $($_.Exception.Message)" }
}
function Get-InstalledVersion($NamePattern) {
    @(Get-Installed | Where-Object { $_.DisplayName -match $NamePattern } |
        Sort-Object { try { [version](("$($_.DisplayVersion)" -replace '[^\d\.]', '').Trim('.')) } catch { [version]'0.0' } } -Descending)[0].DisplayVersion
}
# $true when $Latest is a higher version than $Have (or when either cannot be read, so the update is attempted).
function Test-Newer($Have, $Latest) {
    try {
        $h = [version]((("$Have" -replace '[^\d\.]', '').Trim('.') -split '\.' | Select-Object -First 3) -join '.')
        $l = [version]((("$Latest" -replace '[^\d\.]', '').Trim('.') -split '\.' | Select-Object -First 3) -join '.')
        $l -gt $h
    } catch { $true }
}
# Downloads from the first URL that works (mirrors fail: LibreOffice gave a 502 on the VM), runs the installer silently.
function Install-FromUrl($Label, [string[]]$Urls, $File, $Arguments, $Proc, [switch]$Msi, [switch]$Reuse) {
    $got = $Reuse -and (Test-Path -LiteralPath $File)
    foreach ($u in $Urls) {
        if ($got) { break }
        try { Info "Downloading $u"; Get-Download $u $File 600; $got = $true; break } catch { Warn "${Label}: $($_.Exception.Message) - trying the next source" }
    }
    if (-not $got) { return $false }
    if ($Proc) { Get-Process $Proc -ErrorAction SilentlyContinue | Stop-Process -Force }
    $p = if ($Msi) { Start-Process msiexec.exe "/i `"$File`" /qn /norestart" -PassThru } else { Start-Process $File $Arguments -PassThru }
    # A big MSI upgrade (LibreOffice: remove the old version, install the new) takes over 10 minutes on a slow VM.
    # Stopping msiexec.exe does not stop the Windows Installer service anyway, so wait up to 25 minutes.
    $mins = if ($Msi) { 25 } else { 10 }
    if (-not $p.WaitForExit($mins * 60000)) { $p | Stop-Process -Force; Warn "${Label}: installer ran for over $mins minutes - stopped"; return $false }
    if ($p.ExitCode -notin 0, 3010) { Warn "${Label}: installer exit code $($p.ExitCode)"; return $false }
    $true
}

# Returns $true when the app was updated, is already current, or its own updater was started; $false = try winget / do it by hand.
function Install-Direct($Id) {
    if ($Id -eq 'Google.Chrome') {
        # Chrome's own updater downloads only a small diff - not the 171 MB installer - and runs in the background.
        $upd = @(Get-ChildItem "${env:ProgramFiles(x86)}\Google\GoogleUpdater\*\updater.exe", "$env:ProgramFiles\Google\GoogleUpdater\*\updater.exe" -ErrorAction SilentlyContinue |
            Sort-Object { try { [version]$_.Directory.Name } catch { [version]'0.0' } } -Descending)[0]
        $legacy = "${env:ProgramFiles(x86)}\Google\Update\GoogleUpdate.exe"
        Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force   # lets the update swap in now, not on next launch
        if ($upd) { Start-Process $upd.FullName '--wake --system' -WindowStyle Hidden }
        elseif (Test-Path $legacy) { Start-Process $legacy '/ua /installsource scheduler' -WindowStyle Hidden }
        else { return $false }
        Ok "Chrome's own updater started - it finishes in the background (check chrome://settings/help in a few minutes)"
        return $true
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $file = Join-Path $env:TEMP "cp-direct-$($Id -replace '\W', '')"
    try {
        if ($Id -in 'Mozilla.Thunderbird', 'Mozilla.Firefox', 'Mozilla.Firefox.ESR') {
            # the ESR has its own version (FIREFOX_ESR), download and entry in installed programs; the release channel's is the one without ESR
            $prod = if ($Id -match 'Thunderbird') { 'thunderbird' } else { 'firefox' }; $esr = $Id -eq 'Mozilla.Firefox.ESR'
            $label = if ($esr) { 'firefox ESR' } else { $prod }
            $json = Invoke-RestMethod "https://product-details.mozilla.org/1.0/${prod}_versions.json" -UseBasicParsing -TimeoutSec 20
            $latest = if ($esr) { $json.FIREFOX_ESR } else { $json."LATEST_$($prod.ToUpper())_VERSION" }
            $have = Get-InstalledVersion $(if ($esr) { '^Mozilla Firefox ESR\b' } elseif ($prod -eq 'firefox') { '^Mozilla Firefox\b(?! ESR\b)' } else { "^Mozilla $prod" })
            if ($have -and $latest -and -not (Test-Newer $have $latest)) { Say "  [=] $label $have is already the latest ($latest)" DarkGreen; return $true }
            $dl = if ($esr) { 'firefox-esr-latest-ssl' } else { "$prod-latest-ssl" }
            if (Install-FromUrl $label @("https://download.mozilla.org/?product=$dl&os=win64&lang=en-US") "$file.exe" '/S' $prod) {
                Ok "$label has been updated to $latest (was $have)"; return $true
            }
            return $false
        }
        if ($Id -eq 'TheDocumentFoundation.LibreOffice') {
            $bases = 'https://download.documentfoundation.org/libreoffice/stable/', 'https://mirror.clarkson.edu/tdf/libreoffice/stable/', 'https://mirrors.ocf.berkeley.edu/tdf/libreoffice/stable/'
            $ver = $null
            foreach ($b in $bases) {
                try {
                    $html = (Invoke-WebRequest $b -UseBasicParsing -TimeoutSec 20).Content
                    $ver = [regex]::Matches($html, 'href="(\d+\.\d+\.\d+)/"') | ForEach-Object { [version]$_.Groups[1].Value } | Sort-Object -Descending | Select-Object -First 1
                    if ($ver) { break }
                } catch { }
            }
            if (-not $ver) { Warn 'LibreOffice: could not read the latest version from any mirror'; return $false }
            $have = Get-InstalledVersion '^LibreOffice \d'
            if ($have -and -not (Test-Newer $have "$ver")) { Say "  [=] LibreOffice $have is already the latest ($ver)" DarkGreen; return $true }
            $urls = $bases | ForEach-Object { "$_$ver/win/x86_64/LibreOffice_${ver}_Win_x86-64.msi" }
            if (Install-FromUrl 'LibreOffice' $urls "$file.msi" $null 'soffice.bin' -Msi) { Ok "LibreOffice has been updated to $ver (was $have)"; return $true }
            # A failed upgrade (Windows Installer error 1316 / 1603) can remove the old version and roll back the new one:
            # the README's LibreOffice would be gone. Install the downloaded package again, now as a fresh install.
            if (-not (Get-InstalledVersion '^LibreOffice \d')) {
                Warn 'LibreOffice upgrade failed and left no LibreOffice installed - installing it fresh'
                if (Install-FromUrl 'LibreOffice' $urls "$file.msi" $null 'soffice.bin' -Msi -Reuse) { Ok "LibreOffice $ver installed fresh (the upgrade from $have failed)"; return $true }
                Warn 'LibreOffice is NOT installed now - the README needs it: install it by hand from libreoffice.org'
            }
            return $false
        }
        if ($Id -in 'PuTTY.PuTTY', 'PuTTY') {
            # The official "latest" folder lists the current x64 MSI; its installer upgrades older PuTTY MSIs in place.
            $base = 'https://the.earth.li/~sgtatham/putty/latest/w64/'
            $msi = [regex]::Match((Invoke-WebRequest $base -UseBasicParsing -TimeoutSec 20).Content, 'putty-64bit-([\d.]+)-installer\.msi')
            if (-not $msi.Success) { Warn 'PuTTY: could not read the latest version'; return $false }
            $have = Get-InstalledVersion '^PuTTY'
            if ($have -and -not (Test-Newer $have $msi.Groups[1].Value)) { Say "  [=] PuTTY $have is already the latest ($($msi.Groups[1].Value))" DarkGreen; return $true }
            if (Install-FromUrl 'PuTTY' @("$base$($msi.Value)") "$file.msi" $null 'putty' -Msi) { Ok "PuTTY has been updated to $($msi.Groups[1].Value) (was $have)"; return $true }
            return $false
        }
        if (-not $DirectApps.ContainsKey($Id)) { return $false }
        $repo, $pattern, $switch, $proc, $namePat = $DirectApps[$Id]
        $rel = Get-GitHubLatestRelease $repo
        $have = Get-InstalledVersion $namePat
        if ($have -and -not (Test-Newer $have $rel.tag_name)) { Say "  [=] $Id $have is already the latest ($($rel.tag_name))" DarkGreen; return $true }
        $url = ($rel.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1).browser_download_url
        if (-not $url) { throw "no x64 installer in $repo $($rel.tag_name)" }
        if (Install-FromUrl $Id @($url) "$file.exe" $switch $proc) { Ok "$Id has been updated to $($rel.tag_name) (was $have)"; return $true }
        $false
    } catch { Warn "${Id} direct update failed: $($_.Exception.Message)"; $false }
    finally { Remove-Item "$file.exe", "$file.msi" -Force -ErrorAction SilentlyContinue }
}

# ==============================================================================
# README config (cp-config.psd1): one file per image, filled in from the README.
# Loaded by CP-Run.ps1 (automatic run) or menu option C. Background windows reload it too.
# ==============================================================================
$Cfg = @{}; $CfgPath = ''
$KeepBindings = @('ms_msclient')   # network components auto mode leaves ticked
$IisCritical = $false

# True when deleting is allowed: always in the interactive menu; in auto mode only once the config says the
# forensics questions are answered (deleting users, files or backdoors first can make them unanswerable).
function CanDestroy($What) {
    if (-not $Auto -or $Cfg.ForensicsDone) { return $true }
    if ($What) { Warn "SKIPPED until ForensicsDone = `$true in the config: $What" }
    $false
}

# Is this program / file / rule something the README says must stay?
function Test-Required($Name) {
    # plain text, not a wildcard: a required 'Tool [Portable]' must match itself and nothing else
    foreach ($r in @($Cfg.RequiredApps)) { if ($r -and "$Name".IndexOf("$r", [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    # Wireshark and Nmap cannot capture without their driver, which Windows lists as a program of its own
    "$Name" -match '\b(npcap|winpcap)\b' -and @(@($Cfg.RequiredApps) -match 'wireshark|nmap|zenmap').Count -gt 0
}

# README "critical service" -> never stop it, keep it running. Accepts a keyword (RDP, IIS, SMB, FTP, DNS, SSH,
# Print, WinRM, SNMP, Telnet, SMTP), a Windows service name or its display name ('Print Spooler').
function Protect-Service($s) {
    $map = @{
        'rdp' = 'TermService', 'SessionEnv', 'UmRdpService'; 'iis' = 'W3SVC', 'WAS'; 'smb' = @('LanmanServer')
        'ftp' = @('ftpsvc'); 'dns' = @('DNS'); 'ssh' = @('sshd'); 'print' = @('Spooler')
        'winrm' = @('WinRM'); 'snmp' = @('SNMP'); 'telnet' = @('TlntSvr'); 'smtp' = @('SMTPSVC')
        'nfs' = @('NfsService'); 'lpd' = @('LPDSVC'); 'tftp' = @('TFTPD'); 'branchcache' = @('PeerDistSvc')
    }
    # Other words for the same thing. The service's own name counts as the keyword: its Windows features must stay too.
    $alias = @{
        'remote desktop' = 'rdp'; 'remote desktop services' = 'rdp'; 'remote desktop protocol' = 'rdp'; 'iis web server' = 'iis'; 'smb file sharing' = 'smb'; 'web' = 'iis'; 'http' = 'iis'; 'was' = 'iis'; 'web server' = 'iis'; 'web server (iis)' = 'iis'; 'internet information services' = 'iis'
        'file sharing' = 'smb'; 'file server' = 'smb'; 'file and printer sharing' = 'smb'; 'ftp server' = 'ftp'; 'dns server' = 'dns'
        'openssh' = 'ssh'; 'openssh server' = 'ssh'; 'printing' = 'print'; 'print server' = 'print'; 'server for nfs' = 'nfs'
    }
    foreach ($k in $map.Keys) { $alias[$map[$k][0].ToLower()] = $k }
    $key = "$s".ToLower().Trim()
    # 'Remote Desktop (RDP)': the words before the brackets, or those in them
    if (-not $map.ContainsKey($key) -and -not $alias.ContainsKey($key) -and $key -match '^([^()]+?)\s*\(([^()]+)\)$') { foreach ($k in $matches[1], $matches[2]) { if ($map.ContainsKey($k) -or $alias.ContainsKey($k)) { $key = $k; break } } }
    if ($alias.ContainsKey($key)) { $key = $alias[$key] }
    $names = @("$s".Trim())
    if (-not $map.ContainsKey($key)) {
        # Neither a keyword nor a service here: a display name, or a part of one ('Apache' for Apache2.4)
        $all = @(Get-Service -ErrorAction SilentlyContinue)
        if (-not @($all | Where-Object { $_.Name -eq $names[0] }).Count) {
            $hit = @($all | Where-Object { $_.DisplayName -eq $names[0] })
            if (-not $hit -and $key.Length -ge 3) { $hit = @($all | Where-Object { "$($_.Name)|$($_.DisplayName)".IndexOf($key, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) }
            if ($hit.Count -eq 1) { Info "Critical service '$($names[0])' is the service $($hit[0].Name) ($($hit[0].DisplayName))"; $names = @($hit[0].Name); $key = $hit[0].Name.ToLower(); if ($alias.ContainsKey($key)) { $key = $alias[$key] } }
            elseif ($hit.Count) {   # not started or set to automatic (which one is meant?), but none of them is stopped or removed
                Warn "config: critical service '$($names[0])' fits $($hit.Count) services ($(($hit | ForEach-Object { $_.Name }) -join ', ')) - all are left alone; write the exact name of the one the README means"
                $script:Cfg.CriticalServices = @($script:Cfg.CriticalServices) + @($hit | ForEach-Object { $_.Name })
                foreach ($h in $hit) { if ($script:BadServices.Contains($h.Name)) { $script:BadServices.Remove($h.Name) } }
                return
            } else { Warn "config: critical service '$($names[0])' matches no service on this machine - check the name in services.msc" }
        }
    }
    if ($map.ContainsKey($key)) { $names = @($map[$key]) }
    foreach ($n in $names) {
        if ($script:BadServices.Contains($n)) { $script:BadServices.Remove($n) }
        if ($n -notin $script:GoodServices) { $script:GoodServices = @($script:GoodServices) + $n }
    }
    switch ($key) {
        'rdp' { $script:Cfg.RemoteDesktop = 'required' }
        'iis' {
            $script:BadFeatures = @($script:BadFeatures | Where-Object { $_ -notmatch '^IIS-(WebServer|WebDAV$|ManagementService$)' }) + 'IIS-WebDAV', 'IIS-ManagementService'
            $script:IisCritical = $true
        }
        # IIS-WebServerRole is the parent of the FTP features: switching it off takes FTP with it
        'ftp' { $script:BadFeatures = @($script:BadFeatures | Where-Object { $_ -notmatch '^IIS-(FTP|WebServerRole$)' }) }
        'telnet' { $script:BadFeatures = @($script:BadFeatures | Where-Object { $_ -ne 'TelnetServer' }) }
        'snmp' { $script:BadFeatures = @($script:BadFeatures | Where-Object { $_ -notmatch 'SNMP' }) }
        'lpd' { $script:BadFeatures = @($script:BadFeatures | Where-Object { $_ -notmatch 'LPD' }) }
        'smb' { if ('ms_server' -notin $script:KeepBindings) { $script:KeepBindings = @($script:KeepBindings) + 'ms_server' } }
    }
}

# $true when the config needs the Server service: a README share, a share to keep, or a critical service that is file or printer
# sharing (stopping LanmanServer also ends printer sharing, so printing / the spooler count too).
function Test-SharingNeeded($C) {
    [bool](@(@($C.Shares) + @($C.KeepShares) | Where-Object { $_ }).Count -or (@($C.CriticalServices) -match '(?i)smb|file.*shar|printer.*shar|lanmanserver|^server$|spool|print'))
}

# Notepad saves UTF-8 without a byte-order mark, which PowerShell 5.1 reads as ANSI: an accented name would arrive misspelt, the real
# account would be removed and a wrong one created. Such a file is decoded as UTF-8 and read by the same rules (data only, no code).
function Read-CpConfig($Path) {
    $b = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath)
    $bom = $b.Length -ge 2 -and (($b[0] -eq 0xEF -and $b[1] -eq 0xBB) -or ($b[0] -eq 0xFF -and $b[1] -eq 0xFE) -or ($b[0] -eq 0xFE -and $b[1] -eq 0xFF))
    $text = if (-not $bom -and @($b | Where-Object { $_ -gt 127 } | Select-Object -First 1).Count) { try { (New-Object Text.UTF8Encoding $false, $true).GetString($b) } catch { $null } }
    if (-not $text) { return Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop }
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tok, [ref]$err)
    if ($err) { throw "$($err[0].Message) (line $($err[0].Extent.StartLineNumber))" }
    $data = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.HashtableAst] }, $false)
    if (-not $data) { throw 'no @{ ... } table in the file' }
    $data.SafeGetValue()
}
# A name that is UTF-8 read as ANSI (two odd characters where the README has one accented letter).
function Test-Misread($Name) {
    if ("$Name" -notmatch '[^\x00-\x7F]') { return $false }
    try { $a = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage); $b = $a.GetBytes("$Name"); if ($a.GetString($b) -cne "$Name") { return $false }
        [void](New-Object Text.UTF8Encoding $false, $true).GetString($b); $true } catch { $false }
}
function Use-CpConfig($Path) {
    $c = Read-CpConfig $Path
    $d = @{
        Admins = @(); Users = @(); CriticalServices = @(); RequiredApps = @(); UpdateApps = @()
        DefaultBrowser = ''; RemoteDesktop = 'leave'; FileSharing = 'leave'; Groups = @{}; Shares = @(); KeepShares = @()
        ForensicsDone = $false; ResetPasswords = $true; NewPassword = ''
        RemoveSoftware = @(); RemoveFiles = @(); ScanRoots = @(); KeepPaths = @()
        WindowsUpdateMode = 4; InstallWindowsUpdates = $false; DisableOneDrive = $true
        QuarantineSensitiveInShares = $true; KeepPasswords = @(); RotateServicePasswords = @(); ChangeAtLogon = @(); ForensicsAnswers = @{}; KeepGuest = $false
        Fix = @(); RemoveRootCerts = @(); LegalNoticeText = ''
        SkipSteps = @(); PasswordPolicy = @{}; KeepLogonScripts = @(); KeepHosts = @(); SmbServer = @{}; RdpSettings = @{}; DcSettings = @(); TimeService = @{}; KeepWebOpen = @(); KeepTasks = @(); IisLogonMethod = @{}
        Baseline = $true; BaselineSkip = @(); DefenderExtras = $true; AdministratorLockout = $true
        AppSettings = @(); AdminOnlyFolders = @(); AdminOnlyScripts = $false; ChromeSupervised = $false; ReadmePath = ''
        KeepProtocols = @(); KeepLogonScriptPaths = $false; IisMaxContentLength = 0; HttpSysLimits = @{}; RobocopyKeep = @()
        FtpUsers = @(); FtpFolders = @{}; FtpReadOnly = @(); FtpNetworks = @{}; FtpMaxSessions = 0; FtpDisabled = @(); IisStaffOnly = @(); SnmpKeep = @{}
        NoCredentialDelegation = $false; NoTrustedHosts = $false; DnsFromAdapter = $false
    }
    foreach ($k in @($c.Keys)) {
        if (-not $d.ContainsKey($k)) { Warn "config: unknown setting '$k' - check the spelling against cp-config.example.psd1" }
        $d[$k] = $c[$k]
    }
    foreach ($k in 'RotateServicePasswords', 'Admins', 'Users', 'CriticalServices', 'RequiredApps', 'UpdateApps', 'KeepShares', 'RemoveSoftware', 'RemoveFiles', 'ScanRoots', 'KeepPaths', 'Shares', 'Fix', 'RemoveRootCerts', 'SkipSteps', 'KeepLogonScripts', 'KeepHosts', 'DcSettings', 'KeepWebOpen', 'KeepTasks', 'AppSettings', 'AdminOnlyFolders', 'KeepProtocols', 'RobocopyKeep', 'FtpUsers', 'FtpReadOnly', 'FtpDisabled', 'IisStaffOnly') {
        $d[$k] = @($d[$k] | Where-Object { $_ })
    }
    if (-not $d.Groups) { $d.Groups = @{} }
    if ($d.TimeService -isnot [hashtable]) { Warn 'config: TimeService must be a hashtable like @{ NtpServers = @(''192.0.2.1'') } - ignored'; $d.TimeService = @{} }
    if ($d.SnmpKeep -isnot [hashtable]) { Warn 'config: SnmpKeep must be a hashtable like @{ Communities = @(''name''); Managers = @(''localhost'') } - ignored'; $d.SnmpKeep = @{} }
    if ($d.FtpFolders -isnot [hashtable]) { Warn 'config: FtpFolders must be a hashtable like @{ alice = @(''/incoming'') } - ignored'; $d.FtpFolders = @{} }
    if ($d.FtpNetworks -isnot [hashtable]) { Warn 'config: FtpNetworks must be a hashtable like @{ alice = ''192.0.2.0/24'' } - ignored'; $d.FtpNetworks = @{} }
    if ($d.FtpMaxSessions -isnot [hashtable] -and "$($d.FtpMaxSessions)" -notmatch '^\d*$') { Warn 'config: FtpMaxSessions must be a number or a hashtable like @{ alice = 2 } - ignored'; $d.FtpMaxSessions = 0 }
    if ($d.IisLogonMethod -isnot [hashtable]) { Warn 'config: IisLogonMethod must be a hashtable like @{ ''Site/folder'' = ''Network'' } - ignored'; $d.IisLogonMethod = @{} }
    if ($d.SmbServer -isnot [hashtable]) { Warn 'config: SmbServer must be a hashtable like @{ AutoDisconnect = 30; EncryptData = $true } - ignored'; $d.SmbServer = @{} }
    if ($d.HttpSysLimits -isnot [hashtable]) { Warn 'config: HttpSysLimits must be a hashtable like @{ MaxRequestBytes = 65534 } - ignored'; $d.HttpSysLimits = @{} }
    if ($d.RdpSettings -isnot [hashtable]) { Warn 'config: RdpSettings must be a hashtable like @{ IdleMinutes = 15; NoClipboard = $true } - ignored'; $d.RdpSettings = @{} }
    if ($d.PasswordPolicy -isnot [hashtable]) { Warn 'config: PasswordPolicy must be a hashtable like @{ MinimumPasswordLength = 10 } - ignored'; $d.PasswordPolicy = @{} }
    # RemoteDesktop takes required / off / leave; also accept the obvious words (disabled, no, false, enabled, yes, true).
    $d.RemoteDesktop = switch -Regex ("$($d.RemoteDesktop)".Trim()) {
        '^(req|y|enabl|true|on$|keep)' { 'required'; break }
        '^(off|n|disabl|false|remov|stop)' { 'off'; break }
        '^(leave|$)' { 'leave'; break }
        default { Warn "config: RemoteDesktop '$_' is not required / off / leave - leaving Remote Desktop as it is"; 'leave' }
    }
    # FileSharing = 'off' when the README says the machine shares nothing ("does not use file sharing"): the Server service goes.
    $d.FileSharing = switch -Regex ("$($d.FileSharing)".Trim()) {
        '^(req|y|enabl|true|on$|keep)' { 'required'; break }
        '^(off|n|disabl|false|remov|stop)' { 'off'; break }
        '^(leave|$)' { 'leave'; break }
        default { Warn "config: FileSharing '$_' is not required / off / leave - leaving file sharing as it is"; 'leave' }
    }
    if ($d.FileSharing -eq 'off' -and (Test-SharingNeeded $d)) {
        Warn "config: FileSharing = 'off' but Shares / KeepShares / CriticalServices need SMB - keeping file sharing"; $d.FileSharing = 'leave'
    }
    $script:Cfg = $d; $script:CfgPath = "$Path"
    foreach ($s in $d.CriticalServices) { Protect-Service $s }
    if ($IsDC) {   # the domain stops working without these, whether the README names them or not
        foreach ($s in 'DNS', 'NTDS', 'Netlogon', 'Kdc', 'DFSR', 'ADWS', 'LanmanServer', 'W32Time') { if (Get-Service $s -ErrorAction SilentlyContinue) { Protect-Service $s } }
    }
    # README requires Internet Explorer: keep its Windows feature (and the features window turns it on if it is off).
    if (@($d.RequiredApps) -match '(?i)internet explorer|^IE$') {
        $script:BadFeatures = @($script:BadFeatures | Where-Object { $_ -notmatch '^Internet-Explorer' })
        $script:WantFeatures = @('Internet-Explorer-Optional-amd64')
    }
    $script:BadFeatures = Select-NotRequiredFeatures $script:BadFeatures @($d.RequiredApps)
    if ($d.Shares.Count -or $d.KeepShares.Count -or $d.FileSharing -eq 'required') { Protect-Service 'smb' }
    $shareNames = @($d.Shares | ForEach-Object { $_.Name }) + $d.KeepShares | Where-Object { $_ }
    if ($shareNames) {
        $script:KeepShares = '^([A-Z]\$|ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL|' + (($shareNames | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')$'
    }
}

# Checks that would otherwise delete the wrong accounts. Returns $false when the config must not be used.
function Test-CpConfig {
    $bad = $false
    if (-not $Cfg.Admins.Count) { Warn 'config: Admins is empty - fill in the README''s Authorized Administrators'; $bad = $true }
    if ($env:USERNAME -notin $Cfg.Admins) { Warn "config: you are '$env:USERNAME' but that name is not in Admins - wrong config for this image?"; $bad = $true }
    foreach ($n in @($Cfg.Admins) + @($Cfg.Users)) { if ($n -match '[\s\(\)]') { Warn "config: '$n' is not a plain account name (remove '(you)', passwords and spaces)"; $bad = $true }
        if (Test-Misread $n) { Warn "config: '$n' looks misread (wrong file encoding) - save the config as 'UTF-8 with BOM' and type the name again"; $bad = $true } }
    $dup = @($Cfg.Admins | Where-Object { $_ -in $Cfg.Users })
    if ($dup) { Warn "config: listed as both admin and user: $($dup -join ', ')"; $bad = $true }
    if (-not $IsDC -and (Get-Command Get-LocalUser -ErrorAction SilentlyContinue)) {
        $all = @($Cfg.Admins) + @($Cfg.Users)
        $local = @(Get-LocalUser | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' })
        $gone = @($local | Where-Object { $_.Name -notin $all })
        if ($local.Count -ge 4 -and $gone.Count -ge ($local.Count - $gone.Count)) {
            Warn "config: it would remove $($gone.Count) of $($local.Count) accounts - that looks like the wrong README"; $bad = $true
        }
    }
    -not $bad
}

# ==============================================================================
# 21. Groups the README asks for
# ==============================================================================
# Built-in groups whose members the README names exactly (never Administrators, Users or Guests), and on a DC the domain's
# Group Policy Creator Owners (RID 520).
function Test-ReadmeExactGroup([string]$Sid) { $Sid -match '^S-1-5-32-(555|551|580|562|573|578|556|547|548|549|550)$' -or $Sid -match '^S-1-5-21-[\d-]+-520$' }
# net localgroup cannot put a local group into a local group; ADSI (WinNT provider) can. DOMAIN\name or .\name or a bare name.
function Invoke-AdsiGroupMember([string]$Group, [string]$Member, [switch]$Remove) {
    $dom, $name = if ($Member -match '^(.+)\\(.+)$') { $Matches[1], $Matches[2] } else { '.', $Member }
    if ($dom -eq '.') { $dom = $env:COMPUTERNAME }
    try {
        $g = [ADSI]"WinNT://$env:COMPUTERNAME/$Group,group"
        if ($Remove) { $g.Remove("WinNT://$dom/$name") } else { $g.Add("WinNT://$dom/$name") }
        $true
    } catch { $false }
}
function Set-ReadmeGroups {
    if ($IsDC) {
        # Domain controller: README groups are domain security groups (global, as dsa.msc creates them)
        if (-not (Get-Command New-ADGroup -ErrorAction SilentlyContinue)) { if (@($Cfg.Groups.Keys).Count) { Warn 'Domain controller: Active Directory module missing - create README groups in dsa.msc.' }; return }
        foreach ($g in @($Cfg.Groups.Keys)) {
            $ad = Get-ADGroup -Filter "SamAccountName -eq '$($g -replace "'", "''")'" -ErrorAction SilentlyContinue
            if (-not $ad) {
                try { New-ADGroup -Name $g -SamAccountName $g -GroupScope Global -GroupCategory Security -ErrorAction Stop; Ok "Created domain group $g"; $ad = Get-ADGroup $g }
                catch { Warn "Could not create domain group $g : $($_.Exception.Message)"; continue }
            }
            $have = @(Get-ADGroupMember $ad -ErrorAction SilentlyContinue | ForEach-Object SamAccountName)
            foreach ($m in @($Cfg.Groups[$g])) {
                if ($m -in $have) { Say "  [=] $m already in $g" DarkGreen; continue }
                try { Add-ADGroupMember $ad -Members $m -ErrorAction Stop; Ok "Added $m to domain group $g" } catch { Warn "Could not add $m to $g (does the account exist?): $($_.Exception.Message)" }
            }
            # As on a member server: a built-in group (Remote Management Users, Backup Operators...) or Group Policy Creator Owners
            # in the config is the README's exact list, so anyone else leaves it.
            if (Test-ReadmeExactGroup "$($ad.SID)") {
                foreach ($x in @($have | Where-Object { $_ -and $_ -notin @($Cfg.Groups[$g]) })) {
                    try { Remove-ADGroupMember $ad -Members $x -Confirm:$false -ErrorAction Stop; Ok "Removed $x from $g (the README lists who may be in it)" }
                    catch { Warn "Could not remove $x from $g : $($_.Exception.Message)" }
                }
            }
        }
        return
    }
    foreach ($g in @($Cfg.Groups.Keys)) {
        if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) { New-LocalGroup -Name $g | Out-Null; Ok "Created group $g" }
        $have = Get-GroupMembers $g
        # A built-in group (Remote Desktop Users, Backup Operators...) in the config is the README's exact list: others leave it.
        $lg = Get-LocalGroup -Name $g -ErrorAction SilentlyContinue
        # (Remote Desktop Users, Backup Operators, Remote Management Users, DCOM Users, Event Log Readers, Hyper-V Admins,
        #  Network Configuration Operators, Power Users, Account/Server/Print Operators; never Administrators, Users or Guests)
        if ($lg -and (Test-ReadmeExactGroup "$($lg.SID)")) {
            foreach ($x in @($have | Where-Object { $_ -notin @($Cfg.Groups[$g]) })) {
                net localgroup "$g" "$x" /delete 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0 -or (Invoke-AdsiGroupMember $g $x -Remove)) { Ok "Removed $x from $g (the README lists who may be in it)" } else { Warn "Could not remove $x from $g" }
            }
        }
        foreach ($m in @($Cfg.Groups[$g])) {
            if ($m -in $have) { Say "  [=] $m already in $g" DarkGreen; continue }
            net localgroup "$g" "$m" /add 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "Added $m to group $g" }
            elseif (Invoke-AdsiGroupMember $g $m) { Ok "Added $m to group $g (through ADSI: net localgroup cannot add a group to a group)" }
            else { Warn "Could not add $m to $g (does the account exist?)" }
        }
    }
}

# ==============================================================================
# 22. Programs that are on disk but not "installed" (portable tools, planted games)
#     The installed-programs list misses these: Minesweeper sat in C:\Program Files\Minesweeper, HFS in C:\HFS.
# ==============================================================================
$CodeExt = '.exe', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.wsf', '.jar', '.msi', '.lnk'
# Folder or exe names of games. Word boundaries keep it off business software (no bare "origin", "hearts" or "snake").
$GamePattern = 'minesweeper|solitaire|freecell|pinball|space ?cadet|mahjong|\bchess|\bcheckers\b|backgammon|sudoku|tetris|pac-?man|\bdoom\b|\bquake\b|freeciv|\bgames?\b|' +
    '\bsteam(apps|library)?\b|epic ?games|\bitch(\.io)?\b|gog ?galaxy|battle\.net|riot ?games|valorant|league of legends|fortnite|minecraft|roblox|' +
    'among ?us|terraria|stardew|counter-?strike|\bcs ?go\b|\bgta\b|candy ?crush|angry birds|plants vs|bejeweled|zuma|supertux|wesnoth|openttd|nethack|' +
    '\bpong\b|asteroids|space invaders|\b2048\b|\bfruit ninja|\bcivilization\b|clash of clans|\bhearts\b|\bflappy|' +
    # Casual/portable games dropped in Downloads or Desktop folders.
    'bubble ?(pop|shooter|blast|witch|bobble)|\bjigsaw\b|\barcade\b|\bpoker\b|blackjack|\bcasino\b|\bslot ?machine|\bpinochle\b|' +
    '\bmatch ?3\b|zombie|\bsnake ?game|word ?search|crossword|\bpuzzle ?(quest|game|league)|racing ?(legends|game|rivals)|\bkart\b|' +
    # Game-genre words that business software is never named with (Block Puzzle, Pixel Racer, Tank Duel on practice images).
    '\bpuzzle\b|block ?(blast|breaker)|brick ?breaker|\bbreakout\b|\bracer\b|\bduel\b|\btycoon\b|\bshooter\b|platformer|\bdungeon'
$RemoteToolPattern = 'teamviewer|anydesk|tightvnc|realvnc|ultravnc|\bvnc|ammyy|radmin|remote utilities|rustdesk|splashtop|logmein|screenconnect|' +
    '\bhfs\b|http file server|netcat|ncat|\bnc(64)?\.exe'
$DefaultProgramDirs = '^(Common Files|Internet Explorer|Microsoft.*|ModifiableWindowsApps|MSBuild|Reference Assemblies|Windows.*|Uninstall Information|' +
    'VMware|dotnet|PackageManagement|IIS.*|PowerShell|Hyper-V|CyberPatriot.*|Bluefire.*|desktop\.ini)$'
$DefaultRootDirs = '^(\$.*|Config\.Msi|Documents and Settings|inetpub|PerfLogs|Program Files|Program Files \(x86\)|ProgramData|Recovery|' +
    'System Volume Information|Users|Windows|Windows\.old|OneDriveTemp|CyberPatriot.*|Bluefire.*|cp-quarantine|AFA.*)$'

function Find-UnknownPrograms {
    $installed = @(Get-Installed)
    $locs  = @($installed | ForEach-Object { "$($_.InstallLocation)".Trim('"').TrimEnd('\') } | Where-Object { $_ })
    $names = @($installed | ForEach-Object { "$($_.DisplayName) $($_.Publisher)" })
    $keep  = @($Cfg.KeepPaths) + @($Cfg.Shares | ForEach-Object { $_.Path }) | Where-Object { $_ }
    $cands = @()
    foreach ($pf in $env:ProgramFiles, ${env:ProgramFiles(x86)}) {
        if ($pf) { $cands += @(Get-ChildItem -LiteralPath $pf -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $DefaultProgramDirs }) }
    }
    $cands += @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $DefaultRootDirs })
    $unknown = foreach ($d in $cands) {
        $full = $d.FullName
        if ($keep | Where-Object { $full -eq $_.TrimEnd('\') -or $_ -like "$full\*" }) { continue }          # README share / kept path
        if ($locs | Where-Object { $_ -eq $full -or $_.StartsWith("$full\", [StringComparison]::OrdinalIgnoreCase) }) { continue }   # a real installed program lives here
        $n = [regex]::Escape($d.Name)
        if ($names | Where-Object { $_ -match $n }) { continue }                                              # folder named after an installed program / its publisher
        if (Test-Required $d.Name) { continue }
        $code = @(Get-ChildItem -LiteralPath $full -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in $CodeExt } | Select-Object -First 60)
        if (-not $code) { continue }   # no program or script in it at all (an empty C:\Shared after its share was removed): nothing to decide
        $d | Add-Member NoteProperty Exes @($code | Where-Object { $_.Extension -eq '.exe' } | Select-Object -First 30) -PassThru
    }
    foreach ($u in $unknown) { Warn "Not an installed program and not in the README: $($u.FullName)   exe files: $(($u.Exes.Name | Select-Object -First 6) -join ', ')" }
    Select-Items $unknown { "$($_.FullName)  ($($_.Exes.Count) exe)" } {
        (CanDestroy) -and ("$($_.Name) $($_.Exes.Name -join ' ')" -match "$BadSoftware|$GamePattern|$RemoteToolPattern|$ToolFilePattern") -and
            -not (Test-ReadmeNamesItem 'program folder' $_.Name "$($_.FullName) $(@($_.Exes | ForEach-Object { $_.FullName }) -join ' ')")
    } | ForEach-Object {
        $full = $_.FullName
        Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith("$full\", [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object {
            Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue; Ok "Killed $($_.ProcessName) running from $full"
        }
        Start-Sleep -Milliseconds 400
        Move-ToQuarantine $full
    }
    if (-not $Auto) { Info 'Anything left on the list above: decide by hand. Unknown is not the same as bad.' }
}

# ==============================================================================
# 23. Inbound firewall rules left behind by removed or prohibited programs
#     (AnyDesk left 6 allow rules after its uninstall; TeamViewer did the same on the server.)
# ==============================================================================
function Remove-StaleFirewallRules {
    $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules' -ErrorAction SilentlyContinue
    if (-not $p) { return }
    $rules = foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Value -is [string] })) {
        $f = @{}
        foreach ($part in $v.Value -split '\|') { $i = $part.IndexOf('='); if ($i -gt 0) { $f[$part.Substring(0, $i)] = $part.Substring($i + 1) } }
        if ($f['Dir'] -ne 'In' -or $f['Action'] -ne 'Allow') { continue }
        $app = [Environment]::ExpandEnvironmentVariables("$($f['App'])")
        $why = $null
        if ("$($f['Name']) $app" -match $RemoteToolPattern -and -not (Test-Required "$($f['Name']) $app") -and -not (Test-ReadmeNamesItem 'firewall rule' "$($f['Name'])" $app)) { $why = 'remote-access or prohibited program' }
        elseif ($app -match '^[A-Za-z]:\\' -and $app -notmatch '^[A-Za-z]:\\Windows\\' -and -not (Test-Path -LiteralPath $app)) { $why = 'its program is no longer on disk' }
        if ($why) { [pscustomobject]@{ Id = $v.Name; Name = $f['Name']; App = $app; Why = $why } }
    }
    Select-Items $rules { "$($_.Name)   [$($_.Why)]   $($_.App)" } { $true } | ForEach-Object {
        Remove-NetFirewallRule -Name $_.Id -ErrorAction SilentlyContinue
        if (Get-NetFirewallRule -Name $_.Id -ErrorAction SilentlyContinue) { Warn "Could not remove firewall rule $($_.Name)" } else { Ok "Removed inbound firewall rule '$($_.Name)' ($($_.Why))" }
    }
}

# Defender exclusions set by POLICY live in the registry and survive Remove-MpPreference (the server's "exe" exclusion did).
function Remove-DefenderPolicyExclusions {
    $base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
    foreach ($sub in 'Extensions', 'Paths', 'Processes', 'IpAddresses') {
        $k = "$base\$sub"
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if (-not $p) { continue }
        foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' })) {
            if ($v.Name -match 'CyberPatriot|CCSClient|Bluefire') { Say "  [=] Keeping policy exclusion $($v.Name) (scoring engine)" DarkGreen; continue }
            Remove-ItemProperty -LiteralPath $k -Name $v.Name -ErrorAction SilentlyContinue
            Ok "Removed Defender POLICY exclusion ($sub): $($v.Name)"
        }
    }
    Remove-ItemProperty $base -Name Exclusions_Extensions, Exclusions_Paths, Exclusions_Processes -ErrorAction SilentlyContinue
}

# ==============================================================================
# 24. Files that hold passwords or personal data (file CONTENTS, not names: staff.csv in a share)
# ==============================================================================
$TextExt = 'txt', 'csv', 'tsv', 'log', 'ini', 'cfg', 'conf', 'xml', 'json', 'yml', 'yaml', 'md', 'rtf', 'bak', 'old', 'sql'
# "pass" alone is a test result or a visitor's pass: it counts with a value ("pass: x") or as the column beside a user name.
$SensitivePattern = '(?i)\b(pass(word|wd|code|phrase)s?|pwd|ssn|social security|credit ?card|card ?number|cvv)\b|\bpass\s*[:=]\s*\S|\b(user(name)?|login|account|e-?mail)\b[^\r\n]{0,80}[,;\t|]\s*"?pass"?\s*([,;\t|]|$)|do not share'   # "do not share": ftp-accounts.txt held "vendor-ftp : jjpmic98" lines under that header, no "password"
# A line that holds the secret itself, not only the word: "password: x", "the password is x9", a password, SSN or card column.
# The parts of a table line must not overlap: a pattern that can split one line in many ways never ends on an ordinary table.
$SecretLine = '(?i)\b(pass(word|wd|code|phrase)?s?|pwd)\b"?\s*([:=]\s*\S+\s*$|([:=]|-\s|is\s)\s*[''"]?(?!\d+[-+])(?=[^\s,;]*[A-Za-z])(?=[^\s,;]*[\d!@#$%^&*])[^\s,;]{5,})' +
    '|^(?!.*\b(and|or|the|your)\b)(?=.*[,;\t|])(?=.*(password|passwd|pwd|\b(user(name)?|login|account|e-?mail|ssn|cvv|social security|credit ?card|card ?number)\b))(?:[\w #/.@"-]{1,30}[,;\t|])* *"?(password|passwd|pwd|pass|ssn|cvv|social security( number)?|credit ?card( number)?|card ?number)"? *(?:[,;\t|][\w #/.@"-]{0,30})*$' +
    '|\b\d{3}-\d{2}-\d{4}\b|\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b'
$SensitiveName = '(?i)pass(word|wd)?|cred(ential)?s?|secret|\bkeys?\b|logins?\b|\bssn\b|\baccounts\b'
function Find-SensitiveFiles([string[]]$Roots, [string[]]$AutoRoots) {
    $Roots = @($Roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if (-not $Roots) { return }
    Info "Reading text files under: $($Roots -join ', ')"
    $hits = @(Get-SensitiveHits $Roots)
    foreach ($h in $hits) { Warn "Possible passwords / personal data: $($h.File.FullName)   line: $($h.Line.Substring(0, [Math]::Min(80, $h.Line.Length)))" }
    Select-Items $hits { "$($_.File.FullName)   -> $($_.Line.Substring(0, [Math]::Min(60, $_.Line.Length)))" } {
        (CanDestroy) -and (Test-AutoQuarantineSensitive $_ $AutoRoots)
    } | ForEach-Object { Move-ToQuarantine $_.File.FullName }
}
function Test-AutoQuarantineSensitive($h, [string[]]$AutoRoots) {
    $path = $h.File.FullName
    # Under C:\Users a "do not share" list or *accounts* file is a planted password list; in a README share it can be
    # business data ("Accounts Payable 2024.csv"): there those two only get reported.
    $weak = "$($h.Line)" -match '(?i)do not share' -or ("$($h.Line)" -like '(file name)*' -and $h.File.BaseName -match '(?i)\baccounts\b' -and $h.File.BaseName -notmatch '(?i)pass(word|wd)?|cred(ential)?s?|secret|\bkeys?\b|logins?\b|\bssn\b')
    $under = @($AutoRoots | Where-Object { $_ -and $path.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) })
    $inShare = -not @($under | Where-Object { $_ -match '\\Users\\?$' })   # under a share root, not the Users root
    if ($weak -and $inShare) { return $false }
    # A file in a README share that only speaks of passwords (a policy, a form) is business data too
    if ($inShare -and "$($h.Line)" -notlike '(file name)*' -and $h.File.BaseName -notmatch '(?i)pass(word|wd)s?\b|cred(ential)?s?\b|secrets?\b|logins?\b|\bssn\b' -and
        -not (Select-String -LiteralPath $path -Pattern $SecretLine -Quiet -ErrorAction SilentlyContinue)) { return $false }
    $Cfg.QuarantineSensitiveInShares -and -not (Test-KeptPath $path -SharesToo:$false) -and [bool]$under
}
function Get-SensitiveHits([string[]]$Roots) {
    Get-ChildItem -LiteralPath $Roots -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 5MB -and $_.Extension.TrimStart('.').ToLower() -in $TextExt -and $_.FullName -notmatch '\\AppData\\|CyberPatriot|CCSClient|Bluefire|cp-quarantine|Forensic|README|cp-log-|CP-Errors|\\Full-Audit-\d{6}\.txt$|' + $NotScanned } |
        ForEach-Object {
            $m = Select-String -LiteralPath $_.FullName -Pattern $SensitivePattern -List -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($m) { [pscustomobject]@{ File = $_; Line = "$($m.Line)".Trim() } }
            # The name alone can give it away (dwg-viewer-update-keys.txt held a password list without the word "password").
            elseif ($_.BaseName -match $SensitiveName) { [pscustomobject]@{ File = $_; Line = "(file name) $((Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction SilentlyContinue))" } }
        }
}

# Attack output outside the user folders: a password spray saved "AFA.INTERNAL\hhogan:security1" to
# C:\ProgramData\tmp\valid.txt and a rogue LSA package logged "tstark:<new password>" to System32\ntds.txt.
# Neither file says "password", so a line counts when its user part is a real account name.
$CredDumpRoots = 'C:\ProgramData', 'C:\Users\Public', 'C:\Windows\Temp', 'C:\PerfLogs'
$CredDumpTop = 'C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Windows\SysWOW64'   # these only one level deep
function Get-AccountNames {
    $n = @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object Name)
    if ($IsDC) { $n += @(Get-ADUser -Filter * -ErrorAction SilentlyContinue | ForEach-Object SamAccountName) }
    # built-in names also turn up in ordinary logs ("Administrator: ..."), so only people's accounts count
    @($n | Where-Object { $_ -and $_ -notmatch '^(administrator|guest|defaultaccount|wdagutilityaccount|krbtgt)$' } | ForEach-Object { $_.ToLower() } | Sort-Object -Unique)
}
# user part (after an optional DOMAIN\ and a tool's "[+] " success mark), a separator, then something. With the separators of
# a table (comma, semicolon, tab, bar) exactly one field without a space: "jsmith,John Smith,Design" is a staff list.
$CredLineRe = '^(?:\[\+\]\s*)?(?:[\w.-]+\\)?([\w.$-]+)\s*(?::\s*\S+|[;,|\t]\s*[^\s;,|]+\s*$)'
function Test-CredentialLines([string[]]$Lines, [string[]]$Accounts) {
    foreach ($l in $Lines) { if ("$l".Trim() -match $CredLineRe -and $Matches[1].ToLower() -in $Accounts) { return "$l".Trim() } }
}
# Password-hash dump lines (pwdump / secretsdump / hashdump: user:RID:LM hash:NT hash:::). No business file has them,
# so these are looked for in the user folders too, where the account-name rule below would match ordinary text.
$HashDumpRe = '^(?:[\w.-]+\\)?[\w.$-]+:\d+:[0-9a-fA-F]{32}:[^:\s]*:::|^\s*\$krb5(tgs|asrep|pa)\$\d+\$'   # also Kerberoast / AS-REP roast output
function Get-HashDumps {
    Get-ChildItem -LiteralPath 'C:\Users' -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -gt 0 -and $_.Length -lt 5MB -and $_.Extension.TrimStart('.').ToLower() -in ($TextExt + 'dat', 'out', 'hash', 'hashes', 'ntds', 'pot', '') -and
                       $_.FullName -notmatch '\\AppData\\Local\\(Microsoft|Packages|Temp\\.*\.etl)|cp-quarantine|cp-log-' } |
        ForEach-Object { $l = @(Get-Content -LiteralPath $_.FullName -TotalCount 50 -ErrorAction SilentlyContinue) | Where-Object { $_ -match $HashDumpRe } | Select-Object -First 1
                         if ($l) { [pscustomobject]@{ File = $_; Line = "$l" } } }
}
function Get-CredentialDumps {
    Get-HashDumps
    $acc = Get-AccountNames; if (-not $acc) { return }
    $files = @($CredDumpRoots | Where-Object { Test-Path $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -Force -ErrorAction SilentlyContinue }) +
             @($CredDumpTop | ForEach-Object { Get-ChildItem -LiteralPath $_ -File -Force -ErrorAction SilentlyContinue })
    $files | Where-Object { $_.Length -gt 0 -and $_.Length -lt 1MB -and $_.Extension.TrimStart('.').ToLower() -in ($TextExt + 'dat', 'out', '') -and
                            $_.FullName -notmatch '\\ProgramData\\(Microsoft|Package Cache|regid\.|USOShared|USOPrivate|ssh\\)|CyberPatriot|CCSClient|Bluefire|cp-quarantine|cp-log-' } |
        ForEach-Object { $l = Test-CredentialLines @(Get-Content -LiteralPath $_.FullName -TotalCount 200 -ErrorAction SilentlyContinue) $acc
                         if ($l) { [pscustomobject]@{ File = $_; Line = $l } } }
}
# Moved without asking: not from a kept path or README share, and not a table whose first line names another second column.
function Test-AutoQuarantineDump($h) {
    if (Test-KeptPath $h.File.FullName) { return $false }
    if ("$($h.Line)" -match '^[^:]*[;,|\t]') {
        $first = "$(@(Get-Content -LiteralPath $h.File.FullName -TotalCount 5 -ErrorAction SilentlyContinue) | Where-Object { "$_".Trim() } | Select-Object -First 1)"
        if ($first -ne $h.Line -and $first -match '^\s*"?[A-Za-z][\w ]*"?\s*[;,|\t]\s*"?[A-Za-z][\w ]*"?\s*$' -and $first -match '(?i)user|name|login|account|staff|employee' -and $first -notmatch '(?i)pass|pwd|hash|secret|cred') { return $false }
    }
    $true
}
function Find-CredentialDumps {
    $hits = @(Get-CredentialDumps)
    foreach ($h in $hits) { Warn "Account name and password outside the user folders (attack output): $($h.File.FullName)   line: $($h.Line.Substring(0, [Math]::Min(60, $h.Line.Length)))" }
    Select-Items $hits { "$($_.File.FullName)   -> $($_.Line.Substring(0, [Math]::Min(60, $_.Line.Length)))" } { (CanDestroy) -and (Test-AutoQuarantineDump $_) } | ForEach-Object { Move-ToQuarantine $_.File.FullName }
}

# ==============================================================================
# 25. Backdoors: renamed tools in the Windows folders, and what is listening
#     The Windows 11 backdoor was netcat renamed to nvhostsvc.exe in System32, and it was not listening when we looked.
# ==============================================================================
$NcOrig = '^(nc|nc64|ncat|netcat|socat|cryptcat|powercat|psexec|psexesvc|plink|mimikatz|pwdump\d*|fgdump|lazagne|rubeus|sharphound|chisel|ngrok|hfs)(64)?(\.exe)?$'
$RunKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
           'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'

# Does this command line start that very file? Its full path, or its bare name when the entry gives no folder (Windows then
# looks in System32 first). C:\Windows\svchost.exe is not System32\svchost.exe, and agent.exe is not update-agent.exe.
function Test-StartsFile($Cmd, $Path) {
    $c = [Environment]::ExpandEnvironmentVariables("$Cmd") -replace '/', '\' -replace '(?i)^("?)(\\\?\?\\)?\\?SystemRoot\\', "`$1$env:windir\" -replace '(?i)^("?)(System32|SysWOW64)\\', "`$1$env:windir\`$2\"
    if ($c -match "(?i)(?<![\w.-])$([regex]::Escape($Path))(?!\.?[\w-])") { return $true }
    $leaf = Split-Path $Path -Leaf; $m = [regex]::Match($c, "(?i)(?<![\\\w.-])$([regex]::Escape($leaf))(?!\.?[\w-])")
    if (-not $m.Success -or $c.Substring(0, $m.Index) -match '(?i)[a-z]:\\(?:(?!\.(exe|com|cmd|bat)\b)[^"&|;])*$') { return $false }   # the end of another program's path with a space in it
    $own = Join-Path "$env:windir\System32" $leaf
    $own -eq $Path -or -not (Test-Path -LiteralPath $own)
}
# What starts this file? Services, scheduled tasks and Run entries that run it.
function Get-Launchers($Path) {
    $out = @()
    $out += @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { Test-StartsFile $_.PathName $Path } | ForEach-Object { [pscustomobject]@{ Kind = 'service'; Name = $_.Name; Detail = $_.PathName; Needed = [bool](Test-ServiceNeeded $_) } })
    $out += @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { @($_.Actions | Where-Object { Test-StartsFile "$($_.Execute) $($_.Arguments)" $Path }).Count } | ForEach-Object { [pscustomobject]@{ Kind = 'task'; Name = "$($_.TaskPath)$($_.TaskName)"; Detail = "$($_.Actions.Execute) $($_.Actions.Arguments)"; Task = $_ } })
    foreach ($k in $RunKeys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p) { $out += @($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and (Test-StartsFile $_.Value $Path) } | ForEach-Object { [pscustomobject]@{ Kind = 'run'; Name = $_.Name; Detail = "$($_.Value)"; Key = $k } }) }
    }
    $out += @(Get-RunOnceExEntries | Where-Object { Test-StartsFile $_.Cmd $Path } | ForEach-Object { [pscustomobject]@{ Kind = 'run'; Name = $_.Name; Detail = $_.Cmd; Key = $_.Key } })
    $out
}

# Kills it, switches off whatever launches it, and moves the file to C:\cp-quarantine. Never what the README keeps.
function Remove-Backdoor($Path) {
    $launch = @(Get-Launchers $Path); $need = @($launch | Where-Object { $_.Needed })
    if ($need -or (Test-KeptFile $Path)) { Warn "Kept, check it: $Path $(if ($need) { "is started by the required service $($need[0].Name)" } else { 'belongs to a kept path or a required program (config)' })"; return }
    # what the file really is goes along: a renamed netcat is never kept by its borrowed name
    $orig = "$((Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue).VersionInfo.OriginalFilename)"
    if (Test-ReadmeNamesItem 'file' ($Path -split '\\')[-1] "$Path $orig".Trim()) { return }
    Get-Process | Where-Object { $_.Path -eq $Path } | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue; Ok "Killed backdoor process $($_.ProcessName) (pid $($_.Id))" }
    foreach ($l in $launch) {
        switch ($l.Kind) {
            'service' { Stop-Service $l.Name -Force -ErrorAction SilentlyContinue; sc.exe config $l.Name start= disabled | Out-Null; Ok "Stopped and disabled service $($l.Name) -> $($l.Detail)" }
            'task'    { Save-TaskDefinition $l.Task; $l.Task | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue; Ok "Deleted scheduled task $($l.Name) -> $($l.Detail)" }
            'run'     { Remove-ItemProperty $l.Key -Name $l.Name -ErrorAction SilentlyContinue; Ok "Removed autorun $($l.Name) -> $($l.Detail)" }
        }
    }
    Start-Sleep -Milliseconds 400
    Move-ToQuarantine $Path
}

function Find-RenamedTools {
    Info 'Checking every .exe in Windows, System32 and SysWOW64 (takes a minute)...'
    $sus = @(Get-RenamedToolHits (Get-ChildItem "$env:windir\System32\*.exe", "$env:windir\SysWOW64\*.exe", "$env:windir\*.exe" -Force -ErrorAction SilentlyContinue))
    # The Windows features window removes Telnet/TFTP while the run goes on; a file caught mid-removal reads as
    # unsigned with no version info (telnet.exe on the first Windows 11 run). Only when something was flagged:
    # let that window finish, then look at the flagged files again.
    # Only the features window's own files can be caught mid-removal: a planted dwmhostsvc.exe must not wait (84 s).
    if (@($sus | Where-Object { $_.File.Name -match '^(telnet|tftp|tcpsvcs|tlntsvr|tlntadmn|snmp|snmptrap|workfolders|mount|umount|showmount|nfsadmin)\.exe$' }) -and $Auto -and $ErrorReport) {
        $end = (Get-Date).AddMinutes(5)
        while ((Get-Date) -lt $end -and -not (Select-String -LiteralPath $ErrorReport -Pattern '^===== Windows features' -Quiet -ErrorAction SilentlyContinue)) {
            Info 'Something looked odd in System32 - waiting for the Windows features window to finish, then checking again...'; Start-Sleep 10
        }
        $sus = @(Get-RenamedToolHits @($sus | ForEach-Object { Get-Item -LiteralPath $_.File.FullName -Force -ErrorAction SilentlyContinue }))
    }
    foreach ($s in $sus) { Warn "$(if ($s.Bad) { 'BACKDOOR? ' })$($s.File.FullName) $($s.Why)" }
    Select-Items $sus { "{0}{1}  - {2}" -f $(if ($_.Bad) { '!! ' } else { '' }), $_.File.FullName, $_.Why } { $_.Bad -and (CanDestroy) -and $_.File.FullName -notmatch 'CyberPatriot|CCSClient|Bluefire' } |
        ForEach-Object { Remove-Backdoor $_.File.FullName }
}
function Get-RenamedToolHits($Files) {
    $listening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path } | Where-Object { $_ })
    foreach ($f in @($Files | Where-Object { $_ })) {
        $vi = $f.VersionInfo
        $orig = "$($vi.OriginalFilename)" -replace '\.mui$', ''
        $why = $null; $bad = $false
        if ($orig -match $NcOrig -or "$($vi.InternalName)" -match $NcOrig) {
            $why = "is really '$orig' ($($vi.FileDescription))"; $bad = $true
        } elseif ("$($vi.CompanyName)" -notmatch 'Microsoft') {
            $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue
            if ("$($sig.Status)" -ne 'Valid') {
                $launch = @(Get-Launchers $f.FullName)
                $why = "not a Microsoft file and not signed (company '$($vi.CompanyName)', original name '$orig')"
                if ($launch) { $why += "; started by $(($launch | ForEach-Object { "$($_.Kind) $($_.Name)" }) -join ', ')"; $bad = $true }
                if ($f.FullName -in $listening) { $why += '; LISTENING on the network'; $bad = $true }
            }
        }
        if ($why) { [pscustomobject]@{ File = $f; Why = $why; Bad = $bad } }
    }
}

# Ports -> program name, file, original file name and signature. Several snapshots, because a backdoor that
# restarts on a timer is easy to miss in one. Known remote-tool ports are named so they are not mistaken for it.
$KnownPorts = @{
    21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 25 = 'SMTP'; 53 = 'DNS'; 80 = 'HTTP'; 135 = 'Windows RPC'; 139 = 'NetBIOS'; 443 = 'HTTPS'; 445 = 'SMB file sharing'
    3389 = 'Remote Desktop'; 5040 = 'Windows CDP'; 5357 = 'Windows network discovery'; 5985 = 'WinRM'; 5986 = 'WinRM (TLS)'; 7680 = 'Windows Update delivery'
    5900 = 'VNC'; 5800 = 'VNC (web)'; 5938 = 'TeamViewer'; 7070 = 'AnyDesk'; 6568 = 'AnyDesk'; 8080 = 'HTTP (alternate; HFS uses 80 or 8080)'
    4444 = 'Metasploit default'; 1337 = 'common backdoor port'; 31337 = 'common backdoor port'; 6667 = 'IRC'
}
# One row per listening port + process (several snapshots: a backdoor that restarts on a timer is easy to miss in one).
# Scripts = script files outside Windows / Program Files that the process runs (powershell.exe -File C:\ProgramData\x.ps1).
function Get-Listeners($Snapshots = 3, $GapSeconds = 5) {
    $seen = @{}
    for ($i = 0; $i -lt $Snapshots; $i++) {
        if ($i) { Info "next snapshot in $GapSeconds s..."; Start-Sleep -Seconds $GapSeconds }
        Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
            $k = "$($_.LocalPort)|$($_.OwningProcess)"
            if (-not $seen.ContainsKey($k)) {
                $pr = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                $wp = Get-CimInstance Win32_Process -Filter "ProcessId=$($_.OwningProcess)" -ErrorAction SilentlyContinue; $cmd = "$($wp.CommandLine)"
                $seen[$k] = [pscustomobject]@{ Port = [int]$_.LocalPort; Addr = $_.LocalAddress; ProcId = $_.OwningProcess; Name = "$($pr.ProcessName)"; Path = "$($pr.Path)"; Cmd = $cmd; Scripts = @(Get-LaunchPaths $cmd -ScriptsOnly); Shots = 0; ParentId = $wp.ParentProcessId }
            }
            $seen[$k].Shots++
        }
    }
    # Processes of services that must keep running (a wrapper's child, node.exe under a service program, counts too; svchost's do not).
    $needed = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -and (Test-ServiceNeeded $_) })
    foreach ($r in @($seen.Values) | Sort-Object Port) {
        $orig = ''; $sig = ''
        $keep = @($r.Scripts | Where-Object { Test-KeptFile $_ }).Count -or ($r.Path -and (Test-KeptFile $r.Path)) -or
            @($needed | Where-Object { $_.ProcessId -eq $r.ProcId -or ($r.ParentId -and $_.ProcessId -eq $r.ParentId -and $_.PathName -notmatch '\\svchost\.exe') }).Count
        if ($r.Path -and (Test-Path -LiteralPath $r.Path)) {
            $orig = "$((Get-Item -LiteralPath $r.Path).VersionInfo.OriginalFilename)" -replace '\.mui$', ''
            $sig = "$((Get-AuthenticodeSignature -LiteralPath $r.Path -ErrorAction SilentlyContinue).Status)"
        }
        $flag = ''
        if ($r.Path -match 'CyberPatriot|CCSClient|Bluefire') { }   # scoring engine
        elseif ($r.Scripts.Count) { $flag = '!!' }
        elseif ($r.Name -match $NcOrig -or $orig -match $NcOrig) { $flag = '!!' }
        elseif ($r.Path -and $sig -ne 'Valid' -and $r.Path -match '^[A-Za-z]:\\Windows\\') { $flag = '!!' }
        elseif ($r.Path -and $sig -ne 'Valid') { $flag = '? ' }
        if ($keep -and $flag -eq '!!') { $flag = '? ' }   # a required service, app or kept path: listed for a person, never removed
        $r | Add-Member NoteProperty Orig $orig -PassThru | Add-Member NoteProperty Sig $sig -PassThru | Add-Member NoteProperty Flag $flag -PassThru
    }
}
# Kills a listener that runs a script and removes what starts it (task / Run key / service) plus the script itself.
function Remove-ScriptListener($r) {
    Stop-Process -Id $r.ProcId -Force -ErrorAction SilentlyContinue; Ok "Killed listener $($r.Name) (pid $($r.ProcId), port $($r.Port)) running $($r.Scripts -join ', ')"
    foreach ($sc in $r.Scripts) { Remove-Backdoor $sc }
}
function Show-Listeners($Snapshots = 3, $GapSeconds = 5, $Rows) {
    if (-not $Rows) { $Rows = @(Get-Listeners $Snapshots $GapSeconds) }
    foreach ($r in $Rows) {
        $known = if ($KnownPorts.ContainsKey($r.Port)) { "[$($KnownPorts[$r.Port])]" } else { '' }
        $line = "{0,-2} {1,-6} {2,-22} pid {3,-6} {4}  {5} {6}{7}" -f $r.Flag, $r.Port, $r.Name, $r.ProcId, $r.Path, $known,
            $(if ($r.Orig -and $r.Path -and $r.Orig -ne (Split-Path $r.Path -Leaf)) { "(original name: $($r.Orig)) " } else { '' }),
            $(if ($r.Shots -lt $Snapshots) { "(seen in $($r.Shots) of $Snapshots snapshots - comes and goes)" } else { '' })
        if ($r.Scripts.Count -and $r.Flag -eq '!!') { Warn "LISTENING BACKDOOR? runs script $($r.Scripts -join ', '): $line" }
        elseif ($r.Flag -eq '!!') { Warn "LISTENING BACKDOOR? $line" } elseif ($r.Flag -or $r.Shots -lt $Snapshots) { Warn "Listener to check: $line" } else { Say "  $line" }
    }
    Info 'A known remote-tool port (AnyDesk 7070, TeamViewer 5938, VNC 5900) is that tool, not a backdoor: uninstall the tool.'
    foreach ($r in $Rows | Where-Object { $_.Flag -eq '!!' }) {
        if ($r.Scripts.Count) {
            if ((CanDestroy "kill listener $($r.Name) pid $($r.ProcId) running $($r.Scripts -join ', ')") -and (Ask "Kill $($r.Name) (port $($r.Port)) and remove $($r.Scripts -join ', ')?" $true)) { Remove-ScriptListener $r }
        } elseif ($r.Path -and $r.Path -notmatch 'CyberPatriot|CCSClient|Bluefire') {
            if ((CanDestroy "remove listening backdoor $($r.Path)") -and (Ask "Remove $($r.Path) (listening on $($r.Port))?" $true)) { Remove-Backdoor $r.Path }
        }
    }
}

# ==============================================================================
# 26. Older copies of a program left next to the updated one (7-Zip 24.05 beside 26.06)
# ==============================================================================
function Remove-OldVersions {
    $groups = Get-Installed | Where-Object { $_.DisplayName -notmatch 'microsoft|redistributable|runtime|\.net|driver|update|vmware' } |
        Group-Object { (($_.DisplayName -replace '\(?\bx(64|86)\b[^)]*\)?', '') -replace '[\d\.]+', '' -replace '\s+', ' ').Trim().ToLower() } |
        Where-Object { $_.Count -gt 1 -and $_.Name }
    $old = foreach ($g in $groups) {
        $sorted = @($g.Group | Sort-Object { try { [version](("$($_.DisplayVersion)" -replace '[^\d\.]', '').Trim('.')) } catch { [version]'0.0' } } -Descending)
        foreach ($x in @($sorted | Select-Object -Skip 1 | Where-Object { $_.DisplayVersion -ne $sorted[0].DisplayVersion })) {
            # 'MySQL Server 5.7' in RequiredApps means that version, not the 8.0 beside it
            $only = @($Cfg.RequiredApps | Where-Object { $_ -and "$($x.DisplayName)".IndexOf("$_", [StringComparison]::OrdinalIgnoreCase) -ge 0 -and "$($sorted[0].DisplayName)".IndexOf("$_", [StringComparison]::OrdinalIgnoreCase) -lt 0 })
            if ($only) { Say "  [=] Keeping $($x.DisplayName) $($x.DisplayVersion) beside $($sorted[0].DisplayName) (README: $($only[0]))" DarkGreen } else { $x }
        }
    }
    Select-Items $old { "$($_.DisplayName) $($_.DisplayVersion)  (a newer version is also installed)" } { CanDestroy } | ForEach-Object { Uninstall-App $_ }
}

# ==============================================================================
# 27. Windows Update: automatic, and security / quality updates only
# ==============================================================================
# Local Group Policy keeps its own copy of machine policy in Registry.pol and re-applies it at every gpupdate,
# undoing a plain registry edit (this is what happened on the Windows 11 image). If that file already sets
# the value, change the number in place there as well. Only touches an existing DWORD entry; a backup is kept.
function Set-PolDword($Key, $Name, [int]$Value) {
    $pol = "$env:windir\System32\GroupPolicy\Machine\Registry.pol"
    if (-not (Test-Path $pol)) { return }
    try {
        $b = [IO.File]::ReadAllBytes($pol)
        if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return }
        $needle = [Text.Encoding]::Unicode.GetBytes("[$Key`0;$Name`0;")
        $low = [Text.Encoding]::Unicode.GetBytes("[$Key`0;$Name`0;".ToLower()); $up = [Text.Encoding]::Unicode.GetBytes("[$Key`0;$Name`0;".ToUpper())
        $at = -1
        for ($i = 8; $i -le $b.Length - $needle.Length; $i += 2) {
            $hit = $true
            for ($j = 0; $j -lt $needle.Length; $j++) { $x = $b[$i + $j]; if ($x -ne $needle[$j] -and $x -ne $low[$j] -and $x -ne $up[$j]) { $hit = $false; break } }
            if ($hit) { $at = $i; break }
        }
        if ($at -lt 0) { return }                       # local Group Policy does not manage this value
        $p = $at + $needle.Length                        # type(4) ';'(2) size(4) ';'(2) data
        if ($p + 16 -gt $b.Length) { return }
        if ([BitConverter]::ToInt32($b, $p) -ne 4 -or [BitConverter]::ToInt32($b, $p + 6) -ne 4) { Warn "Registry.pol: $Name is not a DWORD - set it in gpedit.msc"; return }
        if ([BitConverter]::ToInt32($b, $p + 12) -eq $Value) { return }
        Copy-Item $pol "$pol.cp-backup" -Force
        [BitConverter]::GetBytes($Value).CopyTo($b, $p + 12)
        [IO.File]::WriteAllBytes($pol, $b)
        $script:PolChanged = $true
        Ok "Local Group Policy file: $Name = $Value (so gpupdate does not put the old value back)"
    } catch { Warn "Registry.pol ($Name): $($_.Exception.Message)" }
}

# The notice before an update restarts the PC, switched off (SetAutoRestartNotificationDisable): Windows reads it from the policy key,
# from the MDM policy store (PolicyManager, where the policy is copied with its provider values) and from Windows Update's own settings.
function Clear-UpdateRestartNotice {
    $n = 'SetAutoRestartNotificationDisable'
    $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    if ("$((Get-ItemProperty $pk -ErrorAction SilentlyContinue).$n)" -notmatch '^0?$') { Remove-ItemProperty $pk -Name $n -ErrorAction SilentlyContinue; Ok "Windows Update policy: $n removed (the restart notice shows again)" }
    $mk = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'
    if ("$((Get-ItemProperty $mk -ErrorAction SilentlyContinue).$n)" -notmatch '^0?$') {
        Remove-ItemProperty $mk -Name $n, "${n}_ProviderSet", "${n}_WinningProvider" -ErrorAction SilentlyContinue; Ok "Windows Update MDM policy store: $n removed (the restart notice shows again)" }
    $ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    if ("$((Get-ItemProperty $ux -ErrorAction SilentlyContinue).RestartNotificationsAllowed2)" -eq '0') { Set-ItemProperty $ux RestartNotificationsAllowed2 1 -Type DWord; Ok 'Windows Update settings: RestartNotificationsAllowed2 = 1 (the restart notice shows)' }
}
# Mode 4 = download and install automatically. Mode 3 = download, ask to install. Mode 2 = notify only.
function Set-WindowsUpdatePolicy($Mode = 4) {
    $script:PolChanged = $false
    Sync-PolFiles   # before any refresh below: Remote Desktop, firewall and Defender values set since
    [void](Remove-BadPolEntries 'Update')   # 'Configure Automatic Updates = Disabled' in gpedit.msc: entries that undo everything below
    $auKey = 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; $au = "HKLM:\$auKey"
    $want = [ordered]@{ NoAutoUpdate = 0; AUOptions = [int]$Mode }
    if ($Mode -eq 4) { $want.ScheduledInstallDay = 0; $want.ScheduledInstallTime = 3 }
    # Updates that install themselves must not restart the PC while someone is signed in: other windows (features, app updates,
    # Defender scan) may still be working, and a restart that installs updates can take a long time.
    if ($Mode -ge 3) { $want.NoAutoRebootWithLoggedOnUsers = 1 }
    foreach ($n in $want.Keys) { Set-Reg $au $n $want[$n] "Windows Update policy: $n = $($want[$n])"; Set-PolDword $auKey $n $want[$n] }
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name DisableWindowsUpdateAccess, DoNotConnectToWindowsUpdateInternetLocations, SetDisableUXWUAccess -ErrorAction SilentlyContinue
    Clear-UpdateRestartNotice
    foreach ($s in 'wuauserv', 'UsoSvc', 'BITS') {
        $svc = Get-Service $s -ErrorAction SilentlyContinue
        if ($svc -and $svc.StartType -eq 'Disabled') { sc.exe config $s start= demand | Out-Null; Ok "Windows Update service $s was disabled - set back to manual" }
    }
    if ($script:PolChanged) { gpupdate /target:computer /force | Out-Null }
    $now = Get-ItemProperty $au -ErrorAction SilentlyContinue
    if ($now.NoAutoUpdate -eq 0 -and $now.AUOptions -eq $Mode) { Ok "Checked: automatic updates on, option $Mode" }
    else { Warn "Windows Update policy did not stick (NoAutoUpdate=$($now.NoAutoUpdate), AUOptions=$($now.AUOptions)). Set it in gpedit.msc: Configure Automatic Updates = ENABLED, option $Mode. ('Disabled' there turns updates OFF.)" }
}

# Installs security / cumulative / quality updates. Never feature updates, upgrades or previews (READMEs forbid them).
function Install-SecurityUpdates {
    Info 'Searching Windows Update (this can take several minutes)...'
    $session = New-Object -ComObject Microsoft.Update.Session
    $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $todo = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $found.Updates) {
        if ($u.Title -match 'Feature update|Upgrade to Windows|Preview|Insider') { Say "  [skip] $($u.Title)" DarkGray; continue }
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$todo.Add($u); Say "  [get]  $($u.Title)"
    }
    if (-not $todo.Count) { Ok 'No security or quality updates are waiting'; return }
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $todo; [void]$dl.Download()
    $ins = $session.CreateUpdateInstaller(); $ins.Updates = $todo; $res = $ins.Install()
    if ($res.ResultCode -eq 2) { Ok "Installed $($todo.Count) Windows update(s)" } else { Warn "Windows Update finished with result code $($res.ResultCode) (2 = success, 3 = some failed)" }
    if ($res.RebootRequired) { Warn 'A reboot is needed to finish Windows updates. Reboot, then check the scoring report did not lose anything.' }
}

# ==============================================================================
# 28. Default browser for all users (Chrome, Firefox or Edge)
# ==============================================================================
function Set-DefaultBrowser($Browser) {
    $b = switch -Regex ("$Browser") {
        'chrome'  { @{ ProgId = 'ChromeHTML'; Name = 'Google Chrome' } }
        'firefox' { @{ ProgId = (Get-ChildItem 'Registry::HKEY_CLASSES_ROOT' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'FirefoxHTML*' } | Select-Object -First 1).PSChildName; Name = 'Firefox' } }
        'edge'    { @{ ProgId = 'MSEdgeHTM'; Name = 'Microsoft Edge' } }
        default   { $null }
    }
    if (-not $b) { Warn "DefaultBrowser '$Browser' is not one of Chrome, Firefox, Edge - set it by hand in Settings > Apps > Default apps"; return }
    if (-not $b.ProgId -or -not (Test-Path "Registry::HKEY_CLASSES_ROOT\$($b.ProgId)")) { Warn "$($b.Name) is not registered - install or repair it (system-wide) first."; return }
    $xml = Join-Path $env:ProgramData 'cp-default-browser.xml'
    @('<?xml version="1.0" encoding="UTF-8"?>', '<DefaultAssociations>') +
        ('.htm', '.html', '.shtml', '.xht', '.xhtml', 'http', 'https' | ForEach-Object { "  <Association Identifier=`"$_`" ProgId=`"$($b.ProgId)`" ApplicationName=`"$($b.Name)`" />" }) +
        '</DefaultAssociations>' | Set-Content $xml -Encoding ASCII
    dism.exe /Online /Import-DefaultAppAssociations:"$xml" | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok 'Default app associations imported (new users)' } else { Warn "dism import failed ($LASTEXITCODE)" }
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' DefaultAssociationsConfiguration $xml "Default browser policy -> $($b.Name) (applied at every sign-in, all users)" 'String'
    if ($b.ProgId -eq 'ChromeHTML') { Set-Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' DefaultBrowserSettingEnabled 1 'Chrome policy: Chrome is the default browser' }
    Info "Your session picks it up after sign-out. To set it right now: Settings > Apps > Default apps > $($b.Name) > Set default."
    if (-not $Auto) { Start-Process 'ms-settings:defaultapps' -ErrorAction SilentlyContinue }
}

# ==============================================================================
# 29. IIS (when the README makes the web server critical)
# ==============================================================================
$AppCmd = "$env:windir\System32\inetsrv\appcmd.exe"
function Invoke-AppCmd($Label) {
    $out = & $AppCmd @args 2>&1
    if ($LASTEXITCODE -eq 0) { Ok $Label } else { Warn "$Label : $out" }
}

# DNS the README needs: keep it running; no zone transfers to any server; AD zones take secure updates only.
function Set-DnsHardening {
    if (-not (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) { Warn 'DNS is critical but the DnsServer module is missing'; return }
    foreach ($z in Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' }) {
        if ("$($z.SecureSecondaries)" -ne 'NoTransfer') { Set-DnsServerPrimaryZone -Name $z.ZoneName -SecureSecondaries NoTransfer -ErrorAction SilentlyContinue; Ok "DNS zone $($z.ZoneName): zone transfers off" }
        if ($z.IsDsIntegrated -and "$($z.DynamicUpdate)" -ne 'Secure') { Set-DnsServerPrimaryZone -Name $z.ZoneName -DynamicUpdate Secure -ErrorAction SilentlyContinue; Ok "DNS zone $($z.ZoneName): secure dynamic updates only" }
    }
    # Answers to queries the server did not make are not cached (cache pollution protection)
    $c = Get-DnsServerCache -ErrorAction SilentlyContinue
    if ($c -and -not $c.EnablePollutionProtection) {
        Set-DnsServerCache -PollutionProtection $true -ErrorAction SilentlyContinue
        if ((Get-DnsServerCache -ErrorAction SilentlyContinue).EnablePollutionProtection) { Ok 'DNS cache pollution protection on (answers to queries it did not make are ignored)' } else { Warn 'DNS cache pollution protection is still off' }
    }
}

# Anonymous FTP logon off at the site defaults and on every FTP site. Also when FTP is not needed and its service is
# disabled: an installed FTP server that allows anonymous logon is still a finding. Returns the FTP site names.
function Disable-FtpAnonymous {
    if (-not (Test-Path $AppCmd)) { return @() }
    Invoke-AppCmd 'FTP site defaults: anonymous logon off' set config /section:system.applicationHost/sites '/siteDefaults.ftpServer.security.authentication.anonymousAuthentication.enabled:false' /commit:apphost
    $sites = @(& $AppCmd list site | ForEach-Object { if ($_ -match '^SITE "([^"]+)".*bindings:[^)]*\bftp/') { $matches[1] } })
    foreach ($s in $sites) {
        Invoke-AppCmd "FTP site '$s': anonymous logon off" set config /section:system.applicationHost/sites "/[name='$s'].ftpServer.security.authentication.anonymousAuthentication.enabled:false" /commit:apphost
    }
    $sites
}

# FTP the README needs: keep it running, but only named accounts may log on (anonymous off, basic on), on every FTP site.
function Set-FtpSecurity {
    if (-not (Test-Path $AppCmd)) { Warn 'FTP is critical but IIS (appcmd.exe) is missing'; return }
    sc.exe config ftpsvc start= auto | Out-Null; Start-Service ftpsvc -ErrorAction SilentlyContinue
    if ((Get-Service ftpsvc -ErrorAction SilentlyContinue).Status -eq 'Running') { Ok 'FTP service (ftpsvc) automatic and running' } else { Warn 'ftpsvc is not running - check services.msc' }
    Enable-NetFirewallRule -DisplayGroup 'FTP Server' -ErrorAction SilentlyContinue
    $sites = Disable-FtpAnonymous
    if (-not $sites) { Info 'No FTP site found in IIS' }
    foreach ($s in $sites) {
        Invoke-AppCmd "FTP site '$s': basic (named account) logon on" set config /section:system.applicationHost/sites "/[name='$s'].ftpServer.security.authentication.basicAuthentication.enabled:true" /commit:apphost
        Info "FTP site '$s' authorization rules: $((& $AppCmd list config "$s" /section:system.ftpServer/security/authorization) -join ' ')"
    }
}

# Lists Allow ACEs that give a non-admin principal write/delete/permission rights on a folder.
function Show-NonAdminWrite($Path) {
    $okSids = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'   # SYSTEM, Admins, CREATOR OWNER, TrustedInstaller
    $bad = (Get-Acl $Path).Access | Where-Object {
        $ace = $_
        $sid = try { $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $ace.IdentityReference.Value }
        $ace.AccessControlType -eq 'Allow' -and $sid -notin $okSids -and ([int64]$ace.FileSystemRights -band 0x500D0156)
    }
    if ($bad) { $bad | ForEach-Object { Warn "$Path : $($_.IdentityReference) has $($_.FileSystemRights)" } } else { Say "  [=] $Path : only admins can write" DarkGreen }
}

function Get-IisRoots {
    if (-not (Test-Path $AppCmd)) { return @() }
    $roots = @(& $AppCmd list vdir /text:physicalPath | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Where-Object { Test-Path $_ } | Sort-Object -Unique)
    if (-not $roots) { $roots = @('C:\inetpub\wwwroot') }   # never let Get-ChildItem fall back to the current folder
    $roots
}

# Web pages that hand a visitor's input to a shell or to eval: PHP, ASP, ASP.NET, JSP, ColdFusion, CGI. Pages that merely
# contain system( or Process.Start (WordPress has dozens) are not one.
function Test-WebShell([string]$Text, $Ext) {
    $o = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline'; $has = { param($rx) [regex]::IsMatch($Text, $rx, $o) }
    if ("$Ext" -match '^\.?(ps1|bat)$') { return $false }
    if ("$Ext" -match '^\.?php') {
        $in = '(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$HTTP_(?:GET|POST)_VARS|php://input|\$_SERVER\s*\[\s*[''"]HTTP_)'
        $run = '(?<![\w>:$])(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec|create_function)\s*\('
        return (& $has "$run[^;]{0,400}?$in") -or (& $has "\`$(\w+)\s*=[^;=][^;]{0,300}?$in[^;]{0,300};.{0,1500}?$run[^;]{0,200}\`$\1\b") -or
            (& $has '(?<![\w>:$])(?:eval|assert)\s*\(\s*@?\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode|hex2bin|strrev)\s*\(') -or
            (& $has '\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,60}\]\s*\(') -or (& $has '=\s*`[^`''";\r\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)')
    }
    if ("$Ext" -match '^\.?(cgi|pl|py)$') { return (& $has '\bos\.(?:system|popen)\s*\(|\bsubprocess\.|(?<![\w>.])(?:system|exec)\s*[\(\s]|\bqx\b') -and (& $has 'FieldStorage|QUERY_STRING|\bparam\s*\(') }
    (& $has '(?<![\w.])(?:eval|execute|executeglobal)\s*\(?\s*request\b') -or
        ((& $has 'ProcessStartInfo|Process\.Start|WScript\.Shell|Shell\.Application|getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder') -and (& $has '\b(?:cmd|powershell)(?:\.exe)?["''\s]|/bin/(?:ba)?sh|getRuntime') -and (& $has '\bRequest\b|\.Text\b|getParameter')) -or
        ((& $has 'Assembly\.Load\s*\(') -and (& $has '\bRequest\b') -and (& $has 'FromBase64String|BinaryRead|InputStream')) -or ((& $has '<cfexecute\b') -and (& $has '\b(?:form|url)\.'))
}
# A handler mapping that hands a file of a kind that holds no code (audio, video, picture, document, archive) to a script engine (ASP.NET's
# page or handler factory, ISAPI asp.dll / aspnet_isapi.dll, CGI, FastCGI, PHP): an uploaded "picture" then runs as a page. Script
# extensions are never in the list.
function Test-IisMediaExt([string]$Path) { "$Path".Trim().TrimEnd('*') -match '(?i)\.(wav|mp3|m4a|aac|ogg|oga|flac|wma|mid|midi|mp4|m4v|avi|mov|wmv|mkv|webm|mpg|mpeg|flv|3gp|jpg|jpeg|jpe|png|gif|bmp|ico|svg|tif|tiff|webp|heic|pdf|doc|docx|xls|xlsx|ppt|pptx|odt|ods|odp|rtf|txt|csv|log|md|xps|zip|rar|7z|gz|tgz|tar|bz2|cab|iso)$' }
function Test-IisMediaHandler([string]$Path, [string]$Type, [string]$Modules, [string]$Script) {
    if (-not (Test-IisMediaExt $Path)) { return $false }
    "$Type" -match '(?i)PageHandlerFactory|SimpleHandlerFactory|WebServiceHandlerFactory|System\.Web\.UI\.Page\b|HttpRemotingHandlerFactory' -or
        "$Modules" -match '(?i)\b(IsapiModule|CgiModule|FastCgiModule)\b' -or "$Script" -match '(?i)(\\|^)(asp|aspnet_isapi|php\d*isapi|php\d*ts)\.dll|php[\w-]*\.exe|perl\w*\.exe|python\w*\.exe|\.cgi\b'
}
# Backup, old and source copies of a page that IIS must never hand out (the server level denies them, a web.config may not allow them).
function Get-IisBackupExts { 'bak', 'old', 'orig', 'save', 'sav', 'swp', 'tmp', 'inc', 'sql' }
# Keys, certificates, databases, settings and source code: a web.config may not give them a MIME type (that serves them).
function Get-IisSecretExts { 'key', 'pem', 'pfx', 'p12', 'mdb', 'ldb', 'config', 'cs', 'vb' }
# The backup or source file types (or the types in $Exts) a README wants a site to serve: a sentence that names the type (".bak") and
# speaks of serving, downloading or reaching it, and does not say that it must not be.
function Get-IisServedExts([string]$Readme, [string[]]$Exts = @(Get-IisBackupExts)) {
    if (-not "$Readme".Trim()) { return }
    foreach ($x in $Exts) {
        foreach ($s in [regex]::Split($Readme, '[.!?;](?=\s)|\r?\n\s*\r?\n')) {
            if ($s -notmatch "(?i)(?<![\w-])\.$x(?![\w-])" -or $s -notmatch '(?i)\b(serv(e|es|ed|ing)|download\w*|reach\w*|available|access\w*|open|publish\w*|allow\w*)\b') { continue }
            if ($s -match '(?i)\b(no|not|never|nobody|without|cannot|can''t|mustn''t|block\w*|den(y|ies|ied))\b') { continue }
            $x; break }
    }
}
function Get-IisTextAttr([string]$Tag, [string]$Name) { if ($Tag -match "(?i)\b$Name\s*=\s*([`"'])([^`"']*)\1") { $Matches[2] } else { '' } }
# Settings in a site's own web.config win over the server level. Either kind of quotes; only the values change.
# $KeepBrowse: a folder below its site's root whose own web.config turns directory browsing on keeps it (a download folder the image
# was built with). Uploads larger than $MaxContent bytes (IIS: 30000000) are refused again. A handler whose program lies outside
# Windows and Program Files goes, and so does a Refresh or Location header that sends visitors to a host $Readme does not name.
# A request filtering line that explicitly allows a backup or source file type (.bak, .old ...) allows it no more, and a staticContent
# mimeMap that serves one of them or a key, certificate, database, settings or source file (.key, .pfx, .mdb ...) goes together with its
# <remove> line for the same type, unless $ServeExt (the types the README wants the site to serve) holds it.
function Repair-WebConfigText([string]$t, [bool]$KeepExecute, [bool]$KeepCors, [bool]$KeepBrowse = $false, [int64]$MaxContent = 30000000, [string]$Readme = $null, [string[]]$ServeExt = @()) {
    $drop = if ($KeepExecute) { @('Write') } else { 'Write', 'Execute' }
    $serve = @($ServeExt | ForEach-Object { "$_".TrimStart('.').ToLower() }); $deny = @(Get-IisBackupExts) + @(Get-IisSecretExts) | Where-Object { $_ -notin $serve }
    $t = [regex]::Replace($t, '(?s)<staticContent\b.*?</staticContent\s*>', { param($b)
        $gone = @(foreach ($m in [regex]::Matches($b.Value, '(?i)<mimeMap\s[^>]*/>')) { $x = (Get-IisTextAttr $m.Value 'fileExtension').TrimStart('.').ToLower(); if ($x -in $deny) { $x } })
        if (-not $gone) { return $b.Value }
        [regex]::Replace($b.Value, '(?m)^[ \t]*<(mimeMap|remove)\s[^>]*/>[ \t]*\r?\n?|<(mimeMap|remove)\s[^>]*/>', { param($m)
            if ((Get-IisTextAttr $m.Value 'fileExtension').TrimStart('.').ToLower() -in $gone) { '' } else { $m.Value } }, 'IgnoreCase') }, 'IgnoreCase')
    $t = [regex]::Replace($t, '<add\s[^>]*\bfileExtension\s*=\s*["'']\.?[A-Za-z0-9]+["''][^>]*>', { param($m)
        $x = (Get-IisTextAttr $m.Value 'fileExtension').TrimStart('.').ToLower()
        if ($x -notin @(Get-IisBackupExts) -or $x -in @($ServeExt | ForEach-Object { "$_".TrimStart('.').ToLower() })) { return $m.Value }
        $m.Value -replace '(?i)(\ballowed\s*=\s*)(["''])true\2', '$1$2false$2' }, 'IgnoreCase')
    foreach ($r in @(if (-not $KeepBrowse) { , @('directoryBrowse', 'enabled', 'true', 'false') }) + @(, @('compilation', 'debug', 'true', 'false')) + @( @('customErrors', 'mode', 'Off', 'RemoteOnly'), @('trace', 'enabled', 'true', 'false'),
                   @('httpErrors', 'errorMode', 'Detailed', 'DetailedLocalOnly'), @('requestFiltering', 'allowDoubleEscaping', 'true', 'false'))) {
        $t = $t -replace "(<$($r[0])\b[^>]*?\b$($r[1])\s*=\s*)([`"'])$($r[2])\2", "`$1`$2$($r[3])`$2"
    }
    $t = [regex]::Replace($t, '(<requestLimits\b[^>]*?\bmaxAllowedContentLength\s*=\s*)(["''])(\d+)\2', { param($m) if ([decimal]$m.Groups[3].Value -gt $MaxContent) { "$($m.Groups[1].Value)$($m.Groups[2].Value)$MaxContent$($m.Groups[2].Value)" } else { $m.Value } }, 'IgnoreCase')
    $win = if ($env:windir) { $env:windir } else { 'C:\Windows' }
    $trusted = "(?i)^($([regex]::Escape($win))|[A-Za-z]:\\Windows|[A-Za-z]:\\Program Files( \(x86\))?|%windir%|%SystemRoot%|%ProgramFiles%|%ProgramFiles\(x86\)%)\\"
    $line = { param($rx) "(?m)^[ \t]*$rx[ \t]*\r?\n?|$rx" }
    $t = [regex]::Replace($t, (& $line '<add\s[^>]*\bscriptProcessor\s*=\s*(["''])([^"'']+)\1[^>]*/>'), { param($m)
        $sp = ($m.Value -replace '(?s)^.*?\bscriptProcessor\s*=\s*["'']([^"'']+)["''].*$', '$1').Trim().Trim('"')
        if ($sp -match $trusted -or [Environment]::ExpandEnvironmentVariables($sp) -match $trusted -or $sp -match 'CyberPatriot|CCSClient|Bluefire') { $m.Value } else { '' } }, 'IgnoreCase')
    $t = [regex]::Replace($t, (& $line '<add\s[^>]*\bpath\s*=\s*["''][^"'']+["''][^>]*/>'), { param($m)
        if (Test-IisMediaHandler (Get-IisTextAttr $m.Value 'path') (Get-IisTextAttr $m.Value 'type') (Get-IisTextAttr $m.Value 'modules') (Get-IisTextAttr $m.Value 'scriptProcessor')) { '' } else { $m.Value } }, 'IgnoreCase')
    $t = [regex]::Replace($t, (& $line '<add\s[^>]*\bextension\s*=\s*["'']\.[A-Za-z0-9]+["''][^>]*\btype\s*=\s*["''][^"'']*(?:Page|WebHandler|WebService)BuildProvider[^"'']*["''][^>]*/>'), { param($m)
        if (Test-IisMediaExt (Get-IisTextAttr $m.Value 'extension')) { '' } else { $m.Value } }, 'IgnoreCase')
    $t = [regex]::Replace($t, (& $line '<add\s[^>]*\bname\s*=\s*["''](?:Refresh|Location)["''][^>]*/>'), { param($m)
        if ($m.Value -notmatch '(?i)\bvalue\s*=\s*["''][^"'']*?(?:https?:)?//([A-Za-z0-9.-]+)') { return $m.Value }
        $h = $Matches[1]
        if ($h -match '(?i)^(localhost|127\.\d+\.\d+\.\d+)$' -or $h -eq "$env:COMPUTERNAME" -or ($Readme -and $Readme -match "(?i)(?<![\w.-])$([regex]::Escape($h))(?![\w-])")) { $m.Value } else { '' } }, 'IgnoreCase')
    # Lines that open what IIS hides: any site may read the pages (Access-Control-Allow-Origin *), a folder IIS never serves made
    # servable (<remove segment="App_Data"/>), backup and source files given a MIME type so they download.
    # A folder the README leaves open to everyone (config KeepWebOpen, a public API) keeps its CORS header.
    $cors = '(?i)<add\s[^>]*\bname\s*=\s*["'']Access-Control-Allow-Origin["''][^>]*\bvalue\s*=\s*["'']\*["''][^>]*/>',
            '(?i)<add\s[^>]*\bvalue\s*=\s*["'']\*["''][^>]*\bname\s*=\s*["'']Access-Control-Allow-Origin["''][^>]*/>'
    foreach ($rx in @(if (-not $KeepCors) { $cors }) + @('(?i)<remove\s+segment\s*=\s*["''](App_Data|App_Code|App_GlobalResources|App_LocalResources|App_WebReferences|App_Browsers|bin|web\.config)["'']\s*/>',
                    ('(?i)<mimeMap\s[^>]*\bfileExtension\s*=\s*["'']\.(' + (@($deny) -join '|') + ')["''][^>]*/>'))) {
        $t = [regex]::Replace($t, "(?m)^[ \t]*$rx[ \t]*\r?\n?|$rx", '')
    }
    [regex]::Replace($t, '(<handlers\b[^>]*?\baccessPolicy\s*=\s*)(["''])([^"'']*)\2', {
        param($m) $v = @($m.Groups[3].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); $k = @($v | Where-Object { $_ -notin $drop })
        if ($k.Count -eq $v.Count) { $m.Value } else { "$($m.Groups[1].Value)$($m.Groups[2].Value)$(if ($k) { $k -join ', ' } else { 'Read, Script' })$($m.Groups[2].Value)" }
    }, 'IgnoreCase')
}
# KeepWebOpen entries as disk folders: a folder as it is, an IIS path (Site/folder) through the virtual directory that holds it
# (lines of "appcmd list vdir": VDIR "Site/app/" (physicalPath:C:\web\app)).
function Get-IisOpenDirs([string[]]$VdirLines, [string[]]$Open) {
    $v = @(foreach ($l in @($VdirLines | Where-Object { $_ })) { if ($l -match '^VDIR "([^"]+)" \(physicalPath:([^)]+)\)') { [pscustomobject]@{ Name = $matches[1].Trim('/'); Dir = [Environment]::ExpandEnvironmentVariables($matches[2]).TrimEnd('\') } } })
    foreach ($o in @($Open | Where-Object { "$_" })) {
        if ("$o" -match '^[A-Za-z]:\\') { "$o".TrimEnd('\'); continue }
        $p = "$o".Trim('/').Replace('\', '/')
        $m = @($v | Where-Object { $p -eq $_.Name -or $p.StartsWith("$($_.Name)/", 'OrdinalIgnoreCase') } | Sort-Object { $_.Name.Length } -Descending | Select-Object -First 1)
        if ($m) { ($m[0].Dir + ($p.Substring($m[0].Name.Length) -replace '/', '\')).TrimEnd('\') }
    }
}
# Does the README want visitors to see the list of files in this folder? A sentence that names the folder and speaks of its list of
# files (browse, list, index of files), and does not say that it must not be shown.
function Test-IisBrowseNamed([string]$Leaf, [string]$Readme) {
    if ("$Leaf".Length -lt 3 -or -not "$Readme".Trim()) { return $false }
    foreach ($s in [regex]::Split($Readme, '[.!?;](?=\s)|\r?\n\s*\r?\n')) {   # "the folder x lists its files; no other folder may" is two statements
        if ($s -notmatch "(?i)(?<![\w-])$([regex]::Escape($Leaf))(?![\w-])" -or $s -notmatch '(?i)\bbrows(e|es|ed|able|ing)\b|\b(list|listing|lists|index)\b|\bsee (the|all|its|which)\b.{0,20}\bfiles\b') { continue }
        if ($s -match '(?i)\b(no|not|never|nobody|without|off|disabled?|cannot|can''t|mustn''t)\b') { continue }
        return $true }
    $false
}
function Repair-WebConfig($Path, [string[]]$OpenDirs = @(), [string[]]$Roots = @()) {
    $b = [IO.File]::ReadAllBytes($Path)
    # Every byte that is not a value above stays as it is, whatever the encoding: UTF-16 by its mark, anything else byte by byte.
    $enc = if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { [Text.Encoding]::Unicode } elseif ($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { [Text.Encoding]::BigEndianUnicode } else { [Text.Encoding]::GetEncoding(28591) }
    $t = $enc.GetString($b)
    # Execute lets the site run programs: a folder that holds some (CGI, ISAPI; bin is ASP.NET's own) may need it.
    $cgi = $t -match '(?i)\baccessPolicy\s*=\s*["''][^"'']*\bExecute\b' -and @(Get-ChildItem -LiteralPath (Split-Path $Path) -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe', '.dll' -and $_.FullName -notmatch '\\bin\\' } | Select-Object -First 1).Count -gt 0
    if ($cgi) { Warn "${Path}: handlers may Execute programs and the folder holds some - kept; take Execute out of accessPolicy if the site has no CGI / ISAPI program" }
    $dir = (Split-Path $Path).TrimEnd('\')
    $open = [bool]@($OpenDirs | Where-Object { $_ -and ($dir -eq $_ -or $dir.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase)) }).Count
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    # a sub-folder's own web.config that turns directory browsing on keeps it when the README wants that folder's list of files seen
    # (or config KeepWebOpen names the folder); any other folder, and a site or virtual directory root, does not
    $sub = @($Roots | Where-Object { $_ -and $dir.StartsWith("$($_.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase) }).Count -and -not @($Roots | Where-Object { $_ -and $dir -eq $_.TrimEnd('\') }).Count
    $browse = $sub -and $t -match '(?i)<directoryBrowse\b[^>]*\benabled\s*=\s*["'']true["'']'
    $keepBrowse = $browse -and ($open -or (Test-IisBrowseNamed ($dir -split '[\\/]')[-1] $readme))
    if ($keepBrowse) { Warn "${Path}: directory browsing kept, the README or KeepWebOpen names this folder" }
    elseif ($browse) { Warn "${Path}: directory browsing of this folder is turned off - add the folder to KeepWebOpen if the README wants its list of files seen" }
    $max = if ("$($Cfg.IisMaxContentLength)" -match '^\d+$' -and [int64]$Cfg.IisMaxContentLength -gt 0) { [int64]$Cfg.IisMaxContentLength } else { 30000000 }
    $serve = @(Get-IisServedExts $readme (@(Get-IisBackupExts) + @(Get-IisSecretExts)))
    foreach ($x in $serve) { if ($t -match "(?i)<mimeMap\s[^>]*\bfileExtension\s*=\s*[`"']\.$x[`"']") { Warn "${Path}: the MIME type of .$x files stays, the README wants them served" } }
    $n = Repair-WebConfigText $t $cgi $open $keepBrowse $max $readme $serve
    if ($n -ceq $t) { return }
    $loads = { try { $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.Load($Path); $true } catch { $false } }; $was = & $loads
    New-Item 'C:\cp-quarantine' -ItemType Directory -Force | Out-Null
    $copy = Join-Path 'C:\cp-quarantine' (($Path -replace '[:\\]', '_') + '.before'); if (-not (Test-Path -LiteralPath $copy)) { Copy-Item -LiteralPath $Path $copy -Force }
    $attr = [IO.File]::GetAttributes($Path)
    try {
        [IO.File]::SetAttributes($Path, 'Normal'); [IO.File]::WriteAllBytes($Path, $enc.GetBytes($n))
        if ($was -and -not (& $loads)) { [IO.File]::WriteAllBytes($Path, $b); Warn "${Path}: left as it was (the changed file did not load) - fix it by hand" }
        else { Ok "Fixed browsing / debug / error / trace / request filtering / upload size / handler / CORS / redirect header / hidden folder / MIME / file type settings in $Path (the old file: $copy)" }
    } catch { Warn "${Path}: $($_.Exception.Message)" }
    finally { [IO.File]::SetAttributes($Path, $attr) }
}
# Is this account (DOMAIN\name, .\name or name) an administrator here or in its domain?
function Test-AdminAccount($Account) {
    $name = ("$Account" -split '\\')[-1] -replace '@.*$'; $dom = if ("$Account" -match '^([^\\.]+)\\') { $matches[1] } else { $env:COMPUTERNAME }
    if (-not $name) { return $false }
    $adm = @(Get-GroupMembers $AdminGrp); if ($dom -eq $env:COMPUTERNAME -and $name -in $adm) { return $true }
    $groups = @(try { ([ADSI]"WinNT://$dom/$name,user").psbase.Invoke('Groups') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) } } catch { })
    if (@($groups | Where-Object { $_ -in 'Domain Admins', 'Enterprise Admins', $AdminGrp }).Count) { return $true }
    $dom -ne $env:COMPUTERNAME -and -not $groups -and $name -in $adm   # the domain does not answer: the local Administrators group lists it by name
}
# An app pool cannot start with this account any more: it is gone or disabled, or this run gave it a new password.
function Test-PoolAccountLost($Account) {
    $name = ("$Account" -split '\\')[-1] -replace '@.*$'; if (-not $name) { return $true }
    if ($name -like '*$' -or (-not $IsDC -and "$Account" -match '^([^\\.]+)\\' -and $matches[1] -ne $env:COMPUTERNAME) -or (-not $IsDC -and "$Account" -match '@')) { return $false }   # a managed account, or another domain's
    $u = if ($IsDC) { try { Get-ADUser $name -Properties PasswordLastSet -ErrorAction Stop } catch { $null } } else { Get-LocalUser -Name $name -ErrorAction SilentlyContinue }
    -not $u -or $u.Enabled -eq $false -or ($u.PasswordLastSet -and $u.PasswordLastSet -gt (Get-Process -Id $PID).StartTime)
}
# TCP ports of the started web sites, from "appcmd list site": bindings:http/*:8080:,https/*:443:name,... (not loopback ones)
function Get-IisPorts([string[]]$Sites) {
    @(foreach ($s in $Sites) { if ($s -notmatch 'state:Stopped') { foreach ($m in [regex]::Matches($s, '(?i)[:,]https?/(\[[^\]]*\]|[^:,/]*):(\d+):')) { if ($m.Groups[1].Value -notmatch '^(127\.|\[::1\]|localhost)') { [int]$m.Groups[2].Value } } } }) | Sort-Object -Unique
}

# ---- applicationHost.config: settings appcmd's server-level commands do not reach (each pool, each site, each folder) ----
# Each Repair-Iis* function changes the XML document in memory and returns one line per change; Repair-IisHostConfig saves.
# A pool's failure settings can start a program when a worker is set aside (orphanActionExe) or shut down (autoShutdownExe).
function Repair-IisPoolPrograms([xml]$Xml) {
    foreach ($f in @($Xml.SelectNodes('//system.applicationHost/applicationPools/add/failure'))) {
        $pool = $f.ParentNode.GetAttribute('name')
        foreach ($a in 'orphanActionExe', 'orphanActionParams', 'autoShutdownExe', 'autoShutdownParams') {
            $v = $f.GetAttribute($a); if (-not $v) { continue }
            $f.RemoveAttribute($a); if ($a -match 'Exe$') { "app pool ${pool}: $a $v removed (it ran when a worker failed)" }
        }
        if ($f.GetAttribute('orphanWorkerProcess') -eq 'true') { $f.SetAttribute('orphanWorkerProcess', 'false'); "app pool ${pool}: failed workers are no longer kept aside" }
    }
}
# Environment variables of a pool that load a .NET profiler DLL into every worker (the system-wide ones are ProfilerEnv's).
function Repair-IisPoolEnvironment([xml]$Xml) {
    foreach ($e in @($Xml.SelectNodes('//system.applicationHost/applicationPools/*/environmentVariables/add'))) {
        $n = $e.GetAttribute('name'); if ($n -notmatch '(?i)^CORE?(CLR)?_(ENABLE_PROFILING|PROFILER(_PATH(_32|_64)?)?)$') { continue }
        $pool = $e.ParentNode.ParentNode.GetAttribute('name'); if (-not $pool) { $pool = 'defaults' }
        [void]$e.ParentNode.RemoveChild($e); "app pool ${pool}: environment variable $n=$($e.GetAttribute('value')) removed (it loads a profiler DLL into the site)"
    }
}
# Every site logs its requests, with the client's address and the user name: per-site logFile and per-folder httpLogging win
# over the server level that appcmd sets. A site's log folder inside any site's content folder goes back to IIS's own.
function Repair-IisSiteLogging([xml]$Xml) {
    $logHome = '%SystemDrive%\inetpub\logs\LogFiles'   # IIS's own
    $norm = { param($p) [Environment]::ExpandEnvironmentVariables("$p").Trim().Trim('"').Replace('/', '\').TrimEnd('\').ToLowerInvariant() }
    $content = @($Xml.SelectNodes('//system.applicationHost/sites/site/application/virtualDirectory[@physicalPath]') | ForEach-Object { & $norm $_.GetAttribute('physicalPath') } | Where-Object { $_ -match '^[a-z]:\\.|^\\\\' } | Select-Object -Unique)
    foreach ($l in @($Xml.SelectNodes('//system.applicationHost/sites/site/logFile | //system.applicationHost/sites/siteDefaults/logFile'))) {
        $site = $l.ParentNode.GetAttribute('name'); if (-not $site) { $site = 'defaults' }
        if ($l.GetAttribute('enabled') -eq 'false') { $l.SetAttribute('enabled', 'true'); "site ${site}: request logging on again" }
        $fl = $l.GetAttribute('logExtFileFlags')
        if ($fl) { $want = @($fl -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $add = @('ClientIP', 'UserName' | Where-Object { $_ -notin $want })
            if ($add) { $l.SetAttribute('logExtFileFlags', (($want + $add) -join ',')); "site ${site}: the log records $($add -join ' and ') too" } }
        # a log folder inside a site's content folder: anyone who can browse the site reads (or a page writes) the log
        $dir = $l.GetAttribute('directory')
        if ($dir -and (& $norm $dir) -ne (& $norm $logHome) -and @($content | Where-Object { $c = $_; $c -and ((& $norm $dir) -eq $c -or (& $norm $dir).StartsWith("$c\")) }).Count) {
            $l.SetAttribute('directory', $logHome); "site ${site}: the log folder $dir lay inside a web site's files - it is $logHome again" }
    }
    foreach ($h in @($Xml.SelectNodes('//location/system.webServer/httpLogging[@dontLog="true"]'))) {
        $h.SetAttribute('dontLog', 'false'); "location '$($h.SelectSingleNode('ancestor::location').GetAttribute('path'))': request logging on again"
    }
}
# A folder's <location> that is weaker than its site's: anonymous access where the site asks for a login (not in a folder the
# README leaves open to everyone, config KeepWebOpen), an SSL requirement of the site the folder lacks, a basic-authentication
# logon that gives a local logon's token (Interactive, Batch) where the site uses a network logon (ClearText, Network: the same
# kind). The folder gets the site's setting (the nearest location above it); a setting that is only different stays.
function Test-IisOpenPath([string]$Path, [string[]]$Open) {
    $p = $Path.Trim('/').Replace('\', '/')
    foreach ($o in @($Open | Where-Object { "$_" -and "$_" -notmatch '^[A-Za-z]:\\' } | ForEach-Object { "$_".Trim('/').Replace('\', '/') })) {
        if ($p -eq $o -or $p.StartsWith("$o/", 'OrdinalIgnoreCase')) { return $true } }
    $false
}
function Get-IisSslFlags([string]$v) { @($v -split '[,\s]+' | Where-Object { $_ -and $_ -ne 'None' }) }
# The basic-authentication logon method a README names for a site or folder (config IisLogonMethod = @{ 'Site/folder' = 'Network' }):
# written whichever way it goes, stronger or weaker; a location is added when the path has none. Repair-IisFolderOverrides leaves
# those paths alone.
function Get-IisReadmeLogonMethods {
    $m = $Cfg.IisLogonMethod; $r = @{}
    if ($m -is [hashtable]) { foreach ($k in $m.Keys) { $v = "$($m[$k])".Trim(); $p = "$k".Trim().Replace('\', '/').Trim('/')
        $ok = @('Interactive', 'Batch', 'Network', 'ClearText') | Where-Object { $_ -eq $v }
        if ($p -and $ok) { $r[$p] = $ok } else { Warn "config: IisLogonMethod '$k' = '$v' - use Interactive, Batch, Network or ClearText" } } }
    $r
}
function Set-IisReadmeLogonMethods([xml]$Xml) {
    $want = Get-IisReadmeLogonMethods
    foreach ($p in $want.Keys) {
        $l = @($Xml.SelectNodes('/configuration/location[@path]') | Where-Object { $_.GetAttribute('path').Trim('/') -eq $p }) | Select-Object -First 1
        if (-not $l) { $l = $Xml.CreateElement('location'); $l.SetAttribute('path', $p); [void]$Xml.DocumentElement.AppendChild($l) }
        $n = $l; foreach ($e in 'system.webServer', 'security', 'authentication', 'basicAuthentication') { $c = $n.SelectSingleNode($e); if (-not $c) { $c = $n.AppendChild($Xml.CreateElement($e)) }; $n = $c }
        $v = $n.GetAttribute('logonMethod')
        if ($v -ne $want[$p]) { $n.SetAttribute('logonMethod', $want[$p]); "location '$p': basic authentication logonMethod $(if ($v) { $v } else { '(not set)' }) -> $($want[$p]) (README)" }
    }
}
function Repair-IisFolderOverrides([xml]$Xml, [string[]]$Open = @($Cfg.KeepWebOpen)) {
    $locs = @($Xml.SelectNodes('/configuration/location[@path]'))
    $readme = Get-IisReadmeLogonMethods
    $get = { param($l, $xp, $a) $n = $l.SelectSingleNode($xp); if ($n -and $n.HasAttribute($a)) { $n } }
    $checks = @(@('system.webServer/security/authentication/anonymousAuthentication', 'enabled'), @('system.webServer/security/access', 'sslFlags'), @('system.webServer/security/authentication/basicAuthentication', 'logonMethod'))
    foreach ($l in $locs) {
        $path = $l.GetAttribute('path').Trim('/'); if ($path -notmatch '/') { continue }
        foreach ($c in $checks) {
            $mine = & $get $l $c[0] $c[1]; if (-not $mine) { continue }
            if ($c[1] -eq 'logonMethod' -and $readme.ContainsKey($path)) { continue }   # the README's own value
            $up = @($locs | Where-Object { $p = $_.GetAttribute('path').Trim('/'); $p -and $path.StartsWith("$p/", 'OrdinalIgnoreCase') -and (& $get $_ $c[0] $c[1]) } | Sort-Object { $_.GetAttribute('path').Length } -Descending | Select-Object -First 1)
            if (-not $up) { continue }
            $site = (& $get $up[0] $c[0] $c[1]).GetAttribute($c[1]); $v = $mine.GetAttribute($c[1])
            $new = $site
            $weaker = switch ($c[1]) {
                'enabled' { $site -eq 'false' -and $v -eq 'true' -and -not (Test-IisOpenPath $path $Open) }
                'sslFlags' { $want = @(Get-IisSslFlags $site | Where-Object { $_ -in 'Ssl', 'Ssl128', 'SslRequireCert' }); $have = @(Get-IisSslFlags $v)
                    $miss = @($want | Where-Object { $_ -notin $have }); $new = (@($have | Where-Object { -not ($_ -eq 'SslNegotiateCert' -and 'SslRequireCert' -in $miss) }) + $miss) -join ', '; [bool]$miss }
                default { $site -in 'ClearText', 'Network' -and $v -in 'Interactive', 'Batch' } }
            if ($weaker) { $site = $new; $mine.SetAttribute($c[1], $site); "location '$path': $(($c[0] -split '/')[-1]) $($c[1]) $v -> $site (as its site '$($up[0].GetAttribute('path'))')" }
        }
    }
}
# IIS's own server-level request filtering: the file types it refuses and the folder names it hides. Missing ones (or one allowed,
# or taken away with <remove>) are put back in applicationHost.config; a file type the README wants served stays served.
$IisDeniedExts = @('.asa', '.asax', '.ascx', '.master', '.skin', '.browser', '.sitemap', '.config', '.cs', '.csproj', '.vb', '.vbproj', '.webinfo', '.licx',
    '.resx', '.resources', '.mdb', '.vjsproj', '.java', '.jsl', '.ldb', '.dsdgm', '.ssdgm', '.lsad', '.ssmap', '.cd', '.dsprototype', '.lsaprototype', '.sdm',
    '.sdmDocument', '.mdf', '.ldf', '.ad', '.dd', '.ldd', '.sd', '.adprototype', '.lddprototype', '.exclude', '.refresh', '.compiled', '.msgx', '.vsdisco', '.rules')
$IisHiddenSegments = @('web.config', 'bin', 'App_code', 'App_GlobalResources', 'App_LocalResources', 'App_WebReferences', 'App_Data', 'App_Browsers')
function Repair-IisFilterDefaults([xml]$Xml) {
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $serve = @(if (Get-Command Get-IisServedExts -ErrorAction SilentlyContinue) { Get-IisServedExts $readme @($IisDeniedExts | ForEach-Object { $_.TrimStart('.') }) })
    $n = $Xml.DocumentElement
    foreach ($e in 'system.webServer', 'security', 'requestFiltering') { $c = $n.SelectSingleNode($e); if (-not $c) { $c = $n.AppendChild($Xml.CreateElement($e)) }; $n = $c }
    foreach ($l in @(@('fileExtensions', 'fileExtension', $IisDeniedExts), @('hiddenSegments', 'segment', $IisHiddenSegments))) {
        $list = $n.SelectSingleNode($l[0]); if (-not $list) { $list = $n.AppendChild($Xml.CreateElement($l[0])) }
        $back = @(); $ext = $l[0] -eq 'fileExtensions'
        foreach ($v in $l[2]) {
            if ($ext -and $v.TrimStart('.') -in $serve) { continue }
            $was = $false
            foreach ($r in @($list.SelectNodes('remove') | Where-Object { $_.GetAttribute($l[1]) -eq $v })) { [void]$list.RemoveChild($r); $was = $true }
            $a = @($list.SelectNodes('add') | Where-Object { $_.GetAttribute($l[1]) -eq $v }) | Select-Object -First 1
            if (-not $a) { $a = $Xml.CreateElement('add'); $a.SetAttribute($l[1], $v); if ($ext) { $a.SetAttribute('allowed', 'false') }; [void]$list.AppendChild($a); $was = $true }
            elseif ($ext -and $a.GetAttribute('allowed') -ne 'false') { $a.SetAttribute('allowed', 'false'); $was = $true }
            if ($was) { $back += $v }
        }
        if ($back) { "request filtering (server level): $(if ($ext) { 'file types refused again' } else { 'folders hidden again' }), as IIS has them: $($back -join ', ')" }
    }
    foreach ($x in $serve) { Warn "Request filtering: .$x files stay allowed, the README wants them served" }
}
$IisHostConfig = "$env:windir\System32\inetsrv\config\applicationHost.config"
function Repair-IisHostConfig($Path = $IisHostConfig) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    # The bytes as this run found them: the .before copy may be older than this run, so a failed change goes back to these.
    $was = try { [IO.File]::ReadAllBytes($Path) } catch { Warn "${Path}: $($_.Exception.Message) - not changed"; return }
    $x = New-Object Xml.XmlDocument; $x.PreserveWhitespace = $true; $x.XmlResolver = $null
    try { $x.Load($Path) } catch { Warn "${Path}: $($_.Exception.Message) - not changed"; return }
    $done = @(foreach ($fn in 'Repair-IisForeignHandlers', 'Repair-IisMediaHandlers', 'Repair-IisPoolPrograms', 'Repair-IisPoolEnvironment', 'Repair-IisSiteLogging', 'Repair-IisFilterDefaults', 'Repair-IisFolderOverrides', 'Set-IisReadmeLogonMethods') { if (Get-Command $fn -ErrorAction SilentlyContinue) { & $fn $x } })
    foreach ($h in @(Get-IisForeignHandlers $x)) { Warn $h }
    if (-not $done) { return }
    New-Item 'C:\cp-quarantine' -ItemType Directory -Force | Out-Null
    $copy = Join-Path 'C:\cp-quarantine' (($Path -replace '[:\\]', '_') + '.before'); if (-not (Test-Path -LiteralPath $copy)) { Copy-Item -LiteralPath $Path $copy -Force }
    $err = try { $x.Save($Path); $null } catch { $_.Exception.Message }
    # IIS must still read the file: appcmd fails on a configuration it cannot parse.
    if (-not $err) { $r = @(& $AppCmd list site 2>&1 | ForEach-Object { "$_" }); if ($LASTEXITCODE -or ($r -match '^ERROR')) { $err = "IIS could not read it afterwards ($(($r | Select-Object -First 2) -join ' '))" } }
    if ($err) {
        try { [IO.File]::WriteAllBytes($Path, $was); Warn "${Path}: $err - put back as this run found it; fix these by hand: $($done -join '; ')" }
        catch { Warn "${Path}: $err, and putting it back failed ($($_.Exception.Message)) - restore it from $copy" }
        return
    }
    foreach ($d in $done) { Ok $d }
}
# Handler mappings (server level or in a <location>) whose program or DLL lies outside the Windows folder: reported, a person decides
# (PHP or another installed program may be one the README needs).
function Get-IisForeignHandlers([xml]$Xml) {
    foreach ($h in @($Xml.SelectNodes('//handlers/add[@scriptProcessor]'))) {
        $sp = [Environment]::ExpandEnvironmentVariables($h.GetAttribute('scriptProcessor')).Trim('"')
        if (-not $sp -or $sp -match "(?i)^($([regex]::Escape("$env:windir"))|%windir%|%SystemRoot%)\\") { continue }
        $loc = $h.SelectSingleNode('ancestor::location'); $where = if ($loc) { "location '$($loc.GetAttribute('path'))'" } else { 'server level' }
        "IIS handler $($h.GetAttribute('name')) ($where, $($h.GetAttribute('modules')) for $($h.GetAttribute('path'))) runs $sp outside Windows - remove it in IIS Manager unless the README needs it"
    }
}
# ...and one outside Windows and Program Files too (a program in ProgramData, a user's folder or a share) is removed from
# applicationHost.config. Returns what it did.
function Repair-IisForeignHandlers([xml]$Xml) {
    $win = if ($env:windir) { $env:windir } else { 'C:\Windows' }
    $trusted = "(?i)^($([regex]::Escape($win))|[A-Za-z]:\\Windows|[A-Za-z]:\\Program Files( \(x86\))?)\\"
    foreach ($h in @($Xml.SelectNodes('//handlers/add[@scriptProcessor]'))) {
        $sp = [Environment]::ExpandEnvironmentVariables($h.GetAttribute('scriptProcessor')).Trim('"')
        if (-not $sp -or $sp -match $trusted -or $sp -match 'CyberPatriot|CCSClient|Bluefire') { continue }
        $loc = $h.SelectSingleNode('ancestor::location'); $where = if ($loc) { "location '$($loc.GetAttribute('path'))'" } else { 'server level' }
        [void]$h.ParentNode.RemoveChild($h)
        "IIS handler $($h.GetAttribute('name')) ($where) removed: it ran $sp, outside Windows and Program Files"
    }
}
# A handler mapping (server level or in a <location>) that hands audio, video, pictures, documents or archives to a script engine goes.
function Repair-IisMediaHandlers([xml]$Xml) {
    foreach ($h in @($Xml.SelectNodes('//handlers/add[@path]'))) {
        if (-not (Test-IisMediaHandler $h.GetAttribute('path') $h.GetAttribute('type') $h.GetAttribute('modules') $h.GetAttribute('scriptProcessor'))) { continue }
        $loc = $h.SelectSingleNode('ancestor::location'); $where = if ($loc) { "location '$($loc.GetAttribute('path'))'" } else { 'server level' }
        [void]$h.ParentNode.RemoveChild($h)
        "IIS handler $($h.GetAttribute('name')) ($where) removed: it ran $($h.GetAttribute('path')) files as scripts ($(@($h.GetAttribute('type'), $h.GetAttribute('modules'), $h.GetAttribute('scriptProcessor')) | Where-Object { $_ } | Select-Object -First 1))"
    }
}
# A virtual directory on a whole drive, C:\Users or Windows is a finding, not a site folder to search and change files in.
function Test-BroadFolder($Path) { "$Path" -match '^[A-Za-z]:\\?$|^[A-Za-z]:\\(Users|Windows|ProgramData|Program Files( \(x86\))?)\\?$' }
function Set-IIS {
    if (-not (Test-Path $AppCmd)) { Warn 'IIS is not installed (appcmd.exe missing). If the README says IIS is critical: Server Manager > Add Roles > Web Server (IIS).'; return }
    foreach ($s in 'WAS', 'W3SVC') { sc.exe config $s start= auto | Out-Null; Start-Service $s -ErrorAction SilentlyContinue }
    if ((Get-Service W3SVC).Status -eq 'Running') { Ok 'IIS (W3SVC + WAS) automatic and running' } else { Warn 'W3SVC is not running - check services.msc / Event Viewer' }
    if (-not (Get-NetFirewallRule -DisplayName 'CP - IIS HTTP/HTTPS' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName 'CP - IIS HTTP/HTTPS' -Direction Inbound -Protocol TCP -LocalPort 80, 443 -Action Allow | Out-Null
        Ok 'Firewall allows inbound HTTP/HTTPS (80, 443)'
    }

    Head 'Sites'
    $siteLines = @(& $AppCmd list site | ForEach-Object { "$_" }); $siteLines | ForEach-Object { Say "  $_" }
    $more = @(Get-IisPorts $siteLines | Where-Object { $_ -notin 80, 443 })   # the firewall blocks what no rule allows
    $rule = Get-NetFirewallRule -DisplayName 'CP - IIS other site ports' -ErrorAction SilentlyContinue
    $open = @(if ($rule) { ($rule | Get-NetFirewallPortFilter).LocalPort })
    if ($more -and (($open | Sort-Object { [int]$_ }) -join ',') -ne ($more -join ',')) {
        if ($rule) { $rule | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
        New-NetFirewallRule -DisplayName 'CP - IIS other site ports' -Direction Inbound -Protocol TCP -LocalPort $more -Action Allow | Out-Null
        Warn "Firewall allows inbound $($more -join ', ') now, because started sites above use these ports - remove a site the README does not name, and its port from the rule 'CP - IIS other site ports'"
    }
    $vdirs = @(& $AppCmd list vdir | ForEach-Object { if ($_ -match '^VDIR "([^"]+)"') { $matches[1].TrimEnd('/') } })
    $roots = Get-IisRoots
    $broad = @($roots | Where-Object { Test-BroadFolder $_ }); $dirs = @($roots | Where-Object { $_ -notin $broad })
    foreach ($b in $broad) { Warn "A web site or virtual directory publishes $b - remove it in IIS Manager unless the README asks for it (its files are not searched)" }
    $webConfigs = @(if ($dirs) { Get-ChildItem $dirs -Recurse -Filter web.config -Force -ErrorAction SilentlyContinue })

    Head 'Directory browsing OFF'
    Invoke-AppCmd 'Directory browsing disabled (server level)' set config /section:system.webServer/directoryBrowse /enabled:false
    foreach ($v in $vdirs) { Invoke-AppCmd "Directory browsing disabled on $v" set config "$v" /section:system.webServer/directoryBrowse /enabled:false }

    Head 'IIS hardening'
    Invoke-AppCmd 'Server header removed' set config /section:system.webServer/security/requestFiltering /removeServerHeader:true
    Invoke-AppCmd 'Request filtering: double escaping blocked' set config /section:system.webServer/security/requestFiltering /allowDoubleEscaping:false
    Invoke-AppCmd 'Detailed errors only for local requests' set config /section:system.webServer/httpErrors /errorMode:DetailedLocalOnly
    # Backup and source copies (.bak, .old ...) are denied at server level (allowUnlisted stays as it is); a type the README wants served stays.
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $serve = @(Get-IisServedExts $readme); $rf = "$(& $AppCmd list config /section:system.webServer/security/requestFiltering)"
    foreach ($x in Get-IisBackupExts) {
        if ($x -in $serve) { Warn "Request filtering: .$x files stay allowed, the README wants them served"; continue }
        if ($rf -match "(?i)<add\s[^>]*\bfileExtension=`"\.$x`"[^>]*\ballowed=`"(true|false)`"") { if ($Matches[1] -eq 'true') { Invoke-AppCmd "Request filtering: .$x files denied (they were allowed)" set config /section:system.webServer/security/requestFiltering "/fileExtensions.[fileExtension='.$x'].allowed:false" } }
        else { Invoke-AppCmd "Request filtering: .$x files denied" set config /section:system.webServer/security/requestFiltering "/+fileExtensions.[fileExtension='.$x',allowed='false']" }
    }
    Invoke-AppCmd 'IIS logging on' set config /section:system.webServer/httpLogging /dontLog:false
    Invoke-AppCmd 'Handlers: Read + Script only (no Write/Execute)' set config /section:system.webServer/handlers '/accessPolicy:Read,Script'   # quoted: PowerShell splits an unquoted comma into two arguments
    Invoke-AppCmd 'ASP.NET debug compilation off' set config /commit:WEBROOT /section:system.web/compilation /debug:false
    Invoke-AppCmd 'ASP.NET trace off' set config /commit:WEBROOT /section:system.web/trace /enabled:false
    # ASP.NET's own error pages are a separate setting from IIS httpErrors: mode="Off" shows stack traces to everyone.
    Invoke-AppCmd 'ASP.NET customErrors: RemoteOnly (no stack traces to visitors)' set config /commit:WEBROOT /section:system.web/customErrors /mode:RemoteOnly
    if ((& $AppCmd list config /section:system.webServer/httpProtocol) -match 'X-Powered-By') {
        Invoke-AppCmd 'X-Powered-By header removed' set config /section:system.webServer/httpProtocol '/-customHeaders.[name=''X-Powered-By'']'
    }
    # Site and sub-folder web.config files override the server level, so fix them too (a copy of each goes to C:\cp-quarantine).
    $openDirs = @(Get-IisOpenDirs @(& $AppCmd list vdir) @($Cfg.KeepWebOpen))
    foreach ($wc in $webConfigs) { Repair-WebConfig $wc.FullName $openDirs $dirs }
    Repair-IisHostConfig   # each pool, site and folder setting kept in applicationHost.config
    foreach ($v in $vdirs) { Say "  [=] $v : $((& $AppCmd list config "$v" /section:system.webServer/directoryBrowse) -join ' ')" DarkGreen }
    Info "Anonymous auth: $((& $AppCmd list config /section:system.webServer/security/authentication/anonymousAuthentication) -join ' ')"
    Info 'Anonymous user should be IUSR (or blank = app pool identity), never an admin account.'

    Head 'Application pools (must not run as LocalSystem / an admin)'
    foreach ($p in & $AppCmd list apppool /text:name) {
        $type = & $AppCmd list apppool "$p" /text:processModel.identityType
        $user = & $AppCmd list apppool "$p" /text:processModel.userName
        Say "  $p : $type $user"
        # An ordinary service account stays: the application may need its rights on a database or a share.
        # One that no longer exists, or whose password this run changed, would leave the pool (and the site) stopped.
        if ($type -eq 'SpecificUser' -and -not (Test-AdminAccount $user) -and -not (Test-PoolAccountLost $user)) { Warn "App pool '$p' runs as $user (not an administrator) - kept; check that the README or the site needs this account"; continue }
        if ($type -in 'LocalSystem', 'SpecificUser' -and (Ask "App pool '$p' runs as $type $user - switch to ApplicationPoolIdentity?" $true)) {
            Invoke-AppCmd "App pool $p -> ApplicationPoolIdentity (it was $type $user)" set apppool "$p" /processModel.identityType:ApplicationPoolIdentity
        }
    }
    & $AppCmd recycle apppool /apppool.name:* 2>&1 | Out-Null

    Head 'Web root permissions'
    $roots | ForEach-Object { Show-NonAdminWrite $_ }
    Info 'Fix any non-admin write with: icacls <path> /remove:g <user>  (keep IIS_IUSRS/IUSR read)'

    Head 'Possible web shells in site folders'
    $pages = @(if ($dirs) { Get-ChildItem $dirs -Recurse -File -Force -Include *.asp, *.aspx, *.ashx, *.asmx, *.php, *.php5, *.phtml, *.jsp, *.cfm, *.cgi, *.pl, *.py, *.ps1, *.bat -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -gt 0 -and $_.Length -lt 5MB -and $_.FullName -notmatch $NotScanned } })
    $hits = @(foreach ($f in $pages) {
        $t = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
        if ("$t" -notmatch '\beval\b|\bassert\b|exec|system|passthru|popen|proc_open|\$_(GET|POST|REQUEST|COOKIE)|base64_decode|Process|Shell|Runtime|Assembly\.Load|subprocess|cmd\.exe|powershell') { continue }
        $sure = [bool](Test-WebShell $t $f.Extension)
        if ($sure -or $t -match '\bcmd\.exe\b|\bProcess\.Start\b|\bProcessStartInfo\b|\bWScript\.Shell\b|(?<![\w>:])(eval|shell_exec|passthru|system)\s*\(|\bRuntime\.getRuntime\b|\bpowershell\b') { [pscustomobject]@{ File = $f; Sure = $sure; Kept = (Test-KeptPath $f.FullName) } }
    })
    $look = @($hits | Where-Object { -not $_.Sure -or $_.Kept })
    foreach ($h in $look | Sort-Object { -not $_.Sure } | Select-Object -First 40) { Warn "$(if ($h.Sure) { 'WEB SHELL? (kept path)' } else { 'Page that starts programs or evaluates code, check it' }): $($h.File.FullName)" }
    if ($look.Count -gt 40) { Warn "... and $($look.Count - 40) more pages like these (large applications have many)" }
    # Moved, not deleted: if a real page got caught, copy it back from C:\cp-quarantine.
    Select-Items @($hits | Where-Object { $_.Sure -and -not $_.Kept }) { $_.File.FullName } { CanDestroy } | ForEach-Object { Move-ToQuarantine $_.File.FullName }
}

# IIS needs IIS_IUSRS in "Log on as a batch job" and "Impersonate a client" (CIS allows it).
function Set-UserRightsIIS {
    Set-UserRights
    if ($IsDC) { return }
    $A = '*S-1-5-32-544'; $IIS = '*S-1-5-32-568'
    Set-SecPolicy -Section 'Privilege Rights' @{ SeBatchLogonRight = "$A,$IIS$(Get-TaskLogonSids)"; SeImpersonatePrivilege = "$A,*S-1-5-19,*S-1-5-20,*S-1-5-6,$IIS" }
}

# ==============================================================================
# 30. Shares the README requires: Everyone = read, only Administrators can change the contents
#     Config:  Shares = @( @{ Name = 'Handbook'; Path = 'C:\Shares\Handbook' } )
# ==============================================================================
function Set-ReadmeShare($Share) {
    $name = $Share.Name; $path = "$($Share.Path)".TrimEnd('\')
    if (-not $name -or -not $path) { Warn 'config: each entry in Shares needs Name and Path'; return }
    $everyone = ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value
    $admins   = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value
    if (-not (Test-Path $path)) {
        Warn "$path is missing! The README says it must be shared (check the Recycle Bin / forensics)."
        if (-not (Ask 'Create the empty folder so the share works?' $true)) { return }
        New-Item $path -ItemType Directory -Force | Out-Null
    }
    sc.exe config LanmanServer start= auto | Out-Null; Start-Service LanmanServer -ErrorAction SilentlyContinue
    Set-SmbServerConfiguration -EnableSMB2Protocol $true -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
    Enable-NetAdapterBinding -Name * -ComponentID ms_server -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -Direction Inbound -ErrorAction SilentlyContinue |
        Where-Object { ($_ | Get-NetFirewallPortFilter).LocalPort -contains '445' } | Enable-NetFirewallRule
    Ok 'Server service on, SMB2 on, File and Printer Sharing bound + firewall SMB-In open'

    $sh = Get-SmbShare -Name $name -ErrorAction SilentlyContinue
    if ($sh -and $sh.Path.TrimEnd('\') -ne $path) { Warn "$name share pointed at $($sh.Path) - recreating"; Remove-SmbShare $name -Force; $sh = $null }
    if (-not $sh) { New-SmbShare -Name $name -Path $path -ReadAccess $everyone -FullAccess $admins | Out-Null; Ok "Created share $name -> $path" }

    Head "Share $name permissions: Everyone = Read, Administrators = Full"
    foreach ($a in Get-SmbShareAccess -Name $name) {
        if ($a.AccessControlType -eq 'Deny') {
            Unblock-SmbShareAccess -Name $name -AccountName $a.AccountName -Force | Out-Null; Ok "Removed share DENY for $($a.AccountName)"
        } elseif ($a.AccountName -ne $admins -and -not ($a.AccountName -eq $everyone -and $a.AccessRight -eq 'Read')) {
            Revoke-SmbShareAccess -Name $name -AccountName $a.AccountName -Force | Out-Null; Ok "Revoked share $($a.AccessRight) for $($a.AccountName)"
        }
    }
    Grant-SmbShareAccess -Name $name -AccountName $everyone -AccessRight Read -Force | Out-Null
    Grant-SmbShareAccess -Name $name -AccountName $admins -AccessRight Full -Force | Out-Null
    Get-SmbShareAccess -Name $name | ForEach-Object { Say "  [=] $($_.AccountName) $($_.AccessControlType) $($_.AccessRight)" DarkGreen }

    Head "NTFS permissions on ${path}: Administrators + SYSTEM = Full, Everyone = Read"
    icacls $path /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    icacls $path /reset /Q | Out-Null
    icacls $path /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-1-0:(OI)(CI)RX' /Q | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "$name folder ACL: only Administrators can change contents" } else { Warn "icacls failed ($LASTEXITCODE)" }
    if (Get-ChildItem $path -Force -ErrorAction SilentlyContinue) { icacls "$path\*" /reset /T /C /Q | Out-Null; Ok "$name files now inherit the folder ACL" }
    Show-NonAdminWrite $path
}

# ==============================================================================
# 32. Planted permissions on business folders ("permissions nobody remembers setting")
#     Removes explicit (not inherited) Allow/Deny entries for Everyone, Anonymous, Guests and any local account that
#     is not in the README (including deleted ones, which show as a bare SID), and gives such owners' items back to
#     Administrators. Inherited permissions, README accounts, groups (reported when the config does not name them) and the
#     read access for Everyone on a README share are left exactly as they are.
# ==============================================================================
# 'User' or 'Group' for a local or domain account name; nothing when it cannot be told.
function Get-AccountClass($Account) {
    if (-not $script:AccountClass) { $script:AccountClass = @{} }
    if (-not $script:AccountClass.ContainsKey("$Account")) { $script:AccountClass["$Account"] = try { "$(([ADSI]"WinNT://$("$Account" -replace '\\', '/')").psbase.SchemaClassName)" } catch { '' } }
    $script:AccountClass["$Account"]
}
function Repair-FolderAcl($Root) {
    if (-not (Test-Path -LiteralPath $Root)) { return }
    $allowed = @($Cfg.Admins) + @($Cfg.Users) + $env:USERNAME + @((Get-NeededAccounts -AnyDomain).Keys)   # a required service's account needs its folders
    $shares = @($Cfg.Shares | ForEach-Object { "$($_.Path)".TrimEnd('\') } | Where-Object { $_ }); $told = @{}
    $adminSid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $notOk = {
        param($ref)
        $sid = try { $ref.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$ref" -replace '^O:' }
        $name = "$ref" -replace '^.*\\'
        if ($sid -in 'S-1-1-0', 'S-1-5-7', 'S-1-5-32-546' -or $sid -match '^S-1-5-21-.*-501$') { return 'Everyone/Anonymous/Guests' }
        if ($sid -match '^S-1-5-21-' -and $sid -notmatch '-500$' -and $name -notin $allowed) {
            if ("$ref" -match '^(O:)?S-1-') { return 'deleted account' }
            if ((Get-AccountClass $ref) -eq 'User') { return 'not a README account' }
            if ($name -notin @($Cfg.Groups.Keys) -and -not $told["$ref"]) { $told["$ref"] = $true; Warn "$Root : the group (or unknown account) $ref has permissions of its own - kept, check it against the README" }
        }
    }
    $n = 0
    foreach ($item in @(Get-Item -LiteralPath $Root -Force) + @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue)) {
        $n++
        $acl = Get-Acl -LiteralPath $item.FullName; $changed = $false
        foreach ($ace in @($acl.Access | Where-Object { -not $_.IsInherited })) {
            $why = & $notOk $ace.IdentityReference
            # Set-ReadmeShare gives Everyone read access to a README share: that entry is the README's
            if ($why -eq 'Everyone/Anonymous/Guests' -and "$($ace.AccessControlType)" -eq 'Allow' -and -not ([int64]$ace.FileSystemRights -band -bnot 0x1200A9L) -and
                "$(try { $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { })" -eq 'S-1-1-0' -and
                @($shares | Where-Object { $item.FullName -eq $_ -or $item.FullName.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
            if ($why) { [void]$acl.RemoveAccessRuleSpecific($ace); $changed = $true; Ok "$($item.FullName): removed $($ace.AccessControlType) $($ace.FileSystemRights) for $($ace.IdentityReference) ($why)" }
        }
        $ownWhy = if (-not $acl.Owner -or $acl.Owner -match '^(O:)?S-1-') { 'unknown owner' } else { & $notOk ([Security.Principal.NTAccount]"$($acl.Owner)") }
        if ($ownWhy) { $acl.SetOwner($adminSid); $changed = $true; Ok "$($item.FullName): owner $($acl.Owner) -> Administrators ($ownWhy)" }
        if ($changed) { try { Set-Acl -LiteralPath $item.FullName $acl -ErrorAction Stop } catch { Warn "$($item.FullName): $($_.Exception.Message)" } }
    }
    Info "Checked permissions on $n files and folders under $Root"
}

# README needs file and/or printer sharing: Server service and Spooler stay on (critical services), the
# "File and Printer Sharing" firewall rules are opened (the firewall now blocks inbound by default), and with
# printing critical every real printer is shared.
function Enable-FileAndPrinterSharing([switch]$Printers) {
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -Direction Inbound -ErrorAction SilentlyContinue | Enable-NetFirewallRule
    Enable-NetAdapterBinding -Name * -ComponentID ms_server -ErrorAction SilentlyContinue
    Ok 'Firewall: File and Printer Sharing allowed in; File and Printer Sharing bound to the network adapters'
    if (-not $Printers) { return }
    foreach ($p in @(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'PDF|XPS|OneNote|Fax' -and $_.Type -eq 'Local' })) {
        if ($p.Shared) { Say "  [=] Printer '$($p.Name)' shared as '$($p.ShareName)'" DarkGreen; continue }
        $share = if ($p.ShareName) { $p.ShareName } else { $p.Name }
        try { Set-Printer -Name $p.Name -Shared $true -ShareName $share -ErrorAction Stop; Ok "Shared printer '$($p.Name)' as '$share'" } catch { Warn "Could not share printer '$($p.Name)': $($_.Exception.Message)" }
    }
}

# ==============================================================================
# 33. Settings of a program's own configuration file that the README gives (AppSettings)
# ==============================================================================
# One line per setting: 'ProgramOrService | FILE | KEY | VALUE [| SHAPE]'. FILE may hold %VARIABLES%. The shape comes from the file's
# name and text: json, xml (.config too), yaml, ini ([section]key) or kv (key=value). KEY: a/b for json, xml and yaml, a/b@attr for
# an attribute, add[@key=Name]@value for one entry of a .NET appSettings list. VALUE: exactly this, <=N (at most), >=N (at least)
# or a list [a, b], or <delete>: the key (an xml element or attribute, a json key, a key=value or ini line) is taken out of the file
# (yaml: by hand). The file is copied first; a running service named is stopped, the file written in its own encoding and line endings,
# the service started and the file read back (a program that rewrites its file when it stops or starts is caught); when it does not
# run again within $AppSettingsWait seconds the copy goes back and the service is started again.
$AppSettingsBackup = 'C:\cp-quarantine\app-settings'
$AppSettingsWait = 30
$AppCfgShapes = 'kv', 'ini', 'json', 'xml', 'yaml'
function Read-AppCfgLine([string]$Line) {
    $f = @([regex]::Split($Line, '(?<!\\)\|') | ForEach-Object { $_.Replace('\|', '|').Trim() })
    $r = [pscustomobject]@{ Line = $Line; Service = ''; File = ''; Key = ''; Value = ''; Shape = ''; Error = $null }
    if ($f.Count -lt 4 -or $f.Count -gt 5) { $r.Error = 'needs four fields: ProgramOrService | FILE | KEY | VALUE (a bar inside a value is written \|)'; return $r }
    $r.Service = if ($f[0] -in '', '-') { '' } else { $f[0] }
    $r.File = [Environment]::ExpandEnvironmentVariables($f[1]); $r.Key = $f[2]; $r.Value = $f[3]
    if ($f.Count -eq 5) { if ($f[4] -in $AppCfgShapes) { $r.Shape = $f[4].ToLower() } else { $r.Error = "the fifth field must be one of $($AppCfgShapes -join ', ')" } }
    if (-not $r.File -or -not $r.Key) { $r.Error = 'FILE and KEY must not be empty' }
    elseif ($r.File -match '(?i)CyberPatriot|\\CCS|Bluefire|scoring report') { $r.Error = 'files of the scoring engine are never changed' }
    $r
}
function Get-AppCfgShape([string]$File, [string]$Text, [string]$Key) {
    switch -Regex ([IO.Path]::GetExtension($File)) {
        '(?i)^\.json$' { return 'json' } '(?i)^\.(xml|config)$' { return 'xml' } '(?i)^\.ya?ml$' { return 'yaml' } '(?i)^\.(ini|inf|cfg)$' { if ($Key -match '^\[' -or $Text -match '(?m)^\s*\[[^\]]+\]\s*$') { return 'ini' } } }
    $t = $Text.Trim([char]0xFEFF).TrimStart()
    if ($t.StartsWith('<')) { 'xml' } elseif ($t -match '^[\{\[]') { 'json' } elseif ($Key -match '^\[[^\]]+\]' -or $t -match '(?m)^\s*\[[^\]]+\]\s*$') { 'ini' }
    elseif ($t -match '(?m)^\s*[\w.-]+:(\s|$)' -and $t -notmatch '(?m)^\s*[\w.-]+\s*=') { 'yaml' } else { 'kv' }
}
# The file's text, encoding, byte order mark and line endings, so that it is written back the way it was.
function Read-AppCfgFile([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path); $skip = 0
    if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $enc = New-Object Text.UTF8Encoding $true; $skip = 3 }
    elseif ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { $enc = New-Object Text.UnicodeEncoding $false, $true; $skip = 2 }
    elseif ($b.Length -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { $enc = New-Object Text.UnicodeEncoding $true, $true; $skip = 2 }
    else { $enc = New-Object Text.UTF8Encoding $false, $true; try { [void]$enc.GetString($b) ; $enc = New-Object Text.UTF8Encoding $false } catch { $enc = [Text.Encoding]::Default } }
    $text = $enc.GetString($b, $skip, $b.Length - $skip)
    [pscustomobject]@{ Encoding = $enc; Bom = $skip -gt 0; CrLf = $text.Contains("`r`n"); Text = $text.Replace("`r`n", "`n") }
}
function Write-AppCfgFile([string]$Path, $Info, [string]$Text) {
    if ($Info.CrLf) { $Text = $Text.Replace("`n", "`r`n") }
    $pre = if ($Info.Bom) { $Info.Encoding.GetPreamble() } else { [byte[]]@() }
    [IO.File]::WriteAllBytes($Path, [byte[]]($pre + $Info.Encoding.GetBytes($Text)))
}
function Get-AppCfgUnquoted([string]$v) { $v = $v.Trim(); if ($v.Length -ge 2 -and (($v[0] -eq '"' -and $v[-1] -eq '"') -or ($v[0] -eq "'" -and $v[-1] -eq "'"))) { $v.Substring(1, $v.Length - 2) } else { $v } }
function Get-AppCfgList([string]$v) { $v = $v.Trim(); if ($v -match '^\[(.*)\]$') { , @($Matches[1] -split ',' | ForEach-Object { Get-AppCfgUnquoted $_ } | Where-Object { $_ -ne '' }) } }
# Is the value now what the README wants? Returns $null when it is, else the value to write.
function Get-AppCfgChange($Now, [string]$Want) {
    if ($Want -eq '<delete>') { if ($null -eq $Now) { return $null }; return $Want }
    $num = '^\s*(-?\d+(?:\.\d+)?)\s*([A-Za-z%]*)\s*$'
    if ($Want -match '^(<=|>=)\s*(.+)$') {
        $op = $Matches[1]; $w = $Matches[2].Trim()
        if ($w -notmatch $num) { return $w }
        $wn = [double]$Matches[1]; $wu = $Matches[2]
        if ($null -eq $Now -or $Now -is [array] -or "$Now" -notmatch $num -or $Matches[2] -ne $wu) { return $w }
        $n = [double]$Matches[1]
        if ($op -eq '<=' -and $n -gt 0 -and $n -le $wn) { return $null }
        if ($op -eq '>=' -and $n -ge $wn) { return $null }
        return $w
    }
    $wl = Get-AppCfgList $Want
    if ($null -ne $wl) {
        $nl = if ($Now -is [array]) { @($Now | ForEach-Object { "$_" }) } elseif ($null -ne $Now) { $x = Get-AppCfgList "$Now"; if ($null -ne $x) { $x } else { @("$Now" -split ',' | ForEach-Object { Get-AppCfgUnquoted $_ } | Where-Object { $_ }) } }
        if ($null -ne $nl -and @(Compare-Object @($wl) @($nl)).Count -eq 0 -and @($wl).Count -eq @($nl).Count) { return $null }
        return $Want
    }
    if ($null -ne $Now -and $Now -isnot [array]) {
        $a = Get-AppCfgUnquoted "$Now"; $b = Get-AppCfgUnquoted $Want
        if ($a -ceq $b) { return $null }
        if ($a -match '^-?\d+(\.\d+)?$' -and $b -match '^-?\d+(\.\d+)?$' -and [double]$a -eq [double]$b) { return $null }
        if ($a -match '^(true|false)$' -and $a -eq $b) { return $null }
    }
    $Want
}

# ---- key = value, and ini sections ----
function Get-AppCfgLineRange([string[]]$L, [string]$Section) {
    if (-not $Section) { $e = 0; while ($e -lt $L.Count -and $L[$e] -notmatch '^\s*\[[^\]]+\]\s*$') { $e++ }; return , @(0, $e, -1) }
    for ($i = 0; $i -lt $L.Count; $i++) {
        if ($L[$i] -match "^\s*\[\s*$([regex]::Escape($Section))\s*\]\s*$") { $e = $i + 1; while ($e -lt $L.Count -and $L[$e] -notmatch '^\s*\[[^\]]+\]\s*$') { $e++ }; return , @(($i + 1), $e, $i) } }
    , @(-1, -1, -1)
}
function Split-AppCfgIniKey([string]$Key) { if ($Key -match '^\[([^\]]+)\](.+)$') { $Matches[1].Trim(); $Matches[2].Trim() } else { ''; $Key.Trim() } }
function Get-AppCfgKvRx([string]$Name) { '^(?<pre>\s*' + [regex]::Escape($Name) + '\s*=\s*)(?<val>.*?)\s*$' }
function Get-AppCfgKv([string]$Text, [string]$Key, [switch]$Ini) {
    $L = $Text -split "`n"; $s, $n = if ($Ini) { Split-AppCfgIniKey $Key } else { '', $Key.Trim() }
    $r = if ($Ini) { Get-AppCfgLineRange $L $s } else { @(0, $L.Count, -1) }
    if ($r[0] -lt 0) { return }
    $rx = Get-AppCfgKvRx $n; $v = $null
    for ($i = $r[0]; $i -lt $r[1]; $i++) { if ($L[$i] -notmatch '^\s*[#;]' -and $L[$i] -match $rx) { $v = $Matches['val'] } }
    $v
}
function Set-AppCfgKv([string]$Text, [string]$Key, [string]$Value, [switch]$Ini) {
    $L = [Collections.Generic.List[string]]@($Text -split "`n"); $s, $n = if ($Ini) { Split-AppCfgIniKey $Key } else { '', $Key.Trim() }
    $rx = Get-AppCfgKvRx $n; $r = if ($Ini) { Get-AppCfgLineRange $L.ToArray() $s } else { @(0, $L.Count, -1) }; $hit = $false
    if ($r[0] -ge 0) {
        for ($i = $r[0]; $i -lt $r[1]; $i++) {
            if ($L[$i] -notmatch '^\s*[#;]' -and $L[$i] -match $rx) {
                $old = $Matches['val']; $pre = $Matches['pre']; $q = if ($old -match '^(["''])' -and $old.EndsWith($Matches[1]) -and $Value -notmatch '^["'']') { $Matches[1] } else { '' }
                $L[$i] = $pre + $q + $Value + $q; $hit = $true } }
    }
    if ($hit) { return ($L -join "`n") }
    $eq = if ($Text -match '(?m)^\s*[^#;\s][^=\n]*\s=\s') { ' = ' } else { '=' }
    if ($r[0] -lt 0) {   # no such section: a new one at the end
        while ($L.Count -and $L[$L.Count - 1] -eq '') { $L.RemoveAt($L.Count - 1) }
        if ($L.Count) { $L.Add('') }; $L.Add("[$s]"); $L.Add("$n$eq$Value"); $L.Add(''); return ($L -join "`n")
    }
    $at = $r[1]; while ($at -gt $r[0] -and $L[$at - 1] -match '^\s*$') { $at-- }
    if ($at -eq $L.Count -and $L.Count -and $L[$L.Count - 1] -ne '') { $L.Add("$n$eq$Value") } else { $L.Insert($at, "$n$eq$Value") }
    if ($L[$L.Count - 1] -ne '' -and $Text.EndsWith("`n")) { $L.Add('') }
    $L -join "`n"
}

# ---- json: the value's place in the text is found, so everything else stays as it is ----
function Skip-AppCfgJsonWs([string]$t, [int]$i) { while ($i -lt $t.Length -and " `t`r`n".IndexOf($t[$i]) -ge 0) { $i++ }; $i }
function Get-AppCfgJsonEnd([string]$t, [int]$i) {
    $c = $t[$i]
    if ($c -eq '"') { $i++; while ($i -lt $t.Length -and $t[$i] -ne '"') { if ($t[$i] -eq '\') { $i++ }; $i++ }; return $i + 1 }
    if ($c -eq '{' -or $c -eq '[') {
        $d = 0
        while ($i -lt $t.Length) {
            $x = $t[$i]
            if ($x -eq '"') { $i = Get-AppCfgJsonEnd $t $i; continue }
            if ($x -eq '{' -or $x -eq '[') { $d++ } elseif ($x -eq '}' -or $x -eq ']') { $d--; if ($d -eq 0) { return $i + 1 } }
            $i++ }
        throw 'the JSON text ends inside a block'
    }
    while ($i -lt $t.Length -and ",}] `t`r`n".IndexOf($t[$i]) -lt 0) { $i++ }; $i
}
# Members of the object or array that starts at $i: Name (or index), value start and end, and where the member itself starts.
function Get-AppCfgJsonMembers([string]$t, [int]$i) {
    $arr = $t[$i] -eq '['; $i = Skip-AppCfgJsonWs $t ($i + 1); $k = 0
    while ($i -lt $t.Length -and $t[$i] -ne '}' -and $t[$i] -ne ']') {
        $ms = $i
        if ($arr) { $name = "$k" } else { $ke = Get-AppCfgJsonEnd $t $i; $name = ('{"k":' + $t.Substring($i, $ke - $i) + '}' | ConvertFrom-Json).k; $i = Skip-AppCfgJsonWs $t $ke; $i = Skip-AppCfgJsonWs $t ($i + 1) }
        $ve = Get-AppCfgJsonEnd $t $i
        [pscustomobject]@{ Name = $name; Start = $ms; ValStart = $i; ValEnd = $ve }
        $i = Skip-AppCfgJsonWs $t $ve; if ($i -lt $t.Length -and $t[$i] -eq ',') { $i = Skip-AppCfgJsonWs $t ($i + 1) }; $k++
    }
}
function Find-AppCfgJson([string]$t, [string]$Key) {
    $at = Skip-AppCfgJsonWs $t 0; $parts = @($Key.Trim('/') -split '/'); $n = 0
    foreach ($p in $parts) {
        if ($t[$at] -ne '{' -and $t[$at] -ne '[') { return [pscustomobject]@{ Found = $false; Parent = $at; Depth = $n; Blocked = $true } }
        $m = @(Get-AppCfgJsonMembers $t $at | Where-Object { $_.Name -ceq $p }) | Select-Object -First 1
        if (-not $m) { return [pscustomobject]@{ Found = $false; Parent = $at; Depth = $n; Blocked = $false } }
        $at = $m.ValStart; $n++
    }
    [pscustomobject]@{ Found = $true; Start = $at; End = (Get-AppCfgJsonEnd $t $at) }
}
function Get-AppCfgJson([string]$t, [string]$Key) {
    $f = Find-AppCfgJson $t $Key; if (-not $f.Found) { return }
    $raw = $t.Substring($f.Start, $f.End - $f.Start)
    if ($raw.StartsWith('[')) { $v = ('{"v":' + $raw + '}' | ConvertFrom-Json).v; return , @($v | ForEach-Object { "$_" }) }
    if ($raw.StartsWith('"')) { return ('{"v":' + $raw + '}' | ConvertFrom-Json).v }
    $raw
}
function ConvertTo-AppCfgJsonText([string]$Value, [bool]$Text) {
    $l = Get-AppCfgList $Value
    if ($null -ne $l) { return '[' + (@($l | ForEach-Object { ConvertTo-AppCfgJsonText $_ $false }) -join ', ') + ']' }
    if ($Value -match '^".*"$') { $Value = $Value.Substring(1, $Value.Length - 2); $Text = $true }
    if (-not $Text -and $Value -match '^(-?\d+(\.\d+)?([eE][+-]?\d+)?|true|false|null)$') { return $Value }
    '"' + $Value.Replace('\', '\\').Replace('"', '\"') + '"'
}
function Set-AppCfgJson([string]$t, [string]$Key, [string]$Value) {
    $f = Find-AppCfgJson $t $Key
    if ($f.Found) { $old = $t.Substring($f.Start, 1); return $t.Substring(0, $f.Start) + (ConvertTo-AppCfgJsonText $Value ($old -eq '"')) + $t.Substring($f.End) }
    if ($f.Blocked -or $t[$f.Parent] -ne '{') { throw "$Key cannot be placed: a part of the path is not an object" }
    $parts = @($Key.Trim('/') -split '/'); $rest = @($parts[$f.Depth..($parts.Count - 1)])
    $val = ConvertTo-AppCfgJsonText $Value $false
    for ($i = $rest.Count - 1; $i -ge 1; $i--) { $val = '{ "' + $rest[$i] + '": ' + $val + ' }' }
    $new = '"' + $rest[0] + '": ' + $val
    $ms = @(Get-AppCfgJsonMembers $t $f.Parent)
    if ($ms.Count) {
        $last = $ms[-1]; $prev = if ($ms.Count -gt 1) { $ms[-2].ValEnd } else { $f.Parent + 1 }
        $ws = [regex]::Match($t.Substring($prev, $last.Start - $prev), '\s*$').Value
        if (-not $ws) { $ws = ' ' }
        return $t.Substring(0, $last.ValEnd) + ',' + $ws + $new + $t.Substring($last.ValEnd)
    }
    $close = Get-AppCfgJsonEnd $t $f.Parent
    $t.Substring(0, $f.Parent + 1) + ' ' + $new + ' ' + $t.Substring($close - 1)
}

# ---- xml: a/b/c, a/b@attr, add[@key=Name]@value ----
function Get-AppCfgXmlSteps([string]$Key) {
    $k = $Key.Trim('/'); $attr = ''
    if ($k -match '^(.*[^\]])?@([\w:.-]+)$' -or $k -match '^(.*\])@([\w:.-]+)$') { $k = $Matches[1]; $attr = $Matches[2] }
    $steps = foreach ($s in [regex]::Matches($k, '([^/\[]+)(\[@([\w:.-]+)\s*=\s*[''"]?([^''"\]]*)[''"]?\])?')) {
        [pscustomobject]@{ Name = $s.Groups[1].Value.Trim(); PAttr = $s.Groups[3].Value; PValue = $s.Groups[4].Value } }
    [pscustomobject]@{ Steps = @($steps); Attr = $attr }
}
function Find-AppCfgXmlNode($Parent, $Step) {
    foreach ($c in $Parent.ChildNodes) {
        if ($c.NodeType -ne 'Element' -or $c.LocalName -ne $Step.Name) { continue }
        if ($Step.PAttr -and $c.GetAttribute($Step.PAttr) -ne $Step.PValue) { continue }
        return $c
    }
}
function Read-AppCfgXml([string]$t) { $x = New-Object Xml.XmlDocument; $x.PreserveWhitespace = $true; $x.XmlResolver = $null; $x.LoadXml($t); $x }
function Get-AppCfgXml([string]$t, [string]$Key) {
    $x = Read-AppCfgXml $t; $k = Get-AppCfgXmlSteps $Key; $steps = $k.Steps; $attr = $k.Attr; $n = $x.DocumentElement
    if ($n.LocalName -ne $steps[0].Name) { return }
    foreach ($s in @($steps | Select-Object -Skip 1)) { $n = Find-AppCfgXmlNode $n $s; if (-not $n) { return } }
    if ($attr) { if ($n.HasAttribute($attr)) { $n.GetAttribute($attr) } } else { $n.InnerText }
}
function Set-AppCfgXml([string]$t, [string]$Key, [string]$Value) {
    $x = Read-AppCfgXml $t; $k = Get-AppCfgXmlSteps $Key; $steps = $k.Steps; $attr = $k.Attr; $n = $x.DocumentElement
    if ($n.LocalName -ne $steps[0].Name) { throw "$Key cannot be placed: the document's root is <$($n.LocalName)>, not <$($steps[0].Name)>" }
    foreach ($s in @($steps | Select-Object -Skip 1)) {
        $c = Find-AppCfgXmlNode $n $s
        if (-not $c) {
            $c = $x.CreateElement($s.Name, $n.NamespaceURI); if ($s.PAttr) { $c.SetAttribute($s.PAttr, $s.PValue) }
            $kids = @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
            if ($kids) { $ws = $kids[-1].PreviousSibling; [void]$n.InsertAfter($c, $kids[-1]); if ($ws -and $ws.NodeType -eq 'Whitespace') { [void]$n.InsertBefore($x.CreateWhitespace($ws.Value), $c) } }
            else { [void]$n.AppendChild($c) }
        }
        $n = $c
    }
    if ($attr) { $n.SetAttribute($attr, $Value) }
    elseif (@($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count) { throw "$Key cannot be placed: <$($n.LocalName)> holds other elements, not a value" }
    else { $n.InnerText = $Value }
    $x.OuterXml
}

# ---- yaml: a/b, with the indent of the file; a list as [a, b] or as lines with "- " ----
function Get-AppCfgIndent([string]$l) { $l.Length - $l.TrimStart(' ').Length }
function Test-AppCfgYamlContent([string]$l) { $l -match '^\s*[^#\s]' }
function Find-AppCfgYaml([string[]]$L, [string]$Key) {
    $s = 0; $e = $L.Count; $parts = @($Key.Trim('/') -split '/'); $n = 0; $line = -1; $pind = -2
    foreach ($p in $parts) {
        $base = -1; for ($i = $s; $i -lt $e; $i++) { if (Test-AppCfgYamlContent $L[$i]) { $base = Get-AppCfgIndent $L[$i]; break } }
        $hit = -1
        if ($base -ge 0) { for ($i = $s; $i -lt $e; $i++) { if ((Get-AppCfgIndent $L[$i]) -eq $base -and $L[$i] -match "^\s*$([regex]::Escape($p))\s*:(\s|$)") { $hit = $i; break } } }
        if ($hit -lt 0) { return [pscustomobject]@{ Found = $false; Depth = $n; Line = $line; Start = $s; End = $e; Base = $base; ParentIndent = $pind } }
        $line = $hit; $pind = Get-AppCfgIndent $L[$hit]; $s = $hit + 1; $e = $s
        while ($e -lt $L.Count -and (-not (Test-AppCfgYamlContent $L[$e]) -or (Get-AppCfgIndent $L[$e]) -gt $pind -or ($L[$e] -match '^\s*- ' -and (Get-AppCfgIndent $L[$e]) -eq $pind))) { $e++ }
        while ($e -gt $s -and -not (Test-AppCfgYamlContent $L[$e - 1])) { $e-- }
        $n++
    }
    [pscustomobject]@{ Found = $true; Line = $line; Start = $s; End = $e }
}
$AppCfgYamlRx = '^(?<pre>\s*[^:#]+:\s*)(?<val>.*?)(?<cmt>\s+#.*)?$'
function Get-AppCfgYaml([string]$t, [string]$Key) {
    $L = $t -split "`n"; $f = Find-AppCfgYaml $L $Key; if (-not $f.Found) { return }
    if ($L[$f.Line] -notmatch $AppCfgYamlRx) { return }
    $v = $Matches['val']
    if ($v -eq '' -and $f.End -gt $f.Start) {
        $items = @($L[$f.Start..($f.End - 1)] | Where-Object { Test-AppCfgYamlContent $_ })
        if (@($items | Where-Object { $_ -notmatch '^\s*- ' }).Count) { return '(a block)' }
        return , @($items | ForEach-Object { Get-AppCfgUnquoted ($_ -replace '^\s*-\s+' -replace '\s+#.*$') })
    }
    $l = Get-AppCfgList $v; if ($null -ne $l) { return , $l }
    Get-AppCfgUnquoted $v
}
function Set-AppCfgYaml([string]$t, [string]$Key, [string]$Value) {
    $L = [Collections.Generic.List[string]]@($t -split "`n"); $f = Find-AppCfgYaml $L.ToArray() $Key
    $list = Get-AppCfgList $Value
    if ($f.Found) {
        [void]($L[$f.Line] -match $AppCfgYamlRx); $pre = $Matches['pre']; $old = $Matches['val']; $cmt = $Matches['cmt']
        $kids = @(if ($f.End -gt $f.Start) { $L[$f.Start..($f.End - 1)] | Where-Object { Test-AppCfgYamlContent $_ } })
        if ($old -eq '' -and $kids.Count) {
            if (@($kids | Where-Object { $_ -notmatch '^\s*- ' }).Count -or $null -eq $list) { throw "$Key cannot be placed: it holds a block of other keys, not a value" }
            $ind = ' ' * (Get-AppCfgIndent $kids[0]); $L.RemoveRange($f.Start, $f.End - $f.Start)
            $L.InsertRange($f.Start, [string[]]@($list | ForEach-Object { "$ind- $_" })); return ($L -join "`n")
        }
        $q = if ($old -match '^(["''])' -and $old.EndsWith($Matches[1]) -and $Value -notmatch '^["''\[]') { $Matches[1] } else { '' }
        $L[$f.Line] = $pre.TrimEnd() + ' ' + $q + $(if ($null -ne $list) { '[' + ($list -join ', ') + ']' } else { $Value }) + $q + $cmt
        return ($L -join "`n")
    }
    $parts = @($Key.Trim('/') -split '/'); $rest = @($parts[$f.Depth..($parts.Count - 1)])
    $ind = if ($f.Base -ge 0) { $f.Base } elseif ($f.Depth -gt 0) { $f.ParentIndent + 2 } else { 0 }
    if ($f.Depth -gt 0 -and $L[$f.Line] -match $AppCfgYamlRx -and $Matches['val'] -ne '') { throw "$Key cannot be placed: $($parts[$f.Depth - 1]) has a value, not a block" }
    $new = for ($i = 0; $i -lt $rest.Count; $i++) {
        $sp = ' ' * ($ind + 2 * $i)
        if ($i -lt $rest.Count - 1) { "$sp$($rest[$i]):" } elseif ($null -ne $list) { "$sp$($rest[$i]): [" + ($list -join ', ') + ']' } else { "$sp$($rest[$i]): $Value" } }
    $at = if ($f.Depth -gt 0) { $f.End } else { $e = $L.Count; while ($e -gt 0 -and $L[$e - 1] -eq '') { $e-- }; $e }
    $L.InsertRange($at, [string[]]@($new)); $L -join "`n"
}
function Get-AppCfgValue([string]$Shape, [string]$Text, [string]$Key) {
    switch ($Shape) { 'json' { Get-AppCfgJson $Text $Key } 'xml' { Get-AppCfgXml $Text $Key } 'yaml' { Get-AppCfgYaml $Text $Key } 'ini' { Get-AppCfgKv $Text $Key -Ini } default { Get-AppCfgKv $Text $Key } }
}
# <delete>: every line of the key (in its section), the json member with its comma, the xml element(s) or attribute.
function Remove-AppCfgKv([string]$Text, [string]$Key, [switch]$Ini) {
    $L = @($Text -split "`n"); $s, $n = if ($Ini) { Split-AppCfgIniKey $Key } else { '', $Key.Trim() }
    $r = if ($Ini) { Get-AppCfgLineRange $L $s } else { @(0, $L.Count, -1) }; if ($r[0] -lt 0) { return $Text }
    $rx = Get-AppCfgKvRx $n
    @(for ($i = 0; $i -lt $L.Count; $i++) { if ($i -ge $r[0] -and $i -lt $r[1] -and $L[$i] -notmatch '^\s*[#;]' -and $L[$i] -match $rx) { continue }; $L[$i] }) -join "`n"
}
function Remove-AppCfgJson([string]$t, [string]$Key) {
    $parts = @($Key.Trim('/') -split '/'); $at = Skip-AppCfgJsonWs $t 0
    if ($parts.Count -gt 1) { $f = Find-AppCfgJson $t (($parts[0..($parts.Count - 2)]) -join '/'); if (-not $f.Found) { return $t }; $at = $f.Start }
    if ($t[$at] -ne '{' -and $t[$at] -ne '[') { return $t }
    $ms = @(Get-AppCfgJsonMembers $t $at); $i = -1; for ($k = 0; $k -lt $ms.Count; $k++) { if ($ms[$k].Name -ceq $parts[-1]) { $i = $k; break } }
    if ($i -lt 0) { return $t }
    if ($i -lt $ms.Count - 1) { return $t.Substring(0, $ms[$i].Start) + $t.Substring($ms[$i + 1].Start) }
    if ($i -gt 0) { return $t.Substring(0, $ms[$i - 1].ValEnd) + $t.Substring($ms[$i].ValEnd) }
    $close = Get-AppCfgJsonEnd $t $at; $t.Substring(0, $at + 1) + $t.Substring($close - 1)
}
function Remove-AppCfgXml([string]$t, [string]$Key) {
    $x = Read-AppCfgXml $t; $k = Get-AppCfgXmlSteps $Key; $steps = $k.Steps; $n = $x.DocumentElement
    if ($n.LocalName -ne $steps[0].Name) { return $t }
    if ($steps.Count -eq 1 -and -not $k.Attr) { throw "$Key is the document's root: it cannot be deleted" }
    $last = if ($k.Attr) { $steps.Count } else { $steps.Count - 1 }
    foreach ($s in @($steps | Select-Object -Skip 1 -First ($last - 1))) { $n = Find-AppCfgXmlNode $n $s; if (-not $n) { return $t } }
    if ($k.Attr) { if (-not $n.HasAttribute($k.Attr)) { return $t }; $n.RemoveAttribute($k.Attr); return $x.OuterXml }
    $hit = @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq $steps[-1].Name -and (-not $steps[-1].PAttr -or $_.GetAttribute($steps[-1].PAttr) -eq $steps[-1].PValue) })
    if (-not $hit) { return $t }
    foreach ($c in $hit) { $w = $c.PreviousSibling; if ($w -and $w.NodeType -eq 'Whitespace') { [void]$n.RemoveChild($w) }; [void]$n.RemoveChild($c) }
    $x.OuterXml
}
function Set-AppCfgValue([string]$Shape, [string]$Text, [string]$Key, [string]$Value) {
    if ($Value -eq '<delete>') { switch ($Shape) { 'json' { return Remove-AppCfgJson $Text $Key } 'xml' { return Remove-AppCfgXml $Text $Key } 'yaml' { throw 'a yaml key cannot be deleted by the run' } 'ini' { return Remove-AppCfgKv $Text $Key -Ini } default { return Remove-AppCfgKv $Text $Key } } }
    switch ($Shape) { 'json' { Set-AppCfgJson $Text $Key $Value } 'xml' { Set-AppCfgXml $Text $Key $Value } 'yaml' { Set-AppCfgYaml $Text $Key $Value } 'ini' { Set-AppCfgKv $Text $Key $Value -Ini } default { Set-AppCfgKv $Text $Key $Value } }
}
function Test-AppCfgReadable([string]$Shape, [string]$Text) {
    try { switch ($Shape) { 'json' { [void]($Text | ConvertFrom-Json -ErrorAction Stop) } 'xml' { [void](Read-AppCfgXml $Text) } }; $true } catch { $false }
}
function Wait-AppCfgService([string]$Name, [int]$Seconds) {
    for ($i = 0; $i -le $Seconds; $i++) { $s = Get-Service -Name $Name -ErrorAction SilentlyContinue; if ("$($s.Status)" -eq 'Running') { return $true }; if ($i -lt $Seconds) { Start-Sleep 1 } }
    $false
}
function Show-AppCfgValue($v) { if ($null -eq $v) { '(not set)' } elseif ($v -is [array]) { '[' + ($v -join ', ') + ']' } else { "$v" } }
# -Check: says for every line what is there and what the README wants, changes nothing.
function Set-AppSettings([switch]$Check) {
    $rows = @(foreach ($l in @($Cfg.AppSettings)) { Read-AppCfgLine "$l" })
    foreach ($r in @($rows | Where-Object { $_.Error })) { Warn "AppSettings '$($r.Line)': $($r.Error) - nothing done for it" }
    $pending = @()
    foreach ($g in @($rows | Where-Object { -not $_.Error } | Group-Object File)) {
        $file = $g.Name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Warn "AppSettings: $file is not there - $(@($g.Group).Count) setting(s) of it not checked (is the path right, or does the program keep its settings elsewhere?)"; continue }
        $info = try { Read-AppCfgFile $file } catch { Warn "AppSettings: $file cannot be read: $($_.Exception.Message)"; continue }
        $text = $info.Text; $changed = @()
        foreach ($r in $g.Group) {
            $shape = if ($r.Shape) { $r.Shape } else { Get-AppCfgShape $file $info.Text $r.Key }
            try { $now = Get-AppCfgValue $shape $text $r.Key } catch { Warn "AppSettings: $file $($r.Key) ($shape) cannot be read: $($_.Exception.Message)"; continue }
            $want = Get-AppCfgChange $now $r.Value
            if ($null -eq $want) { Say "  [=] $file $($r.Key) = $(Show-AppCfgValue $now) (README: $($r.Value))" DarkGreen; continue }
            if ($Check) { Warn "WOULD CHANGE: $file $($r.Key) is $(Show-AppCfgValue $now), the README wants $($r.Value)"; continue }
            try { $new = Set-AppCfgValue $shape $text $r.Key $want }
            catch { Warn "AppSettings: $file $($r.Key): $($_.Exception.Message) - set it by hand"; continue }
            if (-not (Test-AppCfgReadable $shape $new) -and (Test-AppCfgReadable $shape $text)) { Warn "AppSettings: $file $($r.Key) = $want would make the file unreadable - not written"; continue }
            $text = $new; $changed += [pscustomobject]@{ Row = $r; Shape = $shape; Now = $now; Want = $want }
        }
        if (-not $changed) { continue }
        if (-not (CanDestroy "change $file (AppSettings)")) { continue }
        try {
            New-Item -ItemType Directory -Force $AppSettingsBackup | Out-Null
            $copy = Join-Path $AppSettingsBackup (($file -replace '[:\\/]+', '_') + '.before'); $n = 1
            while (Test-Path -LiteralPath $copy) { $n++; $copy = $copy -replace '\.before\d*$', ".before$n" }
            Copy-Item -LiteralPath $file $copy -Force -ErrorAction Stop
        } catch { Warn "AppSettings: $file not changed: $($_.Exception.Message)"; continue }
        $pending += [pscustomobject]@{ File = $file; Info = $info; Text = $text; Changed = $changed; Copy = $copy; Written = $false
            Services = @($changed | ForEach-Object { $_.Row.Service } | Where-Object { $_ } | Select-Object -Unique) }
    }
    # Some programs write their own file again when they stop, so a running service is stopped first, the file written, the service
    # started, and the file read once more: a value the program put back is warned about.
    $running = [ordered]@{}
    foreach ($name in @($pending | ForEach-Object { $_.Services } | Select-Object -Unique)) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue; if (-not $svc) { $svc = Get-Service -DisplayName $name -ErrorAction SilentlyContinue }
        $svc = @($svc)[0]
        if (-not $svc) { Warn "AppSettings: no service named $name - restart the program by hand so it reads its new settings" }
        elseif ("$($svc.Status)" -ne 'Running') { Info "AppSettings: service $($svc.Name) is not running ($($svc.Status)) - it reads the new settings when it starts" }
        else { $running[$name] = $svc }
    }
    foreach ($p in $pending) { if (-not @($p.Services | Where-Object { $running.Contains($_) }).Count -and (Write-AppCfgPending $p)) { Test-AppCfgPending $p } }
    foreach ($name in @($running.Keys)) {
        $svc = $running[$name]; $mine = @($pending | Where-Object { $_.Services -contains $name })
        $deps = @($svc.DependentServices | Where-Object { $_ -and "$($_.Status)" -eq 'Running' } | ForEach-Object { "$($_.Name)" })
        $stopped = $true
        try { Stop-Service -Name $svc.Name -Force -ErrorAction Stop } catch { $stopped = $false; Warn "AppSettings: stop of $($svc.Name): $($_.Exception.Message) - its file is written while it runs and it is restarted" }
        $mine = @($mine | Where-Object { $_.Written -or (Write-AppCfgPending $_) })
        foreach ($p in $mine) { Test-AppCfgPending $p -Quiet }
        try { if ($stopped) { Start-Service -Name $svc.Name -ErrorAction Stop } else { Restart-Service -Name $svc.Name -Force -ErrorAction Stop } } catch { Warn "AppSettings: start of $($svc.Name): $($_.Exception.Message)" }
        if (Wait-AppCfgService $svc.Name $AppSettingsWait) {
            Ok "Service $($svc.Name) stopped, given the README's settings and running again"
            Start-AppCfgDependents $deps
            foreach ($p in $mine) { Test-AppCfgPending $p $svc.Name }
            continue
        }
        foreach ($b in $mine) { try { Copy-Item -LiteralPath $b.Copy $b.File -Force -ErrorAction Stop; Warn "AppSettings: $($b.File) put back from $($b.Copy): service $($svc.Name) did not run with the new settings" } catch { Warn "AppSettings: $($b.File) could not be put back from $($b.Copy): $($_.Exception.Message)" } }
        try { Start-Service -Name $svc.Name -ErrorAction Stop } catch { }
        if (Wait-AppCfgService $svc.Name $AppSettingsWait) { Warn "Service $($svc.Name) runs again with its old settings - set the README's values by hand and check its log"; Start-AppCfgDependents $deps }
        else { Warn "Service $($svc.Name) does not run, even with its old settings put back - start it by hand (services.msc) and check its log" }
    }
}
function Write-AppCfgPending($p) {
    if ($p.Written) { return $true }
    try { Write-AppCfgFile $p.File $p.Info $p.Text; $p.Written = $true } catch { Warn "AppSettings: $($p.File) not changed: $($_.Exception.Message)" }
    $p.Written
}
# Reads the file back. -Quiet: only a value that did not stick is said (the service still has to start). $After: the service that
# started after the write; a value gone then was put back by the program itself.
function Test-AppCfgPending($p, [string]$After, [switch]$Quiet) {
    $back = try { Read-AppCfgFile $p.File } catch { Warn "AppSettings: $($p.File) cannot be read back: $($_.Exception.Message)"; return }
    foreach ($c in $p.Changed) {
        $v = try { Get-AppCfgValue $c.Shape $back.Text $c.Row.Key } catch { $null }
        if ($null -eq (Get-AppCfgChange $v $c.Row.Value)) { if (-not $Quiet) { Ok "$($p.File) $($c.Row.Key) = $(Show-AppCfgValue $v) (was $(Show-AppCfgValue $c.Now); the README asks for it; copy: $($p.Copy))" } }
        elseif ($After) { Warn "AppSettings: $($p.File) $($c.Row.Key) reads $(Show-AppCfgValue $v) again after service $After started, not $($c.Want): the program writes its own file - set it in the program's own settings, or stop the service, set it by hand and start it" }
        else { Warn "AppSettings: $($p.File) $($c.Row.Key) reads $(Show-AppCfgValue $v) after writing $($c.Want) - check it by hand" }
    }
}
# The services that depended on one and ran before it stopped start again (the list Windows gives is in stop order: started backwards).
function Start-AppCfgDependents([string[]]$Names) {
    $l = @($Names | Where-Object { $_ }); [array]::Reverse($l)
    foreach ($d in $l) {
        $s = @(Get-Service -Name $d -ErrorAction SilentlyContinue)[0]; if ($s -and "$($s.Status)" -eq 'Running') { continue }
        try { Start-Service -Name $d -ErrorAction Stop } catch { }
        if (Wait-AppCfgService $d $AppSettingsWait) { Ok "Service $d (it depends on the one restarted) runs again" } else { Warn "Service $d (it depends on the one restarted) ran before and does not run now - start it by hand" }
    }
}

# A folder of a program the README says only administrators may change: entries of Everyone, Authenticated Users or Users set on
# the folder or anything in it that allow writing, deleting or changing permissions become read and run. The old permissions are saved.
$AdminOnlyBroad = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; 'S-1-5-4' = 'INTERACTIVE' }
$AdminOnlyWriteMask = 0x500D0156L   # write/append data, write attributes, delete child, delete, change permissions, take ownership, generic write/all
function Get-AdminOnlyAces([string]$Root) {
    $items = @($Root) + @(Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($p in $items) {
        $acl = try { Get-Acl -LiteralPath $p -ErrorAction Stop } catch { $null }; if (-not $acl) { continue }
        foreach ($a in @($acl.Access | Where-Object { $_ -and -not $_.IsInherited -and "$($_.AccessControlType)" -eq 'Allow' -and ([int64]$_.FileSystemRights -band $AdminOnlyWriteMask) })) {
            $sid = try { "$($a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value)" } catch { "$($a.IdentityReference)" }
            if ($AdminOnlyBroad.ContainsKey($sid)) { [pscustomobject]@{ Path = $p; Who = $AdminOnlyBroad[$sid]; Rights = "$($a.FileSystemRights)"; Ace = $a; Acl = $acl } }
        }
    }
}
function New-AdminOnlyReadRule($Ace) { New-Object Security.AccessControl.FileSystemAccessRule($Ace.IdentityReference, 'ReadAndExecute, Synchronize', $Ace.InheritanceFlags, $Ace.PropagationFlags, 'Allow') }
function Repair-AdminOnlyFolder([string]$Root, [switch]$Check) {
    $Root = [Environment]::ExpandEnvironmentVariables($Root).TrimEnd('\')
    if (-not (Test-Path -LiteralPath $Root)) { Warn "AdminOnlyFolders: $Root is not there"; return }
    $found = @(Get-AdminOnlyAces $Root)
    if (-not $found) { Say "  [=] $Root : only administrators may change it" DarkGreen; return }
    if ($Check) { foreach ($x in $found) { Warn "WOULD CHANGE: $($x.Path): $($x.Who) has $($x.Rights) (the README says only administrators may change the program)" }; return }
    $q = Split-Path $AppSettingsBackup; New-Item -ItemType Directory -Force $q | Out-Null
    $f = Join-Path $q ("permissions-$($Root -replace '[:\\/]+', '_').txt")
    if (-not (Test-Path -LiteralPath $f)) { icacls $Root /save $f /T /C /Q | Out-Null; if (Test-Path -LiteralPath $f) { Info "Old permissions of $Root saved: icacls `"$(Split-Path $Root)`" /restore `"$f`" puts them back" } }
    foreach ($g in @($found | Group-Object Path)) {
        $acl = $g.Group[0].Acl
        foreach ($x in $g.Group) { [void]$acl.RemoveAccessRuleSpecific($x.Ace); $acl.AddAccessRule((New-AdminOnlyReadRule $x.Ace)) }
        try { Set-Acl -LiteralPath $g.Name $acl -ErrorAction Stop; foreach ($x in $g.Group) { Ok "$($g.Name): $($x.Who) may only read and run it now (was $($x.Rights)); the README lets only administrators change the program" } }
        catch { Warn "$($g.Name): $($_.Exception.Message)" }
    }
}

# Config AdminOnlyScripts = $true (the README: only administrators may change our scripts): on each script (.cmd .bat .ps1 .vbs .js)
# under a KeepPaths folder, write rights of Everyone, Authenticated Users, Users or INTERACTIVE, set or inherited, become read and
# run. A file that inherits them gets its own copy of the inherited entries first, so the folder and the data files keep theirs.
$AdminOnlyScriptExt = '(?i)\.(cmd|bat|ps1|vbs|js)$'
function Get-AdminOnlyScriptAces([string]$Root) {
    $files = if (Test-Path -LiteralPath $Root -PathType Leaf) { @(Get-Item -LiteralPath $Root -Force) } else { @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue) }
    foreach ($f in @($files | Where-Object { $_.Name -match $AdminOnlyScriptExt -and $_.FullName -notmatch 'CyberPatriot|CCSClient|Bluefire' })) {
        $acl = try { Get-Acl -LiteralPath $f.FullName -ErrorAction Stop } catch { $null }; if (-not $acl) { continue }
        foreach ($a in @($acl.Access | Where-Object { $_ -and "$($_.AccessControlType)" -eq 'Allow' -and ([int64]$_.FileSystemRights -band $AdminOnlyWriteMask) })) {
            $sid = try { "$($a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value)" } catch { "$($a.IdentityReference)" }
            if ($AdminOnlyBroad.ContainsKey($sid)) { [pscustomobject]@{ Path = $f.FullName; Who = $AdminOnlyBroad[$sid]; Sid = $sid; Rights = "$($a.FileSystemRights)"; Inherited = [bool]$a.IsInherited } }
        }
    }
}
function Repair-AdminOnlyScripts([string]$Root, [switch]$Check) {
    $Root = [Environment]::ExpandEnvironmentVariables("$Root").TrimEnd('\')
    if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return }
    $found = @(Get-AdminOnlyScriptAces $Root)
    if (-not $found) { Say "  [=] $Root : only administrators may change its scripts" DarkGreen; return }
    if ($Check) { foreach ($x in $found) { Warn "WOULD CHANGE: $($x.Path): $($x.Who) has $($x.Rights)$(if ($x.Inherited) { ' (inherited)' }) (the README lets only administrators change the scripts)" }; return }
    $q = Split-Path $AppSettingsBackup; New-Item -ItemType Directory -Force $q | Out-Null
    $f = Join-Path $q ("permissions-scripts-$($Root -replace '[:\\/]+', '_').txt")
    if (-not (Test-Path -LiteralPath $f)) { icacls $Root /save $f /T /C /Q | Out-Null; if (Test-Path -LiteralPath $f) { Info "Old permissions of $Root saved: icacls `"$(Split-Path $Root)`" /restore `"$f`" puts them back" } }
    foreach ($g in @($found | Group-Object Path)) {
        $p = $g.Name; $err = $null
        if (@($g.Group | Where-Object { $_.Inherited }).Count) { $o = icacls $p /inheritance:d /Q 2>&1; if ($LASTEXITCODE) { $err = "$o" } }
        if (-not $err) { foreach ($sid in @($g.Group | ForEach-Object { $_.Sid } | Sort-Object -Unique)) {
            $o = icacls $p /remove:g "*$sid" /Q 2>&1; if ($LASTEXITCODE) { $err = "$o"; break }
            $o = icacls $p /grant "*${sid}:(RX)" /Q 2>&1; if ($LASTEXITCODE) { $err = "$o"; break } } }
        if ($err) { Warn "${p}: the write rights could not be taken away ($err)"; continue }
        foreach ($x in $g.Group) { Ok "${p}: $($x.Who) may only read and run it now (was $($x.Rights)$(if ($x.Inherited) { ', inherited' })); the README lets only administrators change the scripts" }
    }
}

# ==============================================================================
# 31. VMware copy and paste, and a final check
# ==============================================================================
# Copy/paste into the VM needs the per-user VMware Tools process; it was missing on the Windows 11 image.
function Start-VmwareUserAgent {
    $exe = "$env:ProgramFiles\VMware\VMware Tools\vmtoolsd.exe"
    if (-not (Test-Path $exe)) { return }
    $running = Get-CimInstance Win32_Process -Filter "Name='vmtoolsd.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match '-n\s+vmusr' }
    if ($running) { Say '  [=] VMware Tools user agent running (copy and paste works)' DarkGreen; return }
    Start-Process -FilePath $exe -ArgumentList '-n', 'vmusr' -ErrorAction SilentlyContinue
    Ok 'Started the VMware Tools user agent (copy and paste into the VM)'
}

# Re-reads the settings that matter most after everything else has run. Scores can lag a minute or two behind.
function Invoke-FinalCheck {
    [void](Wait-Wmi)
    Test-Desired
    if ("$($Cfg.RemoteDesktop)" -match '^(off|n)' -and (Get-Service TermService -ErrorAction SilentlyContinue).Status -eq 'Running') { Warn 'Remote Desktop service still running but the README does not need it   fix: Stop-Service TermService -Force; Set-Service TermService -StartupType Disabled' }
    if ("$($Cfg.FileSharing)" -eq 'off' -and (Get-Service LanmanServer -ErrorAction SilentlyContinue).Status -eq 'Running') { Warn 'Server service still running but the README says nothing is shared   fix: Stop-Service LanmanServer -Force; Set-Service LanmanServer -StartupType Disabled' }
    $wmi = @(Get-WmiPersistence)
    if ($wmi) { Warn "WMI subscriptions still present: $(($wmi | ForEach-Object { "$($_.Kind) $($_.Name)" }) -join '; ')" }
    if (Test-Path $AppCmd) {
        # Read the way a scoring engine reads them: effective value at server level / site defaults.
        $db = "$(& $AppCmd list config /section:system.webServer/directoryBrowse /text:enabled)".Trim()
        if ($db -eq 'true' -or $db -match 'ERROR') { Warn "IIS directory browsing is ON   fix: & '$AppCmd' set config /section:system.webServer/directoryBrowse /enabled:false   (read: '$db')" } else { Ok 'Checked: IIS directory browsing off' }
        if ('ftpsvc' -in $GoodServices -or (Get-Service ftpsvc -ErrorAction SilentlyContinue)) {
            $fa = "$(& $AppCmd list config /section:system.applicationHost/sites /text:siteDefaults.ftpServer.security.authentication.anonymousAuthentication.enabled)".Trim()
            if ($fa -eq 'true' -or $fa -match 'ERROR') { Warn "FTP anonymous logon is ON or unreadable ('$fa')   fix: & '$AppCmd' set config /section:system.applicationHost/sites '/siteDefaults.ftpServer.security.authentication.anonymousAuthentication.enabled:false' /commit:apphost" } else { Ok 'Checked: FTP anonymous logon off' }
        }
    }
    # ActiveStore: what is in force, policies included (the plain call reads the local settings a policy overrides)
    $fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue); if (-not $fw) { $fw = @(Get-NetFirewallProfile) }
    $off = @($fw | Where-Object { "$($_.Enabled)" -ne 'True' }); $open = @($fw | Where-Object { "$($_.DefaultInboundAction)" -eq 'Allow' })
    if ($off) { Warn "Firewall is OFF for: $($off.Name -join ', ')" } else { Ok 'Checked: firewall on for all profiles' }
    if ($open) { Warn "Firewall lets every inbound connection in for: $($open.Name -join ', ') (set by policy? HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall)" }
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        # Defender answers 0x800106ba while its own update/scan window is busy: give it up to a minute before warning.
        for ($t = 0; $t -lt 12; $t++) {
            $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue; $pref = Get-MpPreference -ErrorAction SilentlyContinue
            if ($mp.RealTimeProtectionEnabled -and $pref) { break }
            if ($t -eq 3 -and -not $Verify) { Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -ErrorAction SilentlyContinue }
            Start-Sleep 5
        }
        if ($mp -and $mp.RealTimeProtectionEnabled) { Ok 'Checked: Defender real-time protection on' } else { Warn 'Defender real-time protection is NOT on   fix: Set-MpPreference -DisableRealtimeMonitoring $false' }
        $left = @($pref.ExclusionExtension) + @($pref.ExclusionPath) + @($pref.ExclusionProcess) | Where-Object { $_ -and $_ -notmatch 'CyberPatriot|CCSClient|Bluefire' }
        if ($left) { Warn "Defender exclusions still present: $($left -join ', ') (set by policy? check gpedit.msc > Microsoft Defender Antivirus > Exclusions)" }
    }
    foreach ($s in $GoodServices) {
        $svc = Get-Service $s -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') { Warn "Required service $s is $($svc.Status)" }
    }
    $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    if ($au.NoAutoUpdate -eq 1) { Warn 'Automatic updates are turned OFF by policy (NoAutoUpdate = 1)' }
    if ("$($Cfg.RemoteDesktop)" -match '^(required|y)') {
        if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0 -and
            -not (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue).fDenyTSConnections) { Ok 'Checked: Remote Desktop is on (README requires it)' } else { Warn 'Remote Desktop is OFF but the README requires it' }
    }
    foreach ($sh in @($Cfg.Shares)) { if ($sh.Name -and -not (Get-SmbShare -Name $sh.Name -ErrorAction SilentlyContinue)) { Warn "README share $($sh.Name) does not exist" } }
    foreach ($n in @(if (-not $IsDC) { @($Cfg.Admins) + @($Cfg.Users) } ) | Where-Object { $_ }) {
        $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
        if (-not $u) { Warn "README account $n does not exist" }
        elseif (-not $u.Enabled) { Warn "README account $n is disabled   fix: Enable-LocalUser $n" }
        elseif ($u.AccountExpires -and $u.AccountExpires -lt (Get-Date)) { Warn "README account $n has expired   fix: Set-LocalUser $n -AccountNeverExpires" }
        elseif (Test-LockedOut $n) { Unlock-ReadmeAccount $n }
    }
    if ($IsDC -and (Get-Command Test-DcHealth -ErrorAction SilentlyContinue)) { Test-DcHealth }
    $pol = @(foreach ($pf in @((Get-PolFiles).Values)) { try { Get-BadPolEntries 'Defender', 'Update', 'Security' $pf } catch { } })
    if ($pol) { Warn "Local Group Policy file still switches a protection off: $(($pol | ForEach-Object { $_.Name }) -join ', ') - gpedit.msc > set those policies to Not Configured" }
    $ep = @(Get-ExploitProtectionOff); if ($ep) { Warn "Exploit protection still off system-wide: $($ep -join ', ')" }
    # A README that says 'keep Windows up to date' is scored on the patch level; this shows how far behind the image is.
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $last = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)[0]
    if ($last -and $last.InstalledOn -lt (Get-Date).AddDays(-45)) { Warn "Windows build $($cv.CurrentBuild).$($cv.UBR): newest update installed $($last.InstalledOn.ToString('yyyy-MM-dd')). Windows Update usually needs several rounds on an old image (install, restart, check again) - run it until no quality update is left." }
    else { Info "Windows build $($cv.CurrentBuild).$($cv.UBR)$(if ($last) { ", newest update installed $($last.InstalledOn.ToString('yyyy-MM-dd'))" })" }
    Info 'Give the scoring report a minute or two, then read it. A check that dropped during an install often comes back on its own.'
}

# ==============================================================================
# Menu
# ==============================================================================
$Menu = [ordered]@{
    '1'  = 'Users: remove/create/demote per README, passwords', { Invoke-UserAudit }
    '2'  = 'Groups: edit members (Remote Desktop Users, etc.)', { Edit-Groups }
    '3'  = 'Password + lockout policy', { Set-PasswordPolicy }
    '4'  = 'Security options (anon SAM, blank pw, UAC, SMB...)', { Set-SecurityOptions }
    '5'  = 'Firewall, Defender, audit policy', { Set-Protection }
    '6'  = 'Remote Desktop / Remote Assistance', { Set-RemoteAccess }
    '7'  = 'Services (FTP, Telnet, RemoteRegistry...)', { Set-Services }
    '8'  = 'Prohibited software', { Remove-BadSoftware }
    '9'  = 'Prohibited / media files', { Find-BadFiles }
    '10' = 'Review: shares, autoruns, tasks, backdoors, hosts, ports', { Invoke-Review }
    '11' = 'Windows features (SMBv1, Telnet, TFTP, PSv2...)', { Disable-BadFeatures }
    '12' = 'Windows Update: automatic (policy option 4, survives gpupdate)', { Set-WindowsUpdatePolicy 4 }
    '13' = 'App updates (pick which apps, runs in a new window)', { Update-Apps }
    '14' = 'Install winget', { Install-Winget }
    '15' = 'Forensics toolkit', { Invoke-Forensics }
    '16' = 'User rights assignment (secpol)', { Set-UserRights }
    '17' = 'Network adapters (IPv6, bindings, NetBIOS, DNS registration)', { Set-NetworkAdapters }
    '18' = 'Action Center / Security Center notifications on', { Set-ActionCenter }
    '20' = 'Default browser for all users (Chrome / Firefox / Edge)', { Set-DefaultBrowser $(if ($Cfg.DefaultBrowser) { $Cfg.DefaultBrowser } else { Read-Host '  Browser (chrome / firefox / edge)' }) }
    '21' = 'Groups the README asks for (from the config)', { Set-ReadmeGroups }
    '22' = 'Program folders that are not installed programs', { Find-UnknownPrograms }
    '23' = 'Firewall rules left by removed / prohibited programs', { Remove-StaleFirewallRules }
    '24' = 'Files containing passwords or personal data', { Find-SensitiveFiles (@('C:\Users') + @($Cfg.Shares | ForEach-Object { $_.Path }) + @(Get-IisRoots)) @($Cfg.Shares | ForEach-Object { $_.Path }) }
    '25' = 'Backdoors: renamed tools in System32 + listening ports', { Find-RenamedTools; Show-Listeners }
    '26' = 'Older copies of updated programs', { Remove-OldVersions }
    '27' = 'Install Windows security updates (no feature updates; new window)', { Start-InNewWindow 'Windows security updates' 'Install-SecurityUpdates' }
    '29' = 'IIS hardening (only when the web server is critical)', { Set-IIS }
    '30' = 'README shares (from the config)', { foreach ($sh in @($Cfg.Shares)) { Set-ReadmeShare $sh } }
    '31' = 'Final check + VMware copy/paste agent', { Start-VmwareUserAgent; Invoke-FinalCheck }
    'C'  = 'Load a README config (cp-config.psd1)', { $p = Read-Host '  Path [.\cp-config.psd1]'; if (-not $p) { $p = Join-Path $Here 'cp-config.psd1' }; Use-CpConfig $p; Ok "Loaded $p"; [void](Test-CpConfig) }
    'A'  = 'Quick run: 3, 4, 5, 6', { Set-PasswordPolicy; Set-SecurityOptions; Set-Protection; Set-RemoteAccess }
}

function Show-Menu($Title = 'CYBERPATRIOT HARDENING TOOLKIT', $Note) {
    while ($true) {
        Clear-Host
        Say ('  ' + '=' * 62) DarkCyan
        Say "   $Title" White
        Say "   $($OS.Caption)  |  $env:COMPUTERNAME  |  $env:USERNAME$(if ($IsDC) { '  |  DOMAIN CONTROLLER' })" DarkGray
        Say "   Log: $Log" DarkGray
        if (-not $CfgPath) { Say '   No README config loaded: nothing is known about required services, programs and accounts. Load one with C first.' Yellow }
        if ($Note) { $Note | ForEach-Object { Say "   $_" Yellow } }
        Say ('  ' + '=' * 62) DarkCyan
        foreach ($k in $Menu.Keys) { Say ("   {0,3}  {1}" -f $k, $Menu[$k][0]) }
        Say '     Q  Quit'
        $c = (Read-Host "`n  Select").Trim().ToUpper()
        if ($c -eq 'Q') { break }
        if ($Menu.Contains($c)) {
            Say "`n  ==== $($Menu[$c][0]) ====" Magenta
            try { & $Menu[$c][1] } catch { Warn $_.Exception.Message }
            Read-Host "`n  Done. Press Enter for menu" | Out-Null
        }
    }
}

# Dot-sourced by the round-specific scripts: they load these functions and show their own menu.
if ($MyInvocation.InvocationName -ne '.') { Show-Menu }
