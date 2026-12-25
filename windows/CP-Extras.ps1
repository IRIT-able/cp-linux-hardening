# Extra findings: each one is DETECTED by Forensics-Report.ps1 (system summary) and CP-Run.ps1 -Audit, and FIXED by
# the run only when its name is in the config's Fix list, e.g.  Fix = @('Winlogon', 'PortProxy').
# Put a name in Fix only when the summary/audit shows that finding and the README does not need it.
# Detect blocks are self-contained (Forensics-Report loads this file on its own); Fix blocks use toolkit helpers.

# Users with an explicit certificate mapping (altSecurityIdentities): a certificate issued to someone else signs in as them.
function Get-ExtraCertMappedUsers { Get-ADUser -LDAPFilter '(altSecurityIdentities=*)' -Properties altSecurityIdentities }
# Users whose own logon script (scriptPath) is not the one most accounts share, or whose script downloads or runs encoded code.
# A script the config lists in KeepLogonScripts is kept.
function Get-ExtraOwnLogonScripts {
    $all = @(Get-ADUser -LDAPFilter '(scriptPath=*)' -Properties scriptPath)
    if (-not $all) { return }
    $common = $all | Group-Object { "$($_.scriptPath)".ToLower() } | Sort-Object Count -Descending | Select-Object -First 1
    $commonName = if ($common.Count -ge 3) { $common.Name } else { '' }
    $net = "$env:SystemRoot\SYSVOL\domain\scripts"
    foreach ($u in $all) {
        $sp = "$($u.scriptPath)"
        if ($sp -in @($Cfg.KeepLogonScripts)) { continue }
        $f = Join-Path $net $sp; $here = Test-Path -LiteralPath $f
        $body = if ($here) { Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue } else { '' }
        # A NETLOGON script that is no longer there (another fix quarantined it, or it was deleted) runs nothing useful, and a
        # file with that name put back later would run at sign-in: the account's pointer goes too.
        $gone = -not $here -and $sp -notmatch '^(\\\\|[A-Za-z]:)'
        $bad = "$body" -match '(?i)DownloadString|DownloadFile|Invoke-WebRequest|iwr |curl |bitsadmin|certutil.*-urlcache|-enc(odedcommand)? |FromBase64String|IEX'
        $users = @($all | Where-Object { "$($_.scriptPath)".ToLower() -eq $sp.ToLower() }).Count
        # Removed only when it is clear: the script downloads or runs encoded code, or most accounts share one script and
        # this one belongs to a single account. Anything else (no common script, or one shared by two people) is reported.
        if ($bad) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $true; Why = 'downloads or runs encoded code' } }
        elseif ($gone -and $sp.ToLower() -ne $commonName) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $true; Gone = $true; Why = 'its script is no longer in NETLOGON (removed or quarantined)' } }
        elseif ($commonName -and $sp.ToLower() -ne $commonName -and $users -eq 1) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $true; Why = 'not the logon script the other accounts share' } }
        elseif ($sp.ToLower() -ne $commonName) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $false; Why = $(if ($commonName) { "not the common logon script ($users accounts use it)" } else { 'no logon script is shared by 3 or more accounts' }) } }
    }
}
# A service's recovery command. Windows itself sets only 'customScript.cmd' (MSiSCSI) and 'not used'; anything else
# (a .cmd under ProgramData, a PowerShell line) is someone's program run as SYSTEM whenever the service fails.
function Test-ExtraOddFailureCommand([string]$Command) { $Command -and $Command.Trim() -notmatch '(?i)^(customScript\.cmd|not used)$' }
# Text in an AD attribute that may hold a password: reported (Detect). Wide on purpose; it also matches room numbers and "temp".
$AdPwRx = '(?i)pass|pwd|secret|temp|\d{4,}|\b\S*\d{2,}\S*[!#$%&*@]\S*\b|\b\S*[!#$%&*@]\S*\d{2,}\S*\b'
# Cleared automatically only when the text names a password with a value after it ("pwd: x", "password is x",
# "login = x"), or holds one password-like word: 8 or more characters with letters, digits and a symbol that is not
# an e-mail address. Phone numbers, extensions, dates and badge numbers have no letters, so they never count.
# Dashes, dots, slashes and colons are not enough: computer names, asset tags and links have them (LAPTOP-0042).
# A UNC path to an IP address, or to a server that is neither this one nor in this domain (a short name is a computer of this network).
function Test-ExtraForeignUncPath([string]$Path, [string]$Me = $env:COMPUTERNAME, [string]$Domain = $env:USERDNSDOMAIN) {
    if ($Path -notmatch '^\\\\([^\\]+)\\') { return $false }
    $h = $matches[1].ToLower()
    if ($h -match '^\d{1,3}(\.\d{1,3}){3}$' -or $h -match '^\[?[0-9a-f]*:[0-9a-f:]*\]?$') { return $true }
    if (($h -split '\.')[0] -eq "$Me".ToLower() -or $h -eq 'localhost') { return $false }
    if ($h -like '*.*') { return -not ($Domain -and $h.EndsWith(".$("$Domain".ToLower())")) }
    $false
}
function Test-AdTextPassword([string]$Text) {
    if (-not $Text) { return $false }
    if ($Text -match '(?i)\b(pass(word|wd|code)?|pwd|pw|secret|credentials?|login)\b\s*(:|=|\bis\b)\s*\S') { return $true }
    if ($Text -match '(?i)\b(pass(word|wd|code)?|pwd|pw|secret|credentials?)\s+\S*[\d!#$%&*@?^+=]\S*') { return $true }
    foreach ($w in ($Text -split '\s+')) {
        $w = $w.Trim('.,;:()[]"''')
        if ($w.Length -ge 8 -and $w -match '[A-Za-z]' -and $w -match '\d' -and $w -match '[!#$%&*@?^+=~]' -and $w -notmatch '^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$') { return $true }
    }
    $false
}
$PrivGroupSids = [ordered]@{
    'S-1-5-32-551' = 'Backup Operators'; 'S-1-5-32-547' = 'Power Users'; 'S-1-5-32-556' = 'Network Configuration Operators'
    'S-1-5-32-580' = 'Remote Management Users'; 'S-1-5-32-573' = 'Event Log Readers'; 'S-1-5-32-578' = 'Hyper-V Administrators'
    'S-1-5-32-548' = 'Account Operators'; 'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-550' = 'Print Operators'
    'S-1-5-32-569' = 'Cryptographic Operators'; 'S-1-5-32-562' = 'Distributed COM Users'; 'S-1-5-32-559' = 'Performance Log Users'
}
$FirefoxSafePrefs = [ordered]@{
    'browser.safebrowsing.malware.enabled' = 'true'; 'browser.safebrowsing.phishing.enabled' = 'true'
    'browser.safebrowsing.downloads.enabled' = 'true'; 'dom.disable_open_during_load' = 'true'
    'xpinstall.whitelist.required' = 'true'; 'app.update.auto' = 'true'; 'dom.security.https_only_mode' = 'true'
}
$EventLogMinKB = @{ Application = 32768; System = 32768; Security = 196608 }
# Forensics-Report loads only this file: take the Registry.pol reader from the toolkit beside it (one copy of the code).
if (-not (Get-Command Get-BadPolEntries -ErrorAction SilentlyContinue)) {
    $cpxToolkit = Join-Path $PSScriptRoot 'CyberPatriot-Toolkit.ps1'
    if (Test-Path -LiteralPath $cpxToolkit) {
        foreach ($cpxAst in [System.Management.Automation.Language.Parser]::ParseFile($cpxToolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
            if ($cpxAst -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $cpxAst.Name -in 'Read-PolFile', 'Get-BadPolEntries', 'Get-PolFiles') { . ([scriptblock]::Create($cpxAst.Extent.Text)) }
        }
    }
}
$PolFiles = if (Get-Command Get-PolFiles -ErrorAction SilentlyContinue) { Get-PolFiles } else { [ordered]@{ computer = "$env:windir\System32\GroupPolicy\Machine\Registry.pol"; user = "$env:windir\System32\GroupPolicy\User\Registry.pol" } }

function Get-ExtraWinlogon {
    $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ("$($w.Userinit)".Trim().TrimEnd(',') -notmatch '^(C:\\Windows\\system32\\)?userinit\.exe$') { "Userinit = $($w.Userinit)   (should be C:\Windows\system32\userinit.exe,)" }
    if ("$($w.Shell)".Trim() -notmatch '^explorer\.exe$') { "Shell = $($w.Shell)   (should be explorer.exe)" }
    foreach ($n in 'Taskman', 'AppSetup', 'GinaDLL') { if ($w.$n) { "$n = $($w.$n)   (a normal Windows install does not set it)" } }
    foreach ($u in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }) {
        $s = (Get-ItemProperty "$($u.PSPath)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue).Shell
        if ($s) { "per-user Shell for $($u.PSChildName) = $s   (should not be set)" }
    }
}
# .NET profiler environment variables, machine-wide and per user. Windows sets none.
function Get-ExtraProfilerEnv {
    $keys = @(@{ Where = 'machine'; Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' }) +
        @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { @{ Where = "user $($_.PSChildName)"; Key = "$($_.PSPath)\Environment" } })
    foreach ($k in $keys) {
        $e = Get-ItemProperty $k.Key -ErrorAction SilentlyContinue
        foreach ($n in 'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_32', 'COR_PROFILER_PATH_64', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH', 'CORECLR_PROFILER_PATH_32', 'CORECLR_PROFILER_PATH_64') {
            if ($e.$n) { [pscustomobject]@{ Where = $k.Where; Key = $k.Key; Name = $n; Value = "$($e.$n)" } } }
    }
}
# Network providers (NetworkProvider\Order ProviderOrder) get every password typed at sign-in. Windows lists RDPNP,
# LanmanWorkstation and webclient (P9NP on Windows 11; vmhgfs / VBoxSF with VM guest tools).
$ExtraStockNetProviders = 'RDPNP', 'LanmanWorkstation', 'webclient', 'P9NP', 'vmhgfs', 'hgfs', 'VBoxSF', 'PrlSF', 'Csc', 'CSCNP'
function Get-ExtraNetProviders {
    $o = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' -Name ProviderOrder -ErrorAction SilentlyContinue).ProviderOrder)"
    foreach ($n in @($o -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if ($n -in $ExtraStockNetProviders) { continue }
        $dll = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider" -Name ProviderPath -ErrorAction SilentlyContinue).ProviderPath
        [pscustomobject]@{ Name = $n; Dll = "$dll" }
    }
}
# Local Group Policy startup / shutdown / logon / logoff scripts (scripts.ini and psscripts.ini, hidden files). Windows has none.
function Get-ExtraGpScripts {
    foreach ($scope in 'Machine', 'User') { foreach ($ini in 'scripts.ini', 'psscripts.ini') {
        $f = Join-Path $env:windir "System32\GroupPolicy\$scope\Scripts\$ini"
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $sec = ''; $cmd = @{}
        foreach ($l in @(Get-Content -LiteralPath $f -Force -ErrorAction SilentlyContinue)) {
            $t = "$l".Trim([char]0xFEFF, ' ', "`t")
            if ($t -match '^\[(.+)\]$') { $sec = $matches[1]; continue }
            if ($t -match '^(\d+)CmdLine=(.*)$') { $cmd["$sec|$($matches[1])"] = $matches[2] }
            elseif ($t -match '^(\d+)Parameters=(.*)$' -and $cmd.ContainsKey("$sec|$($matches[1])")) { $cmd["$sec|$($matches[1])"] += " $($matches[2])" }
        }
        foreach ($k in $cmd.Keys) { if ("$($cmd[$k])".Trim()) { [pscustomobject]@{ File = $f; Scope = $scope; Kind = ($k -split '\|')[0]; Command = "$($cmd[$k])".Trim() } } }
    } }
}
# Accessibility tools registered under Accessibility\ATs. Windows registers its own (Narrator, osk, magnifierpane, ...) with a
# program in System32; another name or a program elsewhere starts with the tool, also on the sign-in screen (Configuration).
$ExtraStockATs = 'animations', 'audiodescription', 'caretbrowsing', 'caretwidth', 'colorfiltering', 'cursorindicator', 'cursorscheme',
    'filterkeys', 'focusborderheight', 'focusborderwidth', 'highcontrast', 'keyboardcues', 'keyboardpref', 'livecaptions', 'magnifierpane',
    'messageduration', 'minimumhitradius', 'mousekeys', 'mousetracking', 'Narrator', 'osk', 'overlappedcontent', 'showsounds', 'soundsentry',
    'speechreco', 'stickykeys', 'togglekeys', 'voiceaccess', 'windowarranging', 'windowtracking', 'windowtrackingtimeout', 'windowtrackingzorder'
function Get-ExtraAccessibilityATs {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs'
    $sys = "$env:windir\"   # Windows' own tools live under the Windows folder (System32, speech\common, ...)
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        $exe = "$(if ($p.StartExe) { $p.StartExe } elseif ($p.ATExe) { $p.ATExe })"
        $full = [Environment]::ExpandEnvironmentVariables($exe)
        $outside = $full -and ($full -match '[\\/]') -and -not $full.StartsWith($sys, [StringComparison]::OrdinalIgnoreCase)
        if ($k.PSChildName -notin $ExtraStockATs -or $outside) { [pscustomobject]@{ Name = $k.PSChildName; Path = $k.PSPath; Exe = $exe } }
    }
}
function Test-ExtraKeepAtProgram([string]$File, [string]$Trust) {   # a validly signed, non-Microsoft program under Program Files (a real assistive tool) keeps its file
    if ($Trust -ne 'Signed' -or -not $File) { return $false }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | Select-Object -Unique) {
        if ($File.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -and $File -notmatch '\.\.') { return $true } }
    $false
}
function Get-ExtraAtConfiguration {   # names in the Configuration values (which tools start at sign-in and on the sign-in screen)
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility', 'Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility') {
        $c = (Get-ItemProperty -LiteralPath $k -Name Configuration -ErrorAction SilentlyContinue).Configuration
        if ($c) { [pscustomobject]@{ Key = $k; Names = @("$c" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } }
    }
}

# Image File Execution Options entries whose GlobalFlag has 0x200 (FLG_MONITOR_SILENT_PROCESS_EXIT) set.
function Get-ExtraSilentExitFlags {
    foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue) {
        $g = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).GlobalFlag
        if ($null -eq $g) { continue }
        try { $n = [int64]"$g" } catch { try { $n = [Convert]::ToInt64("$g".Replace('0x', ''), 16) } catch { continue } }
        if ($n -band 0x200) { [pscustomobject]@{ Name = $k.PSChildName; Path = $k.PSPath; Flag = $n } }
    }
}
# netsh helpers (HKLM\SOFTWARE\Microsoft\NetSh): Windows registers bare DLL names that live in System32 and are
# signed by Microsoft. Anything else - a full path elsewhere, a missing file, an unsigned or third-party DLL - is suspect.
function Get-ExtraNetshHelpers {
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
        $p = Get-ItemProperty $key -ErrorAction SilentlyContinue; if (-not $p) { continue }
        foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
            $dll = "$($v.Value)".Trim(); if (-not $dll) { continue }
            $path = if ($dll -match '\\') { [Environment]::ExpandEnvironmentVariables($dll) } else { Join-Path "$env:windir\System32" $dll }
            $ok = $false
            if ((Test-Path -LiteralPath $path) -and $path -like "$env:windir\System32\*") {
                $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
                $ok = $sig -and $sig.Status -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=Microsoft'
                if (-not $ok) { $ok = "$((Get-Item -LiteralPath $path).VersionInfo.CompanyName)" -match '^Microsoft' -and $sig.Status -ne 'HashMismatch' }
            }
            if (-not $ok) { [pscustomobject]@{ Key = $key; Name = $v.Name; Dll = $dll; Path = $path } }
        }
    }
}
$Extras = [ordered]@{
    PrivGroups = @{
        Label  = 'Members of privileged groups other than Administrators (fix removes everyone the README Groups does not list)'
        Detect = { foreach ($sid in $PrivGroupSids.Keys) {
                $g = Get-ExtraPrivGroup $sid; if (-not $g) { continue }
                $m = @(Get-ExtraPrivGroupMembers $g)
                if ($m) { "$($g.Name): $($m -join ', ')" } } }
        Fix    = { foreach ($sid in $PrivGroupSids.Keys) {
                $g = Get-ExtraPrivGroup $sid; if (-not $g) { continue }
                $keep = @($Cfg.Groups[$g.Name])
                foreach ($n in Get-ExtraPrivGroupMembers $g) {
                    if ($n -in $keep) { continue }
                    if ($g.Domain) {
                        try { Remove-ADGroupMember -Identity $g.Name -Members $n -Confirm:$false -ErrorAction Stop; Ok "Removed $n from $($g.Name)" }
                        catch { Warn "Could not remove $n from $($g.Name) - do it in Active Directory Users and Computers" }
                    } else {
                        net localgroup "$($g.Name)" "$n" /delete 2>&1 | Out-Null
                        if ($LASTEXITCODE -eq 0) { Ok "Removed $n from $($g.Name)" } else { Warn "Could not remove $n from $($g.Name) - do it in lusrmgr.msc" }
                    }
                } } }
    }
    PasswordRequired = @{
        Label  = 'Enabled accounts flagged "password not required"'
        Detect = { Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and -not ($Cfg.KeepGuest -and $_.SID.Value -match '-501$') } | ForEach-Object { $_.Name } }
        Fix    = { Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and -not ($Cfg.KeepGuest -and $_.SID.Value -match '-501$') } | ForEach-Object { net user $_.Name /passwordreq:yes | Out-Null; Ok "$($_.Name): password now required" } }
    }
    Winlogon = @{
        Label  = 'Winlogon Userinit / Shell / Taskman / AppSetup / GinaDLL hijack'
        Detect = { Get-ExtraWinlogon }
        Fix    = {
            $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            Set-ItemProperty $k Userinit 'C:\Windows\system32\userinit.exe,'; Set-ItemProperty $k Shell 'explorer.exe'; Ok 'Winlogon Userinit / Shell set to the Windows defaults'
            foreach ($n in 'Taskman', 'AppSetup', 'GinaDLL') { if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).$n) { Remove-ItemProperty $k -Name $n -Force; Ok "Winlogon $n removed (Windows does not set it)" } }
            foreach ($u in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }) {
                Remove-ItemProperty "$($u.PSPath)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name Shell -ErrorAction SilentlyContinue
            } }
    }
    ProfilerEnv = @{
        Label  = 'A .NET profiler set through environment variables (COR_PROFILER / CORECLR_PROFILER): its DLL is loaded into every .NET program, PowerShell included'
        Detect = { Get-ExtraProfilerEnv | ForEach-Object { "$($_.Where): $($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($x in Get-ExtraProfilerEnv) { Remove-ItemProperty $x.Key -Name $x.Name -Force -ErrorAction SilentlyContinue; Ok "Removed $($x.Name) from $($x.Where) environment ($($x.Value))" } }
    }
    AppInit = @{
        Label  = 'AppInit_DLLs (a DLL loaded into every GUI program), or AppInit DLL loading switched on'
        Detect = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
                $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
                if ("$($p.AppInit_DLLs)".Trim()) { "$k : AppInit_DLLs = $($p.AppInit_DLLs)  LoadAppInit_DLLs = $($p.LoadAppInit_DLLs)" }
                elseif ("$($p.LoadAppInit_DLLs)" -eq '1') { "$k : LoadAppInit_DLLs = 1 (AppInit DLL loading switched on; Windows has it off)" } } }
        Fix    = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
                $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
                if (-not "$($p.AppInit_DLLs)".Trim()) { if ("$($p.LoadAppInit_DLLs)" -eq '1') { Set-ItemProperty $k LoadAppInit_DLLs 0 -Type DWord; Ok "AppInit DLL loading switched off ($k)" }; continue }
                foreach ($d in "$($p.AppInit_DLLs)" -split '[,; ]+' | Where-Object { $_ }) { if (Test-Path -LiteralPath $d) { Move-ToQuarantine $d } }
                Set-ItemProperty $k AppInit_DLLs ''; Set-ItemProperty $k LoadAppInit_DLLs 0 -Type DWord; Set-ItemProperty $k RequireSignedAppInit_DLLs 1 -Type DWord; Ok "AppInit_DLLs cleared, signed DLLs required ($k)" } }
    }
    SilentExit = @{
        Label  = 'SilentProcessExit monitors (run a program when another one exits; switched on by GlobalFlag 0x200 in Image File Execution Options)'
        Detect = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
                $m = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MonitorProcess; if ($m) { "$($_.PSChildName) -> $m" } }
            Get-ExtraSilentExitFlags | ForEach-Object { "$($_.Name) GlobalFlag = 0x$('{0:X}' -f $_.Flag)  (0x200 = monitor silent exit)" } }
        Fix    = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item $_.PSPath -Recurse -Force; Ok "Removed SilentProcessExit monitor for $($_.PSChildName)" }
            foreach ($e in Get-ExtraSilentExitFlags) {
                $f = $e.Flag -band (-bnot 0x200)
                if ($f) { Set-ItemProperty $e.Path GlobalFlag $f -Type DWord } else { Remove-ItemProperty $e.Path -Name GlobalFlag -ErrorAction SilentlyContinue }
                Ok "Cleared the silent-exit monitoring flag for $($e.Name)" } }
    }
    ForcedExtensions = @{
        Label  = 'Browser policies that force-install extensions (Chrome, Edge, Brave; machine and per-user)'
        Detect = { Get-ExtraForcedExtensions | ForEach-Object { "$($_.Browser) $($_.Scope): $($_.Value)" } }
        Fix    = { foreach ($e in Get-ExtraForcedExtensions) {
                Remove-ItemProperty -LiteralPath $e.Key -Name $e.Name -ErrorAction SilentlyContinue; Ok "Removed forced $($e.Browser) extension $($e.Value) ($($e.Scope))" } }
    }
    OfficeMacros = @{
        Label  = 'Office set to run document macros without asking, or to run macros in files from the internet (policy or per-user)'
        Detect = { Get-ExtraOfficeMacros | ForEach-Object { "$($_.Key -replace '^Microsoft\.PowerShell\.Core\\Registry::', '') $($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($m in Get-ExtraOfficeMacros) {
                Set-ItemProperty -LiteralPath $m.Key -Name $m.Name -Value $m.Safe -Type DWord; Ok "Office: $($m.Name) = $($m.Safe) in $($m.Key -replace '^.*\\(Software|SOFTWARE)\\', '')" } }
    }
    BitsJobs = @{
        Label  = 'BITS transfer jobs (any user) that run a command when they finish or fail - a persistence trick that survives reboots'
        Detect = { Get-ExtraBitsJobs | ForEach-Object { "$($_.Name) (owner $($_.Owner)): runs $($_.Notify)" } }
        Fix    = { foreach ($j in Get-ExtraBitsJobs) {
                # Another account's job (often SYSTEM's) can only be cancelled from a logged-on session or by its owner:
                # try here first, then as SYSTEM, and only report what is really gone.
                $mine = @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | Where-Object { "$($_.JobId)" -eq $j.Guid.Trim('{}') })
                foreach ($x in $mine) { try { Remove-BitsTransfer $x -ErrorAction Stop } catch { } }
                if (Get-ExtraBitsJobs | Where-Object { $_.Guid -eq $j.Guid }) { Invoke-ExtraAsSystem "bitsadmin.exe /cancel $($j.Guid)" | Out-Null }
                if (Get-ExtraBitsJobs | Where-Object { $_.Guid -eq $j.Guid }) { Warn "BITS job $($j.Name) is still there - remove it by hand: bitsadmin /cancel $($j.Guid)"; continue }
                foreach ($f in [regex]::Matches($j.Notify, '(?i)[a-z]:\\[^"''<>|]+?\.(cmd|bat|ps1|vbs|js|exe)\b')) {
                    if ($f.Value -notmatch '(?i)\\Windows\\System32\\cmd\.exe$' -and (Test-Path -LiteralPath $f.Value)) { Move-ToQuarantine $f.Value } }
                Ok "Removed BITS job $($j.Name) (ran $($j.Notify))" } }
    }
    UnquotedPaths = @{
        Label  = 'Services whose program path has spaces but no quotes (Windows would try C:\Program.exe first)'
        Detect = { Get-ExtraUnquotedServices | ForEach-Object { "$($_.Name): $($_.Path)" } }
        Fix    = { foreach ($s in Get-ExtraUnquotedServices) {
                Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)" ImagePath ('"' + $s.Exe + '"' + $s.Args); Ok "Quoted the path of service $($s.Name)" } }
    }
    ServicePerms = @{
        Label  = 'Services that Everyone / Authenticated Users / Users may reconfigure (change config, permissions or owner)'
        Detect = { Get-ExtraWeakServices | ForEach-Object { "$($_.Name): $($_.Bad -join ', ')" } }
        Fix    = { foreach ($s in Get-ExtraWeakServices) {
                $r = sc.exe sdset $s.Name $s.Fixed 2>&1
                if ($LASTEXITCODE -eq 0) { Ok "Removed change rights for broad groups from service $($s.Name)" } else { Warn "sc.exe sdset $($s.Name) failed: $r" } } }
    }
    NetshHelpers = @{
        Label  = 'netsh helper DLLs that are not Windows'' own (loaded every time netsh runs)'
        Detect = { Get-ExtraNetshHelpers | ForEach-Object { "$($_.Name) = $($_.Dll)" } }
        Fix    = { foreach ($h in Get-ExtraNetshHelpers) {
                Remove-ItemProperty $h.Key -Name $h.Name -ErrorAction SilentlyContinue
                if ($h.Path -and (Test-Path -LiteralPath $h.Path)) { Move-ToQuarantine $h.Path }
                Ok "Removed netsh helper $($h.Name) ($($h.Dll))" } }
    }
    AppCertDlls = @{
        Label  = 'AppCertDlls (a DLL loaded into every process that starts a program; Windows has none)'
        Detect = { $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue
            if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { "$($_.Name) = $($_.Value)" } } }
        Fix    = { $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'; $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($p) { foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
                    if ("$($v.Value)" -and (Test-Path -LiteralPath "$($v.Value)")) { Move-ToQuarantine "$($v.Value)" }
                    Remove-ItemProperty $k -Name $v.Name -ErrorAction SilentlyContinue; Ok "Removed AppCertDlls entry $($v.Name)" } } }
    }
    PortProxy = @{
        Label  = 'netsh portproxy forwards (hidden relay)'
        Detect = { netsh interface portproxy show all 2>$null | Where-Object { $_ -match '^\s*[\d\.\*:a-f]+\s+\d+\s+\S+\s+\d+' } | ForEach-Object { $_.Trim() } }
        Fix    = { netsh interface portproxy reset | Out-Null; Ok 'netsh portproxy forwards removed' }
    }
    PsProfile = @{
        Label  = 'PowerShell profile scripts (run every time PowerShell starts)'
        Detect = { @("$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
                     "$env:ProgramFiles\PowerShell\7\profile.ps1") + @(Get-ChildItem 'C:\Users\*\Documents\*PowerShell\*profile.ps1' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) |
                   Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "$_   -> $((Get-Content -LiteralPath $_ -TotalCount 2) -join ' | ')" } }
        Fix    = { foreach ($l in & $Extras.PsProfile.Detect) { Move-ToQuarantine ($l -split '   -> ')[0] } }
    }
    PortRules = @{
        Label  = 'Inbound firewall rules that open a port for no program (not a Windows rule group)'
        Detect = { Get-ExtraPortRules | ForEach-Object { "$($_.Name)   port $($_.Port) $($_.Protocol)" } }
        Fix    = { foreach ($r in Get-ExtraPortRules) { Remove-NetFirewallRule -Name $r.Id -ErrorAction SilentlyContinue; Ok "Removed inbound firewall rule '$($r.Name)' (port $($r.Port))" } }
    }
    RootCerts = @{
        Label  = 'Trusted root certificates not from a known public CA (fix removes only thumbprints listed in RemoveRootCerts)'
        Detect = { Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -notmatch $KnownRootCa } |
                   ForEach-Object { "$($_.Thumbprint)  $($_.Subject)  (from $($_.NotBefore.ToString('yyyy-MM-dd')))" } }
        Fix    = { foreach ($t in @($Cfg.RemoveRootCerts)) {
                if ($t -and (Test-Path "Cert:\LocalMachine\Root\$t")) { Remove-Item "Cert:\LocalMachine\Root\$t" -Force; Ok "Removed root certificate $t" } } }
    }
    Proxy = @{
        Label  = 'System / browser proxy settings (traffic sent through someone else''s server)'
        Detect = { Get-ExtraProxy }
        Fix    = {
            foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') +
                           @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })) {
                if (Test-Path $k) { Set-ItemProperty $k ProxyEnable 0 -Type DWord -ErrorAction SilentlyContinue; Remove-ItemProperty $k -Name ProxyServer, AutoConfigURL -ErrorAction SilentlyContinue
                    Remove-ItemProperty "$k\Connections" -Name DefaultConnectionSettings, SavedLegacySettings -ErrorAction SilentlyContinue }   # Windows rebuilds these without the proxy
            }
            netsh winhttp reset proxy | Out-Null; Ok 'Proxy settings removed (system, every user, WinHTTP)' }
    }
    Firefox = @{
        Label  = 'Firefox profiles with unsafe settings (safe browsing, pop-ups, add-on installs, updates, HTTPS-only)'
        Detect = { foreach ($p in Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue) {
                $t = Get-Content -LiteralPath $p.FullName -Raw
                $bad = @($FirefoxSafePrefs.Keys | Where-Object { $t -match ('user_pref\("' + [regex]::Escape($_) + '",\s*(false|true)\)') -and $matches[1] -ne $FirefoxSafePrefs[$_] })
                if ($bad) { "$($p.FullName): $($bad -join ', ')" } } }
        Fix    = { Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
            # user.js is re-applied on every start, so a planted one would undo prefs.js: fix both.
            foreach ($p in Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue) { Set-FirefoxPrefs $p.FullName; Ok "Firefox safe settings written to $($p.FullName)" } }
    }
    EventLogs = @{
        Label  = 'Event logs smaller than recommended (Application/System 32 MB, Security 192 MB)'
        Detect = { foreach ($n in $EventLogMinKB.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
                if ($l -and $l.MaximumSizeInBytes / 1KB -lt $EventLogMinKB[$n]) { "$n max $([int]($l.MaximumSizeInBytes / 1KB)) KB" } } }
        Fix    = { foreach ($n in $EventLogMinKB.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
                if ($l -and $l.MaximumSizeInBytes / 1KB -lt $EventLogMinKB[$n]) { wevtutil sl $n /ms:$($EventLogMinKB[$n] * 1KB) | Out-Null; Ok "Event log $n max size $($EventLogMinKB[$n]) KB" } } }
    }
    LegalNotice = @{
        Label  = 'No logon legal notice (fix sets LegalNoticeText from the config, or a standard one)'
        Detect = { $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
                   if (-not "$($p.legalnoticetext)".Trim()) { 'legal notice text is empty' } }
        Fix    = { $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            $txt = if ($Cfg.LegalNoticeText) { $Cfg.LegalNoticeText } else { 'Authorized users only. Activity on this system is monitored and logged.' }
            Set-ItemProperty $k legalnoticecaption 'Notice'; Set-ItemProperty $k legalnoticetext $txt; Ok 'Logon legal notice set' }
    }
    StoreGames = @{
        Label  = 'Store (AppX) games installed for any user'
        Detect = { Get-ExtraStoreGames | ForEach-Object { "$($_.Name) $($_.Version)" } }
        Fix    = { foreach ($a in Get-ExtraStoreGames) {
                Remove-AppxPackage -Package $a.PackageFullName -AllUsers -ErrorAction SilentlyContinue
                Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $a.Name } | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null
                Ok "Removed Store app $($a.Name)" } }
    }
    DcAdmins = @{
        Label  = 'Domain controller: members of Domain / Enterprise / Schema Admins (fix removes anyone not in the README Admins)'
        Detect = { if (Get-Command Get-ADGroupMember -ErrorAction SilentlyContinue) { foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins') {
                $m = @(Get-ADGroupMember $g -ErrorAction SilentlyContinue | ForEach-Object { $_.SamAccountName }); if ($m) { "${g}: $($m -join ', ')" } } } }
        Fix    = { foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins') {
                foreach ($m in Get-ADGroupMember $g -ErrorAction SilentlyContinue) {
                    if ($m.SamAccountName -in @($Cfg.Admins) + 'Administrator') { continue }
                    Remove-ADGroupMember $g -Members $m -Confirm:$false -ErrorAction SilentlyContinue; Ok "Removed $($m.SamAccountName) from $g" } } }
    }
    DcUsers = @{
        Label  = 'Domain controller: enabled domain users not in the README (fix DISABLES them, never deletes)'
        Detect = { if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) { Get-ADUser -Filter 'Enabled -eq $true' | Where-Object { $_.SamAccountName -notin @($Cfg.Admins) + @($Cfg.Users) + 'Administrator', 'krbtgt' } | ForEach-Object { $_.SamAccountName } } }
        Fix    = { Get-ADUser -Filter 'Enabled -eq $true' | Where-Object { $_.SamAccountName -notin @($Cfg.Admins) + @($Cfg.Users) + 'Administrator', 'krbtgt' } |
                   ForEach-Object { Disable-ADAccount $_; Ok "Disabled domain user $($_.SamAccountName)" } }
    }
    DnsZones = @{
        Label  = 'DNS zones that allow zone transfers, or AD zones taking non-secure updates'
        Detect = { if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
                Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' -and
                    ("$($_.SecureSecondaries)" -ne 'NoTransfer' -or ($_.IsDsIntegrated -and "$($_.DynamicUpdate)" -ne 'Secure')) } |
                ForEach-Object { "$($_.ZoneName): transfers $($_.SecureSecondaries), updates $($_.DynamicUpdate)" } } }
        Fix    = { Set-DnsHardening }
    }
    ExploitProtection = @{
        Label  = 'Exploit protection switched off system-wide (Windows Security > App & browser control), or DEP not on for all programs'
        Detect = { if (Get-Command Get-ProcessMitigation -ErrorAction SilentlyContinue) { $m = Get-ProcessMitigation -System -ErrorAction SilentlyContinue
                foreach ($c in @(@('DEP', $m.Dep.Enable), @('SEHOP', $m.SEHOP.Enable), @('Bottom-up ASLR', $m.Aslr.BottomUp), @('High-entropy ASLR', $m.Aslr.HighEntropy), @('Control Flow Guard', $m.Cfg.Enable), @('Heap integrity', $m.Heap.TerminateOnError))) { if ("$($c[1])" -eq 'OFF') { "$($c[0]) is OFF" } } }
            $nx = @(bcdedit /enum '{current}' 2>$null | Where-Object { $_ -match '^nx\s+(OptIn|AlwaysOff)' }); if ($nx) { "boot setting: $($nx[0] -replace '\s+', ' ')" } }
        Fix    = { Set-ExploitProtection }
    }
    PolicyFile = @{
        Label  = 'Group Policy files (Registry.pol: local computer and user, and on a domain controller every domain policy) that switch a protection off - they undo registry fixes at every policy refresh'
        Detect = { foreach ($s in $PolFiles.Keys) {
                Get-BadPolEntries 'Defender', 'Update', 'Security' $PolFiles[$s] | ForEach-Object {
                    "${s}: $($_.Key)\$($_.Name) = $(if ($_.Type -eq 4 -and $_.Data.Length -ge 4) { [BitConverter]::ToInt32($_.Data, 0) } else { [Text.Encoding]::Unicode.GetString($_.Data).TrimEnd([char]0) })" } } }
        Fix    = { foreach ($s in $PolFiles.Keys) { [void](Remove-BadPolEntries 'Defender', 'Update', 'Security' $PolFiles[$s]) } }
    }
    LsaPackages = @{
        Label  = 'LSA packages that are not Microsoft files (a rogue Notification Package sees every new password in plain text)'
        Detect = { Get-ExtraLsaPackages | ForEach-Object { "$($_.Kind): $($_.Name)  ($($_.File): $($_.Why))" } }
        Fix    = { $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
            foreach ($x in Get-ExtraLsaPackages) {
                $key = if ($x.Osc) { "$lsa\OSConfig" } else { $lsa }
                $left = @(@((Get-ItemProperty $key -ErrorAction SilentlyContinue).($x.Value)) | Where-Object { $_ -and "$_".Trim('"').Trim() -ne $x.Name })
                Set-ItemProperty $key $x.Value -Value ([string[]]$left) -Type MultiString
                if (Test-Path -LiteralPath $x.File) { Move-ToQuarantine $x.File }
                Ok "Removed LSA $($x.Kind) $($x.Name) (takes effect after a restart)" } }
    }
    ChromeSettings = @{
        Label  = 'Chrome profiles with ad / privacy / safety settings left on or unsafe (fix writes them into each profile and as policy)'
        Detect = { foreach ($f in Get-ChildItem 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Preferences' -Force -ErrorAction SilentlyContinue) {
                $bad = @(Get-ExtraChromeUnsafe $f.FullName); if ($bad) { "$($f.FullName): $($bad -join ', ')" } } }
        Fix    = { Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
            foreach ($f in Get-ChildItem 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Preferences' -Force -ErrorAction SilentlyContinue) {
                if (Set-ChromePrefs $f.FullName) { Ok "Chrome settings written to $($f.FullName)" } else { Warn "Chrome settings NOT written to $($f.FullName) - set them in chrome://settings by hand" } }
            foreach ($k in $ChromeSafePolicy.Keys) { Set-Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' $k $ChromeSafePolicy[$k] "Chrome policy: $k = $($ChromeSafePolicy[$k])" } }
    }
    PowerSettings = @{
        Label  = 'No password when the computer wakes, or Automatic Maintenance (scheduled scans and updates) disabled'
        Detect = { if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' -ErrorAction SilentlyContinue).MaintenanceDisabled -eq 1) { 'Automatic Maintenance is disabled' }
            $q = "$(powercfg /q SCHEME_CURRENT SUB_NONE CONSOLELOCK 2>$null)"; if ($q -match 'Current AC Power Setting Index:\s*0x0+\b') { 'no password is asked when the computer wakes' } }
        Fix    = { Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance' -Name MaintenanceDisabled -ErrorAction SilentlyContinue
            # powercfg refuses while a policy value exists for the setting: set the plan first, the policy after.
            Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51' -Recurse -Force -ErrorAction SilentlyContinue
            powercfg /setacvalueindex SCHEME_CURRENT SUB_NONE CONSOLELOCK 1 | Out-Null; powercfg /setdcvalueindex SCHEME_CURRENT SUB_NONE CONSOLELOCK 1 | Out-Null; powercfg /setactive SCHEME_CURRENT | Out-Null
            Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51' ACSettingIndex 1 'Password required on wake (plugged in)'
            Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51' DCSettingIndex 1 'Password required on wake (battery)'
            Ok 'Automatic Maintenance enabled; password required on wake' }
    }
    DcDirectory = @{
        Label  = 'Domain controller: directory settings an attacker uses (anyone may join computers, anonymous LDAP, Everyone in Pre-Windows 2000 access, users trusted for delegation, users who may copy every password hash with DCSync)'
        Detect = { if (Get-Command Get-ADDomain -ErrorAction SilentlyContinue) { $d = Get-ADDomain; $dn = $d.DistinguishedName
                $q = (Get-ADObject $dn -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'; if ($q -gt 0) { "any user may join $q computers to the domain (ms-DS-MachineAccountQuota)" }
                $h = "$((Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,$((Get-ADRootDSE).rootDomainNamingContext)" -Properties dsHeuristics).dsHeuristics)"
                if ($h.Length -ge 7 -and $h[6] -eq '2') { "anonymous LDAP access is allowed (dsHeuristics = $h)" }
                foreach ($m in @((Get-ADGroup 'S-1-5-32-554' -Properties member).member)) { if ($m -match 'CN=S-1-1-0,|CN=S-1-5-7,') { "Pre-Windows 2000 Compatible Access contains $(if ($m -match 'S-1-1-0') { 'Everyone' } else { 'Anonymous Logon' })" } }
                Get-ADUser -Filter 'TrustedForDelegation -eq $true -or TrustedToAuthForDelegation -eq $true' | ForEach-Object { "user trusted for delegation: $($_.SamAccountName)" }
                Get-ADUser -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties 'msDS-AllowedToDelegateTo' | Where-Object { -not ($_.TrustedForDelegation -or $_.TrustedToAuthForDelegation) } |
                    ForEach-Object { "user may act on behalf of others (constrained delegation): $($_.SamAccountName) -> $($_.'msDS-AllowedToDelegateTo' -join ', ')" }
                Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' | ForEach-Object { "resource-based delegation set on $($_.Name) (others may act on behalf of users towards it)" }
                Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | ForEach-Object { "Kerberos pre-authentication not required (AS-REP roastable): $($_.SamAccountName)" }
                Get-ExtraCertMappedUsers | ForEach-Object { "explicit certificate mapping (a certificate can sign in as this user): $($_.SamAccountName) = $($_.altSecurityIdentities -join ' | ')" }
                Get-ExtraOwnLogonScripts | ForEach-Object { "user runs a logon script of its own: $($_.User.SamAccountName) -> $($_.Script) ($($_.Why))" }
                Get-ExtraRoastableUsers | ForEach-Object { "user with a service principal name (Kerberoastable): $($_.SamAccountName) = $($_.ServicePrincipalName -join ', ')" }
                Get-ExtraAdminSdHolderAces | ForEach-Object { "AdminSDHolder grants $($_.Rights) to user $($_.Who) (copied to every protected admin account and group)" }
                Get-ExtraReplicationAces | Group-Object Who | ForEach-Object { "user $($_.Name) may copy every password hash from the domain (DCSync): $(($_.Group | ForEach-Object Right | Sort-Object -Unique) -join ', ') on $dn" } } }
        Fix    = { $dn = (Get-ADDomain).DistinguishedName
            try { Set-ADObject $dn -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop; Ok 'Only administrators can join computers to the domain (quota 0)' } catch { Warn "Machine account quota: $($_.Exception.Message)" }
            $ds = "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,$((Get-ADRootDSE).rootDomainNamingContext)"
            if ("$((Get-ADObject $ds -Properties dsHeuristics).dsHeuristics)") { $r = @(Invoke-AsSystem "Set-ADObject '$ds' -Clear dsHeuristics; 'ok'"); if ($r -contains 'ok') { Ok 'Anonymous LDAP access off (dsHeuristics cleared)' } else { Warn "dsHeuristics: $($r -join ' ')" } }
            $g = Get-ADGroup 'S-1-5-32-554' -Properties member
            foreach ($m in @($g.member | Where-Object { $_ -match 'CN=S-1-1-0,|CN=S-1-5-7,' })) { $r = @(Invoke-AsSystem "Set-ADGroup 'S-1-5-32-554' -Remove @{ member = '$m' }; 'ok'"); if ($r -contains 'ok') { Ok "Removed $(($m -split ',')[0]) from Pre-Windows 2000 Compatible Access" } else { Warn "Pre-Windows 2000 group: $($r -join ' ')" } }
            Get-ADUser -Filter 'TrustedForDelegation -eq $true -or TrustedToAuthForDelegation -eq $true' -Properties 'msDS-AllowedToDelegateTo' | ForEach-Object {
                Set-ADAccountControl $_ -TrustedForDelegation $false -TrustedToAuthForDelegation $false
                if ($_.'msDS-AllowedToDelegateTo') { Set-ADUser $_ -Clear 'msDS-AllowedToDelegateTo' }
                Ok "Delegation removed from $($_.SamAccountName)" }
            Get-ADUser -LDAPFilter '(msDS-AllowedToDelegateTo=*)' | ForEach-Object { Set-ADUser $_ -Clear 'msDS-AllowedToDelegateTo'; Ok "Constrained delegation removed from $($_.SamAccountName)" }
            Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' | ForEach-Object { Set-ADObject $_ -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'; Ok "Resource-based delegation removed from $($_.Name)" }
            Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | ForEach-Object { Set-ADAccountControl $_ -DoesNotRequirePreAuth $false; Ok "Kerberos pre-authentication required for $($_.SamAccountName)" }
            foreach ($u in Get-ExtraCertMappedUsers) { Set-ADUser $u -Clear altSecurityIdentities; Ok "Certificate mapping removed from $($u.SamAccountName) ($($u.altSecurityIdentities -join ' | '))" }
            foreach ($x in Get-ExtraOwnLogonScripts) { if (-not $x.Remove) { Warn "Logon script $($x.Script) of $($x.User.SamAccountName) left in place ($($x.Why)): check it against the README"; continue }
                Set-ADUser $x.User -Clear scriptPath; Ok ("Logon script $($x.Script) removed from $($x.User.SamAccountName) ($($x.Why))" + $(if ($x.Gone) { '' } else { '; the file in NETLOGON is left for you to check' })) }
            foreach ($u in Get-ExtraRoastableUsers) {
                Set-ADUser $u -ServicePrincipalNames @{ Remove = @($u.ServicePrincipalName) }; Ok "Removed service principal names from user $($u.SamAccountName) ($($u.ServicePrincipalName -join ', '))" }
            $rep = @(Get-ExtraReplicationAces)
            if ($rep) {
                $acl = Get-Acl "AD:\$dn"
                foreach ($r in $rep) { [void]$acl.RemoveAccessRule($r.Ace) }
                Set-Acl "AD:\$dn" $acl; Ok "Removed directory replication (DCSync) rights from $(@($rep | ForEach-Object Who | Sort-Object -Unique) -join ', ')" }
            $bad = @(Get-ExtraAdminSdHolderAces)
            if ($bad) {
                # Remove the user's entries from AdminSDHolder and from every protected object SDProp already copied them to.
                $dn = (Get-ADDomain).DistinguishedName
                $targets = @("CN=AdminSDHolder,CN=System,$dn") + @(Get-ADObject -LDAPFilter '(adminCount=1)' | ForEach-Object { $_.DistinguishedName })
                foreach ($t in $targets) {
                    $acl = Get-Acl "AD:\$t"; $hit = $false
                    foreach ($a in @($acl.Access | Where-Object { "$($_.IdentityReference)" -in @($bad | ForEach-Object { $_.Who }) -and -not $_.IsInherited })) { [void]$acl.RemoveAccessRule($a); $hit = $true }
                    if ($hit) { Set-Acl "AD:\$t" $acl; Ok "Removed $(@($bad | ForEach-Object { $_.Who }) -join ', ') from the permissions of $t" }
                } } }
    }
    DefaultProfile = @{
        Label  = 'Default user profile (C:\Users\Default\NTUSER.DAT, copied into every new account) and the logon screen''s profile (HKEY_USERS\.DEFAULT, runs as SYSTEM): Run entries, screen savers or weakened settings'
        Detect = { Invoke-ExtraProfileHives { param($what, $r) Get-ExtraDefaultProfile $r | ForEach-Object { "${what}: $($_.Key)\$($_.Name) = $($_.Value)" } } }
        Fix    = { Invoke-ExtraProfileHives { param($what, $r) foreach ($b in @(Get-ExtraDefaultProfile $r)) {
                    $ty = @{}; if ($b.Type) { $ty.Type = $b.Type }   # without a type the planted value's own type stays
                    if ($null -ne $b.Safe) { Set-ItemProperty "$r\$($b.Key)" -Name $b.Name -Value $b.Safe @ty } else { Remove-ItemProperty "$r\$($b.Key)" -Name $b.Name -ErrorAction SilentlyContinue }
                    if ($b.Kind -eq 'run') { $f = Get-ExtraCommandFile $b.Value; if ($f -and $f -notmatch '(?i)^C:\\(Windows|Program Files)' -and (Test-Path -LiteralPath $f)) { Move-ToQuarantine $f } }
                    Ok "${what}: removed $($b.Key)\$($b.Name) ($($b.Value))" } } }
    }
    NetProviders = @{
        Label  = 'Network providers that are not Windows'' own (NetworkProvider\Order: every password typed at sign-in is handed to them)'
        Detect = { Get-ExtraNetProviders | ForEach-Object { "$($_.Name)$(if ($_.Dll) { " -> $($_.Dll)" })" } }
        Fix    = { $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
            $bad = @(Get-ExtraNetProviders | ForEach-Object Name); if (-not $bad) { return }
            $o = @("$((Get-ItemProperty $k -Name ProviderOrder).ProviderOrder)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notin $bad })
            Set-ItemProperty $k -Name ProviderOrder -Value ($o -join ',') -Type String
            foreach ($n in $bad) { Ok "Removed network provider $n from the provider order (it was handed every sign-in password)"
                $rk = "HKLM:\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider"
                $dll = [Environment]::ExpandEnvironmentVariables("$((Get-ItemProperty $rk -Name ProviderPath -ErrorAction SilentlyContinue).ProviderPath)")
                if (Test-Path -LiteralPath $rk) { Remove-Item -LiteralPath $rk -Recurse -Force; Ok "Removed the NetworkProvider registration of $n" }
                if ($dll -and (Test-Path -LiteralPath $dll) -and $dll -notmatch '(?i)\\Windows\\') { Move-ToQuarantine $dll } } }
    }
    GpScripts = @{
        Label  = 'Local Group Policy startup, shutdown, logon and logoff scripts (scripts.ini / psscripts.ini; Windows sets none)'
        Detect = { Get-ExtraGpScripts | ForEach-Object { "$($_.Scope) $($_.Kind): $($_.Command)   ($($_.File))" } }
        Fix    = { foreach ($f in @(Get-ExtraGpScripts | ForEach-Object File | Select-Object -Unique)) { Move-ToQuarantine $f; Ok "Removed local Group Policy script list $f" }
            foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Scripts') {
                foreach ($s in 'Startup', 'Shutdown') { if (Test-Path -LiteralPath "$k\$s") { Get-ChildItem -LiteralPath "$k\$s" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue } } }
            gpupdate /target:computer /force | Out-Null }
    }
    AccessibilityAT = @{
        Label  = 'Accessibility tools registered under Accessibility\ATs that are not Windows'' own or start a program outside the Windows folder (they run on the sign-in screen)'
        Detect = { Get-ExtraAccessibilityATs | ForEach-Object { "$($_.Name) -> $($_.Exe)" }
            $bad = @(Get-ExtraAccessibilityATs | ForEach-Object Name)
            Get-ExtraAtConfiguration | ForEach-Object { $on = @($_.Names | Where-Object { $_ -in $bad }); if ($on) { "  set to start in $($_.Key): $($on -join ', ')" } } }
        Fix    = { $bad = @(Get-ExtraAccessibilityATs)
            foreach ($c in @(Get-ExtraAtConfiguration)) { $keep = @($c.Names | Where-Object { $_ -notin $bad.Name })
                if ($keep.Count -ne $c.Names.Count) { Set-ItemProperty -LiteralPath $c.Key -Name Configuration -Value ($keep -join ',') -Type String; Ok "Accessibility Configuration in $($c.Key): removed $(@($c.Names | Where-Object { $_ -in $bad.Name }) -join ', ')" } }
            # Windows PowerShell 5.1 can report "subkey does not exist" while removing a key tree it does remove: check the result instead.
            foreach ($a in $bad) { Remove-Item -LiteralPath $a.Path -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $a.Path) { Warn "Could not remove accessibility tool registration $($a.Name)" } else { Ok "Removed accessibility tool registration $($a.Name) ($($a.Exe))" }
                $f = [Environment]::ExpandEnvironmentVariables(("$($a.Exe)" -replace '^"([^"]+)".*$', '$1'))
                if ($f -and (Test-Path -LiteralPath $f) -and $f -notmatch '(?i)\\Windows\\') {
                    if (Test-ExtraKeepAtProgram $f (Get-FileTrust $f)) { Ok "Kept $f (signed program under Program Files, such as a real screen reader): only its registration was removed" } else { Move-ToQuarantine $f } } } }
    }
    ComTasks = @{
        Label  = 'Scheduled tasks (hidden ones too) whose action runs a COM handler DLL from outside Windows / Program Files'
        Detect = { Get-ExtraComTasks | ForEach-Object { "$($_.Path)$(if ($_.Hidden) { ' [hidden]' }) -> COM class $($_.ClassId) -> $($_.Dll)" } }
        Fix    = { $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
            foreach ($c in @(Get-ExtraComTasks)) {
                try { $svc.GetFolder($c.Folder).DeleteTask($c.Name, 0) } catch { Invoke-ExtraAsSystem "schtasks.exe /delete /tn `"$($c.Path)`" /f" | Out-Null }
                if (@(Get-ExtraComTasks | Where-Object { $_.Path -eq $c.Path })) { Warn "Could not remove scheduled task $($c.Path) - delete it in Task Scheduler (View > Show Hidden Tasks)"; continue }
                Ok "Removed scheduled task $($c.Path) (COM handler $($c.ClassId) -> $($c.Dll))"
                if (-not @(Get-ExtraComTasks | Where-Object { $_.ClassId -eq $c.ClassId })) {   # no other task uses the class
                    foreach ($k in "HKLM:\SOFTWARE\Classes\CLSID\$($c.ClassId)", "HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID\$($c.ClassId)") { if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force } }
                    if (Test-Path -LiteralPath $c.Dll) { Move-ToQuarantine $c.Dll }
                } } }
    }
    MozillaPrefs = @{
        Label  = 'Firefox / Thunderbird preference files that weaken a security setting (mozilla.cfg and defaults\pref in the program folder, Thunderbird profiles)'
        Detect = { Get-ExtraMozillaPrefs | ForEach-Object { "$($_.File) line $($_.Line): $($_.Key) = $($_.Value)" } }
        Fix    = { Get-Process firefox, thunderbird -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
            foreach ($g in @(Get-ExtraMozillaPrefs | Group-Object File)) {
                $p = $g.Name; $t = [IO.File]::ReadAllText($p); $nl = if ($t -match "`r`n") { "`r`n" } else { "`n" }; $ls = $t -split "`r?`n"
                foreach ($b in $g.Group) {
                    $want = $MozillaSafePrefs[$b.Key] -replace '^>=', ''
                    $ls[$b.Line - 1] = $ls[$b.Line - 1] -replace $MozPrefLine, ('${1}' + $want + '${4}')
                    Ok "$p : $($b.Key) = $want (was $($b.Value))"
                }
                if (-not (Test-Path -LiteralPath "$p.cp-backup")) { Copy-Item -LiteralPath $p "$p.cp-backup" -Force }
                [IO.File]::WriteAllText($p, ($ls -join $nl), (New-Object Text.UTF8Encoding($false)))
            } }
    }
    LibreOfficeMacros = @{
        Label  = 'LibreOffice macro security below High for a user (Tools > Options > Security > Macro Security)'
        Detect = { Get-ExtraLibreOfficeMacros | ForEach-Object { "$($_.File): MacroSecurityLevel = $($_.Level) ($(@('Low', 'Medium')[$_.Level]))" } }
        Fix    = { Get-Process soffice, soffice.bin -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
            foreach ($f in @(Get-ExtraLibreOfficeMacros | ForEach-Object File | Sort-Object -Unique)) {
                $t = [regex]::Replace([IO.File]::ReadAllText($f), $LoMacroItem, { param($m) if ([int]$m.Groups[2].Value -lt 2) { $m.Groups[1].Value + '3' + $m.Groups[3].Value } else { $m.Value } })
                [IO.File]::WriteAllText($f, $t, (New-Object Text.UTF8Encoding($false))); Ok "LibreOffice macro security set to Very high in $f" } }
    }
    AdProfilePath = @{
        Label  = 'A domain account whose roaming profile or home folder is a share on another computer (an IP address or a server outside this domain): every sign-in connects there'
        Detect = { if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
                Get-ADUser -Filter * -Properties profilePath, homeDirectory | ForEach-Object { $u = $_
                    foreach ($a in 'profilePath', 'homeDirectory') { if (Test-ExtraForeignUncPath "$($u.$a)") { "$($u.SamAccountName) ${a}: $($u.$a)" } } } } }
        Fix    = { Get-ADUser -Filter * -Properties profilePath, homeDirectory | ForEach-Object { $u = $_
                foreach ($a in 'profilePath', 'homeDirectory') { $t = "$($u.$a)"; if (-not (Test-ExtraForeignUncPath $t)) { continue }
                    if ($a -eq 'homeDirectory') { Set-ADUser $u -Clear homeDirectory, homeDrive } else { Set-ADUser $u -Clear profilePath }
                    Ok "Cleared $a of $($u.SamAccountName) (a share on another computer). Old value, to put back if needed: '$t'" } } }
    }
    AdDescription = @{
        Label  = 'A domain account description, Notes (info) or comment that contains a password (any domain user can read them)'
        Detect = { if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
                Get-ADUser -Filter * -Properties Description, info, comment | ForEach-Object { $u = $_
                    foreach ($a in 'Description', 'info', 'comment') { if ("$($u.$a)" -match $AdPwRx) { "$($u.SamAccountName) ${a}: $($u.$a)" } } } } }
        Fix    = { Get-ADUser -Filter * -Properties Description, info, comment | ForEach-Object { $u = $_
                foreach ($a in 'Description', 'info', 'comment') { $t = "$($u.$a)"; if ($t -notmatch $AdPwRx) { continue }
                    if (-not (Test-AdTextPassword $t)) { Warn "$($u.SamAccountName) ${a} may hold a password, left as it is: '$t'"; continue }
                    Set-ADUser $u -Clear $a; Ok "Cleared $a of $($u.SamAccountName) (it contained a password): change that password too. Old text, to put back if needed: '$t'" } } }
    }
    TimeProvider = @{
        Label  = 'A Windows Time provider DLL that is not the Windows time DLL'
        Detect = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' -ErrorAction SilentlyContinue | ForEach-Object {
                $d = (Get-ItemProperty $_.PSPath -Name DllName -ErrorAction SilentlyContinue).DllName
                if ($d -and $d -notmatch '(?i)\\(w32time|vmictimeprovider)\.dll$') { "$($_.PSChildName) -> $d" } } }
        Fix    = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' -ErrorAction SilentlyContinue | ForEach-Object {
                $d = (Get-ItemProperty $_.PSPath -Name DllName -ErrorAction SilentlyContinue).DllName
                if ($d -and $d -notmatch '(?i)\\(w32time|vmictimeprovider)\.dll$') { Remove-Item $_.PSPath -Recurse -Force; Ok "Removed time provider $($_.PSChildName) ($d)" } } }
    }
    DsrmLogon = @{
        Label  = 'The Directory Services Restore Mode administrator can sign in over the network'
        Detect = { $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name DsrmAdminLogonBehavior -ErrorAction SilentlyContinue).DsrmAdminLogonBehavior; if ($v -ge 2) { "DsrmAdminLogonBehavior = $v" } }
        Fix    = { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name DsrmAdminLogonBehavior -Value 0 -Type DWord; Ok 'DSRM network logon turned off' }
    }
    DnsBlockList = @{
        Label  = 'The DNS global query block list is off'
        Detect = { $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' -Name EnableGlobalQueryBlockList -ErrorAction SilentlyContinue).EnableGlobalQueryBlockList; if ($null -ne $v -and $v -eq 0) { 'EnableGlobalQueryBlockList = 0' } }
        Fix    = { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' -Name EnableGlobalQueryBlockList -Value 1 -Type DWord; Ok 'DNS global query block list on' }
    }
    ServiceFailure = @{
        Label  = 'A service runs a command when it fails'
        Detect = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
                $c = (Get-ItemProperty $_.PSPath -Name FailureCommand -ErrorAction SilentlyContinue).FailureCommand
                if (Test-ExtraOddFailureCommand $c) { "$($_.PSChildName): $c" } } }
        Fix    = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
                $c = (Get-ItemProperty $_.PSPath -Name FailureCommand -ErrorAction SilentlyContinue).FailureCommand
                if (Test-ExtraOddFailureCommand $c) { Remove-ItemProperty $_.PSPath -Name FailureCommand -Force; Ok "Removed the failure command of service $($_.PSChildName)" } } }
    }
    PrintMonitor = @{
        Label  = 'A print monitor whose driver is not a Windows print monitor'
        Detect = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue | ForEach-Object {
                $d = (Get-ItemProperty $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver
                if ($d -and $d -notmatch '(?i)^(localspl|tcpmon|usbmon|WSDMon|APMon|FXSMON|AppMon|msonpmon|pjlmon|winprint|fxsmon)\.dll$') { "$($_.PSChildName) -> $d" } } }
        Fix    = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue | ForEach-Object {
                $d = (Get-ItemProperty $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver
                if ($d -and $d -notmatch '(?i)^(localspl|tcpmon|usbmon|WSDMon|APMon|FXSMON|AppMon|msonpmon|pjlmon|winprint|fxsmon)\.dll$') { Remove-Item $_.PSPath -Recurse -Force; Ok "Removed print monitor $($_.PSChildName) ($d)" } } }
    }
    CmdAutoRun = @{
        Label  = 'Command Prompt runs a script before every command (AutoRun)'
        Detect = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor') {
                $v = (Get-ItemProperty $k -Name AutoRun -ErrorAction SilentlyContinue).AutoRun; if ($v) { "$k = $v" } } }
        Fix    = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor') {
                if ((Get-ItemProperty $k -Name AutoRun -ErrorAction SilentlyContinue).AutoRun) { Remove-ItemProperty $k -Name AutoRun -Force; Ok "Removed Command Processor AutoRun at $k" } } }
    }
    ActiveSetup = @{
        Label  = 'Active Setup runs a program from outside Windows for every user who signs in'
        Detect = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue | ForEach-Object {
                $s = (Get-ItemProperty $_.PSPath -Name StubPath -ErrorAction SilentlyContinue).StubPath
                # A built-in stub is a token with no path (U, /UserInstall). Only a path outside Windows is a plant.
                if ($s -and $s -match '(?i)([A-Za-z]:\\|\\\\)' -and $s -notmatch '(?i)^"?C:\\(Windows|Program Files)') { "$($_.PSChildName) -> $s" } } }
        Fix    = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components' -ErrorAction SilentlyContinue | ForEach-Object {
                $s = (Get-ItemProperty $_.PSPath -Name StubPath -ErrorAction SilentlyContinue).StubPath
                if ($s -and $s -match '(?i)([A-Za-z]:\\|\\\\)' -and $s -notmatch '(?i)^"?C:\\(Windows|Program Files)') { Remove-Item $_.PSPath -Recurse -Force; Ok "Removed Active Setup $($_.PSChildName)" } } }
    }
    RogueWsus = @{
        Label  = 'Windows Update is pointed at a configured update server'
        Detect = { $s = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name WUServer -ErrorAction SilentlyContinue).WUServer
            $u = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name UseWUServer -ErrorAction SilentlyContinue).UseWUServer
            if ($s) { "WUServer = $s" }; if ($u -eq 1) { 'UseWUServer = 1' } }
        Fix    = { Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name WUServer -ErrorAction SilentlyContinue
            if (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU') { Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name UseWUServer -Value 0 -Type DWord }
            Ok 'Windows Update no longer uses a configured update server' }
    }
    GppHistory = @{
        Label  = 'A cached Group Policy preference still holds an encrypted password (cpassword)'
        Detect = { Get-ChildItem 'C:\Windows\SYSVOL','C:\ProgramData\Microsoft\Group Policy\History' -Recurse -Filter *.xml -Force -ErrorAction SilentlyContinue | Where-Object { Select-String -LiteralPath $_.FullName -Pattern 'cpassword="' -Quiet } | ForEach-Object { $_.FullName } }
        Fix    = { Get-ChildItem 'C:\Windows\SYSVOL','C:\ProgramData\Microsoft\Group Policy\History' -Recurse -Filter *.xml -Force -ErrorAction SilentlyContinue | Where-Object { Select-String -LiteralPath $_.FullName -Pattern 'cpassword="' -Quiet } | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force; Ok "Removed Group Policy preference $($_.FullName)" } }
    }
    AdminSshKey = @{
        Label  = 'An SSH key in the administrators authorized-keys file is not a local account'
        Detect = { $p = 'C:\ProgramData\ssh\administrators_authorized_keys'; if (Test-Path -LiteralPath $p) {
                $names = @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object Name)
                Get-Content -LiteralPath $p | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } | ForEach-Object {
                    $who = ($_ -split '\s+')[-1]; $name = ($who -split '@')[0]
                    if ($names -notcontains $name) { $_ } } } }
        Fix    = { $p = 'C:\ProgramData\ssh\administrators_authorized_keys'; $names = @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object Name)
            $keep = @(Get-Content -LiteralPath $p | Where-Object { $who = ($_ -split '\s+')[-1]; $name = ($who -split '@')[0]; $_ -match '^\s*#' -or $names -contains $name })
            if ($keep) { Set-Content -LiteralPath $p -Value $keep -Encoding ascii } else { Remove-Item -LiteralPath $p -Force }
            Ok 'Removed SSH keys for accounts that are not local users' }
    }
    PsPolicy = @{
        Label  = 'Group Policy sets the PowerShell execution policy to Bypass or Unrestricted'
        Detect = { $v = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell' -Name ExecutionPolicy -ErrorAction SilentlyContinue).ExecutionPolicy; if ($v -match '(?i)^(Bypass|Unrestricted)$') { "ExecutionPolicy = $v" } }
        Fix    = { Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell' -Name ExecutionPolicy -Value RemoteSigned -Type String; Ok 'PowerShell execution policy set to RemoteSigned' }
    }
    AeDebug = @{
        Label  = 'AeDebug Debugger is not a Windows post-mortem debugger (vsjitdebugger, drwtsn32 or WerFault)'
        Detect = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug') {
                $d = (Get-ItemProperty $k -Name Debugger -ErrorAction SilentlyContinue).Debugger
                if ($d -and "$d" -notmatch '(?i)(vsjitdebugger|drwtsn32|WerFault)\.exe') { "$k = $d" } } }
        Fix    = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug') {
                $d = (Get-ItemProperty $k -Name Debugger -ErrorAction SilentlyContinue).Debugger
                if ($d -and "$d" -notmatch '(?i)(vsjitdebugger|drwtsn32|WerFault)\.exe') { Remove-ItemProperty $k -Name Debugger -Force; Set-ItemProperty $k -Name Auto -Value '0' -Type String -ErrorAction SilentlyContinue; Ok "Removed AeDebug Debugger at $k" } } }
    }
    PrintProcessors = @{
        Label  = 'A print processor whose driver is not winprint.dll'
        Detect = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments' -ErrorAction SilentlyContinue | ForEach-Object {
                Get-ChildItem (Join-Path $_.PSPath 'Print Processors') -ErrorAction SilentlyContinue | ForEach-Object {
                    $d = (Get-ItemProperty $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver
                    if ($d -and "$d" -notmatch '(?i)^winprint\.dll$') { "$($_.PSChildName) -> $d" } } } }
        Fix    = { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments' -ErrorAction SilentlyContinue | ForEach-Object {
                Get-ChildItem (Join-Path $_.PSPath 'Print Processors') -ErrorAction SilentlyContinue | ForEach-Object {
                    $d = (Get-ItemProperty $_.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver
                    if ($d -and "$d" -notmatch '(?i)^winprint\.dll$') { Remove-Item $_.PSPath -Recurse -Force; Ok "Removed print processor $($_.PSChildName) ($d)" } } } }
    }
    TermServiceDll = @{
        Label  = 'The Remote Desktop service loads a DLL other than Windows'' own termsrv.dll (RDP Wrapper and similar: hidden or extra sessions)'
        Detect = { Get-ExtraTermServiceDll }
        Fix    = { foreach ($x in @(Get-ExtraTermServiceDll)) { Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters' -Name ServiceDll -Value '%SystemRoot%\System32\termsrv.dll' -Type ExpandString; Ok "Remote Desktop service loads termsrv.dll again (was: $x); takes effect after a restart" } }
    }
    BootExecute = @{
        Label  = 'BootExecute / SetupExecute start something other than the disk check before Windows loads'
        Detect = { Get-ExtraBootExecute | ForEach-Object { "$($_.Name) = $($_.Value)" } }
        Fix    = { $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
            foreach ($x in @(Get-ExtraBootExecute)) {
                if ($x.Name -eq 'BootExecute') { Set-ItemProperty $k -Name BootExecute -Value ([string[]]@('autocheck autochk *')) -Type MultiString } else { Remove-ItemProperty $k -Name $x.Name -Force }
                Ok "$($x.Name) back to the Windows default (was: $($x.Value))" } }
    }
    Shims = @{
        Label  = 'Application compatibility databases installed by hand (a shim can load a DLL into a program or redirect it; Windows installs none here)'
        Detect = { Get-ExtraShims | ForEach-Object { "$($_.Exe) -> $($_.File)" } }
        Fix    = { foreach ($x in @(Get-ExtraShims)) {
                # First, because the registry entry names the file. Only from Windows' own folders for such databases: the path
                # in the registry could name anything.
                if ($x.File -match '(?i)^[a-z]:\\Windows\\AppPatch\\(CustomSDB|Custom(\\Custom64)?)\\[^\\]+\.sdb$' -and (Test-Path -LiteralPath $x.File)) { Move-ToQuarantine $x.File }
                elseif ($x.File) { Warn "Left in place, it is not in Windows' folder for shim databases: $($x.File)" }
                Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force -ErrorAction SilentlyContinue   # only this one: the program may have a stock entry too
                if ($x.Sdb) { Remove-Item -LiteralPath $x.Sdb -Recurse -Force -ErrorAction SilentlyContinue }
                Ok "Removed the shim database for $($x.Exe) ($($x.File))" } }
    }
    OpenCommand = @{
        Label  = 'The command that opens programs, scripts or consoles is replaced (exefile, batfile, mscfile, ms-settings ...: runs something else first, or skips UAC)'
        Detect = { Get-ExtraOpenCommands | ForEach-Object { "$($_.Key) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraOpenCommands)) {
                if ($x.Default) { Set-ItemProperty -LiteralPath $x.Key -Name '(default)' -Value $x.Default; Ok "$($x.Class) opens the Windows way again (was: $($x.Value))" }
                else { Remove-Item -LiteralPath $x.Key -Recurse -Force; Ok "Removed the per-user open command for $($x.Class) ($($x.Value))" } } }
    }
    StartupFolder = @{
        Label  = 'The Startup folder of a user or of all users points somewhere else (programs there start at every sign-in, unseen)'
        Detect = { Get-ExtraStartupFolders | ForEach-Object { "$($_.Key)\$($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraStartupFolders)) { Set-ItemProperty -LiteralPath $x.Key -Name $x.Name -Value $x.Default -Type ExpandString; Ok "$($x.Name) folder back to the Windows default (was: $($x.Value))" } }
    }
    OfficeTest = @{
        Label  = 'The "Office test" registry key names a DLL that every Office program loads (Windows and Office never set it)'
        Detect = { Get-ExtraOfficeTest | ForEach-Object { "$($_.Key) = $($_.Dll)" } }
        Fix    = { foreach ($x in @(Get-ExtraOfficeTest)) { if ($x.Dll -and (Test-Path -LiteralPath $x.Dll)) { Move-ToQuarantine $x.Dll }; Remove-Item -LiteralPath $x.Key -Recurse -Force; Ok "Removed $($x.Key)" } }
    }
    AmsiOff = @{
        Label  = 'Script scanning (AMSI) switched off for a user, or an AMSI provider that is not Defender'
        Detect = { Get-ExtraAmsi | ForEach-Object { $_.Text } }
        Fix    = { foreach ($x in @(Get-ExtraAmsi)) { if ($x.Name) { Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force; Ok "Scripts are scanned again ($($x.Key))" } else { Warn "AMSI provider kept (it may be another antivirus): $($x.Text)" } } }
    }
    VerifierDlls = @{
        Label  = 'Image File Execution Options VerifierDlls (a DLL loaded into that program; Windows sets none)'
        Detect = { foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
                Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
                    $v = (Get-ItemProperty $_.PSPath -Name VerifierDlls -ErrorAction SilentlyContinue).VerifierDlls
                    if ($v) { "$($_.PSChildName) -> $v" } } } }
        Fix    = { foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
                Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
                    if ((Get-ItemProperty $_.PSPath -Name VerifierDlls -ErrorAction SilentlyContinue).VerifierDlls) {
                        Remove-ItemProperty $_.PSPath -Name VerifierDlls -Force; Ok "Removed VerifierDlls on $($_.PSChildName)"
                        # GlobalFlag 0x100 (FLG_APPLICATION_VERIFIER) is what makes Windows load the provider DLL
                        $g = (Get-ItemProperty $_.PSPath -Name GlobalFlag -ErrorAction SilentlyContinue).GlobalFlag
                        $gv = if ("$g" -match '^\d+$') { [int64]"$g" } elseif ("$g" -match '^0x([0-9a-fA-F]+)$') { [Convert]::ToInt64($matches[1], 16) } else { 0 }
                        if ($gv -band 0x100) { $f = $gv -band (-bnot 0x100)
                            if ($f) { Set-ItemProperty $_.PSPath GlobalFlag ([int]$f) -Type DWord } else { Remove-ItemProperty $_.PSPath -Name GlobalFlag -ErrorAction SilentlyContinue }
                            Ok "Cleared the Application Verifier flag (GlobalFlag 0x100) on $($_.PSChildName)" } } } } }
    }
}

# Well-known public root CAs and Windows' own roots (anything else in Root is worth a look).
$KnownRootCa = '(?i)Microsoft|DigiCert|VeriSign|Symantec|Thawte|GlobalSign|Entrust|GeoTrust|Comodo|Sectigo|USERTrust|AAA Certificate|Baltimore|' +
    'Starfield|Go Daddy|ISRG|QuoVadis|IdenTrust|Certum|Amazon|Google Trust|AddTrust|Class 3 Public Primary|Copyright \(c\) 1997 Microsoft|' +
    'Hotspot 2\.0|Network Solutions|SwissSign|T-TeleSec|Buypass|Actalis|Certigna|HARICA|SSL\.com|Trustwave|SecureTrust|Security Communication|XRamp|Autoridad|VMware|CFCA|GLOBALTRUST|Chunghwa|Hongkong Post|TWCA|SECOM|emSign|e-Szigno|NetLock|Atos|D-TRUST|TeliaSonera|Telia|OISTE|WISeKey|AffirmTrust|Izenpe|Firmaprofesional|ACCV|Microsec|UCA|GDCA|vTrus|BJCA|TrustCor|Staat der Nederlanden|Government|COMODO'

# Registry roots that hold machine and per-user (loaded hives) software settings.
function Get-ExtraSoftwareRoots {
    'HKLM:\SOFTWARE'
    Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software" }
}
function Get-ExtraForcedExtensions {
    foreach ($r in Get-ExtraSoftwareRoots) {
        $scope = if ($r -like 'HKLM*') { 'machine policy' } else { "user policy $(($r -split '\\')[1])" }
        foreach ($b in @(@('Chrome', 'Policies\Google\Chrome'), @('Edge', 'Policies\Microsoft\Edge'), @('Brave', 'Policies\BraveSoftware\Brave'))) {
            $k = "$r\$($b[1])\ExtensionInstallForcelist"
            $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
                [pscustomobject]@{ Browser = $b[0]; Scope = $scope; Key = $k; Name = $v.Name; Value = "$($v.Value)" } }
        }
    }
}
# VBAWarnings 1 = enable all macros (safe: 2 = disabled with notification); blockcontentexecutionfrominternet 0 = macros
# in internet files allowed (safe: 1). Looked for under every Office version and app, policy and per-user.
function Get-ExtraOfficeMacros {
    foreach ($r in Get-ExtraSoftwareRoots) {
        foreach ($base in "$r\Policies\Microsoft\Office", "$r\Microsoft\Office") {
            foreach ($sec in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+\.\d$' } |
                    ForEach-Object { Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue } | ForEach-Object { "$($_.PSPath)\Security" })) {
                $p = Get-ItemProperty -LiteralPath $sec -ErrorAction SilentlyContinue
                if (-not $p) { continue }
                if ("$($p.VBAWarnings)" -eq '1') { [pscustomobject]@{ Key = $sec; Name = 'VBAWarnings'; Value = 1; Safe = 2 } }
                if ("$($p.blockcontentexecutionfrominternet)" -eq '0') { [pscustomobject]@{ Key = $sec; Name = 'blockcontentexecutionfrominternet'; Value = 0; Safe = 1 } }
            }
        }
    }
}
# Run one command line as LocalSystem through a one-shot scheduled task (for what Windows refuses an admin's batch or
# remote session, such as cancelling another account's BITS job). Returns the command's output.
function Invoke-ExtraAsSystem([string]$Command, [int]$TimeoutSec = 60) {
    $id = 'cp-sys-' + [guid]::NewGuid().ToString('N').Substring(0, 8); $out = Join-Path $env:ProgramData "$id.out"
    try {
        $a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $Command > `"$out`" 2>&1"
        Register-ScheduledTask -TaskName $id -Action $a -User 'SYSTEM' -RunLevel Highest -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $id; $end = (Get-Date).AddSeconds($TimeoutSec)
        do { Start-Sleep -Milliseconds 700; $t = Get-ScheduledTask -TaskName $id -ErrorAction SilentlyContinue } while ($t -and $t.State -eq 'Running' -and (Get-Date) -lt $end)
        if (Test-Path -LiteralPath $out) { Get-Content -LiteralPath $out }
    } catch { "ERROR: $($_.Exception.Message)" }
    finally { Unregister-ScheduledTask -TaskName $id -Confirm:$false -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue }
}
# BITS jobs of every user that carry a notification command line (bitsadmin output is the same on every Windows
# version PowerShell 5.1 runs on; Get-BitsTransfer does not show the command).
function Get-ExtraBitsJobs {
    $cur = $null
    foreach ($l in @(bitsadmin.exe /list /allusers /verbose 2>$null)) {
        if ($l -match '^GUID:\s*(\{[^}]+\})\s+DISPLAY:\s*''?(.*?)''?\s*$') { $cur = @{ Guid = $Matches[1]; Name = $Matches[2]; Owner = ''; Notify = '' } }
        elseif ($cur -and $l -match '\bOWNER:\s*(.+)$') { $cur.Owner = $Matches[1].Trim() }
        elseif ($cur -and $l -match '^NOTIFICATION COMMAND LINE:\s*(.+)$') {
            $cur.Notify = $Matches[1].Trim()
            if ($cur.Notify -and $cur.Notify -ne 'none') { [pscustomobject]$cur }
        }
    }
}
# Service ImagePaths like  C:\Program Files\Some App\svc.exe -k  without quotes (only paths that contain a space).
function Get-ExtraUnquotedServices {
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
        $p = "$((Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ImagePath)".Trim()
        if (-not $p -or $p.StartsWith('"') -or $p -notmatch '^(?i)([a-z]:\\.*?\.exe)(.*)$') { continue }
        $exe = $Matches[1]; $rest = $Matches[2]
        if ($exe -notmatch ' ') { continue }
        [pscustomobject]@{ Name = $k.PSChildName; Path = $p; Exe = $exe; Args = $rest }
    }
}
# Service DACLs granting a broad group (Everyone, Authenticated Users, Users, Interactive, Anonymous) a right that lets
# it take the service over: change config (DC), write DACL (WD), write owner (WO), delete (SD), generic all/write.
$ExtraBroadSids = 'WD|AU|BU|IU|AN|S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-4|S-1-5-7'
function Get-ExtraWeakServices {
    foreach ($svc in Get-Service -ErrorAction SilentlyContinue) {
        $sd = "$(sc.exe sdshow $svc.Name 2>$null)".Trim()
        if ($sd -notmatch '^D:') { continue }
        $dacl, $sacl = $sd -split '(?=S:)', 2
        $bad = @(); $keep = @()
        foreach ($m in [regex]::Matches($dacl, '\(([^)]*)\)')) {
            $f = $m.Groups[1].Value -split ';'
            $danger = $f.Count -ge 6 -and $f[0] -eq 'A' -and $f[5] -match "^($ExtraBroadSids)$" -and
                ($f[2] -match '^0x' -or ((($f[2] -split '(..)' | Where-Object { $_ }) | Where-Object { $_ -in 'DC', 'WD', 'WO', 'SD', 'GA', 'GW' })))
            if ($danger) { $bad += "$($f[5]) ($($f[2]))" } else { $keep += $m.Value }
        }
        if ($bad) { [pscustomobject]@{ Name = $svc.Name; Bad = $bad; Fixed = 'D:' + ($keep -join '') + $(if ($sacl) { $sacl } else { '' }) } }
    }
}
# Domain user accounts (not computers, not krbtgt) that carry a service principal name.
function Get-ExtraRoastableUsers {
    Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties ServicePrincipalName | Where-Object { $_.SamAccountName -ne 'krbtgt' }
}
# Allow entries on AdminSDHolder for individual user accounts. Windows only puts groups and well-known principals there,
# and SDProp copies the object's permissions onto every protected admin account and group each hour.
function Get-ExtraAdminSdHolderAces {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $d = Get-ADDomain; $nb = $d.NetBIOSName
    $users = @{}; Get-ADUser -Filter * | ForEach-Object { $users["$nb\$($_.SamAccountName)".ToLower()] = $true }
    (Get-Acl "AD:\CN=AdminSDHolder,CN=System,$($d.DistinguishedName)").Access |
        Where-Object { $_.AccessControlType -eq 'Allow' -and $users["$($_.IdentityReference)".ToLower()] -and "$($_.IdentityReference)" -notmatch '\\(Administrator|krbtgt)$' } |
        ForEach-Object { [pscustomobject]@{ Who = "$($_.IdentityReference)"; Rights = "$($_.ActiveDirectoryRights)" } }
}
# Allow entries on the domain root for individual user accounts that give the directory-replication rights
# (Replicating Directory Changes / ... All / ... In Filtered Set) or full control: enough to pull every password hash (DCSync).
# Windows grants these only to domain controllers and the admin groups.
function Get-ExtraReplicationAces {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $d = Get-ADDomain; $nb = $d.NetBIOSName
    $users = @{}; Get-ADUser -Filter * | ForEach-Object { $users["$nb\$($_.SamAccountName)".ToLower()] = $true }
    $rights = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes All'; '89e95b76-444d-4c62-991a-0facbeda640c' = 'Replicating Directory Changes In Filtered Set' }
    (Get-Acl "AD:\$($d.DistinguishedName)").Access |
        Where-Object { $_.AccessControlType -eq 'Allow' -and -not $_.IsInherited -and $users["$($_.IdentityReference)".ToLower()] -and "$($_.IdentityReference)" -notmatch '\\Administrator$' } |
        ForEach-Object {
            $r = if ($rights.ContainsKey("$($_.ObjectType)")) { $rights["$($_.ObjectType)"] }
                 elseif ("$($_.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner') { "$($_.ActiveDirectoryRights)" }
            if ($r) { [pscustomobject]@{ Who = "$($_.IdentityReference)"; Right = $r; Ace = $_ } } }
}
# The built-in groups in $PrivGroupSids: local groups on a workstation or member server; on a domain controller there are no
# local groups (Get-LocalGroup finds nothing), so the same SIDs are the domain's Builtin groups and are read through AD.
function Get-ExtraPrivGroup($sid) {
    $g = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue
    if ($g) { return [pscustomobject]@{ Name = $g.Name; Domain = $false } }
    if ($IsDC) {
        $a = try { Get-ADGroup -Identity $sid -ErrorAction Stop } catch { $null }
        if ($a) { return [pscustomobject]@{ Name = $a.Name; Domain = $true } }
    }
}
function Get-ExtraPrivGroupMembers($g) {
    if ($g.Domain) { @(Get-ADGroupMember -Identity $g.Name -ErrorAction SilentlyContinue | ForEach-Object SamAccountName) }
    else { @(Get-ExtraGroupMembers $g.Name) }
}
function Get-ExtraGroupMembers($g) {
    try { @(([ADSI]"WinNT://$env:COMPUTERNAME/$g,group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) } catch { @() }
}
function Get-ExtraPortRules {
    $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules' -ErrorAction SilentlyContinue
    if (-not $p) { return }
    foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and $_.Value -is [string] })) {
        $f = @{}; foreach ($part in $v.Value -split '\|') { $i = $part.IndexOf('='); if ($i -gt 0) { $f[$part.Substring(0, $i)] = $part.Substring($i + 1) } }
        # Windows' own rules carry a rule group (EmbedCtxt) or a service/app; our own rules start with "CP - ".
        if ($f['Dir'] -ne 'In' -or $f['Action'] -ne 'Allow' -or $f['Active'] -ne 'TRUE' -or $f['App'] -or $f['Svc'] -or $f['EmbedCtxt'] -or -not $f['LPort'] -or "$($f['Name'])" -like 'CP - *') { continue }
        $proto = switch ($f['Protocol']) { '6' { 'TCP' } '17' { 'UDP' } default { $f['Protocol'] } }
        [pscustomobject]@{ Id = $v.Name; Name = $f['Name']; Port = $f['LPort']; Protocol = $proto }
    }
}
function Get-ExtraProxy {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') +
            @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })
    foreach ($k in $keys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p.ProxyEnable -eq 1 -or "$($p.ProxyServer)".Trim() -or "$($p.AutoConfigURL)".Trim()) { "$($k -replace '^.*::', '') : ProxyEnable=$($p.ProxyEnable) ProxyServer=$($p.ProxyServer) AutoConfigURL=$($p.AutoConfigURL)" }
    }
    $w = (netsh winhttp show proxy 2>$null) -join ' '
    if ($w -match 'Proxy Server\(s\)\s*:\s*(\S+)') { "WinHTTP proxy: $($matches[1])" }
}
function Get-ExtraStoreGames {
    $rx = if ($GamePattern) { $GamePattern } else { 'solitaire|minesweeper|mahjong|candy ?crush|bubble ?witch|farm ?heroes|minecraft|roblox|asphalt|march ?of ?empires|hidden ?city|royal ?revolt' }
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match $rx -and $_.Name -notmatch 'XboxIdentityProvider|XboxSpeechToText|XboxGameCallableUI|XboxGameOverlay|XboxGamingOverlay|GamingApp|GamingServices|Xbox\.TCUI' -and -not $_.IsFramework -and
        -not ((Get-Command Test-Required -ErrorAction SilentlyContinue) -and (Test-Required $_.Name))
    }
}
# Replaces or appends each safe pref in a Firefox prefs.js (Firefox must be closed: it rewrites prefs.js on exit).
function Set-FirefoxPrefs($Path) {
    $t = Get-Content -LiteralPath $Path -Raw
    foreach ($k in $FirefoxSafePrefs.Keys) {
        $line = "user_pref(`"$k`", $($FirefoxSafePrefs[$k]));"
        $rx = '(?m)^user_pref\("' + [regex]::Escape($k) + '",.*\);\s*$'
        if ($t -match $rx) { $t = [regex]::Replace($t, $rx, $line) } else { $t = $t.TrimEnd() + "`n" + $line + "`n" }
    }
    [IO.File]::WriteAllText($Path, $t)
}

# LSA packages whose DLL is missing, unsigned or not signed by Microsoft. Windows' own are skipped by name.
function Get-ExtraLsaPackages {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $own = 'scecli', 'rassfm', 'msv1_0', 'kerberos', 'wdigest', 'tspkg', 'pku2u', 'schannel', 'cloudap', 'livessp', 'negoexts', 'negotiate', 'ntlm'
    foreach ($v in @(@($lsa, 'Notification Packages', $false), @($lsa, 'Authentication Packages', $false), @($lsa, 'Security Packages', $false), @("$lsa\OSConfig", 'Security Packages', $true))) {
        foreach ($n in @((Get-ItemProperty $v[0] -ErrorAction SilentlyContinue).($v[1]))) {
            $n = "$n".Trim('"').Trim(); if (-not $n -or $n -in $own) { continue }
            $f = if ($n -match '\\') { $n } else { Join-Path $env:windir "System32\$($n -replace '\.dll$', '').dll" }
            $why = if (-not (Test-Path -LiteralPath $f)) { 'file not found' } else { $s = Get-AuthenticodeSignature -LiteralPath $f -ErrorAction SilentlyContinue
                if ($s.Status -ne 'Valid') { "signature $($s.Status)" } elseif ($s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { 'not signed by Microsoft' } }
            if ($why) { [pscustomobject]@{ Kind = ($v[1] -replace 's$', ''); Value = $v[1]; Name = $n; File = $f; Why = $why; Osc = $v[2] } }
        }
    }
}
# Chrome keeps each profile's own settings in a JSON file. Policy overrides them while Chrome runs but does not
# change the file, and a scoring engine may read the file: so the safe values are written there as well.
$ChromeSafePrefs = @(
    @('privacy_sandbox.m1.topics_enabled', $false, 'ad topics'), @('privacy_sandbox.m1.fledge_enabled', $false, 'site-suggested ads'), @('privacy_sandbox.m1.ad_measurement_enabled', $false, 'ad measurement'),
    @('profile.default_content_setting_values.ads', 2, 'intrusive ads'), @('profile.default_content_setting_values.popups', 2, 'pop-ups'),
    @('profile.default_content_setting_values.notifications', 2, 'notifications'), @('profile.default_content_setting_values.geolocation', 2, 'location'),
    @('enable_do_not_track', $true, 'Do Not Track'), @('https_only_mode_enabled', $true, 'HTTPS-only'),
    @('safebrowsing.enabled', $true, 'Safe Browsing'), @('safebrowsing.enhanced', $true, 'enhanced Safe Browsing'),
    @('credentials_enable_service', $false, 'password saving'), @('credentials_enable_autosignin', $false, 'auto sign-in'),
    @('profile.password_manager_enabled', $false, 'password manager'), @('profile.password_manager_leak_detection', $true, 'leak detection'),
    @('autofill.profile_enabled', $false, 'address autofill'), @('autofill.credit_card_enabled', $false, 'card autofill'),
    @('profile.cookie_controls_mode', 1, 'third-party cookies'), @('profile.block_third_party_cookies', $true, 'third-party cookies'),
    @('download.prompt_for_download', $true, 'download prompt')
)
# Settings that are unsafe when simply absent (Chrome's default is the unsafe value); the rest only when set wrong.
$ChromeUnsafeByDefault = 'privacy_sandbox.m1.topics_enabled', 'privacy_sandbox.m1.fledge_enabled', 'privacy_sandbox.m1.ad_measurement_enabled', 'credentials_enable_service', 'profile.block_third_party_cookies', 'enable_do_not_track'
$ChromeSafePolicy = [ordered]@{ PrivacySandboxAdTopicsEnabled = 0; PrivacySandboxSiteEnabledAdsEnabled = 0; PrivacySandboxAdMeasurementEnabled = 0; PrivacySandboxPromptEnabled = 0
    AdsSettingForIntrusiveAdsSites = 2; AbusiveExperienceInterventionEnforce = 1; DefaultPopupsSetting = 2; SafeBrowsingProtectionLevel = 2; PasswordManagerEnabled = 0
    PasswordLeakDetectionEnabled = 1; BlockThirdPartyCookies = 1; PromptForDownloadLocation = 1; DownloadRestrictions = 1 }
function Read-ChromePrefs($Path) {
    Add-Type -AssemblyName System.Web.Extensions
    $js = New-Object System.Web.Script.Serialization.JavaScriptSerializer; $js.MaxJsonLength = 268435456; $js.RecursionLimit = 500
    , @($js, $js.DeserializeObject([IO.File]::ReadAllText($Path)))
}
function Get-ChromePref($Root, [string]$Key) {
    $d = $Root
    foreach ($k in $Key -split '\.') { if ($d -is [System.Collections.Generic.Dictionary[string, object]] -and $d.ContainsKey($k)) { $d = $d[$k] } else { return $null } }
    , $d
}
function Get-ExtraChromeUnsafe($Path) {
    $o = try { (Read-ChromePrefs $Path)[1] } catch { return }
    foreach ($w in $ChromeSafePrefs) {
        $v = Get-ChromePref $o $w[0]
        if (($null -eq $v -and $w[0] -in $ChromeUnsafeByDefault) -or ($null -ne $v -and "$v" -ne "$($w[1])")) { $w[2] }
    }
}
# Writes every safe value into one profile's Preferences file. Chrome must be closed. A copy is kept beside it.
function Set-ChromePrefs($Path) {
    try {
        $r = Read-ChromePrefs $Path; $js = $r[0]; $o = $r[1]
        foreach ($w in $ChromeSafePrefs) {
            $parts = $w[0] -split '\.'; $d = $o
            for ($i = 0; $i -lt $parts.Count - 1; $i++) {
                if (-not $d.ContainsKey($parts[$i]) -or $d[$parts[$i]] -isnot [System.Collections.Generic.Dictionary[string, object]]) { $d[$parts[$i]] = [System.Collections.Generic.Dictionary[string, object]]::new() }
                $d = $d[$parts[$i]]
            }
            $d[$parts[-1]] = $w[1].PSObject.BaseObject
        }
        $out = $js.Serialize($o); [void]$js.DeserializeObject($out)   # never write something Chrome cannot read back
        if (-not (Test-Path "$Path.cp-backup")) { Copy-Item -LiteralPath $Path "$Path.cp-backup" -Force }
        [IO.File]::WriteAllText($Path, $out, (New-Object Text.UTF8Encoding($false))); $true
    } catch { $false }
}

# ---- Default user profile ----
# C:\Users\Default\NTUSER.DAT is copied into every account at its first sign-in. Loaded under HKU for a moment, then unloaded.
function Invoke-ExtraDefaultHive([scriptblock]$Do) {
    $hive = "$env:SystemDrive\Users\Default\NTUSER.DAT"; $m = 'HKU\CP_DefaultProfile'
    if (-not (Test-Path -LiteralPath $hive)) { return }
    # the hive can be in use for a moment (a scoring engine or another tool loading it too): a few tries
    for ($i = 0; $i -lt 6; $i++) { $o = & reg.exe load $m $hive 2>&1; if (-not $LASTEXITCODE) { break }; Start-Sleep 5 }
    if ($LASTEXITCODE) { throw "could not load the Default profile hive: $o" }
    try { & $Do 'Registry::HKEY_USERS\CP_DefaultProfile' }
    finally {   # the registry provider keeps handles until they are collected; unload fails while one is open
        for ($i = 0; $i -lt 5; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload $m 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }
    }
}
# Runs $Do for the Default profile hive (loaded for the call) and for HKEY_USERS\.DEFAULT (the logon screen, SYSTEM).
function Invoke-ExtraProfileHives([scriptblock]$Each) {   # not $Do: inside Invoke-ExtraDefaultHive that name is its own parameter
    Invoke-ExtraDefaultHive { param($r) & $Each 'Default profile' $r }
    & $Each 'Logon screen (HKEY_USERS\.DEFAULT)' 'Registry::HKEY_USERS\.DEFAULT'
}
function Get-ExtraDefaultProfile($Root) {
    # a screen saver outside Windows: the logon screen's runs as SYSTEM, the Default profile's in every new account
    $scr = (Get-ItemProperty "$Root\Control Panel\Desktop" -ErrorAction SilentlyContinue).'SCRNSAVE.EXE'
    if ($scr -and [Environment]::ExpandEnvironmentVariables("$scr") -notmatch "^$([regex]::Escape($env:windir))\\") {
        [pscustomobject]@{ Key = 'Control Panel\Desktop'; Name = 'SCRNSAVE.EXE'; Value = "$scr"; Kind = 'run' } }
    foreach ($rk in 'Run', 'RunOnce', 'Policies\Explorer\Run') {   # the policy Run list starts its programs at every sign-in too
        $p = Get-ItemProperty "$Root\Software\Microsoft\Windows\CurrentVersion\$rk" -ErrorAction SilentlyContinue; if (-not $p) { continue }
        foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
            if ($v.Name -eq 'OneDriveSetup' -and "$($v.Value)" -match '(?i)\\(System32|SysWOW64)\\OneDriveSetup\.exe') { continue }   # Windows' own first-sign-in entry
            [pscustomobject]@{ Key = "Software\Microsoft\Windows\CurrentVersion\$rk"; Name = $v.Name; Value = "$($v.Value)"; Kind = 'run' }
        }
    }
    # the legacy Load and Run values start a program at every sign-in (Windows sets none)
    $lw = Get-ItemProperty "$Root\Software\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction SilentlyContinue
    foreach ($n in 'Load', 'Run') { if ("$($lw.$n)".Trim()) { [pscustomobject]@{ Key = 'Software\Microsoft\Windows NT\CurrentVersion\Windows'; Name = $n; Value = "$($lw.$n)"; Kind = 'run' } } }
    # a script in every Command Prompt a new account opens (Windows sets none)
    $ca = (Get-ItemProperty "$Root\Software\Microsoft\Command Processor" -ErrorAction SilentlyContinue).AutoRun
    if ($ca) { [pscustomobject]@{ Key = 'Software\Microsoft\Command Processor'; Name = 'AutoRun'; Value = "$ca"; Kind = 'run' } }
    # a logon script for every new account (Environment\UserInitMprLogonScript; Windows sets none)
    $ls = (Get-ItemProperty "$Root\Environment" -ErrorAction SilentlyContinue).UserInitMprLogonScript
    if ($ls) { [pscustomobject]@{ Key = 'Environment'; Name = 'UserInitMprLogonScript'; Value = "$ls"; Kind = 'run' } }
    # screen saver without a password on resume: set it back to 1, not just removed
    $sis = (Get-ItemProperty "$Root\Control Panel\Desktop" -ErrorAction SilentlyContinue).ScreenSaverIsSecure
    if ($null -ne $sis -and "$sis" -eq '0') { [pscustomobject]@{ Key = 'Control Panel\Desktop'; Name = 'ScreenSaverIsSecure'; Value = "$sis"; Kind = 'setting'; Safe = '1' } }
    # settings that are unsafe when set like this (absent = the safe Windows default)
    foreach ($w in @(@('Software\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', '^1$'),
                     @('Software\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', '^[1-9]'),
                     @('Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'Shell', '.'),
                     @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', '^[1-9]'),
                     @('Software\Microsoft\Windows\CurrentVersion\Policies\Associations', 'LowRiskFileTypes', '(?i)\.(exe|bat|cmd|ps1|vbs|js|scr|msi)\b'))) {
        $v = (Get-ItemProperty "$Root\$($w[0])" -ErrorAction SilentlyContinue).($w[1])
        if ($null -ne $v -and "$v" -match $w[2]) { [pscustomobject]@{ Key = $w[0]; Name = $w[1]; Value = "$v"; Kind = 'setting' } }
    }
    # the Startup folder moved out of the account's own profile: everything dropped in that folder starts in every new account
    foreach ($b in @(Get-ExtraStartupRedirect $Root)) { $b }
}
# User Shell Folders\Startup (and the legacy Shell Folders\Startup) of a profile hive, read without expanding %USERPROFILE%.
# Windows keeps it inside the profile; anywhere else (a shared folder under ProgramData, another user) is planted.
$StartupFolderDefault = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
function Get-ExtraStartupRedirect($Root) {
    foreach ($k in 'User Shell Folders', 'Shell Folders') {
        $key = Get-Item "$Root\Software\Microsoft\Windows\CurrentVersion\Explorer\$k" -ErrorAction SilentlyContinue; if (-not $key) { continue }
        $v = "$($key.GetValue('Startup', $null, 'DoNotExpandEnvironmentNames'))"
        # normal too: the expanded path of a profile, and the logon screen's (SYSTEM's own profile). '..' leads out of the profile
        if ($v -and ($v -match '\.\.' -or ($v -notmatch '(?i)^(%USERPROFILE%|%APPDATA%)\\' -and $v -notmatch '(?i)^[A-Z]:\\(Users\\[^\\]+|Windows\\System32\\config\\systemprofile)\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup$'))) {
            [pscustomobject]@{ Key = "Software\Microsoft\Windows\CurrentVersion\Explorer\$k"; Name = 'Startup'; Value = $v; Kind = 'setting'; Type = 'ExpandString'
                Safe = $(if ($k -eq 'User Shell Folders') { $StartupFolderDefault } else { $null }) } }
    }
}
# The program a command line starts: the quoted part, or everything up to the first program extension.
function Get-ExtraCommandFile([string]$Cmd) {
    $c = [Environment]::ExpandEnvironmentVariables("$Cmd".Trim())
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '(?i)^(.+?\.(exe|com|cmd|bat|ps1|vbs|js|dll|scr))(\s|$)') { return $Matches[1] }
    ($c -split '\s+')[0]
}

# ---- Scheduled tasks with a COM handler action ----
# The task host loads the class's DLL. Windows' own handlers live in the Windows folder or Program Files; a handler
# DLL anywhere else is a persistence trick, often in a hidden task under \Microsoft\ where nobody looks.
function Get-ExtraComTasks {
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $roots = (@($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $trusted = "(?i)^($roots)\\"
    $todo = New-Object System.Collections.Generic.Queue[object]; $todo.Enqueue($svc.GetFolder('\'))
    while ($todo.Count) {
        $f = $todo.Dequeue()
        foreach ($sub in @($f.GetFolders(0))) { $todo.Enqueue($sub) }
        foreach ($t in @($f.GetTasks(1))) {   # 1 = hidden tasks too
            $def = try { $t.Definition } catch { $null }; if (-not $def) { continue }
            foreach ($a in @($def.Actions)) {
                if ($a.Type -ne 5) { continue }   # 5 = COM handler
                $id = "$($a.ClassId)"; $dll = $null
                foreach ($k in "HKLM:\SOFTWARE\Classes\CLSID\$id\InprocServer32", "HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID\$id\InprocServer32") {
                    $v = (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)'
                    if ($v) { $dll = [Environment]::ExpandEnvironmentVariables("$v".Trim().Trim('"')); break }
                }
                if ($dll -and $dll -notmatch $trusted) { [pscustomobject]@{ Folder = $f.Path; Name = $t.Name; Path = $t.Path; ClassId = $id; Dll = $dll; Hidden = [bool]$def.Settings.Hidden } }
            }
        }
    }
}

# ---- Firefox / Thunderbird preference files ----
# Security prefs and their safe value ('>=N': at least N). A pref line in any of the files sets it; mozilla.cfg's
# lockPref() also greys it out in the options page.
$MozillaSafePrefs = @{
    'security.tls.version.min' = '>=3'; 'security.OCSP.enabled' = '>=1'
    'browser.safebrowsing.malware.enabled' = 'true'; 'browser.safebrowsing.phishing.enabled' = 'true'; 'browser.safebrowsing.downloads.enabled' = 'true'
    'xpinstall.signatures.required' = 'true'; 'dom.disable_open_during_load' = 'true'; 'app.update.auto' = 'true'
    'mailnews.message_display.disable_remote_image' = 'true'; 'mail.phishing.detection.enabled' = 'true'; 'mailnews.display.html_as' = '>=1'
}
$MozPrefLine = '^(\s*(?:user_pref|pref|lockPref|defaultPref|sticky_pref)\s*\(\s*"([^"]+)"\s*,\s*)(.*?)(\s*\)\s*;?\s*(?://.*)?)$'
function Get-ExtraMozillaPrefFiles {
    foreach ($d in "$env:ProgramFiles\Mozilla Firefox", "${env:ProgramFiles(x86)}\Mozilla Firefox", "$env:ProgramFiles\Mozilla Thunderbird", "${env:ProgramFiles(x86)}\Mozilla Thunderbird") {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        Get-ChildItem -LiteralPath $d -Filter *.cfg -File -ErrorAction SilentlyContinue
        foreach ($sub in 'defaults\pref', 'browser\defaults\preferences') { Get-ChildItem -LiteralPath (Join-Path $d $sub) -Filter *.js -File -ErrorAction SilentlyContinue }
    }
    Get-ChildItem 'C:\Users\*\AppData\Roaming\Thunderbird\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Thunderbird\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue
}
function Get-ExtraMozillaPrefs {
    foreach ($f in Get-ExtraMozillaPrefFiles) {
        $i = 0
        foreach ($l in [IO.File]::ReadAllLines($f.FullName)) {
            $i++; if ($l -notmatch $MozPrefLine) { continue }
            $k = $Matches[2]; $v = $Matches[3].Trim(); $want = $MozillaSafePrefs[$k]; if (-not $want) { continue }
            $val = $v.Trim('"')
            $bad = if ($want -match '^>=(\d+)$') { $n = 0; -not ([int]::TryParse($val, [ref]$n) -and $n -ge [int]$Matches[1]) } else { $val -ne $want }
            if ($bad) { [pscustomobject]@{ File = $f.FullName; Line = $i; Key = $k; Value = $v } }
        }
    }
}

# ---- LibreOffice ----
# Each user's options are in registrymodifications.xcu. Macro security: 0 Low (runs every macro), 1 Medium, 2 High (default), 3 Very high.
$LoMacroItem = '(<item oor:path="/org\.openoffice\.Office\.Common/Security/Scripting">\s*<prop oor:name="MacroSecurityLevel"[^>]*>\s*<value>)(\d+)(</value>)'
function Get-ExtraLibreOfficeMacros {
    foreach ($f in Get-ChildItem 'C:\Users\*\AppData\Roaming\LibreOffice\*\user\registrymodifications.xcu' -Force -ErrorAction SilentlyContinue) {
        foreach ($m in [regex]::Matches([IO.File]::ReadAllText($f.FullName), $LoMacroItem)) {
            if ([int]$m.Groups[2].Value -lt 2) { [pscustomobject]@{ File = $f.FullName; Level = [int]$m.Groups[2].Value } }
        }
    }
}

# ---- places a program or DLL hides in the registry ----
function Get-ExtraUserHives { Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" } }
function Get-ExtraTermServiceDll {
    $d = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters' -ErrorAction SilentlyContinue).ServiceDll)"
    if ($d -and [Environment]::ExpandEnvironmentVariables($d) -notmatch '(?i)^([a-z]:\\Windows|%SystemRoot%|\\SystemRoot)\\System32\\termsrv\.dll$') { $d }
}
function Get-ExtraBootExecute {
    $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
    $b = (@($p.BootExecute) | Where-Object { "$_".Trim() }) -join ' | '
    # "autocheck autochk /p \??\C:" is a disk check somebody asked for; the plain line is Windows' own
    $odd = @(@($p.BootExecute) | Where-Object { "$_".Trim() -and "$_" -notmatch '^\s*autocheck autochk(\s|$)' })
    if ($odd.Count) { [pscustomobject]@{ Name = 'BootExecute'; Value = $b } }
    # poqexec finishes a Windows update at the next restart
    foreach ($n in 'SetupExecute', 'Execute', 'S0InitialCommand') { $v = (@($p.$n) | Where-Object { "$_".Trim() -and "$_" -notmatch '(?i)\\poqexec\.exe' }) -join ' | '; if ($v) { [pscustomobject]@{ Name = $n; Value = $v } } }
}
function Get-ExtraShims {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags'
    foreach ($e in Get-ChildItem "$root\Custom" -ErrorAction SilentlyContinue) {
        foreach ($v in (Get-ItemProperty -LiteralPath $e.PSPath -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -match '^\{[0-9a-fA-F-]+\}' }) {
            $id = $v.Name -replace '\.sdb$', ''; $sdb = "$root\InstalledSDB\$id"
            $file = [Environment]::ExpandEnvironmentVariables("$((Get-ItemProperty -LiteralPath $sdb -ErrorAction SilentlyContinue).DatabasePath)")
            if ($id -eq '{22221111-1111-1111-1111-111111111111}') { continue }   # ships with Windows
            $sig = if ($file) { Get-AuthenticodeSignature -LiteralPath $file -ErrorAction SilentlyContinue }
            if ("$($sig.Status)" -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=Microsoft') { continue }
            [pscustomobject]@{ Exe = $e.PSChildName; Key = $e.PSPath; Name = $v.Name; Sdb = $sdb; File = $file }
        }
    }
}
function Get-ExtraOpenCommands {
    $std = @{ exefile = '"%1" %*'; comfile = '"%1" %*'; batfile = '"%1" %*'; cmdfile = '"%1" %*'; piffile = '"%1" %*' }
    foreach ($c in $std.Keys) {
        $k = "HKLM:\SOFTWARE\Classes\$c\shell\open\command"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)')"
        if ($v -and $v.Trim() -ne $std[$c]) { [pscustomobject]@{ Class = $c; Key = $k; Value = $v; Default = $std[$c] } }
    }
    # Windows sets none of these for a single user; a value there wins over the machine's
    foreach ($h in Get-ExtraUserHives) { foreach ($c in @($std.Keys) + 'mscfile', 'ms-settings', 'Folder', 'AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2') { foreach ($verb in 'open', 'runas') {
        $k = "${h}\Software\Classes\$c\shell\$verb\command"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)')"
        if ($v) { [pscustomobject]@{ Class = $c; Key = $k; Value = $v; Default = $null } } } } }
}
function Get-ExtraStartupFolders {
    $w = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
    $list = @(, @("HKLM:\$w", 'Common Startup', '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup')) + @(Get-ExtraUserHives | ForEach-Object { , @("$_\$w", 'Startup', '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') })
    foreach ($x in $list) {
        $v = "$((Get-ItemProperty -LiteralPath "$($x[0])\User Shell Folders" -ErrorAction SilentlyContinue).($x[1]))"
        if ($v -and $v -notmatch '(?i)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$') { [pscustomobject]@{ Key = "$($x[0])\User Shell Folders"; Name = $x[1]; Value = $v; Default = $x[2] } }
    }
}
function Get-ExtraOfficeTest {
    foreach ($h in @('HKLM:') + @(Get-ExtraUserHives)) {
        $k = "$h\Software\Microsoft\Office test\Special\Perf"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)')"
        if ($v) { [pscustomobject]@{ Key = $k; Dll = $v } }
    }
}
function Get-ExtraAmsi {
    foreach ($h in @(Get-ExtraUserHives)) {
        $k = "$h\Software\Microsoft\Windows Script\Settings"
        if ("$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).AmsiEnable)" -eq '0') { [pscustomobject]@{ Key = $k; Name = 'AmsiEnable'; Text = "$k : AmsiEnable = 0" } }
    }
    foreach ($p in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue) {
        if ($p.PSChildName -eq '{2781761E-28E0-4109-99FE-B9D127C57AFE}') { continue }   # Microsoft Defender
        $dll = "$((Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Classes\CLSID\$($p.PSChildName)\InprocServer32" -ErrorAction SilentlyContinue).'(default)')"
        [pscustomobject]@{ Key = $p.PSPath; Name = $null; Text = "AMSI provider $($p.PSChildName) -> $dll" }
    }
}

# All extra findings: name, label, the lines found (empty = nothing found). Read-only.
function Get-ExtraFindings {
    foreach ($n in $Extras.Keys) {
        $err = $null
        $found = @(try { & $Extras[$n].Detect } catch { $err = ("$($_.Exception.Message)" -split "`r?`n")[0].Trim() }) | Where-Object { $_ }
        [pscustomobject]@{ Name = $n; Label = $Extras[$n].Label; Found = $found; Error = $err }
    }
}
# The run: fix only what the config's Fix list names AND what is actually found now.
function Invoke-Extras {
    $want = @($Cfg.Fix)
    foreach ($n in $want) { if (-not $Extras.Contains("$n")) { Warn "config Fix: unknown name '$n' - one of: $($Extras.Keys -join ', ')" } }
    foreach ($f in Get-ExtraFindings) {
        if ($f.Error) { Warn "Extra finding $($f.Name): could not check ($($f.Error)) - look by hand" }
        if (-not $f.Found) { continue }
        if ($f.Name -notin $want) { foreach ($l in $f.Found) { Warn "Extra finding (add '$($f.Name)' to Fix to fix it): $($f.Label): $l" }; continue }
        if (CanDestroy "fix $($f.Name)") { try { & $Extras[$f.Name].Fix } catch { Warn "$($f.Name) FAILED: $($_.Exception.Message)" } }
    }
}
