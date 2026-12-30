# Extra findings: each one is DETECTED by Forensics-Report.ps1 (system summary) and CP-Run.ps1 -Audit, and FIXED by
# the run only when its name is in the config's Fix list, e.g.  Fix = @('Winlogon', 'PortProxy').
# Put a name in Fix only when the summary/audit shows that finding and the README does not need it.
# Detect blocks are self-contained (Forensics-Report loads this file on its own); Fix blocks use toolkit helpers.

# The scoring client is never changed, whatever a finding says about its service, task, Run entry or files.
$ExtraScoring = 'CyberPatriot|CCSClient|Bluefire'
$ExtraHere = $PSScriptRoot
# The properties PowerShell adds to the values of a registry key. By their full names: a value may well be called PSUpdate.
$ExtraPsProps = '^PS(Path|ParentPath|ChildName|Drive|Provider)$'
$ExtraQuarantine = 'C:\cp-quarantine'
# Quarantines one file a finding named. Never a folder: a path cut at a space can name one that has nothing to do with it.
function Move-ExtraFile([string]$File) {
    if ($File -notmatch '^[A-Za-z]:\\[^\\]' -or -not (Test-Path -LiteralPath $File) -or [IO.Directory]::Exists($File)) { return }
    if ($File -match $ExtraScoring) { Warn "Left in place, it belongs to the scoring client: $File"; return }
    if ($File -match '(?i)^[a-z]:\\Windows\\' -and (Get-FileTrust $File) -eq 'Microsoft') { Warn "Left in place, it is a Windows file: $File"; return }
    if ($File -match '(?i)^[a-z]:\\Program Files' -and (Test-Required $File)) { Warn "Left in place, it is in the folder of a required program - check it: $File"; return }
    if ((Get-Command Test-KeptPath -ErrorAction SilentlyContinue) -and (Test-KeptPath $File)) { Warn "Left in place, the config keeps this folder - check it: $File"; return }
    Move-ToQuarantine $File
}
# Takes a value out of the local Group Policy file too, or gives it a safe value there: what stays in Registry.pol comes back at the
# next policy refresh. $Key is where the value was found: HKLM:\... or a user's hive.
function Set-ExtraPolFile([string]$Key, [string]$Name, $Safe = $null) {
    $k = $Key -replace '^Microsoft\.PowerShell\.Core\\', '' -replace '^Registry::', ''; $gp = "$env:windir\System32"
    $files = if ($k -match '^HKEY_USERS\\') { @("$gp\GroupPolicy\User\Registry.pol") + @(Get-ChildItem "$gp\GroupPolicyUsers" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)\User\Registry.pol" }) } else { @("$gp\GroupPolicy\Machine\Registry.pol") }
    $k = $k -replace '^(HKLM:|HKEY_LOCAL_MACHINE|HKEY_USERS\\[^\\]+)\\', ''
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $out = New-Object IO.MemoryStream; $out.Write([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0), 0, 8); $hit = $false
            foreach ($e in @(Read-PolFile $f)) {
                $raw = [byte[]]$e.Raw
                if ($e.Key -eq $k -and $e.Name -eq $Name) {
                    $data = if ($Safe -is [string]) { [Text.Encoding]::Unicode.GetBytes("$Safe`0") } elseif ($null -ne $Safe) { [BitConverter]::GetBytes([int]$Safe) }
                    if (-not $data) { $hit = $true; continue }
                    if ("$($e.Data)" -ne "$data") {   # [key;name;type;size;data] with the new size and data
                        $hit = $true; $head = $raw.Length - $e.Data.Length - 2 - 6
                        $raw = [byte[]](@($raw | Select-Object -First $head) + [BitConverter]::GetBytes([int]$data.Length) + @(0x3B, 0) + $data + @(0x5D, 0))
                    }
                }
                $out.Write($raw, 0, $raw.Length)
            }
            if (-not $hit) { continue }
            if (-not (Test-Path -LiteralPath "$f.cp-backup")) { Copy-Item -LiteralPath $f "$f.cp-backup" -Force -ErrorAction Stop }
            Write-ExtraFile $f { [IO.File]::WriteAllBytes($f, $out.ToArray()) }
            Ok "Local Group Policy file: $Name $(if ($null -ne $Safe) { 'set to a safe value' } else { 'removed' }) (so a policy refresh does not bring the old value back)"
        } catch { Warn "Group Policy file ${f}: $($_.Exception.Message) - check $Name in gpedit.msc" }
    }
}
# A copy in the quarantine folder before a file is edited. Returns the copy's path, or nothing when it could not be made.
function Copy-ExtraFile([string]$File) {
    try {
        New-Item $ExtraQuarantine -ItemType Directory -Force -ErrorAction Stop | Out-Null
        $to = Join-Path $ExtraQuarantine "$($File -replace '[:\\/]', '_').$(Get-Date -Format 'yyyyMMdd-HHmmss-fff')"
        Copy-Item -LiteralPath $File $to -Force -ErrorAction Stop; $to
    } catch { Warn "Not changed, no copy of it could be made: $File ($($_.Exception.Message))" }
}
# Runs $Write for a file that may be hidden or read-only (Windows refuses to write either), and gives it its attributes back.
function Write-ExtraFile([string]$Path, [scriptblock]$Write) {
    $attr = [IO.File]::GetAttributes($Path); $locked = [int]$attr -band 3
    if ($locked) { [IO.File]::SetAttributes($Path, [IO.FileAttributes]::Normal) }
    try { & $Write } finally { if ($locked) { [IO.File]::SetAttributes($Path, $attr) } }
}
# A text file and its encoding, to write it back as it was. Without a byte order mark it is UTF-8, or else it is read byte by byte.
function Read-ExtraText([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path); $h = "$(@($b | Select-Object -First 3) -join ' ')"
    $e = if ($h -eq '239 187 191') { New-Object Text.UTF8Encoding($true) } elseif ($h -match '^255 254') { [Text.Encoding]::Unicode } elseif ($h -match '^254 255') { [Text.Encoding]::BigEndianUnicode }
         else { try { [void](New-Object Text.UTF8Encoding($false, $true)).GetString($b); New-Object Text.UTF8Encoding($false) } catch { [Text.Encoding]::GetEncoding(28591) } }
    $n = $e.GetPreamble().Length; [pscustomobject]@{ Text = $e.GetString($b, $n, $b.Length - $n); Encoding = $e }
}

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
    # A README that names no logon script at all (and a config that keeps none): every account's script path goes. Without a README
    # to read, only the rules below.
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $none = $readme -and -not $Cfg.KeepLogonScriptPaths -and -not @($Cfg.KeepLogonScripts | Where-Object { $_ }).Count -and $readme -notmatch '(?i)\blog(on|in|-on|-in)[ -]?scripts?\b|\bscript ?path\b'
    foreach ($u in $all) {
        $sp = "$($u.scriptPath)"
        if ($sp -in @($Cfg.KeepLogonScripts)) { continue }
        $leaf = ($sp -split '[\\/]')[-1]
        if ($readme -and $leaf -and $readme -match "(?i)(?<![\w.-])$([regex]::Escape($leaf))(?![\w-])") { continue }   # the README names this script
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
        elseif ($none) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $true; Gone = $gone; Why = 'the README names no logon scripts' } }
        elseif ($gone -and $sp.ToLower() -ne $commonName) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $true; Gone = $true; Why = 'its script is no longer in NETLOGON (removed or quarantined)' } }
        elseif ($commonName -and $sp.ToLower() -ne $commonName -and $users -eq 1) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $true; Why = 'not the logon script the other accounts share' } }
        elseif ($sp.ToLower() -ne $commonName) { [pscustomobject]@{ User = $u; Script = $sp; Remove = $false; Why = $(if ($commonName) { "not the common logon script ($users accounts use it)" } else { 'no logon script is shared by 3 or more accounts' }) } }
    }
}
# A service's recovery command. Windows itself sets only 'customScript.cmd' (MSiSCSI) and 'not used'; anything else
# (a .cmd under ProgramData, a PowerShell line) is someone's program run as SYSTEM whenever the service fails.
function Test-ExtraOddFailureCommand([string]$Command) { $Command -and $Command.Trim() -notmatch '(?i)^(customScript\.cmd|not used)$' }
function Get-ExtraFailureCommands {
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
        $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue; $c = "$($p.FailureCommand)"
        if ((Test-ExtraOddFailureCommand $c) -and "$($k.PSChildName) $($p.ImagePath) $c" -notmatch $ExtraScoring -and -not (Test-ExtraReadmeKeeps "failure command of service $($k.PSChildName):" $null $c)) { [pscustomobject]@{ Name = $k.PSChildName; Key = $k.PSPath; Command = $c } }
    }
}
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
$FirefoxPrefFiles = 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js'
$EventLogMinKB = @{ Application = 32768; System = 32768; Security = 196608 }
# Forensics-Report loads only this file: take the Registry.pol reader and the signature check from the toolkit beside it (one copy of the code).
if (-not (Get-Command Get-BadPolEntries -ErrorAction SilentlyContinue)) {
    $cpxToolkit = Join-Path $PSScriptRoot 'CyberPatriot-Toolkit.ps1'; $script:SigCache = @{}
    if (Test-Path -LiteralPath $cpxToolkit) {
        foreach ($cpxAst in [System.Management.Automation.Language.Parser]::ParseFile($cpxToolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
            if ($cpxAst -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $cpxAst.Name -in 'Read-PolFile', 'Get-BadPolEntries', 'Get-PolFiles', 'Get-FileTrust') { . ([scriptblock]::Create($cpxAst.Extent.Text)) }
        }
    }
}
$PolFiles = if (Get-Command Get-PolFiles -ErrorAction SilentlyContinue) { Get-PolFiles } else { [ordered]@{ computer = "$env:windir\System32\GroupPolicy\Machine\Registry.pol"; user = "$env:windir\System32\GroupPolicy\User\Registry.pol" } }

# A persistence item the README names (the toolkit's Test-ReadmeNamesItem, which warns): its fix leaves it. Without the toolkit, never.
function Test-ExtraReadmeKeeps([string]$What, [string[]]$Name, [string]$Cmd) { [bool]((Get-Command Test-ReadmeNamesItem -ErrorAction SilentlyContinue) -and (Test-ReadmeNamesItem $What $Name $Cmd)) }
# A proxy or update server the README names: the host of an address (http://server1.example:8530, server1.example:8080, http=...;https=...)
# as Test-ExtraReadmeKeeps matches a name. An IP address is never a name.
function Test-ExtraReadmeNamesHost([string]$What, [string[]]$Values) {
    foreach ($v in @($Values | Where-Object { "$_".Trim() })) { foreach ($part in "$v" -split ';') {
        if ((("$part" -replace '^\s*\w+=(?!/)', '') -match '^\s*(?:[a-z][\w+.-]*://)?(?:[^@/\s]+@)?(\[[^\]]+\]|[^:/\s]+)') -and (Test-ExtraReadmeKeeps $What $Matches[1] '')) { return $true } } }
    $false
}
# Winlogon values that are not Windows' own: Key, Name, Value, What, Safe (the Windows value, or none: the value goes), Pol (a Shell
# value, taken out of the policy file too), Note and Kept (the README names what it starts).
function Get-ExtraWinlogonValues {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $w = Get-ItemProperty $k -ErrorAction SilentlyContinue
    $list = @()
    if ("$($w.Userinit)".Trim().TrimEnd(',') -notmatch '^(C:\\Windows\\system32\\)?userinit\.exe$') { $list += [pscustomobject]@{ Key = $k; Name = 'Userinit'; Value = "$($w.Userinit)"; What = 'Userinit'; Safe = 'C:\Windows\system32\userinit.exe,'; Pol = $false; Note = '(should be C:\Windows\system32\userinit.exe,)' } }
    if ("$($w.Shell)".Trim() -notmatch '^explorer\.exe$') { $list += [pscustomobject]@{ Key = $k; Name = 'Shell'; Value = "$($w.Shell)"; What = 'Shell'; Safe = 'explorer.exe'; Pol = $false; Note = '(should be explorer.exe)' } }
    foreach ($n in 'Taskman', 'AppSetup', 'GinaDLL') { if ($w.$n) { $list += [pscustomobject]@{ Key = $k; Name = $n; Value = "$($w.$n)"; What = $n; Safe = $null; Pol = $false; Note = '(a normal Windows install does not set it)' } } }
    foreach ($s in Get-ExtraShellValues) { $list += [pscustomobject]@{ Key = $s.Key; Name = 'Shell'; Value = $s.Value; What = $s.What; Safe = $null; Pol = $true; Note = '(should not be set)' } }
    foreach ($x in $list) { $x | Add-Member NoteProperty Kept ("$($x.Value)".Trim() -and (Test-ExtraReadmeKeeps "Winlogon $($x.What) =" $null $x.Value)) -PassThru }
}
function Get-ExtraWinlogon { Get-ExtraWinlogonValues | ForEach-Object { "$($_.What) = $($_.Value)   $($_.Note)$(if ($_.Kept) { '   [the README names it: kept]' })" } }
# A Shell value of a user, or of the "Custom User Interface" policy (machine or user): it starts instead of the desktop.
function Get-ExtraShellValues {
    $list = @(, @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'policy Shell for every user'))
    foreach ($h in Get-ExtraUserHives) { $u = ($h -split '\\')[-1]
        $list += , @("$h\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "per-user Shell for $u"); $list += , @("$h\Software\Microsoft\Windows\CurrentVersion\Policies\System", "policy Shell for $u") }
    foreach ($x in $list) { $s = "$((Get-ItemProperty $x[0] -ErrorAction SilentlyContinue).Shell)"; if ($s.Trim()) { [pscustomobject]@{ Key = $x[0]; What = $x[1]; Value = $s } } }
}
# .NET profiler environment variables, machine-wide and per user. Windows sets none.
function Get-ExtraProfilerEnv {
    $keys = @(@{ Where = 'machine'; Key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' }) +
        @(Get-ExtraUserHives | ForEach-Object { @{ Where = "user $(($_ -split '\\')[-1])"; Key = "$_\Environment" } })
    foreach ($k in $keys) {
        $e = Get-ItemProperty $k.Key -ErrorAction SilentlyContinue
        foreach ($n in 'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH', 'COR_PROFILER_PATH_32', 'COR_PROFILER_PATH_64', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH', 'CORECLR_PROFILER_PATH_32', 'CORECLR_PROFILER_PATH_64') {
            if ($e.$n) { [pscustomobject]@{ Where = $k.Where; Key = $k.Key; Name = $n; Value = "$($e.$n)" } } }
    }
}
# Network providers (NetworkProvider\Order ProviderOrder) get every password typed at sign-in. Windows lists RDPNP,
# LanmanWorkstation and webclient (P9NP on Windows 11; vmhgfs / VBoxSF with VM guest tools).
# The name alone proves nothing: the DLL behind Windows' own name can be swapped, and it is then put back, not deleted.
$ExtraStockNetProviders = 'RDPNP', 'LanmanWorkstation', 'webclient', 'P9NP', 'vmhgfs', 'hgfs', 'VBoxSF', 'PrlSF', 'Csc', 'CSCNP'
$ExtraStockNetDlls = @{ RDPNP = 'drprov.dll'; LanmanWorkstation = 'ntlanman.dll'; webclient = 'davclnt.dll'; P9NP = 'p9np.dll' }
# $true when a registry value names this DLL of Windows: the bare name, or the file in System32.
function Test-ExtraSystemDll([string]$Value, [string]$Dll) {
    $v = [Environment]::ExpandEnvironmentVariables($Value.Trim().Trim('"')); $v -eq $Dll -or $v -eq "$env:windir\System32\$Dll"
}
# Windows keeps the provider order in three places: Order and HwOrder (a ProviderOrder string each) and the newer ProviderOrder
# key (one value per provider). A name in any of them is a provider.
$ExtraNetOrderKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider'
function Get-ExtraNetOrderNames {
    $n = foreach ($k in 'Order', 'HwOrder') { "$((Get-ItemProperty "$ExtraNetOrderKey\$k" -Name ProviderOrder -ErrorAction SilentlyContinue).ProviderOrder)" -split ',' }
    $p = Get-ItemProperty "$ExtraNetOrderKey\ProviderOrder" -ErrorAction SilentlyContinue
    $n += @(if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object Name })
    @($n | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
}
# Takes only these names out of all three places; every other provider (Windows' own P9NP among them) keeps its place.
function Remove-ExtraNetOrderNames([string[]]$Names) {
    foreach ($k in 'Order', 'HwOrder') {
        $v = (Get-ItemProperty "$ExtraNetOrderKey\$k" -Name ProviderOrder -ErrorAction SilentlyContinue).ProviderOrder; if ($null -eq $v) { continue }
        $all = @("$v" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); $keep = @($all | Where-Object { $_ -notin $Names })
        if ($keep.Count -ne $all.Count) { Set-ItemProperty "$ExtraNetOrderKey\$k" -Name ProviderOrder -Value ($keep -join ',') -Type String }
    }
    $p = Get-ItemProperty "$ExtraNetOrderKey\ProviderOrder" -ErrorAction SilentlyContinue
    if ($p) { foreach ($x in @($p.PSObject.Properties | Where-Object { $_.Name -in $Names } | ForEach-Object Name)) { Remove-ItemProperty "$ExtraNetOrderKey\ProviderOrder" -Name $x -Force } }
}
function Get-ExtraNetProviders {
    foreach ($n in @(Get-ExtraNetOrderNames)) {
        $dll = "$((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider" -Name ProviderPath -ErrorAction SilentlyContinue).ProviderPath)"
        $default = $null; $ask = $false; $trust = if ($dll) { Get-FileTrust ([Environment]::ExpandEnvironmentVariables($dll)) }
        if ($n -in $ExtraStockNetProviders) {
            if (-not $dll) { continue }
            if ($ExtraStockNetDlls[$n]) { if (Test-ExtraSystemDll $dll $ExtraStockNetDlls[$n]) { continue }; $default = "%SystemRoot%\System32\$($ExtraStockNetDlls[$n])" }
            elseif ($trust -ne 'Unsigned') { continue } else { $ask = $true }
        }
        elseif ($trust -eq 'Microsoft') { continue }   # an optional Windows feature, such as Client for NFS
        elseif ($trust -eq 'Signed') { $ask = $true }   # VPN and file server clients add one
        if (-not $default -and (Test-ExtraReadmeKeeps 'network provider' $n $dll)) { continue }
        [pscustomobject]@{ Name = $n; Dll = $dll; Default = $default; Ask = $ask; Why = $(if ($ask) { if ($trust -eq 'Signed') { 'signed by another vendor' } else { 'the name of a virtual machine tool, but not signed' } }) }
    }
}
# ---- entries whose DLL Windows loads by name: time providers, print monitors, print processors ----
# Default: Windows' own DLL for this entry, put back when it was swapped (deleting NtpClient or the Local Port monitor would stop
# time sync or printing). Ask: a signed DLL of another vendor (a printer driver's), left for a person. Neither: the entry goes.
function Repair-ExtraDllEntry($x, [string]$ValueName, [string]$What) {
    if ($x.Default) {
        Set-ItemProperty $x.Path -Name $ValueName -Value $x.Default -Type $(if ($x.Default -match '%') { 'ExpandString' } else { 'String' })
        Ok "$What $($x.Name) uses Windows' own $($x.Default) again (was: $($x.Dll)); takes effect after a restart"
    }
    elseif ($x.Ask) { Warn "$What $($x.Name) kept, its DLL is signed by another vendor - check it against the README: $($x.Dll)" }
    elseif (Test-ExtraReadmeKeeps $What.ToLower() $x.Name $x.Dll) { }   # the README names it: warned there
    else { Remove-Item $x.Path -Recurse -Force; Ok "Removed $($What.ToLower()) $($x.Name) ($($x.Dll))" }
}
function Get-ExtraTimeProviders {
    $own = @{ NtpClient = 'w32time.dll'; NtpServer = 'w32time.dll'; VMICTimeProvider = 'vmictimeprovider.dll' }
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' -ErrorAction SilentlyContinue) {
        $d = "$((Get-ItemProperty $k.PSPath -Name DllName -ErrorAction SilentlyContinue).DllName)"; $w = $own[$k.PSChildName]
        if (-not $d -or @($(if ($w) { $w } else { 'w32time.dll', 'vmictimeprovider.dll' }) | Where-Object { Test-ExtraSystemDll $d $_ })) { continue }
        [pscustomobject]@{ Name = $k.PSChildName; Path = $k.PSPath; Dll = $d; Default = $(if ($w) { "%SystemRoot%\System32\$w" }); Ask = (Get-FileTrust ([Environment]::ExpandEnvironmentVariables($d))) -ne 'Unsigned' }
    }
}
# The first name in a list whose file exists is the one put back (the WSD port's DLL has two names, by Windows version).
$ExtraStockMonitors = @{ 'Local Port' = @('localspl.dll'); 'Standard TCP/IP Port' = @('tcpmon.dll'); 'USB Monitor' = @('usbmon.dll'); 'WSD Port' = @('APMon.dll', 'WSDMon.dll'); 'LPR Port' = @('lprmon.dll')
    'Microsoft Shared Fax Monitor' = @('FXSMON.dll'); 'Appmon' = @('AppMon.dll'); 'Virtual Port Monitor' = @('VirtualMon.dll') }
function Get-ExtraPrintMonitors {
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue) {
        $d = "$((Get-ItemProperty $k.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver)"; if (-not $d) { continue }
        $w = @($ExtraStockMonitors[$k.PSChildName] | Where-Object { $_ }); $default = $null; $ask = $false
        if ($w) {
            if (@($w | Where-Object { Test-ExtraSystemDll $d $_ })) { continue }
            $default = @(@($w | Where-Object { Test-Path -LiteralPath "$env:windir\System32\$_" }) + $w)[0]
        } else {
            $f = [Environment]::ExpandEnvironmentVariables($d); if ($f -notmatch '\\') { $f = "$env:windir\System32\$f" }
            $trust = Get-FileTrust $f
            if ($trust -eq 'Microsoft' -or ($d -match '(?i)^(localspl|tcpmon|usbmon|WSDMon|APMon|FXSMON|AppMon|VirtualMon|lprmon|msonpmon|pjlmon|winprint)\.dll$' -and -not (Test-Path -LiteralPath $f))) { continue }
            $ask = $trust -eq 'Signed'
        }
        [pscustomobject]@{ Name = $k.PSChildName; Path = $k.PSPath; Dll = $d; Default = $default; Ask = $ask }
    }
}
function Get-ExtraPrintProcessors {
    foreach ($e in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments' -ErrorAction SilentlyContinue) {
        $dir = "$((Get-ItemProperty $e.PSPath -Name Directory -ErrorAction SilentlyContinue).Directory)"
        foreach ($k in Get-ChildItem "$($e.PSPath)\Print Processors" -ErrorAction SilentlyContinue) {
            $d = "$((Get-ItemProperty $k.PSPath -Name Driver -ErrorAction SilentlyContinue).Driver)"; if (-not $d -or $d -match '(?i)^winprint\.dll$') { continue }
            $f = [Environment]::ExpandEnvironmentVariables($d); if ($f -notmatch '^([A-Za-z]:)?\\') { $f = "$env:windir\System32\spool\prtprocs\$dir\$f" }
            $trust = Get-FileTrust $f; $own = $k.PSChildName -eq 'winprint'
            if ($trust -eq 'Microsoft' -and -not $own) { continue }
            [pscustomobject]@{ Name = $k.PSChildName; Path = $k.PSPath; Dll = $d; Default = $(if ($own) { 'winprint.dll' }); Ask = $trust -eq 'Signed' }
        }
    }
}
# Local Group Policy startup / shutdown / logon / logoff scripts: scripts.ini and psscripts.ini (hidden files) of the machine, of all
# users and of the per-user policies (GroupPolicyUsers), and the lists Windows keeps in the registry once a policy was applied - those
# still run after the file is gone. Windows has none. Domain: from a domain policy, reported only.
function Get-ExtraGpScripts {
    $sys = Join-Path $env:windir 'System32'
    $dirs = @(foreach ($s in 'Machine', 'User') { [pscustomobject]@{ Dir = Join-Path $sys "GroupPolicy\$s\Scripts"; Scope = $s; Domain = $false } }) +
        @(Get-ChildItem (Join-Path $sys 'GroupPolicyUsers') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Dir = "$($_.FullName)\User\Scripts"; Scope = "User $($_.Name)"; Domain = $false } })
    $sv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
    if ($sv) { foreach ($d in @(Get-ChildItem "$sv\*\Policies\{*}" -Directory -ErrorAction SilentlyContinue)) { foreach ($s in 'Machine', 'User') { $dirs += [pscustomobject]@{ Dir = "$($d.FullName)\$s\Scripts"; Scope = "Domain policy $($d.Name) $s"; Domain = $true } } } }
    foreach ($d in $dirs) { foreach ($ini in 'scripts.ini', 'psscripts.ini') {
        $f = Join-Path $d.Dir $ini
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $sec = ''; $cmd = [ordered]@{}; $par = @{}
        foreach ($l in @(Get-Content -LiteralPath $f -Force -ErrorAction SilentlyContinue)) {
            $t = "$l".Trim([char]0xFEFF, ' ', "`t")
            if ($t -match '^\[(.+)\]$') { $sec = $matches[1]; continue }
            if ($t -match '^(\d+)CmdLine=(.*)$') { $cmd["$sec|$($matches[1])"] = $matches[2].Trim() }
            elseif ($t -match '^(\d+)Parameters=(.*)$') { $par["$sec|$($matches[1])"] = $matches[2] }
        }
        foreach ($k in @($cmd.Keys)) { if ($cmd[$k] -and "$($cmd[$k]) $($par[$k])" -notmatch $ExtraScoring) { $kind = ($k -split '\|')[0]
            [pscustomobject]@{ File = $f; Key = $null; Scope = $d.Scope; Kind = $kind; Command = "$($cmd[$k]) $($par[$k])".Trim(); Script = $(if ($cmd[$k] -match '^([A-Za-z]:|\\\\)') { $cmd[$k] } else { "$($d.Dir)\$kind\$($cmd[$k])" }); Domain = $d.Domain } } }
    } }
    $gp = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy'; $ps = 'SOFTWARE\Policies\Microsoft\Windows\System\Scripts'
    $lists = @("HKLM:\$gp\Scripts", "HKLM:\$ps") + @(Get-ExtraUserHives | ForEach-Object { "$_\$gp\Scripts"; "$_\$ps" }) + @(Get-ChildItem "HKLM:\$gp\State" -ErrorAction SilentlyContinue | ForEach-Object { "HKLM:\$gp\State\$($_.PSChildName)\Scripts" })
    foreach ($r in $lists) { foreach ($kind in 'Startup', 'Shutdown', 'Logon', 'Logoff') { foreach ($p in @(Get-ChildItem -LiteralPath "$r\$kind" -ErrorAction SilentlyContinue)) {   # one key per policy, below it one per script
        $from = "$((Get-ItemProperty -LiteralPath $p.PSPath -ErrorAction SilentlyContinue).FileSysPath)"
        foreach ($s in @(Get-ChildItem -LiteralPath $p.PSPath -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue; $c = "$($v.Script)".Trim(); if (-not $c -or "$c $($v.Parameters)" -match $ExtraScoring) { continue }
            [pscustomobject]@{ File = "$r\$kind" -replace '^Registry::', ''; Key = $s.PSPath; Scope = 'Applied'; Kind = $kind; Command = "$c $($v.Parameters)".Trim(); Script = $(if ($c -match '^([A-Za-z]:|\\\\)' -or -not $from) { $c } else { "$from\Scripts\$kind\$c" }); Domain = $from -match '^\\\\|\\SYSVOL\\' }
        } } } }
}
# Accessibility tools registered under Accessibility\ATs. Windows registers its own (Narrator, osk, magnifierpane, ...) with a
# program in System32; another name or a program elsewhere starts with the tool, also on the sign-in screen (Configuration).
# The value is what Windows starts for the name: a program, a number or word it handles itself, or nothing. $null: not known.
$ExtraStockATs = @{ animations = '13'; audiodescription = '12'; caretbrowsing = '21'; caretwidth = '8'; colorfiltering = '22'; cursorindicator = '%SystemRoot%\System32\EoaExperiences.exe'; cursorscheme = ''
    filterkeys = '0'; focusborderheight = '6'; focusborderwidth = '7'; highcontrast = '1'; keyboardcues = '9'; keyboardpref = '10'; livecaptions = '%SystemRoot%\System32\LiveCaptions.exe'
    magnifierpane = '%SystemRoot%\System32\Magnify.exe'; messageduration = '17'; minimumhitradius = '18'; mousekeys = '2'; mousetracking = $null; Narrator = '%SystemRoot%\System32\Narrator.exe'
    osk = '%SystemRoot%\System32\osk.exe'; overlappedcontent = '11'; screentint = 'screentint'; showsounds = '19'; soundsentry = '3'; speechreco = '%SystemRoot%\speech\common\sapisvr.exe'; stickykeys = '4'
    togglekeys = '5'; voiceaccess = '%SystemRoot%\System32\VoiceAccess.exe'; windowarranging = '20'; windowtracking = '14'; windowtrackingtimeout = '16'; windowtrackingzorder = '15' }
function Get-ExtraAccessibilityATs {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs'
    $sys = "$env:windir\"   # Windows' own tools live under the Windows folder (System32, speech\common, ...)
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue; $n = $k.PSChildName
        $exe = "$(if ($p.StartExe) { $p.StartExe } elseif ($p.ATExe) { $p.ATExe })"
        $full = [Environment]::ExpandEnvironmentVariables($exe).Trim('"'); $leaf = ($full -split '[\\/]')[-1]
        $odd = $full -and ($full -match '[\\/]') -and -not $full.StartsWith($sys, [StringComparison]::OrdinalIgnoreCase)
        $stock = $ExtraStockATs.ContainsKey($n); $own = "$($ExtraStockATs[$n])"
        # another program of Windows (a shell, or one that loads a DLL) under a stock name opens on the sign-in screen
        if ($own -match '\.exe$') { if ($leaf -match '\.' -and $leaf -ne ($own -split '\\')[-1]) { $odd = $true } }
        elseif ($leaf -match '(?i)^(cmd|powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript|msbuild|conhost|explorer|taskmgr|mmc|regedit)\.exe$') { $odd = $true }
        $params = "$($p.StartParams)"; if ($params -notmatch '(?i)[a-z]:\\|\\\\|://') { $params = '' }
        if ((-not $stock -or $odd -or $params) -and -not (Test-ExtraReadmeKeeps 'accessibility tool' $(if (-not $stock) { $n }) "$exe $params")) { [pscustomobject]@{ Name = $n; Path = $k.PSPath; Exe = $exe; Params = $params; Stock = $stock -and $null -ne $ExtraStockATs[$n]; Default = $own } }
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
        foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch $ExtraPsProps }) {
            $dll = "$($v.Value)".Trim(); if (-not $dll) { continue }
            $path = if ($dll -match '\\') { [Environment]::ExpandEnvironmentVariables($dll) } else { Join-Path "$env:windir\System32" $dll }
            $ok = $false
            if ((Test-Path -LiteralPath $path) -and $path -like "$env:windir\System32\*") {
                $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
                $ok = $sig -and $sig.Status -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=Microsoft'
                if (-not $ok) { $ok = "$((Get-Item -LiteralPath $path).VersionInfo.CompanyName)" -match '^Microsoft' -and $sig.Status -ne 'HashMismatch' }
            }
            if (-not $ok -and -not (Test-ExtraReadmeKeeps 'netsh helper' $v.Name $path)) { [pscustomobject]@{ Key = $key; Name = $v.Name; Dll = $dll; Path = $path } }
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
        Fix    = { foreach ($x in @(Get-ExtraWinlogonValues | Where-Object { -not $_.Kept })) {
                if ($x.Safe) { Set-ItemProperty $x.Key $x.Name $x.Safe; Ok "Winlogon $($x.Name) set to the Windows default $($x.Safe) (was: $($x.Value))" }
                elseif ($x.Pol) { Remove-ItemProperty $x.Key -Name Shell -Force -ErrorAction SilentlyContinue; Set-ExtraPolFile $x.Key Shell; Ok "Removed the $($x.What) (was: $($x.Value))" }
                else { Remove-ItemProperty $x.Key -Name $x.Name -Force; Ok "Winlogon $($x.Name) removed (Windows does not set it)" } } }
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
                if ("$($p.AppInit_DLLs)".Trim()) { "$k : AppInit_DLLs = $($p.AppInit_DLLs)  LoadAppInit_DLLs = $($p.LoadAppInit_DLLs)$(if (Test-ExtraReadmeKeeps 'AppInit_DLLs =' $null "$($p.AppInit_DLLs)") { '   [the README names it: kept]' })" }
                elseif ("$($p.LoadAppInit_DLLs)" -eq '1') { "$k : LoadAppInit_DLLs = 1 (AppInit DLL loading switched on; Windows has it off)" } } }
        Fix    = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
                $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
                if (-not "$($p.AppInit_DLLs)".Trim()) { if ("$($p.LoadAppInit_DLLs)" -eq '1') { Set-ItemProperty $k LoadAppInit_DLLs 0 -Type DWord; Ok "AppInit DLL loading switched off ($k)" }; continue }
                if (Test-ExtraReadmeKeeps 'AppInit_DLLs =' $null "$($p.AppInit_DLLs)") { continue }
                foreach ($d in Get-ExtraDllPaths "$($p.AppInit_DLLs)") { Move-ExtraFile $d }
                Set-ItemProperty $k AppInit_DLLs ''; Set-ItemProperty $k LoadAppInit_DLLs 0 -Type DWord; Set-ItemProperty $k RequireSignedAppInit_DLLs 1 -Type DWord; Ok "AppInit_DLLs cleared, signed DLLs required ($k)" } }
    }
    SilentExit = @{
        Label  = 'SilentProcessExit monitors (run a program when another one exits; switched on by GlobalFlag 0x200 in Image File Execution Options)'
        Detect = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
                $m = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MonitorProcess; if ($m) { "$($_.PSChildName) -> $m" } }
            Get-ExtraSilentExitFlags | ForEach-Object { "$($_.Name) GlobalFlag = 0x$('{0:X}' -f $_.Flag)  (0x200 = monitor silent exit)" } }
        Fix    = { $kept = @(); $gone = @()   # a monitor the README names stays, and so does the flag that switches it on
            Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
                $m = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MonitorProcess
                if ($m -and (Test-ExtraReadmeKeeps "SilentProcessExit monitor for $($_.PSChildName) ->" $null "$m")) { $kept += $_.PSChildName; return }
                Remove-Item $_.PSPath -Recurse -Force; Ok "Removed SilentProcessExit monitor for $($_.PSChildName)"; if ($m) { $gone += "$m" } }
            foreach ($e in @(Get-ExtraSilentExitFlags | Where-Object { $_.Name -notin $kept })) {
                $f = $e.Flag -band (-bnot 0x200)
                if ($f) { Set-ItemProperty $e.Path GlobalFlag $f -Type DWord } else { Remove-ItemProperty $e.Path -Name GlobalFlag -ErrorAction SilentlyContinue }
                Ok "Cleared the silent-exit monitoring flag for $($e.Name)" }
            # the programs the removed monitors ran, once all are gone: outside Windows and Program Files and started by nothing else
            if (Get-Command Remove-DebuggerTarget -ErrorAction SilentlyContinue) { foreach ($m in $gone) { Remove-DebuggerTarget $m } } }
    }
    ForcedExtensions = @{
        Label  = 'Browser policies that force-install extensions (Chrome, Edge, Brave; machine and per-user)'
        Detect = { Get-ExtraForcedExtensions | ForEach-Object { "$($_.Browser) $($_.Scope): $($_.Value)" } }
        Fix    = { foreach ($e in Get-ExtraForcedExtensions) {
                if ($e.Id -and $null -eq $e.Json) { Remove-Item -LiteralPath $e.Key -Recurse -Force -ErrorAction SilentlyContinue }   # the key of this one extension
                elseif ($e.Id) {   # one text with a setting for every extension: only this one goes, blocked ones stay blocked
                    $j = "$((Get-ItemProperty -LiteralPath $e.Key -ErrorAction SilentlyContinue).($e.Name))" | ConvertFrom-Json; $j.PSObject.Properties.Remove($e.Id)
                    if (@($j.PSObject.Properties).Count) { $t = $j | ConvertTo-Json -Compress -Depth 20; Set-ItemProperty -LiteralPath $e.Key -Name $e.Name -Value $t -Type String; Set-ExtraPolFile $e.Key $e.Name $t }
                    else { Remove-ItemProperty -LiteralPath $e.Key -Name $e.Name -ErrorAction SilentlyContinue; Set-ExtraPolFile $e.Key $e.Name }
                } else { Remove-ItemProperty -LiteralPath $e.Key -Name $e.Name -ErrorAction SilentlyContinue }
                if ($null -eq $e.Json) { Set-ExtraPolFile $e.Key $e.Name }
                Ok "Removed forced $($e.Browser) extension $($e.Value) ($($e.Scope))" } }
    }
    OfficeMacros = @{
        Label  = 'Office set to run document macros without asking, or to run macros in files from the internet (policy or per-user)'
        Detect = { Get-ExtraOfficeMacros | ForEach-Object { "$($_.Key -replace '^Microsoft\.PowerShell\.Core\\Registry::', '') $($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($m in Get-ExtraOfficeMacros) {
                Set-ItemProperty -LiteralPath $m.Key -Name $m.Name -Value $m.Safe -Type DWord; Set-ExtraPolFile $m.Key $m.Name $m.Safe; Ok "Office: $($m.Name) = $($m.Safe) in $($m.Key -replace '^.*\\(Software|SOFTWARE)\\', '')" } }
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
                    if ($f.Value -notmatch '(?i)\\Windows\\System32\\cmd\.exe$') { Move-ExtraFile $f.Value } }
                Ok "Removed BITS job $($j.Name) (ran $($j.Notify))" } }
    }
    UnquotedPaths = @{
        Label  = 'Services whose program path has spaces but no quotes (Windows would try C:\Program.exe first)'
        Detect = { Get-ExtraUnquotedServices | ForEach-Object { "$($_.Name): $($_.Path)" } }
        Fix    = { foreach ($s in Get-ExtraUnquotedServices) {
                Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)" ImagePath ('"' + $s.Exe + '"' + $s.Args); Ok "Quoted the path of service $($s.Name)" } }
    }
    ServicePerms = @{
        Label  = 'Services that Everyone / Authenticated Users / Users may reconfigure (change config, permissions or owner), or whose program file or folder they may write'
        Detect = { Get-ExtraWeakServices | ForEach-Object { "$($_.Name): $($_.Bad -join ', ')" }
            Get-ExtraServiceFileAces | ForEach-Object { "$($_.Service): $($_.Who) may write $($_.Path) ($($_.Rights))" } }
        Fix    = { $kept = @(Get-ExtraKeptFolders)
            foreach ($g in @(Get-ExtraServiceFileAces | Group-Object Path)) {
                if (Test-ExtraHoldsKeptFolder $g.Name $kept) { foreach ($x in $g.Group) { Warn "$($g.Name): $($x.Who) may write it ($($x.Rights); service $($x.Service)) - kept, the README keeps or shares this folder: move the service's program to its own folder" }; continue }
                $acl = Get-Acl -LiteralPath $g.Name
                foreach ($x in $g.Group) { [void]$acl.RemoveAccessRuleSpecific($x.Ace); $acl.AddAccessRule((New-ExtraReadRule $x.Ace)) }
                try { Set-Acl -LiteralPath $g.Name $acl -ErrorAction Stop; foreach ($x in $g.Group) { Ok "$($g.Name): $($x.Who) may only read and run it now (was $($x.Rights); service $($x.Service))" } }
                catch { Warn "$($g.Name): $($_.Exception.Message)" } }
            foreach ($s in Get-ExtraWeakServices) {
                $r = sc.exe sdset $s.Name $s.Fixed 2>&1
                if ($LASTEXITCODE) { Warn "sc.exe sdset $($s.Name) failed: $r"; continue }
                if (Get-ExtraFixedServiceSd "$(sc.exe sdshow $s.Name 2>$null)".Trim()) { Warn "Service $($s.Name) can still be changed by broad groups - check it with: sc.exe sdshow $($s.Name)" }
                else { Ok "Removed change rights for broad groups from service $($s.Name). Old permissions, to put back if needed: sc.exe sdset $($s.Name) $($s.Old)" } } }
    }
    NetshHelpers = @{
        Label  = 'netsh helper DLLs that are not Windows'' own (loaded every time netsh runs)'
        Detect = { Get-ExtraNetshHelpers | ForEach-Object { "$($_.Name) = $($_.Dll)" } }
        Fix    = { foreach ($h in Get-ExtraNetshHelpers) {
                Remove-ItemProperty $h.Key -Name $h.Name -ErrorAction SilentlyContinue
                Move-ExtraFile $h.Path
                Ok "Removed netsh helper $($h.Name) ($($h.Dll))" } }
    }
    AppCertDlls = @{
        Label  = 'AppCertDlls (a DLL loaded into every process that starts a program; Windows has none)'
        Detect = { $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls' -ErrorAction SilentlyContinue
            if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch $ExtraPsProps } | ForEach-Object { "$($_.Name) = $($_.Value)$(if (Test-ExtraReadmeKeeps 'AppCertDlls entry' $_.Name "$($_.Value)") { '   [the README names it: kept]' })" } } }
        Fix    = { $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'; $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
            if ($p) { foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch $ExtraPsProps }) {
                    if (Test-ExtraReadmeKeeps 'AppCertDlls entry' $v.Name "$($v.Value)") { continue }
                    Move-ExtraFile ([Environment]::ExpandEnvironmentVariables("$($v.Value)").Trim('"'))
                    Remove-ItemProperty $k -Name $v.Name -ErrorAction SilentlyContinue; Ok "Removed AppCertDlls entry $($v.Name)" } } }
    }
    PortProxy = @{
        Label  = 'netsh portproxy forwards (hidden relay)'
        Detect = { netsh interface portproxy show all 2>$null | Where-Object { $_ -match '^\s*[\d\.\*:a-f]+\s+\d+\s+\S+\s+\d+' } | ForEach-Object { $_.Trim() } }
        Fix    = { netsh interface portproxy reset | Out-Null; Ok 'netsh portproxy forwards removed' }
    }
    PsProfile = @{
        Label  = 'PowerShell profile scripts (run every time PowerShell starts)'
        Detect = { @(foreach ($d in 'System32', 'SysWOW64') { foreach ($n in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1') { "$env:windir\$d\WindowsPowerShell\v1.0\$n" } }) +
                   @(Get-ChildItem "$env:ProgramFiles\PowerShell\*\*profile.ps1", 'C:\Users\*\Documents\*PowerShell\*profile.ps1', 'C:\Users\*\OneDrive*\Documents\*PowerShell\*profile.ps1' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) |
                   Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "$_   -> $((Get-Content -LiteralPath $_ -TotalCount 2) -join ' | ')" } }
        Fix    = { foreach ($l in & $Extras.PsProfile.Detect) { Move-ExtraFile ($l -split '   -> ')[0] } }
    }
    PortRules = @{
        Label  = 'Inbound firewall rules that open a port, a range or every port for no program (not a Windows rule group; the fix keeps the port of a critical service open)'
        Detect = { Get-ExtraPortRules | ForEach-Object { "$($_.Name)   port $($_.Port) $($_.Protocol)$(if ($_.Policy) { '   [Group Policy]' })$($_.Note)" } }
        Fix    = { $gone = @()
            foreach ($r in @(Get-ExtraPortRules)) {
                if ($r.Keep) { Warn "Inbound firewall rule '$($r.Name)' (port $($r.Port)) kept$($r.Note)"; continue }
                $open = $true
                foreach ($n in $r.Needed.Keys) {   # a wide rule that a required service depends on: open that service's port alone first
                    $proto, $port = $n -split '/'; $dn = "CP - $n ($($r.Needed[$n]))"
                    if (Get-NetFirewallRule -DisplayName $dn -ErrorAction SilentlyContinue) { continue }
                    try { New-NetFirewallRule -DisplayName $dn -Direction Inbound -Protocol $proto -LocalPort $port -Action Allow -ErrorAction Stop | Out-Null; Ok "Firewall allows inbound $n for $($r.Needed[$n])" }
                    catch { Warn "Inbound firewall rule '$($r.Name)' (port $($r.Port)) kept, port $n could not be opened on its own: $($_.Exception.Message)"; $open = $false }
                }
                if (-not $open) { continue }
                if ($r.Policy) { Remove-ItemProperty -LiteralPath $ExtraFwPolicyKey -Name $r.Id -Force -ErrorAction SilentlyContinue; Set-ExtraPolFile $ExtraFwPolicyKey $r.Id }
                else { Remove-NetFirewallRule -Name $r.Id -ErrorAction SilentlyContinue }
                $gone += $r
            }
            $left = @(Get-ExtraPortRules | ForEach-Object { "$($_.Policy) $($_.Id)" })
            foreach ($r in $gone) { if ("$($r.Policy) $($r.Id)" -in $left) { Warn "Could not remove inbound firewall rule '$($r.Name)' (port $($r.Port)) - remove it in wf.msc" } else { Ok "Removed inbound firewall rule '$($r.Name)' (port $($r.Port))" } } }
    }
    RootCerts = @{
        Label  = 'Trusted root certificates not from a known public CA (fix removes only thumbprints listed in RemoveRootCerts)'
        Detect = { $list = @(Get-ExtraRootList)
            Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -notmatch $KnownRootCa -or $_.Thumbprint -in $list } |
                   ForEach-Object { "$($_.Thumbprint)  $($_.Subject)  (from $($_.NotBefore.ToString('yyyy-MM-dd')))" }
            $list | Where-Object { $_ -notmatch '^[0-9A-F]{40}$' } | ForEach-Object { "RemoveRootCerts: '$_' is not a thumbprint (40 characters 0-9 A-F)" } }
        Fix    = { foreach ($t in @(Get-ExtraRootList | Where-Object { $_ -match '^[0-9A-F]{40}$' })) {
                if (-not (Test-Path "Cert:\LocalMachine\Root\$t")) { continue }   # removed by an earlier run
                Remove-Item "Cert:\LocalMachine\Root\$t" -Force -ErrorAction SilentlyContinue
                if (Test-Path "Cert:\LocalMachine\Root\$t") { Warn "Could not remove root certificate $t - remove it in certlm.msc" } else { Ok "Removed root certificate $t" } } }
    }
    Proxy = @{
        Label  = 'System / browser proxy settings (traffic sent through someone else''s server)'
        Detect = { Get-ExtraProxy }
        Fix    = { $left = @()   # a proxy server the README names stays where it is set
            foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') +
                           @(Get-ExtraUserHives | ForEach-Object { "$_\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })) {
                $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
                if ($p -and (Test-ExtraReadmeNamesHost 'proxy server' @("$($p.ProxyServer)", "$($p.AutoConfigURL)"))) { $left += $k -replace '^.*::', ''; continue }
                if (Test-Path $k) { Set-ItemProperty $k ProxyEnable 0 -Type DWord -ErrorAction SilentlyContinue; Remove-ItemProperty $k -Name ProxyServer, AutoConfigURL -ErrorAction SilentlyContinue
                    Remove-ItemProperty "$k\Connections" -Name DefaultConnectionSettings, SavedLegacySettings -ErrorAction SilentlyContinue }   # Windows rebuilds these without the proxy
            }
            $w = (netsh winhttp show proxy 2>$null) -join ' '
            if ($w -match 'Proxy Server\(s\)\s*:\s*(\S+)' -and (Test-ExtraReadmeNamesHost 'WinHTTP proxy server' @($Matches[1]))) { $left += 'WinHTTP' } else { netsh winhttp reset proxy | Out-Null }
            Ok "Proxy settings removed (system, every user, WinHTTP)$(if ($left) { "; left where the README names the server: $($left -join ', ')" })" }
    }
    Firefox = @{
        Label  = 'Firefox profiles with unsafe settings (safe browsing, pop-ups, add-on installs, updates, HTTPS-only)'
        Detect = { foreach ($p in Get-ChildItem $FirefoxPrefFiles -Force -ErrorAction SilentlyContinue) {
                $t = Get-Content -LiteralPath $p.FullName -Raw
                $bad = @($FirefoxSafePrefs.Keys | Where-Object { $t -match ('user_pref\("' + [regex]::Escape($_) + '",\s*(false|true)\)') -and $matches[1] -ne $FirefoxSafePrefs[$_] })
                if ($bad) { "$($p.FullName): $($bad -join ', ')" } } }
        Fix    = { Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
            # user.js is re-applied on every start, so a planted one would undo prefs.js: fix both.
            foreach ($p in Get-ChildItem $FirefoxPrefFiles -Force -ErrorAction SilentlyContinue) {
                try { Set-FirefoxPrefs $p.FullName; Ok "Firefox safe settings written to $($p.FullName)" } catch { Warn "Firefox settings NOT written to $($p.FullName): $($_.Exception.Message)" } } }
    }
    EventLogs = @{
        Label  = 'Event logs smaller than recommended (Application/System 32 MB, Security 192 MB), a policy that lets Everyone, anonymous or guests (Security: any user) read a log, or one that forwards the logs to a collector the README does not name'
        Detect = { foreach ($n in $EventLogMinKB.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
                if ($l -and $l.MaximumSizeInBytes / 1KB -lt $EventLogMinKB[$n]) { "$n max $([int]($l.MaximumSizeInBytes / 1KB)) KB" } }
            Get-ExtraEventLogPolicy | ForEach-Object { $_.Text } }
        Fix    = { foreach ($n in $EventLogMinKB.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
                if ($l -and $l.MaximumSizeInBytes / 1KB -lt $EventLogMinKB[$n]) { wevtutil sl $n /ms:$($EventLogMinKB[$n] * 1KB) | Out-Null; Ok "Event log $n max size $($EventLogMinKB[$n]) KB" } }
            # the policy value goes, and its entry in the local policy file (else the next refresh writes it back)
            foreach ($x in @(Get-ExtraEventLogPolicy)) { Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force -ErrorAction SilentlyContinue; Set-ExtraPolFile $x.Key $x.Name; Ok "Removed the policy $($x.Text -replace ':.*$', '')" } }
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
        Detect = { foreach ($g in $ExtraDcAdminGroups) { $m = @(Get-ExtraDcAdmins $g | ForEach-Object { $_.SamAccountName }); if ($m) { "${g}: $($m -join ', ')" } } }
        Fix    = { foreach ($g in $ExtraDcAdminGroups) {
                foreach ($m in @(Get-ExtraDcAdmins $g)) {
                    if ("$($m.objectClass)" -eq 'group' -and $m.SamAccountName -in @($Cfg.Groups.Keys)) { Warn "README group $($m.SamAccountName) is a member of $g, left as it is: everyone in it is a domain administrator - check that against the README"; continue }
                    try { Remove-ExtraDcAdmin $g $m; Ok "Removed $($m.SamAccountName) from $g" } catch { Warn "Could not remove $($m.SamAccountName) from ${g}: $($_.Exception.Message)" } } } }
    }
    DcUsers = @{
        Label  = 'Domain controller: enabled domain users not in the README (fix DISABLES them, never deletes; the Users step of the run already deletes the ones it is sure about)'
        Detect = { Get-ExtraDcUsers | ForEach-Object { $_.SamAccountName } }
        Fix    = { foreach ($u in @(Get-ExtraDcUsers)) {
                try { Disable-ADAccount $u -ErrorAction Stop; Ok "Disabled domain user $($u.SamAccountName)" } catch { Warn "Could not disable $($u.SamAccountName): $($_.Exception.Message)" } } }
    }
    DnsZones = @{
        Label  = 'DNS zones that allow zone transfers, AD zones taking non-secure updates, or the DNS cache taking answers it did not ask for'
        Detect = { if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
                Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' -and
                    ("$($_.SecureSecondaries)" -ne 'NoTransfer' -or ($_.IsDsIntegrated -and "$($_.DynamicUpdate)" -ne 'Secure')) } |
                ForEach-Object { "$($_.ZoneName): transfers $($_.SecureSecondaries), updates $($_.DynamicUpdate)" }
                $c = Get-DnsServerCache -ErrorAction SilentlyContinue; if ($c -and -not $c.EnablePollutionProtection) { 'cache pollution protection off' } } }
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
        Label  = 'LSA packages and security support providers (SecurityProviders) that are not Microsoft files (a rogue Notification Package sees every new password in plain text)'
        Detect = { Get-ExtraLsaPackages | ForEach-Object { "$($_.Kind): $($_.Name)  ($($_.File): $($_.Why))" } }
        Fix    = { foreach ($x in Get-ExtraLsaPackages) {
                $key = $x.Key
                if ($x.Comma) { $left = @("$((Get-ItemProperty $key -ErrorAction SilentlyContinue).($x.Value))" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_.Trim('"') -ne $x.Name })
                    Set-ItemProperty $key $x.Value -Value ($left -join ', ') -Type String }
                else { $left = @(@((Get-ItemProperty $key -ErrorAction SilentlyContinue).($x.Value)) | Where-Object { $_ -and "$_".Trim('"').Trim() -ne $x.Name })
                    Set-ItemProperty $key $x.Value -Value ([string[]]$left) -Type MultiString }
                Move-ExtraFile $x.File
                Ok "Removed LSA $($x.Kind) $($x.Name) (takes effect after a restart)" } }
    }
    ChromeSettings = @{
        Label  = 'Chrome profiles with ad / privacy / safety settings left on or unsafe (fix writes them into each profile and as policy)'
        Detect = { foreach ($f in Get-ChildItem 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Preferences' -Force -ErrorAction SilentlyContinue) {
                $bad = @(Get-ExtraChromeUnsafe $f.FullName); if ($bad) { "$($f.FullName): $($bad -join ', ')" } }
            Get-ExtraChromeSupervised | ForEach-Object { "policy $($_.Name) is $($_.Now), the README's filtered or supervised use needs $($_.Want)" } }
        Fix    = { Get-Process chrome -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
            foreach ($f in Get-ChildItem 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Preferences' -Force -ErrorAction SilentlyContinue) {
                if (Set-ChromePrefs $f.FullName) { Ok "Chrome settings written to $($f.FullName)" } else { Warn "Chrome settings NOT written to $($f.FullName) - set them in chrome://settings by hand" } }
            foreach ($k in $ChromeSafePolicy.Keys) { Set-Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' $k $ChromeSafePolicy[$k] "Chrome policy: $k = $($ChromeSafePolicy[$k])" }
            foreach ($x in Get-ExtraChromeSupervised) { Set-Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' $x.Name $x.Want "Chrome policy: $($x.Name) = $($x.Want) (README: Chrome may not get round the filter)" $x.Type } }
    }
    EdgeSettings = @{
        Label  = 'Microsoft Edge policies that weaken Edge (SmartScreen off, site isolation off, certificate errors or mixed content allowed; machine and per-user): fix takes each back to no policy'
        Detect = { Get-ExtraEdgeUnsafe | ForEach-Object { "$($_.Scope): $($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraEdgeUnsafe)) {
                Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -ErrorAction SilentlyContinue; Set-ExtraPolFile $x.Key $x.Name
                Ok "Edge policy $($x.Name) ($($x.Scope)) removed, Edge's own default applies again (was $($x.Value))" } }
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
                Get-ExtraAdminSdHolderAces | ForEach-Object { "AdminSDHolder grants $($_.Rights) to $($_.Who) (copied to every protected admin account and group)" }
                $rep = @(Get-ExtraReplicationAces)
                $rep | Where-Object { $_.Kind -eq 'delegated' } | ForEach-Object { "$($_.Who) controls objects below the domain root (delegated, reported only): $($_.Right)" }
                $rep | Where-Object { $_.Kind -ne 'delegated' } | Group-Object Who | ForEach-Object { "$($_.Name) may copy every password hash from the domain (DCSync): $(($_.Group | ForEach-Object Right | Sort-Object -Unique) -join ', ') on $dn" } } }
        Fix    = { $dn = (Get-ADDomain).DistinguishedName
            try { Set-ADObject $dn -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop; Ok 'Only administrators can join computers to the domain (quota 0)' } catch { Warn "Machine account quota: $($_.Exception.Message)" }
            $ds = "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,$((Get-ADRootDSE).rootDomainNamingContext)"
            if ("$((Get-ADObject $ds -Properties dsHeuristics).dsHeuristics)") { $r = @(Invoke-AsSystem "Set-ADObject '$ds' -Clear dsHeuristics; 'ok'"); if ($r -contains 'ok') { Ok 'Anonymous LDAP access off (dsHeuristics cleared)' } else { Warn "dsHeuristics: $($r -join ' ')" } }
            $g = Get-ADGroup 'S-1-5-32-554' -Properties member
            foreach ($m in @($g.member | Where-Object { $_ -match 'CN=S-1-1-0,|CN=S-1-5-7,' })) { $r = @(Invoke-AsSystem "Set-ADGroup 'S-1-5-32-554' -Remove @{ member = '$m' }; 'ok'"); if ($r -contains 'ok') { Ok "Removed $(($m -split ',')[0]) from Pre-Windows 2000 Compatible Access" } else { Warn "Pre-Windows 2000 group: $($r -join ' ')" } }
            # What a required service runs as keeps its service names and delegation: without them its clients can no longer sign in to it.
            $need = @(if (Get-Command Get-DcRunAsAccounts -ErrorAction SilentlyContinue) { Get-DcRunAsAccounts | Where-Object Needed | ForEach-Object Name })
            Get-ADUser -Filter 'TrustedForDelegation -eq $true -or TrustedToAuthForDelegation -eq $true' -Properties 'msDS-AllowedToDelegateTo' | ForEach-Object {
                if ($_.SamAccountName -in $need) { Warn "Delegation of $($_.SamAccountName) kept: a required service runs as this account - check it against the README"; return }
                Set-ADAccountControl $_ -TrustedForDelegation $false -TrustedToAuthForDelegation $false
                if ($_.'msDS-AllowedToDelegateTo') { Set-ADUser $_ -Clear 'msDS-AllowedToDelegateTo' }
                Ok "Delegation removed from $($_.SamAccountName)" }
            Get-ADUser -LDAPFilter '(msDS-AllowedToDelegateTo=*)' | Where-Object { $_.SamAccountName -notin $need } | ForEach-Object { Set-ADUser $_ -Clear 'msDS-AllowedToDelegateTo'; Ok "Constrained delegation removed from $($_.SamAccountName)" }
            Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' | ForEach-Object { Set-ADObject $_ -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'; Ok "Resource-based delegation removed from $($_.Name)" }
            Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | ForEach-Object { Set-ADAccountControl $_ -DoesNotRequirePreAuth $false; Ok "Kerberos pre-authentication required for $($_.SamAccountName)" }
            foreach ($u in Get-ExtraCertMappedUsers) { Set-ADUser $u -Clear altSecurityIdentities; Ok "Certificate mapping removed from $($u.SamAccountName) ($($u.altSecurityIdentities -join ' | '))" }
            foreach ($x in Get-ExtraOwnLogonScripts) { if (-not $x.Remove) { Warn "Logon script $($x.Script) of $($x.User.SamAccountName) left in place ($($x.Why)): check it against the README"; continue }
                Set-ADUser $x.User -Clear scriptPath; Ok ("Logon script $($x.Script) removed from $($x.User.SamAccountName) ($($x.Why))" + $(if ($x.Gone) { '' } else { '; the file in NETLOGON is left for you to check' }))
                # what the script starts from a local folder goes (unsigned, not kept) or is reported, as for any start-up removed
                $f = Join-Path "$env:SystemRoot\SYSVOL\domain\scripts" $x.Script
                if (-not $x.Gone -and (Get-Command Get-ScriptCallees -ErrorAction SilentlyContinue)) { Remove-ScriptCallees @(Get-ScriptCallees $f) } }
            foreach ($u in Get-ExtraRoastableUsers) {
                if ($u.SamAccountName -in $need) { Warn "Service principal names of $($u.SamAccountName) kept ($($u.ServicePrincipalName -join ', ')): a required service runs as this account. Give it a long password, there and on the service"; continue }
                Set-ADUser $u -ServicePrincipalNames @{ Remove = @($u.ServicePrincipalName) }; Ok "Removed service principal names from user $($u.SamAccountName) ($($u.ServicePrincipalName -join ', '))" }
            # RemoveAccessRuleSpecific takes exactly this entry; RemoveAccessRule would also cut the rights out of Windows' own entries
            # for the same group (Authenticated Users may read the directory).
            $all = @(Get-ExtraReplicationAces); $rep = @($all | Where-Object { $_.Kind -notin 'product', 'delegated' })
            foreach ($d in @($all | Where-Object { $_.Kind -eq 'delegated' })) { Warn "$($d.Who) controls objects below the domain root ($($d.Right)), left as it is - check that against the README" }
            foreach ($w in @($all | Where-Object { $_.Kind -eq 'product' } | ForEach-Object Who | Sort-Object -Unique)) { Warn "$w may copy every password hash (DCSync), left as it is: it looks like Exchange or a directory sync account - check it" }
            if ($rep) {
                $acl = Get-Acl "AD:\$dn"
                foreach ($r in $rep) { [void]$acl.RemoveAccessRuleSpecific($r.Ace) }
                try { Set-Acl "AD:\$dn" $acl -ErrorAction Stop } catch { Warn "Permissions of ${dn}: $($_.Exception.Message)" }
                $still = @(Get-ExtraReplicationAces | Where-Object { $_.Kind -notin 'product', 'delegated' } | ForEach-Object Who | Sort-Object -Unique); $done = @($rep | ForEach-Object Who | Sort-Object -Unique | Where-Object { $_ -notin $still })
                if ($done) { Ok "Removed directory replication (DCSync) rights from $($done -join ', ')" }
                if ($still) { Warn "Still able to copy every password hash (DCSync): $($still -join ', ') - remove the entry in the Security tab of the domain" } }
            $bad = @(Get-ExtraAdminSdHolderAces | Where-Object { $_.Kind -ne 'product' } | ForEach-Object Who | Sort-Object -Unique)
            if ($bad) {
                # Remove the entries from AdminSDHolder and from every protected object SDProp already copied them to.
                $dn = (Get-ADDomain).DistinguishedName; $holders = Get-ExtraAceHolders
                $targets = @("CN=AdminSDHolder,CN=System,$dn") + @(Get-ADObject -LDAPFilter '(adminCount=1)' | ForEach-Object { $_.DistinguishedName })
                foreach ($t in $targets) {
                    $acl = Get-Acl "AD:\$t"; $hit = @(Select-ExtraAdminSdHolderAces $acl.Access $holders | Where-Object { $_.Who -in $bad })
                    foreach ($a in $hit) { [void]$acl.RemoveAccessRuleSpecific($a.Ace) }
                    if ($hit) { $who = @($hit | ForEach-Object Who | Sort-Object -Unique) -join ', '
                        try { Set-Acl "AD:\$t" $acl -ErrorAction Stop; Ok "Removed $who from the permissions of $t" } catch { Warn "Could not remove $who from the permissions of ${t}: $($_.Exception.Message)" } }
                } } }
    }
    DefaultProfile = @{
        Label  = 'Default user profile (C:\Users\Default\NTUSER.DAT, copied into every new account) and the logon screen''s profile (HKEY_USERS\.DEFAULT, runs as SYSTEM): Run entries, screen savers, COM classes or weakened settings; files in the Default profile''s Word and Excel start-up folders'
        Detect = { Get-ExtraDefaultOfficeStartup | ForEach-Object { "Default profile Office start-up file: $_ (every new account's Word or Excel opens it; its macros run)" }
            Invoke-ExtraProfileHives { param($what, $r) Get-ExtraDefaultProfile $r | ForEach-Object { "${what}: $($_.Key)\$($_.Name) = $($_.Value)" } } }
        Fix    = { foreach ($f in @(Get-ExtraDefaultOfficeStartup)) { Move-ExtraFile $f }
            Invoke-ExtraProfileHives { param($what, $r) foreach ($b in @(Get-ExtraDefaultProfile $r)) {
                    if ($b.Kind -eq 'com') {   # the whole class goes (a .reg copy first), its server file to the quarantine
                        if (-not (Export-ExtraRegKey "$r\$($b.Key)")) { Warn "${what}: COM class $($b.Key) kept, no copy of it could be saved - remove it by hand"; continue }
                        Remove-Item -LiteralPath "$r\$($b.Key)" -Recurse -Force -ErrorAction SilentlyContinue; if ($b.File) { Move-ExtraFile $b.File }
                        Ok "${what}: removed COM class $($b.Key -replace '^.*\\') ($($b.Name) = $($b.Value))"; continue }
                    $ty = @{}; if ($b.Type) { $ty.Type = $b.Type }   # without a type the planted value's own type stays
                    if ($null -ne $b.Safe) { Set-ItemProperty "$r\$($b.Key)" -Name $b.Name -Value $b.Safe @ty } else { Remove-ItemProperty "$r\$($b.Key)" -Name $b.Name -ErrorAction SilentlyContinue }
                    if ($b.Kind -eq 'run') { $f = Get-ExtraCommandFile $b.Value; if ($f -and $f -notmatch '(?i)^C:\\(Windows|Program Files)') { Move-ExtraFile $f } }
                    Ok "${what}: removed $($b.Key)\$($b.Name) ($($b.Value))" } } }
    }
    NetProviders = @{
        Label  = 'Network providers that are not Windows'' own (NetworkProvider\Order: every password typed at sign-in is handed to them)'
        Detect = { Get-ExtraNetProviders | ForEach-Object { "$($_.Name)$(if ($_.Dll) { " -> $($_.Dll)" })$(if ($_.Default) { " (Windows' own is $($_.Default))" } elseif ($_.Ask) { " ($($_.Why))" })" } }
        Fix    = { $all = @(Get-ExtraNetProviders)
            foreach ($x in $all) {
                if ($x.Default) {
                    Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($x.Name)\NetworkProvider" -Name ProviderPath -Value $x.Default -Type ExpandString
                    Ok "Network provider $($x.Name) uses Windows' own DLL again (was: $($x.Dll)); takes effect after a restart"
                    $f = [Environment]::ExpandEnvironmentVariables($x.Dll); if ($f -notmatch '(?i)\\Windows\\') { Move-ExtraFile $f }
                }
                elseif ($x.Ask) { Warn "Network provider $($x.Name) kept ($($x.Why)) - check it against the README: $($x.Dll)" }
            }
            $bad = @($all | Where-Object { -not $_.Default -and -not $_.Ask } | ForEach-Object Name); if (-not $bad) { return }
            Remove-ExtraNetOrderNames $bad
            foreach ($n in $bad) { Ok "Removed network provider $n from the provider order (it was handed every sign-in password)"
                $rk = "HKLM:\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider"
                $dll = [Environment]::ExpandEnvironmentVariables("$((Get-ItemProperty $rk -Name ProviderPath -ErrorAction SilentlyContinue).ProviderPath)")
                if (Test-Path -LiteralPath $rk) { Remove-Item -LiteralPath $rk -Recurse -Force; Ok "Removed the NetworkProvider registration of $n" }
                if ($dll -notmatch '(?i)\\Windows\\') { Move-ExtraFile $dll } } }
    }
    GpScripts = @{
        Label  = 'Local Group Policy startup, shutdown, logon and logoff scripts (scripts.ini / psscripts.ini; Windows sets none)'
        Detect = { Get-ExtraGpScripts | ForEach-Object { "$($_.Scope) $($_.Kind): $($_.Command)   ($($_.File))$(if ($_.Domain) { '   [domain policy: reported only]' })" } }
        Fix    = { $all = @(Get-ExtraGpScripts); $own = @($all | Where-Object { -not $_.Domain })
            # a local script the README or the config names stays, with the list file it is in (and what that list holds besides)
            $keepOwn = @($own | Where-Object { (Test-ExtraReadmeNamesFile $_.Script) -or (Test-ExtraReadmeKeeps "$($_.Kind) script" $null $_.Command) })
            foreach ($x in $keepOwn) { Warn "Kept the local $($x.Kind) script $($x.Command) ($($x.File)): the README or the config names it" }
            $keepFiles = @($keepOwn | Where-Object { -not $_.Key } | ForEach-Object File)
            $own = @($own | Where-Object { $_ -notin $keepOwn -and $_.File -notin $keepFiles })
            # A domain policy's computer start-up / shutdown script list goes when nothing in it is kept (KeepPaths, KeepLogonScripts):
            # the list file is quarantined with its scripts and the policy's version raised. User logon scripts of a domain
            # policy, and lists with a kept script in them, are reported.
            $dom = @($all | Where-Object Domain)
            foreach ($g in @($dom | Group-Object File)) {
                $guid = if ($g.Name -match '(?i)\\Policies\\(\{[0-9A-F-]+\})\\Machine\\Scripts\\') { $Matches[1] }
                $kept = @($g.Group | Where-Object { ((Get-Command Test-KeptFile -ErrorAction SilentlyContinue) -and (Test-KeptFile $_.Script)) -or (Split-Path $_.Script -Leaf) -in @($Cfg.KeepLogonScripts) })
                if (-not $guid -or $kept) { foreach ($x in $g.Group) { Warn "Script from a domain policy left in place - check it in the Group Policy Management console: $($x.Kind) $($x.Command) ($($x.File))" }; continue }
                $calls = @(foreach ($x in $g.Group) { if (Get-Command Get-ScriptCallees -ErrorAction SilentlyContinue) { Get-ScriptCallees $x.Script } })
                Move-ExtraFile $g.Name
                if (Test-Path -LiteralPath $g.Name) { Warn "Could not remove the domain policy script list $($g.Name) - remove the scripts in gpmc.msc"; continue }
                foreach ($x in $g.Group) { Ok "Removed the $($x.Kind) script $($x.Command) from domain policy $guid"; Move-ExtraFile $x.Script }
                if ($calls) { Remove-ScriptCallees $calls }
                if (Get-Command Step-GpoVersion -ErrorAction SilentlyContinue) { [void](Step-GpoVersion $guid) } else { Warn "Domain policy $guid changed: raise its version in gpmc.msc (open and close it), then gpupdate /force" }
            }
            foreach ($f in @($own | Where-Object { -not $_.Key } | ForEach-Object File | Select-Object -Unique)) { Move-ExtraFile $f; Ok "Removed local Group Policy script list $f" }
            foreach ($x in @($own | Where-Object Key)) { Remove-Item -LiteralPath $x.Key -Recurse -Force -ErrorAction SilentlyContinue; Ok "Removed the applied $($x.Kind) script $($x.Command) ($($x.File))" }
            # the scripts themselves: what the lists name, also behind powershell.exe -File. Not Windows' or an installed program's files.
            foreach ($f in @($own | ForEach-Object { $_.Script; Get-LaunchPaths $_.Command } | Select-Object -Unique)) { if ($f -notmatch '(?i)^[a-z]:\\(Windows|Program Files[^\\]*)\\' -or $f -match '(?i)\\System32\\GroupPolicy(Users)?\\') {
                $calls = if (Get-Command Get-ScriptCallees -ErrorAction SilentlyContinue) { @(Get-ScriptCallees $f) }   # what the script starts goes too
                Move-ExtraFile $f; if ($calls) { Remove-ScriptCallees $calls } } }
            if ($own) { gpupdate /target:computer /force | Out-Null }   # the user lists were cleared above: a forced user refresh can ask to sign out
            foreach ($x in @(Get-ExtraGpScripts | Where-Object { -not $_.Domain -and $_.File -notin $keepFiles -and $_.Script -notin @($keepOwn | ForEach-Object Script) })) { Warn "Still there: $($x.Kind) script $($x.Command) ($($x.File))" } }
    }
    AccessibilityAT = @{
        Label  = 'Accessibility tools registered under Accessibility\ATs that are not Windows'' own or start a program outside the Windows folder (they run on the sign-in screen)'
        Detect = { Get-ExtraAccessibilityATs | ForEach-Object { "$($_.Name) -> $("$($_.Exe) $($_.Params)".Trim())" }
            $bad = @(Get-ExtraAccessibilityATs | ForEach-Object Name)
            Get-ExtraAtConfiguration | ForEach-Object { $on = @($_.Names | Where-Object { $_ -in $bad }); if ($on) { "  set to start in $($_.Key): $($on -join ', ')" } } }
        Fix    = { $bad = @(Get-ExtraAccessibilityATs); $gone = @($bad | Where-Object { -not $_.Stock } | ForEach-Object Name)
            foreach ($c in @(Get-ExtraAtConfiguration)) { $keep = @($c.Names | Where-Object { $_ -notin $gone })
                if ($keep.Count -ne $c.Names.Count) { Set-ItemProperty -LiteralPath $c.Key -Name Configuration -Value ($keep -join ',') -Type String; Ok "Accessibility Configuration in $($c.Key): removed $(@($c.Names | Where-Object { $_ -in $gone }) -join ', ')" } }
            # Windows PowerShell 5.1 can report "subkey does not exist" while removing a key tree it does remove: check the result instead.
            foreach ($a in $bad) {
                if ($a.Stock) {   # Windows' own tool (the on-screen keyboard, Narrator) gets its program back
                    Set-ItemProperty -LiteralPath $a.Path -Name StartExe -Value $a.Default -Type $(if ($a.Default -match '%') { 'ExpandString' } else { 'String' })
                    if ($a.Params) { Remove-ItemProperty -LiteralPath $a.Path -Name StartParams -Force -ErrorAction SilentlyContinue }
                    Ok "Accessibility tool $($a.Name) starts Windows' own program again (was: $("$($a.Exe) $($a.Params)".Trim()))"
                } else {
                    Remove-Item -LiteralPath $a.Path -Recurse -Force -ErrorAction SilentlyContinue
                    if (Test-Path -LiteralPath $a.Path) { Warn "Could not remove accessibility tool registration $($a.Name)" } else { Ok "Removed accessibility tool registration $($a.Name) ($($a.Exe))" }
                }
                $f = [Environment]::ExpandEnvironmentVariables(("$($a.Exe)" -replace '^"([^"]+)".*$', '$1'))
                if ($f -and (Test-Path -LiteralPath $f) -and $f -notmatch '(?i)\\Windows\\') {
                    if (Test-ExtraKeepAtProgram $f (Get-FileTrust $f)) { Ok "Kept $f (signed program under Program Files, such as a real screen reader): only its registration was removed" } else { Move-ExtraFile $f } } } }
    }
    ComTasks = @{
        Label  = 'Scheduled tasks (hidden ones too) whose action runs a COM handler DLL from outside Windows / Program Files or an unsigned one (removed), or a missing one (reported)'
        Detect = { Get-ExtraComTasks | ForEach-Object { "$($_.Path)$(if ($_.Hidden) { ' [hidden]' }) -> COM class $($_.ClassId) -> $($_.Dll) ($($_.Why))" } }
        Fix    = { $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
            foreach ($c in @(Get-ExtraComTasks)) {
                # A fresh Windows has stock tasks whose handler file is absent: a missing file alone proves nothing, so it is reported.
                # One that is clearly no stock task goes: at least two signs of Test-ExtraComTaskPlanted, and nothing keeps it.
                $keep = Test-ExtraComTaskKept $c
                if ($keep) { Warn "Kept scheduled task $($c.Path) (COM handler $($c.Dll), $($c.Why)): $keep - check it in Task Scheduler"; continue }
                if ($c.Why -eq 'the file is missing') {
                    $signs = @(Test-ExtraComTaskPlanted $c)
                    if ($signs.Count -lt 2) { Warn "Scheduled task $($c.Path): its COM handler $($c.ClassId) points to $($c.Dll), which is missing - kept; check it in Task Scheduler (View > Show Hidden Tasks)"; continue }
                    Warn "Scheduled task $($c.Path): its COM handler $($c.Dll) is missing and the task is no stock one ($($signs -join '; ')) - removing it"
                }
                Save-ExtraTaskXml $c
                try { $svc.GetFolder($c.Folder).DeleteTask($c.Name, 0) } catch { Invoke-ExtraAsSystem "schtasks.exe /delete /tn `"$($c.Path)`" /f" | Out-Null }
                if (@(Get-ExtraComTasks | Where-Object { $_.Path -eq $c.Path })) { Warn "Could not remove scheduled task $($c.Path) - delete it in Task Scheduler (View > Show Hidden Tasks)"; continue }
                Ok "Removed scheduled task $($c.Path) (COM handler $($c.ClassId) -> $($c.Dll))"
                if (-not @(Get-ExtraComTasks | Where-Object { $_.ClassId -eq $c.ClassId })) {   # no other task uses the class
                    foreach ($k in "HKLM:\SOFTWARE\Classes\CLSID\$($c.ClassId)", "HKLM:\SOFTWARE\WOW6432Node\Classes\CLSID\$($c.ClassId)") { if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force } }
                    Move-ExtraFile $c.Dll
                } } }
    }
    MozillaPrefs = @{
        Label  = 'Firefox / Thunderbird preference files that weaken a security setting (mozilla.cfg and defaults\pref in the program folder, Thunderbird profiles): TLS, OCSP, certificate pinning, HSTS preload, safe browsing, add-on signatures, blocklist and scopes, sandbox, data: URLs, breach alerts, DNS prefetch, remote content, scam detection, external GnuPG; or an AutoConfig file (mozilla.cfg) that starts a program'
        Detect = { Get-ExtraMozillaPrefs | ForEach-Object { "$($_.File) line $($_.Line): $($_.Key) = $($_.Value)" } }
        Fix    = { Get-Process firefox, thunderbird -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
            foreach ($g in @(Get-ExtraMozillaPrefs | Group-Object File)) {
                $p = $g.Name; $t = [IO.File]::ReadAllText($p); $nl = if ($t -match "`r`n") { "`r`n" } else { "`n" }; $ls = $t -split "`r?`n"
                $drop = @{}
                foreach ($b in $g.Group) {
                    if ($b.Run) { if ($b.Manual) { Warn "$p line $($b.Line) starts a program but is part of a statement over several lines: take it out by hand ($($b.Value))" } else { $drop[$b.Line - 1] = $true; Ok "$p : removed line $($b.Line), it starts a program ($($b.Value))" }; continue }
                    $want = Get-ExtraMozSafeValue $MozillaSafePrefs[$b.Key]
                    $ls[$b.Line - 1] = $ls[$b.Line - 1] -replace $MozPrefLine, ('${1}' + $want + '${4}')
                    Ok "$p : $($b.Key) = $want (was $($b.Value))"
                }
                if (-not @($g.Group | Where-Object { -not $_.Manual }).Count) { continue }   # only lines to take out by hand
                if ($drop.Count) { $ls = @(for ($i = 0; $i -lt $ls.Count; $i++) { if (-not $drop[$i]) { $ls[$i] } }) }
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
        Detect = { Get-ExtraTimeProviders | ForEach-Object { "$($_.Name) -> $($_.Dll)" } }
        Fix    = { foreach ($x in @(Get-ExtraTimeProviders)) { Repair-ExtraDllEntry $x DllName 'Time provider' } }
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
        Detect = { Get-ExtraFailureCommands | ForEach-Object { "$($_.Name): $($_.Command)" } }
        Fix    = { foreach ($x in @(Get-ExtraFailureCommands)) { Remove-ItemProperty $x.Key -Name FailureCommand -Force; Ok "Removed the failure command of service $($x.Name) ($($x.Command))" } }
    }
    PrintMonitor = @{
        Label  = 'A print monitor whose driver is not a Windows print monitor'
        Detect = { Get-ExtraPrintMonitors | ForEach-Object { "$($_.Name) -> $($_.Dll)$(if ($_.Ask) { ' (signed by another vendor)' })" } }
        Fix    = { foreach ($x in @(Get-ExtraPrintMonitors)) { Repair-ExtraDllEntry $x Driver 'Print monitor' } }
    }
    SignInHooks = @{
        Label  = 'A user''s registry starts a program or script at every sign-in outside the Run lists (UserInitMprLogonScript, Load, Run; Windows sets none)'
        Detect = { Get-ExtraSignInHooks | ForEach-Object { "$($_.Key -replace '^Registry::', '')\$($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraSignInHooks)) {
                Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force; Ok "Removed $($x.Name) at $($x.Key -replace '^Registry::', '') (was: $($x.Value))"
                $f = Get-ExtraCommandFile $x.Value; if ($f -and $f -notmatch '(?i)^[a-z]:\\(Windows|Program Files[^\\]*)\\') { Move-ExtraFile $f } } }
    }
    CmdAutoRun = @{
        Label  = 'Command Prompt runs a script before every command (AutoRun)'
        Detect = { Get-ExtraCmdAutoRun | ForEach-Object { "$($_.Key -replace '^Registry::', '') = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraCmdAutoRun)) { Remove-ItemProperty $x.Key -Name AutoRun -Force; Ok "Removed Command Processor AutoRun at $($x.Key -replace '^Registry::', '') (was: $($x.Value))" } }
    }
    ActiveSetup = @{
        Label  = 'Active Setup runs a program from outside Windows for every user who signs in'
        Detect = { Get-ExtraActiveSetup | ForEach-Object { "$($_.Name) -> $($_.Stub)" } }
        Fix    = { foreach ($x in @(Get-ExtraActiveSetup)) { Remove-Item -LiteralPath $x.Path -Recurse -Force; Ok "Removed Active Setup $($x.Name) ($($x.Stub))" } }
    }
    RogueWsus = @{
        Label  = 'Windows Update is pointed at a configured update server'
        Detect = { $s = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name WUServer -ErrorAction SilentlyContinue).WUServer
            $u = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name UseWUServer -ErrorAction SilentlyContinue).UseWUServer
            $kept = $s -and (Test-ExtraReadmeNamesHost 'update server' @("$s"))
            if ($s) { "WUServer = $s$(if ($kept) { '   [the README names it: kept]' })" }; if ($u -eq 1 -and -not $kept) { 'UseWUServer = 1' } }
        Fix    = { $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            if (Test-ExtraReadmeNamesHost 'update server' @("$((Get-ItemProperty $k -Name WUServer -ErrorAction SilentlyContinue).WUServer)")) { return }   # the README's own update server
            foreach ($n in 'WUServer', 'WUStatusServer') { Remove-ItemProperty $k -Name $n -ErrorAction SilentlyContinue; Set-ExtraPolFile $k $n }
            if (Test-Path "$k\AU") { Set-ItemProperty "$k\AU" -Name UseWUServer -Value 0 -Type DWord }; Set-ExtraPolFile "$k\AU" UseWUServer 0
            if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).WUServer -or (Get-ItemProperty "$k\AU" -ErrorAction SilentlyContinue).UseWUServer -eq 1) { Warn "Windows Update still uses a configured update server - check $k" }
            else { Ok 'Windows Update no longer uses a configured update server' } }
    }
    GppHistory = @{
        Label  = 'A cached Group Policy preference still holds an encrypted password (cpassword)'
        Detect = { Get-ExtraGppFiles }
        Fix    = { foreach ($f in @(Get-ExtraGppFiles)) {
                if ($f -match '\\Group Policy\\History\\') { Move-ExtraFile $f; continue }   # a cache: Windows writes it again
                # The policy itself: only the password goes. The drive maps, groups and other entries in the same file stay.
                try {
                    $t = Read-ExtraText $f; if ($t.Text -notmatch $GppPassword) { continue }   # SYSVOL shows the same file under two paths
                    $copy = Copy-ExtraFile $f; if (-not $copy) { continue }
                    Write-ExtraFile $f { [IO.File]::WriteAllText($f, [regex]::Replace($t.Text, $GppPassword, ''), $t.Encoding) }
                    Ok "Removed the stored password from the Group Policy preference $f (the file as it was: $copy). Change that account's password too, and check the entry in the Group Policy editor"
                } catch { Warn "Group Policy preference ${f}: $($_.Exception.Message)" } }
            foreach ($f in @(Get-ExtraGppFiles)) { Warn "Still holds a password: $f" } }
    }
    AdminSshKey = @{
        Label  = 'An SSH key in the administrators authorized-keys file is not of an account the README lists (fix removes a key whose comment names somebody else, and keeps one that names nobody)'
        Detect = { Get-ExtraAdminKeys | Where-Object Do | ForEach-Object { "$($_.Line)   ($($_.Why))" } }
        Fix    = { $keys = @(Get-ExtraAdminKeys); $bad = @($keys | Where-Object { $_.Do -eq 'remove' })
            foreach ($k in @($keys | Where-Object { $_.Do -eq 'ask' })) { Warn "SSH key kept, check it ($($k.Why)): $($k.Line)" }
            if (-not $bad) { return }
            $copy = Copy-ExtraFile $ExtraAdminKeyFile; if (-not $copy) { return }
            $keep = @($keys | Where-Object { $_.Do -ne 'remove' } | ForEach-Object Line)
            if ($keep -match '\S') { Write-ExtraFile $ExtraAdminKeyFile { [IO.File]::WriteAllLines($ExtraAdminKeyFile, [string[]]$keep, (New-Object Text.UTF8Encoding($false))) } } else { Remove-Item -LiteralPath $ExtraAdminKeyFile -Force }
            foreach ($k in $bad) { Ok "Removed SSH key ($($k.Why)): $($k.Line)" }
            Ok "The key file as it was: $copy" }
    }
    PsPolicy = @{
        Label  = 'Group Policy sets the PowerShell execution policy to Bypass or Unrestricted'
        Detect = { Get-ExtraPsPolicy | ForEach-Object { "ExecutionPolicy = $($_.Value)$(if ($_.Key -notlike 'HKLM:*') { "   ($($_.Key -replace '^Registry::', ''))" })" } }
        Fix    = { # A policy wins over "-ExecutionPolicy Bypass", and RemoteSigned refuses files marked as downloaded: the later windows of this
            # run and the next run load these scripts, so the mark goes first.
            if ($ExtraHere) { Get-ChildItem $ExtraHere -Filter *.ps1 -Force -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue }
            foreach ($x in @(Get-ExtraPsPolicy)) { Set-ItemProperty $x.Key -Name ExecutionPolicy -Value RemoteSigned -Type String; Set-ExtraPolFile $x.Key ExecutionPolicy RemoteSigned
                Ok "PowerShell execution policy set to RemoteSigned$(if ($x.Key -notlike 'HKLM:*') { " in $($x.Key -replace '^Registry::', '')" })" } }
    }
    AeDebug = @{
        Label  = 'AeDebug Debugger is not a Windows post-mortem debugger (vsjitdebugger, drwtsn32 or WerFault)'
        Detect = { Get-ExtraAeDebug | ForEach-Object { "$($_.Key) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraAeDebug)) { Remove-ItemProperty $x.Key -Name Debugger -Force; Set-ItemProperty $x.Key -Name Auto -Value '0' -Type String -ErrorAction SilentlyContinue; Ok "Removed AeDebug Debugger at $($x.Key) (was: $($x.Value))" } }
    }
    WerHelpers = @{
        Label  = 'Windows Error Reporting loads a helper DLL from outside Windows and Program Files into every program that crashes (RuntimeExceptionHelperModules: the value name is the DLL)'
        Detect = { Get-ExtraWerHelpers | ForEach-Object { "$($_.Key) : $($_.Dll)" } }
        Fix    = { foreach ($x in @(Get-ExtraWerHelpers)) { Remove-ItemProperty -LiteralPath $x.Key -Name $x.Dll -Force; Ok "Removed the error reporting helper module $($x.Dll)"; Move-ExtraFile ([Environment]::ExpandEnvironmentVariables($x.Dll).Trim('"')) } }
    }
    PrintProcessors = @{
        Label  = 'A print processor whose driver is not winprint.dll'
        Detect = { Get-ExtraPrintProcessors | ForEach-Object { "$($_.Name) -> $($_.Dll)$(if ($_.Ask) { ' (signed by another vendor)' })" } }
        Fix    = { foreach ($x in @(Get-ExtraPrintProcessors)) { Repair-ExtraDllEntry $x Driver 'Print processor' } }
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
                if ($x.File -match '(?i)^[a-z]:\\Windows\\AppPatch\\(CustomSDB|Custom(\\Custom64)?)\\[^\\]+\.sdb$' -and (Test-Path -LiteralPath $x.File)) { Move-ExtraFile $x.File }
                elseif ($x.File) { Warn "Left in place, it is not in Windows' folder for shim databases: $($x.File)" }
                Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force -ErrorAction SilentlyContinue   # only this one: the program may have a stock entry too
                if ($x.Sdb) { Remove-Item -LiteralPath $x.Sdb -Recurse -Force -ErrorAction SilentlyContinue }
                Ok "Removed the shim database for $($x.Exe) ($($x.File))" } }
    }
    OpenCommand = @{
        Label  = 'The command that opens programs, scripts or consoles is replaced (exefile, batfile, mscfile, ms-settings ...: runs something else first, or skips UAC), or a common file type (.txt, .ps1, .vbs, .js, .reg, .lnk, .html) opens with a planted class that runs a program outside Windows and Program Files'
        Detect = { Get-ExtraOpenCommands | ForEach-Object { "$($_.Key) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraOpenCommands)) {
                if ($x.Default) { Set-ItemProperty -LiteralPath $x.Key -Name $x.Name -Value $x.Default -Type $(if ($x.Default -match '%\w+%') { 'ExpandString' } else { 'String' }); Ok "$($x.Class) opens the Windows way again (was: $($x.Value))"
                    if ($x.Prog -and (Export-ExtraRegKey $x.Prog)) { foreach ($f in $x.Files) { Move-ExtraFile $f }; Remove-Item -LiteralPath $x.Prog -Recurse -Force -ErrorAction SilentlyContinue; Ok "Removed the planted file class $($x.Prog -replace '^.*\\') (key saved to $ExtraQuarantine)" } }
                elseif ($x.Name) { Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force; Ok "Removed the per-user class of $($x.Class) files (was: $($x.Value))" }
                else { Remove-Item -LiteralPath $x.Key -Recurse -Force; Ok "Removed the per-user open command for $($x.Class) ($($x.Value))" } } }
    }
    StartupFolder = @{
        Label  = 'The Startup folder of a user or of all users points somewhere else (programs there start at every sign-in, unseen)'
        Detect = { Get-ExtraStartupFolders | ForEach-Object { "$($_.Key)\$($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($x in @(Get-ExtraStartupFolders)) { Set-ItemProperty -LiteralPath $x.Key -Name $x.Name -Value $x.Default -Type $x.Type; Ok "$($x.Name) folder back to the Windows default in $($x.Key -replace '^.*\\') (was: $($x.Value))" } }
    }
    OfficeTest = @{
        Label  = 'The "Office test" registry key names a DLL that every Office program loads (Windows and Office never set it)'
        Detect = { Get-ExtraOfficeTest | ForEach-Object { "$($_.Key) = $($_.Dll)" } }
        Fix    = { foreach ($x in @(Get-ExtraOfficeTest)) { Move-ExtraFile $x.Dll; Remove-Item -LiteralPath $x.Key -Recurse -Force; Ok "Removed $($x.Key)" } }
    }
    AmsiOff = @{
        Label  = 'Script scanning (AMSI) switched off for a user, or an AMSI provider that is not Defender'
        Detect = { Get-ExtraAmsi | ForEach-Object { $_.Text } }
        Fix    = { foreach ($x in @(Get-ExtraAmsi)) {
                if ($x.Name) { Remove-ItemProperty -LiteralPath $x.Key -Name $x.Name -Force; Ok "Scripts are scanned again ($($x.Key))" }
                elseif ($x.Dll) {   # Defender's own class points at another DLL: the newest of its folders holds the right one
                    $own = @(@(Get-ChildItem "$env:ProgramData\Microsoft\Windows Defender\Platform" -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | ForEach-Object { "$($_.FullName)\MpOav.dll" }) +
                        "$env:ProgramFiles\Windows Defender\MpOav.dll" | Where-Object { Test-Path -LiteralPath $_ })
                    if ($own) { Set-ItemProperty -LiteralPath $x.Key -Name '(default)' -Value "`"$($own[0])`"" -Type String -ErrorAction SilentlyContinue }
                    if (@(Get-ExtraAmsi | Where-Object { $_.Dll })) { Warn "Defender's script scanner still loads $($x.Dll) - repair Defender by hand (Windows Security, or a Defender update)" }
                    else { Ok "Defender's script scanner loads $($own[0]) again (was: $($x.Dll))"; Move-ExtraFile $x.Dll }
                }
                else { Warn "AMSI provider kept (it may be another antivirus): $($x.Text)" } } }
    }
    VerifierDlls = @{
        Label  = 'Image File Execution Options VerifierDlls (a DLL loaded into that program; Windows sets none)'
        Detect = { foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
                Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
                    $v = (Get-ItemProperty $_.PSPath -Name VerifierDlls -ErrorAction SilentlyContinue).VerifierDlls
                    if ($v) { "$($_.PSChildName) -> $v$(if (Test-ExtraReadmeKeeps "VerifierDlls on $($_.PSChildName) ->" $null "$v") { '   [the README names it: kept]' })" } } } }
        Fix    = { foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
                Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
                    $v = (Get-ItemProperty $_.PSPath -Name VerifierDlls -ErrorAction SilentlyContinue).VerifierDlls
                    if ($v -and -not (Test-ExtraReadmeKeeps "VerifierDlls on $($_.PSChildName) ->" $null "$v")) {
                        Remove-ItemProperty $_.PSPath -Name VerifierDlls -Force; Ok "Removed VerifierDlls on $($_.PSChildName)"
                        # GlobalFlag 0x100 (FLG_APPLICATION_VERIFIER) is what makes Windows load the provider DLL
                        $g = (Get-ItemProperty $_.PSPath -Name GlobalFlag -ErrorAction SilentlyContinue).GlobalFlag
                        $gv = if ("$g" -match '^\d+$') { [int64]"$g" } elseif ("$g" -match '^0x([0-9a-fA-F]+)$') { [Convert]::ToInt64($matches[1], 16) } else { 0 }
                        if ($gv -band 0x100) { $f = $gv -band (-bnot 0x100)
                            if ($f) { Set-ItemProperty $_.PSPath GlobalFlag ([int]$f) -Type DWord } else { Remove-ItemProperty $_.PSPath -Name GlobalFlag -ErrorAction SilentlyContinue }
                            Ok "Cleared the Application Verifier flag (GlobalFlag 0x100) on $($_.PSChildName)" } } } } }
    }
    TaskCopyOut = @{
        Label  = 'A scheduled task''s script or encoded command copies or sends files to a share or a web address (the README names the host: kept)'
        Detect = { Get-ExtraTaskCopyOut | ForEach-Object { "$($_.Task)$(if ($_.File) { " ($($_.File))" } else { ' (encoded command)' }): $($_.Line.Trim())   -> $($_.Host)$(if ($_.Kept) { ' [the README names it: kept]' })" } }
        Fix    = { $all = @(Get-ExtraTaskCopyOut)
            foreach ($x in @($all | Where-Object Kept)) { Ok "Kept: $($x.Task) copies to $($x.Host), which the README names" }
            $bad = @($all | Where-Object { -not $_.Kept })
            if ($bad -and $bad[0].NoReadme) { foreach ($x in $bad) { Warn "No README found, left in place - check it: $($x.Task) copies to $($x.Host): $($x.Line.Trim())" }; return }
            foreach ($g in @($bad | Where-Object File | Group-Object File)) {
                if (Remove-ExtraScriptLines $g.Name @($g.Group | ForEach-Object Index | Select-Object -Unique) $g.Group) { foreach ($x in $g.Group) { Ok "Removed from $($g.Name): $($x.Line.Trim()) (copied to $($x.Host))" } } }
            foreach ($g in @($bad | Where-Object { -not $_.File } | Group-Object Task, B64)) {
                $x0 = $g.Group[0]; $dec = ConvertFrom-ExtraEncodedCommand "$($x0.Action.Execute) $($x0.Action.Arguments)"
                $rest = @(($dec -split '\r?\n|;') | Where-Object { -not (Get-ExtraCopyOutHost $_) -or (Get-ExtraCopyOutHost $_) -notin @($g.Group | ForEach-Object Host) }) -join ';'
                if (-not $rest.Trim()) { Warn "Task $($x0.Task) only copies to $($x0.Host) - remove the task (the task review does when it is planted)"; continue }
                $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($rest))
                try { $p = $x0.Task -replace '[^\\]+$', ''; $n = $x0.Task -replace '^.*\\', ''
                    $t = Get-ScheduledTask -TaskPath $p -TaskName $n -ErrorAction Stop
                    foreach ($a in @($t.Actions)) { if ("$($a.Arguments)".Contains($x0.B64)) { $a.Arguments = "$($a.Arguments)".Replace($x0.B64, $b64) } }
                    Set-ScheduledTask -InputObject $t -ErrorAction Stop | Out-Null
                    foreach ($x in $g.Group) { Ok "Removed from the encoded command of $($x.Task): $($x.Line.Trim()) (copied to $($x.Host))" } }
                catch { Warn "Task $($x0.Task): $($_.Exception.Message) - take the copy to $($x0.Host) out by hand" } } }
    }
    TaskCallOut = @{
        Label  = 'A line in a scheduled task''s script (.cmd, .bat, .ps1) that calls a script or program in ProgramData, a user''s folder or a Temp folder (the README names it, or a script in the job''s own folder: kept)'
        Detect = { Get-ExtraTaskCallOut | ForEach-Object { "$($_.Task)$(if ($_.File) { " ($($_.File))" } else { ' (encoded command)' }): $($_.Line.Trim())   -> $($_.Callee)$(if ($_.Own) { ' [a script in the job''s own folder: kept]' } elseif ($_.Kept) { ' [the README names it: kept]' })" } }
        Fix    = { $all = @(Get-ExtraTaskCallOut); $bad = @($all | Where-Object { -not $_.Kept })
            # a line that also calls a kept script stays as it is
            $keptAt = @($all | Where-Object { $_.Kept -and $_.File } | ForEach-Object { "$($_.File)|$($_.Index)".ToLower() })
            foreach ($x in @($bad | Where-Object { $_.File -and "$($_.File)|$($_.Index)".ToLower() -in $keptAt })) { Warn "Left in place, the line also calls a kept script - check it: $($x.File): $($x.Line.Trim())" }
            $bad = @($bad | Where-Object { -not $_.File -or "$($_.File)|$($_.Index)".ToLower() -notin $keptAt })
            if ($bad -and $bad[0].NoReadme) { foreach ($x in $bad) { Warn "No README found, left in place - check it: $($x.Task) calls $($x.Callee): $($x.Line.Trim())" }; return }
            $keep = @($all | Where-Object Kept | ForEach-Object { $_.Callee.ToLower() })
            foreach ($x in @($bad | Where-Object { -not $_.File })) { Warn "Task $($x.Task): its encoded command calls $($x.Callee) - take it out by hand (or remove the task)" }
            foreach ($g in @($bad | Where-Object File | Group-Object File)) {
                if (-not (Remove-ExtraScriptLines $g.Name @($g.Group | ForEach-Object Index | Select-Object -Unique) $g.Group)) { continue }
                foreach ($x in $g.Group) { Ok "Removed from $($g.Name): $($x.Line.Trim()) (it called $($x.Callee))" } }
            foreach ($c in @($bad | Where-Object File | ForEach-Object Callee | Select-Object -Unique)) { if ($c.ToLower() -notin $keep) { Move-ExtraFile $c } } }
    }
    DomainScripts = @{
        Label  = 'Start-up, shutdown, logon and logoff scripts in domain policies (scripts.ini / psscripts.ini) that the README does not name'
        Detect = { Get-ExtraDomainScripts | ForEach-Object { "Domain policy $($_.Guid) $($_.Part) $($_.Kind): $($_.Command)   ($($_.File))$(if ($_.Kept) { '   [the README names it: kept]' })" } }
        Fix    = { foreach ($g in @(Get-ExtraDomainScripts | Group-Object File)) {
                $drop = @($g.Group | Where-Object { -not $_.Kept }); foreach ($x in @($g.Group | Where-Object Kept)) { Ok "Kept: $($x.Kind) script $($x.Command) of domain policy $($x.Guid) (the README names it)" }
                if (-not $drop) { continue }
                if (-not (Remove-ExtraIniScripts $g.Name @($drop | ForEach-Object { "$($_.Kind)|$($_.Index)" }))) { continue }
                foreach ($x in $drop) { Ok "Removed the $($x.Kind) script $($x.Command) from domain policy $($x.Guid) ($($x.Part))"; Move-ExtraFile $x.Script }
                Step-ExtraGpo $drop[0].Guid $drop[0].Part } }
    }
    GppRunItems = @{
        Label  = 'Group Policy preference items in a domain policy (Registry.xml) that add a Run / RunOnce entry for a program outside Windows and Program Files'
        Detect = { Get-ExtraGppRunItems | ForEach-Object { "Domain policy $($_.Guid) $($_.Part): $($_.Hive)\$($_.Key)\$($_.Name) = $($_.Value)" } }
        Fix    = { foreach ($g in @(Get-ExtraGppRunItems | Group-Object File)) {
                if (-not (Copy-ExtraFile $g.Name)) { continue }
                $x0 = $g.Group[0]; $enc = (Read-ExtraText $g.Name).Encoding
                foreach ($x in $g.Group) { [void]$x.Node.ParentNode.RemoveChild($x.Node) }
                Save-ExtraText $g.Name $x0.Xml.OuterXml $enc
                foreach ($x in $g.Group) { Ok "Removed the preference Run item $($x.Name) = $($x.Value) from domain policy $($x.Guid) ($($x.Part))"
                    if ($x.Hive -match '(?i)HKEY_LOCAL_MACHINE' -and "$((Get-ItemProperty -LiteralPath "HKLM:\$($x.Key)" -ErrorAction SilentlyContinue).($x.Name))" -eq $x.Value) {
                        Remove-ItemProperty -LiteralPath "HKLM:\$($x.Key)" -Name $x.Name -ErrorAction SilentlyContinue; Ok "Removed the Run value $($x.Name) it had written here" }
                    foreach ($f in $x.Files) { Move-ExtraFile $f } }
                Step-ExtraGpo $x0.Guid $x0.Part } }
    }
    Robocopy = @{
        Label  = 'Backup jobs (robocopy in task scripts, task actions and .rcj job files) that delete files (/MIR, /PURGE, /MOV, /MOVE), or copy without permissions, leave files out, make empty copies, never retry or overwrite their log'
        Detect = { Get-ExtraRobocopy | ForEach-Object { $j = $_; foreach ($d in $j.Drop) { "$($j.Where): $d deletes files$(if ($j.Kind -eq 'report') { ' (change it by hand)' })" }; foreach ($n in $j.Notes) { "$($j.Where): $n" } } }
        Fix    = { foreach ($j in @(Get-ExtraRobocopy | Where-Object { $_.Drop })) {
                switch ($j.Kind) {
                    'script' { $r = Read-ExtraText $j.File; $nl = if ($r.Text -match "`r`n") { "`r`n" } else { "`n" }; $lines = [regex]::Split($r.Text, '\r?\n')
                        if ($j.Index -ge $lines.Count -or -not (Copy-ExtraFile $j.File)) { continue }
                        $lines[$j.Index] = Remove-ExtraRobocopySwitches $lines[$j.Index] $j.Drop; Save-ExtraText $j.File ($lines -join $nl) $r.Encoding
                        Ok "$($j.Where): robocopy no longer deletes files ($($j.Drop -join ', ') taken out)" }
                    'job' { $r = Read-ExtraText $j.File; $nl = if ($r.Text -match "`r`n") { "`r`n" } else { "`n" }; if (-not (Copy-ExtraFile $j.File)) { continue }
                        $out = @(foreach ($l in [regex]::Split($r.Text, '\r?\n')) { if ($l -match '^\s*::') { $l; continue }; $n = Remove-ExtraRobocopySwitches $l $j.Drop; if ($n.Trim() -or -not $l.Trim()) { $n } })
                        Save-ExtraText $j.File ($out -join $nl) $r.Encoding; Ok "$($j.Where): robocopy no longer deletes files ($($j.Drop -join ', ') taken out)" }
                    'action' { try { $p = $j.Task -replace '[^\\]+$', ''; $n = $j.Task -replace '^.*\\', ''
                            $t = Get-ScheduledTask -TaskPath $p -TaskName $n -ErrorAction Stop
                            foreach ($a in @($t.Actions)) { if ("$($a.Arguments)" -eq $j.Text) { $a.Arguments = Remove-ExtraRobocopySwitches $j.Text $j.Drop } }
                            Set-ScheduledTask -InputObject $t -ErrorAction Stop | Out-Null; Ok "$($j.Where): robocopy no longer deletes files ($($j.Drop -join ', ') taken out)" }
                        catch { Warn "$($j.Where): $($_.Exception.Message) - take $($j.Drop -join ', ') out by hand" } }
                    default { Warn "$($j.Where): robocopy deletes files ($($j.Drop -join ', ')) - change it by hand" } } } }
    }
    GpExtensions = @{
        Label  = 'A Group Policy client extension (Winlogon\GPExtensions) whose DLL lies outside Windows and Program Files: it is loaded at every policy refresh, as SYSTEM'
        Detect = { Get-ExtraGpExtensions | ForEach-Object { "$($_.Guid) $($_.Name) -> $($_.Dll)$(if ($_.Kept) { '   [the README names it: kept]' })" } }
        Fix    = { foreach ($x in @(Get-ExtraGpExtensions | Where-Object { -not $_.Kept })) {
                if (-not (Export-ExtraRegKey $x.Key)) { continue }
                Move-ExtraFile $x.Dll; Remove-Item -LiteralPath $x.Key -Recurse -Force
                Ok "Removed Group Policy extension $($x.Guid) $($x.Name) (loaded $($x.Dll); key saved to $ExtraQuarantine)" } }
    }
    FtpUsers = @{
        Label  = 'FileZilla Server logins the README does not list (Users, Admins, FtpUsers), the anonymous login, a remark of a login that holds a password, and mount points outside the folders the README gives a login (FtpFolders) or on a whole drive or system folder; in 1.x also what the README gives a login: read only (FtpReadOnly), its networks (FtpNetworks), a session limit (FtpMaxSessions), off (FtpDisabled), and a README login without a password'
        Detect = { Get-ExtraFzLines }
        Fix    = { Repair-ExtraFz }
    }
    IisAnonymous = @{
        Label  = 'IIS web.config rules that let everyone in (<allow users="?"/> or "*", URL authorization Allow ? or *); fixed in folders IisStaffOnly names or the README says only staff, administrators or signed-in people may open'
        Detect = { Get-ExtraIisAnonymous | ForEach-Object { "$($_.File) ($($_.Folder)): $($_.Line)$(if ($_.Why) { "   [staff only: $($_.Why)]" })" } }
        Fix    = { Repair-ExtraIisAnonymous }
    }
    TelemetryCommand = @{
        Label  = 'An AppCompatFlags\TelemetryController entry whose Command is not a Microsoft-signed program in System32 (the compatibility telemetry task starts it as SYSTEM)'
        Detect = { Get-ExtraTelemetryCommands | ForEach-Object { "$($_.Name): $($_.Command) ($($_.Why))$(if ($_.Kept) { '   [the README names it: kept]' })" } }
        Fix    = { foreach ($x in @(Get-ExtraTelemetryCommands | Where-Object { -not $_.Kept })) {
                if (-not (Export-ExtraRegKey $x.Key)) { continue }
                foreach ($f in $x.Files) { Move-ExtraFile $f }; Remove-Item -LiteralPath $x.Key -Recurse -Force
                Ok "Removed telemetry controller entry $($x.Name) (ran $($x.Command); key saved to $ExtraQuarantine)" } }
    }
    SnmpSettings = @{
        Label  = 'SNMP: communities, permitted managers and trap destinations neither SnmpKeep nor the README names, a community that may write, or authentication traps off (fix: removed / READ ONLY / traps on, service restarted; with nothing named only reported)'
        Detect = { Get-ExtraSnmpItems | ForEach-Object { $_.Text } }
        Fix    = { Repair-ExtraSnmp }
    }
}

# Well-known public root CAs and Windows' own roots (anything else in Root is worth a look). Short names as whole words: "UCA" is also in "Education".
$KnownRootCa = '(?i)Microsoft|DigiCert|VeriSign|Symantec|Thawte|GlobalSign|Entrust|GeoTrust|Comodo|Sectigo|USERTrust|AAA Certificate|Baltimore|' +
    'Starfield|Go Daddy|ISRG|QuoVadis|IdenTrust|Certum|Amazon|Google Trust|AddTrust|Class 3 Public Primary|Copyright \(c\) 1997 Microsoft|' +
    'Hotspot 2\.0|Network Solutions|SwissSign|T-TeleSec|Buypass|Actalis|Certigna|HARICA|SSL\.com|Trustwave|SecureTrust|Security Communication|XRamp|Autoridad|VMware|\bCFCA\b|GLOBALTRUST|Chunghwa|Hongkong Post|\bTWCA\b|\bSECOM\b|emSign|e-Szigno|NetLock|\bAtos\b|D-TRUST|TeliaSonera|\bTelia\b|OISTE|WISeKey|AffirmTrust|Izenpe|Firmaprofesional|\bACCV|Microsec|\bUCA\b|\bGDCA\b|vTrus|\bBJCA\b|TrustCor|Staat der Nederlanden|Government Root Certification|Government of Korea|O=U\.S\. Government|COMODO'

# The thumbprints in RemoveRootCerts. Copied from the certificate window they come with spaces and an invisible first character.
function Get-ExtraRootList { @($Cfg.RemoveRootCerts) | Where-Object { $_ } | ForEach-Object { ("$_" -replace '[^\x21-\x7E]', '').ToUpper() } | Select-Object -Unique }

# Registry roots that hold machine and per-user (loaded hives) software settings.
function Get-ExtraSoftwareRoots {
    'HKLM:\SOFTWARE'
    Get-ExtraUserHives | ForEach-Object { "$_\Software" }
}
function Get-ExtraForcedExtensions {
    foreach ($r in Get-ExtraSoftwareRoots) {
        $scope = if ($r -like 'HKLM*') { 'machine policy' } else { "user policy $(($r -split '\\')[1])" }
        foreach ($b in @(@('Chrome', 'Policies\Google\Chrome'), @('Edge', 'Policies\Microsoft\Edge'), @('Brave', 'Policies\BraveSoftware\Brave'))) {
            $k = "$r\$($b[1])\ExtensionInstallForcelist"; $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if ($p) { foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notmatch $ExtraPsProps })) {
                    [pscustomobject]@{ Browser = $b[0]; Scope = $scope; Key = $k; Name = $v.Name; Value = "$($v.Value)"; Id = $null; Json = $null } } }
            # ExtensionSettings does the same (installation_mode force_installed / normal_installed), as one JSON text or a key per extension
            $j = "$((Get-ItemProperty -LiteralPath "$r\$($b[1])" -ErrorAction SilentlyContinue).ExtensionSettings)"
            if ($j.Trim()) { $o = try { $j | ConvertFrom-Json } catch { $null }
                if ($o) { foreach ($v in @($o.PSObject.Properties)) { if ("$($v.Value.installation_mode)" -match '^(force|normal)_installed$') { [pscustomobject]@{ Browser = $b[0]; Scope = $scope; Key = "$r\$($b[1])"; Name = 'ExtensionSettings'; Value = "$($v.Name);$($v.Value.update_url)"; Id = $v.Name; Json = $true } } } } }
            foreach ($s in @(Get-ChildItem -LiteralPath "$r\$($b[1])\ExtensionSettings" -ErrorAction SilentlyContinue)) { $v = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue
                if ("$($v.installation_mode)" -match '^(force|normal)_installed$') { [pscustomobject]@{ Browser = $b[0]; Scope = $scope; Key = "$r\$($b[1])\ExtensionSettings\$($s.PSChildName)"; Name = 'installation_mode'; Value = "$($s.PSChildName);$($v.update_url)"; Id = $s.PSChildName; Json = $null } } }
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
            if ($cur.Notify -and $cur.Notify -ne 'none' -and "$($cur.Name) $($cur.Notify)" -notmatch $ExtraScoring -and -not (Test-ExtraReadmeKeeps 'BITS job' $cur.Name $cur.Notify)) { [pscustomobject]$cur }
        }
    }
}
# Service ImagePaths like  C:\Program Files\Some App\svc.exe -k  without quotes (only paths that contain a space).
function Get-ExtraUnquotedServices {
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
        $p = "$((Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ImagePath)".Trim()
        if (-not $p -or $p.StartsWith('"') -or $p -notmatch '^(?i)([a-z]:\\.*?\.exe)(.*)$') { continue }
        $exe = $Matches[1]; $rest = $Matches[2]
        if ($exe -notmatch ' ' -or "$($k.PSChildName) $p" -match $ExtraScoring) { continue }
        [pscustomobject]@{ Name = $k.PSChildName; Path = $p; Exe = $exe; Args = $rest }
    }
}
# Service DACLs granting a broad group (Everyone, Authenticated Users, Users, Interactive, Anonymous) a right that lets
# it take the service over: change config (DC), write DACL (WD), write owner (WO), delete (SD), generic all/write.
$ExtraBroadSids = 'WD|AU|BU|IU|AN|S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-4|S-1-5-7'
$ExtraServiceRights = [ordered]@{ CC = 0x1; DC = 0x2; LC = 0x4; SW = 0x8; RP = 0x10; WP = 0x20; DT = 0x40; LO = 0x80; CR = 0x100; SD = 0x10000; RC = 0x20000
    WD = 0x40000; WO = 0x80000; GA = 0x10000000; GX = 0x20000000; GW = 0x40000000; GR = 0x80000000L }
# A service's permissions without those rights, or nothing when no broad group has one. The broad group keeps its rights to
# look at the service. A list planted with one entry for Everyone leaves nobody else in it: SYSTEM and Administrators then
# get their Windows defaults back (an empty list would lock everybody out of the service, administrators too).
function Get-ExtraFixedServiceSd([string]$Sd) {
    if ($Sd -notmatch '^D:') { return }
    $dacl, $sacl = $Sd -split '(?=S:)', 2
    $bad = @(); $keep = @(); $system = $false; $admins = $false
    foreach ($m in [regex]::Matches($dacl, '\(([^)]*)\)')) {
        $f = $m.Groups[1].Value -split ';'
        if ($f.Count -lt 6 -or $f[0] -ne 'A') { $keep += $m.Value; continue }
        $has = if ($f[2] -match '^0x') { $n = [Convert]::ToInt64($f[2], 16); @($ExtraServiceRights.Keys | Where-Object { $n -band $ExtraServiceRights[$_] }) }
               else { @($f[2] -split '(..)' | Where-Object { $_ }) }
        if ($f[5] -match "^($ExtraBroadSids)$" -and @($has | Where-Object { $_ -in 'DC', 'WD', 'WO', 'SD', 'GA', 'GW', 'FA', 'KA' })) {
            $bad += "$($f[5]) ($($f[2]))"
            $f[2] = if (@($has | Where-Object { $_ -in 'GA', 'GR', 'FA', 'KA' })) { 'CCLCSWLOCRRC' } else { @($has | Where-Object { $_ -in 'CC', 'LC', 'SW', 'LO', 'CR', 'RC' }) -join '' }
            if ($f[2]) { $keep += "($($f -join ';'))" }
            continue
        }
        $keep += $m.Value
        if ($f[5] -match '^(SY|S-1-5-18)$' -and @($has | Where-Object { $_ -in 'RP', 'GA', 'GX' })) { $system = $true }
        # Defender and a few others: the Windows installer's own account (S-1-5-80-...) may change the service, administrators may not
        if ($f[5] -match '^(BA|S-1-5-32-544|S-1-5-80-.+)$' -and @($has | Where-Object { $_ -in 'WD', 'GA' })) { $admins = $true }
    }
    if (-not $bad) { return }
    if (-not $system) { $keep += '(A;;CCLCSWRPWPDTLOCRRC;;;SY)' }
    if (-not $admins) { $keep += '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' }
    [pscustomobject]@{ Bad = $bad; Fixed = ($dacl -replace '\(.*$', '') + ($keep -join '') + $sacl }
}
# The program file of a service that is not Windows' own, and its folders up to the drive (not the Windows or Program Files folder
# itself): Everyone, Authenticated Users or Users with a right to write, delete or change permissions there can replace what the
# service runs, usually as SYSTEM. Only entries set on the item itself; inherited ones come from a folder that is checked too.
$ExtraFileBroadSids = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users' }
$ExtraWriteMask = 0x500D0046L   # write/append data, delete child, delete, change permissions, take ownership, generic write/all
function Get-ExtraAceSid($Ace) { try { "$($Ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value)" } catch { "$($Ace.IdentityReference)" } }
function Get-ExtraServiceFilePaths([string]$Exe) {
    if ($Exe -notmatch '^[A-Za-z]:\\[^\\]' -or $Exe -match "(?i)^$([regex]::Escape("$env:windir"))\\" -or $Exe -match $ExtraScoring) { return }
    $stop = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:windir) | Where-Object { $_ } | ForEach-Object { "$_".TrimEnd('\') }
    $p = $Exe
    while ($p -match '^[A-Za-z]:\\[^\\]' -and $p -notin $stop) { $p; $p = $p -replace '\\[^\\]+$' }
}
function Get-ExtraServiceFileAces {
    $seen = @{}
    foreach ($svc in @(try { Get-CimInstance Win32_Service -ErrorAction Stop } catch { })) {   # WMI may not answer: the service rights below still get fixed
        if ("$($svc.Name) $($svc.PathName)" -match $ExtraScoring) { continue }
        $exe = Get-ExtraCommandFile "$($svc.PathName)"; if (-not $exe) { continue }
        foreach ($p in @(Get-ExtraServiceFilePaths $exe)) {
            if ($seen.ContainsKey($p) -or -not (Test-Path -LiteralPath $p)) { continue }; $seen[$p] = $true
            $acl = try { Get-Acl -LiteralPath $p -ErrorAction Stop } catch { $null }; if (-not $acl) { continue }
            foreach ($a in @($acl.Access | Where-Object { -not $_.IsInherited -and "$($_.AccessControlType)" -eq 'Allow' -and ([int64]$_.FileSystemRights -band $ExtraWriteMask) })) {
                $sid = Get-ExtraAceSid $a
                if ($ExtraFileBroadSids.ContainsKey($sid)) { [pscustomobject]@{ Service = $svc.Name; Path = $p; Who = $ExtraFileBroadSids[$sid]; Rights = "$($a.FileSystemRights)"; Ace = $a } }
            }
        }
    }
}
# Folders the README keeps or shares (KeepPaths, Shares) and the folders this machine shares: their users save files there, so
# a service's program below one does not make the folder, or a folder above it, read-only.
function Get-ExtraKeptFolders {
    @(@($Cfg.KeepPaths) + @($Cfg.Shares | ForEach-Object { if ($_) { $_.Path } }) +
      @(if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) { Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { $_.Path } }) |
        Where-Object { "$_" -match '^[A-Za-z]:\\[^\\]' } | ForEach-Object { "$_".TrimEnd('\') })
}
function Test-ExtraHoldsKeptFolder([string]$Path, [string[]]$Kept) {
    $p = $Path.TrimEnd('\')
    foreach ($k in @($Kept | Where-Object { $_ })) { if ($k -eq $p -or $k.StartsWith("$p\", [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    $false
}
# The entry a broad group keeps after its write rights go: read and run, with the same inheritance.
function New-ExtraReadRule($Ace) { New-Object Security.AccessControl.FileSystemAccessRule($Ace.IdentityReference, 'ReadAndExecute, Synchronize', $Ace.InheritanceFlags, $Ace.PropagationFlags, 'Allow') }
function Get-ExtraWeakServices {
    foreach ($svc in Get-Service -ErrorAction SilentlyContinue) {
        if ("$($svc.Name) $($svc.DisplayName)" -match $ExtraScoring) { continue }
        $sd = "$(sc.exe sdshow $svc.Name 2>$null)".Trim(); $x = Get-ExtraFixedServiceSd $sd
        if ($x) { [pscustomobject]@{ Name = $svc.Name; Bad = $x.Bad; Fixed = $x.Fixed; Old = $sd } }
    }
}
# Group Policy preference files with a stored password. cpassword="" is normal (a drive map without credentials) and holds none.
$GppPassword = '(?i)\s+cpassword\s*=\s*("[^"]+"|''[^'']+'')'
$GppFolders = 'C:\Windows\SYSVOL', 'C:\ProgramData\Microsoft\Group Policy\History'
function Get-ExtraGppFiles {
    Get-ChildItem $GppFolders -Recurse -Filter *.xml -Force -ErrorAction SilentlyContinue | Where-Object { Select-String -LiteralPath $_.FullName -Pattern $GppPassword -Quiet } | ForEach-Object { $_.FullName }
}
# Every line of the key file that signs in as an administrator over SSH. Do: remove (the comment names somebody who has no account
# here), ask (nobody can tell whose key it is) or empty. The comment is everything after the key: "CORP\kim@laptop", "Kim's laptop".
$ExtraAdminKeyFile = 'C:\ProgramData\ssh\administrators_authorized_keys'
function Get-ExtraAdminKeys {
    if (-not (Test-Path -LiteralPath $ExtraAdminKeyFile)) { return }
    $admins = @($Cfg.Admins | Where-Object { $_ })
    $known = @($admins + @($Cfg.Users) + @(Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object Name) | Where-Object { $_ })
    foreach ($l in [IO.File]::ReadAllLines($ExtraAdminKeyFile)) {
        $do = ''; $why = ''
        if ($l -match '\S' -and $l -notmatch '^\s*#') {
            $c = if ($l -match '(?:^|\s)(?:sk-)?(?:ssh|ecdsa)-[\w@.-]+\s+AAAA[A-Za-z0-9+/=]*(?:\s+(.*))?$') { "$($Matches[1])".Trim() } else { $null }
            if (-not $c) { $do = 'ask'; $why = $(if ($null -eq $c) { 'not a key line' } else { 'no comment says whose it is' }) }
            elseif ($c -match '(?i)^(imported-openssh|rsa|dsa|ecdsa|eddsa|ed25519|ed448|ssh)-key(-\d+)?$') { $do = 'ask'; $why = 'the comment is the one PuTTY gives every key' }
            elseif ($c -match '^(?:[^\\@\s]+\\)?([^\\@\s]+)(@|$)') {
                $n = $Matches[1]
                if ($n -in $admins) { }
                elseif ($n -in $known) { if ($admins) { $do = 'ask'; $why = "$n is not a README administrator" } }
                elseif ($known) { $do = 'remove'; $why = "no account $n here" } else { $do = 'ask'; $why = 'the accounts here could not be read' }
            }
            elseif (-not @($c -split '[\s@\\]+' | Where-Object { $_ -in $known })) { $do = 'ask'; $why = 'the comment names no account' }
        }
        [pscustomobject]@{ Line = $l; Do = $do; Why = $why }
    }
}
# Domain user accounts (not computers, not krbtgt) that carry a service principal name.
function Get-ExtraRoastableUsers {
    Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties ServicePrincipalName | Where-Object { $_.SamAccountName -ne 'krbtgt' }
}
# Members of a domain admin group that are not README administrators. By SID, like CP-Domain.ps1: the built-in Administrator (-500)
# stays, whatever its name, and so do the account this runs as and the members the README's Groups give that group.
$ExtraDcAdminGroups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins'
function Get-ExtraDcAdmins([string]$Group) {
    if (-not (Get-Command Get-ADGroupMember -ErrorAction SilentlyContinue)) { return }
    Get-ADGroupMember $Group -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -notin @($Cfg.Admins) + @(if ($Cfg.Groups) { $Cfg.Groups[$Group] }) + $env:USERNAME -and "$($_.SID)" -notmatch '-500$' }
}
# Domain Admins can be a user's primary group: the directory refuses to remove that membership until another group is the primary one.
function Remove-ExtraDcAdmin([string]$Group, $Member) {
    try { Remove-ADGroupMember $Group -Members $Member -Confirm:$false -ErrorAction Stop; return } catch { $err = $_ }
    if ("$($Member.objectClass)" -ne 'user') { throw $err }
    $rid = ("$((Get-ADGroup $Group -ErrorAction Stop).SID)" -split '-')[-1]; $u = Get-ADUser $Member.SamAccountName -Properties PrimaryGroupID -ErrorAction Stop
    if ("$($u.PrimaryGroupID)" -ne $rid) { throw $err }
    try { Add-ADGroupMember "$("$($Member.SID)" -replace '-\d+$', '')-513" -Members $Member -ErrorAction Stop } catch { }   # Domain Users; usually a member already
    Set-ADUser $u -Replace @{ primaryGroupID = 513 } -ErrorAction Stop
    Remove-ADGroupMember $Group -Members $Member -Confirm:$false -ErrorAction Stop
}
# Enabled domain users the README does not list. The built-in accounts (Administrator, krbtgt, and Guest when the README keeps it) are
# CP-Domain.ps1's, and the account this runs as is always kept.
function Get-ExtraDcUsers {
    if (-not (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { return }
    $listed = @($Cfg.Admins) + @($Cfg.Users) + @($Cfg.Groups.Values | ForEach-Object { $_ })
    # the Users step keeps the account of a required service or task, so this does too
    if ($Cfg -and (Get-Command Get-DcRunAsAccounts -ErrorAction SilentlyContinue)) { $listed += @(Get-DcRunAsAccounts | Where-Object Needed | ForEach-Object Name) }
    Get-ADUser -Filter 'Enabled -eq $true' | Where-Object { $_.SamAccountName -notin $listed + 'krbtgt' + $env:USERNAME -and "$($_.SID)" -notmatch '-(500|502)$' -and
        -not ($Cfg.KeepGuest -and "$($_.SID)" -match '-501$') }
}
# Who an entry on the domain root or AdminSDHolder is for: 'user' (an individual account), 'group' (one made on this domain),
# 'broad' (Domain Users, Everyone ...), 'product' (Exchange, directory sync: reported only), or nothing for Windows' own holders.
function Get-ExtraAceHolders {
    $nb = (Get-ADDomain).NetBIOSName; $h = @{}
    Get-ADUser -Filter * | Where-Object { "$($_.SID)" -notmatch '-(500|502)$' -and $_.SamAccountName -notin 'Administrator', 'krbtgt' } | ForEach-Object { $h["$nb\$($_.SamAccountName)"] = 'user' }
    Get-ADGroup -Filter * | Where-Object { "$($_.SID)" -match '^S-1-5-21-.*-(\d+)$' -and [int64]$Matches[1] -ge 1000 -and $_.SamAccountName -notin 'DnsAdmins', 'DnsUpdateProxy' } | ForEach-Object { $h["$nb\$($_.SamAccountName)"] = 'group' }
    foreach ($k in @($h.Keys)) { if ($k -match '\\(MSOL_|AAD_|ADSync|ADToAADSync|Exchange |Organization Management$|Delegated Setup$)') { $h[$k] = 'product' } }
    foreach ($k in "$nb\Domain Users", "$nb\Domain Guests", "$nb\Domain Computers", 'NT AUTHORITY\Authenticated Users', 'Everyone', 'BUILTIN\Users', 'BUILTIN\Guests', 'NT AUTHORITY\ANONYMOUS LOGON') { $h[$k] = 'broad' }
    $h
}
# Rights that amount to control. For groups only these count: Everyone and Authenticated Users have narrow entries of Windows' own.
function Test-ExtraControlAce($Ace) {
    "$($Ace.ActiveDirectoryRights)" -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner' -or
        ("$($Ace.ActiveDirectoryRights)" -match 'ExtendedRight|WriteProperty' -and "$($Ace.ObjectType)" -in '', '00000000-0000-0000-0000-000000000000')
}
# Allow entries on AdminSDHolder that Windows does not put there: any for an individual user, control for a group made here or a broad
# one. SDProp copies the object's permissions onto every protected admin account and group each hour.
function Select-ExtraAdminSdHolderAces($Access, $Holders) {
    foreach ($a in $Access) {
        $kind = $Holders["$($a.IdentityReference)"]
        if ("$($a.AccessControlType)" -eq 'Allow' -and -not $a.IsInherited -and $kind -and ($kind -eq 'user' -or (Test-ExtraControlAce $a))) { [pscustomobject]@{ Who = "$($a.IdentityReference)"; Kind = $kind; Rights = "$($a.ActiveDirectoryRights)"; Ace = $a } }
    }
}
function Get-ExtraAdminSdHolderAces {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    Select-ExtraAdminSdHolderAces (Get-Acl "AD:\CN=AdminSDHolder,CN=System,$((Get-ADDomain).DistinguishedName)").Access (Get-ExtraAceHolders)
}
# Allow entries on the domain root that give a user, a group made here or a broad group the directory-replication rights
# (Replicating Directory Changes / ... All / ... In Filtered Set, or all extended rights) or full control: enough to pull every
# password hash (DCSync). Windows grants these only to domain controllers and the admin groups.
function Get-ExtraReplicationAces {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $holders = Get-ExtraAceHolders
    $rights = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Replicating Directory Changes All'; '89e95b76-444d-4c62-991a-0facbeda640c' = 'Replicating Directory Changes In Filtered Set' }
    foreach ($a in (Get-Acl "AD:\$((Get-ADDomain).DistinguishedName)").Access) {
        $kind = $holders["$($a.IdentityReference)"]; if ("$($a.AccessControlType)" -ne 'Allow' -or $a.IsInherited -or -not $kind) { continue }
        $r = if ($rights.ContainsKey("$($a.ObjectType)")) { $rights["$($a.ObjectType)"] }
             elseif ("$($a.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner') { "$($a.ActiveDirectoryRights)" }
             elseif ("$($a.ActiveDirectoryRights)" -match 'ExtendedRight' -and "$($a.ObjectType)" -in '', '00000000-0000-0000-0000-000000000000') { 'all extended rights' }
        # A group's right that counts only for the objects below (help desk staff who manage users) copies no password hashes.
        if ($r -and $kind -eq 'group' -and "$($a.PropagationFlags)" -match 'InheritOnly') { $kind = 'delegated' }
        if ($r) { [pscustomobject]@{ Who = "$($a.IdentityReference)"; Kind = $kind; Right = $r; Ace = $a } }
    }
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
# The ports the README's critical services and required programs use, 'TCP/22' -> who needs it: the usual ones, those in the IIS
# configuration, and whatever such a service or program listens on now.
$ExtraServicePorts = @{ sshd = @('TCP/22'); W3SVC = 'TCP/80', 'TCP/443'; ftpsvc = @('TCP/21'); DNS = 'TCP/53', 'UDP/53'; TermService = 'TCP/3389', 'UDP/3389'; LanmanServer = 'TCP/445', 'TCP/139'; SMTPSVC = 'TCP/25', 'TCP/587'
    SNMP = @('UDP/161'); DHCPServer = @('UDP/67'); MSSQLSERVER = @('TCP/1433'); WinRM = 'TCP/5985', 'TCP/5986'; TlntSvr = @('TCP/23'); NfsService = 'TCP/2049', 'UDP/2049', 'TCP/111', 'UDP/111'; LPDSVC = @('TCP/515'); TFTPD = @('UDP/69') }
function Get-ExtraNeededPorts {
    $need = @{}; if (-not $Cfg) { return $need }
    $services = @($GoodServices | Where-Object { $_ -and $_ -notin 'WinDefend', 'MpsSvc', 'BFE', 'EventLog', 'Wecsvc', 'wscsvc', 'Dnscache' })   # the toolkit always protects these seven; none needs a port open
    if ("$($Cfg.RemoteDesktop)" -match '^(req|y)') { $services += 'TermService' }
    if ("$($Cfg.FileSharing)" -match '^(req|y)' -or @($Cfg.Shares | Where-Object { $_ })) { $services += 'LanmanServer' }
    foreach ($s in $services) { foreach ($p in @($ExtraServicePorts[$s])) { if ($p) { $need[$p] = $s } } }
    if (@($services | Where-Object { $_ -in 'W3SVC', 'ftpsvc' })) {
        $c = "$(Get-Content -LiteralPath "$env:windir\System32\inetsrv\config\applicationHost.config" -Raw -ErrorAction SilentlyContinue)"
        foreach ($m in [regex]::Matches($c, 'bindingInformation="[^"]*:(\d+):[^":]*"')) { $need["TCP/$($m.Groups[1].Value)"] = 'IIS' }
    }
    $who = @{}; $wrapped = @{}
    if ($services) { Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -and $_.Name -in $services } | ForEach-Object { $who["$($_.ProcessId)"] = $_.Name; if ("$($_.PathName)" -notmatch '(?i)\\svchost\.exe') { $wrapped["$($_.ProcessId)"] = $_.Name } } }
    if (@($Cfg.RequiredApps | Where-Object { $_ })) { foreach ($p in Get-Process -ErrorAction SilentlyContinue) { foreach ($t in $p.Name, $p.Path, $p.Description, $p.Product) { if ($t -and (Test-Required $t)) { $who["$($p.Id)"] = $p.Name; break } } } }
    if ($who.Count) {   # not what only this computer itself can reach
        $sock = @(foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue) { [pscustomobject]@{ Proto = 'TCP'; Port = [int]$c.LocalPort; Id = "$($c.OwningProcess)"; Local = "$($c.LocalAddress)" } }) +
            @(foreach ($c in Get-NetUDPEndpoint -ErrorAction SilentlyContinue) { [pscustomobject]@{ Proto = 'UDP'; Port = [int]$c.LocalPort; Id = "$($c.OwningProcess)"; Local = "$($c.LocalAddress)" } }) | Where-Object { $_.Local -notmatch '^(127\.|::1$)' }
        # PostgreSQL, Jenkins and others: the service only starts another program, and that one listens
        foreach ($i in @($wrapped.Keys)) { if (@($sock | Where-Object { $_.Id -eq $i })) { $wrapped.Remove($i) } }
        if ($wrapped.Count) { foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) { if ($wrapped["$($p.ParentProcessId)"]) { $who["$($p.ProcessId)"] = $wrapped["$($p.ParentProcessId)"] } } }
        # The DNS server holds 2500 random UDP ports for its own questions: those are not ports somebody connects to.
        $pool = @($sock | Where-Object { $_.Proto -eq 'UDP' -and $_.Port -ge 49152 } | Group-Object Id | Where-Object { $_.Count -gt 10 } | ForEach-Object Name)
        foreach ($c in $sock) { if ($who[$c.Id] -and -not ($c.Proto -eq 'UDP' -and $c.Port -ge 49152 -and $c.Id -in $pool)) { $need["$($c.Proto)/$($c.Port)"] = $who[$c.Id] } }
    }
    $need
}
$ExtraFwPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'
function Get-ExtraPortRules {
    $need = $null
    foreach ($key in 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules', $ExtraFwPolicyKey) {
        $p = Get-ItemProperty $key -ErrorAction SilentlyContinue; if (-not $p) { continue }
        foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notmatch $ExtraPsProps -and $_.Value -is [string] })) {
            $f = @{}; $ports = @()   # several ports are several tokens; a range is LPort2_10=4000-5000
            foreach ($part in $v.Value -split '\|') { $i = $part.IndexOf('='); if ($i -gt 0) { $n = $part.Substring(0, $i); $f[$n] = $part.Substring($i + 1); if ($n -match '^LPort') { $ports += $f[$n] } } }
            # Windows' own rules carry a rule group (EmbedCtxt) or a service/app, a Store app's its package; our own rules start with "CP - ".
            if ($f['Dir'] -ne 'In' -or $f['Action'] -ne 'Allow' -or $f['Active'] -ne 'TRUE' -or $f['App'] -or $f['Svc'] -or $f['EmbedCtxt'] -or $f['AppPkgId'] -or $f['PFN'] -or "$($f['Name'])" -like 'CP - *' -or "$($f['Name'])" -match $ExtraScoring) { continue }
            $num = "$($f['Protocol'])"; $proto = switch ($num) { '6' { 'TCP' } '17' { 'UDP' } '' { 'any protocol' } default { $num } }
            if (-not $ports) { if ($num -notin '', '6', '17' -or $f['LUOwn']) { continue }; $ports = @('any') }   # no port in the rule: every port is open
            if ($null -eq $need) { $need = Get-ExtraNeededPorts }
            $hit = @{}; $whole = $true
            foreach ($q in $ports) {
                $in = @($need.Keys | Where-Object { $np, $nn = $_ -split '/'; $num -eq '' -or $np -eq $proto } | Where-Object { $nn = [int]($_ -split '/')[1]
                    $q -eq 'any' -or $q -eq "$nn" -or ($q -match '^(\d+)-(\d+)$' -and $nn -ge [int]$Matches[1] -and $nn -le [int]$Matches[2]) })
                foreach ($n in $in) { $hit[$n] = $need[$n] }
                if (-not $in -or $q -notmatch '^\d+$') { $whole = $false }
            }
            $limited = [bool]@($f.Keys | Where-Object { $_ -match '^(RA[46]|LA[46]|RPort|IF|IFType|RMauth|RUAuth)' })
            $keep = $hit.Count -and ($whole -or $limited)
            $named = -not $keep -and (Test-ExtraReadmeKeeps 'inbound firewall rule' "$($f['Name'])" '')
            $note = if ($named) { '   (the README names it)' } elseif ($hit.Count) { "   ($(@($hit.Keys | Sort-Object | ForEach-Object { "$_ is needed by $($hit[$_])" }) -join ', ')$(if (-not $keep) { ': the fix opens only that' }))" }
            $keep = $keep -or $named
            [pscustomobject]@{ Id = $v.Name; Name = $f['Name']; Port = $ports -join ','; Protocol = $proto; Policy = $key -eq $ExtraFwPolicyKey; Needed = $hit; Keep = [bool]$keep; Note = $note }
        }
    }
}
function Get-ExtraProxy {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') +
            @(Get-ExtraUserHives | ForEach-Object { "$_\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })
    foreach ($k in $keys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p.ProxyEnable -eq 1 -or "$($p.ProxyServer)".Trim() -or "$($p.AutoConfigURL)".Trim()) { "$($k -replace '^.*::', '') : ProxyEnable=$($p.ProxyEnable) ProxyServer=$($p.ProxyServer) AutoConfigURL=$($p.AutoConfigURL)$(if (Test-ExtraReadmeNamesHost 'proxy server' @("$($p.ProxyServer)", "$($p.AutoConfigURL)")) { '   [the README names it: kept]' })" }
    }
    $w = (netsh winhttp show proxy 2>$null) -join ' '
    if ($w -match 'Proxy Server\(s\)\s*:\s*(\S+)') { $h = $matches[1]; "WinHTTP proxy: $h$(if (Test-ExtraReadmeNamesHost 'WinHTTP proxy server' @($h)) { '   [the README names it: kept]' })" }
}
function Get-ExtraStoreGames {
    $rx = if ($GamePattern) { $GamePattern } else { 'solitaire|minesweeper|mahjong|candy ?crush|bubble ?witch|farm ?heroes|minecraft|roblox|asphalt|march ?of ?empires|hidden ?city|royal ?revolt' }
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match $rx -and $_.Name -notmatch 'XboxIdentityProvider|XboxSpeechToText|XboxGameCallableUI|XboxGameOverlay|XboxGamingOverlay|GamingApp|GamingServices|Xbox\.TCUI' -and -not $_.IsFramework -and
        -not ((Get-Command Test-Required -ErrorAction SilentlyContinue) -and (Test-Required $_.Name)) -and -not (Test-ExtraReadmeKeeps 'program' @($_.Name, ($_.Name -replace '^[^.]+\.', '')) '')
    }
}
# Replaces or appends each safe pref in a Firefox prefs.js (Firefox must be closed: it rewrites prefs.js on exit).
function Set-FirefoxPrefs($Path) {
    $f = Read-ExtraText $Path; $t = $f.Text   # UTF-8: Get-Content would damage an accented folder name in it
    foreach ($k in $FirefoxSafePrefs.Keys) {
        $line = "user_pref(`"$k`", $($FirefoxSafePrefs[$k]));"
        $rx = '(?m)^user_pref\("' + [regex]::Escape($k) + '",.*\);[ \t]*(?=\r?$)'
        if ($t -match $rx) { $t = [regex]::Replace($t, $rx, $line) } else { $t = $t.TrimEnd() + "`n" + $line + "`n" }
    }
    if ($t -ceq $f.Text) { return }
    if (-not (Test-Path -LiteralPath "$Path.cp-backup")) { Copy-Item -LiteralPath $Path "$Path.cp-backup" -Force -ErrorAction Stop }
    Write-ExtraFile $Path { [IO.File]::WriteAllText($Path, $t, $f.Encoding) }
}

# Event log policies (Software\Policies\Microsoft\Windows\EventLog): a ChannelAccess that lets Everyone, anonymous or guests read a
# log (the Security log: any user too), and forwarding to a collector (SubscriptionManager) whose host the README does not name.
$ExtraEventLogPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog'
function Get-ExtraEventLogPolicy {
    foreach ($c in 'Application', 'Security', 'System', 'Setup') {
        $a = "$((Get-ItemProperty "$ExtraEventLogPolicy\$c" -ErrorAction SilentlyContinue).ChannelAccess)"
        $who = if ($c -eq 'Security') { 'WD|AN|BG|BU|AU|IU|NU|S-1-1-0|S-1-5-7|S-1-5-32-545|S-1-5-11|S-1-5-4' } else { 'WD|AN|BG|S-1-1-0|S-1-5-7' }
        if ($a -match "(?i)\(A;[^;)]*;[^;)]*;[^;)]*;[^;)]*;($who)\)") { [pscustomobject]@{ Key = "$ExtraEventLogPolicy\$c"; Name = 'ChannelAccess'; Text = "ChannelAccess of the $c log: $a (gives $($matches[1]) access)" } }
    }
    $k = "$ExtraEventLogPolicy\EventForwarding\SubscriptionManager"; $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if ($p) { foreach ($q in $p.PSObject.Properties) { if ($q.Name -match $ExtraPsProps -or -not "$($q.Value)".Trim()) { continue }
            $srv = if ("$($q.Value)" -match '(?i)Server\s*=\s*(?:https?://)?([^:/,\s]+)') { $matches[1] }
            if ($srv -and (Test-ExtraReadmeKeeps 'event forwarding collector' $srv '')) { continue }
            [pscustomobject]@{ Key = $k; Name = $q.Name; Text = "event forwarding $($q.Name): $($q.Value) (the logs go to $(if ($srv) { $srv } else { 'another computer' }))" } } }
}
# LSA packages whose DLL is missing, unsigned or not signed by Microsoft. Windows' own are skipped by name. The security support
# providers of SecurityProviders\SecurityProviders (one string, names apart by commas; Windows' own is credssp.dll) are loaded by
# LSA too: one there that is not a Microsoft-signed DLL in System32 counts the same.
function Get-ExtraLsaPackages {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $own = 'scecli', 'rassfm', 'msv1_0', 'kerberos', 'wdigest', 'tspkg', 'pku2u', 'schannel', 'cloudap', 'livessp', 'negoexts', 'negotiate', 'ntlm', 'credssp'
    $ssp = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders'
    foreach ($v in @(@($lsa, 'Notification Packages', $false), @($lsa, 'Authentication Packages', $false), @($lsa, 'Security Packages', $false), @("$lsa\OSConfig", 'Security Packages', $true), @($ssp, 'SecurityProviders', $false))) {
        $comma = $v[0] -eq $ssp
        foreach ($n in @(@((Get-ItemProperty $v[0] -ErrorAction SilentlyContinue).($v[1])) | ForEach-Object { if ($comma) { "$_" -split ',' } else { $_ } })) {
            $n = "$n".Trim('"').Trim(); if (-not $n -or ($n -replace '(?i)\.dll$', '') -in $own) { continue }
            $f = if ($n -match '\\') { $n } else { "$env:windir\System32\$($n -replace '\.dll$', '').dll" }
            $why = if (-not (Test-Path -LiteralPath $f)) { 'file not found' } elseif ($comma -and $f -notlike "$env:windir\System32\*") { 'not in System32' } else { $s = Get-AuthenticodeSignature -LiteralPath $f -ErrorAction SilentlyContinue
                if ($s.Status -ne 'Valid') { "signature $($s.Status)" } elseif ($s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { 'not signed by Microsoft' } }
            $kind = if ($comma) { 'Security Provider' } else { $v[1] -replace 's$', '' }
            if ($why -and -not (Test-ExtraReadmeKeeps "LSA $kind" $n $f)) { [pscustomobject]@{ Kind = $kind; Key = $v[0]; Value = $v[1]; Name = $n; File = $f; Why = $why; Osc = $v[2]; Comma = $comma } }
        }
    }
}
# SNMP (when the service is installed): communities, the hosts that may ask (PermittedManagers), trap destinations and
# authentication traps. What the config's SnmpKeep or a README sentence about SNMP (community, manager, trap) names stays; a kept
# community that may write becomes read-only unless SnmpKeep.Write or the README asks for write. Where nothing present is named,
# a list is only reported: the last community is never removed, and an empty PermittedManagers list lets every host ask.
$ExtraSnmpKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters'
$ExtraSnmpRights = @{ 1 = 'NONE'; 2 = 'NOTIFY'; 4 = 'READ ONLY'; 8 = 'READ WRITE'; 16 = 'READ CREATE' }
function Get-ExtraSnmpValues([string]$Key) {
    $p = Get-ItemProperty $Key -ErrorAction SilentlyContinue; if (-not $p) { return }
    foreach ($q in $p.PSObject.Properties) { if ($q.Name -notmatch $ExtraPsProps) { [pscustomobject]@{ Name = $q.Name; Value = $q.Value } } }
}
function Get-ExtraSnmpItems {
    if (-not (Test-Path $ExtraSnmpKey)) { return }
    $keep = if ($Cfg.SnmpKeep -is [System.Collections.IDictionary]) { $Cfg.SnmpKeep } else { @{} }
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $said = @($readme -split '(?<=[.!?;])\s+|\r?\n' | Where-Object { $_ -match '(?i)\bsnmp\b|\bcommunit(y|ies)\b|\btraps?\b|\bmanagers?\b' })
    $named = { param([string]$n, $list) $n = $n.Trim(); if (-not $n) { return $false }
        if (@($list | Where-Object { "$_".Trim() -eq $n }).Count) { return $true }
        $rx = "(?i)(?<![\w.:-])$([regex]::Escape($n))(?![\w:-]|\.\w)"; [bool](@($said | Where-Object { $_ -match $rx }).Count) }
    $comms = @(Get-ExtraSnmpValues "$ExtraSnmpKey\ValidCommunities")
    $cKept = @($comms | Where-Object { & $named $_.Name $keep.Communities })
    foreach ($c in $comms) {
        $r = 0; [void][int]::TryParse("$($c.Value)", [ref]$r); $rn = if ($ExtraSnmpRights.ContainsKey($r)) { $ExtraSnmpRights[$r] } else { "rights $r" }
        $isKept = $cKept -contains $c
        if ($cKept.Count -and -not $isKept) { [pscustomobject]@{ Kind = 'community'; Key = "$ExtraSnmpKey\ValidCommunities"; Value = $c.Name; Do = 'remove'; What = "community '$($c.Name)'"; Text = "community '$($c.Name)' ($rn): neither SnmpKeep nor the README names it" }; continue }
        if ($r -band 24) {
            $rx = "(?i)(?<![\w.:-])$([regex]::Escape($c.Name))(?![\w:-]|\.\w)"
            $write = @($keep.Write | Where-Object { "$_".Trim() -eq $c.Name }).Count -or @($said | Where-Object { $_ -match $rx -and $_ -match '(?i)\bwrit(e|es|ing|able)\b|read[ /-]?create|\bset\b' }).Count
            if (-not $write) { [pscustomobject]@{ Kind = 'community'; Key = "$ExtraSnmpKey\ValidCommunities"; Value = $c.Name; Do = 'readonly'; Text = "community '$($c.Name)' may write ($rn): the fix makes it READ ONLY" }; continue }
        }
        if (-not $cKept.Count) { [pscustomobject]@{ Kind = 'community'; Key = "$ExtraSnmpKey\ValidCommunities"; Value = $c.Name; Do = 'report'; Text = "community '$($c.Name)' ($rn): reported only, neither SnmpKeep nor the README names a community here" } }
    }
    $mans = @(Get-ExtraSnmpValues "$ExtraSnmpKey\PermittedManagers" | Where-Object { "$($_.Value)".Trim() })
    $mKept = @($mans | Where-Object { & $named "$($_.Value)" $keep.Managers })
    foreach ($m in $mans) { if ($mKept -contains $m) { continue }
        if ($mKept.Count) { [pscustomobject]@{ Kind = 'manager'; Key = "$ExtraSnmpKey\PermittedManagers"; Value = $m.Name; Do = 'remove'; What = "permitted manager $($m.Value)"; Text = "permitted manager $($m.Value): neither SnmpKeep nor the README names it" } }
        else { [pscustomobject]@{ Kind = 'manager'; Key = "$ExtraSnmpKey\PermittedManagers"; Value = $m.Name; Do = 'report'; Text = "permitted manager $($m.Value): reported only, neither SnmpKeep nor the README names a manager here" } } }
    $traps = @(foreach ($k in Get-ChildItem "$ExtraSnmpKey\TrapConfiguration" -ErrorAction SilentlyContinue) {
            foreach ($v in Get-ExtraSnmpValues $k.PSPath) { if ("$($v.Value)".Trim()) { [pscustomobject]@{ Key = $k.PSPath; Community = $k.PSChildName; Name = $v.Name; Value = "$($v.Value)" } } } })
    $tKept = @($traps | Where-Object { & $named $_.Value (@($keep.Traps) + @($keep.Managers)) })
    foreach ($t in $traps) { if ($tKept -contains $t) { continue }
        if ($tKept.Count) { [pscustomobject]@{ Kind = 'trap'; Key = $t.Key; Value = $t.Name; Do = 'remove'; What = "trap destination $($t.Value)"; Text = "trap destination $($t.Value) (community $($t.Community)): neither SnmpKeep nor the README names it" } }
        else { [pscustomobject]@{ Kind = 'trap'; Key = $t.Key; Value = $t.Name; Do = 'report'; Text = "trap destination $($t.Value) (community $($t.Community)): reported only, neither SnmpKeep nor the README names a trap destination here" } } }
    $a = (Get-ItemProperty $ExtraSnmpKey -ErrorAction SilentlyContinue).EnableAuthenticationTraps
    if ("$a" -ne '1') { [pscustomobject]@{ Kind = 'authtraps'; Key = $ExtraSnmpKey; Value = 'EnableAuthenticationTraps'; Do = 'set'; Text = "EnableAuthenticationTraps is $(if ($null -eq $a) { 'not set' } else { $a }): a wrong community name sends no trap" } }
}
function Repair-ExtraSnmp {
    $n = 0
    foreach ($x in @(Get-ExtraSnmpItems)) {
        switch ($x.Do) {
            'remove' { Remove-ItemProperty -LiteralPath $x.Key -Name $x.Value -ErrorAction SilentlyContinue; Ok "SNMP: removed $($x.What)"; $n++ }
            'readonly' { Set-ItemProperty -LiteralPath $x.Key -Name $x.Value -Value 4 -Type DWord; Ok "SNMP: community '$($x.Value)' set to READ ONLY"; $n++ }
            'set' { Set-ItemProperty -LiteralPath $x.Key -Name $x.Value -Value 1 -Type DWord; Ok 'SNMP: EnableAuthenticationTraps = 1'; $n++ }
            default { Warn "SNMP $($x.Text) - list what the README names in SnmpKeep and run the fix again" }
        }
    }
    # only a running service: a stopped one stays stopped
    $s = if ($n -and (Get-Command Get-Service -ErrorAction SilentlyContinue)) { Get-Service SNMP -ErrorAction SilentlyContinue }
    if ($s -and "$($s.Status)" -eq 'Running') { try { Restart-Service SNMP -Force -ErrorAction Stop; Ok 'SNMP service restarted' } catch { Warn "SNMP service not restarted: $($_.Exception.Message) - restart it in services.msc" } }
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
# Config ChromeSupervised: the README says Chrome may not get round a web filter or is used by a supervised group. No private
# window, no guest profile, DNS lookups through the computer (not DNS over HTTPS, which a filter does not see), SafeSearch forced.
$ChromeSupervisedPolicy = [ordered]@{ IncognitoModeAvailability = 1; BrowserGuestModeEnabled = 0; DnsOverHttpsMode = 'off'; ForceGoogleSafeSearch = 1 }
# Microsoft Edge policy values that weaken Edge, each back to no policy (Edge's own default): SmartScreen or its unwanted-app check
# off, site isolation off, requests from public sites to the private network allowed, clicking past certificate errors allowed,
# mixed content allowed (DefaultInsecureContentSetting 3). PreventSmartScreenPromptOverride 0 counts only while SmartScreen is off.
# Values a README may want (a home page, PasswordManagerEnabled 0, DefaultPopupsSetting 2) are not looked at.
$EdgeUnsafePolicy = [ordered]@{ SmartScreenEnabled = 0; SmartScreenPuaEnabled = 0; SitePerProcess = 0; InsecurePrivateNetworkRequestsAllowed = 1; TyposquattingCheckerEnabled = 0; SSLErrorOverrideAllowed = 1; DefaultInsecureContentSetting = 3 }
function Get-ExtraEdgeUnsafe {
    foreach ($r in @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') + @(Get-ExtraUserHives | ForEach-Object { "$_\Software" })) {
        $k = "$r\Policies\Microsoft\Edge"; $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; if (-not $p) { continue }
        $scope = if ($r -match 'WOW6432Node') { 'machine policy (32-bit view)' } elseif ($r -like 'HKLM*') { 'machine policy' } else { "user policy $(($r -split '\\')[-2])" }
        $names = @($EdgeUnsafePolicy.Keys | Where-Object { $p.PSObject.Properties[$_] -and "$($p.$_)" -eq "$($EdgeUnsafePolicy[$_])" })
        if ("$($p.SmartScreenEnabled)" -eq '0' -and $p.PSObject.Properties['PreventSmartScreenPromptOverride'] -and "$($p.PreventSmartScreenPromptOverride)" -eq '0') { $names += 'PreventSmartScreenPromptOverride' }
        foreach ($n in $names) { [pscustomobject]@{ Scope = $scope; Key = $k; Name = $n; Value = "$($p.$n)" } }
    }
}
function Get-ExtraChromeSupervised {
    if (-not $Cfg.ChromeSupervised) { return }
    $p = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome' -ErrorAction SilentlyContinue
    foreach ($k in $ChromeSupervisedPolicy.Keys) {
        $w = $ChromeSupervisedPolicy[$k]; $now = if ($p -and $p.PSObject.Properties[$k]) { "$($p.$k)" } else { '(not set)' }
        if ($now -ne "$w") { [pscustomobject]@{ Name = $k; Now = $now; Want = $w; Type = $(if ($w -is [string]) { 'String' } else { 'DWord' }) } }
    }
}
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
    # the hive can be in use: a scoring engine or another tool loading it for a moment, or for minutes this run's own background
    # windows (Windows features and app updates load it for provisioned apps): up to 4 minutes while the file is in use
    # Once it stayed in use for the whole wait, later calls of the same run try only briefly (no second 4 minutes).
    $tries = if ($script:ExtraDefaultHiveBusy) { 6 } else { 48 }
    for ($i = 0; $i -lt $tries; $i++) { $o = & reg.exe load $m $hive 2>&1; if (-not $LASTEXITCODE) { break }
        if ($i -ge 5 -and "$o" -notmatch '(?i)being used by another process|used by another') { break }
        if ($i -eq 5 -and (Get-Command Info -ErrorAction SilentlyContinue)) { Info 'The Default profile hive is in use (another window of this run?): waiting up to 4 minutes for it' }
        Start-Sleep 5 }
    if ($LASTEXITCODE) {
        if ("$o" -match '(?i)being used by another process|used by another') { $script:ExtraDefaultHiveBusy = $true }
        throw "could not load the Default profile hive: $o" }
    $script:ExtraDefaultHiveBusy = $false
    try { & $Do 'Registry::HKEY_USERS\CP_DefaultProfile' }
    finally {   # the registry provider keeps handles until they are collected; unload fails while one is open
        for ($i = 0; $i -lt 5; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload $m 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }
    }
}
# Word (STARTUP) and Excel (XLSTART) open every file in these folders of a profile at start; a new account gets the Default
# profile's. Windows and Office put nothing there. A file the README names or that lies under KeepPaths stays. Only C:\Users\Default
# is read: C:\Users\Default User is a junction to it, so no file is seen twice.
$ExtraDefaultProfileDir = "$env:SystemDrive\Users\Default"
function Get-ExtraDefaultOfficeStartup {
    $seen = @{}
    foreach ($d in 'Excel\XLSTART', 'Word\STARTUP') {
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $ExtraDefaultProfileDir "AppData\Roaming\Microsoft\$d") -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -eq 'desktop.ini' -or $seen.ContainsKey($f.FullName) -or $f.FullName -match $ExtraScoring) { continue }; $seen[$f.FullName] = 1
            if ((Get-Command Test-KeptPath -ErrorAction SilentlyContinue) -and (Test-KeptPath $f.FullName)) { Warn "Kept, the config keeps this folder - check it: Default profile Office start-up file $($f.FullName)"; continue }
            if (Test-ExtraReadmeKeeps 'Office start-up file' $f.Name $f.FullName) { continue }
            $f.FullName
        }
    }
}
# Runs $Do for the Default profile hive (loaded for the call) and for HKEY_USERS\.DEFAULT (the logon screen, SYSTEM).
function Invoke-ExtraProfileHives([scriptblock]$Each) {   # not $Do: inside Invoke-ExtraDefaultHive that name is its own parameter
    Invoke-ExtraDefaultHive { param($r) & $Each 'Default profile' $r }
    & $Each 'Logon screen (HKEY_USERS\.DEFAULT)' 'Registry::HKEY_USERS\.DEFAULT'
}
function Get-ExtraDefaultProfile($Root) { Get-ExtraProfileEntries $Root | Where-Object { "$($_.Name) $($_.Value)" -notmatch $ExtraScoring -and ($_.Kind -notin 'run', 'com' -or -not (Test-ExtraReadmeKeeps "default profile $(if ($_.Kind -eq 'com') { 'COM class' } else { 'Run entry' })" $_.Name $_.Value)) } }
function Get-ExtraProfileEntries($Root) {
    # a screen saver outside Windows: the logon screen's runs as SYSTEM, the Default profile's in every new account
    $scr = (Get-ItemProperty "$Root\Control Panel\Desktop" -ErrorAction SilentlyContinue).'SCRNSAVE.EXE'
    if ($scr -and [Environment]::ExpandEnvironmentVariables("$scr") -notmatch "^$([regex]::Escape($env:windir))\\") {
        [pscustomobject]@{ Key = 'Control Panel\Desktop'; Name = 'SCRNSAVE.EXE'; Value = "$scr"; Kind = 'run' } }
    foreach ($rk in 'Run', 'RunOnce', 'Policies\Explorer\Run') {   # the policy Run list starts its programs at every sign-in too
        $p = Get-ItemProperty "$Root\Software\Microsoft\Windows\CurrentVersion\$rk" -ErrorAction SilentlyContinue; if (-not $p) { continue }
        foreach ($v in $p.PSObject.Properties | Where-Object { $_.Name -notmatch $ExtraPsProps }) {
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
                     @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'Shell', '.'),
                     @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', '^[1-9]'),
                     @('Software\Microsoft\Windows\CurrentVersion\Policies\Associations', 'LowRiskFileTypes', '(?i)\.(exe|bat|cmd|ps1|vbs|js|scr|msi)\b'))) {
        $v = (Get-ItemProperty "$Root\$($w[0])" -ErrorAction SilentlyContinue).($w[1])
        if ($null -ne $v -and "$v" -match $w[2]) { [pscustomobject]@{ Key = $w[0]; Name = $w[1]; Value = "$v"; Kind = 'setting' } }
    }
    # the Startup folder moved out of the account's own profile: everything dropped in that folder starts in every new account
    foreach ($b in @(Get-ExtraStartupRedirect $Root)) { $b }
    # a COM class the profile registers for itself wins over the machine's: the logon screen's (HKEY_USERS\.DEFAULT, the same hive
    # as S-1-5-18) loads as SYSTEM, the Default profile's in every new account. One whose server lies outside Windows and Program Files.
    foreach ($c in @(Get-ChildItem -LiteralPath "$Root\Software\Classes\CLSID" -ErrorAction SilentlyContinue)) {
        foreach ($s in 'InprocServer32', 'LocalServer32') {
            $v = "$((Get-ItemProperty -LiteralPath "$Root\Software\Classes\CLSID\$($c.PSChildName)\$s" -ErrorAction SilentlyContinue).'(default)')".Trim()
            $file = if ($v) { Get-ExtraCommandFile $v }
            if ($file -and (Test-ExtraOutsideTrusted $file)) { [pscustomobject]@{ Key = "Software\Classes\CLSID\$($c.PSChildName)"; Name = $s; Value = $v; Kind = 'com'; File = $file }; break }
        }
    }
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
# The program a command line starts: the quoted part, or everything up to the first program extension. Nothing when that cannot
# be told: the text up to the first space can be the name of an unrelated folder.
function Get-ExtraCommandFile([string]$Cmd) {
    $c = [Environment]::ExpandEnvironmentVariables("$Cmd".Trim())
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '(?i)^(.+?\.(exe|com|cmd|bat|ps1|vbs|vbe|js|jse|wsf|hta|jar|lnk|msc|msi|pif|cpl|dll|scr))(\s|$)') { return $Matches[1] }
    if ($c -notmatch '\s') { $c }
}
# A registry key goes to the quarantine folder as a .reg file before a fix deletes it (reg.exe import puts it back). $false when no
# copy could be made: the key then stays.
function Export-ExtraRegKey([string]$Key) {
    $k = $Key -replace '^Microsoft\.PowerShell\.Core\\', '' -replace '^Registry::', '' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCU:', 'HKEY_CURRENT_USER'
    try {
        [void][IO.Directory]::CreateDirectory($ExtraQuarantine)
        $f = Join-Path $ExtraQuarantine ("reg_$($k -replace '[:\\/*?"<>|{} ]', '_').$(Get-Date -Format 'yyyyMMdd-HHmmss-fff').reg")
        $r = & reg.exe export $k $f /y 2>&1
        if ($LASTEXITCODE) { Warn "Left in place, no copy of $k could be saved: $r"; return $false }
        $true
    } catch { Warn "Left in place, no copy of $k could be saved: $($_.Exception.Message)"; $false }
}
# A path written in full that lies outside Windows (and Program Files, unless -WindowsOnly). A bare file name is not: Windows loads
# it from System32.
function Test-ExtraOutsideTrusted([string]$Path, [switch]$WindowsOnly) {
    $p = [Environment]::ExpandEnvironmentVariables("$Path".Trim().Trim('"'))
    if ($p -notmatch '^[A-Za-z]:\\|^\\\\') { return $false }
    $win = if ($env:windir) { $env:windir } else { 'C:\Windows' }
    $roots = @($win) + $(if (-not $WindowsOnly) { @($env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\Program Files', 'C:\Program Files (x86)') })
    foreach ($r in @($roots | Where-Object { $_ })) { if ($p.StartsWith("$r".TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false } }
    $p -notmatch $ExtraScoring
}
# Group Policy client extensions: Windows' own DLLs are in System32 (or named bare); one elsewhere is loaded by every policy refresh.
function Get-ExtraGpExtensions {
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions') {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue; $dll = "$($p.DllName)".Trim()
            if ($dll -and (Test-ExtraOutsideTrusted $dll)) {
                [pscustomobject]@{ Key = $k.PSPath; Guid = $k.PSChildName; Name = "$($p.'(default)')"; Dll = [Environment]::ExpandEnvironmentVariables($dll).Trim('"')
                    Kept = (Test-ExtraReadmeKeeps 'Group Policy extension' "$($p.'(default)')" $dll) } } } }
}
# A program Windows itself would start: directly in System32 or SysWOW64 (a bare name is looked for in System32) and signed by
# Microsoft. Windows\Temp, Windows\Tasks and every other Windows folder do not count: any user may write to some of them.
function Test-ExtraSystemProgram([string]$File) {
    $f = [Environment]::ExpandEnvironmentVariables("$File".Trim().Trim('"')); $win = if ($env:windir) { $env:windir } else { 'C:\Windows' }
    if ($f -notmatch '[\\/]') { $f = "$win\System32\$f" }
    if ($f -notmatch "(?i)^$([regex]::Escape($win.TrimEnd('\')))\\(System32|SysWOW64)\\[^\\]+$") { return $false }
    (Get-FileTrust $f) -eq 'Microsoft'
}
# Compatibility telemetry starts each TelemetryController entry's Command as SYSTEM. Windows' own entries run a Microsoft program
# in System32 (CompatTelRunner, rundll32, DeviceCensus) with bare DLL names; any other program, and any program or script with a
# full path in the arguments that is not one of those, makes the entry a finding. Files: the ones to quarantine (Move-ExtraFile
# leaves a Microsoft-signed Windows file); Why: what is wrong.
function Get-ExtraTelemetryCommands {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController'
    foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $c = "$((Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).Command)".Trim(); if (-not $c) { continue }
        $e = [Environment]::ExpandEnvironmentVariables($c)
        # Windows' own entries give only an entry point that CompatTelRunner calls in its own DLL (RunUpdate, UpdateSoftwareInventoryW
        # invsvc): bare words, no path, no switch. They stay, unless the first word is a program Windows finds on the PATH.
        if ($e -match '^[A-Za-z_][A-Za-z0-9_]*(\s+[A-Za-z0-9_]+)*$' -and -not (Get-Command -CommandType Application -Name ($e -split '\s+')[0] -ErrorAction SilentlyContinue)) { continue }
        $prog = Get-ExtraCommandFile $e; $why = @()
        if (-not $prog) { $why += 'its program cannot be told' } elseif (-not (Test-ExtraSystemProgram $prog)) { $why += "$prog is not a Microsoft-signed program in System32" }
        $more = @([regex]::Matches($e, '(?i)(?:[a-z]:\\|\\\\)(?:(?![a-z]:\\)[^"<>|*?\r\n])+?\.(exe|dll|com|scr|cmd|bat|ps1|vbs|vbe|js|jse|wsf|hta|cpl|msi)\b') | ForEach-Object { $_.Value } |
            Where-Object { $_ -ne $prog -and -not (Test-ExtraSystemProgram $_) } | Select-Object -Unique)
        if ($more) { $why += "it names $($more -join ', ')" }
        if ($e -match '(?i)https?://|javascript:|\s-e(nc|ncodedcommand)?\s|frombase64') { $why += 'it downloads or runs inline code' }
        if (-not $why) { continue }
        $files = @(@($prog) + $more | Where-Object { $_ -and -not (Test-ExtraSystemProgram $_) } | Select-Object -Unique)
        [pscustomobject]@{ Key = $k.PSPath; Name = $k.PSChildName; Command = $c; Files = $files; Why = ($why -join '; '); Kept = (Test-ExtraReadmeKeeps 'telemetry controller entry' $k.PSChildName $c) } }
}
# ---- FileZilla Server: its own logins and their mount points (users.xml of 1.x, FileZilla Server.xml of 0.9) ----
# The files a FileZilla Server keeps its logins in: 1.x in ProgramData\filezilla-server (or its program folder), 0.9 beside its program.
$ExtraFzWait = 30
function Get-ExtraFzFiles {
    $dirs = @("$env:ProgramData\filezilla-server", "$env:ProgramFiles\FileZilla Server", "${env:ProgramFiles(x86)}\FileZilla Server")
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.PathName)" -match '(?i)filezilla' })) {
        if ("$($s.PathName)" -match '^\s*"?([A-Za-z]:\\[^"]+?\.exe)') { $dirs += Split-Path $Matches[1] } }
    $seen = @{}
    foreach ($d in $dirs) { foreach ($n in 'users.xml', 'FileZilla Server.xml') { $f = Join-Path $d $n
        if (-not $seen.ContainsKey($f.ToLower()) -and (Test-Path -LiteralPath $f)) { $seen[$f.ToLower()] = $true; $f } } }
}
# The FTP logins the README gives: Users, Admins and FtpUsers, without a domain in front.
function Get-ExtraFtpAllowed { @(@($Cfg.Users) + @($Cfg.Admins) + @($Cfg.FtpUsers) + @($Cfg.FtpDisabled) | Where-Object { "$_".Trim() } | ForEach-Object { ("$_".Trim() -split '\\')[-1].ToLower() } | Select-Object -Unique) }
function Read-ExtraFzXml([string]$Text) { $x = New-Object Xml.XmlDocument; $x.PreserveWhitespace = $true; $x.XmlResolver = $null; $x.LoadXml($Text); $x }
function Test-ExtraFtpFolder([string]$Path, [string[]]$Folders) {
    $p = "$Path".Trim().TrimEnd('\', '/'); if (-not $p) { return $false }
    foreach ($f in @($Folders | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().TrimEnd('\', '/') })) {
        if (-not $f) { $f = '/' }
        if ($p -eq $f -or ($f -eq '/' -and $p.StartsWith('/')) -or $p.StartsWith("$f/", 'OrdinalIgnoreCase') -or $p.StartsWith("$f\", 'OrdinalIgnoreCase')) { return $true } }
    $false
}
# The folders on disk a login is given: FtpFolders entries that are drive paths, and drive paths in README sentences that name the
# login and FTP or FileZilla.
function Get-ExtraFtpNamedDirs([string]$Name, [string[]]$Folders, [string]$Readme) {
    @($Folders | Where-Object { "$_".Trim() -match '^[A-Za-z]:\\' } | ForEach-Object { "$_".Trim().TrimEnd('\') })
    if (-not "$Readme".Trim() -or -not "$Name".Trim()) { return }
    foreach ($s in [regex]::Split($Readme, '(?<=[!?;])\s+|(?<=\.)\s+|\r?\n')) {
        if ($s -notmatch "(?i)(?<![\w.-])$([regex]::Escape($Name))(?![\w-])" -or $s -notmatch '(?i)\b(s?ftps?|filezilla)\b') { continue }
        foreach ($m in [regex]::Matches($s, '(?<![\w])[A-Za-z]:\\[^\s"''<>|,;]*')) { $m.Value.TrimEnd('.', ')', '\') } }
}
# A mount whose folder on disk is wider than the folders the login is given: it is none of them and lies inside none, but holds one
# or more. Returns those it holds.
function Get-ExtraFtpWide([string]$Native, [string[]]$Named) {
    $n = [Environment]::ExpandEnvironmentVariables("$Native").Trim().TrimEnd('\'); $Named = @($Named | Where-Object { $_ })
    if (-not $n -or -not $Named -or (Test-ExtraFtpFolder $n $Named)) { return }
    @($Named | Where-Object { $_.StartsWith("$n\", 'OrdinalIgnoreCase') } | Select-Object -Unique)
}
# A mount on an FTP path FtpFolders gives the login (not /) whose folder on disk is named otherwise than the path's last part: the one
# folder inside it with that name, from a README drive path or else from the disk (3 levels down). Nothing when none or more than one.
function Get-ExtraFtpLeafDir([string]$Virtual, [string]$Native, [string[]]$Folders, [string]$Readme) {
    $v = "$Virtual".Trim().TrimEnd('/'); if ($v -notmatch '^/.') { return }
    if (-not @($Folders | Where-Object { "$_".Trim().TrimEnd('/') -eq $v }).Count) { return }
    $leaf = ($v -split '/')[-1]; $n = [Environment]::ExpandEnvironmentVariables("$Native").Trim().TrimEnd('\', '/')
    if (-not $leaf -or -not $n -or ($n -split '[\\/]')[-1] -eq $leaf) { return }
    $hits = @(foreach ($m in [regex]::Matches("$Readme", '(?<![\w])[A-Za-z]:\\[^\s"''<>|,;]*')) { $p = $m.Value.TrimEnd('.', ')', '\')
            if (($p -split '\\')[-1] -eq $leaf -and $p.StartsWith("$n\", 'OrdinalIgnoreCase')) { $p } }) | Select-Object -Unique
    if (-not $hits -and [IO.Directory]::Exists($n)) {
        $level = @($n); $seen = 0
        for ($d = 0; $d -lt 3 -and -not $hits -and $level -and $seen -lt 3000; $d++) { $next = @()
            foreach ($x in $level) { $sub = @(try { [IO.Directory]::GetDirectories($x) } catch { }); $seen += $sub.Count
                foreach ($y in $sub) { if ([IO.Path]::GetFileName($y) -eq $leaf) { $hits += $y } else { $next += $y } } }
            $level = $next }
    }
    if (@($hits).Count -eq 1) { @($hits)[0] }
}
# Whether every entry of a FileZilla allowed_ips list lies inside one of the networks the README gives (IPv4 a.b.c.d or a.b.c.d/n;
# anything else, an IPv6 entry for one, only when written the same). An empty list allows everybody: $false.
function ConvertTo-ExtraIpRange([string]$Text) {
    if ("$Text".Trim() -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$') { return }
    $ip = $null; if (-not [Net.IPAddress]::TryParse($Matches[1], [ref]$ip)) { return }
    $bits = if ($Matches[2]) { [int]$Matches[2] } else { 32 }; if ($bits -gt 32) { return }
    $b = $ip.GetAddressBytes(); $n = ([uint64]$b[0] -shl 24) + ([uint64]$b[1] -shl 16) + ([uint64]$b[2] -shl 8) + [uint64]$b[3]
    $size = [uint64][math]::Pow(2, 32 - $bits); $lo = $n - ($n % $size); [pscustomobject]@{ Low = $lo; High = $lo + $size - 1 }
}
function Test-ExtraIpsInside([string]$Have, [string[]]$Nets) {
    $items = @("$Have" -split '[\s,;]+' | Where-Object { $_ }); if (-not $items) { return $false }
    foreach ($i in $items) { $r = ConvertTo-ExtraIpRange $i
        $in = @($Nets | Where-Object { $w = ConvertTo-ExtraIpRange $_; if ($r -and $w) { $r.Low -ge $w.Low -and $r.High -le $w.High } else { "$_".Trim() -eq $i } }).Count
        if (-not $in) { return $false } }
    $true
}
# A setting of the config for one login: a hashtable by login (any case), or one value for all.
function Get-ExtraFtpSetting($Value, [string]$Name) {
    if ($Value -is [hashtable]) { $k = @($Value.Keys | Where-Object { "$_".ToLower() -eq $Name.ToLower() }) | Select-Object -First 1; if ($k) { $Value[$k] } } else { $Value }
}
function Test-ExtraFtpIn($List, [string]$Name) { [bool]@($List | Where-Object { ("$_".Trim() -split '\\')[-1] -eq $Name }).Count }
# FileZilla Server's own tool that turns a password into the hash users.xml keeps.
$ExtraFzCrypt = ''
function Get-ExtraFzCrypt {
    if ($ExtraFzCrypt) { if (Test-Path -LiteralPath $ExtraFzCrypt) { return $ExtraFzCrypt } else { return } }
    foreach ($d in "$env:ProgramFiles\FileZilla Server", "${env:ProgramFiles(x86)}\FileZilla Server") { $f = Join-Path $d 'filezilla-server-crypt.exe'; if (Test-Path -LiteralPath $f) { return $f } }
}
# A strong random password (never shown, logged or kept): 24 characters, upper and lower case, digits and signs.
function New-ExtraFzPassword {
    $set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?@^_'; $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { do { $b = New-Object byte[] 24; $rng.GetBytes($b); $p = -join @($b | ForEach-Object { $set[$_ % $set.Length] }) } until ($p -cmatch '[A-Z]' -and $p -cmatch '[a-z]' -and $p -match '\d' -and $p -match '[^A-Za-z\d]') } finally { $rng.Dispose() }
    $p
}
# The hash, salt and iterations of a new password from filezilla-server-crypt.exe ("pw", the password on its input); $null when it fails.
function Get-ExtraFzHash([string]$Crypt) {
    $pw = New-ExtraFzPassword
    try { $out = "$($pw | & $Crypt pw 2>$null)" } catch { $out = '' } finally { $pw = $null }
    if ($out -match '--pw\.hash=(\S+)' ) { $h = $Matches[1] } else { return }
    if ($out -match '--pw\.salt=(\S+)') { $s = $Matches[1] } else { return }
    $it = if ($out -match '--pw\.iterations=(\d+)') { $Matches[1] } else { '100000' }
    [pscustomobject]@{ Hash = $h; Salt = $s; Iterations = $it }
}
function Show-ExtraError($m) { Write-Host "  [!] $m" -ForegroundColor Red; if ($Log) { Add-Content $Log "[!] $m" -ErrorAction SilentlyContinue } }
# A child of a 1.x user (null when none) and a new one put where FileZilla writes it (before the first of the later ones).
function Get-ExtraFzChild($User, [string]$Name) { @($User.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq $Name }) | Select-Object -First 1 }
function Add-ExtraFzChild($User, [string]$Name, [string[]]$Before) {
    $e = $User.OwnerDocument.CreateElement($Name, $User.NamespaceURI)
    $at = @(foreach ($b in $Before) { Get-ExtraFzChild $User $b }) | Where-Object { $_ } | Select-Object -First 1
    if ($at) { [void]$User.InsertBefore($e, $at) } else { [void]$User.AppendChild($e) }; $e
}
# A login's remark (0.9 Comments, 1.x description) that holds a password: a word such as password, pwd or kennwort followed by : or =
# and a value, or a word that is the login's own password (0.9 keeps it as MD5, or SHA-512 of password and salt; 1.x's PBKDF2 is not tried).
function Test-ExtraFzRemarkPassword([string]$Text, [string]$Hash, [string]$Salt) {
    if (-not "$Text".Trim()) { return $false }
    if ($Text -match '(?i)(?<![A-Za-z])(password|passwort|passwd|passcode|pass|pwd|pw|kennwort|kennw)\s*[:=]\s*\S') { return $true }
    # The word can stand a few words before its colon: "Password if she forgets: ...", "pwd for the scanner = ...".
    if ($Text -match '(?i)(?<![A-Za-z])(password|passwort|passwd|passcode|pwd|kennwort)(?:\s+[A-Za-z]+){1,4}\s*[:=]\s*\S') { return $true }
    $Hash = "$Hash".Trim(); if ($Hash -notmatch '^([0-9A-Fa-f]{32}|[0-9A-Fa-f]{128})$') { return $false }
    $alg = if ($Hash.Length -eq 32) { [Security.Cryptography.MD5]::Create() } else { [Security.Cryptography.SHA512]::Create() }
    try {
        foreach ($w in @($Text -split '[\s,;]+' | ForEach-Object { $_.Trim('.', '(', ')', '"', "'") } | Where-Object { $_ })) {
            $in = if ($Hash.Length -eq 32) { $w } else { "$w$Salt" }
            if ((-join @($alg.ComputeHash([Text.Encoding]::UTF8.GetBytes($in)) | ForEach-Object { $_.ToString('x2') })) -eq $Hash.ToLower()) { return $true } }
    } finally { $alg.Dispose() }
    $false
}
# Each login: File, Name, Node, Anonymous, Builtin (1.x's own <system user>), Listed (the README gives it), NoList (no user list in
# the config), NoMatch (FtpUsers is empty and no other login of this server is in Users or Admins: those lists are not about this
# server), NoPass, Remark (the node of its remark when that holds a password), and Mounts: Virtual, Native, Node, Broad (a whole drive or a system folder), Allowed ($null without FtpFolders
# for the login, else whether FtpFolders names it; $false too when its folder on disk is wider than the one FtpFolders or the README
# gives), Wide (the folders it holds that the login is given).
function Get-ExtraFzLogins {
    $allowed = @(Get-ExtraFtpAllowed); $ff = if ($Cfg.FtpFolders -is [hashtable]) { $Cfg.FtpFolders } else { @{} }
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $broad = '(?i)^[A-Za-z]:\\?$|^[A-Za-z]:\\(Windows|Users|ProgramData|Program Files( \(x86\))?)\\?$'
    foreach ($f in @(Get-ExtraFzFiles)) {
        $x = try { Read-ExtraFzXml (Read-ExtraText $f).Text } catch { Warn "FileZilla Server ${f}: $($_.Exception.Message)"; continue }
        $old = $x.DocumentElement.LocalName -eq 'FileZillaServer'
        $users = if ($old) { @($x.SelectNodes('/FileZillaServer/Users/User')) } else { @($x.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq 'user' }) }
        $logins = @(foreach ($u in $users) {
            $name = if ($old) { $u.GetAttribute('Name') } else { $u.GetAttribute('name') }
            $mounts = @(if ($old) {
                    $homeDir = @($u.SelectNodes('Permissions/Permission') | Where-Object { "$($_.SelectSingleNode("Option[@Name='IsHome']").InnerText)" -eq '1' } | ForEach-Object { $_.GetAttribute('Dir') }) | Select-Object -First 1
                    foreach ($p in @($u.SelectNodes('Permissions/Permission'))) { $dir = $p.GetAttribute('Dir')
                        $alias = @($p.SelectNodes('Aliases/Alias') | ForEach-Object { $_.InnerText }) | Select-Object -First 1
                        $v = if ("$($p.SelectSingleNode("Option[@Name='IsHome']").InnerText)" -eq '1') { '/' } elseif ($alias) { $alias } elseif ($homeDir -and $dir.StartsWith("$($homeDir.TrimEnd('\'))\", 'OrdinalIgnoreCase')) { '/' + $dir.Substring($homeDir.TrimEnd('\').Length + 1).Replace('\', '/') } else { $dir }
                        [pscustomobject]@{ Virtual = $v; Native = $dir; Node = $p } } }
                else { foreach ($m in @($u.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq 'mount_point' })) {   # 1.x writes new_native_path, older ones native_path
                        $attr = if ("$($m.GetAttribute('new_native_path'))".Trim()) { 'new_native_path' } else { 'native_path' }
                        [pscustomobject]@{ Virtual = $m.GetAttribute('tvfs_path'); Native = $m.GetAttribute($attr); Node = $m; Attr = $attr } } })
            $key = @($ff.Keys | Where-Object { "$_".ToLower() -eq "$name".ToLower() }) | Select-Object -First 1
            $dirs = @(Get-ExtraFtpNamedDirs $name @(if ($key) { $ff[$key] }) $readme)
            foreach ($m in $mounts) { $m | Add-Member NoteProperty Broad ([bool]([Environment]::ExpandEnvironmentVariables("$($m.Native)") -match $broad))
                $wide = @(Get-ExtraFtpWide $m.Native $dirs); if (-not $wide -and $key -and -not $old) { $wide = @(Get-ExtraFtpLeafDir $m.Virtual $m.Native @($ff[$key]) $readme) }
                $m | Add-Member NoteProperty Wide $wide
                $m | Add-Member NoteProperty Allowed $(if ($wide) { $false } elseif ($key) { (Test-ExtraFtpFolder $m.Virtual @($ff[$key])) -or (Test-ExtraFtpFolder $m.Native @($ff[$key])) } else { $null }) }
            $nopass = if ($old) { -not "$($u.SelectSingleNode("Option[@Name='Pass']").InnerText)".Trim() } else { -not @($u.ChildNodes | Where-Object { $_.LocalName -eq 'password' -and $_.GetAttribute('index') -ne '0' -and @($_.ChildNodes | Where-Object { $_.LocalName -eq 'hash' -and "$($_.InnerText)".Trim() }).Count }).Count }
            $rem = if ($old) { $u.SelectSingleNode("Option[@Name='Comments']") } else { @($u.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq 'description' }) | Select-Object -First 1 }
            $hash = if ($old) { "$($u.SelectSingleNode("Option[@Name='Pass']").InnerText)" } else { '' }; $salt = if ($old) { "$($u.SelectSingleNode("Option[@Name='Salt']").InnerText)" } else { '' }
            $secret = if ($rem -and (Test-ExtraFzRemarkPassword "$($rem.InnerText)" $hash $salt)) { $rem } else { $null }
            $n = "$name".ToLower()
            # 1.x settings the README gives a login: read only (FtpReadOnly), the networks it may come from (FtpNetworks), at most N
            # sessions (FtpMaxSessions; unlimited, 0 or empty is no limit) and off (FtpDisabled)
            $ro = @(); $net = $null; $ses = $null; $off = $false
            if (-not $old -and "$name" -notmatch '^<.*>$') {
                if (Test-ExtraFtpIn $Cfg.FtpReadOnly $n) { $ro = @($mounts | Where-Object { "$($_.Node.GetAttribute('access'))" -notin '0', '2' }) }
                $want = @(Get-ExtraFtpSetting $Cfg.FtpNetworks $n | ForEach-Object { "$_" -split '[\s,;]+' } | Where-Object { $_ })
                $ipNode = Get-ExtraFzChild $u 'allowed_ips'; $have = if ($ipNode) { "$($ipNode.InnerText)".Trim() } else { '' }
                if ($want -and -not (Test-ExtraIpsInside $have $want)) { $net = [pscustomobject]@{ Want = ($want -join ' '); Have = $have } }
                $max = 0; $mv = Get-ExtraFtpSetting $Cfg.FtpMaxSessions $n
                if ($null -ne $mv -and [int]::TryParse("$mv", [ref]$max) -and $max -gt 0) { $sn = Get-ExtraFzChild $u 'session_count_limit'; $sv = if ($sn) { "$($sn.InnerText)".Trim() } else { '' }; $cur = 0
                    if (-not ([int]::TryParse($sv, [ref]$cur) -and $cur -gt 0 -and $cur -le $max)) { $ses = [pscustomobject]@{ Want = $max; Have = $(if ($sv) { $sv } else { 'unlimited' }) } } }
                $off = (Test-ExtraFtpIn $Cfg.FtpDisabled $n) -and $u.GetAttribute('enabled') -ne 'false'
            }
            [pscustomobject]@{ File = $f; Name = $name; Node = $u; Xml = $x; Remark = $secret; Anonymous = $n -in 'anonymous', 'ftp' -and $n -notin @($Cfg.FtpUsers | ForEach-Object { "$_".ToLower() })
                Builtin = "$name" -match '^<.*>$'; Listed = $n -in $allowed; NoList = -not $allowed.Count; NoPass = $nopass; Mounts = $mounts; New = -not $old
                ReadOnly = $ro; Network = $net; Sessions = $ses; Disable = $off }
        })
        $noMatch = $allowed.Count -and -not @($Cfg.FtpUsers | Where-Object { "$_".Trim() }).Count -and -not @($logins | Where-Object { -not $_.Builtin -and -not $_.Anonymous -and $_.Listed }).Count
        foreach ($l in $logins) { $l | Add-Member NoteProperty NoMatch ([bool]$noMatch) -PassThru }
    }
}
function Get-ExtraFzLines {
    foreach ($l in @(Get-ExtraFzLogins)) {
        $what = if ($l.Builtin) { $null } elseif ($l.Anonymous) { 'the anonymous login: remove it' } elseif ($l.NoList) { 'check it against the README (no user list in the config)' } elseif ($l.NoMatch) { 'check it against the README (FtpUsers is empty and no login of this server is in Users or Admins)' } elseif (-not $l.Listed) { 'not in the README''s user lists' }
        if ($what) { "$($l.File): login $($l.Name) - $what" }
        elseif (-not $l.Builtin -and $l.NoPass) { "$($l.File): login $($l.Name) has no password$(if ($l.New -and $l.Listed) { ' (the fix gives it a strong random one)' })" }
        if (-not $what -and $l.Listed) {
            foreach ($m in $l.ReadOnly) { "$($l.File): login $($l.Name) mount point $($m.Virtual) may write (access $(if ($m.Node.HasAttribute('access')) { $m.Node.GetAttribute('access') } else { 'not set' })) - the README gives it read only (FtpReadOnly)" }
            if ($l.Network) { "$($l.File): login $($l.Name) may connect from $(if ($l.Network.Have) { $l.Network.Have } else { 'anywhere' }) - the README gives $($l.Network.Want) (FtpNetworks)" }
            if ($l.Sessions) { "$($l.File): login $($l.Name) session limit $($l.Sessions.Have) - the README gives at most $($l.Sessions.Want) (FtpMaxSessions)" }
            if ($l.Disable) { "$($l.File): login $($l.Name) is enabled - the README says it is off (FtpDisabled)" } }
        if (-not $l.Builtin -and $l.Remark) { "$($l.File): login $($l.Name) - its $(if ($l.Remark.LocalName -eq 'description') { 'description' } else { 'comment' }) holds a password: clear it" }
        foreach ($m in @($l.Mounts | Where-Object { $_.Allowed -eq $false -or $_.Broad })) {
            "$($l.File): login $($l.Name) mount point $($m.Virtual) -> $($m.Native)$(if ($m.Wide) { " (wider than the folder the README gives this login: $($m.Wide -join ', '))" } elseif ($m.Allowed -eq $false) { ' (not a folder the README gives this login)' }) $(if ($m.Broad) { '(a whole drive or a system folder)' })".TrimEnd() }
    }
}
function Wait-ExtraService([string]$Name, [int]$Seconds) {
    for ($i = 0; $i -le $Seconds; $i++) { if ("$((Get-Service -Name $Name -ErrorAction SilentlyContinue).Status)" -eq 'Running') { return $true }; if ($i -lt $Seconds) { Start-Sleep 1 } }
    $false
}
# Logins the README does not give and the anonymous login go, a remark that holds a password is cleared (the other remarks stay),
# and with FtpFolders a mount point to a folder not given for that login
# (never a login's last one: the config is checked first). With FtpUsers empty and no login of the server in Users or Admins the
# logins stay with a warning (the README's accounts are not this server's logins: removing them all would leave the FTP server
# nobody may use), and so does a login the README names (the toolkit's Test-ReadmeNamesItem). The file is copied, the service stopped, the file written, the service
# started and the file read back; when the service does not run again the old file goes back.
function Repair-ExtraFz {
    $all = @(Get-ExtraFzLogins)
    foreach ($g in @($all | Group-Object File)) {
        $file = $g.Name; $x = $g.Group[0].Xml; $done = @(); $gone = @()
        foreach ($l in $g.Group) {
            if ($l.Builtin) { continue }
            if ($l.Anonymous -or (-not $l.NoList -and -not $l.NoMatch -and -not $l.Listed -and -not (Test-ExtraReadmeKeeps 'FTP login' $l.Name ''))) { [void]$l.Node.ParentNode.RemoveChild($l.Node); $gone += $l.Name; $done += "login $($l.Name) removed ($(if ($l.Anonymous) { 'anonymous login' } else { 'the README does not list it' }))"; continue }
            if ($l.Remark) { $what = if ($l.Remark.LocalName -eq 'description') { 'description' } else { 'comment' }; $l.Remark.InnerText = ''; $done += "login $($l.Name): its $what cleared (it held a password)" }
            if ($l.NoList) { Warn "FileZilla Server ${file}: no user list in the config - login $($l.Name) left; check it against the README"; continue }
            if ($l.NoMatch) { Warn "FileZilla Server ${file}: FtpUsers is empty and none of its logins is in Users or Admins - login $($l.Name) left; put the FTP logins the README gives in FtpUsers"; continue }
            if (-not $l.Listed) { continue }   # the README names it (warned above)
            # a folder on disk wider than the one the login is given becomes that folder (more than one inside: the mount goes)
            foreach ($m in @($l.Mounts | Where-Object { @($_.Wide).Count -eq 1 })) { $m.Node.SetAttribute($(if ($m.Node.HasAttribute('Dir')) { 'Dir' } elseif ($m.Attr) { $m.Attr } else { 'native_path' }), $m.Wide[0])
                $done += "login $($l.Name): mount point $($m.Virtual) -> $($m.Native) now -> $($m.Wide[0]) (the folder the README gives it)" }
            $bad = @($l.Mounts | Where-Object { $_.Allowed -eq $false -and @($_.Wide).Count -ne 1 })
            if ($bad.Count -and $bad.Count -eq @($l.Mounts).Count) { Warn "FileZilla Server ${file}: none of login $($l.Name)'s mount points is a folder FtpFolders gives it - left; check FtpFolders against the README"; continue }
            foreach ($m in $bad) { [void]$m.Node.ParentNode.RemoveChild($m.Node); $done += "login $($l.Name): mount point $($m.Virtual) -> $($m.Native) removed (not a folder the README gives it)" }
            if (-not $l.New) { continue }
            $u = $l.Node; $later = 'session_count_limit', 'description', 'impersonation', 'methods', 'password'
            foreach ($m in $l.ReadOnly) { if ($m.Node.ParentNode) { $m.Node.SetAttribute('access', '0'); $done += "login $($l.Name): mount point $($m.Virtual) read only (FtpReadOnly)" } }
            if ($l.Network) { $e = Get-ExtraFzChild $u 'allowed_ips'; if (-not $e) { $e = Add-ExtraFzChild $u 'allowed_ips' (@('disallowed_ips', 'session_open_limits') + $later) }
                $e.InnerText = $l.Network.Want; $done += "login $($l.Name): may connect only from $($l.Network.Want) (was $(if ($l.Network.Have) { $l.Network.Have } else { 'anywhere' }); FtpNetworks)" }
            if ($l.Sessions) { $e = Get-ExtraFzChild $u 'session_count_limit'; if (-not $e) { $e = Add-ExtraFzChild $u 'session_count_limit' $later[1..4] }
                $e.InnerText = "$($l.Sessions.Want)"; $done += "login $($l.Name): at most $($l.Sessions.Want) sessions (was $($l.Sessions.Have); FtpMaxSessions)" }
            if ($l.Disable) { $u.SetAttribute('enabled', 'false'); $done += "login $($l.Name): turned off, kept (FtpDisabled)" }
            if ($l.NoPass) {
                $crypt = Get-ExtraFzCrypt
                if (-not $crypt) { Show-ExtraError "FileZilla Server ${file}: login $($l.Name) has no password and filezilla-server-crypt.exe was not found - give it a strong one in FileZilla's administration window"; continue }
                $h = Get-ExtraFzHash $crypt
                if (-not $h) { Show-ExtraError "FileZilla Server ${file}: login $($l.Name) has no password and $crypt gave no hash - give it a strong one in FileZilla's administration window"; continue }
                $ns = $u.NamespaceURI; $pe = $l.Xml.CreateElement('password', $ns); $pe.SetAttribute('index', '1')
                foreach ($kv in @(@('hash', $h.Hash), @('salt', $h.Salt), @('iterations', $h.Iterations))) { $c = $l.Xml.CreateElement($kv[0], $ns); $c.InnerText = $kv[1]; [void]$pe.AppendChild($c) }
                $was = @($u.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq 'password' })
                if ($was) { [void]$u.ReplaceChild($pe, $was[0]); foreach ($w in @($was | Select-Object -Skip 1)) { [void]$u.RemoveChild($w) } } else { [void]$u.AppendChild($pe) }
                $done += "login $($l.Name): had no password, now a strong random one (not shown or kept: set one the README gives in FileZilla's administration window if it needs one)" }
        }
        if (-not $done) { continue }
        $r = Read-ExtraText $file; if (-not (Copy-ExtraFile $file)) { continue }
        $svc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.Name) $($_.DisplayName)" -match '(?i)filezilla' }) | Select-Object -First 1
        $ran = $svc -and "$($svc.Status)" -eq 'Running'
        if ($ran) { try { Stop-Service -Name $svc.Name -Force -ErrorAction Stop } catch { Warn "FileZilla Server: stop of $($svc.Name): $($_.Exception.Message)" } }
        try { Save-ExtraText $file $x.OuterXml $r.Encoding } catch { Warn "FileZilla Server ${file}: not changed: $($_.Exception.Message)"; if ($ran) { Start-Service -Name $svc.Name -ErrorAction SilentlyContinue }; continue }
        if ($ran) {
            try { Start-Service -Name $svc.Name -ErrorAction Stop } catch { }
            if (-not (Wait-ExtraService $svc.Name $ExtraFzWait)) {
                Save-ExtraText $file $r.Text $r.Encoding; try { Start-Service -Name $svc.Name -ErrorAction Stop } catch { }
                Warn "FileZilla Server ${file}: put back as it was - service $($svc.Name) did not run with the change; do by hand: $($done -join '; ')"; continue }
        }
        $back = @(try { Read-ExtraFzXml (Read-ExtraText $file).Text } catch { })
        $still = @(if ($back) { $gone | Where-Object { $n = $_; @($back[0].SelectNodes("//*[local-name()='User' or local-name()='user']") | Where-Object { $_.GetAttribute('Name') -eq $n -or $_.GetAttribute('name') -eq $n }).Count } })
        foreach ($d in $done) { Ok "FileZilla Server ${file}: $d" }
        if ($still) { Warn "FileZilla Server ${file}: login(s) $($still -join ', ') are back after the restart - remove them in FileZilla's administration window" }
        elseif (-not $ran) { Info "FileZilla Server: its service was not running - it reads the new logins when it starts" }
    }
}
# ---- IIS: folders that let everyone in (authorization rules in web.config files) ----
# The site folders: Name (Site/app) and Dir, from "appcmd list vdir"; C:\inetpub\wwwroot when appcmd gives none.
function Get-ExtraIisDirs {
    $ac = "$env:windir\System32\inetsrv\appcmd.exe"; if (-not (Test-Path -LiteralPath $ac)) { return }
    $v = @(& $ac list vdir 2>$null | ForEach-Object { if ("$_" -match '^VDIR "([^"]+)" \(physicalPath:([^)]+)\)') { [pscustomobject]@{ Name = $Matches[1].Trim('/'); Dir = [Environment]::ExpandEnvironmentVariables($Matches[2]).TrimEnd('\') } } })
    if ($v) { $v } else { [pscustomobject]@{ Name = 'Default Web Site'; Dir = 'C:\inetpub\wwwroot' } }
}
# A folder the README says only staff, administrators or signed-in people may open: a sentence that names the folder (its last part,
# at least 3 letters) as a word and says "only" within a few words of staff / employees / administrators / signed in / logged in
# (not a sentence about who may change it). A site or virtual directory root counts only by IisStaffOnly.
function Test-ExtraIisStaffOnly([string]$Dir, [string]$Virtual, [string]$Readme, [switch]$Root) {
    foreach ($s in @($Cfg.IisStaffOnly | Where-Object { "$_".Trim() })) { $s = "$s".Trim()
        if ($s -match '^[A-Za-z]:\\') { $s = $s.TrimEnd('\'); if ($Dir -eq $s -or $Dir.StartsWith("$s\", 'OrdinalIgnoreCase')) { return 'config IisStaffOnly' } }
        else { $s = $s.Replace('\', '/').Trim('/'); if ($Virtual -eq $s -or $Virtual.StartsWith("$s/", 'OrdinalIgnoreCase')) { return 'config IisStaffOnly' } } }
    $leaf = ($Virtual.Trim('/') -split '/')[-1]; if ($Root -or -not $Readme -or $leaf.Length -lt 3) { return }   # a site's own name is in many sentences: a site root only by IisStaffOnly
    $who = '(staff|employees|administrators|admins|signed[- ]in|logged[- ]in|authenticated)'
    foreach ($s in [regex]::Split($Readme, '[.!?](?=\s)|\r?\n')) {
        if ($s -notmatch "(?i)(?<![\w-])$([regex]::Escape($leaf))(?![\w-])") { continue }
        if ($s -match '(?i)\b(chang|edit|modif|writ|upload|delet)\w*' -and $s -notmatch '(?i)\b(open|view|see|read|access|brows|visit)\w*') { continue }   # who may change it, not who may open it
        if ($s -match "(?i)\bonly\b(\W+\w+){0,6}?\W+$who\b|\b$who(\W+\w+){0,4}?\W+only\b") { return "the README: $($s.Trim())" } }
}
# Rules in a web.config that let anyone in: <allow users="?"/> or "*" (ASP.NET) and <add accessType="Allow" users="?"/> or "*" (IIS URL
# authorization). File, Folder (Site/path), Line, Kind and Why (why the folder is staff only; empty: reported only).
$ExtraIisAllowRx = '(?i)<allow\b(?=[^>]*\busers\s*=\s*["'']\s*[?*]\s*["''])[^>]*/>', '(?i)<add\b(?=[^>]*\baccessType\s*=\s*["'']Allow["''])(?=[^>]*\busers\s*=\s*["'']\s*[?*]\s*["''])[^>]*/>'
function Get-ExtraIisAnonymous {
    $dirs = @(Get-ExtraIisDirs | Sort-Object { $_.Dir.Length } -Descending)
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $seen = @{}
    foreach ($d in $dirs) { foreach ($w in @(Get-ChildItem -LiteralPath $d.Dir -Recurse -Filter web.config -File -Force -ErrorAction SilentlyContinue)) {
        $f = $w.FullName; if ($seen.ContainsKey($f.ToLower())) { continue }; $seen[$f.ToLower()] = $true
        $dir = (Split-Path $f).TrimEnd('\', '/'); $v = @($dirs | Where-Object { $dir -eq $_.Dir -or $dir.StartsWith("$($_.Dir)\", 'OrdinalIgnoreCase') -or $dir.StartsWith("$($_.Dir)/", 'OrdinalIgnoreCase') }) | Select-Object -First 1
        $virt = if ($v) { ($v.Name + ($dir.Substring($v.Dir.Length) -replace '[\\/]', '/')).Trim('/') } else { $dir }
        $t = (Read-ExtraText $f).Text
        for ($k = 0; $k -lt $ExtraIisAllowRx.Count; $k++) { foreach ($m in [regex]::Matches($t, $ExtraIisAllowRx[$k])) {
            [pscustomobject]@{ File = $f; Folder = $virt; Line = $m.Value; Kind = $k; Why = "$(Test-ExtraIisStaffOnly $dir $virt $readme -Root:($v -and $dir -eq $v.Dir))" } } } } }
}
function Repair-ExtraIisAnonymous {
    foreach ($g in @(Get-ExtraIisAnonymous | Where-Object Why | Group-Object File)) {
        $r = Read-ExtraText $g.Name; $t = $r.Text
        for ($k = 0; $k -lt $ExtraIisAllowRx.Count; $k++) { $t = [regex]::Replace($t, $ExtraIisAllowRx[$k], $(if ($k) { '<add accessType="Deny" users="?" />' } else { '<deny users="?" />' })) }
        try { [void]([xml]$t) } catch { Warn "$($g.Name): would not load after the change - left; take out by hand: $(@($g.Group | ForEach-Object Line) -join ' ')"; continue }
        if (-not (Copy-ExtraFile $g.Name)) { continue }
        Save-ExtraText $g.Name $t $r.Encoding
        foreach ($x in $g.Group) { Ok "$($x.File) ($($x.Folder)): $($x.Line) replaced by a rule that keeps anonymous visitors out ($($x.Why))" } }
}
# ---- What scheduled tasks run: their scripts (.cmd, .bat, .ps1) line by line, and -EncodedCommand decoded ----
# An -EncodedCommand (also -enc, -e, -ec) is base64 of UTF-16LE text. Returns the text, or nothing.
$ExtraEncRx = '(?i)(?:^|\s)[-/]e(?:c|n|nc|nco|ncodedcommand|ncodedc\w*)?\s+["'']?([A-Za-z0-9+/]{8,}={0,2})'
function ConvertFrom-ExtraEncodedCommand([string]$Cmd) {
    if ($Cmd -notmatch $ExtraEncRx) { return }
    try { $t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Matches[1])); if ($t -match '[\x20-\x7E]{4}') { $t } } catch { }
}
# Each line a task runs: Task, File (the script, or '' for an encoded command), B64 (the encoded text), Index (the line's place) and
# Line. The decoded text is split at line ends and at ';'. Scripts are read once, also when several tasks start them.
function Get-ExtraTaskScriptLines {
    $seen = @{}
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $tn = "$($t.TaskPath)$($t.TaskName)"; if ($tn -match $ExtraScoring) { continue }
        foreach ($a in @($t.Actions | Where-Object { $_ -and $_.Execute })) {
            $cmd = [Environment]::ExpandEnvironmentVariables("$($a.Execute) $($a.Arguments)")
            $dec = ConvertFrom-ExtraEncodedCommand $cmd; $b64 = if ($dec -and $cmd -match $ExtraEncRx) { $Matches[1] }
            if ($dec) { $i = 0; foreach ($l in ($dec -split '\r?\n|;')) { [pscustomobject]@{ Task = $tn; File = ''; B64 = $b64; Index = $i; Line = $l; Action = $a }; $i++ } }
            foreach ($m in [regex]::Matches($cmd, '(?i)(?:[a-z]:\\|\\\\)(?:(?![a-z]:\\)[^"<>|*?\r\n])+?\.(cmd|bat|ps1)\b')) {
                $f = $m.Value; if ($seen.ContainsKey($f.ToLower()) -or $f -match $ExtraScoring -or -not (Test-Path -LiteralPath $f)) { continue }; $seen[$f.ToLower()] = $true
                $lines = @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue)
                for ($i = 0; $i -lt $lines.Count; $i++) { [pscustomobject]@{ Task = $tn; File = $f; B64 = ''; Index = $i; Line = "$($lines[$i])"; Action = $a }
                    $d2 = ConvertFrom-ExtraEncodedCommand "$($lines[$i])"
                    if ($d2) { foreach ($l in ($d2 -split '\r?\n|;')) { [pscustomobject]@{ Task = $tn; File = $f; B64 = ''; Index = $i; Line = "$l"; Action = $a; Decoded = $true } } } } } } }
}
# A line that copies or sends files to a share (\\host\...) or a web or FTP address: the host it goes to, else nothing.
function Get-ExtraCopyOutHost([string]$Line) {
    if ($Line -match '^\s*(@?rem\b|::|#)') { return }
    if ($Line -notmatch '(?i)\b(copy|xcopy|robocopy|move|Copy-Item|cpi|Move-Item|mi|Compress-Archive|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|curl(\.exe)?|wget|Start-BitsTransfer|bitsadmin|Upload(File|Data|String)(Async)?|ftp|scp|pscp|sftp|net\s+use|New-PSDrive|tar)\b') { return }
    if ($Line -match '(?i)\b(?:https?|ftps?|sftp)://([A-Za-z0-9._-]+)') { return $Matches[1].ToLower() }
    if ($Line -match '(?<![A-Za-z0-9])\\\\([A-Za-z0-9._$-]+)\\') { return $Matches[1].ToLower() }
}
# Copy lines a task runs: Task, File, Line, Host and Kept (the README or KeepHosts names the host). Without a README nothing is
# removed, only reported.
function Get-ExtraTaskCopyOut {
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    foreach ($x in @(Get-ExtraTaskScriptLines)) {
        $h = Get-ExtraCopyOutHost $x.Line; if (-not $h) { continue }
        $kept = ($h -in @($Cfg.KeepHosts | ForEach-Object { "$_".ToLower() })) -or ($readme -and $readme -match "(?i)(?<![A-Za-z0-9.-])$([regex]::Escape($h))(?![A-Za-z0-9-])")
        $x | Add-Member -NotePropertyName Host -NotePropertyValue $h -PassThru -Force | Add-Member -NotePropertyName Kept -NotePropertyValue ([bool]$kept) -PassThru -Force |
            Add-Member -NotePropertyName NoReadme -NotePropertyValue (-not $readme) -PassThru -Force }
}
# A line of a task's script that calls (or names, to call it later) a script or program in ProgramData, a user's folder or a Temp folder:
# the paths it names there. Comments and lines that only print are not calls. $env:X, ${env:X}, %X%, %~dp0 and $PSScriptRoot are followed.
# -Any: every script it calls, wherever it lies (not in Windows), for a job the README says calls only some.
function Get-ExtraCallOutPaths([string]$Line, [string]$Dir, [switch]$Any) {
    if ($Line -match '^\s*(@?rem\b|::|#)' -or $Line -match '(?i)^\s*@?(echo|Write-(Host|Output|Verbose)|Add-Content|Out-File)\b') { return }
    $l = [regex]::Replace($Line, '(?i)\$\{?env:(\w+(?:\(x86\))?)\}?', { param($m) $v = [Environment]::GetEnvironmentVariable($m.Groups[1].Value); if ($v) { $v } else { $m.Value } })
    if ($Dir) { $d = $Dir.TrimEnd('\').Replace('$', '$$') + '\'; $l = $l -replace '(?i)%~dp0\\?', $d -replace '(?i)\$PSScriptRoot\\', $d }
    $l = [Environment]::ExpandEnvironmentVariables($l)
    foreach ($m in [regex]::Matches($l, '(?i)[a-z]:\\(?:(?![a-z]:\\)[^"''<>|*?\r\n])+?\.(exe|com|scr|cmd|bat|ps1|psm1|vbs|vbe|js|jse|wsf|hta|dll|py|jar|msi)\b(?!\\)')) {
        if ($m.Value -match $ExtraScoring) { continue }
        if ($m.Value -match '(?i)^[a-z]:\\(ProgramData|Users)\\|\\Temp\\' -or ($Any -and $m.Value -match '(?i)\.(cmd|bat|ps1|psm1|vbs|vbe|js|jse|wsf|hta|py)$' -and $m.Value -notmatch '(?i)^[a-z]:\\Windows\\')) { $m.Value } }
}
# Job scripts no scheduled task starts: a .cmd, .bat or .ps1 a README sentence names as a job, task or scheduled script, and a path in
# the config's KeepTasks. File and Only (the scripts the README says it calls only: "it calls only C:\Jobs\steps\a.cmd", also in
# the next sentence). Only the files that exist.
function Get-ExtraReadmeJobs {
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $jobs = [ordered]@{}; $last = $null; $px = '(?i)[a-z]:\\[^\s"''<>|*?;,]+?\.(cmd|bat|ps1)\b'
    foreach ($k in @($Cfg.KeepTasks | Where-Object { "$_" -match '(?i)^[a-z]:\\.+\.(cmd|bat|ps1)$' })) { $f = [Environment]::ExpandEnvironmentVariables("$k".Trim()); if (-not $jobs.Contains($f.ToLower())) { $jobs[$f.ToLower()] = [pscustomobject]@{ File = $f; Only = @() } } }
    foreach ($sn in [regex]::Split($readme, '(?<=[.!?])\s+|\r?\n')) {
        $paths = @([regex]::Matches($sn, $px) | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value) })
        $only = @(); if ($sn -match '(?i)\b(calls?|runs?|starts?)\s+only\b(.*)$') { $only = @([regex]::Matches($Matches[2], $px) | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value) }) }
        $job = @($paths | Where-Object { $_ -notin $only } | Select-Object -First 1)
        if ($job -and $sn -match '(?i)\b(jobs?|tasks?|scheduled|nightly|daily|weekly|hourly)\b') {
            $f = $job[0]; if (-not $jobs.Contains($f.ToLower())) { $jobs[$f.ToLower()] = [pscustomobject]@{ File = $f; Only = @() } }; $last = $jobs[$f.ToLower()] }
        elseif (-not $job -and -not $only) { if ($sn.Trim()) { $last = $null }; continue }
        if ($only -and $last) { $last.Only = @($last.Only) + $only } }
    foreach ($j in $jobs.Values) { if ($j.File -notmatch $ExtraScoring -and (Test-Path -LiteralPath $j.File)) { $j } }
}
# Task, File, Index, Line, Callee and Kept (the README, KeepLogonScripts or KeepPaths names the callee), NoReadme.
# Job scripts the README names (Get-ExtraReadmeJobs) are read too, with Task 'README job'; for one the README says calls only some
# scripts, every other script it calls counts (Only), wherever it lies.
function Get-ExtraTaskCallOut {
    $readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    $rows = @(Get-ExtraTaskScriptLines); $only = @{}
    $seen = @($rows | Where-Object File | ForEach-Object { "$($_.File)".ToLower() })
    $extra = @(foreach ($j in @(Get-ExtraReadmeJobs)) {
        if ($j.Only) { $only[$j.File.ToLower()] = @($j.Only | ForEach-Object { "$_".ToLower() }) }
        if ($j.File.ToLower() -in $seen) { continue }; $seen += $j.File.ToLower()
        $lines = @(Get-Content -LiteralPath $j.File -ErrorAction SilentlyContinue)
        for ($i = 0; $i -lt $lines.Count; $i++) { [pscustomobject]@{ Task = 'README job'; File = $j.File; B64 = ''; Index = $i; Line = "$($lines[$i])"; Action = $null } } })
    foreach ($x in @($rows + $extra)) {
        $dir = if ($x.File) { $x.File -replace '\\[^\\]*$', '' } else { '' }
        $o = if ($x.File) { $only["$($x.File)".ToLower()] } else { $null }
        foreach ($c in @(Get-ExtraCallOutPaths $x.Line $dir -Any:([bool]$o) | Select-Object -Unique)) {
            if ($x.File -and $c -eq $x.File) { continue }
            # a script in the job's own folder is part of the job: its line stays (not when the README says what the job calls only)
            $own = -not $o -and $dir -and ($c -replace '\\[^\\]*$', '') -eq $dir -and $c -match '(?i)\.(cmd|bat|ps1|psm1|vbs|vbe|js|jse|wsf|py)$'
            $kept = if ($o) { $c.ToLower() -in $o } else { (Test-ExtraReadmeNamesFile $c) -or (Test-ExtraReadmeKeeps 'task script call' ($c -split '\\')[-1] $c) }
            $x | Select-Object Task, File, Index, Line, Decoded | Add-Member NoteProperty Callee $c -PassThru | Add-Member NoteProperty Kept ([bool]($kept -or $own)) -PassThru |
                Add-Member NoteProperty Own ([bool]($own -and -not $kept)) -PassThru | Add-Member NoteProperty NoReadme (-not $readme) -PassThru } }
}
# Takes lines out of a script and writes it back in its own encoding and line ends, after a copy in the quarantine folder. Lines are
# counted the way Get-Content counts them (a CR alone ends a line too), each keeps its own line end. $Rows (the findings, with Index
# and Line) name the text: a line that is not at its place any more is found by its text. A line whose text is nowhere is not
# replaced by its neighbour: nothing is changed. False when the file could not be changed.
function Remove-ExtraScriptLines([string]$File, [int[]]$Index, $Rows = @()) {
    if (-not (Copy-ExtraFile $File)) { return $false }
    try {
        $r = Read-ExtraText $File; $p = [regex]::Split($r.Text, '(?<=\r\n|\r(?!\n)|\n)'); $c = @($p | ForEach-Object { $_.TrimEnd([char]13, [char]10) })
        $want = @{}; foreach ($x in @($Rows | Where-Object { $_ -and -not $_.Decoded })) { $want[[int]$x.Index] = "$($x.Line)" }
        $drop = @{}
        foreach ($i in $Index) {
            if (-not $want.ContainsKey($i) -or ($i -lt $c.Count -and $c[$i] -ceq $want[$i])) { $drop[$i] = $true; continue }
            $at = @(for ($j = 0; $j -lt $c.Count; $j++) { if ($c[$j] -ceq $want[$i]) { $j } })
            if (-not $at.Count) { throw "the line is not there any more: $($want[$i].Trim())" }   # never the line that stands there now
            foreach ($j in $at) { $drop[$j] = $true } }
        $keep = for ($i = 0; $i -lt $p.Count; $i++) { if (-not $drop.ContainsKey($i)) { $p[$i] } }
        Save-ExtraText $File (@($keep) -join '') $r.Encoding; $true
    } catch { Warn "${File}: not changed ($($_.Exception.Message)) - take the line out by hand"; $false }
}
function Save-ExtraText([string]$File, [string]$Text, $Encoding) { Write-ExtraFile $File { [IO.File]::WriteAllText($File, $Text, $Encoding) } }
# ---- Domain policies: script lists and Group Policy preference Run items ----
# The policy folders in SYSVOL (each once: SYSVOL\domain and SYSVOL\sysvol\<domain> are the same folder).
function Get-ExtraGpoFolders {
    $sv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
    $seen = @{}
    foreach ($d in @(@(if ($sv) { Get-ChildItem "$sv\*\Policies\{*}" -Directory -ErrorAction SilentlyContinue }) + @(Get-ChildItem "$env:windir\SYSVOL\domain\Policies\{*}" -Directory -ErrorAction SilentlyContinue))) {
        if (-not $d -or $seen.ContainsKey($d.Name.ToUpper())) { continue }; $seen[$d.Name.ToUpper()] = $true; $d }
}
# A script or program the README keeps: its file name is in KeepLogonScripts, or written in the README, or it lies under KeepPaths.
function Test-ExtraReadmeNamesFile([string]$File) {
    $leaf = ($File -split '[\\/]')[-1]; if (-not $leaf) { return $false }
    if ($leaf -in @($Cfg.KeepLogonScripts)) { return $true }
    if ((Get-Command Test-KeptFile -ErrorAction SilentlyContinue) -and $File -match '^[A-Za-z]:\\' -and (Test-KeptFile $File)) { return $true }
    $t = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
    [bool]($t -and $t -match "(?i)(?<![\w.-])$([regex]::Escape($leaf))(?![\w-])")
}
# Each entry of a domain policy's scripts.ini / psscripts.ini: Guid, Part (Machine / User), File, Kind (Logon, Startup...), Index,
# Command, Script (the file it runs) and Kept (the README or the config names it).
function Get-ExtraDomainScripts {
    foreach ($d in @(Get-ExtraGpoFolders)) { foreach ($part in 'Machine', 'User') { foreach ($ini in 'scripts.ini', 'psscripts.ini') {
        $dir = Join-Path (Join-Path $d.FullName $part) 'Scripts'; $f = Join-Path $dir $ini
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $sec = ''; $cmd = [ordered]@{}; $par = @{}
        foreach ($l in ((Read-ExtraText $f).Text -split '\r?\n')) { $t = "$l".Trim([char]0xFEFF, ' ', "`t")
            if ($t -match '^\[(.+)\]$') { $sec = $matches[1]; continue }
            if ($t -match '^(\d+)CmdLine=(.*)$') { $cmd["$sec|$($matches[1])"] = $matches[2].Trim() } elseif ($t -match '^(\d+)Parameters=(.*)$') { $par["$sec|$($matches[1])"] = $matches[2].Trim() } }
        foreach ($k in @($cmd.Keys)) { $c = $cmd[$k]; if (-not $c -or "$c $($par[$k])" -match $ExtraScoring) { continue }
            $kind, $n = $k -split '\|'
            $script = if ($c -match '^([A-Za-z]:|\\\\)') { $c } else { Join-Path (Join-Path $dir $kind) $c }
            [pscustomobject]@{ Guid = $d.Name; Part = $part; File = $f; Kind = $kind; Index = [int]$n; Command = "$c $($par[$k])".Trim(); Script = $script; Kept = (Test-ExtraReadmeNamesFile $c) } } } } }
}
# Writes a scripts.ini back without the given entries (Kind|Index), the rest of each section numbered again from 0.
function Remove-ExtraIniScripts([string]$File, [string[]]$Drop) {
    if (-not (Copy-ExtraFile $File)) { return $false }
    $r = Read-ExtraText $File; $nl = if ($r.Text -match "`r`n") { "`r`n" } else { "`n" }
    $out = New-Object Collections.Generic.List[string]; $sec = ''; $map = @{}; $next = 0
    foreach ($l in ($r.Text -split '\r?\n')) { $t = "$l".Trim([char]0xFEFF, ' ', "`t")
        if ($t -match '^\[(.+)\]$') { $sec = $matches[1]; $map = @{}; $next = 0; $out.Add($l); continue }
        if ($t -match '^(\d+)(CmdLine|Parameters)=(.*)$') { $n = $matches[1]
            if ("$sec|$n" -in $Drop) { continue }
            if (-not $map.ContainsKey($n)) { $map[$n] = $next; $next++ }
            $out.Add("$($map[$n])$($matches[2])=$($matches[3])"); continue }
        $out.Add($l) }
    Save-ExtraText $File ($out -join $nl) $r.Encoding; $true
}
# Group Policy preference registry items (Preferences\Registry\Registry.xml) that put a Run / RunOnce value in place for a program
# outside Windows and Program Files: Guid, Part, File, Name, Key, Value, Files (the programs outside), Node (the XML element).
function Get-ExtraGppRunItems {
    foreach ($d in @(Get-ExtraGpoFolders)) { foreach ($part in 'Machine', 'User') {
        $f = Join-Path (Join-Path (Join-Path (Join-Path $d.FullName $part) 'Preferences') 'Registry') 'Registry.xml'
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $x = try { [xml](Read-ExtraText $f).Text } catch { Warn "Group Policy preferences $f could not be read: $($_.Exception.Message)"; continue }
        foreach ($n in @($x.SelectNodes('//Registry[Properties]'))) { $p = $n.Properties
            if ("$($p.key)" -notmatch '(?i)\\CurrentVersion\\(Run|RunOnce|RunServices|RunServicesOnce)$|\\Policies\\Explorer\\Run$' -or "$($p.action)" -eq 'D') { continue }
            $v = [Environment]::ExpandEnvironmentVariables("$($p.value)"); if ("$($p.name) $v" -match $ExtraScoring) { continue }
            $files = @(@(Get-ExtraCommandFile $v) + @([regex]::Matches($v, '(?i)(?:[a-z]:\\|\\\\)(?:(?![a-z]:\\)[^"<>|*?\r\n])+?\.(exe|dll|com|scr|cmd|bat|ps1|vbs|js|wsf|hta)\b') | ForEach-Object { $_.Value }) | Where-Object { $_ -and (Test-ExtraOutsideTrusted $_) } | Select-Object -Unique)
            if (-not $files -or @($files | Where-Object { -not (Test-ExtraReadmeNamesFile $_) }).Count -eq 0) { continue }
            [pscustomobject]@{ Guid = $d.Name; Part = $part; File = $f; Name = "$($p.name)"; Hive = "$($p.hive)"; Key = "$($p.key)"; Value = "$($p.value)"; Files = $files; Xml = $x; Node = $n } } } }
}
function Step-ExtraGpo([string]$Guid, [string]$Part) {
    if (Get-Command Step-GpoVersion -ErrorAction SilentlyContinue) { [void](Step-GpoVersion $Guid -User:($Part -eq 'User')) } else { Warn "Domain policy $Guid changed: raise its version in gpmc.msc (open and close it), then gpupdate /force" }
}
# ---- Backup jobs: robocopy in task scripts, task actions and job files (.rcj) ----
# /MIR and /PURGE delete at the target what the source lacks, /MOV and /MOVE delete the source: one wrong folder and business files
# are gone. Config RobocopyKeep = @('/MIR') keeps a switch the README asks for.
$ExtraRoboDrop = '(?i)(?<![^\s"])/(MIR|PURGE|MOVE|MOV)(?![^\s"])'
function Get-ExtraRobocopyDrop([string]$Text) {
    $keep = @($Cfg.RobocopyKeep | ForEach-Object { "/$("$_".Trim().TrimStart('/'))".ToUpper() })
    @([regex]::Matches($Text, $ExtraRoboDrop) | ForEach-Object { "/$($_.Groups[1].Value.ToUpper())" } | Where-Object { $_ -notin $keep } | Select-Object -Unique)
}
# What to look at by hand: security not copied (/COPY without S), files or folders left out (/XF, /XD), empty copies (/CREATE),
# no retries (/R:0), a log written over at every run (/LOG: rather than /LOG+:).
function Get-ExtraRobocopyNotes([string]$Text) {
    if ($Text -match '(?i)(?<![^\s"])/COPY:([A-Z]+)' -and $Matches[1] -notmatch '(?i)S') { "/COPY:$($Matches[1]) does not copy permissions (no S)" }
    foreach ($m in [regex]::Matches($Text, '(?i)(?<![^\s"])/(XF|XD)((?:\s+(?!/)(?:"[^"]*"|\S+))+)')) { "/$($m.Groups[1].Value.ToUpper()) leaves out$($m.Groups[2].Value) - check it holds no business files" }
    if ($Text -match '(?i)(?<![^\s"])/CREATE(?![^\s"])') { '/CREATE makes empty files instead of copies' }
    if ($Text -match '(?i)(?<![^\s"])/R:0(?![^\s"])') { '/R:0 gives up on a file at the first error' }
    if ($Text -match '(?i)(?<![^\s"])/(UNI)?LOG:') { '/LOG: writes the log over at every run (/LOG+: adds to it)' }
}
# Each robocopy job: Where (shown), Kind (script / action / job), File, Index (script line), Text (its switches), Action, Task.
function Get-ExtraRobocopyJobs {
    $seen = @{}
    foreach ($x in @(Get-ExtraTaskScriptLines)) { if ($x.Line -notmatch '(?i)\brobocopy(\.exe)?\b' -or $x.Line -match '^\s*(@?rem\b|::|#)') { continue }
        [pscustomobject]@{ Where = "$($x.Task) ($(if ($x.File) { $x.File } else { 'encoded command' }))"; Kind = $(if ($x.File -and -not $x.Decoded) { 'script' } else { 'report' }); File = $x.File; Index = $x.Index; Text = $x.Line; Action = $x.Action; Task = $x.Task } }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) { $tn = "$($t.TaskPath)$($t.TaskName)"; if ($tn -match $ExtraScoring) { continue }
        foreach ($a in @($t.Actions | Where-Object { $_ -and "$($_.Execute)" -match '(?i)(^|\\)robocopy(\.exe)?"?$' })) {
            [pscustomobject]@{ Where = "task $tn"; Kind = 'action'; File = ''; Index = 0; Text = "$($a.Arguments)"; Action = $a; Task = $tn }
            if ("$($a.Arguments)" -match '(?i)/JOB:("[^"]+"|\S+)') { $seen[$Matches[1].Trim('"').ToLower()] = $true } } }
    $roots = @($env:ProgramData, "$env:SystemDrive\") | Where-Object { $_ }
    $jobs = @(foreach ($r in $roots) { Get-ChildItem -LiteralPath $r -Filter *.rcj -Recurse -Depth 4 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '(?i)\\(Windows|Program Files[^\\]*|\$Recycle\.Bin|cp-quarantine)\\|\\AppData\\' } | ForEach-Object FullName })
    foreach ($f in @($jobs | Select-Object -Unique)) {
        $lines = @((Read-ExtraText $f).Text -split '\r?\n' | Where-Object { $_ -notmatch '^\s*::' })
        [pscustomobject]@{ Where = "job file $f"; Kind = 'job'; File = $f; Index = 0; Text = ($lines -join ' '); Action = $null; Task = '' } }
}
function Get-ExtraRobocopy {
    foreach ($j in @(Get-ExtraRobocopyJobs)) { $drop = @(Get-ExtraRobocopyDrop $j.Text); $notes = @(Get-ExtraRobocopyNotes $j.Text)
        if ($drop -or $notes) { $j | Add-Member -NotePropertyName Drop -NotePropertyValue $drop -PassThru -Force | Add-Member -NotePropertyName Notes -NotePropertyValue $notes -PassThru -Force } }
}
# The switches out of a command line; /MIR becomes /E so subfolders are still copied.
function Remove-ExtraRobocopySwitches([string]$Text, [string[]]$Drop) {
    foreach ($d in $Drop) { $rx = "(?i)(?<![^\s`"])$([regex]::Escape($d))(?![^\s`"])"
        $Text = if ($d -eq '/MIR' -and $Text -notmatch '(?i)(?<![^\s"])/E(?![^\s"])') { [regex]::Replace($Text, $rx, '/E') } else { [regex]::Replace($Text, "\s*$rx", '') } }
    $Text
}
# The DLLs in an AppInit_DLLs value. Windows splits it at spaces and commas; a path with a space in it is taken whole here.
function Get-ExtraDllPaths([string]$Value) {
    $v = [Environment]::ExpandEnvironmentVariables($Value); $rx = '(?i)[a-z]:\\(?:(?![a-z]:\\)[^,;"])+?\.dll(?=[\s,;"]|$)'
    [regex]::Matches($v, $rx) | ForEach-Object { $_.Value }
    [regex]::Replace($v, $rx, ' ') -split '[,;"\s]+' | Where-Object { $_ }
}

# ---- Scheduled tasks with a COM handler action ----
# The task host loads the class's DLL. Windows' own handlers live in the Windows folder or Program Files and are signed; a handler
# DLL anywhere else, one that is missing, or an unsigned one in System32 is a persistence trick, often in a hidden task under
# \Microsoft\ where nobody looks.
function Get-ExtraComHandlerWhy([string]$Dll, [string]$Trusted) {
    if ($Dll -notmatch $Trusted) { return 'outside Windows and Program Files' }
    if (-not (Test-Path -LiteralPath $Dll)) { return 'the file is missing' }
    if ((Get-FileTrust $Dll) -eq 'Unsigned') { return 'not signed' }
}
# Why a COM handler task stays whatever its handler: the config keeps it (KeepTasks by name or path, KeepPaths for the handler), or
# its handler file is missing and lies in the folder of an installed program (that program's own task, its file removed by an update).
function Test-ExtraComTaskKept($c) {
    foreach ($k in @($Cfg.KeepTasks | Where-Object { $_ })) { $k = "$k".Trim(); if ($c.Path -eq $k -or $c.Name -eq $k -or $c.Path -eq "\$($k.TrimStart('\'))") { return 'KeepTasks in the config' } }
    foreach ($k in @($Cfg.KeepPaths | Where-Object { $_ })) { if ("$($c.Dll)".StartsWith("$k".TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or "$($c.Dll)" -eq "$k") { return 'KeepPaths in the config' } }
    if (Test-ExtraReadmeKeeps 'task' $c.Name $c.Dll) { return 'the README names it' }
    if ($c.Why -ne 'the file is missing') { return }   # an unsigned handler that is there: only the config or the README keeps it
    foreach ($l in @(Get-ExtraInstallLocations)) { if ("$($c.Dll)".StartsWith($l.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return "in the folder of an installed program ($l)" } }
}
function Get-ExtraInstallLocations {
    if ($null -eq $script:ExtraInstallLocations) {
        $script:ExtraInstallLocations = @(foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
            foreach ($k in @(Get-ChildItem -LiteralPath $u -ErrorAction SilentlyContinue)) {
                $l = "$((Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).InstallLocation)".Trim().Trim('"')
                # a drive or a shared root (Program Files itself, Windows) is no program's own folder
                if ($l -and $l.TrimEnd('\') -match '\\.+\\|^[A-Za-z]:\\[^\\]+$' -and $l.TrimEnd('\') -notmatch '(?i)^[A-Za-z]:\\(Windows|Program Files( \(x86\))?|ProgramData|Users)$') { [Environment]::ExpandEnvironmentVariables($l) } } }) }
    $script:ExtraInstallLocations
}
# Signs that a task with a missing handler is no stock Windows task: hidden; registered after Windows was set up (its registration
# date, else the task file's creation time, more than a day after the install date); an author or a folder not Microsoft's.
function Get-ExtraWindowsInstallDate { if ($null -eq $script:ExtraInstallDate) { $script:ExtraInstallDate = try { (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).InstallDate } catch { [datetime]::MinValue } }; $script:ExtraInstallDate }
function Test-ExtraComTaskPlanted($c) {
    if ($c.Hidden) { 'hidden' }
    $when = $null
    if ("$($c.Date)" -match '^\d{4}-\d\d-\d\d') { try { $when = [datetime]::Parse("$($c.Date)", [Globalization.CultureInfo]::InvariantCulture) } catch { } }
    if (-not $when) { $tf = "$env:windir\System32\Tasks\$("$($c.Path)".TrimStart('\'))"; if (Test-Path -LiteralPath $tf) { $when = (Get-Item -LiteralPath $tf -Force).CreationTime } }
    $inst = Get-ExtraWindowsInstallDate
    if ($when -and $inst -and $inst -gt [datetime]::MinValue -and $when -gt $inst.AddDays(1)) { "registered $($when.ToString('yyyy-MM-dd')), after Windows was set up ($($inst.ToString('yyyy-MM-dd')))" }
    $msAuthor = -not $c.Author -or $c.Author -match '(?i)microsoft|^\$\(@'
    if (-not $msAuthor -or "$($c.Path)" -notmatch '(?i)^\\Microsoft\\') { "author '$($c.Author)' / folder $($c.Folder) not Microsoft's" }
}
# The task's definition goes to the quarantine folder before it is deleted (schtasks /create /xml puts it back).
function Save-ExtraTaskXml($c) {
    if (-not $c.Xml) { Warn "Task $($c.Path): no copy of its definition saved"; return }
    try { [void][IO.Directory]::CreateDirectory($ExtraQuarantine); [IO.File]::WriteAllText((Join-Path $ExtraQuarantine ("task$($c.Path).xml" -replace '[:\\/*?"<>|]', '_')), $c.Xml, [Text.Encoding]::Unicode) }
    catch { Warn "Task $($c.Path): no copy of its definition saved ($($_.Exception.Message))" }
}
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
                $why = if ($dll -and "$($t.Path) $dll" -notmatch $ExtraScoring) { Get-ExtraComHandlerWhy $dll $trusted }
                if ($why) { [pscustomobject]@{ Folder = $f.Path; Name = $t.Name; Path = $t.Path; ClassId = $id; Dll = $dll; Hidden = [bool]$def.Settings.Hidden; Why = $why
                                               Author = "$($def.RegistrationInfo.Author)"; Date = "$($def.RegistrationInfo.Date)"; Xml = "$(try { $t.Xml } catch { })" } }
            }
        }
    }
}

# ---- Firefox / Thunderbird preference files ----
# Security prefs and their safe value ('>=N': at least N). A pref line in any of the files sets it; mozilla.cfg's
# lockPref() also greys it out in the options page.
# The safe value of each pref (Firefox and Thunderbird read the same files). A plain value: any other value is weak and the line gets it.
# '>=N': a number below N is weak and becomes N; '>=N:W': below N is weak and becomes W. 'bits=M:W': weak when the number lacks a bit of
# mask M, it becomes W. extensions.autoDisableScopes is such a mask (1 profile, 2 user, 4 application, 8 system folder): an add-on
# dropped in a scope whose bit is missing runs without the user's say, so 14 (only the profile's own add-ons are not asked about) and
# 15 are kept and anything without 2, 4 and 8 becomes 15. security.sandbox.content.level: a lower number is a weaker sandbox.
$MozillaSafePrefs = @{
    'security.tls.version.min' = '>=3'; 'security.OCSP.enabled' = '>=1'; 'security.mixed_content.block_active_content' = 'true'
    'browser.safebrowsing.malware.enabled' = 'true'; 'browser.safebrowsing.phishing.enabled' = 'true'; 'browser.safebrowsing.downloads.enabled' = 'true'
    'xpinstall.signatures.required' = 'true'; 'dom.disable_open_during_load' = 'true'; 'app.update.auto' = 'true'
    'mailnews.message_display.disable_remote_image' = 'true'; 'mail.phishing.detection.enabled' = 'true'; 'mailnews.display.html_as' = '>=1'
    'network.stricttransportsecurity.preloadlist' = 'true'; 'browser.safebrowsing.blockedURIs.enabled' = 'true'; 'extensions.blocklist.enabled' = 'true'
    'security.sandbox.content.level' = '>=6'; 'security.cert_pinning.enforcement_level' = '>=1'; 'security.ssl.enable_ocsp_stapling' = 'true'
    'security.data_uri.block_toplevel_data_uri_navigations' = 'true'; 'browser.safebrowsing.downloads.remote.block_potentially_unwanted' = 'true'
    'extensions.autoDisableScopes' = 'bits=14:15'; 'signon.management.page.breach-alerts.enabled' = 'true'
    'mail.phishing.detection.ipaddresses' = 'true'; 'mail.phishing.detection.mismatched_hosts' = 'true'; 'mail.phishing.detection.disallow_form_actions' = 'true'
    'network.dns.disablePrefetch' = 'true'; 'mail.openpgp.allow_external_gnupg' = 'false'
}
# The value a weak line gets.
function Get-ExtraMozSafeValue([string]$Want) { $Want -replace '^(>=\d+:|bits=\d+:|>=)', '' }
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
            $n = 0; $num = [int]::TryParse($val, [ref]$n)
            $bad = if ($want -match '^>=(\d+)(:\d+)?$') { -not ($num -and $n -ge [int]$Matches[1]) } elseif ($want -match '^bits=(\d+):') { -not ($num -and ($n -band [int]$Matches[1]) -eq [int]$Matches[1]) } else { $val -ne $want }
            if ($bad) { [pscustomobject]@{ File = $f.FullName; Line = $i; Key = $k; Value = $v } }
        }
        if ($f.Extension -eq '.cfg') { Get-ExtraMozillaRunLines $f.FullName }
    }
}
# An AutoConfig file (mozilla.cfg) is JavaScript that Firefox or Thunderbird runs at every start. A line that starts a program
# (nsIProcess, process/util, .run() / .runw(), launch(), the external protocol service) goes, and so does every line that uses a
# variable such a line made (proc.init(file)) or that makes a variable only those lines use. The first line is never touched
# (AutoConfig skips it). A line among them with an open bracket (a statement over several lines) leaves them all for a hand look.
$MozRunLine = '@mozilla\.org/process/util;1|\bnsIProcess\b|\.runw?(Async)?\s*\(|\.launch\s*\(|\bnsIExternalProtocolService\b|@mozilla\.org/uriloader/external-protocol-service;1|\bServices\.\w+\.(launch\w*|openURI)\s*\('
function Get-ExtraMozillaRunLines([string]$File) {
    $ls = [IO.File]::ReadAllLines($File); if ($ls.Count -lt 2) { return }
    $mark = @{}; for ($i = 1; $i -lt $ls.Count; $i++) { if ($ls[$i] -match $MozRunLine -and $ls[$i] -notmatch '^\s*//') { $mark[$i] = $true } }
    if (-not $mark.Count) { return }
    $decl = '^\s*(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=(?!=)'
    do { $n = $mark.Count
        $names = @($mark.Keys | ForEach-Object { if ($ls[$_] -match $decl) { $Matches[1] } })
        for ($i = 1; $i -lt $ls.Count; $i++) {
            if ($mark[$i] -or $ls[$i] -match '^\s*//') { continue }
            foreach ($v in $names) { if ($ls[$i] -match "(?<![\w$.])$([regex]::Escape($v))(?![\w$])") { $mark[$i] = $true; break } }
            if ($mark[$i] -or $ls[$i] -notmatch $decl) { continue }
            $v = $Matches[1]; $rx = "(?<![\w$.])$([regex]::Escape($v))(?![\w$])"; $users = @(for ($j = 1; $j -lt $ls.Count; $j++) { if ($j -ne $i -and $ls[$j] -match $rx) { $j } })
            if ($users.Count -and -not @($users | Where-Object { -not $mark[$_] }).Count) { $mark[$i] = $true }
        }
    } while ($mark.Count -ne $n)
    $open = @($mark.Keys | Where-Object { $t = $ls[$_] -replace '"(\\.|[^"\\])*"|''(\\.|[^''\\])*''', ''
        ($t.Split('(').Count -ne $t.Split(')').Count) -or ($t.Split('{').Count -ne $t.Split('}').Count) -or ($t.Split('[').Count -ne $t.Split(']').Count) }).Count
    foreach ($i in @($mark.Keys | Sort-Object)) { [pscustomobject]@{ File = $File; Line = $i + 1; Key = 'AutoConfig starts a program'; Value = $ls[$i].Trim(); Run = $true; Manual = [bool]$open } }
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
# Settings Windows reads for the machine and for each user (the user's own Command Prompt AutoRun runs as well).
function Get-ExtraPsPolicy {
    foreach ($r in Get-ExtraSoftwareRoots) { $k = "$r\Policies\Microsoft\Windows\PowerShell"; $v = "$((Get-ItemProperty $k -Name ExecutionPolicy -ErrorAction SilentlyContinue).ExecutionPolicy)"
        if ($v -match '(?i)^(Bypass|Unrestricted)$') { [pscustomobject]@{ Key = $k; Value = $v } } }
}
function Get-ExtraCmdAutoRun {
    foreach ($r in @(Get-ExtraSoftwareRoots) + 'HKLM:\SOFTWARE\WOW6432Node') { $k = "$r\Microsoft\Command Processor"; $v = "$((Get-ItemProperty $k -Name AutoRun -ErrorAction SilentlyContinue).AutoRun)"
        if ($v.Trim() -and -not (Test-ExtraReadmeKeeps 'Command Processor AutoRun =' $null $v)) { [pscustomobject]@{ Key = $k; Value = $v } } }
}
function Get-ExtraSignInHooks {
    foreach ($h in Get-ExtraUserHives) { foreach ($p in @('Environment', 'UserInitMprLogonScript'), @('Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Load'), @('Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Run')) {
        $v = "$((Get-ItemProperty "$h\$($p[0])" -Name $p[1] -ErrorAction SilentlyContinue).($p[1]))"
        if ($v.Trim() -and $v -notmatch $ExtraScoring -and -not (Test-ExtraReadmeKeeps "sign-in $($p[1]) =" $null $v)) { [pscustomobject]@{ Key = "$h\$($p[0])"; Name = $p[1]; Value = $v } } } }
}
# Active Setup: a command Windows runs once for every user who signs in (64-bit and 32-bit list). A built-in stub is a token with no
# path (U, /UserInstall) or a program of Windows / Program Files. Odd: any path elsewhere in the line (cmd.exe /c C:\...), a folder of
# Windows that every user may write to, a web address, or an encoded PowerShell line.
function Test-ExtraOddStub([string]$Stub) {
    $s = [Environment]::ExpandEnvironmentVariables($Stub)
    $s -match '(?i)(?<![a-z])[a-z]:\\(?!(Windows|Program Files( \(x86\))?|PROGRA~[12])\\)' -or $s -match '(?i)[a-z]:\\Windows\\(Temp|Tasks|Tracing)\\' -or
        $s -match '(?<![\w:\\])\\\\[^\\\s]' -or $s -match '(?i)\bhttps?://' -or $s -match '(?i)\b(powershell|pwsh)(\.exe)?"?\s(.*\s)?[-/]e(c|n|nc|nco\w*)?\s+\S{8,}'
}
function Get-ExtraActiveSetup {
    foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components') {
        foreach ($k in Get-ChildItem $r -ErrorAction SilentlyContinue) {
            $s = "$((Get-ItemProperty -LiteralPath $k.PSPath -Name StubPath -ErrorAction SilentlyContinue).StubPath)"
            if ($s -and (Test-ExtraOddStub $s) -and "$($k.PSChildName) $s" -notmatch $ExtraScoring -and -not (Test-ExtraReadmeKeeps 'Active Setup' @($k.PSChildName, "$((Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).'(default)')") $s)) { [pscustomobject]@{ Name = $k.PSChildName; Path = $k.PSPath; Stub = $s } }
        }
    }
}
# The post-mortem debugger. A stock name counts only as the file in the Windows folder, or as Visual Studio's signed one.
# RuntimeExceptionHelperModules: each value's NAME is a DLL that WerFault loads into a crashing program (Windows' and Office's own
# lie under Windows or Program Files).
function Get-ExtraWerHelpers {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules') {
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; if (-not $p) { continue }
        foreach ($n in @($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Name -ne '(default)' } | ForEach-Object { $_.Name })) {
            if ((Test-ExtraOutsideTrusted $n) -and -not (Test-ExtraReadmeKeeps 'error reporting helper' $null $n)) { [pscustomobject]@{ Key = $k; Dll = $n } } }
    }
}
function Get-ExtraAeDebug {
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug') {
        $d = "$((Get-ItemProperty $k -Name Debugger -ErrorAction SilentlyContinue).Debugger)"; if (-not $d) { continue }
        $f = "$(Get-ExtraCommandFile $d)"
        if ($f -match '(?i)(^|\\)(vsjitdebugger|drwtsn32|WerFault)\.exe$' -and ($f -notmatch '\\' -or $f -match "(?i)^$([regex]::Escape("$env:windir"))\\(System32|SysWOW64)\\[^\\]+$" -or (Get-FileTrust $f) -eq 'Microsoft')) { continue }
        if (Test-ExtraReadmeKeeps 'AeDebug debugger' $null $d) { continue }
        [pscustomobject]@{ Key = $k; Value = $d }
    }
}
function Get-ExtraUserHives { Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^(CP_(User|Copy)_)?S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" } }
# HKEY_USERS holds only accounts that are signed in. The others' settings are in the profile folder: NTUSER.DAT, and UsrClass.dat for
# file types. The checks look at copies (HKEY_USERS\CP_Copy_<SID>), a fix loads the files themselves (CP_User_<SID>), only of the
# accounts it is for and only for as long as it runs: an account whose file is in use here cannot sign in properly.
function Mount-ExtraUserHives([switch]$Copy, [string[]]$Only) {
    $set = [pscustomobject]@{ Loaded = New-Object System.Collections.ArrayList; Names = @{}; Failed = @(); Temp = $null }
    $on = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    foreach ($n in $on -match '^CP_(User|Copy)_') { & reg.exe unload "HKU\$n" 2>&1 | Out-Null }   # left by a run that was stopped
    Get-ChildItem $env:TEMP -Filter 'cp-hives-*' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue) {
        $sid = $k.PSChildName; if ($sid -notmatch '^S-1-5-21-[\d-]+$' -or $sid -in $on -or ($Only -and $sid -notin $Only)) { continue }
        $dir = [Environment]::ExpandEnvironmentVariables("$((Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)")
        if (-not $dir -or -not [IO.Directory]::Exists($dir)) { continue }
        $user = Split-Path $dir -Leaf; $set.Names[$sid] = $user
        foreach ($x in @(@('', "$dir\NTUSER.DAT"), @('_Classes', "$dir\AppData\Local\Microsoft\Windows\UsrClass.dat"))) {
            $file = $x[1]; $name = "$(if ($Copy) { 'CP_Copy_' } else { 'CP_User_' })$sid$($x[0])"
            if ($x[0] -and -not (Test-Path -LiteralPath $file)) { continue }
            try {
                if ($Copy) {   # with the .LOG files: Windows keeps the last changes there
                    if (-not $set.Temp) { $set.Temp = Join-Path $env:TEMP "cp-hives-$([guid]::NewGuid().ToString('N').Substring(0, 8))"; New-Item $set.Temp -ItemType Directory -Force -ErrorAction Stop | Out-Null }
                    Copy-Item -LiteralPath $file (Join-Path $set.Temp $name) -Force -ErrorAction Stop
                    foreach ($l in '.LOG1', '.LOG2') { Copy-Item -LiteralPath "$file$l" (Join-Path $set.Temp "$name$l") -Force -ErrorAction SilentlyContinue }
                    $file = Join-Path $set.Temp $name
                }
                $o = & reg.exe load "HKU\$name" $file 2>&1
                if ($LASTEXITCODE) { throw "$o" }
                [void]$set.Loaded.Add($name)
            } catch { $set.Failed += $user }
        }
    }
    $set.Failed = @($set.Failed | Select-Object -Unique); $set
}
# Unloads them again. Returns a line for each account whose file is still in use (a restart frees it).
function Dismount-ExtraUserHives($Set) {
    if (-not $Set) { return }
    foreach ($n in @($Set.Loaded)) {
        for ($i = 0; $i -lt 5; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload "HKU\$n" 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }
        if ($LASTEXITCODE -and $n -like 'CP_User_*') { "The settings of $($Set.Names[($n -replace '^CP_User_|_Classes$', '')]) are still in use by this run: restart the computer before that account signs in" }
    }
    if ($Set.Temp) { Remove-Item -LiteralPath $Set.Temp -Recurse -Force -ErrorAction SilentlyContinue }
}
function Get-ExtraTermServiceDll {
    $d = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters' -ErrorAction SilentlyContinue).ServiceDll)"
    if ($d -and [Environment]::ExpandEnvironmentVariables($d) -notmatch '(?i)^([a-z]:\\Windows|%SystemRoot%|\\SystemRoot)\\System32\\termsrv\.dll$' -and -not (Test-ExtraReadmeKeeps 'TermService ServiceDll =' $null $d)) { $d }
}
function Get-ExtraBootExecute {
    $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
    $b = (@($p.BootExecute) | Where-Object { "$_".Trim() }) -join ' | '
    # "autocheck autochk /p \??\C:" is a disk check somebody asked for; the plain line is Windows' own
    $odd = @(@($p.BootExecute) | Where-Object { "$_".Trim() -and "$_" -notmatch '^\s*autocheck autochk(\s|$)' })
    if ($odd.Count -and -not (Test-ExtraReadmeKeeps 'BootExecute =' $null ($odd -join ' '))) { [pscustomobject]@{ Name = 'BootExecute'; Value = $b } }
    # poqexec finishes a Windows update at the next restart
    foreach ($n in 'SetupExecute', 'Execute', 'S0InitialCommand') { $v = (@($p.$n) | Where-Object { "$_".Trim() -and "$_" -notmatch '(?i)\\poqexec\.exe' }) -join ' | '; if ($v -and -not (Test-ExtraReadmeKeeps "$n =" $null $v)) { [pscustomobject]@{ Name = $n; Value = $v } } }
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
            if ($file -and (Test-ExtraReadmeKeeps "shim database for $($e.PSChildName):" $null $file)) { continue }   # by its file: a program the README names may be the target
            [pscustomobject]@{ Exe = $e.PSChildName; Key = $e.PSPath; Name = $v.Name; Sdb = $sdb; File = $file }
        }
    }
}
# Windows' own values: the class of each program extension, and what its verbs run. Default: put back; without it (a user's) it goes.
function Get-ExtraOpenCommands {
    $run = '"%1" %*'; $cmd = '%SystemRoot%\System32\cmd.exe /C "%1" %*'; $mmc = '%SystemRoot%\system32\mmc.exe "%1" %*'
    $std = @{ 'exefile|open' = $run; 'exefile|runas' = $run; 'comfile|open' = $run; 'batfile|open' = $run; 'batfile|runas' = $cmd; 'cmdfile|open' = $run; 'cmdfile|runas' = $cmd; 'piffile|open' = $run; 'mscfile|open' = $mmc; 'mscfile|runas' = $mmc }
    $ext = @{ '.exe' = 'exefile'; '.com' = 'comfile'; '.bat' = 'batfile'; '.cmd' = 'cmdfile'; '.pif' = 'piffile'; '.msc' = 'MSCFile' }
    foreach ($c in $std.Keys) { $n, $verb = $c -split '\|'; $k = "HKLM:\SOFTWARE\Classes\$n\shell\$verb\command"; $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        foreach ($v in '(default)', 'IsolatedCommand') {   # IsolatedCommand wins for "Run as administrator"
            if ("$($p.$v)".Trim() -and [Environment]::ExpandEnvironmentVariables("$($p.$v)").Trim() -ne [Environment]::ExpandEnvironmentVariables($std[$c])) { [pscustomobject]@{ Class = $n; Key = $k; Name = $v; Value = "$($p.$v)"; Default = $std[$c] } } }
    }
    # A file type given a class Windows does not use: put back. For the document and script types only when that class opens the file
    # with a program outside Windows and Program Files (an installed editor or browser may own .txt or .html) and the README does not
    # name it. Such a planted class (Prog) goes too, and its programs outside Program Files are quarantined.
    $doc = @{ '.txt' = 'txtfile'; '.ps1' = 'Microsoft.PowerShellScript.1'; '.vbs' = 'VBSFile'; '.js' = 'JSFile'; '.reg' = 'regfile'; '.lnk' = 'lnkfile'; '.html' = 'htmlfile'; '.htm' = 'htmlfile' }
    foreach ($e in @($ext.Keys) + @($doc.Keys)) { $k = "HKLM:\SOFTWARE\Classes\$e"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)')".Trim()
        $want = if ($ext.ContainsKey($e)) { $ext[$e] } else { $doc[$e] }
        if (-not $v -or $v -eq $want) { continue }
        $pk = "HKLM:\SOFTWARE\Classes\$v"; $oc = "$((Get-ItemProperty -LiteralPath "$pk\shell\open\command" -ErrorAction SilentlyContinue).'(default)')"
        $files = @([regex]::Matches([Environment]::ExpandEnvironmentVariables($oc), '(?i)(?:[a-z]:\\|\\\\)[^"<>|*?\r\n]+?\.(exe|com|scr|dll|cmd|bat|ps1|vbs|vbe|js|jse|wsf|hta)\b') | ForEach-Object { $_.Value } | Where-Object { Test-ExtraOutsideTrusted $_ })
        $own = $v -in @($ext.Values) + @($doc.Values) + @($std.Keys | ForEach-Object { ($_ -split '\|')[0] })
        $prog = if ($files.Count -and -not $own -and $v -match '^[\w.+-]+$') { $pk }
        if ($doc.ContainsKey($e) -and -not $ext.ContainsKey($e) -and (-not $files.Count -or (Test-ExtraReadmeKeeps "file type $e class" $v $oc))) { continue }
        [pscustomobject]@{ Class = $e; Key = $k; Name = '(default)'; Value = $(if ($oc) { "$v ($oc)" } else { $v }); Default = $want; Prog = $prog; Files = $files } }
    # Windows sets none of these for a single user; a value there wins over the machine's
    foreach ($h in Get-ExtraUserHives) { $cl = if ($h -match '\\CP_(User|Copy)_') { "${h}_Classes" } else { "$h\Software\Classes" }
        foreach ($c in 'exefile', 'comfile', 'batfile', 'cmdfile', 'piffile', 'mscfile', 'ms-settings', 'Folder', 'AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2') { foreach ($verb in 'open', 'runas') {
            $k = "$cl\$c\shell\$verb\command"; $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; $v = @($p.'(default)', $p.IsolatedCommand | Where-Object { $_ })
            if ($v) { [pscustomobject]@{ Class = $c; Key = $k; Name = $null; Value = "$($v[0])"; Default = $null } } } }
        foreach ($e in $ext.Keys) { $k = "$cl\$e"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)')"
            if ($v -and $v -ne $ext[$e]) { [pscustomobject]@{ Class = $e; Key = $k; Name = '(default)'; Value = $v; Default = $null } } }
    }
}
function Get-ExtraStartupFolders {
    $w = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
    $list = @(, @("HKLM:\$w", 'Common Startup', '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup')) + @(Get-ExtraUserHives | ForEach-Object { , @("$_\$w", 'Startup', '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') })
    foreach ($x in $list) {
        $v = "$((Get-ItemProperty -LiteralPath "$($x[0])\User Shell Folders" -ErrorAction SilentlyContinue).($x[1]))"
        if ($v -and $v -notmatch '(?i)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$') { [pscustomobject]@{ Key = "$($x[0])\User Shell Folders"; Name = $x[1]; Value = $v; Default = $x[2]; Type = 'ExpandString' } }
    }
    # Shell Folders holds the same path once more, expanded (REG_SZ); programs that read it start what lies there too.
    $k = "HKLM:\$w\Shell Folders"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'Common Startup')"
    if ($v -and $v -notmatch '(?i)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$') {
        [pscustomobject]@{ Key = $k; Name = 'Common Startup'; Value = $v; Default = [Environment]::ExpandEnvironmentVariables('%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup'); Type = 'String' } }
}
function Get-ExtraOfficeTest {
    foreach ($h in @('HKLM:') + @(Get-ExtraUserHives)) {
        $k = "$h\Software\Microsoft\Office test\Special\Perf"; $v = "$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'(default)')"
        if ($v -and -not (Test-ExtraReadmeKeeps 'Office test DLL' $null $v)) { [pscustomobject]@{ Key = $k; Dll = $v } }
    }
}
function Get-ExtraAmsi {
    foreach ($h in @(Get-ExtraUserHives)) {
        $k = "$h\Software\Microsoft\Windows Script\Settings"
        if ("$((Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).AmsiEnable)" -eq '0') { [pscustomobject]@{ Key = $k; Name = 'AmsiEnable'; Dll = $null; Text = "$k : AmsiEnable = 0" } }
    }
    foreach ($p in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue) {
        $ck = "HKLM:\SOFTWARE\Classes\CLSID\$($p.PSChildName)\InprocServer32"; $dll = "$((Get-ItemProperty -LiteralPath $ck -ErrorAction SilentlyContinue).'(default)')"
        if ($p.PSChildName -eq '{2781761E-28E0-4109-99FE-B9D127C57AFE}') {   # Microsoft Defender: MpOav.dll in one of its own folders
            $f = [Environment]::ExpandEnvironmentVariables($dll).Trim().Trim('"')
            if ($f -and $f -notmatch '(?i)^[a-z]:\\(ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+|Program Files( \(x86\))?\\Windows Defender)(\\x86)?\\MpOav\.dll$') { [pscustomobject]@{ Key = $ck; Name = $null; Dll = $f; Text = "Defender's AMSI provider loads another DLL: $f" } }
            continue
        }
        [pscustomobject]@{ Key = $p.PSPath; Name = $null; Dll = $null; Text = "AMSI provider $($p.PSChildName) -> $dll" }
    }
}

# All extra findings: name, label, the lines found (empty = nothing found). Read-only. Offline: the signed-out accounts it is about.
function Get-ExtraFindings {
    $set = Mount-ExtraUserHives -Copy
    try {
        foreach ($n in $Extras.Keys) {
            $err = $null
            $found = @(try { & $Extras[$n].Detect } catch { $err = ("$($_.Exception.Message)" -split "`r?`n")[0].Trim() }) | Where-Object { $_ }
            $off = @($found | ForEach-Object { [regex]::Matches("$_", 'CP_Copy_(S-1-5-21-[\d-]+)') | ForEach-Object { $_.Groups[1].Value } } | Select-Object -Unique)
            foreach ($s in $off) { $found = @($found | ForEach-Object { "$_" -replace "CP_Copy_$s(?!\d)", "$s (signed out: $($set.Names[$s]))" }) }
            [pscustomobject]@{ Name = $n; Label = $Extras[$n].Label; Found = $found; Error = $err; Offline = $off }
        }
    } finally { Dismount-ExtraUserHives $set | Out-Null }
    if ($set.Failed) { [pscustomobject]@{ Name = 'signed-out accounts'; Label = 'Settings of accounts that are signed out'; Found = @(); Error = "not checked: $($set.Failed -join ', ') - sign in as that user and run the audit again"; Offline = @() } }
}
# The run: fix only what the config's Fix list names AND what is actually found now.
function Invoke-Extras {
    $want = @($Cfg.Fix)
    foreach ($n in $want) { if (-not $Extras.Contains("$n")) { Warn "config Fix: unknown name '$n' - one of: $($Extras.Keys -join ', ')" } }
    foreach ($f in Get-ExtraFindings) {
        if ($f.Error) { Warn "Extra finding $($f.Name): could not check ($($f.Error)) - look by hand" }
        if (-not $f.Found) { continue }
        if ($f.Name -notin $want) { foreach ($l in $f.Found) { Warn "Extra finding (add '$($f.Name)' to Fix to fix it): $($f.Label): $l" }; continue }
        if (-not (CanDestroy "fix $($f.Name)")) { continue }
        $set = $null
        try {
            if ($f.Offline) { $set = Mount-ExtraUserHives -Only $f.Offline; foreach ($u in $set.Failed) { Warn "$($f.Name): the settings of $u could not be loaded and stay as they are - sign in as that user and run this again" } }
            & $Extras[$f.Name].Fix
        } catch { Warn "$($f.Name) FAILED: $($_.Exception.Message)" }
        finally { foreach ($l in @(Dismount-ExtraUserHives $set)) { Warn $l } }
    }
}
