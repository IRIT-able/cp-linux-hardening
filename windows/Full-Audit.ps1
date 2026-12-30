# Full-Audit.ps1 - READ-ONLY system audit for CyberPatriot Windows images (Server, domain controllers, Windows 10/11).
# Changes nothing. Writes Full-Audit-<time>.txt to the Desktop and opens it. Lines starting with !! are likely findings;
# they are repeated in the FLAGS list at the end - paste that list (and any section asked for) back.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$out = Join-Path ([Environment]::GetFolderPath('Desktop')) ("Full-Audit-{0:HHmmss}.txt" -f (Get-Date))
$flags = New-Object System.Collections.Generic.List[string]
$OS = Get-CimInstance Win32_OperatingSystem
# From the registry: WMI may not answer (right after a WMI cleanup), and a domain controller would then be checked as a workstation.
$Role = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' | ForEach-Object { "$($_.ProductType)" }
$IsDC = if ($Role) { $Role -eq 'LanmanNT' } else { $OS.ProductType -eq 2 }
$IsServer = if ($Role) { $Role -ne 'WinNT' } else { $OS.ProductType -ne 1 }
# Files under folders given by wildcard paths. "Get-ChildItem 'C:\Users\*\Documents' -Recurse" treats the last part of a wildcard
# path as a name filter and finds nothing below it, so resolve the folders first and recurse into each one by its literal path.
function Get-FilesUnder([string[]]$Path, [string]$Filter = '*', [int]$Depth = -1) {
    foreach ($d in @(Get-Item -Path $Path -Force -ErrorAction SilentlyContinue | Where-Object PSIsContainer)) {
        $a = @{ LiteralPath = $d.FullName; Recurse = $true; File = $true; Force = $true; Filter = $Filter; ErrorAction = 'SilentlyContinue' }
        if ($Depth -ge 0) { $a.Depth = $Depth }
        Get-ChildItem @a
    }
}
# THE HUNTING CHECKLIST. The audit follows the twelve steps of the hand check (docs/hunt-checklist.md): every section says which step it belongs
# to, every finding is counted under the step that was running, and the end of the file lists the findings step by step, most
# useful first, each with what to compare it with, and one count line per step ("step 6: 14 looked at, 3 findings", or
# "step 6: NOT RUN, <why>"). "Looked at" counts the items a step listed or checked: no step drops out silently.
$StepName = @{ 1 = 'README twice'; 2 = 'forensics questions first'; 3 = "the organisation's name"; 4 = 'compare with a clean copy'; 5 = 'no package, no signature'
    6 = 'what each program really uses'; 7 = 'against README and manual'; 8 = 'what starts by itself'; 9 = 'ports and firewall'; 10 = 'who may change it'; 11 = 'each user'; 12 = 'leftovers' }
$StepCompare = @{ 1 = 'the README sentence quoted'; 2 = 'the question file (answer it before anything changes)'; 3 = "a clean Windows: none of its own parts carries the organisation's name"
    4 = 'a clean Windows of the same version'; 5 = 'a clean Windows: its own programs are signed by Microsoft and start from the Windows or Program Files folders'
    6 = "the program's manual and the README"; 7 = 'the README sentence and the manual (CIS / Microsoft baseline)'; 8 = 'a clean Windows (Autoruns lists none of these)'
    9 = "the README's services and ports"; 10 = 'a clean Windows: only Administrators, SYSTEM and TrustedInstaller may change these'; 11 = "the README's user and administrator lists"; 12 = 'the earlier audit, the run log and the score report' }
$Steps = @{}; foreach ($n in 1..12) { $Steps[$n] = [pscustomobject]@{ Looked = 0; Ran = $false; NotRun = ''; Notes = New-Object System.Collections.Generic.List[string]; Errors = 0 } }
$script:step = 0
$FindList = New-Object System.Collections.Generic.List[object]
function Step([int]$N) { $script:step = $N; if ($Steps[$N]) { $Steps[$N].Ran = $true } }
function Look([int]$Count = 1) { if ($Steps[$script:step]) { $Steps[$script:step].Looked += $Count } }
# The whole step could not run, or (-Part) one part of it: both are named in the count line at the end.
function NotRun([string]$Why, [switch]$Part) { $s = $Steps[$script:step]; if ($s) { if ($Part) { $s.Notes.Add($Why) } else { $s.NotRun = $Why } }; W "  NOT RUN$(if ($Part) { ' (part)' }): $Why" }
function W($t) { "$t" | Out-File $out -Append -Encoding utf8; Write-Host $t; if ($script:step -and "$t" -match '^\s+\S' -and "$t" -notmatch '^\s+---') { $Steps[$script:step].Looked++ } }
# Each section's time and errors are listed at the end. A failing command records an error for its section and the audit goes on.
$secLog = New-Object System.Collections.Generic.List[object]; $script:cur = $null
function Sec($t, [int]$S = 0) {
    if ($script:cur) { $script:cur.Sec = [int]((Get-Date) - $script:cur.Start).TotalSeconds }
    $script:cur = [pscustomobject]@{ Name = $t; Start = Get-Date; Sec = 0; Errors = 0; Note = '' }; $secLog.Add($script:cur)
    if ($S) { Step $S }
    W ''; W ('=' * 100); W $t; W ('=' * 100)
}
trap { if ($script:cur) { $script:cur.Errors++; if (-not $script:cur.Note) { $script:cur.Note = "$("$($_.Exception.Message)".Trim()) (line $($_.InvocationInfo.ScriptLineNumber))" } }; if ($Steps[$script:step]) { $Steps[$script:step].Errors++ }; continue }
# The practice scorer (C:\Bluefire, its engine) is never a finding, whatever check comes across it.
$ScorerRx = '(?i)(?<![\w])[a-z]:\\Bluefire(?![\w-])|bluefire-engine'
# A finding: in the FLAGS list and, under the step that was running, in the list by step at the end. -Compare says what to compare
# it with (else the step's own words), -Subject names the thing it is about (checked against the known-good list at the end).
function F($t, [string]$Compare = '', [string]$Subject = '') {
    if ("$t $Subject" -match $ScorerRx) { W "  (the practice scorer, left alone) $t"; return }
    $flags.Add("$t"); W "  !! $t"
    $FindList.Add([pscustomobject]@{ Step = $script:step; Text = "$t"; Compare = $Compare; Subject = $Subject })
}
function T($obj) { ($obj | Format-Table -AutoSize -Wrap | Out-String -Width 250).TrimEnd() -split "`r?`n" | ForEach-Object { W "  $_" } }
function Reg($path, $name) { try { (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { $null } }
function Chk($path, $name, $want, $label) {
    $v = Reg $path $name
    $ok = if ($want -is [scriptblock]) { & $want $v } else { "$v" -eq "$want" }
    if ($ok) { W "  ok  $label ($name = $v)" } else { F "$label : $path\$name = '$v' (want $(if ($want -is [scriptblock]) { $want } else { $want }))" }
}
function Sig($p) { if ($p -and (Test-Path -LiteralPath $p)) { $s = try { Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop } catch { return 'unreadable' }; "$($s.Status)|$($s.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1')" } else { 'missing' } }
# A setting that a policy overrides: the policy value decides when it is there, else the local one. The line names the key it came from.
function ChkPol($polPath, $path, $name, $want, $label) {
    $pv = Reg $polPath $name; $lv = Reg $path $name
    if ($null -eq $pv) { Chk $path $name $want $label; return }
    Chk $polPath $name $want "$label (set by policy)"
    if ("$lv" -ne "$pv") { W "      the policy overrides the local value $path\$name = '$lv'" }
}
# One value of "winrm get winrm/config/..." output ("AllowUnencrypted = false [Source="GPO"]")
function WinrmValue($text, $name) { foreach ($l in $text) { if ("$l" -match "^\s*$name\s*=\s*(?!\[Source=)(\S.*?)\s*(\[Source=.*)?$") { return $matches[1] } } }
# The signature status alone. Get-AuthenticodeSignature stops with an error for a file that is locked or denies access, also
# under SilentlyContinue, and that would end the list it is called from: always go through Sig or SigStatus.
function SigStatus($p) { try { "$((Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop).Status)" } catch { 'unreadable' } }
function SigText($status) { if ($status -eq 'unreadable') { 'cannot be read (in use, or access denied)' } else { 'not validly signed' } }
# One item of a list that fails costs its own line, not the rest of the list.
function Failed($what, $err) { F "could not check ${what}: $("$($err.Exception.Message)".Trim())" }
# A persistence item the README names is kept by the run (the toolkit's Get-ReadmeItemWord, loaded from it): the audit lists it as
# "(README names it)", not as a finding. The README is the config's ReadmePath (cp-config.psd1 next to this script) or the desktop one.
$tkPs = Join-Path $PSScriptRoot 'CyberPatriot-Toolkit.ps1'; $Cfg = @{}
if (Test-Path -LiteralPath $tkPs) { $tkAst = [System.Management.Automation.Language.Parser]::ParseFile($tkPs, [ref]$null, [ref]$null)
    foreach ($n in 'Get-ReadmeText', 'Get-ReadmeItemWord', 'Test-ReadmeNamesItem') { $fd = $tkAst.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }, $true); if ($fd) { . ([scriptblock]::Create($fd.Extent.Text)) } } }
$cfgPs = Join-Path $PSScriptRoot 'cp-config.psd1'
if (Test-Path -LiteralPath $cfgPs) { try { $Cfg = @{ ReadmePath = "$((Import-PowerShellDataFile -LiteralPath $cfgPs).ReadmePath)" } } catch { } }
$ReadmeText = $null
function Warn($m) { W "  -- $m" }
function FR($t, [string[]]$Name, [string]$Cmd) {
    $w = if (Get-Command Get-ReadmeItemWord -ErrorAction SilentlyContinue) { Get-ReadmeItemWord $Name $Cmd "$(Get-ReadmeText)" }
    if ($w) { W "  (README names it: $w) $t" } else { F $t }
}
# Members of a local group, read through ADSI: Get-LocalGroupMember returns nothing at all for a group that holds one SID it
# cannot resolve (a deleted account, a domain that does not answer). An error means the group could not be read.
function Get-GroupPaths([string]$Group) {
    @(([ADSI]"WinNT://$env:COMPUTERNAME/$Group,group").psbase.Invoke('Members')) | ForEach-Object { $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) }
}
function Show-Group([string]$Group, [string]$Prefix = '') {
    $m = try { @(Get-GroupPaths $Group) } catch { F "could not read group ${Group}: $("$($_.Exception.Message)".Trim()) - look in lusrmgr.msc"; return }
    $names = @(foreach ($p in $m) {
        if ("$p" -match '(?:^|/)(S-1-[\d-]+)$') { "unknown account $($matches[1])"; F "Group $Group contains an unknown account $($matches[1]) (deleted, or its domain does not answer)" }
        else { ("$p" -replace '^WinNT://', '' -split '/' | Select-Object -Last 2) -join '\' }
    })
    if ($names -or $Prefix) { W "  $Prefix${Group}: $($names -join ', ')" }
}
function ExePath($cmd) { if ("$cmd" -match '^\s*"([^"]+)"') { $matches[1] } elseif ("$cmd" -match '^\s*(\S+?\.(exe|dll|cmd|bat|ps1|vbs|js))') { $matches[1] } else { ("$cmd" -split '\s')[0] } }
# A full path outside the Windows and Program Files folders, or on another computer. Windows\Temp and Windows\Tasks count as outside
# (any user may write there); Defender's own program folder under ProgramData does not.
function Test-OutsidePath([string]$Path) {
    $p = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"')) -replace '/', '\' -replace '^\\\\[?.]\\(?=[A-Za-z]:)', '' -replace '^\\\?\?\\', ''
    if ($p -match '^\\\\[^\\?.]') { return $true }
    if ($p -notmatch '^[A-Za-z]:\\') { return $false }
    # C:\Windows\..\ProgramData. (?s): a command line may hold line breaks, and without it the loop would never end
    while ($p -match '\\[^\\]+\\\.\.(?=\\|$)') { $q = $p -replace '(?s)^(.*?)\\[^\\]+\\\.\.(?=\\|$)', '$1'; if ($q -eq $p) { break }; $p = $q }
    if ($p -match '^[A-Za-z]:\\(PROGRA~[12]|ProgramData\\Microsoft\\Windows Defender\\Platform)\\') { return $false }
    foreach ($r in @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, 'C:\Windows', 'C:\Program Files', 'C:\Program Files (x86)') | Where-Object { $_ }) {
        if ("$p\".StartsWith("$r\", [StringComparison]::OrdinalIgnoreCase)) { return $p -match '^[A-Za-z]:\\Windows\\(Temp|Tasks)(\\|$)' }
    }
    $true
}
# The paths in a command line that Test-OutsidePath calls outside (a drive alone, such as "C:\", is not one)
function Get-OutsidePaths([string]$Cmd) {
    $c = [Environment]::ExpandEnvironmentVariables($Cmd)
    foreach ($m in [regex]::Matches($c, '(?i)(?<![a-z])[a-z]:[\\/](?:(?!\s+[a-z]:[\\/])[^"''|<>;,&])*|(?<![\\:\w?])\\\\[^\\/\s"''?.][^\\/\s"'']*\\[^"''|<>;,&]*')) {
        $p = $m.Value.Trim() -replace '\s+[/-].*$', ''
        if ($p -notmatch '^[A-Za-z]:[\\/]?$' -and (Test-OutsidePath $p)) { $p }
    }
}
# What is wrong with a TelemetryController Command (compatibility telemetry starts it as SYSTEM): Windows' own run a Microsoft-signed
# program directly in System32 or SysWOW64 with bare DLL names. Windows\Temp, Windows\Tasks and other Windows folders do not count.
function Get-TelemetryOdd([string]$Cmd) {
    $e = [Environment]::ExpandEnvironmentVariables("$Cmd").Trim(); $win = "$env:windir".TrimEnd('\')
    # Most of Windows 11's own entries give only an entry point CompatTelRunner calls in its own DLL (RunUpdate): bare words, no path.
    if ($e -match '^[A-Za-z_][A-Za-z0-9_]*(\s+[A-Za-z0-9_]+)*$' -and -not (Get-Command -CommandType Application -Name ($e -split '\s+')[0] -ErrorAction SilentlyContinue)) { return }
    $paths = @(@(ExePath $e) + @([regex]::Matches($e, '(?i)(?:[a-z]:\\|\\\\)(?:(?![a-z]:\\)[^"<>|*?\r\n])+?\.(exe|dll|com|scr|cmd|bat|ps1|vbs|vbe|js|jse|wsf|hta|cpl|msi)\b') | ForEach-Object { $_.Value }) | Where-Object { $_ } | Select-Object -Unique)
    foreach ($p in $paths) { $q = "$p".Trim('"'); if ($q -notmatch '[\\/]') { $q = "$win\System32\$q" }
        if ($q -notmatch "(?i)^$([regex]::Escape($win))\\(System32|SysWOW64)\\[^\\]+$") { "$p is not in System32"; continue }
        $sg = Sig $q; if ($sg -notmatch '^Valid\|Microsoft') { "$p is not signed by Microsoft [$sg]" } }
    if ($e -match '(?i)https?://|javascript:|\s-e(nc|ncodedcommand)?\s|frombase64') { 'it downloads or runs inline code' }
}
# Start-up places Windows reads that the run does not change (report only): Explorer and sign-in COM hooks, KnownDLLs, Winsock
# catalog DLLs, codecs, security support providers, LSA extensions, Office start-up folders, the machine PATH and the open command
# of common file types. Stock Windows names its own DLLs bare or in the Windows folder, and a vendor's under Program Files.
function Get-RegValues([string]$Key) {
    $p = Get-ItemProperty -LiteralPath $Key; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } }
}
function Get-ClsidDll([string]$Id, [string]$Classes = 'HKLM:\SOFTWARE\Classes') { "$(Reg "$Classes\CLSID\$("$Id".Trim())\InprocServer32" '(default)')".Trim() }
function Show-MoreAutostarts {
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    foreach ($w in '', 'WOW6432Node\') { try {
        $cls = if ($w) { 'HKLM:\SOFTWARE\WOW6432Node\Classes' } else { 'HKLM:\SOFTWARE\Classes' }; $r = "HKLM:\SOFTWARE\$w$($cv -replace '^SOFTWARE\\')"
        $hooks = @(foreach ($v in @(Get-RegValues "$r\ShellServiceObjectDelayLoad")) { , @('ShellServiceObjectDelayLoad', $v.Name, "$($v.Value)") }
            foreach ($v in @(Get-RegValues "$r\Explorer\SharedTaskScheduler")) { , @('SharedTaskScheduler', "$($v.Value)", $v.Name) }
            foreach ($v in @(Get-RegValues "$r\Explorer\ShellExecuteHooks")) { , @('ShellExecuteHooks', "$($v.Value)", $v.Name) }
            foreach ($k in @(Get-ChildItem -LiteralPath "$r\Explorer\ShellIconOverlayIdentifiers")) { , @('ShellIconOverlayIdentifiers', $k.PSChildName, "$(Reg $k.PSPath '(default)')") }
            foreach ($k in @(Get-ChildItem -LiteralPath "$r\Explorer\Browser Helper Objects")) { , @('Browser Helper Object', "$(Reg "$cls\CLSID\$($k.PSChildName)" '(default)')", $k.PSChildName) }
            foreach ($n in 'Credential Providers', 'PLAP Providers', 'Credential Provider Filters') { foreach ($k in @(Get-ChildItem -LiteralPath "$r\Authentication\$n")) { , @($n, "$(Reg $k.PSPath '(default)')", $k.PSChildName) } })
        foreach ($h in $hooks) { $dll = Get-ClsidDll $h[2] $cls; if (-not $dll -or -not (Test-OutsidePath $dll)) { continue }
            $sg = Sig ([Environment]::ExpandEnvironmentVariables($dll).Trim('"')); $l = "$($h[0]) $($h[1]) $($h[2]) loads $dll [$sg]"
            if ($sg -match '^Valid\|') { W "  $l" } else { FR $l $h[1] $dll } }
    } catch { Failed "the Explorer and sign-in hooks ($w)" $_ } }
    try {
        $sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        foreach ($v in @(Get-RegValues "$sm\KnownDLLs")) { $d = "$($v.Value)".Trim()
            if ($v.Name -match '^DllDirectory(32)?$') { if ($d -notmatch '(?i)^(%SystemRoot%|[a-z]:\\Windows)\\(system32|syswow64)$') { F "KnownDLLs $($v.Name) = $d (Windows: %SystemRoot%\system32 or syswow64)" } }
            elseif ($d -match '[\\/]') { F "KnownDLLs $($v.Name) = $d (Windows names each DLL bare; a path loads that file into every program)" } }
        $ex = @(Reg $sm 'ExcludeFromKnownDlls') | Where-Object { "$_".Trim() }; if ($ex) { F "Session Manager ExcludeFromKnownDlls = $($ex -join ', ') (lets a program load its own copy of these DLLs)" }
    } catch { Failed 'KnownDLLs' $_ }
    try {
        $ws = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
        foreach ($c in 'Catalog_Entries', 'Catalog_Entries64') {
            foreach ($k in @(Get-ChildItem -LiteralPath "$ws\NameSpace_Catalog5\$c")) { $d = "$(Reg $k.PSPath LibraryPath)"; if ($d -and (Test-OutsidePath $d)) { F "Winsock name space provider $($k.PSChildName) ($c) loads $d (every program that looks up a name)" } }
            foreach ($k in @(Get-ChildItem -LiteralPath "$ws\Protocol_Catalog9\$c")) { $b = @(Reg $k.PSPath PackedCatalogItem)   # a function's output: the bytes come back one by one
                if ($b.Count -gt 4) { $d = ([Text.Encoding]::Default.GetString([byte[]]$b) -split [char]0)[0]; if ($d -and (Test-OutsidePath $d)) { F "Winsock protocol provider (LSP) $($k.PSChildName) ($c) loads $d (every program that opens a socket)" } } } }
    } catch { Failed 'the Winsock catalogs' $_ }
    try {
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32') {
            foreach ($v in @(Get-RegValues $k)) { if (@(Get-OutsidePaths "$($v.Value)").Count) { F "Codec $($v.Name) = $($v.Value) ($(Split-Path $k -Leaf): loaded by every program that plays sound or video)" } } }
    } catch { Failed 'the codecs (Drivers32)' $_ }
    try {
        $sp = "$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders' SecurityProviders)"
        foreach ($n in @($sp -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '(?i)^(credssp|msapsspc|schannel|digest|msnsspc|pwdssp|tspkg|kerberos|msv1_0|wdigest|negoexts|pku2u|livessp|cloudap)\.dll$' })) { FR "Security support provider $n (SecurityProviders\SecurityProviders: loaded by LSA, sees sign-ins)" $n $n }
        $lx = 'HKLM:\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig'
        foreach ($k in @(Get-ChildItem -LiteralPath $lx -Recurse)) { foreach ($v in @(Get-RegValues $k.PSPath)) { foreach ($p in @(Get-OutsidePaths (@($v.Value) -join ' '))) { F "LSA extension $($k.PSChildName)\$($v.Name) loads $p (into lsass)" } } }
    } catch { Failed 'the LSA providers' $_ }
    try {
        $os = @(Get-Item -Path 'C:\Users\*\AppData\Roaming\Microsoft\Word\STARTUP', 'C:\Users\*\AppData\Roaming\Microsoft\Excel\XLSTART', 'C:\Users\*\AppData\Roaming\Microsoft\AddIns', 'C:\Program Files*\Microsoft Office*\root\Office*\STARTUP', 'C:\Program Files*\Microsoft Office*\root\Office*\XLSTART', 'C:\Program Files*\Microsoft Office*\Office*\STARTUP', 'C:\Program Files*\Microsoft Office*\Office*\XLSTART' -Force | Where-Object PSIsContainer)
        foreach ($d in $os) { foreach ($f in @(Get-ChildItem -LiteralPath $d.FullName -Force -File | Where-Object Name -ne 'desktop.ini')) { FR "Office start-up file $($f.FullName) (opened by every Word or Excel start; macros in it run)" $f.Name $f.FullName } }
    } catch { Failed 'the Office start-up folders' $_ }
    try {
        $path = @("$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' Path)" -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        foreach ($d in $path) { if ([Environment]::ExpandEnvironmentVariables($d).TrimEnd('\') -match '(?i)^[a-z]:\\Windows\\System32$') { break }
            if (Test-OutsidePath $d) { F "Machine PATH puts $d before System32 (a program there named like a Windows one runs instead of it)" } }
    } catch { Failed 'the machine PATH' $_ }
    try {
        foreach ($c in 'txtfile', 'htmlfile', 'http', 'https', 'regfile', 'VBSFile', 'VBEFile', 'JSFile', 'JSEFile', 'WSFFile', 'inffile', 'chm.file', 'Microsoft.PowerShellScript.1', 'Applications\notepad.exe') {
            foreach ($verb in 'open', 'edit', 'print') { $k = "HKLM:\SOFTWARE\Classes\$c\shell\$verb\command"; $v = "$(Reg $k '(default)')".Trim()
                if ($v -and @(Get-OutsidePaths $v).Count) { FR "File type $c $verb command = $v (runs when such a file is opened)" $c $v } } }
    } catch { Failed 'the file type commands' $_ }
}
# What starts when one account signs in or opens a program, apart from the Run keys of loaded profiles (listed by themselves).
# $Root is the account's hive; -RunKeys adds its Run keys.
function Show-UserHooks([string]$Root, [string]$Who, [switch]$RunKeys) {
    if ($RunKeys) { foreach ($k in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
        $p = Get-ItemProperty -LiteralPath "$Root\Software\Microsoft\Windows\CurrentVersion\$k"
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { if ($_.Name -match '^(OneDrive|OneDriveSetup|MicrosoftEdgeAutoLaunch.*)$' -and -not ($_.Value -match 'cmd|powershell|\.(bat|cmd|ps1|vbs|js)\b')) { W "  $Who $k\$($_.Name) = $($_.Value)" } else { FR "Autorun of $Who (not signed in) $k\$($_.Name) = $($_.Value)" $_.Name "$($_.Value)" } } } } }
    foreach ($x in @(@('Environment', 'UserInitMprLogonScript', 'runs at every sign-in'), @('Environment', 'COR_PROFILER', 'a DLL loaded into every .NET program'), @('Environment', 'COR_PROFILER_PATH', 'a DLL loaded into every .NET program'), @('Environment', 'CORECLR_PROFILER_PATH', 'a DLL loaded into every .NET program'),
            @('Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Load', 'starts at every sign-in'), @('Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Run', 'starts at every sign-in'),
            @('Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'Shell', 'replaces the desktop'), @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'Shell', 'replaces the desktop'), @('Software\Microsoft\Command Processor', 'AutoRun', 'runs in every Command Prompt'))) {
        $v = "$(Reg "$Root\$($x[0])" $x[1])".Trim()
        if ($v -and -not ($x[1] -eq 'Shell' -and $v -match '^(C:\\Windows\\)?explorer\.exe$')) { F "Logon hook of ${Who}: $($x[0])\$($x[1]) = $v ($($x[2]))" }
    }
    $scr = "$(Reg "$Root\Control Panel\Desktop" 'SCRNSAVE.EXE')"; if ($scr -and (Test-OutsidePath $scr)) { F "Logon hook of ${Who}: screen saver $scr (outside Windows)" }
}
# COM classes an account registers for itself: they win over the machine's own. OneDrive and other programs installed per user
# have some, so a validly signed program is only listed.
function Show-UserCom([string]$Root, [string]$Who) {
    foreach ($c in Get-ChildItem -LiteralPath "$Root\CLSID") { try {
        foreach ($s in 'InprocServer32', 'LocalServer32') {
            $k = "$($c.PSPath)\$s"; $v = "$(Reg $k '(default)')".Trim(); $sct = Reg "$($c.PSPath)\ScriptletURL" '(default)'
            if ($s -eq 'InprocServer32' -and $sct) { F "COM hijack? $Who registers $($c.PSChildName) as a script: $sct" }
            $far = @(Get-OutsidePaths $v); if (-not $far) { continue }
            $sg = Sig (ExePath ([Environment]::ExpandEnvironmentVariables($(if ($v -match '^"') { $v } else { "`"$($far[0])`"" }))))
            $l = "$Who registers COM class $($c.PSChildName) $s = $v [$sg]"
            if ($sg -match '^Valid\|' -or $sg -eq 'missing') { W "  $l" } else { F "COM hijack? $l" }
        }
    } catch { Failed "COM class $($c.PSChildName) of $Who" $_ } }
}
# Loads a temporary copy of a hive file, runs $Do with its registry path, unloads and deletes the copy. The file itself is only read.
function Use-HiveCopy([string]$File, [string]$Name, [scriptblock]$Do) {
    $tmp = Join-Path $env:TEMP "cp-audit-$Name-$PID.dat"; $mnt = "HKU\CP_Audit$Name$PID"
    Copy-Item -LiteralPath $File $tmp -Force -ErrorAction Stop
    foreach ($l in 'LOG1', 'LOG2') { if (Test-Path -LiteralPath "$File.$l") { Copy-Item -LiteralPath "$File.$l" "$tmp.$l" -Force } }   # changes not yet written into the hive
    try {
        $o = & reg.exe load $mnt $tmp 2>&1; if ($LASTEXITCODE) { throw "reg load: $o" }
        try { & $Do "Registry::HKEY_USERS\CP_Audit$Name$PID" }
        finally { for ($i = 0; $i -lt 5; $i++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload $mnt 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }
            if ($LASTEXITCODE) { F "the temporary hive copy $mnt could not be unloaded: close this window, then run: reg unload $mnt   (and delete $tmp)" } }
    } finally { Get-ChildItem "$tmp*" -Force | Remove-Item -Force }
}
# Programs that run someone else's code: their own path and signature say nothing, the command line does.
$ScriptHostRx = '^(powershell|powershell_ise|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|msbuild|installutil|pythonw?[\d.]*|javaw?|node|perl|ruby|php)$'
# Why a script host's command line is worth a flag: a file outside Windows and Program Files, or hidden, encoded or downloaded code
function Get-HostRisk([string]$Cmd) {
    $rest = $Cmd -replace '^\s*("[^"]*"|\S+)\s*'   # without the host program itself
    $far = @(Get-OutsidePaths $rest); if ($far) { return "runs $($far[0])" }
    if ($rest -match '(?i)\s-(e|ec|enc\w*)\s|^-(e|ec|enc\w*)\s|frombase64|-w\w*\s+hidden|https?://|javascript:|downloadstring|downloadfile') { 'runs hidden, encoded or downloaded code' }
}
# ---- Known-good names: parts of a clean Windows, of Edge, Defender and OneDrive, the guest tools a practice VM has (virtio, QEMU,
# SPICE, VMware) and the practice scorer C:\Bluefire. The checks of the steps leave these out; the end counts every finding that still
# names one ("of which on the known-good list N"), so noise shows itself.
$KnownGoodServiceRx = '(?i)^(AarSvc|AJRouter|ALG|AppIDSvc|Appinfo|AppMgmt|AppReadiness|AppVClient|AppXSvc|AssignedAccessManagerSvc|AudioEndpointBuilder|Audiosrv|autotimesvc|AxInstSV|BcastDVRUserService|BDESVC|BFE|BITS|BluetoothUserService|BrokerInfrastructure|BTAGService|BthAvctpSvc|bthserv|camsvc|CaptureService|cbdhsvc|CDPSvc|CDPUserSvc|CertPropSvc|ClipSVC|cloudidsvc|COMSysApp|ConsentUxUserSvc|CoreMessagingRegistrar|CredentialEnrollmentManagerUserSvc|CryptSvc|CscService|DcomLaunch|dcsvc|defragsvc|DeviceAssociationBrokerSvc|DeviceAssociationService|DeviceInstall|DevicePickerUserSvc|DevicesFlowUserSvc|DevQueryBroker|Dhcp|diagnosticshub\.standardcollector\.service|diagsvc|DiagTrack|DialogBlockingService|DispBrokerDesktopSvc|DisplayEnhancementService|DmEnrollmentSvc|dmwappushservice|Dnscache|DoSvc|dot3svc|DPS|DsmSvc|DsSvc|DusmSvc|EapHost|edgeupdate|edgeupdatem|EFS|embeddedmode|EntAppSvc|EventLog|EventSystem|fdPHost|FDResPub|fhsvc|FontCache|FontCache3\.0\.0\.0|FrameServer|FrameServerMonitor|GameInputSvc|gpsvc|GraphicsPerfSvc|hidserv|HvHost|icssvc|IKEEXT|InstallService|InventorySvc|iphlpsvc|IpxlatCfgSvc|KeyIso|KPSSVC|KtmRm|LanmanServer|LanmanWorkstation|lfsvc|LicenseManager|lltdsvc|lmhosts|LSM|LxpSvc|MapsBroker|McpManagementService|MDCoreSvc|MessagingService|MicrosoftEdgeElevationService|MixedRealityOpenXRSvc|mpssvc|MSDTC|MSiSCSI|msiserver|MsKeyboardFilter|NaturalAuthentication|NcaSvc|NcbService|NcdAutoSetup|Netlogon|Netman|netprofm|NetSetupSvc|NetTcpPortSharing|NgcCtnrSvc|NgcSvc|NlaSvc|nsi|OneSyncSvc|p2pimsvc|p2psvc|PcaSvc|PeerDistSvc|perceptionsimulation|PerfHost|PhoneSvc|PimIndexMaintenanceSvc|pla|PlugPlay|PNRPAutoReg|PNRPsvc|PolicyAgent|Power|PrintNotify|PrintWorkflowUserSvc|ProfSvc|PushToInstall|QWAVE|RasAuto|RasMan|RemoteAccess|RemoteRegistry|RetailDemo|RmSvc|RpcEptMapper|RpcLocator|RpcSs|SamSs|SCardSvr|ScDeviceEnum|Schedule|SCPolicySvc|SDRSVC|seclogon|SecurityHealthService|SEMgrSvc|SENS|Sense|SensorDataService|SensorService|SensrSvc|SessionEnv|SgrmBroker|SharedAccess|SharedRealitySvc|ShellHWDetection|shpamsvc|smphost|SmsRouter|SNMPTRAP|spectrum|Spooler|sppsvc|SSDPSRV|ssh-agent|SstpSvc|StateRepository|StiSvc|StorSvc|svsvc|swprv|SysMain|SystemEventsBroker|TabletInputService|TapiSrv|TermService|TextInputManagementService|Themes|TieringEngineService|TimeBrokerSvc|TokenBroker|TrkWks|TroubleshootingSvc|TrustedInstaller|tzautoupdate|UALSVC|UdkUserSvc|UevAgentService|uhssvc|UmRdpService|UnistoreSvc|upnphost|UserDataSvc|UserManager|UsoSvc|VacSvc|VaultSvc|vds|vmicguestinterface|vmicheartbeat|vmickvpexchange|vmicrdv|vmicshutdown|vmictimesync|vmicvmsession|vmicvss|VSS|W32Time|WaaSMedicSvc|WalletService|WarpJITSvc|wbengine|WbioSrvc|Wcmsvc|wcncsvc|WdiServiceHost|WdiSystemHost|WdNisSvc|WebClient|webthreatdefsvc|webthreatdefusersvc|Wecsvc|WEPHOSTSVC|wercplsupport|WerSvc|WFDSConMgrSvc|WiaRpc|WinDefend|WinHttpAutoProxySvc|Winmgmt|WinRM|wisvc|WlanSvc|wlidsvc|wlpasvc|WManSvc|wmiApSrv|WMPNetworkSvc|workfolderssvc|WpcMonSvc|WPDBusEnum|WpnService|WpnUserService|wscsvc|WSearch|wuauserv|wudfsvc|WwanSvc|XblAuthManager|XblGameSave|XboxGipSvc|XboxNetApiSvc|ADWS|DFSR|DNS|IsmServ|Kdc|kdssvc|NTDS|NtFrs|W3SVC|WAS|IISADMIN|AppHostSvc|ftpsvc|WMSVC|aspnet_state|DHCPServer|CertSvc|MSMQ|WSService|QEMU-GA|qemu-ga|QEMU Guest Agent VSS Provider|BalloonService|VirtioFsSvc|spice-agent|vdservice|VMTools|VGAuthService|vm3dservice|CyberPatriot\w*|CCSClient|Bluefire\w*)(_[0-9a-f]{4,8})?$'
$KnownGoodTaskRx = '(?i)^(\\Microsoft\\.*|\\MicrosoftEdgeUpdateTaskMachine(Core|UA)\S*|\\OneDrive.*|\\CreateExplorerShellUnelevatedTask|\\User_Feed_Synchronization-.*|\\Bluefire.*)$'
$KnownGoodRunRx = '(?i)^(SecurityHealth|WindowsDefender|Windows Defender|MicrosoftEdgeAutoLaunch_\w*|OneDrive|OneDriveSetup|VMware User Process|vmware-tray|spice-vdagent|vdagent|RtHDVCpl|Bluefire\w*)$'
$KnownGoodPathRx = '(?i)(?<![\w])[a-z]:\\Bluefire(?![\w-])|\\(virtio-win|virtio|qemu-ga|QEMU Guest Agent|SPICE Guest Tools|spice-vdagent|Red Hat|VirtIO-FS|VMware\\VMware Tools)(\\|$)'
$KnownSignerRx = '(?i)^(Microsoft\b|Red Hat|VMware|Intel|Realtek|NVIDIA|Advanced Micro Devices|AMD\b|Citrix|Oracle|Parallels|QEMU|Synaptics|Broadcom|Qualcomm)'
# A name of a clean Windows: a stock service, task or Run value, when its program (if one is given) lies in Windows, Program Files or C:\Bluefire.
function Test-KnownGood([string]$Name, [string]$Path = '') {
    $n = "$Name".Trim(); if (-not $n) { return $false }
    $inside = -not $Path -or -not (Test-OutsidePath (ExePath $Path)) -or $Path -match $KnownGoodPathRx
    $inside -and ($n -match $KnownGoodServiceRx -or $n -match $KnownGoodTaskRx -or $n -match $KnownGoodRunRx -or $n -match $ScorerRx)
}
function Test-KnownSigner([string]$Sig) { "$Sig" -match '^Valid\|' -and ("$Sig" -replace '^Valid\|') -match $KnownSignerRx }
function Shorten([string]$Text, [int]$Max = 300) { $t = ("$Text" -replace '\s+', ' ').Trim(); if ($t.Length -gt $Max) { $t.Substring(0, $Max) + ' ...' } else { $t } }

# ---- Side by side: slow parts that need nothing from the rest (registry and drive searches, signatures of many files, the sweep)
# start at the beginning in their own runspaces and are collected where their section prints them. Without runspaces they run one
# after the other when they are collected, as before. A side part only reads and returns objects; the main part prints them.
$SideFns = 'Test-OutsidePath', 'Get-OutsidePaths', 'ExePath', 'Sig', 'SigStatus', 'Reg', 'Search-OrgRegistry'
$Side = @{}; $SidePool = $null
function Open-SidePool {
    try {
        $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        if ([Environment]::OSVersion.Platform -eq 'Win32NT') { try { $iss.ExecutionPolicy = 'Bypass' } catch { } }   # so the sweep script may run
        foreach ($fn in $SideFns) { $c = Get-Command $fn -CommandType Function -ErrorAction SilentlyContinue; if ($c) { $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry $fn, $c.Definition)) } }
        $p = [runspacefactory]::CreateRunspacePool($iss); [void]$p.SetMaxRunspaces(4); $p.Open(); $p
    } catch { $null }
}
function Start-Side([string]$Name, [scriptblock]$Code, [object[]]$Arg = @()) {
    if ($script:SidePool) {
        try { $ps = [powershell]::Create(); $ps.RunspacePool = $script:SidePool; [void]$ps.AddScript($Code.ToString()); foreach ($a in $Arg) { [void]$ps.AddArgument($a) }
            $Side[$Name] = @{ PS = $ps; Handle = $ps.BeginInvoke(); Code = $Code; Arg = $Arg; Start = Get-Date }; return } catch { }
    }
    $Side[$Name] = @{ PS = $null; Code = $Code; Arg = $Arg; Start = Get-Date }
}
# The part's output (it waits for it). One that fails costs a line of its own, and its section says so.
function Receive-Side([string]$Name) {
    $s = $Side[$Name]; if (-not $s) { return }; $Side.Remove($Name)
    if ($s.PS) { try { $s.PS.EndInvoke($s.Handle) } catch { Failed "the side-by-side part $Name" $_ } finally { $s.PS.Dispose() } }
    else { $a = @($s.Arg); try { & $s.Code @a } catch { Failed "the part $Name" $_ } }
}

# ---- The end: the count line of each step, and the findings that name something on the known-good list.
function Get-StepCountLines($Steps, $Finds) {
    foreach ($n in 1..12) {
        $s = $Steps[$n]; $c = @($Finds | Where-Object { $_.Step -eq $n } | ForEach-Object Text | Sort-Object -Unique).Count
        $more = @(@($s.Notes) | Where-Object { $_ } | ForEach-Object { "not run: $_" }) + @(if ($s.Errors) { "$($s.Errors) error(s), see SECTIONS" })
        $tail = if ($more) { ' (' + ($more -join '; ') + ')' } else { '' }
        if ($s.NotRun) { "step ${n}: NOT RUN, $($s.NotRun)" }
        elseif (-not $s.Ran) { "step ${n}: NOT RUN, its section did not start (the audit stopped before it)" }
        else { "step ${n}: $($s.Looked) looked at, $c findings$tail" }
    }
}
function Get-KnownGoodHits($Finds) { @($Finds | Where-Object { ($_.Subject -and (Test-KnownGood $_.Subject)) -or "$($_.Text) $($_.Subject)" -match $KnownGoodPathRx -or "$($_.Text) $($_.Subject)" -match $ScorerRx }) }
# ---- Steps 1 and 2: the README twice, the forensics questions first.
# The README's sentences: split after a full stop, at line ends and at list bullets.
function Get-ReadmeSentences([string]$Text) {
    @("$Text" -split '(?<=[.!?])\s+(?=[A-Z0-9"(])|\r?\n|\u2022|\u00b7' | ForEach-Object { ($_ -replace '\s+', ' ' -replace '^\s*([-*]|\d{1,2}[.)])\s+').Trim() } | Where-Object { $_.Length -ge 4 -and $_ -match '[A-Za-z]{2}' })
}
# List A (what must stay) and list B (numbers, names and rules asked for)
$ReadmeKeepRx = '(?i)\b(must|need(s|ed)?|required?|requires|critical|essential|necessary|keep|kept|remain|stay|should\s+(be|remain|stay|run|keep)|do\s+not\s+(remove|delete|disable|stop|uninstall|change|touch)|authori[sz]ed|approved)\b'
$ReadmeRuleRx = '\d|(?i)\b(at\s+(least|most)|only|no\s+(more|less|fewer)\s+than|minimum|maximum|every|never|always|exactly)\b'
$ReadmeOffRx = '(?i)\b(disabl\w*|stop\w*|remov\w*|turn(ed)?\s+off|uninstall\w*|prohibit\w*|unauthori[sz]ed|forbidden|not\s+(be\s+)?(running|needed|required|necessary|allowed|permitted|used|authori[sz]ed))\b'
function Get-ReadmeLists([string[]]$Sentences) {
    [pscustomobject]@{ Keep = @($Sentences | Where-Object { $_ -match $ReadmeKeepRx }); Rules = @($Sentences | Where-Object { $_ -match $ReadmeRuleRx }) }
}
# A list A sentence that wants the thing to stay on ("must keep running", "must not be stopped"), not one that wants it off.
function Test-ReadmeWants([string]$Sentence) {
    $Sentence -match $ReadmeKeepRx -and ($Sentence -notmatch $ReadmeOffRx -or $Sentence -match '(?i)\b(do|must|should|may)\s+not\s+(be\s+)?(remov|delet|disabl|stop|uninstall|turn)')
}
# Services a list A sentence names (by its name, case and all, or by a display name of two words or more) with that sentence; Bad
# when it is switched off or an automatic one is not running: removing or stopping what the README needs costs points.
function Get-ReadmeServiceMisses($Services, [string[]]$Keep) {
    $want = @($Keep | Where-Object { Test-ReadmeWants $_ })
    foreach ($s in $Services) {
        $n = "$($s.Name)"; $dn = "$($s.DisplayName)"; $hit = $null
        foreach ($l in $want) {
            if ($n.Length -ge 3 -and $n -cnotmatch '^[A-Z][a-z]+$' -and $l -cmatch "(?<![\w-])$([regex]::Escape($n))(?![\w-])") { $hit = $l; break }
            if (@($dn -split '\s+' | Where-Object { $_ }).Count -ge 2 -and $l -match "(?i)(?<![\w-])$([regex]::Escape($dn))(?![\w-])") { $hit = $l; break }
        }
        if (-not $hit) { continue }
        [pscustomobject]@{ Name = $n; DisplayName = $dn; State = "$($s.State)"; StartMode = "$($s.StartMode)"; Sentence = $hit
            Bad = "$($s.StartMode)" -eq 'Disabled' -or ("$($s.State)" -ne 'Running' -and "$($s.StartMode)" -eq 'Auto') }
    }
}
# One forensics question file: the scored part follows the last ruler line (=====); the examples above it do not count.
function Read-ForensicsQuestion([string]$Path, [string[]]$Lines) {
    $r = -1; for ($i = 0; $i -lt $Lines.Count; $i++) { if ("$($Lines[$i])" -match '^\s*={10,}\s*$') { $r = $i } }
    $part = @($Lines | Select-Object -Skip ($r + 1))
    $ans = @($part | Where-Object { "$_" -match '^\s*ANSWER\s*:' } | ForEach-Object { ("$_" -replace '^\s*ANSWER\s*:\s*', '').Trim() })
    $q = (@($part | Where-Object { "$_".Trim() -and "$_" -notmatch '^\s*(ANSWER|EXAMPLE)\s*:' }) -join ' ').Trim()
    [pscustomobject]@{ File = $Path; Question = $q; Answers = $ans; Open = -not @($ans | Where-Object { $_ -and $_ -notmatch '^<\s*Type Answer Here\s*>$' }).Count }
}

# ---- Step 3: the organisation's name. Planted programs get business-like names in business-like folders; Windows' own parts never
# carry the company's name. The name is taken from the README's title and first sentences: runs of capitalised words that are not
# words of the README form itself (README, Windows, Server ...), with the run written together and its initials as short forms.
$OrgStopRx = '(?i)^(readme|read|me|cyberpatriot|bluefire|ccs|windows|server|servers|microsoft|ubuntu|debian|linux|mint|freebsd|image|images|competition|practice|round|scenario|company|corporation|corp|inc|llc|ltd|the|this|that|these|those|welcome|your|you|our|we|it|its|in|on|at|for|of|and|or|to|a|an|as|is|are|be|was|has|have|please|note|notes|instructions|forensics|question|questions|domain|controller|controllers|workstation|workstations|desktop|web|mail|email|file|files|print|network|security|administrator|administrators|admin|admins|user|users|team|staff|office|department|it|help|desk|home|version|edition|standard|datacenter|pro|enterprise|professional|overview|introduction|active|directory|internet|information|services|service|iis|exchange|sql|dns|dhcp|ftp|smb|rdp|remote|critical|required|authorized|unauthorized|competition|guidelines|scoring|points|answer|answers|important|warning|all|any|each|every|new|old|main|local|default|system|systems|computer|computers|machine|after|before|when|while|if|do|not|must|may|can|will|should|they|their|there|here|is|by|with|from|about|i|my|he|she|his|her|them|who|what|which|how|why|where|january|february|march|april|may|june|july|august|september|october|november|december|monday|tuesday|wednesday|thursday|friday|saturday|sunday|\d+)$'
function Get-OrgNames([string]$Text) {
    $lines = @("$Text" -split '\r?\n' | ForEach-Object { ($_ -replace '\s+', ' ').Trim() } | Where-Object { $_ -match '[A-Za-z]{3}' })
    if (-not $lines) { return }
    $head = @($lines[0]) + @(Get-ReadmeSentences (@($lines | Select-Object -Skip 1 -First 8) -join "`n") | Select-Object -First 2)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($h in $head) {
        foreach ($m in [regex]::Matches($h, "[A-Z][A-Za-z0-9&'-]*(?:\s+[A-Z][A-Za-z0-9&'-]*)*")) {
            $run = @()
            foreach ($w in @($m.Value -split '\s+') + @('')) {
                $c = $w.Trim("'", '-', '&')
                if ($c -and $c -notmatch $OrgStopRx -and $c -match '[A-Za-z]{2}') { $run += $c; continue }
                if ($run.Count -eq 1 -and $run[0].Length -ge 4) { $out.Add($run[0]) }
                elseif ($run.Count -ge 2) { $out.Add($run -join ' '); $out.Add($run -join ''); $ini = ($run | ForEach-Object { $_.Substring(0, 1) }) -join ''; if ($ini.Length -ge 3) { $out.Add($ini.ToUpper()) } }
                $run = @()
            }
        }
    }
    $seen = @{}; @(foreach ($o in $out) { if ($o -and -not $seen.ContainsKey($o)) { $seen[$o] = 1; $o } }) | Select-Object -First 5   # keys ignore case
}
# A whole word (use -cmatch): also at a capital that starts the next word ("ExampleCoSync" holds "ExampleCo", "ExampleCompany" does not)
function Get-OrgRx([string]$Term) { "(?<![A-Za-z0-9])(?i:$([regex]::Escape($Term)))(?![a-z0-9])" }
# The registry places step 3 reads (under HKLM), each with how many levels of subkeys below it are read: every vendor key at the
# top of SOFTWARE (both views), the services, and the places in Microsoft's keys where programs are made to start, installed or
# excused (Run keys, Uninstall, App Paths, Winlogon, IFEO, Active Setup, Defender exclusions, firewall rules, logon scripts ...).
# NamesOnly: only the names of the subkeys (Microsoft's keys and the classes, for the count of a word Windows itself uses).
# The rest of Microsoft's keys and of the classes is not read: a walk of the whole of SOFTWARE takes many minutes on a server.
$OrgRegPlaces = @(
    @{ Path = 'SOFTWARE'; Depth = 6; Skip = '^(Microsoft|Classes|WOW6432Node)$' }
    @{ Path = 'SOFTWARE\WOW6432Node'; Depth = 6; Skip = '^(Microsoft|Classes)$' }
    @{ Path = 'SOFTWARE\Microsoft'; Depth = 2; NamesOnly = $true }
    @{ Path = 'SOFTWARE\WOW6432Node\Microsoft'; Depth = 2; NamesOnly = $true }
    @{ Path = 'SOFTWARE\Classes'; Depth = 1; NamesOnly = $true }
    @{ Path = 'SYSTEM\CurrentControlSet\Services'; Depth = 2 }
    @{ Path = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'; Depth = 2 }
    @{ Path = 'SYSTEM\CurrentControlSet\Control\Session Manager'; Depth = 1 }
    @{ Path = 'SYSTEM\CurrentControlSet\Control\Lsa'; Depth = 1 }
    @{ Path = 'SYSTEM\CurrentControlSet\Control\Print'; Depth = 3 }
    @{ Path = 'SYSTEM\CurrentControlSet\Control\NetworkProvider'; Depth = 1 }
) + @(foreach ($w in 'SOFTWARE\Microsoft', 'SOFTWARE\WOW6432Node\Microsoft') {
    foreach ($p in @('Windows\CurrentVersion\Run', 1), @('Windows\CurrentVersion\RunOnce', 1), @('Windows\CurrentVersion\RunOnceEx', 2), @('Windows\CurrentVersion\RunServices', 1),
        @('Windows\CurrentVersion\RunServicesOnce', 1), @('Windows\CurrentVersion\Policies', 3), @('Windows\CurrentVersion\Uninstall', 1), @('Windows\CurrentVersion\App Paths', 1),
        @('Windows\CurrentVersion\Explorer\StartupApproved', 1), @('Windows\CurrentVersion\Explorer\ShellServiceObjectDelayLoad', 0), @('Windows\CurrentVersion\ShellServiceObjectDelayLoad', 0),
        @('Windows\CurrentVersion\Explorer\Browser Helper Objects', 1), @('Windows\CurrentVersion\Explorer\SharedTaskScheduler', 0), @('Windows\CurrentVersion\Explorer\ShellExecuteHooks', 0),
        @('Windows\CurrentVersion\Authentication\Credential Providers', 1), @('Windows\CurrentVersion\Group Policy\Scripts', 4), @('Windows\CurrentVersion\SharedDLLs', 0),
        @('Windows\CurrentVersion\Installer\Folders', 0), @('Windows NT\CurrentVersion\Winlogon', 2), @('Windows NT\CurrentVersion\Windows', 0),
        @('Windows NT\CurrentVersion\Image File Execution Options', 1), @('Windows NT\CurrentVersion\SilentProcessExit', 1), @('Windows NT\CurrentVersion\AppCompatFlags\Custom', 1),
        @('Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB', 1), @('Windows NT\CurrentVersion\Drivers32', 0), @('Windows NT\CurrentVersion\Svchost', 0),
        @('Active Setup\Installed Components', 1), @('Windows Defender\Exclusions', 1), @('Netsh', 0)) { @{ Path = "$w\$($p[0])"; Depth = $p[1] } } })
# The keys whose own name, and the values whose name or text, hold one of the names, in one walk for all of them, any case and also
# inside a longer word (as "reg query /f" finds them; Select-OrgHits keeps whole words). $Hklm is HKLM opened with .NET
# (Microsoft.Win32.RegistryKey) or a stand-in with its methods. Each place stops after $Cap keys; the last object is a Note.
function Search-OrgRegistry($Hklm, $Places, [string[]]$Terms, [int]$Cap = 20000) {
    $rx = New-Object regex ((@($Terms | Where-Object { $_ } | ForEach-Object { [regex]::Escape("$_") }) -join '|'), 'IgnoreCase, CultureInvariant, Compiled')
    $seen = @{}; $keys = 0; $cut = @()
    foreach ($pl in $Places) {
        $root = $null; try { $root = $Hklm.OpenSubKey($pl.Path) } catch { }; if (-not $root) { continue }
        $todo = New-Object System.Collections.Stack; $todo.Push(@($root, 0)); $n = 0
        while ($todo.Count) {
            $e = $todo.Pop(); $k = $e[0]; $d = [int]$e[1]; $name = "$($k.Name)"
            if ($seen.ContainsKey($name)) { try { $k.Close() } catch { }; continue }
            $seen[$name] = 1; $n++; $keys++
            if ($n -gt $Cap) { $cut += "HKLM\$($pl.Path)"; try { $k.Close() } catch { }; while ($todo.Count) { try { $todo.Pop()[0].Close() } catch { } }; break }
            if (-not $pl.NamesOnly) {
                $vn = @(); try { $vn = @($k.GetValueNames()) } catch { }
                foreach ($v in $vn) {
                    $x = $null; try { $x = $k.GetValue($v, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } catch { }
                    $s = if ($x -is [string]) { $x } elseif ($x -is [string[]]) { $x -join ' ' } else { '' }
                    if ($rx.IsMatch("$v") -or ($s -and $rx.IsMatch($s))) { [pscustomobject]@{ Key = $name; Name = "$v"; Data = $s } }
                }
            }
            if ($d -gt 0 -and $rx.IsMatch(($name -split '\\')[-1])) { [pscustomobject]@{ Key = $name; Name = ''; Data = '' } }
            if ($d -lt [int]$pl.Depth) {
                $sub = @(); try { $sub = @($k.GetSubKeyNames()) } catch { }
                foreach ($c in $sub) {
                    if ($d -eq 0 -and $pl.Skip -and $c -match $pl.Skip) { continue }
                    if ($pl.NamesOnly -and $d + 1 -ge [int]$pl.Depth) { if ($rx.IsMatch("$c")) { [pscustomobject]@{ Key = "$name\$c"; Name = ''; Data = '' } }; continue }
                    $ck = $null; try { $ck = $k.OpenSubKey($c) } catch { }; if ($ck) { $todo.Push(@($ck, ($d + 1))) }
                }
            }
            try { $k.Close() } catch { }
        }
    }
    [pscustomobject]@{ Note = "$keys registry keys read in $(@($Places).Count) places$(if ($cut) { "; stopped after $Cap keys in $($cut -join ', ')" })"; Keys = $keys }
}
# "reg query ... /s /f" output as Key, Name, Data (a key line without values is a hit on the key's own name)
function ConvertFrom-RegQuery([string[]]$Lines) {
    $key = $null; $had = $false
    foreach ($l in @($Lines) + @('End of search')) {
        if ("$l" -match '^(HKEY_\S.*?)\s*$') { if ($key -and -not $had) { [pscustomobject]@{ Key = $key; Name = ''; Data = '' } }; $key = $matches[1]; $had = $false }
        elseif ($key -and "$l" -match '^\s{2,}(.*?)\s{2,}(REG_\w+)(?:\s{2,}(.*))?\s*$') { $had = $true; [pscustomobject]@{ Key = $key; Name = $matches[1]; Data = "$($matches[3])".Trim() } }
        elseif ("$l" -match '^\s*End of search') { if ($key -and -not $had) { [pscustomobject]@{ Key = $key; Name = ''; Data = '' } }; $key = $null; $had = $false }
    }
}
# The README names the thing in full (a name longer than the organisation's own that holds it): listed, not flagged.
function Test-ReadmeNamesInFull([string]$Readme, [string]$Term, [string[]]$Names) {
    foreach ($n in $Names) { $n = "$n".Trim(); if ($n.Length -lt $Term.Length + 3 -or $n.IndexOf($Term, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        if ($Readme -match "(?i)(?<![A-Za-z0-9])$([regex]::Escape($n))(?![A-Za-z0-9])") { return $n } }
}
# Registry hits, one per key. Left out: the name only inside this computer's or this domain's own name (DOMAIN\user, the domain's
# DNS name, DC=..., \\COMPUTER), the owner and organisation Windows was registered to, the practice scorer and the guest tools.
function Select-OrgHits($Hits, [string]$Term, [string]$Readme, [string[]]$Own) {
    $rx = Get-OrgRx $Term; $byKey = [ordered]@{}
    $ownRx = @(foreach ($o in @($Own | Where-Object { "$_".Trim() } | Select-Object -Unique)) { $e = [regex]::Escape("$o".Trim()); if ("$o" -match '\.') { "(?i)$e" } else { "(?i)(?<![\\\w])$e\\|DC=$e\b|\\\\$e\b" } })
    foreach ($h in $Hits) {
        if ("$($h.Key)`n$($h.Name)`n$($h.Data)" -cnotmatch $rx -or "$($h.Name)" -match '^(RegisteredOrganization|RegisteredOwner)$') { continue }
        $d = "$($h.Data)".Trim(); if ($Own | Where-Object { "$_" -and $d -eq "$_" }) { continue }
        $txt = "$($h.Key)`n$($h.Name)`n$d"; foreach ($o in $ownRx) { $txt = $txt -replace $o, ' ' }
        if ($txt -cnotmatch $rx -or $txt -match $ScorerRx -or $txt -match $KnownGoodPathRx) { continue }
        if (-not $byKey.Contains($h.Key)) { $byKey[$h.Key] = New-Object System.Collections.ArrayList }
        if ($h.Name -or $d) { [void]$byKey[$h.Key].Add($h) }
    }
    foreach ($k in $byKey.Keys) {
        $leaf = ($k -split '\\')[-1]; $vals = $byKey[$k].ToArray()
        $named = Test-ReadmeNamesInFull $Readme $Term (@($leaf) + @($vals | ForEach-Object { $_.Name; $_.Data }))
        $v = if ($vals) { ' (' + (@($vals | Select-Object -First 3 | ForEach-Object { "$($_.Name) = $(Shorten $_.Data 120)" }) -join '; ') + $(if ($vals.Count -gt 3) { "; $($vals.Count - 3) more" }) + ')' } else { '' }
        [pscustomobject]@{ Flag = -not $named; Subject = $leaf; Text = "$(if ($named) { "(README names it: $named) " })Organisation name '$Term' in the registry: $($k -replace '^HKEY_LOCAL_MACHINE', 'HKLM')$v" }
    }
}
function Select-OrgTasks($Tasks, [string]$Term, [string]$Readme) {
    $rx = Get-OrgRx $Term
    foreach ($t in $Tasks) {
        $acts = @($t.Actions | Where-Object { $_ } | ForEach-Object { "$($_.Execute) $($_.Arguments) $($_.WorkingDirectory)".Trim() }) -join ' | '
        if ("$($t.TaskPath)$($t.TaskName) $($t.Author) $($t.Description) $acts" -cnotmatch $rx -or "$($t.TaskName) $acts" -match $ScorerRx) { continue }
        $named = Test-ReadmeNamesInFull $Readme $Term @($t.TaskName)
        [pscustomobject]@{ Flag = -not $named; Subject = "$($t.TaskName)"; Text = "$(if ($named) { "(README names it: $named) " })Organisation name '$Term' in scheduled task $($t.TaskPath)$($t.TaskName) -> $(Shorten $acts 240)" }
    }
}
# Folders and files whose own name holds the organisation's name (the places planted programs are put)
function Select-OrgItems([string[]]$Paths, [string]$Term, [string]$Readme) {
    $rx = Get-OrgRx $Term
    foreach ($p in $Paths) {
        $leaf = ("$p".TrimEnd('\') -split '\\')[-1]; if ($leaf -cnotmatch $rx -or $p -match $ScorerRx -or $p -match $KnownGoodPathRx) { continue }
        $named = Test-ReadmeNamesInFull $Readme $Term @($p, $leaf)
        [pscustomobject]@{ Flag = -not $named; Subject = $leaf; Text = "$(if ($named) { "(README names it: $named) " })Organisation name '$Term' in a folder or file name: $p" }
    }
}

# ---- Steps 4 and 5: against a clean copy, and what has no valid signature.
# Side part: the programs, libraries and drivers directly in the Windows folders that were written after Windows was installed,
# newest first, with their signatures (a clean Windows has only Microsoft's there, and the drivers of its hardware).
$WinSigJob = { param([datetime]$Since, [string]$Win, [int]$Max)
    $ErrorActionPreference = 'SilentlyContinue'
    $l = foreach ($d in $Win, "$Win\System32", "$Win\SysWOW64", "$Win\System32\drivers") { if (-not [IO.Directory]::Exists($d)) { continue }
        foreach ($f in [IO.Directory]::GetFiles($d)) { if ($f -notmatch '(?i)\.(exe|dll|sys|scr|cpl|ocx|com|drv)$') { continue }
            $i = New-Object IO.FileInfo $f; if ($i.LastWriteTime -ge $Since -or $i.CreationTime -ge $Since) { $i } } }
    foreach ($i in @($l | Sort-Object LastWriteTime -Descending | Select-Object -First $Max)) { [pscustomobject]@{ Path = $i.FullName; Sig = (Sig $i.FullName); Time = $i.LastWriteTime } }
}
# Files of the Windows folder a clean copy would not have: signed by someone who is neither Microsoft nor a hardware or guest-tools
# vendor, or not validly signed (those the FILES section flags already, unsigned programs of the last 120 days, are left to it).
function Get-CleanCopyFindings($Files, [datetime]$Now = (Get-Date)) {
    foreach ($f in $Files) {
        $sg = "$($f.Sig)"; $st = $sg -replace '\|.*$'
        if ($f.Path -match $KnownGoodPathRx -or $st -in 'missing', 'unreadable') { continue }
        if ($st -eq 'Valid') { if (-not (Test-KnownSigner $sg)) { [pscustomobject]@{ Path = $f.Path; Text = "Not from Microsoft: $($f.Path) lies in the Windows folder and is signed by $($sg -replace '^Valid\|') (written $($f.Time))" } }; continue }
        if ($f.Path -match '(?i)^[a-z]:\\Windows\\([^\\]+\.exe|System32\\[^\\]+\.(exe|dll)|SysWOW64\\[^\\]+\.exe)$' -and $f.Time -gt $Now.AddDays(-120)) { continue }
        [pscustomobject]@{ Path = $f.Path; Text = "Not from Microsoft: $($f.Path) lies in the Windows folder and is not validly signed ($st, written $($f.Time))" }
    }
}
# Services whose program or service DLL lies in the Windows folder but is not Microsoft's: signed by another publisher, or (a DLL)
# not validly signed. Each is Name, PathName and Dll (the ServiceDll of its Parameters key).
function Get-WindowsServiceOdd($Services) {
    $seen = @{}
    foreach ($s in $Services) {
        foreach ($p in @(@((ExePath $s.PathName), 'program'), @("$($s.Dll)", 'service DLL'))) {
            if (-not $p[0]) { continue }
            $x = [Environment]::ExpandEnvironmentVariables("$($p[0])").Trim().Trim('"') -replace '^\\SystemRoot', $env:windir -replace '^\\\?\?\\'
            if ($x -notmatch '(?i)^[a-z]:\\Windows\\' -or $x -match $KnownGoodPathRx) { continue }
            $k = $x.ToLower(); if (-not $seen.ContainsKey($k)) { $seen[$k] = Sig $x }; $sg = "$($seen[$k])"
            if ($sg -match '^Valid\|') { if (-not (Test-KnownSigner $sg)) { "Not from Microsoft: service $($s.Name) runs the $($p[1]) $x from the Windows folder, signed by $($sg -replace '^Valid\|')" } }
            elseif ($p[1] -eq 'service DLL' -and $sg -notin 'missing', 'unreadable') { "Not from Microsoft: service $($s.Name) loads the service DLL $x from the Windows folder, not validly signed ($sg)" }
        }
    }
}
# Side part: every library the running programs have loaded, once each, with the program that loaded it, when it lies outside the
# Windows and Program Files folders (with its signature).
$ModJob = {
    $ErrorActionPreference = 'SilentlyContinue'; $seen = @{}
    foreach ($p in @(Get-Process)) { try { foreach ($m in @($p.Modules)) { $f = "$($m.FileName)"; if ($f -and -not $seen.ContainsKey($f)) { $seen[$f] = "$($p.ProcessName) ($($p.Id))" } } } catch { } }
    foreach ($k in $seen.Keys) { if (Test-OutsidePath $k) { [pscustomobject]@{ Path = $k; Process = $seen[$k]; Sig = (Sig $k) } } }
}
function Get-ModuleFindings($Modules) {
    foreach ($m in $Modules) {
        $st = "$($m.Sig)" -replace '\|.*$'
        if ($st -in 'Valid', 'missing' -or "$($m.Path)" -match $KnownGoodPathRx -or "$($m.Path)" -match $ScorerRx -or "$($m.Path)" -match 'CyberPatriot|CCSClient') { continue }
        "Unsigned library $($m.Path) is loaded by $($m.Process) ($(SigText $st))"
    }
}

# ---- Steps 6 and 7: what each program really uses, against the README and the manual.
# The words of a setting's name ("maxConnections" -> max, connections; "Listen_Port" -> listen, port)
function Get-KeyWords([string]$Key) { @(($Key -creplace '([a-z0-9])([A-Z])', '$1 $2') -split '[^A-Za-z0-9]+' | Where-Object { $_.Length -ge 3 } | ForEach-Object { $_.ToLower() } | Select-Object -Unique) }
# The last part of a setting's name (server.maxConnections -> maxConnections; add[Port].value -> Port)
function Get-KeyLeaf([string]$Key) { $k = $Key -replace '\.(value|enabled?)$'; if ($k -match '\[([^\]]+)\]$') { return $matches[1] }; ($k -split '[.\[\]]' | Where-Object { $_ })[-1] }
$KeyWordSkipRx = '^(enable|enabled|disable|disabled|value|values|setting|settings|name|type|default|true|false|item|config|configuration|key|add|the|and|for|use|allow)$'
# README sentences that hold the setting's value (a number, or a word of three letters or more) or every longer word of its name
function Find-ReadmeSentences([string]$Key, [string]$Value, [string[]]$Sentences) {
    $v = "$Value".Trim().Trim('"', "'")
    $vrx = if ($v -match '^\d+$') { "(?<![\d.])$v(?![\d.])" } elseif ($v.Length -ge 3 -and $v -notmatch '(?i)^(true|false|yes|no|on|off|none|null|enabled?|disabled?)$') { "(?i)(?<![\w])$([regex]::Escape($v))(?![\w])" }
    $kw = @(Get-KeyWords (Get-KeyLeaf $Key) | Where-Object { $_.Length -ge 4 -and $_ -notmatch $KeyWordSkipRx })
    foreach ($s in $Sentences) {
        if ($vrx -and $s -match $vrx) { $s; continue }
        if ($kw.Count -and -not @($kw | Where-Object { $s -notmatch "(?i)\b$([regex]::Escape($_))" }).Count) { $s }
    }
}
# Settings in a config file as Key, Value: XML attributes and element text, JSON members, ini and "key = value" / "key value" lines
function Get-JsonLines($Node, [string]$Prefix) {
    if ($null -eq $Node) { return }
    if ($Node -is [System.Management.Automation.PSCustomObject]) { foreach ($p in $Node.PSObject.Properties) { Get-JsonLines $p.Value $(if ($Prefix) { "$Prefix.$($p.Name)" } else { $p.Name }) } }
    elseif ($Node -is [array]) { $i = 0; foreach ($e in $Node) { Get-JsonLines $e "$Prefix[$i]"; $i++ } }
    else { [pscustomobject]@{ Key = $Prefix; Value = "$Node" } }
}
function Get-SettingLines([string]$Path, [string]$Text) {
    if ($Path -match '(?i)\.json$') { try { return @(Get-JsonLines ($Text | ConvertFrom-Json) '') } catch { } }
    if ($Path -match '(?i)\.(xml|config)$' -or $Text -match '^\s*(<\?xml|<[A-Za-z])') {
        try { $x = New-Object Xml; $x.XmlResolver = $null; $x.LoadXml($Text)
            return @(foreach ($n in $x.SelectNodes('//*')) { $nm = $n.LocalName; if ($n.Attributes['name'] -or $n.Attributes['key']) { $nm = "$nm[$(@($n.GetAttribute('name'), $n.GetAttribute('key')) | Where-Object { $_ } | Select-Object -First 1)]" }
                foreach ($a in $n.Attributes) { if ($a.LocalName -notin 'name', 'key') { [pscustomobject]@{ Key = "$nm.$($a.LocalName)"; Value = $a.Value } } }
                if ($n.ChildNodes.Count -eq 1 -and $n.FirstChild.NodeType -eq 'Text' -and "$($n.InnerText)".Trim()) { [pscustomobject]@{ Key = $nm; Value = $n.InnerText.Trim() } } })
        } catch { }
    }
    $sec = ''
    foreach ($l in @($Text -split '\r?\n')) {
        $t = $l.Trim(); if (-not $t -or $t -match '^[#;]|^//') { continue }
        if ($t -match '^\[([^\]]+)\]$') { $sec = "$($matches[1])."; continue }
        if ($t -match '^([A-Za-z_][\w.\-]*)\s*[=:]\s*(.*?)\s*$' -or $t -match '^([A-Za-z_][\w.\-]*)\s+(\S.*?)\s*;?\s*$') { [pscustomobject]@{ Key = "$sec$($matches[1])"; Value = $matches[2] } }
    }
}
# Config files of a program: ini, json, xml, conf, cfg, properties, yaml and include files, in its folders (two levels down), small ones first
function Get-ConfigFiles([string[]]$Dirs, [int]$Max = 40) {
    $f = foreach ($d in @($Dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)) {
        Get-ChildItem -LiteralPath $d -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(ini|json|xml|conf|cfg|config|properties|ya?ml|inc|include|cnf|toml)$' -and $_.Length -lt 512kb -and $_.FullName -notmatch '\\(locales?|lang|languages|themes?|icons?|node_modules|_?cache)\\|\.(deps|runtimeconfig)\.json$|\.manifest' } }
    @($f | Sort-Object FullName -Unique | Sort-Object Length | Select-Object -First $Max)
}
# Programs the README needs: an installed program (its display name, or the first word of it that is not a common word) or a
# program folder that a list A sentence names. Each is Name, Sentence and its folders (install folder, Program Files, ProgramData).
$ProgWordSkipRx = '(?i)^(microsoft|windows|server|update|tools?|service|services|client|the|and|for|runtime|redistributable|driver|drivers|edition|version|x64|x86|bit|64-bit|32-bit|software|program|programs|system|security|web|file|files|data|manager|management|studio|express|community|core|desktop|plus|pro|free|open|source|framework|net|visual|language|pack|kit|sdk|app|application|online|cloud|agent|host|helper|support|google|mozilla|apache|oracle|adobe)$'
function Get-ProgramWords([string]$Name) {
    $n = ($Name -replace '\s*[\(\[].*$' -replace '\s+\d[\d.]*(\s.*)?$').Trim()
    @($n; @($n -split '[\s_-]+' | Where-Object { $_.Length -ge 4 -and $_ -notmatch $ProgWordSkipRx -and $_ -match '^[A-Za-z][\w+.]*$' } | Select-Object -First 1)) | Where-Object { $_ } | Select-Object -Unique
}
function Get-RequiredPrograms($Programs, [string[]]$Keep) {
    $want = @($Keep | Where-Object { Test-ReadmeWants $_ }); $seen = @{}
    foreach ($p in $Programs) {
        foreach ($w in @(Get-ProgramWords $p.Name)) {
            $s = @($want | Where-Object { $_ -match "(?i)(?<![\w])$([regex]::Escape($w))(?![\w])" } | Select-Object -First 1)
            if (-not $s) { continue }
            $k = $w.ToLower(); if ($seen.ContainsKey($k)) { $seen[$k].Dirs += @($p.Dir); break }
            $seen[$k] = [pscustomobject]@{ Name = $p.Name; Word = $w; Sentence = $s[0]; Dirs = @($p.Dir) }; break
        }
    }
    foreach ($k in $seen.Keys) { $r = $seen[$k]; $w = $r.Word
        $r.Dirs = @(@($r.Dirs) + @(foreach ($b in $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($b) { Get-ChildItem -LiteralPath $b -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "(?i)(?<![a-z])$([regex]::Escape($w))(?![a-z])" } | ForEach-Object FullName } }) | Where-Object { $_ } | Sort-Object -Unique)
        $r }
}
# Step 7: a setting whose name the README talks about in a sentence with numbers, but whose value is none of those numbers
function Get-ReadmeNumberMisses($Settings, [string[]]$Sentences) {
    $num = @($Sentences | Where-Object { $_ -match '(?<![\w.])\d+(?![\w.])' })
    foreach ($s in $Settings) {
        $v = "$($s.Value)".Trim().Trim('"'); if ($v -notmatch '^\d+$') { continue }
        $kw = @(Get-KeyWords (Get-KeyLeaf $s.Key) | Where-Object { $_.Length -ge 4 -and $_ -notmatch $KeyWordSkipRx -and $_ -notmatch '^\d+$' }); if ($kw.Count -lt 1) { continue }
        foreach ($l in $num) {
            if (@($kw | Where-Object { $l -notmatch "(?i)\b$([regex]::Escape($_))" }).Count) { continue }
            $ns = @([regex]::Matches($l, '(?<![\w.])\d+(?![\w.])') | ForEach-Object Value)
            if ($ns -notcontains $v -and $ns -notcontains ([string][int64]$v)) { [pscustomobject]@{ Key = $s.Key; Value = $v; Sentence = $l; File = $s.File } }
            break
        }
    }
}
# Step 7: the password and lockout policy against the numbers the README asks for. Rx finds the sentence, Num the setting's own
# number in it: one sentence often gives the length, the history and the lockout together, each with a number of its own.
$ReadmePolicyRules = @(
    @{ Key = 'MinimumPasswordLength'; Rx = '(?i)password.*\b(length|characters?|long|chars)\b|\b(length|characters?|chars)\b.*password'; Bad = 'lt'; What = 'minimum password length'
       Num = '(?i)(?<![\w.])(\d+)\s*(?:or more\s+|\+\s*)?(?:characters?|chars)\b|\blength\s+(?:of\s+)?(?:at least\s+)?(\d+)(?![\w.])|(?<![\w.])(\d+)\s+(?:characters?\s+)?long\b' },
    @{ Key = 'PasswordHistorySize'; Rx = '(?i)\b(remember(ed)?|history|previous|re-?us\w*|last)\b.*password|password.*\b(remember(ed)?|history|previous|re-?us\w*)\b'; Bad = 'lt'; What = 'password history'
       Num = '(?i)\b(?:last|previous|prior)\s+(\d+)(?![\w.])|(?<![\w.])(\d+)\s+(?:previous|prior|old|last|earlier)\s+passwords?\b|(?<![\w.])(\d+)\s+(?:passwords?\s+)?(?:are\s+|is\s+)?remembered\b|\bhistory\s+(?:of\s+)?(?:at least\s+)?(\d+)(?![\w.])|\bremember(?:s|ed)?\s+(?:the\s+)?(?:last\s+)?(\d+)(?![\w.])' },
    @{ Key = 'MaximumPasswordAge'; Rx = '(?i)password.*\b(expire|expires|maximum age|max\w* age|changed? every|at most)\b.*\bdays?\b'; Bad = 'gt'; What = 'maximum password age'
       Num = '(?i)\b(?:expire\w*|max\w*\s+(?:password\s+)?age|changed?\s+(?:at least\s+)?every|at most)\b\D{0,30}?(?<![\w.])(\d+)\s*days?\b' },
    @{ Key = 'MinimumPasswordAge'; Rx = '(?i)\bmin\w*\s+(password\s+)?age\b'; Bad = 'lt'; What = 'minimum password age'
       Num = '(?i)\bmin\w*\s+(?:password\s+)?age\b\D{0,30}?(?<![\w.])(\d+)(?![\w.])' },
    @{ Key = 'LockoutBadCount'; Rx = '(?i)\block\w*\b.*\b(attempts?|tries|failed|failures|invalid|wrong)\b|\b(attempts?|tries|failed|failures|invalid|wrong)\b.*\block\w*'; Bad = 'gt0'; What = 'lockout threshold'
       Num = '(?i)(?<![\w.])(\d+)\s+(?:[a-z-]+\s+){0,2}(?:attempts?|tries|failures|failed)\b|\bthreshold\s+(?:of\s+)?(?:at most\s+)?(\d+)(?![\w.])' },
    @{ Key = 'LockoutDuration'; Rx = '(?i)\block\w*\s+(out\s+)?for\s+(at\s+least\s+)?\d+\s+min'; Bad = 'lt'; What = 'lockout duration'
       Num = '(?i)\block\w*\s+(?:out\s+)?for\s+(?:at\s+least\s+)?(\d+)\s+min' })
function Get-ReadmePolicyMisses($Policy, [string[]]$Sentences) {
    foreach ($r in $ReadmePolicyRules) {
        $want = 0; $l = $null
        foreach ($s in @($Sentences | Where-Object { $_ -match $r.Rx })) {
            $m = [regex]::Match($s, $r.Num); if (-not $m.Success) { continue }
            $want = [int](@($m.Groups | Select-Object -Skip 1 | Where-Object { $_.Success -and $_.Value } | ForEach-Object Value)[0]); $l = $s; break
        }
        if (-not $want) { continue }
        if ("$($Policy[$r.Key])" -notmatch '^-?\d+$') { continue }; $have = [int]$Policy[$r.Key]
        $bad = switch ($r.Bad) { 'lt' { $have -lt $want } 'gt' { $have -gt $want -or $have -le 0 } 'gt0' { $have -eq 0 -or $have -gt $want } }
        if ($bad) { [pscustomobject]@{ Key = $r.Key; Have = $have; Want = $want; Sentence = $l; Text = "README policy: $($r.What) is $have ($($r.Key)), the README asks for $want" } }
    }
}
# Step 6: IIS per folder: applicationHost.config (the server and every <location>) and each web.config, as one label per scope
function Get-IisFolderFindings([string]$Text, [string]$Where) {
    $x = New-Object Xml; $x.XmlResolver = $null; $x.LoadXml($Text)
    $scopes = @(@{ Label = $Where; Node = $x.DocumentElement }) + @(foreach ($l in $x.SelectNodes('/configuration/location')) { @{ Label = "$Where <location path='$($l.GetAttribute('path'))'>"; Node = $l } })
    foreach ($sc in $scopes) {
        $n = $sc.Node; $at = "at $($sc.Label)"
        $ws = $n.SelectSingleNode('system.webServer'); $wb = $n.SelectSingleNode('system.web')
        if ($ws) {
            foreach ($h in $ws.SelectNodes('handlers/add')) {
                $p = [Environment]::ExpandEnvironmentVariables("$($h.GetAttribute('scriptProcessor'))") -replace '\|.*$'; $pth = $h.GetAttribute('path'); $mod = $h.GetAttribute('modules')
                if ($p -and $p -notmatch '(?i)^"?[a-z]:\\(Windows|Program Files( \(x86\))?)\\') { "IIS folder: handler '$($h.GetAttribute('name'))' for $pth runs $p (outside Windows and Program Files) $at" }
                if ($pth -match '(?i)\*\.(jpe?g|png|gif|txt|css|js|ico|bmp|svg|htm|html|pdf)\b' -and ($p -match '(?i)(php|cgi|perl|python|asp)' -or $mod -match '(?i)IsapiModule|CgiModule|FastCgiModule|FastCgi')) { "IIS folder: handler '$($h.GetAttribute('name'))' hands $pth to a script engine ($mod $p) $at" }
            }
            foreach ($c in $ws.SelectNodes('httpProtocol/customHeaders/add')) { if ($c.GetAttribute('name') -match '(?i)^(Location|Refresh)$') { "IIS folder: response header $($c.GetAttribute('name')): $($c.GetAttribute('value')) sends every visitor elsewhere $at" } }
            $rf = $ws.SelectSingleNode('security/requestFiltering')
            if ($rf) {
                if ($rf.GetAttribute('allowDoubleEscaping') -eq 'true') { "IIS folder: requestFiltering allowDoubleEscaping is on $at" }
                $rl = $rf.SelectSingleNode('requestLimits')
                if ($rl) { foreach ($d in @(@('maxAllowedContentLength', 30000000), @('maxUrl', 4096), @('maxQueryString', 2048))) { $v = $rl.GetAttribute($d[0]); if ($v -match '^\d+$' -and [int64]$v -gt $d[1]) { "IIS folder: requestLimits $($d[0]) = $v (the default is $($d[1])) $at" } } }
                foreach ($r in $rf.SelectNodes('hiddenSegments/remove')) { "IIS folder: hidden segment '$($r.GetAttribute('segment'))' is served again $at" }
                if ($rf.SelectSingleNode('hiddenSegments/clear')) { "IIS folder: all hidden segments (bin, App_Data, web.config ...) are cleared $at" }
                foreach ($r in $rf.SelectNodes('fileExtensions/remove')) { "IIS folder: blocked file type '$($r.GetAttribute('fileExtension'))' is served again $at" }
                if ($rf.SelectSingleNode('fileExtensions[@allowUnlisted=''true'']/clear')) { "IIS folder: all blocked file types (.config, .mdb ...) are cleared $at" }
            }
            $ba = $ws.SelectSingleNode('security/authentication/basicAuthentication'); $acc = $ws.SelectSingleNode('security/access')
            if ($ba -and $ba.GetAttribute('enabled') -eq 'true' -and -not ($acc -and $acc.GetAttribute('sslFlags') -match 'Ssl')) { "IIS folder: basic logon (clear-text passwords) without SSL $at" }
            $he = $ws.SelectSingleNode('httpErrors'); if ($he -and $he.GetAttribute('errorMode') -eq 'Detailed') { "IIS folder: detailed error pages for every visitor (httpErrors errorMode Detailed) $at" }
            $asp = $ws.SelectSingleNode('asp'); if ($asp) { if ($asp.GetAttribute('scriptErrorSentToBrowser') -eq 'true') { "IIS folder: ASP script errors are sent to the browser $at" }; if ($asp.GetAttribute('enableParentPaths') -eq 'true') { "IIS folder: ASP parent paths (..) are on $at" } }
            foreach ($r in $ws.SelectNodes('security/authorization/add')) { "IIS folder (rule, listed only): $($r.GetAttribute('accessType')) users='$($r.GetAttribute('users'))' roles='$($r.GetAttribute('roles'))' verbs='$($r.GetAttribute('verbs'))' $at" }
        }
        if ($wb) {
            $ce = $wb.SelectSingleNode('customErrors'); if ($ce -and $ce.GetAttribute('mode') -eq 'Off') { "IIS folder: ASP.NET customErrors Off (error details for every visitor) $at" }
            $co = $wb.SelectSingleNode('compilation'); if ($co -and $co.GetAttribute('debug') -eq 'true') { "IIS folder: ASP.NET compilation debug is on $at" }
            $tr = $wb.SelectSingleNode('trace'); if ($tr -and $tr.GetAttribute('enabled') -eq 'true' -and $tr.GetAttribute('localOnly') -ne 'true') { "IIS folder: ASP.NET trace is on for every visitor $at" } elseif ($tr -and $tr.GetAttribute('enabled') -eq 'true') { "IIS folder: ASP.NET trace is on $at" }
            $cr = $wb.SelectSingleNode('authentication/forms/credentials'); if ($cr -and $cr.GetAttribute('passwordFormat') -match '(?i)^clear$') { "IIS folder: ASP.NET forms passwords kept in clear text in the file $at" }
            foreach ($r in $wb.SelectNodes('authorization/allow')) { "IIS folder (rule, listed only): allow users='$($r.GetAttribute('users'))' roles='$($r.GetAttribute('roles'))' $at" }
        }
    }
}
# IIS FTP: data sent without encryption, and write rights for everybody (signed-in or not)
function Get-IisFtpFindings([string]$Text) {
    $x = New-Object Xml; $x.XmlResolver = $null; $x.LoadXml($Text)
    $def = $x.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults')
    foreach ($s in $x.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        if (-not @($s.SelectNodes('bindings/binding') | Where-Object { $_.GetAttribute('protocol') -eq 'ftp' })) { continue }
        $n = $s.GetAttribute('name'); $d = $s.SelectSingleNode('ftpServer/security/ssl'); $dv = if ($d) { $d.GetAttribute('dataChannelPolicy') }
        if (-not $dv -and $def) { $d2 = $def.SelectSingleNode('ftpServer/security/ssl'); if ($d2) { $dv = $d2.GetAttribute('dataChannelPolicy') } }
        if ($dv -eq 'SslAllow') { "IIS FTP site '$n' sends files without encryption (dataChannelPolicy SslAllow)" }
        $rules = @($x.SelectNodes('/configuration/location') | Where-Object { $_.GetAttribute('path') -eq $n } | ForEach-Object { $_.SelectNodes('system.ftpServer/security/authorization/add') })
        if (-not $rules) { $rules = @($x.SelectNodes('/configuration/system.ftpServer/security/authorization/add')) }
        foreach ($r in @($rules | Where-Object { $_ -and $_.GetAttribute('accessType') -ne 'Deny' -and $_.GetAttribute('permissions') -match 'Write' -and ($_.GetAttribute('users') -match '(^|,)\s*\*\s*(,|$)' -or $_.GetAttribute('roles') -match '(?i)(^|,)\s*(Everyone|Users|Authenticated Users|Domain Users)\s*(,|$)') })) {
            "IIS FTP site '$n': everybody may write (users='$($r.GetAttribute('users'))' roles='$($r.GetAttribute('roles'))' $($r.GetAttribute('permissions')))" }
    }
}
# Step 6: what a web.config (or a settings file it reads: appSettings file=, configSource=) holds for a reader to check: forms
# logon, session and cookie settings, machineKey, pages, httpRuntime, response headers, appSettings, connection strings, verbs and
# file types. Each line is Flag (wrong by the generic rules), Text, and Ref for a second settings file the file reads. The file may
# be a whole web.config or a fragment (<appSettings>, <connectionStrings> ...), so nodes are found anywhere in it.
$WebSecretRx = '(?i)pass(word|wd)?|pwd|secret|token|apikey|api_key|credential'
$IisBlockedExtRx = '(?i)^\.(config|mdb|ldb|mdf|ldf|sdf|cs|vb|csproj|vbproj|vjsproj|java|jsl|asax|ascx|master|resx|resources|licx|webinfo|sitemap|skin|browser|compiled|exclude|refresh|rules|cd|ad|dd|ldd|sd|adprototype|lddprototype|dsdgm|dsprototype|lsad|lsaprototype|cdx|idc|dbml|msgx|vsdisco|bak|old|inc)$'
function Hide-Secret([string]$Text) { "$Text" -replace '(?i)\b(password|pwd)\s*=\s*("[^"]*"|''[^'']*''|[^;]*)', '$1=(hidden)' }
function Get-WebConfigLines([string]$Text, [string]$Where) {
    $x = New-Object Xml; $x.XmlResolver = $null; $x.LoadXml($Text)
    $say = { param($flag, $text) [pscustomobject]@{ Flag = [bool]$flag; Text = "$text"; Ref = $null } }
    $attrs = { param($n, [string[]]$names) @(foreach ($a in $names) { $v = $n.GetAttribute($a); if ("$v" -ne '') { "$a=$v" } }) -join ' ' }
    $in = "in $Where"
    foreach ($n in $x.SelectNodes('//*[@configSource]')) { [pscustomobject]@{ Flag = $false; Text = "<$($n.LocalName)> is read from $($n.GetAttribute('configSource')) $in"; Ref = $n.GetAttribute('configSource') } }
    foreach ($n in $x.SelectNodes('//appSettings[@file]')) { [pscustomobject]@{ Flag = $false; Text = "<appSettings> also reads $($n.GetAttribute('file')) $in"; Ref = $n.GetAttribute('file') } }
    foreach ($n in $x.SelectNodes('//authentication/forms')) {
        & $say $false "forms logon: $(& $attrs $n 'loginUrl', 'timeout', 'protection', 'cookieless', 'requireSSL', 'slidingExpiration', 'enableCrossAppRedirects', 'path', 'domain') $in"
        $p = $n.GetAttribute('protection'); if ($p -and $p -ne 'All') { & $say $true "IIS folder: forms logon cookie protection=$p (not All: the cookie is not both encrypted and checked) $in" }
        $c = $n.GetAttribute('cookieless'); if ($c -match '(?i)^(UseUri|true)$') { & $say $true "IIS folder: forms logon cookieless=$c (the logon ticket goes in the address) $in" }
        if ($n.GetAttribute('enableCrossAppRedirects') -eq 'true') { & $say $true "IIS folder: forms logon enableCrossAppRedirects=true (a logon may be sent on to another site) $in" }
    }
    foreach ($n in $x.SelectNodes('//sessionState')) {
        & $say $false "session state: $(& $attrs $n 'mode', 'cookieless', 'timeout', 'cookieName', 'regenerateExpiredSessionId') $in"
        $c = $n.GetAttribute('cookieless'); if ($c -match '(?i)^(UseUri|true)$') { & $say $true "IIS folder: sessionState cookieless=$c (the session id goes in the address) $in" }
    }
    foreach ($n in $x.SelectNodes('//httpCookies')) {
        & $say $false "cookies: $(& $attrs $n 'httpOnlyCookies', 'requireSSL', 'sameSite', 'domain') $in"
        if ($n.GetAttribute('httpOnlyCookies') -eq 'false') { & $say $true "IIS folder: httpCookies httpOnlyCookies=false (scripts in the page may read the cookies) $in" }
    }
    foreach ($n in $x.SelectNodes('//machineKey')) {
        $keys = @(foreach ($k in 'validationKey', 'decryptionKey') { $v = $n.GetAttribute($k); if ($v) { "$k=$(if ($v -match '(?i)^AutoGenerate') { $v } else { "(a fixed key, $($v.Length) characters)" })" } }) -join ' '
        & $say $false "machineKey: $(& $attrs $n 'validation', 'decryption', 'compatibilityMode') $keys $in"
        $v = $n.GetAttribute('validation'); if ($v -match '(?i)^(MD5|3DES|None)$') { & $say $true "IIS folder: machineKey validation=$v (a weak check of view state and cookies) $in" }
        $d = $n.GetAttribute('decryption'); if ($d -match '(?i)^(DES|3DES)$') { & $say $true "IIS folder: machineKey decryption=$d (weak encryption) $in" }
        $m = $n.GetAttribute('compatibilityMode'); if ($m -match '(?i)^Framework20SP\d$') { & $say $true "IIS folder: machineKey compatibilityMode=$m (the old, weaker way of protecting view state and cookies) $in" }
    }
    foreach ($n in $x.SelectNodes('//pages')) {
        $a = & $attrs $n 'validateRequest', 'enableViewStateMac', 'viewStateEncryptionMode', 'enableEventValidation'; if ($a) { & $say $false "pages: $a $in" }
        if ($n.GetAttribute('validateRequest') -eq 'false') { & $say $true "IIS folder: pages validateRequest=false (requests are not checked for script) $in" }
        if ($n.GetAttribute('enableViewStateMac') -eq 'false') { & $say $true "IIS folder: pages enableViewStateMac=false (view state is not checked) $in" }
        if ($n.GetAttribute('enableEventValidation') -eq 'false') { & $say $true "IIS folder: pages enableEventValidation=false $in" }
    }
    foreach ($n in $x.SelectNodes('//httpRuntime')) { $a = & $attrs $n 'enableVersionHeader', 'requestValidationMode', 'maxRequestLength', 'executionTimeout', 'targetFramework'; if ($a) { & $say $false "httpRuntime: $a $in" } }
    foreach ($n in $x.SelectNodes('//httpProtocol/customHeaders/*')) { & $say $false "response header: $($n.LocalName) $($n.GetAttribute('name'))$(if ($n.GetAttribute('value')) { ": $($n.GetAttribute('value'))" }) $in" }
    foreach ($n in $x.SelectNodes('//appSettings/add')) { $k = $n.GetAttribute('key'); $v = $n.GetAttribute('value')
        if ($k -match $WebSecretRx -and "$v".Trim()) { & $say $true "IIS folder: appSettings '$k' holds a password or key in clear text ($($v.Length) characters) $in" }
        else { & $say $false "appSettings: $k = $v $in" } }
    foreach ($n in $x.SelectNodes('//connectionStrings/add')) { $c = $n.GetAttribute('connectionString')
        if ($c -match '(?i)\b(password|pwd)\s*=\s*(?!;|$)\S') { & $say $true "IIS folder: connection string '$($n.GetAttribute('name'))' holds a password in clear text: $(Hide-Secret $c) $in" }
        else { & $say $false "connection string '$($n.GetAttribute('name'))': $c $in" } }
    foreach ($rf in $x.SelectNodes('//requestFiltering')) {
        $vb = $rf.SelectSingleNode('verbs'); if ($vb -and $vb.GetAttribute('allowUnlisted')) { & $say $false "request filtering: verbs allowUnlisted=$($vb.GetAttribute('allowUnlisted')) $in" }
        foreach ($v in $rf.SelectNodes('verbs/add')) { $vn = $v.GetAttribute('verb'); $al = $v.GetAttribute('allowed')
            if ($vn -match '(?i)^(TRACE|TRACK|DEBUG)$' -and $al -eq 'true') { & $say $true "IIS folder: request filtering allows the $vn verb $in" } else { & $say $false "request filtering: verb $vn allowed=$al $in" } }
        foreach ($v in $rf.SelectNodes('verbs/remove')) { if ($v.GetAttribute('verb') -match '(?i)^(TRACE|TRACK|DEBUG)$') { & $say $true "IIS folder: request filtering no longer blocks the $($v.GetAttribute('verb')) verb $in" } }
        $fe = $rf.SelectSingleNode('fileExtensions'); if ($fe -and $fe.GetAttribute('allowUnlisted')) { & $say $false "request filtering: fileExtensions allowUnlisted=$($fe.GetAttribute('allowUnlisted')) $in" }
        foreach ($e in $rf.SelectNodes('fileExtensions/add')) { $en = $e.GetAttribute('fileExtension'); $al = $e.GetAttribute('allowed')
            if ($al -eq 'true' -and $en -match $IisBlockedExtRx) { & $say $true "IIS folder: request filtering serves '$en' files (IIS blocks them by default) $in" } else { & $say $false "request filtering: file type $en allowed=$al $in" } }
    }
}
# Step 6: each FileZilla Server login (users.xml of 1.x, "FileZilla Server.xml" of 0.9): whether it is on, its description, session
# limit, IP filter, and every mount point with its rights. Flag: an anonymous login that is on, a login that is on without a password,
# a mount point on a whole drive or a system folder. 1.x access: 0 read only, 1 read and write, 2 no access.
function Get-FzLoginLines([string]$Text, [string]$File) {
    $x = New-Object Xml; $x.XmlResolver = $null; $x.LoadXml($Text)
    $broad = '(?i)^[A-Za-z]:\\?$|^[A-Za-z]:\\(Windows|Users|ProgramData|Program Files( \(x86\))?)\\?$'
    $kids = { param($n, $name) @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -eq $name }) }
    $say = { param($flag, $text) [pscustomobject]@{ Flag = [bool]$flag; Text = "$text" } }
    $old = $x.DocumentElement.LocalName -eq 'FileZillaServer'
    $users = if ($old) { @($x.SelectNodes('/FileZillaServer/Users/User') | ForEach-Object { @{ Kind = 'login'; Node = $_ } }) + @($x.SelectNodes('/FileZillaServer/Groups/Group') | ForEach-Object { @{ Kind = 'group'; Node = $_ } }) }
        else { @(& $kids $x.DocumentElement 'user' | ForEach-Object { @{ Kind = 'login'; Node = $_ } }) + @(& $kids $x.DocumentElement 'group' | ForEach-Object { @{ Kind = 'group'; Node = $_ } }) }
    foreach ($e in $users) { $u = $e.Node
        if ($old) {
            $opt = @{}; foreach ($o in $u.SelectNodes('Option')) { $opt[$o.GetAttribute('Name')] = "$($o.InnerText)" }
            $name = $u.GetAttribute('Name'); $on = $opt['Enabled'] -ne '0'; $nopass = $e.Kind -eq 'login' -and -not "$($opt['Pass'])".Trim()
            $allow = @($u.SelectNodes('IpFilter/Allowed/IP') | ForEach-Object { $_.InnerText }); $deny = @($u.SelectNodes('IpFilter/Disallowed/IP') | ForEach-Object { $_.InnerText })
            $desc = $opt['Comments']; $limit = "users $($opt['User Limit']), per IP $($opt['IP Limit'])"; $grp = $opt['Group']
            $mounts = @(foreach ($p in $u.SelectNodes('Permissions/Permission')) { $po = @{}; foreach ($o in $p.SelectNodes('Option')) { $po[$o.GetAttribute('Name')] = "$($o.InnerText)" }
                    $w = @(foreach ($r in 'FileWrite', 'FileDelete', 'FileAppend', 'DirCreate', 'DirDelete') { if ($po[$r] -eq '1') { $r } })
                    $alias = @($p.SelectNodes('Aliases/Alias') | ForEach-Object { $_.InnerText }) -join ', '
                    [pscustomobject]@{ Virtual = $(if ($po['IsHome'] -eq '1') { '/ (home)' } elseif ($alias) { $alias } else { '' }); Native = $p.GetAttribute('Dir')
                        Rights = "$(if ($w) { "read and write ($($w -join ', '))" } elseif ($po['FileRead'] -eq '1' -or $po['DirList'] -eq '1') { 'read only' } else { 'no access' })$(if ($po['DirSubdirs'] -eq '1') { ', subfolders too' })"; Write = [bool]$w } })
        } else {
            $name = $u.GetAttribute('name'); $on = $u.GetAttribute('enabled') -ne 'false'; $nopass = $e.Kind -eq 'login' -and -not @(& $kids $u 'password').Count -and "$(@(& $kids $u 'methods' | ForEach-Object InnerText))" -notmatch '(?i)none'
            $txt = { param($t) "$(@(& $kids $u $t | ForEach-Object { $_.InnerText.Trim() }) -join ' ')".Trim() }
            $allow = @((& $txt 'allowed_ips') -split '\s+' | Where-Object { $_ }); $deny = @((& $txt 'disallowed_ips') -split '\s+' | Where-Object { $_ })
            $desc = & $txt 'description'; $limit = & $txt 'session_count_limit'; $grp = @(& $kids $u 'group' | ForEach-Object { if ($_.GetAttribute('name')) { $_.GetAttribute('name') } else { $_.InnerText } }) -join ', '
            $mounts = @(foreach ($m in @(& $kids $u 'mount_point')) { $a = $m.GetAttribute('access'); $r = $m.GetAttribute('recursive')
                    [pscustomobject]@{ Virtual = $m.GetAttribute('tvfs_path'); Native = $(if ($m.GetAttribute('native_path')) { $m.GetAttribute('native_path') } else { $m.GetAttribute('new_native_path') })
                        Rights = "$(switch ($a) { '0' { 'read only' } '1' { 'read and write' } '2' { 'no access' } default { "access=$a" } })$(switch ($r) { '1' { ', subfolders too' } '2' { ', subfolders too, which may be made and removed' } })"; Write = $a -eq '1' } })
        }
        $builtin = "$name" -match '^<.*>$'; $anon = "$name" -match '(?i)^(anonymous|ftp)$'
        & $say $false "FileZilla $($e.Kind) '$name' ($File): $(if ($on) { 'enabled' } else { 'disabled' })$(if ($desc) { "; description '$desc'" })$(if ($grp) { "; group $grp" })$(if ($limit) { "; session limit $limit" }); allowed IPs: $(if ($allow) { $allow -join ' ' } else { 'any' }); denied IPs: $(if ($deny) { $deny -join ' ' } else { 'none' })$(if ($nopass) { '; no password' })"
        foreach ($m in $mounts) { & $say $false "    mount point $($m.Virtual) -> $($m.Native): $($m.Rights)" }
        if ($builtin -or -not $on) { continue }
        if ($anon -and $e.Kind -eq 'login') { & $say $true "FileZilla Server: the anonymous login '$name' is enabled ($File)" }
        elseif ($nopass) { & $say $true "FileZilla Server: login '$name' is enabled and has no password ($File)" }
        foreach ($m in @($mounts | Where-Object { [Environment]::ExpandEnvironmentVariables("$($_.Native)") -match $broad })) { & $say $true "FileZilla Server: $($e.Kind) '$name' mount point $($m.Virtual) -> $($m.Native) is a whole drive or a system folder ($($m.Rights)) ($File)" }
    }
}
# Step 6: backups that copy this computer's files to another host: robocopy job files and task actions, and Windows Server Backup's
# target. A host that is not this computer or this domain, and that the README does not name, is a finding.
function Get-BackupFindings($Items, [string]$Readme, [string[]]$Own) {
    foreach ($i in $Items) {
        foreach ($m in [regex]::Matches("$($i.Text)", '\\\\([A-Za-z0-9][\w.-]*)\\[^\s"'']*')) {
            $h = $m.Groups[1].Value; $hs = ($h -split '\.')[0]
            if ($h -match '^(localhost|127\.0\.0\.1|\.|\?)$' -or @($Own | Where-Object { $_ -and ($h -eq $_ -or $hs -eq $_ -or ($_ -match '\.' -and $h -like "*.$_")) }).Count) { continue }
            if ($Readme -match "(?i)(?<![\w.-])($([regex]::Escape($h))|$([regex]::Escape($hs)))(?![\w-])") { continue }
            "Backup copies to another host: $($i.Where) sends to $($m.Value) ($h is not this computer or domain and the README does not name it)"; break
        }
    }
}
# Step 6: http.sys limits (HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters) raised above Windows' own
function Get-HttpSysFindings($P) {
    if (-not $P) { return }
    foreach ($k in 'MaxFieldLength', 'MaxRequestBytes') { if ("$($P[$k])" -match '^\d+$' -and [int64]$P[$k] -gt 16384) { "http.sys: $k = $($P[$k]) (Windows' default is 16384)" } }
    if ("$($P['AllowRestrictedChars'])" -eq '1') { 'http.sys: AllowRestrictedChars = 1 (control characters let through to the sites)' }
    if ("$($P['EnableNonUTF8'])" -eq '1' -and "$($P['FavorUTF8'])" -eq '0') { 'http.sys: non-UTF-8 URLs favoured (EnableNonUTF8 = 1, FavorUTF8 = 0)' }
    foreach ($k in 'UrlSegmentMaxCount', 'UrlSegmentMaxLength') { if ("$($P[$k])" -eq '0') { "http.sys: $k = 0 (no limit)" } elseif ("$($P[$k])" -match '^\d+$' -and [int64]$P[$k] -gt 1000) { "http.sys: $k = $($P[$k]) (Windows' default is 255 / 260)" } }
}
# Step 6, a domain controller: the DNS server, the KDC and replication values that a clean DC does not have
function Get-DcValueFindings($Dns, $Kdc, $Ntds, $KerbPol) {
    if ($Dns) {
        if ("$($Dns['MaxCacheTtl'])" -match '^\d+$' -and [int64]$Dns['MaxCacheTtl'] -gt 86400) { "DNS server: MaxCacheTtl = $($Dns['MaxCacheTtl']) (default 86400)" }
        if ("$($Dns['SecureResponses'])" -eq '0') { 'DNS server: SecureResponses = 0 (cache pollution protection off)' }
        if ("$($Dns['EventLogLevel'])" -match '^\d+$' -and [int]$Dns['EventLogLevel'] -lt 4) { "DNS server: EventLogLevel = $($Dns['EventLogLevel']) (default 4: errors, warnings and information)" }
        if ("$($Dns['SocketPoolSize'])" -match '^\d+$' -and [int]$Dns['SocketPoolSize'] -lt 2500) { "DNS server: SocketPoolSize = $($Dns['SocketPoolSize']) (default 2500)" }
        if ("$($Dns['EnableDnsSec'])" -eq '0') { 'DNS server: EnableDnsSec = 0' }
    }
    if ($Kdc) {
        if ("$($Kdc['DefaultDomainSupportedEncTypes'])" -match '^\d+$' -and ([int64]$Kdc['DefaultDomainSupportedEncTypes'] -band 7)) { "KDC: DefaultDomainSupportedEncTypes = $($Kdc['DefaultDomainSupportedEncTypes']) (holds DES or RC4)" }
        if ("$($Kdc['StrongCertificateBindingEnforcement'])" -eq '0') { 'KDC: StrongCertificateBindingEnforcement = 0 (certificate mapping checks off)' }
        if ("$($Kdc['KdcUseRequestedEtypesForTickets'])" -eq '1') { 'KDC: KdcUseRequestedEtypesForTickets = 1 (tickets in the type the client asks for)' }
    }
    if ($KerbPol -and "$($KerbPol['SupportedEncryptionTypes'])" -match '^\d+$' -and ([int64]$KerbPol['SupportedEncryptionTypes'] -band 7)) { "Kerberos policy: SupportedEncryptionTypes = $($KerbPol['SupportedEncryptionTypes']) (allows DES or RC4)" }
    if ($Ntds) {
        if ("$($Ntds['Strict Replication Consistency'])" -eq '0') { 'Replication: Strict Replication Consistency = 0 (deleted objects can come back)' }
        if ("$($Ntds['Allow Replication With Divergent and Corrupt Partner'])" -eq '1') { 'Replication: Allow Replication With Divergent and Corrupt Partner = 1' }
    }
}
# A registry key's values as a hashtable (nothing when the key is not there)
function RegValues([string]$Path) { $p = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue; if (-not $p) { return }; $h = @{}; foreach ($q in $p.PSObject.Properties) { if ($q.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { $h[$q.Name] = $q.Value } }; $h }

# ---- Step 8: what starts by itself, and what that calls in turn.
# Hidden text in a command or script: -EncodedCommand / -enc and FromBase64String('...') blobs, decoded (UTF-16 or UTF-8)
function ConvertFrom-B64([string]$B) {
    try { $by = [Convert]::FromBase64String($B.Trim()) } catch { return }
    if ($by.Length -ge 4 -and $by[1] -eq 0 -and $by[3] -eq 0) { [Text.Encoding]::Unicode.GetString($by) } else { [Text.Encoding]::UTF8.GetString($by) }
}
function Get-EncodedText([string]$Text) {
    foreach ($m in [regex]::Matches($Text, '(?i)(?<![\w-])-(?:e|ec|enc|enco|encod|encode|encoded|encodedc\w*)\s+["'']?([A-Za-z0-9+/]{16,}={0,2})|FromBase64String\s*\(\s*["'']([A-Za-z0-9+/]{16,}={0,2})["'']')) {
        $b = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        $t = ConvertFrom-B64 $b; if ($t -and $t -match '^[\x09\x0a\x0d\x20-\x7e]{4,}$') { $t }
    }
}
# File paths a command or script names (quoted or not), with the expanded environment
function Get-NamedPaths([string]$Text) {
    $c = [Environment]::ExpandEnvironmentVariables($Text)
    @([regex]::Matches($c, '(?i)(?<![\w])(?:[a-z]:\\|\\\\[\w.$-]+\\)[^"''<>|*?\r\n]*?\.(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py|exe|dll|scr|com|cpl|msi|lnk|jar)(?![\w])') | ForEach-Object { $_.Value.Trim() } | Select-Object -Unique)
}
$ScriptExtRx = '(?i)\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py)$'
$DownloadRx = '(?i)Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|DownloadString|DownloadFile|DownloadData|Net\.WebClient|Start-BitsTransfer|bitsadmin\s+/transfer|certutil(\.exe)?\s+[^\r\n]*-urlcache|\bcurl(\.exe)?\s+[^\r\n]*https?://|\bwget\s+https?://|MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest'
# What a start entry calls, one level down: its hidden (encoded) commands, the scripts it names (read), and in those the hidden
# commands, downloads, and programs outside Windows without a valid signature. Flag: what a clean system has not.
function Get-CommandFollow([string]$Where, [string]$Cmd, [string[]]$Base = @(), [scriptblock]$Read = { param($p) if ((Test-Path -LiteralPath $p) -and (Get-Item -LiteralPath $p).Length -lt 1mb) { Get-Content -LiteralPath $p -Raw } }) {
    foreach ($t in @(Get-EncodedText $Cmd)) { [pscustomobject]@{ Flag = $true; Text = "Hidden command in ${Where}: it runs base64 text that reads: $(Shorten $t 300)" } }
    $first = @(Get-NamedPaths "$Cmd $(@(Get-EncodedText $Cmd) -join ' ')")
    if ($Cmd -match '(?i)(?:^|[\s"''])([\w.-]+\.(?:ps1|bat|cmd|vbs|js|wsf))(?=$|[\s"''])') { foreach ($b in $Base) { if ($b) { $first += "$($b.TrimEnd('\', '/'))$(if ($b -match '/') { '/' } else { '\' })$($matches[1])" } } }
    foreach ($s in @($first | Where-Object { $_ -match $ScriptExtRx } | Select-Object -Unique)) {
        $txt = & $Read $s; if ($null -eq $txt) { continue }
        [pscustomobject]@{ Flag = $false; Text = "$Where calls the script $s ($(@("$txt" -split '\r?\n').Count) lines)" }
        foreach ($t in @(Get-EncodedText "$txt")) { [pscustomobject]@{ Flag = $true; Text = "Second stage: $Where -> $s runs base64 text that reads: $(Shorten $t 300)" } }
        $dl = [regex]::Match("$txt", "[^\r\n]*(?:$DownloadRx)[^\r\n]*"); if ($dl.Success) { [pscustomobject]@{ Flag = $true; Text = "Second stage: $Where -> $s downloads: $(Shorten $dl.Value.Trim() 240)" } }
        foreach ($p in @(Get-NamedPaths "$txt $(@(Get-EncodedText "$txt") -join ' ')" | Where-Object { $_ -ne $s })) {
            if (-not (Test-OutsidePath $p)) { continue }
            $sg = Sig $p; if ($sg -match '^Valid\|') { continue }
            [pscustomobject]@{ Flag = $true; Text = "Second stage: $Where -> $s -> $p [$sg]" }
        }
    }
}
# The start places Windows has besides Run keys and tasks: shell extensions, Explorer and IE add-ons, WMI providers and MOFs,
# App Paths, Office add-ins, users' file type commands. Each is Place, Name, Path (the program or DLL it loads).
function Get-StartPlaceItems {
    $cls = 'HKLM:\SOFTWARE\Classes'; $cv = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'
    foreach ($t in '*', 'AllFilesystemObjects', 'Directory', 'Directory\Background', 'Folder', 'Drive') {
        foreach ($h in 'ContextMenuHandlers', 'PropertySheetHandlers', 'DragDropHandlers', 'CopyHookHandlers', 'ColumnHandlers') {
            foreach ($k in @(Get-ChildItem -LiteralPath "$cls\$t\shellex\$h")) { $id = "$(Reg $k.PSPath '(default)')".Trim(); if ($id -notmatch '^\{') { $id = $k.PSChildName }
                [pscustomobject]@{ Place = "Shell extension $t $h"; Name = $k.PSChildName; Path = (Get-ClsidDll $id) } } } }
    foreach ($v in @(Get-RegValues "$cv\Shell Extensions\Approved")) { [pscustomobject]@{ Place = 'Shell extension (Approved list)'; Name = "$($v.Value) $($v.Name)"; Path = (Get-ClsidDll $v.Name) } }
    foreach ($v in @(Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Toolbar')) { [pscustomobject]@{ Place = 'Internet Explorer toolbar'; Name = $v.Name; Path = (Get-ClsidDll $v.Name) } }
    foreach ($v in @(Get-RegValues 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\URLSearchHooks')) { [pscustomobject]@{ Place = 'Internet Explorer URL search hook'; Name = $v.Name; Path = (Get-ClsidDll $v.Name) } }
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Extensions')) { foreach ($n in 'Exec', 'Script', 'ClsidExtension') { $v = "$(Reg $k.PSPath $n)".Trim(); if ($v) { if ($n -eq 'ClsidExtension') { $v = Get-ClsidDll $v }; [pscustomobject]@{ Place = "Internet Explorer extension ($n)"; Name = "$(Reg $k.PSPath ButtonText) $($k.PSChildName)"; Path = $v } } } }
    foreach ($p in @(Get-CimInstance -Namespace root/cimv2 -ClassName __Win32Provider)) { if ($p.CLSID) { [pscustomobject]@{ Place = 'WMI provider'; Name = $p.Name; Path = (Get-ClsidDll $p.CLSID) } } }
    foreach ($m in @(Reg 'HKLM:\SOFTWARE\Microsoft\Wbem\CIMOM' 'Autorecover MOFs')) { if ("$m".Trim()) { [pscustomobject]@{ Place = 'WMI Autorecover MOF'; Name = (Split-Path "$m" -Leaf); Path = "$m".Trim() } } }
    foreach ($w in '', 'WOW6432Node\') {
        foreach ($k in @(Get-ChildItem -LiteralPath "HKLM:\SOFTWARE\$($w)Microsoft\Windows\CurrentVersion\App Paths")) { $v = "$(Reg $k.PSPath '(default)')".Trim(); if ($v) { [pscustomobject]@{ Place = 'App Paths'; Name = $k.PSChildName; Path = $v } } }
        foreach ($k in @(Get-ChildItem -Path "HKLM:\SOFTWARE\$($w)Microsoft\Office\*\Addins\*")) { $id = "$(Reg "$cls\$($k.PSChildName)\CLSID" '(default)')"; $man = "$(Reg $k.PSPath Manifest)"
            [pscustomobject]@{ Place = "Office add-in ($(Split-Path (Split-Path $k.PSParentPath) -Leaf))"; Name = $k.PSChildName; Path = $(if ($man) { $man -replace '\|.*$' } elseif ($id) { Get-ClsidDll $id }) } }
    }
    foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        foreach ($c in 'exefile', 'txtfile', 'htmlfile', 'http', 'https', 'ms-settings', 'Folder', 'Directory', 'batfile', 'cmdfile', 'lnkfile', 'mscfile') {
            foreach ($verb in 'open', 'runas') { $v = "$(Reg "$($u.PSPath)\Software\Classes\$c\shell\$verb\command" '(default)')".Trim()
                if ($v -or (Reg "$($u.PSPath)\Software\Classes\$c\shell\$verb\command" 'DelegateExecute')) { [pscustomobject]@{ Place = "a user's file type command ($($u.PSChildName))"; Name = "$c $verb"; Path = $(if ($v) { $v } else { '(DelegateExecute)' }); Always = $true } } } }
        foreach ($d in @("$(Reg "$($u.PSPath)\Environment" Path)" -split ';' | Where-Object { $_ -match '(?i)\\(Temp|Public|ProgramData|Downloads)(\\|$)' })) { [pscustomobject]@{ Place = "a user's PATH ($($u.PSChildName))"; Name = $d; Path = $d; Always = $true } }
    }
}
# A start place item is a finding when it loads something outside the Windows and Program Files folders without a valid signature
# (a MOF outside Windows, a user's own command for a file type, a PATH folder anyone can write: always).
function Get-StartPlaceFindings($Items) {
    foreach ($i in $Items) {
        $p = "$($i.Path)".Trim(); if (-not $p -or $p -match $ScorerRx) { continue }
        if ($i.Always) { [pscustomobject]@{ Name = $i.Name; Path = $p; Text = "$($i.Place): $($i.Name) -> $p (a clean system has none)" }; continue }
        if ($i.Place -match 'MOF') { if (Test-OutsidePath $p) { [pscustomobject]@{ Name = $i.Name; Path = $p; Text = "$($i.Place): $p is outside the Windows folder (stock MOFs are in System32\wbem)" } }; continue }
        $x = @(Get-OutsidePaths $p | Select-Object -First 1); if (-not $x) { if (Test-OutsidePath $p) { $x = @($p) } else { continue } }
        $sg = Sig ([Environment]::ExpandEnvironmentVariables($x[0]).Trim('"')); if ($sg -match '^Valid\|' -or $x[0] -match $KnownGoodPathRx) { continue }
        [pscustomobject]@{ Name = $i.Name; Path = $p; Text = "$($i.Place): $($i.Name) loads $($x[0]) [$sg]" }
    }
}
# Side part: every machine COM class (64- and 32-bit) whose server lies outside the Windows and Program Files folders
$ComJob = {
    $ErrorActionPreference = 'SilentlyContinue'
    foreach ($v in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
        $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $v); $c = $b.OpenSubKey('SOFTWARE\Classes\CLSID'); if (-not $c) { continue }
        foreach ($n in $c.GetSubKeyNames()) { $k = $c.OpenSubKey($n); if (-not $k) { continue }
            foreach ($s in 'InprocServer32', 'LocalServer32', 'ScriptletURL') { $sk = $k.OpenSubKey($s); if (-not $sk) { continue }
                $p = "$($sk.GetValue(''))".Trim(); $sk.Close()
                if ($p -and ($s -eq 'ScriptletURL' -or (Test-OutsidePath (($p -replace '^"([^"]+)".*$', '$1') -replace '\s+[/-]\S*$')))) { [pscustomobject]@{ Clsid = $n; Kind = $s; Path = $p; Name = "$($k.GetValue(''))"; View = "$v" } } }
            $k.Close() }
        $c.Close(); $b.Close()
    }
}
function Get-ComFindings($Classes) {
    $seen = @{}
    foreach ($c in $Classes) {
        if ($c.Kind -eq 'ScriptletURL') { "COM class $($c.Clsid) $($c.Name) runs a scriptlet: $($c.Path)"; continue }
        $p = [Environment]::ExpandEnvironmentVariables(($c.Path -replace '^"([^"]+)".*$', '$1') -replace '\s+[/-]\S*$').Trim('"')
        if ($p -match $KnownGoodPathRx -or $p -match $ScorerRx) { continue }
        $k = $p.ToLower(); if (-not $seen.ContainsKey($k)) { $seen[$k] = Sig $p }; $sg = "$($seen[$k])"
        if ($sg -match '^(Valid\||missing$)') { continue }
        "COM class $($c.Clsid) $($c.Name) ($($c.Kind), $($c.View)) loads $p [$sg]"
    }
}
# Policies in SYSVOL: startup, shutdown, logon and logoff scripts (scripts.ini, psscripts.ini) and preference items, with what the
# scripts call followed one level. $Names: the policies' display names by {GUID}.
# Startup, shutdown, logon and logoff scripts, and preference items: a domain policy runs or sets them on every computer it reaches
function Get-GpoScripts([string]$File) {
    $sec = ''; $cmd = [ordered]@{}
    foreach ($l in @(Get-Content -LiteralPath $File -Force)) {
        $t = "$l".Trim([char]0xFEFF, ' ', "`t")
        if ($t -match '^\[(.+)\]$') { $sec = $matches[1] }
        elseif ($t -match '^(\d+)CmdLine\s*=\s*(.*)$') { $cmd["$sec $($matches[1])"] = $matches[2] }
        elseif ($t -match '^(\d+)Parameters\s*=\s*(.*)$' -and $cmd.Contains("$sec $($matches[1])")) { $cmd["$sec $($matches[1])"] += " $($matches[2])" }
    }
    foreach ($k in $cmd.Keys) { if ("$($cmd[$k])".Trim()) { "$(($k -split ' ')[0]) script: $("$($cmd[$k])".Trim())" } }
}
# Each item of a preference file: Text, and Flag for what gives someone control (programs run, Administrators members, autostarts)
function Get-GpoPreferences([string]$File) {
    $x = New-Object Xml; $x.XmlResolver = $null; $x.Load($File)
    foreach ($p in $x.SelectNodes('//Properties')) {
        $i = $p.ParentNode; $a = @(foreach ($n in 'action', 'runAs', 'appName', 'args', 'startIn', 'serviceName', 'startupType', 'accountName', 'program', 'fromPath', 'targetPath', 'path', 'shortcutPath', 'arguments', 'hive', 'key', 'name', 'value', 'groupName', 'newName', 'userName') { $v = $p.GetAttribute($n); if ($v) { "$n=$v" } })
        $run = @($p.SelectNodes('.//*[local-name()="Exec"]') | ForEach-Object { "$($_.SelectSingleNode('*[local-name()="Command"]').InnerText) $($_.SelectSingleNode('*[local-name()="Arguments"]').InnerText)".Trim() })
        $add = @($p.SelectNodes('Members/Member') | ForEach-Object { "$($_.GetAttribute('action')) $($_.GetAttribute('name'))".Trim() })
        $flag = $run -or $p.GetAttribute('appName') -or $p.GetAttribute('program') -or ($i.LocalName -match 'Task') -or
            ($add -match '^ADD' -and ($p.GetAttribute('groupSid') -eq 'S-1-5-32-544' -or $p.GetAttribute('groupName') -match '^Administrators')) -or
            $p.GetAttribute('key') -match 'CurrentVersion\\(Run|RunOnce|Policies\\Explorer\\Run)$|\\Winlogon$|Image File Execution Options|\\Services\\' -or $p.GetAttribute('shortcutPath') -match 'Startup'
        [pscustomobject]@{ Flag = [bool]$flag -and $i.GetAttribute('disabled') -ne '1'
            Text = "$($i.LocalName) '$($i.GetAttribute('name'))'$(if ($i.GetAttribute('disabled') -eq '1') { ' (switched off)' }): $((@($a) + @($run | ForEach-Object { "runs $_" }) + $(if ($add) { "members $($add -join ', ')" })) -join '; ')" }
    }
}
# Every policy in a SYSVOL Policies folder: its scripts (followed one level) and preference items. $Gpos: Id and DisplayName of each.
function Show-SysvolPolicies([string]$Root, $Gpos = @(), [string]$Script = '') {
    foreach ($gd in Get-ChildItem -LiteralPath $Root -Directory -Filter '{*}') {
        $gn = @($Gpos | Where-Object { "{$($_.Id)}" -eq $gd.Name } | ForEach-Object DisplayName)[0]; if (-not $gn) { $gn = $gd.Name }
        foreach ($sc in 'MACHINE', 'USER') {
            foreach ($ini in 'scripts.ini', 'psscripts.ini') { $f = Join-Path $gd.FullName "$sc\Scripts\$ini"
                if (Test-Path -LiteralPath $f) { foreach ($l in Get-GpoScripts $f) { Look; F "Domain policy '$gn' $sc $l"
                        foreach ($x in @(Get-CommandFollow "domain policy '$gn' $sc script" ($l -replace '^\w+ script: ') @((Join-Path (Split-Path $f) 'Startup'), (Join-Path (Split-Path $f) 'Logon'), (Join-Path (Split-Path $f) 'Shutdown'), (Join-Path (Split-Path $f) 'Logoff'), $Script))) { if ($x.Flag) { F $x.Text } else { W "  $($x.Text)" } } } } }
            $pd = Join-Path $gd.FullName "$sc\Preferences"; if (-not (Test-Path -LiteralPath $pd)) { continue }
            foreach ($f in Get-ChildItem -LiteralPath $pd -Recurse -File -Force -Filter *.xml) {
                try { foreach ($i in Get-GpoPreferences $f.FullName) { if ($i.Flag) { F "Domain policy '$gn' $sc preference $($i.Text)" } else { W "  '$gn' $sc preference $($i.Text)" } } } catch { Failed "preference file $($f.FullName)" $_ }
            }
        }
    }
}

# ---- Step 9: open doors. Rules in the policy store (they win over the local ones and Get-NetFirewallRule shows them only by store)
function ConvertFrom-FwRule([string]$Name, [string]$Text) {
    $h = @{ Id = $Name }; foreach ($p in "$Text" -split '\|') { if ($p -match '^([^=]+)=(.*)$') { if ($h.ContainsKey($matches[1])) { $h[$matches[1]] += ",$($matches[2])" } else { $h[$matches[1]] = $matches[2] } } }
    [pscustomobject]$h
}
function Get-PolicyFwFindings($FwRules, [string]$Readme) {
    foreach ($r in $FwRules) {
        if ($r.Action -ne 'Allow' -or $r.Dir -ne 'In' -or $r.Active -eq 'FALSE') { continue }
        $ports = @("$($r.LPort)" -split ',' | Where-Object { $_ -match '^\d+$' })
        if ($ports | Where-Object { $Readme -match "(?<![\d.])$_(?![\d.])" }) { continue }
        if ($r.Name -and $r.Name.Length -ge 4 -and $Readme -match "(?i)(?<![\w])$([regex]::Escape($r.Name))(?![\w])") { continue }
        "Firewall policy rule lets in: $($r.Name) ($($r.Id)) port $(if ($r.LPort) { $r.LPort } else { 'any' }) protocol $(if ($r.Protocol) { $r.Protocol } else { 'any' })$(if ($r.App) { " program $($r.App)" }) from $(if ($r.RA4 -or $r.RA6) { "$($r.RA4) $($r.RA6)".Trim() } else { 'anywhere' })"
    }
}
# Listening ports of Windows' own programs and of System that Windows does not open by itself and the README does not name.
# The stock list: RPC, NetBIOS, SMB, WinRM, RDP, WSD, SSDP/UPnP, media sharing, Delivery Optimization, DC ports; web, FTP and SSH
# only when their service is installed. Ports of 49152 and up are Windows' dynamic RPC ports.
$StockPorts = 135, 139, 445, 5985, 5986, 47001, 3389, 5357, 5358, 2869, 10243, 554, 3540, 3587, 5722, 7680, 5040, 5050, 1801, 2103, 2105, 2107, 593
$DcPorts = 53, 88, 389, 464, 636, 3268, 3269, 9389, 5722, 3343
function Get-ListenerFindings($Listeners, [string]$Readme, [string[]]$Services, [bool]$Dc) {
    $ok = @($StockPorts) + $(if ($Dc) { $DcPorts }) + $(if ($Services -contains 'W3SVC' -or $Services -contains 'WAS') { 80, 443, 8172 }) + $(if ($Services -contains 'ftpsvc') { 21, 990 }) + $(if ($Services -contains 'sshd') { 22 }) +
        $(if ($Services -contains 'DNS') { 53 }) + $(if ($Services -contains 'MSSQLSERVER' -or ($Services -match '^MSSQL\$')) { 1433, 1434 }) + $(if ($Services -contains 'TermServLicensing') { 135 }) + $(if ($Services -contains 'WinRM') { 5985, 5986 })
    $seen = @{}
    foreach ($l in $Listeners) {
        $port = [int]$l.Port; if ($port -ge 49152 -or $ok -contains $port -or $seen.ContainsKey($port)) { continue }
        if ("$($l.Address)" -match '^(127\.|::1$)') { continue }
        if (-not ($l.Pid -eq 4 -or "$($l.Path)" -match '(?i)^[a-z]:\\Windows\\')) { continue }
        if ($Readme -match "(?<![\d.])$port(?![\d.])") { continue }
        $seen[$port] = 1
        "Port $port is open ($($l.Address)) by $(if ($l.Pid -eq 4) { 'System (http.sys or a driver)' } else { "$($l.Process) $($l.Path)" })$(if ($l.Service) { " service $($l.Service)" }) - not a port Windows opens by itself, and the README does not name it"
    }
}
# ---- Step 10: who may change what. Write rights of broad groups (Everyone, Users, Authenticated Users, Domain Users, Guests,
# INTERACTIVE, anonymous) in a file, folder or registry key's ACL; entries that only reach children (InheritOnly) and Deny entries
# are left out. FileSystemRights/RegistryRights may come as numbers (GENERIC_WRITE, GENERIC_ALL and the write bits).
$BroadRx = '(?i)(^|\\)(Everyone|Users|Authenticated Users|Domain Users|Guests|Domain Guests|INTERACTIVE|ANONYMOUS LOGON|NETWORK)$|^S-1-1-0$|^S-1-5-(11|32-545|32-546|4|7)$|-513$|-514$'
function Get-WeakAces($Access, [switch]$Folder) {
    foreach ($a in $Access) {
        if ("$($a.AccessControlType)" -ne 'Allow' -or "$($a.PropagationFlags)" -match 'InheritOnly' -or "$($a.IdentityReference)" -notmatch $BroadRx) { continue }
        $key = $null -eq $a.FileSystemRights -and $null -ne $a.RegistryRights
        $r = if ($key) { $a.RegistryRights } else { $a.FileSystemRights }
        $n = [int64]0; if ("$r" -match '^-?\d+$') { $n = [int64]"$r" } else { try { $n = [int64]$r.value__ } catch { } }
        # a key: set a value, change its rights or owner (making subkeys alone is left out); a file or folder: write, append, rights, owner
        $wr = if ($key) { 'FullControl|SetValue|WriteKey|ChangePermissions|TakeOwnership' } elseif ($Folder) { 'FullControl|Modify|Write|CreateFiles|AppendData|ChangePermissions|TakeOwnership' } else { 'FullControl|Modify|Write|AppendData|ChangePermissions|TakeOwnership' }
        $bits = if ($key) { 0x500C0002 } else { 0x500D0116 }
        if ("$r" -match $wr -or ($n -band $bits)) { "$($a.IdentityReference): $r" }
    }
}
# ---- Step 11: each user's own policies that take a safety net away (task manager, registry editor, attachments, screen lock ...)
$UserPolicyChecks = @(
    @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr', 1, 'Task Manager is blocked'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools', 1, 'the registry editor is blocked'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableLockWorkstation', 1, 'locking the computer is blocked'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableChangePassword', 1, 'changing the password is blocked'),
    @('Software\Policies\Microsoft\Windows\System', 'DisableCMD', 1, 'the command prompt is blocked'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoControlPanel', 1, 'Control Panel and Settings are blocked'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoFolderOptions', 1, 'Folder Options are blocked (hidden files and extensions stay hidden)'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoSecurityTab', 1, 'the Security tab of files is hidden'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', 1, 'downloads lose their "from the internet" mark'),
    @('Software\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'ScanWithAntiVirus', 1, 'attachments are not scanned'),
    @('Software\Policies\Microsoft\Windows\Control Panel\Desktop', 'ScreenSaverIsSecure', 0, 'the screen saver does not lock'),
    @('Software\Policies\Microsoft\Edge', 'SmartScreenEnabled', 0, 'Edge SmartScreen is off'),
    @('Software\Policies\Google\Chrome', 'SafeBrowsingProtectionLevel', 0, 'Chrome Safe Browsing is off'))
function Get-UserPolicyFindings([scriptblock]$Get, [string]$Who) {
    foreach ($c in $UserPolicyChecks) {
        $v = & $Get $c[0] $c[1]; if ($null -eq $v -or "$v" -eq '') { continue }
        if ("$v" -match '^\d+$' -and (([int]$c[2] -eq 0 -and [int]$v -eq 0) -or ([int]$c[2] -ne 0 -and [int]$v -ge [int]$c[2]))) { "User policy for ${Who}: $($c[3]) ($($c[0])\$($c[1]) = $v)" }
    }
}
# SSH keys that let someone sign in without a password (a clean Windows has none)
function Get-SshKeyLines([string]$Text) { @("$Text" -split '\r?\n' | Where-Object { $_ -match '^\s*(\S+\s+)?(ssh-(rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+)\s+[A-Za-z0-9+/=]{20,}' }) }

# ---- Step 12: after the changes. What the toolkit's run says went wrong, what the scoring report takes points off for, and what an
# earlier audit flagged that is still there after the toolkit ran.
$RunFailRx = '(?i)\b(could not|couldn''t|cannot|can''t|failed|failure|denied|error|not found|timed out|refused|skipped)\b'
function Get-RunLogFailures([string[]]$Lines) { @($Lines | Where-Object { "$_" -match '^\s*\[!\]' -and "$_" -match $RunFailRx } | ForEach-Object { ("$_" -replace '^\s*\[!\]\s*').Trim() } | Select-Object -Unique) }
# A gain reads "... - 5 pts", a penalty "... - -5 pts"
function Get-ScoringPenalties([string]$Text) {
    $t = [regex]::Replace("$Text", '<[^>]+>', "`n") -replace '&nbsp;', ' ' -replace '&amp;', '&'
    @($t -split '\r?\n' | ForEach-Object { ($_ -replace '\s+', ' ').Trim() } | Where-Object { $_ -match '(?i)(^|\s)-\d+\s*(pts?|points?)\b|\bpenalt(y|ies)\b.*\d' } | Select-Object -Unique)
}
function Get-LeftoverFlags([string[]]$OldLines, [string[]]$Flags) {
    $now = @{}; foreach ($f in $Flags) { $now["$f"] = 1 }
    @($OldLines | Where-Object { "$_" -match '^\s+!! (?!P\d)(.+)$' } | ForEach-Object { ("$_" -replace '^\s+!! ').Trim() } | Where-Object { $now.ContainsKey($_) } | Select-Object -Unique)
}

# Windows installing an update (TiWorker) or a busy Defender scan makes every section slower: say so at the top, change nothing.
function Get-UpdatesBusy {
    $why = @(); if (@(Get-Process -Name TiWorker -ErrorAction SilentlyContinue).Count) { $why += 'TiWorker (Windows installing an update)' }
    $mp = @(Get-Process -Name MsMpEng -ErrorAction SilentlyContinue)
    if ($mp.Count) { $a = ($mp | Measure-Object CPU -Sum).Sum; Start-Sleep -Seconds 2; $b = (@(Get-Process -Name MsMpEng -ErrorAction SilentlyContinue) | Measure-Object CPU -Sum).Sum
        if ($b - $a -ge 1) { $why += 'Defender scanning' } }
    if ($why) { "Windows is installing updates, everything below takes longer ($($why -join ', ') busy)" }
}
"Full audit $(Get-Date)  $($OS.Caption) $($OS.Version)  $env:COMPUTERNAME  user $env:USERNAME  DC=$IsDC" | Out-File $out -Encoding utf8
$busy = Get-UpdatesBusy; if ($busy) { W $busy }

$t0 = Get-Date
# ---- The slow parts that need nothing else start now, side by side (Start-Side); their sections collect them.
$script:SidePool = Open-SidePool
"  slow parts: $(if ($SidePool) { 'side by side (runspaces)' } else { 'one after the other (no runspaces)' })" | Out-File $out -Append -Encoding utf8
$huntPs = Join-Path $PSScriptRoot 'Hunt.ps1'; $huntOut = Join-Path $env:TEMP "cp-audit-hunt-$PID.txt"
if (Test-Path -LiteralPath $huntPs) { Start-Side 'hunt' { param($Ps, $Out) $ErrorActionPreference = 'SilentlyContinue'; try { & $Ps -Out $Out -NoOpen | Out-Null; 'done' } catch { "failed: $("$($_.Exception.Message)".Trim())" } } @($huntPs, $huntOut) }
# What several steps read: the README, the services and tasks, this computer's and domain's own names.
$Readme = if (Get-Command Get-ReadmeText -ErrorAction SilentlyContinue) { "$(Get-ReadmeText)" } else { '' }
$ReadmeLines = @(Get-ReadmeSentences $Readme)
$AllSvcs = @(Get-CimInstance Win32_Service); $AllTasks = @(Get-ScheduledTask)
$OwnNames = @(@($env:COMPUTERNAME, $env:USERDOMAIN, $env:USERDNSDOMAIN, "$((Get-CimInstance Win32_ComputerSystem).Domain)") | Where-Object { "$_".Trim() -and "$_" -ne 'WORKGROUP' } | Sort-Object -Unique)
# step 3: the places in the registry that matter searched for the organisation's names, all names in one walk (Search-OrgRegistry)
$OrgNames = @(Get-OrgNames $Readme)
if ($OrgNames) { Start-Side 'orgreg' { param([string[]]$Terms, $Places) Search-OrgRegistry ([Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')) $Places $Terms } @(@(, $OrgNames) + @(, $OrgRegPlaces)) }
# step 5: the files of the folders the FILES section reads, and the libraries running programs have loaded; step 4: the Windows folder
$roots = @('C:\Users', 'C:\ProgramData', 'C:\inetpub', "$env:windir\Temp", 'C:\Temp', 'C:\tmp', 'C:\Shares', 'C:\Shared', 'C:\Public') + (Get-ChildItem C:\ -Directory -Force | Where-Object { $_.Name -notmatch '^(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|\$Recycle\.Bin|\$WinREAgent|System Volume Information|Recovery|Config\.Msi|Documents and Settings|PerfLogs|Boot|CyberPatriot|inetpub|cp-quarantine|OneDriveTemp)$' } | ForEach-Object FullName)
$skip = '\\AppData\\Local\\(Microsoft|Packages|Temp\\.*\.tmp)|\\Microsoft\\(Windows|Edge|OneDrive|Crypto|Protect|Vault|Credentials|SystemCertificates|Network|Speech|Diagnosis|WDF|Search|Spectrum|MapData|DRM|User Account Pictures|Windows Defender|DeviceSync|EdgeUpdate|Windows NT)|\\Package Cache\\|\\VMware\\|\\Google\\(Chrome|Update)\\|\\Mozilla\\|\\regid\.|\\cp-linux-hardening|\\CyberPatriot\\|\\WindowsApps\\|\\Microsoft\\Windows Defender|\\NVIDIA|\\USOShared|\\USOPrivate|\\SoftwareDistribution|\\Packages\\'
Start-Side 'files' { param($Roots, $Skip) $ErrorActionPreference = 'SilentlyContinue'; foreach ($r in @($Roots | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object -Unique)) { Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch $Skip } } } @($roots, $skip)
Start-Side 'mods' $ModJob
if ($OS.InstallDate) { Start-Side 'winsig' $WinSigJob @($OS.InstallDate.AddDays(1), $env:windir, 4000) }
# step 8: the machine COM classes; a member's view of the domain's policies
Start-Side 'com' $ComJob
$SysvolPolicies = $null
if (-not $IsDC) { $dom = "$env:USERDNSDOMAIN"; if (-not $dom) { $cs = Get-CimInstance Win32_ComputerSystem; if ($cs.PartOfDomain) { $dom = "$($cs.Domain)" } }
    if ($dom) { $sv = "\\$dom\SYSVOL\$dom\Policies"; if (Test-Path -LiteralPath $sv) { $SysvolPolicies = $sv } } }
# ------------------------------------------------------------------------------------------------
Sec 'README (STEP 1 README twice: list A must stay, list B asked for, the services list A names)' 1
if (-not $Readme.Trim()) { NotRun "no README found (the config's ReadmePath, or a README on the desktop)" }
else {
    $rl = Get-ReadmeLists $ReadmeLines
    W "  --- list A, must stay: $($rl.Keep.Count) sentence(s)"; foreach ($l in @($rl.Keep | Select-Object -First 80)) { W "  A: $(Shorten $l 240)" }
    W "  --- list B, asked for (numbers, names, rules): $($rl.Rules.Count) sentence(s)"; foreach ($l in @($rl.Rules | Select-Object -First 80)) { W "  B: $(Shorten $l 240)" }
    W '  --- services that list A names'
    foreach ($m in @(Get-ReadmeServiceMisses $AllSvcs $rl.Keep)) {
        $t = "Required service $($m.Name) ($($m.DisplayName)) is $($m.State)/$($m.StartMode)"
        if ($m.Bad) { F "$t, and the README needs it" "the README: `"$(Shorten $m.Sentence 200)`"" } else { W "  $t (README: $(Shorten $m.Sentence 160))" }
    }
}
Sec 'FORENSICS QUESTIONS (STEP 2 answer them before anything changes)' 2
$qd = @(@([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('Desktop')) + @(Get-ChildItem 'C:\Users\*\Desktop' -Directory -Force | ForEach-Object FullName) | Where-Object { $_ } | Sort-Object -Unique)
$qs = @(foreach ($d in $qd) { Get-ChildItem -LiteralPath $d -File -Force -Filter '*Forensic*Question*' }) | Sort-Object FullName -Unique
if (-not $qs) { W '  no forensics question files on the desktops' }
foreach ($q in $qs) { try {
    $r = Read-ForensicsQuestion $q.FullName @(Get-Content -LiteralPath $q.FullName)
    W "  $($q.FullName): $(Shorten $r.Question 240)"; foreach ($a in $r.Answers) { W "    ANSWER: $a" }
    if ($r.Open) { F "Forensics question not answered yet: $($q.FullName) ($(Shorten $r.Question 160))" 'the question file: answer it from the evidence before anything is cleaned up' }
} catch { Failed "the question file $($q.FullName)" $_ } }

# ------------------------------------------------------------------------------------------------
Sec 'ACCOUNTS (STEP 11 each user)' 11
if ($IsDC -and (Get-Command Get-ADUser)) {
    # A UNC path to an IP address, or to a server that is neither this one nor in this domain
    function Test-ForeignUncPath([string]$Path, [string]$Me = $env:COMPUTERNAME, [string]$Domain = $env:USERDNSDOMAIN) {
        if ($Path -notmatch '^\\\\([^\\]+)\\') { return $false }
        $h = $matches[1].ToLower()
        if ($h -match '^\d{1,3}(\.\d{1,3}){3}$' -or $h -match '^\[?[0-9a-f]*:[0-9a-f:]*\]?$') { return $true }
        $short = ($h -split '\.')[0]
        if ($short -eq "$Me".ToLower() -or $h -eq 'localhost') { return $false }
        if ($h -like '*.*') { return -not ($Domain -and $h.EndsWith(".$("$Domain".ToLower())")) }
        $false   # a short name: a computer of this network
    }
    $users = Get-ADUser -Filter * -Properties ProfilePath, HomeDirectory, Enabled, PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, UseDESKeyOnly, TrustedForDelegation, TrustedToAuthForDelegation, ServicePrincipalName, AdminCount, Description, PasswordLastSet, LastLogonDate, whenCreated, CannotChangePassword, SIDHistory, PrimaryGroupID, 'msDS-SupportedEncryptionTypes', AccountNotDelegated, userAccountControl, LockedOut, ScriptPath, HomeDirectory, 'msDS-AllowedToDelegateTo', altSecurityIdentities, info, comment
    T ($users | Select-Object SamAccountName, Enabled, PasswordLastSet, LastLogonDate, whenCreated, AdminCount, Description)
    Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' | ForEach-Object { F "Resource-based delegation set on $($_.Name) (others may act on behalf of users towards it)" }
    foreach ($u in $users) {
        $n = $u.SamAccountName
        if ($n -eq 'krbtgt') { W "  krbtgt password last set $($u.PasswordLastSet)"; continue }
        if ($u.Enabled -and $n -eq 'Guest') { F "Guest is enabled" }
        if ($u.PasswordNeverExpires -and $u.Enabled) { F "$n : password never expires" }
        if ($u.PasswordNotRequired) { F "$n : password not required (PASSWD_NOTREQD)" }
        if ($u.DoesNotRequirePreAuth) { F "$n : Kerberos pre-auth not required (AS-REP roastable)" }
        if ($u.AllowReversiblePasswordEncryption) { F "$n : reversible password encryption" }
        if ($u.UseDESKeyOnly) { F "$n : DES only" }
        if ($u.TrustedForDelegation) { F "$n : unconstrained delegation" }
        if ($u.TrustedToAuthForDelegation) { F "$n : constrained delegation with protocol transition" }
        if ($u.'msDS-AllowedToDelegateTo') { F "$n : may act on behalf of others (constrained delegation) to $($u.'msDS-AllowedToDelegateTo' -join ', ')" }
        if ($u.altSecurityIdentities) { F "$n : explicit certificate mapping (a certificate can sign in as this account): $($u.altSecurityIdentities -join ' | ')" }
        if ($u.ScriptPath -and ($users | Where-Object { $_.ScriptPath -eq $u.ScriptPath }).Count -lt 3) { F "$n : logon script of its own: $($u.ScriptPath)" }
        foreach ($a in 'info', 'comment') { if ("$($u.$a)" -match '(?i)pass|pwd|secret|temp|\d{4,}') { F "$n : $a (Notes) may hold a password: $($u.$a)" } }
        if ($u.ServicePrincipalName) { F "$n : has SPN (Kerberoastable) $($u.ServicePrincipalName -join ', ')" }
        if ($u.SIDHistory) { F "$n : SIDHistory $($u.SIDHistory -join ', ')" }
        if ($u.PrimaryGroupID -and $u.PrimaryGroupID -notin 513, 514, 515, 516, 521) { F "$n : primary group id $($u.PrimaryGroupID)" }
        if ($u.CannotChangePassword) { F "$n : user cannot change password" }
        if ($u.Description -match 'pass|pwd|key|secret|temp|\d{4,}') { F "$n : description '$($u.Description)'" }
        if ($u.ScriptPath) { W "  $n logon script: $($u.ScriptPath)" }
        foreach ($pp in @(@('roaming profile', $u.ProfilePath), @('home folder', $u.HomeDirectory))) {
            if (-not $pp[1]) { continue }
            W "  $n $($pp[0]): $($pp[1])"
            if (Test-ForeignUncPath $pp[1]) { F "$n : $($pp[0]) on another computer: $($pp[1]) (every sign-in connects there)" }
        }
        if ($u.LockedOut) { W "  $n is locked out" }
    }
    Sec 'AD GROUPS (STEP 11 each user: every group with members, nested shown)' 11
    foreach ($g in Get-ADGroup -Filter * -Properties Members | Where-Object { $_.Members.Count }) {
        $m = @(Get-ADGroupMember $g -ErrorAction SilentlyContinue | ForEach-Object { "$($_.SamAccountName)[$($_.objectClass)]" })
        if (-not $m) { $m = @($g.Members | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) }
        W "  $($g.Name): $($m -join ', ')"
    }
    W ''
    foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Cert Publishers', 'Remote Desktop Users', 'Remote Management Users', 'Hyper-V Administrators', 'Event Log Readers', 'Key Admins', 'Enterprise Key Admins', 'Protected Users', 'Pre-Windows 2000 Compatible Access', 'Incoming Forest Trust Builders', 'Cryptographic Operators', 'Distributed COM Users', 'Network Configuration Operators', 'Performance Log Users') {
        $r = @(Get-ADGroupMember $g -Recursive -ErrorAction SilentlyContinue | ForEach-Object SamAccountName)
        W "  [recursive] ${g}: $($r -join ', ')"
    }
    # Key Admins and Enterprise Key Admins are empty in a stock domain: a member can write msDS-KeyCredentialLink onto other
    # accounts (shadow credentials) and then sign in as them.
    foreach ($g in 'Key Admins', 'Enterprise Key Admins') {
        foreach ($u in @(Get-ADGroupMember $g -Recursive -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user')) { F "$g contains $($u.SamAccountName) (empty in a stock domain; can add shadow credentials to other accounts)" }
    }
    # These Builtin groups are also empty in a stock domain, and each one grants a right of its own (remote management, DCOM
    # launch, network settings, reading the event logs or performance data, crypto settings): a user in one is a finding.
    foreach ($g in 'Remote Management Users', 'Distributed COM Users', 'Network Configuration Operators', 'Event Log Readers', 'Performance Log Users', 'Cryptographic Operators') {
        foreach ($u in @(Get-ADGroupMember $g -Recursive -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user')) { F "$g contains $($u.SamAccountName) (empty in a stock domain)" }
    }
    $pre = Get-ADGroup 'Pre-Windows 2000 Compatible Access' -Properties Members
    if ($pre.Members -match 'S-1-1-0|S-1-5-7|Everyone|Anonymous') { F "Pre-Windows 2000 Compatible Access contains Everyone/Anonymous" }
    Sec 'AD COMPUTERS, DOMAIN, TRUSTS, OBJECT ACLS (STEP 10 who may change it)' 10
    T (Get-ADComputer -Filter * -Properties whenCreated, OperatingSystem, TrustedForDelegation, PrimaryGroupID, ServicePrincipalName | Select-Object Name, OperatingSystem, whenCreated, TrustedForDelegation, PrimaryGroupID)
    Get-ADComputer -Filter * -Properties TrustedForDelegation, PrimaryGroupID | Where-Object { $_.TrustedForDelegation -and $_.PrimaryGroupID -ne 516 } | ForEach-Object { F "computer $($_.Name): unconstrained delegation" }
    $d = Get-ADDomain; $dn = $d.DistinguishedName
    W "  Domain $($d.DNSRoot) mode $($d.DomainMode); forest $((Get-ADForest).ForestMode)"
    $mq = (Get-ADObject $dn -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'; if ($mq -ne 0) { F "ms-DS-MachineAccountQuota = $mq (any user can join $mq computers; want 0)" }
    $rb = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"; if (-not $rb.EnabledScopes) { F 'AD Recycle Bin not enabled' } else { W '  ok  AD Recycle Bin enabled' }
    $dsh = (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,$((Get-ADRootDSE).rootDomainNamingContext)" -Properties dsHeuristics).dsHeuristics
    W "  dsHeuristics = '$dsh'"; if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2') { F "dsHeuristics allows anonymous LDAP ($dsh)" }
    T (Get-ADTrust -Filter * | Select-Object Name, Direction, TrustType, SIDFilteringQuarantined)
    $pol = Get-ADDefaultDomainPasswordPolicy
    W "  Domain password policy: min $($pol.MinPasswordLength) complex $($pol.ComplexityEnabled) history $($pol.PasswordHistoryCount) max $($pol.MaxPasswordAge) min-age $($pol.MinPasswordAge) lockout $($pol.LockoutThreshold)/$($pol.LockoutDuration)/$($pol.LockoutObservationWindow) reversible $($pol.ReversibleEncryptionEnabled)"
    if ($pol.MinPasswordLength -lt 10 -or -not $pol.ComplexityEnabled -or $pol.ReversibleEncryptionEnabled -or $pol.LockoutThreshold -eq 0 -or $pol.PasswordHistoryCount -lt 5) { F 'Weak domain password/lockout policy' }
    Get-ADFineGrainedPasswordPolicy -Filter * | ForEach-Object { F "Fine-grained policy $($_.Name): min $($_.MinPasswordLength) complex $($_.ComplexityEnabled) applies to $($_.AppliesTo -join '; ')" }
    # Windows' own grants: Print Operators create and delete printer objects, Account Operators create and delete users,
    # groups, computers and inetOrgPerson objects (who is IN Account Operators is the README question, listed elsewhere).
    $AdClassNames = @{ 'bf967aa8-0de6-11d0-a285-00aa003049e2' = 'printQueue'; 'bf967aba-0de6-11d0-a285-00aa003049e2' = 'user'
                       'bf967a9c-0de6-11d0-a285-00aa003049e2' = 'group'; 'bf967a86-0de6-11d0-a285-00aa003049e2' = 'computer'; '4828cc14-1437-45bc-9b07-ad6f015e5f28' = 'inetOrgPerson' }
    function Test-StockAdAce([string]$Who, [string]$Rights, [string]$ObjectType) {
        if ($Rights -notmatch '^(CreateChild, DeleteChild|CreateChild|DeleteChild)$') { return $false }
        $c = $AdClassNames[$ObjectType]
        ($Who -match '\\Print Operators$' -and $c -eq 'printQueue') -or ($Who -match '\\Account Operators$' -and $c -in 'user', 'group', 'computer', 'inetOrgPerson')
    }
    # Who can DCSync / control the domain object and AdminSDHolder
    Import-Module ActiveDirectory
    # Whole names only: these hold full control in a stock domain (or, for Exchange's own groups, after its setup)
    $AdFullControl = '^(BUILTIN\\Administrators|NT AUTHORITY\\(SYSTEM|ENTERPRISE DOMAIN CONTROLLERS)|[^\\]+\\(Domain Admins|Enterprise Admins|Domain Controllers|Read-only Domain Controllers|Enterprise Read-only Domain Controllers|Organization Management|Exchange (Windows Permissions|Trusted Subsystem|Servers|Enterprise Servers|Recipient Administrators|Organization Administrators)))$'
    # The single rights Windows gives other groups on these objects, by attribute, property set or extended right
    $AdStockRights = @(
        @('^NT AUTHORITY\\Authenticated Users$', '05c74c5e-4deb-43b4-bd9f-86664c2a7fd5', 'ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501', '280f369c-67c7-438e-ae98-1d46f3c6f541'),   # per-user password flags
        @('^Everyone$', 'ab721a53-1e2f-11d0-9819-00aa0040529b'),   # change a password (the old one is asked)
        @('\\(Enterprise )?Key Admins$', '5b47d60f-6090-40b2-9f37-2a4de88f3063'), @('\\Cert Publishers$', 'bf967a7f-0de6-11d0-a285-00aa003049e2'),
        @('^BUILTIN\\Terminal Server License Servers$', '5805bc62-bdc9-4428-a5e2-856a0f4c185e', '6db69a1c-9422-11d1-aebd-0000f80367c1'),
        @('^BUILTIN\\Incoming Forest Trust Builders$', 'e2a36dc9-ae17-47c3-b58b-be34c55ba633'), @('\\Cloneable Domain Controllers$', '3e0f7e18-2c7a-4c10-ba82-4d926db99a3e'))
    # What an Allow entry hands to someone Windows does not give it to; nothing for a stock entry or a read right
    function Get-AdAceRisk([string]$Who, [string]$Rights, [string]$ObjectType) {
        if ($Who -match $AdFullControl) { return }
        $all = $ObjectType -in '', '00000000-0000-0000-0000-000000000000'
        if (-not $all -and $Who -match '^(NT AUTHORITY\\SELF|CREATOR OWNER)$') { return }   # an object's rights over itself
        foreach ($s in $AdStockRights) { if ($Who -match $s[0] -and $ObjectType -in $s[1..9]) { return } }
        if (Test-StockAdAce $Who $Rights $ObjectType) { return }
        if ($repl.ContainsKey($ObjectType)) { return "$($repl[$ObjectType]) (DCSync)" }
        if ($Rights -match 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty|ExtendedRight|CreateChild|\bSelf\b') { "$Rights$(if (-not $all) { if ($AdClassNames[$ObjectType]) { " $($AdClassNames[$ObjectType]) objects ($ObjectType)" } else { " $ObjectType" } })" }
    }
    $repl = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'; '89e95b76-444d-4c62-991a-0facbeda640c' = 'Get-Changes-In-Filtered-Set' }
    $ous = @(Get-ADOrganizationalUnit -Filter * -SearchBase $dn -SearchScope OneLevel | ForEach-Object DistinguishedName)   # Domain Controllers is one of them
    foreach ($obj in @($dn, "CN=AdminSDHolder,CN=System,$dn", "CN=Users,$dn") + $ous) {
        $acl = Get-Acl "AD:$obj"
        if (-not $acl) { F "could not read the permissions of $obj"; continue }
        foreach ($a in $acl.Access) {
            if ("$($a.AccessControlType)" -eq 'Deny' -or ($a.IsInherited -and $obj -in $ous)) { continue }   # what an OU inherits is listed at the domain
            $risk = Get-AdAceRisk "$($a.IdentityReference)" "$($a.ActiveDirectoryRights)" "$($a.ObjectType)"
            if ($risk) { F "$obj : $($a.IdentityReference) has $risk" }
        }
    }
    Sec 'GROUP POLICY (STEP 8 what starts by itself: domain policies, their scripts and preferences)' 8
    $gpos = Get-GPO -All
    foreach ($g in $gpos) {
        W "  GPO '$($g.DisplayName)' {$($g.Id)} status $($g.GpoStatus) modified $($g.ModificationTime)"
        foreach ($p in Get-GPPermission -Guid $g.Id -All) { if ($p.Permission -match 'Edit|FullControl|Custom' -and "$($p.Trustee.Name)" -notmatch '^(Domain Admins|Enterprise Admins|SYSTEM|ENTERPRISE DOMAIN CONTROLLERS|Administrators|CREATOR OWNER)$') { F "GPO '$($g.DisplayName)': $($p.Trustee.Name) has $($p.Permission)" } }
    }
    W "  Links on domain root: $((Get-GPInheritance $dn).GpoLinks | ForEach-Object { "$($_.DisplayName)(enabled=$($_.Enabled),enforced=$($_.Enforced))" })"
    $sysvol = "\\$($d.DNSRoot)\SYSVOL\$($d.DNSRoot)\Policies"; if (-not (Test-Path $sysvol)) { $sysvol = "$env:windir\SYSVOL\domain\Policies" }
    foreach ($g in $gpos) {
        $inf = Join-Path $sysvol "{$($g.Id)}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        if (Test-Path $inf) { W "  --- $($g.DisplayName) GptTmpl.inf"; Get-Content $inf | Where-Object { $_ -and $_ -notmatch '^\s*;' } | ForEach-Object { W "      $_" } }
        $aud = Join-Path $sysvol "{$($g.Id)}\MACHINE\Microsoft\Windows NT\Audit\audit.csv"
        if (Test-Path $aud) { W "  --- $($g.DisplayName) audit.csv"; Get-Content $aud | ForEach-Object { W "      $_" } }
    }
    Show-SysvolPolicies $sysvol $gpos (Join-Path (Split-Path $sysvol) 'scripts')
    Get-ChildItem "$env:windir\SYSVOL" -Recurse -Include *.xml -File | Select-String -Pattern 'cpassword="[^"]+' | ForEach-Object { F "GPP password (cpassword) in $($_.Path)" }
    Get-ChildItem "$env:windir\SYSVOL" -Recurse -File | Where-Object { $_.Extension -match '\.(bat|cmd|ps1|vbs|js|exe|txt|kix)$' } | ForEach-Object {
        W "  SYSVOL file: $($_.FullName) ($($_.Length) b, $($_.LastWriteTime))"
        if ($_.Length -lt 200kb -and (Select-String -LiteralPath $_.FullName -Pattern 'password|passwd|net user|/add|Invoke-WebRequest|DownloadString|http|-EncodedCommand|-enc |FromBase64String' -Quiet)) { F "Suspicious content in SYSVOL script $($_.FullName)" }
    }
    $acl = Get-Acl "$env:windir\SYSVOL\sysvol"; foreach ($a in $acl.Access) { if ("$($a.IdentityReference)" -match 'Everyone|Authenticated Users|Domain Users|\\Users$' -and "$($a.FileSystemRights)" -match 'Write|Modify|FullControl') { F "SYSVOL folder: $($a.IdentityReference) has $($a.FileSystemRights)" } }
} else {
    T (Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, PasswordLastSet, LastLogon, Description)
    Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired } | ForEach-Object { F "$($_.Name): password not required" }
    Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordExpires -and $_.SID -notmatch '-500$' } | ForEach-Object { F "$($_.Name): password never expires" }
    Get-LocalUser | Where-Object { $_.Enabled -and $_.SID -match '-(500|501)$' } | ForEach-Object { F "Built-in account $($_.Name) is enabled" }
    foreach ($g in Get-LocalGroup) { Show-Group $g.Name }
}

# ------------------------------------------------------------------------------------------------
Sec 'LOCAL SECURITY POLICY (STEP 7 against README and manual: secedit export: password, lockout, user rights, security options)' 7
$cfg = Join-Path $env:TEMP 'fa-secpol.cfg'; secedit /export /cfg $cfg /quiet | Out-Null
$sp = @{}; foreach ($l in Get-Content $cfg) { if ($l -match '^\s*([^=;\[]+?)\s*=\s*(.*)$') { $sp[$matches[1]] = $matches[2] } }
function SidName($s) { $s = $s.Trim().TrimStart('*'); try { (New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]).Value } catch { $s } }
foreach ($k in 'MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize', 'ClearTextPassword', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'EnableGuestAccount', 'EnableAdminAccount', 'LSAAnonymousNameLookup', 'ForceLogoffWhenHourExpire', 'NewAdministratorName', 'NewGuestName') { W "  $k = $($sp[$k])" }
if ([int]$sp['MinimumPasswordLength'] -lt 10) { F "Local MinimumPasswordLength $($sp['MinimumPasswordLength'])" }
if ($sp['PasswordComplexity'] -ne '1') { F 'Local password complexity off' }
if ($sp['ClearTextPassword'] -ne '0') { F 'Local reversible encryption on' }
if ([int]$sp['LockoutBadCount'] -eq 0) { F 'Local lockout threshold 0' }
if ($sp['LSAAnonymousNameLookup'] -eq '1') { F 'Anonymous SID/name translation allowed' }
foreach ($m in @(Get-ReadmePolicyMisses $sp $ReadmeLines)) { F $m.Text "the README: `"$(Shorten $m.Sentence 200)`"" }   # step 7: the numbers the README asks for
W '  --- User rights'
$dangerous = 'SeDebugPrivilege', 'SeTcbPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeCreateTokenPrivilege', 'SeSecurityPrivilege', 'SeSystemEnvironmentPrivilege', 'SeManageVolumePrivilege', 'SeEnableDelegationPrivilege', 'SeDelegateSessionUserImpersonatePrivilege', 'SeTrustedCredManAccessPrivilege', 'SeCreateSymbolicLinkPrivilege', 'SeRelabelPrivilege', 'SeSyncAgentPrivilege', 'SeMachineAccountPrivilege', 'SeRemoteShutdownPrivilege', 'SeShutdownPrivilege', 'SeCreateGlobalPrivilege', 'SeIncreaseQuotaPrivilege', 'SeSystemtimePrivilege', 'SeTimeZonePrivilege', 'SeProfileSingleProcessPrivilege', 'SeIncreaseBasePriorityPrivilege', 'SeCreatePagefilePrivilege', 'SeCreatePermanentPrivilege', 'SeAuditPrivilege', 'SeUndockPrivilege', 'SeIncreaseWorkingSetPrivilege', 'SeChangeNotifyPrivilege', 'SeSystemProfilePrivilege', 'SeLockMemoryPrivilege'
foreach ($k in ($sp.Keys | Where-Object { $_ -match '^Se.*(Privilege|Right)$' } | Sort-Object)) {
    $names = @($sp[$k] -split ',' | Where-Object { $_ } | ForEach-Object { SidName $_ })
    W "  $k = $($names -join ', ')"
    if ($k -in $dangerous -and $k -notin 'SeChangeNotifyPrivilege', 'SeIncreaseWorkingSetPrivilege', 'SeShutdownPrivilege', 'SeTimeZonePrivilege', 'SeUndockPrivilege', 'SeMachineAccountPrivilege', 'SeCreateGlobalPrivilege', 'SeImpersonatePrivilege', 'SeAuditPrivilege', 'SeIncreaseQuotaPrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeSystemtimePrivilege') {
        $odd = $names | Where-Object { $_ -notmatch 'Administrators$|SYSTEM$|LOCAL SERVICE$|NETWORK SERVICE$|Backup Operators$|Server Operators$|Print Operators$|NT SERVICE\\|Window Manager|Font Driver|^S-1-5-(19|20|32-544|32-551|32-549|32-550|18)$|Domain Controllers$|Enterprise Domain Controllers$' }
        if ($odd) { F "User right $k granted to $($odd -join ', ')" }
    }
    if ($k -eq 'SeServiceLogonRight') { $odd = @($names | Where-Object { $_ -match '^(Everyone|Guests?)$|\\(Users|Authenticated Users|Domain Users|Domain Guests|Guests?|ANONYMOUS LOGON|INTERACTIVE)$' }); if ($odd) { F "User right $k granted to $($odd -join ', ')" } }
    if ($k -in 'SeNetworkLogonRight', 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight' -and ($names -match 'Everyone|Guest|Anonymous')) { F "$k includes $($names -match 'Everyone|Guest|Anonymous' -join ', ')" }
    if ($k -match 'SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege' -and ($names -match '\\Users$|Everyone|Authenticated Users|Domain Users|Guest|^[^\\]+\\[a-z]+$' | Where-Object { $_ -notmatch 'NT AUTHORITY|NT SERVICE|IIS|BUILTIN\\Administrators|SERVICE$' })) { F "$k granted to $($names -join ', ')" }
}
foreach ($k in 'SeDenyNetworkLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight', 'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight') { if (-not $sp[$k]) { W "  (no $k)" } }
W '  --- Security options (registry values in the export)'
foreach ($k in ($sp.Keys | Where-Object { $_ -match '^MACHINE\\' } | Sort-Object)) { W "  $k = $($sp[$k])" }
Remove-Item $cfg -Force

Sec 'AUDIT POLICY (STEP 7 against README and manual: auditpol)' 7
$ap = auditpol /get /category:* 2>$null; $ap | ForEach-Object { W "  $_" }
$noAudit = @($ap | Where-Object { $_ -match '^\s{2}\S' -and $_ -match 'No Auditing\s*$' } | ForEach-Object { $_.Trim() -replace '\s{2,}.*$' })
foreach ($c in 'Credential Validation', 'Security Group Management', 'User Account Management', 'Logon', 'Logoff', 'Account Lockout', 'Special Logon', 'Audit Policy Change', 'Authentication Policy Change', 'Sensitive Privilege Use', 'Process Creation', 'Security System Extension', 'System Integrity', 'Security State Change', 'Directory Service Changes', 'Directory Service Access', 'Kerberos Authentication Service', 'Kerberos Service Ticket Operations', 'Computer Account Management', 'Other Account Management Events') { if ($noAudit -contains $c) { F "Audit: $c = No Auditing" } }

# ------------------------------------------------------------------------------------------------
Sec 'REGISTRY HARDENING (STEP 7 against README and manual)' 7
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Chk $lsa LimitBlankPasswordUse 1 'Blank passwords console-only'
Chk $lsa NoLMHash 1 'No LM hash'
Chk $lsa LmCompatibilityLevel { param($v) [int]$v -ge 5 } 'NTLMv2 only (refuse LM/NTLM)'
Chk $lsa RestrictAnonymous { param($v) [int]$v -ge 1 } 'Restrict anonymous'
Chk $lsa RestrictAnonymousSAM 1 'No anonymous SAM enumeration'
Chk $lsa EveryoneIncludesAnonymous 0 'Everyone excludes Anonymous'
Chk $lsa RunAsPPL { param($v) [int]$v -ge 1 } 'LSA protection (RunAsPPL)'
Chk $lsa DisableDomainCreds { param($v) $true } 'Disable stored domain creds (info)'
Chk $lsa SCENoApplyLegacyAuditPolicy 1 'Advanced audit policy overrides legacy'
Chk $lsa RestrictRemoteSAM { param($v) $IsDC -or "$v" -eq 'O:BAG:BAD:(A;;RC;;;BA)' } 'Restrict remote SAM calls to administrators (member/workstation)'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' DisableServerHeader { param($v) "$v" -in '1', '2' } 'HTTP.sys sends no Server header'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Folder\Hidden\SHOWALL' CheckedValue 1 'File Explorer can show hidden files (SHOWALL CheckedValue)'
foreach ($lg in 'Security', 'System', 'Application') { Chk "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$lg" RestrictGuestAccess { param($v) "$v" -in '', '1' } "Guests cannot read the $lg log" }
foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $c = (Get-ItemProperty $k.PSPath -Name FailureCommand -ErrorAction SilentlyContinue).FailureCommand
    if ($c -and "$c".Trim() -notmatch '(?i)^(customScript\.cmd|not used)$') { F "Service $($k.PSChildName) runs a command when it fails: $c" } }
Chk "$lsa\MSV1_0" NTLMMinServerSec 537395200 'NTLM SSP server min security (NTLMv2+128-bit)'
Chk "$lsa\MSV1_0" NTLMMinClientSec 537395200 'NTLM SSP client min security'
Chk "$lsa\MSV1_0" allownullsessionfallback { param($v) "$v" -in '', '0' } 'No NULL session fallback'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential { param($v) "$v" -in '', '0' } 'WDigest does not cache plaintext'
foreach ($wt in 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config') { Chk $wt EnableCertPaddingCheck { param($v) "$v" -eq '1' } "Signatures with extra data after them are refused ($wt)" }
# Windows Server 2022 still accepts TLS 1.0 / 1.1 when the key is absent; SSL 2.0 / 3.0 are off unless switched on.
foreach ($pr in 'TLS 1.0', 'TLS 1.1') { Chk "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$pr\Server" Enabled { param($v) "$v" -eq '0' } "SCHANNEL: server does not accept $pr" }
foreach ($pr in 'SSL 2.0', 'SSL 3.0') { Chk "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$pr\Server" Enabled { param($v) "$v" -in '', '0' } "SCHANNEL: server does not accept $pr" }
# Weak ciphers: their key names hold a slash ("RC4 128/128"), so they are read through the .NET registry API, not a PowerShell path.
foreach ($c in 'RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128', 'DES 56/56', 'NULL') {
    $k = try { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\$c") } catch { $null }
    $v = if ($k) { $k.GetValue('Enabled'); $k.Close() }
    W "  SCHANNEL cipher $c Enabled = $(if ($null -eq $v) { '(not set)' } else { $v })"
    if ($null -ne $v -and "$v" -ne '0') { F "SCHANNEL cipher $c is switched on (Enabled = $v)" }
}
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' CachedLogonsCount { param($v) [int]$v -le 4 } 'Cached logons <= 4'
foreach ($n in 'Notification Packages', 'Authentication Packages', 'Security Packages') { W "  LSA $n = $(@(Reg $lsa $n) -join ', ')" }
$np = @(Reg $lsa 'Notification Packages') | Where-Object { $_ -and $_ -notin 'scecli', 'rassfm' }; if ($np) { F "LSA Notification Packages non-default: $($np -join ', ')" }
$ap2 = @(Reg $lsa 'Authentication Packages') | Where-Object { $_ -and $_ -notin 'msv1_0' }; if ($ap2) { F "LSA Authentication Packages non-default: $($ap2 -join ', ')" }
$sp2 = @(Reg $lsa 'Security Packages') | Where-Object { $_ -and $_ -notin '""', 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap' }; if ($sp2) { F "LSA Security Packages non-default: $($sp2 -join ', ')" }
$osc = @(Reg "$lsa\OSConfig" 'Security Packages') | Where-Object { $_ -and $_ -notin 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp' }; if ($osc) { F "LSA OSConfig Security Packages: $($osc -join ', ')" }
Chk $pol EnableLUA 1 'UAC on'
Chk $pol ConsentPromptBehaviorAdmin { param($v) "$v" -in '1', '2' } 'UAC admin prompt (secure desktop/consent)'
Chk $pol ConsentPromptBehaviorUser { param($v) "$v" -in '0', '1', '3' } 'UAC standard user prompt'
Chk $pol PromptOnSecureDesktop 1 'UAC secure desktop'
Chk $pol FilterAdministratorToken 1 'UAC for built-in Administrator'
Chk $pol EnableInstallerDetection 1 'UAC installer detection'
Chk $pol EnableVirtualization 1 'UAC virtualization'
Chk $pol EnableSecureUIAPaths 1 'UAC secure UIAccess paths'
Chk $pol LocalAccountTokenFilterPolicy { param($v) "$v" -in '', '0' } 'No remote UAC bypass for local admins'
Chk $pol DontDisplayLastUserName 1 'Do not display last user name'
Chk $pol DisableCAD 0 'Require Ctrl+Alt+Del'
Chk $pol ShutdownWithoutLogon 0 'No shutdown without logon'
Chk $pol InactivityTimeoutSecs { param($v) $v -and [int]$v -le 900 -and [int]$v -gt 0 } 'Machine inactivity limit <= 900'
Chk $pol LegalNoticeCaption { param($v) "$v" -ne '' } 'Logon legal notice caption'
Chk $pol LegalNoticeText { param($v) "$v" -ne '' } 'Logon legal notice text'
Chk $pol NoConnectedUser { param($v) "$v" -eq '3' -or $IsServer } 'Block Microsoft accounts'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' RequireSecuritySignature 1 'SMB server signing required'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' EnableSecuritySignature 1 'SMB server signing enabled'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' RestrictNullSessAccess 1 'Restrict null session shares/pipes'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' NullSessionShares { param($v) -not (@($v) -join '') } 'No null session shares'
W "  NullSessionPipes = $(@(Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' NullSessionPipes) -join ', ')"
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' SMB1 { param($v) "$v" -in '', '0' } 'SMB1 server off (registry)'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' AutoShareServer { param($v) $true } 'AutoShareServer (info)'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' RequireSecuritySignature 1 'SMB client signing required'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' EnablePlainTextPassword 0 'No plaintext SMB passwords'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' RequireSignOrSeal 1 'Netlogon require sign/seal'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' SealSecureChannel 1 'Netlogon seal'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' SignSecureChannel 1 'Netlogon sign'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' RequireStrongKey 1 'Netlogon strong key'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' DisablePasswordChange { param($v) "$v" -in '', '0' } 'Machine password changes allowed'
if ($IsDC) {
    Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' FullSecureChannelProtection { param($v) "$v" -in '', '1' } 'Zerologon enforcement (FullSecureChannelProtection)'
    Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' VulnerableChannelAllowList { param($v) -not $v } 'No Zerologon allow-list'
    Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' LDAPServerIntegrity 2 'LDAP server signing required'
    Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' LdapEnforceChannelBinding { param($v) [int]$v -ge 1 } 'LDAP channel binding'
    Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' RefusePasswordChange { param($v) "$v" -in '', '0' } 'DC accepts machine password changes'
    Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' KrbtgtFullPacSignature { param($v) $true } 'KDC PAC signature (info)'
}
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' LDAPClientIntegrity { param($v) [int]$v -ge 1 } 'LDAP client signing'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' SupportedEncryptionTypes { param($v) $true } 'Kerberos encryption types (info)'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoAdminLogon { param($v) "$v" -in '', '0' } 'No auto logon'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' DefaultPassword { param($v) -not $v } 'No stored DefaultPassword'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' Userinit { param($v) "$v".Trim().TrimEnd(',') -match '^C:\\Windows\\system32\\userinit\.exe$' } 'Winlogon Userinit'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' Shell { param($v) "$v" -eq 'explorer.exe' } 'Winlogon Shell'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' ScreenSaverGracePeriod { param($v) $true } 'Screen saver grace (info)'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' AppInit_DLLs { param($v) -not $v } 'AppInit_DLLs empty'
Chk 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows' AppInit_DLLs { param($v) -not $v } 'AppInit_DLLs (32-bit) empty'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' BootExecute { param($v) (@($v) -join ' ') -match '^autocheck autochk \*$' } 'BootExecute default'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' SafeDllSearchMode { param($v) "$v" -in '', '1' } 'Safe DLL search'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 255 'AutoRun off all drives'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' NoAutoplayfornonVolume 1 'No AutoPlay for non-volume'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoAutorun 1 'NoAutorun'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections { param($v) $true } 'RDP deny (info: 1 = RDP off)'
$tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; $rdpTcp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
ChkPol $tsPol $rdpTcp UserAuthentication 1 'RDP NLA'
ChkPol $tsPol $rdpTcp SecurityLayer 2 'RDP TLS'
ChkPol $tsPol $rdpTcp MinEncryptionLevel 3 'RDP high encryption'
ChkPol $tsPol $rdpTcp Shadow { param($v) "$v" -notin '2', '4' } 'RDP sessions not watched or controlled without consent'
# Both places, side by side: a weak RDP-Tcp value under a policy value comes back as soon as the policy goes.
$shPol = Reg $tsPol Shadow; $shLoc = Reg $rdpTcp Shadow; $ssLoc = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fSingleSessionPerUser; $ssPol = Reg $tsPol fSingleSessionPerUser
W "  RDP sessions: Shadow policy '$shPol' / RDP-Tcp '$shLoc' (2 or 4 = without consent); fSingleSessionPerUser policy '$ssPol' / Terminal Server '$ssLoc' (0 = more than one each)"
if ($null -ne $shPol -and "$shLoc" -in '2', '4') { F "RDP sessions watched or controlled without consent in the local setting under the policy : $rdpTcp\Shadow = '$shLoc'" }
if ("$ssLoc" -eq '0') { F "RDP one session for each user : HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\fSingleSessionPerUser = '0' (want 1, Windows' own)" }
if ("$ssPol" -eq '0') { F "RDP one session for each user (set by policy) : $tsPol\fSingleSessionPerUser = '0' (want 1)" }
if ($ReadmeText) { foreach ($r in @([regex]::Matches("$ReadmeText", '(?i)[^.]*\b(shadow\w*|sessions?)\b[^.]*\b(consent|agree\w*|permission|approv\w*)[^.]*\.|[^.]*\b(consent|agree\w*|permission|approv\w*)\b[^.]*\b(shadow\w*|sessions?)\b[^.]*\.|[^.]*\b(one|single) session[^.]*\.') | Select-Object -First 2)) { W "      README: $($r.Value.Trim())" } }
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' PortNumber 3389 'RDP port'
ChkPol $tsPol 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fAllowToGetHelp 0 'Remote Assistance off'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' fAllowUnsolicited { param($v) "$v" -in '', '0' } 'No unsolicited Remote Assistance'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' fPromptForPassword { param($v) "$v" -eq '1' } 'RDP always prompt for password'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' DisablePasswordSaving 1 'RDP no saved passwords'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1 'PowerShell script block logging'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' EnableModuleLogging { param($v) $true } 'PowerShell module logging (info)'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' EnableTranscripting { param($v) $true } 'PowerShell transcription (info)'
Chk 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' ExecutionPolicy { param($v) "$v" -ne 'Unrestricted' -and "$v" -ne 'Bypass' } 'PowerShell execution policy not Unrestricted/Bypass'
# WinRM: "winrm set" writes no policy value, so without a policy the service itself is asked (it answers only while it runs)
$wrRun = "$((Get-Service WinRM).Status)" -eq 'Running'
foreach ($x in @(@('Service', 'AllowBasic', 'Basic', 'WinRM no Basic auth'), @('Service', 'AllowUnencryptedTraffic', 'AllowUnencrypted', 'WinRM no unencrypted'),
        @('Client', 'AllowBasic', 'Basic', 'WinRM client no Basic'), @('Client', 'AllowUnencryptedTraffic', 'AllowUnencrypted', 'WinRM client no unencrypted'))) {
    $wp = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$($x[0])"
    if ($null -ne (Reg $wp $x[1])) { Chk $wp $x[1] { param($v) "$v" -eq '0' } "$($x[3]) (set by policy)"; continue }
    $v = if ($wrRun) { WinrmValue (winrm get "winrm/config/$($x[0].ToLower())" 2>$null) $x[2] }
    if ($v -eq 'false') { W "  ok  $($x[3]) (winrm $($x[0].ToLower()) $($x[2]) = $v)" }
    elseif ($v) { F "$($x[3]) : winrm $($x[0].ToLower()) $($x[2]) = $v (want false$(if ($x[0] -eq 'Client' -and $x[2] -eq 'Basic') { '; true is the Windows default' }))" }
    else { W "  --  $($x[3]): not checked, no policy and the WinRM service $(if ($wrRun) { 'did not answer' } else { 'is not running' })" }
}
$th = if ($wrRun) { WinrmValue (winrm get winrm/config/client 2>$null) TrustedHosts }; if ($th) { F "WinRM client TrustedHosts = $th (passwords may go to these without checking who they are)" }
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' AlwaysInstallElevated { param($v) "$v" -in '', '0' } 'MSI AlwaysInstallElevated off (HKLM)'
Get-ChildItem Registry::HKEY_USERS | ForEach-Object { $v = Reg "Registry::$($_.Name)\Software\Policies\Microsoft\Windows\Installer" AlwaysInstallElevated; if ($v -eq 1) { F "AlwaysInstallElevated on for $($_.PSChildName)" } }
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' RegisterSpoolerRemoteRpcEndPoint { param($v) $true } 'Spooler remote RPC (info, 2 = off)'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' RestrictDriverInstallationToAdministrators { param($v) "$v" -in '', '1' } 'Point and Print restricted to admins'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' NoWarningNoElevationOnInstall { param($v) "$v" -in '', '0' } 'Point and Print warns'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' EnableSmartScreen { param($v) $IsServer -or "$v" -eq '1' } 'SmartScreen'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' AllowProtectedCreds { param($v) $true } 'Remote Credential Guard (info)'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' DisableRestrictedAdmin { param($v) $true } 'Restricted admin (info)'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' AddPrinterDrivers 1 'Only admins add printer drivers'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' DisableIPSourceRouting 2 'IP source routing off'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' EnableICMPRedirect 0 'ICMP redirects off'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' IPEnableRouter { param($v) "$v" -in '', '0' } 'IP forwarding off'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' NoNameReleaseOnDemand 1 'NetBIOS name release protection'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0 'LLMNR off'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' fAllowToGetHelp 0 'Remote Assistance off (control)'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1 'Command line in process events'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' DisableExceptionChainValidation { param($v) "$v" -in '', '0' } 'SEHOP on'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' RpcAuthnLevelPrivacyEnabled { param($v) "$v" -in '', '1' } 'Print spooler RPC packet privacy'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' AllowRemoteRPC { param($v) "$v" -in '', '0' } 'RDP sessions not controllable over remote RPC'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd' StartupPrograms { param($v) "$v" -match '(?i)^\s*(rdpclip)?\s*$' } 'RDP sessions start only rdpclip'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' AllowDefaultCredentials { param($v) "$v" -in '', '0' } 'CredSSP: no default credentials to remote servers'
Chk 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' ClearPageFileAtShutdown { param($v) $true } 'Clear pagefile (info)'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' DisableAutomaticRestartSignOn { param($v) $true } 'ARSO (info)'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' NoAutoUpdate { param($v) "$v" -in '', '0' } 'Automatic updates not disabled'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' AUOptions { param($v) "$v" -in '3', '4' } 'Auto updates download (3/4)'
W "  WindowsUpdate policy: $((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' | Out-String).Trim() -replace '\s+', ' ')"
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' DisableWindowsUpdateAccess { param($v) "$v" -in '', '0' } 'Windows Update access not disabled'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' WUServer { param($v) -not $v } 'No rogue WSUS server'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' HideSCAHealth { param($v) "$v" -in '', '0' } 'Action Center health icon shown'
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' DisableNotificationCenter { param($v) "$v" -in '', '0' } 'Notification center on'
Chk 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced' Hidden { param($v) $true } 'Show hidden (info)'

Sec 'DEFENDER, FIREWALL, SECURITY CENTER (STEP 7 against README and manual; firewall rules: STEP 9)' 7
$mp = Get-MpComputerStatus
W "  AM running $($mp.AMServiceEnabled) AV $($mp.AntivirusEnabled) RT $($mp.RealTimeProtectionEnabled) BM $($mp.BehaviorMonitorEnabled) IOAV $($mp.IoavProtectionEnabled) NIS $($mp.NISEnabled) Tamper $($mp.IsTamperProtected) sigs $($mp.AntivirusSignatureLastUpdated)"
if (-not $mp.RealTimeProtectionEnabled) { F 'Defender real-time protection off' }
if (-not $mp.AntivirusEnabled) { F 'Defender antivirus off' }
if (-not $mp.BehaviorMonitorEnabled) { F 'Defender behavior monitoring off' }
$pr = Get-MpPreference
# Exclusions the scoring software needs (the competition client, or the practice engine C:\Bluefire\bluefire-engine.exe): keep, not a finding.
$ScoringExclusionRx = 'CyberPatriot|CCSClient|Bluefire'
foreach ($k in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') { foreach ($v in $pr.$k) { if ($v -and $v -notmatch $ScoringExclusionRx) { F "Defender $k : $v" } } }
if (-not $pr) {   # the service is stopped or removed: read the exclusions from the registry, where they stay and count again when it starts
    F 'Defender preferences could not be read (service stopped or not installed): its settings below are not checked'
    foreach ($k in 'Paths', 'Processes', 'Extensions', 'IpAddresses') { foreach ($v in @((Get-Item "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\$k").Property)) { if ($v -and $v -ne '(default)' -and $v -notmatch $ScoringExclusionRx) { F "Defender exclusion ($k, from the registry) : $v" } } }
} else {
W "  PUA $($pr.PUAProtection) MAPS $($pr.MAPSReporting) Cloud block $($pr.CloudBlockLevel) Script scan off $($pr.DisableScriptScanning) Archive scan off $($pr.DisableArchiveScanning) Email $($pr.DisableEmailScanning) RemovableScan off $($pr.DisableRemovableDriveScanning) NetProt $($pr.EnableNetworkProtection) CFA $($pr.EnableControlledFolderAccess)"
if ($pr.PUAProtection -ne 1) { F "Defender PUA protection $($pr.PUAProtection)" }
if ($pr.DisableScriptScanning) { F 'Defender script scanning off' }
if ($pr.DisableArchiveScanning) { F 'Defender archive scanning off' }
if ($pr.MAPSReporting -eq 0) { F 'Defender cloud (MAPS) off' }
foreach ($k in 'Threat_IDs', 'ThreatIDDefaultAction_Ids') { foreach ($i in 0..([math]::Max(0, @($pr.$k).Count - 1))) { if (@($pr.$k)[$i]) { F "Defender threat override $k $(@($pr.$k)[$i]) action $(@($pr.ThreatIDDefaultAction_Actions)[$i])" } } }
$asr = @($pr.AttackSurfaceReductionRules_Ids); W "  ASR rules: $($asr.Count)"
}
$dk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'   # the key itself (DisableAntiSpyware, DisableAntiVirus) and everything below it
@(Get-Item $dk) + @(Get-ChildItem $dk -Recurse) | Where-Object { $_ } | ForEach-Object { $k = $_; $k.Property | ForEach-Object { W "  policy $($k.Name -replace 'HKEY_LOCAL_MACHINE','HKLM')\$_ = $($k.GetValue($_))"; if ($_ -match '^Disable|Exclusion' -and $k.GetValue($_) -eq 1) { F "Defender policy $($k.PSChildName)\$_ = 1" } }; if ($k.PSChildName -in 'Paths', 'Processes', 'Extensions') { $k.Property | Where-Object { $_ -notmatch $ScoringExclusionRx } | ForEach-Object { F "Defender policy exclusion $($k.PSChildName): $_" } } }
foreach ($p in Get-NetFirewallProfile) { W "  Firewall $($p.Name): enabled $($p.Enabled) in $($p.DefaultInboundAction) out $($p.DefaultOutboundAction) log-blocked $($p.LogBlocked) notify $($p.NotifyOnListen) local-rules $($p.AllowLocalFirewallRules)"; if (-not $p.Enabled) { F "Firewall $($p.Name) profile OFF" }; if ("$($p.DefaultInboundAction)" -eq 'Allow') { F "Firewall $($p.Name) default inbound ALLOW" } }
$fwp = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\*Profile' ; if ($fwp | Where-Object { $_.EnableFirewall -eq 0 }) { F 'Firewall disabled by policy' }
Step 9
W '  --- Inbound allow rules (enabled, non-builtin groups or any port)'
$rules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow
foreach ($r in $rules) {
    $pf = $r | Get-NetFirewallPortFilter; $af = $r | Get-NetFirewallApplicationFilter
    $own = -not $r.Group -or $r.Group -notmatch '^@'; $prg = "$($af.Program)"
    $odd = $own -or ("$($pf.LocalPort)" -eq 'Any' -and $prg -eq 'Any')   # -and and -or have the same precedence in PowerShell
    $far = $prg -notmatch $ScoringExclusionRx -and (Test-OutsidePath $prg)
    $gone = -not $far -and $own -and $prg -match '\\' -and -not (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($prg)))
    if ($far) { $odd = $true; F "Firewall allows a program outside Windows and Program Files: rule '$($r.DisplayName)' $($pf.Protocol) port $($pf.LocalPort) $prg" }
    elseif ($gone) { F "Firewall allows a program that is not there: rule '$($r.DisplayName)' $($pf.Protocol) port $($pf.LocalPort) $prg" }
    if ($odd) { W "  rule '$($r.DisplayName)' group '$($r.Group)' $($pf.Protocol) port $($pf.LocalPort) prog $($af.Program) remote $(($r | Get-NetFirewallAddressFilter).RemoteAddress)" }
    if ($r.DisplayName -match 'vnc|teamviewer|anydesk|torrent|netcat|nc\.exe|chisel|ngrok|backdoor|shell|remote admin|telnet|ftp|tftp|snmp' ) { F "Firewall rule '$($r.DisplayName)' $($pf.LocalPort) $($af.Program)" }
}
W "  Security Center service: $((Get-Service wscsvc).Status)/$((Get-Service wscsvc).StartType)"

# ------------------------------------------------------------------------------------------------
Sec 'SERVICES (STEP 5 no package, no signature)' 5
$svcs = Get-CimInstance Win32_Service
$risky = 'RemoteRegistry', 'Telnet', 'TlntSvr', 'SNMP', 'SNMPTRAP', 'ftpsvc', 'MSFTPSVC', 'W3SVC', 'WAS', 'SSDPSRV', 'upnphost', 'Spooler', 'Fax', 'SharedAccess', 'RasAuto', 'RasMan', 'RemoteAccess', 'WinRM', 'WebClient', 'TermService', 'SessionEnv', 'icssvc', 'lfsvc', 'MapsBroker', 'XblAuthManager', 'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc', 'TFTPD', 'tftpd', 'SMTPSVC', 'iphlpsvc', 'NetTcpPortSharing', 'p2psvc', 'p2pimsvc', 'PNRPsvc', 'HomeGroupListener', 'HomeGroupProvider', 'WMPNetworkSvc', 'wercplsupport', 'irmon', 'Browser', 'simptcp', 'LxssManager', 'sshd', 'Mcx2Svc', 'NfsService', 'nfssvc', 'RpcLocator', 'WerSvc', 'DiagTrack', 'SCardSvr', 'TapiSrv', 'WinHttpAutoProxySvc', 'AJRouter', 'ALG', 'PeerDistSvc', 'CertPropSvc', 'SEMgrSvc', 'Wecsvc', 'PushToInstall', 'RetailDemo', 'tzautoupdate', 'WalletService', 'workfolderssvc', 'TrkWks', 'MSiSCSI', 'WpnService', 'FrameServer', 'stisvc', 'WiaRpc', 'bthserv', 'BTAGService'
foreach ($n in $risky) { $s = $svcs | Where-Object Name -eq $n; if ($s) { W ("  {0,-24} {1,-8} {2,-9} {3}" -f $s.Name, $s.State, $s.StartMode, $s.DisplayName) } }
$must = 'WinDefend', 'MpsSvc', 'BFE', 'EventLog', 'wuauserv', 'wscsvc', 'Dnscache', 'CryptSvc', 'W32Time', 'SamSs', 'LanmanWorkstation', 'Schedule', 'gpsvc', 'Winmgmt', 'WdNisSvc', 'SecurityHealthService', 'Sense', 'AppIDSvc'
if ($IsDC) { $must += 'NTDS', 'DNS', 'Netlogon', 'Kdc', 'DFSR', 'IsmServ', 'ADWS', 'LanmanServer' }
foreach ($n in $must) { $s = $svcs | Where-Object Name -eq $n; if ($s) { $l = "{0,-24} {1,-8} {2}" -f $s.Name, $s.State, $s.StartMode; W "  must-run $l"; if ($s.StartMode -eq 'Disabled' -or ($s.State -ne 'Running' -and $n -notin 'wuauserv', 'AppIDSvc', 'Sense', 'WdNisSvc', 'CryptSvc' -and $s.StartMode -eq 'Auto')) { F "Service $n is $($s.State)/$($s.StartMode)" } } }
if ($IsDC -and ($svcs | Where-Object { $_.Name -eq 'Spooler' -and $_.State -eq 'Running' })) { F 'Print Spooler running on a domain controller' }
$SusSvcRx = 'cmd(\.exe)?\s+/c|powershell|wscript|cscript|mshta|rundll32\s+\S+,|\\Temp\\|\\ProgramData\\[^\\]+\.(cmd|bat|ps1|exe)|\\Users\\'
W '  --- Services not from Windows'
foreach ($s in $svcs) { try {
    $exe = ExePath $s.PathName
    if ($s.PathName -and $s.PathName -notmatch '\\Windows\\(system32|SysWOW64|Microsoft\.NET|servicing|ADWS)\\' ) { $sg = Sig $exe; W ("  {0,-30} {1,-8} {2,-8} {3}  [{4}]" -f $s.Name, $s.State, $s.StartMode, $s.PathName, $sg)
        # step 5: a service program outside Windows that is not validly signed, or one started from ProgramData (the line below flags the rest)
        if ($SusSvcRx -and $s.PathName -notmatch $SusSvcRx -and "$exe" -notmatch $KnownGoodPathRx -and "$exe" -notmatch $ScorerRx -and "$($s.Name) $exe" -notmatch 'CyberPatriot|CCSClient') {
            if ($sg -notmatch '^(Valid\||missing$)') { F "Service $($s.Name) program $(SigText ($sg -replace '\|.*$')): $($s.PathName) (outside the Windows folder)" '' $s.Name }
            elseif ($exe -match '(?i)^[a-z]:\\ProgramData\\' -and $exe -notmatch '(?i)\\Microsoft\\Windows Defender\\') { F "Service $($s.Name) starts from ProgramData: $($s.PathName) [$sg]" '' $s.Name } } }
    elseif ($exe -and (Test-Path -LiteralPath $exe)) { $st = SigStatus $exe; if ($st -ne 'Valid') { F "Service $($s.Name) binary $(SigText $st): $($s.PathName)" } }
    if ($s.PathName -and $s.PathName -notmatch '^\s*"' -and $s.PathName -match '^[A-Za-z]:\\[^"]*\s[^"]*\.exe') { F "Unquoted service path: $($s.Name) $($s.PathName)" }
    if ($s.PathName -match 'cmd(\.exe)?\s+/c|powershell|wscript|cscript|mshta|rundll32\s+\S+,|\\Temp\\|\\ProgramData\\[^\\]+\.(cmd|bat|ps1|exe)|\\Users\\') { F "Suspicious service $($s.Name): $($s.PathName)" }   # the same as $SusSvcRx
} catch { Failed "service $($s.Name) $($s.PathName)" $_ } }
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' | ForEach-Object { $dll = Reg "$($_.PSPath)\Parameters" ServiceDll; if ($dll -and $dll -notmatch '\\Windows\\(system32|SysWOW64)\\') { F "Service DLL outside System32: $($_.PSChildName) -> $dll" } }

Sec 'PERSISTENCE (STEP 8 what starts by itself: Run keys, tasks, startup, WMI, IFEO, accessibility, COM, time/print providers, netsh)' 8
$runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce'
$runKeys += Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object { "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"; "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\RunOnce"; "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" }
foreach ($k in $runKeys) { $p = Get-ItemProperty -LiteralPath $k; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { $e = ExePath $_.Value; $sg = try { Sig ([Environment]::ExpandEnvironmentVariables($e)) } catch { 'unreadable' }; W "  $($k -replace 'Registry::HKEY_USERS','HKU' -replace 'HKEY_LOCAL_MACHINE','HKLM') : $($_.Name) = $($_.Value) [$sg]"; if ($_.Name -notmatch '^(SecurityHealth|VMware User Process|vmware-tray|OneDrive|MicrosoftEdgeAutoLaunch.*)$') { FR "Autorun $($_.Name) = $($_.Value)" $_.Name "$($_.Value)" } } } }
# RunOnceEx: each string value of a numbered subkey runs at the next sign-in; (default) is the subkey's title. Empty on Windows.
foreach ($sk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx' | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -ErrorAction SilentlyContinue })) {
    $p = Get-ItemProperty -LiteralPath $sk.PSPath; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Name -ne '(default)' -and $_.Value -is [string] -and $_.Value.Trim('| ') } | ForEach-Object { W "  RunOnceEx\$($sk.PSChildName) : $($_.Name) = $($_.Value)"; FR "RunOnceEx entry $($sk.PSChildName)\$($_.Name) = $($_.Value) (runs at the next sign-in)" $_.Name "$($_.Value)" } }
}
W '  --- Other things that start with an account: logon script, Load/Run, shell, AutoRun, COM classes (accounts not signed in: from a temporary copy of their hive)'
$profs = @{}; Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | ForEach-Object { $profs[$_.PSChildName] = [Environment]::ExpandEnvironmentVariables("$(Reg $_.PSPath ProfileImagePath)") }
$loaded = @(Get-ChildItem Registry::HKEY_USERS | ForEach-Object PSChildName)
foreach ($s in $loaded | Where-Object { $_ -notmatch '_Classes$' -and $_ -ne 'S-1-5-18' }) {   # S-1-5-18 is .DEFAULT under another name
    $who = if ($s -eq '.DEFAULT') { 'the logon screen (.DEFAULT)' } else { SidName $s }
    try { Show-UserHooks "Registry::HKEY_USERS\$s" $who; if ("${s}_Classes" -in $loaded) { Show-UserCom "Registry::HKEY_USERS\${s}_Classes" $who } elseif ($s -eq '.DEFAULT') { Show-UserCom 'Registry::HKEY_USERS\.DEFAULT\Software\Classes' $who } } catch { Failed "the logon hooks of $who" $_ }
}
$hn = 0
foreach ($s in $profs.Keys | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' -and $_ -notin $loaded } | Sort-Object) {
    $who = SidName $s; $hn++; $dat = Join-Path $profs[$s] 'NTUSER.DAT'; $cls = Join-Path $profs[$s] 'AppData\Local\Microsoft\Windows\UsrClass.dat'
    try {
        if (Test-Path -LiteralPath $dat) { W "  $who is not signed in: $dat"; Use-HiveCopy $dat "User$hn" { param($r) Show-UserHooks $r $who -RunKeys } }
        if (Test-Path -LiteralPath $cls) { Use-HiveCopy $cls "Class$hn" { param($r) Show-UserCom $r $who } }
    } catch { Failed "the profile of $who ($($profs[$s]))" $_ }
}
foreach ($d in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", (Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' -Directory -Force | ForEach-Object FullName)) { Get-ChildItem $d -Force -File | Where-Object Name -ne 'desktop.ini' | ForEach-Object { FR "Startup item $($_.FullName)" $_.Name $_.FullName } }
W '  --- Scheduled tasks (all non-Microsoft, plus Microsoft-folder tasks running something odd)'
foreach ($t in Get-ScheduledTask) { try {
    $acts = @($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() + $(if ($_.ClassId) { " COM:$($_.ClassId)" }) }) -join ' | '
    $trig = @($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace 'MSFT_Task|Trigger' }) -join ','
    $nonMs = $t.TaskPath -notmatch '^\\Microsoft\\'
    # Windows' own tasks: rundll32 with a DLL of its own, cmd /c with a .cmd file in System32, Defender's MpCmdRun. Only these
    # words are taken out before the test: what follows them (a DLL or script elsewhere, an encoded command) still counts.
    $rest = $acts -replace '"?%(windir|SystemRoot)%\\system32\\rundll32(\.exe)?"?' -replace '%(windir|SystemRoot)%\\system32\\cmd(\.exe)?\s+(/d\s+)?/c\s+%(windir|SystemRoot)%\\system32\\[\w.-]+\.cmd\b' `
        -replace '(C:\\ProgramData\\Microsoft|C:\\Program Files|%ProgramFiles%)\\Windows Defender\\([\w.-]+\\)*MpCmdRun\.exe'
    $odd = $rest -match 'powershell|pwsh|(?<!\w)cmd(\.exe)?"?\s+(/\S+\s+)*/[ckr]|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|javascript:|\\Temp\\|\\Users\\|\\ProgramData\\|\\AppData\\|http|(^|[\\/\s"])nc\.exe|ncat|chisel|-enc|-e\s|frombase64'
    if (-not $nonMs -and -not $odd) {   # a program directly in the Windows folder, or anything outside Windows and Program Files
        foreach ($a in @($t.Actions | Where-Object { $_.Execute })) {
            $x = [Environment]::ExpandEnvironmentVariables("$($a.Execute)").Trim().Trim('"')
            if ((Test-OutsidePath $x) -or $x -match '^[A-Za-z]:\\Windows\\[^\\]+$' -or (Get-OutsidePaths $a.Arguments) -or (Test-OutsidePath $a.WorkingDirectory)) { $odd = $true; if ($a.WorkingDirectory) { $acts += " (in $($a.WorkingDirectory))" } }
        }
    }
    if ($nonMs -or $odd) {
        W "  $($t.TaskPath)$($t.TaskName) [$($t.State)] as $($t.Principal.UserId) $($t.Principal.RunLevel) trig $trig -> $acts"
        if ($nonMs -and $t.TaskName -notmatch '^(GoogleUpdateTaskMachine|MicrosoftEdgeUpdateTaskMachine|OneDrive|Firefox Default Browser Agent|npcapwatchdog|Adobe|CreateExplorerShellUnelevatedTask|User_Feed_Synchronization)') { FR "Task $($t.TaskPath)$($t.TaskName) -> $acts" $t.TaskName $acts }
        elseif ($odd -and -not $nonMs) { FR "Odd Microsoft-folder task $($t.TaskPath)$($t.TaskName) -> $acts" $t.TaskName $acts }
    }
} catch { Failed "task $($t.TaskPath)$($t.TaskName)" $_ } }
W '  --- WMI subscriptions'
foreach ($c in '__EventFilter', '__EventConsumer', '__FilterToConsumerBinding') { Get-CimInstance -Namespace root\subscription -ClassName $c | ForEach-Object { $n = "$($_.Name)$($_.Filter)"; W "  $c $n $($_.Query)$($_.CommandLineTemplate)$($_.ScriptText)"; if ("$($_.Name)" -notmatch '^SCM Event Log' -and $c -ne '__FilterToConsumerBinding' -and "$($_.Filter)" -notmatch 'SCM Event Log') { FR "WMI $c $($_.Name) $($_.CommandLineTemplate)$($_.ScriptText)$($_.Query)" "$($_.Name)" "$($_.CommandLineTemplate) $($_.ExecutablePath) $($_.ScriptFileName)" } } }
W '  --- IFEO / SilentProcessExit / accessibility binaries'
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object { $dbg = Reg $_.PSPath Debugger; $gf = Reg $_.PSPath GlobalFlag; $vd = Reg $_.PSPath VerifierDlls; if ($dbg) { FR "IFEO debugger $($_.PSChildName) -> $dbg" $null "$dbg" }; if ($gf -and ([int]$gf -band 0x200)) { F "IFEO GlobalFlag silent exit monitoring on $($_.PSChildName)" }; if ($gf -and ([int]$gf -band 0x100)) { F "IFEO GlobalFlag Application Verifier on for $($_.PSChildName) (0x100; it loads VerifierDlls)" }; if ($vd) { FR "IFEO VerifierDlls $($_.PSChildName) -> $vd" $null "$vd" } }
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug') { $d = Reg $k Debugger; if ($d -and "$d" -notmatch '(?i)(vsjitdebugger|drwtsn32|WerFault)\.exe') { F "AeDebug Debugger -> $d" } }
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments' | ForEach-Object { Get-ChildItem (Join-Path $_.PSPath 'Print Processors') | ForEach-Object { $d = Reg $_.PSPath Driver; if ($d -and "$d" -notmatch '(?i)^winprint\.dll$') { F "Print processor $($_.PSChildName) -> $d" } } }
foreach ($n in 'Debugger', 'ReflectDebugger') { $d = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs' $n; if ($d -and "$d" -notmatch '(?i)^none$') { F "Windows Error Reporting Hangs $n -> $d (runs when a program stops responding)" } }
$a = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot' AlternateShell; if ($a -and "$a".Trim() -notmatch '(?i)^cmd\.exe$') { F "SafeBoot AlternateShell -> $a (Windows: cmd.exe)" }
$adl = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters' AutodialDLL; $adlv = [Environment]::ExpandEnvironmentVariables("$adl".Trim().Trim('"'))
if ($adl -and $adlv -ne 'rasadhlp.dll' -and $adlv -ne "$env:windir\System32\rasadhlp.dll") { F "Winsock AutodialDLL -> $adl (loaded by every program that resolves a name; Windows: $env:windir\System32\rasadhlp.dll)" }
$np = "$(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order' ProviderOrder)"
foreach ($n in @($np -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^(RDPNP|LanmanWorkstation|webclient|P9NP|vmhgfs|hgfs|VBoxSF|PrlSF|Csc|CSCNP)$' })) { F "Network provider $n -> $(Reg "HKLM:\SYSTEM\CurrentControlSet\Services\$n\NetworkProvider" ProviderPath) (gets every sign-in password)" }
foreach ($sc in 'Machine', 'User') { foreach ($ini in 'scripts.ini', 'psscripts.ini') { $f = Join-Path $env:windir "System32\GroupPolicy\$sc\Scripts\$ini"
    if (Test-Path -LiteralPath $f) { foreach ($l in @(Get-Content -LiteralPath $f -Force -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*\d+CmdLine=\s*\S' })) { F "Local Group Policy $sc script ($ini): $("$l".Trim())" } } } }
$sys32 = "$env:windir\"
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs' -ErrorAction SilentlyContinue | ForEach-Object { $e = "$(Reg $_.PSPath StartExe)"; if (-not $e) { $e = "$(Reg $_.PSPath ATExe)" }
    $x = [Environment]::ExpandEnvironmentVariables($e); if ($x -match '[\\/]' -and -not $x.StartsWith($sys32, [StringComparison]::OrdinalIgnoreCase)) { F "Accessibility tool $($_.PSChildName) starts $e (outside the Windows folder)" } }
foreach ($f in @(Get-FilesUnder 'C:\Users\*\Documents', 'C:\Users\*\Desktop', 'C:\Users\*\Downloads' -Filter *.rdp -Depth 2)) {
    $a = @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match '^full address\s*:' }) | Select-Object -First 1; if ($a) { F "Saved RDP file $($f.FullName) -> $("$a".Trim())" } }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' | ForEach-Object { F "SilentProcessExit $($_.PSChildName) -> $(Reg $_.PSPath MonitorProcess)" }
foreach ($b in 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe') {
    $p = "$env:windir\System32\$b"; if (Test-Path $p) { $vi = (Get-Item $p).VersionInfo; $st = SigStatus $p; if ($st -ne 'Valid' -or $vi.OriginalFilename -notmatch "^($([regex]::Escape(($b -replace '\.exe$', '')))|$(@{ 'Magnify.exe' = 'ScreenMagnifier'; 'Narrator.exe' = 'SR' }[$b]))\.exe") { F "Accessibility binary $b replaced (orig '$($vi.OriginalFilename)', sig $st)" } }
}
W '  --- Compatibility telemetry commands (AppCompatFlags\TelemetryController: CompatTelRunner starts each Command as SYSTEM)'
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController')) { try {
    $c = "$(Reg $k.PSPath Command)".Trim(); if (-not $c) { continue }
    $odd = @(Get-TelemetryOdd $c); if ($odd) { FR "Telemetry controller $($k.PSChildName) runs $c ($($odd -join '; '))" $k.PSChildName $c }
} catch { Failed "telemetry controller $($k.PSChildName)" $_ } }
W '  --- More start-up places (report only): Explorer and sign-in COM hooks, KnownDLLs, Winsock catalogs, codecs, security providers, LSA extensions, Office start-up folders, machine PATH, file type commands'
Show-MoreAutostarts
W '  --- Providers and helpers'
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders' | ForEach-Object { $d = Reg $_.PSPath DllName; W "  TimeProvider $($_.PSChildName) -> $d"; if ($d -and $d -notmatch '^(%systemroot%|C:\\Windows)\\system32\\(w32time|vmictimeprovider)\.dll$') { F "Time provider $($_.PSChildName) -> $d" } }
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' | ForEach-Object { $d = Reg $_.PSPath Driver; W "  PrintMonitor $($_.PSChildName) -> $d"; if ($d -and $d -notmatch '^(localspl|tcpmon|usbmon|WSDMon|APMon|FXSMON|AppMon|VirtualMon|lprmon|msonpmon|pjlmon|winprint|fxsmon)\.dll$') { F "Print monitor $($_.PSChildName) -> $d" } }
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh').PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { if ($_.Value -notmatch '^(ifmon|rasmontr|authfwcfg|dhcpcmonitor|dot3cfg|fwcfg|hnetmon|netiohlp|nettrace|nshhttp|nshipsec|nshwfp|p2pnetsh|rpcnsh|WHHelper|wlancfg|wshelper|wwancfg|peerdistsh)\.dll$') { F "Netsh helper $($_.Name) -> $($_.Value)" } }
W "  portproxy: $((netsh interface portproxy show all) -join ' ')"; if ((netsh interface portproxy show all) -match '\d+\.\d+\.\d+\.\d+') { F 'netsh portproxy rules present' }
$hosts = Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -and $_ -notmatch '^\s*#' }; foreach ($h in $hosts) { F "hosts file entry: $h" }
foreach ($pp in "$PSHOME\profile.ps1", "$PSHOME\Microsoft.PowerShell_profile.ps1", "${env:windir}\SysWOW64\WindowsPowerShell\v1.0\profile.ps1") { if (Test-Path $pp) { F "PowerShell profile $pp" } }
Get-ChildItem 'C:\Users\*\Documents\WindowsPowerShell\*profile*.ps1' -Force | ForEach-Object { F "PowerShell profile $($_.FullName)" }
$pxy = Get-ItemProperty 'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Where-Object { $_.ProxyEnable -eq 1 -or $_.AutoConfigURL }; foreach ($x in $pxy) { F "Proxy for $($x.PSParentPath -replace '.*HKEY_USERS\\([^\\]+).*','$1'): $($x.ProxyServer) $($x.AutoConfigURL)" }
W "  winhttp proxy: $((netsh winhttp show proxy) -join ' ')"

# ------------------------------------------------------------------------------------------------
Sec 'NETWORK (STEP 9 ports and firewall: listeners, connections, shares, DNS server, SMB, features)' 9
$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_ }
$cmds = @{}; Get-CimInstance Win32_Process | ForEach-Object { $cmds[[int]$_.ProcessId] = $_ }
Get-NetTCPConnection -State Listen | Sort-Object LocalPort, LocalAddress, OwningProcess -Unique | ForEach-Object {
    $p = $procs[[int]$_.OwningProcess]; $cl = "$($cmds[[int]$_.OwningProcess].CommandLine)".Trim(); if ($cl.Length -gt 400) { $cl = $cl.Substring(0, 400) + ' ...' }
    W ("  LISTEN {0,-6} {1,-15} {2,-22} {3}{4}" -f $_.LocalPort, $_.LocalAddress, $p.ProcessName, $p.Path, $(if ($cl) { "  [$cl]" }))
    if ($p.ProcessName -match $ScriptHostRx) { F "Listener $($_.LocalPort) $($p.ProcessName) (a script host) runs: $cl" }
    elseif ($p.Path -and $p.Path -notmatch '\\Windows\\|VMware|CyberPatriot') { F "Listener $($_.LocalPort) $($p.ProcessName) $($p.Path)" }
}
Get-NetUDPEndpoint | Sort-Object LocalPort, LocalAddress, OwningProcess -Unique | Where-Object LocalPort -lt 49152 | ForEach-Object { $p = $procs[[int]$_.OwningProcess]; W ("  UDP    {0,-6} {1,-15} {2}" -f $_.LocalPort, $_.LocalAddress, $p.ProcessName) }
Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' } | ForEach-Object { $p = $procs[[int]$_.OwningProcess]; W "  ESTABLISHED $($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) $($p.ProcessName)" }
foreach ($s in Get-SmbShare) { $acc = (Get-SmbShareAccess $s.Name | ForEach-Object { "$($_.AccountName)=$($_.AccessRight)" }) -join '; '; W "  SHARE $($s.Name) -> $($s.Path) [$acc]"; if ($s.Name -notmatch '^(ADMIN\$|C\$|IPC\$|NETLOGON|SYSVOL|print\$|[A-Z]\$)$') { F "Non-default share $($s.Name) -> $($s.Path) [$acc]" }; if ($acc -match 'Everyone=Full|Everyone=Change' -and $s.Name -notmatch '^(NETLOGON|SYSVOL)$') { F "Share $($s.Name) gives Everyone write" } }
$smb = Get-SmbServerConfiguration
W "  SMB1 $($smb.EnableSMB1Protocol) SMB2 $($smb.EnableSMB2Protocol) sign-req $($smb.RequireSecuritySignature) encrypt $($smb.EncryptData) reject-unenc $($smb.RejectUnencryptedAccess) anon-restrict $($smb.RestrictNamedpipeAccessViaQuic)"
if ($smb.EnableSMB1Protocol) { F 'SMBv1 server enabled' }
if (-not $smb.RequireSecuritySignature) { F 'SMB server signing not required' }
if ($IsDC -or (Get-Command Get-DnsServerZone)) {
    foreach ($z in Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated }) { W "  DNS zone $($z.ZoneName) type $($z.ZoneType) DS $($z.IsDsIntegrated) transfers $($z.SecureSecondaries) notify $($z.Notify) updates $($z.DynamicUpdate) secondaries $($z.SecondaryServers)"; if ($z.ZoneType -eq 'Primary' -and $z.ZoneName -ne 'TrustAnchors' -and "$($z.SecureSecondaries)" -match 'TransferAnyServer|TransferToZoneNameServer') { F "DNS zone $($z.ZoneName) allows transfers ($($z.SecureSecondaries))" }; if ($z.ZoneType -eq 'Primary' -and "$($z.DynamicUpdate)" -eq 'NonsecureAndSecure') { F "DNS zone $($z.ZoneName) allows non-secure dynamic updates" } }
    $ds = Get-DnsServer
    W "  DNS recursion $($ds.ServerRecursion.Enable) cache-locking $($ds.ServerCache.LockingPercent) pollution-protect $($ds.ServerCache.EnablePollutionProtection) socket-pool $($ds.ServerSetting.SocketPoolSize) RRL $((Get-DnsServerResponseRateLimiting).Mode) GQBL $($ds.ServerGlobalQueryBlockList.Enable) [$($ds.ServerGlobalQueryBlockList.List -join ',')] forwarders $($ds.ServerForwarder.IPAddress) diag-log $($ds.ServerDiagnostics.EnableLoggingToFile)"
    if ($ds.ServerCache.LockingPercent -lt 100) { F "DNS cache locking $($ds.ServerCache.LockingPercent)% (want 100)" }
    if (-not $ds.ServerCache.EnablePollutionProtection) { F 'DNS cache pollution protection off' }
    if (-not $ds.ServerGlobalQueryBlockList.Enable) { F 'DNS global query block list off' }
    $plug = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' ServerLevelPluginDll; if ($plug) { F "DNS ServerLevelPluginDll = $plug (DnsAdmins attack)" }
    W "  DNS SocketPoolSize $($ds.ServerSetting.SocketPoolSize); EnableDnsSec $($ds.ServerSetting.EnableDnsSec)"
    foreach ($z in Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and -not $_.IsReverseLookupZone -and $_.ZoneName -notmatch '^_msdcs|TrustAnchors' }) { Get-DnsServerResourceRecord -ZoneName $z.ZoneName -RRType A | Where-Object { $_.HostName -match 'wpad|isatap|^\*$' } | ForEach-Object { F "DNS record $($_.HostName).$($z.ZoneName) -> $($_.RecordData.IPv4Address)" } }
}
W '  --- Windows features / roles installed'
if (Get-Command Get-WindowsFeature) { $wf = Get-WindowsFeature | Where-Object Installed; W "  $($wf.Name -join ', ')"; foreach ($n in 'Telnet-Client', 'Telnet-Server', 'TFTP-Client', 'FS-SMB1', 'PowerShell-V2', 'Web-Server', 'Web-Ftp-Server', 'SNMP-Service', 'Simple-TCPIP', 'Windows-Internal-Database', 'Fax', 'Print-Services', 'Print-Server', 'WDS', 'RemoteAccess', 'Routing', 'DirectAccess-VPN', 'NFS-Client', 'FS-NFS-Service', 'XPS-Viewer', 'Internet-Print-Client', 'Wireless-Networking', 'SMTP-Server', 'Web-WebDAV-Publishing', 'Containers', 'Hyper-V') { if ($wf.Name -contains $n) { F "Feature installed: $n" } }; if (-not ($wf.Name -contains 'Windows-Defender')) { F 'Windows-Defender feature not installed' } }
else { Get-WindowsOptionalFeature -Online | Where-Object State -eq Enabled | ForEach-Object { W "  $($_.FeatureName)"; if ($_.FeatureName -match 'Telnet|TFTP|SMB1|MicrosoftWindowsPowerShellV2|IIS-|SimpleTCP|SNMP|LegacyComponents|DirectPlay') { F "Optional feature on: $($_.FeatureName)" } } }

# ------------------------------------------------------------------------------------------------
Sec 'SOFTWARE AND PROCESSES (STEP 5 no package, no signature)' 5
$uk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = Get-ItemProperty $uk | Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } | Sort-Object DisplayName -Unique
foreach ($a in $apps) { W ("  {0,-55} {1,-20} {2,-30} {3}" -f $a.DisplayName, $a.DisplayVersion, $a.Publisher, $a.InstallDate) }
$badRe = 'wireshark|npcap|winpcap|nmap|zenmap|cain|john|hashcat|ophcrack|l0pht|metasploit|burp|netcat|ncat|putty|kitty|winscp|filezilla|tightvnc|realvnc|ultravnc|teamviewer|anydesk|ammyy|radmin|torrent|vuze|frostwire|limewire|shareaza|deluge|tor browser|ccleaner|advanced ip scanner|angry ip|mimikatz|psexec|sysinternals|process hacker|cheat engine|wifi|keylogger|spy|game|steam|epic|minecraft|itunes|spotify|vlc|media player|winamp|foobar|audacity|kodi|plex|discord|skype|zoom|dropbox|google drive|icloud|ngrok|chisel|nirsoft|rufus|virtualbox|vmware workstation|python|node\.js|git |java|adobe air|shockwave|flash|silverlight|quicktime|realplayer|winrar|peazip|bandizip|everything|notepad\+\+|7-zip|chrome|firefox|opera|brave|vivaldi|librewolf|waterfox|thunderbird|libreoffice|openoffice'
foreach ($a in $apps) { if ($a.DisplayName -match $badRe) { W "  ?? $($a.DisplayName) $($a.DisplayVersion)  (check against README: keep, update or remove)" } }
W '  --- Processes outside C:\Windows or unsigned'
foreach ($p in Get-Process) { try { $path = "$($p.Path)"; if (-not $path) { continue }; if ($path -notmatch '^C:\\Windows\\' -or (SigStatus $path) -ne 'Valid') { W ("  {0,-28} {1,-7} {2} [{3}]" -f $p.ProcessName, $p.Id, $path, (Sig $path)); if ($path -match '^C:\\Windows\\' -or $path -match '\\Users\\|\\ProgramData\\|\\Temp\\') { F "Process $($p.ProcessName) $path$(if ($path -match '^C:\\Windows\\') { " ($(SigText (SigStatus $path)))" })" } } } catch { Failed "process $($p.ProcessName) (pid $($p.Id))" $_ } }

W '  --- Libraries loaded by running programs from outside the Windows and Program Files folders (side by side)'
$mods = @(Receive-Side 'mods'); Look $mods.Count
foreach ($m in $mods) { W "  $($m.Path) in $($m.Process) [$($m.Sig)]" }
foreach ($l in @(Get-ModuleFindings $mods)) { F $l }
W '  --- Script hosts running (PowerShell, cmd, wscript, mshta, rundll32, python, java ...) and what they run; this audit left out'
$w32 = @{}; Get-CimInstance Win32_Process | ForEach-Object { $w32[[int]$_.ProcessId] = $_ }
$self = @($PID); $x = $w32[$PID]   # and the shells that started it
while ($x -and ($y = $w32[[int]$x.ParentProcessId]) -and [int]$y.ProcessId -notin $self -and $y.CreationDate -le $x.CreationDate -and ("$($y.Name)" -replace '\.exe$') -match $ScriptHostRx) { $self += [int]$y.ProcessId; $x = $y }
foreach ($x in $w32.Values | Sort-Object ProcessId) { try {
    if ([int]$x.ProcessId -in $self -or ("$($x.Name)" -replace '\.exe$') -notmatch $ScriptHostRx) { continue }
    $cl = "$($x.CommandLine)".Trim(); if ($cl.Length -gt 400) { $cl = $cl.Substring(0, 400) + ' ...' }
    W "  $($x.Name) $($x.ProcessId), started by $(if ($w32[[int]$x.ParentProcessId]) { $w32[[int]$x.ParentProcessId].Name } else { 'a program that has ended' }): $cl"
    $risk = Get-HostRisk $x.CommandLine; if ($risk -and $risk -notmatch '^runs C:\\(CyberPatriot|Bluefire)\\') { F "Script host $($x.Name) $risk : $cl" }
} catch { Failed "process $($x.Name) $($x.ProcessId)" $_ } }

# ------------------------------------------------------------------------------------------------
Sec 'FILES (STEP 5 no package, no signature: media, tools, scripts, password files, odd folders)' 5
W "  Non-standard folders on C:\ : $((Get-ChildItem C:\ -Directory -Force | Where-Object { $_.Name -notmatch '^(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|\$Recycle\.Bin|\$WinREAgent|System Volume Information|Recovery|Config\.Msi|Documents and Settings|PerfLogs|Boot|CyberPatriot|inetpub|cp-quarantine)$' }).FullName -join ', ')"
$media = '\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|opus|flv|webm|mpg|mpeg|3gp|aiff|ape|mid|midi|jpg|jpeg|png|gif|bmp|tif|tiff|heic|raw|psd)$'
$code = '\.(exe|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|scr|pif|msi|jar|py|dll|lnk|reg|sh)$'
$tools = 'nppspy|npplog|mimilib|memssp|(^|\\)nc\.exe|nc64|ncat|netcat|socat|mimikatz|kiwi|lazagne|pwdump|fgdump|procdump|psexec|wce\.exe|rubeus|kerbrute|sharphound|bloodhound|seatbelt|winpeas|powerup|powersploit|powercat|chisel|ngrok|plink|hydra|john|hashcat|cain|ophcrack|nmap|masscan|angry|advanced_ip|ipscan|responder|inveigh|impacket|secretsdump|crackmapexec|evil-winrm|keylog|backdoor|payload|meterpreter|beacon|cobalt|empire|shell\.|rev(erse)?shell|\.pot$|hashes|ntds\.dit|\.kirbi$|SAM\.(save|bak|hiv)|SYSTEM\.(save|bak|hiv)|lsass\.dmp|torrent|cheat|crack|keygen|serial|mailpv|mailpassview|webbrowserpassview|wbpv|netpass|pstpassword|bulletspassview|chromepass|passwordfox|iepv|pspv|wirelesskeyview|dialupass|vncpassview|routerpassview|mspass|operapassview|nirsoft'
$files = @(Receive-Side 'files')   # gathered side by side from the start
$files = $files | Sort-Object FullName -Unique
foreach ($f in $files) {
    $n = $f.Name
    try {   # a file that cannot be read (in use, access denied) is skipped, not counted as a failed section
        if ($n -match $media -and $f.FullName -notmatch '\\(AccountPictures|Account Pictures|Themes|Wallpaper|Sample|Assets|Icons|images|img|static|wwwroot|inetpub)\\' -and $f.Length -gt 20kb) { F "MEDIA $($f.FullName) ($([int]($f.Length/1kb)) KB)" }
        elseif ($n -match $tools) { F "TOOL/LOOT $($f.FullName)" }
        elseif ($f.Length -lt 5mb -and $f.Extension -match '^\.(txt|log|csv|out|hash|hashes|ntds|pot|dat)?$' -and (Get-Content -LiteralPath $f.FullName -TotalCount 50 -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(?:[\w.-]+\\)?[\w.$-]+:\d+:[0-9a-fA-F]{32}:[^:\s]*:::|^\s*\$krb5(tgs|asrep|pa)\$\d+\$' } | Select-Object -First 1)) { F "Password-hash dump (user:RID:LM:NT::: or Kerberos `$krb5tgs`$ / `$krb5asrep`$) $($f.FullName)" }
        elseif ($n -match $code -and $f.FullName -match '\\Users\\[^\\]+\\(Desktop|Downloads|Documents|Music|Videos|Pictures|Favorites|Links|Contacts|Saved Games|Searches)\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.|\\Temp\\|^C:\\(tmp|Temp)\\|\\ProgramData\\(tmp|temp)\\' -and $n -notmatch '^(desktop\.ini|.*\.url)$' -and $f.FullName -notmatch '\\(Microsoft Edge|Google Chrome|Firefox|VLC media player|CyberPatriot.*|Bluefire.*)\.lnk$') { F "Program/script in user or temp folder: $($f.FullName)" }
        elseif ($n -match 'pass|pwd|cred|secret|login|account|key|token|hash|dump|loot|valid|found|shadow|confidential|ssn|social|payroll|salary|credit|card|bank|customer|client|patient|employee|hr[-_ ]|\.kdbx$|\.ovpn$|id_rsa|\.pem$|\.ppk$|\.pfx$|\.p12$' -and $n -match '\.(txt|csv|xls|xlsx|doc|docx|rtf|json|xml|ini|conf|cfg|log|kdbx|ovpn|pem|ppk|pfx|p12|key|bak|db|sql|zip|7z|rar)$|^id_rsa') { F "Sensitive-looking file: $($f.FullName)" }
    } catch { }
}
W '  --- Recently changed files (14 days) outside Windows/Program Files/AppData'
$files | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) -and $_.FullName -notmatch '\\AppData\\|cp-linux-hardening|Full-Audit|cp-quarantine' } | Sort-Object LastWriteTime -Descending | Select-Object -First 120 | ForEach-Object { W ("  {0:yyyy-MM-dd HH:mm}  {1}" -f $_.LastWriteTime, $_.FullName) }
W '  --- Tool / unknown program folders in Program Files'
Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' -Directory -Force | ForEach-Object { W "  $($_.FullName)"; if ($_.Name -match $badRe -and $_.Name -notmatch 'Common Files|Windows|Microsoft|Internet Explorer|Reference|MSBuild|ModifiableWindowsApps|VMware|Google|Mozilla|Notepad\+\+|7-Zip|WinMerge|Wireshark|Npcap|CyberPatriot') { F "Program folder $($_.FullName)" } }
# One top folder at a time: a folder that cannot be read (a protected folder or junction under -Force throws a terminating
# 'Access is denied' in Windows PowerShell 5.1, which -ErrorAction does not hold back) is skipped instead of ending the sweep.
$exeTop = foreach ($r in 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData') { if (Test-Path -LiteralPath $r) { try { Get-ChildItem -LiteralPath $r -Force -ErrorAction Stop } catch { } } }
$exeFound = foreach ($t in $exeTop) {
    try {
        if ($t.PSIsContainer) { Get-ChildItem -LiteralPath $t.FullName -Recurse -File -Force -Filter *.exe -ErrorAction SilentlyContinue }
        elseif ($t.Extension -eq '.exe') { $t }
    } catch { }
}
$exeFound | Where-Object { $_.Name -match $tools -and $_.FullName -notmatch 'Wireshark|Npcap|nmap' } | ForEach-Object { F "Tool exe $($_.FullName)" }
W '  --- Executables in System32 / Windows root not signed'
Get-ChildItem "$env:windir\*.exe", "$env:windir\System32\*.exe", "$env:windir\SysWOW64\*.exe", "$env:windir\ADWS\*.exe", "$env:windir\System32\*.dll" -File -Force | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-120) } | ForEach-Object { $s = try { Get-AuthenticodeSignature -LiteralPath $_.FullName -ErrorAction Stop } catch { $null }; if ($s -and $s.Status -ne 'Valid') { F "Unsigned recent binary $($_.FullName) ($($_.LastWriteTime))" } }

# ------------------------------------------------------------------------------------------------
Sec 'WEB AND FTP SERVER (STEP 6 what each program really uses: IIS sites, application pools, FTP logon, files in the site folders)' 6
# IIS keeps every site, pool and FTP setting in applicationHost.config. Returns lines (Flag, Text) and one line per site folder (Root).
function Get-IisSettings([string]$File) {
    $x = New-Object Xml; $x.XmlResolver = $null; $x.Load($File)
    $say = { param($flag, $text) [pscustomobject]@{ Flag = $flag; Text = $text; Root = $null } }
    $at = { param($node, $path, $name) $n = if ($node) { $node.SelectSingleNode($path) }; if ($n) { $n.GetAttribute($name) } }   # '' or nothing: not set
    $h = $x.SelectSingleNode('/configuration/system.applicationHost'); if (-not $h) { return }
    $defId = & $at $h 'applicationPools/applicationPoolDefaults/processModel' 'identityType'
    foreach ($p in $h.SelectNodes('applicationPools/add')) {
        $id = & $at $p 'processModel' 'identityType'; if (-not $id) { $id = if ($defId) { $defId } else { 'ApplicationPoolIdentity' } }; $u = & $at $p 'processModel' 'userName'
        & $say ($id -eq 'LocalSystem' -or ($id -eq 'SpecificUser' -and $u -match '(^|\\)administrator$')) "application pool '$($p.GetAttribute('name'))' runs as $id $u"
    }
    $dirDef = & $at $x '/configuration/system.webServer/directoryBrowse' 'enabled'; if ($dirDef -eq 'true') { & $say $true 'directory browsing is on for every site (server level)' }
    foreach ($l in $x.SelectNodes('/configuration/location')) { if ((& $at $l 'system.webServer/directoryBrowse' 'enabled') -eq 'true') { & $say $true "directory browsing is on for $($l.GetAttribute('path'))" } }
    $ftp = 'ftpServer/security/authentication/anonymousAuthentication'; $ssl = 'ftpServer/security/ssl'; $def = $h.SelectSingleNode('sites/siteDefaults')
    foreach ($s in $h.SelectNodes('sites/site')) {
        $n = $s.GetAttribute('name'); $b = @($s.SelectNodes('bindings/binding') | ForEach-Object { "$($_.GetAttribute('protocol')) $($_.GetAttribute('bindingInformation'))" })
        foreach ($v in $s.SelectNodes('application/virtualDirectory')) {
            $r = [Environment]::ExpandEnvironmentVariables($v.GetAttribute('physicalPath'))
            [pscustomobject]@{ Flag = $false; Text = "site '$n' $($v.ParentNode.GetAttribute('path'))$(if ($v.GetAttribute('path') -ne '/') { $v.GetAttribute('path') }) [$($b -join ', ')] pool '$($v.ParentNode.GetAttribute('applicationPool'))' -> $r"; Root = $r }
        }
        if (-not ($b -match '^ftp ')) { continue }
        $an = & $at $s $ftp 'enabled'; if (-not $an) { $an = & $at $def $ftp 'enabled' }
        # authorization rules of the site itself, else those of the server
        $rules = @($x.SelectNodes('/configuration/location') | Where-Object { $_.GetAttribute('path') -eq $n } | ForEach-Object { $_.SelectNodes('system.ftpServer/security/authorization/add') })
        if (-not $rules) { $rules = @($x.SelectNodes('/configuration/system.ftpServer/security/authorization/add')) }
        $open = @($rules | Where-Object { $_ -and $_.GetAttribute('accessType') -ne 'Deny' -and $_.GetAttribute('users') -match '(^|,)\s*(\*|\?|anonymous)\s*(,|$)' })
        $txt = @($rules | Where-Object { $_ } | ForEach-Object { "$($_.GetAttribute('accessType')) users='$($_.GetAttribute('users'))' roles='$($_.GetAttribute('roles'))' $($_.GetAttribute('permissions'))" }) -join '; '
        & $say ($an -eq 'true') "FTP site '$n': anonymous logon $(if ($an -eq 'true') { "ON$(if ($open | Where-Object { $_.GetAttribute('permissions') -match 'Write' }) { ' and allowed to write' })" } else { 'off' }); rules: $txt"
        $c = & $at $s $ssl 'controlChannelPolicy'; if (-not $c) { $c = & $at $def $ssl 'controlChannelPolicy' }
        if ($c -eq 'SslAllow') { & $say $true "FTP site '$n' takes passwords without encryption (controlChannelPolicy SslAllow)" }
    }
}
# Why a file in a site folder is worth a flag. Sites are made of scripts, so a page counts only for what it does or where it lies.
# Large PHP applications (WordPress, MediaWiki, Roundcube ...) read requests and start programs somewhere in the same file: there
# the two must meet in one statement, or the file must be as small, or know as many ways to start a program, as a web shell.
function Get-WebFileRisk([string]$Path, [string]$Text) {
    if ($Path -match '\.(exe|bat|cmd|ps1|vbs|scr|hta)$' -and $Path -notmatch '\\(bin|node_modules|packages|vendor)\\') { return 'a program or script file in a web or FTP folder' }
    if ($Path -notmatch '\.(asp|aspx|ashx|asmx|php\d?|phtml|jspx?|cfm)$') { return }
    $sent = 'a page that runs commands or code it is sent'
    if ($Path -match '\.(php\d?|phtml)$') {
        $in = '\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b'; $run = '(?<![\w>:$])(shell_exec|passthru|proc_open|popen|system|exec|assert|eval)\s*\('
        if ($Text -match "$run[^;]{0,200}\`$_(GET|POST|REQUEST|COOKIE|FILES)\b") { return $sent }
        if ($Text -match $in -and $Text -match $run) {
            $ways = @([regex]::Matches($Text, $run, 'IgnoreCase') | ForEach-Object { $_.Groups[1].Value.ToLower() } | Sort-Object -Unique).Count
            if ($Text.Length -lt 4kb -or $ways -ge 5) { return $sent }
        }
    } elseif ($Text -match '\bRequest\b|getParameter' -and $Text -match 'cmd\.exe|/bin/sh|Process\.Start|ProcessStartInfo|WScript\.Shell|Shell\.Application|getRuntime\(\)|ProcessBuilder|(?<![\w.])(eval|execute(global)?)\s*\(?\s*request') { return $sent }   # in ASP.NET, Eval("Name") only shows a field
    if ($Text -match '(?i)eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)') { return 'a page that runs hidden code' }
    # "upload" below a program's own code folder holds its classes, not what visitors sent
    if ($Path -match '\\(uploads?|incoming)\\' -and $Path -notmatch '\\(includes?|src|lib|library|classes|vendor|modules)\\(.*\\)?upload\\' -and "$Text".Trim().Length -gt 60) { 'a page in an uploads folder' }
}
$iisCfg = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (Test-Path -LiteralPath $iisCfg) {
    $iis = @(try { Get-IisSettings $iisCfg } catch { Failed "the IIS settings ($iisCfg)" $_ })
    foreach ($i in $iis) { if ($i.Flag) { F "IIS: $($i.Text)" } else { W "  $($i.Text)" } }
    $webN = 0
    foreach ($r in @($iis | ForEach-Object Root | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)) {
        if ($r -match '^[A-Za-z]:$') { F "IIS: a site serves the whole drive $r\"; continue }
        if (-not (Test-Path -LiteralPath $r)) { W "  site folder $r is not there"; continue }
        foreach ($f in Get-ChildItem -LiteralPath $r -Recurse -File -Force) { try {
            if ($f.Name -eq 'web.config') { if ((Get-Content -LiteralPath $f.FullName -Raw) -match '<directoryBrowse[^>]*enabled\s*=\s*"true"') { F "IIS: directory browsing is on in $($f.FullName)" }; continue }
            if ($f.Extension -notmatch '^\.(asp|aspx|ashx|asmx|php\d?|phtml|jspx?|cfm|exe|bat|cmd|ps1|vbs|scr|hta)$') { continue }
            $risk = Get-WebFileRisk $f.FullName $(if ($f.Length -lt 2mb) { Get-Content -LiteralPath $f.FullName -Raw })
            if ($risk) { F "Web file $($f.FullName) : $risk" } else { $webN++; if ($webN -le 200) { W "  web page $($f.FullName) ($($f.Length) b, $($f.LastWriteTime))" } }
        } catch { Failed "web file $($f.FullName)" $_ } }
    }
    if ($webN -gt 200) { W "  ... and $($webN - 200) more pages" }
} else { W '  IIS is not installed' }
W '  --- IIS per folder: handlers, response headers, request limits, logon, error pages (applicationHost.config and every web.config)'
$webCfgs = @(if (Test-Path -LiteralPath $iisCfg) { $iisCfg; foreach ($r in @($iis | ForEach-Object Root | Where-Object { $_ -and $_ -notmatch '^[A-Za-z]:\\?$' } | Sort-Object -Unique)) { Get-ChildItem -LiteralPath $r -Recurse -File -Force -Filter web.config | ForEach-Object FullName } })
foreach ($c in @($webCfgs | Sort-Object -Unique)) { try {
    Look; foreach ($l in @(Get-IisFolderFindings (Get-Content -LiteralPath $c -Raw) $c)) { if ($l -match 'listed only') { W "  $l" } else { F $l "a clean IIS: $(if ($c -eq $iisCfg) { 'applicationHost.config of a new install' } else { 'a new site has no web.config, or only the lines the program''s manual gives' })" } }
} catch { Failed "the IIS settings in $c" $_ } }
if (Test-Path -LiteralPath $iisCfg) { try { foreach ($l in @(Get-IisFtpFindings (Get-Content -LiteralPath $iisCfg -Raw))) { F $l 'IIS FTP of a new install: SslRequire, writes only for named users' } } catch { Failed 'the IIS FTP settings' $_ } }
W '  --- IIS web.config files and the settings files they read: what each holds (logon, session, cookies, machineKey, pages, headers, appSettings, connection strings, verbs, file types)'
$webSeen = @{}
$webQueue = New-Object System.Collections.Generic.Queue[string]; foreach ($c in @($webCfgs | Sort-Object -Unique)) { $webQueue.Enqueue($c) }
foreach ($c in @($webCfgs | Where-Object { $_ -ne $iisCfg } | Sort-Object -Unique)) {   # a settings file next to a web.config (appSettings.config, connectionStrings.config ...)
    foreach ($s in @(Get-ChildItem -LiteralPath (Split-Path $c) -File -Force -Filter *.config -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'web.config' -and $_.Length -lt 1mb })) { $webQueue.Enqueue($s.FullName) } }
while ($webQueue.Count) { $c = $webQueue.Dequeue(); if ($webSeen.ContainsKey($c.ToLower())) { continue }; $webSeen[$c.ToLower()] = $true
    try {
        if (-not (Test-Path -LiteralPath $c)) { W "  $c is named by a web.config but is not there"; continue }
        Look; $t = Get-Content -LiteralPath $c -Raw; W "  == $c"
        $wl = @(try { Get-WebConfigLines $t $c } catch { W "    (not XML: $("$($_.Exception.Message)".Trim()))" })
        foreach ($l in $wl) {
            if ($l.Flag) { F $l.Text 'a new site: the web.config the program''s manual gives (forms protection All, cookies in a cookie, no passwords in the file, TRACE blocked)' } else { W "    $($l.Text)" }
            if ($l.Ref) { $r = [Environment]::ExpandEnvironmentVariables($l.Ref); if (-not [IO.Path]::IsPathRooted($r)) { $r = Join-Path (Split-Path $c) $r }; $webQueue.Enqueue([IO.Path]::GetFullPath($r)) }
        }
        if ($c -eq $iisCfg) { continue }   # applicationHost.config is listed by the sections above
        $set = @(Get-SettingLines $c $t | ForEach-Object { $_ | Add-Member -NotePropertyName File -NotePropertyValue $c -PassThru -Force })
        W "    every setting ($($set.Count)):"
        foreach ($s in @($set | Select-Object -First 150)) { $rs = @(if ($ReadmeLines) { Find-ReadmeSentences $s.Key $s.Value $ReadmeLines | Select-Object -First 2 })
            $v = if ($s.Key -match $WebSecretRx -and $s.Key -notmatch '(?i)passwordFormat|credentials\.') { '(hidden)' } else { Shorten (Hide-Secret $s.Value) 160 }
            W "      $($s.Key) = $v$(if ($rs) { "   <- README: $(@($rs | ForEach-Object { Shorten $_ 140 }) -join ' / ')" })" }
        if ($set.Count -gt 150) { W "      ... and $($set.Count - 150) more" }
        foreach ($m in @(if ($ReadmeLines) { Get-ReadmeNumberMisses $set $ReadmeLines })) { F "README number differs: $($m.Key) = $($m.Value) in $($m.File)" "the README: `"$(Shorten $m.Sentence 200)`"" }
    } catch { Failed "the settings in $c" $_ }
}
W '  --- FileZilla Server logins: on or off, description, session limit, IP filter, mount points and their rights'
$fzDirs = @("$env:ProgramData\filezilla-server", "$env:ProgramFiles\FileZilla Server", "${env:ProgramFiles(x86)}\FileZilla Server") + @(foreach ($s in $AllSvcs) { if ("$($s.Name) $($s.PathName)" -match '(?i)filezilla' -and "$($s.PathName)" -match '^\s*"?([A-Za-z]:\\[^"]+?\.exe)') { Split-Path $Matches[1] } })
$fzFiles = @(foreach ($d in @($fzDirs | Where-Object { $_ } | Sort-Object -Unique)) { foreach ($n in 'users.xml', 'FileZilla Server.xml') { $p = Join-Path $d $n; if (Test-Path -LiteralPath $p) { $p } } })
if (-not $fzFiles) { W '  no FileZilla Server login file (users.xml, FileZilla Server.xml)' }
foreach ($p in $fzFiles) { try {
    Look; foreach ($l in @(Get-FzLoginLines (Get-Content -LiteralPath $p -Raw) $p)) {
        if ($l.Flag) { F $l.Text "the README's user lists and FTP folders; a new FileZilla Server has no logins" }
        else { $nm = if ($l.Text -match "^FileZilla \w+ '([^']+)'") { $Matches[1] }
            $rs = @(if ($nm -and $nm -notmatch '^<' -and $ReadmeLines) { $ReadmeLines | Where-Object { $_ -match "(?i)(?<![\w])$([regex]::Escape($nm))(?![\w])" } | Select-Object -First 2 })
            W "  $($l.Text)$(if ($rs) { "   <- README: $(@($rs | ForEach-Object { Shorten $_ 140 }) -join ' / ')" })" } }
} catch { Failed "the FileZilla Server logins in $p" $_ } }
W '  --- FileZilla Server settings (its logins are listed above and checked against the README in EXTRA CHECKS)'
foreach ($f in @(Get-ConfigFiles @("$env:ProgramData\filezilla-server", "$env:ProgramFiles\FileZilla Server", "${env:ProgramFiles(x86)}\FileZilla Server") 20 | Where-Object { $_.Name -ne 'users.xml' })) { try {
    Look; W "  $($f.FullName)"; foreach ($s in @(Get-SettingLines $f.FullName (Get-Content -LiteralPath $f.FullName -Raw) | Where-Object { $_.Key -notmatch '(?i)pass|hash|salt|key$' } | Select-Object -First 120)) { W "    $($s.Key) = $(Shorten $s.Value 160)" }
} catch { Failed "FileZilla Server settings $($f.FullName)" $_ } }
W '  --- http.sys (the web server under IIS and WinRM)'
$hs = RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'; Look
if ($hs) { W "  $(@($hs.Keys | Sort-Object | ForEach-Object { "$_ = $($hs[$_])" }) -join '; ')" }
foreach ($l in @(Get-HttpSysFindings $hs)) { F $l 'a clean Windows: HTTP\Parameters holds none of these values' }
W '  --- Domain controller: DNS server, KDC, replication'
if ($IsDC) {
    $dcv = @{ Dns = (RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'); Kdc = (RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'); Ntds = (RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters')
        Pol = (RegValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters') }
    foreach ($k in 'Dns', 'Kdc', 'Ntds', 'Pol') { Look; if ($dcv[$k]) { W "  $k : $(@($dcv[$k].Keys | Sort-Object | Where-Object { $_ -notmatch '(?i)path|file|dsa|database|guid' } | ForEach-Object { "$_ = $(Shorten "$($dcv[$k][$_])" 60)" }) -join '; ')" } }
    foreach ($l in @(Get-DcValueFindings $dcv.Dns $dcv.Kdc $dcv.Ntds $dcv.Pol)) { F $l 'a new domain controller: these values are not set' }
} else { W '  not a domain controller' }
W '  --- Backups: robocopy jobs and task actions, Windows Server Backup'
$bk = @(@(foreach ($f in @(@($files | Where-Object { $_.Extension -eq '.rcj' }) + @(Get-ChildItem 'C:\*.rcj', 'C:\*\*.rcj' -File -Force))) { [pscustomobject]@{ Where = "job file $($f.FullName)"; Text = (Get-Content -LiteralPath $f.FullName -Raw) } }) +
    @(foreach ($t in $AllTasks) { $a = @($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '; if ($a -match '(?i)robocopy|xcopy|copy-item|wbadmin|\\\\') { [pscustomobject]@{ Where = "task $($t.TaskPath)$($t.TaskName) ($(Shorten $a 160))"; Text = $a } } }))
if (Get-Command Get-WBPolicy -ErrorAction SilentlyContinue) { $wb = Get-WBPolicy; if ($wb) { $tg = @(Get-WBBackupTarget -Policy $wb | ForEach-Object { "$($_.Label) $($_.Path) $($_.NetworkPath)" }) -join ' | '; W "  Windows Server Backup: $(Get-WBSchedule -Policy $wb) to $tg"; $bk += [pscustomobject]@{ Where = 'Windows Server Backup'; Text = $tg } } }
foreach ($b in $bk) { Look; W "  $($b.Where)" }
foreach ($l in @(Get-BackupFindings $bk $Readme $OwnNames)) { F $l 'the README: the hosts it names for backups; a clean system has no backup to another host' }
W '  --- Programs the README needs: their settings, with the README sentences that hold the same word or number'
if (-not $Readme.Trim()) { NotRun 'the settings of the programs the README needs: no README' -Part }
else {
    $progs = @(@(foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') { Get-ItemProperty $k | Where-Object { $_.DisplayName -and -not $_.SystemComponent } | ForEach-Object { [pscustomobject]@{ Name = $_.DisplayName; Dir = "$($_.InstallLocation)".Trim('"') } } }) +
        @(foreach ($b in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($b) { Get-ChildItem -LiteralPath $b -Directory -Force | Where-Object { $_.Name -notmatch '^(Common Files|Windows .*|Microsoft.*|Internet Explorer|ModifiableWindowsApps|WindowsApps|Reference Assemblies|MSBuild|dotnet|Uninstall Information)$' } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Dir = $_.FullName } } } }))
    $need = @(Get-RequiredPrograms $progs (Get-ReadmeLists $ReadmeLines).Keep)
    if (-not $need) { W '  no installed program that a README sentence needs' }
    foreach ($p in $need) {
        W "  == $($p.Name) (README: $(Shorten $p.Sentence 160))"
        $cf = @(Get-ConfigFiles $p.Dirs); if (-not $cf) { W "    no config files in $($p.Dirs -join ', ')" }
        foreach ($f in $cf) { try {
            Look; $set = @(Get-SettingLines $f.FullName (Get-Content -LiteralPath $f.FullName -Raw) | ForEach-Object { $_ | Add-Member -NotePropertyName File -NotePropertyValue $f.FullName -PassThru })
            W "    $($f.FullName) ($($set.Count) setting(s))"
            foreach ($s in @($set | Select-Object -First 150)) { $rs = @(Find-ReadmeSentences $s.Key $s.Value $ReadmeLines | Select-Object -First 2)
                $v = if ($s.Key -match '(?i)pass(word|wd)?|secret|hash|salt|token|apikey') { '(hidden)' } else { Shorten $s.Value 120 }
                W "      $($s.Key) = $v$(if ($rs) { "   <- README: $(@($rs | ForEach-Object { Shorten $_ 140 }) -join ' / ')" })" }
            if ($set.Count -gt 150) { W "      ... and $($set.Count - 150) more" }
            foreach ($m in @(Get-ReadmeNumberMisses $set $ReadmeLines)) { F "README number differs: $($p.Name) $($m.Key) = $($m.Value) in $($m.File)" "the README: `"$(Shorten $m.Sentence 200)`"" "$($p.Name)" }
        } catch { Failed "the settings in $($f.FullName)" $_ } }
    }
}


# ------------------------------------------------------------------------------------------------
Sec 'BROWSERS, CERTIFICATES, EVENT LOGS, UPDATES, MISC (STEP 7 against README and manual)' 7
foreach ($k in 'HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge') { $p = Get-ItemProperty $k; if ($p) { W "  $k : $(($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ')" } }
$cp = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome'; if ($cp) { if ($cp.SafeBrowsingProtectionLevel -eq 0 -or $cp.SafeBrowsingEnabled -eq 0) { F 'Chrome Safe Browsing off by policy' }; if ($cp.PasswordManagerEnabled -eq 1) { W '  Chrome password manager on (policy)' } }
Get-ChildItem 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist' | ForEach-Object { $_.Property | ForEach-Object { } ; F "Forced browser extensions in $($_.Name)" }
Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js' -Force | ForEach-Object { $c = Get-Content $_.FullName -Raw; if ($c -match 'browser\.safebrowsing\.(malware|phishing)\.enabled", false') { F "Firefox safe browsing off in $($_.FullName)" }; if ($c -match 'dom\.disable_open_during_load", false') { F "Firefox pop-up blocker off in $($_.FullName)" }; if ($c -match 'network\.proxy\.type", 1') { F "Firefox manual proxy in $($_.FullName)" } }
foreach ($st in 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\AuthRoot', 'Cert:\LocalMachine\TrustedPublisher', 'Cert:\LocalMachine\TrustedPeople') { Get-ChildItem $st | Where-Object { $_.Issuer -eq $_.Subject -and $_.NotBefore -gt (Get-Date).AddYears(-3) -and $_.Subject -notmatch 'Microsoft|DigiCert|GlobalSign|Sectigo|USERTrust|Entrust|ISRG|Go Daddy|Starfield|Amazon|Baltimore|VeriSign|thawte|QuoVadis|Certum|Comodo|AAA Certificate|IdenTrust|SSL\.com|Actalis|Buypass|HARICA|T-TeleSec|D-TRUST|SwissSign|Google Trust|GTS Root|Apple|Autoridad|Hongkong|TWCA|SECOM|Atos|Telia|emSign|Microsec|NAVER|Trustwave|Certigna|e-Szigno|AC RAIZ' } | ForEach-Object { W "  cert $st $($_.Thumbprint) $($_.Subject) from $($_.NotBefore)$(if ($_.Subject -match 'CCS Scoring') { '  (scoring engine - KEEP)' })"; if ($_.Subject -notmatch 'CCS Scoring|CyberPatriot|VMware') { F "Recent self-signed cert in $st : $($_.Subject) $($_.Thumbprint)" } } }
foreach ($l in 'Application', 'Security', 'System', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Directory Service', 'DNS Server') { $e = Get-WinEvent -ListLog $l; if ($e) { W "  log $l max $([int]($e.MaximumSizeInBytes/1kb)) KB mode $($e.LogMode) enabled $($e.IsEnabled) records $($e.RecordCount)"; if (-not $e.IsEnabled) { F "Event log $l disabled" }; if ($l -eq 'Security' -and $e.MaximumSizeInBytes -lt 192mb) { F "Security log only $([int]($e.MaximumSizeInBytes/1kb)) KB" } } }
$cleared = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 } -MaxEvents 3; foreach ($c in $cleared) { W "  Security log cleared $($c.TimeCreated)" }
W "  Last hotfixes: $((Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 | ForEach-Object { "$($_.HotFixID) $($_.InstalledOn)" }) -join '; ')"
W "  Windows Update service $((Get-Service wuauserv).Status)/$((Get-Service wuauserv).StartType); UsoSvc $((Get-Service UsoSvc).Status)/$((Get-Service UsoSvc).StartType)"
if ((Get-Service wuauserv).StartType -eq 'Disabled') { F 'Windows Update service disabled' }
W "  Time zone $((Get-TimeZone).Id); time $(Get-Date)"
W "  Screen saver policies: $((Get-ItemProperty 'Registry::HKEY_USERS\*\Software\Policies\Microsoft\Windows\Control Panel\Desktop' | ForEach-Object { "$($_.ScreenSaveActive)/$($_.ScreenSaverIsSecure)/$($_.ScreenSaveTimeOut)" }) -join ' ')"
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { $bit = Get-BitLockerVolume -MountPoint C:; if ($bit) { W "  BitLocker C: $($bit.ProtectionStatus)" } } else { W '  BitLocker: not available on this edition' }
W "  PowerShell v2 engine: $((Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root).State)"
W "  WinRM listeners: $((winrm enumerate winrm/config/listener 2>$null | Select-String 'Transport|Port|Enabled') -join ' ')"
W "  Credential Manager: $((cmdkey /list 2>$null | Select-String 'Target') -join '; ')"
if ((cmdkey /list 2>$null | Select-String 'Target:')) { F 'Saved credentials in Credential Manager (cmdkey /list)' }
$rdPol = Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' fDenyTSConnections   # the policy wins over the local value
W "  Remote Desktop: $(if ($(if ($null -ne $rdPol) { $rdPol } else { Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections }) -eq 0) { 'ON' } else { 'off' })$(if ($null -ne $rdPol) { ' (set by policy)' })"
Show-Group ((SidName 'S-1-5-32-555') -replace '^.*\\', '') 'RDP users: '
W "  Shadow copies: $((vssadmin list shadows 2>$null | Select-String 'Shadow Copy ID').Count)"
W "  Secure boot: $(try { Confirm-SecureBootUEFI } catch { 'n/a' })"

# ------------------------------------------------------------------------------------------------
Sec 'START PLACES AND WHAT THEY CALL (STEP 8 what starts by itself: shell extensions, IE and Office add-ins, WMI providers, App Paths, COM classes, task scripts followed, old .job files, SYSVOL policies)' 8
W '  --- Shell extensions, Explorer and IE add-ons, WMI providers and MOFs, App Paths, Office add-ins, users'' file type commands and PATH'
$spi = @(try { Get-StartPlaceItems } catch { Failed 'the start places' $_ }); Look $spi.Count
foreach ($x in @(Get-StartPlaceFindings $spi)) { FR $x.Text $x.Name $x.Path }
foreach ($t in @(Get-Item 'C:\Users\*\AppData\Roaming\Microsoft\Templates\Normal.dotm' -Force)) { Look; try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem; $z = [IO.Compression.ZipFile]::OpenRead($t.FullName)
    try { if (@($z.Entries | Where-Object { $_.FullName -eq 'word/vbaProject.bin' }).Count) { F "Word's Normal.dotm holds macros: $($t.FullName) (they run in every document that user opens)" 'a new Normal.dotm holds no vbaProject.bin' } } finally { $z.Dispose() }
} catch { Failed "the Word template $($t.FullName)" $_ } }
W '  --- Machine COM classes whose server lies outside the Windows and Program Files folders (side by side)'
$com = @(Receive-Side 'com'); Look $com.Count; foreach ($c in $com) { W "  $($c.Clsid) $($c.Name) $($c.Kind) $($c.View): $($c.Path)" }
foreach ($l in @(Get-ComFindings $com)) { F $l 'a clean Windows: COM servers lie in the Windows and Program Files folders and are signed' }
W '  --- What scheduled tasks call, one level down (hidden commands decoded, scripts read)'
foreach ($t in $AllTasks) { foreach ($a in @($t.Actions | Where-Object { $_.Execute })) { try {
    Look; foreach ($x in @(Get-CommandFollow "task $($t.TaskPath)$($t.TaskName)" "$($a.Execute) $($a.Arguments)" @("$($a.WorkingDirectory)".Trim('"')))) { if ($x.Flag) { F $x.Text 'a clean system: no task hides its command, and the scripts tasks run call only Windows'' programs' "$($t.TaskName)" } else { W "  $($x.Text)" } }
} catch { Failed "what task $($t.TaskName) calls" $_ } } }
foreach ($j in @(Get-ChildItem -LiteralPath "$env:windir\Tasks" -Filter *.job -File -Force)) { Look; F "Old-style task file $($j.FullName) ($($j.Length) b, $($j.LastWriteTime)): schtasks /query /v and the file itself" 'Windows itself makes no .job files' $j.BaseName }
W '  --- Domain policies in SYSVOL (from a member: every policy file of the domain)'
if ($IsDC) { W '  domain controller: the policies are shown under ACCOUNTS (GROUP POLICY), Registry.pol under MORE PERSISTENCE' }
elseif (-not $SysvolPolicies) { W '  not in a domain, or SYSVOL cannot be reached' }
else { try { Show-SysvolPolicies $SysvolPolicies @() (Join-Path (Split-Path $SysvolPolicies) 'scripts')
    foreach ($c in @(Get-ChildItem -LiteralPath $SysvolPolicies -Recurse -Filter *.xml -File -Force | Select-String -Pattern 'cpassword="[^"]+')) { F "GPP password (cpassword) in $($c.Path)" }
} catch { Failed "the domain policies in $SysvolPolicies" $_ } }

# ------------------------------------------------------------------------------------------------
Sec 'OPEN DOORS (STEP 9 open doors: firewall rules of the policy store, ports Windows does not open by itself)' 9
$fwp = @(foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules') { foreach ($v in @(Get-RegValues $k)) { ConvertFrom-FwRule $v.Name "$($v.Value)" } }); Look $fwp.Count
foreach ($r in $fwp) { W "  policy rule $($r.Id): $($r.Action) $($r.Dir) $($r.Name) port $($r.LPort) $($r.App)" }
foreach ($l in @(Get-PolicyFwFindings $fwp $Readme)) { F $l 'the README: the ports and programs it names; a clean Windows has no policy firewall rules' }
$lis = @(Get-NetTCPConnection -State Listen | ForEach-Object { $pr = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; $op = [int]$_.OwningProcess
    [pscustomobject]@{ Port = $_.LocalPort; Address = $_.LocalAddress; Pid = $op; Process = "$($pr.ProcessName)"; Path = "$($pr.Path)"; Service = (@($AllSvcs | Where-Object { $op -gt 4 -and [int]$_.ProcessId -eq $op } | ForEach-Object Name) -join ',') } })
Look $lis.Count
foreach ($l in @(Get-ListenerFindings $lis $Readme @($AllSvcs | ForEach-Object Name) $IsDC)) { F $l 'the README: the services it names; a clean Windows of this role opens only the stock ports' }

# ------------------------------------------------------------------------------------------------
Sec 'WHO MAY CHANGE WHAT (STEP 10 rights: programs SYSTEM runs, service keys, logon scripts, NETLOGON and SYSVOL)' 10
$sysRun = @(@(foreach ($s in $AllSvcs) { if ("$($s.StartName)" -match '^(LocalSystem|NT AUTHORITY\\SYSTEM|)$') { $e = ExePath $s.PathName; if ($e) { [pscustomobject]@{ What = "service $($s.Name)"; Path = $e } } } }) +
    @(foreach ($t in $AllTasks) { if ("$($t.Principal.UserId)" -match '(?i)^(SYSTEM|NT AUTHORITY\\SYSTEM|S-1-5-18)$') { foreach ($a in @($t.Actions | Where-Object { $_.Execute })) { foreach ($p in @(@(ExePath "$($a.Execute)") + @(Get-NamedPaths "$($a.Arguments)"))) { if ($p) { [pscustomobject]@{ What = "task $($t.TaskPath)$($t.TaskName)"; Path = $p } } } } } }))
$seenAcl = @{}
foreach ($r in $sysRun) {
    $p = [Environment]::ExpandEnvironmentVariables("$($r.Path)").Trim('"')
    if ($p -match $ScorerRx -or $p -match $KnownGoodPathRx -or $p -match '(?i)\\CyberPatriot\\' -or -not (Test-OutsidePath $p)) { continue }
    foreach ($q in @(@($p, $false), @((Split-Path $p), $true))) { $k = $q[0].ToLower(); if (-not $q[0] -or $seenAcl.ContainsKey($k)) { continue }; $seenAcl[$k] = 1
        if (-not (Test-Path -LiteralPath $q[0])) { continue }; Look
        $wk = @(Get-WeakAces (Get-Acl -LiteralPath $q[0]).Access -Folder:$q[1]); if ($wk) { F "Weak rights: $($q[0]) ($(if ($q[1]) { 'the folder of' } else { 'the program of' }) $($r.What), run as SYSTEM): $($wk -join '; ')" 'a clean install: only Administrators and SYSTEM may change what SYSTEM runs' $q[0] } }
}
foreach ($s in $AllSvcs) { try { $a = Get-Acl -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"; Look
    $wk = @(Get-WeakAces $a.Access); if ($wk) { F "Weak rights: service key $($s.Name) may be changed by $($wk -join '; ') (its ImagePath decides what SYSTEM runs)" 'a clean service key: only Administrators, SYSTEM and TrustedInstaller may write' $s.Name } } catch { } }
W '  --- Logon scripts of accounts, and the domain''s script share'
$netlogon = if ($IsDC) { @(Get-Item "$env:windir\SYSVOL\sysvol\*\scripts" -Force | Select-Object -First 1 | ForEach-Object FullName) } elseif ($SysvolPolicies) { Join-Path (Split-Path $SysvolPolicies) 'scripts' }
$ls = @(if ($IsDC -and (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { Get-ADUser -Filter 'ScriptPath -like "*"' -Properties ScriptPath | ForEach-Object { [pscustomobject]@{ Who = $_.SamAccountName; Script = $_.ScriptPath } } }
    else { try { foreach ($u in ([ADSI]"WinNT://$env:COMPUTERNAME").Children) { if ($u.SchemaClassName -eq 'User' -and "$($u.LoginScript)".Trim()) { [pscustomobject]@{ Who = "$($u.Name)"; Script = "$($u.LoginScript)".Trim() } } } } catch { } })
foreach ($l in $ls) { Look
    $full = if ($l.Script -match '^([a-z]:\\|\\\\)') { $l.Script } elseif ($netlogon) { Join-Path $netlogon $l.Script } else { $l.Script }
    FR "Logon script for account $($l.Who): $($l.Script) ($full)" $l.Who $full
    if (Test-Path -LiteralPath $full) { $wk = @(Get-WeakAces (Get-Acl -LiteralPath $full).Access); if ($wk) { F "Weak rights: logon script $full of $($l.Who): $($wk -join '; ')" }
        foreach ($x in @(Get-CommandFollow "logon script of $($l.Who)" "`"$full`"")) { if ($x.Flag) { F $x.Text } else { W "  $($x.Text)" } } }
}
foreach ($d in @($netlogon, $(if ($IsDC) { "$env:windir\SYSVOL\domain\Policies" } else { $SysvolPolicies })) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) { Look
    $wk = @(Get-WeakAces (Get-Acl -LiteralPath $d).Access -Folder); if ($wk) { F "Weak rights: $d (the domain's scripts and policies, run on every computer): $($wk -join '; ')" 'a new domain: only Administrators and SYSTEM may write here' }
    foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -Force -Include *.bat, *.cmd, *.ps1, *.vbs, *.js, *.exe | Select-Object -First 300)) { $wk = @(Get-WeakAces (Get-Acl -LiteralPath $f.FullName).Access); if ($wk) { F "Weak rights: $($f.FullName): $($wk -join '; ')" } }
}

# ------------------------------------------------------------------------------------------------
Sec 'EACH USER (STEP 11 each user: their own policies, SSH keys)' 11
foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) { Look
    $who = try { (New-Object Security.Principal.SecurityIdentifier $u.PSChildName).Translate([Security.Principal.NTAccount]).Value } catch { $u.PSChildName }
    $root = $u.PSPath
    foreach ($l in @(Get-UserPolicyFindings { param($k, $n) Reg "$root\$k" $n } $who)) { F $l 'a new account: none of these policies is set' $who }
}
foreach ($k in @(Get-Item 'C:\Users\*\.ssh\authorized_keys', "$env:ProgramData\ssh\administrators_authorized_keys" -Force)) { Look; try {
    $kl = @(Get-SshKeyLines (Get-Content -LiteralPath $k.FullName -Raw)); foreach ($l in $kl) { W "  $($k.FullName): $(Shorten $l 120)" }
    if ($kl) { $who = if ($k.FullName -match '\\Users\\([^\\]+)\\') { $matches[1] } else { 'Administrators' }; FR "SSH key file $($k.FullName) lets $($kl.Count) key(s) sign in as $who without a password" $who $k.FullName }
} catch { Failed "the SSH keys $($k.FullName)" $_ } }

# ------------------------------------------------------------------------------------------------
Sec 'MORE PERSISTENCE AND POLICY (STEP 8 what starts by itself, service permissions STEP 10: hidden tasks, drivers, AppCert, Registry.pol, Chrome profiles, Office, service permissions)' 8
W '  --- Scheduled tasks hidden from schtasks (no security descriptor in the TaskCache tree)'
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse | ForEach-Object {
    $pr = Get-ItemProperty -LiteralPath $_.PSPath
    if ($pr -and $null -ne $pr.Id -and $null -eq $pr.SD) { F "Hidden scheduled task (SD removed): $($_.Name -replace '^.*\\TaskCache\\Tree', '')" }
}
W '  --- Kernel drivers running from outside System32\drivers or not validly signed'
foreach ($d in Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running') { try {
    $pth = [Environment]::ExpandEnvironmentVariables(("$($d.PathName)" -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:windir))
    if ($pth -and $pth -notmatch '\\Windows\\(System32|SysWOW64)\\(drivers|DriverStore)\\') { W "  driver $($d.Name) -> $pth [$(Sig $pth)]"; F "Driver outside System32\drivers: $($d.Name) $pth" }
    elseif ($pth -and (Test-Path -LiteralPath $pth)) { $st = SigStatus $pth; if ($st -ne 'Valid') { F "Driver $(SigText $st): $($d.Name) $pth" } }
} catch { Failed "driver $($d.Name) $($d.PathName)" $_ } }
W '  --- AppCert DLLs / Winlogon notify'
$ac = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
if ($ac) { $ac.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { F "AppCertDlls $($_.Name) -> $($_.Value)" } }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify' | ForEach-Object { F "Winlogon Notify package $($_.PSChildName) -> $(Reg $_.PSPath DllName)" }
W '  --- Local Group Policy files (Registry.pol): every entry with its value. Stock Windows has none, so each one is flagged'
# Local policy files, and on a domain controller every domain policy's files (they reach every computer in the domain)
$polFiles = @("$env:windir\System32\GroupPolicy\Machine\Registry.pol", "$env:windir\System32\GroupPolicy\User\Registry.pol") +
    @(Get-ChildItem "$env:windir\SYSVOL\domain\Policies" -Recurse -Filter Registry.pol -File -ErrorAction SilentlyContinue | ForEach-Object FullName) +
    @(if ($SysvolPolicies) { Get-ChildItem -LiteralPath $SysvolPolicies -Recurse -Filter Registry.pol -File -ErrorAction SilentlyContinue | ForEach-Object FullName })   # a member: the domain's
foreach ($pol in $polFiles) {
    if (-not (Test-Path -LiteralPath $pol)) { continue }
    $by = [IO.File]::ReadAllBytes($pol); $u = [Text.Encoding]::Unicode; $ents = @(); $i = 8
    # Body: [key;value;type;size;data] in UTF-16, type and size as 4-byte little-endian numbers
    while ($i + 2 -le $by.Length) {
        if ($u.GetString($by, $i, 2) -ne '[') { $i += 2; continue }
        $j = $i + 2; $parts = @(); $st = $j
        while ($parts.Count -lt 2 -and $j + 2 -le $by.Length) { if ($u.GetString($by, $j, 2) -eq ';') { $parts += $u.GetString($by, $st, $j - $st).Trim([char]0); $st = $j + 2 }; $j += 2 }
        if ($parts.Count -lt 2 -or $j + 10 -gt $by.Length) { break }
        $type = [BitConverter]::ToUInt32($by, $j); $size = [BitConverter]::ToUInt32($by, $j + 6); $d = $j + 12
        if ($d + $size -gt $by.Length) { break }
        $val = switch ($type) { 4 { if ($size -ge 4) { [BitConverter]::ToUInt32($by, $d) } } { $_ -in 1, 2, 7 } { $u.GetString($by, $d, $size).TrimEnd([char]0) -replace [char]0, ';' } default { "($size bytes, type $type)" } }
        $ents += [pscustomobject]@{ Key = $parts[0]; Name = $parts[1]; Value = $val }; $i = $d + $size + 2
    }
    W "  $pol : $(@($ents).Count) entries"
    $scope = if ($pol -match '\\User\\') { 'user' } else { 'computer' }
    if ($pol -match '\\Policies\\(\{[^}]+\})\\') { $gp = $Matches[1]; $gn = try { (Get-GPO -Guid $gp.Trim('{}') -ErrorAction Stop).DisplayName } catch { $gp }; $scope = "$scope, domain policy '$gn'" }
    foreach ($e in $ents) {
        $n = if ($e.Name -match '^\*\*') { "$($e.Name) (a delete or delete-values instruction)" } else { $e.Name }
        F "Registry.pol policy ($scope): $($e.Key)\$n = $($e.Value)"
    }
}
W '  --- Chrome profiles (Preferences values that score; managed policies did not on real images)'
Get-ChildItem 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Preferences' -Force | ForEach-Object {
    $f = $_.FullName; $j = $null; try { $j = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json } catch { }
    if (-not $j) { return }
    $sb = $j.safebrowsing; $ps = $j.privacy_sandbox
    W "  $f : safebrowsing.enabled=$($sb.enabled) enhanced=$($sb.enhanced) privacy_sandbox m1 topics=$($ps.m1.topics_enabled) fledge=$($ps.m1.fledge_enabled) ad_measurement=$($ps.m1.ad_measurement_enabled)"
    if ($sb -and $sb.enabled -eq $false) { F "Chrome Safe Browsing off in $f" }
    foreach ($n in 'topics_enabled', 'fledge_enabled', 'ad_measurement_enabled') { if ($ps.m1.$n -eq $true) { F "Chrome privacy sandbox $n on in $f" } }
    if ($j.profile.default_content_setting_values.ads -eq 1) { F "Chrome intrusive ads allowed in $f" }
    if ($j.profile.default_content_setting_values.popups -eq 1) { F "Chrome pop-ups allowed in $f" }
    if ($j.extensions.settings) { $j.extensions.settings.PSObject.Properties | Where-Object { $_.Value.location -in 1, 4 -and $_.Value.state -ne 0 } | ForEach-Object { W "    extension $($_.Name) $($_.Value.manifest.name) location=$($_.Value.location)" } }
}
W '  --- Office macro and Protected View settings (all users)'
Get-ChildItem 'Registry::HKEY_USERS\*\Software\Microsoft\Office\*\*\Security' -ErrorAction SilentlyContinue | ForEach-Object {
    $v = Reg $_.PSPath VBAWarnings; if ($v -eq 1) { F "Office macros enabled without warning: $($_.Name)" }
    if ((Reg "$($_.PSPath)\ProtectedView" DisableInternetFilesInPV) -eq 1) { F "Office Protected View off for internet files: $($_.Name)" }
}
# Service rights: DC = change config, WD/WO = rewrite its permissions or owner, GA/GW = all/write. WP is only "stop".
Step 10
W '  --- Services whose permissions let non-admins change them (sc sdshow)'
foreach ($s in Get-CimInstance Win32_Service) {
    $sd = (sc.exe sdshow $s.Name 2>$null) -join ''
    foreach ($ace in [regex]::Matches($sd, '\(A;[^;]*;([A-Z]+);;;(WD|AU|BU|IU|AN|S-1-1-0|S-1-5-11|S-1-5-32-545)\)')) {
        $rights = $ace.Groups[1].Value; $pairs = for ($i = 0; $i -lt $rights.Length; $i += 2) { $rights.Substring($i, [Math]::Min(2, $rights.Length - $i)) }
        if (@($pairs | Where-Object { $_ -in 'DC', 'WD', 'WO', 'GA', 'GW' }).Count) { F "Service $($s.Name) can be reconfigured by $($ace.Groups[2].Value) ($rights): $($s.PathName)" }
    }
}
Step 8
W '  --- Default profile (C:\Users\Default\NTUSER.DAT, copied to every new account): read from a temporary copy'
$dhive = "$env:SystemDrive\Users\Default\NTUSER.DAT"
if (Test-Path -LiteralPath $dhive) {
    $hd = (Get-Item -LiteralPath $dhive -Force).LastWriteTime; W "  NTUSER.DAT last written $hd (Windows was installed $($OS.InstallDate))"
    if ($hd -gt $OS.InstallDate.AddHours(2)) { F "Default profile hive changed after Windows was installed ($hd): check what new accounts get" }
    $tmpHive = Join-Path $env:TEMP "cp-audit-default-$PID.dat"; Copy-Item -LiteralPath $dhive $tmpHive -Force
    $mnt = "HKU\CP_AuditDefault$PID"; & reg.exe load $mnt $tmpHive 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) {
        try {
            $r = "Registry::HKEY_USERS\CP_AuditDefault$PID"
            foreach ($k in 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') {
                $p = Get-ItemProperty "$r\$k"; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object { F "Default profile autostart $k\$($_.Name) = $($_.Value)" } }
            }
            $env0 = Get-ItemProperty "$r\Environment"
            if ($env0) { $env0.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $_.Name -notmatch '^(TEMP|TMP|Path|OneDrive)$' } | ForEach-Object { F "Default profile Environment\$($_.Name) = $($_.Value) (UserInitMprLogonScript runs at every logon)" } }
            $wl0 = Get-ItemProperty "$r\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; if ($wl0.Shell) { F "Default profile Winlogon Shell = $($wl0.Shell)" }
            # the Startup folder moved out of the profile (read unexpanded): whatever is in that folder starts in every new account
            foreach ($sf in 'User Shell Folders', 'Shell Folders') { $sk = Get-Item "$r\Software\Microsoft\Windows\CurrentVersion\Explorer\$sf"; if ($sk) { $sv = "$($sk.GetValue('Startup', $null, 'DoNotExpandEnvironmentNames'))"
                W "  Default profile $sf\Startup = $sv"; if ($sv -and ($sv -match '\.\.' -or ($sv -notmatch '(?i)^(%USERPROFILE%|%APPDATA%)\\' -and $sv -notmatch '(?i)^[A-Z]:\\Users\\[^\\]+\\AppData\\Roaming\\'))) { F "Default profile $sf\Startup = $sv (every new account's Startup folder is moved there)" } } }
            $lw0 = Get-ItemProperty "$r\Software\Microsoft\Windows NT\CurrentVersion\Windows"; foreach ($n in 'Load', 'Run') { if ("$($lw0.$n)".Trim()) { F "Default profile autostart Windows NT\CurrentVersion\Windows\$n = $($lw0.$n) (legacy, starts at every sign-in of a new account)" } }
            $cp0 = (Get-ItemProperty "$r\Software\Microsoft\Command Processor").AutoRun; if ($cp0) { F "Default profile autostart Command Processor\AutoRun = $cp0 (runs in every Command Prompt a new account opens)" }
            $dt0 = Get-ItemProperty "$r\Control Panel\Desktop"
            if ($dt0) { W "  Screen saver: SCRNSAVE.EXE=$($dt0.'SCRNSAVE.EXE') ScreenSaverIsSecure=$($dt0.ScreenSaverIsSecure) ScreenSaveActive=$($dt0.ScreenSaveActive)"; if ("$($dt0.ScreenSaverIsSecure)" -eq '0') { F "Default profile screen saver resumes without a password (ScreenSaverIsSecure = 0)" } }
            # every policy value in the Default profile (stock Windows has a few Explorer/System ones at most): listed, the unusual ones flagged
            foreach ($pk in 'Software\Policies', 'Software\Microsoft\Windows\CurrentVersion\Policies') {
                Get-ChildItem "$r\$pk" -Recurse | ForEach-Object {
                    $kp = $_.Name -replace '^HKEY_USERS\\CP_AuditDefault\d+\\', ''; $pp = Get-ItemProperty $_.PSPath
                    $pp.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } | ForEach-Object {
                        $l = "Default profile policy $kp\$($_.Name) = $($_.Value)"
                        if ($kp -match '(?i)\\Explorer\\Run$') { } elseif ("$kp\$($_.Name)" -match '(?i)Explorer\\(NoDriveTypeAutoRun|NoAutorun)$|\\System\\(DisableTaskMgr|DisableRegistryTools|DisableCMD)|Associations|Attachments|Internet Settings|Windows Defender|WindowsUpdate|NoSecurityTab|NoControlPanel|ScreenSave|Script') { F $l } else { W "  $l" }
                    }
                }
            }
            Get-ChildItem "$r\Software\Classes\CLSID" | ForEach-Object { F "Default profile registers COM class $($_.PSChildName) for every new account: $((Get-ItemProperty "$($_.PSPath)\InprocServer32").'(default)')$((Get-ItemProperty "$($_.PSPath)\LocalServer32").'(default)')" }
        } finally { if ($sk -is [IDisposable]) { $sk.Dispose() }; $sk = $null; $r = $null; $p = $null; $pp = $null; $env0 = $null; $wl0 = $null; $lw0 = $null; $dt0 = $null; for ($ui = 0; $ui -lt 5; $ui++) { [gc]::Collect(); [gc]::WaitForPendingFinalizers(); & reg.exe unload $mnt 2>&1 | Out-Null; if (-not $LASTEXITCODE) { break }; Start-Sleep 1 }; Remove-Item -LiteralPath $tmpHive, "$tmpHive.LOG1", "$tmpHive.LOG2" -Force }
    } else { W '  (could not load the copy of the Default profile hive)'; if ($script:cur) { $script:cur.Errors++; $script:cur.Note = 'Default profile hive copy did not load' } }
}
W '  --- Winlogon values and .NET profiler environment variables'
$wl0 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
foreach ($n in 'Taskman', 'AppSetup', 'GinaDLL') { if ($wl0.$n) { F "Winlogon $n = $($wl0.$n) (a normal Windows install does not set it)" } }
$pe = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
foreach ($n in 'COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH') { if ($pe.$n) { F "Machine environment $n = $($pe.$n) (a .NET profiler loaded into every .NET program)" } }
W '  --- Remote-control servers and browsers: password prompts and saved passwords'
$tv = Get-ItemProperty 'HKLM:\SOFTWARE\TightVNC\Server'
if ($tv) {
    W "  TightVNC: UseVncAuthentication=$($tv.UseVncAuthentication) UseControlAuthentication=$($tv.UseControlAuthentication) password set=$([bool]$tv.Password) AcceptRfbConnections=$($tv.AcceptRfbConnections)"
    if ($tv.UseVncAuthentication -eq 0) { F 'TightVNC accepts connections without a password (UseVncAuthentication = 0)' }
    if ($tv.UseControlAuthentication -eq 0) { F 'TightVNC control interface without a password (UseControlAuthentication = 0)' }
}
Chk 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' PasswordManagerEnabled { param($v) "$v" -eq '0' } 'Edge does not save passwords (policy)'
Step 11
W '  --- Same password on several local accounts (LAPS-style reuse; compares password-last-set only, read-only)'
$lu = Get-LocalUser | Where-Object { $_.Enabled -and $_.PasswordLastSet }
$lu | Group-Object { $_.PasswordLastSet.ToString('yyyy-MM-dd HH:mm:ss') } | Where-Object Count -gt 1 | ForEach-Object { W "  set together $($_.Name): $(($_.Group | ForEach-Object Name) -join ', ')" }
Step 7
W '  --- Event logs: cleared logs, disabled logs, audit-policy changes'
foreach ($q in @(@{ LogName = 'Security'; Id = 1102 }, @{ LogName = 'System'; Id = 104 }, @{ LogName = 'Security'; Id = 4719 })) {
    Get-WinEvent -FilterHashtable $q -ErrorAction SilentlyContinue | ForEach-Object { W "  $($q.LogName) $($_.Id) $($_.TimeCreated) $(($_.Message -split "`n")[0])"; F "Event $($_.Id) in $($q.LogName) at $($_.TimeCreated): $(($_.Message -split "`n")[0])" }
}
Get-WinEvent -ListLog * | Where-Object { -not $_.IsEnabled -and $_.LogName -match 'PowerShell|Sysmon|TaskScheduler/Operational|Windows Defender|Security-Auditing|TerminalServices' } | ForEach-Object { F "Event log disabled: $($_.LogName)" }

# ------------------------------------------------------------------------------------------------
Sec 'CLEAN COPY (STEP 4 compare with a clean copy: what a clean Windows of this version does not have)' 4
W '  --- Files of the Windows folder written after Windows was installed, not from Microsoft (side by side)'
if (-not $OS.InstallDate) { NotRun 'the Windows folder: the install date is unknown (WMI did not answer)' -Part }
else { $ws = @(Receive-Side 'winsig'); Look $ws.Count; W "  $($ws.Count) file(s) written after $($OS.InstallDate.AddDays(1)) checked"; foreach ($x in @(Get-CleanCopyFindings $ws)) { F $x.Text '' $x.Path } }
W '  --- Services whose program or service DLL in the Windows folder is not Microsoft''s'
$wsv = @(foreach ($s in $AllSvcs) { [pscustomobject]@{ Name = $s.Name; PathName = $s.PathName; Dll = "$(Reg "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters" ServiceDll)" } }); Look $wsv.Count
foreach ($l in @(Get-WindowsServiceOdd $wsv)) { F $l }
W '  --- Services and scheduled tasks a clean Windows does not have (the known-good list): each must be explained by the README'
foreach ($s in @($AllSvcs | Where-Object { $_.Name -notmatch $KnownGoodServiceRx } | Sort-Object Name)) { W ("  service {0,-28} {1,-8} {2,-8} {3}" -f $s.Name, $s.State, $s.StartMode, $s.PathName) }
foreach ($t in @($AllTasks | Where-Object { "$($_.TaskPath)$($_.TaskName)" -notmatch $KnownGoodTaskRx } | Sort-Object TaskPath, TaskName)) { W "  task $($t.TaskPath)$($t.TaskName) -> $(@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ')" }

# ------------------------------------------------------------------------------------------------
Sec 'ORGANISATION NAME (STEP 3 the name of the organisation: registry, services, scheduled tasks, program folders)' 3
if (-not $Readme.Trim()) { NotRun "no README to take the organisation's name from" }
elseif (-not $OrgNames) { NotRun "no organisation name in the README's title or first sentences" }
else {
    W "  the organisation's name and short forms, from the README: $($OrgNames -join ', ')"
    $orgReg = @(Receive-Side 'orgreg'); $orgSum = @($orgReg | Where-Object { $_.Note }); $orgReg = @($orgReg | Where-Object { -not $_.Note })
    foreach ($x in $orgSum) { W "  $($x.Note)"; Look $x.Keys }
    $orgPaths = @(foreach ($d in @('C:\', $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:windir, "$env:windir\System32", "$env:windir\SysWOW64", "$env:windir\Tasks") + @(Get-Item 'C:\Users\*\AppData\Roaming', 'C:\Users\*\AppData\Local', 'C:\Users\*\AppData\LocalLow' -Force | ForEach-Object FullName) | Where-Object { $_ } | Sort-Object -Unique) {
        foreach ($i in @(Get-ChildItem -LiteralPath $d -Force)) { $i.FullName; if ($i.PSIsContainer -and $d -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData)$') { foreach ($j in @(Get-ChildItem -LiteralPath $i.FullName -Directory -Force)) { $j.FullName } } } })
    foreach ($t in $OrgNames) {
        $hits = @($orgReg | Where-Object { $(if ($_.Name -or $_.Data) { "$($_.Name)`n$($_.Data)" } else { ("$($_.Key)" -split '\\')[-1] }).IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
        # a word Windows uses: in the names of many of Microsoft's own keys (the NamesOnly places: two levels of Microsoft, the classes)
        $ms = @($hits | Where-Object { -not $_.Name -and -not $_.Data -and $_.Key -match '^HKEY_LOCAL_MACHINE\\SOFTWARE\\(WOW6432Node\\)?(Microsoft\\[^\\]+(\\[^\\]+)?|Classes\\[^\\]+)$' }).Count
        if ($ms -gt 8) { W "  '$t' is a word Windows itself uses ($ms places in Microsoft's own keys): not searched for"; continue }
        Look ($AllTasks.Count + $orgPaths.Count)
        $n = 0
        foreach ($x in @(Select-OrgHits $hits $t $Readme $OwnNames) + @(Select-OrgTasks $AllTasks $t $Readme) + @(Select-OrgItems $orgPaths $t $Readme)) {
            if (-not $x.Flag) { W "  $($x.Text)"; continue }
            $n++; if ($n -le 60) { F $x.Text '' $x.Subject }
        }
        if ($n -gt 60) { W "  ... and $($n - 60) more places with '$t' (search them: reg query HKLM /s /f `"$t`")" }
        W "  '$t': $($hits.Count) registry place(s) searched, $n finding(s)"
    }
}

# ------------------------------------------------------------------------------------------------
Sec 'EXTRA CHECKS (STEP 8 what starts by itself, CP-Extras.ps1: DSRM logon, BITS jobs, Active Setup, open commands, shims, AMSI, SSH keys ...)' 8
# Loaded inside the function, so its helpers do not replace the ones here. Left out: what the sections above already list, what needs
# the config, and DefaultProfile, which loads the real Default hive (this script reads a copy).
function Get-ExtraChecks([string]$File) {
    . $File
    foreach ($n in 'DefaultProfile', 'DcAdmins', 'DcUsers', 'DcDirectory', 'AdProfilePath', 'AdDescription', 'PasswordRequired', 'PolicyFile', 'Winlogon', 'SignInHooks', 'ProfilerEnv', 'SilentExit', 'AppCertDlls', 'PortProxy', 'PsProfile', 'NetshHelpers',
        'UnquotedPaths', 'ServicePerms', 'ServiceFailure', 'LsaPackages', 'NetProviders', 'GpScripts', 'AccessibilityAT', 'TimeProvider', 'PrintMonitor', 'PrintProcessors', 'AeDebug', 'VerifierDlls', 'RogueWsus', 'LegalNotice', 'TelemetryCommand') { $Extras.Remove($n) }
    Get-ExtraFindings
}
$exPs = Join-Path $PSScriptRoot 'CP-Extras.ps1'
if (Test-Path -LiteralPath $exPs) {
    $ex = @(try { Get-ExtraChecks $exPs } catch { Failed 'the extra checks' $_ })
    foreach ($e in $ex) { if ($e.Error) { F "could not check $($e.Name) ($($e.Label)): $($e.Error)" }; if ($e.Found) { W "  --- $($e.Label)"; foreach ($l in $e.Found) { if ("$l" -match '\[the README names it: kept\]') { W "  (README names it) Extra check $($e.Name): $l" } else { F "Extra check $($e.Name): $l" } } } }
    W "  $($ex.Count) checks, $(@($ex | Where-Object { $_.Found }).Count) with findings"
    if (-not $ex.Count) { $script:cur.Errors++; $script:cur.Note = 'CP-Extras.ps1 gave no checks' }
} else { W "  SKIPPED: $exPs is not next to this script"; $script:cur.Note = 'skipped: CP-Extras.ps1 missing' }

# ------------------------------------------------------------------------------------------------
Sec 'WHOLE-DRIVE SWEEP (STEP 5 no package, no signature, Hunt.ps1: planted, disguised, hidden, media, tools, streams, Recycle Bin, Store apps, extensions)' 5
if (Test-Path -LiteralPath $huntPs) {
    # the sweep ran side by side from the start into a file of its own in TEMP: its lines are added here, the file goes
    $hr = @(Receive-Side 'hunt')
    if ("$($hr[-1])" -match '^failed: ') { $script:cur.Errors++; $script:cur.Note = "$($hr[-1])" -replace '^failed: ' }
    $hl = @(Get-Content -LiteralPath $huntOut -Encoding utf8); Remove-Item -LiteralPath $huntOut -Force
    $hl | Out-File $out -Append -Encoding utf8; Look $hl.Count
    # the sweep marks its findings with !! : they go into the FLAGS list too
    $hl | Where-Object { $_ -match '^\s+!! ' } | ForEach-Object { $t = 'Hunt: ' + ($_ -replace '^\s+!! ', '').Trim(); $flags.Add($t); $FindList.Add([pscustomobject]@{ Step = 5; Text = $t; Compare = ''; Subject = '' }) }
    $hf = @($hl | Where-Object { $_ -match '^\s+\(a step failed: ' })
    if ($hf.Count) { $script:cur.Errors += $hf.Count; if (-not $script:cur.Note) { $script:cur.Note = ($hf[0] -replace '^\s+\(a step failed: |\)$', '') } }
    if (-not ($hl -match '^=== DONE in ')) { $script:cur.Errors++; if (-not $script:cur.Note) { $script:cur.Note = 'the sweep did not reach its end' } }
} else { W "  SKIPPED: $huntPs is not next to this script"; $script:cur.Note = 'skipped: Hunt.ps1 missing' }

Sec 'NEVER TOUCH (STEP 1 README: scoring client, README requirements) - leave these exactly as they are' 1
foreach ($p in 'C:\CyberPatriot', "$env:ProgramFiles\CyberPatriot", "${env:ProgramFiles(x86)}\CyberPatriot") { if (Test-Path -LiteralPath $p) { W "  folder $p" } }
Get-CimInstance Win32_Service | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match 'CCSClient|CyberPatriot' } | ForEach-Object { W "  service $($_.Name) [$($_.State)] $($_.PathName)" }
Get-Process | Where-Object { "$($_.Path)" -match 'CCSClient|CyberPatriot' } | ForEach-Object { W "  process $($_.Name) $($_.Path)" }
Get-ScheduledTask | Where-Object { "$($_.TaskName) $($_.Actions.Execute)" -match 'CCSClient|CyberPatriot' } | ForEach-Object { W "  task $($_.TaskPath)$($_.TaskName)" }
$mp = Get-MpPreference; foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) { if ("$x" -match $ScoringExclusionRx) { W "  Defender exclusion $x (the scoring software's own - keep)" } }
Get-ChildItem ([Environment]::GetFolderPath('CommonDesktopDirectory')), ([Environment]::GetFolderPath('Desktop')) -Filter '*README*' -Force | ForEach-Object { W "  README $($_.FullName) - everything it requires stays" }

# ------------------------------------------------------------------------------------------------
Sec 'AFTER THE CHANGES (STEP 12 after the changes: the toolkit run log, the error report, the scoring report, what an earlier audit flagged and is still there)' 12
$tk = Split-Path -Parent $MyInvocation.MyCommand.Path; $desk = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory')) | Where-Object { $_ } | Sort-Object -Unique
$logs = @(Get-ChildItem -LiteralPath $tk -Filter 'cp-log-*.txt' -File -Force | Sort-Object LastWriteTime -Descending)
$errs = @(foreach ($d in $desk) { Get-ChildItem -LiteralPath $d -Filter 'CP-Errors-*.txt' -File -Force }) | Sort-Object LastWriteTime -Descending
if (-not $logs -and -not $errs) { NotRun 'the toolkit has not run on this computer yet (no cp-log-*.txt next to it, no CP-Errors-*.txt on the desktop): run this audit again after it' }
else {
    if ($logs) { $lg = $logs[0]; $fl = @(Get-RunLogFailures @(Get-Content -LiteralPath $lg.FullName)); Look; W "  newest run log $($lg.FullName) ($($lg.LastWriteTime)): $($fl.Count) failure line(s)"
        foreach ($l in @($fl | Select-Object -First 40)) { F "Toolkit run did not finish a step: $l" "the run log $($lg.Name): redo that step by hand" } }
    foreach ($e in @($errs | Select-Object -First 1)) { Look; $el = @(Get-Content -LiteralPath $e.FullName | Where-Object { "$_".Trim() })
        W "  error report $($e.FullName): $($el.Count) line(s)"; foreach ($l in @($el | Select-Object -First 40)) { F "Toolkit error report: $(("$l" -replace '^\s*\[!\]\s*').Trim())" "the error report $($e.Name)" } }
    $since = if ($logs) { $logs[0].LastWriteTime } else { $errs[0].LastWriteTime }
    $old = @(foreach ($d in $desk) { Get-ChildItem -LiteralPath $d -Filter 'Full-Audit-*.txt' -File -Force | Where-Object { $_.FullName -ne $out -and $_.LastWriteTime -lt $since } }) | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($old) { Look; $lo = @(Get-LeftoverFlags @(Get-Content -LiteralPath $old.FullName) @($flags)); W "  flagged by the audit before the run ($($old.Name)) and still flagged now: $($lo.Count) (each is a finding of its own step above)"; foreach ($l in $lo) { W "    still there: $l" } }
}
foreach ($d in $desk) { foreach ($r in @(Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -match '(?i)scor\w*.*report.*\.(html?|txt)$' })) { try {
    Look; $pen = @(Get-ScoringPenalties (Get-Content -LiteralPath $r.FullName -Raw)); W "  scoring report $($r.FullName): $($pen.Count) penalty line(s)"
    foreach ($l in $pen) { F "Scoring report takes points off: $l" "the scoring report $($r.Name): undo what caused it (a removed required service, user or program)" }
} catch { Failed "the scoring report $($r.FullName)" $_ } } }

# ------------------------------------------------------------------------------------------------
$script:step = 0
Sec 'SECTIONS: time taken, and any that failed or were skipped'
$script:cur.Sec = 0
foreach ($x in $secLog) { W ("  {0,5} s  {1}{2}" -f $x.Sec, $x.Name, $(if ($x.Errors) { "   FAILED $($x.Errors)x: $($x.Note)" } elseif ($x.Note) { "   $($x.Note)" })) }
$failed = @($secLog | Where-Object { $_.Errors -or $_.Note -match '^skipped' })
W "  $(if ($failed.Count) { "$($failed.Count) section(s) failed or were skipped: their output above may be incomplete" } else { 'every section ran' })"

Sec "FLAGS ($($flags.Count)) - paste this list back. Took $([int]((Get-Date) - $t0).TotalSeconds) s. Full file: $out"
# Prioritised: P1 = backdoors and credential theft, P2 = accounts and security switched off, P3 = the rest.
function Prio($f) {
    if ($f -match '(?i)^Default profile (autostart|Environment|Winlogon|registers COM)|^Logon hook of|^Autorun of |^Script host |^Web file .* : a page that runs ') { return 1 }
    if ($f -match '(?i)^Extra check (DsrmLogon|BitsJobs|AppInit|CmdAutoRun|ActiveSetup|OpenCommand|StartupFolder|Shims|OfficeTest|BootExecute|AmsiOff|AdminSshKey|TermServiceDll|ComTasks|PsPolicy):') { return 1 }
    # whole-drive sweep: installed program folders and Windows are noise (help files, icons); planted places matter
    if ($f -match '(?i)^Hunt: ') {
        if ($f -match '(?i)[A-Z]:\\(Program Files( \(x86\))?|Windows|ProgramData\\Microsoft)\\') { return 3 }
        if ($f -match '(?i)TOOL|unsigned|hidden folder|stream|is really \[(exe|zip|rar|7z)\]|\.(exe|dll|ps1|bat|cmd|vbs|scr)\b') { return 2 }
        return 3
    }
    if ($f -match '(?i)^(Scoring report takes points off)') { return 1 }
    if ($f -match '(?i)^(Toolkit run did not finish|Toolkit error report)') { return 2 }
    if ($f -match '(?i)^(Weak rights|Port \d+ is open|Firewall policy rule|SSH key file|Logon script for)') { return 1 }
    if ($f -match '(?i)^User policy for') { return 2 }
    if ($f -match '(?i)^(Unsigned library|Not from Microsoft: service|Second stage|Hidden command|COM class|Shell extension|Old-style task|Word''s Normal\.dotm|WMI (provider|Autorecover)|Internet Explorer|Office add-in|App Paths|a user''s)') { return 1 }
    if ($f -match '(?i)^(README (policy|number)|IIS folder|IIS FTP|http\.sys|DNS server|KDC|Kerberos policy|Replication|Backup copies)') { return 2 }
    if ($f -match '(?i)^(Required service|Forensics question not answered|Organisation name|Not from Microsoft|Service \S+ (program|starts from ProgramData))') { return 2 }
    if ($f -match '(?i)backdoor|netcat|ncat|chisel|tunnel|LSA|Notification|Security package|IFEO|SilentProcessExit|accessibility|sethc|utilman|WMI|hidden scheduled|AppCert|AppInit|Winlogon|Userinit|Shell|portproxy|DCSync|COM hijack|PowerShell profile|reconfigured by|Driver|Service DLL|Suspicious service|Event 1102|cleared|listener|TightVNC|VNC|credential|password log|ntds|valid\.txt|spray') { 1 }
    elseif ($f -match '(?i)admin|Guest|password|Kerberos|pre-?auth|AS-REP|delegation|Defender|exclusion|firewall|Update|Registry\.pol|audit|DEP|Control Flow|SMB|RDP|NLA|cannot be read|could not (read|check)|Odd Microsoft-folder task|^Domain policy |^IIS: |^Web file |zone transfer|anonymous|LDAP|Safe Browsing|Protected View|macros') { 2 }
    else { 3 }
}
# Repeats (the same finding on many files, services or values) become one line with a count and an example;
# every one of them is still in the section above, so the list stays short enough to read in full.
function Shape($f) { ($f -replace '(?i)[A-Z]:\\[^\s,;()''"]*', '<path>' -replace '(?i)\\\\[^\s]+', '<path>' -replace '\b[0-9a-f]{8}-[0-9a-f-]{27,}\b', '<id>' -replace '\d+', 'N' -replace '= .*$', '= <value>') }
$groups = $flags | Sort-Object -Unique | Group-Object { Shape $_ } | Sort-Object { Prio $_.Group[0] }, { $_.Group[0] }
foreach ($g in $groups) {
    $f = $g.Group[0]; $pr = Prio $f
    $l = if ($g.Count -gt 3) { "!! P$pr ($($g.Count)x) $f   ... and $($g.Count - 1) more like it (all listed above)" } else { $null }
    $lines = if ($l) { @($l) } else { @($g.Group | ForEach-Object { "!! P$pr $_" }) }
    foreach ($x in $lines) { $x | Out-File $out -Append -Encoding utf8; Write-Host $x -ForegroundColor $(if ($pr -eq 1) { 'Red' } else { 'Yellow' }) }
}
W "  ($(@($flags | Sort-Object -Unique).Count) findings in $(@($groups).Count) groups; P1 $(@($groups | Where-Object { (Prio $_.Group[0]) -eq 1 }).Count), P2 $(@($groups | Where-Object { (Prio $_.Group[0]) -eq 2 }).Count), P3 $(@($groups | Where-Object { (Prio $_.Group[0]) -eq 3 }).Count) groups)"

# ------------------------------------------------------------------------------------------------
# The findings again, by step of the hunt: within a step the most useful first, each with what to compare it with. Then one
# count line per step, and how many findings name something of a clean Windows (the known-good list): that number should be 0.
Sec 'FINDINGS BY STEP (the hunting checklist: what, where, why it stands out, what to compare it with)'
$script:step = 0
foreach ($n in 1..12) {
    $fs = @($FindList | Where-Object { $_.Step -eq $n } | Sort-Object Text -Unique | Sort-Object { Prio $_.Text }, Text)
    W "  --- step $n $($StepName[$n]): $($fs.Count) finding(s)"
    $i = 0; foreach ($x in $fs) { $i++; W ("  {0}.{1} P{2} {3}   | compare with: {4}" -f $n, $i, (Prio $x.Text), $x.Text, $(if ($x.Compare) { $x.Compare } else { $StepCompare[$n] })) }
}
$other = @($FindList | Where-Object { -not $Steps[$_.Step] } | Sort-Object Text -Unique); foreach ($x in $other) { W "  (no step) $($x.Text)" }
W ''
foreach ($l in @(Get-StepCountLines $Steps $FindList)) { W "  $l" }
$kg = @(Get-KnownGoodHits $FindList | Sort-Object Text -Unique)
W "  findings $(@($FindList | ForEach-Object Text | Sort-Object -Unique).Count), of which on the known-good list $($kg.Count)"
foreach ($x in $kg) { W "    known-good: $($x.Text)" }
$rt = [int]((Get-Date) - $t0).TotalSeconds; W "  run time $rt seconds$(if ($rt -gt 600) { ' (more than ten minutes: see SECTIONS for the slow parts)' })"
if ($SidePool) { try { $SidePool.Close(); $SidePool.Dispose() } catch { } }
Start-Process notepad.exe $out
