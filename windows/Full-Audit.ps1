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
function W($t) { "$t" | Out-File $out -Append -Encoding utf8; Write-Host $t }
# Each section's time and errors are listed at the end. A failing command records an error for its section and the audit goes on.
$secLog = New-Object System.Collections.Generic.List[object]; $script:cur = $null
function Sec($t) {
    if ($script:cur) { $script:cur.Sec = [int]((Get-Date) - $script:cur.Start).TotalSeconds }
    $script:cur = [pscustomobject]@{ Name = $t; Start = Get-Date; Sec = 0; Errors = 0; Note = '' }; $secLog.Add($script:cur)
    W ''; W ('=' * 100); W $t; W ('=' * 100)
}
trap { if ($script:cur) { $script:cur.Errors++; if (-not $script:cur.Note) { $script:cur.Note = "$("$($_.Exception.Message)".Trim()) (line $($_.InvocationInfo.ScriptLineNumber))" } }; continue }
function F($t) { $flags.Add("$t"); W "  !! $t" }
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
# ------------------------------------------------------------------------------------------------
Sec 'ACCOUNTS'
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
    Sec 'AD GROUPS (every group with members, nested shown)'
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
    Sec 'AD COMPUTERS, DOMAIN, TRUSTS, OBJECT ACLS'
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
    Sec 'GROUP POLICY'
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
    foreach ($gd in Get-ChildItem $sysvol -Directory -Filter '{*}') {
        $gn = @($gpos | Where-Object { "{$($_.Id)}" -eq $gd.Name } | ForEach-Object DisplayName)[0]; if (-not $gn) { $gn = $gd.Name }
        foreach ($sc in 'MACHINE', 'USER') {
            foreach ($ini in 'scripts.ini', 'psscripts.ini') { $f = Join-Path $gd.FullName "$sc\Scripts\$ini"
                if (Test-Path -LiteralPath $f) { foreach ($l in Get-GpoScripts $f) { F "Domain policy '$gn' $sc $l" } } }
            $pd = Join-Path $gd.FullName "$sc\Preferences"; if (-not (Test-Path -LiteralPath $pd)) { continue }
            foreach ($f in Get-ChildItem -LiteralPath $pd -Recurse -File -Force -Filter *.xml) {
                try { foreach ($i in Get-GpoPreferences $f.FullName) { if ($i.Flag) { F "Domain policy '$gn' $sc preference $($i.Text)" } else { W "  '$gn' $sc preference $($i.Text)" } } } catch { Failed "preference file $($f.FullName)" $_ }
            }
        }
    }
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
Sec 'LOCAL SECURITY POLICY (secedit export: password, lockout, user rights, security options)'
$cfg = Join-Path $env:TEMP 'fa-secpol.cfg'; secedit /export /cfg $cfg /quiet | Out-Null
$sp = @{}; foreach ($l in Get-Content $cfg) { if ($l -match '^\s*([^=;\[]+?)\s*=\s*(.*)$') { $sp[$matches[1]] = $matches[2] } }
function SidName($s) { $s = $s.Trim().TrimStart('*'); try { (New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]).Value } catch { $s } }
foreach ($k in 'MinimumPasswordAge', 'MaximumPasswordAge', 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize', 'ClearTextPassword', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount', 'EnableGuestAccount', 'EnableAdminAccount', 'LSAAnonymousNameLookup', 'ForceLogoffWhenHourExpire', 'NewAdministratorName', 'NewGuestName') { W "  $k = $($sp[$k])" }
if ([int]$sp['MinimumPasswordLength'] -lt 10) { F "Local MinimumPasswordLength $($sp['MinimumPasswordLength'])" }
if ($sp['PasswordComplexity'] -ne '1') { F 'Local password complexity off' }
if ($sp['ClearTextPassword'] -ne '0') { F 'Local reversible encryption on' }
if ([int]$sp['LockoutBadCount'] -eq 0) { F 'Local lockout threshold 0' }
if ($sp['LSAAnonymousNameLookup'] -eq '1') { F 'Anonymous SID/name translation allowed' }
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

Sec 'AUDIT POLICY (auditpol)'
$ap = auditpol /get /category:* 2>$null; $ap | ForEach-Object { W "  $_" }
$noAudit = @($ap | Where-Object { $_ -match '^\s{2}\S' -and $_ -match 'No Auditing\s*$' } | ForEach-Object { $_.Trim() -replace '\s{2,}.*$' })
foreach ($c in 'Credential Validation', 'Security Group Management', 'User Account Management', 'Logon', 'Logoff', 'Account Lockout', 'Special Logon', 'Audit Policy Change', 'Authentication Policy Change', 'Sensitive Privilege Use', 'Process Creation', 'Security System Extension', 'System Integrity', 'Security State Change', 'Directory Service Changes', 'Directory Service Access', 'Kerberos Authentication Service', 'Kerberos Service Ticket Operations', 'Computer Account Management', 'Other Account Management Events') { if ($noAudit -contains $c) { F "Audit: $c = No Auditing" } }

# ------------------------------------------------------------------------------------------------
Sec 'REGISTRY HARDENING'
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

Sec 'DEFENDER, FIREWALL, SECURITY CENTER'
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
Sec 'SERVICES'
$svcs = Get-CimInstance Win32_Service
$risky = 'RemoteRegistry', 'Telnet', 'TlntSvr', 'SNMP', 'SNMPTRAP', 'ftpsvc', 'MSFTPSVC', 'W3SVC', 'WAS', 'SSDPSRV', 'upnphost', 'Spooler', 'Fax', 'SharedAccess', 'RasAuto', 'RasMan', 'RemoteAccess', 'WinRM', 'WebClient', 'TermService', 'SessionEnv', 'icssvc', 'lfsvc', 'MapsBroker', 'XblAuthManager', 'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc', 'TFTPD', 'tftpd', 'SMTPSVC', 'iphlpsvc', 'NetTcpPortSharing', 'p2psvc', 'p2pimsvc', 'PNRPsvc', 'HomeGroupListener', 'HomeGroupProvider', 'WMPNetworkSvc', 'wercplsupport', 'irmon', 'Browser', 'simptcp', 'LxssManager', 'sshd', 'Mcx2Svc', 'NfsService', 'nfssvc', 'RpcLocator', 'WerSvc', 'DiagTrack', 'SCardSvr', 'TapiSrv', 'WinHttpAutoProxySvc', 'AJRouter', 'ALG', 'PeerDistSvc', 'CertPropSvc', 'SEMgrSvc', 'Wecsvc', 'PushToInstall', 'RetailDemo', 'tzautoupdate', 'WalletService', 'workfolderssvc', 'TrkWks', 'MSiSCSI', 'WpnService', 'FrameServer', 'stisvc', 'WiaRpc', 'bthserv', 'BTAGService'
foreach ($n in $risky) { $s = $svcs | Where-Object Name -eq $n; if ($s) { W ("  {0,-24} {1,-8} {2,-9} {3}" -f $s.Name, $s.State, $s.StartMode, $s.DisplayName) } }
$must = 'WinDefend', 'MpsSvc', 'BFE', 'EventLog', 'wuauserv', 'wscsvc', 'Dnscache', 'CryptSvc', 'W32Time', 'SamSs', 'LanmanWorkstation', 'Schedule', 'gpsvc', 'Winmgmt', 'WdNisSvc', 'SecurityHealthService', 'Sense', 'AppIDSvc'
if ($IsDC) { $must += 'NTDS', 'DNS', 'Netlogon', 'Kdc', 'DFSR', 'IsmServ', 'ADWS', 'LanmanServer' }
foreach ($n in $must) { $s = $svcs | Where-Object Name -eq $n; if ($s) { $l = "{0,-24} {1,-8} {2}" -f $s.Name, $s.State, $s.StartMode; W "  must-run $l"; if ($s.StartMode -eq 'Disabled' -or ($s.State -ne 'Running' -and $n -notin 'wuauserv', 'AppIDSvc', 'Sense', 'WdNisSvc', 'CryptSvc' -and $s.StartMode -eq 'Auto')) { F "Service $n is $($s.State)/$($s.StartMode)" } } }
if ($IsDC -and ($svcs | Where-Object { $_.Name -eq 'Spooler' -and $_.State -eq 'Running' })) { F 'Print Spooler running on a domain controller' }
W '  --- Services not from Windows'
foreach ($s in $svcs) { try {
    $exe = ExePath $s.PathName
    if ($s.PathName -and $s.PathName -notmatch '\\Windows\\(system32|SysWOW64|Microsoft\.NET|servicing|ADWS)\\' ) { W ("  {0,-30} {1,-8} {2,-8} {3}  [{4}]" -f $s.Name, $s.State, $s.StartMode, $s.PathName, (Sig $exe)) }
    elseif ($exe -and (Test-Path -LiteralPath $exe)) { $st = SigStatus $exe; if ($st -ne 'Valid') { F "Service $($s.Name) binary $(SigText $st): $($s.PathName)" } }
    if ($s.PathName -and $s.PathName -notmatch '^\s*"' -and $s.PathName -match '^[A-Za-z]:\\[^"]*\s[^"]*\.exe') { F "Unquoted service path: $($s.Name) $($s.PathName)" }
    if ($s.PathName -match 'cmd(\.exe)?\s+/c|powershell|wscript|cscript|mshta|rundll32\s+\S+,|\\Temp\\|\\ProgramData\\[^\\]+\.(cmd|bat|ps1|exe)|\\Users\\') { F "Suspicious service $($s.Name): $($s.PathName)" }
} catch { Failed "service $($s.Name) $($s.PathName)" $_ } }
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' | ForEach-Object { $dll = Reg "$($_.PSPath)\Parameters" ServiceDll; if ($dll -and $dll -notmatch '\\Windows\\(system32|SysWOW64)\\') { F "Service DLL outside System32: $($_.PSChildName) -> $dll" } }

Sec 'PERSISTENCE (Run keys, tasks, startup, WMI, IFEO, accessibility, COM, time/print providers, netsh)'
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
    try { Show-UserHooks "Registry::HKEY_USERS\$s" $who; if ("${s}_Classes" -in $loaded) { Show-UserCom "Registry::HKEY_USERS\${s}_Classes" $who } } catch { Failed "the logon hooks of $who" $_ }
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
Sec 'NETWORK (listeners, connections, shares, DNS server, SMB, features)'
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
Sec 'SOFTWARE AND PROCESSES'
$uk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = Get-ItemProperty $uk | Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } | Sort-Object DisplayName -Unique
foreach ($a in $apps) { W ("  {0,-55} {1,-20} {2,-30} {3}" -f $a.DisplayName, $a.DisplayVersion, $a.Publisher, $a.InstallDate) }
$badRe = 'wireshark|npcap|winpcap|nmap|zenmap|cain|john|hashcat|ophcrack|l0pht|metasploit|burp|netcat|ncat|putty|kitty|winscp|filezilla|tightvnc|realvnc|ultravnc|teamviewer|anydesk|ammyy|radmin|torrent|vuze|frostwire|limewire|shareaza|deluge|tor browser|ccleaner|advanced ip scanner|angry ip|mimikatz|psexec|sysinternals|process hacker|cheat engine|wifi|keylogger|spy|game|steam|epic|minecraft|itunes|spotify|vlc|media player|winamp|foobar|audacity|kodi|plex|discord|skype|zoom|dropbox|google drive|icloud|ngrok|chisel|nirsoft|rufus|virtualbox|vmware workstation|python|node\.js|git |java|adobe air|shockwave|flash|silverlight|quicktime|realplayer|winrar|peazip|bandizip|everything|notepad\+\+|7-zip|chrome|firefox|opera|brave|vivaldi|librewolf|waterfox|thunderbird|libreoffice|openoffice'
foreach ($a in $apps) { if ($a.DisplayName -match $badRe) { W "  ?? $($a.DisplayName) $($a.DisplayVersion)  (check against README: keep, update or remove)" } }
W '  --- Processes outside C:\Windows or unsigned'
foreach ($p in Get-Process) { try { $path = "$($p.Path)"; if (-not $path) { continue }; if ($path -notmatch '^C:\\Windows\\' -or (SigStatus $path) -ne 'Valid') { W ("  {0,-28} {1,-7} {2} [{3}]" -f $p.ProcessName, $p.Id, $path, (Sig $path)); if ($path -match '^C:\\Windows\\' -or $path -match '\\Users\\|\\ProgramData\\|\\Temp\\') { F "Process $($p.ProcessName) $path$(if ($path -match '^C:\\Windows\\') { " ($(SigText (SigStatus $path)))" })" } } } catch { Failed "process $($p.ProcessName) (pid $($p.Id))" $_ } }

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
Sec 'FILES (media, tools, scripts, password files, odd folders)'
$roots = @('C:\Users', 'C:\ProgramData', 'C:\inetpub', "$env:windir\Temp", 'C:\Temp', 'C:\tmp', 'C:\Shares', 'C:\Shared', 'C:\Public') + (Get-ChildItem C:\ -Directory -Force | Where-Object { $_.Name -notmatch '^(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|\$Recycle\.Bin|\$WinREAgent|System Volume Information|Recovery|Config\.Msi|Documents and Settings|PerfLogs|Boot|CyberPatriot|inetpub|cp-quarantine|OneDriveTemp)$' } | ForEach-Object FullName)
W "  Non-standard folders on C:\ : $((Get-ChildItem C:\ -Directory -Force | Where-Object { $_.Name -notmatch '^(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|\$Recycle\.Bin|\$WinREAgent|System Volume Information|Recovery|Config\.Msi|Documents and Settings|PerfLogs|Boot|CyberPatriot|inetpub|cp-quarantine)$' }).FullName -join ', ')"
$skip = '\\AppData\\Local\\(Microsoft|Packages|Temp\\.*\.tmp)|\\Microsoft\\(Windows|Edge|OneDrive|Crypto|Protect|Vault|Credentials|SystemCertificates|Network|Speech|Diagnosis|WDF|Search|Spectrum|MapData|DRM|User Account Pictures|Windows Defender|DeviceSync|EdgeUpdate|Windows NT)|\\Package Cache\\|\\VMware\\|\\Google\\(Chrome|Update)\\|\\Mozilla\\|\\regid\.|\\cp-linux-hardening|\\CyberPatriot\\|\\WindowsApps\\|\\Microsoft\\Windows Defender|\\NVIDIA|\\USOShared|\\USOPrivate|\\SoftwareDistribution|\\Packages\\'
$media = '\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|opus|flv|webm|mpg|mpeg|3gp|aiff|ape|mid|midi|jpg|jpeg|png|gif|bmp|tif|tiff|heic|raw|psd)$'
$code = '\.(exe|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|scr|pif|msi|jar|py|dll|lnk|reg|sh)$'
$tools = 'nppspy|npplog|mimilib|memssp|(^|\\)nc\.exe|nc64|ncat|netcat|socat|mimikatz|kiwi|lazagne|pwdump|fgdump|procdump|psexec|wce\.exe|rubeus|kerbrute|sharphound|bloodhound|seatbelt|winpeas|powerup|powersploit|powercat|chisel|ngrok|plink|hydra|john|hashcat|cain|ophcrack|nmap|masscan|angry|advanced_ip|ipscan|responder|inveigh|impacket|secretsdump|crackmapexec|evil-winrm|keylog|backdoor|payload|meterpreter|beacon|cobalt|empire|shell\.|rev(erse)?shell|\.pot$|hashes|ntds\.dit|\.kirbi$|SAM\.(save|bak|hiv)|SYSTEM\.(save|bak|hiv)|lsass\.dmp|torrent|cheat|crack|keygen|serial|mailpv|mailpassview|webbrowserpassview|wbpv|netpass|pstpassword|bulletspassview|chromepass|passwordfox|iepv|pspv|wirelesskeyview|dialupass|vncpassview|routerpassview|mspass|operapassview|nirsoft'
$files = foreach ($r in $roots | Where-Object { Test-Path $_ } | Sort-Object -Unique) { Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch $skip } }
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
Sec 'WEB AND FTP SERVER (IIS sites, application pools, FTP logon, files in the site folders)'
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

# ------------------------------------------------------------------------------------------------
Sec 'BROWSERS, CERTIFICATES, EVENT LOGS, UPDATES, MISC'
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
Sec 'MORE PERSISTENCE AND POLICY (hidden tasks, drivers, AppCert, Registry.pol, Chrome profiles, Office, service permissions)'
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
    @(Get-ChildItem "$env:windir\SYSVOL\domain\Policies" -Recurse -Filter Registry.pol -File -ErrorAction SilentlyContinue | ForEach-Object FullName)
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
W '  --- Services whose permissions let non-admins change them (sc sdshow)'
foreach ($s in Get-CimInstance Win32_Service) {
    $sd = (sc.exe sdshow $s.Name 2>$null) -join ''
    foreach ($ace in [regex]::Matches($sd, '\(A;[^;]*;([A-Z]+);;;(WD|AU|BU|IU|AN|S-1-1-0|S-1-5-11|S-1-5-32-545)\)')) {
        $rights = $ace.Groups[1].Value; $pairs = for ($i = 0; $i -lt $rights.Length; $i += 2) { $rights.Substring($i, [Math]::Min(2, $rights.Length - $i)) }
        if (@($pairs | Where-Object { $_ -in 'DC', 'WD', 'WO', 'GA', 'GW' }).Count) { F "Service $($s.Name) can be reconfigured by $($ace.Groups[2].Value) ($rights): $($s.PathName)" }
    }
}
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
W '  --- Same password on several local accounts (LAPS-style reuse; compares password-last-set only, read-only)'
$lu = Get-LocalUser | Where-Object { $_.Enabled -and $_.PasswordLastSet }
$lu | Group-Object { $_.PasswordLastSet.ToString('yyyy-MM-dd HH:mm:ss') } | Where-Object Count -gt 1 | ForEach-Object { W "  set together $($_.Name): $(($_.Group | ForEach-Object Name) -join ', ')" }
W '  --- Event logs: cleared logs, disabled logs, audit-policy changes'
foreach ($q in @(@{ LogName = 'Security'; Id = 1102 }, @{ LogName = 'System'; Id = 104 }, @{ LogName = 'Security'; Id = 4719 })) {
    Get-WinEvent -FilterHashtable $q -ErrorAction SilentlyContinue | ForEach-Object { W "  $($q.LogName) $($_.Id) $($_.TimeCreated) $(($_.Message -split "`n")[0])"; F "Event $($_.Id) in $($q.LogName) at $($_.TimeCreated): $(($_.Message -split "`n")[0])" }
}
Get-WinEvent -ListLog * | Where-Object { -not $_.IsEnabled -and $_.LogName -match 'PowerShell|Sysmon|TaskScheduler/Operational|Windows Defender|Security-Auditing|TerminalServices' } | ForEach-Object { F "Event log disabled: $($_.LogName)" }

# ------------------------------------------------------------------------------------------------
Sec 'EXTRA CHECKS (CP-Extras.ps1: DSRM logon, BITS jobs, Active Setup, open commands, shims, AMSI, SSH keys ...)'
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
Sec 'WHOLE-DRIVE SWEEP (Hunt.ps1: planted, disguised, hidden, media, tools, streams, Recycle Bin, Store apps, extensions)'
$huntPs = Join-Path $PSScriptRoot 'Hunt.ps1'
if (Test-Path -LiteralPath $huntPs) {
    $before = @(Get-Content -LiteralPath $out -Encoding utf8).Count
    try { & $huntPs -Out $out -NoOpen | Out-Null } catch { $script:cur.Errors++; $script:cur.Note = "$($_.Exception.Message)".Trim() }
    # the sweep marks its findings with !! : they go into the FLAGS list too
    $hl = @(Get-Content -LiteralPath $out -Encoding utf8 | Select-Object -Skip $before)
    $hl | Where-Object { $_ -match '^\s+!! ' } | ForEach-Object { $flags.Add('Hunt: ' + ($_ -replace '^\s+!! ', '').Trim()) }
    $hf = @($hl | Where-Object { $_ -match '^\s+\(a step failed: ' })
    if ($hf.Count) { $script:cur.Errors += $hf.Count; if (-not $script:cur.Note) { $script:cur.Note = ($hf[0] -replace '^\s+\(a step failed: |\)$', '') } }
    if (-not ($hl -match '^=== DONE in ')) { $script:cur.Errors++; if (-not $script:cur.Note) { $script:cur.Note = 'the sweep did not reach its end' } }
} else { W "  SKIPPED: $huntPs is not next to this script"; $script:cur.Note = 'skipped: Hunt.ps1 missing' }

Sec 'NEVER TOUCH (scoring client, README requirements) - leave these exactly as they are'
foreach ($p in 'C:\CyberPatriot', "$env:ProgramFiles\CyberPatriot", "${env:ProgramFiles(x86)}\CyberPatriot") { if (Test-Path -LiteralPath $p) { W "  folder $p" } }
Get-CimInstance Win32_Service | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match 'CCSClient|CyberPatriot' } | ForEach-Object { W "  service $($_.Name) [$($_.State)] $($_.PathName)" }
Get-Process | Where-Object { "$($_.Path)" -match 'CCSClient|CyberPatriot' } | ForEach-Object { W "  process $($_.Name) $($_.Path)" }
Get-ScheduledTask | Where-Object { "$($_.TaskName) $($_.Actions.Execute)" -match 'CCSClient|CyberPatriot' } | ForEach-Object { W "  task $($_.TaskPath)$($_.TaskName)" }
$mp = Get-MpPreference; foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) { if ("$x" -match $ScoringExclusionRx) { W "  Defender exclusion $x (the scoring software's own - keep)" } }
Get-ChildItem ([Environment]::GetFolderPath('CommonDesktopDirectory')), ([Environment]::GetFolderPath('Desktop')) -Filter '*README*' -Force | ForEach-Object { W "  README $($_.FullName) - everything it requires stays" }

# ------------------------------------------------------------------------------------------------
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
Start-Process notepad.exe $out
