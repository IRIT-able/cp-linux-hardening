# Kept shares, the finer rules: the share right and the folder right together (the smaller counts), read-only README sentences,
# Deny entries that protect, a drive root or Windows folder, the accounts of a service that uses the folder, links in the share, and
# accounts a README sentence keeps out of the share or in it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitKeptSharesMore.ps1   (no admin rights; stand-in shares and permissions)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-keptshares2-$PID"
$dir = { param($n) [IO.Path]::Combine([string[]](@($TestDrive) + ($n -split '\\'))) }
foreach ($d in 'Public', 'Notes', 'Library', 'Scans', 'Web', 'Ftp', 'Plans', 'Outside', 'Reports', 'Ledger', 'Forms', 'Desk') { [void][IO.Directory]::CreateDirectory((& $dir $d)) }
. (Join-Path $P 'Common.ps1'); . ([scriptblock]::Create((Get-ToolkitSource))); Initialize-Toolkit; Set-TestRoots $TestDrive
# The link goes first, as itself: Windows PowerShell cannot delete a folder tree with a junction in it.
function Remove-TestTree { if ($link -and [IO.Directory]::Exists($link)) { [IO.Directory]::Delete($link, $false) }; [IO.Directory]::Delete($TestDrive, $true) }
trap { [Console]::Out.WriteLine("FAILED: $_"); Remove-TestTree; exit 1 }
$link = & $dir 'Plans\out'
$linked = $true
try {
    # Windows: a junction needs no right (a symbolic link does); elsewhere a symbolic link
    if ($IsWindows -or $env:OS -eq 'Windows_NT') { [void](New-Item -ItemType Junction -Path $link -Target (& $dir 'Outside')) }
    else { [void][IO.Directory]::CreateSymbolicLink($link, (& $dir 'Outside')) }
} catch { $linked = $false }
$Readme = [IO.Path]::Combine($TestDrive, 'README.html')
[IO.File]::WriteAllText($Readme, '<p>All users need read-only access to the Library share; alice checks it every day.</p><p>bob must not have access to the Reports share.</p><p>alice must not lose access to the Ledger share.</p><p>Don''t stop bob from using the Forms share.</p><p>Do not block access to the Forms share for bob.</p><p>Nobody except alice may use the Desk share.</p>')
$names = 'Public', 'Notes', 'Library', 'Scans', 'Web', 'Ftp', 'Plans', 'Whole', 'Profiles', 'Reports', 'Ledger', 'Forms', 'Desk'
$script:Cfg = @{ ReadmePath = $Readme; Admins = @('ann'); Users = @('alice', 'bob'); Groups = @{}; Shares = @(); KeepShares = $names; KeepPaths = @(); RequiredApps = @() }
$script:KeepShares = '^([A-Z]\$|ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL|' + ($names -join '|') + ')$'   # as Use-CpConfig sets it
$script:AdminGrp = 'Administrators'
function Get-LocalGroup { throw 'no local groups here' }

$script:Shares = @(foreach ($n in $names) { [pscustomobject]@{ Name = $n; Path = $(switch ($n) { 'Whole' { 'C:\' } 'Profiles' { 'C:\Users' } default { & $dir $n } }) } })
$acc = { param($a, $r, $t = 'Allow') [pscustomobject]@{ AccountName = $a; AccessRight = $r; AccessControlType = $t } }
$full = & $acc 'Everyone' 'Full'
$script:ShareAcc = @{
    'Public' = @(& $acc 'Everyone' 'Read'); 'Notes' = @(& $acc 'Everyone' 'Read'); 'Library' = @($full)
    'Scans' = @($full, (& $acc 'BUILTIN\Guests' 'Full' 'Deny'), (& $acc 'NT AUTHORITY\ANONYMOUS LOGON' 'Full' 'Deny'), (& $acc 'NT AUTHORITY\Authenticated Users' 'Read' 'Deny'))
    'Web' = @($full); 'Ftp' = @($full); 'Plans' = @($full); 'Whole' = @($full); 'Profiles' = @($full); 'Ledger' = @($full); 'Forms' = @($full); 'Desk' = @($full); 'Reports' = @($full, (& $acc 'EXAMPLE\bob' 'Read')) }
$ace = { param($who, $rights, $inh = $false) [pscustomobject]@{ IdentityReference = $who; FileSystemRights = [Security.AccessControl.FileSystemRights]$rights; AccessControlType = 'Allow'; IsInherited = $inh } }
$admin = & $ace 'BUILTIN\Administrators' 'FullControl'; $au = & $ace 'NT AUTHORITY\Authenticated Users' 'Modify' $true   # Windows' normal folder rights
$script:Acl = @{
    (& $dir 'Public') = @($admin, $au); (& $dir 'Notes') = @($admin, $au, (& $ace 'Everyone' 'Modify'))
    (& $dir 'Library') = @($admin, (& $ace 'Everyone' 'FullControl')); (& $dir 'Scans') = @($admin, (& $ace 'Everyone' 'FullControl'))
    (& $dir 'Web') = @($admin, $au); (& $dir 'Ftp') = @($admin, $au); (& $dir 'Plans') = @($admin, (& $ace 'Everyone' 'FullControl'))
    (& $dir 'Reports') = @($admin, (& $ace 'Everyone' 'FullControl'), (& $ace 'EXAMPLE\bob' 'Modify'))
    $link = @($admin, (& $ace 'Everyone' 'FullControl')); (& $dir 'Outside') = @($admin, (& $ace 'Everyone' 'FullControl')) }
function Get-Acl { [CmdletBinding()] param([string]$LiteralPath) [pscustomobject]@{ Access = $script:Acl[$LiteralPath.TrimEnd('\', '/')] } }
function Get-SmbShare { [CmdletBinding()] param() $script:Shares }
function Get-SmbShareAccess { [CmdletBinding()] param($Name) $script:ShareAcc[$Name] }
$script:Calls = [Collections.Generic.List[string]]::new()
function Revoke-SmbShareAccess { [CmdletBinding()] param($Name, $AccountName, [switch]$Force) $script:Calls.Add("revoke $Name $AccountName") }
function Unblock-SmbShareAccess { [CmdletBinding()] param($Name, $AccountName, [switch]$Force) $script:Calls.Add("unblock $Name $AccountName") }
function Grant-SmbShareAccess { [CmdletBinding()] param($Name, $AccountName, $AccessRight, [switch]$Force) $script:Calls.Add("grant $Name $AccountName $AccessRight") }
function icacls { $script:Calls.Add("icacls $($args -join ' ')"); $global:LASTEXITCODE = if ("$args" -match 'ftpsvc') { 5 } else { 0 } }
# IIS: one web site and one FTP site; one service runs a program from the web folder
$web = & $dir 'Web'; $ftpDir = & $dir 'Ftp'
function Invoke-FakeAppCmd {
    switch ($args[1]) {
        'app' { 'APP "Site1/" (applicationPool:Site1Pool)'; 'APP "Ftp1/" (applicationPool:DefaultAppPool)' }
        'site' { 'SITE "Site1" (id:1,bindings:http/*:80:,state:Started)'; 'SITE "Ftp1" (id:2,bindings:ftp/*:21:,state:Started)' }
        'vdir' { "VDIR `"Site1/`" (physicalPath:$web)"; "VDIR `"Ftp1/`" (physicalPath:$ftpDir)" } } }
$script:AppCmd = 'Invoke-FakeAppCmd'
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName)
    [pscustomobject]@{ Name = 'ExampleSvc'; StartMode = 'Auto'; StartName = 'NT AUTHORITY\LocalService'; PathName = "`"$web\bin\example.exe`" -serve" }
    [pscustomobject]@{ Name = 'OtherSvc'; StartMode = 'Auto'; StartName = 'NT AUTHORITY\NetworkService'; PathName = 'C:\Program Files\Other\other.exe' } }
function Remove-SmbShare { throw 'a kept share was removed' }
function Remove-Item { throw 'something under a share was deleted' }

Repair-OpenKeptShares
$c = @($script:Calls); $out = @($script:Out); $fail = [Collections.Generic.List[string]]::new()
$of = { param($n) @($c | Where-Object { $_ -match "^(revoke|unblock|grant) $n " -or $_.Contains((& $dir $n)) }) }
$ev = if ($env:OS -eq 'Windows_NT') { '*S-1-1-0' } else { 'Everyone' }
$auId = if ($env:OS -eq 'Windows_NT') { '*S-1-5-11' } else { 'NT AUTHORITY\Authenticated Users' }

# 1. Everyone Read on the share, Windows' normal folder rights: not open. Only the folder's own Everyone entry: that goes, the share stays.
if (@(& $of 'Public').Count) { $fail.Add("1: a read share on a normal folder was changed: $((& $of 'Public') -join ' | ')") }
$n = & $of 'Notes'
if (@($n | Where-Object { $_ -match '^(revoke|unblock|grant) ' }).Count -or $n -notcontains "icacls $(& $dir 'Notes') /remove:g $ev /Q" -or @($n | Where-Object { $_ -match 'inheritance|/grant|Authenticated' }).Count) { $fail.Add("1: folder-only case: $($n -join ' | ')") }
if (-not @($out | Where-Object { $_ -match 'Share Notes .*share permissions left as they are' }).Count) { $fail.Add('1: the output does not say the share permissions stay') }
# 2. A read-only sentence: Read for Everyone and for alice, Change for nobody
$l = & $of 'Library'
if (@($l | Where-Object { $_ -match ' Change$|\(OI\)\(CI\)M ' }).Count -or $l -notcontains 'grant Library Everyone Read' -or $l -notcontains 'grant Library alice Read') { $fail.Add("2: read-only: $($l -join ' | ')") }
# 3. Deny for Guests and Anonymous stays, Deny for Authenticated Users goes
$s = & $of 'Scans'
if ($s -contains 'unblock Scans BUILTIN\Guests' -or $s -contains 'unblock Scans NT AUTHORITY\ANONYMOUS LOGON' -or $s -notcontains 'unblock Scans NT AUTHORITY\Authenticated Users') { $fail.Add("3: deny: $($s -join ' | ')") }
# 4. A drive root and C:\Users: the share changes, the folder never; a red line says so
if (@($c | Where-Object { $_ -match '^icacls C:(\\(Users)?)?( |$)' }).Count -or $c -notcontains 'revoke Whole Everyone' -or $c -notcontains 'revoke Profiles Everyone') { $fail.Add("4: drive root: $(@($c | Where-Object { $_ -match 'Whole|Profiles|icacls C:' }) -join ' | ')") }
if (@($out | Where-Object { $_ -cmatch '^\s*\[!\] Share (Whole|Profiles): .*rights NOT' }).Count -ne 2) { $fail.Add('4: no error line for the drive root or C:\Users') }
# 5. The web folder: the app pool and the service's account get Modify before Authenticated Users goes; the FTP folder's grant fails, so its Authenticated Users stays
$w = @(& $of 'Web'); $iPool = [array]::IndexOf($w, "icacls $web /grant IIS AppPool\Site1Pool:(OI)(CI)M /Q"); $iSvc = [array]::IndexOf($w, "icacls $web /grant NT AUTHORITY\LocalService:(OI)(CI)M /Q"); $iAu = [array]::IndexOf($w, "icacls $web /remove:g $auId /Q")
if ($iPool -lt 0 -or $iSvc -lt 0 -or $iAu -lt 0 -or $iPool -gt $iAu -or $iSvc -gt $iAu -or @($w | Where-Object { $_ -match 'NetworkService' }).Count) { $fail.Add("5: web folder: $($w -join ' | ')") }
$f = @(& $of 'Ftp')
if ($f -notcontains "icacls $ftpDir /grant NT SERVICE\ftpsvc:(OI)(CI)M /Q" -or @($f | Where-Object { $_ -match "/remove:g $([regex]::Escape($auId))|inheritance" }).Count) { $fail.Add("5: ftp folder: $($f -join ' | ')") }
# 6. A link in the share is not followed
if ($linked) { if (@($c | Where-Object { $_.Contains($link) -or $_.Contains((& $dir 'Outside')) }).Count) { $fail.Add("6: the link out of the share was followed: $(@($c | Where-Object { $_ -match 'Plans|Outside' }) -join ' | ')") } }
else { 'note: case 6 skipped (no junction or symbolic link could be made)' }

# 7. A sentence that keeps bob out: no Change or Read for him from the fallback, his own entries go from the share and the folder
$r = @(& $of 'Reports'); $rp = & $dir 'Reports'
if (@($r | Where-Object { $_ -match '^grant Reports .*bob|/grant .*bob' }).Count -or $r -notcontains 'grant Reports alice Change' -or $r -notcontains 'grant Reports ann Change' -or
    $r -notcontains 'revoke Reports EXAMPLE\bob' -or $r -notcontains "icacls $rp /remove:g EXAMPLE\bob /Q") { $fail.Add("7: kept out: $($r -join ' | ')") }
if (-not @($out | Where-Object { $_ -match 'Share Reports: the README keeps bob out' }).Count) { $fail.Add('7: the output does not say bob is kept out') }

# 8. "must not lose access", "don't stop bob" and "do not block access ... for bob" keep the named account in; "nobody except alice" takes nobody out and is a red line
$g = { param($n) @(& $of $n | Where-Object { $_ -match "^grant $n \w+ Change$" } | ForEach-Object { ($_ -split ' ')[2] }) -join ',' }
if ((& $g 'Ledger') -ne 'alice' -or @(& $of 'Ledger' | Where-Object { $_ -match 'alice' -and $_ -match 'revoke|remove' }).Count) { $fail.Add("8: must not lose access: $((& $of 'Ledger') -join ' | ')") }
if ((& $g 'Forms') -ne 'bob') { $fail.Add("8: don't stop: $((& $of 'Forms') -join ' | ')") }
if ((& $g 'Desk') -ne 'alice' -or -not @($out | Where-Object { $_ -cmatch '^\s*\[!\] Share Desk: .*decide by hand' }).Count) { $fail.Add("8: except: $((& $of 'Desk') -join ' | ')") }

Remove-TestTree
if ($fail.Count) { $fail | ForEach-Object { [Console]::Out.WriteLine("FAILED: $_") }; exit 1 }
'Kept shares, finer rules: share and folder right together, read-only, protecting Deny, drive roots, service accounts, links, accounts kept out or kept in'
