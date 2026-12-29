# A share that stays (the README names it, or KeepShares) but lets Everyone, Anonymous or Guests change it is closed: those go from
# its share permissions and from the write entries of its folder, the accounts the README names for the share get Change (else the
# config's Admins and Users), Administrators keep Full. A kept share nobody else can change, a share in config Shares and Windows'
# own shares are left alone; nothing is deleted.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitKeptShares.ps1   (no admin rights; stand-in shares and permissions)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-keptshares-$PID"
$dir = { param($n) [IO.Path]::Combine([string[]](@($TestDrive) + ($n -split '\\'))) }
foreach ($d in 'Drawings\old', 'Projects', 'Handbook', 'Archive') { [void][IO.Directory]::CreateDirectory((& $dir $d)) }
. (Join-Path $P 'Common.ps1'); . ([scriptblock]::Create((Get-ToolkitSource))); Initialize-Toolkit; Set-TestRoots $TestDrive
trap { [Console]::Out.WriteLine("FAILED: $_"); [IO.Directory]::Delete($TestDrive, $true); exit 1 }
$Readme = [IO.Path]::Combine($TestDrive, 'README.html')
[IO.File]::WriteAllText($Readme, '<p>The Projects share must stay: alice works in it every day.</p><p>bob must not have access to the Projects share.</p>')
$script:Cfg = @{ ReadmePath = $Readme; Admins = @('ann'); Users = @('alice', 'bob'); Groups = @{}; Shares = @(@{ Name = 'Handbook'; Path = (& $dir 'Handbook') }); KeepShares = @('Drawings', 'Archive'); KeepPaths = @(); RequiredApps = @() }
$script:KeepShares = '^([A-Z]\$|ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL|Handbook|Drawings|Archive)$'   # as Use-CpConfig sets it
$script:AdminGrp = 'Administrators'
function Get-LocalGroup { throw 'no local groups here' }

$script:Shares = @(
    [pscustomobject]@{ Name = 'ADMIN$'; Path = 'C:\Windows' }
    [pscustomobject]@{ Name = 'Drawings'; Path = (& $dir 'Drawings') }
    [pscustomobject]@{ Name = 'Projects'; Path = (& $dir 'Projects') }
    [pscustomobject]@{ Name = 'Handbook'; Path = (& $dir 'Handbook') }
    [pscustomobject]@{ Name = 'Archive'; Path = (& $dir 'Archive') })
$acc = { param($a, $r, $t = 'Allow') [pscustomobject]@{ AccountName = $a; AccessRight = $r; AccessControlType = $t } }
$script:ShareAcc = @{
    'ADMIN$' = @(& $acc 'Everyone' 'Full')
    'Drawings' = @((& $acc 'Everyone' 'Full'), (& $acc 'BUILTIN\Administrators' 'Full'))
    'Projects' = @((& $acc 'Everyone' 'Read'), (& $acc 'BUILTIN\Guests' 'Change'))
    'Handbook' = @(& $acc 'Everyone' 'Full')
    'Archive' = @((& $acc 'Everyone' 'Read'), (& $acc 'BUILTIN\Administrators' 'Full')) }
$ace = { param($who, $rights, $inh = $false) [pscustomobject]@{ IdentityReference = $who; FileSystemRights = [Security.AccessControl.FileSystemRights]$rights; AccessControlType = 'Allow'; IsInherited = $inh } }
$admin = & $ace 'BUILTIN\Administrators' 'FullControl'
$script:Acl = @{
    (& $dir 'Drawings') = @($admin, (& $ace 'Everyone' 'Modify'))
    (& $dir 'Drawings\old') = @($admin, (& $ace 'Everyone' 'Modify' $true), (& $ace 'NT AUTHORITY\ANONYMOUS LOGON' 'Write'))
    (& $dir 'Projects') = @($admin, (& $ace 'Everyone' 'FullControl' $true))
    (& $dir 'Handbook') = @($admin, (& $ace 'Everyone' 'FullControl'))
    (& $dir 'Archive') = @($admin, (& $ace 'Everyone' 'ReadAndExecute')) }
function Get-Acl { [CmdletBinding()] param([string]$LiteralPath) [pscustomobject]@{ Access = $script:Acl[$LiteralPath.TrimEnd('\', '/')] } }
function Get-SmbShare { [CmdletBinding()] param() $script:Shares }
function Get-SmbShareAccess { [CmdletBinding()] param($Name) $script:ShareAcc[$Name] }
$script:Calls = [Collections.Generic.List[string]]::new()
function Revoke-SmbShareAccess { [CmdletBinding()] param($Name, $AccountName, [switch]$Force) $script:Calls.Add("revoke $Name $AccountName") }
function Unblock-SmbShareAccess { [CmdletBinding()] param($Name, $AccountName, [switch]$Force) $script:Calls.Add("unblock $Name $AccountName") }
function Grant-SmbShareAccess { [CmdletBinding()] param($Name, $AccountName, $AccessRight, [switch]$Force) $script:Calls.Add("grant $Name $AccountName $AccessRight") }
function icacls { $script:Calls.Add("icacls $($args -join ' ')"); $global:LASTEXITCODE = 0 }
function Remove-SmbShare { throw 'a kept share was removed' }
function Remove-Item { throw 'something under a share was deleted' }

Repair-OpenKeptShares
$c = @($script:Calls); $d = & $dir 'Drawings'; $p = & $dir 'Projects'
$ev, $an = if ($env:OS -eq 'Windows_NT') { '*S-1-1-0', '*S-1-5-7' } else { 'Everyone', 'NT AUTHORITY\ANONYMOUS LOGON' }   # names are translated to SIDs only on Windows
$want = @(
    'revoke Drawings Everyone', 'grant Drawings ann Change', 'grant Drawings alice Change', 'grant Drawings bob Change', 'grant Drawings Administrators Full',
    "icacls $d /remove:g $ev /Q", "icacls $([IO.Path]::Combine($d, 'old')) /remove:g $an /Q", "icacls $d /grant ann:(OI)(CI)M /Q", "icacls $d /grant alice:(OI)(CI)M /Q",
    "icacls $d /grant *S-1-5-32-544:(OI)(CI)F /Q",
    'revoke Projects Everyone', 'revoke Projects BUILTIN\Guests', 'grant Projects alice Change', 'grant Projects Administrators Full',
    "icacls $p /inheritance:d /Q", "icacls $p /remove:g $ev /Q", "icacls $p /grant alice:(OI)(CI)M /Q")
foreach ($w in $want) { if ($w -notin $c) { throw "missing: $w`n  calls: $($c -join ' | ')" } }
# the README names alice for Projects (bob only in a sentence that keeps him out): nobody else gets Change there
if (@($c | Where-Object { $_ -match '^grant Projects (ann|bob)|^icacls .*Projects /grant (ann|bob)' }).Count) { throw "Projects: Change for an account the README does not name for it: $($c -join ' | ')" }
# the inherited Everyone entry under Drawings goes with the folder's own entry, not by itself
if (@($c | Where-Object { $_ -like "icacls $([IO.Path]::Combine($d, 'old')) /remove:g $ev*" }).Count) { throw 'an inherited entry was removed on its own' }
# Handbook (config Shares: Set-ReadmeShare), Archive (Everyone can only read) and ADMIN$ (Windows' own) are not touched
if (@($c | Where-Object { $_ -match 'Handbook|Archive|ADMIN\$' }).Count) { throw "a share that was not open, or is set elsewhere, was changed: $($c -join ' | ')" }
if (-not @($script:Out | Where-Object { $_ -match '^\[!\] Share Drawings .*closed' }).Count) { throw "no warning for the report: $($script:Out -join ' | ')" }
if (-not @($script:Out | Where-Object { $_ -match '^\[\+\] Share Projects: removed Allow Change for BUILTIN\\Guests' }).Count) { throw "the change is not in the output: $($script:Out -join ' | ')" }
[IO.Directory]::Delete($TestDrive, $true)
'Kept shares: an open kept share is closed, Change for the README''s (or the listed) accounts, the others left alone'
