# Check of Full-Audit.ps1's machine role and user rights: the role comes from the registry when WMI does not answer, and rights
# held by broad groups (log on as a service, impersonate for remote sessions) are flagged while Windows' own holders are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditRights.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$text = Get-Content -LiteralPath $Audit -Raw
$roleBlock = [regex]::Match($text, '(?ms)^\$Role = .*?^\$IsServer = [^\r\n]*'); $rights = [regex]::Match($text, "(?ms)^\`$dangerous = .*?(?=^foreach \(\`$k in 'SeDenyNetworkLogonRight')")
if (-not $roleBlock.Success -or -not $rights.Success) { throw 'role or user rights block not found in Full-Audit.ps1' }
function Get-ItemProperty { if ($script:type) { [pscustomobject]@{ ProductType = $script:type } } }
foreach ($c in @('LanmanNT', $null, $true, $true), @('ServerNT', $null, $false, $true), @('WinNT', $null, $false, $false), @($null, 2, $true, $true), @($null, 1, $false, $false)) {
    $script:type = $c[0]; $OS = if ($c[1]) { [pscustomobject]@{ ProductType = $c[1] } }; . ([scriptblock]::Create($roleBlock.Value))
    if ([bool]$IsDC -ne $c[2] -or [bool]$IsServer -ne $c[3]) { throw "registry '$($c[0])', WMI '$($c[1])': domain controller $IsDC, server $IsServer" }
}
function W($t) { }
function F($t) { $script:flags += "$t" }
function SidName($s) { "$s".Trim() }
$script:flags = @(); $sp = @{ SeServiceLogonRight = 'NT SERVICE\ALL SERVICES,CORP\svc-db,Everyone'; SeDelegateSessionUserImpersonatePrivilege = 'BUILTIN\Administrators,CORP\eve'; SeDebugPrivilege = 'BUILTIN\Administrators' }
. ([scriptblock]::Create($rights.Value))
$want = 'User right SeDelegateSessionUserImpersonatePrivilege granted to CORP\eve|User right SeServiceLogonRight granted to Everyone'
if (($script:flags -join '|') -ne $want) { throw "flags: $($script:flags -join ' | ')" }
$script:flags = @(); foreach ($n in 'CORP\Domain Users', 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users') { $sp = @{ SeServiceLogonRight = $n }; . ([scriptblock]::Create($rights.Value)) }
if ($script:flags.Count -ne 3) { throw "a broad group that may log on as a service is not flagged: $($script:flags -join ' | ')" }
$script:flags = @(); $sp = @{ SeServiceLogonRight = 'NT SERVICE\ALL SERVICES,CORP\Backup Users'; SeDelegateSessionUserImpersonatePrivilege = 'BUILTIN\Administrators' }; . ([scriptblock]::Create($rights.Value))
if ($script:flags.Count) { throw "ordinary holders flagged: $($script:flags -join ' | ')" }
'Full-Audit role and user rights: the role is known without WMI, broad groups flagged, Windows'' own holders not'
