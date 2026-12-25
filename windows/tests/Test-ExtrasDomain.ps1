# Check of DcAdmins, DcUsers and DcDirectory in CP-Extras.ps1 with a directory that exists only in memory: README accounts, the
# built-in Administrator under another name, a kept Guest and README groups stay; a failed removal is not called done; rights to copy
# the password hashes are found for groups too, and only the planted entry is removed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasDomain.ps1   (no admin rights, no domain, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$dom = 'S-1-5-21-9-9-9'; $oldUser = $env:USERNAME; $env:USERNAME = 'operator'
function New-Obj($n, $rid, $c = 'user', $primary = 513) { [pscustomobject]@{ SamAccountName = $n; SID = "$dom-$rid"; objectClass = $c; PrimaryGroupID = $primary; Enabled = $true } }
function Get-ADDomain { [pscustomobject]@{ DistinguishedName = 'DC=example,DC=test'; NetBIOSName = 'EX' } }
function Get-ADGroupMember { [CmdletBinding()] param([Parameter(Position = 0)]$Identity) $script:Member[$Identity] }
function Remove-ADGroupMember { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Position = 0)]$Identity, $Members)
    if ($Members.SamAccountName -eq 'locked') { Write-Error 'Access is denied'; return }
    if ($Members.PrimaryGroupID -eq 512) { Write-Error 'The group is the primary group of the user'; return }
    $script:Member[$Identity] = @($script:Member[$Identity] | Where-Object { $_.SamAccountName -ne $Members.SamAccountName }) }
function Add-ADGroupMember { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Members) }
function Get-ADGroup { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Filter, $Properties)
    if ($Filter) { New-Obj 'Domain Users' 513 'group'; New-Obj 'Domain Admins' 512 'group'; New-Obj 'DnsAdmins' 1101 'group'; New-Obj 'helpdesk' 1201 'group'; New-Obj 'Exchange Windows Permissions' 1202 'group' } else { New-Obj $Identity 512 'group' } }
function Get-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Filter, $LDAPFilter, $Properties)
    if ($Identity) { return $script:Accounts | Where-Object { $_.SamAccountName -eq $Identity } }; if ($Filter -in '*', 'Enabled -eq $true') { $script:Accounts | Where-Object { $_.Enabled } } }
function Set-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Replace) $Identity.PrimaryGroupID = $Replace.primaryGroupID }
function Disable-ADAccount { [CmdletBinding()] param([Parameter(Position = 0)]$Identity) $Identity.Enabled = $false }
try {
    $jdoe = New-Obj 'jdoe' 1105 'user' 512
    $script:Accounts = @((New-Obj 'alice' 1101), (New-Obj 'bob' 1102), (New-Obj 'boss' 500), (New-Obj 'Guest' 501), (New-Obj 'operator' 1110), (New-Obj 'locked' 1104), $jdoe)
    $script:Member = @{ 'Domain Admins' = @((New-Obj 'boss' 500), (New-Obj 'alice' 1101), (New-Obj 'operator' 1110), $jdoe, (New-Obj 'locked' 1104), (New-Obj 'IT Admins' 1200 'group'), (New-Obj 'Domain Users' 513 'group')); 'Enterprise Admins' = @(); 'Schema Admins' = @() }
    $script:Accounts += New-Obj 'erin' 1106; $script:Member['Schema Admins'] = @((New-Obj 'erin' 1106), (New-Obj 'jdoe' 1105))
    $Cfg.KeepGuest = $true; $Cfg.Groups = @{ 'IT Admins' = @('alice'); 'Schema Admins' = @('erin') }
    Repair-Extra DcAdmins
    $left = @($script:Member['Domain Admins'] | ForEach-Object SamAccountName | Sort-Object) -join ','
    Check ($left -eq 'alice,boss,IT Admins,locked,operator') "Domain Admins afterwards: $left"
    Check ((Test-Did '^\+ Removed jdoe') -and (Test-Did '^\+ Removed Domain Users')) 'a member with it as primary group and a planted group are removed'
    Check (-not (Test-Did '^\+ .*locked') -and (Test-Did '^! .*locked.*denied')) 'a refused removal is reported as refused'
    Check (Test-Did '^! .*IT Admins') 'a README group in it is reported'
    Check ("$($script:Member['Schema Admins'] | ForEach-Object SamAccountName)" -eq 'erin') 'a member the README Groups lists stays'
    $script:Accounts += (New-Obj 'svc-db' 1120), (New-Obj 'svc-odd' 1121)   # the Users step of the run keeps the account of a required service: so does this fix
    function Get-DcRunAsAccounts { [pscustomobject]@{ Name = 'svc-db'; Needed = $true }; [pscustomobject]@{ Name = 'svc-odd'; Needed = $false } }
    Repair-Extra DcUsers
    $on = @($script:Accounts | Where-Object Enabled | ForEach-Object SamAccountName | Sort-Object) -join ','
    Check ($on -eq 'alice,bob,boss,erin,Guest,operator,svc-db') "enabled afterwards: $on"
    Check (-not (Find-Extra DcUsers)) 'nothing is found afterwards'
    $c = $Cfg; $Cfg = $null; Check (@(Find-Extra DcAdmins).Count -eq 2 -and @(Find-Extra DcUsers).Count -gt 3) 'without a config (the forensics report) both list everybody'; $Cfg = $c
    $Cfg.KeepGuest = $false; Check ((Find-Extra DcUsers) -eq 'Guest') 'Guest is found when the README does not keep it'

    # entries on the domain root and AdminSDHolder
    function Import-Module { [CmdletBinding()] param([Parameter(Position = 0)]$Name) }
    function New-Ace($Who, $Rights, $Type = '00000000-0000-0000-0000-000000000000') { [pscustomobject]@{ IdentityReference = $Who; ActiveDirectoryRights = $Rights; ObjectType = $Type; AccessControlType = 'Allow'; IsInherited = $false; PropagationFlags = 'None' } }
    $getAll = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'; $changePw = 'ab721a53-1e2f-11d0-9819-00aa0040529b'
    $script:Accounts = @((New-Obj 'boss' 500), (New-Obj 'Administrator' 500), (New-Obj 'mallory' 1300), (New-Obj 'MSOL_0a1b' 1301))
    $root = @((New-Ace 'EX\Domain Admins' 'GenericAll'), (New-Ace 'EX\Domain Controllers' 'ExtendedRight' $getAll), (New-Ace 'NT AUTHORITY\Authenticated Users' 'GenericRead'), (New-Ace 'NT AUTHORITY\Authenticated Users' 'ExtendedRight' '280f369c-67c7-438e-ae98-1d46f3c6f541'), (New-Ace 'EX\DnsAdmins' 'GenericAll'))
    $planted = @((New-Ace 'EX\mallory' 'ExtendedRight'), (New-Ace 'EX\helpdesk' 'ExtendedRight' $getAll), (New-Ace 'EX\Domain Users' 'ExtendedRight' $getAll), (New-Ace 'NT AUTHORITY\Authenticated Users' 'ExtendedRight' $getAll), (New-Ace 'Everyone' 'WriteDacl'))
    $product = @((New-Ace 'EX\MSOL_0a1b' 'ExtendedRight' $getAll), (New-Ace 'EX\Exchange Windows Permissions' 'WriteDacl'))
    $below = New-Ace 'EX\helpdesk' 'GenericAll'; $below.PropagationFlags = 'InheritOnly'; $product += $below   # help desk staff who manage the users
    $sdRoot = @((New-Ace 'EX\Domain Admins' 'WriteDacl'), (New-Ace 'Everyone' 'ExtendedRight' $changePw), (New-Ace 'NT AUTHORITY\Authenticated Users' 'GenericRead'))
    $sdPlanted = @((New-Ace 'EX\mallory' 'ReadProperty'), (New-Ace 'EX\helpdesk' 'GenericAll'), (New-Ace 'Everyone' 'GenericAll'))
    function New-Acl($List) { $o = [pscustomobject]@{ Access = [Collections.ArrayList]@($List) }
        Add-Member -InputObject $o ScriptMethod RemoveAccessRuleSpecific { param($a) $this.Access.Remove($a) }
        Add-Member -InputObject $o ScriptMethod RemoveAccessRule { param($a) foreach ($x in @($this.Access)) { if ($x.IdentityReference -eq $a.IdentityReference) { $this.Access.Remove($x) } } }; $o }
    $script:Acl = @{ 'AD:\DC=example,DC=test' = (New-Acl ($root + $planted + $product)); 'AD:\CN=AdminSDHolder,CN=System,DC=example,DC=test' = (New-Acl ($sdRoot + $sdPlanted)); 'AD:\CN=alice' = (New-Acl ($sdRoot + $sdPlanted)) }
    function Get-Acl { [CmdletBinding()] param([Parameter(Position = 0)]$Path) $script:Acl[$Path] }
    function Set-Acl { [CmdletBinding()] param([Parameter(Position = 0)]$Path, [Parameter(Position = 1)]$AclObject) if ($script:Refuse) { Write-Error 'Access is denied' } }
    function Get-ADRootDSE { [pscustomobject]@{ rootDomainNamingContext = 'DC=example,DC=test' } }
    function Get-ADObject { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $LDAPFilter, $Properties) if ($LDAPFilter -match 'adminCount') { [pscustomobject]@{ DistinguishedName = 'CN=alice' } } }
    function Set-ADObject { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Replace, $Clear) }
    $f = Find-Extra DcDirectory
    foreach ($w in 'mallory', 'helpdesk', 'Domain Users', 'Authenticated Users', 'Everyone') { Check ($f -match "$w may copy every password hash") "DCSync is found for $w" }
    foreach ($w in 'mallory', 'helpdesk', 'Everyone') { Check ($f -match "AdminSDHolder grants .* to (user )?(EX\\)?$w ") "AdminSDHolder rights are found for $w" }
    Check (@($f -match 'helpdesk controls objects below').Count -eq 1 -and -not ($f -match 'helpdesk may copy.*GenericAll')) 'a delegation for the objects below is not called DCSync'
    Check (-not ($f -match 'Domain Admins|Domain Controllers|DnsAdmins')) "Windows' own holders are not: $($f -join ' / ')"
    Repair-Extra DcDirectory
    function Get-Left($p) { @($script:Acl[$p].Access | ForEach-Object { "$($_.IdentityReference) $($_.ActiveDirectoryRights) $($_.ObjectType)" }) -join '; ' }
    function Get-Want($l) { @($l | ForEach-Object { "$($_.IdentityReference) $($_.ActiveDirectoryRights) $($_.ObjectType)" }) -join '; ' }
    Check ((Get-Left 'AD:\DC=example,DC=test') -eq (Get-Want ($root + $product))) "domain root afterwards: $(Get-Left 'AD:\DC=example,DC=test')"
    foreach ($p in 'AD:\CN=AdminSDHolder,CN=System,DC=example,DC=test', 'AD:\CN=alice') { Check ((Get-Left $p) -eq (Get-Want $sdRoot)) "$p afterwards: $(Get-Left $p)" }
    Check ((Test-Did '^! .*MSOL_0a1b') -and (Test-Did '^! .*helpdesk controls objects below')) 'the directory sync account and the delegation are reported'
    $script:Refuse = $true; $script:Acl['AD:\CN=AdminSDHolder,CN=System,DC=example,DC=test'] = New-Acl ($sdRoot + $sdPlanted); Repair-Extra DcDirectory; $script:Refuse = $false
    Check ((Test-Did '^! Could not remove .*AdminSDHolder') -and -not (Test-Did '^\+ Removed .*AdminSDHolder')) 'a refused change of permissions is reported as refused'

    # service names and delegation: gone from an ordinary account, kept (and reported) on the one a required service runs as
    $script:Spn = @('svc-db', 'svc-odd' | ForEach-Object { New-Obj $_ 1130 | Add-Member NoteProperty ServicePrincipalName @("MSSQLSvc/$_") -PassThru }); $script:Cleared = @()
    function Get-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Filter, $LDAPFilter, $Properties) if ("$Filter$LDAPFilter" -match 'servicePrincipalName|DelegateTo|TrustedForDelegation') { $script:Spn } }
    function Set-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $ServicePrincipalNames, $Clear) $script:Cleared += "$($Identity.SamAccountName) $(if ($Clear) { $Clear } else { 'spn' })" }
    function Set-ADAccountControl { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $TrustedForDelegation, $TrustedToAuthForDelegation, $DoesNotRequirePreAuth) if ($null -ne $TrustedForDelegation) { $script:Cleared += "$($Identity.SamAccountName) trust" } }
    Repair-Extra DcDirectory
    Check (-not ($script:Cleared -match '^svc-db')) "the account of a required service lost: $($script:Cleared -match '^svc-db' -join ', ')"
    foreach ($w in 'spn', 'trust', 'msDS-AllowedToDelegateTo') { Check ($script:Cleared -contains "svc-odd $w") "an ordinary account keeps $w" }
    Check ((Test-Did '^! Service principal names of svc-db kept') -and (Test-Did '^! Delegation of svc-db kept')) 'what stays is not reported'
} finally { $env:USERNAME = $oldUser }
Complete-Test 'Domain controller: README and built-in accounts stay, refused changes are reported, planted directory rights go'
