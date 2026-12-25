# Check of Full-Audit.ps1's directory permissions: replication rights, full control and write rights are flagged for everybody
# Windows does not give them to, broad groups and look-alike names included; a stock domain's own entries and Deny entries are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditAdRights.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$m = [regex]::Match($src, '(?ms)^    \$AdClassNames = @\{.*?(?=^    Sec ''GROUP POLICY'')')
if (-not $m.Success) { throw 'directory permission block not found in Full-Audit.ps1' }
$block = [scriptblock]::Create($m.Value)
$dn = 'DC=example,DC=internal'; $none = '00000000-0000-0000-0000-000000000000'
function F($t) { $script:flags += "$t" }
function Import-Module { }
function Get-ADOrganizationalUnit { foreach ($o in 'Domain Controllers', 'Staff') { [pscustomobject]@{ DistinguishedName = "OU=$o,$dn" } } }
function Get-Acl([string]$Path) { if ($Path -eq "AD:CN=Users,$dn" -and $script:hide) { return }; [pscustomobject]@{ Access = @($script:aces[$Path -replace '^AD:']) } }
function Ace([string]$Who, [string]$Rights, [string]$Type = $none, [string]$Kind = 'Allow', [bool]$Inherited = $false) { [pscustomobject]@{ IdentityReference = $Who; ActiveDirectoryRights = $Rights; ObjectType = $Type; AccessControlType = $Kind; IsInherited = $Inherited } }
$all = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'; $get = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
$au = 'NT AUTHORITY\Authenticated Users'

# a stock domain
$script:hide = $false
$script:aces = @{
    $dn = @((Ace 'Everyone' 'ReadProperty'), (Ace $au 'GenericRead'), (Ace $au 'ExtendedRight' '05c74c5e-4deb-43b4-bd9f-86664c2a7fd5'), (Ace $au 'ExtendedRight' 'ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501'), (Ace $au 'ExtendedRight' '280f369c-67c7-438e-ae98-1d46f3c6f541'),
        (Ace 'BUILTIN\Administrators' 'ExtendedRight' $all), (Ace 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS' 'ExtendedRight' $get), (Ace 'EXAMPLE\Domain Controllers' 'ExtendedRight' $all), (Ace 'EXAMPLE\Enterprise Read-only Domain Controllers' 'ExtendedRight' $get),
        (Ace 'NT AUTHORITY\SYSTEM' 'GenericAll'), (Ace 'EXAMPLE\Domain Admins' 'CreateChild, Self, WriteProperty, ExtendedRight, GenericRead, WriteDacl, WriteOwner'), (Ace 'EXAMPLE\Enterprise Admins' 'GenericAll'),
        (Ace 'NT AUTHORITY\SELF' 'ReadProperty, WriteProperty, ExtendedRight' '91e647de-d96f-4b70-9557-d63ff4f3ccd8'), (Ace 'CREATOR OWNER' 'Self' '9b026da6-0d3c-465c-8bee-5199d7165cba'), (Ace 'EXAMPLE\Key Admins' 'ReadProperty, WriteProperty' '5b47d60f-6090-40b2-9f37-2a4de88f3063'),
        (Ace 'BUILTIN\Incoming Forest Trust Builders' 'ExtendedRight' 'e2a36dc9-ae17-47c3-b58b-be34c55ba633'), (Ace 'BUILTIN\Pre-Windows 2000 Compatible Access' 'ListChildren, ReadProperty, ListObject'), (Ace 'Everyone' 'DeleteTree, Delete' $none 'Deny'))
    "CN=AdminSDHolder,CN=System,$dn" = @((Ace 'Everyone' 'ExtendedRight' 'ab721a53-1e2f-11d0-9819-00aa0040529b'), (Ace 'EXAMPLE\Cert Publishers' 'ReadProperty, WriteProperty' 'bf967a7f-0de6-11d0-a285-00aa003049e2'), (Ace 'BUILTIN\Terminal Server License Servers' 'ReadProperty, WriteProperty' '6db69a1c-9422-11d1-aebd-0000f80367c1'), (Ace 'BUILTIN\Windows Authorization Access Group' 'ReadProperty' '46a9b11d-60ae-405a-b7e8-ff8a58d456d2'))
    "CN=Users,$dn" = @((Ace 'BUILTIN\Account Operators' 'CreateChild, DeleteChild' 'bf967aba-0de6-11d0-a285-00aa003049e2'), (Ace 'BUILTIN\Print Operators' 'CreateChild, DeleteChild' 'bf967aa8-0de6-11d0-a285-00aa003049e2'))
    "OU=Domain Controllers,$dn" = @((Ace $au 'GenericRead'), (Ace 'EXAMPLE\Domain Admins' 'GenericAll')); "OU=Staff,$dn" = @((Ace 'Everyone' 'DeleteTree, Delete' $none 'Deny')) }
$script:flags = @(); . $block
if ($script:flags) { throw "stock entries flagged: $($script:flags -join ' | ')" }

# rights that do not belong there
$script:hide = $true
$script:aces = @{
    $dn = @((Ace $au 'GenericAll'), (Ace $au 'ExtendedRight' $all), (Ace 'Everyone' 'WriteDacl'), (Ace 'EXAMPLE\svc_exchange' 'ExtendedRight' $all), (Ace 'EXAMPLE\Site Administrators' 'GenericAll'), (Ace 'EXAMPLE\backupsystem' 'WriteDacl'),
        (Ace 'BUILTIN\Account Operators' 'WriteOwner'), (Ace 'EXAMPLE\Key Admins' 'GenericAll'), (Ace 'EXAMPLE\helpdesk' 'GenericAll' $none 'Deny'))
    "CN=AdminSDHolder,CN=System,$dn" = @(, (Ace $au 'ExtendedRight'))
    "OU=Domain Controllers,$dn" = @((Ace 'EXAMPLE\helper' 'WriteDacl'), (Ace $au 'GenericAll' $none 'Allow' $true)); "OU=Staff,$dn" = @() }
$script:flags = @(); . $block
$want = "$dn : $au has GenericAll", "$dn : $au has DS-Replication-Get-Changes-All (DCSync)", "$dn : Everyone has WriteDacl", "$dn : EXAMPLE\svc_exchange has DS-Replication-Get-Changes-All (DCSync)",
    "$dn : EXAMPLE\Site Administrators has GenericAll", "$dn : EXAMPLE\backupsystem has WriteDacl", "$dn : BUILTIN\Account Operators has WriteOwner", "$dn : EXAMPLE\Key Admins has GenericAll",
    "CN=AdminSDHolder,CN=System,$dn : $au has ExtendedRight", "could not read the permissions of CN=Users,$dn", "OU=Domain Controllers,$dn : EXAMPLE\helper has WriteDacl"
if (($script:flags -join '|') -ne ($want -join '|')) { throw "flags: $($script:flags -join ' | ')" }
'Full-Audit directory permissions: broad groups and look-alike names flagged, stock entries and Deny entries left'
