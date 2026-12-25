# Stand-ins for the domain controller tests: a small directory in memory, policy folders in a temporary folder, and the
# functions of the real scripts taken from their files one by one. Nothing here reads or changes this computer's
# accounts, services, registry or policies. Dot-source it, then call New-TestDirectory and Set-TestConfig.
param([string]$Src = (Split-Path (Split-Path $PSScriptRoot)))
$Root = Join-Path ([IO.Path]::GetTempPath()) "cp-dctest-$PID"
Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
$Quar = Join-Path $Root 'q'; New-Item -ItemType Directory -Force $Root, $Quar, (Join-Path $Root 'tmp') | Out-Null
$env:TEMP = Join-Path $Root 'tmp'; $env:USERNAME = 'me'
$TestOut = New-Object 'Collections.Generic.List[string]'   # every line the scripts print
$DOM = 'S-1-5-21-1-2-3'

function Get-Tree($File) { $e = $null; $t = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Src $File), [ref]$null, [ref]$e); if ($e) { throw "${File}: $($e[0].Message)" }; $t }
# The text of the named functions (all of a file's functions when none is named), with the quarantine folder moved.
function Get-RealCode($File, [string[]]$Names) {
    $all = @((Get-Tree $File).FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false))
    foreach ($n in $Names) { if ($n -notin $all.Name) { throw "$n is not in $File" } }
    (@($all | Where-Object { -not $Names -or $_.Name -in $Names } | ForEach-Object { $_.Extent.Text }) -join "`n").Replace("'C:\cp-quarantine'", "'$Quar'").Replace("'C:\cp-quarantine\", "'$Quar\")
}
function Get-RealVar($File, [string[]]$Names) {
    $t = Get-Tree $File
    (@(foreach ($n in $Names) {
        $a = $t.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$n" }, $false) | Select-Object -First 1
        if (-not $a) { throw "`$$n is not in $File" }; $a.Extent.Text }) -join "`n")
}
function Assert($Cond, $What) { if (-not $Cond) { $TestOut | ForEach-Object { [Console]::WriteLine($_) }; throw "FAILED: $What" } }
function Assert-Line($Rx, $What) { Assert (@($TestOut -match $Rx).Count) $What }
function Assert-NoLine($Rx, $What) { Assert (-not @($TestOut -match $Rx).Count) $What }

# --- output and prompts --------------------------------------------------------
function Write-Host { }
function Say($m, $c) { $TestOut.Add("$m") }
function Ok($m) { $TestOut.Add("[+] $m") }
function Warn($m) { $TestOut.Add("[!] $m") }
function Info($m) { $TestOut.Add("[*] $m") }
function Head($m) { $TestOut.Add("--- $m") }
function Ask($q, $AutoAnswer = $false) { $AutoAnswer }
function Get-NewPassword { 'x' }

# --- directory -----------------------------------------------------------------
$DirU = [ordered]@{}; $DirG = [ordered]@{}; $DirO = @{}
function Get-Dn($s) { "CN=$s,CN=Users,DC=corp,DC=test" }
function Add-TestUser($Sam, $Rid, $Enabled = $true, $x = @{}) {
    $o = [ordered]@{ SamAccountName = $Sam; DistinguishedName = (Get-Dn $Sam); SID = [pscustomobject]@{ Value = "$DOM-$Rid" }; objectSid = "$DOM-$Rid"; ObjectClass = 'user'; Enabled = $Enabled
        PasswordNeverExpires = $false; PasswordNotRequired = $false; DoesNotRequirePreAuth = $false; AllowReversiblePasswordEncryption = $false; UseDESKeyOnly = $false; TrustedForDelegation = $false; CannotChangePassword = $false
        PasswordLastSet = $null; LastLogonDate = $null; ServicePrincipalName = $null; MemberOf = $null; Description = $null; UserPrincipalName = $null
        Blank = $false; Protected = $false; Undeletable = $false; LockedOut = $false; AccountExpirationDate = $null; LogonWorkstations = $null; logonHours = $null; primaryGroupID = 513 }
    foreach ($k in $x.Keys) { $o[$k] = $x[$k] }
    $DirU[$Sam] = [pscustomobject]$o
}
function Add-TestGroup($Name, $Sid, [string[]]$Dns) {
    $l = New-Object 'Collections.Generic.List[string]'; foreach ($d in $Dns) { if ($d) { $l.Add($d) } }
    $s = [pscustomobject]@{ Value = $Sid }; $s | Add-Member ScriptMethod ToString { $this.Value } -Force
    $DirG[$Name] = [pscustomobject]@{ Name = $Name; SamAccountName = $Name; SID = $s; ObjectClass = 'group'; DistinguishedName = (Get-Dn $Name); member = $l }
}
function Add-TestForeign($Sid) { $dn = "CN=$Sid,CN=ForeignSecurityPrincipals,DC=corp,DC=test"; $DirO[$dn] = [pscustomobject]@{ DistinguishedName = $dn; ObjectClass = 'foreignSecurityPrincipal'; sAMAccountName = $null; objectSid = $Sid }; $dn }
function New-TestDirectory {
    $DirU.Clear(); $DirG.Clear(); $DirO.Clear(); $TestOut.Clear()
    Add-TestUser 'Administrator' 500; Add-TestUser 'Guest' 501 $false @{ Blank = $true }; Add-TestUser 'krbtgt' 502 $false; Add-TestUser 'DefaultAccount' 503 $false
    Add-TestUser 'me' 1100; Add-TestUser 'lee' 1101
    Add-TestGroup 'Administrators' 'S-1-5-32-544' @((Get-Dn 'Administrator'), (Get-Dn 'Domain Admins'), (Get-Dn 'Enterprise Admins'))
    Add-TestGroup 'Domain Admins' "$DOM-512" @((Get-Dn 'Administrator'), (Get-Dn 'me')); Add-TestGroup 'Enterprise Admins' "$DOM-519" @(); Add-TestGroup 'Schema Admins' "$DOM-518" @()
    Add-TestGroup 'DnsAdmins' "$DOM-1090" @(); Add-TestGroup 'Backup Operators' 'S-1-5-32-551' @(); Add-TestGroup 'Domain Users' "$DOM-513" @()
    Add-TestGroup 'Remote Desktop Users' 'S-1-5-32-555' @(); Add-TestGroup 'Remote Management Users' 'S-1-5-32-580' @()
}
function Find-TestUser($i) { $k = if ($i -is [string]) { $i } else { $i.DistinguishedName }; foreach ($u in $DirU.Values) { if ($k -in $u.SamAccountName, $u.DistinguishedName, $u.SID.Value) { return $u } } }
function Find-TestAny($i) { $u = Find-TestUser $i; if ($u) { return $u }; $k = if ($i -is [string]) { $i } else { $i.DistinguishedName }
    foreach ($g in $DirG.Values) { if ($k -in $g.Name, $g.DistinguishedName, $g.SID.Value) { return $g } }; $DirO[$k] }
# The value in a filter such as "SamAccountName -eq 'x'": an apostrophe in it must be doubled, as in the real parser.
function Read-TestFilter($f) { $v = ("$f" -replace "^[^']*'") -replace "'$"; if (($v -replace "''") -match "'") { throw "Error parsing query: '$f'" }; $v -replace "''", "'" }
function Get-ADDomain { [pscustomobject]@{ DomainSID = [pscustomobject]@{ Value = $DOM }; DNSRoot = 'corp.test'; DistinguishedName = 'DC=corp,DC=test' } }
function Get-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Filter, $Properties, $LDAPFilter)
    if ($Identity) { $r = Find-TestUser $Identity; if ($r) { return ($r | Select-Object *) }; throw "Cannot find an object with identity: '$Identity'" }   # whatever ErrorAction says, as the real one
    if ($LDAPFilter -match 'primaryGroupID=(\d+)') { $id = $matches[1]; return @($DirU.Values | Where-Object { "$($_.primaryGroupID)" -eq $id } | Select-Object *) }
    if ($Filter -match "SamAccountName -eq '") { $r = $DirU[(Read-TestFilter $Filter)]; if ($r) { $r | Select-Object * }; return }
    if ($Filter -match 'ServicePrincipalName') { return @($DirU.Values | Where-Object ServicePrincipalName) }
    @($DirU.Values | Select-Object *) }
function Get-ADGroup { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Filter, $Properties) if ($Filter) { $Identity = Read-TestFilter $Filter }
    foreach ($g in $DirG.Values) { if ("$Identity" -in $g.Name, $g.SID.Value, $g.DistinguishedName) { return ($g | Select-Object Name, SamAccountName, SID, DistinguishedName, @{ n = 'member'; e = { @($_.member) } }) } }; if (-not $Filter) { throw "Cannot find an object with identity: '$Identity'" } }
function Get-ADGroupMember { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, [switch]$Recursive) foreach ($d in @((Find-TestAny $Identity).member)) { $m = Find-TestAny $d; if ($Recursive -and $m.ObjectClass -eq 'group') { Get-ADGroupMember $m -Recursive } else { $m } } }
function Get-ADObject { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Properties, $Filter)
    if ($Filter -match "(?i)(objectSid|sAMAccountName) -eq '") { $by = $matches[1]; $v = Read-TestFilter $Filter; if ($by -eq 'objectSid' -and $v -notmatch '^S-1(-\d+)+$') { throw "Error parsing query: '$Filter'" }; $r = if ($by -eq 'objectSid') { Find-TestAny $v; $DirO.Values | Where-Object { $_.objectSid -eq $v } } else { Find-TestAny $v } } else { $r = Find-TestAny $Identity; if (-not $r) { throw "Cannot find an object with identity: '$Identity'" } }
    $r | Where-Object { $_ } | Select-Object DistinguishedName, ObjectClass, @{ n = 'sAMAccountName'; e = { $_.SamAccountName } }, @{ n = 'objectSid'; e = { if ($_.ObjectClass -eq 'group') { "$($_.SID)" } else { $_.objectSid } } } }
function Remove-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, [switch]$Confirm) $u = Find-TestUser $Identity; if ($u.Protected -or $u.Undeletable) { throw 'Access is denied' }
    $DirU.Remove($u.SamAccountName); foreach ($g in $DirG.Values) { [void]$g.member.Remove($u.DistinguishedName) } }
function New-ADUser { [CmdletBinding()] param($Name, $SamAccountName, $AccountPassword, $Enabled) Add-TestUser $SamAccountName (2000 + $DirU.Count) $Enabled }
function Add-ADGroupMember { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Members) $g = Find-TestAny $Identity; $d = (Find-TestAny $Members).DistinguishedName; if (-not $d) { throw 'Cannot find an object' }; if (-not $g.member.Contains($d)) { $g.member.Add($d) } }
function Remove-ADGroupMember { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Members, [switch]$Confirm) $g = Find-TestAny $Identity; $m = Find-TestAny $Members; if ($m.ObjectClass -eq 'foreignSecurityPrincipal') { throw 'Cannot find an object' }
    if ($m.primaryGroupID -and "$($g.SID)" -like "*-$($m.primaryGroupID)") { throw 'the group is the primary group of this user' }; [void]$g.member.Remove($m.DistinguishedName) }
function Set-ADGroup { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Remove) [void](Find-TestAny $Identity).member.Remove($Remove.member) }
function Set-ADAccountControl { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $PasswordNotRequired, $AllowReversiblePasswordEncryption, $CannotChangePassword, $DoesNotRequirePreAuth, $UseDESKeyOnly, $TrustedForDelegation, $PasswordNeverExpires)
    $u = Find-TestUser $Identity; foreach ($k in $PSBoundParameters.Keys) { if ($k -notin 'Identity', 'ErrorAction') { $u.$k = $PSBoundParameters[$k] } } }
function Set-ADUser { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $PasswordNeverExpires, $PasswordNotRequired, $ChangePasswordAtLogon, $Replace) $u = Find-TestUser $Identity
    foreach ($k in 'PasswordNeverExpires', 'PasswordNotRequired') { if ($PSBoundParameters.ContainsKey($k)) { $u.$k = $PSBoundParameters[$k] } }
    if ($Replace -and $Replace.primaryGroupID) {   # the old primary group stays as an ordinary membership, as in a real directory
        if (-not $DirG['Domain Users'].member.Contains($u.DistinguishedName)) { throw 'not a member of the new primary group' }
        foreach ($g in $DirG.Values) { if ("$($g.SID)" -like "*-$($u.primaryGroupID)" -and -not $g.member.Contains($u.DistinguishedName)) { $g.member.Add($u.DistinguishedName) } }
        $u.primaryGroupID = $Replace.primaryGroupID } }
function Set-ADAccountPassword { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, [switch]$Reset, $NewPassword) $u = Find-TestUser $Identity; $u.Blank = $false; $u.PasswordLastSet = $NewPassword }
function Set-ADObject { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Replace, $ProtectedFromAccidentalDeletion) if ($PSBoundParameters.ContainsKey('ProtectedFromAccidentalDeletion')) { (Find-TestUser $Identity).Protected = $ProtectedFromAccidentalDeletion } }
function Enable-ADAccount { [CmdletBinding()] param([Parameter(Position = 0)]$Identity) $u = Find-TestUser $Identity
    if ($u.Blank -and -not $u.PasswordNotRequired) { throw 'The password does not meet the length, complexity, or history requirement of the domain.' }; $u.Enabled = $true }
function Disable-ADAccount { [CmdletBinding()] param([Parameter(Position = 0)]$Identity) (Find-TestUser $Identity).Enabled = $false }
function Clear-ADAccountExpiration { [CmdletBinding()] param([Parameter(Position = 0)]$Identity) (Find-TestUser $Identity).AccountExpirationDate = $null }
function Unlock-ADAccount { [CmdletBinding()] param([Parameter(Position = 0)]$Identity) (Find-TestUser $Identity).LockedOut = $false }
function Get-ADFineGrainedPasswordPolicy { [CmdletBinding()] param($Filter) }

# --- services, tasks -----------------------------------------------------------
$Svc = @(); function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) $Svc }
$Tasks = @(); function Get-ScheduledTask { [CmdletBinding()] param() $Tasks }
$GoodServices = 'WinDefend', 'EventLog'; $IisCritical = $false; $IsDC = $true; $Auto = $true
function Set-TestConfig($h = @{}) {
    $c = @{ Admins = @('me'); Users = @('lee'); ForensicsDone = $true; ResetPasswords = $true; KeepPasswords = @(); ChangeAtLogon = @(); KeepGuest = $false; Groups = @{}; CriticalServices = @(); RequiredApps = @()
        RemoteDesktop = 'leave'; PasswordPolicy = @{}; SkipSteps = @(); KeepPaths = @(); Fix = @() }
    foreach ($k in $h.Keys) { $c[$k] = $h[$k] }; $script:Cfg = $c }
. ([scriptblock]::Create((Get-RealCode 'CyberPatriot-Toolkit.ps1' 'CanDestroy', 'Test-Required', 'Test-ServiceNeeded', 'Test-KeptCommand', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath', 'Get-LaunchPaths', 'Get-ServiceExe')))
. ([scriptblock]::Create((Get-RealVar 'CyberPatriot-Toolkit.ps1' 'LaunchTrusted', 'ScriptExtRx')))
. ([scriptblock]::Create((Get-RealVar 'CP-Domain.ps1' 'DcPolicyGuid', 'DomainPolicyGuid', 'DcPrivGroups', 'SecRegSafe')))
. ([scriptblock]::Create((Get-RealCode 'CP-Domain.ps1')))
# --- commands that would act on this computer ----------------------------------
function Invoke-AsSystem { throw 'a test reached Invoke-AsSystem' }
function Get-GpoFolder { }
function gpupdate { $TestOut.Add('CALL gpupdate') }
function secedit { throw 'a test reached secedit' }
function auditpol { throw 'a test reached auditpol' }
function sc.exe { throw 'a test reached sc.exe' }
function icacls { throw 'a test reached icacls' }
function net { throw 'a test reached net' }
