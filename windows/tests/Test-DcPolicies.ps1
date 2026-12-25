# Check of what CP-Domain.ps1 does with the domain's policy files: weak values in any policy's security template and
# audit.csv, Restricted Groups, user rights. The policies are folders under TEMP; gpupdate, secedit, auditpol and the
# directory are stand-ins, so what a real refresh then applies is not tested here.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcPolicies.ps1   (no admin rights; writes only under TEMP)
$oldTemp = $env:TEMP; $oldUser = $env:USERNAME
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'DcStandIns.ps1')
try {
    $Pol = Join-Path $Root 'Policies'; $G3 = '{11111111-2222-3333-4444-555555555555}'; $Desired = New-Object 'Collections.Generic.List[object]'
    function Get-GpoFolder($Guid) { $p = Join-Path $Pol $Guid; if (Test-Path -LiteralPath $p) { $p } }
    function Get-TestFile($Guid, $File = 'GptTmpl.inf') { Join-Path (Join-Path $Pol $Guid) "MACHINE\Microsoft\Windows NT\$(if ($File -like '*.csv') { 'Audit' } else { 'SecEdit' })\$File" }
    function Set-TestPolicy($Guid, [string[]]$Lines) {
        $f = Get-TestFile $Guid; New-Item -ItemType Directory -Force (Split-Path $f) | Out-Null
        Set-Content -LiteralPath (Join-Path (Join-Path $Pol $Guid) 'GPT.INI') "[General]`r`nVersion=5"; Set-Content -LiteralPath $f -Encoding Unicode -Value (@('[Unicode]', 'Unicode=yes') + $Lines + @('[Version]', 'signature="$CHICAGO$"', 'Revision=1')) }
    function Get-TestVersion($Guid) { if ((Get-Content -LiteralPath (Join-Path (Join-Path $Pol $Guid) 'GPT.INI') -Raw) -match 'Version=(\d+)') { [int]$matches[1] } }
    function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $Desired.Add([pscustomobject]@{ Kind = 'reg'; Path = $Path; Name = $Name; Value = "$Value"; Type = $Type; Label = $Label }) }
    function Get-ItemProperty { }; function Get-Service { }
    New-TestDirectory; Set-TestConfig

    # --- [Registry Values] --------------------------------------------------------------------------------------------
    $np = 'MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters'; $lsa = 'MACHINE\System\CurrentControlSet\Control\Lsa'; $srv = 'MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters'
    Set-TestPolicy $DcPolicyGuid @('[Registry Values]', 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity=4,0', 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding=4,0',
        "$np\RefusePasswordChange=4,1", "$np\RequireSignOrSeal=4,1", "$np\VulnerableChannelAllowList=1,`"O:BAG:BAD:(A;;RC;;;WD)`"", "$srv\RequireSecuritySignature=4,0", "$lsa\SubmitControl=4,1", "$lsa\LmCompatibilityLevel=4,4", 'MACHINE\Software\Example\Banner=1,"Hello"', '[Privilege Rights]', 'SeDebugPrivilege = *S-1-5-32-544')
    Set-TestPolicy $DomainPolicyGuid @('[Registry Values]', "$lsa\NoLMHash=4,0"); Set-TestPolicy $G3 @('[Registry Values]', "$lsa\LmCompatibilityLevel=4,0")
    Set-DcSecurity
    $now = Get-GpoValues $DcPolicyGuid 'Registry Values'
    foreach ($e in @('MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity', '4,2'), @('MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding', '4,2'), @("$np\RefusePasswordChange", '4,0'), @("$np\RequireSignOrSeal", '4,1'),
        @("$srv\RequireSecuritySignature", '4,1'), @("$lsa\SubmitControl", '4,0'), @("$lsa\LmCompatibilityLevel", '4,4'), @('MACHINE\Software\Example\Banner', '1,"Hello"')) { Assert ($now[$e[0]] -eq $e[1]) "$($e[0]) is $($now[$e[0]]) in the policy, wanted $($e[1])" }
    Assert (-not $now.ContainsKey("$np\VulnerableChannelAllowList")) 'the vulnerable channel allow list stayed in the policy'
    Assert ((Get-GpoValues $DomainPolicyGuid 'Registry Values')["$lsa\NoLMHash"] -eq '4,1') 'NoLMHash = 0 stayed in the Default Domain Policy'
    Assert ((Get-GpoValues $G3 'Registry Values')["$lsa\LmCompatibilityLevel"] -eq '4,5') 'a weak value stayed in a third policy'
    Assert ((Get-GpoValues $DcPolicyGuid 'Privilege Rights')['SeDebugPrivilege'] -eq '*S-1-5-32-544' -and (Get-Content -LiteralPath (Get-TestFile $DcPolicyGuid)) -contains 'Revision=1') 'other lines of the template were lost'
    Assert ((Get-TestVersion $G3) -eq 6 -and $TestOut -contains 'CALL gpupdate') 'the changed policy was not raised and refreshed'
    Assert ((Get-Content -LiteralPath (Join-Path $Quar 'GPO-6AC1786C-GptTmpl.inf.before-cp')) -match 'LDAPServerIntegrity=4,0') 'the original template was not kept'
    # a value a later step sets is corrected at the end of the run, and the next pass changes nothing
    Set-Reg 'HKLM:\SOFTWARE\Example' 'Banner' 'Bye' 'x' 'String'; Repair-DomainPolicies
    Assert ((Get-GpoValues $DcPolicyGuid 'Registry Values')['MACHINE\Software\Example\Banner'] -eq '1,"Bye"') 'the value of a later step was not written into the policy'
    $v = Get-TestVersion $DcPolicyGuid; $TestOut.Clear(); Repair-DomainPolicies; Assert ((Get-TestVersion $DcPolicyGuid) -eq $v -and $TestOut -notcontains 'CALL gpupdate') 'the second pass changed a policy again'

    # --- [Group Membership] -------------------------------------------------------------------------------------------
    New-TestDirectory; Add-TestUser 'bob' 1105; Add-TestUser 'ora' 1106; Add-TestGroup 'Helpdesk' "$DOM-1600" @((Get-Dn 'ora')); Set-TestConfig @{ Users = @('lee', 'bob', 'ora') }
    $lines = @('[Group Membership]', '*S-1-5-32-544__Memberof =', "*S-1-5-32-544__Members = *$DOM-500,*$DOM-512,*$DOM-1105", "*$DOM-518__Members = *$DOM-500", "*S-1-5-32-555__Members = *$DOM-1105",
        "*$DOM-1105__Memberof = *S-1-5-32-544,*S-1-5-32-555", "*$DOM-1100__Memberof = *S-1-5-32-544", "*$DOM-1600__Memberof = *$DOM-512")
    Set-TestPolicy $DcPolicyGuid $lines; Set-TestPolicy $DomainPolicyGuid @('[Group Membership]', 'CORP\Domain Admins__Members = CORP\Administrator')
    $prefs = Join-Path (Join-Path $Pol $G3) 'MACHINE\Preferences\Groups'; New-Item -ItemType Directory -Force $prefs | Out-Null
    Set-Content -LiteralPath (Join-Path $prefs 'Groups.xml') '<?xml version="1.0" encoding="utf-8"?><Groups><Group name="Administrators (built-in)"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="CORP\ora" action="ADD" sid=""/><Member name="CORP\me" action="ADD" sid=""/></Members></Properties></Group></Groups>'
    $snap = Get-Content -LiteralPath (Get-TestFile $DcPolicyGuid) -Raw; Show-DcAccountPreview $Cfg.Admins $Cfg.Users
    Assert-Line '^\[!\] .*sets the members of Administrators.*bob.*would be dropped' 'audit: the restricted group is not shown'
    Assert ($snap -eq (Get-Content -LiteralPath (Get-TestFile $DcPolicyGuid) -Raw)) 'audit changed a policy'
    $TestOut.Clear(); Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users; $now = Get-GpoValues $DcPolicyGuid 'Group Membership'
    Assert (-not $now.ContainsKey('*S-1-5-32-544__Members')) 'the policy still puts an ordinary user into Administrators'
    Assert ($now["*$DOM-1105__Memberof"] -eq '*S-1-5-32-555') 'the policy still makes an ordinary user a member of Administrators, or lost another group'
    Assert ($now["*$DOM-518__Members"] -eq "*$DOM-500" -and $now['*S-1-5-32-555__Members'] -eq "*$DOM-1105" -and $now["*$DOM-1100__Memberof"] -eq '*S-1-5-32-544' -and $now.ContainsKey('*S-1-5-32-544__Memberof')) 'a harmless line was changed'
    Assert ($now["*$DOM-1600__Memberof"] -eq "*$DOM-512") 'an unknown group was cut, not reported'; Assert-Line '^\[!\] .*puts the group Helpdesk into Domain Admins' 'the unknown group is not reported'
    Assert (-not (Get-GpoValues $DomainPolicyGuid 'Group Membership').Count) 'a list that takes the README administrator out of Domain Admins stayed'
    Assert-Line '^\[!\] .*adds CORP\\ora to Administrators' 'Groups.xml is not reported'; Assert-NoLine 'adds CORP\\me' 'Groups.xml: a README administrator is reported'

    # --- password, lockout and audit policy ---------------------------------------------------------------------------
    # the domain as the PDC emulator leaves it: the template of the policy named in $Wins is applied at every gpupdate
    $script:DomPol = $null; $Wins = $G3
    function Set-ADDefaultDomainPasswordPolicy { [CmdletBinding()] param($Identity, $MinPasswordLength, $ComplexityEnabled, $PasswordHistoryCount, $MaxPasswordAge, $MinPasswordAge, $LockoutThreshold, $LockoutDuration, $LockoutObservationWindow, $ReversibleEncryptionEnabled)
        if ($LockoutObservationWindow -gt $LockoutDuration -and $LockoutDuration.Ticks) { throw 'The parameter is incorrect' }; $h = @{}; foreach ($k in $PSBoundParameters.Keys) { $h[$k] = $PSBoundParameters[$k] }; $script:DomPol = [pscustomobject]$h }
    function Get-ADDefaultDomainPasswordPolicy { [CmdletBinding()] param() $script:DomPol }
    function gpupdate { $TestOut.Add('CALL gpupdate'); $s = Get-GpoValues $Wins 'System Access'; if ($s.ContainsKey('MinimumPasswordLength')) { $DomPol.MinPasswordLength = [int]$s.MinimumPasswordLength }; if ($s.ContainsKey('LockoutBadCount')) { $DomPol.LockoutThreshold = [int]$s.LockoutBadCount } }
    Remove-Item -LiteralPath $Pol -Recurse -Force; Set-TestPolicy $DcPolicyGuid @('[System Access]', 'LSAAnonymousNameLookup = 1', 'EnableGuestAccount = 1')
    Set-TestPolicy $DomainPolicyGuid @('[System Access]', 'MinimumPasswordLength = 0', 'MaximumPasswordAge = -1', 'MinimumPasswordAge = 0', 'LockoutBadCount = 0', 'PasswordComplexity = 1', '[Kerberos Policy]', 'MaxTicketAge = 10')
    Set-TestPolicy $G3 @('[System Access]', 'MinimumPasswordLength = 16', 'LockoutBadCount = 0', 'PasswordComplexity = 0', 'LockoutDuration = 5', 'ResetLockoutCount = 45', '[Kerberos Policy]', 'MaxTicketAge = 9999')
    Set-TestConfig; $TestOut.Clear(); Set-DomainPasswordPolicy
    $s = Get-GpoValues $DomainPolicyGuid 'System Access'; Assert ($s.MinimumPasswordLength -eq '14' -and $s.MaximumPasswordAge -eq '60' -and $s.MinimumPasswordAge -eq '1' -and $s.LockoutBadCount -eq '5' -and $s.PasswordComplexity -eq '1') "Default Domain Policy: $($s | Out-String)"
    $s = Get-GpoValues $G3 'System Access'; Assert ($s.MinimumPasswordLength -eq '16' -and $s.LockoutBadCount -eq '5' -and $s.PasswordComplexity -eq '1' -and $s.LockoutDuration -eq '30' -and $s.ResetLockoutCount -eq '30') "third policy: $($s | Out-String)"
    Assert ((Get-GpoValues $G3 'Kerberos Policy').MaxTicketAge -eq '10') 'a weak Kerberos value stayed in a third policy'
    $s = Get-GpoValues $DcPolicyGuid 'System Access'; Assert ($s.LSAAnonymousNameLookup -eq '0' -and $s.EnableGuestAccount -eq '0') 'anonymous name lookup or Guest stayed on in a policy'
    Assert ($DomPol.LockoutThreshold -eq 5) 'the winning policy still switches the lockout off'; Assert-Line '^\[\+\] Checked: domain password policy in effect \(length 16, lockout after 5\)' 'the policy in effect was not read back'
    # the config's own numbers, also where a policy is stricter; and a counter longer than the lockout is not refused
    Set-TestConfig @{ PasswordPolicy = @{ MinimumPasswordLength = 10; MaximumPasswordAge = 90; ResetLockoutCount = 60 } }; $TestOut.Clear(); Set-DomainPasswordPolicy
    Assert ($DomPol.MinPasswordLength -eq 10 -and $DomPol.MaxPasswordAge.TotalDays -eq 90 -and $DomPol.LockoutDuration.TotalMinutes -eq 60) "the config's PasswordPolicy was not used: $($DomPol | Out-String)"; Assert-NoLine '^\[!\]' 'a warning although every value holds'
    # something else still weakens it: said, with the policy's name
    Set-TestConfig; Set-DomainPasswordPolicy; Set-TestPolicy $G3 @('[System Access]', 'LockoutBadCount = 0'); gpupdate; $TestOut.Clear(); Test-DomainPasswordPolicy
    Assert-Line "^\[!\] Domain password policy: LockoutBadCount is 0, wanted 5 - set by '\{11111111" 'a policy that weakens the lockout is not named'
    Set-TestConfig @{ KeepGuest = $true }; Set-TestPolicy $DcPolicyGuid @('[System Access]', 'EnableGuestAccount = 1'); [void](Repair-GpoAccountPolicy); Assert ((Get-GpoValues $DcPolicyGuid 'System Access').EnableGuestAccount -eq '1') 'KeepGuest: the policy now disables Guest'

    $head = 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'; $row = ',System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030}'
    $csv = Get-TestFile $G3 'audit.csv'; New-Item -ItemType Directory -Force (Split-Path $csv) | Out-Null; Set-Content -LiteralPath $csv @($head, "$row,No Auditing,,0"); $script:PerUser = $true
    function auditpol { $a = "$args"; if ($a -match '/remove /allusers') { $script:PerUser = $false } elseif ($a -match '/list /user') { if ($script:PerUser) { 'User Account'; 'CORP\bob' } } elseif ($a -match '/get') { '  Logon    Success and Failure' }
        elseif ($a -match '/backup /file:(.+)$') { Set-Content -LiteralPath $matches[1] @($head, "DC1$row,Success and Failure,,3", "DC1,$DOM-1105,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},,Success and Failure,12") } }
    $v = Get-TestVersion $G3; $TestOut.Clear(); Set-DcAuditPolicy; $now = @(Get-Content -LiteralPath $csv)
    Assert ($now -contains "$row,Success and Failure,,3") 'audit.csv of a third policy still switches auditing off'
    Assert (-not ($now -match "$DOM-1105")) 'an exclusion for one account was copied into the domain policy'; Assert (-not $PerUser) 'the audit exclusion of one account stayed'; Assert-Line '^\[!\] .*CORP\\bob' 'the excluded account is not named'
    Assert ((Get-TestVersion $G3) -eq $v + 1) 'the changed policy was not raised'; Set-DcAuditPolicy; Assert ((Get-TestVersion $G3) -eq $v + 1) 'the second run changed the audit policy again'

    # --- user rights --------------------------------------------------------------------------------------------------
    # secedit: the rights in effect are the last template applied; a refresh applies the domain controller policy, then $G3
    $script:Eff = @{}; function Start-Sleep { }
    function secedit { $f = $args[[array]::IndexOf($args, '/cfg') + 1]; if ("$args" -match '/export') { $script:Eff.Keys | ForEach-Object { "$_ = $($script:Eff[$_])" } | Set-Content -LiteralPath $f -Encoding Unicode }
        else { Get-Content -LiteralPath $f | ForEach-Object { if ($_ -match '^(Se\w+)\s*=\s*(.*)$') { $script:Eff[$matches[1]] = $matches[2] } } } }
    function gpupdate { foreach ($g in $DcPolicyGuid, $G3) { $r = Get-GpoValues $g 'Privilege Rights'; foreach ($k in $r.Keys) { $script:Eff[$k] = $r[$k] } } }
    New-TestDirectory; Add-TestUser 'svc-db' 1200; Add-TestUser 'odd' 1201; Set-TestConfig
    $Svc = @([pscustomobject]@{ Name = 'LedgerDb'; DisplayName = 'Ledger database'; StartName = 'CORP\svc-db' })
    Set-TestPolicy $DcPolicyGuid @('[Privilege Rights]', "SeServiceLogonRight = *S-1-1-0,*$DOM-513,*$DOM-1201", 'SeDelegateSessionUserImpersonatePrivilege = *S-1-1-0', 'SeChangeNotifyPrivilege = *S-1-1-0', 'SeDebugPrivilege = *S-1-1-0'); Set-TestPolicy $G3 @(); gpupdate
    $TestOut.Clear(); Set-DcUserRights; $now = Get-GpoValues $DcPolicyGuid 'Privilege Rights'
    Assert ($now.SeDelegateSessionUserImpersonatePrivilege -eq '*S-1-5-32-544' -and $now.SeDebugPrivilege -eq '*S-1-5-32-544') 'Everyone kept a privilege'
    Assert ((ConvertTo-RightList $now.SeServiceLogonRight) -eq (ConvertTo-RightList "*$DOM-1200,*$DOM-1201,*S-1-5-80-0")) "log on as a service: $($now.SeServiceLogonRight)"
    Assert ($now.SeChangeNotifyPrivilege -eq '*S-1-1-0') 'a right that is broad by default was changed'
    Assert-Line '^\[!\] odd may log on as a service' 'an account no service uses is not reported'; Assert-NoLine 'svc-db may' 'the account of a service is reported'; Assert-Line '^\[\+\] User rights: all' 'the rights do not hold'
    # nobody broad: the list is left alone
    Set-TestPolicy $DcPolicyGuid @('[Privilege Rights]', "SeServiceLogonRight = *$DOM-1200"); $script:Eff = @{}; gpupdate; Set-DcUserRights
    Assert ((Get-GpoValues $DcPolicyGuid 'Privilege Rights').SeServiceLogonRight -eq "*$DOM-1200") 'log on as a service was changed although nobody broad had it'
    # a policy linked above wins: it is named
    Set-TestPolicy $G3 @('[Privilege Rights]', 'SeDebugPrivilege = *S-1-1-0'); $TestOut.Clear(); Set-DcUserRights
    Assert-Line "^\[!\] User right SeDebugPrivilege is still .*'\{11111111" 'the policy that wins is not named'

    'DC policies: weak registry, password, audit and group settings corrected in every policy, user rights without Everyone'
} catch { [Console]::WriteLine("FAILED: $_ (line $($_.InvocationInfo.ScriptLineNumber))"); exit 1   # an error that only ends the script would count as passed
} finally { $env:TEMP = $oldTemp; $env:USERNAME = $oldUser; Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
