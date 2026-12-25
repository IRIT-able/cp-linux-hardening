# Check of the domain controller code on machines that are legal but unusual: an account name with an apostrophe, a member the
# directory cannot look up, rights reported by name, a policy that never unlocks, a wrong number in the config, Deny entries.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcEdgeCases.ps1   (no admin rights; writes only under TEMP)
$oldTemp = $env:TEMP; $oldUser = $env:USERNAME
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'DcStandIns.ps1')
$Failed = New-Object 'Collections.Generic.List[string]'
function Check($Name, [scriptblock]$Do) { $TestOut.Clear(); try { . $Do } catch { $Failed.Add("$Name : $($_.Exception.Message)") } }
function Need($Cond, $What) { if (-not $Cond) { throw $What } }
function Need-Line($Rx, $What) { Need (@($TestOut -match $Rx).Count) $What }
function Need-NoLine($Rx, $What) { $l = @($TestOut -match $Rx); Need (-not $l.Count) "$What ($($l -join ' | '))" }
try {
    # --- accounts -----------------------------------------------------------------------------------------------------
    Check 'apostrophe' {
        New-TestDirectory; Add-TestUser "o'neil" 1300 $false; Set-TestConfig @{ Admins = @('me', "d'arcy"); Users = @('lee', "o'neil") }
        Show-DcAccountPreview $Cfg.Admins $Cfg.Users; Need-Line "would be enabled\): o'neil" 'audit: the disabled account is not shown'
        Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users; Test-DcAccounts
        Need ($DirU["o'neil"].Enabled -and $DirG['Domain Admins'].member -contains (Get-Dn "d'arcy")) 'accounts with an apostrophe were not enabled or promoted'
        Need-Line '^\[\+\] Checked: README accounts' 'the final check did not finish'
    }
    Check 'member of another domain' {   # its DN is in the member list, but this directory cannot look it up
        New-TestDirectory; Add-TestUser 'bob' 1301; foreach ($g in 'Enterprise Admins', 'Remote Desktop Users') { $DirG[$g].member.Add('CN=far,CN=Users,DC=child,DC=corp,DC=test') }; $DirG['Schema Admins'].member.Add((Get-Dn 'bob'))
        Set-TestConfig @{ Users = @('lee', 'bob'); RemoteDesktop = 'required' }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users; Sync-DcRdpGroup; $DirU['lee'].LockedOut = $true; Test-DcAccounts
        Need (-not $DirG['Schema Admins'].member.Count) 'the groups after it were not looked at'; Need-Line 'Unlocked README account lee' 'the final check did not finish'
    }
    Check 'built-in Administrator among the users' {
        New-TestDirectory; Set-TestConfig @{ Users = @('lee', 'Administrator') }; Show-DcAccountPreview $Cfg.Admins $Cfg.Users; Need-NoLine 'Would be disabled: .*Administrator' 'audit: shown as disabled'
        Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users; Need $DirU['Administrator'].Enabled 'a README account was disabled'
    }
    Check 'service accounts do not count as strangers' {
        New-TestDirectory; Add-TestUser 'svc-db' 1200; Add-TestUser 'eve' 1201; Set-TestConfig @{ CriticalServices = @('LedgerDb') }
        $Svc = @([pscustomobject]@{ Name = 'LedgerDb'; DisplayName = 'Ledger database'; StartName = 'CORP\svc-db' })
        Show-DcAccountPreview $Cfg.Admins $Cfg.Users; Need-Line 'would be removed\): eve' 'audit: eve is not shown'
        Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users; Need ($DirU.Contains('svc-db') -and -not $DirU.Contains('eve')) 'an account a required service needs stopped the removal of another one'
    }
    Check 'logon hours' {   # the directory hands the 21 bytes over as one value in a collection
        New-TestDirectory; $all = New-Object Collections.ArrayList; [void]$all.Add([byte[]](@(255) * 21)); $some = New-Object Collections.ArrayList; [void]$some.Add([byte[]](@(255) * 20 + 0))
        Add-TestUser 'bo' 1402; $DirU['lee'].logonHours = $all; $DirU['bo'].logonHours = $some; Set-TestConfig @{ Users = @('lee', 'bo') }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
        Need-Line '\[!\] bo may sign in only at certain hours' 'one hour block is not reported'; Need-NoLine '\[!\] lee may' 'an account without limits is reported'
    }
    Check 'Remote Desktop Users: one README account does not exist' {
        New-TestDirectory; Add-TestUser 'ann' 1501; $rdu = $DirG['Remote Desktop Users'].member; $rdu.Add((Get-Dn 'Domain Users')); Set-TestConfig @{ Users = @('ghost', 'lee', 'ann'); RemoteDesktop = 'required' }
        Sync-DcRdpGroup; Need ($rdu -contains (Get-Dn 'lee') -and $rdu -contains (Get-Dn 'ann')) 'the accounts after the missing one were not added'
        Need ($rdu -notcontains (Get-Dn 'Domain Users')) 'Domain Users stayed'; Need-Line '^\[!\].*ghost' 'the missing account is not named'
    }

    # --- policies -----------------------------------------------------------------------------------------------------
    $Pol = Join-Path $Root 'Policies'
    function Get-GpoFolder($Guid) { $p = Join-Path $Pol $Guid; if (Test-Path -LiteralPath $p) { $p } }
    function Set-TestPolicy($Guid, [string[]]$Lines) {
        $d = Join-Path (Join-Path $Pol $Guid) 'MACHINE\Microsoft\Windows NT\SecEdit'; New-Item -ItemType Directory -Force $d | Out-Null
        Set-Content -LiteralPath (Join-Path (Join-Path $Pol $Guid) 'GPT.INI') "[General]`r`nVersion=5"; Set-Content -LiteralPath (Join-Path $d 'GptTmpl.inf') -Encoding Unicode -Value (@('[Unicode]', 'Unicode=yes') + $Lines) }
    Check 'restricted groups' {
        New-TestDirectory; Add-TestUser 'ora' 1106; Add-TestUser 'bob' 1107; Set-TestConfig @{ Users = @('lee', 'ora', 'bob'); Groups = @{ 'Backup Operators' = @('ora') } }
        Set-TestPolicy $DcPolicyGuid @('[Group Membership]', "*$DOM-1106__Memberof = *S-1-5-32-551,*S-1-5-32-544", "o'x*(y)__Memberof = *S-1-5-32-544", "*S-1-5-9-9-bad__Memberof = *S-1-5-32-544", "*$DOM-1107__Memberof = *S-1-5-32-551")
        [void](Repair-GpoGroups $Cfg.Admins); $now = Get-GpoValues $DcPolicyGuid 'Group Membership'
        Need ($now["*$DOM-1106__Memberof"] -eq '*S-1-5-32-551') "a membership the README gives was cut, or another one stayed: $($now["*$DOM-1106__Memberof"])"
        Need (-not $now["*$DOM-1107__Memberof"]) 'an outsider stayed in Backup Operators'
    }
    Check 'policy never unlocks, wrong number' {
        New-TestDirectory; Set-TestPolicy $DcPolicyGuid @('[System Access]', 'EnableAdminAccount = 0')
        function Get-ADDefaultDomainPasswordPolicy { [CmdletBinding()] param() [pscustomobject]@{ MinPasswordLength = 14; ComplexityEnabled = $true; PasswordHistoryCount = 24; ReversibleEncryptionEnabled = $false; MinPasswordAge = [TimeSpan]'1.00:00:00'; MaxPasswordAge = [TimeSpan]'60.00:00:00'; LockoutThreshold = 5; LockoutDuration = [TimeSpan]::MinValue; LockoutObservationWindow = [TimeSpan]'00:30:00' } }
        Set-TestConfig; Test-DomainPasswordPolicy; Need-Line '^\[\+\] Checked: domain password policy' 'a lockout until an administrator unlocks is not accepted'
        Set-TestConfig @{ PasswordPolicy = @{ MaximumPasswordAge = '60 days' } }; Test-DomainPasswordPolicy; Need-Line "^\[!\] config: PasswordPolicy 'MaximumPasswordAge'" 'a wrong number is not reported'
        [void](Repair-GpoAccountPolicy); Need ((Get-GpoValues $DcPolicyGuid 'System Access').EnableAdminAccount -eq '0') 'a policy that disables Administrator was changed without need'
        Set-TestConfig @{ Admins = @('me', 'Administrator') }; [void](Repair-GpoAccountPolicy); Need ((Get-GpoValues $DcPolicyGuid 'System Access').EnableAdminAccount -eq '1') "a policy still disables the README's Administrator"
    }
    Check 'rights by name' {   # secedit writes accounts of its own domain by name
        New-TestDirectory; Add-TestUser 'svc-db' 1200; Set-TestConfig; $script:Eff = @{}; function Start-Sleep { }; $names = @{ "*$DOM-1200" = 'svc-db' }
        function secedit { $f = $args[[array]::IndexOf($args, '/cfg') + 1]; if ("$args" -match '/export') { $script:Eff.Keys | ForEach-Object { "$_ = $((($script:Eff[$_] -split ',') | ForEach-Object { if ($names[$_]) { $names[$_] } else { $_ } }) -join ',')" } | Set-Content -LiteralPath $f -Encoding Unicode }
            else { Get-Content -LiteralPath $f | ForEach-Object { if ($_ -match '^(Se\w+)\s*=\s*(.*)$') { $script:Eff[$matches[1]] = $matches[2] } } } }
        function gpupdate { $r = Get-GpoValues $DcPolicyGuid 'Privilege Rights'; foreach ($k in $r.Keys) { $script:Eff[$k] = $r[$k] } }
        $Svc = @([pscustomobject]@{ Name = 'LedgerDb'; DisplayName = 'Ledger database'; StartName = 'CORP\svc-db' })
        Set-TestPolicy $DcPolicyGuid @('[Privilege Rights]', "SeServiceLogonRight = *S-1-1-0,*$DOM-1200"); gpupdate; Set-DcUserRights
        Need ((ConvertTo-RightList (Get-GpoValues $DcPolicyGuid 'Privilege Rights').SeServiceLogonRight) -eq (ConvertTo-RightList "*$DOM-1200,*S-1-5-80-0")) "log on as a service: $((Get-GpoValues $DcPolicyGuid 'Privilege Rights').SeServiceLogonRight)"
        Need-NoLine 'did not hold|is still' 'a right that holds is reported as wrong'; Need-Line '^\[\+\] User rights: all' 'the rights do not hold'
    }
    Check 'no policy folder' { Remove-Item -LiteralPath $Pol -Recurse -Force; New-TestDirectory; Set-TestConfig; Need ((Get-GpoValues $DcPolicyGuid 'Privilege Rights').Count -eq 0) 'values out of nowhere'; Repair-DomainPolicies }

    # --- CP-Run -------------------------------------------------------------------------------------------------------
    . ([scriptblock]::Create((Get-RealCode 'CP-Run.ps1')))
    . ([scriptblock]::Create((Get-RealCode 'CyberPatriot-Toolkit.ps1' 'Protect-Service', 'Repair-FolderAcl', 'Get-NeededAccounts', 'Get-KeptLogonTasks', 'Get-TaskLogonSids')))
    foreach ($s in 'World Wide Web Publishing Service', 'W3SVC') {
      . ([scriptblock]::Create((Get-RealVar 'CyberPatriot-Toolkit.ps1' 'BadServices', 'GoodServices', 'KeepBindings', 'BadFeatures'))); $IisCritical = $false
      Check "critical service '$s'" {
        function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name) $x = [pscustomobject]@{ Name = 'W3SVC'; DisplayName = 'World Wide Web Publishing Service' }; if (-not $Name -or $Name -eq 'W3SVC') { $x } }
        $IsDC = $false
        Set-TestConfig @{ CriticalServices = @($s) }; Protect-Service $s
        Need ('W3SVC' -in $GoodServices -and 'IIS-WebServer' -notin $BadFeatures) 'the web server feature a required service needs would be turned off'; Need $IisCritical 'not treated as IIS'
    } }
    if ([IO.Path]::DirectorySeparatorChar -eq '\') { Check 'folder permissions' {
        # a task the config keeps logs on with an ordinary account: it needs the batch right in the domain policy too (IUSR stands for one)
        $IsDC = $true; $IisCritical = $false; New-TestDirectory; Set-TestConfig @{ KeepPaths = @('C:\Jobs') }
        $Tasks = @('NT AUTHORITY\IUSR', 'CORP\me' | ForEach-Object { [pscustomobject]@{ TaskPath = '\'; TaskName = 'nightly'; Principal = [pscustomobject]@{ LogonType = 'Password'; UserId = $_ }; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-File C:\Jobs\n.ps1' }) } })
        $got = (Get-DcUserRights).SeBatchLogonRight; Need ($got -eq '*S-1-5-32-544,*S-1-5-17') "batch logon on a domain controller: $got"; $Tasks = @()
        $folder = (Join-Path $Root 'Work Files') + '\'; New-Item -ItemType Directory -Force $folder | Out-Null; $env:COMPUTERNAME = 'PC1'
        $sids = [ordered]@{ 'CORP\Domain Users' = "$DOM-513"; 'CORP\Drafters' = "$DOM-1201"; 'CORP\Yard' = "$DOM-1202"; 'S-1-5-21-9-9-9-512' = 'S-1-5-21-9-9-9-512'; 'PC1\None' = 'S-1-5-21-7-7-7-513' }
        function New-TestRef($n) { $o = [pscustomobject]@{ N = $n; S = $sids[$n] }; $o | Add-Member ScriptMethod Translate { [pscustomobject]@{ Value = $this.S } }; $o | Add-Member ScriptMethod ToString { $this.N } -Force; $o }
        $acl = [pscustomobject]@{ Owner = 'BUILTIN\Administrators'; Access = [Collections.ArrayList]@(foreach ($n in $sids.Keys) { foreach ($t in 'Allow', 'Deny') { [pscustomobject]@{ IsInherited = $false; AccessControlType = $t; FileSystemRights = [Security.AccessControl.FileSystemRights]$(if ($n -like '*Domain Users') { 'FullControl' } else { 'Modify' }); IdentityReference = (New-TestRef $n) } } }) }
        $acl | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($a) $this.Access.Remove($a) }; $acl | Add-Member ScriptMethod SetOwner { param($s) }
        function Get-Acl { [CmdletBinding()] param($LiteralPath) $acl }; function Set-Acl { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$AclObject) $script:Sets++ }
        function Get-LocalGroup { [CmdletBinding()] param($SID, $Name) if ($SID -eq "$DOM-1202") { [pscustomobject]@{ Name = 'Yard' } } }
        function Get-AccountClass($Account) { if ("$Account" -match '^S-1-') { '' } else { 'Group' } }
        $script:Sets = 0; $script:Saved = @(); $script:Refuse = $true; function icacls { $script:Saved += , $args; if (-not $Refuse) { Set-Content -LiteralPath $args[2] 'x' } }
        $IsDC = $false; $IisCritical = $false; Set-TestConfig @{ Groups = @{ 'Drafters' = @('lee') } }; Repair-KeptFolder $folder
        $left = @($acl.Access | ForEach-Object { "$($_.AccessControlType) $($_.IdentityReference)" })
        Need ('Allow CORP\Domain Users' -in $left -and 'Allow CORP\Drafters' -in $left -and 'Allow CORP\Yard' -in $left) "a group's access was removed: $($left -join ', ')"
        Need ('Deny CORP\Domain Users' -notin $left -and 'Deny CORP\Drafters' -notin $left) "a Deny entry still locks the README's people out"
        Need ('Deny CORP\Yard' -in $left) 'a Deny entry of an unknown group was removed, not reported'; Need-Line '^\[!\] .*CORP\\Yard is DENIED' 'the Deny entry of an unknown group is not reported'
        Need (-not ($left -match 'S-1-5-21-9-9-9-512')) 'the entry of a deleted group stayed'; Need-Line '^\[!\] .*PC1\\None .*kept, check it' "this computer's own group 'None' is not reported"
        Need-Line '^\[!\] .*Domain Users.*FullControl' 'full control for everybody in the domain is not reported'
        Need ($Saved[0][0] -notmatch '\\$') 'icacls gets a path that ends in a backslash: with a space in it the quote is lost'
        Need-Line '^\[!\] .*could not be saved' 'a failed copy of the permissions is not reported'; Need-NoLine 'puts them back' 'a copy that does not exist is announced'
        $Refuse = $false; $TestOut.Clear(); $script:Sets = 0; Repair-KeptFolder $folder; Need-Line 'puts them back' 'the copy is not announced'; Need ($Sets -eq 0) 'the second run changed permissions again'
    } }

    if ($Failed.Count) { $Failed | ForEach-Object { [Console]::WriteLine("FAILED $_") }; throw "$($Failed.Count) check(s) failed" }
    'DC edge cases: odd names, unreachable members, rights by name, endless lockout, wrong numbers and Deny entries handled'
} catch { [Console]::WriteLine("FAILED: $_ (line $($_.InvocationInfo.ScriptLineNumber))"); exit 1   # an error that only ends the script would count as passed
} finally { $env:TEMP = $oldTemp; $env:USERNAME = $oldUser; Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
