# Check of the domain account step (Invoke-DomainUserAudit in CP-Domain.ps1) on a small directory in memory.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcUsers.ps1   (no admin rights; writes only under TEMP)
$oldTemp = $env:TEMP; $oldUser = $env:USERNAME
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'DcStandIns.ps1')
try {
    # The README lists the built-in Administrator: it stays enabled. Otherwise it is disabled.
    New-TestDirectory; Set-TestConfig @{ Admins = @('me', 'Administrator') }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert $DirU['Administrator'].Enabled 'the built-in Administrator is in the README and was disabled'
    New-TestDirectory; Set-TestConfig; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert (-not $DirU['Administrator'].Enabled) 'the built-in Administrator is not in the README and stays enabled'

    # A README administrator who is missing is created AND made an administrator in the same run.
    New-TestDirectory; Set-TestConfig @{ Admins = @('me', 'pat') }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert ($DirG['Domain Admins'].member -contains (Get-Dn 'pat')) 'a created README administrator is not in Domain Admins after the first run'

    # One account that cannot be enabled does not end the step.
    New-TestDirectory; Add-TestUser 'sam' 1300 $false @{ Blank = $true; PasswordNotRequired = $true }; Add-TestUser 'zed' 1301 $false; $DirU['Guest'].Enabled = $true
    Set-TestConfig @{ Users = @('lee', 'sam', 'zed'); ResetPasswords = $false }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert $DirU['zed'].Enabled 'the account after the refused one was not enabled'
    Assert (-not $DirU['Guest'].Enabled) 'Guest stayed enabled'
    Assert (-not $DirU['Administrator'].Enabled) 'Administrator stayed enabled'
    Assert-Line '^\[!\] Could not enable sam' 'no warning for the account that was refused'
    Assert-NoLine '^\[\+\] Enabled sam' 'sam reported as enabled'
    # README: Guest stays enabled. Its blank password must not stop that.
    New-TestDirectory; $DirU['Guest'].PasswordNotRequired = $true; Set-TestConfig @{ KeepGuest = $true }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert $DirU['Guest'].Enabled 'KeepGuest: Guest is not enabled'

    # Accounts a required service runs as stay (reported); any other service or task does not save its account.
    New-TestDirectory; Add-TestUser 'svc-db' 1200; Add-TestUser 'svc-web' 1201; Add-TestUser 'svc-odd' 1202; Add-TestUser 'plain' 1203
    $Svc = @([pscustomobject]@{ Name = 'LedgerDb'; DisplayName = 'Ledger database'; StartName = 'CORP\svc-db' }, [pscustomobject]@{ Name = 'WebPart'; DisplayName = 'Web part'; StartName = 'svc-web@corp.test' },
             [pscustomobject]@{ Name = 'OddJob'; DisplayName = 'Odd job'; StartName = '.\svc-odd' }, [pscustomobject]@{ Name = 'X'; DisplayName = 'X'; StartName = 'LocalSystem' })
    foreach ($i in 1..6) { Add-TestUser "staff$i" (1210 + $i) }; foreach ($n in 'svc-db', 'svc-odd', 'staff1') { $DirG['Domain Admins'].member.Add((Get-Dn $n)) }; $DirU['svc-web'].primaryGroupID = 512
    Set-TestConfig @{ Users = @('lee') + (1..6 | ForEach-Object { "staff$_" }); CriticalServices = @('LedgerDb', 'Web part') }
    Show-DcAccountPreview $Cfg.Admins $Cfg.Users; Assert-Line '^\[!\] Would be kept in Domain Admins, check it: svc-db' 'audit: the service account in Domain Admins'; Assert-NoLine 'Would be taken out of .*svc-(db|web)' 'audit: a service account would lose its group'; $TestOut.Clear()
    Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    $da = @($DirG['Domain Admins'].member); Assert ((Get-Dn 'svc-db') -in $da -and $DirU['svc-web'].primaryGroupID -eq 512) 'the account of a required service lost its administrator group, as it does not on a member server'
    Assert ((Get-Dn 'staff1') -notin $da) 'an ordinary README user stayed a domain administrator'; Assert-Line '^\[!\] Kept in Domain Admins: svc-db' 'the service account in Domain Admins is not reported'
    Assert ($DirU.Contains('svc-db') -and $DirU.Contains('svc-web')) 'an account a required service runs as was deleted'
    Assert-Line '^\[!\] Kept svc-db: .*LedgerDb' 'the kept service account is not reported'
    Assert (-not $DirU.Contains('svc-odd') -and -not $DirU.Contains('plain')) 'an unauthorized account stayed'
    Assert-Line '^\[!\] svc-odd also ran service OddJob' 'the service of a deleted account is not named'
    Assert ($DirU.Contains('DefaultAccount')) 'the built-in DefaultAccount was deleted'
    Assert ((Get-Content (Join-Path $Quar 'removed-domain-users.txt') -Raw) -match 'svc-odd') 'nothing noted down about a deleted account'
    $Svc = @()
    # So does the account of a task the config keeps. A README account that a required service logs on with keeps its password.
    New-TestDirectory; foreach ($i in 1..5) { Add-TestUser "staff$i" (1210 + $i) }; Add-TestUser 'job' 1220; Add-TestUser 'job2' 1221; $DirU['Administrator'].PasswordLastSet = $null
    $Svc = @([pscustomobject]@{ Name = 'Ledger'; DisplayName = 'Ledger'; PathName = 'C:\Program Files\Ledger Suite\srv.exe'; StartName = 'CORP\staff1' })
    $Tasks = @(foreach ($x in @('job', 'C:\Jobs\n.ps1'), @('job2', 'C:\Odd\n.ps1')) { [pscustomobject]@{ TaskPath = '\'; TaskName = "run-$($x[0])"; Principal = [pscustomobject]@{ LogonType = 'Password'; UserId = "CORP\$($x[0])" }; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = "-File $($x[1])" }) } })
    Set-TestConfig @{ Users = @('lee') + (1..5 | ForEach-Object { "staff$_" }); RequiredApps = @('Ledger Suite'); KeepPaths = @('C:\Jobs') }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert ($DirU.Contains('job') -and -not $DirU.Contains('job2')) 'the account of a kept task was deleted, or the account of another task stayed'
    Assert ($DirU['staff2'].PasswordLastSet -eq 'x' -and $null -eq $DirU['staff1'].PasswordLastSet) 'the password of an account a required service logs on with was changed, or the other one was not'
    Assert-Line '^\[!\] Password of staff1 not changed: service Ledger' 'the unchanged password is not reported'
    $Svc = @(); $Tasks = @()
    if ([IO.Path]::DirectorySeparatorChar -eq '\') {   # the account of an application pool is needed, unless it is an administrator (Set-IIS changes that pool)
        $AppCmd = Join-Path $Root 'appcmd.cmd'; Set-Content -LiteralPath $AppCmd -Encoding ASCII -Value '@echo off', 'echo CORP\svc-pool', 'echo CORP\rogue'; $IisCritical = $true
        function Test-AdminAccount($Account) { $Account -like '*\rogue' }
        $pools = @(Get-DcRunAsAccounts); Assert ("$($pools | ForEach-Object { "$($_.Name)=$($_.Needed)" })" -eq 'svc-pool=True rogue=False') "application pools: $($pools | ForEach-Object { "$($_.Name)=$($_.Needed)" })"
        $rights = Get-DcUserRights; Assert ($rights.SeBatchLogonRight -like '*,`*S-1-5-32-568' -and $rights.SeImpersonatePrivilege -like '*,`*S-1-5-32-568') 'IIS_IUSRS lacks a right IIS needs'
        $IisCritical = $false; Assert ((Get-DcUserRights).SeBatchLogonRight -eq '*S-1-5-32-544') 'IIS_IUSRS gets rights without IIS'
    }

    # Protected from accidental deletion: removed all the same. Refused for another reason: disabled.
    New-TestDirectory; Add-TestUser 'eve' 1400 $true @{ Protected = $true }; Add-TestUser 'mal' 1401 $true @{ Undeletable = $true }; Add-TestUser 'bo' 1402; Add-TestUser 'cy' 1403
    Set-TestConfig @{ Users = @('lee', 'bo', 'cy') }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert (-not $DirU.Contains('eve')) 'a protected unauthorized account stayed'
    Assert (-not $DirU['mal'].Enabled) 'an unauthorized account that cannot be deleted stayed enabled'
    Assert-Line '^\[!\] Could not remove mal' 'no warning about the account that could not be deleted'

    # A config that names almost nobody deletes nobody.
    New-TestDirectory; foreach ($i in 1..10) { Add-TestUser "person$i" (1200 + $i) }; Set-TestConfig @{ Users = @('someone') }; $before = $DirU.Count
    Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert ($DirU.Contains('person1') -and $DirU.Contains('person10') -and $DirU.Contains('lee')) 'a config that looks like the wrong README deleted the users'
    Assert-Line '^\[!\] No user was removed: 11 of 12' 'the mass removal is not reported'

    # Broad groups and primary-group members leave the privileged groups; an unknown nested group is reported with its people.
    New-TestDirectory; Add-TestUser 'bob' 1500 $true @{ primaryGroupID = 512 }; Add-TestUser 'ann' 1501; Add-TestUser 'ora' 1502; Add-TestUser 'pat' 1503 $true @{ primaryGroupID = 512 }
    Add-TestGroup 'Helpdesk' "$DOM-1600" @((Get-Dn 'ann')); Add-TestGroup 'Crew' "$DOM-1601" @((Get-Dn 'ann'))
    foreach ($d in 'Helpdesk', 'Crew') { $DirG['Domain Admins'].member.Add((Get-Dn $d)) }
    $DirG['Administrators'].member.Add((Add-TestForeign 'S-1-5-11')); $DirG['DnsAdmins'].member.Add((Get-Dn 'Domain Users')); $DirG['Backup Operators'].member.Add((Get-Dn 'ora')); $DirG['Backup Operators'].member.Add((Get-Dn 'ann'))
    Set-TestConfig @{ Admins = @('me', 'pat'); Users = @('lee', 'bob', 'ann', 'ora'); Groups = @{ 'Crew' = @('ann'); 'Backup Operators' = @('ora') } }; Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert (-not ($DirG['Administrators'].member -match 'S-1-5-11')) 'Authenticated Users stayed in Administrators'
    Assert (-not $DirG['DnsAdmins'].member.Count) 'Domain Users stayed in DnsAdmins'
    Assert ($DirU['bob'].primaryGroupID -eq 513 -and $DirG['Domain Admins'].member -notcontains (Get-Dn 'bob')) 'a user stayed in Domain Admins through the primary group'
    Assert ($DirU['pat'].primaryGroupID -eq 512) 'a README administrator lost Domain Admins'
    Assert-NoLine 'pat to Domain Admins' 'a README administrator with Domain Admins as primary group was added again'
    Assert ($DirG['Administrators'].member -contains (Get-Dn 'Domain Admins') -and $DirG['Administrators'].member -contains (Get-Dn 'Enterprise Admins')) 'Domain Admins or Enterprise Admins left Administrators'
    Assert ($DirG['Domain Admins'].member -contains (Get-Dn 'Helpdesk') -and $DirG['Domain Admins'].member -contains (Get-Dn 'Crew')) 'a nested group was removed, not reported'
    Assert-Line '^\[!\] Domain Admins also contains group Helpdesk \(ann\)' 'a nested group is not reported with its members'
    Assert-NoLine 'group Crew' 'a group the config names is reported'
    Assert (($DirG['Backup Operators'].member -join ' ') -eq (Get-Dn 'ora')) 'Backup Operators: the member the config names left, or another stayed'

    # The same rules for -Audit, which changes nothing.
    New-TestDirectory; foreach ($i in 1..10) { Add-TestUser "person$i" (1200 + $i) }; Set-TestConfig @{ Users = @('someone') }; Show-DcAccountPreview $Cfg.Admins $Cfg.Users
    Assert-Line '^\[!\] 11 of 12' 'audit: the mass removal is not shown'
    Assert-Line '^\[!\] In the README but missing \(would be created\): someone' 'audit: missing user not shown'
    New-TestDirectory; Add-TestUser 'eve' 1400; Add-TestUser 'bo' 1402; Add-TestUser 'cy' 1403; Add-ADGroupMember 'Domain Admins' -Members 'lee'
    Set-TestConfig @{ Users = @('lee', 'bo', 'cy') }; $snap = "$($DirU.Values | ConvertTo-Json -Depth 4)$($DirG.Values | ConvertTo-Json -Depth 4)"; Show-DcAccountPreview $Cfg.Admins $Cfg.Users
    Assert-Line '^\[!\] Not in the README \(would be removed\): eve' 'audit: the user to be deleted is not shown'
    Assert-Line '^\[!\] .*Domain Admins.*lee' 'audit: the member to be removed from Domain Admins is not shown'
    Assert-Line '^\[!\] Would be disabled: built-in account Administrator' 'audit: the built-in Administrator is not shown'
    Assert ($snap -eq "$($DirU.Values | ConvertTo-Json -Depth 4)$($DirG.Values | ConvertTo-Json -Depth 4)") 'audit changed the directory'

    # README accounts that expired or are locked out can sign in again; limits on place and time are reported.
    New-TestDirectory; $DirU['lee'].LockedOut = $true; $DirU['lee'].AccountExpirationDate = [datetime]'2020-01-01'; $DirU['lee'].LogonWorkstations = 'PC9'; $DirU['lee'].logonHours = [byte[]](@(0) * 21)
    $later = (Get-Date).AddYears(1); Add-TestUser 'bo' 1402 $true @{ AccountExpirationDate = $later; logonHours = [byte[]](@(255) * 21) }
    Set-TestConfig @{ Users = @('lee', 'bo') }; $DirU['lee'].LockedOut = $true; Test-DcAccounts; Assert-Line 'Unlocked README account lee' 'final check: a README account locked during the run is not unlocked'; Assert (-not $DirU['lee'].LockedOut) 'final check: lee is still locked out'
    Invoke-DomainUserAudit $Cfg.Admins $Cfg.Users
    Assert (-not $DirU['lee'].LockedOut -and -not $DirU['lee'].AccountExpirationDate) 'a README account is still locked out or expired'
    Assert ($DirU['bo'].AccountExpirationDate -eq $later) 'an expiry date still to come was cleared'
    Assert-Line '^\[!\] lee may sign in only at: PC9' 'the workstation limit is not reported'; Assert-Line '^\[!\] lee may sign in only at certain hours' 'the logon hours are not reported'; Assert-NoLine '\[!\] bo may' 'a limit bo does not have is reported'

    # The final check and -Verify look at the accounts of a domain controller too.
    $TestOut.Clear(); Test-DcAccounts; Assert-Line '^\[\+\] Checked: README accounts' 'final check: a correct directory is reported'
    Add-TestUser 'mal' 1666; Add-ADGroupMember 'Schema Admins' -Members 'mal'; $DirU['bo'].Enabled = $false; $DirU.Remove('lee'); $TestOut.Clear(); Test-DcAccounts
    Assert-Line '^\[!\] README account lee does not exist' 'final check: a missing README account'; Assert-Line '^\[!\] README account bo is disabled' 'final check: a disabled README account'
    Assert-Line '^\[!\] Schema Admins contains mal' 'final check: a member who came back'
    'DC users: README accounts and the accounts of required services kept, missing administrator promoted, refused accounts and a wrong config handled'
} catch { [Console]::WriteLine("FAILED: $_ (line $($_.InvocationInfo.ScriptLineNumber))"); exit 1   # an error that only ends the script would count as passed
} finally { $env:TEMP = $oldTemp; $env:USERNAME = $oldUser; Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
