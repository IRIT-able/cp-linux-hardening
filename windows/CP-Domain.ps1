# Domain controller support for CP-Run.ps1 (loaded after CyberPatriot-Toolkit.ps1; used only when $IsDC).
#
# On a domain controller the local tools the toolkit normally uses do nothing useful:
#   - there are no local users or groups (accounts live in Active Directory),
#   - the password / lockout policy comes from the domain, not from secedit,
#   - user rights and the audit policy come from the "Default Domain Controllers Policy" GPO, which
#     re-applies its own values at every policy refresh and undoes anything set locally.
# So each of those steps has a domain version here that writes to the directory or to that GPO.
#
# Two well-known GPOs exist in every domain, always with these GUIDs.
$DcPolicyGuid = '{6AC1786C-016F-11D2-945F-00C04fB984F9}'       # Default Domain Controllers Policy
$DomainPolicyGuid = '{31B2F340-016D-11D2-945F-00C04FB984F9}'   # Default Domain Policy
# Groups whose members can take over the domain. Only README administrators may be in them.
$DcPrivGroups = 'Administrators', 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Account Operators', 'Backup Operators',
    'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins'

function Get-GpoFolder($Guid) {
    $root = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol)"
    $dns = try { (Get-ADDomain).DNSRoot } catch { $env:USERDNSDOMAIN }
    foreach ($p in @("$root\$dns\Policies\$Guid", "$env:windir\SYSVOL\domain\Policies\$Guid", "$env:windir\SYSVOL\sysvol\$dns\Policies\$Guid")) { if ($p -and (Test-Path -LiteralPath $p)) { return $p } }
}

# Runs PowerShell as the SYSTEM account and returns what it printed. On a domain controller SYSTEM may write to
# Group Policy objects and the forest configuration; a member of the built-in Administrators group who is not also a
# Domain / Enterprise Admin may not ("Insufficient access rights"), and group membership added now only counts
# after the next logon.
function Invoke-AsSystem([string]$Code, [int]$TimeoutSec = 120) {
    $id = 'cp-sys-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $ps1 = Join-Path $env:ProgramData "$id.ps1"; $out = Join-Path $env:ProgramData "$id.out"
    Set-Content -LiteralPath $ps1 -Encoding UTF8 -Value ("`$ErrorActionPreference = 'Stop'`ntry {`nImport-Module ActiveDirectory`n$Code`n} catch { `"ERROR: `$(`$_.Exception.Message)`" }")
    try {
        $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"& '$ps1' *> '$out'`""
        Register-ScheduledTask -TaskName $id -Action $a -User 'SYSTEM' -RunLevel Highest -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $id
        $end = (Get-Date).AddSeconds($TimeoutSec)
        do { Start-Sleep -Milliseconds 700; $t = Get-ScheduledTask -TaskName $id -ErrorAction SilentlyContinue } while ($t -and $t.State -eq 'Running' -and (Get-Date) -lt $end)
        Start-Sleep -Milliseconds 300
        if (Test-Path -LiteralPath $out) { @(Get-Content -LiteralPath $out) } else { 'ERROR: no output from the SYSTEM task' }
    } catch { "ERROR: $($_.Exception.Message)" }
    finally {
        Unregister-ScheduledTask -TaskName $id -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $ps1, $out -Force -ErrorAction SilentlyContinue
    }
}

# A changed GPO is only re-read when its version number goes up, in GPT.INI and on the GPO object in the directory.
function Step-GpoVersion($Guid) {
    $gp = Get-GpoFolder $Guid; if (-not $gp) { Warn "GPO $Guid not found in SYSVOL"; return }
    $ini = Join-Path $gp 'GPT.INI'; $txt = "$(Get-Content -LiteralPath $ini -Raw -ErrorAction SilentlyContinue)"
    $v = 1; if ($txt -match '(?im)^Version=(\d+)') { $v = [int]$matches[1] + 1 }
    if ($txt -match '(?im)^Version=\d+') { $txt = $txt -replace '(?im)^Version=\d+', "Version=$v" } else { $txt = "[General]`r`nVersion=$v`r`n" }
    Set-Content -LiteralPath $ini -Value $txt.TrimEnd() -Encoding ASCII
    $dn = "CN=$Guid,CN=Policies,CN=System,$((Get-ADDomain).DistinguishedName)"
    try { Set-ADObject $dn -Replace @{ versionNumber = $v } -ErrorAction Stop }
    catch {
        $r = @(Invoke-AsSystem "Set-ADObject '$dn' -Replace @{ versionNumber = $v }; 'ok'")
        if ($r -notcontains 'ok') { Warn "GPO version not updated in the directory ($($r -join ' ')) - in gpmc.msc open and close the policy once, then gpupdate /force"; return }
    }
    $v
}

# Replaces the given keys in one section of a GPO's security template (GptTmpl.inf); other lines are kept.
# The first change of a run keeps the original as C:\cp-quarantine\<name>.before-cp (it shows what was planted).
function Set-GpoSecSection($Guid, $Section, [System.Collections.IDictionary]$Values) {
    $gp = Get-GpoFolder $Guid; if (-not $gp) { Warn "GPO $Guid not found in SYSVOL"; return $false }
    $dir = Join-Path $gp 'MACHINE\Microsoft\Windows NT\SecEdit'; $inf = Join-Path $dir 'GptTmpl.inf'
    if (-not (Test-Path -LiteralPath $inf)) { New-Item -ItemType Directory -Force $dir | Out-Null; Set-Content -LiteralPath $inf -Encoding Unicode -Value @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1') }
    $q = 'C:\cp-quarantine'; New-Item -ItemType Directory -Force $q | Out-Null
    $bak = Join-Path $q ("GPO-$($Guid.Trim('{}').Substring(0, 8))-GptTmpl.inf.before-cp"); if (-not (Test-Path $bak)) { Copy-Item -LiteralPath $inf $bak -Force }
    $out = New-Object System.Collections.Generic.List[string]; $in = $false; $done = $false
    foreach ($l in Get-Content -LiteralPath $inf) {
        if ($l -match '^\s*\[(.+)\]\s*$') {
            $in = ($matches[1] -eq $Section); $out.Add($l)
            if ($in) { foreach ($k in $Values.Keys) { $out.Add("$k = $($Values[$k])") }; $done = $true }
            continue
        }
        if ($in -and $Values.Contains(($l -split '=')[0].Trim())) { continue }
        $out.Add($l)
    }
    if (-not $done) { $out.Add("[$Section]"); foreach ($k in $Values.Keys) { $out.Add("$k = $($Values[$k])") } }
    Set-Content -LiteralPath $inf -Value $out -Encoding Unicode
    $true
}

# ------------------------------------------------------------------------------
# Users and groups (the domain version of Invoke-UserAudit)
# ------------------------------------------------------------------------------
function Invoke-DomainUserAudit($admins, $users) {
    if (-not (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { Warn 'Active Directory PowerShell module missing - manage users in dsa.msc'; return }
    $admins = @($admins | Where-Object { $_ }); $users = @($users | Where-Object { $_ })
    $all = @($admins + $users + $env:USERNAME) | Sort-Object -Unique
    $sid = (Get-ADDomain).DomainSID.Value
    Head 'Domain users'
    Get-ADUser -Filter * -Properties PasswordLastSet, PasswordNeverExpires, DoesNotRequirePreAuth, LastLogonDate |
        Format-Table SamAccountName, Enabled, PasswordLastSet, PasswordNeverExpires, DoesNotRequirePreAuth, LastLogonDate -AutoSize | Out-String -Width 220 | Write-Host
    Info "You are '$env:USERNAME' - you are always kept."

    Head 'Unauthorized domain users'
    foreach ($u in Get-ADUser -Filter *) {
        if ($u.SamAccountName -in $all -or $u.SID.Value -match '-(500|501|502)$') { continue }
        if (CanDestroy "delete unauthorized domain user $($u.SamAccountName)") {
            try { Remove-ADUser $u -Confirm:$false -ErrorAction Stop; Ok "Removed unauthorized user $($u.SamAccountName)" } catch { Warn "Could not remove $($u.SamAccountName): $($_.Exception.Message)" }
        }
    }

    Head 'Privileged groups (only README administrators)'
    foreach ($g in $DcPrivGroups) {
        $grp = Get-ADGroup -Filter "Name -eq '$g'" -Properties member -ErrorAction SilentlyContinue; if (-not $grp) { continue }
        # .member, not Get-ADGroupMember: the latter fails on a group that holds an orphaned or foreign SID.
        foreach ($dn in @($grp.member)) {
            $m = Get-ADObject $dn -Properties sAMAccountName, objectSid -ErrorAction SilentlyContinue
            if (-not $m -or $m.ObjectClass -ne 'user') { continue }
            if ($m.sAMAccountName -in @($admins + $env:USERNAME) -or "$($m.objectSid)" -match '-500$') { continue }
            try { Remove-ADGroupMember $grp -Members $m -Confirm:$false -ErrorAction Stop; Ok "Removed $($m.sAMAccountName) from $g" } catch { Warn "Could not remove $($m.sAMAccountName) from ${g}: $($_.Exception.Message)" }
        }
    }
    # A README administrator must actually be one: directly in Administrators or in Domain Admins.
    $isAdmin = @(foreach ($g in 'Administrators', 'Domain Admins') { (Get-ADGroup $g -Properties member).member }) | ForEach-Object { (Get-ADObject $_ -Properties sAMAccountName -ErrorAction SilentlyContinue).sAMAccountName }
    foreach ($n in $admins) {
        if ($n -in $isAdmin -or -not (Get-ADUser -Filter "SamAccountName -eq '$n'")) { continue }
        try { Add-ADGroupMember 'Domain Admins' -Members $n -ErrorAction Stop; Ok "Added $n to Domain Admins (README administrator)" } catch { Warn "Could not add $n to Domain Admins: $($_.Exception.Message)" }
    }

    Head 'Missing users'
    foreach ($n in $all) {
        if (Get-ADUser -Filter "SamAccountName -eq '$n'") { continue }
        if (Ask "User '$n' is in the README but missing - create?" $true) {
            try { New-ADUser -Name $n -SamAccountName $n -AccountPassword (Get-NewPassword) -Enabled $true -ErrorAction Stop; Ok "Created user account $n" } catch { Warn "Could not create ${n}: $($_.Exception.Message)" }
        }
    }

    Head 'Account settings'
    # Every README account: the password is required and expires, is not stored reversibly, and Kerberos
    # pre-authentication is on (an account without it can be AS-REP roasted: its password cracked offline).
    foreach ($n in $all) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$n'" -Properties PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, UseDESKeyOnly, TrustedForDelegation, CannotChangePassword
        if (-not $u) { continue }
        $bad = @('PasswordNotRequired', 'DoesNotRequirePreAuth', 'AllowReversiblePasswordEncryption', 'UseDESKeyOnly', 'TrustedForDelegation', 'CannotChangePassword' | Where-Object { $u.$_ })
        if ($u.PasswordNeverExpires -and $n -ne $env:USERNAME) { $bad += 'PasswordNeverExpires' }
        if (-not $bad) { continue }
        try {
            # One write by DN: passing the $u read above to a second cmdlet wrote its stale userAccountControl back,
            # so "password never expires" and "reversible encryption" were set again after being cleared.
            $flags = @{ PasswordNotRequired = $false; AllowReversiblePasswordEncryption = $false; CannotChangePassword = $false
                        DoesNotRequirePreAuth = $false; UseDESKeyOnly = $false; TrustedForDelegation = $false }
            if ($n -ne $env:USERNAME) { $flags.PasswordNeverExpires = $false }
            Set-ADAccountControl -Identity $u.DistinguishedName @flags -ErrorAction Stop
            $v = Get-ADUser $u.DistinguishedName -Properties PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, UseDESKeyOnly, TrustedForDelegation, CannotChangePassword
            $left = @($flags.Keys | Where-Object { $v.$_ })
            if ($left) { Warn "Account flags on ${n} still set after the change: $($left -join ', ')" } else { Ok "Fixed account flags on $n ($($bad -join ', '))" }
        } catch { Warn "Account flags on ${n}: $($_.Exception.Message)" }
    }
    if (Ask 'Set a secure password on all authorized users except you?' ($Cfg.ResetPasswords -ne $false)) {
        $pw = Get-NewPassword
        foreach ($n in $all | Where-Object { $_ -ne $env:USERNAME -and $_ -notin @($Cfg.KeepPasswords) }) {
            if (-not (Get-ADUser -Filter "SamAccountName -eq '$n'")) { continue }
            try { Set-ADAccountPassword $n -Reset -NewPassword $pw -ErrorAction Stop; Ok "Changed password for $n" } catch { Warn "Password for ${n}: $($_.Exception.Message)" }
        }
    }
    foreach ($n in @($Cfg.ChangeAtLogon)) { try { Set-ADUser $n -ChangePasswordAtLogon $true -ErrorAction Stop; Ok "$n must change password at next logon (README)" } catch { Warn "$n : could not tick 'must change password at next logon'" } }
    foreach ($n in $all) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$n'"
        if ($u -and -not $u.Enabled -and (Ask "Authorized user '$n' is disabled - enable?" $true)) { Enable-ADAccount $u; Ok "Enabled $n" }
    }

    Head 'Built-in accounts'
    # Administrator (-500), Guest (-501) and krbtgt (-502) are found by SID: an image may have renamed them.
    foreach ($rid in '500', '501', '502') {
        $b = Get-ADUser "$sid-$rid" -Properties PasswordNeverExpires, PasswordNotRequired -ErrorAction SilentlyContinue; if (-not $b) { continue }
        if ($b.SamAccountName -eq $env:USERNAME) { continue }
        if ($b.PasswordNeverExpires -or $b.PasswordNotRequired) {
            try { Set-ADUser $b -PasswordNeverExpires $false -PasswordNotRequired $false -ErrorAction Stop; Ok "Built-in account $($b.SamAccountName): password required and expiring" } catch { Warn "Built-in account $($b.SamAccountName): $($_.Exception.Message)" }
        }
        if ($rid -eq '501' -and $Cfg.KeepGuest) { if (-not $b.Enabled) { Enable-ADAccount $b; Ok 'Enabled Guest (README: guest stays enabled)' }; continue }
        if ($rid -ne '502' -and $b.Enabled) { Disable-ADAccount $b; Ok "Disabled built-in account $($b.SamAccountName)" }
    }
    $meUser = Get-ADUser $env:USERNAME -Properties PasswordNeverExpires -ErrorAction SilentlyContinue
    if ($meUser.PasswordNeverExpires) { Warn "Your own account '$env:USERNAME' has 'Password never expires' ticked. Untick it by hand in dsa.msc once you know its password." }

    Head 'Left for a person to decide'
    Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName | Where-Object { $_.SID.Value -notmatch '-502$' } |
        ForEach-Object { Warn "User with a service name (Kerberoastable - remove it unless the README needs that service): $($_.SamAccountName) $($_.ServicePrincipalName -join ', ')" }
    Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue | ForEach-Object { Warn "Fine-grained password policy overrides the domain policy: $($_.Name) (minimum length $($_.MinPasswordLength)) - check it in dsac.exe" }
}

# ------------------------------------------------------------------------------
# Password + lockout policy for the domain
# ------------------------------------------------------------------------------
function Set-DomainPasswordPolicy {
    try {
        Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain) -MinPasswordLength 14 -ComplexityEnabled $true -PasswordHistoryCount 24 `
            -MaxPasswordAge '60.00:00:00' -MinPasswordAge '1.00:00:00' -LockoutThreshold 5 -LockoutDuration '00:30:00' -LockoutObservationWindow '00:30:00' `
            -ReversibleEncryptionEnabled $false -ErrorAction Stop
        Ok 'Domain password policy: length 14, complexity, history 24, age 1-60 days; lockout after 5 for 30 minutes'
    } catch { Warn "Domain password policy: $($_.Exception.Message) - set it in gpmc.msc > Default Domain Policy" }
    # Kerberos policy lives in the same GPO; these are the Windows defaults and the secure values.
    if (Set-GpoSecSection $DomainPolicyGuid 'Kerberos Policy' ([ordered]@{ MaxTicketAge = 10; MaxRenewAge = 7; MaxServiceAge = 600; MaxClockSkew = 5; TicketValidateClient = 1 })) {
        if (Step-GpoVersion $DomainPolicyGuid) { Ok 'Kerberos policy: ticket 10 h, renewal 7 days, service ticket 600 min, clock skew 5 min, logon restrictions enforced' }
    }
}

# ------------------------------------------------------------------------------
# User rights: written to the Default Domain Controllers Policy, then applied
# ------------------------------------------------------------------------------
function Get-DcUserRights {
    $A = '*S-1-5-32-544'; $G = '*S-1-5-32-546'; $LS = '*S-1-5-19'; $NS = '*S-1-5-20'; $SVC = '*S-1-5-6'; $AU = '*S-1-5-11'; $EDC = '*S-1-5-9'
    $r = [ordered]@{
        SeTrustedCredManAccessPrivilege = ''; SeTcbPrivilege = ''; SeCreateTokenPrivilege = ''; SeCreatePermanentPrivilege = ''
        SeLockMemoryPrivilege = ''; SeRelabelPrivilege = ''; SeSyncAgentPrivilege = ''
        SeNetworkLogonRight = "$AU,$A,$EDC"; SeMachineAccountPrivilege = $A; SeEnableDelegationPrivilege = $A
        SeInteractiveLogonRight = "$A,$EDC"; SeRemoteInteractiveLogonRight = $A; SeBatchLogonRight = $A
        SeBackupPrivilege = $A; SeRestorePrivilege = $A; SeShutdownPrivilege = $A; SeRemoteShutdownPrivilege = $A
        SeSystemtimePrivilege = "$LS,$A"; SeTimeZonePrivilege = "$LS,$A"; SeCreatePagefilePrivilege = $A
        SeCreateSymbolicLinkPrivilege = $A; SeDebugPrivilege = $A; SeLoadDriverPrivilege = $A; SeSecurityPrivilege = $A
        SeSystemEnvironmentPrivilege = $A; SeManageVolumePrivilege = $A; SeProfileSingleProcessPrivilege = $A
        SeTakeOwnershipPrivilege = $A; SeUndockPrivilege = $A
        SeIncreaseQuotaPrivilege = "$LS,$NS,$A"; SeAuditPrivilege = "$LS,$NS"; SeAssignPrimaryTokenPrivilege = "$LS,$NS"
        SeCreateGlobalPrivilege = "$LS,$NS,$A,$SVC"; SeImpersonatePrivilege = "$LS,$NS,$A,$SVC"
        SeIncreaseBasePriorityPrivilege = "$A,*S-1-5-90-0"
        SeSystemProfilePrivilege = "$A,*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420"
        SeDenyNetworkLogonRight = $G; SeDenyBatchLogonRight = $G; SeDenyServiceLogonRight = $G; SeDenyInteractiveLogonRight = $G; SeDenyRemoteInteractiveLogonRight = $G
    }
    if ("$($Cfg.RemoteDesktop)" -match '^(y|req)') { $r.SeRemoteInteractiveLogonRight = "$A,*S-1-5-32-555" }
    if ($Cfg.KeepGuest) { $r.SeDenyInteractiveLogonRight = '' }
    $r
}
# Current user rights as secedit reports them: name -> sorted, comma-joined list.
function Get-EffectiveRights {
    $f = Join-Path $env:TEMP ("cp-rights-" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.cfg'); $h = @{}
    secedit /export /cfg $f /areas USER_RIGHTS /quiet | Out-Null
    foreach ($l in Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) { if ($l -match '^(Se\w+)\s*=\s*(.*)$') { $h[$matches[1]] = $matches[2].Trim() } }
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; $h
}
function ConvertTo-RightList($s) { (("$s" -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object) -join ',' }
function Set-DcUserRights {
    $want = Get-DcUserRights; $before = Get-EffectiveRights
    foreach ($k in $want.Keys) { if ((ConvertTo-RightList $before[$k]) -ne (ConvertTo-RightList $want[$k])) { Say "  [was] $k = $($before[$k])" DarkGray } }
    if (-not (Set-GpoSecSection $DcPolicyGuid 'Privilege Rights' $want)) { return }
    $v = Step-GpoVersion $DcPolicyGuid
    # Also applied directly, so it holds now even if the policy refresh is slow.
    $t = Join-Path $env:TEMP 'cp-dcrights.inf'; $db = Join-Path $env:TEMP 'cp-dcrights.sdb'
    @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]') + ($want.Keys | ForEach-Object { "$_ = $($want[$_])" }) | Set-Content $t -Encoding Unicode
    Remove-Item $db -ErrorAction SilentlyContinue; secedit /configure /db $db /cfg $t /areas USER_RIGHTS /quiet | Out-Null
    Remove-Item $t, $db -ErrorAction SilentlyContinue
    gpupdate /target:computer /force | Out-Null
    $after = Get-EffectiveRights; $left = @($want.Keys | Where-Object { (ConvertTo-RightList $after[$_]) -ne (ConvertTo-RightList $want[$_]) })
    # Something can write the policy file again while the run works (a practice DC put a removed account back within a minute):
    # read the file, write the rights that are still wrong once more, bump the version and refresh, up to two more times.
    for ($try = 1; $left -and $try -le 2; $try++) {
        $gp = Get-GpoFolder $DcPolicyGuid; $inf = Join-Path $gp 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        foreach ($k in $left) { $l = @(Get-Content -LiteralPath $inf -ErrorAction SilentlyContinue | Where-Object { $_ -match "^\s*$k\s*=" }) -join ' | '; Warn "User right $k did not hold (try $try): the policy file has '$l', in effect '$($after[$k])'; writing it again" }
        $fix = [ordered]@{}; foreach ($k in $left) { $fix[$k] = $want[$k] }
        if (-not (Set-GpoSecSection $DcPolicyGuid 'Privilege Rights' $fix)) { break }
        [void](Step-GpoVersion $DcPolicyGuid); Start-Sleep 5; gpupdate /target:computer /force | Out-Null
        $after = Get-EffectiveRights; $left = @($want.Keys | Where-Object { (ConvertTo-RightList $after[$_]) -ne (ConvertTo-RightList $want[$_]) })
    }
    if ($left) { foreach ($k in $left) { Warn "User right $k is still '$($after[$k])' - set it in gpmc.msc > Default Domain Controllers Policy" } }
    else { Ok "User rights: all $($want.Count) set in the Default Domain Controllers Policy$(if ($v) { " (version $v)" })" }
}

# ------------------------------------------------------------------------------
# Audit policy: a GPO audit.csv overrides auditpol at every refresh
# ------------------------------------------------------------------------------
function Set-DcAuditPolicy {
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    $changed = $false
    foreach ($guid in $DcPolicyGuid, $DomainPolicyGuid) {
        $gp = Get-GpoFolder $guid; if (-not $gp) { continue }
        $csv = Join-Path $gp 'MACHINE\Microsoft\Windows NT\Audit\audit.csv'
        if (-not (Test-Path -LiteralPath $csv)) { continue }   # this GPO sets no audit policy: nothing to override ours
        $bk = Join-Path $env:TEMP 'cp-audit-backup.csv'; Remove-Item $bk -ErrorAction SilentlyContinue; auditpol /backup /file:$bk | Out-Null
        $rows = @(Get-Content $bk -ErrorAction SilentlyContinue | Where-Object { $_ -match ',\{0CCE9' } | ForEach-Object { $_ -replace '^[^,]*,', ',' })
        Remove-Item $bk -ErrorAction SilentlyContinue
        if (-not $rows) { Warn 'Could not read the audit policy back (auditpol /backup) - set it in gpmc.msc > Advanced Audit Policy'; continue }
        $q = 'C:\cp-quarantine'; New-Item -ItemType Directory -Force $q | Out-Null
        $bak = Join-Path $q ("GPO-$($guid.Trim('{}').Substring(0, 8))-audit.csv.before-cp"); if (-not (Test-Path $bak)) { Copy-Item -LiteralPath $csv $bak -Force }
        @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value') + $rows | Set-Content -LiteralPath $csv -Encoding ASCII
        if (Step-GpoVersion $guid) { $changed = $true }
    }
    if ($changed) { gpupdate /target:computer /force | Out-Null }
    $none = @(auditpol /get /category:* | Where-Object { $_ -match 'No Auditing\s*$' })
    if ($none) { Warn "Auditing is still off for: $(($none | ForEach-Object { $_.Trim() -replace '\s{2,}.*$', '' }) -join ', ') - set it in gpmc.msc > Advanced Audit Policy" }
    else { Ok "Auditing: success + failure for every subcategory$(if ($changed) { ' (written to the domain controller policy as well)' })" }
}

# ------------------------------------------------------------------------------
# Domain controller security options
# ------------------------------------------------------------------------------
function Set-DcSecurity {
    # LDAP signing is a registry value the Default Domain Controllers Policy sets (1 = none required by default).
    if (Set-GpoSecSection $DcPolicyGuid 'Registry Values' ([ordered]@{ 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity' = '4,2' })) { [void](Step-GpoVersion $DcPolicyGuid) }
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' LDAPServerIntegrity 2 'Domain controller: LDAP server signing required'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' LdapEnforceChannelBinding 2 'Domain controller: LDAP channel binding always'
    # Zerologon: an allow list lets the accounts it names use the vulnerable Netlogon secure channel (Everyone, when planted). Windows sets none.
    $nl = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $va = (Get-ItemProperty $nl -Name VulnerableChannelAllowList -ErrorAction SilentlyContinue).VulnerableChannelAllowList
    if ($va) { Remove-ItemProperty $nl -Name VulnerableChannelAllowList -Force -ErrorAction SilentlyContinue; Ok "Netlogon vulnerable secure-channel allow list removed ($va)" }
    Set-Reg $nl FullSecureChannelProtection 1 'Domain controller: Netlogon secure channel enforced for every account'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' RefusePasswordChange 0 'Domain controller: machine account password changes accepted'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' FullSecureChannelProtection 1 'Netlogon: secure channel protection enforced'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SubmitControl 0 'Domain controller: server operators cannot schedule tasks'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' PacRequestorEnforcement 2 'Kerberos: PAC requestor checked'
    # The DFS Namespace service lists Remote Registry as a dependency. Remote Registry is disabled by the services
    # step, and then DFS (SYSVOL / NETLOGON referrals) cannot start: drop the dependency instead of keeping the service.
    $dfs = Get-Service Dfs -ErrorAction SilentlyContinue
    if ($dfs) {
        $deps = @($dfs.ServicesDependedOn | ForEach-Object { $_.Name })
        if ('RemoteRegistry' -in $deps) { sc.exe config Dfs depend= (@($deps | Where-Object { $_ -ne 'RemoteRegistry' }) -join '/') | Out-Null; Ok 'DFS Namespace no longer depends on Remote Registry' }
        if ($dfs.Status -ne 'Running') { Start-Service Dfs -ErrorAction SilentlyContinue }
    }
}

# File sharing must work on a domain controller: clients read Group Policy and logon scripts from SYSVOL / NETLOGON.
function Repair-DcSharing {
    foreach ($b in Get-NetAdapterBinding -ComponentID ms_server, ms_msclient, ms_tcpip6 -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled }) {
        Enable-NetAdapterBinding -Name $b.Name -ComponentID $b.ComponentID -ErrorAction SilentlyContinue; Ok "Re-enabled $($b.DisplayName) on $($b.Name) (a domain controller needs it)"
    }
}
function Test-DcHealth {
    if (-not (Get-NetTCPConnection -LocalPort 445 -State Listen -ErrorAction SilentlyContinue)) { Warn 'Port 445 is not listening: SYSVOL and NETLOGON are unreachable. Check ncpa.cpl > adapter > File and Printer Sharing for Microsoft Networks is ticked, then Restart-Service LanmanServer -Force' }
    elseif (-not (Test-Path '\\localhost\SYSVOL')) { Warn 'SYSVOL share is not reachable (\\localhost\SYSVOL) - Group Policy cannot be read' }
    else { Ok 'Checked: SYSVOL reachable over file sharing' }
    foreach ($s in 'NTDS', 'DNS', 'Netlogon', 'Kdc', 'DFSR') { $x = Get-Service $s -ErrorAction SilentlyContinue; if ($x -and $x.Status -ne 'Running') { Warn "Domain controller service $s is $($x.Status) - start it (services.msc)" } }
    try { [void](Get-ADDomain -ErrorAction Stop); Ok 'Checked: Active Directory answers' } catch { Warn "Active Directory does not answer: $($_.Exception.Message)" }
}
