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

# Text for a directory filter in single quotes: an apostrophe in a name (o'neil) is doubled, or the whole step ends there.
function ConvertTo-AdText($s) { "$s" -replace "'", "''" }
# A member by its DN, or nothing. The directory cmdlets throw for an object they cannot find (a member from another domain)
# whatever ErrorAction says, and that would end the step.
function Get-DcObject($Dn) { try { Get-ADObject $Dn -Properties sAMAccountName, objectSid -ErrorAction Stop } catch { } }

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
# -User: the user part changed (its count is the upper 16 bits).
function Step-GpoVersion($Guid, [switch]$User) {
    $gp = Get-GpoFolder $Guid; if (-not $gp) { Warn "GPO $Guid not found in SYSVOL"; return }
    $ini = Join-Path $gp 'GPT.INI'; $txt = "$(Get-Content -LiteralPath $ini -Raw -ErrorAction SilentlyContinue)"
    $step = if ($User) { 65536 } else { 1 }
    $v = $step; if ($txt -match '(?im)^Version=(\d+)') { $v = [int]$matches[1] + $step }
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

# --- every policy of the domain, not only the two default ones: a policy linked above them, or enforced, wins --------------
function Get-GpoGuids {
    $gp = Get-GpoFolder $DcPolicyGuid; if (-not $gp) { $gp = Get-GpoFolder $DomainPolicyGuid }; if (-not $gp) { return }
    Get-ChildItem -LiteralPath (Split-Path $gp) -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]{36}\}$' } | ForEach-Object { $_.Name }
}
function Get-GpoName($Guid) {
    $n = try { (Get-GPO -Guid $Guid.Trim('{}') -ErrorAction Stop).DisplayName } catch { }
    if ($n) { $n } elseif ($Guid -eq $DcPolicyGuid) { 'Default Domain Controllers Policy' } elseif ($Guid -eq $DomainPolicyGuid) { 'Default Domain Policy' } else { $Guid }
}
# What a policy's security template says in one section: key -> value (empty when it has no template or section).
function Get-GpoValues($Guid, $Section) {
    $h = @{}; $gp = Get-GpoFolder $Guid; if (-not $gp) { return $h }
    $inf = Join-Path $gp 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'; $in = $false
    if (Test-Path -LiteralPath $inf) { foreach ($l in Get-Content -LiteralPath $inf) {
        if ($l -match '^\s*\[(.+)\]\s*$') { $in = $matches[1] -eq $Section } elseif ($in -and $l -match '^\s*([^=]+?)\s*=\s*(.*?)\s*$') { $h[$matches[1]] = $matches[2] } } }
    $h
}
# Changes keys that a policy's template already has in one section: key -> new value, or $null to drop the line. Keeps the
# original once in C:\cp-quarantine and raises the policy's version. $true when the file was changed.
function Edit-GpoValues($Guid, $Section, [System.Collections.IDictionary]$Values) {
    if (-not $Values.Count) { return $false }
    $name = Get-GpoName $Guid; $inf = Join-Path (Get-GpoFolder $Guid) 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'; $in = $false; $did = @()
    try {
        $out = @(foreach ($l in Get-Content -LiteralPath $inf -ErrorAction Stop) {
            if ($l -match '^\s*\[(.+)\]\s*$') { $in = $matches[1] -eq $Section }
            elseif ($in -and $l -match '^(\s*([^=]+?)\s*=\s*)(.*?)\s*$' -and $Values.Contains($matches[2])) {
                $new = $Values[$matches[2]]
                if ($null -eq $new) { $did += "$($matches[2]) = $($matches[3]) taken out"; continue }
                if ("$new" -ne $matches[3]) { $did += "$($matches[2]) = $new (was $($matches[3]))"; $l = "$($matches[1])$new" }
            }
            $l
        })
        if (-not $did) { return $false }
        $q = 'C:\cp-quarantine'; New-Item -ItemType Directory -Force $q | Out-Null
        $bak = Join-Path $q ("GPO-$($Guid.Trim('{}').Substring(0, 8))-GptTmpl.inf.before-cp"); if (-not (Test-Path -LiteralPath $bak)) { Copy-Item -LiteralPath $inf $bak -Force -ErrorAction Stop }
        Set-Content -LiteralPath $inf -Value $out -Encoding Unicode -ErrorAction Stop
    } catch { Warn "Domain policy '$name' could not be changed ($($_.Exception.Message)) - correct it in gpmc.msc > Security Settings: $($did -join '; ')"; return $false }
    foreach ($d in $did) { Ok "Domain policy '$name': $d" }
    [void](Step-GpoVersion $Guid)
    $true
}

# Security-option registry values as a policy template names them: the safe value and a test for "weakened".
$SecRegSafe = @{
    'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnablePlainTextPassword'  = @('0', { param($v) $v -ne '0' })
    'MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash'                                          = @('1', { param($v) $v -ne '1' })
    'MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel'                              = @('5', { param($v) [int]$v -lt 3 })
    'MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous'                                 = @('1', { param($v) $v -eq '0' })
    'MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM'                              = @('1', { param($v) $v -eq '0' })
    'MACHINE\System\CurrentControlSet\Control\Lsa\EveryoneIncludesAnonymous'                         = @('0', { param($v) $v -ne '0' })
    'MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature'      = @('1', { param($v) $v -eq '0' })
    'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature' = @('1', { param($v) $v -eq '0' })
    'MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RestrictNullSessAccess'        = @('1', { param($v) $v -eq '0' })
    'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA'                    = @('1', { param($v) $v -eq '0' })
}
# [Registry Values]: a refresh would write a weak value there back over the registry. Each gets the value this run set, or the
# safe one of the list above; the Zerologon allow list has no safe value and goes.
function Repair-GpoRegistry {
    $want = @{}; $changed = $false
    foreach ($d in $Desired) { if ($d.Kind -eq 'reg' -and $d.Path -match '^(HKLM:|Registry::HKEY_LOCAL_MACHINE)\\(.+?)\\?$') { $want["MACHINE\$($matches[2])\$($d.Name)"] = $d } }
    foreach ($guid in @(Get-GpoGuids)) {
        $have = Get-GpoValues $guid 'Registry Values'; $fix = @{}
        foreach ($k in $have.Keys) {
            if ($k -match '\\Netlogon\\Parameters\\VulnerableChannelAllowList$') { $fix[$k] = $null; continue }
            $type, $data = "$($have[$k])" -split ',', 2; $data = "$data".Trim(); $d = $want[$k]
            if ($d) {
                if ($type -eq '4' -and $d.Type -eq 'DWord' -and "$($d.Value)" -match '^\d+$' -and $data -ne "$($d.Value)") { $fix[$k] = "4,$($d.Value)" }
                elseif ($type -eq '1' -and $d.Type -eq 'String' -and $data.Trim('"') -ne "$($d.Value)") { $fix[$k] = "1,`"$($d.Value)`"" }
            } elseif ($type -eq '4' -and $data -match '^\d+$' -and $SecRegSafe.ContainsKey($k) -and (& $SecRegSafe[$k][1] $data)) { $fix[$k] = "4,$($SecRegSafe[$k][0])" }
        }
        if (Edit-GpoValues $guid 'Registry Values' $fix) { $changed = $true }
    }
    $changed
}

# ------------------------------------------------------------------------------
# Users and groups (the domain version of Invoke-UserAudit)
# ------------------------------------------------------------------------------
# What runs as an ordinary account: services, scheduled tasks and, when IIS is critical, its application pools.
# Needed = something the README requires, so the account must stay; anything else is only named in the log (a planted
# task or service must not save the account it runs as).
function Get-DcRunAsAccounts {
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        if (-not $s.StartName -or $s.StartName -match '^(\.\\)?(LocalSystem$|NT AUTHORITY\\|NT SERVICE\\)') { continue }
        $all.Add([pscustomobject]@{ Name = $s.StartName; What = "service $($s.Name) ($($s.DisplayName))"; Service = $true; Needed = [bool](Test-ServiceNeeded $s) })
    }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        if (-not $t.Principal.UserId) { continue }
        # needed: what it starts is in the config's KeepPaths or RequiredApps, and Windows holds the account's password for it
        $need = $t.TaskPath -notlike '\Microsoft\*' -and "$($t.Principal.LogonType)" -eq 'Password' -and @($t.Actions | Where-Object { Test-KeptCommand $t.TaskName "$($_.Execute) $($_.Arguments)" }).Count
        $all.Add([pscustomobject]@{ Name = $t.Principal.UserId; What = "scheduled task $($t.TaskPath)$($t.TaskName)"; Service = $false; Needed = [bool]$need })
    }
    if (($IisCritical -or 'W3SVC' -in $GoodServices) -and $AppCmd -and (Test-Path -LiteralPath $AppCmd)) {
        foreach ($n in @(& $AppCmd list apppool /text:processModel.userName)) { if ("$n".Trim()) { $all.Add([pscustomobject]@{ Name = "$n".Trim(); What = 'an IIS application pool'; Service = $false; Needed = -not (Test-AdminAccount "$n".Trim()) }) } }   # Set-IIS takes an administrator's account out of a pool
    }
    # CORP\name and name@corp.test both mean the domain account "name"
    foreach ($a in $all) { $a.Name = "$($a.Name)" -replace '^.*\\' -replace '@.*$'; $a }
}
# Domain users the README does not name (never the built-in accounts, RIDs 500-504).
function Get-DcExtraUsers($Names) { Get-ADUser -Filter * | Where-Object { $_.SamAccountName -notin $Names -and $_.SID.Value -notmatch '-(500|501|502|503|504)$' } }
# The workstation's check in Test-CpConfig, for the directory: half of the accounts or more would go = probably the wrong README.
# $Kept: accounts that stay anyway, because a required service runs as them.
function Get-DcMassRemoval($Names, $Kept) {
    $dir = @(Get-ADUser -Filter * | Where-Object { $_.SID.Value -notmatch '-(500|501|502|503|504)$' }); $gone = @(Get-DcExtraUsers $Names | Where-Object { $_.SamAccountName -notin @($Kept) })
    if ($dir.Count -ge 4 -and $gone.Count -ge ($dir.Count - $gone.Count)) { "$($gone.Count) of $($dir.Count) domain users are not in the config - that looks like the wrong README or a short Users list" }
}
# Deletes an account; what is needed to make it again is kept in C:\cp-quarantine. One that cannot be deleted is disabled.
function Remove-DcUser($u) {
    $n = $u.SamAccountName; $dn = $u.DistinguishedName
    try {
        $q = 'C:\cp-quarantine'; New-Item -ItemType Directory -Force $q | Out-Null
        Get-ADUser $dn -Properties MemberOf, ServicePrincipalName, Description, UserPrincipalName, DisplayName, HomeDirectory, ScriptPath -ErrorAction Stop |
            Select-Object SamAccountName, DisplayName, UserPrincipalName, DistinguishedName, @{ n = 'SID'; e = { $_.SID.Value } }, Enabled, Description, HomeDirectory, ScriptPath, @{ n = 'MemberOf'; e = { $_.MemberOf -join ' | ' } }, @{ n = 'ServicePrincipalName'; e = { $_.ServicePrincipalName -join ' | ' } } |
            Format-List | Out-String -Width 4000 | Add-Content -LiteralPath (Join-Path $q 'removed-domain-users.txt') -Encoding UTF8 -ErrorAction Stop
    } catch { Warn "Could not note down the groups of $n before removing it: $($_.Exception.Message)" }
    try { Remove-ADUser $u -Confirm:$false -ErrorAction Stop; Ok "Removed unauthorized user $n"; return } catch { $why = $_.Exception.Message }
    # "Protect object from accidental deletion" makes the directory refuse the delete
    try {
        Set-ADObject $dn -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
        Remove-ADUser $u -Confirm:$false -ErrorAction Stop; Ok "Removed unauthorized user $n (it was protected from deletion)"; return
    } catch { $why = $_.Exception.Message }
    try { Disable-ADAccount $dn -ErrorAction Stop; Warn "Could not remove $n ($why) - disabled it instead; delete it in dsa.msc" } catch { Warn "Could not remove or disable ${n}: $why" }
}
# Everyone, Anonymous, Authenticated Users, Users, Guests, Domain Users / Guests / Computers: never in a privileged group.
function Test-BroadSid($Sid) { "$Sid" -match '^\*?S-1-(1-0|5-7|5-11|5-32-545|5-32-546|5-21-[\d-]+-(513|514|515))$' }
# The members the config's Groups gives a group (@() when it does not name the group).
function Get-ReadmeMembers($Group) { if ($Cfg.Groups -is [System.Collections.IDictionary] -and $Cfg.Groups.Contains("$Group")) { @($Cfg.Groups["$Group"] | Where-Object { $_ }) } }
# Why a member (from Get-ADObject) may not simply stay in a privileged group: 'user', 'broad', 'group' (one the README does
# not name) or 'other' (computer, service account, someone from another domain); nothing when it may.
function Get-DcMemberKind($m, $Allowed) {
    $ms = "$($m.objectSid)"
    if (Test-BroadSid $ms) { return 'broad' }
    if ($m.ObjectClass -in 'user', 'inetOrgPerson') { if ($m.sAMAccountName -in $Allowed -or $ms -match '^S-1-5-21-.*-500$') { return }; return 'user' }
    if ($m.ObjectClass -eq 'group') { if ($ms -match '^S-1-5-21-.*-(512|519)$' -or ($m.sAMAccountName -and $Cfg.Groups -is [System.Collections.IDictionary] -and $Cfg.Groups.Contains($m.sAMAccountName))) { return }; return 'group' }
    'other'
}
# Everyone in a privileged group who is not a README administrator (or named for that group in the config's Groups).
# A user's primary group is not in the group's member list: those are found by primaryGroupID (Kind 'primary').
function Get-DcPrivMembers($admins) {
    foreach ($g in $DcPrivGroups) {
        $grp = Get-ADGroup -Filter "Name -eq '$g'" -Properties member -ErrorAction SilentlyContinue; if (-not $grp) { continue }
        $ok = @($admins) + $env:USERNAME + @(Get-ReadmeMembers $g)
        # .member, not Get-ADGroupMember: the latter fails on a group that holds an orphaned or foreign SID.
        foreach ($dn in @($grp.member | Where-Object { $_ })) {
            $m = Get-DcObject $dn; if (-not $m) { continue }
            $kind = Get-DcMemberKind $m $ok; if (-not $kind) { continue }
            $who = if ($m.sAMAccountName) { $m.sAMAccountName } else { switch ("$($m.objectSid)") { 'S-1-1-0' { 'Everyone' } 'S-1-5-7' { 'Anonymous' } 'S-1-5-11' { 'Authenticated Users' } default { "$_" } } }
            [pscustomobject]@{ Group = $g; Grp = $grp; Member = $m; Who = $who; Kind = $kind }
        }
        if ("$($grp.SID)" -match '^S-1-5-21-[\d-]+-(\d+)$') {
            foreach ($u in @(Get-ADUser -LDAPFilter "(primaryGroupID=$($matches[1]))" | Where-Object { $_ })) {
                if ($u.SamAccountName -notin $ok -and $u.SID.Value -notmatch '-500$') { [pscustomobject]@{ Group = $g; Grp = $grp; Member = $u; Who = $u.SamAccountName; Kind = 'primary' } }
            }
        }
    }
}
# An account the README does not name that something it requires runs as: it may need the group to do its work, as on a member server.
function Get-DcServiceMember($x, $Needed) {
    if ($x.Kind -notin 'user', 'primary' -or $x.Who -in @(@($Cfg.Admins) + @($Cfg.Users))) { return }
    @($Needed | Where-Object { $_.Name -eq $x.Who } | ForEach-Object What) -join ', '
}
# Takes a member out by its DN: Remove-ADGroupMember does not accept Everyone or Authenticated Users (foreign principals).
function Remove-DcMember($GroupDn, $MemberDn) {
    try { Set-ADGroup $GroupDn -Remove @{ member = $MemberDn } -ErrorAction Stop }
    catch {
        $r = @(Invoke-AsSystem "Set-ADGroup '$($GroupDn -replace "'", "''")' -Remove @{ member = '$($MemberDn -replace "'", "''")' }; 'ok'")
        if ($r -notcontains 'ok') { throw "$($r -join ' ')" }
    }
}
# "Helpdesk (ann, bo)": a nested group with the people it brings in.
function Get-DcNestedText($x) {
    if ($x.Kind -ne 'group') { return "$($x.Who) ($($x.Member.ObjectClass))" }
    $in = @(try { Get-ADGroupMember $x.Member.DistinguishedName -Recursive -ErrorAction Stop | ForEach-Object SamAccountName } catch { })
    "group $($x.Who) ($(if ($in) { $in -join ', ' } else { 'no members' }))"
}
# [Group Membership] ("Restricted Groups") of the domain policies is applied at every refresh: "__Members" is a group's exact
# list (whoever is missing is added, whoever is not on it leaves), "__Memberof" puts one account into groups. For the
# privileged groups a list that names an outsider or leaves a README administrator out is dropped - dropping it takes nobody
# out of the group - and an outsider's memberships are cut. -Show only reports. Groups.xml (Preferences) is always only reported.
function Repair-GpoGroups($admins, [switch]$Show) {
    $priv = @{}; $changed = $false; $ok = @($admins) + $env:USERNAME
    foreach ($g in $DcPrivGroups) { $grp = Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue; if ($grp) { $priv["$($grp.SID)"] = $g } }
    # "*S-1-5-..." or "CORP\name" -> the directory object, or just the SID when nothing in the directory has it
    $find = {
        param($e)
        $e = "$e".Trim(); $id = $e.TrimStart('*') -replace '^.*\\'
        $m = try { Get-ADObject -Filter "$(if ($id -match '^S-1-') { 'objectSid' } else { 'sAMAccountName' }) -eq '$(ConvertTo-AdText $id)'" -Properties sAMAccountName, objectSid -ErrorAction Stop | Select-Object -First 1 } catch { }
        if ($m) { $m } else { [pscustomobject]@{ sAMAccountName = $id; objectSid = $id; ObjectClass = '' } }
    }
    foreach ($guid in @(Get-GpoGuids)) {
        $have = Get-GpoValues $guid 'Group Membership'; $fix = @{}; $name = Get-GpoName $guid
        foreach ($k in $have.Keys) {
            if ($k -notmatch '^(.+?)__(Members|Memberof)$') { continue }
            $what = $matches[2]; $who = & $find $matches[1]; $list = @($have[$k] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($what -eq 'Members') {
                $g = $priv["$($who.objectSid)"]; if (-not $g) { continue }
                $in = @($list | ForEach-Object { & $find $_ }); $gok = $ok + @(Get-ReadmeMembers $g)
                $odd = @($in | Where-Object { Get-DcMemberKind $_ $gok } | ForEach-Object { $_.sAMAccountName })
                $lost = @(if ($g -in 'Administrators', 'Domain Admins') { $admins | Where-Object { $_ -and $_ -notin $in.sAMAccountName } })
                if (-not $odd -and -not $lost) { continue }
                if ($Show) { Warn "Domain policy '$name' sets the members of $g at every refresh$(if ($odd) { ", also $($odd -join ', ')" })$(if ($lost) { ", without $($lost -join ', ')" }) (would be dropped)" } else { $fix[$k] = $null }
            } else {
                $bad = @($list | Where-Object { $g = $priv["$((& $find $_).objectSid)"]; $g -and (Get-DcMemberKind $who ($ok + @(Get-ReadmeMembers $g))) }); if (-not $bad) { continue }
                $kind = Get-DcMemberKind $who $ok
                $gs = @($bad | ForEach-Object { $priv["$((& $find $_).objectSid)"] }) -join ', '
                if ($kind -eq 'group') { Warn "Domain policy '$name' puts the group $($who.sAMAccountName) into $gs - not in the README, decide by hand (gpmc.msc > Restricted Groups)"; continue }
                if ($Show) { Warn "Domain policy '$name' puts $($who.sAMAccountName) into $gs at every refresh (would be dropped)" } else { $fix[$k] = @($list | Where-Object { $_ -notin $bad }) -join ',' }
            }
        }
        if (Edit-GpoValues $guid 'Group Membership' $fix) { $changed = $true }
        $xml = Join-Path (Get-GpoFolder $guid) 'MACHINE\Preferences\Groups\Groups.xml'
        if (Test-Path -LiteralPath $xml) {
            try {
                foreach ($p in ([xml](Get-Content -LiteralPath $xml -Raw)).SelectNodes('//Group/Properties')) {
                    $gn = "$($p.groupName)" -replace '\s*\(built-in\)$'; $g = if ($priv["$($p.groupSid)"]) { $priv["$($p.groupSid)"] } elseif ($gn -in $DcPrivGroups) { $gn }; if (-not $g) { continue }
                    foreach ($m in $p.SelectNodes('Members/Member')) {
                        if ("$($m.action)" -ne 'ADD' -or -not (Get-DcMemberKind (& $find $(if ("$($m.sid)") { "*$($m.sid)" } else { "$($m.name)" })) ($ok + @(Get-ReadmeMembers $g)))) { continue }
                        Warn "Domain policy '$name' adds $($m.name) to $g at every refresh (gpmc.msc > Computer > Preferences > Control Panel Settings > Local Users and Groups) - remove that entry"
                    }
                }
            } catch { Warn "Domain policy '$name': Groups.xml could not be read ($($_.Exception.Message))" }
        }
    }
    if (-not $Show) { $changed }
}
# Enables an account and reads it back. One the directory refuses (no password that meets the policy) must not end the step.
# By DN: the object read earlier would write its old account flags back.
function Enable-DcAccount($u, $Done) {
    try { Enable-ADAccount $u.DistinguishedName -ErrorAction Stop }
    catch { Warn "Could not enable $($u.SamAccountName): $($_.Exception.Message) - set a password for it in dsa.msc, then enable it"; return }
    if ((Get-ADUser $u.DistinguishedName).Enabled) { Ok $Done } else { Warn "Could not enable $($u.SamAccountName): still disabled - set a password for it in dsa.msc, then enable it" }
}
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
    $extra = @(Get-DcExtraUsers $all); $runAs = @(if ($extra) { Get-DcRunAsAccounts })
    $mass = Get-DcMassRemoval $all @($runAs | Where-Object Needed | ForEach-Object Name)
    if ($mass) {
        Warn "No user was removed: $mass"
        Warn "Not in the config: $(($extra | ForEach-Object { $_.SamAccountName }) -join ', ') - correct Users and run again; if the config is right, delete them in dsa.msc or put 'DcUsers' in Fix (disables them)"
        $extra = @()
    }
    foreach ($u in $extra) {
        $n = $u.SamAccountName; $uses = @($runAs | Where-Object { $_.Name -eq $n })
        if (@($uses | Where-Object Needed)) { Warn "Kept ${n}: not in the README, but it runs $((@($uses | Where-Object Needed) | ForEach-Object What) -join ', '), which the README needs - check this account by hand"; continue }
        if (CanDestroy "delete unauthorized domain user $n") {
            if ($uses) { Warn "$n also ran $(($uses | ForEach-Object What) -join ', ') - that stops working without the account; check it against the README" }
            Remove-DcUser $u
        }
    }

    # Before the groups: a README administrator created here becomes one in the same run.
    Head 'Missing users'
    foreach ($n in $all) {
        if (Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'") { continue }
        if (Ask "User '$n' is in the README but missing - create?" $true) {
            try { New-ADUser -Name $n -SamAccountName $n -AccountPassword (Get-NewPassword) -Enabled $true -ErrorAction Stop; Ok "Created user account $n" } catch { Warn "Could not create ${n}: $($_.Exception.Message)" }
        }
    }

    Head 'Privileged groups (only README administrators)'
    [void](Repair-GpoGroups $admins)   # first: the policy refresh of a later step would put them back
    $needed = @(Get-DcRunAsAccounts | Where-Object Needed)
    foreach ($x in @(Get-DcPrivMembers $admins)) {
        $g = $x.Group; $runs = Get-DcServiceMember $x $needed
        if ($runs) { Warn "Kept in ${g}: $($x.Who) is not in the README, but it runs $runs, which the README needs - take it out in dsa.msc if that works without"; continue }
        # a nested group may be how the README's people get their work done: a person decides
        if ($x.Kind -in 'group', 'other') { Warn "$g also contains $(Get-DcNestedText $x) - not in the README: take it out in dsa.msc unless the README needs it"; continue }
        try {
            if ($x.Kind -eq 'primary') {   # nobody can leave their primary group: Domain Users becomes it first
                try { Add-ADGroupMember "$sid-513" -Members $x.Who -ErrorAction Stop } catch { }   # already a member: the next line decides
                Set-ADUser $x.Member.DistinguishedName -Replace @{ primaryGroupID = 513 } -ErrorAction Stop
            }
            if ($x.Kind -eq 'broad') { Remove-DcMember $x.Grp.DistinguishedName $x.Member.DistinguishedName } else { Remove-ADGroupMember $x.Grp -Members $x.Member -Confirm:$false -ErrorAction Stop }
            Ok "Removed $($x.Who) from $g$(if ($x.Kind -eq 'primary') { ' (it was the primary group)' })"
        } catch { Warn "Could not remove $($x.Who) from ${g}: $($_.Exception.Message)" }
    }
    # A README administrator must actually be one: directly in Administrators or in Domain Admins (also as the primary group).
    $isAdmin = @(@(foreach ($g in 'Administrators', 'Domain Admins') { (Get-ADGroup $g -Properties member).member }) | Where-Object { $_ } | ForEach-Object { (Get-DcObject $_).sAMAccountName }) +
        @(Get-ADUser -LDAPFilter '(primaryGroupID=512)' | ForEach-Object SamAccountName)
    foreach ($n in $admins) {
        if ($n -in $isAdmin -or -not (Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'")) { continue }
        try { Add-ADGroupMember 'Domain Admins' -Members $n -ErrorAction Stop; Ok "Added $n to Domain Admins (README administrator)" } catch { Warn "Could not add $n to Domain Admins: $($_.Exception.Message)" }
    }

    Head 'Account settings'
    # Every README account: the password is required and expires, is not stored reversibly, and Kerberos
    # pre-authentication is on (an account without it can be AS-REP roasted: its password cracked offline).
    foreach ($n in $all) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'" -Properties PasswordNeverExpires, PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, UseDESKeyOnly, TrustedForDelegation, CannotChangePassword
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
        $pw = Get-NewPassword; $needed = @(Get-DcRunAsAccounts | Where-Object Needed)
        foreach ($n in $all | Where-Object { $_ -ne $env:USERNAME -and ($_ -notin @($Cfg.KeepPasswords) -or $_ -in @($Cfg.RotateServicePasswords)) }) {
            $u = Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'" -Properties PasswordLastSet; if (-not $u) { continue }
            $marks = [bool](Get-Command Test-PasswordSetByRun -ErrorAction SilentlyContinue)   # in CyberPatriot-Toolkit.ps1
            if ($marks -and (Test-PasswordSetByRun $n $u.PasswordLastSet)) { Say "  [=] Password of $n was set by an earlier run: kept" DarkGray; continue }
            $uses = @($needed | Where-Object { $_.Name -eq $n })   # it holds the old password and would not start again
            $rotate = $n -in @($Cfg.RotateServicePasswords)   # README: this account's password is weak - change it there too
            if ($uses -and -not $rotate) { Warn "Password of $n not changed: $(($uses | ForEach-Object What) -join ', ') logs on with it. Set a new one on the account AND there by hand (or RotateServicePasswords)."; continue }
            try {
                Set-ADAccountPassword $n -Reset -NewPassword $pw -ErrorAction Stop; Ok "Changed password for $n"
                if ($marks) { Set-PasswordMark $n (Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'" -Properties PasswordLastSet).PasswordLastSet }
                if ($rotate -and (Get-Command Set-RunAsPassword -ErrorAction SilentlyContinue)) {   # services and tasks on this server only
                    $what = @(Set-RunAsPassword $n ([Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw)))); if ($what) { Ok "New password of $n given to $($what -join ', ')" }
                }
            } catch { Warn "Password for ${n}: $($_.Exception.Message)" }
        }
    }
    foreach ($n in @($Cfg.ChangeAtLogon)) { try { Set-ADUser $n -ChangePasswordAtLogon $true -ErrorAction Stop; if (Get-Command Set-PasswordMustChangeMark -ErrorAction SilentlyContinue) { Set-PasswordMustChangeMark $n }; Ok "$n must change password at next logon (README)" } catch { Warn "$n : could not tick 'must change password at next logon'" } }
    foreach ($n in $all) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'" -Properties AccountExpirationDate, LockedOut, LogonWorkstations, logonHours; if (-not $u) { continue }
        if (-not $u.Enabled -and (Ask "Authorized user '$n' is disabled - enable?" $true)) { Enable-DcAccount $u "Enabled $n" }
        if ($u.AccountExpirationDate -and $u.AccountExpirationDate -lt (Get-Date) -and (Ask "Authorized user '$n' expired on $($u.AccountExpirationDate.ToString('yyyy-MM-dd')) - clear the date?" $true)) {
            try { Clear-ADAccountExpiration $u.DistinguishedName -ErrorAction Stop; Ok "Cleared the expiry date of $n ($($u.AccountExpirationDate.ToString('yyyy-MM-dd')))" } catch { Warn "Expiry date of ${n}: $($_.Exception.Message)" }
        }
        if ($u.LockedOut -and (Ask "Authorized user '$n' is locked out - unlock?" $true)) { try { Unlock-ADAccount $u.DistinguishedName -ErrorAction Stop; Ok "Unlocked $n" } catch { Warn "Could not unlock ${n}: $($_.Exception.Message)" } }
        if ($u.LogonWorkstations) { Warn "$n may sign in only at: $($u.LogonWorkstations) (dsa.msc > Account > Log On To) - clear it unless the README says so" }
        if (@($u.logonHours | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and $_ -ne 255 }).Count) { Warn "$n may sign in only at certain hours (dsa.msc > Account > Logon Hours) - clear it unless the README says so" }
    }

    Head 'Built-in accounts'
    # Administrator (-500), Guest (-501) and krbtgt (-502) are found by SID: an image may have renamed them.
    foreach ($rid in '500', '501', '502') {
        $b = Get-ADUser "$sid-$rid" -Properties PasswordNeverExpires, PasswordNotRequired -ErrorAction SilentlyContinue; if (-not $b) { continue }
        if ($b.SamAccountName -eq $env:USERNAME) { continue }
        $guestStays = $rid -eq '501' -and $Cfg.KeepGuest
        # first: Guest has a blank password, and once "password required" is set the directory refuses to enable it
        if ($guestStays -and -not $b.Enabled) { Enable-DcAccount $b 'Enabled Guest (README: guest stays enabled)' }
        if ($b.PasswordNeverExpires -or $b.PasswordNotRequired) {
            try { Set-ADUser $b.DistinguishedName -PasswordNeverExpires $false -PasswordNotRequired $false -ErrorAction Stop; Ok "Built-in account $($b.SamAccountName): password required and expiring" } catch { Warn "Built-in account $($b.SamAccountName): $($_.Exception.Message)" }
        }
        if ($guestStays) { continue }
        if ($rid -eq '500' -and $b.SamAccountName -in $all) { Say "  [=] Built-in $($b.SamAccountName) stays enabled (the README lists it)" DarkGreen; continue }
        if ($rid -ne '502' -and $b.Enabled) {
            try { Disable-ADAccount $b.DistinguishedName -ErrorAction Stop; Ok "Disabled built-in account $($b.SamAccountName)" } catch { Warn "Could not disable built-in account $($b.SamAccountName): $($_.Exception.Message)" }
        }
    }
    $meUser = Get-ADUser $env:USERNAME -Properties PasswordNeverExpires -ErrorAction SilentlyContinue
    if ($meUser.PasswordNeverExpires) { Warn "Your own account '$env:USERNAME' has 'Password never expires' ticked. Untick it by hand in dsa.msc once you know its password." }

    Head 'Left for a person to decide'
    Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName | Where-Object { $_.SID.Value -notmatch '-502$' } |
        ForEach-Object { Warn "User with a service name (Kerberoastable - remove it unless the README needs that service): $($_.SamAccountName) $($_.ServicePrincipalName -join ', ')" }
    Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction SilentlyContinue | ForEach-Object { Warn "Fine-grained password policy overrides the domain policy: $($_.Name) (minimum length $($_.MinPasswordLength)) - check it in dsac.exe" }
}

# Remote Desktop Users on a domain controller that needs Remote Desktop: the group holds the logon right, so only README
# accounts may be in it. -Show only reports. Remote Management Users is reported in both cases.
function Sync-DcRdpGroup([switch]$Show) {
    $readme = @(@($Cfg.Admins) + @($Cfg.Users) | Where-Object { $_ }) + $env:USERNAME
    foreach ($s in 'S-1-5-32-555', 'S-1-5-32-580') {
        $grp = try { Get-ADGroup $s -Properties member -ErrorAction Stop } catch { }; if (-not $grp) { continue }
        $g = $grp.Name; $list = @(Get-ReadmeMembers $g); $ok = if ($list) { $list } else { $readme }; $act = $s -like '*-555' -and -not $Show
        $in = @($grp.member | Where-Object { $_ } | ForEach-Object { Get-DcObject $_ } | Where-Object { $_ })
        foreach ($m in $in) {
            $kind = Get-DcMemberKind $m $ok; if (-not $kind) { continue }
            $who = if ($m.sAMAccountName) { $m.sAMAccountName } else { "$($m.objectSid)" -replace '^S-1-1-0$', 'Everyone' -replace '^S-1-5-11$', 'Authenticated Users' }
            $x = [pscustomobject]@{ Member = $m; Who = $who; Kind = $kind }
            if ($kind -in 'group', 'other') { Warn "$g contains $(Get-DcNestedText $x) - not in the README: take it out in dsa.msc unless the README's users get in through it"; continue }
            if (-not $act) { Warn "$g contains $who, which the README does not name$(if ($s -like '*-555') { ' (would be taken out)' })"; continue }
            try {
                if ($kind -eq 'broad') {   # README users who got in through it are added by name first
                    $no = 0
                    foreach ($n in @($(if ($list) { $list } else { $Cfg.Users }) | Where-Object { $_ -and $_ -notin $in.sAMAccountName })) {
                        if (-not (Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'")) { Warn "$n is not in the domain, so not added to $g"; continue }
                        try { Add-ADGroupMember $s -Members $n -ErrorAction Stop; Ok "Added $n to $g (was in it through $who)" } catch { $no++; Warn "Could not add $n to ${g}: $($_.Exception.Message)" }
                    }
                    if ($no) { Warn "$who stays in $g, or $no README account(s) could no longer sign in: add them in dsa.msc, then take $who out"; continue }
                    $in = @(@(Get-ADGroup $s -Properties member).member | ForEach-Object { Get-DcObject $_ })
                    Remove-DcMember $grp.DistinguishedName $m.DistinguishedName
                } else { Remove-ADGroupMember $grp -Members $m -Confirm:$false -ErrorAction Stop }
                Ok "Removed $who from $g"
            } catch { Warn "Could not take $who out of ${g}: $($_.Exception.Message)" }
        }
    }
}

# -Audit: the decisions of Invoke-DomainUserAudit, printed only.
function Show-DcAccountPreview($admins, $users) {
    if (-not (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { Warn 'Active Directory PowerShell module missing - check users in dsa.msc'; return }
    $names = @(@($admins) + @($users) | Where-Object { $_ }); $all = @($names + $env:USERNAME) | Sort-Object -Unique
    $sid = (Get-ADDomain).DomainSID.Value
    Head 'Domain accounts'
    $needed = @(Get-DcRunAsAccounts | Where-Object Needed)
    $mass = Get-DcMassRemoval $all @($needed | ForEach-Object Name); if ($mass) { Warn "$mass. The run would then remove no user at all: correct the config first" }
    foreach ($u in @(Get-DcExtraUsers $all)) {
        $uses = @($needed | Where-Object { $_.Name -eq $u.SamAccountName })
        if ($uses) { Warn "Not in the README, would be kept because it runs $(($uses | ForEach-Object What) -join ', '): $($u.SamAccountName)" }
        else { Warn "Not in the README $(if ($mass) { '(not removed, see above)' } else { '(would be removed)' }): $($u.SamAccountName)" }
    }
    foreach ($n in $names) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'"
        if (-not $u) { Warn "In the README but missing (would be created): $n" } elseif (-not $u.Enabled) { Warn "In the README but disabled (would be enabled): $n" }
    }
    foreach ($x in @(Get-DcPrivMembers $admins)) {
        $runs = Get-DcServiceMember $x $needed; if ($runs) { Warn "Would be kept in $($x.Group), check it: $($x.Who) runs $runs"; continue }
        if ($x.Kind -in 'group', 'other') { Warn "$($x.Group) also contains $(Get-DcNestedText $x) - not in the README, decide by hand" }
        else { Warn "Would be taken out of $($x.Group) (not a README administrator): $($x.Who)" }
    }
    Repair-GpoGroups $admins -Show
    foreach ($rid in '500', '501') {
        $b = Get-ADUser "$sid-$rid" -ErrorAction SilentlyContinue
        if (-not $b.Enabled -or $b.SamAccountName -eq $env:USERNAME -or ($rid -eq '500' -and $b.SamAccountName -in $all) -or ($rid -eq '501' -and $Cfg.KeepGuest)) { continue }
        Warn "Would be disabled: built-in account $($b.SamAccountName)"
    }
    if ("$($Cfg.RemoteDesktop)" -match '^(y|req)') { Sync-DcRdpGroup -Show }
}

# ------------------------------------------------------------------------------
# Password + lockout policy for the domain
# ------------------------------------------------------------------------------
# The values wanted, by their security template names (minutes and days): the toolkit's, or the config's PasswordPolicy.
function Get-DomainPolicyValues {
    $p = [ordered]@{ MinimumPasswordLength = 14; PasswordComplexity = 1; PasswordHistorySize = 24; ClearTextPassword = 0; MinimumPasswordAge = 1; MaximumPasswordAge = 60; LockoutBadCount = 5; LockoutDuration = 30; ResetLockoutCount = 30 }
    $c = if ($Cfg.PasswordPolicy -is [hashtable]) { $Cfg.PasswordPolicy } else { @{} }
    foreach ($k in @($p.Keys)) { if ($c.ContainsKey($k)) { try { $p[$k] = [int]$c[$k] } catch { Warn "config: PasswordPolicy '$k' = '$($c[$k])' is not a number - $($p[$k]) is used" } } }
    foreach ($k in 'MaximumPasswordAge', 'LockoutDuration') { if ($p[$k] -le 0) { $p[$k] = -1 } }   # never expires / until an administrator unlocks
    # The directory refuses the whole policy when the counter is kept longer than the lockout lasts.
    if ($p.LockoutDuration -gt 0 -and $p.ResetLockoutCount -gt $p.LockoutDuration) { if ($c.ContainsKey('LockoutDuration')) { $p.ResetLockoutCount = $p.LockoutDuration } else { $p.LockoutDuration = $p.ResetLockoutCount } }
    $p
}
# Is this value weaker than the wanted one? A value the config names must match it exactly.
function Test-WeakPolicyValue($Name, $Value, $Want) {
    $v = 0; if (-not $Want.Contains($Name) -or -not [int]::TryParse("$Value", [ref]$v)) { return $false }
    $w = $Want[$Name]; if ($Name -in 'MaximumPasswordAge', 'LockoutDuration' -and $v -le 0) { $v = -1 }
    if ($Cfg.PasswordPolicy -is [hashtable] -and $Cfg.PasswordPolicy.ContainsKey($Name)) { return $v -ne $w }
    switch ($Name) {
        { $_ -in 'MinimumPasswordLength', 'PasswordHistorySize', 'ResetLockoutCount' } { return $v -lt $w }
        'MinimumPasswordAge' { return $v -lt $w -or ($Want.MaximumPasswordAge -gt 0 -and $v -ge $Want.MaximumPasswordAge) }
        'MaximumPasswordAge' { return $w -ne -1 -and ($v -eq -1 -or $v -gt $w) }
        'LockoutBadCount' { return $v -eq 0 -or ($w -gt 0 -and $v -gt $w) }
        'LockoutDuration' { return $v -ne -1 -and $v -lt $w }
        default { return $v -ne $w }
    }
}
function Test-ReadmeBuiltinAdmin { try { (Get-ADUser "$((Get-ADDomain).DomainSID.Value)-500").SamAccountName -in @(@($Cfg.Admins) + @($Cfg.Users) + $env:USERNAME) } catch { $false } }
# Password, lockout and Kerberos values in every domain policy: the one linked highest wins, whichever that is.
function Repair-GpoAccountPolicy {
    $want = Get-DomainPolicyValues; $changed = $false
    $kerb = [ordered]@{ MaxTicketAge = 10; MaxRenewAge = 7; MaxServiceAge = 600; MaxClockSkew = 5; TicketValidateClient = 1 }
    foreach ($guid in @(Get-GpoGuids)) {
        $have = Get-GpoValues $guid 'System Access'; $fix = @{}
        foreach ($k in $have.Keys) { if (Test-WeakPolicyValue $k $have[$k] $want) { $fix[$k] = $want["$k"] } }
        # these two belong together (the counter may not outlast the lockout)
        if ($fix.ContainsKey('LockoutDuration') -or $fix.ContainsKey('ResetLockoutCount')) { foreach ($k in 'LockoutDuration', 'ResetLockoutCount') { if ($have.ContainsKey($k)) { $fix[$k] = $want[$k] } } }
        if ($have['LSAAnonymousNameLookup'] -eq '1') { $fix['LSAAnonymousNameLookup'] = 0 }
        if ($have['EnableGuestAccount'] -eq '1' -and -not $Cfg.KeepGuest) { $fix['EnableGuestAccount'] = 0 }
        # a README that lists the built-in Administrator (by its current name) needs it to stay on
        if ($have['EnableAdminAccount'] -eq '0' -and (Test-ReadmeBuiltinAdmin)) { $fix['EnableAdminAccount'] = 1 }
        if (Edit-GpoValues $guid 'System Access' $fix) { $changed = $true }
        $have = Get-GpoValues $guid 'Kerberos Policy'; $fix = @{}
        foreach ($k in @($kerb.Keys)) { $v = 0; if ($have.ContainsKey($k) -and [int]::TryParse($have[$k], [ref]$v) -and ($v -le 0 -or $v -gt $kerb[$k])) { $fix[$k] = $kerb[$k] } }
        if (Edit-GpoValues $guid 'Kerberos Policy' $fix) { $changed = $true }
    }
    $changed
}
# What the domain really uses now, after the policies were applied; names the policy that holds a weak value.
function Test-DomainPasswordPolicy {
    $d = try { Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop } catch { Warn "Domain password policy could not be read back: $($_.Exception.Message)"; return }
    $want = Get-DomainPolicyValues
    # "never" can come back as 0 or as the smallest time span there is, too large for a number of minutes
    $num = { param($t, $unit) if (-not $t -or $t.Ticks -le 0) { 0 } else { [int][Math]::Min($t.$unit, [int]::MaxValue) } }
    $now = [ordered]@{ MinimumPasswordLength = $d.MinPasswordLength; PasswordComplexity = [int][bool]$d.ComplexityEnabled; PasswordHistorySize = $d.PasswordHistoryCount; ClearTextPassword = [int][bool]$d.ReversibleEncryptionEnabled
        MinimumPasswordAge = & $num $d.MinPasswordAge 'TotalDays'; MaximumPasswordAge = & $num $d.MaxPasswordAge 'TotalDays'; LockoutBadCount = $d.LockoutThreshold
        LockoutDuration = & $num $d.LockoutDuration 'TotalMinutes'; ResetLockoutCount = & $num $d.LockoutObservationWindow 'TotalMinutes' }
    $weak = @($now.Keys | Where-Object { Test-WeakPolicyValue $_ $now[$_] $want })
    foreach ($k in $weak) {
        $from = @(foreach ($guid in @(Get-GpoGuids)) { $v = (Get-GpoValues $guid 'System Access')[$k]; if ($null -ne $v -and (Test-WeakPolicyValue $k $v $want)) { "'$(Get-GpoName $guid)'" } })
        Warn "Domain password policy: $k is $($now[$k]), wanted $($want[$k])$(if ($from) { " - set by $($from -join ', ')" }) - correct it in gpmc.msc, then gpupdate /force"
    }
    if (-not $weak) { Ok "Checked: domain password policy in effect (length $($now.MinimumPasswordLength), lockout after $($now.LockoutBadCount))" }
}
function Set-DomainPasswordPolicy {
    $p = Get-DomainPolicyValues
    $new = @{ MinPasswordLength = $p.MinimumPasswordLength; ComplexityEnabled = [bool]$p.PasswordComplexity; PasswordHistoryCount = $p.PasswordHistorySize; ReversibleEncryptionEnabled = [bool]$p.ClearTextPassword
        MaxPasswordAge = [TimeSpan]::FromDays([Math]::Max(0, $p.MaximumPasswordAge)); MinPasswordAge = [TimeSpan]::FromDays($p.MinimumPasswordAge)
        LockoutThreshold = $p.LockoutBadCount; LockoutDuration = [TimeSpan]::FromMinutes([Math]::Max(0, $p.LockoutDuration)); LockoutObservationWindow = [TimeSpan]::FromMinutes($p.ResetLockoutCount) }
    try {
        Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain) @new -ErrorAction Stop
        Ok "Domain password policy: length $($p.MinimumPasswordLength), complexity $(if ($p.PasswordComplexity) { 'on' } else { 'off' }), history $($p.PasswordHistorySize), age $($p.MinimumPasswordAge)-$($p.MaximumPasswordAge) days; lockout after $($p.LockoutBadCount) for $($p.LockoutDuration) minutes"
    } catch { Warn "Domain password policy: $($_.Exception.Message) - set it in gpmc.msc > Default Domain Policy" }
    if (Repair-GpoAccountPolicy) { gpupdate /target:computer /force | Out-Null }
    Test-DomainPasswordPolicy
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
        SeTakeOwnershipPrivilege = $A; SeUndockPrivilege = $A; SeDelegateSessionUserImpersonatePrivilege = $A
        SeIncreaseQuotaPrivilege = "$LS,$NS,$A"; SeAuditPrivilege = "$LS,$NS"; SeAssignPrimaryTokenPrivilege = "$LS,$NS"
        SeCreateGlobalPrivilege = "$LS,$NS,$A,$SVC"; SeImpersonatePrivilege = "$LS,$NS,$A,$SVC"
        SeIncreaseBasePriorityPrivilege = "$A,*S-1-5-90-0"
        SeSystemProfilePrivilege = "$A,*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420"
        SeDenyNetworkLogonRight = $G; SeDenyBatchLogonRight = $G; SeDenyServiceLogonRight = $G; SeDenyInteractiveLogonRight = $G; SeDenyRemoteInteractiveLogonRight = $G
    }
    if ("$($Cfg.RemoteDesktop)" -match '^(y|req)') { $r.SeRemoteInteractiveLogonRight = "$A,*S-1-5-32-555" }
    if ($Cfg.KeepGuest) { $r.SeDenyInteractiveLogonRight = '' }
    # IIS needs its worker processes' group (IIS_IUSRS) here, as Set-UserRightsIIS gives it on a member server
    if ($IisCritical) { foreach ($k in 'SeBatchLogonRight', 'SeImpersonatePrivilege') { $r[$k] += ',*S-1-5-32-568' } }
    # an ordinary account that a task the config keeps logs on with, as Set-UserRights gives it elsewhere
    if (Get-Command Get-TaskLogonSids -ErrorAction SilentlyContinue) { $r.SeBatchLogonRight += Get-TaskLogonSids }
    $r
}
# Current user rights as secedit reports them: name -> sorted, comma-joined list.
function Get-EffectiveRights {
    $f = Join-Path $env:TEMP ("cp-rights-" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.cfg'); $h = @{}
    secedit /export /cfg $f /areas USER_RIGHTS /quiet | Out-Null
    foreach ($l in Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) { if ($l -match '^(Se\w+)\s*=\s*(.*)$') { $h[$matches[1]] = $matches[2].Trim() } }
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; $h
}
# secedit writes some accounts by name ("svc-db"), others as *SID: the same account must compare as equal.
function ConvertTo-RightSid($e) {
    $e = "$e".Trim(); if (-not $e -or $e -match '^\*?S-1-') { return $(if ($e) { "*$($e.TrimStart('*'))" }) }
    $o = try { Get-ADObject -Filter "sAMAccountName -eq '$(ConvertTo-AdText ($e -replace '^.*\\'))'" -Properties objectSid -ErrorAction Stop | Select-Object -First 1 } catch { }
    if ($o) { "*$($o.objectSid)" } else { try { "*$(([Security.Principal.NTAccount]$e).Translate([Security.Principal.SecurityIdentifier]).Value)" } catch { $e } }
}
function ConvertTo-RightList($s) { (("$s" -split ',') | ForEach-Object { ConvertTo-RightSid $_ } | Sort-Object -Unique) -join ',' }
# "Log on as a service" has no fixed list: services with an account of their own need it. Returns the list without Everyone,
# Users and the like ($null when none of them has it), with the accounts services use now and NT SERVICE\ALL SERVICES in it.
function Get-DcServiceRight($Current) {
    $list = @("$Current" -split ',' | ForEach-Object { ConvertTo-RightSid $_ } | Sort-Object -Unique)
    $svc = @(Get-DcRunAsAccounts | Where-Object Service | ForEach-Object { ConvertTo-RightSid $_.Name } | Where-Object { $_ -like '`*S-1-*' })
    foreach ($x in $list) {
        if ($x -notmatch '^\*S-1-5-21-' -or (Test-BroadSid $x) -or $x -in $svc) { continue }
        $o = try { Get-ADObject -Filter "objectSid -eq '$($x.TrimStart('*'))'" -Properties sAMAccountName -ErrorAction Stop } catch { }
        Warn "$(if ($o) { $o.sAMAccountName } else { $x }) may log on as a service, but no service uses it - take it out in gpmc.msc > Default Domain Controllers Policy unless the README needs it"
    }
    if (-not @($list | Where-Object { (Test-BroadSid $_) -or $_ -eq 'Everyone' })) { return }
    (@($list | Where-Object { -not (Test-BroadSid $_) -and $_ -ne 'Everyone' }) + $svc + '*S-1-5-80-0' | Sort-Object -Unique) -join ','
}
function Set-DcUserRights {
    $want = Get-DcUserRights; $before = Get-EffectiveRights
    $s = Get-DcServiceRight (@($before['SeServiceLogonRight'], (Get-GpoValues $DcPolicyGuid 'Privilege Rights')['SeServiceLogonRight'] | Where-Object { $_ }) -join ',')
    if ($s) { $want['SeServiceLogonRight'] = $s }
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
    if ($left) {
        foreach ($k in $left) {   # another policy that sets the same right and is linked above, or enforced, wins
            $from = @(foreach ($guid in @(Get-GpoGuids)) { if ($guid -ne $DcPolicyGuid) { $v = (Get-GpoValues $guid 'Privilege Rights')[$k]; if ($null -ne $v -and (ConvertTo-RightList $v) -ne (ConvertTo-RightList $want[$k])) { "'$(Get-GpoName $guid)' ($v)" } } })
            Warn "User right $k is still '$($after[$k])' - set it in gpmc.msc > $(if ($from) { "the policy that also sets it: $($from -join ', ')" } else { 'Default Domain Controllers Policy' })"
        }
    }
    else { Ok "User rights: all $($want.Count) set in the Default Domain Controllers Policy$(if ($v) { " (version $v)" })" }
}

# ------------------------------------------------------------------------------
# Audit policy: a GPO audit.csv overrides auditpol at every refresh
# ------------------------------------------------------------------------------
function Set-DcAuditPolicy {
    # Per-user settings can exclude an account from auditing whatever the categories say. auditpol lists them by account.
    $peruser = @(auditpol /list /user 2>$null | Where-Object { "$_" -match 'S-1-5-|\\' } | ForEach-Object { "$_".Trim() })
    if ($peruser) { Warn "Accounts with an audit setting of their own (removed): $($peruser -join ', ')" }
    auditpol /remove /allusers 2>$null | Out-Null
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    $changed = $false; $guids = @(Get-GpoGuids); if (-not $guids) { $guids = @($DcPolicyGuid, $DomainPolicyGuid) }
    foreach ($guid in $guids) {
        $gp = Get-GpoFolder $guid; if (-not $gp) { continue }
        $csv = Join-Path $gp 'MACHINE\Microsoft\Windows NT\Audit\audit.csv'
        if (-not (Test-Path -LiteralPath $csv)) { continue }   # this GPO sets no audit policy: nothing to override ours
        $bk = Join-Path $env:TEMP 'cp-audit-backup.csv'; Remove-Item $bk -ErrorAction SilentlyContinue; auditpol /backup /file:$bk | Out-Null
        $rows = @(Get-Content $bk -ErrorAction SilentlyContinue | Where-Object { $_ -match ',\{0CCE9' -and $_ -notmatch '^[^,]*,"?S-1-' } | ForEach-Object { $_ -replace '^[^,]*,', ',' })
        Remove-Item $bk -ErrorAction SilentlyContinue
        if (-not $rows) { Warn 'Could not read the audit policy back (auditpol /backup) - set it in gpmc.msc > Advanced Audit Policy'; continue }
        $new = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value') + $rows
        if ((@(Get-Content -LiteralPath $csv -ErrorAction SilentlyContinue) -join "`n") -eq ($new -join "`n")) { continue }   # already ours
        $q = 'C:\cp-quarantine'; New-Item -ItemType Directory -Force $q | Out-Null
        $bak = Join-Path $q ("GPO-$($guid.Trim('{}').Substring(0, 8))-audit.csv.before-cp"); if (-not (Test-Path $bak)) { Copy-Item -LiteralPath $csv $bak -Force }
        try { $new | Set-Content -LiteralPath $csv -Encoding ASCII -ErrorAction Stop } catch { Warn "Audit policy of '$(Get-GpoName $guid)': $($_.Exception.Message) - set it in gpmc.msc > Advanced Audit Policy"; continue }
        if (Step-GpoVersion $guid) { $changed = $true }
    }
    if ($changed) { gpupdate /target:computer /force | Out-Null }
    $none = @(auditpol /get /category:* | Where-Object { $_ -match 'No Auditing\s*$' })
    if ($none) { Warn "Auditing is still off for: $(($none | ForEach-Object { $_.Trim() -replace '\s{2,}.*$', '' }) -join ', ') - set it in gpmc.msc > Advanced Audit Policy" }
    else { Ok "Auditing: success + failure for every subcategory$(if ($changed) { ' (written to the domain policies that set it as well)' })" }
}

# ------------------------------------------------------------------------------
# Domain controller security options
# ------------------------------------------------------------------------------
# Domain controller values Microsoft enforces and answer keys score (config DcSettings: -Name leaves one as it is). Each name:
# key, value name, the value to set, and 'min' (a higher value is stronger and stays) or 'eq'. DNS values take effect when the
# DNS Server service restarts.
$DcReadmeValues = [ordered]@{
    LdapBindLogging     = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics', '16 LDAP Interface Events', 2, 'min', 'unsigned and clear-text LDAP binds are logged'))
    KdcStrongCertMapping = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Kdc', 'StrongCertificateBindingEnforcement', 2, 'min', 'Kerberos refuses certificates that are not strongly mapped'))
    KdcPacSignature     = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Kdc', 'KrbtgtFullPacSignature', 3, 'min', 'Kerberos requires the full PAC signature'))
    SchannelCertMapping = @(, @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel', 'CertificateMappingMethods', 24, 'eq', 'TLS certificate mapping: only the two S4U2Self methods'))
    NetlogonRequireSeal = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'RequireSeal', 2, 'min', 'Netlogon connections must be sealed'))
    StrictReplication   = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'Strict Replication Consistency', 1, 'min', 'changes from an out-of-date replication partner are refused'))
    DnsCacheLocking     = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'CacheLockingPercent', 100, 'min', 'DNS cache entries locked for their whole life'))
    DnsSocketPool       = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'SocketPoolSize', 2500, 'min', 'DNS socket pool of 2500 ports'))
    DnsSec              = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'EnableDnsSec', 1, 'eq', 'DNSSEC on'))
    DnsHideVersion      = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'EnableVersionQuery', 0, 'eq', 'the DNS server does not tell its version'))
    DnsEventLog         = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'EventLogLevel', 4, 'min', 'the DNS server logs all events'))
    DnsMaxCacheTtl      = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'MaxCacheTtl', 86400, 'max', 'the DNS server keeps an answer at most one day'))
    # Kerberos tickets for accounts without their own list: AES only (0x18). Config KeepProtocols = @('RC4') leaves it.
    KdcEncTypes         = @(, @('HKLM:\SYSTEM\CurrentControlSet\Services\Kdc', 'DefaultDomainSupportedEncTypes', 24, 'eq', 'Kerberos uses AES only for accounts without their own list'))
}
# Every one of them is set on a domain controller (Microsoft's own enforcement values); a README that needs one left alone gets
# '-Name' in DcSettings. DNS values only where the DNS Server service is installed.
function Set-DcReadmeValues {
    $dns = $false; $hasDns = [bool](Get-Service DNS -ErrorAction SilentlyContinue)
    $list = @($Cfg.DcSettings | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $leave = @($list | Where-Object { $_ -like '-*' } | ForEach-Object { $_.TrimStart('-').Trim() })
    foreach ($n in $list | ForEach-Object { $_.TrimStart('-').Trim() }) {
        if (-not @($DcReadmeValues.Keys | Where-Object { $_ -eq $n })) { Warn "config: DcSettings '$n' is not known - use one of: $($DcReadmeValues.Keys -join ', ')" } }
    foreach ($k in @($DcReadmeValues.Keys | Where-Object { $_ })) {
        if ($leave -contains $k) { Say "  [=] $k left as it is (README)" DarkGray; continue }
        if ($k -eq 'KdcEncTypes' -and @($Cfg.KeepProtocols | Where-Object { "$_" -match '(?i)^\s*RC4' }).Count) { Ok 'Kept RC4 for Kerberos (config)'; continue }
        foreach ($v in $DcReadmeValues[$k]) {
            if ($v[0] -match '\\DNS\\Parameters$' -and -not $hasDns) { continue }
            $have = (Get-ItemProperty $v[0] -Name $v[1] -ErrorAction SilentlyContinue).($v[1])
            $ok = "$have" -match '^\d+$' -and $(if ($v[3] -eq 'min') { [int64]$have -ge $v[2] } elseif ($v[3] -eq 'max') { [int64]$have -le $v[2] -and [int64]$have -gt 0 } else { [int64]$have -eq $v[2] })
            $keep = $ok -and $v[3] -in 'min', 'max'   # a stronger value already there stays
            # Set-Reg also when it is right already: the run's own value then wins over a domain policy that holds another
            Set-Reg $v[0] $v[1] $(if ($keep) { [int64]$have } else { $v[2] }) "Domain controller: $($v[4]) ($($v[1]) = $(if ($keep) { $have } else { $v[2] }))"
            if (-not $ok -and $v[0] -match '\\DNS\\Parameters$') { $dns = $true }
        }
    }
    if ($dns -and $hasDns) { Restart-Service DNS -Force -ErrorAction SilentlyContinue; Ok 'DNS Server restarted for the new values' }
}
# lastLogonTimestamp is copied between domain controllers every msDS-LogonTimeSyncInterval days (Windows: 14 when unset); a longer
# interval hides accounts that sign in. Unset or longer: 14.
function Set-DcLogonTimeSync {
    try { $dn = (Get-ADDomain -ErrorAction Stop).DistinguishedName; $have = (Get-ADObject $dn -Properties 'msDS-LogonTimeSyncInterval' -ErrorAction Stop).'msDS-LogonTimeSyncInterval' }
    catch { Warn "msDS-LogonTimeSyncInterval could not be read: $($_.Exception.Message)"; return }
    if ("$have" -match '^\d+$' -and [int]$have -ge 1 -and [int]$have -le 14) { Ok "Domain: last sign-in times copied every $have days (msDS-LogonTimeSyncInterval)"; return }
    try { Set-ADObject $dn -Replace @{ 'msDS-LogonTimeSyncInterval' = 14 } -ErrorAction Stop; Ok "Domain: last sign-in times copied every 14 days (msDS-LogonTimeSyncInterval was $(if ("$have") { $have } else { 'not set' }))" }
    catch { $r = @(Invoke-AsSystem "Set-ADObject '$dn' -Replace @{ 'msDS-LogonTimeSyncInterval' = 14 }; 'ok'")
        if ($r -contains 'ok') { Ok 'Domain: last sign-in times copied every 14 days (msDS-LogonTimeSyncInterval)' } else { Warn "msDS-LogonTimeSyncInterval not set to 14: $($r -join ' ')" } }
}
function Set-DcSecurity {
    Set-DcReadmeValues
    Set-DcLogonTimeSync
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
    Repair-SysvolRights
    if (Repair-GpoRegistry) { gpupdate /target:computer /force | Out-Null }
}
# SYSVOL's scripts and Policies folders (and the folders above and in them): Everyone, Users and Authenticated Users may only read
# and run. A write right there lets anyone change a logon script or a policy every computer applies. Only rights set on a folder
# itself are changed (inherited ones are fixed where they are set); Administrators, SYSTEM and the creator keep theirs.
$SysvolOpenSids = 'S-1-1-0', 'S-1-5-32-545', 'S-1-5-11'
$SysvolWriteRights = [int64][Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
function Select-SysvolWriteAces($Rules) {
    foreach ($r in @($Rules)) { if ($r -and "$($r.AccessControlType)" -eq 'Allow' -and -not $r.IsInherited -and "$($r.IdentityReference)" -in $SysvolOpenSids -and ([int64]$r.FileSystemRights -band $SysvolWriteRights)) { $r } }
}
function Get-SysvolFolders {
    $pol = Get-GpoFolder $DcPolicyGuid; if (-not $pol) { $pol = Get-GpoFolder $DomainPolicyGuid }
    $dom = if ($pol) { Split-Path (Split-Path $pol) } else { "$env:windir\SYSVOL\domain" }
    $tops = @("$env:windir\SYSVOL", "$env:windir\SYSVOL\sysvol", "$env:windir\SYSVOL\domain", $dom, (Join-Path $dom 'scripts'), (Join-Path $dom 'Policies'))
    $seen = @{}
    foreach ($d in @($tops) + @(foreach ($t in (Join-Path $dom 'scripts'), (Join-Path $dom 'Policies')) { Get-ChildItem -LiteralPath $t -Directory -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object FullName })) {
        if ($d -and -not $seen.ContainsKey("$d".ToLower()) -and (Test-Path -LiteralPath $d -PathType Container)) { $seen["$d".ToLower()] = $true; $d } }
}
function New-SysvolReadRule($Ace) { New-Object Security.AccessControl.FileSystemAccessRule($Ace.IdentityReference, 'ReadAndExecute, Synchronize', $Ace.InheritanceFlags, $Ace.PropagationFlags, 'Allow') }
function Repair-SysvolRights {
    $n = 0
    foreach ($d in @(Get-SysvolFolders)) {
        $acl = try { Get-Acl -LiteralPath $d -ErrorAction Stop } catch { Warn "SYSVOL rights of $d could not be read: $($_.Exception.Message)"; continue }
        $bad = @(Select-SysvolWriteAces $acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])); if (-not $bad) { continue }
        foreach ($a in $bad) { [void]$acl.RemoveAccessRuleSpecific($a)
            $acl.AddAccessRule((New-SysvolReadRule $a)) }
        try { Set-Acl -LiteralPath $d $acl -ErrorAction Stop; $n++
            foreach ($a in $bad) { Ok "SYSVOL: $(try { $a.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $a.IdentityReference }) may only read and run $d now (was $($a.FileSystemRights))" } }
        catch { Warn "SYSVOL rights of ${d}: $($_.Exception.Message)" } }
    if (-not $n) { Ok 'Checked: SYSVOL scripts and policies cannot be changed by Everyone, Users or Authenticated Users' }
}
# Every domain policy's Registry.pol (computer and user part), found through the policy folders themselves, gets the same checks as
# the local file: a value the run set is written into it, and an entry that switches Defender, updates or a security setting off
# goes, or gets its safe value.
function Repair-GpoPolFiles {
    $changed = $false
    foreach ($guid in @(Get-GpoGuids)) {
        $gp = Get-GpoFolder $guid; if (-not $gp) { continue }
        foreach ($s in 'Machine', 'User') {
            $pol = Join-Path (Join-Path $gp $s) 'Registry.pol'; if (-not (Test-Path -LiteralPath $pol)) { continue }
            # a value this run set that the policy file holds otherwise (Strict Replication Consistency = 0, ...) would come back at the
            # next refresh: the file gets the run's value
            if ((Get-Command Sync-PolFile -ErrorAction SilentlyContinue) -and (Sync-PolFile $pol $s "Domain policy '$(Get-GpoName $guid)' ($(if ($s -eq 'Machine') { 'computer' } else { 'user' }))")) {
                [void](Step-GpoVersion $guid -User:($s -eq 'User')); $changed = $true }
            if (Remove-BadPolEntries 'Defender', 'Update', 'Security' $pol) { $changed = $true } } }
    $changed
}
# At the end of the run: the values the later steps set, and whatever was written into the policies again meanwhile.
function Repair-DomainPolicies {
    $a = Repair-GpoRegistry; $b = Repair-GpoAccountPolicy; $c = Repair-GpoPolFiles
    if ($a -or $b -or $c) { gpupdate /target:computer /force | Out-Null } else { Say '  [=] No domain policy puts a weak value back' DarkGreen }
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
    try { [void](Get-ADDomain -ErrorAction Stop); Ok 'Checked: Active Directory answers' } catch { Warn "Active Directory does not answer: $($_.Exception.Message)"; return }
    Test-DcAccounts
    Test-DomainPasswordPolicy
}
# README accounts exist and can sign in, and nobody else is in a privileged group (again): something may have put them back.
function Test-DcAccounts {
    if (-not @($Cfg.Admins | Where-Object { $_ }) -or -not (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { return }
    $bad = 0
    foreach ($n in @(@($Cfg.Admins) + @($Cfg.Users) | Where-Object { $_ })) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$(ConvertTo-AdText $n)'" -Properties AccountExpirationDate, LockedOut
        if (-not $u) { $bad++; Warn "README account $n does not exist in the domain" }
        elseif (-not $u.Enabled) { $bad++; Warn "README account $n is disabled   fix: Enable-ADAccount $n" }
        elseif ($u.LockedOut) {   # the new lockout policy counted failed sign-ins from elsewhere: one run must leave the account usable
            if ($CheckOnly) { $bad++; Warn "README account $n is locked out   fix: Unlock-ADAccount $n"; continue }   # CP-Run.ps1 -Verify changes nothing
            try { Unlock-ADAccount $u.DistinguishedName -ErrorAction Stop; Ok "Unlocked README account $n (locked during the run: failed sign-ins from elsewhere counted against the new lockout limit)" }
            catch { $bad++; Warn "README account $n is locked out and could not be unlocked: $($_.Exception.Message)   fix: Unlock-ADAccount $n" }
        }
        elseif ($u.AccountExpirationDate -and $u.AccountExpirationDate -lt (Get-Date)) { $bad++; Warn "README account $n has expired   fix: Clear-ADAccountExpiration $n" }
    }
    foreach ($x in @(Get-DcPrivMembers $Cfg.Admins)) { $bad++; Warn "$($x.Group) contains $(if ($x.Kind -in 'group', 'other') { Get-DcNestedText $x } else { $x.Who }), not a README administrator" }
    if (-not $bad) { Ok 'Checked: README accounts can sign in, privileged groups hold only README administrators' }
}
