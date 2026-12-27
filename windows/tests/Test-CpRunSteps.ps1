# Check of the decisions CP-Run.ps1 makes itself: the services it protects, menu entry 5, the folder permissions, the
# Remote Desktop group and the new password. The code is taken from the script piece by piece; services, folders and
# accounts are stand-ins.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-CpRunSteps.ps1   (no admin rights; writes only under TEMP)
$oldTemp = $env:TEMP; $oldUser = $env:USERNAME
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'DcStandIns.ps1')
try {
    . ([scriptblock]::Create((Get-RealCode 'CP-Run.ps1')))
    . ([scriptblock]::Create((Get-RealCode 'CyberPatriot-Toolkit.ps1' 'Protect-Service', 'Set-Services', 'Repair-FolderAcl', 'Get-NeededAccounts', 'Get-KeptLogonTasks')))
    $run = Get-Tree 'CP-Run.ps1'; $text = $run.Extent.Text

    # --- services: DNS stays on a domain controller whatever the config says; a display name is understood ------------
    $script:LASTEXITCODE = 0; $Desired = New-Object 'Collections.Generic.List[object]'
    function New-TestService($Name, $Display) { $s = [pscustomobject]@{ Name = $Name; DisplayName = $Display; Status = 'Running'; StartType = 'Automatic' }; $s | Add-Member ScriptMethod Refresh { }; $s }
    function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name) if ($Name) { $script:All | Where-Object { $_.Name -eq $Name } } else { $script:All } }
    function sc.exe { $n = $args[1]; $s = $script:All | Where-Object { $_.Name -eq $n }; if ($args[0] -eq 'stop') { $s.Status = 'Stopped' }; if ("$args" -match 'disabled') { $s.StartType = 'Disabled' }; $script:LASTEXITCODE = 0 }
    function Start-Sleep { }; function Stop-Service { }; function Start-Service { }; function Select-Items { }; function Remove-SuspectServices { }; function Show-UnsignedServices { }; function Get-SuspectServices { }; function Repair-ShadowCopies { }
    $RmmPattern = 'no-such-tool'
    foreach ($c in @(@('RDP'), $true, 'Running'), @(@('RDP', 'Active Directory Domain Services'), $true, 'Running'), @(@('DNS Server'), $false, 'Running'), @(@('RDP'), $false, 'Stopped')) {
        . ([scriptblock]::Create((Get-RealVar 'CyberPatriot-Toolkit.ps1' 'BadServices', 'GoodServices', 'KeepBindings')))
        $script:All = @((New-TestService 'DNS' 'DNS Server'), (New-TestService 'NTDS' 'Active Directory Domain Services'), (New-TestService 'SNMP' 'SNMP Service'))
        $TestOut.Clear(); Set-TestConfig @{ CriticalServices = $c[0] }; $IsDC = $c[1]; $BadFeatures = @()
        foreach ($s in $Cfg.CriticalServices) { Protect-Service $s }; Set-Services
        Assert ($All[0].Status -eq $c[2]) "DNS is $($All[0].Status), wanted $($c[2]) (critical: $($c[0] -join ', '); domain controller: $($c[1]))"
        Assert ($All[2].Status -eq 'Stopped') 'SNMP was not stopped'
        Assert-NoLine 'matches no service' 'a service that exists was called unknown'
    }
    # the menu of the toolkit without a config: nothing protects DNS there, and on a domain controller it stays all the same
    . ([scriptblock]::Create((Get-RealVar 'CyberPatriot-Toolkit.ps1' 'BadServices', 'GoodServices')))
    $script:All = @((New-TestService 'DNS' 'DNS Server'), (New-TestService 'SNMP' 'SNMP Service')); $IsDC = $true; Set-Services
    Assert ($All[0].Status -eq 'Running' -and $All[1].Status -eq 'Stopped') 'menu: DNS was stopped on a domain controller, or SNMP was not'
    $TestOut.Clear(); Set-TestConfig @{ CriticalServices = @('Legder') }; Protect-Service 'Legder'
    Assert-Line "^\[!\] config: critical service 'Legder'" 'a misspelled critical service is not reported'
    $IsDC = $true

    if ([IO.Path]::DirectorySeparatorChar -eq '\') {   # SIDs and access lists exist only in PowerShell on Windows
    # --- folder permissions: groups are not planted accounts -------------------------------------------------------
    $folder = Join-Path $Root 'Projects'; New-Item -ItemType Directory -Force $folder | Out-Null
    $sids = [ordered]@{ 'CORP\Drafters' = "$DOM-1201"; 'CORP\Domain Users' = "$DOM-513"; 'CORP\Domain Admins' = "$DOM-512"; 'CORP\Domain Guests' = "$DOM-514"; 'CORP\lee' = "$DOM-1101"; 'CORP\Yard' = "$DOM-1202"; 'CORP\mal' = "$DOM-1666"; "$DOM-1999" = "$DOM-1999"; 'Everyone' = 'S-1-1-0' }
    function New-TestRef($n) { $o = [pscustomobject]@{ N = $n; S = $sids[$n] }; $o | Add-Member ScriptMethod Translate { [pscustomobject]@{ Value = $this.S } }; $o | Add-Member ScriptMethod ToString { $this.N } -Force; $o }
    $acl = [pscustomobject]@{ Owner = 'BUILTIN\Administrators'; Access = [Collections.ArrayList]@($sids.Keys | ForEach-Object { [pscustomobject]@{ IsInherited = $false; AccessControlType = 'Allow'; FileSystemRights = [Security.AccessControl.FileSystemRights]'Modify'; IdentityReference = (New-TestRef $_) } }) }
    $acl | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($a) $this.Access.Remove($a) }; $acl | Add-Member ScriptMethod SetOwner { param($s) }
    function Get-Acl { [CmdletBinding()] param($LiteralPath) $acl }; function Set-Acl { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$AclObject) }
    function Get-Item { [CmdletBinding()] param($LiteralPath, [switch]$Force) [pscustomobject]@{ FullName = $LiteralPath } }
    function Get-LocalGroup { [CmdletBinding()] param($SID, $Name) if ($SID -eq "$DOM-1202") { [pscustomobject]@{ Name = 'Yard' } } }
    function Get-AccountClass($Account) { if ("$Account" -match '\\(lee|mal)$') { 'User' } else { 'Group' } }   # what Windows says about each name
    $saved = @(); function icacls { $script:saved += "$args" }
    $IsDC = $false; $TestOut.Clear(); Set-TestConfig @{ Groups = @{ 'Drafters' = @('lee') } }
    Assert ($text -match 'Step "Planted permissions under \$kp" \{ if \(CanDestroy [^)]*\) \{ Repair-KeptFolder \$kp \} \}') 'the folder step does not call Repair-KeptFolder'
    Repair-KeptFolder $folder
    $left = @($acl.Access | ForEach-Object { "$($_.IdentityReference)" })
    foreach ($n in 'CORP\Drafters', 'CORP\Domain Users', 'CORP\Domain Admins', 'CORP\Domain Guests', 'CORP\lee', 'CORP\Yard') { Assert ($n -in $left) "the folder entry of $n was removed" }
    foreach ($n in 'CORP\mal', "$DOM-1999", 'Everyone') { Assert ($n -notin $left) "the folder entry of $n stayed" }
    Assert-Line '^\[!\] .*CORP\\Yard .*not in the README' 'a group the README does not name is not reported'
    Assert-Line '^\[!\] .*CORP\\Domain Guests .*kept, check it' 'Domain Guests is not reported'
    Assert (@($saved -match '/save').Count -eq 1) 'the old permissions were not saved'
    Assert (($Cfg.Users -join ',') -eq 'lee') 'the group names leaked into the config'
    # a required service or a kept task that logs on with a domain account keeps its folder, on a domain controller and on a member
    foreach ($n in 'CORP\svc-db', 'CORP\svc-odd', 'CORP\job') { $sids[$n] = "$DOM-13$($sids.Count)" }
    function Get-AccountClass($Account) { if ("$Account" -match '\\(lee|mal|job|svc-\w+)$') { 'User' } else { 'Group' } }
    $Svc = @([pscustomobject]@{ Name = 'LedgerDb'; DisplayName = 'Ledger'; StartName = 'svc-db@corp.test' }, [pscustomobject]@{ Name = 'Odd'; DisplayName = 'Odd'; StartName = 'CORP\svc-odd' })
    $Tasks = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'nightly'; Principal = [pscustomobject]@{ LogonType = 'Password'; UserId = 'CORP\job' }; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-File C:\Jobs\n.ps1' }) })
    foreach ($IsDC in $true, $false) {
        $acl.Access.Clear(); foreach ($k in 'CORP\svc-db', 'CORP\svc-odd', 'CORP\job', 'CORP\mal') { [void]$acl.Access.Add([pscustomobject]@{ IsInherited = $false; AccessControlType = 'Allow'; FileSystemRights = [Security.AccessControl.FileSystemRights]'Modify'; IdentityReference = (New-TestRef $k) }) }
        Set-TestConfig @{ CriticalServices = @('LedgerDb'); KeepPaths = @('C:\Jobs') }; Repair-KeptFolder $folder
        $left = @($acl.Access | ForEach-Object { "$($_.IdentityReference)" }) -join ', '; Assert ($left -eq 'CORP\svc-db, CORP\job') "folder entries of service accounts afterwards (domain controller: $IsDC): $left"
    }
    $Svc = @(); $Tasks = @()
    $IsDC = $true
    } else { 'SKIP folder permissions: needs Windows' }

    # --- Remote Desktop Users on a domain controller ---------------------------------------------------------------
    function Set-RemoteAccess { }; function Set-SecPolicy { throw 'local policy written on a domain controller' }; function Get-ItemProperty { [pscustomobject]@{ PortNumber = 3389 } }
    New-TestDirectory; Add-TestUser 'bob' 1500; Add-TestUser 'ann' 1501; Add-TestUser 'svc' 1502; Add-TestGroup 'Crew' "$DOM-1601" @((Get-Dn 'ann')); Add-TestGroup 'Yard' "$DOM-1602" @((Get-Dn 'svc'))
    $rdu = $DirG['Remote Desktop Users'].member; foreach ($d in 'svc', 'bob', 'Domain Users', 'Crew', 'Yard') { $rdu.Add((Get-Dn $d)) }; $DirG['Remote Management Users'].member.Add((Get-Dn 'svc'))
    Set-TestConfig @{ Users = @('lee', 'bob', 'ann'); RemoteDesktop = 'required'; Groups = @{ 'Crew' = @('ann') } }
    $snap = $rdu -join '|'; Show-DcAccountPreview $Cfg.Admins $Cfg.Users
    Assert-Line '^\[!\] Remote Desktop Users contains svc, .*would be taken out' 'audit: the RDP member is not shown'
    Assert ($snap -eq ($rdu -join '|')) 'audit changed Remote Desktop Users'
    $TestOut.Clear(); Set-ReadmeRdp
    Assert ($rdu -notcontains (Get-Dn 'svc') -and $rdu -notcontains (Get-Dn 'Domain Users')) 'an account or group outside the README stayed in Remote Desktop Users'
    foreach ($n in 'lee', 'bob', 'ann', 'Crew', 'Yard') { Assert ($rdu -contains (Get-Dn $n)) "$n lost Remote Desktop" }
    Assert-Line '^\[!\] Remote Desktop Users contains group Yard \(svc\)' 'an unknown nested group is not reported'
    Assert-Line '^\[!\] Remote Management Users contains svc' 'Remote Management Users is not reported'
    Assert ($DirG['Remote Management Users'].member.Count -eq 1) 'Remote Management Users was changed'
    $snap = $rdu -join '|'; $TestOut.Clear(); Set-ReadmeRdp; Assert ($snap -eq ($rdu -join '|')) 'the second run changed Remote Desktop Users'
    $rdu.Clear(); $rdu.Add((Get-Dn 'lee')); $rdu.Add((Get-Dn 'bob')); $Cfg.Groups = @{ 'Remote Desktop Users' = @('bob') }; Set-ReadmeRdp
    Assert (($rdu -join '|') -eq (Get-Dn 'bob')) 'the exact list in Groups was not used for Remote Desktop Users'

    # --- Remote Desktop Users on a workstation: README users who got in through Everyone get in by name -----------------
    if ([IO.Path]::DirectorySeparatorChar -eq '\') {
        $IsDC = $false; $script:Rdu = New-Object 'Collections.Generic.List[string]'; function Set-SecPolicy { }
        $any = ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value -replace '^.*\\'
        function Get-LocalGroup { [CmdletBinding()] param($SID, $Name) [pscustomobject]@{ Name = 'Remote Desktop Users' } }; function Get-GroupMembers($g) { @($script:Rdu) }
        function Get-LocalUser { [CmdletBinding()] param($Name) if ($Name -ne 'ghost') { [pscustomobject]@{ Name = $Name } } }
        . ([scriptblock]::Create((Get-RealCode 'CyberPatriot-Toolkit.ps1' 'Sync-Group'))); function net { if ($args[-1] -eq '/add') { $script:Rdu.Add($args[2]) } else { [void]$script:Rdu.Remove($args[2]) }; $script:LASTEXITCODE = 0 }
        Set-TestConfig @{ Users = @('lee', 'bob', 'ghost'); RemoteDesktop = 'required'; Groups = @{ 'Crew' = @('bob') } }
        foreach ($n in $any, 'mal', 'Crew', 'bob') { $Rdu.Add($n) }; Set-ReadmeRdp; Assert ((($Rdu | Sort-Object) -join ',') -eq 'bob,Crew,lee') "Remote Desktop Users afterwards: $($Rdu -join ', ')"
        $Rdu.Clear(); foreach ($n in 'mal', 'bob') { $Rdu.Add($n) }; Set-ReadmeRdp; Assert (($Rdu -join ',') -eq 'bob') "a user nobody asked for was added: $($Rdu -join ', ')"
        $IsDC = $true
    }

    # --- the quarantine folder is closed to ordinary users before anything goes into it -----------------------------------
    Assert ($text.IndexOf('{ Protect-Quarantine }') -gt 0 -and $text.IndexOf('{ Protect-Quarantine }') -lt $text.IndexOf("Step 'Users and groups'")) 'the quarantine folder is not protected first'
    if ([IO.Path]::DirectorySeparatorChar -eq '\') {   # names in the folder are made from Windows paths
    . ([scriptblock]::Create((Get-RealCode 'CyberPatriot-Toolkit.ps1' 'Protect-Quarantine', 'Move-ToQuarantine'))); $script:Acl = @(); function icacls { $script:Acl += "$args"; $script:LASTEXITCODE = 0 }
    Remove-Item -LiteralPath $Quar -Recurse -Force; foreach ($n in 'a', 'b') { $f = Join-Path $Root "$n.txt"; Set-Content -LiteralPath $f $n; Move-ToQuarantine $f; Assert (-not (Test-Path -LiteralPath $f)) 'the file was not moved' }
    Assert ($Acl.Count -eq 1 -and $Acl[0] -match '/inheritance:r' -and $Acl[0] -notmatch 'S-1-5-32-545|S-1-1-0' -and @(Get-ChildItem -LiteralPath $Quar).Count -eq 2) "quarantine folder: $($Acl -join ' | ')"
    }

    # --- menu entry 5 removes nothing, also when the config says the forensics questions are done ---------------------
    $sw = $run.FindAll({ $args[0] -is [System.Management.Automation.Language.SwitchStatementAst] -and "$($args[0].Condition)" -eq '$choice' }, $false) | Select-Object -First 1
    $flags = @($text -split '\r?\n' | Where-Object { $_ -match '^if \(\$(ForensicsDone|choice -eq ''5'')\)' }) -join "`n"
    foreach ($c in @('4', $false, $true), @('4', $true, $true), @('5', $true, $false), @('5', $false, $false)) {
        $ForensicsDone = $false; $choice = $c[0]; Set-TestConfig @{ ForensicsDone = $c[1] }
        . ([scriptblock]::Create("$($sw.Extent.Text)`n$flags")); Assert ([bool](CanDestroy 'delete user x') -eq $c[2]) "menu $($c[0]) with ForensicsDone = $($c[1]) in the config: removing is $(-not $c[2])"
    }

    # --- the new password is known before accounts change, and named for every account that got it ----------------------
    Assert ($text.IndexOf('Add-Content $Log "[*] New password') -gt 0 -and $text.IndexOf('Add-Content $Log "[*] New password') -lt $text.IndexOf("Step 'Users and groups'")) 'the new password is not logged before the user step'
    $Log = Join-Path $Root 'log.txt'; $AutoPassword = 'GEN'; Set-Content -LiteralPath $Log '[+] Changed password for lee'
    Set-TestConfig @{ ResetPasswords = $false }; $TestOut.Clear(); Show-NewPassword; Assert-NoLine 'GEN' 'a password is shown although nobody got it'
    Add-Content -LiteralPath $Log '[+] Created user account pat'; Show-NewPassword; Assert-Line 'created \(pat\): GEN' 'ResetPasswords = $false: the password of a created account is not shown'
    Set-TestConfig @{ KeepPasswords = @('pat', 'kim') }; $TestOut.Clear(); Show-NewPassword
    Add-Content -LiteralPath $Log '[!] Password of lee not changed: the required service Ledger logs on with it.'; Show-NewPassword; Assert-Line 'except you and kim and lee \(a required' 'the closing line names an account that kept its password'
    Assert-Line 'except you and kim: GEN' 'the closing line names the wrong accounts'; Assert-Line '^\[!\] pat was missing' 'a created account whose password the README gives is not named'

    'CP-Run steps: DNS kept on a domain controller, display names understood, folder permissions of groups kept, Remote Desktop Users, menu entry 5 and the new password right'
} catch { [Console]::WriteLine("FAILED: $_ (line $($_.InvocationInfo.ScriptLineNumber))"); exit 1   # an error that only ends the script would count as passed
} finally { $env:TEMP = $oldTemp; $env:USERNAME = $oldUser; Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
