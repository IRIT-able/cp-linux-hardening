# Found by mutation testing: the first version of the suite let these changes to the toolkit pass unnoticed. Each test
# states a requirement (see TEST-PLAN-windows.md) that a defect in that code would break.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
    $script:envUser = $env:USERNAME
    function New-PolEntry([string]$Key, [string]$Name, [int]$Type, [byte[]]$Data) {
        $u = [Text.Encoding]::Unicode; $ms = New-Object IO.MemoryStream
        foreach ($part in @($u.GetBytes('['), $u.GetBytes($Key + [char]0), $u.GetBytes(';'), $u.GetBytes($Name + [char]0), $u.GetBytes(';'), [BitConverter]::GetBytes($Type), $u.GetBytes(';'), [BitConverter]::GetBytes($Data.Length), $u.GetBytes(';'), $Data, $u.GetBytes(']'))) { $ms.Write($part, 0, $part.Length) }
        , $ms.ToArray()
    }
    function New-PolFile([string]$Path, $Entries) { $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0); foreach ($e in $Entries) { $b += $e }; [IO.File]::WriteAllBytes($Path, $b) }
    function Dw($n) { , [BitConverter]::GetBytes([int]$n) }
}
AfterAll { $env:USERNAME = $script:envUser }

Describe 'Registry.pol: what counts as switching a protection off' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive; $script:Pol = Join-Path $TestDrive 'Registry.pol' }
    It 'flags a security policy set to its unsafe value and gives the safe value; a safe value is not flagged (<Key> <Name>=<Value>)' -ForEach @(
        @{ Key = 'Software\Policies\Microsoft\Windows\Installer'; Name = 'AlwaysInstallElevated'; Value = 1; Flag = $true; Safe = 0 }
        @{ Key = 'Software\Policies\Microsoft\Windows\Installer'; Name = 'AlwaysInstallElevated'; Value = 0; Flag = $false; Safe = $null }
        @{ Key = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; Value = 0; Flag = $true; Safe = 1 }
        @{ Key = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; Value = 1; Flag = $false; Safe = $null }
        @{ Key = 'Software\Policies\Microsoft\Windows\System'; Name = 'EnableSmartScreen'; Value = 0; Flag = $true; Safe = 1 }
        @{ Key = 'Software\Policies\Microsoft\WindowsFirewall\DomainProfile'; Name = 'EnableFirewall'; Value = 0; Flag = $true; Safe = 1 }
        @{ Key = 'Software\Policies\Microsoft\WindowsFirewall\PublicProfile'; Name = 'EnableFirewall'; Value = 1; Flag = $false; Safe = $null }
        @{ Key = 'Software\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'UserAuthentication'; Value = 0; Flag = $true; Safe = 1 }
        @{ Key = 'Software\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowBasic'; Value = 1; Flag = $true; Safe = 0 }) {
        New-PolFile $Pol @((New-PolEntry $Key $Name 4 (Dw $Value)))
        $hit = @(Get-BadPolEntries @('Security') $Pol)
        if ($Flag) { $hit.Count | Should -Be 1; $hit[0].Safe | Should -Be $Safe } else { $hit.Count | Should -Be 0 }
    }
    It 'does not flag a security name that is not a DWORD, or a different value name' {
        New-PolFile $Pol @((New-PolEntry 'Software\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 1 ([Text.Encoding]::Unicode.GetBytes('1' + [char]0))), (New-PolEntry 'Software\Policies\Microsoft\Windows\Installer' 'DisableMSI' 4 (Dw 1)))
        @(Get-BadPolEntries @('Security') $Pol).Count | Should -Be 0
    }
    It 'flags Windows Update policies that disable updates and leaves the rest (<Name>=<Value>)' -ForEach @(
        @{ Key = 'Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name = 'NoAutoUpdate'; Value = 1; Flag = $true }
        @{ Key = 'Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name = 'NoAutoUpdate'; Value = 0; Flag = $false }
        @{ Key = 'Software\Policies\Microsoft\Windows\WindowsUpdate\AU'; Name = 'AUOptions'; Value = 2; Flag = $false }
        @{ Key = 'Software\Policies\Microsoft\Windows\WindowsUpdate'; Name = 'DisableWindowsUpdateAccess'; Value = 1; Flag = $true }
        @{ Key = 'Software\Policies\Microsoft\Windows\WindowsUpdate'; Name = 'SetDisableUXWUAccess'; Value = 1; Flag = $true }
        @{ Key = 'Software\Policies\Microsoft\Windows\WindowsUpdate'; Name = 'WUServer'; Value = 1; Flag = $false }) {
        New-PolFile $Pol @((New-PolEntry $Key $Name 4 (Dw $Value)))
        @(Get-BadPolEntries @('Update') $Pol).Count | Should -Be $(if ($Flag) { 1 } else { 0 })
    }
    It 'asks only the areas it was asked about' {
        New-PolFile $Pol @((New-PolEntry 'Software\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 4 (Dw 1)), (New-PolEntry 'Software\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 4 (Dw 1)))
        @(Get-BadPolEntries @('Defender') $Pol | ForEach-Object Name) | Should -Be @('DisableAntiSpyware')
        @(Get-BadPolEntries @('Update') $Pol | ForEach-Object Name) | Should -Be @('NoAutoUpdate')
        @(Get-BadPolEntries @('Security') $Pol).Count | Should -Be 0
    }
    It 'a missing file has nothing to flag' { @(Get-BadPolEntries @('Defender') (Join-Path $TestDrive 'nope.pol')).Count | Should -Be 0 }
}

Describe 'Account flags and the rest of the user audit' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive
        New-FakeHost -Current 'alice' -Users @('alice', 'bob', 'carol', 'dave') -Admins @('alice', 'bob')
        $script:Cfg = @{ Admins = @('alice', 'bob'); Users = @('carol', 'dave'); ForensicsDone = $true; ResetPasswords = $true; KeepPasswords = @(); ChangeAtLogon = @(); KeepGuest = $false }
    }
    AfterAll { $env:USERNAME = $script:envUser }
    It 'sets a new password on every README account except the current user, and makes passwords expire' {
        foreach ($u in 'bob', 'carol', 'dave') { $W.Users[$u].PasswordExpires = $false }
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        foreach ($u in 'bob', 'carol', 'dave') { $W.Passwords[$u] | Should -Be 'changed'; $W.Users[$u].PasswordExpires | Should -BeTrue }
        $W.Passwords.ContainsKey('alice') | Should -BeFalse
    }
    It 'keeps the README password of a KeepPasswords account but still fixes its flags' {
        $Cfg.KeepPasswords = @('bob'); $W.Users['bob'].PasswordExpires = $false
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Passwords.ContainsKey('bob') | Should -BeFalse
        $W.Users['bob'].PasswordExpires | Should -BeTrue
        $W.Passwords['carol'] | Should -Be 'changed'
    }
    It 'resets no password at all when the config says ResetPasswords = false' {
        $Cfg.ResetPasswords = $false
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Passwords.Count | Should -Be 0
    }
    It 'asks for a password change at next logon only for the accounts the README names' {
        $Cfg.ChangeAtLogon = @('dave')
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        @($W.Calls | Where-Object { $_ -match 'logonpasswordchg' }) | Should -Be @('net user dave /logonpasswordchg:yes')
    }
    It 're-enables a README account that was disabled' {
        $W.Users['carol'].Enabled = $false
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users['carol'].Enabled | Should -BeTrue
        $W.Calls | Should -Contain 'Enable-LocalUser carol'
    }
    It 'does not touch an account that is enabled already' {
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Calls | Where-Object { $_ -match '^Enable-LocalUser' } | Should -BeNullOrEmpty
    }
    It 'warns about the current user''s never-expiring password and only then (W-S3)' {
        $W.Users['alice'].PasswordExpires = $false
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        ($Out -join "`n") | Should -Match "Your own account 'alice'"
        $Out.Clear(); $W.Users['alice'].PasswordExpires = $true
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        ($Out -join "`n") | Should -Not -Match 'Your own account'
    }
    It 'keeps Guest enabled and in the Guests group only when the README says so (KeepGuest)' {
        $W.Users['Guest'].Enabled = $true
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users['Guest'].Enabled | Should -BeFalse
        $Cfg.KeepGuest = $true; $W.Users['Guest'].Enabled = $false
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users['Guest'].Enabled | Should -BeTrue
    }
    It 'takes an unlisted member out of the Remote Desktop / Guests groups only through the right group' {
        $W.Groups['Guests'].Add('carol')
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Groups['Guests'] | Should -Not -Contain 'carol'
        $W.Groups['Guests'] | Should -Contain 'Guest'
        $W.Calls | Should -Contain 'net localgroup Guests carol /delete'
    }
    It 'reports a group change that failed instead of claiming it worked' {
        function net { $script:W.Calls.Add("net $($args -join ' ')"); $global:LASTEXITCODE = 2 }
        $W.Groups['Administrators'].Add('dave')
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        ($Out -join "`n") | Should -Match 'Could not remove dave from Administrators'
        ($Out -join "`n") | Should -Not -Match 'Removed dave from Administrators'
    }
}

Describe 'Services the README requires' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive; New-FakeHost
        $script:Cfg = @{ Admins = @('alice'); CriticalServices = @(); RequiredApps = @(); ForensicsDone = $true; RemoteDesktop = 'leave'; FileSharing = 'leave'; Shares = @(); KeepShares = @(); RemoveSoftware = @() }
    }
    It 'starts a required service that is stopped, and switches a required service from manual or disabled to automatic' {
        Add-FakeService 'WinDefend' 'Stopped' 'Manual'; Add-FakeService 'MpsSvc' 'Stopped' 'Disabled'
        Set-Services
        $W.Services['WinDefend'].StartType | Should -Be 'Automatic'
        $W.Services['MpsSvc'].StartType | Should -Be 'Automatic'
        $W.Services['WinDefend'].Status | Should -Be 'Running'
        $W.Services['MpsSvc'].Status | Should -Be 'Running'
    }
    It 'leaves a required service that already runs automatically alone' {
        Add-FakeService 'EventLog' 'Running' 'Automatic'
        Set-Services
        $W.Calls | Where-Object { $_ -match 'EventLog' } | Should -BeNullOrEmpty
    }
    It 'stops and disables remote-management agents the company does not use, by name or by display name' {
        Add-FakeService 'KaseyaAgent' 'Running' 'Automatic'
        Add-FakeService 'svc1' 'Running' 'Automatic' 'ScreenConnect Client (abc)' 'C:\ProgramData\sc\sc.exe'
        Add-FakeService 'Spooler2' 'Running' 'Automatic' 'Contoso Print Helper' 'C:\Program Files\Contoso\p.exe'
        Set-Services
        $W.Services['KaseyaAgent'].StartType | Should -Be 'Disabled'; $W.Services['KaseyaAgent'].Status | Should -Be 'Stopped'
        $W.Services['svc1'].StartType | Should -Be 'Disabled'
        $W.Services['Spooler2'].StartType | Should -Be 'Automatic'
    }
    It 'disables an unwanted service that is stopped but not yet disabled, and says nothing for one that already is' {
        Add-FakeService 'RemoteRegistry' 'Stopped' 'Manual'; Add-FakeService 'upnphost' 'Stopped' 'Disabled'
        Set-Services
        $W.Services['RemoteRegistry'].StartType | Should -Be 'Disabled'
        $W.Calls | Where-Object { $_ -match 'upnphost' } | Should -BeNullOrEmpty
    }
}

Describe 'Uninstall-App' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); Initialize-Toolkit; Set-TestRoots $TestDrive
        $script:Cfg = @{ RequiredApps = @(); RemoveSoftware = @() }
        $script:Started = [Collections.Generic.List[string]]::new(); $script:StillThere = $false
        function Get-Installed { if ($script:StillThere) { @([pscustomobject]@{ DisplayName = 'T' }) } else { @() } }
        function Get-Process { @() }
        function Start-Sleep { }
        function Start-Process { [CmdletBinding()] param($FilePath, $ArgumentList, [switch]$PassThru, [switch]$Wait) $script:Started.Add("$FilePath $ArgumentList wait=$($Wait.IsPresent)"); [pscustomobject]@{ HasExited = $true } }
    }
    It 'runs the quiet uninstall string when the program has one' {
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = 'C:\x\uninstall.exe'; QuietUninstallString = '"C:\x\uninstall.exe" /quiet' })
        $Started[0] | Should -BeLike '*/quiet*'
    }
    It 'waits for an MSI uninstall, and does not wait for a graphical uninstaller in an automatic run' {
        $script:Polls = 0
        function Start-Process { [CmdletBinding()] param($FilePath, $ArgumentList, [switch]$PassThru, [switch]$Wait) $script:Started.Add("$FilePath $ArgumentList wait=$($Wait.IsPresent)"); [pscustomobject]@{ ExitCode = 0 } | Add-Member ScriptProperty HasExited { $script:Polls++; $script:Polls -gt 2 } -PassThru }
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = 'MsiExec.exe /I{12345678-90AB-CDEF-1234-567890ABCDEF}'; QuietUninstallString = $null })
        $Polls | Should -BeGreaterThan 2
        $Started.Clear()
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = '"C:\x\setup-remove.exe"'; QuietUninstallString = $null })
        $Started[0] | Should -BeLike '*wait=False'
        $Started[0] | Should -Not -Match '/S\b|VERYSILENT'
    }
    It 'adds the Avast/CCleaner silent switch to icarus.exe' {
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = '"C:\Program Files\CCleaner\icarus.exe" /uninstall'; QuietUninstallString = $null })
        $Started[0] | Should -BeLike '*/silent*'
    }
    It 'says the program is still installed when its uninstaller left it, and says it is gone when it is' {
        $script:StillThere = $true
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = '"C:\x\uninstall.exe"'; QuietUninstallString = $null })
        ($Out -join "`n") | Should -Match 'still installed'
        $Out.Clear(); $script:StillThere = $false
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = '"C:\x\uninstall.exe"'; QuietUninstallString = $null })
        ($Out -join "`n") | Should -Match 'Uninstalled T'
        ($Out -join "`n") | Should -Not -Match 'still installed'
    }
}

Describe 'Prohibited-name patterns' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; $script:Cfg = @{ RequiredApps = @(); RemoveSoftware = @(); KeepPaths = @(); Shares = @() } }
    It 'flags remote-management agents, planted games and attack tools as REMOVE (<Name>)' -ForEach (@('Kaseya Agent', 'ConnectWise ScreenConnect Client', 'Chrome Remote Desktop Host', 'Zabbix Agent 6', 'Minesweeper', 'HFS ~ HTTP File Server', 'SharpHound', 'BloodHound', 'PowerSploit', 'Pinball', 'Wesnoth') | ForEach-Object { @{ Name = $_ } }) {
        Get-ProgramVerdict $Name | Should -Be 'REMOVE'
    }
    It 'deletes a file only when it is media, a game or named like a tool: a plain archive or script is kept (<Name>)' -ForEach @(
        @{ Name = 'archive.zip'; Why = 'type'; Del = $false }, @{ Name = 'setup.exe'; Why = 'type'; Del = $false }, @{ Name = 'notes.ps1'; Why = 'type'; Del = $false },
        @{ Name = 'nmap-7.94-setup.exe'; Why = 'type'; Del = $true }, @{ Name = 'mimikatz.zip'; Why = 'type'; Del = $true }, @{ Name = 'x.torrent'; Why = 'type'; Del = $true },
        @{ Name = 'song.mp3'; Why = 'media'; Del = $true }, @{ Name = 'pinball.exe'; Why = 'game'; Del = $true }) {
        $h = [pscustomobject]@{ Why = $Why; File = [pscustomobject]@{ FullName = "D:\Stuff\$Name"; Name = $Name } }
        Test-AutoDeleteFile $h | Should -Be $Del
    }
    It 'never auto-deletes anything under AppData' {
        Test-AutoDeleteFile ([pscustomobject]@{ Why = 'media'; File = [pscustomobject]@{ FullName = 'C:\Users\a\AppData\Local\x\a.mp3'; Name = 'a.mp3' } }) | Should -BeFalse
    }
    It 'reads text files that mention passwords or personal data, and ignores ordinary ones' -Tag NeedsWindows -Skip:($env:OS -ne 'Windows_NT') {
        $root = Join-Path $env:SystemDrive ('cp-pester-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); Set-TestRoots $root; New-Item -ItemType Directory $root | Out-Null
        try {
            [IO.File]::WriteAllText("$root\a.txt", 'the admin password is hunter2'); [IO.File]::WriteAllText("$root\b.txt", 'lunch is at noon'); [IO.File]::WriteAllText("$root\c.txt", 'SSN 123-45-6789')
            [IO.File]::WriteAllText("$root\d.log", 'do not share this'); [IO.File]::WriteAllText("$root\e.bin", 'password')
            $names = @(Get-SensitiveHits @($root) | ForEach-Object { $_.File.Name })
            $names | Should -Contain 'a.txt'; $names | Should -Contain 'c.txt'; $names | Should -Contain 'd.log'
            $names | Should -Not -Contain 'b.txt'; $names | Should -Not -Contain 'e.bin'
        } finally { Remove-Item -LiteralPath $root -Recurse -Force }
    }
    It 'finds a file named in a question when exactly one such file exists, and none when two do' -Tag NeedsWindows -Skip:($env:OS -ne 'Windows_NT') {
        $root = Join-Path $env:SystemDrive ('cp-pester-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); Set-TestRoots $root; New-Item -ItemType Directory "$root\a", "$root\b" | Out-Null
        try {
            $script:Cfg.ScanRoots = @($root)
            [IO.File]::WriteAllText("$root\a\zzuniq.txt", 'x'); [IO.File]::WriteAllText("$root\a\twice.txt", 'x'); [IO.File]::WriteAllText("$root\b\twice.txt", 'x')
            Resolve-QuestionPath 'What is the hash of zzuniq.txt ?' | Should -Be "$root\a\zzuniq.txt"
            Resolve-QuestionPath 'What is the hash of twice.txt ?' | Should -BeNullOrEmpty
            Resolve-QuestionPath 'What is the hash of nothere.txt ?' | Should -BeNullOrEmpty
        } finally { Remove-Item -LiteralPath $root -Recurse -Force }
    }
}

Describe 'Critical-service side effects' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; $script:Cfg = @{ RemoteDesktop = 'leave'; CriticalServices = @() } }
    It 'a critical <Word> keeps the Windows features it needs' -ForEach @(
        @{ Word = 'IIS'; Gone = 'IIS-WebServer'; Kept = 'TelnetServer' }, @{ Word = 'FTP'; Gone = 'IIS-FTPServer'; Kept = 'TelnetServer' },
        @{ Word = 'Telnet'; Gone = 'TelnetServer'; Kept = 'SNMP' }, @{ Word = 'SNMP'; Gone = 'SNMP'; Kept = 'TelnetServer' }) {
        $BadFeatures | Should -Contain $Gone
        Protect-Service $Word
        $script:BadFeatures | Should -Not -Contain $Gone
        $script:BadFeatures | Should -Contain $Kept
    }
    It 'a critical IIS also protects the web services and adds WebDAV to the unwanted features' {
        Protect-Service 'IIS'
        $script:IisCritical | Should -BeTrue
        $script:GoodServices | Should -Contain 'W3SVC'
        $script:BadFeatures | Should -Contain 'IIS-WebDAV'
    }
    It 'a critical RDP sets Remote Desktop to required, a critical SMB keeps the server binding' {
        Protect-Service 'RDP'; $script:Cfg.RemoteDesktop | Should -Be 'required'
        Protect-Service 'SMB'; $script:KeepBindings | Should -Contain 'ms_server'
        Protect-Service 'SMB'; @($script:KeepBindings | Where-Object { $_ -eq 'ms_server' }).Count | Should -Be 1
    }
    It 'an unknown critical name is protected as the exact service name it is' {
        Protect-Service ' MyVendorSvc '
        $script:GoodServices | Should -Contain 'MyVendorSvc'
    }
    It 'a critical service is removed from the unwanted list once, and a second call changes nothing' {
        Protect-Service 'Print'; $n = $script:GoodServices.Count
        Protect-Service 'Print'
        $script:GoodServices.Count | Should -Be $n
        $script:BadServices.Contains('Spooler') | Should -BeFalse
    }
}
