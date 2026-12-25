# W-S7, W-P1, W-P2, W-P5, W-P6, W-R4, W-R7: the config loader, its refusal rules, credential lines, Registry.pol.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
    $script:envUser = $env:USERNAME
    function New-PolEntry([string]$Key, [string]$Name, [int]$Type, [byte[]]$Data) {
        $u = [Text.Encoding]::Unicode
        $ms = New-Object IO.MemoryStream
        foreach ($part in @($u.GetBytes('['), $u.GetBytes($Key + [char]0), $u.GetBytes(';'), $u.GetBytes($Name + [char]0), $u.GetBytes(';'), [BitConverter]::GetBytes($Type), $u.GetBytes(';'), [BitConverter]::GetBytes($Data.Length), $u.GetBytes(';'), $Data, $u.GetBytes(']'))) { $ms.Write($part, 0, $part.Length) }
        , $ms.ToArray()
    }
    function New-PolFile([string]$Path, $Entries) {
        $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0)
        foreach ($e in $Entries) { $b += $e }
        [IO.File]::WriteAllBytes($Path, $b)
    }
}
AfterAll { $env:USERNAME = $script:envUser }

Describe 'Use-CpConfig' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive; New-FakeHost }
    It 'fills every setting a config leaves out' {
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice') })
        $Cfg.Users.Count | Should -Be 0
        $Cfg.ForensicsDone | Should -BeFalse
        $Cfg.RemoteDesktop | Should -Be 'leave'
        $Cfg.WindowsUpdateMode | Should -Be 4
        $Cfg.ResetPasswords | Should -BeTrue
    }
    It 'drops empty entries from lists and keeps names with apostrophes (W-R2)' {
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice', '', "O'Brien"); Users = @('bob', '') })
        $Cfg.Admins | Should -Be @('alice', "O'Brien")
        $Cfg.Users | Should -Be @('bob')
    }
    It 'keeps a README name with an accented letter when the config is UTF-8 without a BOM (W-R2, W-S1)' {
        $name = 'Zo' + [char]0x00EB
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); Users = @($name) })
        $Cfg.Users | Should -Be @($name)
    }
    It 'warns about an unknown key instead of silently ignoring it (W-R7)' {
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); Admnis = @('typo') })
        ($Out -join "`n") | Should -Match "unknown setting 'Admnis'"
    }
    It 'maps the words a person writes for RemoteDesktop (<In> -> <Want>)' -ForEach @(
        @{ In = 'required'; Want = 'required' }, @{ In = 'yes'; Want = 'required' }, @{ In = 'enabled'; Want = 'required' }, @{ In = 'true'; Want = 'required' }, @{ In = 'keep'; Want = 'required' },
        @{ In = 'off'; Want = 'off' }, @{ In = 'disabled'; Want = 'off' }, @{ In = 'no'; Want = 'off' }, @{ In = 'false'; Want = 'off' }, @{ In = 'leave'; Want = 'leave' }, @{ In = ''; Want = 'leave' }, @{ In = 'banana'; Want = 'leave' }) {
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); RemoteDesktop = $In })
        $Cfg.RemoteDesktop | Should -Be $Want
    }
    It 'never turns file sharing off when a share or an SMB service needs it' {
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); FileSharing = 'off'; Shares = @(@{ Name = 'Docs'; Path = 'C:\Docs' }) })
        $Cfg.FileSharing | Should -Not -Be 'off'
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); FileSharing = 'off'; CriticalServices = @('SMB') })
        $Cfg.FileSharing | Should -Not -Be 'off'
    }
    It 'ignores a PasswordPolicy that is not a table' {
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); PasswordPolicy = 'strong' })
        $Cfg.PasswordPolicy | Should -BeOfType [hashtable]
    }
    It 'a config with a UTF-8 byte-order mark loads' {
        $p = Join-Path $TestDrive 'bom.psd1'
        [IO.File]::WriteAllText($p, "@{ Admins = @('alice') }", (New-Object Text.UTF8Encoding $true))
        Use-CpConfig $p
        $Cfg.Admins | Should -Be @('alice')
    }
    It 'a config that contains code is refused and never run (W-R4)' {
        $p = Join-Path $TestDrive 'evil.psd1'
        [IO.File]::WriteAllText($p, "@{ Admins = @('alice'); Users = @(Start-Process calc.exe) }")
        { Use-CpConfig $p } | Should -Throw
        $p2 = Join-Path $TestDrive 'evil2.psd1'
        [IO.File]::WriteAllText($p2, "@{ Admins = @('alice'); Fix = `$(Stop-Process -Name lsass) }")
        { Use-CpConfig $p2 } | Should -Throw
    }
    It 'a syntax error gives an error to report, never a partly loaded config (W-R7)' {
        $p = Join-Path $TestDrive 'broken.psd1'
        [IO.File]::WriteAllText($p, "@{ Admins = @('alice'")
        $script:Cfg = $null
        { Use-CpConfig $p } | Should -Throw
        $script:Cfg | Should -BeNullOrEmpty
    }
    It 'a config file another process holds open fails cleanly (W-R3, W-R4)' {
        $p = New-ConfigFile @{ Admins = @('alice') }
        $fs = [IO.File]::Open($p, 'Open', 'Read', 'None')
        try { { Use-CpConfig $p } | Should -Throw } finally { $fs.Dispose() }
    }
    It 'a missing config path throws' { { Use-CpConfig (Join-Path $TestDrive 'nope.psd1') } | Should -Throw }
}

Describe 'Test-CpConfig (refuse before deleting the wrong accounts)' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive
        New-FakeHost -Current 'alice' -Users @('alice', 'bob', 'carol', 'dave', 'erin', 'frank')
        $script:Cfg = @{ Admins = @('alice'); Users = @('bob', 'carol', 'dave') }
    }
    It 'accepts a normal config' { Test-CpConfig | Should -BeTrue }
    It 'refuses an empty Admins list' { $Cfg.Admins = @(); Test-CpConfig | Should -BeFalse }
    It 'refuses when the current user is not an administrator in the README' { $Cfg.Admins = @('bob'); Test-CpConfig | Should -BeFalse }
    It 'compares the current user without regard to case' { $Cfg.Admins = @('ALICE'); Test-CpConfig | Should -BeTrue }
    It 'refuses a name with a space, a bracket or a password still attached' -ForEach @(@{ N = 'Mary Smith' }, @{ N = 'alice (you)' }, @{ N = 'bob:Passw0rd' -replace ':', ' ' }) {
        $Cfg.Users = @($N); Test-CpConfig | Should -BeFalse
    }
    It 'refuses a name listed as both administrator and user' { $Cfg.Users = @('alice', 'bob'); Test-CpConfig | Should -BeFalse }
    It 'refuses a config that would remove half of the accounts or more (W-S7)' {
        $Cfg.Users = @('bob')           # 6 local accounts, 2 kept, 4 would go
        Test-CpConfig | Should -BeFalse
    }
    It 'accepts a config that removes fewer than half' {
        $Cfg.Users = @('bob', 'carol', 'dave', 'erin')   # 1 would go
        Test-CpConfig | Should -BeTrue
    }
    It 'does not count the built-in accounts as accounts to remove' {
        $script:W.Users['Guest'].Enabled = $true
        Test-CpConfig | Should -BeTrue
    }
}

Describe 'Credential lines (W-P5)' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit }
    It 'recognises <Case> for a known account' -ForEach @(
        @{ Case = 'user:pass'; Line = 'flint:Summer2024!' }, @{ Case = 'user;pass'; Line = 'flint;Summer2024!' }, @{ Case = 'user,pass'; Line = 'flint,Summer2024!' },
        @{ Case = 'user<TAB>pass'; Line = "flint`tSummer2024!" }, @{ Case = 'DOMAIN\user:pass'; Line = 'CORP\flint:Summer2024!' }, @{ Case = 'tool success mark'; Line = '[+] CORP\flint:Summer2024!' },
        @{ Case = 'upper-case user'; Line = 'FLINT:x' }, @{ Case = 'padded'; Line = "   flint : pass  " }) {
        Test-CredentialLines @($Line) @('flint') | Should -Not -BeNullOrEmpty
    }
    It 'ignores lines for people who are not accounts, and plain prose' -ForEach @(
        @{ Line = 'stranger:pass' }, @{ Line = 'flint' }, @{ Line = '' }, @{ Line = '# flint' }, @{ Line = 'the user flint is on leave' }) {
        Test-CredentialLines @($Line) @('flint') | Should -BeNullOrEmpty
    }
    It 'survives a large file of junk' {
        $lines = 1..5000 | ForEach-Object { 'x' * 300 + ':' + 'y' * 300 }
        { Test-CredentialLines $lines @('flint') } | Should -Not -Throw
    }
}

Describe 'Registry.pol (W-P6, W-S6)' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive
        $script:Pol = Join-Path $TestDrive 'Registry.pol' }
    It 'reads back what it was given: key, value name, type and data, with unicode names' {
        $odd = 'Caf' + [char]0x00E9 + ' ' + [char]0x4E2D
        New-PolFile $Pol @((New-PolEntry 'Software\Policies\Test' $odd 4 ([BitConverter]::GetBytes(7))), (New-PolEntry 'Software\Policies\Other' 'Name' 1 ([Text.Encoding]::Unicode.GetBytes('text' + [char]0))))
        $e = @(Read-PolFile $Pol)
        $e.Count | Should -Be 2
        $e[0].Key | Should -Be 'Software\Policies\Test'; $e[0].Name | Should -Be $odd; $e[0].Type | Should -Be 4; [BitConverter]::ToInt32($e[0].Data, 0) | Should -Be 7
        $e[1].Key | Should -Be 'Software\Policies\Other'
    }
    It 'refuses a file that is not a Registry.pol' {
        [IO.File]::WriteAllBytes($Pol, [byte[]](1, 2, 3, 4, 5, 6, 7, 8, 9))
        { Read-PolFile $Pol } | Should -Throw
    }
    It 'flags a policy that switches Defender off and one that switches Windows Update off, and nothing harmless' {
        New-PolFile $Pol @(
            (New-PolEntry 'Software\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 4 ([BitConverter]::GetBytes(1))),
            (New-PolEntry 'Software\Policies\Microsoft\Windows Defender' 'DisableAntiVirus' 4 ([BitConverter]::GetBytes(0))),
            (New-PolEntry 'Software\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 4 ([BitConverter]::GetBytes(1))),
            (New-PolEntry 'Software\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions' 4 ([BitConverter]::GetBytes(4))),
            (New-PolEntry 'Software\Policies\Vendor\App' 'DisableFoo' 4 ([BitConverter]::GetBytes(1))))
        $bad = @(Get-BadPolEntries @('Defender', 'Update') $Pol | ForEach-Object { $_.Name })
        $bad | Should -Contain 'DisableAntiSpyware'
        $bad | Should -Contain 'NoAutoUpdate'
        $bad | Should -Not -Contain 'DisableAntiVirus'
        $bad | Should -Not -Contain 'AUOptions'
        $bad | Should -Not -Contain 'DisableFoo'
    }
    It 'keeps the CyberPatriot scoring-engine exclusion in the policy file, removes the others (W-S6)' {
        New-PolFile $Pol @(
            (New-PolEntry 'Software\Policies\Microsoft\Windows Defender\Exclusions\Paths' 'C:\CyberPatriot' 4 ([BitConverter]::GetBytes(0))),
            (New-PolEntry 'Software\Policies\Microsoft\Windows Defender\Exclusions\Paths' 'C:\Games' 4 ([BitConverter]::GetBytes(0))))
        $bad = @(Get-BadPolEntries @('Defender') $Pol | ForEach-Object { $_.Name })
        $bad | Should -Contain 'C:\Games'
        $bad | Should -Not -Contain 'C:\CyberPatriot'
    }
    It 'Remove-BadPolEntries leaves a valid file with every other entry intact (a backup is made)' {
        function gpupdate { }
        New-PolFile $Pol @(
            (New-PolEntry 'Software\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 4 ([BitConverter]::GetBytes(1))),
            (New-PolEntry 'Software\Policies\Vendor\App' 'Keep' 4 ([BitConverter]::GetBytes(5))))
        Remove-BadPolEntries @('Defender') $Pol | Should -BeTrue
        $left = @(Read-PolFile $Pol)
        $left.Count | Should -Be 1
        $left[0].Name | Should -Be 'Keep'
        Test-Path "$Pol.cp-backup" | Should -BeTrue
        [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Pol), 0, 4) | Should -Be 'PReg'
        # a second run has nothing left to remove
        Remove-BadPolEntries @('Defender') $Pol | Should -BeFalse
    }
}
