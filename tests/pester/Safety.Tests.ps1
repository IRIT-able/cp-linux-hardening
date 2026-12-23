# W-S1..W-S5, W-S7, W-S8, W-I1: the README contract, on an in-memory machine (FakeHost.ps1).
# Each test states what the README says must hold, runs the toolkit function the run uses, and looks at the machine.

BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
    $script:envUser = $env:USERNAME
}
AfterAll { $env:USERNAME = $script:envUser }

Describe 'README contract: accounts' {
    BeforeEach {
        Initialize-Toolkit; Set-TestRoots $TestDrive
        New-FakeHost -Current 'alice' -Users @('alice', 'bob', 'carol', 'mallory', 'dave') -Admins @('alice', 'bob')
        $script:Cfg = @{ Admins = @('alice', 'bob'); Users = @('carol', 'dave'); ForensicsDone = $true; ResetPasswords = $true; KeepPasswords = @(); ChangeAtLogon = @(); KeepGuest = $false }
    }

    It 'removes only the account that is not in the README' {
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users.Keys | Should -Not -Contain 'mallory'
        foreach ($u in 'alice', 'bob', 'carol', 'dave') { $W.Users.Keys | Should -Contain $u }
    }
    It 'never removes or disables a README user or admin' {
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        foreach ($u in 'alice', 'bob', 'carol', 'dave') { $W.Users[$u].Enabled | Should -BeTrue -Because "$u is in the README" }
    }
    It 'keeps README admins in Administrators and does not promote README users' {
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Groups['Administrators'] | Should -Contain 'alice'
        $W.Groups['Administrators'] | Should -Contain 'bob'
        $W.Groups['Administrators'] | Should -Not -Contain 'carol'
    }
    It 'demotes an admin the README does not list' {
        $W.Groups['Administrators'].Add('carol')
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Groups['Administrators'] | Should -Not -Contain 'carol'
    }
    It 'never touches the current user: no removal, demotion, disable or password change' {
        $W.Users['alice'].PasswordExpires = $false   # README: "password never expires" on your own account is reported, not changed
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Calls | Should -Not -Contain 'Remove-LocalUser alice'
        $W.Calls | Should -Not -Contain 'Disable-LocalUser alice'
        $W.Calls | Where-Object { $_ -match 'Set-LocalUser alice' } | Should -BeNullOrEmpty
        $W.Passwords.ContainsKey('alice') | Should -BeFalse
        $W.Users['alice'].PasswordExpires | Should -BeFalse
        $W.Groups['Administrators'] | Should -Contain 'alice'
    }
    It 'keeps the current user even when the config forgets to list them' {
        $Cfg.Admins = @('bob')
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users.Keys | Should -Contain 'alice'
        $W.Groups['Administrators'] | Should -Contain 'alice'
    }
    It 'matches README names case-insensitively' {
        Invoke-UserAudit @('ALICE', 'Bob') @('CAROL', 'dave')
        foreach ($u in 'alice', 'bob', 'carol', 'dave') { $W.Users.Keys | Should -Contain $u }
    }
    It 'creates a README user that is missing, in the Users group' {
        Invoke-UserAudit $Cfg.Admins @('carol', 'dave', 'erin')
        $W.Users.Keys | Should -Contain 'erin'
        $W.Groups['Users'] | Should -Contain 'erin'
    }
    It 'does not touch accounts until forensics is done (W-S8)' {
        $Cfg.ForensicsDone = $false
        $before = (Get-FakeState) -join "`n"
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users.Keys | Should -Contain 'mallory'
        $W.Calls | Where-Object { $_ -match '^Remove-LocalUser' } | Should -BeNullOrEmpty
    }
    It 'the built-in Administrator stays enabled when the README lists it as an authorized administrator (W-S1)' {
        $Cfg.Admins = @('alice', 'Administrator')
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $W.Users['Administrator'].Enabled | Should -BeTrue -Because 'the README says Administrator is an authorized administrator'
    }
    It 'running twice changes nothing the second time (W-I1)' {
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        $first = (Get-FakeState) -join "`n"; $W.Calls.Clear()
        Invoke-UserAudit $Cfg.Admins $Cfg.Users
        ((Get-FakeState) -join "`n") | Should -Be $first
        $W.Calls | Where-Object { $_ -match '^(Remove|Disable|New)-LocalUser' } | Should -BeNullOrEmpty
    }
}

