# Runs ONLY on a disposable machine (a GitHub Actions Windows runner): the README-contract checks for accounts and
# groups against REAL local accounts, to prove that the fake host the other tests use behaves like Windows.
# It creates and removes the accounts cp-test-*. It never runs elsewhere: the gate needs GITHUB_ACTIONS=true and the
# marker file C:\cp-test-sandbox that the workflow creates.
BeforeDiscovery {
    $script:Real = ($env:GITHUB_ACTIONS -eq 'true') -and (Test-Path 'C:\cp-test-sandbox')
}
BeforeAll {
    # BeforeDiscovery variables do not exist in the run phase: decide again
    $script:Real = ($env:GITHUB_ACTIONS -eq 'true') -and (Test-Path 'C:\cp-test-sandbox')
    if (-not $script:Real) { return }
    . $PSScriptRoot\..\pester\Loader.ps1
    . ([scriptblock]::Create((Get-ToolkitSource)))
    function Say($m, $c) { }; function Ok($m) { $script:Out.Add("[+] $m") }; function Warn($m) { $script:Out.Add("[!] $m") }; function Info($m) { }
    function Head($m) { }; function Ask($q, $AutoAnswer = $false) { $AutoAnswer }
    $script:Out = [Collections.Generic.List[string]]::new()
    $script:Desired = [Collections.Generic.List[object]]::new()
    $script:IsDC = $false; $script:Auto = $true; $script:AutoPassword = 'Test-Only-Pass-1!x'
    $script:AdminGrp = (Get-LocalGroup -SID 'S-1-5-32-544').Name; $script:UsersGrp = (Get-LocalGroup -SID 'S-1-5-32-545').Name
    $pw = ConvertTo-SecureString 'Cp-Test-Only-9!zz' -AsPlainText -Force
    foreach ($n in 'cp-test-alice', 'cp-test-bob', 'cp-test-mallory') { if (-not (Get-LocalUser $n -ErrorAction SilentlyContinue)) { New-LocalUser $n -Password $pw | Out-Null } }
    Add-LocalGroupMember -Group $script:AdminGrp -Member 'cp-test-alice' -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group $script:AdminGrp -Member 'cp-test-mallory' -ErrorAction SilentlyContinue
}
AfterAll { if ($script:Real) { foreach ($n in 'cp-test-alice', 'cp-test-bob', 'cp-test-mallory', 'cp-test-new') { Remove-LocalUser $n -ErrorAction SilentlyContinue } } }

Describe 'Real local accounts (CI runner only)' -Skip:(-not $script:Real) {
    BeforeAll {
        # everything that exists today is "in the README" except the account the test wants removed
        $others = @(Get-LocalUser | Where-Object { $_.Name -notin 'cp-test-mallory', 'cp-test-alice', 'cp-test-bob' -and $_.SID.Value -notmatch '-(500|501|503|504)$' } | ForEach-Object Name)
        $script:Cfg = @{ Admins = @('cp-test-alice', $env:USERNAME); Users = @('cp-test-bob') + $others; ForensicsDone = $true; ResetPasswords = $false; KeepPasswords = @(); ChangeAtLogon = @(); KeepGuest = $false }
        Invoke-UserAudit $Cfg.Admins $Cfg.Users 6>$null
    }
    It 'removes the unauthorized account and keeps the README accounts and the account running the script' {
        Get-LocalUser 'cp-test-mallory' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-LocalUser 'cp-test-alice' | Should -Not -BeNullOrEmpty
        Get-LocalUser 'cp-test-bob' | Should -Not -BeNullOrEmpty
        (Get-LocalUser $env:USERNAME).Enabled | Should -BeTrue
    }
    It 'keeps README administrators in Administrators and demotes nobody listed' {
        $m = @(Get-LocalGroupMember $script:AdminGrp | ForEach-Object { ($_.Name -split '\\')[-1] })
        $m | Should -Contain 'cp-test-alice'
        $m | Should -Contain $env:USERNAME
    }
    It 'a second run changes nothing' {
        $before = (Get-LocalUser | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Enabled)" }) -join '|'
        $g = (Get-LocalGroupMember $script:AdminGrp | ForEach-Object Name | Sort-Object) -join '|'
        Invoke-UserAudit $Cfg.Admins $Cfg.Users 6>$null
        ((Get-LocalUser | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Enabled)" }) -join '|') | Should -Be $before
        ((Get-LocalGroupMember $script:AdminGrp | ForEach-Object Name | Sort-Object) -join '|') | Should -Be $g
    }
    It 'the built-in Administrator stays enabled when the README lists it as an administrator (real Windows, F-WIN-ADMINDIS)' {
        $b = Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' }   # found by SID: the runner renames it
        if (-not $b -or $b.Name -eq $env:USERNAME) { Set-ItResult -Skipped -Because 'the built-in Administrator is the account running the tests on this machine'; return }
        Enable-LocalUser $b.Name
        $script:Cfg.Admins = @('cp-test-alice', $env:USERNAME, $b.Name)
        Invoke-UserAudit $Cfg.Admins $Cfg.Users 6>$null
        (Get-LocalUser $b.Name).Enabled | Should -BeTrue -Because 'the README lists the built-in Administrator as an administrator (F-WIN-ADMINDIS, fixed)'
    }
    It 'Test-CpConfig refuses a config that would delete most accounts, on the real account list' {
        $script:Cfg = @{ Admins = @($env:USERNAME); Users = @() }
        $n = @(Get-LocalUser | Where-Object { $_.SID.Value -notmatch '-(500|501|503|504)$' }).Count
        if ($n -ge 4) { Test-CpConfig 6>$null | Should -BeFalse } else { Set-ItResult -Skipped -Because "only $n local accounts on this machine" }
    }
}
