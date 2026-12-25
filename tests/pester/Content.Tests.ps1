# W-H1..H12, W-S6: the values the hardening writes, checked against the CIS Microsoft Windows 11 / Server 2022
# benchmark and Microsoft's security baselines (not against the script's own tables).
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
}

Describe 'Password and lockout policy (CIS 1.1.x, 1.2.x)' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit
        $script:Cfg = @{ KeepGuest = $false; PasswordPolicy = @{} }
        $script:Sec = @{}
        function Set-SecPolicy([hashtable]$Settings, $Section = 'System Access') { foreach ($k in $Settings.Keys) { $script:Sec[$k] = $Settings[$k] } }
        function net { $global:LASTEXITCODE = 0 }
    }
    It 'sets a password policy at or beyond the CIS minimums' {
        Set-PasswordPolicy
        $Sec.MinimumPasswordLength | Should -BeGreaterOrEqual 14
        $Sec.PasswordHistorySize | Should -BeGreaterOrEqual 24
        $Sec.MaximumPasswordAge | Should -BeGreaterThan 0
        $Sec.MaximumPasswordAge | Should -BeLessOrEqual 365
        $Sec.MinimumPasswordAge | Should -BeGreaterOrEqual 1
        $Sec.PasswordComplexity | Should -Be 1
        $Sec.ClearTextPassword | Should -Be 0
    }
    It 'sets an account lockout policy at the CIS values' {
        Set-PasswordPolicy
        $Sec.LockoutBadCount | Should -BeGreaterThan 0
        $Sec.LockoutBadCount | Should -BeLessOrEqual 5
        $Sec.LockoutDuration | Should -BeGreaterOrEqual 15
        $Sec.ResetLockoutCount | Should -BeGreaterOrEqual 15
    }
    It 'keeps the Guest account enabled only when the README says so' {
        Set-PasswordPolicy; $Sec.EnableGuestAccount | Should -Be 0
        $Sec.Clear(); $Cfg.KeepGuest = $true; Set-PasswordPolicy; $Sec.EnableGuestAccount | Should -Be 1
    }
    It 'does not disable the built-in Administrator when the person running the script is that account (no lock-out)' {
        $script:me.Identity.User.Value = 'S-1-5-21-1-2-3-500'
        Set-PasswordPolicy
        $Sec.ContainsKey('EnableAdminAccount') | Should -BeFalse
    }
    It 'applies the README override of a single setting' {
        $Cfg.PasswordPolicy = @{ MinimumPasswordLength = 10 }
        Set-PasswordPolicy
        $Sec.MinimumPasswordLength | Should -Be 10
    }
    It 'reports a PasswordPolicy value that is not a number and still sets the policy' {
        $Cfg.PasswordPolicy = @{ MaximumPasswordAge = '90 days'; MinimumPasswordLength = 12 }
        Set-PasswordPolicy
        $Sec.MaximumPasswordAge | Should -Be 60
        $Sec.MinimumPasswordLength | Should -Be 12
        $Out -match '^\[!\] config: PasswordPolicy .MaximumPasswordAge' | Should -Not -BeNullOrEmpty
    }
    It 'does not disable the built-in Administrator when the README lists it as an administrator (W-S1)' {
        $Cfg.Admins = @('alice', 'Administrator')
        Set-PasswordPolicy
        $Sec.ContainsKey('EnableAdminAccount') -and $Sec.EnableAdminAccount -eq 0 | Should -BeFalse
    }
}

Describe 'Security options (CIS 2.3.x, 18.x, Microsoft baseline)' {
    BeforeAll {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit
        $script:Cfg = @{ KeepGuest = $false }
        $script:Reg = @{}
        function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Reg["$Path|$Name"] = $Value }
        # effects other than registry values are recorded and not performed
        foreach ($n in 'Set-SmbServerConfiguration', 'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Set-MpPreference', 'Set-NetFirewallProfile', 'Set-Service') { Set-Item "function:script:$n" ([scriptblock]::Create("`$script:Effects += '$n'")) }
        $script:Effects = @()
        function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path) if ("$Path" -like 'Registry::*') { return @() }; Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters }
        Set-SecurityOptions
    }
    # path suffix | name | CIS value (a number, or a [min,max] range)
    It 'sets <Name> as CIS and the Microsoft baseline say (<Want>)' -ForEach @(
        @{ Path = 'Control\Lsa'; Name = 'LimitBlankPasswordUse'; Want = 1 }
        @{ Path = 'Control\Lsa'; Name = 'RestrictAnonymousSAM'; Want = 1 }
        @{ Path = 'Control\Lsa'; Name = 'RestrictAnonymous'; Want = 1 }
        @{ Path = 'Control\Lsa'; Name = 'NoLMHash'; Want = 1 }
        @{ Path = 'Control\Lsa'; Name = 'LmCompatibilityLevel'; Want = 5 }
        @{ Path = 'Control\Lsa'; Name = 'RunAsPPL'; Want = 1 }
        @{ Path = 'WDigest'; Name = 'UseLogonCredential'; Want = 0 }
        @{ Path = 'LanmanServer\Parameters'; Name = 'SMB1'; Want = 0 }
        @{ Path = 'LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; Want = 1 }
        @{ Path = 'LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature'; Want = 1 }
        @{ Path = 'LanmanWorkstation\Parameters'; Name = 'AllowInsecureGuestAuth'; Want = 0 }
        @{ Path = 'Policies\System'; Name = 'EnableLUA'; Want = 1 }
        @{ Path = 'Policies\System'; Name = 'PromptOnSecureDesktop'; Want = 1 }
        @{ Path = 'Policies\System'; Name = 'DontDisplayLastUserName'; Want = 1 }
        @{ Path = 'Policies\System'; Name = 'DisableCAD'; Want = 0 }
        @{ Path = 'Policies\Explorer'; Name = 'NoDriveTypeAutoRun'; Want = 255 }
        @{ Path = 'Policies\Explorer'; Name = 'NoAutorun'; Want = 1 }
        @{ Path = 'Windows\Installer'; Name = 'AlwaysInstallElevated'; Want = 0 }
        @{ Path = 'WinRM\Service'; Name = 'AllowBasic'; Want = 0 }
        @{ Path = 'WinRM\Service'; Name = 'AllowUnencryptedTraffic'; Want = 0 }
        @{ Path = 'WinRM\Client'; Name = 'AllowBasic'; Want = 0 }
        @{ Path = 'ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Want = 1 }) {
        $hits = @($Reg.Keys | Where-Object { $_ -like "*$Path|$Name" })
        $hits.Count | Should -BeGreaterThan 0 -Because "$Name should be set"
        foreach ($h in $hits) { "$($Reg[$h])" | Should -Be "$Want" }
    }
    It 'prompts administrators for consent on the secure desktop (CIS 2.3.17.2: 2 or 5)' {
        $v = $Reg.Keys | Where-Object { $_ -like '*Policies\System|ConsentPromptBehaviorAdmin' } | ForEach-Object { $Reg[$_] }
        $v | Should -BeIn @(2, 5)
    }
    It 'sets the inactivity limit to 900 seconds or less and above zero (CIS 2.3.7.3)' {
        $v = $Reg.Keys | Where-Object { $_ -like '*|InactivityTimeoutSecs' } | ForEach-Object { $Reg[$_] }
        $v | Should -BeGreaterThan 0; $v | Should -BeLessOrEqual 900
    }
    It 'turns automatic logon off as a string value of 0' {
        $v = $Reg.Keys | Where-Object { $_ -like '*Winlogon|AutoAdminLogon' } | ForEach-Object { $Reg[$_] }
        "$v" | Should -Be '0'
    }
    It 'never sets a value that CIS calls weaker than the stock default (no setting loosened)' {
        # every DWORD this function writes for a "require/limit/restrict" name must not be 0 unless it is a "disable"/"allow" name
        foreach ($k in $Reg.Keys) {
            $name = ($k -split '\|')[1]
            if ($name -match '^(Require|Restrict|Enable(LUA|SecuritySignature)|NoLMHash|LimitBlank)') { "$($Reg[$k])" | Should -Not -Be '0' -Because $k }
        }
    }
}

Describe 'Defender exclusions in the registry policy (W-S6)' {
    BeforeEach { . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; Initialize-Toolkit
        $script:Removed = [Collections.Generic.List[string]]::new()
        function Get-ItemProperty { [CmdletBinding()] param($Path, $Name)
            if ("$Path" -like '*Exclusions\Paths') { [pscustomobject]@{ 'C:\CyberPatriot' = 0; 'C:\Games' = 0; 'C:\Bluefire' = 0; 'D:\CCSClient' = 0; PSPath = 'x'; PSChildName = 'Paths' } } }
        function Remove-ItemProperty { [CmdletBinding()] param($Path, $LiteralPath, $Name) foreach ($n in @($Name)) { $script:Removed.Add("$n") } }
    }
    It 'removes an exclusion that is not the scoring engine and keeps the scoring engine' {
        Remove-DefenderPolicyExclusions
        $Removed | Should -Contain 'C:\Games'
        foreach ($keep in 'C:\CyberPatriot', 'C:\Bluefire', 'D:\CCSClient') { $Removed | Should -Not -Contain $keep }
    }
}
