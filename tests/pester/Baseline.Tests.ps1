# The CIS baseline values, Defender extras, lockout of the built-in Administrator, and the registry findings of CP-Extras.ps1
# (TermServiceDll, BootExecute, Shims, OpenCommand, StartupFolder, OfficeTest, AmsiOff), all on a stand-in registry.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
    $script:RegCode = {
        # key -> hashtable of values; '(default)' is the key's own value
        $script:Reg = [ordered]@{}
        function ConvertTo-RegKey($p) { "$p" -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^Registry::', '' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' }
        function Get-RegKey($p) { $k = ConvertTo-RegKey $p; foreach ($x in $script:Reg.Keys) { if ($x -eq $k) { return $script:Reg[$x] } } }
        function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [string]$Name)
            $h = Get-RegKey $(if ($LiteralPath) { $LiteralPath } else { $Path }); if ($h) { [pscustomobject]$h } }
        function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath)
            $k = ConvertTo-RegKey $(if ($LiteralPath) { $LiteralPath } else { $Path })
            @($script:Reg.Keys | Where-Object { $_ -like "$([WildcardPattern]::Escape($k))\*" } | ForEach-Object { ($_.Substring($k.Length + 1) -split '\\')[0] } | Select-Object -Unique) |
                ForEach-Object { [pscustomobject]@{ Name = "$k\$_"; PSPath = "Registry::$k\$_"; PSChildName = $_ } } }
        function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath)
            $k = ConvertTo-RegKey $(if ($LiteralPath) { $LiteralPath } else { $Path }); [bool]($script:Reg.Keys | Where-Object { $_ -eq $k -or $_ -like "$([WildcardPattern]::Escape($k))\*" }) -or $k -in $script:Files }
        function Set-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [Parameter(Position = 1)][string]$Name, [Parameter(Position = 2)]$Value, $Type)
            $h = Get-RegKey $(if ($LiteralPath) { $LiteralPath } else { $Path }); $h[$Name] = $Value }
        function Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [string]$Name, [switch]$Force)
            $h = Get-RegKey $(if ($LiteralPath) { $LiteralPath } else { $Path }); $h.Remove($Name) }
        function Remove-Item { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [switch]$Recurse, [switch]$Force)
            $k = ConvertTo-RegKey $(if ($LiteralPath) { $LiteralPath } else { $Path }); foreach ($x in @($script:Reg.Keys)) { if ($x -eq $k -or $x -like "$([WildcardPattern]::Escape($k))\*") { $script:Reg.Remove($x) } } }
        function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $k = ConvertTo-RegKey $Path; if (-not (Get-RegKey $k)) { $script:Reg[$k] = @{} }; (Get-RegKey $k)[$Name] = $Value; $script:Set.Add("$k\$Name=$Value") }
        function Move-ToQuarantine($p) { $script:Moved.Add("$p") }
        $script:Set = [Collections.Generic.List[string]]::new(); $script:Moved = [Collections.Generic.List[string]]::new(); $script:Files = @()
    }
    $script:Sid = 'HKEY_USERS\S-1-5-21-1-2-3-1001'
    $script:Pol = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows'
}

Describe 'CIS baseline values' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; . $script:RegCode
        Initialize-Toolkit; New-FakeHost
        $script:Cfg = @{ Admins = @('alice'); CriticalServices = @() }; $script:OS = [pscustomobject]@{ ProductType = 1 }
        $script:Reg[$script:Sid] = @{}; $script:Reg['HKEY_USERS\S-1-5-18'] = @{}
    }
    It 'every entry has a full path, a name, a value and a label, and no name twice in one key' {
        foreach ($c in @($true, $false)) {
            $all = @(Get-BaselineOptions -Dc $c -WinRmNeeded $false -PrintNeeded $false -Client (-not $c))
            $all.Count | Should -BeGreaterThan 60
            foreach ($o in $all) { $o.Count | Should -BeIn 4, 5; $o[0] | Should -Match '^HKLM:\\(SOFTWARE|SYSTEM)\\'; "$($o[2])" | Should -Not -BeNullOrEmpty; $o[3] | Should -Not -BeNullOrEmpty; if ($o[2] -is [string]) { $o[4] | Should -Be 'String' } }
            @($all | Group-Object { "$($_[0])\$($_[1])" } | Where-Object Count -gt 1).Count | Should -Be 0
        }
    }
    It 'does not repeat a value Set-SecurityOptions or Set-RemoteAccess already sets' {
        $text = [IO.File]::ReadAllText((Join-Path $script:WindowsDir 'CyberPatriot-Toolkit.ps1')); $table = $text.Substring($text.IndexOf('function Set-SecurityOptions')); $table = $table.Substring(0, $table.IndexOf('function Get-BaselineOptions'))
        foreach ($o in Get-BaselineOptions -Dc $false -WinRmNeeded $false -PrintNeeded $false -Client $true) { $table | Should -Not -Match "'$([regex]::Escape($o[1]))', *('[^']*'|\d+)," -Because "$($o[1]) is in the first table" }
    }
    It 'sets values for the machine and for signed-in users only' {
        Set-BaselineOptions
        $script:Reg["$script:Pol\Personalization"].NoLockScreenCamera | Should -Be 1
        $script:Reg["$script:Pol\NetworkProvider\HardenedPaths"]['\\*\SYSVOL'] | Should -Match 'RequireIntegrity=1'
        $script:Reg["$script:Sid\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"].SaveZoneInformation | Should -Be 2
        @($script:Set | Where-Object { $_ -match 'S-1-5-18' }).Count | Should -Be 0
        @($script:Set | Where-Object { $_ -match 'mrxsmb10' }).Count | Should -Be 0 -Because 'the SMB 1.0 client is not installed'
    }
    It 'turns the SMB 1.0 client off where it is installed' {
        $script:Reg['HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10'] = @{ Start = 2 }; Set-BaselineOptions
        $script:Reg['HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10'].Start | Should -Be 4
    }
    It 'leaves remote management alone when the README needs WinRM' {
        Protect-Service 'WinRM'; Set-BaselineOptions
        @($script:Set | Where-Object { $_ -match 'AllowAutoConfig|AllowRemoteShellAccess' }).Count | Should -Be 0
    }
    It 'leaves remote printing alone when the README needs printing' {
        $script:Cfg.CriticalServices = @('Print Spooler'); Set-BaselineOptions
        @($script:Set | Where-Object { $_ -match 'RegisterSpoolerRemoteRpcEndPoint|DisableHTTPPrinting|DisableWebPnPDownload' }).Count | Should -Be 0
        @($script:Set | Where-Object { $_ -match 'RedirectionGuardPolicy' }).Count | Should -Be 1
    }
    It 'a domain controller keeps answering RPC callers and audits NTLM' {
        $script:IsDC = $true; $script:OS.ProductType = 2; Set-BaselineOptions
        @($script:Set | Where-Object { $_ -match 'RestrictRemoteClients|EnableAuthEpResolution|GameDVR' }).Count | Should -Be 0
        @($script:Set | Where-Object { $_ -match 'AuditNTLMInDomain=7' }).Count | Should -Be 1
    }
    It 'keeps stricter telemetry, BaselineSkip and Baseline = $false' {
        $script:Reg["$script:Pol\DataCollection"] = @{ AllowTelemetry = 0 }; $script:Cfg.BaselineSkip = @('AllowEncryptionOracle', 'NoInplaceSharing'); Set-BaselineOptions
        $script:Reg["$script:Pol\DataCollection"].AllowTelemetry | Should -Be 0
        @($script:Set | Where-Object { $_ -match 'AllowEncryptionOracle|NoInplaceSharing' }).Count | Should -Be 0
        $script:Set.Clear(); $script:Cfg.Baseline = $false; Set-BaselineOptions; $script:Set.Count | Should -Be 0
    }
}

Describe 'Remote Desktop policies, services, Defender, lockout' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1; . $script:RegCode
        Initialize-Toolkit; New-FakeHost; $script:Cfg = @{ Admins = @('alice'); CriticalServices = @(); ForensicsDone = $true }
        function Enable-NetFirewallRule { [CmdletBinding()] param($Group) }; function Disable-NetFirewallRule { [CmdletBinding()] param($Group) }
    }
    It 'asks for the password, saves none and redirects no ports' {
        Set-RemoteAccess 'leave'
        $t = $script:Reg['HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services']
        foreach ($n in 'fPromptForPassword', 'DisablePasswordSaving', 'DeleteTempDirsOnExit', 'PerSessionTempDir', 'fDisableCcm', 'fDisableLPT', 'fDisablePNPRedir') { $t[$n] | Should -Be 1 -Because $n }
    }
    It 'disables <_> unless the README needs it' -ForEach 'NfsService', 'WMPNetworkSvc', 'PNRPsvc', 'DiagTrack', 'TFTPD' {
        Add-FakeService $_; Set-Services; $W.Services[$_].StartType | Should -Be 'Disabled'
    }
    It 'keeps Server for NFS when the README names it (<_>)' -ForEach 'NFS', 'Server for NFS' {
        Add-FakeService 'NfsService'; Protect-Service $_; Set-Services; $W.Services['NfsService'].StartType | Should -Not -Be 'Disabled'
    }
    It 'adds only the attack surface rules that do not block yet, never the two left out' {
        $script:Mp = @{ Ids = @('9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2', '26190899-1602-49e8-8b27-eb1d0a1ce869'); Act = @(1, 2) }
        function Get-MpPreference { [CmdletBinding()] param() [pscustomobject]@{ AttackSurfaceReductionRules_Ids = $script:Mp.Ids; AttackSurfaceReductionRules_Actions = $script:Mp.Act } }
        function Set-MpPreference { [CmdletBinding()] param($EnableNetworkProtection, $DisableRemovableDriveScanning, $DisableEmailScanning) $script:Np = $EnableNetworkProtection }
        function Add-MpPreference { [CmdletBinding()] param($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions) $script:Added = @($AttackSurfaceReductionRules_Ids); $script:AddedAct = @($AttackSurfaceReductionRules_Actions) }
        $script:Added = @(); Set-DefenderExtras
        $script:Np | Should -Be 'Enabled'; $script:Added.Count | Should -Be ($AsrRules.Count - 1); $script:AddedAct.Count | Should -Be $script:Added.Count
        $script:Added | Should -Contain '26190899-1602-49e8-8b27-eb1d0a1ce869' -Because 'audit mode (2) does not block'
        $script:Added | Should -Not -Contain '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
        foreach ($x in '5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'd1e49aac-8f56-4280-b9ba-993a6d77406c') { $AsrRules.Keys | Should -Not -Contain $x }
        $script:Added = @(); $script:Cfg.DefenderExtras = $false; Set-DefenderExtras; $script:Added.Count | Should -Be 0
    }
    It 'locks out the built-in Administrator only where Windows knows the setting (<Known>)' -ForEach @(@{ Known = $true }, @{ Known = $false }) {
        $env:TEMP = "$TestDrive"; Set-TestRoots $TestDrive
        function Remove-Item { }
        function Set-Content { param([Parameter(Position = 0)]$Path, $Encoding, [Parameter(ValueFromPipeline)]$Line) begin { $script:Lines = @() } process { $script:Lines += $Line } end { $script:Inf = $script:Lines -join "`n" } }
        function secedit { $a = @($args); $global:LASTEXITCODE = 0
            if ($a -contains '/export') { $l = '[Unicode]', '[System Access]', 'LockoutBadCount = 0'; if ($Known) { $l += 'AllowAdministratorLockout = 0' }; [IO.File]::WriteAllLines($a[$a.IndexOf('/cfg') + 1], [string[]]$l) } }
        Set-SecPolicy @{ LockoutBadCount = 5 }
        $script:Inf | Should -Match 'LockoutBadCount = 5'
        ($script:Inf -match 'AllowAdministratorLockout = 1') | Should -Be $Known
        if (-not $Known) { return }
        $script:me = [pscustomobject]@{ Identity = [pscustomobject]@{ User = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-500' } } }
        Set-SecPolicy @{ LockoutBadCount = 5 }; $script:Inf | Should -Not -Match 'AllowAdministratorLockout = 1' -Because 'the built-in Administrator runs the script'
        $script:me.Identity.User.Value = 'S-1-5-21-1-2-3-1001'; $script:Cfg.AdministratorLockout = $false
        Set-SecPolicy @{ LockoutBadCount = 5 }; $script:Inf | Should -Not -Match 'AllowAdministratorLockout = 1' -Because 'the config says so'
    }
    It 'knows every setting of the example config' {
        $d = [IO.File]::ReadAllText((Join-Path $script:WindowsDir 'cp-config.example.psd1'))
        Use-CpConfig (New-ConfigFile @{ Admins = @('alice'); Baseline = $true; BaselineSkip = @(); DefenderExtras = $true; AdministratorLockout = $true })
        @($script:Out | Where-Object { $_ -match 'unknown setting' }) | Should -BeNullOrEmpty
        foreach ($k in 'Baseline', 'BaselineSkip', 'DefenderExtras', 'AdministratorLockout') { $d | Should -Match "(?m)^\s*$k\s*=" }
    }
}

Describe 'Registry findings of CP-Extras.ps1' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $script:RegCode; Initialize-Toolkit; $script:Cfg = @{ ForensicsDone = $true }
        . (Join-Path $script:WindowsDir 'CP-Extras.ps1'); . $script:RegCode
        $m = 'HKEY_LOCAL_MACHINE'; $u = $script:Sid; $std = '"%1" %*'
        # Windows' own state
        $script:Reg[$u] = @{}
        $script:Reg["$m\SYSTEM\CurrentControlSet\Services\TermService\Parameters"] = @{ ServiceDll = '%SystemRoot%\System32\termsrv.dll' }
        $script:Reg["$m\SYSTEM\CurrentControlSet\Control\Session Manager"] = @{ BootExecute = [string[]]@('autocheck autochk *'); SetupExecute = [string[]]@('C:\Windows\System32\poqexec.exe /noreboot /transaction 1') }
        foreach ($c in 'exefile', 'comfile', 'batfile', 'cmdfile', 'piffile') { $script:Reg["$m\SOFTWARE\Classes\$c\shell\open\command"] = @{ '(default)' = $std } }
        $script:Reg["$m\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"] = @{ 'Common Startup' = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup' }
        $script:Reg["$u\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"] = @{ Startup = 'C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
        $script:Reg["$m\SOFTWARE\Microsoft\AMSI\Providers\{2781761E-28E0-4109-99FE-B9D127C57AFE}"] = @{}
        # Windows' own shim database, and one Microsoft signed
        $root = "$m\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
        $script:Reg["$root\Custom\stock.exe"] = @{ '{22221111-1111-1111-1111-111111111111}.sdb' = 1; '{33333333-1111-1111-1111-111111111111}.sdb' = 1 }
        $script:Reg["$root\InstalledSDB\{22221111-1111-1111-1111-111111111111}"] = @{ DatabasePath = 'C:\Windows\AppPatch\CustomSDB\{22221111-1111-1111-1111-111111111111}.sdb' }
        $script:Reg["$root\InstalledSDB\{33333333-1111-1111-1111-111111111111}"] = @{ DatabasePath = 'C:\Windows\AppPatch\CustomSDB\ms.sdb' }
        function Get-AuthenticodeSignature { param([string]$LiteralPath, $ErrorAction) if ($LiteralPath -match 'ms\.sdb$') { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=x, O=Microsoft Corporation' } } } else { [pscustomobject]@{ Status = 'NotSigned' } } }
        $script:New = 'TermServiceDll', 'BootExecute', 'Shims', 'OpenCommand', 'StartupFolder', 'OfficeTest', 'AmsiOff'
    }
    It 'finds nothing on an untouched Windows' { foreach ($n in $script:New) { @(& $Extras[$n].Detect) | Should -BeNullOrEmpty -Because $n } }
    It 'finds what was planted, sets it back, and then finds nothing' {
        $m = 'HKEY_LOCAL_MACHINE'; $u = $script:Sid; $g = '{11111111-2222-3333-4444-555555555555}'
        $script:Files = 'C:\Windows\AppPatch\CustomSDB\x.sdb', 'C:\ProgramData\Example\o.dll'
        $script:Reg["$m\SYSTEM\CurrentControlSet\Services\TermService\Parameters"].ServiceDll = 'C:\Program Files\Example\w.dll'
        $script:Reg["$m\SYSTEM\CurrentControlSet\Control\Session Manager"].BootExecute = [string[]]@('autocheck autochk *', 'example')
        $script:Reg["$m\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\notepad.exe"] = @{ "$g.sdb" = 1 }
        $script:Reg["$m\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\$g"] = @{ DatabasePath = 'C:\Windows\AppPatch\CustomSDB\x.sdb' }
        $script:Reg["$m\SOFTWARE\Classes\batfile\shell\open\command"].'(default)' = 'C:\ProgramData\Example\b.exe "%1" %*'
        $script:Reg["$u\Software\Classes\ms-settings\shell\open\command"] = @{ '(default)' = 'cmd.exe'; DelegateExecute = '' }
        $script:Reg["$u\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"].Startup = 'C:\ProgramData\Example\start'
        $script:Reg["$u\Software\Microsoft\Office test\Special\Perf"] = @{ '(default)' = 'C:\ProgramData\Example\o.dll' }
        $script:Reg["$u\Software\Microsoft\Windows Script\Settings"] = @{ AmsiEnable = 0 }
        foreach ($n in $script:New) { @(& $Extras[$n].Detect).Count | Should -BeGreaterThan 0 -Because $n }
        @(& $Extras.OpenCommand.Detect).Count | Should -Be 2
        foreach ($n in $script:New) { & $Extras[$n].Fix }
        foreach ($n in $script:New) { @(& $Extras[$n].Detect) | Should -BeNullOrEmpty -Because "$n was fixed" }
        $script:Reg["$m\SOFTWARE\Classes\batfile\shell\open\command"].'(default)' | Should -Be '"%1" %*'
        $script:Moved | Should -Contain 'C:\Windows\AppPatch\CustomSDB\x.sdb'; $script:Moved | Should -Contain 'C:\ProgramData\Example\o.dll'
    }
    It 'a shim entry that names a file outside Windows'' shim folders loses its entry, the file stays' {
        $root = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags'; $g = '{11111111-2222-3333-4444-555555555555}'
        $script:Files = 'C:\Windows\System32\kernel32.dll', 'C:\Windows\AppPatch\CustomSDB\..\..\System32\a.sdb'
        foreach ($p in $script:Files) {
            $script:Reg["$root\Custom\stock.exe"]["$g.sdb"] = 1; $script:Reg["$root\InstalledSDB\$g"] = @{ DatabasePath = $p }
            & $Extras.Shims.Fix; @(& $Extras.Shims.Detect) | Should -BeNullOrEmpty; $script:Moved.Count | Should -Be 0 -Because $p
        }
        $script:Reg["$root\Custom\stock.exe"].Count | Should -Be 2 -Because 'the stock entries of the same program stay'
    }
    It 'a foreign AMSI provider is shown but kept' {
        $script:Reg['HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\AMSI\Providers\{AAAAAAAA-0000-0000-0000-000000000000}'] = @{}
        @(& $Extras.AmsiOff.Detect).Count | Should -Be 1; & $Extras.AmsiOff.Fix; @(& $Extras.AmsiOff.Detect).Count | Should -Be 1
    }
    It 'every finding is described in windows/README.md' {
        $doc = [IO.File]::ReadAllText((Join-Path $script:WindowsDir 'README.md')); foreach ($n in $script:New) { $doc | Should -Match "\| ``$n`` \|" }
    }
}
