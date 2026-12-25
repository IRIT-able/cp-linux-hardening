# W-S5, W-S8, W-H16: required software is never removed; prohibited software goes (after forensics) and nothing else.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
}

Describe 'Software the README requires or forbids' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1
        Initialize-Toolkit; Set-TestRoots $TestDrive; New-FakeHost
        $script:Cfg = @{ Admins = @('alice'); Users = @(); CriticalServices = @(); RequiredApps = @(); ForensicsDone = $true; RemoveSoftware = @(); KeepPaths = @(); Shares = @() }
        foreach ($p in 'Wireshark 4.2.2', 'uTorrent', 'TeamViewer 15', 'Google Chrome', '7-Zip 24.05', 'Notepad++', 'VLC media player', 'Microsoft Office 2021') { Add-FakeProgram $p }
    }
    It 'uninstalls prohibited programs and nothing else once forensics is done' {
        Remove-BadSoftware
        $W.Uninstalled | Should -Contain 'Wireshark 4.2.2'
        $W.Uninstalled | Should -Contain 'uTorrent'
        $W.Uninstalled | Should -Contain 'TeamViewer 15'
        foreach ($keep in 'Google Chrome', '7-Zip 24.05', 'Notepad++', 'VLC media player', 'Microsoft Office 2021') { $W.Uninstalled | Should -Not -Contain $keep }
    }
    It 'never uninstalls a prohibited-looking program the README requires (W-S5)' {
        $Cfg.RequiredApps = @('Wireshark')
        Remove-BadSoftware
        $W.Uninstalled | Should -Not -Contain 'Wireshark 4.2.2'
    }
    It 'matches required software without regard to case' {
        $Cfg.RequiredApps = @('wireshark', 'TEAMVIEWER')
        Remove-BadSoftware
        $W.Uninstalled | Should -Not -Contain 'Wireshark 4.2.2'
        $W.Uninstalled | Should -Not -Contain 'TeamViewer 15'
        $W.Uninstalled | Should -Contain 'uTorrent' -Because 'only the two required programs are kept' 
    }
    It 'uninstalls nothing before forensics is done (W-S8)' {
        $Cfg.ForensicsDone = $false
        Remove-BadSoftware
        $W.Uninstalled | Should -BeNullOrEmpty
    }
    It 'uninstalls a program the README says to remove, even if it is not on the built-in list' {
        Add-FakeProgram 'Acme Toy Deluxe'
        $Cfg.RemoveSoftware = @('Acme Toy')
        Remove-BadSoftware
        $W.Uninstalled | Should -Contain 'Acme Toy Deluxe'
    }
    It 'a second run uninstalls nothing more (W-I1)' {
        Remove-BadSoftware; $W.Uninstalled.Clear()
        Remove-BadSoftware
        $W.Uninstalled | Should -BeNullOrEmpty
    }
    It 'protects a required program whose name contains a wildcard character (W-S5, W-R2)' {
        Add-FakeProgram 'Wireshark [Portable]'
        $Cfg.RequiredApps = @('Wireshark [Portable]')
        Test-Required 'Wireshark [Portable]' | Should -BeTrue
        $Cfg.RequiredApps = @('Tool*')
        Test-Required 'Toolbox Pro' | Should -BeFalse -Because 'a * in a required name is the character, not "anything"'
        $Cfg.RemoveSoftware = @('Game?')
        Test-RemoveListed 'Games Hub' | Should -BeFalse
        Test-RemoveListed 'Game? Deluxe' | Should -BeTrue
    }
    It 'does not treat ordinary business software as prohibited (<Name>)' -ForEach @(
        @{ Name = 'Hydraulic Calculator Pro' }, @{ Name = 'Steamship Billing Suite' }, @{ Name = 'Concatenate Studio' }, @{ Name = 'Burpee Tracker' },
        @{ Name = 'HYDRAULIC PRESS' }, @{ Name = 'Puppeteer' }) {
        Get-ProgramVerdict $Name | Should -Not -Be 'REMOVE'
    }
    It 'flags every well-known prohibited tool (<Name>)' -ForEach (@(
        'Wireshark', 'Npcap', 'Nmap', 'Zenmap', 'uTorrent', 'qBittorrent', 'Tor Browser', 'CCleaner', 'TeamViewer', 'AnyDesk', 'TightVNC', 'RealVNC', 'Steam', 'Epic Games Launcher',
        'Minecraft Launcher', 'Cheat Engine 7.5', 'Advanced IP Scanner', 'FileZilla Server', 'John the Ripper', 'Cain & Abel', 'Metasploit', 'Burp Suite',
        'HydraGTK', 'HYDRA', 'oclHashcat', 'MetasploitFramework', 'ScreenConnectClient', 'SteamCMD', 'CCleaner64', 'SolitaireCollection') | ForEach-Object { @{ Name = $_ } }) {
        Get-ProgramVerdict $Name | Should -Be 'REMOVE'
    }
    It 'keeps every well-known business program out of the removal list (<Name>)' -ForEach (@(
        'Google Chrome', 'Mozilla Firefox', 'Microsoft Edge', '7-Zip 24.05', 'Notepad++', 'Adobe Acrobat Reader', 'VLC media player', 'Zoom', 'Python 3.12.1', 'Visual Studio Code', 'LibreOffice 7.6',
        'Java 8 Update 401', 'VMware Tools', 'Microsoft Office 2021', 'Microsoft Visual C++ 2015-2022 Redistributable (x64)', 'QuickBooks', 'PuTTY release 0.80', 'Git', 'WinSCP', 'Thunderbird') | ForEach-Object { @{ Name = $_ } }) {
        Get-ProgramVerdict $Name | Should -Not -Be 'REMOVE'
    }
}

Describe 'Uninstall command (W-R2)' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src))
        Initialize-Toolkit; Set-TestRoots $TestDrive
        $script:Cfg = @{ RequiredApps = @(); RemoveSoftware = @() }
        $script:Started = [Collections.Generic.List[string]]::new()
        function Get-Installed { @() }
        function Get-Process { @() }
        function Start-Process { [CmdletBinding()] param($FilePath, $ArgumentList, [switch]$PassThru, [switch]$Wait) $script:Started.Add("$FilePath $ArgumentList"); [pscustomobject]@{ HasExited = $true } }
        function Start-Sleep { }
    }
    It 'adds the silent switch its installer family takes: <Case>' -ForEach @(
        @{ Case = 'NSIS, quoted path with spaces'; Cmd = '"C:\Program Files\FileZilla Server\uninstall.exe"'; Want = '/S' }
        @{ Case = 'NSIS, unquoted path with spaces (WinRAR style)'; Cmd = 'C:\Program Files\WinRAR\uninstall.exe'; Want = '"C:\Program Files\WinRAR\uninstall.exe" /S' }
        @{ Case = 'Inno Setup'; Cmd = '"C:\Program Files (x86)\Foo Bar\unins000.exe"'; Want = '/VERYSILENT' }
        @{ Case = 'MSI product code'; Cmd = 'MsiExec.exe /I{12345678-90AB-CDEF-1234-567890ABCDEF}'; Want = '/X{12345678-90AB-CDEF-1234-567890ABCDEF} /qn /norestart' }
        @{ Case = 'MSI with the lower-case switch'; Cmd = 'msiexec.exe /i {12345678-90AB-CDEF-1234-567890ABCDEF}'; Want = '/X {12345678-90AB-CDEF-1234-567890ABCDEF}' }) {
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = $Cmd; QuietUninstallString = $null })
        ($script:Started -join ' | ') | Should -BeLike "*$Want*"
    }
    It 'runs a program whose uninstall path holds unicode, brackets and an ampersand' {
        $dir = "C:\Program Files\F$([char]0x00F6)n [x64] & Co"
        Uninstall-App ([pscustomobject]@{ DisplayName = 'T'; UninstallString = "`"$dir\uninstall.exe`""; QuietUninstallString = $null })
        ($script:Started -join ' | ') | Should -Match ([regex]::Escape("$dir\uninstall.exe"))
    }
}

