# W-S6, W-S8, W-S9, W-H17, W-R2, W-R3: file removal never touches kept paths, the scoring engine or evidence.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
}

Describe 'Prohibited files' -Tag NeedsWindows -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1
        Initialize-Toolkit; New-FakeHost
        # not under %TEMP%: the toolkit never touches anything under \AppData\ and TestDrive lives there
        $script:Root = Join-Path $env:SystemDrive ('cp-pester-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        Set-TestRoots $script:Root; New-Item -ItemType Directory -Force $script:Root | Out-Null
        $script:Cfg = @{ Admins = @('alice'); Users = @(); ForensicsDone = $true; KeepPaths = @(); Shares = @(); RemoveFiles = @(); ScanRoots = @(); RequiredApps = @() }
        $script:Quarantined = [Collections.Generic.List[string]]::new()
        function Move-ToQuarantine($Path) { $script:Quarantined.Add($Path); Remove-Item -LiteralPath $Path -Force }
        $script:Scan = Join-Path $script:Root 'scan'
        New-Item -ItemType Directory -Force $script:Scan | Out-Null
        function New-Probe([string]$Rel, [string]$Text = 'x') {
            $p = Join-Path $script:Scan $Rel
            New-Item -ItemType Directory -Force (Split-Path $p) | Out-Null
            [IO.File]::WriteAllText($p, $Text); $p
        }
    }
    AfterEach { if ($script:Root -and $script:Root -like "$env:SystemDrive\cp-pester-*") { Remove-Item -LiteralPath $script:Root -Recurse -Force } }
    It 'deletes a media file outside every kept path' {
        $f = New-Probe 'Users\bob\Music\song.mp3'
        Find-BadFiles @($Scan)
        Test-Path -LiteralPath $f | Should -BeFalse
    }
    It 'keeps a media file under KeepPaths (W-S9)' {
        $f = New-Probe 'Biz\recordings\intake-call.mp3'
        $Cfg.KeepPaths = @((Join-Path $Scan 'Biz'))
        Find-BadFiles @($Scan)
        Test-Path -LiteralPath $f | Should -BeTrue
    }
    It 'keeps a media file under a README share (W-S9)' {
        $f = New-Probe 'Shares\Handbook\welcome.mp4'
        $Cfg.Shares = @(@{ Name = 'Handbook'; Path = (Join-Path $Scan 'Shares\Handbook') })
        Find-BadFiles @($Scan)
        Test-Path -LiteralPath $f | Should -BeTrue
    }
    It 'never touches the scoring engine folder, whatever it holds (W-S6)' {
        $a = New-Probe 'CyberPatriot\Scoring\report.mp3'
        $b = New-Probe 'CyberPatriot\ccs-client.exe'
        $c = New-Probe 'Program Files\CCSClient\ScoringReport.mp4'
        $d = New-Probe 'Bluefire\engine.zip'
        Find-BadFiles @($Scan)
        foreach ($p in $a, $b, $c, $d) { Test-Path -LiteralPath $p | Should -BeTrue -Because $p }
    }
    It 'does not touch files in the quarantine folder' {
        $f = New-Probe 'cp-quarantine\old.mp3'
        Find-BadFiles @($Scan)
        Test-Path -LiteralPath $f | Should -BeTrue
    }
    It 'deletes nothing until forensics is done (W-S8)' {
        $Cfg.ForensicsDone = $false
        $f = New-Probe 'Users\bob\Music\song.mp3'
        Find-BadFiles @($Scan)
        Test-Path -LiteralPath $f | Should -BeTrue
    }
    It 'handles file names with spaces, brackets, unicode and dollar signs (W-R2)' {
        $names = @('my song [live].mp3', ('caf' + [char]0x00E9 + ' music.mp3'), 'a$b`c.mp3', "it's here.mp3", 'trail dot..mp3', 'a&b (1).mp3')
        $files = foreach ($n in $names) { New-Probe "Users\bob\$n" }
        { Find-BadFiles @($Scan) } | Should -Not -Throw
        foreach ($f in $files) { Test-Path -LiteralPath $f | Should -BeFalse -Because $f }
    }
    It 'keeps a non-media business document, however it is named' {
        $keep = New-Probe 'Biz\contract.docx'; $keep2 = New-Probe 'Biz\Q3 report.xlsx'; $keep3 = New-Probe 'Biz\notes.txt'
        Find-BadFiles @($Scan)
        foreach ($f in $keep, $keep2, $keep3) { Test-Path -LiteralPath $f | Should -BeTrue }
    }
    It 'a business document whose name merely contains a tool name is not deleted' {
        Assert-Known 'F-WIN-FILEFP' 'ToolFilePattern is unanchored (john, crack, burp, ...), so Johnson-invoices.zip is deleted, not quarantined' {
            $f = New-Probe 'Biz\Johnson-Controls-invoices.zip'
            Find-BadFiles @($Scan)
            Test-Path -LiteralPath $f | Should -BeTrue
        }
    }
    It 'a second run finds nothing more to delete (W-I1)' {
        New-Probe 'Users\bob\Music\song.mp3' | Out-Null
        Find-BadFiles @($Scan); $Out.Clear()
        Find-BadFiles @($Scan)
        ($Out | Where-Object { $_ -match 'Deleted' }) | Should -BeNullOrEmpty
    }
    It 'keeps a RemoveFiles entry that is under a kept path' {
        $f = New-Probe 'Biz\keepme.dat'
        $Cfg.KeepPaths = @((Join-Path $Scan 'Biz')); $Cfg.RemoveFiles = @($f)
        Find-BadFiles @($Scan)
        Test-Path -LiteralPath $f | Should -BeTrue
    }
    It 'Test-KeptPath is case-insensitive and ignores a trailing slash' {
        $Cfg.KeepPaths = @('D:\Projects\')
        Test-KeptPath 'd:\projects\a\b.mp3' | Should -BeTrue
        Test-KeptPath 'D:\ProjectsOld\b.mp3' | Should -BeFalse -Because 'a sibling folder with the same prefix is not under the kept path'
    }
}
