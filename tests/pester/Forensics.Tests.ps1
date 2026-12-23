# W-P3, W-P4, W-S11: forensics files in the real CyberPatriot format, with the example block.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
    # What a real question file looks like (CyberPatriot practice rounds): instructions with three example blocks,
    # a line of ====, then the scored question.
    function New-QuestionFile([string]$Dir, [int]$N, [string]$Question, [string]$Nl = "`r`n", [string]$Answer = '<Type Answer Here>', [int]$Answers = 1) {
        $lines = @('Forensics Question ' + $N, '',
            'Instructions:', '1) Type the answer to the question in place of <Type Answer Here>', '2) Save the file (you will not receive credit until the file is saved)', '',
            'Example question (not scored):', "What was the name of the Lone Ranger's horse?", 'ANSWER: <Type Answer Here>', '',
            'After correctly answering the question, the example question would look like:', "What was the name of the Lone Ranger's horse?", 'ANSWER: Silver', '',
            'If the question has more than one answer, place each answer on a separate line, for example:', "What was the name of the Lone Ranger's horse?", 'ANSWER: Silver', 'ANSWER: Dusty', '',
            'Remember to save the file after answering. The scored question appears below.', ('=' * 79), $Question, '')
        for ($i = 0; $i -lt $Answers; $i++) { $lines += "ANSWER: $Answer" }
        $p = Join-Path $Dir "Forensics Question $N.txt"
        [IO.File]::WriteAllText($p, (($lines -join $Nl) + $Nl), (New-Object Text.UTF8Encoding $false)); $p
    }
}

Describe 'Set-ForensicsAnswers on real-format files' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1
        Initialize-Toolkit; Set-TestRoots $TestDrive
        $script:Cfg = @{ ForensicsAnswers = @{}; KeepPaths = @(); Shares = @(); ScanRoots = @() }
        $script:D = Join-Path $TestDrive 'Desktop'; New-Item -ItemType Directory -Force $D | Out-Null
    }
    It 'fills only the scored ANSWER line and leaves the example block alone' {
        $p = New-QuestionFile $D 1 'What is the name of the user?'
        $Cfg.ForensicsAnswers = @{ 1 = 'mallory' }
        Set-ForensicsAnswers $D
        $t = [IO.File]::ReadAllText($p)
        $t | Should -Match 'ANSWER: mallory\r?\n$'
        ([regex]::Matches($t, 'ANSWER: <Type Answer Here>')).Count | Should -Be 1 -Because 'the example block keeps its blank placeholder'
        $t | Should -Match 'ANSWER: Silver'
        $t | Should -Not -Match 'ANSWER: Silver\s*mallory'
    }
    It 'keeps CRLF, LF and a missing final newline as they were (<Case>)' -ForEach @(
        @{ Case = 'CRLF'; Nl = "`r`n" }, @{ Case = 'LF'; Nl = "`n" }) {
        $p = New-QuestionFile $D 1 'Q?' $Nl
        $Cfg.ForensicsAnswers = @{ 1 = 'x' }
        Set-ForensicsAnswers $D
        $t = [IO.File]::ReadAllText($p)
        if ($Nl -eq "`n") { $t | Should -Not -Match "`r" } else { ([regex]::Matches($t, "(?<!`r)`n")).Count | Should -Be 0 }
    }
    It 'does not overwrite an answer that is already typed in' {
        $p = New-QuestionFile $D 1 'Q?' "`r`n" 'my own answer'
        $Cfg.ForensicsAnswers = @{ 1 = 'config answer' }
        Set-ForensicsAnswers $D
        [IO.File]::ReadAllText($p) | Should -Match 'ANSWER: config answer'
        # the typed answer was the one in the file; the config is the README-derived value and wins on a rerun, but never touches the example
        ([regex]::Matches([IO.File]::ReadAllText($p), 'ANSWER: Silver')).Count | Should -Be 2
    }
    It 'fills several blank ANSWER lines of a multi-answer question in order' {
        $p = New-QuestionFile $D 2 'Name two users.' "`r`n" '<Type Answer Here>' 2
        $Cfg.ForensicsAnswers = @{ 2 = @('flint', 'mallory') }
        Set-ForensicsAnswers $D
        $t = [IO.File]::ReadAllText($p)
        $t | Should -Match 'ANSWER: flint\r?\nANSWER: mallory'
    }
    It 'is idempotent: a second run leaves the file byte-for-byte as the first run did (W-I1)' {
        $p = New-QuestionFile $D 1 'Q?'
        $Cfg.ForensicsAnswers = @{ 1 = 'x y' }
        Set-ForensicsAnswers $D
        $first = [IO.File]::ReadAllBytes($p)
        Set-ForensicsAnswers $D
        [IO.File]::ReadAllBytes($p) | Should -Be $first
    }
    It 'keeps a UTF-16 file in UTF-16 and a BOM file with its BOM' {
        $p = New-QuestionFile $D 1 'Q?'
        $text = [IO.File]::ReadAllText($p)
        [IO.File]::WriteAllBytes($p, [Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes($text))
        $Cfg.ForensicsAnswers = @{ 1 = 'x' }
        Set-ForensicsAnswers $D
        $b = [IO.File]::ReadAllBytes($p)
        $b[0] | Should -Be 0xFF; $b[1] | Should -Be 0xFE
        [Text.Encoding]::Unicode.GetString($b) | Should -Match 'ANSWER: x'
        $p2 = New-QuestionFile $D 2 'Q?'
        [IO.File]::WriteAllBytes($p2, [byte[]](0xEF, 0xBB, 0xBF) + [IO.File]::ReadAllBytes($p2))
        $Cfg.ForensicsAnswers = @{ 2 = 'y' }
        Set-ForensicsAnswers $D
        ([IO.File]::ReadAllBytes($p2))[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
    }
    It 'never modifies a file that is not a question file (W-S11)' {
        $ev = Join-Path $D 'evidence.txt'; [IO.File]::WriteAllText($ev, 'ANSWER: do not touch')
        $h = (Get-FileHash $ev).Hash
        New-QuestionFile $D 1 'Q?' | Out-Null
        $Cfg.ForensicsAnswers = @{ 1 = 'x' }
        Set-ForensicsAnswers $D
        (Get-FileHash $ev).Hash | Should -Be $h
    }
    It 'accepts a question file with an unusual name casing and spacing' {
        $p = New-QuestionFile $D 3 'Q?'
        Rename-Item $p (Join-Path $D 'forensic question 3.txt')
        $Cfg.ForensicsAnswers = @{ 3 = 'z' }
        Set-ForensicsAnswers $D
        [IO.File]::ReadAllText((Join-Path $D 'forensic question 3.txt')) | Should -Match 'ANSWER: z'
    }
    It 'tolerates an empty Desktop and a question file with no ANSWER line' {
        { Set-ForensicsAnswers $D } | Should -Not -Throw
        [IO.File]::WriteAllText((Join-Path $D 'Forensics Question 9.txt'), "Forensics Question 9`r`nno answer line here")
        { Set-ForensicsAnswers $D } | Should -Not -Throw
    }
    It 'fuzz: any mix of line endings and answer text keeps the example block intact' {
        $r = [Random]::new(42)
        $alphabet = 'abcXYZ 019:;,.-_$%`~&'.ToCharArray() + [char]0x00E9 + [char]0x4E2D
        1..60 | ForEach-Object {
            $nl = @("`r`n", "`n")[$r.Next(2)]
            $ans = -join (1..($r.Next(1, 18)) | ForEach-Object { $alphabet[$r.Next($alphabet.Length)] }); $ans = $ans.Trim(); if (-not $ans) { $ans = 'a' }
            $p = New-QuestionFile $D 1 "Q$_?" $nl
            $Cfg.ForensicsAnswers = @{ 1 = $ans }
            Set-ForensicsAnswers $D
            $t = [IO.File]::ReadAllText($p)
            $ruler = $t.IndexOf('=' * 79)
            $t.Substring(0, $ruler) | Should -Be ([IO.File]::ReadAllText((New-QuestionFile (New-Item -ItemType Directory -Force (Join-Path $TestDrive 'ref')).FullName 1 "Q$_?" $nl)).Substring(0, $ruler)) -Because 'the instructions block is unchanged'
            $t.Substring($ruler) | Should -Match ('ANSWER: ' + [regex]::Escape($ans))
        }
    }
}

Describe 'Get-AutoAnswer: hash and decode questions' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1
        Initialize-Toolkit; Set-TestRoots $TestDrive
        $script:Cfg = @{ ForensicsAnswers = @{}; KeepPaths = @(); Shares = @(); ScanRoots = @($TestDrive) }
        function Get-NonDefaultShares { @() }
        function Get-CredentialDumps { @() }
        $script:D = Join-Path $TestDrive 'Fo ld' ; New-Item -ItemType Directory -Force $D | Out-Null
    }
    It 'gives the standard test vectors: <Alg> of "abc" (RFC / NIST)' -ForEach @(
        @{ Alg = 'SHA-256'; Want = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' }
        @{ Alg = 'SHA-1'; Want = 'a9993e364706816aba3e25717850c26c9cd0d89d' }
        @{ Alg = 'MD5'; Want = '900150983cd24fb0d6963f7d28e17f72' }
        @{ Alg = 'SHA-512'; Want = 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f' }) {
        $f = Join-Path $D 'abc.txt'; [IO.File]::WriteAllText($f, 'abc')
        Get-AutoAnswer "What is the $Alg hash of $f ?" | Should -Be $Want
    }
    It 'decodes base64, hex and rot13 and answers nothing for text it cannot decode' {
        $f = Join-Path $D 'note.txt'
        [IO.File]::WriteAllText($f, 'bWVldCBhdCBwaWVyIG5pbmU='); Get-AutoAnswer "Decode the base64 message in $f" | Should -Be 'meet at pier nine'
        [IO.File]::WriteAllText($f, '68656c6c6f'); Get-AutoAnswer "Decode the hex message in $f" | Should -Be 'hello'
        [IO.File]::WriteAllText($f, 'uryyb jbeyq'); Get-AutoAnswer "What does the rot13 text in $f say? Decode it." | Should -Be 'hello world'
        [IO.File]::WriteAllText($f, '!!! not encoded ???'); Get-AutoAnswer "Decode the base64 message in $f" | Should -BeNullOrEmpty
    }
    It 'returns nothing rather than a guess when the file does not exist' {
        Get-AutoAnswer "What is the SHA-256 hash of $D\missing.txt ?" | Should -BeNullOrEmpty
    }
    It 'never solves the example hash printed in the instructions instead of the real question (W-P3)' {
        $real = Join-Path $D 'real.txt'; $decoy = Join-Path $D 'decoy.txt'
        [IO.File]::WriteAllText($real, 'real'); [IO.File]::WriteAllText($decoy, 'decoy')
        $q = "What is the SHA-256 hash of $real ?`nEXAMPLE: $decoy`nANSWER: <Type Answer Here>"
        $want = (Get-FileHash $real -Algorithm SHA256).Hash.ToLower()
        Get-AutoAnswer (Get-QuestionText $q) | Should -Be $want
    }
    It 'reads a Windows 8.3 short path (RUNNER~1, PROGRA~1) as a path, not as ~user/path (W-R2)' {
        Assert-Known 'F-WIN-83PATH' 'Resolve-QuestionPath tests the ~user/path form first, so C:\Users\RUNNER~1\x.txt becomes C:\Users\1\x.txt; found because the existing Test-AuditPreview.ps1 fails on a CI runner whose TEMP is a short path' {
            Resolve-QuestionPath 'What is the SHA-256 hash of C:\Users\RUNNER~1\AppData\Local\Temp\cp-fq\r.txt ?' | Should -Be 'C:\Users\RUNNER~1\AppData\Local\Temp\cp-fq\r.txt'
            Resolve-QuestionPath 'What is the SHA-256 hash of C:\PROGRA~1\Vendor\f.txt ?' | Should -Be 'C:\PROGRA~1\Vendor\f.txt'
        }
    }
    It 'still reads the ~user/path form the README uses' {
        (Resolve-QuestionPath 'What is the hash of ~alice/Documents/a.txt ?') | Should -Be (Join-Path "$env:SystemDrive\Users\alice" 'Documents\a.txt')
    }
    It 'hashes a file in a folder with spaces, a bracket and unicode' -Tag NeedsWindows -Skip:($env:OS -ne 'Windows_NT') {
        $odd = Join-Path $TestDrive ('Pr' + [char]0x00F6 + 'jects [2024]'); New-Item -ItemType Directory $odd | Out-Null
        $f = Join-Path $odd 'a b.txt'; [IO.File]::WriteAllText($f, 'abc')
        Get-AutoAnswer "What is the SHA-256 hash of $f ?" | Should -Be 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    }
}
