# Check of Full-Audit.ps1's hunting checklist frame: every one of the twelve steps has a section, every step prints its count line
# at the end ("step N: X looked at, Y findings", or "NOT RUN, why" when it did not run or did not start), the known-good line is
# printed, and the side-by-side runner gives back what a part returns, with runspaces and without.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStepCounts.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-StepCountLines', 'Open-SidePool', 'Start-Side', 'Receive-Side', 'Test-OutsidePath', 'ExePath', 'Test-KnownGood', 'Get-KnownGoodHits' -Variable 'SideFns', 'ScorerRx', 'KnownGoodServiceRx', 'KnownGoodTaskRx', 'KnownGoodRunRx', 'KnownGoodPathRx')))
$src = Get-Content -LiteralPath $Audit -Raw

# every step has a section of its own (Sec '...' N) or is switched to inside one (Step N)
foreach ($n in 1..12) { Check ($src -match "(?m)^\s*Sec\s+('[^']*|`"[^`"]*)STEP $n\b[^'`"]*['`"]\s+$n\s*$" -or $src -match "(?m)^\s*Step $n\s*$") "step $n has no section" }
Check ($src -match "(?m)^Sec 'FINDINGS BY STEP") 'no FINDINGS BY STEP section'
Check ($src -match 'Get-StepCountLines \$Steps \$FindList') 'the end does not print the count lines'
Check ($src -match 'of which on the known-good list') 'the end does not print the known-good line'

$Steps = @{}; foreach ($n in 1..12) { $Steps[$n] = [pscustomobject]@{ Looked = 0; Ran = $true; NotRun = ''; Notes = New-Object System.Collections.Generic.List[string]; Errors = 0 } }
$Steps[6].Looked = 14; $Steps[3].NotRun = 'no README found'; $Steps[12].Ran = $false; $Steps[7].Errors = 2; $Steps[6].Notes.Add('the required programs: no README')
$finds = @(foreach ($t in 'a', 'b', 'c', 'c') { [pscustomobject]@{ Step = 6; Text = $t; Subject = '' } })
$l = @(Get-StepCountLines $Steps $finds)
Check ($l.Count -eq 12) "not twelve count lines: $($l -join ' / ')"
Check ($l -contains 'step 6: 14 looked at, 3 findings (not run: the required programs: no README)') "step 6 line: $($l[5])"
Check ($l -contains 'step 3: NOT RUN, no README found') "step 3 line: $($l[2])"
Check ($l[11] -match '^step 12: NOT RUN, its section did not start') "step 12 line: $($l[11])"
Check ($l[6] -match '^step 7: 0 looked at, 0 findings \(2 error\(s\), see SECTIONS\)$') "step 7 line: $($l[6])"
Check ($l[0] -eq 'step 1: 0 looked at, 0 findings') "step 1 line: $($l[0])"

# known-good: a stock name with its program inside Windows counts; the same name started from ProgramData does not
$kg = @(Get-KnownGoodHits @([pscustomobject]@{ Text = 'x'; Subject = 'Spooler' }, [pscustomobject]@{ Text = 'y'; Subject = 'ExampleSync' }, [pscustomobject]@{ Text = 'C:\Bluefire\x'; Subject = '' }))
Check ($kg.Count -eq 2) "known-good hits: $($kg.Text -join ', ')"
Check (-not (Test-KnownGood 'SecurityHealth' 'C:\ProgramData\ExampleCo\x.exe')) 'a stock Run name that starts a program in ProgramData counts as known-good'
Check (Test-KnownGood 'SecurityHealth' '%windir%\system32\SecurityHealthSystray.exe') 'the stock SecurityHealth Run value is not known-good'

# side by side: the same answers with a runspace pool and one after the other
function Sig($p) { 'Valid|x' }; function SigStatus($p) { 'Valid' }; function Reg($a, $b) { }; function Get-OutsidePaths($c) { }
foreach ($mode in 'pool', 'sequential') {
    $script:SidePool = if ($mode -eq 'pool') { Open-SidePool } else { $null }
    if ($mode -eq 'pool') { Check $script:SidePool 'no runspace pool' }
    $Side = @{}
    Start-Side 'a' { param($x, $y) $x + $y; Test-OutsidePath 'C:\ProgramData\x.exe' } @(2, 3)
    Start-Side 'b' { 'b' }
    $ra = @(Receive-Side 'a'); $rb = @(Receive-Side 'b'); $rc = @(Receive-Side 'none')
    Check ($ra.Count -eq 2 -and $ra[0] -eq 5 -and $ra[1] -eq $true) "$mode : part a gave $($ra -join ',')"
    Check ($rb -join ',' -eq 'b') "$mode : part b gave $($rb -join ',')"
    Check ($rc.Count -eq 0) "$mode : an unknown part gave something"
    if ($script:SidePool) { $script:SidePool.Close() }
}
Stop-AuditTest 'Full-Audit steps: every step has a section and a count line, NOT RUN says why, the known-good line is printed, side-by-side parts return their output'
