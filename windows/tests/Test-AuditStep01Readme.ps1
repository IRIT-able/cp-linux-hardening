# Check of Full-Audit.ps1's step 1 (the README twice): the README's sentences go to list A (must stay) and list B (numbers, names,
# rules), and a service that list A needs but that is switched off, or an automatic one that is not running, is a finding; a
# service the README wants off, and one that only shares a common word with the README, are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep01Readme.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-ReadmeSentences', 'Get-ReadmeLists', 'Test-ReadmeWants', 'Get-ReadmeServiceMisses' -Variable 'ReadmeKeepRx', 'ReadmeRuleRx', 'ReadmeOffRx')))
$readme = "ExampleCo Server README`nExampleCo sells garden tools.`n- The ExampleApp Sync service must keep running at all times. Passwords must be at least 12 characters.`n" +
    "The Print Spooler must be disabled. Users need Power to work late. The web server must not be stopped."
$s = @(Get-ReadmeSentences $readme)
$l = Get-ReadmeLists $s
Check ($l.Keep -contains 'The ExampleApp Sync service must keep running at all times.') "list A: $($l.Keep -join ' / ')"
Check ($l.Rules -contains 'Passwords must be at least 12 characters.') "list B: $($l.Rules -join ' / ')"
Check (-not ($l.Rules -match 'garden')) "list B holds a sentence without a number or rule: $($l.Rules -join ' / ')"
$svcs = foreach ($x in @('ExampleSync', 'ExampleApp Sync', 'Stopped', 'Auto'), @('Spooler', 'Print Spooler', 'Stopped', 'Disabled'), @('Power', 'Power', 'Stopped', 'Disabled'),
        @('W3SVC', 'World Wide Web Publishing Service', 'Stopped', 'Disabled'), @('ExampleIdx', 'ExampleApp Sync Indexer', 'Stopped', 'Manual')) {
    [pscustomobject]@{ Name = $x[0]; DisplayName = $x[1]; State = $x[2]; StartMode = $x[3] } }
$m = @(Get-ReadmeServiceMisses $svcs $l.Keep)
Check (@($m | Where-Object { $_.Name -eq 'ExampleSync' -and $_.Bad }).Count -eq 1) "the stopped ExampleApp Sync service is not a finding: $($m | Out-String)"
Check (-not ($m | Where-Object { $_.Name -in 'Spooler', 'Power', 'W3SVC' })) "a service the README wants off or only shares a word with it is named: $(($m | ForEach-Object Name) -join ', ')"
Check (-not ($m | Where-Object { $_.Name -eq 'ExampleIdx' })) 'a longer display name was matched by a part of it'
Check (Test-ReadmeWants 'The web server must not be stopped.') '"must not be stopped" is not read as wanted'
Check (-not (Test-ReadmeWants 'The Print Spooler must be disabled.')) '"must be disabled" is read as wanted'
Stop-AuditTest 'Full-Audit step 1: README sentences in list A and list B; a service list A needs that is off is a finding, one the README wants off is not'
