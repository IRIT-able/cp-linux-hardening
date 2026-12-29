# Check of Full-Audit.ps1's step 12 (after the changes): failure lines of the toolkit's run log, penalty lines of a scoring report
# (gains are left out) and the flags of an earlier audit that are still flagged now are found.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep12After.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-RunLogFailures', 'Get-ScoringPenalties', 'Get-LeftoverFlags' -Variable 'RunFailRx')))
$f = @(Get-RunLogFailures @('[+] Firewall on', '[!] could not stop service ExampleSync: access denied', '[!] login alice left (the README lists it)', '[!] Step Users failed: timed out'))
Check ($f.Count -eq 2 -and $f[0] -eq 'could not stop service ExampleSync: access denied') "run log failures: $($f -join ' / ')"
$p = @(Get-ScoringPenalties '<html><body><p>Firewall protection has been enabled - 5 pts</p><p>Penalties</p><p>ExampleApp Sync service stopped - -10 pts</p></body></html>')
Check ($p.Count -eq 1 -and $p[0] -match 'ExampleApp Sync service stopped') "penalties: $($p -join ' / ')"
$l = @(Get-LeftoverFlags @('  !! Guest account enabled', '  !! P1 summary line', '  !! Old thing fixed') @('Guest account enabled', 'New thing'))
Check ($l.Count -eq 1 -and $l[0] -eq 'Guest account enabled') "leftovers: $($l -join ' / ')"
Stop-AuditTest 'Full-Audit step 12: run log failures, scoring penalties and leftovers of an earlier audit are found'
