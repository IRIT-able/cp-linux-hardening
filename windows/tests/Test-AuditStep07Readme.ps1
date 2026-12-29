# Check of Full-Audit.ps1's step 7 (against the README and the manual): the password and lockout policy is held against the numbers
# the README asks for, and a setting of a program whose name the README talks about in a sentence with numbers but whose value is
# none of them is a finding; values that match the README, and README sentences about other things, are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep07Readme.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-ReadmePolicyMisses', 'Get-ReadmeNumberMisses', 'Get-KeyWords', 'Get-KeyLeaf', 'Get-ReadmeSentences' -Variable 'ReadmePolicyRules', 'KeyWordSkipRx')))
$rs = @(Get-ReadmeSentences "ExampleCo README`nPasswords must be at least 14 characters long. Accounts lock after 5 failed attempts. The last 24 passwords are remembered. ExampleApp must allow at most 20 connections. Alice has worked here for 12 years.")
$m = @(Get-ReadmePolicyMisses @{ MinimumPasswordLength = '10'; LockoutBadCount = '0'; PasswordHistorySize = '24'; MaximumPasswordAge = '42' } $rs)
Check (($m.Key | Sort-Object) -join ',' -eq 'LockoutBadCount,MinimumPasswordLength') "policy misses: $($m.Text -join ' / ')"
Check (-not @(Get-ReadmePolicyMisses @{ MinimumPasswordLength = '14'; LockoutBadCount = '5'; PasswordHistorySize = '24' } $rs)) 'a policy that matches the README gives a finding'
$set = @([pscustomobject]@{ Key = 'server.maxConnections'; Value = '500'; File = 'C:\ExampleApp\app.ini' }, [pscustomobject]@{ Key = 'server.port'; Value = '8080'; File = 'C:\ExampleApp\app.ini' },
    [pscustomobject]@{ Key = 'limits.connections'; Value = '20'; File = 'C:\ExampleApp\b.ini' })
$n = @(Get-ReadmeNumberMisses $set $rs)
Check ($n.Count -eq 1 -and $n[0].Key -eq 'server.maxConnections') "number misses: $(($n | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')"
Stop-AuditTest 'Full-Audit step 7: the policy and program settings are held against the numbers the README asks for'
