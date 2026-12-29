# Check of Full-Audit.ps1's step 11 (each user): a user's own policies that take a safety net away (Task Manager, the registry
# editor or the command prompt blocked, attachments not scanned, the screen saver not locking, SmartScreen off) are findings, values
# that keep the net are not; SSH key lines in an authorized_keys file are found, comments and options-only lines are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep11Users.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-UserPolicyFindings', 'Get-SshKeyLines' -Variable 'UserPolicyChecks')))
$vals = @{ 'Software\Microsoft\Windows\CurrentVersion\Policies\System|DisableTaskMgr' = 1; 'Software\Policies\Microsoft\Windows\System|DisableCMD' = 2
    'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments|ScanWithAntiVirus' = 1; 'Software\Policies\Microsoft\Windows\Control Panel\Desktop|ScreenSaverIsSecure' = 0
    'Software\Microsoft\Windows\CurrentVersion\Policies\System|DisableRegistryTools' = 0; 'Software\Policies\Microsoft\Edge|SmartScreenEnabled' = 1 }
$f = @(Get-UserPolicyFindings { param($k, $n) $vals["$k|$n"] } 'EXAMPLE\alice')
Check ($f.Count -eq 4) "user policy findings: $($f -join ' / ')"
Check (@($f -match '^User policy for EXAMPLE\\alice: Task Manager is blocked').Count -eq 1) 'Task Manager blocked is not a finding'
Check (-not ($f -match 'registry editor|SmartScreen')) 'a value that keeps the safety net is a finding'
Check (-not @(Get-UserPolicyFindings { param($k, $n) $null } 'EXAMPLE\alice')) 'a user without policies gives a finding'
$keys = "# alice's key`nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExample alice@server1.example`nfrom=""10.0.0.1"" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExampleExample bob`n`n"
Check (@(Get-SshKeyLines $keys).Count -eq 2) "SSH key lines: $(@(Get-SshKeyLines $keys).Count)"
Stop-AuditTest 'Full-Audit step 11: user policies that take a safety net away and SSH keys are found'
