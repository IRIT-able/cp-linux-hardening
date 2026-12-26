# Check RotateServicePasswords: the account's new password goes to every service and password-logon scheduled task that
# logs on as it (local, DOMAIN\name and name@domain forms), never to other accounts or built-in service accounts; a running
# service is started again; a change Windows refuses is reported. Also checks that both password loops use it.
# Runs off Windows too (stand-ins for the service and task commands; changes nothing).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RotateServicePassword.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'),
      [string]$Domain = (Join-Path (Split-Path $PSScriptRoot) 'CP-Domain.ps1'))
$fails = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Set-RunAsPassword' }, $true) | Select-Object -First 1
if (-not $f) { 'FAIL: no Set-RunAsPassword'; exit 1 }
. ([scriptblock]::Create($f.Extent.Text))

$script:Warned = @(); $script:Changed = @(); $script:TaskSet = @(); $script:Restarted = @()
function Warn($m) { $script:Warned += $m }
function Get-CimInstance {
    @([pscustomobject]@{ Name = 'svcone'; StartName = '.\alice'; State = 'Running' },
      [pscustomobject]@{ Name = 'svctwo'; StartName = 'EXAMPLE\alice'; State = 'Stopped' },
      [pscustomobject]@{ Name = 'svcthree'; StartName = 'alice@example.test'; State = 'Stopped' },
      [pscustomobject]@{ Name = 'svcother'; StartName = '.\bob'; State = 'Running' },
      [pscustomobject]@{ Name = 'svcbuiltin'; StartName = 'NT AUTHORITY\LocalService'; State = 'Running' },
      [pscustomobject]@{ Name = 'svcsystem'; StartName = 'LocalSystem'; State = 'Running' },
      [pscustomobject]@{ Name = 'svcrefused'; StartName = '.\carol'; State = 'Running' })
}
function Invoke-CimMethod { param($InputObject, $MethodName, $Arguments, $ErrorAction)
    $script:Changed += "$($InputObject.Name)=$($Arguments.StartPassword)|$($Arguments.StartName)"
    [pscustomobject]@{ ReturnValue = $(if ($InputObject.Name -eq 'svcrefused') { 22 } else { 0 }) } }
function Restart-Service { param($Name, [switch]$Force, $ErrorAction) $script:Restarted += $Name }
function Get-Service { param($Name, $ErrorAction) [pscustomobject]@{ Status = 'Running' } }
function Get-ScheduledTask {
    @([pscustomobject]@{ TaskName = 'tone'; TaskPath = '\'; Principal = [pscustomobject]@{ UserId = 'alice'; LogonType = 'Password' } },
      [pscustomobject]@{ TaskName = 'ttwo'; TaskPath = '\Example\'; Principal = [pscustomobject]@{ UserId = 'EXAMPLE\alice'; LogonType = 'Interactive' } },
      [pscustomobject]@{ TaskName = 'tother'; TaskPath = '\'; Principal = [pscustomobject]@{ UserId = 'bob'; LogonType = 'Password' } })
}
function Set-ScheduledTask {   # no named parameters here: the stand-in only records how it was called
    $h = @{}; for ($i = 0; $i -lt $args.Count - 1; $i += 2) { $h["$($args[$i])".TrimStart('-').TrimEnd(':')] = $args[$i + 1] }
    $script:TaskSet += "$($h.TaskPath)$($h.TaskName)=$($h.User)|$($h.Password)" }

# On a member server EXAMPLE\alice is another account than the local alice: only the local one's service changes.
$envs = $env:USERDOMAIN, $env:USERDNSDOMAIN, $env:COMPUTERNAME
$env:COMPUTERNAME = 'HOST1'; $env:USERDOMAIN = 'EXAMPLE'; $env:USERDNSDOMAIN = 'example.test'
$IsDC = $false; $done = @(Set-RunAsPassword 'alice' 'NewPass#1')
if ('service svcone' -notin $done -or 'service svctwo' -in $done -or 'service svcthree' -in $done) { $fails += "member server: the domain's alice was taken for the local one ($($done -join ', '))" }
$script:Changed = @(); $script:TaskSet = @(); $script:Restarted = @(); $script:Warned = @()

$IsDC = $true
$done = @(Set-RunAsPassword 'alice' 'NewPass#1')
foreach ($s in 'svcone', 'svctwo', 'svcthree') { if ("service $s" -notin $done) { $fails += "service $s logs on as alice but did not get the new password" } }
if ('svcone=NewPass#1|.\alice' -notin $script:Changed) { $fails += 'the service got the password without its own logon name' }
foreach ($s in 'svcother', 'svcbuiltin', 'svcsystem') { if (@($script:Changed | Where-Object { $_ -like "$s=*" })) { $fails += "service $s does not log on as alice but was changed" } }
if (($script:Restarted -join ',') -ne 'svcone') { $fails += "only the running service of alice should start again (got: $($script:Restarted -join ', '))" }
if ('\tone=alice|NewPass#1' -notin $script:TaskSet) { $fails += 'the password-logon task of alice did not get the new password' }
if (@($script:TaskSet | Where-Object { $_ -like '*ttwo*' -or $_ -like '*tother*' })) { $fails += 'a task that holds no password, or of another account, was changed' }
if ($script:Warned) { $fails += "warned without cause: $($script:Warned -join ' / ')" }

$script:Warned = @()
$done = @(Set-RunAsPassword 'carol' 'NewPass#1')
if ($done) { $fails += 'a change Windows refused is reported as done' }
if (-not @($script:Warned | Where-Object { $_ -like '*svcrefused*' })) { $fails += 'a change Windows refused is not reported' }

$env:USERDOMAIN, $env:USERDNSDOMAIN, $env:COMPUTERNAME = $envs

# both password loops honour RotateServicePasswords and hand the password on
foreach ($file in $Toolkit, $Domain) {
    $text = Get-Content -LiteralPath $file -Raw
    if ($text -notmatch 'RotateServicePasswords' -or $text -notmatch 'Set-RunAsPassword \$n') { $fails += "$(Split-Path $file -Leaf) does not give a rotated account's password to its services and tasks" }
}

# the key is known to the config loader (no "unknown setting" warning) and listed in the example config
$tk = Get-Content -LiteralPath $Toolkit -Raw
if ($tk -notmatch 'RotateServicePasswords = @\(\);') { $fails += 'the config loader does not know RotateServicePasswords (it warns "unknown setting")' }
$ex = Join-Path (Split-Path $Toolkit) 'cp-config.example.psd1'
if ((Test-Path -LiteralPath $ex) -and (Get-Content -LiteralPath $ex -Raw) -notmatch 'RotateServicePasswords') { $fails += 'cp-config.example.psd1 does not list RotateServicePasswords' }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'PASS: Set-RunAsPassword gives the new password to the services and tasks of that account only'
