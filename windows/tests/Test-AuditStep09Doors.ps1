# Check of Full-Audit.ps1's step 9 (open doors): an inbound allow rule in the firewall's policy store is a finding unless the README
# names its port or name; a port opened by a Windows program or by System that Windows does not open by itself, and that the README
# does not name, is a finding. Stock ports, dynamic RPC ports, loopback listeners and ports of installed roles are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep09Doors.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'ConvertFrom-FwRule', 'Get-PolicyFwFindings', 'Get-ListenerFindings' -Variable 'StockPorts', 'DcPorts')))
$readme = 'ExampleCo README. The ExampleApp web site on port 8443 must stay up.'
$rules = @((ConvertFrom-FwRule '{A1}' 'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=4444|Name=ExampleApp Helper|'),
    (ConvertFrom-FwRule '{A2}' 'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8443|Name=ExampleApp|'),
    (ConvertFrom-FwRule '{A3}' 'v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=23|Name=Telnet|'),
    (ConvertFrom-FwRule '{A4}' 'v2.30|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=5555|Name=Old|'),
    (ConvertFrom-FwRule '{A5}' 'v2.30|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|RPort=443|Name=Updates|'))
Check ($rules[0].LPort -eq '4444' -and $rules[0].Name -eq 'ExampleApp Helper') "rule text read as: $($rules[0] | Out-String)"
$f = @(Get-PolicyFwFindings $rules $readme)
Check ($f.Count -eq 1 -and $f[0] -match 'ExampleApp Helper .*port 4444') "policy rule findings: $($f -join ' / ')"
$l = @(foreach ($x in @(445, '0.0.0.0', 4, 'System', ''), @(3389, '0.0.0.0', 900, 'svchost', 'C:\Windows\System32\svchost.exe'), @(49668, '0.0.0.0', 700, 'lsass', 'C:\Windows\System32\lsass.exe'),
        @(8080, '0.0.0.0', 4, 'System', ''), @(31337, '0.0.0.0', 950, 'svchost', 'C:\Windows\System32\svchost.exe'), @(8443, '0.0.0.0', 4, 'System', ''), @(5000, '127.0.0.1', 4, 'System', ''),
        @(9000, '0.0.0.0', 1200, 'exampleapp', 'C:\ExampleApp\app.exe'), @(80, '0.0.0.0', 4, 'System', ''), @(389, '0.0.0.0', 700, 'lsass', 'C:\Windows\System32\lsass.exe')) {
    [pscustomobject]@{ Port = $x[0]; Address = $x[1]; Pid = $x[2]; Process = $x[3]; Path = $x[4]; Service = '' } })
$p = @(Get-ListenerFindings $l $readme @('W3SVC', 'LanmanServer') $false)
Check ((@($p | ForEach-Object { ($_ -split ' ')[1] }) -join ',') -eq '8080,31337,389') "listener findings (member): $($p -join ' / ')"
$d = @(Get-ListenerFindings $l $readme @('W3SVC') $true)
Check (-not ($d -match '^Port 389 ')) 'a DC port is a finding on a domain controller'
Stop-AuditTest 'Full-Audit step 9: policy-store allow rules and ports Windows does not open by itself are findings unless the README names them'
