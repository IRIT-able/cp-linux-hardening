# Check of Full-Audit.ps1's step 4 (against a clean copy): a program, library or driver in the Windows folder signed by someone who
# is neither Microsoft nor a hardware or guest-tools vendor, an unsigned one the FILES section does not flag, and a service whose
# program or service DLL in the Windows folder is not Microsoft's are findings; Windows' own files and the vendors' are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep04CleanCopy.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-CleanCopyFindings', 'Get-WindowsServiceOdd', 'Test-KnownSigner', 'ExePath' -Variable 'KnownGoodPathRx', 'KnownSignerRx')))
$now = Get-Date
$files = foreach ($x in @('C:\Windows\System32\examplesync.dll', 'Valid|ExampleCo Ltd'), @('C:\Windows\System32\kernel32.dll', 'Valid|Microsoft Windows'),
        @('C:\Windows\System32\drivers\viostor.sys', 'Valid|Red Hat, Inc.'), @('C:\Windows\System32\drivers\examplefilter.sys', 'NotSigned|'),
        @('C:\Windows\System32\planted.exe', 'NotSigned|'), @('C:\Windows\SysWOW64\example32.dll', 'HashMismatch|'), @('C:\Windows\System32\busy.dll', 'unreadable')) {
    [pscustomobject]@{ Path = $x[0]; Sig = $x[1]; Time = $now.AddDays(-3) } }
$f = @(Get-CleanCopyFindings $files $now | ForEach-Object Path)
Check (($f -join ',') -eq 'C:\Windows\System32\examplesync.dll,C:\Windows\System32\drivers\examplefilter.sys,C:\Windows\SysWOW64\example32.dll') "Windows folder findings: $($f -join ', ')"
function Sig($p) { switch -Regex ($p) { 'examplesvc\.exe$' { 'Valid|ExampleCo Ltd' } 'exhelper\.dll$' { 'NotSigned|' } 'vioscsi' { 'Valid|Red Hat, Inc.' } default { 'Valid|Microsoft Windows' } } }
$svcs = foreach ($x in @('ExampleSync', 'C:\Windows\System32\examplesvc.exe', ''), @('ExampleHelper', 'C:\Windows\system32\svchost.exe -k netsvcs -p', '%SystemRoot%\System32\exhelper.dll'),
        @('Dnscache', 'C:\Windows\system32\svchost.exe -k NetworkService -p', '%SystemRoot%\System32\dnsrslvr.dll'), @('VioScsi', 'C:\Windows\System32\vioscsi.exe', ''), @('Other', 'C:\ExampleCo\o.exe', '')) {
    [pscustomobject]@{ Name = $x[0]; PathName = $x[1]; Dll = $x[2] } }
$s = @(Get-WindowsServiceOdd $svcs)
Check (@($s -match '^Not from Microsoft: service ExampleSync runs the program C:\\Windows\\System32\\examplesvc\.exe .* signed by ExampleCo Ltd$').Count -eq 1) "the service signed by another publisher: $($s -join ' / ')"
Check (@($s -match '^Not from Microsoft: service ExampleHelper loads the service DLL C:\\Windows\\System32\\exhelper\.dll').Count -eq 1) "the unsigned service DLL: $($s -join ' / ')"
Check ($s.Count -eq 2) "not two service findings: $($s -join ' / ')"
Stop-AuditTest 'Full-Audit step 4: files and services in the Windows folder that are not Microsoft''s are findings; Windows and vendor files are not'
