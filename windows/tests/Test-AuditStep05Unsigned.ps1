# Check of Full-Audit.ps1's step 5 (no valid signature): a service program outside the Windows folder that is not validly signed,
# and one started from a folder in ProgramData, are findings; a library a running program loaded from outside Windows and Program
# Files without a valid signature is a finding. Signed programs, guest tools and the scoring software are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep05Unsigned.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-ModuleFindings', 'ExePath', 'SigText', 'Test-OutsidePath', 'Get-OutsidePaths' -Variable 'KnownGoodPathRx', 'ScorerRx', 'SusSvcRx')))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
$loop = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] -and "$($args[0].Condition)" -eq '$svcs' -and "$($args[0].Body)" -like '*ExePath*' }, $true) | Select-Object -First 1
Check $loop 'the services loop is not in Full-Audit.ps1'
function Sig($p) { if ($p -match 'unsigned|qemu') { 'NotSigned|' } elseif ($p -match 'gone') { 'missing' } else { 'Valid|ExampleCo Ltd' } }
function SigStatus($p) { 'Valid' }
function Test-Path { $true }
$svcs = foreach ($x in @('ExampleSvc', 'C:\ExampleCo\unsigned.exe'), @('ExampleSync', '"C:\ProgramData\ExampleCo\sync.exe" -s'), @('ExampleApp', '"C:\Program Files\ExampleApp\app.exe"'),
        @('QEMU-GA', '"C:\Program Files\Qemu-ga\qemu-ga.exe" -d'), @('CCSClient', 'C:\CyberPatriot\unsigned.exe'), @('Gone', 'C:\ExampleCo\gone.exe'), @('Old', 'C:\ProgramData\unsigned.exe')) {
    [pscustomobject]@{ Name = $x[0]; PathName = $x[1]; State = 'Running'; StartMode = 'Auto' } }
if ($loop) { & { $ErrorActionPreference = 'SilentlyContinue'; trap { continue }; . ([scriptblock]::Create($loop.Extent.Text)) } }
$all = $script:flags -join ' / '
Check (@($script:flags -match '^Service ExampleSvc program not validly signed: C:\\ExampleCo\\unsigned\.exe').Count -eq 1) "the unsigned service is not a finding: $all"
Check (@($script:flags -match '^Service ExampleSync starts from ProgramData').Count -eq 1) "the service started from ProgramData is not a finding: $all"
Check (@($script:flags -match '^Suspicious service Old').Count -eq 1 -and -not ($script:flags -match '^Service Old ')) "the old rule's service is flagged twice or not at all: $all"
Check (-not ($script:flags -match 'ExampleApp|QEMU|CCSClient|Gone')) "a signed, guest-tools, scoring or missing program is flagged: $all"
$mods = @([pscustomobject]@{ Path = 'C:\ProgramData\ExampleCo\hook.dll'; Process = 'lsass (612)'; Sig = 'NotSigned|' }, [pscustomobject]@{ Path = 'C:\Users\alice\AppData\Local\ExampleApp\ok.dll'; Process = 'explorer (1)'; Sig = 'Valid|ExampleCo Ltd' },
    [pscustomobject]@{ Path = 'C:\Bluefire\engine.dll'; Process = 'bluefire-engine (9)'; Sig = 'NotSigned|' })
$m = @(Get-ModuleFindings $mods)
Check ($m.Count -eq 1 -and $m[0] -match '^Unsigned library C:\\ProgramData\\ExampleCo\\hook\.dll is loaded by lsass') "library findings: $($m -join ' / ')"
Stop-AuditTest 'Full-Audit step 5: unsigned service programs, services started from ProgramData and unsigned loaded libraries are findings; signed ones, guest tools and the scorer are not'
