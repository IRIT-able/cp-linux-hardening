# Check of Test-ExtraOddFailureCommand in CP-Extras.ps1: the recovery commands Windows itself sets stay,
# any other program a service would run on failure is reported and removed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ServiceFailure.ps1   (no admin rights, changes nothing)
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Test-ExtraOddFailureCommand' }, $true) | Select-Object -First 1
if (-not $f) { throw 'Test-ExtraOddFailureCommand not found in CP-Extras.ps1' }
. ([scriptblock]::Create($f.Extent.Text))
foreach ($c in 'customScript.cmd', 'not used', ' Not Used ', '', $null) { if (Test-ExtraOddFailureCommand $c) { throw "stock recovery command flagged: '$c'" } }
foreach ($c in 'C:\ProgramData\Example\fix.cmd', 'powershell -nop -enc SQBFAFgA', 'cmd.exe /c C:\Users\Public\a.bat', 'C:\Temp\customScript.cmd') {
    if (-not (Test-ExtraOddFailureCommand $c)) { throw "odd recovery command not flagged: '$c'" } }
'Service failure commands: stock ones left, any other program flagged'
