# Check of Test-ExtraKeepAtProgram in CP-Extras.ps1: when the AccessibilityAT fix removes a registration, a validly signed program
# that is not Microsoft's and lives under Program Files (a real screen reader) keeps its file; anything else goes to quarantine.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AtSignedPrograms.ps1   (no admin rights, changes nothing)
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Test-ExtraKeepAtProgram' }, $true) | Select-Object -First 1
if (-not $f) { throw 'Test-ExtraKeepAtProgram not found in CP-Extras.ps1' }
. ([scriptblock]::Create($f.Extent.Text))
$env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'
$keep = @(@('C:\Program Files\Example Reader\reader.exe', 'Signed'), @('C:\Program Files (x86)\Example Magnifier\mag.exe', 'Signed'), @('c:\program files\example\x.exe', 'Signed'))
$quarantine = @(
    @('C:\Program Files\Example Reader\reader.exe', 'Unsigned'),   # not signed
    @('C:\ProgramData\Example\reader.exe', 'Signed'),              # signed, but outside Program Files
    @('C:\Users\Public\reader.exe', 'Signed'),
    @('C:\Program Files Extra\reader.exe', 'Signed'),              # only looks like Program Files
    @('C:\Program Files\..\ProgramData\reader.exe', 'Signed'),     # climbs out of it
    @('C:\Program Files\Example\reader.exe', 'Microsoft'),         # Microsoft's own: the fix never reaches Windows tools anyway
    @('', 'Signed'))
foreach ($c in $keep) { if (-not (Test-ExtraKeepAtProgram $c[0] $c[1])) { throw "signed Program Files tool not kept: $($c -join ' / ')" } }
foreach ($c in $quarantine) { if (Test-ExtraKeepAtProgram $c[0] $c[1]) { throw "kept but should be quarantined: $($c -join ' / ')" } }
'Accessibility tools: signed programs under Program Files are kept, every other program is quarantined'
