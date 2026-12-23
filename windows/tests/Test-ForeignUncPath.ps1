# Check of Test-ExtraForeignUncPath (CP-Extras.ps1) and Full-Audit's Test-ForeignUncPath: a profile or home folder share on
# an IP address or outside the domain is foreign; this server, a short name and a domain server are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ForeignUncPath.ps1   (no admin rights, changes nothing)
param([string]$Dir = (Split-Path $PSScriptRoot))
foreach ($pair in @(@('CP-Extras.ps1', 'Test-ExtraForeignUncPath'), @('Full-Audit.ps1', 'Test-ForeignUncPath'))) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Dir $pair[0]), [ref]$null, [ref]$null)
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $pair[1] }, $true) | Select-Object -First 1
    if (-not $f) { throw "$($pair[1]) not found in $($pair[0])" }
    . ([scriptblock]::Create($f.Extent.Text))
    $cases = @(
        @('\\192.0.2.50\profiles\ann', $true), @('\\files.example.net\home\ann', $true), @('\\[2001:db8::5]\p\ann', $true),
        @('\\DC01\profiles$\ann', $false), @('\\dc01.example.internal\home\ann', $false), @('\\fileserver\home\ann', $false),
        @('C:\Users\ann', $false), @('', $false))
    foreach ($c in $cases) {
        $got = & $pair[1] $c[0] 'DC01' 'example.internal'
        if ($got -ne $c[1]) { throw "$($pair[1]) '$($c[0])': expected $($c[1]), got $got" }
    }
}
'Foreign UNC paths: IP addresses and servers outside the domain found; this server, short names and domain servers left'
