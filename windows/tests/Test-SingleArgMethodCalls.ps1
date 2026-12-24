# Check of the Windows scripts: calls to one-argument .NET methods get exactly one argument. A "-replace 'a', 'b'" written straight
# inside the call's parentheses is split at its comma into two arguments, and the call throws at run time ("Cannot find an overload").
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SingleArgMethodCalls.ps1   (reads the scripts only)
param([string]$Dir = (Split-Path $PSScriptRoot))
$single = 'ExpandEnvironmentVariables', 'GetFileName', 'GetFileNameWithoutExtension', 'GetDirectoryName', 'GetExtension', 'Unescape', 'UnescapeDataString'
$bad = @()
foreach ($f in Get-ChildItem -LiteralPath $Dir -Filter *.ps1 -File) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Static -and "$($n.Member)" -in $single }, $true)
    foreach ($c in $calls) { if (@($c.Arguments).Count -ne 1) { $bad += "$($f.Name):$($c.Extent.StartLineNumber) $($c.Member) has $(@($c.Arguments).Count) arguments" } }
}
# The check itself must catch the bug it is for.
$probe = [System.Management.Automation.Language.Parser]::ParseInput('[Environment]::ExpandEnvironmentVariables("$x" -replace ''a'', ''b'')', [ref]$null, [ref]$null)
$hit = $probe.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true) | Select-Object -First 1
if (@($hit.Arguments).Count -ne 2) { throw 'self-check: the two-argument form was not seen as two arguments' }
if ($bad) { throw "one-argument methods called with more: $($bad -join '; ')" }
'Single-argument .NET method calls: every call in windows/*.ps1 has one argument'
