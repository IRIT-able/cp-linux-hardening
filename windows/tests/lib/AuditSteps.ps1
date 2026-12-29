# Helpers for the tests of Full-Audit.ps1's hunting steps (Test-AuditStep*.ps1). Dot-source it, then load what a test needs with
#   . ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-X', 'Get-Y' -Variable 'SomeRx')))
# The audit is only parsed: its top level never runs. W, F, FR, Look and NotRun are stand-ins that collect what the audit would
# print and flag; Check counts what failed. Nothing here touches the machine.
$script:fail = 0; $script:out = @(); $script:flags = @(); $script:finds = @(); $script:looked = 0; $script:missing = @()
function Check($Good, [string]$What) { if (-not $Good) { $script:fail++; Write-Host "FAILED: $What" } }
# The text of the audit's functions and of its top-level assignments to the given variables, ready to dot-source.
function Get-AuditCode([string]$Audit, [string[]]$Function = @(), [string[]]$Variable = @()) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
    $parts = foreach ($n in $Function) {
        $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
        if ($f) { $f.Extent.Text } else { $script:missing += "function $n" } }
    $vars = foreach ($n in $Variable) {
        $a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and $args[0].Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $args[0].Left.VariablePath.UserPath -eq $n }, $true) | Select-Object -First 1
        if ($a) { $a.Extent.Text } else { $script:missing += "variable `$$n" } }
    (@($vars) + @($parts)) -join "`n"
}
function Reset-Out { $script:out = @(); $script:flags = @(); $script:finds = @(); $script:looked = 0 }
function W($t) { $script:out += "$t" }
function F($t, [string]$Compare = '', [string]$Subject = '') { $script:flags += "$t"; $script:finds += [pscustomobject]@{ Text = "$t"; Compare = $Compare; Subject = $Subject } }
# The README keeps what $script:readmeNames matches (a stand-in of the toolkit's whole-word README check)
$script:readmeNames = '^$'
function FR($t, [string[]]$Name, [string]$Cmd) { if ("$Name $Cmd" -match $script:readmeNames -and $script:readmeNames -ne '^$') { W "  (README names it) $t" } else { F $t } }
function Look([int]$Count = 1) { $script:looked += $Count }
function NotRun([string]$Why, [switch]$Part) { $script:out += "NOT RUN: $Why" }
function Step([int]$N) { }
function Failed($what, $err) { F "could not check ${what}: $("$($err.Exception.Message)".Trim())" }
# Windows' folders, also when the test runs off Windows
foreach ($v in @('windir', 'C:\Windows'), @('SystemRoot', 'C:\Windows'), @('ProgramFiles', 'C:\Program Files'), @('ProgramData', 'C:\ProgramData'), @('SystemDrive', 'C:')) { Set-Item "env:$($v[0])" $v[1] }
Set-Item 'env:ProgramFiles(x86)' 'C:\Program Files (x86)'
function Stop-AuditTest([string]$Done) {
    foreach ($m in $script:missing) { Check $false "$m is not in Full-Audit.ps1" }
    if ($script:fail) { throw "$($script:fail) check(s) failed" }
    $Done
}
