# Check that a later run keeps a password this toolkit already set: the time the password was set is recorded per account
# (as a string), the same time means "set by an earlier run", any other time or a value of the wrong type does not.
# Runs off Windows too (a stand-in registry in memory; changes nothing).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PasswordMarks.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'),
      [string]$Domain = (Join-Path (Split-Path $PSScriptRoot) 'CP-Domain.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$fails = @()
foreach ($n in 'Get-PasswordStamp', 'Test-PasswordSetByRun', 'Set-PasswordMark', 'Set-PasswordMustChangeMark') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { $fails += "no $n" } else { . ([scriptblock]::Create($f.Extent.Text)) }
}
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
$PasswordMarkKey = 'HKLM:\SOFTWARE\Example\PasswordSet'
$script:Reg = @{}; $script:Types = @{}; $script:KeyMade = $false
function Test-Path { $script:KeyMade }
function New-Item { $script:KeyMade = $true }
function Get-ItemProperty { param($LiteralPath, $Name, $ErrorAction) if ($script:Reg.ContainsKey($Name)) { [pscustomobject]@{ $Name = $script:Reg[$Name] } } }
function Set-ItemProperty { param($LiteralPath, $Name, $Value, $Type) $script:Reg[$Name] = $Value; $script:Types[$Name] = $Type }

$t1 = [datetime]'2026-01-02T03:04:05Z'; $t2 = $t1.AddMinutes(9)
if (Test-PasswordSetByRun 'alice' $t1) { $fails += 'no record yet, but counted as set by an earlier run' }
Set-PasswordMark 'alice' $t1
if ("$($script:Types['alice'])" -ne 'String') { $fails += "the record is written without -Type String (got '$($script:Types['alice'])')" }
if (-not (Test-PasswordSetByRun 'alice' $t1)) { $fails += 'the same time is not counted as set by an earlier run' }
if (Test-PasswordSetByRun 'alice' $t2) { $fails += 'a password changed since the run counts as set by the run' }
if (Test-PasswordSetByRun 'alice' $null) { $fails += 'an account with no password time counts as set by the run' }
$script:Reg['bob'] = 42   # a value of the wrong type
if (Test-PasswordSetByRun 'bob' $t1) { $fails += 'a value of the wrong type counts as a record' }
Set-PasswordMark 'carol' $null
if ($script:Reg.ContainsKey('carol')) { $fails += 'a record without a time was written' }

# "must change at next logon" clears the time the password was set: the password is still the one the run set
Set-PasswordMark 'dave' $t1; Set-PasswordMustChangeMark 'dave'
if (-not (Test-PasswordSetByRun 'dave' $null)) { $fails += 'a password the run set and then marked "must change at next logon" is set again' }
if (Test-PasswordSetByRun 'dave' $t2) { $fails += 'after the person chose a new password it still counts as set by the run' }
Set-PasswordMustChangeMark 'erin'
if ($script:Reg.ContainsKey('erin')) { $fails += 'a "must change" record was written for an account the run never set' }
if (Test-PasswordSetByRun 'erin' $null) { $fails += 'an account with no record and no password time counts as set by the run' }

# Both password steps use it: the local one and the domain one
$src = Get-Content -Raw $Toolkit; $dom = Get-Content -Raw $Domain
if ($src -notmatch 'Test-PasswordSetByRun \$n \(Get-LocalUser' -or $src -notmatch 'Set-PasswordMark \$n \(Get-LocalUser') { $fails += 'the local password step does not keep a password the run set' }
if ($src -notmatch 'Set-PasswordMustChangeMark \$n' -or $dom -notmatch 'Set-PasswordMustChangeMark \$n') { $fails += 'the change-at-next-logon steps do not keep the record' }
if ($dom -notmatch 'Test-PasswordSetByRun \$n \$u\.PasswordLastSet' -or $dom -notmatch 'Set-PasswordMark \$n') { $fails += 'the domain password step does not keep a password the run set' }

if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'Password records: a password the run set is kept by a later run, a changed one is set again'
