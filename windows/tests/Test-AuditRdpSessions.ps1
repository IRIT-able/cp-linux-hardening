# Check of Full-Audit.ps1's Remote Desktop session lines: Shadow and fSingleSessionPerUser of both places are printed side by side,
# and a weak value is flagged also where a policy hides it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditRdpSessions.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Chk', 'ChkPol') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$blk = [regex]::Match($src, "(?ms)^\`$tsPol = .*?(?=^Chk '[^']+' PortNumber)")
if (-not $blk.Success) { throw 'RDP block not found in Full-Audit.ps1' }
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Reg($path, $name) { $script:reg["$(($path -split '\\')[-1])|$name"] }
function Run([string]$Code) { $script:out = @(); $script:flags = @(); . ([scriptblock]::Create($Code)) }
$fail = 0
function Check([string]$What, [bool]$Ok) { if (-not $Ok) { $script:fail++; "FAIL $What" } }
$safe = @{ 'RDP-Tcp|UserAuthentication' = 1; 'RDP-Tcp|SecurityLayer' = 2; 'RDP-Tcp|MinEncryptionLevel' = 3 }

# the policy is safe, the local value under it is not; more than one session each
$script:reg = $safe + @{ 'Terminal Services|Shadow' = 1; 'RDP-Tcp|Shadow' = 2; 'Terminal Server|fSingleSessionPerUser' = 0 }
$ReadmeText = 'ExampleCo uses Remote Desktop. Shadowing somebody needs their agreement, and alice gets a single session. Folder permission changes go to the admins. The office opens at nine.'
Run $blk.Value
Check 'both Shadow values printed' ("$($script:out)" -match "Shadow policy '1' / RDP-Tcp '2'")
Check 'the local Shadow under the policy flagged' (@($script:flags | Where-Object { $_ -match 'RDP-Tcp\\Shadow = ''2''' }).Count -eq 1)
Check 'fSingleSessionPerUser 0 flagged' (@($script:flags | Where-Object { $_ -match 'Terminal Server\\fSingleSessionPerUser = ''0''' }).Count -eq 1)
Check 'the README sentence printed' ("$($script:out)" -match 'README: Shadowing somebody needs their agreement')
Check 'an unrelated README sentence not printed' ("$($script:out)" -notmatch 'office opens|Folder permission')
Check 'the session sentence printed' ("$($script:out)" -match 'README: ExampleCo uses Remote Desktop\. Shadowing|README: Shadowing.*single session')

# all safe: nothing flagged from these lines
$script:reg = $safe + @{ 'RDP-Tcp|Shadow' = 1; 'Terminal Server|fSingleSessionPerUser' = 1 }; $ReadmeText = $null
Run $blk.Value
Check 'safe values: no session flag' (@($script:flags | Where-Object { $_ -match 'Shadow|fSingleSessionPerUser' }).Count -eq 0)

# a policy that allows more than one session each
$script:reg = $safe + @{ 'Terminal Services|fSingleSessionPerUser' = 0 }
Run $blk.Value
Check 'policy fSingleSessionPerUser 0 flagged' (@($script:flags | Where-Object { $_ -match 'Terminal Services\\fSingleSessionPerUser = ''0''' }).Count -eq 1)

if ($fail) { "RDP session audit: $fail failed"; exit 1 }
'RDP session audit: both places printed and flagged, the README sentence next to them'
