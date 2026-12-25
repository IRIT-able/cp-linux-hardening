# Check of Full-Audit.ps1's extra checks section: it runs the checks of CP-Extras.ps1 it does not have itself, flags what they find
# and those that fail, never the one that loads the real Default profile hive, and keeps its own helpers.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditExtras.ps1   (no admin rights; writes only under TEMP)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'), [string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Failed' }, $true) | Select-Object -First 1
if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
$m = [regex]::Match($src, "(?ms)^Sec 'EXTRA CHECKS.*?(?=^# -{20,})")
if (-not $m.Success) { throw 'extra checks section not found in Full-Audit.ps1' }
function Sec($t) { $script:cur = [pscustomobject]@{ Errors = 0; Note = '' } }
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
$dir = Join-Path ([IO.Path]::GetTempPath()) "aex-$PID"; $null = New-Item -ItemType Directory -Force $dir
$code = [scriptblock]::Create($m.Value.Replace('$PSScriptRoot', '$testDir')); $testDir = $dir
try {
    $script:out = @(); $script:flags = @(); . $code
    if ($script:cur.Note -notmatch '^skipped') { throw "missing file not reported: $($script:cur.Note)" }
    Set-Content -LiteralPath (Join-Path $dir 'CP-Extras.ps1') @'
function W($t) { throw 'the audit''s own W was replaced' }
function Get-ExtraThing { 'DsrmAdminLogonBehavior = 2' }
$Extras = [ordered]@{
    DefaultProfile = @{ Label = 'real hive'; Detect = { throw 'the real hive was loaded' } }
    DsrmLogon = @{ Label = 'restore mode'; Detect = { Get-ExtraThing } }
    BitsJobs = @{ Label = 'BITS'; Detect = { throw 'no service' } }
    Shims = @{ Label = 'shims'; Detect = { } } }
function Get-ExtraFindings { foreach ($n in $Extras.Keys) { $err = $null; $found = @(try { & $Extras[$n].Detect } catch { $err = "$($_.Exception.Message)" }) | Where-Object { $_ }; [pscustomobject]@{ Name = $n; Label = $Extras[$n].Label; Found = $found; Error = $err } } }
'@
    $script:out = @(); $script:flags = @(); . $code
    if (($script:flags -join '|') -ne 'Extra check DsrmLogon: DsrmAdminLogonBehavior = 2|could not check BitsJobs (BITS): no service') { throw "flags: $($script:flags -join ' | ')" }
    if (-not ($script:out -match '^  3 checks, 1 with findings$') -or $script:cur.Errors) { throw "summary: $($script:out -join ' | ')" }
} finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
# every name left out exists in the real file, and the ones that have no section of their own are still run
$e = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
$tab = $e.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$Extras' }, $true) | Select-Object -First 1
$names = @($tab.FindAll({ $args[0] -is [System.Management.Automation.Language.HashtableAst] }, $true) | Select-Object -First 1 | ForEach-Object { $_.KeyValuePairs } | ForEach-Object { "$($_.Item1)" })
$drop = @([regex]::Matches([regex]::Match($m.Value, '(?s)foreach \(\$n in (.*?)\) \{ \$Extras\.Remove').Groups[1].Value, "'(\w+)'") | ForEach-Object { $_.Groups[1].Value })
foreach ($n in $drop) { if ($n -notin $names) { throw "left out, but not in CP-Extras.ps1: $n" } }
foreach ($n in 'DsrmLogon', 'BitsJobs', 'CmdAutoRun', 'ActiveSetup', 'OpenCommand', 'StartupFolder', 'Shims', 'OfficeTest', 'BootExecute', 'AmsiOff', 'PsPolicy', 'AdminSshKey') { if ($n -notin $names -or $n -in $drop) { throw "not run: $n" } }
if ('C:\ProgramData\ssh\administrators_authorized_keys' -match [regex]::Match($src, "(?m)^\`$skip = '([^']+)'").Groups[1].Value) { throw 'the file sweep still leaves out C:\ProgramData\ssh' }
'Full-Audit extra checks: findings and failures flagged, the Default hive check left out, own helpers kept'
