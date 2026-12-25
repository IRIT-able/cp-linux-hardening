# Check of Full-Audit.ps1's service, process, driver and accessibility lists: a program that cannot be read (locked, or access
# denied: Get-AuthenticodeSignature then stops with an error) costs its own line; everything after it is still listed and flagged.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditUnreadable.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Sig', 'SigStatus', 'SigText', 'Failed', 'ExePath') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
function Loop([string]$Var, [string]$Cond, [string]$Body) {
    $l = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] -and "$($args[0].Variable)" -eq "`$$Var" -and "$($args[0].Condition)" -like $Cond -and "$($args[0].Body)" -like $Body }, $true) | Select-Object -First 1
    if (-not $l) { throw "loop over $Cond not found in Full-Audit.ps1" }; [scriptblock]::Create($l.Extent.Text) }
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Test-Path { param([Parameter(Position = 0)]$Path, $LiteralPath) if ("$Path$LiteralPath" -like '*illegal*') { throw 'Illegal characters in path.' }; $true }
function Get-Item { param([Parameter(Position = 0)]$Path) [pscustomobject]@{ VersionInfo = [pscustomobject]@{ OriginalFilename = (("$Path" -split '\\')[-1] -replace '^Magnify', 'ScreenMagnifier' -replace '^Narrator', 'SR') } } }
function Get-AuthenticodeSignature { param([Parameter(Position = 0)]$FilePath, $LiteralPath)
    if ("$FilePath$LiteralPath" -match 'locked|osk') { throw 'The process cannot access the file because it is being used by another process.' }
    [pscustomobject]@{ Status = $(if ("$FilePath$LiteralPath" -match 'planted') { 'NotSigned' } else { 'Valid' }) } }
function Run([scriptblock]$Block) { $script:out = @(); $script:flags = @(); & { $ErrorActionPreference = 'SilentlyContinue'; trap { continue }; . $Block } }   # as the script runs
function Expect([string]$What, [string[]]$Want) {
    if (($script:flags -join '|') -ne ($Want -join '|')) { throw "$What flags: $($script:flags -join ' | ')" } }

$svcs = foreach ($x in @('One', 'C:\Windows\System32\locked.exe -k'), @('Two', 'C:\ProgramData\illegal.exe'), @('Three', 'C:\ProgramData\agent.exe'), @('Four', 'C:\Windows\System32\planted.exe'), @('Five', 'C:\Windows\System32\svchost.exe -k x')) {
    [pscustomobject]@{ Name = $x[0]; PathName = $x[1]; State = 'Running'; StartMode = 'Auto' } }
Run (Loop 's' '$svcs' '*ExePath*')
Expect 'service' @('Service One binary cannot be read (in use, or access denied): C:\Windows\System32\locked.exe -k', 'could not check service Two C:\ProgramData\illegal.exe: Illegal characters in path.',
    'Suspicious service Three: C:\ProgramData\agent.exe', 'Service Four binary not validly signed: C:\Windows\System32\planted.exe')

function Get-Process { $i = 0; foreach ($p in 'C:\Windows\locked.exe', '', 'C:\ProgramData\agent.exe', 'C:\Windows\explorer.exe', 'C:\Windows\planted.exe') { $i++; [pscustomobject]@{ ProcessName = "p$i"; Id = $i; Path = $p } } }
Run (Loop 'p' 'Get-Process' '*Path*')
Expect 'process' @('Process p1 C:\Windows\locked.exe (cannot be read (in use, or access denied))', 'Process p3 C:\ProgramData\agent.exe', 'Process p5 C:\Windows\planted.exe (not validly signed)')

$env:windir = 'C:\Windows'
function Get-CimInstance { foreach ($p in '\SystemRoot\System32\drivers\locked.sys', 'C:\Windows\System32\drivers\disk.sys', '\??\C:\ProgramData\drv.sys') { [pscustomobject]@{ Name = ($p -split '\\')[-1]; PathName = $p; State = 'Running' } } }
Run (Loop 'd' 'Get-CimInstance Win32_SystemDriver*' '*')
Expect 'driver' @('Driver cannot be read (in use, or access denied): locked.sys C:\Windows\System32\drivers\locked.sys', 'Driver outside System32\drivers: drv.sys C:\ProgramData\drv.sys')

Run (Loop 'b' "'sethc.exe'*" '*OriginalFilename*')
Expect 'accessibility' @("Accessibility binary osk.exe replaced (orig 'osk.exe', sig unreadable)")
'Full-Audit lists: an unreadable service, process, driver or accessibility program is flagged and the rest of the list is kept'
