# The Default profile hive (C:\Users\Default\NTUSER.DAT) can be held for minutes by this run's own background windows: the
# load waits for it (up to 4 minutes) instead of giving up after half a minute; another load error still ends at once; and
# the audit unloads its copy with retries. Runs off Windows too (stand-ins; changes nothing).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DefaultHiveWait.ps1
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'),
      [string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$fails = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Invoke-ExtraDefaultHive' }, $true)
if (-not $f) { 'FAIL: no Invoke-ExtraDefaultHive'; exit 1 }
. ([scriptblock]::Create($f.Extent.Text))

function Info($m) { $script:Said += $m }
function Test-Path { [CmdletBinding()] param($LiteralPath) $true }
function Start-Sleep { [CmdletBinding()] param([Parameter(Position = 0)]$Seconds) $script:Slept += $Seconds }
function reg.exe { $c = "$($args[0])"; if ($c -eq 'load') { $script:Loads++
        if ($script:Loads -le $script:BusyFor) { $global:LASTEXITCODE = 1; "ERROR: $script:Why" } else { $global:LASTEXITCODE = 0; 'The operation completed successfully.' } }
    else { $script:Unloads++; $global:LASTEXITCODE = 0 } }

function Try-Load($busy, $why) {
    $script:Loads = 0; $script:Unloads = 0; $script:Slept = 0; $script:Said = @(); $script:BusyFor = $busy; $script:Why = $why; $script:Ran = $false
    try { Invoke-ExtraDefaultHive { param($r) $script:Ran = $true }; 'ok' } catch { "$($_.Exception.Message)" }
}
$msg = 'The process cannot access the file because it is being used by another process.'
# held for 2 minutes by another window: the load waits and then works
$r = Try-Load 24 $msg
if ($r -ne 'ok' -or -not $Ran) { $fails += "a hive held for 2 minutes was given up ($r, after $Slept s)" }
if (-not ($Said -match 'in use')) { $fails += 'the wait for a hive in use is not said' }
if ($Unloads -lt 1) { $fails += 'the hive was not unloaded after use' }
# held for longer than 4 minutes: it ends with the error
$r = Try-Load 100 $msg
if ($r -notmatch 'could not load the Default profile hive') { $fails += "a hive held for good did not end with the error ($r)" }
if ($Slept -gt 300) { $fails += "waited $Slept s for a hive held for good (more than 5 minutes)" }
# a second call in the same run, the hive still in use: only the short tries, not another 4 minutes
$r = Try-Load 100 $msg
if ($r -notmatch 'could not load' -or $Slept -gt 40) { $fails += "a second call waited another $Slept s for a hive that stayed in use ($r)" }
# once the hive loads again, the full wait is back for the next time
$r = Try-Load 0 $msg; if ($r -ne 'ok') { $fails += "a free hive did not load ($r)" }
$r = Try-Load 24 $msg; if ($r -ne 'ok') { $fails += "after a good load the full wait did not come back ($r, $Slept s)" }
# the report and the audit load these checks without an Info function: the wait must not fail there
Remove-Item Function:\Info
$r = Try-Load 8 $msg
if ($r -ne 'ok') { $fails += "without an Info function (report, audit) a hive in use broke the check ($r)" }
function Info($m) { $script:Said += $m }
# another error (no such file, access denied) ends after the short tries, not 4 minutes
$r = Try-Load 100 'Access is denied.'
if ($r -notmatch 'could not load' -or $Slept -gt 40) { $fails += "another load error waited $Slept s ($r)" }

# the audit unloads its copy of the hive with retries, as the report and the extras do
$src = Get-Content -LiteralPath $Audit -Raw
$i = $src.IndexOf('CP_AuditDefault'); $fin = if ($i -ge 0) { $src.IndexOf('} finally {', $i) } else { -1 }
$line = if ($fin -ge 0) { $src.Substring($fin, [Math]::Min(400, $src.Length - $fin)) } else { '' }
if ($line -notmatch 'for \(\$\w+ = 0; \$\w+ -lt \d+; \$\w+\+\+\) \{[^}]*reg\.exe unload') { $fails += "the audit unloads its copy of the Default hive only once" }
# ...and closes the registry key it opened with Get-Item first: an open key keeps the hive loaded however often unload is tried
$body = if ($i -ge 0 -and $fin -gt $i) { $src.Substring($i, $fin - $i) } else { '' }
foreach ($v in [regex]::Matches($body, '\$(\w+) = Get-Item ') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) {
    if ($line -notmatch "\`$$v\.(Dispose|Close)\(\)") { $fails += "the audit leaves the registry key `$$v open, so its copy of the Default hive stays loaded" }
}

if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'Default hive: a hive in use is waited for (up to 4 minutes), other errors end at once, the audit closes its key and unloads with retries'
