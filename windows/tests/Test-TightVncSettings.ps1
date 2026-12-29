# Check of the TightVNC step of Set-RemoteAccess in CyberPatriot-Toolkit.ps1, with a registry in memory: when the config keeps
# TightVNC (RequiredApps, or CriticalServices tvnserver) its weak settings get the safe value as DWORDs, one reported line each,
# settings already safe are not written, and a password switched on without a stored password gives a red line.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-TightVncSettings.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-TightVncSettings', 'Test-Required', 'Test-TightVncOneViewer') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$Log = Join-Path ([IO.Path]::GetTempPath()) "cp-tvnc-$PID.log"
$script:Did = [Collections.Generic.List[string]]::new()
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("reg $Name=$Value $Type | $Label"); $script:Vnc[$Name] = $Value }
function Say($m, $c) { $script:Did.Add("say $c $m") }
function Add-Content { }
$script:Readme = ''
function Get-ReadmeText { $script:Readme }
function Info($m) { $script:Did.Add("info $m") }
function Restart-Service { $script:Did.Add("restart $($args -join ' ')") }
function Test-Path { param($Path) $Path -eq 'HKLM:\SOFTWARE\TightVNC\Server' }
function Get-ItemProperty { param($Path, $ErrorAction) [pscustomobject]$script:Vnc }
$bad = 0; function Check($Good, $What) { if (-not $Good) { $script:bad++; Write-Host "FAILED: $What"; $script:Did | ForEach-Object { Write-Host "    $_" } } }
function Reset-Vnc { $script:Did.Clear(); $script:Vnc = @{ UseVncAuthentication = 0; UseControlAuthentication = 1; QueryAcceptOnTimeout = 1; AllowLoopback = 1; AlwaysShared = 1; NeverShared = 0 } }

foreach ($c in @(@{ RequiredApps = @('TightVNC'); CriticalServices = @() }, @{ RequiredApps = @(); CriticalServices = @('tvnserver') })) {
    $Cfg = $c; Reset-Vnc; Set-TightVncSettings
    $w = 'UseVncAuthentication=1', 'QueryAcceptOnTimeout=0', 'AllowLoopback=0', 'AlwaysShared=0'
    Check (-not @($script:Did -like 'reg NeverShared*').Count) 'no README sentence: NeverShared is not written (TightVNC default 0)'
    Check (@($script:Did -like 'info *share*').Count -eq 1) 'no README sentence: one line says a second viewer may join only when it asks to share'
    foreach ($x in $w) { Check (@($script:Did -like "reg $x DWord | *").Count -eq 1) "$x set as a DWORD ($($c.RequiredApps)$($c.CriticalServices))" }
    Check (-not @($script:Did -like 'reg UseControlAuthentication*').Count) 'a safe setting is not written'
    Check (@($script:Did -like 'say Red *password*').Count -eq 1) 'no password: a red line'
    Check (@($script:Did -like 'restart*').Count -eq 1) 'the service is restarted once'
    $script:Did.Clear(); $script:Vnc.Password = 'x'; Set-TightVncSettings
    Check (-not @($script:Did -like 'reg *').Count) "a second run writes nothing: $($script:Did -join ' | ')"
}
# The README allows one viewer at a time: NeverShared = 1 too
$Cfg = @{ RequiredApps = @('TightVNC'); CriticalServices = @() }; Reset-Vnc; $script:Vnc.Remove('NeverShared'); $script:Vnc.Password = 'x'
$script:Readme = 'The office keeps TightVNC for remote support. Only one technician at a time may connect to this PC.'; Set-TightVncSettings
Check (@($script:Did -like 'reg NeverShared=1 DWord | *').Count -eq 1) 'README one at a time, value missing: NeverShared = 1 written'
$script:Readme = 'The office keeps TightVNC for remote support.'; Reset-Vnc; $script:Vnc.Remove('NeverShared'); $script:Vnc.Password = 'x'; Set-TightVncSettings
Check (-not @($script:Did -like 'reg NeverShared*').Count) 'README silent, value missing: NeverShared not written'
Check (-not (Test-TightVncOneViewer 'Only one person at a time may use the printer.')) 'a one-at-a-time sentence about something else does not count'
$script:Readme = ''
# Not kept by the config: only the password settings, as before
$Cfg = @{ RequiredApps = @(); CriticalServices = @() }; Reset-Vnc; $script:Vnc.Password = 'x'; Set-TightVncSettings
Check (@($script:Did -like 'reg *').Count -eq 1 -and @($script:Did -like 'reg UseVncAuthentication=1*').Count -eq 1) 'not kept: only the password setting'
Check (-not @($script:Did -like 'say Red*').Count) 'a stored password: no red line'
Remove-Item -LiteralPath $Log -ErrorAction SilentlyContinue
if ($bad) { throw "$bad check(s) failed" }
'TightVNC kept by the config: weak settings set safe one by one, safe ones left, a missing password named in red'
