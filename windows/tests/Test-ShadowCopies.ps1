# Check of Repair-ShadowCopies in CyberPatriot-Toolkit.ps1 with stand-ins: a disabled Volume Shadow Copy or shadow copy provider
# service goes back to starting on demand (and is re-checked later), one that is not disabled is left alone, and a cap on the number
# of shadow copies below 64 is raised to 64 while a higher one stays.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ShadowCopies.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Repair-ShadowCopies' }, $true)
if (-not $f) { throw 'no Repair-ShadowCopies' }; . ([scriptblock]::Create($f.Extent.Text))
$script:Did = [Collections.Generic.List[string]]::new(); $Desired = [Collections.Generic.List[object]]::new()
foreach ($n in 'Say', 'Ok', 'Warn', 'Info') { Set-Item "function:$n" { } }
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("reg $Name=$Value") }
function sc.exe { $script:Did.Add("sc $($args -join ' ')"); $global:LASTEXITCODE = 0 }
function Get-Service($Name) { if ($script:Svc.ContainsKey($Name)) { [pscustomobject]@{ Name = $Name; StartType = $script:Svc[$Name] } } }
function Get-ItemProperty { if ($null -ne $script:Max) { [pscustomobject]@{ MaxShadowCopies = $script:Max } } }
function Invoke-Repair($Svc, $Max) { $script:Svc = $Svc; $script:Max = $Max; $script:Did.Clear(); $Desired.Clear(); Repair-ShadowCopies; $script:Did -join ' | ' }
$got = Invoke-Repair @{ VSS = 'Disabled'; swprv = 'Disabled' } 16
foreach ($w in 'sc config VSS start= demand', 'sc config swprv start= demand', 'reg MaxShadowCopies=64') { if (-not $got.Contains($w)) { throw "disabled: missing '$w' in: $got" } }
if (@($Desired | Where-Object { $_.Kind -eq 'svcon' }).Count -ne 2) { throw 'the enabled services are not re-checked later' }
$got = Invoke-Repair @{ VSS = 'Manual'; swprv = 'Automatic' } 128
if ($got) { throw "nothing to do, but: $got" }
$got = Invoke-Repair @{ VSS = 'Manual' } $null
if ($got) { throw "no cap set, but: $got" }
'Shadow copies: disabled services back on demand, a low cap raised to 64'
