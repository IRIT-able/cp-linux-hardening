# Check of Set-HttpSysLimits in CyberPatriot-Toolkit.ps1: HTTP.sys refuses %u-encoded URLs (PercentUAllowed = 0), and MaxFieldLength
# and MaxRequestBytes are at most 16384 bytes: a planted larger value goes back, a smaller one stays, a README value in HttpSysLimits
# raises the limit.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HttpSysLimits.ps1   (no admin rights; the registry exists only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Set-HttpSysLimits' }, $true)
if (-not $f) { [Console]::Out.WriteLine('FAILED: no function Set-HttpSysLimits'); exit 1 }; . ([scriptblock]::Create($f.Extent.Text))
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$p = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$script:Reg = @{}
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$Name, [Parameter(ValueFromRemainingArguments)]$Rest) if ($script:Reg.ContainsKey("$Path\$Name")) { [pscustomobject]@{ $Name = $script:Reg["$Path\$Name"] } } }
function Set-Reg($Path, $Name, $Value, $Label) { $script:Reg["$Path\$Name"] = $Value }
$script:Reg = @{ "$p\PercentUAllowed" = 1; "$p\MaxFieldLength" = 65534; "$p\MaxRequestBytes" = 8192 }
$Cfg = @{}; Set-HttpSysLimits
if ($script:Reg["$p\PercentUAllowed"] -ne 0) { throw '%u URLs still allowed' }
if ($script:Reg["$p\MaxFieldLength"] -ne 16384 -or $script:Reg["$p\MaxRequestBytes"] -ne 8192) { throw "limits: $($script:Reg["$p\MaxFieldLength"]) / $($script:Reg["$p\MaxRequestBytes"])" }
$script:Reg = @{ "$p\MaxFieldLength" = 65534 }; $Cfg = @{ HttpSysLimits = @{ MaxFieldLength = 65534 } }; Set-HttpSysLimits
if ($script:Reg["$p\MaxFieldLength"] -ne 65534 -or $script:Reg["$p\MaxRequestBytes"] -ne 16384) { throw "README limit: $($script:Reg["$p\MaxFieldLength"]) / $($script:Reg["$p\MaxRequestBytes"])" }
'HTTP.sys: no %u URLs, header and request limits at most 16384 unless the README raises them'
