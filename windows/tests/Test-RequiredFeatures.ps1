# Check of Select-NotRequiredFeatures (CyberPatriot-Toolkit.ps1): a Windows feature the README requires, named in RequiredApps as
# 'feature:Name' or by its own name, stays off the list of features the run turns off; the rest of the list is untouched.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RequiredFeatures.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Select-NotRequiredFeatures' }, $true)
if (-not $f) { [Console]::Out.WriteLine('FAILED: the toolkit has no Select-NotRequiredFeatures'); exit 1 }
. ([scriptblock]::Create($f.Extent.Text))
$src = Get-Content -LiteralPath $Toolkit -Raw
if ($src -notmatch '\$script:BadFeatures = Select-NotRequiredFeatures \$script:BadFeatures @\(\$d\.RequiredApps\)') { [Console]::Out.WriteLine('FAILED: Use-CpConfig does not apply RequiredApps to the feature list'); exit 1 }
$bad = 'SMB1Protocol', 'TelnetClient', 'TFTP', 'Printing-Foundation-LPDPrintService', 'SNMP'
$fail = 0
function Expect([string[]]$Req, [string[]]$Left) {
    $got = @(Select-NotRequiredFeatures $bad $Req)
    if (($got -join ',') -ne ($Left -join ',')) { $script:fail++; [Console]::Out.WriteLine("FAILED: RequiredApps '$($Req -join "', '")' left '$($got -join ',')', want '$($Left -join ',')'") } }
Expect @('feature:TelnetClient') @('SMB1Protocol', 'TFTP', 'Printing-Foundation-LPDPrintService', 'SNMP')
Expect @('Telnet Client') @('SMB1Protocol', 'TFTP', 'Printing-Foundation-LPDPrintService', 'SNMP')
Expect @('feature: telnetclient', 'ExampleApp') @('SMB1Protocol', 'TFTP', 'Printing-Foundation-LPDPrintService', 'SNMP')
Expect @('feature:Printing-Foundation-LPDPrintService') @('SMB1Protocol', 'TelnetClient', 'TFTP', 'SNMP')
Expect @('Windows feature: SNMP') @('SMB1Protocol', 'TelnetClient', 'TFTP', 'Printing-Foundation-LPDPrintService')
# an ordinary program name, or a word inside a feature's name, keeps nothing
Expect @('ExampleApp', 'Telnet', 'TFTP Client') @('SMB1Protocol', 'TelnetClient', 'TFTP', 'Printing-Foundation-LPDPrintService', 'SNMP')
Expect @() $bad
if ($fail) { exit 1 }
[Console]::Out.WriteLine('PASSED: a feature the README requires stays; the rest of the feature list is untouched')
