# Check of CP-Domain.ps1's domain controller values: DNS MaxCacheTtl at most one day (a shorter one stays), DNS EventLogLevel all
# events (4), the KDC's DefaultDomainSupportedEncTypes AES only (0x18) unless KeepProtocols keeps RC4 (the run says so), and the
# domain's msDS-LogonTimeSyncInterval set to 14 when it is unset or longer (a shorter one stays).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcValuesMore.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Domain = (Join-Path (Split-Path $PSScriptRoot) 'CP-Domain.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Domain, [ref]$null, [ref]$null)
foreach ($n in 'Set-DcReadmeValues', 'Set-DcLogonTimeSync') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { [Console]::Out.WriteLine("FAILED: no function $n"); exit 1 } }
. ([scriptblock]::Create($ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$DcReadmeValues' }, $true).Extent.Text))
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$script:Did = [Collections.Generic.List[string]]::new(); $script:Reg = @{}
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$Name, [Parameter(ValueFromRemainingArguments)]$Rest)
    $k = $script:Reg[$Path]; if (-not $k -or -not $k.ContainsKey($Name)) { return $null }; [pscustomobject]@{ $Name = $k[$Name] } }
function Set-Reg($Path, $Name, $Value, $Label) { $script:Did.Add("$Name=$Value") }
function Get-Service { 'DNS' }; function Restart-Service { }
function Warn($m) { $script:Did.Add("warn $m") }; function Ok($m) { $script:Did.Add("ok $m") }; function Say { }
function Invoke-AsSystem { throw 'reached Invoke-AsSystem' }
$dns = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
function Run($Cfg) { $script:Did.Clear(); $script:Cfg = $Cfg; Set-DcReadmeValues; $script:Did -join ' | ' }
$script:Reg = @{ $dns = @{ MaxCacheTtl = 604800; EventLogLevel = 2 } }
$got = Run @{ DcSettings = @() }
foreach ($w in 'MaxCacheTtl=86400', 'EventLogLevel=4', 'DefaultDomainSupportedEncTypes=24') { if (-not $got.Contains($w)) { throw "missing '$w' in: $got" } }
$script:Reg = @{ $dns = @{ MaxCacheTtl = 3600 } }
$got = Run @{ DcSettings = @() }; if (-not $got.Contains('MaxCacheTtl=3600')) { throw "a shorter MaxCacheTtl was not kept: $got" }
$got = Run @{ DcSettings = @(); KeepProtocols = @('RC4') }
if ($got -match 'DefaultDomainSupportedEncTypes' -or -not $got.Contains('ok Kept RC4 for Kerberos (config)')) { throw "KeepProtocols RC4 not honoured: $got" }
function Get-ADDomain { [CmdletBinding()] param() [pscustomobject]@{ DistinguishedName = 'DC=example,DC=test' } }
function Get-ADObject { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Properties) [pscustomobject]@{ 'msDS-LogonTimeSyncInterval' = $script:Sync } }
function Set-ADObject { [CmdletBinding()] param([Parameter(Position = 0)]$Identity, $Replace) $script:Did.Add("set $($Replace.Keys)=$($Replace.Values)") }
foreach ($c in @(@($null, $true), @(60, $true), @(7, $false), @(14, $false))) {
    $script:Did.Clear(); $script:Sync = $c[0]; Set-DcLogonTimeSync
    $set = [bool](@($script:Did) -contains 'set msDS-LogonTimeSyncInterval=14')
    if ($set -ne $c[1]) { throw "msDS-LogonTimeSyncInterval '$($c[0])': set=$set, wanted $($c[1]) ($($script:Did -join ' | '))" } }
'DC values: DNS cache TTL and event level, Kerberos AES only unless RC4 is kept, last sign-in sync at most 14 days'
