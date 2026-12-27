# Check of Set-DcReadmeValues in CP-Domain.ps1: the domain controller values the config's DcSettings names are set, a stronger
# value already there stays, DNS restarts only when one of its values changed, an unknown name is reported, and nothing is set
# without the list.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcReadmeValues.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Domain = (Join-Path (Split-Path $PSScriptRoot) 'CP-Domain.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Domain, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Set-DcReadmeValues' }, $true)
$a = $ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$DcReadmeValues' }, $true)
if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }; if ($a) { . ([scriptblock]::Create($a.Extent.Text)) }
$script:Did = [Collections.Generic.List[string]]::new(); $script:Reg = @{}
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$Name, [Parameter(ValueFromRemainingArguments)]$Rest)
    $k = $script:Reg[$Path]; if (-not $k -or -not $k.ContainsKey($Name)) { return $null }; [pscustomobject]@{ $Name = $k[$Name] } }
function Set-Reg($Path, $Name, $Value, $Label) { $script:Did.Add("$Name=$Value") }
function Get-Service { 'DNS' }; function Restart-Service { $script:Did.Add('restart DNS') }
function Warn($m) { $script:Did.Add("warn $m") }; function Ok($m) { }
$nl = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $kdc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'; $dns = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
function Invoke-Values($List) { $script:Did.Clear(); $script:Cfg = @{ DcSettings = $List }; if (Get-Command Set-DcReadmeValues -ErrorAction SilentlyContinue) { Set-DcReadmeValues }; $script:Did -join ' | ' }
$script:Reg = @{ $nl = @{ RequireSeal = 0 }; $kdc = @{ StrongCertificateBindingEnforcement = 0 }; $dns = @{ SocketPoolSize = 4000; EnableVersionQuery = 1 } }
$got = Invoke-Values @('NetlogonRequireSeal', 'KdcStrongCertMapping', 'KdcPacSignature', 'SchannelCertMapping', 'StrictReplication', 'LdapBindLogging', 'DnsSocketPool', 'DnsHideVersion', 'NoSuchName')
foreach ($w in 'RequireSeal=2', 'StrongCertificateBindingEnforcement=2', 'KrbtgtFullPacSignature=3', 'CertificateMappingMethods=24', 'Strict Replication Consistency=1', '16 LDAP Interface Events=2',
    'SocketPoolSize=4000', 'EnableVersionQuery=0', 'restart DNS', "warn config: DcSettings 'NoSuchName' is not known") { if (-not $got.Contains($w)) { throw "missing '$w' in: $got" } }
$script:Reg = @{ $dns = @{ SocketPoolSize = 3000 } }
$got = Invoke-Values @('DnsSocketPool'); if ($got -ne 'SocketPoolSize=3000') { throw "a DNS value already right: $got" }
$got = Invoke-Values @(); if ($got) { throw "without DcSettings: $got" }
'Domain controller README values: set by name, a stronger value stays, DNS restarts only for a change'
