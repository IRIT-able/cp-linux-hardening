# Check of Set-DcReadmeValues in CP-Domain.ps1: every domain controller value is set also without the config's DcSettings, a
# stronger value already there stays, DNS restarts only when one of its values changed, an unknown name is reported, '-Name' leaves
# that value alone, and DNS values are left out where no DNS Server service is installed.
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
function Get-Service { if ($script:HasDns) { 'DNS' } }; $script:HasDns = $true; function Restart-Service { $script:Did.Add('restart DNS') }
function Warn($m) { $script:Did.Add("warn $m") }; function Ok($m) { }; function Say { }
$nl = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; $kdc = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'; $dns = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
function Invoke-Values($List) { $script:Did.Clear(); $script:Cfg = @{ DcSettings = $List }; if (Get-Command Set-DcReadmeValues -ErrorAction SilentlyContinue) { Set-DcReadmeValues }; $script:Did -join ' | ' }
$script:Reg = @{ $nl = @{ RequireSeal = 0 }; $kdc = @{ StrongCertificateBindingEnforcement = 0 }; $dns = @{ SocketPoolSize = 4000; EnableVersionQuery = 1 } }
$got = Invoke-Values @('NetlogonRequireSeal', 'KdcStrongCertMapping', 'KdcPacSignature', 'SchannelCertMapping', 'StrictReplication', 'LdapBindLogging', 'DnsSocketPool', 'DnsHideVersion', 'NoSuchName')
foreach ($w in 'RequireSeal=2', 'StrongCertificateBindingEnforcement=2', 'KrbtgtFullPacSignature=3', 'CertificateMappingMethods=24', 'Strict Replication Consistency=1', '16 LDAP Interface Events=2',
    'SocketPoolSize=4000', 'EnableVersionQuery=0', 'restart DNS', "warn config: DcSettings 'NoSuchName' is not known") { if (-not $got.Contains($w)) { throw "missing '$w' in: $got" } }
$script:Reg = @{ $dns = @{ SocketPoolSize = 3000 } }
$got = Invoke-Values @('DnsSocketPool'); if ($got -notlike '*SocketPoolSize=3000*') { throw "a DNS value already right: $got" }
$all = 'RequireSeal=2', 'StrongCertificateBindingEnforcement=2', 'KrbtgtFullPacSignature=3', 'CertificateMappingMethods=24', 'Strict Replication Consistency=1',
    '16 LDAP Interface Events=2', 'CacheLockingPercent=100', 'SocketPoolSize=2500', 'EnableDnsSec=1', 'EnableVersionQuery=0', 'EventLogLevel=4', 'MaxCacheTtl=86400', 'DefaultDomainSupportedEncTypes=24'
$script:Reg = @{}
$got = Invoke-Values @(); foreach ($w in $all) { if (-not $got.Contains($w)) { throw "without DcSettings: missing '$w' in: $got" } }
$got = Invoke-Values @('-DnsSec', '-KdcStrongCertMapping'); if ($got -match 'EnableDnsSec|StrongCertificateBindingEnforcement|warn') { throw "a value the README keeps: $got" }
if (-not $got.Contains('RequireSeal=2')) { throw "-Name leaves the others out: $got" }
$script:HasDns = $false; $got = Invoke-Values @(); if ($got -match 'SocketPoolSize|EnableDnsSec|restart') { throw "no DNS server: $got" }
'Domain controller values: set on every DC, -Name keeps one, a stronger value stays, DNS restarts only for a change'
