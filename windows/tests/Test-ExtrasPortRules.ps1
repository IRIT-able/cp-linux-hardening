# Check of PortRules in CP-Extras.ps1: rules for a port, a range, every port or from Group Policy are found, Windows' own are not, and
# the port of a README service or program stays open.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasPortRules.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$local = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'; $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'
$in = 'v2.31|Action=Allow|Active=TRUE|Dir=In|'
function Remove-NetFirewallRule { [CmdletBinding()] param($Name) if ($Name -ne 'stuck') { $script:Reg[$local].Remove($Name) } }
function Get-NetFirewallRule { [CmdletBinding()] param($DisplayName) if ($script:New -contains $DisplayName) { $DisplayName } }
function New-NetFirewallRule { [CmdletBinding()] param($DisplayName, $Direction, $Protocol, $LocalPort, $Action) if ($script:NoNew) { Write-Error 'refused'; return }; $script:New += $DisplayName; $script:Did.Add("open $Protocol/$LocalPort") }
function Get-CimInstance { [CmdletBinding()] param($Class) [pscustomobject]@{ Name = 'sshd'; ProcessId = 70 }; [pscustomobject]@{ Name = 'Example'; ProcessId = 80 } }
function Get-Process { [CmdletBinding()] param() [pscustomobject]@{ Id = 90; Name = 'gamesrv'; Path = 'C:\Program Files\Example Game Server\gamesrv.exe' }; [pscustomobject]@{ Id = 91; Name = 'nc'; Path = 'C:\x\nc.exe' } }
function Get-NetTCPConnection { [CmdletBinding()] param($State) foreach ($c in @(@(70, 2222), @(80, 4444), @(90, 7777), @(91, 5555))) { [pscustomobject]@{ OwningProcess = $c[0]; LocalPort = $c[1] } } }
function Get-NetUDPEndpoint { [CmdletBinding()] param() }
$needed = @{ ssh = "${in}Protocol=6|LPort=22|Name=OpenSSH Server (sshd)|"; ssh2 = "${in}Protocol=6|LPort=2222|Name=SSH other port|"; game = "${in}Protocol=6|LPort=7777|Name=Game|" }
$stock = @{ grp = "${in}Protocol=6|LPort=5000|EmbedCtxt=@x.dll,-1|Name=Grouped|"; app = "${in}Protocol=6|LPort=5001|App=C:\a.exe|Name=App|"; store = "${in}LUOwn=S-1-5-21-1|AppPkgId=S-1-15-2-1|Name=Store app|"
    icmp = "${in}Protocol=1|Name=Ping|"; out = 'v2.31|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|LPort=4444|Name=Out|'; own = "${in}Protocol=6|LPort=80|Name=CP - IIS HTTP/HTTPS|" }
$planted = @{ PSone = "${in}Protocol=6|LPort=4444|Name=Sync helper|"; range = "${in}Protocol=17|LPort2_10=4000-5000|Name=Range|"; list = "${in}Protocol=6|LPort=80|LPort=4445|Name=List|" }
$wide = @{ all = "${in}Protocol=6|LPort2_10=1-65535|Name=Wide|"; anytcp = "${in}Protocol=6|Name=Any TCP|"; any = "${in}Name=Any|" }
function Set-Rules { Reset-Test; Add-Reg $local; Add-Reg $policy; foreach ($t in $needed, $stock, $planted, $wide) { Add-Reg $local $t }; Add-Reg $policy @{ pol = "${in}Protocol=6|LPort=4446|Name=Policy rule|" }; $script:New = @(); $script:NoNew = $false }

$GoodServices = 'MpsSvc', 'Dnscache', 'sshd'; $Cfg.CriticalServices = @('SSH'); $Cfg.RequiredApps = @('Example Game Server')
Set-Rules; $f = Find-Extra PortRules
foreach ($n in 'Sync helper', 'Range', 'List', 'Wide', 'Any TCP', 'Any', 'Policy rule') { Check ($f -match "^$n   port") "found: $n" }
foreach ($n in 'Grouped', 'App', 'Store app', 'Ping', 'Out', 'CP - IIS') { Check (-not ($f -match "^$n")) "not found, it is normal: $n" }
Check ($f -match '^List   port 80,4445 ') 'every port of a rule is shown'
Repair-Extra PortRules
foreach ($k in @($needed.Keys) + @($stock.Keys)) { Check (Get-Reg $local $k) "kept: $k" }
foreach ($k in @($planted.Keys) + @($wide.Keys)) { Check (-not (Get-Reg $local $k)) "removed: $k" }
Check (-not (Get-Reg $policy 'pol')) 'the rule from Group Policy is removed'
Check (((@($script:Did) -match '^open' | Sort-Object) -join ',') -eq 'open TCP/22,open TCP/2222,open TCP/7777') 'the ports the wide rules opened for required services are opened alone, once'
Check (Test-Did '^! .*OpenSSH Server.*needed by sshd') 'a kept rule is reported with the reason'
# the ports cannot be opened alone, or the rule cannot be removed
Set-Rules; $script:NoNew = $true; Add-Reg $local @{ stuck = "${in}Protocol=6|LPort=4447|Name=Stuck|" }; Repair-Extra PortRules
Check ((Get-Reg $local 'all') -and -not (Get-Reg $local 'PSone')) 'a wide rule stays when the required port cannot be opened on its own'
Check ((Test-Did "^! .*'Stuck'") -and -not (Test-Did "^\+ .*'Stuck'")) 'a rule that is still there is not called removed'
# the DNS server's own random ports, a service that only starts the program that listens, and one that only this computer reaches
function Get-CimInstance { [CmdletBinding()] param($Class) if ($Class -eq 'Win32_Process') { [pscustomobject]@{ ProcessId = 301; ParentProcessId = 300 }; [pscustomobject]@{ ProcessId = 401; ParentProcessId = 70 }; return }
    foreach ($s in @(@('DNS', 70, 'C:\Windows\System32\dns.exe'), @('dbwrap', 300, '"C:\Program Files\Example DB\ctl.exe"'), @('localdb', 310, 'C:\Program Files\Example\l.exe'))) { [pscustomobject]@{ Name = $s[0]; ProcessId = $s[1]; PathName = $s[2] } } }
function Get-NetTCPConnection { [CmdletBinding()] param($State) foreach ($c in @(@(70, 53, '::'), @(301, 5432, '::'), @(310, 3306, '127.0.0.1'), @(401, 6666, '0.0.0.0'))) { [pscustomobject]@{ OwningProcess = $c[0]; LocalPort = $c[1]; LocalAddress = $c[2] } } }
function Get-NetUDPEndpoint { [CmdletBinding()] param() foreach ($i in 0..2499) { [pscustomobject]@{ OwningProcess = 70; LocalPort = 50000 + $i; LocalAddress = '0.0.0.0' } } }
$GoodServices = 'DNS', 'dbwrap', 'localdb'; $Cfg.Shares = @(@{ Name = 'Handbook'; Path = 'C:\Shares\Handbook' })
Set-Rules; Add-Reg $local @{ db = "${in}Protocol=6|LPort=5432|Name=Database|"; smb = "${in}Protocol=6|LPort=445|Name=Files|"; ldb = "${in}Protocol=6|LPort=3306|Name=Local database|"; odd = "${in}Protocol=6|LPort=6666|Name=Odd|" }; Repair-Extra PortRules
Check (((@($script:Did) -match '^open' | Sort-Object) -join ',') -eq 'open TCP/139,open TCP/445,open TCP/53,open TCP/5432,open UDP/53') "only the ports somebody connects to are opened: $((@($script:Did) -match '^open' | Select-Object -First 9) -join ',')"
Check ((Get-Reg $local 'db') -and (Get-Reg $local 'smb') -and -not (Get-Reg $local 'ldb') -and -not (Get-Reg $local 'odd')) 'the database behind a wrapper service and README shares keep their rule'
# without a config (the forensics report loads this file alone)
$Cfg = $null; Set-Rules; Check (@(Find-Extra PortRules).Count -eq 10) 'the report lists all of them without a config'
Complete-Test 'Port rules: ranges, open-everything and policy rules found; ports of required services stay open'
