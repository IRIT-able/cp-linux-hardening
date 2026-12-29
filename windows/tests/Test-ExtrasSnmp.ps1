# Check of SnmpSettings in CP-Extras.ps1: with SNMP installed, communities, permitted managers and trap destinations that neither
# SnmpKeep nor a README sentence about SNMP names go, a kept community that may write becomes READ ONLY (unless SnmpKeep.Write or the
# README asks for write), authentication traps go on and the running service is restarted. Where nothing present is named, the list
# is only reported. Without SNMP nothing is found.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasSnmp.ps1   (no admin rights; stand-in registry, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name) [pscustomobject]@{ Name = $Name; Status = 'Running' } }
function Restart-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$Force) $script:Did.Add("run Restart-Service $Name") }
$script:Readme = ''
function Get-ReadmeText { $script:Readme }
$p = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters'
function New-Snmp {
    Reset-Test
    Add-Reg $p @{ EnableAuthenticationTraps = 0 }
    Add-Reg "$p\ValidCommunities" @{ monitor = 8; extra = 4 }
    Add-Reg "$p\PermittedManagers" @{ '1' = 'localhost'; '2' = '198.51.100.7' }
    Add-Reg "$p\TrapConfiguration\monitor" @{ '1' = '192.0.2.5'; '2' = '198.51.100.7' }
}
function Get-Names([string]$Key) { @($script:Reg[(ConvertTo-RegName $Key)].Keys | Sort-Object) -join ',' }

# nothing named: only reported, but write rights and authentication traps are fixed
New-Snmp; $Cfg.SnmpKeep = @{}
$f = Find-Extra SnmpSettings
Check ($f.Count -eq 7) "nothing named: a community reported, one that may write, 2 managers, 2 traps, authentication traps ($($f.Count)): $($f -join ' / ')"
Repair-Extra SnmpSettings
Check ((Get-Names "$p\ValidCommunities") -eq 'extra,monitor' -and (Get-Names "$p\PermittedManagers") -eq '1,2' -and (Get-Names "$p\TrapConfiguration\monitor") -eq '1,2') 'nothing named: nothing removed'
Check ((Get-Reg "$p\ValidCommunities" 'monitor') -eq 4) "nothing named: the community that may write is READ ONLY: $(Get-Reg "$p\ValidCommunities" 'monitor')"
Check ((Get-Reg $p 'EnableAuthenticationTraps') -eq 1) 'authentication traps on'
Check (Test-Did '^run Restart-Service SNMP') 'the running service is restarted'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"

# the config names what stays
New-Snmp; $Cfg.SnmpKeep = @{ Communities = @('monitor'); Managers = @('localhost'); Traps = @('192.0.2.5') }
Repair-Extra SnmpSettings
Check ((Get-Names "$p\ValidCommunities") -eq 'monitor') "config: the other community goes: $(Get-Names "$p\ValidCommunities")"
Check ((Get-Reg "$p\ValidCommunities" 'monitor') -eq 4) 'config: the kept community is READ ONLY'
Check ((Get-Reg "$p\PermittedManagers" '1') -eq 'localhost' -and -not (Get-Reg "$p\PermittedManagers" '2')) "config: only localhost may ask: $(Get-Names "$p\PermittedManagers")"
Check ((Get-Names "$p\TrapConfiguration\monitor") -eq '1') "config: only the named trap destination stays: $(Get-Names "$p\TrapConfiguration\monitor")"
$f = Find-Extra SnmpSettings; Check (-not $f) "config: a second look finds nothing: $($f -join ' / ')"

# the README names the community (with write rights), the manager and the trap destination
New-Snmp; $Cfg.SnmpKeep = @{}
$script:Readme = 'The ExampleCo network monitor at 192.0.2.5 reads this server over SNMP with the community monitor, which must be able to write. Traps go to 192.0.2.5. The localhost manager stays.'
Repair-Extra SnmpSettings
Check ((Get-Names "$p\ValidCommunities") -eq 'monitor' -and (Get-Reg "$p\ValidCommunities" 'monitor') -eq 8) "README: the community stays with write rights: $(Get-Names "$p\ValidCommunities") = $(Get-Reg "$p\ValidCommunities" 'monitor')"
Check ((Get-Names "$p\PermittedManagers") -eq '1' -and (Get-Names "$p\TrapConfiguration\monitor") -eq '1') "README: only the named manager and trap destination stay: $(Get-Names "$p\PermittedManagers") / $(Get-Names "$p\TrapConfiguration\monitor")"
$script:Readme = ''

# SNMP not installed
Reset-Test; $f = Find-Extra SnmpSettings; Check (-not $f) "no SNMP: nothing found: $($f -join ' / ')"
$Cfg.SnmpKeep = @{}
Complete-Test 'SNMP: unnamed communities, managers and trap destinations go (only reported when nothing is named), write rights become READ ONLY, authentication traps on'
