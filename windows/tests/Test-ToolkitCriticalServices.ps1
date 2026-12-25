# CriticalServices may hold a keyword, the service's own name or its display name: the service, its Windows feature and that
# feature's parent all stay. A domain controller keeps DNS and the directory services whatever the README names.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitCriticalServices.ps1   (no admin rights; stand-in cmdlets, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Critical services: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-crit-$PID"; [void][IO.Directory]::CreateDirectory($TestDrive)
. $P\Common.ps1; $Src = Get-ToolkitSource; . ([scriptblock]::Create($Src)); Set-TestRoots $TestDrive
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name) @($script:Svcs | Where-Object { -not $Name -or $_.Name -eq $Name }) }
$script:Svcs = @(@('Spooler', 'Print Spooler'), @('W3SVC', 'World Wide Web Publishing Service'), @('sshd', 'OpenSSH SSH Server'), @('DNS', 'DNS Server'), @('ftpsvc', 'Microsoft FTP Service'), @('NTDS', 'Active Directory Domain Services'),
    @('Apache2.4', 'Apache HTTP Server 2.4'), @('RptSrv', 'Report Server'), @('dbmain', 'Contoso DB main'), @('dbcopy', 'Contoso DB copy'), @('LanmanServer', 'Server') | ForEach-Object { [pscustomobject]@{ Name = $_[0]; DisplayName = $_[1]; Status = 'Running'; StartType = 'Automatic' } })
function Load($c) {   # a fresh toolkit, then the config
    . ([scriptblock]::Create($Src)); Initialize-Toolkit; $script:IsDC = [bool]$c.Dc; $c.Remove('Dc'); $script:KeepBindings = @('ms_msclient')
    Use-CpConfig (New-ConfigFile (@{ Admins = @('alice') } + $c))
}
try {
    foreach ($c in @(
        @('FTP', '^IIS-(FTP|WebServerRole$)'), @('ftpsvc', '^IIS-(FTP|WebServerRole$)'), @('Microsoft FTP Service', '^IIS-(FTP|WebServerRole$)'),
        @('W3SVC', '^IIS-WebServer'), @('IIS', '^IIS-WebServer'), @('World Wide Web Publishing Service', '^IIS-WebServer'), @('Web Server (IIS)', '^IIS-WebServer'), @('FTP (File Transfer Protocol)', '^IIS-(FTP|WebServerRole$)'), @('Line Printer Daemon (LPD)', 'LPD'),
        @('LPD', 'LPD'), @('LPDSVC', 'LPD'), @('TlntSvr', '^TelnetServer$'))) {
        Load @{ CriticalServices = @($c[0]) }
        $bad = @($script:BadFeatures -match $c[1]); if ($bad) { throw "'$($c[0])' critical, but these features would go: $($bad -join ', ')" }
        if ($script:BadFeatures -notcontains 'SMB1Protocol') { throw "'$($c[0])': the rest of the feature list is gone" }
    }
    Load @{ CriticalServices = @('w3svc') }; if (-not $script:IisCritical) { throw 'W3SVC did not make IIS critical' }
    Load @{ CriticalServices = @('IIS') }; if ($script:BadFeatures -notcontains 'IIS-FTPServer') { throw 'IIS alone must not keep FTP' }
    foreach ($n in 'Remote Desktop (RDP)', 'Remote Desktop Protocol') { Load @{ CriticalServices = @($n) }; if ($script:Cfg.RemoteDesktop -ne 'required') { throw "'$n' did not make Remote Desktop required" } }
    Load @{ CriticalServices = @('TermService') }; if ($script:Cfg.RemoteDesktop -ne 'required') { throw 'TermService did not make Remote Desktop required' }

    foreach ($c in @(@('Print Spooler', 'Spooler'), @('World Wide Web Publishing Service', 'W3SVC'), @('OpenSSH Server', 'sshd'), @('DNS Server', 'DNS'), @('spooler', 'Spooler'), @('Apache', 'Apache2.4'), @('Report Server', 'RptSrv'))) {
        Load @{ CriticalServices = @($c[0]) }
        if ($script:BadServices.Contains($c[1]) -or $script:GoodServices -notcontains $c[1]) { throw "'$($c[0])' does not protect $($c[1])" }
    }
    $svc = { param($n, $d, $p) [pscustomobject]@{ Name = $n; DisplayName = $d; PathName = $p; ServiceType = 'Own Process' } }
    Load @{ CriticalServices = @('Apache') }; if (Test-SuspectService (& $svc 'Apache2.4' 'Apache HTTP Server 2.4' '"C:\Apache24\bin\httpd.exe" -k runservice')) { throw 'the critical Apache2.4 would be removed' }
    Load @{ CriticalServices = @('Contoso DB') }
    if ((Test-SuspectService (& $svc 'dbmain' 'Contoso DB main' 'C:\Db\main.exe')) -or -not ($Out -match "fits 2 services")) { throw 'a name that fits two services: not both kept, or no word about it' }
    if (-not (Test-SuspectService (& $svc 'upd' 'Updater' 'C:\ProgramData\upd.exe'))) { throw 'an unnamed service outside Windows is no longer suspect' }
    Load @{ CriticalServices = @('NoSuchService') }; if (-not ($Out -match 'matches no service on this machine')) { throw 'no warning for a critical service that does not exist' }

    # domain controller
    Load @{ Dc = $true; CriticalServices = @('RDP') }
    if ($script:BadServices.Contains('DNS') -or $script:GoodServices -notcontains 'NTDS') { throw 'domain controller: DNS / NTDS not protected' }
    Load @{ CriticalServices = @('RDP') }; if (-not $script:BadServices.Contains('DNS')) { throw 'DNS kept on a machine that is no domain controller' }

    # a share to keep needs the Server service and its network binding
    foreach ($c in @{ KeepShares = @('Dept') }, @{ FileSharing = 'required' }, @{ KeepShares = @('Dept'); FileSharing = 'off' }) {
        $n = ($c.Keys | Sort-Object) -join '+'; Load $c
        if ($script:KeepBindings -notcontains 'ms_server' -or $script:GoodServices -notcontains 'LanmanServer' -or $script:Cfg.FileSharing -eq 'off') { throw "$n does not keep file sharing" }
    }
    Load @{ FileSharing = 'off' }; if ($script:Cfg.FileSharing -ne 'off') { throw "FileSharing = 'off' ignored without a share" }
    'Critical services: keywords, service names and display names protect the service and its Windows features; a domain controller keeps DNS'
} finally { [IO.Directory]::Delete($TestDrive, $true) }
