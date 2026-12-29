# Check of the FtpUsers fix of CP-Extras.ps1 on what the README gives a FileZilla Server 1.x login (users.xml): FtpReadOnly makes its
# mount points read only, FtpNetworks sets allowed_ips when they are empty or wider (a narrower list stays), FtpMaxSessions lowers an
# unlimited or higher session limit, FtpDisabled turns a login off and keeps it, and a README login without a password gets one from
# filezilla-server-crypt.exe (here a stand-in script; off Windows a sh script, on Windows a .cmd) - or, with no such tool, a red line
# and nothing. A mount whose new_native_path is a parent of the folder the README gives is narrowed to it (by a README path, or by the
# one subfolder on disk named like the FTP path). The file is copied first; a second look finds nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFtpSettings.ps1   (no admin rights; files in the temp folder)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $oldPf = $env:ProgramFiles; $oldPf86 = ${env:ProgramFiles(x86)}
$env:ProgramData = Join-Path $Tmp 'pd'; $env:ProgramFiles = Join-Path $Tmp 'pf'; ${env:ProgramFiles(x86)} = Join-Path $Tmp 'pf86'
$new = Join-Path "$env:ProgramData\filezilla-server" 'users.xml'
$base = Join-Path $Tmp 'Data'; $reports = Join-Path (Join-Path $base 'Shared') 'Reports'; [void][IO.Directory]::CreateDirectory($reports); [void][IO.Directory]::CreateDirectory((Join-Path $base 'Other'))
function U([string]$Name, [string]$Body, [string]$On = 'true') { "`t<user name=`"$Name`" enabled=`"$On`">`r`n$Body`t</user>`r`n" }
function P([string]$H) { "`t`t<password index=`"1`">`r`n`t`t`t<hash>$H</hash>`r`n`t`t`t<salt>s</salt>`r`n`t`t`t<iterations>100000</iterations>`r`n`t`t</password>`r`n" }
$newText = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`" ?>`r`n<filezilla xmlns:fz=`"https://filezilla-project.org`" xmlns=`"https://filezilla-project.org`">`r`n" +
    (U 'alice' ("`t`t<mount_point tvfs_path=`"/reports`" access=`"1`" native_path=`"`" new_native_path=`"$base`" recursive=`"2`" flags=`"0`" />`r`n`t`t<allowed_ips></allowed_ips>`r`n`t`t<disallowed_ips></disallowed_ips>`r`n" +
        "`t`t<session_count_limit>unlimited</session_count_limit>`r`n`t`t<description></description>`r`n" + (P 'a1'))) +
    (U 'bob' ("`t`t<mount_point tvfs_path=`"/`" access=`"1`" native_path=`"`" new_native_path=`"C:\ExampleCo\Pub`" recursive=`"2`" flags=`"0`" />`r`n`t`t<allowed_ips>0.0.0.0/0</allowed_ips>`r`n" +
        "`t`t<session_count_limit>5</session_count_limit>`r`n`t`t<password index=`"0`" />`r`n")) +
    (U 'carol' ("`t`t<mount_point tvfs_path=`"/incoming`" access=`"0`" native_path=`"`" new_native_path=`"C:\ExampleCo\In`" recursive=`"2`" flags=`"0`" />`r`n`t`t<allowed_ips>192.0.2.5</allowed_ips>`r`n" +
        "`t`t<session_count_limit>1</session_count_limit>`r`n" + (P 'c1'))) +
    (U 'dave' ("`t`t<mount_point tvfs_path=`"/scans`" access=`"1`" native_path=`"`" new_native_path=`"C:\ExampleCo`" recursive=`"2`" flags=`"0`" />`r`n" + (P 'd1'))) + "</filezilla>`r`n"
function Set-Files { [void][IO.Directory]::CreateDirectory((Split-Path $new)); [IO.File]::WriteAllText($new, $newText) }
function Get-CimInstance { }; function Get-Service { }; function Start-Sleep { }
function Copy-ExtraFile([string]$File) { $script:Did.Add("copy $File"); "copy of $File" }
function Get-ReadmeText { "Our clerk dave sends the scans by FTP to C:\ExampleCo\Shared\Scans every night." }
# the stand-in crypt tool: reads the password from its input, prints a hash that says how long it was
if ($onWindows) { $crypt = Join-Path $Tmp 'crypt.cmd'; [IO.File]::WriteAllText($crypt, "@echo off`r`nset /p p=`r`nif not `"%1`"==`"pw`" exit /b 3`r`necho --pw@index=1 --pw.hash=H24 --pw.salt=S1 --pw.iterations=100000`r`n"); $ExtraFzCrypt = $crypt }
else { $crypt = Join-Path "$env:ProgramFiles\FileZilla Server" 'filezilla-server-crypt.exe'; [void][IO.Directory]::CreateDirectory((Split-Path $crypt))
    [IO.File]::WriteAllText($crypt, "#!/bin/sh`nread -r p`n[ `"`$1`" = pw ] || exit 3`necho `"--pw@index=1 --pw.hash=H`${#p} --pw.salt=S1 --pw.iterations=100000`"`n"); & chmod +x $crypt }
function Get-U($X, $Name) { @($X.filezilla.user | Where-Object { $_.name -eq $Name })[0] }
try {
    Set-Files
    $Cfg.Users = @('carol', 'dave'); $Cfg.Admins = @('alice'); $Cfg.FtpUsers = @(); $Cfg.FtpDisabled = @('bob')
    $Cfg.FtpFolders = @{ alice = @('/reports'); dave = @('/scans') }; $Cfg.FtpReadOnly = @('alice', 'carol')
    $Cfg.FtpNetworks = @{ alice = '192.0.2.0/24'; bob = '192.0.2.0/24'; carol = '192.0.2.0/24' }; $Cfg.FtpMaxSessions = 2
    $f = @(Find-Extra 'FtpUsers')
    Check (@($f -match 'login alice mount point /reports may write .*FtpReadOnly').Count -eq 1 -and -not @($f -match 'carol mount point')) "read only: $($f -join ' / ')"
    Check (@($f -match 'login (alice|bob) may connect from (anywhere|0\.0\.0\.0/0) - the README gives 192\.0\.2\.0/24').Count -eq 2 -and -not @($f -match 'carol may connect')) "networks: $($f -join ' / ')"
    Check (@($f -match 'login (alice|bob) session limit (unlimited|5) - the README gives at most 2').Count -eq 2 -and -not @($f -match 'carol session')) "sessions: $($f -join ' / ')"
    Check (@($f -match 'login bob is enabled - the README says it is off').Count -eq 1 -and @($f -match 'login bob has no password \(the fix gives').Count -eq 1 -and -not @($f -match 'bob - not in the README')) "bob: $($f -join ' / ')"
    Check (@($f -match 'login alice mount point /reports -> .*Data \(wider than .*Reports\)').Count -eq 1 -and @($f -match 'login dave mount point /scans -> C:\\ExampleCo \(wider .*C:\\ExampleCo\\Shared\\Scans\)').Count -eq 1) "narrow: $($f -join ' / ')"
    Repair-Extra 'FtpUsers'
    $t = [IO.File]::ReadAllText($new); $x = [xml]$t
    $a = Get-U $x 'alice'; $b = Get-U $x 'bob'; $c = Get-U $x 'carol'; $d = Get-U $x 'dave'
    Check ($a.mount_point.access -eq '0' -and $a.mount_point.new_native_path -eq $reports -and $a.mount_point.native_path -eq '' -and $a.allowed_ips -eq '192.0.2.0/24' -and $a.session_count_limit -eq '2') "alice after: $($a.OuterXml)"
    Check ($b.enabled -eq 'false' -and $b.allowed_ips -eq '192.0.2.0/24' -and $b.session_count_limit -eq '2' -and $b.password.index -eq '1' -and $b.password.hash -eq 'H24' -and $b.password.salt -eq 'S1' -and $b.password.iterations -eq '100000') "bob after: $($b.OuterXml)"
    Check ($c.allowed_ips -eq '192.0.2.5' -and $c.session_count_limit -eq '1' -and $c.mount_point.access -eq '0' -and $c.password.hash -eq 'c1') "carol changed: $($c.OuterXml)"
    Check ($d.mount_point.new_native_path -eq 'C:\ExampleCo\Shared\Scans' -and $d.session_count_limit -eq '2') "dave after: $($d.OuterXml)"
    Check ($t.StartsWith('<?xml') -and $t -match "`r`n`t<user name=`"carol`"" -and (Test-Did '^copy .*users\.xml') -and -not (Test-Did '--pw|CRASH')) "layout, copy or log: $t"
    Check (-not @(Find-Extra 'FtpUsers')) "a second look still finds: $(@(Find-Extra 'FtpUsers') -join ' / ')"
    # no crypt tool: a red line, no password, the rest still done
    Set-Files; if ($onWindows) { $ExtraFzCrypt = Join-Path $Tmp 'none.cmd' } else { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $crypt -Force }
    function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor) $script:Did.Add("host $ForegroundColor $Object") }
    Repair-Extra 'FtpUsers'; Microsoft.PowerShell.Management\Remove-Item Function:\Write-Host
    $b = Get-U ([xml][IO.File]::ReadAllText($new)) 'bob'
    Check ((Test-Did '^host Red .*login bob has no password and filezilla-server-crypt\.exe was not found') -and $b.password.index -eq '0' -and $b.enabled -eq 'false') "no crypt tool: $($b.OuterXml)"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd; $env:ProgramFiles = $oldPf; ${env:ProgramFiles(x86)} = $oldPf86 }
Complete-Test 'FtpSettings: FileZilla Server 1.x logins get what the README gives them (read only, networks, session limit, off, a password) and a mount on a parent folder is narrowed'
