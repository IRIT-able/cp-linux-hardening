# Check of the FtpUsers finding of CP-Extras.ps1: FileZilla Server's logins (users.xml of 1.x, FileZilla Server.xml of 0.9) are compared
# with the config's Users, Admins and FtpUsers; a login they do not list and the anonymous login are found and removed, a mount point to
# a folder FtpFolders does not give that login goes (a whole drive is reported too), FileZilla's own <system user> stays. The service is
# stopped, the file written, the service started; when it does not run again the old file goes back. Without a user list nothing goes;
# with FtpUsers empty and no login of a server in Users or Admins its logins stay with a warning, and a login the README names stays.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFtpUsers.ps1   (no admin rights; files in the temp folder)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $oldPf = $env:ProgramFiles; $oldPf86 = ${env:ProgramFiles(x86)}
$env:ProgramData = Join-Path $Tmp 'pd'; $env:ProgramFiles = Join-Path $Tmp 'pf'; ${env:ProgramFiles(x86)} = Join-Path $Tmp 'pf86'
$new = Join-Path "$env:ProgramData\filezilla-server" 'users.xml'; $old = Join-Path "${env:ProgramFiles(x86)}\FileZilla Server" 'FileZilla Server.xml'
$newText = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`" ?>`r`n<filezilla xmlns:fz=`"https://filezilla-project.org`" xmlns=`"https://filezilla-project.org`">`r`n" +
    "`t<user name=`"&lt;system user&gt;`" enabled=`"false`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"`" />`r`n`t</user>`r`n" +
    "`t<user name=`"alice`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/incoming`" native_path=`"C:\ExampleCo\In`" />`r`n`t`t<mount_point tvfs_path=`"/all`" native_path=`"C:\`" />`r`n`t`t<password index=`"1`"><hash>x</hash></password>`r`n`t</user>`r`n" +
    "`t<user name=`"bob`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo`" />`r`n`t`t<password index=`"1`"><hash>y</hash></password>`r`n`t</user>`r`n" +
    "`t<user name=`"anonymous`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo\Pub`" />`r`n`t</user>`r`n" +
    "`t<user name=`"scanner`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo\Scans`" />`r`n`t`t<password index=`"1`"><hash>z</hash></password>`r`n`t</user>`r`n</filezilla>`r`n"
$oldText = "<FileZillaServer>`n  <Users>`n    <User Name=`"anonymous`">`n      <Option Name=`"Pass`"></Option>`n      <Permissions>`n        <Permission Dir=`"C:\ExampleCo\Pub`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n" +
    "    <User Name=`"scanner`">`n      <Option Name=`"Pass`">abc</Option>`n      <Permissions>`n        <Permission Dir=`"C:\ExampleCo\Scans`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n" +
    "    <User Name=`"mallory`">`n      <Option Name=`"Pass`">def</Option>`n      <Permissions>`n        <Permission Dir=`"C:\Users`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n  </Users>`n</FileZillaServer>`n"
function Set-Files { foreach ($p in @(@($new, $newText), @($old, $oldText))) { [void][IO.Directory]::CreateDirectory((Split-Path $p[0])); [IO.File]::WriteAllText($p[0], $p[1]) } }
$script:Svc = @{}; $script:Break = $false
function Get-CimInstance { }
function Get-Service { [CmdletBinding()] param($Name) foreach ($k in @($script:Svc.Keys)) { if (-not $Name -or $k -eq $Name) { [pscustomobject]@{ Name = $k; DisplayName = 'FileZilla Server'; Status = $script:Svc[$k] } } } }
function Stop-Service { [CmdletBinding()] param($Name, [switch]$Force) $script:Svc[$Name] = 'Stopped'; $script:Did.Add("stop $Name") }
function Start-Service { [CmdletBinding()] param($Name) $script:Svc[$Name] = if ($script:Break -and [IO.File]::ReadAllText($new) -notmatch 'bob') { 'Stopped' } else { 'Running' }; $script:Did.Add("start $Name") }
function Start-Sleep { }
function Copy-ExtraFile([string]$File) { $script:Did.Add("copy $File"); "copy of $File" }
$ExtraFzWait = 1
try {
    Set-Files; $script:Svc = @{ 'filezilla-server' = 'Running' }
    $Cfg.Users = @('carol'); $Cfg.Admins = @('alice'); $Cfg.FtpUsers = @('scanner'); $Cfg.FtpFolders = @{ alice = @('/incoming') }
    $f = @(Find-Extra 'FtpUsers')
    Check (@($f -match 'login bob - not in the README').Count -eq 1 -and @($f -match 'login mallory - not in the README').Count -eq 1 -and @($f -match 'login anonymous - the anonymous login').Count -eq 2) "logins not found: $($f -join ' / ')"
    Check (@($f -match 'login alice mount point /all -> C:\\ \(not a folder the README gives this login\) \(a whole drive').Count -eq 1 -and -not @($f -match 'scanner|system user|/incoming')) "mount points: $($f -join ' / ')"
    Repair-Extra 'FtpUsers'
    $t = [IO.File]::ReadAllText($new); $x = [xml]$t
    $names = @($x.filezilla.user | ForEach-Object { $_.name })
    Check (($names -join ',') -eq '<system user>,alice,scanner') "1.x logins left: $($names -join ',')"
    Check ($t -match '/incoming' -and $t -notmatch '/all' -and $t -match "`r`n`t<user name=`"scanner`"") "1.x mount points or layout: $t"
    $o = @(([xml][IO.File]::ReadAllText($old)).FileZillaServer.Users.User | ForEach-Object { $_.Name })
    Check (($o -join ',') -eq 'scanner') "0.9 logins left: $($o -join ',')"
    Check ((Test-Did "^copy .*users\.xml") -and (Test-Did '^stop filezilla-server') -and $script:Svc['filezilla-server'] -eq 'Running' -and (Test-Did '^\+ .*login bob removed')) 'no copy, no restart or no report'
    Check (-not @(Find-Extra 'FtpUsers')) "a second look still finds: $(@(Find-Extra 'FtpUsers') -join ' / ')"
    # the service does not run with the new file: it goes back
    Set-Files; $script:Break = $true; Repair-Extra 'FtpUsers'
    Check ([IO.File]::ReadAllText($new) -ceq $newText -and (Test-Did '^! .*put back') -and $script:Svc['filezilla-server'] -eq 'Running') 'the old file was not put back when the service stopped'
    # FtpUsers empty and no login of a server in Users or Admins: that server's logins stay (the anonymous one still goes), with a warning
    $script:Break = $false; Set-Files; $Cfg.Users = @('carol'); $Cfg.Admins = @('alice'); $Cfg.FtpUsers = @(); $Cfg.FtpFolders = @{}
    $f = @(Find-Extra 'FtpUsers')
    Check (@($f -match 'login (scanner|mallory) - check it against the README \(FtpUsers is empty').Count -eq 2 -and @($f -match 'login (bob|scanner) - not in the README').Count -eq 2) "FtpUsers empty: $($f -join ' / ')"
    Repair-Extra 'FtpUsers'
    $o = @(([xml][IO.File]::ReadAllText($old)).FileZillaServer.Users.User | ForEach-Object { $_.Name })
    Check (($o -join ',') -eq 'scanner,mallory' -and (Test-Did '^! .*FtpUsers is empty and none of its logins is in Users or Admins - login mallory left')) "FtpUsers empty, no README login: 0.9 logins left: $($o -join ',')"
    # FtpUsers empty but a login is a README account: the others go as before
    $names = @(([xml][IO.File]::ReadAllText($new)).filezilla.user | ForEach-Object { $_.name })
    Check (($names -join ',') -eq '<system user>,alice' -and (Test-Did '^\+ .*login scanner removed')) "FtpUsers empty, alice is an admin: 1.x logins left: $($names -join ',')"
    # a login the README names stays (the toolkit's Test-ReadmeNamesItem, a stand-in that warns like it)
    function Test-ReadmeNamesItem($What, $Name, $Cmd) { if ("$Name" -eq 'bob') { Warn "Kept $What ${Name}: the README names bob"; $true } else { $false } }
    Set-Files; Repair-Extra 'FtpUsers'; Microsoft.PowerShell.Management\Remove-Item Function:\Test-ReadmeNamesItem
    $names = @(([xml][IO.File]::ReadAllText($new)).filezilla.user | ForEach-Object { $_.name })
    Check (($names -join ',') -eq '<system user>,alice,bob' -and (Test-Did '^! Kept FTP login bob: the README names bob')) "a login the README names: 1.x logins left: $($names -join ',')"
    # without a user list nothing is removed
    $script:Break = $false; Set-Files; $Cfg.Users = @(); $Cfg.Admins = @(); $Cfg.FtpUsers = @(); $Cfg.FtpFolders = @{}
    Repair-Extra 'FtpUsers'
    Check ([IO.File]::ReadAllText($new) -match 'bob' -and [IO.File]::ReadAllText($old) -match 'mallory' -and (Test-Did '^! .*no user list')) 'without a user list a login was removed'
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd; $env:ProgramFiles = $oldPf; ${env:ProgramFiles(x86)} = $oldPf86 }
Complete-Test 'FtpUsers: FileZilla Server logins the README does not list and the anonymous login go, mount points outside the README folders too; the old file comes back when the service fails'
