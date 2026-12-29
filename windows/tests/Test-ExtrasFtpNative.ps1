# Check of the FtpUsers finding of CP-Extras.ps1 on the folder on disk of a FileZilla Server mount point: a mount whose virtual path
# fits but whose folder on disk is wider than the folder FtpFolders or the README gives the login (a parent of it) is found; the fix
# makes it that folder (more than one such folder inside: the mount goes, never a login's last one). A mount on the folder or inside
# it stays, and a README sentence that does not speak of FTP gives no folder.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFtpNative.ps1   (no admin rights; files in the temp folder)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $oldPf = $env:ProgramFiles; $oldPf86 = ${env:ProgramFiles(x86)}
$env:ProgramData = Join-Path $Tmp 'pd'; $env:ProgramFiles = Join-Path $Tmp 'pf'; ${env:ProgramFiles(x86)} = Join-Path $Tmp 'pf86'
$new = Join-Path "$env:ProgramData\filezilla-server" 'users.xml'; $old = Join-Path "${env:ProgramFiles(x86)}\FileZilla Server" 'FileZilla Server.xml'
$newText = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`" ?>`r`n<filezilla xmlns:fz=`"https://filezilla-project.org`" xmlns=`"https://filezilla-project.org`">`r`n" +
    "`t<user name=`"alice`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/reports`" native_path=`"C:\ExampleCo`" />`r`n`t`t<password index=`"1`"><hash>x</hash></password>`r`n`t</user>`r`n" +
    "`t<user name=`"bob`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo\Out\Daily`" />`r`n`t`t<password index=`"1`"><hash>y</hash></password>`r`n`t</user>`r`n" +
    "`t<user name=`"carol`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo`" />`r`n`t`t<mount_point tvfs_path=`"/in`" native_path=`"C:\ExampleCo\In`" />`r`n`t`t<password index=`"1`"><hash>z</hash></password>`r`n`t</user>`r`n" +
    "`t<user name=`"dave`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo`" />`r`n`t`t<password index=`"1`"><hash>w</hash></password>`r`n`t</user>`r`n</filezilla>`r`n"
$oldText = "<FileZillaServer>`n  <Users>`n    <User Name=`"scanner`">`n      <Option Name=`"Pass`">abc</Option>`n      <Permissions>`n        <Permission Dir=`"C:\ExampleCo`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n  </Users>`n</FileZillaServer>`n"
function Set-Files { foreach ($p in @(@($new, $newText), @($old, $oldText))) { [void][IO.Directory]::CreateDirectory((Split-Path $p[0])); [IO.File]::WriteAllText($p[0], $p[1]) } }
function Get-CimInstance { }; function Get-Service { }; function Start-Sleep { }
function Copy-ExtraFile([string]$File) { $script:Did.Add("copy $File"); "copy of $File" }
function Get-ReadmeText { "The scanner uploads its files over FTP to C:\ExampleCo\Scans. Our clerk dave keeps the ledgers in C:\ExampleCo\Ledgers." }
try {
    Set-Files; $Cfg.Users = @('bob', 'carol', 'dave'); $Cfg.Admins = @('alice'); $Cfg.FtpUsers = @('scanner')
    $Cfg.FtpFolders = @{ alice = @('/reports', 'C:\ExampleCo\Reports'); bob = @('C:\ExampleCo\Out'); carol = @('C:\ExampleCo\In', 'C:\ExampleCo\Out') }
    $f = @(Find-Extra 'FtpUsers')
    Check (@($f -match 'login alice mount point /reports -> C:\\ExampleCo \(wider than the folder the README gives this login: C:\\ExampleCo\\Reports\)').Count -eq 1) "alice: $($f -join ' / ')"
    Check (@($f -match 'login scanner mount point / -> C:\\ExampleCo \(wider .*C:\\ExampleCo\\Scans\)').Count -eq 1) "scanner (README): $($f -join ' / ')"
    Check (@($f -match 'login carol mount point / -> C:\\ExampleCo \(wider').Count -eq 1 -and -not @($f -match 'login (bob|dave)|/in ')) "carol, bob, dave: $($f -join ' / ')"
    Repair-Extra 'FtpUsers'
    $x = [xml][IO.File]::ReadAllText($new); $m = @($x.filezilla.user | ForEach-Object { $u = $_.name; @($_.mount_point) | ForEach-Object { "$u $($_.tvfs_path)=$($_.native_path)" } })
    Check (($m -join '|') -eq 'alice /reports=C:\ExampleCo\Reports|bob /=C:\ExampleCo\Out\Daily|carol /in=C:\ExampleCo\In|dave /=C:\ExampleCo') "1.x mount points: $($m -join '|')"
    $o = @(([xml][IO.File]::ReadAllText($old)).FileZillaServer.Users.User.Permissions.Permission | ForEach-Object { $_.Dir })
    Check (($o -join '|') -eq 'C:\ExampleCo\Scans') "0.9 home folder: $($o -join '|')"
    Check ((Test-Did '^\+ .*login alice: mount point /reports -> C:\\ExampleCo now -> C:\\ExampleCo\\Reports') -and (Test-Did '^\+ .*login carol: mount point / -> C:\\ExampleCo removed')) "report: $($script:Did -join ' / ')"
    Check (-not @(Find-Extra 'FtpUsers')) "a second look still finds: $(@(Find-Extra 'FtpUsers') -join ' / ')"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd; $env:ProgramFiles = $oldPf; ${env:ProgramFiles(x86)} = $oldPf86 }
Complete-Test 'FtpNative: a FileZilla Server mount whose folder on disk is wider than the folder the README gives the login is found and narrowed'
