# Check of the FtpUsers fix of CP-Extras.ps1 on the remarks of FileZilla Server logins (1.x users.xml description, 0.9 Comments): a
# remark with a password in it ("password: ...", "pwd=...", or the login's own password, found by its 0.9 hash) is found and cleared,
# without printing the password; other remarks stay, and so do the logins.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFtpRemarks.ps1   (no admin rights; files in the temp folder)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $oldPf = $env:ProgramFiles; $oldPf86 = ${env:ProgramFiles(x86)}
$env:ProgramData = Join-Path $Tmp 'pd'; $env:ProgramFiles = Join-Path $Tmp 'pf'; ${env:ProgramFiles(x86)} = Join-Path $Tmp 'pf86'
$new = Join-Path "$env:ProgramData\filezilla-server" 'users.xml'; $old = Join-Path "${env:ProgramFiles(x86)}\FileZilla Server" 'FileZilla Server.xml'
$md5 = -join @([Security.Cryptography.MD5]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes('Sunny-Day42')) | ForEach-Object { $_.ToString('x2') })
$newText = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`" ?>`r`n<filezilla xmlns:fz=`"https://filezilla-project.org`" xmlns=`"https://filezilla-project.org`">`r`n" +
    "`t<user name=`"alice`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo\In`" />`r`n`t`t<description>Uploads. Password: Winter2026!</description>`r`n`t`t<password index=`"1`"><hash>x</hash></password>`r`n`t</user>`r`n" +
    "`t<user name=`"bob`" enabled=`"true`">`r`n`t`t<mount_point tvfs_path=`"/`" native_path=`"C:\ExampleCo\Out`" />`r`n`t`t<description>Reports for Site1, ask the office for access</description>`r`n`t`t<password index=`"1`"><hash>y</hash></password>`r`n`t</user>`r`n</filezilla>`r`n"
$oldText = "<FileZillaServer>`n  <Users>`n    <User Name=`"scanner`">`n      <Option Name=`"Pass`">$md5</Option>`n      <Option Name=`"Comments`">temporary Sunny-Day42</Option>`n      <Permissions>`n        <Permission Dir=`"C:\ExampleCo\Scans`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n" +
    "    <User Name=`"carol`">`n      <Option Name=`"Pass`">$md5</Option>`n      <Option Name=`"Comments`">pwd=abc123</Option>`n      <Permissions>`n        <Permission Dir=`"C:\ExampleCo\Scans`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n" +
    "    <User Name=`"dave`">`n      <Option Name=`"Pass`">$md5</Option>`n      <Option Name=`"Comments`">bypass the old proxy</Option>`n      <Permissions>`n        <Permission Dir=`"C:\ExampleCo\Scans`"><Option Name=`"IsHome`">1</Option></Permission>`n      </Permissions>`n    </User>`n  </Users>`n</FileZillaServer>`n"
function Set-Files { foreach ($p in @(@($new, $newText), @($old, $oldText))) { [void][IO.Directory]::CreateDirectory((Split-Path $p[0])); [IO.File]::WriteAllText($p[0], $p[1]) } }
function Get-CimInstance { }; function Get-Service { }; function Start-Sleep { }
function Copy-ExtraFile([string]$File) { $script:Did.Add("copy $File"); "copy of $File" }
try {
    Set-Files; $Cfg.Users = @('bob'); $Cfg.Admins = @('alice'); $Cfg.FtpUsers = @('scanner', 'carol', 'dave'); $Cfg.FtpFolders = @{}
    $f = @(Find-Extra 'FtpUsers')
    Check (@($f -match 'login (alice|scanner|carol) - its (description|comment) holds a password').Count -eq 3 -and -not @($f -match 'login (bob|dave)')) "remarks found: $($f -join ' / ')"
    Check (-not @($f -match 'Winter2026|Sunny-Day42|abc123')) "a password is printed: $($f -join ' / ')"
    Repair-Extra 'FtpUsers'
    $x = [xml][IO.File]::ReadAllText($new); $d = @($x.filezilla.user | ForEach-Object { "$($_.name)=$($_.description)" })
    Check (($d -join '|') -eq 'alice=|bob=Reports for Site1, ask the office for access') "1.x descriptions: $($d -join '|')"
    $o = @(([xml][IO.File]::ReadAllText($old)).FileZillaServer.Users.User | ForEach-Object { "$($_.Name)=$(($_.Option | Where-Object { $_.Name -eq 'Comments' }).InnerText)" })
    Check (($o -join '|') -eq 'scanner=|carol=|dave=bypass the old proxy') "0.9 comments: $($o -join '|')"
    Check ((Test-Did '^\+ .*login alice: its description cleared \(it held a password\)') -and -not ($script:Did -match 'Winter2026|Sunny-Day42|abc123')) "report: $($script:Did -join ' / ')"
    Check (-not @(Find-Extra 'FtpUsers')) "a second look still finds: $(@(Find-Extra 'FtpUsers') -join ' / ')"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd; $env:ProgramFiles = $oldPf; ${env:ProgramFiles(x86)} = $oldPf86 }
Complete-Test 'FtpRemarks: a FileZilla Server login''s remark that holds a password is cleared, other remarks stay'
