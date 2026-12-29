# Check of Full-Audit.ps1's step 6 (what each program really uses): every FileZilla Server login (users.xml of 1.x, "FileZilla
# Server.xml" of 0.9) is printed with whether it is on, its description, session limit, IP filter and each mount point with its
# rights; an anonymous login that is on, a login that is on without a password and a mount point on a whole drive or a system
# folder are findings. A login that is off, and 1.x's own <system user>, are only printed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep06FileZilla.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-FzLoginLines')))
$new = '<filezilla xmlns:fz="https://filezilla-project.org" xmlns="https://filezilla-project.org" fz:product_version="1.8.0">' +
    '<user name="&lt;system user&gt;" enabled="false"><mount_point tvfs_path="/" access="1" native_path="" new_native_path="%&lt;home&gt;" recursive="2" flags="0" /><description>built in</description><methods>password</methods></user>' +
    '<user name="alice" enabled="true"><mount_point tvfs_path="/" access="0" native_path="C:\ftp\alice" recursive="1" flags="0" /><mount_point tvfs_path="/upload" access="1" native_path="C:\ftp\upload" recursive="2" flags="0" />' +
    '<allowed_ips>192.0.2.10</allowed_ips><disallowed_ips>*</disallowed_ips><session_count_limit>3</session_count_limit><description>Site1 uploads</description><password index="1"><hash>AAAA</hash><salt>BBBB</salt></password><methods>password</methods></user>' +
    '<user name="bob" enabled="false"><mount_point tvfs_path="/" access="1" native_path="C:\" recursive="2" flags="0" /><methods>password</methods></user>' +
    '<user name="anonymous" enabled="true"><mount_point tvfs_path="/" access="1" native_path="C:\Users" recursive="2" flags="0" /><methods>none</methods></user>' +
    '<user name="carol" enabled="true"><mount_point tvfs_path="/" access="0" native_path="C:\ftp\carol" recursive="0" flags="0" /><methods>password</methods></user></filezilla>'
$l = @(Get-FzLoginLines $new 'C:\ProgramData\filezilla-server\users.xml')
$sh = @($l | Where-Object { -not $_.Flag } | ForEach-Object Text); $fl = @($l | Where-Object Flag | ForEach-Object Text)
Check (@($sh -match "login 'alice' .*: enabled; description 'Site1 uploads'; session limit 3; allowed IPs: 192\.0\.2\.10; denied IPs: \*$").Count -eq 1) "alice's line: $($sh -match 'alice')"
Check (@($sh -match 'mount point / -> C:\\ftp\\alice: read only, subfolders too$').Count -eq 1) 'the read-only mount point is not printed'
Check (@($sh -match 'mount point /upload -> C:\\ftp\\upload: read and write, subfolders too, which may be made and removed').Count -eq 1) 'the writable mount point is not printed'
Check (@($sh -match "login 'bob' .*: disabled").Count -eq 1 -and @($sh -match 'C:\\: read and write').Count -eq 1) "bob is not printed as disabled with his mount: $($sh -join ' / ')"
Check (@($sh -match "login 'carol' .*no password").Count -eq 1) 'a login without a password is not printed so'
Check (@($sh -match '<system user>.*disabled').Count -eq 1) 'the built-in system user is not printed'
foreach ($w in "anonymous login 'anonymous' is enabled", "'anonymous' mount point / -> C:\\Users is a whole drive", "login 'carol' is enabled and has no password") { Check (@($fl -match $w).Count -eq 1) "finding missing: $w" }
Check ($fl.Count -eq 3) "1.x findings: $($fl -join ' / ')"
Check (-not @($l | Where-Object { $_.Text -match 'AAAA|BBBB' })) 'a password hash is printed'
$old = '<FileZillaServer><Settings><Item name="Admin port" type="numeric">14147</Item></Settings><Groups /><Users>' +
    '<User Name="alice"><Option Name="Pass">0123abcd</Option><Option Name="User Limit">2</Option><Option Name="IP Limit">1</Option><Option Name="Enabled">1</Option><Option Name="Comments">Site1 drop</Option>' +
    '<IpFilter><Disallowed><IP>*</IP></Disallowed><Allowed><IP>192.0.2.*</IP></Allowed></IpFilter><Permissions><Permission Dir="C:\ftp\alice"><Option Name="FileRead">1</Option><Option Name="FileWrite">0</Option><Option Name="FileDelete">0</Option>' +
    '<Option Name="FileAppend">0</Option><Option Name="DirCreate">0</Option><Option Name="DirDelete">0</Option><Option Name="DirList">1</Option><Option Name="DirSubdirs">1</Option><Option Name="IsHome">1</Option></Permission>' +
    '<Permission Dir="C:\Windows"><Option Name="FileRead">1</Option><Option Name="FileWrite">1</Option><Option Name="DirList">1</Option><Option Name="DirSubdirs">0</Option><Option Name="IsHome">0</Option><Aliases><Alias>/sys</Alias></Aliases></Permission></Permissions></User>' +
    '<User Name="bob"><Option Name="Pass"></Option><Option Name="Enabled">0</Option><Permissions /></User></Users></FileZillaServer>'
$o = @(Get-FzLoginLines $old 'C:\Program Files (x86)\FileZilla Server\FileZilla Server.xml')
$sh = @($o | Where-Object { -not $_.Flag } | ForEach-Object Text); $fl = @($o | Where-Object Flag | ForEach-Object Text)
Check (@($sh -match "login 'alice' .*: enabled; description 'Site1 drop'; session limit users 2, per IP 1; allowed IPs: 192\.0\.2\.\*; denied IPs: \*$").Count -eq 1) "0.9 alice: $($sh -join ' / ')"
Check (@($sh -match 'mount point / \(home\) -> C:\\ftp\\alice: read only, subfolders too$').Count -eq 1) '0.9 home folder is not printed'
Check (@($sh -match 'mount point /sys -> C:\\Windows: read and write \(FileWrite\)$').Count -eq 1) '0.9 alias folder is not printed'
Check (@($sh -match "login 'bob' .*: disabled.*no password").Count -eq 1) '0.9 disabled login is not printed'
Check ($fl.Count -eq 1 -and $fl[0] -match "login 'alice' mount point /sys -> C:\\Windows is a whole drive or a system folder") "0.9 findings: $($fl -join ' / ')"
Check (-not @($o | Where-Object { $_.Text -match '0123abcd' })) 'a 0.9 password hash is printed'
$src = Get-Content -LiteralPath $Audit -Raw
Check ($src -match 'Get-FzLoginLines \(Get-Content') 'the step 6 section does not read the FileZilla Server logins'
Stop-AuditTest 'Full-Audit step 6: FileZilla Server logins are printed with state, description, limits, IP filter and mount rights; anonymous, passwordless and whole-drive logins are findings'
