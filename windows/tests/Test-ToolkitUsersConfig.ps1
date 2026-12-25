# The config file and the accounts: a UTF-8 file without a byte-order mark keeps accented names, an empty list asks nothing in
# an automatic run, an account a required service logs on with keeps its password, and the machine role needs no WMI.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitUsersConfig.ps1   (no admin rights; in-memory accounts, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Users and config: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'; $me0 = $env:USERNAME
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-user-$PID"; [void][IO.Directory]::CreateDirectory($TestDrive)
. $P\Common.ps1; . ([scriptblock]::Create((Get-ToolkitSource))); . $P\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive; $script:CfgPath = ''
function Read-Host { throw 'READ-HOST: a question in an automatic run' }
function Get-ScheduledTask { [CmdletBinding()] param() @($script:Tasks) }
$script:Tasks = @(); function Write-Host { }   # the account table
function New-Cfg($c) { $script:Cfg = @{ Admins = @('alice', 'bob'); Users = @('carol'); ForensicsDone = $true; ResetPasswords = $true; CriticalServices = @(); RequiredApps = @(); KeepPaths = @(); Shares = @() }; foreach ($k in $c.Keys) { $script:Cfg[$k] = $c[$k] } }
try {
    # names
    $e = [string][char]0xE9; $jose = "jos$e"; $utf8 = New-Object Text.UTF8Encoding $false
    $f = "$TestDrive\c.psd1"
    foreach ($enc in $utf8, (New-Object Text.UTF8Encoding $true), [Text.Encoding]::Unicode, [Text.Encoding]::GetEncoding(1252)) {
        [IO.File]::WriteAllText($f, "# caf$e`r`n@{ Admins = @('alice'); Users = @('bob', '$jose'); ForensicsDone = `$true; Groups = @{ 'G$e' = @('bob') } }", $enc)
        Use-CpConfig $f
        if ($Cfg.Users[1] -cne $jose -or -not $Cfg.ForensicsDone -or "$($Cfg.Groups.Keys)" -cne "G$e") { throw "config saved as $($enc.EncodingName): user arrives as '$($Cfg.Users[1])'" }
    }
    New-FakeHost -Current 'alice' -Users 'alice', 'bob', $jose -Admins 'alice'; [IO.File]::WriteAllText($f, "@{ Admins = @('alice'); Users = @('bob', '$jose'); ForensicsDone = `$true }", $utf8); Use-CpConfig $f
    Invoke-UserAudit $Cfg.Admins $Cfg.Users
    if ($W.Calls -match '^(Remove|New)-LocalUser') { throw "accented user: $($W.Calls -match 'LocalUser' -join '; ')" }
    foreach ($bad in "@{ Admins = @('$jose'", "@{ Admins = @('$jose'); Users = @(Start-Process calc.exe) }", "'$jose'") {
        [IO.File]::WriteAllText($f, $bad, $utf8); $ok = $false; try { Use-CpConfig $f; $ok = $true } catch { }; if ($ok) { throw "a broken config or one with code was loaded: $bad" } }
    $W.Users.Remove($jose) | Out-Null; New-Cfg @{ Users = @("jos$([char]0xC3)$([char]0xA9)") }; $Out.Clear()
    if (Test-CpConfig) { throw 'a misread name passed the config check' }; if (-not ($Out -match 'looks misread')) { throw 'no word about the misread name' }
    foreach ($n in $jose, "Zo$([char]0xEB)", 'bob') { if (Test-Misread $n) { throw "a correct name counted as misread: $n" } }

    # nobody but administrators in the README: no question
    New-FakeHost -Current 'alice' -Users 'alice', 'bob' -Admins 'alice', 'bob'; New-Cfg @{ Users = @() }
    Invoke-UserAudit $Cfg.Admins $Cfg.Users; if ($W.Passwords['bob'] -ne 'changed') { throw 'administrators only: the user step did not finish' }

    # the password is in the log before the first account gets it
    $script:PasswordLogged = $false; [IO.File]::Delete($Log); New-FakeHost -Current 'alice' -Users 'alice', 'bob' -Admins 'alice', 'bob'
    $script:Seen = $null; function Set-LocalUser { param([string]$Name, $Password, $PasswordNeverExpires, $UserMayChangePassword) if ($Password -and -not $script:Seen) { $script:Seen = "$(if ([IO.File]::Exists($Log)) { [IO.File]::ReadAllText($Log) })" }; $script:W.Passwords[$Name] = 'changed' }
    Invoke-UserAudit $Cfg.Admins @('carol'); if ($Seen -notmatch 'Test-Only-Pass-1!') { throw 'an account got the new password before it was logged' }

    # accounts that services log on with
    New-FakeHost -Current 'alice' -Users 'alice', 'bob', 'carol', 'dave', 'svc_db', 'svc_evil', 'job' -Admins 'alice', 'bob', 'svc_db', 'svc_evil'
    New-Cfg @{ Users = @('carol', 'dave'); CriticalServices = @('ExampleDb', 'ExampleWeb'); KeepPaths = @('C:\Jobs') }; $Out.Clear()
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) if ($ClassName -eq 'Win32_Service') {
        [pscustomobject]@{ Name = 'ExampleDb'; StartName = '.\svc_db' }; [pscustomobject]@{ Name = 'ExampleWeb'; StartName = "$env:COMPUTERNAME\carol" }; [pscustomobject]@{ Name = 'Updater9'; StartName = '.\svc_evil' }; [pscustomobject]@{ Name = 'Dnscache'; StartName = 'NT AUTHORITY\NetworkService' } } }
    $script:Tasks = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'nightly'; Principal = [pscustomobject]@{ LogonType = 'Password'; UserId = 'job' }; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-File C:\Jobs\n.ps1' }) })
    Invoke-UserAudit $Cfg.Admins $Cfg.Users
    if (-not $W.Users.Contains('svc_db') -or -not $W.Users.Contains('job') -or $W.Users.Contains('svc_evil')) { throw "service accounts: left are $($W.Users.Keys -join ', ')" }
    if ($W.Groups['Administrators'] -notcontains 'svc_db' -or $W.Groups['Administrators'] -contains 'svc_evil') { throw 'Administrators: the required service''s account must stay, the other one go' }
    if ($W.Passwords.ContainsKey('carol') -or $W.Passwords['dave'] -ne 'changed') { throw 'password of carol (runs a required service) must stay, dave gets the new one' }
    if (-not ($Out -match 'svc_db is not in the README, but the required service ExampleDb') -or -not ($Out -match 'Password of carol not changed')) { throw 'kept accounts not reported' }

    # the task's account needs "Log on as a batch job" too; nobody else gets it
    function Set-SecPolicy([hashtable]$Settings, $Section) { $script:Sec = $Settings }
    foreach ($r in 'Set-UserRights', 'Set-UserRightsIIS') { $Out.Clear(); & $r; $want = "*S-1-5-32-544$(if ($r -like '*IIS') { ',*S-1-5-32-568' }),*$((Get-LocalUser -Name 'job').SID.Value)"
        if ($Sec.SeBatchLogonRight -ne $want -or -not ($Out -match '^\[!\] job may log on as a batch job')) { throw "${r}: batch logon is $($Sec.SeBatchLogonRight), wanted $want" } }
    # on a member of a domain: a task and a service that log on with the domain's accounts (IUSR stands for one Windows can look up)
    $script:Tasks = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'nightly'; Principal = [pscustomobject]@{ LogonType = 'Password'; UserId = 'NT AUTHORITY\IUSR' }; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = '-File C:\Jobs\n.ps1' }) })
    Set-UserRights; if ($Sec.SeBatchLogonRight -ne '*S-1-5-32-544,*S-1-5-17') { throw "batch logon of a domain account: $($Sec.SeBatchLogonRight)" }
    $script:Tasks[0].Principal.UserId = 'EXAMPLE\nobody-here'; $Out.Clear(); Set-UserRights; if ($Sec.SeBatchLogonRight -ne '*S-1-5-32-544' -or -not ($Out -match 'nobody-here may not be able to log on as a batch job')) { throw 'an account that cannot be looked up is not reported' }
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) if ($ClassName -eq 'Win32_Service') { [pscustomobject]@{ Name = 'ExampleDb'; StartName = 'EXAMPLE\svc_app' }; [pscustomobject]@{ Name = 'Updater9'; StartName = 'EXAMPLE\svc_bad' } } }
    foreach ($n in 'svc_app', 'svc_bad') { $W.Groups['Administrators'].Add($n) }; $Out.Clear(); Invoke-UserAudit $Cfg.Admins $Cfg.Users
    if ($W.Groups['Administrators'] -notcontains 'svc_app' -or $W.Groups['Administrators'] -contains 'svc_bad' -or -not ($Out -match 'administrator svc_app is not in the README')) { throw "Administrators on a domain member: $($W.Groups['Administrators'] -join ', ')" }
    $script:Tasks = @(); Set-UserRights; if ($Sec.SeBatchLogonRight -ne '*S-1-5-32-544') { throw "batch logon without a kept task: $($Sec.SeBatchLogonRight)" }

    # README accounts that expired or are locked out can sign in again; a date still to come stays, and a second run is quiet
    New-FakeHost -Current 'alice' -Users 'alice', 'bob', 'carol' -Admins 'alice', 'bob'; New-Cfg @{ ResetPasswords = $false }
    $script:Ends = @{ bob = [datetime]'2020-01-01'; carol = (Get-Date).AddYears(1) }; $script:Locked = @('carol')
    $real = ${function:Get-LocalUser}; function Get-LocalUser { [CmdletBinding()] param([string]$Name, [string]$SID) & $real @PSBoundParameters | ForEach-Object { $_ | Add-Member NoteProperty AccountExpires $script:Ends[$_.Name] -PassThru } }
    function Set-LocalUser { param([string]$Name, $Password, $PasswordNeverExpires, $UserMayChangePassword, [switch]$AccountNeverExpires) if ($AccountNeverExpires) { $script:Ends.Remove($Name) } }
    function Test-LockedOut($Name) { $Name -in $script:Locked }; $net = ${function:net}; function net { if ("$args" -match '^user (\S+) /active:yes$') { $n = $matches[1]; $script:Locked = @($script:Locked | Where-Object { $_ -ne $n }) }; & $net @args }
    Invoke-UserAudit $Cfg.Admins $Cfg.Users
    if ($Ends.ContainsKey('bob') -or -not $Ends.ContainsKey('carol') -or $Locked.Count) { throw "expired or locked accounts: ends $($Ends.Keys -join ', '), locked $($Locked -join ', ')" }
    $Out.Clear(); Invoke-UserAudit $Cfg.Admins $Cfg.Users; if ($Out -match 'expiry|Unlocked') { throw 'expired accounts: the second run changes something' }

    # typed in the menu without a config: the password policy knows them
    $script:Auto = $false; $script:CfgPath = ''; $script:Cfg = @{ ResetPasswords = $false }; New-FakeHost -Current 'alice' -Users 'alice' -Admins 'alice'; $script:Typed = @(@('alice', 'Administrator'), @('alice'))
    function Read-List { $x = $script:Typed[0]; $script:Typed = @($script:Typed | Select-Object -Skip 1); $x }
    Invoke-UserAudit; if ($script:Cfg.Admins -notcontains 'Administrator') { throw 'administrators typed in the menu are forgotten' }; $script:Auto = $true

    # the machine's role with WMI not answering
    $src = [IO.File]::ReadAllText($Toolkit); $a = $src.IndexOf('$OS   = Get-CimInstance'); $b = $src.IndexOf('# --- output helpers')
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) Write-Error 'The remote procedure call failed.' -ErrorAction SilentlyContinue }
    foreach ($r in @('LanmanNT', $true, 2), @('ServerNT', $false, 3), @('WinNT', $false, 1)) {
        function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path) [pscustomobject]@{ ProductType = $r[0]; ProductName = 'Windows' } }
        . ([scriptblock]::Create($src.Substring($a, $b - $a))); if ([bool]$IsDC -ne $r[1] -or $OS.ProductType -ne $r[2]) { throw "role $($r[0]) without WMI: IsDC=$IsDC ProductType=$($OS.ProductType)" }
    }
    'Users and config: accented names survive, no question in an automatic run, service accounts keep their password, the role is read from the registry'
} finally { $env:USERNAME = $me0; [IO.Directory]::Delete($TestDrive, $true) }
