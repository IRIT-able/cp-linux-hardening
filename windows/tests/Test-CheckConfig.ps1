# Check of Check-Config.ps1: a README and a config that covers it give 0 sentences and 0 problems; with one config line taken out
# per kind (program, update, service, Remote Desktop, folder, program setting, web setting, upload limit, SMB, Remote Desktop
# value, password length, protocol, HTTP.sys, Chrome, FTP login, group, new password, new account) the README sentence it carried
# is printed; the account checks (example names, a README user in no list, the own account, a README password) and the setting
# line checks (unknown key, unknown sub-key, wrong field count, a key with a space, a section or key the file does not have, a
# port the README does not name) each find their case; STOP when no listed account exists, and CP-Run.ps1 calls the check.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-CheckConfig.ps1   (no admin rights; files in the temp folder)
$Check = Join-Path (Split-Path $PSScriptRoot) 'Check-Config.ps1'
trap { [Console]::Out.WriteLine("FAILED: $_ $($_.ScriptStackTrace)"); exit 1 }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-cfgcheck-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
function Assert($Ok, [string]$What) { if (-not $Ok) { throw $What } }

$Readme = @'
ExampleCo Office Server - README
Before you start
  - Read this entire README before you change anything.
  - Keep the operating system and applications the company depends on working.
Scenario
ExampleCo is a small design office. This Windows Server runs ExampleApp and the Site1 web site for the designers.
ExampleApp must stay installed and must be kept up to date.
The ExampleApp Sync service (ExampleSync) must stay installed and running.
Staff connect to this machine with Remote Desktop, which must remain available.
Everything under C:\ExampleData is business data and must not be deleted.
ExampleApp keeps its settings in C:\ProgramData\ExampleApp\app.ini: [Server] MaxClients must be at most 40, and [Server] GuestLogin must be off.
The Site1 web site must stay online.
Site1 must not tell visitors its ASP.NET version.
Site1 accepts uploads of up to 100 MB.
Idle sessions on the file server must stay connected for 600 minutes.
Disconnected Remote Desktop sessions end after 5 minutes.
Shadowing somebody needs their agreement.
Passwords must be at least 16 characters long, and accounts lock after 5 or fewer bad passwords.
The old label printer only speaks TLS 1.0, so TLS 1.0 must stay on.
HTTP.sys must accept request headers of up to 32768 bytes.
In Google Chrome, Safe Browsing must be on.
The FTP login "scanner" may have at most 2 sessions open at once.
Management has also asked for the following: Create a group called "Designers" and add bob and erin to it. Make sure bob has to choose a new password the next time they log in. A new employee has joined: create a standard account named "carol" with a strong password.
Company policy is to use Windows Defender Firewall as the host firewall on this machine. Do not replace it with a different firewall.
Authorized administrators
  - alice (you)
  - dave - password: Example#Strong2026
Authorized users
  - bob
  - erin
'@
$Full = @'
@{
    Admins = @('alice', 'dave')
    Users = @('bob', 'erin', 'carol')
    CriticalServices = @('RDP', 'IIS', 'ExampleSync')
    RemoteDesktop = 'required'
    RequiredApps = @('ExampleApp', 'Google Chrome')
    UpdateApps = @('ExampleCo.ExampleApp')
    Groups = @{ 'Designers' = @('bob', 'erin') }
    KeepPaths = @('C:\ExampleData')
    AppSettings = @(
        '- | %ProgramData%\ExampleApp\app.ini | [Server]MaxClients | <=40'
        '- | %ProgramData%\ExampleApp\app.ini | [Server]GuestLogin | 0'
        'W3SVC | C:\inetpub\wwwroot\web.config | configuration/system.web/httpRuntime@enableVersionHeader | false'
        'filezilla-server | %ProgramData%\filezilla-server\users.xml | filezilla/user[@name=scanner]/session_count_limit | 2'
    )
    IisMaxContentLength = 104857600
    SmbServer = @{ AutoDisconnect = 600 }
    RdpSettings = @{ DisconnectedMinutes = 5; ShadowConsent = $true }
    PasswordPolicy = @{ MinimumPasswordLength = 16 }
    KeepProtocols = @('TLS 1.0')
    HttpSysLimits = @{ MaxFieldLength = 32768 }
    Fix = @('ChromeSettings')
    FtpUsers = @('scanner')
    ChangeAtLogon = @('bob')
    KeepPasswords = @('dave')
    ForensicsDone = $false
}
'@
$rd = Join-Path $Tmp 'README.txt'; [IO.File]::WriteAllText($rd, $Readme)
$n = 0
function Invoke-Check([string]$CfgText, [string]$ReadmeText = $Readme, [switch]$Machine) {
    $script:n++; $p = Join-Path $Tmp "cfg$script:n.psd1"; [IO.File]::WriteAllText($p, $CfgText)
    $r = Join-Path $Tmp "readme$script:n.txt"; [IO.File]::WriteAllText($r, $ReadmeText)
    if ($Machine) { & $Check -Config $p -Readme $r -PassThru 6>$null } else { & $Check -Config $p -Readme $r -NoMachine -PassThru 6>$null }
}
function Edit-Full([string]$Old, [string]$New) { Assert ($Full.Contains($Old)) "test setup: '$Old' is not in the full config"; $Full.Replace($Old, $New) }
function Assert-Sentence($Res, [string]$Part, [string]$What) {
    Assert (@($Res.Items | Where-Object { $_.Text.Contains($Part) }).Count -eq 1) "$What`: the sentence '$Part' was not printed (printed: $(@($Res.Items | ForEach-Object Text) -join ' | '))" }
function Assert-Problem($Res, [string]$Pattern, [string]$What) {
    Assert (@($Res.ProblemLines | Where-Object { $_ -match $Pattern }).Count -ge 1) "$What`: no problem matching '$Pattern' (problems: $(@($Res.ProblemLines) -join ' | '))" }
try {
    # --- everything covered: nothing to say, the housekeeping sentences are not printed
    $r = Invoke-Check $Full
    Assert ($r.Sentences -eq 0 -and $r.Problems -eq 0 -and -not $r.Stop) "full config: $($r.Line) - $(@($r.Items | ForEach-Object Text) -join ' | ') - $(@($r.ProblemLines) -join ' | ')"
    Assert ($r.Line -match '^config check: 0 README sentences not covered, 0 problems, \d+ taken as done anyway$') "result line: $($r.Line)"

    # --- part 1: one line out per kind, the sentence it carried is printed
    $cases = @(
        ,@("'ExampleApp', 'Google Chrome'", "'Google Chrome'", 'ExampleApp must stay installed', 'RequiredApps')
        ,@("UpdateApps = @('ExampleCo.ExampleApp')", 'UpdateApps = @()', 'must be kept up to date', 'UpdateApps')
        ,@("'RDP', 'IIS', 'ExampleSync'", "'RDP', 'IIS'", 'Sync service (ExampleSync)', 'CriticalServices (a named service)')
        ,@("CriticalServices = @('RDP', 'IIS', 'ExampleSync')`r`n    RemoteDesktop = 'required'", "CriticalServices = @('IIS', 'ExampleSync')", 'with Remote Desktop, which must remain available', 'Remote Desktop')
        ,@("CriticalServices = @('RDP', 'IIS', 'ExampleSync')`n    RemoteDesktop = 'required'", "CriticalServices = @('IIS', 'ExampleSync')", 'with Remote Desktop, which must remain available', 'Remote Desktop')
        ,@("'RDP', 'IIS', 'ExampleSync'", "'RDP', 'ExampleSync'", 'Site1 web site must stay online', 'CriticalServices IIS')
        ,@("KeepPaths = @('C:\ExampleData')", 'KeepPaths = @()', 'Everything under C:\ExampleData', 'KeepPaths')
        ,@("        '- | %ProgramData%\ExampleApp\app.ini | [Server]MaxClients | <=40'", '', '[Server] MaxClients must be at most 40', 'AppSettings (ini key)')
        ,@("        'W3SVC | C:\inetpub\wwwroot\web.config | configuration/system.web/httpRuntime@enableVersionHeader | false'", '', 'its ASP.NET version', 'AppSettings (web.config)')
        ,@('IisMaxContentLength = 104857600', 'IisMaxContentLength = 0', 'uploads of up to 100 MB', 'IisMaxContentLength')
        ,@('SmbServer = @{ AutoDisconnect = 600 }', 'SmbServer = @{}', 'stay connected for 600 minutes', 'SmbServer')
        ,@('RdpSettings = @{ DisconnectedMinutes = 5; ShadowConsent = $true }', 'RdpSettings = @{}', 'Disconnected Remote Desktop sessions', 'RdpSettings')
        ,@('RdpSettings = @{ DisconnectedMinutes = 5; ShadowConsent = $true }', 'RdpSettings = @{ DisconnectedMinutes = 5 }', 'Shadowing somebody needs their agreement', 'RdpSettings ShadowConsent')
        ,@('PasswordPolicy = @{ MinimumPasswordLength = 16 }', 'PasswordPolicy = @{}', 'at least 16 characters', 'PasswordPolicy')
        ,@("KeepProtocols = @('TLS 1.0')", 'KeepProtocols = @()', 'TLS 1.0 must stay on', 'KeepProtocols')
        ,@('HttpSysLimits = @{ MaxFieldLength = 32768 }', 'HttpSysLimits = @{}', 'request headers of up to 32768', 'HttpSysLimits')
        ,@("Fix = @('ChromeSettings')", 'Fix = @()', 'Safe Browsing must be on', 'Fix ChromeSettings')
        ,@("FtpUsers = @('scanner')", 'FtpUsers = @()', 'The FTP login "scanner"', 'FtpUsers')
        ,@("        'filezilla-server | %ProgramData%\filezilla-server\users.xml | filezilla/user[@name=scanner]/session_count_limit | 2'", '', 'at most 2 sessions', 'AppSettings (FTP login limit)')
        ,@("Groups = @{ 'Designers' = @('bob', 'erin') }", "Groups = @{ 'Designers' = @('bob') }", 'group called "Designers"', 'Groups')
        ,@("ChangeAtLogon = @('bob')", 'ChangeAtLogon = @()', 'Make sure bob has to choose', 'ChangeAtLogon')
        ,@("Users = @('bob', 'erin', 'carol')", "Users = @('bob', 'erin')", 'account named "carol"', 'Users (new account)')
    )
    foreach ($c in $cases) {
        if (-not $Full.Contains($c[0])) { continue }   # the two line-ending forms of one case
        $r = Invoke-Check (Edit-Full $c[0] $c[1])
        Assert-Sentence $r $c[2] $c[3]
        Assert ($r.Sentences -le 2) "$($c[3]): $($r.Sentences) sentences printed for one line taken out ($(@($r.Items | ForEach-Object Text) -join ' | '))"
        Assert ($r.Line -match '^config check: [1-9]\d* README sentences not covered, \d+ problems, \d+ taken as done anyway$') "$($c[3]): result line $($r.Line)"
    }
    # the key that could carry it is named
    $r = Invoke-Check (Edit-Full 'IisMaxContentLength = 104857600' 'IisMaxContentLength = 0')
    Assert ($r.Items[0].Key -match 'IisMaxContentLength' -and $r.Items[0].Program -match 'IIS') "upload sentence: key '$($r.Items[0].Key)', program '$($r.Items[0].Program)'"
    # a README that asks for no more than the defaults needs no line: 5 bad passwords is the toolkit's own lockout
    Assert (-not @((Invoke-Check $Full).Items | Where-Object { $_.Text -match 'lock' }).Count) 'the lockout clause was printed though the default covers it'
    $r = Invoke-Check $Full ($Readme -replace '5 or fewer bad', '3 or fewer bad')
    Assert-Sentence $r 'accounts lock after 3 or fewer' 'a lockout below the default'

    # --- part 2: accounts
    $r = Invoke-Check (Edit-Full "Users = @('bob', 'erin', 'carol')" "Users = @('bob', 'erin', 'carol', 'bbanner')")
    Assert-Problem $r "'bbanner' is a name from the example config" 'example name'
    $r = Invoke-Check (Edit-Full "Users = @('bob', 'erin', 'carol')" "Users = @('bob', 'carol')")
    Assert-Problem $r "README user 'erin' is in no list" 'README user in no list'
    $r = Invoke-Check (Edit-Full "Admins = @('alice', 'dave')" "Admins = @('dave')")
    Assert ($r.Stop -match "own account 'alice'") "own account missing: no STOP ($($r.Line))"
    Assert ($r.Line -match 'STOP$') "own account missing: result line $($r.Line)"
    $r = Invoke-Check (Edit-Full "KeepPasswords = @('dave')" 'KeepPasswords = @()')
    Assert-Problem $r "strong password for 'dave'" 'README password not kept'
    $r = Invoke-Check $Full ($Readme -replace 'Example#Strong2026', 'qwerty')
    Assert-Problem $r "KeepPasswords 'dave': the README's password for it is weak" 'weak README password kept'
    $r = Invoke-Check (Edit-Full "KeepPasswords = @('dave')" 'KeepPasswords = @()') ($Readme -replace 'Example#Strong2026', 'qwerty')
    Assert ($r.Problems -eq 0) "a weak README password left out of KeepPasswords is reported: $(@($r.ProblemLines) -join ' | ')"
    # the example's names left in place, none of them on this machine: STOP (the account list is a stand-in)
    function Get-LocalUser { @('alice', 'bob', 'erin', 'dave', 'carol') | ForEach-Object { [pscustomobject]@{ Name = $_ } } }
    function Get-ADUser { throw 'no domain' }; function Get-CimInstance { [pscustomobject]@{ DomainRole = 2 } }   # a stand-alone server
    $ex = Edit-Full "Admins = @('alice', 'dave')" "Admins = @('pparker', 'tstark', 'alice')"
    $ex = $ex.Replace("Users = @('bob', 'erin', 'carol')", "Users = @('bbanner', 'swilson')").Replace("    AppSettings = @(", "    AppSettingsX = @(")
    $r = Invoke-Check $ex -Machine
    Assert (-not $r.Stop -or $r.Stop -notmatch 'none of the') 'STOP although alice has an account'
    $r = Invoke-Check ($ex.Replace("'pparker', 'tstark', 'alice'", "'pparker', 'tstark'")) ($Readme -replace 'alice \(you\)', 'alice') -Machine
    Assert ($r.Stop -match 'none of the 4 names') "the example's names: no STOP ($($r.Stop))"
    Assert-Problem $r "'pparker' is a name from the example config: it is not in the README and has no account here" 'example name, machine'

    # --- part 3: setting lines that cannot be read
    $r = Invoke-Check (Edit-Full 'RdpSettings = @{' 'RdpSetings = @{')
    Assert-Problem $r "'RdpSetings' is no setting" 'unknown key'
    $r = Invoke-Check (Edit-Full 'RdpSettings = @{ DisconnectedMinutes = 5; ShadowConsent = $true }' 'RdpSettings = @{ DisconnectMinutes = 5; ShadowConsent = $true }')
    Assert-Problem $r "RdpSettings has no key 'DisconnectMinutes'" 'unknown sub-key'
    $r = Invoke-Check (Edit-Full '[Server]GuestLogin | 0' '[Server]GuestLogin')
    Assert-Problem $r 'needs four fields' 'three fields'
    $r = Invoke-Check (Edit-Full '[Server]MaxClients | <=40' '[Server] MaxClients | <=40')
    Assert-Problem $r 'without a space' 'a key with a space'
    $r = Invoke-Check (Edit-Full "        '- | %ProgramData%\ExampleApp\app.ini | [Server]GuestLogin | 0'" "        '- | %ProgramData%\ExampleApp\app.ini | [Server]Port | 9999'")
    Assert-Problem $r 'port 9999 is not in the README' 'a port the README does not name'
    $r = Invoke-Check (Edit-Full "        '- | %ProgramData%\ExampleApp\app.ini | [Server]GuestLogin | 0'" "        # opens 9999, closes 8080`n        '- | %ProgramData%\ExampleApp\app.ini | [Server]Port | 9999'")
    Assert (-not @($r.ProblemLines | Where-Object { $_ -match 'port 9999' }).Count) 'a port the config says it opens is reported'
    # a switch of an IIS feature is no listener; a server's own switch is
    $r = Invoke-Check (Edit-Full "        '- | %ProgramData%\ExampleApp\app.ini | [Server]GuestLogin | 0'" "        '- | C:\inetpub\wwwroot\web.config | configuration/system.webServer/httpRedirect@enabled | false'")
    Assert (-not @($r.ProblemLines | Where-Object { $_ -match 'httpRedirect' }).Count) "an httpRedirect switch read as a listener: $(@($r.ProblemLines) -join ' | ')"
    $r = Invoke-Check (Edit-Full "        '- | %ProgramData%\ExampleApp\app.ini | [Server]GuestLogin | 0'" "        '- | %ProgramData%\ExampleApp\app.ini | [Listener]Enabled | false'")
    Assert-Problem $r 'switches a listener off' 'a listener switched off without a comment'
    # with the files read (machine mode, stand-in accounts): a section and a key the file does not have
    $ini = Join-Path $Tmp 'app.ini'; [IO.File]::WriteAllText($ini, "[server]`r`nMaxClients=100`r`n[Log]`r`nLevel=debug`r`n")
    $m = Edit-Full '%ProgramData%\ExampleApp\app.ini | [Server]MaxClients' "$ini | [Server]MaxClients"
    $m = $m.Replace('%ProgramData%\ExampleApp\app.ini | [Server]GuestLogin', "$ini | [Options]GuestLogin").Replace("        'W3SVC", "        # 'W3SVC").Replace("        'filezilla", "        # 'filezilla")
    $r = Invoke-Check $m -Machine
    Assert-Problem $r 'has no section \[Options\]' 'a section the file does not have'
    Assert (-not @($r.ProblemLines | Where-Object { $_ -match 'MaxClients' }).Count) "a key the file has (section in other case) was reported: $(@($r.ProblemLines) -join ' | ')"
    $r = Invoke-Check ($m.Replace('[Options]GuestLogin', '[Log]GuestLogin')) -Machine
    Assert-Problem $r 'has no key \[Log\]GuestLogin' 'a key the file does not have'
    $r = Invoke-Check ($m.Replace("$ini | [Options]", "$(Join-Path $Tmp 'gone.ini') | [Options]")) -Machine
    Assert-Problem $r 'gone\.ini is not there' 'a file that is not there'

    # --- the run calls it at the start of every apply, and repeats the line at the end
    $run = [IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot) 'CP-Run.ps1'))
    Assert ($run -match "Check-Config\.ps1") 'CP-Run.ps1 does not call Check-Config.ps1'
    Assert ($run -match '\$CfgCheck\.Line') 'CP-Run.ps1 does not repeat the result line'
    [Console]::Out.WriteLine('PASSED: Check-Config.ps1 (covered config, one line out per kind, accounts, setting lines, CP-Run call)')
} finally { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
