# Check of three everyday questions in Forensics-Report.ps1: an account's SID, what was typed in PowerShell and the entries of the hosts file.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportEveryday.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-day-$PID"
try {
    # The account running the test, with its SID as Windows gives it.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent(); $name = $me.Name.Split('\')[-1]; $users = @($name)
    $got = Invoke-Question "What is the SID of the account $name`?"
    Assert ($got -match "ACCOUNT .*$([regex]::Escape($me.User.Value))$") 'the SID of the account is not shown' $got
    $users = @()

    $real = ${function:Show-PsHistory}; $realHosts = ${function:Show-HostsFile}
    function Show-PsHistory { W 'HISTORY-PART' }
    function Show-HostsFile { W 'HOSTS-PART' }
    foreach ($q in 'What was the last command riley ran in PowerShell?', 'Which host did riley download a tool from with PowerShell?', 'What command did the attacker type in PowerShell to add the user?', 'See the PowerShell history of riley.') {
        $got = Invoke-Question $q; Assert ($got -match 'HISTORY-PART') "PowerShell history not shown for: $q" $got }
    foreach ($q in 'Which address does the hosts file give for www.example.org?', 'Something in C:\Windows\System32\drivers\etc\hosts was changed. What?') {
        $got = Invoke-Question $q; Assert ($got -match 'HOSTS-PART') "hosts file not shown for: $q" $got }
    $got = Invoke-Question 'Which user owns the printer?'; Assert (-not ($got -match '-PART')) 'history or hosts shown for a question about neither' $got

    [void][IO.Directory]::CreateDirectory("$root\Users\riley\h"); $f = "$root\Users\riley\h\ConsoleHost_history.txt"
    [IO.File]::WriteAllText($f, ((1..45 | ForEach-Object { "echo $_" }) + 'iwr https://files.example.org/tool.zip -OutFile t.zip' -join "`r`n") + "`r`n")
    $lines.Clear(); & $real "$root\Users\*\h\*_history.txt"
    Assert ($lines -match 'HISTORY riley \(46 commands, the last 40 shown,') 'history heading' $lines
    Assert ($lines -match 'hosts in URLs: files\.example\.org$') 'hosts in the history' $lines
    Assert (-not ($lines -match 'echo 6$') -and ($lines -match 'echo 7$')) 'the last 40 commands' $lines
    [IO.File]::WriteAllText("$root\hosts", "# comment`r`n`t# another`r`n`r`n 203.0.113.9  www.example.org # note`r`n")
    $lines.Clear(); & $realHosts "$root\hosts"
    Assert ($lines.Count -eq 2 -and $lines[1] -match '^\s+203\.0\.113\.9  www\.example\.org # note$') 'hosts entries' $lines
    # Automatic sign-in with its stored password, and every program that listens: two on one port, a script host by its command line.
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path) if ($Path -like '*\Winlogon') { $script:Winlogon } }
    $script:Winlogon = [pscustomobject]@{ AutoAdminLogon = '1'; DefaultUserName = 'riley'; DefaultPassword = 'Sample-1' }; $lines.Clear(); Show-AutoLogon
    Assert ($lines -match 'DefaultUserName = riley  DefaultPassword = Sample-1') 'the stored sign-in password is not shown' $lines
    $script:Winlogon = [pscustomobject]@{ AutoAdminLogon = '0'; DefaultUserName = 'riley' }; $lines.Clear(); Show-AutoLogon; Assert (-not $lines.Count) 'automatic sign-in shown although it is off' $lines
    function Get-NetTCPConnection { [CmdletBinding()] param($State) foreach ($x in @(8080, '0.0.0.0', 11), @(8080, '127.0.0.1', 12), @(8080, '0.0.0.0', 11), @(135, '0.0.0.0', 13)) { [pscustomobject]@{ LocalPort = $x[0]; LocalAddress = $x[1]; OwningProcess = $x[2] } } }
    function Get-Process { [CmdletBinding()] param($Id) [pscustomobject]@{ ProcessName = "p$Id"; Path = "C:\p$Id.exe" } }
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName, $Filter) if ($Filter -match '=12$') { [pscustomobject]@{ CommandLine = 'powershell.exe -File C:\x.ps1' } } }
    $lines.Clear(); Show-ListeningPorts
    Assert ($lines.Count -eq 3 -and $lines[1] -match '8080 +0\.0\.0\.0 +p11 +C:\\p11\.exe$' -and $lines[2] -match '8080 +127\.0\.0\.1 +p12 +powershell\.exe -File C:\\x\.ps1$') 'listening ports' $lines
    # What counts as an account:password line is the same here and in the run, which moves those files.
    $rx = @(foreach ($f in $Report, (Join-Path (Split-Path $Report) 'CyberPatriot-Toolkit.ps1')) { [regex]::Match([IO.File]::ReadAllText((Resolve-Path $f)), '(?m)^\$CredLineRe = .*$').Value.Trim() })
    Assert ($rx[0] -and $rx[0] -ceq $rx[1]) 'the pattern for account:password lines differs from the toolkit' $rx
    # Both are in the summary for every image.
    $text = [IO.File]::ReadAllText((Resolve-Path $Report))
    Assert ($text -match '(?m)^Show-PsHistory\r?$' -and $text -match '(?m)^Show-HostsFile\r?$') 'not in the system summary'
    'Everyday questions: account SIDs, PowerShell history and hosts file entries shown'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
