# Check of Check-Config.ps1 on READMEs written the way a competition README is built (a company story, "Authorized Administrators:"
# with "(you)" and tab-indented password lines, "Authorized Users:", a "Critical Services:" list, a few free sentences): a workstation,
# a member server and a domain controller. Nothing is dropped silently: a sentence a word list takes out is in the second part with
# that word; a sentence that asks for something special ("must stay", "do not") or names a value is compared even when it holds a
# Windows word (guest, certificate, cache, zone, anonymous); a critical service the config does not carry is printed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-CheckConfigReadmes.ps1   (no admin rights; files in the temp folder)
$Check = Join-Path (Split-Path $PSScriptRoot) 'Check-Config.ps1'
trap { [Console]::Out.WriteLine("FAILED: $_ $($_.ScriptStackTrace)"); exit 1 }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-cfgreadmes-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
function Assert($Ok, [string]$What) { if (-not $Ok) { throw $What } }
$n = 0
function Invoke-Check([string]$CfgText, [string]$ReadmeText) {
    $script:n++; $p = Join-Path $Tmp "cfg$script:n.psd1"; [IO.File]::WriteAllText($p, $CfgText)
    $r = Join-Path $Tmp "README$script:n.txt"; [IO.File]::WriteAllText($r, $ReadmeText)
    & $Check -Config $p -Readme $r -NoMachine -PassThru 6>$null
}
function Show($r) { "part 1: $(@($r.Items | ForEach-Object Text) -join ' | ') / done: $(@($r.Done | ForEach-Object { "[$($_.Word)] $($_.Text)" }) -join ' | ') / problems: $(@($r.ProblemLines) -join ' | ')" }
function Assert-Part1($r, [string]$Part) { Assert (@($r.Items | Where-Object { $_.Text.Contains($Part) }).Count -eq 1) "'$Part' is not in part 1 ($(Show $r))" }
function Assert-NotPart1($r, [string]$Part) { Assert (-not @($r.Items | Where-Object { $_.Text.Contains($Part) }).Count) "'$Part' is in part 1 ($(Show $r))" }
function Assert-Done($r, [string]$Part, [string]$Word) { Assert (@($r.Done | Where-Object { $_.Text.Contains($Part) -and $_.Word -match $Word }).Count -eq 1) "'$Part' is not in the second part with '$Word' ($(Show $r))" }
$T = "`t"

$Workstation = @"
ExampleCo Front Desk Workstation

Scenario
ExampleCo sells garden furniture from a showroom. The front desk PC takes orders and prints delivery notes. A former temp still knew
the shared password and the owner thinks somebody has been using the PC at night.

The front desk uses ExampleTill to take payments. ExampleTill must stay installed. Do not touch the certificate of the till program.
The guest wireless sign-up page must stay on the desktop for visitors.
Anonymous users must not be able to list the accounts of this PC.
Passwords must be at least 10 characters long.

Authorized Administrators:
alice (you)
${T}password: Garden#Bench2026
bob
${T}password: Kettle#Blue77

Authorized Users:
carol
dave

Competition Guidelines
Critical Services:
None
"@
$WorkstationCfg = @"
@{
    Admins = @('alice', 'bob')
    Users = @('carol', 'dave')
    RequiredApps = @('ExampleTill')
    KeepPasswords = @('bob')
}
"@

$Member = @"
ExampleCo File Server

Scenario
ExampleCo's office keeps its drawings on this Windows Server. Staff map the share Drawings$ from their PCs.

The share Drawings$ (C:\Shares\Drawings) must stay, readable by Domain Users only.
Do not change the time zone of this server.
The cache of offline files must stay switched on.
SMB signing must be required.

Authorized Administrators:
alice (you)
${T}password: Drafting!Table88

Authorized Users:
bob
carol

Critical Services:
- SMB
- Remote Desktop
"@
$MemberCfg = @"
@{
    Admins = @('alice')
    Users = @('bob', 'carol')
    CriticalServices = @('SMB')
    Shares = @( @{ Name = 'Drawings$'; Path = 'C:\Shares\Drawings' } )
    KeepPasswords = @('alice')
}
"@

$Dc = @"
ExampleCo Domain Controller

Scenario
This Windows Server is the only domain controller of example.internal. It also answers DNS for the office and holds the user
accounts. An intern was given a domain admin account by mistake.

Zone transfers are not allowed.
Kerberos tickets must be renewed regularly.
The DNS server must forward to server1.example.
Do not remove the policy called ExampleCo Printers.

Authorized Administrators:
alice (you)
${T}password: Domain#Control55

Authorized Users:
bob
carol
erin

Critical Services:
- DNS Server
- Active Directory Domain Services
"@
$DcCfg = @"
@{
    Admins = @('alice')
    Users = @('bob', 'carol', 'erin')
    CriticalServices = @('DNS')
    KeepPasswords = @('alice')
}
"@
try {
    # workstation: a sentence with a Windows word that asks for something special is compared, a plain one goes to the second part
    $r = Invoke-Check $WorkstationCfg $Workstation
    Assert ($r.Problems -eq 0) "workstation: account list read wrong ($(Show $r))"
    Assert-Part1 $r 'Do not touch the certificate of the till program'
    Assert-Part1 $r 'The guest wireless sign-up page must stay'
    Assert-Done $r 'Anonymous users must not be able to list' 'anonymous'
    Assert-NotPart1 $r 'ExampleTill must stay installed'
    Assert-Done $r 'The front desk PC takes orders and prints delivery notes.' 'no requirement word'
    Assert (@($r.Done | Where-Object { $_.Text -match '^(Scenario|Authorized|None)' }).Count -eq 0) "workstation: a heading is in the second part ($(Show $r))"
    Assert-NotPart1 $r 'at least 10 characters'
    Assert (@($r.Done | Where-Object { $_.Text -match 'Defender Firewall|Competition' }).Count -eq 0) "workstation: a list line is in the second part ($(Show $r))"
    Assert ($r.Line -match '^config check: 2 README sentences not covered, 0 problems, \d+ taken as done anyway$') "workstation: result line $($r.Line)"
    $r = Invoke-Check ($WorkstationCfg -replace "RequiredApps = @\('ExampleTill'\)", 'RequiredApps = @()') $Workstation
    Assert-Part1 $r 'ExampleTill must stay installed'

    # member server: a share and a path make a sentence a value one; the Critical Services list is read
    $r = Invoke-Check $MemberCfg $Member
    Assert ($r.Problems -eq 0) "member server: $(Show $r)"
    Assert-NotPart1 $r 'The share Drawings$'
    Assert-Part1 $r 'Do not change the time zone'
    Assert-Part1 $r 'The cache of offline files must stay switched on'
    Assert-Done $r 'SMB signing must be required' 'signed|smb|signing'
    Assert-Part1 $r 'Remote Desktop'
    $r = Invoke-Check ($MemberCfg -replace "CriticalServices = @\('SMB'\)", "CriticalServices = @('SMB', 'RDP')") $Member
    Assert-NotPart1 $r 'Remote Desktop'
    $r = Invoke-Check ($MemberCfg -replace "Shares = @\( @\{ Name = 'Drawings\$'; Path = 'C:\\Shares\\Drawings' \} \)", 'Shares = @()') $Member
    Assert-Part1 $r 'The share Drawings$'

    # domain controller: the list services are covered on a domain controller, a value sentence is compared, a policy name kept
    $r = Invoke-Check $DcCfg $Dc
    Assert ($r.Problems -eq 0) "domain controller: $(Show $r)"
    Assert-Done $r 'Zone transfers are not allowed' 'zone'
    Assert-Done $r 'Kerberos tickets must be renewed' 'kerberos'
    Assert-Part1 $r 'forward to server1.example'
    Assert-Part1 $r 'Do not remove the policy called ExampleCo Printers'
    Assert-NotPart1 $r 'DNS Server'
    Assert-NotPart1 $r 'Active Directory Domain Services'
    # DNS and the directory stay on a domain controller without a line; a print spooler in the list needs one
    $r = Invoke-Check ($DcCfg -replace "CriticalServices = @\('DNS'\)", 'CriticalServices = @()') $Dc
    Assert-NotPart1 $r 'DNS Server'
    $r = Invoke-Check $DcCfg ($Dc -replace '- Active Directory Domain Services', "- Active Directory Domain Services`n- Print Spooler")
    Assert-Part1 $r 'Print Spooler'
    [Console]::Out.WriteLine('PASSED: Check-Config.ps1 on competition-style READMEs (workstation, member server, domain controller: nothing hidden)')
} finally { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
