# Check of Full-Audit.ps1's inbound allow rules and Test-OutsidePath: a rule without a Windows group is listed whether it names a
# program or not; a program outside Windows and Program Files, or one that is gone, is flagged; Windows' own rules stay quiet.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditFirewallRules.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
$env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'; $env:ProgramData = 'C:\ProgramData'
$loop = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] -and "$($args[0].Condition)" -eq '$rules' }, $true) | Select-Object -First 1
if (-not $loop) { throw 'firewall rule loop not found in Full-Audit.ps1' }
$fn = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Test-OutsidePath' }, $true) | Select-Object -First 1
if ($fn) { . ([scriptblock]::Create($fn.Extent.Text)) }
$script:out = @(); $script:flags = @()
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Get-NetFirewallPortFilter { process { [pscustomobject]@{ Protocol = 'TCP'; LocalPort = $_.P } } }
function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{ Program = $_.A } } }
function Get-NetFirewallAddressFilter { process { [pscustomobject]@{ RemoteAddress = 'Any' } } }
function Test-Path { param($LiteralPath) $LiteralPath -notmatch 'gone' }
$ScoringExclusionRx = 'CyberPatriot|CCSClient|Bluefire'
$rules = foreach ($x in @(
        @('Example Web', '', '8081', 'Any'), @('Updater', '', '4444', 'C:\ProgramData\upd\svc.exe'), @('Helper', $null, 'Any', '%ProgramData%\h.exe'),
        @('Example App', '', '9000', 'C:\Program Files\App\app.exe'), @('Old App', '', '9001', 'C:\Program Files\gone\app.exe'),
        @('Windows one', '@FirewallAPI.dll,-1', '3389', '%SystemRoot%\system32\svchost.exe'), @('Windows optional', '@FirewallAPI.dll,-2', 'Any', '%SystemRoot%\system32\gone.exe'),
        @('Dressed up', '@FirewallAPI.dll,-3', '4445', 'C:\Users\Public\h.exe'), @('Open for all', '@FirewallAPI.dll,-4', 'Any', 'Any'), @('Client', '', '80', 'C:\CyberPatriot\CCSClient.exe'))) {
    [pscustomobject]@{ DisplayName = $x[0]; Group = $x[1]; P = $x[2]; A = $x[3] } }
. ([scriptblock]::Create($loop.Extent.Text))
$listed = @($script:out | ForEach-Object { if ($_ -match "rule '([^']+)'") { $matches[1] } }) -join ','
if ($listed -ne 'Example Web,Updater,Helper,Example App,Old App,Dressed up,Open for all,Client') { throw "listed: $listed" }
$bad = @($script:flags | ForEach-Object { if ($_ -match "^Firewall allows a program (outside|that is not there).*rule '([^']+)'") { "$($matches[2])=$($matches[1])" } }) -join ','
if ($bad -ne 'Updater=outside,Helper=outside,Old App=that is not there,Dressed up=outside') { throw "flagged: $bad" }

foreach ($c in @('C:\Windows\System32\x.exe', $false), @('c:\windows\system32\..\..\ProgramData\x.exe', $true), @('C:\Windows\Temp\x.exe', $true), @('C:\WindowsX\x.exe', $true), @('"C:\Program Files (x86)\a\b.exe"', $false),
    @('C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpCmdRun.exe', $false), @('\\192.0.2.7\s\x.exe', $true), @('\\?\C:\Windows\x.exe', $false), @('x.exe', $false), @('Any', $false), @('', $false), @('D:\x\..\..\y.exe', $true)) {
    if ((Test-OutsidePath $c[0]) -ne $c[1]) { throw "Test-OutsidePath '$($c[0])': expected $($c[1])" } }
'Full-Audit firewall rules: rules that name a program are listed, programs outside Windows and Program Files flagged'
