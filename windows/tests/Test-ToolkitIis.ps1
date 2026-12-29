# Set-IIS on a required web site: ordinary pages stay, a page that passes a visitor's input to a shell is found, kept paths are
# only reported, web.config keeps its encoding, an ordinary service account stays, and the ports the sites use are open.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitIis.ps1   (no admin rights; stand-in appcmd, files only in its own temp folder)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'IIS: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-iis-$PID"; foreach ($d in 'site\admin', 'site\u16', 'q') { [void][IO.Directory]::CreateDirectory("$TestDrive\$d") }
. $P\Common.ps1; . ([scriptblock]::Create((Get-ToolkitSource))); Initialize-Toolkit; Set-TestRoots $TestDrive
$script:Cfg = @{ ForensicsDone = $true; KeepPaths = @(); Shares = @(); RequiredApps = @(); CriticalServices = @('IIS') }; $script:Did = [Collections.Generic.List[string]]::new()
$AppCmd = { $a = "$args"
    if ($a -match 'list vdir /text') { "$TestDrive\site" } elseif ($a -match 'list vdir') { 'VDIR "Orders/" (physicalPath:x)' }
    elseif ($a -match 'list site') { 'SITE "Orders" (id:1,bindings:http/*:8080:,https/*:443:www.example.com,http/127.0.0.1:9000:,state:Started)'; 'SITE "Old" (id:2,bindings:http/*:8181:,state:Stopped)' }
    elseif ($a -match 'apppool /text:name') { 'OrdersPool', 'AdminPool', 'SysPool', 'GonePool', 'OffPool', 'NewPwPool', 'DomPool' }
    elseif ($a -match 'apppool (\w+) .*identityType$') { if ($matches[1] -eq 'SysPool') { 'LocalSystem' } else { 'SpecificUser' } }
    elseif ($a -match 'apppool (\w+) .*userName$') { switch ($matches[1]) { 'OrdersPool' { 'svc-orders' } 'AdminPool' { '.\ann' } 'GonePool' { 'svc-gone' } 'OffPool' { '.\svc-off' } 'NewPwPool' { "$env:COMPUTERNAME\bob" } 'DomPool' { 'CORP\svc-web' } } } }
function Get-LocalUser { [CmdletBinding()] param($Name) switch ($Name) { 'svc-orders' { [pscustomobject]@{ Name = $Name; Enabled = $true; PasswordLastSet = (Get-Date).AddDays(-90) } } 'svc-off' { [pscustomobject]@{ Name = $Name; Enabled = $false; PasswordLastSet = (Get-Date).AddDays(-90) } } 'bob' { [pscustomobject]@{ Name = $Name; Enabled = $true; PasswordLastSet = (Get-Date).AddMinutes(1) } } } }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) if ("$Path" -match 'list vdir') { return $true }; Microsoft.PowerShell.Management\Test-Path -LiteralPath "$Path$LiteralPath" }
function Join-Path($a, $b) { "$($a -replace '^C:\\cp-quarantine$', "$TestDrive\q")\$b" }
function New-Item { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $ItemType, [switch]$Force) }
function Invoke-AppCmd($Label) { $script:Did.Add("appcmd $args") }
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$n) [pscustomobject]@{ Status = 'Running' } }; function Start-Service { [CmdletBinding()] param([Parameter(Position = 0)]$n) }; function sc.exe { }
function Get-NetFirewallRule { [CmdletBinding()] param($DisplayName) if ($script:Ports[$DisplayName]) { [pscustomobject]@{ N = $DisplayName } } }; function Get-NetFirewallPortFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$x) process { [pscustomobject]@{ LocalPort = $script:Ports[$x.N] } } }; $script:Ports = @{}
 function Remove-NetFirewallRule { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$x) process { } }
function New-NetFirewallRule { [CmdletBinding()] param($DisplayName, $Direction, $Protocol, $LocalPort, $Action) $script:Ports[$DisplayName] = @($LocalPort | ForEach-Object { "$_" }); $script:Did.Add("allow $($LocalPort -join ',')") }
function Show-NonAdminWrite { }; function Get-GroupMembers { 'ann', 'Administrator' }; function Move-ToQuarantine($Path) { $script:Did.Add("quarantine $(Split-Path $Path -Leaf)") }
try {
    # the whole step on a sample site
    [IO.File]::WriteAllText("$TestDrive\site\load.php", '<?php if ( ! WP_Filesystem() ) { return; }'); [IO.File]::WriteAllText("$TestDrive\site\report.aspx", '<% Process.Start("report.exe"); %>')
    $e = [string][char]0xE9; $xml = '<?xml version="1.0" encoding="ENC"?><configuration><connectionStrings><add name="d" connectionString="Password=S' + $e + 'cret"/></connectionStrings><system.web><customErrors mode=''Off'' /><compilation targetFramework="4.8" debug="true"/><trace enabled="true"/></system.web><system.webServer><directoryBrowse enabled=''true'' /><httpErrors errorMode="Detailed" /><security><requestFiltering allowDoubleEscaping="true" /></security><handlers accessPolicy="Read, Write, Script, Execute" /></system.webServer></configuration>'
    $w8 = "$TestDrive\site\web.config"; $w16 = "$TestDrive\site\u16\web.config"; $wok = "$TestDrive\site\admin\web.config"
    [IO.File]::WriteAllText($w8, $xml.Replace('ENC', 'utf-8'), (New-Object Text.UTF8Encoding $false)); [IO.File]::WriteAllText($w16, $xml.Replace('ENC', 'utf-16'), [Text.Encoding]::Unicode); [IO.File]::SetAttributes($w16, 'Hidden')
    $ok = '<configuration><system.webServer><handlers accessPolicy="Read, Script" /></system.webServer></configuration>'; [IO.File]::WriteAllText($wok, $ok)
    Set-IIS
    foreach ($x in '.bak', '.old', '.swp') { if ($Did -notcontains "appcmd set config /section:system.webServer/security/requestFiltering /+fileExtensions.[fileExtension='$x',allowed='false']") { throw "$x files not denied at server level" } }
    if ($Did -match 'allowUnlisted') { throw 'allowUnlisted changed' }
    if ($Did -match '^quarantine') { throw "ordinary pages moved away: $($Did -match '^quarantine' -join ', ')" }
    if (-not ($Out -match 'check it: .*report\.aspx')) { throw 'a page that starts a program is not reported' }
    foreach ($w in $w8, $w16) {
        $x = New-Object Xml.XmlDocument; $x.Load($w); $c = $x.configuration; $s = $c.'system.webServer'
        $v = "$($c.connectionStrings.add.connectionString)|$($c.'system.web'.customErrors.mode)|$($c.'system.web'.compilation.debug)|$($c.'system.web'.trace.enabled)|$($s.directoryBrowse.enabled)|$($s.httpErrors.errorMode)|$($s.security.requestFiltering.allowDoubleEscaping)|$($s.handlers.accessPolicy)"
        if ($v -cne "Password=S${e}cret|RemoteOnly|false|false|false|DetailedLocalOnly|false|Read, Script") { throw "${w}: $v" }
    }
    if ([IO.File]::ReadAllText($wok) -cne $ok) { throw 'a web.config with nothing to fix was rewritten' }
    if (-not ([IO.File]::GetAttributes($w16) -band [IO.FileAttributes]::Hidden)) { throw 'file attributes lost' }
    if (@([IO.Directory]::GetFiles("$TestDrive\q")).Count -ne 2) { throw 'no copy of the old web.config files' }
    if ($Did -notcontains 'allow 80,443' -or $Did -notcontains 'allow 8080') { throw "firewall: $($Did -like 'allow*' -join '; ')" }
    $pools = @($Did | Where-Object { $_ -match 'set apppool (\w+)' } | ForEach-Object { $matches[1] } | Sort-Object -Unique); if (($pools -join ',') -ne 'AdminPool,GonePool,NewPwPool,OffPool,SysPool') { throw "pools switched to ApplicationPoolIdentity: $($pools -join ', ')" }
    if (-not ($Out -match "OrdersPool' runs as svc-orders \(not an administrator\) - kept")) { throw 'the kept service account is not reported' }
    $t0 = [IO.File]::ReadAllText($w8); $Did.Clear(); Set-IIS; if ([IO.File]::ReadAllText($w8) -cne $t0 -or $Did -match '^allow') { throw 'a second run changes web.config or the firewall again' }

    # the user step keeps an ordinary pool account and its password; nobody else's, and only when IIS is required
    function Get-CimInstance { }; function Get-ScheduledTask { }; $script:IisCritical = $true
    $need = @((Get-NeededAccounts).Keys | Sort-Object) -join ','; if ($need -ne 'svc-orders') { throw "accounts of app pools: $need" }
    $script:IisCritical = $false; if ((Get-NeededAccounts).Count) { throw 'app pool accounts kept though IIS is not required' }

    # a folder with a CGI program keeps Execute, never Write; bin is ASP.NET's own
    $cg = '<configuration><system.webServer><handlers accessPolicy="Read, Write, Execute, Script" /></system.webServer></configuration>'
    foreach ($x in @('cgi-bin', 'Read, Execute, Script'), @('bin', 'Read, Script')) {
        [void][IO.Directory]::CreateDirectory("$TestDrive\h$($x[0])\$($x[0])"); [IO.File]::WriteAllText("$TestDrive\h$($x[0])\$($x[0])\a.dll", 'x'); $wh = "$TestDrive\h$($x[0])\web.config"; [IO.File]::WriteAllText($wh, $cg)
        Repair-WebConfig $wh; if ([IO.File]::ReadAllText($wh) -notmatch ('accessPolicy="' + $x[1] + '"')) { throw "handlers with a program in $($x[0]): $([IO.File]::ReadAllText($wh))" } }

    # pages that pass a visitor's input to a shell (a ping form without any check), and pages that do not. Text only, nothing is written.
    foreach ($s in @('.php', '<?php system("ping -n 1 " . $_GET["host"]); ?>'), @('.php', "<?php`r`n`$h = `$_POST['host'];`r`necho '<h1>Ping</h1>';`r`nsystem('ping ' . `$h);"),
        @('.py', 'form = cgi.FieldStorage(); os.system("ping " + form["host"].value)'), @('.jsp', '<% Runtime.getRuntime().exec("ping " + request.getParameter("host")); %>')) { if (-not (Test-WebShell $s[1] $s[0])) { throw "input to a shell not seen: $($s[1])" } }
    foreach ($s in @('.php', '<?php $x = base64_decode( $_POST["d"] ); $db->exec( $sql . $_GET["a"] );'), @('.php', '<?php $f = $_GET["f"]; echo $f; system( "sync" );'), @('.aspx', '<asp:TextBox id="t" runat="server"/><% string s = t.Text; %>'),
        @('.aspx', '<% Process.Start("report.exe"); %>'), @('.ps1', 'powershell -File x.ps1')) { if (Test-WebShell $s[1] $s[0]) { throw "an ordinary page taken for a web shell: $($s[1])" } }
    foreach ($d in 'C:\', 'D:', 'C:\Users', 'C:\Windows\', 'C:\Program Files (x86)') { if (-not (Test-BroadFolder $d)) { throw "$d would be searched as a site folder" } }
    foreach ($d in 'C:\inetpub\wwwroot', 'C:\Users\Public\site', 'D:\web') { if (Test-BroadFolder $d) { throw "$d is a site folder" } }

    # a page that counts as one goes, but not from a kept path
    function Test-WebShell($Text, $Ext) { $Text -match 'WP_Filesystem' }
    $Did.Clear(); Set-IIS; if ($Did -notcontains 'quarantine load.php') { throw 'a web shell stays' }
    $Did.Clear(); $Out.Clear(); $Cfg.KeepPaths = @("$TestDrive\site"); Set-IIS
    if ($Did -match '^quarantine' -or -not ($Out -match 'WEB SHELL\? \(kept path\): .*load\.php')) { throw 'kept path: a page was moved, or it is not reported' }
    'IIS: only pages that pass input to a shell go, kept paths stay, web.config keeps its encoding, service accounts and site ports work'
} finally { foreach ($f in [IO.Directory]::GetFiles($TestDrive, '*', 'AllDirectories')) { [IO.File]::SetAttributes($f, 'Normal') }; [IO.Directory]::Delete($TestDrive, $true) }
