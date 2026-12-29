# Check of Repair-WebConfigText in CyberPatriot-Toolkit.ps1 for upload limits, handlers, redirect headers and directory browsing: an
# upload limit above IIS's 30000000 bytes (or the config's value) goes back to it, a smaller one stays; a handler whose program lies
# outside Windows and Program Files is removed, Windows' and an installed program's stay; a Refresh or Location header that sends
# visitors to a host the README does not name is removed, one to a named host stays; directory browsing in a sub-folder's own
# web.config is kept when asked, else turned off. In applicationHost.config a handler outside Windows and Program Files is removed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-WebConfigHandlersHeaders.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($fn in 'Repair-WebConfigText', 'Test-IisBrowseNamed', 'Repair-IisForeignHandlers', 'Test-IisMediaExt', 'Test-IisMediaHandler', 'Get-IisTextAttr', 'Get-IisBackupExts', 'Get-IisSecretExts') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $fn }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { [Console]::Out.WriteLine("FAILED: no function $fn"); exit 1 } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$old = $env:windir; $env:windir = 'C:\Windows'
$wc = @'
<configuration><system.webServer>
  <directoryBrowse enabled="true" />
  <security><requestFiltering><requestLimits maxAllowedContentLength="4294967295" /></requestFiltering></security>
  <handlers>
    <add name="Asp" path="*.asp" verb="*" modules="IsapiModule" scriptProcessor="%windir%\system32\inetsrv\asp.dll" />
    <add name="Php" path="*.php" verb="*" modules="FastCgiModule" scriptProcessor="C:\Program Files\PHP\php-cgi.exe" />
    <add name="Odd" path="*.dat" verb="*" modules="IsapiModule" scriptProcessor="C:\ProgramData\ExampleCo\h.dll" />
  </handlers>
  <httpProtocol><customHeaders>
    <add name="Refresh" value="0; url=http://203.0.113.9/login" />
    <add name="Location" value="https://intranet.example/home" />
    <add name="X-Frame-Options" value="SAMEORIGIN" />
  </customHeaders></httpProtocol>
</system.webServer></configuration>
'@
try {
    $readme = 'The staff site links to https://intranet.example for news.'
    $n = Repair-WebConfigText $wc $false $false $false 30000000 $readme
    if ($n -notmatch 'maxAllowedContentLength="30000000"') { throw "the upload limit was not set back: $n" }
    if ($n -match 'h\.dll' -or $n -notmatch 'asp\.dll' -or $n -notmatch 'php-cgi\.exe') { throw "handlers: $n" }
    if ($n -match '203\.0\.113\.9' -or $n -notmatch 'intranet\.example' -or $n -notmatch 'X-Frame-Options') { throw "headers: $n" }
    if ($n -notmatch 'directoryBrowse enabled="false"') { throw 'directory browsing not turned off' }
    if ([xml]$n -isnot [xml]) { throw 'the result is no longer XML' }
    $k = Repair-WebConfigText $wc $false $false $true 50000000 ''
    if ($k -notmatch 'directoryBrowse enabled="true"' -or $k -notmatch 'maxAllowedContentLength="50000000"' -or $k -match 'intranet\.example') { throw "kept browsing / config limit / no README: $k" }
    $s = Repair-WebConfigText '<requestLimits maxAllowedContentLength="1048576" />' $false $false
    if ($s -notmatch '1048576') { throw "a smaller limit was changed: $s" }
    foreach ($c in @('delivery', 'Customers browse the delivery folder and pick their files.', $true), @('delivery', 'The delivery folder shows its list of files.', $true),
                   @('delivery', 'Visitors must not see the list of files in the delivery folder.', $false), @('delivery', 'Our delivery van leaves at nine. The list of drivers is on the wall.', $false),
                   @('delivery', 'Only the folder /delivery shows visitors a list of its files; everywhere else directory listing is off.', $true),
                   @('archive', 'Customers browse the delivery folder and pick their files.', $false), @('delivery', '', $false)) {
        if ((Test-IisBrowseNamed $c[0] $c[1]) -ne $c[2]) { throw "list of files wanted? folder '$($c[0])', README '$($c[1])': not $($c[2])" } }
    $x = [xml]('<configuration><system.webServer><handlers><add name="Asp" scriptProcessor="%windir%\system32\inetsrv\asp.dll" /><add name="Php" scriptProcessor="C:\Program Files\PHP\php-cgi.exe" /></handlers></system.webServer>' +
        '<location path="Site1/tools"><system.webServer><handlers><add name="Odd" scriptProcessor="C:\Users\Public\h.dll" /></handlers></system.webServer></location></configuration>')
    $d = @(Repair-IisForeignHandlers $x)
    if ($d.Count -ne 1 -or $d[0] -notmatch "Odd \(location 'Site1/tools'\)" -or @($x.SelectNodes('//handlers/add')).Count -ne 2) { throw "applicationHost handlers: $($d -join ' | ') / $($x.OuterXml)" }
} finally { $env:windir = $old }
'web.config: upload limit, foreign handlers and redirect headers fixed; a sub-folder''s own directory browsing kept when asked'
