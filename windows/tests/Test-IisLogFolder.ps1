# Check of Repair-IisSiteLogging in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: a site's (or the site defaults')
# log folder inside the content folder of any site goes back to IIS's own %SystemDrive%\inetpub\logs\LogFiles; a log folder
# elsewhere and IIS's own stay, and a second run changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisLogFolder.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Repair-IisSiteLogging' }, $true)
if (-not $f) { throw 'Repair-IisSiteLogging not found' }; . ([scriptblock]::Create($f.Extent.Text))
$x = [xml]@'
<configuration><system.applicationHost><sites>
  <site name="One" id="1"><application path="/"><virtualDirectory path="/" physicalPath="C:\inetpub\exampleco" /></application><logFile directory="C:\inetpub\exampleco\logs" /></site>
  <site name="Two" id="2"><application path="/"><virtualDirectory path="/" physicalPath="C:\Data\Example\web" /></application><logFile directory="c:/inetpub/exampleco" /></site>
  <site name="Three" id="3"><application path="/"><virtualDirectory path="/" physicalPath="C:\Data\Example\shop" /></application><logFile directory="D:\IISLogs" /></site>
  <site name="Four" id="4"><application path="/"><virtualDirectory path="/" physicalPath="C:\Data\Example\api" /></application><logFile directory="%SystemDrive%\inetpub\logs\LogFiles" /></site>
  <siteDefaults><logFile directory="C:\Data\Example\shop\App_Data\logs" /></siteDefaults>
</sites></system.applicationHost></configuration>
'@
$out = @(Repair-IisSiteLogging $x)
$d = { param($s) $x.SelectSingleNode("//site[@name='$s']/logFile").GetAttribute('directory') }
$home_ = '%SystemDrive%\inetpub\logs\LogFiles'
if ((& $d 'One') -ne $home_) { throw "a log inside its own site: $(& $d 'One')" }
if ((& $d 'Two') -ne $home_) { throw "a log in another site's folder: $(& $d 'Two')" }
if ((& $d 'Three') -ne 'D:\IISLogs' -or (& $d 'Four') -ne $home_) { throw 'a log folder outside the sites changed' }
if ($x.SelectSingleNode('//siteDefaults/logFile').GetAttribute('directory') -ne $home_) { throw 'the site defaults log inside a site' }
if ($out.Count -ne 3 -or $out[0] -notmatch 'C:\\inetpub\\exampleco\\logs') { throw "changes: $($out -join ' | ')" }
if (@(Repair-IisSiteLogging $x).Count) { throw 'a second run changes something' }
'IIS logging: a log folder inside a web site''s files goes back to IIS''s own'
