# Check of Repair-IisSiteLogging in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: a site with logging off gets it
# back, a log without the client's address or the user name records them, a folder that does not log is logged; good sites stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisSiteLogging.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Repair-IisSiteLogging' }, $true)
if (-not $f) { throw 'Repair-IisSiteLogging not found' }; . ([scriptblock]::Create($f.Extent.Text))
$x = [xml]@'
<configuration><system.applicationHost><sites>
  <site name="One" id="1"><logFile enabled="false" /></site>
  <site name="Two" id="2"><logFile logExtFileFlags="Date,Time,Method,UriStem" /></site>
  <site name="Three" id="3"><logFile logExtFileFlags="Date,Time,ClientIP,UserName" /></site>
  <siteDefaults><logFile logFormat="W3C" /></siteDefaults>
</sites></system.applicationHost>
<location path="Three/api"><system.webServer><httpLogging dontLog="true" /></system.webServer></location>
</configuration>
'@
$out = @(Repair-IisSiteLogging $x)
$g = { param($s) $x.SelectSingleNode("//site[@name='$s']/logFile") }
if ((& $g 'One').GetAttribute('enabled') -ne 'true') { throw 'logging still off' }
if ((& $g 'Two').GetAttribute('logExtFileFlags') -ne 'Date,Time,Method,UriStem,ClientIP,UserName') { throw "flags: $((& $g 'Two').GetAttribute('logExtFileFlags'))" }
if ((& $g 'Three').GetAttribute('logExtFileFlags') -ne 'Date,Time,ClientIP,UserName') { throw 'a good log changed' }
if ($x.SelectSingleNode('//httpLogging').GetAttribute('dontLog') -ne 'false' -or $out.Count -ne 3) { throw "changes: $($out -join ' | ')" }
if (@(Repair-IisSiteLogging $x).Count) { throw 'a second run changes something' }
'IIS logging: every site and folder logs, with the client address and user name'
