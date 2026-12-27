# Check of Repair-IisPoolPrograms in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: a pool's failure settings that
# start a program (orphanActionExe, autoShutdownExe) are cleared and failed workers are no longer kept aside; other pools stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisPoolPrograms.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Repair-IisPoolPrograms' }, $true)
if (-not $f) { throw 'Repair-IisPoolPrograms not found' }; . ([scriptblock]::Create($f.Extent.Text))
$x = [xml]@'
<configuration><system.applicationHost><applicationPools>
  <add name="AppOne"><failure orphanWorkerProcess="true" orphanActionExe="C:\Data\app.cmd" orphanActionParams="-x" /></add>
  <add name="AppTwo"><failure autoShutdownExe="C:\Data\stop.exe" rapidFailProtection="true" /></add>
  <add name="AppThree"><failure rapidFailProtection="true" /></add>
</applicationPools></system.applicationHost></configuration>
'@
$out = @(Repair-IisPoolPrograms $x)
$f1 = $x.SelectSingleNode("//add[@name='AppOne']/failure"); $f2 = $x.SelectSingleNode("//add[@name='AppTwo']/failure"); $f3 = $x.SelectSingleNode("//add[@name='AppThree']/failure")
if ($f1.GetAttribute('orphanWorkerProcess') -ne 'false' -or $f1.HasAttribute('orphanActionExe') -or $f1.HasAttribute('orphanActionParams')) { throw "orphan program left: $($f1.OuterXml)" }
if ($f2.HasAttribute('autoShutdownExe') -or $f2.GetAttribute('rapidFailProtection') -ne 'true') { throw "shutdown program: $($f2.OuterXml)" }
if ($f3.OuterXml -ne '<failure rapidFailProtection="true" />' -or $out.Count -ne 3) { throw "changes: $($out -join ' | ')" }
if (@(Repair-IisPoolPrograms $x).Count) { throw 'a second run changes something' }
'IIS pools: programs started on a worker failure or shutdown are cleared'
