# Check of Repair-IisPoolEnvironment in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: .NET profiler variables of
# a pool (or of the pool defaults) are removed, other variables stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisPoolEnvironment.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Repair-IisPoolEnvironment' }, $true)
if (-not $f) { throw 'Repair-IisPoolEnvironment not found' }; . ([scriptblock]::Create($f.Extent.Text))
$x = [xml]@'
<configuration><system.applicationHost><applicationPools>
  <add name="AppOne"><environmentVariables><add name="COR_ENABLE_PROFILING" value="1" /><add name="COR_PROFILER_PATH" value="C:\Data\p.dll" /><add name="APP_MODE" value="live" /></environmentVariables></add>
  <applicationPoolDefaults><environmentVariables><add name="CORECLR_PROFILER" value="{00000000-0000-0000-0000-000000000001}" /></environmentVariables></applicationPoolDefaults>
</applicationPools></system.applicationHost></configuration>
'@
$out = @(Repair-IisPoolEnvironment $x)
$left = @($x.SelectNodes('//environmentVariables/add') | ForEach-Object { $_.GetAttribute('name') }) -join ','
if ($left -ne 'APP_MODE' -or $out.Count -ne 3) { throw "left: $left; changes: $($out -join ' | ')" }
if (@(Repair-IisPoolEnvironment $x).Count) { throw 'a second run changes something' }
'IIS pools: .NET profiler environment variables removed, others kept'
