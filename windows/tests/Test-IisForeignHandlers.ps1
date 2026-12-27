# Check of Get-IisForeignHandlers in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: a handler mapping whose DLL or
# program lies outside the Windows folder is reported with its location; Windows' own handlers are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisForeignHandlers.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-IisForeignHandlers' }, $true)
if (-not $f) { throw 'Get-IisForeignHandlers not found' }; . ([scriptblock]::Create($f.Extent.Text))
$old = $env:windir; $env:windir = 'C:\Windows'
try {
    $x = [xml]@'
<configuration><system.webServer><handlers>
  <add name="ASPClassic" path="*.asp" verb="GET,POST" modules="IsapiModule" scriptProcessor="%windir%\system32\inetsrv\asp.dll" />
  <add name="NetFx" path="*.aspx" modules="IsapiModule" scriptProcessor="C:\Windows\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll" />
</handlers></system.webServer>
<location path="Site One/tools"><system.webServer><handlers><add name="Helper" path="*.dat" verb="*" modules="IsapiModule" scriptProcessor="C:\Data\helper.dll" /></handlers></system.webServer></location>
</configuration>
'@
    $r = @(Get-IisForeignHandlers $x)
    if ($r.Count -ne 1 -or $r[0] -notmatch "Helper \(location 'Site One/tools', IsapiModule for \*\.dat\) runs C:\\Data\\helper\.dll") { throw "found: $($r -join ' | ')" }
} finally { $env:windir = $old }
'IIS handlers: one outside the Windows folder is reported with its location'
