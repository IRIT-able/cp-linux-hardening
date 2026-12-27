# Check of Repair-IisFolderOverrides in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: a folder that allows anonymous
# access, drops SSL or uses another basic logon method than its site gets the site's setting; a folder as strict as its site, and
# one whose site sets nothing, stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisFolderOverrides.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-IisFolderOverrides', 'Test-IisOpenPath', 'Get-IisSslFlags') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } elseif ($n -eq 'Repair-IisFolderOverrides') { throw "$n not found" } }
$a = 'system.webServer><security><authentication'
$x = [xml]@"
<configuration>
<location path="Portal"><system.webServer><security><access sslFlags="Ssl, SslRequireCert" /><authentication><anonymousAuthentication enabled="false" /><basicAuthentication enabled="true" logonMethod="Network" /></authentication></security></system.webServer></location>
<location path="Portal/files"><system.webServer><security><access sslFlags="None" /><authentication><anonymousAuthentication enabled="true" /><basicAuthentication logonMethod="Interactive" /></authentication></security></system.webServer></location>
<location path="Portal/files/deep"><system.webServer><security><authentication><anonymousAuthentication enabled="false" /></authentication></security></system.webServer></location>
<location path="Other/open"><system.webServer><security><authentication><anonymousAuthentication enabled="true" /></authentication></security></system.webServer></location>
</configuration>
"@
$out = @(Repair-IisFolderOverrides $x)
$n = { param($p, $xp) $x.SelectSingleNode("/configuration/location[@path='$p']/system.webServer/security/$xp") }
if ((& $n 'Portal/files' 'authentication/anonymousAuthentication').GetAttribute('enabled') -ne 'false') { throw 'anonymous access left in the folder' }
if ((& $n 'Portal/files' 'access').GetAttribute('sslFlags') -ne 'Ssl, SslRequireCert') { throw 'SSL not required in the folder' }
if ((& $n 'Portal/files' 'authentication/basicAuthentication').GetAttribute('logonMethod') -ne 'Network') { throw 'logon method not the site''s' }
if ((& $n 'Other/open' 'authentication/anonymousAuthentication').GetAttribute('enabled') -ne 'true' -or $out.Count -ne 3) { throw "changes: $($out -join ' | ')" }
if (@(Repair-IisFolderOverrides $x).Count) { throw 'a second run changes something' }
'IIS folders: a setting weaker than the site''s gets the site''s'
