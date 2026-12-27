# Check of the IisLogonMethod config key in CyberPatriot-Toolkit.ps1: the basic-authentication logon method a README names for a
# site or folder is written whichever way it goes (weaker than the site's too), a location is added for a path that has none, the
# folder check does not turn the README's value back, a path the README does not name still changes only when weaker, a second
# run changes nothing and a wrong method is reported.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisReadmeLogonMethod.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-IisFolderOverrides', 'Test-IisOpenPath', 'Get-IisSslFlags', 'Get-IisReadmeLogonMethods', 'Set-IisReadmeLogonMethods') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text)) }
$script:Warned = @(); function Warn($m) { $script:Warned += $m }
$x = [xml]@'
<configuration>
<location path="Site1"><system.webServer><security><authentication><basicAuthentication logonMethod="ClearText" /></authentication></security></system.webServer></location>
<location path="Site1/upload"><system.webServer><security><authentication><basicAuthentication logonMethod="Network" /></authentication></security></system.webServer></location>
<location path="Site1/other"><system.webServer><security><authentication><basicAuthentication logonMethod="Interactive" /></authentication></security></system.webServer></location>
</configuration>
'@
$Cfg = @{ KeepWebOpen = @(); IisLogonMethod = @{ 'Site1/upload' = 'Interactive'; 'Site1\new/' = 'Batch'; 'Site1/bad' = 'Kerberos' } }
$n = { param($p) $l = @($x.SelectNodes('/configuration/location') | Where-Object { $_.GetAttribute('path') -eq $p })[0]; if ($l) { $l.SelectSingleNode('system.webServer/security/authentication/basicAuthentication').GetAttribute('logonMethod') } }
$out = @(Repair-IisFolderOverrides $x) + @(Set-IisReadmeLogonMethods $x)
if ((& $n 'Site1/upload') -ne 'Interactive') { throw "the README's weaker method is not written: $(& $n 'Site1/upload') ($($out -join ' | '))" }
if ((& $n 'Site1/new') -ne 'Batch') { throw "no location added for a README path: $($x.OuterXml)" }
if ((& $n 'Site1/other') -ne 'ClearText') { throw 'a path the README does not name is no longer made as strong as its site' }
if (-not ($script:Warned -match "IisLogonMethod 'Site1/bad'")) { throw "a wrong method is not reported: $($script:Warned -join ' | ')" }
$again = @(Repair-IisFolderOverrides $x) + @(Set-IisReadmeLogonMethods $x)
if ($again) { throw "a second run changes: $($again -join ' | ')" }
$Cfg = @{ KeepWebOpen = @(); IisLogonMethod = @{ 'Site1/upload' = 'ClearText' } }; [void]@(Set-IisReadmeLogonMethods $x)
if ((& $n 'Site1/upload') -ne 'ClearText') { throw 'a stronger README method is not written' }
'IIS logon method: the README''s value is written for its path either way; other paths change only when weaker'
