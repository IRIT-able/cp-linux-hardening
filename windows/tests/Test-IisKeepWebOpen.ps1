# Check of KeepWebOpen in CyberPatriot-Toolkit.ps1: a folder the README leaves open keeps anonymous access (Repair-IisFolderOverrides)
# and its CORS * header (Repair-WebConfigText, Get-IisOpenDirs); a folder's SSL flags and logon method change only when they are
# really weaker than the site's, not merely different. An empty list and an empty configuration change nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisKeepWebOpen.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-IisFolderOverrides', 'Test-IisOpenPath', 'Get-IisSslFlags', 'Get-IisOpenDirs', 'Repair-WebConfigText', 'Test-IisMediaExt', 'Test-IisMediaHandler', 'Get-IisTextAttr', 'Get-IisBackupExts', 'Get-IisSecretExts') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text)) }
$x = [xml]@'
<configuration>
<location path="Portal"><system.webServer><security><access sslFlags="Ssl, SslRequireCert" /><authentication><anonymousAuthentication enabled="false" /><basicAuthentication logonMethod="ClearText" /></authentication></security></system.webServer></location>
<location path="Portal/files"><system.webServer><security><access sslFlags="Ssl, SslNegotiateCert, Ssl128" /><authentication><anonymousAuthentication enabled="true" /><basicAuthentication logonMethod="Network" /></authentication></security></system.webServer></location>
<location path="Portal/files/inner"><system.webServer><security><authentication><anonymousAuthentication enabled="true" /></authentication></security></system.webServer></location>
<location path="Portal/admin"><system.webServer><security><access sslFlags="Ssl, SslRequireCert, Ssl128" /><authentication><anonymousAuthentication enabled="true" /><basicAuthentication logonMethod="Batch" /></authentication></security></system.webServer></location>
</configuration>
'@
$out = @(Repair-IisFolderOverrides $x @('Portal/files/'))
$n = { param($p, $xp, $a) $x.SelectSingleNode("/configuration/location[@path='$p']/system.webServer/security/$xp").GetAttribute($a) }
if ((& $n 'Portal/files' 'authentication/anonymousAuthentication' 'enabled') -ne 'true' -or (& $n 'Portal/files/inner' 'authentication/anonymousAuthentication' 'enabled') -ne 'true') { throw 'a folder left open by the README was closed' }
if ((& $n 'Portal/files' 'authentication/basicAuthentication' 'logonMethod') -ne 'Network') { throw 'Network changed: it is no weaker than ClearText' }
if ((& $n 'Portal/files' 'access' 'sslFlags') -ne 'Ssl, Ssl128, SslRequireCert') { throw "sslFlags: $(& $n 'Portal/files' 'access' 'sslFlags')" }
if ((& $n 'Portal/admin' 'access' 'sslFlags') -ne 'Ssl, SslRequireCert, Ssl128') { throw 'stronger SSL flags changed' }
if ((& $n 'Portal/admin' 'authentication/anonymousAuthentication' 'enabled') -ne 'false' -or (& $n 'Portal/admin' 'authentication/basicAuthentication' 'logonMethod') -ne 'ClearText') { throw 'a folder not left open keeps its weaker settings' }
if ($out.Count -ne 3) { throw "changes: $($out -join ' | ')" }
if (@(Repair-IisFolderOverrides ([xml]'<configuration />') @()).Count -or @(Repair-IisFolderOverrides $x @('Portal/files')).Count) { throw 'empty input, or a second run, changed something' }
$v = 'VDIR "Portal/" (physicalPath:C:\web\portal)', 'VDIR "Portal/api/" (physicalPath:D:\api)', ''
$d = @(Get-IisOpenDirs $v @('Portal/api/v1', 'Portal/files', 'C:\Data\open\', 'Other/x', '')) -join ','
if ($d -ne 'D:\api\v1,C:\web\portal\files,C:\Data\open') { throw "open folders: $d" }
if (@(Get-IisOpenDirs $null $null).Count -or @(Get-IisOpenDirs @() @('Portal/x')).Count) { throw 'empty input found folders' }
$wc = "<add name=`"Access-Control-Allow-Origin`" value=`"*`" />`r`n<remove segment=`"App_Data`" />`r`n"
if ((Repair-WebConfigText $wc $false $true) -notmatch 'Access-Control' -or (Repair-WebConfigText $wc $false $true) -match 'App_Data') { throw 'a kept folder: CORS stays, the hidden folder rule still goes' }
if ((Repair-WebConfigText $wc $false $false) -match 'Access-Control' -or (Repair-WebConfigText '' $false $true) -ne '') { throw 'CORS * elsewhere, or empty text' }
'IIS: folders the README leaves open stay open; SSL and logon method change only when weaker'
