# Check of Repair-WebConfigText in CyberPatriot-Toolkit.ps1: a web.config line that lets any site read the pages (Access-Control-
# Allow-Origin *), makes a folder IIS hides servable (<remove segment="App_Data"/>) or gives backup files a MIME type is removed;
# a named origin, other segments and ordinary MIME types stay, and a second pass changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-WebConfigExposure.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-WebConfigText', 'Test-IisMediaExt', 'Test-IisMediaHandler', 'Get-IisTextAttr', 'Get-IisBackupExts', 'Get-IisSecretExts') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text)) }
$in = "<configuration>`r`n  <system.webServer>`r`n    <httpProtocol><customHeaders>`r`n      <add name=`"Access-Control-Allow-Origin`" value=`"*`" />`r`n      <add value='*' name='access-control-allow-origin'/>`r`n" +
    "      <add name=`"Access-Control-Allow-Origin`" value=`"https://www.example.com`" />`r`n    </customHeaders></httpProtocol>`r`n    <security><requestFiltering><hiddenSegments>`r`n" +
    "      <remove segment=`"App_Data`" />`r`n      <add segment=`"private`" />`r`n    </hiddenSegments></requestFiltering></security>`r`n    <staticContent>`r`n" +
    "      <mimeMap fileExtension=`".bak`" mimeType=`"application/octet-stream`" />`r`n      <mimeMap fileExtension=`".webp`" mimeType=`"image/webp`" />`r`n    </staticContent>`r`n  </system.webServer>`r`n</configuration>`r`n"
$out = Repair-WebConfigText $in $false
foreach ($gone in 'value="\*"', "value='\*'", 'remove segment', '\.bak') { if ($out -match $gone) { throw "still there ($gone):`n$out" } }
foreach ($kept in 'https://www\.example\.com', 'add segment="private"', '\.webp') { if ($out -notmatch $kept) { throw "lost ($kept):`n$out" } }
if ($out -match "`r`n[ \t]*`r`n") { throw "an empty line was left:`n$out" }
if ((Repair-WebConfigText $out $false) -cne $out) { throw 'a second pass changes something' }
'web.config: a CORS * header, an un-hidden App_Data and a backup MIME type are removed'
