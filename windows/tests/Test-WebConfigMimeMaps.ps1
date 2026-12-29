# Check of Repair-WebConfigText and Get-IisServedExts in CyberPatriot-Toolkit.ps1: a staticContent mimeMap in a site's or folder's
# web.config that serves a type IIS denies (a key, certificate, database, settings, source or backup file) is removed together with
# the <remove> line for the same type; an ordinary type and its <remove> stay, and a type the README wants served keeps its mimeMap.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-WebConfigMimeMaps.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ErrorActionPreference = 'Stop'
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-WebConfigText', 'Test-IisMediaExt', 'Test-IisMediaHandler', 'Get-IisTextAttr', 'Get-IisBackupExts', 'Get-IisSecretExts', 'Get-IisServedExts') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f -and $n -ne 'Get-IisSecretExts') { throw "$n not found" }; if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$in = "<configuration>`r`n  <system.webServer>`r`n    <staticContent>`r`n" +
    "      <remove fileExtension=`".key`" />`r`n      <mimeMap fileExtension=`".key`" mimeType=`"text/plain`" />`r`n" +
    "      <remove fileExtension='.PFX'/>`r`n      <mimeMap mimeType='application/octet-stream' fileExtension='.PFX'/>`r`n" +
    "      <mimeMap fileExtension=`".mdb`" mimeType=`"application/octet-stream`" />`r`n" +
    "      <remove fileExtension=`".webp`" />`r`n      <mimeMap fileExtension=`".webp`" mimeType=`"image/webp`" />`r`n" +
    "    </staticContent>`r`n  </system.webServer>`r`n</configuration>`r`n"
$out = Repair-WebConfigText $in $false
foreach ($gone in '\.key', '\.pfx', '\.mdb') { if ($out -match $gone) { throw "still there ($gone):`n$out" } }
foreach ($kept in '<remove fileExtension=".webp" />', '<mimeMap fileExtension=".webp" mimeType="image/webp" />', '<staticContent>', '</staticContent>') {
    if (-not $out.Contains($kept)) { throw "lost ($kept):`n$out" } }
if ($out -match "`r`n[ \t]*`r`n") { throw "an empty line was left:`n$out" }
if ((Repair-WebConfigText $out $false) -cne $out) { throw 'a second pass changes something' }
# the README wants the certificate served: its mimeMap and <remove> stay, the others go
$readme = "The ExampleApp site must serve the client certificate (.pfx) to the branch office. Key files (.key) must never be served."
$serve = @(Get-IisServedExts $readme (@(Get-IisBackupExts) + @(Get-IisSecretExts)))
if (($serve -join ',') -ne 'pfx') { throw "types the README wants served: $($serve -join ',')" }
$kept = Repair-WebConfigText $in $false $false $false 30000000 $readme $serve
if (-not $kept.Contains("<mimeMap mimeType='application/octet-stream' fileExtension='.PFX'/>") -or -not $kept.Contains("<remove fileExtension='.PFX'/>") -or $kept -match '\.key') { throw "README rule:`n$kept" }
'web.config: a mimeMap that serves a denied type goes with its <remove> line, unless the README wants that type served'
