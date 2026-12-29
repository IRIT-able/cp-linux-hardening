# Check of Repair-WebConfigText and Get-IisServedExts in CyberPatriot-Toolkit.ps1: a request filtering line that explicitly allows a
# backup or source file type (.bak, .old ...) in a site's or folder's web.config is turned into allowed="false", in either attribute
# order and either kind of quotes; another type stays allowed, and a type the README wants served keeps its allow.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-WebConfigBackupExts.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-WebConfigText', 'Test-IisMediaExt', 'Test-IisMediaHandler', 'Get-IisTextAttr', 'Get-IisBackupExts', 'Get-IisSecretExts', 'Get-IisServedExts') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f -and $n -notmatch '^Get-Iis(Served|Backup|Secret)Exts$') { throw "$n not found" }; if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$in = "<configuration>`r`n  <system.webServer>`r`n    <security><requestFiltering><fileExtensions allowUnlisted=`"true`">`r`n" +
    "      <add fileExtension=`".bak`" allowed=`"true`" />`r`n      <add allowed='true' fileExtension='.old'/>`r`n      <add fileExtension=`".pdf`" allowed=`"true`" />`r`n" +
    "    </fileExtensions></requestFiltering></security>`r`n  </system.webServer>`r`n</configuration>`r`n"
$out = Repair-WebConfigText $in $false
foreach ($want in '<add fileExtension=".bak" allowed="false" />', "<add allowed='false' fileExtension='.old'/>", '<add fileExtension=".pdf" allowed="true" />', 'allowUnlisted="true"') {
    if (-not $out.Contains($want)) { throw "missing ($want):`n$out" } }
if ((Repair-WebConfigText $out $false) -cne $out) { throw 'a second pass changes something' }
# the README wants the backups served: that allow stays
$readme = "The ExampleApp site must serve the nightly .bak exports to the branch office. Old pages (.old) must never be served."
$serve = @(Get-IisServedExts $readme); if (($serve -join ',') -ne 'bak') { throw "types the README wants served: $($serve -join ',')" }
$kept = Repair-WebConfigText $in $false $false $false 30000000 $readme $serve
if (-not $kept.Contains('<add fileExtension=".bak" allowed="true" />') -or -not $kept.Contains("<add allowed='false' fileExtension='.old'/>")) { throw "README rule:`n$kept" }
if (@(Get-IisServedExts '').Count -or @(Get-IisServedExts 'Backups are kept in D:\Backup as .bak files.').Count) { throw 'a type served without the README asking' }
'web.config: an explicit allow of a backup or source file type is turned off, unless the README wants that type served'
