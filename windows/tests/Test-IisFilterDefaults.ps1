# Check of Repair-IisFilterDefaults in CyberPatriot-Toolkit.ps1 on a sample applicationHost.config: IIS's own server-level
# request filtering comes back in the XML: a refused file type that is missing, allowed or taken away with <remove> is refused
# again, a hidden folder name that is missing or removed is hidden again; a file type the README wants served stays allowed;
# other entries stay and a second run changes nothing. Repair-IisHostConfig runs it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisFilterDefaults.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($s in $ast.EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Repair-IisFilterDefaults', 'Get-IisServedExts') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$IisDeniedExts', '$IisHiddenSegments')) { . ([scriptblock]::Create($s.Extent.Text)) } }
if (-not (Get-Command Repair-IisFilterDefaults -ErrorAction SilentlyContinue)) { throw 'Repair-IisFilterDefaults not found' }
$host_ = [IO.File]::ReadAllText($Toolkit)
if ($host_ -notmatch "foreach \(\`$fn in [^)]*'Repair-IisFilterDefaults'") { throw 'Repair-IisHostConfig does not run Repair-IisFilterDefaults' }
$script:Warned = @(); function Warn($m) { $script:Warned += $m }
$script:Readme = 'ExampleCo staff download the price list as an .mdb file from the intranet site.'
function Get-ReadmeText { $script:Readme }
$x = [xml]@'
<configuration><system.webServer><security><requestFiltering allowDoubleEscaping="false">
  <fileExtensions allowUnlisted="true"><add fileExtension=".asa" allowed="false" /><add fileExtension=".config" allowed="true" /><remove fileExtension=".cs" /><add fileExtension=".exe" allowed="false" /></fileExtensions>
  <hiddenSegments><add segment="web.config" /><remove segment="bin" /><add segment="App_Data" /><add segment="private" /></hiddenSegments>
</requestFiltering></security></system.webServer></configuration>
'@
$out = @(Repair-IisFilterDefaults $x)
$ext = { param($e) @($x.SelectNodes("//fileExtensions/add[@fileExtension='$e']")) }
$seg = { param($e) @($x.SelectNodes("//hiddenSegments/add[@segment='$e']")).Count }
foreach ($e in '.asa', '.config', '.cs', '.asax', '.resx', '.vsdisco', '.rules') { $a = @(& $ext $e); if ($a.Count -ne 1 -or $a[0].GetAttribute('allowed') -ne 'false') { throw "file type $e is not refused once: $($x.OuterXml)" } }
if (@(& $ext '.mdb').Count) { throw 'a file type the README wants served was refused' }
if (@(& $ext '.exe')[0].GetAttribute('allowed') -ne 'false') { throw 'another entry changed' }
if (@($x.SelectNodes('//remove')).Count) { throw "a remove stayed: $($x.OuterXml)" }
foreach ($s in 'web.config', 'bin', 'App_code', 'App_GlobalResources', 'App_LocalResources', 'App_WebReferences', 'App_Data', 'App_Browsers', 'private') { if ((& $seg $s) -ne 1) { throw "hidden segment $s is there $(& $seg $s) times" } }
if ($out.Count -ne 2 -or $out[0] -notmatch '\.config' -or $out[1] -notmatch '\bbin\b' -or $out[1] -match 'web\.config') { throw "said: $($out -join ' | ')" }
if (-not ($script:Warned -match '\.mdb')) { throw "the served type was not named: $($script:Warned -join ' | ')" }
if (@(Repair-IisFilterDefaults $x).Count) { throw 'a second run changes something' }
# a configuration without the section gets it
$y = [xml]'<configuration><system.webServer /></configuration>'; $script:Readme = ''
$out = @(Repair-IisFilterDefaults $y)
if (@($y.SelectNodes('/configuration/system.webServer/security/requestFiltering/fileExtensions/add[@allowed="false"]')).Count -ne $IisDeniedExts.Count -or @($y.SelectNodes('//hiddenSegments/add')).Count -ne 8) { throw "section made: $($y.OuterXml)" }
'IIS request filtering: the file types IIS refuses and the folders it hides by default are back at server level'
