# Check of Repair-IisHostConfig in CyberPatriot-Toolkit.ps1: after saving applicationHost.config it asks appcmd to read the
# configuration; when that fails the file gets back the bytes this run read (not an older copy) and the run says so. When appcmd
# reads it, the changes stay. A missing or empty path changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisHostConfigRestore.ps1   (no admin rights; writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-IisHostConfig', 'Repair-IisPoolPrograms', 'Get-IisForeignHandlers') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text)) }
$cfg = Join-Path ([IO.Path]::GetTempPath()) "cp-iishost-$PID.config"
$script:Did = [Collections.Generic.List[string]]::new()
function Warn($m) { $script:Did.Add("warn $m") }; function Ok($m) { $script:Did.Add("ok $m") }
function New-Item { }; function Join-Path([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ChildPath) { "$Path\$ChildPath" }; function Copy-Item { [CmdletBinding()] param([Parameter(Mandatory)][string]$LiteralPath, [Parameter(Position = 0)]$Destination, [switch]$Force) }
function Test-Path { [CmdletBinding()] param([Parameter(Mandatory)][string]$LiteralPath) [IO.File]::Exists($LiteralPath) }
$script:Reads = $true
$AppCmd = { if ($script:Reads) { $global:LASTEXITCODE = 0; 'SITE "One" (id:1,bindings:http/*:80:,state:Started)' } else { $global:LASTEXITCODE = 13; 'ERROR ( message:Configuration error )' } }
$xml = "<configuration>`r`n<system.applicationHost><applicationPools><add name=`"P`"><failure orphanActionExe=`"C:\Data\app.cmd`" /></add></applicationPools></system.applicationHost>`r`n</configuration>`r`n"
try {
    [IO.File]::WriteAllText($cfg, $xml); $before = [IO.File]::ReadAllBytes($cfg)
    $script:Reads = $false; Repair-IisHostConfig $cfg
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($cfg)) -ne [Convert]::ToBase64String($before)) { throw 'the old bytes were not put back' }
    if (($script:Did -join ' | ') -notmatch 'warn .*IIS could not read it afterwards.*put back as this run found it' -or ($script:Did -match '^ok')) { throw "said: $($script:Did -join ' | ')" }
    $script:Did.Clear(); $script:Reads = $true; Repair-IisHostConfig $cfg
    if ([IO.File]::ReadAllText($cfg) -match 'orphanActionExe' -or -not ($script:Did -match '^ok app pool P')) { throw "a good change: $($script:Did -join ' | ')" }
    $script:Did.Clear(); Repair-IisHostConfig ''; Repair-IisHostConfig $null; Repair-IisHostConfig "$cfg.none"
    if ($script:Did.Count) { throw "empty or missing path: $($script:Did -join ' | ')" }
    'applicationHost.config: a change IIS cannot read is put back to the bytes this run read'
} finally { Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue }
