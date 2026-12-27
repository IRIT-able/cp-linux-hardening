# Check of Repair-HostsFile in CyberPatriot-Toolkit.ps1: hosts lines whose name or address is in the config's KeepHosts
# stay with localhost's own, every other active line goes, and a second run finds nothing to do.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-KeepHosts.ps1   (no admin rights; works on a copy in the temp folder)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-HostsFile', 'Test-KeptHostsLine', 'Get-ReadmeText', 'Get-ReadmeHostsReason') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$script:ReadmeText = ''; $Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-keephosts-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
$script:Out = [Collections.Generic.List[string]]::new()
function Say($m) { $script:Out.Add("$m") }; function Warn($m) { $script:Out.Add("[!] $m") }; function Ok($m) { $script:Out.Add("[+] $m") }
function Ask { $true }; function ipconfig { }
function New-Item { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $ItemType, [switch]$Force) }
function Join-Path($a, $b) { [IO.Path]::Combine($Tmp, ($b -replace '[\\/]', '_')) }
try {
    $h = [IO.Path]::Combine($Tmp, 'hosts')
    [IO.File]::WriteAllText($h, "# c`r`n127.0.0.1 localhost`r`n10.0.0.5 server1.example   # the file server`r`n10.9.8.7 update.example.com`r`n192.0.2.9 portal.example`r`n198.51.100.4 SERVER2.EXAMPLE alias2`r`n")
    $script:Cfg = @{ KeepHosts = @('server1.example', '192.0.2.9', 'server2.example.') }
    Repair-HostsFile $h; $t = [IO.File]::ReadAllText($h)
    if ($t -match 'update\.example') { throw "a line nobody keeps stayed: $t" }
    foreach ($w in '(?m)^127\.0\.0\.1 localhost', '(?m)^10\.0\.0\.5 server1\.example', '(?m)^192\.0\.2\.9 portal\.example', '(?m)^198\.51\.100\.4 SERVER2\.EXAMPLE alias2') {
        if ($t -notmatch $w) { throw "a kept line is gone ($w): $t" } }
    $Out.Clear(); Repair-HostsFile $h; if ($Out -match '^\[') { throw "a second run is not quiet: $($Out -join ' | ')" }
    # without KeepHosts every line but localhost goes, as before
    $script:Cfg = @{}; Repair-HostsFile $h; $t = [IO.File]::ReadAllText($h)
    if ($t -match 'example' -or $t -notmatch '(?m)^127\.0\.0\.1 localhost') { throw "without KeepHosts: $t" }
    # a name in a comment or as part of a longer name does not keep a line
    [IO.File]::WriteAllText($h, "10.1.1.1 evil.example # server1.example`r`n10.1.1.2 server1.example.evil`r`n")
    $script:Cfg = @{ KeepHosts = @('server1.example') }; Repair-HostsFile $h; $t = [IO.File]::ReadAllText($h)
    if ($t -match 'evil') { throw "a name in a comment or inside a longer name kept a line: $t" }
} finally { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
'Keep hosts: lines the README keeps stay with localhost, the rest goes'
