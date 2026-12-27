# Check of Get-BadFileHits and Test-AutoDeleteFile in CyberPatriot-Toolkit.ps1: a hacking tool found by its own name only
# (a sign-in password logger DLL) is a hit and goes in the automatic run; ordinary DLLs and documents are left.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolFileHits.ps1   (no admin rights, works in a temp folder)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($v in 'MediaExt', 'ImageExt', 'SuspectExt', 'SuspectName', 'ToolFilePattern', 'NotScanned', 'LaunchTrusted', 'GamePattern') {
    $a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$v" }, $false) | Select-Object -First 1
    if (-not $a) { throw "`$$v not found" }; . ([scriptblock]::Create($a.Extent.Text))
}
foreach ($n in 'Get-RootFiles', 'Get-BadFileHits', 'Test-AutoDeleteFile', 'Test-RequiredPath', 'Test-ReadmeNamesItem') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
function Test-KeptPath { $false }; function Test-Required { $false }
$Cfg = @{ RequiredApps = @() }
# not in AppData, where Windows keeps its temp folder: the automatic run leaves files there alone
$tmp = [IO.Path]::GetTempPath(); if ($tmp -match '\\AppData\\') { $tmp = $env:PUBLIC }
$root = Join-Path $tmp "cp-toolhits-$(Get-Random)"
$null = New-Item -ItemType Directory "$root\alice\Downloads" -Force
$tools = 'mimilib.dll', 'npplog.dll', 'memssp-x64.dll'
$plain = 'graphics.dll', 'printdriver.dll', 'report.pdf', 'logo-render.dll'
foreach ($n in $tools + $plain) { Set-Content -LiteralPath (Join-Path "$root\alice\Downloads" $n) 'x' }
$fails = @()
try {
    $hits = @(Get-BadFileHits @("$root") $false)
    foreach ($n in $tools) {
        $h = $hits | Where-Object { $_.File.Name -eq $n } | Select-Object -First 1
        if (-not $h) { $fails += "tool not found: $n"; continue }
        if (-not (Test-AutoDeleteFile $h)) { $fails += "tool found but not removed by the automatic run: $n ($($h.Why))" }
    }
    foreach ($n in $plain) {
        $h = $hits | Where-Object { $_.File.Name -eq $n } | Select-Object -First 1
        if ($h -and (Test-AutoDeleteFile $h)) { $fails += "ordinary file would be removed: $n ($($h.Why))" }
    }
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'Tool files: a tool found only by its own name (a logger DLL) is removed; ordinary DLLs and documents are left'
