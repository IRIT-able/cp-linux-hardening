# Check of Show-RegValues (Forensics-Report.ps1) with stand-in registry keys: a value stored as hex or base64 text is printed
# and also decoded; ordinary values and a 32-character hex value (a hash) are not decoded.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportRegDecode.ps1   (no admin rights, changes nothing)
param([string]$ReportFile = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ReportFile, [ref]$null, [ref]$null)
# the two functions under test and every function of the report that they call
$all = @{}; foreach ($d in $ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $all[$d.Name] = $d }
$todo = [System.Collections.Generic.Queue[string]]::new(); 'Show-RegValues', 'Show-Decoded' | ForEach-Object { if (-not $all[$_]) { throw "$_ not found" }; $todo.Enqueue($_) }
$have = @{ W = 1 }
while ($todo.Count) {
    $n = $todo.Dequeue(); if ($have[$n] -or -not $all[$n]) { continue }; $have[$n] = 1; . ([scriptblock]::Create($all[$n].Extent.Text))
    $all[$n].FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { if ($_.GetCommandName()) { $todo.Enqueue($_.GetCommandName()) } }
}
$lines = [System.Collections.Generic.List[string]]::new()
function W($t = '') { $lines.Add("$t") }
$hex = -join ([Text.Encoding]::ASCII.GetBytes('the quick brown fox jumps over it') | ForEach-Object { $_.ToString('x2') })
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('plain text sample 12345'))
$script:vals = [ordered]@{ Note = $hex; Other = $b64; Plain = 'Daily backup at 18:00'; Hash = '0123456789abcdef0123456789abcdef' }
$script:regKey = [pscustomobject]@{ Name = 'HKEY_LOCAL_MACHINE\SOFTWARE\T' }
$script:regKey | Add-Member ScriptMethod GetValueNames { @($script:vals.Keys) }
$script:regKey | Add-Member ScriptMethod GetSubKeyNames { @() }
$script:regKey | Add-Member ScriptMethod GetValue { param($n) $script:vals[$n] }
function Get-Item { param($LiteralPath) $script:regKey }
function Get-ChildItem { param($LiteralPath, [switch]$Recurse, $ErrorAction) @() }
Show-RegValues 'HKLM:\SOFTWARE\T'
$out = $lines -join "`n"
if ($out -notmatch 'the quick brown fox jumps over it') { throw "hex value not decoded:`n$out" }
if ($out -notmatch 'plain text sample 12345') { throw "base64 value not decoded:`n$out" }
if (@($lines | Where-Object { $_ -match '^\s+hex ' }).Count -ne 1) { throw "the 32-character hash must not be decoded as hex:`n$out" }
if ($out -notmatch 'Plain = Daily backup at 18:00') { throw 'plain value not printed' }
'Report registry values: hex and base64 notes decoded, plain values and hashes left'
