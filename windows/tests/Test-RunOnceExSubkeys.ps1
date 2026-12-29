# Check of the Run fix in CyberPatriot-Toolkit.ps1 for RunOnceEx, with a registry in memory: a numbered subkey whose commands are
# all removed is saved as a .reg file and then deleted (its title alone would stay otherwise); a subkey that still holds a kept
# command stays, and nothing is deleted when no copy could be saved.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RunOnceExSubkeys.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Get-RunOnceExEntries', 'Remove-RunEntry', 'Save-RegKeyCopy') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$RunOnceExKeys' }, $false)) { . ([scriptblock]::Create($a.Extent.Text)) }
$Root = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx'
$script:Did = [Collections.Generic.List[string]]::new(); $script:ExportFails = $false
function Ok($m) { $script:Did.Add("+ $m") }
function Warn($m) { $script:Did.Add("! $m") }
function Protect-Quarantine { }
function reg.exe { $script:Did.Add("export $($args[1])"); $global:LASTEXITCODE = [int]$script:ExportFails; if ($script:ExportFails) { 'access denied' } }
function Reset-Tree {
    $script:Did.Clear()
    $script:Tree = [ordered]@{
        "$Root\0001" = @{ '(default)' = 'Finishing setup'; 'Line1' = '||C:\ProgramData\Example\run.cmd'; 'Line2' = 'C:\Users\Public\x.dll|Start|' }
        "$Root\0002" = @{ '(default)' = 'Tools'; 'Bad' = '||C:\ProgramData\Example\b.exe'; 'Kept' = '||C:\Data\Example\agent.exe' } } }
function Test-Path { param($LiteralPath) $LiteralPath -eq $Root -or $LiteralPath -eq 'C:\cp-quarantine' }
function Get-ChildItem { param($Path, $LiteralPath, [switch]$Recurse, $ErrorAction)
    foreach ($k in @($script:Tree.Keys)) { if ($k -like "$LiteralPath\*") { [pscustomobject]@{ PSPath = $k; PSChildName = Split-Path $k -Leaf } } } }
function Get-ItemProperty { param($LiteralPath, $ErrorAction) $h = $script:Tree[$LiteralPath]; if ($h) { [pscustomobject]$h } }
function Remove-ItemProperty { param($LiteralPath, $Name, $ErrorAction) $script:Tree[$LiteralPath].Remove($Name) }
function Remove-Item { param($LiteralPath, [switch]$Recurse, [switch]$Force, $ErrorAction) $script:Tree.Remove($LiteralPath); $script:Did.Add("delete $LiteralPath") }
$bad = 0; function Check($Good, $What) { if (-not $Good) { $script:bad++; Write-Host "FAILED: $What"; $script:Did | ForEach-Object { Write-Host "    $_" } } }

Reset-Tree
foreach ($r in @(Get-RunOnceExEntries | Where-Object { $_.Name -ne 'Kept' })) { Remove-RunEntry $r }
Check (-not $script:Tree.Contains("$Root\0001")) 'a subkey whose commands all went is deleted'
Check (@($script:Did -match '^export HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001$').Count -ge 1) 'the subkey is saved before'
Check (@($script:Did -match '^\+ Removed RunOnceEx subkey 0001 \(copy: C:\\cp-quarantine\\reg_.+\.reg\)').Count -eq 1) 'the deletion is reported with the copy'
Check ($script:Tree.Contains("$Root\0002") -and $script:Tree["$Root\0002"].Kept -and -not $script:Tree["$Root\0002"].Bad) 'a subkey with a kept command stays, only the bad value goes'

Reset-Tree; $script:ExportFails = $true
foreach ($r in @(Get-RunOnceExEntries | Where-Object { $_.Key -like '*0001' })) { Remove-RunEntry $r }
Check ($script:Tree.Contains("$Root\0001") -and -not @($script:Did -match '^delete').Count) 'no copy: the subkey is not deleted'
Check (@($script:Did -match '^! No copy of').Count -ge 1) 'no copy: a warning says so'
if ($bad) { throw "$bad check(s) failed" }
'RunOnceEx: an emptied subkey is saved and deleted; one with a kept command, or without a copy, stays'
