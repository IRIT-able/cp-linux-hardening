# Check that a Firefox AutoConfig line which lets secure pages load insecure active content (mixed content) is found by
# MozillaPrefs, and a line that keeps it blocked is not. Runs off Windows too (one made-up file under TEMP).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasMozillaMixedContent.ps1
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
foreach ($v in '$MozillaSafePrefs', '$MozPrefLine', '$MozRunLine') {
    $a = $ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq $v }, $true)
    if (-not $a) { throw "$v not found" }; . ([scriptblock]::Create($a.Extent.Text))
}
foreach ($n in 'Get-ExtraMozillaPrefs', 'Get-ExtraMozillaRunLines') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$cfg = Join-Path ([IO.Path]::GetTempPath()) "cp-mozmixed-$PID.cfg"
function Get-ExtraMozillaPrefFiles { Get-Item -LiteralPath $cfg }
try {
    [IO.File]::WriteAllLines($cfg, @('// first line is skipped by Firefox', 'lockPref("security.mixed_content.block_active_content", false);', 'lockPref("browser.startup.homepage", "https://server1.example/");'))
    $got = @(Get-ExtraMozillaPrefs)
    if ($got.Count -ne 1 -or $got[0].Key -ne 'security.mixed_content.block_active_content' -or $got[0].Line -ne 2) { throw "mixed content: expected one finding on line 2, got $($got.Count): $($got | ForEach-Object { "$($_.Key)@$($_.Line)" })" }
    [IO.File]::WriteAllLines($cfg, @('// first line', 'lockPref("security.mixed_content.block_active_content", true);'))
    if (@(Get-ExtraMozillaPrefs).Count) { throw 'mixed content: a line that keeps it blocked was reported' }
    'MozillaPrefs: insecure active content on secure pages is found; the safe value is left alone'
} finally { Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue }
