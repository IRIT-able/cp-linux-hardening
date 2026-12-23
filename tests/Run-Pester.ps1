param([string]$Path = 'tests\pester', [string]$Toolkit = '')
if ($Toolkit) { $env:CP_TOOLKIT = $Toolkit }
Import-Module Pester -RequiredVersion 5.7.1
$cfg = New-PesterConfiguration
$cfg.Run.Path = $Path; $cfg.Run.PassThru = $true; $cfg.Output.Verbosity = 'None'
$r = Invoke-Pester -Configuration $cfg 6>$null
foreach ($c in $r.Containers) { foreach ($b in $c.Blocks) { if ($b.ErrorRecord) { "BLOCK ERROR in $($b.Name): $(($b.ErrorRecord | Out-String).Trim())" } } ; if ($c.ErrorRecord) { "CONTAINER ERROR $($c.Item): $(($c.ErrorRecord | Out-String).Trim())" } }
foreach ($t in $r.Tests) { if ($t.Result -in 'Failed') { "FAIL  $($t.ExpandedPath)`n      $(($t.ErrorRecord | Select -First 1 | Out-String).Trim().Split("`n")[0..3] -join ' | ')" } elseif ($t.Result -eq 'Skipped') {
    $tags = @($t.Tag) + @($t.Block.Tag) + @($t.Block.Parent.Tag); $why = "$(($t.ErrorRecord | Select-Object -First 1).Exception.Message)" -replace '^is skipped, because ' -replace '\s+', ' '
    "SKIP  $($t.ExpandedPath): $(if ($why) { $why } elseif ($tags -contains 'NeedsWindows') { 'needs real files on a Windows drive (C:\)' } else { 'no reason given' })" } }
"passed $($r.PassedCount) failed $($r.FailedCount) skipped $($r.SkippedCount) total $($r.TotalCount)"

exit $(if ($r.FailedCount -gt 0 -or $r.TotalCount -eq 0) { 1 } else { 0 })
