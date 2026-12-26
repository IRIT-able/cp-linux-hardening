# Every setting the config loader knows is in cp-config.example.psd1, everything in the example and in the finished configs is
# known to the loader, every setting the scripts read is known to it, and every name that Fix takes has a line of its own in the example. Nothing is run or changed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ConfigKeys.ps1   (no admin rights)
param([string]$Src = (Split-Path $PSScriptRoot))
$L = 'System.Management.Automation.Language'
function Get-Tree($File) { [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Src $File), [ref]$null, [ref]$null) }
function Get-Keys($Table) { @($Table.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text.Trim("'") }) }
$load = (Get-Tree 'CyberPatriot-Toolkit.ps1').Find({ $args[0] -is "$L.FunctionDefinitionAst" -and $args[0].Name -eq 'Use-CpConfig' }, $false)
$known = Get-Keys ($load.Find({ $args[0] -is "$L.AssignmentStatementAst" -and "$($args[0].Left)" -eq '$d' }, $true).Right.Find({ $args[0] -is "$L.HashtableAst" }, $true))
if ($known.Count -lt 30) { throw "only $($known.Count) settings found in Use-CpConfig" }
$names = Get-Keys ((Get-Tree 'CP-Extras.ps1').Find({ $args[0] -is "$L.AssignmentStatementAst" -and "$($args[0].Left)" -eq '$Extras' }, $false).Right.Find({ $args[0] -is "$L.HashtableAst" }, $true))
if ($names.Count -lt 50) { throw "only $($names.Count) names found in CP-Extras.ps1" }
$files = @('cp-config.example.psd1') + @(Get-ChildItem -LiteralPath (Join-Path $Src 'configs') -Filter *.psd1 -File | Where-Object { $_.Name -notlike 'bf-*' } | ForEach-Object { "configs/$($_.Name)" })
foreach ($f in $files) {
    $c = Import-PowerShellDataFile -LiteralPath (Join-Path $Src $f)
    $odd = @($c.Keys | Where-Object { $_ -notin $known }); if ($odd) { throw "${f}: settings the loader does not know: $($odd -join ', ')" }
    $odd = @($c.Fix | Where-Object { $_ -and $_ -notin $names }); if ($odd) { throw "${f}: Fix names nobody knows: $($odd -join ', ')" }
}
# every $Cfg.Name the scripts read is a setting the loader knows (else a config that sets it gets an "unknown setting" warning)
$used = @(Get-ChildItem -LiteralPath $Src -Filter *.ps1 -File | ForEach-Object { [regex]::Matches([IO.File]::ReadAllText($_.FullName), '\$Cfg\.([A-Za-z]+)') | ForEach-Object { $_.Groups[1].Value } } | Select-Object -Unique)
$odd = @($used | Where-Object { $_ -notin $known -and $_ -notin 'Keys', 'ContainsKey', 'Count', 'Clone' }); if ($odd) { throw "settings the scripts read but the loader does not know: $($odd -join ', ')" }
$example = Import-PowerShellDataFile -LiteralPath (Join-Path $Src 'cp-config.example.psd1')
$gone = @($known | Where-Object { -not $example.ContainsKey($_) }); if ($gone) { throw "not in the example config: $($gone -join ', ')" }
$text = [IO.File]::ReadAllText((Join-Path $Src 'cp-config.example.psd1'))
$gone = @($names | Where-Object { $text -notmatch "(?m)^    #   $_ +\S" }); if ($gone) { throw "Fix names without a line in the example config: $($gone -join ', ')" }
"Config keys: $($known.Count) settings and $($names.Count) Fix names known to the scripts and explained in the example"
