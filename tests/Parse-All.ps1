# Every .ps1 and .psd1 loads, and none uses syntax that PowerShell 7 accepts and Windows PowerShell 5.1 (the toolkit's own shell) does not.
param([string]$Root = (Split-Path $PSScriptRoot))
$bad = 0; $n = 0
foreach ($f in Get-ChildItem $Root -Recurse -File -Include *.ps1, *.psd1 | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }) {
    $n++; $errs = $null; $rel = $f.FullName.Substring($Root.Length + 1)
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    foreach ($e in $errs) { "${rel}:$($e.Extent.StartLineNumber): $($e.Message)"; $bad++ }
    if ($f.Extension -eq '.psd1') { try { $null = Import-PowerShellDataFile $f.FullName } catch { "${rel}: $($_.Exception.Message)"; $bad++ } }
    if ($PSVersionTable.PSVersion.Major -lt 7) { continue }
    $new = $ast.FindAll({ param($a) $a.GetType().Name -in 'TernaryExpressionAst', 'PipelineChainAst' -or "$($a.Operator)" -match 'QuestionQuestion' -or $a.NullConditional -eq $true }, $true)
    foreach ($a in $new) { "${rel}:$($a.Extent.StartLineNumber): Windows PowerShell 5.1 cannot parse: $("$($a.Extent.Text)".Split("`n")[0])"; $bad++ }
}
"$n files, $bad problems"
exit [int]($bad -gt 0)
