# Check of Show-SourceEvents in Forensics-Report.ps1 with a stand-in Get-WinEvent: a question that names an event source (in quotes,
# or beside the word "source") gets every event of that source from the Application log, oldest first, with time, ID and message,
# not only the newest few; a longer name without events is tried without its last word; a source with no events prints nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportSourceEvents.ps1   (no admin rights, changes nothing)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Report, [ref]$null, [ref]$null)
foreach ($n in 'Get-EventSourceNames', 'Show-SourceEvents') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { [Console]::Out.WriteLine("FAILED: no function $n"); exit 1 } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$lines = [Collections.Generic.List[string]]::new(); function W($t = '') { $lines.Add("$t") }
$store = @(1..12 | ForEach-Object { [pscustomobject]@{ ProviderName = 'ExampleApp'; Id = 100 + $_; Message = "step $_ done"; TimeCreated = [datetime]"2026-01-01 10:$('{0:00}' -f $_):00"; Properties = @() } }) +
         @([pscustomobject]@{ ProviderName = 'Other'; Id = 1; Message = 'other'; TimeCreated = [datetime]'2026-01-02'; Properties = @() })
function Get-WinEvent { [CmdletBinding()] param($FilterHashtable, $MaxEvents)
    $store | Where-Object { $FilterHashtable.LogName -eq 'Application' -and $_.ProviderName -eq $FilterHashtable.ProviderName } | Sort-Object TimeCreated -Descending }
foreach ($q in 'Which events did the ExampleApp source write to the Application log?', 'An event source named ExampleApp Agent wrote events. When was the first?', 'What did "ExampleApp" log?') {
    $lines.Clear(); $got = @(Show-SourceEvents $q)
    if ($got -notcontains 'ExampleApp') { throw "source not found in: $q ($($lines -join ' | '))" }
    $ev = @($lines | Where-Object { $_ -match '^\s+EVENT Application' })
    if ($ev.Count -ne 12) { throw "not every event of the source printed ($($ev.Count)) for: $q" }
    if ($ev[0] -notmatch '2026-01-01 10:01:00 id 101 .*step 1 done' -or $ev[-1] -notmatch 'id 112') { throw "not oldest first with time, id and message: $($ev[0]) / $($ev[-1])" }
    if ($lines -match "'Other'") { throw 'another source was printed' } }
$lines.Clear(); if (@(Show-SourceEvents 'Which source named Missing wrote the event?').Count -or $lines.Count) { throw "a source without events printed: $($lines -join ' | ')" }
'Report: every Application log event of a source the question names, oldest first'
