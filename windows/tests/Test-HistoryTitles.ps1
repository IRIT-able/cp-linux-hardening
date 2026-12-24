# Check of Get-HistoryEntries in Forensics-Report.ps1: a browser history record keeps the page title with its URL, spaces
# included, so a file name that is only in the title (an upload page) shows in the report.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HistoryTitles.ps1   (no admin rights, changes nothing)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Report, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-HistoryEntries' }, $true) | Select-Object -First 1
if (-not $f) { throw 'Get-HistoryEntries not found in Forensics-Report.ps1' }
. ([scriptblock]::Create($f.Extent.Text))
# Two SQLite-like records: binary header bytes, then URL and title back to back, then binary again.
$nul = [char]0; $b = [char]0x13
$text = "$nul$b$($nul)https://files.example.net/f/Ab12Upload done: kitchen-notes 4471.zip$nul$b$nul$([char]0x02)https://www.example.org/search?q=two+words$nul"
$got = @(Get-HistoryEntries $text)
if ($got -notcontains 'https://files.example.net/f/Ab12Upload done: kitchen-notes 4471.zip') { throw "the title with its file name was cut off (got: $($got -join ' | '))" }
if ($got -notcontains 'https://www.example.org/search?q=two+words') { throw "a URL without a title was not kept as it is (got: $($got -join ' | '))" }
if (@($got | Where-Object { $_ -match "[\x00-\x1f]" })) { throw 'binary bytes leaked into an entry' }
'Browser history: page titles stay with their URLs, binary bytes are cut off'
