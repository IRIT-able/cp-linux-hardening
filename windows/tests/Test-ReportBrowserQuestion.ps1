# Check of Forensics-Report.ps1 on a question about an account's browser history ("Edge history of alice"): under EVIDENCE the
# addresses of that account's history of that browser are printed, newest first with the time of the last visit where the row holds
# one, each once and at most 60; another account's or another browser's history is left out, and the file does not change.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportBrowserQuestion.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
# a small History database (invented pages) of the browser rows test
$b64 = [regex]::Match([IO.File]::ReadAllText((Join-Path $PSScriptRoot Test-BrowserRows.ps1)), "'History' = '([A-Za-z0-9+/=]+)'").Groups[1].Value
Assert $b64 'the sample database of Test-BrowserRows.ps1 is missing'
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-bq-$PID"
function At($t) { ([DateTime]::SpecifyKind([datetime]$t, 'Utc')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }
try {
    $edge = [IO.Path]::Combine($root, 'alice', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Default'); [void][IO.Directory]::CreateDirectory($edge)
    $z = New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, [Convert]::FromBase64String($b64))), [IO.Compression.CompressionMode]::Decompress)
    $o = [IO.File]::Create([IO.Path]::Combine($edge, 'History')); $z.CopyTo($o); $o.Close(); $z.Close()
    # a profile whose file is no database: its addresses are found as raw text, each once, at most 60 shown
    $p2 = [IO.Path]::Combine($root, 'alice', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Profile 1'); [void][IO.Directory]::CreateDirectory($p2)
    [IO.File]::WriteAllText([IO.Path]::Combine($p2, 'History'), ((1..70 | ForEach-Object { "x`0https://site$_.example.com/page`0y" }) -join '') + "`0https://site1.example.com/page`0")
    $chrome = [IO.Path]::Combine($root, 'alice', 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default'); [void][IO.Directory]::CreateDirectory($chrome)
    [IO.File]::WriteAllText([IO.Path]::Combine($chrome, 'History'), "`0https://chrome-only.example.org/`0")
    $bob = [IO.Path]::Combine($root, 'bob', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Default'); [void][IO.Directory]::CreateDirectory($bob)
    [IO.File]::WriteAllText([IO.Path]::Combine($bob, 'History'), "`0https://bob-only.example.org/`0")
    $ProfileBase = $root; $before = (Get-FileHash ([IO.Path]::Combine($edge, 'History'))).Hash
    $got = @(Invoke-Question "Which file did alice download according to her Edge history?`r`nANSWER:")
    $x = [regex]::Escape("$(At '2026-01-05 14:30')  https://tools.example.org/get")
    Assert ($got -match "^\s+$x$") 'a visited address with its time is missing' $got
    Assert ($got -match '^\s+BROWSER HISTORY of alice \(Edge') 'no browser history heading' $got
    Assert (@($got -match 'site1\.example\.com').Count -eq 1) 'a raw address is printed more than once' $got
    Assert (@($got -match 'https://site\d+\.example\.com').Count -eq 60) 'not at most 60 addresses of a file' $got
    Assert (-not ($got -match 'bob-only|chrome-only')) 'another account or another browser shown' $got
    Assert ((Get-FileHash ([IO.Path]::Combine($edge, 'History'))).Hash -eq $before) 'the history file changed'
    Assert (-not @([IO.Directory]::GetFiles([IO.Path]::GetTempPath(), "cp-history-$PID-*")).Count) 'a temp copy was left behind'
    'Report: a question on an account''s browser history prints the addresses it visited'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
