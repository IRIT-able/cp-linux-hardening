# Check of the browser history part of Forensics-Report.ps1 on two small invented Firefox places.sqlite files that hold only
# moz_places, with fewer columns than Firefox makes (no moz_historyvisits): the address is shown with its last_visit_date
# (microseconds from 1970), not with "(no time)". The columns are found by name in the file's own table definition.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HistoryPlacesOnly.ps1   (writes two files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
# gzip + base64 of the databases (page size 1024): five columns (id, url, title, visit_count, last_visit_date), and eight
# (id, url, title, rev_host, visit_count, hidden, typed, last_visit_date)
$db = [ordered]@{
    'five' = 'H4sIAAAAAAACAwsO9MksSVVIyy/KTSxRMGZgYWBkZHBQUGBgYGAGYiYGBACxWZD4jAyEATODXlknL0gxcwADEI2CUTCsQaMuI7u4oiJjk2pJYlJOam5+VXxBTmJyajGCxeQc5OoY4qoQ4ujk46qAEFfQyExR8PQLcXV3DVIICPL0dQyKVPB2jdRRKC3KUfDx93MPcwxy9nAM0lEoySzJSUUVKsssziyJT84vzSuBG+Li6uYY6hOiYKCjkJNYXBIPUZOSCMzwUCWakLx5mgGIRsEoGAVDFxgzsjF4SjKyZZSUFBRb6euXl5frpVYk5hbkpOol5+fqF6UW5BeVBIFJJgY293mz220YAPjKfBcACAAA'
    'eight' = 'H4sIAAAAAAACA+2TwU7CQBCGp0AQDp65DjdNSNF482TFBRtq0VpMiIdmpQNssqVNdyHoUU8+he/gyZfxMbxb1IjERI/GpF9mkpl//syc5vzMEZpwFKcR17gHJTAMOEAEgGKWBVixrEtfegN+pwjm/H5zaS68QBY5OX/PbcXYqNXrxt2l5leSovgmSCQfklpVhZbHLJ+hbx06DFc6bokQbddnHebhqWefWN4Au2zQwFkq0em5nQvLax1bXgO10JLWpZTmwSRWel2dCyV0MIxnU/25+oi1rb7j404DJyIMafp9gm7PR7fvONmp64TCHx2SKx28Hwp59vAf3u233yw+QRY5OTn/hLZRBbu2W61UyhOtE7XfbI6EJGXSgkeJJDNOx00plG4v1XEamySTiC/IVCTFyIRy5+E5fIRXiIyDngAIAAA='
}
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-places-$PID"
function At($t) { ([DateTime]::SpecifyKind([datetime]$t, 'Utc')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }
try {
    foreach ($n in $db.Keys) {
        $d = Join-Path $root $n; [void][IO.Directory]::CreateDirectory($d)
        $z = New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, [Convert]::FromBase64String($db[$n]))), [IO.Compression.CompressionMode]::Decompress)
        $o = [IO.File]::Create((Join-Path $d 'places.sqlite')); $z.CopyTo($o); $o.Close()
    }
    $lines.Clear(); Show-BrowserHistory (Join-Path (Join-Path $root five) 'places.sqlite')
    Assert ($lines -match [regex]::Escape("$(At '2026-01-05 07:00')  https://www.example.com/report   title 'Report'   visits 2")) 'five columns: the address is not shown with its last visit' $lines
    Assert (-not ($lines -match 'no time')) 'five columns: an address without a time' $lines
    $lines.Clear(); Show-BrowserHistory (Join-Path (Join-Path $root eight) 'places.sqlite')
    Assert ($lines -match [regex]::Escape("$(At '2026-01-05 08:30')  https://files.example.org/list   title 'Files'   visits 1")) 'eight columns: the address is not shown with its last visit' $lines
    Assert (-not ($lines -match 'no time')) 'eight columns: an address without a time' $lines
    $v = @(Get-BrowserVisits (Join-Path (Join-Path $root five) 'places.sqlite'))
    Assert ($v.Count -eq 1 -and $v[0].Time -gt 0) 'a history question: the address has no time' $v
    'Browser history: a places.sqlite with only moz_places shows each address with its last visit time'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
