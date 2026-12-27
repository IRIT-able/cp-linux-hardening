# Check of the browser history part of Forensics-Report.ps1 on two small invented databases (Firefox places.sqlite, Chrome History):
# every visit is shown with its own time, not only the last one, and an address whose path or query is percent-encoded or base64
# gets its plain text under it, so the name of a file that was uploaded can be read.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HistoryVisits.ps1   (writes two files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
# an error that stops the test fails it (the report's SilentlyContinue would otherwise end it without a word)
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
# gzip + base64 of the databases (page size 1024)
$db = [ordered]@{
    'places.sqlite' = 'H4sIAAAAAAACA+1Uz27TMBx2krG1QhwGQpM4eUKTmFTSDdgFgaAboaso3eiysZ4iN3ESsyQOtrN1E5fBJOAZkIAnQJx4BB6CEy/AjQfAadcuJd04cEL0kxzHn7+ff3/8Z+NJnQgMXcpCJOBNMAEUBdyHEACgHbc+VNkmMmMF/Bka0HffXugafwbKF/n5S7zU1KmZcll5tSRQO8AhPbB8wgVl+7uEE8FzhLbSNCqmAc3Kct2AuWl4jTiw1jCNqtGE683a40qzBR8ZrRJ0GQ2trqg/X4JxgGxsnViUYFdgOUjW8DdO7McZjmPOCY0yBE2YPRDAB8bDymbdhAuwsWbCxma9XoKCEc/DjETeeuq3NnA7f1RVpmZmZ5U3rUEVuqHxkz81l3ePPz3hhAWwvtaoblWaK6sVGaIgIsDDFMO7lk+5GGZ7Cds0iUQ+oRL0iePg6OxUZbGcMxUuwzaO7P2c6PpiRhUgLqxRe+IlMm3T2DZL6VnHxItOizezmqyI5SPunylyMLcZiUW6uz0HsawSwXsWCZGHrbSsPV5Gha0Ihfh4TOX+kmjoOMkkUWBbuWT77rJlRYHICQcrjJocscp8926qP4HG5GeMMf4DvFAvg0NtZrFYKCiTc4WCpIoFUPCFiPntcpn7iGEdd1AYB1inzCu7ZXt7y7ejZmCHnaXa6jJvPb2V4GrnAFfKDo3wRmriMarjIA5RR1oz5HPdAZPVj6ufjkDbdrDr+eTZThAenlek+0tXF5XR7l0SYD7kPokDipx76ctxV/h47sbC84TYO7JvM7oXyd6lHV10xGZXCNOIssFwHBBXV9NoPrAr38+hTDjp/de0r0D7oX2T3RhjjPHP4aJWBPIxkQ9aQe2/OdOq5Ipd7vjig2klS71/9/oO+AWE/LVuAAwAAA=='
    'History' = 'H4sIAAAAAAACA+2Xz0/bMBTHnaRAmdbLpApx2XyZBAJRJA4bSPsRIDC0kLISfhRNstzEbS0Su9gug9OEtgv/yLTD/ogd92fsvj9gt2lOArQwRqed2JSPalf2972XF/s5aTdfuVQR2OQixgrOgQIwDPAcQgCApdsQ6GHqVugbG2AwFpg5PE2DZJ5DICcn59ZQSg6y9RHoT05Ozi1l2xgFJ6WyURwutpXqyIVKJcY0miFHOO5EZIYRVZGEhc+wUk8a8fzs3u662ovnj92dFYl3vMiNa4f1udbDueVNwpQJKh8eP319Nz3/pvUNWN91l5OT879yx7TGjUMqqZLmiGGVR7siktn5/wysr7rLycn5p7hv3gOjw8VCUVMqZv35u3020Y1r9UetL+1UL6V/0leB+cP8pL/+lvcNa2RsfNw4faBwIyLZUybrC0s1x/Yd6NuLrgOzuQkawjXPd1adGtyora3btTp86dShveVX1zztsO54/rR+Pl1YeVUfeluuO50GQIrG5FetKXiMUoNzbVoJzPSYcnZhvuys2FuuD2d7jpK0Yv2rCPXSOrtO2BV4kDNlgSCJOwkRjxlt8COkjjt6JAMuCFysVl3H9i5cV2x30+m58w5hRFxJmwvaogwrLlCAgzZBra7OzXd2/X4py7Ev6T7tmrXoU6+9KJVon/E3DCmO5DELBmUecL20oQ7T1BGZ6qCYS5XFJOEgZ3KkiGA4QoI0iRA6SrLd6R2eRUARZft9dze5YQ6PTU0Z9bTE5EGkjZAkB13CgqtD61LRXREnGI6J3vODyZO3xshYuWy8w2nM5IWYNPOSdzLz5wXrVr3Vbbu29MLWxUdVRC7NZDsW8C5TN5VUVj4DzSJ8vt6/ORBtGobkpuKd/AnTR7blABQAAA=='
}
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-visits-$PID"; [void][IO.Directory]::CreateDirectory($root)
function At($t) { ([DateTime]::SpecifyKind([datetime]$t, 'Utc')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }
try {
    foreach ($n in $db.Keys) {
        $z = New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, [Convert]::FromBase64String($db[$n]))), [IO.Compression.CompressionMode]::Decompress)
        $o = [IO.File]::Create((Join-Path $root $n)); $z.CopyTo($o); $o.Close()
    }
    $lines.Clear(); Show-BrowserHistory (Join-Path $root 'places.sqlite')
    foreach ($t in '2026-01-05 07:00', '2026-01-05 08:00') {
        Assert ($lines -match [regex]::Escape("$(At $t)  VISIT https://files.example.org/upload?name=the%20quick%20brown%20fox.txt")) "Firefox: the visit at $t is not shown" $lines }
    Assert ($lines -match [regex]::Escape("$(At '2026-01-05 09:00')  VISIT https://share.example.org/f/")) 'Firefox: the visit of the second page is not shown' $lines
    Assert ($lines -match [regex]::Escape('decoded: https://files.example.org/upload?name=the quick brown fox.txt')) 'Firefox: the percent-encoded name is not decoded' $lines
    Assert ($lines -match [regex]::Escape('-> quarterly plan.xlsx')) 'Firefox: the base64 part of the path is not decoded' $lines
    $lines.Clear(); Show-BrowserHistory (Join-Path $root 'History')
    foreach ($t in '2026-01-05 10:00', '2026-01-05 11:00') {
        Assert ($lines -match [regex]::Escape("$(At $t)  VISIT https://mail.example.net/send?att=")) "Chrome: the visit at $t is not shown" $lines }
    Assert ($lines -match [regex]::Escape('-> notes-for-alice.docx')) 'Chrome: the base64 query value is not decoded' $lines
    Assert (-not ($lines -match "base64 '(send|upload|done)'")) 'a plain word of the address is taken for base64' $lines
    'Browser history: each visit with its time, encoded parts of an address decoded'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
