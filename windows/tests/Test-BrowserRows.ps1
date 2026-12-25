# Check of the browser history part of Forensics-Report.ps1 on small databases made with SQLite (invented pages): address, title, time and
# number of visits come apart, rows still in the write-ahead log and long titles included, a download shows its file and addresses, and a
# deleted row is still found as raw text. A file's own download mark (Zone.Identifier) is shown too.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-BrowserRows.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
# gzip + base64 of the databases (page size 1024)
$db = [ordered]@{
    'History' = 'H4sIAAAAAAAC/+1aT28bRRSf2d0464DpoUQ+lU75I8WKE7eAhSgKwUmMieo4rXEoUYO2493JesV6x9kd18kJAlKRQFzTEzfghLhVfAc+AeLCl2g5gIQ6s3bsdbx2kAhSIfOz1555783b1bz35s0b+/1bZYcRtEv9JmboNaABRQHvIAQASPHrGTCA1ruOAcHpSIHFL5+f4g1F/V30Z9Q/uw2J/z0SWiL8LqmJdGYWGo5nkf227wYG/xj0tNVqsVArovXKWvFDNMxHm5WQgub4Z+amkkjPz8NthusuCfZc7rhGQPbaxDNPdtWe0lphpVxEJ5hzHm6SLO9lDj+B0+nZWfg5DnWKW4lLGRotKHOOxR+wViwVq+hmdX2jUN1GN4rbqLBV21yvcPGNYqWW5ZKovFkpfVCorr5XqGaZw1wyRLnnBA4zTNr2WF/fWvHdwla5hq6iymYNVbbK5Sw7aBHrdDEXB8zoqmROk/RF+wINx7KIN6qCW2VahHJCFUGuwiOg/qR+Co/gHem2Z4Y3NR2UXknqCb3BWCu4nsvZ1COLZB83Wy5Z9AjLtbBNqqRJ7xELiTbIfffHGz9+C74y1CRYPupEB7vUs4cGF1DXv1iDr9xOgIQAwp6FbEoCRD3ZfsrbIr/mFR3cTkXt3Ol0hsyMl/eWWIfOd6hvBSD3/YvBRxYoQe5byzA5GMYodYP+QOrbOZuwNdrxXIqtAC2gYpeFakJQ5YreWrj7c5jkIU/JMitLSJwX6FCdheHma0bkf/UBUB+ov6kP1YdybiQk/mVcUUtw4p5Qu6Quw7EbPzWj3oZ/a7ugILWUnLhD6Ob/FwB/S0hIDOHQgJfAxY2NBIRJXX82oet6KZUqpS6mBJaW7IVrq9d3tgLiBzu+45KDnf6Oe+djh/FgI6fxxUb86qNbYGZGtF7/4hcwMV4nMkvFGm61XMfEzKFebn+hGVi9+42jh/W/YgLlL+UHxVRk/S9x1pDnf0/d+V9fIhPmf/AN4O8yf/0zQycS6Tt5CELT9eYctxkN+8bxitM1r9nAjhcY1+KoSVGhCIX372rT6cuX4dcXQvP0ZfuNqSFD9cljrJW125zRM8Vgksy27xOPGS3MGlFjRcyBfb66ThAIuMQ4G/jEJA4/4DPqB4yf/4zwGWXYHcfkilmMTgt7NvEN4SajTMdjxPfbLWb4BAfUi3ELHDTQSnlzZUAinjXm+WmLeMQapYfOh00eesGYkczHXuCQiA9HJmWXPyPxR60RCK8RgTTCIc064e7s9z3JsHjYohhr1eMVCMbxjeMlRHY1mjzL0hg/qR8YZJ8ZzniWWFdimR1SN3gGjh1LGLZHqeHsNqnl7DokZlCTT3jX/D3W3Kv5fCZiNN+xHY/71SmCYfwrvOxXf5W1v4TEfwIvKVoyeeO4FDAtr18ImLSZ6xUWL0MtqW9MqBeokJwJ4/8x4L/LP5YTKyFxDjDFlw+oaHx9SIb5X+Hx/7Yi41/inJxInFWherg8NZ3O5+FnV4YL1IhMHE2PL1sjEtEKdlCoClbvYGSEeeLsYcCIHldwtVkUUZPJiOmQ/8eQbdk+X23+Y8NzW/c18AQKbmamACwAAA=='
    'History-wal' = 'H4sIAAAAAAAC/zOvZ2ti0H0kwcDAwgACXFP0Zd2WRG38+G+6bLSpMAdQiAlZ3PCcyWeDnngZXqAYC2MCA/N25gbGaUDGKKAWsGThYHA34QQSkowcbBwZJSUFxVb6+skZiSV6qRWJuQU5qXr5Ren6Rfn5uUFArGDJxKC/zItPNpOhO56Zk8F+Wjknkr6c/Lx0uL681BJ9R4WSzJKcVIUSoIEKmcUKIAUKiXkpCun5qcUK+Xmj7EHOBqYRblMmDoZwXuR4Li8vR4nmRPtC25LyfO3y/KKUYmACUSqOTWFwZwQmK3tGToS2kvz8nGKUdJWeWuKSX56Xk5+YUqygq+AKkVIIASlkBhpkrZtwCpROmZHLhfA192cc2pq9FVQuMDJ/YwCiUTAKRsGIAByMzKKMpUU5xZwMkIYEN6xcWK59KMya+TQXF0iCuZSBuZR5OvN95q2jYTYKRgGNgSKzOyPe5iOnLLM9I86GIrMmczgjUc0LJgVmd068LQoApbtVtGgMAAA='
    'Again' = 'H4sIAAAAAAAC/+2WPU/CQBjH764Ey8CkDeuNIE1r4mZisGJFYmmxFhMmUukpTfoC9PBlMurm5zAu+mWcXP0UDg7GK0YUBklMnLxf7mnuee7X/3RJu79n+JTgo3gYuhSvggxACGxgDABArATwBWSVmenngYBys5RPN+gBoDf24HB+SRNlC+UybFP3MCDJIGAXt5OQwYhE3dlWqNq65ujY0TYNHc8cFiM3JDLrSpcXcKEgSfDaHWeOhkGSFpp6O50UfQ/XTUev6TZu2vWGZrfxrt7GWsux6ibTG7rpyMzEhmXWDjS7uqPZMvVpQKYmJ37i0043HkV0krelb2stw8Er2LQcbLYMQ6bnfeLN1wI3oZ2PSOqHZKJOhJ7veST6IaKUFx4BEigQqHDLbxiH8/coUAQVCYpZsUdpP1lT1YicJgo5c8N+QJR4eKyabLAA1Lvlq+d7UEYiWF/MffPjwJvSrcBLZf/pNc1XK1JuXvinnn6bofAC2OJwOP8CEQoSHP/pvAPOjxhJAAwAAA=='
    'Again-wal' = 'H4sIAAAAAAAC/zOvZ2ti0H0kwcDAwgAEjD1CEvdFNx+V2PJcdH5bx4JIoBgTEDPDxHfXq6YfPC32nZf5IgMTcwkDcwnzEoZRMApGAc2BHiMHg70oIwcbR0ZJSUGxlb5+Xmp5sV5qRWJuQU6qXn5Rur4fUICDQX+ZtkP2PAZtJg4GW2FOJPX5OSkoyv1zUoCKtTKv/wKZr28vyknIcCTloHKBAVgu3Ft2cSmvOVemyuwujXm8IEGW0bgaBaNghAJmaHsBXC7clyi6x2zxeepouTAKRsGIBijtBauHKe+F+r4wgcoFRmBfAohGwSgYBUMd6II7KaT0I1DaC6+Ui41OvdxSAikXvjMA0SgYBaNgZAB2RmZRztKinGL09sLdaIub6Z6GO0DlAhNwyJH54ui44ygYBYMRkDTuSGF7wTItxi0rKU0Q0l74xgBEo2AUjIIRATiAzQVGUHOBCWmeElwuHG9uPlQr/qR8dJ5yFIwChsE4T8kEqtML/nPQY54SXi7oHBRY9GZpgulouTAKRsGgLBeYQXm3ZFI/XcuF//pXxRiavbtHy4VRMAoGZbnAAsq7FWpidC0XvpxMmfvu60/J0XJhFIyCQVkusILybvXOuXQtF6pOXKrxjix6PloujIJRMCjLBTZQ3q33VaFruRCUfjapxdVddLRcGAWjYFCWC+ygvNv0YDVNywUAvITfLVg1AAA='
    'places.sqlite' = 'H4sIAAAAAAAC/+1VMW/TQBS+S9LUINgqdUH0OlSiUoiblqkTpjWlaprS1AE6mYv9HB/YPss+t00HVKEOqCszGwywsnRnYmNmRPwMEJxdJXGVtCAmhnyyz3fvvXvv3nd3zzvbdSaAODzyqSBLqIQwRncJQQhNyLeIBijIt5QbY/RnTKDqydT1bPIHhD/L5p/x8kZhcnpmBh9PCtr2wOeHJg0CHvc7xZWmrhk6MbR7dZ30xbeYTdYbhr6mN8nD5vqm1twlG/puJfSoBWZO2dgySKNVr1fSaSYVImLtRORNKhYPBASC1Lcaa4+05soDrVlxPNqJ+05W9ftaq26QhQochCyigvFghFJ0QxghtqkAzbbBHqHzaCw2uc0cNko9f3wHT07PzuJXS316sgzjQa8wRNCZ/CKGksg7l6lgwoNzkgj2TJfH5wnZYzETpsUTSdRwGi6T+Y2gZEB/yo19mYETgQWB1R2yuV0bGKV0mWdLSVntb2Enkdka+hOjIs88sE5w0UoHriQPpktj9zIbG2IrYmG23Zn3UHLDYN9kPu2AmVKZieV6wAyoD2dDHrEOC/JHTOZGPcscyrEXKUcl9cSQXW/+KN0IH/PZ3SzeRMUj2Ywxxhg5PC1MoW1UUxQFl+eU7GeoIMUVIoyXVVUWkMSvwgH1Qw+qAQjVYbJzKMsABFXwQp8eQNVPIu5Uf6Hy2jvlzRdE25YNTsdlz5776PTnCzyFdvQa/tsIwo2A2mpt0cg6hLZ5Iojg3IvJt6PXxKLOp/fD4Uu2jP/2+9eTfHwPnf5I7z8ufkTyGWOMMf5/bOCrCF9hCsblciGtOLJQqCvLaiuGKFYjKeiqq3w/8Di1Y9Xvzi0u9OpSqZiWoWu1x6j3/Q3FYCdLAAwAAA=='
}
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-web-$PID"; [void][IO.Directory]::CreateDirectory($root)
function At($t) { ([DateTime]::SpecifyKind([datetime]$t, 'Utc')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }
try {
    foreach ($n in $db.Keys) {
        $z = New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, [Convert]::FromBase64String($db[$n]))), [IO.Compression.CompressionMode]::Decompress)
        $o = [IO.File]::Create("$root\$n"); $z.CopyTo($o); $o.Close()
    }
    Assert ($null -ne ${function:Show-BrowserHistory}) 'no reader for history rows'
    $before = (Get-FileHash "$root\History").Hash
    Show-BrowserHistory "$root\History"
    $a = At '2026-01-05 14:30'; $x = [regex]::Escape("$a  https://tools.example.org/get   title 'Downloads - Example Tools'   visits 3")
    Assert ($lines -match "^\s+$x$") 'address, title and visits not apart' $lines
    Assert ($lines -match [regex]::Escape("$(At '2026-01-06 08:15')  https://chat.example.org/room   title 'Room 9'")) 'a visit that is only in the write-ahead log is missing' $lines
    Assert ($lines -match [regex]::Escape("https://www.example.net/a?q=two+words   title ''")) 'a visit without a title is missing' $lines
    Assert ($lines -match [regex]::Escape("https://long.example.net/   title 'A title that is long and goes on")) 'a row longer than a page is missing' $lines
    Assert ($lines -match [regex]::Escape("$(At '2026-01-05 14:31')  DOWNLOAD C:\Users\riley\Downloads\kit.exe   from https://tools.example.org/go/kit -> https://cdn.example.com/kit.exe   on page https://tools.example.org/get")) 'the download is not shown with its file and addresses' $lines
    Assert ($lines -match 'https://gone\.example\.net/page') 'a deleted visit is no longer found' $lines
    Assert (-not ($lines -match 'getDownloads|gethttps')) 'addresses still run together' $lines
    Assert ((Get-FileHash "$root\History").Hash -eq $before) 'the database file changed'
    # a write-ahead log that was started again: the frames of the round before lie behind the new ones and are older
    $lines.Clear(); Show-BrowserHistory "$root\Again"
    Assert ($lines -match [regex]::Escape("$(At '2026-01-04 19:30')  https://news.example.org/   title 'News'   visits 8")) 'an old frame of the write-ahead log hides the last visit' $lines
    Assert ($lines -match 'https://old\.example\.org/   title') 'a row of the database is missing' $lines
    # the raw text stays when the rows cannot be read
    & { function Read-BrowserRows { throw 'example' }; $lines.Clear(); Show-BrowserHistory "$root\History" }
    Assert ($lines -match 'https://tools\.example\.org/get') 'no addresses at all when the rows cannot be read' $lines
    $lines.Clear(); Show-BrowserHistory "$root\places.sqlite"
    Assert ($lines -match [regex]::Escape("$a  https://forum.example.net/thread/12   title 'Thread about tools $([char]0x2013) caf$([char]0xE9)'   visits 4")) 'Firefox: address and title not apart' $lines
    Assert ($lines -match [regex]::Escape("$(At '2026-01-05 14:41')  DOWNLOAD file:///C:/Users/riley/Downloads/my file.zip   from https://forum.example.net/file.zip")) 'Firefox: the download is missing' $lines
    [IO.File]::WriteAllText("$root\History-journal", 'junk'); [IO.File]::WriteAllBytes("$root\other", [byte[]](1..200)); $lines.Clear(); Show-BrowserHistory "$root\other"
    Assert ($lines.Count -eq 1) 'a file that is no database' $lines
    $f = "$root\zone.txt"; [IO.File]::WriteAllText($f, 'x')
    Set-Content -LiteralPath $f -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=https://files.example.org/`r`nHostUrl=https://files.example.org/zone.txt"
    $lines.Clear(); Show-File (Get-Item -LiteralPath $f)
    Assert ($lines -match 'downloaded from: ReferrerUrl=https://files\.example\.org/ \| HostUrl=https://files\.example\.org/zone\.txt') 'where a file was downloaded from is not shown' $lines
    'Browser history: address, title, time and visits apart, write-ahead log, downloads, deleted rows and download marks shown'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
