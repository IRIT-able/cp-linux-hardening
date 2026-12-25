# Check of the decoding in Forensics-Report.ps1: base64 of UTF-8 and UTF-16 text, hex text as long as a hash, spaced hex, binary without
# spaces, text encoded twice and text moved along the alphabet are read; a real hash still starts the file search.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportDecode.ps1   (no admin rights, changes nothing)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
function Hex($t, $sep = '') { ([Text.Encoding]::ASCII.GetBytes($t) | ForEach-Object { $_.ToString('x2') }) -join $sep }
function Bin($t, $sep = '') { ([Text.Encoding]::ASCII.GetBytes($t) | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') }) -join $sep }
function B64($t, $e = [Text.Encoding]::UTF8) { [Convert]::ToBase64String($e.GetBytes($t)) }
function Rot($t, $k) { -join ($t.ToCharArray() | ForEach-Object { $n = [int]$_; if ($n -ge 97 -and $n -le 122) { [char](($n - 97 + $k) % 26 + 97) } elseif ($n -ge 65 -and $n -le 90) { [char](($n - 65 + $k) % 26 + 65) } else { $_ } }) }
$plain = 'green lamp in hall 4'
$cases = [ordered]@{
    'base64'                = "Decode $(B64 $plain) and give the text."
    'base64 of UTF-16'      = "A task ran powershell -EncodedCommand $(B64 $plain ([Text.Encoding]::Unicode)). What did it do?"
    'hex'                   = "Decode $(Hex $plain) please"
    'hex with spaces'       = "The message is '$(Hex $plain ' ')'."
    'hex with 0x'           = "Bytes: $((Hex $plain ' ') -replace '(\w\w)', '0x$1' -replace ' ', ', ')"
    'binary with spaces'    = "What does $(Bin $plain ' ') say?"
    'binary without spaces' = "What does $(Bin $plain) say?"
    'base64 twice'          = "Decode $(B64 (B64 $plain))"
    'hex in base64'         = "Decode $(B64 (Hex $plain))"
}
foreach ($k in $cases.Keys) { $got = Invoke-Question $cases[$k]; Assert ($got -match "-> $plain$") "$k not decoded" $got }
$got = Invoke-Question "Decode the hex string $(Hex 'sixteen letters!')"
Assert ($got -match '-> sixteen letters!$' -and -not ($got -match 'Looking for a file')) 'hex text as long as an MD5 was taken for a hash' $got
$got = Invoke-Question "Decode $(Bin 'eight ch')"
Assert ($got -match '-> eight ch$' -and -not ($got -match 'Looking for a file')) '64 binary digits were taken for a SHA256' $got
$got = Invoke-Question 'Which file has the MD5 hash 9e107d9d372bb6826bd81d3542a419d6?'
Assert ($got -match 'Looking for a file with MD5') 'a real hash is no longer searched' $got
Assert (@($got).Count -eq 2) 'a real hash was decoded' $got
$got = Invoke-Question "Decode: $(Rot 'The key is under the mat' 13)"
Assert ($got -match 'ROT13\) -> The key is under the mat') 'ROT13 in the question not read' $got
$got = Invoke-Question "This Caesar cipher hides a word.`r`n`"$(Rot 'marigold' 5)`""
Assert ($got -match '^\s+5  marigold$') 'the shifts of a quoted word are not listed' $got
foreach ($t in 'What is the name of the account that was encoded in the notes?', 'Who works the night shift? See "roster.txt".', 'The night shift lead wrote "Printer 7 is busy today".') {
    $got = @(Get-ShiftedText $t); Assert (-not $got.Count) "shifts listed for an ordinary question: $t" $got }
$cafe = 'le caf' + [char]0xE9 + ' vert'; $hex = ([Text.Encoding]::UTF8.GetBytes($cafe) | ForEach-Object { $_.ToString('x2') }) -join ''
Assert ((Get-DecodedText $hex).Text -ceq $cafe) 'hex of a text with an accent not decoded'
Assert ((Get-DecodedText "$(Hex $plain)00").Text -ceq $plain) 'hex with a zero byte at the end not decoded'
# A long log: read in seconds, whatever it holds, and one long encoded run does not fill the report.
$file = Join-Path ([IO.Path]::GetTempPath()) "cp-decode-$PID.log"
try {
    $rnd = New-Object Random 3; $sb = New-Object Text.StringBuilder
    foreach ($i in 1..60000) { [void]$sb.Append([Convert]::ToString($rnd.Next(), 16)).Append('/entryword').Append($i).Append($(if ($i % 8) { ' ' } else { "`n" })) }
    [IO.File]::WriteAllText($file, $sb.ToString()); $clock = [Diagnostics.Stopwatch]::StartNew(); $lines.Clear()
    Show-File (Get-Item -LiteralPath $file)
    Assert ($clock.Elapsed.TotalSeconds -lt 20) 'a long log takes too long' $clock.Elapsed.TotalSeconds
    Assert ($lines -match 'searched for encoded text\)|more encoded text') 'what was not searched is not said' $lines
    [IO.File]::WriteAllText($file, (B64 ("$plain, " * 20000))); $lines.Clear(); Show-File (Get-Item -LiteralPath $file)
    Assert ($lines -match "-> $plain") 'a long encoded run is not decoded' ($lines.Count)
    Assert ((($lines | ForEach-Object Length) | Measure-Object -Sum).Sum -lt 20000) 'a long encoded run fills the report'
} finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
foreach ($o in '-EncodedCommand', '-enc', '-ec', '-e') {
    $lines.Clear(); Show-StartedScript "powershell.exe -ep bypass $o $(B64 'Write-Output example' ([Text.Encoding]::Unicode))"
    Assert ($lines -match 'encoded command: Write-Output example') "$o not decoded" $lines
}
'Decoding: base64 (UTF-8, UTF-16), hex, binary, twice-encoded and shifted text read; hashes still searched'
