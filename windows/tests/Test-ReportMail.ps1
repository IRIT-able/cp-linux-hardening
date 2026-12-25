# Check of the mail and text file parts of Forensics-Report.ps1: a message with an attachment is read part by part, encoded subjects and
# quoted-printable UTF-8 are decoded, and whatever is cut or left out is said, with how much there is.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportMail.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
# on older copies Get-MailMessages stands inside the summary
if (-not ${function:Get-MailMessages}) { Assert $false 'Get-MailMessages not found' }
$b64 = { param($t) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)) }
$cafe = "Caf$([char]0xE9)"
$mail = @"
From - Mon Apr 13 10:00:00 2026
From: =?UTF-8?Q?Ren=C3=A9_Example?= <a@example.org>
To: b@example.net
Subject: =?UTF-8?B?$(& $b64 'Parcel at ')?=
 =?UTF-8?B?$(& $b64 $cafe)?=
Content-Type: multipart/mixed; boundary="----outer"

This is a multi-part message in MIME format.
------outer
Content-Type: multipart/alternative;
 boundary="inner=1"

--inner=1
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: base64

$(& $b64 "Leave it with the green shelf at $cafe.")
--inner=1
Content-Type: text/html

<p>Leave it <b>with the web copy</b></p>
--inner=1--
------outer
Content-Type: text/plain; name="plan.txt"
Content-Disposition: attachment; filename="plan.txt"
Content-Transfer-Encoding: base64

$(& $b64 'row 7 at noon')
------outer
Content-Type: application/zip
Content-Disposition: attachment; filename="tools.zip"
Content-Transfer-Encoding: base64

UEsDBA==
------outer--

From - Tue Apr 14 11:00:00 2026
From: c@example.org
Subject: second
Content-Transfer-Encoding: quoted-printable

Caf=C3=A9 =3D 5=
 euro
"@ -replace "`r?`n", "`r`n"
$m = @(Get-MailMessages $mail)
Assert ($m.Count -eq 2) 'messages' $m
Assert ($m[0].Body -match [regex]::Escape("Leave it with the green shelf at $cafe.")) 'the text part of a message with an attachment is not decoded' $m[0].Body
Assert ($m[0].Body -match 'row 7 at noon' -and $m[0].Body -notmatch 'web copy|outer|multi-part') 'attached text, or parts that do not belong in the text' $m[0].Body
Assert (($m[0].Files -join ', ') -eq 'plan.txt (13 bytes), tools.zip (4 bytes)') 'attachment names' $m[0].Files
Assert ($m[0].Subject -eq "Parcel at $cafe") 'encoded subject' $m[0].Subject
Assert ($m[0].From -eq "Ren$([char]0xE9) Example <a@example.org>") 'encoded sender' $m[0].From
Assert ($m[1].Body -eq "$cafe = 5 euro") 'quoted-printable UTF-8' $m[1].Body
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-mail-$PID"; [void][IO.Directory]::CreateDirectory($root)
try {
    [IO.File]::WriteAllText("$root\Sent", ((1..23 | ForEach-Object { "From - Mon Apr 13 10:00:00 2026`r`nFrom: a@example.org`r`nSubject: n$_`r`n`r`n$('word ' * 500)`r`n`r`n" }) -join ''))
    Show-MailFile (Get-Item "$root\Sent")
    Assert ($lines -match 'first 20 of 23 messages') 'messages left out are not counted' $lines
    Assert ($lines -match 'first 2000 of 2499 characters') 'a cut body is not marked' $lines[2]
    $fs = [IO.File]::Create("$root\Big"); $fs.SetLength(26MB); $fs.Close(); $lines.Clear(); Show-MailFile (Get-Item "$root\Big")
    Assert ($lines -match 'Big\s+\(skipped: 26 MB\)') 'a skipped mail folder is not named' $lines
    $key = & $b64 'the key is under the mat'
    [IO.File]::WriteAllText("$root\long.txt", ((1..60 | ForEach-Object { "line $_" }) -join "`r`n"))
    [IO.File]::WriteAllText("$root\big.log", ((1..3000 | ForEach-Object { "entry number $_" }) -join "`r`n") + "`r`n$key")
    [IO.File]::WriteAllText("$root\page.php", '<?php echo "example page"; ?>'); [IO.File]::WriteAllText("$root\noext", 'a note without extension')
    [IO.File]::WriteAllBytes("$root\binary", [byte[]](0..60))
    $show = { param($n) $lines.Clear(); Show-File (Get-Item -LiteralPath "$root\$n"); $lines }
    $got = & $show 'long.txt'; Assert ($got -match 'line 40$' -and $got -match 'first 40 of 60 lines') 'a cut text file is not marked' $got
    $got = & $show 'big.log'; Assert ($got -match 'entry number 3$' -and $got -match 'first 40 of 3001 lines') 'a long log shows nothing' $got[0..5]
    Assert ($got -match '-> the key is under the mat$') 'encoded text further down a long file is not found' $got[-1]
    $got = & $show 'page.php'; Assert ($got -match 'example page') 'a web script shows nothing' $got
    $got = & $show 'noext'; Assert ($got -match 'a note without extension') 'a text without extension shows nothing' $got
    $got = & $show 'binary'; Assert (-not ($got -match 'contents:')) 'a binary file is printed as text' $got
    'Mail and text files: parts, attachments, subjects and quoted-printable decoded; whatever is cut is said'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
