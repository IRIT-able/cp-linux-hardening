# Check of Forensics-Report.ps1 on an invented Thunderbird profile: a question that names an account and asks about its mail prints
# every message of that account's folders (Local Folders and a mail account, Inbox, Sent and a folder inside another), each with its
# folder, date, sender, receiver and subject and its body decoded from base64 or quoted-printable; another account's mail is not printed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportUserMail.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$ProfileBase = Join-Path ([IO.Path]::GetTempPath()) "cp-mail-$PID"
function New-Mbox([string]$User, [string]$Rel, [string]$Text) {
    $p = [IO.Path]::Combine([string[]](@($ProfileBase, $User, 'AppData', 'Roaming', 'Thunderbird', 'Profiles', 'abcd1234.default-release') + @($Rel -split "/")))
    [void][IO.Directory]::CreateDirectory((Split-Path $p)); [IO.File]::WriteAllText($p, $Text) }
try {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('The spare key is in the blue box.'))
    New-Mbox 'alice' 'Mail/Local Folders/Sent' ("From - Mon Apr 13 10:00:00 2026`r`nFrom: alice@example.org`r`nTo: bob@example.net`r`nSubject: keys`r`nDate: Mon, 13 Apr 2026 10:00:00 +0000`r`nContent-Transfer-Encoding: base64`r`n`r`n$b64`r`n`r`n" +
        "From - Tue Apr 14 09:00:00 2026`r`nFrom: alice@example.org`r`nTo: carol@example.net`r`nSubject: =?UTF-8?B?$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('lunch plans')))?=`r`nDate: Tue, 14 Apr 2026 09:00:00 +0000`r`n`r`nsee you at noon`r`n")
    New-Mbox 'alice' 'ImapMail/mail.example.org/INBOX' "From - Wed Apr 15 08:00:00 2026`r`nFrom: dave@example.net`r`nTo: alice@example.org`r`nSubject: report`r`nDate: Wed, 15 Apr 2026 08:00:00 +0000`r`nContent-Transfer-Encoding: quoted-printable`r`n`r`nThe total is 4=2C200 =3D final.`r`n"
    New-Mbox 'alice' 'Mail/Local Folders/Archives.sbd/2026' "From - Thu Apr 16 08:00:00 2026`r`nFrom: erin@example.net`r`nTo: alice@example.org`r`nSubject: old note`r`n`r`narchived text`r`n"
    New-Mbox 'alice' 'Mail/Local Folders/Sent.msf' "// <!-- <mdb:mork:z v=`"1.4`"/> -->`r`nSubject: index only`r`n"
    New-Mbox 'bob' 'Mail/Local Folders/Inbox' "From - Fri Apr 17 08:00:00 2026`r`nFrom: x@example.net`r`nTo: bob@example.net`r`nSubject: not asked`r`n`r`nbob's text`r`n"
    $users = @('alice', 'bob')
    $got = @(Invoke-Question "Which colour is the box alice mentioned in an email she sent?`r`n`r`nANSWER: ")
    Assert ($got -match 'MAIL of alice, folder Local Folders[\\/]Sent \(2 messages') 'the Sent folder is not printed with its folder name' $got
    Assert ($got -match 'From: alice@example\.org \| To: bob@example\.net \| Subject: keys') 'a message header line is missing' $got
    Assert ($got -match 'Date: Mon, 13 Apr 2026') 'the date is missing' $got
    Assert ($got -match 'The spare key is in the blue box\.') 'the base64 body is not decoded' $got
    Assert ($got -match 'Subject: lunch plans') 'an encoded subject is not decoded' $got
    Assert ($got -match 'folder mail\.example\.org[\\/]INBOX' -and ($got -match 'The total is 4,200 = final\.')) 'the mail account''s Inbox or its quoted-printable body is missing' $got
    Assert ($got -match 'folder Local Folders[\\/]Archives[\\/]2026' -and ($got -match 'archived text')) 'a folder inside another is missing' $got
    Assert (-not ($got -match 'index only|not asked|bob''s text')) 'an index file or another account''s mail is printed' $got
    $got = @(Invoke-Question "Which program did alice install last?`r`n`r`nANSWER: ")
    Assert (-not ($got -match 'MAIL of')) 'mail is printed for a question that does not ask about mail' $got
    'Report user mail: every Thunderbird folder of the account a question names, with headers and decoded bodies'
} finally { Remove-Item -LiteralPath $ProfileBase -Recurse -Force -ErrorAction SilentlyContinue }
