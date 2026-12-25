# Check of Get-MailMessages in Forensics-Report.ps1 (mbox split, headers, base64 and quoted-printable bodies decoded)
# and of the password-recovery tool names in the toolkit's auto-delete pattern.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-MailAndTools.ps1   (no admin rights, changes nothing)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'),
      [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Report, [ref]$null, [ref]$null)
foreach ($n in 'ConvertTo-Text', 'ConvertFrom-MailBytes', 'ConvertFrom-QuotedPrintable', 'ConvertFrom-MailHeader', 'Read-MailPart', 'Get-MailMessages') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('The quarterly list went to Example Hall.'))
$mbox = "From - Mon Apr 13 10:00:00 2026`r`nFrom: a@example.org`r`nTo: b@example.net`r`nSubject: list`r`nContent-Transfer-Encoding: base64`r`n`r`n$b64`r`n`r`n" +
        "From - Tue Apr 14 11:00:00 2026`r`nFrom: c@example.org`r`nTo: d@example.net`r`nSubject: note`r`nContent-Transfer-Encoding: quoted-printable`r`n`r`nPrice =3D 40 per=`r`n frame`r`n"
$m = @(Get-MailMessages $mbox)
if ($m.Count -ne 2) { throw "mbox: expected 2 messages, got $($m.Count)" }
if ($m[0].Body -ne 'The quarterly list went to Example Hall.') { throw "base64 body not decoded: '$($m[0].Body)'" }
if ($m[1].Body -ne 'Price = 40 per frame') { throw "quoted-printable body not decoded: '$($m[1].Body)'" }
if ($m[0].Subject -ne 'list' -or $m[1].To -ne 'd@example.net') { throw 'headers not read' }
$tast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$a = $tast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$ToolFilePattern' }, $false) | Select-Object -First 1
. ([scriptblock]::Create($a.Extent.Text))
foreach ($n in 'mailpv-x64.zip', 'WebBrowserPassView.exe', 'netpass.exe', 'WirelessKeyView.zip') { if ($n -notmatch $ToolFilePattern) { throw "tool not matched: $n" } }
foreach ($n in 'invoice-2041.pdf', 'passport-scan.jpg', 'mailing-list.csv') { if ($n -match $ToolFilePattern) { throw "ordinary file matched as a tool: $n" } }
'Mail folders: messages split and bodies decoded; password-recovery tools matched, ordinary files left'
