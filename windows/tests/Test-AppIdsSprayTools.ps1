# Two config and file cases the old run missed: an app named in UpdateApps the way a README writes it ("Notepad++")
# fell through to "update it by hand" because the update step only knows winget ids; and a password-spraying script
# whose name holds "spray" but not "password" was only listed, not removed. Runs off Windows (changes nothing).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AppIdsSprayTools.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$fails = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Resolve-AppId' }, $true) | Select-Object -First 1
if (-not $f) { 'FAIL: no Resolve-AppId'; exit 1 }
foreach ($v in '$AppIdAliases', '$ToolFilePattern') {
    $a = $ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq $v }, $true)
    if ($a) { . ([scriptblock]::Create($a.Extent.Text)) } else { $fails += "no $v" }
}
. ([scriptblock]::Create($f.Extent.Text))
$script:Warned = @()
function Info { }
function Warn($m) { $script:Warned += $m }
$want = [ordered]@{ 'Notepad++' = 'Notepad++.Notepad++'; '7-Zip' = '7zip.7zip'; 'LibreOffice' = 'TheDocumentFoundation.LibreOffice'
                    'Google Chrome' = 'Google.Chrome'; 'Thunderbird' = 'Mozilla.Thunderbird'; 'PuTTY' = 'PuTTY.PuTTY'
                    'Notepad++.Notepad++' = 'Notepad++.Notepad++'; 'Example.Tool' = 'Example.Tool' }
foreach ($k in $want.Keys) { $got = Resolve-AppId $k; if ($got -ne $want[$k]) { $fails += "Resolve-AppId '$k' gave '$got', want '$($want[$k])'" } }
if ($script:Warned) { $fails += "warned for a known name: $($script:Warned -join ' / ')" }
$null = Resolve-AppId 'Some Editor'
if (-not ($script:Warned -match "'Some Editor' is not a winget id")) { $fails += 'an unknown plain name was not reported' }
# the run must resolve the names before it updates them
if ((Get-Content -LiteralPath $Toolkit -Raw) -notmatch 'foreach \(\$id in @\(\$Ids \| ForEach-Object \{ Resolve-AppId \$_ \}\)\)') { $fails += 'Update-NamedApps does not resolve the names' }
foreach ($n in 'ftp-spray.py', 'smb_spray.ps1', 'SprayLogins.exe', 'password-spray.txt', 'C:\Users\alice\Downloads\ftp-spray.exe', 'o365spray.jar') { if ($n -notmatch $ToolFilePattern) { $fails += "$n is not matched as a guessing tool" } }
foreach ($n in 'spray-booth-schedule.xlsx', 'paint spray notes.docx', 'sprayer-manual.pdf', 'SprayBooth.exe', 'spraycontrol.exe', 'C:\Program Files\Booth\SprayBooth.exe') { if ($n -match $ToolFilePattern) { $fails += "business file $n would be removed" } }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'PASS: README app names resolve to winget ids; spraying scripts and login-spraying programs are matched, a program or document merely named for spraying is not'
