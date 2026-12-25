# Check of two persistence/tool checks in CyberPatriot-Toolkit.ps1, with stand-in registry commands: RunOnceEx entries are read
# as Run entries (title and empty values skipped, the leading "||" of a command removed), and files named like password-guessing
# tools are found by the file scan and deleted by the automatic run.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RunOnceExAndGuessTools.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-RunOnceExEntries' }, $true) | Select-Object -First 1
if (-not $f) { throw 'Get-RunOnceExEntries not found' }; . ([scriptblock]::Create($f.Extent.Text))
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -in '$RunOnceExKeys', '$SuspectName', '$ToolFilePattern' }, $false)) {
    . ([scriptblock]::Create($a.Extent.Text))
}
if (-not $RunOnceExKeys -or -not $SuspectName -or -not $ToolFilePattern) { throw 'a pattern or key list is missing' }
$script:Tree = @{
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001' = [pscustomobject]@{ '(default)' = 'Finishing setup'; 'Line1' = '||C:\ProgramData\stage\run.cmd'; 'Empty' = '' }
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0002' = [pscustomobject]@{ 'Lib' = 'C:\Users\Public\x.dll|Start|' ; 'Count' = 3 }
}
function Test-Path { param($LiteralPath) $LiteralPath -like '*\Microsoft\Windows\CurrentVersion\RunOnceEx' }
function Get-ChildItem { param($Path, $LiteralPath, [switch]$Recurse, $ErrorAction)
    if ($Path) { throw 'RunOnceEx keys must be read by -LiteralPath (with -Recurse, -Path walks the parent tree when a key is missing)' }
    foreach ($k in $script:Tree.Keys | Sort-Object) { if ($k -like "$LiteralPath\*") { [pscustomobject]@{ PSPath = $k; PSChildName = Split-Path $k -Leaf } } } }
function Get-ItemProperty { param($LiteralPath, $ErrorAction) $script:Tree[$LiteralPath] }
$e = @(Get-RunOnceExEntries)
$got = ($e | ForEach-Object { "$(Split-Path $_.Key -Leaf)/$($_.Name)=$($_.Cmd)" }) -join ' ; '
$want = '0001/Line1=C:\ProgramData\stage\run.cmd ; 0002/Lib=C:\Users\Public\x.dll|Start|'
if ($got -ne $want) { throw "RunOnceEx entries: '$got' (want '$want')" }
foreach ($n in 'ftp-wordlist-run.py', 'smb_brute.ps1', 'rockyou.txt', 'password-spray.cmd') {
    if ((Split-Path $n -LeafBase) -notmatch $SuspectName) { throw "$n is not found by the file scan" }
    if ($n -notmatch $ToolFilePattern) { throw "$n is not deleted by the automatic run" }
}
foreach ($n in 'attributes.xml', 'price-list.csv', 'distribute-orders.xlsx', 'spelling-wordlist-year4.txt', 'german-wordlist.csv') { if ($n -match $ToolFilePattern) { throw "$n would be deleted" } }
'RunOnceEx entries read like Run entries; password-guessing files found and deleted; ordinary names left'
