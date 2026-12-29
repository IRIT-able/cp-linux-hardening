# Check of AdminOnlyScripts in CyberPatriot-Toolkit.ps1 with permissions in memory and icacls replaced: under a kept folder, the
# scripts (.cmd .bat .ps1 .vbs .js) whose permissions let Everyone, Authenticated Users or Users write (set or inherited) get read
# and run for those groups instead; a script that inherits the right gets its own copy of the inherited entries first; data files,
# the folder itself and a script only administrators may change are left alone. -Check changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AdminOnlyScripts.ps1   (writes a few empty files under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Get-AdminOnlyScriptAces', 'Repair-AdminOnlyScripts') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -in '$AdminOnlyBroad', '$AdminOnlyWriteMask', '$AdminOnlyScriptExt' }, $false)) { . ([scriptblock]::Create($a.Extent.Text)) }
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-aos-$PID"; $sub = Join-Path $root 'jobs'
$AppSettingsBackup = Join-Path (Join-Path $root 'backup') 'x'
$script:Did = [Collections.Generic.List[string]]::new()
function Ok($m) { $script:Did.Add("+ $m") }
function Warn($m) { $script:Did.Add("! $m") }
function Info($m) { }
function Say($m, $c) { }
function icacls { $script:Did.Add("icacls $($args -join ' ')"); $global:LASTEXITCODE = 0 }
function Ace($Sid, $Rights, [bool]$Inh) {
    $id = [pscustomobject]@{ Sid = $Sid } | Add-Member ScriptMethod Translate { param($t) [pscustomobject]@{ Value = $this.Sid } } -PassThru
    [pscustomobject]@{ AccessControlType = 'Allow'; FileSystemRights = $Rights; IsInherited = $Inh; IdentityReference = $id } }
$modify = 197055; $rx = 1179817; $full = 2032127
$script:Acl = @{}
function Get-Acl { param($LiteralPath, $ErrorAction) [pscustomobject]@{ Access = @($script:Acl[(Split-Path $LiteralPath -Leaf)]) } }
$bad = 0; function Check($Good, $What) { if (-not $Good) { $script:bad++; Write-Host "FAILED: $What"; $script:Did | ForEach-Object { Write-Host "    $_" } } }
try {
    [void][IO.Directory]::CreateDirectory($sub)
    foreach ($n in 'run.cmd', 'report.xlsx', 'jobs/nightly.ps1', 'jobs/notes.txt', 'admin.vbs') { [IO.File]::WriteAllText((Join-Path $root $n), '') }
    $script:Acl['run.cmd'] = @((Ace 'S-1-5-11' $modify $true), (Ace 'S-1-5-32-544' $full $true))
    $script:Acl['report.xlsx'] = @((Ace 'S-1-5-11' $modify $true))
    $script:Acl['nightly.ps1'] = @((Ace 'S-1-1-0' $full $false), (Ace 'S-1-5-32-545' $rx $true))
    $script:Acl['notes.txt'] = @((Ace 'S-1-1-0' $full $false))
    $script:Acl['admin.vbs'] = @((Ace 'S-1-5-32-544' $full $true), (Ace 'S-1-5-32-545' $rx $true))
    Repair-AdminOnlyScripts $root -Check
    Check (@($script:Did -like '! WOULD CHANGE:*').Count -eq 2 -and -not @($script:Did -like 'icacls*').Count) '-Check: two scripts named, nothing changed'
    $script:Did.Clear(); Repair-AdminOnlyScripts $root
    $ic = @($script:Did -like 'icacls *' | Where-Object { $_ -notmatch '/save' })
    $run = Join-Path $root 'run.cmd'; $ns = Join-Path $sub 'nightly.ps1'
    $want = @("icacls $run /inheritance:d /Q", "icacls $run /remove:g *S-1-5-11 /Q", "icacls $run /grant *S-1-5-11:(RX) /Q", "icacls $ns /remove:g *S-1-1-0 /Q", "icacls $ns /grant *S-1-1-0:(RX) /Q")
    Check ((($ic | Sort-Object) -join "|") -eq (($want | Sort-Object) -join "|")) "icacls calls: $($ic -join ' | ')"
    Check ([array]::IndexOf([string[]]$ic, $want[0]) -ge 0 -and [array]::IndexOf([string[]]$ic, $want[0]) -lt [array]::IndexOf([string[]]$ic, $want[1])) 'the inherited entries are copied before the write right goes'
    Check (-not ($script:Did -match 'report\.xlsx|notes\.txt|admin\.vbs')) 'data files and a script only administrators may change are not touched'
    Check (@($script:Did -like 'icacls * /save *').Count -eq 1) 'the old permissions are saved once'
    Check (@($script:Did -like '+ *may only read and run it now*').Count -eq 2) 'each change is reported'
    if ($bad) { throw "$bad check(s) failed" }
    'AdminOnlyScripts: scripts under a kept folder lose the write rights of broad groups, data files keep theirs'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
