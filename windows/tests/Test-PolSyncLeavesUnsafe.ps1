# A local policy file entry that switches a protection off is taken out of the file, not rewritten in place: the sync of the
# policy files with the run's own values leaves such an entry alone, so the removal that follows still sees it as unsafe.
# A rewritten entry would stay in the file, still forcing the setting at every refresh. Runs off Windows too (stand-ins).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolSyncLeavesUnsafe.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$fails = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Read-PolFile', 'Get-BadPolEntries', 'Sync-PolFiles', 'Sync-PolFile') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { $fails += "no $n" } else { . ([scriptblock]::Create($f.Extent.Text)) }
}
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }

# Off Windows a path with backslashes is one file name to [IO.File] but a folder path to the cmdlets: the stand-ins below
# keep the toolkit's own Windows paths working as plain file names.
if ($env:OS -ne 'Windows_NT') {
    function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) [IO.File]::Exists("$LiteralPath$Path") }
    function Copy-Item { [CmdletBinding()] param([Parameter(Position = 0)]$Path, [Parameter(Position = 1)]$Destination, $LiteralPath, [switch]$Force) if ($LiteralPath) { $Destination = $Path; $Path = $LiteralPath }; [IO.File]::Copy($Path, $Destination, $true) }
}
$script:Said = @(); function Ok($m) { $script:Said += $m }; function Warn($m) { $script:Said += "WARN $m" }
$u = [Text.Encoding]::Unicode; $head = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0)
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes($v); [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes(4) + $u.GetBytes(';') + [BitConverter]::GetBytes($d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$win0 = $env:windir; $root = Join-Path ([IO.Path]::GetTempPath()) "cp-polsync-$PID"
$att = 'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'; $ex = 'Software\Policies\Microsoft\Windows\Example'
try {
    $env:windir = $root
    $pol = "$root\System32\GroupPolicy\User\Registry.pol"
    if ($env:OS -eq 'Windows_NT') { [void][IO.Directory]::CreateDirectory((Split-Path $pol)) }
    # the unsafe entry (1: where a downloaded file came from is not recorded) and an ordinary value the run also wrote
    [IO.File]::WriteAllBytes($pol, [byte[]]($head + (E $att 'SaveZoneInformation' 1) + (E $ex 'Other' 3)))
    $sid = 'Registry::HKEY_USERS\S-1-5-21-1-2-3-1001'
    $script:Desired = @([pscustomobject]@{ Kind = 'reg'; Path = "$sid\$att"; Name = 'SaveZoneInformation'; Value = 2; Type = 'DWord' },
                        [pscustomobject]@{ Kind = 'reg'; Path = "$sid\$ex"; Name = 'Other'; Value = 5; Type = 'DWord' })
    Sync-PolFiles
    $got = @{}; foreach ($e in (Read-PolFile $pol)) { $got[$e.Name] = [BitConverter]::ToInt32($e.Data, 0) }
    if ($got['SaveZoneInformation'] -ne 1) { $fails += "the unsafe entry was rewritten to $($got['SaveZoneInformation']) in place, so the removal no longer sees it" }
    if ($got['Other'] -ne 5) { $fails += "an ordinary entry was not brought in line with the run (got $($got['Other']))" }
    $bad = @(Get-BadPolEntries 'Security' $pol)
    if (-not ($bad | Where-Object { $_.Name -eq 'SaveZoneInformation' })) { $fails += 'after the sync the unsafe entry is no longer found by the removal' }
    # a second sync changes nothing more
    $script:Said = @(); Sync-PolFiles; if ($Said) { $fails += "second sync changed the file again: $Said" }
} finally {
    $env:windir = $win0
    if ($env:OS -eq 'Windows_NT') { if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) } }
    else { foreach ($f in "$root\System32\GroupPolicy\User\Registry.pol", "$root\System32\GroupPolicy\User\Registry.pol.cp-backup") { if ([IO.File]::Exists($f)) { [IO.File]::Delete($f) } } }
}

if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'Policy sync: an unsafe entry is left for the removal, other entries follow the run'
