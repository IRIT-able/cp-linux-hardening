# Check of Full-Audit.ps1's Registry.pol reader: every entry is listed with its value and flagged.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-FullAuditPol.ps1   (no admin rights; writes only under TEMP)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$m = [regex]::Match($src, '(?ms)^foreach \(\$pol in "\$env:windir\\System32\\GroupPolicy\\Machine\\Registry\.pol".*?^\}')
if (-not $m.Success) { throw 'Registry.pol block not found in Full-Audit.ps1' }
$flags = New-Object System.Collections.Generic.List[string]
function W($t) { }; function F($t) { $flags.Add("$t") }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$t, [byte[]]$d) { [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]$t) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-auditpol-$PID"
$dir = Join-Path $root 'System32/GroupPolicy/Machine'; New-Item -ItemType Directory $dir -Force | Out-Null
try {
    [IO.File]::WriteAllBytes((Join-Path $dir 'Registry.pol'), ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) +
        (E 'Software\Policies\Microsoft\Windows\Explorer' 'NoHeapTerminationOnCorruption' 4 ([BitConverter]::GetBytes([uint32]1))) +
        (E 'Software\Microsoft\Windows\CurrentVersion\Policies\Associations' 'LowRiskFileTypes' 1 ($u.GetBytes(".exe;.ps1`0"))) +
        (E 'Software\Policies\Microsoft\Windows Defender' '**del.DisableAntiSpyware' 1 ($u.GetBytes(" `0")))))
    $env:windir = $root
    # the block names the files with backslashes; use the platform's separator so it also runs off Windows
    $code = $m.Value -replace '\\System32\\GroupPolicy\\(Machine|User)\\Registry\.pol', ('{0}System32{0}GroupPolicy{0}$1{0}Registry.pol' -f [IO.Path]::DirectorySeparatorChar)
    . ([scriptblock]::Create($code))
    $want = @('Registry.pol policy (computer): Software\Policies\Microsoft\Windows\Explorer\NoHeapTerminationOnCorruption = 1',
              'Registry.pol policy (computer): Software\Microsoft\Windows\CurrentVersion\Policies\Associations\LowRiskFileTypes = .exe;.ps1')
    foreach ($w in $want) { if ($w -notin $flags) { throw "Full-Audit Registry.pol: missing '$w' (got: $($flags -join ' | '))" } }
    if (-not ($flags -match '\*\*del\.DisableAntiSpyware \(a delete')) { throw 'Full-Audit Registry.pol: delete instruction not reported' }
    'Full-Audit Registry.pol: values decoded and every entry flagged'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
