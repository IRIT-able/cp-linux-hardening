# Check of the TelemetryController lines of Full-Audit.ps1 (persistence section) and Forensics-Report.ps1, with a stand-in registry
# and signature check: an entry whose program is a Microsoft-signed program in System32 is not flagged; one in Windows\Temp, one in
# ProgramData, an unsigned one in System32 and a script run by a shell in System32 are ("!!" in the audit, "NOT Windows' own" in the
# report); one the README names is listed as such in the audit.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditTelemetry.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'), [string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
$fail = 0
function Check($Good, [string]$What) { if (-not $Good) { $script:fail++; Write-Host "FAILED: $What" } }
$oldWin = $env:windir; $env:windir = 'C:\Windows'
$tc = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController'
$script:db = [ordered]@{
    'Appraiser'    = '%windir%\system32\rundll32.exe appraiser.dll,DoScheduledTelemetryRun'
    'Census'       = '%windir%\system32\CompatTelRunner.exe -m:census.dll -f:CensusRun'
    'InvAgent'     = 'RunUpdate'
    'AppInv'       = 'UpdateSoftwareInventoryW invsvc'
    'ExampleTemp'  = 'C:\Windows\Temp\exampletel.exe -q'
    'ExampleData'  = '"C:\ProgramData\ExampleCo\agent.exe" /run'
    'ExampleSys'   = 'C:\Windows\System32\exampleapp.exe'
    'ExampleShell' = 'C:\Windows\System32\cmd.exe /c C:\Users\Public\up.cmd'
    'ExampleSync'  = 'C:\ProgramData\ExampleCo\ExampleSync.exe' }
$signed = '(?i)\\(rundll32|CompatTelRunner|cmd)\.exe$'
function Get-ChildItem { param([Parameter(Position = 0)]$Path, [switch]$Force) if ("$Path" -eq $tc) { foreach ($n in $script:db.Keys) { [pscustomobject]@{ PSPath = "$tc\$n"; PSChildName = $n } } } }
function Get-ItemProperty { param([Parameter(Position = 0)]$Path, $LiteralPath, $Name) $p = "$Path$LiteralPath"; $n = ($p -split '\\')[-1]
    if ($p.StartsWith("$tc\") -and $script:db.Contains($n)) { [pscustomobject]@{ Command = $script:db[$n] } } }

# ---- Full-Audit.ps1
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Reg', 'ExePath', 'Failed', 'Get-TelemetryOdd') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { Check $false "function $n not found in Full-Audit.ps1" } }
$m = [regex]::Match((Get-Content -LiteralPath $Audit -Raw), "(?ms)^W '  --- Compatibility telemetry commands.*?(?=^W '  --- Providers and helpers')")
Check $m.Success 'the TelemetryController block is not in the persistence section of Full-Audit.ps1'
$script:out = @(); $script:flags = @()
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Sig($p) { if ($p -match $signed) { 'Valid|Microsoft Windows' } else { 'NotSigned|' } }
function FR($t, [string[]]$Name, [string]$Cmd) { if ("$Name $Cmd" -match 'ExampleSync') { W "  (README names it: ExampleSync) $t" } else { F $t } }
if ($m.Success) { . ([scriptblock]::Create($m.Value)) }
foreach ($n in 'ExampleTemp', 'ExampleData', 'ExampleSys', 'ExampleShell') { Check (@($script:flags -match "^Telemetry controller $n runs ").Count -eq 1) "Full-Audit: $n is not flagged: $($script:flags -join ' / ')" }
Check (-not ($script:flags -match 'Appraiser|Census|InvAgent|AppInv|ExampleSync')) "Full-Audit: a Windows entry or the README's entry is flagged: $($script:flags -join ' / ')"
Check ($script:out -match '\(README names it: ExampleSync\) Telemetry controller ExampleSync') "Full-Audit: the README's entry is not listed: $($script:out -join ' / ')"
Check ($script:flags -match 'ExampleShell runs .*C:\\Users\\Public\\up\.cmd is not in System32') "Full-Audit: the script the shell runs is not named: $($script:flags -join ' / ')"

# ---- Forensics-Report.ps1
$rast = [System.Management.Automation.Language.Parser]::ParseFile($Report, [ref]$null, [ref]$null)
foreach ($n in 'Get-TelemetryOdd', 'Show-TelemetryCommands') {
    $f = $rast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { Check $false "function $n not found in Forensics-Report.ps1" } }
Check ((Get-Content -LiteralPath $Report -Raw) -match '(?m)^Show-TelemetryCommands\s*$') 'Forensics-Report.ps1 does not call Show-TelemetryCommands'
$lines = New-Object Collections.Generic.List[string]
function W($t = '') { $lines.Add("$t") }
function Show-StartedScript($c) { $lines.Add("      started: $c") }
function Get-AuthenticodeSignature { param($LiteralPath) if ("$LiteralPath" -match $signed) { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Windows, O=Microsoft Corporation' } } } else { [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } } }
if (Get-Command Show-TelemetryCommands -ErrorAction SilentlyContinue) { Show-TelemetryCommands }
foreach ($n in $script:db.Keys) { Check (@($lines -match "^  ${n}: Command = ").Count -eq 1) "Forensics-Report: entry $n is not listed: $($lines -join ' / ')" }
foreach ($n in 'ExampleTemp', 'ExampleData', 'ExampleSys', 'ExampleShell', 'ExampleSync') { Check ($lines -match "^  ${n}: .*NOT Windows' own") "Forensics-Report: $n is not marked: $($lines -join ' / ')" }
foreach ($n in 'Appraiser', 'Census', 'InvAgent', 'AppInv') { Check (-not ($lines -match "^  ${n}: .*NOT Windows' own")) "Forensics-Report: Windows' own $n is marked" }
$env:windir = $oldWin
if ($fail) { throw "$fail check(s) failed" }
'TelemetryController in Full-Audit and Forensics-Report: entries that are not Microsoft programs in System32 are shown, Windows'' own are not'
