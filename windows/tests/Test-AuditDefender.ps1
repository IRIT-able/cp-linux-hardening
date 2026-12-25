# Check of Full-Audit.ps1's Defender section: values directly under the Defender policy key are shown and flagged, and planted
# exclusions are still found in the registry when Defender does not answer. The scoring software's own exclusion stays quiet.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditDefender.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$m = [regex]::Match((Get-Content -LiteralPath $Audit -Raw), '(?ms)^\$pr = Get-MpPreference.*?(?=^foreach \(\$p in Get-NetFirewallProfile\))')
if (-not $m.Success) { throw 'Defender preferences block not found in Full-Audit.ps1' }
$block = [scriptblock]::Create($m.Value)
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Get-MpPreference { $script:pref }
function Key([string]$Path, [hashtable]$Values) {
    $k = [pscustomobject]@{ Name = $Path -replace '^HKLM:', 'HKEY_LOCAL_MACHINE'; PSChildName = ($Path -split '\\')[-1]; Property = @($Values.Keys | Sort-Object); V = $Values }
    $k | Add-Member ScriptMethod GetValue { param($n) $this.V[$n] } -PassThru }
function Get-Item([string]$Path) { $script:reg | Where-Object { $_.Name -eq ($Path -replace '^HKLM:', 'HKEY_LOCAL_MACHINE') } }
function Get-ChildItem { param([string]$Path, [switch]$Recurse) $script:reg | Where-Object { $_.Name -like "$($Path -replace '^HKLM:', 'HKEY_LOCAL_MACHINE')\*" } }
function Get-ItemProperty { }
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; $own = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
$script:reg = @((Key $pol @{ DisableAntiSpyware = 1; DisableRoutinelyTakingAction = 0 }), (Key "$pol\Real-Time Protection" @{ DisableBehaviorMonitoring = 1 }), (Key "$pol\Exclusions\Paths" @{ 'C:\ProgramData\x' = 0; 'C:\CyberPatriot' = 0 }),
    (Key "$own\Paths" @{ 'C:\Users\Public' = 0; 'C:\CyberPatriot' = 0 }), (Key "$own\Extensions" @{ '.ps1' = 0 }))
$policy = 'Defender policy Windows Defender\DisableAntiSpyware = 1', 'Defender policy Real-Time Protection\DisableBehaviorMonitoring = 1', 'Defender policy exclusion Paths: C:\ProgramData\x'
# Defender answers
$script:pref = [pscustomobject]@{ PUAProtection = 1; MAPSReporting = 2; ExclusionPath = @('C:\Users\Public') }
$script:out = @(); $script:flags = @(); . $block
$want = @('Defender ExclusionPath : C:\Users\Public') + $policy
if (($script:flags -join '|') -ne ($want -join '|')) { throw "flags: $($script:flags -join ' | ')" }
if (-not ($script:out -match '\\Windows Defender\\DisableRoutinelyTakingAction = 0')) { throw 'a value of the policy key itself is not printed' }
# Defender does not answer
$script:pref = $null; $script:flags = @(); . $block
$want = @('Defender preferences could not be read (service stopped or not installed): its settings below are not checked', 'Defender exclusion (Paths, from the registry) : C:\Users\Public', 'Defender exclusion (Extensions, from the registry) : .ps1') + $policy
if (($script:flags -join '|') -ne ($want -join '|')) { throw "flags without Defender: $($script:flags -join ' | ')" }
'Full-Audit Defender: values of the policy key itself flagged; exclusions found in the registry when Defender does not answer'
