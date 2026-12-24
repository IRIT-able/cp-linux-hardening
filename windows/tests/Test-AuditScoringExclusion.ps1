# Check of Full-Audit.ps1's Defender exclusion check: the scoring software's own exclusions (CyberPatriot, CCSClient, the practice
# engine C:\Bluefire\bluefire-engine.exe) are kept quiet; any other exclusion is flagged.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditScoringExclusion.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$rx = [regex]::Match($src, "(?m)^\`$ScoringExclusionRx = '[^']+'")
$loop = [regex]::Match($src, "(?m)^foreach \(\`$k in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress'\).*$")
if (-not $rx.Success -or -not $loop.Success) { throw 'exclusion check not found in Full-Audit.ps1' }
function F($t) { $script:flags += $t }
. ([scriptblock]::Create($rx.Value))
$script:flags = @()
$pr = [pscustomobject]@{
    ExclusionPath = @('C:\Bluefire\bluefire-engine.exe', 'C:\CyberPatriot\CCSClient.exe', 'C:\Users\Public\Tools', 'C:\ProgramData\Updates')
    ExclusionProcess = @('CCSClient.exe', 'C:\Windows\Temp\svc.exe'); ExclusionExtension = @('.ps1'); ExclusionIpAddress = @() }
. ([scriptblock]::Create($loop.Value))
$want = 'Defender ExclusionPath : C:\Users\Public\Tools', 'Defender ExclusionPath : C:\ProgramData\Updates', 'Defender ExclusionProcess : C:\Windows\Temp\svc.exe', 'Defender ExclusionExtension : .ps1'
if (($script:flags -join '|') -ne ($want -join '|')) { throw "flags: $($script:flags -join ' | ')" }
'Full-Audit Defender exclusions: the scoring software''s own kept quiet, every other exclusion flagged'
