# Check of Get-UpdatesBusy in Full-Audit.ps1 and Forensics-Report.ps1: a running TiWorker or a Defender engine that uses the processor
# gives one line saying the audit is slow because Windows is installing updates; a quiet machine gives nothing.
# Run: pwsh -File .\tests\Test-UpdatesBusy.ps1   (no admin rights, changes nothing)
$failed = 0
function Check($ok, $msg) { if (-not $ok) { $script:failed++; Write-Host "FAILED: $msg" -ForegroundColor Red } }
foreach ($file in 'Full-Audit.ps1', 'Forensics-Report.ps1') {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSScriptRoot) $file), [ref]$null, [ref]$null)
    $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-UpdatesBusy' }, $true) | Select-Object -First 1
    Check $fn "${file}: no Get-UpdatesBusy"; if (-not $fn) { continue }
    . ([scriptblock]::Create($fn.Extent.Text))
    function Start-Sleep { }
    $script:procs = @{}; $script:seen = @{}
    function Get-Process([string[]]$Name, $ErrorAction) { foreach ($n in $Name) { if ($script:procs.ContainsKey($n)) { $v = $script:procs[$n]; $i = [int]$script:seen[$n]; $script:seen[$n] = $i + 1
        [pscustomobject]@{ Name = $n; CPU = if ($v -is [array]) { $v[[math]::Min($i, $v.Count - 1)] } else { $v } } } } }
    $script:procs = @{ MsMpEng = 50 }; $script:seen = @{}
    Check (-not (Get-UpdatesBusy)) "${file}: a quiet machine is reported busy"
    $script:procs = @{ TiWorker = 10; MsMpEng = 50 }; $script:seen = @{}
    $r = Get-UpdatesBusy; Check ($r -match '^Windows is installing updates, everything below takes longer' -and $r -match 'TiWorker') "${file}: TiWorker not reported: $r"
    $script:procs = @{ MsMpEng = @(50, 52) }; $script:seen = @{}
    $r = Get-UpdatesBusy; Check ($r -match 'Defender scanning' -and $r -notmatch 'TiWorker') "${file}: a busy Defender not reported: $r"
    Remove-Item Function:\Get-Process, Function:\Start-Sleep, Function:\Get-UpdatesBusy
}
if ($failed) { Write-Host "     | $failed check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'UpdatesBusy in Full-Audit and Forensics-Report: TiWorker or a busy Defender gives one line, a quiet machine none'
