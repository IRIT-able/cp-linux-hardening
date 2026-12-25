# Loads the parts of Forensics-Report.ps1 a test needs, without running the script: its functions, its plain settings and the
# block that answers one question. Dot-source it: . "$PSScriptRoot\lib\ReportParts.ps1" $Report
# Invoke-Question 'text' then gives the report lines for that question. Nothing on the computer is changed.
param([string]$ReportFile)
$ErrorActionPreference = 'SilentlyContinue'
$reportAst = [System.Management.Automation.Language.Parser]::ParseFile($ReportFile, [ref]$null, [ref]$null)
foreach ($s in $reportAst.EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst]) { . ([scriptblock]::Create($s.Extent.Text)) }
    # settings that only hold text, patterns or tables ($skip, $CredLineRe, ...), not the ones that ask the computer
    elseif ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -notin '$out', '$questions', '$users', '$IsDC', '$ErrorActionPreference' -and
            -not $s.Find({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -match '^(Get-|Join-Path)' }, $true)) { . ([scriptblock]::Create($s.Extent.Text)) }
}
$lines = New-Object Collections.Generic.List[string]
$script:AllFiles = $null
$questionLoop = $reportAst.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.ForEachStatementAst] -and "$($_.Variable)" -eq '$q' } | Select-Object -First 1
$users = @(); $SearchRoots = @()
# Stand-ins: no hive is loaded, no share, account or log of this computer is asked.
function Say($m) { }
function Start-Sleep { }
function reg.exe { $global:LASTEXITCODE = 1 }
function net { }
function Get-SmbShare { }
function Get-WinEvent { }
function Get-ScheduledTask { }
function Invoke-Question([string]$Text, $Encoding = (New-Object Text.UTF8Encoding $true)) {
    $file = Join-Path ([IO.Path]::GetTempPath()) "Forensics Question $PID.txt"
    try {
        [IO.File]::WriteAllText($file, $Text, $Encoding)
        $questions = @(Get-Item -LiteralPath $file); $lines.Clear()
        . ([scriptblock]::Create($questionLoop.Extent.Text)) | Out-Null
        $from = 1 + $lines.IndexOf('  EVIDENCE')
        @($lines | Select-Object -Skip $from | Where-Object { $_ })
    } finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
# Fails the test with what was found (exit, not throw: the report runs with SilentlyContinue, which swallows a throw in 5.1).
function Assert($Ok, [string]$What, $Got) { if (-not $Ok) { [Console]::Out.WriteLine("FAILED: $What$(if ($null -ne $Got) { " (got: $(@($Got) -join ' | '))" })"); exit 1 } }
