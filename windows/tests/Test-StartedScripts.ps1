# Check of Get-StartedScripts and Show-StartedScript in Forensics-Report.ps1: scripts a task or Run key starts from outside
# Windows are found in the command line and printed; Windows' own and Program Files scripts are left out.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-StartedScripts.ps1   (writes one file under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Report, [ref]$null, [ref]$null)
foreach ($n in 'ConvertTo-Text', 'Read-Bytes', 'Read-Text', 'Read-Lines', 'Show-Lines', 'Get-StartedScripts', 'Show-StartedScript') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$got = @(Get-StartedScripts 'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\ProgramData\Example\refresh.ps1')
if ($got -join '|' -ne 'C:\ProgramData\Example\refresh.ps1') { throw "plain path: got '$($got -join '|')'" }
$got = @(Get-StartedScripts 'wscript.exe "C:\Users\Public\My Scripts\sync job.vbs" /quiet')
if ($got -join '|' -ne 'C:\Users\Public\My Scripts\sync job.vbs') { throw "quoted path: got '$($got -join '|')'" }
foreach ($c in '%systemroot%\system32\cscript.exe /B C:\Windows\system32\calluxxprovider.vbs', '"C:\Program Files\Vendor\start.cmd"', 'C:\Bluefire\start.ps1', 'notepad.exe') {
    if (@(Get-StartedScripts $c).Count) { throw "should be left out: $c" }
}
$lines = [Collections.Generic.List[string]]::new(); function W($t) { $lines.Add("$t") }
$tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-started-$PID"; New-Item -ItemType Directory $tmp -Force | Out-Null
try {
    # Show-StartedScript only reads paths that look like C:\...; off Windows, test the printing with Get-StartedScripts replaced
    $f = Join-Path $tmp 'job.ps1'; Set-Content -LiteralPath $f -Value "`$l = 'example listener line'`nStart-Sleep 1"
    function Get-StartedScripts { $f }
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output example'))
    Show-StartedScript "powershell.exe -EncodedCommand $enc"
    if (-not ($lines -match "encoded command: Write-Output example")) { throw "encoded command not decoded: $($lines -join ' | ')" }
    if (-not ($lines -match "example listener line")) { throw "script contents not printed: $($lines -join ' | ')" }
    'Started scripts: paths found (plain and quoted), Windows'' own left out, contents printed, -EncodedCommand decoded'
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
