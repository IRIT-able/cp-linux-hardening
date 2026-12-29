# Check of Get-RecoveryHijacks (CyberPatriot-Toolkit.ps1) for Winsock's AutodialDLL: Windows' own rasadhlp.dll in System32 (in any
# spelling) is left; another DLL, also a look-alike name in System32, is found with Windows' own value to put back.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AutodialDll.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Get-RecoveryHijacks', 'Test-AutodialDllOk', 'Test-ReadmeNamesItem') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$oldEnv = $env:windir, $env:SystemRoot; $env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'
$script:Reg = @{}
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$Name, [Parameter(ValueFromRemainingArguments)]$Rest)
    $k = $script:Reg[$Path]; if (-not $k -or -not $k.ContainsKey($Name)) { return $null }; [pscustomobject]@{ $Name = $k[$Name] } }
$ws = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'
try {
    foreach ($v in 'C:\Windows\System32\rasadhlp.dll', '%SystemRoot%\System32\rasadhlp.dll', 'c:\windows\system32\RASADHLP.DLL', 'rasadhlp.dll') {
        $script:Reg = @{ $ws = @{ AutodialDLL = $v } }; if (@(Get-RecoveryHijacks).Count) { throw "Windows' own AutodialDLL reported: $v" } }
    foreach ($v in 'C:\Windows\System32\rasadh1p.dll', 'C:\ProgramData\Example\dial.dll') {
        $script:Reg = @{ $ws = @{ AutodialDLL = $v } }; $r = @(Get-RecoveryHijacks | Where-Object Name -eq 'AutodialDLL')
        if ($r.Count -ne 1 -or $r[0].Safe -ne 'C:\Windows\System32\rasadhlp.dll' -or $r[0].Dll -ne $v) { throw "AutodialDLL $v not found with the safe value: $($r | Out-String)" } }
} finally { $env:windir, $env:SystemRoot = $oldEnv }
'AutodialDLL: Windows'' own rasadhlp.dll is left, any other DLL is found'
