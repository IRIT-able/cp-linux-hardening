# Check of Get-RecoveryHijacks and Get-VerifierDlls (CyberPatriot-Toolkit.ps1) with stand-in registry reads: a Windows Error
# Reporting Hangs debugger, a SafeBoot AlternateShell other than cmd.exe and an IFEO GlobalFlag with the Application Verifier
# bit (0x100) are found; Windows' own values (no Hangs debugger, cmd.exe, GlobalFlag 0x200 only) are left.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RecoveryHijacks.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Get-RecoveryHijacks', 'Get-VerifierDlls', 'Test-ReadmeNamesItem') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$script:Reg = @{}
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$Name, [Parameter(ValueFromRemainingArguments)]$Rest)
    $k = $script:Reg[$Path]; if (-not $k -or -not $k.ContainsKey($Name)) { return $null }; [pscustomobject]@{ $Name = $k[$Name] } }
function Get-ChildItem { param([Parameter(Position = 0)][string]$Path, [Parameter(ValueFromRemainingArguments)]$Rest)
    $script:Reg.Keys | Where-Object { $_ -like "$Path\*" } | ForEach-Object { [pscustomobject]@{ PSPath = $_; PSChildName = Split-Path $_ -Leaf } } }
$wer = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs'; $sb = 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot'
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
# Windows' own state
$script:Reg = @{ $sb = @{ AlternateShell = 'cmd.exe' }; "$ifeo\notepad.exe" = @{ GlobalFlag = 512 } }
if (@(Get-RecoveryHijacks).Count) { throw 'Windows defaults reported as a recovery hijack' }
if (@(Get-VerifierDlls).Count) { throw 'GlobalFlag 0x200 alone reported as Application Verifier' }
# planted
$script:Reg = @{ $wer = @{ Debugger = '"C:\ProgramData\Example\hang.exe" -p %ld' }; $sb = @{ AlternateShell = 'C:\ProgramData\Example\shell.exe' }
                 "$ifeo\calc.exe" = @{ GlobalFlag = 256 }; "$ifeo\mspaint.exe" = @{ GlobalFlag = '0x100'; VerifierDlls = 'example.dll' } }
$r = @(Get-RecoveryHijacks)
if (-not ($r | Where-Object { $_.Name -eq 'Debugger' -and -not $_.Safe })) { throw 'Hangs Debugger not found' }
if (-not ($r | Where-Object { $_.Name -eq 'AlternateShell' -and $_.Safe -eq 'cmd.exe' })) { throw 'SafeBoot AlternateShell not found' }
$v = @(Get-VerifierDlls)
if (-not ($v | Where-Object { $_.Exe -eq 'calc.exe' -and $_.Flag -eq 256 })) { throw 'GlobalFlag 0x100 without VerifierDlls not found' }
if (-not ($v | Where-Object { $_.Exe -eq 'mspaint.exe' -and $_.Dlls -eq 'example.dll' -and $_.Flag -eq 256 })) { throw 'VerifierDlls with GlobalFlag 0x100 (hex) not found' }
'Recovery hijacks and Application Verifier flags found; Windows defaults left'
