# Check of Get-ExtraNetProviders, Get-ExtraGpScripts and Get-ExtraAccessibilityATs (CP-Extras.ps1) with stand-in registry reads
# and a scratch Windows folder: an extra network provider, a local Group Policy startup script and an accessibility tool outside
# System32 are found; Windows' own providers, no script lists and Windows' own tools are left.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-LogonHooks.ps1   (no admin rights, changes nothing)
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
foreach ($n in 'Get-ExtraNetProviders', 'Get-ExtraNetOrderNames', 'Get-ExtraGpScripts', 'Get-ExtraAccessibilityATs', 'Get-ExtraUserHives') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($v in 'ExtraStockNetProviders', 'ExtraNetOrderKey', 'ExtraStockATs', 'ExtraScoring') {
    $a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$v" }, $true) | Select-Object -First 1
    if (-not $a) { throw "`$$v not found" }; . ([scriptblock]::Create($a.Extent.Text))
}
$script:Reg = @{}
function Get-FileTrust($File) { if ($File -like "$env:windir\*") { 'Microsoft' } else { 'Unsigned' } }
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [string]$Name, [Parameter(ValueFromRemainingArguments)]$Rest)
    if ($LiteralPath) { $Path = $LiteralPath }; $k = $script:Reg[$Path]; if (-not $k) { return $null }
    if ($Name) { if (-not $k.ContainsKey($Name)) { return $null }; return [pscustomobject]@{ $Name = $k[$Name] } }; [pscustomobject]$k }
function Get-ChildItem { param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [Parameter(ValueFromRemainingArguments)]$Rest)
    if ($LiteralPath) { $Path = $LiteralPath }
    $script:Reg.Keys | Where-Object { $_ -like "$Path\*" -and $_ -notlike "$Path\*\*" } | ForEach-Object { [pscustomobject]@{ PSPath = $_; PSChildName = Split-Path $_ -Leaf } } }
$order = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
$ats = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs'
$win = Join-Path ([IO.Path]::GetTempPath()) "lh-$PID"; $ini = Join-Path $win 'System32\GroupPolicy\Machine\Scripts\scripts.ini'
$null = New-Item -ItemType Directory -Force (Split-Path $ini)
$oldWin = $env:windir; $oldRoot = $env:SystemRoot; $env:windir = $win; $env:SystemRoot = $win
try {
    # Windows' own state
    $script:Reg = @{ $order = @{ ProviderOrder = 'RDPNP,LanmanWorkstation,webclient' }
                     "$ats\osk" = @{ StartExe = '%SystemRoot%\System32\osk.exe' }; "$ats\Narrator" = @{ ATExe = 'Narrator.exe' }
                     "$ats\SpeechReco" = @{ StartExe = '%SystemRoot%\speech\common\sapisvr.exe' } }
    if (@(Get-ExtraNetProviders).Count) { throw 'Windows network providers reported' }
    if (@(Get-ExtraGpScripts).Count) { throw 'no script list, yet a script reported' }
    if (@(Get-ExtraAccessibilityATs).Count) { throw 'Windows accessibility tools reported' }
    # planted
    $script:Reg = @{ $order = @{ ProviderOrder = 'RDPNP,ExampleNP,LanmanWorkstation,webclient' }
                     'HKLM:\SYSTEM\CurrentControlSet\Services\ExampleNP\NetworkProvider' = @{ ProviderPath = 'C:\ProgramData\Example\np.dll' }
                     "$ats\osk" = @{ StartExe = '%SystemRoot%\System32\osk.exe' }; "$ats\examplehelper" = @{ StartExe = 'C:\ProgramData\Example\helper.exe' }
                     "$ats\magnifierpane" = @{ StartExe = 'C:\Users\Public\mag.exe' } }
    Set-Content -LiteralPath $ini -Value "`r`n[Startup]`r`n0CmdLine=C:\ProgramData\Example\boot.cmd`r`n0Parameters=/q`r`n[Shutdown]`r`n" -Encoding Unicode
    $n = @(Get-ExtraNetProviders)
    if ($n.Count -ne 1 -or $n[0].Name -ne 'ExampleNP' -or $n[0].Dll -ne 'C:\ProgramData\Example\np.dll') { throw "extra network provider not found: $($n | Out-String)" }
    $s = @(Get-ExtraGpScripts)
    if ($s.Count -ne 1 -or $s[0].Kind -ne 'Startup' -or $s[0].Command -ne 'C:\ProgramData\Example\boot.cmd /q') { throw "startup script not found: $($s | Out-String)" }
    $a = @(Get-ExtraAccessibilityATs | ForEach-Object Name | Sort-Object)
    if (($a -join ',') -ne 'examplehelper,magnifierpane') { throw "accessibility tools: $($a -join ',')" }
} finally { $env:windir = $oldWin; $env:SystemRoot = $oldRoot; Remove-Item -LiteralPath $win -Recurse -Force -ErrorAction SilentlyContinue }
'Extra network providers, Group Policy scripts and accessibility tools found; Windows defaults left'
