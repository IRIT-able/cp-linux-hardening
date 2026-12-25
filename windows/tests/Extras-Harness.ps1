# Shared by the Test-Extras*.ps1 checks (dot-source it): loads every function, table and Detect / Fix block of CP-Extras.ps1 and
# the toolkit helpers they use, with a registry, users and files that exist only in memory. On its own it does nothing.
#   $script:Reg   registry: Add-Reg 'HKLM:\...' @{ name = value }; Get-Reg reads one value back
#   $script:Did   what the fixes did ("+ ..." for Ok, "! ..." for Warn, "file ..." for a file sent to quarantine, "run ..." for tools)
# Files under $Tmp are real; nothing else on this PC is read or changed.
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cpx-$PID"
$onWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
$script:Reg = @{}; $script:Did = [Collections.Generic.List[string]]::new(); $script:Trust = @{}; $script:SigCache = @{}
$Cfg = @{ Admins = @('alice'); Users = @('bob'); Fix = @(); Groups = @{}; CriticalServices = @(); RequiredApps = @(); RemoveRootCerts = @(); ForensicsDone = $true }
$Hku = 'Registry::HKEY_USERS\S-1-5-21-1-2-3-1001'

function ConvertTo-RegName([string]$p) { ($p -replace '^Microsoft\.PowerShell\.Core\\', '' -replace '^Registry::', '' -replace '^HKEY_LOCAL_MACHINE\\', 'HKLM:\').TrimEnd('\') }
function Test-RegName([string]$p) { $p -match '^(Microsoft\.PowerShell\.Core\\)?(Registry::|HKLM:|HKCU:|HKEY_)' }
function Add-Reg([string]$Key, [hashtable]$Values = @{}) {
    $k = ConvertTo-RegName $Key; if (-not $script:Reg.ContainsKey($k)) { $script:Reg[$k] = @{} }
    foreach ($n in $Values.Keys) { $script:Reg[$k][$n] = $Values[$n] }
    while ($k -match '^(.+)\\[^\\]+$') { $k = $Matches[1]; if (-not $script:Reg.ContainsKey($k)) { $script:Reg[$k] = @{} } } }
function Get-Reg([string]$Key, [string]$Name) { $h = $script:Reg[(ConvertTo-RegName $Key)]; if ($h) { $h[$Name] } }
function Test-Reg([string]$Key) { $script:Reg.ContainsKey((ConvertTo-RegName $Key)) }
function Reset-Test { $script:Reg = @{}; $script:Did.Clear(); $script:Trust = @{}; $script:SigCache = @{}; Add-Reg $Hku }

function Ok($m) { $script:Did.Add("+ $m") }
function Warn($m) { $script:Did.Add("! $m") }
function Info($m) { }
function CanDestroy($w) { $true }
function Move-ToQuarantine($p) { $script:Did.Add("file $p$(if ([IO.Directory]::Exists("$p")) { ' (a whole folder)' })") }
function Get-FileTrust($File) { if ($script:Trust.ContainsKey("$File")) { $script:Trust["$File"] } else { 'Unsigned' } }
function gpupdate { $script:Did.Add("run gpupdate $($args -join ' ')") }
function Unblock-File { param([Parameter(ValueFromPipeline)]$InputObject, $LiteralPath, $Path) process { $script:Did.Add("run Unblock-File $LiteralPath$Path$($InputObject.Name)") } }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, [Parameter(Position = 1)]$Name)
    $p = "$(if ($LiteralPath) { $LiteralPath } else { $Path })"; if (-not (Test-RegName $p)) { return }
    $h = $script:Reg[(ConvertTo-RegName $p)]; if ($null -eq $h -or ($Name -and -not $h.ContainsKey($Name))) { return }
    $o = [ordered]@{}; foreach ($n in $h.Keys) { $o[$n] = if ($h[$n] -is [string]) { [Environment]::ExpandEnvironmentVariables($h[$n]) } else { $h[$n] } }
    $o.PSPath = $p; $o.PSParentPath = 'x'; $o.PSChildName = ($p -split '\\')[-1]; $o.PSDrive = 'x'; $o.PSProvider = 'Registry'; [pscustomobject]$o }
function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, [switch]$Recurse, $Filter, [switch]$Force, [switch]$File, [switch]$Directory)
    foreach ($p in @(if ($LiteralPath) { $LiteralPath } else { $Path })) {
        if (Test-RegName $p) { $b = "$(ConvertTo-RegName $p)\"
            foreach ($k in @($script:Reg.Keys | Sort-Object)) { if ($k.StartsWith($b, 'OrdinalIgnoreCase') -and $k.Substring($b.Length) -notmatch '\\') {
                [pscustomobject]@{ PSPath = $(if ($k -like 'HKLM:*') { $k } else { "Registry::$k" }); PSChildName = $k.Substring($b.Length); Name = ($k -replace '^HKLM:', 'HKEY_LOCAL_MACHINE') } } } }
        elseif ("$p".StartsWith($Tmp, 'OrdinalIgnoreCase')) { $a = @{} + $PSBoundParameters; foreach ($q in 'Path', 'LiteralPath') { [void]$a.Remove($q) }; Microsoft.PowerShell.Management\Get-ChildItem $p @a } } }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath)
    $p = "$(if ($LiteralPath) { $LiteralPath } else { $Path })"
    if (Test-RegName $p) { Test-Reg $p } elseif ($p.StartsWith($Tmp, 'OrdinalIgnoreCase')) { Microsoft.PowerShell.Management\Test-Path -LiteralPath $p } else { $script:Trust.ContainsKey($p) } }
function Set-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, [Parameter(Position = 1)]$Name, [Parameter(Position = 2)]$Value, $Type)
    $h = $script:Reg[(ConvertTo-RegName $(if ($LiteralPath) { $LiteralPath } else { $Path }))]; if ($null -eq $h) { Write-Error "no key $Path$LiteralPath"; return }; $h["$Name"] = $Value }
function Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $Name, [switch]$Force)
    $h = $script:Reg[(ConvertTo-RegName $(if ($LiteralPath) { $LiteralPath } else { $Path }))]; foreach ($n in @($Name)) { if ($null -ne $h) { $h.Remove("$n") } } }
function Remove-Item { [CmdletBinding()] param([Parameter(Position = 0, ValueFromPipelineByPropertyName)][Alias('PSPath')]$Path, $LiteralPath, [switch]$Recurse, [switch]$Force)
    process { $p = "$(if ($LiteralPath) { $LiteralPath } else { $Path })"
        if (Test-RegName $p) { $b = ConvertTo-RegName $p; foreach ($k in @($script:Reg.Keys)) { if ($k -eq $b -or $k.StartsWith("$b\", 'OrdinalIgnoreCase')) { $script:Reg.Remove($k) } } }
        elseif ($p.StartsWith($Tmp, 'OrdinalIgnoreCase')) { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $p -Recurse -Force } } }

foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Read-PolFile', 'Get-LaunchPaths', 'Test-Required') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$LaunchTrusted', '$ScriptExtRx')) { . ([scriptblock]::Create($s.Extent.Text)) } }
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($ExtrasFile, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -or ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -ne '$PolFiles')) { . ([scriptblock]::Create($s.Extent.Text)) } }

$script:FailedChecks = 0
function Check($Good, [string]$What) { if (-not $Good) { $script:FailedChecks++; Write-Host "FAILED: $What"; foreach ($d in $script:Did) { Write-Host "    $d" } } }
function Find-Extra([string]$Name) { @(& $Extras[$Name].Detect | ForEach-Object { "$_" }) }
function Repair-Extra([string]$Name) { $script:Did.Clear(); try { & $Extras[$Name].Fix } catch { $script:Did.Add("CRASH $($_.Exception.Message)") } }
function Test-Did([string]$Rx) { [bool](@($script:Did) -match $Rx) }
function Complete-Test([string]$Text) { if ([IO.Directory]::Exists($Tmp)) { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $Tmp -Recurse -Force }; if ($script:FailedChecks) { throw "$script:FailedChecks check(s) failed" }; $Text }
Reset-Test
