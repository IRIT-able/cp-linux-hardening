# Check of the DefaultProfile fix (CP-Extras.ps1) with a stand-in registry and a Default profile folder under TEMP: files in the
# Default profile's Excel XLSTART and Word STARTUP folders are found and quarantined, desktop.ini and files the config keeps
# (KeepPaths) stay; the Default hive's command prompt AutoRun is found and removed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasDefaultOffice.ps1   (no admin rights; a folder under TEMP)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
function Invoke-ExtraDefaultHive([scriptblock]$Do) { & $Do 'Registry::HKEY_USERS\CP_DefaultProfile' }
function Move-ExtraFile([string]$File) { $script:Did.Add("file $File") }
function Test-KeptPath($Path) { foreach ($k in @($Cfg.KeepPaths)) { if ($k -and "$Path".StartsWith("$k", 'OrdinalIgnoreCase')) { return $true } }; $false }
$ExtraDefaultProfileDir = Join-Path $Tmp 'Default'
$xl = Join-Path $ExtraDefaultProfileDir 'AppData\Roaming\Microsoft\Excel\XLSTART'; $wd = Join-Path $ExtraDefaultProfileDir 'AppData\Roaming\Microsoft\Word\STARTUP'
$null = New-Item $xl, $wd -ItemType Directory -Force
foreach ($f in (Join-Path $xl 'book.xlsm'), (Join-Path $xl 'desktop.ini'), (Join-Path $wd 'normal.dotm')) { Set-Content -LiteralPath $f 'x' }
$cp = 'Registry::HKEY_USERS\CP_DefaultProfile\Software\Microsoft\Command Processor'
Add-Reg $cp @{ AutoRun = 'C:\ProgramData\Example\x.cmd' }

$found = Find-Extra DefaultProfile
Check (($found -match 'Office start-up file: .*book\.xlsm') -and ($found -match 'Office start-up file: .*normal\.dotm')) 'the Excel and Word start-up files are found'
Check (-not ($found -match 'desktop\.ini')) 'desktop.ini is not found'
Check ($found -match 'Command Processor\\AutoRun = C:\\ProgramData\\Example\\x\.cmd') 'the Default profile Command Processor AutoRun is found'
Repair-Extra DefaultProfile
Check ((Test-Did "^file .*book\.xlsm$") -and (Test-Did "^file .*normal\.dotm$")) 'the start-up files are quarantined'
Check (-not (Test-Did 'desktop\.ini')) 'desktop.ini is left'
Check ($null -eq (Get-Reg $cp 'AutoRun')) 'the Default profile Command Processor AutoRun is removed'

# a folder the config keeps
$Cfg.KeepPaths = @($wd); Repair-Extra DefaultProfile
Check ((Test-Did "^file .*book\.xlsm$") -and -not (Test-Did "^file .*normal\.dotm$")) 'a file under KeepPaths was quarantined'
Check (Test-Did '^! Kept, the config keeps this folder.*normal\.dotm') 'the kept file is not named'
Complete-Test 'Default profile: Office start-up files quarantined, kept ones and desktop.ini left, Command Processor AutoRun removed'
