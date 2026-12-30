# Check of Remove-OrphanRunValues in CyberPatriot-Toolkit.ps1 (run after the software removal): a Run or RunOnce value of the
# machine (64- and 32-bit), of the current account or of a signed-in account whose program under Program Files is gone together
# with its folder is removed; a program that is there, a folder that is still there, a program straight in Program Files and one
# outside Program Files stay, and so does an entry the README names or whose program lies under a kept folder.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-OrphanRunValues.ps1   (no admin rights; stand-in registry, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
$f = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Remove-OrphanRunValues' }, $true)
if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
function Say($m, $c) { }
$run = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
Add-Reg "HKLM:\$run" @{ RemoteAgent = '"C:\Program Files\ExampleCo Remote\agent.exe" -tray'; Kept = '"C:\Program Files\ExampleCo\app.exe"'; Folder = 'C:\Program Files\ExampleCo Tools\gone.exe /min' }
Add-Reg "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce" @{ Helper = 'C:\Program Files (x86)\ExampleCo Helper\helper.exe' }
Add-Reg "HKCU:\$run" @{ Viewer = '"C:\Program Files\ExampleCo Viewer\bin\viewer.exe"'; Loose = 'C:\Program Files\loose.exe'; Data = 'C:\Data\Example\tool.exe' }
Add-Reg "$Hku\Software\Microsoft\Windows\CurrentVersion\Run" @{ Sync = '"C:\Program Files\ExampleCo Sync\sync.exe" /background' }
Add-Reg "HKLM:\$run" @{ ExampleAgent = '"C:\Program Files\ExampleCo Agent\agent.exe" /tray'; KeptTool = 'C:\Program Files\ExampleCo Kept\kept.exe' }
function Test-ReadmeNamesItem([string]$What, [string[]]$Name, [string]$Cmd) { @($Name) -contains 'ExampleAgent' }
function Test-KeptFile($Path) { "$Path" -like 'C:\Program Files\ExampleCo Kept\*' }
$script:Trust['C:\Program Files\ExampleCo\app.exe'] = 'Valid'; $script:Trust['C:\Program Files\ExampleCo Tools'] = 'dir'
if (Get-Command Remove-OrphanRunValues -ErrorAction SilentlyContinue) { try { Remove-OrphanRunValues } catch { $script:Did.Add("CRASH $($_.Exception.Message)") } }
Check ($null -eq (Get-Reg "HKLM:\$run" 'RemoteAgent')) 'machine Run value of a removed program'
Check ($null -eq (Get-Reg 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce' 'Helper')) '32-bit RunOnce value of a removed program'
Check ($null -eq (Get-Reg "HKCU:\$run" 'Viewer')) 'current account Run value of a removed program'
Check ($null -eq (Get-Reg "$Hku\Software\Microsoft\Windows\CurrentVersion\Run" 'Sync')) 'signed-in account Run value of a removed program'
Check ((Get-Reg "HKLM:\$run" 'Kept') -and (Get-Reg "HKLM:\$run" 'Folder')) 'a program that is there, or whose folder is there, stays'
Check ((Get-Reg "HKCU:\$run" 'Loose') -and (Get-Reg "HKCU:\$run" 'Data')) 'a program straight in Program Files or outside it stays'
Check ((Get-Reg "HKLM:\$run" 'ExampleAgent') -and (Get-Reg "HKLM:\$run" 'KeptTool')) "a start-up entry the README names, or one under a kept folder, stays though its program is missing: $($script:Did -join ' | ')"
Check (@($script:Did | Where-Object { $_ -like '+ Start-up entry *' }).Count -eq 4) "each removal named: $($script:Did -join ' | ')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Run values of programs removed with their Program Files folder are taken out; anything still there stays'
