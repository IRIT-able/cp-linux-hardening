# Check of what the CP-Extras.ps1 fixes may take away: files only, never a folder that a cut path happens to name, never anything of
# the scoring client, and a registry value is not overlooked because its name begins with PS.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasQuarantine.ps1   (no admin rights; a folder under TEMP)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
if (-not $onWindows) { return 'skipped: needs Windows paths' }
$hr = "$Tmp\Shares\HR"; $null = New-Item $hr, "$hr Data" -ItemType Directory -Force
foreach ($f in "$hr\plan.txt", "$hr Data\hook.dll", "$hr Data\b.dll", "$hr Data\start.hta", "$hr Data\run.exe") { Set-Content -LiteralPath $f 'x' }

# AppInit_DLLs: two DLLs in a folder whose name begins like another folder's
$ai = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
Add-Reg $ai @{ AppInit_DLLs = "$hr Data\hook.dll $hr Data\b.dll"; LoadAppInit_DLLs = 1 }; Repair-Extra AppInit
Check (-not (Test-Did 'whole folder')) 'no folder is quarantined'
Check ((Test-Did "^file $([regex]::Escape("$hr Data\hook.dll"))$") -and (Test-Did "^file $([regex]::Escape("$hr Data\b.dll"))$")) 'both DLLs are'
Check ((Get-Reg $ai 'AppInit_DLLs') -eq '') 'the value is cleared'

# Run entries of the sign-in screen
$def = 'Registry::HKEY_USERS\.DEFAULT'; $run = "$def\Software\Microsoft\Windows\CurrentVersion\Run"
function Invoke-ExtraDefaultHive([scriptblock]$Do) { }
Add-Reg $run @{ PSUpdate = "$hr Data\start.hta"; Other = "$hr Data\note.xyz /q"; Agent = '"C:\CyberPatriot\Report.exe"' }
$f = Find-Extra DefaultProfile
Check ($f -match '\\PSUpdate = ') 'a value called PSUpdate is found'
Check (-not ($f -match 'CyberPatriot')) 'the scoring client''s entry is not'
Repair-Extra DefaultProfile
Check (-not (Test-Did 'whole folder')) 'no folder is quarantined for a Run entry'
Check (Test-Did "^file $([regex]::Escape("$hr Data\start.hta"))$") 'the .hta file is'
Check ($null -eq (Get-Reg $run 'PSUpdate') -and $null -eq (Get-Reg $run 'Other') -and (Get-Reg $run 'Agent')) 'the planted entries are gone, the scoring client''s stays'

# the same names under AppCertDlls and netsh
$ac = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'; Add-Reg $ac @{ PSHelper = "$hr Data\hook.dll" }; Add-Reg 'HKLM:\SOFTWARE\Microsoft\NetSh' @{ psnet = "$hr Data\b.dll" }
Check (@(Find-Extra AppCertDlls).Count -eq 1 -and @(Find-Extra NetshHelpers).Count -eq 1) 'PSHelper and psnet are found'
Repair-Extra AppCertDlls; Check ($null -eq (Get-Reg $ac 'PSHelper') -and (Test-Did '^file .*hook\.dll$')) 'PSHelper is removed'

# services: one of each kind for the scoring client and for something planted
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services'
Add-Reg "$svc\CCSClient" @{ FailureCommand = 'C:\CyberPatriot\restart.exe'; ImagePath = 'C:\Program Files\Client Files\client.exe' }
Add-Reg "$svc\Example" @{ FailureCommand = 'C:\ProgramData\Example\x.cmd'; ImagePath = 'C:\Program Files\Example App\svc.exe -k' }
Repair-Extra ServiceFailure; Repair-Extra UnquotedPaths
Check ((Get-Reg "$svc\CCSClient" 'FailureCommand') -and (Get-Reg "$svc\CCSClient" 'ImagePath') -notmatch '"') 'the scoring client''s service is left alone'
Check (-not (Get-Reg "$svc\Example" 'FailureCommand') -and (Get-Reg "$svc\Example" 'ImagePath') -eq '"C:\Program Files\Example App\svc.exe" -k') 'the other service is repaired'
$script:Did.Clear(); $script:Trust['C:\CyberPatriot\a.dll'] = 'Unsigned'; $script:Trust['C:\Windows\System32\a.dll'] = 'Microsoft'
if (Get-Command Move-ExtraFile -ErrorAction SilentlyContinue) { Move-ExtraFile 'C:\CyberPatriot\a.dll'; Move-ExtraFile 'C:\Windows\System32\a.dll' }
Check ($script:Did.Count -eq 2 -and -not (Test-Did '^file')) 'files of the scoring client and of Windows are never quarantined'

# folders the config keeps, and the folder of a required program
function Test-KeptPath($Path) { $Path -like 'C:\Business\*' }
$script:Did.Clear(); $Cfg.RequiredApps = @('Example App'); foreach ($p in 'C:\Program Files\Example App\hook.dll', 'C:\Business\run.cmd', 'C:\ProgramData\Example App\hook.dll') { $script:Trust[$p] = 'Unsigned'; Move-ExtraFile $p }
Check ((@($script:Did) -match '^! ').Count -eq 2 -and (Test-Did '^file C:\\ProgramData\\Example App\\hook\.dll$')) 'files of a required program and in a kept folder are reported, not taken'

# the program in a command line
foreach ($c in @(@('"C:\A B\x.exe" -q', 'C:\A B\x.exe'), @('C:\A B\x.hta', 'C:\A B\x.hta'), @('C:\A B\x.exe /c y.cmd', 'C:\A B\x.exe'), @('C:\A B\x.xyz', ''), @('C:\A\x', 'C:\A\x'))) {
    $g = "$(Get-ExtraCommandFile $c[0])"; Check ($g -eq $c[1]) "program in '$($c[0])': $g" }
Complete-Test 'Quarantine: single files only, nothing of the scoring client; values whose names begin with PS are seen'
