# Check of StartupFolder in CP-Extras.ps1: the all-users Startup folder is kept in two places, User Shell Folders (with
# %ProgramData%) and Shell Folders (expanded). A moved folder is found in either and put back in both, each with its own type.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasStartupShellFolders.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $env:ProgramData = 'C:\ProgramData'
$ex = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
$want = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
try {
    Add-Reg "$ex\User Shell Folders" @{ 'Common Startup' = 'C:\Data\Example\autostart' }
    Add-Reg "$ex\Shell Folders" @{ 'Common Startup' = 'C:\Data\Example\autostart'; 'Common Desktop' = 'C:\Users\Public\Desktop' }
    $f = Find-Extra StartupFolder
    Check ($f.Count -eq 2 -and ($f -match 'Shell Folders\\Common Startup' | Where-Object { $_ -notmatch 'User Shell' })) "found both places: $($f -join ' / ')"
    Repair-Extra StartupFolder
    Check ((Get-Reg "$ex\User Shell Folders" 'Common Startup') -eq '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup') "User Shell Folders: $(Get-Reg "$ex\User Shell Folders" 'Common Startup')"
    Check ((Get-Reg "$ex\Shell Folders" 'Common Startup') -eq $want) "Shell Folders: $(Get-Reg "$ex\Shell Folders" 'Common Startup')"
    Check ((Get-Reg "$ex\Shell Folders" 'Common Desktop') -eq 'C:\Users\Public\Desktop') 'other folders stay'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $f = Find-Extra StartupFolder; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
    # Only Shell Folders moved: still found and put back
    Reset-Test; Add-Reg "$ex\User Shell Folders" @{ 'Common Startup' = '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup' }; Add-Reg "$ex\Shell Folders" @{ 'Common Startup' = 'C:\Users\Public\Example' }
    $f = Find-Extra StartupFolder; Check ($f.Count -eq 1) "only Shell Folders moved: $($f -join ' / ')"
    Repair-Extra StartupFolder; Check ((Get-Reg "$ex\Shell Folders" 'Common Startup') -eq $want) "Shell Folders alone: $(Get-Reg "$ex\Shell Folders" 'Common Startup')"
} finally { $env:ProgramData = $oldPd }
Complete-Test 'All-users Startup folder: found and put back in User Shell Folders and in Shell Folders'
