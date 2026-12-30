# Check of the DefaultProfile fix (CP-Extras.ps1) with a stand-in registry: a COM class the logon screen's profile
# (HKEY_USERS\.DEFAULT, the SYSTEM hive) or the Default profile registers with an InprocServer32 or LocalServer32 outside Windows
# and Program Files is found; the fix saves the key, removes it and quarantines the file. A class whose server is in Windows or
# Program Files stays, and so does one whose key could not be saved.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasDefaultCom.ps1   (no admin rights; stand-in registry)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
function Invoke-ExtraDefaultHive([scriptblock]$Do) { & $Do 'Registry::HKEY_USERS\CP_DefaultProfile' }
function Move-ExtraFile([string]$File) { $script:Did.Add("file $File") }
function Get-ExtraDefaultOfficeStartup { }
$script:SaveOk = $true; function Export-ExtraRegKey([string]$Key) { $script:Did.Add("export $Key"); $script:SaveOk }
$dc = 'Registry::HKEY_USERS\.DEFAULT\Software\Classes\CLSID'; $pc = 'Registry::HKEY_USERS\CP_DefaultProfile\Software\Classes\CLSID'
$bad = '{11111111-2222-3333-4444-555555555555}'; $exe = '{22222222-3333-4444-5555-666666666666}'; $ok = '{33333333-4444-5555-6666-777777777777}'
Add-Reg "$dc\$bad\InprocServer32" @{ '(default)' = 'C:\ProgramData\ExampleCo\helper.dll'; ThreadingModel = 'Both' }
Add-Reg "$dc\$ok\InprocServer32" @{ '(default)' = 'C:\Program Files\ExampleCo\shell.dll' }
Add-Reg "$pc\$exe\LocalServer32" @{ '(default)' = '"C:\Users\Public\ExampleCo\server.exe" -Embedding' }
$found = Find-Extra DefaultProfile
Check ($found -match "Logon screen .*CLSID\\$([regex]::Escape($bad))\\?.*InprocServer32 = C:\\ProgramData\\ExampleCo\\helper\.dll") "the logon screen's COM class is found: $($found -join ' | ')"
Check ($found -match "Default profile: .*CLSID\\$([regex]::Escape($exe)).*LocalServer32") "the Default profile's COM class is found: $($found -join ' | ')"
Check (-not ($found -match [regex]::Escape($ok))) 'a class in Program Files is not found'
$script:SaveOk = $false; Repair-Extra DefaultProfile
Check ((Test-Reg "$dc\$bad") -and -not (Test-Did '^file ')) 'without a saved copy the class stays'
$script:SaveOk = $true; Repair-Extra DefaultProfile
Check (-not (Test-Reg "$dc\$bad") -and -not (Test-Reg "$pc\$exe") -and (Test-Reg "$dc\$ok")) 'the classes outside Windows and Program Files are removed, the other stays'
Check ((Test-Did '^file C:\\ProgramData\\ExampleCo\\helper\.dll$') -and (Test-Did '^file C:\\Users\\Public\\ExampleCo\\server\.exe$')) "their files are quarantined: $($script:Did -join ' | ')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Logon screen and Default profile: COM classes with a server outside Windows and Program Files are removed, the file quarantined'
