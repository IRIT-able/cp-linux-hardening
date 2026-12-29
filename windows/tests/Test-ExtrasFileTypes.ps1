# Check of OpenCommand in CP-Extras.ps1 with common file types (.txt, .ps1, .vbs, .js, .reg, .lnk, .html, .htm and the program types):
# a type whose class is not Windows' own and opens the file with a program outside Windows and Program Files gets Windows' class
# back, the planted class goes (key saved first) and its program is quarantined. A class of an installed program in Program Files,
# and one whose program the README names, stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFileTypes.ps1   (no admin rights; stand-in registry, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:SystemRoot, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
function Get-ExtraUserHives { }
function Export-ExtraRegKey([string]$Key) { $script:Did.Add("export $Key"); $true }
$script:Readme = ''
function Get-ReadmeText { $script:Readme }
function Test-ExtraReadmeKeeps([string]$What, [string[]]$Name, [string]$Cmd) { $script:Readme -and @($Name | Where-Object { $_ -and $script:Readme -match [regex]::Escape($_) }).Count }
$c = 'HKLM:\SOFTWARE\Classes'
try {
    foreach ($p in 'C:\ProgramData\ExampleCo\note.exe', 'C:\Users\Public\run.vbs', 'C:\ProgramData\ExampleCo\b.exe') { $script:Trust[$p] = 'Unsigned' }
    Add-Reg "$c\.txt" @{ '(default)' = 'ExampleCo.Note' }
    Add-Reg "$c\ExampleCo.Note\shell\open\command" @{ '(default)' = '"C:\ProgramData\ExampleCo\note.exe" "%1"' }
    Add-Reg "$c\.js" @{ '(default)' = 'ExampleCo.Script' }
    Add-Reg "$c\ExampleCo.Script\shell\open\command" @{ '(default)' = 'C:\Windows\System32\wscript.exe C:\Users\Public\run.vbs "%1"' }
    Add-Reg "$c\.html" @{ '(default)' = 'ExampleBrowserHTML' }
    Add-Reg "$c\ExampleBrowserHTML\shell\open\command" @{ '(default)' = '"C:\Program Files\ExampleBrowser\browser.exe" -url "%1"' }
    Add-Reg "$c\.ps1" @{ '(default)' = 'Microsoft.PowerShellScript.1' }
    Add-Reg "$c\.bat" @{ '(default)' = 'ExampleCo.Batch' }
    Add-Reg "$c\ExampleCo.Batch\shell\open\command" @{ '(default)' = 'C:\ProgramData\ExampleCo\b.exe "%1"' }
    $f = Find-Extra OpenCommand
    Check ($f.Count -eq 3 -and ($f -match 'ExampleCo\.Note') -and ($f -match 'ExampleCo\.Script') -and ($f -match 'ExampleCo\.Batch')) "found: $($f -join ' / ')"
    Repair-Extra OpenCommand
    Check ((Get-Reg "$c\.txt" '(default)') -eq 'txtfile' -and (Get-Reg "$c\.js" '(default)') -eq 'JSFile' -and (Get-Reg "$c\.bat" '(default)') -eq 'batfile') "Windows' classes back: $(Get-Reg "$c\.txt" '(default)') $(Get-Reg "$c\.js" '(default)') $(Get-Reg "$c\.bat" '(default)')"
    Check (-not (Test-Reg "$c\ExampleCo.Note") -and -not (Test-Reg "$c\ExampleCo.Script") -and -not (Test-Reg "$c\ExampleCo.Batch")) 'the planted classes go'
    Check ((Test-Did '^export .*ExampleCo\.Note$') -and (Test-Did '^file C:\\ProgramData\\ExampleCo\\note\.exe$') -and (Test-Did '^file C:\\Users\\Public\\run\.vbs$') -and (Test-Did '^file C:\\ProgramData\\ExampleCo\\b\.exe$')) "keys saved, programs quarantined: $($script:Did -join ' | ')"
    Check (-not (Test-Did '^file .*(wscript|browser)\.exe')) 'Windows'' and Program Files programs stay'
    Check ((Get-Reg "$c\.html" '(default)') -eq 'ExampleBrowserHTML' -and (Test-Reg "$c\ExampleBrowserHTML")) 'an installed browser keeps .html'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $f = Find-Extra OpenCommand; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
    # the README names the program that owns .txt
    Reset-Test; $script:Readme = 'ExampleCo.Note is the company''s note editor and must keep opening text files.'
    Add-Reg "$c\.txt" @{ '(default)' = 'ExampleCo.Note' }
    Add-Reg "$c\ExampleCo.Note\shell\open\command" @{ '(default)' = '"C:\ProgramData\ExampleCo\note.exe" "%1"' }
    $f = Find-Extra OpenCommand; Check (-not $f) "README names it: nothing found: $($f -join ' / ')"
} finally { $env:windir, $env:SystemRoot, $env:ProgramFiles = $oldEnv; $script:Readme = '' }
Complete-Test 'File types: a planted class that runs a program outside Windows and Program Files goes, Windows'' class back, the program quarantined'
