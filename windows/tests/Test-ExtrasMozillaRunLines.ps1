# Check of MozillaPrefs in CP-Extras.ps1 with an AutoConfig file (mozilla.cfg) that starts a program: the lines that make and run
# the process are found and deleted (a copy of the file is kept), the first line and the other lines stay, a weak pref is still
# set right, and a run line inside a statement over several lines is only reported. Runs off Windows too (files under TEMP).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasMozillaRunLines.ps1   (no admin rights)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$null = New-Item $Tmp -ItemType Directory -Force
$cfg = Join-Path $Tmp 'mozilla.cfg'; $js = Join-Path $Tmp 'autoconfig.js'
function Get-ExtraMozillaPrefFiles { Microsoft.PowerShell.Management\Get-Item -LiteralPath $cfg, $js }
function Get-Process { }
function Start-Sleep { }
$lines = @(
    '// first line: skipped by AutoConfig, var proc = 1;',
    'lockPref("security.tls.version.min", 1);',
    'var proc = Components.classes["@mozilla.org/process/util;1"].createInstance(Components.interfaces.nsIProcess);',
    'var file = Components.classes["@mozilla.org/file/local;1"].createInstance(Components.interfaces.nsIFile);',
    'file.initWithPath("C:\\Data\\Example\\tool.exe");',
    'proc.init(file);',
    'proc.run(false, [], 0);',
    '// proc.runw(false, [], 0); is only a comment',
    'lockPref("browser.startup.homepage", "https://www.example.com/");')
[IO.File]::WriteAllText($cfg, ($lines -join "`r`n") + "`r`n")
[IO.File]::WriteAllText($js, "pref(`"general.config.filename`", `"mozilla.cfg`");`n")
$f = Find-Extra MozillaPrefs
Check ($f.Count -eq 4 -and @($f -match 'starts a program').Count -eq 3) "found: $($f -join ' / ')"
Check (-not ($f -match 'line 1:') -and -not ($f -match 'line 8:')) 'the first line and a comment are not run lines'
Repair-Extra MozillaPrefs
$after = [IO.File]::ReadAllLines($cfg)
$want = @($lines[0], 'lockPref("security.tls.version.min", 3);', $lines[3], $lines[4], $lines[7], $lines[8])
Check (($after -join '|') -eq ($want -join '|')) "file afterwards: $($after -join ' | ')"
Check ([IO.File]::ReadAllText($cfg) -match "`r`n") 'line endings kept'
Check ((Microsoft.PowerShell.Management\Test-Path -LiteralPath "$cfg.cp-backup") -and [IO.File]::ReadAllLines("$cfg.cp-backup").Count -eq 9) 'a copy of the file is kept'
Check (@($script:Did -match '^\+ .*removed line \d, it starts a program').Count -eq 3) "each removed line is reported: $($script:Did -join ' | ')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
$f = Find-Extra MozillaPrefs; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
# A run line inside a statement over several lines: reported, the file not changed
$multi = @('// first', 'try {', '  Components.classes["@mozilla.org/process/util;1"].createInstance(Components.interfaces.nsIProcess).run(false, [', '  ], 0);', '} catch (e) {}')
[IO.File]::WriteAllText($cfg, ($multi -join "`n")); Microsoft.PowerShell.Management\Remove-Item -LiteralPath "$cfg.cp-backup"
Repair-Extra MozillaPrefs
Check ([IO.File]::ReadAllText($cfg) -ceq ($multi -join "`n")) 'a statement over several lines: the file stays'
Check (Test-Did '^! .*take it out by hand') 'and a warning says to take it out by hand'
Complete-Test 'MozillaPrefs: AutoConfig lines that start a program are deleted (first line kept, copy saved); a statement over several lines is reported'
