# Check of Full-Audit.ps1's persistence section for existing accounts, with stand-in registry reads and a stand-in reg.exe: logon
# script, Load/Run, shell, AutoRun and COM classes of signed-in accounts are flagged; an account that is not signed in is read
# from a temporary copy of its hive, which is unloaded and deleted again, also when it cannot be loaded.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditUserHooks.ps1   (no admin rights; writes only under TEMP)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Reg', 'ExePath', 'Failed', 'Test-OutsidePath', 'Get-OutsidePaths', 'Show-UserHooks', 'Show-UserCom', 'Use-HiveCopy') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$m = [regex]::Match((Get-Content -LiteralPath $Audit -Raw), "(?ms)^\`$runKeys = 'HKLM:.*?(?=^foreach \(\`$d in )")
if (-not $m.Success) { throw 'Run key block not found in Full-Audit.ps1' }
$block = [scriptblock]::Create($m.Value)
$tmp = Join-Path ([IO.Path]::GetTempPath()) "auh-$PID"; $null = New-Item -ItemType Directory -Force (Join-Path $tmp 'Users/carol'), (Join-Path $tmp 'Users/dave'), (Join-Path $tmp 'T')
$env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Sig($p) { if ($p -match 'OneDrive') { 'Valid|Microsoft Corporation' } else { 'NotSigned|' } }
function SidName($s) { "PC1\$($script:names[$s])" }
$script:names = @{ 'S-1-5-21-1-1' = 'ann'; 'S-1-5-21-1-2' = 'bob'; 'S-1-5-21-1-3' = 'carol'; 'S-1-5-21-1-4' = 'dave' }
$HKU = 'Registry::HKEY_USERS'; $cv = 'Software\Microsoft\Windows\CurrentVersion'; $nt = 'Software\Microsoft\Windows NT\CurrentVersion'; $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
$script:db = @{
    "$HKU\.DEFAULT" = @{}; "$HKU\.DEFAULT\Control Panel\Desktop" = @{ 'SCRNSAVE.EXE' = 'C:\ProgramData\s.scr' }
    "$HKU\S-1-5-21-1-1" = @{}; "$HKU\S-1-5-21-1-1\Environment" = @{ UserInitMprLogonScript = 'C:\ProgramData\l.bat'; TEMP = 'x' }; "$HKU\S-1-5-21-1-1\$nt\Windows" = @{ Load = 'C:\ProgramData\load.exe' }
    "$HKU\S-1-5-21-1-1\$nt\Winlogon" = @{ Shell = 'explorer.exe, C:\ProgramData\sh.exe' }; "$HKU\S-1-5-21-1-1\Software\Microsoft\Command Processor" = @{ AutoRun = 'C:\ProgramData\a.cmd' }
    "$HKU\S-1-5-21-1-1\$cv\Run" = @{ Agent = 'C:\ProgramData\agent.exe'; PSUpdate = 'C:\ProgramData\ps.exe' }
    "$HKU\S-1-5-21-1-1_Classes" = @{}; "$HKU\S-1-5-21-1-1_Classes\CLSID\{1}" = @{}; "$HKU\S-1-5-21-1-1_Classes\CLSID\{1}\InprocServer32" = @{ '(default)' = 'C:\ProgramData\c.dll' }
    "$HKU\S-1-5-21-1-1_Classes\CLSID\{2}" = @{}; "$HKU\S-1-5-21-1-1_Classes\CLSID\{2}\InprocServer32" = @{ '(default)' = 'C:\Users\ann\AppData\Local\Microsoft\OneDrive\x.dll' }
    "$HKU\S-1-5-21-1-1_Classes\CLSID\{3}" = @{}; "$HKU\S-1-5-21-1-1_Classes\CLSID\{3}\InprocServer32" = @{ '(default)' = 'C:\Windows\System32\shell32.dll' }
    "$HKU\S-1-5-21-1-2" = @{}; "$HKU\S-1-5-21-1-2\Environment" = @{ TEMP = 'x'; Path = 'y' }; "$HKU\S-1-5-21-1-2\$nt\Windows" = @{ Load = ''; Device = 'p' }; "$HKU\S-1-5-21-1-2\Control Panel\Desktop" = @{ 'SCRNSAVE.EXE' = 'C:\Windows\System32\scrnsave.scr' }
    "$list\S-1-5-21-1-1" = @{ ProfileImagePath = 'C:\none' }; "$list\S-1-5-21-1-3" = @{ ProfileImagePath = (Join-Path $tmp 'Users/carol') }; "$list\S-1-5-21-1-4" = @{ ProfileImagePath = (Join-Path $tmp 'Users/dave') } }
$carol = @{ "$cv\Run" = @{ Late = 'C:\ProgramData\late.exe'; OneDrive = '"C:\Users\carol\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background' }; 'Environment' = @{ UserInitMprLogonScript = 'C:\ProgramData\c.bat' } }
function Get-ItemProperty { param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [string]$Name)
    $k = $script:db["$Path$LiteralPath"]; if (-not $k) { if ($Name) { throw 'no such key' }; return }
    if ($Name) { if (-not $k.ContainsKey($Name)) { throw 'no such value' }; return [pscustomobject]@{ $Name = $k[$Name] } }; if ($k.Count) { [pscustomobject]$k } }
function Get-ChildItem { param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [switch]$Force)
    $p = "$Path$LiteralPath"; if ($p -notmatch '^(HK|Registry)') { return Microsoft.PowerShell.Management\Get-ChildItem $p -Force }
    $script:db.Keys | Where-Object { $_ -like "$p\*" -and $_.Substring($p.Length + 1) -notmatch '\\' } | Sort-Object | ForEach-Object { [pscustomobject]@{ Name = ($_ -replace '^Registry::'); PSPath = $_; PSChildName = ($_ -split '\\')[-1] } } }
function reg.exe { $script:calls += "$($args[0..1])"
    if ($args[0] -eq 'load') { $body = Get-Content -LiteralPath $args[2]; if ($body -ne 'good') { $global:LASTEXITCODE = 1; return 'ERROR: not a hive' }
        foreach ($k in $carol.Keys) { $script:db["$($args[1] -replace '^HKU', $HKU)\$k"] = $carol[$k] } }
    $global:LASTEXITCODE = if ($args[0] -eq 'unload') { $script:stuck } else { 0 } }
$script:stuck = 0
Set-Content -LiteralPath (Join-Path $tmp 'Users/carol/NTUSER.DAT') 'good'; Set-Content -LiteralPath (Join-Path $tmp 'Users/dave/NTUSER.DAT') 'broken'
$oldTemp = $env:TEMP; $env:TEMP = Join-Path $tmp 'T'
try {
    $script:out = @(); $script:flags = @(); $script:calls = @()
    & { $ErrorActionPreference = 'SilentlyContinue'; . $block }   # as the script runs
    $want = 'Autorun Agent = C:\ProgramData\agent.exe', 'Autorun PSUpdate = C:\ProgramData\ps.exe', 'Logon hook of the logon screen (.DEFAULT): screen saver C:\ProgramData\s.scr', 'Logon hook of PC1\ann: Environment\UserInitMprLogonScript = C:\ProgramData\l.bat',
        "Logon hook of PC1\ann: $nt\Windows\Load = C:\ProgramData\load.exe", "Logon hook of PC1\ann: $nt\Winlogon\Shell = explorer.exe, C:\ProgramData\sh.exe", 'Logon hook of PC1\ann: Software\Microsoft\Command Processor\AutoRun = C:\ProgramData\a.cmd',
        'COM hijack? PC1\ann registers COM class {1} InprocServer32 = C:\ProgramData\c.dll', 'Autorun of PC1\carol (not signed in) Run\Late = C:\ProgramData\late.exe', 'Logon hook of PC1\carol: Environment\UserInitMprLogonScript = C:\ProgramData\c.bat', 'could not check the profile of PC1\dave'
    foreach ($w in $want) { if (-not @($script:flags | Where-Object { $_.StartsWith($w) }).Count) { throw "not flagged: $w (got: $($script:flags -join ' | '))" } }
    if ($script:flags.Count -ne $want.Count) { throw "too many flags: $($script:flags -join ' | ')" }
    if (@($script:calls -match '^load').Count -ne 2 -or @($script:calls -match '^unload').Count -ne 1) { throw "reg.exe calls: $($script:calls -join ' | ')" }
    if (@(Microsoft.PowerShell.Management\Get-ChildItem $env:TEMP -Force).Count) { throw 'a temporary hive copy was left behind' }
    function Start-Sleep { }
    $script:flags = @(); $script:stuck = 1; Use-HiveCopy (Join-Path $tmp 'Users/carol/NTUSER.DAT') 'User9' { }
    if ("$($script:flags)" -notmatch '^the temporary hive copy HKU\\CP_AuditUser9\d+ could not be unloaded') { throw "a hive that stays loaded is not reported: $($script:flags -join ' | ')" }
} finally { $env:TEMP = $oldTemp; Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
'Full-Audit logon hooks: signed-in and signed-out accounts checked, stock entries left, temporary hive copies removed'
