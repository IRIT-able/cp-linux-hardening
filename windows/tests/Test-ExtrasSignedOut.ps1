# Check that CP-Extras.ps1 looks at accounts that are signed out: their NTUSER.DAT and UsrClass.dat are read from copies, loaded only for
# the fix that needs them and unloaded again; an account that could not be read is named. reg.exe is replaced by a stand-in.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasSignedOut.ps1   (no admin rights; a folder under TEMP)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
if (-not $onWindows) { return 'skipped: needs Windows paths' }
$oldTemp = $env:TEMP; $x = 'C:\ProgramData\Example'; $sid = 'S-1-5-21-1-2-3-100'; $global:Stuck = $false
# a "hive file" holds a number: the values are in $Hive under that number, so a copy and the file itself are told apart by path
$Hive = @{ '1' = @{ 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon' = @{ Shell = "$x\x.exe" }; 'Environment' = @{ COR_PROFILER = '{1}' } }; '2' = @{ 'exefile\shell\open\command' = @{ '(default)' = "$x\x.exe" } }; '3' = @{ 'Software' = @{} } }
$script:Calls = [Collections.Generic.List[string]]::new(); $script:Open = @{}
function reg.exe { $global:LASTEXITCODE = 0; $k = $args[1] -replace '^HKU', 'HKEY_USERS'
    if ($args[0] -eq 'load') { $f = $args[2]; if (Test-Reg $k) { $global:LASTEXITCODE = 1; return 'in use' }; $script:Calls.Add("load $($args[1] -replace '^HKU\\') $(if ($f.StartsWith("$Tmp\Users")) { 'file' } else { 'copy' })")
        $n = [IO.File]::ReadAllText($f).Trim(); $script:Open[$k] = $n, $f; Add-Reg $k; foreach ($s in $Hive[$n].Keys) { Add-Reg "$k\$s" $Hive[$n][$s].Clone() } }
    else { if (-not $script:Open.ContainsKey($k) -or ($global:Stuck -and $k -match 'CP_User')) { $global:LASTEXITCODE = 1; return 'ERROR' }; $n, $f = $script:Open[$k]; $script:Calls.Add("unload $($args[1] -replace '^HKU\\')")
        foreach ($s in @($Hive[$n].Keys)) { $v = $script:Reg["$k\$s"]; if ($f.StartsWith("$Tmp\Users")) { if ($null -eq $v) { $Hive[$n].Remove($s) } else { $Hive[$n][$s] = $v.Clone() } } }
        $script:Open.Remove($k); Remove-Item $("Registry::$k") } }
function Start-Sleep { }
try {
    $env:TEMP = Join-Path $Tmp 'temp'; $null = New-Item $env:TEMP -ItemType Directory -Force
    foreach ($u in @(@('kim', 1), @('lee', 3), @('sam', 0))) { $p = "$Tmp\Users\$($u[0])"; $null = New-Item "$p\AppData\Local\Microsoft\Windows" -ItemType Directory -Force; if ($u[1]) { Set-Content -LiteralPath "$p\NTUSER.DAT" $u[1] } }
    Set-Content -LiteralPath "$Tmp\Users\kim\AppData\Local\Microsoft\Windows\UsrClass.dat" 2
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($u in @(@("${sid}1", 'me'), @("${sid}2", 'kim'), @("${sid}3", 'lee'), @("${sid}4", 'sam'), @('S-1-5-18', 'system'), @("${sid}5", 'gone'))) { Add-Reg "$list\$($u[0])" @{ ProfileImagePath = "$Tmp\Users\$($u[1])" } }   # ...1 is the account in the stand-in registry that is signed in
    Add-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' @{ Userinit = 'C:\Windows\system32\userinit.exe,'; Shell = 'explorer.exe' }
    $all = $Extras; $Extras = [ordered]@{}; foreach ($n in 'Winlogon', 'ProfilerEnv', 'OpenCommand', 'Proxy') { $Extras[$n] = $all[$n] }
    function netsh { }

    $f = @(Get-ExtraFindings)
    Check ("$($f | Where-Object Name -eq 'Winlogon' | ForEach-Object Found)" -match "${sid}2 \(signed out: kim\) = ") 'the Shell of a signed-out account is found, with its name'
    Check ("$($f | Where-Object Name -eq 'OpenCommand' | ForEach-Object Found)" -match 'signed out: kim') 'its open commands are read from UsrClass.dat'
    Check ("$($f | Where-Object Error | ForEach-Object Error)" -match '^not checked: sam -') 'an account that cannot be read is named, and only that one'
    Check (-not ($script:Calls -match 'file$')) 'the audit loads copies only'
    Check (-not $script:Open.Count -and -not (Get-ChildItem $env:TEMP)) 'nothing stays loaded and no copy is left'
    Check ($Hive['1'].Count -eq 2 -and $Hive['1'].Environment.COR_PROFILER) 'the audit changes nothing'

    $script:Calls.Clear(); $Cfg.Fix = @('Winlogon', 'OpenCommand'); Invoke-Extras
    Check (-not $Hive['1']['Software\Microsoft\Windows NT\CurrentVersion\Winlogon'].Shell) 'the fix changes the account''s own file'
    Check ($Hive['2'].Count -eq 0) 'and its UsrClass.dat'
    Check ($Hive['1'].Environment.COR_PROFILER -and (Test-Did "^! .*ProfilerEnv.*signed out: kim")) 'what is not in Fix is only reported'
    Check (@($script:Calls -match 'file$').Count -eq 4 -and -not ($script:Calls -match "${sid}3.*file$")) "only the account in question is loaded, once for each fix: $($script:Calls -join ', ')"
    Check (-not $script:Open.Count) 'everything is unloaded again'
    $script:Did.Clear(); $Cfg.Fix = @('ProfilerEnv'); $global:Stuck = $true; Invoke-Extras; $global:Stuck = $false
    Check (Test-Did '^! The settings of kim are still in use') 'an account that stays loaded is reported'
    $script:Did.Clear(); $script:Calls.Clear(); $Cfg.Fix = @('Winlogon', 'OpenCommand', 'ProfilerEnv'); Invoke-Extras
    Check (-not (Test-Did '^\+') -and -not ($script:Calls -match 'load .*file$')) 'a second run changes nothing and frees what was left loaded'
} finally { $env:TEMP = $oldTemp; Remove-Variable Stuck -Scope Global }
Complete-Test 'Signed-out accounts: checked from copies, loaded only for a fix, unloaded again'
