# Check of the DomainScripts and GppRunItems findings of CP-Extras.ps1 on a domain controller: every domain policy's scripts.ini
# entry is listed, one the README names stays and the others are taken out of the file (the rest numbered again, the file's
# encoding kept), their scripts quarantined and the policy's version raised (user part for a user script); a Group Policy
# preference Run item for a program outside Windows and Program Files is taken out of Registry.xml, other items stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasDomainScripts.ps1   (no admin rights; writes only under TEMP)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$g = '{11111111-2222-3333-4444-555555555555}'
function J { $p = $args[0]; foreach ($a in $args[1..($args.Count - 1)]) { $p = Join-Path $p $a }; $p }
try {
    $gpo = J $Tmp 'Policies' $g; $ini = J $gpo 'User' 'Scripts' 'scripts.ini'; $xmlFile = J $gpo 'Machine' 'Preferences' 'Registry' 'Registry.xml'
    foreach ($f in $ini, $xmlFile) { [void][IO.Directory]::CreateDirectory((Split-Path $f)) }
    [IO.File]::WriteAllText($ini, "[Logon]`r`n0CmdLine=map.cmd`r`n0Parameters=`r`n1CmdLine=\\203.0.113.9\x\beacon.cmd`r`n1Parameters=-q`r`n2CmdLine=hours.cmd`r`n2Parameters=`r`n", [Text.Encoding]::Unicode)
    [IO.File]::WriteAllText($xmlFile, '<?xml version="1.0" encoding="utf-8"?><RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">' +
        '<Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Updater"><Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows\CurrentVersion\Run" name="Updater" type="REG_SZ" value="C:\ProgramData\ExampleCo\upd.exe -silent"/></Registry>' +
        '<Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Vendor"><Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows\CurrentVersion\Run" name="Vendor" type="REG_SZ" value="&quot;C:\Program Files\ExampleApp\tray.exe&quot;"/></Registry>' +
        '<Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Banner"><Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\ExampleCo" name="Banner" type="REG_SZ" value="C:\ProgramData\ExampleCo\b.exe"/></Registry></RegistrySettings>', (New-Object Text.UTF8Encoding $true))
    function Get-ExtraGpoFolders { Get-Item -LiteralPath $gpo }
    function Get-ReadmeText { 'Every user runs the logon script map.cmd.' }
    function Copy-ExtraFile([string]$File) { $script:Did.Add("copy $File"); 'copy' }
    function Move-ExtraFile([string]$File) { $script:Did.Add("file $File") }
    function Step-GpoVersion($Guid, [switch]$User) { $script:Did.Add("version $Guid$(if ($User) { ' user' })"); 2 }
    $f = @(Find-Extra 'DomainScripts')
    Check ($f.Count -eq 3 -and @($f -match 'map\.cmd.*kept').Count -eq 1) "three script entries, map.cmd kept: $($f -join ' / ')"
    $f = @(Find-Extra 'GppRunItems')
    Check ($f.Count -eq 1 -and $f[0] -match 'Updater') "one preference Run item expected: $($f -join ' / ')"
    Repair-Extra 'DomainScripts'
    $t = [IO.File]::ReadAllText($ini)
    Check ($t -match '0CmdLine=map\.cmd' -and $t -notmatch 'beacon|hours' -and $t -notmatch '1CmdLine') "scripts.ini after the fix: $t"
    Check ([IO.File]::ReadAllBytes($ini)[0] -eq 0xFF) 'scripts.ini lost its UTF-16 encoding'
    Check ((Test-Did '^file \\\\203\.0\.113\.9\\x\\beacon\.cmd$') -and (Test-Did 'hours\.cmd$') -and (Test-Did "^version $([regex]::Escape($g)) user$")) 'the removed scripts were not quarantined or the user version not raised'
    Repair-Extra 'GppRunItems'
    $x = [xml][IO.File]::ReadAllText($xmlFile)
    Check (@($x.SelectNodes('//Registry')).Count -eq 2 -and -not $x.SelectSingleNode("//Registry[@name='Updater']")) "Registry.xml after the fix: $($x.OuterXml)"
    Check ((Test-Did 'file C:\\ProgramData\\ExampleCo\\upd\.exe$') -and (Test-Did "^version $([regex]::Escape($g))$")) 'the program was not quarantined or the version not raised'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
Complete-Test 'Domain policy scripts and preference Run items: what the README does not name goes, the rest stays'
