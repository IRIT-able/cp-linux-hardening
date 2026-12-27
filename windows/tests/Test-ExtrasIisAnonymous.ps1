# Check of the IisAnonymous finding of CP-Extras.ps1: web.config rules that let everyone in (<allow users="?"/>, <allow users="*"/>,
# URL authorization <add accessType="Allow" users="*"/>) are reported in every site folder; in a folder the config's IisStaffOnly names,
# or that the README says only staff may open, the fix puts a rule that keeps anonymous visitors out in their place. Other folders and
# a README sentence about who may change a folder are left alone.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasIisAnonymous.ps1   (no admin rights; files in the temp folder)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$site = Join-Path $Tmp 'site'
$files = [ordered]@{
    'web.config'       = "<configuration>`r`n  <system.web>`r`n    <authorization>`r`n      <allow users=`"*`" />`r`n    </authorization>`r`n  </system.web>`r`n</configuration>`r`n"
    'staff/web.config' = "<configuration>`r`n  <system.web>`r`n    <authorization>`r`n      <allow users=`"?`" />`r`n    </authorization>`r`n  </system.web>`r`n  <system.webServer><security><authorization><add accessType=`"Allow`" users=`"*`" /></authorization></security></system.webServer>`r`n</configuration>`r`n"
    'hr/web.config'    = "<configuration><system.web><authorization><allow users='*' /></authorization></system.web></configuration>"
    'docs/web.config'  = "<configuration><system.web><authorization><allow users=`"*`" /></authorization></system.web></configuration>" }
foreach ($k in $files.Keys) { $p = Join-Path $site $k; [void][IO.Directory]::CreateDirectory((Split-Path $p)); [IO.File]::WriteAllText($p, $files[$k]) }
function Get-ExtraIisDirs { [pscustomobject]@{ Name = 'Intranet'; Dir = $site } }
function Copy-ExtraFile([string]$File) { $script:Did.Add("copy $File"); "copy of $File" }
function Get-ReadmeText { 'The staff folder of the intranet may only be opened by signed-in employees. Only administrators may change the docs folder.' }
try {
    $Cfg.IisStaffOnly = @('Intranet/hr')
    $f = @(Find-Extra 'IisAnonymous')
    Check ($f.Count -eq 5) "five rules expected: $($f -join ' / ')"
    Check (@($f -match '\(Intranet/staff\).*\[staff only: the README').Count -eq 2 -and @($f -match '\(Intranet/hr\).*\[staff only: config IisStaffOnly\]').Count -eq 1) "staff-only folders: $($f -join ' / ')"
    Check (@($f -match '\((Intranet|Intranet/docs)\): <allow users="\*" />$').Count -eq 2) "the root and docs rule not reported, or marked staff only: $($f -join ' / ')"
    Repair-Extra 'IisAnonymous'
    $st = [IO.File]::ReadAllText((Join-Path $site 'staff/web.config')); $hr = [IO.File]::ReadAllText((Join-Path $site 'hr/web.config'))
    Check ($st -match "`r`n      <deny users=`"\?`" />`r`n" -and $st -match '<add accessType="Deny" users="\?" />' -and $st -notmatch 'Allow|allow') "staff folder: $st"
    Check ($hr -match '<deny users="\?" />' -and $hr -notmatch '<allow') "hr folder: $hr"
    Check ([IO.File]::ReadAllText((Join-Path $site 'web.config')) -ceq $files['web.config'] -and [IO.File]::ReadAllText((Join-Path $site 'docs/web.config')) -ceq $files['docs/web.config']) 'a folder that is not staff only was changed'
    Check ((Test-Did '^copy .*staff') -and (Test-Did '^\+ .*Intranet/hr')) 'no copy or no report'
    Check (-not @(Find-Extra 'IisAnonymous' | Where-Object { $_ -match 'staff only' })) 'a second look still finds a staff-only rule'
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
Complete-Test 'IisAnonymous: rules that let everyone in are reported, and replaced in folders only staff may open'
