# Check of GpScripts in CP-Extras.ps1 on a domain controller: a domain policy's computer start-up script list goes with its scripts
# (and the policy's version is raised) when the config keeps none of them; a user logon script of a domain policy, and a list
# with a script the config keeps, are reported and stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasDomainGpScripts.ps1   (no admin rights; files that exist only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$pol = 'C:\Windows\SYSVOL\domain\Policies'; $g1 = '{11111111-2222-3333-4444-555555555555}'; $g2 = '{66666666-7777-8888-9999-000000000000}'
$items = @(
    [pscustomobject]@{ File = "$pol\$g1\Machine\Scripts\psscripts.ini"; Key = $null; Scope = "Domain policy $g1 Machine"; Kind = 'Startup'; Command = 'C:\ProgramData\Example\boot.ps1'; Script = 'C:\ProgramData\Example\boot.ps1'; Domain = $true }
    [pscustomobject]@{ File = "$pol\$g1\User\Scripts\scripts.ini"; Key = $null; Scope = "Domain policy $g1 User"; Kind = 'Logon'; Command = 'map.cmd'; Script = "$pol\$g1\User\Scripts\Logon\map.cmd"; Domain = $true }
    [pscustomobject]@{ File = "$pol\$g2\Machine\Scripts\scripts.ini"; Key = $null; Scope = "Domain policy $g2 Machine"; Kind = 'Startup'; Command = 'C:\Data\app.cmd'; Script = 'C:\Data\app.cmd'; Domain = $true })
function Get-ExtraGpScripts { $items | Where-Object { $script:Trust.ContainsKey($_.File) } }
function Step-GpoVersion($Guid) { $script:Did.Add("version $Guid"); 2 }
function Test-KeptFile($Path) { "$Path" -like 'C:\Data\*' }
function Move-ToQuarantine($p) { $script:Did.Add("file $p"); [void]$script:Trust.Remove("$p") }
foreach ($x in $items) { $script:Trust[$x.File] = 'Unsigned'; $script:Trust[$x.Script] = 'Unsigned' }
Repair-Extra GpScripts
Check ((Test-Did "^file $([regex]::Escape("$pol\$g1\Machine\Scripts\psscripts.ini"))$") -and (Test-Did '^file C:\\ProgramData\\Example\\boot\.ps1$') -and (Test-Did "^version $([regex]::Escape($g1))$")) 'the start-up list of a domain policy goes, with its script and a new version'
Check ((Test-Did '^! Script from a domain policy left in place.*map\.cmd') -and -not (Test-Did '^file .*User\\Scripts')) 'a domain user logon script is reported'
Check ((Test-Did '^! Script from a domain policy left in place.*app\.cmd') -and -not (Test-Did "^file .*$([regex]::Escape($g2))") -and -not (Test-Did "^version $([regex]::Escape($g2))")) 'a list with a kept script stays'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Domain policy scripts: a computer start-up list nobody keeps goes, logon scripts and kept ones are reported'
