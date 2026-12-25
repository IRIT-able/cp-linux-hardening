# Check of ServicePerms in CP-Extras.ps1: a broad group loses its rights to change a service and nobody is locked out of it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasServicePerms.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$sy = '(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; $ba = '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'; $iu = '(A;;CCLCSWLOCRRC;;;IU)'; $sacl = 'S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)'
$full = 'CCDCLCSWRPWPDTLOCRSDRCWDWO'
$stock = "D:$sy$ba$iu$sacl"
$cases = @(
    # one entry for Everyone: SYSTEM and Administrators must be able to use the service afterwards
    , @('One', "D:(A;;$full;;;WD)", "D:(A;;CCLCSWLOCRRC;;;WD)$sy$ba")
    # an entry that was Windows' own plus "change config": only the added right and start/stop go, reading stays
    , @('Two', "D:$sy$ba(A;;CCDCLCSWLOCRRC;;;IU)$sacl", "D:$sy$ba$iu$sacl")
    # rights as a number, permission change only, a deny entry and list flags
    , @('Hex', "D:AI(D;;WP;;;BG)$sy$ba(A;;0xf01ff;;;AU)", "D:AI(D;;WP;;;BG)$sy$ba(A;;CCLCSWLOCRRC;;;AU)")
    , @('Acl', "D:$sy$ba(A;;WDWO;;;BU)", "D:$sy$ba")
    # a service only the Windows installer account may change: administrators get no new rights
    , @('Own', "D:$sy(A;;CCLCSWRPLOCRRC;;;BA)(A;;$full;;;S-1-5-80-956008885-1)(A;;GA;;;WD)", "D:$sy(A;;CCLCSWRPLOCRRC;;;BA)(A;;$full;;;S-1-5-80-956008885-1)(A;;CCLCSWLOCRRC;;;WD)")
)
$script:Sd = @{ Good = $stock; CCSClient = "D:(A;;$full;;;WD)" }; foreach ($c in $cases) { $script:Sd[$c[0]] = $c[1] }
function Get-Service { [CmdletBinding()] param() foreach ($n in @($script:Sd.Keys | Sort-Object)) { [pscustomobject]@{ Name = $n; DisplayName = $n } } }
function sc.exe { $global:LASTEXITCODE = 0; if ($args[0] -eq 'sdshow') { ''; $script:Sd[$args[1]] } else { $script:Did.Add("run sdset $($args[1])"); $script:Sd[$args[1]] = $args[2] } }

$f = Find-Extra ServicePerms
Check ($f.Count -eq 5 -and -not ($f -match '^Good')) "the five changed services and no others are found: $($f -join ' / ')"
Repair-Extra ServicePerms
foreach ($c in $cases) { Check ($script:Sd[$c[0]] -eq $c[2]) "$($c[0]): expected $($c[2]), got $($script:Sd[$c[0]])" }
Check ($script:Sd.Good -eq $stock) 'an untouched service stays as it is'
Check (Test-Did 'run sdset One') 'the first case was repaired'
Check (-not (Test-Did 'CCSClient')) 'the scoring client is left alone'
Check (Test-Did "^\+ .*sdset One D:\(A;;$full;;;WD\)") 'the old permissions are in the log'
Repair-Extra ServicePerms; Check (-not $script:Did.Count) 'a second run changes nothing'
Complete-Test 'Service permissions: broad groups lose the rights to change a service, SYSTEM and Administrators keep theirs'
