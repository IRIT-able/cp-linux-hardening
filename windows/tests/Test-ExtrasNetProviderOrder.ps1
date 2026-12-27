# Check of NetProviders in CP-Extras.ps1 with all three places Windows keeps the provider order (Order and HwOrder ProviderOrder,
# and the newer ProviderOrder key): a foreign provider is found in any of them and only its name goes from each; Windows' own
# providers keep their places.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasNetProviderOrder.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:SystemRoot
$env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'
$np = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider'; $svc = 'HKLM:\SYSTEM\CurrentControlSet\Services'
try {
    $stock = @{ RDPNP = 'drprov.dll'; P9NP = 'p9np.dll'; LanmanWorkstation = 'ntlanman.dll'; webclient = 'davclnt.dll' }
    foreach ($n in $stock.Keys) { Add-Reg "$svc\$n\NetworkProvider" @{ ProviderPath = "%SystemRoot%\System32\$($stock[$n])" } }
    Add-Reg "$svc\OddNP\NetworkProvider" @{ ProviderPath = 'C:\ProgramData\Example\np.dll' }
    Add-Reg "$svc\LateNP\NetworkProvider" @{ ProviderPath = 'C:\ProgramData\Example\late.dll' }
    foreach ($k in 'Order', 'HwOrder') { Add-Reg "$np\$k" @{ ProviderOrder = 'RDPNP,OddNP,P9NP,LanmanWorkstation,webclient' } }
    Add-Reg "$np\ProviderOrder" @{ RDPNP = 1000; OddNP = 1500; P9NP = 500; LanmanWorkstation = 2000; webclient = 3000; LateNP = 4000 }
    $f = Find-Extra NetProviders
    Check (($f -match '^OddNP') -and ($f -match '^LateNP') -and $f.Count -eq 2) "found: $($f -join ' / ')"
    Repair-Extra NetProviders
    foreach ($k in 'Order', 'HwOrder') { $v = Get-Reg "$np\$k" 'ProviderOrder'; Check ($v -eq 'RDPNP,P9NP,LanmanWorkstation,webclient') "$k afterwards: $v" }
    $left = @($script:Reg[(ConvertTo-RegName "$np\ProviderOrder")].Keys | Sort-Object) -join ','
    Check ($left -eq 'LanmanWorkstation,P9NP,RDPNP,webclient') "ProviderOrder key afterwards: $left"
    Check (-not (Test-Reg "$svc\OddNP\NetworkProvider") -and -not (Test-Reg "$svc\LateNP\NetworkProvider") -and (Test-Reg "$svc\P9NP\NetworkProvider")) 'registrations: the foreign ones go, Windows'' own stay'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $f = Find-Extra NetProviders; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
} finally { $env:windir, $env:SystemRoot = $oldEnv }
Complete-Test 'Network provider order: a foreign name goes from Order, HwOrder and the ProviderOrder key, Windows'' own stay'
