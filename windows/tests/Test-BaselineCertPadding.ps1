# Check of Get-BaselineOptions in CyberPatriot-Toolkit.ps1: the baseline sets Wintrust\Config EnableCertPaddingCheck = 1 in the 64-bit
# and in the WOW6432Node key, on every kind of machine (workstation, member server, domain controller).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-BaselineCertPadding.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-BaselineOptions' }, $true); . ([scriptblock]::Create($f.Extent.Text))
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
foreach ($kind in @(@($false, $false, $false, $true), @($false, $true, $true, $false), @($true, $false, $false, $false))) {
    $rows = @(Get-BaselineOptions @kind)
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config') {
        $r = @($rows | Where-Object { $_[0] -eq $k -and $_[1] -eq 'EnableCertPaddingCheck' })
        if ($r.Count -ne 1 -or "$($r[0][2])" -ne '1') { throw "EnableCertPaddingCheck = 1 missing in $k (DC/WinRM/print/client: $($kind -join ','))" } } }
'Baseline: EnableCertPaddingCheck = 1 in the 64-bit and the 32-bit Wintrust key'
