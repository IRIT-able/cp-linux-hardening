# Check of Set-SecPolicy (CyberPatriot-Toolkit.ps1) with a stand-in secedit: a weakened security-option registry value in
# the exported template (EnablePlainTextPassword=4,1) is imported back with its safe value; a safe one is left as it is.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SecPolicyRegValues.ps1   (writes only under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$SecRegSafe' }, $false) | Select-Object -First 1
if (-not $a) { throw '$SecRegSafe not found' }; . ([scriptblock]::Create($a.Extent.Text))
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Set-SecPolicy' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($f.Extent.Text))
$env:TEMP = Join-Path ([IO.Path]::GetTempPath()) "cp-secreg-$PID"; New-Item -ItemType Directory $env:TEMP -Force | Out-Null
$script:Imported = $null
function secedit { $cfg = $args[[array]::IndexOf($args, '/cfg') + 1]
    if ($args -contains '/export') {
        @('[Unicode]', 'Unicode=yes', '[System Access]', 'MinimumPasswordLength = 7', '[Registry Values]',
          'MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnablePlainTextPassword=4,1',
          'MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash=4,1',
          'MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,1',
          'MACHINE\Software\Example\Other=4,7') | Set-Content $cfg -Encoding Unicode
    } else { $script:Imported = @(Get-Content $cfg) }
    $global:LASTEXITCODE = 0 }
function Ok($t) { }; function Warn($t) { throw "Warn: $t" }
try {
    Set-SecPolicy @{ MinimumPasswordLength = 14 }
    $want = @('MACHINE\System\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnablePlainTextPassword=4,0',
              'MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash=4,1',
              'MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5',
              'MACHINE\Software\Example\Other=4,7', 'MinimumPasswordLength = 14')
    foreach ($w in $want) { if ($w -notin $Imported) { throw "Set-SecPolicy import lacks '$w' (got: $($Imported -join ' | '))" } }
    'Set-SecPolicy: weakened registry values in the template imported with their safe value; others left'
} finally { Remove-Item -LiteralPath $env:TEMP -Recurse -Force -ErrorAction SilentlyContinue }
