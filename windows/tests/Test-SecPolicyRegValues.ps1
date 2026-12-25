# Check of Set-SecPolicy (CyberPatriot-Toolkit.ps1) with a stand-in secedit: the security options' registry values of the
# exported template (EnablePlainTextPassword=4,1, planted with secedit) are not imported back; every other section is.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SecPolicyRegValues.ps1   (writes only under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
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
          'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin=4,0', 'MACHINE\Software\Example\Other=4,7',
          '[Privilege Rights]', 'SeBackupPrivilege = *S-1-5-32-544', '[Version]', 'signature="$CHICAGO$"') | Set-Content $cfg -Encoding Unicode
    } else { $script:Imported = @(Get-Content $cfg) }
    $global:LASTEXITCODE = 0 }
function Ok($t) { }; function Warn($t) { throw "Warn: $t" }
try {
    Set-SecPolicy @{ MinimumPasswordLength = 14 }
    foreach ($w in '[System Access]', 'MinimumPasswordLength = 14', '[Privilege Rights]', 'SeBackupPrivilege = *S-1-5-32-544', '[Version]') { if ($w -notin $Imported) { throw "Set-SecPolicy import lacks '$w' (got: $($Imported -join ' | '))" } }
    if ($Imported -match '^MACHINE|Registry Values') { throw "Set-SecPolicy imports registry values: $($Imported -match '^MACHINE' -join ' | ')" }
    Set-SecPolicy -Section 'Privilege Rights' @{ SeRemoteInteractiveLogonRight = '*S-1-5-32-544' }
    if ('SeRemoteInteractiveLogonRight = *S-1-5-32-544' -notin $Imported -or 'MinimumPasswordLength = 7' -notin $Imported -or $Imported -match '^MACHINE') { throw "user rights import: $($Imported -join ' | ')" }
    'Set-SecPolicy: registry values of the exported template stay out of the import; the other sections are kept'
} finally { Remove-Item -LiteralPath $env:TEMP -Recurse -Force -ErrorAction SilentlyContinue }
