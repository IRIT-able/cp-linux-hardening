# Check that the security-options baseline (Set-SecurityOptions) blocks anonymous account-name and SID translation in the
# registry too (Lsa\TurnOffAnonymousBlock = 0), not only through the security policy's LSAAnonymousNameLookup.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SecurityOptionsAnonymous.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Set-SecurityOptions' }, $true) | Select-Object -First 1
if (-not $f) { throw 'Set-SecurityOptions not found' }
$rows = $f.FindAll({ $args[0] -is [System.Management.Automation.Language.ArrayExpressionAst] -and $args[0].Extent.Text -match "^@\(\`$lsa, '" }, $true)
$hit = @($rows | Where-Object { $_.Extent.Text -match "^@\(\`$lsa, 'TurnOffAnonymousBlock', 0," })
if ($hit.Count -ne 1) { throw "security options: no Lsa TurnOffAnonymousBlock = 0 row (found $($hit.Count))" }
'Security options: anonymous SID/name translation is blocked in the registry (TurnOffAnonymousBlock = 0)'
