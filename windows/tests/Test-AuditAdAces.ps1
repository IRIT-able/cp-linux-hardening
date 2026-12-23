# Check of Full-Audit.ps1's Test-StockAdAce: Windows' own create/delete grants on CN=Users are not flagged; anything more is.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditAdAces.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$m = [regex]::Match($src, '(?ms)^\s*\$AdClassNames = @\{.*?function Test-StockAdAce.*?^\s{4}\}\s*$')
if (-not $m.Success) { throw 'Test-StockAdAce block not found in Full-Audit.ps1' }
. ([scriptblock]::Create($m.Value))
$pq = 'bf967aa8-0de6-11d0-a285-00aa003049e2'; $user = 'bf967aba-0de6-11d0-a285-00aa003049e2'
$cases = @(
    @('BUILTIN\Print Operators', 'CreateChild, DeleteChild', $pq, $true),
    @('BUILTIN\Account Operators', 'CreateChild, DeleteChild', $user, $true),
    @('BUILTIN\Print Operators', 'CreateChild, DeleteChild', $user, $false),
    @('BUILTIN\Print Operators', 'GenericAll', $pq, $false),
    @('EXAMPLE\helpdesk', 'CreateChild, DeleteChild', $user, $false),
    @('BUILTIN\Account Operators', 'WriteDacl', $user, $false))
foreach ($c in $cases) { if ((Test-StockAdAce $c[0] $c[1] $c[2]) -ne $c[3]) { throw "Test-StockAdAce $($c[0]) $($c[1]) $($c[2]): expected $($c[3])" } }
'Full-Audit AD permissions: stock Print Operators and Account Operators grants left out, anything more still flagged'
