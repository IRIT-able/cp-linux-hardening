# Check of Full-Audit.ps1's Key Admins check: a user in Key Admins or Enterprise Key Admins is flagged; empty groups and
# group members are not. Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditKeyAdmins.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$m = [regex]::Match($src, "(?ms)^\s*foreach \(\`$g in 'Key Admins', 'Enterprise Key Admins'\) \{.*?^\s{4}\}\s*$")
if (-not $m.Success) { throw 'Key Admins block not found in Full-Audit.ps1' }
$block = [scriptblock]::Create($m.Value)
function F($t) { $script:flags += $t }
function Get-ADGroupMember($Identity, [switch]$Recursive, $ErrorAction) { $script:members[$Identity] }
$cases = @(
    @{ members = @{ 'Key Admins' = @(); 'Enterprise Key Admins' = @() }; want = 0 },
    @{ members = @{ 'Key Admins' = @([pscustomobject]@{ SamAccountName = 'exampleuser'; objectClass = 'user' }); 'Enterprise Key Admins' = @() }; want = 1 },
    @{ members = @{ 'Key Admins' = @(); 'Enterprise Key Admins' = @([pscustomobject]@{ SamAccountName = 'otheruser'; objectClass = 'user' }, [pscustomobject]@{ SamAccountName = 'SomeGroup'; objectClass = 'group' }) }; want = 1 })
foreach ($c in $cases) {
    $script:flags = @(); $script:members = $c.members
    . $block
    if ($script:flags.Count -ne $c.want) { throw "expected $($c.want) flag(s), got $($script:flags.Count): $($script:flags -join '; ')" }
}
if ($script:flags[0] -notmatch '^Enterprise Key Admins contains otheruser') { throw "unexpected flag text: $($script:flags[0])" }
'Full-Audit Key Admins: users in Key Admins / Enterprise Key Admins flagged, empty groups and group members not'
