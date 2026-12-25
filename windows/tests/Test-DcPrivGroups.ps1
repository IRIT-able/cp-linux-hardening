# Check of the PrivGroups extra (CP-Extras.ps1) on a domain controller, with stand-in commands: there are no local groups,
# so the Builtin groups are read and changed through AD; a member the config's Groups keeps stays, the others go.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcPrivGroups.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ExtrasFile, [ref]$null, [ref]$null)
foreach ($n in 'Get-ExtraPrivGroup', 'Get-ExtraPrivGroupMembers', 'Get-ExtraGroupMembers') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$assign = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -in '$PrivGroupSids', '$Extras' }, $false)
foreach ($a in $assign) { . ([scriptblock]::Create($a.Extent.Text)) }
$script:Groups = @{
    'S-1-5-32-580' = @{ Name = 'Remote Management Users'; Members = [Collections.Generic.List[string]]@('pat', 'kim') }
    'S-1-5-32-562' = @{ Name = 'Distributed COM Users'; Members = [Collections.Generic.List[string]]@() }
}
function Get-LocalGroup { param($SID, $ErrorAction) }
function Get-ADGroup { param($Identity, $ErrorAction)
    if ($script:Groups.ContainsKey("$Identity")) { [pscustomobject]@{ Name = $script:Groups["$Identity"].Name } } else { throw 'not found' } }
function Find-G($name) { $script:Groups.Values | Where-Object Name -eq $name | Select-Object -First 1 }
function Get-ADGroupMember { param($Identity, $ErrorAction) (Find-G $Identity).Members | ForEach-Object { [pscustomobject]@{ SamAccountName = $_ } } }
function Remove-ADGroupMember { param($Identity, $Members, [switch]$Confirm, $ErrorAction) [void](Find-G $Identity).Members.Remove($Members) }
$script:log = @(); function Ok($t) { $script:log += $t }; function Warn($t) { throw "Warn: $t" }
$IsDC = $true
$Cfg = @{ Groups = @{ 'Remote Management Users' = @('kim') } }
$found = @(& $Extras.PrivGroups.Detect)
if (($found -join '|') -ne 'Remote Management Users: pat, kim') { throw "Detect on a DC: '$($found -join '|')'" }
& $Extras.PrivGroups.Fix
if (((Find-G 'Remote Management Users').Members -join ',') -ne 'kim') { throw "Fix on a DC left: $((Find-G 'Remote Management Users').Members -join ',')" }
$IsDC = $false; $script:Groups['S-1-5-32-580'].Members.Add('lee')
if (@(& $Extras.PrivGroups.Detect).Count) { throw 'on a non-DC with no local group the AD groups must not be read' }
'DC PrivGroups: Builtin groups read and fixed through AD, kept members stay'
