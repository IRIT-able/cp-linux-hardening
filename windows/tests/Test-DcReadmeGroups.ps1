# Check of Set-ReadmeGroups on a domain controller (CyberPatriot-Toolkit.ps1), with stand-in AD commands: a README group is
# created and filled; a built-in group in the config (Remote Management Users) is the exact list, others leave it; an
# ordinary README group keeps members it already had.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcReadmeGroups.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Test-ReadmeExactGroup', 'Set-ReadmeGroups') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$script:Groups = @{
    'Remote Management Users' = @{ SID = 'S-1-5-32-580'; Members = [Collections.Generic.List[string]]@('pat') }
    'Group Policy Creator Owners' = @{ SID = 'S-1-5-21-1-2-3-520'; Members = [Collections.Generic.List[string]]@('Administrator', 'lee') }
    'Crew' = @{ SID = 'S-1-5-21-1-2-3-1201'; Members = [Collections.Generic.List[string]]@('old') }
}
function New-ADGroup { param($Name, $SamAccountName, $GroupScope, $GroupCategory) $script:Groups[$Name] = @{ SID = 'S-1-5-21-1-2-3-1300'; Members = [Collections.Generic.List[string]]::new() } }
function Get-ADGroup { param([Parameter(Position = 0)]$Identity, $Filter)
    if ($Filter -match "'(.+)'") { $Identity = $matches[1] -replace "''", "`0"; if ($Identity -match "'") { throw "Error parsing query: '$Filter'" }; $Identity = $Identity -replace "`0", "'" }
    if ($script:Groups.ContainsKey("$Identity")) { [pscustomobject]@{ Name = "$Identity"; SID = $script:Groups["$Identity"].SID } } }
function Get-ADGroupMember { param([Parameter(Position = 0)]$Identity) $script:Groups[$Identity.Name].Members | ForEach-Object { [pscustomobject]@{ SamAccountName = $_ } } }
function Add-ADGroupMember { param([Parameter(Position = 0)]$Identity, $Members) $script:Groups[$Identity.Name].Members.Add($Members) }
function Remove-ADGroupMember { param([Parameter(Position = 0)]$Identity, $Members, [switch]$Confirm) [void]$script:Groups[$Identity.Name].Members.Remove($Members) }
function Ok($t) { }; function Warn($t) { throw "Warn: $t" }; function Say($t, $c) { }
$IsDC = $true
$Cfg = @{ Groups = @{ 'Remote Management Users' = @(); 'Group Policy Creator Owners' = @('Administrator'); 'Crew' = @('ann', 'bo'); 'Pickers' = @('cy'); "O'Hara Team" = @('di') } }
Set-ReadmeGroups
if ($Groups['Remote Management Users'].Members.Count) { throw "Remote Management Users still has: $($Groups['Remote Management Users'].Members -join ',')" }
if (($Groups['Group Policy Creator Owners'].Members -join ',') -ne 'Administrator') { throw "Group Policy Creator Owners: $($Groups['Group Policy Creator Owners'].Members -join ',')" }
if ((($Groups['Crew'].Members | Sort-Object) -join ',') -ne 'ann,bo,old') { throw "an ordinary README group lost a member it had: $($Groups['Crew'].Members -join ',')" }
if (($Groups['Pickers'].Members -join ',') -ne 'cy') { throw 'new README group not created and filled' }
if (($Groups["O'Hara Team"].Members -join ',') -ne 'di') { throw 'a group with an apostrophe in its name was not created and filled' }
'DC README groups: built-in ones made exact, ordinary ones only added to, new ones created'
