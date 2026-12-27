# Check of Set-ReadmeGroups in CyberPatriot-Toolkit.ps1 on a member server or workstation: when net localgroup cannot add or
# remove a member (a local group inside a local group), the run tries again through ADSI and says so.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReadmeGroupNested.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-ReadmeGroups', 'Test-ReadmeExactGroup') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text)) }
$script:Did = [Collections.Generic.List[string]]::new()
function Say($m) { }; function Warn($m) { $script:Did.Add("warn $m") }; function Ok($m) { $script:Did.Add("ok $m") }
function Get-LocalGroup($Name) { [pscustomobject]@{ Name = $Name; SID = 'S-1-5-32-555' } }
function New-LocalGroup { }
function Get-GroupMembers($g) { @('alice', 'olduser', 'OldTeam') }
# net localgroup refuses a group as a member; ADSI takes it, but knows no account that does not exist
function net { $global:LASTEXITCODE = if ($args[3] -match "^/(add|delete)$" -and $args[2] -match 'Team|ghost') { 2 } else { 0 } }
function Invoke-AdsiGroupMember([string]$Group, [string]$Member, [switch]$Remove) { $script:Did.Add("adsi $(if ($Remove) { 'remove' } else { 'add' }) $Member to $Group"); $Member -ne 'ghost' }
$IsDC = $false
$script:Cfg = @{ Groups = @{ 'Remote Desktop Users' = @('alice', 'bob', 'Helpers Team', 'ghost') } }
Set-ReadmeGroups
$got = $Did -join ' | '
foreach ($w in 'ok Removed olduser from', 'adsi remove OldTeam to Remote Desktop Users', 'ok Removed OldTeam from', 'ok Added bob to group',
    'adsi add Helpers Team to Remote Desktop Users', 'ok Added Helpers Team to group Remote Desktop Users (through ADSI', 'warn Could not add ghost') {
    if ($got -notlike "*$w*") { throw "missing '$w' in: $got" } }
if ($got -like '*adsi add bob*') { throw "ADSI used although net localgroup worked: $got" }
'README groups: a group inside a local group is added (and removed) through ADSI when net localgroup cannot'
