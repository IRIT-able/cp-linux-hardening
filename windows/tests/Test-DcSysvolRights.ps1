# Check of Repair-SysvolRights in CP-Domain.ps1 with stand-in folders and rights: a write right of Everyone, Users or Authenticated
# Users set on a SYSVOL scripts or Policies folder becomes read and run; their read rights, inherited entries and the rights of
# Administrators and SYSTEM stay; a folder with nothing to change is not written.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcSysvolRights.ps1   (no admin rights, changes nothing)
param([string]$Domain = (Join-Path (Split-Path $PSScriptRoot) 'CP-Domain.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Domain, [ref]$null, [ref]$null)
foreach ($n in 'Select-SysvolWriteAces', 'Repair-SysvolRights') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { [Console]::Out.WriteLine("FAILED: no function $n"); exit 1 } }
foreach ($v in 'SysvolOpenSids', 'SysvolWriteRights') { . ([scriptblock]::Create(($ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$v" }, $false)).Extent.Text)) }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$script:Out = [Collections.Generic.List[string]]::new(); function Ok($m) { $script:Out.Add("+ $m") }; function Warn($m) { $script:Out.Add("! $m") }
function Ace($Sid, $Rights, [switch]$Inherited) { [pscustomobject]@{ IdentityReference = $Sid; FileSystemRights = [Security.AccessControl.FileSystemRights]$Rights; AccessControlType = 'Allow'; IsInherited = [bool]$Inherited; InheritanceFlags = 'ContainerInherit, ObjectInherit'; PropagationFlags = 'None' } }
$scripts = 'C:\Windows\SYSVOL\domain\scripts'; $pols = 'C:\Windows\SYSVOL\domain\Policies'
$script:Acls = @{
    $scripts = @((Ace 'S-1-5-11' 'ReadAndExecute, Synchronize'), (Ace 'S-1-1-0' 'Modify, Synchronize'), (Ace 'S-1-5-32-544' 'FullControl'), (Ace 'S-1-5-18' 'FullControl'))
    $pols    = @((Ace 'S-1-5-32-545' 'Write, ReadAndExecute' -Inherited), (Ace 'S-1-5-11' 'CreateFiles, ReadAndExecute'), (Ace 'S-1-5-32-549' 'ReadAndExecute')) }
$script:Written = @{}
function Get-SysvolFolders { $scripts; $pols; 'C:\Windows\SYSVOL\domain' }
function Get-Acl { [CmdletBinding()] param($LiteralPath) $p = $LiteralPath; $o = [pscustomobject]@{ Path = $p; Rules = [Collections.Generic.List[object]]@($script:Acls[$p] | Where-Object { $_ }) }
    $o | Add-Member ScriptMethod GetAccessRules { param($a, $b, $c) $this.Rules.ToArray() }
    $o | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($r) [void]$this.Rules.Remove($r) }
    $o | Add-Member ScriptMethod AddAccessRule { param($r) $this.Rules.Add($r) } -PassThru }
function New-SysvolReadRule($Ace) { Ace $Ace.IdentityReference 'ReadAndExecute, Synchronize' }
function Set-Acl { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 1)]$AclObject) $script:Written[$LiteralPath] = @($AclObject.Rules) }
Repair-SysvolRights
function Rights($Path, $Sid) { @($script:Written[$Path] | Where-Object { $_.IdentityReference -eq $Sid } | ForEach-Object { "$($_.FileSystemRights)" }) -join ';' }
if ((Rights $scripts 'S-1-1-0') -ne 'ReadAndExecute, Synchronize') { throw "Everyone still writes the scripts folder: $(Rights $scripts 'S-1-1-0')" }
if ((Rights $scripts 'S-1-5-32-544') -ne 'FullControl' -or (Rights $scripts 'S-1-5-11') -ne 'ReadAndExecute, Synchronize') { throw 'another right in the scripts folder changed' }
if ((Rights $pols 'S-1-5-11') -ne 'ReadAndExecute, Synchronize') { throw "Authenticated Users still create files in Policies: $(Rights $pols 'S-1-5-11')" }
if ((Rights $pols 'S-1-5-32-545') -notmatch 'Write') { throw 'an inherited entry was changed in place' }
if ($script:Written.ContainsKey('C:\Windows\SYSVOL\domain')) { throw 'a folder with nothing to change was written' }
'SYSVOL rights: Everyone, Users and Authenticated Users may only read and run the scripts and Policies folders'
