# Check of ServicePerms in CP-Extras.ps1 for a service program below a folder the README keeps or shares: the kept folder, a
# shared folder and the folders above them keep their write rights and are reported; the program's own folder is fixed as before.
# Nothing to look at changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasServiceFileKeep.ps1   (no admin rights; ACLs that exist only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles, $env:ProgramData
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'; $env:ProgramData = 'C:\ProgramData'
$R = [Security.AccessControl.FileSystemRights]
function New-Ace($Sid, $Rights, [bool]$Inherited = $false) {
    $id = [pscustomobject]@{ Sid = $Sid } | Add-Member ScriptMethod Translate { param($t) [pscustomobject]@{ Value = $this.Sid } } -PassThru | Add-Member ScriptMethod ToString { $this.Sid } -Force -PassThru
    [pscustomobject]@{ IdentityReference = $id; IsInherited = $Inherited; AccessControlType = 'Allow'; FileSystemRights = $R::$Rights; InheritanceFlags = 'ContainerInherit, ObjectInherit'; PropagationFlags = 'None' } }
$Acls = @{
    'C:\Data' = @((New-Ace 'S-1-5-32-545' Modify)); 'C:\Data\app' = @((New-Ace 'S-1-1-0' Modify)); 'C:\Data\app\svc.exe' = @()
    'C:\Team' = @((New-Ace 'S-1-5-11' Modify)); 'C:\Team\tool.exe' = @()
}
foreach ($k in $Acls.Keys) { $script:Trust[$k] = 'Unsigned' }
$script:Svcs = @([pscustomobject]@{ Name = 'DataSvc'; PathName = 'C:\Data\app\svc.exe' }, [pscustomobject]@{ Name = 'TeamSvc'; PathName = 'C:\Team\tool.exe' })
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0, Mandatory)][string]$ClassName) $script:Svcs }
function Get-SmbShare { [CmdletBinding()] param() [pscustomobject]@{ Name = 'Team'; Path = 'C:\Team' } }
function Get-Acl { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath)
    $p = "$Path$LiteralPath"; if (-not $p) { throw 'Get-Acl: no path' }; $o = [pscustomobject]@{ Path = $p; Access = [Collections.ArrayList]@($Acls[$p]) }
    $o | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($a) $this.Access.Remove($a); $script:Did.Add("remove $($a.IdentityReference) on $($this.Path)") } -PassThru |
        Add-Member ScriptMethod AddAccessRule { param($r) [void]$this.Access.Add($r); $script:Did.Add("add $($r.IdentityReference) $($r.FileSystemRights) on $($this.Path)") } -PassThru }
function Set-Acl { [CmdletBinding()] param([Parameter(Mandatory)][string]$LiteralPath, [Parameter(Position = 1, Mandatory)]$AclObject) $Acls[$LiteralPath] = @($AclObject.Access) }
function New-ExtraReadRule($Ace) { New-Ace $Ace.IdentityReference.Sid ReadAndExecute }
function sc.exe { '' }; function Get-Service { }
try {
    $Cfg.KeepPaths = @('C:\Data\'); $Cfg.Shares = @()
    $f = @(Find-Extra ServicePerms); Check ($f.Count -eq 3) "three found: $($f -join ' / ')"
    Repair-Extra ServicePerms
    Check ((Test-Did '^remove S-1-1-0 on C:\\Data\\app$') -and (Test-Did '^add S-1-1-0 ReadAndExecute on C:\\Data\\app$')) "the program's own folder is fixed: $($script:Did -join ' | ')"
    Check (-not (Test-Did ' on C:\\Data$| on C:\\Team$')) "the kept folder and the shared folder keep their rights: $($script:Did -join ' | ')"
    Check ((Test-Did '^! C:\\Data: Users may write.*kept') -and (Test-Did '^! C:\\Team: Authenticated Users may write.*kept')) "both are reported: $($script:Did -join ' | ')"
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $script:Did.Clear(); $script:Svcs = @(); $Cfg.KeepPaths = $null; $Cfg.Shares = $null
    Repair-Extra ServicePerms; Check (-not (Test-Did ' on |CRASH')) "no services, no kept folders: nothing changes ($($script:Did -join ' | '))"
} finally { $env:windir, $env:ProgramFiles, $env:ProgramData = $oldEnv }
Complete-Test 'Service files: a folder the README keeps or shares keeps its write rights and is reported'
