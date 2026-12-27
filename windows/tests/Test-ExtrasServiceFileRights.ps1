# Check of ServicePerms in CP-Extras.ps1 for the files a service runs: Everyone, Authenticated Users or Users with write rights set
# on a service's program file or one of its folders are found and left with read and run; entries they inherit, read-only ones,
# other accounts, and Windows' own services are not touched.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasServiceFileRights.ps1   (no admin rights; ACLs that exist only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles, $env:ProgramData
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'; $env:ProgramData = 'C:\ProgramData'
$R = [Security.AccessControl.FileSystemRights]
function New-Ace($Sid, $Rights, [bool]$Inherited = $false) {
    $id = [pscustomobject]@{ Sid = $Sid } | Add-Member ScriptMethod Translate { param($t) [pscustomobject]@{ Value = $this.Sid } } -PassThru | Add-Member ScriptMethod ToString { $this.Sid } -Force -PassThru
    [pscustomobject]@{ IdentityReference = $id; IsInherited = $Inherited; AccessControlType = 'Allow'; FileSystemRights = $R::$Rights; InheritanceFlags = 'ContainerInherit, ObjectInherit'; PropagationFlags = 'None' } }
$app = 'C:\Program Files\Example App'; $tools = 'C:\Tools\agent'
$Acls = @{
    $app = @((New-Ace 'S-1-1-0' FullControl), (New-Ace 'S-1-5-32-544' FullControl))
    "$app\bin" = @((New-Ace 'S-1-5-11' Modify $true), (New-Ace 'S-1-5-32-545' ReadAndExecute))
    "$app\bin\svc.exe" = @((New-Ace 'S-1-5-32-545' Write))
    $tools = @((New-Ace 'S-1-5-21-1-2-3-1001' FullControl)); "$tools\agent.exe" = @(); 'C:\Tools' = @((New-Ace 'S-1-5-11' Modify))
    'C:\Windows\System32\svchost.exe' = @((New-Ace 'S-1-1-0' FullControl))
}
foreach ($k in $Acls.Keys) { $script:Trust[$k] = 'Unsigned' }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName, $Filter)
    [pscustomobject]@{ Name = 'ExampleSvc'; PathName = "`"$app\bin\svc.exe`" -service" }
    [pscustomobject]@{ Name = 'AgentSvc'; PathName = "$tools\agent.exe" }
    [pscustomobject]@{ Name = 'Stock'; PathName = 'C:\Windows\System32\svchost.exe -k netsvcs' } }
function Get-Acl { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath)
    $p = "$Path$LiteralPath"; $o = [pscustomobject]@{ Path = $p; Access = [Collections.ArrayList]@($Acls[$p]) }
    $o | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($a) $this.Access.Remove($a); $script:Did.Add("remove $($a.IdentityReference) on $($this.Path)") } -PassThru |
        Add-Member ScriptMethod AddAccessRule { param($r) [void]$this.Access.Add($r); $script:Did.Add("add $($r.IdentityReference) $($r.FileSystemRights) on $($this.Path)") } -PassThru }
function Set-Acl { [CmdletBinding()] param($Path, $LiteralPath, [Parameter(Position = 1)]$AclObject) $Acls["$Path$LiteralPath"] = @($AclObject.Access) }
function New-ExtraReadRule($Ace) { New-Ace $Ace.IdentityReference.Sid ReadAndExecute }
function sc.exe { '' }; function Get-Service { }
try {
    $f = @(Find-Extra ServicePerms)
    Check ($f.Count -eq 3) "three found: $($f -join ' / ')"
    Check (($f -match "ExampleSvc: Everyone may write $([regex]::Escape($app)) ") -and ($f -match 'ExampleSvc: Users may write .*svc\.exe') -and ($f -match 'AgentSvc: Authenticated Users may write C:\\Tools ')) "what is found: $($f -join ' / ')"
    Repair-Extra ServicePerms
    Check ((Test-Did "^remove S-1-1-0 on $([regex]::Escape($app))$") -and (Test-Did "^add S-1-1-0 ReadAndExecute on $([regex]::Escape($app))$") -and (Test-Did '^remove S-1-5-32-545 on .*svc\.exe$')) 'write rights replaced by read and run'
    Check (-not (Test-Did 'S-1-5-32-544|S-1-5-21-|svchost|on C:\\Program Files\\Example App\\bin$')) 'administrators, a named account, inherited entries and Windows'' own services are left'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $f = @(Find-Extra ServicePerms); Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
} finally { $env:windir, $env:ProgramFiles, $env:ProgramData = $oldEnv }
Complete-Test 'Service files: broad groups lose write rights on a service''s program file and folders'
