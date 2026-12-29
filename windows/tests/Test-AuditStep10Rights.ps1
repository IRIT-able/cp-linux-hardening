# Check of Full-Audit.ps1's step 10 (who may change what): write rights of broad groups (Everyone, Users, Authenticated Users,
# Domain Users ...) on a file, folder or registry key are found, also when the rights come as numbers; read rights, Deny entries,
# entries that only reach children, a key's "create subkey" alone, and the rights of Administrators and SYSTEM are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep10Rights.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-WeakAces' -Variable 'BroadRx')))
function Ace($Id, $R, $T = 'Allow', $P = 'None', [switch]$Key) { if ($Key) { [pscustomobject]@{ IdentityReference = $Id; RegistryRights = $R; FileSystemRights = $null; AccessControlType = $T; PropagationFlags = $P } } else { [pscustomobject]@{ IdentityReference = $Id; FileSystemRights = $R; AccessControlType = $T; PropagationFlags = $P } } }
$file = @((Ace 'BUILTIN\Users' 'ReadAndExecute, Synchronize'), (Ace 'NT AUTHORITY\SYSTEM' 'FullControl'), (Ace 'BUILTIN\Administrators' 'FullControl'), (Ace 'Everyone' 'Modify, Synchronize'), (Ace 'EXAMPLE\Domain Users' 'Write' 'Deny'), (Ace 'NT AUTHORITY\Authenticated Users' '-536805376' 'Allow' 'InheritOnly'))
$w = @(Get-WeakAces $file)
Check ($w.Count -eq 1 -and $w[0] -eq 'Everyone: Modify, Synchronize') "file: $($w -join ' / ')"
Check (@(Get-WeakAces @((Ace 'NT AUTHORITY\Authenticated Users' '1073741824'))).Count -eq 1) 'GENERIC_WRITE as a number is not found'
$dir = @((Ace 'BUILTIN\Users' 'CreateFiles, AppendData'), (Ace 'BUILTIN\Users' 'ReadAndExecute, Synchronize'))
Check (@(Get-WeakAces $dir -Folder).Count -eq 1) 'a folder Users may create files in is not found'
$key = @((Ace 'BUILTIN\Users' 'ReadKey' -Key), (Ace 'BUILTIN\Users' 'CreateSubKey, ReadKey' -Key), (Ace 'EXAMPLE\Domain Users' 'SetValue, ReadKey' -Key), (Ace 'Everyone' '131097' -Key))
$k = @(Get-WeakAces $key)
Check ($k.Count -eq 1 -and $k[0] -match '^EXAMPLE\\Domain Users: SetValue') "key: $($k -join ' / ')"
Stop-AuditTest 'Full-Audit step 10: write rights of broad groups on files, folders and keys are found; read, Deny, inherit-only and stock rights are not'
