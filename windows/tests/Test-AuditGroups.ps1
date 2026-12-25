# Check of Full-Audit.ps1's local group list: a group that holds an unresolvable SID is listed with every member and the SID is
# flagged; a group that cannot be read is flagged, and the groups after it are still listed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditGroups.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
$fn = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Show-Group' }, $true) | Select-Object -First 1
$loop = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] -and "$($args[0].Condition)" -eq 'Get-LocalGroup' }, $true) | Select-Object -First 1
if (-not $loop) { throw 'local group loop not found in Full-Audit.ps1' }
$script:out = @(); $script:flags = @()
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
if ($fn) { . ([scriptblock]::Create($fn.Extent.Text)) }
function Get-LocalGroup { 'Administrators', 'Backup Operators', 'Broken', 'Users', 'Empty' | ForEach-Object { [pscustomobject]@{ Name = $_ } } }
function Get-GroupPaths([string]$Group) {
    switch ($Group) {
        'Administrators' { 'WinNT://WORKGROUP/PC1/ann'; 'WinNT://S-1-5-21-1-2-3-1105'; 'WinNT://EXAMPLE/Domain Admins' }
        'Backup Operators' { 'WinNT://WORKGROUP/PC1/bob' }
        'Broken' { throw 'The network path was not found.' }
        'Users' { 'WinNT://NT AUTHORITY/INTERACTIVE' } } }
# what the cmdlet does with an unresolvable SID: an error for the whole group
function Get-LocalGroupMember($Name) { if ($Name -in 'Administrators', 'Broken') { Write-Error 'Failed to compare two elements in the array.'; return }; [pscustomobject]@{ Name = 'PC1\x' } }
& { $ErrorActionPreference = 'SilentlyContinue'; . ([scriptblock]::Create($loop.Extent.Text)) }   # as the script runs
$want = '  Administrators: PC1\ann, unknown account S-1-5-21-1-2-3-1105, EXAMPLE\Domain Admins', '  Backup Operators: PC1\bob', '  Users: NT AUTHORITY\INTERACTIVE'
if (($script:out -join '|') -ne ($want -join '|')) { throw "printed: $($script:out -join ' | ')" }
if ($script:flags.Count -ne 2 -or $script:flags[0] -notmatch '^Group Administrators contains an unknown account S-1-5-21-1-2-3-1105' -or $script:flags[1] -notmatch '^could not read group Broken: ') { throw "flags: $($script:flags -join ' | ')" }
$script:out = @(); Show-Group 'Empty' 'RDP users: '
if ("$($script:out)" -ne '  RDP users: Empty: ') { throw "empty group with a prefix: '$($script:out)'" }
if ((Get-Content -LiteralPath $Audit -Raw) -match '(?m)^[^#\r\n]*Get-LocalGroupMember') { throw 'Full-Audit still reads a group with Get-LocalGroupMember' }
'Full-Audit local groups: members listed through ADSI, unknown SIDs and unreadable groups flagged'
