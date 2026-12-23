# Check of the domain account checks in CP-Extras.ps1: explicit certificate mappings, logon scripts of a user's own,
# and passwords written in AD text attributes. Get-ADUser is replaced by a stub, so no domain is needed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcAccountChecks.ps1   (no admin rights; writes only under TEMP)
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'Get-ExtraCertMappedUsers', 'Get-ExtraOwnLogonScripts' }, $true)) {
    . ([scriptblock]::Create($f.Extent.Text)) }
$rx = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$AdPwRx' }, $false) | Select-Object -First 1
if (-not $rx) { throw '$AdPwRx not found in CP-Extras.ps1' }
. ([scriptblock]::Create($rx.Extent.Text))
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-dcacct-$PID"
$scripts = Join-Path $root (Join-Path 'SYSVOL' (Join-Path 'domain' 'scripts')); New-Item -ItemType Directory $scripts -Force | Out-Null
$oldRoot = $env:SystemRoot
try {
    $env:SystemRoot = $root
    Set-Content (Join-Path $scripts 'drives.cmd') "@echo off`r`nnet use S: \\corp\share"
    Set-Content (Join-Path $scripts 'print.cmd') "powershell -EncodedCommand SQBFAFgA"
    Set-Content (Join-Path $scripts 'hr.cmd') "net use H: \\corp\hr"
    $script:users = @(
        [pscustomobject]@{ SamAccountName = 'a'; scriptPath = 'drives.cmd' }, [pscustomobject]@{ SamAccountName = 'b'; scriptPath = 'drives.cmd' },
        [pscustomobject]@{ SamAccountName = 'c'; scriptPath = 'drives.cmd' }, [pscustomobject]@{ SamAccountName = 'd'; scriptPath = 'print.cmd' },
        [pscustomobject]@{ SamAccountName = 'e'; scriptPath = 'hr.cmd' })
    function Get-ADUser { param($LDAPFilter, $Properties)
        if ($LDAPFilter -eq '(scriptPath=*)') { return $script:users }
        if ($LDAPFilter -eq '(altSecurityIdentities=*)') { return [pscustomobject]@{ SamAccountName = 'm'; altSecurityIdentities = @('X509:<I>CN=CA<S>CN=x') } } }
    $Cfg = @{ KeepLogonScripts = @() }
    $got = @(Get-ExtraOwnLogonScripts | ForEach-Object { "$($_.User.SamAccountName):$($_.Why)" })
    if ($got -notcontains 'd:downloads or runs encoded code') { throw "logon scripts: the encoded one was not found (got $($got -join ', '))" }
    if ($got -notcontains 'e:not the logon script the other accounts share') { throw "logon scripts: the odd one was not found (got $($got -join ', '))" }
    if ($got -match '^[abc]:') { throw "logon scripts: the shared script was flagged (got $($got -join ', '))" }
    $Cfg = @{ KeepLogonScripts = @('hr.cmd') }
    if (@(Get-ExtraOwnLogonScripts | Where-Object { $_.Script -eq 'hr.cmd' })) { throw 'logon scripts: KeepLogonScripts was not honoured' }
    # only one account with a script, and nothing shared: it is its own
    $script:users = @([pscustomobject]@{ SamAccountName = 'z'; scriptPath = 'hr.cmd' }); $Cfg = @{}
    if (-not @(Get-ExtraOwnLogonScripts)) { throw 'logon scripts: a lone per-user script was not found' }
    if (-not @(Get-ExtraCertMappedUsers)) { throw 'certificate mappings: not found' }
    foreach ($t in 'New starter, pwd Abc#2041', 'reset to Winter9876', 'login: Qx!77z') { if ($t -notmatch $AdPwRx) { throw "AD text password not matched: $t" } }
    foreach ($t in 'Sales team', 'Second floor, desk 4', '') { if ($t -match $AdPwRx) { throw "AD text without a password matched: '$t'" } }
    'DC account checks: certificate mappings, own logon scripts and AD text passwords found; shared scripts and KeepLogonScripts left'
} finally { $env:SystemRoot = $oldRoot; Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
