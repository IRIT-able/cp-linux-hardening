# Check of Get-ExtraOwnLogonScripts in CP-Extras.ps1 (DcDirectory): when the README names no logon script at all, every account's
# script path is set for removal; a script the README names, KeepLogonScripts or KeepLogonScriptPaths = $true keep theirs, and
# without a README to read only the older rules apply (a script most accounts share stays).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcLogonScriptPaths.ps1   (no admin rights; writes only under TEMP)
param([string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Extras, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-ExtraOwnLogonScripts' }, $true); . ([scriptblock]::Create($f.Extent.Text))
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-dclsp-$PID"
$scripts = Join-Path $root (Join-Path 'SYSVOL' (Join-Path 'domain' 'scripts')); New-Item -ItemType Directory $scripts -Force | Out-Null
$oldRoot = $env:SystemRoot; $failed = $false
try {
    $env:SystemRoot = $root
    foreach ($n in 'drives.cmd', 'sales.cmd') { Set-Content (Join-Path $scripts $n) 'net use S: \\server1.example\s' }
    $script:users = @('a', 'b', 'c' | ForEach-Object { [pscustomobject]@{ SamAccountName = $_; scriptPath = 'drives.cmd' } }) + @([pscustomobject]@{ SamAccountName = 'alice'; scriptPath = 'sales.cmd' })
    function Get-ADUser { param($LDAPFilter, $Properties) if ($LDAPFilter -eq '(scriptPath=*)') { $script:users } }
    function Removed { @(Get-ExtraOwnLogonScripts | Where-Object Remove | ForEach-Object { $_.User.SamAccountName }) }
    $script:Readme = 'Users: alice, bob. Shares: S: for sales.'; function Get-ReadmeText { $script:Readme }
    $Cfg = @{ KeepLogonScripts = @() }
    $r = Removed; if ($r.Count -ne 4) { throw "a README without logon scripts: all four script paths should go, got $($r -join ', ')" }
    $script:Readme = 'Users: alice, bob. Sales staff run the sales.cmd script.'; $r = Removed
    if ($r -contains 'alice' -or $r.Count -ne 3) { throw "a script the README names was set for removal, or the others kept: $($r -join ', ')" }
    $script:Readme = 'Users: alice, bob.'; $Cfg = @{ KeepLogonScripts = @(); KeepLogonScriptPaths = $true }; $r = Removed
    if ($r -match '^[abc]$') { throw "KeepLogonScriptPaths: the shared script was set for removal: $($r -join ', ')" }
    $Cfg = @{ KeepLogonScripts = @('sales.cmd') }; $r = Removed
    if ($r -match '^[abc]$' -or $r -contains 'alice') { throw "KeepLogonScripts: script paths set for removal: $($r -join ', ')" }
    $script:Readme = ''; $Cfg = @{ KeepLogonScripts = @() }; $r = Removed
    if ($r -match '^[abc]$') { throw "without a README the shared script was set for removal: $($r -join ', ')" }
    'DC logon scripts: a README that names none clears every script path; named or kept ones stay'
} catch { [Console]::Out.WriteLine("FAILED: $_"); $failed = $true } finally { $env:SystemRoot = $oldRoot; Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
if ($failed) { exit 1 }
