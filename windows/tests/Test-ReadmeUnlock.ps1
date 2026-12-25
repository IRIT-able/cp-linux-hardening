# Check that the last check unlocks a README account the new lockout policy locked during the run (failed sign-ins from
# elsewhere count against the new limit), on a workstation or member server and on a domain controller, so one run is enough.
# Runs off Windows too (stand-ins for the account commands; changes nothing).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReadmeUnlock.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'),
      [string]$Domain = (Join-Path (Split-Path $PSScriptRoot) 'CP-Domain.ps1'))
function Get-Fn($File, $Name) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
    $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $Name }, $true) | Select-Object -First 1
}
$fails = @()
$script:Said = @()
function Ok($m) { $script:Said += "OK $m" }
function Warn($m) { $script:Said += "WARN $m" }

# Workstation or member server: the last check must unlock, not only warn
$fc = Get-Fn $Toolkit 'Invoke-FinalCheck'
if (-not $fc) { throw 'Invoke-FinalCheck not found' }
if ($fc.Extent.Text -notmatch 'Test-LockedOut \$n\)\s*\{\s*Unlock-ReadmeAccount \$n') { $fails += 'the last check only warns about a locked README account' }
$f = Get-Fn $Toolkit 'Unlock-ReadmeAccount'
if (-not $f) { $fails += 'no Unlock-ReadmeAccount' } else {
    . ([scriptblock]::Create($f.Extent.Text))
    $script:Locked = @{ 'alice' = $true; 'bob' = $true }; $script:Net = @()
    function net { $script:Net += ($args -join ' '); if ("$($args[2])" -eq '/active:yes' -and "$($args[1])" -ne 'bob') { $script:Locked.Remove("$($args[1])") } }
    function Test-LockedOut($Name) { [bool]$script:Locked[$Name] }
    Unlock-ReadmeAccount 'alice'
    if ($script:Locked['alice']) { $fails += 'alice stays locked' }
    if (-not ($script:Said -match '^OK Unlocked README account alice')) { $fails += "no unlock line for alice: $($script:Said -join ' | ')" }
    $script:Locked['alice'] = $true; $script:Net = @(); $script:Said = @(); $CheckOnly = $true; Unlock-ReadmeAccount 'alice'; $CheckOnly = $false   # -Verify
    if ($script:Net -or -not $script:Locked['alice']) { $fails += '-Verify unlocked alice' }
    if (-not ($script:Said -match '^WARN README account alice is locked out')) { $fails += "-Verify: alice is not reported: $($script:Said -join ' | ')" }
    $script:Said = @(); Unlock-ReadmeAccount 'bob'   # the unlock does not take
    if (-not ($script:Said -match '^WARN README account bob is locked out and could not be unlocked')) { $fails += "bob: no warning when the unlock fails: $($script:Said -join ' | ')" }
}

# Domain controller
$f = Get-Fn $Domain 'Test-DcAccounts'
if (-not $f) { throw 'Test-DcAccounts not found' }
. ([scriptblock]::Create($f.Extent.Text))
$script:Cfg = @{ Admins = @('alice'); Users = @('carol', 'dave') }
$script:Ad = @{
    alice = [pscustomobject]@{ SamAccountName = 'alice'; DistinguishedName = 'CN=alice'; Enabled = $true; LockedOut = $false; AccountExpirationDate = $null }
    carol = [pscustomobject]@{ SamAccountName = 'carol'; DistinguishedName = 'CN=carol'; Enabled = $true; LockedOut = $true; AccountExpirationDate = $null }
    dave = [pscustomobject]@{ SamAccountName = 'dave'; DistinguishedName = 'CN=dave'; Enabled = $true; LockedOut = $false; AccountExpirationDate = $null }
}
function Get-ADUser { param($Filter, $Properties) if ("$Filter" -match "'([^']+)'") { $script:Ad[$matches[1]] } }
function ConvertTo-AdText($t) { $t }
function Get-DcPrivMembers { @() }
function Get-Command { $true }
$script:Unlocked = @()
function Unlock-ADAccount { param([Parameter(Position = 0)]$Identity) $script:Unlocked += $Identity }
$script:Said = @()
Test-DcAccounts
if ($script:Unlocked -notcontains 'CN=carol') { $fails += "DC: locked README account carol not unlocked: $($script:Said -join ' | ')" }
if ($script:Unlocked -contains 'CN=alice' -or $script:Unlocked -contains 'CN=dave') { $fails += 'DC: an account that was not locked was unlocked' }
if (-not ($script:Said -match '^OK Unlocked README account carol')) { $fails += "DC: no unlock line for carol: $($script:Said -join ' | ')" }

$script:Unlocked = @(); $script:Said = @(); $CheckOnly = $true; Test-DcAccounts; $CheckOnly = $false   # -Verify
if ($script:Unlocked) { $fails += 'DC: -Verify unlocked an account' }
if (-not ($script:Said -match '^WARN README account carol is locked out')) { $fails += "DC: -Verify does not report carol: $($script:Said -join ' | ')" }
$run = Get-Content -Raw (Join-Path (Split-Path $Toolkit) 'CP-Run.ps1')
if ($run -notmatch '(?s)if \(\$Verify\) \{.*?\$CheckOnly = \$true.*?Invoke-FinalCheck') { $fails += '-Verify does not tell the final check to change nothing' }

if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'README accounts locked during the run: unlocked by the last check (workstation and domain controller)'
