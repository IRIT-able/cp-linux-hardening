# Check of Remove-SignInHiddenEntries in CyberPatriot-Toolkit.ps1 with a stand-in registry key: the Winlogon SpecialAccounts\UserList
# entry (kept off the logon screen) of an account the run removed, and one naming an account that no longer exists, are taken
# out and named; entries of existing accounts stay, and nothing goes when the account list could not be read. Invoke-UserAudit calls it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SignInHiddenEntries.ps1   (no admin rights; the registry exists only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Remove-SignInHiddenEntries' }, $true)
if (-not $f) { throw 'Remove-SignInHiddenEntries not found' }; . ([scriptblock]::Create($f.Extent.Text))
$ua = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Invoke-UserAudit' }, $true)
if ("$($ua.Extent.Text)" -notmatch 'Remove-SignInHiddenEntries \$removed') { throw 'Invoke-UserAudit does not take out the entries of removed accounts' }
$script:Out = [Collections.Generic.List[string]]::new(); function Ok($m) { $script:Out.Add("+ $m") }; function Warn($m) { $script:Out.Add("! $m") }
function Get-Item { [CmdletBinding()] param($LiteralPath) if ($LiteralPath -like '*\SpecialAccounts\UserList') { $o = [pscustomobject]@{}; $o | Add-Member ScriptMethod GetValueNames { @($script:Values.Keys) }; $o } }
function Remove-ItemProperty { [CmdletBinding()] param($LiteralPath, $Name) $script:Values.Remove($Name) }
function New-Values { $script:Values = [ordered]@{ 'Bob' = 0; 'alice' = 0; 'olduser' = 0; 'carol' = 1 } }
New-Values; Remove-SignInHiddenEntries @('bob') @('alice', 'carol', 'Administrator')
if (@($script:Values.Keys) -join ',' -ne 'alice,carol') { throw "left: $(@($script:Values.Keys) -join ',')" }
if (-not ($script:Out -match 'of Bob .*removed') -or -not ($script:Out -match 'of olduser .*no account')) { throw "not named: $($script:Out -join ' | ')" }
New-Values; Remove-SignInHiddenEntries @('bob') @()
if ($script:Values.Count -ne 4) { throw 'entries removed although the account list was empty' }
'Sign-in screen entries: the removed and the missing accounts taken out, the others stay'
