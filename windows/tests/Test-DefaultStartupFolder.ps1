# Check of Get-ExtraStartupRedirect (CP-Extras.ps1) with stand-in registry keys: a profile's Startup folder moved to a shared
# folder is found (read without expanding %USERPROFILE%) and set back to the Windows path; the normal values are left alone.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DefaultStartupFolder.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ExtrasFile, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-ExtraStartupRedirect' }, $true) | Select-Object -First 1
if (-not $f) { throw 'Get-ExtraStartupRedirect not found' }; . ([scriptblock]::Create($f.Extent.Text))
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$StartupFolderDefault' }, $false)) { . ([scriptblock]::Create($a.Extent.Text)) }
$Default = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
if ($StartupFolderDefault -ne $Default) { throw "default Startup path: $StartupFolderDefault" }
function New-Key($v) { $o = [pscustomobject]@{ V = $v }; $o | Add-Member ScriptMethod GetValue { param($n, $d, $opt) if ($opt -ne 'DoNotExpandEnvironmentNames') { throw 'value read expanded' }; $this.V }; $o }
function Get-Item { param($Path, $ErrorAction) $script:Keys[($Path -split '\\Explorer\\')[-1]] }
# planted: User Shell Folders moved to ProgramData, legacy Shell Folders to another user's folder
$script:Keys = @{ 'User Shell Folders' = (New-Key 'C:\ProgramData\Shop\Startup'); 'Shell Folders' = (New-Key 'C:\Users\Public\Startup') }
$r = @(Get-ExtraStartupRedirect 'Registry::HKEY_USERS\T')
if ($r.Count -ne 2) { throw "planted: $($r.Count) found" }
if ($r[0].Safe -ne $Default -or $null -ne $r[1].Safe) { throw 'User Shell Folders must be set back to the Windows path, Shell Folders removed' }
# normal: the unexpanded Windows value, %APPDATA%, and the expanded legacy value of a profile
$script:Keys = @{ 'User Shell Folders' = (New-Key $Default); 'Shell Folders' = (New-Key 'C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') }
if (@(Get-ExtraStartupRedirect 'Registry::HKEY_USERS\T').Count) { throw 'a normal Startup folder was flagged' }
$script:Keys = @{ 'User Shell Folders' = (New-Key '%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup') }
if (@(Get-ExtraStartupRedirect 'Registry::HKEY_USERS\T').Count) { throw '%APPDATA% Startup folder was flagged' }
$script:Keys = @{ 'Shell Folders' = (New-Key 'C:\WINDOWS\system32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') }
if (@(Get-ExtraStartupRedirect 'Registry::HKEY_USERS\.DEFAULT').Count) { throw 'the logon screen profile was flagged' }
$script:Keys = @{ 'User Shell Folders' = (New-Key '%USERPROFILE%\..\Public\Startup') }
$r = @(Get-ExtraStartupRedirect 'Registry::HKEY_USERS\T')
if ($r.Count -ne 1) { throw 'a path leading out of the profile was not found' }
if ($r[0].Type -ne 'ExpandString') { throw 'the value must be written back as an expandable string' }
'Default profile Startup folder: moved folders found and set back, normal ones left'
