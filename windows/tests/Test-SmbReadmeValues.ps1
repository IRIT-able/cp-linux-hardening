# Check of Set-SecurityOptions in CyberPatriot-Toolkit.ps1 with the config's SmbServer values: the README's idle disconnect
# replaces the toolkit's 15 minutes (registry, local security database and SMB server) and encryption, refusing unencrypted
# clients and SMB1 access auditing are turned on when the README asks; without SmbServer nothing changes.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SmbReadmeValues.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-SecurityOptions', 'Get-SmbIdleMinutes', 'Set-ReadmeSmbServer') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$script:Did = [Collections.Generic.List[string]]::new()
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("reg $Name=$Value") }
function Set-SecPolicy([hashtable]$Settings, $Section) { foreach ($k in $Settings.Keys) { $script:Did.Add("secpol [$Section] $k=$($Settings[$k])") } }
function Set-SmbServerConfiguration { $a = @(); for ($i = 0; $i -lt $args.Count; $i++) { if ("$($args[$i])" -match '^-(\w+):?$' -and $Matches[1] -notin 'Force', 'ErrorAction') { $a += "$($Matches[1])=$($args[$i + 1])" } }; $script:Did.Add("smb $($a -join ' ')") }
foreach ($n in 'Say', 'Ok', 'Warn', 'Info', 'Head', 'Disable-WeakSchannelCiphers', 'Set-BaselineOptions', 'Sync-PolFiles', 'Remove-BadPolEntries', 'New-Item', 'New-ItemProperty', 'Remove-ItemProperty') { Set-Item "function:$n" { } }
function Get-ItemProperty { }; function Get-ChildItem { }; function Get-PolFiles { @{} }; function Ask { $false }; function CanDestroy { $false }
$IsDC = $false
function Invoke-Options($Smb) { $script:Did.Clear(); $script:Cfg = @{ CriticalServices = @(); SmbServer = $Smb; DisableOneDrive = $false }; Set-SecurityOptions; $script:Did -join ' | ' }
$got = Invoke-Options @{ AutoDisconnect = 65535; EncryptData = $true; RejectUnencryptedAccess = $true; AuditSmb1Access = $true }
foreach ($w in 'reg AutoDisconnect=65535', 'secpol [Registry Values] MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\AutoDisconnect=4,65535',
    'smb AutoDisconnectTimeout=65535', 'smb EncryptData=True', 'smb RejectUnencryptedAccess=True', 'smb AuditSmb1Access=True') {
    if (-not $got.Contains($w)) { throw "README values: missing '$w' in: $got" } }
if ($got -like '*AutoDisconnect=15*') { throw "README values: the 15 minutes are still set: $got" }
$got = Invoke-Options @{}
if ($got -notlike '*reg AutoDisconnect=15*' -or $got -match 'EncryptData|RejectUnencrypted|AuditSmb1|secpol') { throw "without SmbServer: $got" }
$got = Invoke-Options @{ RejectUnencryptedAccess = $false }
if ($got -notlike '*reg AutoDisconnect=15*' -or $got -notlike '*smb RejectUnencryptedAccess=False*' -or $got -match 'EncryptData') { throw "one value: $got" }
'SMB server: the README''s idle disconnect, encryption and SMB1 auditing are set and not overridden'
