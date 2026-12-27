# Check of Set-SecurityOptions in CyberPatriot-Toolkit.ps1 with the config's SmbServer values: the README's idle disconnect
# replaces the toolkit's 15 minutes (registry, local security database and SMB server) and encryption, refusing unencrypted
# clients and SMB1 access auditing are on unless the README says otherwise; a README false wins.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SmbReadmeValues.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-SecurityOptions', 'Get-ReadmeMinutes', 'Get-SmbReadmeIdle', 'Get-SmbIdleMinutes', 'Set-ReadmeSmbServer') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$script:Did = [Collections.Generic.List[string]]::new()
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("reg $Name=$Value") }
function Set-SecPolicy([hashtable]$Settings, $Section) { foreach ($k in $Settings.Keys) { $script:Did.Add("secpol [$Section] $k=$($Settings[$k])") } }
function Set-SmbServerConfiguration { $a = @(); for ($i = 0; $i -lt $args.Count; $i++) { if ("$($args[$i])" -match '^-(\w+):?$' -and $Matches[1] -notin 'Force', 'ErrorAction') { $a += "$($Matches[1])=$($args[$i + 1])" } }; $script:Did.Add("smb $($a -join ' ')") }
foreach ($n in 'Say', 'Ok', 'Warn', 'Info', 'Head', 'Disable-WeakSchannelCiphers', 'Set-SchannelProtocols', 'Set-HttpSysLimits', 'Set-BaselineOptions', 'Sync-PolFiles', 'Sync-PolFile', 'Remove-BadPolEntries', 'New-Item', 'New-ItemProperty', 'Remove-ItemProperty') { Set-Item "function:$n" { } }
function Get-ItemProperty { }; function Get-ChildItem { }; function Get-PolFiles { @{} }; function Ask { $false }; function CanDestroy { $false }
$IsDC = $false
function Invoke-Options($Smb) { $script:Did.Clear(); $script:Cfg = @{ CriticalServices = @(); SmbServer = $Smb; DisableOneDrive = $false }; Set-SecurityOptions; $script:Did -join ' | ' }
$got = Invoke-Options @{ AutoDisconnect = 65535; EncryptData = $true; RejectUnencryptedAccess = $true; AuditSmb1Access = $true }
foreach ($w in 'reg AutoDisconnect=65535', 'secpol [Registry Values] MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\AutoDisconnect=4,65535',
    'smb AutoDisconnectTimeout=65535', 'smb EncryptData=True', 'smb RejectUnencryptedAccess=True', 'smb AuditSmb1Access=True') {
    if (-not $got.Contains($w)) { throw "README values: missing '$w' in: $got" } }
if ($got -like '*AutoDisconnect=15*') { throw "README values: the 15 minutes are still set: $got" }
$got = Invoke-Options @{}
if ($got -notlike '*reg AutoDisconnect=15*' -or $got -match 'secpol|AutoDisconnectTimeout|(EncryptData|RejectUnencryptedAccess|AuditSmb1Access)=False') { throw "without SmbServer: $got" }
foreach ($w in 'smb EncryptData=True', 'smb RejectUnencryptedAccess=True', 'smb AuditSmb1Access=True') { if (-not $got.Contains($w)) { throw "without SmbServer the baseline misses '$w': $got" } }
$got = Invoke-Options @{ RejectUnencryptedAccess = $false }
if ($got -notlike '*reg AutoDisconnect=15*' -or $got -notlike '*smb RejectUnencryptedAccess=False*' -or $got -like '*RejectUnencryptedAccess=True*' -or $got -notlike '*smb EncryptData=True*') { throw "one value: $got" }
# The README's number as written there, with its unit or a thousands comma, still wins over the 15 minutes.
foreach ($v in '65535 minutes', '65,535', ' 65535') {
    $got = Invoke-Options @{ AutoDisconnect = $v }
    if (-not $got.Contains('reg AutoDisconnect=65535') -or -not $got.Contains('smb AutoDisconnectTimeout=65535') -or $got -like '*AutoDisconnect=15*') { throw "README value '$v': $got" } }
# Hours and days become minutes; a unit the toolkit does not know is warned about (its number is taken as minutes).
function Warn($m) { $script:Did.Add("warn $m") }
foreach ($c in @(@('2 hours', 120), @('1 day', 1440), @('90 min', 90), @('1.5 hours', 90), @('3 fortnights', 3))) {
    $got = Invoke-Options @{ AutoDisconnect = $c[0] }
    if (-not $got.Contains("reg AutoDisconnect=$($c[1])") -or -not $got.Contains("smb AutoDisconnectTimeout=$($c[1])")) { throw "README value '$($c[0])' should give $($c[1]) minutes: $got" }
    $warned = $got -match 'warn [^|]*unit'
    if (($c[0] -eq '3 fortnights') -ne $warned) { throw "README value '$($c[0])': warning wrong: $got" } }
'SMB server: the README''s idle disconnect, encryption and SMB1 auditing are set and not overridden'
