# Check of Set-SecurityOptions in CyberPatriot-Toolkit.ps1 for HTTP.sys: URLs with restricted characters are refused again
# (AllowRestrictedChars 0) next to the hidden Server header.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HttpSysRestrictedChars.ps1   (no admin rights; stand-ins, changes nothing)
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
$got = Invoke-Options @{}
foreach ($w in 'reg DisableServerHeader=2', 'reg AllowRestrictedChars=0') { if (-not $got.Contains($w)) { throw "missing '$w' in: $got" } }
'HTTP.sys: restricted characters in URLs refused'
