# Check of Set-RdpLimits in CyberPatriot-Toolkit.ps1: without README values idle sessions end after 30 minutes, drives are not
# redirected, Restricted Admin sign-ins are refused and the RDP client of the current account and of every new account (Default
# profile) warns on a server it cannot verify; README values (RdpSettings) for idle and disconnected sessions, clipboard, drives,
# Restricted Admin and the client check win, hours become minutes. One session for each user is set in the policy and the Terminal
# Server key; a Shadow value without consent (2, 4) goes back to 1, and README ShadowConsent writes 1 in the policy and RDP-Tcp.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RdpLimits.ps1   (no admin rights; the registry exists only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-RdpLimits', 'Get-ReadmeMinutes') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$script:Reg = @{}; $script:Out = [Collections.Generic.List[string]]::new()
function Ok($m) { $script:Out.Add("+ $m") }; function Warn($m) { $script:Out.Add("! $m") }
function Set-Reg($Path, $Name, $Value, $Label) { $script:Reg["$Path\$Name"] = $Value }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) "$Path$LiteralPath" -like '*NTUSER.DAT' }
function Use-UserHive($File, [scriptblock]$Do) { & $Do 'HKU\Default' }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) if ($script:Reg.ContainsKey("$Path\$Name")) { [pscustomobject]@{ $Name = $script:Reg["$Path\$Name"] } } }
function New-Item { [CmdletBinding()] param([Parameter(Position = 0)]$Path, [switch]$Force) }
function New-ItemProperty { [CmdletBinding()] param($LiteralPath, $Name, $Value, $PropertyType, [switch]$Force) $script:Reg["$LiteralPath\$Name"] = $Value }
function Get-Rdp([string]$Name) { $script:Reg["HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\$Name"] }
function Assert($Ok, [string]$What) { if (-not $Ok) { throw "$What (registry: $(($script:Reg.Keys | Sort-Object | ForEach-Object { "$_=$($script:Reg[$_])" }) -join '; ') | $($script:Out -join ' | '))" } }
$client = 'Software\Microsoft\Terminal Server Client\AuthenticationLevelOverride'
# no README values: the safe defaults
$Cfg = @{ RdpSettings = @{} }; Set-RdpLimits
Assert ((Get-Rdp MaxIdleTime) -eq 1800000 -and (Get-Rdp fDisableCdm) -eq 1) 'idle limit or drive redirection default'
Assert ($null -eq (Get-Rdp MaxDisconnectionTime) -and $null -eq (Get-Rdp fDisableClip)) 'a value the README did not ask for was set'
Assert ($script:Reg['HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\DisableRestrictedAdmin'] -eq 1) 'Restricted Admin is not refused'
Assert ($script:Reg["HKCU:\$client"] -eq 2 -and $script:Reg["HKU\Default\$client"] -eq 2) 'the RDP client of this account or of new accounts does not warn'
# README values win
$script:Reg = @{}; $Cfg = @{ RdpSettings = @{ IdleMinutes = 15; DisconnectedMinutes = '2 hours'; NoClipboard = $true; NoDriveRedirection = $false; RestrictedAdmin = $true; ClientServerAuth = 'refuse' } }; Set-RdpLimits
Assert ((Get-Rdp MaxIdleTime) -eq 900000 -and (Get-Rdp MaxDisconnectionTime) -eq 7200000) 'README idle or disconnected limit'
Assert ((Get-Rdp fDisableClip) -eq 1 -and (Get-Rdp fDisableCdm) -eq 0) 'README clipboard or drive redirection'
Assert ($script:Reg['HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\DisableRestrictedAdmin'] -eq 0) 'README Restricted Admin'
Assert ($script:Reg["HKCU:\$client"] -eq 1 -and $script:Reg["HKU\Default\$client"] -eq 1) 'README client check'
$script:Reg = @{}; $Cfg = @{ RdpSettings = @{ NoClipboard = $false; ClientServerAuth = 'sometimes' } }; Set-RdpLimits
Assert ((Get-Rdp fDisableClip) -eq 0 -and $script:Reg["HKCU:\$client"] -eq 2 -and ($script:Out -match "ClientServerAuth 'sometimes'")) 'clipboard allowed, or an unknown client value not warned about'
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $tcp = "$ts\WinStations\RDP-Tcp"
# one session for each user: a 0 in the Terminal Server key goes back to Windows' 1, the policy is written too
$script:Reg = @{ "$ts\fSingleSessionPerUser" = 0 }; $Cfg = @{ RdpSettings = @{} }; Set-RdpLimits
Assert ($script:Reg["$ts\fSingleSessionPerUser"] -eq 1 -and (Get-Rdp fSingleSessionPerUser) -eq 1) 'one session for each user'
# Shadow without consent (2 = control, 4 = view) goes back to 1 without a README sentence; 0, 1 and 3 stay; nothing is added
$script:Reg = @{ "$tcp\Shadow" = 2; 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Shadow' = 4 }; Set-RdpLimits
Assert ($script:Reg["$tcp\Shadow"] -eq 1 -and (Get-Rdp Shadow) -eq 1) 'a Shadow value without consent was left'
$script:Reg = @{ "$tcp\Shadow" = 3 }; Set-RdpLimits
Assert ($script:Reg["$tcp\Shadow"] -eq 3 -and $null -eq (Get-Rdp Shadow)) 'a Shadow value with consent was changed, or the policy added without the README'
# README: no one may take over a session without consent -> Shadow 1 in the policy and in RDP-Tcp
$script:Reg = @{ "$tcp\Shadow" = 3 }; $Cfg = @{ RdpSettings = @{ ShadowConsent = $true } }; Set-RdpLimits
Assert ($script:Reg["$tcp\Shadow"] -eq 1 -and (Get-Rdp Shadow) -eq 1) 'README ShadowConsent: Shadow 1 not set in both keys'
'RDP limits: idle, disconnected, clipboard, drives, Restricted Admin, the client check, one session, shadowing with consent, README values first'
