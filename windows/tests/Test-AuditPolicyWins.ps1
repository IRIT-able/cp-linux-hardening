# Check of Full-Audit.ps1's RDP, Remote Assistance and WinRM lines: the value in force decides (a policy over the local value, the
# WinRM service's own answer without a policy), and nothing is called ok that could not be asked.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditPolicyWins.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Chk', 'ChkPol', 'WinrmValue') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$rdp = [regex]::Match($src, "(?ms)^Chk '[^']+' fDenyTSConnections.*?(?=^Chk '[^']+' fAllowUnsolicited)")
$wrm = [regex]::Match($src, "(?ms)^(# WinRM: |Chk '[^']+WinRM\\Service').*?(?=^Chk '[^']+' AlwaysInstallElevated)")
$on = [regex]::Match($src, '(?ms)^(\$rdPol = [^\n]+\n)?W "  Remote Desktop: [^\n]+')
if (-not ($rdp.Success -and $wrm.Success -and $on.Success)) { throw 'RDP or WinRM block not found in Full-Audit.ps1' }
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Reg($path, $name) { $script:reg["$(($path -split '\\')[-1])|$name"] }
function Get-Service { [pscustomobject]@{ Status = $script:winrmState } }
function Get-LocalGroupMember { }
function winrm { if ("$args" -match 'client') { $script:client } else { $script:service } }
function Run([string]$Code) { $script:out = @(); $script:flags = @(); . ([scriptblock]::Create($Code)) }

# local values safe, policy unsafe
$local = @{ 'RDP-Tcp|UserAuthentication' = 1; 'RDP-Tcp|SecurityLayer' = 2; 'RDP-Tcp|MinEncryptionLevel' = 3; 'RDP-Tcp|PortNumber' = 3389; 'Terminal Server|fDenyTSConnections' = 1; 'Terminal Server|fAllowToGetHelp' = 0 }
$script:reg = $local + @{ 'Terminal Services|UserAuthentication' = 0; 'Terminal Services|SecurityLayer' = 0; 'Terminal Services|MinEncryptionLevel' = 1; 'Terminal Services|Shadow' = 2; 'Terminal Services|fDenyTSConnections' = 0; 'Terminal Services|fAllowToGetHelp' = 1 }
Run $rdp.Value
$got = @($script:flags | ForEach-Object { if ($_ -match 'Terminal Services\\(\w+) = ') { $matches[1] } }) -join ','
if ($got -ne 'UserAuthentication,SecurityLayer,MinEncryptionLevel,Shadow,fAllowToGetHelp') { throw "policy values flagged: '$got'" }
Run $on.Value; if ("$($script:out)" -notmatch 'Remote Desktop: ON \(set by policy\)') { throw "Remote Desktop: $($script:out)" }
# no policy: the local values decide
$script:reg = $local.Clone(); $script:reg['RDP-Tcp|UserAuthentication'] = 0
Run $rdp.Value; if ($script:flags.Count -ne 1 -or $script:flags[0] -notmatch 'RDP-Tcp\\UserAuthentication = ''0''') { throw "local values: $($script:flags -join ' | ')" }
Run $on.Value; if ("$($script:out)" -notmatch 'Remote Desktop: off$') { throw "Remote Desktop: $($script:out)" }

# WinRM without a policy
$script:reg = @{}; $script:winrmState = 'Running'
$script:service = 'Service', '    RootSDDL = O:NSG:BAD:P', '    AllowUnencrypted = true', '    Auth', '        Basic = true', '        Kerberos = true'
$script:client = 'Client', '    AllowUnencrypted = false', '    Auth', '        Basic = false [Source="GPO"]', '    TrustedHosts = *'
Run $wrm.Value
if ($script:flags.Count -ne 3 -or $script:flags[0] -notmatch '^WinRM no Basic auth .*= true' -or $script:flags[1] -notmatch '^WinRM no unencrypted .*= true' -or $script:flags[2] -notmatch 'TrustedHosts = \*') { throw "WinRM: $($script:flags -join ' | ')" }
$script:client = 'Client', '    AllowUnencrypted = false', '        Basic = false', '    TrustedHosts'; $script:service = 'Service', '    AllowUnencrypted = false', '        Basic = false'
Run $wrm.Value; if ($script:flags -or @($script:out -match '^  ok  ').Count -ne 4) { throw "WinRM safe: $($script:flags + $script:out -join ' | ')" }
$script:client = @('    TrustedHosts = [::1], 192.0.2.7 [Source="GPO"]'); Run $wrm.Value; if (-not ($script:flags -match 'TrustedHosts = \[::1\], 192\.0\.2\.7 \(')) { throw "TrustedHosts: $($script:flags -join ' | ')" }
$script:winrmState = 'Stopped'; Run $wrm.Value; if ($script:flags -or ($script:out -match '^  ok  ') -or @($script:out -match 'not checked').Count -ne 4) { throw "WinRM stopped: $($script:out -join ' | ')" }
$script:reg = @{ 'Service|AllowBasic' = 1; 'Service|AllowUnencryptedTraffic' = 0 }; Run $wrm.Value; if ($script:flags.Count -ne 1 -or $script:flags[0] -notmatch 'Service\\AllowBasic') { throw "WinRM policy: $($script:flags -join ' | ')" }
'Full-Audit RDP, Remote Assistance and WinRM: the value in force is judged; what could not be asked is not called ok'
