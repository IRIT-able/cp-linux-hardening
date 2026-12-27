# Check two settings the old run left alone: the weak SCHANNEL ciphers are switched off under their own key names (one key
# "RC4 128/128", not "RC4 128" with a sub-key "128"), as DWord 0; and a DNS server stops caching answers it did not ask for
# (cache pollution protection), also when that is the only DNS finding. Runs off Windows too (stand-ins; changes nothing).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-WeakCiphersDnsCache.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'),
      [string]$Extras = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
$fails = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Disable-WeakSchannelCiphers', 'Test-KeptCipher', 'Get-KeptSchannel', 'Set-DnsHardening') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { $fails += "no $n" } else { . ([scriptblock]::Create($f.Extent.Text)) }
}
$v = $ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$WeakSchannelCiphers' }, $true)
if ($v) { . ([scriptblock]::Create($v.Extent.Text)) } else { $fails += 'no $WeakSchannelCiphers list' }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }

$script:Warned = @(); $script:Keys = @{}
function Ok { }
function Warn($m) { $script:Warned += $m }
function Open-LmSubKey([string]$SubKey) {
    $o = [pscustomobject]@{ Path = $SubKey }
    $o | Add-Member ScriptMethod SetValue { param($n, $val, $kind) $script:Keys[$this.Path] = @{ Name = $n; Value = $val; Kind = "$kind" } }
    $o | Add-Member ScriptMethod GetValue { param($n) $script:Keys[$this.Path].Value }
    $o | Add-Member ScriptMethod Close { }
    $o
}
Disable-WeakSchannelCiphers
$base = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\'
foreach ($c in 'RC4 128/128', 'RC4 40/128', 'RC4 56/128', 'Triple DES 168') {
    $k = $script:Keys["$base$c"]
    if (-not $k) { $fails += "cipher $c was not written under its own key" }
    elseif ($k.Name -ne 'Enabled' -or "$($k.Value)" -ne '0' -or $k.Kind -ne 'DWord') { $fails += "cipher ${c}: got $($k.Name) = $($k.Value) ($($k.Kind)), want Enabled = 0 (DWord)" }
}
# Diffie-Hellman keys shorter than 2048 bits refused (server and client side); a stronger value is kept
$dh = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman'
$k = $script:Keys[$dh]
if (-not $k -or "$($k.Value)" -ne '2048') { $fails += "Diffie-Hellman minimum key length: got $($k.Name) = $($k.Value), want 2048" }
$script:Keys[$dh] = @{ Name = 'ServerMinKeyBitLength'; Value = 4096; Kind = 'DWord' }; Disable-WeakSchannelCiphers
if ("$($script:Keys[$dh].Value)" -ne '4096') { $fails += 'a stronger Diffie-Hellman minimum (4096) was lowered' }
if ($script:Warned) { $fails += "warned without cause: $($script:Warned -join ' / ')" }
# the old run never got here: the cipher step must be called by the run, not only defined
if ((Get-Content -LiteralPath $Toolkit -Raw) -notmatch '(?m)^\s+Disable-WeakSchannelCiphers\b') { $fails += 'the run never calls Disable-WeakSchannelCiphers' }

# DNS: no zone needs a change, only the cache takes unasked answers
$script:Pollution = $false; $script:SetCalls = 0
function Get-DnsServerZone { @() }
function Set-DnsServerPrimaryZone { }
function Get-DnsServerCache { [pscustomobject]@{ EnablePollutionProtection = $script:Pollution } }
function Set-DnsServerCache { param([bool]$PollutionProtection, $ErrorAction) $script:SetCalls++; $script:Pollution = $PollutionProtection }
Set-DnsHardening
if (-not $script:Pollution) { $fails += 'DNS cache pollution protection was left off' }
Set-DnsHardening
if ($script:SetCalls -ne 1) { $fails += "pollution protection set again when already on ($script:SetCalls calls)" }
$x = Get-Content -LiteralPath $Extras -Raw
if ($x -notmatch "cache pollution protection off") { $fails += 'the DnsZones finding does not report the cache when it is the only DNS problem' }

if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'PASS: weak SCHANNEL ciphers off under their own key names; DNS cache pollution protection turned on'
