# Check of Set-SchannelProtocols in CyberPatriot-Toolkit.ps1: without a config the server side of SSL 2.0 / 3.0 and TLS 1.0 / 1.1
# is turned off; a protocol in KeepProtocols stays on (server and client) and the run prints "Kept <protocol> (config)";
# a cipher in KeepProtocols is kept by Disable-WeakSchannelCiphers' list check.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-KeepProtocols.ps1   (no admin rights; the registry exists only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-SchannelProtocols', 'Get-KeptSchannel', 'Test-KeptCipher') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { [Console]::Out.WriteLine("FAILED: no function $n"); exit 1 } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$script:Reg = @{}; $script:Out = [Collections.Generic.List[string]]::new()
function Ok($m) { $script:Out.Add("+ $m") }; function Warn($m) { $script:Out.Add("! $m") }
function Set-Reg($Path, $Name, $Value, $Label) { $script:Reg["$Path\$Name"] = $Value }
$p = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
function Assert($Ok, [string]$What) { if (-not $Ok) { throw "$What (registry: $(($script:Reg.Keys | Sort-Object | ForEach-Object { "$_=$($script:Reg[$_])" }) -join '; ') | $($script:Out -join ' | '))" } }
$Cfg = @{}; Set-SchannelProtocols
Assert ($script:Reg["$p\TLS 1.1\Server\Enabled"] -eq 0 -and $script:Reg["$p\TLS 1.0\Server\Enabled"] -eq 0 -and $script:Reg["$p\SSL 3.0\Server\Enabled"] -eq 0) 'without the key TLS 1.1, TLS 1.0 or SSL 3.0 stays on'
$script:Reg = @{}; $script:Out.Clear(); $Cfg = @{ KeepProtocols = @('TLSv1.1') }; Set-SchannelProtocols
Assert ($script:Reg["$p\TLS 1.1\Server\Enabled"] -eq 1 -and $script:Reg["$p\TLS 1.1\Client\Enabled"] -eq 1 -and $script:Reg["$p\TLS 1.1\Server\DisabledByDefault"] -eq 0) 'a kept TLS 1.1 is not left on'
Assert ($script:Reg["$p\TLS 1.0\Server\Enabled"] -eq 0) 'keeping TLS 1.1 also kept TLS 1.0'
Assert (@($script:Out) -contains '+ Kept TLS 1.1 (config)') 'the run does not say it kept TLS 1.1'
$Cfg = @{ KeepProtocols = @('3DES', 'RC4') }
Assert ((Test-KeptCipher 'Triple DES 168') -and (Test-KeptCipher 'RC4 40/128') -and -not (Test-KeptCipher 'DES 56/56')) 'a kept cipher is not matched'
'KeepProtocols: kept protocols and ciphers stay on, the rest go off'
