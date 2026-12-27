# Check of Repair-HostsFile in CyberPatriot-Toolkit.ps1 with the README's text (config ReadmePath, or a .url shortcut to a file): a
# hosts line whose address the README names, or whose name it names while the address is on this network, is kept with a warning;
# a name the README names that is sent to an address outside the network is still removed with a warning; a name inside a longer
# word or only a part of a name keeps nothing; a second run rewrites nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReadmeHosts.ps1   (no admin rights; works on files in the temp folder)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Repair-HostsFile', 'Test-KeptHostsLine', 'Get-ReadmeText', 'Get-ReadmeHostsReason') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-readmehosts-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
$script:Out = [Collections.Generic.List[string]]::new()
function Say($m) { $script:Out.Add("$m") }; function Warn($m) { $script:Out.Add("[!] $m") }; function Ok($m) { $script:Out.Add("[+] $m") }
function Ask { $true }; function ipconfig { }
function New-Item { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $ItemType, [switch]$Force) }
function Join-Path($a, $b) { [IO.Path]::Combine($Tmp, ($b -replace '[\\/]', '_')) }
try {
    $readme = [IO.Path]::Combine($Tmp, 'README.html')
    [IO.File]::WriteAllText($readme, "<html><body><h2>Network</h2><p>Staff print through <b>printer1.example</b>; the backup box answers at 203.0.113.20.</p><p>Use portal.example for time sheets.</p><p>Visit www.bank.example to pay.</p><script>var x = 'hidden.example';</script></body></html>")
    $h = [IO.Path]::Combine($Tmp, 'hosts')
    $hosts = "127.0.0.1 localhost`r`n10.0.0.7 printer1.example`r`n203.0.113.20 backup`r`n192.168.1.9 portal.example`r`n198.51.100.66 www.bank.example`r`n10.0.0.8 printer1.example.evil`r`n10.0.0.9 example`r`n10.0.0.10 hidden.example`r`n"
    [IO.File]::WriteAllText($h, $hosts)
    $script:ReadmeText = $null; $script:Cfg = @{ KeepHosts = @(); ReadmePath = $readme }
    Repair-HostsFile $h; $t = [IO.File]::ReadAllText($h)
    foreach ($w in '(?m)^10\.0\.0\.7 printer1\.example\r?$', '(?m)^203\.0\.113\.20 backup\r?$', '(?m)^192\.168\.1\.9 portal\.example\r?$') { if ($t -notmatch $w) { throw "a line the README names is gone ($w): $t" } }
    if ($t -match 'bank|evil|10\.0\.0\.9|hidden') { throw "a line the README does not keep stayed: $t" }
    if (-not ($Out -match '^\[!\] hosts: kept, the README names printer1\.example') -or -not ($Out -match '^\[!\] hosts: kept, the README names its address 203\.0\.113\.20')) { throw "the kept lines are not warned about: $($Out -join ' | ')" }
    if (-not ($Out -match '^\[!\] hosts: the README names www\.bank\.example, but .*outside this network - removed')) { throw "a README name sent outside the network is not warned about: $($Out -join ' | ')" }
    $before = [IO.File]::ReadAllText($h); $Out.Clear(); Repair-HostsFile $h
    if ([IO.File]::ReadAllText($h) -cne $before -or ($Out -match '^\[\+\]')) { throw "a second run rewrote the file: $($Out -join ' | ')" }
    # the README as a desktop shortcut to a file on this computer, found without ReadmePath
    $url = [IO.Path]::Combine($Tmp, 'README.url'); [IO.File]::WriteAllText($url, "[InternetShortcut]`r`nURL=file:///$(($readme -replace "\\", "/").TrimStart("/"))`r`n")
    $script:ReadmeText = $null; $script:Cfg = @{ ReadmePath = $url }
    if ((Get-ReadmeText) -notmatch 'printer1\.example' -or (Get-ReadmeText) -match '<b>|hidden\.example') { throw "the README behind a shortcut is not read as text: $(Get-ReadmeText)" }
    # no README text: everything but localhost goes, as before
    $script:ReadmeText = ''; $script:Cfg = @{}; [IO.File]::WriteAllText($h, $hosts); Repair-HostsFile $h
    if ([IO.File]::ReadAllText($h) -match 'example|backup') { throw "without README text a line stayed: $([IO.File]::ReadAllText($h))" }
} finally { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
'README hosts: lines whose host or address the README names stay with a warning, a planted redirect still goes'
