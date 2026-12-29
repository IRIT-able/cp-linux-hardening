# Check of the UpdateApps step in CyberPatriot-Toolkit.ps1 with Firefox ESR: an installed ESR (config 'Firefox', 'Mozilla.Firefox'
# or 'Firefox ESR') is updated as Mozilla.Firefox.ESR from the ESR download with the ESR version; the release channel still gets its
# own; an update that fails says NOT UPDATED with the reason. Offline: the web, the installer and the installed programs are stand-ins.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-UpdateFirefoxEsr.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Resolve-AppId', 'Update-NamedApps', 'Install-Direct', 'Get-InstalledVersion', 'Test-Newer') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$AppIdAliases', '$DirectApps')) { . ([scriptblock]::Create($s.Extent.Text)) } }
$script:Did = [Collections.Generic.List[string]]::new(); $fails = @()
function Ok($m) { $script:Did.Add("+ $m") }; function Warn($m) { $script:Did.Add("! $m") }; function Info($m) { $script:Did.Add("i $m") }; function Say($m, $c) { $script:Did.Add("= $m") }
function Remove-ItemProperty { }
function Get-Service { }
function Get-Command { [CmdletBinding()] param([Parameter(Position = 0)]$Name) }   # no winget
function Get-Installed { $script:Apps }
function Invoke-RestMethod($Uri) { $script:Did.Add("api $Uri"); [pscustomobject]@{ LATEST_FIREFOX_VERSION = '140.0'; FIREFOX_ESR = '128.12.0esr'; LATEST_THUNDERBIRD_VERSION = '140.0' } }
function Install-FromUrl($Label, [string[]]$Urls, $File, $Arguments, $Proc) { $script:Did.Add("install $Label $($Urls -join ' ')"); $script:InstallOk }
$oldTemp = $env:TEMP; if (-not $env:TEMP) { $env:TEMP = [IO.Path]::GetTempPath() }
function Test-Run([string]$Name, $Apps, [bool]$InstallOk = $true) { $script:Apps = $Apps; $script:InstallOk = $InstallOk; $script:Did.Clear(); Update-NamedApps @($Name) }
try {
    $esr = @([pscustomobject]@{ DisplayName = 'Mozilla Firefox ESR (x64 en-US)'; DisplayVersion = '128.5.0' })
    foreach ($n in 'Firefox', 'Mozilla.Firefox', 'Firefox ESR') {
        Test-Run $n $esr
        if (-not ($script:Did -match '^install firefox ESR .*product=firefox-esr-latest-ssl')) { $fails += "${n}: the ESR is not updated from the ESR download: $($script:Did -join ' | ')" }
        if (-not ($script:Did -match '^\+ firefox ESR has been updated to 128\.12\.0esr \(was 128\.5\.0\)')) { $fails += "${n}: not the ESR version: $($script:Did -join ' | ')" }
    }
    Test-Run 'Mozilla.Firefox' @([pscustomobject]@{ DisplayName = 'Mozilla Firefox ESR (x64 en-US)'; DisplayVersion = '128.12.0' })
    if ($script:Did -match '^install' -or -not ($script:Did -match '\[=\] firefox ESR 128\.12\.0 is already the latest')) { $fails += "a current ESR is left: $($script:Did -join ' | ')" }
    Test-Run 'Mozilla.Firefox' @([pscustomobject]@{ DisplayName = 'Mozilla Firefox (x64 en-US)'; DisplayVersion = '139.0' })
    if (-not ($script:Did -match '^install firefox .*product=firefox-latest-ssl')) { $fails += "the release channel keeps its own download: $($script:Did -join ' | ')" }
    Test-Run 'Mozilla.Firefox' $esr $false
    if (-not ($script:Did -match '^! Mozilla\.Firefox\.ESR: NOT UPDATED \(winget is not on this computer')) { $fails += "a failed update is not reported clearly: $($script:Did -join ' | ')" }
} finally { $env:TEMP = $oldTemp }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; throw "$($fails.Count) check(s) failed" }
'UpdateApps: an installed Firefox ESR is updated as Mozilla.Firefox.ESR from the ESR download, the release channel from its own; a failed update says NOT UPDATED'
