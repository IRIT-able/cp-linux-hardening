# Check of Get-GitHubLatestRelease in CyberPatriot-Toolkit.ps1: when the GitHub API refuses (403, too many requests from one
# address) the tag and the asset links come from the public release pages. Offline: the web calls are stand-ins.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-GitHubReleaseFallback.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-GitHubLatestRelease' }, $true) | Select-Object -First 1
if (-not $f) { 'FAIL: no Get-GitHubLatestRelease'; exit 1 }; . ([scriptblock]::Create($f.Extent.Text))
$fails = @()
$script:ApiWorks = $false; $script:Calls = @()
function Invoke-RestMethod($Uri) { $script:Calls += "api $Uri"
    if ($script:ApiWorks) { return [pscustomobject]@{ tag_name = '9.10'; assets = @([pscustomobject]@{ name = 'tool910-x64.exe'; browser_download_url = 'https://example.org/a' }) } }
    throw 'The remote server returned an error: (403) Forbidden.' }
function Invoke-WebRequest($Uri) { $script:Calls += "web $Uri"
    if ($Uri -match '/releases/latest$') { return [pscustomobject]@{ BaseResponse = [pscustomobject]@{ ResponseUri = [uri]'https://github.com/example/tool/releases/tag/9.10' } } }
    if ($Uri -match '/expanded_assets/9\.10$') { return [pscustomobject]@{ Content = '<a href="/example/tool/releases/download/9.10/tool910-x64.exe" rel="nofollow"><a href="/example/tool/releases/download/9.10/tool910.tar.xz"><a href="/other/repo/releases/download/1.0/x.exe">' } }
    throw "unexpected address $Uri" }
$r = Get-GitHubLatestRelease 'example/tool'
if ($r.tag_name -ne '9.10') { $fails += "fallback tag: '$($r.tag_name)'" }
$x = $r.assets | Where-Object { $_.name -match '^tool\d+-x64\.exe$' } | Select-Object -First 1
if ($x.browser_download_url -ne 'https://github.com/example/tool/releases/download/9.10/tool910-x64.exe') { $fails += "fallback asset link: '$($x.browser_download_url)'" }
if (@($r.assets).Count -ne 2) { $fails += "assets of another repo taken, or one missed: $(@($r.assets).Count)" }
# the PowerShell 7 shape of the answer (RequestMessage.RequestUri) works too
function Invoke-WebRequest($Uri) {
    if ($Uri -match '/releases/latest$') { return [pscustomobject]@{ BaseResponse = [pscustomobject]@{ RequestMessage = [pscustomobject]@{ RequestUri = [uri]'https://github.com/example/tool/releases/tag/v2.0' } } } }
    return [pscustomobject]@{ Content = '<a href="/example/tool/releases/download/v2.0/tool20-x64.exe">' } }
$r = Get-GitHubLatestRelease 'example/tool'
if ($r.tag_name -ne 'v2.0' -or @($r.assets).Count -ne 1) { $fails += "PowerShell 7 answer not read: '$($r.tag_name)'" }
# when the API answers, the pages are not asked
$script:ApiWorks = $true; $script:Calls = @()
$r = Get-GitHubLatestRelease 'example/tool'
if ($r.tag_name -ne '9.10' -or ($script:Calls | Where-Object { $_ -like 'web *' })) { $fails += 'the API answer was not used on its own' }
# both refused: one error that names both
$script:ApiWorks = $false
function Invoke-WebRequest($Uri) { throw 'The remote server returned an error: (429) Too Many Requests.' }
try { $null = Get-GitHubLatestRelease 'example/tool'; $fails += 'no error when both sources fail' }
catch { if ("$_" -notmatch '403' -or "$_" -notmatch '429') { $fails += "error does not name both causes: $_" } }
if ($fails) { $fails | ForEach-Object { "FAIL: $_" }; exit 1 }
'GitHub release: the API first; when it refuses, the tag and asset links come from the release pages'
