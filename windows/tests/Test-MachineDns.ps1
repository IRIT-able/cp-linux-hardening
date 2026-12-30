# Check of Clear-MachineDns in CyberPatriot-Toolkit.ps1 (config DnsFromAdapter): DNS servers and search suffixes set for the
# whole machine (Tcpip\Parameters NameServer, SearchList) are emptied as strings, each change names the old value; empty values
# are not written again. CP-Run calls it only with DnsFromAdapter.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-MachineDns.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'), [string]$Runner = (Join-Path (Split-Path $PSScriptRoot) 'CP-Run.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Clear-MachineDns' }, $true)
if (-not $f) { throw 'Clear-MachineDns not found' }; . ([scriptblock]::Create($f.Extent.Text))
$script:Did = [Collections.Generic.List[string]]::new(); $script:Vals = @{ NameServer = '192.0.2.53,192.0.2.54'; SearchList = 'example.com'; Domain = 'example.com' }
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("$(Split-Path $Path -Leaf)\$Name=[$Value]$Type $Label") }
function Get-ItemProperty { param([Parameter(Position = 0)]$Path, $LiteralPath, $Name) if ("$Path$LiteralPath" -like '*\Services\Tcpip\Parameters') { [pscustomobject]$script:Vals } }
function Say($m, $c) { $script:Did.Add("say $m") }
Clear-MachineDns
if ($Did.Count -ne 2 -or $Did[0] -notmatch '^Parameters\\NameServer=\[\]String .*192\.0\.2\.53,192\.0\.2\.54' -or $Did[1] -notmatch '^Parameters\\SearchList=\[\]String .*example\.com') { throw "set machine-wide: $($Did -join ' | ')" }
$Did.Clear(); $script:Vals = @{ NameServer = ''; SearchList = ''; Domain = 'example.com' }; Clear-MachineDns
if (@($Did | Where-Object { $_ -notlike 'say *' }).Count) { throw "empty values written again: $($Did -join ' | ')" }
if ([IO.File]::ReadAllText($Runner) -notmatch '(?m)^if \(\$Cfg\.DnsFromAdapter\) \{ Step .*Clear-MachineDns') { throw 'CP-Run does not call Clear-MachineDns for DnsFromAdapter' }
'Machine-wide DNS servers and search suffixes are emptied when the README takes DNS from the adapters'
