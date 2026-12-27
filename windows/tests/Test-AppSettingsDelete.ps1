# Check of AppSettings' <delete> value in CyberPatriot-Toolkit.ps1: an xml element (each one the path matches) or attribute, a json key
# and a key=value / ini line are taken out of the file with the rest kept as it was; a key that is not there leaves the file alone, and
# a second run changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AppSettingsDelete.ps1   (no admin rights; files in the temp folder)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -match 'AppCfg|AppSettings') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -match '^\$(AppCfg|AppSettings)')) { . ([scriptblock]::Create($s.Extent.Text)) } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-appdel-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
$AppSettingsBackup = Join-Path $Tmp 'backup'; $AppSettingsWait = 1
$script:Out = [Collections.Generic.List[string]]::new()
function Say($m) { $script:Out.Add("= $m") }; function Warn($m) { $script:Out.Add("! $m") }; function Ok($m) { $script:Out.Add("+ $m") }; function Info($m) { $script:Out.Add("i $m") }
function CanDestroy { $true }; function Start-Sleep { }; function Get-Service { }
function Assert($Good, [string]$What) { if (-not $Good) { throw "$What (output: $($script:Out -join ' | '))" } }
function Invoke-Set([string[]]$Lines) { $script:Out.Clear(); $script:Cfg = @{ AppSettings = $Lines }; Set-AppSettings }
function New-File([string]$Name, [string]$Text) { $p = Join-Path $Tmp $Name; [IO.File]::WriteAllText($p, $Text); $p }
try {
    $xml = New-File 'example.xml' "<?xml version=`"1.0`"?>`r`n<settings>`r`n  <guest enabled=`"true`" />`r`n  <user name=`"alice`" />`r`n  <user name=`"bob`" admin=`"1`" />`r`n  <share path=`"C:\ExampleCo`" />`r`n</settings>`r`n"
    $lines = "- | $xml | settings/guest | <delete>", "- | $xml | settings/user[@name=bob]@admin | <delete>", "- | $xml | settings/nothing | <delete>"
    Invoke-Set $lines
    $t = [IO.File]::ReadAllText($xml); $x = [xml]$t
    Assert (-not $x.settings.guest -and @($x.settings.user).Count -eq 2 -and -not @($x.settings.user | Where-Object { $_.admin }).Count -and $x.settings.share.path -eq 'C:\ExampleCo') "xml after delete: $t"
    Assert ($t -ceq "<?xml version=`"1.0`"?>`r`n<settings>`r`n  <user name=`"alice`" />`r`n  <user name=`"bob`" />`r`n  <share path=`"C:\ExampleCo`" />`r`n</settings>`r`n") "xml layout: $t"
    Assert (@(Get-ChildItem -LiteralPath $AppSettingsBackup -Filter '*example.xml.before').Count -eq 1) 'no copy of the xml file'
    Invoke-Set "- | $xml | settings/user[@name=bob] | <delete>"
    Assert (@(([xml][IO.File]::ReadAllText($xml)).settings.user).Count -eq 1) 'one xml element by its attribute was not deleted'
    $before = [IO.File]::ReadAllText($xml); Invoke-Set $lines
    Assert ([IO.File]::ReadAllText($xml) -ceq $before -and -not ($script:Out -match '^[+!]')) 'a second run changed the xml file'
    # json: a member in the middle, the last one and a nested one; commas stay right
    $js = New-File 'example.json' "{`n  `"anonymous`": true,`n  `"port`": 21,`n  `"tls`": { `"min`": `"1.0`", `"cert`": `"a.pem`" },`n  `"banner`": `"hi`"`n}`n"
    Invoke-Set "- | $js | anonymous | <delete>", "- | $js | banner | <delete>", "- | $js | tls/min | <delete>"
    $t = [IO.File]::ReadAllText($js); $o = $t | ConvertFrom-Json
    Assert ($null -eq $o.anonymous -and $null -eq $o.banner -and $null -eq $o.tls.min -and $o.tls.cert -eq 'a.pem' -and $o.port -eq 21) "json after delete: $t"
    # key=value and ini lines
    $ini = New-File 'example.ini' "[ftp]`nanonymous=yes`nport=21`n[web]`nanonymous=yes`n"
    Invoke-Set "- | $ini | [ftp]anonymous | <delete>"
    Assert ([IO.File]::ReadAllText($ini) -ceq "[ftp]`nport=21`n[web]`nanonymous=yes`n") "ini after delete: $([IO.File]::ReadAllText($ini))"
} finally { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
'App settings <delete>: an xml element or attribute, a json key or an ini line is taken out, the rest kept'
