# Check of AppSettings in CyberPatriot-Toolkit.ps1: a setting the README gives for a program's own file is written in every shape
# (key=value, ini, json, xml, yaml) with the file's encoding and line endings kept, the forms <=N, >=N and [a, b] work, a missing file
# or a key that has no place is reported, the service is stopped before the file is written and started after it (a program that
# writes its file when it stops cannot undo the change; a value gone after the start is warned about), the copy goes back when the
# service does not run again (and services that depend on it and ran start again), a second run changes nothing, and Everyone's write rights on a folder only administrators may change become read and run.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AppSettings.ps1   (no admin rights; files in the temp folder, services in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -match 'AppCfg|AppSettings|AdminOnly') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -match '^\$(AppCfg|AppSettings|AdminOnly)')) { . ([scriptblock]::Create($s.Extent.Text)) } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-appset-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
$AppSettingsBackup = Join-Path $Tmp 'backup'; $AppSettingsWait = 2
$script:Out = [Collections.Generic.List[string]]::new()
function Say($m) { $script:Out.Add("= $m") }; function Warn($m) { $script:Out.Add("! $m") }; function Ok($m) { $script:Out.Add("+ $m") }; function Info($m) { $script:Out.Add("i $m") }
function CanDestroy { $true }; function Start-Sleep { }
# services in memory: Stop-Service stops one (with -Force also those that depend on it); Start-Service starts it, or leaves it Stopped
# while $BreaksOn is set and the file holds the new value. A service in $Saves keeps the text its file had when it started and writes it
# back when it stops, as some programs do; one in $Resets puts a value back in its file when it starts.
$script:Svc = @{ ExampleApp = 'Running' }; $script:Deps = @{}; $script:Starts = 0; $script:BreaksOn = $null; $script:Saves = @{}; $script:Resets = @{}
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, $DisplayName) $n = "$Name$DisplayName"
    if ($script:Svc.ContainsKey($n)) { [pscustomobject]@{ Name = $n; Status = $script:Svc[$n]; DependentServices = @(foreach ($d in @($script:Deps[$n])) { if ($d) { [pscustomobject]@{ Name = $d; Status = $script:Svc[$d] } } }) } } }
function Stop-Service { [CmdletBinding()] param($Name, [switch]$Force)
    if ($Force) { foreach ($d in @($script:Deps[$Name])) { if ($d) { $script:Svc[$d] = 'Stopped' } } }
    if ($script:Saves.ContainsKey($Name)) { [IO.File]::WriteAllText($script:Saves[$Name][0], $script:Saves[$Name][1]) }
    $script:Svc[$Name] = 'Stopped' }
function Start-Service { [CmdletBinding()] param($Name) $script:Starts++
    if ($script:Svc[$Name] -eq 'Running') { return }
    if ($script:Resets.ContainsKey($Name)) { $r = $script:Resets[$Name]; [IO.File]::WriteAllText($r[0], ([IO.File]::ReadAllText($r[0]) -replace $r[1], $r[2])) }
    if ($script:Saves.ContainsKey($Name)) { $script:Saves[$Name][1] = [IO.File]::ReadAllText($script:Saves[$Name][0]) }
    $script:Svc[$Name] = if ($script:BreaksOn -and [IO.File]::ReadAllText($script:BreaksOn[0]) -match $script:BreaksOn[1]) { 'Stopped' } else { 'Running' } }
# like the real one: the services it stopped start again once the service itself runs
function Restart-Service { [CmdletBinding()] param($Name, [switch]$Force)
    $was = @(foreach ($d in @($script:Deps[$Name])) { if ($d -and $script:Svc[$d] -eq 'Running') { $d } })
    Stop-Service -Name $Name -Force:$Force; Start-Service -Name $Name
    if ($script:Svc[$Name] -eq 'Running') { foreach ($d in $was) { $script:Svc[$d] = 'Running' } } }
function Assert($Ok, [string]$What) { if (-not $Ok) { throw "$What (output: $($script:Out -join ' | '))" } }
function Invoke-Set([string[]]$Lines) { $script:Out.Clear(); $script:Cfg = @{ AppSettings = $Lines }; Set-AppSettings }
function New-File([string]$Name, [string]$Text, $Enc = (New-Object Text.UTF8Encoding $false)) { $p = Join-Path $Tmp $Name; [IO.File]::WriteAllText($p, $Text, $Enc); $p }
try {
    # key=value, CRLF and a byte order mark stay; a quoted value stays quoted; a missing key is added in the file's style
    $kv = New-File 'app.conf' "# ExampleApp`r`nport = 8080`r`nbanner = `"hello`"`r`nmax_clients = 500`r`n" (New-Object Text.UTF8Encoding $true)
    Invoke-Set "ExampleApp | $kv | max_clients | <=40", "ExampleApp | $kv | banner | private", "ExampleApp | $kv | log_level | info", "ExampleApp | $kv | port | >=1024"
    $b = [IO.File]::ReadAllBytes($kv); $t = [IO.File]::ReadAllText($kv)
    Assert ($b[0] -eq 0xEF -and $b[1] -eq 0xBB) 'the byte order mark is gone'
    Assert ($t -match "max_clients = 40`r`n" -and $t -match "banner = `"private`"`r`n" -and $t -match "log_level = info`r`n" -and $t -match "port = 8080`r`n") "key=value file: $t"
    Assert ($t -notmatch "[^`r]`n") 'a line ending changed'
    Assert ($script:Starts -eq 1) "the service was restarted $script:Starts times"
    Assert (@(Get-ChildItem -LiteralPath $AppSettingsBackup -Filter '*app.conf.before').Count -eq 1) 'no copy of the file was kept'
    # second run: nothing changes, no restart
    $before = [IO.File]::ReadAllText($kv); Invoke-Set "ExampleApp | $kv | max_clients | <=40", "ExampleApp | $kv | banner | private", "ExampleApp | $kv | log_level | info", "ExampleApp | $kv | port | >=1024"
    Assert ([IO.File]::ReadAllText($kv) -ceq $before -and $script:Starts -eq 1 -and -not ($script:Out -match '^[+!]')) 'a second run changed something'
    # ini: a key in a section, a new key in a section, a new section; LF stays
    $ini = New-File 'app.ini' "[server]`nport=80`ntimeout=300`n`n[log]`nlevel=debug`n"
    Invoke-Set "- | $ini | [server]timeout | <=60", "- | $ini | [log]keep_days | 30", "- | $ini | [auth]lockout | 5", "- | $ini | [log]level | warning"
    $t = [IO.File]::ReadAllText($ini)
    Assert ($t -ceq "[server]`nport=80`ntimeout=60`n`n[log]`nlevel=warning`nkeep_days=30`n`n[auth]`nlockout=5`n") "ini file: $t"
    # json: a number, a text, a list, a new key in an object; the rest of the text stays as it was
    $js = New-File 'settings.json' "{`r`n    `"server`": {`r`n        `"port`": 8080,`r`n        `"tls`": false`r`n    },`r`n    `"allowed`": [`"a`", `"b`"],`r`n    `"name`": `"x`"`r`n}`r`n"
    Invoke-Set "- | $js | server/tls | true", "- | $js | server/max_upload_mb | <=10", "- | $js | allowed | [b, c]", "- | $js | name | ExampleApp"
    $t = [IO.File]::ReadAllText($js); $o = $t | ConvertFrom-Json
    Assert ($o.server.tls -eq $true -and $o.server.max_upload_mb -eq 10 -and (@($o.allowed) -join ',') -eq 'b,c' -and $o.name -eq 'ExampleApp') "json values: $t"
    Assert ($t -match "`r`n        `"max_upload_mb`": 10`r`n    }" -and $t -match "`"port`": 8080,`r`n") "json layout: $t"
    # xml: an element, an attribute, an appSettings entry (made when it is missing); UTF-16 stays UTF-16
    $xml = New-File 'app.config' "<?xml version=`"1.0`" encoding=`"utf-16`"?>`r`n<configuration>`r`n  <appSettings>`r`n    <add key=`"AllowGuests`" value=`"true`" />`r`n  </appSettings>`r`n  <server port=`"80`">`r`n    <timeout>300</timeout>`r`n  </server>`r`n</configuration>`r`n" (New-Object Text.UnicodeEncoding $false, $true)
    Invoke-Set "- | $xml | configuration/appSettings/add[@key=AllowGuests]@value | false", "- | $xml | configuration/appSettings/add[@key=AuditLog]@value | on", "- | $xml | configuration/server/timeout | <=60", "- | $xml | configuration/server@port | 8443"
    $b = [IO.File]::ReadAllBytes($xml); $t = [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2); $x = [xml]$t
    Assert ($b[0] -eq 0xFF -and $b[1] -eq 0xFE) 'the UTF-16 file is no longer UTF-16'
    Assert ($x.configuration.server.timeout -eq '60' -and $x.configuration.server.port -eq '8443') "xml values: $t"
    Assert (@($x.configuration.appSettings.add | Where-Object { $_.key -eq 'AllowGuests' -and $_.value -eq 'false' }).Count -eq 1 -and @($x.configuration.appSettings.add | Where-Object { $_.key -eq 'AuditLog' -and $_.value -eq 'on' }).Count -eq 1) "xml appSettings: $t"
    Assert ($t -match "`r`n    <add key=`"AuditLog`"") "xml layout: $t"
    # yaml: a nested value with a comment kept, a block list, a new key under a block, a new top-level key
    $ym = New-File 'config.yaml' "server:`n  port: 8080  # web`n  admins:`n    - alice`n    - bob`nlog:`n  level: debug`n"
    Invoke-Set "- | $ym | server/port | 8443", "- | $ym | server/admins | [alice]", "- | $ym | log/keep_days | >=30", "- | $ym | updates/auto | true"
    $t = [IO.File]::ReadAllText($ym)
    Assert ($t -ceq "server:`n  port: 8443  # web`n  admins:`n    - alice`nlog:`n  level: debug`n  keep_days: 30`nupdates:`n  auto: true`n") "yaml file: $t"
    # a missing file and a key that has no place are reported; the other lines of the file still work
    $script:Out.Clear(); $script:Cfg = @{ AppSettings = @("- | $(Join-Path $Tmp 'nothere.ini') | a | 1", "- | $ym | log/level/x | 1", "- | $ym | log/level | info", 'only | two') }; Set-AppSettings
    Assert (($script:Out -match '^! .*nothere\.ini is not there') -and ($script:Out -match '^! .*log/level/x.*cannot be placed') -and ($script:Out -match '^! .*needs four fields') -and [IO.File]::ReadAllText($ym) -match 'level: info') 'a missing file, an impossible key or a broken line is not reported'
    # the service does not run with the new value: the copy goes back and the service starts again
    $bad = New-File 'broken.conf' "workers=4`n"; $script:BreaksOn = @($bad, 'workers=0'); $r0 = $script:Starts
    Invoke-Set "ExampleApp | $bad | workers | 0"
    Assert ([IO.File]::ReadAllText($bad) -ceq "workers=4`n") 'the copy was not put back when the service stopped'
    Assert (($script:Out -match '^! .*put back') -and $script:Svc.ExampleApp -eq 'Running' -and $script:Starts -eq $r0 + 2) 'the service was not started again with the old file'
    # services that depend on it and ran before start again with it after the put-back; one that was stopped stays stopped
    $script:Svc.ExampleWeb = 'Running'; $script:Svc.ExampleIdle = 'Stopped'; $script:Deps.ExampleApp = @('ExampleWeb', 'ExampleIdle')
    [IO.File]::WriteAllText($bad, "workers=4`n"); Invoke-Set "ExampleApp | $bad | workers | 0"
    Assert ([IO.File]::ReadAllText($bad) -ceq "workers=4`n" -and $script:Svc.ExampleApp -eq 'Running') 'the copy was not put back (with dependent services)'
    Assert ($script:Svc.ExampleWeb -eq 'Running' -and $script:Svc.ExampleIdle -eq 'Stopped') "dependent services after the put-back: ExampleWeb $($script:Svc.ExampleWeb), ExampleIdle $($script:Svc.ExampleIdle)"
    # and after a start that works
    $script:BreaksOn = $null; Invoke-Set "ExampleApp | $bad | workers | 8"
    Assert ([IO.File]::ReadAllText($bad) -ceq "workers=8`n" -and $script:Svc.ExampleWeb -eq 'Running' -and $script:Svc.ExampleIdle -eq 'Stopped') "dependent services after a restart: ExampleWeb $($script:Svc.ExampleWeb), ExampleIdle $($script:Svc.ExampleIdle)"
    $script:Deps = @{}; $script:Svc.Remove('ExampleWeb'); $script:Svc.Remove('ExampleIdle'); [IO.File]::WriteAllText($bad, "workers=4`n")
    # a program that writes its own file when it stops: the file is written while it is stopped, so the new value stays
    $own = New-File 'own.conf' "max_clients = 500`n"; $script:Saves = @{ ExampleApp = @($own, "max_clients = 500`n") }
    Invoke-Set "ExampleApp | $own | max_clients | <=40"
    Assert ([IO.File]::ReadAllText($own) -ceq "max_clients = 40`n" -and $script:Svc.ExampleApp -eq 'Running') "the program's own write when it stopped undid the setting: $([IO.File]::ReadAllText($own))"
    Assert (-not ($script:Out -match '^!')) 'a warning for a program that writes its file when it stops'
    $script:Saves = @{}
    # a program that puts a value back when it starts: the read-back after the start warns, and no OK is given for it
    $rs = New-File 'reset.conf' "max_clients = 500`n"; $script:Resets = @{ ExampleApp = @($rs, 'max_clients = \d+', 'max_clients = 500') }
    Invoke-Set "ExampleApp | $rs | max_clients | <=40"
    Assert (($script:Out -match '^! .*reset\.conf max_clients.*500') -and -not ($script:Out -match '^\+ .*reset\.conf max_clients')) 'a value the program put back when it started was not warned about'
    $script:Resets = @{}
    # the audit (-Check) changes nothing
    $script:Out.Clear(); $script:Cfg = @{ AppSettings = @("- | $bad | workers | 8") }; Set-AppSettings -Check
    Assert ([IO.File]::ReadAllText($bad) -ceq "workers=4`n" -and ($script:Out -match 'WOULD CHANGE')) 'the audit changed the file or said nothing'

    # AdminOnlyFolders: Everyone / Users with write rights set on the folder or a file become read and run; others stay
    $R = [Security.AccessControl.FileSystemRights]
    function New-Ace($Sid, $Rights, [bool]$Inherited = $false) {
        $id = [pscustomobject]@{ Sid = $Sid } | Add-Member ScriptMethod Translate { param($t) [pscustomobject]@{ Value = $this.Sid } } -PassThru | Add-Member ScriptMethod ToString { $this.Sid } -Force -PassThru
        [pscustomobject]@{ IdentityReference = $id; IsInherited = $Inherited; AccessControlType = 'Allow'; FileSystemRights = $R::$Rights; InheritanceFlags = 'None'; PropagationFlags = 'None' } }
    $app = Join-Path $Tmp 'ExampleApp'; [void][IO.Directory]::CreateDirectory($app); $exe = Join-Path $app 'app.exe'; [IO.File]::WriteAllText($exe, 'x')
    $script:Acls = @{ $app = @((New-Ace 'S-1-1-0' FullControl), (New-Ace 'S-1-5-32-544' FullControl), (New-Ace 'S-1-5-32-545' ReadAndExecute)); $exe = @((New-Ace 'S-1-5-32-545' Modify), (New-Ace 'S-1-5-11' Modify $true), (New-Ace 'S-1-5-21-1-2-3-1001' Modify)) }
    function Get-Acl { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath)
        $p = "$Path$LiteralPath"; $o = [pscustomobject]@{ Path = $p; Access = [Collections.ArrayList]@($script:Acls[$p]) }
        $o | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($a) $this.Access.Remove($a) } -PassThru | Add-Member ScriptMethod AddAccessRule { param($r) [void]$this.Access.Add($r) } -PassThru }
    function Set-Acl { [CmdletBinding()] param($Path, $LiteralPath, [Parameter(Position = 1)]$AclObject) $script:Acls["$Path$LiteralPath"] = @($AclObject.Access) }
    function New-AdminOnlyReadRule($Ace) { New-Ace $Ace.IdentityReference.Sid ReadAndExecute }
    function icacls { }
    $script:Out.Clear(); Repair-AdminOnlyFolder $app
    $now = @($script:Acls[$app] + $script:Acls[$exe] | ForEach-Object { "$($_.IdentityReference.Sid)=$($_.FileSystemRights)" })
    Assert (($now -contains 'S-1-1-0=ReadAndExecute') -and ($now -contains 'S-1-5-32-545=ReadAndExecute') -and -not ($now -match '^S-1-1-0=FullControl|^S-1-5-32-545=Modify')) "broad write rights are still there: $($now -join ', ')"
    Assert (($now -contains 'S-1-5-32-544=FullControl') -and ($now -contains 'S-1-5-21-1-2-3-1001=Modify') -and ($now -contains 'S-1-5-11=Modify')) "administrators, a named account or an inherited entry changed: $($now -join ', ')"
    $script:Out.Clear(); Repair-AdminOnlyFolder $app; Assert (-not ($script:Out -match '^[+!]')) 'a second run on the folder is not quiet'
} finally { Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
'App settings: README values written in every shape with the file kept as it was, put back when the service fails, admin-only folders'
