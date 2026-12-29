# Check of Full-Audit.ps1's noise rule: a clean stand-in system (stock services, tasks, files, start places, COM classes, ports,
# rights, IIS and http.sys values, a README that wants what is there, guest tools, the practice scorer) gives no finding from any
# step's rule, and the known-good count over the findings stays 0; the practice scorer is never a finding.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditCleanSet.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
$fn = 'Get-ReadmeSentences', 'Get-ReadmeLists', 'Test-ReadmeWants', 'Get-ReadmeServiceMisses', 'Read-ForensicsQuestion', 'Get-OrgNames', 'Get-OrgRx', 'ConvertFrom-RegQuery', 'Test-ReadmeNamesInFull', 'Select-OrgHits', 'Select-OrgTasks', 'Select-OrgItems',
    'Get-CleanCopyFindings', 'Get-WindowsServiceOdd', 'Get-ModuleFindings', 'Get-IisFolderFindings', 'Get-IisFtpFindings', 'Get-HttpSysFindings', 'Get-DcValueFindings', 'Get-BackupFindings', 'Get-ReadmePolicyMisses', 'Get-ReadmeNumberMisses', 'Get-KeyWords', 'Get-KeyLeaf',
    'ConvertFrom-B64', 'Get-EncodedText', 'Get-NamedPaths', 'Get-CommandFollow', 'Get-StartPlaceFindings', 'Get-ComFindings', 'Get-PolicyFwFindings', 'Get-ListenerFindings', 'Get-WeakAces', 'Get-UserPolicyFindings', 'Get-RunLogFailures', 'Get-ScoringPenalties',
    'Test-KnownGood', 'Test-KnownSigner', 'Get-KnownGoodHits', 'Test-OutsidePath', 'Get-OutsidePaths', 'ExePath', 'Shorten', 'SigText', 'F'
$vr = 'ReadmeKeepRx', 'ReadmeRuleRx', 'ReadmeOffRx', 'OrgStopRx', 'ScorerRx', 'KnownGoodServiceRx', 'KnownGoodTaskRx', 'KnownGoodRunRx', 'KnownGoodPathRx', 'KnownSignerRx', 'KeyWordSkipRx', 'ReadmePolicyRules', 'ScriptExtRx', 'DownloadRx', 'StockPorts', 'DcPorts', 'BroadRx', 'UserPolicyChecks', 'RunFailRx'
. ([scriptblock]::Create((Get-AuditCode $Audit -Function $fn -Variable $vr)))
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'
function Sig($p) { if ($p -match '(?i)virtio|qemu|spice|Red Hat') { 'Valid|Red Hat, Inc.' } elseif ($p -match '(?i)\\Bluefire\\') { 'NotSigned|' } else { 'Valid|Microsoft Windows' } }
$flags = New-Object System.Collections.Generic.List[string]; $FindList = New-Object System.Collections.Generic.List[object]; $script:step = 0
function W($t) { $script:said += "$t" }
$all = New-Object System.Collections.Generic.List[string]; function Take($What, $x) { foreach ($i in @($x)) { if ($i) { $all.Add("${What}: $(if ($i.Text) { $i.Text } elseif ($i.Name) { $i.Name } else { "$i" })") } } }
$readme = "ExampleCo Server README`nExampleCo makes garden tools. The ExampleApp Sync service must keep running. Passwords must be at least 10 characters long.`nAuthorized administrators: alice."
$rs = @(Get-ReadmeSentences $readme)
$svc = foreach ($x in @('ExampleSync', 'ExampleApp Sync', 'Running', 'Auto'), @('Spooler', 'Print Spooler', 'Running', 'Auto'), @('QEMU-GA', 'QEMU Guest Agent', 'Running', 'Auto'), @('BluefireEngine', 'Bluefire engine', 'Running', 'Auto')) { [pscustomobject]@{ Name = $x[0]; DisplayName = $x[1]; State = $x[2]; StartMode = $x[3] } }
Take 'step 1' (Get-ReadmeServiceMisses $svc (Get-ReadmeLists $rs).Keep | Where-Object Bad)
Take 'step 2' (Read-ForensicsQuestion 'q.txt' @('Question', ('=' * 30), 'Who?', 'ANSWER: alice') | Where-Object Open)
$reg = ConvertFrom-RegQuery @('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion', '    RegisteredOrganization    REG_SZ    ExampleCo', '', 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', '    WUServer    REG_SZ    http://wsus.exampleco.example', '', 'End of search: 2 match(es) found.')
Take 'step 3' (Select-OrgHits $reg 'ExampleCo' $readme @('server1', 'EXAMPLECO', 'exampleco.example') | Where-Object Flag)
Take 'step 3' (Select-OrgItems @('C:\Program Files\Common Files', 'C:\Windows\System32\drivers', 'C:\Bluefire') 'ExampleCo' $readme | Where-Object Flag)
Take 'step 4' (Get-CleanCopyFindings @([pscustomobject]@{ Path = 'C:\Windows\System32\drivers\viostor.sys'; Sig = 'Valid|Red Hat, Inc.'; Time = (Get-Date) }, [pscustomobject]@{ Path = 'C:\Windows\System32\kernel32.dll'; Sig = 'Valid|Microsoft Windows'; Time = (Get-Date) }))
Take 'step 4' (Get-WindowsServiceOdd @([pscustomobject]@{ Name = 'Dnscache'; PathName = 'C:\Windows\system32\svchost.exe -k NetworkService -p'; Dll = '%SystemRoot%\System32\dnsrslvr.dll' }))
Take 'step 5' (Get-ModuleFindings @([pscustomobject]@{ Path = 'C:\Bluefire\engine.dll'; Process = 'bluefire-engine (9)'; Sig = 'NotSigned|' }, [pscustomobject]@{ Path = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpOav.dll'; Process = 'explorer'; Sig = 'Valid|Microsoft Corporation' }))
$iis = '<configuration><system.applicationHost><sites><site name="Default Web Site" id="1"><bindings><binding protocol="http" bindingInformation="*:80:" /></bindings></site></sites></system.applicationHost><system.webServer><handlers accessPolicy="Read, Script"><add name="StaticFile" path="*" verb="*" modules="StaticFileModule,DefaultDocumentModule,DirectoryListingModule" resourceType="Either" requireAccess="Read" /><add name="ISAPI-dll" path="*.dll" verb="*" modules="IsapiModule" resourceType="File" requireAccess="Execute" allowPathInfo="true" /></handlers><security><requestFiltering><fileExtensions allowUnlisted="true"><add fileExtension=".config" allowed="false" /></fileExtensions><hiddenSegments><add segment="bin" /></hiddenSegments></requestFiltering><authentication><basicAuthentication enabled="false" /></authentication></security><httpErrors errorMode="DetailedLocalOnly" /></system.webServer></configuration>'
Take 'step 6' (Get-IisFolderFindings $iis 'applicationHost.config' | Where-Object { $_ -notmatch 'listed only' }); Take 'step 6' (Get-IisFtpFindings $iis)
Take 'step 6' (Get-HttpSysFindings @{}); Take 'step 6' (Get-DcValueFindings @{ SecureResponses = 1 } @{} @{ 'Strict Replication Consistency' = 1 } @{})
Take 'step 6' (Get-BackupFindings @([pscustomobject]@{ Where = 'task \Backup'; Text = 'robocopy C:\Data \\server1\backup /E' }) $readme @('server1'))
Take 'step 7' (Get-ReadmePolicyMisses @{ MinimumPasswordLength = '14' } $rs); Take 'step 7' (Get-ReadmeNumberMisses @([pscustomobject]@{ Key = 'timeout'; Value = '30' }) $rs)
foreach ($c in 'C:\Windows\system32\sc.exe start w32time task_started', '%windir%\system32\rundll32.exe /d acproxy.dll,PerformAutochkOperations', 'C:\Program Files\Qemu-ga\qemu-ga.exe -d', 'C:\Bluefire\bluefire-engine.exe --score') { Take 'step 8' (Get-CommandFollow 'task \Stock' $c @() { param($p) $null } | Where-Object Flag) }
Take 'step 8' (Get-StartPlaceFindings @([pscustomobject]@{ Place = 'Shell extension (Approved list)'; Name = 'x'; Path = '%SystemRoot%\System32\shell32.dll' }, [pscustomobject]@{ Place = 'App Paths'; Name = 'virtio'; Path = 'C:\Program Files\Virtio-Win\Vioscsi\x.exe' }, [pscustomobject]@{ Place = 'WMI Autorecover MOF'; Name = 'cimwin32.mof'; Path = '%windir%\system32\wbem\cimwin32.mof' }))
Take 'step 8' (Get-ComFindings @([pscustomobject]@{ Clsid = '{1}'; Name = 'Spice'; Kind = 'LocalServer32'; Path = 'C:\Program Files\SPICE Guest Tools\vdagent.exe'; View = 'Registry64' }))
Take 'step 9' (Get-PolicyFwFindings @() $readme)
Take 'step 9' (Get-ListenerFindings @([pscustomobject]@{ Port = 445; Address = '0.0.0.0'; Pid = 4; Process = 'System'; Path = ''; Service = '' }, [pscustomobject]@{ Port = 135; Address = '0.0.0.0'; Pid = 800; Process = 'svchost'; Path = 'C:\Windows\System32\svchost.exe'; Service = 'RpcSs' }, [pscustomobject]@{ Port = 5985; Address = '0.0.0.0'; Pid = 4; Process = 'System'; Path = ''; Service = '' }) $readme @('WinRM') $false)
Take 'step 10' (Get-WeakAces @([pscustomobject]@{ IdentityReference = 'BUILTIN\Users'; FileSystemRights = 'ReadAndExecute, Synchronize'; AccessControlType = 'Allow'; PropagationFlags = 'None' }, [pscustomobject]@{ IdentityReference = 'CREATOR OWNER'; FileSystemRights = 'FullControl'; AccessControlType = 'Allow'; PropagationFlags = 'InheritOnly' }) -Folder)
Take 'step 11' (Get-UserPolicyFindings { param($k, $n) $null } 'alice')
Take 'step 12' (Get-RunLogFailures @('[+] Firewall on', '[!] login alice left (the README lists it)'))
Take 'step 12' (Get-ScoringPenalties '<html><body><p>5 out of 100 points received</p><p>Firewall protection has been enabled - 5 pts</p></body></html>')
Check ($all.Count -eq 0) "a clean stand-in gives findings: $($all -join ' / ')"
F 'Service BluefireEngine program not validly signed: C:\Bluefire\bluefire-engine.exe' '' 'BluefireEngine'
F 'Old-style task file C:\Windows\Tasks\ExampleCo.job' '' 'ExampleCo'
Check ($flags.Count -eq 1 -and $flags[0] -match 'ExampleCo\.job') "the practice scorer is a finding: $($flags -join ' / ')"
Check (@(Get-KnownGoodHits $FindList).Count -eq 0) "known-good hits: $(@(Get-KnownGoodHits $FindList | ForEach-Object Text) -join ' / ')"
Check (@(Get-KnownGoodHits @([pscustomobject]@{ Text = 'Service Spooler odd'; Subject = 'Spooler' })).Count -eq 1) 'a stock service name is not counted as known-good'
Stop-AuditTest 'Full-Audit noise: a clean stand-in set gives no finding from any step, the scorer is left alone, known-good count 0'
