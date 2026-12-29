# Check of Full-Audit.ps1's step 6 (what each program really uses): IIS per folder (handlers, response headers, request limits,
# hidden segments, logon, error pages, ASP.NET), IIS FTP (data without encryption, writes for everybody), http.sys limits, a domain
# controller's DNS, KDC and replication values, backups to a host the README does not name, and the settings of the programs the
# README needs with the README sentences next to them. A new IIS site and stock values are not findings.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep06Programs.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-IisFolderFindings', 'Get-IisFtpFindings', 'Get-HttpSysFindings', 'Get-DcValueFindings', 'Get-BackupFindings', 'Get-KeyWords', 'Get-KeyLeaf', 'Find-ReadmeSentences', 'Get-JsonLines', 'Get-SettingLines', 'Get-ProgramWords', 'Get-RequiredPrograms', 'Test-ReadmeWants', 'Get-ReadmeSentences' -Variable 'KeyWordSkipRx', 'ProgWordSkipRx', 'ReadmeKeepRx', 'ReadmeOffRx')))
$clean = '<configuration><system.webServer><handlers><add name="PageHandlerFactory" path="*.aspx" verb="*" type="System.Web.UI.PageHandlerFactory" /><add name="StaticFile" path="*" verb="*" modules="StaticFileModule,DefaultDocumentModule" /></handlers>' +
    '<security><requestFiltering><requestLimits maxAllowedContentLength="30000000" /><hiddenSegments><add segment="bin" /></hiddenSegments></requestFiltering></security><httpErrors errorMode="DetailedLocalOnly" /></system.webServer></configuration>'
Check (-not @(Get-IisFolderFindings $clean 'C:\inetpub\wwwroot\web.config')) 'a stock web.config gives a finding'
$bad = '<configuration><system.webServer><handlers><add name="ExampleCgi" path="*.jpg" verb="*" modules="CgiModule" scriptProcessor="C:\php\php-cgi.exe" /><add name="Ex2" path="*.ex" verb="*" modules="IsapiModule" scriptProcessor="C:\ExampleCo\run.dll" /></handlers>' +
    '<httpProtocol><customHeaders><add name="Refresh" value="0; url=http://server1.example/" /></customHeaders></httpProtocol>' +
    '<security><requestFiltering allowDoubleEscaping="true"><requestLimits maxAllowedContentLength="4000000000" maxUrl="65536" /><hiddenSegments><remove segment="App_Data" /></hiddenSegments><fileExtensions><remove fileExtension=".config" /></fileExtensions></requestFiltering>' +
    '<authentication><basicAuthentication enabled="true" /></authentication></security><httpErrors errorMode="Detailed" /><asp scriptErrorSentToBrowser="true" /></system.webServer>' +
    '<system.web><customErrors mode="Off" /><compilation debug="true" /><authentication mode="Forms"><forms><credentials passwordFormat="Clear"><user name="alice" password="x" /></credentials></forms></authentication></system.web>' +
    '<location path="Default Web Site/upload"><system.webServer><security><authorization><add accessType="Allow" users="*" /></authorization></security></system.webServer></location></configuration>'
$f = @(Get-IisFolderFindings $bad 'C:\ExampleCo\site\web.config')
foreach ($w in 'hands \*\.jpg to a script engine', 'runs C:\\ExampleCo\\run\.dll', 'header Refresh', 'allowDoubleEscaping', 'maxAllowedContentLength = 4000000000', 'maxUrl = 65536', "hidden segment 'App_Data'", "file type '\.config'", 'basic logon', 'Detailed', 'script errors', 'customErrors Off', 'debug', 'clear text') {
    Check (@($f -match $w).Count -eq 1) "IIS folder finding missing: $w" }
Check (@($f -match 'listed only' -match "Default Web Site/upload").Count -eq 1) 'the location rule is not listed'
$ftp = '<configuration><system.applicationHost><sites><site name="ExampleFtp" id="2"><bindings><binding protocol="ftp" bindingInformation="*:21:" /></bindings><ftpServer><security><ssl controlChannelPolicy="SslRequire" dataChannelPolicy="SslAllow" /></security></ftpServer></site>' +
    '<site name="Default Web Site" id="1"><bindings><binding protocol="http" bindingInformation="*:80:" /></bindings></site></sites></system.applicationHost>' +
    '<location path="ExampleFtp"><system.ftpServer><security><authorization><add accessType="Allow" roles="Users" permissions="Read, Write" /></authorization></security></system.ftpServer></location></configuration>'
$t = @(Get-IisFtpFindings $ftp)
Check ($t.Count -eq 2 -and @($t -match 'SslAllow').Count -eq 1 -and @($t -match 'everybody may write').Count -eq 1) "IIS FTP: $($t -join ' / ')"
Check (-not @(Get-HttpSysFindings @{ MaxFieldLength = 16384; UrlSegmentMaxLength = 260 })) 'stock http.sys values give a finding'
Check (@(Get-HttpSysFindings @{ MaxFieldLength = 65534; AllowRestrictedChars = 1; UrlSegmentMaxCount = 0 }).Count -eq 3) 'raised http.sys values not found'
Check (-not @(Get-DcValueFindings @{ SecureResponses = 1; SocketPoolSize = 2500 } @{ DefaultDomainSupportedEncTypes = 24 } @{ 'Strict Replication Consistency' = 1 } @{ SupportedEncryptionTypes = 2147483672 })) 'stock DC values give a finding'
$dc = @(Get-DcValueFindings @{ SecureResponses = 0; MaxCacheTtl = 604800 } @{ DefaultDomainSupportedEncTypes = 4; StrongCertificateBindingEnforcement = 0 } @{ 'Strict Replication Consistency' = 0; 'Allow Replication With Divergent and Corrupt Partner' = 1 } @{ SupportedEncryptionTypes = 2147483676 })
Check ($dc.Count -eq 7) "DC values: $($dc -join ' / ')"
$readme = "ExampleCo README`nBackups go to \\backup1 every night. The ExampleApp server must stay installed; it must listen on port 8443. Users: alice."
$items = @([pscustomobject]@{ Where = 'job file C:\ExampleCo\nightly.rcj'; Text = "/SD:C:\ExampleCo\data`r`n/DD:\\files.server1.example\drop`r`n" }, [pscustomobject]@{ Where = 'task \Nightly'; Text = 'robocopy C:\Data \\backup1\share /E' },
    [pscustomobject]@{ Where = 'task \Own'; Text = 'robocopy C:\Data \\server1\d$\copy /E' })
$b = @(Get-BackupFindings $items $readme @('server1', 'EXAMPLE'))
Check ($b.Count -eq 1 -and $b[0] -match 'nightly\.rcj .*files\.server1\.example') "backup findings: $($b -join ' / ')"
$s = @(Get-SettingLines 'C:\ExampleApp\app.ini' "[server]`nlisten_port = 8080`n; note`nmaxConnections=50")
Check (($s | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ',' -eq 'server.listen_port=8080,server.maxConnections=50') "ini settings: $($s | Out-String)"
$j = @(Get-SettingLines 'C:\ExampleApp\app.json' '{"server":{"port":8443,"tls":true},"users":["alice"]}')
Check (($j | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ',' -eq 'server.port=8443,server.tls=True,users[0]=alice') "json settings: $($j | Out-String)"
$x = @(Get-SettingLines 'C:\ExampleApp\app.xml' '<cfg><add key="Port" value="8443" /><Name>ExampleApp</Name></cfg>')
Check (@($x | Where-Object { $_.Key -eq 'add[Port].value' -and $_.Value -eq '8443' }).Count -eq 1) "xml settings: $($x | Out-String)"
$rs = @(Get-ReadmeSentences $readme)
Check (@(Find-ReadmeSentences 'server.port' '8443' $rs) -match 'port 8443').Count -eq 1 'the README sentence with the same number is not found'
$need = @(Get-RequiredPrograms @([pscustomobject]@{ Name = 'ExampleApp Server 2.1 (x64)'; Dir = 'C:\ExampleApp' }, [pscustomobject]@{ Name = 'Notepad++ (64-bit x64)'; Dir = 'C:\Program Files\Notepad++' }) @($rs | Where-Object { $_ -match $ReadmeKeepRx }))
Check ($need.Count -eq 1 -and $need[0].Name -like 'ExampleApp Server*') "required programs: $(($need | ForEach-Object Name) -join ', ')"
Stop-AuditTest 'Full-Audit step 6: IIS per folder, IIS FTP, http.sys, DC values and backups to other hosts are findings; settings of README programs are read with their README sentences'
