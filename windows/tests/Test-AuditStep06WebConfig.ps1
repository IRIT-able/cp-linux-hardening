# Check of Full-Audit.ps1's step 6 (what each program really uses): what a site's web.config and the settings files it reads
# (appSettings file=, configSource=) hold is printed for the reader - forms logon, session state, cookies, machineKey, pages,
# httpRuntime, response headers, appSettings, connection strings, verbs and file types - and what is wrong by the generic rules
# is a finding. A stock web.config gives no finding; passwords are never printed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep06WebConfig.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-WebConfigLines', 'Hide-Secret' -Variable 'WebSecretRx', 'IisBlockedExtRx')))
$clean = '<configuration><system.web><authentication mode="Forms"><forms loginUrl="login.aspx" timeout="30" protection="All" /></authentication><sessionState mode="InProc" cookieless="UseCookies" timeout="20" />' +
    '<httpCookies httpOnlyCookies="true" requireSSL="true" /><machineKey validation="HMACSHA256" decryption="AES" /><pages validateRequest="true" /><httpRuntime enableVersionHeader="false" /></system.web>' +
    '<appSettings><add key="SiteTitle" value="Site1" /></appSettings><connectionStrings><add name="Main" connectionString="Server=server1.example;Database=Site1;Integrated Security=True" /></connectionStrings>' +
    '<system.webServer><security><requestFiltering><verbs><add verb="TRACE" allowed="false" /></verbs><fileExtensions><add fileExtension=".config" allowed="false" /></fileExtensions></requestFiltering></security></system.webServer></configuration>'
$c = @(Get-WebConfigLines $clean 'C:\inetpub\Site1\web.config')
Check (-not @($c | Where-Object Flag)) "a stock web.config gives a finding: $(@($c | Where-Object Flag | ForEach-Object Text) -join ' / ')"
foreach ($w in 'forms logon: .*timeout=30', 'session state: .*cookieless=UseCookies', 'cookies: httpOnlyCookies=true', 'machineKey: validation=HMACSHA256', 'pages: validateRequest=true', 'httpRuntime: enableVersionHeader=false', 'appSettings: SiteTitle = Site1', "connection string 'Main'", 'verb TRACE allowed=false', 'file type \.config allowed=false') {
    Check (@($c | Where-Object { -not $_.Flag -and $_.Text -match $w }).Count -eq 1) "not printed: $w" }
$bad = '<configuration><appSettings file="secrets.config"><add key="AdminPassword" value="Example123" /></appSettings><connectionStrings configSource="db.config" />' +
    '<system.web><authentication mode="Forms"><forms timeout="99999" protection="None" cookieless="UseUri" enableCrossAppRedirects="true" /></authentication><sessionState cookieless="true" />' +
    '<httpCookies httpOnlyCookies="false" /><machineKey validation="MD5" decryption="3DES" compatibilityMode="Framework20SP1" validationKey="0123456789ABCDEF" /><pages validateRequest="false" enableViewStateMac="false" /><httpRuntime enableVersionHeader="true" /></system.web>' +
    '<system.webServer><httpProtocol><customHeaders><add name="X-Powered-By" value="ExampleApp" /></customHeaders></httpProtocol><security><requestFiltering><verbs><add verb="TRACE" allowed="true" /></verbs><fileExtensions><add fileExtension=".mdb" allowed="true" /></fileExtensions></requestFiltering></security></system.webServer></configuration>'
$b = @(Get-WebConfigLines $bad 'C:\inetpub\Site1\web.config')
$fl = @($b | Where-Object Flag | ForEach-Object Text)
foreach ($w in 'protection=None', 'forms logon cookieless=UseUri', 'enableCrossAppRedirects=true', 'sessionState cookieless=true', 'httpOnlyCookies=false', 'validation=MD5', 'decryption=3DES', 'Framework20SP1', 'validateRequest=false', 'enableViewStateMac=false', "appSettings 'AdminPassword'", 'TRACE verb', "serves '\.mdb'") {
    Check (@($fl -match $w).Count -eq 1) "finding missing: $w" }
Check ($fl.Count -eq 13) "findings: $($fl -join ' / ')"
Check (-not @($b | Where-Object { $_.Text -match 'Example123|0123456789ABCDEF' })) 'a password or key is printed'
Check (@($b | Where-Object { -not $_.Flag -and $_.Text -match 'enableVersionHeader=true' }).Count -eq 1) 'httpRuntime enableVersionHeader is not printed'
Check (@($b | Where-Object { -not $_.Flag -and $_.Text -match 'X-Powered-By: ExampleApp' }).Count -eq 1) 'the response header is not printed'
Check ((@($b | Where-Object Ref | ForEach-Object Ref) | Sort-Object) -join ',' -eq 'db.config,secrets.config') "second settings files: $(@($b | ForEach-Object Ref) -join ',')"
# a settings file a web.config reads is a fragment: its root is the section itself
$db = @(Get-WebConfigLines '<connectionStrings><add name="Main" connectionString="Server=server1.example;User Id=bob;Password=Example123;" /></connectionStrings>' 'C:\inetpub\Site1\db.config')
Check ($db.Count -eq 1 -and $db[0].Flag -and $db[0].Text -match "connection string 'Main' holds a password" -and $db[0].Text -notmatch 'Example123' -and $db[0].Text -match 'Password=\(hidden\)') "connection string fragment: $($db.Text)"
$sec = @(Get-WebConfigLines '<appSettings><add key="ApiToken" value="abc" /><add key="Mode" value="live" /></appSettings>' 'C:\inetpub\Site1\secrets.config')
Check (@($sec | Where-Object Flag).Count -eq 1 -and @($sec | Where-Object { -not $_.Flag -and $_.Text -match 'Mode = live' }).Count -eq 1) "appSettings fragment: $($sec.Text -join ' / ')"
# the step 6 section prints them for every web.config, the files next to it and the files it names
$src = Get-Content -LiteralPath $Audit -Raw
Check ($src -match 'Get-WebConfigLines \$t \$c' -and $src -match "Filter \*\.config") 'the step 6 section does not read the web.config files and the settings files next to them'
Stop-AuditTest 'Full-Audit step 6: web.config files and the settings files they read are printed, and weak logon, cookie, machineKey, page, verb and file type settings and clear-text passwords are findings'
