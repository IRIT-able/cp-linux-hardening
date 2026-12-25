# Check of Full-Audit.ps1's web and FTP server section with a sample applicationHost.config: anonymous FTP with write access, FTP
# without encryption, a pool running as LocalSystem and directory browsing are flagged; safe settings are only listed. Pages are
# flagged for what they do or where they lie, not for being there.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditIis.ps1   (no admin rights; writes only under TEMP)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Get-IisSettings', 'Get-WebFileRisk') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found in Full-Audit.ps1" }; . ([scriptblock]::Create($f.Extent.Text)) }
$cfg = Join-Path ([IO.Path]::GetTempPath()) "iis-$PID.config"
function Read-Sample([string]$Xml) { Set-Content -LiteralPath $cfg $Xml -Encoding UTF8; @(Get-IisSettings $cfg) }
try {
    $bad = Read-Sample @'
<configuration><system.applicationHost>
 <applicationPools><add name="DefaultAppPool" /><add name="Site2"><processModel identityType="LocalSystem" /></add><applicationPoolDefaults><processModel identityType="ApplicationPoolIdentity" /></applicationPoolDefaults></applicationPools>
 <sites>
  <site name="Main" id="1"><application path="/" applicationPool="DefaultAppPool"><virtualDirectory path="/" physicalPath="C:\sites\main" /><virtualDirectory path="/docs" physicalPath="D:\docs" /></application><bindings><binding protocol="http" bindingInformation="*:80:" /></bindings></site>
  <site name="Files" id="2"><application path="/"><virtualDirectory path="/" physicalPath="C:\ftproot" /></application><bindings><binding protocol="ftp" bindingInformation="*:21:" /></bindings>
   <ftpServer><security><ssl controlChannelPolicy="SslAllow" /><authentication><anonymousAuthentication enabled="true" /></authentication></security></ftpServer></site>
  <siteDefaults><ftpServer><security><authentication><anonymousAuthentication enabled="false" /></authentication></security></ftpServer></siteDefaults>
 </sites></system.applicationHost>
 <system.webServer><directoryBrowse enabled="false" /></system.webServer>
 <location path="Main/docs"><system.webServer><directoryBrowse enabled="true" /></system.webServer></location>
 <location path="Files"><system.ftpServer><security><authorization><add accessType="Allow" users="*" permissions="Read, Write" /></authorization></security></system.ftpServer></location>
</configuration>
'@
    $flags = @($bad | Where-Object Flag | ForEach-Object Text)
    $want = "application pool 'Site2' runs as LocalSystem ", 'directory browsing is on for Main/docs', "FTP site 'Files': anonymous logon ON and allowed to write; rules: Allow users='*' roles='' Read, Write", "FTP site 'Files' takes passwords without encryption (controlChannelPolicy SslAllow)"
    if (($flags -join '|') -ne ($want -join '|')) { throw "flags: $($flags -join ' | ')" }
    if ((@($bad | Where-Object Root | ForEach-Object Root) -join ',') -ne 'C:\sites\main,D:\docs,C:\ftproot') { throw "site folders: $(@($bad | ForEach-Object Root) -join ',')" }
    $good = Read-Sample @'
<configuration><system.applicationHost><applicationPools><add name="DefaultAppPool" /></applicationPools>
 <sites><site name="Files" id="1"><application path="/"><virtualDirectory path="/" physicalPath="C:\ftproot" /></application><bindings><binding protocol="ftp" bindingInformation="*:21:" /></bindings>
  <ftpServer><security><ssl controlChannelPolicy="SslRequire" /><authentication><basicAuthentication enabled="true" /></authentication></security></ftpServer></site></sites></system.applicationHost>
 <system.ftpServer><security><authorization><add accessType="Allow" roles="Staff" permissions="Read" /></authorization></security></system.ftpServer></configuration>
'@
    if ($good | Where-Object Flag) { throw "safe settings flagged: $(@($good | Where-Object Flag | ForEach-Object Text) -join ' | ')" }
    if (-not ($good.Text -match "^FTP site 'Files': anonymous logon off; rules: Allow users='' roles='Staff' Read$")) { throw "FTP rules: $($good.Text -join ' | ')" }
} finally { Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue }

# pages (harmless sample lines: the words the check looks for, no working page)
$w = 'C:\inetpub\wwwroot'; $req = 'Request.Form'; $start = 'Process.Start'
foreach ($c in @(
        @("$w\help.aspx", "x = $req ; $start", 'runs commands'), @("$w\img.php", 'x = $_GET ; passthru (', 'runs commands'), @("$w\uploads\note.php", ('<?php // ' + 'text ' * 20), 'uploads folder'),
        @("$w\run.ps1", '', 'program or script'), @('C:\ftproot\notes.exe', '', 'program or script'),
        @("$w\big.php", ('$c = $_POST ; ' + ('$a = 1 ; ' * 900) + 'proc_open ( $x )'), ''), @("$w\big2.php", (('$a = 1 ; ' * 900) + 'passthru ( trim($_GET'), 'runs commands'),   # a large application, and one with an added line
        @("$w\wiki\includes\upload\Store.php", ('<?php // ' + 'text ' * 20), ''), @("$w\app\upload\note.php", ('<?php // ' + 'text ' * 20), 'uploads folder'), @("$w\rest.php", '$_SERVER ; $this->execute( $request )', ''),
        @("$w\default.aspx", "<p>x</p> $req", ''), @("$w\list.aspx", "<%# Eval(""Name"") %> $req", ''), @("$w\db.php", '$r = $db->exec("x"); curl_exec($c); $_POST', ''), @("$w\uploads\index.php", '<?php // empty', ''), @("$w\app\bin\tool.exe", '', ''), @("$w\index.html", "$req $start", ''))) {
    $got = "$(Get-WebFileRisk $c[0] $c[1])"
    if (($c[2] -and $got -notmatch $c[2]) -or (-not $c[2] -and $got)) { throw "$($c[0]): '$got'" }
}
'Full-Audit web server: unsafe IIS and FTP settings flagged, pages flagged for what they do or where they lie'
