# Check of the IIS handler step in CyberPatriot-Toolkit.ps1 for upload folders: a handler mapping in a web.config or applicationHost.config
# that hands audio, video, pictures, documents or archives (.wav .mp3 .mp4 .jpg .png .pdf .docx .txt .zip ...) to a script engine (ASP.NET's
# PageHandlerFactory, ISAPI asp.dll or aspnet_isapi.dll, CGI, FastCGI / PHP) is removed, and so is an ASP.NET build provider that compiles
# such a file as a page; script extensions (.asp, .aspx, .php), a static or forbidden handler for a picture and other lines stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IisMediaHandlers.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($fn in 'Repair-WebConfigText', 'Repair-IisMediaHandlers', 'Test-IisMediaExt', 'Test-IisMediaHandler', 'Get-IisTextAttr', 'Get-IisBackupExts', 'Get-IisSecretExts') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $fn }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { [Console]::Out.WriteLine("FAILED: no function $fn"); exit 1 } }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$old = $env:windir; $env:windir = 'C:\Windows'
$wc = "<configuration>`r`n  <system.webServer>`r`n    <handlers>`r`n" +
    "      <add name=`"AspxPages`" path=`"*.aspx`" verb=`"*`" type=`"System.Web.UI.PageHandlerFactory`" />`r`n" +
    "      <add name=`"WavPage`" path=`"*.wav`" verb=`"*`" type=`"System.Web.UI.PageHandlerFactory`" preCondition=`"integratedMode`" />`r`n" +
    "      <add name=`"JpgAsp`" path=`"*.jpg`" verb=`"GET,POST`" modules=`"IsapiModule`" scriptProcessor=`"%windir%\system32\inetsrv\asp.dll`" />`r`n" +
    "      <add name='PdfPhp' path='*.pdf' verb='*' modules='FastCgiModule' scriptProcessor='C:\Program Files\PHP\php-cgi.exe' />`r`n" +
    "      <add name=`"TxtCgi`" path=`"*.txt`" verb=`"*`" modules=`"CgiModule`" />`r`n" +
    "      <add name=`"Mp4Isapi`" path=`"*.mp4`" verb=`"*`" modules=`"IsapiModule`" scriptProcessor=`"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll`" />`r`n" +
    "      <add name=`"PngStatic`" path=`"*.png`" verb=`"GET`" modules=`"StaticFileModule`" />`r`n" +
    "      <add name=`"Php`" path=`"*.php`" verb=`"*`" modules=`"FastCgiModule`" scriptProcessor=`"C:\Program Files\PHP\php-cgi.exe`" />`r`n" +
    "    </handlers>`r`n  </system.webServer>`r`n  <system.web>`r`n    <httpHandlers>`r`n" +
    "      <add verb=`"*`" path=`"*.zip`" type=`"System.Web.UI.PageHandlerFactory`" />`r`n      <add verb=`"*`" path=`"*.docx`" type=`"System.Web.HttpForbiddenHandler`" />`r`n    </httpHandlers>`r`n" +
    "    <compilation><buildProviders><add extension=`".gif`" type=`"System.Web.Compilation.PageBuildProvider`" /><add extension=`".foo`" type=`"System.Web.Compilation.PageBuildProvider`" /></buildProviders></compilation>`r`n" +
    "  </system.web>`r`n</configuration>`r`n"
try {
    $n = Repair-WebConfigText $wc $false $false
    foreach ($gone in 'WavPage', 'JpgAsp', 'PdfPhp', 'TxtCgi', 'Mp4Isapi', '\*\.zip', '\.gif') { if ($n -match $gone) { throw "web.config: $gone still there: $n" } }
    foreach ($kept in 'AspxPages', 'PngStatic', 'name="Php"', '\*\.docx', '\.foo') { if ($n -notmatch $kept) { throw "web.config: $kept was removed: $n" } }
    if ($n -notmatch "PageHandlerFactory`" />`r`n      <add name=`"PngStatic`"" -or $n -match "`r`n`r`n") { throw "web.config layout: $n" }
    $x = [xml]"<configuration><system.webServer><handlers><add name=`"Asp`" path=`"*.asp`" modules=`"IsapiModule`" scriptProcessor=`"%windir%\system32\inetsrv\asp.dll`" /></handlers></system.webServer><location path=`"Site One/uploads`"><system.webServer><handlers><add name=`"Mp3Asp`" path=`"*.mp3`" verb=`"*`" modules=`"IsapiModule`" scriptProcessor=`"%windir%\system32\inetsrv\asp.dll`" /></handlers></system.webServer></location></configuration>"
    $r = @(Repair-IisMediaHandlers $x)
    if ($r.Count -ne 1 -or $r[0] -notmatch "Mp3Asp \(location 'Site One/uploads'\) removed" -or $x.OuterXml -match 'Mp3Asp' -or $x.OuterXml -notmatch 'name="Asp"') { throw "applicationHost: $($r -join ' | ') $($x.OuterXml)" }
} finally { $env:windir = $old }
'IIS handlers: audio, video, pictures, documents and archives mapped to a script engine are removed; script handlers stay'
