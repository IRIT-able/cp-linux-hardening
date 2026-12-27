# Check of the report-only start-up places in Full-Audit.ps1's persistence section (Show-MoreAutostarts), with a stand-in registry,
# folders and signature check: a planted Explorer hook, credential provider, KnownDLLs path, Winsock provider, codec, security
# support provider, LSA extension, Office start-up file, PATH folder before System32 and file type command are flagged; Windows'
# own values, a signed program outside Windows and what the README names are not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditMoreAutostarts.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$fail = 0
function Check($Good, [string]$What) { if (-not $Good) { $script:fail++; Write-Host "FAILED: $What" } }
$oldEnv = $env:windir, $env:SystemRoot, $env:ProgramFiles; $env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Reg', 'ExePath', 'Failed', 'Test-OutsidePath', 'Get-OutsidePaths', 'Get-RegValues', 'Get-ClsidDll', 'Show-MoreAutostarts') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } else { Check $false "function $n not found in Full-Audit.ps1" } }
Check ((Get-Content -LiteralPath $Audit -Raw) -match "(?m)^Show-MoreAutostarts\s*\r?\n(?=W '  --- Providers and helpers')") 'the persistence section does not call Show-MoreAutostarts'

$cv = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'; $cl = 'HKLM:\SOFTWARE\Classes\CLSID'; $sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$ws = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters'; $ap = 'Registry::HKEY_USERS\x'
function Packed([string]$p) { [byte[]]([Text.Encoding]::Default.GetBytes("$p") + @(0) * 8 + @(1, 2, 3)) }
$script:db = @{
    "$cv\Explorer\SharedTaskScheduler"                = @{ '{11111111-0000-0000-0000-000000000001}' = 'Browseui preloader' }
    "$cl\{11111111-0000-0000-0000-000000000001}\InprocServer32" = @{ '(default)' = '%SystemRoot%\System32\browseui.dll' }
    "$cv\ShellServiceObjectDelayLoad"                 = @{ ExampleLoader = '{22222222-0000-0000-0000-000000000002}' }
    "$cl\{22222222-0000-0000-0000-000000000002}\InprocServer32" = @{ '(default)' = 'C:\ProgramData\ExampleCo\hook.dll' }
    "$cv\Explorer\ShellIconOverlayIdentifiers"        = @{}
    "$cv\Explorer\ShellIconOverlayIdentifiers\ExampleSyncStatus" = @{ '(default)' = '{33333333-0000-0000-0000-000000000003}' }
    "$cl\{33333333-0000-0000-0000-000000000003}\InprocServer32" = @{ '(default)' = 'C:\Users\alice\AppData\Local\ExampleApp\overlay.dll' }
    "$cv\Authentication\Credential Providers"         = @{}
    "$cv\Authentication\Credential Providers\{60b78e88-0000-0000-0000-000000000004}" = @{ '(default)' = 'PasswordProvider' }
    "$cl\{60b78e88-0000-0000-0000-000000000004}\InprocServer32" = @{ '(default)' = '%SystemRoot%\system32\authui.dll' }
    "$cv\Authentication\Credential Providers\{55555555-0000-0000-0000-000000000005}" = @{ '(default)' = 'ExampleLogon' }
    "$cl\{55555555-0000-0000-0000-000000000005}\InprocServer32" = @{ '(default)' = 'C:\Users\Public\cp.dll' }
    "$cv\Authentication\Credential Providers\{66666666-0000-0000-0000-000000000006}" = @{ '(default)' = 'ExampleSync' }
    "$cl\{66666666-0000-0000-0000-000000000006}\InprocServer32" = @{ '(default)' = 'C:\ProgramData\ExampleCo\ExampleSync.dll' }
    "$sm\KnownDLLs"                                   = @{ kernel32 = 'kernel32.dll'; DllDirectory = '%SystemRoot%\system32'; DllDirectory32 = '%SystemRoot%\syswow64'; examplelib = 'C:\ProgramData\ExampleCo\examplelib.dll' }
    $sm                                               = @{ BootExecute = @('autocheck autochk *') }
    "$ws\NameSpace_Catalog5\Catalog_Entries"          = @{}
    "$ws\NameSpace_Catalog5\Catalog_Entries\000000000001" = @{ LibraryPath = '%SystemRoot%\System32\NLAapi.dll' }
    "$ws\NameSpace_Catalog5\Catalog_Entries\000000000009" = @{ LibraryPath = 'C:\ProgramData\ExampleCo\ns.dll' }
    "$ws\Protocol_Catalog9\Catalog_Entries64"         = @{}
    "$ws\Protocol_Catalog9\Catalog_Entries64\000000000001" = @{ PackedCatalogItem = (Packed '%SystemRoot%\system32\mswsock.dll') }
    "$ws\Protocol_Catalog9\Catalog_Entries64\000000000012" = @{ PackedCatalogItem = (Packed 'C:\Windows\Temp\lsp.dll') }
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32' = @{ 'msacm.imaadpcm' = 'imaadp32.acm'; 'vidc.exmp' = 'C:\Users\Public\codec.dll' }
    'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders' = @{ SecurityProviders = 'credssp.dll, examplessp.dll' }
    'HKLM:\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig' = @{}
    'HKLM:\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv' = @{ Extensions = @('%windir%\system32\negoexts.dll', 'C:\ProgramData\ExampleCo\lsaext.dll') }
    "$sm\Environment"                                 = @{ Path = 'C:\ExampleCo\bin;%SystemRoot%\system32;%SystemRoot%;C:\Users\Public\late' }
    'HKLM:\SOFTWARE\Classes\txtfile\shell\open\command' = @{ '(default)' = '%SystemRoot%\system32\NOTEPAD.EXE %1' }
    'HKLM:\SOFTWARE\Classes\regfile\shell\open\command' = @{ '(default)' = 'C:\ProgramData\ExampleCo\r.exe "%1"' }
}
$word = 'C:\Users\alice\AppData\Roaming\Microsoft\Word\STARTUP'; $xl = 'C:\Program Files\Microsoft Office\root\Office16\XLSTART'
$script:dirs = @{ $word = @('example.dotm', 'desktop.ini'); $xl = @() }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $Name)
    $k = "$Path$LiteralPath"; $h = $script:db[$k]; if ($null -eq $h -or ($Name -and -not $h.ContainsKey($Name))) { if ($Name) { throw "no value $Name" }; return }
    $o = [ordered]@{}; foreach ($n in $h.Keys) { $o[$n] = $h[$n] }; $o.PSPath = $k; $o.PSChildName = ($k -split '\\')[-1]; [pscustomobject]$o }
function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, [switch]$Recurse, [switch]$Force, [switch]$File)
    $p = "$Path$LiteralPath"
    if ($script:dirs.ContainsKey($p)) { foreach ($n in $script:dirs[$p]) { [pscustomobject]@{ Name = $n; FullName = "$p\$n" } }; return }
    foreach ($k in @($script:db.Keys | Sort-Object)) { if ($k.StartsWith("$p\") -and ($Recurse -or $k.Substring($p.Length + 1) -notmatch '\\')) { [pscustomobject]@{ PSPath = $k; PSChildName = ($k -split '\\')[-1] } } } }
function Get-Item { [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [switch]$Force)
    foreach ($d in $script:dirs.Keys) { foreach ($p in $Path) { if ($d -like $p) { [pscustomobject]@{ FullName = $d; PSIsContainer = $true } } } } }
$script:out = @(); $script:flags = @()
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Sig($p) { if ($p -match 'overlay\.dll$') { 'Valid|ExampleApp Inc' } else { 'NotSigned|' } }
function FR($t, [string[]]$Name, [string]$Cmd) { if ("$Name $Cmd" -match 'ExampleSync') { W "  (README names it: ExampleSync) $t" } else { F $t } }
try { Show-MoreAutostarts } catch { Check $false "Show-MoreAutostarts failed: $_" }
$all = $script:flags -join ' / '
foreach ($w in 'ShellServiceObjectDelayLoad ExampleLoader .*hook\.dll', 'Credential Providers ExampleLogon .*C:\\Users\\Public\\cp\.dll', 'KnownDLLs examplelib = ', 'name space provider 000000000009 .*ns\.dll',
        'protocol provider \(LSP\) 000000000012 .*C:\\Windows\\Temp\\lsp\.dll', 'Codec vidc\.exmp = ', 'Security support provider examplessp\.dll', 'LSA extension LsaSrv\\Extensions loads C:\\ProgramData\\ExampleCo\\lsaext\.dll',
        'Office start-up file C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Word\\STARTUP\\example\.dotm', 'Machine PATH puts C:\\ExampleCo\\bin before System32', 'File type regfile open command = ') {
    Check (@($script:flags -match $w).Count -eq 1) "not flagged once: $w (flags: $all)" }
Check ($script:flags.Count -eq 11) "not eleven flags: $all"
foreach ($w in 'browseui|authui|NLAapi|mswsock|imaadp32|credssp|negoexts|NOTEPAD|desktop\.ini|late|kernel32|DllDirectory|overlay\.dll|ExampleSync|PasswordProvider') { Check (-not ($script:flags -match $w)) "flagged although stock, signed or named by the README: $w (flags: $all)" }
Check ($script:out -match 'ShellIconOverlayIdentifiers ExampleSyncStatus .*overlay\.dll \[Valid') "a signed overlay outside Windows is not listed: $($script:out -join ' / ')"
Check ($script:out -match '\(README names it: ExampleSync\) Credential Providers ExampleSync') "the README's credential provider is not listed as such: $($script:out -join ' / ')"
$env:windir, $env:SystemRoot, $env:ProgramFiles = $oldEnv
if ($fail) { throw "$fail check(s) failed" }
'Full-Audit more start-up places: planted hooks, providers, codecs, KnownDLLs, Office files, PATH and file types are flagged; stock ones are not'
