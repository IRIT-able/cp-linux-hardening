# Check of the CP-Extras.ps1 findings whose entries Windows itself has too (time providers, print monitors and processors, network
# providers, accessibility tools, the post-mortem debugger, Defender's script scanner): a stock entry is judged by its file, not by
# its name; one that was swapped gets Windows' own file back, one that is not Windows' goes, a vendor's signed one is reported.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasStockEntries.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:SystemRoot, $env:ProgramData, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'; $env:ProgramData = 'C:\ProgramData'; $env:ProgramFiles = 'C:\Program Files'
$sys = 'HKLM:\SYSTEM\CurrentControlSet'; $nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $x = 'C:\ProgramData\Example'; $s32 = '%SystemRoot%\System32'
$time = "$sys\Services\W32Time\TimeProviders"; $mon = "$sys\Control\Print\Monitors"; $pp = "$sys\Control\Print\Environments\Windows x64"; $ats = "$nt\Accessibility\ATs"
$amsi = '{2781761E-28E0-4109-99FE-B9D127C57AFE}'; $class = "HKLM:\SOFTWARE\Classes\CLSID\$amsi\InprocServer32"; $mp = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1.1-0\MpOav.dll'
$names = 'TimeProvider', 'PrintMonitor', 'PrintProcessors', 'NetProviders', 'AccessibilityAT', 'AeDebug', 'AmsiOff'
function Set-StockWindows {
    Reset-Test
    foreach ($n in 'NtpClient', 'NtpServer') { Add-Reg "$time\$n" @{ DllName = '%SystemRoot%\system32\w32time.dll' } }; Add-Reg "$time\VMICTimeProvider" @{ DllName = "$s32\vmictimeprovider.dll" }
    foreach ($m in @(@('Appmon', 'AppMon.dll'), @('Local Port', 'localspl.dll'), @('Standard TCP/IP Port', 'tcpmon.dll'), @('USB Monitor', 'usbmon.dll'), @('Virtual Port Monitor', 'VirtualMon.dll'), @('WSD Port', 'APMon.dll'), @('LPR Port', 'lprmon.dll'), @('Microsoft Shared Fax Monitor', 'FXSMON.DLL'))) { Add-Reg "$mon\$($m[0])" @{ Driver = $m[1] } }
    Add-Reg $pp @{ Directory = 'x64' }; Add-Reg "$pp\Print Processors\winprint" @{ Driver = 'winprint.dll' }
    Add-Reg "$sys\Control\NetworkProvider\Order" @{ ProviderOrder = 'RDPNP,P9NP,LanmanWorkstation,webclient,vmhgfs' }
    foreach ($p in @(@('RDPNP', 'drprov.dll'), @('P9NP', 'p9np.dll'), @('LanmanWorkstation', 'ntlanman.dll'), @('webclient', 'davclnt.dll'), @('vmhgfs', 'vmhgfs.dll'))) { Add-Reg "$sys\Services\$($p[0])\NetworkProvider" @{ ProviderPath = "$s32\$($p[1])" } }
    foreach ($a in @(@('osk', "$s32\osk.exe"), @('Narrator', "$s32\Narrator.exe"), @('magnifierpane', "$s32\Magnify.exe"), @('SpeechReco', '%SystemRoot%\speech\common\sapisvr.exe'), @('highcontrast', '1'), @('cursorscheme', ''), @('ScreenTint', 'screentint'))) { Add-Reg "$ats\$($a[0])" @{ StartExe = $a[1] } }
    Add-Reg "$nt\Accessibility" @{ Configuration = 'osk' }
    Add-Reg "$nt\AeDebug" @{ Debugger = '"C:\Windows\system32\vsjitdebugger.exe" -p %ld -e %ld' }
    Add-Reg "HKLM:\SOFTWARE\Microsoft\AMSI\Providers\$amsi"; Add-Reg $class @{ '(default)' = "`"$mp`"" }
    foreach ($f in $mp, 'C:\Program Files\Windows Defender\MpOav.dll', 'C:\Windows\System32\localspl.dll') { $script:Trust[$f] = 'Microsoft' }
    $script:Trust['C:\Windows\System32\vmhgfs.dll'] = 'Signed'
}
try {
    Set-StockWindows
    foreach ($n in $names) { $f = Find-Extra $n; Check (-not $f) "$n finds nothing on an untouched Windows: $($f -join ' / ')" }

    # the usual hijack: only the file behind a stock name is changed
    $swap = @(
        , @('TimeProvider', "$time\NtpClient", 'DllName', "$x\w32time.dll", "$s32\w32time.dll")
        , @('PrintMonitor', "$mon\Local Port", 'Driver', "$x\p.dll", 'localspl.dll')
        , @('PrintProcessors', "$pp\Print Processors\winprint", 'Driver', "$x\winprint.dll", 'winprint.dll')
        , @('NetProviders', "$sys\Services\webclient\NetworkProvider", 'ProviderPath', "$x\np.dll", "$s32\davclnt.dll")
        , @('AccessibilityAT', "$ats\osk", 'StartExe', "$s32\cmd.exe", "$s32\osk.exe")
        , @('AmsiOff', $class, '(default)', "$x\a.dll", '"C:\Program Files\Windows Defender\MpOav.dll"'))
    foreach ($c in $swap) {
        Set-StockWindows; Add-Reg $c[1] @{ $c[2] = $c[3] }; $script:Trust["$x\np.dll"] = 'Unsigned'
        Check (Find-Extra $c[0]) "$($c[0]) finds the swapped file"
        Repair-Extra $c[0]
        Check ("$(Get-Reg $c[1] $c[2])" -eq $c[4]) "$($c[0]): expected $($c[4]), got $(Get-Reg $c[1] $c[2])"
        Check (-not (Find-Extra $c[0])) "$($c[0]) finds nothing after the fix"
    }
    Check ((Get-Reg "$sys\Control\NetworkProvider\Order" 'ProviderOrder') -match 'webclient') 'a stock network provider stays in the order'
    Check ((Get-Reg "$nt\Accessibility" 'Configuration') -eq 'osk') 'a stock tool may still start at sign-in'
    # a stock tool started through another program's arguments, and a number that became a shell
    Set-StockWindows; Add-Reg "$ats\Narrator" @{ StartExe = "$s32\rundll32.exe"; StartParams = "$x\n.dll,Start" }; Add-Reg "$ats\highcontrast" @{ StartExe = "$s32\cmd.exe" }
    Check (@(Find-Extra AccessibilityAT).Count -eq 2) 'both changed tools are found'; Repair-Extra AccessibilityAT
    Check ((Get-Reg "$ats\Narrator" 'StartExe') -eq "$s32\Narrator.exe" -and $null -eq (Get-Reg "$ats\Narrator" 'StartParams') -and (Get-Reg "$ats\highcontrast" 'StartExe') -eq '1') 'both are as Windows sets them'
    # the debugger has no stock value to put back
    Set-StockWindows; Add-Reg "$nt\AeDebug" @{ Debugger = "$x\WerFault.exe -p %ld" }
    Check (@(Find-Extra AeDebug).Count -eq 1) 'a stock debugger name in another folder is found'; Repair-Extra AeDebug; Check ($null -eq (Get-Reg "$nt\AeDebug" 'Debugger')) 'and removed'

    # entries that are not Windows' own: unsigned ones go, a vendor's signed ones and an unsigned VM tool are reported
    Set-StockWindows
    Add-Reg "$time\Example" @{ DllName = "$x\t.dll" }; Add-Reg "$mon\Example" @{ Driver = 'example.dll' }; Add-Reg "$pp\Print Processors\example" @{ Driver = 'example.dll' }
    Add-Reg "$mon\Vendor Port" @{ Driver = 'vendormon.dll' }; $script:Trust['C:\Windows\System32\vendormon.dll'] = 'Signed'
    Add-Reg "$pp\Print Processors\vendor" @{ Driver = 'vendorpp.dll' }; $script:Trust['C:\Windows\System32\spool\prtprocs\x64\vendorpp.dll'] = 'Signed'
    Add-Reg "$sys\Services\vmhgfs\NetworkProvider" @{ ProviderPath = "$x\np.dll" }
    foreach ($n in $names) { Repair-Extra $n; if ($n -match '^Print|^Net') { Check (Test-Did '^! ') "$n reports the entry it keeps" } }
    foreach ($k in "$time\Example", "$mon\Example", "$pp\Print Processors\example") { Check (-not (Test-Reg $k)) "removed: $k" }
    foreach ($k in "$time\NtpClient", "$mon\Local Port", "$mon\Virtual Port Monitor", "$mon\LPR Port", "$mon\Vendor Port", "$pp\Print Processors\vendor", "$ats\ScreenTint") { Check (Test-Reg $k) "kept: $k" }
    Check ((Get-Reg "$sys\Control\NetworkProvider\Order" 'ProviderOrder') -eq 'RDPNP,P9NP,LanmanWorkstation,webclient,vmhgfs') 'the provider order stays'
    # network providers with a name of their own: a Windows feature is normal, a vendor's signed one is reported, an unsigned one or one without a file goes
    Set-StockWindows; Add-Reg "$sys\Control\NetworkProvider\Order" @{ ProviderOrder = 'RDPNP,NfsExample,VendorNP,OddNP,EmptyNP' }
    foreach ($p in @(@('NfsExample', "$s32\nfsexample.dll", 'Microsoft'), @('VendorNP', 'C:\Program Files\Vendor\np.dll', 'Signed'), @('OddNP', "$x\np.dll", 'Unsigned'))) {
        Add-Reg "$sys\Services\$($p[0])\NetworkProvider" @{ ProviderPath = $p[1] }; $script:Trust[[Environment]::ExpandEnvironmentVariables($p[1])] = $p[2] }
    $f = Find-Extra NetProviders; Check ($f.Count -eq 3 -and -not ($f -match 'NfsExample')) "network providers found: $($f -join ' / ')"
    Repair-Extra NetProviders
    Check ((Get-Reg "$sys\Control\NetworkProvider\Order" 'ProviderOrder') -eq 'RDPNP,NfsExample,VendorNP') "the provider order afterwards: $(Get-Reg "$sys\Control\NetworkProvider\Order" 'ProviderOrder')"
    Check ((Test-Did '^! .*VendorNP') -and -not (Test-Did '^file .*Vendor') -and (Test-Did '^file .*Example')) 'the signed one is reported and keeps its file'
    # the main review of the run looks at the debugger and the print processors before these findings: by the same rules
    $tk = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'), [ref]$null, [ref]$null)
    foreach ($s in $tk.EndBlock.Statements) { if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst]) { if ($s.Name -in 'Get-AeDebugHijacks', 'Get-ForeignPrintProcessors', 'Get-ServiceExe', 'Test-ReadmeNamesItem') { . ([scriptblock]::Create($s.Extent.Text)) } elseif ($s.Name -eq 'Invoke-Review') { $review = $s.Extent.Text } } }
    function Select-Items($Items, $Label, $AutoPick) { $Items | Where-Object { $_ } }
    $a = $review.IndexOf('    Select-Items (Get-AeDebugHijacks)'); $b = $review.IndexOf('    Select-Items (Get-RecoveryHijacks)'); $c = $review.IndexOf('    Select-Items (Get-ForeignPrintProcessors)'); $d = $review.IndexOf('    Select-Items (Get-VerifierDlls)')
    $part = [scriptblock]::Create($review.Substring($a, $b - $a) + $review.Substring($c, $d - $c))
    Set-StockWindows; $script:Did.Clear(); . $part; Check (-not $script:Did.Count) 'main review: nothing on an untouched Windows'
    Add-Reg "$pp\Print Processors\winprint" @{ Driver = "$x\winprint.dll" }; Add-Reg "$pp\Print Processors\example" @{ Driver = 'example.dll' }; Add-Reg "$nt\AeDebug" @{ Debugger = "$x\WerFault.exe -p %ld" }
    Add-Reg "$pp\Print Processors\vendor" @{ Driver = 'vendorpp.dll' }; $script:Trust['C:\Windows\System32\spool\prtprocs\x64\vendorpp.dll'] = 'Signed'
    $script:Did.Clear(); . $part
    Check ((Get-Reg "$pp\Print Processors\winprint" 'Driver') -eq 'winprint.dll') "main review: Windows' own print processor gets its file back"
    Check ((Test-Reg "$pp\Print Processors\vendor") -and (Test-Did '^! .*vendorpp') -and -not (Test-Reg "$pp\Print Processors\example")) "main review: a vendor's signed print processor stays, an unsigned one goes"
    Check ($null -eq (Get-Reg "$nt\AeDebug" 'Debugger')) 'main review: a stock debugger name in another folder is removed'
    $script:Did.Clear(); . $part; Check (-not (Test-Did '^\+')) 'main review: a second run changes nothing'
} finally { $env:windir, $env:SystemRoot, $env:ProgramData, $env:ProgramFiles = $oldEnv }
Complete-Test 'Stock registry entries: a swapped file is put back, foreign unsigned entries go, signed ones are reported'
