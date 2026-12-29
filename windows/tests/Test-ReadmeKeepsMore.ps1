# Check of the README rule (Test-ReadmeNamesItem in CyberPatriot-Toolkit.ps1) in the other steps that remove or switch off: a share,
# a flagged process, the AeDebug and Hangs debuggers and the SafeBoot shell, a print processor, a script a removed script calls, a
# listening backdoor's file, a program folder that is no installed program, and the inbound firewall rule of a remote-access tool stay
# when the README names them, with one warning each; what it does not name goes as before. A hidden share ($ at the end) and a renamed
# netcat are never kept by the README's words; without README text nothing changes.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReadmeKeepsMore.ps1   (no admin rights; stand-in registry and files, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Get-ReadmeText', 'Get-ReadmeItemWord', 'Test-ReadmeNamesItem', 'Test-KeptShare', 'Test-KeptProcess', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath',
        'Test-Required', 'Get-ServiceExe', 'Get-AeDebugHijacks', 'Get-RecoveryHijacks', 'Test-AutodialDllOk', 'Get-ForeignPrintProcessors', 'Remove-ScriptCallees',
        'Remove-Backdoor', 'Find-UnknownPrograms', 'Remove-StaleFirewallRules', 'Select-Items') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { [Console]::Out.WriteLine("FAILED: the toolkit has no $n"); exit 1 }
    . ([scriptblock]::Create($f.Extent.Text)) }
$a = $ast.Find({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$KeepShares' }, $false); . ([scriptblock]::Create($a.Extent.Text))
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$script:Out = [Collections.Generic.List[string]]::new(); $script:Did = [Collections.Generic.List[string]]::new()
function Warn($m) { $script:Out.Add("$m") }; function Say($m) { }; function Ok($m) { $script:Did.Add("ok $m") }; function Info($m) { }
function CanDestroy($w) { $true }; function Start-Sleep { }; function Get-Process { }; function Get-Launchers($Path) { }; function Get-StillRunPaths { }
function Get-FileTrust($File) { 'Unsigned' }
function Move-ToQuarantine($Path) { $script:Did.Add("quarantine $Path") }
function Remove-NetFirewallRule { [CmdletBinding()] param($Name) $script:Did.Add("rule $Name") }
function Get-NetFirewallRule { [CmdletBinding()] param($Name) }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $true }
function Get-Item { [CmdletBinding()] param($LiteralPath, [switch]$Force) if ($script:Orig.ContainsKey("$LiteralPath")) { [pscustomobject]@{ VersionInfo = [pscustomobject]@{ OriginalFilename = $script:Orig["$LiteralPath"] } } } }
# stand-in registry and folders: $Reg[path] = values, $Kids[path] = what Get-ChildItem lists there
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $Name)
    $h = $script:Reg["$Path$LiteralPath"]; if ($null -eq $h -or ($Name -and -not $h.Contains($Name))) { return }; [pscustomobject]$h }
function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, [switch]$Directory, [switch]$File, [switch]$Recurse, [switch]$Force) $script:Kids["$Path$LiteralPath"] }
function Get-Installed { }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) "cp-readmemore-$PID"; [void][IO.Directory]::CreateDirectory($Tmp)
$Auto = $true; $IsDC = $false; $BadSoftware = 'zz-none-zz'; $GamePattern = 'examplegame|othergame'; $RemoteToolPattern = 'exampledesk|otherdesk'; $ToolFilePattern = 'zz-none-zz'
$DefaultProgramDirs = '^(Common Files)$'; $DefaultRootDirs = '^(Windows|Users|Program Files)$'; $CodeExt = '.exe', '.cmd', '.ps1'
$env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'; $env:SystemDrive = 'C:'; $env:windir = 'C:\Windows'
$nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $penv = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments'
$fw = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
function Set-World {
    $script:Out.Clear(); $script:Did.Clear(); $script:ReadmeKept = $null; $script:Orig = @{ 'C:\Windows\System32\ExampleDesk.exe' = 'nc.exe' }
    $script:Reg = @{
        "$nt\AeDebug" = @{ Debugger = '"C:\ExampleCo\ExampleDebugger.exe" -p %ld' }; 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug' = @{ Debugger = 'C:\ProgramData\crash.exe -p %ld' }
        'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs' = @{ Debugger = 'C:\ExampleCo\ExampleDebugger.exe'; ReflectDebugger = 'C:\ProgramData\hang.exe' }
        'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot' = @{ AlternateShell = 'C:\ProgramData\shell.exe' }
        "$penv\Windows x64" = @{ Directory = 'x64' }; "$penv\Windows x64\Print Processors\winprint" = @{ Driver = 'winprint.dll' }
        "$penv\Windows x64\Print Processors\ExampleSpool" = @{ Driver = 'C:\ExampleCo\ExampleSpool.dll' }; "$penv\Windows x64\Print Processors\OtherProc" = @{ Driver = 'otherproc.dll' }
        $fw = [ordered]@{ R1 = 'v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\Program Files\ExampleDesk\ExampleDesk.exe|Name=ExampleDesk|'; R2 = 'v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\Program Files\OtherDesk\OtherDesk.exe|Name=OtherDesk|' }
    }
    $d = { param($p, $n) [pscustomobject]@{ Name = $n; FullName = "$p\$n"; PSPath = "$p\$n"; PSChildName = $n } }
    $script:Kids = @{
        $penv = @(& $d $penv 'Windows x64'); "$penv\Windows x64\Print Processors" = @('winprint', 'ExampleSpool', 'OtherProc' | ForEach-Object { & $d "$penv\Windows x64\Print Processors" $_ })
        'C:\Program Files' = @(); 'C:\Program Files (x86)' = @(); 'C:\' = @((& $d 'C:' 'ExampleGame'), (& $d 'C:' 'OtherGame'))
        'C:\ExampleGame' = @([pscustomobject]@{ Name = 'ExampleGame.exe'; FullName = 'C:\ExampleGame\ExampleGame.exe'; Extension = '.exe' })
        'C:\OtherGame' = @([pscustomobject]@{ Name = 'OtherGame.exe'; FullName = 'C:\OtherGame\OtherGame.exe'; Extension = '.exe' })
    }
}
function Set-Readme([string]$Text) {
    $f = [IO.Path]::Combine($Tmp, 'README.html'); [IO.File]::WriteAllText($f, $Text); $script:ReadmeText = $null
    $script:Cfg = @{ ReadmePath = $f; RequiredApps = @(); KeepPaths = @(); Shares = @(); KeepShares = @() }; Set-World }
function Share($Name, $Path) { Test-KeptShare ([pscustomobject]@{ Name = $Name; Path = $Path; Special = $false }) }
function Test-Everything([bool]$Named) {
    $what = if ($Named) { 'the README names it, yet' } else { 'the README does not name it, yet' }
    if ((Share 'ExampleData' 'C:\ExampleData') -ne $Named) { throw "share ExampleData: $what kept = $(-not $Named)" }
    if (Share 'Scratch' 'C:\Scratch') { throw 'a share the README does not name is kept' }
    if (Share 'ExampleData$' 'C:\ProgramData\ExampleData') { throw 'a hidden share is kept by the README''s words' }
    if ((Test-KeptProcess 'ExampleDesk' 'C:\ExampleCo\ExampleDesk.exe') -ne $Named) { throw "process ExampleDesk: $what kept = $(-not $Named)" }
    if (Test-KeptProcess 'nc' 'C:\Windows\nc.exe') { throw 'netcat was kept' }
    $ae = @(Get-AeDebugHijacks | ForEach-Object Debugger) -join ' | '; $want = @($(if (-not $Named) { '"C:\ExampleCo\ExampleDebugger.exe" -p %ld' }), 'C:\ProgramData\crash.exe -p %ld' | Where-Object { $_ }) -join ' | '
    if ($ae -ne $want) { throw "AeDebug debuggers to remove: $ae" }
    $rh = @(Get-RecoveryHijacks | ForEach-Object Name) -join ','; $want = @($(if (-not $Named) { 'Debugger' }), 'ReflectDebugger', 'AlternateShell' | Where-Object { $_ }) -join ','
    if ($rh -ne $want) { throw "recovery entries to change: $rh" }
    $pp = @(Get-ForeignPrintProcessors | ForEach-Object Name) -join ','; $want = @($(if (-not $Named) { 'ExampleSpool' }), 'OtherProc' | Where-Object { $_ }) -join ','
    if ($pp -ne $want) { throw "print processors to remove: $pp" }
    Remove-ScriptCallees @([pscustomobject]@{ Path = 'C:\ProgramData\ExampleCo\ExampleSync.ps1'; From = 'C:\ProgramData\start.cmd' }, [pscustomobject]@{ Path = 'C:\ProgramData\stage2.ps1'; From = 'C:\ProgramData\start.cmd' })
    Remove-Backdoor 'C:\ExampleCo\ExampleDesk.exe'; Remove-Backdoor 'C:\Windows\System32\ExampleDesk.exe'
    Find-UnknownPrograms; Remove-StaleFirewallRules
    $q = @($Did | Where-Object { $_ -match '^(quarantine|rule) ' }) -join ' | '
    $want = @(if (-not $Named) { 'quarantine C:\ProgramData\ExampleCo\ExampleSync.ps1' }; 'quarantine C:\ProgramData\stage2.ps1'; if (-not $Named) { 'quarantine C:\ExampleCo\ExampleDesk.exe' }
        'quarantine C:\Windows\System32\ExampleDesk.exe'; if (-not $Named) { 'quarantine C:\ExampleGame' }; 'quarantine C:\OtherGame'; if (-not $Named) { 'rule R1' }; 'rule R2') -join ' | '
    if ($q -ne $want) { throw "removed: $q`n  want: $want" }
}
try {
    Set-Readme '<p>The ExampleData share holds the quick brown fox reports. Staff use ExampleDesk to help each other, and the ExampleGame kiosk runs in the lobby.</p><p>Do not remove the ExampleSync job. The ExampleDebugger tool collects crash dumps, and print jobs go through the ExampleSpool processor.</p><p>Scans go to the drop folder.</p>'
    Test-Everything $true
    foreach ($w in 'Kept share ExampleData: the README names ExampleData', 'Kept process ExampleDesk: the README names ExampleDesk', 'Kept AeDebug debugger "C:\ExampleCo\ExampleDebugger.exe" -p %ld: the README names ExampleDebugger',
            'Kept Hangs Debugger = C:\ExampleCo\ExampleDebugger.exe: the README names ExampleDebugger', 'Kept print processor ExampleSpool: the README names ExampleSpool', 'Kept file ExampleSync.ps1: the README names ExampleSync',
            'Kept file ExampleDesk.exe: the README names ExampleDesk', 'Kept program folder ExampleGame: the README names ExampleGame', 'Kept firewall rule ExampleDesk: the README names ExampleDesk') {
        if (@($Out | Where-Object { $_ -eq $w }).Count -ne 1) { throw "not warned exactly once: '$w'; got: $($Out -join ' | ')" } }
    # a README that names none of them, and no README at all: everything goes as before
    Set-Readme '<p>The quick brown fox jumps over the lazy dog.</p>'; Test-Everything $false
    $script:ReadmeText = ''; $script:Cfg = @{ RequiredApps = @(); KeepPaths = @(); Shares = @(); KeepShares = @() }; Set-World; Test-Everything $false
    if ($Out -match '^Kept ') { throw "kept without the README naming it: $($Out -match '^Kept ' -join ' | ')" }
} finally { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
'README keeps more: shares, processes, debuggers, print processors, script callees, backdoor files, program folders and remote-tool firewall rules the README names stay with a warning'
