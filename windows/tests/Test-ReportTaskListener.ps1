# Check of Forensics-Report.ps1 with stand-in tasks and listeners: a question about a task that starts at boot, or a script that
# listens, prints the boot task with the script it runs and, beside it, the listener whose command line (or a parent's) runs that
# script or program, with its port; a task that starts at logon is printed when its program listens; a daily task that does not
# listen and Windows' own boot task are not; a listening script no task starts is printed with its script for a question on listening.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportTaskListener.ps1   (writes a few files under TEMP, or Public Documents)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$base = [IO.Path]::GetTempPath(); if ($base -match '(?i)\\AppData\\') { $base = [Environment]::GetFolderPath('CommonDocuments') }
$root = Join-Path $base "cp-tasklisten-$PID"
function New-Trigger($Kind) { [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = "MSFT_Task${Kind}Trigger" }; StartBoundary = '' } }
function New-Task($Path, $Name, $Kind, $Execute, $Arguments) {
    [pscustomobject]@{ TaskPath = $Path; TaskName = $Name; Triggers = @(New-Trigger $Kind); Actions = @([pscustomobject]@{ Execute = $Execute; Arguments = $Arguments }); Principal = [pscustomobject]@{ UserId = 'SYSTEM'; RunLevel = 'Highest' } } }
function New-Proc($Id, $Parent, $Name, $Cmd) { [pscustomobject]@{ ProcessId = $Id; ParentProcessId = $Parent; Name = $Name; CommandLine = $Cmd; CreationDate = $null } }
try {
    $svc = Join-Path $root 'svc'; $x = Join-Path $root 'web'; [void][IO.Directory]::CreateDirectory($svc); [void][IO.Directory]::CreateDirectory($x)
    $listen = Join-Path $svc 'listen.ps1'; $start = Join-Path $svc 'start.bat'; $clean = Join-Path $svc 'clean.bat'; $serve = Join-Path $x 'serve.py'
    [IO.File]::WriteAllText($listen, "`$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 4444); `$l.Start()`r`n")
    [IO.File]::WriteAllText($start, "@echo off`r`nhelper.exe -l -p 5555`r`n"); [IO.File]::WriteAllText($clean, "del /q old.log`r`n")
    [IO.File]::WriteAllText($serve, "import socket`r`n")
    $standInTasks = @((New-Task '\' 'ExampleBoot' 'Boot' 'powershell.exe' "-WindowStyle Hidden -File `"$listen`""),
        (New-Task '\' 'ExampleChain' 'Boot' 'cmd.exe' "/c `"$start`""),
        (New-Task '\' 'ExampleRelay' 'Logon' 'C:\Tools\relay.exe' '-l 8081'),
        (New-Task '\' 'ExampleClean' 'Daily' 'cmd.exe' "/c `"$clean`""),
        (New-Task '\Microsoft\Windows\Example\' 'StockBoot' 'Boot' 'C:\Windows\System32\stock.exe' ''))
    function Get-ScheduledTask { $standInTasks }
    $standInProcs = @((New-Proc 4 0 'System' ''), (New-Proc 900 600 'powershell.exe' "`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`" -WindowStyle Hidden -File `"$listen`""),
        (New-Proc 901 600 'relay.exe' 'C:\Tools\relay.exe -l 8081'), (New-Proc 904 600 'cmd.exe' "C:\Windows\system32\cmd.exe /c `"$start`""),
        (New-Proc 905 904 'helper.exe' 'helper.exe -l -p 5555'), (New-Proc 906 1 'python.exe' "python.exe `"$serve`""), (New-Proc 600 4 'services.exe' 'C:\Windows\system32\services.exe'))
    function Get-CimInstance { $standInProcs }
    function Get-NetTCPConnection { foreach ($p in @(@(445, 4), @(4444, 900), @(8081, 901), @(5555, 905), @(9000, 906))) { [pscustomobject]@{ LocalPort = $p[0]; LocalAddress = '0.0.0.0'; OwningProcess = $p[1] } } }
    function Get-NetUDPEndpoint { }
    $script:Tasks = $null; $script:ListenRows = $null
    $got = @(Invoke-Question "A scheduled task starts a script when the computer boots. On which port does that script listen?`r`n`r`nANSWER: ")
    Assert ($got -match 'ExampleBoot ->') 'the boot task is not printed' $got
    Assert ($got -match "script .*listen\.ps1") 'the script the boot task runs is not printed' $got
    Assert ($got -match 'LISTENER TCP port 4444 on 0\.0\.0\.0 - powershell pid 900') 'the listener of the boot task''s script is not printed' $got
    Assert ($got -match 'LISTENER TCP port 5555 .*helper') 'the listener a boot task starts through cmd and a batch file is not printed' $got
    Assert ($got -match 'ExampleRelay ->' -and $got -match 'LISTENER TCP port 8081') 'a task whose program listens is not printed with its listener' $got
    Assert (-not ($got -match 'ExampleClean|StockBoot|port 445\b')) 'a task that neither starts at boot nor listens, Windows'' own task or another listener is printed' $got
    $i = [array]::IndexOf($got, @($got -match 'ExampleBoot ->')[0]); $j = [array]::IndexOf($got, @($got -match 'port 4444')[0])
    Assert ($j -gt $i -and @($got[$i..$j] -match ' -> ').Count -eq 1) 'the listener is not printed next to its task' $got
    $got = @(Invoke-Question "Which script listens for connections on this computer?`r`n`r`nANSWER: ")
    Assert ($got -match 'LISTENER TCP port 9000 .*no task starts it' -and $got -match 'script .*serve\.py') 'a listening script no task starts is not printed with its script' $got
    $got = @(Invoke-Question "Which program did alice install last?`r`n`r`nANSWER: ")
    Assert (-not ($got -match 'LISTENER|TASKS that')) 'tasks and listeners are printed for a question about neither' $got
    'Report tasks and listeners: a boot task with its script and the port its listener uses, matched by command line'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
