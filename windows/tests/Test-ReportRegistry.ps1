# Check of the registry keys a question names in Forensics-Report.ps1: a key with spaces is opened whole, with or without quotes and with
# more words after it; a value named with its key shows that key; only a key that is not there is reported as not found; a key with a
# great many subkeys does not stall the report. Reads keys every Windows has, changes none.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportRegistry.ps1
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
$real = ${function:Show-RegValues}
function Show-RegValues($Key, [int]$Max) { W "KEY $("$Key" -replace '^.*?::' -replace '\\$')" }
$hk = 'HKEY_LOCAL_MACHINE'
$cases = [ordered]@{
    'What is the value of Userinit in HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon?' = "KEY $hk\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    'See "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" for the port.' = "KEY $hk\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    'The key HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager was changed. Which value is new?' = "KEY $hk\SYSTEM\CurrentControlSet\Control\Session Manager"
    'What is in HKLM\SYSTEM\CurrentControlSet\Control\Lsa, and who added it?' = "KEY $hk\SYSTEM\CurrentControlSet\Control\Lsa"
    'What does HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit hold?' = "KEY $hk\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    'Under HKLM\SYSTEM\CurrentControlSet\Control\Lsa EXAMPLECORP is named. What is it?' = "KEY $hk\SYSTEM\CurrentControlSet\Control\Lsa"
}
foreach ($q in $cases.Keys) {
    $got = Invoke-Question $q
    Assert (($got | Where-Object { $_ -match '^KEY' }) -join '|' -eq $cases[$q]) "wrong key for: $q" $got
    Assert (-not ($got -match 'not found')) "called not found: $q" $got
}
$got = Invoke-Question 'Compare HKLM\SYSTEM\CurrentControlSet\Control\Session Manager with HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server.'
Assert (@($got -match '^KEY').Count -eq 2) 'two keys on one line: not both opened' $got
$got = Invoke-Question 'What is in HKLM\SOFTWARE\Microsoft\Windows NT\No Such Part\Deeper Key?'
Assert ($got -match 'Windows NT\\No Such Part\\Deeper not found' -and -not ($got -match '^KEY')) 'a missing key: want "not found" and no other key' $got
${function:Show-RegValues} = $real; $lines.Clear()
$t = [Diagnostics.Stopwatch]::StartNew(); Show-RegValues "Registry::$hk\SOFTWARE\Microsoft\Windows" 20
Assert ($t.Elapsed.TotalSeconds -lt 15) "listing a big key took $([int]$t.Elapsed.TotalSeconds) s"
Assert ($lines.Count -eq 21 -and $lines[20] -match 'more values') 'the value limit is not kept' $lines
$lines.Clear(); Show-RegValues "Registry::$hk\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Assert ($lines -match 'Winlogon\\Userinit = ') 'values not listed' $lines
'Question registry keys: keys with spaces opened whole, values shown with their key, big keys listed without a stall'
