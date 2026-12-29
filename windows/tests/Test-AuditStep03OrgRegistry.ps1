# Check of Full-Audit.ps1's step 3 registry walk (Search-OrgRegistry and $OrgRegPlaces): one walk for all the organisation's names
# finds them in vendor keys, services, Run keys, Uninstall, firewall rules and the names of classes, and it does not walk the whole
# registry: Microsoft's keys and the classes are read two levels and one level deep (names only), vendor keys to a depth limit,
# and each place stops at a cap. The registry is a stand-in with the methods of Microsoft.Win32.RegistryKey.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep03OrgRegistry.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Search-OrgRegistry', 'Get-OrgRx', 'Test-ReadmeNamesInFull', 'Select-OrgHits', 'Shorten' -Variable 'OrgRegPlaces', 'ScorerRx', 'KnownGoodPathRx')))

# The stand-in: a node is @{ V = @{ value = data }; S = @{ subkey = node } }; every key opened and every key whose values are read is noted.
$global:FakeOpened = New-Object System.Collections.Generic.List[string]; $global:FakeRead = New-Object System.Collections.Generic.List[string]
function New-FakeKey([string]$Name, $Node) {
    $o = [pscustomobject]@{ Name = $Name; Node = $Node }
    $o | Add-Member ScriptMethod GetSubKeyNames { @($this.Node.S.Keys) }
    $o | Add-Member ScriptMethod GetValueNames { $global:FakeRead.Add($this.Name); @($this.Node.V.Keys) }
    $o | Add-Member ScriptMethod GetValue { param($n, $d, $opt) $this.Node.V[$n] }
    $o | Add-Member ScriptMethod OpenSubKey { param($p) $n = $this.Node; $full = $this.Name
        foreach ($part in "$p" -split '\\') { if (-not $n.S -or -not $n.S.ContainsKey($part)) { return $null }; $n = $n.S[$part]; $full = "$full\$part" }
        $global:FakeOpened.Add($full); New-FakeKey $full $n }
    $o | Add-Member ScriptMethod Close { }
    $o
}
function N($V = @{}, $S = @{}) { @{ V = $V; S = $S } }
# Path 'A\B\C' made in a tree, the last node returned
function Add-Path($Root, [string]$Path) { $n = $Root; foreach ($p in $Path -split '\\') { if (-not $n.S.ContainsKey($p)) { $n.S[$p] = N }; $n = $n.S[$p] }; $n }

$hk = N
(Add-Path $hk 'SOFTWARE\ExampleCo\Agent').V['Path'] = 'C:\ProgramData\ExampleCo\agent.exe'
(Add-Path $hk 'SOFTWARE\Vendor Tools\Tools').V['InstallPath'] = 'C:\Program Files\Vendor Tools\'
(Add-Path $hk 'SOFTWARE\Deep\L1\L2\L3\L4').V['Home'] = 'C:\ExampleCo\near'          # depth 5: inside the limit
(Add-Path $hk 'SOFTWARE\Deep\L1\L2\L3\L4\L5\L6\L7\L8').V['Home'] = 'C:\ExampleCo\far'   # depth 9: past it
(Add-Path $hk 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run').V['SyncHelper'] = '"C:\ExampleCo\sync.exe" /quiet'
(Add-Path $hk 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{12345678-0000-0000-0000-000000000001}').V['DisplayName'] = 'ExampleCo Payroll'
(Add-Path $hk 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{12345678-0000-0000-0000-000000000002}').V['DisplayName'] = 'ExampleCo Helper'
(Add-Path $hk 'SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths').V['C:\ExampleCo'] = 0
(Add-Path $hk 'SOFTWARE\Microsoft\Windows NT\CurrentVersion').V['RegisteredOrganization'] = 'ExampleCo'
# a large part of Microsoft's keys and of the classes, each with the name deep inside: never read
foreach ($i in 1..200) { (Add-Path $hk "SOFTWARE\Microsoft\Bulk$i\Sub\Leaf").V['Note'] = "ExampleCo $i"; (Add-Path $hk "SOFTWARE\Classes\CLSID\{0000$i}\InprocServer32").V[''] = "C:\Windows\System32\x$i.dll" }
[void](Add-Path $hk 'SOFTWARE\Classes\ExampleCo.Agent')
(Add-Path $hk 'SOFTWARE\Classes\CLSID\{FFFF}\InprocServer32').V[''] = 'C:\ExampleCo\com.dll'
(Add-Path $hk 'SYSTEM\CurrentControlSet\Services\ExampleCoUpdate').V['ImagePath'] = 'C:\Tools\upd.exe'
(Add-Path $hk 'SYSTEM\CurrentControlSet\Services\Spooler').V['ImagePath'] = '%SystemRoot%\System32\spoolsv.exe'
(Add-Path $hk 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules').V['{AAAA}'] = 'v2.30|Action=Allow|Active=TRUE|Dir=In|LPort=4444|Name=ExampleCo Agent|'
$hklm = New-FakeKey 'HKEY_LOCAL_MACHINE' $hk

$t0 = Get-Date
$all = @(Search-OrgRegistry $hklm $OrgRegPlaces @('ExampleCo', 'EGS'))
$secs = ((Get-Date) - $t0).TotalSeconds
$note = @($all | Where-Object { $_.Note }); $hits = @($all | Where-Object { -not $_.Note })
Check ($note.Count -eq 1 -and $note[0].Keys -gt 0) "no summary of the walk: $($note.Note)"
$txt = @($hits | ForEach-Object { "$($_.Key) | $($_.Name) | $($_.Data)" })
foreach ($want in 'SOFTWARE\\ExampleCo\\Agent \| Path', 'SOFTWARE\\ExampleCo \| +\|', 'Deep\\L1\\L2\\L3\\L4 \| Home', 'CurrentVersion\\Run \| SyncHelper', 'Uninstall\\\{12345678-0000-0000-0000-000000000001\} \| DisplayName',
    'WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\\{12345678-0000-0000-0000-000000000002\}', 'Exclusions\\Paths \| C:\\ExampleCo', 'Services\\ExampleCoUpdate \| +\|',
    'FirewallRules \| \{AAAA\}', 'SOFTWARE\\Classes\\ExampleCo\.Agent \| +\|') {
    Check (@($txt -match $want).Count -ge 1) "not found in the registry walk: $want"
}
Check (-not ($txt -match 'L8 \| Home')) 'a vendor key past the depth limit was read'
Check (-not ($txt -match 'Bulk\d+\\Sub')) "Microsoft's keys were walked deeper than two levels"
Check (-not ($txt -match 'CLSID\\')) 'the classes were walked below their top level'
Check (-not @($global:FakeRead | Where-Object { $_ -match '\\SOFTWARE\\(WOW6432Node\\)?Classes\\|\\SOFTWARE\\Microsoft\\Bulk' }).Count) "values were read in the classes or in Microsoft's other keys: $(@($global:FakeRead | Select-Object -First 3) -join ', ')"
Check (-not @($global:FakeOpened | Where-Object { $_ -match '\\Classes\\|\\Bulk\d+\\Sub' }).Count) "keys below the names-only levels were opened: $(@($global:FakeOpened | Where-Object { $_ -match '\\Classes\\|\\Bulk\d+\\Sub' } | Select-Object -First 3) -join ', ')"
Check ($global:FakeOpened.Count -lt 400) "too many keys opened for the stand-in ($($global:FakeOpened.Count)): the walk is not limited"
Check ($secs -lt 30) "the walk of the stand-in took $([int]$secs) s"
# The places themselves: no place walks SOFTWARE, Microsoft's keys or the classes whole, and every place has a depth limit
foreach ($p in $OrgRegPlaces) {
    Check ($p.Depth -is [int] -and $p.Depth -ge 0 -and $p.Depth -le 6) "place $($p.Path) has no depth limit of 6 or less"
    if ($p.Path -match '^SOFTWARE(\\WOW6432Node)?$') { Check ($p.Skip -and 'Microsoft' -match $p.Skip -and 'Classes' -match $p.Skip) "place $($p.Path) also walks Microsoft's keys or the classes" }
    if ($p.Path -match '^SOFTWARE(\\WOW6432Node)?\\(Microsoft|Classes)$') { Check ($p.NamesOnly -and $p.Depth -le 2) "place $($p.Path) reads more than names two levels deep" }
}
# The cap: a place stops after so many keys and says so
$big = N; foreach ($i in 1..30) { [void](Add-Path $big "SOFTWARE\Wide\K$i") }
$c = @(Search-OrgRegistry (New-FakeKey 'HKEY_LOCAL_MACHINE' $big) @(@{ Path = 'SOFTWARE'; Depth = 3 }) @('ExampleCo') -Cap 10)
Check (@($c | Where-Object { $_.Note -match 'stopped after 10 keys in HKLM\\SOFTWARE' }).Count -eq 1) "the cap is not kept or not reported: $($c.Note)"
# What the walk finds goes through the same choice as before: the planted ones are findings, the README's program and the owner are not
$readme = "ExampleCo Windows Server README`nExampleCo is a small company that sells garden tools. The ExampleCo Payroll program must stay installed."
$sel = @(Select-OrgHits $hits 'ExampleCo' $readme @('server1', 'EXAMPLECO', 'exampleco.example'))
$fl = @($sel | Where-Object Flag | ForEach-Object Text)
foreach ($want in 'SOFTWARE\\ExampleCo\\Agent', 'CurrentVersion\\Run', 'Services\\ExampleCoUpdate', 'FirewallRules', 'Classes\\ExampleCo\.Agent', 'Exclusions\\Paths') { Check (@($fl -match $want).Count -eq 1) "not a finding: $want ($($fl -join ' / '))" }
Check (-not ($fl -match 'RegisteredOrganization|Payroll')) "the registered organisation or the README's program flagged: $($fl -join ' / ')"
Stop-AuditTest "Full-Audit step 3: one limited registry walk for all names finds vendor keys, services, Run, Uninstall, firewall rules and class names; Microsoft's keys and the classes are not walked whole"
