# Check of Full-Audit.ps1's step 3 (the organisation's name): the name is taken from the README's title and first sentences (with
# its short forms); registry keys, scheduled tasks and folders or files that carry it are findings. Left out: the name inside this
# computer's or domain's own names, the organisation Windows was registered to, a thing the README names in full, and a longer word
# that only starts like it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep03OrgName.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Get-ReadmeSentences', 'Get-OrgNames', 'Get-OrgRx', 'ConvertFrom-RegQuery', 'Test-ReadmeNamesInFull', 'Select-OrgHits', 'Select-OrgTasks', 'Select-OrgItems', 'Shorten' -Variable 'OrgStopRx', 'ScorerRx', 'KnownGoodPathRx')))
$readme = "ExampleCo Windows Server README`nExampleCo is a small company that sells garden tools. The ExampleCo Payroll program must stay installed."
$names = @(Get-OrgNames $readme)
Check ($names -contains 'ExampleCo') "organisation name not found: $($names -join ', ')"
Check (-not ($names -match '^(Windows|Server|README)$')) "a word of the README form taken as the name: $($names -join ', ')"
$n2 = @(Get-OrgNames "Welcome to the Example Garden Supply`nYou are the new administrator.")
Check ($n2 -contains 'Example Garden Supply' -and $n2 -contains 'ExampleGardenSupply' -and $n2 -contains 'EGS') "names and short forms: $($n2 -join ', ')"
$reg = @('', 'HKEY_LOCAL_MACHINE\SOFTWARE\ExampleCo\Agent', '    Path    REG_SZ    C:\ProgramData\ExampleCo\agent.exe', '',
    'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion', '    RegisteredOrganization    REG_SZ    ExampleCo', '',
    'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History', '    DCName    REG_SZ    \\server1.exampleco.example', '',
    'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', '    DefaultDomainName    REG_SZ    EXAMPLECO', '    LastUsedUsername    REG_SZ    EXAMPLECO\alice', '',
    'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{12345678-0000-0000-0000-000000000001}', '    DisplayName    REG_SZ    ExampleCo Payroll', '',
    'HKEY_LOCAL_MACHINE\SOFTWARE\ExampleCompany', '',
    'End of search: 7 match(es) found.')
$sys = @('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ExampleCoUpdate', '    ImagePath    REG_EXPAND_SZ    C:\ExampleCo\upd.exe', '', 'End of search: 1 match(es) found.')
$hits = @(ConvertFrom-RegQuery $reg) + @(ConvertFrom-RegQuery $sys)
Check ($hits.Count -eq 8) "reg query lines read as $($hits.Count) hits"
$own = 'server1', 'EXAMPLECO', 'exampleco.example'
$sel = @(Select-OrgHits $hits 'ExampleCo' $readme $own)
$fl = @($sel | Where-Object Flag | ForEach-Object Text)
Check (@($fl -match 'SOFTWARE\\ExampleCo\\Agent').Count -eq 1) "the planted key is not a finding: $($fl -join ' / ')"
Check (@($fl -match 'Services\\ExampleCoUpdate').Count -eq 1) "the planted service is not a finding: $($fl -join ' / ')"
Check ($fl.Count -eq 2) "not two registry findings: $($fl -join ' / ')"
Check (@($sel | Where-Object { -not $_.Flag -and $_.Text -match 'README names it: ExampleCo Payroll' }).Count -eq 1) 'the program the README names is not listed as such'
$tasks = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'ExampleCo Backup'; Author = ''; Description = ''; Actions = @([pscustomobject]@{ Execute = 'cmd.exe'; Arguments = '/c C:\ExampleCo\b.cmd'; WorkingDirectory = '' }) },
    [pscustomobject]@{ TaskPath = '\Microsoft\Windows\Defrag\'; TaskName = 'ScheduledDefrag'; Author = 'Microsoft'; Description = ''; Actions = @([pscustomobject]@{ Execute = '%windir%\system32\defrag.exe'; Arguments = '-c -h -o'; WorkingDirectory = '' }) })
$t = @(Select-OrgTasks $tasks 'ExampleCo' $readme | Where-Object Flag)
Check ($t.Count -eq 1 -and $t[0].Text -match 'ExampleCo Backup') "tasks: $($t.Text -join ' / ')"
$i = @(Select-OrgItems @('C:\ExampleCo', 'C:\Program Files\Mozilla Firefox', 'C:\ProgramData\ExampleCompany', 'C:\Windows\System32\ExampleCoSvc.dll', 'C:\Bluefire') 'ExampleCo' $readme | Where-Object Flag)
Check (($i.Subject -join ',') -eq 'ExampleCo,ExampleCoSvc.dll') "folders and files: $($i.Text -join ' / ')"
Stop-AuditTest "Full-Audit step 3: the organisation's name from the README is searched in the registry, tasks and folders; own names, registered owner and README items left out"
