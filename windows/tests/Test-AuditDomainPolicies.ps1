# Check of Full-Audit.ps1's domain policy files with a sample SYSVOL: startup and logon scripts, preference tasks, services and
# Administrators members are flagged with the policy's name; harmless items are only listed; a broken file costs its own line.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditDomainPolicies.ps1   (no admin rights; writes only under TEMP)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Failed' }, $true) | Select-Object -First 1
if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
$m = [regex]::Match($src, '(?ms)^    \$sysvol = "[^\n]+\n(.*?)(?=^    \$acl = Get-Acl "\$env:windir\\SYSVOL\\sysvol")')
if (-not $m.Success) { throw 'domain policy block not found in Full-Audit.ps1' }
$root = Join-Path ([IO.Path]::GetTempPath()) "adp-$PID"; $sep = [IO.Path]::DirectorySeparatorChar
# the policy loop and its helpers are functions of the script
$fns = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'Show-SysvolPolicies', 'Get-GpoScripts', 'Get-GpoPreferences', 'Get-CommandFollow', 'Get-EncodedText', 'ConvertFrom-B64', 'Get-NamedPaths', 'Shorten', 'Test-OutsidePath' }, $false) | ForEach-Object { $_.Extent.Text })
$vars = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -in '$ScriptExtRx', '$DownloadRx' }, $false) | ForEach-Object { $_.Extent.Text })
function Look { }
$code = ($fns + $vars + @($m.Groups[1].Value)) -join "`n"
$code = if ($sep -eq '/') { $code -replace '\$sc\\(Scripts|Preferences)', '$$sc/$1' -replace '(Scripts)\\\$ini', '$1/$$ini' -replace 'windir\\SYSVOL', 'windir/SYSVOL' } else { $code }   # also runs off Windows
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
$id = '11111111-2222-3333-4444-555555555555'
$sysvol = Join-Path $root 'SYSVOL/domain/Policies'
function Put([string]$Rel, [string]$Text, [string]$Enc = 'UTF8') { $p = Join-Path (Join-Path $sysvol "{$id}") $Rel; $null = New-Item -ItemType Directory -Force (Split-Path $p); Set-Content -LiteralPath $p $Text -Encoding $Enc }
Put 'MACHINE/Scripts/scripts.ini' "`r`n[Startup]`r`n0CmdLine=C:\ProgramData\agent.bat`r`n0Parameters=/q`r`n[Shutdown]`r`n" 'Unicode'
Put 'USER/Scripts/psscripts.ini' "[Logon]`r`n0CmdLine=map.ps1`r`n0Parameters=`r`n" 'Unicode'
Put 'MACHINE/Preferences/ScheduledTasks/ScheduledTasks.xml' '<?xml version="1.0" encoding="utf-8"?><ScheduledTasks><ImmediateTaskV2 name="Sync"><Properties action="C" name="Sync" runAs="NT AUTHORITY\System"><Task version="1.3"><Actions><Exec><Command>C:\ProgramData\agent.exe</Command><Arguments>-s</Arguments></Exec></Actions></Task></Properties></ImmediateTaskV2><Task name="Old" disabled="1"><Properties action="U" name="Old" appName="C:\old.exe"/></Task></ScheduledTasks>'
Put 'MACHINE/Preferences/Groups/Groups.xml' '<Groups><Group name="Administrators (built-in)"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="EXAMPLE\helper" action="ADD" sid="S-1-5-21-1"/></Members></Properties></Group></Groups>'
Put 'MACHINE/Preferences/Services/Services.xml' '<NTServices><NTService name="Spooler"><Properties startupType="DISABLED" serviceName="Spooler" serviceAction="STOP"/></NTService></NTServices>'
Put 'USER/Preferences/Drives/Drives.xml' '<Drives><Drive name="S:"><Properties action="U" path="\\files\share"/></Drive></Drives>'
Put 'MACHINE/Preferences/Registry/Registry.xml' '<RegistrySettings><Registry name="Agent"><Properties action="U" hive="HKEY_LOCAL_MACHINE" key="Software\Microsoft\Windows\CurrentVersion\Run" name="Agent" value="C:\a.exe"/></Registry></RegistrySettings>'
Put 'MACHINE/Preferences/Files/Files.xml' '<Files><File'
$gpos = @([pscustomobject]@{ Id = [guid]$id; DisplayName = 'Workstations' })
$oldWin = $env:windir; $env:windir = $root
try {
    $script:out = @(); $script:flags = @()
    & { $ErrorActionPreference = 'SilentlyContinue'; trap { continue }; . ([scriptblock]::Create($code)) }   # as the script runs
    $want = "Domain policy 'Workstations' MACHINE Startup script: C:\ProgramData\agent.bat /q", "Domain policy 'Workstations' USER Logon script: map.ps1",
        "Domain policy 'Workstations' MACHINE preference ImmediateTaskV2 'Sync': action=C; runAs=NT AUTHORITY\System; name=Sync; runs C:\ProgramData\agent.exe -s",
        "Domain policy 'Workstations' MACHINE preference Group 'Administrators (built-in)': action=U; groupName=Administrators (built-in); members ADD EXAMPLE\helper",
        "Domain policy 'Workstations' MACHINE preference Registry 'Agent': action=U; hive=HKEY_LOCAL_MACHINE; key=Software\Microsoft\Windows\CurrentVersion\Run; name=Agent; value=C:\a.exe"
    foreach ($w in $want) { if ($w -notin $script:flags) { throw "not flagged: $w (got: $($script:flags -join ' | '))" } }
    if (@($script:flags -match '^could not check preference file .*Files\.xml').Count -ne 1) { throw "broken file not reported: $($script:flags -join ' | ')" }
    if ($script:flags.Count -ne $want.Count + 1) { throw "too many flags: $($script:flags -join ' | ')" }
    foreach ($w in "Drive 'S:'", "NTService 'Spooler'", "Task 'Old' (switched off)") { if (-not @($script:out | Where-Object { $_.Contains($w) }).Count) { throw "not listed: $w" } }
} finally { $env:windir = $oldWin; Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
'Full-Audit domain policies: scripts, tasks, services and Administrators members of every policy shown and flagged'
