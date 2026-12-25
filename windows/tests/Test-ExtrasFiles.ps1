# Check of the CP-Extras.ps1 fixes that edit a file: SSH keys of administrators, Group Policy preference passwords, Firefox settings.
# What belongs to somebody else in the same file stays, and there is a copy of the file as it was. Uses a folder under TEMP.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFiles.ps1   (no admin rights)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
if (-not $onWindows) { return 'skipped: needs Windows paths' }
$null = New-Item $Tmp -ItemType Directory -Force; $ExtraQuarantine = Join-Path $Tmp 'q'
# paths written inside a block point at the folder under TEMP as well; no waiting for a browser to close
foreach ($n in 'AdminSshKey', 'GppHistory', 'Firefox') { foreach ($b in 'Detect', 'Fix') {
    $Extras[$n][$b] = [scriptblock]::Create("$($Extras[$n][$b])".Replace('C:\ProgramData\ssh\administrators_authorized_keys', "$Tmp\keys").Replace("'C:\Windows\SYSVOL','C:\ProgramData\Microsoft\Group Policy\History'", "'$Tmp\SYSVOL', '$Tmp\Group Policy\History'").Replace('C:\Users\*\', "$Tmp\Users\*\").Replace('Start-Sleep 1', '')) } }
$ExtraAdminKeyFile = "$Tmp\keys"; $GppFolders = "$Tmp\SYSVOL", "$Tmp\Group Policy\History"
$FirefoxPrefFiles = "$Tmp\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js", "$Tmp\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js"
function Get-LocalUser { [CmdletBinding()] param() foreach ($n in 'Administrator', 'alice', 'bob', 'carol') { [pscustomobject]@{ Name = $n } } }
function Get-Process { [CmdletBinding()] param([Parameter(ValueFromRemainingArguments)]$Name) }
$utf8 = New-Object Text.UTF8Encoding($false)

# --- SSH keys
$good = 'ssh-ed25519 AAAAC3a alice@desk', 'ssh-ed25519 AAAAC3b alice@desk ', 'ssh-rsa AAAAB3c EXAMPLE\alice@laptop', '# office keys', 'ssh-ed25519 AAAAC3d', 'ssh-ed25519 AAAAC3e Alice Smith laptop', "sk-ssh-ed25519@openssh.com AAAAG alice's caf$([char]0xE9) key"
$ask = 'ssh-rsa AAAAB3e rsa-key-20240115', 'ssh-ed25519 AAAAC3j ed25519-key-20240115', 'ssh-ed25519 AAAAC3f Administrator@badhost', 'ssh-ed25519 AAAAC3g bob@pc', 'ssh-ed25519 AAAAC3h spare laptop'
$evil = 'ssh-ed25519 AAAAC3x root@badhost', 'command="cmd.exe" ssh-rsa AAAAB3y mallory'
[IO.File]::WriteAllLines("$Tmp\keys", [string[]]($good + $evil + $ask), $utf8)
Repair-Extra AdminSshKey
$now = if ([IO.File]::Exists("$Tmp\keys")) { [IO.File]::ReadAllLines("$Tmp\keys") }
foreach ($l in $good + $ask) { Check ($now -ccontains $l) "SSH key stays: $l" }
foreach ($l in $evil) { Check ($now -notcontains $l) "SSH key goes: $l" }
foreach ($l in @('ssh-ed25519 AAAAC3d') + $ask) { Check (Test-Did "^! .*: $([regex]::Escape($l))$") "SSH key is reported: $l" }
Check (@(Get-ChildItem "$Tmp\q\*keys*").Count -eq 1) 'a copy of the key file is kept'
Repair-Extra AdminSshKey; Check (-not (Test-Did '^\+')) 'a second run changes nothing'
[IO.File]::WriteAllLines("$Tmp\keys", [string[]]$evil, $utf8); Repair-Extra AdminSshKey
Check (-not [IO.File]::Exists("$Tmp\keys") -and @(Get-ChildItem "$Tmp\q\*keys*").Count -eq 2) 'only planted keys: the file goes, a copy stays'
[IO.File]::WriteAllLines("$Tmp\keys", [string[]]($good[0], $evil[0]), $utf8); [IO.File]::SetAttributes("$Tmp\keys", 'Hidden, ReadOnly'); Repair-Extra AdminSshKey
Check ("$([IO.File]::ReadAllLines("$Tmp\keys"))" -ceq $good[0] -and "$([IO.File]::GetAttributes("$Tmp\keys"))" -eq 'ReadOnly, Hidden') 'a hidden, read-only key file is repaired and keeps its attributes'
[IO.File]::SetAttributes("$Tmp\keys", 'Normal')
$Cfg.Admins = @('dave'); $Cfg.Users = @(); [IO.File]::WriteAllLines("$Tmp\keys", [string[]]@('ssh-ed25519 AAAAC3i dave@desk'), $utf8)
Check (-not (Find-Extra AdminSshKey)) 'a README administrator without a local account (domain) keeps the key'

# --- Group Policy preferences
$gpo = "$Tmp\SYSVOL\domain\Policies\{1}\Machine\Preferences"; $null = New-Item "$gpo\Groups", "$gpo\Drives", "$Tmp\Group Policy\History\{1}" -ItemType Directory -Force
$drive = '<Drives><Drive name="S:"><Properties path="\\srv\staff" userName="" cpassword="" letter="S"/></Drive></Drives>'
$groups = "<Groups>`r`n<User name=`"helper`"><Properties action=`"U`" cpassword=`"QUJD`" userName=`"helper`"/></User>`r`n<Group name=`"Remote Desktop Users`"><Properties caf$([char]0xE9)=`"1`"/></Group></Groups>"
[IO.File]::WriteAllText("$gpo\Drives\Drives.xml", $drive, $utf8); [IO.File]::WriteAllText("$gpo\Groups\Groups.xml", $groups, $utf8); [IO.File]::WriteAllText("$Tmp\Group Policy\History\{1}\Groups.xml", $groups, $utf8)
$f = Find-Extra GppHistory; Check ($f.Count -eq 2 -and -not ($f -match 'Drives\.xml')) "an empty cpassword is not a password: $($f -join ', ')"
function Move-ExtraFile($p) { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $p; $script:Did.Add("file $p") }
Repair-Extra GppHistory
Check ([IO.File]::Exists("$gpo\Drives\Drives.xml") -and [IO.File]::ReadAllText("$gpo\Drives\Drives.xml") -ceq $drive) 'the drive map stays as it was'
$t = if ([IO.File]::Exists("$gpo\Groups\Groups.xml")) { [IO.File]::ReadAllText("$gpo\Groups\Groups.xml") }
Check ($t -ceq $groups.Replace(' cpassword="QUJD"', '')) "the policy loses the password and nothing else: $t"
Check (@(Get-ChildItem "$Tmp\q\*Groups.xml*").Count -eq 1) 'a copy of the policy file is kept'
Check (Test-Did '^file .*History') 'the cached copy goes to quarantine'
Check (-not (Find-Extra GppHistory)) 'nothing is found afterwards'

# --- Firefox: an empty user.js in the first profile, an accented folder name in the second
$p1 = "$Tmp\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\1"; $p2 = "$Tmp\Users\b\AppData\Roaming\Mozilla\Firefox\Profiles\2"; $null = New-Item $p1, $p2 -ItemType Directory -Force
[IO.File]::WriteAllText("$p1\prefs.js", ''); [IO.File]::WriteAllText("$p1\user.js", '')
$name = "user_pref(`"browser.download.dir`", `"C:\\Users\\Ren$([char]0xE9)`");"
[IO.File]::WriteAllText("$p2\prefs.js", "$name`nuser_pref(`"browser.safebrowsing.malware.enabled`", false);`n", $utf8); [IO.File]::SetAttributes("$p2\prefs.js", 'ReadOnly')
Repair-Extra Firefox
$t = [IO.File]::ReadAllText("$p2\prefs.js")
Check (-not (Test-Did 'CRASH|NOT written')) 'an empty preference file does not stop the fix'
Check ($t.Contains('malware.enabled", true)')) 'the second profile is repaired'
Check ($t.Contains($name)) 'an accented folder name is kept'
Check ([IO.File]::Exists("$p2\prefs.js.cp-backup") -and [IO.File]::ReadAllText("$p2\prefs.js.cp-backup").Contains('malware.enabled", false)')) 'the file as it was is kept beside it'
Repair-Extra Firefox; Check ([IO.File]::ReadAllText("$p2\prefs.js") -ceq $t) 'a second run writes the same file'; [IO.File]::SetAttributes("$p2\prefs.js", 'Normal')
Complete-Test 'SSH keys, Group Policy preferences and Firefox settings: only the bad part goes, a copy is kept'
