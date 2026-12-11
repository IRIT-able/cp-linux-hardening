# Read-only check of the -Audit preview helpers.  Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditPreview.ps1
# Loads only those functions from the toolkit: no admin rights needed. Creates and removes C:\cp-preview-test, nothing else.
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$fns = 'Test-Suspect', 'Get-RunEntries', 'Test-SuspectRun', 'Test-SuspectTask', 'Get-StartupItems', 'Get-WmiPersistence',
       'Get-BadFileHits', 'Test-AutoDeleteFile', 'Test-KeptPath', 'Get-SensitiveHits', 'Test-AutoQuarantineSensitive', 'Set-Reg', 'Test-Desired', 'Save-Desired', 'Read-Desired',
       'Get-LaunchPaths', 'Test-ScriptLauncher', 'Get-FileTrust', 'Get-ServiceExe', 'Test-SuspectService', 'Get-SuspectServices', 'Get-ProgramVerdict',
       'Test-Required', 'Test-RemoveListed', 'Get-IfeoDebuggers', 'Get-AccessibilityFakes', 'Get-Listeners', 'Get-Installed',
       'Get-QuestionText', 'Get-AutoAnswer', 'Resolve-QuestionPath', 'Set-ForensicsAnswers', 'Get-RenamedToolHits', 'CanDestroy', 'Get-NonDefaultShares', 'Get-ScanRoots', 'Test-SharingNeeded'
$vars = 'SuspectCmd', 'TrustedExe', 'RunKeys', 'WmiDefault', 'MediaExt', 'ImageExt', 'SuspectName', 'SuspectExt', 'NotScanned',
        'ToolFilePattern', 'TextExt', 'SensitivePattern', 'SensitiveName', 'BadSoftware', 'GamePattern', 'RemoteToolPattern', 'Desired',
        'RmmPattern', 'LaunchTrusted', 'ScriptExtRx', 'ServiceKeep', 'GoodServices', 'BadServices', 'CodeExt', 'script:SigCache'
foreach ($a in $ast.EndBlock.Statements) {
    if ($a -is [System.Management.Automation.Language.AssignmentStatementAst] -and $a.Left.VariablePath.UserPath -in $vars) { . ([scriptblock]::Create($a.Extent.Text)) }
    if ($a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $fns) { . ([scriptblock]::Create($a.Extent.Text)) }
}
$missing = $fns | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) }
if ($missing) { throw "not loaded: $missing" }
$script:warned = @(); function Warn($m) { $script:warned += $m }; function Ok($m) {}; function Info($m) {}

$Cfg = @{ KeepPaths = @(); Shares = @(); QuarantineSensitiveInShares = $true; RequiredApps = @(); RemoveSoftware = @(); CriticalServices = @() }
$t = Join-Path $env:SystemDrive\ 'cp-preview-test'; Remove-Item $t -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$t\Users\cal\Desktop", "$t\Users\bob\Music", "$t\ClientFiles", "$t\Games\Pinball", "$t\Users\bob\Saved Games" | Out-Null
Set-Content "$t\Games\Pinball\Pinball.exe" 'x'
Set-Content "$t\Users\bob\Saved Games\desktop.ini" 'x'
Set-Content "$t\Users\cal\Desktop\irs-portal-logins.txt" '# do not share!!'
Set-Content "$t\Users\bob\Music\beach-mix.mp3" 'x'
Set-Content "$t\ClientFiles\intake-call-recording.mp3" 'x'
Set-Content "$t\Users\cal\Desktop\notes.txt" 'nothing to see'
Set-Content "$t\Users\cal\Desktop\ftp-list.txt" "# do not share!!`r`nvendor-ftp : jjpmic98`r`nold-admin : dnhhtk44"

$hits = @(Get-BadFileHits @($t) $false)
$del = @($hits | Where-Object { Test-AutoDeleteFile $_ } | ForEach-Object { $_.File.Name })
"bad-file hits: $(@($hits | ForEach-Object { $_.File.Name }) -join ', ')   auto-delete: $($del -join ', ')"
if ($del -notcontains 'beach-mix.mp3' -or $del -notcontains 'intake-call-recording.mp3') { throw 'media not picked for deletion without KeepPaths' }
if ($del -notcontains 'Pinball.exe') { throw 'loose game not picked for deletion' }
if ($del -contains 'desktop.ini') { throw 'Saved Games desktop.ini picked for deletion' }
$Cfg.KeepPaths = @("$t\ClientFiles")
$del = @($hits | Where-Object { Test-AutoDeleteFile $_ } | ForEach-Object { $_.File.Name })
"with KeepPaths ClientFiles, auto-delete: $($del -join ', ')"
if ($del -contains 'intake-call-recording.mp3') { throw 'KeepPaths file would be deleted' }

$sens = @(Get-SensitiveHits @("$t\Users"))
"sensitive hits: $(@($sens | ForEach-Object { $_.File.Name }) -join ', ')"
if (@($sens | ForEach-Object { $_.File.Name }) -notcontains 'irs-portal-logins.txt') { throw 'login file not found' }
if (@($sens | ForEach-Object { $_.File.Name }) -notcontains 'ftp-list.txt') { throw 'credential list (name : password lines) not found' }
if (@($sens | ForEach-Object { $_.File.Name }) -contains 'notes.txt') { throw 'plain notes flagged as sensitive' }
if (-not (Test-AutoQuarantineSensitive $sens[0] @("$t\Users"))) { throw 'login file under an auto root not quarantined' }
New-Item -ItemType Directory -Force "$t\Finance" | Out-Null; Set-Content "$t\Finance\Accounts Payable 2024.csv" 'vendor,amount'
$fin = @(Get-SensitiveHits @("$t\Finance")) | Where-Object { $_.File.Name -like 'Accounts*' }
if (-not $fin) { throw 'accounts file in a share not even reported' }
if (Test-AutoQuarantineSensitive $fin[0] @("$t\Users", "$t\Finance")) { throw 'business accounts file in a share would be quarantined' }
if (Test-AutoQuarantineSensitive $sens[0] @("$t\Shares")) { throw 'quarantined outside the auto roots' }
"login file: quarantined under C:\Users-style root, only reported elsewhere"

$run = @(Get-RunEntries); "this PC: $($run.Count) Run entries, suspect: $(@($run | Where-Object { Test-SuspectRun $_ } | ForEach-Object { $_.Name }) -join ', ')"
$tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and (Test-SuspectTask $_) }); "this PC: suspect tasks: $($tasks.Count)"
"this PC: startup items: $(@(Get-StartupItems).Count)   WMI subscriptions: $(@(Get-WmiPersistence).Count)"
Remove-Item $t -Recurse -Force

# Script launchers: cmd/powershell/wscript are trusted, the script they run is not when it is outside Windows / Program Files.
function Expect($what, $got, $want) { if ([bool]$got -ne $want) { throw "launcher check failed ($what): got $got" } }
Expect 'cmd /c ProgramData cmd' (Test-ScriptLauncher 'C:\Windows\System32\cmd.exe /c C:\ProgramData\x.cmd') $true
Expect 'powershell -File Public ps1' (Test-ScriptLauncher 'powershell.exe -NoProfile -File C:\Users\Public\x.ps1') $true
Expect 'wscript js' (Test-ScriptLauncher 'wscript.exe "C:\Tools\a.js"') $true
Expect 'env var vbs' (Test-ScriptLauncher '%ProgramData%\x.vbs') $true
Expect 'wsf' (Test-ScriptLauncher 'cmd.exe /c C:\Games\run.wsf') $true
Expect 'script in Program Files' (Test-ScriptLauncher 'cmd.exe /c "C:\Program Files\Vendor\u.cmd"') $false
Expect 'script in Windows' (Test-ScriptLauncher 'cmd.exe /c C:\Windows\Temp\x.cmd') $false
Expect 'Bluefire script' (Test-ScriptLauncher 'cmd.exe /c C:\Bluefire\engine.cmd') $false
Expect 'svchost' (Test-ScriptLauncher 'C:\Windows\System32\svchost.exe -k netsvcs') $false
Expect 'data file' (Test-ScriptLauncher 'cmd.exe /c type C:\tools\data.json') $false
Expect 'Run entry with script' (Test-SuspectRun ([pscustomobject]@{ Name = 'u'; Cmd = 'cmd.exe /c C:\ProgramData\u.wsf' })) $true
Expect 'Run entry Bluefire' (Test-SuspectRun ([pscustomobject]@{ Name = 'BluefireStart'; Cmd = 'C:\Bluefire\start.exe' })) $false
$tk = { param($path, $args1, $name = 'x') [pscustomobject]@{ TaskPath = '\'; TaskName = $name; Actions = @([pscustomobject]@{ Execute = $path; Arguments = $args1 }) } }
Expect 'task script' (Test-SuspectTask (& $tk 'cmd.exe' '/c C:\ProgramData\x.wsf')) $true
Expect 'task Windows exe' (Test-SuspectTask (& $tk 'C:\Windows\System32\defrag.exe' '-c')) $false
Expect 'task Bluefire' (Test-SuspectTask (& $tk 'cmd.exe' '/c C:\Bluefire\x.cmd' 'BluefireTask')) $false
"launchers: scripts outside Windows / Program Files flagged, Windows, Program Files and Bluefire not"

# Backdoor services (fake Win32_Service objects).
$sv = { param($name, $path, $type = 'Own Process') [pscustomobject]@{ Name = $name; DisplayName = $name; PathName = $path; ServiceType = $type } }
Expect 'service script' (Test-SuspectService (& $sv 'upd' 'cmd.exe /c C:\ProgramData\x.js')) $true
Expect 'service exe in ProgramData' (Test-SuspectService (& $sv 'upd' '"C:\ProgramData\svc\update.exe" -run')) $true
Expect 'service exe in user folder' (Test-SuspectService (& $sv 'upd' 'C:\Users\Public\svc.exe')) $true
Expect 'VMware Tools' (Test-SuspectService (& $sv 'VMTools' '"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe"')) $false
Expect 'Bluefire engine' (Test-SuspectService (& $sv 'BluefireEngine' 'C:\Bluefire\engine.exe')) $false
Expect 'driver' (Test-SuspectService (& $sv 'drv' 'C:\Temp\d.sys' 'Kernel Driver')) $false
Expect 'svchost' (Test-SuspectService (& $sv 'Spooler2' 'C:\Windows\system32\svchost.exe -k netsvcs')) $false
Expect 'missing exe in Program Files' (Test-SuspectService (& $sv 'vend' '"C:\Program Files\NoSuchVendor\x.exe"')) $false
$Cfg.CriticalServices = @('upd'); Expect 'critical service' (Test-SuspectService (& $sv 'upd' 'C:\ProgramData\x.exe')) $false; $Cfg.CriticalServices = @()
$Cfg.RequiredApps = @('Acme Backup'); Expect 'required app service' (Test-SuspectService (& $sv 'acme' '"C:\ProgramData\Acme Backup\a.exe"')) $false; $Cfg.RequiredApps = @()
$svs = @(Get-SuspectServices); "this PC: suspect services: $(@($svs | ForEach-Object { $_.Name }) -join ', ')"
"services: script / odd-location services flagged; VMware, Bluefire, drivers, critical and required not"

# Every installed program gets a verdict.
$Cfg.RequiredApps = @('7-Zip'); $Cfg.RemoveSoftware = @('Acme Toy')
foreach ($c in @(@('7-Zip 24.05', 'KEEP'), @('Wireshark 4.2', 'REMOVE'), @('Steam', 'REMOVE'), @('Acme Toy Plus', 'REMOVE'), @('Notepad++', 'UNKNOWN'), @('Microsoft Edge', 'UNKNOWN'), @('VMware Tools', 'UNKNOWN'))) {
    if ((Get-ProgramVerdict $c[0]) -ne $c[1]) { throw "verdict for $($c[0]): $(Get-ProgramVerdict $c[0]), want $($c[1])" }
}
$Cfg.RequiredApps = @('Wireshark'); if ((Get-ProgramVerdict 'Wireshark 4.2') -ne 'KEEP') { throw 'required prohibited app not KEEP' }
$Cfg.RequiredApps = @(); $Cfg.RemoveSoftware = @()
"verdicts: KEEP / REMOVE / UNKNOWN as expected"

# Games: names that must match, business software that must not.
foreach ($g in 'Solitaire Collection', 'FreeCell', 'SteamLibrary', 'Minecraft', 'Games', 'GOG Galaxy', 'Epic Games', 'itch', 'Roblox Player', 'Supertux', 'Pinball', 'SpaceCadet', 'Solitaire Deluxe', 'Mahjong Titans', 'Minesweeper Classic', 'Chess Titans') { if ($g -notmatch $GamePattern) { throw "game not matched: $g" } }
foreach ($g in 'Microsoft Office', 'QuickBooks', 'Adobe Reader', 'OriginLab', 'Zoom', 'Notepad++', 'LibreOffice', '7-Zip', 'Sage 50', 'Python311', 'Steamship Billing') { if ($g -match $GamePattern) { throw "business software matched as a game: $g" } }
$gt = Join-Path $env:SystemDrive\ 'cp-preview-test2'; Remove-Item $gt -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$gt\Shared", "$gt\Games\Chess" | Out-Null; Set-Content "$gt\Shared\readme.txt" 'x'; Set-Content "$gt\Games\Chess\chess.exe" 'x'
if (@(Get-ChildItem $gt\Shared -Recurse -File -Force | Where-Object { $_.Extension -in $CodeExt }).Count) { throw 'folder without exe/script counted as a program' }
if (-not @(Get-ChildItem $gt\Games -Recurse -File -Force | Where-Object { $_.Extension -in $CodeExt }).Count) { throw 'game folder with an exe not seen' }
Remove-Item $gt -Recurse -Force
"games: pattern ok, folders without executables are skipped"
"this PC: IFEO debuggers: $(@(Get-IfeoDebuggers).Count)   replaced accessibility tools: $(@(Get-AccessibilityFakes).Count)   listeners running a script: $(@(Get-Listeners 1 0 | Where-Object { $_.Scripts.Count }).Count)"

# Verify: what the run set is re-read; a reverted value is reported with its fix (HKCU test key, removed after).
$k = 'HKCU:\Software\cp-verify-test'
Set-Reg $k Probe 1 'test value'
$script:warned = @(); Test-Desired
if ($script:warned) { throw "fresh setting reported as not set: $script:warned" }
Set-ItemProperty $k Probe 0
$script:warned = @(); Test-Desired
if (-not ($script:warned -match 'NOT SET: test value .*fix: ')) { throw "reverted setting not reported: $script:warned" }
# -Verify reloads the saved list: every entry must come back as its own setting (PS 5.1 ConvertFrom-Json quirk).
$Here = Join-Path $env:TEMP 'cp-desired-test'; New-Item -ItemType Directory -Force $Here | Out-Null
$Desired.Add([pscustomobject]@{ Kind = 'svc'; Name = 'cp-no-such-service' })
$n = $Desired.Count; Save-Desired; $Desired.Clear(); Read-Desired (Join-Path $Here 'cp-desired.json')
if ($Desired.Count -ne $n -or $Desired[0].Name -ne 'Probe' -or $Desired[-1].Kind -ne 'svc') { throw "saved settings did not reload one by one: $($Desired.Count) of $n" }
$script:warned = @(); Test-Desired
if (-not ($script:warned -match 'NOT SET: test value .*fix: ')) { throw "reloaded settings not re-checked: $script:warned" }
Remove-Item $Here -Recurse -Force
Remove-Item $k -Recurse -Force
"verify: a reverted setting is reported with its fix command"
# Forensics files in the real CyberPatriot shape: an example answer (with its own path / hash / ANSWER line) before the blank one.
function Say($m, $c) {}
$fq = Join-Path $env:SystemDrive\ 'cp-fq-test'; Remove-Item $fq -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $fq | Out-Null
Set-Content "$fq\real.txt" 'real file' -NoNewline; Set-Content "$fq\decoy.txt" 'decoy' -NoNewline; Set-Content "$fq\msg.txt" 'c2VjcmV0IG1lc3NhZ2U=' -NoNewline
Set-Content "$fq\Forensics Question 1.txt" "Forensics Question 1`r`nWhat is the SHA-256 hash of $fq\real.txt?`r`n`r`nEXAMPLE: $fq\decoy.txt has 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`r`n`r`nANSWER: <Type Answer Here>"
Set-Content "$fq\Forensics Question 2.txt" "Forensics Question 2`r`nWhat is the share name?`r`n`r`nEXAMPLE:`r`nANSWER: Public`$`r`n`r`nANSWER: <Type Answer Here>"
Set-Content "$fq\Forensics Question 3.txt" "Forensics Question 3`r`nList both unauthorized users.`r`n`r`nANSWER: <Type Answer Here>`r`nANSWER: <Type Answer Here>"
Set-Content "$fq\Forensics Question 4.txt" "Forensics Question 4`r`nDecode the message in $fq\msg.txt (for example, $fq\decoy.txt would decode to: decoy)`r`n`r`nANSWER:"
$Cfg = @{ ForensicsAnswers = @{ 2 = 'Payroll$'; 3 = @('flint', 'mallory') } }
Set-ForensicsAnswers $fq
$want = (Get-FileHash "$fq\real.txt" -Algorithm SHA256).Hash.ToLower()
$q = 1..4 | ForEach-Object { Get-Content "$fq\Forensics Question $_.txt" -Raw }
if ($q[0] -notmatch "(?m)^ANSWER: $want\r?$") { throw "Q1: example path/hash was used: $($q[0])" }
if ($q[1] -notmatch '(?m)^ANSWER: Public\$\r?$' -or $q[1] -notmatch '(?m)^ANSWER: Payroll\$\r?$') { throw "Q2: example ANSWER line overwritten: $($q[1])" }
if ($q[2] -notmatch '(?m)^ANSWER: flint\r?$' -or $q[2] -notmatch '(?m)^ANSWER: mallory\r?$') { throw "Q3: multi-part answers not filled: $($q[2])" }
if ($q[3] -notmatch '(?m)^ANSWER: secret message\r?$') { throw "Q4: decode wrong: $($q[3])" }
Set-ForensicsAnswers $fq   # rerun changes nothing
if ((1..4 | ForEach-Object { Get-Content "$fq\Forensics Question $_.txt" -Raw }) -join '' -ne ($q -join '')) { throw 'rerun changed the answer files' }
Remove-Item $fq -Recurse -Force
"forensics: example lines ignored, multi-part answers filled, rerun is a no-op"
# Extra findings (CP-Extras.ps1): every check runs read-only; a fix runs only when named in Fix AND found.
. (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1')
$all = @(Get-ExtraFindings)
if ($all.Count -lt 16) { throw "extras: only $($all.Count) checks" }
"extras on this PC: $(@($all | Where-Object { $_.Found } | ForEach-Object { "$($_.Name)($(@($_.Found).Count))" }) -join ' ')"
$script:fixed = 0
$Extras['TestX'] = @{ Label = 'test'; Detect = { 'something' }; Fix = { $script:fixed++ } }
$Extras['TestY'] = @{ Label = 'test'; Detect = { }; Fix = { $script:fixed += 100 } }
$Extras['TestZ'] = @{ Label = 'test'; Detect = { throw 'Access is denied' }; Fix = { $script:fixed += 1000 } }
$Cfg = @{ Fix = @(); ForensicsDone = $true }; $Auto = $false
Invoke-Extras; if ($script:fixed) { throw 'extras: fixed without being in Fix' }
$Cfg.Fix = @('TestX', 'TestY', 'TestZ'); Invoke-Extras
if ($script:fixed -ne 1) { throw "extras: expected only the found + named fix to run, got $($script:fixed)" }
$Extras.Remove('TestX'); $Extras.Remove('TestY'); $Extras.Remove('TestZ')
$ff = Join-Path $env:TEMP 'cp-prefs-test.js'
Set-Content $ff "user_pref(`"browser.safebrowsing.malware.enabled`", false);`nuser_pref(`"other.pref`", 1);" -NoNewline
Set-FirefoxPrefs $ff; $t = Get-Content $ff -Raw; Remove-Item $ff
if ($t -notmatch 'browser\.safebrowsing\.malware\.enabled", true\)' -or $t -match 'malware\.enabled", false' -or $t -notmatch 'other\.pref' -or $t -notmatch 'https_only_mode", true') { throw "firefox prefs not rewritten: $t" }
$fd = Join-Path $env:TEMP 'cp-fq-solve'; New-Item -ItemType Directory -Force $fd | Out-Null
Set-Content "$fd\r.txt" 'frperg zrffntr' -NoNewline; Set-Content "$fd\u.txt" 'secret%20message%21' -NoNewline; Set-Content "$fd\o.txt" 'x'
if ((Get-AutoAnswer "Decode the rot13 message in $fd\r.txt") -ne 'secret message') { throw 'rot13' }
if ((Get-AutoAnswer "Decode the URL-encoded text in $fd\u.txt") -ne 'secret message!') { throw 'url' }
if (-not (Get-AutoAnswer "Who owns the file $fd\o.txt?")) { throw 'owner' }
if (Get-AutoAnswer "What does $fd\r.txt say? Decode it.") { throw 'rot13 used without the question naming it' }
Set-Content "$fd\e.txt" '' -NoNewline
if (Get-AutoAnswer "Decode the base64 message in $fd\e.txt") { throw 'empty file answered' }   # must not throw either
[IO.File]::WriteAllBytes("$fd\g.txt", [byte[]](0x25, 0x30, 0x31, 0x25, 0x46, 0x46))   # %01%FF
if (Get-AutoAnswer "Decode the URL-encoded text in $fd\g.txt") { throw 'non-printable URL decode answered' }
Set-Content "$fd\b.txt" 'c2VjcmV0' -NoNewline
if ((Get-AutoAnswer "Decode the note the owner of the company left in $fd\b.txt") -ne 'secret') { throw 'owner check ran before decode' }
if (Get-AutoAnswer "What URL does the script in $fd\u.txt contact?") { throw 'bare word URL triggered a decode' }
# Real CyberPatriot hash questions: RIPEMD-160 / SHA-512 (Windows PowerShell 5.1 Get-FileHash has both).
$want = (Get-FileHash "$fd\o.txt" -Algorithm RIPEMD160).Hash.ToLower()
if ((Get-AutoAnswer "What is the RIPEMD-160 sum of $fd\o.txt?") -ne $want) { throw 'RIPEMD-160 not answered' }
if ((Get-AutoAnswer "What is the SHA512 hash of $fd\o.txt?") -ne (Get-FileHash "$fd\o.txt" -Algorithm SHA512).Hash.ToLower()) { throw 'SHA-512 not answered' }
# Only a file name in the question ("the RIPEMD-160 sum of nina.jpg"): found when it is the only file with that name.
$rr = Join-Path $env:SystemDrive\ 'cp-fq-roots'; Remove-Item $rr -Recurse -Force -ErrorAction SilentlyContinue   # not under %TEMP%: AppData is never searched
function Get-ScanRoots { @($rr) }
New-Item -ItemType Directory -Force "$rr\Users\nina\Pictures", "$rr\a", "$rr\b" | Out-Null
Set-Content "$rr\Users\nina\Pictures\nina.jpg" 'img' -NoNewline; Set-Content "$rr\a\dup.txt" '1'; Set-Content "$rr\b\dup.txt" '2'
if ((Get-AutoAnswer 'What is the MD5 hash of nina.jpg?') -ne (Get-FileHash "$rr\Users\nina\Pictures\nina.jpg" -Algorithm MD5).Hash.ToLower()) { throw 'bare file name not found' }
if (Get-AutoAnswer 'What is the MD5 hash of dup.txt?') { throw 'ambiguous bare file name was guessed' }
Remove-Item $rr -Recurse -Force
# Share questions: name vs path, and never when the share only holds the file to hash.
function Get-NonDefaultShares { @([pscustomobject]@{ Name = 'Plots$'; Path = 'C:\Projects\Archive' }) }
if ((Get-AutoAnswer 'One folder is shared with Everyone: Full Control under a hidden share name. What is the share name?') -ne 'Plots$') { throw 'share name' }
if ((Get-AutoAnswer 'What is the absolute path of the directory that is being shared over the network?') -ne 'C:\Projects\Archive') { throw 'share path' }
if ((Get-AutoAnswer "What is the SHA-256 hash of the file in the shared folder $fd\o.txt?") -ne (Get-FileHash "$fd\o.txt" -Algorithm SHA256).Hash.ToLower()) { throw 'hash question answered with a share' }
Remove-Item $fd -Recurse -Force
"extras: Fix gate, Firefox prefs, rot13 / url / owner answers ok"

# FileSharing = 'off' must not stop the Server service when the README needs file or printer sharing.
foreach ($need in @(@{ CriticalServices = @('SMB') }, @{ CriticalServices = @('File and Printer Sharing') }, @{ CriticalServices = @('SMB file shares') },
                   @{ CriticalServices = @('Server') }, @{ CriticalServices = @('LanmanServer') }, @{ CriticalServices = @('Print') }, @{ CriticalServices = @('Spooler') },
                   @{ CriticalServices = @(); Shares = @(@{ Name = 'Data'; Path = 'C:\Data' }) })) {
    if (-not (Test-SharingNeeded $need)) { throw "sharing guard missed: $($need | ConvertTo-Json -Compress)" }
}
foreach ($free in @(@{ CriticalServices = @('RDP', 'IIS') }, @{ CriticalServices = @(); Shares = @() }, @{ CriticalServices = @('DNS Server') })) {
    if (Test-SharingNeeded $free) { throw "sharing guard tripped without a reason: $($free | ConvertTo-Json -Compress)" }
}
"sharing guard: SMB / file+printer sharing / Server / print / spooler / README share keep the Server service"

'ALL CHECKS PASSED'

