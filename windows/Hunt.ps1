# Hunt.ps1 - READ-ONLY sweep of the whole system drive for planted files: games, tools, media, scripts, archives,
# hidden folders, disguised files (checked by content, not name), alternate data streams, Recycle Bin, Store apps.
# Changes nothing. Writes Hunt-<time>.txt to the Desktop and opens it.
# Full-Audit.ps1 runs it as part of the audit: -Out appends to the audit's file, -NoOpen leaves Notepad closed.
param([datetime]$From, [datetime]$To, [string]$Out, [switch]$NoOpen)
$ErrorActionPreference = 'SilentlyContinue'
$append = [bool]$Out
$out = if ($Out) { $Out } else { Join-Path ([Environment]::GetFolderPath('Desktop')) ("Hunt-{0:HHmmss}.txt" -f (Get-Date)) }
function W($t) { "$t" | Out-File $out -Append -Encoding utf8; Write-Host $t }
# Not H: PowerShell aliases win over functions, and h is Get-History.
function Head($t) { W ''; W "=== $t" }
$os = Get-CimInstance Win32_OperatingSystem
if (-not $From) { $From = $os.InstallDate.AddHours(2) }
if (-not $To) { $To = $os.LastBootUpTime.AddMinutes(-1) }
"Hunt $(Get-Date)  window $From -> $To (after Windows was installed, before this boot)" | Out-File $out -Encoding utf8 -Append:$append
$t0 = Get-Date
# A step that fails is logged and the sweep goes on (Full-Audit counts these lines as a failed section).
trap { W "  (a step failed: $("$($_.Exception.Message)".Trim()))"; continue }

# Folders that only hold Windows / updater / cache noise (skipped entirely)
$skipDir = '^C:\\Windows\\(WinSxS|servicing|assembly|Microsoft\.NET|SoftwareDistribution|Installer|SystemApps|SysWOW64\\DriverStore|System32\\DriverStore|System32\\catroot2?|System32\\config|System32\\winevt|System32\\LogFiles|System32\\wbem\\Repository|System32\\sru|Prefetch|Logs|Panther|INF|WinStore|InfusedApps|ImmersiveControlPanel|PolicyDefinitions|Fonts|IME|Speech|Speech_OneCore|diagnostics|SystemResources|L2Schemas|Globalization|Containers|WaaS|UUS|CbsTemp|SoftwareDistribution|ServiceState|bcastdvr|WinSxS)(\\|$)|^C:\\ProgramData\\Microsoft\\(Windows Defender|Windows\\WER|Windows\\AppRepository|Windows\\Caches|Search|Diagnosis|Crypto|Network|SmsRouter|Windows\\Start Menu\\Programs\\(Accessories|Administrative Tools|System Tools|Windows PowerShell))(\\|$)|^C:\\ProgramData\\Package Cache|\\AppData\\Local\\(Microsoft\\(Windows\\(INetCache|WebCache|Explorer|Caches|Notifications|ActionCenterCache)|Edge|OneDrive|Internet Explorer|Terminal Server Client|Windows Defender)|Packages|Google\\Chrome\\User Data\\[^\\]+\\(Cache|Code Cache|GPUCache|Service Worker)|Mozilla\\Firefox\\Profiles\\[^\\]+\\cache2|Temp\\WinSAT)(\\|$)|^C:\\(System Volume Information|\$WinREAgent|Recovery|Config\.Msi|cp-quarantine)(\\|$)|^C:\\Program Files( \(x86\))?\\(WindowsApps|Windows Defender|Windows Defender Advanced Threat Protection|Microsoft\\EdgeUpdate|Microsoft\\Edge|Common Files\\microsoft shared|Reference Assemblies|MSBuild|VMware|Google\\Chrome\\Application\\[\d.]+\\Locales|Mozilla Firefox\\(browser\\features|fonts))(\\|$)|cp-linux-hardening'
$all = New-Object System.Collections.Generic.List[System.IO.FileSystemInfo]
$dirsHidden = New-Object System.Collections.Generic.List[string]
$dirsOdd = New-Object System.Collections.Generic.List[string]
$stack = New-Object System.Collections.Generic.Stack[string]; $stack.Push('C:\')
while ($stack.Count) {
    $d = $stack.Pop()
    # Windows reads the name "..." as the folder above it and "x." as "x", so the sweep would go round for ever: such a folder is
    # opened as \\?\C:\..., and what is in it goes on under its usual path.
    $odd = $d -match '[. ]$'; if ($odd) { $dirsOdd.Add($d) }
    try { $di = New-Object IO.DirectoryInfo $(if ($odd) { "\\?\$d" } else { $d }); $entries = $di.GetFileSystemInfos() } catch { continue }
    if ($odd) { $entries = @(foreach ($e in $entries) { $p = $e.FullName.Substring(4); if ($e -is [IO.DirectoryInfo]) { if ($p -match '[. ]$') { if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($p) } } else { [IO.DirectoryInfo]$p } } else { [IO.FileInfo]$p } }) }
    foreach ($e in $entries) {
        if ($e -is [IO.DirectoryInfo]) {
            if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($e.FullName -match $skipDir) { continue }
            if (($e.Attributes -band [IO.FileAttributes]::Hidden) -and $e.FullName -notmatch '\\(AppData|ProgramData|\$Recycle\.Bin|All Users|Default|Default User|Application Data|Local Settings|NetHood|PrintHood|Recent|SendTo|Templates|Start Menu|My Documents|My Music|My Pictures|My Videos|Cookies|Documents and Settings|PerfLogs|Boot|ADWS|NTDS|ServiceProfiles|SYSVOL|Microsoft|Packages|Windows|System32|SysWOW64|WinSxS|.*Cache.*|\.[a-z]+|USOShared|USOPrivate|ssh|regid.*|Comms|SystemTemp|LiveKernelReports|Provisioning|ModemLogs)$') { $dirsHidden.Add($e.FullName) }
            $stack.Push($e.FullName)
        } else { $all.Add($e) }
    }
}
Head "Scanned $($all.Count) files in $([int]((Get-Date) - $t0).TotalSeconds) s"

# Content sniffing: what a file really is, whatever its extension says
function Kind($f) {
    try { $fs = [IO.File]::OpenRead($f.FullName); $b = New-Object byte[] 16; $n = $fs.Read($b, 0, 16); $fs.Close() } catch { return '' }
    if ($n -lt 4) { return '' }
    $h = ($b[0..3] | ForEach-Object { $_.ToString('X2') }) -join ''
    $s4 = [Text.Encoding]::ASCII.GetString($b, 4, [Math]::Min(4, $n - 4))
    switch -Regex ($h) {
        '^4D5A' { return 'exe' } '^504B0304' { return 'zip' } '^52617221' { return 'rar' } '^377ABCAF' { return '7z' } '^1F8B' { return 'gz' }
        '^494433' { return 'mp3' } '^FFF[BA3]|^FFE[23]' { return 'mp3' } '^664C6143' { return 'flac' } '^4F676753' { return 'ogg' } '^3026B275' { return 'wma/wmv' }
        '^52494646' { return 'wav/avi' } '^1A45DFA3' { return 'mkv/webm' } '^89504E47' { return 'png' } '^FFD8FF' { return 'jpg' } '^47494638' { return 'gif' }
        '^25504446' { return 'pdf' } '^D0CF11E0' { return 'office-old' } '^7F454C46' { return 'elf' } '^4D534346' { return 'cab' }
    }
    if ($s4 -eq 'ftyp') { return 'mp4/m4a/mov' }
    ''
}
$extKind = @{ 'exe' = '\.(exe|dll|sys|scr|com|cpl|ocx|drv|efi|mui|tlb|winmd|node|pyd|ax|acm|fon|ime|rll|tsp|mun)$'; 'zip' = '\.(zip|jar|docx|xlsx|pptx|apk|nupkg|whl|xpi|crx|appx|msix|vsix|odt|ods|epub|kmz|thmx|xps|oxps|dotx)$'; 'mp3' = '\.mp3$'; 'png' = '\.png$'; 'jpg' = '\.(jpe?g|jfif)$'; 'gif' = '\.gif$'; 'pdf' = '\.pdf$'; 'cab' = '\.(cab|msu)$'; 'office-old' = '\.(doc|xls|ppt|msi|msp|mst|db|thumbs|pub|vsd|msg)$'; 'gz' = '\.(gz|tgz)$'; 'rar' = '\.rar$'; '7z' = '\.7z$'; 'wav/avi' = '\.(wav|avi|ani|webp|rmi)$'; 'mp4/m4a/mov' = '\.(mp4|m4a|m4v|mov|3gp|heic|avif)$'; 'mkv/webm' = '\.(mkv|webm)$'; 'flac' = '\.flac$'; 'ogg' = '\.(ogg|oga|opus)$'; 'wma/wmv' = '\.(wma|wmv|asf)$'; 'elf' = '\.(so|elf)$' }

$media = '\.(mp3|mp4|m4a|m4v|wav|wma|wmv|avi|mkv|mov|flac|aac|ogg|oga|opus|flv|webm|mpg|mpeg|3gp|aiff|ape|mid|midi|ra|rm|mka|vob|ts)$'
$pics = '\.(jpg|jpeg|png|gif|bmp|tif|tiff|heic|webp|psd)$'
$code = '\.(exe|com|bat|cmd|ps1|psm1|psd1|vbs|vbe|js|jse|wsf|wsh|hta|scr|pif|msi|jar|py|pyw|dll|reg|sh|lnk|url|cpl|application|appref-ms|iso|img|vhd|vhdx)$'
$arch = '\.(zip|rar|7z|tar|gz|tgz|bz2|xz|cab|iso)$'
$game = 'minesweeper|solitaire|freecell|pinball|space ?cadet|mahjong|chess|checkers|backgammon|sudoku|tetris|pac-?man|doom|quake|freeciv|steam|epic ?games|itch|gog|battle\.net|riot|valorant|league of legends|fortnite|minecraft|roblox|among ?us|terraria|stardew|counter-?strike|csgo|\bgta\b|candy ?crush|angry ?birds|plants vs|bejeweled|zuma|supertux|wesnoth|openttd|nethack|\bpong\b|asteroids|space invaders|\b2048\b|fruit ninja|civilization|clash of|\bhearts\b|flappy|bubble|jigsaw|arcade|poker|blackjack|casino|slot ?machine|match ?3|zombie|snake|word ?search|crossword|racing|\bkart\b|\bgames?\b|emulator|\bnes\b|\bsnes\b|\brom\b|dosbox|mame|retroarch|dolphin|pcsx|ppsspp|cemu|yuzu|ryujinx|tux'
$tool = 'nppspy|npplog|mimilib|memssp|nc\.exe|nc64|ncat|netcat|socat|mimikatz|kiwi|lazagne|pwdump|fgdump|procdump|psexec|wce\.exe|rubeus|kerbrute|sharphound|bloodhound|seatbelt|winpeas|linpeas|powerup|powersploit|powercat|powerview|chisel|ngrok|plink|hydra|medusa|\bjohn\b|hashcat|cain|ophcrack|l0pht|nmap|zenmap|masscan|angry ?ip|advanced_?ip|ipscan|responder|inveigh|impacket|secretsdump|crackmapexec|netexec|evil-winrm|keylog|backdoor|payload|meterpreter|metasploit|msfvenom|beacon|cobalt|empire|covenant|sliver|havoc|rev(erse)?_?shell|webshell|\.pot$|hashes|ntds\.dit|\.kirbi$|sam\.(save|bak|hiv)|system\.(save|bak|hiv)|lsass.*\.dmp|torrent|cheat ?engine|\bcrack|keygen|serial|warez|wireshark|tcpdump|ettercap|cain|aircrack|burp|sqlmap|nikto|dirbuster|gobuster|ffuf|wfuzz|hping|scapy|tor ?browser|proxychains|tightvnc|ultravnc|realvnc|vnc|teamviewer|anydesk|ammyy|radmin|rustdesk|putty|kitty|winscp|filezilla|ccleaner|nirsoft|mailpassview|mailpv|wbpv|chromepass|passwordfox|iepv|pspv|wirelesskeyview|dialupass|vncpassview|routerpassview|mspass|operapassview|webbrowserpassview|netpass|pstpassword|bulletspassview|process ?hacker|sysinternals|psloggedon|pspasswd|accesschk'
$sens = 'pass|pwd|cred|secret|login|logon|account|token|hash|dump|loot|valid|found|shadow|confidential|private|ssn|social|payroll|salary|credit|card|bank|customer|client|patient|employee|personnel|hr[-_ ]|backup|\.kdbx$|\.ovpn$|id_rsa|\.pem$|\.ppk$|\.pfx$|\.p12$|\.key$|\.rdp$|\.vnc$|wallet|bitcoin|seed'

$noise = '\\(Windows|Program Files|Program Files \(x86\))\\.*\\(Assets|Images|images|img|icons?|Resources|resources|themes?|Web\\Wallpaper|Web\\Screen|Web\\4K|skins?|media|Media|Sounds?|sounds|help|Help|doc|docs|licen[cs]es?|locales?|Locales|res)\\|\\Windows\\(Media|Web|Cursors|Help|OCR|Branding|Resources|SKB|ShellExperiences|ShellComponents|Vss|System32\\(oobe|Speech|DriverStore|spool\\drivers|migwiz|wbem|en-US|0409|ras|setup|sysprep|Microsoft-Edge-WebView|WindowsPowerShell\\v1\.0\\(Modules|en-US|Examples)))\\|\\Microsoft\\Windows\\(SystemData|AccountPictures)|\\Device Stage\\|\\Windows Photo Viewer\\|\\Windows Media Player\\|\\Internet Explorer\\|\\Windows Mail\\|\\WindowsPowerShell\\Modules\\|\\Google\\Chrome\\Application\\|\\Mozilla Firefox\\|\\Notepad\+\+\\|\\7-Zip\\|\\WinMerge\\|\\Wireshark\\|\\Npcap\\|\\CyberPatriot\\|\\VMware\\|\\Common Files\\'

Head 'PLANTED: every file created/changed in the window (newest first), excluding Windows-update noise'
$planted = $all | Where-Object { ($_.CreationTime -ge $From -and $_.CreationTime -le $To -or $_.LastWriteTime -ge $From -and $_.LastWriteTime -le $To) -and $_.FullName -notmatch '\\(Windows\\(System32|SysWOW64)\\[^\\]+\.(dll|exe|mui|sys|cat|mum|manifest|winmd|tlb)$|Windows\\(debug|Temp|Tasks|SchCache|ServiceProfiles|Performance|PLA|security|appcompat|ADWS\\Microsoft|NTDS|SYSVOL\\domain\\Policies\\\{[0-9A-F-]+\}\\(GPT\.INI|MACHINE\\(Registry\.pol|Microsoft\\Windows NT\\(SecEdit\\GptTmpl\.inf|Audit\\audit\.csv))|USER)))|\\AppData\\Local\\Temp\\[^\\]+\.(tmp|log|etl)$|\.(etl|evtx|log|tmp|dat|db|db-wal|db-shm|jrs|chk|edb|jfm|regtrans-ms|blf|ldf|pf|mum|cat|manifest|mui)$|NTUSER|UsrClass|\\Microsoft\\Windows\\(Start Menu|Recent|Themes|PowerShell\\StartupProfileData|CloudStore|Caches|Explorer|WebCache)|\\desktop\.ini$' } | Sort-Object LastWriteTime -Descending
foreach ($f in $planted | Select-Object -First 400) { $k = Kind $f; W ("  {0:yyyy-MM-dd HH:mm}  {1,10}  {2}{3}" -f $f.LastWriteTime, $f.Length, $f.FullName, $(if ($k) { "   [$k]" })) }
W "  ($(@($planted).Count) files in the window)"

# '!!' when a file is something else than its extension says, '??' when it only may be, '' when it is what it says.
# Programs keep code and archives in .dat, .bin, .tmp and the like: that is normal in Windows' and programs' own folders, possible
# in AppData, and a disguise anywhere else.
function Test-Disguise($f, $k) {
    $want = $extKind[$k]; $name = $f.Name.ToLower()
    if (-not $want -or $name -match $want) { return '' }
    if ($k -eq 'zip' -and $name -match '\.(odp|ipa|aar|zipx|potx|xltx|odg|cbz|3mf|sketch|ja|xap|wsz|mcpack|mcworld)$') { return '' }
    if ($k -match 'png|jpg|gif' -and $name -match '\.(ico|cur|png|jpe?g|gif|bmp|webp)$') { return '' }
    $loose = switch -Regex ($k) { '^exe$' { '\.(tmp|bin|dat|x3d|config|manifest|ttf)$' } '^zip$' { '\.(pak|dat|bin|tmp|db|sqlite)$' } 'png|jpg|gif' { '\.(dat|db|tmp|thumb|bin)$' } }
    if ($loose -and $name -match $loose) {
        if ($f.FullName -match '(?i)^[A-Z]:\\(Windows(?!\\(Temp|Tasks)\\)|Program Files( \(x86\))?|ProgramData\\(Microsoft|Package Cache|CCSClient)|CyberPatriot|CCSClient|Windows\.old|\$Windows\.~\w+)\\') { return '' }   # the scoring program's own files too
        if ($f.FullName -match '(?i)\\AppData\\|^[A-Z]:\\Windows\\Temp\\') { return '??' }
    }
    '!!'
}

Head 'DISGUISED: content does not match the extension (media/programs/archives under another name)'
$check = $all | Where-Object { $_.Length -gt 0 -and $_.Length -lt 2GB -and $_.FullName -notmatch '^C:\\Windows\\(System32|SysWOW64)\\[^\\]+$' -and ($_.FullName -notmatch '^C:\\(Windows|Program Files)' -or $_.FullName -match '\\(Temp|Tasks|ADWS|debug|Help|Web|Media|Cursors|SYSVOL)\\' -or $_.CreationTime -ge $From) }
foreach ($f in $check) {
    $k = Kind $f; if (-not $k) { continue }
    $mark = Test-Disguise $f $k
    if ($mark) { W ("  {0} {1}  is really [{2}]  {3} bytes" -f $mark, $f.FullName, $k, $f.Length) }
}

Head 'GAMES and TOOLS by name (whole drive, folders and files)'
$all | Where-Object { ($_.Name -match $game -or $_.FullName -match "\\[^\\]*($game)[^\\]*\\") -and $_.FullName -notmatch '\\(Windows\\(System32|SysWOW64|WinSxS)|Microsoft\.NET|WindowsPowerShell\\Modules|Google\\Chrome\\Application|Mozilla Firefox\\(browser|defaults)|Wireshark\\(radius|diameter|tpncp|wimaxasncp|dtds|snmp|profiles)|Notepad\+\+\\(localization|autoCompletion|functionList|themes)|WinMerge\\(Filters|Languages|MergePlugins|ColorSchemes)|7-Zip\\Lang)\\' -and $_.Name -notmatch '^(gameux|GameBar|GameInput|xbox|Microsoft\.Xbox|GamePanel|GameUX|gamingtcui|windows\.gaming|GameDVR|GameChat|GameConfigHelper)' } | Select-Object -First 200 | ForEach-Object { W "  ?? GAME? $($_.FullName)  ($($_.Length) b, $($_.LastWriteTime))" }
$all | Where-Object { $_.Name -match $tool -and $_.FullName -notmatch '\\(Wireshark|Npcap|Windows\\(WinSxS|System32\\(DriverStore|wbem))|WindowsPowerShell\\Modules|Microsoft\.NET|CyberPatriot|cp-quarantine)\\' -and $_.Name -notmatch '^(Microsoft\.|wsh|wshom|pcap|vncsvc)' } | Select-Object -First 200 | ForEach-Object { W "  !! TOOL? $($_.FullName)  ($($_.Length) b, $($_.LastWriteTime))" }

Head 'MEDIA anywhere (by extension or content), outside Windows/app resource folders'
foreach ($f in $all) { if ($f.Name -match $media -and $f.FullName -notmatch $noise -and $f.FullName -notmatch '^C:\\Windows\\(Media|SystemResources)') { W ("  !! MEDIA {0}  ({1} KB)" -f $f.FullName, [int]($f.Length / 1kb)) } }
foreach ($f in $all) { if ($f.Name -match $pics -and $f.Length -gt 50kb -and $f.FullName -notmatch $noise -and $f.FullName -notmatch '\\(Device Stage|AccountPictures|Account Pictures|Wallpaper|Screen|Web\\)\\') { W ("  ?? PICTURE {0}  ({1} KB)" -f $f.FullName, [int]($f.Length / 1kb)) } }

Head 'PROGRAMS / SCRIPTS / ARCHIVES outside Windows and Program Files (and loose ones in Windows folders)'
foreach ($f in $all) {
    $p = $f.FullName
    if ($f.Name -match "$code|$arch" -and $p -notmatch '^C:\\(Windows|Program Files|Program Files \(x86\))\\' -and $p -notmatch '\\AppData\\Local\\(Microsoft|Google\\Chrome\\User Data|Mozilla)|\\AppData\\Roaming\\Microsoft\\(Windows\\(Recent|SendTo|Start Menu|Libraries)|Internet Explorer\\Quick Launch)|\\ProgramData\\(Microsoft|Package Cache|regid|Mozilla-)|\\Users\\[^\\]+\\(Links|Favorites|Searches)\\|\\desktop\.ini$|cp-linux-hardening|\\Desktop\\(Firefox|Google Chrome|Microsoft Edge|VLC media player|Windows PowerShell|CyberPatriot[^\\]*|Bluefire[^\\]*)\.lnk$|\\(cp|ad-fix|fix\d|probe\d?|Full-Audit|Hunt)\.(zip|ps1)$') { W "  ?? $p  ($($f.Length) b, created $($f.CreationTime), $(if ($f.Attributes -band 2) { 'HIDDEN' }))" }
    elseif ($f.Name -match '\.(bat|cmd|ps1|vbs|js|hta|jar|py|sh)$' -and $p -match '^C:\\Windows\\' -and $p -notmatch '\\(WinSxS|servicing|diagnostics|System32\\(WindowsPowerShell|Printing_Admin_Scripts|DriverStore|spp|Sysprep|en-US|wbem|migwiz|MSDRM|oobe|DDFs)|SysWOW64\\(WindowsPowerShell|Printing_Admin_Scripts|wbem|en-US)|Microsoft\.NET|PolicyDefinitions|SystemApps|WinStore|IME|Web|Help|ShellExperiences|Speech|security\\database|Panther|ADWS|Containers)\\' -and $p -notmatch '\\System32\\(calluxxprovider|gatherNetworkInfo|winrm|slmgr|pnputil|AUTOEXEC|setupcl|Win32_DeviceGuard|Wsmanconfig_schema|ServerManager|ime)') { W "  !! script in Windows folder: $p ($($f.LastWriteTime))" }
}

Head 'UNSIGNED programs in Windows / Program Files created in the window'
# A file can be locked or vanish while it is read (Defender's own update in C:\Windows\SystemTemp did): skip it, do not end the sweep.
foreach ($f in $planted) { if ($f.Name -match '\.(exe|dll|sys|scr|com|cpl|ocx)$') { $s = try { Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop } catch { W "  (could not read $($f.FullName): $($_.Exception.Message))"; continue }; if ($s.Status -ne 'Valid') { W "  !! unsigned $($f.FullName) ($($s.Status), $($f.LastWriteTime))" } } }

Head 'SENSITIVE-looking files (names) outside Windows'
foreach ($f in $all) { if ($f.Name -match $sens -and $f.Name -match '\.(txt|csv|xls|xlsx|doc|docx|rtf|json|xml|ini|conf|cfg|log|kdbx|ovpn|pem|ppk|pfx|p12|key|bak|db|sql|zip|7z|rar|rdp|vnc|ps1|bat|cmd)$|^id_rsa' -and $f.FullName -notmatch '^C:\\(Windows|Program Files)' -and $f.FullName -notmatch '\\AppData\\Local\\(Microsoft|Google|Mozilla)|\\ProgramData\\Microsoft|cp-linux-hardening|cp-quarantine') { W "  ?? $($f.FullName)  ($($f.Length) b)" } }

Head 'HIDDEN folders (not normal Windows ones) and hidden/system files in user and data folders'
$dirsHidden | ForEach-Object { W "  !! hidden folder $_" }
$all | Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -and $_.Name -notmatch '^(desktop\.ini|thumbs\.db|ntuser.*|usrclass.*|IconCache\.db|\.lock|parent\.lock|lock|Settings\.dat.*|.*\.regtrans-ms|.*\.blf)$' -and $_.FullName -match '^C:\\(Users|ProgramData|inetpub|[^\\]+\\[^\\]+$)' -and $_.FullName -notmatch '\\AppData\\|\\ProgramData\\Microsoft\\|\\ProgramData\\(Package Cache|regid)|\\Recent\\' } | Select-Object -First 100 | ForEach-Object { W "  !! hidden file $($_.FullName) ($($_.Length) b)" }

Head 'ALTERNATE DATA STREAMS (data hidden behind a file)'
foreach ($f in $all | Where-Object { $_.FullName -match '^C:\\(Users|ProgramData|inetpub|Shares?|Public|Temp|tmp|[^W][^\\]*\\)' -or $_.CreationTime -ge $From }) {
    $sts = try { @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop) } catch { @() }   # a locked or denied file must not end the pass
    foreach ($st in $sts) { if ($st.Stream -notin ':$DATA', 'Zone.Identifier', 'SmartScreen', 'com.dropbox.attrs', 'encryptable', 'favicon', 'AFP_AfpInfo', 'OECustomProperty') { W "  !! ADS $($f.FullName) : $($st.Stream) ($($st.Length) b)" } }
}

Head 'LARGE files (> 50 MB) outside Windows'
$all | Where-Object { $_.Length -gt 50mb -and $_.FullName -notmatch '^C:\\(Windows|pagefile\.sys|swapfile\.sys|hiberfil\.sys|DumpStack)' -and $_.FullName -notmatch '\\(Google\\Chrome\\Application|Mozilla Firefox|Microsoft\\Edge|WindowsApps|Package Cache|Windows Defender)\\' } | Sort-Object Length -Descending | ForEach-Object { W ("  {0,8} MB  {1}" -f [int]($_.Length / 1mb), $_.FullName) }

Head 'ODD NAMES (double extension, right-to-left trick, leading dots, very long or spaces before extension)'
$all | Where-Object { $_.Name -match '\.(pdf|doc|docx|txt|jpg|png|mp3|mp4|xls|xlsx)\.(exe|scr|com|bat|cmd|ps1|vbs|js|lnk|hta|pif)$|\u202E|\s+\.(exe|scr|bat|cmd|ps1)$' } | ForEach-Object { W "  !! $($_.FullName)" }
$dirsOdd | ForEach-Object { W "  !! folder '$_' (the name ends with a dot or a space: Explorer cannot open it)" }

# Same as Read-RecycleInfo in Forensics-Report.ps1 (this script runs on its own).
# Deleted files: the Recycle Bin keeps each one as $R<random> with a record $I<random> beside it (original path, size, time of
# deletion) in a folder named after the SID of the account that deleted it. $Info is the full path of the $I file.
function Read-RecycleInfo($Info) {
    try {
        $b = [IO.File]::ReadAllBytes($Info); if ($b.Length -lt 28) { return }
        $v = [BitConverter]::ToInt64($b, 0)   # 1 = up to Windows 8.1 (fixed 520-byte path), 2 = Windows 10 and later (length, path)
        $at, $len = if ($v -eq 1) { 24, ($b.Length - 24) } elseif ($v -eq 2) { 28, ([BitConverter]::ToInt32($b, 24) * 2) } else { return }
        $path = [Text.Encoding]::Unicode.GetString($b, $at, [Math]::Min($len, $b.Length - $at)).Split([char]0)[0]
        $sid = Split-Path (Split-Path $Info) -Leaf
        $who = try { ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value } catch { "unknown or deleted account $sid" }
        [pscustomobject]@{ Path = $path; Size = [BitConverter]::ToInt64($b, 8); Deleted = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16)); By = $who
                           Kept = Join-Path (Split-Path $Info) ('$R' + (Split-Path $Info -Leaf).Substring(2)) }
    } catch { }
}
Head 'RECYCLE BIN contents (all users)'
foreach ($f in @(Get-ChildItem 'C:\$Recycle.Bin' -Recurse -Force -File | Where-Object Name -ne 'desktop.ini')) {
    $i = if ($f.Name -like '$I*') { Read-RecycleInfo $f.FullName }
    if ($i) { W "  $($i.Path)  ($($i.Size) b) deleted $($i.Deleted) by $($i.By), kept as $($i.Kept)" }
    elseif ($f.Name -notlike '$R*' -or -not (Test-Path -LiteralPath (Join-Path $f.DirectoryName ('$I' + $f.Name.Substring(2))))) { W "  $($f.FullName) ($($f.Length) b, $($f.LastWriteTime))" }
}

Head 'STORE (AppX) apps that are not core Windows'
Get-AppxPackage -AllUsers | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' -and $_.Name -notmatch '^(Microsoft\.(VCLibs|NET|UI\.Xaml|WindowsAppRuntime|DesktopAppInstaller|Windows\.|AAD|AccountsControl|LockApp|Win32WebViewHost|BioEnrollment|ECApp|CredDialogHost|AsyncTextService|MicrosoftEdge|WindowsStore|StorePurchaseApp|Services\.Store|SecHealthUI|HEIF|VP9|WebMedia|WebpImage|Paint|ScreenSketch|WindowsNotepad|WindowsTerminal|WindowsCalculator|Edge))|^(windows\.|Windows\.|MicrosoftWindows\.|NcsiUwpApp|c5e2524a|E2A4F912|F46D4000|1527c705|InputApp|Microsoft\.MicrosoftEdge)' } | ForEach-Object { W "  ?? AppX $($_.Name) $($_.Version) [$($_.SignatureKind)] $($_.InstallLocation)" }
Get-AppxProvisionedPackage -Online | ForEach-Object { W "  provisioned: $($_.DisplayName) $($_.Version)" }

Head 'BROWSER EXTENSIONS (all profiles)'
Get-ChildItem 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Extensions\*' -Directory -Force | ForEach-Object { $m = Get-ChildItem $_.FullName -Recurse -Filter manifest.json | Select-Object -First 1; $n = if ($m) { ((Get-Content $m.FullName -Raw) | ConvertFrom-Json).name } ; W "  Chrome ext $($_.Name) $n  ($($_.FullName))" }
Get-ChildItem 'C:\Users\*\AppData\Local\Microsoft\Edge\User Data\*\Extensions\*' -Directory -Force | ForEach-Object { W "  Edge ext $($_.Name) ($($_.FullName))" }
Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions\*' -Force | ForEach-Object { W "  Firefox ext $($_.Name)" }

Head "DONE in $([int]((Get-Date) - $t0).TotalSeconds) s - full file: $out"
if (-not $NoOpen) { Start-Process notepad.exe $out }
