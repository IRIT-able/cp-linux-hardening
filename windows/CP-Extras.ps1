# Extra findings: each one is DETECTED by Forensics-Report.ps1 (system summary) and CP-Run.ps1 -Audit, and FIXED by
# the run only when its name is in the config's Fix list, e.g.  Fix = @('Winlogon', 'PortProxy').
# Put a name in Fix only when the summary/audit shows that finding and the README does not need it.
# Detect blocks are self-contained (Forensics-Report loads this file on its own); Fix blocks use toolkit helpers.

$PrivGroupSids = [ordered]@{
    'S-1-5-32-551' = 'Backup Operators'; 'S-1-5-32-547' = 'Power Users'; 'S-1-5-32-556' = 'Network Configuration Operators'
    'S-1-5-32-580' = 'Remote Management Users'; 'S-1-5-32-573' = 'Event Log Readers'; 'S-1-5-32-578' = 'Hyper-V Administrators'
    'S-1-5-32-548' = 'Account Operators'; 'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-550' = 'Print Operators'
    'S-1-5-32-569' = 'Cryptographic Operators'; 'S-1-5-32-562' = 'Distributed COM Users'; 'S-1-5-32-559' = 'Performance Log Users'
}
$FirefoxSafePrefs = [ordered]@{
    'browser.safebrowsing.malware.enabled' = 'true'; 'browser.safebrowsing.phishing.enabled' = 'true'
    'browser.safebrowsing.downloads.enabled' = 'true'; 'dom.disable_open_during_load' = 'true'
    'xpinstall.whitelist.required' = 'true'; 'app.update.auto' = 'true'; 'dom.security.https_only_mode' = 'true'
}
$EventLogMinKB = @{ Application = 32768; System = 32768; Security = 196608 }

function Get-ExtraWinlogon {
    $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ("$($w.Userinit)".Trim().TrimEnd(',') -notmatch '^(C:\\Windows\\system32\\)?userinit\.exe$') { "Userinit = $($w.Userinit)   (should be C:\Windows\system32\userinit.exe,)" }
    if ("$($w.Shell)".Trim() -notmatch '^explorer\.exe$') { "Shell = $($w.Shell)   (should be explorer.exe)" }
    foreach ($u in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }) {
        $s = (Get-ItemProperty "$($u.PSPath)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue).Shell
        if ($s) { "per-user Shell for $($u.PSChildName) = $s   (should not be set)" }
    }
}
$Extras = [ordered]@{
    PrivGroups = @{
        Label  = 'Members of privileged groups other than Administrators (fix removes everyone the README Groups does not list)'
        Detect = { foreach ($sid in $PrivGroupSids.Keys) {
                $g = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue; if (-not $g) { continue }
                $m = @(Get-ExtraGroupMembers $g.Name)
                if ($m) { "$($g.Name): $($m -join ', ')" } } }
        Fix    = { foreach ($sid in $PrivGroupSids.Keys) {
                $g = Get-LocalGroup -SID $sid -ErrorAction SilentlyContinue; if (-not $g) { continue }
                $keep = @($Cfg.Groups[$g.Name])
                foreach ($n in Get-ExtraGroupMembers $g.Name) {
                    if ($n -in $keep) { continue }
                    net localgroup "$($g.Name)" "$n" /delete 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) { Ok "Removed $n from $($g.Name)" } else { Warn "Could not remove $n from $($g.Name) - do it in lusrmgr.msc" }
                } } }
    }
    PasswordRequired = @{
        Label  = 'Enabled accounts flagged "password not required"'
        Detect = { Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and -not ($Cfg.KeepGuest -and $_.SID.Value -match '-501$') } | ForEach-Object { $_.Name } }
        Fix    = { Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and -not ($Cfg.KeepGuest -and $_.SID.Value -match '-501$') } | ForEach-Object { net user $_.Name /passwordreq:yes | Out-Null; Ok "$($_.Name): password now required" } }
    }
    Winlogon = @{
        Label  = 'Winlogon Userinit / Shell hijack'
        Detect = { Get-ExtraWinlogon }
        Fix    = {
            $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            Set-ItemProperty $k Userinit 'C:\Windows\system32\userinit.exe,'; Set-ItemProperty $k Shell 'explorer.exe'; Ok 'Winlogon Userinit / Shell set to the Windows defaults'
            foreach ($u in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }) {
                Remove-ItemProperty "$($u.PSPath)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name Shell -ErrorAction SilentlyContinue
            } }
    }
    AppInit = @{
        Label  = 'AppInit_DLLs (a DLL loaded into every GUI program)'
        Detect = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
                $p = Get-ItemProperty $k -ErrorAction SilentlyContinue; if ("$($p.AppInit_DLLs)".Trim()) { "$k : AppInit_DLLs = $($p.AppInit_DLLs)  LoadAppInit_DLLs = $($p.LoadAppInit_DLLs)" } } }
        Fix    = { foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
                $p = Get-ItemProperty $k -ErrorAction SilentlyContinue; if (-not "$($p.AppInit_DLLs)".Trim()) { continue }
                foreach ($d in "$($p.AppInit_DLLs)" -split '[,; ]+' | Where-Object { $_ }) { if (Test-Path -LiteralPath $d) { Move-ToQuarantine $d } }
                Set-ItemProperty $k AppInit_DLLs ''; Set-ItemProperty $k LoadAppInit_DLLs 0 -Type DWord; Ok "AppInit_DLLs cleared ($k)" } }
    }
    SilentExit = @{
        Label  = 'SilentProcessExit monitors (run a program when another one exits)'
        Detect = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
                $m = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MonitorProcess; if ($m) { "$($_.PSChildName) -> $m" } } }
        Fix    = { Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
                Remove-Item $_.PSPath -Recurse -Force; Ok "Removed SilentProcessExit monitor for $($_.PSChildName)" } }
    }
    PortProxy = @{
        Label  = 'netsh portproxy forwards (hidden relay)'
        Detect = { netsh interface portproxy show all 2>$null | Where-Object { $_ -match '^\s*[\d\.\*:a-f]+\s+\d+\s+\S+\s+\d+' } | ForEach-Object { $_.Trim() } }
        Fix    = { netsh interface portproxy reset | Out-Null; Ok 'netsh portproxy forwards removed' }
    }
    PsProfile = @{
        Label  = 'PowerShell profile scripts (run every time PowerShell starts)'
        Detect = { @("$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
                     "$env:ProgramFiles\PowerShell\7\profile.ps1") + @(Get-ChildItem 'C:\Users\*\Documents\*PowerShell\*profile.ps1' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) |
                   Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "$_   -> $((Get-Content -LiteralPath $_ -TotalCount 2) -join ' | ')" } }
        Fix    = { foreach ($l in & $Extras.PsProfile.Detect) { Move-ToQuarantine ($l -split '   -> ')[0] } }
    }
    PortRules = @{
        Label  = 'Inbound firewall rules that open a port for no program (not a Windows rule group)'
        Detect = { Get-ExtraPortRules | ForEach-Object { "$($_.Name)   port $($_.Port) $($_.Protocol)" } }
        Fix    = { foreach ($r in Get-ExtraPortRules) { Remove-NetFirewallRule -Name $r.Id -ErrorAction SilentlyContinue; Ok "Removed inbound firewall rule '$($r.Name)' (port $($r.Port))" } }
    }
    RootCerts = @{
        Label  = 'Trusted root certificates not from a known public CA (fix removes only thumbprints listed in RemoveRootCerts)'
        Detect = { Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -notmatch $KnownRootCa } |
                   ForEach-Object { "$($_.Thumbprint)  $($_.Subject)  (from $($_.NotBefore.ToString('yyyy-MM-dd')))" } }
        Fix    = { foreach ($t in @($Cfg.RemoveRootCerts)) {
                if ($t -and (Test-Path "Cert:\LocalMachine\Root\$t")) { Remove-Item "Cert:\LocalMachine\Root\$t" -Force; Ok "Removed root certificate $t" } } }
    }
    Proxy = @{
        Label  = 'System / browser proxy settings (traffic sent through someone else''s server)'
        Detect = { Get-ExtraProxy }
        Fix    = {
            foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') +
                           @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })) {
                if (Test-Path $k) { Set-ItemProperty $k ProxyEnable 0 -Type DWord -ErrorAction SilentlyContinue; Remove-ItemProperty $k -Name ProxyServer, AutoConfigURL -ErrorAction SilentlyContinue
                    Remove-ItemProperty "$k\Connections" -Name DefaultConnectionSettings, SavedLegacySettings -ErrorAction SilentlyContinue }   # Windows rebuilds these without the proxy
            }
            netsh winhttp reset proxy | Out-Null; Ok 'Proxy settings removed (system, every user, WinHTTP)' }
    }
    Firefox = @{
        Label  = 'Firefox profiles with unsafe settings (safe browsing, pop-ups, add-on installs, updates, HTTPS-only)'
        Detect = { foreach ($p in Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue) {
                $t = Get-Content -LiteralPath $p.FullName -Raw
                $bad = @($FirefoxSafePrefs.Keys | Where-Object { $t -match ('user_pref\("' + [regex]::Escape($_) + '",\s*(false|true)\)') -and $matches[1] -ne $FirefoxSafePrefs[$_] })
                if ($bad) { "$($p.FullName): $($bad -join ', ')" } } }
        Fix    = { Get-Process firefox -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1
            # user.js is re-applied on every start, so a planted one would undo prefs.js: fix both.
            foreach ($p in Get-ChildItem 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\prefs.js', 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\user.js' -Force -ErrorAction SilentlyContinue) { Set-FirefoxPrefs $p.FullName; Ok "Firefox safe settings written to $($p.FullName)" } }
    }
    EventLogs = @{
        Label  = 'Event logs smaller than recommended (Application/System 32 MB, Security 192 MB)'
        Detect = { foreach ($n in $EventLogMinKB.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
                if ($l -and $l.MaximumSizeInBytes / 1KB -lt $EventLogMinKB[$n]) { "$n max $([int]($l.MaximumSizeInBytes / 1KB)) KB" } } }
        Fix    = { foreach ($n in $EventLogMinKB.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
                if ($l -and $l.MaximumSizeInBytes / 1KB -lt $EventLogMinKB[$n]) { wevtutil sl $n /ms:$($EventLogMinKB[$n] * 1KB) | Out-Null; Ok "Event log $n max size $($EventLogMinKB[$n]) KB" } } }
    }
    LegalNotice = @{
        Label  = 'No logon legal notice (fix sets LegalNoticeText from the config, or a standard one)'
        Detect = { $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
                   if (-not "$($p.legalnoticetext)".Trim()) { 'legal notice text is empty' } }
        Fix    = { $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            $txt = if ($Cfg.LegalNoticeText) { $Cfg.LegalNoticeText } else { 'Authorized users only. Activity on this system is monitored and logged.' }
            Set-ItemProperty $k legalnoticecaption 'Notice'; Set-ItemProperty $k legalnoticetext $txt; Ok 'Logon legal notice set' }
    }
    StoreGames = @{
        Label  = 'Store (AppX) games installed for any user'
        Detect = { Get-ExtraStoreGames | ForEach-Object { "$($_.Name) $($_.Version)" } }
        Fix    = { foreach ($a in Get-ExtraStoreGames) {
                Remove-AppxPackage -Package $a.PackageFullName -AllUsers -ErrorAction SilentlyContinue
                Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $a.Name } | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null
                Ok "Removed Store app $($a.Name)" } }
    }
    DcAdmins = @{
        Label  = 'Domain controller: members of Domain / Enterprise / Schema Admins (fix removes anyone not in the README Admins)'
        Detect = { if (Get-Command Get-ADGroupMember -ErrorAction SilentlyContinue) { foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins') {
                $m = @(Get-ADGroupMember $g -ErrorAction SilentlyContinue | ForEach-Object { $_.SamAccountName }); if ($m) { "${g}: $($m -join ', ')" } } } }
        Fix    = { foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins') {
                foreach ($m in Get-ADGroupMember $g -ErrorAction SilentlyContinue) {
                    if ($m.SamAccountName -in @($Cfg.Admins) + 'Administrator') { continue }
                    Remove-ADGroupMember $g -Members $m -Confirm:$false -ErrorAction SilentlyContinue; Ok "Removed $($m.SamAccountName) from $g" } } }
    }
    DcUsers = @{
        Label  = 'Domain controller: enabled domain users not in the README (fix DISABLES them, never deletes)'
        Detect = { if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) { Get-ADUser -Filter 'Enabled -eq $true' | Where-Object { $_.SamAccountName -notin @($Cfg.Admins) + @($Cfg.Users) + 'Administrator', 'krbtgt' } | ForEach-Object { $_.SamAccountName } } }
        Fix    = { Get-ADUser -Filter 'Enabled -eq $true' | Where-Object { $_.SamAccountName -notin @($Cfg.Admins) + @($Cfg.Users) + 'Administrator', 'krbtgt' } |
                   ForEach-Object { Disable-ADAccount $_; Ok "Disabled domain user $($_.SamAccountName)" } }
    }
    DnsZones = @{
        Label  = 'DNS zones that allow zone transfers, or AD zones taking non-secure updates'
        Detect = { if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
                Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' -and
                    ("$($_.SecureSecondaries)" -ne 'NoTransfer' -or ($_.IsDsIntegrated -and "$($_.DynamicUpdate)" -ne 'Secure')) } |
                ForEach-Object { "$($_.ZoneName): transfers $($_.SecureSecondaries), updates $($_.DynamicUpdate)" } } }
        Fix    = { Set-DnsHardening }
    }
}

# Well-known public root CAs and Windows' own roots (anything else in Root is worth a look).
$KnownRootCa = '(?i)Microsoft|DigiCert|VeriSign|Symantec|Thawte|GlobalSign|Entrust|GeoTrust|Comodo|Sectigo|USERTrust|AAA Certificate|Baltimore|' +
    'Starfield|Go Daddy|ISRG|QuoVadis|IdenTrust|Certum|Amazon|Google Trust|AddTrust|Class 3 Public Primary|Copyright \(c\) 1997 Microsoft|' +
    'Hotspot 2\.0|Network Solutions|SwissSign|T-TeleSec|Buypass|Actalis|Certigna|HARICA|SSL\.com|Trustwave|SecureTrust|Security Communication|XRamp|Autoridad|VMware|CFCA|GLOBALTRUST|Chunghwa|Hongkong Post|TWCA|SECOM|emSign|e-Szigno|NetLock|Atos|D-TRUST|TeliaSonera|Telia|OISTE|WISeKey|AffirmTrust|Izenpe|Firmaprofesional|ACCV|Microsec|UCA|GDCA|vTrus|BJCA|TrustCor|Staat der Nederlanden|Government|COMODO'

function Get-ExtraGroupMembers($g) {
    try { @(([ADSI]"WinNT://$env:COMPUTERNAME/$g,group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) } catch { @() }
}
function Get-ExtraPortRules {
    $p = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules' -ErrorAction SilentlyContinue
    if (-not $p) { return }
    foreach ($v in @($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and $_.Value -is [string] })) {
        $f = @{}; foreach ($part in $v.Value -split '\|') { $i = $part.IndexOf('='); if ($i -gt 0) { $f[$part.Substring(0, $i)] = $part.Substring($i + 1) } }
        # Windows' own rules carry a rule group (EmbedCtxt) or a service/app; our own rules start with "CP - ".
        if ($f['Dir'] -ne 'In' -or $f['Action'] -ne 'Allow' -or $f['Active'] -ne 'TRUE' -or $f['App'] -or $f['Svc'] -or $f['EmbedCtxt'] -or -not $f['LPort'] -or "$($f['Name'])" -like 'CP - *') { continue }
        $proto = switch ($f['Protocol']) { '6' { 'TCP' } '17' { 'UDP' } default { $f['Protocol'] } }
        [pscustomobject]@{ Id = $v.Name; Name = $f['Name']; Port = $f['LPort']; Protocol = $proto }
    }
}
function Get-ExtraProxy {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings') +
            @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "$($_.PSPath)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" })
    foreach ($k in $keys) {
        $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
        if ($p.ProxyEnable -eq 1 -or "$($p.ProxyServer)".Trim() -or "$($p.AutoConfigURL)".Trim()) { "$($k -replace '^.*::', '') : ProxyEnable=$($p.ProxyEnable) ProxyServer=$($p.ProxyServer) AutoConfigURL=$($p.AutoConfigURL)" }
    }
    $w = (netsh winhttp show proxy 2>$null) -join ' '
    if ($w -match 'Proxy Server\(s\)\s*:\s*(\S+)') { "WinHTTP proxy: $($matches[1])" }
}
function Get-ExtraStoreGames {
    $rx = if ($GamePattern) { $GamePattern } else { 'solitaire|minesweeper|mahjong|candy ?crush|bubble ?witch|farm ?heroes|minecraft|roblox|asphalt|march ?of ?empires|hidden ?city|royal ?revolt' }
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match $rx -and $_.Name -notmatch 'XboxIdentityProvider|XboxSpeechToText|XboxGameCallableUI|XboxGameOverlay|XboxGamingOverlay|GamingApp|GamingServices|Xbox\.TCUI' -and -not $_.IsFramework -and
        -not ((Get-Command Test-Required -ErrorAction SilentlyContinue) -and (Test-Required $_.Name))
    }
}
# Replaces or appends each safe pref in a Firefox prefs.js (Firefox must be closed: it rewrites prefs.js on exit).
function Set-FirefoxPrefs($Path) {
    $t = Get-Content -LiteralPath $Path -Raw
    foreach ($k in $FirefoxSafePrefs.Keys) {
        $line = "user_pref(`"$k`", $($FirefoxSafePrefs[$k]));"
        $rx = '(?m)^user_pref\("' + [regex]::Escape($k) + '",.*\);\s*$'
        if ($t -match $rx) { $t = [regex]::Replace($t, $rx, $line) } else { $t = $t.TrimEnd() + "`n" + $line + "`n" }
    }
    [IO.File]::WriteAllText($Path, $t)
}

# All extra findings: name, label, the lines found (empty = nothing found). Read-only.
function Get-ExtraFindings {
    foreach ($n in $Extras.Keys) {
        $err = $null
        $found = @(try { & $Extras[$n].Detect } catch { $err = ("$($_.Exception.Message)" -split "`r?`n")[0].Trim() }) | Where-Object { $_ }
        [pscustomobject]@{ Name = $n; Label = $Extras[$n].Label; Found = $found; Error = $err }
    }
}
# The run: fix only what the config's Fix list names AND what is actually found now.
function Invoke-Extras {
    $want = @($Cfg.Fix)
    foreach ($n in $want) { if (-not $Extras.Contains("$n")) { Warn "config Fix: unknown name '$n' - one of: $($Extras.Keys -join ', ')" } }
    foreach ($f in Get-ExtraFindings) {
        if ($f.Error) { Warn "Extra finding $($f.Name): could not check ($($f.Error)) - look by hand" }
        if (-not $f.Found) { continue }
        if ($f.Name -notin $want) { foreach ($l in $f.Found) { Warn "Extra finding (add '$($f.Name)' to Fix to fix it): $($f.Label): $l" }; continue }
        if (CanDestroy "fix $($f.Name)") { try { & $Extras[$f.Name].Fix } catch { Warn "$($f.Name) FAILED: $($_.Exception.Message)" } }
    }
}
