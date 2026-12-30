# cp-config.psd1 - fill this in from the README on the image's desktop, BEFORE running CP-Run.ps1.
# Copy this file to cp-config.psd1 (same folder as CP-Run.ps1).
# Format: PowerShell data. Lists are @('a', 'b'). Text is 'in single quotes'. True/false are $true / $false.
# Every value must come from the README. Leave a list empty - @() - when the README says nothing.
@{
    # ---- README: "Authorized Administrators" - account names only (no "(you)", no passwords) ----
    Admins = @('pparker', 'tstark')

    # ---- README: "Authorized Users" ----
    Users = @('bbanner', 'swilson')

    # ---- README: "Critical Services" ----
    # Keywords: 'RDP', 'IIS', 'SMB', 'FTP', 'DNS', 'SSH', 'Print', 'WinRM', 'SNMP', 'Telnet', 'SMTP', 'NFS', 'LPD', 'TFTP', 'BranchCache',
    # an exact Windows service name or its display name ('Print Spooler'); a name with brackets such as 'Remote Desktop (RDP)' works too.
    # These are never stopped and are started if found stopped.
    CriticalServices = @('RDP')

    # ---- Remote Desktop: 'required', 'off', or 'leave' (set to 'required' automatically when RDP is critical) ----
    RemoteDesktop = 'leave'

    # ---- File sharing: 'off' when the README says nothing is shared ("does not use file sharing", "nobody should
    # browse its folders from another PC") - stops and disables the Server service. 'leave' otherwise. ----
    FileSharing = 'leave'

    # ---- README: software that must stay. Part of the name as it appears in Settings > Apps is enough. ----
    # Anything listed here is never uninstalled or quarantined, even if it looks like a hacking tool (Wireshark, Nmap).
    RequiredApps = @('Google Chrome', 'Notepad++', 'LibreOffice', 'Thunderbird', '7-Zip')

    # ---- README apps to update, as winget ids. Built-in direct downloads (no winget needed) exist for: ----
    # Google.Chrome, Mozilla.Firefox, Mozilla.Thunderbird, TheDocumentFoundation.LibreOffice, Notepad++.Notepad++,
    # 7zip.7zip, OpenRocket.OpenRocket. Other ids need winget on the image.
    UpdateApps = @('Google.Chrome', 'Notepad++.Notepad++', '7zip.7zip')

    # ---- README: default browser for all users: 'Chrome', 'Firefox', 'Edge', or '' to leave alone ----
    DefaultBrowser = ''

    # ---- README: groups to create and who to add.  'Group name' = @('member', 'member') ----
    Groups = @{}

    # ---- README: folders that must stay shared. Everyone gets read; only Administrators can change the contents. ----
    # Example: @( @{ Name = 'Handbook'; Path = 'C:\Shares\Handbook' } )
    Shares = @()

    # Other share names that must not be removed (shares above are kept automatically).
    KeepShares = @()

    # Folders whose contents are business files: reported, never deleted or quarantined (share paths are kept automatically).
    KeepPaths = @()

    # Scheduled tasks the README keeps, by name or full path ('\Folder\Name'): the COM handler task repair (Fix ComTasks) leaves them.
    # A job script given as a file ('C:\Jobs\nightly.cmd') is checked by Fix TaskCallOut like a task's script, whether a task runs it or not.
    KeepTasks = @()

    # Protocols and ciphers the README keeps ("the old scanner still needs TLS 1.1"): the run leaves them on (server and client side)
    # and prints "Kept TLS 1.1 (config)". Protocols: 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1'; ciphers: 'Triple DES 168', 'RC4', ...
    KeepProtocols = @()

    # Host names (or addresses) whose hosts file lines the README says to keep, and every device or host the README names (printer,
    # file server, intranet site) that the hosts file has a line for; every other line except localhost goes. Example: @('server1.example')
    KeepHosts = @()
    # The README as a file, when it is not on the desktop as .html, .txt or a shortcut to a local file. A hosts line whose address the
    # README names, or whose name it names with an address on this network, is kept with a warning; so is a start-up item (debugger,
    # Run value, task, service, WMI subscription, start-up or swept file, flagged program) whose name or program the README names.
    # Example: 'C:\Users\Public\README.html'
    ReadmePath = ''

    # $true when the README says Chrome may not get round the web filter or is used by a supervised group (pupils, a kiosk):
    # Fix 'ChromeSettings' then also turns off private windows and the guest profile, sets DNS over HTTPS off and forces SafeSearch.
    ChromeSupervised = $false

    # Remote Desktop values the README asks for. Without them: idle sessions end after 30 minutes, drives are not redirected, Restricted
    # Admin sign-ins are refused and the RDP client of this account and of new accounts warns on a server it cannot verify.
    # IdleMinutes, DisconnectedMinutes ('2 hours' works), NoClipboard / NoDriveRedirection ($true or $false), RestrictedAdmin = $true
    # when the README needs Restricted Admin sign-ins, ClientServerAuth = 'warn', 'refuse' or 'connect', EndAtLimit = $true when a session
    # that reaches its time limit must end, not only be disconnected (fResetBroken).
    # Example: @{ IdleMinutes = 15; DisconnectedMinutes = 1; NoClipboard = $true }
    RdpSettings = @{}

    # A required program's own settings the README gives line by line ("the app must allow at most 40 connections", "guest access in
    # ExampleApp must be off"): 'ProgramOrService | FILE | KEY | VALUE'. FILE may hold %ProgramData% and other variables. The shape
    # comes from the file: key=value, ini ('[section]key'), json ('a/b'), xml ('a/b', 'a/b@attr', 'appSettings/add[@key=Name]@value')
    # or yaml ('a/b'); a fifth field (kv, ini, json, xml, yaml) forces one. VALUE: the value, '<=N' (at most), '>=N' (at least), a
    # list '[a, b]' or '<delete>' (the xml element or attribute, json key or key=value / ini line is taken out). The file is copied to C:\cp-quarantine\app-settings first and keeps its encoding and line endings; the service named
    # ('-' for none) is restarted and, when it does not run again, the copy goes back. Runs after every other step: the README wins.
    # Example: @('ExampleApp | %ProgramData%\ExampleApp\settings.json | server/max_connections | <=40')
    AppSettings = @()

    # Folders of a program the README says only administrators may change: write rights of Everyone, Authenticated Users and Users
    # there (also on its files) become read and run. Example: @('C:\Program Files\ExampleApp')
    AdminOnlyFolders = @()

    # $true when the README says only administrators may change the business's own scripts: on every .cmd, .bat, .ps1, .vbs and
    # .js file under a KeepPaths folder, write rights of Everyone, Authenticated Users and Users become read and run (data files
    # and the folders keep theirs).
    AdminOnlyScripts = $false

    # $true when the README says the user's credentials are handed to no other machine: every CredSSP delegation server list
    # (AllowDefaultCredentials, AllowFreshCredentials, AllowSavedCredentials and their NTLM-only forms) and its switch go from the
    # policy files. Without it only list entries for every machine (TERMSRV/*, */*) go, and their switch.
    NoCredentialDelegation = $false

    # $true when the README rules out any WinRM TrustedHosts list set by policy: a TrustedHosts policy with its list goes. Without it
    # only a list that holds '*' goes.
    NoTrustedHosts = $false

    # $true when the README says the DNS servers come from the network adapter's own settings only: NameServer and SearchList
    # set machine-wide (Tcpip\Parameters) are emptied, and the run names what they held.
    DnsFromAdapter = $false

    # SMB server values the README asks for: idle disconnect in minutes (otherwise 15; look for an idle-session sentence), encryption, refusing unencrypted
    # clients, auditing SMB1 access (the last three are on unless set to $false here). Example: @{ AutoDisconnect = 60; EncryptData = $true; RejectUnencryptedAccess = $true; AuditSmb1Access = $true }
    # Write EncryptData = $false; RejectUnencryptedAccess = $false when the README names an old device or program that uses a share
    # (a scanner, a copier, Windows 7, an SMB 2 client): it cannot encrypt. AutoDisconnect may be '2 hours' or '1 day' (made minutes).
    SmbServer = @{}

    # Domain controller only: the run sets all of these (a stronger value already there stays); '-Name' leaves one as it is when the README needs that.
    #   LdapBindLogging (unsigned / clear-text LDAP binds logged)  KdcStrongCertMapping  KdcPacSignature  SchannelCertMapping
    #   NetlogonRequireSeal  StrictReplication  DnsCacheLocking  DnsSocketPool  DnsSec  DnsHideVersion  DnsEventLog  DnsMaxCacheTtl  KdcEncTypes (AES only; KeepProtocols @('RC4') keeps RC4)
    DcSettings = @()

    # Windows Time as the README describes it, only the keys it names: NtpServers = @('192.0.2.1'), Type = 'NT5DS',
    # SpecialPollInterval = 900, OnlyListedSources = $true, Serve = $true (or $false: this machine serves no time), RequireSecure = $true, LogEvents = $true,
    # MaxPhaseCorrection = 3600 (seconds), NoPolicy = $true ("no Group Policy sets the time": its entries go from every policy)
    TimeService = @{}

    # IIS folders the README leaves open to everyone ("anyone may download from Site/files", "the API is public"): an IIS
    # path 'Site/folder' or a disk folder. Anonymous access there stays, and so does a CORS Access-Control-Allow-Origin * header.
    KeepWebOpen = @()
    # Web folders the README says only staff, administrators or signed-in people may open: with the IisAnonymous fix an
    # <allow users="?"/> or "*" rule in their web.config becomes one that keeps anonymous visitors out. An IIS path or a folder.
    # A sub-folder the README names that way is found without it; a site root only through this key. Example: @('Intranet/hr')
    IisStaffOnly = @()
    # The largest upload the README allows a web site, in bytes ("uploads up to 100 MB" = 104857600). A web.config upload limit above it
    # (or above IIS's 30000000 when this is 0) goes back to it.
    IisMaxContentLength = 0
    # HTTP.sys request limits the README needs higher than Windows' 16384 bytes (a program that sends long headers or Kerberos tickets)
    # or URL segments longer than 260 characters: @{ MaxFieldLength = 65534; MaxRequestBytes = 65534; UrlSegmentMaxLength = 1024 }.
    # Without it a larger value (or 0, which means the largest) goes back to 16384, UrlSegmentMaxLength to 260.
    HttpSysLimits = @{}
    # Robocopy switches the README wants kept in a backup job ("the mirror job must delete what was removed at the source"): @('/MIR').
    RobocopyKeep = @()

    # FTP logins the README lists apart from its user lists ("the FTP server's logins are alice and scanner"): the FtpUsers fix keeps
    # these, Users and Admins in FileZilla Server and removes every other login and the anonymous one. Example: @('scanner')
    FtpUsers = @()
    # The folders the README gives each FTP login, as FTP paths or folders: with the FtpUsers fix a mount point to any other folder goes
    # (never a login's last one). Example: @{ alice = @('/incoming'); scanner = @('C:\ExampleCo\Scans') }
    FtpFolders = @{}
    # FileZilla Server 1.x settings the README gives its logins (FtpUsers fix; a README login without a password also gets a strong
    # random one from FileZilla's filezilla-server-crypt.exe). FtpReadOnly: logins that may only read ("alice may only download"):
    # their mount points get read only. Example: @('alice')
    FtpReadOnly = @()
    # The network or address each login may connect from: allowed_ips set to it when it is empty or wider. Example: @{ alice = '192.0.2.0/24' }
    FtpNetworks = @{}
    # At most this many sessions at once, for every README login (a number) or by login: a higher limit or unlimited is lowered.
    # Example: 2, or @{ alice = 2 }
    FtpMaxSessions = 0
    # Logins the README says are off ("alice's FTP login is disabled"): enabled="false", the login is kept. Example: @('alice')
    FtpDisabled = @()

    # SNMP as the README describes it (SnmpSettings fix): the communities, the hosts that may ask (Managers) and the trap destinations
    # (Traps) it names, and the communities that may write (Write; any other kept community becomes READ ONLY). The README's own SNMP
    # sentences count too. Example: @{ Communities = @('monitor'); Managers = @('localhost', '192.0.2.5'); Traps = @('192.0.2.5'); Write = @() }
    SnmpKeep = @{}

    # IIS basic-authentication sign-in method the README names for a site or folder, written whichever way it goes (otherwise a
    # folder's method only changes when it is weaker than its site's). Methods: Interactive, Batch, Network, ClearText.
    # Example: @{ 'Site1/upload' = 'Network' }
    IisLogonMethod = @{}

    # ---- Forensics ----
    # Leave $false until every Forensics Question is answered and saved. While $false, the automatic run does not
    # delete users, files or programs, and does not kill or quarantine backdoors.
    ForensicsDone = $false
    # Answers written into "Forensics Question N.txt" on the Desktop before anything is fixed. Questions left out here
    # are solved automatically when they only need a file hash or a decode; the rest are reported.
    # Only blank / <Type Answer Here> ANSWER lines are filled; an example answer above them is left alone.
    ForensicsAnswers = @{}   # e.g. @{ 1 = 'Drawings$'; 2 = 'PlotterQueueHelper'; 3 = @('flint', 'mallory') }  (array = one per ANSWER line)

    # README says the guest account must stay enabled (rare): keep Guest enabled and able to log on at this machine.
    KeepGuest = $false

    # README requires Internet Explorer: put 'Internet Explorer' in RequiredApps; its Windows feature is then kept (and turned on).
    # ---- Extra findings (CP-Extras.ps1): always SHOWN by Forensics-Report and -Audit, FIXED only when named here ----
    # Add a name only when the summary/audit shows that finding and the README does not need it:
    #   PrivGroups       remove members of Backup Operators, Power Users, Remote Management Users, ... (keeps Groups below)
    #   PasswordRequired require a password on accounts flagged "password not required"
    #   Winlogon         restore Userinit / Shell
    #   AppInit          clear AppInit_DLLs (DLLs quarantined), LoadAppInit_DLLs 0
    #   SilentExit       remove SilentProcessExit monitors
    #   PortProxy        netsh portproxy reset
    #   PsProfile        quarantine PowerShell profile scripts
    #   PortRules        remove inbound allow rules that open a port for no program
    #   RootCerts        remove the root certificates listed in RemoveRootCerts (thumbprints from the summary)
    #   Proxy            remove system / per-user / WinHTTP proxy settings
    #   Firefox          safe browsing, pop-up blocker, add-on install prompts, auto-update, HTTPS-only in every profile
    #   EventLogs        Application/System 32 MB, Security 192 MB; policy ChannelAccess open to Everyone and event forwarding to a collector
    #                    the README does not name removed (registry and Registry.pol)
    #   LegalNotice      set the logon legal notice
    #   StoreGames       remove Store (AppX) games for all users (never RequiredApps)
    #   DcAdmins         domain controller: Domain/Enterprise/Schema Admins = README Admins, and the members Groups lists for that group
    #   DcUsers          domain controller: DISABLE enabled domain users not in the README (accounts of required services stay)
    #   DnsZones         DNS server: no zone transfers, secure updates on AD zones
    #   ExploitProtection  system-wide DEP / ASLR / Control Flow Guard switched off, or boot DEP not on for all programs
    #   PolicyFile       Group Policy files (Registry.pol: local computer AND user, on a domain controller every domain policy too) that turn
    #                    Defender / Windows Update off or weaken a security setting (AlwaysInstallElevated, WinRM unencrypted/Basic, NLA,
    #                    UAC, LocalAccountTokenFilterPolicy, attachment zone info, SmartScreen, firewall, firewall log below 4096 KB,
    #                    event forwarding, event log ChannelAccess open to Everyone, a DNS suffix search list the README does not name,
    #                    AppendToMultiLabelName)
    #   LsaPackages      LSA Notification / Security / Authentication packages and SecurityProviders entries that are not Microsoft files (password stealers; DLL quarantined)
    #   NetshHelpers     netsh helper DLLs that are not signed Microsoft files in System32 (DLL quarantined)
    #   AppCertDlls      AppCertDlls entries (loaded into every process that starts another; DLLs quarantined)
    #   UnquotedPaths    quote service program paths that contain spaces
    #   ServicePerms     take change-config / permission / owner rights on services away from Everyone, Users, Authenticated Users; their write rights on a non-Windows service's program file and folders become read and run
    #   ForcedExtensions remove Chrome / Edge / Brave policies that force-install extensions
    #   OfficeMacros     Office: macros disabled with notification, macros in internet files blocked (policy and per-user)
    #   BitsJobs         BITS jobs (any user) that run a command when they finish or fail (script quarantined)
    #   ChromeSettings  Chrome profiles with ad topics / ad measurement / unsafe privacy settings (written to the profile and as policy)
    #   EdgeSettings     Edge policies that weaken Edge (SmartScreen, site isolation, certificate errors, mixed content): back to no policy
    #   PowerSettings    no password on wake, Automatic Maintenance disabled
    #   DcDirectory      domain controller: anyone may join computers, anonymous LDAP, Everyone in Pre-Windows 2000 access, delegation,
    #                    accounts without Kerberos pre-auth, users with SPNs (Kerberoasting), user entries on AdminSDHolder,
    #                    users holding directory-replication rights (DCSync)
    #   DefaultProfile   Default user profile hive (copied into every new account) and the logon screen's profile (HKEY_USERS\.DEFAULT):
    #                    Run entries and screen savers outside Windows (program quarantined), SaveZoneInformation = 1,
    #                    AlwaysInstallElevated, per-user Shell, DisableTaskMgr, LowRiskFileTypes with programs
    #                    files in its Excel XLSTART and Word STARTUP folders (quarantined unless KeepPaths keeps them), COM classes
    #                    whose InprocServer32 or LocalServer32 lies outside Windows and Program Files (key saved and removed, file quarantined)
    #   ComTasks         scheduled tasks (hidden ones too) whose COM handler DLL is outside Windows / Program Files, missing, or unsigned (System32 too; task, class and DLL removed)
    #   MozillaPrefs     Firefox / Thunderbird pref files that weaken security (mozilla.cfg, defaults\pref, Thunderbird profiles): TLS minimum,
    #                    OCSP and stapling, certificate pinning, HSTS preload, safe browsing, add-on signatures, blocklist and scopes,
    #                    content sandbox, data: URLs, breach alerts, DNS prefetch, remote content, scam detection in mail and external
    #                    GnuPG; the line gets the safe value
    #   LibreOfficeMacros  LibreOffice macro security Low / Medium for a user -> Very high
    #   ProfilerEnv      .NET profiler set through environment variables (its DLL is loaded into every .NET program): variables removed
    #   NetProviders     network providers that are not Windows' own (they get every sign-in password): Windows' DLL back, foreign ones out
    #   GpScripts        local Group Policy startup / shutdown / logon / logoff scripts (lists and scripts quarantined); a domain policy's
    #                    computer start-up / shutdown list too when nothing in it is kept (KeepPaths, KeepLogonScripts)
    #   AccessibilityAT  accessibility tools that are not Windows' own or start another program on the sign-in screen
    #   AdProfilePath    domain accounts whose profile or home folder is on a computer outside the domain: path cleared
    #   AdDescription    domain account descriptions and notes that hold a password: cleared
    #   TimeProvider     Windows Time provider with a DLL that is not Windows' own
    #   PrintMonitor     print monitor with a DLL that is not Windows' own (signed ones of a printer maker are kept)
    #   PrintProcessors  print processor other than winprint.dll (the main review does this too)
    #   DsrmLogon        domain controller: the restore mode administrator can sign in over the network
    #   DnsBlockList     DNS server: the global query block list is off
    #   ServiceFailure   a service runs a command when it fails: command removed
    #   SignInHooks      a user's logon script, Load or Run value in the registry (outside the usual Run lists): removed, file quarantined
    #   CmdAutoRun       Command Prompt runs a script before every command
    #   ActiveSetup      Active Setup starts a program from outside Windows for every user
    #   RogueWsus        Windows Update asks a configured update server. NOT when the README says the company has one (WSUS)
    #   GppHistory       Group Policy preferences that hold a password: the password is taken out
    #   AdminSshKey      SSH keys in administrators_authorized_keys whose comment names nobody here
    #   PsPolicy         a policy sets PowerShell's execution policy to Bypass / Unrestricted -> RemoteSigned
    #   AeDebug          the debugger started when a program crashes is not Windows' own (the main review does this too)
    #   WerHelpers       error reporting loads a helper DLL from outside Windows and Program Files into crashing programs
    #   TermServiceDll   the Remote Desktop service loads another DLL than termsrv.dll
    #   BootExecute      something other than the disk check starts before Windows
    #   Shims            application compatibility databases installed by hand. NOT when the README names an old program that needs one
    #   OpenCommand      the command that opens programs, scripts or consoles is replaced, or .txt/.ps1/.vbs/.js/.reg/.lnk/.html opens with a
    #                    planted class whose program is outside Windows / Program Files (class back, planted class removed, program quarantined)
    #   StartupFolder    a Startup folder points somewhere else
    #   OfficeTest       the "Office test" key loads a DLL into every Office program
    #   AmsiOff          script scanning (AMSI) switched off for a user, or Defender's part of it replaced
    #   VerifierDlls     a DLL loaded into one program through Image File Execution Options (the main review does this too)
    #   DomainScripts    domain controller: start-up / shutdown / logon / logoff scripts in every domain policy's scripts.ini the README does not
    #                    name (KeepLogonScripts keeps one): entry removed, script quarantined, version raised
    #   GppRunItems      domain controller: Group Policy preference Run / RunOnce items (Registry.xml) for programs outside Windows / Program Files
    #   TaskCopyOut      a line in a task's script or -EncodedCommand that copies or sends files to a share or web address the README does not name: line removed
    #   FtpUsers         FileZilla Server (users.xml, FileZilla Server.xml): logins the README does not list and the anonymous login removed,
    #                    mount points FtpFolders does not give a login removed; file copied, service restarted, old file back if it fails;
    #                    with FtpUsers empty and no login in Users or Admins nothing but the anonymous login goes (warned);
    #                    1.x: FtpReadOnly, FtpNetworks, FtpMaxSessions, FtpDisabled applied, a mount on a parent folder narrowed to
    #                    the subfolder named like its FTP path, a README login without a password gets a random one (crypt tool)
    #   IisAnonymous     web.config <allow users="?"/> or "*" (also URL authorization Allow): reported; in an IisStaffOnly folder or one the
    #                    README says only staff may open, replaced by a rule that keeps anonymous visitors out
    #   TaskCallOut      a line in a task's script that calls a script or program in ProgramData, a user's folder or Temp the README
    #                    does not name: line removed (script copied first), the callee quarantined
    #   Robocopy         backup jobs (robocopy in task scripts, task actions, .rcj files): /MIR (made /E), /PURGE, /MOV, /MOVE taken out
    #                    (RobocopyKeep keeps one); /COPY without S, /XF, /XD, /CREATE, /R:0 and /LOG: are reported
    #   GpExtensions     a Group Policy client extension (Winlogon\GPExtensions) whose DLL is outside Windows / Program Files (key saved, DLL quarantined)
    #   SnmpSettings     SNMP: communities, permitted managers and trap destinations neither SnmpKeep nor the README names removed (where
    #                    nothing present is named: only reported), a community that may write made READ ONLY, authentication traps on
    #   TelemetryCommand an AppCompatFlags\TelemetryController Command that is not a Microsoft-signed program in System32 (key saved, file quarantined)
    Fix = @()                # e.g. @('Winlogon', 'PortProxy')
    RemoveRootCerts = @()    # thumbprints, only with 'RootCerts' in Fix
    LegalNoticeText = ''     # text for 'LegalNotice' (empty = a standard notice)

    # ---- Decisions after reading the -Audit output or the error report ----
    RemoveSoftware = @()     # part of a program's name: uninstall it even though the built-in lists do not know it
    RemoveFiles = @()        # full paths to move to C:\cp-quarantine

    # ---- Passwords ----
    ResetPasswords = $true   # give every README account except yours one new strong password (printed at the end)
    NewPassword = ''         # '' = generate one. It is written to the run log at the start: accounts may already have it when a run stops
    KeepPasswords = @()      # README accounts whose password the README gives ("maren - password: ...") - never reset
    RotateServicePasswords = @()   # an account a service or task runs as whose password the README does not give (or calls weak): it gets the new password, and so do those services and tasks
    ChangeAtLogon = @()      # README: "make sure X has to choose a new password the next time they log in"
    # Single password/lockout values the README asks for; anything left out keeps the toolkit default:
    #   MinimumPasswordLength 14  MaximumPasswordAge 60  MinimumPasswordAge 1  PasswordHistorySize 24  PasswordComplexity 1
    #   ClearTextPassword 0  LockoutBadCount 5  LockoutDuration 30  ResetLockoutCount 30  ForceLogoffWhenHourExpire 1
    #   LSAAnonymousNameLookup 0  EnableGuestAccount 0 (use KeepGuest instead)  EnableAdminAccount 0
    PasswordPolicy = @{}     # e.g. @{ MinimumPasswordLength = 10; MaximumPasswordAge = 90 }

    # ---- Windows Update ----
    WindowsUpdateMode = 4          # 4 = download and install automatically, 3 = download and ask, 2 = notify only
    InstallWindowsUpdates = $false # $true = also install security/quality updates now (never feature updates). Slow.

    # ---- Other ----
    DisableOneDrive = $true              # $false if the README needs OneDrive
    # Remaining CIS benchmark values (lock screen, RPC, printing, telemetry ...). $false sets none of them; BaselineSkip leaves
    # single ones out by their registry name when the README needs them, e.g. @('AllowEncryptionOracle').
    Baseline = $true
    BaselineSkip = @()
    # Defender network protection, mail and USB scanning, attack surface reduction rules. $false when a required program is blocked.
    DefenderExtras = $true
    # The built-in Administrator is locked out after wrong passwords like everyone else (never while it runs this script).
    AdministratorLockout = $true
    QuarantineSensitiveInShares = $true  # move files containing passwords out of README shares (to C:\cp-quarantine)
    ScanRoots = @()                      # @() = whole system drive except Windows and Program Files

    # ---- Steps the README forbids (rare) ----
    # Wildcard patterns of step names exactly as CP-Run prints them ("--- Network adapters ---"), e.g. 'Network adapters',
    # 'Windows Update policy', 'Windows features*', 'Prohibited files*'. A skipped step changes nothing and is logged.
    SkipSteps = @()
    # Domain controller: logon scripts (scriptPath) the README authorizes for single accounts. Any other script that is
    # not the one most accounts share, or that downloads or runs encoded code, is removed from the account by DcDirectory.
    KeepLogonScripts = @()
    # Domain controller: $true when the README says accounts have logon scripts without naming them. Otherwise, when the README names
    # no logon script at all and KeepLogonScripts is empty, DcDirectory clears every account's script path (scriptPath).
    KeepLogonScriptPaths = $false
}
