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
    # Keywords: 'RDP', 'IIS', 'SMB', 'FTP', 'DNS', 'SSH', 'Print', 'WinRM', 'SNMP', 'Telnet', 'SMTP'
    # or an exact Windows service name. These are never stopped and are started if found stopped.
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
    #   Winlogon         restore Userinit / Shell          AppInit     clear AppInit_DLLs (DLLs quarantined)
    #   SilentExit       remove SilentProcessExit monitors  PortProxy  netsh portproxy reset
    #   PsProfile        quarantine PowerShell profile scripts
    #   PortRules        remove inbound allow rules that open a port for no program
    #   RootCerts        remove the root certificates listed in RemoveRootCerts (thumbprints from the summary)
    #   Proxy            remove system / per-user / WinHTTP proxy settings
    #   Firefox          safe browsing, pop-up blocker, add-on install prompts, auto-update, HTTPS-only in every profile
    #   EventLogs        Application/System 32 MB, Security 192 MB    LegalNotice  set the logon legal notice
    #   StoreGames       remove Store (AppX) games for all users (never RequiredApps)
    #   DcAdmins         domain controller: Domain/Enterprise/Schema Admins = README Admins only
    #   DcUsers          domain controller: DISABLE enabled domain users not in the README
    #   DnsZones         DNS server: no zone transfers, secure updates on AD zones
    Fix = @()                # e.g. @('Winlogon', 'PortProxy')
    RemoveRootCerts = @()    # thumbprints, only with 'RootCerts' in Fix
    LegalNoticeText = ''     # text for 'LegalNotice' (empty = a standard notice)

    # ---- Decisions after reading the -Audit output or the error report ----
    RemoveSoftware = @()     # part of a program's name: uninstall it even though the built-in lists do not know it
    RemoveFiles = @()        # full paths to move to C:\cp-quarantine

    # ---- Passwords ----
    ResetPasswords = $true   # give every README account except yours one new strong password (printed at the end)
    NewPassword = ''         # '' = generate one
    KeepPasswords = @()      # README accounts whose password the README gives ("maren - password: ...") - never reset
    ChangeAtLogon = @()      # README: "make sure X has to choose a new password the next time they log in"

    # ---- Windows Update ----
    WindowsUpdateMode = 4          # 4 = download and install automatically, 3 = download and ask, 2 = notify only
    InstallWindowsUpdates = $false # $true = also install security/quality updates now (never feature updates). Slow.

    # ---- Other ----
    DisableOneDrive = $true              # $false if the README needs OneDrive
    QuarantineSensitiveInShares = $true  # move files containing passwords out of README shares (to C:\cp-quarantine)
    ScanRoots = @()                      # @() = whole system drive except Windows and Program Files
}
