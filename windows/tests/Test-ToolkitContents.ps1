# What the README's own data keeps: read access on its shares, group permissions, business tables that hold the word "pass" or
# an account name; real password files still go. Forensics answers stay on their own ANSWER line in a second run.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitContents.ps1   (no admin rights; files only in its own temp folder)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Contents: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-cont-$PID"; foreach ($d in 'share\sub', 'q') { [void][IO.Directory]::CreateDirectory("$TestDrive\$d") }
. $P\Common.ps1; . ([scriptblock]::Create((Get-ToolkitSource))); Initialize-Toolkit; Set-TestRoots $TestDrive
$script:Cfg = @{ ForensicsDone = $true; Admins = @('ann'); Users = @('bob'); Groups = @{ 'Drafters' = @('bob') }; KeepPaths = @(); Shares = @(); RequiredApps = @(); QuarantineSensitiveInShares = $true }
$script:Moved = [Collections.Generic.List[string]]::new(); function Move-ToQuarantine($Path) { $script:Moved.Add((Split-Path $Path -Leaf)) }
function Put($Name, $Text) { [IO.File]::WriteAllText("$TestDrive\$Name", $Text) }
try {
    # permissions (security descriptors only; nothing is written to a disk)
    $script:Sddl = @{}; $script:Set = @{}
    function Get-Acl { [CmdletBinding()] param($LiteralPath) $s = New-Object Security.AccessControl.DirectorySecurity; $s.SetSecurityDescriptorSddlForm($script:Sddl[$LiteralPath]); $s }
    function Set-Acl { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$Acl) $script:Set[$LiteralPath] = $Acl.GetSecurityDescriptorSddlForm('Access, Owner') }
    function Get-AccountClass($a) { if ("$a" -match 'Drafters|Domain Users') { 'Group' } else { 'User' } }
    $sh = "$TestDrive\share"; $base = 'O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)'
    foreach ($f in $sh, "$sh\sub") { $Sddl[$f] = 'O:BAG:BAD:AI' }
    $Sddl[$sh] = "$base(A;OICI;0x1200a9;;;WD)"; $Cfg.Shares = @(@{ Name = 'Handbook'; Path = $sh })
    Repair-FolderAcl $sh; if ($Set.Count) { throw "the README share lost Everyone's read access: $($Set[$sh])" }
    $Sddl[$sh] = "$base(A;OICI;0x1301bf;;;WD)(A;OICI;0x1200a9;;;BG)"; Repair-FolderAcl $sh; if ($Set[$sh] -match ';;;(WD|BG)\)') { throw "Everyone: Modify or Guests stay on a share: $($Set[$sh])" }
    $Set.Clear(); $Cfg.Shares = @(); $Sddl[$sh] = "$base(A;OICI;0x1200a9;;;WD)"; Repair-FolderAcl $sh; if ($Set[$sh] -match ';;;WD\)' -or -not $Set.Count) { throw 'Everyone on a folder that is no README share stays' }
    # a group keeps its entry, an account outside the README and a deleted one do not; a deleted owner gives way
    $ace = { param($n, $sid) $r = [pscustomobject]@{ N = $n; S = $sid }; $r | Add-Member ScriptMethod ToString { $this.N } -Force; $r | Add-Member ScriptMethod Translate { if ($this.N -match '^S-1-') { throw 'unknown' }; [pscustomobject]@{ Value = $this.S } }
        [pscustomobject]@{ IsInherited = $false; IdentityReference = $r; AccessControlType = 'Allow'; FileSystemRights = 0x1301bf } }
    function Get-Acl { [CmdletBinding()] param($LiteralPath) $a = [pscustomobject]@{ Access = @(if ($LiteralPath -eq $sh) { & $ace 'PC\Drafters' 'S-1-5-21-1-2-3-1010'; & $ace 'PC\bob' 'S-1-5-21-1-2-3-1002'; & $ace 'PC\mallory' 'S-1-5-21-1-2-3-1009'; & $ace 'CORP\Domain Users' 'S-1-5-21-9-9-9-513'; & $ace 'S-1-5-21-1-2-3-1077' '' }); Owner = $(if ($LiteralPath -eq $sh) { 'O:S-1-5-21-1-2-3-1077' } else { 'BUILTIN\Administrators' }) }
        $a | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($x) $script:Gone += "$($x.IdentityReference)"; $true }; $a | Add-Member ScriptMethod SetOwner { param($x) $script:NewOwner = "$x" } -PassThru }
    function Set-Acl { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$Acl) }
    $script:Gone = @(); $script:NewOwner = ''; $Out.Clear(); Repair-FolderAcl $sh
    if (($Gone -join ',') -ne 'PC\mallory,S-1-5-21-1-2-3-1077') { throw "entries removed: $($Gone -join ', ')" }; if ($NewOwner -ne 'S-1-5-32-544') { throw 'a deleted owner stays' }
    if (-not ($Out -match 'CORP\\Domain Users has permissions') -or $Out -match 'Drafters has permissions') { throw 'groups: the README''s own is reported, or another one is not' }

    # words in business files
    foreach ($l in 'A-100,Pass,bbanner', 'Each visitor needs a parking pass from the front desk', 'pass rate 98 %') { if ($l -match $SensitivePattern) { throw "'pass' alone counts as a password: $l" } }
    foreach ($l in 'the admin password is hunter2', 'pass: x1', 'user,pass', 'username;pass;site', 'SSN 123-45-6789', 'do not share', 'passcode 12', 'Passwords must be 14 characters') { if ($l -notmatch $SensitivePattern) { throw "not found any more: $l" } }
    $in = { param($n, $t) Put "share\$n" $t; $f = Get-Item -LiteralPath "$sh\$n"; $l = @($t -split "`r?`n" | Where-Object { $_ -match $SensitivePattern })[0]; [pscustomobject]@{ File = $f; Line = $(if ($l) { $l } else { "(file name) $t" }) } }
    foreach ($x in @('it-policy.txt', "Passwords must be 14 characters.`r`nNever share your password, not even with the help desk.", $false), @('form.csv', "Name,Department,Phone`r`nask for username, password and PIN", $false),
        @('list.csv', "name,password`r`nann,x", $true), @('note.txt', 'the admin password is hunter2', $true), @('hr.txt', "password list`r`nSSN 123-45-6789", $true), @('wifi.txt', 'Password: Sample-1', $true), @('passwords.txt', 'our password list', $true)) {
        $h = & $in $x[0] $x[1]; if ((Test-AutoQuarantineSensitive $h @($sh)) -ne $x[2]) { throw "$($x[0]) in a README share: moved = $(-not $x[2]), want $($x[2])" } }

    foreach ($l in 'Admin password: Sample-2024! (change monthly)', 'root password - sample1', 'Login: bob, Password: Sample12, Role: admin', 'Name,SSN,DOB', '"Name","Credit Card"') { if ($l -notmatch $SecretLine) { throw "a line that holds a secret is not seen: $l" } }
    foreach ($l in 'Password: minimum 12 characters', 'Password: 12-character minimum', 'Password policy: 14 characters, changed every 90 days', 'Password: ') { if ($l -match $SecretLine) { throw "a password rule counts as a password: $l" } }
    # an ordinary table with spaces in its fields must not keep the pattern busy for ever
    $wide = 'user, ' + ((1..40 | ForEach-Object { 'north  wing' }) -join ' , '); foreach ($l in "$wide password !", "name,password,$wide !") { [void][regex]::IsMatch($l, $SecretLine, 'IgnoreCase', [TimeSpan]::FromSeconds(5)) }

    # account names in tables
    $acc = 'jsmith', 'hhogan'
    foreach ($l in 'jsmith,John Smith,Design', "jsmith`tJohn Smith", 'jsmith;Design;4711') { if (Test-CredentialLines @($l) $acc) { throw "a staff list counts as a password list: $l" } }
    foreach ($l in 'jsmith,hunter2', "jsmith`thunter2", 'CORP\hhogan:security1', '[+] CORP\hhogan:security1') { if (-not (Test-CredentialLines @($l) $acc)) { throw "password line not found: $l" } }
    $dump = { param($n, $t, $l) Put $n $t; [pscustomobject]@{ File = (Get-Item -LiteralPath "$TestDrive\$n"); Line = $l } }
    if (Test-AutoQuarantineDump (& $dump 'dept.csv' "username,department`r`njsmith,Design" 'jsmith,Design')) { throw 'a table of departments would be moved' }
    if (-not (Test-AutoQuarantineDump (& $dump 'c.csv' "username,password`r`njsmith,hunter2" 'jsmith,hunter2')) -or -not (Test-AutoQuarantineDump (& $dump 'v.txt' "jsmith,hunter2`r`nhhogan,x1" 'jsmith,hunter2'))) { throw 'a password table would stay' }
    $Cfg.KeepPaths = @($TestDrive); if (Test-AutoQuarantineDump (& $dump 'v.txt' 'jsmith,hunter2' 'jsmith,hunter2')) { throw 'moved from a kept path' }; $Cfg.KeepPaths = @()

    # forensics: one answer first, both later, and the same run twice
    [void][IO.Directory]::CreateDirectory("$TestDrive\f"); $fq = "$TestDrive\f\Forensics Question 1.txt"; $q = "Forensics Question 1`r`nWho are they?`r`n( EXAMPLE: jdoe )`r`n"
    $read = { ([IO.File]::ReadAllText($fq) -split "`r`n" | Where-Object { $_ -match '^ANSWER' }) -join '/' }
    [IO.File]::WriteAllText($fq, $q + "ANSWER: <Type Answer Here>`r`nANSWER: <Type Answer Here>`r`n")
    foreach ($s in @(@('flint'), 'ANSWER: flint/ANSWER: <Type Answer Here>'), @(@('flint'), 'ANSWER: flint/ANSWER: <Type Answer Here>'), @(@('flint', 'mallory'), 'ANSWER: flint/ANSWER: mallory'), @(@('flint', 'mallory'), 'ANSWER: flint/ANSWER: mallory')) {
        $Cfg.ForensicsAnswers = @{ 1 = $s[0] }; Set-ForensicsAnswers "$TestDrive\f"; if ((& $read) -ne $s[1]) { throw "answers '$($s[0] -join "', '")': the file holds $(& $read)" } }
    # an example above the line stays, also when it happens to hold the answer
    foreach ($ex in 'Public', 'Plans') { [IO.File]::WriteAllText($fq, "What is the share name?`r`nEXAMPLE:`r`nANSWER: $ex`r`n`r`nANSWER:`r`n"); $Cfg.ForensicsAnswers = @{ 1 = 'Plans' }; Set-ForensicsAnswers "$TestDrive\f"; if ((& $read) -ne "ANSWER: $ex/ANSWER: Plans") { throw "example line: $(& $read)" } }
    $Out.Clear(); [IO.File]::WriteAllText($fq, "Which port?`r`nANSWER:`r`n"); $Cfg.ForensicsAnswers = @{ 1 = @('80', '81') }; Set-ForensicsAnswers "$TestDrive\f"; if (-not ($Out -match 'not written: 81') -or (& $read) -ne 'ANSWER: 80') { throw 'more answers than lines: no word about it' }
    'Contents: README shares keep read access, groups and business tables stay, password files go, each answer stays on its line'
} finally { [IO.Directory]::Delete($TestDrive, $true) }
