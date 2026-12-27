# Check of Forensics-Report.ps1 on invented business files: an address a question gives is found in a lease file and in a table
# (with the table's header), the MAC beside it is looked up too (also when written with dashes), a register the question names by its
# kind is printed in full even when it lies in another folder than the one named and its name does not say the kind, and files of
# programs are left out.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportAddressNames.ps1   (writes a few files under TEMP, or Public Documents)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
# an error that stops the test fails it (the report's SilentlyContinue would otherwise end it without a word)
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
# not under AppData, where Windows keeps TEMP: the report leaves AppData out of the business files
$base = [IO.Path]::GetTempPath(); if ($base -match '(?i)\\AppData\\') { $base = [Environment]::GetFolderPath('CommonDocuments') }
$root = Join-Path $base "cp-addr-$PID"
try {
    $net = Join-Path (Join-Path $root 'Office') 'Network'; $sec = Join-Path (Join-Path $root 'Office') 'Facilities'; $prog = Join-Path (Join-Path $root 'Program Files') 'Tool'
    foreach ($d in $net, $sec, $prog) { [void][IO.Directory]::CreateDirectory($d) }
    $lease = Join-Path $net 'dhcp-leases.txt'; $doors = Join-Path $sec 'doors.csv'; $other = Join-Path $prog 'cache.csv'
    [IO.File]::WriteAllText($lease, "lease 192.0.2.40 { hardware ethernet 00:11:22:33:44:00; }`r`nlease 192.0.2.44 { hardware ethernet 00:11:22:33:44:55; client-hostname `"server1`"; }`r`n")
    $rows = @('badge,holder,device_mac') + @(1..60 | ForEach-Object { "B$_,user$_,00-AA-BB-CC-DD-$('{0:X2}' -f $_)" }) + 'B99,alice,00-11-22-33-44-55'
    [IO.File]::WriteAllLines($doors, [string[]]$rows)
    [IO.File]::WriteAllText($other, "192.0.2.44,the quick brown fox`r`n")
    $script:AllFiles = @($lease, $doors, ($other -replace '/', '\'))
    Assert ($null -ne ${function:Show-AddressNames}) 'no lookup of addresses'
    $lines.Clear(); Show-AddressNames 'Which person was using the device at 192.0.2.44 when the door opened?'
    Assert ($lines -match 'client-hostname "server1"') 'the lease line of the address is not printed' $lines
    Assert (-not ($lines -match '192\.0\.2\.40')) 'a line of another address is printed' $lines
    Assert ($lines -match 'ADDRESS 00:11:22:33:44:55') 'the MAC beside the address is not looked up' $lines
    Assert ($lines -match [regex]::Escape('(header: badge,holder,device_mac)')) 'the table that holds the MAC is not printed with its header' $lines
    Assert ($lines -match 'B99,alice,00-11-22-33-44-55') 'the row with the MAC in dashes is not printed' $lines
    Assert (-not ($lines -match 'quick brown fox')) 'a program''s file is searched' $lines
    $lines.Clear(); Show-Registers 'Look in the Office\Security folder: which name does the badge register give for badge B99?'
    Assert ($lines -match [regex]::Escape("REGISTER (badge) $doors")) 'the register named by its kind is not printed' $lines
    Assert ($lines -match '^\s+B99,alice') 'the register is not printed in full' $lines
    $lines.Clear(); Show-Registers 'Which event log entry shows the logon?'
    Assert (-not ($lines -match 'REGISTER')) 'an event log question prints registers' $lines
    'Address names: lease and table lines with the MAC beside them; registers named by their kind printed in full'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
