# Check of the password-hash dump pattern ($HashDumpRe in CyberPatriot-Toolkit.ps1): pwdump / secretsdump lines and Kerberoast / AS-REP roast hashes match,
# ordinary text with colons and numbers does not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HashDumps.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$HashDumpRe' }, $false) | Select-Object -First 1
if (-not $a) { throw '$HashDumpRe not found in CyberPatriot-Toolkit.ps1' }
. ([scriptblock]::Create($a.Extent.Text))
$hit = @('CORP\alice:1104:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::',
         'Administrator:500:AAD3B435B51404EEAAD3B435B51404EE:8846F7EAEE8FB117AD06BDD830B7586C:::',
         'svc_web$:1201:aad3b435b51404eeaad3b435b51404ee:redacted:::',
         '$krb5tgs$23$*websvc$EXAMPLE.LOCAL$HTTP/web.example.local*$abcdef0123', '$krb5asrep$23$jdoe@EXAMPLE.LOCAL:0123abcd')
$miss = @('Meeting: 10:30 in room 4', 'id,name,phone', 'C:\Users\bob:1:2:3', 'user:1000:1000:Bob,,,:/home/bob:/bin/bash', 'time 12:00:00:000', 'cost is $5 or $23 total', 'see krb5tgs notes')
foreach ($l in $hit) { if ($l -notmatch $HashDumpRe) { throw "hash dump line not matched: $l" } }
foreach ($l in $miss) { if ($l -match $HashDumpRe) { throw "ordinary line matched as a hash dump: $l" } }
'Hash dump pattern: pwdump, secretsdump and Kerberos roast lines found, ordinary text left'
