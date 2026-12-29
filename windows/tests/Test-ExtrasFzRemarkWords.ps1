# Check of Test-ExtraFzRemarkPassword in CP-Extras.ps1: a remark that names a password a few words before its colon
# ("Password if she forgets: ...") holds a password too; remarks without a value after the colon, or that only talk about
# passwords, do not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasFzRemarkWords.ps1   (no admin rights)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$yes = 'Password if she forgets: Example-Pass-2026', 'pwd for the scanner = Example9', 'Uploads. Password: Winter2026!', 'password of alice is: Example1'
$no = 'Reports for Site1, ask the office for access', 'Password reset by the office on request', 'Change the password every year:', 'Passwords are kept in the safe'
foreach ($t in $yes) { Check (Test-ExtraFzRemarkPassword $t '' '') "should hold a password: $t" }
foreach ($t in $no) { Check (-not (Test-ExtraFzRemarkPassword $t '' '')) "should not hold a password: $t" }
Complete-Test 'FzRemarkWords: a remark that names a password a few words before its colon holds a password'
