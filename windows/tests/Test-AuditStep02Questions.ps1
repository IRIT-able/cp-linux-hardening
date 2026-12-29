# Check of Full-Audit.ps1's step 2 (forensics questions first): a question file is read in the real layout (instructions and
# examples above a ruler, the scored question below it); a question with no answer below the ruler is open (a finding), one with
# an answer is not, and the example answers above the ruler never count.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditStep02Questions.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
. (Join-Path $PSScriptRoot 'lib/AuditSteps.ps1')
. ([scriptblock]::Create((Get-AuditCode $Audit -Function 'Read-ForensicsQuestion')))
$head = @('Forensics Question 1', '', 'Instructions:', 'Example question (not scored):', 'What was the name of the example horse?', 'ANSWER: <Type Answer Here>', '', 'ANSWER: Silver', ('=' * 79))
$open = Read-ForensicsQuestion 'q1.txt' ($head + @('What is the name of the account that alice created?', '', 'ANSWER: <Type Answer Here>'))
Check ($open.Open) 'an unanswered question is not open'
Check ($open.Question -eq 'What is the name of the account that alice created?') "question read as: $($open.Question)"
$done = Read-ForensicsQuestion 'q2.txt' ($head + @('Which port does ExampleApp listen on?', 'ANSWER: 8443'))
Check (-not $done.Open) 'an answered question is open'
Check ($done.Answers -join ',' -eq '8443') "answers: $($done.Answers -join ',')"
$plain = Read-ForensicsQuestion 'q3.txt' @('Which user owns C:\ExampleCo\notes.txt?', 'ANSWER:')
Check ($plain.Open) 'a file without a ruler and an empty answer is not open'
$two = Read-ForensicsQuestion 'q4.txt' ($head + @('Name both accounts.', 'ANSWER: alice', 'ANSWER: <Type Answer Here>'))
Check (-not $two.Open) 'a question with one of two answers filled in counts as open'
Stop-AuditTest 'Full-Audit step 2: unanswered forensics questions are found below the ruler; the examples above it do not count'
