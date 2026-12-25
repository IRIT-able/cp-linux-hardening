# Tests for the Windows scripts

Two kinds of test live here, and they answer different questions.

* `windows/tests/Test-AuditPreview.ps1` (older) checks that the audit preview and the forensics writer do what their author meant.
  The other `windows/tests/Test-*.ps1` take one subject each (Test-Toolkit*, Test-Dc*, Test-Extras*, Test-Audit*, Test-Report*, Test-Hunt*, Test-CpRun*, Test-ConfigKeys):
  they load the scripts' functions, with `tests/pester/Common.ps1` and `FakeHost.ps1` or stand-ins of their own, change nothing, and skip themselves outside
  Windows PowerShell 5.1. `windows/tests/lib` holds helpers, not tests.
* `tests/` (this folder) checks what the README, CyberPatriot and the CIS benchmarks **need**. Start with [`TEST-PLAN-windows.md`](TEST-PLAN-windows.md):
  every requirement, where it came from, and which test covers it. [`FINDINGS-windows.md`](FINDINGS-windows.md) lists the real bugs the tests found.
  [`MUTATION-windows.md`](MUTATION-windows.md) says how strong the tests are, as numbers.

## Run it (safe on your own PC)

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -SkipPublisherCheck   # once
./tests/Run-Pester.ps1                      # about 10 seconds; works in Windows PowerShell 5.1 and PowerShell 7
```

Nothing here changes the machine it runs on:

* the toolkit's functions are loaded by reading the file with the PowerShell parser (`Loader.ps1`); its top level, which elevates and starts a menu, never runs;
* `Common.ps1` replaces every state-changing cmdlet and tool (`net`, `sc.exe`, `Remove-LocalUser`, `Set-ItemProperty`, `Start-Process`, ...) with a function that throws, and lets the file cmdlets work only under the test's own temp folder. A test that reaches the real machine fails with `SAFETY: ...`;
* accounts, groups, services and programs are an in-memory model (`FakeHost.ps1`);
* `tests/real/` creates real accounts and runs **only** on a CI runner (needs `GITHUB_ACTIONS=true` and the marker file `C:\cp-test-sandbox`).

| File | Requirements (see the plan) |
|---|---|
| `Safety.Tests.ps1` | README contract for accounts: nobody listed is removed, disabled or demoted, the current user is untouched, nothing happens before `ForensicsDone`, a second run changes nothing |
| `Services.Tests.ps1` | every critical-service keyword and exact name keeps its service running; unwanted services are disabled |
| `Software.Tests.ps1` | required software is never uninstalled; prohibited tools go; business software is not mistaken for them; uninstall commands for NSIS, Inno, MSI, paths with spaces, brackets and unicode |
| `Files.Tests.ps1` | media and tool files go; KeepPaths, README shares, the scoring engine and the quarantine folder never |
| `Forensics.Tests.ps1` | the real question-file layout (instructions, example block, ruler): only the scored `ANSWER:` line is written, line endings and encodings kept, rerun is a no-op, hash and decode answers match RFC/NIST vectors |
| `Config.Tests.ps1` | config loader and its refusal rules, credential-line formats, `Registry.pol` |
| `Content.Tests.ps1` | the values written for password policy, lockout, UAC, SMB, LSA, WinRM, AutoPlay against CIS |
| `real/Real.Tests.ps1` | the account contract against real local accounts on a CI runner |

## Known bugs

A test that fails because the code is wrong is written with `Assert-Known 'F-...' 'why'`. It runs, is **skipped** with the
finding id while it fails, and **fails** the day the code is fixed ("no longer reproduces: remove Assert-Known").
`CP_STRICT=1 ./tests/Run-Pester.ps1` turns every known bug into a plain failure so you can see the list.

## Mutation score

`pwsh tests/mutation/Invoke-Mutation.ps1 -Tests new -Sample 60 -Seed 1` plants one defect at a time (negated `if`, flipped
operator, a removal call deleted, a pattern emptied) in a copy of the toolkit and counts the ones the tests miss. `-Tests old`
runs the older test instead; that one reads and writes machine state, so use it on a disposable machine (the CI `mutation`
job does). The same `-Seed` gives the same sample.

## CI

`.github/workflows/tests-windows.yml`: parse every script in Windows PowerShell 5.1 and 7, Pester on both, the real-account tests on a
Windows Server 2022 runner, and (on demand) the mutation measurement.

## Rerun the mutation measurement, step by step

1. Use a **disposable machine** for `-Tests old` (the older test writes to the registry and `C:\`). The CI job does this for you:
   GitHub > Actions > `tests-windows` > Run workflow > tick `mutation`, choose `both`. Results are the artifacts `mutation-old` and `mutation-new`
   (`mut-*.json` and `mut-*.txt`). Locally, `-Tests new` is safe (mocked host).
2. Locally: `pwsh tests/mutation/Invoke-Mutation.ps1 -Tests new -Sample 120 -Seed 1 -Workers 3 -Out out.json`. It lists the score per toolkit function.
   `-List` only counts mutants. The tests run in Windows PowerShell 5.1 (the toolkit's shell); Pester 5.7.1 must be installed for it.
3. "Before" is `-Tests old` (the one test that existed), "after" is `-Tests new`; use the same `-Seed` and `-Sample`.

## How to read a mutation score

A "mutant" is the code with one small deliberate defect (an `if` negated, `==` turned into `!=`, a removal call deleted, a pattern emptied).
The tests are run against it. **Killed** = a test failed (good: the tests noticed). **Survived** = every test still passed, so the tests would not
notice that bug. **Invalid/compile error** = the mutant did not build or parse; it is not counted.
`score = killed / (killed + survived)`. A low score means the tests mostly check that code runs, not that it is right. Scores are comparable only
with the same seed and sample size (the same mutants are drawn). The tester first runs a **control** (unmutated code must pass) and aborts if it
does not, so a broken environment cannot pass for a good score. Survivors are listed in the JSON output (`result` = `survived`, with file, line and
the change): each is either a missing test (add one, rerun with the same seed) or an equivalent change that cannot matter.
