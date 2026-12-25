# Tests for the Linux and FreeBSD scripts

* `freebsd/tests/` (older) checks parsing helpers on sample text.
* `tests/` (this folder) checks what the README, CyberPatriot and the CIS benchmarks **need**. Start with
  [`TEST-PLAN.md`](TEST-PLAN.md): every requirement, its source, and which test covers it. [`FINDINGS.md`](FINDINGS.md) lists the
  real bugs found. [`MUTATION.md`](MUTATION.md) says how strong the tests are, as numbers.

## Everything with one command

```bash
bash tests/run-tests.sh                                      # here; what this machine lacks is skipped, with the reason
bash tests/run-tests.sh --linux USER@HOST --pwsh USER@HOST   # from anywhere with ssh keys: podman or docker on one host, PowerShell 7 on the other
bash tests/run-tests.sh --only pester,deep-audit             # some parts; --list names them, --logs DIR keeps the full output
```

It prints one table of passed, failed and skipped parts and exits 1 when something failed. Tests that need a real Windows or FreeBSD
machine are listed as skipped, never as passed. Defaults can be kept in `tests/local.conf` (git-ignored; see `tests/local.conf.example`).
The Linux host needs podman or docker, `bats`, `shellcheck` and `python3`; the PowerShell host needs `pwsh` and Pester 5.7.1
(github.com/pester/Pester; SHA-256 of the Gallery package: `4a27904c6814a5fbe4758f8e49861f6a1994aee77b71165a5c43c0371ba6c580`), installed or in a folder given with `--psmodules`.

## These tests change the machine. Run them in a container

`tests/bats/helpers.bash` refuses to run unless it sees `/.dockerenv`, `GITHUB_ACTIONS=true` or `CP_TEST_SANDBOX=1`.

```bash
docker run --rm -v "$PWD":/cp -w /cp debian:12 bash -c '
  apt-get update -qq && apt-get install -y -qq sudo adduser passwd python3 git ca-certificates procps psmisc iproute2 file findutils bats &&
  bats tests/bats && python3 tests/py/test_forensics_answer.py'
```

(Debian 12 packages bats 1.8; the apt bats 1.2 of Ubuntu 22.04 works too: `helpers.bash` gives each test the folder that bats version lacks.)

| File | What it checks |
|---|---|
| `bats/users.bats` | `10-users.sh --apply` on a real container: unlisted user removed, listed users and admins kept, the current user untouched (home, hash, sudo), nothing before `FORENSICS_DONE`, refusal when the lists are empty or the config looks wrong, a second run changes nothing |
| `bats/config.bats` | your own world-writable config is tightened, a foreign-owned one is refused; missing file, syntax error, CRLF, bad names: a clear message and nothing half-applied |
| `bats/audit.bats` | every module in `--audit` leaves files, accounts and packages exactly as they were |
| `bats/lib.bats` | `lib/common.sh`: names, protected services/packages/paths, `login.defs`, `sysctl.conf`, `sshd_config` (Match blocks, case, `=`), PAM structural check |
| `bats/editors.bats` | the FreeBSD editors on 200 random rc.conf / sysctl.conf / vsftpd-style files: one value, other lines kept, idempotent. Runs on Linux and on FreeBSD |
| `sh/test-deep-audit.sh` | `recon.sh --deep` from start to end: every section it names runs, no file, account or package changes, planted items are findings, a crash or a failed section shows |
| `sh/test-recon-accounts.sh`, `-files`, `-logins`, `-packages`, `-services` | the sections of `recon.sh` one by one with planted items: accounts and sudo rules, files, units and jobs, processes and log-ins, packages and apt, service configs |
| `sh/test-*.sh` (the others) | one subject each, named in the file's first lines. Many change users, services and files of the machine: each file needs a container of its own. `sh/stand-in-systemctl` is a systemctl for containers, `sh/fake-freebsd.inc` holds stand-ins of the FreeBSD commands |
| `test-forensics-show.py`, `test-forensics-solvers.py` | the evidence view and the solvers of `forensics-answer.py`, offline |
| `py/test_forensics_answer.py` | `forensics-answer.py` on question files in the real layout, expected values from `hashlib`/`base64` |
| `mutation/mutate.py` | the mutation tester |

## Known bugs

A test that fails because the code is wrong is skipped with `KNOWN F-...` and a reason. `CP_STRICT=1` turns it into a failure.

## CI

`.github/workflows/tests.yml`: static checks (`bash -n`, ShellCheck errors, no CRLF), the suite in `debian:12` and `ubuntu:22.04`
containers, the FreeBSD part in a FreeBSD 14 VM (`vmactions/freebsd-vm`), and on demand the mutation measurement
(Actions > tests > Run workflow > mutation).

## Rerun the mutation measurement, step by step

The tester changes scripts and runs tests that create users, so run it only in a container or on CI.
1. On CI: GitHub > Actions > `tests` > Run workflow > tick `mutation`. Artifacts `mutation-old` and `mutation-new` hold `mut-freebsd-*.json` and `mut-linux-*.json`.
2. By hand, in a Debian 12 container with bats installed (see above):
   `python3 tests/mutation/mutate.py --files freebsd/lib/common.sh,freebsd/lib/pam.sh --tests new --bats tests/bats/editors.bats --sample 120 --seed 1 --workers 4`
   For `lib/common.sh` and `10-users.sh` use `--workers 1 --bats "tests/bats/lib.bats tests/bats/users.bats tests/bats/config.bats"` (those tests add and delete real users, so mutants cannot run in parallel).
   `--tests old` runs only the tests that existed before (`freebsd/tests/*`); `--list` only counts mutants.
3. Before = `--tests old`, after = `--tests new`, same `--seed` and `--sample`. Linux scripts had no tests at all before, so their "before" is 0%.

## How to read a mutation score

A "mutant" is the code with one small deliberate defect (an `if` negated, `==` turned into `!=`, a removal call deleted, a pattern emptied).
The tests are run against it. **Killed** = a test failed (good: the tests noticed). **Survived** = every test still passed, so the tests would not
notice that bug. **Invalid/compile error** = the mutant did not build or parse; it is not counted.
`score = killed / (killed + survived)`. A low score means the tests mostly check that code runs, not that it is right. Scores are comparable only
with the same seed and sample size (the same mutants are drawn). The tester first runs a **control** (unmutated code must pass) and aborts if it
does not, so a broken environment cannot pass for a good score. Survivors are listed in the JSON output (`result` = `survived`, with file, line and
the change): each is either a missing test (add one, rerun with the same seed) or an equivalent change that cannot matter.
