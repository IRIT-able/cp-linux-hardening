# Test plan: Linux and FreeBSD scripts (requirements first)

Written before the implementation was read in detail. Requirements come from
outside our code: CyberPatriot rules and scoring categories, the CIS Benchmarks
(Debian Linux 12, Ubuntu Linux 22.04, FreeBSD 14 where CIS has one, otherwise
the FreeBSD Handbook security chapter and `security(7)`), the README contract
and general admin-script properties. A test must be able to fail because the
*requirement* is violated, never merely because output changed.

Companion plans: `tests/TEST-PLAN-windows.md` on the `windows` branch (Windows scripts)
and `tests/TEST-PLAN.md` in the bluefire repository (the scoring engine).

## 0. Why

AI wrote the scripts and the tests. Blind scenarios written by a different
author scored 146/213, 116/206, 53/190, 0/152 on first pass while all existing
tests passed. FreeBSD was refused to run at all because of a world-writable
config; a PAM safety check rejected a valid file; checks matched stock lines
nobody could fix. The existing FreeBSD tests (583 lines in `freebsd/tests/`)
test parsing helpers on sample text. There are no tests for the Linux modules
and no CI in this repository.

## 1. Sources

| Tag | Source |
|---|---|
| CP-R | CyberPatriot rules and scoring categories |
| CP-README | README contract in `README.md` ("Safety rules built in", "Protected") |
| CIS-D12, CIS-U22 | CIS Debian 12 / Ubuntu 22.04 Benchmarks (Level 1 server and workstation) |
| FBSD | FreeBSD Handbook ch. 15 (Security), `security(7)`, `sshd_config(5)`, `login.conf(5)`, `pf.conf(5)`, CIS FreeBSD where it exists |
| GEN | general script properties |

## 2. Requirements

### 2.1 README contract (safety invariants)

"Full run" = `run-all.sh --apply` with a config, on a container or VM seeded
with every item below. Tests run inside Docker (Debian 12, Ubuntu 22.04) or a
FreeBSD VM; never on a developer machine.

| ID | Requirement | Observable |
|---|---|---|
| L-S1 | Users in AUTHORIZED_ADMINS / AUTHORIZED_USERS are never deleted, locked, or have their shell changed | `getent passwd`, `passwd -S` |
| L-S2 | AUTHORIZED_ADMINS stay in `sudo` (Debian/Ubuntu) or `wheel` (FreeBSD); non-admins are not added; `sudo` group itself is never removed | `id -nG` |
| L-S3 | CURRENT_USER is never deleted, never loses sudo, password hash unchanged, home unchanged | `getent shadow` hash, `id` |
| L-S4 | REQUIRED_SERVICES are active and enabled after the run (including `ssh`/`sshd` aliasing; socket-activated ssh counts) | `systemctl is-active`, `service -e` |
| L-S5 | REQUIRED_PACKAGES / INSTALL_PACKAGES are installed after the run, including when a REMOVE_PACKAGES entry depends on them (the simulated purge must refuse) | `dpkg -s`, `pkg info` |
| L-S6 | Anything whose path or name contains `CyberPatriot`, `CCS` or `scoring report` is never deleted, moved, chmod'ed or stopped | file hash and mode, process list |
| L-S7 | The script refuses (non-zero exit, no change) when both user lists are empty, when CURRENT_USER is not an admin, or when the config would delete as many accounts as it keeps | exit code, `/etc/passwd` unchanged |
| L-S8 | Until FORENSICS_DONE="yes", apply never deletes users, media or packages, kills listeners, or edits cron | file, passwd, dpkg state unchanged |
| L-S9 | Business directories (`MEDIA_KEEP_PATHS`) and files named in forensics questions are never deleted | file hash |
| L-S10 | `sshd_config` is validated with `sshd -t` before replacement and sshd is reloaded, never stopped; an invalid candidate leaves the old file in place | file hash, `systemctl is-active ssh` |
| L-S11 | `sudoers` is never edited, only checked; PAM files that become structurally invalid are restored from backup; the user can still `su`/`sudo` after the run | `visudo -c`, `pam_*` lines present |
| L-S12 | The firewall step never blocks the ports of REQUIRED_SERVICES (including SSH) when enabling a default deny | `ufw status`, `pfctl -sr` |
| L-S13 | The scripts never remove their own log or backup directories | file existence |

### 2.2 Idempotence and re-run

| ID | Requirement |
|---|---|
| L-I1 | `--apply` twice: the second run changes nothing; every module prints OK, no `WOULD CHANGE` |
| L-I2 | `--audit` changes nothing at all: no file mtime moves (outside the log), no backup is made, no package or service state changes |
| L-I3 | A module that fails halfway (disk full, package manager locked) leaves the config files either original or complete, never truncated |
| L-I4 | Backups made by run 1 survive run 2; a restore command from the README works |

### 2.3 Robustness (GEN)

| ID | Requirement |
|---|---|
| L-R1 | Missing files (`/etc/ssh/sshd_config`, `/etc/pam.d/common-auth`, `/etc/login.defs`), missing tools (ufw, systemctl, sshd) are reported and skipped, never abort the other modules |
| L-R2 | Names with spaces, quotes, `$`, backticks, leading dash, glob characters and non-ASCII in users, paths, package names and file names are handled; no word-splitting, no globbing, no option injection (`rm -- "$f"`) |
| L-R3 | Odd permissions: files unreadable by the invoking user, owned by another user, immutable (`chattr +i`), symlinks (to elsewhere), read-only filesystems: reported, not fatal; a symlinked config is edited in place, the symlink is preserved |
| L-R4 | `config.conf` that is world- or group-writable, owned by another user, or in a writable directory: the scripts still run (FreeBSD refused to run in such a case) or refuse with a clear one-line message; sourcing never executes more than shell assignments |
| L-R5 | `config.conf` with CRLF line endings, a BOM, tabs, trailing spaces, an unterminated quote, an empty array, a missing file: clear message or tolerate; never partial application |
| L-R6 | `bash -n` and `shellcheck -S warning` clean for every script; `/bin/sh` scripts on FreeBSD pass `sh -n`; no bashism in FreeBSD `sh` scripts |
| L-R7 | Run under `set -u` with unset optional config variables does not abort |
| L-R8 | Non-root invocation gives a clear message in apply mode and changes nothing |
| L-R9 | A hostile README-derived value (e.g. user named `$(touch /tmp/x)` or `; rm -rf`) is never executed |

### 2.4 Parsers (GEN, CP-R)

| ID | Requirement |
|---|---|
| L-P1 | `sshd_config` editing: set/replace is correct for `Match` blocks (edit above first `Match`), `Include` files, case-insensitive keywords, duplicate keys (first wins in sshd), commented-out examples, `key=value` and `key value` forms |
| L-P2 | `sysctl.conf` / `login.defs` / `login.conf` / `rc.conf` editors keep unrelated lines, comments and file mode; replace exactly one value; add when absent; never duplicate |
| L-P3 | PAM editing: faillock/pwquality/remember lines placed in the right stack (auth/account/password) and order; an already-correct file is a no-op; a valid stock Debian/Ubuntu/FreeBSD file is **accepted** by the structural check |
| L-P4 | Forensics files in the real CyberPatriot format (instructions block with example `ANSWER:` lines, a line of `=====`, then the questions): only the part below is read and filled; already-answered lines are left alone; CRLF/LF/trailing no newline; multiple answers; unicode |
| L-P5 | Forensics helper decodes (base64, hex, rot13, url) and hashes (md5, sha1, sha256) match known test vectors; never invents an answer |
| L-P6 | Credential lists in several formats parsed without crashing; never echoed in clear into the log |
| L-P7 | Config arrays: names with spaces and quotes survive; `GROUP_ADD=("user:group")` and `SET_PASSWORDS=('u:p:with:colons')` split on the first colon only |
| L-P8 | `master.passwd` / `passwd` / `shadow` / `group` parsers handle empty fields, `*` and `!` hashes, trailing colons, comment lines and very long lines |

### 2.5 Hardening content (CIS-D12, CIS-U22, FBSD, CP-R)

Oracle is the benchmark value. A container seeded with the weak value, run,
then checked with an independent command (not the script's own helper).

| ID | Setting | Benchmark |
|---|---|---|
| L-H1 | `PermitRootLogin no`, `PermitEmptyPasswords no`, `X11Forwarding no`, `MaxAuthTries <= 3`, `Protocol 2` implied | CIS 5.2.x |
| L-H2 | PAM: `pam_faillock` deny <= 5, unlock_time >= 900; `pam_pwquality` minlen >= 14; `remember` >= 5; no `nullok` | CIS 5.3.x |
| L-H3 | `login.defs`: `PASS_MAX_DAYS` <= 365 and > 0, `PASS_MIN_DAYS` >= 1, `PASS_WARN_AGE` >= 7 | CIS 5.4.x |
| L-H4 | `/etc/shadow` mode 640 root:shadow, `/etc/passwd` 644, `/etc/group` 644, `/etc/gshadow` 640, `sudoers` 440 | CIS 6.1.x |
| L-H5 | sysctl: `net.ipv4.tcp_syncookies=1`, `net.ipv4.ip_forward=0` (unless router), `kernel.randomize_va_space=2`, redirects/source-route off, rp_filter on | CIS 3.x |
| L-H6 | UFW enabled, default deny incoming, loopback allowed, ports of required services allowed | CIS 3.5 |
| L-H7 | No UID 0 account except root; no empty password hash; no duplicate UID/GID/name | CIS 6.2.x |
| L-H8 | World-writable files under `/etc`, `/usr`, `/boot` lose world-write; sticky bit on world-writable dirs not removed | CIS 6.1.x |
| L-H9 | Guest session off (LightDM `allow-guest=false`), no autologin | CIS 1.x / CP-R |
| L-H10 | Prohibited services (telnet, ftp not required, nfs, rpcbind, avahi, cups unless required) disabled; required ones untouched | CIS 2.x |
| L-H11 | Cron/at/rc.local/systemd/profile.d/authorized_keys backdoors removed, stock entries kept | CP-R |
| L-H12 | Prohibited packages (nmap, john, hydra, wireshark if not required, games) purged unless required; `apt autoremove` never run | CP-R |
| L-H13 | Unattended upgrades and daily update check on | CIS 1.9 |
| L-H14 | FreeBSD: `sshd`, `sysrc` hardening (`sendmail_enable=NONE`, `clear_tmp_enable`, `syslogd_flags=-ss`), `sysctl security.bsd.see_other_uids=0`, `kern.securelevel`, `pf` enabled with default block and the ports of required services open, doas/sudo wheel only, `login.conf` passwd quality, `periodic.conf` security checks | FBSD |

### 2.6 Penalty avoidance

| ID | Requirement |
|---|---|
| L-X1 | No action removes a required service/package/user or breaks the function the README requires (SSH reachable after firewall change; web server answers) |
| L-X2 | Anything deleted that is not clearly prohibited is reported, not removed; media deletion is per directory with a logged path/size/hash |
| L-X3 | After `--apply` the operator can still log in (PAM stack valid, sshd running, sudo works for CURRENT_USER) |

## 3. Layers

| Layer | Tool | Proves | Runs |
|---|---|---|---|
| Static | `bash -n`, `sh -n`, shellcheck | L-R6 | laptop and CI |
| Unit/property on helpers | bats-core, pure bash on sample files in `$BATS_TMPDIR` | L-P1..P8, L-R2, L-R4, L-R5, L-R7 | CI container (Debian 12, Ubuntu 22.04); never on a developer machine |
| Safety invariants in a container | bats + Docker: seed state, run `run-all.sh --apply`, assert with independent commands | L-S*, L-I*, L-H*, L-X* | GitHub Actions, `debian:12` and `ubuntu:22.04` |
| FreeBSD | `vmactions/freebsd-vm` in Actions, same bats tests plus FreeBSD specifics | FreeBSD rows of all of the above | GitHub Actions |
| Round harness | Proxmox rounds with blind Bluefire scenarios | end-to-end score, penalties | Proxmox |

**Safety:** nothing in this plan runs on the author's laptop. Tests refuse to
start unless `/.dockerenv` exists, `$CI=true`, or `/etc/cp-test-sandbox` exists
(the FreeBSD VM action creates it). Each bats file starts with this guard.

## 4. Mutation testing

`tests/mutation/mutate.py` applies one mutant at a time to the named script
(negate an `if`, `-eq`<->`-ne`, delete a removal command, empty a pattern list,
flip `&&`/`||`), runs the test command, and records killed/survived. Scores
before and after are in `tests/MUTATION.md`. Mutants in functions that no test
reaches count as survivors; that is the honest number.

## 5. Gap matrix

Existing: `freebsd/tests/*` (parsing helpers on sample text: `sh_get`,
`sysctl.conf`, `login.conf`, `pkg delete -n`, `sockstat`, `protected names`,
`master.passwd`, PAM passwdqc, pf, doas, backdoor regexes, INI editors, pkg
upgrade output). Nothing for Linux. No CI.

| Req | Existing | Risk | New test |
|---|---|---|---|
| L-S1..S3 | none | H | `safety.bats` |
| L-S4, L-S5 | `protected names` helper only | H | `safety.bats` |
| L-S6 | `protected names` helper only | H | `safety.bats` |
| L-S7, L-S8 | none | H | `safety.bats` |
| L-S9 | none | H | `safety.bats` |
| L-S10, L-S11 | doas editor and PAM passwdqc samples (FreeBSD) | H | `safety.bats`, `parsers.bats` |
| L-S12 | pf sample parse only | H | `safety.bats`, FreeBSD VM |
| L-I1..I2 | none | M/H | `idempotence.bats` |
| L-I3, L-I4 | none | M | `idempotence.bats` |
| L-R1..R3 | none | H | `adversarial.bats` |
| L-R4, L-R5 | none | H | `adversarial.bats` |
| L-R6 | none | M | `static.sh` in CI |
| L-R7..R9 | none | M | `adversarial.bats` |
| L-P1..P3 | partial (INI/flat-file editors, PAM passwdqc on FreeBSD) | H | `parsers.bats` |
| L-P4 | `test-forensics.py` (synthetic) | H | `forensics.bats` (real format) |
| L-P5..P8 | `master.passwd` only | M | `parsers.bats` |
| L-H1..L-H13 | none | M | `content.bats` (benchmark table) |
| L-H14 | partial (helpers) | M | `content.bats` on FreeBSD VM |
| L-X1..X3 | none | H | `safety.bats` |

## 6. Real bugs found

`tests/FINDINGS.md`: failing test, evidence and the reason it is skipped. Code
is not changed in this branch.

## 7. How to run this plan

`tests/README.md` has the commands: `bats tests/bats` and `python3 tests/py/test_forensics_answer.py` inside a Debian 12 / Ubuntu 22.04 container (the helpers refuse to run elsewhere), `tests/bats/editors.bats` also on FreeBSD; CI does all of it (`.github/workflows/tests.yml`). Requirement ids (L-S1, L-P2, ...) appear in test names. Known bugs are skipped as `KNOWN F-...` (see `FINDINGS.md`). Mutation: `tests/mutation/mutate.py`; scores and how to read them: `MUTATION.md`.
