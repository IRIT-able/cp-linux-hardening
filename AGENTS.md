
# AGENTS.md

Instructions for any AI coding agent (Grok, Codex, Cursor, Gemini, Claude or another) and for human
contributors. This file is the single place for repo rules. Other files (`CLAUDE.md`, `.claude/`, editor rule
files) only point here.

## What this repo is

`cp-linux-hardening` is a set of hardening scripts for CyberPatriot-style practice and competition prep. `main` holds
all of them: **Ubuntu 22.04/24.04, Linux Mint 21/22, Debian 12 (bash, root folder), FreeBSD 15 (`freebsd/`) and
Windows 10/11 and Windows Server 2016+ (PowerShell, `windows/`)**. The old `windows` branch was merged into `main`
on 2026-12-16; new work of every kind goes to `main`.

The scripts read a per-image config (`config.conf` on Linux/FreeBSD, `windows/cp-config.psd1` on Windows, written from
the image's README), audit the machine without changing it, and fix it. The companion repo `bluefire` builds scored
practice images and a pipeline that plays rounds with these scripts; its scores are how the scripts are tested.

Both repos are PUBLIC. Remotes: `fork` = 8866CJ/cp-linux-hardening, `origin` = IRIT-able/cp-linux-hardening.

## Layout

| Path | What |
|---|---|
| `run-all.sh` | menu, or `--audit` / `--apply` for all or selected modules |
| `10-users.sh` ... `120-updates.sh` | one module per category (users, PAM and passwords, ssh, firewall, services, software, media, permissions, sysctl, persistence, apps and desktop, updates); each takes `--audit` (default) or `--apply` |
| `lib/common.sh` | shared code: logging, backups, config loading, protection rules |
| `lib/apps.sh`, `lib/apps/` | settings of server programs, one file each, for Linux and FreeBSD (`docs/apps-hardeners.md` says how to add one) |
| `forensics-helpers.sh`, `forensics-answer.py` | read-only forensics search and decode tools; the python script answers questions from evidence |
| `recon.sh` | read-only reconnaissance of what the image author changed |
| `collect.sh` | practice only: ships the run log to a receiver |
| `config.conf.example` | the config template (copy to `config.conf`, never commit that) |
| `configs/` | two finished example configs (no passwords) |
| `lib/required-last.sh`, `freebsd/required-last.sh` | run after all modules: required services once more |
| `freebsd/` | FreeBSD modules, `full-audit.sh`, `lib/`, `config.conf.example`, `tests/` |
| `catalog.md`, `coverage.md` | every scored item from the answer keys the scripts were built from; what each module fixes, reports or leaves manual |
| `docs/config-from-readme-linux.md` | the procedure for turning a README into `config.conf` (for a person or any AI agent) |
| `.claude/skills/cp-config/SKILL.md` | a short pointer for Claude Code users to that doc; not needed by other agents |
| `windows/CP-Run.ps1` | the automatic run driven by the config (`-Audit`, `-Verify`, `-ForensicsDone`, `-Config`) |
| `windows/CyberPatriot-Toolkit.ps1` | all functions, plus an interactive menu |
| `windows/CP-Extras.ps1` | extra findings (opt-in fixes named in the config's `Fix` list) |
| `windows/CP-Domain.ps1` | domain controller / Active Directory handling |
| `windows/Full-Audit.ps1` | read-only full audit with prioritised findings |
| `windows/Forensics-Report.ps1` | read-only report of evidence the Forensics Questions ask about |
| `windows/Hunt.ps1` | search helper |
| `windows/cp-config.example.psd1` | the config template (copy to `cp-config.psd1`; never commit that) |
| `windows/configs/` | three finished example configs: `server.psd1`, `server2022-cp19-r2.psd1`, `win11-cp19-r2.psd1` |
| `windows/CONFIG-FROM-README.md` | the procedure for turning a README plus forensics report into a config (person or any AI agent) |
| `windows/tests/Test-*.ps1` | offline tests of the Windows scripts (run them in Windows PowerShell 5.1; elsewhere they skip themselves); `windows/tests/lib/` holds helpers, not tests. `Test-AuditPreview.ps1` changes the machine: a test VM only |
| `tests/` | the tests by requirement: `tests/README.md`, `tests/README-windows.md` |
| `windows/README.md`, `windows/TODO.md` | usage and open work |
| `CHANGELOG.md` | dated change log; update with every change |

## Build, test, run

There is nothing to build. Every test with one table, in containers and without GitHub Actions: `bash tests/run-tests.sh`
(`tests/README.md`). Single tests:

```bash
for f in *.sh lib/*.sh freebsd/*.sh freebsd/lib/*.sh; do bash -n "$f" || echo "SYNTAX: $f"; done   # every script must parse
bash freebsd/tests/test-lib.sh
bash freebsd/tests/test-modules-a.sh
bash freebsd/tests/test-persist.sh
bash freebsd/tests/test-updates.sh
bash freebsd/tests/test-audit.sh
python3 freebsd/tests/test-forensics.py
python3 -I -B tests/test-forensics-show.py          # and tests/sh/test-forensics-answers.sh, in a container
```

The FreeBSD tests are offline: they feed sample text to the parsing helpers and run on Linux. They do not replace a
real round. Use `shellcheck` if you have it (not required).

Run on a practice VM (snapshot first):

```bash
cp config.conf.example config.conf && nano config.conf      # from docs/config-from-readme-linux.md
sudo ./run-all.sh --audit                                    # changes nothing
sudo ./run-all.sh --apply                                    # type APPLY; or CP_ASSUME_YES=1 for unattended runs
```

FreeBSD: the same from `freebsd/` (`sudo ./run-all.sh --audit`, `sudo ./full-audit.sh` for the prioritised read-only
audit). Logs go to `/root/cp-log-<timestamp>.txt`, backups to `/root/cp-backup/<timestamp>/`.

Windows:

```powershell
# Windows script test: run it in Windows PowerShell 5.1 (the scripts' target). Under PowerShell 7 it fails at the
# RIPEMD-160 check, which PowerShell 7's Get-FileHash lacks. On Linux under `pwsh` it stalls.
# Run it in Windows PowerShell 5.1 on Windows. Creates and removes C:\cp-preview-test; needs no admin.
powershell -NoProfile -ExecutionPolicy Bypass -File windows/tests/Test-AuditPreview.ps1     # expect: ALL CHECKS PASSED
# Every script must parse (prints nothing when clean)
Get-ChildItem windows -Filter *.ps1 -Recurse | ForEach-Object { $e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$e); if ($e) { "$($_.Name): $($e[0].Message)" } }
```

Run on a practice Windows VM (snapshot first), elevated, from `windows/`:

```powershell
powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Audit                    # changes nothing
powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone            # applies, using cp-config.psd1
powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Verify                   # points missing: re-check
```

The real test is a round on a Bluefire practice image (see the bluefire repo, `lab/proxmox/RUNBOOK.md`): score, then
fix what was missed. A change is proven by a replay on a fresh image.

## Rules

Code
- Audit is the default; audit takes no backups and edits nothing. Apply asks before anything destructive unless
  `CP_ASSUME_YES=1`.
- Forensics gate: until `FORENSICS_DONE="yes"` in the config, apply must not delete users, media or packages, kill
  listeners or edit cron.
- Never touch the scoring engine: anything whose path or name contains `CyberPatriot`, `CCS`, `scoring report` or
  `Bluefire`, and anything in `REQUIRED_SERVICES`, `REQUIRED_PACKAGES` or `INSTALL_PACKAGES`, `sudo`, and the
  `CURRENT_USER` account, is protected.
- Validate before replacing: `sshd -t` for sshd_config, a structural check for PAM files with restore from backup,
  `visudo -c` for every edited sudoers file.
- Every change is idempotent: check the current state first so a second run reports OK.
- A fix must work on a real competition image. Never match a practice scenario's names, seeds, file names or planted
  values; detect the class of problem. Every value in a config must come from the image's README.
- Keep each file's encoding and line endings. Scripts are LF.
- Never remove the `C:\CyberPatriot` Microsoft Defender exclusion on Windows (it protects the real scoring engine).

Windows (`windows/`):

- **Windows PowerShell 5.1 only.** The guest runs 5.1: no PowerShell 7 syntax (`??`, `?.`, ternary, `-Parallel`,
  `ForEach-Object -AsJob`, `&&`). Parse-check every changed script.
- Keep each file's encoding (BOM or not) and line endings; check with `file` or a hex view before editing.
- Audit is read-only. Apply honours the config's opt-outs and keep-lists (`KeepPaths`, `CriticalServices`, ...).
- A fix must work on a real competition image. Never match a practice scenario's names, seeds, file names or planted
  values; detect the class of problem (for example "a Run entry in the Default profile that starts a program outside
  Windows"). Every value in a config comes from the README or the forensics report.
- Forensics answers come only from evidence the report shows; a wrong guess on a question with a penalty costs points.

Safety
- Delete only VMs and volumes you created; the practice pipeline uses the Proxmox pools `colby-pool` (Windows) and
  `colby-linux` (Linux and FreeBSD) and nothing outside them.
- Hosts that run rounds have no GitHub credentials: they commit locally and send patch files (with sha256). The
  coordinator applies them with `git am --keep-cr`, tests, pushes to the fork and opens PRs; the merger merges.

Do not commit
- `config.conf` (may hold passwords), `freebsd/config.conf`, any per-image config for a real or practice image,
  forensics answers, answer-key PDFs (`*.pdf`), round folders (`rounds/`), `results.ndjson`, coach keys
  (`coach-keys/`), logs, `*.tar.gz`, `__pycache__/`, tokens, ISOs, installers.
- Windows: `windows/configs/bf-*` (practice round configs) and `windows/cp-config.psd1`; the three example configs
  already in `windows/configs/` are the only ones tracked. Also `practice-vms.json`, `pve.json`, `lab/rounds`.
- Passwords, IP addresses, host names, token ids or competition data in any file, doc, commit message or PR text.
- A co-author trailer, "Generated with" footer or any other AI-tool attribution.

## Commit and PR conventions

- One logical change per commit, message in plain words: what changed and what it fixes on a real image
  ("FreeBSD: a base package a vital set needs is reported, not deleted and counted as an error"). No trailers, no footer.
- Every change adds one line to `CHANGELOG.md` under today's date (see "How to add an entry" there). Update
  `catalog.md` / `coverage.md` / the README table when behaviour or config keys change, and `config.conf.example` when a
  key is added or removed.
- Branches `feat/...`, `fix/...`, `docs/...` off `origin/main`. Push to `fork` and open the PR into
  `IRIT-able/cp-linux-hardening` `main`. Do not force-push shared branches.
- Windows changes also update `windows/README.md` and `windows/cp-config.example.psd1` when behaviour or config keys
  change, and name the script touched in the CHANGELOG line (CP-Run, CP-Extras, CP-Domain, Full-Audit,
  Forensics-Report, Hunt).

## Where to look next

[README.md](README.md) (use, config table, module table) · [windows/README.md](windows/README.md) ·
[windows/CONFIG-FROM-README.md](windows/CONFIG-FROM-README.md) · [docs/config-from-readme-linux.md](docs/config-from-readme-linux.md) ·
[CHANGELOG.md](CHANGELOG.md) · `catalog.md` · `coverage.md`.
The practice pipeline, blind-test protocol and hand-off are in the bluefire repo:
`lab/proxmox/RUNBOOK.md` and `docs/HANDOFF-TO-NEW-AGENT.md`.
