# Real bugs found by the independent Linux/FreeBSD suite

Each has a test that reproduces it. Tests are skipped with `KNOWN <id>` and **the code was not changed**; `CP_STRICT=1` turns them into failures.

| Id | Severity | What goes wrong | Evidence |
|---|---|---|---|
| F-LIN-CFGSYNTAX | medium (Ubuntu 22.04 and Mint 21 are the target images) | On **bash 5.1** `bash -n` accepts a config with an unclosed `(` (an array opened and never closed). `load_config` then sources the file, the source fails, the failure is ignored, `CONFIG_LOADED=1`, and the run continues with **an empty config and exit status 0**. On bash 5.2 (Debian 12) the pre-check catches it and the run stops. | CI, `ubuntu:22.04` (bash 5.1.16): `config.bats` test 7 fails, output "line 2: unexpected EOF while looking for matching `)'", then "AUTHORIZED_ADMINS and AUTHORIZED_USERS are empty". `lib/common.sh` `load_config` (`bash -n` then `.`). |
| F-LIN-FQMULTI | medium | `forensics-answer.py` answers a two-answer question by replacing only the **last** `ANSWER:` line. A file with two blank lines ends with `ANSWER: <Type Answer Here>` / `ANSWER: a` / `ANSWER: b`: a blank answer is left in the scored section. | `forensics-answer.py` `main()` (`lines[:ai] + answers + lines[ai+1:]`). Test: `test_forensics_answer.py::test_two_blank_answer_lines_both_get_filled`. |
| F-LIN-FQSPACE | low | An unquoted path containing a space is cut at the space (`quoted_tokens` regex `[\w.@+\-/]+`), the file is not found, and the question is left blank (never answered wrongly). | `test_a_path_with_a_space_in_an_unquoted_question`. |
| F-BSD-LOGORDER (fixed) | medium | `log_family` lists rotated logs in the **wrong order on a real FreeBSD 14.2** (`auth.log.0.gz` before `auth.log.1.bz2`; oldest first is wanted). The older `freebsd/tests/test-audit.sh` only ever ran on Linux, where GNU `sort` gives the right order. Cause: it sorted by the third dot-separated field of the whole path (`sort -t. -k3,3nr`), which is the rotation number only when the folder has no dot and the log's name has exactly one; `messages.0.bz2` was wrong everywhere. Fixed: the number right after the log's name is the key. It decides which log is read first for "which IP failed to log in" style questions. | CI job `freebsd` (vmactions/freebsd-vm, FreeBSD 14.2): `FAIL log_family oldest first`. `freebsd/lib/audit.sh:18`. |
| F-BSD-TESTPAD | test bug | The older `test-audit.sh` compares raw `uniq -c` output, whose padding is 7 wide on GNU and 4 on BSD: `failed_login_ips` "fails" on FreeBSD although the IPs and counts are right. | Same CI job. |

## Not bugs

* The config loader refuses a foreign-owned `config.conf` and tightens your own when others can write it, each with a one-line message naming the file and its mode (`config.bats`, 4 tests): the requirement is "work or refuse clearly", and it does.
* Every module in `--audit` mode left files, accounts and packages exactly as they were, on Debian 12 and Ubuntu 22.04 (`audit.bats`).
* The user module kept every listed account, administrator and the current user, refused to act on empty lists, a missing current user or a config that would delete as many accounts as it keeps, did nothing before `FORENSICS_DONE`, and changed nothing on a second run (`users.bats`, 12 tests).
* The text editors (`sh_set_stream`, `kv_eq_set_stream`, `flat_set_stream`, `passwdqc_stream`, `ssh_set_in`, `kv_space_set`, `kv_eq_set`) were correct and idempotent on 200, 200 and 150 random files (rc.conf, sysctl.conf, vsftpd-style), on Linux and on a real FreeBSD.
