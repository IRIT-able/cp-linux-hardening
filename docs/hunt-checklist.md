# The hand check, step by step

The twelve steps a person (or an agent) goes through on an image before and after the scripts run. Do them in order.
The deep audits follow the same steps: `recon.sh --deep` on Linux and `freebsd/full-audit.sh` on FreeBSD list every
finding under its step and end with one count line per step ("N looked at, M findings", or "NOT RUN" and why).

| Step | What you do |
|---|---|
| 1 | Read the README twice and write two lists |
| 2 | Answer the forensics questions before anything changes |
| 3 | Search the system for the organisation's name |
| 4 | Compare the machine with a clean install of the same system |
| 5 | List the files no package owns, or that differ from their package or have no valid signature |
| 6 | Find out which settings each required program really reads |
| 7 | Hold those settings against the README and the program's manual |
| 8 | Go through everything that starts by itself, and follow what it calls |
| 9 | Hold the open ports against the firewall's own files and the README |
| 10 | Check who may change what root (or SYSTEM) runs |
| 11 | Go through each account |
| 12 | Read the run's results again: findings nobody fixed, and penalties |

## 1. The README, twice
- List A, what must stay: services, ports, accounts, files, programs, scheduled jobs and any unusual setting the README
  asks to keep.
- List B, what is asked for: every number, name and rule. "At most 40 connections" is one line on list B.
- Put list A into the keep lists of the config before a run. Do not switch a whole step of the scripts off to protect
  one thing: that hides every other problem the step would have found.

## 2. Forensics questions first
- Cleaning up can remove the evidence. Answer each question first, and note the line that proves the answer.
- A question often points at something planted: a question about rights at sign-in can lead to a planted capability.

## 3. The organisation's name
- Search scheduled jobs, unit files, /etc, the program folders (and on Windows the registry) for the organisation's
  name and its short form, in file contents and in file names.
- Planted programs get business-like names in business-like folders. Real parts of the system never carry the
  organisation's name. A packaged file that still matches its package is stock text; one that differs from it was
  edited.

## 4. A clean install
- Do this early: it often finds what many other looks missed.
- Every difference must be explained by the README, by the scripts or by the story. What is left is a suspect.

## 5. No package, no signature
- Linux and FreeBSD: every file in /etc and the program folders that no package owns, and every packaged file that
  differs from its package.
- Windows: every service, driver, task and loaded DLL without a valid signature, and everything started from
  ProgramData, a user's folder or a temporary folder.

## 6. What each program really reads
- First find the file the program is started with. A unit drop-in, a start option or a file in an earlier folder can
  point it at another one.
- Then let the program print its effective settings, with every included file. Read all of it, not only the lines you
  expect.

## 7. Against the README and the manual
- Take list B and tick each line off against the effective setting.
- For every other line, look up in the manual what it does. Watch for lines that undo another one, for units, and for
  numbers read in another base.
- Look per site, per user, per zone and per folder: a weaker value in one place wins over a good one in the main file.

## 8. What starts by itself
- Go through every place a system starts programs from, not only cron and services: timers, start-up files of shells,
  login classes and PAM, network hooks, package hooks, mail and log helpers, and so on.
- Open every script you find and follow it: the program it calls, the file it includes, the encoded text it decodes.
  Stop only at a signed or packaged program.
- When you take out a first stage, take out what it calls as well.

## 9. Ports
- The README must explain each listening port. Then read the firewall's own files and what they include: the status
  command does not show every rule.

## 10. Who may change it
- The rights on every file and folder above a program root (or SYSTEM) starts, on shared script folders and on the
  service entries. A program root runs from /tmp, /var/tmp or /dev/shm is a way in whoever owns it, even when the file
  is not there yet.

## 11. Each account
- Groups, home folder, start-up files, browser and mail settings, keys and history, and settings that apply to one
  account only.

## 12. What is left after the run
- Findings the audit reported that nobody fixed, and changes that failed.
- Penalties: usually something from list A that a step switched off.

## Looks that cost much and find little
- Going through certificates, accessibility tools, print monitors and similar places one at a time. Let a script list
  them all in one go.
- Asking the package manager about files one by one. Load its file list once and compare.
