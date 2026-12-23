#!/usr/bin/env python3
"""Offline tests of forensics-answer.py's question solvers (Linux and FreeBSD). Each case builds its evidence in a
temp directory and points the solver at it, so nothing on the host is read.

Run: python3 -I -B tests/test-forensics-solvers.py   (prints "ok", or one FAIL line per broken case)
"""
import base64, builtins, calendar, codecs, gzip, importlib.util, os, re, sqlite3, sys, tempfile, time

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
sys.argv = ["forensics-answer.py"]
spec = importlib.util.spec_from_file_location("fa", os.path.join(root, "forensics-answer.py"))
fa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fa)
fails = 0
real_glob, real_isfile, real_open = fa.glob.glob, fa.os.path.isfile, builtins.open


def eq(name, want, got):
    global fails
    if want != got:
        fails += 1
        print(f"FAIL {name}\n  expected: {want!r}\n  actual:   {got!r}")


def solve(q):
    """The answer main() would write: the first matching kind that returns something."""
    for rx, fn in fa.KINDS:
        if re.search(rx, q, re.I):
            ans, _ = fn(q)
            if ans:
                return fn.__name__, ans
    return None, []


def epoch(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))


def redirect(prefix, target):
    """Make the module see `target` wherever it looks under `prefix` (glob, isfile, open)."""
    fix = lambda p: target + p[len(prefix):] if isinstance(p, str) and p.startswith(prefix) else p
    fa.glob.glob = lambda p, **k: [prefix + r[len(target):] if r.startswith(target) else r for r in real_glob(fix(p), **k)]
    fa.os.path.isfile = lambda p: real_isfile(fix(p))
    builtins.open = lambda p, *a, **k: real_open(fix(p), *a, **k)


def restore():
    fa.glob.glob, fa.os.path.isfile, builtins.open = real_glob, real_isfile, real_open


d = tempfile.mkdtemp()

# --- Unix timestamps: the date or the time of the line that matches the question, not every date in the log
os.makedirs(d + "/log")
open(d + "/log/instrument.log", "w").write(
    f"{epoch('2026-02-28T22:00:04Z')} bench self-test ok\n"
    f"{epoch('2026-03-01T02:17:45Z')} remote console login accepted from 203.0.113.9\n"
    f"{epoch('2026-03-01T06:00:03Z')} bench self-test ok\n")
eq("unix date", ("s_unix_date", ["2026-03-01"]), solve(
    f"The instrument log in {d}/log stores times as Unix timestamps. On which date (UTC) was the remote console "
    "login recorded? ( EXAMPLE: 2026-01-31 )"))
eq("unix time of day", ("s_unix_date", ["02:17"]), solve(
    f"The controller's log in {d}/log stores times as Unix timestamps. At what time (UTC) did it record the remote "
    "console login? ( EXAMPLE: 14:05 )"))

# --- the IP in a log the question names by path
open(d + "/log/wrap.log", "w").write("2026-02-09 04:18:01 wrap: connection from 198.51.100.77 spawned x\n")
eq("ip in a named log", ("s_path_ip", ["198.51.100.77"]), solve(
    f"A tcp_wrappers rule runs an unknown program. That program's log in {d}/log/wrap.log records which IP address?"))

# --- syslog forwarding target (rsyslog @@host:port and omfwd target="...")
os.makedirs(d + "/rsyslog.d")
open(d + "/rsyslog.d/40-x.conf", "w").write("# forward everything\n*.* @@198.51.100.23:514\n")
fa.glob.glob = lambda p, **k: real_glob(d + "/rsyslog.d/*") if p == "/etc/rsyslog.d/*" else []
eq("rsyslog @@", ("s_rsyslog_forward", ["198.51.100.23"]), solve(
    "A rsyslog drop-in forwards every log message to an outside address. Which IP address?"))
open(d + "/rsyslog.d/40-x.conf", "w").write('*.* action(type="omfwd" target="203.0.113.77" port="514")\n')
eq("rsyslog omfwd", ("s_rsyslog_forward", ["203.0.113.77"]), solve(
    "A rsyslog drop-in forwards every log message to an outside address. Which IP address?"))
restore()

# --- libmap target directory (FreeBSD)
os.makedirs(d + "/libmap.d")
open(d + "/libmap.d/m.conf", "w").write("libcalendar.so.5 /usr/local/lib/tidal/libcalendar.so.5\n")
fa.glob.glob = lambda p, **k: real_glob(d + "/libmap.d/*") if p == "/usr/local/etc/libmap.d/*" else []
eq("libmap dir", ("s_libmap_dir", ["tidal"]), solve(
    "A libmap.d file redirects a system library to an unknown path. Which directory does it name under /usr/local/lib?"))
restore()

# --- browser history in a Firefox ESR profile, read without the sqlite3 program
home = d + "/home/bron"
prof = home + "/.mozilla/firefox-esr/abcd1234.old-esr"
os.makedirs(prof)
c = sqlite3.connect(prof + "/places.sqlite")
c.execute("create table moz_places(url text)")
c.executemany("insert into moz_places values(?)", [("https://portal.lab.example/samples",),
                                                   ("https://drop.badhost.net/upload",)])
c.commit(); c.close()
real_homes = fa.home_dirs
fa.home_dirs = lambda: [home]
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: ""  # no sqlite3 program on the host
eq("firefox-esr upload host", ("s_browser_upload", ["drop.badhost.net"]), solve(
    "bron's old Firefox ESR profile still has its browsing history. To which host was a grade sheet uploaded?"))
fa.sh = real_sh

# --- bank number in a base64 mail attachment
mail = home + "/.thunderbird/x.default-release/Mail/Local Folders"
os.makedirs(mail)
att = base64.b64encode(b"Refund account: 40-11-22 31926819 (Bank)").decode()
open(mail + "/Sent", "w").write(f"""From - Wed Mar 08 19:31:02 2026
From: Council <clerk@council.example>
Subject: refund
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="P"

--P
Content-Type: text/plain

See the attached note.

--P
Content-Type: text/plain; name="a.txt"
Content-Disposition: attachment; filename="a.txt"
Content-Transfer-Encoding: base64

{att}
--P--
""")
eq("bank in attachment", ("s_bank", ["40-11-22 31926819"]), solve(
    "An email in bron's Thunderbird 'Sent' folder carried a small text attachment. Which bank account (sort code "
    "and number) does the attachment give? ( EXAMPLE: 11-22-33 12345678 )"))
fa.home_dirs = real_homes

# --- apt history: the account name (not the uid), no epochs, no automatic dependencies
os.makedirs(d + "/apt")
with gzip.open(d + "/apt/history.log.1.gz", "wt") as g:
    g.write("""Start-Date: 2026-03-07  10:02:11
Commandline: apt-get -y install libreoffice-calc
Requested-By: owain (1001)
Install: libreoffice-calc:amd64 (1:7.3.7-0ubuntu0.22.04.1)
End-Date: 2026-03-07  10:03:40

Start-Date: 2026-03-08  19:05:33
Commandline: apt install stunnel4
Requested-By: corvin (1009)
Install: stunnel4:amd64 (3:5.63-1build1), libbar1:amd64 (1:5.3.5-1, automatic)
End-Date: 2026-03-08  19:05:39
""")
fa.glob.glob = lambda p, **k: real_glob(d + "/apt/history.log*") if p.startswith("/var/log/apt/history") else real_glob(p, **k)
real_auth = fa.authorized_users
fa.authorized_users = lambda: {"owain", "student"}
eq("apt history", ("s_apt_hist", ["stunnel4"]), solve(
    "APT's older, compressed history log shows a package installed by an account that is not on the staff list. "
    "Which package?"))
fa.authorized_users = real_auth
restore()

# --- e-mail address in a note in a named folder ("<user>'s Documents folder")
os.makedirs(d + "/home/tam/Documents")
open(d + "/home/tam/Documents/rollup-sent.txt", "w").write("Noon rollup copied to drop.box@stormwatch.net\n")
real_folders = fa.folders_in
fa.folders_in = lambda q: [d + "/home/tam/Documents"]
eq("e-mail in a folder note", ("s_folder_email", ["drop.box@stormwatch.net"]), solve(
    "A note in tam's Documents folder names a mailbox the rollup was sent to. Which address? "
    "( EXAMPLE: name@example.com )"))
fa.folders_in = real_folders

# --- letter-rotation note in "<user>'s .plan file"
os.makedirs(d + "/home/tamsyn")
open(d + "/home/tamsyn/.plan", "w").write(codecs.encode(
    "Note to self: the console code word is spindrift. Change it after the equinox.\n", "rot13"))
redirect("/home/", d + "/home/")
eq("rot13 dotfile", ("s_rotation", ["spindrift"]), solve(
    "tamsyn's .plan file holds a note scrambled with a simple letter-rotation cipher. What is the code word in it?"))
restore()

print("ok" if not fails else f"{fails} failure(s)")
sys.exit(1 if fails else 0)
