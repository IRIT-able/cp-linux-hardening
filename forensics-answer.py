#!/bin/sh
''''export PATH="$PATH:/usr/local/bin:/usr/bin:/bin"; exec python3 -I "$0" "$@" # '''
# The line above is sh for "./forensics-answer.py" and a plain string for Python: it starts python3 even with a
# short PATH that lacks /usr/local/bin (FreeBSD). "python3 -I forensics-answer.py" skips it.
"""forensics-answer.py - answer Forensics Questions from evidence on this machine.

Reads every "Forensics Question*.txt" on every Desktop, works out what kind of question it is (a binary's Build ID,
the port of a backdoor listener, a file hash, a decoded string, a file's owner or location, a UID, group members,
the IP in failed logins, the package that owns a program, ...), gathers the evidence read-only, and:
  default      prints each question with the answer it would write, its tries, and under "evidence:" what a player
               would open: the files, folders, accounts (histories, mail, crontab, git, browser) and programs
               (configuration, units, rc.conf, logs) the question names; each item cut at 60 lines or 4 KB
  --show       prints only that evidence, no tries, nothing written
  --apply      writes the answer into the file (only when exactly one answer was found; the example block above the
               ruler is never touched; a backup copy goes to /root/cp-state/forensics-backup)
Nothing else on the system is changed. Run as root:  sudo python3 -I forensics-answer.py [--apply | --show] [FILE...]
A question it cannot classify, or with no single answer, is left blank and listed for a human.
Works on Linux (ss, dpkg, journalctl) and FreeBSD (sockstat, pkg which, /var/cron/tabs, bzip2/xz/zstd-rotated logs).
"""
import ipaddress
import socket
import base64, binascii, bz2, codecs, glob, grp, gzip, hashlib, os, pwd, re, shutil, struct, subprocess, sys, time
from urllib.parse import unquote
import collections, html, json, shlex, urllib.parse

APPLY = "--apply" in sys.argv
SHOW = "--show" in sys.argv  # only the evidence a player would open, no answer tries
FILES = [a for a in sys.argv[1:] if not a.startswith("--")]
BLANK_RE = re.compile(r"^\s*ANSWER:\s*(<.*>)?\s*$", re.I)
PROTECT = re.compile(r"ccs|cyberpatriot|bluefire|scoring", re.I)
FREEBSD = sys.platform.startswith("freebsd")


def sh(cmd, timeout=60):
    try:
        # errors="replace": one odd byte (a name typed at a login prompt) must not throw away a whole log
        return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, errors="replace", timeout=timeout).stdout
    except Exception:
        return ""


def question_files():
    if FILES:
        return FILES
    out = []
    for d in glob.glob("/home/*/Desktop") + ["/root/Desktop"]:
        out += sorted(glob.glob(os.path.join(d, "Forensics Question*.txt")))
    return out


def split(text):
    """-> (lines, question text, indexes of the ANSWER lines below the ruler)"""
    lines = text.splitlines()
    ruler = max((i for i, l in enumerate(lines) if re.fullmatch(r"\s*={20,}\s*", l)), default=-1)
    ans = [i for i, l in enumerate(lines) if i > ruler and l.strip().upper().startswith("ANSWER:")]
    q = "\n".join(l for i, l in enumerate(lines) if i > ruler and i not in ans).strip()
    return lines, q, ans


# ---------------------------------------------------------------- evidence helpers
PROGRAM_DIRS = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games"


def which(name):
    p = shutil.which(name, path=PROGRAM_DIRS)
    return os.path.realpath(p) if p else None


def find_files(name, roots=("/home", "/root", "/srv", "/opt", "/var", "/etc", "/usr/local", "/tmp", "/usr/share")):
    hits = []
    for r in roots:
        for dp, dns, fns in os.walk(r):
            dns[:] = [d for d in dns if not d.startswith("proc") and d not in (".cache",)]
            for f in fns:
                if f == name or f.lower() == name.lower():
                    hits.append(os.path.join(dp, f))
            if len(hits) > 20:
                return hits
    return hits


def quoted_tokens(q):
    # an apostrophe between two letters ("bob's") opens and closes nothing
    toks = re.findall(r"(?<!\w)[\"'`“”‘’]((?:[^\"'`“”‘’]|(?<=\w)['’](?=\w)){1,300})[\"'`“”‘’](?!\w)", q)
    toks += re.findall(r"(/[\w.@+\-/]+)", q)
    return [t.strip() for t in toks if t.strip()]


def spaced_paths(q, words=6):
    """Absolute paths that may run on through spaces, longest first: from each "/" that starts a path, the text up to
    1..words further words, trailing punctuation cut. Only names that exist are worth anything to the caller."""
    out = []
    for m in re.finditer(r"(?<![\w/])/[^\s\"'`]", q):
        parts = q[m.start():].split("\n")[0].split(" ")
        for n in range(min(len(parts), words + 1), 1, -1):
            t = " ".join(parts[:n]).rstrip("?.,;:)!")
            if t not in out:
                out.append(t)
    return out


def no_example(q):
    """The question without its "( EXAMPLE: ... )", whose words are not evidence."""
    return re.sub(r"\(\s*EXAMPLE:[^)]*\)?|EXAMPLE:[^\n]*", "", q)


# Accounts and groups most systems have whose names are also ordinary words ("list" and "mail" are both).
WORD_NAMES = set("list mail backup man news games sys bin proxy user users staff operator sync daemon guest admin test shadow input "
                 "disk video audio render voice fax tape network print group ssh sshd ftp web server system login support info "
                 "service nobody bind cups irc tor redis mysql postgres avahi".split())


def asks_address(q):
    """The question wants an IP address; one that only tells of "an outside address" does not. The EXAMPLE decides first."""
    ex = re.search(r"EXAMPLE:\s*[\"']?([^\s)\"']+)", q, re.I)
    if ex:
        return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:]+", ex.group(1).rstrip(".,;"), re.I))
    return bool(re.search(r"\b(?:which|what|whose|give|report|state|enter|name|find)\s+(?:(?:is|was)\s+)?(?:the\s+|its\s+|that\s+)?"
                          r"(?:(?!(?:file|document|name|machine|module|share|user|account|do|does|did|was|is|has|in|at|of|by|to|from|for)\b)[\w'-]+\s+){0,3}(?:IP|address)\b", q, re.I))


def names_in(q, known):
    """The account or group names a question uses, `known` giving a name's id or None. Only the surest sort is returned:
    quoted names, else those next to "group", "user", "account" or after "UID of", else ordinary accounts, else the rest.
    A word like "list" counts only in the first two."""
    t = no_example(q)
    name = r"([A-Za-z_][\w.-]*\w)"
    ranks = [[x for x in quoted_tokens(t) if re.fullmatch(name, x)], [], [], []]
    for m in re.finditer(r"\b(?:group|user|account)\s+(named\s+|called\s+)?" + name, t, re.I):
        sure = m.group(1) or (m.group(2).lower() != "list" and re.search(r"\b(of|in|for|by|to)\s+(the\s+)?$", t[:m.start()], re.I))
        if sure or m.group(2).lower() not in WORD_NAMES:
            ranks[1].append(m.group(2))
    for m in re.finditer(r"(\bthe\s+)?\b" + name + r"\s+(?:group|user|account)\b", t, re.I):
        if m.group(2).lower() not in ("user", "group") and (m.group(1) or m.group(2).lower() not in WORD_NAMES):
            ranks[1].append(m.group(2))
    ranks[1] += [m.group(1) for m in re.finditer(r"\b(?:UID|GID|ID|members?|owner|shell|password)\s+of\s+(?:the\s+)?(?:(?:user|group|account)\s+)?" + name, t, re.I)]
    ranks[1] += [n for n, what in re.findall(r"\b([A-Za-z_][\w-]*)'s\b(\s+(?:UID|GID|(?:user |group )?ID|(?:login )?shell|account|password)\b)?", t, re.I)
                 if what or n.lower() not in WORD_NAMES]
    for n in re.findall(r"(?<![\w./-])" + name, t):
        if n.lower() not in WORD_NAMES:
            i = known(n)
            ranks[2 if i is not None and (i >= 1000 or n == "root") else 3].append(n)
    for r in ranks:
        found = [x for n in r for x in [n if known(n) is not None else n.lower() if known(n.lower()) is not None else None] if x]
        if found:
            return list(dict.fromkeys(found))
    return []


def uid_of(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def gid_of(name):
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def named_inside(q, folder):
    """The file or folder a question names beside a folder ("the file a.txt in /srv/share"), None when that folder has none or several."""
    t = no_example(q)
    names = {x.lower() for x in quoted_tokens(t) + re.findall(r"(?<![\w./-])([\w.\-]+\.[A-Za-z0-9]{1,5})\b", t) if "/" not in x}
    if not names or folder in ("/", "/proc", "/sys", "/dev"):
        return None
    hits = [os.path.join(dp, f) for dp, dns, fns in os.walk(folder) for f in dns + fns if f.lower() in names]
    return hits[0] if len(hits) == 1 else None


def path_in(q):
    for t in quoted_tokens(q):
        if t.startswith("/") and os.path.exists(t):
            return named_inside(q, t) or t if os.path.isdir(t) else t
    for t in re.findall(r"(/[\w.\-/]+[\w])", q):  # an absolute path written in the sentence, not quoted
        if os.path.isfile(t):
            return t
    for t in spaced_paths(q):  # an unquoted path with spaces in it ("/srv/x/My Report.dat")
        if os.path.isfile(t):
            return t
    for user, name in re.findall(r"\b([a-z_][a-z0-9_-]*)'s\s+(\.?[\w.-]+)\s+file\b", q, re.I):  # "tamsyn's .plan file"
        for h in ("/home/" + user, "/usr/home/" + user):
            if os.path.isfile(os.path.join(h, name)):
                return os.path.join(h, name)
    for t in re.findall(r"\b([\w.\-]+\.[A-Za-z0-9]{1,5})\b", q):
        hits = [h for h in find_files(t) if not PROTECT.search(h)]
        if len(hits) == 1:
            return hits[0]
    return None


def proc_cmdline(pid):
    if FREEBSD:  # no /proc by default
        return sh(["ps", "-ww", "-o", "args=", "-p", pid]).strip()
    try:
        return open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def parse_sockstat(text):
    """sockstat -46l output -> [(port, program, pid)]. Columns: USER COMMAND PID FD PROTO LOCAL FOREIGN."""
    out = []
    for l in text.splitlines():
        f = l.split()
        if len(f) < 6 or f[0] == "USER":
            continue
        port = re.split(r"[:.]", f[5])[-1]
        out.append((port, f[1] if f[1] != "?" else "", f[2] if f[2].isdigit() else ""))
    return out


def listeners():
    """[(port, program, cmdline, pid)] for every listening socket."""
    out = []
    if FREEBSD:
        for port, prog, pid in parse_sockstat(sh(["sockstat", "-46l"])):
            out.append((port, prog, proc_cmdline(pid) if pid else "", pid))
        return out
    for l in sh(["ss", "-H", "-tulnp"]).splitlines():
        f = l.split()
        if len(f) < 5:
            continue
        port = f[4].rsplit(":", 1)[-1]
        # every process that holds the socket: a web server's workers run as another account than its first process
        for prog, pid in re.findall(r'\("([^"]+)",pid=(\d+)', l) or [("", "")]:
            out.append((port, prog, proc_cmdline(pid) if pid else "", pid))
    return out


def proc_facts(pid):
    """(path of the program a process runs, account it runs as); "" for what cannot be read."""
    if FREEBSD:
        row = sh(["procstat", "-b", pid]).strip().splitlines()[-1:]
        exe = row[0].split()[-1] if row and row[0].split()[-1].startswith("/") else ""
        return exe, sh(["ps", "-o", "user=", "-p", pid]).strip()
    try:
        exe = re.sub(r" \(deleted\)$", "", os.readlink(f"/proc/{pid}/exe"))
    except OSError:
        exe = ""
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        return exe, pwd.getpwuid(uid).pw_name
    except KeyError:
        return exe, str(uid)
    except OSError:
        return exe, ""


def proc_script(pid):
    """The script an interpreter runs ("python3 /opt/x.py" -> /opt/x.py), "" when there is none."""
    args = proc_cmdline(pid).split()
    if len(args) < 2 or not re.match(r"^(python|perl|ruby|php|node|bash|dash|sh|zsh)[\d.]*$", os.path.basename(args[0])):
        return ""
    return next((a for a in args[1:] if a.startswith("/") and os.path.isfile(a)), "")


SHELLY = re.compile(r"^(nc|ncat|netcat|nc\.\w+|socat|bash|sh|dash|python[\d.]*|perl|ruby|php[\d.]*|node)$")
PORT_IN_CMD = re.compile(r"(?:-l\w*\s+(?:-\w+\s+)*-?p?\s*|-p\s+|\bport[= :]+|LISTEN[:=]|TCP-LISTEN:|:)(\d{2,5})\b", re.I)


def backdoor_ports():
    ports = {p for p, prog, cmd, pid in listeners() if SHELLY.match(prog) and not PROTECT.search(cmd)}
    if ports:
        return ports, "live listeners: " + ", ".join(sorted(ports))
    # Not running now: read what would start it.
    texts = []
    for f in glob.glob("/etc/cron*/*") + ["/etc/crontab", "/etc/rc.local"] + glob.glob("/var/spool/cron/crontabs/*") + \
            glob.glob("/etc/systemd/system/*.service") + glob.glob("/home/*/.config/autostart/*") + glob.glob("/etc/profile.d/*") + \
            ["/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zprofile", "/etc/zsh/zshrc", "/etc/csh.cshrc", "/etc/csh.login"] + \
            (BSD_STARTUP() if FREEBSD else []):
        try:
            texts += [(f, l) for l in open(f, errors="replace") if not l.lstrip().startswith("#")]
        except OSError:
            pass
    found = set()
    for f, l in texts:
        if re.search(r"\b(nc|ncat|netcat|socat)\b|socket|bind\(|/dev/tcp", l) and not PROTECT.search(l):
            # "nc -lk 127.0.0.1 7215": the address first goes, or its first octet would be read as the port
            for m in PORT_IN_CMD.finditer(re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", " ", l)):
                if 1 <= int(m.group(1)) <= 65535:
                    found.add(m.group(1))
    return found, "from start-up files: " + ", ".join(sorted(found))


def BSD_STARTUP():
    """FreeBSD places a backdoor can start from: cron tabs, rc scripts and rc.conf, shell start-up files."""
    fs = glob.glob("/var/cron/tabs/*") + glob.glob("/usr/local/etc/cron.d/*") + glob.glob("/usr/local/etc/rc.d/*") + \
        ["/etc/rc.conf", "/etc/rc.conf.local", "/etc/rc.shutdown.local", "/etc/profile", "/etc/csh.cshrc", "/etc/csh.login",
         "/root/.profile", "/root/.shrc", "/root/.cshrc", "/root/.login"] + \
        glob.glob("/usr/local/etc/periodic/*/*") + glob.glob("/usr/local/etc/xdg/autostart/*")
    for n in (".profile", ".shrc", ".cshrc", ".login", ".bashrc", ".bash_profile", ".xinitrc", ".xsession"):
        fs += glob.glob(f"/home/*/{n}") + glob.glob(f"/usr/home/*/{n}")
    return fs


def readable(s):
    return bool(s) and all(c.isprintable() or c in "\n\r\t" for c in s)


def decode_candidates(s):
    """[(encoding, text)] of every encoding that gives readable text; the newline "echo text | base64" adds is cut."""
    out = []
    s2 = s.strip()
    try:
        if re.fullmatch(r"[A-Za-z0-9+/=\s]{8,}", s2):
            d = base64.b64decode(s2 + "=" * (-len(s2) % 4), validate=False).decode().strip()
            if readable(d):
                out.append(("base64", d))
    except Exception:
        pass
    try:
        if re.fullmatch(r"(?:[0-9a-fA-F]{2}\s?){4,}", s2):
            d = binascii.unhexlify(re.sub(r"\s", "", s2)).decode().strip()
            if readable(d):
                out.append(("hex", d))
    except Exception:
        pass
    try:
        if re.fullmatch(r"[A-Z2-7=]{8,}", s2):
            d = base64.b32decode(s2 + "=" * (-len(s2) % 8)).decode().strip()
            if readable(d):
                out.append(("base32", d))
    except Exception:
        pass
    if re.fullmatch(r"[01\s]{16,}", s2):
        bits = re.sub(r"\s", "", s2)
        try:
            out.append(("binary", "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8))))
        except ValueError:
            pass
    return out


BSD_DECOMP = {".gz": "zcat", ".bz2": "bzcat", ".xz": "xzcat", ".zst": "zstdcat"}


def wants_rotated(q):
    """The question means an older copy of a log, not the live one. Whole words: "folder" is not "older"."""
    return bool(re.search(r"\b(older|compressed|rotated|archived)\b|\bprevious[\s,]+(\w+[\s,]+){0,2}(logs?|cop(y|ies)|files?)\b", q, re.I))


ROTATED_NAME = re.compile(r"\.(\d+|old|gz|bz2|xz|zst)$|-\d{8}$")


def logs(globs):
    text, seen = "", set()
    for g in globs:
        for f in sorted(glob.glob(g)):
            if os.path.realpath(f) in seen:  # patterns overlap: a file read twice doubles every count
                continue
            seen.add(os.path.realpath(f))
            ext = os.path.splitext(f)[1]
            if FREEBSD and ext in BSD_DECOMP:  # newsyslog compresses with bzip2, xz or zstd as well as gzip
                text += sh([BSD_DECOMP[ext], f])
                continue
            text += sh(["zcat", "-f", f]) if f.endswith(".gz") else open(f, errors="replace").read() if os.path.isfile(f) else ""
    return text




# ---------------------------------------------------------------- blind-round solvers (xattrs, logs, history, certs)
HERE = os.path.dirname(os.path.realpath(__file__))  # the real folder, also when started through a link
PRIVATE = re.compile(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)")
IGNORE_HOSTS = re.compile(r"(^|\.)(local|localdomain|localhost|lan|home|internal|arpa|debian\.org|ubuntu\.com|linuxmint\.com|"
                          r"freebsd\.org|mozilla\.(org|com|net)|google\.com|gnome\.org|canonical\.com|example\.(com|org|net))$", re.I)


def readme_admins():
    """Administrators: AUTHORIZED_ADMINS of the toolkit config, and members of the sudo, wheel and admin groups."""
    names = set(authorized_users(("AUTHORIZED_ADMINS",)))
    for g in ("sudo", "wheel", "admin"):
        try:
            names |= set(grp.getgrnam(g).gr_mem)
        except KeyError:
            pass
    return names


class NameSet(set):
    """Account names, compared without regard to capitals (a README writes JSmith for jsmith)."""
    def __contains__(self, n):
        return n is not None and str(n).lower() in {x.lower() for x in self}


def authorized_users(keys=("AUTHORIZED_ADMINS", "AUTHORIZED_USERS", "NEW_USERS")):
    """Users listed in the toolkit config next to this script (README lists), empty when there is none."""
    names = NameSet()
    for c in (os.path.join(HERE, "config.conf"), os.path.join(HERE, "freebsd", "config.conf")):
        try:
            t = open(c, errors="replace").read()
        except OSError:
            continue
        for k in keys:
            m = re.search(k + r"=\(([^)]*)\)", t, re.S)
            if m:
                words = re.sub(r"#[^\n]*|[\"',]", " ", m.group(1)).split()   # a NEW_USERS entry is NAME:ROLE
                names |= {w.split(":")[0] for w in words if re.match(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(:|$)", w)}
    return names


def all_logs(names, rotated_only=False):
    """Text of /var/log/<name>* (rotated and compressed ones included; rotated_only skips the live file)."""
    globs = []
    for n in names:
        if rotated_only and "*" in n:  # "*access*.*" matches the live access.log too
            globs += [f for f in sorted(glob.glob(f"/var/log/{n}.*")) if ROTATED_NAME.search(f)]
        else:
            globs += [f"/var/log/{n}.*"] if rotated_only else [f"/var/log/{n}", f"/var/log/{n}.*"]
    return logs(globs)


def journal(args=""):
    return "" if FREEBSD else sh("journalctl -q --no-pager -o short-iso " + args + " 2>/dev/null", 120)


def ssh_log(rotated=False):
    """The SSH server's log lines from one source only (rsyslog's files, or the journal where no file has any): with
    both, every login would count twice."""
    for names in (["auth.log", "secure"], ["messages"]):
        text = all_logs(names, rotated_only=rotated)
        if re.search(r"\bsshd(-session)?\[|(Failed|Accepted) \S+ for ", text):
            return text
    return "" if rotated else journal("_COMM=sshd _COMM=sshd-session")


REPEAT_RE = re.compile(r"message repeated (\d+) times: \[\s*(.*?)\]?\s*$")


def log_events(text):
    """(line, how often) of a log: rsyslog on Ubuntu and Mint writes "message repeated 5 times: [ ... ]" for equal lines."""
    for l in text.splitlines():
        m = REPEAT_RE.search(l)
        yield (m.group(2), int(m.group(1))) if m else (l, 1)


def home_dirs():
    out = ["/root"]
    for pw in pwd.getpwall():
        if pw.pw_dir.startswith(("/home/", "/usr/home/")) and os.path.isdir(pw.pw_dir):
            out.append(pw.pw_dir)
    return sorted(set(out))


def named_homes(q):
    """Homes of the accounts a question names ("isolde's", "the postgres account"), system accounts included, whose
    homes are not under /home (postgres: /var/lib/postgresql)."""
    names = re.findall(r"\b([a-z_][a-z0-9_-]*)(?:'s\b|\s+account\b|\s+user\b)", q)
    names += re.findall(r"\b(?:account|user)\s+([a-z_][a-z0-9_-]*)\b", q)
    out = []
    for n in names:
        try:
            h = pwd.getpwnam(n).pw_dir
        except KeyError:
            continue
        if os.path.isdir(h) and h not in out:
            out.append(h)
    return out


def folders_in(q):
    """Folders the question points at: absolute paths, ~user/..., and "<user>'s <word> folder/share"."""
    out = []
    for m in re.finditer(r"(/[\w.\-/]+)", q):
        for cand in (m.group(1), m.group(1).rstrip(".,;:")):  # "left in /var/tmp/.x." - the full stop is the sentence's
            if os.path.isdir(cand):
                out.append(cand)
                break
    for user, word in re.findall(r"\b([a-z_][a-z0-9_-]*)'s\s+([\w-]+)\s+(?:folder|directory|share|dir)", q, re.I):
        for h in ("/home/" + user, "/usr/home/" + user):
            for d in glob.glob(os.path.join(h, "*")):
                if os.path.isdir(d) and word.lower() in os.path.basename(d).lower():
                    out.append(d)
    for word in re.findall(r"\b([\w-]+)\s+share\b", q, re.I):  # "the staff photo share" -> /srv/samba/*photo*
        for d in glob.glob("/srv/*/*") + glob.glob("/srv/*"):
            if os.path.isdir(d) and word.lower() in os.path.basename(d).lower():
                out.append(d)
    return sorted(set(out))


def xattr_values(path):
    """{name: value} of the user-namespace extended attributes of one file."""
    vals = {}
    if FREEBSD:
        names = sh(["lsextattr", "-q", "user", path]).split()
        for n in names:
            v = sh(["getextattr", "-q", "user", n, path]).strip()
            if v:
                vals[n] = v
        return vals
    try:
        for n in os.listxattr(path):
            if n.startswith("user."):
                v = os.getxattr(path, n).decode(errors="replace").strip("\x00").strip()
                if v:
                    vals[n] = v
    except OSError:
        pass
    return vals


STOP_SENT = set("a an the of to for on in at by with from as is was were be been it its this that and or but not "
                "has have had into onto over under via per after before then than".split())


def example_shape(q):
    """A regex for answers shaped like the question's EXAMPLE when the example is distinctive: letters and digits
    mixed ("HM0000000GB" -> [A-Z]{2}[0-9]{7}[A-Z]{2}), or a long run of digits. None for plain words or short numbers."""
    full = re.search(r"EXAMPLE:\s*([^)]+?)\s*\)?\s*$", q, re.I)
    if full and " " in full.group(1) and re.fullmatch(r"[\d][\d\-./: ]*\d", full.group(1)) and len(re.findall(r"\d+", full.group(1))) >= 2:
        # digit groups with separators, spaces included ("00-00-00 00000000"): the whole example is the shape
        rx = "".join(r"\d{%d}" % len(run) if run.isdigit() else (r"\s+" if run.isspace() else re.escape(run))
                     for run in re.findall(r"\d+|\s+|.", full.group(1)))
        return re.compile(r"(?<![\d])" + rx + r"(?![\d])")
    m = re.search(r"EXAMPLE:\s*([^\s)]+)\s*\)?", q, re.I)
    if not m:
        return None
    ex = m.group(1).rstrip(".,;")
    if not (re.search(r"[A-Za-z]", ex) and re.search(r"\d", ex)) and not re.fullmatch(r"\d{6,}|0\d{2,}", ex):
        return None   # a zero-padded number ("0000") is a fixed-width code, so its width is the shape
    rx = ""
    for run in re.findall(r"[A-Z]+|[a-z]+|\d+|.", ex):
        if run.isdigit():
            rx += r"\d{%d}" % len(run)
        elif run.isalpha():
            rx += ("[A-Z]{%d}" if run.isupper() else "[a-z]{%d}") % len(run)
        else:
            rx += re.escape(run)
    return re.compile(r"(?<![A-Za-z0-9])" + rx + r"(?![A-Za-z0-9])")


def example_shape_spaced(q):
    """For an EXAMPLE of letter-and-digit groups split by spaces ("AB12 CDE", "20 kg", "21 May"): what a value of that
    kind can look like, each group with the same kinds of characters in any number and order ("B7 XYZ" fits "AB12 CDE",
    "9 June" fits "21 May"). Every candidate is found this way, so that a second one is never overlooked. None otherwise."""
    m = re.search(r"EXAMPLE:\s*([^)]+?)\s*\)?\s*$", q, re.I)
    if not m:
        return None
    ex = m.group(1).strip().rstrip(".,;")
    parts = ex.split()
    if len(parts) < 2 or len(parts) > 4 or not all(re.fullmatch(r"[A-Za-z0-9]{1,8}", w) for w in parts) \
            or not re.search(r"[A-Za-z]", ex) or not re.search(r"\d", ex):
        return None
    rx = []
    for w in parts:
        kinds = [k for k in ("A-Z", "a-z", "0-9") if re.search("[" + k + "]", w)]
        if len(kinds) == 1:
            rx.append("[" + kinds[0] + "]+")
        elif kinds == ["A-Z", "a-z"]:
            rx.append("[A-Z][a-z]+" if w[0].isupper() and w[1:].islower() else "[A-Za-z]+")
        else:
            rx.append(r"(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[" + "".join(kinds) + "]+")
    return re.compile(r"(?<![A-Za-z0-9.:,])" + r"\s+".join(rx) + r"(?![A-Za-z0-9])")


# ---- what a question asks for
ASK_SKIP = {"a", "an", "the", "that", "this", "these", "those", "its", "their", "his", "her", "is", "was", "are", "were", "me", "us", "just", "only", "exact", "full", "single"}
ASK_STOP = {"is", "was", "are", "were", "does", "did", "do", "has", "had", "have", "of", "in", "on", "at", "for", "that", "from", "with", "by", "to", "it",
            "she", "he", "they", "and", "or", "as", "can", "could", "would", "will", "may", "used", "using", "stored", "kept", "whose", "which", "who", "where", "when", "under",
            "runs", "gets", "holds", "shows", "sits", "exactly", "before", "after", "belongs", "goes", "written", "into"}


def asked_for(q):
    """What the question's own sentence asks for: {"clause", "before" (the text ahead of it), "head" (the noun, "" for
    "What is it?"), "mods" (the words in front of it), "of" (the words after "of"), "prep" (a leading "from", "to" ...)}.
    None when that cannot be told; a solver then answers nothing."""
    t = re.sub(r"\(\s*EXAMPLE.*$", "", q, flags=re.I | re.S)
    t = re.sub(r"\([^)]*\)", " ", t)
    parts = [x.strip() for x in re.split(r"(?<=[?!])\s+|(?<=[.:])\s+(?=[A-Z])", t) if x.strip()]
    askw = re.compile(r"\b(which|what|whose|who|where|when|how|name|give|state|find|tell|decode)\b", re.I)
    idx = [i for i, x in enumerate(parts) if re.search(r"\?\s*$", x) and askw.search(x)] or \
          [i for i, x in enumerate(parts) if re.match(r"(please\s+)?(name|give|state|find|tell|decode)\b", x, re.I)] or \
          [i for i, x in enumerate(parts) if askw.search(x)]
    if not idx:
        return None
    # "What program is run? Give its full path.": the order that comes last says what form the answer has
    i = idx[-1]
    if i + 1 < len(parts) and re.match(r"(name|give|state)\b", parts[i + 1], re.I):
        i += 1
    clause = parts[i]
    m = askw.search(clause) if not re.match(r"(please\s+)?(name|give|state|find|tell|decode)\b", clause, re.I) else re.match(r"(?:please\s+)?(\w+)", clause)
    word = m.group(1).lower()
    out = {"clause": clause, "before": " ".join(parts[:i]), "word": word, "head": "", "mods": [], "of": [], "prep": ""}
    pm = re.search(r"\b(from|to|with|by|under|on|in|at|for)\s*$", clause[:m.start()], re.I)
    out["prep"] = pm.group(1).lower() if pm else ""
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9][\w'+-]*|[,;]", clause[m.end():])]
    while words and words[0] in ASK_SKIP:
        words.pop(0)
    np = []
    while words and words[0] not in ASK_STOP and words[0] not in ",;":
        np.append(words.pop(0))
    if np and np[0] not in ("one",):
        out["head"], out["mods"] = np[-1], np[:-1]
    if words and words[0] == "of":
        of = []
        for w in words[1:]:
            if w in ",;" or (w in ASK_STOP and w not in ASK_SKIP) or (of and w in ("is", "was", "are", "were")):
                break
            if w not in ASK_SKIP:
                of.append(w)
        out["of"] = of
        if out["head"] == "name" and of:   # "the name of the host" asks for the host
            out["head"], out["mods"], out["of"] = of[-1], out["mods"] + of[:-1], []
    return out


def asks(a, heads, mods=(), of=(), back=""):
    """True when asked_for()'s noun is one of heads, with no word before it or after its "of" other than those allowed
    (neutral words always are). back: a regex for the text ahead that "What is it?" or "Which one?" may point at."""
    if not a:
        return False
    if not a["head"]:
        return bool(back) and a["word"] in ("which", "what", "name", "give", "state") and not a["of"] and \
            bool(re.search(back, a["before"], re.I)) and bool(re.search(r"\b(it|one)\b", a["clause"], re.I))
    return a["head"] in heads and all(w in mods for w in a["mods"]) and all(w in of for w in a["of"])


# words that change nothing in what is asked for
ASK_PLAIN = ASK_SKIP | {"which", "what", "whose", "who", "name", "give", "state", "find", "tell", "please", "it", "one", "of", "in", "be", "been", "being",
                        "did", "does", "do", "she", "he", "they", "and", "exactly"}


def only_words(a, allowed):
    """Every word of the question's own sentence is a neutral one or in allowed. A solver that knows one value may only
    answer then: "for the console line", "sent to", "before March" or "at our site" ask for another one."""
    ws = re.findall(r"[a-z0-9][\w.@+-]*", re.sub(r"'s\b", "", a["clause"].lower()))
    return all(w.rstrip(".") in ASK_PLAIN or w.rstrip(".") in allowed for w in ws)


def spaced_value(q, msg, rx):
    """The one value like the EXAMPLE ("AB12 CDE", "20 kg", "21 May") in msg, when nothing else in it can be meant: no
    other digits ("1,200 kg", "9th June"), the EXAMPLE's own unit or a month name behind a number, a plate right behind
    the word asked for unless it is built exactly like the EXAMPLE, and "to" in front of it when the question asks "to
    which". None otherwise."""
    a = asked_for(q)
    ms = list(rx.finditer(msg))
    if not a or not ms or len({re.sub(r"\s+", " ", m.group(0)) for m in ms}) != 1 or re.search(r"\d", rx.sub(" ", msg)):
        return None
    val, front = re.sub(r"\s+", " ", ms[0].group(0)), msg[:ms[0].start()]
    if val in q:
        return None
    ex = re.search(r"EXAMPLE:\s*([^)]+?)\s*\)?\s*$", q, re.I).group(1).split()
    months = r"(?i)(jan|feb|mar|apr|may|june?|july?|aug|sept?|oct|nov|dec)(uary|ruary|ch|il|ust|ember|ober)?"
    # "Which van left at night?": any word of the noun asked for
    head = any(re.search(r"\b" + re.escape(w) + r"\s+$", front, re.I) for w in [*a["mods"], a["head"]] if w)
    end = re.search(r"\b(to|from)\W*$", a["clause"], re.I)
    way = a["prep"] if a["prep"] in ("to", "from") else end.group(1).lower() if end else ""
    if way and not re.search(r"\b" + ("(to|until|till)" if way == "to" else "from") + r"\s+$", front, re.I):
        return None
    if not way and re.search(r"\b(from|not|than|before)\s+$", front, re.I):
        return None
    if any(w.isdigit() for w in ex) and any(w.isalpha() for w in ex):
        for e, v in zip(ex, val.split()):
            if e.isalpha() and not (e.lower().rstrip("s") == v.lower().rstrip("s") or (re.fullmatch(months, e) and re.fullmatch(months, v))):
                return None
    else:
        built = lambda s: re.sub(r"\d", "9", re.sub(r"[a-z]", "a", re.sub(r"[A-Z]", "A", s)))
        if not (head or way or built(val) == built(" ".join(ex))):
            return None
    return val


def example_shape_loose(q):
    """For an EXAMPLE whose letter and digit runs are joined by separators ("M-SCRATCH-F1", "LANE_3/B"): the same
    pattern with any run lengths ("W-ELIM-H1" fits). None for an example with no separator or no letters."""
    m = re.search(r"EXAMPLE:\s*([^\s)]+)\s*\)?", q, re.I)
    if not m:
        return None
    ex = m.group(1).rstrip(".,;")
    if not re.search(r"[A-Za-z]", ex) or not re.search(r"[A-Za-z0-9][-_/][A-Za-z0-9]", ex) or "." in ex:
        return None
    rx = ""
    for run in re.findall(r"[A-Z]+|[a-z]+|\d+|.", ex):
        rx += r"\d+" if run.isdigit() else ("[A-Z]+" if run.isupper() else "[a-z]+") if run.isalpha() else re.escape(run)
    return re.compile(r"(?<![A-Za-z0-9])" + rx + r"(?![A-Za-z0-9])")


# Between a noun and its value: "code changed to 4471", "password was reset to: X", "number dialled was 7741".
VALUE_LINK = r"(?:[\s:=]+(?:(?:is|was|has|had|been|be|now|to|as|changed|set|reset|used|dialled|dialed|updated|given|entered|issued|recorded|sent)\b)?)+[\"']?"


def value_after(noun, text, digits):
    """The first word after a noun that can be a value: not a verb, preposition or article, all digits when digits."""
    for m in re.finditer(r"\b" + noun + r"s?" + VALUE_LINK + r"([A-Za-z0-9][\w.-]*)", text, re.I):
        v = m.group(1).rstrip(".-_")
        if v.lower() not in STOP_SENT and (v.isdigit() or not digits):
            return v
    return None


def pick_from_sentence(q, text):
    """The word or number a question asks for, from one sentence of evidence ("set to 71 percent" -> 71).
    The preposition the question starts with ("To what", "With what", "From which") is tried first, then "to".
    An all-digit EXAMPLE in the question asks for a number. None when nothing fits."""
    for shape in (example_shape(q), example_shape_loose(q)):
        if shape:
            hits = [h for h in shape.findall(text) if h not in q]
            if hits:
                return hits[0]
    # An EXAMPLE that is a file name ("pattern.jc"): a file name with that extension in the evidence, without its folder.
    fx = re.search(r"EXAMPLE:\s*[\w-]+\.([A-Za-z0-9]{1,5})\s*\)", q)
    if fx and fx.group(1).lower() in ("com", "org", "net", "edu", "gov", "io", "uk", "de", "info", "biz", "local", "lan", "example"):
        fx = None  # a domain, not a file name
    if fx and re.search(r"\bfile\b|\bfile name\b|\bspreadsheet\b|\bdocument\b", q, re.I) and not re.search(r"\bfull path\b", q, re.I):
        hits = [os.path.basename(h) for h in re.findall(r"[\w./-]+\.%s\b" % re.escape(fx.group(1)), text) if h not in q]
        if hits:
            return hits[0]
    # "To which buyer / customer / company": the whole capitalised name after the preposition ("sold to Hart & Co, ...").
    if re.search(r"\b(which|what)\s+(buyer|customer|client|company|firm|organi[sz]ation|business|shop|dealer|person)\b|\bto whom\b", q, re.I):
        m = re.search(r"\b(?:to|by|for)\s+([A-Z][\w'&.-]*(?:\s+(?:&\s+)?[A-Z][\w'&.-]*){0,4})", text)
        if m and m.group(1).split()[0].lower() not in STOP_SENT:
            return m.group(1).rstrip(".")
    # "Which code?" (the noun alone): the value that follows that noun in the evidence ("voucher code TIDE-25").
    digits = bool(re.search(r"EXAMPLE:\s*\d+\s*\)", q))
    m = re.search(r"\b(?:which|what)\s+(number|name|code|id|word|label|key|password|tag)\b", q, re.I)
    if m:
        hit = value_after(m.group(1), text, digits)
        if hit:
            return hit
    m = re.search(r"\b(?:which|what)\s+(\w+)\s+(number|name|code|id|word|label)\b", q, re.I)
    if m:
        hit = value_after(re.escape(m.group(1)) + r"s?(?:\s+(?:no\b\.?|number\b|#|" + m.group(2) + r"\b))?", text, digits)
        if hit:
            return hit
    # "Which fault ... ( EXAMPLE: two words )": the phrase after that noun and a colon ("fault found: winch seized,"),
    # up to the next comma or full stop (at most six words: the example's length is only a hint).
    m = re.search(r"\b(?:which|what)\s+([a-z]{3,})\b", q, re.I)
    ex = re.search(r"EXAMPLE:\s*([A-Za-z][A-Za-z'-]*(?:\s+[A-Za-z][A-Za-z'-]*)+)\s*\)", q)
    if m and ex and m.group(1).lower() not in STOP_SENT:
        hit = re.search(r"\b" + re.escape(m.group(1)) + r"\w*\b[^:\n]{0,24}:\s*([^,.;:\n]+)", text, re.I)
        if hit:
            words = hit.group(1).split()[:6]
            if words:
                return " ".join(words)
    qw = set(w.lower() for w in re.findall(r"[A-Za-z0-9.-]+", q))
    numeric = bool(re.search(r"EXAMPLE:\s*\d+\s*\)?\s*$|\(\s*EXAMPLE:\s*\d+", q, re.I)) or re.search(r"\b(how many|percent|number)\b", q, re.I)
    m = re.match(r"\W*(to|with|from|by|into|as)\s+(what|which|whom)\b", q, re.I)
    order = ([m.group(1).lower()] if m else []) + ["to", "with", "into", "as", "by", "from"]
    seen = set()
    for prep in order:
        if prep in seen:
            continue
        seen.add(prep)
        for c in re.findall(r"\b" + prep + r"\s+([A-Za-z0-9][A-Za-z0-9._:/@-]*)", text, re.I):
            c = c.rstrip(".,;:")
            if c.lower() in STOP_SENT or c.lower() in qw:
                continue
            if numeric and not re.fullmatch(r"-?\d+(\.\d+)?%?", c):
                continue
            return c.rstrip("%") if numeric else c
    return None


def wants_full_text(q):
    return bool(re.search(r"what (does|did) .{0,120}\b(say|read)\?|what (does|did) .{0,40}(say|read)|full (text|note|message)|exact (text|words)|what is the (\w+ ){0,2}(note|message|text|sentence)\b", q, re.I))


def s_xattr(q):
    roots = folders_in(q)
    for user, word in re.findall(r"\b([a-z_][a-z0-9_-]*)'s\s+(Downloads|Documents|Desktop|Pictures|Music|Videos)\b", q):
        roots += [os.path.join(h, word) for h in home_dirs() if os.path.basename(h) == user and os.path.isdir(os.path.join(h, word))]
    roots = roots or ["/srv", "/var/www", "/usr/local/www"] + home_dirs()
    # An attribute the question names ("named origin", "user.xdg.origin.url") is the only one read, whatever its name.
    nm = re.search(r"\b(?:named|called)\s+[\"']?((?:user\.)?[\w.-]*\w)|\b(user\.[\w.-]*\w)", q)
    want = (nm.group(1) or nm.group(2)).lower().removeprefix("user.") if nm else ""
    found = []
    for r in roots:
        for dp, dns, fns in os.walk(r):
            dns[:] = [d for d in dns if d not in (".cache", ".mozilla", ".thunderbird", ".local", ".git")]
            for f in fns:
                p = os.path.join(dp, f)
                if os.path.islink(p):
                    continue
                for n, v in xattr_values(p).items():
                    if want:
                        if n.lower().removeprefix("user.") == want:
                            found.append((p, n, v))
                    elif not re.search(r"mime_type|charset|xdg\.origin|quarantine|com\.apple|checksum", n, re.I):
                        found.append((p, n, v))
    vals = sorted({v for _, _, v in found})
    # "Which host does it name? ( EXAMPLE: files.example.org )": the host of the address in the value.
    if re.search(r"\bhost\b", q, re.I) and re.search(r"EXAMPLE:\s*[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\s*\)", q):
        from urllib.parse import urlparse
        hosts = sorted({urlparse(u).hostname for v in vals for u in re.findall(r"[a-z][a-z0-9+.-]*://[^\s\"'<>]+", v) if urlparse(u).hostname})
        if hosts:
            vals = hosts
    # A note that is a sentence, and a question that asks for one thing in it: answer that thing, not the sentence.
    if not wants_full_text(q):
        picked = sorted({x for x in (pick_from_sentence(q, v) for v in vals if len(v.split()) >= 4 or example_shape(q)) if x})
        if picked:
            vals = picked
    return vals, "; ".join(f"{p} {n}={v[:60]}" for p, n, v in found[:6]) or f"no user extended attributes under {roots[:4]}"


HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)


def s_log_host(q):
    """A host name a system-log message records (mail copied to, images sent to ...)."""
    text = all_logs(["messages", "syslog", "maillog", "mail.log", "daemon.log", "user.log"]) + journal()
    me = {os.uname().nodename.lower(), os.uname().nodename.split(".")[0].lower()}
    words = [w for w in re.findall(r"[a-z]{4,}", q.lower()) if w not in
             ("what", "that", "this", "which", "were", "with", "from", "host", "name", "system", "message", "records",
              "someone", "change", "logged", "where", "they", "sent", "server", "machine", "configured")]
    verbs = r"copy|copied|cc|bcc|relay|smarthost|forward|sync|upload|rsync|scp|sftp|transfer|sent|send|push|mirror|always_bcc|recipient_bcc"
    cands = {}
    for line in text.splitlines():
        if not re.search(verbs, line, re.I):
            continue
        for h in HOST_RE.findall(line):
            hl = h.lower()
            if re.match(r"(org|com|net|io|de|uk|edu|gov)\.[a-z0-9-]+(\.|$)", hl) or "freedesktop" in hl:  # reverse-DNS D-Bus/app names
                continue
            if hl in me or IGNORE_HOSTS.search(hl) or re.fullmatch(r"[\d.]+", hl) or re.search(r"\.(service|socket|timer|conf|txt|log|sh|py|so|gz|d|jpg|png|fits|tif|pem|crt)$", hl):
                continue
            score = 1 + sum(1 for w in words if w in line.lower()) \
                + (2 if re.search(r"(\b(to|via|through|thru|into|host[=:]?|dest(ination)?[=:]?|server[=:]?|relayhost[= ]*)|@)\s*\[?" + re.escape(h), line, re.I) else 0) \
                + (2 if re.search(re.escape(h) + r"\]?:\d{2,5}\b", line) else 0)
            cands[hl] = max(cands.get(hl, 0), score)
    if not cands:
        return [], "no host name next to a copy/relay/send verb in the system logs"
    best = max(cands.values())
    top = sorted(h for h, v in cands.items() if v == best)
    return top, f"log lines with a copy/relay verb; candidates {sorted(cands.items(), key=lambda x: -x[1])[:5]}"


def asks_failed(q):
    """The question is about sign-ins that failed, not about one that worked ("the attacker logged in", "did bob log in")."""
    done = r"(accepted|g[eo]ts? in|succe\w+|(sign(ed)?|log(ged)?|let|broken?|break) in|gain(ed)?|accessed)\b"
    t = re.sub(r"(\b(never|not|without|neither|nor)|n't)\s+(\w+\s+){0,2}?" + done, " ", q, flags=re.I)  # "but never got in" is a failure
    return bool(re.search(r"\b(fail\w*|brute|guess\w*|attack(s|ed|ing)?|attempt\w*|tr(y|ied|ying) to|unsuccessful\w*|denied|rejected|wrong password)\b", q, re.I)) and \
        not re.search(r"\b(accepted|got in|gets in|succe\w+|(signed|logged|let|broke) in|gained|accessed|finally|eventually)\b", t, re.I)


def s_login_ip(q):
    """IP an account signed in from, in the (compressed/rotated) auth log; prefers accounts not in the README lists."""
    if asks_failed(q):
        return [], "the question asks who failed to log in"
    rotated = wants_rotated(q)
    text = ssh_log(rotated)
    hits = re.findall(r"Accepted \S+ for (\S+) from (\d+\.\d+\.\d+\.\d+)", text)
    if not hits:
        return [], "no 'Accepted ... for USER from IP' lines in the " + ("rotated " if rotated else "") + "auth logs"
    named = names_in(q, lambda n: 1000 if any(n == h[0] for h in hits) else uid_of(n))
    auth = authorized_users()
    if named:  # an account that never signed in is not answered with somebody else's address
        hits = [h for h in hits if h[0] in named]
    else:
        if re.search(r"\b(fail\w*|brute|guess\w*|attempts?|tried)\b", q, re.I):  # "failed many times and finally got in"
            bad = set(re.findall(r"Failed \S+ for .*?from (\d+\.\d+\.\d+\.\d+)", text))
            hits = [h for h in hits if h[1] in bad] or hits
        if auth:
            hits = [h for h in hits if h[0] not in auth] or hits
    if re.search(r"outside|external|remote|internet", q, re.I):
        hits = [h for h in hits if not PRIVATE.match(h[1])] or hits
    ips = sorted({ip for _, ip in hits})
    return ips, f"Accepted logins: {sorted(set(hits))[:6]}"


def s_web_ip(q):
    """Client of the requests a question describes in a (compressed) web server access log: those for the path or with
    the status it names, those of a backup or dump, or the one with the most."""
    t = no_example(q)
    hits = re.findall(r'^(\d+\.\d+\.\d+\.\d+) .*?"(?:[A-Z]+) (\S+)[^"]*" (\d{3})', web_logs(wants_rotated(q)), re.M)
    path = next((p for p in re.findall(r"(?<![\w/])(/[\w.%~+\-/]*\w/?)", t) if not p.startswith("/var/log")), None)
    status = re.search(r"\bstatus\s+(?:code\s+)?(\d{3})\b|\b([45]\d\d)\s+(?:errors?|responses?|status)", t, re.I)
    if re.search(r"\bmost\s+(recent\w*|likely|data|bytes|traffic|bandwidth)\b", t, re.I):
        return [], "the question asks for the latest request or the amount of data, not for a number of requests"
    backup = not path and re.search(r"\b(back-?ups?|dump\w*|databases?|archive|download\w*)\b", t, re.I)
    most = re.search(r"\b(most|busiest|repeatedly|over and over|again and again)\b", t, re.I)
    what = []
    if path:
        hits = [h for h in hits if h[1].split("?")[0].rstrip("/") == path.rstrip("/")]
        what.append("requests for " + path)
    if status:
        code = status.group(1) or status.group(2)
        hits = [h for h in hits if h[2] == code]
        what.append("status " + code)
    elif re.search(r"\b(fail\w*|brute|guess\w*|denied|refused|unauthori[sz]ed|forbidden)\b", t, re.I) and any(h[2] in ("401", "403") for h in hits):
        hits = [h for h in hits if h[2] in ("401", "403")]
        what.append("refused requests")
    elif not backup and re.search(r"\b(not found|missing|non-?existent|(not|n't) (really )?(exist|there))\b", t, re.I):
        hits = [h for h in hits if h[2] == "404"]
        what.append("pages that are not there")
    elif not path and not backup and re.search(r"\b(fail\w*|brute|guess\w*|denied|refused|unauthori[sz]ed|forbidden|errors?|scan\w*|attack\w*|upload\w*)\b", t, re.I):
        return [], "the busiest client is not the one the question describes"
    if backup:
        want = r"\.(sql|dump|bak|backup|tar|tgz|gz|zip|7z|db|sqlite)(\b|$)|backup|dump"
        hits = [h for h in hits if re.search(want, h[1], re.I) and h[2].startswith("2")]
        what.append("downloads of backups")
    if not what and not most:
        return [], "the question names no path, status or download to look for in the access logs"
    n = collections.Counter(h[0] for h in hits)
    ips = sorted(ip for ip in n if not most or n[ip] == max(n.values()))
    return ips, f"{', '.join(what) or 'requests'}: {n.most_common(5)}"


def web_logs(rotated):
    return all_logs([f"{d}/{n}" for d in ("apache2", "httpd", "nginx", "apache24") for n in ("access.log", "access_log", "*access*")] +
                    ["httpd-access.log"], rotated_only=rotated)


def history_lines():
    out = []
    for h in home_dirs():
        for n in (".bash_history", ".sh_history", ".history", ".zsh_history", ".ash_history", ".local/share/fish/fish_history"):
            p = os.path.join(h, n)
            if os.path.isfile(p):
                try:
                    out += [(p, l) for l in open(p, errors="replace").read().splitlines()]
                except OSError:
                    pass
    return out


def s_history_port(q):
    ports = set()
    ev = []
    for p, l in history_lines():
        m = (re.search(r"\b(?:nc|ncat|netcat|nc\.traditional|nc\.openbsd)\b[^|;&]*?-[a-z]*l[a-z]*(?:[^|;&]*?-p)?\s+(\d{2,5})\b", l)
             or re.search(r"\b(?:nc|ncat|netcat)\b[^|;&]*?-[a-z]*l[a-z]*\b[^|;&]*?\s(\d{2,5})\b", l)
             or re.search(r"(?:TCP4?|tcp)-LISTEN:(\d{2,5})", l, re.I)
             or re.search(r"http\.server\s+(\d{2,5})|SimpleHTTPServer\s+(\d{2,5})", l))
        if m:
            port = next(g for g in m.groups() if g)
            ports.add(port)
            ev.append(f"{p}: {l.strip()[:80]}")
    return sorted(ports), "; ".join(ev[:4]) or "no listener started in any shell history"


def s_history_printer_host(q):
    """The host a printer queue made from a shell history sends its jobs to (lpadmin -v URI, lpoptions/lp -h)."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q) + re.findall(r"^([a-z_][a-z0-9_-]*)\s+(?:tried|used|ran|typed)\b", q)
    hosts, ev = [], []
    for p, l in history_lines():
        if users and not any(f"/{u}/" in p for u in users):
            continue
        hs = []
        if re.search(r"\blpadmin\b", l):
            hs = re.findall(r"-v\s*[\"']?[a-z][a-z0-9+.-]*://(?:[^@/\s\"']+@)?([^/\s:\"']+)", l, re.I)
        elif re.search(r"\b(lp|lpr|lpoptions)\b", l):
            hs = re.findall(r"\s-[hH]\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d+(?:\.\d+){3})", l)
        for h in hs:
            if h.lower() not in hosts:
                hosts.append(h.lower()); ev.append(f"{p}: {l.strip()[:80]}")
    return hosts, "; ".join(ev[:4]) or "no printer queue made in any shell history"


def s_history_host(q):
    hosts = set()
    ev = []
    for p, l in history_lines():
        if not re.search(r"\b(curl|wget|fetch|ftp)\b", l):
            continue
        if not re.search(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b|&&\s*(sudo\s+)?(ba|z)?sh\b|&&\s*(sudo\s+)?\./|chmod\s+\+x|;\s*(sudo\s+)?(ba)?sh\b", l) \
                and "run" in q.lower():
            continue
        for u in re.findall(r"(?:https?|ftp)://([^/\s:'\"]+)", l):
            hosts.add(u.lower())
            ev.append(f"{p}: {l.strip()[:80]}")
    return sorted(hosts), "; ".join(ev[:4]) or "no download-and-run line in any shell history"


def s_cert(q):
    # A field named outright ("common name", "O=") goes before the bare word: "the CN of the organization's certificate"
    named = re.search(r"\b(?P<OU>OU\b|organi[sz]ational unit)|\b(?P<CN>CN\b|common name)|\b(?P<O>O=|O value|O field)|\((?P<O2>O)\)", no_example(q), re.I)
    field = named.lastgroup[:1] if named and named.lastgroup in ("O", "O2") else named.lastgroup if named else \
        "O" if re.search(r"organi[sz]ation|\bcompany\b", q, re.I) else "CN"
    issuer = re.search(r"\bissuer\b|\bwho (issued|signed)\b|\b(which|what) (?!is\b|are\b)[^?]{0,60}\b(issued|signed)\b(?!\s+(by|to|for|on|in)\b)|"
                       r"\b(issued|signed) by (which|what|whom)\b|\bby (which|what|whom)\b[^?]{0,80}\b(issued|signed)\b", q, re.I)
    ask, prefix = ("-issuer", "issuer=") if issuer else ("-subject", "subject=")
    # "ambrose downloaded a certificate..." - that user's own folders come first; the stock CA bundle never answers.
    users = set(re.findall(r"\b([a-z_][a-z0-9_-]*)(?:'s\b|\s+(?:downloaded|saved|received|was sent|installed))", q))
    homes = [h for h in home_dirs() if os.path.basename(h) in users and h != "/root"]
    app = [d for w in sorted({w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9-]{2,}", q)})
           for d in (f"/etc/{w}/ssl", f"/etc/{w}/certs", f"/usr/local/etc/{w}/ssl", f"/usr/local/etc/{w}/certs") if os.path.isdir(d)]
    dirs = [d for d in folders_in(q)] or homes or app or ["/usr/local/share/ca-certificates", "/usr/local/share/certs",
                                                    "/usr/local/etc/ssl/certs", "/etc/ssl/certs", "/usr/share/ca-certificates"]
    one = path_in(q)
    one = one if one and os.path.isfile(one) and re.search(r"\.(crt|pem|cer|der)$", one, re.I) else None
    if one:  # the certificate the question names: no other one answers
        dirs = [one]
    vals = {}
    for d in dirs:
        for dp, dns, fns in ([(os.path.dirname(one), [], [os.path.basename(one)])] if one else os.walk(d)):
            dns[:] = [x for x in dns if x not in (".cache", ".mozilla", ".thunderbird", ".local", ".git", "mozilla")]
            for f in fns:
                p = os.path.join(dp, f)
                if (os.path.islink(p) and not one) or not re.search(r"\.(crt|pem|cer|der)$", f, re.I):
                    continue
                if d == "/etc/ssl/certs" or "/usr/share/ca-certificates/mozilla/" in p:
                    continue
                subj = sh(["openssl", "x509", "-noout", ask, "-nameopt", "RFC2253", "-in", p]).strip() \
                    or sh(["openssl", "x509", "-inform", "DER", "-noout", ask, "-nameopt", "RFC2253", "-in", p]).strip()
                m = re.search(r"(?:^|[,/=\s])" + field + r"=((?:\\,|[^,/])+)", subj.replace(prefix, ","))
                if m:
                    vals[p] = m.group(1).replace("\\,", ",").strip()
    if len(set(vals.values())) > 1 and re.search(r"one of them|belongs to no|does not belong|not (one )?of (ours|the)", q, re.I):
        # The odd one out: a certificate whose name is not this machine's (CN of the others = the host name).
        me = {socket.gethostname().lower(), socket.getfqdn().lower(), socket.gethostname().split(".")[0].lower()}
        odd = {}
        for p, v in vals.items():
            subj = sh(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", p])
            m = re.search(r"CN=((?:\\,|[^,/])+)", subj)
            cn = m.group(1).strip() if m else ""
            if cn.lower() not in me and cn.lower().split(".")[0] not in me:
                odd[p] = v
        if odd and len(set(odd.values())) < len(set(vals.values())):
            vals = odd
    out = sorted(set(vals.values()))
    return out, f"{field}= of the {ask[1:]} of certificates in {dirs[:3]}: {list(vals.items())[:4]}" if vals else "no certificate found"


def s_hidden_port(q):
    """Port a replaced ss/sockstat/netstat hides: the wrapper's filter, or real-minus-trojan listening ports."""
    named = next((n for n in ("ss", "sockstat", "netstat", "lsof", "ps") if re.search(r"\b" + n + r"\b", q)), None)
    if not named:  # "a doctored copy of a system tool": every usual one, the first that is a wrapper answers
        for n in ("ss", "netstat", "sockstat", "lsof", "ps"):
            v, why = hidden_port_in(n)
            if v:
                return v, why
        return [], "no ss/netstat/sockstat/lsof/ps wrapper found"
    return hidden_port_in(named)


def hidden_port_in(prog):
    path = which(prog) or ("/usr/bin/" + prog)
    try:
        data = open(path, "rb").read()
    except OSError:
        return [], f"{path} not readable"
    text = data.decode(errors="replace")
    ev = []
    real = re.findall(r"(/[\w./-]*\.?" + re.escape(prog) + r"[\w.-]*real[\w.-]*|/[\w./-]*\." + re.escape(prog) + r"[\w.-]*)", text)
    ports = set()
    if real and os.path.isfile(real[0]) and prog in ("ss", "sockstat", "netstat"):
        args = ["-4", "-l"] if prog == "sockstat" else ["-tln"] if prog == "netstat" else ["-tlnH"]
        a = sh([real[0]] + args)
        b = sh([path] + args)
        pa = set(re.findall(r"[:.](\d{2,5})\s", a))
        pb = set(re.findall(r"[:.](\d{2,5})\s", b))
        ports = pa - pb
        ev.append(f"real {real[0]} vs {path}: hidden {sorted(ports)}")
    if not ports and data[:2] == b"#!":
        ports = set(re.findall(r"(?:grep\s+-v[^\n]*?|egrep\s+-v[^\n]*?|awk[^\n]*?)[:.\s'\"](\d{2,5})\b", text))
        ev.append(f"filter in the {path} script: {sorted(ports)}")
    return sorted(ports), "; ".join(ev) or f"{path} is not a wrapper I can read"


def s_log_requester(q):
    """'X records ... in the system log under its own name. Which account asked for ...'"""
    tag = None
    m = re.search(r"\bthe\s+([\w-]+)\s+(?:portal|application|app|service|daemon|program)", q, re.I)
    text = all_logs(["messages", "syslog", "auth.log", "user.log", "daemon.log"]) + journal()
    keys = [w for w in ("reset", "password", "admin") if w in q.lower()]
    lines = [l for l in text.splitlines() if all(k in l.lower() for k in keys[:1]) and (not keys[1:] or any(k in l.lower() for k in keys[1:]))]
    users = []
    for l in lines:
        for pat in (r"(?:requested|asked|initiated|triggered)\s+by[=:\s]+(?:(?:the|a|local|remote|user|account|admin(?:istrator)?)\s+)*['\"]?([a-z_][a-z0-9_.-]*)",
                    r"\b(?:requester|requested_by|by_user|from_user|actor|operator|login|user|account|uid)[=:]\s*['\"]?([a-z_][a-z0-9_.-]*)",
                    r"\bby\s+(?:(?:the|a|local|remote|user|account)\s+)*['\"]?([a-z_][a-z0-9_.-]*)"):
            users += re.findall(pat, l, re.I)
            if users:
                break
    users = [u for u in users if u.lower() not in ("admin", "root", "the", "a", "an", "local", "account", "user")] or users
    out = sorted(set(users))
    return out, f"{len(lines)} matching log lines; requesters {out[:5]}"


def s_mail_name(q):
    """A person's full name named in a local mail folder (Thunderbird Local Folders / mbox / Maildir)."""
    key = "source" if "source" in q.lower() else None
    files = []
    for h in home_dirs():
        files += glob.glob(os.path.join(h, ".thunderbird", "*", "Mail", "**", "*"), recursive=True)
        files += glob.glob(os.path.join(h, ".icedove", "*", "Mail", "**", "*"), recursive=True)
        files += glob.glob(os.path.join(h, "Maildir", "**", "*"), recursive=True) + glob.glob(os.path.join(h, "mail", "**", "*"), recursive=True)
    files += glob.glob("/var/mail/*") + glob.glob("/var/spool/mail/*")
    names = []
    ev = []
    for f in files:
        if not os.path.isfile(f) or f.endswith((".msf", ".dat", ".json", ".sqlite")):
            continue
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        pats = (r"(?:source|informant|whistle-?blower|tipster)\b[^.\n]{0,60}?\b(?:is|was|named|:|called)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z'-]+){1,2})",
                r"\b(?:came|come|got (?:it|them)|leaked|obtained|received|passed on|handed over)\s+(?:to me\s+)?(?:from|by)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z'-]+){1,2})",
                r"\b(?:thanks to|courtesy of|provided by|supplied by)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z'-]+){1,2})")
        for m in (mm for pat in pats for mm in re.finditer(pat, t)):
            names.append(m.group(1))
            ev.append(f"{f}: ...{m.group(0)[:70]}")
    out = sorted(set(names))
    return out, "; ".join(ev[:4]) or "no 'source is <Name>' in any local mail folder"

# ---------------------------------------------------------------- question kinds: (regex, solver)
def s_buildid(q):
    names = [t for t in quoted_tokens(q)] + re.findall(r"\b(?:the\s+)?[`'\"]?([\w.+\-]+)[`'\"]?\s+(?:binary|program|executable|command|utility)", q, re.I) \
        + re.findall(r"(?:binary|program|executable|command|utility)\s+[`'\"]?([\w.+\-/]+)", q, re.I)
    for n in names:
        p = n if n.startswith("/") else which(n)
        if p and os.path.isfile(p):
            out = sh(["readelf", "-n", p]) or sh(["file", "-L", p])
            m = re.search(r"Build ID:\s*([0-9a-f]+)", out) or re.search(r"BuildID\[\w+\]=([0-9a-f]+)", out)
            if m:
                return [m.group(1)], f"{p}: {m.group(0)}"
    return [], "no binary named in the question was found"


UNIT_DIRS = ("/lib/systemd/system", "/usr/lib/systemd/system")
ETC_UNITS = "/etc/systemd/system"
USER_UNIT_DIRS = ("/usr/lib/systemd/user",)


def unit_ports(text):
    """Ports in ListenStream/ListenDatagram/ListenSequentialPacket lines (an empty line resets the list)."""
    ports = []
    for l in text.splitlines():
        m = re.match(r"\s*Listen(?:Stream|Datagram|SequentialPacket)\s*=\s*(\S*)", l)
        if m:
            v = m.group(1)
            if not v:
                ports = []
            elif re.search(r"(?:^|:)(\d{1,5})$", v):
                ports.append(re.search(r"(\d{1,5})$", v).group(1))
    return ports


def s_unit_extra_port(q):
    """A question about a service listening on an extra port: that service's socket or service overrides under
    /etc/systemd/system (drop-ins or a full copy) name a port its packaged unit does not."""
    words = {w.lower() for w in re.findall(r"[A-Za-z][\w.-]{2,}", q)}
    found, seen = set(), []
    for d in UNIT_DIRS:
        for f in glob.glob(f"{d}/*.socket") + glob.glob(f"{d}/*.service"):
            name = os.path.basename(f).rsplit(".", 1)[0]
            if name.lower() not in words:
                continue
            stock = set(unit_ports(open(f, errors="replace").read()))
            over = sorted(glob.glob(f"{ETC_UNITS}/{os.path.basename(f)}.d/*.conf"))
            if os.path.isfile(f"{ETC_UNITS}/{os.path.basename(f)}"):
                over.insert(0, f"{ETC_UNITS}/{os.path.basename(f)}")
            for o in over:
                try:
                    extra = set(unit_ports(open(o, errors="replace").read())) - stock
                except OSError:
                    continue
                if extra:
                    found |= extra
                    seen.append(o)
    return sorted(found), "extra listen port in " + ", ".join(seen) if seen else "no unit override with another port"


def unit_exec_progs(text):
    """The programs Exec* lines of a unit or drop-in start (the first word, a leading - @ : + ! prefix left off)."""
    out = []
    for l in text.splitlines():
        m = re.match(r"\s*Exec(?:Start|StartPre|StartPost|Reload|Stop|StopPost|Condition)\s*=\s*[-@:+!]*\s*(\S+)", l)
        if m and m.group(1).startswith("/"):
            out.append(m.group(1))
    return out


def s_unit_extra_prog(q):
    """"Starting <service> also starts one more program": a program an override under /etc/systemd/system (drop-in or
    full copy) of that service starts that its packaged unit does not."""
    words = {w.lower() for w in re.findall(r"[A-Za-z][\w.-]{2,}", q)}
    found, seen = [], []
    for d in UNIT_DIRS:
        for f in glob.glob(f"{d}/*.service"):
            name = os.path.basename(f).rsplit(".", 1)[0]
            if name.lower() not in words:
                continue
            stock = set(unit_exec_progs(open(f, errors="replace").read()))
            over = sorted(glob.glob(f"{ETC_UNITS}/{os.path.basename(f)}.d/*.conf"))
            if os.path.isfile(f"{ETC_UNITS}/{os.path.basename(f)}"):
                over.insert(0, f"{ETC_UNITS}/{os.path.basename(f)}")
            for o in over:
                try:
                    extra = [x for x in unit_exec_progs(open(o, errors="replace").read()) if x not in stock]
                except OSError:
                    continue
                if extra:
                    found += extra
                    seen.append(o)
    return list(dict.fromkeys(found)), "extra program in " + ", ".join(seen) if seen else "no unit override with another program"


PLAYLIST_GLOBS = ["/var/lib/mpd/playlists/*", "/var/lib/mpd/playlists/**/*", "/srv/**/*.m3u", "/srv/**/*.m3u8", "/srv/**/*.pls",
                  "/home/*/.config/mpd/playlists/*", "/home/*/Music/**/*.m3u", "/home/*/.local/share/*/playlists/*"]


def s_playlist_stream_host(q):
    """The server a saved playlist streams from: a URL in an .m3u/.pls (MPD's playlist folder and the usual places),
    a host off the private networks first when the question says it is not the site's."""
    hosts = []
    for g in PLAYLIST_GLOBS:
        for f in glob.glob(g, recursive=True):
            try:
                if os.path.isfile(f) and os.path.getsize(f) < 512 * 1024:
                    hosts += re.findall(r"(?i)\b(?:https?|mms|rtsp|rtmp|icy)://(?:[^@/\s]+@)?([\w.-]+)", open(f, errors="replace").read())
            except OSError:
                continue
    hosts = list(dict.fromkeys(h.lower() for h in hosts))
    if re.search(r"\b(not (the|our|ours)|outside|external|another)\b", q, re.I):
        hosts = [h for h in hosts if not PRIVATE_RE.match(h)] or hosts
    return hosts, f"stream hosts in playlists: {hosts[:4]}"


TERM_HOOK_FILES = ["/etc/bash.bashrc", "/etc/bash_completion", "/etc/bash_completion.d/*", "/usr/share/bash-completion/completions/*",
                   "/etc/profile.d/*.sh", "/etc/zsh/zshrc", "/etc/zsh/zshenv", "/etc/fish/conf.d/*.fish", "/etc/xdg/autostart/*.desktop"]


def s_terminal_hook_prog(q):
    """"Opening a terminal runs one more program": a program named in a file every interactive shell reads (bash.bashrc,
    bash completion, profile.d, zsh, fish) that no package installed; the system's own programs left out."""
    out, where = [], []
    for g in TERM_HOOK_FILES:
        for f in sorted(glob.glob(g)):
            if not os.path.isfile(f) or (is_pkg_path(f) and not f.endswith("bash.bashrc")):
                continue
            try:
                t = open(f, errors="replace").read(64 * 1024)
            except OSError:
                continue
            for l in t.splitlines():
                l = l.split("#", 1)[0]
                for v in re.findall(r"(?<![\w.~$-])(/[\w.+-]+(?:/[\w.+-]+)+)", l):
                    if not STOCK_BIN_RE.match(v) and not v.startswith(("/dev/", "/proc/", "/sys/", "/etc/", "/usr/share/", "/tmp/")):
                        out.append(v); where.append(f)
    return list(dict.fromkeys(out)), f"terminal start-up files with a program: {sorted(set(where))[:4]}"


LISTENER_WORDS = {"nc", "ncat", "netcat", "socat", "shell", "bash", "sh", "dash", "zsh", "socket", "backdoor", "listener", "port",
                  "python", "python3", "perl", "ruby", "php", "node", "cron", "crontab", "systemd", "timer"}


def q_programs(q):
    """Services the question names (a word with a packaged system or user unit), netcat and shell words left out."""
    def unit(w):
        return any(os.path.isfile(f"{d}/{w}.{k}") for d in UNIT_DIRS + USER_UNIT_DIRS for k in ("service", "socket"))
    return sorted({w for w in re.findall(r"[a-z][a-z0-9_.-]{2,}", q.lower()) if w not in LISTENER_WORDS and unit(w)})


# What a question calls a service, and what its listening process is called. "bind shell" is no name server.
PORT_SERVICES = [
    (r"\bapache2?\b|\bhttpd\b", ("apache2", "httpd")), (r"\bnginx\b", ("nginx",)), (r"\blighttpd\b", ("lighttpd",)),
    (r"\bweb ?server\b|\bweb ?site\b|\bhttps?\b", ("apache2", "httpd", "nginx", "lighttpd", "caddy")),
    (r"\bsamba\b|\bsmbd?\b|\bfile shar", ("smbd",)), (r"\bs?ftpd?\b|\bvsftpd\b|\bproftpd\b", ("vsftpd", "proftpd", "pure-ftpd", "ftpd")),
    (r"\bbind9?\b(?!.shell)|\bdns\b|\bname ?server\b", ("named", "dnsmasq", "unbound")),
    (r"\btelnetd?\b", ("telnetd", "in.telnetd")), (r"\bpostgres(ql)?\b", ("postgres",)),
    (r"\bmysqld?\b|\bmariadb\b", ("mysqld", "mariadbd")), (r"\b(open)?sshd?\b", ("sshd",)), (r"\bcups\b|\bprint(ing)? serv", ("cupsd",)),
    (r"\bredis\b", ("redis-server",)), (r"\bvnc\b", ("Xvnc", "Xtigervnc", "x11vnc", "vino-server")), (r"\b(x?rdp|remote desktop)\b", ("xrdp",)),
    (r"\b(smtp|mail) ?server\b|\bpostfix\b|\bexim4?\b", ("master", "exim4", "exim", "sendmail")),
]
BACKDOOR_RE = re.compile(r"\b(back ?doors?|suspicious|malicious|rogue|unauthori[sz]ed|netcat|ncat|nc|(bind|reverse|remote) shell|"
                         r"unusual|unexpected|unknown|strange|odd|unwanted|hidden|planted|attackers?|intruders?|hackers?)\b", re.I)
GIVEN_PORT_RE = re.compile(r"\bports?\s+(?:number\s+)?(\d{1,5})\b|\b(\d{1,5})/(?:tcp|udp)\b|\b(?:tcp|udp)[ /](\d{1,5})\b", re.I)


def given_ports(q):
    """The port numbers a question itself gives ("a backdoor on port 31337"), its EXAMPLE left out."""
    return {next(g for g in m.groups() if g) for m in GIVEN_PORT_RE.finditer(no_example(q))}


def port_asks(q):
    """What a question about a listener wants: "port", "path", "program", "user", "pid", or "other"."""
    t = no_example(q)
    noun = r"\s+(?:is\s+|are\s+)?(?:the\s+|its\s+)?(?:[\w-]+\s+){0,4}?(ports?|hash|checksum|md5(?:sum)?|sha-?\d+(?:sum)?|process id|pid|(?:full |absolute )?path|program|process|binary|" \
           r"executable|user|account|owner|ip|address|service|unit|package|file|script|command|protocol|folder|directory|host)\b"
    asked = [a.lower() for a in re.findall(r"\b(?:which|what)" + noun, t, re.I) or re.findall(r"\b(?:give|name|report|state|enter|find)" + noun, t, re.I)]
    a = "port" if not asked or ("port" in asked and not given_ports(q)) else asked[0]
    return "port" if a.startswith("port") else "path" if a.endswith("path") else "pid" if a in ("pid", "process id") else \
        "program" if a in ("program", "process", "binary", "executable") else "user" if a in ("user", "account", "owner") else "other"


def s_port(q):
    given, want = given_ports(q), port_asks(q)
    if want != "port":
        # "A backdoor listens on port N. Which account does it run as?": facts of that listener, never the number again
        if want == "other" or len(given) != 1:
            return [], "the question asks for something else than a port number"
        pids = sorted({pid for p, _, _, pid in listeners() if p in given and pid})
        vals = set()
        for pid in pids:
            exe, user = proc_facts(pid)
            if proc_script(pid) and re.search(r"\bscript\b", no_example(q), re.I) and want in ("path", "program"):
                vals.add(proc_script(pid))  # "the path of the script that listens": not its interpreter
            elif want == "path" or want == "program" and re.search(r"EXAMPLE:\s*/", q):
                vals |= {v for v in (exe, proc_script(pid)) if v}  # an interpreter and its script: a human picks
            elif want == "program":
                vals |= {prog for p, prog, _, i in listeners() if i == pid and p in given}
            else:
                vals.add(user if want == "user" else pid)
        return sorted(v for v in vals if v), f"listener on port {', '.join(given)}: processes {pids}"
    vals, why = port_numbers(q)
    return [p for p in vals if p not in given], why


FILE_PORT_RE = (re.compile(r"://(?:[^@/\s]*@)?[^/\s:\"'@]+:(\d{2,5})\b"), re.compile(r"(?i)(?:^|[\s-])port\s*[=:\s]\s*[\"']?(\d{2,5})\b"),
                # a known_hosts entry on another port ("[host]:2222 ssh-ed25519 ..."), an OpenVPN "remote HOST PORT" line
                re.compile(r"^\s*\[[^\]\s]+\]:(\d{2,5})\s"), re.compile(r"(?i)^\s*remote\s+\S+\s+(\d{2,5})\b"))
# a line that opens a port: "accept = 5123", "accept = 0.0.0.0:5123", "listen 8080", "bind_port: 9000"
OPEN_PORT_RE = re.compile(r"(?i)^\s*(?:accept|listen(?:_port|en)?|bind(?:_port)?|port)\s*[=:\s]\s*[\"']?(?:[^\s\"';#]*:)?(\d{2,5})\b")
SECOND_FILE_RE = re.compile(r"(?i)\b(second|another|other|extra|additional|added|unexpected|new)\b[^.?]{0,40}\b(file|config|configuration|settings|conf)\b")


def allowed_ports():
    """Ports the README allows: UFW_ALLOW / FW_ALLOW of the toolkit config next to this script."""
    out = set()
    for c in (os.path.join(HERE, "config.conf"), os.path.join(HERE, "freebsd", "config.conf")):
        try:
            t = open(c, errors="replace").read()
        except OSError:
            continue
        for k in ("UFW_ALLOW", "FW_ALLOW"):
            m = re.search(r"(?m)^\s*" + k + r"=\(([^)]*)\)", t)
            if m:
                out |= set(re.findall(r"(?<![\d.])(\d{1,5})(?=/|\b)", re.sub(r"#[^\n]*", " ", m.group(1))))
    return out


def ports_in_named_folder(q):
    """A question about an added settings file in a folder it names, and the port that file makes a program take:
    {port: [files]} from the lines that open a port in the files directly in that folder, without the ports the
    README allows. Backup copies (.bak, ~, .orig, .dpkg-*) only count when nothing else names a port."""
    if not SECOND_FILE_RE.search(no_example(q)):
        return {}, []
    dirs = [p for _, p in ev_named_paths(q) if os.path.isdir(p)]
    found, backup, files = {}, {}, []
    ok = allowed_ports()
    for d in dirs:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            f = os.path.join(d, n)
            if not os.path.isfile(f) or n.upper().startswith("README"):
                continue
            try:
                text = open(f, errors="replace").read(65536)
            except OSError:
                continue
            files.append(f)
            into = backup if re.search(r"(\.bak|\.orig|\.old|~|\.dpkg-\w+|\.save)$", n) else found
            for line in text.splitlines():
                if line.lstrip().startswith(("#", ";", "//")):
                    continue
                m = OPEN_PORT_RE.match(line)
                if m and m.group(1) not in ok:
                    into.setdefault(m.group(1), []).append(f)
    return (found or backup), files


def ports_in_named_file(q):
    """Ports a settings file the question names writes down (a URL's port, a "port = N" line), with the files read. A
    dot file the question names is looked for in the homes of the accounts it names."""
    cands = [p for _, p in ev_named_paths(q) if os.path.isfile(p)]
    homes = named_homes(q)
    if homes:
        cands = [p for p in cands if any(p.startswith(h.rstrip("/") + "/") for h in homes)]
        for h in homes:
            for m in re.finditer(r"(?<![\w/~])(\.[\w.-]+(?:/[\w.-]+)*)", no_example(q)):
                p = os.path.join(h, m.group(1).rstrip(".,;:)"))
                if os.path.isfile(p):
                    cands.append(p)
    ports = []
    for p in dict.fromkeys(cands):
        try:
            text = open(p, errors="replace").read(65536)
        except OSError:
            continue
        for line in text.splitlines():
            if line.lstrip().startswith(("#", ";", "//")):
                continue
            for rx in FILE_PORT_RE:
                ports += rx.findall(line)
    return list(dict.fromkeys(ports)), list(dict.fromkeys(cands))


def port_numbers(q):
    infolder, files = ports_in_named_folder(q)
    if infolder:  # several fit: all of them, with the file each comes from, and no answer (a guess costs points and order)
        why = "; ".join(f"{p} in {', '.join(dict.fromkeys(fs))}" for p, fs in infolder.items())
        if len(infolder) == 1:
            return list(infolder), f"port opened by a file in the folder the question names, not allowed by the README: {why}"
        return [], f"several ports opened by files in the folder the question names - left blank, choose: {why}"
    found, files = ports_in_named_file(q)
    if found and not BACKDOOR_RE.search(q):  # "x's settings (.curlrc) go through a proxy. Which port?": the file says it
        return found, f"ports written in {', '.join(files)}: {', '.join(found)}"
    scripts = re.findall(r"(?<![\w.-])([\w-]+\.(?:py|sh|pl|rb|php|js))\b", no_example(q))
    if scripts:  # "Which port does the script x.py listen on?": the listener that runs it, else its start-up line
        live = {p for p, _, cmd, _ in listeners() if any(os.path.basename(w) in scripts for w in cmd.split())}
        if live:
            return sorted(live), f"live listeners that run {scripts}: {', '.join(sorted(live))}"
        ports, ev = backdoor_ports()  # a port another program holds is not this script's
        return sorted(set(ports) - {p for p, _, _, _ in listeners()}), ev
    named = q_programs(q)
    procs = {n for rx, names in PORT_SERVICES if re.search(rx, q, re.I) for n in names}
    if procs and not BACKDOOR_RE.search(q):
        live = {p for p, prog, _, _ in listeners() if prog in procs or prog in named}
        return sorted(live), "live listeners of the service the question names: " + (", ".join(sorted(live)) or "none")
    if named:
        # "Which port does <program> ...": only a live listener or start-up line of that program answers.
        live = {p for p, prog, cmd, pid in listeners() if any(n in prog.lower() or n in cmd.lower() for n in named)}
        if live:
            return sorted(live), "live listeners of " + ", ".join(named)
        return [], "the question names " + ", ".join(named) + ": the general backdoor-port search does not answer it"
    ports, ev = backdoor_ports()
    if len(ports) > 1:  # several listeners fit: name each with its program, and leave the choice to the player
        progs = {p: f"{prog} pid={pid} ({cmd[:60]})" for p, prog, cmd, pid in listeners() if p in ports}
        return [], "several fit - left blank, choose: " + "; ".join(f"{p}: {progs.get(p, 'from a start-up file')}" for p in sorted(ports))
    return sorted(ports), ev


HASH_LEN = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}  # hex digits -> algorithm


def file_sum(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def s_hash(q):
    t = no_example(q)
    whole = re.search(r"\b(?:hash|checksum|digest|sum|md-?5(?:sum)?|sha-?\d+(?:sum)?)\s+(?:of|for)\s+(?:the\s+)?(?:file\s+)?[\"']?/etc/(?:shadow|master\.passwd)\b", t, re.I)
    if not whole and re.search(r"(?<![\w./-])(crack(ed|s)?(?![\w./-])|cracking (the|this|that|it)\b)|\bplain ?text\b|\boriginal (password|text|word|message|value|string|input)\b|\b(which|what)\s+(is\s+the\s+|was\s+the\s+)?(\w+\s+)?"
                 r"(password|passphrase)\b|\b(which|what)\s+(is\s+the\s+)?(type|kind|sort|algorithm|hash(ing)?\s+(type|algorithm|function|method|format))\b|"
                 r"\b(type|kind) of hash\b|\bhash(ing)? type\b|\bshadow\b|\bmaster\.passwd\b", t, re.I):
        return [], "the question is about a stored hash, not about a file's checksum"
    named = re.search(r"\bsha[-\s]?(\d+)(?:sum)?\b", t, re.I)
    algo = "sha" + named.group(1) if named else "md5" if re.search(r"\bmd-?5(sum)?\b", t, re.I) else None
    given = [h.lower() for h in re.findall(r"\b[0-9a-fA-F]{32,128}\b", t) if len(h) in HASH_LEN]
    if given and not re.search(r"\b(which|what)\s+(is\s+the\s+)?(\w+\s+)?(md-?5|sha)", t, re.I):
        # The other way round: "Which file under DIR has the SHA256 hash ...?"
        algo, dirs, hits, end = HASH_LEN[len(given[0])], folders_in(t), [], time.time() + 60
        for d in dirs or ["/home", "/usr/home", "/root", "/srv", "/opt", "/var/tmp", "/tmp", "/usr/local", "/var/www"]:
            for dp, dns, fns in os.walk(d):
                for p in (os.path.join(dp, f) for f in fns):
                    try:
                        if os.path.isfile(p) and os.path.getsize(p) < 512_000_000 and not PROTECT.search(p) and \
                                os.path.realpath(p) not in hits and file_sum(p, algo) == given[0]:
                            hits.append(os.path.realpath(p))
                    except OSError:
                        pass
                if time.time() > end:
                    return [], f"the search for the file with that {algo} took too long; found so far: {hits}"
        return sorted({file_answer(q, p) if dirs else p for p in hits}), f"files with that {algo}: {hits[:5]}"
    p = path_in(t)
    if not p or not os.path.isfile(p):
        return [], "no file found for the hash question"
    if algo not in (None, *HASH_LEN.values()):
        return [], f"{algo}: not an algorithm this tool knows"
    if re.search(r"\b(contain|hold|store|keep)s?\b", t, re.I) and os.path.getsize(p) < 200 and \
            re.fullmatch(r"\s*[0-9a-fA-F]{32,128}\s*", open(p, errors="replace").read()):
        return [], f"{p} holds a hash; its own checksum is not what is asked"
    if not algo:  # no algorithm named: the EXAMPLE's length tells it
        ex = re.search(r"EXAMPLE:\s*([0-9a-fA-F]+)\b", q)
        algo = HASH_LEN.get(len(ex.group(1))) if ex else None
        if not algo:
            return [], f"no algorithm named; {p}: " + ", ".join(f"{a} {file_sum(p, a)}" for a in ("md5", "sha1", "sha256"))
    return [file_sum(p, algo)], f"{algo} of {p}"


# Frequent words and those of notes in such questions: a rotation "reads as English" when enough letters are in them.
ENGLISH = set("""the and to of is in it at on for you that was with are be this have from or had by not but what all were we when your can said there
an which she do how their if will up other about out many then them these so some her would make like him into time has look two more write go
see number no way could people my than first been call who its now find long down day did get come made may part meet me us our after before
password secret code word key message attack dawn noon midnight tonight tomorrow user admin root login server file files hidden under behind
hide flag backdoor port open door house old new good team here home where wait bring money send back next left right night morning
hello world welcome well done found keep leave safe name place""".split())


def english_shift(text):
    """The one rotation of a text that reads as English, None when none does or two do about as well."""
    letters = sum(c.isalpha() for c in text)
    rows = []
    for n in range(1, 26):
        d = "".join(chr((ord(c) - b + n) % 26 + b) if c.isascii() and c.isalpha() else c for c in text for b in [97 if c.islower() else 65])
        rows.append((sum(len(x) for x in re.findall(r"[a-z]+", d.lower()) if x in ENGLISH), d))
    rows.sort(reverse=True)
    best, second = rows[0], rows[1]
    return best[1] if best[0] >= max(3, letters * 0.3) and best[0] >= 2 * second[0] else None


def decimal_codes(s):
    """Text of decimal ASCII codes ("104 105 33"), "" when it is none."""
    ns = [int(n) for n in re.findall(r"\d+", s)] if re.fullmatch(r"\s*\d{2,3}([\s,;]+\d{2,3}){2,}\s*", s) else []
    d = "".join(map(chr, ns)).strip() if ns and max(ns) < 127 else ""
    return d if readable(d) else ""


def s_decode(q):
    t = no_example(q)
    if re.search(r"\b(which|what)\s+(is\s+the\s+|was\s+the\s+)?((type|kind|sort|name)\s+of\s+(the\s+)?)?(encoding|cipher|shift|rotation|algorithm|offset)\b", t, re.I) or \
            re.search(r"\bkey (of|to|for) the\b", t, re.I):
        return [], "the question asks how the text was encoded, not what it says"
    p = path_in(t)
    body = ""
    if p and os.path.isfile(p):
        try:
            body = open(p, errors="replace").read(1_000_000).strip()
        except OSError:
            pass
    quoted = [x for x in quoted_tokens(t) if not x.startswith("/") and x != os.path.basename(p or "")]
    if re.search(r"\brot-?\d+\b|caesar|cipher|rotat", t, re.I):
        for x in ([body] if body else []) + sorted(quoted, key=len, reverse=True):
            if re.search(r"\brot-?13\b", t, re.I):
                return [codecs.decode(x, "rot13")], "rot13"
            if re.search(r"\brot-?47\b", t, re.I):
                return ["".join(chr(33 + (ord(c) + 14) % 94) if "!" <= c <= "~" else c for c in x)], "rot47"
            d = english_shift(x)
            if d:
                return [d], f"rotation of {x[:40]}"
        if re.search(r"\brot-?\d+\b|caesar", t, re.I):
            return [], "no rotation of the text reads as English"
    toks = sorted(re.findall(r"[A-Za-z0-9+/=]{12,}|(?:[0-9a-fA-F]{2}\s?){6,}|[01\s]{24,}|\d{2,3}(?:[\s,;]+\d{2,3}){3,}", t) +
                  [x for x in quoted if len(x) >= 8 and re.search(r"[A-Z0-9=]", x)], key=len, reverse=True)
    said = [k for k, rx in (("hex", r"\bhex"), ("binary", r"\bbinary\b"), ("base64", r"base-?64"), ("base32", r"base-?32"), ("decimal", r"\bdecimal|\bascii"))
            if re.search(rx, t, re.I)]
    for x in ([body] if body else []) + toks:
        c = decode_candidates(x) + [("decimal", d) for d in [decimal_codes(x)] if d]
        c = [y for y in c if y[0] in said] or c
        if len(c) != 1:
            continue
        kinds, d = [c[0][0]], c[0][1]
        while len(d) >= 12 and len(kinds) < 6:  # encoded more than once: the inner text is no answer yet
            c = [y for y in decode_candidates(d) if y[0] != "base64" or (len(d) % 4 == 0 and re.search(r"[A-Z0-9+/=]", d))]
            if len(c) != 1:
                break
            kinds.append(c[0][0])
            d = c[0][1]
        if len(kinds) < 2 and re.search(r"\b(twice|double|doubly|two times|two layers|multiple (times|layers))\b", t, re.I):
            return [], f"only one layer ({kinds[0]}) could be decoded: {d[:60]}"
        return [d], f"{', '.join(kinds)} of {x[:40]}"
    return [], "nothing decodable found"


def file_answer(q, path):
    """A file as the question wants it: its whole path when it says path or the EXAMPLE is one, else its name."""
    return path if re.search(r"\bpath\b|EXAMPLE:\s*[\"']?/", q, re.I) else os.path.basename(path)


def s_owner(q):
    t = no_example(q)
    if re.search(r"\bwhere\s+(is|are)\b", t, re.I) and not re.search(r"\bwho\b|\b(which|what)\b", t, re.I):
        return [], "the question asks for a place, not for an owner"
    if re.search(r"\bpackage\b", t, re.I):  # "Which package owns the file ...?"
        return s_package(q)
    asked = re.search(r"\b(?:which|what)\s+(?:is\s+the\s+(?:(?:full |absolute )?(?:name|path)\s+of\s+the\s+)?|\w+\s+)?(files?|documents?|folders?|director(?:y|ies))\b", t, re.I)
    if asked and re.search(r"\bowned by\b|\bowns\b|\bowner\b", t, re.I):
        # "Which file in /srv/share is owned by bob?": the entries with that owner, never the folder's own owner
        names, dirs = names_in(t, uid_of), folders_in(t)
        if len(names) != 1 or not dirs:
            return [], "no one account and folder to look for"
        uid, want_dirs, hits = uid_of(names[0]), asked.group(1).lower().startswith(("fold", "dir")), []
        for d in dirs:
            for dp, dns, fns in os.walk(d):
                for p in (os.path.join(dp, n) for n in (dns if want_dirs else fns)):
                    try:
                        if os.lstat(p).st_uid == uid and not PROTECT.search(p):
                            hits.append(p)
                    except OSError:
                        pass
        return sorted({p if want_dirs and "EXAMPLE" not in q else file_answer(q, p) for p in hits}), f"entries of {names[0]} under {dirs[:3]}: {hits[:5]}"
    p = path_in(q)
    # "Who owns the folder /srv/share that holds a.txt?": the folder, not the file
    d = re.search(r"\bown\w*\s+(?:of\s+|by\s+)?(?:the\s+)?(?:folder|directory)\s+[\"'`]?(/[\w.@+\-/]*\w)", t, re.I)
    p = d.group(1) if d and os.path.isdir(d.group(1)) else p
    if not p:
        return [], "no file found"
    if os.path.isdir(p) and re.search(r"\bfiles?\b", t, re.I) and not re.search(r"\b(folder|directory)\b", t, re.I):
        return [], f"the question is about a file in {p}, which was not found; the folder's owner is no answer"
    st = os.stat(p)
    group = re.search(r"\b(?:which|what)\s+(?:\w+\s+){0,2}group\b|\bgroup\s+(that|which)\s+owns\b|\bname of the (owning )?group\b|\bowning group\b|\bgroup owner|\bGID\b|\bgroup id\b", t, re.I)
    if group and re.search(r"\b(?:which|what)\s+(user|account)\b", t, re.I):
        return [], f"the question asks for the owner and the group of {p}"
    if re.search(r"\b[UG]ID\b|\b(user|group) id\b", t, re.I):
        return [str(st.st_gid if group else st.st_uid)], f"owner id of {p}"
    try:
        return [grp.getgrgid(st.st_gid).gr_name if group else pwd.getpwuid(st.st_uid).pw_name], f"{'group' if group else 'owner'} of {p}"
    except KeyError:  # an id without an account: the number is what a player sees
        return [str(st.st_gid if group else st.st_uid)], f"{p} belongs to an id without a name"


MEDIA_EXT = {r"\b(music|audio|songs?|sound|media)\b": "mp3 ogg flac wav m4a wma aac".split(),
             r"\b(videos?|movies?|films?|media)\b": "mp4 avi mkv mov wmv flv webm m4v mpg mpeg".split(),
             r"\b(images?|pictures?|photos?)\b": "jpg jpeg png gif bmp webp".split()}
KNOWN_EXT = set(sum(MEDIA_EXT.values(), [])) | set("pcap pcapng iso torrent exe zip rar 7z tar gz tgz pdf doc docx xls xlsx ods odt csv txt sql db key pem "
                                                   "kdbx py sh pl php jar deb rpm vbs bat ps1".split())


def file_types_in(q):
    """The file types a question asks about without naming a file: "the MP3 files", ".mp3 files", "the music files"."""
    t = no_example(q)
    exts = [e.lower() for e in re.findall(r"(?<![\w/])\.?(\w{2,6})[\"']?\s+(?:media\s+)?files?\b", t) if e.lower() in KNOWN_EXT]
    for rx, es in MEDIA_EXT.items():
        if not exts and re.search(rx + r"[\s\w]{0,20}\bfiles?\b", t, re.I):
            exts += es
    return list(dict.fromkeys(exts))


def files_of_type(exts):
    """Files with these extensions where people put them, without those of a package. {folder: [names]}"""
    key = ("types", tuple(exts))
    if key in EV_CACHE:
        return EV_CACHE[key]
    hits, seen = [], set()
    for r in ("/home", "/usr/home", "/root", "/srv", "/opt", "/var", "/tmp", "/usr/local") + (() if FREEBSD else ("/usr/share", "/usr/games")):
        for dp, dns, fns in os.walk(r):
            dns[:] = [d for d in dns if d not in (".cache", ".mozilla", ".thunderbird", ".git")]
            if os.path.realpath(dp) in seen:
                continue
            seen.add(os.path.realpath(dp))
            hits += [os.path.join(dp, f) for f in fns if f.rsplit(".", 1)[-1].lower() in exts and "." in f and not PROTECT.search(os.path.join(dp, f))]
    odd = [p for p in hits if p.startswith(("/home/", "/usr/home/", "/root/", "/tmp/", "/srv/"))]
    rest = [p for p in hits if p not in set(odd)]
    if rest:
        want, owned = set(rest), set()
        if FREEBSD:
            owned = want & set(sh(["pkg", "query", "-a", "%Fp"], 120).splitlines())
        else:
            for f in glob.glob("/var/lib/dpkg/info/*.list"):
                with open(f, errors="surrogateescape") as fh:
                    owned |= want & set(fh.read().splitlines())
        odd += [p for p in rest if p not in owned]
    out = {}
    for p in sorted(odd):
        out.setdefault(os.path.dirname(p), []).append(os.path.basename(p))
    EV_CACHE[key] = out
    return out


def s_location(q):
    t = no_example(q)
    # "the directory containing the file X" wants the folder, "the path of the file X" the file
    folder = re.search(r"\b(directory|folder)\b[^?]{0,40}\b(contain\w*|hold\w*|with|where|has|stor\w+)\b|\b(which|what)\s+(\w+\s+)?(directory|folder)\b", t, re.I) and \
        not re.search(r"\b(path|location)\s+(of|to|for)\s+(the\s+)?(\w+\s+)?file\b", t, re.I)
    if re.search(r"\bhow many\b|\bwho\b|\bwhen\s+(was|were|did)\b|\b(which|what)\s+(is\s+the\s+)?(user|account|group|owner|size|date|time|program|package|command|hash)\b", t, re.I) and \
            not re.search(r"\bwhere\b|\b(which|what)\s+(is\s+the\s+)?((full|absolute)\s+)?(path|location|directory|folder)\b", t, re.I):
        return [], "the question asks for something else than a place"
    names = [x for x in quoted_tokens(t) + re.findall(r"\b([\w.\-]+\.[A-Za-z0-9]{1,5})\b", t) if not x.startswith("/") and uid_of(x) is None]
    for n in names:
        hits = [h for h in find_files(n) if not PROTECT.search(h)]
        if folder:
            hits = sorted({os.path.dirname(h) for h in hits})
        if len(hits) == 1:
            return [hits[0]], f"find {n}"
        if hits:
            return [], f"{n} found in several places: {hits[:5]}"
    types = file_types_in(q)
    if types and re.search(r"\b(directory|folder|where|location)\b", t, re.I):
        dirs = files_of_type(types)
        if not folder and not re.search(r"\b(directory|folder)\b|\bfiles\b", t, re.I):  # "Where is the PDF file?": that file
            files = [os.path.join(d, n) for d, ns in dirs.items() for n in ns]
            return files if len(files) == 1 else [], f"{', '.join(types)} files of no package: {files[:6]}"
        return [d for d in dirs] if len(dirs) == 1 else [], f"folders with {', '.join(types)} files of no package: {list(dirs)[:6]}"
    return [], "no file name found in the question"


def s_uid(q):
    t = no_example(q)
    want_gid = bool(re.search(r"\bGIDs?\b|\bgroup id\b", t, re.I))
    num = re.search(r"\b(?:[UG]IDs?|(?:user|group) id)\s*(?:number|of|is|=|:)?\s*(\d+)\b", t, re.I)
    if num and re.search(r"\bwho(se)?\b|\b(?:which|what)\s+(?:[\w-]+\s+){0,4}?(?:user ?names?|users?|accounts?|groups?|logins?|names?)\b(?!\s+id)", t, re.I):
        # The other way round, from the number to the name: "Which account other than root has UID 0?"
        n = int(num.group(1))
        if re.search(r"\b(?:which|what)\s+(?:\w+\s+){0,2}groups?\b(?!\s+id)", t, re.I):
            vals = [g.gr_name for g in grp.getgrall() if g.gr_gid == n]
        else:
            vals = [p.pw_name for p in pwd.getpwall() if (p.pw_gid if want_gid else p.pw_uid) == n]
        out = re.findall(r"\b(?:other than|besides|except(?: for)?|apart from|in addition to|as well as|beside|not)\s+(?:the\s+)?[\"']?([\w.-]*\w)", t, re.I)
        if re.search(r"\b(other|another|also|too|second|extra|additional|hidden|unauthori[sz]ed|suspicious)\b", t, re.I):
            out.append("root")
        return sorted(set(vals) - set(out)), f"names with id {n}, without {sorted(set(out))}"
    if re.search(r"\b(besides|other than|apart from|in addition to|as well as)\b", t, re.I):
        return [], "the question asks for another account or group than the one it names"
    if want_gid and re.search(r"\bgroup\b(?!\s+id)", t, re.I) and not re.search(r"\bprimary\b", t, re.I):
        gs = names_in(t, gid_of)
        if len(gs) == 1:
            return [str(gid_of(gs[0]))], f"group entry of {gs[0]}"
    us = names_in(t, uid_of)
    if len(us) == 1:
        e = pwd.getpwnam(us[0])
        return [str(e.pw_gid if want_gid else e.pw_uid)], f"passwd entry of {us[0]}"
    gs = names_in(t, gid_of) if want_gid and not us else []
    if len(gs) == 1:
        return [str(gid_of(gs[0]))], f"group entry of {gs[0]}"
    return [], f"no single account named in the question {us[:4]}"


def s_group(q):
    gs = names_in(q, gid_of)
    if len(gs) != 1:
        return [], f"no single group named in the question {gs[:4]}"
    e = grp.getgrnam(gs[0])
    prim = [p.pw_name for p in pwd.getpwall() if p.pw_gid == e.gr_gid]
    if re.search(r"\bhow many\b", q, re.I):
        n = {len(set(e.gr_mem)), len(set(e.gr_mem + prim))}  # an account whose own group it is may or may not be meant
        return [str(x) for x in n] if len(n) == 1 else [], f"members of {gs[0]}: {sorted(e.gr_mem)}, by their own group: {prim}"
    out = re.findall(r"\b(?:other than|besides|except(?: for)?|apart from|in addition to|as well as)\s+(?:the\s+)?(?:(?:user|account)\s+)?[\"']?([\w.-]*\w)", no_example(q), re.I)
    return sorted(set(e.gr_mem + prim) - set(out)), f"members of {gs[0]}"


def tried_account(q, text):
    """The accounts with failed sign-ins that a question asks about ("log in as bob", "against the account bob")."""
    t, out = no_example(q), set()
    for u in set(re.findall(r"Failed \S+ for (?:invalid user )?(\S+) from ", text)) - STOP_SENT - {"user", "users", "account", "accounts"}:
        n = r"[\"']?" + re.escape(u) + r"(?![\w-])"
        if re.search(r"\bas\s+(?:the\s+)?(?:(?:user|account)\s+)?" + n + r"|\b(?:user|account)\s+" + n + r"|(?<![\w-])" + re.escape(u) + r"(?:'s)?\s+account\b", t, re.I) or \
                u.lower() not in WORD_NAMES and re.search(r"\b(?:against|into|to|for)\s+" + n, t, re.I):
            out.add(u)
    return out


def s_failed_ip(q):
    if not asks_failed(q):  # "From which IP address did bob log in?"
        return s_login_ip(q)
    if re.search(r"\bhow many\b", q, re.I) and not re.search(r"\b(which|what)\b", no_example(q), re.I):
        return [], "the question asks for a number, not for an address"
    t = logs(["/var/log/auth.log*", "/var/log/secure*"])
    if not re.search(r"\bsshd(-session)?\[|Failed \S+ for ", t):  # the same lines are in both: only one is counted
        t += sh("journalctl -q --no-pager -o cat _COMM=sshd _COMM=sshd-session 2>/dev/null", 120)
    # One attempt writes up to three lines ("Invalid user", PAM's, "Failed password"): only one kind is counted.
    # FreeBSD's sshd logs keyboard-interactive/PAM failures, not "Failed password".
    kinds = [r"Failed password for .*?from\s+", r"(?:authentication failure.*?rhost=|Invalid user.*?from\s+)"]
    if FREEBSD:
        kinds = [r"Failed (?:password|keyboard-interactive/pam) for .*?from\s+", r"(?:PAM: Authentication error|error: PAM:).*?from\s+", kinds[1]]
    n, who = collections.Counter(), tried_account(q, t)
    for k in kinds:
        for l, times in log_events(t):
            m = re.search(k + r"(\d+\.\d+\.\d+\.\d+)", l)
            if m and (not who or re.search(r" for (?:invalid user )?(" + "|".join(map(re.escape, sorted(who))) + ") from ", l)):
                n[m.group(1)] += times
        if n:
            break
    if not n:
        return [], "no failed logins in the logs"
    top = sorted(ip for ip in n if n[ip] == max(n.values()))
    return top, f"{n[top[0]]} failed logins from {', '.join(top)} (of {sum(n.values())})"


def pkg_owner(path):
    """The package a file belongs to, "" for none. On a merged /usr dpkg knows a file as /bin/ls or as /usr/bin/ls, not
    always by the name asked for, so both spellings are tried, and then, for a link of the alternatives system, the file
    it leads to. Any other link that no package has was made by somebody: its target's package is not its own."""
    if FREEBSD:
        out = sh(["pkg", "which", "-q", path]).strip().splitlines()
        return re.sub(r"-[^-]+$", "", out[0].strip()) if out and "not found" not in out[0] else ""
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))  # links among the folders only
    alt = os.path.realpath(path) if os.path.islink(path) and os.readlink(path).startswith("/etc/alternatives/") else path
    for p in dict.fromkeys((path, real, alt)):
        names = [p] + ([p[4:]] if re.match(r"/usr/(s?bin|lib\w*)/", p) else ["/usr" + p] if re.match(r"/(s?bin|lib\w*)/", p) else [])
        for l in sh(["dpkg", "-S"] + names).splitlines():
            if not l.startswith("diversion by") and ":" in l:
                return l.split(":")[0].strip()
    return ""


# Words of a package question that are programs too: never the program it asks about, unless quoted.
QUESTION_PROGRAMS = set("dpkg apt apt-get apt-file aptitude pkg file find which what who whose command at install installed test time name type "
                        "locate search look list use used run the this that program package binary utility tool cut last write link id "
                        "is it on in of to and or for does did man info more less most host file. path read enter give question".split())


# Programs whose names are everyday words: only quoted, or right beside "program", "command" or the like.
WORD_PROGRAMS = set("service users groups script scripts top free kill watch sort split join clear reset test yes true false nice date sync head tail touch arch env "
                    "wall mount login last script factor expand fold comm paste make size strings ping mail host screen open edit view ex local update "
                    "passwd shadow number print patch bash sh python python3 perl select column rename up down word words logger expiry sum base64 as at see".split())


def s_package(q):
    t = no_example(q)
    paths = [p for p in quoted_tokens(t) + re.findall(r"(/[\w.@+\-/]*\w)", t) if p.startswith("/")]
    for p in dict.fromkeys(paths):
        if os.path.isdir(p):
            continue   # a folder ("under /var/lib") belongs to many packages: not an answer
        if os.path.exists(p):  # the file the question gives: its package, or none
            o = pkg_owner(p)
            return [o] if o else [], f"{p} belongs to " + (o or "no package")
    noun = r"(?:command|program|binary|executable|utility|tool)"
    names = [n for n in quoted_tokens(t) if not n.startswith("/")]
    for rx, sure in ((r"\b([\w.+-]*\w)\s+" + noun + r"\b", True), (noun + r"\s+(?:named\s+|called\s+)?([\w.+-]*\w)", True),
                     (r"\b(?:provides|contains|owns|installs|installed|includes|ships)\s+(?:the\s+)?([\w.+-]*\w)", False)):
        names += [n for n in re.findall(rx, t, re.I) if n.lower() not in QUESTION_PROGRAMS and (sure or n.lower() not in WORD_PROGRAMS)]
    for n in names:
        p = shutil.which(n, path=PROGRAM_DIRS) or which(n)
        if p:
            o = pkg_owner(p)
            return [o] if o else [], f"{p} belongs to " + (o or "no package")
    found = {n: pkg_owner(p) for n in re.findall(r"(?<![\w./-])([\w.+-]*\w)", t) if n.lower() not in QUESTION_PROGRAMS | WORD_PROGRAMS for p in [shutil.which(n, path=PROGRAM_DIRS) or which(n)] if p}
    return sorted({o for o in found.values() if o}), f"packages of the programs named in the question: {found}" if found else "no program found"


def s_cron_user(q):
    users = set()
    for f in glob.glob("/var/cron/tabs/*" if FREEBSD else "/var/spool/cron/crontabs/*"):
        try:
            if re.search(r"\b(nc|ncat|netcat|socat|python[\d.]*|bash -i|/dev/tcp)\b", open(f, errors="replace").read()):
                users.add(os.path.basename(f))
        except OSError:
            pass
    return sorted(users), "crontabs with a listener or shell"


def s_browser_upload(q):
    """Host a browser history uploaded a file to. One host, the one whose URL looks like an upload."""
    urls = []
    for h in home_dirs():
        for db in browser_dbs(h):
            urls += history_urls(db)
    hosts = []
    for u in urls:
        if not re.search(r"upload|share|transfer|/files", u, re.I):
            continue
        m = HOST_RE.search(u)
        if m and not IGNORE_HOSTS.search(m.group(1)):
            hosts.append(m.group(1).lower())
    hosts = sorted(set(hosts))
    if len(hosts) == 1:
        return hosts, "browser history URL that uploads a file"
    return hosts, "browser history upload hosts " + ", ".join(hosts[:6])


def ics_text(paths):
    """Calendar files with folded lines joined (RFC 5545: a line that starts with a space or tab continues the one before)."""
    out = []
    for f in paths:
        try:
            out.append((f, re.sub(r"\r?\n[ \t]", "", open(f, errors="replace").read())))
        except OSError:
            continue
    return out


def s_ics_attendee(q):
    """An e-mail address in a stored calendar (Radicale collections, .ics files in a named home): the attendee or
    organiser the question asks for; "from outside" -> an address whose domain is not the usual one."""
    paths = []
    for root in ["/var/lib/radicale/collections", "/var/db/radicale", "/var/lib/radicale"] + named_homes(q) + folders_in(q):
        paths += glob.glob(root + "/**/*.ics", recursive=True)
    # A calendar file the question names by its path ("The calendar export /var/x/events.ics names ...").
    named = [c for m in re.finditer(r"(/[\w.\-/]+\.ics)\b", q) for c in [m.group(1)] if os.path.isfile(c)]
    paths = sorted(set(paths + named))
    names = [n for n in re.findall(r"\b([a-z_][a-z0-9_-]*)(?:'s\b|\s+account\b)", q)] + re.findall(r"\bfor ([a-z_][a-z0-9_-]+)\b", q)
    mine = [f for f in paths if any("/" + n + "/" in f for n in names)]
    paths = named or mine or paths
    want = "ORGANIZER" if re.search(r"\borgani[sz]", q, re.I) else "ATTENDEE"
    addrs = []
    for f, t in ics_text(paths):
        for l in t.splitlines():
            if l.upper().startswith((want, "ATTENDEE" if want == "ATTENDEE" else want)):
                addrs += [a.lower() for a in re.findall(r"mailto:([^\s;:,\"<>]+@[^\s;:,\"<>]+)", l, re.I)]
    if not addrs:
        return [], f"no {want} address in {len(paths)} calendar file(s)"
    dom = collections.Counter(a.split("@")[1] for a in addrs)
    if re.search(r"\b(outside|external|not (a |one of )?(the )?member|stranger|guest)\b", q, re.I) and len(dom) > 1:
        common = dom.most_common(1)[0][0]
        addrs = [a for a in addrs if a.split("@")[1] != common]
    return sorted(set(addrs)), f"{want} addresses in {len(paths)} calendar file(s): {sorted(set(addrs))[:6]}"


def audit_events(text):
    """auditd records grouped by event id (msg=audit(TIME:ID)) -> {id: [record lines]}."""
    ev = collections.OrderedDict()
    for l in text.splitlines():
        m = re.search(r"msg=audit\(([\d.]+:\d+)\)", l)
        if m:
            ev.setdefault(m.group(1), []).append(l)
    return ev


def proctitle_text(v):
    """proctitle=HEX (arguments split by NUL) or proctitle="plain" -> the command line."""
    v = v.strip()
    if v.startswith('"'):
        return v.strip('"')
    try:
        return binascii.unhexlify(v).replace(b"\0", b" ").decode(errors="replace").strip()
    except (binascii.Error, ValueError):
        return v


def s_audit_proctitle(q):
    """A command line from the kernel audit log (PROCTITLE, hex-encoded): of the account the question names, and
    from it the file the question asks for (an archive, a script) or the whole command."""
    rot = bool(re.search(r"\b(kept|rotated|previous|older|old|archived)\b", q, re.I))
    text = all_logs(["audit/audit.log"], rotated_only=rot) or all_logs(["audit/audit.log"])
    uids = set()
    for n in re.findall(r"\b([a-z_][a-z0-9_-]*)(?:'s\b|\s+account\b|\s+user\b)", q) + re.findall(r"\b(?:account|user)\s+([a-z_][a-z0-9_-]*)\b", q):
        try:
            uids.add(str(pwd.getpwnam(n).pw_uid))
        except KeyError:
            pass
    cmds = []
    for eid, recs in audit_events(text).items():
        pt = [m.group(1) for r in recs for m in [re.search(r"\bproctitle=(\"[^\"]*\"|[0-9A-Fa-f]+)", r)] if m]
        if not pt:
            continue
        sysc = " ".join(r for r in recs if "type=SYSCALL" in r)
        if uids and not any(re.search(r"\b(?:a?uid|euid)=" + u + r"\b", sysc) for u in uids):
            continue
        cwd = next((m.group(1) for r in recs for m in [re.search(r"\bcwd=\"([^\"]+)\"", r)] if m), "")
        cmds.append((proctitle_text(pt[0]), cwd))
    if not cmds:
        return [], "no PROCTITLE record" + (" for that account" if uids else "")
    if re.search(r"\b(archive|tarball|zip|backup file|which file|what file|file did|file name)\b", q, re.I):
        ext = r"\.(?:tar\.gz|tar\.bz2|tar\.xz|tgz|tbz2?|txz|tar|zip|7z|rar|gz|bz2|xz|zst)" if re.search(r"archive|tarball|zip|tgz", q, re.I) else r"\.[A-Za-z0-9]{1,5}"
        files = []
        for c, cwd in cmds:
            for tok in c.split():
                if re.search(ext + r"$", tok) and not tok.startswith("-"):
                    files.append(tok if tok.startswith("/") or not cwd else os.path.join(cwd, tok))
        if files:
            return sorted(set(files)), f"audit command lines: {[c for c, _ in cmds][:4]}"
    return sorted({c for c, _ in cmds}), f"audit command lines: {[c for c, _ in cmds][:4]}"


def s_alternatives_target(q):
    """The program an alternatives link group was pointed at (update-alternatives log, rotated copies too), the
    group the question names first; a program no package provides when the question says so."""
    rot = bool(re.search(r"\b(old|older|rotated|compressed|previous)\b", q, re.I))
    text = all_logs(["alternatives.log"], rotated_only=rot) or all_logs(["alternatives.log"])
    hits = []
    for l in text.splitlines():
        m = re.search(r"link group (\S+) updated to point to (/\S+)", l) or \
            re.search(r"--(?:set|install)\s+(?:/\S+\s+)?(\S+)\s+(/\S+)", l)
        if m:
            hits.append((m.group(1), m.group(2)))
    if not hits:
        return [], "no alternatives change in the log"
    qw = set(re.findall(r"[a-z][a-z0-9.-]+", q.lower()))
    grp = [h for h in hits if h[0].lower() in qw or h[0].split(".")[0].lower() in qw]
    hits = grp or hits
    if re.search(r"no (debian |ubuntu |mint )?package|not (from|in|provided by) (a|any) package|unpackaged", q, re.I):
        hits = [h for h in hits if not is_pkg_path(h[1])] or hits
    return sorted({t for _, t in hits}), f"alternatives changes: {hits[:6]}"


def mail_client_hosts(homes):
    """(host, file) for outgoing mail servers set up in mail programs: Thunderbird prefs.js, Evolution sources,
    mutt/neomutt smtp_url, msmtp/ssmtp-style host lines. Identity addresses are returned with kind "id"."""
    out, ids = [], []
    for h in homes:
        for f in glob.glob(h + "/.thunderbird/*/prefs.js") + glob.glob(h + "/.mozilla-thunderbird/*/prefs.js") + glob.glob(h + "/snap/thunderbird/common/.thunderbird/*/prefs.js"):
            t = open(f, errors="replace").read()
            out += [(m, f) for m in re.findall(r"user_pref\(\"mail\.smtpserver\.[^\"]+\.hostname\",\s*\"([^\"]+)\"", t)]
            ids += re.findall(r"user_pref\(\"mail\.identity\.[^\"]+\.useremail\",\s*\"([^\"]+)\"", t)
        for f in glob.glob(h + "/.config/evolution/sources/*.source"):
            t = open(f, errors="replace").read()
            if re.search(r"^\[Mail Transport\]", t, re.M):
                out += [(m, f) for m in re.findall(r"^Host=(\S+)", t, re.M)]
            ids += re.findall(r"^Address=(\S+@\S+)", t, re.M)
        for f in [h + "/.muttrc", h + "/.mutt/muttrc", h + "/.config/mutt/muttrc", h + "/.neomuttrc", h + "/.config/neomutt/neomuttrc"]:
            if os.path.isfile(f):
                t = open(f, errors="replace").read()
                out += [(m, f) for m in re.findall(r"smtp_url\s*=\s*[\"']?smtps?://(?:[^@/\s\"']+@)?([^:/\s\"']+)", t)]
                ids += re.findall(r"set\s+from\s*=\s*[\"']?[^\"'\n]*?([\w.+-]+@[\w.-]+)", t)
        for f in [h + "/.msmtprc", h + "/.config/msmtp/config", h + "/.mailrc"]:
            if os.path.isfile(f):
                t = open(f, errors="replace").read()
                out += [(m, f) for m in re.findall(r"^\s*host\s+(\S+)", t, re.M)]
                out += [(m, f) for m in re.findall(r"smtp=smtps?://(?:[^@/\s]+@)?([^:/\s]+)", t)]
                ids += re.findall(r"^\s*from\s+(\S+@\S+)", t, re.M)
    return out, ids


def s_mail_smtp_host(q):
    """The outgoing mail server a mail program in the named account's home sends through; with "a second" /
    "not the organisation's" -> the one whose domain is not the account's own mail domain."""
    homes = named_homes(q) or home_dirs()
    hosts, ids = mail_client_hosts(homes)
    if not hosts:
        return [], "no outgoing mail server in a mail program's settings"
    vals = sorted({h.lower() for h, _ in hosts})
    if len(vals) > 1 and re.search(r"\b(second|another|other|extra|not the|outside|foreign)\b", q, re.I):
        reg = lambda x: ".".join(x.lower().rsplit("@", 1)[-1].split(".")[-2:])
        own = collections.Counter(reg(i) for i in ids) or collections.Counter(reg(h) for h in vals)
        top = own.most_common(1)[0][0]
        vals = [h for h in vals if reg(h) != top] or vals
    return vals, f"outgoing mail servers: {sorted({(h, os.path.basename(f)) for h, f in hosts})[:6]}"


def s_known_hosts_ip(q):
    """An address the named account's SSH client remembers (known_hosts): one outside the network the question
    gives (CIDR), otherwise one that is not private."""
    homes = named_homes(q) or home_dirs()
    ips = []
    for h in homes:
        for f in [h + "/.ssh/known_hosts", h + "/.ssh/known_hosts.old", h + "/.ssh/known_hosts2"]:
            if not os.path.isfile(f):
                continue
            for l in open(f, errors="replace").read().splitlines():
                if not l.strip() or l.startswith(("#", "|")):
                    continue
                first = l.split()[0] if not l.startswith("@") else (l.split()[1] if len(l.split()) > 1 else "")
                for part in first.split(","):
                    part = re.sub(r"^\[([^\]]+)\](?::\d+)?$", r"\1", part)
                    try:
                        ips.append(str(ipaddress.ip_address(part)))
                    except ValueError:
                        continue
    if not ips:
        return [], "no plain address in known_hosts"
    net = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", q)
    if net and re.search(r"\b(outside|not (in|on|part of)|beyond|foreign)\b", q, re.I):
        n = ipaddress.ip_network(net.group(1), strict=False)
        ips = [i for i in ips if ipaddress.ip_address(i).version != n.version or ipaddress.ip_address(i) not in n]
    elif re.search(r"\b(outside|external|internet|public)\b", q, re.I):
        ips = [i for i in ips if not ipaddress.ip_address(i).is_private] or ips
    return sorted(set(ips)), f"known_hosts addresses: {sorted(set(ips))[:6]}"


def radicale_config_text():
    t = ""
    for f in ["/etc/radicale/config", "/usr/local/etc/radicale/config", "/etc/radicale/config.d"]:
        if os.path.isfile(f):
            t += open(f, errors="replace").read() + "\n"
    for h in home_dirs():
        if os.path.isfile(h + "/.config/radicale/config"):
            t += open(h + "/.config/radicale/config", errors="replace").read() + "\n"
    return t


def s_radicale_hook(q):
    """The command Radicale runs after each change ([storage] hook), or the program at its start."""
    t = radicale_config_text()
    hooks = [m.group(1).strip() for m in re.finditer(r"^\s*hook\s*=\s*(\S.*)$", t, re.M)]
    hooks = [h for h in hooks if h]
    if not hooks:
        return [], "no storage hook in Radicale's config"
    if re.search(r"\b(executable|program|binary|script)\b", q, re.I) or re.search(r"EXAMPLE:\s*/", q):
        progs = []
        for h in hooks:
            toks = h.split()
            p = toks[0] if toks else ""
            if os.path.basename(p) in ("sh", "bash", "dash", "env") and len(toks) > 1:
                p = next((x.strip("'\"") for x in toks[1:] if x.strip("'\"").startswith("/")), p)
            progs.append(p)
        return sorted(set(progs)), f"Radicale hook: {hooks[:2]}"
    return sorted(set(hooks)), f"Radicale hook: {hooks[:2]}"



def s_sieve_redirect(q):
    """Where a user's Sieve script sends mail (redirect / redirect :copy "address"), for the account the question names."""
    homes = named_homes(q) or home_dirs()
    files = []
    for h in homes:
        files += [h + "/.dovecot.sieve"] + glob.glob(h + "/sieve/*.sieve") + glob.glob(h + "/.sieve/*.sieve") + glob.glob(h + "/Maildir/sieve/*.sieve")
    users = [os.path.basename(h) for h in homes]
    for d in ["/var/lib/dovecot/sieve", "/usr/local/etc/dovecot/sieve", "/etc/dovecot/sieve", "/var/vmail", "/var/mail/sieve"]:
        files += [f for f in glob.glob(d + "/**/*.sieve", recursive=True) if not named_homes(q) or any("/" + u + "/" in f or os.path.basename(f).startswith(u) for u in users)]
    addrs = []
    for f in files:
        if not os.path.isfile(f):
            continue
        t = open(f, errors="replace").read()
        addrs += re.findall(r'\bredirect\b(?:\s+:\w+)*\s+"([^"]+@[^"]+)"', t, re.I)
    return sorted({a.lower() for a in addrs}), f"Sieve redirects in {len([f for f in files if os.path.isfile(f)])} script(s): {addrs[:4]}"


def s_pw_userlog(q):
    """FreeBSD pw(8) keeps /var/log/userlog: "DATE TIME [caller:usermod] name:*:uid:gid:...". The account given the
    user ID the question names (0 -> not root or toor), at night first when the question says so."""
    text = logs(["/var/log/userlog", "/var/log/userlog.*"])
    want = re.search(r"\buser ID (\d+)|\bUID (\d+)", q, re.I)
    uid = (want.group(1) or want.group(2)) if want else "0"
    hits = []
    for l in text.splitlines():
        m = re.search(r"(\d{2}):\d{2}:\d{2}\s+\[[^\]:]+:(?:user)?(?:mod|add)\]\s+([^:\s]+):[^:]*:(\d+):", l)
        if m and m.group(3) == uid and not (uid == "0" and m.group(2) in ("root", "toor")):
            hits.append((int(m.group(1)), m.group(2)))
    if not hits:
        return [], f"no pw log line giving user ID {uid}"
    if re.search(r"\b(night|overnight|small hours|after midnight)\b", q, re.I):
        hits = [h for h in hits if h[0] >= 21 or h[0] < 6] or hits
    return sorted({n for _, n in hits}), f"pw log: user ID {uid} given to {sorted({n for _, n in hits})}"


def s_log_password_account(q):
    """An account whose typed password a mail server logged (Dovecot auth_verbose_passwords / auth_debug_passwords):
    "(given password: ...)", "password=...", or a PLAIN response in base64 ("\0user\0password")."""
    rot = bool(re.search(r"\b(previous|older|rotated|compressed|old)\b", q, re.I))
    text = all_logs(["maillog", "mail.log", "mail.info", "mail.err", "dovecot.log", "dovecot-info.log", "dovecot/*.log"], rotated_only=rot) or \
        all_logs(["maillog", "mail.log", "dovecot.log"])
    users = []
    for l in text.splitlines():
        m = re.search(r"\b[\w-]+\(([^,()\s]+)(?:,[^)]*)?\):[^\n]*?(?:given password|password=|Password mismatch \(given)", l, re.I)
        if m:
            users.append(m.group(1))
            continue
        m = re.search(r"\bresp=([A-Za-z0-9+/=]{8,})", l)
        if m and re.search(r"\bPLAIN\b|\bplain\b", l):
            try:
                parts = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).split(b"\0")
                if len(parts) >= 3 and parts[1]:
                    users.append(parts[1].decode(errors="replace"))
            except (binascii.Error, ValueError):
                pass
    if re.search(r"\bfail", q, re.I):
        fails = [u for l in text.splitlines() if re.search(r"mismatch|fail|invalid", l, re.I)
                 for m in [re.search(r"\b[\w-]+\(([^,()\s]+)", l)] if m and m.group(1) in users for u in [m.group(1)]]
        users = fails or users
    return sorted(set(users)), f"logged passwords for {sorted(set(users))[:6]}" if users else "no password written into a mail log"


def s_dovecot_include(q):
    """The extra settings file Dovecot's config reads from somewhere unusual (!include / !include_try outside the
    config folder, or a hidden file)."""
    out = []
    for d in ["/etc/dovecot", "/usr/local/etc/dovecot"]:
        for f in glob.glob(d + "/**/*", recursive=True):
            if not os.path.isfile(f):
                continue
            for l in open(f, errors="replace").read().splitlines():
                m = re.match(r"\s*!include(?:_try)?\s+\"?([^\"\s]+)", l)
                if not m:
                    continue
                t = m.group(1) if m.group(1).startswith("/") else os.path.join(os.path.dirname(f), m.group(1))
                if not t.startswith(d + "/") or re.search(r"/\.[^/]+", t[len(d):]):
                    if not t.startswith(("/usr/share/dovecot/", "/usr/local/share/dovecot/")):
                        out.append(t)
    return sorted(set(out)), f"Dovecot includes outside its folder: {sorted(set(out))[:4]}"


def s_device_perm(q):
    """The device a boot-time device setting opens to every user: FreeBSD devfs.conf "perm DEV MODE" /
    devfs.rules "add path DEV mode MODE", Linux udev rules MODE="0666" (others may read/write)."""
    devs = []
    for f in ["/etc/devfs.conf"]:
        if os.path.isfile(f):
            for l in open(f, errors="replace").read().splitlines():
                m = re.match(r"\s*perm\s+(\S+)\s+0?([0-7]{3})\b", l)
                if m and int(m.group(2)[-1]) & 6:
                    devs.append(m.group(1))
    for f in ["/etc/devfs.rules"]:
        if os.path.isfile(f):
            for l in open(f, errors="replace").read().splitlines():
                m = re.search(r"\badd\b.*\bpath\s+['\"]?([^'\"\s]+)['\"]?.*\bmode\s+0?([0-7]{3})\b", l)
                if m and not l.lstrip().startswith("#") and int(m.group(2)[-1]) & 6:
                    devs.append(m.group(1))
    for f in glob.glob("/etc/udev/rules.d/*.rules"):
        for l in open(f, errors="replace").read().splitlines():
            if l.lstrip().startswith("#"):
                continue
            mm = re.search(r'MODE\s*:?=\s*"0?([0-7]{3})"', l)
            k = re.search(r'KERNEL\s*==\s*"([^"]+)"', l)
            if mm and k and int(mm.group(1)[-1]) & 6:
                devs.append(k.group(1))
    clean = sorted({re.sub(r"[\d*?\[\]]+$", "", d) or d for d in devs})
    return clean, f"device permissions opened: {sorted(set(devs))[:6]}"


def s_prosody_store_link(q):
    """A link in a message Prosody keeps in its data store (offline messages, archives): /var/lib/prosody/<host with
    dots as %2e>/offline/*.list|*.dat. The host of the link, or the whole URL when asked."""
    files = []
    for d in ["/var/lib/prosody", "/var/db/prosody", "/usr/local/var/lib/prosody"]:
        files += [f for f in glob.glob(d + "/**/*", recursive=True) if os.path.isfile(f)]
    if re.search(r"\boffline\b|undelivered|while .{0,20}away|was offline", q, re.I):
        files = [f for f in files if "/offline/" in f] or files
    urls = []
    for f in files:
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        t = t.replace("&amp;", "&")
        urls += re.findall(r"https?://[^\s\"'<>\\\]]+", t)
    if not urls:
        return [], f"no link in {len(files)} Prosody store file(s)"
    if re.search(r"\b(URL|full address|link itself)\b", q) and not re.search(r"\bhost\b", q, re.I):
        return sorted(set(urls)), f"links in Prosody's store: {urls[:4]}"
    hosts = sorted({urllib.parse.urlparse(u).hostname for u in urls if urllib.parse.urlparse(u).hostname})
    return hosts, f"links in Prosody's store: {urls[:4]}"


def xmpp_accounts(homes):
    """(jid, server, file) for chat accounts in XMPP clients: Pidgin accounts.xml, Gajim, Psi+, Dino, Profanity."""
    out = []
    for h in homes:
        f = h + "/.purple/accounts.xml"
        if os.path.isfile(f):
            t = open(f, errors="replace").read()
            for acc in re.findall(r"<account>(.*?)</account>", t, re.S):
                if "prpl-jabber" not in acc and "xmpp" not in acc.lower():
                    continue
                m = re.search(r"<name>([^<]+)</name>", acc)
                cs = re.search(r"<setting name=['\"]connect_server['\"][^>]*>([^<]+)<", acc)
                if m:
                    jid = m.group(1).split("/")[0]
                    out.append((jid, (cs.group(1) if cs else jid.split("@")[-1]).strip(), f))
        for f in glob.glob(h + "/.config/gajim/*.ini") + glob.glob(h + "/.config/gajim/config") + glob.glob(h + "/.local/share/gajim/*.ini") + \
                 glob.glob(h + "/.local/share/profanity/accounts") + glob.glob(h + "/.config/psi*/profiles/*/accounts.xml"):
            t = open(f, errors="replace").read()
            for m in re.finditer(r"\b(?:jid|name)\s*[=>]\s*([\w.+-]+@[\w.-]+\.[a-z]{2,})", t, re.I):
                out.append((m.group(1), m.group(1).split("@")[1], f))
            for m in re.finditer(r"\b(?:hostname|server|custom_host|host)\s*[=>]\s*([\w.-]+\.[a-z]{2,})", t, re.I):
                out.append(("", m.group(1), f))
    return out


def s_xmpp_account_server(q):
    """The server of a chat (XMPP) account in the named account's client; "outside"/"second" -> not the usual domain."""
    homes = named_homes(q) or home_dirs()
    accs = xmpp_accounts(homes)
    if not accs:
        return [], "no XMPP account in a chat client's settings"
    servers = sorted({sv.lower() for _, sv, _ in accs})
    if len(servers) > 1 and re.search(r"\b(second|another|other|outside|external|not the)\b", q, re.I):
        reg = lambda x: ".".join(x.split(".")[-2:])
        local = collections.Counter(reg(sv) for sv in servers)
        for f in glob.glob("/etc/prosody/conf.d/*.lua") + glob.glob("/etc/prosody/prosody.cfg.lua") + glob.glob("/etc/ejabberd/*.yml"):
            for vh in re.findall(r"VirtualHost\s+[\"']([^\"']+)[\"']", open(f, errors="replace").read()):
                # Only a domain one of the accounts uses counts: a stock VirtualHost "localhost" says nothing.
                if reg(vh.lower()) in local:
                    local[reg(vh.lower())] += 10
        top = local.most_common(1)[0][0]
        servers = [sv for sv in servers if reg(sv) != top] or servers
    return servers, f"XMPP accounts: {[(j, sv) for j, sv, _ in accs][:6]}"


def s_nm_pac_host(q):
    """The host serving the proxy auto-config script (pac-url) of a saved NetworkManager connection (Wi-Fi first)."""
    hits = []
    for f in glob.glob("/etc/NetworkManager/system-connections/*") + glob.glob("/run/NetworkManager/system-connections/*"):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        m = re.search(r"^\s*pac-url\s*=\s*(\S+)", t, re.M)
        if m:
            hits.append((bool(re.search(r"^\s*type\s*=\s*(wifi|802-11-wireless)", t, re.M)), m.group(1), f))
    if re.search(r"\bwi-?fi|wireless\b", q, re.I):
        hits = [h for h in hits if h[0]] or hits
    if not hits:
        return [], "no saved connection with a pac-url"
    if re.search(r"\b(URL|address of the script)\b", q) and not re.search(r"\bhost\b", q, re.I):
        return sorted({u for _, u, _ in hits}), f"pac-url: {[u for _, u, _ in hits]}"
    return sorted({urllib.parse.urlparse(u).hostname or u for _, u, _ in hits}), f"pac-url: {[u for _, u, _ in hits]}"


def s_bookmark_remote(q):
    """A file manager sidebar bookmark to another machine (~/.config/gtk-3.0/bookmarks, ~/.gtk-bookmarks):
    the account it logs in with, its host, or the whole location, as the question asks."""
    homes = named_homes(q) or home_dirs()
    locs = []
    for h in homes:
        for f in [h + "/.config/gtk-3.0/bookmarks", h + "/.gtk-bookmarks", h + "/.config/gtk-4.0/bookmarks", h + "/.local/share/user-places.xbel"]:
            if os.path.isfile(f):
                t = open(f, errors="replace").read()
                locs += re.findall(r"\b((?:sftp|ssh|smb|ftp|ftps|dav|davs|nfs|afp)://[^\s\"<>]+)", t)
    if not locs:
        return [], "no bookmark to another machine"
    parsed = [urllib.parse.urlparse(u) for u in locs]
    if re.search(r"\b(account|user ?name|log(s)? in (with|as))\b", q, re.I):
        return sorted({unquote(p.username) for p in parsed if p.username}), f"remote bookmarks: {locs[:4]}"
    if re.search(r"\b(host|machine|server)\b", q, re.I) and not re.search(r"\bfolder|path\b", q, re.I):
        return sorted({p.hostname for p in parsed if p.hostname}), f"remote bookmarks: {locs[:4]}"
    return sorted(set(locs)), f"remote bookmarks: {locs[:4]}"


def s_flatpak_remote_url(q):
    """A Flatpak source besides Flathub: .flatpakrepo files (Url=) in /etc/flatpak/remotes.d, users' downloads and
    homes, and remotes in /var/lib/flatpak/repo/config and ~/.local/share/flatpak/repo/config."""
    urls = []
    files = glob.glob("/etc/flatpak/remotes.d/*") + glob.glob("/usr/share/flatpak/remotes.d/*")
    for h in home_dirs():
        files += glob.glob(h + "/**/*.flatpakrepo", recursive=True)[:50]
    files += glob.glob("/opt/**/*.flatpakrepo", recursive=True)[:20] + glob.glob("/srv/**/*.flatpakrepo", recursive=True)[:20]
    for f in files:
        try:
            urls += re.findall(r"^\s*Url\s*=\s*(\S+)", open(f, errors="replace").read(), re.M)
        except OSError:
            pass
    for f in ["/var/lib/flatpak/repo/config"] + [h + "/.local/share/flatpak/repo/config" for h in home_dirs()]:
        if os.path.isfile(f):
            urls += re.findall(r"^\s*url\s*=\s*(\S+)", open(f, errors="replace").read(), re.M)
    urls = [u for u in urls if "flathub.org" not in u and "dl.flathub" not in u]
    if re.search(r"\.flatpakrepo\b", q):
        fr = []
        for f in files:
            if f.endswith(".flatpakrepo") or "/remotes.d/" in f:
                try:
                    fr += re.findall(r"^\s*Url\s*=\s*(\S+)", open(f, errors="replace").read(), re.M)
                except OSError:
                    pass
        urls = [u for u in fr if "flathub" not in u] or urls
    return sorted(set(urls)), f"non-Flathub Flatpak sources: {sorted(set(urls))[:4]}"


def s_screensaver_nopass(q):
    """The account a screensaver's PAM file lets unlock without a password: pam_succeed_if user = X (or user in A:B),
    pam_listfile allow, or pam_permit for one user, in /etc/pam.d/*screensaver* / *lock*."""
    names = []
    for f in glob.glob("/etc/pam.d/*screensaver*") + glob.glob("/etc/pam.d/*lock*") + glob.glob("/etc/pam.d/*-unlock*"):
        for l in open(f, errors="replace").read().splitlines():
            if l.lstrip().startswith("#") or not re.match(r"\s*auth\b", l):
                continue
            if re.search(r"\bsufficient\b|\[success=done[^\]]*\]", l) and "pam_succeed_if" in l:
                m = re.search(r"\buser\s+(?:=|eq)\s+(\S+)", l) or re.search(r"\buser\s+in\s+(\S+)", l)
                if m:
                    names += m.group(1).split(":")
            if "pam_listfile" in l and "sense=allow" in l and re.search(r"\bsufficient\b", l):
                m = re.search(r"\bfile=(\S+)", l)
                if m and os.path.isfile(m.group(1)):
                    names += [x.strip() for x in open(m.group(1), errors="replace").read().split() if x.strip()]
    return sorted(set(names)), f"screensaver PAM lets in without a password: {sorted(set(names))}" if names else "no screensaver PAM rule lets an account in without a password"


ARCHIVE_RE = r"\.(?:tar(?:\.(?:gz|bz2|xz|zst))?|tgz|tbz2?|txz|zip|7z|rar|gz|bz2|xz|zst|cpio)$"


def s_monitor_agent_cmd(q):
    """A command a monitoring agent ran on request (Zabbix "Executing command", "system.run[...]"; NRPE "Running
    command"), from its log, rotated logs first when asked. Answers the archive it made, the program, or the command."""
    rot = bool(re.search(r"\b(previous|older|rotated|compressed|old)\b", q, re.I))
    globs = []
    for n in ["zabbix/zabbix_agentd.log", "zabbix/zabbix_agent2.log", "zabbix-agent/zabbix_agentd.log", "zabbix_agentd.log",
              "nagios/nrpe.log", "nrpe.log", "zabbix-agent2/zabbix_agent2.log"]:
        globs += [f"/var/log/{n}.*"] if rot else [f"/var/log/{n}", f"/var/log/{n}.*"]
    text = logs(globs) or (logs([g.replace(".*", "") for g in globs]) if rot else "")
    cmds = []
    for l in text.splitlines():
        m = re.search(r"(?:Executing command|executing command|Running command|run command)[:\s]+['\"]?(.+?)['\"]?\s*$", l) or \
            re.search(r"system\.run\[\s*\"?(.+?)\"?\s*(?:,\s*\w+)?\]", l)
        if m:
            cmds.append(m.group(1).strip().strip("'\""))
    if not cmds:
        return [], "no command in the monitoring agent's log"
    if re.search(r"\b(archive|tarball|zip|compressed file)\b", q, re.I):
        out = []
        for c in cmds:
            toks = re.findall(r"(?:^|\s)(?:-[a-zA-Z]*f\s*)?(/[^\s'\";|&]+)", c)
            out += [t for t in toks if re.search(ARCHIVE_RE, t, re.I)]
        return sorted(set(out)), f"agent commands: {cmds[:4]}"
    if re.search(r"\bwhich program\b|\bprogram\b.{0,40}\brun\b", q, re.I):
        return sorted({c.split()[0] for c in cmds}), f"agent commands: {cmds[:4]}"
    return sorted(set(cmds)), f"agent commands: {cmds[:4]}"


def s_crash_report_dir(q):
    """The folder of the program a crash report names (apport /var/crash/*.crash "ExecutablePath:", systemd-coredump
    "Executable:", FreeBSD *.core names). Program names the question gives are preferred."""
    paths = []
    for f in glob.glob("/var/crash/*.crash") + glob.glob("/var/crash/*/*.crash") + glob.glob("/var/lib/apport/coredump/*"):
        try:
            t = open(f, errors="replace").read(200000)
        except OSError:
            continue
        m = re.search(r"^ExecutablePath:\s*(\S+)", t, re.M) or re.search(r"^\s*Executable:\s*(\S+)", t, re.M)
        if m:
            paths.append(m.group(1))
    for l in journal("-t systemd-coredump").splitlines():
        m = re.search(r"Process \d+ \(([^)]+)\).*?dumped core", l)
        e = re.search(r"Executable:\s*(\S+)", l)
        if e:
            paths.append(e.group(1))
    paths = [p for p in paths if not is_pkg_path(p)] or paths
    if not paths:
        return [], "no crash report with a program path"
    if re.search(r"\b(folder|directory)\b", q, re.I):
        return sorted({os.path.dirname(p) for p in paths}), f"crashed programs: {paths[:4]}"
    return sorted(set(paths)), f"crashed programs: {paths[:4]}"


def firefox_profiles(home):
    """The folders of Firefox profiles under a home: the old place, the one new versions use, the snap's and the flatpak's."""
    out = []
    for d in ("", "snap/firefox/common/", ".var/app/org.mozilla.firefox/"):
        for p in (".mozilla/firefox", ".mozilla/firefox-esr", ".config/mozilla/firefox", "config/mozilla/firefox"):
            out += glob.glob(os.path.join(home, d + p, "*", ""))
    return out


def s_browser_protocol_handler(q):
    """The web site a browser profile hands a link type to (Firefox handlers.json "mailto"/"webcal"/... uriTemplate,
    or prefs gecko.handlerService / network.protocol-handler). Host by default, the template when a URL is asked."""
    scheme = (re.search(r"\b(mailto|webcal|irc|ircs|news|tel|sms|magnet|ftp)\b", q, re.I) or re.search(r"\b(e-?mail)\b", q, re.I))
    sch = scheme.group(1).lower() if scheme else "mailto"
    sch = "mailto" if sch.startswith("e") else sch
    homes = named_homes(q) or home_dirs()
    urls = []
    for h in homes:
        for prof in firefox_profiles(h) + glob.glob(h + "/.thunderbird/*/"):
            f = prof + "handlers.json"
            if os.path.isfile(f):
                try:
                    d = json.load(open(f, errors="replace"))
                    for hd in (d.get("schemes", {}).get(sch, {}).get("handlers") or []):
                        if isinstance(hd, dict) and hd.get("uriTemplate"):
                            urls.append(hd["uriTemplate"])
                except (ValueError, AttributeError):
                    pass
            for pf in [prof + "prefs.js", prof + "user.js"]:
                if os.path.isfile(pf):
                    t = open(pf, errors="replace").read()
                    urls += re.findall(r'"(?:gecko\.handlerService\.schemes\.' + sch + r'\.\d+\.uriTemplate|network\.protocol-handler\.app\.' + sch + r')"\s*,\s*"([^"]+)"', t)
    if not urls:
        return [], f"no {sch} handler in a browser profile"
    if re.search(r"\b(URL|address of the page|full address)\b", q) and not re.search(r"\bhost\b", q, re.I):
        return sorted(set(urls)), f"{sch} handlers: {urls[:4]}"
    return sorted({urllib.parse.urlparse(u).hostname or u for u in urls}), f"{sch} handlers: {urls[:4]}"


def s_office_macro_prog(q):
    """The program a LibreOffice Basic macro starts (Shell("prog", ...) in ~/.config/libreoffice/*/user/basic/*/*.xba,
    the same in documents' Basic folders under the user's home)."""
    homes = named_homes(q) or home_dirs()
    progs = []
    for h in homes:
        files = glob.glob(h + "/.config/libreoffice/*/user/basic/*/*.xba") + glob.glob(h + "/.openoffice*/*/user/basic/*/*.xba")
        for f in files:
            t = chr_plain(html.unescape(open(f, errors="replace").read()))
            progs += re.findall(r'\bShell\s*\(\s*"([^"]+)"', t, re.I)
            progs += [m.split()[0] for m in re.findall(r'\bShell\s*\(\s*"([^"]+)"', t, re.I) if " " in m]
    progs = [p.split()[0] for p in progs]
    return sorted(set(progs)), f"macro programs: {sorted(set(progs))[:4]}" if progs else "no Shell() call in a Basic macro"


def mail_filter_forwards(homes):
    """(address, file) for mail client filters that forward, redirect or copy to an address: Thunderbird
    msgFilterRules.dat (action Forward / Reply... actionValue), Evolution filters.xml, Claws matcherrc, Sylpheed."""
    out = []
    for h in homes:
        for f in glob.glob(h + "/.thunderbird/*/*/*/msgFilterRules.dat") + glob.glob(h + "/.thunderbird/*/Mail/*/msgFilterRules.dat") + \
                glob.glob(h + "/.thunderbird/*/ImapMail/*/msgFilterRules.dat") + glob.glob(h + "/.icedove/*/*/*/msgFilterRules.dat"):
            t = open(f, errors="replace").read()
            for m in re.finditer(r'action="(Forward|Redirect|Copy to folder|Reply)"\s*\n\s*actionValue="([^"]+)"', t):
                if "@" in m.group(2):
                    out.append((m.group(2), f))
        for f in glob.glob(h + "/.config/evolution/mail/filters.xml") + glob.glob(h + "/.evolution/mail/filters.xml"):
            t = html.unescape(open(f, errors="replace").read())
            for m in re.finditer(r'<part name="(?:forward|redirect)[^"]*">.*?<value[^>]*>\s*(?:<address>)?\s*([^<\s]+@[^<\s]+)', t, re.S):
                out.append((m.group(1), f))
        for f in glob.glob(h + "/.claws-mail/matcherrc") + glob.glob(h + "/.sylpheed*/filter.xml"):
            t = open(f, errors="replace").read()
            out += [(a, f) for a in re.findall(r'\b(?:forward|redirect|forward_as_attachment)\s+\d*\s*"?([\w.+-]+@[\w.-]+)', t, re.I)]
    return out


def s_mail_filter_forward(q):
    """The address a mail client's message filter forwards or copies mail to; "outside" -> not the local domain."""
    homes = named_homes(q) or home_dirs()
    got = mail_filter_forwards(homes)
    addrs = sorted({a.lower() for a, _ in got})
    if not addrs:
        return [], "no forwarding filter in a mail client"
    if len(addrs) > 1 and re.search(r"\b(outside|external|not the|another domain)\b", q, re.I):
        reg = lambda x: ".".join(x.lower().split(".")[-2:])
        # Local: the mail server folders the filter files sit in (Thunderbird ImapMail/<server>), local-only TLDs,
        # then the most common domain.
        local = {reg(p) for _, f in got for p in re.findall(r"/(?:ImapMail|Mail)/([^/]+)/", f)}
        local |= {reg(a.split("@")[1]) for a in addrs if re.search(r"\.(lan|local|internal|corp|home|localdomain)$", a)}
        if not local:
            local = {collections.Counter(reg(a.split("@")[1]) for a in addrs).most_common(1)[0][0]}
        addrs = [a for a in addrs if reg(a.split("@")[1]) not in local] or addrs
    return addrs, f"mail filter forwards: {addrs[:4]}"


def s_avahi_service_port(q):
    """The port (or type, or name) an Avahi service file announces; with "never set up"/"unknown", files no package
    installed first (/etc/avahi/services/*.service, /usr/local/etc/avahi/services)."""
    if re.search(r"\b(lines?|logs?|logged|tagged|journal)\b", q, re.I):
        return [], "a question about log lines, not about a service file"
    files = glob.glob("/etc/avahi/services/*.service") + glob.glob("/usr/local/etc/avahi/services/*.service")
    if not files:
        return [], "no Avahi service file"
    if re.search(r"\b(never set up|not set up|unknown|nobody|did not|didn't|planted|odd|extra|added)\b", q, re.I):
        files = [f for f in files if not is_pkg_path(f)] or files
    ports, types, names = [], [], []
    for f in files:
        t = open(f, errors="replace").read()
        ports += re.findall(r"<port>\s*(\d+)\s*</port>", t)
        types += re.findall(r"<type>\s*([^<\s]+)\s*</type>", t)
        names += re.findall(r"<name[^>]*>\s*([^<]+?)\s*</name>", t)
    if re.search(r"\bport\b", q, re.I):
        return sorted(set(ports)), f"Avahi services: ports {ports[:4]} types {types[:4]}"
    if re.search(r"\btype\b", q, re.I):
        return sorted(set(types)), f"Avahi services: types {types[:4]}"
    return sorted(set(names)), f"Avahi services: names {names[:4]}"


def burp_dirs():
    out = []
    for f in ["/etc/burp/burp-server.conf", "/usr/local/etc/burp/burp-server.conf"]:
        if os.path.isfile(f):
            out += re.findall(r"^\s*directory\s*=\s*(\S+)", open(f, errors="replace").read(), re.M)
    return [d for d in out if os.path.isdir(d)] or [d for d in ["/var/spool/burp", "/var/lib/burp", "/var/db/burp"] if os.path.isdir(d)]


def s_burp_restore_log(q):
    """A file a burp restore log (restorelog/restorelog.gz in a client's backup folder) shows being restored. The client
    the question names is preferred; Windows-style paths too."""
    m = re.search(r"\b(?:for|of)\s+([A-Za-z0-9][\w.-]*)['’]?s?\b", q)
    names = re.findall(r"\b([a-z0-9][\w-]*-(?:pc|laptop|desk|server|srv|client))\b", q, re.I)
    files = []
    for d in burp_dirs():
        files += glob.glob(d + "/*/*/restorelog*") + glob.glob(d + "/*/*/log*") + glob.glob(d + "/*/restorelog*")
    if names:
        files = [f for f in files if any("/" + n + "/" in f for n in names)] or files
    paths = []
    for f in files:
        t = logs([f])
        if "restore" not in t.lower() and "restorelog" not in f:
            continue
        for l in t.splitlines():
            if re.search(r"restor", l, re.I) or "restorelog" in f:
                paths += re.findall(r"([A-Za-z]:[\\/][^\s'\"]+|/(?:home|srv|etc|var|root|Users)/[^\s'\"]+)", l)
    paths = [p for p in paths if not p.endswith(("/", "\\"))]
    return sorted(set(paths)), f"restored files: {sorted(set(paths))[:4]}" if paths else "no restore log with a file path"


def burp_conf_values(key):
    """(value, file) of a burp server setting in burp-server.conf and the client config folder."""
    out = []
    for base in ["/etc/burp", "/usr/local/etc/burp"]:
        for f in [base + "/burp-server.conf"] + glob.glob(base + "/clientconfdir/*") + glob.glob(base + "/clientconfdir/incexc/*"):
            if not os.path.isfile(f):
                continue
            for mm in re.finditer(r"^\s*" + key + r"\s*=\s*(.+?)\s*$", open(f, errors="replace").read(), re.M):
                out.append((mm.group(1), f))
    return out


def s_burp_restore_client(q):
    """The client a burp restore_client line lets restore another client's files."""
    got = burp_conf_values("restore_client")
    vals = sorted({v.strip() for v, _ in got for v in v.split(",") if v.strip()})
    return vals, f"restore_client: {[(v, os.path.basename(f)) for v, f in got][:4]}" if got else "no restore_client line"


def s_burp_script(q):
    """The program burp runs as a server or client script (server_script_post / _pre, notify_success_script, ...)."""
    keys = "server_script_post|server_script_pre|server_script|notify_success_script|notify_failure_script|timer_script|backup_script_post|backup_script_pre|restore_script_post|restore_script_pre"
    if re.search(r"\bafter\b", q, re.I):
        keys = "server_script_post|backup_script_post|restore_script_post|notify_success_script"
    elif re.search(r"\bbefore\b", q, re.I):
        keys = "server_script_pre|backup_script_pre|restore_script_pre"
    got = burp_conf_values("(?:" + keys + ")")
    vals = [v.split()[0] for v, _ in got]
    unk = [v for v in vals if not is_pkg_path(v)]
    vals = unk or vals
    return sorted(set(vals)), f"burp scripts: {vals[:4]}" if vals else "no burp script setting"


def s_systemd_default_env(q):
    """A variable systemd hands every service (DefaultEnvironment= in system.conf, system.conf.d, user.conf):
    its value (the file BASH_ENV/ENV makes shells read when asked for a file), or its name."""
    pairs = []
    for f in ["/etc/systemd/system.conf", "/etc/systemd/user.conf"] + glob.glob("/etc/systemd/system.conf.d/*.conf") + \
            glob.glob("/etc/systemd/user.conf.d/*.conf") + glob.glob("/usr/lib/systemd/system.conf.d/*.conf") + \
            glob.glob("/run/systemd/system.conf.d/*.conf"):
        if not os.path.isfile(f):
            continue
        for l in open(f, errors="replace").read().splitlines():
            m = re.match(r"\s*DefaultEnvironment\s*=\s*(.+)$", l)
            if m:
                for a in shlex.split(m.group(1)):
                    if "=" in a:
                        pairs.append(tuple(a.split("=", 1)))
    if not pairs:
        return [], "no DefaultEnvironment setting"
    if re.search(r"\b(file|read first|path)\b", q, re.I):
        sh_vars = [v for k, v in pairs if k in ("BASH_ENV", "ENV", "ZDOTDIR", "PYTHONSTARTUP", "LD_PRELOAD", "PERL5OPT")] or [v for _, v in pairs]
        return sorted(set(sh_vars)), f"DefaultEnvironment: {pairs[:4]}"
    if re.search(r"\b(name|which variable)\b", q, re.I):
        return sorted({k for k, _ in pairs}), f"DefaultEnvironment: {pairs[:4]}"
    return sorted({f"{k}={v}" for k, v in pairs}), f"DefaultEnvironment: {pairs[:4]}"


def s_dhcp_lease_server(q):
    """The DHCP server of a kept lease (NetworkManager internal *.lease SERVER_ADDRESS=, dhclient leases
    dhcp-server-identifier); a subnet named as "not the ..." (or "outside") drops leases inside it."""
    leases = []
    files = sorted(set(glob.glob("/var/lib/NetworkManager/*lease*")))
    if not re.search(r"\bNetworkManager\b", q, re.I) or not files:
        files += glob.glob("/var/lib/dhcp/*.leases") + glob.glob("/var/lib/dhclient/*.lease*") + glob.glob("/var/db/dhclient.leases*") + \
            glob.glob("/run/systemd/netif/leases/*")
    for f in files:
        try:
            t = logs([f])
        except OSError:
            continue
        for blk in re.split(r"\n(?=lease\s*\{)", t):
            srv = re.search(r"^\s*SERVER_ADDRESS=(\S+)", blk, re.M) or re.search(r"dhcp-server-identifier\s+([\d.]+)", blk)
            addr = re.search(r"^\s*ADDRESS=(\S+)", blk, re.M) or re.search(r"fixed-address\s+([\d.]+)", blk)
            if srv:
                leases.append((srv.group(1).rstrip(";"), (addr.group(1).rstrip(";") if addr else "")))
    if not leases:
        return [], "no kept DHCP lease"
    net = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", q)
    if net and re.search(r"\b(not|outside|other than|isn't|is not)\b", q, re.I):
        try:
            n = ipaddress.ip_network(net.group(1), strict=False)
            leases = [l for l in leases if not (l[1] and ipaddress.ip_address(l[1]) in n) and not ipaddress.ip_address(l[0]) in n] or leases
        except ValueError:
            pass
    t = no_example(q)
    if re.search(r"\b(leased?|gave|given?|assign\w*|hand\w*|offer\w*)\b.{0,40}\bto (this|the|our) (machine|computer|host|system|client)\b|\b(leased|assigned) (IP|address)\b|"
                 r"\b(this|the) (machine|computer|host|system|client)\b.{0,20}\b(get|got|receive\w*|obtain\w*|was (given|assigned|leased))\b", t, re.I) and \
            not re.search(r"\b(which|what)\s+(\w+\s+)?server\b|\bserver('s)?\s+(IP|address)\b|\baddress of the (DHCP )?server\b", t, re.I):
        return sorted({a for _, a in leases if a}), f"leases (server, address): {leases[:4]}"
    return sorted({s for s, _ in leases}), f"leases (server, address): {leases[:4]}"


def s_kernel_usb_serial(q):
    """The serial number a USB drive reported, from the kernel log (kern.log, messages, dmesg, rotated and compressed
    copies, the journal): "usb 1-1: SerialNumber: X". A date or "night" in the question narrows the lines."""
    rot = bool(re.search(r"\b(old|older|previous|rotated|compressed)\b", q, re.I))
    text = all_logs(["kern.log", "messages", "syslog", "dmesg"], rotated_only=rot) or all_logs(["kern.log", "messages", "syslog", "dmesg"])
    if not rot:
        text += journal("-k")
    mon, day, hh, _ = q_time(q)
    hits = []
    for l in text.splitlines():
        m = re.search(r"\bSerialNumber:\s*(\S+)", l)
        if not m:
            continue
        if mon and day:
            d = re.match(r"\s*(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+(\d{1,2})\b", l, re.I)
            iso = re.match(r"\s*\d{4}-(\d{2})-(\d{2})", l)
            if d and (MONTHS[d.group(1)[:3].lower()], int(d.group(2))) != (mon, day):
                continue
            if iso and (int(iso.group(1)), int(iso.group(2))) != (mon, day):
                continue
        hits.append(m.group(1))
    shape = example_shape(q)
    if shape and [x for x in hits if shape.fullmatch(x)]:
        hits = [x for x in hits if shape.fullmatch(x)]
    return sorted(set(hits)), f"USB serial numbers in the kernel log: {sorted(set(hits))[:4]}" if hits else "no SerialNumber line in the kernel log"


def minidlna_conf_lines():
    """Active lines of minidlna.conf (Debian /etc/minidlna.conf, FreeBSD /usr/local/etc/minidlna.conf)."""
    out = []
    for f in ["/etc/minidlna.conf", "/usr/local/etc/minidlna.conf"] + glob.glob("/etc/minidlna.d/*.conf"):
        if os.path.isfile(f):
            out += [l.strip() for l in open(f, errors="replace").read().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    return out


def s_minidlna_dir(q):
    """A folder MiniDLNA is told to publish besides the expected media folder: the media_dir that is a home, the
    root, a system folder or under /home (the type prefix "V," / "P," / "A," is not part of the folder)."""
    dirs = []
    for l in minidlna_conf_lines():
        m = re.match(r"media_dir\s*=\s*(?:[AVPavp]+,)?(\S.*)$", l)
        if m:
            d = m.group(1).strip().rstrip("/") or "/"
            if d not in dirs:
                dirs.append(d)
    if not dirs:
        return [], "no media_dir in minidlna.conf"
    odd = [d for d in dirs if d == "/" or re.match(r"/(home|usr/home|root|etc|var/log|var/backups|tmp|boot)(/|$)", d)]
    return (odd or dirs), f"MiniDLNA media_dir: {dirs}"


def s_minidlna_log_file(q):
    """A file name in MiniDLNA's log (rotated and compressed copies when the question says previous/rotated):
    a file served from a home folder when the question says so; a photo, film or song by its extension."""
    rot = bool(re.search(r"\b(rotated|previous|older|compressed|old)\b", q, re.I))
    text = all_logs(["minidlna.log", "minidlna/minidlna.log", "minidlna/*.log"], rotated_only=rot)
    if rot and not text:
        text = all_logs(["minidlna.log", "minidlna/minidlna.log"])
    paths = re.findall(r"(/[^\s\"'<>|]+\.[A-Za-z0-9]{2,5})\b", text)
    if re.search(r"\bhome\b", q, re.I):
        paths = [p for p in paths if re.match(r"/(home|usr/home|root)/", p)] or paths
    kinds = {"photo|picture|image": r"jpe?g|png|gif|heic|webp|tiff?|bmp", "film|video|movie|clip": r"mp4|mkv|avi|mov|m4v|webm|mpe?g|ts|wmv",
             "song|track|music|audio|recording": r"mp3|flac|ogg|m4a|wav|aac|opus"}
    for k, ext in kinds.items():
        if re.search(r"\b(" + k + r")s?\b", q, re.I):
            paths = [p for p in paths if re.search(r"\.(" + ext + r")$", p, re.I)] or paths
    vals = sorted({p if re.search(r"EXAMPLE:\s*/", q) else os.path.basename(p) for p in paths})
    return vals, f"MiniDLNA log files: {sorted(set(paths))[:6]}" if paths else "no file path in MiniDLNA's log"


def s_autostart_host(q):
    """Host name inside a desktop autostart command, including one that is base64 or hex."""
    own = named_homes(q) if re.search(r"\b(own|profile|home)\b", q, re.I) else []
    files = [] if own else glob.glob("/etc/xdg/autostart/*") + glob.glob("/etc/skel/.config/autostart/*")
    for h in own or home_dirs():
        files += glob.glob(h + "/.config/autostart/*")
    # "a command it keeps as hexadecimal text": the host is in the decoded text, not in the file's plain lines
    # (stock entries name D-Bus services such as org.x.warpinator, which look like host names).
    coded = bool(re.search(r"\b(hex|hexadecimal|base64|encoded|decod)", q, re.I))
    found = []
    for f in files:
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        blobs = ([] if coded else [t]) + re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", t) + re.findall(r"(?:[0-9a-fA-F]{2}\s?){8,}", t)
        for b in blobs:
            texts = [] if coded else [b]
            texts += [d for _, d in decode_candidates(b)]
            for text in texts:
                for host in HOST_RE.findall(text):
                    if not IGNORE_HOSTS.search(host):
                        found.append(host.lower())
    found = sorted(set(found))
    if len(found) == 1:
        return found, "host named by an autostart command"
    return found, "autostart hosts " + ", ".join(found[:6])


def mail_parts(t):
    """Decoded text of every MIME part (base64, quoted-printable) of every message in an mbox file, attachments
    included: the evidence is often in an attached note, not in the body."""
    import email
    out = []
    chunks = re.split(r"(?m)^From (?=\S)", t)
    for i, raw in enumerate(chunks):
        if i:  # the rest of the mbox "From " separator line is not a header
            raw = raw.split("\n", 1)[1] if "\n" in raw else ""
        if not raw.strip():
            continue
        try:
            for part in email.message_from_string(raw).walk():
                if part.is_multipart():
                    continue
                b = part.get_payload(decode=True)
                if b:
                    out.append(b.decode(errors="replace"))
        except Exception:
            continue
    return out


def s_bank(q):
    """A sort code and account number written in a local mail folder or its attachment."""
    rx = re.compile(r"\b(\d{2}-\d{2}-\d{2})\s+(\d{6,10})\b")
    files = []
    for h in home_dirs():
        files += glob.glob(os.path.join(h, ".thunderbird", "**", "*"), recursive=True)
        files += glob.glob(os.path.join(h, ".icedove", "**", "*"), recursive=True)
    found = []
    for f in files:
        if not os.path.isfile(f) or f.endswith(".msf"):
            continue
        try:
            t = open(f, errors="replace").read(2_000_000)
        except OSError:
            continue
        for text in [t] + mail_parts(t):
            for m in rx.finditer(text):
                found.append(f"{m.group(1)} {m.group(2)}")
    found = sorted(set(found))
    if len(found) == 1:
        return found, "sort code and account number in local mail"
    return found, "bank numbers in local mail"


def s_apt_hist(q):
    """Package installed, in the apt history, by an account that is not on the README lists."""
    auth = authorized_users()
    rotated = wants_rotated(q)
    unsigned = bool(re.search(r"signature|unauthenticated|insecure|without (a )?(valid )?(key|check)", q, re.I))
    pkgs = []
    for p in sorted(glob.glob("/var/log/apt/history.log*")):
        if rotated and p.endswith("history.log"):
            continue
        try:
            t = gzip.open(p, "rt", errors="replace").read() if p.endswith(".gz") else open(p, errors="replace").read()
        except OSError:
            continue
        for block in t.split("Start-Date:"):
            if unsigned:  # "signature checks switched off on the command line": that install, whoever ran it
                cl = re.search(r"^Commandline:\s*(.+)$", block, re.M)
                if not cl or not re.search(r"--allow-unauthenticated|--allow-insecure|--force-yes|AllowUnauthenticated|"
                                           r"AllowInsecureRepositories|trusted=yes", cl.group(1)):
                    continue
            else:
                # "Requested-By: name (uid)": the name, not the uid in brackets
                m = re.search(r"Requested-By:\s*([^\s(]+)", block)
                user = m.group(1) if m else ""
                if not user or user in auth or user == "root":
                    continue
            inst = re.search(r"^Install:\s*(.+)$", block, re.M)
            if not inst:
                continue
            # "name:arch (version), name:arch (version)": a version's epoch ("1:5.3") is not a package
            # dependencies pulled in with it are marked "automatic": only what was asked for counts
            pkgs += [n for n, v in re.findall(r"(?:^|\),\s*)([A-Za-z0-9][A-Za-z0-9.+-]*):[a-z0-9]+\s*\(([^)]*)", inst.group(1).strip())
                     if "automatic" not in v]
    pkgs = sorted(set(pkgs))
    t = no_example(q)
    if re.search(r"\b(which|what)\s+(\w+\s+)?(version|date|day|time|account|user)\b|(^|[.?!,]\s*|\bon )when\s+(was|were|did)\b|(^|[.?!]\s*)who\b", t, re.I) or \
            re.search(r"\bpackage\s+(that\s+)?(installed|installs|provides|owns|contains)\s+(the|a|an)\b", t, re.I) or \
            any(p not in QUESTION_PROGRAMS and re.search(r"(?<![\w-])" + re.escape(p) + r"(?![\w-])", t) for p in pkgs):
        return [], f"the question asks for something else than a package's name; installed by such an account: {pkgs[:5]}"
    if unsigned:
        return pkgs, "apt history install with signature checks off on the command line"
    if len(pkgs) == 1:
        return pkgs, "apt history install by an account that is not on the staff list"
    return pkgs, "apt history packages installed by a non-staff account"


def s_recent_media(q):
    """File name a user opened from removable media, from the desktop recent-files list."""
    names = []
    for h in home_dirs():
        for p in glob.glob(h + "/.local/share/recently-used.xbel") + glob.glob(h + "/.recently-used.xbel"):
            try:
                t = open(p, errors="replace").read()
            except OSError:
                continue
            for href in re.findall(r'href="([^"]+)"', t):
                if re.search(r"/media/|/mnt/|/run/media/", href, re.I):
                    path = unquote(href)
                    if re.search(r"\blabel\b|\bvolume\b|name of (?:the|that) (?:stick|drive|disk|card)|which (?:stick|drive|disk|card)", q, re.I):
                        # /media/USER/LABEL/..., /run/media/USER/LABEL/..., /mnt/LABEL/...: the volume, not the file
                        m = re.search(r"/(?:run/)?media/[^/]+/([^/]+)/", path) or re.search(r"/mnt/([^/]+)/", path)
                        if m:
                            words = {w.lower()[:5] for w in re.findall(r"[A-Za-z]{4,}", q)}
                            hit = any(w in os.path.basename(path).lower() for w in words)
                            names.append((0 if hit else 1, m.group(1)))
                        continue
                    names.append((1, os.path.basename(path)))
    best = min((r for r, _ in names), default=1)
    names = sorted({n for r, n in names if r == best})
    if len(names) == 1:
        return names, "recently-used file opened from removable media"
    return names, "recent files from removable media"


def browser_dbs(home):
    """Every browser history database under a home: Firefox and Firefox ESR (old profiles too), Chrome, Chromium, Edge."""
    dbs = [p + "places.sqlite" for p in firefox_profiles(home) if os.path.isfile(p + "places.sqlite")]
    for d in (".config/google-chrome", ".config/chromium", ".config/microsoft-edge", "snap/chromium/common/chromium"):
        dbs += glob.glob(os.path.join(home, d, "*", "History"))
    return dbs


def _varint(b, i):
    """SQLite variable-length integer at b[i]: (value, next index)."""
    v = 0
    for k in range(8):
        c = b[i + k]
        v = (v << 7) | (c & 0x7f)
        if not c & 0x80:
            return v, i + k + 1
    return (v << 8) | b[i + 8], i + 9


class SqliteRO:
    """Read-only reader of an SQLite 3 file in plain Python, for a Python built without its sqlite3 module (FreeBSD's
    python package leaves it to py-sqlite3). Tables with a rowid only; committed pages of a -wal file are read too.
    The file is only read, never locked or written."""

    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:16] != b"SQLite format 3\x00":
            raise ValueError("not an SQLite 3 database")
        ps = int.from_bytes(d[16:18], "big")
        self.ps = 65536 if ps == 1 else ps
        self.usable = self.ps - d[20]
        self.enc = {2: "utf-16-le", 3: "utf-16-be"}.get(int.from_bytes(d[56:60], "big"), "utf-8")
        self.wal = {}
        if os.path.exists(path + "-wal"):
            with open(path + "-wal", "rb") as f:
                self._read_wal(f.read())

    def _read_wal(self, w):
        if len(w) < 32 or int.from_bytes(w[:4], "big") not in (0x377f0682, 0x377f0683):
            return
        ps, salt = int.from_bytes(w[8:12], "big"), w[16:24]
        if ps != self.ps:
            return
        pend, i = {}, 32
        while i + 24 + ps <= len(w):
            if w[i + 8:i + 16] != salt:   # a frame left from before the last checkpoint
                break
            pend[int.from_bytes(w[i:i + 4], "big")] = w[i + 24:i + 24 + ps]
            if int.from_bytes(w[i + 4:i + 8], "big"):   # a commit frame: what came before it counts
                self.wal.update(pend)
                pend = {}
            i += 24 + ps

    def page(self, n):
        if n in self.wal:
            return self.wal[n]
        p = self.data[(n - 1) * self.ps:n * self.ps]
        if len(p) < self.ps:
            raise ValueError(f"page {n} is past the end of the file")
        return p

    def _payload(self, p, i, size):
        u = self.usable
        x = u - 35
        if size <= x:
            return p[i:i + size]
        m = ((u - 12) * 32 // 255) - 23
        k = m + (size - m) % (u - 4)
        local = k if k <= x else m
        out, nxt, seen = bytearray(p[i:i + local]), int.from_bytes(p[i + local:i + local + 4], "big"), set()
        while nxt and len(out) < size and nxt not in seen:
            seen.add(nxt)
            o = self.page(nxt)
            out += o[4:u]
            nxt = int.from_bytes(o[:4], "big")
        return bytes(out[:size])

    def cells(self, root):
        """(rowid, record bytes) of a table b-tree, in rowid order."""
        stack, seen = [root], set()
        while stack:
            n = stack.pop()
            if n in seen:
                continue
            seen.add(n)
            p = self.page(n)
            off = 100 if n == 1 else 0
            kind, count = p[off], int.from_bytes(p[off + 3:off + 5], "big")
            hdr = 12 if kind in (2, 5) else 8
            ptrs = [int.from_bytes(p[off + hdr + 2 * j:off + hdr + 2 * j + 2], "big") for j in range(count)]
            if kind == 5:
                kids = [int.from_bytes(p[c:c + 4], "big") for c in ptrs] + [int.from_bytes(p[off + 8:off + 12], "big")]
                stack += reversed(kids)
            elif kind == 13:
                for c in ptrs:
                    size, c = _varint(p, c)
                    rowid, c = _varint(p, c)
                    yield rowid, self._payload(p, c, size)
            else:
                raise ValueError(f"page {n} is not a table page")

    def record(self, b):
        hsize, i = _varint(b, 0)
        types = []
        while i < hsize:
            t, i = _varint(b, i)
            types.append(t)
        vals, j = [], hsize
        for t in types:
            if t == 0:
                vals.append(None)
            elif 1 <= t <= 6:
                n = (1, 2, 3, 4, 6, 8)[t - 1]
                vals.append(int.from_bytes(b[j:j + n], "big", signed=True)); j += n
            elif t == 7:
                vals.append(struct.unpack(">d", b[j:j + 8])[0]); j += 8
            elif t in (8, 9):
                vals.append(t - 8)
            elif t >= 12:
                n = (t - 12) // 2
                v = b[j:j + n]; j += n
                vals.append(v if t % 2 == 0 else v.decode(self.enc, "replace"))
            else:
                vals.append(None)
        return vals

    def tables(self):
        """{table name: (root page, column names, index of an INTEGER PRIMARY KEY column or None)}."""
        out = {}
        for _, rec in self.cells(1):
            r = self.record(rec) + [None] * 5
            if r[0] != "table" or not isinstance(r[3], int) or not r[3] or "without rowid" in (r[4] or "").lower():
                continue
            cols, ipk = sql_columns(r[4] or "")
            out[r[1]] = (r[3], cols, ipk)
        return out

    def rows(self, table):
        """Rows of one table as dicts (column name to value), in rowid order; the key "rowid" is added."""
        t = self.tables().get(table)
        if not t:
            raise KeyError(f"no table {table}")
        root, cols, ipk = t
        for rowid, rec in self.cells(root):
            v = self.record(rec)
            v += [None] * (len(cols) - len(v))   # columns added later by ALTER TABLE are not stored in older rows
            if ipk is not None:
                v[ipk] = rowid
            d = dict(zip(cols, v))
            d["rowid"] = rowid
            yield d


def sql_columns(sql):
    """Column names of a CREATE TABLE statement, and the index of its INTEGER PRIMARY KEY column (None if none)."""
    a, b = sql.find("("), sql.rfind(")")
    body, parts, depth, cur = sql[a + 1:b], [], 0, ""
    for ch in body:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            parts.append(cur); cur = ""
        else:
            cur += ch
    parts.append(cur)
    cols, ipk = [], None
    for p in parts:
        p = p.strip()
        if not p or re.match(r"(?i)(constraint|primary|unique|check|foreign)\b", p):
            continue
        m = re.match(r'"((?:[^"]|"")+)"|`([^`]+)`|\[([^\]]+)\]|(\S+)', p)
        name = next(g for g in m.groups() if g is not None).replace('""', '"')
        if re.match(r"(?i)\s*integer\s+primary\s+key\b(?!\s+desc\b)", p[m.end():]):
            ipk = len(cols)
        cols.append(name)
    return cols, ipk


def sqlite_ro_rows(db, table):
    """Rows (dicts) of one table, read by SqliteRO: the way in when Python has no sqlite3 module."""
    return list(SqliteRO(db).rows(table))


def history_urls(db):
    """URLs in one history database. Python's sqlite3 reads a copy (a running browser holds a lock, and the sqlite3
    program is often not installed); the sqlite3 program is the fallback."""
    sql = "select url from moz_places" if db.endswith("places.sqlite") else "select url from urls"
    try:
        import sqlite3, tempfile
        with tempfile.TemporaryDirectory() as t:
            c = os.path.join(t, "h.sqlite")
            shutil.copy2(db, c)
            for ext in ("-wal", "-shm"):
                if os.path.exists(db + ext):
                    shutil.copy2(db + ext, c + ext)
            con = sqlite3.connect(c)
            try:
                return [r[0] for r in con.execute(sql) if r and r[0]]
            finally:
                con.close()
    except Exception:
        try:
            return [r["url"] for r in sqlite_ro_rows(db, "moz_places" if db.endswith("places.sqlite") else "urls") if r.get("url")]
        except Exception:
            return sh(["sqlite3", db, sql], 30).splitlines()


def s_paste_site(q):
    """Paste site named in a browser history URL."""
    urls = []
    for h in home_dirs():
        for db in browser_dbs(h):
            urls += history_urls(db)
    hosts = []
    for u in urls:
        if not re.search(r"paste|hastebin|dpaste|ghostbin|rentry|justpaste|controlc", u, re.I):
            continue
        m = HOST_RE.search(u)
        if m and not IGNORE_HOSTS.search(m.group(1)):
            hosts.append(m.group(1).lower())
    hosts = sorted(set(hosts))
    if len(hosts) == 1:
        return hosts, "browser history URL on a paste site"
    return hosts, "paste-site hosts " + ", ".join(hosts[:6])


def s_cron_ip(q):
    """IP address inside a scheduled job, including one hidden in base64 or hex."""
    files = glob.glob("/etc/cron.d/*") + glob.glob("/etc/cron.hourly/*") + glob.glob("/etc/cron.daily/*") \
        + glob.glob("/var/spool/cron/crontabs/*") + ["/etc/crontab", "/etc/anacrontab"]
    found = []
    for f in files:
        if not os.path.isfile(f):
            continue
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        blobs = [t] + re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", t)
        for b in blobs:
            texts = [b] + [d for _, d in decode_candidates(b)]
            for text in texts:
                found += re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    found = sorted(set(found))
    if len(found) == 1:
        return found, "IP address in a scheduled job"
    return found, "scheduled-job addresses " + ", ".join(found[:6])


def s_pkg_removed(q):
    """Package installed and then removed a few minutes later, from apt or dpkg logs."""
    events = []  # (epoch, action, package)
    for p in sorted(glob.glob("/var/log/apt/history.log*")):
        t = read_maybe_gz(p)
        for block in t.split("Start-Date:"):
            m = re.search(r"(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})", block)
            if not m:
                continue
            try:
                ts = time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                continue
            for action, key in (("install", "Install"), ("remove", "Remove"), ("remove", "Purge")):
                mm = re.search(r"^" + key + r":\s*(.+)$", block, re.M)
                if mm:
                    for pkg in re.findall(r"([A-Za-z0-9.+-]+):", mm.group(1)):
                        events.append((ts, action, pkg))
    for p in sorted(glob.glob("/var/log/dpkg.log*")):
        for line in read_maybe_gz(p).splitlines():
            m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|remove|purge) ([^:]+)", line)
            if not m:
                continue
            try:
                ts = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                continue
            action = "install" if m.group(2) == "install" else "remove"
            events.append((ts, action, m.group(3)))
    hits = []
    installs = [(ts, pkg) for ts, action, pkg in events if action == "install"]
    removes = [(ts, pkg) for ts, action, pkg in events if action == "remove"]
    for ts, pkg in installs:
        for rts, rpkg in removes:
            if rpkg == pkg and 0 <= rts - ts <= 3600:
                hits.append(pkg)
    hits = sorted(set(hits))
    if len(hits) == 1:
        return hits, "package installed and removed within an hour"
    return hits, "packages installed then removed " + ", ".join(hits[:6])


def s_sqli_table(q):
    """Table name read by a percent-encoded SQL injection in a web server log."""
    text = ""
    for g in ("/var/log/nginx/*access*", "/var/log/apache2/*access*", "/var/log/httpd/*access*"):
        for f in glob.glob(g):
            text += read_maybe_gz(f) if f.endswith(".gz") else (open(f, errors="replace").read() if os.path.isfile(f) else "")
            if f.endswith(".gz"):
                continue
    tables = []
    for line in text.splitlines():
        raw = unquote(unquote(line))
        if not re.search(r"union|select|information_schema|from\s+\w+", raw, re.I):
            continue
        tables += re.findall(r"(?i)\bfrom\s+[`'\"]?([A-Za-z_][A-Za-z0-9_]*)", raw)
    tables = [t for t in tables if t.lower() not in ("select", "where", "dual")]
    tables = sorted(set(tables))
    if len(tables) == 1:
        return tables, "table named in a decoded web request"
    return tables, "tables named in decoded web requests " + ", ".join(tables[:6])


UNIX_DATE_STOP = set("""the a an in on of to was were is which what when date day utc log logs logged file files stores store
stores times time timestamp timestamps unix epoch recorded record entry line shows show this that from at by for and or
""".split())


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")


def s_folder_email(q):
    """E-mail address written in a note or file inside the folder the question names ("a note in X's Documents
    folder names a mailbox"). The question's own example address does not count."""
    dirs = folders_in(q)
    if not dirs:
        return [], "no folder named in the question"
    example = {a.lower() for a in EMAIL_RE.findall(q)}
    found = []
    for d in dirs:
        for f in glob.glob(os.path.join(d, "**", "*"), recursive=True):
            if not os.path.isfile(f) or os.path.getsize(f) > 2_000_000:
                continue
            for a in EMAIL_RE.findall(read_maybe_gz(f)):
                if a.lower() not in example and not re.search(r"@example\.(com|org|net)$", a, re.I):
                    found.append(a.lower())
    found = sorted(set(found))
    if len(found) == 1:
        return found, "e-mail address in a file of the named folder"
    return found, "e-mail addresses in the named folder " + ", ".join(found[:6])


IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")


def s_path_ip(q):
    """IP address recorded in the one log file the question names by path."""
    p = path_in(q)
    if not p or not os.path.isfile(p):
        return [], "no file path in the question"
    ips = sorted({ip for ip in IPV4_RE.findall(read_maybe_gz(p)) if not ip.startswith(("127.", "0."))})
    if len(ips) == 1:
        return ips, "the IP address in " + p
    return ips, "IP addresses in " + p


def s_libmap_dir(q):
    """Directory a libmap file sends a library to ("which directory does it name under /usr/local/lib")."""
    files = glob.glob("/usr/local/etc/libmap.d/*") + glob.glob("/etc/libmap.conf") + glob.glob("/usr/local/etc/libmap.conf")
    under = re.search(r"under\s+(/[\w./-]+)", q, re.I)
    base = under.group(1).rstrip("/.,") if under else ""
    found = []
    for f in files:
        for line in read_maybe_gz(f).splitlines():
            line = line.split("#", 1)[0].split()
            if len(line) < 2 or not line[-1].startswith("/"):
                continue
            target = line[-1]
            if base and target.startswith(base + "/"):
                found.append(target[len(base) + 1:].split("/")[0])
            elif not base:
                found.append(os.path.dirname(target))
    found = sorted(set(found))
    if len(found) == 1:
        return found, "directory named by a libmap file"
    return found, "libmap directories " + ", ".join(found[:6])


def s_rotation(q):
    """Text in the named file scrambled by a letter rotation (ROT-n, Caesar): try every shift, keep the one that
    reads as English, then take the word the question asks for."""
    p = path_in(q)
    cands = [p] if p else []
    if not p:  # "a note in pippa's Documents folder": every small text file there
        for d in folders_in(q):
            for dp, dns, fns in os.walk(d):
                cands += [os.path.join(dp, f) for f in fns if os.path.getsize(os.path.join(dp, f)) < 65536]
    if not cands:
        return [], "no file for the rotation cipher"
    texts = []
    for c in cands:
        try:
            texts.append((c, read_maybe_gz(c)))
        except Exception:
            pass
    vals, why = [], "no rotation reads as English"
    for c, text in texts:
        v = rotation_answer(q, text)
        if v:
            vals.append(v); why = "rotation-cipher text in " + c
    return sorted(set(vals)), why


def rotation_answer(q, text):
    """The asked-for word from the English reading of a rotated text, or the whole reading; None if none reads."""
    common = ("the ", " is ", " and ", " to ", " of ", "note", "word", "code", "password", "change")
    best, score = None, 0
    for n in range(1, 26):
        d = "".join(chr((ord(c) - b + n) % 26 + b) if c.isascii() and c.isalpha() else c
                    for c in text for b in [97 if c.islower() else 65])
        sc = sum(d.lower().count(w) for w in common)
        if sc > score:
            best, score = d, sc
    if not best or score < 2:
        return None
    shape = example_shape(q)  # an EXAMPLE with a distinct shape ("0000", "AB-12") names what to take from the reading
    hits = [h for h in shape.findall(best) if h not in q] if shape else []
    if hits:
        return hits[0]
    if not wants_full_text(q):  # "Which code does it say ...": the one value the question asks for, not the whole note
        for m in re.finditer(r"(?:code ?word|password|passphrase|pass ?code|secret|key)\b[^:.\n]{0,40}?(?:\s(?:is|was)\s+|:\s*)['\"]?([\w-]+)", best, re.I):
            if m.group(1).lower() not in STOP_SENT:
                return m.group(1)
        v = pick_from_sentence(q, best)
        if v:
            return v
    return best.strip()


def s_unix_date(q):
    """UTC date of an event whose log records Unix timestamps. Only lines that share the most words with the question
    count, so a log with several events still gives one date."""
    paths = []
    p = path_in(q)
    if p:
        paths.append(p)
    paths += folders_in(q)
    files = []
    for p in paths:
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            files += [f for f in glob.glob(p + "/*") if os.path.isfile(f)]
    words = {w for w in re.findall(r"[a-z]{3,}", re.sub(r"\(.*?\)|/[\w./-]+", " ", q.lower())) if w not in UNIX_DATE_STOP}
    # "At what time (UTC)... ( EXAMPLE: 14:05 )" wants the time of day, not the date
    fmt = "%H:%M" if re.search(r"what time|which time|\b\d{1,2}:\d{2}\b", q, re.I) and not re.search(r"\d{4}-\d{2}-\d{2}|which date|what date|on which day", q, re.I) else "%Y-%m-%d"
    hits = []  # (shared words, date or time)
    for f in files:
        for line in read_maybe_gz(f).splitlines():
            stamps = re.findall(r"\b(1[6-9]\d{8}|2\d{9})\b", line)
            if not stamps:
                continue
            lw = set(re.findall(r"[a-z]{3,}", line.lower()))
            # "login" in the question also matches "logins"/"logged in": compare 5-letter stems as well
            shared = len(words & lw) + len({w[:5] for w in words if len(w) > 5} & {w[:5] for w in lw if len(w) > 5})
            for stamp in stamps:
                try:
                    hits.append((shared, time.strftime(fmt, time.gmtime(int(stamp)))))
                except (ValueError, OverflowError, OSError):
                    pass
    best = max((h[0] for h in hits), default=0)
    dates = sorted({d for n, d in hits if n == best}) if best else sorted({d for _, d in hits})
    if len(dates) == 1:
        return dates, "UTC date/time of the Unix timestamp on the line that matches the question"
    return dates, "UTC dates " + ", ".join(dates[:6])


def s_rsyslog_forward(q):
    """Address a syslog daemon forwards messages to: rsyslog "@host" / "@@host" / target="..." lines, and
    syslog-ng destinations, in the main config and its drop-ins."""
    files = glob.glob("/etc/rsyslog.conf") + glob.glob("/etc/rsyslog.d/*") + glob.glob("/etc/syslog.conf") \
        + glob.glob("/etc/syslog.d/*") + glob.glob("/etc/syslog-ng/syslog-ng.conf") + glob.glob("/etc/syslog-ng/conf.d/*") \
        + glob.glob("/usr/local/etc/rsyslog.d/*") + glob.glob("/usr/local/etc/syslog.d/*")
    want_ip = bool(re.search(r"\bIP\b|address", q, re.I)) and not re.search(r"host ?name|domain", q, re.I)
    found = []
    for f in files:
        if not os.path.isfile(f):
            continue
        for line in read_maybe_gz(f).splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            targets = re.findall(r"(?:^|\s)@@?(?:\([^)]*\))?\[?([\w.:-]+?)\]?(?::\d+)?(?:;|\s|$)", line)
            targets += re.findall(r"\b(?:target|host)\s*=\s*\"([^\"]+)\"", line)
            targets += re.findall(r"\b(?:network|tcp|udp|syslog)\s*\(\s*\"([^\"]+)\"", line)
            for t in targets:
                if want_ip and not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*", t, re.I):
                    continue
                if re.match(r"127\.|::1$|localhost", t):
                    continue
                found.append(t.lower())
    found = sorted(set(found))
    if len(found) == 1:
        return found, "syslog forwarding target"
    return found, "syslog forwarding targets " + ", ".join(found[:6])


def s_checksum_mismatch(q):
    """File in a published folder whose contents do not match the checksum list beside it."""
    folders = folders_in(q)
    bad = []
    for folder in folders:
        sums = []
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            if re.search(r"(sha256|sha1|md5|checksum|sums)", name, re.I):
                sums.append(os.path.join(folder, name))
        for sf in sums:
            try:
                lines = open(sf, errors="replace").read().splitlines()
            except OSError:
                continue
            for line in lines:
                m = re.match(r"\\?([0-9a-fA-F]{32,128})\s+\*?(.+)$", line.strip())
                if not m:
                    continue
                digest, name = m.group(1).lower(), os.path.basename(m.group(2).strip())
                fp = os.path.join(folder, name)
                if not os.path.isfile(fp):
                    continue
                algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(digest))
                if not algo:
                    continue
                got = hashlib.new(algo, open(fp, "rb").read()).hexdigest()
                if got != digest:
                    bad.append(name)
    bad = sorted(set(bad))
    if len(bad) == 1:
        return bad, "file whose checksum does not match the published list"
    return bad, "checksum mismatches " + ", ".join(bad[:6])


def host_if_asked(q, v):
    """A URL answer to a question that asks for a host, domain or site (EXAMPLE: example.com) -> its host name."""
    if not v or not re.match(r"[a-z][a-z0-9+.-]*://", v, re.I):
        return v
    if re.search(r"\b(which|what)\s+(\w+\s+){0,2}(host|hostname|domain|site|server)\b|EXAMPLE:\s*[a-z0-9-]+\.[a-z]{2,}\s*\)", q, re.I) \
            and not re.search(r"\b(URL|address of the page|full address|link)\b", q, re.I):
        from urllib.parse import urlparse
        return urlparse(v).hostname or v
    return v


def s_syslog_tag(q):
    """A system-log message with a given tag (program name): the value the question asks for from it."""
    m = re.search(r"\btag(?:ged)?\s+[\"'(]?([A-Za-z0-9_.-]+)", q, re.I) or re.search(r"\(([A-Za-z0-9_.-]+)\)\s+about", q)
    if not m:
        return [], "no tag named in the question"
    tag = m.group(1).rstrip(".,;:")
    text = all_logs(["messages", "syslog", "user.log", "daemon.log", "auth.log", "security"]) + journal("-t " + tag)
    rx = re.compile(r"(?:^|\s)" + re.escape(tag) + r"(?:\[\d+\])?:\s*(.*)$")
    msgs = [mm.group(1).strip() for l in text.splitlines() for mm in [rx.search(l)] if mm]
    if not msgs:
        return [], f"no log line tagged {tag}"
    if wants_full_text(q):
        return sorted(set(msgs)), f"{len(msgs)} line(s) tagged {tag}"
    if re.search(r"\bserial\b", q, re.I):
        # "What serial number did the stick report?" -> the kernel's "SerialNumber: X" (or "serial X") in the line
        sers = sorted({mm.group(1) for t in msgs for mm in re.finditer(r"(?:SerialNumber|iSerial|serial(?:[ _-]?(?:number|no))?)\s*[:=#]?\s*([A-Za-z0-9][A-Za-z0-9_-]{3,})", t, re.I)
                       if not re.fullmatch(r"(?i)number|no", mm.group(1))})
        shape = example_shape(q)
        if shape and [x for x in sers if shape.fullmatch(x)]:
            sers = [x for x in sers if shape.fullmatch(x)]
        if sers:
            return sers, f"tagged {tag}: serial numbers {sers[:4]}"
    if re.search(r"\b(folder|directory)\b", q, re.I) and not re.search(r"\b(IP|address|host)\b", q):
        # "In which piece's folder was the deleted part?" -> the folder holding the file in the line (deletions first)
        lines = [t for t in msgs if re.search(r"unlink|rmdir|delet|remov", t, re.I)] if re.search(r"delet|remov", q, re.I) else []
        dirs = sorted({os.path.basename(os.path.dirname(m.group(0).rstrip()))
                       for t in (lines or msgs) for m in [re.search(r"/[^|\t\n]+/[^|\t\n/]+", t)] if m})
        if dirs:
            return dirs, f"tagged {tag}: {(lines or msgs)[:3]}"
    if re.search(r"\bname of (?:that|the|this) file\b|\bfile ?name\b|\bwhich file\b|\bwhat file\b", q, re.I):
        # "a file being written to it rather than read" -> lines of uploads first (TFTP WRQ, FTP STOR, PUT)
        up = [t for t in msgs if re.search(r"\bWRQ\b|\bSTOR\b|\bPUT\b|upload|writ|creat|receiv", t, re.I)]
        down = [t for t in msgs if re.search(r"\bRRQ\b|\bRETR\b|\bGET\b|download|read|sent|serv", t, re.I)]
        lines = up if re.search(r"writ|upload|put\b|sent to|pushed|creat|stor", q, re.I) else \
            (down if re.search(r"\bread\b|download|fetch|retriev", q, re.I) else msgs)
        names = []
        for t in lines or msgs:
            m = re.search(r"\b(?:file ?name|file)[=:\s]+[\"']?([^\s\"',;]+)", t, re.I) or re.search(r"[\"']([^\"'\s]+\.[A-Za-z0-9]{1,8})[\"']", t) \
                or re.search(r"(/[^\s\"',;]+)", t) or re.search(r"\b([\w.-]+\.[A-Za-z][A-Za-z0-9]{0,7})\b", t)
            if m:
                names.append(os.path.basename(m.group(1)) if re.search(r"\bname\b", q, re.I) else m.group(1))
        if names:
            return sorted(set(names)), f"tagged {tag}: {(lines or msgs)[:3]}"
    if re.search(r"\b(IP|IP address|address)\b", q) and not re.search(r"e-?mail|MAC address", q, re.I):
        ips = sorted({ip for t in msgs for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", t) if not ip.startswith(("127.", "0."))})
        if ips:
            return ips, f"tagged {tag}: {msgs[:3]}"
    # "... names the host name that was asked for ( EXAMPLE: www.example.com )": the one host name in the tagged lines.
    if re.search(r"\bhost ?name\b|\bdomain\b|EXAMPLE:\s*[\w-]+(\.[\w-]+)*\.[a-z]{2,}\s*\)", q, re.I) and not re.search(r"\b(IP|address)\b", q):
        hosts = sorted({h for t in msgs for h in HOST_RE.findall(t) if h not in q and not IGNORE_HOSTS.search(h)})
        if len(hosts) == 1:
            return hosts, f"tagged {tag}: the host name in {msgs[:2]}"
    # "Which mailbox / account / channel ...?": the word right after that noun in the line ("rule on mailbox stock").
    m = re.search(r"\b(?:which|what)\s+(mailbox|account|user|channel|queue|share|printer|zone|database|repository|room|list|folder)\b", q, re.I)
    if m:
        got = sorted({mm.group(1) for t in msgs for mm in [re.search(r"\b" + m.group(1) + r"e?s?\s+[\"'#]?([\w.@#-]*\w)", t, re.I)] if mm})
        if len(got) == 1:
            return got, f"tagged {tag}: the {m.group(1)} named in {msgs[:2]}"
    spaced = example_shape_spaced(q)
    if spaced:
        # "For which lorry ...? ( EXAMPLE: AB12 CDE )" -> the whole plate, spaces included; only when there is one message
        # under the tag and one value in it that fits. Which of two is meant ("from 45 kg to 120 kg") is left for a human.
        val = spaced_value(q, msgs[0], spaced) if len(set(msgs)) == 1 else None
        return ([val] if val else []), f"tagged {tag}: {msgs[:3]}" + ("" if val else " - left for a human")
    vals = sorted({host_if_asked(q, x) for x in (pick_from_sentence(q, t) for t in msgs) if x})
    if not vals and re.search(r"\b(which|what)\s+\w+\s*\??\s*(\(|$)", q.strip(), re.I):
        # "Which boat?" when the line names it without the noun ("single scull Kestrel signed out"): the one
        # capitalised word that is not the line's first word and is not in the question.
        qw = {w.lower() for w in re.findall(r"[A-Za-z]+", q)}
        caps = {w for t in msgs for i, w in enumerate(re.findall(r"[A-Za-z][\w'-]*", t)) if i and w[0].isupper() and not w.isupper() and w.lower() not in qw}
        if len(caps) == 1:
            return sorted(caps), f"tagged {tag}: the one name in {msgs[:2]}"
    return vals, f"tagged {tag}: {msgs[:3]}"


def s_history_b64_ip(q):
    """A shell history with an encoded command that was decoded and run: the IP (or host) it sent data to."""
    users = [u for u in re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)]
    hist = [(p, l) for p, l in history_lines() if not users or any(f"/{u}/" in p + "/" for u in users)]
    found = []
    for p, l in hist:
        for tok in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", l):
            for kind, d in decode_candidates(tok):
                for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", d):
                    found.append((p, ip, d))
    want_host = re.search(r"\b(host ?name|domain|server name)\b", q, re.I)
    if want_host:
        hosts = sorted({h for p, l in hist for tok in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", l)
                        for _, d in decode_candidates(tok) for h in HOST_RE.findall(d) if not IGNORE_HOSTS.search(h)})
        return hosts, f"hosts in decoded history commands: {hosts[:4]}"
    ips = sorted({ip for _, ip, _ in found if not ip.startswith("127.")})
    return ips, "; ".join(f"{p}: {d[:70]}" for p, _, d in found[:4]) or f"no encoded command with an IP in {len(hist)} history line(s)"


def s_pf_anchor(q):
    """pf anchors loaded by pf.conf; when several, the ones whose rules pass traffic in."""
    conf = "/etc/pf.conf"
    try:
        t = open(conf, errors="replace").read()
    except OSError:
        return [], "no /etc/pf.conf"
    t = re.sub(r"#[^\n]*", "", t)
    names = []
    for m in re.finditer(r"^\s*(?:nat-|rdr-|binat-)?anchor\s+\"?([^\s\"{]+)\"?|^\s*load\s+anchor\s+\"?([^\s\"]+)\"?", t, re.M):
        n = m.group(1) or m.group(2)
        if n and n not in names and not n.endswith("/*"):
            names.append(n)
    if len(names) > 1 and re.search(r"opens?|allows?|lets? in|pass", q, re.I):
        passing = []
        for n in names:
            m = re.search(r"load\s+anchor\s+\"?" + re.escape(n) + r"\"?\s+from\s+\"?([^\s\"]+)", t)
            body = ""
            for f in ([m.group(1)] if m else []) + [f"/etc/pf.anchors/{n}"]:
                try:
                    body += open(f, errors="replace").read()
                except OSError:
                    pass
            if re.search(r"^\s*pass\b.*\bin\b|^\s*pass\b", body, re.M):
                passing.append(n)
        names = passing or names
    return names, f"anchors in {conf}: {names}"


def s_db_history(q):
    """A database client history (.mysql_history, .psql_history, .sqlite_history): the file a table was exported to,
    or the statements themselves."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    homes = named_homes(q) or [h for h in home_dirs() if not users or os.path.basename(h) in users]
    lines = []
    for h in homes:
        for n in (".mysql_history", ".mariadb_history", ".psql_history", ".sqlite_history", ".rediscli_history"):
            p = os.path.join(h, n)
            if os.path.isfile(p):
                t = open(p, errors="replace").read().replace("\\040", " ").replace("\\011", "\t")
                lines += [(p, l) for l in t.splitlines() if l.strip() and not l.startswith("_HiStOrY_")]
    if not lines:
        return [], f"no database client history in {homes[:4]}"
    if re.search(r"just before|right before|before (that|it|the export|doing so)|prior to", q, re.I) and re.search(r"export|written|wr[io]te|dump|saved|output", q, re.I):
        exp = [i for i, (_, l) in enumerate(lines) if re.search(r"^\.(?:output|once)\s+(?!stdout)\S|into\s+(?:out|dump)file|\\copy\b.*\bto\b|\bcopy\b.*\bto\s+'|\\o\s+\S", l, re.I)]
        if exp:
            for _, l in reversed(lines[:exp[0]]):
                m = re.search(r"\bwhere\b.*?(?:=|\blike\b)\s*['\"]?([^'\";\s]+)", l, re.I)
                if m:
                    return [m.group(1)], f"looked up before the export: {l.strip()[:80]}"
    if re.search(r"file|export|dump|wr[io]te|saved|outfile", q, re.I):
        files = []
        for _, l in lines:
            for m in re.finditer(r"into\s+(?:out|dump)file\s+['\"]([^'\"]+)|\\copy\b.*?\bto\s+['\"]?([^'\";\s]+)|"
                                 r"\bcopy\b.*?\bto\s+['\"]([^'\"]+)|^\.(?:output|once)\s+(\S+)|\\o\s+(\S+)", l, re.I):
                f = next(g for g in m.groups() if g)
                if f.upper() != "STDOUT":
                    files.append(f)
        if files:
            want_path = re.search(r"full path|absolute path|which path|where", q, re.I)
            vals = sorted({f if want_path else os.path.basename(f) for f in files})
            return vals, f"export targets in history: {files[:4]}"
    m = re.search(r"which table|what table", q, re.I)
    if m:
        tabs = sorted({t for _, l in lines for t in re.findall(r"\bfrom\s+`?([A-Za-z_][\w.]*)", l, re.I)})
        return tabs, f"tables read: {tabs[:6]}"
    return [], f"{len(lines)} history line(s), nothing the question asks for"


ACCESS_RE = re.compile(r'^(\S+) \S+ (\S+) \[[^\]]+\] "(?:[A-Z]+) (\S+)[^"]*" (\d{3}) ')


def s_fail_count(q):
    """How many failed attempts one address made (before it got in): web access logs (status 401/403, or the status
    the question names), else SSH 'Failed password' lines before an 'Accepted'."""
    rotated = wants_rotated(q)
    until_in = bool(re.search(r"before (it|they|he|she|(the|that) (\w+ )?\w+) ((finally|eventually|successfully) )?(got|logged|signed|broke|was let) in|before succe|\b(then|and) (got|gets|logged|logs|signed|signs) in\b|before (that|then|getting in)", q, re.I))
    st = re.search(r"status\s+(\d{3})", q, re.I)
    web = re.search(r"apache|nginx|web|access log|http|admin page|status \d{3}", q, re.I)
    counts, ok_at = {}, {}
    if web:
        text = web_logs(rotated)
        bad = {st.group(1)} if st else {"401", "403"}
        for l in text.splitlines():
            m = ACCESS_RE.match(l)
            if not m:
                continue
            ip, _, path, code = m.groups()
            if ip in ok_at:
                continue
            if code in bad:
                counts.setdefault(ip, {}).setdefault(path, 0)
                counts[ip][path] += 1
            elif code.startswith("2") and path in counts.get(ip, {}):
                ok_at[ip] = path
        per = {ip: c[ok_at[ip]] if ip in ok_at else max(c.values()) for ip, c in counts.items()}
    else:
        one_log = path_in(no_example(q))  # "in /var/log/auth.log.1": that file alone
        text = logs([one_log]) if one_log and one_log.startswith("/var/log/") and os.path.isfile(one_log) else ssh_log(rotated)
        tried = set(re.findall(r"Failed \S+ for (?:invalid user )?(\S+) from ", text))
        # "against the account bob": only that account's attempts, whichever address made them
        who = tried_account(q, text) or names_in(q, lambda n: 1000 if n in tried else uid_of(n))
        # "for users that do not exist": sshd writes "for invalid user NAME"
        unknown = not who and re.search(r"\b(invalid|non-?existent|unknown|made-up) (user|account)|\b(users?|accounts?|names?)\b.{0,20}\b(not|n't) exist", q, re.I)
        per, total = {}, 0
        for l, times in log_events(text):
            m = re.search(r"Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+)", l)
            if m and (not who or m.group(1) in who) and (not unknown or " for invalid user " in l):
                total += times
                if m.group(2) not in ok_at:
                    per[m.group(2)] = per.get(m.group(2), 0) + times
            m = re.search(r"Accepted \S+ for \S+ from (\S+)", l)
            if m and m.group(1) in per:
                ok_at.setdefault(m.group(1), True)
        ips = IPV4_RE.findall(no_example(q))
        one = re.search(r"\b(IP|address(es)?|host|machine|client|outsider|intruder|some(one|body)|attack\w*|brute|guess\w*)\b", no_example(q), re.I)
        if not until_in and not ips and (not one or who and not re.search(r"\b(IP|address|host|machine)\b", q, re.I)):
            # nobody is singled out ("How many failed logins does the log hold?"): all of them count
            return ([str(total)] if total else []), f"failed attempts on {sorted(who) or 'any account'}: {sorted(per.items(), key=lambda x: -x[1])[:5]}"
    ips = IPV4_RE.findall(no_example(q))
    if ips:  # the question names the address: no other one's count
        per = {ip: n for ip, n in per.items() if ip in ips}
    if not per:
        return [], "no failed attempts found in the logs"
    pool = {ip: n for ip, n in per.items() if ip in ok_at} if until_in and ok_at else per
    top = max(pool.values())
    return sorted({str(n) for ip, n in pool.items() if n == top}), f"failed attempts per address (got in: {sorted(ok_at)}): {sorted(per.items(), key=lambda x: -x[1])[:5]}"


def mailboxes(users):
    """Mailbox files of the named users (all users when none is named): /var/mail, mbox, Maildir, Thunderbird."""
    out = []
    homes = [h for h in home_dirs() if not users or os.path.basename(h) in users]
    for h in homes:
        u = os.path.basename(h)
        out += [p for p in (f"/var/mail/{u}", f"/var/spool/mail/{u}", os.path.join(h, "mbox")) if os.path.isfile(p)]
        for md in glob.glob(os.path.join(h, "Maildir")) + glob.glob(os.path.join(h, "Maildir", ".*")):
            for sub in ("cur", "new"):
                out += glob.glob(os.path.join(md, sub, "*"))
        for pat in (".thunderbird/*/Mail/*/*", ".thunderbird/*/ImapMail/*/*", ".thunderbird/*/Mail/*/*.sbd/*",
                    "snap/thunderbird/common/.thunderbird/*/Mail/*/*"):
            out += [p for p in glob.glob(os.path.join(h, pat)) if os.path.isfile(p) and not re.search(r"\.(msf|dat|json|sqlite)$", p)]
    return sorted(set(out))


URL_HOST_RE = re.compile(r"(?:https?|ftp)://([A-Za-z0-9.-]+)", re.I)


def s_mail_link(q):
    """The domain a link in an email points to. The message whose words best match the question wins; the sender's
    own domain and well-known hosts are left out."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    qwords = {w.lower() for w in re.findall(r"[A-Za-z]{4,}", q)} - {"which", "domain", "link", "point", "email", "mailbox", "local", "holds", "that", "their", "asked"}
    best, why = [], "no link found in the mailboxes"
    best_score = -1
    for mb in mailboxes(users):
        try:
            t = open(mb, errors="replace").read()
        except OSError:
            continue
        msgs = re.split(r"(?m)^From (?=\S)", t)
        for i, raw in enumerate(msgs):
            if i:  # the rest of the mbox "From " separator line is not a header
                raw = raw.split("\n", 1)[1] if "\n" in raw else ""
            if not raw.strip():
                continue
            body = "\n".join(mail_parts(raw)) or raw
            frm = re.search(r"(?im)^From:.*@([A-Za-z0-9.-]+)", raw)
            own = frm.group(1).lower() if frm else ""
            hosts = [h.lower().rstrip(".") for h in URL_HOST_RE.findall(body)]
            # Planted hosts are often under the documentation domains (example.net), so only the bare ones are left out.
            hosts = [h for h in hosts if h != own and not PRIVATE.match(h) and not re.fullmatch(r"(www\.)?example\.(com|org|net)", h)
                     and not (IGNORE_HOSTS.search(h) and not re.search(r"\.example\.(com|org|net)$", h))]
            if not hosts:
                continue
            score = sum(1 for w in qwords if w in body.lower() or w in raw.lower())
            if score > best_score:
                best_score, best, why = score, sorted(set(hosts)), f"{mb}: links to {sorted(set(hosts))} (from {own or '?'})"
    return best, why


def tr_expand(spec):
    """tr(1) set: 'A-Za-z' -> list of characters (ranges and \\-escapes; classes like [:upper:] too)."""
    spec = spec.replace("[:upper:]", "A-Z").replace("[:lower:]", "a-z").replace("[:digit:]", "0-9")
    out, i = [], 0
    while i < len(spec):
        c = spec[i]
        if c == "\\" and i + 1 < len(spec):
            out.append(spec[i + 1]); i += 2; continue
        if i + 2 < len(spec) and spec[i + 1] == "-":
            out += [chr(x) for x in range(ord(c), ord(spec[i + 2]) + 1)]; i += 3; continue
        out.append(c); i += 1
    return out


def tr_decoded(line):
    """echo 'TEXT' | tr 'SET1' 'SET2' in a history line: TEXT translated as tr would (ROT13, ROT47, any shift)."""
    m = re.search(r"""echo\s+(?:-[ne]+\s+)?(['"])(.+?)\1\s*\|\s*tr\s+(['"]?)([^\s'"]+)\3\s+(['"]?)([^\s'"]+)\5""", line)
    if not m:
        return None
    a, b = tr_expand(m.group(4)), tr_expand(m.group(6))
    if not a or not b:
        return None
    b = b + [b[-1]] * (len(a) - len(b))
    table = {ord(x): y for x, y in zip(a, b)}
    return m.group(2).translate(table)


def nc_target(cmd):
    """(host, port) of the nc/ncat/netcat call in a command line, "" for what it does not give: options and their
    values ("-w 10", "-e /bin/bash") are stepped over, wherever they stand. A listener has no host."""
    m = re.search(r"(?:^|[\s;|&(/])(?:nc|ncat|netcat)(?:\.\w+)?\s+([^|;&<>\n]+)", cmd)
    if not m:
        return "", ""
    try:
        args = shlex.split(m.group(1))
    except ValueError:
        args = m.group(1).split()
    plain, source_port, listen, i = [], "", False, 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("--"):
            listen = listen or a == "--listen"
            i += a in ("--exec", "--sh-exec", "--lua-exec", "--wait", "--idle-timeout", "--source", "--proxy", "--proxy-type", "--delay", "--max-conns")
            if a == "--source-port":
                source_port, i = (args[i:] + [""])[0], i + 1
        elif a.startswith("-") and len(a) > 1:
            for k, c in enumerate(a[1:], 2):
                listen = listen or c == "l"
                if c in "wepsqixXgGIOTVmoc":  # this letter takes a value: the rest of the word, else the next word
                    val = a[k:] or (args[i:] + [""])[0]
                    if c == "c" and not re.search(r"[/\s]|sh$", val):
                        continue  # OpenBSD's -c (TLS) takes none
                    i += not a[k:]
                    source_port = val if c == "p" else source_port
                    break
        else:
            plain.append(a)
    if listen:
        return "", next((p for p in [source_port] + plain[:2] if re.fullmatch(r"\d{1,5}", p)), "")
    return (plain + [""])[0], next((p for p in plain[1:2] if re.fullmatch(r"\d{1,5}", p)), "")


def decoded_dest_port(cmd):
    """The port a decoded command connects to or listens on: nc's, /dev/tcp's, a URL's, or a -p option's."""
    m = re.search(r"/dev/(?:tcp|udp)/[^/\s]+/(\d{1,5})", cmd) or re.search(r"(?:-(?:LISTEN|CONNECT):|\bTCP\d?:|\bUDP\d?:)(?:[^\s:,]+:)?(\d{1,5})", cmd, re.I) or \
        re.search(r"(?:^|\s)(?:-p|--port|-P)[=\s]+(\d{1,5})\b", cmd) or re.search(r"\w:(\d{2,5})\b", cmd)
    return nc_target(cmd)[1] or (m.group(1) if m else "")


# The part of a decoded command a question asks for: "which topic" -> the -t value, "which port" -> -p, and so on.
CMD_PARTS = [
    (r"\btopic\b", r"(?:^|\s)(?:-t|--topic)[=\s]+['\"]?([^\s'\"]+)"),
    (r"\bcommunity\b", r"(?:^|\s)(?:-c|--community)[=\s]+['\"]?([^\s'\"]+)"),
    (r"\bport\b", r"(?:^|\s)(?:-p|--port|-P)[=\s]+(\d{1,5})\b|:(\d{2,5})\b"),
    (r"\b(IP|address)\b", r"\b((?:\d{1,3}\.){3}\d{1,3})\b"),
    (r"\b(user ?name|account|login)\b", r"(?:^|\s)(?:-u|--user(?:name)?|-l)[=\s]+['\"]?([^\s'\"]+)"),
    (r"\b(file|path)\b", r"(?:^|[\s=>])(/[A-Za-z0-9._/-]+)"),
]


def command_part(q, d):
    """The piece of command text d that question q asks for, None when q asks for the whole thing, "" when the piece
    it asks for is not in d."""
    if re.search(r"\bwhat (whole |full )?command\b|\bwhich command\b", q, re.I):
        return None
    if re.search(r"\b(which|what)\s+(\w+\s+)?port\b", q, re.I):
        return decoded_dest_port(d)
    missing = None
    for ask, pat in CMD_PARTS:
        if not re.search(ask, q, re.I):
            continue
        for m in re.finditer(pat, d):
            v = next((g for g in m.groups() if g), None)
            if v and not v.startswith("127."):
                return v
        if re.search(r"\b(which|what)\s+(\w+\s+)?" + ask, q, re.I):
            missing = ""
    return missing


def s_history_decode(q):
    """A value decoded from hex/base64/base32 in a shell history (`echo '70617373' | xxd -r -p`): the decoded text."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    hist = [(p, l) for p, l in history_lines() if not users or any(f"/{u}/" in p for u in users)]
    kind = next((k for k in ("hex", "base64", "base32", "binary") if re.search(k if k != "hex" else r"hex", q, re.I)), None)
    found = []
    for p, l in hist:
        t = tr_decoded(l)
        if t and t.isprintable():
            found.append((p, "tr", t.strip()))
            continue
        if not re.search(r"xxd|base64|base32|b64decode|basenc|openssl\s+(enc|base64)|\bdecode\b|fromhex|unhexlify|printf\s+['\"]?\\x", l, re.I):
            continue
        for tok in re.findall(r"['\"]([^'\"]{4,})['\"]|\b([A-Za-z0-9+/=]{8,})\b", l):
            tok = next(t for t in tok if t)
            for k, d in decode_candidates(tok):
                if (kind is None or k == kind) and d.strip() and d.isprintable():
                    found.append((p, k, d.strip()))
        for x in re.findall(r"((?:\\x[0-9a-fA-F]{2}){3,})", l):
            found.append((p, "hex", bytes.fromhex(x.replace("\\x", "")).decode(errors="replace")))
    parts = [command_part(q, d) for _, _, d in found]
    vals = sorted({v for v in parts if v}) or ([] if "" in parts else sorted({d for _, _, d in found}))
    return vals, "; ".join(f"{p}: {k} -> {d[:40]}" for p, k, d in found[:4]) or f"nothing decoded in {len(hist)} history line(s)"


def s_fail_then_login(q):
    """The address that failed many logins, and the account it then got in as (vsftpd, sshd, auth logs)."""
    rotated = wants_rotated(q)
    text = all_logs(["vsftpd.log", "xferlog", "auth.log", "secure", "messages", "proftpd/proftpd.log"], rotated_only=rotated)
    fails, ok = {}, {}
    for l in text.splitlines():
        m = re.search(r"\[([^\]]+)\] FAIL LOGIN: Client \"(?:::ffff:)?([^\"]+)\"", l) or \
            re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", l)
        if m:
            fails[m.group(2)] = fails.get(m.group(2), 0) + 1
            continue
        m = re.search(r"\[([^\]]+)\] OK LOGIN: Client \"(?:::ffff:)?([^\"]+)\"", l) or \
            re.search(r"Accepted \S+ for (\S+) from (\S+)", l)
        if m and m.group(2) in fails and m.group(2) not in ok:
            ok[m.group(2)] = m.group(1)
    if not fails:
        return [], "no failed logins in the logs"
    ip = max(fails, key=lambda a: (a in ok, fails[a]))
    if re.search(r"which (address|IP)|what (address|IP)", q, re.I):
        return [ip], f"failed logins per address: {sorted(fails.items(), key=lambda x: -x[1])[:4]}; got in: {ok}"
    return ([ok[ip]] if ip in ok else []), f"{ip} failed {fails[ip]} time(s), then logged in as {ok.get(ip)}"


def unit_dirs():
    return ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]


def s_dropin(q):
    """The program a systemd drop-in (NAME.service.d/*.conf) adds to a service's start: the service the question
    names comes first (FTP -> vsftpd/proftpd/pure-ftpd)."""
    hint = {"ftp": ("vsftpd", "proftpd", "pure-ftpd"), "ssh": ("ssh", "sshd"), "web": ("apache2", "nginx", "httpd"),
            "samba": ("smbd", "nmbd"), "database": ("mariadb", "mysql", "postgresql"), "mail": ("postfix", "dovecot")}
    want = [n for k, names in hint.items() if re.search(r"\b" + k, q, re.I) for n in names]
    want += [w for w in re.findall(r"\b([a-z][\w-]+)\.service\b", q)]
    if re.search(r"\b(account|user|runs? as|identity)\b", q, re.I) and not re.search(r"\b(program|command|path)\b", q, re.I):
        # "A drop-in changes the account the media server runs as: the file's name?" -> drop-ins with User=/Group=
        hint.update({"media": ("minidlna", "jellyfin", "plexmediaserver", "emby-server"), "print": ("cups",),
                     "dns": ("dnsmasq", "bind9", "named", "unbound"), "proxy": ("squid", "tinyproxy", "privoxy")})
        want = [n for k, names in hint.items() if re.search(r"\b" + k, q, re.I) for n in names] + want
        hits = []
        for d in unit_dirs()[:3]:
            for f in glob.glob(os.path.join(d, "*.service.d", "*.conf")):
                svc = os.path.basename(os.path.dirname(f))[:-len(".service.d")]
                t = open(f, errors="replace").read()
                m = re.search(r"^\s*(?:User|Group)\s*=\s*(\S+)", t, re.M)
                if m:
                    hits.append((svc, f, m.group(1)))
        picked = [h for h in hits if h[0] in want] or hits
        if re.search(r"\bwhich (account|user)\b|\bwhat (account|user)\b", q, re.I) and not re.search(r"file", q, re.I):
            vals = sorted({u for _, _, u in picked})
        elif re.search(r"EXAMPLE:\s*/", q):
            vals = sorted({f for _, f, _ in picked})
        else:
            vals = sorted({os.path.basename(f) for _, f, _ in picked})
        return vals, f"drop-ins setting the account: {[(sv, os.path.basename(f), u) for sv, f, u in hits][:6]}" if hits else "no drop-in sets User= or Group="
    progs = []
    for d in unit_dirs()[:3]:
        for f in glob.glob(os.path.join(d, "*.service.d", "*.conf")):
            svc = os.path.basename(os.path.dirname(f))[:-len(".service.d")]
            for l in open(f, errors="replace").read().splitlines():
                m = re.match(r"\s*Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload)\s*=\s*[-@:+!]*\s*(\S+)", l)
                if m and m.group(1).startswith("/"):
                    progs.append((svc, f, m.group(1)))
    picked = [p for p in progs if p[0] in want] or progs
    vals = sorted({p for _, _, p in picked if not is_pkg_path(p)} or {p for _, _, p in picked})
    return vals, f"drop-in programs: {[(s, p) for s, _, p in progs][:6]}" if progs else "no systemd drop-in runs a program"


def is_pkg_path(p):
    return bool(pkg_owner(p))


def s_sched_listener_port(q):
    """The port a listener started by cron or a systemd timer waits on, from the command line it is started with."""
    lines = []
    if re.search(r"\bcron", q, re.I):
        for f in glob.glob("/var/spool/cron/crontabs/*") + glob.glob("/var/spool/cron/*") + glob.glob("/var/cron/tabs/*") + \
                 ["/etc/crontab"] + glob.glob("/etc/cron.d/*"):
            if os.path.isfile(f):
                lines += [l for l in open(f, errors="replace").read().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if re.search(r"timer|systemd|service", q, re.I):
        for d in unit_dirs()[:3]:
            for t in glob.glob(os.path.join(d, "*.timer")):
                svc = os.path.join(d, os.path.basename(t)[:-len(".timer")] + ".service")
                m = re.search(r"(?m)^\s*Unit\s*=\s*(\S+)", open(t, errors="replace").read())
                if m:
                    svc = os.path.join(d, m.group(1))
                if os.path.isfile(svc):
                    lines += [l for l in open(svc, errors="replace").read().splitlines() if re.match(r"\s*ExecStart", l)]
    ports = set()
    for l in lines:
        if not re.search(r"\b(nc|ncat|netcat|socat|nc\.\w+)\b|-l\w*\b|LISTEN|bind|listen", l):
            continue
        l2 = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " ", l)   # an address is not a port
        for m in re.finditer(r"(?:-l\w*\s+(?:-\w+\s+)*(?:-p\s*)?|-p\s+|\bport[= :]+|LISTEN:|TCP-LISTEN:|\s)(\d{2,5})\b", l2):
            if 1 <= int(m.group(1)) <= 65535:
                ports.add(m.group(1))
    return sorted(ports), f"listener ports in {len(lines)} scheduled command line(s): {sorted(ports)}"


def s_mail_encoded_addr(q):
    """An address hidden in a percent-encoded query string of a link in an email (Thunderbird, mbox, Maildir)."""
    from urllib.parse import unquote
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    found = []
    for mb in mailboxes(users):
        try:
            t = open(mb, errors="replace").read()
        except OSError:
            continue
        body = t + "\n" + "\n".join(mail_parts(t))
        for u in re.findall(r"(?:https?|mailto):[^\s\"'<>]+", body, re.I):
            d = unquote(unquote(u.replace("=\n", "")))
            frm = set(re.findall(r"(?im)^From:.*?([\w.+-]+@[\w.-]+)", t))
            for a in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", d):
                if a not in frm:
                    found.append((mb, a))
    vals = sorted({a.rstrip(".") for _, a in found})
    return vals, f"addresses in decoded links: {found[:4]}" if found else "no address in any link of the mailboxes"


def browser_url_tail(q):
    """The last path segment of the history entry whose title or address best matches the question's words."""
    from urllib.parse import urlparse
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    stop = {"what", "which", "last", "part", "address", "profile", "history", "firefox", "chrome", "chromium", "browser",
            "still", "holds", "longer", "used", "example", "that", "this", "with", "from", "held", "their", "old"}
    words = {w.lower() for w in re.findall(r"[A-Za-z]{4,}", q.split("(")[0])} - stop - set(users)
    best = []
    for h in home_dirs():
        if users and os.path.basename(h) not in users:
            continue
        for db in browser_dbs(h):
            for u, t in history_entries(db):
                seg = urlparse(u).path.rstrip("/").rsplit("/", 1)[-1]
                if not seg:
                    continue
                toks = {w[:5] for w in re.findall(r"[a-z]{4,}", (t + " " + u).lower())}
                sc = sum(1 for w in words if w[:5] in toks)
                best.append((sc, seg, u))
    if not best:
        return [], "no history entries"
    top = max(b[0] for b in best)
    if top == 0:
        return [], f"no history title matches the question: {[b[2] for b in best][:3]}"
    vals = sorted({b[1] for b in best if b[0] == top})
    return vals, f"best-matching history entries: {[b[2] for b in best if b[0] == top][:3]}"


def s_browser_value(q):
    """A value shaped like the question's EXAMPLE (a chip, order or ticket number) in a user's browser history URLs."""
    if re.search(r"last (part|segment|piece) of (its|the) (address|url|link)", q, re.I):
        return browser_url_tail(q)
    shape = example_shape(q)
    if not shape:
        return [], "the question's example has no distinctive shape"
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    vals, src = set(), []
    for h in home_dirs():
        if users and os.path.basename(h) not in users:
            continue
        for db in browser_dbs(h):
            for u in history_urls(db):
                from urllib.parse import unquote
                for v in shape.findall(unquote(u)):
                    vals.add(v); src.append(u)
    return sorted(vals), f"values shaped like the example in history: {src[:3]}"


def s_trash_time(q):
    """When a file was moved to a desktop Trash (.trashinfo DeletionDate): the time, or the date, as asked."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)(?:'s\b|\s+(?:moved|deleted|put|sent|threw))", q)
    infos = []
    for h in home_dirs():
        if users and os.path.basename(h) not in users:
            continue
        infos += glob.glob(os.path.join(h, ".local/share/Trash/info/*.trashinfo"))
    infos += glob.glob("/.Trash-*/info/*.trashinfo") + glob.glob("/media/*/*/.Trash-*/info/*.trashinfo")
    words = {w.lower() for w in re.findall(r"[A-Za-z]{4,}", q)} - {"what", "time", "when", "desktop", "trash", "deleted", "recorded", "example", "into", "from", "with", "this", "that", "they", "their", "moved", "file"}
    hits = []
    for f in infos:
        t = open(f, errors="replace").read()
        m = re.search(r"DeletionDate=(\d{4}-\d\d-\d\d)T(\d\d:\d\d)(:\d\d)?", t)
        if m:
            pth = re.search(r"(?m)^Path=(.*)$", t)
            name = (pth.group(1) if pth else os.path.basename(f)).lower()
            hits.append((sum(1 for w in words if w[:5] in name or (len(w) == 4 and w in name)), f, m))
    if not hits:
        return [], "no Trash entries"
    top = max(h[0] for h in hits)
    hits = [h for h in hits if h[0] == top]
    want_date = re.search(r"\b(date|day|which day|when)\b", q, re.I) and not re.search(r"\btime\b", q, re.I)
    ex = re.search(r"EXAMPLE:\s*(\d{4}-\d\d-\d\d)?([ T])?(\d\d:\d\d(:\d\d)?)?", q)  # the EXAMPLE's form: date, seconds, both
    if ex and (ex.group(1) or ex.group(3)):
        vals = sorted({(m.group(1) if ex.group(1) else "") + ((ex.group(2) or " ") if ex.group(1) and ex.group(3) else "") +
                       (m.group(2) + ((m.group(3) or "") if ex.group(4) else "") if ex.group(3) else "") for _, _, m in hits})
    else:
        vals = sorted({m.group(1) if want_date else m.group(2) for _, _, m in hits})
    return vals, f"Trash entries: {[os.path.basename(f) for _, f, _ in hits][:4]}"


def s_samba_path(q):
    """The directory a named Samba share serves (testparm, else smb.conf)."""
    m = re.search(r"share\s+(?:called|named)\s+['\"]?\[?([\w$.-]+)", q, re.I) or re.search(r"share\s+['\"]?\[?([\w$.-]+)\]?['\"]?", q, re.I) or re.search(r"['\"]?\[?([\w$.-]+)\]?['\"]?\s+share", q, re.I)
    if not m:
        return [], "no share named in the question"
    name = m.group(1).lower()
    for src in (sh(["testparm", "-s"], 30), *(open(f, errors="replace").read() for f in
                ("/etc/samba/smb.conf", "/usr/local/etc/smb4.conf", "/usr/local/etc/smb.conf") if os.path.isfile(f))):
        sec = None
        for l in src.splitlines():
            h = re.match(r"\s*\[([^\]]+)\]", l)
            if h:
                sec = h.group(1).strip().lower(); continue
            p = re.match(r"\s*path\s*=\s*(\S.*?)\s*$", l, re.I)
            if p and sec == name:
                return [p.group(1)], f"[{name}] path in the Samba configuration"
    return [], f"no [{name}] share with a path"


def s_note_decode(q):
    """A file in the folder the question names whose text is encoded (hex, base64, base32, binary): the value shaped
    like the EXAMPLE in the decoded text, or the decoded text itself."""
    dirs = folders_in(q) or [os.path.join(h, d) for h in named_homes(q) for d in ("Documents", "Desktop", "")]
    shape = example_shape(q)
    texts = []
    for d in dirs:
        for f in sorted(glob.glob(os.path.join(d, "*"))):
            if not os.path.isfile(f) or os.path.getsize(f) > 65536:
                continue
            raw = open(f, errors="replace").read().strip()
            for kind, val in decode_candidates(raw):
                texts.append((f, kind, val.strip()))
    if not texts:
        return [], f"no encoded file in {dirs[:3]}"
    # "tape 0417 in /x": only the file whose name holds a number or word the question gives, when one does.
    marks = [t for t in re.findall(r"\b[A-Za-z]*\d[A-Za-z0-9]{1,}\b", q) if not t.isalpha()]
    named = [x for x in texts if any(m.lower() in os.path.basename(x[0]).lower() for m in marks)]
    texts = named or texts
    if re.search(r"\bpassword|\bpassphrase", q, re.I):
        pw = sorted({m.group(1) for _, _, t in texts
                     for m in [re.search(r"(?:password|passwd|passphrase|\bpw)\s*[:=]?\s*(\S+)\s*$", t, re.I)
                               or re.search(r"\S\s*/\s*(\S+)\s*$", t)] if m})
        if pw:
            return pw, f"decoded {[(os.path.basename(f), k) for f, k, _ in texts][:3]}: password after the account"
    if shape:
        vals = sorted({v for _, _, t in texts for v in shape.findall(t)})
        if vals:
            return vals, f"decoded {[(os.path.basename(f), k) for f, k, _ in texts][:3]}"
    vals = sorted({pick_from_sentence(q, t) or t for _, _, t in texts})
    return vals, f"decoded {[(os.path.basename(f), k) for f, k, _ in texts][:3]}"


def s_db_login_role(q):
    """The database role one address signed in as after failing several times (PostgreSQL and MariaDB/MySQL logs)."""
    rotated = wants_rotated(q)
    text = all_logs(["postgresql/*.log", "mysql/error.log", "mysql/mysql.log", "mysql.log"], rotated_only=rotated)
    host_of, fails, seq, got = {}, {}, 0, []
    for l in text.splitlines():
        pid = re.search(r"\[(\d+)\]", l)
        pid = pid.group(1) if pid else None
        m = re.search(r"connection received: host=([^\s]+)", l)
        if m and pid:
            host_of[pid] = m.group(1)
            continue
        if re.search(r"password authentication failed|authentication failed for user|Access denied for user", l, re.I):
            h = host_of.get(pid) or (re.search(r"@'([^']+)'", l) or [None, None])[1]
            fails[h] = fails.get(h, 0) + 1
            seq += 1
            continue
        m = re.search(r"connection authorized: user=(\S+)", l)
        if m:
            h = host_of.get(pid)
            # By address when the failures carry one; else (PostgreSQL logs a host only on connections that get far
            # enough) the sign-in that directly follows two or more failures.
            if (h and fails.get(h, 0) >= 2) or (seq >= 2 and not any(k for k in fails if k)):
                got.append((h, m.group(1)))
            seq = 0
    if not got:
        return [], "no sign-in after failures in the database logs"
    return sorted({r for _, r in got}), f"signed in after failures: {got[:3]}"


SALE_WORDS = ("sale", "sell", "sold", "offer", "listing", "list", "item", "buy", "auction", "market", "price")


def history_entries(db):
    """(url, title) rows of one history database (read from a copy, as in history_urls)."""
    sql = "select url, coalesce(title,'') from moz_places" if db.endswith("places.sqlite") else \
        "select url, coalesce(title,'') from urls"
    try:
        import sqlite3, tempfile
        with tempfile.TemporaryDirectory() as t:
            c = os.path.join(t, "h.sqlite")
            shutil.copy2(db, c)
            for ext in ("-wal", "-shm"):  # a browser (or a planted copy) can keep recent rows only in the WAL
                if os.path.exists(db + ext):
                    shutil.copy2(db + ext, c + ext)
            con = sqlite3.connect(c)
            try:
                return [(r[0], r[1]) for r in con.execute(sql) if r and r[0]]
            finally:
                con.close()
    except Exception:
        try:
            return [(r["url"], r.get("title") or "") for r in sqlite_ro_rows(db, "moz_places" if db.endswith("places.sqlite") else "urls")
                    if r.get("url")]
        except Exception:
            return [(u, "") for u in history_urls(db)]


def s_browser_site(q):
    """The site in a user's browser history that the question describes ("on which site were the lots offered for
    sale"): the host whose URLs and titles share the most words with the question, sale words counting most."""
    from urllib.parse import urlparse
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    stop = STOP_SENT | {"which", "what", "site", "website", "domain", "history", "profile", "browser", "still", "longer",
                        "used", "example", "chromium", "chrome", "firefox", "were", "where", "old"}
    words = {w.lower()[:4] for w in re.findall(r"[A-Za-z]{3,}", q.split("(")[0]) if w.lower() not in stop}
    sale = bool(re.search(r"sale|sold|sell|offered|listed|auction", q, re.I))
    bypass = bool(re.search(r"get (round|around|past)|bypass|circumvent|evade|unblock|get through", q, re.I))
    score = {}
    shown = {}   # the host as the history shows it (www. kept), answered when the question's example has a www. too
    keep_www = bool(re.search(r"EXAMPLE:\s*www\.", q, re.I))
    for h in home_dirs():
        if users and os.path.basename(h) not in users:
            continue
        for db in browser_dbs(h):
            for url, title in history_entries(db):
                full = (urlparse(url).hostname or "").lower()
                host = full.removeprefix("www.")
                if not host:
                    continue
                if full.startswith("www.") or host not in shown:
                    shown[host] = full
                toks = {t.lower()[:4] for t in re.findall(r"[A-Za-z]{3,}", url + " " + title)}
                sc = 3 * len(words & toks) + (3 * sum(1 for w in SALE_WORDS if w[:4] in toks) if sale else 0) + \
                    (3 * sum(1 for w in ("bypass", "round", "around", "unblock", "circumvent", "evade", "tunnel", "vpn") if w[:4] in toks) if bypass else 0)
                score[host] = max(score.get(host, 0), sc)  # its best page: many visits do not make it the site described
    if not score:
        return [], "no browser history"
    top = max(score.values())
    best = sorted(h for h, v in score.items() if v == top and v > 0)
    if keep_www:
        best = [shown.get(h, h) for h in best]
    return best, f"site scores: {sorted(score.items(), key=lambda x: -x[1])[:4]}"


def web_access_text(rotated):
    """Text of the web servers' access logs (nginx, Apache on Debian and FreeBSD); rotated ones only if asked."""
    text = ""
    for g in ("/var/log/nginx/*access*", "/var/log/apache2/*access*", "/var/log/httpd/*access*", "/var/log/httpd-access.log*",
              "/var/log/lighttpd/*access*"):
        for f in sorted(glob.glob(g)):
            if rotated and not re.search(r"\.(\d+|gz|bz2|xz|zst)$", f):
                continue
            text += read_maybe_gz(f) if f.endswith(".gz") else (open(f, errors="replace").read() if os.path.isfile(f) else "")
    return text


def s_traversal(q):
    """The file a path-traversal request (../ in a URL, percent-encoded or not) read, from the web access logs."""
    rotated = wants_rotated(q)
    files, got, ips = [], set(), {}
    for line in web_access_text(rotated).splitlines():
        m = re.search(r'"(?:GET|POST|HEAD|PUT) (\S+)(?:[^"]*" (\d{3}))?', line)
        if not m:
            continue
        raw = unquote(unquote(m.group(1)))
        for v in re.findall(r"(?:\.\.[/\\])+([^&\s\"#]+)", raw):
            files.append("/" + v.replace("\\", "/").lstrip("/"))
            ips.setdefault(files[-1], set()).add(line.split()[0])
            if (m.group(2) or "").startswith("2"):
                got.add(files[-1])
    if not re.search(r"\b(tr(y|ied)|attempt\w*|asked for|requested)\b", q, re.I):  # "Which file was read?": not one the server refused
        files = got or files
    if asks_address(q):
        ips = sorted(set().union(*(ips[f] for f in files)))
        return ips, f"path traversal requests from {ips[:4]}, for {sorted(set(files))[:4]}"
    files = sorted(set(files))
    return files, f"path traversal requests read: {files[:4]}" if files else "no ../ request in the access logs"


def s_repl_history_host(q):
    """The host an interactive-interpreter history (Python, Node, irb, psql is elsewhere) sent data to."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    homes = named_homes(q) or [h for h in home_dirs() if not users or os.path.basename(h) in users]
    hosts, ev = [], []
    send = bool(re.search(r"sent|post|upload|send|exfil", q, re.I))
    for h in homes:
        for n in (".python_history", ".node_repl_history", ".irb_history", ".pry_history", ".php_history", ".lua_history"):
            f = os.path.join(h, n)
            if not os.path.isfile(f):
                continue
            for l in open(f, errors="replace").read().splitlines():
                if send and not re.search(r"urlopen|requests\.(post|put)|post\(|fetch\(|http\.request|Net::HTTP|curl|data=|\.encode\(", l):
                    continue
                for u in re.findall(r"(?:https?|ftp)://([^/\s:'\"]+)", l):
                    hosts.append(u.lower()); ev.append(f"{f}: {l.strip()[:80]}")
    return sorted(set(hosts)), "; ".join(ev[:3]) or "no URL in an interpreter history"


def s_proxy_upload_host(q):
    """The host a client uploaded to (POST/PUT) through a proxy, from squid's access log (native format: epoch,
    elapsed, client, code/status, bytes, method, URL). The client address the question names; evening hours first
    when it says so."""
    from urllib.parse import urlparse
    rotated = wants_rotated(q)
    text = all_logs(["squid/access.log", "squid3/access.log", "squid/access_log"], rotated_only=rotated)
    ips = set(re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", q))
    hits = []
    for l in text.splitlines():
        f = l.split()
        if len(f) < 7 or not re.match(r"\d{9,}(\.\d+)?$", f[0]):
            continue
        if ips and f[2] not in ips:
            continue
        if f[5].upper() not in ("POST", "PUT"):
            continue
        host = urlparse(f[6] if "://" in f[6] else "http://" + f[6]).hostname
        if host:
            hits.append((time.gmtime(float(f[0])).tm_hour, host))
    if re.search(r"evening|night|late", q, re.I) and any(h >= 18 or h < 3 for h, _ in hits):
        hits = [x for x in hits if x[0] >= 18 or x[0] < 3]
    vals = sorted({h for _, h in hits})
    return vals, f"uploads through the proxy: {hits[:4]}" if hits else "no POST/PUT in the proxy log"


def s_dm_login_program(q):
    """The program the display manager runs as root at a desktop login (LightDM *-script keys, GDM script folders)
    that no package installed."""
    progs = []
    for f in sorted(glob.glob("/etc/lightdm/lightdm.conf") + glob.glob("/etc/lightdm/lightdm.conf.d/*.conf") +
                    glob.glob("/usr/share/lightdm/lightdm.conf.d/*.conf")):
        for l in open(f, errors="replace").read().splitlines():
            m = re.match(r"\s*(session-setup|session-cleanup|greeter-setup|display-setup)-script\s*=\s*(\S+)", l)
            if m and m.group(2).startswith("/"):
                progs.append((f, m.group(2)))
    for f in sorted(glob.glob("/etc/gdm3/PostLogin/*") + glob.glob("/etc/gdm3/PreSession/*") + glob.glob("/etc/gdm/PostLogin/*")):
        for l in open(f, errors="replace").read().splitlines():
            for p in re.findall(r"(?:^|\s)(/[\w./-]+)", l):
                if os.path.isfile(p):
                    progs.append((f, p))
    odd = [p for _, p in progs if not is_pkg_path(p)]
    vals = sorted(set(odd or [p for _, p in progs]))
    return vals, f"display manager login programs: {progs[:4]}" if progs else "no display manager login script"


def random_label(l):
    """A DNS label that looks generated (data carried out through DNS): long, letters and digits, few vowels."""
    if len(l) < 10 or not re.fullmatch(r"[a-z0-9-]+", l):
        return False
    vowels = sum(c in "aeiou" for c in l) / len(l)
    return vowels < 0.3 or bool(re.search(r"\d", l) and re.search(r"[a-z]", l))


def s_dns_tunnel_domain(q):
    """The domain under which one client looked up many long, random-looking names (DNS tunnelling), from BIND
    query logs, dnsmasq or the system log."""
    rotated = wants_rotated(q)
    text = all_logs(["named/query.log", "named/queries.log", "bind/query.log", "named/named.log", "dnsmasq.log",
                     "query.log", "syslog", "messages"], rotated_only=rotated)
    text += "\n" + "\n".join(open(f, errors="replace").read() for f in glob.glob("/var/log/named/*") + glob.glob("/var/log/bind/*")
                             if os.path.isfile(f) and not f.endswith(".gz") and not rotated)
    count = {}
    for name in re.findall(r"(?:query(?:\[\w+\])?:?\s+|\()([A-Za-z0-9.-]+\.[A-Za-z]{2,})[)\s]", text):
        labels = name.lower().rstrip(".").split(".")
        if len(labels) >= 3 and random_label(labels[0]):
            parent = ".".join(labels[1:])
            count[parent] = count.get(parent, 0) + 1
    hits = sorted((n, d) for d, n in count.items() if n >= 3)
    vals = [hits[-1][1]] if hits else []
    return vals, f"random-label lookups by domain: {dict(sorted(count.items(), key=lambda x: -x[1])[:3])}" if count else "no DNS query log lines"


def s_history_upload_host(q):
    """The host a shell history sent a file to (curl -F/-T/--data @file, wget --post-file, scp/rsync to host:, nc host)."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    hosts, ev = [], []
    for p, l in history_lines():
        if users and not any(f"/{u}/" in p for u in users):
            continue
        hs = []
        if re.search(r"\bcurl\b.*(\s-F\s|\s--form\b|\s-T\s|--upload-file|--data(-binary)?\s+@|\s-d\s+@)", l) or \
                re.search(r"\bwget\b.*--post-(file|data)", l):
            hs = re.findall(r"(?:https?|ftp)://([^/\s:'\"]+)", l)
        elif re.search(r"\b(scp|rsync|sftp)\b", l):
            hs = re.findall(r"(?:\s|@)([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+):", l)
        elif re.search(r"\b(nc|ncat|netcat|socat)\b.*<", l):
            hs = re.findall(r"\b(?:nc|ncat|netcat)\s+(?:-\S+\s+)*([A-Za-z0-9.-]+\.[A-Za-z]{2,})\s+\d+", l)
        for h in hs:
            if h.lower() not in hosts:
                hosts.append(h.lower()); ev.append(f"{p}: {l.strip()[:80]}")
    return hosts, "; ".join(ev[:4]) or "no upload in any shell history"


def s_mail_attachment_port(q):
    """A TCP port a message (or its attachment) in a local mailbox asks to be opened."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    ports, ev = set(), []
    for f in mailboxes(users):
        for part in mail_parts(open(f, errors="replace").read()):
            for m in re.finditer(r"\bport\s*(?:number\s*)?[:=#]?\s*(\d{2,5})\b|\b(\d{2,5})/tcp\b|\btcp(?:\s+port)?\s+(\d{2,5})\b", part, re.I):
                v = next(g for g in m.groups() if g)
                if 1 <= int(v) <= 65535:
                    ports.add(v); ev.append(f"{f}: {part[max(0, m.start() - 30):m.end()].strip()[:70]}")
    return sorted(ports), "; ".join(ev[:3]) or "no port named in a local mailbox"


def s_dns_zone_ip(q):
    """The address a zone from no package in BIND's local configuration sends a name to."""
    confs = [c for c in ("/etc/bind/named.conf.local", "/etc/bind/named.conf", "/etc/named.conf",
                         "/usr/local/etc/namedb/named.conf") if os.path.isfile(c)]
    ips, ev = set(), []
    for c in confs:
        t = re.sub(r"(?m)^\s*(//|#).*$", "", open(c, errors="replace").read())
        for m in re.finditer(r'zone\s+"([^"]+)"\s*(?:IN\s*)?\{(.*?)\}\s*;', t, re.S):
            zn, body = m.group(1), m.group(2)
            if not re.search(r"type\s+(master|primary)", body):
                continue
            fm = re.search(r'file\s+"([^"]+)"', body)
            if not fm:
                continue
            zf = fm.group(1) if fm.group(1).startswith("/") else os.path.join("/var/cache/bind", fm.group(1))
            if not os.path.isfile(zf) or is_pkg_path(zf):
                continue
            for l in open(zf, errors="replace").read().splitlines():
                l = l.split(";")[0]
                am = re.search(r"\bIN\s+A\s+(\d{1,3}(?:\.\d{1,3}){3})\b|\sA\s+(\d{1,3}(?:\.\d{1,3}){3})\b", l)
                if am:
                    ip = am.group(1) or am.group(2)
                    if not re.match(r"(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", ip):
                        ips.add(ip); ev.append(f"{zn}: {l.strip()[:60]}")
    return sorted(ips), "; ".join(ev[:3]) or "no local zone with an outside address"


def s_sasl_after_fail(q):
    """The mailbox (SASL user name) an address finally signed in to after failing on many, from the mail log."""
    rotated = wants_rotated(q)
    text = all_logs(["mail.log", "maillog", "mail.info", "mail.warn"], rotated_only=rotated)
    fails, ok = {}, []
    for l, times in log_events(text):
        l = re.sub(r"^.*?\s[\w./-]+(\[\d+\])?:\s+", "", l, count=1)  # "postfix/smtpd[1234]: " holds a process ID, no address
        um = re.search(r"sasl_username=([^\s,]+)", l)
        # Postfix: unknown[IP]; Dovecot: rip=IP
        ipm = re.search(r"\brip=([0-9a-fA-F.:]*[0-9a-fA-F])|\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)\]", l)
        if not ipm:
            continue
        ip = ipm.group(1) or ipm.group(2)
        if re.search(r"SASL [\w-]+ authentication failed|auth failed|authentication failure", l, re.I):
            n = re.search(r"auth failed, (\d+) attempts", l)
            fails[ip] = fails.get(ip, 0) + (int(n.group(1)) if n else 1) * times
        elif um and fails.get(ip, 0) >= 2:
            ok.append((ip, um.group(1)))
        elif re.search(r"imap-login: Login: user=<([^>]+)>", l) and fails.get(ip, 0) >= 2:
            ok.append((ip, re.search(r"user=<([^>]+)>", l).group(1)))
    vals = sorted({u for _, u in ok})
    return vals, f"sign-ins after failures: {ok[:3]}" if ok else f"no sign-in after failures (failing addresses: {list(fails)[:3]})"


def s_alias_pipe(q):
    """The mail alias whose messages are piped into a program (from no package first)."""
    hits = []
    for f in ("/etc/aliases", "/etc/mail/aliases", "/usr/local/etc/postfix/aliases", "/etc/postfix/aliases"):
        if not os.path.isfile(f):
            continue
        for l in open(f, errors="replace").read().splitlines():
            m = re.match(r"\s*([^#:\s]+)\s*:\s*(.*)$", l)
            if not m or "|" not in m.group(2):
                continue
            pm = re.search(r"\|\s*\"?\s*(/[^\s\",]+)", m.group(2))
            prog = pm.group(1) if pm else ""
            hits.append((not (prog and is_pkg_path(prog)), m.group(1), prog))
    odd = [h for h in hits if h[0]] or hits
    return sorted({h[1] for h in odd}), f"aliases that pipe to a program: {[(a, p) for _, a, p in hits][:4]}" if hits else "no alias pipes to a program"


def s_service_log_client(q):
    """The address of a client from outside this machine in a service's own log (/var/log/<service>/...), the
    service being a word of the question that names a log folder or file."""
    rotated = wants_rotated(q)
    words = {w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9_-]{2,}", q)}
    names = []
    for w in sorted(words):
        if glob.glob(f"/var/log/{w}/*"):
            names += [f"{w}/*"]
        if glob.glob(f"/var/log/{w}.log*") or glob.glob(f"/var/log/{w}-*.log*"):
            names += [f"{w}.log", f"{w}-*.log"]
    if not names:
        return [], "no log folder or file named in the question"
    globs = []
    for n in names:
        globs += [f"/var/log/{n}"] if n.endswith("/*") else ([f"/var/log/{n}.*"] if rotated else [f"/var/log/{n}", f"/var/log/{n}.*"])
    if rotated:
        globs = [g for g in globs if not g.endswith("/*")] + [f"/var/log/{n[:-2]}/*.gz" for n in names if n.endswith("/*")] + \
            [f"/var/log/{n[:-2]}/*.[0-9]*" for n in names if n.endswith("/*")]
    text = logs(globs)
    own = set(re.findall(r"inet6?\s+([0-9a-f.:]+)", sh("ifconfig -a 2>/dev/null || ip -o addr 2>/dev/null")))
    ips = []
    for m in re.finditer(r"(?:Accepted|accepted|connect\w*|from|client|addr=)[^\d\n]{0,20}(\d{1,3}(?:\.\d{1,3}){3})", text):
        ip = m.group(1)
        if ip.startswith("127.") or ip in own or ip == "0.0.0.0":
            continue
        if ip not in ips:
            ips.append(ip)
    # "from outside the <site>": an address off the private networks comes first when there is one
    if re.search(r"\b(outside|external|foreign|stranger|not (one of )?(the|our|ours)\b)", q, re.I):
        ips = [i for i in ips if not PRIVATE_RE.match(i)] or ips
    return ips, f"outside clients in {names[:3]}: {ips[:4]}" if ips else f"no outside client in {names[:3]}"


def s_redis_history_key(q):
    """The key a redis-cli history SET to a planted SSH key or cron line (saved into a file by CONFIG SET dir)."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    keys, ev = [], []
    for h in home_dirs():
        if users and os.path.basename(h) not in users:
            continue
        p = os.path.join(h, ".rediscli_history")
        if not os.path.isfile(p):
            continue
        for l in open(p, errors="replace").read().splitlines():
            m = re.match(r"\s*(?:SET|set|SETNX|setnx)\s+(\S+)\s+(.*)$", l)
            if m and re.search(r"ssh-(rsa|ed25519|dss)|ecdsa-sha2|\*\s+\*\s+\*|/bin/(ba)?sh|\bnc\b", m.group(2)):
                k = m.group(1).strip("'\"")
                if k not in keys:
                    keys.append(k); ev.append(f"{p}: {l.strip()[:80]}")
    return keys, "; ".join(ev[:3]) or "no SET of a key or cron line in a redis-cli history"


def s_mqtt_client_id(q):
    """The client ID in a Mosquitto log of a client that connected from outside / without a user name. Mosquitto logs
    'New client connected from IP:port as ID (p2, c1, k60, u'user')'; the u'...' part is missing for anonymous ones."""
    rotated = wants_rotated(q)
    globs = ["/var/log/mosquitto/*.gz", "/var/log/mosquitto/*.[0-9]*"] if rotated else ["/var/log/mosquitto/*"]
    text = logs(globs)
    own = set(re.findall(r"inet6?\s+([0-9a-f.:]+)", sh("ip -o addr 2>/dev/null || ifconfig -a 2>/dev/null")))
    rows = []
    for m in re.finditer(r"New client connected from \[?([0-9a-fA-F.:]+?)\]?:(\d+) as (\S+) \(([^)]*)\)", text):
        ip, cid, flags = m.group(1), m.group(3), m.group(4)
        rows.append((ip, cid, "u'" not in flags))
    if not rows:
        return [], "no 'New client connected' line in the Mosquitto logs"
    nets = {".".join(ip.split(".")[:3]) for ip, _, _ in rows if ip.count(".") == 3 and not ip.startswith("127.")}
    common = max(nets, key=lambda n: sum(1 for ip, _, _ in rows if ip.startswith(n + "."))) if nets else ""
    mixed = len({bool(PRIVATE.match(n + ".1")) for n in nets}) == 2
    def outside(ip):
        if ip.startswith("127.") or ip in own:
            return False
        if mixed:  # private and public addresses: the public ones are outside, however often they reconnect
            return not PRIVATE.match(ip)
        return not (common and ip.startswith(common + ".") and len(nets) > 1)
    pick = [r for r in rows if r[2] and outside(r[0])] if re.search(r"without a user|no user|anonymous", q, re.I) else []
    pick = pick or [r for r in rows if outside(r[0]) and r[2]] or [r for r in rows if r[2]]
    ids = list(dict.fromkeys(c for _, c, _ in pick))
    return ids, f"{len(rows)} client connection(s); picked {[(i, c) for i, c, _ in pick[:3]]}"


def s_mqtt_bridge_address(q):
    """The address a Mosquitto bridge ("connection NAME" ... "address HOST:PORT") copies messages to."""
    addrs = []
    for f in ["/etc/mosquitto/mosquitto.conf"] + sorted(glob.glob("/etc/mosquitto/conf.d/*")):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        if not re.search(r"^\s*connection\s+\S", t, re.M):
            continue
        for m in re.finditer(r"^\s*address(?:es)?\s+(.+)$", t, re.M):
            for a in re.split(r"[\s,]+", m.group(1).strip()):
                host = a.rsplit(":", 1)[0] if a.count(":") == 1 else a
                if host and not host.startswith("127.") and host != "localhost":
                    addrs.append(host)
    addrs = list(dict.fromkeys(addrs))
    return addrs, f"bridge addresses in the Mosquitto config: {addrs}" if addrs else "no bridge (connection/address) in the Mosquitto config"


def s_program_log_outside_ip(q):
    """An address from outside the local network in the system-log lines of a program the question names
    ("snmpd receiving requests from an address outside the station"). The program is the question word that some
    log line carries as its tag (prog[pid]:); the local network is the /24 most of that program's peers share."""
    rotated = wants_rotated(q)
    text = all_logs(["syslog", "messages", "daemon.log", "user.log", "auth.log", "security"], rotated_only=rotated)
    words = {w for w in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,}", q)}
    progs = [t for w in sorted(words) for t in (w, w + "d")  # "finger queries" are logged by fingerd
             if re.search(r"(?:^|\s)" + re.escape(t) + r"\[\d+\]:", text)]
    if not progs:
        return [], "no program of the question tags a system-log line"
    own = set(re.findall(r"inet6?\s+([0-9a-f.:]+)", sh("ip -o addr 2>/dev/null || ifconfig -a 2>/dev/null")))
    ips = []
    for l in text.splitlines():
        if any(re.search(r"(?:^|\s)" + re.escape(p) + r"\[\d+\]:", l) for p in progs):
            for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", l):
                if not ip.startswith(("127.", "0.")) and ip not in own:
                    ips.append(ip)
    if not ips:
        return [], f"no address in the lines of {progs}"
    nets = {}
    for ip in dict.fromkeys(ips):  # distinct addresses per /24: one busy outsider does not make a network
        nets[ip.rsplit(".", 1)[0]] = nets.get(ip.rsplit(".", 1)[0], 0) + 1
    # A tie (one local peer, one outsider) goes to the private range: 10/8, 172.16/12, 192.168/16 are the inside.
    # It goes there too when several outsiders share a public /24: that is the inside only when no private one is seen.
    home = max(nets, key=lambda n: (bool(PRIVATE.match(n + ".1")), nets[n])) if len(nets) > 1 else None
    out = list(dict.fromkeys(ip for ip in ips if not home or not ip.startswith(home + ".")))
    if re.search(r"\b(which|what)\s+(local\s+)?(account|user)", q, re.I) and out:
        # "About which local account did that address ask most often?": the account named most in its lines.
        users = {u.pw_name for u in pwd.getpwall()}
        count = {}
        for l in text.splitlines():
            if any(re.search(r"(?:^|\s)" + re.escape(p) + r"\[\d+\]:", l) for p in progs) and any(ip in l for ip in out):
                for w in re.findall(r"[a-z_][a-z0-9_-]*", l.split("]:", 1)[-1]):
                    if w in users:
                        count[w] = count.get(w, 0) + 1
        if count:
            top = max(count.values())
            return sorted(u for u, c in count.items() if c == top), f"{progs} lines from {out[:3]}: accounts {count}"
        return [], f"{progs}: no local account named in the lines from {out[:3]}"
    return out, f"{progs}: addresses {list(dict.fromkeys(ips))[:5]}, local net {home}"


def viminfo_commands():
    """Lines of the "Command Line History" part of every user's .viminfo (":w !nc host 9100"): (file, command)."""
    out = []
    for h in home_dirs():
        f = os.path.join(h, ".viminfo")
        try:
            text = open(f, errors="replace").read()
        except OSError:
            continue
        part = re.split(r"^# Command Line History.*$", text, maxsplit=1, flags=re.M)
        if len(part) == 2:
            for l in part[1].split("\n# ", 1)[0].splitlines():
                if l.startswith(":"):
                    out.append((f, l[1:]))
    return out


NET_TOOL_HOST = re.compile(r"\b(?:nc|ncat|netcat|socat|telnet|ssh|sftp|ftp|mail|curl|wget)\b[^|;&]*?\s(?:-\S+\s+)*"
                           r"(?:[\w.-]+@)?([A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+)(?=[\s:/]|$)"
                           r"|\b(?:scp|rsync)\b[^|;&]*?\s(?:[\w.-]+@)?([A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+):"
                           r"|(?:https?|ftp)://([A-Za-z0-9.-]+)")
FILE_EXT = re.compile(r"\.(csv|txt|tgz|gz|tar|zip|sh|py|log|conf|cfg|json|xml|html?|pdf|docx?|xlsx?|odt|ods|md|sql|bak)$", re.I)


def lesshst_commands():
    """Shell commands typed at less's own prompt (the ".shell" part of every user's .lesshst): (file, command)."""
    out = []
    for h in home_dirs():
        f = os.path.join(h, ".lesshst")
        try:
            part = None
            for l in open(f, errors="replace").read().splitlines():
                if l.startswith("."):
                    part = l[1:]
                elif part == "shell" and l.startswith('"'):
                    out.append((f, "!" + l[1:]))
        except OSError:
            continue
    return out


def s_editor_history_host(q):
    """vim's own history (.viminfo) of a command run from inside the editor that sends a file over the network
    (":w !nc host 9100", ":!scp f host:"): the host. Only the homes of accounts the question names, when it names one."""
    homes = named_homes(q)
    hosts, ev = [], []
    for f, c in viminfo_commands() + lesshst_commands():
        if homes and not any(f.startswith(h.rstrip("/") + "/") for h in homes):
            continue
        if "!" not in c:
            continue
        for m in NET_TOOL_HOST.finditer(c):
            h = next(g for g in m.groups() if g)
            if not FILE_EXT.search(h) and h not in hosts:
                hosts.append(h.lower())
                ev.append(f"{f}: :{c[:80]}")
    return hosts, "; ".join(ev[:3]) or "no network command in any .viminfo command history"


MAIL_ADDR = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")


def s_cron_mail_address(q):
    """Cron mailed a user a job's output: the e-mail address in that output (the job's report), not the addresses
    of the mail's own headers. Mailboxes of the accounts the question names (all when none is named)."""
    users = [os.path.basename(h) for h in named_homes(q)]
    found, ev = [], []
    for mb in mailboxes(users) or mailboxes([]):
        try:
            text = open(mb, errors="replace").read()
        except OSError:
            continue
        for msg in re.split(r"(?m)^From \S+.*$", text):
            head, _, body = msg.partition("\n\n")
            if not re.search(r"(?im)^(Subject:\s*Cron\b|From:.*Cron Daemon)", head):
                continue
            own = set(MAIL_ADDR.findall(head))
            for a in MAIL_ADDR.findall(body):
                if a not in own and a not in found:
                    found.append(a)
                    ev.append(f"{mb}: {re.search(r'(?im)^Subject:.*$', head).group(0)[:70] if re.search(r'(?im)^Subject:', head) else 'cron mail'}")
    return found, "; ".join(ev[:3]) or "no cron mail with an address in its body"


INETD_STOCK = {"ftp", "ssh", "telnet", "shell", "login", "exec", "comsat", "ntalk", "talk", "finger", "tftp", "bootps",
               "daytime", "time", "echo", "discard", "chargen", "auth", "ident", "pop3", "imap4", "imap", "uucp",
               "swat", "rsync", "netbios-ssn", "netbios-ns", "ntp", "nntp", "smtp", "sunrpc", "printer", "kerberos-sec"}
BACKDOOR_NAMES = {"ingreslock", "rootshell", "backdoor", "bindshell", "elite", "netbus", "subseven"}


def inetd_lines():
    """Active service lines of /etc/inetd.conf (and xinetd's services): (service, proto, user, program, args)."""
    out = []
    for f in ["/etc/inetd.conf"] + glob.glob("/etc/inetd.d/*"):
        try:
            for l in open(f, errors="replace"):
                w = l.split()
                if len(w) >= 6 and not l.lstrip().startswith("#"):
                    out.append((w[0], w[2], w[4].split(":")[0], w[5], " ".join(w[6:])))
        except OSError:
            pass
    return out


def service_port(name, proto="tcp"):
    if name.isdigit():
        return name
    try:
        return str(socket.getservbyname(name, "udp" if proto.startswith("udp") else "tcp"))
    except OSError:  # no /etc/services entry (or no /etc/services): the ports backdoors use most
        return {"ingreslock": "1524", "rootshell": "1524", "elite": "31337", "netbus": "12345", "subseven": "27374"}.get(name.lower())


def s_inetd_port(q):
    """The extra service inetd offers on a backdoor port: its port number. A known backdoor service name first
    (ingreslock), then a line that runs a program as root that the system did not ship, then names not in the
    stock inetd.conf."""
    lines = inetd_lines()
    if not lines:
        return [], "no active line in /etc/inetd.conf"
    pick = [l for l in lines if l[0].lower() in BACKDOOR_NAMES]
    pick = pick or [l for l in lines if l[3] != "internal" and not l[3].startswith(("/usr/libexec/", "/usr/sbin/", "/usr/lib/"))]
    pick = pick or [l for l in lines if l[0].lower() not in INETD_STOCK]
    ports = sorted({p for l in pick for p in [service_port(l[0], l[1])] if p})
    return ports, "inetd lines: " + "; ".join(f"{l[0]} {l[1]} {l[2]} {l[3]}" for l in pick[:3])


def s_inetd_program(q):
    """The program an inetd service runs instead of its normal one ("fingerd has been told to run something
    else", fingerd -p /path): the path given to the server, or a server program that is not a system one."""
    lines = inetd_lines()
    names = {w.lower().rstrip("d") for w in re.findall(r"[A-Za-z][A-Za-z0-9-]+", q)}
    mine = [l for l in lines if l[0].lower().rstrip("d") in names or os.path.basename(l[3]).rstrip("d") in names] or lines
    out = []
    for l in mine:
        out += [a for a in re.findall(r"(?:^|\s)-\w\s*(/\S+)", l[4])]
        if l[3] != "internal" and not l[3].startswith(("/usr/libexec/", "/usr/sbin/", "/usr/lib/")):
            out.append(l[3])
    return list(dict.fromkeys(out)), "inetd lines: " + "; ".join(f"{l[0]} {l[3]} {l[4]}" for l in mine[:3])


def s_trash_name(q):
    """A desktop Trash entry (.trashinfo Path=) of a named user: the deleted file's name, from the folder or share the
    question names when there are several."""
    users = [os.path.basename(h) for h in named_homes(q)]
    infos = []
    for h in home_dirs():
        if not users or os.path.basename(h) in users:
            infos += glob.glob(os.path.join(h, ".local/share/Trash/info/*.trashinfo"))
    paths = []
    for f in infos:
        m = re.search(r"(?m)^Path=(.*)$", open(f, errors="replace").read())
        if m:
            paths.append(unquote(m.group(1).strip()))
    if not paths:
        return [], "no Trash entries"
    where = folders_in(q) + [x for x in (s_samba_path(q)[0] or [])]
    inside = [p for p in paths if any(p.startswith(w.rstrip("/") + "/") for w in where)]
    pick = inside or paths
    return sorted({os.path.basename(p) for p in pick}), f"Trash Path= entries: {paths[:4]}"


def s_xmp_creator(q):
    """An XMP sidecar (.xmp next to a photo): its creator (dc:creator, else Artist/Creator/Credit). With several
    sidecars, the one whose path shares the most words with the question."""
    files = []
    for d in folders_in(q) or ["/srv", "/home", "/var/www", "/opt", "/usr/home"]:
        for dp, dns, fns in os.walk(d):
            dns[:] = [x for x in dns if x not in (".cache", ".mozilla", ".git")]
            files += [os.path.join(dp, f) for f in fns if f.lower().endswith(".xmp") and os.path.isfile(os.path.join(dp, f))]
    files = list(dict.fromkeys(files))
    words = {w.lower()[:5] for w in re.findall(r"[A-Za-z0-9]{4,}", q)} - {"sidec", "file", "kept", "next", "recor", "whose", "name", "give", "creat", "photo", "really", "which", "what"}
    vals = {}
    for f in files:
        t = open(f, errors="replace").read()
        m = re.search(r"<dc:creator>.*?<rdf:li[^>]*>\s*([^<]+?)\s*</rdf:li>", t, re.S) \
            or re.search(r"(?:tiff:Artist|exif:Artist|xmp:Creator|photoshop:Credit|dc:creator)\s*=\s*\"([^\"]+)\"", t) \
            or re.search(r"<(?:tiff:Artist|photoshop:Credit)>\s*([^<]+?)\s*<", t)
        if m:
            vals[f] = m.group(1)
    if not vals:
        return [], f"no XMP creator in {len(files)} sidecar(s)"
    score = {f: sum(1 for w in words if w in f.lower()) for f in vals}
    top = max(score.values())
    return sorted({v for f, v in vals.items() if score[f] == top}), f"sidecars: {list(vals.items())[:3]}"


PAGE_LOG_RE = re.compile(r"^(\S+) (\S+) (\d+) \[([^\]]+)\] (\S+) (\S+) (\S+) (\S+) (.+?)(?: (\S+) (\S+))?$")


def s_cups_page_log(q):
    """CUPS page_log (printer user job [time] page copies billing host job-name media sides): the host, user or
    printer of the job the question describes (job-name words; "late"/"night" prefer jobs from 22:00 to 05:59)."""
    rotated = wants_rotated(q)
    text = logs(["/var/log/cups/page_log.*"] if rotated else ["/var/log/cups/page_log", "/var/log/cups/page_log.*"])
    jobs = [m for m in (PAGE_LOG_RE.match(l.strip()) for l in text.splitlines()) if m]
    if not jobs:
        return [], "no CUPS page_log lines"
    words = {w.lower()[:5] for w in re.findall(r"[A-Za-z]{4,}", q)} - {"older", "compr", "cups", "page", "shows", "being", "print", "which", "from", "sent", "late", "night", "name", "host", "what", "user", "accou"}
    def score(m):
        name = m.group(9).lower()
        hit = sum(1 for w in words if w in name)
        h = re.search(r":(\d\d):\d\d:\d\d", m.group(4))
        late = bool(h and (int(h.group(1)) >= 22 or int(h.group(1)) < 6) and re.search(r"\blate\b|night|small hours|after midnight|overnight", q, re.I))
        return (hit, late)
    best = max(score(m) for m in jobs)
    pick = [m for m in jobs if score(m) == best]
    col = 2 if re.search(r"\b(which|what) (user|account)\b", q, re.I) else 1 if re.search(r"\b(which|what) printer\b", q, re.I) else 8
    return sorted({m.group(col) for m in pick}), f"page_log jobs: {[m.group(9) for m in pick][:3]}"


def s_cups_backend(q):
    """A CUPS backend that no package installed (backends run as root when not world-readable): its file name."""
    out, ev = [], []
    for d in ("/usr/lib/cups/backend", "/usr/libexec/cups/backend", "/usr/local/libexec/cups/backend"):
        for f in sorted(glob.glob(d + "/*")):
            try:  # any file in backend-available/: Debian also links dnssd in as "mdns"
                body = open(f, "rb").read()
                stock = any(os.path.isfile(a) and open(a, "rb").read() == body
                            for a in glob.glob(os.path.join(os.path.dirname(d), "backend-available", "*")))
            except OSError:
                stock = False
            if stock:
                continue  # Debian: shipped in backend-available/, linked into backend/ by the package's script
            if os.path.isfile(f) and not os.path.islink(f) and not is_pkg_path(f):
                out.append(os.path.basename(f))
                ev.append(f)
    return out, "; ".join(ev[:4]) or "every CUPS backend belongs to a package"


def smb_config_text():
    out = sh(["testparm", "-s"], 30)
    for f in ("/etc/samba/smb.conf", "/usr/local/etc/smb4.conf", "/usr/local/etc/smb.conf"):
        if not out.strip() and os.path.isfile(f):
            out = open(f, errors="replace").read()
    return out


def smb_sections(text):
    """{section: {key: value}} of smb.conf text (keys lower-case, spaces kept: "root preexec")."""
    secs, cur = {}, None
    for l in text.splitlines():
        l = l.strip()
        if not l or l[0] in "#;":
            continue
        h = re.match(r"\[([^\]]+)\]", l)
        if h:
            cur = secs.setdefault(h.group(1).strip().lower(), {}); continue
        kv = re.match(r"([^=]+?)\s*=\s*(.*)$", l)
        if kv and cur is not None:
            cur[re.sub(r"\s+", " ", kv.group(1).lower())] = kv.group(2)
    return secs


def q_share(q, secs):
    for m in re.finditer(r"\b([\w$.-]+)\s+share\b|\bshare\s+(?:called\s+|named\s+)?['\"]?\[?([\w$.-]+)", q, re.I):
        n = (m.group(1) or m.group(2) or "").lower()
        if n in secs:
            return n
    return None


SMB_EXEC_KEYS = ("root preexec", "preexec", "exec", "root postexec", "postexec", "username map script",
                 "add user script", "logon script", "check password script", "print command", "magic script")


def s_samba_exec(q):
    """A program Samba runs (root preexec / preexec of the share the question names, or the global "username map
    script" etc. for sign-ins): its full path."""
    secs = smb_sections(smb_config_text())
    if not secs:
        return [], "no Samba configuration"
    share = q_share(q, secs)
    signin = re.search(r"sign(s|ed)?[ -]?in|log(s|ged)?[ -]?(in|on)|every (login|logon)|authenticat", q, re.I)
    order = ([share] if share else []) + (["global"] if signin or not share else []) + [x for x in secs if x not in (share, "global")]
    for sec in order:
        for k in SMB_EXEC_KEYS:
            v = secs.get(sec, {}).get(k)
            if v:
                m = re.search(r"/[^\s;'\"]+", v)
                if m:
                    return [m.group(0)], f"[{sec}] {k} = {v[:80]}"
    return [], f"no program in {list(SMB_EXEC_KEYS[:4])} of {order[:3]}"


SMB_CONNECT_RE = re.compile(r"^\s*(\S+)\s+\(ipv[46]:([0-9a-fA-F.:]+?):\d+\)\s+connect to service (\S+) initially as user (\S+)")


def s_samba_log_machine(q):
    """Samba's own log of a connection ("MACHINE (ipv4:IP:port) connect to service SHARE initially as user U"): the
    NetBIOS machine name (or the IP when asked) of the client the question describes (share, guest, user)."""
    rotated = wants_rotated(q)
    text = logs(["/var/log/samba/log.*.*", "/var/log/samba/*.gz", "/var/log/samba/old/*"] if rotated else ["/var/log/samba/log.*", "/var/log/samba/*/*"])
    rows = [m.groups() for m in (SMB_CONNECT_RE.match(l) for l in text.splitlines()) if m]
    if not rows:
        return [], "no Samba connection lines"
    secs = smb_sections(smb_config_text())
    guest = {(secs.get("global", {}).get("guest account") or "nobody").lower(), "nobody", "guest"}
    share = q_share(q, {r[2].lower(): 1 for r in rows})
    pick = [r for r in rows if not share or r[2].lower() == share]
    if re.search(r"\bguest\b|anonymous", q, re.I):
        pick = [r for r in pick if r[3].lower() in guest] or pick
    col = 1 if asks_address(q) else 0
    return sorted({r[col] for r in pick}), f"Samba connections: {pick[:3]}"


def s_ps_encoded_host(q):
    """A batch or script file that runs "powershell -EncodedCommand <base64 UTF-16LE>": the host the decoded command
    downloads from. Files in the folder or share the question names."""
    dirs = folders_in(q) or ["/srv", "/home", "/var/www"]
    hosts, ev = [], []
    for d in dirs:
        for dp, dns, fns in os.walk(d):
            dns[:] = [x for x in dns if x not in (".cache", ".mozilla", ".git")]
            for fn in fns:
                if not re.search(r"\.(bat|cmd|ps1|vbs|lnk|txt|sh)$", fn, re.I):
                    continue
                f = os.path.join(dp, fn)
                if not os.path.isfile(f):
                    continue
                try:
                    t = open(f, errors="replace").read(200000)
                except OSError:
                    continue
                for m in re.finditer(r"-(?:e|ec|enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", t, re.I):
                    try:
                        cmd = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le", errors="replace")
                    except Exception:
                        continue
                    for h in re.findall(r"(?:https?|ftp)://([A-Za-z0-9.-]+)", cmd):
                        if h.lower() not in hosts:
                            hosts.append(h.lower()); ev.append(f"{f}: {cmd[:90]}")
    return hosts, "; ".join(ev[:3]) or "no encoded PowerShell command found"


SEARCH_PARAMS = ("q", "query", "p", "search_query", "text", "wd", "k")


def s_search_terms(q):
    """Words typed into a search engine (the q= of a search URL in browser history) of the named user. With several,
    the last search before the visit the question describes (a page whose address or title shares its words)."""
    from urllib.parse import urlparse, parse_qs
    import tempfile
    homes = named_homes(q) or home_dirs()
    visits = []
    for h in homes:
        for db in browser_dbs(h):
            sql = "select url, coalesce(title,''), coalesce(last_visit_date,0) from moz_places" if db.endswith("places.sqlite") \
                else "select url, coalesce(title,''), coalesce(last_visit_time,0) from urls"
            try:
                with tempfile.TemporaryDirectory() as t:
                    c = os.path.join(t, "h.sqlite"); shutil.copy2(db, c)
                    for ext in ("-wal", "-shm"):
                        if os.path.exists(db + ext):
                            shutil.copy2(db + ext, c + ext)
                    import sqlite3
                    con = sqlite3.connect(c)
                    visits += [tuple(r) for r in con.execute(sql)]
                    con.close()
            except Exception:
                try:
                    ff = db.endswith("places.sqlite")
                    visits += [(r["url"], r.get("title") or "", r.get("last_visit_date" if ff else "last_visit_time") or 0)
                               for r in sqlite_ro_rows(db, "moz_places" if ff else "urls") if r.get("url")]
                except Exception:
                    continue
    visits.sort(key=lambda r: r[2] or 0)
    def terms(u):
        p = urlparse(u)
        if not re.search(r"google|duckduckgo|bing|yahoo|startpage|ecosia|search|yandex|qwant|brave|baidu", p.netloc, re.I):
            return None
        qs = parse_qs(p.query)
        for k in SEARCH_PARAMS:
            if qs.get(k) and qs[k][0].strip():
                return qs[k][0].strip()
        return None
    found = [(i, terms(u)) for i, (u, _, _) in enumerate(visits) if terms(u)]
    if not found:
        return [], f"no search-engine query in {len(visits)} history rows"
    words = {w.lower()[:5] for w in re.findall(r"[A-Za-z]{4,}", q)} - {"firef", "profi", "still", "brows", "histo", "exact", "words",
                                                                         "typed", "into", "searc", "engin", "befor", "visit", "site", "what", "which"}
    target = [i for i, (u, t, _) in enumerate(visits) if not terms(u) and any(w in (u + " " + t).lower() for w in words)]
    if target:
        before = [x for x in found if x[0] < target[0]]
        if before:
            return [before[-1][1]], f"last search before {visits[target[0]][0][:60]}"
    return [found[-1][1]], f"searches: {[x[1] for x in found][:4]}"


SNMP_COMM_RE = re.compile(r"^\s*(?:snmp-server\s+community\s+(\S+)\s+(RO|RW)\b|(rw|ro)community6?\s+(\S+)|community\s+(\S+)\s+(?:authorization\s+)?(read-write|read-only|rw|ro)\b)", re.I | re.M)


def s_snmp_community(q):
    """An SNMP community string in a config file or a (compressed) backup of one: the read-write one when the
    question says it can change settings, else the read-only one. Files in the folders the question names, then the
    usual SNMP and backup places."""
    if re.search(r"\bhistory\b|rot-?13|decod|base64|encoded|ciphered|command line", q, re.I):
        return [], "the community is inside a command or an encoded string: left to the history/decode solvers"
    write = bool(re.search(r"change|write|modify|set\b|read-?write|\bRW\b|alter|reconfigur", q, re.I))
    dirs = folders_in(q) or ["/etc/snmp", "/usr/local/etc/snmp", "/var/backups", "/srv", "/opt", "/root", "/home"]
    found = []
    for d in dirs:
        for dp, dns, fns in os.walk(d):
            dns[:] = [x for x in dns if x not in (".cache", ".mozilla", ".git")]
            for fn in fns:
                f = os.path.join(dp, fn)
                if not os.path.isfile(f):
                    continue
                try:
                    if f.endswith(".gz"):
                        t = gzip.open(f, "rt", errors="replace").read(400000)
                    elif f.endswith((".bz2",)):
                        t = bz2.open(f, "rt", errors="replace").read(400000)
                    elif os.path.getsize(f) < 400000:
                        t = open(f, errors="replace").read()
                    else:
                        continue
                except Exception:
                    continue
                for m in SNMP_COMM_RE.finditer(t):
                    if m.group(1):
                        name, rw = m.group(1), m.group(2).upper() == "RW"
                    elif m.group(3):
                        name, rw = m.group(4), m.group(3).lower() == "rw"
                    else:
                        name, rw = m.group(5), m.group(6).lower() in ("read-write", "rw")
                    found.append((f, name, rw))
    pick = sorted({n for f, n, rw in found if rw == write})
    return pick, f"community lines: {[(os.path.basename(f), n, 'RW' if rw else 'RO') for f, n, rw in found][:6]}"


def asked_field(q):
    """Which field of a saved login a question asks for: "host", "port", "user" or "password"; None when it is not clear."""
    noun = r"\s+(?:[\w-]+\s+){0,5}?(host ?name|host|server|site|machine|address|port|user ?name|user|account|login|password|passphrase)\b"
    t = no_example(q)
    m = re.search(r"\b(?:which|what)" + noun, t, re.I) or re.search(r"\b(?:give|decode|find|report|name|state|recover|enter)" + noun, t, re.I)
    a = m.group(1).lower() if m else ""
    if not a:
        ex = re.search(r"EXAMPLE:\s*([^\s)]+)", q)
        return None if not ex else "port" if ex.group(1).isdigit() else "host" if re.fullmatch(r"[\w-]+(\.[\w-]+)+", ex.group(1)) else None
    return "password" if a.startswith("pass") else "port" if a == "port" else "user" if a.startswith(("user", "account", "login")) else "host"


def ssh_client_hosts():
    """(file, Host alias, {key: value}) of every user's ~/.ssh/config and the system ssh_config files."""
    files = [os.path.join(h, ".ssh", "config") for h in home_dirs()] + ["/etc/ssh/ssh_config"] + \
        sorted(glob.glob("/etc/ssh/ssh_config.d/*.conf")) + ["/usr/local/etc/ssh/ssh_config"]
    out = []
    for f in files:
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        cur, kv = None, {}
        for l in lines + ["Host __end__"]:
            m = re.match(r"\s*(\w+)\s*(?:=\s*|\s+)(.*?)\s*$", l)
            if not m or l.lstrip().startswith("#"):
                continue
            k, v = m.group(1).lower(), m.group(2)
            if k in ("host", "match"):
                if cur is not None:
                    out.append((f, cur, kv))
                cur, kv = v, {}
            elif cur is not None:
                kv.setdefault(k, v)
    return out


def s_ssh_client_tunnel(q):
    """A user's SSH client settings: the host alias that opens a tunnel (RemoteForward for a reverse tunnel,
    LocalForward / DynamicForward / ProxyCommand otherwise) - its real HostName, or the alias when asked for it."""
    homes = named_homes(q)
    if re.search(r"reverse|back into|remote ?forward|remoteforward", q, re.I):
        keys = ("remoteforward",)
    elif re.search(r"socks|dynamic", q, re.I):
        keys = ("dynamicforward",)
    elif re.search(r"proxy|jump", q, re.I):
        keys = ("proxycommand", "proxyjump")
    else:
        keys = ("remoteforward", "localforward", "dynamicforward")
    hits = [(f, h, kv) for f, h, kv in ssh_client_hosts() if any(k in kv for k in keys)
            and (not homes or any(f.startswith(x + "/") for x in homes))]
    if not hits:
        return [], f"no Host with {keys} in the SSH client settings"
    alias = re.search(r"\b(short|alias|nick)\w*\b.{0,40}\b(what|which) is it|\bwhich (short|alias)", q, re.I) and not re.search(r"real host|connect to|connects to", q, re.I)
    field = asked_field(q)
    if field == "port" and not alias:
        # "RemoteForward 9022 localhost:22": 9022 opens on the far machine, 22 is this one's; the server's own port is Port
        if re.search(r"\b(connects? to|ssh port)\b", q, re.I):
            return sorted({kv.get("port", "22") for _, _, kv in hits}), f"tunnel hosts: {[(h, kv.get('port')) for _, h, kv in hits][:4]}"
        fwd = [(kv[k].split() + [""])[:2] for _, _, kv in hits for k in keys if k in kv]
        side = 1 if keys == ("remoteforward",) and re.search(r"\blocal port\b|\bport (on|of) (this|the local)\b", q, re.I) else 0
        return sorted({m.group(1) for f in fwd for m in [re.search(r"(\d+)$", f[side])] if m}), f"forwards: {fwd[:4]}"
    if field == "user" and not alias:
        return sorted({kv["user"] for _, _, kv in hits if "user" in kv}), f"tunnel hosts: {[(h, kv.get('user')) for _, h, kv in hits][:4]}"
    vals = sorted({h if alias else kv.get("hostname", h) for f, h, kv in hits})
    return vals, f"tunnel hosts: {[(f, h, kv.get('hostname')) for f, h, kv in hits][:4]}"


def polkit_grants():
    """(file, kind, name) for every PolicyKit grant that returns YES / ResultAny=yes to a user or group:
    JavaScript rules (subject.user == "x", subject.isInGroup("g")) and old .pkla files (Identity=unix-user:x)."""
    out = []
    for f in sorted(glob.glob("/etc/polkit-1/rules.d/*.rules") + glob.glob("/usr/share/polkit-1/rules.d/*.rules") +
                    glob.glob("/usr/local/etc/polkit-1/rules.d/*.rules")):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        for blk in re.split(r"addRule\s*\(", t)[1:]:
            if not re.search(r"polkit\.Result\.YES", blk):
                continue
            for u in re.findall(r"subject\.user\s*===?\s*[\"']([^\"']+)[\"']", blk):
                out.append((f, "user", u))
            for g in re.findall(r"subject\.isInGroup\s*\(\s*[\"']([^\"']+)[\"']", blk):
                out.append((f, "group", g))
    for f in sorted(glob.glob("/etc/polkit-1/localauthority/*/*.pkla") + glob.glob("/var/lib/polkit-1/localauthority/*/*.pkla")):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        for sec in re.split(r"^\s*\[", t, flags=re.M)[1:]:
            if not re.search(r"^\s*Result(Any|Active|Inactive)\s*=\s*yes", sec, re.I | re.M):
                continue
            idm = re.search(r"^\s*Identity\s*=\s*(.+)$", sec, re.M)
            for ident in (idm.group(1).split(";") if idm else []):
                m = re.match(r"\s*unix-(user|group):(\S+)", ident)
                if m:
                    out.append((f, m.group(1), m.group(2)))
    return out


def s_polkit_account(q):
    """The ordinary account (not root, not an administrator in the README) that a PolicyKit rule lets do things
    without a password; a group when the question asks for one."""
    grants = polkit_grants()
    if not grants:
        return [], "no PolicyKit rule that returns YES"
    if re.search(r"\boutside /etc\b|\bnot (in|under) /etc\b|vendor folder|/usr/share", q, re.I):
        grants = [g for g in grants if not g[0].startswith("/etc/")] or grants
    planted = [g for g in grants if not is_pkg_path(g[0])]
    grants = planted or grants
    if re.search(r"\bgroup\b", q, re.I):
        return sorted({n for f, k, n in grants if k == "group"}), f"grants: {grants[:5]}"
    admins = set(readme_admins()) | {"root"}
    users = sorted({n for f, k, n in grants if k == "user" and n not in admins})
    return users or sorted({n for f, k, n in grants if k == "user"}), f"grants: {grants[:5]}"


HIST_NAMES = (".bash_history", ".sh_history", ".history", ".zsh_history", ".ash_history", ".local/share/fish/fish_history")


def history_text(homes=None):
    out = ""
    for h in homes or home_dirs():
        for n in HIST_NAMES:
            try:
                out += open(os.path.join(h, n), errors="replace").read() + "\n"
            except OSError:
                pass
    return out


RSYNCD_XFER_RE = re.compile(r"\]\s+rsync (on|to) (\S+?) from (?:(\S+)@)?(\S+) \(([0-9a-fA-F.:]+)\)")


def rsyncd_modules():
    mods = {}
    for f in ("/etc/rsyncd.conf", "/etc/rsync/rsyncd.conf", "/usr/local/etc/rsync/rsyncd.conf", "/usr/local/etc/rsyncd.conf"):
        try:
            cur = None
            for l in open(f, errors="replace"):
                m = re.match(r"\s*\[([^\]]+)\]", l)
                if m:
                    cur = m.group(1).strip(); mods.setdefault(cur, ""); continue
                m = re.match(r"\s*path\s*=\s*(\S+)", l)
                if m and cur:
                    mods[cur] = m.group(1)
        except OSError:
            continue
    return mods


def s_rsync_module(q):
    """A module the rsync daemon offers besides the ones the question names."""
    mods = rsyncd_modules()
    if not mods:
        return [], "no rsyncd.conf modules"
    named = {w.lower() for w in re.findall(r"[\w.-]+", q)}
    return sorted(m for m in mods if m.lower() not in named), f"modules: {mods}"


def s_rsync_log_file(q):
    """The rsync daemon's own log ("rsync on MODULE/PATH from USER (IP)" = a download, "rsync to" = an upload): the
    file (or IP / module) of the transfer the question describes - from outside, through an odd module."""
    rotated = wants_rotated(q)
    text = logs(["/var/log/rsyncd.log.*", "/var/log/rsync*.gz"] if rotated else ["/var/log/rsyncd.log*", "/var/log/rsync*"]) + all_logs(["syslog", "daemon.log", "messages"])
    rows = [m.groups() for m in RSYNCD_XFER_RE.finditer(text)]
    if not rows:
        return [], "no rsync daemon transfer lines"
    down = bool(re.search(r"\btook\b|download|copied (it )?(off|out|away)|stole|fetched|read", q, re.I))
    up = bool(re.search(r"upload|pushed|wrote|sent (it )?to|placed", q, re.I))
    pick = [r for r in rows if (r[0] == "on") == down or not (down or up)]
    outside = [r for r in pick if not PRIVATE.match(r[4])]
    pick = outside or pick
    if asks_address(q):
        return sorted({r[4] for r in pick}), f"rsync transfers: {pick[:3]}"
    if re.search(r"\bmodule\b.{0,30}\b(name|called|which)\b|which module", q, re.I) and not re.search(r"\bfile\b", q, re.I):
        return sorted({r[1].split("/")[0] for r in pick}), f"rsync transfers: {pick[:3]}"
    mods = rsyncd_modules()
    vals = set()
    for r in pick:
        mod, _, rest = r[1].partition("/")
        base = mods.get(mod, "/") or "/"
        vals.add(os.path.normpath(os.path.join(base, rest)) if rest else base)
    return sorted(vals), f"rsync transfers: {pick[:3]}"


def s_zsh_duration(q):
    """zsh extended history (": START:SECONDS;command"): how long the command the question describes ran, or when
    it started. The command is picked by the question's words, or as an upload when it says sent / uploaded."""
    homes = named_homes(q) or home_dirs()
    rows = []
    for h in homes:
        for n in (".zsh_history", ".histfile", ".zhistory"):
            try:
                for l in open(os.path.join(h, n), errors="replace"):
                    m = re.match(r":\s*(\d+):(\d+);(.*)$", l.rstrip("\n"))
                    if m:
                        rows.append((int(m.group(1)), int(m.group(2)), m.group(3)))
            except OSError:
                continue
    if not rows:
        return [], "no zsh extended history"
    if re.search(r"sent|upload|away|exfil|copied (it )?(out|off)|pushed|outside", q, re.I):
        pick = [r for r in rows if re.search(r"curl\b.*\s(-T|--upload-file|-F|--data|-d)\b|\bscp\b|\brsync\b.*:|\bnc\b|\bftp\b|wget\b.*--post|sftp", r[2])]
    else:
        t = no_example(q).lower()
        words = set(re.findall(r"[a-z]{4,}", t)) - {"history", "records", "command", "seconds", "long", "finish", "started", "uses", "when", "many", "take", "took",
                                                     "times", "time", "does", "what", "which", "that", "shell", "home"} - {os.path.basename(h) for h in homes}
        progs = [os.path.basename((re.sub(r"^\s*(sudo|doas|time|nohup)\s+", "", r[2]).split() or [""])[0]) for r in rows]
        said = set(re.findall(r"[a-z0-9._+-]+", t)) - STOP_SENT - {"time", "history", "at", "which", "find", "make", "who", "w"}
        if re.search(r"\b(pack(ed|ing)?|archiv\w+|compress\w*|bundl\w+)\b", t):
            said |= {"tar", "zip", "7z", "gzip", "bsdtar", "rar", "xz", "zstd"}
        # A command the question names counts whatever its length ("tar", "cp"); no match at all is no answer.
        score = [sum(w in r[2].lower() for w in words) + 3 * (p in said) for r, p in zip(rows, progs)]
        pick = [r for r, s in zip(rows, score) if s and s == max(score)]
    if not pick:
        return [], f"{len(rows)} zsh history lines, none matches"
    if re.search(r"\bwhen\b|what time|date", q, re.I) and not re.search(r"how long|seconds|minutes", q, re.I):
        return sorted({time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r[0])) for r in pick}), f"zsh: {pick[:2]}"
    return sorted({str(r[1]) for r in pick}), f"zsh: {pick[:2]}"


def s_netrc(q):
    """A ~/.netrc (ftp/curl auto-login): the login, password or machine the question asks for (outside hosts first)."""
    homes = named_homes(q) or home_dirs()
    ents = []
    for h in homes:
        try:
            toks = open(os.path.join(h, ".netrc"), errors="replace").read().split()
        except OSError:
            continue
        cur = None
        for i, t in enumerate(toks):
            if t in ("machine", "default"):
                cur = {"machine": toks[i + 1] if t == "machine" and i + 1 < len(toks) else "default"}; ents.append(cur)
            elif cur is not None and t in ("login", "password", "account") and i + 1 < len(toks):
                cur[t] = toks[i + 1]
    if not ents:
        return [], "no .netrc"
    outside = [e for e in ents if not IGNORE_HOSTS.search(e["machine"]) and not PRIVATE.match(e["machine"])] or ents
    key = {"password": "password", "host": "machine", "user": "login"}.get(asked_field(q))
    if not key and re.search(r"\b(which|what)\s+name\b|\bas (whom|who)\b", q, re.I):  # "Under what name does it sign in?"
        key = "login"
    if not key:
        return [], f"which field is asked for is not clear; .netrc entries: {[e.get('machine') for e in ents]}"
    return sorted({e[key] for e in outside if key in e}), f".netrc entries: {[e.get('machine') for e in ents]}"


def s_wget_hsts(q):
    """GNU Wget's HSTS database (~/.wget-hsts): the site the question asks about - not a distro or common host,
    one that also shows up in a shell history first, else the newest entry."""
    homes = named_homes(q) or home_dirs()
    rows = []
    for h in homes:
        try:
            for l in open(os.path.join(h, ".wget-hsts"), errors="replace"):
                if l.startswith("#") or not l.strip():
                    continue
                f = l.split()
                rows.append((f[0], int(f[3]) if len(f) > 3 and f[3].isdigit() else 0))
        except OSError:
            continue
    if not rows:
        return [], "no .wget-hsts"
    cand = [r for r in rows if not IGNORE_HOSTS.search(r[0]) and not re.search(r"(debian|ubuntu|mint|freebsd|kernel|gnu|python|github|gitlab)\.(org|com|net)$", r[0])]
    hist = history_text()
    seen = [r for r in cand if r[0] in hist]
    pick = seen or ([max(cand, key=lambda r: r[1])] if cand else [])
    return sorted({r[0] for r in pick}), f"hsts hosts: {[r[0] for r in rows]}"


def s_cap_copy_package(q):
    """A program with a file capability, from no package, that is a copy of a packaged program: that package."""
    dirs = folders_in(q) or ["/var/lib", "/opt", "/usr/local", "/srv", "/home", "/tmp", "/var/tmp"]
    found = []
    for d in dirs:
        for l in sh(["getcap", "-r", d], 120).splitlines():
            m = re.match(r"(\S+)\s+(?:=\s*)?(\S*cap_\S+)", l)
            if m and os.path.isfile(m.group(1)):
                found.append(m.group(1))
    if not found:
        return [], f"no file with a capability under {dirs}"
    out = []
    for f in found:
        try:
            h = hashlib.sha256(open(f, "rb").read()).hexdigest(); size = os.path.getsize(f)
        except OSError:
            continue
        for d in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/libexec"):
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for n in names:
                c = os.path.join(d, n)
                try:
                    if os.path.isfile(c) and os.path.getsize(c) == size and hashlib.sha256(open(c, "rb").read()).hexdigest() == h:
                        pkg = pkg_owner(c)
                        if pkg:
                            out.append(pkg)
                except OSError:
                    continue
    return sorted(set(out)), f"capability files: {found[:4]}"


XFER_LINE_RES = (
    re.compile(r"\b([0-9a-fA-F.:]{7,}):\s+(read|write) request for (\S+):\s*(.*)$"),                       # FreeBSD tftpd
    re.compile(r"\b(RRQ|WRQ) from (?:::ffff:)?([0-9a-fA-F.:]{7,}) filename (\S+)(.*)$"),                     # tftpd-hpa
)


def xfer_rows(rotated):
    """(ip, 'read'|'write', file, ok) of TFTP requests and FTP transfers (xferlog) in the system logs."""
    text = logs(["/var/log/xferlog.*", "/var/log/messages.*", "/var/log/syslog.*", "/var/log/daemon.log.*", "/var/log/tftp*.*"] if rotated else
                ["/var/log/xferlog*", "/var/log/messages*", "/var/log/syslog*", "/var/log/daemon.log*", "/var/log/tftp*"]) + ("" if rotated else journal("-t in.tftpd"))
    rows = []
    for l in text.splitlines():
        m = XFER_LINE_RES[0].search(l)
        if m:
            rows.append((m.group(1), m.group(2), m.group(3).lstrip("/") or m.group(3), not re.search(r"not found|denied|error|fail", m.group(4), re.I))); continue
        m = XFER_LINE_RES[1].search(l)
        if m:
            rows.append((m.group(2), "read" if m.group(1) == "RRQ" else "write", m.group(3), not re.search(r"not found|denied|error|fail", m.group(4), re.I))); continue
        f = l.split()
        # wu-ftpd/vsftpd xferlog: DOW MON DD HH:MM:SS YYYY secs host bytes file type action direction ...
        if len(f) >= 14 and re.match(r"\d{4}$", f[4]) and f[11] in ("o", "i"):
            rows.append((f[6], "read" if f[11] == "o" else "write", f[8], f[-1] == "c"))
    return rows


def s_xfer_count(q):
    """TFTP/FTP transfer logs: how many files (or which files, or which address) an outside address downloaded or
    uploaded; only requests that worked are counted."""
    rotated = wants_rotated(q)
    rows = xfer_rows(rotated) or xfer_rows(not rotated)
    if not rows:
        return [], "no TFTP or FTP transfer lines"
    way = "write" if re.search(r"upload|wrote|sent to|put\b|writ", q, re.I) else "read"
    pick = [r for r in rows if r[1] == way]
    ips = folders_in(q) and [] or re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", q)
    if ips:
        pick = [r for r in pick if r[0] in ips]
    elif re.search(r"outside|external|stranger|unknown|foreign", q, re.I):
        pick = [r for r in pick if not PRIVATE.match(r[0].replace("::ffff:", ""))]
    good = [r for r in pick if r[3]]
    if re.search(r"\bhow many\b", q, re.I):
        by_ip = {}
        for r in good:
            by_ip.setdefault(r[0], set()).add(r[2])
        return sorted({str(len(v)) for v in by_ip.values()}), f"transfers: {sorted(by_ip.items())[:3]}"
    if asks_address(q):
        return sorted({r[0] for r in pick}), f"transfers: {pick[:4]}"
    return sorted({file_answer(q, r[2]) for r in good}), f"transfers: {good[:4]}"


MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def q_time(q):
    """(month, day, hour, minute) a question names ("at 02:17 UTC on 14 November"), any part None when absent."""
    hm = re.search(r"\b(\d{1,2}):(\d{2})\b", q)
    md = re.search(r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*", q, re.I) or \
        re.search(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+(\d{1,2})\b", q, re.I)
    mon = day = None
    if md:
        a, b = md.group(1), md.group(2)
        mon, day = (MONTHS[b[:3].lower()], int(a)) if a.isdigit() else (MONTHS[a[:3].lower()], int(b))
    return mon, day, (int(hm.group(1)) if hm else None), (int(hm.group(2)) if hm else None)


def timed_history(homes):
    """(epoch, command) of shell histories that keep times: csh/tcsh "#+EPOCH", bash "#EPOCH", zsh ": EPOCH:S;cmd"."""
    out = []
    for h in homes:
        for n in HIST_NAMES:
            try:
                lines = open(os.path.join(h, n), errors="replace").read().splitlines()
            except OSError:
                continue
            t = None
            for l in lines:
                m = re.match(r"#\+?(\d{9,11})\s*$", l)
                if m:
                    t = int(m.group(1)); continue
                m = re.match(r":\s*(\d{9,11}):\d+;(.*)$", l)
                if m:
                    out.append((int(m.group(1)), m.group(2))); t = None; continue
                if t is not None and l.strip():
                    out.append((t, l.strip())); t = None
    return out


def s_history_at_time(q):
    """Shell history with times: the command run at the time the question names - the file it copied or moved when
    the question asks for a file, the host when it asks for a host, else the command."""
    homes = named_homes(q) or home_dirs()
    rows = timed_history(homes)
    if not rows:
        return [], "no shell history with times"
    mon, day, hh, mm = q_time(q)
    def hit(e):
        g = time.gmtime(e)
        return all(x is None or x == y for x, y in ((mon, g.tm_mon), (day, g.tm_mday), (hh, g.tm_hour), (mm, g.tm_min)))
    pick = [c for e, c in rows if hit(e)]
    if not pick:
        return [], f"no command at {mon}/{day} {hh}:{mm} in {len(rows)} timed history lines"
    if re.search(r"\bfile\b", q, re.I):
        vals = []
        for c in pick:
            w = c.split()
            prog = os.path.basename(w[0]) if w else ""
            if prog in ("cp", "mv", "scp", "rsync", "cat", "tar", "zip", "gzip") and len(w) >= 2:
                srcs = [x for x in w[1:] if not x.startswith("-")]
                if prog == "tar" and not w[1].startswith("-"):  # "tar czf OUT IN": the letters are no file
                    srcs = srcs[1:]
                if prog == "zip" or prog == "tar" and "f" in w[1]:  # the archive first, then what went into it
                    srcs = srcs[:1] if re.search(r"\barchive\b|\bcreated\b|\bmade\b", q, re.I) else srcs[1:] or srcs
                if srcs:
                    vals.append(file_answer(q, srcs[0]))
        if vals:
            return sorted(set(vals)), f"at that time: {pick}"
    if re.search(r"\bhost\b|\bserver\b|\bdomain\b", q, re.I):
        hosts = [h for c in pick for h in re.findall(r"@?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", c) if not re.match(r"[\d.]+$", h) and "/" not in h]
        if hosts:
            return sorted(set(hosts)), f"at that time: {pick}"
    return pick, f"at that time: {pick}"


PHONE_HOST_TAGS = re.compile(r"<(processNodeName|callManager|proxy|outboundProxy|registrar|sipServer|server|host|address|"
                             r"sip_server|registration_server|ProxyServer|RegistrarServer)>\s*([^<\s]+)\s*<", re.I)
PHONE_HOST_KV = re.compile(r"^\s*(?:account\.\d+\.)?(?:sip[._]?)?(?:proxy|registrar|server|outbound[._]?proxy|sip_server)[\w.]*\s*[=:]\s*\"?([A-Za-z0-9.-]+)", re.I | re.M)


def s_phone_server(q):
    """Phone or device configuration files (XML or key=value) in the folder the question names: the call server or
    proxy host that sits outside (not a private address, not the domain most files use)."""
    dirs = folders_in(q) or ["/tftpboot", "/srv/tftp", "/var/lib/tftpboot"]
    per = {}
    for d in dirs:
        for dp, dns, fns in os.walk(d):
            for fn in fns:
                f = os.path.join(dp, fn)
                try:
                    if not os.path.isfile(f) or os.path.getsize(f) > 300000:
                        continue
                    t = open(f, errors="replace").read()
                except OSError:
                    continue
                hs = {m.group(2) for m in PHONE_HOST_TAGS.finditer(t)} | {m.group(1) for m in PHONE_HOST_KV.finditer(t)}
                hs = {h for h in hs if re.search(r"[A-Za-z]", h) and "." in h or re.match(r"(\d{1,3}\.){3}\d{1,3}$", h)}
                if hs:
                    per[f] = hs
    allh = [h for hs in per.values() for h in hs]
    if not allh:
        return [], f"no server host in the files of {dirs}"
    def dom(h):
        return ".".join(h.lower().split(".")[-2:])
    common = max({dom(h) for h in allh}, key=lambda x: sum(dom(h) == x for h in allh))
    out = [h for h in set(allh) if not PRIVATE.match(h) and dom(h) != common and not IGNORE_HOSTS.search(h)] if len(set(allh)) > 1 else []
    if not out:
        out = [h for h in set(allh) if not PRIVATE.match(h) and not re.match(r"(\d{1,3}\.){3}\d{1,3}$", h)]
    return sorted(set(out)), f"hosts: {sorted(per.items())[:4]}"


def s_mail_subject(q):
    """The (MIME-encoded) Subject of the newest - or the one described - message in a mailbox, decoded; the value the
    question asks for from it, or the whole subject."""
    from email.header import decode_header, make_header
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    subs = []
    for mb in mailboxes(users):
        try:
            t = open(mb, errors="replace").read()
        except OSError:
            continue
        for m in re.finditer(r"^Subject:\s*(.*(?:\n[ \t].*)*)", t, re.M):
            raw = m.group(1).replace("\n", " ")
            try:
                dec = str(make_header(decode_header(raw)))
            except Exception:
                dec = raw
            subs.append((mb, raw, dec))
    if not subs:
        return [], "no Subject lines in the mailboxes"
    pick = [x for x in subs if "=?" in x[1]] if re.search(r"encoded|encrypted|scrambled|base64", q, re.I) else subs
    pick = (pick or subs)[-1:] if re.search(r"newest|latest|last|most recent", q, re.I) else (pick or subs)
    vals = sorted({pick_from_sentence(q, x[2]) or x[2] for x in pick})
    return vals, f"subjects: {[x[2] for x in pick][:3]}"


CAPTURE_PROGS = r"tcpdump|tshark|dumpcap|wireshark|ngrep|ettercap|snoop"
READ_PROGS = r"cat|less|more|head|tail|view|vi|vim|nano|ee|dd|base64|xxd|od|hexdump|strings|cp|tac|nl|sort|uniq|grep|zcat|bzcat"


def doas_rules(files=("/usr/local/etc/doas.conf", "/etc/doas.conf")):
    """(identity, nopass, target, cmd) of every permit rule in doas.conf."""
    out = []
    for f in files:
        try:
            for l in open(f, errors="replace"):
                l = l.split("#", 1)[0].strip()
                # doas.conf(5): options (nopass, nolog, persist, keepenv, setenv { ... }) come before the identity.
                m = re.match(r"permit\s+((?:(?:nopass|nolog|persist|keepenv|insult)\s+|setenv\s*\{[^}]*\}\s*)*)(:?[\w.-]+)"
                             r"(?:\s+as\s+(\S+))?(?:\s+cmd\s+(\S+))?", l)
                if m:
                    out.append((m.group(2), "nopass" in m.group(1).split(), m.group(3) or "root", m.group(4) or ""))
        except OSError:
            continue
    return out


CGI_DIRS = ["/usr/lib/cgi-bin", "/var/www/cgi-bin", "/var/www/*/cgi-bin", "/usr/local/www/*/cgi-bin", "/usr/local/www/cgi-bin",
            "/usr/local/www/*/*/cgi-bin", "/srv/*/cgi-bin", "/srv/www/*/cgi-bin", "/usr/share/*/cgi-bin"]


def s_cgi_program(q):
    """A program in a web server's cgi-bin folder that no package installed (a hidden one first when the question says
    hidden): its file name. A web server named in the question narrows the folders to its own."""
    dirs = sorted({d for g in CGI_DIRS for d in glob.glob(g) if os.path.isdir(d)})
    named = [w for w in re.findall(r"[a-z][\w-]{2,}", q.lower()) if w not in ("bin", "cgi", "the", "folder", "program", "hidden")]
    own = [d for d in dirs if any(w in d.lower().split("/") for w in named)]
    dirs = own or dirs
    found = []
    for d in dirs:
        for dp, _dns, fns in os.walk(d):
            for f in fns:
                p = os.path.join(dp, f)
                if os.path.isfile(p) and not is_pkg_path(p):
                    found.append(p)
    if not found:
        return [], f"no program from no package in {dirs[:4]}"
    if re.search(r"\bhidden\b", q, re.I):
        found = [p for p in found if os.path.basename(p).startswith(".")] or found
    return sorted({os.path.basename(p) for p in found}), f"cgi programs from no package: {found[:4]}"


def s_doas_account(q):
    """doas.conf: the account (or :group) a rule lets run the program the question describes, without a password
    when it says so. Administrators come last."""
    rules = doas_rules()
    if not rules:
        return [], "no doas.conf rules"
    if re.search(r"packet|captur|sniff|traffic", q, re.I):
        rules = [r for r in rules if re.search(CAPTURE_PROGS, os.path.basename(r[3]))] or rules
    elif re.search(r"\bread (any|every|all|other)\b[^.?]*\bfiles?\b|\bread (any|every) file\b", q, re.I):
        rules = [r for r in rules if re.fullmatch(READ_PROGS, os.path.basename(r[3]))] or rules
    else:
        names = [w for w in re.findall(r"[\w.-]+", q) if which(w)]
        rules = [r for r in rules if not names or os.path.basename(r[3]) in names] or rules
    if re.search(r"without (a |asking for a |any )?password|no password|nopass", q, re.I):
        rules = [r for r in rules if r[1]] or rules
    if re.search(r"\bwhich (program|command)\b", q, re.I):
        # "The X account may run one program as root through doas ...": the cmd of X's rule (a group with ":").
        who = {w.lower() for w in re.findall(r"[\w.-]+", q)}
        mine = [r for r in rules if r[3] and r[0].lstrip(":").lower() in who] or [r for r in rules if r[3]]
        return sorted({r[3] for r in mine}), f"doas rules: {mine[:4]}"
    admins = readme_admins() | {"root"}
    group = re.search(r"\bgroup\b", q, re.I)
    ids = [r[0].lstrip(":") for r in rules if r[0].startswith(":") == bool(group)]
    ids = [i for i in ids if i not in admins] or ids
    return sorted(set(ids)), f"doas rules: {rules[:4]}"


PORT_WORDS = [(r"raw print|jetdirect|\b9100\b", "9100"), (r"\bipp\b|\bcups\b|internet printing", "631"), (r"\blpd\b|line printer", "515"),
              (r"file-?sharing|\bsmb\b|\bsamba\b|\bcifs\b", "445"), (r"\bnetbios\b", "139"), (r"\bssh\b|secure shell", "22"),
              (r"\btelnet\b", "23"), (r"\bftp\b", "21"), (r"\bhttps\b", "443"), (r"\bhttp\b|\bweb\b", "80"), (r"\bdns\b", "53"),
              (r"\bsmtp\b|\bmail\b", "25"), (r"\brdp\b|remote desktop", "3389"), (r"\bvnc\b", "5900"), (r"\bmysql\b|mariadb", "3306"),
              (r"\bpostgres", "5432"), (r"\bsnmp\b", "161"), (r"\btftp\b", "69"), (r"\brsync\b", "873"), (r"\bntp\b", "123")]


def q_ports(q):
    """Port numbers a question names, by number ("port 9100") or by service ("the raw printing port")."""
    ports = re.findall(r"\bport\s+(\d{1,5})\b|\b(\d{1,5})/(?:tcp|udp)\b", q, re.I)
    out = [a or b for a, b in ports]
    if not out:
        out = [n for rx, n in PORT_WORDS if re.search(rx, q, re.I)]
        if "445" in out and re.search(r"file-?sharing", q, re.I):
            out.append("139")
    return out


def files_under(dirs, limit=4000):
    out = []
    for d in dirs:
        for dp, dns, fns in os.walk(d):
            for p in (os.path.join(dp, fn) for fn in fns):
                if not os.path.isfile(p):  # opening a named pipe ("mkfifo /tmp/f") waits for ever
                    continue
                out.append(p)
                if len(out) >= limit:
                    return out
    return out


def read_maybe_gz(f, cap=64_000_000):
    """Text of a file, compressed or not. The cap only guards the memory: a log's last lines matter as much as its first."""
    try:
        if f.endswith(".gz"):
            return gzip.open(f, "rt", errors="replace").read(cap)
        if f.endswith(".bz2"):
            return bz2.open(f, "rt", errors="replace").read(cap)
        return open(f, errors="replace").read(cap)
    except (OSError, EOFError, ValueError):
        return ""


CAPTURE_RE = re.compile(r"\bIP6?\s+([0-9a-fA-F.:]+)\.(\d+)\s+>\s+([0-9a-fA-F.:]+)\.(\d+):")


def s_capture_outside(q):
    """A saved text summary of captured traffic (tcpdump lines "IP a.b.c.d.port > e.f.g.h.port"): the outside address
    this host talked to on the port the question names (by number or service)."""
    dirs = folders_in(q) or ["/var/log", "/root", "/home", "/srv", "/tmp"]
    ports = q_ports(q)
    hits = {}
    for f in files_under(dirs):
        t = read_maybe_gz(f, 600_000) if re.search(r"\.(txt|log|out|cap|dump|gz|bz2)$|capture|tcpdump|pcap|traffic", f, re.I) else ""
        for m in CAPTURE_RE.finditer(t):
            src, sp, dst, dp = m.groups()
            for ip, port in ((dst, dp), (src, sp)):
                if not PRIVATE.match(ip) and (not ports or port in ports):
                    hits[ip] = hits.get(ip, 0) + 1
    if not hits:
        return [], f"no outside address on ports {ports or 'any'} in capture text under {dirs}"
    top = max(hits.values())
    return sorted(ip for ip, n in hits.items() if n == top or len(hits) == 1), f"capture lines: {sorted(hits.items())[:4]}"


def s_fw_log_blocked(q):
    """Firewall logs (UFW/iptables "SRC= ... DPT=", pf/ipfw): the outside address turned away most often on the port
    the question names."""
    rotated = wants_rotated(q)
    globs = ["/var/log/ufw.log.*", "/var/log/kern.log.*", "/var/log/messages.*", "/var/log/syslog.*", "/var/log/security.*"] if rotated else \
        ["/var/log/ufw.log*", "/var/log/kern.log*", "/var/log/messages*", "/var/log/syslog*", "/var/log/security*"]
    text = logs(globs) + ("" if rotated else journal("-k"))
    ports = q_ports(q)
    cnt = {}
    for l in text.splitlines():
        if not re.search(r"BLOCK|DROP|DENY|REJECT|Deny|block", l):
            continue
        m = re.search(r"\bSRC=([0-9a-fA-F.:]+)", l); d = re.search(r"\bDPT=(\d+)", l)
        if not m:
            m2 = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3})[.:](\d+)\s+(?:>|->)\s+(?:\d{1,3}\.){3}\d{1,3}[.:](\d+)", l)
            if not m2:
                continue
            ip, port = m2.group(1), m2.group(3)
        else:
            ip, port = m.group(1), (d.group(1) if d else "")
        if PRIVATE.match(ip) and re.search(r"outside|external|foreign|stranger|internet", q, re.I):
            continue
        if ports and port not in ports:
            continue
        cnt[ip] = cnt.get(ip, 0) + 1
    if not cnt:
        return [], f"no blocked lines on ports {ports or 'any'}"
    top = max(cnt.values())
    return sorted(ip for ip, n in cnt.items() if n == top), f"blocked sources: {sorted(cnt.items(), key=lambda x: -x[1])[:4]}"


def s_cups_error_host(q):
    """CUPS error_log: the host a job's queue sends to ("Connecting to ipp://HOST"), for the queue the question
    describes (a second or extra queue: not the queue most jobs use)."""
    rotated = wants_rotated(q)
    text = logs(["/var/log/cups/error_log.*"] if rotated else ["/var/log/cups/error_log", "/var/log/cups/error_log.*"])
    queue, host = {}, {}
    for l in text.splitlines():
        m = re.search(r"\[Job (\d+)\] Queued on \"([^\"]+)\"", l)
        if m:
            queue[m.group(1)] = m.group(2)
        m = re.search(r"\[Job (\d+)\].*?(?:Connecting to|connect(?:ing)? to|DEVICE_URI=?)\s*\"?[a-z]+://(?:[^@/\s]*@)?([A-Za-z0-9.-]+)", l)
        if m:
            host[m.group(1)] = m.group(2)
    if not host:
        return [], "no 'Connecting to' lines in the CUPS error log"
    counts = {}
    for j, qn in queue.items():
        counts[qn] = counts.get(qn, 0) + 1
    main = max(counts, key=counts.get) if counts else None
    if re.search(r"second|another|extra|other|copy|duplicate", q, re.I) and main:
        pick = [h for j, h in host.items() if queue.get(j) and queue[j] != main]
    else:
        pick = list(host.values())
    pick = [h for h in pick if h not in ("localhost", "127.0.0.1")] or pick
    return sorted(set(pick)), f"queues {counts}; hosts {sorted(set(host.values()))[:4]}"


def s_cups_convs_filter(q):
    """CUPS conversion rules (*.convs: source destination cost filter): the filter no package installed."""
    out = []
    for f in glob.glob("/etc/cups/*.convs") + glob.glob("/usr/share/cups/mime/*.convs") + glob.glob("/usr/local/etc/cups/*.convs"):
        for l in read_maybe_gz(f).splitlines():
            w = l.split()
            if len(w) >= 4 and not w[0].startswith("#") and w[3].startswith("/") and not is_pkg_path(w[3]):
                out.append(w[3])
    if re.search(r"postscript", q, re.I):
        ps = [p for f in glob.glob("/etc/cups/*.convs") + glob.glob("/usr/share/cups/mime/*.convs")
              for l in read_maybe_gz(f).splitlines() for w in [l.split()] if len(w) >= 4 and "postscript" in w[0] and w[3] in out for p in [w[3]]]
        out = ps or out
    return sorted(set(out)), f"conversion filters from no package: {sorted(set(out))[:4]}"


def s_filezilla(q):
    """FileZilla's saved servers (recentservers.xml, sitemanager.xml): the password (base64 when encoding="base64"),
    host or user of the last (or named) server."""
    import xml.etree.ElementTree as ET
    homes = named_homes(q) or home_dirs()
    rows = []
    for h in homes:
        for n in (".config/filezilla/recentservers.xml", ".filezilla/recentservers.xml", ".config/filezilla/sitemanager.xml", ".filezilla/sitemanager.xml"):
            f = os.path.join(h, n)
            if not os.path.isfile(f):
                continue
            try:
                root = ET.parse(f).getroot()
            except ET.ParseError:
                continue
            for srv in root.iter("Server"):
                pw = srv.find("Pass"); pv = (pw.text or "") if pw is not None else ""
                if pw is not None and (pw.get("encoding") or "").lower() == "base64":
                    try:
                        pv = base64.b64decode(pv).decode("utf-8", "replace")
                    except (ValueError, binascii.Error):
                        pass
                rows.append((n, (srv.findtext("Host") or ""), (srv.findtext("User") or ""), pv, (srv.findtext("Port") or "")))
    if not rows:
        return [], f"no FileZilla saved servers in {homes[:4]}"
    if re.search(r"\blast\b|\brecent|\blatest\b", q, re.I):
        rows = [r for r in rows if "recentservers" in r[0]][:1] or rows[:1]
    col = {"host": 1, "user": 2, "password": 3, "port": 4}.get(asked_field(q))
    if not col:
        return [], f"which field is asked for is not clear; FileZilla servers: {[(r[1], r[2]) for r in rows][:3]}"
    return sorted({r[col] for r in rows if r[col]}), f"FileZilla servers: {[(r[1], r[2]) for r in rows][:3]}"


def s_hidden_copy_owner(q):
    """A file hidden in a dot-folder under the folder the question names: the account that owns it (the file whose
    name best matches the question's words)."""
    dirs = folders_in(q)
    if not dirs:
        return [], "no folder named in the question"
    cands = [f for f in files_under(dirs) if any(part.startswith(".") for part in os.path.relpath(f, next(d for d in dirs if f.startswith(d))).split(os.sep)[:-1])]
    if not cands:
        return [], f"no file in a dot-folder under {dirs}"
    qw = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", q)]
    toks = {w for w in qw if len(w) >= 4} | {a + b for a, b in zip(qw, qw[1:]) if b.isdigit() or len(a + b) >= 5}
    def score(f):
        n = re.sub(r"[^a-z0-9]", "", os.path.basename(f).lower())
        return sum(1 for t in toks if t in n)
    best = max(score(f) for f in cands)
    pick = [f for f in cands if score(f) == best]
    return sorted({pwd.getpwuid(os.stat(f).st_uid).pw_name for f in pick}), f"hidden files: {pick[:4]}"


def chromium_bookmark_files(homes):
    out = []
    for h in homes:
        for pat in (".config/chromium/*/Bookmarks", ".config/google-chrome/*/Bookmarks", ".config/BraveSoftware/Brave-Browser/*/Bookmarks",
                    ".config/microsoft-edge/*/Bookmarks", "snap/chromium/common/chromium/*/Bookmarks", ".config/vivaldi/*/Bookmarks"):
            out += glob.glob(os.path.join(h, pat))
    return out


def s_chromium_bookmark(q):
    """Chromium-family Bookmarks (JSON): the site (domain) or URL of the bookmark in the folder the question names
    (Other bookmarks, the bookmarks bar, mobile, or a folder by name)."""
    homes = named_homes(q) or home_dirs()
    found = []
    for f in chromium_bookmark_files(homes):
        try:
            roots = json.load(open(f, errors="replace")).get("roots", {})
        except (OSError, ValueError):
            continue
        want = "other" if re.search(r"other bookmarks", q, re.I) else "bookmark_bar" if re.search(r"bookmarks? bar|toolbar", q, re.I) else \
            "synced" if re.search(r"mobile|synced", q, re.I) else None
        def walk(node, path):
            if node.get("type") == "url":
                found.append((f, path, node.get("name", ""), node.get("url", "")))
            for c in node.get("children", []) or []:
                walk(c, path + [c.get("name", "")])
        for k, node in roots.items():
            if isinstance(node, dict) and (want is None or k == want):
                walk(node, [k])
    if not found:
        return [], "no Chromium bookmarks found"
    m = re.search(r"['\"]([^'\"]+)['\"]\s+folder", q)
    if m and not re.search(r"other bookmarks|bookmarks? bar", m.group(1), re.I):
        found = [x for x in found if m.group(1).lower() in [p.lower() for p in x[1]]] or found
    if re.search(r"\b(site|domain|host)\b|EXAMPLE:\s*[a-z0-9-]+\.[a-z]{2,}\s*\)", q, re.I) and not re.search(r"full (url|address)", q, re.I):
        vals = {re.sub(r"^www\.", "", urllib.parse.urlsplit(x[3]).hostname or "") for x in found}
    else:
        vals = {x[3] for x in found}
    return sorted(v for v in vals if v), f"bookmarks: {[(x[1][-1] if x[1] else '', x[3]) for x in found][:4]}"


DOW = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]


def dow_names(field):
    """A crontab day-of-week field ("2", "tue", "1-5", "6,0") as day names."""
    names = []
    for part in field.split(","):
        part = part.lower()
        if part in ("*", "?"):
            return ["every day"]
        rng = part.split("/")[0].split("-")
        def idx(x):
            return int(x) % 7 if x.isdigit() else next((i for i, d in enumerate(DOW) if d.lower().startswith(x[:3])), None)
        a = idx(rng[0]); b = idx(rng[-1])
        if a is None or b is None:
            continue
        names += [DOW[i % 7] for i in range(a, (b if b >= a else b + 7) + 1)]
    return names


def s_cron_encoded_day(q):
    """A crontab entry whose command is stored encoded (base64 etc.): the day of the week (or hour, minute) it runs."""
    users = re.findall(r"\b([a-z_][a-z0-9_-]*)'s\b", q)
    files = glob.glob("/var/spool/cron/crontabs/*") + glob.glob("/var/spool/cron/*") + glob.glob("/var/cron/tabs/*") + \
        ["/etc/crontab"] + glob.glob("/etc/cron.d/*")
    if users:
        files = [f for f in files if os.path.basename(f) in users] or files
    hits = []
    for f in files:
        if not os.path.isfile(f):
            continue
        system = f == "/etc/crontab" or f.startswith("/etc/cron.d/")
        for l in read_maybe_gz(f).splitlines():
            w = l.split()
            if len(w) < 6 or w[0].startswith("#") or "=" in w[0]:
                continue
            cmd = " ".join(w[6:] if system else w[5:])
            enc = re.search(r"base64\s+(-d|--decode)|openssl\s+(base64|enc)|xxd\s+-r|\brev\b|tr\s+['\"]?A-Za-z", cmd) or \
                any(decode_candidates(tok) for tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", cmd))
            if enc:
                hits.append((f, w[:5]))
    if not hits:
        return [], "no crontab line with an encoded command"
    if re.search(r"\bhour\b|what time", q, re.I):
        clock = re.search(r"EXAMPLE:\s*\d{1,2}:\d\d", q) or (re.search(r"what time", q, re.I) and "EXAMPLE" not in q)
        return sorted({f"{int(h[1][1]):02d}:{int(h[1][0]):02d}" if clock and h[1][0].isdigit() and h[1][1].isdigit() else h[1][1] for h in hits}), \
            f"encoded cron lines: {hits[:3]}"
    vals = sorted({d for h in hits for d in dow_names(h[1][4])})
    return vals, f"encoded cron lines: {hits[:3]}"


def s_vpn_endpoint(q):
    """VPN connections (NetworkManager keyfiles, WireGuard, OpenVPN): the address (or host) one connects to; the
    connection no package installed and not named in the README first."""
    rows = []
    for f in glob.glob("/etc/NetworkManager/system-connections/*") + glob.glob("/etc/wireguard/*.conf") + \
             glob.glob("/etc/openvpn/*.conf") + glob.glob("/etc/openvpn/*/*.conf") + glob.glob("/etc/openvpn/*.ovpn") + \
             glob.glob("/usr/local/etc/wireguard/*.conf") + glob.glob("/usr/local/etc/openvpn/*.conf"):
        t = read_maybe_gz(f)
        if not re.search(r"wireguard|vpn|\[Peer\]|^\s*remote\s", t, re.I | re.M) and "openvpn" not in f:
            continue
        for m in re.finditer(r"^\s*(?:endpoint|Endpoint)\s*=\s*\[?([^\]\s:]+)\]?(?::(\d+))?|^\s*remote\s+(\S+)(?:\s+(\d+))?|^\s*gateway\s*=\s*(\S+)", t, re.M):
            host = m.group(1) or m.group(3) or m.group(5)
            port = m.group(2) or m.group(4) or ""
            rows.append((f, host, port))
    if not rows:
        return [], "no VPN connection files with an endpoint"
    outside = [r for r in rows if not PRIVATE.match(r[1])] or rows
    want_port = re.search(r"\bport\b", q, re.I) and not re.search(r"\b(address|IP|host)\b", q)
    return sorted({r[2] if want_port else r[1] for r in outside}), f"VPN endpoints: {rows[:4]}"


def smb_conf_sections():
    """{share name (lower): {key: value}} of smb.conf and the files it includes."""
    secs, cur = {}, None
    files = ["/etc/samba/smb.conf", "/usr/local/etc/smb4.conf", "/usr/local/etc/smb.conf"]
    for f in files:
        for l in read_maybe_gz(f).splitlines():
            l = l.strip()
            if not l or l[0] in "#;":
                continue
            m = re.match(r"\[([^\]]+)\]", l)
            if m:
                cur = m.group(1).strip().lower(); secs.setdefault(cur, {}); continue
            if "=" in l and cur:
                k, v = l.split("=", 1)
                secs[cur][re.sub(r"\s+", " ", k.strip().lower())] = v.strip()
                if k.strip().lower() == "include" and os.path.isfile(v.strip()):
                    files.append(v.strip())
    return secs


def s_samba_admin(q):
    """smb.conf "admin users" (they act as root on the share): the group (@group, +group) or users it names, for the
    share the question names."""
    secs = smb_conf_sections()
    share = None
    for name in secs:
        if re.search(r"\b" + re.escape(name) + r"\b", q, re.I) and name not in ("global",):
            share = name
    rows = [(n, v.get("admin users", "")) for n, v in secs.items() if v.get("admin users") and (share is None or n == share)]
    if not rows:
        return [], f"no admin users line ({'share ' + share if share else 'any share'})"
    vals = []
    for n, v in rows:
        for tok in re.split(r"[\s,]+", v):
            if not tok:
                continue
            g = re.match(r"[@+&]+(.+)", tok)
            if re.search(r"\bgroup\b", q, re.I):
                if g:
                    vals.append(g.group(1))
            else:
                vals.append(g.group(1) if g else tok)
    return sorted(set(vals)), f"admin users: {rows[:3]}"



LOCAL_SUFFIX = re.compile(r"(^[^.]+$|\.(lan|local|home|internal|localdomain|arpa|intranet|corp|private)$)", re.I)


def dnsmasq_conf_lines():
    """(file, key, value) of the active lines of dnsmasq's config files."""
    out = []
    for f in ["/etc/dnsmasq.conf", "/usr/local/etc/dnsmasq.conf"] + sorted(glob.glob("/etc/dnsmasq.d/*")):
        for l in read_maybe_gz(f).splitlines():
            l = l.strip()
            if not l or l.startswith("#"):
                continue
            k, _, v = l.partition("=")
            out.append((f, k.strip(), v.strip()))
    return out


def local_domains():
    """Domains this network calls its own: dnsmasq domain=/local=, resolv.conf search/domain, the host's own."""
    doms = set()
    for _f, k, v in dnsmasq_conf_lines():
        if k in ("domain", "local"):
            d = v.strip("/").split(",")[0].strip("/")
            if d:
                doms.add(d.lower())
    for l in read_maybe_gz("/etc/resolv.conf").splitlines():
        if re.match(r"\s*(search|domain)\s", l):
            doms.update(x.lower() for x in l.split()[1:])
    return doms


def is_local_name(n, doms):
    n = n.lower().rstrip(".")
    return bool(LOCAL_SUFFIX.search(n)) or any(n == d or n.endswith("." + d) for d in doms)


def s_dns_query_repeat(q):
    """DNS server logs (dnsmasq, named query log): the client that asks again and again for a name outside this
    network's own domains, or that name."""
    files = []
    for g in ["/var/log/dnsmasq*", "/var/log/syslog*", "/var/log/daemon.log*", "/var/log/messages*",
              "/var/log/named/*", "/var/log/bind/*", "/var/named/log/*"]:
        files += glob.glob(g)
    doms = local_domains()
    known_local = set()
    rows = []
    for f in sorted(set(files)):
        t = read_maybe_gz(f)
        for m in re.finditer(r"\bconfig\s+(\S+)\s+is\s", t):
            known_local.add(m.group(1).lower())
        for m in re.finditer(r"\bquery\[\w+\]\s+(\S+)\s+from\s+([0-9a-fA-F.:]+)", t):
            rows.append((m.group(1).lower().rstrip("."), m.group(2)))
        for m in re.finditer(r"client (?:@\S+ )?([0-9a-fA-F.:]+)#\d+ \(([^)]+)\): query:", t):
            rows.append((m.group(2).lower().rstrip("."), m.group(1)))
    if not rows:
        return [], "no DNS query lines in the DNS server logs"
    outside = [r for r in rows if r[0] not in known_local and not is_local_name(r[0], doms) and not re.match(r"^[\d.]+$", r[0])]
    if not outside:
        return [], f"every queried name is local ({len(rows)} queries)"
    # The desktop's own look-ups (connectivity check, updates) are repeated too; made-up domains end in example.*
    odd = [r for r in outside if not IGNORE_HOSTS.search(r[0]) or re.search(r"\.example\.(com|org|net)$", r[0])]
    cnt = collections.Counter(odd or outside)
    (name, ip), n = cnt.most_common(1)[0]
    if n < 2:
        return [], f"no outside name asked for twice: {cnt.most_common(3)}"
    want_name = re.search(r"\b(which|what)\s+(name|domain|host ?name|site)\b", q, re.I) and not re.search(r"\b(IP|address of the device|device's)\b", q)
    return [name if want_name else ip], f"repeated outside queries: {cnt.most_common(3)}"


def s_arp_duplicate(q):
    """arpwatch databases (or arp.dat): an IP address seen with more than one hardware address; the address seen
    later is the impostor (the device's own was seen first)."""
    rows = []
    for f in glob.glob("/var/lib/arpwatch/*") + glob.glob("/usr/local/arpwatch/*") + glob.glob("/var/arpwatch/*"):
        if not os.path.isfile(f):
            continue
        for l in read_maybe_gz(f).splitlines():
            p = l.split()
            if len(p) >= 3 and re.match(r"^([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}$", p[0], re.I) and re.match(r"^[\d.]+$", p[1]) and p[2].isdigit():
                rows.append((p[0].lower(), p[1], int(p[2])))
    if not rows:
        return [], "no arpwatch database rows"
    want_ip = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", q))
    by_ip = collections.defaultdict(dict)
    for mac, ip, ts in rows:
        by_ip[ip][mac] = min(ts, by_ip[ip].get(mac, ts))
    dup = {ip: m for ip, m in by_ip.items() if len(m) > 1 and (not want_ip or ip in want_ip)}
    if not dup:
        return [], f"no IP address with two hardware addresses ({len(by_ip)} addresses)"
    if re.search(r"\bwhich (IP|address)\b(?!.{0,20}hardware)", q, re.I) and not want_ip:
        return sorted(dup), f"addresses with two hardware addresses: {dup}"
    out = []
    for ip, macs in dup.items():
        first = min(macs, key=macs.get)
        out += [m for m in macs if m != first]
    return sorted(set(out)), f"later hardware addresses: {dup}"


PDF_FIELDS = ("author", "creator", "producer", "title", "subject", "keywords")


def pdf_info(path):
    """{field: value} from a PDF's document information dictionary and its XMP packet (uncompressed parts)."""
    try:
        b = open(path, "rb").read(4_000_000)
    except OSError:
        return {}
    t = b.decode("latin-1")
    info = {}
    for fld in PDF_FIELDS:
        m = re.search(r"/" + fld.capitalize() + r"\s*\(((?:\\.|[^\\)])*)\)", t)
        if m:
            info[fld] = re.sub(r"\\(.)", r"\1", m.group(1))
            continue
        m = re.search(r"/" + fld.capitalize() + r"\s*<([0-9A-Fa-f\s]+)>", t)
        if m:
            h = bytes.fromhex(re.sub(r"\s", "", m.group(1)))
            info[fld] = h[2:].decode("utf-16-be", "replace") if h[:2] == b"\xfe\xff" else h.decode("latin-1")
    xmp = {"author": r"<dc:creator>.*?<rdf:li[^>]*>(.*?)</rdf:li>", "title": r"<dc:title>.*?<rdf:li[^>]*>(.*?)</rdf:li>",
           "producer": r"<pdf:Producer>(.*?)</pdf:Producer>", "creator": r"<xmp:CreatorTool>(.*?)</xmp:CreatorTool>"}
    for fld, rx in xmp.items():
        if fld not in info:
            m = re.search(rx, t, re.S)
            if m:
                info[fld] = m.group(1).strip()
    return info


def s_pdf_meta(q):
    """A PDF's document properties (author, creator, producer, title): the PDFs in the folder or file the question
    names, else every PDF in homes and data folders; the one value that differs from the others' first."""
    fld = next((f for f in PDF_FIELDS if re.search(r"\b" + f + r"\b", q, re.I)), "author")
    if fld == "creator" and re.search(r"\b(who|person|name)\b", q, re.I):
        fld = "author"
    paths = [p.rstrip(".,;:)") for p in re.findall(r"(/[\w./+-]+)", q)]
    pdfs = []
    for p in paths:
        if os.path.isfile(p) and p.lower().endswith(".pdf"):
            pdfs.append(p)
        elif os.path.isdir(p):
            pdfs += [f for f in files_under([p]) if f.lower().endswith(".pdf")]
    if not pdfs:
        pdfs = [f for f in files_under(home_dirs() + ["/srv", "/opt", "/var/www"]) if f.lower().endswith(".pdf")]
    vals = [(f, pdf_info(f).get(fld)) for f in pdfs]
    vals = [(f, v) for f, v in vals if v]
    if not vals:
        return [], f"no {fld} in {len(pdfs)} PDF(s)"
    words = [w for w in re.findall(r"[a-z]{4,}", q.lower()) if w not in ("which", "what", "their", "document", "properties", "written", "author", "name")]
    named = [(f, v) for f, v in vals if any(w in os.path.basename(f).lower() for w in words)]
    pick = named or vals
    return sorted({v for _f, v in pick}), f"PDF {fld}: {vals[:4]}"


def s_rclone(q):
    """rclone remotes (~/.config/rclone/rclone.conf): the server (host, or the host of url/endpoint) a remote logs in
    to, or its user, type or name when the question asks for that."""
    homes = named_homes(q) or home_dirs()
    rows = []
    for h in homes:
        for f in [h + "/.config/rclone/rclone.conf", h + "/.rclone.conf"]:
            sec, cur = None, {}
            for l in read_maybe_gz(f).splitlines() + ["[]"]:
                l = l.strip()
                m = re.match(r"^\[(.*)\]$", l)
                if m:
                    if sec:
                        rows.append((f, sec, cur))
                    sec, cur = m.group(1), {}
                elif "=" in l and sec is not None:
                    k, _, v = l.partition("=")
                    cur[k.strip().lower()] = v.strip()
    if not rows:
        return [], "no rclone config"
    out = []
    for f, sec, d in rows:
        if re.search(r"\b(user ?name|account|log in as|user)\b", q, re.I) and not re.search(r"\bserver\b", q, re.I):
            v = d.get("user")
        elif re.search(r"\btype\b|\bkind of\b", q, re.I):
            v = d.get("type")
        elif re.search(r"\bname of (the|her|his|their) remote\b|\bremote'?s name\b", q, re.I):
            v = sec
        else:
            v = d.get("host") or d.get("endpoint") or d.get("url") or d.get("server")
            if v and "://" in v:
                v = re.sub(r"^\w+://(?:[^@/]*@)?", "", v).split("/")[0].split(":")[0]
        if v:
            out.append(v)
    return sorted(set(out)), f"rclone remotes: {[(r[1], r[2].get('type'), r[2].get('host') or r[2].get('url')) for r in rows][:4]}"


def s_dnsmasq_answer(q):
    """dnsmasq address=/name/ip (and host-record) answers: the one sent to a public address or for a name outside
    this network's domains; the IP, or the name when the question asks for it."""
    rows = []
    doms = local_domains()
    for f, k, v in dnsmasq_conf_lines():
        if k == "address":
            parts = v.split("/")
            if len(parts) >= 3 and parts[-1]:
                rows.extend((f, n.lower(), parts[-1]) for n in parts[1:-1] if n)
        elif k == "host-record":
            p = [x.strip() for x in v.split(",")]
            ips = [x for x in p if re.match(r"^[\d.]+$|^[0-9a-f:]+:[0-9a-f:]*$", x, re.I)]
            rows.extend((f, n.lower(), ips[0]) for n in p if n not in ips and ips and not n.isdigit())
    for l in read_maybe_gz("/etc/hosts").splitlines() if re.search(r"\bhosts\b", q, re.I) else []:
        p = l.split("#")[0].split()
        if len(p) >= 2:
            rows.extend(("/etc/hosts", n.lower(), p[0]) for n in p[1:])
    if not rows:
        return [], "no address= answers in dnsmasq's config"
    bad = [r for r in rows if r[2] not in ("0.0.0.0", "::") and (not PRIVATE.match(r[2]) or not is_local_name(r[1], doms))]
    pick = bad or rows
    want_name = re.search(r"\b(which|what)\s+(name|site|domain|host ?name)\b", q, re.I) and not re.search(r"\b(IP|address)\b.{0,10}\?", q)
    return sorted({r[1] if want_name else r[2] for r in pick}), f"dnsmasq answers: {rows[:5]}"


def s_dnsmasq_script(q):
    """dnsmasq dhcp-script / dhcp-luascript (run as root for every lease or TFTP transfer): the program from no
    package first."""
    progs = []
    for f, k, v in dnsmasq_conf_lines():
        if k in ("dhcp-script", "dhcp-luascript") and v:
            progs.append(v.split()[0])
    if not progs:
        return [], "no dhcp-script in dnsmasq's config"
    unowned = [p for p in progs if not is_pkg_path(p)]
    return sorted(set(unowned or progs)), f"dnsmasq scripts: {progs}"



def ftpd_sessions():
    """FreeBSD ftpd -ll logs (xferlog, messages): {pid: {"ip": address, "user": login, "ops": [(op, path)]}}."""
    files = []
    for g in ["/var/log/xferlog*", "/var/log/messages*", "/var/log/ftpd*", "/var/log/ftp.log*"]:
        files += glob.glob(g)
    ses = {}
    for f in sorted(set(files)):
        for l in read_maybe_gz(f).splitlines():
            m = re.search(r"\bftpd\[(\d+)\]:\s+(.*)$", l)
            if not m:
                continue
            pid, msg = m.group(1), m.group(2)
            d = ses.setdefault(f + ":" + pid, {"ip": "", "user": "", "ops": []})
            mm = re.match(r"connection from \S+ \(([0-9a-fA-F.:]+)\)", msg)
            if mm:
                d["ip"] = mm.group(1); continue
            mm = re.match(r"(?:ANONYMOUS )?FTP LOGIN FROM ([0-9a-fA-F.:]+)(?: \[[^\]]*\])?(?:,| as) (\S+)", msg)
            if mm:
                d["ip"] = d["ip"] or mm.group(1); d["user"] = mm.group(2); continue
            mm = re.match(r"(get|put|append|delete|rmdir|mkdir|rename)\s+(\S+)(?:\s+(\S+))?", msg)
            if mm:
                d["ops"].append((mm.group(1), mm.group(3) if mm.group(1) == "rename" and mm.group(3) else mm.group(2)))
    return ses


def s_ftpd_session_op(q):
    """ftpd's file-operation log: the file a session from an outside address deleted (or put, got, renamed)."""
    op = "delete"
    for w, o in (("delet|remov|erase", "delete"), ("upload|put|stor", "put"), ("download|fetch|got\\b|retriev", "get"), ("renam", "rename")):
        if re.search(r"\b(" + w + r")", q, re.I):
            op = o; break
    ses = ftpd_sessions()
    rows = [(d["ip"], p) for d in ses.values() for o, p in d["ops"] if o == op or (op == "delete" and o == "rmdir")]
    if not rows:
        return [], f"no ftpd {op} lines"
    outside = [r for r in rows if r[0] and not PRIVATE.match(r[0])]
    if re.search(r"\boutside\b|\bforeign\b|\bunknown address\b", q, re.I) and outside:
        rows = outside
    full = re.search(r"\bfull path\b|\bpath\b", q, re.I)
    return sorted({p if full else os.path.basename(p) for _ip, p in rows}), f"ftpd {op}: {rows[:4]}"


def decoded_dest_host(cmd):
    """The host a decoded shell command sends to or fetches from (nc, curl/wget URL, scp/rsync/ssh target)."""
    nc = nc_target(cmd)[0]
    if re.fullmatch(r"[A-Za-z0-9][\w-]*(\.[\w-]+)+", nc):
        return nc
    m = re.search(r"\b(?:nc|ncat|netcat|socat)\b(?:\s+-\S+)*\s+([A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})\b", cmd) or \
        re.search(r"\b(?:https?|ftp|sftp)://(?:[^@/\s]*@)?([^/:\s]+)", cmd) or \
        re.search(r"\b(?:scp|rsync|sftp)\b[^|;]*?\s(?:[\w.-]+@)?([A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):", cmd) or \
        re.search(r"\bssh\b(?:\s+-\S+(?:\s+\S+)?)*\s+(?:[\w.-]+@)?([A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})\b", cmd) or \
        re.search(r"/dev/tcp/([^/\s]+)/", cmd)
    return m.group(1) if m else ""


def s_spool_decoded(q):
    """at(1) and cron spool jobs that decode base64 and run it: the host the decoded command talks to (or the
    command itself when the question asks for the command)."""
    dirs = [p.rstrip(".,;:)") for p in re.findall(r"(/[\w./-]+)", q) if os.path.isdir(p.rstrip(".,;:)"))]
    dirs += ["/var/at/jobs", "/var/spool/cron/atjobs", "/var/spool/at", "/var/cron/tabs", "/var/spool/cron/crontabs"]
    rows = []
    for dd in dict.fromkeys(dirs):
        for f in glob.glob(dd + "/*"):
            if not os.path.isfile(f):
                continue
            for l in read_maybe_gz(f).splitlines():
                if not re.search(r"base64|b64decode|openssl\s+(enc\s+)?-?base64", l):
                    continue
                for t in sorted(re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", l), key=len, reverse=True):
                    try:
                        dec = base64.b64decode(t + "=" * (-len(t) % 4)).decode()
                    except (binascii.Error, UnicodeDecodeError, ValueError):
                        continue
                    if dec.isprintable() or "\n" in dec:
                        rows.append((f, dec.strip()))
                        break
    if not rows:
        return [], "no base64 command in the at/cron spool"
    if re.search(r"\b(which|what)\s+(\w+\s+)?port\b|\bport number\b", q, re.I):  # "which port does the decoded command connect to?"
        return sorted({p for p in (decoded_dest_port(c) for _f, c in rows) if p}), f"decoded: {rows[:3]}"
    if re.search(r"\bwhich command\b|\bwhat command\b|\bdecoded command\b(?!.{0,40}\bhost\b)", q, re.I) and not re.search(r"\bhost\b|\bserver\b|\baddress\b", q, re.I):
        return sorted({r[1] for r in rows}), f"decoded: {rows[:3]}"
    hosts = [decoded_dest_host(c) for _f, c in rows]
    hosts = [h for h in hosts if h]
    if re.search(r"\bport\b", q, re.I):
        return sorted({p for p in (decoded_dest_port(c) for _f, c in rows) if p}), f"decoded: {rows[:3]}"
    return sorted(set(hosts)), f"decoded: {rows[:3]}"


def s_host_trust(q):
    """Host-based trust files (~/.shosts, ~/.rhosts, /etc/hosts.equiv, /etc/shosts.equiv): the outside host trusted."""
    homes = named_homes(q) or home_dirs()
    files = [h + "/" + n for h in homes for n in (".shosts", ".rhosts")] + ["/etc/hosts.equiv", "/etc/shosts.equiv"]
    rows = []
    for f in files:
        for l in read_maybe_gz(f).splitlines():
            p = l.split("#")[0].split()
            if p and p[0] not in ("+", "-") and not p[0].startswith(("-", "@")):
                rows.append((f, p[0].lstrip("+"), p[1] if len(p) > 1 else ""))
            elif p and p[0] == "+":
                rows.append((f, "+", p[1] if len(p) > 1 else ""))
    if not rows:
        return [], "no host trust entries"
    if re.search(r"\b(which|what) (user|account)\b", q, re.I):
        return sorted({r[2] for r in rows if r[2]}), f"trust entries: {rows[:4]}"
    doms = local_domains()
    outside = [r for r in rows if r[1] != "+" and not is_local_name(r[1], doms) and not PRIVATE.match(r[1])]
    return sorted({r[1] for r in (outside or rows)}), f"trust entries: {rows[:4]}"


SYSTEM_BIN = {"/sbin", "/bin", "/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin", "/usr/games", "/usr/local/games",
              "~/bin", "/usr/X11R6/bin", "/snap/bin"}


def s_login_class_path(q):
    """A login class's command search path (FreeBSD /etc/login.conf, ~/.login_conf; Linux login.defs ENV_PATH /
    ENV_SUPATH): the folder put in front of (or among) the system's own."""
    cls = "root" if re.search(r"\broot'?s\b|\bsuper ?user\b|\badministrator", q, re.I) else None
    m = re.search(r"(?<!['\w])([a-z][\w-]+)\s+(?:login )?class\b|\bclass\s+([a-z][\w-]+)\b", q, re.I)
    if m and (m.group(1) or m.group(2)).lower() not in ("login", "the", "a", "its", "one", "this", "that", "his", "her", "their", "puts", "searches"):
        cls = (m.group(1) or m.group(2)).lower()
    paths = []
    t = read_maybe_gz("/etc/login.conf")
    t = re.sub(r"\\\n\s*", "", t)
    for l in t.splitlines():
        if l.startswith("#") or ":" not in l:
            continue
        names = l.split(":")[0].split("|")
        if cls and cls not in names and not (cls == "root" and "root" in names):
            continue
        if not cls and "default" not in names and "root" not in names:
            continue
        mm = re.search(r":path=([^:]*)", l)
        if mm:
            paths.append((names[0], mm.group(1).split()))
    for l in read_maybe_gz("/etc/login.defs").splitlines():
        mm = re.match(r"\s*ENV_(SU)?PATH\s+(?:PATH=)?(\S+)", l)
        if mm and (bool(mm.group(1)) == (cls == "root") or not cls):
            paths.append(("login.defs", mm.group(2).split(":")))
    if not paths:
        return [], "no login class path"
    out = [d for _c, ds in paths for d in ds if d.rstrip("/") not in SYSTEM_BIN and d]
    odd = list(dict.fromkeys(out))
    if len(odd) > 1:  # several fit: no guess, each is named
        return [], f"several folders fit - left blank, choose: {odd[:6]}; class paths: {paths[:3]}"
    return odd, f"class paths: {paths[:3]}"


def s_periodic_local(q):
    """periodic.conf daily_local / weekly_local / monthly_local: the extra local script besides /etc/<period>.local."""
    per = next((p for p in ("daily", "weekly", "monthly") if re.search(r"\b" + p + r"\b", q, re.I)), None)
    vals = []
    for f in ["/etc/periodic.conf", "/etc/periodic.conf.local"]:
        for l in read_maybe_gz(f).splitlines():
            mm = re.match(r"\s*(daily|weekly|monthly)_local\s*=\s*[\"']?([^\"'#]*)", l)
            if mm and (not per or mm.group(1) == per):
                vals += [(mm.group(1), v) for v in mm.group(2).split()]
    extra = [v for p_, v in vals if v != f"/etc/{p_}.local"]
    if not extra:
        return [], f"periodic local scripts: {vals}"
    return sorted(set(extra)), f"periodic local scripts: {vals}"



def s_vsftpd_log(q):
    """vsftpd.log (and rotated copies): the file an anonymous visitor (or a named address/user) uploaded, downloaded,
    made or deleted. Anonymous sessions are the ones that logged in with an "anon password", or run as [ftp]/[anonymous]."""
    op = "UPLOAD"
    for w, o in (("upload|put|stor", "UPLOAD"), ("download|fetch|retriev|got\\b", "DOWNLOAD"), ("delet|remov", "DELETE"),
                 ("folder|director|mkdir", "MKDIR"), ("renam", "RENAME")):
        if re.search(r"\b(" + w + r")", q, re.I):
            op = o; break
    rows, anon_ips, anon_users = [], set(), {"ftp", "anonymous"}
    for f in sorted(glob.glob("/var/log/vsftpd.log*") + glob.glob("/var/log/vsftpd/*")):
        for l in read_maybe_gz(f).splitlines():
            m = re.search(r"\[(\S+)\] OK LOGIN: Client \"(?:::ffff:)?([0-9a-fA-F.:]+)\", anon password", l)
            if m:
                anon_ips.add(m.group(2)); anon_users.add(m.group(1)); continue
            m = re.search(r"\[(\S+)\] (OK|FAIL) (\w+): Client \"(?:::ffff:)?([0-9a-fA-F.:]+)\", \"([^\"]+)\"", l)
            if m:
                rows.append((m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)))
    if not rows:
        return [], "no transfer lines in vsftpd's log"
    sel = [r for r in rows if r[2] == op and r[1] == "OK"]
    if re.search(r"\banonymous|\banon\b", q, re.I):
        sel = [r for r in sel if r[0] in anon_users or r[3] in anon_ips]
    ip = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", q)
    if ip:
        sel = [r for r in sel if r[3] == ip.group(0)]
    if not sel:
        return [], f"no {op} lines for the question's session: {rows[:3]}"
    full = re.search(r"\bfull path\b|\bpath\b", q, re.I)
    return sorted({r[4] if full else os.path.basename(r[4]) for r in sel}), f"vsftpd {op}: {sel[:3]}"


def s_lftp_log(q):
    """lftp's transfer_log (~/.local/share/lftp, ~/.lftp): the host a local file was copied to (or fetched from),
    the file the question's words name first."""
    homes = named_homes(q) or home_dirs()
    rows = []
    for h in homes:
        for f in [h + "/.local/share/lftp/transfer_log", h + "/.lftp/transfer_log"]:
            for l in read_maybe_gz(f).splitlines():
                m = re.search(r"(\S+://\S+|file:\S+)\s+->\s+(\S+://\S+|file:\S+)", l)
                if m:
                    rows.append((m.group(1), m.group(2)))
    if not rows:
        return [], "no lftp transfer log"
    host = lambda u: re.sub(r"^\w+://(?:[^@/]*@)?", "", u).split("/")[0].split(":")[0] if "://" in u else ""
    to_remote = not re.search(r"\b(from which|downloaded from|fetched from|came from)\b", q, re.I)
    words = [w for w in re.findall(r"[a-z]{5,}", q.lower()) if w not in ("which", "trans", "transfers", "copied", "account", "keeps", "client", "where")]
    cand = [(s_, d_) for s_, d_ in rows if (to_remote and "://" in d_ and not d_.startswith("file:")) or (not to_remote and "://" in s_ and not s_.startswith("file:"))]
    named = [r for r in cand if any(w in (r[0] + r[1]).lower() for w in words)]
    pick = named or cand
    return sorted({host(d_ if to_remote else s_) for s_, d_ in pick if host(d_ if to_remote else s_)}), f"lftp transfers: {rows[:3]}"


def s_cert_subject(q):
    """X.509 subject names in the folder or file a question names: KDM/XML <X509SubjectName> (the recipient's first
    when the question says recipient) and PEM certificates; the field (O=, CN=, OU=) the question asks for."""
    fm = re.search(r"\(\s*(O|CN|OU|C|L|ST|dnQualifier)\s*=\s*\)", q) or \
         re.search(r"\b(organi[sz]ation|common name|organi[sz]ational unit)\b", q, re.I)
    fld = {"organisation": "O", "organization": "O", "common name": "CN", "organisational unit": "OU", "organizational unit": "OU"}.get(
        fm.group(1).lower(), fm.group(1)) if fm else "O"
    paths = [p.rstrip(".,;:)") for p in re.findall(r"(/[\w./+-]+)", q)]
    files = []
    for p in paths:
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            files += files_under([p])
    if not files:
        return [], "no file or folder named in the question"
    words = [w for w in re.findall(r"[a-z]{5,}", q.lower()) if w not in ("which", "subject", "recipient", "server", "message", "delivery", "another", "cinema", "organisation", "organization", "gives")]
    rows = []
    for f in files:
        t = read_maybe_gz(f)
        subs = []
        m = re.search(r"<Recipient>.*?<X509SubjectName>(.*?)</X509SubjectName>", t, re.S)
        if m and re.search(r"\brecipient\b", q, re.I):
            subs.append(m.group(1))
        else:
            subs += re.findall(r"<X509SubjectName>(.*?)</X509SubjectName>", t, re.S)
        if "BEGIN CERTIFICATE" in t:
            out = sh(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-in", f])
            subs += [out.split("=", 1)[1].strip()] if "=" in out else []
        hits = sum(1 for w in words if w in (os.path.basename(f) + t[:4000]).lower())
        for sub in subs:
            for part in re.split(r"(?<!\\),", sub):
                k, _, v = part.strip().partition("=")
                if k.strip().lower() == fld.lower() and v:
                    rows.append((hits, f, v.strip()))
    if not rows:
        return [], f"no {fld}= in the subject names of {len(files)} file(s)"
    best = max(r[0] for r in rows)
    return sorted({r[2] for r in rows if r[0] == best}), f"subject {fld}: {rows[:4]}"


def s_hosts_entry(q):
    """A host name the question names, looked up in /etc/hosts (the local entry that overrides DNS): its address."""
    names = [n.lower().rstrip(".") for n in re.findall(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", q, re.I) if not n.lower().startswith(("e.g", "i.e"))]
    names = [n for n in names if not re.match(r"^(host|sftp|example)\.example\.com$", n)]
    if not names:
        return [], "no host name in the question"
    rows = []
    for f in ["/etc/hosts"] + glob.glob("/etc/hosts.d/*"):
        for l in read_maybe_gz(f).splitlines():
            p = l.split("#")[0].split()
            if len(p) >= 2 and any(n in [x.lower() for x in p[1:]] for n in names):
                rows.append((f, p[0]))
    return sorted({r[1] for r in rows}), f"hosts entries for {names}: {rows}"


def s_pam_exec_prog(q):
    """pam_exec lines in the PAM file of the service the question names (or every PAM file): the program run, the one
    given the password (expose_authtok) first when the question is about passwords."""
    svc = None
    for n in re.findall(r"\b([a-z][\w.-]+)'s PAM file|\bPAM file (?:of|for) ([a-z][\w.-]+)|/etc/pam\.d/([\w.-]+)", q):
        svc = next(x for x in n if x); break
    files = ["/etc/pam.d/" + svc] if svc and os.path.isfile("/etc/pam.d/" + svc) else glob.glob("/etc/pam.d/*") + glob.glob("/usr/local/etc/pam.d/*")
    rows = []
    for f in files:
        for l in read_maybe_gz(f).splitlines():
            if l.strip().startswith("#") or "pam_exec" not in l:
                continue
            m = re.search(r"pam_exec\.so((?:\s+[\w=./-]+?)*?)\s+(/\S+)", l)
            if m:
                rows.append((f, "expose_authtok" in m.group(1), m.group(2)))
    if not rows:
        return [], "no pam_exec lines"
    if re.search(r"\bpassword|\bstandard input|\bstdin|\bauthtok", q, re.I):
        rows = [r for r in rows if r[1]] or rows
    unowned = [r for r in rows if not is_pkg_path(r[2])]
    return sorted({r[2] for r in (unowned or rows)}), f"pam_exec: {rows[:4]}"



CHRONY_CONF_GLOBS = ("/etc/chrony/chrony.conf", "/etc/chrony.conf", "/etc/chrony/conf.d/*.conf", "/etc/chrony/sources.d/*.sources",
                     "/usr/local/etc/chrony.conf")


def chrony_sources():
    """(file, keyword, host) for every server/pool/peer line in chrony's settings."""
    rows = []
    for g in CHRONY_CONF_GLOBS:
        for f in sorted(glob.glob(g)):
            for l in read_maybe_gz(f).splitlines():
                p = l.split("#")[0].split()
                if len(p) >= 2 and p[0] in ("server", "pool", "peer"):
                    rows.append((f, p[0], p[1]))
    return rows


def s_chrony_source_file(q):
    """A time server chrony was given apart from the stock pool and the README's own: server/pool/peer lines in a
    sources file (sources.d) first, then in conf.d, never *.pool.ntp.org."""
    rows = [r for r in chrony_sources() if not re.search(r"(^|\.)pool\.ntp\.org$", r[2])]
    if not rows:
        return [], "no chrony server lines besides the pool"
    named = [h for h in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", q)]
    rows = [r for r in rows if r[2] not in named]
    for sel in ([r for r in rows if "/sources.d/" in r[0]] if re.search(r"\bsources? file", q, re.I) else [],
                [r for r in rows if not is_pkg_path(r[0])], rows):
        if sel:
            # the README's own server is usually the one in the main settings file: prefer the others when both exist
            other = [r for r in sel if not re.match(r"^\d", r[2])] if re.search(r"host ?name", q, re.I) else sel
            return sorted({r[2] for r in (other or sel)}), f"chrony sources: {sel[:4]}"
    return [], "no chrony server lines"


def s_chrony_measure(q):
    """chrony's measurements/statistics logs (rotated ones included): a source whose offset is far from the others
    (seconds rather than micro- or milliseconds), not one chrony's settings name."""
    known = {r[2] for r in chrony_sources()}
    off = collections.defaultdict(list)
    for f in sorted(glob.glob("/var/log/chrony/measurements.log*") + glob.glob("/var/log/chrony/statistics.log*")):
        for l in read_maybe_gz(f).splitlines():
            p = l.split()
            if len(p) >= 12 and re.fullmatch(r"\d{4}-\d\d-\d\d", p[0]) and re.fullmatch(r"[0-9a-fA-F.:]+", p[2]):
                vals = [x for x in p[3:] if re.fullmatch(r"[-+]?\d\.\d+e[-+]\d+", x)]
                if vals:
                    off[p[2]].append(abs(float(vals[0])))
    if not off:
        return [], "no chrony measurement lines"
    med = {ip: sorted(v)[len(v) // 2] for ip, v in off.items()}
    far = [ip for ip, m in med.items() if m >= 0.5 and ip not in known]
    if not far:
        far = [max(med, key=med.get)] if re.search(r"\b(away|offset|off by|wrong)\b", q, re.I) else []
    return sorted(far), f"median |offset| per source: {sorted(med.items(), key=lambda x: -x[1])[:5]}"


def s_chronyc_clients(q):
    """A saved "chronyc clients" report: the address that sent command packets (Cmd > 0) and no time requests, other
    than this machine's loopback; or the busiest NTP client when the question asks for time requests."""
    roots = folders_in(q) or ["/srv", "/opt", "/var/backups", "/root", "/tmp", "/var/tmp"] + home_dirs()
    rows = []
    for f in files_under(roots):
        t = read_maybe_gz(f, 2_000_000)
        if not re.search(r"^\s*Hostname\s+NTP\s+Drop\s+Int\s+IntL\s+Last\s+Cmd", t, re.M):
            continue
        for l in t.splitlines():
            p = l.split()
            if len(p) >= 8 and p[1].isdigit() and p[6].isdigit():
                rows.append((p[0], int(p[1]), int(p[6]), f))
    if not rows:
        return [], "no saved chronyc clients report"
    if re.search(r"\bcommand|\bchronyc\b.{0,40}\b(packets|access)|\bcmd\b", q, re.I):
        sel = [r for r in rows if r[2] > 0 and r[0] not in ("127.0.0.1", "::1", "localhost")]
        if re.search(r"rather than time|not time|no time", q, re.I):
            sel = [r for r in sel if r[1] == 0] or sel
    else:
        top = max(r[1] for r in rows)
        sel = [r for r in rows if r[1] == top]
        if len({r[0] for r in sel}) > 1:  # a tie for the most packets: no guess
            return [], f"several clients sent the most packets ({top}) - left blank, choose: {sorted({r[0] for r in sel})}"
    return sorted({r[0] for r in sel}), f"chronyc clients: {rows[:6]}"


def s_clock_set(q):
    """The clock set by hand in a user's shell history (date -s / --set, timedatectl set-time, hwclock --set
    --date): the value, or just its time of day when the question asks for a time of day."""
    hist = history_text(named_homes(q) or None)
    vals = []
    for l in hist.splitlines():
        m = re.search(r"\b(?:date\s+(?:-s|--set(?:=|\s))|timedatectl\s+set-time|hwclock\s+--set\s+--date(?:=|\s))\s*[\"']?([^\"'\n;|&]+)", l)
        if m:
            vals.append(m.group(1).strip())
    if not vals:
        return [], "no clock set by hand in shell history"
    if re.search(r"\btime of day\b|EXAMPLE:\s*\d\d:\d\d", q, re.I):
        tod = [re.search(r"\b\d{1,2}:\d\d(?::\d\d(?:\.\d+)?)?\b", v) for v in vals]
        vals = [t.group(0) for t in tod if t] or vals
    return vals[-1:], f"clock set: {vals}"


PIP_CONF_FILES = ("/etc/pip.conf", "/etc/xdg/pip/pip.conf", "/usr/local/etc/pip.conf")


def s_pip_index(q):
    """pip set up to fetch from somewhere other than PyPI: index-url / extra-index-url / find-links in pip's
    settings files (system and per user) or PIP_INDEX_URL in an environment file: the host."""
    files = list(PIP_CONF_FILES)
    for h in home_dirs() + ["/root"]:
        files += [h + "/.pip/pip.conf", h + "/.config/pip/pip.conf", h + "/.pydistutils.cfg"]
    rows = []
    for f in files:
        for l in read_maybe_gz(f).splitlines():
            m = re.match(r"\s*(index-url|extra-index-url|find-links|index_url)\s*[=:]\s*(\S+)", l, re.I)
            if m:
                rows.append((f, m.group(2)))
    for f in ["/etc/environment", "/etc/profile"] + glob.glob("/etc/profile.d/*") + [h + "/.bashrc" for h in home_dirs()]:
        for m in re.finditer(r"\bPIP_(?:EXTRA_)?INDEX_URL\s*=\s*[\"']?([^\s\"']+)", read_maybe_gz(f)):
            rows.append((f, m.group(1)))
    host = lambda u: re.sub(r"^\w+://(?:[^@/]*@)?", "", u).split("/")[0].split(":")[0]
    hosts = [host(u) for f, u in rows if host(u) and not re.search(r"(^|\.)(pypi\.org|pythonhosted\.org)$", host(u))]
    if not hosts:
        return [], f"pip uses PyPI only: {rows}"
    full = re.search(r"\b(full |whole )?(URL|address of the index)\b", q) and not re.search(r"\bhost\b", q, re.I)
    return sorted({u for f, u in rows if host(u) in hosts} if full else set(hosts)), f"pip index settings: {rows}"



def s_mountdtab(q):
    """mountd's table of client mounts (/var/db/mountdtab and saved copies, "time host folder" lines): the client
    that had the folder the question names mounted (home folders: /home or /usr/home)."""
    files = [p for p in glob.glob("/var/db/mountdtab*") + glob.glob("/var/backups/*mountdtab*") + glob.glob("/root/*mountdtab*") if os.path.isfile(p)]
    for r in folders_in(q):
        files += [p for p in files_under([r]) if "mountdtab" in os.path.basename(p)]
    rows = []
    for f in sorted(set(files)):
        for l in read_maybe_gz(f).splitlines():
            p = l.split()
            if len(p) >= 3 and p[0].isdigit() and p[2].startswith("/"):
                rows.append((p[1], p[2]))
    if not rows:
        return [], "no mountdtab lines"
    if re.search(r"\bhome (folders|directories)\b", q, re.I):
        want = [r for r in rows if re.fullmatch(r"(/usr)?/home/?", r[1])]
    else:
        named = [x.rstrip("/.,?") for x in re.findall(r"(/[\w./-]+)", q)]
        want = [r for r in rows if r[1].rstrip("/") in named] or rows
    return sorted({r[0] for r in want}), f"mountdtab: {rows[:6]}"


def s_daily_setuid(q):
    """The daily security run's set-user-ID diff (daily.log, security mail, /var/log/security*): programs it lists as
    new ("> ..." lines below "setuid diffs")."""
    files = [f for f in glob.glob("/var/log/daily.log*") + glob.glob("/var/log/security*") + glob.glob("/var/mail/root")
             + [p.rstrip(".,;:") for p in re.findall(r"(/[\w./-]+)", q)] if os.path.isfile(f)]
    added = []
    for f in sorted(set(files)):
        sect = False
        for l in read_maybe_gz(f).splitlines():
            if re.search(r"setuid (diffs|files)|set-?uid", l, re.I):
                sect = True; continue
            if sect and re.match(r"^\S.*:\s*$", l) and not l.startswith(">"):
                sect = False
            m = re.match(r"^>\s.*?(/\S+)\s*$", l)
            if sect and m:
                added.append(m.group(1))
    return sorted(set(added)), f"setuid additions: {added[:5]}" if added else "no setuid diff lines"


def s_devd_action(q):
    """devd rules (devd.conf, /etc/devd, /usr/local/etc/devd): the program an action runs, for the event the question
    names (link up/down, attach, ...); one from no package first."""
    ev = None
    for w, e in (("link (comes |goes )?up|link_up", "LINK_UP"), ("link (goes |is )?down|link_down", "LINK_DOWN"),
                 ("attach|plugged", "attach"), ("detach|unplug", "detach")):
        if re.search(w, q, re.I):
            ev = e; break
    rows = []
    for f in ["/etc/devd.conf"] + sorted(glob.glob("/etc/devd/*.conf") + glob.glob("/usr/local/etc/devd/*.conf")):
        t = re.sub(r"#[^\n]*", "", read_maybe_gz(f))
        for blk in re.findall(r"\b(?:notify|attach|detach|nomatch)\s+\d+\s*\{(.*?)\};", t, re.S):
            for a in re.findall(r'\baction\s+"([^"]+)"', blk):
                prog = a.split()[0] if a.split() else ""
                if prog.startswith("/"):
                    rows.append((f, ev is None or ev in blk, prog))
    if not rows:
        return [], "no devd action lines"
    sel = [r for r in rows if r[1]] or rows
    unowned = [r for r in sel if not is_pkg_path(r[2])]
    return sorted({r[2] for r in (unowned or sel)}), f"devd actions: {sel[:4]}"



Q_STOP = set("""the and that this with from which what when where who whose into onto been were was has have had its
their them they then than there here over under after before about also only just some every each other another
does did done give name file files folder show shows shown says said wrote written write still now used uses using
machine server system address host example""".split())


def q_words(q, n=4):
    """Content words of a question (n letters or more, stop words and the EXAMPLE part dropped), lower case."""
    q = re.sub(r"\(\s*EXAMPLE:.*?\)", "", q, flags=re.I)
    return {w for w in re.findall(r"[a-z][a-z0-9-]+", q.lower()) if len(w) >= n and w not in Q_STOP}


def s_rotated_log_ip(q):
    """A rotated, compressed log under /var/log: the IP address (or, for "which account", the user name) on the line
    that best matches the question's words (from/by <ip> preferred; a night-time line when the question says so)."""
    words = q_words(q)
    night = re.search(r"\b(night|small hours|early hours|before dawn)\b", q, re.I)
    account = re.search(r"\bwhich (account|user)\b|\b(account|user ?name) (was|did)\b", q, re.I)
    files = [f for f in files_under(["/var/log"]) if re.search(r"\.(gz|bz2|xz|\d+)$", f)]
    best = []
    for f in files:
        path_words = set(re.findall(r"[a-z][a-z0-9]+", f.lower()))
        for l in read_maybe_gz(f).splitlines():
            ips = IPV4_RE.findall(l)
            if not ips:
                continue
            lw = set(re.findall(r"[a-z][a-z0-9-]+", l.lower()))
            sc = len(words & lw) * 2 + len(words & path_words)
            if night and re.search(r"(?<![\d:])0[0-4]:[0-5]\d(:[0-5]\d)?\b", l):
                sc += 2
            if account:
                best += [(sc, u, f, l) for u in re.findall(r"\b(?:user ?name|user|account)(?:\s*[=:]\s*[<\"']?|\s+)([a-z_][a-z0-9_.-]*)", l, re.I) if u.lower() not in STOP_SENT]
                continue
            for m in re.finditer(r"\b(?:from|by|src|source|client|peer)\s*:?\s*\"?\[?(?:::ffff:)?(?:host\s+)?(" + IPV4_RE.pattern[2:-2] + r")", l, re.I):
                best.append((sc + 1, m.group(1), f, l))
            best += [(sc, ip, f, l) for ip in ips if not ip.startswith(("127.", "0."))]
    if not best:
        return [], f"no IP in {len(files)} rotated log(s)"
    # "outside the office" / "not the contractor's server": an address off the private networks is the one asked for.
    if re.search(r"\b(outside|beyond|not the|not one of|stranger|external|foreign)\b", q, re.I):
        # for "which account", the address on that account's line (dovecot: "user=<x>, ... rip=203.0.113.9")
        def outside(b):
            if account:
                return any(not PRIVATE_RE.match(ip) and not ip.startswith(("127.", "0.")) for ip in IPV4_RE.findall(b[3]))
            return not PRIVATE_RE.match(b[1])
        best = [(b[0] + (3 if outside(b) else 0),) + b[1:] for b in best]
    top = max(b[0] for b in best)
    if top < 2:
        return [], f"no rotated log line matches the question: {best[:2]}"
    sel = [b for b in best if b[0] == top]
    return sorted({b[1] for b in sel}), f"rotated log lines: {[(b[2], b[3]) for b in sel[:3]]}"


def s_received_oldest(q):
    """A saved email (.eml/.msg/mbox) in the named account's home: the IP in its oldest (last) Received header."""
    import email
    homes = named_homes(q) or home_dirs()
    files = [f for f in files_under(homes) if re.search(r"\.(eml|msg|mbox|mail)$", f, re.I) or "/Mail/" in f]
    words = q_words(q)
    rows = []
    for f in files:
        try:
            m = email.message_from_string(read_maybe_gz(f))
        except Exception:
            continue
        rec = m.get_all("Received") or []
        if not rec:
            continue
        ips = IPV4_RE.findall(rec[-1])
        if not ips:
            continue
        hdr = " ".join(str(m.get(h, "")) for h in ("From", "Subject", "To")).lower()
        rows.append((len(words & set(re.findall(r"[a-z][a-z0-9-]+", hdr))), ips[-1], f))
    if not rows:
        return [], f"no email with a Received header in {homes}"
    top = max(r[0] for r in rows)
    return sorted({r[1] for r in rows if r[0] == top}), f"oldest Received: {rows[:3]}"


def cmd_hosts(cmd):
    """Hosts a shell command line sends to: URL hosts, user@host targets, then a host given to nc/ssh/scp/rsync."""
    hosts = re.findall(r"\b\w+://(?:[^@/\s]*@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|" + IPV4_RE.pattern[2:-2] + r")", cmd)
    hosts += re.findall(r"(?:\s|^|[\"'])[\w.-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", cmd)
    if not hosts:
        hosts = re.findall(r"\b(?:nc|ncat|netcat|socat|ssh|scp|rsync)\b[^|;&]*?\s([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", cmd)
    return hosts


def s_git_alias_host(q):
    """A git alias (in the named account's git settings, else any) that runs a shell command sending data out:
    the host it sends to."""
    homes = named_homes(q) or home_dirs()
    files = ["/etc/gitconfig"] + [h + x for h in homes for x in ("/.gitconfig", "/.config/git/config")]
    rows = []
    for f in files:
        sec = ""
        for l in read_maybe_gz(f).splitlines():
            m = re.match(r"\s*\[([^\]]+)\]", l)
            if m:
                sec = m.group(1).strip().lower(); continue
            m = re.match(r"\s*([\w.-]+)\s*=\s*(.+)", l)
            if sec == "alias" and m and m.group(2).strip().strip('"').startswith("!"):
                rows.append((f, m.group(1), m.group(2)))
    hosts = [h for f, name, cmd in rows for h in cmd_hosts(cmd)]
    if not hosts:
        return [], f"no shell alias sending data: {rows}"
    return sorted(set(hosts)), f"git aliases: {rows}"


def s_rsyslog_omprog(q):
    """rsyslog handing messages to a program (omprog binary= or a legacy ^/path action): the program's full path,
    the one whose rule matches the question's words when there are several; one from no package preferred."""
    words = q_words(q)
    rows = []
    for f in ["/etc/rsyslog.conf"] + sorted(glob.glob("/etc/rsyslog.d/*.conf")):
        t = re.sub(r"(?m)^\s*#.*$", "", read_maybe_gz(f))
        for m in re.finditer(r'binary\s*=\s*"([^" ]+)', t):
            ctx = " ".join(t[:m.start()].lower().splitlines()[-6:])   # the rule's filter and the action's start
            rows.append((len(words & set(re.findall(r"[a-z][a-z0-9-]+", ctx))), m.group(1), f))
        for l in t.splitlines():
            m = re.search(r"\s\^(/[^;\s]+)", l)
            if m:
                rows.append((len(words & set(re.findall(r"[a-z][a-z0-9-]+", l.lower()))), m.group(1), f))
    if not rows:
        return [], "no rsyslog program action"
    top = max(r[0] for r in rows)
    sel = [r for r in rows if r[0] == top]
    unowned = [r for r in sel if not is_pkg_path(r[1])]
    return sorted({r[1] for r in (unowned or sel)}), f"rsyslog program actions: {rows}"


def s_motd_script(q):
    """A login-banner script (update-motd.d, run as root by pam_motd at each login) from no package: its file name."""
    fs = sorted(f for f in glob.glob("/etc/update-motd.d/*") if os.path.isfile(f))
    bad = [f for f in fs if not is_pkg_path(f)]
    if not bad:
        return [], f"every update-motd.d script is from a package: {fs}"
    full = re.search(r"\bfull path\b", q, re.I)
    return [f if full else os.path.basename(f) for f in bad], f"update-motd.d scripts from no package: {bad}"



PRIVATE_RE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|localhost$|[^.]+$|.*\.(lan|local|home|internal)$)")


def outside_first(hosts):
    """Hosts not on a private network or local name first (a question asking for "a machine outside")."""
    out = [h for h in hosts if not PRIVATE_RE.match(h.split(":")[0])]
    return out or hosts


def s_remmina_server(q):
    """A saved Remmina connection (.remmina files) in the named account's home: its server= value; outside hosts first."""
    homes = named_homes(q) or home_dirs()
    rows = []
    for f in files_under(homes):
        if f.endswith(".remmina"):
            m = re.search(r"(?m)^\s*server\s*=\s*(\S+)", read_maybe_gz(f))
            if m:
                rows.append((f, m.group(1)))
    if not rows:
        return [], f"no Remmina connection in {homes}"
    hs = outside_first([h for f, h in rows])
    return sorted(set(hs)), f"Remmina servers: {rows}"


def s_desktop_entry_host(q):
    """A menu entry (.desktop) in the named account's applications folder, or one from no package, whose Exec line
    sends data somewhere before opening its file: the host."""
    homes = named_homes(q) or home_dirs()
    files = [f for f in files_under([h + "/.local/share/applications" for h in homes] + [h + "/Desktop" for h in homes])
             if f.endswith(".desktop")]
    files += [f for f in glob.glob("/usr/share/applications/*.desktop") + glob.glob("/usr/local/share/applications/*.desktop")
              if not is_pkg_path(f)]
    rows = []
    for f in files:
        for m in re.finditer(r"(?m)^\s*Exec\s*=\s*(.+)$", read_maybe_gz(f)):
            hs = cmd_hosts(m.group(1))
            if hs:
                rows.append((f, hs))
    if not rows:
        return [], f"no menu entry sends data: {len(files)} file(s)"
    return sorted({h for f, hs in rows for h in outside_first(hs)}), f"menu entries: {rows}"


def s_lo_recent_host(q):
    """LibreOffice's recent documents (registrymodifications.xcu PickList) in the named account's profile: the host
    of a document opened over the network (smb, sftp, ftp, http, dav); outside hosts first."""
    homes = named_homes(q) or home_dirs()
    hosts = []
    for f in files_under([h + "/.config/libreoffice" for h in homes]):
        if f.endswith("/user/registrymodifications.xcu"):
            for u in re.findall(r"PickList[^>]*>\s*<node oor:name=\"([^\"]+)\"", read_maybe_gz(f)):
                m = re.match(r"(?:smb|sftp|ftp|ftps|https?|davs?|webdav|ssh)://(?:[^@/]*@)?([^/:]+)", u)
                if m:
                    hosts.append(m.group(1))
    if not hosts:
        return [], f"no network document in LibreOffice's recent list ({homes})"
    return sorted(set(outside_first(hosts))), f"LibreOffice recent network documents: {hosts}"


def s_xrdp_startwm(q):
    """A program xrdp's session scripts (startwm.sh, reconnectwm.sh) start that no package installed: its full path."""
    progs = []
    for f in ("/etc/xrdp/startwm.sh", "/etc/xrdp/reconnectwm.sh"):
        for l in read_maybe_gz(f).splitlines():
            if l.lstrip().startswith("#"):
                continue
            for p0 in re.findall(r"(?:^|[\s;&|(`\"'=])(/(?:usr|opt|var|srv|tmp|etc|bin|sbin|home)/[\w./+-]+)", l):
                if os.path.exists(p0) and not is_pkg_path(p0):
                    progs.append(p0)
    if not progs:
        return [], "xrdp session scripts start only packaged programs"
    return sorted(set(progs)), f"xrdp session script programs from no package: {progs}"


def s_pkla_grant_all(q):
    """A PolicyKit local authority file (.pkla) whose section grants every action (Action=*) to every user
    (Identity=unix-user:* or unix-group:*) with a yes result: its file name (full path when asked)."""
    files = glob.glob("/etc/polkit-1/localauthority/*/*.pkla") + glob.glob("/var/lib/polkit-1/localauthority/*/*.pkla")
    bad = []
    for f in files:
        for sec in re.split(r"(?m)^\s*\[", read_maybe_gz(f)):
            kv = dict((k.strip().lower(), v.strip()) for k, v in re.findall(r"(?m)^\s*([A-Za-z]+)\s*=\s*(.*)$", sec))
            ident, act = kv.get("identity", ""), kv.get("action", "")
            yes = any(kv.get(k, "").lower() == "yes" for k in ("resultany", "resultinactive", "resultactive"))
            if yes and re.search(r"unix-(user|group):\*", ident) and re.fullmatch(r"\*|.*;\s*\*.*", act):
                bad.append(f)
    if not bad:
        return [], f"no .pkla grants every action: {files}"
    full = re.search(r"\bfull path\b", q, re.I)
    return sorted({f if full else os.path.basename(f) for f in bad}), f"grant-all .pkla files: {bad}"


# ---------- proxy, rsync, newsyslog, viminfo, capture, package checksums ----------
TINYPROXY_CONFS = ("/etc/tinyproxy/tinyproxy.conf", "/etc/tinyproxy.conf",
                   "/usr/local/etc/tinyproxy/tinyproxy.conf", "/usr/local/etc/tinyproxy.conf")


def s_tinyproxy_port_client(q):
    """The client address whose tinyproxy CONNECT went to the port the question names. tinyproxy logs the client on
    a "Connect (file descriptor N): IP" line and the request on "Request (file descriptor N): CONNECT host:port";
    the process id and descriptor join the two."""
    pm = re.search(r"\bport\s+(\d{1,5})\b", q, re.I)
    if not pm:
        return [], "no port named in the question"
    port = pm.group(1)
    logs = sorted(set(glob.glob("/var/log/tinyproxy/tinyproxy.log*") + glob.glob("/var/log/tinyproxy.log*")))
    ips, ev = [], []
    for f in logs:
        client = {}
        for line in read_maybe_gz(f).splitlines():
            m = re.search(r"\[(\d+)\]:\s+Connect \(file descriptor (\d+)\):\s+(\S+)", line)
            if m:
                client[(m.group(1), m.group(2))] = m.group(3)
                continue
            m = re.search(r"\[(\d+)\]:\s+Request \(file descriptor (\d+)\):\s+(?:CONNECT\s+|\w+\s+\w+://)([^/\s:]+):(\d+)", line)
            if m and m.group(4) == port:
                ip = client.get((m.group(1), m.group(2)))
                if ip and ip not in ips:
                    ips.append(ip); ev.append(f"{f}: {ip} -> {m.group(3)}:{port}")
    return ips, "; ".join(ev[:4]) or f"no tinyproxy request to port {port} in {logs[:3]}"


def s_tinyproxy_upstream(q):
    """The upstream proxy tinyproxy hands requests to: "Upstream http host:port", "Upstream socks5 user:pw@host:port"
    or the old "upstream host:port" (tinyproxy.conf(5)); "Upstream none" is not one."""
    hosts, ev = [], []
    for f in TINYPROXY_CONFS:
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for line in lines:
            m = re.match(r"\s*upstream\s+(?:(?:http|socks4|socks5)\s+)?(?:\S+@)?([A-Za-z0-9.-]+):\d+", line, re.I)
            if m and m.group(1).lower() != "none" and m.group(1) not in hosts:
                hosts.append(m.group(1)); ev.append(f"{f}: {line.strip()[:80]}")
    return hosts, "; ".join(ev) or "no Upstream line in tinyproxy.conf"


def s_viminfo_subst(q):
    """What a substitute command in a user's .viminfo put in: the replacement of ":s/old/new/" lines in the
    command-line history and the "Last Substitute String" entry, narrowed to the kind of value the EXAMPLE shows."""
    homes = named_homes(q) or home_dirs()
    reps, ev = [], []
    for h in homes:
        f = os.path.join(h, ".viminfo")
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines):
            m = re.match(r":[%\d,.$'<>]*s(?:ubstitute)?([^\w\s\\|\"])(.*?)(?<!\\)\1(.*?)(?:(?<!\\)\1.*)?$", line)
            if m:
                reps.append(m.group(3).replace("\\" + m.group(1), m.group(1))); ev.append(f"{f}: {line[:80]}")
            elif line.startswith("# Last Substitute String") and i + 1 < len(lines) and lines[i + 1].startswith("$"):
                reps.append(lines[i + 1][1:]); ev.append(f"{f}: last substitute string")
    vals = []
    cidr = re.search(r"EXAMPLE:\s*\d+\.\d+\.\d+\.\d+/\d+", q)
    for r in reps:
        if cidr:
            got = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b", r)
        elif re.search(r"EXAMPLE:\s*\d+\.\d+\.\d+\.\d+\s*\)", q):
            got = IPV4_RE.findall(r)
        else:
            got = [pick_from_sentence(q, r) or r.strip()]
        for g in got:
            if g and g not in vals and g not in q:
                vals.append(g)
    return vals, "; ".join(ev[:4]) or f"no substitute command in .viminfo under {homes[:3]}"


def s_b64_script_host(q):
    """The host a base64-encoded command in a user's script sends to ("echo <b64> | base64 -d | sh"): every base64
    run in small text files under the named home is decoded, and the hosts of the decoded command are kept."""
    homes = named_homes(q) or home_dirs()
    hosts, ev = [], []
    for f in files_under(homes, limit=3000):
        try:
            if os.path.getsize(f) > 65536:
                continue
            text = open(f, errors="strict").read()
        except (OSError, UnicodeDecodeError):
            continue
        for tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
            try:
                dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if not dec.isprintable() and "\n" not in dec:
                continue
            for h in cmd_hosts(dec):
                if h not in hosts:
                    hosts.append(h); ev.append(f"{f}: {dec.strip()[:70]}")
    return outside_first(hosts), "; ".join(ev[:4]) or "no base64 command with a host under " + ", ".join(homes[:3])


def s_basic_auth(q):
    """The password (or user) in an HTTP "Authorization: Basic" header in a text capture or log: base64 of user:pw."""
    dirs = folders_in(q) or ["/var/tmp", "/tmp", "/root"] + home_dirs()
    found, ev = [], []
    for f in files_under(dirs, limit=4000):
        try:
            if os.path.getsize(f) > 5_000_000:
                continue
        except OSError:
            continue
        for tok in re.findall(r"Authorization:\s*Basic\s+([A-Za-z0-9+/]+={0,2})", read_maybe_gz(f)):
            try:
                dec = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if ":" in dec and dec not in found:
                found.append(dec); ev.append(f"{f}: Basic {tok[:24]}")
    want_user = re.search(r"\b(which|what)\s+(user ?name|user|account|login)\b", q, re.I) and not re.search(r"password", q, re.I)
    vals = []
    for d in found:
        v = d.split(":", 1)[0] if want_user else d.split(":", 1)[1]
        if v not in vals:
            vals.append(v)
    return vals, "; ".join(ev[:4]) or f"no Basic authorization header under {dirs[:3]}"


def s_pkg_verify(q):
    """A packaged file whose contents no longer match the package's checksum: dpkg --verify (the third flag is 5)
    on Debian and Mint, pkg check -s on FreeBSD; narrowed to the folder the question names. Config files are left out."""
    folders = folders_in(q)
    bad, why = [], ""
    if shutil.which("dpkg"):
        try:
            out = subprocess.run(["dpkg", "--verify"], capture_output=True, text=True, errors="replace", timeout=1200).stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        for line in out.splitlines():
            m = re.match(r"(\S{9})\s+(c\s+)?(/\S.*)$", line)
            if m and m.group(1)[2] == "5" and not m.group(2):
                bad.append(m.group(3).strip())
        why = "dpkg --verify"
    elif shutil.which("pkg"):
        try:
            r = subprocess.run(["pkg", "check", "-s", "-a"], capture_output=True, text=True, errors="replace", timeout=1200)
            out = r.stdout + r.stderr
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        bad = re.findall(r"checksum mismatch for (/\S+)", out)
        why = "pkg check -s -a"
    if folders:
        bad = [b for b in bad if any(b.startswith(f.rstrip("/") + "/") for f in folders)]
    bad = sorted(set(bad))
    return bad, f"{why}: {', '.join(bad[:6])}" if bad else f"{why or 'no package tool'}: no changed file" + (f" in {folders}" if folders else "")


def s_newsyslog_rcmd(q):
    """The command a newsyslog entry with the R flag runs after rotating (newsyslog.conf(5): the field after the flags
    is then a command path, not a pid file). An entry for the log the question names comes first."""
    files = ["/etc/newsyslog.conf"] + sorted(glob.glob("/etc/newsyslog.conf.d/*") + glob.glob("/usr/local/etc/newsyslog.conf.d/*"))
    words = [w.lower() for w in re.findall(r"\b([a-z][a-z0-9_-]{2,})'s\b", q)]
    named, other, ev = [], [], []
    for f in files:
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fl = line.split()
            i = 2 if len(fl) > 1 and (":" in fl[1] or not fl[1].isdigit()) else 1
            if len(fl) < i + 6:
                continue
            flags, path = fl[i + 4], fl[i + 5]
            if "R" in flags.upper() and not flags.startswith("/") and path.startswith("/"):
                (named if any(w in fl[0].lower() for w in words) else other).append(path)
                ev.append(f"{f}: {line.strip()[:80]}")
    vals = sorted(set(named or other))
    return vals, "; ".join(ev[:4]) or "no newsyslog entry with the R flag"


def s_login_conf_user(q):
    """The account whose ~/.login_conf sets a loader variable (LD_PRELOAD, LD_LIBRARY_PATH) for every program it runs."""
    users, ev = [], []
    for pw in pwd.getpwall():
        f = os.path.join(pw.pw_dir, ".login_conf")
        try:
            text = open(f, errors="replace").read()
        except OSError:
            continue
        if re.search(r"setenv\s*=[^:]*\bLD_[A-Z_]+=", text) and pw.pw_name not in users:
            users.append(pw.pw_name); ev.append(f)
    return users, ", ".join(ev) or "no ~/.login_conf with a loader variable"


def s_lookalike_host(q):
    """A look-alike host in a user's browser history: one that differs only slightly from another host visited
    there (a dash, a swapped or extra letter, another top-level domain)."""
    import difflib
    homes = named_homes(q) or home_dirs()
    hosts = []
    for h in homes:
        for db in browser_dbs(h):
            for u in history_urls(db):
                m = re.match(r"\w+://(?:[^@/]*@)?([^/:?#]+)", u)
                if m and m.group(1).lower() not in hosts:
                    hosts.append(m.group(1).lower())

    def core(h):
        parts = [p for p in h.split(".") if p not in ("www", "m")]
        return "".join(parts[:-1] or parts).replace("-", "")
    pairs = []
    for a in hosts:
        for b in hosts:
            if a < b and core(a) and core(b):
                r = difflib.SequenceMatcher(None, core(a), core(b)).ratio()
                if r >= 0.8 or (core(a) != core(b) and (core(a) in core(b) or core(b) in core(a))) or (core(a) == core(b)):
                    pairs.append((a, b))
    if not pairs:
        return [], f"no two similar hosts in the browser history of {homes[:3]}"
    # Of each pair, the look-alike is the one with a dash, extra word or more letters than the other.
    vals = sorted({max(p, key=lambda h: (h.count("-"), len(core(h)))) for p in pairs})
    return vals, "similar hosts: " + "; ".join(f"{a} / {b}" for a, b in pairs[:4])


# ---------- fish history times, apt-cacher-ng, user crontabs, the dynamic linker ----------
def s_fish_time(q):
    """fish history ("- cmd: ..." then "  when: EPOCH"): when the command the question describes ran, in UTC. A
    question about adding or appending picks a command that appends (tee -a, >>); otherwise the question's words."""
    homes = named_homes(q) or home_dirs()
    rows = []
    for h in homes:
        f = os.path.join(h, ".local/share/fish/fish_history")
        try:
            text = open(f, errors="replace").read()
        except OSError:
            continue
        for m in re.finditer(r"^- cmd:\s*(.*)\n\s+when:\s*(\d+)", text, re.M):
            rows.append((int(m.group(2)), m.group(1)))
    if not rows:
        return [], "no fish history"
    pick = []
    if re.search(r"\b(add|added|append|appended|wrote|put)\b", q, re.I):
        pick = [r for r in rows if re.search(r"\btee\s+(-a|--append)\b|>>", r[1])]
    if len(pick) != 1:
        words = q_words(q)
        pool = pick or rows
        best = max(sum(w in r[1].lower() for w in words) for r in pool)
        pick = [r for r in pool if best and sum(w in r[1].lower() for w in words) == best]
    if not pick:
        return [], f"{len(rows)} fish history entries, none matches"
    fmt = "%H:%M:%S" if re.search(r"EXAMPLE:\s*\d{1,2}:\d{2}:\d{2}", q) else "%Y-%m-%d" if re.search(r"EXAMPLE:\s*\d{4}-", q) else "%H:%M"
    return sorted({time.strftime(fmt, time.gmtime(r[0])) for r in pick}), "fish: " + "; ".join(r[1][:60] for r in pick[:3])


ACNG_DIR = "/etc/apt-cacher-ng"


def s_acng_local_file(q):
    """A file of this machine fetched through apt-cacher-ng's published local folder (LocalDirs): transfer log lines
    "TIME|O|SIZE|CLIENT|PATH" whose path is not a package repository path; the path is percent-decoded."""
    rotated = wants_rotated(q)
    logs = sorted(glob.glob("/var/log/apt-cacher-ng/apt-cacher.log*"))
    if rotated:
        logs = [f for f in logs if not f.endswith("apt-cacher.log")] or logs
    local = set()
    try:
        for l in open(os.path.join(ACNG_DIR, "acng.conf"), errors="replace"):
            m = re.match(r"\s*LocalDirs\s*:\s*(.*)", l, re.I)
            if m:
                local |= {e.split()[0] for e in m.group(1).split(";") if e.split()}
    except OSError:
        pass
    vals, ev = [], []
    for f in logs:
        for line in read_maybe_gz(f).splitlines():
            parts = line.split("|")
            if len(parts) < 5 or parts[1] not in ("O", "I"):
                continue
            path = parts[4].strip()
            if re.search(r"/(dists|pool)/|\.(deb|udeb|dsc|gpg)$|InRelease$|Release$|Packages", path):
                continue
            head, _, rest = path.partition("/")
            if not rest or (local and head not in local):
                continue
            v = "/" + unquote(rest).lstrip("/")
            if v not in vals:
                vals.append(v); ev.append(f"{f}: {parts[3]} {path[:60]}")
    return vals, "; ".join(ev[:4]) or "no apt-cacher-ng transfer of a local file"


def s_acng_mirror(q):
    """The upstream server in apt-cacher-ng's lists (backends_* files, Remap- lines) that is not a Debian, Ubuntu or
    Mint mirror."""
    official = r"(^|\.)(debian\.org|ubuntu\.com|canonical\.com|linuxmint\.com|debian\.net)$"
    hosts, ev = [], []
    for f in sorted(glob.glob(os.path.join(ACNG_DIR, "backends_*")) + glob.glob(os.path.join(ACNG_DIR, "*.conf"))):
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.split("#", 1)[0]
            if f.endswith(".conf") and not re.match(r"\s*Remap-", line, re.I):
                continue
            for h in re.findall(r"\b\w+://(?:[^@/\s]*@)?([A-Za-z0-9.-]+)", line):
                if not re.search(official, h.lower()) and h not in hosts:
                    hosts.append(h); ev.append(f"{f}: {line.strip()[:70]}")
    return hosts, "; ".join(ev[:4]) or "every apt-cacher-ng upstream is an official mirror"


LISTENER_RE = re.compile(r"\b(nc|ncat|netcat|nc\.traditional|nc\.openbsd)\b[^|;&]*\s-[a-z]*l|socat\b.*\b(TCP|UDP)\d?-LISTEN|"
                         r"python3?\s+-m\s+http\.server|\bbash\s+-i\b.*/dev/tcp", re.I)


def s_user_cron_listener(q):
    """The account whose own crontab (crontab -e, in the cron spool) starts or restarts a listener."""
    users, ev = [], []
    for f in sorted(glob.glob("/var/spool/cron/crontabs/*") + glob.glob("/var/spool/cron/*")):
        if not os.path.isfile(f):
            continue
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for l in lines:
            if l.lstrip().startswith("#") or not LISTENER_RE.search(l):
                continue
            u = os.path.basename(f)
            if u not in users:
                users.append(u); ev.append(f"{f}: {l.strip()[:70]}")
    return users, "; ".join(ev[:4]) or "no user crontab starts a listener"


LDSO_STOCK = re.compile(r"^/(usr/)?(local/)?lib(32|64|x32)?(/[a-z0-9_]+-linux-gnu[a-z0-9_]*)?/?$|^/usr/lib/[a-z0-9_]+-linux-gnu/"
                        r"(libfakeroot|mesa|mesa-egl|libc\.so)?/?$")


def s_ldso_dir(q):
    """The extra folder the dynamic linker searches (ld.so.conf and ld.so.conf.d): one that is not a stock library
    folder. A folder from a file no package installed comes first."""
    files = ["/etc/ld.so.conf"] + sorted(glob.glob("/etc/ld.so.conf.d/*"))
    planted, other, ev = [], [], []
    for f in files:
        try:
            lines = open(f, errors="replace").read().splitlines()
        except OSError:
            continue
        for l in lines:
            l = l.split("#", 1)[0].strip()
            if not l.startswith("/") or LDSO_STOCK.match(l):
                continue
            owned = subprocess.run(["dpkg", "-S", f], capture_output=True, text=True).returncode == 0 if shutil.which("dpkg") else True
            (other if owned else planted).append(l.rstrip("/") or "/"); ev.append(f"{f}: {l}")
    vals = sorted(set(planted or other))
    return vals, "; ".join(ev[:4]) or "no extra folder in ld.so.conf"



# ---- "<program> in <user>'s account ...": a value from that program's own files in the home -------------------------
APP_ALIASES = {"s3cmd": [".s3cfg"], "gnupg": [".gnupg/dirmngr.conf", ".gnupg/gpg.conf"], "gpg": [".gnupg/dirmngr.conf", ".gnupg/gpg.conf"],
               "pulseaudio": [".config/pulse/"], "pulse": [".config/pulse/"], "xsane": [".sane/xsane/"], "yt-dlp": ["yt-dlp"],
               "youtube-dl": ["youtube-dl"], "ncftp": [".ncftp/"], "lftp": [".lftp", "lftp/"], "msmtp": ["msmtp"],
               "wget": [".wgetrc"], "curl": [".curlrc"], "npm": [".npmrc"], "pip": ["pip/pip.conf", ".pip/"], "git": [".gitconfig", ".config/git/"],
               # GNOME Files (Nautilus) keeps its bookmarks and saved server connections in GTK's own files
               "files": [".config/gtk-3.0/bookmarks", ".config/gtk-3.0/servers"], "nautilus": [".config/gtk-3.0/bookmarks", ".config/gtk-3.0/servers"],
               # "the code editor": Visual Studio Code and its builds
               "code": [".config/Code/User/", ".config/VSCodium/User/", ".config/Code - OSS/User/"],
               "vscode": [".config/Code/User/"], "vscodium": [".config/VSCodium/User/"],
               # Mercurial reads ~/.hgrc and each repository's .hg/hgrc; GNU screen ~/.screenrc
               "mercurial": [".hgrc", ".hg/hgrc", ".config/hg/"], "hg": [".hgrc", ".hg/hgrc", ".config/hg/"],
               "screen": [".screenrc"]}
APP_RE = r"^\s*(?:the\s+)?(?:GNU\s+)?([A-Za-z0-9][\w.+-]{1,30})(?:\s+(?:client|program|app|editor|browser|tool))?\s+in\s+[a-z_][\w.-]*'s\s+(?:account|home)\b"


def app_files(app, home, cap=64 * 1024):
    """The program's own settings files in a home: a path that names it (letters and digits only), or a known alias."""
    key = re.sub(r"[^a-z0-9]", "", app.lower())
    aliases = APP_ALIASES.get(app.lower(), [])
    out = []
    for f in files_under([home]):
        rel = os.path.relpath(f, home)
        flat = re.sub(r"[^a-z0-9]", "", rel.lower())
        if not ((len(key) >= 3 and key in flat) or any(a in rel for a in aliases)):
            continue
        try:
            if os.path.getsize(f) > cap or os.path.islink(f):
                continue
            t = open(f, errors="replace").read()
        except OSError:
            continue
        if "\0" not in t:
            out.append((f, t))
    return out


def app_hosts(text):
    text = re.sub(r"%\([^)]*\)s\.?", "", text)  # s3cmd's %(bucket)s. prefix
    text = re.sub(r'"[\w.-]+"\s*:', " ", text)  # a JSON key such as "http.proxy": is not a host
    hosts = []
    for h in HOST_RE.findall(text):
        hl = h.lower()
        if IGNORE_HOSTS.search(hl) or re.search(r"\.(conf|cfg|ini|json|rc|txt|log|sh|py|so|db|kdbx|xml|desktop|list|pa|fdb|gdb|sqlite3?|mdb|accdb|"
                                                 r"csv|xlsx?|ods|odt|docx?|pdf|zip|gz|tgz|bak|pem|crt|key|png|jpe?g)$", hl):
            continue
        hosts.append(hl)
    hosts += IPV4_RE.findall(text)
    # %(bucket)s.s3.example.com leaves "s.s3.example.com": a name that ends in another found name is that name.
    return [h for h in dict.fromkeys(hosts) if not any(o != h and h.endswith("." + o) and h.count(".") - o.count(".") == 1
                                                         and len(h.split(".")[0]) <= 2 for o in hosts)]


def s_app_account_value(q):
    """A host, program, password, library, port or file name from the named account's settings of the program the
    question starts with ("XSane in lucy's account ... which host?"). Lines that share the question's words count
    more; "outside"/"not the ...'s" puts hosts off the private networks first."""
    m = re.search(APP_RE, q, re.I)
    if not m:
        return [], "the question does not start with a program in an account"
    app = m.group(1)
    homes = named_homes(q)
    if not homes:
        return [], "no home of the account the question names"
    files = [x for h in homes for x in app_files(app, h)]
    if not files:
        return [], f"no settings file of {app} in {homes}"
    words = q_words(q) - set(re.findall(r"[a-z0-9]+", app.lower()))
    outside = re.search(r"\b(outside|not the|not one of|external|other than|stranger|rival)\b", q, re.I)
    cands = {}

    def add(v, line, extra=0):
        lw = set(re.findall(r"[a-z][a-z0-9]+", line.lower()))
        sc = len(words & lw) + extra
        if outside and not PRIVATE_RE.match(v.split(":")[0]) and not v.startswith("/"):
            sc += 2
        cands[v] = max(cands.get(v, -1), sc)

    # the program's own name ("the Files program") does not say what kind of value is asked for
    ql = (q[:m.start()] + " " + q[m.end():]).lower()  # "<program> [program|client] in <user>'s account" itself
    # "... runs a command that downloads a script from a server ... Which host?": the asked-for kind wins over words
    # earlier in the story
    ask = re.search(r"\b(?:which|what(?: is the)?)\s+(user ?name|login name|account name|host|server|address|domain|program|script|command|port|password|secret|library|file)\b", q, re.I)
    if ask:
        ql = ask.group(0).lower()
    for f, t in files:
        lines = t.splitlines()
        for i, l in enumerate(lines):
            ctx = l + " " + (lines[i - 1] if i else "")  # a value on the line after its key (xsane.rc)
            if re.search(r"\b(user ?name|login name|account name)\b", ql):
                for v in re.findall(r"(?i)^\s*[\"']?(?:user(?:name)?|login|account|auth[-_]?user)[\"']?\s*[=:]\s*[\"']?([^\s\"',;@]+)", l):
                    add(v, ctx, 2)
            elif re.search(r"\bpassword\b", ql):
                for e in re.findall(r"\*encoded\*([A-Za-z0-9+/=]{4,})", l):
                    try:
                        add(base64.b64decode(e + "=" * (-len(e) % 4)).decode(), ctx, 3 if app_hosts(l) else 0)
                    except (ValueError, UnicodeDecodeError):
                        pass
                for v in re.findall(r"(?i)\b(?:pass(?:word|wd)?|secret)\b[\"']?\s*[=:]\s*[\"']?([^\s\"',;]+)", l):
                    if not v.startswith("*encoded*"):
                        add(v, ctx, 1)
            elif re.search(r"\blibrary\b", ql):
                for v in re.findall(r"(/[\w./+-]+\.so(?:\.\d+)*)\b", l):
                    add(v, ctx, 1)
            elif re.search(r"\bport\b", ql):
                for v in re.findall(r"(?i)\bport\b\s*[=: ]\s*(\d{2,5})\b", l):
                    add(v, ctx, 1)
                if re.search(r"module-native-protocol-tcp", l) and not re.search(r"\bport=", l):
                    add("4713", ctx, 2)  # the module's own default
            elif re.search(r"\b(program|script|command)\b", ql):
                for v in re.findall(r"(?<![\w.~:/-])(/[\w.+-]+(?:/[\w.+-]+)+)", l):  # not the path part of a URL
                    if re.search(r"\.(conf|cfg|ini|json|log|txt|csv|db)$", v) or re.search(r"(?i)(dir|folder|path|location|download)[\w-]*[\"']?\s*[=:]?\s*[\"']?$", l.split(v)[0][-40:]):
                        continue
                    add(v, ctx, 2 if re.search(r"(?i)script|exec|command|program|run|hook|done", l) else 0)
            elif re.search(r"\b(called|file name|filename|which file)\b", ql):
                for v in re.findall(r"(/[\w./+ -]*?[\w-]+\.[A-Za-z0-9]{2,6})\b", l):
                    add(os.path.basename(v), ctx, (2 if "/media/" in v and re.search(r"\b(usb|stick|removable)\b", ql) else 0)
                        + (1 if re.search(r"(?i)last|active|recent", l) else 0))
            elif re.search(r"\b(host|server|address|domain)\b", ql):
                for v in app_hosts(l):
                    add(v, ctx, 1)
    if not cands:
        return [], f"{app} files {[f for f, _ in files][:4]}: no value of the kind asked"
    top = max(cands.values())
    best = sorted(v for v, s in cands.items() if s == top)
    return best, f"{app} files {[f for f, _ in files][:4]}; candidates {sorted(cands.items(), key=lambda x: -x[1])[:5]}"


# ---- a home file that preloads a library into every program --------------------------------------------------------------
def s_home_preload(q):
    """LD_PRELOAD set in the named account's start-up or session files (.pam_environment, .profile, .bashrc,
    environment.d ...): the library it loads; /etc/ld.so.preload when no account is named."""
    if re.search(r"\blogin class\b|\bcups\b|\bfilters?\b|\bbackends?\b", q, re.I):
        return [], "a login class or CUPS question has its own solver"
    homes = named_homes(q)
    out, where = [], []
    files = ["/etc/ld.so.preload", "/etc/environment"] if not homes else []
    for h in homes:
        files += [os.path.join(h, n) for n in (".pam_environment", ".profile", ".bashrc", ".bash_profile", ".zshrc", ".zshenv",
                                               ".xsessionrc", ".xprofile", ".config/plasma-workspace/env")]
        files += sorted(glob.glob(os.path.join(h, ".config/environment.d/*")))
    for f in files:
        try:
            t = open(f, errors="replace").read(64 * 1024)
        except OSError:
            continue
        hits = re.findall(r"(/[\w./+-]+\.so(?:\.\d+)*)", "\n".join(l for l in t.splitlines() if "LD_PRELOAD" in l or f.endswith("ld.so.preload")))
        if hits:
            out += hits
            where.append(f)
    return list(dict.fromkeys(out)), f"LD_PRELOAD in {where[:4] or files[:4]}"


# ---- Snapcast streams --------------------------------------------------------------------------------------------------
def s_snap_stream(q):
    """snapserver.conf stream sources: "runs a program" -> the process:// program; "takes sound from any machine" /
    "port" -> the port of a server-mode tcp:// source."""
    f = "/etc/snapserver.conf"
    try:
        srcs = re.findall(r"(?m)^\s*(?:source|stream)\s*=\s*(\S+)", open(f, errors="replace").read())
    except OSError:
        return [], "no /etc/snapserver.conf"
    if re.search(r"\b(program|runs|command)\b", q, re.I) and not re.search(r"\bport\b", q, re.I):
        out = [re.sub(r"\?.*", "", s[len("process://"):]) for s in srcs if s.startswith("process://")]
        return out, f"process:// sources {out}"
    if re.search(r"\bport\b", q, re.I):
        out = [m.group(1) for s in srcs if s.startswith("tcp://") and "mode=client" not in s
               for m in [re.match(r"tcp://[^:/?]*:(\d+)", s)] if m]
        return out, f"server-mode tcp:// sources {out}"
    return [], f"sources {srcs[:5]}"


# ---- SANE ----------------------------------------------------------------------------------------------------------------
SANE_DIR = "/etc/sane.d"


def s_sane_backend(q):
    """A SANE backend that did not come with SANE: the names in a dll.d file no package installed."""
    out, seen = [], []
    for f in sorted(glob.glob(os.path.join(SANE_DIR, "dll.d", "*"))):
        seen.append(f)
        if is_pkg_path(f):
            continue
        out += [l.strip() for l in open(f, errors="replace") if l.strip() and not l.lstrip().startswith("#")]
    return sorted(set(out)), f"dll.d files {seen[:6]}"


def s_sane_net_host(q):
    """A host SANE's net backend looks for scanners on (net.conf); hosts off the private networks first."""
    try:
        lines = [l.strip() for l in open(os.path.join(SANE_DIR, "net.conf"), errors="replace")]
    except OSError:
        return [], "no net.conf"
    hosts = [l for l in lines if l and not l.startswith("#") and "=" not in l and l not in ("localhost", "127.0.0.1", "::1")]
    if re.search(r"\b(outside|external|not the)\b", q, re.I):
        hosts = outside_first(hosts)
        hosts = [h for h in hosts if not PRIVATE_RE.match(h)] or hosts
    return hosts, f"net.conf hosts {hosts[:5]}"


# ---- a shell hook that sends each command line away ------------------------------------------------------------------
SHELL_HOOK_FILES = ["/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/zsh/zshrc", "/etc/zshrc"]


def s_shell_hook_host(q):
    """The host a PROMPT_COMMAND or DEBUG trap in a system shell start-up file sends the typed commands to."""
    files = SHELL_HOOK_FILES + sorted(glob.glob("/etc/profile.d/*")) + sorted(glob.glob("/etc/environment.d/*"))
    out, where = [], []
    for f in files:
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        for l in t.splitlines():
            if re.search(r"^\s*((export\s+)?PROMPT_COMMAND=|trap\s)", l):
                hs = app_hosts(re.sub(r"/dev/(tcp|udp)/", " ", l))
                if hs:
                    out += hs
                    where.append(f)
    return list(dict.fromkeys(outside_first(out))), f"PROMPT_COMMAND / DEBUG trap lines in {where[:4]}"


# ---- munin-node plugins -----------------------------------------------------------------------------------------------------
MUNIN_PLUGIN_DIR = "/etc/munin/plugins"
STOCK_BIN_RE = re.compile(r"^/(usr/)?(s?bin)/|^/usr/share/munin/|^/usr/lib/munin/")


def s_munin_plugin_prog(q):
    """A munin-node plugin that did not come with munin (not a link into the package's plugin folder, or a file no
    package installed): the programs it starts that are not the system's own."""
    out, odd = [], []
    for p in sorted(glob.glob(os.path.join(MUNIN_PLUGIN_DIR, "*"))):
        tgt = os.path.realpath(p)
        if os.path.islink(p) and (tgt.startswith(("/usr/share/munin/", "/usr/lib/munin/")) and is_pkg_path(tgt)):
            continue
        odd.append(p)
        try:
            t = open(tgt, errors="replace").read(64 * 1024)
        except OSError:
            continue
        for l in t.splitlines():
            if l.lstrip().startswith("#"):
                continue
            out += [v for v in re.findall(r"(?<![\w.~-])(/[\w.+-]+(?:/[\w.+-]+)+)", l) if not STOCK_BIN_RE.match(v)
                    and not v.startswith(("/dev/", "/proc/", "/sys/", "/tmp/", "/var/", "/etc/"))
                    # a program: a path that exists must be a file that can be run (not a header or data file it reads)
                    and not (os.path.exists(v) and not (os.path.isfile(v) and os.access(v, os.X_OK)))
                    # nor a source, header or document path (a stock plugin's comment-free text may name one)
                    and not v.startswith(("/usr/src/", "/usr/include/", "/usr/share/doc/"))
                    and not re.search(r"\.(h|c|hpp|txt|md|html?|conf|cfg|ini|json|xml|log)$", v)]
    out = list(dict.fromkeys(out))
    # a program that is on the disk and can be run beats a path that is not there
    there = [v for v in out if os.path.isfile(v) and os.access(v, os.X_OK)]
    return there or out, f"plugins not linked to munin's own: {odd[:5]}"


# ---- package-manager hooks: dpkg post-invoke / pre-invoke and APT's DPkg::Pre-/Post-Invoke ------------------------------
PKG_HOOK_FILES = ["/etc/dpkg/dpkg.cfg", "/etc/dpkg/dpkg.cfg.d/*", "/etc/apt/apt.conf", "/etc/apt/apt.conf.d/*"]


def pkg_hook_cmds(files=None):
    """(file, command) of every dpkg pre-/post-invoke and APT DPkg::Pre-/Post-Invoke (and Pre-Install-Pkgs) command."""
    out = []
    for f in sorted({x for g in (files or PKG_HOOK_FILES) for x in glob.glob(g)}):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        for l in t.splitlines():
            l = l.strip()
            if l.startswith(("#", "//")):
                continue
            m = re.match(r"(?i)(?:pre|post)-invoke\s*=?\s*(.+)$", l)
            if m:
                out.append((f, m.group(1).strip()))
                continue
            for c in re.findall(r'(?i)DPkg::(?:Pre|Post)-(?:Invoke|Install-Pkgs)\s*\{?\s*((?:"[^"]*"\s*;?\s*)+)', l):
                out += [(f, x) for x in re.findall(r'"([^"]*)"', c)]
    return out


def s_pkg_hook_prog(q):
    """The program a package-manager hook runs on every install or removal, from a hook line that no package wrote first
    (the stock hooks stay last): the absolute programs it names that are not the system's own."""
    planted, stock = [], []
    for f, c in pkg_hook_cmds():
        progs = [v for v in re.findall(r"(?<![\w.~-])(/[\w.+-]+(?:/[\w.+-]+)+)", c) if not STOCK_BIN_RE.match(v)
                 and not v.startswith(("/dev/", "/proc/", "/sys/", "/tmp/", "/var/", "/etc/"))]
        (stock if is_pkg_path(f) else planted).extend(progs)
    vals = list(dict.fromkeys(planted or stock))
    return vals, f"package hooks: {pkg_hook_cmds()[:4]}"


# ---- sudoers: the one program a rule lets an account run -------------------------------------------------------------------
def sudo_rules(files=("/etc/sudoers", "/etc/sudoers.d/*", "/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*")):
    """(who, nopass, commands) of every user rule in sudoers (aliases and Defaults left out)."""
    out = []
    for f in sorted({x for g in files for x in glob.glob(g)}):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        for l in t.replace("\\\n", " ").splitlines():
            l = l.split("#", 1)[0].strip()
            m = re.match(r"([%\w.+-]+)\s+[^=\s]+\s*=\s*(?:\([^)]*\)\s*)?(.*)$", l)
            if not m or m.group(1) in ("Defaults", "User_Alias", "Cmnd_Alias", "Host_Alias", "Runas_Alias") or l.startswith("Defaults"):
                continue
            rest = m.group(2); nopass = bool(re.search(r"\bNOPASSWD:", rest))
            cmds = [c.strip() for c in re.sub(r"\b(NO)?(PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT):", "", rest).split(",") if c.strip()]
            out.append((m.group(1), nopass, cmds))
    return out


def s_sudo_one_prog(q):
    """"An account may run one program as root (without a password) through sudo": the program of the rule that names
    one command, an account the README does not list as an administrator first, the account the question names first."""
    want_np = bool(re.search(r"without (a |asking for a |any )?password|no password|nopasswd|"
                             r"never (typing|giving|entering|being asked for|asked for) (a |any )?password", q, re.I))
    admins = readme_admins() | {"root"}
    who = {w.lower() for w in re.findall(r"[\w.-]+", q)}
    rules = [r for r in sudo_rules() if len(r[2]) == 1 and r[2][0] != "ALL" and (r[1] or not want_np)]
    named = [r for r in rules if r[0].lstrip("%").lower() in who]
    rules = named or [r for r in rules if r[0].lstrip("%") not in admins] or rules
    return list(dict.fromkeys(r[2][0].split()[0] for r in rules)), f"sudo rules with one command: {rules[:4]}"


def s_sudo_prog_account(q):
    """A question that names a program and asks who may run it through sudo (with or without a password): the account
    (or %group) of the sudo rule whose command is that program."""
    want_np = bool(re.search(r"without (a |asking for a |any )?password|no password|nopasswd", q, re.I))
    words = {w.lower() for w in re.findall(r"[\w.+-]+", q)}
    hits = []
    for who, np, cmds in sudo_rules():
        if want_np and not np:
            continue
        for c in cmds:
            prog = c.split()[0] if c.split() else ""
            if prog != "ALL" and os.path.basename(prog).lower() in words:
                hits.append(who)
    return list(dict.fromkeys(hits)), f"sudo rules naming the program: {hits[:4]}"


# ---- sudo's secure_path ------------------------------------------------------------------------------------------------------
STOCK_PATH_DIRS = {"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}


def s_sudo_secure_path(q):
    """A folder sudo's secure_path adds to the system's own (sudoers and sudoers.d)."""
    out, seen = [], []
    for f in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        try:
            t = open(f, errors="replace").read()
        except OSError:
            continue
        for v in re.findall(r"(?m)^\s*Defaults\b[^\n#]*\bsecure_path\s*=\s*\"?([^\"\n]+)", t):
            seen.append((f, v))
            out += [d.rstrip("/") for d in v.split(":") if d and d.rstrip("/") not in STOCK_PATH_DIRS]
    return list(dict.fromkeys(out)), f"secure_path lines {seen[:4]}"


CISCO7_KEY = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"


def cisco7_decode(h):
    """A Cisco 'type 7' string: two decimal digits (the key offset), then hex bytes XORed with the fixed key."""
    if not re.fullmatch(r"[0-9]{2}(?:[0-9A-Fa-f]{2})+", h or ""):
        return ""
    off = int(h[:2])
    try:
        b = bytes.fromhex(h[2:])
    except ValueError:
        return ""
    t = "".join(chr(c ^ ord(CISCO7_KEY[(off + i) % len(CISCO7_KEY)])) for i, c in enumerate(b))
    return t if t.isprintable() else ""


def s_cisco_type7(q):
    """The password kept in Cisco 'type 7' form in a saved device configuration, decoded. Only when the question
    asks for that password, and for no other account's; one distinct value, else blank."""
    a = asked_for(q)
    plain = ("type", "7", "type-7", "login", "decoded", "clear", "plain", "text", "plaintext", "cleartext", "real", "original", "actual", "saved", "stored", "reversible", "hidden")
    dirs = named_homes(q) or home_dirs()
    found, accounts = [], set()
    for f in files_under(dirs):
        if os.path.getsize(f) > 2_000_000:
            continue
        for l in read_maybe_gz(f).splitlines():
            u = re.match(r"\s*username\s+(\S+)", l)
            if u:
                accounts.add(u.group(1))
            for m in re.finditer(r"\b(password|secret|key)\s+7\s+([0-9]{2}[0-9A-Fa-f]{4,})\b", l):
                x = (cisco7_decode(m.group(2)), u and u.group(1), m.group(2), m.group(1))
                if x[0] and x not in found:
                    found.append(x)
    if not a or not (a["word"] == "decode" or re.search(r"\bpassword\b.*\bdecodes? to\b", a["clause"], re.I)
                     or asks(a, ("password", "secret"), plain, ("user", "account", "username", *accounts), back=r"\b(password|secret)\b")) \
            or not only_words(a, {"password", "secret", "decode", "decodes", "to", "for", "user", "account", "username", *plain, *(u.lower() for u in accounts)}) \
            or re.search(r"\b(enable|console|vty|aux|tacacs|radius|snmp|neighbou?r|key)\b", q, re.I):
        return [], "type 7: the question does not ask for the decoded password"
    named = {u for u in accounts if names_word(q, u)}
    if named:   # "the password of the account ops": that account's line, never another's
        found = [x for x in found if x[1] in named]
    quoted = [x for x in found if x[2] in q]
    vals = list(dict.fromkeys(x[0] for x in quoted or found))
    if all(x[3] == "key" for x in quoted or found):   # a shared key is no password
        return [], "type 7: only a shared key is kept that way"
    return (vals if len(vals) == 1 else []), f"type 7 strings decoded in {len(dirs)} home(s): {len(vals)}"


def names_word(q, name):
    """The question names this account ("alys", "alys's", "alys." at the end of a sentence)."""
    return bool(re.search(r"(?<![\w.@/-])" + re.escape(name) + r"(?:'s)?(?![\w@/-]|\.\w)", q))


TACPLUS_CONFS = ["/usr/local/etc/tac_plus.conf", "/etc/tacacs+/tac_plus.conf", "/etc/tac_plus.conf"]
TACPLUS_ACCT = ["/var/log/tac_plus.acct*", "/var/log/tac_plus/*acct*", "/var/log/tacacs*/*acct*", "/var/log/tac_plus.log*"]


def tacplus_users(text):
    """{user: block text} of tac_plus.conf (blocks hold further braces)."""
    out = {}
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    for m in re.finditer(r"\buser\s*=\s*\"?([\w.@-]+)\"?\s*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out[m.group(1)] = text[m.end():i - 1]
    return out


def s_tacplus(q):
    """tac_plus: the address in the accounting records of the user or command the question names, the user or password
    written in plain text, or the program run before or after authorization - each only when the question asks for
    exactly that, and only one distinct value."""
    text = "".join(read_maybe_gz(f) for f in TACPLUS_CONFS if os.path.isfile(f))
    a = asked_for(q)
    one = lambda v, why: ((v if len(v) == 1 else []), why + ("" if len(v) <= 1 else f" - {len(v)} candidates, left for a human"))
    no = [], "tac_plus: no branch answers exactly what the question asks"
    if not a:
        return no
    blocks = tacplus_users(text)
    net = ("remote", "ip", "outside", "source", "client", "caller's", "rem_addr", "network", "ipv4")
    if re.search(r"\baccounting\b|\.acct\b|\brem_addr\b", q, re.I) and a["head"] in ("", "address", "rem_addr", "ip"):
        rows = []
        old = re.search(r"\b(older|compressed|rotated|previous)\b", q, re.I)
        for pat in TACPLUS_ACCT:
            for f in sorted(glob.glob(pat)):
                if old and not re.search(r"\.(gz|bz2|xz|\d+)$", f):
                    continue
                for l in read_maybe_gz(f).splitlines():
                    c = l.split("\t")
                    if len(c) >= 5:
                        rows.append(c)
        known = {c[2].strip() for c in rows} | set(blocks) | {os.path.basename(h) for h in home_dirs()}
        if not asks(a, ("address", "rem_addr", "ip"), net, ("user", "account", "engineer", "session", *known), back=r"\b(remote|outside) address\b"):
            return no
        # the records hold two addresses: the caller's (rem_addr) and the switch's. Only the caller's is known here.
        asked = {w[:5] for w in re.findall(r"[a-z]{4,}", " ".join(x for c in rows for x in c[5:] if x.startswith("cmd")).lower())}
        words = {"address", "from", "connected", "connect", "come", "came", "log", "logged", "user", "account", "engineer", "session", *net, *(u.lower() for u in known)} | \
                {w for w in re.findall(r"[a-z]{4,}", q.lower()) if w[:5] in asked}
        if re.search(r"\bfrom\b", a["clause"], re.I):
            words |= {"command", "run", "issued", "sent", "typed", "entered", "given", "made", "done", "started"}
        if not only_words(a, words) or not (re.search(r"\b(from|connected)\b", a["clause"], re.I) or re.search(r"\b(remote|outside|source|client|caller|rem_addr)\b", q, re.I)):
            return no
        named = [u for u in known if u and names_word(q, u)]
        if len(named) > 1:
            return [], f"tac_plus accounting: the question names {len(named)} accounts, left for a human"
        # a command word of the question ("a reload" -> cmd=reload); the command field only, not the record's own words
        cmds = lambda c: " ".join(x for x in c[5:] if x.startswith("cmd")).lower()
        stems = {w.lower()[:5] for w in re.findall(r"[A-Za-z]{4,}", q) if w.lower() not in ("from", "which", "what", "with", "that", "shows", "show", "command", "address")}
        if named:   # the named user's rows only, never another user's
            rows = [c for c in rows if c[2].strip() == named[0]]
            rows = [c for c in rows if any(st in cmds(c) for st in stems)] or rows
        else:
            rows = [c for c in rows if any(st in cmds(c) for st in stems)]
        addrs = list(dict.fromkeys(c[4].strip() for c in rows if c[4].strip()))
        if "outside" in a["mods"]:
            addrs = [x for x in addrs if not is_private_addr(x)] or addrs
        return one(addrs, f"tac_plus accounting: {len(rows)} row(s) for {named or 'the command asked about'}")
    if re.search(r"\b(plain ?text|cleartext|clear text)\b", q, re.I):
        clear = {u: m.group(1) or m.group(2) for u, b in blocks.items()
                 for m in [re.search(r"\blogin\s*=\s*cleartext\s+(?:\"([^\"]+)\"|([^\s\"}]+))", b)] if m}
        if re.search(r"\b(not|without|except|other|enable|pap|chap|arap|opap)\b", q, re.I) or \
                not only_words(a, {"password", "user", "account", "username", "login", "clear", "plain", "text", "cleartext", "plaintext", "stored", "kept", "saved", "written",
                                   "has", "have", "tac_plus", "tacacs", "tacacs+", *(u.lower() for u in blocks)}):
            return no
        if (a["word"] == "whose" and a["head"] == "password") or asks(a, ("user", "account", "username", "login"), ("tac_plus", "tacacs", "tacacs+", "user", "device", "login")):
            return one(list(clear), f"tac_plus users with a cleartext login: {len(clear)}")
        if a["word"] != "whose" and asks(a, ("password",), ("clear", "plain", "text", "cleartext", "plaintext", "login"), ("user", "account", *blocks), back=r"\bpassword\b"):
            named = [u for u in blocks if names_word(q, u)]
            vals = [p for u, p in clear.items() if not named or u in named]
            return one(list(dict.fromkeys(vals)), f"cleartext logins in tac_plus.conf: {len(clear)}")
        return no
    when = re.findall(r"\b(before|after)\b.{0,30}\bauthori[sz]ation\b", q, re.I)
    if (when or re.search(r"\bauthori[sz]ation\b", q, re.I)) and asks(a, ("program", "script", "command", "path"), ("full", "path", "outside", "external"), ("program", "script", "command", "it")):
        when = {w.lower() for w in when} or {"before", "after"}
        named = [u for u in blocks if names_word(q, u)]
        progs = [m.group(2) for u, b in blocks.items() if not named or u in named
                 for m in re.finditer(r"\b(before|after)\s+authorization\s+\"?(/[^\s\"]+)", b) if m.group(1) in when]
        return one(list(dict.fromkeys(progs)), f"{'/'.join(sorted(when))} authorization programs in tac_plus.conf: {len(progs)}")
    return no


def is_private_addr(a):
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def s_forward_outside(q):
    """The outside address a user's ~/.forward sends their mail on to; only when the question is about that user's mail
    being sent on, and asks for that address."""
    a = asked_for(q)
    sent = r"(sent|forwarded|passed|copied|goes|go)\b"
    subject = re.search(r"\b[a-z_][a-z0-9_-]*'s\s+(incoming\s+|own\s+)?(e-?)?mail\b(?!\s*box)|\b(e-?)?mail\s+(for|of|to|sent to|addressed to)\s+(the\s+)?(user\s+|account\s+)?[a-z_]", q)
    ok = a and subject and a["prep"] in ("", "to") and (
        asks(a, ("address", "mailbox"), ("outside", "external", "e-mail", "email", "mail", "other", "second", "extra"), back=r"\b(outside|external|other|second|another|an?) (e-?mail )?(address|mailbox)\W*$")
        or (a["word"] == "where" and re.search(r"\b" + sent, a["clause"], re.I)))
    names = {os.path.basename(h).lower() for h in named_homes(q)}
    if not ok or not re.search(r"\b(sent|sends?|forwarded|passed|copied|goes|go)\b[^.?!]{0,40}\bto\b", q, re.I) \
            or not only_words(a, {"address", "mailbox", "outside", "external", "e-mail", "email", "mail", "incoming", "other", "second", "extra", "where", "also", "too",
                                  "to", "on", "sent", "forwarded", "passed", "copied", "goes", "go", "gets", "receives", "copy", "copies", *names}) \
            or re.search(r"\b(message|letter|notice|sender)\b|\ban? (e-?)?mail\b|\b(from|by) (an?|some|the|which|what|another)\b", q, re.I):
        return [], ".forward: the question does not ask for the address mail is sent on to"
    homes = named_homes(q)
    out = []
    for h in homes:   # one user's own file
        f = os.path.join(h, ".forward")
        if os.path.isfile(f):
            for l in read_maybe_gz(f).splitlines():
                if not l.lstrip().startswith("#"):
                    out += [x for x in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", l) if x not in out]
    return (out if len(out) == 1 and len(homes) == 1 else []), f".forward addresses in the named home(s): {out}"


def s_dot_unplanned(q):
    """The host at the far end of a link a Graphviz map marks as new or unplanned (a tunnel, a dashed edge): only when
    the question asks for that host, only when exactly one end of the marked link is not an inside name (a node the
    map also joins with unmarked links, one in the same domain as such a node, or a bare name), and only one answer."""
    a = asked_for(q)
    about = re.search(r"\b(tunnel|unplanned|unexpected|unknown|new|extra|dashed|elsewhere|outside)\b", q, re.I)
    if not about or not asks(a, ("host", "machine", "server", "address", "site"), ("outside", "remote", "far", "other", "new", "unplanned", "unknown", "external"),
                             ("tunnel", "link", "far", "other", "end"), back=r"\b(host|machine|server|address|site)\b[^.]*$") \
            or not only_words(a, {"host", "machine", "server", "address", "site", "outside", "remote", "far", "other", "new", "unplanned", "unknown", "external", "elsewhere",
                                  "tunnel", "link", "end", "side", "at", "on", "to", "go", "goes", "lead", "leads", "reach", "reaches", "connect", "connects"}) \
            or (re.search(r"\b(at|on|end|side)\b", a["clause"], re.I) and not re.search(r"\b(far|other|remote|outside|external)\b", a["clause"], re.I)) \
            or (re.search(r"\b(connects?|link|go|goes|leads?)\b", a["clause"], re.I) and not re.search(r"\bto\b|\b(far|other|remote|outside|external)\b", a["clause"], re.I)) \
            or not (re.search(r"\bto\b", a["clause"], re.I) or re.search(r"\b(elsewhere|outside|external|remote|unknown|far|other end)\b", q, re.I)):
        return [], "Graphviz: the question does not ask for the host at the far end of the marked link"
    dirs = named_homes(q) or home_dirs()
    out = []
    edge = re.compile(r"\"?([\w.-]+)\"?\s*-[->]\s*\"?([\w.-]+)\"?\s*(?:\[([^\]]*)\])?")
    mark = re.compile(r"\b(new|tunnel|gre\d*|ipip|vpn|unplanned|temp)\b|style\s*=\s*\"?dash", re.I)
    dom = lambda h: ".".join(h.lower().split(".")[-2:])
    for f in files_under(dirs):
        if not f.endswith((".dot", ".gv")):
            continue
        es = [m.groups() for m in edge.finditer(read_maybe_gz(f))]
        inside = {n for x, y, at in es if not (at and mark.search(at)) for n in (x, y)}
        home = {dom(n) for n in inside if "." in n}
        for x, y, at in es:
            if at and mark.search(at):
                ends = [h for h in (x, y) if h not in inside and "." in h and dom(h) not in home]
                if len(ends) == 1 and ends[0] not in out:
                    out.append(ends[0])
    return (out if len(out) == 1 else []), f"marked links in Graphviz maps: {out}"


KINDS = [
    (r"\btype ?7\b", s_cisco_type7),
    (r"\btac_?plus\b|\btacacs\+?", s_tacplus),
    (r"(?=.*\b(mail|e-?mail)\b)(?=.*\b(sent on|forwarded|passed on|also (sent|goes))\b)(?=.*\b(address|outside)\b)", s_forward_outside),
    (r"\bgraphviz\b|\.dot\b.{0,40}\b(file|map)\b", s_dot_unplanned),
    (r"\bsnap(server|cast)\b.{0,120}\bstreams?\b|\bstreams?\b.{0,120}\bsnap(server|cast)\b", s_snap_stream),
    (r"\bSANE\b.{0,80}\bbackend\b", s_sane_backend),
    (r"\b(load|preload)s?\b.{0,40}\b(an? )?(extra|another|one more|additional)\b.{0,20}\blibrary\b", s_home_preload),
    (r"\bSANE\b.{0,120}\b(look|search)\w*\b.{0,40}\bscanners?\b.{0,80}\b(machine|host|server)\b", s_sane_net_host),
    (r"\b(every|each)\b.{0,40}\bshell\b.{0,80}\b(sends?|passes|copies|forwards)\b.{0,60}\bcommand", s_shell_hook_host),
    (r"\bmunin(-node)?\b.{0,60}\bplugin\b.{0,160}\b(program|starts|runs)\b", s_munin_plugin_prog),
    (r"\bsudo\b.{0,80}\b(looks? for|searches)\b.{0,40}\bprograms?\b.{0,80}\b(folder|directory)\b", s_sudo_secure_path),
    (r"\bpackages?\b.{0,40}\b(installed|removed|upgraded)\b.{0,120}\b(one more|another|extra|also)\b.{0,40}\b(program|command)\b.{0,20}\bruns?\b", s_pkg_hook_prog),
    (r"(?=.*\bwhich (account|user)\b)(?=.*\bsudo\b)(?!.*\bdoas\b).*\b(may|can|is allowed to|able to)\b.{0,20}\brun\b.{0,40}\bas root\b", s_sudo_prog_account),
    (r"(?=.*\bwhich (program|command)\b)(?!.*\bdoas\b).*\b(may|can|allowed to|able to)\b.{0,30}\b(run|start|use)\b.{0,20}\bone\b.{0,20}\b(program|command)\b.{0,20}\bas root\b", s_sudo_one_prog),
    (r"\baudit (log|daemon|trail)\b.{0,240}\b(hex|hexadecimal|proctitle|command line)|\bauditd\b.{0,240}\bcommand", s_audit_proctitle),
    (r"\bhistory\b.{0,300}\b(printer|print queue|queue)\b.{0,200}\b(host|server|address)\b", s_history_printer_host),
    (r"\bapt\b.{0,40}\bhistory\b.{0,240}\b(signature|unauthenticated|insecure)|\b(signature|unauthenticated)\b.{0,240}\bapt\b.{0,40}\bhistory\b", s_apt_hist),
    (r"\bfish\b.{0,240}\b(what time|when did|when was)\b|\b(what time|when did|when was)\b.{0,240}\bfish\b", s_fish_time),
    (r"\bapt-cacher-ng\b.{0,240}\b(log|transfer)\b.{0,240}\b(file|path)\b", s_acng_local_file),
    (r"\b(upstream|backends?)\b.{0,120}\b(list|mirror|server)\b.{0,160}\b(not a|isn't a|other than)\b.{0,40}\bmirror\b|\bcache'?s? upstream\b|(?=.*\b(host|server|name)\b).*\bapt-cacher-ng\b.{0,160}\b(backends?|upstream)\b", s_acng_mirror),
    (r"(?=.*\bwhich (account|user)\b|.*\bwhose\b)(.*\blistener\b.{0,160}\bcrontab\b|.*\bcrontab\b.{0,160}\blistener\b)", s_user_cron_listener),
    (r"\bdynamic linker\b|\bld\.so\.conf\b|\bldconfig\b", s_ldso_dir),
    (r"\btinyproxy\b.{0,240}\bport\s+\d+\b.{0,160}\b(address|IP|device|client)\b|\b(address|IP|device|client)\b.{0,160}\btinyproxy\b.{0,160}\bport\s+\d+", s_tinyproxy_port_client),
    (r"\btinyproxy\b.{0,200}(another proxy|\bupstream\b|parent proxy|\bpass(es|ed)?\b.{0,40}\bon\b)", s_tinyproxy_upstream),
    (r"\.?viminfo\b|\bvim\b.{0,80}(substitut|command[- ]line history)", s_viminfo_subst),
    (r"(\bscripts?\b.{0,160}\bbase64|\bbase64\b.{0,160}\bscripts?\b).{0,200}\b(host|domain|server)\b", s_b64_script_host),
    (r"\bbasic auth", s_basic_auth),
    (r"\b(checksum|hash|digest)\b.{0,80}\bpackage\b|\bpackage\b.{0,80}\b(checksum|hash|digest)\b|dpkg --verify|\bdebsums\b|\bpkg check\b", s_pkg_verify),
    (r"\brsync\w*\b.{0,240}\b(which|what) file\b|\b(which|what) file\b.{0,240}\brsync", s_rsync_log_file),
    (r"\bnewsyslog\b.{0,240}\bR flag\b|\bR flag\b.{0,240}\bnewsyslog\b", s_newsyslog_rcmd),
    (r"(personal|own|user'?s?) login class\b|\.login_conf\b|\blogin class file\b", s_login_conf_user),
    (r"\blook-?alike\b|\bspoof(ed)? (site|page|domain|host)\b|\bfake (site|page|login|booking|shop)\b|\btypo-?squat", s_lookalike_host),
    (r"\b(sh|shell|bash|zsh|ksh|command) history\b.{0,200}\b(scp|sftp|rsync)\b|\b(scp|sftp)\b.{0,200}\b(sh|shell|bash|zsh|ksh) history\b", s_history_upload_host),
    (r"\bRemmina\b", s_remmina_server),
    (r"(\b(menu entry|launcher|applications folder)\b|\.desktop\b).{0,200}\b(sends?|copies|uploads?)\b.{0,120}\bhost\b", s_desktop_entry_host),
    (r"\bLibreOffice\b.{0,80}\brecent\w*\b.{0,200}\b(host|server|machine|share)\b", s_lo_recent_host),
    (r"\bremote desktop session\b.{0,120}\b(starts?|runs?)\b.{0,80}\bprogram\b|\bstartwm\b", s_xrdp_startwm),
    (r"\bPolicyKit local authority\b|\.pkla\b", s_pkla_grant_all),
    (r"\bReceived\b.{0,40}\bheaders?\b", s_received_oldest),
    (r"\bgit\b.{0,40}\b(settings|config\w*|alias\w*)\b.{0,200}\b(host|server)\b|\bgit alias\b", s_git_alias_host),
    (r"\brsyslog\b.{0,120}\b(pass\w*|hand\w*|feed\w*|pipe\w*|send\w*)\b.{0,120}\b(program|script)\b|\bomprog\b", s_rsyslog_omprog),
    (r"\b(welcome message|motd|message of the day)\b.{0,200}\bscript\b|\bupdate-motd\b", s_motd_script),
    (r"\bmountd\b.{0,80}\btable\b|\bmountdtab\b|\bclient mounts\b", s_mountdtab),
    (r"\b(daily|periodic) security\b.{0,200}\b(set-?user-?ID|setuid|suid)\b|\bdaily\.log\b.{0,200}\b(set-?user-?ID|setuid)\b", s_daily_setuid),
    (r"\bdevd\b.{0,200}\b(program|script|runs|action)\b", s_devd_action),
    (r"\bchrony\b.{0,60}\b(measurements?|statistics)\b.{0,30}\blog\b", s_chrony_measure),
    (r"\bchronyc\b.{0,80}\breport\b.{0,200}\b(command|address|machine)|\bchronyc clients\b", s_chronyc_clients),
    (r"\bchrony\b.{0,120}\b(time server|source)\b.{0,80}\b(sources? file|conf\.d|settings file)\b|\bsources? file\b.{0,80}\bchrony\b|\bchrony sources? file\b.{0,120}\b(time server|host)", s_chrony_source_file),
    (r"\b(system )?clock\b.{0,30}\bset\b.{0,30}\bby hand\b|\bset the (system )?clock\b|\bdate -s\b", s_clock_set),
    (r"\bpip\b.{0,200}\b(download|fetch|install)\w*\b.{0,120}\b(host|index|server|somewhere)\b|\bpip\b.{0,60}\bindex\b", s_pip_index),
    (r"\bvsftpd\b.{0,30}\blog\b.{0,240}\b(upload\w*|download\w*|delet\w*|renam\w*|made|creat\w*)\b", s_vsftpd_log),
    (r"\blftp\b", s_lftp_log),
    (r"\b(KDM|key delivery message|certificate|X\.?509)\b.{0,240}\b(subject|recipient|issuer)\b.{0,120}(\((O|CN|OU)=\)|organi[sz]ation|common name)|\b(KDM|key delivery message)\b.{0,240}(\((O|CN|OU)=\)|organi[sz]ation|common name).{0,120}\b(subject|recipient|issuer)\b|\bsubject name\b.{0,80}\((O|CN|OU)=\)", s_cert_subject),
    (r"\b(local entry|hosts file|/etc/hosts)\b.{0,200}\b(IP|address)\b|\bno longer looks up\b.{0,200}\b(in DNS|IP)\b", s_hosts_entry),
    (r"\bpam_exec\b|\bPAM file\b.{0,200}\b(program|script)\b|\bpassword\b.{0,120}\bfed to\b.{0,40}\bprogram\b", s_pam_exec_prog),
    (r"\bperiodic\b.{0,160}\b(local script|_local|\.local)\b|\b(daily|weekly|monthly)_local\b", s_periodic_local),
    (r"\blogin class\b.{0,200}\b(folder|director\w+|path)\b|\blogin\.conf\b.{0,120}\bpath\b|\bENV_(SU)?PATH\b", s_login_class_path),
    (r"\.[sr]hosts\b|\bhosts\.equiv\b|\bhost-based trust\b|\btrusts? (an? )?(outside )?host\b"
     r"|\b(machine|host|computer)\b[^.?]{0,60}\blog (in|on)\b[^.?]{0,30}\bwithout (a |any |asking for a )?password\b(?![^?]*\b(account|user)\?)", s_host_trust),
    (r"\bat\s*\(1\)|\b(at|cron) (spool|job|queue)\b.{0,200}\b(base64|decod\w*|encoded)\b|\bspool\b.{0,120}\bjob\b.{0,160}\b(base64|decod\w*)\b", s_spool_decoded),
    (r"\bftpd\b.{0,240}\b(deleted|removed|renamed|uploaded|downloaded|erased)\b|-l given twice\b.{0,240}\b(deleted|removed|uploaded)\b", s_ftpd_session_op),
    (r"\brclone\b", s_rclone),
    (r"\barpwatch\b|\bhardware address(es)?\b.{0,160}\b(seen|using|claimed)\b|\barp\b.{0,40}\b(table|cache|database)\b", s_arp_duplicate),
    (r"\bpdf\b.{0,160}\b(author|creator|producer|title|properties|metadata)\b|\b(author|creator|producer)\b.{0,80}\bpdf\b", s_pdf_meta),
    (r"\b(dnsmasq|name server|dns server)\b.{0,160}\b(starts|runs|launch\w*)\b.{0,40}\b(program|script)\b|\bdhcp-(lua)?script\b|\b(tftp|lease)\b.{0,120}\bdnsmasq\b.{0,60}\b(program|script)\b", s_dnsmasq_script),
    (r"\b(dnsmasq|name server|dns server)\b.{0,160}\b(made-up|fake|false|forged|wrong|bogus)\b.{0,30}\banswer|\baddress=/", s_dnsmasq_answer),
    (r"\bfilezilla\b", s_filezilla),
    (r"\bconversion rules?\b|\bcups\b.{0,60}\b(\.?convs|conversion)\b", s_cups_convs_filter),
    (r"\bcups\b.{0,40}\berror[_ ]?log\b|\berror[_ ]?log\b.{0,120}\bqueue\b", s_cups_error_host),
    (r"\b(dot-?folder|hidden (folder|directory))\b.{0,200}\bown(s|er|ed)?\b", s_hidden_copy_owner),
    (r"\b(captur\w*|tcpdump|packet|sniff\w*)\b.{0,200}\b(address|IP|host)\b", s_capture_outside),
    (r"\b(firewall|ufw|iptables|pf)\b.{0,30}\blog\b.{0,200}\b(address|IP)\b|\bturned away\b|\b(blocked|dropped|refused) again\b", s_fw_log_blocked),
    (r"\bbookmark", s_chromium_bookmark),
    (r"\bcron\w*\b.{0,160}\b(base64|encoded|obfuscat\w*)\b.{0,160}\b(day|weekday|hour|when)\b|\bday of the week\b.{0,120}\bcron", s_cron_encoded_day),
    (r"\bvpn\b|\bwireguard\b|\bopenvpn\b", s_vpn_endpoint),
    (r"\badmin users?\b|\bsamba\b.{0,120}\b(group|members|users?|accounts?)\b.{0,60}\bas root\b", s_samba_admin),
    (r"\bhistory\b.{0,240}\bat\s+\d{1,2}:\d{2}|\bat\s+\d{1,2}:\d{2}\b.{0,160}\bhistory\b", s_history_at_time),
    (r"(file-?transfer|xferlog|tftp|ftp)\b.{0,60}\blog\b.{0,200}\b(how many|which files?|download|upload)|\blog\b.{0,80}\b(tftp|ftp)\b.{0,120}\b(how many|download)", s_xfer_count),
    (r"\b(phone|handset|device)\b.{0,80}\bconfig\w*\b.{0,120}\b(call server|sip|proxy|registrar|server)\b", s_phone_server),
    (r"\bsubject\b.{0,80}\b(encoded|mailbox|message|e-?mail)\b|\b(encoded|mime)\b.{0,40}\bsubject\b|\bencoded-words?\b", s_mail_subject),
    (r"\bcgi-bin\b[^?]*\b(file name|filename|program|script|called|named)\b|\b(file name|program|script)\b[^?]*\bcgi-bin\b", s_cgi_program),
    (r"\bdoas\b", s_doas_account),
    (r"\bcapabilit(y|ies)\b.{0,200}\b(package|copy of)\b|\bcopy of a program\b.{0,200}\bpackage\b", s_cap_copy_package),
    (r"\brsync\b.{0,80}\blog\b|\blog\b.{0,80}\brsync\b", s_rsync_log_file),
    (r"(\brsync\b.{0,60}\bmodules?\b|\bmodules?\b.{0,60}\brsync\b)", s_rsync_module),
    (r"\bzsh\b.{0,200}\b(how long|seconds|duration|started|took)\b", s_zsh_duration),
    (r"\.netrc\b|\b(ftp|curl)\b.{0,80}\blog in\b.{0,80}\bwithout\b.{0,30}\bpassword|\bnetrc\b", s_netrc),
    (r"\bwget\b.{0,120}\b(hsts|secure sites|database)\b|\.wget-hsts", s_wget_hsts),
    (r"\bcommunity\b.{0,120}\b(string|name)\b|\bsnmp\b.{0,160}\bcommunity\b|\bcommunity string", s_snmp_community),
    (r"\bssh\b.{0,60}\b(client|config|settings)\b.{0,200}\b(tunnel|forward|proxy|jump)|\b(reverse tunnel|remoteforward|localforward|dynamicforward)\b", s_ssh_client_tunnel),
    (r"\b(polkit|policykit)\b", s_polkit_account),
    (r"\bsamba\b.{0,200}\b(program|script|command)\b|\b(program|script|command)\b.{0,160}\bsamba\b", s_samba_exec),
    (r"\bsamba\b.{0,60}\blog\b.{0,200}(machine|netbios|client)|\bnetbios\b.{0,80}name", s_samba_log_machine),
    (r"(encoded|-enc\w*)\b.{0,60}powershell|powershell.{0,60}\b(encoded|-enc\w*)", s_ps_encoded_host),
    (r"(typed|entered|searched).{0,60}search engine|search engine.{0,120}(words|terms|query|typed)|what .{0,40}search(ed)? for\b", s_search_terms),
    (r"\b(rubbish bin|trash|recycle bin|wastebasket|waste ?bin)\b.{0,200}\b(name|file name|filename|called)\b", s_trash_name),
    (r"\bsidecars?\b|\.xmp\b|\bxmp\b", s_xmp_creator),
    (r"\bpage[ _]?log\b|cups.{0,60}\blog\b.{0,200}(printed|print job|job)", s_cups_page_log),
    (r"\bcups\b.{0,80}\bbackend\b|\bbackend\b.{0,80}\bcups\b", s_cups_backend),
    (r"\binetd\b.{0,200}\bport\b|\bport\b.{0,120}\binetd\b", s_inetd_port),
    (r"(fingerd|inetd).{0,200}(run|start|call)s? (something|a program|another)|instead of the (normal|usual|stock) \w+ (program|server).{0,120}(inetd|fingerd)", s_inetd_program),
    (r"\b(vim|vi|viminfo|editor)\b.{0,200}\b(host|server|domain|sent|send)\b|(\bless\b.{0,60}\b(history|prompt)\b|lesshst|\bpager\b).{0,200}\b(host|server|domain|sent|send|cop(y|ied))\b", s_editor_history_host),
    (r"\bcron\b.{0,80}\bmail(ed)?\b.{0,200}(e-?mail )?address|(e-?mail )?address.{0,160}cron.{0,40}mail|mail(box)?\b.{0,120}\bcron\b.{0,200}address", s_cron_mail_address),
    (r"(written|encoded|stored|kept|transcribed) (in|as) (hexadecimal|hex\b|base-?64|base-?32|binary)", s_note_decode),
    (r"(dns|query).{0,200}(long|random).{0,200}(domain|names)|carr(y|ied) data out through dns|dns tunnel", s_dns_tunnel_domain),
    (r"(shell|bash|command|terminal) history.{0,200}(upload|sent|send|posted|copied|packed)", s_history_upload_host),
    (r"(mail|mailbox|message).{0,200}attach.{0,200}\bport\b|\bport\b.{0,160}attach", s_mail_attachment_port),
    (r"zone.{0,200}(dns|bind|named|local configuration).{0,200}(\bIP\b|address)|(dns|bind|named).{0,120}zone.{0,200}(\bIP\b|address)", s_dns_zone_ip),
    (r"\bsasl\b|mail log.{0,200}(fail\w*|sign\w*).{0,200}(mailbox|user)", s_sasl_after_fail),
    (r"(mail|messages?) (sent|addressed) to .{0,80}(program|command|script)|alias.{0,120}(program|pipe|command)|(program|pipe).{0,120}alias", s_alias_pipe),
    (r"(system log|syslog|\bjournal\b).{0,200}(outside|beyond|external|foreign|stranger|not (from )?(this|the) (network|station|office|site))", s_program_log_outside_ip),
    (r"redis.{0,40}history.{0,200}key|key.{0,120}redis.{0,40}history", s_redis_history_key),
    (r"(mosquitto|mqtt).{0,40}log.{0,200}client id|client id.{0,200}(mosquitto|mqtt).{0,40}log", s_mqtt_client_id),
    (r"broker.{0,120}(copies|bridge|forwards|mirrors|sends).{0,200}(IP|address|host)|bridge.{0,120}(IP|address|host)", s_mqtt_bridge_address),
    (r"\b[a-z0-9_-]+ log\b.{0,200}client.{0,160}(address|\bIP\b)|client from outside.{0,160}(address|\bIP\b)|"
     r"\b[a-z0-9_-]+ logs?\b.{0,120}\b(foreign|outside|external)\b.{0,20}\b(IP|address)\b.{0,60}\b(callers?|clients?)\b", s_service_log_client),
    (r"paste site|pastebin|uploaded something", s_paste_site),
    (r"(scheduled job|encoded string|cron).{0,160}\b(IP|address)\b|\bIP\b.{0,160}(scheduled job|cron)", s_cron_ip),
    (r"installed.{0,40}removed|removed a few minutes|package manager.{0,40}(older|compressed)", s_pkg_removed),
    (r"(squid|proxy).{0,160}(upload|post)|(upload|post).{0,160}(squid|proxy)", s_proxy_upload_host),
    (r"(display manager|lightdm|gdm|login screen).{0,160}(program|script)|(program|script).{0,120}(display manager|lightdm|gdm)", s_dm_login_program),
    (r"outside its (folder|directory)|path traversal|directory traversal|tricked into reading|\.\./", s_traversal),
    (r"(python|node|ruby|irb|interpreter|interactive).{0,40}history.{0,200}(host|domain|site|server)", s_repl_history_host),
    (r"percent-encoded|which table|read the database", s_sqli_table),
    (r"letter-?rotation|rotation cipher|caesar|rot-?\d+", s_rotation),
    (r"libmap", s_libmap_dir),
    (r"log in /[\w./-]+.{0,80}\b(IP|address)\b|\b(IP|address)\b.{0,80}(in|from) /[\w./-]+\.log", s_path_ip),
    (r"\bpf\b.{0,80}anchor|anchor.{0,80}\bpf\b|anchor'?s name", s_pf_anchor),
    (r"history.{0,120}(base64|encoded|decoded).{0,200}\b(IP|address|host)\b", s_history_b64_ip),
    (r"radicale.{0,200}\b(hook|after (each|every) (change|save)|each time a calendar)|calendar server.{0,200}\bhook\b|after (each|every) change to the (stored )?calendars|each time a calendar is (saved|changed)", s_radicale_hook),
    (r"\bcalendar\b.{0,240}\b(e-?mail|address|invited|invites|attendee|organi[sz]er)\b|\.ics\b.{0,200}\b(e-?mail|address)", s_ics_attendee),
    (r"\balternatives\b", s_alternatives_target),
    (r"\bsieve\b", s_sieve_redirect),
    (r"\b(zabbix|nrpe|monitoring agent)\b.{0,200}\b(command|ran|run)\b", s_monitor_agent_cmd),
    (r"\bcrash(ed)? report\b|/var/crash\b|\bprogram that crashed\b|\bapport\b|\.crash\b", s_crash_report_dir),
    (r"\b(firefox|browser|thunderbird)\b.{0,200}\b(mailto|webcal|e-?mail) links?\b|\b(mailto|webcal):?\s+links?\b.{0,200}\b(web ?site|host|site)\b", s_browser_protocol_handler),
    (r"\b(libreoffice|openoffice)\b.{0,120}\b(macro|basic)\b|\bbasic macro\b|\boffice suite\b.{0,120}\b(macro|library|Shell)|\bShell\(\)", s_office_macro_prog),
    (r"\b(message|mail) filter\b|\bfilter (rule )?in .{0,40}\bmail (program|client)\b", s_mail_filter_forward),
    (r"\badvertis\w*\b.{0,160}\b(local network|LAN)\b|\bavahi\b.{0,200}\b(service|port|announce)|\bannouncement\b.{0,80}\bport\b", s_avahi_service_port),
    (r"\bburp\b.{0,240}\brestore log\b|\brestore log\b.{0,200}\bburp\b", s_burp_restore_log),
    (r"\bburp\b.{0,200}\b(restore the files of another|restore another|another client'?s? files|right to restore)", s_burp_restore_client),
    (r"\bburp\b.{0,200}\b(runs?|starts?)\b.{0,60}\bprogram\b", s_burp_script),
    (r"\bsystemd\b.{0,200}\b(environment variable|every service)\b|\bDefaultEnvironment\b", s_systemd_default_env),
    (r"\bDHCP\b.{0,200}\b(lease|server)\b", s_dhcp_lease_server),
    (r"\b(USB|thumb|flash|memory) (drive|stick|key)\b.{0,300}\bserial\b|\bserial number\b.{0,200}\b(kernel log|USB)\b", s_kernel_usb_serial),
    (r"\bprosody\b.{0,240}\b(message|link)\b", s_prosody_store_link),
    (r"\b(chat|xmpp|jabber|pidgin|gajim)\b.{0,200}\b(account|signs? in|logs? in)\b.{0,200}\b(server|domain|host)\b", s_xmpp_account_server),
    (r"\b(proxy auto-?config|automatic proxy|pac(-| )?(url|file|script)|wpad)\b", s_nm_pac_host),
    (r"\b(sidebar|bookmark|places)\b.{0,200}\b(another machine|other machine|remote|network folder|server)\b", s_bookmark_remote),
    (r"\bflatpak\b.{0,200}\b(source|remote|repo(sitory)?|\.flatpakrepo)\b", s_flatpak_remote_url),
    (r"\b(screensaver|screen ?lock(er|ing)?|lock screen)\b.{0,200}\b(without (typing |entering |a )?(a )?password|no password)", s_screensaver_nopass),
    (r"\bpw\b.{0,80}\blog\b|/var/log/userlog|\buserlog\b", s_pw_userlog),
    (r"\b(mail|imap|dovecot|pop3?) log\b.{0,200}\bpassword\b|\blog\b.{0,160}\brecorded a password\b|\bpassword\b.{0,80}\b(written|recorded|logged) (in|into) (the|a) (mail )?log", s_log_password_account),
    (r"\bdovecot\b.{0,200}\b(pulls in|includes?|reads|loads)\b.{0,120}\b(settings|config(uration)?) file", s_dovecot_include),
    (r"\bdevice (file )?setting|\bdevfs\b|\budev rule\b.{0,200}\b(readable|writable|mode)|\bdevice\b.{0,160}\b(readable|writable) by (every|all|any)", s_device_perm),
    (r"\b(outgoing|sending|smtp)\b.{0,40}\b(mail )?server\b|\bsmtp host\b", s_mail_smtp_host),
    (r"\bhost key\b.{0,200}\b(address|IP|machine)\b|\bknown_?hosts\b.{0,200}\b(address|IP)\b", s_known_hosts_ip),
    (r"minidlna.{0,240}\b(folder|directory)\b.{0,80}\b(publish|serve|share|told|expose|offer)|minidlna.{0,240}\b(publish|serve|share|told|expose|offer)s?\b.{0,120}\b(folder|directory)\b", s_minidlna_dir),
    (r"minidlna.{0,40}log.{0,240}\b(photo|picture|image|film|video|movie|song|track|file)\b", s_minidlna_log_file),
    (r"\btag(ged)?\s+[\"'(]?[A-Za-z0-9_.-]+|log.{0,60}message from .{0,60}\(tag", s_syslog_tag),
    (r"(mariadb|mysql|psql|postgres|sqlite|database client).{0,120}history|history.{0,80}(mariadb|mysql|sql\b|statements)", s_db_history),
    (r"how many (failed|unsuccessful|wrong).{0,80}(attempts|tries|logins|guesses)|failed (attempts|logins) \(status", s_fail_count),
    (r"(mail|e-?mail|message|mailbox).{0,160}\blink\b.{0,80}(domain|host|site|point)|\blink\b.{0,60}point(ed)? to", s_mail_link),
    (r"history.{0,160}(decod|hexadecimal|\bhex\b|base64|base32|rot-?\d+|\btr\b)", s_history_decode),
    (r"fail\w* to log in.{0,200}(which|what) (account|user)|(which|what) (account|user).{0,80}(finally|eventually|then) log|(which|what) (account|user).{0,80}(got|get|logged|signed) in.{0,160}fail", s_fail_then_login),
    (r"drop-?in.{0,200}(program|path|command|start)|drop-?in.{0,200}(account|user|runs? as)", s_dropin),
    (r"(cron|timer).{0,160}listen.{0,120}port|listen.{0,80}port.{0,120}(cron|timer)|port.{0,80}listen.{0,120}(cron|timer)", s_sched_listener_port),
    (r"percent-?encoded.{0,200}(e-?mail|address)|(e-?mail|address).{0,120}percent-?encoded", s_mail_encoded_addr),
    (r"\btrash\b.{0,160}(time|date|when)|(time|date|when).{0,120}\btrash\b", s_trash_time),
    (r"samba.{0,40}share.{0,80}(directory|folder|path|serve)|share\s+\S+\s+serve|(directory|folder|path).{0,80}samba.{0,40}share", s_samba_path),
    (r"(firefox|chrome|chromium|browser).{0,40}(profile|history).{0,200}(number|code|id)\b|\b(number|code|id)\b.{0,200}(firefox|chrome|chromium|browser).{0,40}(profile|history)", s_browser_value),
    (r"(note|file|text|message).{0,120}(written|encoded|stored|kept) (in|as) (hexadecimal|hex\b|base-?64|base-?32|binary)|(hexadecimal|\bhex|base-?64|base-?32|binary)\s+(note|file|text|memo)\b.{0,80}(folder|directory|/)", s_note_decode),
    (r"(postgres|database|mysql|mariadb).{0,60}log.{0,240}(role|account|user)|(fail\w*|failing) to sign in.{0,200}(role|account)|database role.{0,200}(postgres|mysql|mariadb).{0,40}log", s_db_login_role),
    (r"(history|browser|profile).{0,200}(which|what) (site|website|domain)|on which (site|website)", s_browser_site),
    (r"unix timestamp", s_unix_date),
    (r"rsyslog|syslog.{0,80}forward|forward.{0,80}(log|syslog)", s_rsyslog_forward),
    (r"(which|what) (e-?mail )?address|mailbox|e-?mail address|name@", s_folder_email),
    (r"checksum", s_checksum_mismatch),
    (r"file-sharing|uploaded|members list", s_browser_upload),
    (r"desktop session|autostart|starts with every desktop", s_autostart_host),
    (r"sort code|bank account", s_bank),
    (r"history log.{0,80}package|package.{0,80}(installed|history)", s_apt_hist),
    (r"recently (opened|used)|recent files|recently-used|(USB|memory|flash) (stick|drive)|removable|volume label", s_recent_media),
    (r"(note|comment|message|tag).{0,40}not (part of|in) the|extended attribute|xattr", s_xattr),
    (r"(replaced|trojan|modified|doctored|tampered|altered|fake|copy of a system tool).{0,120}hides?|hides? one .{0,20}port", s_hidden_port),
    (r"history.{0,120}listen|listen.{0,80}history", s_history_port),
    (r"download.{0,80}(script|file).{0,80}(host ?name|from which host|domain)|history.{0,80}(host ?name|domain)", s_history_host),
    (r"certificate.{0,160}(\bOU=|\bO=|organi[sz]ation|\bCN=|common name)|(\bOU=|\bO=|organi[sz]ation|\bCN=|common name).{0,160}certificate", s_cert),
    (r"\bIP\b.{0,120}\b(access|web server)( access)? log\b|(access|web server).{0,40}log.{0,120}\bIP\b|download.{0,60}(backup|database|dump).{0,80}\bIP\b", s_web_ip),
    (r"(auth|authentication|secure) log.{0,160}(\bIP\b|address)|sign(ing|ed)? in.{0,80}from which IP", s_login_ip),
    (r"(which|what) (account|user).{0,40}(asked|request|reset)|reset.{0,80}(which|what) (account|user)", s_log_requester),
    (r"mail.{0,60}(folder|box).{0,120}(name|who)|names? the .{0,40}source", s_mail_name),
    (r"(system ?log|syslog|log message|logged).{0,200}(host ?name|server|domain)|(host ?name|server).{0,120}(system ?log|logged)", s_log_host),
    (r"build[\s-]*id", s_buildid),
    (r"(answer|listen)s? on (one more|another|a second|an extra|an additional) port|(one more|another|a second|an extra) port", s_unit_extra_port),
    (r"\bstart(ing|s|ed)?\b.{0,60}\balso\b.{0,20}\bstarts?\b.{0,30}\b(one more|another|an extra|a second)\b.{0,20}\b(program|command|script)\b", s_unit_extra_prog),
    (r"\bplaylists?\b.{0,120}\bstream\w*\b.{0,120}\b(server|host)\b|\bstream\w*\b.{0,80}\bplaylists?\b", s_playlist_stream_host),
    (r"(?=.*\b(program|command|script|helper)\b)(?=.*\b(runs?|starts?)\b).*\b(opening|opens|open) a (terminal|shell)\b", s_terminal_hook_prog),
    (r"\bport\b", s_port),
    (r"\b(md-?5(sum)?|sha[- ]?\d+(sum)?|hash)\b", s_hash),
    (r"decod|base-?64|base-?32|\bhex(adecimal)?\b|\bbinary (string|message|text|code|number)|rot-?\d+|cipher|encoded|\bascii (codes?|values?|numbers?)\b|"
     r"\bdecimal codes?\b", s_decode),
    (r"\b(owns|owner|owned)\b|\bwho own\b", s_owner),
    (r"(full|absolute)\s+path|where\s+(is|are)|location|directory|\b(which|what) folder\b|\bfolder\b.{0,40}\b(contain\w*|hold\w*|with|where|has)\b", s_location),
    (r"\b(UIDs?|GIDs?|user id|group id)\b", s_uid),
    (r"members? of|in the .* group|which users .* group", s_group),
    (r"\bIP\b.*(fail|brute|attempt|log ?in)|(fail|brute).*\bIP\b", s_failed_ip),
    (r"which package|what package|package (name|provides)|package (that|which) (contains|provides|owns|ships|includes|installed)\b", s_package),
    (r"which user.*(cron|schedul|backdoor)|whose crontab", s_cron_user),
    (r"\b(dnsmasq|dns|name server|named|bind)\b.{0,80}\blog\b.{0,240}\b(asking|asked|quer\w+|look(ed|s|ing)? up)\b", s_dns_query_repeat),
    (r"\brotated\b.{0,40}\bcompressed\b.{0,240}\b(address|IP|account|user)\b|\bcompressed\b.{0,40}\brotated\b.{0,240}\b(address|IP|account|user)\b|"
     r"\b(previous|older|earlier|last)\b,?\s+compressed\s+log\b.{0,240}\b(address|IP)\b", s_rotated_log_ip),
    (APP_RE, s_app_account_value),
]


# ---------------------------------------------------------------- evidence view (what a player would open)
# Look-only runs and --show print, under every question, the files, accounts and programs it names, read-only.
# Never read: the scoring engine and the image build (EV_SKIP_*), this toolkit's folder, password hashes, private keys.
EV_MAX_LINES, EV_MAX_BYTES, EV_LINE_CHARS = 60, 4096, 300
EV_BUDGET = 150            # seconds for the evidence of all questions together (the solvers have their own time)
EV_INDEX_SECONDS = 30      # the bounded search for bare file names, once per run
EV_SEARCH_ROOTS = ["/etc", "/usr/local/etc", "/home", "/usr/home", "/root", "/srv", "/opt", "/var/lib", "/var/db", "/var/log"]
EV_CONF_DIRS = ["/etc", "/usr/local/etc"]
EV_CONF_GLOB_DIRS = ["/usr/local/etc"]
EV_LOG_DIR = "/var/log"
EV_SPOOL_DIR = "/var/spool"
# Settings files a program reads under another name: sudo's rules are in sudoers, cron's in crontab and cron.d.
EV_CONF_EXTRA = {"sudo": ["sudoers", "sudoers.d"], "cron": ["crontab", "cron.d"], "logrotate": ["logrotate.d"],
                 "pdns-recursor": ["powerdns"], "pdns-server": ["powerdns"], "pdns": ["powerdns"],
                 # OpenSMTPD keeps its files in mail/ (FreeBSD /usr/local/etc/mail, Debian /etc/smtpd.conf)
                 "opensmtpd": ["smtpd.conf", "mail/smtpd.conf", "mail/mailname", "mail/aliases"], "smtpd": ["mail/smtpd.conf", "smtpd.conf"]}
EV_CRON_DIRS = ["/var/spool/cron/crontabs", "/var/spool/cron", "/var/cron/tabs"]
EV_MAIL_DIRS = ["/var/mail", "/var/spool/mail"]
EV_RC_FILES = ["/etc/rc.conf", "/etc/rc.conf.local", "/etc/defaults/vendor.conf"]
EV_RC_DIRS = ["/etc/rc.conf.d", "/usr/local/etc/rc.conf.d"]
EV_RCD_DIRS = ["/etc/rc.d", "/usr/local/etc/rc.d"]
EV_SKEL_DIRS = ["/etc/skel", "/usr/share/skel"]
EV_SKIP_PREFIXES = ["/opt/CyberPatriot", "/var/lib/bluefire", "/usr/local/lib/bluefire", "/root/cp-state", "/root/cp-backup",
                    "/proc", "/sys", "/dev", "/run/user"]
EV_SKIP_RE = re.compile(r"bluefire|scoring|cyberpatriot", re.I)
EV_SKIP_DIRS = {".cache", "node_modules", "__pycache__", "cache2", "docker", "containers", "flatpak", "snapd", "portsnap",
                "freebsd-update", "lost+found"}
EV_HASH_FILES = {"shadow", "shadow-", "gshadow", "gshadow-", "master.passwd", "spwd.db", "spwd.db.tmp", "shadow.bak"}
EV_KEY_NAME = re.compile(r"^(ssh_host_\w+_key|id_(rsa|dsa|ecdsa|ed25519)(_sk)?|.*\.key|.*\.p12|.*\.pfx)$")
EV_PROG_HIST = (".lesshst", ".python_history", ".mysql_history", ".mariadb_history", ".psql_history", ".sqlite_history",
                ".viminfo", ".node_repl_history", ".rediscli_history", ".irb_history", ".local/share/nano/search_history",
                ".wget-hsts")
EV_START_FILES = (".profile", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile", ".zlogin",
                  ".cshrc", ".tcshrc", ".login", ".shrc", ".xinitrc", ".xsession", ".xsessionrc", ".xprofile")
EV_STOP = set("""the and for from with this that these those what which where when who whom whose why how many much one two
three four five six seven eight nine ten first last next file files folder folders directory name names named date time times
user users account accounts home desktop answer answers example question questions program programs service services
system systems server servers log logs logged line lines list command commands history shell less more find login passwd
info man tree patch make screen host hosts mail email message messages network linux debian ubuntu mint freebsd kernel
package packages base bash text note notes word words value values number numbers address addresses type keep left last
after before since about into over under only also some each every other another same still would could should their there
here have has had was were are been being does did done not but all any its your you they them our out new old used uses use
using via per set sets run runs ran start starts started config configuration settings setting file's format full path
password passwords key keys""".split())
EV_ALIASES = {"postgres": "postgresql", "apache": "apache2", "bind": "bind9", "mariadb": "mysql", "httpd": "apache2",
              "sshd": "ssh", "openssh": "ssh", "ftpd": "vsftpd", "named": "bind9"}
TOOLKIT = os.path.dirname(HERE) if os.path.basename(HERE) == "freebsd" else HERE
EV_CACHE = {}
EV_CLOCK = {"start": None, "deadline": None}


def ev_users():
    return pwd.getpwall()


def ev_skipped(path):
    """True for what the evidence view never reads, not even its name: the scoring engine, the image build, this toolkit."""
    if not isinstance(path, str) or not path:
        return True
    def hit(p):
        return bool(EV_SKIP_RE.search(p)) or any(p == s or p.startswith(s.rstrip("/") + "/") for s in EV_SKIP_PREFIXES + [TOOLKIT])
    if hit(path) or hit(os.path.abspath(path)):  # by name first: a skipped path is not even looked up
        return True
    return hit(os.path.realpath(path))  # a link into a skipped folder


def ev_secret(path):
    """Why a file must not be printed (password hashes, a private key), or None."""
    b = os.path.basename(path)
    if b in EV_HASH_FILES:
        return "password hashes"
    if EV_KEY_NAME.match(b):
        return "private key"
    return None


def ev_time_left():
    d = EV_CLOCK["deadline"]
    return 1e9 if d is None else d - time.time()


def ev_when(t):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


def ev_q(s):
    import shlex
    return shlex.quote(s)


def ev_meta(path):
    st = os.lstat(path)
    try:
        own = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        own = str(st.st_uid)
    try:
        gr = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        gr = str(st.st_gid)
    import stat as st_mod
    m = f"owner {own}:{gr}  mode {st_mod.S_IMODE(st.st_mode):04o} {st_mod.filemode(st.st_mode)}  modified {ev_when(st.st_mtime)}  size {st.st_size}"
    if os.path.islink(path):
        m += f"  -> {os.readlink(path)}"
    return m


def ev_xattrs(path):
    """A file's user extended attributes as lines ("xattr user.xdg.origin.url = ..."): browsers and download tools record
    where a file came from there. Linux through os.listxattr, FreeBSD through lsextattr/getextattr; nothing else."""
    out = []
    def show(name, val):
        txt = val.decode("utf-8", "replace") if isinstance(val, bytes) else str(val)
        txt = "".join(c if c.isprintable() else "." for c in txt.strip())
        out.append(f"xattr {name} = {txt[:300]}")
    try:
        if hasattr(os, "listxattr"):
            for n in sorted(os.listxattr(path, follow_symlinks=False))[:12]:
                if n.startswith("user."):
                    show(n, os.getxattr(path, n, follow_symlinks=False))
        elif shutil.which("lsextattr"):
            r = subprocess.run(["lsextattr", "-q", "user", path], capture_output=True, text=True, timeout=5)
            for n in r.stdout.split()[:12]:
                g = subprocess.run(["getextattr", "-q", "user", n, path], capture_output=True, timeout=5)
                show("user." + n, g.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return out


def ev_block(what, path, body=None, head=None, tail=None, see=None, keep="head"):
    return {"what": what, "path": path, "head": head or [], "body": body or [], "tail": tail or [], "see": see, "keep": keep}


# A line that holds a macro or a script: an office file keeps the whole macro in one line, and the answer is often at its end.
EV_CODE = re.compile(r"\bChrW?\$?\s*\(|\bfromCharCode\b|\b(?:Shell|CreateObject|GetObject|createUnoService|Environ)\s*\(|\bWScript\b|\b(?:Auto_?Open|Document_Open|Workbook_Open)\b|"
                     r"\bEnd\s+(?:Sub|Function)\b|<script\b|</?script:|#!\s*/|\b(?:eval|exec|system|popen|passthru|b64decode|base64_decode|unhexlify)\s*\(|"
                     r"\bbase64\b|\bpowershell\b|\bcmd(?:\.exe)?\s*/c\b|/bin/(?:ba|da|z|k)?sh\b|\b(?:ba|da|z|k)?sh\s+-c\b|/dev/(?:tcp|udp)/|\b(?:curl|wget|ncat|netcat|nc)\s", re.I)
EV_CODE_CHARS = 100_000


def ev_line(l):
    most = EV_CODE_CHARS if len(l) > EV_LINE_CHARS and EV_CODE.search(l) else EV_LINE_CHARS
    return l if len(l) <= most else l[:most] + f" ...[+{len(l) - most} chars]"


def ev_cut(body, keep):
    """At most EV_MAX_LINES lines and EV_MAX_BYTES bytes (a long line with code counts as one of the usual length);
    keep="tail" keeps the newest (last) lines. -> (lines, cut count, cut bytes)"""
    body = [ev_line(l) for l in body]
    seq = list(reversed(body)) if keep == "tail" else body
    out, size = [], 0
    for l in seq:
        n = min(len(l), EV_LINE_CHARS + 30) + 1
        if len(out) >= EV_MAX_LINES or size + n > EV_MAX_BYTES:
            break
        out.append(l)
        size += n
    n = len(body) - len(out)
    cut_bytes = sum(len(l) + 1 for l in seq[len(out):])
    return (list(reversed(out)) if keep == "tail" else out), n, cut_bytes


def ev_render(b):
    out = [f"    -- {b['what']} ({b['path']})"]
    out += ["      " + l for l in b["head"]]
    lines, n, nb = ev_cut(b["body"], b["keep"])
    note = f"      [cut: {n} {'earlier' if b['keep'] == 'tail' else 'more'} line(s), {nb} bytes not shown" + \
        (f"; see all: {b['see']}]" if b["see"] else "]")
    if n and b["keep"] == "tail":
        out.append(note)
    out += ["      | " + l for l in lines]
    if n and b["keep"] != "tail":
        out.append(note)
    out += ["      " + l for l in b["tail"]]
    return out


# ---- reading files
def ev_raw(path, cap=4_000_000):
    """Bytes of a file, decompressed when it is .gz .bz2 .xz or .zst (rotated logs), or compressed without the
    extension (by its first bytes). A damaged compressed file gives its raw bytes instead of an error."""
    import lzma
    import zlib
    bad = (OSError, EOFError, lzma.LZMAError, zlib.error, ValueError)
    for ext, opener in ((".gz", gzip.open), (".bz2", bz2.open), (".xz", lzma.open)):
        if path.endswith(ext):
            try:
                with opener(path, "rb") as f:
                    return f.read(cap)
            except bad:
                break
    if path.endswith(".zst"):
        r = subprocess.run(["zstdcat", "-q", path], capture_output=True, timeout=30)
        if r.returncode == 0:
            return r.stdout[:cap]
    with open(path, "rb") as f:
        raw = f.read(cap)
    # A compressed file without the extension (a GnuCash book is gzip-compressed XML): by its first bytes.
    for magic, opener in ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ\x00", lzma.open)):
        if raw.startswith(magic):
            try:
                with opener(path, "rb") as f:
                    return f.read(cap)
            except bad:
                break
    return raw


def ev_see(path):
    cat = {".gz": "zcat", ".bz2": "bzcat", ".xz": "xzcat", ".zst": "zstdcat"}.get(os.path.splitext(path)[1], "")
    if not cat:
        try:
            with open(path, "rb") as f:
                b = f.read(6)
        except OSError:
            b = b""
        cat = "zcat" if b.startswith(b"\x1f\x8b") else "bzcat" if b.startswith(b"BZh") else "xzcat" if b.startswith(b"\xfd7zXZ") else "cat"
    return f"sudo {cat} {ev_q(path)} | less"


def ev_is_binary(raw):
    if not raw:
        return False
    s = raw[:8192]
    if b"\0" in s:
        return True
    try:
        s.decode("utf-8")
        return False
    except UnicodeDecodeError as e:
        if e.start >= len(s) - 4:  # a character cut at the 8 KB mark
            return False
    bad = sum(1 for c in s if c < 9 or 13 < c < 32 or c == 127)
    return bad > len(s) * 0.1


def ev_is_mail(raw, path):
    head = raw[:4096].decode(errors="replace")
    if head.startswith("From ") and re.search(r"(?mi)^(from|subject|date|received|to):", head):
        return True
    return bool(re.match(r"(?i)(return-path|received|from|delivered-to|message-id|date|subject|to|x-[\w-]+):", head)) and \
        len(re.findall(r"(?mi)^(from|subject|date|to|message-id|mime-version|received):", head)) >= 2


def ev_strip(lines):
    """Configuration lines without comments and blank lines."""
    return [l.rstrip() for l in lines if l.strip() and not re.match(r"\s*(#|;|//|--\s)", l)]


CHR_ONE = r"""(?:\b(?:Chr[WB]?\$?|unichr|Char|NChar|String\.fromCharCode)\s*\(\s*(?:(?:&H|0x)[0-9A-Fa-f]+|\d{1,7})(?:\s*,\s*(?:(?:&H|0x)[0-9A-Fa-f]+|\d{1,7}))*\s*\))"""
CHR_STR = r"""(?:"(?:[^"\n]|"")*"|'[^'\n]*')"""
CHR_SEP = r"""(?:\s*(?:[&+.]|\|\|)\s*(?:_[ \t]*\r?\n\s*)?)"""
CHR_RUN = re.compile(f"(?:{CHR_STR}{CHR_SEP})*{CHR_ONE}(?:{CHR_SEP}(?:{CHR_ONE}|{CHR_STR}))*", re.I)


def chr_runs(text):
    """[(start, end, plain text)] of every run of Chr(NN) / ChrW(NN) (chr() of PHP, Python and SQL, fromCharCode too),
    joined by & + . or ||, strings in between and lines continued with _ included."""
    out = []
    for m in CHR_RUN.finditer(text):
        s, one = "", 0
        for t in re.finditer(f"({CHR_ONE})|({CHR_STR})", m.group(0), re.I):
            if t.group(1):
                for v in re.findall(r"(?:&H|0x)[0-9A-Fa-f]+|\d+", t.group(1)[t.group(1).index("("):], re.I):
                    c = int(re.sub(r"(?i)^(&H|0x)", "", v), 16 if v[:1] == "&" or v[:2].lower() == "0x" else 10)
                    s, one = s + (chr(c) if 0 < c < 0x110000 and not 0xD800 <= c < 0xE000 else "?"), one + 1
            else:
                s += t.group(2)[1:-1].replace('""', '"')
        if one:
            out.append((m.start(), m.end(), s, one))
    return out


def chr_plain(text):
    """The text with every run of Chr(NN) written as the string it stands for."""
    for a, b, s, _ in reversed(chr_runs(text)):
        text = text[:a] + '"' + s.replace('"', '""') + '"' + text[b:]
    return text


def ev_decodings(text, limit=8):
    """Common decodings of lines that look encoded: runs of Chr(NN), base64, hex, rot13, percent (url) encoding."""
    out = []
    plain = html.unescape(text) if re.search(r"&(amp|quot|#\d+);", text) else text   # a macro in an XML file (.xba)
    for a, _, s, one in chr_runs(plain):
        if one > 1 and len(out) < limit:
            out.append(f"line {plain.count(chr(10), 0, a) + 1}: Chr() -> {s[:2000]!r}")
    words = {"the", "and", "password", "secret", "flag", "user", "http", "https", "www", "com", "key", "admin", "root",
             "pass", "you", "this", "that", "from", "with", "net", "org", "login", "token", "backup"}
    for n, l in enumerate(text.splitlines(), 1):
        if len(out) >= limit:
            break
        for tok in set(re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", l)):
            for alt in ((tok,), (tok.replace("-", "+").replace("_", "/"),)):
                try:
                    d = base64.b64decode(alt[0] + "=" * (-len(alt[0]) % 4), validate=True).decode()
                except Exception:
                    continue
                if len(d) >= 4 and sum(c.isprintable() or c in "\n\t" for c in d) >= len(d) * 0.95:
                    out.append(f"line {n}: base64 {tok[:40]} -> {d.strip()[:200]!r}")
                    break
        for tok in set(re.findall(r"\b(?:[0-9a-fA-F]{2}[\s:]?){8,}\b", l)):
            try:
                d = binascii.unhexlify(re.sub(r"[\s:]", "", tok)).decode()
            except Exception:
                continue
            if sum(c.isprintable() for c in d) >= len(d) * 0.95:
                out.append(f"line {n}: hex {tok[:40]} -> {d[:200]!r}")
        if re.search(r"%[0-9A-Fa-f]{2}", l):
            d = unquote(l.strip())
            if d != l.strip():
                out.append(f"line {n}: url -> {d[:200]!r}")
        lw = set(re.findall(r"[a-z]+", l.lower()))
        rw = set(re.findall(r"[a-z]+", codecs.encode(l, "rot13").lower()))
        if len(rw & words) >= 2 and len(rw & words) > len(lw & words):
            out.append(f"line {n}: rot13 -> {codecs.encode(l.strip(), 'rot13')[:200]!r}")
    return out[:limit]


def pcap_packets(raw):
    """(link type, packet bytes) of a pcap or pcapng file's text in memory, up to where it is cut off."""
    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = "<" if magic[0] in (0xd4, 0x4d) else ">"
        link, i = struct.unpack(e + "I", raw[20:24])[0] & 0xffff, 24
        while i + 16 <= len(raw):
            n = struct.unpack(e + "I", raw[i + 8:i + 12])[0]
            if n > 1 << 20:
                return
            yield link, raw[i + 16:i + 16 + n]
            i += 16 + n
    elif magic == b"\x0a\x0d\x0d\x0a":
        e, links, i = "<" if raw[8:12] == b"\x4d\x3c\x2b\x1a" else ">", [], 0
        while i + 12 <= len(raw):
            kind, n = struct.unpack(e + "II", raw[i:i + 8])
            if n < 12 or n > 1 << 24:
                return
            if kind == 1:
                links.append(struct.unpack(e + "H", raw[i + 8:i + 10])[0])
            elif kind == 6 and i + 28 <= len(raw):
                iface, size = struct.unpack(e + "I", raw[i + 8:i + 12])[0], struct.unpack(e + "I", raw[i + 20:i + 24])[0]
                yield links[iface] if iface < len(links) else 1, raw[i + 28:i + 28 + size]
            i += n


PCAP_LOGIN = re.compile(rb"(?i)^(user|pass|acct|stor|retr|dele|mail from|rcpt to|auth|login|post|put)\b|^(authorization|cookie):|"
                        rb".*\b(password|passwd|username|login)[=:]")
PCAP_REQUEST = re.compile(rb"(?i)^(get|head|cwd|helo|ehlo)\b|^(host|user-agent|location):")


def ev_capture_lines(raw, most=100_000):
    """What a player looks for in a packet capture: who talked to whom, who tried many ports, and the plain-text lines
    of sign-ins, transfers and requests. Reads IPv4 and IPv6 over Ethernet, loopback, raw and Linux "any" captures."""
    pairs, ports, logins, requests, n = collections.Counter(), {}, [], [], 0
    for link, p in pcap_packets(raw):
        n += 1
        if n > most:
            break
        if link == 1:
            off = 18 if p[12:14] == b"\x81\x00" else 14
        else:
            off = {0: 4, 108: 4, 113: 16, 276: 20}.get(link, 0)
        ip = p[off:]
        if len(ip) < 20 or ip[0] >> 4 not in (4, 6):
            continue
        if ip[0] >> 4 == 4:
            proto, src, dst, l4 = ip[9], socket.inet_ntop(socket.AF_INET, ip[12:16]), socket.inet_ntop(socket.AF_INET, ip[16:20]), ip[(ip[0] & 15) * 4:]
        elif len(ip) >= 40:
            proto, src, dst, l4 = ip[6], socket.inet_ntop(socket.AF_INET6, ip[8:24]), socket.inet_ntop(socket.AF_INET6, ip[24:40]), ip[40:]
        else:
            continue
        if proto not in (6, 17) or len(l4) < 8:
            pairs[(src, dst, {1: "icmp", 58: "icmp6"}.get(proto, f"protocol {proto}"))] += 1
            continue
        sp, dp = struct.unpack(">HH", l4[:4])
        # A scan is seen by its first packets, not by the answers to a client's own high ports.
        if dp < 32768 if proto == 17 else len(l4) > 13 and l4[13] & 0x12 == 2:
            ports.setdefault((src, dst), set()).add(dp)
        pairs[(src, dst, "tcp" if proto == 6 else "udp")] += 1
        body = l4[(l4[12] >> 4) * 4:] if proto == 6 and len(l4) >= 20 else l4[8:]
        for line in body[:4000].split(b"\n")[:40]:
            # two lists: a browser's many requests must not push out the one sign-in
            rows, cap = (logins, 25) if PCAP_LOGIN.match(line.strip()) else (requests, 10) if PCAP_REQUEST.match(line.strip()) else ([], 0)
            row = f"{src}:{sp} > {dst}:{dp}  " + "".join(chr(c) if 32 <= c < 127 else "." for c in line.strip()[:160])
            if len(rows) < cap and row not in rows:
                rows.append(row)
    out = [f"packets read: {n}"] + [f"  {c:>7} packets  {s} > {d}  {k}" for (s, d, k), c in pairs.most_common(12)]
    out += [f"  {s} tried {len(v)} ports of {d}" + (": " + ", ".join(map(str, sorted(v)[:12])) if len(v) <= 12 else "")
            for (s, d), v in sorted(ports.items(), key=lambda x: -len(x[1]))[:6] if len(v) >= 3]
    for what, rows in (("sign-ins and transfers in plain text:", logins), ("first requests:", requests)):
        out += [what] + ["  " + l for l in rows] if rows else []
    return out


def ev_document_lines(path):
    """Author, title and dates of an office document (docProps/core.xml; meta.xml of OpenDocument)."""
    import zipfile
    out = []
    try:
        with zipfile.ZipFile(path) as z:
            for n in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
                if n in z.namelist() and z.getinfo(n).file_size < 1_000_000:
                    t = z.read(n).decode("utf-8", "replace")
                    for k, v in re.findall(r"<(?:[\w-]+:)?(creator|initial-creator|lastModifiedBy|title|subject|description|keywords?|created|modified|creation-date|"
                                           r"date|Company|Manager)\b[^>]*>([^<]+)<", t):
                        out.append(f"{n}: {k} = {html.unescape(v)[:200]}")
    except Exception:  # a damaged or locked document: its sums and strings are still shown
        pass
    return out


def ev_binary_lines(path, raw):
    out = [f"type: {sh(['file', '-b', path], 15).strip() or 'unknown (no file command)'}"]
    h256, h5, size = hashlib.sha256(), hashlib.md5(), 0
    with open(path, "rb") as f:
        while size < 512_000_000:
            c = f.read(1 << 20)
            if not c:
                break
            h256.update(c), h5.update(c)
            size += len(c)
    if path.endswith((".gz", ".bz2", ".xz", ".zst")):
        out.append(f"(sums of the compressed file; {len(raw)} bytes inside)")
    out += [f"sha256 {h256.hexdigest()}", f"md5 {h5.hexdigest()}"]
    if raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"):
        try:
            return out + ev_capture_lines(raw)  # strings of a capture are its first web requests, never the clue
        except (struct.error, IndexError, ValueError) as e:
            out.append(f"(the capture could not be read to its end: {e})")
    if raw[:4] == b"PK\x03\x04":
        out += ev_document_lines(path)
    out.append("strings -n 6 (first ones):")
    out += ["  " + s.decode("latin-1") for s in re.findall(rb"[\x20-\x7e\t]{6,}", raw[:1_000_000])[:25]]
    out.append("hex (first 128 bytes):")
    for i in range(0, min(len(raw), 128), 16):
        ch = raw[i:i + 16]
        out.append(f"  {i:08x}  {ch.hex(' '):<47}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in ch)}")
    return out


def ev_sqlite_lines_ro(path, newest=5):
    """ev_sqlite_lines by SqliteRO, for a Python without its sqlite3 module."""
    r = SqliteRO(path)
    t = r.tables()
    out, empty = ["tables: " + ", ".join(sorted(t))], []
    for tb in sorted(t)[:20]:
        try:
            rows = list(r.rows(tb))
        except (ValueError, IndexError, KeyError) as e:
            out.append(f"[{tb}] could not be read: {e}")
            continue
        if not rows:
            empty.append(tb)
            continue
        cols = t[tb][1]
        out.append(f"[{tb}] {len(rows)} row(s), newest first; columns: {', '.join(cols)}")
        for d in rows[::-1][:newest]:
            out.append("  " + " | ".join((repr(d[c])[:100] if isinstance(d[c], bytes) else str(d[c])[:100]) for c in cols))
    if empty:
        out.append("empty tables: " + ", ".join(empty))
    return out


def ev_sqlite_lines(path, newest=5):
    """Table names and the newest rows of each table, read from a temporary copy (read-only; a lock is not touched)."""
    try:
        import sqlite3
    except ImportError:
        return ev_sqlite_lines_ro(path, newest)
    import tempfile
    out = []
    with tempfile.TemporaryDirectory() as t:
        c = os.path.join(t, "copy.sqlite")
        shutil.copyfile(path, c)
        for ext in ("-wal", "-shm"):
            if os.path.exists(path + ext):
                shutil.copyfile(path + ext, c + ext)
        con = sqlite3.connect(f"file:{c}?mode=ro", uri=True, timeout=5)
        try:
            tables = [r[0] for r in con.execute("select name from sqlite_master where type='table' order by name")]
            out.append("tables: " + ", ".join(tables))
            empty = []
            for tb in tables[:20]:
                qt = '"' + tb.replace('"', '""') + '"'
                try:
                    n = con.execute(f"select count(*) from {qt}").fetchone()[0]
                except sqlite3.Error as e:
                    out.append(f"[{tb}] could not be read: {e}")
                    continue
                if not n:
                    empty.append(tb)
                    continue
                cols = [r[1] for r in con.execute(f"pragma table_info({qt})")]
                try:
                    rows = con.execute(f"select * from {qt} order by rowid desc limit {newest}").fetchall()
                except sqlite3.Error:
                    rows = con.execute(f"select * from {qt} limit {newest}").fetchall()
                out.append(f"[{tb}] {n} row(s), newest first; columns: {', '.join(cols)}")
                for r in rows:
                    out.append("  " + " | ".join((repr(v)[:100] if isinstance(v, bytes) else str(v)[:100]) for v in r))
            if empty:
                out.append("empty tables: " + ", ".join(empty))
        finally:
            con.close()
    return out


def ev_mail_lines(text, limit=10):
    """Messages of an mbox or one message file: decoded headers (RFC 2047) and body parts (base64, quoted-printable)."""
    import email
    from email.header import decode_header, make_header
    out = []
    chunks = re.split(r"(?m)^From (?=\S)", text) if text.startswith("From ") else [text]
    msgs = []
    for i, raw in enumerate(chunks):
        if text.startswith("From ") and i == 0:
            continue
        if text.startswith("From "):
            raw = raw.split("\n", 1)[1] if "\n" in raw else ""
        if raw.strip():
            msgs.append(raw)
    out.append(f"{len(msgs)} message(s)")
    for k, raw in enumerate(msgs[-limit:], 1):
        m = email.message_from_string(raw)
        out.append(f"== message {k}")
        # every header in its order (Received, X-Originating-IP, Message-ID: questions ask for them), the MIME ones left out
        for h, v in list(m.items())[:40]:
            if h.lower() in ("mime-version", "content-type", "content-transfer-encoding"):
                continue
            try:
                v = str(make_header(decode_header(v)))
            except Exception:
                pass
            out.append(f"{h}: {' '.join(str(v).split())}")
        for part in m.walk():
            if part.is_multipart():
                continue
            fn = part.get_filename()
            b = part.get_payload(decode=True) or b""
            ctype = part.get_content_type()
            if fn:
                try:
                    fn = str(make_header(decode_header(fn)))
                except Exception:
                    pass
                out.append(f"attachment {fn} ({ctype}, {len(b)} bytes, sha256 {hashlib.sha256(b).hexdigest()[:16]}...)")
            if ctype.startswith("text/") or (fn and not ev_is_binary(b)):
                body = b.decode(part.get_content_charset() or "utf-8", errors="replace")
                out += ["  " + l for l in body.splitlines()[:20] if l.strip()]
    return out


def ev_file(what, path, strip=False, keep="head", transform=None):
    """Blocks for one file: metadata, then text, a binary summary, SQLite tables or decoded mail."""
    if ev_skipped(path):
        return []
    head = [ev_meta(path)] + ev_xattrs(path)
    why = ev_secret(path)
    if why:
        return [ev_block(what, path, head=head + [f"(not printed: {why})"])]
    if os.path.isdir(path):
        return ev_folder(what, path)
    if not os.path.isfile(path):
        return [ev_block(what, path, head=head + ["(not a regular file)"])]
    raw = ev_raw(path)
    if raw.startswith(b"SQLite format 3\0"):
        return [ev_block(what + ", SQLite database", path, ev_sqlite_lines(path), head,
                         see=f"sudo sqlite3 -readonly {ev_q(path)} .tables")]
    if b"PRIVATE KEY-----" in raw[:65536]:
        return [ev_block(what, path, head=head + ["(not printed: private key)"])]
    if ev_is_binary(raw):
        return [ev_block(what + ", not text", path, ev_binary_lines(path, raw), head,
                         see=f"sudo strings -n 6 {ev_q(path)} | less")]
    text = raw.decode(errors="replace")
    if ev_is_mail(raw, path):
        return [ev_block(what + ", mail", path, ev_mail_lines(text), head, see=ev_see(path))]
    lines = text.splitlines()
    if any(len(l) > EV_LINE_CHARS for l in lines) and text.lstrip()[:1] in "{[":
        # Browser and app settings are often one long JSON line: indented, every key and value fits the line limit.
        try:
            lines = json.dumps(json.loads(text), indent=1, ensure_ascii=False).splitlines()
            head.append("(JSON on long lines, shown indented)")
        except ValueError:
            pass
    if transform:
        lines = transform(lines)
    if strip:
        n = len(lines)
        lines = ev_strip(lines)
        if n > len(lines):
            head.append(f"({n - len(lines)} comment and blank lines left out)")
    if not lines:
        head.append("(empty)" if not raw else "(nothing but comments)")
    dec = ev_decodings("\n".join(lines))
    return [ev_block(what, path, lines, head, (["decoded:"] + ["  " + d for d in dec]) if dec else [], ev_see(path), keep)]


def ev_folder(what, path, max_files=8, small=16384):
    """A folder: its listing, then its small text files."""
    if ev_skipped(path):
        return []
    import stat as st_mod
    rows, files = [], []
    try:
        names = sorted(os.listdir(path))
    except OSError as e:
        return [ev_block(what, path, head=[ev_meta(path), f"(cannot list: {e})"])]
    for n in names:
        p = os.path.join(path, n)
        if ev_skipped(p):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        try:
            own = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            own = str(st.st_uid)
        rows.append(f"{st_mod.filemode(st.st_mode)} {own:<10} {st.st_size:>9}  {ev_when(st.st_mtime)}  {n}")
        if st_mod.S_ISREG(st.st_mode) and st.st_size <= small:
            files.append((st.st_mtime, p))
    out = [ev_block(what + ", folder", path, rows, [ev_meta(path), f"{len(rows)} entries"], see=f"sudo ls -la {ev_q(path)}")]
    files.sort(reverse=True)
    for _t, p in files[:max_files]:
        out += ev_file(f"file in {os.path.basename(path.rstrip('/')) or '/'}", p)
    if len(files) > max_files:
        out.append(ev_block("more small files not shown", path, [os.path.basename(p) for _t, p in files[max_files:]]))
    return out


def ev_walk(top, seconds, max_depth=12):
    """os.walk below top, time-boxed, never into skipped or cache folders. Yields (dirpath, dirnames, filenames)."""
    end = time.time() + seconds
    base = top.rstrip("/").count("/")
    for dp, dns, fns in os.walk(top):
        if time.time() > end:
            return
        dns[:] = [d for d in dns if d not in EV_SKIP_DIRS and not ev_skipped(os.path.join(dp, d))
                  and not (d == "objects" and dp.endswith(".git")) and dp.count("/") - base < max_depth]
        yield dp, dns, fns


def ev_index():
    """basename (lower case) -> paths, for files and folders under EV_SEARCH_ROOTS; built once, time-boxed."""
    if "index" in EV_CACHE:
        return EV_CACHE["index"]
    idx, done, n = collections.defaultdict(list), set(), 0
    end = time.time() + EV_INDEX_SECONDS
    for r in EV_SEARCH_ROOTS:
        rr = os.path.realpath(r)
        if rr in done or not os.path.isdir(r) or ev_skipped(r):
            continue
        done.add(rr)
        for dp, dns, fns in ev_walk(r, max(0, end - time.time())):
            for f in fns + dns:
                idx[f.lower()].append(os.path.join(dp, f))
                n += 1
            if n > 600_000:
                break
    EV_CACHE["index"] = idx
    EV_CACHE["index_complete"] = time.time() < end
    return idx


# ---- rule 1: files and folders the question names
EV_PATH_RE = re.compile(r"(?<![\w.:/~])(/[\w.@+%\-/*?\[\]]+)")
EV_TILDE_RE = re.compile(r"~([a-z_][\w.-]*)?(/[\w.@+%\-/*?]*)")
EV_BARE_RE = re.compile(r"(?<![\w/~.@-])(\.?[A-Za-z0-9_][\w+-]*(?:\.[\w+-]+)*)")


def ev_bare_names(q):
    """File names written without a folder: "authorized_keys", ".pgpass", "hosts.yml", "grafana.ini"."""
    out = []
    toks = [t.rstrip(".,;:!?)('\"").lstrip("('\"") for t in EV_BARE_RE.findall(q)]
    toks += [t for t in re.findall(r"[\"'`“”‘’]([^\"'`“”‘’\s/]{2,80})[\"'`“”‘’]", q)]
    for t in toks:
        if not t or t in out or len(t) < 3 or len(t) > 80 or "@" in t:
            continue
        if re.fullmatch(r"[\d.:]+|v?\d+(\.\d+)+|[a-z]\.[a-z]|e\.g|i\.e|etc", t, re.I):
            continue
        if not (t.startswith(".") and len(t) > 2 or "_" in t.strip("_") or re.search(r"\w\.\w", t)):
            continue
        out.append(t)
    return out[:12]


def ev_named_paths(q):
    """(what, path) for every file or folder the question names."""
    out = []
    for m in EV_PATH_RE.finditer(q):
        p = m.group(1).rstrip(".,;:)?")  # "... in /srv/x.db?": the question mark is the sentence's
        if ev_skipped(p):
            continue
        if re.search(r"[*?\[]", p):
            out += [("file the question names", g) for g in sorted(glob.glob(p))[:20] if not ev_skipped(g)]
        elif os.path.lexists(p):
            out.append(("file the question names", p))
    for m in EV_TILDE_RE.finditer(q):
        user, rest = m.group(1), m.group(2).rstrip(".,;:)?")
        homes = []
        if user:
            homes = [pw.pw_dir for pw in ev_users() if pw.pw_name == user]
        else:
            homes = home_dirs()
        for h in homes:
            p = h.rstrip("/") + rest
            if ev_skipped(p):
                continue
            for g in (sorted(glob.glob(p))[:20] if re.search(r"[*?\[]", p) else [p] if os.path.lexists(p) else []):
                out.append(("file the question names", g))
    for name in ev_bare_names(q):
        hits = [p for p in ev_index().get(name.lower(), []) if not ev_skipped(p)]
        for p in hits[:6]:
            out.append((f"\"{name}\" found by name", p))
        if len(hits) > 6:
            out.append((f"more files named \"{name}\" (not shown)", "; ".join(hits[6:20])))
    return out


# ---- rule 2: accounts the question names
def ev_named_accounts(q):
    words = set(re.findall(r"[a-z_][a-z0-9_.-]*", q.lower()))
    named = set(re.findall(r"\b([a-z_][a-z0-9_-]*)(?:'s\b|’s\b|\s+account\b|\s+user\b)", q.lower()))
    named |= set(re.findall(r"\b(?:account|user)\s+([a-z_][a-z0-9_-]*)\b", q.lower()))
    out = []
    for pw in ev_users():
        n = pw.pw_name.lower()
        regular = 1000 <= pw.pw_uid < 60000 and n not in ("nobody", "nfsnobody")
        if (n in words and regular) or n in named:
            if pw.pw_name not in [o.pw_name for o in out]:
                out.append(pw)
    return out[:4]


def ev_history_lines(lines):
    """Shell history with the times converted: bash/tcsh/csh "#EPOCH" and "#+EPOCH", zsh ": EPOCH:SECONDS;cmd"."""
    out = []
    for l in lines:
        m = re.match(r"#\+?(\d{9,11})\s*$", l)
        if m:
            out.append(f"# {ev_when(int(m.group(1)))}")
            continue
        m = re.match(r":\s*(\d{9,11}):(\d+);(.*)$", l)
        if m:
            out.append(f"[{ev_when(int(m.group(1)))}, {m.group(2)} s] {m.group(3)}")
            continue
        out.append(l)
    return out


def ev_skel_lines(name):
    for d in EV_SKEL_DIRS:
        for n in (name, "dot" + name):
            try:
                return set(l.strip() for l in open(os.path.join(d, n), errors="replace").read().splitlines())
            except OSError:
                pass
    return set()


def ev_git_repos(home, seconds=5):
    out = []
    for dp, dns, fns in ev_walk(home, seconds, max_depth=5):
        if ".git" in dns and os.path.isfile(os.path.join(dp, ".git", "HEAD")):
            out.append(dp)
        if len(out) >= 4:
            break
    return out


def ev_git(repo):
    gd = os.path.join(repo, ".git")
    out = ev_file("git config", os.path.join(gd, "config"), strip=True)
    # A repo's own config is read when git runs in it, as root here: none of its settings may start a program
    # (signature checks, fsmonitor, hooks, external diff and textconv drivers), and no other config is read.
    # No fetch either: a repo claiming to be a partial clone would fetch a missing object through its own
    # remote.*.uploadpack (GIT_NO_LAZY_FETCH, and GIT_ALLOW_PROTOCOL=none for git builds without it).
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_PAGER="cat", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_EXTERNAL_DIFF="", GIT_ASKPASS="/bin/false", SSH_ASKPASS="/bin/false",
               GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="none")
    safe = ["-c", "safe.directory=*", "-c", "log.showSignature=false", "-c", "gpg.program=/bin/false",
            "-c", "gpg.ssh.program=/bin/false", "-c", "gpg.x509.program=/bin/false", "-c", "core.fsmonitor=false",
            "-c", "core.hooksPath=/dev/null", "-c", "diff.external=", "-c", "core.pager=cat"]
    git = which("git")
    for what, args in (("git reflog", ["reflog", "--no-show-signature", "--date=iso", "-n", "60"]),
                       ("git log, all branches", ["log", "--no-show-signature", "--no-ext-diff", "--no-textconv", "--all", "--date=iso",
                                                    "--stat", "-n", "10"])):
        text = ""
        if git:
            try:
                r = subprocess.run([git] + safe + ["-C", repo] + args, capture_output=True, text=True, errors="replace",
                                   timeout=20, env=env)
                text = r.stdout
            except Exception:
                text = ""
        if not text and what == "git reflog":  # no git program: the reflog files themselves, times converted
            rows = []
            for lf in [os.path.join(gd, "logs", "HEAD")] + glob.glob(os.path.join(gd, "logs", "refs", "*", "*")):
                try:
                    for l in open(lf, errors="replace").read().splitlines():
                        m = re.match(r"(\w+) (\w+) (.*?) <[^>]*> (\d+) ([+-]\d{4})\t(.*)", l)
                        rows.append(f"{os.path.relpath(lf, gd)}: {m.group(2)[:10]} {ev_when(int(m.group(4)))} {m.group(3)}: {m.group(6)}"
                                    if m else l)
                except OSError:
                    pass
            text = "\n".join(rows)
        if text:
            out.append(ev_block(what, repo, text.splitlines(), see=f"sudo git -c safe.directory='*' -C {ev_q(repo)} {' '.join(args[:1])} | less"))
    for h in sorted(glob.glob(os.path.join(gd, "hooks", "*"))):
        if not h.endswith(".sample"):
            out += ev_file("git hook", h)
    return out


def ev_recent(home, n=25, seconds=5):
    files = []
    for dp, dns, fns in ev_walk(home, seconds, max_depth=8):
        dns[:] = [d for d in dns if d != ".git"]  # git repositories have their own block
        for f in fns:
            if f.startswith("Forensics Question"):
                continue
            p = os.path.join(dp, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            files.append((st.st_mtime, st.st_size, p))
        if len(files) > 50_000:
            break
    files.sort(reverse=True)
    return [f"{ev_when(t)}  {s:>9}  {p}" for t, s, p in files[:n]]


def ev_changed_home_files(home, n=6, limit=64 * 1024):
    """The newest small files of a home that changed after the account was made (its skeleton files' time), for their
    contents: a planted settings file (.curlrc, an online-accounts file) is in the listing but needs to be read.
    Files another block of the account already prints (histories, start-up files, mail, browser databases) are left out."""
    covered = set(HIST_NAMES) | {".tcsh_history", ".csh_history"} | set(EV_PROG_HIST) | set(EV_START_FILES)
    # The oldest skeleton copy dates the account: a start-up file an image edited later must not move that date.
    ts = []
    for f in (".bashrc", ".profile", ".bash_logout", ".cshrc", ".shrc"):
        try:
            ts.append(os.lstat(os.path.join(home, f)).st_mtime)
        except OSError:
            pass
    base = min(ts) if ts else 0
    # The account's own copies of the skeleton (/etc/skel, FreeBSD's /usr/share/skel/dot.NAME) are not notes; a file an
    # image wrote seconds after the account was made is (the old 60 s margin left such notes out).
    skel = set()
    for d in ("/etc/skel", "/usr/share/skel"):
        for dp, _, fns in os.walk(d):
            for f in fns:
                r = os.path.relpath(os.path.join(dp, f), d)
                skel.add("." + r[4:] if r.startswith("dot.") else r)
    out = []
    for dp, dns, fns in ev_walk(home, 5, max_depth=8):
        dns[:] = [x for x in dns if x != ".git" and not (dp == home and x in ("Maildir", "Mail"))]
        for f in fns:
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, home)
            if f.startswith("Forensics Question") or rel in covered or f.endswith((".sqlite", ".sqlite-wal", ".db")):
                continue
            if "/autostart/" in p or "/systemd/user/" in p:
                continue
            # The desktop session's own runtime and cache files, and the practice desktop's README and score files.
            # PulseAudio's runtime files sit next to its settings: default.pa, client.conf and daemon.conf are read.
            if re.search(r"(^|/)(\.cache|\.local/state|\.config/(ibus|dconf)|\.gnupg)/", rel) or \
               (re.search(r"(^|/)\.config/pulse/", rel) and not re.search(r"\.(pa|conf)$", f)) or \
               f in (".xsession-errors", ".xsession-errors.old", "recently-used.xbel", ".Xauthority", ".ICEauthority",
                     ".sudo_as_admin_successful") or re.match(r"Desktop/(README|ScoreReport)", rel):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not os.path.isfile(p) or os.path.islink(p) or st.st_size > limit or st.st_size == 0:
                continue
            if rel in skel or (base and st.st_mtime <= base + 1):
                continue
            out.append((st.st_mtime, p))
    out.sort(reverse=True)
    return [p for _, p in out[:n]]


def ev_browser_rows_ro(db, n=30):
    """ev_browser_rows by SqliteRO: every visit with its page (Firefox), or each page's last visit (Chromium)."""
    r = SqliteRO(db)
    if db.endswith("places.sqlite"):
        pages = {d["id"]: d for d in r.rows("moz_places")}
        try:
            rows = [((v.get("visit_date") or 0) // 1000000, pages[v["place_id"]]["url"], pages[v["place_id"]].get("title"))
                    for v in r.rows("moz_historyvisits") if v.get("place_id") in pages]
        except KeyError:
            rows = []
        if not rows:
            rows = [((d.get("last_visit_date") or 0) // 1000000, d["url"], d.get("title")) for d in pages.values()]
    else:
        rows = [((d.get("last_visit_time") or 0) // 1000000 - 11644473600, d["url"], d.get("title")) for d in r.rows("urls")]
    rows.sort(key=lambda x: x[0] or 0, reverse=True)
    return [f"{ev_when(x[0]) if x[0] else '-'}  {x[1]}  {x[2] or ''}" for x in rows[:n]]


def ev_browser_rows(db, n=30):
    try:
        import sqlite3
    except ImportError:
        return ev_browser_rows_ro(db, n)
    import tempfile
    if db.endswith("places.sqlite"):
        sql = ("select v.visit_date/1000000, p.url, p.title from moz_historyvisits v join moz_places p on p.id = v.place_id "
               f"order by v.visit_date desc limit {n}")
        alt = f"select last_visit_date/1000000, url, title from moz_places order by last_visit_date desc limit {n}"
    else:
        sql = f"select last_visit_time/1000000 - 11644473600, url, title from urls order by last_visit_time desc limit {n}"
        alt = sql
    with tempfile.TemporaryDirectory() as t:
        c = os.path.join(t, "h.sqlite")
        shutil.copyfile(db, c)
        for ext in ("-wal", "-shm"):
            if os.path.exists(db + ext):
                shutil.copyfile(db + ext, c + ext)
        con = sqlite3.connect(f"file:{c}?mode=ro", uri=True, timeout=5)
        try:
            try:
                rows = con.execute(sql).fetchall()
            except sqlite3.Error:
                rows = con.execute(alt).fetchall()
        finally:
            con.close()
    return [f"{ev_when(r[0]) if r[0] else '-'}  {r[1]}  {r[2] or ''}" for r in rows]


def ev_dot_folders(home, names):
    out = []
    for nm in names:
        for p in (f".{nm}", f".config/{nm}", f".local/share/{nm}", nm if nm.startswith(".") else None):
            if p and os.path.isdir(os.path.join(home, p)):
                out.append(os.path.join(home, p))
    return sorted(set(out))


def ev_account_facts(pw):
    """The account itself: passwd entry, groups, expiry and password dates (never the hash), last sign-ins."""
    u = pw.pw_name
    rows = [f"user {u}  UID {pw.pw_uid}  GID {pw.pw_gid}  full name {pw.pw_gecos or '-'}  home {pw.pw_dir}  shell {pw.pw_shell or '-'}"]
    try:
        prim = grp.getgrgid(pw.pw_gid).gr_name
    except KeyError:
        prim = str(pw.pw_gid)
    rows.append(f"primary group {prim}; member of: " + (", ".join(sorted(g.gr_name for g in grp.getgrall() if u in g.gr_mem)) or "no other group"))
    if FREEBSD:
        try:  # name:hash:uid:gid:class:change:expire:... - only the class and the two dates
            f = next(l.split(":") for l in open("/etc/master.passwd", errors="replace") if l.startswith(u + ":"))
            rows += [f"login class {f[4] or '-'}"] + [f"{k} {ev_when(int(v))}" for k, v in (("password change due", f[5]), ("account expires", f[6])) if v.isdigit() and v != "0"]
        except (OSError, StopIteration, IndexError):
            pass
    else:
        rows += sh(["chage", "-l", u], 10).strip().splitlines()
    rows += ["last: " + l for l in sh(["last", "-n", "5", u] if not FREEBSD else ["last", "-n5", u], 10).splitlines() if l.startswith(u[:8])]
    return rows


ACCOUNT_LOG_RE = re.compile(r"\b(useradd|userdel|usermod|groupadd|groupdel|groupmod|adduser|deluser|gpasswd|chage|chsh|chfn|passwd|pw)\b(\[\d+\])?[:\s]")


def ev_account_changes():
    """Log lines of accounts and groups made, changed or removed (rotated logs and the journal too), and of sudo running such a tool."""
    rows = []
    for g in ("auth.log*", "secure*", "userlog*"):
        for f in sorted(glob.glob(os.path.join(EV_LOG_DIR, g)), key=os.path.getmtime):
            if ev_skipped(f) or not os.path.isfile(f):
                continue
            try:
                rows += [f"{os.path.basename(f)}: {l}" for l in ev_raw(f).decode(errors="replace").splitlines()
                         if ACCOUNT_LOG_RE.search(l) or g == "userlog*"]
            except Exception as e:
                rows.append(f"{os.path.basename(f)}: could not be read: {e}")
    if not rows:
        rows = ["journal: " + l for l in journal("_COMM=useradd _COMM=userdel _COMM=usermod _COMM=groupadd _COMM=groupdel _COMM=passwd _COMM=sudo").splitlines()
                if ACCOUNT_LOG_RE.search(l)]
    return rows


def ev_account(pw, progs, qwords):
    """Thunks (what, path, producer) for one account."""
    u, h = pw.pw_name, pw.pw_dir
    items = [(f"account {u}", u, lambda: [ev_block(f"account {u}", "passwd, groups, expiry", ev_account_facts(pw))])]
    for n in HIST_NAMES + (".tcsh_history", ".csh_history"):
        p = os.path.join(h, n)
        if os.path.isfile(p):
            items.append((f"shell history of {u}", p, lambda p=p: ev_file(f"shell history of {u}", p, keep="tail", transform=ev_history_lines)))
    for n in EV_PROG_HIST:
        p = os.path.join(h, n)
        if os.path.isfile(p):
            items.append((f"program history of {u}", p, lambda p=p: ev_file(f"program history of {u}", p, keep="tail")))
    mail = [os.path.join(d, u) for d in EV_MAIL_DIRS] + [os.path.join(h, "mbox"), os.path.join(h, "Mail", "inbox")]
    for md in [os.path.join(h, "Maildir")] + glob.glob(os.path.join(h, "Maildir", ".*")):
        for sub in ("new", "cur"):
            mail += sorted(glob.glob(os.path.join(md, sub, "*")))[-10:]
    for p in mail:
        if os.path.isfile(p):
            items.append((f"mail of {u}", p, lambda p=p: ev_file(f"mail of {u}", p)))
    for d in EV_CRON_DIRS:
        p = os.path.join(d, u)
        if os.path.isfile(p):
            items.append((f"crontab of {u}", p, lambda p=p: ev_file(f"crontab of {u}", p)))
    for p in sorted(glob.glob(os.path.join(h, ".config", "autostart", "*")) + glob.glob(os.path.join(h, ".config", "systemd", "user", "*"))):
        items.append((f"autostart entry of {u}", p, lambda p=p: ev_file(f"autostart entry of {u}", p, strip=True)))
    for n in EV_START_FILES:
        p = os.path.join(h, n)
        if os.path.isfile(p):
            def start(p=p, n=n):
                skel = ev_skel_lines(n)
                b = ev_file(f"start-up file of {u}" + (", lines not in the skeleton copy" if skel else ""), p, strip=True,
                            transform=(lambda ls: [l for l in ls if l.strip() not in skel]) if skel else None)
                return [x for x in b if x["body"] or not skel]
            items.append((f"start-up file of {u}", p, start))
    items.append((f"git repositories of {u}", h, lambda: [b for r in ev_git_repos(h) for b in ev_git(r)]))
    items.append((f"newest files in the home of {u}", h, lambda: [ev_block(f"newest files in the home of {u}", h, ev_recent(h),
                                                                           see=f"sudo find {ev_q(h)} -type f -mmin -1440 -ls")]))
    for p in ev_changed_home_files(h):
        items.append((f"file in the home of {u}, changed after the account was made", p,
                      lambda p=p: ev_file(f"file in the home of {u}, changed after the account was made", p)))
    for db in browser_dbs(h):
        items.append((f"browser history of {u}", db, lambda db=db: [ev_block(f"browser history of {u}, newest first", db, ev_browser_rows(db),
                                                                             [ev_meta(db)], see=f"sudo sqlite3 -readonly {ev_q(db)} .tables")]))
    for d in ev_dot_folders(h, list(progs) + list(qwords)):
        items.append((f"program folder in the home of {u}", d, lambda d=d: ev_folder(f"program folder of {u}", d)))
    return items


# ---- rule 3: programs and services the question names
def ev_known_names():
    """Names of installed packages, systemd units, rc.d scripts and configuration folders."""
    if "known" in EV_CACHE:
        return EV_CACHE["known"]
    names = set()
    if FREEBSD:
        names |= set(sh(["pkg", "query", "%n"], 30).split())
    else:
        names |= set(sh(["dpkg-query", "-W", "-f=${Package}\n"], 30).split())
    for d in unit_dirs():
        for f in glob.glob(os.path.join(d, "*")):
            m = re.match(r"([\w.+-]+?)@?\.(service|socket|timer|path)$", os.path.basename(f))
            if m:
                names.add(m.group(1))
    for d in EV_RCD_DIRS:
        names |= set(os.listdir(d)) if os.path.isdir(d) else set()
    for d in EV_CONF_DIRS:
        if os.path.isdir(d) and not ev_skipped(d):
            for f in os.listdir(d):
                names.add(re.sub(r"\.(conf|d|cfg|ini|yml|yaml)$", "", f))
    names = {n.lower() for n in names if len(n) >= 3}
    EV_CACHE["known"] = names
    return names


# Words that are one part of many system names (systemd-journal-flush, network-manager): never a program by themselves.
EV_PART_STOP = {"journal", "system", "systemd", "server", "service", "daemon", "config", "update", "login", "session",
                "network", "manager", "remote", "common", "client", "utils", "tools", "files", "agent", "local", "users"}
# A phrase that names a kind of program rather than one: the installed programs of that kind.
EV_KIND_PHRASES = [(r"\bname ?servers?\b|\bdns (server|resolver)\b|\bresolver\b|\brecursor\b",
                    ["pdns-recursor", "pdns-server", "bind9", "named", "unbound", "dnsmasq", "knot-resolver", "nsd"]),
                   (r"\bmail ?servers?\b|\bmail transfer\b|\bMTA\b|\bsmtp server\b|\brelay\w*\b.{0,40}\bmail\b",
                    ["opensmtpd", "postfix", "exim4", "exim", "sendmail", "dma", "nullmailer"])]
# Mail alias tables: "every message sent to <address> is handed to a program" is answered in one of these.
EV_ALIAS_FILES = ["/etc/aliases", "/etc/mail/aliases", "/usr/local/etc/mail/aliases", "/etc/postfix/virtual",
                  "/usr/local/etc/postfix/virtual", "/etc/smtpd/aliases", "/usr/local/etc/mail/virtuals"]
# Rotated logs: "an older, compressed log" that names no program by a word of its own (a device or a site's tool).
EV_ROTATED_GLOBS = ["/var/log/*.gz", "/var/log/*.bz2", "/var/log/*.xz", "/var/log/*.0", "/var/log/*.1",
                    "/var/log/*/*.gz", "/var/log/*/*.bz2", "/var/log/*/*.xz", "/var/log/*/*.1"]


def ev_named_programs(q, limit=6):
    known = ev_known_names()
    out = []
    for w in re.findall(r"[a-z0-9][a-z0-9_+.-]*[a-z0-9]", q.lower()):
        if len(w) < 3 or w in EV_STOP or re.fullmatch(r"[\d.]+", w):
            continue
        # The name in the question, a known alias, a version digit (exim -> exim4, php -> php8), a daemon "d".
        digit = next((n for n in sorted(known) if re.fullmatch(re.escape(w) + r"\d", n)), None)
        # A word that is one part of exactly one known name ("recursor" -> pdns-recursor, "radicale" stays itself).
        parts = [n for n in sorted(known) if len(w) >= 5 and w in n.split("-") and n != w] if w not in known and w not in EV_PART_STOP else []
        part = parts[0] if len(parts) == 1 else None
        for c in (w, EV_ALIASES.get(w), digit, w + "d", w[:-1] if w.endswith("d") else None, part):
            if c and c in known and c not in EV_STOP and not EV_SKIP_RE.search(c):
                if c not in out:
                    out.append(c)
                break
        if len(out) >= limit:
            break
    for rx, names in EV_KIND_PHRASES:
        if re.search(rx, q, re.I):
            out += [n for n in names if n in known and n not in out]
    return out


def ev_conf_files(x, limit=12):
    files, dirs = [], []
    for d in EV_CONF_DIRS:
        cands = [os.path.join(d, x), os.path.join(d, x + ".conf"), os.path.join(d, x + ".d"), os.path.join(d, "default", x)]
        cands += [os.path.join(d, e) for e in EV_CONF_EXTRA.get(x, [])]
        if d in EV_CONF_GLOB_DIRS:  # /usr/local/etc/X*: ports name their files freely (X.yml, X-server.conf)
            cands += glob.glob(os.path.join(d, x + "*"))
        for c in cands:
            if ev_skipped(c) or c in files or c in dirs:
                continue
            if os.path.isfile(c):
                files.append(c)
            elif os.path.isdir(c):
                dirs.append(c)
                for dp, _dns, fns in ev_walk(c, 3, max_depth=3):
                    files += [os.path.join(dp, f) for f in fns]
    files = [f for f in dict.fromkeys(files) if not ev_skipped(f)]
    # A link to a site file that is gone cannot be read or sized; that it is there can be the clue, so it is listed.
    dead = [f"{f} (link to {os.readlink(f)}, which does not exist)" for f in files if os.path.islink(f) and not os.path.exists(f)]
    files = [f for f in files if os.path.isfile(f)]
    big = [f for f in files if os.path.getsize(f) > 512_000]
    files = [f for f in files if f not in big]
    files.sort(key=lambda f: -os.path.getmtime(f))
    return files[:limit], dead + files[limit:] + big


def ev_log_files(x, limit=8):
    def rot(p):
        m = re.search(r"\.(\d+)(\.\w+)?$", p)
        return (int(m.group(1)) if m else -1, p)
    fs = [f for f in glob.glob(os.path.join(EV_LOG_DIR, x + "*")) + glob.glob(os.path.join(EV_LOG_DIR, x + "*", "*"))
          if os.path.isfile(f) and not ev_skipped(f)]
    fs = sorted(set(fs), key=rot)
    return fs[:limit], fs[limit:]


EV_GENERAL_LOGS = ("syslog", "messages", "daemon.log", "auth.log", "security", "maillog", "mail.log", "user.log", "kern.log", "debug")


def ev_log_matches(x, own):
    """Lines naming x in the general logs (rotated and compressed ones too) and in the journal."""
    rx = re.compile(r"\b" + re.escape(x) + r"\b", re.I)
    rows = []
    for n in EV_GENERAL_LOGS:
        for f in sorted(glob.glob(os.path.join(EV_LOG_DIR, n)) + glob.glob(os.path.join(EV_LOG_DIR, n + ".*")), reverse=True):
            if f in own or ev_skipped(f) or not os.path.isfile(f):
                continue
            try:
                rows += [f"{os.path.basename(f)}: {l}" for l in ev_raw(f).decode(errors="replace").splitlines() if rx.search(l)]
            except Exception as e:
                rows.append(f"{os.path.basename(f)}: could not be read: {e}")
    if not FREEBSD and which("journalctl"):
        j = sh(["journalctl", "-q", "--no-pager", "-o", "short-iso", "-n", "300", "-u", x, "-u", x + ".service"], 15)
        rows += ["journal: " + l for l in j.splitlines() if l.strip()]
    return rows


def ev_rc_lines(x):
    v = re.sub(r"[^\w]", "_", x)
    rows = []
    files = [f for f in EV_RC_FILES if os.path.isfile(f)]
    for d in EV_RC_DIRS:
        files += sorted(glob.glob(os.path.join(d, "*")))
    for f in files:
        try:
            for l in open(f, errors="replace").read().splitlines():
                if re.match(r"\s*" + re.escape(v) + r"_\w*\s*=", l) or os.path.basename(f) == x and l.strip() and not l.lstrip().startswith("#"):
                    rows.append(f"{f}: {l.strip()}")
        except OSError:
            pass
    return rows


def ev_program(x):
    items = []
    conf, rest = ev_conf_files(x)
    for f in conf:
        items.append((f"configuration of {x}, comments left out", f, lambda f=f: ev_file(f"configuration of {x}, comments left out", f, strip=True)))
    if rest:
        items.append((f"more configuration files of {x} (not shown)", x, lambda: [ev_block(f"more configuration files of {x} (not shown)", x, rest)]))
    for d in unit_dirs():
        for u in sorted(glob.glob(os.path.join(d, x + ".*")) + glob.glob(os.path.join(d, x + "@.*"))):
            if re.search(r"\.(service|socket|timer|path)$", u) and os.path.isfile(u):
                def unit(u=u):
                    b = ev_file(f"systemd unit of {x}", u, strip=True)
                    for l in open(u, errors="replace").read().splitlines():
                        m = re.match(r"\s*EnvironmentFile\s*=\s*-?(\S+)", l)
                        if m and os.path.isfile(m.group(1)):
                            b += ev_file(f"environment file of {x}", m.group(1), strip=True)
                    return b
                items.append((f"systemd unit of {x}", u, unit))
        for u in sorted(glob.glob(os.path.join(d, x + "*.d", "*.conf"))):
            items.append((f"systemd drop-in of {x}", u, lambda u=u: ev_file(f"systemd drop-in of {x}", u, strip=True)))
    items.append((f"rc.conf lines naming {x}", "rc.conf", lambda: [ev_block(f"rc.conf lines naming {x}", "rc.conf, rc.conf.d", r)
                                                                  for r in [ev_rc_lines(x)] if r]))
    for d in EV_RCD_DIRS:
        p = os.path.join(d, x)
        if os.path.isfile(p):
            items.append((f"rc.d script of {x}", p, lambda p=p: ev_file(f"rc.d script of {x}", p, strip=True)))
    # Its spool folder (/var/spool/X): queued messages and their logs are where a mail or print server keeps evidence.
    sp = os.path.join(EV_SPOOL_DIR, x)
    if os.path.isdir(sp) and not ev_skipped(sp):
        sfiles = []
        for dp, _dns, fns in ev_walk(sp, 3, max_depth=4):
            for f in fns:
                pth = os.path.join(dp, f)
                try:
                    st = os.lstat(pth)
                except OSError:
                    continue
                if os.path.isfile(pth) and 0 < st.st_size <= 64 * 1024 and not ev_skipped(pth):
                    sfiles.append((st.st_mtime, pth))
        sfiles.sort(reverse=True)
        for _t, f in sfiles[:6]:
            items.append((f"spool file of {x}", f, lambda f=f: ev_file(f"spool file of {x}", f)))
        if len(sfiles) > 6:
            items.append((f"more spool files of {x} (not shown)", sp, lambda: [ev_block(f"more spool files of {x} (not shown)", sp, [f for _t, f in sfiles[6:40]])]))
    own, more = ev_log_files(x)
    for f in own:
        items.append((f"log of {x}", f, lambda f=f: ev_file(f"log of {x}", f, keep="tail")))
    if more:
        items.append((f"more logs of {x} (not shown)", x, lambda: [ev_block(f"more logs of {x} (not shown)", EV_LOG_DIR, more)]))
    items.append((f"log lines naming {x}", EV_LOG_DIR, lambda: [ev_block(f"log lines naming {x}", "general logs and journal", r, keep="tail",
                                                                         see=f"sudo zgrep -iw {ev_q(x)} {EV_LOG_DIR}/syslog* {EV_LOG_DIR}/messages*")
                                                                for r in [ev_log_matches(x, own)] if r]))
    return items


def ev_listeners(q):
    """Who listens: port, process, account, program and command line; only the ports the question gives, when it gives one."""
    given = given_ports(q)
    rows = []
    for port, prog, cmd, pid in sorted(set(listeners()), key=lambda r: (int(r[0]) if r[0].isdigit() else 0, r[3])):
        if (given and port not in given) or EV_SKIP_RE.search(prog + cmd):
            continue
        exe, user = proc_facts(pid) if pid else ("", "")
        rows.append(f"port {port}  process {prog or '?'}  pid {pid or '?'}  account {user or '?'}  program {exe or '?'}  command {cmd.strip() or '?'}")
    see = "sudo sockstat -46l" if FREEBSD else "sudo ss -tulnp"
    return [ev_block("listeners on " + ("port " + ", ".join(sorted(given)) if given else "all ports"), "sockets", rows, see=see)] if rows else []


def evidence_items(q):
    """(what, path, producer) for everything the question names; discovery failures become items too."""
    items = []
    try:
        for what, p in ev_named_paths(q):
            if p.startswith("/"):
                items.append((what, p, lambda what=what, p=p: ev_file(what, p)))
            else:
                items.append((what, "", lambda what=what, p=p: [ev_block(what, "search", p.split("; "))]))
    except Exception as e:
        items.append(("files the question names", "", lambda e=e: [ev_block("files the question names", "-", head=[f"(search failed: {e})"])]))
    if not EV_CACHE.get("index_complete", True) and ev_bare_names(q):
        items.append(("name search", "", lambda: [ev_block("name search", "time box", head=[f"(the search for file names stopped after {EV_INDEX_SECONDS} s; some may be missing)"])]))
    progs = []
    try:
        progs = ev_named_programs(q)
    except Exception as e:
        items.append(("programs", "", lambda e=e: [ev_block("programs the question names", "-", head=[f"(failed: {e})"])]))
    qwords = [w for w in re.findall(r"[a-z][a-z0-9_-]{2,}", q.lower()) if w not in EV_STOP]
    try:
        accts = ev_named_accounts(q)
    except Exception as e:
        accts = []
        items.append(("accounts", "", lambda e=e: [ev_block("accounts the question names", "-", head=[f"(failed: {e})"])]))
    if re.search(r"\bports?\b|\blisten", q, re.I):
        items.append(("listening ports", "", lambda: ev_listeners(q)))
    types = file_types_in(q)
    if types and not re.search(r"^/|\s/\w", q):  # "the MP3 files", no path given: where such files are
        items.append(("files of the type asked for", "", lambda: [
            ev_block(f"{', '.join(types)} files that belong to no package, by folder", "search", [f"{d}/  {len(n)} file(s): {', '.join(n[:12])}" for d, n in found.items()])
            for found in [files_of_type(types)] if found]))
    if re.search(r"decod|base-?64|base-?32|\bhex|encoded|cipher|\brot-?\d", q, re.I):
        items.append(("text in the question, decoded", "", lambda: [ev_block("text in the question, decoded", "question", ls) for ls in [ev_decodings(q)] if ls]))
    if re.search(r"\b(users?|accounts?|groups?)\b", q, re.I) and re.search(r"\b(creat\w*|add(ed|ing)?|made|delet\w*|remov\w*|chang\w*|modif\w*|renam\w*)\b", q, re.I):
        items.append(("accounts made, changed or removed", "", lambda: [
            ev_block("accounts made, changed or removed", "sign-in log or journal", r, keep="tail", see=f"sudo zgrep -aE 'useradd|userdel|usermod' {EV_LOG_DIR}/auth.log*")
            for r in [ev_account_changes()] if r]))
    for pw in accts:
        try:
            items += ev_account(pw, progs, qwords)
        except Exception as e:
            items.append((f"account {pw.pw_name}", pw.pw_dir, lambda e=e, pw=pw: [ev_block(f"account {pw.pw_name}", pw.pw_dir, head=[f"(failed: {e})"])]))
    if not accts and progs:  # no account named: the named programs' folders in every home
        for h in home_dirs():
            for d in ev_dot_folders(h, progs):
                items.append((f"program folder in {h}", d, lambda d=d, h=h: ev_folder(f"program folder in {h}", d)))
    for x in progs:
        try:
            items += ev_program(x)
        except Exception as e:
            items.append((f"program {x}", x, lambda e=e, x=x: [ev_block(f"program {x}", x, head=[f"(failed: {e})"])]))
    if re.search(r"\b(mail|message|e-?mail)s?\b.{0,80}\baddress\b|\baddress\b.{0,80}\b(handed|piped|delivered|forwarded) to\b|\baliases?\b", q, re.I):
        for f in EV_ALIAS_FILES:
            if os.path.isfile(f) and not ev_skipped(f):
                items.append(("mail aliases", f, lambda f=f: ev_file("mail aliases, comments left out", f, strip=True)))
    if re.search(r"\b(older|previous|compressed|rotated|archived)\b.{0,30}\blogs?\b", q, re.I):
        own = {p for _w, p, _f in items if p}
        rot = [f for g in EV_ROTATED_GLOBS for f in glob.glob(g) if os.path.isfile(f) and f not in own and not ev_skipped(f)]
        # the newest rotations first: a planted one is changed after the system was set up
        for f in sorted(set(rot), key=lambda f: -os.path.getmtime(f))[:6]:
            items.append(("rotated log", f, lambda f=f: ev_file("rotated log", f)))
    return items


def evidence_lines(q, seconds=None):
    """The printed evidence under one question: "  evidence:" and one "-- <what> (<path>)" block per item."""
    out = ["  evidence:"]
    end = time.time() + (seconds if seconds is not None else max(5.0, ev_time_left()))
    seen, skipped, shown = set(), [], 0
    for what, path, producer in evidence_items(q):
        if path and path.startswith("/") and ev_skipped(path):
            continue
        if time.time() > end:
            skipped.append(f"{what} ({path})")
            continue
        try:
            blocks = producer()
        except Exception as e:  # one unreadable item never stops the others
            blocks = [ev_block(what, path, head=[f"(could not be read: {type(e).__name__}: {e})"])]
        for b in blocks:
            key = (os.path.realpath(b["path"]) if b["path"].startswith("/") else b["path"], b["what"].split(",")[0])
            rp = key[0]
            if rp in seen and b["path"].startswith("/") and os.path.isfile(rp):
                continue
            seen.add(rp) if b["path"].startswith("/") and os.path.isfile(rp) else seen.add(key)
            out += ev_render(b)
            shown += 1
    if skipped:
        out.append(f"    -- time budget for this question used up; not shown: {len(skipped)} item(s)")
        out += ["      " + s for s in skipped[:20]]
    if not shown and not skipped:
        out.append("    (the question names no file, account or program found on this machine)")
    return out


def print_evidence(q, left_questions=1):
    if EV_CLOCK["deadline"] is None:
        EV_CLOCK["start"] = time.time()
        EV_CLOCK["deadline"] = EV_CLOCK["start"] + EV_BUDGET
    share = max(5.0, ev_time_left() / max(1, left_questions))
    try:
        lines = evidence_lines(q, share)
    except Exception as e:
        lines = ["  evidence:", f"    (evidence failed: {type(e).__name__}: {e})"]
    print("\n".join(lines), flush=True)


def main():
    if os.geteuid() != 0:
        print("run as root: sudo python3 -I forensics-answer.py [--apply | --show]")
        return 1
    for s in (sys.stdout, sys.stderr):  # a file name that is not UTF-8 is printed with \udcXX, it does not end the run
        if hasattr(s, "reconfigure"):
            s.reconfigure(errors="backslashreplace")
    todo = []
    qfiles = question_files()
    for k, f in enumerate(qfiles):
        try:
            with open(f, "rb") as fh:
                raw = fh.read()
        except OSError as e:  # a wrong path must not stop the questions after it
            print(f"\n===== {f}\n  !! could not be read: {e.strerror or e}")
            todo.append(f)
            continue
        nl = "\r\n" if b"\r\n" in raw else "\n"
        text = raw.decode(errors="replace")
        lines, q, ans = split(text)
        lines = split(raw.decode("utf-8", "surrogateescape"))[0]  # written back byte for byte, whatever the file's encoding
        print(f"\n===== {f}\n{q}")
        left = len(qfiles) - k
        if SHOW:
            print_evidence(q, left)
            continue
        if not ans:
            print("  !! no ANSWER: line below the ruler")
            todo.append(f)
            if not APPLY:
                print_evidence(q, left)
            continue
        done = [lines[i].strip() for i in ans if not BLANK_RE.match(lines[i])]
        if done:
            print(f"  already answered: {' | '.join(done)}")
            if not APPLY:
                print_evidence(q, left)
            continue
        answers, why = [], "no question kind matched"
        for rx, fn in KINDS:
            if re.search(rx, q, re.I):
                try:
                    answers, why = fn(q)
                except Exception as e:  # evidence gathering must never stop the run
                    answers, why = [], f"{fn.__name__} failed: {e}"
                if len(answers) >= 1:
                    break
        answers = [re.sub(r"\s*[\r\n]+\s*", " ", a).strip() for a in answers]  # one answer is one line of the file
        answers = [a for a in answers if a]
        print(f"  tried: {why}")
        # Two or more blank ANSWER lines also say the question has more than one answer.
        multi = len(ans) > 1 or re.search(r"more than one|each answer|list (all|every)|all of the|which users", q, re.I)
        if len(answers) == 1 or (multi and answers):
            print("  answer: " + " | ".join(answers))
            if APPLY:
                bdir = "/root/cp-state/forensics-backup"
                b = os.path.join(bdir, os.path.basename(f) + "." + time.strftime("%Y%m%d-%H%M%S"))
                # Every blank ANSWER line goes; the answers take the place of the first one, one per line.
                new = [l for i, l in enumerate(lines[:ans[0]])] + [f"ANSWER: {a}" for a in answers] + \
                      [l for i, l in enumerate(lines) if i > ans[0] and i not in ans]
                # Encoded before the file is opened: a name that is not UTF-8 must not leave an emptied question file.
                try:
                    data = (nl.join(new) + nl).encode("utf-8", "surrogateescape")
                except UnicodeEncodeError:
                    print("  !! the answer holds a character that cannot be written: left blank for a human")
                    todo.append(f)
                    continue
                try:
                    os.makedirs(bdir, exist_ok=True)
                    shutil.copy2(f, b)
                    with open(f, "r+b") as fh:  # not emptied first: on a full disk the question must survive
                        fh.write(data)
                        fh.truncate()
                    print(f"  WRITTEN (backup {b})")
                except OSError as e:
                    print(f"  !! could not be written: {e.strerror or e}")
                    try:
                        with open(f, "r+b") as fh:
                            fh.write(raw)
                            fh.truncate()
                    except OSError:
                        print(f"  !! {f} may be damaged; its copy is {b}")
                    todo.append(f)
        else:
            print(f"  !! left blank for a human: {len(answers)} candidate(s) {answers[:6]}")
            todo.append(f)
        if not APPLY:
            print_evidence(q, left)
    if todo:
        print("\nNeeds a human: " + "; ".join(todo))
    return 0


if __name__ == "__main__":
    sys.exit(main())
