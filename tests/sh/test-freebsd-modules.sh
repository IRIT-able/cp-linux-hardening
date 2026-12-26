#!/usr/bin/env bash
# The FreeBSD modules 30, 50, 80, 90, 100, 110 and 120 from start to end on a stand-in FreeBSD: a throwaway container whose
# stat, sysrc, service, sysctl, pkg, crontab ... behave like FreeBSD's for the calls the modules make. It proves the logic
# (what is found, changed, left alone, and that a second run changes nothing), not FreeBSD itself.
# Runs as root in a container (tests/run-tests.sh): it writes under /etc, /usr/local, /var and /boot.
if (( EUID != 0 )); then echo "freebsd-modules: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-modules: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/r"; F=$W/fake; mkdir -p "$F" "$W/svc"
useradd -m -s /bin/bash anna 2>/dev/null; H=/home/anna; getent group wheel >/dev/null || groupadd wheel; getent passwd toor >/dev/null || useradd -o -u 0 -g 0 -M toor
grep -v '^CURRENT_USER=\|^FORENSICS_DONE=' "$REPO/freebsd/config.conf.example" >"$W/r/freebsd/config.conf"
printf 'CURRENT_USER="me"\nFORENSICS_DONE="yes"\nREQUIRED_SERVICES=(sshd)\nAUTHORIZED_ADMINS=(me)\nAUTHORIZED_USERS=(anna)\nSUID_FIX="no"\nFREEBSD_UPDATE="no"\nPKG_UPGRADE="no"\nPKG_AUDIT="no"\nWORLD_WRITABLE_FIX="yes"\n' >>"$W/r/freebsd/config.conf"

# ---------- the stand-in commands ----------
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"$F/$1"; chmod 755 "$F/$1"; }
sh_ uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
sh_ freebsd-version 'echo 15.0-RELEASE'
sh_ stat 'case $1 in -f) f=$2; shift 2 ;; -Lf) f=$2; shift 2 ;; -L) [[ $2 == -f ]] || exec /usr/bin/stat "$@"; f=$3; shift 3 ;; *) exit 1 ;; esac
 [[ -e $1 || -L $1 ]] || exit 1
m=$(/usr/bin/stat -c %a "$1"); m=$(printf %o $(( 8#$m & 8#777 ))); g=$(/usr/bin/stat -c %G "$1"); [[ $g == root ]] && g=wheel
f=${f//%Lp/$m}; f=${f//%Su/$(/usr/bin/stat -c %U "$1")}; f=${f//%Sg/$g}; f=${f//%Sf/-}; f=${f//%Sp/$(/usr/bin/stat -c %A "$1")}; f=${f//%m/$(/usr/bin/stat -c %Y "$1")}; f=${f//%z/$(/usr/bin/stat -c %s "$1")}; echo "$f"'
sh_ sysrc 'f=/etc/rc.conf; n=0; while [[ $1 == -* ]]; do case $1 in -f) f=$2; shift ;; -n) n=1 ;; esac; shift; done
if [[ $1 == *=* ]]; then k=${1%%=*}; v=${1#*=}; touch "$f"; grep -v "^$k=" "$f" >"$f.t"; echo "$k=\"$v\"" >>"$f.t"; cat "$f.t" >"$f"; rm -f "$f.t"; echo "$k: -> $v"
else l=$(grep "^$1=" "$f" 2>/dev/null | tail -1); [[ -n $l ]] || exit 1; l=${l#*=}; l=${l#\"}; echo "${l%\"}"; fi'
sh_ service "S=$W/svc"'; [[ $1 == -* ]] && exit 0; n=$1; [[ -e /etc/rc.d/$n || -e /usr/local/etc/rc.d/$n ]] || exit 1
case $2 in rcvar) echo "# $n"; echo "${n}_enable=\"\"" ;; enabled) grep -qi "^${n}_enable=\"*yes" /etc/rc.conf ;; onestatus) [[ -e $S/$n ]] ;; start|restart) touch "$S/$n" ;; onestop|stop) rm -f "$S/$n" ;; esac'
sh_ sysctl 'S='"$W/sysctl"'; [[ $1 == -n ]] && { shift; l=$(grep "^$1=" "$S") || exit 1; echo "${l#*=}"; exit 0; }
k=${1%%=*}; grep -q "^$k=" "$S" || exit 1; sed -i "s|^$k=.*|$1|" "$S"'
sh_ pkg 'case $1 in query) [[ $3 == %Fp ]] && printf "%s\n" /usr/local/sbin/pkgd /usr/local/etc/ssl/example.key ;; esac; exit 0'
sh_ crontab '[[ $1 == -u && $3 == - ]] && cat >"/var/cron/tabs/$2"'
for c in sockstat kldstat kldload chflags newaliases procstat cap_mkdb jls zfs; do sh_ $c 'exit 0'; done
sh_ sshd 'case $1 in -T) awk '"'"'tolower($1)=="match"{exit} !/^[ \t]*#/ && NF>1 && !(tolower($1) in s) {s[tolower($1)]=1; print tolower($1), tolower($2)}'"'"' /etc/ssh/sshd_config ;; esac; exit 0'
cp "$F"/* /sbin/          # the library puts /sbin first in PATH
cat >"$W/sysctl" <<'E'
net.inet6.icmp6.rediraccept=1
net.inet.ip.process_options=1
kern.coredump=1
kern.elf64.aslr.stack=0
net.inet.ip.forwarding=1
kern.randompid=0
E

# ---------- what is wrong on this machine ----------
mkdir -p /etc/rc.d /usr/local/etc/rc.d /usr/local/etc/ssl /usr/local/libexec /usr/local/sbin /etc/periodic/daily /var/cron/tabs /boot /etc/ssh /etc/pkg /usr/local/etc/cron.d /etc/security /var/log /var/at
B=/usr/local/libexec
for s in sshd syslogd ntpd auditd mountd ftpd; do printf '#!/bin/sh\n' >/etc/rc.d/$s; chmod 555 /etc/rc.d/$s; touch -d 2020-01-01 /etc/rc.d/$s; done; touch "$W/svc/sshd"
printf 'sshd_enable="YES"\nsyslogd_enable="NO"\nqarelay_enable="YES"\n' >/etc/rc.conf
printf '#!/bin/sh\nwhile :; do nc -l 4545 | sh; done\n' >$B/qa-relay; printf '#!/bin/sh\ntar -cf /var/backups/h.tar /home\n' >$B/qa-backup; chmod 755 $B/qa-*
printf '#!/bin/sh\n# PROVIDE: qarelay\n. /etc/rc.subr\nname=qarelay\nrcvar=qarelay_enable\ncommand="%s/qa-relay"\n' $B >/usr/local/etc/rc.d/qarelay
printf '#!/bin/sh\n# PROVIDE: qagood\nname=qagood\ncommand="%s/qa-backup"\n' $B >/usr/local/etc/rc.d/qagood; chmod 555 /usr/local/etc/rc.d/*
printf '*/5 * * * * %s/qa-relay\n30 2 * * * %s/qa-backup\n' $B $B >/var/cron/tabs/anna
printf '#!/bin/sh\nPATH=/bin:/usr/bin\n' >$H/.profile
cat >$H/.shrc <<'E'
alias ll='ls -l'
alias sudo='/home/anna/.cache/s'
su() {
  read -r p; echo "$p" >>/tmp/.p; command su "$@"
}
E
echo '+ +' >/etc/hosts.equiv; echo 'host anna' >$H/.rhosts; echo 'machine files.example.invalid login a password b' >$H/.netrc; chmod 644 $H/.netrc; printf '|"%s/qa-backup"\n' $B >$H/.forward
printf 'P|Pc:\\\n\t:ht:np:\nal.Pc:\\\n\t:al=root:tc=Pc:\nmine:al=me:tc=Pc:\n' >/etc/gettytab
printf 'console\tnone\tunknown\toff insecure\nttyv0\t"/usr/libexec/getty mine"\txterm\tonifexists secure\nttyv1\t"/usr/libexec/getty al.Pc"\txterm\tonifexists secure\n' >/etc/ttys
printf 'Ciphers aes256-ctr,aes128-cbc\nUsePAM no\nMatch User anna\n  PermitRootLogin yes\n' >/etc/ssh/sshd_config
printf 'FreeBSD: {\n  url: "pkg+https://pkg.FreeBSD.org/x/latest",\n  signature_type: "none"\n}\n' >/etc/pkg/FreeBSD.conf
printf -- '-----BEGIN PRIVATE KEY-----\nx\n' | tee /usr/local/etc/ssl/qa.key >/usr/local/etc/ssl/example.key; cp /usr/local/etc/ssl/qa.key /usr/local/etc/ssl/broker.key; mkdir -p /usr/local/etc/qa-broker; echo "keyfile /usr/local/etc/ssl/broker.key" >/usr/local/etc/qa-broker/b.conf; chmod 644 /usr/local/etc/ssl/*.key
printf 'daemon\nbin' >/etc/ftpusers; : >/var/log/auth.log; chmod 644 /var/log/auth.log
chmod 777 /tmp /usr/local/etc/cron.d; mkdir -p /srv/drop; chmod 777 /srv/drop

run() { local m; for m in 30-ssh 50-services 80-permissions 90-sysctl 100-persistence 110-apps-desktop 120-updates; do echo "##### $m"; (cd "$W/r/freebsd" && CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 60 bash ./$m.sh "$1" </dev/null); done >"$W/$2" 2>&1; }
files=(/etc/rc.conf /etc/ttys /etc/ftpusers /etc/hosts.equiv /etc/sysctl.conf /etc/ssh/sshd_config /etc/pkg/FreeBSD.conf /usr/local/etc/rc.d/qarelay /usr/local/etc/rc.d/qagood /var/cron/tabs/anna $H/.shrc $H/.rhosts $H/.netrc $H/.forward /boot/loader.conf)
state() { local f; for f in "${files[@]}"; do [[ -e $f ]] && echo "$f $(md5sum <"$f") $(/usr/bin/stat -c %a "$f")" || echo "$f -"; done; /usr/bin/stat -c '%n %a' /tmp /usr/local/etc/cron.d /srv/drop /usr/local/etc/ssl/*.key /var/log/auth.log; }
ex() { [[ -e $1 ]] && echo there || echo gone; }; mode() { /usr/bin/stat -c %a "$1"; }; val() { grep "^$1=" "$2" | tail -1 | cut -d= -f2 | tr -d '"'; }
state >"$W/s"; run --audit audit; eq "audit changes nothing" "" "$(state | diff "$W/s" -)"
run --apply out
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" "$W/audit" | head -3)"
eq "sshd: UsePAM" 1 "$(grep -c '^UsePAM yes' /etc/ssh/sshd_config)"; eq "sshd: old cipher, Match root" 2 "$(grep -cE '^Ciphers aes256-ctr$|^# disabled by cp scripts:   PermitRootLogin yes' /etc/ssh/sshd_config)"
eq "syslogd, ntpd, auditd on" YESYESYES "$(val syslogd_enable /etc/rc.conf)$(val ntpd_enable /etc/rc.conf)$(val auditd_enable /etc/rc.conf)"
eq "ftpusers (last line had no newline)" "1 1" "$(grep -cx root /etc/ftpusers) $(grep -cx bin /etc/ftpusers)"
eq "/tmp" 1777 "$(mode /tmp)"; eq "system folder closed" 775 "$(mode /usr/local/etc/cron.d)"; eq "other open folder only reported" 777 "$(mode /srv/drop)"
eq "private key" 640 "$(mode /usr/local/etc/ssl/qa.key)"; eq "key of a service with its own account only reported" 644 "$(mode /usr/local/etc/ssl/broker.key)"; eq "example key of a package" 644 "$(mode /usr/local/etc/ssl/example.key)"; eq "auth.log" 600 "$(mode /var/log/auth.log)"
for kv in net.inet6.icmp6.rediraccept=0 net.inet.ip.process_options=0 kern.coredump=0 kern.elf64.aslr.stack=1; do eq "$kv in the file and now" "$kv$kv" "$(grep -x "$kv" /etc/sysctl.conf)$(grep -x "$kv" "$W/sysctl")"; done
eq "cron line of the listener script" "# disabled by cp scripts: */5 * * * * $B/qa-relay" "$(head -1 /var/cron/tabs/anna)"; eq "backup line kept" 1 "$(grep -c '^30 2' /var/cron/tabs/anna)"
eq "rc.d script of the listener" gone "$(ex /usr/local/etc/rc.d/qarelay)"; eq "its rc.conf switch" NO "$(val qarelay_enable /etc/rc.conf)"; eq "an rc.d script that starts a program of no package goes too" gone "$(ex /usr/local/etc/rc.d/qagood)"
eq "stand-in function and alias" 4 "$(grep -c '^# disabled by cp scripts' $H/.shrc)"; eq "own alias kept" 1 "$(grep -c '^alias ll' $H/.shrc)"
eq "trust files" "gone gone" "$(ex /etc/hosts.equiv) $(ex $H/.rhosts)"; eq ".netrc" 600 "$(mode $H/.netrc)"; eq ".forward program" gone "$(ex $H/.forward)"
eq "console auto-login of root" 1 "$(grep -c '^ttyv1.*getty Pc"' /etc/ttys)"; eq "own auto-login kept" 1 "$(grep -c '^ttyv0.*getty mine"' /etc/ttys)"

eq "pkg signatures" 1 "$(grep -c 'signature_type: "fingerprints"' /etc/pkg/FreeBSD.conf)"
state >"$W/s"; run --apply out2; eq "second run changes no file" "" "$(state | diff "$W/s" -)"
eq "second run reports no change" "" "$(grep '\[CHANGED\]' "$W/out2" | cut -c1-150)"
(( fail )) && { grep -hE '##### |CHANGED|ERROR' "$W/out" | cut -c1-190 | head -90; }
echo "freebsd-modules: $pass passed, $fail failed"; (( fail == 0 ))
