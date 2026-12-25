# tests/sh/fake-freebsd.inc - stand-in FreeBSD commands for the tests that run a FreeBSD script from start to end in a
# throwaway container. Sourced as root. State a test sets: /tmp/.svc/NAME exists = the service runs; /tmp/.nostart.NAME =
# it does not start; /tmp/.nostatus.NAME = its script has no status command; /tmp/.starts = the starts, one a line;
# /tmp/.pkgfiles = files packages own; /tmp/.pkgs = package names; /tmp/.pkgcheck = "pkg check" output;
# /tmp/.ps = "ps -axww" rows (pid ppid jid user args); /tmp/.exe = "pid path" of the running programs; /tmp/.mountp = "mount -p";
# /tmp/.ctime = "epoch path" change times.
if (( EUID != 0 )); then echo "$(basename "$0"): needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "$(basename "$0"): only in a container"; exit 0; fi
F=/root/.fake-bin; mkdir -p $F /tmp/.svc
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"$F/$1"; chmod 755 "$F/$1"; }
sh_ uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; -v|-srm) echo FreeBSD 15.0-RELEASE amd64 ;; *) echo FreeBSD ;; esac'
sh_ freebsd-version 'echo 15.0-RELEASE'
cat >$F/stat <<'P'
#!/usr/bin/perl
# FreeBSD stat -f: %Lp is the low 9 bits, %Mp the suid/sgid/sticky digit (stat.c)
my $L=0; my $f; while (@ARGV && $ARGV[0] =~ /^-/) { my $o=shift @ARGV; if ($o eq '-L') {$L=1} elsif ($o eq '-Lf'){$L=1;$f=shift @ARGV} elsif ($o eq '-f'){$f=shift @ARGV} elsif ($o eq '--') {last} else { print STDERR "stat: illegal option $o\n"; exit 1 } }
my %ct; if (open(my $h, '<', '/tmp/.ctime')) { while (<$h>) { chomp; my ($t,$n)=split / /,$_,2; $ct{$n}=$t } }   # change times a test wants
my $rc=0; for my $p (@ARGV) { my @s = $L ? stat($p) : lstat($p); unless (@s) { $rc=1; next }
 my $o=$f; my $m=$s[2]; my $u=getpwuid($s[4]); $u=$s[4] unless defined $u; my $g=getgrgid($s[5]); $g=$s[5] unless defined $g; $g='wheel' if $g eq 'root';
 my $t = -l $p && !$L ? 'Symbolic Link' : -d _ ? 'Directory' : -f _ ? 'Regular File' : 'Other';
 my %r=('%Lp'=>sprintf('%o',$m & 0777),'%Mp'=>sprintf('%o',($m>>9)&7),'%HT'=>$t,'%Su'=>$u,'%Sg'=>$g,'%Sf'=>'-','%N'=>$p,'%Sp'=>sprintf('%o',$m&07777),'%Sm'=>scalar(localtime $s[9]),'%Sc'=>scalar(localtime $s[10]),'%m'=>$s[9],'%z'=>$s[7],'%u'=>$s[4],'%g'=>$s[5],'%B'=>1577836800,'%c'=>$ct{$p} // $s[10]);
 $o =~ s/(%Lp|%Mp|%HT|%Su|%Sg|%Sf|%N|%Sp|%Sm|%Sc|%m|%z|%u|%g|%B|%c)/$r{$1}/g; print "$o\n"; } exit $rc;
P
chmod 755 $F/stat
sh_ date 'if [[ $1 == -r && $2 =~ ^[0-9]+$ ]]; then e=$2; shift 2; exec /bin/date -d "@$e" "$@"; fi; exec /bin/date "$@"'
sh_ tail 'if [[ $1 == -r ]]; then shift; exec tac "$@"; fi; exec /usr/bin/tail "$@"'
sh_ mount 'cat /tmp/.mountp 2>/dev/null || echo "/dev/ada0p2 / ufs rw 1 1"'
sh_ sysrc 'f=/etc/rc.conf; while [[ $1 == -* ]]; do case $1 in -f) f=$2; shift ;; esac; shift; done
if [[ $1 == *=* ]]; then k=${1%%=*}; v=${1#*=}; touch "$f"; grep -v "^$k=" "$f" >"$f.t"; echo "$k=\"$v\"" >>"$f.t"; cat "$f.t" >"$f"; rm -f "$f.t"; echo "$k: -> $v"; fi'
sh_ service 'S=/tmp/.svc; [[ $1 == -* ]] && exit 0; n=$1; s=""; for d in /etc/rc.d /usr/local/etc/rc.d; do [[ -e $d/$n ]] && s=$d/$n; done; [[ -n $s ]] || exit 1
rv=$(sed -n "s/^rcvar=\"*\([^\"]*\)\"*/\1/p" "$s" | head -1); rv=${rv:-${n//-/_}_enable}
[[ $n == sshd && $2 == *start && -e /etc/ssh/ssh_host_rsa_key ]] && (( 8#$(/usr/bin/stat -c %a /etc/ssh/ssh_host_rsa_key) & 8#077 )) && { echo "sshd: no hostkeys available -- exiting."; exit 1; }
case $2 in rcvar) echo "# $n"; echo "$rv=\"\"" ;; enabled) grep -qi "^$rv=\"*yes" /etc/rc.conf ;; onestatus|status) [[ -e /tmp/.nostatus.$n ]] && { echo "$s: unknown directive $2." >&2; exit 1; }; [[ -e $S/$n ]] ;; start|restart|onestart) [[ -e /tmp/.nostart.$n ]] && exit 1; echo "$n" >>/tmp/.starts; touch "$S/$n" ;; onestop|stop) rm -f "$S/$n" ;; esac'
sh_ pkg 'case $1 in query) shift; case "$*" in "-a %Fp") cat /tmp/.pkgfiles 2>/dev/null ;;
 "-g %n "*) p=$3; shopt -s nocasematch; while read -r n; do [[ $n == $p ]] && echo "$n"; done <<<"$(cat /tmp/.pkgs 2>/dev/null)" ;; esac ;;
 delete) shift; [[ $1 == -n ]] && exit 0; [[ $1 == -y ]] && shift; for x; do grep -vx -- "$x" /tmp/.pkgs >/tmp/.pkgs.n; cat /tmp/.pkgs.n >/tmp/.pkgs; done ;;
 info) [[ $2 == -e ]] && { grep -qx -- "$3" /tmp/.pkgs; exit; }; exit 1 ;; which) shift; [[ $1 == -q ]] && shift; grep -qxF -- "$1" /tmp/.pkgfiles && { echo "somepkg-1.0"; exit 0; }; exit 1 ;; check) cat /tmp/.pkgcheck 2>/dev/null ;; esac; exit 0'
sh_ pwd_mkdb '[[ $1 == -C ]] && exit 0; f=${@: -1}; [[ $f -ef /etc/master.passwd ]] || mv "$f" /etc/master.passwd; exit 0'
sh_ pw 'case $1 in usershow) grep -q "^$3:" /etc/passwd ;; *) [[ $1 == userdel ]] && for f in /etc/passwd /etc/master.passwd; do grep -v "^$3:" $f >$f.n; mv $f.n $f; done; exit 0 ;; esac'
sh_ ps 'case "$*" in *-axww*) case "$*" in *lstart*) awk "{l=\$0; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +/,\"\",l); print \$1, \$2, \$3, \$4, \"Sat Dec 20 10:00:00 2025\", l}" /tmp/.ps 2>/dev/null ;; *) awk "{l=\$0; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +/,\"\",l); print \$1, l}" /tmp/.ps 2>/dev/null ;; esac ;; esac; exit 0'
sh_ procstat 'case "$*" in "-hb "*) awk -v p="$2" "\$1 == p { print \$1, \"prog\", \"1500000\", \$2 }" /tmp/.exe 2>/dev/null ;; "-h -b -a"|"-hab"|"-ahb") awk "{ print \$1, \"prog\", \"1500000\", \$2 }" /tmp/.exe 2>/dev/null ;; esac; exit 0'
for c in sockstat kldstat kldload chflags newaliases cap_mkdb jls pfctl sysctl freebsd-update netstat ifconfig last lastlogin crontab nc mtree cupsctl swapinfo; do sh_ $c 'exit 0'; done
cp $F/* /sbin/; [[ -L /sbin ]] || cp $F/* /usr/sbin/          # the library puts /sbin first in PATH
mkdir -p /etc/rc.d /usr/local/etc/rc.d /etc/periodic/daily /var/cron/tabs /boot /usr/local/etc /etc/ssh
getent group wheel >/dev/null || groupadd wheel
touch /etc/rc.conf
printf 'root:$6$x$y:0:0::0:0:Charlie:/root:/bin/sh\ntoor:*:0:0::0:0:Bourne:/root:\n' >/etc/master.passwd
export CP_ALLOW_NON_FREEBSD=1 CP_STATE_DIR=/root
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
rcd() { local s; for s; do printf '#!/bin/sh\n' >"/etc/rc.d/$s"; chmod 755 "/etc/rc.d/$s"; done; }
