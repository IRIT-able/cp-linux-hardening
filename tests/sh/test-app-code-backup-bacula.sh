#!/usr/bin/env bash
# lib/apps/code-backup.sh, Bacula: the real Director and Storage daemon (SQLite catalog), on a stand-in Linux and with FreeBSD's
# paths and variables. The packaged files need nothing; weak ones are repaired and the daemons start with them.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need bacula-dir bacula-director-sqlite3 bacula-director bacula-console; apps_need bacula-sd bacula-sd
mkdir -p "$HW/stock" /run/bacula; cp -p /etc/bacula/{bacula-dir,bacula-sd,bconsole}.conf "$HW/stock"; chown bacula: /run/bacula
N=$(sed -n 's/^ *Name = \(.*\)-dir$/\1/p' "$HW/stock/bacula-dir.conf" | head -1)
sec() { awk -v t="$1" '$1 == t { on = 1 } on { print } /^}/ { on = 0 }' "$2"; }
up() { local i; for i in $(seq 30); do [[ $(ports) == 91019103 ]] && return; sleep 1; done; }   # a port may be taken for some seconds after the old one ended
ports() { ss -H -lnt | grep -oE ':910[13] ' | sort -u | tr -d ' :\n'; }

# ---- the package's own files ----
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-director bacula-sd)'; svc bacula-director; svc bacula-sd; app_run --apply
eq "stock: nothing changes" "" "$(for f in "$HW"/stock/*; do cmp "$f" "/etc/bacula/${f##*/}"; done; grep -E '\[(CHANGED|ERROR)\]' "$OUT")"
eq "stock: its scripts and passwords are fine" "0 0" "$(has 'which comes from no package') $(has 'weak password')"

for sys in linux freebsd; do
  E=$([[ $sys == linux ]] && echo /etc/bacula || echo /usr/local/etc/bacula); mkdir -p $E /opt/x; D=$E/bacula-dir.conf S=$E/bacula-sd.conf
  sed -E "s,^( *CommandACL *= *).*,\\1*all*,; s/^( *)append = /\\1#append = /; s/^( *)catalog = all/\\1#catalog = all/; s,/etc/bacula/scripts/make_catalog_backup.pl MyCatalog,/opt/x/before.sh," "$HW/stock/bacula-dir.conf" >$D
  printf 'Console {\n  Name = ops; Password = "4h-Kiste-Nebel-71"\n  CommandACL = *all*\n}\nClient {\n  Name = shed-fd   # the shed\n  Address = shed.example.org\n  Catalog = MyCatalog\n  Password = "shed"\n}\nConsole {\n  Name = nopw\n  Password = ""\n  CommandACL = status\n}\n' >>$D
  { sed 's/^ *Monitor = yes/  monitor = no/' "$HW/stock/bacula-sd.conf"; printf 'Director {\n  Name = "elsewhere-dir"\n  Password = "Zz-Nebel{Kiste}-99" # a brace\n}\nDirector { Name = one-line-dir; Password = "Zz-Nebel-Kiste-98" }\n'; } >$S
  [[ $sys == freebsd ]] && cp "$HW/stock/bacula-sd.conf" $S.sample
  # a volume and a log written while it ran as root; somebody else's file next to them
  V=/srv/vol-$sys; mkdir -p $V /var/db/bacula; sed -i "s,/nonexistant/path/to/file/archive/dir,$V," $S; printf '123456789012BB02xxxx' >$V/Full-0001; echo x >$V/notes; chmod 640 $V/*
  L=/var/log/bacula$([[ $sys == linux ]] && echo /bacula).log; echo x >$L; chown root:root $L; echo x >/var/lib/bacula/root.state
  cp "$HW/stock/bconsole.conf" $E/bconsole.conf; chmod 644 $D $S $E/bconsole.conf; chown root:root $D $S; printf '#!/bin/sh\n' >/opt/x/before.sh; chmod 755 /opt/x/before.sh
  eq "the weak files are valid" "0 0" "$(bacula-dir -t -c $D >/dev/null 2>&1; echo $?) $(bacula-sd -t -c $S >/dev/null 2>&1; echo $?)"
  apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-director bacula-sd)' "BACULA_DIRECTORS=($N-dir $N-mon)" "BACULA_MONITORS=($N-mon)"
  if [[ $sys == linux ]]; then d=bacula-director s=bacula-sd; O=/etc/systemd/system/bacula-director.service.d/x.conf; mkdir -p ${O%/*}; printf '[Service]\nUser=root\nGroup=root\n' >$O; acct="U=\$(sed -n 's/^User=//p' $O); U=\${U:-bacula}"
  else d=bacula_dir s=bacula_sd; O=/etc/rc.conf; printf 'bacula_dir_enable="YES"\nbacula_sd_enable="YES"\nbacula_dir_flags="-u root -g wheel -v -c %s"\n' $D >$O; acct=". $O; set -- \$bacula_dir_flags; U=\$2"
    mkdir -p /usr/local/etc/rc.d
    for x in dir sd; do printf '#!/bin/sh\nname="bacula_%s"\n: ${bacula_%s_flags=" -u bacula -g bacula -v -c /usr/local/etc/bacula/bacula-%s.conf"}\n' $x $x $x >/usr/local/etc/rc.d/bacula_$x; chmod 755 /usr/local/etc/rc.d/bacula_$x; done; fi
  svc $d 9101; svc $s 9103   # a container may not see whose port it is once the account changed, so the ports are named here
  svc_hook $d "$acct; bacula-dir -fP -u \$U -c $D & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; svc_hook $s "bacula-sd -fP -u bacula -g bacula -c $S & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"
  "$FAKE/svc-do" restart $d; "$FAKE/svc-do" restart $s; eq "the weak Director runs" 1 "$(ports | grep -c 9101)"
  app_cycle $D $S $E/bconsole.conf $O; up
  eq "what root wrote is its own again" "bacula bacula bacula" "$(stat -c %U $L /var/lib/bacula/root.state /var/lib/bacula | paste -sd' ' -)"
  [[ $sys == linux ]] || eq "bsd: group and account in rc.conf" 1 "$(grep -c -- '-u bacula -g bacula -v -c' $O)"
  eq "files private" "640 root:bacula 640 root:bacula 640 root:bacula" "$(mode $D) $(mode $S) $(mode $E/bconsole.conf)"
  eq "storage daemon: other directors are out" "4 1 2" "$(grep -A3 'disabled by cp scripts: Director {$' $S | grep -c '^# disabled by cp scripts: ') $(grep -c '^# disabled by cp scripts: Director { Name = one-line' $S) $(grep -c '^Director' $S)"
  eq "storage daemon: the monitor may only look" 1 "$(sec Director $S | grep -c 'Monitor = yes')"
  eq "monitor's console only the status, the operators' stays and is named" "1 1 1" "$(grep -c 'CommandACL = status, .status' $D) $(grep -A2 '^  Name = ops' $D | grep -c '\*all\*') $(has "console 'ops' may do everything")"
  eq "messages go to a log again" 2 "$(sec Messages $D | grep -cE '^ *(append|syslog) = ')"
  eq "weak password and foreign script named" "1 1 0" "$(has "'shed-fd' in $D has a weak password") $(has 'a job runs /opt/x/before.sh') $(has "'ops' in $D has a weak")"
  eq "empty password named" 1 "$(has "Console 'nopw' in $D has an empty password")"
  [[ $sys == freebsd ]] && eq "the sample's passwords are named" 1 "$(has "has the password of the package's sample file")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Kiste|"shed"')"
  eq "both daemons run, as bacula, on their ports" "bacula bacula 91019103" "$(ps -o user= -p "$(cat "$SD/pid/$d")") $(ps -o user= -p "$(cat "$SD/pid/$s")") $(ports)"
  eq "config tests" "0 0" "$(bacula-dir -t -u bacula -c $D >/dev/null 2>&1; echo $?) $(bacula-sd -t -u bacula -c $S >/dev/null 2>&1; echo $?)"
done
apps_stop

# ---- the Storage daemon ran as root: volumes, and a tape drive on FreeBSD ----
sdroot() { sed "s,/nonexistant/path/to/file/archive/dir,$1," "$HW/stock/bacula-sd.conf" >$2; }
V=/srv/vol-freebsd; chown root:root $V $V/*
apps_env freebsd code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-sd)'; svc bacula_sd; sdroot $V $S; printf 'bacula_sd_enable="YES"\nbacula_sd_flags="-v -c %s"\n' $S >/etc/rc.conf; app_run --apply
eq "root's volumes go to bacula, other files do not" "bacula bacula root 1" "$(stat -c %U $V $V/Full-0001 $V/notes | paste -sd' ' -) $(grep -c -- 'flags="-v -c .* -u bacula"' /etc/rc.conf)"
sdroot /dev/nsa0 $S; printf 'bacula_sd_enable="YES"\nbacula_sd_flags="-u root -c %s"\n' $S >/etc/rc.conf; app_run --apply
eq "with a tape drive only reported" "1 1" "$(has 'give the account bacula the right to the tape drive') $(grep -c -- '-u root' /etc/rc.conf)"

# ---- a list that names none of them, and no list ----
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-sd)' 'BACULA_DIRECTORS=(other-dir)'; cp "$HW/stock/bacula-sd.conf" /etc/bacula/bacula-sd.conf; svc bacula-sd; app_run --apply
eq "it is never left without a director" "0 1" "$(grep -c 'disabled by' /etc/bacula/bacula-sd.conf) $(has 'or it would obey nobody')"
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-sd)'; svc bacula-sd; app_run --apply
eq "no list: reported" "0 1" "$(grep -c 'disabled by' /etc/bacula/bacula-sd.conf) $(has 'set BACULA_DIRECTORS')"
# ---- a director in an included file, a program for the tape changer
printf 'Director {\n  Name = "x-dir"\n  Password = "Zz-Nebel-Kiste-97"\n}\n' >/etc/bacula/more.conf; { cat "$HW/stock/bacula-sd.conf"; echo '@/etc/bacula/more.conf'; } >/etc/bacula/bacula-sd.conf; sed -i 's,^\( *\)Archive Device = .*,&\n\1Changer Command = "/opt/x/before.sh %c",' /etc/bacula/bacula-sd.conf
chown bacula: /etc/bacula/{more,bacula-sd}.conf; apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-sd)' "BACULA_DIRECTORS=($N-dir $N-mon)"; svc bacula-sd; app_cycle /etc/bacula/{more,bacula-sd}.conf
eq "directors in included files, too" "0 1 640" "$(grep -c '^Director' /etc/bacula/more.conf) $(has 'it runs /opt/x/before.sh') $(mode /etc/bacula/more.conf | cut -d' ' -f1)"
eq "the real program takes it" 0 "$(bacula-sd -t -u bacula -g bacula -c /etc/bacula/bacula-sd.conf >/dev/null 2>&1; echo $?)"
# ---- the Director's database is down: its test fails, but the passwords are closed all the same and nothing is restarted
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-director)'; rm -rf /etc/systemd/system/bacula-director.service.d; cp "$HW/stock/bacula-dir.conf" /etc/bacula/bacula-dir.conf; chown root:bacula /etc/bacula/bacula-dir.conf; chmod 644 /etc/bacula/bacula-dir.conf /etc/bacula/bconsole.conf; svc bacula-director; mv /var/lib/bacula/bacula.db /var/lib/bacula/away.db 2>/dev/null
eq "its test fails" 1 "$(bacula-dir -t -u bacula -c /etc/bacula/bacula-dir.conf >/dev/null 2>&1; echo $?)"; app_run --apply; mv /var/lib/bacula/away.db /var/lib/bacula/bacula.db
eq "database down: files private, no restart" "640 640 0" "$(mode /etc/bacula/bacula-dir.conf | cut -d' ' -f1) $(mode /etc/bacula/bconsole.conf | cut -d' ' -f1) $(svc_calls | grep -c restart)"
# ---- another settings file, named where Debian's unit takes it from
printf 'CONFIG="/etc/bacula/own.conf"\n' >/etc/default/bacula-sd; cp "$HW/stock/bacula-sd.conf" /etc/bacula/own.conf; chmod 644 /etc/bacula/own.conf
apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(bacula-sd)'; svc bacula-sd; app_run --apply; eq "the file the unit really reads" 640 "$(mode /etc/bacula/own.conf | cut -d' ' -f1)"
eq "the Director is not required: not reviewed" 1 "$(has 'Bacula Director is installed but not in REQUIRED_SERVICES')"
apps_end
