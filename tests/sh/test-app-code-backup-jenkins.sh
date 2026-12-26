#!/usr/bin/env bash
# lib/apps/code-backup.sh, Jenkins with the real program (the .deb of jenkins.io; the last long-term version that runs on Debian
# 12's Java 17). An open server gets a login and keeps its accounts; matrix rights, Java options and stock settings.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
V=2.541.3; W=/usr/share/java/jenkins.war
apps_need java openjdk-17-jre-headless fontconfig libfreetype6 curl
if [[ ! -s $W ]]; then
  curl -fsSL -m 100 -o "$HW/j.deb" https://pkg.jenkins.io/debian-stable/binary/jenkins_${V}_all.deb 2>/dev/null || { echo "SKIP Jenkins $V could not be downloaded from pkg.jenkins.io"; exit 0; }
  dpkg --force-depends -i "$HW/j.deb" >/dev/null 2>&1; [[ -s $W ]] || { echo "SKIP the Jenkins package could not be installed"; exit 0; }
fi
id jenkins >/dev/null 2>&1 || useradd -r -d /var/lib/jenkins jenkins
web() { curl -s -o /dev/null -m 10 -w '%{http_code}' "$@"; }   # -> status code
up() { local i; for i in $(seq 90); do [[ $(web http://127.0.0.1:8080/login) == 200 ]] && return 0; sleep 1; done; return 1; }

# one real start makes a home folder with two accounts
S=$HW/home; mkdir -p $S/init.groovy.d
cat >$S/init.groovy.d/u.groovy <<'G'
import jenkins.model.*; import hudson.security.*
def j = Jenkins.get(); def r = new HudsonPrivateSecurityRealm(false, false, null)
r.createAccount("boss", "admin"); r.createAccount("anna", "q8-Lampe-Turm-3")
j.setSecurityRealm(r); def s = new FullControlOnceLoggedInAuthorizationStrategy(); s.setAllowAnonymousRead(false); j.setAuthorizationStrategy(s); j.save()
G
JENKINS_HOME=$S java -Djenkins.install.runSetupWizard=false -jar $W --httpPort=8080 >"$HW/first.log" 2>&1 & p=$!
up || { tail -5 "$HW/first.log"; echo "SKIP Jenkins does not start in this container"; kill $p; exit 0; }
kill $p; wait $p 2>/dev/null; rm -rf "${S:?}/init.groovy.d" "${S:?}/war" "${S:?}/logs"

weak() { # home none|unsecured
  rm -rf "${1:?}"; mkdir -p "${1%/*}"; cp -a $S "$1"; local c=$1/config.xml
  if [[ $2 == none ]]; then   # the way out for people who locked themselves out, never taken back
    sed -i 's,<useSecurity>true</useSecurity>,<useSecurity>false</useSecurity>,; s,<disableSignup>true<,<disableSignup>false<,' $c
  else
    awk '/<authorizationStrategy/ { print "  <authorizationStrategy class=\"hudson.security.AuthorizationStrategy$Unsecured\"/>\n  <securityRealm class=\"hudson.security.SecurityRealm$None\"/>"; cut = 1 } /<\/authorizationStrategy>/ { cut = 0; next } /<securityRealm/ { cut = 1 } /<\/securityRealm>/ { cut = 0; next } !cut' $c >$c.new && mv $c.new $c
  fi
  printf '<?xml version="1.1" encoding="UTF-8"?>\n<sites>\n  <site>\n    <id>default</id>\n    <url>http://updates.jenkins-ci.org/update-center.json</url>\n  </site>\n</sites>\n' >"$1/hudson.model.UpdateCenter.xml"
  chown -R jenkins: "$1"; chmod 755 "$1" "$1/secrets"; }
start='$JAVA_OPTS -Djenkins.install.runSetupWizard=false -Djava.awt.headless=true'
for sys in linux freebsd; do
  apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(jenkins)'
  bad='-Dhudson.security.csrf.GlobalCrumbIssuerConfiguration.DISABLE_CSRF_PROTECTION=true -Dfile.encoding=UTF-8 -Dhudson.model.DirectoryBrowserSupport.CSP= -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:8787'
  if [[ $sys == linux ]]; then H=/var/lib/jenkins; weak $H none; O=/etc/systemd/system/jenkins.service.d/override.conf; mkdir -p ${O%/*}
    printf '[Service]\nEnvironment="JAVA_OPTS=-Djava.awt.headless=true %s"\nEnvironment="JENKINS_PORT=8080"\nUser=root\n' "$bad" >$O
    opts="JAVA_OPTS=\$(sed -n 's/^Environment=\"JAVA_OPTS=\\(.*\\)\"/\\1/p' $O); U=\$(sed -n 's/^User=//p' $O); U=\${U:-jenkins}"
  else H=/usr/local/jenkins; weak $H unsecured; O=/etc/rc.conf; mkdir -p /usr/local/share/jenkins; ln -sf $W /usr/local/share/jenkins/jenkins.war
    printf 'jenkins_enable="YES"\njenkins_user="root"\njenkins_java_opts="%s"\n' "$bad" >$O
    opts=". $O; JAVA_OPTS=\$jenkins_java_opts; U=\$jenkins_user"; fi
  svc jenkins 8080   # a container may not see whose port it is once the account changed, so the port is named here
  svc_hook jenkins "$opts; cd /; JENKINS_HOME=$H setsid setpriv --reuid \$U --regid \$U --clear-groups java $start -jar $W --webroot=/tmp/war.$sys --httpPort=8080 >>$HW/j.$sys.log 2>&1 & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"
  chown jenkins: $HW; chmod 711 $HW; rm -rf /tmp/war.$sys; touch "$HW/j.$sys.log"; "$FAKE/svc-do" restart jenkins; up
  eq "a stranger was administrator, the debugger was open" "200 1" "$(web http://127.0.0.1:8080/manage/) $(ss -H -lnt | grep -c ':8787 ')"
  rm -rf /tmp/war.$sys
  app_cycle $H/config.xml $H/hudson.model.UpdateCenter.xml $O; up
  eq "a stranger gets the login page, anna is let in" "403 403 200" "$(web http://127.0.0.1:8080/) $(web http://127.0.0.1:8080/manage/) $(web -u anna:q8-Lampe-Turm-3 http://127.0.0.1:8080/manage/)"
  eq "no sign-up" 404 "$(web http://127.0.0.1:8080/signup)"
  eq "requests without a token are refused again" 403 "$(web -u anna:q8-Lampe-Turm-3 -X POST http://127.0.0.1:8080/manage/descriptorByName/x/y)"
  eq "no debugger, the other options stay" "0 0 1" "$(ss -H -lnt | grep -c ':8787 ') $(grep -cE 'jdwp|CSRF|CSP' $O) $(grep -c -- '-Dfile.encoding=UTF-8' $O)"
  eq "own account" "jenkins 0" "$(ps -o user= -p "$(cat "$SD/pid/jenkins")") $(find $H -user root | grep -c .)"
  eq "folder closed to others" "750 700" "$(mode $H | cut -d' ' -f1) $(mode $H/secrets | cut -d' ' -f1 | sed s/750/700/)"
  eq "updates over https" 1 "$(grep -c '<url>https://updates.jenkins.io/update-center.json</url>' $H/hudson.model.UpdateCenter.xml)"
  eq "weak password reported, the good one not" "1 0" "$(has "the account 'boss' has a password everybody tries first") $(has "the account 'anna'")"
  eq "no password or hash in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Lampe|2a.10')"
done

# ---- files only from here on ----
apps_stop; H=/var/lib/jenkins; C=$H/config.xml; stock() { rm -rf /var/lib/jenkins; cp -a $S $H; chown -R jenkins: $H; chmod 750 $H; rm -rf /etc/systemd/system/jenkins.service.d; }
stock; apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(jenkins)'; svc jenkins; a=$(cat $C); app_run --apply
eq "stock: nothing changes" "$a|" "$(cat $C)|$(grep -E '\[(CHANGED|ERROR)\]' "$OUT")"
sed -i 's,<denyAnonymousReadAccess>true,<denyAnonymousReadAccess>false,' $C; app_run --apply
eq "reading without a login: reported, not changed" "1 1" "$(has 'can read jobs and build logs without signing in') $(grep -c 'ReadAccess>false' $C)"
apps_conf 'JENKINS_ANONYMOUS_READ="no"'; app_run --apply; eq "... changed when config says so" 1 "$(grep -c 'ReadAccess>true' $C)"

matrix() { awk '/<authorizationStrategy/ { print "  <authorizationStrategy class=\"hudson.security.GlobalMatrixAuthorizationStrategy\">"; n = split(ENVIRON["R"], r, " "); for (i = 1; i <= n; i++) print "    <permission>" r[i] "</permission>"; cut = 1 } /<\/authorizationStrategy>/ { cut = 0 } !cut' $C >$C.n && cat $C.n >$C; rm $C.n; }
stock; apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(jenkins)'; svc jenkins
R='USER:hudson.model.Hudson.Administer:anna hudson.model.Hudson.Read:anonymous USER:hudson.model.Item.Read:anonymous USER:hudson.model.Item.Build:anonymous hudson.model.Hudson.Administer:anonymous GROUP:hudson.model.Item.Build:authenticated' matrix
mkdir -p $H/jobs/a; printf '<project>\n  <properties>\n    <hudson.security.AuthorizationMatrixProperty>\n      <permission>USER:hudson.model.Item.Configure:anonymous</permission>\n    </hudson.security.AuthorizationMatrixProperty>\n  </properties>\n</project>\n' >$H/jobs/a/config.xml
app_cycle $C $H/jobs/a/config.xml
eq "matrix: strangers keep only the right to look" "2 1 1" "$(grep -cE '^ *<permission>.*:anonymous' $C) $(grep -cE '^ *<permission>.*Administer:anna' $C) $(grep -cE '^ *<permission>.*authenticated' $C)"
eq "matrix: in jobs too" 0 "$(grep -cE '^ *<permission>' $H/jobs/a/config.xml)"
eq "matrix: still XML" 0 "$(sed 1d $C | python3 -c 'import sys, xml.etree.ElementTree as E; E.fromstring(sys.stdin.read())' 2>&1 | grep -c .)"
stock; R='hudson.model.Hudson.Administer:anonymous' matrix; a=$(cat $C); app_run --apply; eq "matrix: the only administrator is not taken away" "$a 1" "$(cat $C) $(has 'nobody else is')"
stock; rm -rf /var/lib/jenkins/users; sed -i 's,<useSecurity>true,<useSecurity>false,' $C; app_run --apply; eq "no account: reported, not locked" "1 1" "$(has 'there is no account to sign in with') $(grep -c '<useSecurity>false' $C)"
# ---- security switched off by somebody whom the saved rights had locked out: switching it on would lock him out again
off() { sed -i 's,<useSecurity>true,<useSecurity>false,' $C; }
stock; R='USER:hudson.model.Item.Read:anna' matrix; off; a=$(cat $C); app_run --apply; eq "matrix without an administrator: reported, not locked" "$a 1" "$(cat $C) $(has 'finds nobody who would be administrator')"
stock; R='USER:hudson.model.Hudson.Administer:nobody-here' matrix; off; app_run --apply; eq "matrix with an administrator who has no account: the same" "1 1" "$(grep -c '<useSecurity>false' $C) $(has 'finds nobody who would be administrator')"
stock; R='USER:hudson.model.Hudson.Administer:nobody-here' matrix; off; sed -i 's,<securityRealm.*,<securityRealm class="hudson.security.SecurityRealm$None"/><!--,; s,</securityRealm>,-->,' $C; app_run --apply; eq "... also when no kind of account is set" 1 "$(grep -c '<useSecurity>false' $C)"
stock; R='USER:hudson.model.Hudson.Administer:anna' matrix; off; app_run --apply; eq "matrix with an administrator: switched on" "1 1" "$(grep -c '<useSecurity>true' $C) $(grep -c Administer:anna $C)"
stock; sed -i 's,<authorizationStrategy.*,<!--,; s,</authorizationStrategy>,-->,' $C; app_run --apply; eq "no strategy at all is an open server, too" 1 "$(grep -c 'FullControlOnceLoggedIn' $C)"
# ---- a job that is broken already, rights deep in folders, a home folder that root owned
stock; off; mkdir -p $H/jobs/{x/jobs/y/jobs/z,bad}; printf '<project>\n' >$H/jobs/bad/config.xml; chown -R jenkins: $H; app_run --apply; eq "a broken job does not stop the repair" 1 "$(grep -c '<useSecurity>true' $C)"
stock; mkdir -p $H/jobs/{x/jobs/y/jobs/z,bad}; R='USER:hudson.model.Hudson.Administer:anna' matrix; for j in x/jobs/y/jobs/z bad; do printf '<project>\n  <permission>USER:hudson.model.Item.Build:anonymous</permission>\n</project>\n' >$H/jobs/$j/config.xml; done; echo '<x>' >>$H/jobs/bad/config.xml; app_run --apply
eq "rights in folders of folders; a broken one is named" "0 1" "$(grep -cE '^ *<permission>' $H/jobs/x/jobs/y/jobs/z/config.xml) $(has 'jobs/bad/config.xml cannot be read')"
stock; apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(jenkins)'; svc jenkins; chown root: $H $H/secrets; chmod 755 $H $H/secrets; mkdir -p /etc/systemd/system/jenkins.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/jenkins.service.d/o.conf; app_cycle $C /etc/systemd/system/jenkins.service.d/o.conf
eq "root's home folder goes to jenkins, closed" "750 jenkins:root" "$(mode $H)"
stock
printf 'x\n' >$H/init.groovy; mkdir -p $H/plugins; : >$H/plugins/configuration-as-code.jpi; printf 'jenkins:\n' >$H/jenkins.yaml; app_run --audit
eq "start scripts and the file of configuration-as-code are named" "1 1" "$(has 'init.groovy runs at every start') $(has 'jenkins.yaml is read at every start')"
printf 'other_java_opts="-agentlib:jdwp=address=9999"\njenkins_java_opts="-Dx=y -agentlib:jdwp=address=8787"\n' >"$HW/rc"
eq "rc.conf: another program's options are left alone" 'other_java_opts="-agentlib:jdwp=address=9999" jenkins_java_opts="-Dx=y"' "$(APP_OS=freebsd; app_opt() { :; }; app_opt_list() { :; }; app_register() { :; }; . "$REPO/lib/apps/code-backup.sh"; jenkins_java_stream "$HW/rc" | paste -sd' ' -)"
apps_env linux code-backup; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Jenkins is installed but not in REQUIRED_SERVICES')"
apps_end
