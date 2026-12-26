#!/usr/bin/env bash
# lib/apps/media-games.sh, Jellyfin. It is not in Debian or Ubuntu: first its settings files as version 10.11 writes them,
# on both systems, with a stand-in for the program; then the real server from its own package source, when that can be reached.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
really_stops() { # the harness only notes a stop and waits 0.3 s at a restart; a real program must have ended, as with systemd
  sed -i -e 's#^SD=.*#&\nended() { local p; p=$(cat "$SD/real/$1" 2>/dev/null); [[ -n $p ]] || return 0; kill "$p" 2>/dev/null; for i in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; kill -9 "$p" 2>/dev/null; rm -f "$SD/real/$1"; }#' \
    -e 's#\[\[ -s $SD/real/$n \]\] \&\& kill .*sleep 0.3#ended "$n"#' -e 's#stop) rm -f .*;;#stop) rm -f "$SD/active/$n"; ended "$n" ;;#' "$FAKE/svc-do"
  eq "the stand-in waits" 2 "$(grep -c 'ended "\$n"' "$FAKE/svc-do")"; }
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] || continue; p=$(cat "$p"); kill "$p" 2>/dev/null; for _ in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; done; return 0; }
apps_need sqlite3 sqlite3; apps_need curl curl ca-certificates; apps_need python3 python3
id jellyfin >/dev/null 2>&1 || useradd -r -d /var/lib/jellyfin jellyfin
x() { python3 -I -c 'import sys,xml.etree.ElementTree as e; print("|".join((i.text or "") for i in e.parse(sys.argv[1]).findall(sys.argv[2])))' "$1" "$2"; }
FAKED=""; [[ -e /usr/bin/jellyfin ]] || { printf '#!/bin/sh\n' >/usr/bin/jellyfin; chmod 755 /usr/bin/jellyfin; FAKED=1; }
printf '#!/bin/sh\n' >/usr/local/bin/convert-film; chmod 755 /usr/local/bin/convert-film
files() { # settings folder, data folder
  mkdir -p $1 $2/data
  cat >$1/system.xml <<'X'
<?xml version="1.0" encoding="utf-8"?>
<ServerConfiguration xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <LogFileRetentionDays>3</LogFileRetentionDays>
  <IsStartupWizardCompleted>false</IsStartupWizardCompleted>
  <EnableMetrics>true</EnableMetrics>
  <QuickConnectAvailable>true</QuickConnectAvailable>
  <ServerName>films</ServerName>
  <PluginRepositories>
    <RepositoryInfo>
      <Name>Jellyfin Stable</Name>
      <Url>https://repo.jellyfin.org/files/plugin/manifest.json</Url>
      <Enabled>true</Enabled>
    </RepositoryInfo>
    <RepositoryInfo>
      <Name>More</Name>
      <Url>http://plugins.example.net/manifest.json</Url>
      <Enabled>true</Enabled>
    </RepositoryInfo>
  </PluginRepositories>
</ServerConfiguration>
X
  cat >$1/network.xml <<'X'
<?xml version="1.0" encoding="utf-8"?>
<NetworkConfiguration xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <BaseUrl />
  <EnableHttps>false</EnableHttps>
  <CertificatePassword>Zertifikat-9</CertificatePassword>
  <InternalHttpPort>8096</InternalHttpPort>
  <EnableUPnP>true</EnableUPnP>
  <EnableRemoteAccess>true</EnableRemoteAccess>
  <KnownProxies>
    <string>192.0.2.5</string>
    <string>0.0.0.0/0</string>
  </KnownProxies>
  <RemoteIPFilter />
</NetworkConfiguration>
X
  printf '<?xml version="1.0"?>\n<EncodingOptions>\n  <EncoderAppPath>/usr/local/bin/convert-film</EncoderAppPath>\n</EncodingOptions>\n' >$1/encoding.xml
  printf '{\n    "Serilog": {\n        "MinimumLevel": {\n            "Default": "Fatal",\n            "Override": { "Microsoft": "Warning" }\n        }\n    }\n}\n' >$1/logging.json
  rm -f $2/data/jellyfin.db; sqlite3 $2/data/jellyfin.db "create table Users(Id text, Username text, Password text); create table Permissions(Id integer, UserId text, Kind integer, Value integer);
    insert into Users values('1','boss',null),('2','anna','\$PBKDF2\$x'),('3','guest',''); insert into Permissions values(1,'1',0,1),(2,'2',0,1),(3,'3',0,0);"
  chown -R jellyfin: $1 $2; chmod 644 $1/*
}
for sys in linux freebsd; do
  apps_env $sys media-games; if [[ $sys == linux ]]; then E=/etc/jellyfin; V=/var/lib/jellyfin; rm -f /etc/default/jellyfin; else V=/var/db/jellyfin; E=$V/config; printf 'jellyfin_enable="YES"\n' >/etc/rc.conf; fi
  files $E $V; svc jellyfin 8096; apps_conf 'REQUIRED_SERVICES=(jellyfin)'
  app_cycle $E/system.xml $E/network.xml $E/logging.json $E/encoding.xml
  eq "metrics page off, log on" "false 1" "$(x $E/system.xml EnableMetrics) $(grep -c '"Default": "Information"' $E/logging.json)"
  eq "only the real proxy is trusted" "192.0.2.5" "$(x $E/network.xml KnownProxies/string)"
  eq "what the README may need stays" "8096 true films" "$(x $E/network.xml InternalHttpPort) $(x $E/network.xml EnableUPnP) $(x $E/system.xml ServerName)"
  eq "reported: setup, plugins, router, converter" "1 1 1 1" "$(has 'first setup was never finished') $(has 'plugins also come from http://plugins.example.net') $(has EnableUPnP) $(has /usr/local/bin/convert-film)"
  eq "reported: accounts without a password" "1 1 0" "$(has "administrator 'boss' has no password") $(has "user 'guest' has no password") $(has "'anna'")"
  eq "private" "640 640 0" "$(mode $E/network.xml | cut -c1-3) $(mode $E/system.xml | cut -c1-3) $(cat "$OUT" "$LOG" | grep -c Zertifikat)"
done
apps_env linux media-games; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Jellyfin is installed but not in REQUIRED_SERVICES')"

# ---- the real server ----
. /etc/os-release; [[ -n $FAKED ]] && rm -f /usr/bin/jellyfin; rm -rf /etc/jellyfin /var/lib/jellyfin
if curl -fsS -m 20 https://repo.jellyfin.org/jellyfin_team.gpg.key -o /etc/apt/trusted.gpg.d/jellyfin.asc 2>/dev/null && echo "deb https://repo.jellyfin.org/$ID $VERSION_CODENAME main" >/etc/apt/sources.list.d/jellyfin.list &&
   { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends jellyfin-server; } >"$HW/apt" 2>&1 </dev/null && command -v jellyfin >/dev/null; then
  sys=linux; apps_env linux media-games; really_stops; E=/etc/jellyfin; mkdir -p $E /var/lib/jellyfin /var/cache/jellyfin /var/log/jellyfin; chown jellyfin: $E /var/lib/jellyfin /var/cache/jellyfin /var/log/jellyfin; svc jellyfin 8096
  svc_hook jellyfin "HOME=/var/lib/jellyfin setpriv --reuid jellyfin --regid jellyfin --clear-groups \$(command -v jellyfin) --nowebclient -d /var/lib/jellyfin -c $E -C /var/cache/jellyfin -l /var/log/jellyfin >$HW/jf 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 450); do grep -q 'Startup complete' $HW/jf && exit 0; sleep 0.2; done; exit 1"
  "$FAKE/svc-do" restart jellyfin; for i in $(seq 60); do [[ -f $E/system.xml ]] && break; sleep 1; done
  echo "real Jellyfin: $(dpkg-query -W -f '${Version}' jellyfin-server), runs: $(ss -Hlnt | grep -c ':8096 ')"
  [[ -f $E/system.xml ]] && { sed -i 's#<EnableMetrics>false#<EnableMetrics>true#' $E/system.xml; "$FAKE/svc-do" restart jellyfin
    for i in $(seq 60); do [[ $(curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8096/metrics) == 200 ]] && break; sleep 1; done
    eq "real: the metrics page is open" 200 "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8096/metrics)"
    apps_conf 'REQUIRED_SERVICES=(jellyfin)'; APP_WAIT=90 app_run --apply; eq "real: off after the run" false "$(x $E/system.xml EnableMetrics)"
    for i in $(seq 60); do [[ $(curl -s -m 3 http://127.0.0.1:8096/System/Info/Public) == *Version* ]] && break; sleep 1; done
    eq "real: it answers, the metrics page does not" "1 0" "$(curl -s -m 5 http://127.0.0.1:8096/System/Info/Public | grep -c Version) $(curl -s -m 5 http://127.0.0.1:8096/metrics | grep -c '^# HELP')"
    a=$(_state $E/system.xml $E/network.xml); app_run --apply; eq "real: again no change" "$a" "$(_state $E/system.xml $E/network.xml)"; }
else echo "SKIP the part with the real Jellyfin: its package source cannot be used here ($(tail -1 "$HW/apt" 2>/dev/null))"; fi
apps_end
