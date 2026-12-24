#!/usr/bin/env bash
# bacula_fd_stream (lib/common.sh), used by 50-services.sh: Director blocks not in BACULA_DIRECTORS are commented out and
# the BACULA_MONITORS ones get Monitor = yes. With bacula-fd installed, the real bacula-fd -t must accept the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^bacula_fd_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat >"$T/fd.conf" <<'CONF'
Director {
  Name = shed-dir
  Password = "qa-pass-one"
}
Director {
  Name = "shed-mon"
  Password = "qa-pass-two"
  Monitor = no
}
Director {
  Name = elsewhere-dir
  Password = "qa-pass-three"
}
FileDaemon {
  Name = shed-fd
  FDport = 9102
  WorkingDirectory = /var/lib/bacula
  Pid Directory = /run/bacula
  Maximum Concurrent Jobs = 20
  FDAddress = 0.0.0.0
}
Messages {
  Name = Standard
  director = shed-dir = all, !skipped, !restored
}
CONF
BACULA_DIRECTORS=(shed-dir shed-mon) BACULA_MONITORS=(shed-mon)
bacula_fd_stream "$T/fd.conf" >"$T/o"
eq "the third director commented out" 4 "$(grep -c '^# disabled by cp scripts: ' "$T/o")"
eq "its name line is among them" 1 "$(grep -c '^# disabled by cp scripts:   Name = elsewhere-dir' "$T/o")"
eq "the listed director kept" 1 "$(grep -cx '  Name = shed-dir' "$T/o")"
eq "monitor gets Monitor = yes" 1 "$(grep -cx '  Monitor = yes' "$T/o")"
eq "Monitor = no gone" 0 "$(grep -c 'Monitor = no' "$T/o")"
eq "FileDaemon and Messages untouched" 1 "$(diff <(sed -n '/^FileDaemon/,$p' "$T/fd.conf") <(sed -n '/^FileDaemon/,$p' "$T/o") >/dev/null && echo 1)"
bacula_fd_stream "$T/o" >"$T/o2"; eq "a hardened file is unchanged" 1 "$(cmp -s "$T/o" "$T/o2" && echo 1)"
BACULA_DIRECTORS=() BACULA_MONITORS=()
eq "no list: nothing changed" 1 "$(cmp -s <(bacula_fd_stream "$T/fd.conf") "$T/fd.conf" && echo 1)"
printf 'Director {\n  Name = m2\n  Password = "x"\n}\n' >"$T/m.conf"; BACULA_MONITORS=(m2)
eq "Monitor = yes added to a block without it" "  Monitor = yes" "$(bacula_fd_stream "$T/m.conf" | sed -n 4p)"
BACULA_MONITORS=()
if command -v bacula-fd >/dev/null 2>&1 && [[ -f /etc/bacula/bacula-fd.conf ]]; then
  BACULA_DIRECTORS=(shed-dir shed-mon) BACULA_MONITORS=(shed-mon)
  sed -e 's|/var/lib/bacula|/tmp|; s|/run/bacula|/tmp|' "$T/o" >"$T/real.conf"
  eq "bacula-fd -t accepts the result" 0 "$(bacula-fd -t -c "$T/real.conf" >/dev/null 2>&1; echo $?)"
  eq "stock bacula-fd.conf: monitor only gets nothing new when listed" 1 "$(BACULA_DIRECTORS=($(awk '/^Director/{d=1} d&&/Name *=/{sub(/.*= */,"");print} /^}/{d=0}' /etc/bacula/bacula-fd.conf)) BACULA_MONITORS=(); cmp -s <(bacula_fd_stream /etc/bacula/bacula-fd.conf) /etc/bacula/bacula-fd.conf && echo 1)"
fi
echo "bacula: $pass passed, $fail failed"; (( fail == 0 ))
