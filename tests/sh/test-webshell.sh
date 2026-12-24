#!/usr/bin/env bash
# 70-media.sh: web shells in the web roots. Runs as root in a container (tests/run-tests.sh); the pattern part runs anywhere.
# The samples are written with placeholders and put together at run time, so that antivirus programs leave this file alone:
# G/P/R/C = the request arrays, SY EV SX PT EX B6 = the PHP functions.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
export CP_STATE_DIR; CP_STATE_DIR=$(mktemp -d); . "$REPO/lib/common.sh"; F=$CP_STATE_DIR/p.txt
x() { sed -e 's/{G}/$_GE''T/g; s/{P}/$_POS''T/g; s/{R}/$_REQUES''T/g; s/{C}/$_COOKI''E/g' -e 's/{SY}/sys''tem/g; s/{EV}/ev''al/g; s/{SX}/shell_ex''ec/g; s/{PT}/pass''thru/g; s/{EX}/ex''ec/g; s/{B6}/base64_dec''ode/g' -e 's/{JR}/Runtime.getRun''time()/g; s/{JP}/request.getPara''meter/g' -e 's/{O}/<?ph''p/g'; }
k() { x <<<"$1" >"$F"; webshell_kind "$F"; }
while IFS= read -r l; do eq "shell: $l" shell "$(k "$l")"; done <<'E'
{O} {SY}({G}["c"]); ?>
{O} @{EV}({P}['x']);
{O} echo {SX}( {R}[cmd] ); ?>
{O} {G}[0]({G}[1]); ?>
{O} {PT}({B6}({C}['q'])); ?>
{O} echo `{G}[c]`; ?>
<% {JR}.{EX}({JP}("c")); %>
E
while IFS= read -r l; do eq "only reported: $l" maybe "$(k "$l")"; done <<'E'
{O} {EV}({B6}("aGk=")); ?>
{O} DB::{EX}({P}["sql"]); ?>
{O} $db->{EX}({P}["sql"]); ?>
{O} $db -> {EX}( {P}["sql"] ); ?>
{O} $q = "SELECT * FROM t"; {SY}({G}["c"]); ?>
{O} $sig = array('{EV}({B6}(', '{SY}({G}'); foreach ($sig as $s) if (strpos($f, $s)) echo $f; ?>
{O} require 'app.php'; {SY}({G}["c"]); ?>
{O} echo {SX}("ping -c 1 " . {G}["host"]); ?>
E
while IFS= read -r l; do eq "harmless: $l" "" "$(k "$l")"; done <<'E'
{O} echo htmlspecialchars({G}["name"]); ?>
{O} $r = $pdo->{EX}($sql); $db->{EX}("DELETE FROM t"); ?>
{O} $r = $db->query("SELECT * FROM t ORDER BY `{G}[sort]`"); ?>
{O} $x = {B6}({P}['img']); file_put_contents($f, $x); ?>
{O} curl_{EX}($ch); if (preg_match('/a/', {G}['q'])) echo 1; ?>
<script>document.{EV} = 1; {SY}.start();</script>
E
printf '{O}\n$q = "SELECT * FROM t\n ORDER BY `{G}[sort]`";\n$pdo->{EX}($q);\n' | x >"$F"; eq "SQL backticks in a string over two lines" "" "$(webshell_kind "$F")"
{ echo '{O} {SY}({G}["c"]);'; for i in {1..20}; do echo "echo $i;"; done; } | x >"$F"; eq "a longer page is only reported" maybe "$(webshell_kind "$F")"
if (( EUID == 0 )) && { [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]]; }; then
  W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
  R=/var/www/html; mkdir -p $R/app; echo '{O} {SY}({G}["c"]); ?>' | x >$R/.x.php; echo '{O} {EX}("ping " . {G}["h"]); ?>' | x >$R/app/ping.php; echo '<?php echo 1; ?>' >$R/index.php
  echo '{O} DB::{EX}({P}["q"]); ?>' | x >$R/app/db.php
  run() { (cd "$W" && CP_ASSUME_YES=1 bash ./70-media.sh "$1" >"$W/$2" 2>&1 </dev/null); }
  run --audit audit; eq "audit deletes nothing" 4 "$(find $R -name '*.php' | wc -l)"; run --apply out
  eq "web shell deleted" 0 "$(find $R -name .x.php | wc -l)"; eq "copy kept" 1 "$(find "$CP_STATE_DIR" -name .x.php | wc -l)"
  eq "other pages stay" 3 "$(find $R -name '*.php' | wc -l)"; eq "ping and database page reported" 2 "$(grep -c 'REPORT.*web page that' "$W/out")"
  (( fail )) && grep -h "web" "$W/out" | cut -c1-200; rm -f $R/app/ping.php $R/app/db.php $R/index.php
fi
echo "webshell: $pass passed, $fail failed"; (( fail == 0 ))
