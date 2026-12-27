#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh), Linux: the README's command-line option for a variable of /etc/default (FILE:VAR) while a
# drop-in of the unit resets ExecStart and adds the same option behind $VAR. Before, the option then stood twice and the
# program refused to start, so the README's value was put back. The drop-in's own copy goes ("--opt=x" and "--opt x"), the rest
# of its line stays (for a plain switch also the word behind it), and the program starts with the README's value. A second run changes nothing.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
U=/etc/systemd/system/qa-shop.service; D=$U.d/40-extra.conf; A=/etc/default/qa-shop
# the stand-in program: it refuses an option that is given twice, as most do
hook='. '$A'; l=$(grep "^ExecStart=/" '$D' | sed "s|\$ARGS|$ARGS|"); [[ $(grep -oE -- "--data-dir" <<<"$l" | wc -l) -le 1 ]]'
for form in '--data-dir=/var/tmp/x' '--data-dir /var/tmp/x'; do
  apps_env linux ""; mkdir -p $U.d
  printf '[Service]\nEnvironmentFile=%s\nExecStart=/usr/local/sbin/qa-shop $ARGS\n' $A >$U
  printf '[Service]\nExecStart=\nExecStart=/usr/local/sbin/qa-shop $ARGS %s --verbose\n' "$form" >$D
  printf 'ARGS="--port 8080"\n' >$A
  svc qa-shop 8080; svc_hook qa-shop "$hook"
  apps_conf 'REQUIRED_SERVICES=(qa-shop)' "README_SETTINGS=('qa-shop | $A:ARGS | --data-dir | /var/lib/shop')"
  app_cycle $A $D
  eq "$form: the README's value is in the variable" '--port 8080 --data-dir=/var/lib/shop' "$(. $A; echo "$ARGS")"
  eq "$form: the drop-in's own copy is gone, the rest of its line stays" 'ExecStart=/usr/local/sbin/qa-shop $ARGS --verbose' "$(grep '^ExecStart=/' $D)"
  eq "$form: the program starts with it" 0 "$(bash -c "$hook"; echo $?)"
  eq "$form: nothing was refused" 0 "$(grep -c 'did not run\|refused' "$OUT")"
  rm -rf $U $U.d $A
done
# a plain switch (VALUE "-"): the drop-in's copy goes, and the word behind it is a real argument of the program that stays
hook2='. '$A'; l=$(grep "^ExecStart=/" '$D' | sed "s|\$ARGS|$ARGS|"); [[ $(grep -oE -- "--verbose" <<<"$l" | wc -l) -le 1 && $l == *" /srv/shop/site.conf"* ]]'
apps_env linux ""; mkdir -p $U.d
printf '[Service]\nEnvironmentFile=%s\nExecStart=/usr/local/sbin/qa-shop $ARGS\n' $A >$U
printf '[Service]\nExecStart=\nExecStart=/usr/local/sbin/qa-shop $ARGS --verbose /srv/shop/site.conf\n' >$D
printf 'ARGS="--port 8080"\n' >$A
svc qa-shop 8080; svc_hook qa-shop "$hook2"
apps_conf 'REQUIRED_SERVICES=(qa-shop)' "README_SETTINGS=('qa-shop | $A:ARGS | --verbose | -')"
app_cycle $A $D
eq "switch: the README's switch is in the variable" '--port 8080 --verbose' "$(. $A; echo "$ARGS")"
eq "switch: only the drop-in's switch goes, its argument stays" 'ExecStart=/usr/local/sbin/qa-shop $ARGS /srv/shop/site.conf' "$(grep '^ExecStart=/' $D)"
eq "switch: the program starts" 0 "$(bash -c "$hook2"; echo $?)"
rm -rf $U $U.d $A
apps_end
