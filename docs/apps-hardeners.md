# Settings of server programs: how to add one

`110-apps-desktop.sh` and `freebsd/110-apps-desktop.sh` end with `lib/apps.sh`, which runs every file in `lib/apps/`. One program is
two new files and no change to any other:

* `lib/apps/NAME.sh`: which program it is, and the settings it should have (Linux and FreeBSD in the same file)
* `tests/sh/test-app-NAME.sh`: its test, with the real program where there is a package

`lib/apps/ngircd.sh` and `tests/sh/test-app-ngircd.sh` are the example to copy.

## What the loader does for you

* A file is only run when the program is **installed** (`have=`) and the README **requires** it: a `REQUIRED_SERVICES`, `REQUIRED_PACKAGES`
  or `INSTALL_PACKAGES` entry equal to the key, a unit, the rc.d name or one of `names=`. Otherwise it prints "its settings are not reviewed".
* Settings are collected on copies first. An audit prints each one (`file: key: old -> new (why)`) and one `WOULD CHANGE` line.
* An apply waits for `FORENSICS_DONE`, honours `NAME_FIX="no"`, backs every file up, writes, runs the program's own config test, restarts the
  service if it was running, and checks that it runs and **listens on the same ports as before**. If not, everything goes back (files, modes,
  owners, steps) and the settings are tried **one at a time**: only the one that is refused stays out, with a `REPORT`.
* A service that was stopped but is enabled is started afterwards; settings it does not start with go back, unless it does not start with the
  old ones either. Two runs in a row change nothing the second time.
* A program whose config test failed before the run gets one report and no restart. One without a config test whose file is newer than the running
  program is named before the restart: the file may have been broken before the run.
* Each program runs in a subshell. A crash is an `ERROR` line, undoes what was half written, and the next program goes on.

## The file

```bash
app_opt EXAMPLE_ALLOW ""                 # default of every option you read, or set -u ends the hardener with an older config.conf
app_opt_list EXAMPLE_NETWORKS            # the same for a list option
app_register example "Example server" have="exampled" unit="example exampled" rc="example" names="exampleserver"

example_harden() {                       # KEY with "-" as "_", then _harden
  local conf; conf=$(app_file "$APP_ETC/example/example.conf" "$APP_ETC/example.conf") || return 0
  app_layers "$conf" "${conf%/*}"/conf.d/*.conf
  app_set eq @ allow_anonymous no "anyone could log in" unset=ok
  app_secret "$conf" example "it holds the admin password"
  app_commit check="exampled -t -c $conf" done="no anonymous logins, settings private"
}
```

`app_register KEY "Title" have="..." unit="..." rc="..." [names="..."] [switch=NAME_FIX] [web=yes] [always=yes] [run=FUNCTION] [os=linux|freebsd]`

| Part | Meaning |
|---|---|
| `KEY` | the file's name without `.sh`; lower case, digits, `-` |
| `have` | commands or absolute paths (patterns allowed); one of them is enough |
| `unit` | systemd units, without `.service`; all that exist are restarted. `openvpn@*` = every running instance |
| `rc` | rc.d script names on FreeBSD |
| `names` | other words a README may use for it |
| `switch` | the option that turns it off; default `KEY_FIX` in capitals |
| `web=yes` | a web application: also reviewed when apache2, nginx, lighttpd or PHP-FPM is required; no service is restarted |
| `always=yes` | reviewed when it is installed, also when the README does not name it (then it is not started when it was stopped). Only for programs whose settings are safe to correct in every case |

One owner for each program: when a module changes its settings already (`grep` for it in `50-services.sh`, `110-apps-desktop.sh` and the same two
in `freebsd/`), move that part here instead of adding a second one. `tests/sh/test-apps-owner.sh` runs both modules twice.

A file may register several programs. Functions must start with the key (`example_...`); a name the library uses is refused by the test.
In a hardener: `$APP_OS` (`linux`, `freebsd`), `$APP_ETC` (`/etc`, `/usr/local/etc`), `$APP_UNIT`, `$APP_UNITS`, `$APP_TITLE`, `$APP_KEY`, and from
`lib/common.sh` `report`, `info`, `end_warn`, `is_pkg_file`, `in_list`. Do not call `fix`, `backup_file`, `sed -i` or `systemctl` yourself.

## Wanting a setting

`app_set SHAPE FILE KEY VALUE "why" [ok=RULE]... [unset=ok] [first] [secret] [create]`
`app_drop SHAPE FILE KEY "why" [if=REGEX]` comments a key out (only values that match). `app_get SHAPE FILE KEY [first]` prints the value in effect, 1 when not set.

| Shape | For | KEY |
|---|---|---|
| `eq` | `key = value` | `key` |
| `sp` | `key value` | `key` |
| `colon` | `key: value`, flat | `key` |
| `sh` | `VAR="value"`, `/etc/default/*` | `VAR` |
| `ini` | sections, TOML too | `[section]key`, `[[table]]key`, `key` above the first section |
| `yaml` | a scalar by path | `a/b/c`, `list/0/x`, `list/*/x` (each item) |
| `json` | a value by path; comments and trailing commas are fine | `a/b/0/c` |
| `xml` | element text or attribute | `server/auth/password`, `server/port@secure` |
| `eqw`, `eqp` | `eq` for files where a `# x` behind a value belongs to it (vsftpd); for Postfix' main.cf, whose values may go on over several lines | `key` |
| `eqx` | Exim's configure: only the part above the first `begin` | `key` |
| `nest` | `name { key value; }`: nginx, BIND, ISC dhcpd | `http/ssl_protocols`, `options/recursion` |
| `brace` | `name { key = value }`: dovecot, keepalived, lighttpd, FreeRADIUS | `ssl/key`, `key` |
| `sect` | a header line and what follows it: HAProxy, unbound.conf | `global/maxconn` |
| `tag` | `<Name x> ... </Name>`: Apache, ProFTPD, collectd | `Directory "/var/www"/Options` |
| `lua` | Prosody | `VirtualHost "example.org"/key`, `key` |
| `words` | `key value`, where the key may be several words | `disable monitor` |
| `php` | PHP settings files | `$wgX`, `$cfg['Servers'][$i]['X']`, `define:WP_DEBUG`, `=>array_key` |

* Everything else in the file stays: comments, order, quotes, indentation, line ends. The line **in effect** is changed; other active lines of the key
  with a wrong value are commented out. A missing key goes behind its commented example or at the end of its section.
* `VALUE` is written as the format wants it. JSON: `true`, `12`, `'"text"'`, `[]`. YAML text that needs quotes: `'"text"'`. PHP: `false`, `"'text'"`.
* `ok=RULE` accepts what is there: `">=12"`, `"<=30"`, `"~regex"`, `"!~regex"` (value in lower case; no `{n}`: Debian's awk lacks it; no empty
  alternative: write `(a|b)?`, not `(a|b|)`, which FreeBSD refuses, here and in every other pattern). Several `ok=`: one is enough.
  `yes`, `true` and `on` are the same value, so are `no`, `false`, `off`.
* `unset=ok`: a missing key is fine, the program's default is right. Say so whenever it is true: a key an old version lacks costs a restart.
* `first`: this program takes the first line of a repeated key (most take the last). `secret`: values are not printed. `create`: make the file.
* `FILE` = `@` after `app_layers MAIN DIR/*.conf`: all the files the program reads, in that order. The key is corrected wherever it is set.
* A key, option, mode or owner that `README_SETTINGS` names is left alone by every `app_` helper: the README's value is written after all hardeners.
* When the editor cannot do it (a bad value in an inline YAML map, a broken JSON file) the player gets a `REPORT` with the setting.

Other changes, collected and undone in the same way:

| Helper | Does |
|---|---|
| `app_edit FILE "why" FUNCTION [ARGS]` | anything the shapes do not cover (blocks with braces, haproxy sections, access lists): `FUNCTION COPY ARGS` prints the whole new text. Must be idempotent |
| `app_off FILE REGEX "why"` | comments out active lines that match (in lower case) |
| `app_arg WHERE OPTION VALUE "why" [ok=] [unset=ok] [front[=WORD]]` | an option on the command line; `front`: a new one stands behind the program (behind `WORD`), for programs that stop at the first folder name. WHERE: `/etc/default/x:ARGS`, `rc:x_flags`, `unit` (ExecStart). `"-l\|--listen"` = spellings of one option; VALUE `-` = a flag |
| `app_arg_drop WHERE OPTION "why" [value] [if=REGEX]` | removes it; `value`: the next word belongs to it. `app_arg_get WHERE OPTION` reads it |
| `app_rc VAR VALUE "why"` | a variable of rc.conf in every file that sets it (does nothing on Linux) |
| `app_dropin KEY VALUE "why"` | a property of the systemd unit, `User` or `[Unit]Key` (does nothing on FreeBSD) |
| `app_user ACCOUNT "why" [own="DIR\|FILE ..."]` | runs as ACCOUNT again after somebody made it root; root's files there go to ACCOUNT, and back when it is refused. On FreeBSD the service is stopped before they change hands. A folder others use too (`/var/log`, `/var/lib`) is skipped: name the program's own file as well. Look first at what the program only reads as root |
| `app_secret FILE ACCOUNT "why"` | others cannot read it, the service still can. `app_nowrite FILE "why"`: only its owner may change it |
| `app_do "what" FUNCTION [UNDO] [ARGS]` | a command of the program (a database account, a key). Only ask for it when it is needed |
| `app_password LABEL` | a new password, written to `generated-passwords.txt` once it is used. `app_weak_password VALUE [NAME]`: empty, short or well known |
| `app_together` ... `app_apart` | settings that only work together: accepted or refused as one |

## Writing them: `app_commit`

`app_commit [check="COMMAND"] [how=restart|reload|none] [wait=SECONDS] [closes="PORT ..."] [probe="COMMAND"] [done="text"]`

* `check`: the program's config test, run on the real files. It must exit 0; when it already failed before, nothing is changed. It may be a function; name its
  variables with the program's prefix, `app_commit` has some of its own.
* `closes`: ports that go away on purpose (a plain-text port, a debug port). Without it, a lost port puts everything back.
* `probe`: must still succeed afterwards if it did before: `probe="app_http_ok http://127.0.0.1:3000/login"`,
  tried once a second for `wait=` seconds, at least five times. `wait`: seconds a slow program (Java) needs, default 20.
* Several commits in one hardener are fine, for example when one part needs no restart.

## What to change, report or leave

* The README's service must work for its users afterwards. Never change ports, the listen address, data folders, accounts people log in with, or a password a
  person or another program uses, unless a config option carries the README's value. When a setting may cut someone off, `report` it, or add an option
  (`app_opt`) whose default keeps it working.
* Change: anonymous or guest rights to write or administer, admin pages open to everyone, no encryption where the program offers it without a new certificate,
  debug and status pages, root as the account, logging off, programs run by the config that come from no package (`is_pkg_file`), wildcard access lists when
  the README's networks are known, limits set to "none", settings with passwords readable by everyone, old TLS versions and ciphers.
* Read the documentation of the versions in Debian 12, Ubuntu 22.04 and FreeBSD ports; a key only newer versions have needs a test for it, or the one-by-one fallback has to sort it out.
* Never match names or values of one image. Comments say why, in plain words.

## Testing

```bash
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need exampled example-server                 # installs the package in the container; SKIP when it cannot
for sys in linux freebsd; do
  apps_env $sys example                           # stand-ins for systemctl, or for service, stat, pkg and sockstat
  apps_conf 'REQUIRED_SERVICES=(example)'
  C=$([[ $sys == linux ]] && echo /etc || echo /usr/local/etc)/example/example.conf; mkdir -p "${C%/*}"; printf 'allow_anonymous = yes\n' >$C
  svc example 8080                                # it runs and listens there (stand-in) ...
  svc_hook example "exampled -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart example    # ... or really
  app_cycle $C                                    # audit changes nothing, apply, a second apply changes nothing
  eq "no anonymous logins" no "$(app_v allow_anonymous $C)"
  eq "the program accepts it" 0 "$(exampled -t -c $C >/dev/null 2>&1; echo $?)"
done
apps_end
```

`tests/lib/apps-harness.sh` starts with the list of its functions; `app_run` also applies `README_SETTINGS`, as module 110 does. Test at least: a weak file repaired, a stock file of the package (nothing broken, few
changes), a README value kept, and that the real program accepts the result and starts. `tests/sh/test-apps-loader.sh` checks the rules above for every file in `lib/apps`,
`tests/sh/test-apps-config.sh` that every option and switch is in both config templates and in `docs/config-from-readme-linux.md`.
Where there is no Linux package, write the file from the FreeBSD package's own sample, test with a stand-in and say that the program itself was not run.
