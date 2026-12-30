# README_SETTINGS: settings the README gives word for word

"At most 40 connections." "Answers within 30 seconds." "TLS 1.2 or newer." "Logs to /var/log/x." For some programs the config file has an
option for such a sentence (look there first). For every other one, and for every other program, write it into `README_SETTINGS`:

```bash
README_SETTINGS=(
  'postfix | /etc/postfix/main.cf     | message_size_limit   | 20480000'
  'haproxy | /etc/haproxy/haproxy.cfg | global/maxconn       | <=400'
  'nginx   | /etc/nginx/nginx.conf    | http/server_tokens   | off'
  'myapp   | /usr/local/etc/app.yaml  | server/timeout       | 30'
)
```

One line for each setting: `SERVICE | FILE | KEY | VALUE`. Use single quotes around the line. Run the audit (`--audit 110`): it prints every
line with the value now, the wanted value and `ok` or `WOULD CHANGE`. When a line has a mistake it says which one; the others still work.

## The four fields

| Field | What to write |
|---|---|
| SERVICE | The systemd unit or, on FreeBSD, the rc.d script (`systemctl list-units`, `service -l`). `-` when nothing has to be restarted. Two that read one file: `smbd nmbd` |
| FILE | The full path. When a program reads several files, the one that sets the key now (`grep -r KEY /etc/NAME`); when none does, the main one |
| KEY | As it stands in the file. Inside a block: the block, `/`, the key: `http/keepalive_timeout`. Inside an `[ini]` section: `[mysqld]max_connections` (`mysqld/max_connections` is read the same way when the file has a `[mysqld]` section) |
| VALUE | As the program wants it. A bar inside a value is written `\|` |
| fifth field | Only when the audit asks for it: the shape of the file (first column of the table below) |

| VALUE | Meaning |
|---|---|
| `400` | exactly this |
| `<=400` | at most: a present 200 stays, 1000 or 0 ("no limit") becomes 400. Units are understood: `<=2m` is met by `90s`. Write the unit the file uses (`<=30s` for a `60s`) |
| `>=12`, `>=TLSv1.2` | at least: a higher value stays. A key that lists TLS versions (`ssl_protocols`, `SSLProtocol`, `smtpd_tls_protocols`) gets this version and the newer ones |
| `-` | the key stands alone, without a value (`rtcsync`, `skip-networking`) |

| Instead of KEY | Does |
|---|---|
| `- KEY` | comments the key out. With a VALUE only the line with that value: `- Listen \| 80` (written `'apache2 \| FILE \| - Listen \| 80'`). `'svc \| FILE \| - KEY \| sp'` (four fields, the last a shape name) is read as `- KEY \| \| sp`: the line in that shape, whatever its value |
| `+ KEY` | one more line of a key that may stand several times (`Listen`, `server`, `bind`), or one more entry of a list in braces |
| `mode 640`, `mode <=750` | mode of the file or folder; no VALUE. `<=`: only takes rights away |
| `owner root:proxy` | owner and group; no VALUE |
| `closes 110 143` | FILE is `-`: these ports may close because of the other lines (`'dovecot \| - \| closes 110 143'`); `closes *` when any of its ports may (a stealth or raw-socket mode); a dropped include, key, command-line switch or rc.conf variable counts as `closes *` by itself, and so does a key named `*enable` or `*enabled` set to no, false, off or 0. Even then a port UFW_ALLOW / FW_ALLOW lets in, or the usual port of a required program, must still listen afterwards, or the batch goes back; after such a put-back that port staying away means the program does not come up again. A port or address the lines change themselves needs no such line; the ports that went are named afterwards |

Options on the command line of a service, and FreeBSD's rc.conf:

```bash
'myapp      | /etc/default/myapp:ARGS  | --listen       | 127.0.0.1:9100'   # Linux: FILE:VARIABLE and the option
'myapp      | unit                     | --max-clients  | 40'       # Linux: the ExecStart line of the unit
'myapp      | unit                     | LimitNOFILE    | 4096'     # Linux: a property of the unit
'memcached  | rc.conf:memcached_flags  | -c             | 512'      # FreeBSD: an option in x_flags
'syslogd    | rc.conf                  | syslogd_flags  | -ss'      # FreeBSD: a whole variable (as sysrc does)
'memcached  | rc.conf:memcached_flags  | - -vv'                     # an option away; "- -u | *" when a word belongs to it
'memcached  | /etc/memcached.conf      | -c             | 512'      # Debian keeps memcached's options in a file
```

## What happens in the apply run

1. It runs last in module 110, so the README's value wins. The programs in `lib/apps` leave a key alone that stands here.
2. All lines of one service are written together: backup, the program's own config test when it has one (`nginx -t`, `haproxy -c`, `sshd -t`,
   `named-checkconf` ...), one restart. The service must run and listen on the same ports as before.
3. If not, everything goes back and the lines are tried one at a time. Only the refused one stays out: `REPORT ... refused and put back`.
4. Nothing is changed before `FORENSICS_DONE="yes"`. Files of the scoring engine, accounts, sudo and PAM are never touched.

A new port also has to be let in by the firewall: `UFW_ALLOW` (Linux), `FW_ALLOW` (FreeBSD).

## An example for each shape

The shape is recognised from the name and the text of the file.

| Shape | The file looks like | KEY and VALUE |
|---|---|---|
| `eq` | `key = value` | `max_clients \| 40` |
| `sp` | `key value` | `maxclients \| 100`; the key may be two words: `set daemon \| 60` |
| `colon` | `key: value`, no blocks | `loglevel \| info` |
| `sh` | `VAR="value"` | `ENABLED \| 1`; a `$` in the value stays one the shell reads |
| `ini` | `[section]`, `key = value` (TOML too) | `[global]max connections \| 25`; Kerberos `krb5.conf` and `kdc.conf`: `[realms]EXAMPLE.ORG/max_life \| 10h` |
| `unit` | the same, systemd | `[Service]User \| www-data` |
| `yaml` | `a:` and indented `b: 1` | `a/b \| 1`; first entry of a list: `users/0/name` |
| `json` | `{ "a": { "b": 1 } }` | `a/b \| 1`; a new text: `a/c \| text` |
| `xml` | `<a><b>1</b></a>` | `a/b \| 1`; an attribute: `a/b@port \| 8080` |
| `php` | `$conf['x'] = 1;` | `$conf['x'] \| 2`; `define:WP_DEBUG \| false` |
| `nest` | `a { b 1; }` | `a/b \| 1` |
| `brace` | `a {` lines `b = 1` `}` | `a/b \| 1` |
| `sect` | a header line, then its lines (HAProxy, `Match` in sshd_config, `server:` in unbound.conf) | `frontend www/maxconn \| 100`, `server/num-threads \| 2` |
| `tag` | `<Directory /var/www/>` ... `</Directory>` | `<Directory /var/www/>/Options \| -Indexes` |
| `lua` | `key = value`, tables, `VirtualHost "x"` | `limits/c2s/rate \| 3kb/s`, `VirtualHost "example.org"/enabled \| true` |

(In the tables `\|` stands for the plain bar between KEY and VALUE.)

* In a Kerberos profile a `name = {` block inside a section is named after the `/`: `[realms]EXAMPLE.ORG/max_renewable_life`. A new key goes
  inside its block. Without the name the key is found only when one block has it (a new one: when the section holds a single block).
* A block is named by the first words of its line: `frontend www`, `zone "example.org"`. When two fit, add `[2]` for the second one:
  `http/server[2]/client_max_body_size`. A block name with a `/` goes into quotes or `<...>`: `server/location </admin>/deny`.
* Quotes, comments and order stay. A present value in quotes stays in quotes; for a new key write the quotes the format needs:
  `'named | /etc/bind/named.conf.options | options/version | "none"'`.
* A value that holds the quote its file puts around it is written with a backslash. One the file would read as something else (a `#` or `;` in it,
  without quotes) is not written: the audit says so, then put the quotes the format needs into VALUE.
* A key that stands there several times with different values is not guessed: the audit says so. Use `- KEY | OLD` and `+ KEY | NEW`, or take
  the first word of the value into the KEY when that tells the lines apart: `defaults/errorfile 503 | /etc/haproxy/errors/503.http`.
* Another file of the same program sets the key otherwise, and the program reads it so that its value counts: for these programs that file
  gets the README's value too (the same test: exact, `<=`, `>=`; with `- KEY` the line goes there as well). The output names the file and
  its line; a copy goes to the backup folder. Only the key changes in that file. A file that agrees, or whose value does not count, stays.

  | Program | Main file | Also reads | Which value counts |
  |---|---|---|---|
  | OpenSSH | `/etc/ssh/sshd_config` | `sshd_config.d/*.conf`, at its `Include` line | the first one: a drop-in above your line wins, and a drop-in before the one you name |
  | nginx | `nginx.conf` (`/etc/nginx`, `/usr/local/etc/nginx`) | `conf.d/*.conf` inside `http`, at its `include` line | the last one: `http/KEY` is `KEY` in those files |
  | apt-cacher-ng | `/etc/apt-cacher-ng/acng.conf` | every `*.conf` of that folder, by name | the last one |
  | PowerDNS | `pdns.conf` (`/etc/powerdns`, `/usr/local/etc/pdns`) | `pdns.d/*.conf` after it, when `include-dir` names it | the last one |
  | systemd | a unit, `x.service` | its drop-ins `x.service.d/*.conf` (`/etc`, `/run`, `/usr/lib`), by name | the last one |

  Keys that stand several times (`Listen`, `ExecStart`, `Environment`) are not changed this way.

  OpenSSH also: a key `sshd_config` has no line for yet is written above its `Include` line, where sshd reads it first (not for `<=` and
  `>=`: a stricter drop-in still counts). `+ KEY` of a key sshd reads once (`MACs`, `Ciphers`) is read as `KEY | VALUE`, as a second line
  would never count. After the change `sshd -t` must pass and `sshd -T` must show your values in effect; if not, every file goes back and
  the output says why in red.
* `FILE sets KEY too` in the audit: another file beside yours has the key with another value, for a program whose order of reading is not
  known here; it may take that one. Write one more line with that file.
* An option for `FILE:VAR` (`/etc/default/x:ARGS`) that a drop-in of the unit also writes on its own ExecStart line, beside `$VAR`:
  the drop-in's copy is taken out, or the program would get it twice and not start; the rest of that line stays.
* A property of a unit that several lines add to (`Environment`, `ReadWritePaths`, `After`) is not set; use `systemctl edit`.
* Not possible: files with columns or rules (crontab, fstab, pf.conf, pg_hba.conf, Postfix' master.cf, sudoers).

## Twenty common servers

FreeBSD keeps everything below `/usr/local/etc`, except ssh, syslog and rc.conf.

| Program | SERVICE: Linux, FreeBSD | FILE: Linux, FreeBSD | KEY, VALUE |
|---|---|---|---|
| OpenSSH | `ssh`, `sshd` | `/etc/ssh/sshd_config` on both | `MaxAuthTries`, `<=3` |
| Apache | `apache2`, `apache24` | `/etc/apache2/apache2.conf`, `/usr/local/etc/apache24/httpd.conf` | `Timeout`, `<=60` |
| nginx | `nginx` | `/etc/nginx/nginx.conf`, `/usr/local/etc/nginx/nginx.conf` | `http/client_max_body_size`, `2m` |
| HAProxy | `haproxy` | `/etc/haproxy/haproxy.cfg`, `/usr/local/etc/haproxy.conf` | `defaults/timeout client`, `<=30s` |
| Postfix | `postfix` | `/etc/postfix/main.cf`, `/usr/local/etc/postfix/main.cf` | `message_size_limit`, `20480000` |
| Dovecot | `dovecot` | `/etc/dovecot/conf.d/10-master.conf`, `/usr/local/etc/dovecot/conf.d/10-master.conf` | `service imap-login/process_limit`, `40` |
| Exim | `exim4`, `exim` | `/etc/exim4/exim4.conf.localmacros`, `/usr/local/etc/exim/configure` | `MESSAGE_SIZE_LIMIT`, `20M` (make the file first when it is not there: `touch`); FreeBSD: `message_size_limit` |
| Samba | `smbd`, `samba_server` | `/etc/samba/smb.conf`, `/usr/local/etc/smb4.conf` | `[global]max connections`, `25` |
| vsftpd | `vsftpd` | `/etc/vsftpd.conf`, `/usr/local/etc/vsftpd.conf` | `max_clients`, `40` |
| ProFTPD | `proftpd` | `/etc/proftpd/proftpd.conf`, `/usr/local/etc/proftpd.conf` | `MaxInstances`, `<=20` |
| BIND | `named` | `/etc/bind/named.conf.options`, `/usr/local/etc/namedb/named.conf` | `options/allow-query`, `{ localhost; 192.0.2.0/24; }` |
| Unbound | `unbound` | `/etc/unbound/unbound.conf`, `/usr/local/etc/unbound/unbound.conf` | `server/num-threads`, `2` |
| dnsmasq | `dnsmasq` | `/etc/dnsmasq.conf`, `/usr/local/etc/dnsmasq.conf` | `cache-size`, `1000` |
| chrony | `chrony`, `chronyd` | `/etc/chrony/chrony.conf`, `/usr/local/etc/chrony.conf` | `maxupdateskew`, `5`; `+ server`, `ntp.example.org iburst` |
| MariaDB, MySQL | `mariadb` or `mysql`, `mysql-server` | `/etc/mysql/mariadb.conf.d/50-server.cnf`, `/usr/local/etc/mysql/conf.d/server.cnf` | `[mysqld]max_connections`, `<=100` |
| PostgreSQL | `postgresql` | `/etc/postgresql/VERSION/main/postgresql.conf`, `/var/db/postgres/dataVERSION/postgresql.conf` | `max_connections`, `<=100` |
| Redis | `redis-server`, `redis` | `/etc/redis/redis.conf`, `/usr/local/etc/redis.conf` | `maxclients`, `100` |
| Squid | `squid` | `/etc/squid/squid.conf`, `/usr/local/etc/squid/squid.conf` | `request_body_max_size`, `4 MB` |
| PHP-FPM | `php8.2-fpm`, `php_fpm` | `/etc/php/8.2/fpm/pool.d/www.conf`, `/usr/local/etc/php-fpm.d/www.conf` | `[www]pm.max_children`, `10` |
| Prosody | `prosody` | `/etc/prosody/prosody.cfg.lua`, `/usr/local/etc/prosody/prosody.cfg.lua` | `limits/c2s/rate`, `3kb/s` |

Also tested: OpenDKIM, NSD, ISC dhcpd, Kea (`Dhcp4/valid-lifetime`), lighttpd (`server.max-connections`), conserver, keepalived, Mosquitto,
memcached, Tor, Monit, ngIRCd, docker-registry, logrotate (`'- | /etc/logrotate.d/x | </var/log/x.log>/rotate | 12'`; in a logrotate.d file a KEY without its block, `rotate | >=7`, is
taken in every block of the file: replaced where it stands, added before the closing brace where it is missing).
