#!/usr/bin/env bash
# lib/apps/monitoring.sh, Prometheus: what prometheus.yml does that only the README can judge is named (prometheus_notes):
# an Alertmanager elsewhere, values dropped, honor_labels, a job asked rarely, targets from a file outside the settings
# folder, an alert that waits hours; and every name that may sign in (prometheus_logins). The package's example names none.
# Offline. Run: bash tests/sh/test-prometheus-notes.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for fn in prometheus_dur prometheus_notes prometheus_logins; do
  eval "$(awk -v f="$fn" '$0 ~ "^"f"\\(\\) \\{" {on=1} on {print} on && (/^}$/ || /; }$/) {exit}' "$REPO/lib/apps/monitoring.sh")"
  declare -F $fn >/dev/null || { echo "FAIL $fn not found"; fail=$((fail+1)); }
done
mkdir -p "$T/etc/prometheus" "$T/srv/shop"
cat >"$T/etc/prometheus/prometheus.yml" <<'Y'
global:
  scrape_interval: 15s
alerting:
  alertmanagers:
    - static_configs:
        - targets: ['localhost:9093', '203.0.113.9:9093']
rule_files:
  - rules.yml
scrape_configs:
  - job_name: node
    scrape_interval: 2h
    honor_labels: true
    static_configs:
      - targets: ['localhost:9100']
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: 'node_.*'
        action: drop
  - job_name: shop
    file_sd_configs:
      - files:
          - /srv/shop/targets.json
          - local.json
  - job_name: self
    static_configs:
      - targets: ['localhost:9090']
Y
printf 'groups:\n  - name: a\n    rules:\n      - alert: Down\n        expr: up == 0\n        for: 5m\n      - alert: Slow\n        expr: up == 0\n        for: 12h\n' >"$T/etc/prometheus/rules.yml"
o=$(prometheus_notes "$T/etc/prometheus/prometheus.yml")
eq "an Alertmanager elsewhere, this machine not" 1 "$(grep -c '^alerts go to 203.0.113.9:9093 (alerting)' <<<"$o")"
eq "values dropped" 1 "$(grep -c '^job node: measured values are thrown away' <<<"$o")"
eq "honor_labels" 1 "$(grep -c '^job node: its targets may set their own labels' <<<"$o")"
eq "a job asked every 2h" 1 "$(grep -c '^job node is asked only every 2h' <<<"$o")"
eq "targets from outside the folder, not from inside" "1 0" "$(grep -c 'targets come from /srv/shop/targets.json' <<<"$o") $(grep -c 'local.json' <<<"$o")"
eq "an alert that waits 12h, not one of 5m" "1 0" "$(grep -c 'waits 12h' <<<"$o") $(grep -c 'waits 5m' <<<"$o")"
eq "the plain job gives nothing" 0 "$(grep -c 'job self' <<<"$o")"
printf 'global:\n  scrape_interval: 15s\nscrape_configs:\n  - job_name: prometheus\n    static_configs:\n      - targets: ["localhost:9090"]\n' >"$T/plain.yml"
eq "a plain file: nothing" "" "$(prometheus_notes "$T/plain.yml")"
printf 'tls_server_config:\n  cert_file: a.crt\nbasic_auth_users:\n  alice: $2y$10$abc\n  # old: x\n  bob: "$2y$10$def"\n' >"$T/web.yml"
eq "names that may sign in" "alice bob" "$(prometheus_logins "$T/web.yml")"
echo "prometheus-notes: $pass passed, $fail failed"; (( fail == 0 ))
