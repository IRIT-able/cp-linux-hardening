#!/usr/bin/env bash
# lib/apps/logging-metrics.sh: Graphite carbon and Telegraf. The checks are in test-app-logging-metrics.sh.
PARTS="carbon telegraf" exec bash "$(dirname "$0")/test-app-logging-metrics.sh"
