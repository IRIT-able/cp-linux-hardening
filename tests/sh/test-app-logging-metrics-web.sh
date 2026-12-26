#!/usr/bin/env bash
# lib/apps/logging-metrics.sh: Kibana and Loki. The checks are in test-app-logging-metrics.sh.
PARTS="kibana loki" exec bash "$(dirname "$0")/test-app-logging-metrics.sh"
