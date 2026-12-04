#!/usr/bin/env bash
# tz_zones.sh - writes an app's build/gen/tz_zones.c to stdout (cbase.mk).
#
#   tz_zones.sh '<APP_TZ_ZONES>' lib/tz/tzdb.tsv build/gen/tz_rulegen
#
# tools/tz_zones.awk names the app's distinct rules, the tz_rulegen program (tools/tz_rulegen.c, lib/tz/tz.c's
# parser) turns each into the initializer of a tz_rule, and tz_zones.awk writes the table with them.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
zones="$1" tsv="$2" rulegen="$3"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
awk -v zones="$zones" -f "$here/tz_zones.awk" "$tsv" > "$t/rules"
"$rulegen" < "$t/rules" > "$t/inits"
awk -v zones="$zones" -v inits="$t/inits" -f "$here/tz_zones.awk" "$tsv"
