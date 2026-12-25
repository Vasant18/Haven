#!/bin/sh
# One line per protected asset, and an exit code a monitor can act on:
#   0  every asset is clean
#   1  an asset is suspect, or an incident is open
#   2  an asset is infected, or the control plane cannot be read
#
# Run it from cron or your monitoring agent, with HAVEN_SERVER and
# HAVEN_OPERATOR_TOKEN set (see examples/haven.env).
#
#   sh check.sh && echo fine
out=$(${HAVEN:-haven} assets 2>&1) || { echo "haven: cannot read the control plane: $out"; exit 2; }
echo "$out" | awk -F' {2,}' '
NR == 1 { next }
{
  verdict = $4; incident = $7; state = "ok"
  if (verdict == "infected") { state = "INFECTED"; if (code < 2) code = 2 }
  else if (verdict == "suspect" || incident == "open") { state = "ATTENTION"; if (code < 1) code = 1 }
  printf "%-10s %-24s %-10s score %s, incident %s\n", state, $1, verdict, $5, incident
  seen++
}
END {
  if (!seen) { print "haven: no assets registered"; exit 2 }
  exit code
}'
