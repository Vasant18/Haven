#!/bin/sh
# Pretend office work in a directory: a line added to the notes and a second
# quarter report. Run it between snapshots so Haven sees ordinary change.
#
#   sh work.sh /data/docs
set -eu
dir=${1:?usage: work.sh DIRECTORY}
[ -d "$dir" ] || { echo "work.sh: $dir is not a directory" >&2; exit 1; }
echo "a line added to the notes at $(date -u +%H:%M:%S)" >>"$dir/notes.txt"
mkdir -p "$dir/reports"
n=$(find "$dir/reports" -name 'q*.txt' | wc -l | tr -d ' ')
for i in $(seq 120); do echo "row $i of quarter $((n + 1))"; done >"$dir/reports/q$((n + 1)).txt"
echo "wrote notes and reports/q$((n + 1)).txt"
