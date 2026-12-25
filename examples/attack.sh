#!/bin/sh
# A pretend ransomware attack on a directory, for trying Haven on a copy of
# something you do not mind losing. It overwrites two files and one canary with
# random bytes of the same length, drops a ransom note, and adds an honest file
# written during the attack, which a recovery keeps.
#
#   sh attack.sh /data/docs
set -eu
dir=${1:?usage: attack.sh DIRECTORY}
[ -d "$dir" ] || { echo "attack.sh: $dir is not a directory" >&2; exit 1; }
canary=$(find "$dir" -maxdepth 1 -type f | grep -E '/(!|_|0-|00_|!!)[a-z]' | head -1 || true)
for f in "$dir/notes.txt" "$dir/reports/q1.txt" ${canary:+"$canary"}; do
  [ -f "$f" ] || continue
  head -c "$(wc -c <"$f")" /dev/urandom >"$f.enc" && mv "$f.enc" "$f"
  echo "encrypted $f"
done
printf 'Your files are encrypted. To decrypt them, send 0.1 bitcoin to the wallet below and contact us with your unique id.\n' >"$dir/README_DECRYPT.txt"
echo "minutes of the meeting held during the attack" >"$dir/minutes.txt"
echo "dropped the ransom note, and wrote minutes.txt, which is honest work"
