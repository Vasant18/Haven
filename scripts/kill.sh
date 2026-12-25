#!/usr/bin/env bash
# Real binaries, killed with SIGKILL where it hurts: the agent while it writes a
# recovery's clean room, the control plane while a recovery is under way, and the
# agent in the middle of a snapshot. After each, the target is the old tree or
# the new one, never something between, and the recovery carries on from where
# the ledger says it got to. A tree of about 120 MB, so the clean room takes long
# enough to be killed in. Takes about four minutes. Builds ARK, at the version
# go.mod names.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
declare -a pids
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"
}
trap cleanup EXIT
ok() { echo "  ok: $*"; }
fail() { echo "  FAIL: $*"; tail -5 "$work"/*.log; exit 1; }

go build -o "$work/bin/" ./cmd/...
ark_version=$(go list -m -f '{{.Version}}' github.com/Vasant18/ark)
GOBIN="$work/bin" go install "github.com/Vasant18/ark/cmd/ark@$ark_version" "github.com/Vasant18/ark/cmd/arknode@$ark_version"
export ARK_TOKEN=haven-kill-token-0123456789abcd
export ARK_PUT_TOKENS=haven-kill-put-token-0123456
port() { echo $((17810 + $1)); }
url() { echo "http://127.0.0.1:$(port "$1")"; }
peers="" keys="" meta=""
for i in 1 2 3; do
  pub=$("$work/bin/arknode" -gen-raft-key "$work/raft$i.key")
  peers+="${peers:+,}$i=$(url "$i")"; keys+="${keys:+,}$i=$pub"; meta+="${meta:+,}$(url "$i")"
done
export ARK_META=$meta
for i in 1 2 3; do
  "$work/bin/arknode" -dir "$work/node$i" -listen "127.0.0.1:$(port "$i")" -id "n$i" -meta "$meta" \
    -raft-id "$i" -raft-key "$work/raft$i.key" -raft-dir "$work/raft$i" -raft-peers "$peers" -raft-keys "$keys" \
    2>>"$work/ark$i.log" &
  pids+=($!)
done
for i in 1 2 3; do
  for _ in $(seq 100); do "$work/bin/ark" member add "n$i" "$(url "$i")" >/dev/null 2>&1 && break; sleep 0.1; done
done
ok "three ARK nodes"

tree="$work/docs"
mkdir -p "$tree/data"
python3 - "$tree/data" <<'PY'
import os, random, sys
words = "the budget was approved by the board after the audit and the figures for the quarter were revised".split()
r = random.Random(7)
for i in range(240):
    with open(os.path.join(sys.argv[1], f"part-{i:03d}.txt"), "w") as f:
        f.write(" ".join(r.choice(words) for _ in range(90000)))
PY
for i in $(seq 300); do echo "line $i of the notes"; done >"$tree/notes.txt"

cp="$work/cp"
"$work/bin/haven-server" init -dir "$cp" >/dev/null
token=$("$work/bin/haven-server" host add -dir "$cp" laptop)
export HAVEN_OPERATOR_TOKEN=$("$work/bin/haven-server" operator add -dir "$cp" alice)
cat >"$work/docs.json" <<J
{"name":"docs","host":"laptop","path":"$tree","policy":{"every":"1m","canaries":4}}
J
"$work/bin/haven-server" asset put -dir "$cp" "$work/docs.json" >/dev/null
server() {
  ARK_PUT_TOKEN=$ARK_PUT_TOKENS "$work/bin/haven-server" run -dir "$cp" -listen 127.0.0.1:17800 -poll 1s 2>>"$work/server.log" &
  srv=$!; pids+=($srv)
  for _ in $(seq 100); do curl -sf http://127.0.0.1:17800/v1/health >/dev/null && break; sleep 0.1; done
}
agent() {
  env -u ARK_TOKEN -u ARK_META -u ARK_PUT_TOKENS -u HAVEN_OPERATOR_TOKEN HAVEN_TOKEN=$token "$work/bin/haven-agent" -server http://127.0.0.1:17800 -host laptop -state "$work/agent" 2>>"$work/agent.log" &
  agt=$!; pids+=($agt)
}
server
haven() { "$work/bin/haven" "$@"; }
ledger() { "$work/bin/haven-server" ledger -dir "$cp" docs; }
count() { ledger | awk -v k="$1" '$3 == k' | wc -l | tr -d ' '; }
waitv() { for _ in $(seq 180); do (( $(count verdict) >= $1 )) && return; sleep 1; done; fail "waited for verdict $1: $(ledger | tail -3)"; }

# The first snapshot, killed as it uploads: the next one is taken whole.
agent
for _ in $(seq 100); do grep -q "a task" "$work/agent.log" 2>/dev/null || [[ -d "$work/agent" ]] && break; sleep 0.05; done
sleep 0.5
kill -9 "$agt"; wait "$agt" 2>/dev/null || true
(( $(count snapshot) == 0 )) || fail "a snapshot was recorded from a killed upload: $(ledger | tail -2)"
agent
waitv 1
ok "the agent killed in its first snapshot's upload; the next snapshot is taken whole and judged"

echo "more notes" >>"$tree/notes.txt"
waitv 2
echo "and more" >>"$tree/notes.txt"
waitv 3
canary=$(find "$tree" -maxdepth 1 -type f | grep -E '/(!|_|0-|00_|!!)[a-z]' | head -1)
cp "$tree/notes.txt" "$work/notes.before"
for f in "$tree/notes.txt" "$canary"; do head -c "$(wc -c <"$f")" /dev/urandom >"$f.enc" && mv "$f.enc" "$f"; done
waitv 4
haven plan docs >"$work/plan.txt"
read -r seq code < <(awk '/approve with:/ {print $6, $7}' "$work/plan.txt")
kill -9 "$agt"; wait "$agt" 2>/dev/null || true
haven approve docs "$seq" "$code" >/dev/null || fail "the approval"
ok "an attack, judged infected; a plan approved"

# The agent killed while the clean room is written.
agent
room=""
for _ in $(seq 400); do room=$(find "$work" -maxdepth 1 -name '.docs.haven-room-*' | head -1); [[ -n $room ]] && [[ $(find "$room" -type f | wc -l) -gt 20 ]] && break; sleep 0.05; done
[[ -n $room ]] || fail "no clean room was begun"
kill -9 "$agt"; wait "$agt" 2>/dev/null || true
written=$(find "$room" -type f | wc -l | tr -d ' ')
(( written < 245 )) || fail "the clean room was finished before the kill ($written files): make the tree bigger"
! cmp -s "$tree/notes.txt" "$work/notes.before" || fail "the target changed while the clean room was written"
[[ $(haven recovery docs) == *"approved"* ]] && ! [[ $(haven recovery docs) == *"verified"* ]] || fail "$(haven recovery docs)"
ok "the agent killed with $written files of the clean room written: the target as it was, the recovery still approved"

# The control plane killed while the recovery is under way, and the agent back.
kill -9 "$srv"; wait "$srv" 2>/dev/null || true
agent
sleep 2
server
began=$SECONDS
for _ in $(seq 180); do [[ $(haven recovery docs) == *"cut-over"* ]] && break; sleep 1; done
[[ $(haven recovery docs) == *"cut-over"* ]] || fail "no cutover: $(haven recovery docs) $(tail -5 "$work/agent.log")"
cmp -s "$tree/notes.txt" "$work/notes.before" || fail "notes.txt is not as it was"
[[ $(find "$tree/data" -type f -name 'part-*.txt' | wc -l | tr -d ' ') == 240 ]] || fail "the restored tree is short: $(find "$tree" -type f | wc -l) files"
old=$(find "$work" -maxdepth 1 -name '.docs.haven-old-*' | head -1)
[[ -n $old ]] && ! cmp -s "$old/notes.txt" "$work/notes.before" || fail "the old tree is not kept"
[[ -z $(find "$work" -maxdepth 1 -name '.docs.haven-room-*') ]] || fail "the clean room is left beside the target"
"$work/bin/haven-server" ledger -dir "$cp" -verify docs | tail -1 | grep -q verified || fail "the ledger does not verify"
ok "the control plane killed and restarted, the agent back: the clean room of $(du -sm "$tree" | cut -f1) MB written again, verified and cut over in $((SECONDS - began)) s; the ledger verifies"
echo "all checks passed"
