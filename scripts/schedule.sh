#!/usr/bin/env bash
# Real binaries, end to end: three ARK nodes (each a metadata replica), a
# control plane and an agent. The agent runs with no ARK token of any kind: its
# tasks bring a put-only token, and the control plane commits its snapshots. An asset snapshotted every minute: the first
# snapshot is taken at once, with its canaries; a file changed, and the next
# scheduled snapshot records it; the latest snapshot restores, and diff -r finds
# it the same as the tree; the control plane, restarted, reads the same ledger; a
# canary encrypted on the host makes the next snapshot infected, isolated, and
# the start of an incident with a clean point. Takes about two
# and a half minutes. Builds ARK, at the version go.mod names.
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
export ARK_TOKEN=haven-schedule-token-0123456789
export ARK_PUT_TOKENS=haven-schedule-put-token-0123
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
ok "three ARK nodes on 17811 to 17813"

tree="$work/docs"
mkdir -p "$tree/reports" "$tree/photos"
for i in $(seq 200); do echo "line $i of the quarterly notes"; done >"$tree/notes.txt"
cp "$tree/notes.txt" "$tree/reports/q1.txt"
head -c 300000 /dev/urandom >"$tree/photos/cat.jpg"

cp="$work/cp"
"$work/bin/haven-server" init -dir "$cp" >/dev/null
token=$("$work/bin/haven-server" host add -dir "$cp" laptop)
cat >"$work/docs.json" <<J
{"name":"docs","host":"laptop","path":"$tree","policy":{"every":"1m","canaries":4}}
J
"$work/bin/haven-server" asset put -dir "$cp" "$work/docs.json" >/dev/null
ARK_PUT_TOKEN=$ARK_PUT_TOKENS "$work/bin/haven-server" run -dir "$cp" -listen 127.0.0.1:17800 -poll 1s 2>>"$work/server.log" &
pids+=($!)
for _ in $(seq 100); do curl -sf http://127.0.0.1:17800/v1/health >/dev/null && break; sleep 0.1; done
env -u ARK_TOKEN -u ARK_META -u ARK_PUT_TOKENS HAVEN_TOKEN=$token "$work/bin/haven-agent" -server http://127.0.0.1:17800 -host laptop -state "$work/agent" 2>>"$work/agent.log" &
agent=$!
pids+=($agent)
ok "a control plane on 17800 and an agent for host laptop, holding no ARK token"

ledger() { "$work/bin/haven-server" ledger -dir "$cp" docs; }
count() { ledger | awk -v k="$1" '$3 == k' | wc -l | tr -d ' '; }
for _ in $(seq 200); do [[ $(count canary) == 1 ]] && break; sleep 0.1; done
for _ in $(seq 100); do [[ $(count verdict) == 1 ]] && break; sleep 0.1; done
[[ $(count asset) == 1 && $(count snapshot) == 1 && $(count report) == 1 && $(count canary) == 1 && $(count verdict) == 1 ]] || fail "after the first snapshot: $(ledger)"
canaries=$(find "$tree" -type f | grep -cE '/(!|_|0-|00_|!!)[a-z-]+[a-z0-9-]*\.(txt|csv|md|rtf|xml|log)$' || true)
(( canaries == 4 )) || fail "$canaries canaries planted"
ok "the first snapshot at once: an asset, a snapshot, a report, 4 canaries and a verdict in the ledger"

echo "a change made after the first snapshot" >>"$tree/notes.txt"
echo "new" >"$tree/reports/q2.txt"
for _ in $(seq 90); do [[ $(count report) == 2 ]] && break; sleep 1; done
[[ $(count report) == 2 && $(count snapshot) == 2 ]] || fail "no second scheduled snapshot: $(ledger)"
ledger | awk '$3 == "report"' | tail -1 | grep -q '"added":1,"modified":1' || fail "the second report: $(ledger | tail -3)"
for _ in $(seq 100); do [[ $(count verdict) == 2 ]] && break; sleep 0.1; done
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"clean"' || fail "the second verdict: $(ledger | tail -2)"
ok "the next snapshot a minute later: one file added, one modified, judged clean"

latest=$("$work/bin/ark" backups haven/docs | awk 'NF' | tail -1 | awk '{print $4}')
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ARK_PUT_TOKENS" "$(url 1)/v1/chunks/$latest")
[[ $code == 403 ]] || fail "the agents' put-only token read a chunk: $code"
ok "the put-only token the agents are handed cannot read a chunk (403)"
"$work/bin/ark" get "$latest" "$work/restored" >/dev/null || fail "restoring $latest"
diff -r "$tree" "$work/restored" >/dev/null || fail "the restored tree differs"
ok "the latest snapshot restores, and diff -r finds nothing different"

kill "${pids[3]}"; wait "${pids[3]}" 2>/dev/null || true
before=$(ledger | tail -1)
ARK_PUT_TOKEN=$ARK_PUT_TOKENS "$work/bin/haven-server" run -dir "$cp" -listen 127.0.0.1:17800 -poll 1s 2>>"$work/server.log" &
pids+=($!)
for _ in $(seq 100); do curl -sf http://127.0.0.1:17800/v1/health >/dev/null && break; sleep 0.1; done
sleep 2
[[ $(ledger | tail -1) == "$before" ]] || fail "the restarted control plane wrote: $(ledger | tail -3)"
"$work/bin/haven-server" ledger -dir "$cp" -verify docs | tail -1 | grep -q "verified" || fail "the ledger does not verify"
ok "a restarted control plane reads the same ledger and adds nothing; the ledger verifies"

canary=$(find "$tree" -maxdepth 1 -type f | grep -E '/(!|_|0-|00_|!!)[a-z]' | head -1)
[[ -n $canary ]] || fail "no canary at the top of the tree"
head -c "$(wc -c <"$canary")" /dev/urandom >"$canary.enc" && mv "$canary.enc" "$canary"
for _ in $(seq 90); do [[ $(count verdict) == 3 ]] && break; sleep 1; done
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"infected"' || fail "a canary encrypted, the verdict: $(ledger | tail -2)"
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"rule":"canary"' || fail "infected, but not by the canary: $(ledger | tail -1)"
ok "a canary encrypted on the host: the next snapshot is judged infected, by the canary rule"
for _ in $(seq 10); do [[ $(count incident) == 1 ]] && break; sleep 1; done
[[ $(count isolation) == 1 && $(count incident) == 1 ]] || fail "no isolation and incident after it: $(ledger | tail -3)"
ledger | awk '$3 == "incident"' | grep -q '"clean_point"' || fail "the incident has no clean point: $(ledger | tail -1)"
ok "the infected snapshot isolated, and an incident opened with a clean point"
echo "all checks passed"
