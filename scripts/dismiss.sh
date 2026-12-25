#!/usr/bin/env bash
# Real binaries, end to end, through a false alarm: three ARK nodes, a control
# plane, an agent and the haven command. An asset snapshotted every minute; after
# three snapshots a canary is overwritten, as a tool that rewrites every file it
# finds would, and the next snapshot is judged infected and isolated for the
# isolation hold. An operator looks at it with haven dismiss and dismisses it with
# its code and a reason (a reader, a wrong code and no reason are refused); the
# incident shows dismissed, nothing is planned for it, the next snapshot is clean
# and opens nothing. A real attack soon after is infected and a new incident. The
# hold's lapse is in the Go tests, since a hold is a day at least. Takes about five
# minutes. Builds ARK, at the version go.mod names.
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
export ARK_TOKEN=haven-dismiss-token-0123456789
export ARK_PUT_TOKENS=haven-dismiss-put-token-0123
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
mkdir -p "$tree/reports"
for i in $(seq 400); do echo "line $i of the quarterly notes"; done >"$tree/notes.txt"
for i in $(seq 300); do echo "row $i of the first quarter's figures"; done >"$tree/reports/q1.txt"

cp="$work/cp"
"$work/bin/haven-server" init -dir "$cp" >/dev/null
token=$("$work/bin/haven-server" host add -dir "$cp" laptop)
export HAVEN_OPERATOR_TOKEN=$("$work/bin/haven-server" operator add -dir "$cp" alice)
cat >"$work/docs.json" <<J
{"name":"docs","host":"laptop","path":"$tree","policy":{"every":"1m","canaries":4}}
J
"$work/bin/haven-server" asset put -dir "$cp" "$work/docs.json" >/dev/null
ARK_PUT_TOKEN=$ARK_PUT_TOKENS "$work/bin/haven-server" run -dir "$cp" -listen 127.0.0.1:17800 -poll 1s 2>>"$work/server.log" &
pids+=($!)
for _ in $(seq 100); do curl -sf http://127.0.0.1:17800/v1/health >/dev/null && break; sleep 0.1; done
env -u ARK_TOKEN -u ARK_META -u ARK_PUT_TOKENS -u HAVEN_OPERATOR_TOKEN HAVEN_TOKEN=$token "$work/bin/haven-agent" -server http://127.0.0.1:17800 -host laptop -state "$work/agent" 2>>"$work/agent.log" &
pids+=($!)
ok "a control plane on 17800, an agent for host laptop, and an operator"

haven() { "$work/bin/haven" "$@"; }
ledger() { "$work/bin/haven-server" ledger -dir "$cp" docs; }
count() { ledger | awk -v k="$1" '$3 == k' | wc -l | tr -d ' '; }
verdicts() { count verdict; }
waitv() { for _ in $(seq 150); do (( $(verdicts) >= $1 )) && return; sleep 1; done; fail "waited for verdict $1: $(ledger | tail -3)"; }

HAVEN_OPERATOR_TOKEN=$token haven assets >/dev/null 2>&1 && fail "a host's token read the assets"
ok "a host's token is refused by the API"

waitv 1
echo "the second quarter, written before the attack" >"$tree/reports/q2.txt"
waitv 2
echo "a line added to the notes before the attack" >>"$tree/notes.txt"
waitv 3
[[ $(haven assets) =~ docs.*clean ]] || fail "not clean before the attack: $(haven assets)"
ok "three snapshots of honest work, each judged clean"

canary=$(find "$tree" -maxdepth 1 -type f | grep -E '/(!|_|0-|00_|!!)[a-z]' | head -1)
cp -p "$canary" "$work/canary.orig"
head -c "$(wc -c <"$canary")" /dev/urandom >"$canary.enc" && mv "$canary.enc" "$canary"
waitv 4
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"infected"' || fail "the false alarm's snapshot: $(ledger | tail -2)"
for _ in $(seq 20); do [[ $(count incident) == 1 ]] && break; sleep 0.5; done
[[ $(haven assets) =~ docs.*infected.*open ]] || fail "no open incident: $(haven assets)"
iso=$(ledger | awk '$3 == "isolation"' | tail -1)
until=$(grep -o '"until":"[^"]*"' <<<"$iso" | cut -d'"' -f4)
[[ -n $until ]] || fail "the isolation: $iso"
ok "a canary overwritten: judged infected, isolated until $until, an incident open"

out=$(haven dismiss docs)
code=$(awk '/dismiss with:/ {print $6}' <<<"$out")
[[ -n $code && $out == *"snapshots not judged clean: 1"* ]] || fail "haven dismiss: $out"
ok "haven dismiss shows the incident, what it covers, when the hold ends and the code"

reader=$("$work/bin/haven-server" reader add -dir "$cp" investigator)
HAVEN_OPERATOR_TOKEN=$reader haven dismiss docs "$code" -reason "a reader's word" >/dev/null 2>&1 && fail "a reader dismissed it"
HAVEN_OPERATOR_TOKEN=$token haven dismiss docs "$code" -reason "a host's word" >/dev/null 2>&1 && fail "a host dismissed it"
haven dismiss docs wrongcod -reason "wrong code" >/dev/null 2>&1 && fail "a wrong code dismissed it"
haven dismiss docs "$code" -reason " " >/dev/null 2>&1 && fail "no reason dismissed it"
[[ $(count dismissal) == 0 && $(haven assets) =~ open ]] || fail "a refused dismissal left a mark: $(haven assets)"
ok "a reader, a host, a wrong code and no reason are each refused, and leave nothing"

out=$(haven dismiss docs "$code" -reason "a tool rewrote a canary" 2>&1) || fail "haven dismiss: $out"
[[ $(haven assets) =~ docs.*dismissed ]] || fail "not dismissed: $(haven assets)"
ledger | awk '$3 == "dismissal"' | tail -1 | grep -q '"done":true.*"operators":\["alice"\]' || fail "no record of who: $(ledger | tail -4)"
haven plan docs >/dev/null 2>&1 && fail "a plan for a dismissed incident"
haven dismiss docs "$code" -reason "again" >/dev/null 2>&1 && fail "dismissed twice"
ok "dismissed: the ledger says by whom and why, the asset says dismissed, no plan can be made"

# The canary is still not as planted and would fire again: it is put back as it was.
cp -p "$work/canary.orig" "$canary"
echo "work after the false alarm" >>"$tree/notes.txt"
waitv 5
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"clean"' || fail "the snapshot after it: $(ledger | tail -2)"
[[ $(count incident) == 2 ]] || fail "the dismissed alarm reopened an incident: $(count incident)"
ok "the next snapshot is clean, and opens nothing"

for f in "$tree/notes.txt" "$tree/reports/q1.txt" "$canary"; do
  head -c "$(wc -c <"$f")" /dev/urandom >"$f.enc" && mv "$f.enc" "$f"
done
printf 'Your files are encrypted. To decrypt them, send 0.1 bitcoin to the wallet below and contact us with your unique id.\n' >"$tree/README_DECRYPT.txt"
waitv 6
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"infected"' || fail "the real attack: $(ledger | tail -2)"
for _ in $(seq 20); do [[ $(count incident) == 3 ]] && break; sleep 0.5; done
[[ $(haven assets) =~ docs.*infected.*open ]] || fail "no new incident for the real attack: $(haven assets)"
haven plan docs >/dev/null || fail "no plan for the real attack"
"$work/bin/haven-server" ledger -dir "$cp" -verify docs | tail -1 | grep -q "verified" || fail "the ledger does not verify"
ok "a real attack after it is infected, a new incident, and can be planned; the ledger verifies"
echo "done"
