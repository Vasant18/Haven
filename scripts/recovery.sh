#!/usr/bin/env bash
# Real binaries, end to end, through a recovery: three ARK nodes, a control
# plane, an agent and the haven command. An asset snapshotted every minute; after
# three snapshots two files and a canary are encrypted and a ransom note dropped,
# with honest work beside them; the next snapshot is judged infected. A person
# plans a recovery with haven plan and approves it with its code; the agent
# writes the clean room, the control plane verifies it, the agent cuts over. The
# encrypted files are as they were, the honest work is kept, the old tree is
# beside the target, and the next snapshot is judged clean. Takes about five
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
export ARK_TOKEN=haven-recovery-token-0123456789
export ARK_PUT_TOKENS=haven-recovery-put-token-0123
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

mkdir -p "$work/before"
cp -Rp "$tree/." "$work/before/"
canary=$(find "$tree" -maxdepth 1 -type f | grep -E '/(!|_|0-|00_|!!)[a-z]' | head -1)
for f in "$tree/notes.txt" "$tree/reports/q1.txt" "$canary"; do
  head -c "$(wc -c <"$f")" /dev/urandom >"$f.enc" && mv "$f.enc" "$f"
done
printf 'Your files are encrypted. To decrypt them, send 0.1 bitcoin to the wallet below and contact us with your unique id.\n' >"$tree/README_DECRYPT.txt"
echo "minutes of the meeting held during the attack" >"$tree/minutes.txt"
waitv 4
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"infected"' || fail "the attack's snapshot: $(ledger | tail -2)"
for _ in $(seq 20); do [[ $(count incident) == 1 ]] && break; sleep 0.5; done
[[ $(haven assets) =~ docs.*infected.*open ]] || fail "no open incident: $(haven assets)"
ok "the attack is judged infected, isolated, and an incident opened"

reader=$("$work/bin/haven-server" reader add -dir "$cp" investigator)
onset=$(ledger | awk '$3 == "verdict"' | tail -1 | grep -o '"snapshot":"[0-9a-f]*"' | cut -d'"' -f4)
mcp() {
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$@" |
    HAVEN_READ_TOKEN=$reader "$work/bin/haven-mcp" -server http://127.0.0.1:17800
}
out=$(mcp '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"incident_report","arguments":{"asset":"docs"}}}' \
  "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"give_account\",\"arguments\":{\"asset\":\"docs\",\"text\":\"The attack began at ${onset:0:12}: two files and a canary encrypted in place, and a ransom note.\",\"files\":[\"notes.txt\",\"/etc/passwd\"]}}}")
[[ $out == *"Incident report: docs"* && $out == *"not in the incident"* ]] || fail "the investigator's tools: $out"
HAVEN_OPERATOR_TOKEN=$reader haven plan docs >/dev/null 2>&1 && fail "a reader made a plan"
haven report docs | grep -q "The attack began at ${onset:0:12}" || fail "the account is not in the report: $(haven report docs)"
ok "the investigator, over haven-mcp with a reader's token, read the report and gave an account, held to the ledger; a reader cannot plan"

haven plan docs >"$work/plan.txt" || fail "haven plan: $(cat "$work/plan.txt")"
read -r seq code < <(awk '/approve with:/ {print $6, $7}' "$work/plan.txt")
[[ -n $seq && -n $code ]] || fail "no approval line: $(cat "$work/plan.txt")"
grep -q "notes.txt" "$work/plan.txt" && grep -q "minutes.txt" "$work/plan.txt" || fail "the plan: $(cat "$work/plan.txt")"
haven approve docs "$seq" wrongcod >/dev/null 2>&1 && fail "a wrong code approved the plan"
out=$(haven approve docs "$seq" "$code" 2>&1) || true
[[ $out == *"approved: 1 of 1"* ]] || fail "the approval: $out"
ok "planned with haven plan, refused with a wrong code, approved with the plan's code"

for _ in $(seq 120); do [[ $(haven recovery docs) == *"cut-over"* ]] && break; sleep 1; done
[[ $(haven recovery docs) == *"cut-over"* ]] || fail "no cutover: $(haven recovery docs)"
[[ $(haven recovery docs) =~ verified.*clean ]] || fail "not verified clean: $(haven recovery docs)"
ok "the clean room written, verified clean, and cut over"

cmp -s "$tree/notes.txt" "$work/before/notes.txt" && cmp -s "$tree/reports/q1.txt" "$work/before/reports/q1.txt" || fail "the encrypted files are not as they were"
cmp -s "$tree/${canary#"$tree/"}" "$work/before/${canary#"$tree/"}" || fail "the canary is not as planted"
[[ -f "$tree/reports/q2.txt" && -f "$tree/minutes.txt" ]] || fail "honest work lost: $(ls -R "$tree")"
[[ ! -e "$tree/README_DECRYPT.txt" ]] || fail "the ransom note was restored"
old=$(find "$work" -maxdepth 1 -name '.docs.haven-old-*' | head -1)
[[ -n $old ]] && ! cmp -s "$old/notes.txt" "$work/before/notes.txt" && [[ -f "$old/README_DECRYPT.txt" ]] || fail "the old tree is not kept as it was"
ok "the encrypted files and the canary as they were, the honest work kept, the note gone, the old tree beside it"

waitv 5
ledger | awk '$3 == "verdict"' | tail -1 | grep -q '"verdict":"clean"' || fail "the snapshot after the recovery: $(ledger | tail -2)"
[[ $(haven assets) =~ docs.*clean.*closed.*cut-over ]] || fail "$(haven assets)"
"$work/bin/haven-server" ledger -dir "$cp" -verify docs | tail -1 | grep -q "verified" || fail "the ledger does not verify"
ok "the next snapshot is judged clean, the incident closed, and the ledger verifies"

csp=$(curl -sI http://127.0.0.1:17800/ | tr -d '\r' | awk -F': ' 'tolower($1) == "content-security-policy" {print $2}')
[[ $csp == *"default-src 'none'"* ]] || fail "the page's policy: $csp"
ok "the web page is served, under its policy"
echo "all checks passed"
