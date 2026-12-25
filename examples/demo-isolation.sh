#!/bin/sh
# Shows, in the running Compose demo, that the agent container holds its own
# token and nothing else. The agent container stands in for a protected host that
# an attacker may own: it must not be able to read the operator's or reader's
# token, ARK's cluster token or the control plane's signing key, nor approve a
# recovery with the token it does hold. It also shows that each ARK node holds only
# its own private keys, so a compromised node cannot sign as a neighbour.
#
#   docker compose up -d --build
#   sh examples/demo-isolation.sh
set -u
cd "$(dirname "$0")/.."
ok() { echo "  ok: $*"; }
fail() { echo "  FAIL: $*"; exit 1; }
agent() { docker compose exec -T haven-agent sh -c "$1" 2>&1; }

docker compose ps --status running --services 2>/dev/null | grep -qx haven-agent ||
  fail "the demo is not running: docker compose up -d --build"

agent 'test ! -e /tokens' || fail "the operator's and reader's tokens are in the agent container"
ok "the operator's and reader's token file does not exist in the agent container"

[ "$(agent 'ls -A /agent-token')" = env ] || fail "the agent's token volume holds more than its own token file"
[ "$(agent 'stat -c "%a %U" /agent-token/env')" = "600 haven" ] || fail "the agent's token file is not mode 600, owned by the agent"
ok "the agent's token file is mode 600, and the only file in its volume"

agent 'test ! -e /keys && test ! -e /var/lib/haven/ledger.key' || fail "an ARK node key or the signing key is in the agent container"
ok "no ARK node keys and no ledger signing key in the agent container"

leak=$(agent 'env; tr "\0" "\n" </proc/1/environ' | grep -E 'ARK_|HAVEN_OPERATOR|HAVEN_READ')
[ -z "$leak" ] || fail "the agent container's environment holds a credential that is not its own: $leak"
ok "no ARK token and no operator or reader token in the agent container's environment"

as_operator='. /agent-token/env; HAVEN_OPERATOR_TOKEN=$HAVEN_AGENT_TOKEN HAVEN_SERVER=http://haven-server:17800 haven'
out=$(agent "$as_operator assets"); rc=$?
{ [ $rc -ne 0 ] && printf '%s' "$out" | grep -q "operator's token"; } || fail "the agent's token read the assets: $out"
out=$(agent "$as_operator approve docs 1 abcd1234"); rc=$?
{ [ $rc -ne 0 ] && printf '%s' "$out" | grep -q "operator's token"; } || fail "the agent's token approved a recovery: $out"
ok "the agent's token is refused as an operator's: it cannot read the assets or approve a recovery"

keys_in() { docker compose exec -T "$1" sh -c "find / -name '*.key' -not -path '/proc/*' 2>/dev/null | sort"; }
[ -z "$(keys_in haven-agent)" ] || fail "the agent container holds a key file: $(keys_in haven-agent)"
ok "the agent container holds no key file of any kind"

for n in node1 node2 node3; do
  [ "$(keys_in $n)" = "/keys/node.key
/keys/raft.key" ] || fail "$n holds key files other than its own two: $(keys_in $n)"
  docker compose exec -T $n sh -c 'test "$(ls -A /pub)" = env && ! grep -qF "$(cat /keys/raft.key)" /pub/env && ! grep -qF "$(cat /keys/node.key)" /pub/env' ||
    fail "$n: the shared public volume holds more than public values"
done
ok "each ARK node holds only its own two private keys; the shared volume has public values only"

named=$(docker inspect -f '{{range .Mounts}}{{.Name}}
{{end}}' "$(docker compose ps -a -q join)" | grep -v -E '^([0-9a-f]{64})?$')
case "$named" in *_pub) [ "$(echo "$named" | wc -l)" -eq 1 ] || fail "join mounts more than the public volume: $named" ;; *) fail "join mounts more than the public volume: $named" ;; esac
ok "the step that adds the nodes mounts the public volume and nothing else"

echo "all checks passed"
