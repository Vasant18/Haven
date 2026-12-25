#!/bin/sh
# Shows, in the running Compose demo, that the agent container holds its own
# token and nothing else. The agent container stands in for a protected host that
# an attacker may own: it must not be able to read the operator's or reader's
# token, ARK's cluster token or the control plane's signing key, nor approve a
# recovery with the token it does hold.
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

echo "all checks passed"
