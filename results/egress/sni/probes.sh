#!/usr/bin/env bash
# probes.sh UP PX: the Docker quickstart's first proxy probe, and two TLS ones, on this machine's loopback, for #36.
# It runs the built gateway with its proxy on 127.0.0.1:PX, and the plain-HTTP stand-in on 127.0.0.1:UP as
# registry.test (unsafe_test_hosts), with a minted session key and no vendor keys. Nothing leaves the machine.
# Build first, from the repo root: go build -o /tmp/agent-gateway-fix-36/bin/ ./cmd/agent-gateway ./cmd/fake-upstream
set -u
D=/tmp/agent-gateway-fix-36
UP=${1:?up port} PX=${2:?proxy port}
echo "# bash results/egress/sni/probes.sh $UP $PX"
echo "# $(curl --version | head -1)"
rm -f "$D/audit.jsonl" "$D/upstream.jsonl" "$D/gw.sock"
KEY=$("$D/bin/agent-gateway" mint)
cat >"$D/gw.json" <<EOF
{"listen": ["unix:$D/gw.sock"], "proxy_listen": ["127.0.0.1:$PX"], "audit_log": "$D/audit.jsonl",
 "upstreams": {"anthropic": {"key_env": "AGW_FAKE_A"}, "openai": {"key_env": "AGW_FAKE_O"}},
 "unsafe_test_hosts": {"registry.test": ["127.0.0.1"]},
 "sessions": [{"name": "agent-1", "key": "$KEY"}], "proxy": {"allow": ["registry.test:$UP"]}}
EOF
"$D/bin/fake-upstream" -listen "127.0.0.1:$UP" -log "$D/upstream.jsonl" 2>"$D/up.err" &
UPPID=$!
env -i PATH=/usr/bin:/bin "$D/bin/agent-gateway" serve -config "$D/gw.json" 2>"$D/gw.err" &
GWPID=$!
sleep 1
P="http://agent:$KEY@127.0.0.1:$PX"
echo "== plain HTTP in a tunnel to the allowlisted stand-in (the quickstart's probe):"
env -i PATH=/usr/bin:/bin curl -s -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$P" "http://registry.test:$UP/v1/models"
echo "== TLS that names registry.test (passes; the stand-in then answers in plain HTTP, so TLS fails):"
env -i PATH=/usr/bin:/bin curl -sS -k -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$P" "https://registry.test:$UP/v1/models" 2>&1
echo "== TLS that names api.openai.com, in a tunnel to registry.test (refused):"
env -i PATH=/usr/bin:/bin curl -sS -k -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$P" \
  --connect-to "api.openai.com:443:registry.test:$UP" https://api.openai.com/v1/models 2>&1
kill "$GWPID" "$UPPID"
wait 2>/dev/null
echo "== the audit log:"
cat "$D/audit.jsonl"
echo "== the requests the stand-in served:"
cat "$D/upstream.jsonl"
if grep -qF -- "$KEY" "$D/audit.jsonl" "$D/gw.err" "$D/up.err" "$D/upstream.jsonl"; then echo "FAIL: a file holds the session key"; fi
