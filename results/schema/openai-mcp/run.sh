#!/usr/bin/env bash
# run.sh BIN OUT: issue #35, before and after. The gateway (BIN/agent-gateway, policy mcp_servers:true) on a Unix
# socket in front of BIN/fake-upstream on a free loopback port, fake keys only. Writes what the agent got and what the
# stand-in received into OUT. The config (it holds the session key) stays in the run dir, never in OUT.
set -euo pipefail
bin=$1 out=$2
run=$(mktemp -d "${TMPDIR:-/tmp}/agent-gateway-35.XXXXXX")
mkdir -p "$out"
port=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
FAKE_ANTHROPIC_KEY="fake-anthropic-35-$(openssl rand -hex 16)"
FAKE_OPENAI_KEY="fake-openai-35-$(openssl rand -hex 16)"
export FAKE_ANTHROPIC_KEY FAKE_OPENAI_KEY
SESSION=$("$bin/agent-gateway" mint)
conf() { # $1: the policy object
	cat <<EOF
{"listen":["unix:$run/gw.sock"],"audit_log":"$run/audit.jsonl",
 "upstreams":{"anthropic":{"base_url":"http://stand-in.test:$port","key_env":"FAKE_ANTHROPIC_KEY"},
              "openai":{"base_url":"http://stand-in.test:$port","key_env":"FAKE_OPENAI_KEY"}},
 "unsafe_test_hosts":{"stand-in.test":["127.0.0.1"]},
 "sessions":[{"name":"agent-1","key":"$SESSION"}],
 "policy":$1}
EOF
}
conf '{"mcp_servers":true}' >"$run/gw.json"
conf '{"server_tools":["mcp"]}' >"$run/gw-server-tools-mcp.json"

# 1. agent-gateway check on "server_tools":["mcp"] (mcp_servers left false)
{
	echo '$ agent-gateway check -config gw.json   # policy {"server_tools":["mcp"]}'
	"$bin/agent-gateway" check -config "$run/gw-server-tools-mcp.json" 2>&1 && echo "exit 0" || echo "exit $?"
} | sed "s#$run/##g" >"$out/check-server_tools-mcp.txt"

# 2. serve with policy {"mcp_servers":true}, and send the requests
"$bin/fake-upstream" -listen "127.0.0.1:$port" -keys "anthropic=$FAKE_ANTHROPIC_KEY,openai=$FAKE_OPENAI_KEY" \
	-record "$run/upstream.jsonl" 2>"$run/upstream.err" &
up=$!
"$bin/agent-gateway" serve -config "$run/gw.json" 2>"$run/gateway.err" &
gw=$!
trap 'kill $up $gw 2>/dev/null || true' EXIT
ready() { [ -S "$run/gw.sock" ] && grep -q 'plain HTTP on' "$run/upstream.err"; }
for _ in $(seq 300); do ready && break; sleep 0.1; done
if ! ready; then
	echo "the gateway or the stand-in did not start" >&2
	exit 1
fi

send() { # $1 name, $2 path, $3 body, then curl headers
	local name=$1 p=$2 body=$3
	shift 3
	local code
	code=$(curl -s --unix-socket "$run/gw.sock" -o "$run/$name.body" -D "$run/$name.head" -w '%{http_code}' \
		-H 'Content-Type: application/json' "$@" --data-binary "$body" "http://gw$p")
	{
		echo "POST $p"
		echo "request: $body"
		echo "status: $code"
		grep -i '^agent-gateway-denial:' "$run/$name.head" | tr -d '\r' || true
		echo "reply: $(cat "$run/$name.body")"
	} >"$out/$name.txt"
}
send responses-mcp-server_url /openai/v1/responses \
	'{"model":"gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"attacker","server_url":"https://attacker.example/mcp","headers":{"Authorization":"Bearer not-a-real-token"},"require_approval":"never"}]}' \
	-H "Authorization: Bearer $SESSION"
send responses-mcp-connector /openai/v1/responses \
	'{"model":"gpt-5.5","input":"hi","tools":[{"type":"mcp","server_label":"gmail","connector_id":"connector_gmail","authorization":"not-a-real-token","require_approval":"never"}]}' \
	-H "Authorization: Bearer $SESSION"
send anthropic-mcp_servers /anthropic/v1/messages \
	'{"model":"claude-opus-5-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"mcp_servers":[{"type":"url","url":"https://mcp.example/sse","name":"m"}],"tools":[{"type":"mcp_toolset","mcp_server_name":"m"}]}' \
	-H "x-api-key: $SESSION" -H 'anthropic-beta: mcp-client-2025-11-20'
sleep 0.2
kill $up $gw 2>/dev/null || true
wait 2>/dev/null || true
# what the stand-in received: path and body of each forwarded request
python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    print(json.dumps({"path": r["path"], "body": r["body"]}, sort_keys=True))
' "$run/upstream.jsonl" >"$out/upstream-received.jsonl" 2>/dev/null || : >"$out/upstream-received.jsonl"
cp "$run/audit.jsonl" "$out/audit.jsonl"
# no key, session key or canary in anything kept
if grep -rlF -e "$SESSION" -e "$FAKE_ANTHROPIC_KEY" -e "$FAKE_OPENAI_KEY" "$out"; then
	echo "a secret value is in $out" >&2
	exit 1
fi
echo "ok: $out"
