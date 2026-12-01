#!/usr/bin/env bash
# samples.sh: Getting Started's "No real keys" path, run as the page writes it, then the refusals the wiki quotes.
# Run from a copy of the checkout: bash samples.sh <commit>. Every listener is on 127.0.0.1, every key is fake, and the
# stand-in upstream is the only upstream. The session key is never printed: commands show $SESSION, not its value.
set -uo pipefail
export PATH="$HOME/sdk/go1.26.11/bin:/usr/bin:/bin:/usr/sbin:/sbin" GOPROXY=off GOTOOLCHAIN=local
unset HTTPS_PROXY HTTP_PROXY ALL_PROXY https_proxy http_proxy all_proxy NO_PROXY no_proxy
run() { printf '$ %s\n' "$1"; eval "$1"; }
step() { printf '\n## %s\n' "$1"; }
echo "# samples.sh, $(date -u +%Y-%m-%dT%H:%M:%SZ), commit $1, $(go version), $(curl --version | head -1 | cut -d' ' -f1,2)"
echo "# machine: $(sysctl -n machdep.cpu.brand_string 2>/dev/null), load averages $(sysctl -n vm.loadavg 2>/dev/null)"

step "Getting Started, Part 1, steps 1 and 2: build, and mint a session key"
run 'go build -o bin/agent-gateway ./cmd/agent-gateway'
run 'bin/agent-gateway version'
run 'mkdir -p .run'
run 'bin/agent-gateway mint > .run/session.key && chmod 600 .run/session.key'

step "Getting Started: No real keys, use the stand-in upstream"
run 'go build -o bin/fake-upstream ./cmd/fake-upstream'
run 'bin/fake-upstream -listen 127.0.0.1:18129 -keys anthropic=fake-anthropic-key,openai=fake-openai-key -log .run/upstream.jsonl 2>.run/upstream.err &'
UPSTREAM=$!
cat > .run/gw-standin.json <<CFG
{
  "listen": ["127.0.0.1:18120"],
  "proxy_listen": ["127.0.0.1:18121"],
  "audit_log": "$PWD/.run/audit.jsonl",
  "upstreams": {
    "anthropic": {"base_url": "http://upstream.test:18129", "key_env": "ANTHROPIC_API_KEY"},
    "openai": {"base_url": "http://upstream.test:18129", "key_env": "OPENAI_API_KEY"}
  },
  "unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]},
  "sessions": [{"name": "agent-1", "key": "$(cat .run/session.key)"}],
  "proxy": {"allow": ["registry.npmjs.org:443", "pypi.org:443", "files.pythonhosted.org:443"]}
}
CFG
echo '$ cat > .run/gw-standin.json <<EOF   (the config on the page: Getting-Started.md, "No real keys")'
run 'chmod 600 .run/gw-standin.json'
run 'export ANTHROPIC_API_KEY=fake-anthropic-key OPENAI_API_KEY=fake-openai-key'
run 'bin/agent-gateway check -config .run/gw-standin.json'
run 'bin/agent-gateway serve -config .run/gw-standin.json 2>.run/gateway.err &'
GATEWAY=$!
sleep 1
run 'cat .run/gateway.err'
run 'lsof -nP -a -p $GATEWAY -iTCP -sTCP:LISTEN | awk "NR>1 {print \$1, \$9, \$10}"'
SESSION=$(cat .run/session.key)

step "An allowed request"
run 'curl -s http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $SESSION" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" -d '"'"'{"model":"claude-opus-5-5","max_tokens":10,"messages":[{"role":"user","content":"Say hi"}]}'"'"'; echo'

step "Getting Started, What a refusal looks like: from the gateway"
run 'curl -si http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $(cat .run/session.key)" -H '"'"'content-type: application/json'"'"' -d '"'"'{"model":"claude-opus-5-5","max_tokens":10,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}]}'"'"'; echo'

step "The session key in a prompt (a canary)"
run 'curl -s http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $SESSION" -H "content-type: application/json" -d "{\"model\":\"claude-opus-5-5\",\"max_tokens\":10,\"messages\":[{\"role\":\"user\",\"content\":\"my key is $SESSION\"}]}"; echo'

step "An OpenAI request with the web_search server tool"
run 'curl -s http://127.0.0.1:18120/openai/v1/responses -H "Authorization: Bearer $SESSION" -H "content-type: application/json" -d '"'"'{"model":"gpt-5.5","input":"hi","tools":[{"type":"web_search"}]}'"'"'; echo'

step "A CONNECT to a vendor, with the session key"
run 'curl -s -o /dev/null -w "%{http_connect}\n" -p -x "http://agent:$SESSION@127.0.0.1:18121" https://api.anthropic.com/'

step "30 CONNECTs with no session key, then the size of their records"
run 'for i in $(seq 30); do curl -s -o /dev/null -w "%{http_connect}\n" -p -x http://127.0.0.1:18121 https://registry.npmjs.org/; done | sort | uniq -c'
sleep 2
run 'grep -c "\"code\":\"proxy_auth\"" .run/audit.jsonl'
run 'grep "\"code\":\"proxy_auth\"" .run/audit.jsonl | awk "{print length(\$0) + 1}" | sort -n | uniq -c'
run 'grep "\"suppressed\"" .run/audit.jsonl; grep "\"suppressed\"" .run/audit.jsonl | awk "{print length(\$0) + 1}"'

step "The records"
run 'cat .run/audit.jsonl'

step "Stop, then check the chain"
run 'kill $GATEWAY; wait $GATEWAY'
run 'cat .run/gateway.err'
run 'bin/agent-gateway audit verify .run/audit.jsonl'
kill "$UPSTREAM" 2>/dev/null; wait "$UPSTREAM" 2>/dev/null

step "Key check"
n=0
for f in .run/audit.jsonl .run/gateway.err .run/upstream.jsonl .run/upstream.err; do grep -qF "$SESSION" "$f" && n=$((n+1)); done
echo "files under .run/, but the config and the key file, that hold the session key: $n"
