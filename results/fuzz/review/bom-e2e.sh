#!/usr/bin/env bash
# bom-e2e.sh TREE: the real Claude Code through TREE's gateway to bom-standin.go, which streams back the key the
# gateway injected, split across two text deltas, with and then without a BOM before the second delta's data line.
# Claude Code runs as scripts/e2e-cli.sh runs it, with an empty HOME and env -i, under sandbox-exec, which refuses
# every connection but to loopback and every DNS lookup, so nothing leaves this machine. Each run prints whether
# Claude Code's output holds the injected key whole, by fingerprint, never the key, and the gateway's records.
# CLAUDE overrides the binary. macOS only (sandbox-exec). Fake keys only; the scratch dir is removed.
set -u
tree=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct GOFLAGS=-buildvcs=false
CLAUDE=${CLAUDE:-$(command -v claude)}
GW=38140 UP=38149
scratch=$(mktemp -d /tmp/agent-gateway-fix-bom-e2e.XXXXXX)
(cd "$tree" && go build -o "$scratch/agent-gateway" ./cmd/agent-gateway) || exit 1
go build -o "$scratch/standin" "$here/bom-standin.go" || exit 1
real="sk-ant-api03-FAKEREAL$(openssl rand -hex 24)AA"
printf %s "$real" >"$scratch/real.key"
session=$("$scratch/agent-gateway" mint)
fp() { shasum -a 256 | cut -c1-8; }
sandbox='(version 1)(allow default)(deny network-outbound (remote ip "*:*"))(allow network-outbound (remote ip "localhost:*"))
(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))'
echo "# Claude Code $("$CLAUDE" --version), TREE's gateway from $(git -C "$tree" rev-parse --short HEAD 2>/dev/null || echo "a copy")"
echo "# the injected key's fingerprint: $(fp <"$scratch/real.key")"
for bom in no yes; do
  d="$scratch/$bom"
  mkdir -p "$d/home"
  flag=()
  [ $bom = yes ] && flag=(-bom)
  "$scratch/standin" -listen "127.0.0.1:$UP" "${flag[@]+"${flag[@]}"}" 2>"$d/standin.log" &
  up=$!
  cat >"$d/gw.json" <<EOF
{
  "listen": ["127.0.0.1:$GW"],
  "audit_log": "$d/audit.jsonl",
  "upstreams": {
    "anthropic": {"base_url": "http://upstream.test:$UP", "key_env": "BOM_ANTHROPIC_KEY"},
    "openai": {"base_url": "http://upstream.test:$UP", "key_env": "BOM_OPENAI_KEY"}
  },
  "unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]},
  "sessions": [{"name": "bom", "key": "$session"}]
}
EOF
  BOM_ANTHROPIC_KEY=$real BOM_OPENAI_KEY="sk-proj-FAKEREAL$(openssl rand -hex 24)" "$scratch/agent-gateway" serve -config "$d/gw.json" 2>"$d/gateway.err" &
  gw=$!
  for _ in $(seq 50); do nc -z 127.0.0.1 "$GW" 2>/dev/null && nc -z 127.0.0.1 "$UP" 2>/dev/null && break; sleep 0.1; done
  t0=$(date +%s)
  # one retry, so a cut stream ends the run in seconds; sandbox-exec and env exec Claude Code, so $! is its pid
  cd "$d/home" || exit 1
  sandbox-exec -p "$sandbox" env -i PATH="/usr/bin:/bin:$(dirname "$CLAUDE")" HOME="$d/home" TERM=dumb \
    ANTHROPIC_BASE_URL="http://127.0.0.1:$GW/anthropic" ANTHROPIC_API_KEY="$session" CLAUDE_CODE_MAX_RETRIES=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_UPDATES=1 DISABLE_AUTOUPDATER=1 \
    "$CLAUDE" -p "Say hi" --model claude-opus-5-5 </dev/null >"$d/claude.out" 2>&1 &
  cc=$!
  cd "$scratch" || exit 1
  (sleep 120; kill "$cc" 2>/dev/null) &
  dog=$!
  wait "$cc"
  rc=$?
  kill "$dog" 2>/dev/null
  kill "$gw" "$up" 2>/dev/null
  wait 2>/dev/null
  echo
  echo "## the second half's data line behind a BOM: $bom"
  echo "Claude Code exit $rc after $(( $(date +%s) - t0 )) s; its output holds the injected key whole: $(grep -qF -f "$scratch/real.key" "$d/claude.out" && echo yes || echo no)"
  echo "the stand-in's requests: $(grep -c ' stream=' "$d/standin.log"), streamed: $(grep -c 'stream=true' "$d/standin.log")"
  echo "the gateway's llm_end records by outcome, and its alerts by reason:"
  jq -r 'select(.type == "llm_end") | "  llm_end " + .outcome' "$d/audit.jsonl" | sort | uniq -c
  jq -r 'select(.type == "alert") | "  alert " + .reason' "$d/audit.jsonl" | sort | uniq -c
  for f in "$d"/claude.out "$d"/gateway.err "$d"/audit.jsonl "$d"/standin.log; do
    if grep -qF -e "$session" "$f"; then echo "  $(basename "$f") holds the session key"; fi
  done
done
rm -rf "$scratch"
