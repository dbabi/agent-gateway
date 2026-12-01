#!/usr/bin/env bash
# e2e-cli.sh: run the real Claude Code and Codex CLIs through agent-gateway against fake-upstream, which checks the key
# the gateway injects. Everything is on 127.0.0.1 and every key is fake. It keeps the commands' output, the stand-in's
# request log, the gateway's audit log and its metrics under results/e2e-cli/, and the CLIs' request bodies for the
# replay corpus.
#
#   scripts/e2e-cli.sh            run and check
#   scripts/e2e-cli.sh -record    also rewrite internal/schema/testdata/replay from this run, if it passes
#
# The CLI versions below are the ones the replay corpus was recorded with (internal/schema TestReplayPins reads them).
# CI's e2e job reads them too, and installs Claude Code from npm and Codex from its GitHub release, whose
# codex-x86_64-unknown-linux-musl.tar.gz must have CODEX_SHA256: a new CODEX_VERSION needs its own, the asset's digest
# in `gh release view rust-v<version> -R openai/codex --json assets`.
CLAUDE_VERSION=2.1.333
CODEX_VERSION=0.172.0
# shellcheck disable=SC2034 # CI's e2e job reads it
CODEX_SHA256=a2342a8f7f68f088be30620ccfe9cb84162c93a6b56177855961cda3ed6be392
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
# The ports default to the docs' 18120, 18121 and 18129; a shared host can move them.
GW_PORT=${GW_PORT:-18120} PROXY_PORT=${PROXY_PORT:-18121} UP_PORT=${UP_PORT:-18129}
OUT="$ROOT/results/e2e-cli"
TMP=$(mktemp -d /tmp/agent-gateway-e2e.XXXXXX)
PIDS=()
cleanup() {
  for p in "${PIDS[@]+"${PIDS[@]}"}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
die() { echo "FAIL: $*" >&2; exit 1; }

CLAUDE=${CLAUDE:-$(command -v claude)}
# CLAUDE and CODEX override the binaries: a wrapper script that needs the user's own HOME won't run under env -i
CODEX=${CODEX:-$(command -v codex)}
got_cc=$("$CLAUDE" --version | awk '{print $1}')
got_cx=$("$CODEX" --version | grep -oE '[0-9]+\.[0-9.]+' | head -1)
[ "$got_cc" = "$CLAUDE_VERSION" ] || die "claude is $got_cc, the corpus pins $CLAUDE_VERSION: update the pin and record again (-record)"
[ "$got_cx" = "$CODEX_VERSION" ] || die "codex is $got_cx, the corpus pins $CODEX_VERSION: update the pin and record again (-record)"

for p in "$GW_PORT" "$PROXY_PORT" "$UP_PORT"; do
  case $p in '' | *[!0-9]*) die "port '$p' is not a number" ;; esac
  if nc -z 127.0.0.1 "$p" 2>/dev/null; then die "port $p is in use"; fi
done

go build -o "$TMP/agent-gateway" ./cmd/agent-gateway
go build -o "$TMP/fake-upstream" ./cmd/fake-upstream

# fake keys: the "real" ones only the gateway and the stand-in know, and the session's placeholder
REAL_ANTHROPIC="sk-ant-api03-FAKEREAL$(openssl rand -hex 24)AA"
REAL_OPENAI="sk-proj-FAKEREAL$(openssl rand -hex 24)"
SESSION=$("$TMP/agent-gateway" mint)
# shasum comes with perl, as on macOS; a Linux box without it has coreutils' sha256sum
if command -v shasum >/dev/null; then sha256() { shasum -a 256; }; else sha256() { sha256sum; }; fi
fp() { printf %s "$1" | sha256 | cut -c1-8; }

"$TMP/fake-upstream" -listen "127.0.0.1:$UP_PORT" -keys "anthropic=$REAL_ANTHROPIC,openai=$REAL_OPENAI" -placeholder "$SESSION" \
  -log "$TMP/upstream.jsonl" -record "$TMP/bodies.jsonl" 2>"$TMP/upstream.err" &
PIDS+=($!)

cat >"$TMP/gw.json" <<EOF
{
  "listen": ["127.0.0.1:$GW_PORT", "unix:$TMP/gw.sock"],
  "proxy_listen": ["127.0.0.1:$PROXY_PORT"],
  "metrics_listen": ["unix:$TMP/metrics.sock"],
  "audit_log": "$TMP/audit.jsonl",
  "upstreams": {
    "anthropic": {"base_url": "http://upstream.test:$UP_PORT", "key_env": "E2E_ANTHROPIC_KEY"},
    "openai": {"base_url": "http://upstream.test:$UP_PORT", "key_env": "E2E_OPENAI_KEY"}
  },
  "unsafe_test_hosts": {"upstream.test": ["127.0.0.1"]},
  "sessions": [{"name": "e2e", "key": "$SESSION"}],
  "proxy": {"allow": ["registry.npmjs.org:443"]}
}
EOF
E2E_ANTHROPIC_KEY=$REAL_ANTHROPIC E2E_OPENAI_KEY=$REAL_OPENAI "$TMP/agent-gateway" serve -config "$TMP/gw.json" 2>"$TMP/gateway.err" &
PIDS+=($!)
for _ in $(seq 50); do nc -z 127.0.0.1 "$GW_PORT" 2>/dev/null && nc -z 127.0.0.1 "$UP_PORT" 2>/dev/null && break; sleep 0.1; done

# each CLI runs with an empty HOME and only the variables it needs: no login, no Bedrock, no user config
mkdir -p "$TMP/home/work" "$TMP/home/.codex"
cat >"$TMP/home/.codex/config.toml" <<EOF
model_provider = "gw"
model = "gpt-5.5"
web_search = "disabled"
check_for_update_on_startup = false

[model_providers.gw]
name = "agent-gateway"
base_url = "http://127.0.0.1:$GW_PORT/openai/v1"
env_key = "GW_SESSION_KEY"
wire_api = "responses"

[features]
apps = false
skill_search = false

[analytics]
enabled = false

[feedback]
enabled = false
EOF
cli() { env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:$(dirname "$CLAUDE"):$(dirname "$CODEX")" HOME="$TMP/home" TERM=dumb "$@"; }

cd "$TMP/home/work"
set +e
cli ANTHROPIC_BASE_URL="http://127.0.0.1:$GW_PORT/anthropic" ANTHROPIC_API_KEY="$SESSION" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_UPDATES=1 DISABLE_AUTOUPDATER=1 \
  "$CLAUDE" -p "Say hi, then run: echo hi" --model claude-opus-5-5 --dangerously-skip-permissions >"$TMP/claude.out" 2>&1
CC_RC=$?
cli CODEX_HOME="$TMP/home/.codex" GW_SESSION_KEY="$SESSION" \
  "$CODEX" exec --skip-git-repo-check -s read-only "Say hi, then run: echo hi" </dev/null >"$TMP/codex.out" 2>&1
CX_RC=$?
curl -s --unix-socket "$TMP/metrics.sock" http://gw/metrics >"$TMP/metrics.txt" # once both CLIs are done
set -e
cd "$ROOT"

for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
wait 2>/dev/null || true
PIDS=()

stamp=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT/$stamp"
# the stand-in never logged a key; the CLI outputs and logs name the fake keys only by fingerprint below
cp "$TMP/upstream.jsonl" "$TMP/audit.jsonl" "$TMP/claude.out" "$TMP/codex.out" "$TMP/gateway.err" "$TMP/metrics.txt" "$OUT/$stamp/" \
  2>/dev/null || true
# every file that holds a key goes, so no key stays in results/, nor in CI's upload of them; then the run fails
held=0
for f in "$OUT/$stamp"/*; do
  for k in "$REAL_ANTHROPIC" "$REAL_OPENAI" "$SESSION"; do
    if grep -qF -- "$k" "$f"; then rm -f "$f"; echo "FAIL: $f held a key value; it is deleted" >&2; held=1; break; fi
  done
done
[ $held -eq 0 ] || exit 1

{
  echo "# e2e-cli run $stamp"
  echo "claude $got_cc exit $CC_RC; codex $got_cx exit $CX_RC"
  echo "real anthropic key fingerprint ok:$(fp "$REAL_ANTHROPIC"), real openai key ok:$(fp "$REAL_OPENAI")"
  echo "upstream requests by vendor and key verdict:"
  jq -r '[.vendor, .method, .path, .auth] | @tsv' "$OUT/$stamp/upstream.jsonl" | sort | uniq -c
  echo "gateway audit records by type, decision and what:"
  jq -r '[.type, (.decision // ""), (.what // ""), (.outcome // "")] | @tsv' "$OUT/$stamp/audit.jsonl" | sort | uniq -c
  echo "metrics, but the histograms' buckets:"
  grep -v -e '^#' -e '_bucket{' "$OUT/$stamp/metrics.txt" || true
} | tee "$OUT/$stamp/summary.txt"

ok=1
grep -q . "$OUT/$stamp/upstream.jsonl" || { echo "no request reached the stand-in"; ok=0; }
if jq -e 'select(.auth | startswith("ok:") | not)' "$OUT/$stamp/upstream.jsonl" >/dev/null; then echo "a request reached the stand-in without the right key"; ok=0; fi
for v in anthropic openai; do
  if [ $v = anthropic ]; then want=$(fp "$REAL_ANTHROPIC"); else want=$(fp "$REAL_OPENAI"); fi
  jq -e --arg v $v --arg a "ok:$want" 'select(.vendor == $v and .auth == $a)' "$OUT/$stamp/upstream.jsonl" >/dev/null ||
    { echo "no $v request carried the injected key"; ok=0; }
done
# no request carried the session key: the stand-in saw it in no header, URL or body (its verdict is false on every
# line), no recorded request holds it, and neither vendor got the other's auth header
if jq -e 'select(.placeholder != false)' "$OUT/$stamp/upstream.jsonl" >/dev/null; then echo "a request carried the session key upstream"; ok=0; fi
if grep -qF -- "$SESSION" "$TMP/bodies.jsonl"; then echo "a recorded request holds the session key"; ok=0; fi
if jq -e 'select(.vendor == "anthropic" and .authorization or .vendor == "openai" and (.headers | any(. == "x-api-key")))' \
  "$OUT/$stamp/upstream.jsonl" >/dev/null; then echo "a request carried the other vendor's auth header"; ok=0; fi
# the metrics agree with the audit log: the session's requests are its llm records, and its refusals the deny ones
got=$(awk '/^agent_gateway_session_(requests|denials)_total\{session="e2e"\} / {printf "%s%s", s, $2; s = " "}' "$OUT/$stamp/metrics.txt")
want=$(jq -rs 'map(select(.type == "llm" and .session == "e2e")) | "\(length) \(map(select(.decision == "deny")) | length)"' \
  "$OUT/$stamp/audit.jsonl")
[ "$got" = "$want" ] || { echo "the metrics count the session's requests and refusals as '$got', its audit records as '$want'"; ok=0; }
[ $CC_RC -eq 0 ] || { echo "claude exited $CC_RC"; ok=0; }
[ $CX_RC -eq 0 ] || { echo "codex exited $CX_RC"; ok=0; }
grep -q "fake upstream reply" "$OUT/$stamp/claude.out" || { echo "claude did not print the stand-in's reply"; ok=0; }
grep -q "fake upstream reply" "$OUT/$stamp/codex.out" || { echo "codex did not print the stand-in's reply"; ok=0; }

[ $ok -eq 1 ] || die "see $OUT/$stamp"
# only a passing run is recorded, and TestReplay swaps the new corpus in only when it holds both CLIs' requests and
# passes the corpus checks, so a recording that fails leaves the corpus as it was
if [ "${1:-}" = "-record" ]; then
  (cd internal/schema && go test -run 'TestReplay$' -record "$TMP/bodies.jsonl" -v . ) ||
    die "the run passed, but its replay corpus was not recorded (see above)"
fi
echo "PASS: both CLIs ran through the gateway; every upstream request carried the injected key, none the session key ($OUT/$stamp)"
