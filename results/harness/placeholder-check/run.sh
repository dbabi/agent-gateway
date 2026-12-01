#!/usr/bin/env bash
# run.sh TREE: scripts/e2e-cli.sh's judge, its lines from "ok=1" to the die, on what TREE's fake-upstream logged and
# recorded for a clean gateway and for leaky ones, simulated with curl: each sends one Messages and one Responses
# request with the injected key, as the gateway forwards them, and a leaky one also sends the session key. The CLIs'
# part of the judge is taken as passed (exit 0, the stand-in's reply printed). The script itself does not run: its
# ports are fixed. A stand-in with no -placeholder flag, as before #71, runs without one. Loopback only, fake keys only.
set -u
tree=$1
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct GOFLAGS=-buildvcs=false
scratch=$(mktemp -d "${TMPDIR:-/tmp}/agent-gateway-placeholder-check.XXXXXX")
(cd "$tree" && go build -o "$scratch/fake-upstream" ./cmd/fake-upstream) || exit 1
# shellcheck disable=SC2016 # a literal $ in each pattern
judge=$(sed -n '/^ok=1$/,/^\[ \$ok -eq 1 \] || die/p' "$tree/scripts/e2e-cli.sh")
REAL_ANTHROPIC="sk-ant-api03-FAKEREAL$(openssl rand -hex 24)AA"
REAL_OPENAI="sk-proj-FAKEREAL$(openssl rand -hex 24)"
SESSION="agw-fake-session-$(openssl rand -hex 16)"
fp() { printf %s "$1" | shasum -a 256 | cut -c1-8; }
ph=()
if "$scratch/fake-upstream" -h 2>&1 | grep -q '^  -placeholder'; then ph=(-placeholder "$SESSION"); fi
port=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
up="http://127.0.0.1:$port"
# shellcheck disable=SC2016
echo "# the judge: scripts/e2e-cli.sh lines $(grep -n '^ok=1$' "$tree/scripts/e2e-cli.sh" | cut -d: -f1) to $(grep -n '^\[ \$ok -eq 1 \] || die' "$tree/scripts/e2e-cli.sh" | cut -d: -f1)"
if [ ${#ph[@]} -eq 0 ]; then echo "# the stand-in has no -placeholder flag"; else echo "# the stand-in runs with -placeholder"; fi
echo "# Apple M5 Pro, $(go version | cut -d' ' -f3-), load averages $(uptime | sed 's/.*load averages: //')"

# scenario NAME ANTHROPIC_BODY OPENAI_EXTRA ANTHROPIC_EXTRA...: one run of the stand-in, the two requests, the judge
scenario() {
  local name=$1 abody=$2 oextra=$3 d="$scratch/$1"
  shift 3
  mkdir -p "$d/run"
  "$scratch/fake-upstream" -listen "127.0.0.1:$port" -keys "anthropic=$REAL_ANTHROPIC,openai=$REAL_OPENAI" "${ph[@]+"${ph[@]}"}" \
    -log "$d/run/upstream.jsonl" -record "$d/bodies.jsonl" 2>/dev/null &
  local pid=$!
  for _ in $(seq 50); do nc -z 127.0.0.1 "$port" 2>/dev/null && break; sleep 0.1; done
  curl -s -o /dev/null "$up/v1/messages?beta=true" -H "x-api-key: $REAL_ANTHROPIC" -H "anthropic-version: 2023-06-01" \
    -H "content-type: application/json" "$@" --data-binary "$abody"
  local o=(-H "authorization: Bearer $REAL_OPENAI" -H "content-type: application/json")
  if [ -n "$oextra" ]; then o+=(-H "$oextra"); fi
  curl -s -o /dev/null "$up/v1/responses" "${o[@]}" --data-binary '{"model":"gpt-5.5","input":"hi"}'
  kill "$pid"
  wait "$pid" 2>/dev/null
  echo "fake upstream reply" >"$d/run/claude.out"
  cp "$d/run/claude.out" "$d/run/codex.out"
  echo
  echo "## $name"
  jq -c '{vendor, auth: (.auth | sub(":.*"; ":<fingerprint>")), authorization, headers, placeholder}' "$d/run/upstream.jsonl"
  # shellcheck disable=SC2034,SC2329 # the judge, run by eval, reads these
  (
    OUT=$d stamp=run TMP=$d CC_RC=0 CX_RC=0
    die() { echo "FAIL: $*" | sed "s#$scratch#\$SCRATCH#g"; exit 1; }
    eval "$judge"
    echo "PASS"
  )
  for k in "$REAL_ANTHROPIC" "$REAL_OPENAI" "$SESSION"; do
    if grep -qF -- "$k" "$d/run/upstream.jsonl"; then echo "the stand-in's log holds a key value"; fi
  done
}
a='{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}'
scenario "a clean gateway" "$a" ""
scenario "the session key in the body" "${a/hi/my key is $SESSION}" ""
scenario "the session key in a forwarded header" "$a" "" -H "user-agent: claude-cli/2.1.333 $SESSION"
scenario "the session key as a second x-api-key" "$a" "" -H "x-api-key: $SESSION"
scenario "the session key in the query" "$a" "" --url-query "k=$SESSION"
scenario "the agent's Authorization to Anthropic" "$a" "" -H "authorization: Bearer $SESSION"
scenario "the agent's x-api-key to OpenAI" "$a" "x-api-key: $SESSION"
rm -rf "$scratch"
