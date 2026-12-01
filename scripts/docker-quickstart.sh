#!/usr/bin/env bash
# docker-quickstart.sh: the README quickstart, measured. Run it inside the agent-gateway Lima VM (scripts/vm/lima.yaml),
# where the repo is mounted read-only at /src, or on a CI runner, as ci.yml's docker job does:
#
#   limactl shell agent-gateway bash /src/scripts/docker-quickstart.sh /tmp/agent-gateway-quickstart
#   scripts/docker-quickstart.sh "$RUNNER_TEMP/docker-quickstart"
#
# It builds the gateway, stand-in and agent images, runs the gateway with the stand-in (fake-upstream, from the
# Dockerfile's own stage for it) in its network namespace, then runs Claude Code in a --network none container whose
# only ways out are the gateway's two sockets. Every key is fake, and every probe and request stays inside the VM or
# the runner.
set -euo pipefail
OUT=${1:?usage: docker-quickstart.sh OUTDIR}
mkdir -p "$OUT"
die() { echo "FAIL: $*" >&2; exit 1; }
REAL_ANTHROPIC='' REAL_OPENAI='' SESSION='' # made below
# scrub deletes every file in OUT that holds a key, so no key stays in the results, nor in CI's upload of them, and
# fails if one did. It runs before the checks, and again at the exit, however the script ends: a step that fails after
# Claude Code's output is written skips the checks.
scrub() {
  local f k held=0
  for f in "$OUT"/*; do
    for k in "$REAL_ANTHROPIC" "$REAL_OPENAI" "$SESSION"; do
      if [ -n "$k" ] && grep -qsF -- "$k" "$f"; then rm -f "$f"; echo "FAIL: $f held a key value; it is deleted" >&2; held=1; break; fi
    done
  done
  return $held
}
ROOT=$(cd "$(dirname "$0")/.." && pwd) # the repo: /src in the VM
# docker runs through sudo only if this login can't reach the daemon: in the VM, the docker group is new in this login,
# and a runner's user is in it already
SUDO=()
command docker info >/dev/null 2>&1 || SUDO=(sudo)
# shellcheck disable=SC2032,SC2033
docker() { command ${SUDO[@]+"${SUDO[@]}"} docker "$@"; }
names=(agent-gateway-gw agent-gateway-up)
cleanup() {
  docker rm -f "${names[@]}" >/dev/null 2>&1 || true
  docker volume rm agent-gateway-sock agent-gateway-audit agent-gateway-conf >/dev/null 2>&1 || true
}
finish() {
  local rc=$?
  scrub || rc=1
  cleanup
  exit "$rc"
}
trap finish EXIT
cleanup

SRC=$(mktemp -d /tmp/agent-gateway-src.XXXXXX)
cp -r "$ROOT/go.mod" "$ROOT/cmd" "$ROOT/internal" "$ROOT/Dockerfile" "$ROOT/examples" "$SRC"/
t0=$(date +%s)
docker build -q -t agent-gateway "$SRC" >/dev/null
docker build -q --target fake-upstream -t agent-gateway-fake-upstream "$SRC" >/dev/null
docker build -q -t agent-gateway-agent -f "$SRC/examples/docker/Dockerfile.agent" "$SRC/examples/docker" >/dev/null
size() { docker image inspect "$1" --format '{{.Size}}'; }
echo "images built in $(( $(date +%s) - t0 ))s; gateway image $(size agent-gateway) bytes, stand-in image $(size agent-gateway-fake-upstream) bytes" |
  tee "$OUT/build.txt"

REAL_ANTHROPIC="sk-ant-api03-FAKEREAL$(openssl rand -hex 24)AA"
REAL_OPENAI="sk-proj-FAKEREAL$(openssl rand -hex 24)"
SESSION=$(docker run --rm agent-gateway mint)

# the example config, pointed at the stand-in and with one allowlisted stand-in registry
jq --arg k "$SESSION" '.sessions[0].key = $k
  | .upstreams.anthropic.base_url = "http://upstream.test:18129" | .upstreams.openai.base_url = "http://upstream.test:18129"
  | .unsafe_test_hosts = {"upstream.test": ["127.0.0.1"], "registry.test": ["127.0.0.1"]}
  | .proxy.allow += ["registry.test:18129"]' "$SRC/examples/docker/gw.json" > "$SRC/gw.json"
docker volume create agent-gateway-conf >/dev/null
docker run --rm -v agent-gateway-conf:/c -v "$SRC/gw.json:/gw.json:ro" --entrypoint /usr/local/bin/agent-gateway agent-gateway check -config /gw.json
tar -C "$SRC" -c gw.json | docker run --rm -i -v agent-gateway-conf:/c busybox:1.36 tar -C /c -x

docker run -d --name agent-gateway-gw -v agent-gateway-sock:/run/agent-gateway -v agent-gateway-audit:/var/lib/agent-gateway \
  -v agent-gateway-conf:/etc/agent-gateway:ro -e ANTHROPIC_API_KEY="$REAL_ANTHROPIC" -e OPENAI_API_KEY="$REAL_OPENAI" \
  agent-gateway serve -config /etc/agent-gateway/gw.json >/dev/null
docker run -d --name agent-gateway-up --network container:agent-gateway-gw -v agent-gateway-audit:/var/lib/agent-gateway \
  agent-gateway-fake-upstream -listen 127.0.0.1:18129 \
  -keys "anthropic=$REAL_ANTHROPIC,openai=$REAL_OPENAI" -log /var/lib/agent-gateway/upstream.jsonl >/dev/null
sleep 1

agent() {
  docker run --rm --network none --group-add 10001 -v agent-gateway-sock:/run/agent-gateway:ro \
    -e ANTHROPIC_API_KEY="$SESSION" agent-gateway-agent "$@"
}
set +e
t1=$(date +%s%N)
agent claude -p "Say hi, then run: echo hi" --model claude-opus-5-5 --dangerously-skip-permissions >"$OUT/claude.out" 2>&1
CC_RC=$?
echo "claude run: $(( ($(date +%s%N) - t1) / 1000000 )) ms, exit $CC_RC" | tee "$OUT/timing.txt"
# shellcheck disable=SC2016 # expanded in the agent container
agent sh -c '
  echo "== TLS in a tunnel to the allowlisted stand-in (it names the host, so it passes; the stand-in is not TLS):"
  curl -sk -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$HTTPS_PROXY" https://registry.test:18129/
  echo "== plain HTTP in a tunnel to the allowlisted stand-in (not TLS, so refused):"
  curl -s -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$HTTPS_PROXY" http://registry.test:18129/v1/models
  echo "== a host not on the list:"
  curl -s -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$HTTPS_PROXY" https://example.com/ 
  echo "== an LLM vendor through the proxy:"
  curl -s -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x "$HTTPS_PROXY" https://api.anthropic.com/
  echo "== the proxy with no session key:"
  curl -s -o /dev/null -w "%{http_connect} %{http_code}\n" --proxytunnel -x http://127.0.0.1:18121 http://registry.test:18129/
  echo "== straight out, no proxy (the container has no network):"
  curl -s -m 5 -o /dev/null -w "%{http_code}\n" --noproxy "*" https://example.com/ || echo "curl exit $?"
  echo "== the session key in a prompt (a canary):"
  curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $ANTHROPIC_API_KEY" \
    -d "{\"model\":\"claude-opus-5-5\",\"max_tokens\":10,\"messages\":[{\"role\":\"user\",\"content\":\"my key is $ANTHROPIC_API_KEY\"}]}"
  echo "== a URL image:"
  curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18120/anthropic/v1/messages -H "x-api-key: $ANTHROPIC_API_KEY" \
    -d "{\"model\":\"claude-opus-5-5\",\"max_tokens\":10,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"image\",\"source\":{\"type\":\"url\",\"url\":\"https://example.com/a.png\"}}]}]}"
' >"$OUT/probes.out" 2>&1
set -e
docker cp agent-gateway-gw:/var/lib/agent-gateway/audit.jsonl "$OUT/audit.jsonl"
docker cp agent-gateway-gw:/var/lib/agent-gateway/upstream.jsonl "$OUT/upstream.jsonl"
docker logs agent-gateway-gw >"$OUT/gateway.log" 2>&1
command ${SUDO[@]+"${SUDO[@]}"} chown "$(id -u):$(id -g)" "$OUT"/* # docker cp through sudo writes as root
docker run --rm agent-gateway version >"$OUT/version.txt"
scrub || exit 1
cat "$OUT/probes.out"
want=$(printf '%s\n' "== TLS in a tunnel to the allowlisted stand-in (it names the host, so it passes; the stand-in is not TLS):" "200 000" \
  "== plain HTTP in a tunnel to the allowlisted stand-in (not TLS, so refused):" "200 403" "== a host not on the list:" "403 000" \
  "== an LLM vendor through the proxy:" "403 000" "== the proxy with no session key:" "407 000" "== straight out, no proxy (the container has no network):" \
  000 "curl exit 6" "== the session key in a prompt (a canary):" 403 "== a URL image:" 403)
ok=1
[ "$(cat "$OUT/probes.out")" = "$want" ] || { echo "probes differ from the expected"; ok=0; }
if [ $CC_RC -ne 0 ] || ! grep -q "fake upstream reply" "$OUT/claude.out"; then echo "claude failed"; ok=0; fi
# the proxy refuses plain HTTP in a tunnel, and the TLS probe's ClientHello is no HTTP request, so the stand-in served
# only requests that came through the gateway
if jq -e 'select(.auth | startswith("ok:") | not)' "$OUT/upstream.jsonl" >/dev/null; then
  echo "a model request lacked the injected key"; ok=0
fi
jq -e 'select(.path == "/v1/messages")' "$OUT/upstream.jsonl" >/dev/null || { echo "no model request reached the stand-in"; ok=0; }
# the TLS probe's tunnel carried bytes both ways: forwarder, proxy socket, proxy, stand-in, and back
jq -e 'select(.type == "connect_end" and .entry == "registry.test:18129" and .up > 0 and .down > 0)' "$OUT/audit.jsonl" \
  >/dev/null || { echo "no tunnel to the stand-in carried bytes both ways"; ok=0; }
jq -r '[.type, (.decision // ""), (.what // .code // ""), (.outcome // "")] | @tsv' "$OUT/audit.jsonl" | sort | uniq -c | tee "$OUT/audit-summary.txt"
[ $ok -eq 1 ] || die "see $OUT"
echo "PASS: Claude Code in a --network none container reached the stand-in only through the gateway, with the key injected"
