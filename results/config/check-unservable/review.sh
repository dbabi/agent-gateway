#!/usr/bin/env bash
# review.sh BINARY: three configs that check passed and that cannot serve (#66 review). For each: `agent-gateway check`,
# then `serve` until its socket is up (at most 3 s), one POST /anthropic/v1/messages and one POST /openai/v1/responses
# on its socket, and a SIGTERM. The configs: a base_url with fullwidth digits, which net/http maps to the IP literal
# 127.0.0.1:9 before it dials; and a policy.models that names models only for openai, which has no upstream, alone and
# with anthropic's list empty. Their upstream is upstream.test:9, on loopback through unsafe_test_hosts, where nothing
# listens: a request that passes every check gets 502, and none can leave this machine. A base_url of https://. gets
# check alone: serve would ask this host's DNS for the root (hosts.go asks a resolver that records it instead). The
# gateway listens only on a Unix socket under a new directory in /tmp, named DIR in the output. The session key is
# minted fresh and the vendor key is a fake one; neither is printed.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-fix-66-review.XXXXXX)
session=$("$bin" mint)
AGW_FIX66_KEY="sk-ant-api03-FAKE$(openssl rand -hex 16)"
export AGW_FIX66_KEY
tidy() { sed -E -e 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //' -e "s#$dir#DIR#g" -e 's/gw_[0-9a-f]{16}/gw_ID/g' | grep -av unsafe_test_hosts; }
config() { # config BASE POLICY
  cat >"$dir/gw.json" <<J
{"listen":["unix:$dir/gw.sock"],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"base_url":"$1","key_env":"AGW_FIX66_KEY"}},
 "unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},
 "sessions":[{"name":"s1","key":"$session"}],"policy":{$2}}
J
}
check() { # check TITLE
  echo "### $1"
  echo '$ agent-gateway check -config gw.json'
  "$bin" check -config "$dir/gw.json" 2>&1 | tidy
  echo "exit ${PIPESTATUS[0]}"
}
run() { # run TITLE BASE POLICY
  local pid code ep body
  config "$2" "$3"
  check "$1"
  echo '$ agent-gateway serve -config gw.json'
  "$bin" serve -config "$dir/gw.json" >"$dir/serve.txt" 2>&1 &
  pid=$!
  for _ in $(seq 30); do [ -S "$dir/gw.sock" ] || ! kill -0 $pid 2>/dev/null && break; sleep 0.1; done
  if [ -S "$dir/gw.sock" ]; then
    for ep in anthropic/v1/messages openai/v1/responses; do
      if [ $ep = anthropic/v1/messages ]; then
        body='{"model":"claude-opus-5-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}'
        code=$(curl -s -o /dev/null -D "$dir/head.txt" -w '%{http_code}' --max-time 3 --unix-socket "$dir/gw.sock" \
          "http://gw/$ep" -H "x-api-key: $session" -H 'anthropic-version: 2023-06-01' -H 'content-type: application/json' -d "$body")
      else
        body='{"model":"gpt-5.5","input":"hi"}'
        code=$(curl -s -o /dev/null -D "$dir/head.txt" -w '%{http_code}' --max-time 3 --unix-socket "$dir/gw.sock" \
          "http://gw/$ep" -H "Authorization: Bearer $session" -H 'content-type: application/json' -d "$body")
      fi
      echo "POST /$ep: HTTP $code $(grep -i '^agent-gateway-denial:' "$dir/head.txt" | tr -d '\r' | tidy)"
      rm -f "$dir/head.txt"
    done
    kill $pid 2>/dev/null
  fi
  wait $pid
  echo "serve exit $?, its stderr:"
  tidy <"$dir/serve.txt" | sed 's/^/  /'
}
up=http://upstream.test:9
run "base_url https://１２７.０.０.１:9, fullwidth digits" "https://１２７.０.０.１:9" ""
run "models only for openai, which has no upstream" "$up" '"models":{"openai":{"gpt-5.5":128000}}'
run "models: anthropic's list empty, and openai, which has no upstream" "$up" '"models":{"anthropic":{},"openai":{"gpt-5.5":128000}}'
config "https://." ""
check "base_url https://. (check only)"
rm -rf "$dir"
