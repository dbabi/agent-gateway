#!/usr/bin/env bash
# run.sh BINARY: four configs that check passed but that cannot serve (#66), and the longest socket path that binds.
# For each: `agent-gateway check`, then `serve` for up to 3 s, asked HEAD /anthropic/api/hello (which the gateway
# answers itself) and one model request on its socket. The configs: socket_mode 0400 (the owner may not connect), an
# IP literal as base_url (127.0.0.1:9), a socket path one byte past this platform's limit, and a models list with no
# model. Every other config's upstream is upstream.test:9, on loopback through unsafe_test_hosts, where nothing
# listens: a request that passes every check gets 502, and none can leave this machine. The gateway listens only on a
# Unix socket under a new directory in /tmp, named DIR in the output. The session key is minted fresh and the vendor
# key is a fake one; neither is printed.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-fix-66.XXXXXX)
session=$("$bin" mint)
fake="sk-ant-api03-FAKE$(openssl rand -hex 16)"
case $(uname) in Darwin) most=103 ;; *) most=107 ;; esac # sun_path, less its NUL
path() { local p="$dir/"; while [ ${#p} -lt "$1" ]; do p="${p}s"; done; echo "$p"; }
tidy() { sed -E -e 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //' -e "s#$dir/s+#DIR/sss...#g" -e "s#$dir#DIR#g"; }
run() { # run TITLE SOCKET MODE BASE POLICY
  local sock=$2 pid hello code rc
  cat >"$dir/gw.json" <<EOF
{"listen":["unix:$sock"],"audit_log":"$dir/audit.jsonl",$3
 "upstreams":{"anthropic":{"base_url":"$4","key_env":"AGW_FIX66_KEY"}},
 "unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},
 "sessions":[{"name":"s1","key":"$session"}],"policy":{$5}}
EOF
  echo "### $1"
  echo '$ agent-gateway check -config gw.json'
  AGW_FIX66_KEY=$fake "$bin" check -config "$dir/gw.json" 2>&1 | tidy
  echo "exit ${PIPESTATUS[0]}"
  echo '$ agent-gateway serve -config gw.json'
  rm -f "$dir/audit.jsonl"
  AGW_FIX66_KEY=$fake perl -e 'alarm 3; exec @ARGV' "$bin" serve -config "$dir/gw.json" >"$dir/serve.txt" 2>&1 &
  pid=$!
  for _ in $(seq 30); do [ -S "$sock" ] || ! kill -0 "$pid" 2>/dev/null && break; sleep 0.1; done
  if [ -S "$sock" ]; then
    echo "connect: $(python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); print("ok")
except OSError as e:
    print(e.strerror)' "$sock")"
    hello=$(curl -s -o /dev/null -I -w '%{http_code}' --max-time 2 --unix-socket "$sock" http://gw/anthropic/api/hello)
    echo "HEAD /anthropic/api/hello: curl exit $?, HTTP $hello"
    code=$(curl -s -o /dev/null -D "$dir/head.txt" -w '%{http_code}' --max-time 2 --unix-socket "$sock" \
      http://gw/anthropic/v1/messages -H "x-api-key: $session" -H 'content-type: application/json' \
      -H 'anthropic-version: 2023-06-01' -d '{"model":"claude-opus-5-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}')
    rc=$?
    echo "POST /anthropic/v1/messages: curl exit $rc, HTTP $code $(grep -i '^agent-gateway-denial:' "$dir/head.txt" 2>/dev/null | tr -d '\r')"
    rm -f "$dir/head.txt"
    kill "$pid" 2>/dev/null
  fi
  wait "$pid"
  echo "serve exit $?, its stderr:"
  tidy <"$dir/serve.txt" | sed 's/^/  /'
}
up=http://upstream.test:9
run "socket_mode 0400" "$dir/gw.sock" '"socket_mode":"0400",' "$up" ""
run "base_url https://127.0.0.1:9, an IP literal" "$dir/gw.sock" "" "https://127.0.0.1:9" ""
run "a socket path of $((most + 1)) bytes" "$(path $((most + 1)))" "" "$up" ""
run "policy.models {}" "$dir/gw.sock" "" "$up" '"models":{}'
run "the longest socket path, $most bytes" "$(path "$most")" "" "$up" ""
rm -rf "$dir"
