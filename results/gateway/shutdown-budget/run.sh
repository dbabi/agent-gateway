#!/usr/bin/env bash
# run.sh BINARY: how long agent-gateway serve takes to exit after SIGTERM while both of its 2 connection slots are held.
#   idle: two keep-alive connections, each idle after HEAD /anthropic/api/hello
#   held: one such idle connection, and a POST with the session key whose body never comes (body_timeout_s is 60)
# A Unix socket only; no upstream key is set, and the session key is minted fresh and never printed.
set -u
bin=$1
now() { perl -MTime::HiRes=time -e 'printf "%.1f", time'; }
dir=$(mktemp -d /tmp/agent-gateway-shutdown-budget.XXXXXX)
session=$("$bin" mint)
cat >"$dir/gw.json" <<EOF
{"listen":["unix:$dir/gw.sock"],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"key_env":"AGW_SHUTDOWN_UNSET"}},
 "sessions":[{"name":"s1","key":"$session"}],"caps":{"max_conns":2}}
EOF
# hold REQUEST: connect, send REQUEST, then keep the connection open and read nothing more
hold() {
  REQ=$1 python3 -c 'import os, socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(os.environ["REQ"].encode())
time.sleep(600)' "$dir/gw.sock" &
  holders+=($!)
}
idle=$'HEAD /anthropic/api/hello HTTP/1.1\r\nHost: gw\r\n\r\n'
withheld=$'POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nx-api-key: '"$session"$'\r\nContent-Length: 100\r\n\r\n'
for run in idle held; do
  holders=()
  "$bin" serve -config "$dir/gw.json" 2>"$dir/serve.err" &
  pid=$!
  for _ in $(seq 50); do [ -S "$dir/gw.sock" ] && break; sleep 0.1; done
  hold "$idle"
  if [ $run = idle ]; then hold "$idle"; else hold "$withheld"; fi
  sleep 1
  start=$(now)
  kill -TERM $pid
  wait $pid
  rc=$?
  end=$(now)
  echo "$run: serve exit $rc, $(perl -e "printf '%.1f', $end - $start") s after SIGTERM"
  kill "${holders[@]}" 2>/dev/null
  wait "${holders[@]}" 2>/dev/null
done
rm -rf "$dir"
