#!/usr/bin/env bash
# run.sh BINARY: start agent-gateway serve on a Unix socket, start a second serve with the same config, stop the second
# if it runs, then probe the first one's socket (HEAD /anthropic/api/hello, which needs no key). A Unix socket only; no
# upstream key is set, and the session key is minted fresh and never printed.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-live-socket.XXXXXX)
session=$("$bin" mint)
cat >"$dir/gw.json" <<EOF
{"listen":["unix:$dir/gw.sock"],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"key_env":"AGW_LIVE_SOCKET_UNSET"}},
 "sessions":[{"name":"s1","key":"$session"}]}
EOF
probe() {
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -I --unix-socket "$dir/gw.sock" http://gw/anthropic/api/hello)
  echo "$code (curl exit $?)"
}
alive() { if kill -0 "$1" 2>/dev/null; then echo running; else echo gone; fi; }
"$bin" serve -config "$dir/gw.json" 2>"$dir/first.err" &
first=$!
for _ in $(seq 50); do [ -S "$dir/gw.sock" ] && break; sleep 0.1; done
echo "first serve: $(alive $first); HEAD /anthropic/api/hello over gw.sock: $(probe)"
"$bin" serve -config "$dir/gw.json" 2>"$dir/second.err" &
second=$!
sleep 1
if kill -0 $second 2>/dev/null; then
  echo "second serve, same config: running after 1 s; HEAD over gw.sock now: $(probe); stopping it with SIGTERM"
  kill -TERM $second
  wait $second
  echo "second serve: exit $?"
else
  wait $second
  echo "second serve, same config: exit $?"
fi
echo "second serve's stderr:"
sed -E "s#^[0-9/]+ [0-9:]+ ##; s#$dir#\$DIR#g" "$dir/second.err"
echo "gw.sock: $([ -S "$dir/gw.sock" ] && echo present || echo missing)"
echo "first serve: $(alive $first); HEAD /anthropic/api/hello over gw.sock: $(probe)"
# a crash leaves a stale socket, which no process serves: the next serve replaces it
kill -KILL $first
wait $first 2>/dev/null
echo "first serve killed with SIGKILL; gw.sock: $([ -S "$dir/gw.sock" ] && echo present || echo missing), HEAD: $(probe)"
"$bin" serve -config "$dir/gw.json" 2>"$dir/third.err" &
third=$!
for _ in $(seq 50); do [ "$(probe)" = "200 (curl exit 0)" ] && break; sleep 0.1; done
echo "third serve, same config: $(alive $third); HEAD /anthropic/api/hello over gw.sock: $(probe)"
kill -TERM $third
wait $third
rm -rf "$dir"
