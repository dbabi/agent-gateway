#!/usr/bin/env bash
# as-written.sh BINARY: three socket paths that name another file than their text says (#65 review). For each:
# `agent-gateway check`, then `serve` until its sockets are up (at most 3 s), the socket files that exist then, a HEAD
# /anthropic/api/hello (which the gateway answers itself) on the path as written, and a SIGTERM.
# 1. listen unix:DIR/opt/bin/../run/gw.sock, where DIR/opt/bin is a symlink to DIR/app-1.2/bin: the kernel follows the
#    link before it applies "..", so the path names DIR/app-1.2/run/gw.sock, and DIR/opt/run does not exist.
# 2. listen unix:DIR/gw.sock\u0000x: a bind reads sun_path only up to the NUL.
# 3. listen unix:DIR/gw.sock and proxy_listen unix:DIR/GW.sock: one file on a case-insensitive file system, such as
#    macOS's default APFS. The config does not compare case; the second bind finds the first listener live.
# Everything is under a new directory in /tmp, named DIR in the output. The upstream is upstream.test:9 on loopback
# (unsafe_test_hosts), where nothing listens. The vendor key is a fake one and the session key is minted fresh;
# neither is printed.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-fix-as-written.XXXXXX)
session=$("$bin" mint)
AGW_FIX65_KEY="sk-ant-api03-FAKE$(openssl rand -hex 16)"
export AGW_FIX65_KEY
tidy() { sed -E -e 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //' -e "s#$dir#DIR#g" | grep -av unsafe_test_hosts | cat -v; }
run() { # run TITLE LISTEN PROXY_LISTEN DIAL
  local pid code
  cat >"$dir/gw.json" <<J
{"listen":[$2],"proxy_listen":[$3],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"base_url":"http://upstream.test:9","key_env":"AGW_FIX65_KEY"}},
 "unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},
 "sessions":[{"name":"s1","key":"$session"}]}
J
  echo "### $1"
  echo "\$ agent-gateway check -config gw.json   # listen [$2], proxy_listen [$3]" | tidy
  "$bin" check -config "$dir/gw.json" 2>&1 | tidy
  echo "exit ${PIPESTATUS[0]}"
  echo '$ agent-gateway serve -config gw.json'
  "$bin" serve -config "$dir/gw.json" >"$dir/serve.txt" 2>&1 &
  pid=$!
  for _ in $(seq 30); do grep -q ' on unix:' "$dir/serve.txt" || ! kill -0 $pid 2>/dev/null && break; sleep 0.1; done
  echo "socket files: $(cd "$dir" && find . -type s | sed 's#^\./#DIR/#' | sort | tr '\n' ' ')"
  code=$(curl -s -o /dev/null -I -w '%{http_code}' --max-time 2 --unix-socket "$4" http://gw/anthropic/api/hello)
  echo "HEAD /anthropic/api/hello on $4: curl exit $?, HTTP $code" | tidy
  kill $pid 2>/dev/null
  wait $pid
  echo "serve exit $?, its stderr:"
  tidy <"$dir/serve.txt" | sed 's/^/  /'
  find "$dir" -type s -delete
}
mkdir -p "$dir/app-1.2/bin" "$dir/app-1.2/run" "$dir/opt"
ln -s "$dir/app-1.2/bin" "$dir/opt/bin"
run '".." after a symlink' "\"unix:$dir/opt/bin/../run/gw.sock\"" "" "$dir/opt/bin/../run/gw.sock"
run 'a NUL in the path' "\"unix:$dir/gw.sock\\u0000x\"" "" "$dir/gw.sock"
run 'one path in two cases' "\"unix:$dir/gw.sock\"" "\"unix:$dir/GW.sock\"" "$dir/gw.sock"
rm -rf "$dir"
