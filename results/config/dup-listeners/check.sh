#!/usr/bin/env bash
# check.sh BINARY: `agent-gateway check`, then `serve`, on configs that name one listener twice (#65): a Unix path in
# listen and in proxy_listen, a TCP address in both, and that address in proxy_listen as its IPv4-mapped alias. Each
# Unix socket is under a new directory in /tmp, each TCP listener on 127.0.0.1 at one free port; the output names them
# DIR and PORT. The session key is minted fresh and never printed, and no upstream key is set (check only warns).
# serve gets 3 s before it is killed.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-fix-65.XXXXXX)
session=$("$bin" mint)
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
tidy() { sed -E -e 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //' -e "s#$dir#DIR#g" -e "s/:$port([^0-9]|$)/:PORT\1/g"; }
for pair in "\"unix:$dir/gw.sock\"|\"unix:$dir/gw.sock\"" "\"127.0.0.1:$port\"|\"127.0.0.1:$port\"" \
  "\"127.0.0.1:$port\"|\"[::ffff:127.0.0.1]:$port\""; do
  listen=${pair%|*} proxy=${pair#*|}
  cat >"$dir/gw.json" <<EOF
{"listen":[$listen],"proxy_listen":[$proxy],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"key_env":"AGW_FIX65_UNSET"}},
 "sessions":[{"name":"s1","key":"$session"}]}
EOF
  echo "\$ agent-gateway check -config gw.json   # listen [$listen], proxy_listen [$proxy]" | tidy
  "$bin" check -config "$dir/gw.json" 2>&1 | tidy
  echo "exit ${PIPESTATUS[0]}"
  echo "\$ agent-gateway serve -config gw.json"
  perl -e 'alarm 3; exec @ARGV' "$bin" serve -config "$dir/gw.json" 2>&1 | tidy
  echo "exit ${PIPESTATUS[0]}"
done
rm -rf "$dir"
