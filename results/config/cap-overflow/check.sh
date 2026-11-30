#!/usr/bin/env bash
# check.sh BINARY: run `agent-gateway check` on a config whose caps are past their most, one cap at a time.
# The session key is minted fresh and never printed; no upstream key is set (check only warns).
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-cap-overflow.XXXXXX)
session=$("$bin" mint)
for caps in '"max_reply_bytes":9223372036854775807' '"body_timeout_s":9300000000' '"max_body_bytes":9223372036854775807' \
  '"proxy_idle_s":9300000000' '"max_reply_bytes":1073741824,"body_timeout_s":86400'; do
  cat >"$dir/gw.json" <<EOF
{"listen":["127.0.0.1:18120"],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"key_env":"AGW_FIX51_UNSET"}},
 "sessions":[{"name":"s1","key":"$session"}],"caps":{$caps}}
EOF
  echo "\$ agent-gateway check -config gw.json   # caps: {$caps}"
  "$bin" check -config "$dir/gw.json" 2>&1 | sed -E 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //'
  echo "exit ${PIPESTATUS[0]}"
done
rm -rf "$dir"
