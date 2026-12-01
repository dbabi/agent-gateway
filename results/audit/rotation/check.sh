#!/usr/bin/env bash
# check.sh BINARY: run `agent-gateway check` on a config with each audit rotation setting below (#85), the first one
# warmpool's. The session key is minted fresh and never printed; no upstream key is set (check only warns). check
# binds no listener and opens no audit log.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-audit-rotation.XXXXXX)
session=$("$bin" mint)
for audit in '"audit_max_bytes":67108864,"audit_keep":8' '"audit_max_bytes":1048576,"audit_keep":1' \
  '"audit_max_bytes":100,"audit_keep":8' '"audit_max_bytes":1073741825,"audit_keep":8' '"audit_max_bytes":67108864' \
  '"audit_keep":8' '"audit_max_bytes":67108864,"audit_keep":1001' '"audit_max_bytes":1e30,"audit_keep":8'; do
  cat >"$dir/gw.json" <<JSON
{"listen":["127.0.0.1:18120"],"audit_log":"$dir/audit.jsonl",$audit,
 "upstreams":{"anthropic":{"key_env":"AGW_ISSUE85_UNSET"}},
 "sessions":[{"name":"s1","key":"$session"}]}
JSON
  echo "\$ agent-gateway check -config gw.json   # $audit"
  "$bin" check -config "$dir/gw.json" 2>&1 | sed -E 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //'
  echo "exit ${PIPESTATUS[0]}"
done
rm -f "$dir/gw.json"
rmdir "$dir"
exit 0
