#!/usr/bin/env bash
# unicode-forms.sh BINARY: one socket path in two Unicode normalization forms (#65 review). listen names DIR/gw?.sock
# with its e-acute as one code point (NFC, \u00e9 in the JSON), and proxy_listen with it as two (NFD, e and \u0301).
# macOS's APFS ignores the form, as it ignores case, so both name one file. The config compares bytes, so check passes,
# and serve stops at its second bind, whose dial finds the first listener live. `agent-gateway check`, then `serve`
# (at most 3 s) and its stderr. Everything is under a new directory in /tmp, named DIR in the output. The vendor key
# is a fake one and the session key is minted fresh; neither is printed.
set -u
bin=$1
dir=$(mktemp -d /tmp/agent-gateway-fix-unicode-forms.XXXXXX)
session=$("$bin" mint)
AGW_FIX65_KEY="sk-ant-api03-FAKE$(openssl rand -hex 16)"
export AGW_FIX65_KEY
tidy() { # no log timestamps, the directory as DIR, and each byte past ASCII as cat -v shows it
  sed -E -e 's#^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} ##' -e "s#$dir#DIR#g" | grep -av unsafe_test | LC_ALL=C cat -v
}
cat >"$dir/gw.json" <<J
{"listen":["unix:$dir/gw\u00e9.sock"],"proxy_listen":["unix:$dir/gwe\u0301.sock"],"audit_log":"$dir/audit.jsonl",
 "upstreams":{"anthropic":{"base_url":"http://upstream.test:9","key_env":"AGW_FIX65_KEY"}},
 "unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},
 "sessions":[{"name":"s1","key":"$session"}]}
J
echo '# listen ["unix:DIR/gw\u00e9.sock"], proxy_listen ["unix:DIR/gwe\u0301.sock"]'
echo '$ agent-gateway check -config gw.json'
"$bin" check -config "$dir/gw.json" 2>&1 | tidy
echo "exit ${PIPESTATUS[0]}"
echo '$ agent-gateway serve -config gw.json'
"$bin" serve -config "$dir/gw.json" >"$dir/serve.txt" 2>&1 &
pid=$!
for _ in $(seq 30); do kill -0 $pid 2>/dev/null || break; sleep 0.1; done
kill $pid 2>/dev/null
wait $pid
echo "serve exit $?, its stderr:"
tidy <"$dir/serve.txt" | sed 's/^/  /'
rm -rf "$dir"
