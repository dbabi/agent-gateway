#!/usr/bin/env bash
# emfile.sh BINARY OUTDIR: run `agent-gateway serve` with a limit of 24 open files, then open 30 proxy connections that
# send nothing, so the proxy's accept(2) fails with EMFILE (too many open files). Then close them, ask the proxy for a
# tunnel, and stop the gateway. Both listeners are Unix sockets under OUTDIR, every key is fake, and nothing leaves
# this machine. Run once with the binary before the fix and once with it after (#48).
set -uo pipefail
BIN=${1:?usage: emfile.sh BINARY OUTDIR}
OUT=${2:?usage: emfile.sh BINARY OUTDIR}
mkdir -p "$OUT"
KEY=$("$BIN" mint)
FAKE="sk-ant-api03-FAKE$(openssl rand -hex 16)"
cat >"$OUT/gw.json" <<EOF
{"listen": ["unix:$OUT/gw.sock"], "proxy_listen": ["unix:$OUT/px.sock"], "audit_log": "$OUT/audit.jsonl",
 "upstreams": {"anthropic": {"key_env": "AGW_FAKE_KEY"}},
 "sessions": [{"name": "s1", "key": "$KEY"}], "proxy": {"allow": ["registry.test:443"]}}
EOF
(ulimit -n 24 && AGW_FAKE_KEY=$FAKE exec "$BIN" serve -config "$OUT/gw.json") 2>"$OUT/stderr.txt" &
gw=$!
sleep 0.5
echo "== the gateway runs with a limit of $(ulimit -n 24 && ulimit -n) open files; 30 proxy connections send nothing for 3 s"
silent=()
for _ in $(seq 30); do
  sleep 3 | nc -U "$OUT/px.sock" >/dev/null 2>&1 & # nc hangs up when its input ends
  silent+=($!)
done
sleep 2
if kill -0 "$gw" 2>/dev/null; then
  echo "after 2 s: the gateway is running"
else
  wait "$gw"
  echo "after 2 s: the gateway has exited by itself, with status $?"
fi
wait "${silent[@]}" 2>/dev/null
sleep 1.5 # the longest pause between accept retries is 1 s
answer() { # the first line of the answer on socket $1 to request $2, or why there is none
  local r
  r=$(printf '%b' "$2" | nc -U "$1" 2>/dev/null | head -1 | tr -d '\r')
  if [ -n "$r" ]; then echo "$r"; elif [ -S "$1" ]; then echo "(no answer)"; else echo "(no answer: the socket is gone)"; fi
}
echo "== the 30 connections are closed; a CONNECT with no session key:"
answer "$OUT/px.sock" 'CONNECT registry.test:443 HTTP/1.1\r\nHost: registry.test\r\n\r\n'
echo "== the gateway's own socket:"
answer "$OUT/gw.sock" 'GET /x HTTP/1.1\r\nHost: gw\r\n\r\n'
if kill -0 "$gw" 2>/dev/null; then
  kill -TERM "$gw"
  wait "$gw"
  echo "== SIGTERM: the gateway exited with status $?"
fi
echo "== its stderr, with OUTDIR as \$OUT and no timestamps:"
sed "s#$OUT#\$OUT#g; s#^[0-9/]* [0-9:]* ##" "$OUT/stderr.txt"
for f in "$OUT"/stderr.txt "$OUT"/audit.jsonl; do
  if grep -qF -e "$KEY" -e "$FAKE" "$f"; then echo "FAIL: $f holds a key"; exit 1; fi
done
