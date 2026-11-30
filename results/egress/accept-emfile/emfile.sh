#!/usr/bin/env bash
# emfile.sh BINARY OUTDIR: run `agent-gateway serve` with a limit of 24 open files, then open 30 proxy connections that
# send nothing, so the proxy's accept(2) fails with EMFILE (too many open files). The gateway's own socket is asked
# before them and while they are open: the limit is the process's. Then close them, ask the proxy for a tunnel and the
# gateway again, and stop the gateway. Both listeners are Unix sockets under OUTDIR, every key is fake, and nothing
# leaves this machine. Run once with the binary before the fix and once with it after (#48).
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
ask() { # GET /x on the gateway's own socket: its status within 1 s, or why there is none
  local code rc
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 --unix-socket "$OUT/gw.sock" http://gw/x)
  rc=$?
  if [ "$rc" = 0 ]; then echo "HTTP $code"; return; fi
  if [ ! -S "$OUT/gw.sock" ]; then echo "(no answer: the socket is gone)"; return; fi
  case $rc in
  28) echo "(no answer within 1 s)" ;;
  52 | 55 | 56) echo "(no answer: the connection was dropped)" ;; # empty reply, or a failed send or receive
  *) echo "(no answer: curl exit $rc)" ;;
  esac
}
echo "== the gateway's own socket, GET /x with 1 s to answer:"
ask
echo "== the gateway runs with a limit of $(ulimit -n 24 && ulimit -n) open files; 30 proxy connections send nothing for 3 s"
silent=()
for _ in $(seq 30); do
  sleep 3 | nc -U "$OUT/px.sock" >/dev/null 2>&1 & # nc hangs up when its input ends
  silent+=($!)
done
sleep 1
echo "== 1 s in, while they are open, the gateway's own socket:"
ask
if kill -0 "$gw" 2>/dev/null; then
  echo "then: the gateway is running"
else
  wait "$gw"
  echo "then: the gateway has exited by itself, with status $?"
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
ask
if kill -0 "$gw" 2>/dev/null; then
  kill -TERM "$gw"
  wait "$gw"
  echo "== SIGTERM: the gateway exited with status $?"
fi
echo "== its stderr, with OUTDIR as \$OUT and no timestamps:"
sed -E "s#$OUT#\$OUT#g; s#^(http: )?[0-9/]+ [0-9:]+ #\1#" "$OUT/stderr.txt"
for f in "$OUT"/stderr.txt "$OUT"/audit.jsonl; do
  if grep -qF -e "$KEY" -e "$FAKE" "$f"; then echo "FAIL: $f holds a key"; exit 1; fi
done
