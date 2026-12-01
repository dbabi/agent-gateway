#!/usr/bin/env bash
# flood.sh BINARY [N]: run `agent-gateway serve` with audit_max_bytes 1 MiB and audit_keep 1, send N (default 30000)
# CONNECTs with no session key to its proxy, 8 clients at once, then stop it. Each CONNECT gets 407 proxy_auth and an
# audit record of its own: the proxy has no bound on them, as the gateway has for its 404s and 401s (#28). Prints the
# replies, the time, what the two files hold, whether the start record is still in one, and the stderr lines about
# rotation. Both listeners are Unix sockets in a temp dir, the session key is minted fresh and never printed, no
# upstream key is set, and nothing leaves this machine: the 407 comes before any dial.
set -u
bin=$1
n=${2:-30000}
clients=8
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
dir=$(mktemp -d /tmp/agw-flood.XXXXXX)
session=$("$bin" mint)
cat >"$dir/gw.json" <<EOF
{"listen":["unix:$dir/gw.sock"],"proxy_listen":["unix:$dir/px.sock"],"audit_log":"$dir/audit.jsonl",
 "audit_max_bytes":1048576,"audit_keep":1,
 "upstreams":{"anthropic":{"key_env":"AGW_FLOOD_UNSET"}},
 "sessions":[{"name":"s1","key":"$session"}],"proxy":{"allow":["registry.test:443"]}}
EOF
"$bin" serve -config "$dir/gw.json" 2>"$dir/serve.err" &
pid=$!
for _ in $(seq 50); do [ -S "$dir/px.sock" ] && break; sleep 0.1; done
# each client: N/8 times, connect, send a CONNECT with no Proxy-Authorization, read the reply to its end, note the status
flood='import socket, sys
req = b"CONNECT registry.test:443 HTTP/1.1\r\nHost: registry.test:443\r\n\r\n"
codes = {}
for _ in range(int(sys.argv[2])):
    s = socket.socket(socket.AF_UNIX)
    s.connect(sys.argv[1])
    s.sendall(req)
    r = b""
    while b := s.recv(4096):
        r += b
    s.close()
    c = r[9:12].decode() or "none"
    codes[c] = codes.get(c, 0) + 1
for c, k in codes.items():
    print(c, k)'
start=$(now)
pids=()
for i in $(seq $clients); do
  python3 -c "$flood" "$dir/px.sock" $((n / clients)) >"$dir/codes.$i" &
  pids+=($!)
done
wait "${pids[@]}"
end=$(now)
kill -TERM $pid
wait $pid
echo "replies: $(cat "$dir"/codes.* | awk '{k[$1] += $2} END {for (c in k) printf "%s %d ", c, k[c]}')"
perl -e "printf qq(%d CONNECTs with no key, %d clients at once, in %.0f ms: %.0f a second\n), $n, $clients, \
  ($end - $start) * 1000, $n / ($end - $start)"
for f in audit.jsonl.1 audit.jsonl; do
  if [ -f "$dir/$f" ]; then
    echo "$f: $(wc -c <"$dir/$f" | tr -d ' ') bytes, $(wc -l <"$dir/$f" | tr -d ' ') records:" \
      "$(grep -c '"code":"proxy_auth"' "$dir/$f") proxy_auth, $(grep -c '"type":"start"' "$dir/$f") start," \
      "$(grep -c '"type":"stop"' "$dir/$f") stop"
  else
    echo "$f: none"
  fi
done
if grep -qs '"type":"start"' "$dir/audit.jsonl" "$dir/audit.jsonl.1"; then
  echo "the start record: kept"
else
  echo "the start record: in neither file"
fi
echo "serve's stderr, lines about the audit log ($(grep -c 'audit' "$dir/serve.err")):"
grep 'audit' "$dir/serve.err" | sed -E -e 's/^[0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9:]{8} //' -e "s|$dir|DIR|g"
rm -rf "$dir"
exit 0
