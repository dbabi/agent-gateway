#!/usr/bin/env bash
# darwin-serve.sh DIR: serve DIR/gw.json, a config with only an admin socket, send it hello, and show the socket's mode,
# the reply's bytes, the gateway's log and the audit log (macOS: stat -f)
set -uo pipefail
d=$1
"$d/agent-gateway" serve -config "$d/gw.json" 2>"$d/serve.err" &
pid=$!
for _ in $(seq 50); do [ -S "$d/admin.sock" ] && break; sleep 0.1; done
stat -f %Sp "$d/admin.sock"
printf '%s\n' '{"op":"hello"}' | nc -U -w 2 "$d/admin.sock" | wc -c | awk '{print "reply bytes:", $1}'
kill "$pid"; wait "$pid"
sed 's/^[0-9/]* [0-9:]* //' "$d/serve.err"
cat "$d/audit.jsonl"
