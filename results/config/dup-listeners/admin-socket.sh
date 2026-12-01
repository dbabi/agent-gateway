#!/usr/bin/env bash
# admin-dup.sh BINARY DIR: check, then serve (at most 3 s), a config whose admin_listen is its listen socket's path,
# spelled with a //. No upstream, no session and no key: the admin socket lets both be empty.
set -u
bin=$1 d=$2
rm -f "$d"/gw.sock "$d"/audit.jsonl "$d"/serve.err
printf '{"listen":["unix:%s/gw.sock"],"admin_listen":"unix:%s//gw.sock","admin_uids":[0],"audit_log":"%s/audit.jsonl"}\n' \
	"$d" "$d" "$d" > "$d/gw.json"
echo "\$ agent-gateway check -config gw.json   # listen [\"unix:DIR/gw.sock\"], admin_listen \"unix:DIR//gw.sock\""
"$bin" check -config "$d/gw.json" 2>&1 | sed "s#$d#DIR#g"
echo "exit ${PIPESTATUS[0]}"
echo "\$ agent-gateway serve -config gw.json"
"$bin" serve -config "$d/gw.json" 2>"$d/serve.err" &
pid=$!
for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$pid" 2>/dev/null; then kill "$pid"; echo "(still serving after 3 s: stopped)"; fi
wait "$pid"
code=$?
sed -e 's/^[0-9/]* [0-9:]* //' -e "s#$d#DIR#g" "$d/serve.err"
echo "exit $code"
