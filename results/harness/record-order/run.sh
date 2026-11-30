#!/usr/bin/env bash
# run.sh TREE: in TREE, a copy of the repo (git archive -o tree.tar REV; mkdir TREE; tar -xf tree.tar -C TREE):
#   1. scripts/e2e-cli.sh -record with stub CLIs that report the pinned versions and exit 1, as #57 asks. The script's
#      own ports are fixed, so the copy gets free loopback ones, and its scratch files go in this run's temp dir.
#   2. TestReplay -record with a record that holds Claude Code's requests only, made from the corpus itself.
#   3. scripts/e2e-cli.sh -record with stub CLIs that send their first turn from the corpus through the gateway and exit
#      0, as CLIs do when the stand-in knows none of their tools: the run passes, and its record holds no tool turn.
# After each, the state of TREE's replay corpus, which is put back as it was between them. Loopback only and fake
# keys only; only step 3's stubs connect, to the gateway.
set -u
tree=$1
scratch=$(mktemp -d "${TMPDIR:-/tmp}/agent-gateway-record-order.XXXXXX")
script="$tree/scripts/e2e-cli.sh"
corpus="$tree/internal/schema/testdata/replay"
cp -R "$corpus" "$scratch/corpus"
snap() { (cd "$corpus" 2>/dev/null && shasum -a 256 -- *.json) 2>/dev/null; }
before=$(snap)
state() {
  after=$(snap)
  if [ "$before" = "$after" ]; then
    echo "internal/schema/testdata/replay: unchanged, $(printf '%s\n' "$before" | grep -c .) files"
  else
    echo "internal/schema/testdata/replay: changed (sha256 before, after):"
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after")
  fi
}
show() { sed -E "s#$scratch#\$SCRATCH#g; s#$tree#\$TREE#g; s#[0-9]{8}T[0-9]{6}Z#STAMP#g" "$@"; }

cc=$(sed -n 's/^CLAUDE_VERSION=//p' "$script")
cx=$(sed -n 's/^CODEX_VERSION=//p' "$script")
cat >"$scratch/claude" <<EOF
#!/bin/sh
[ "\$1" = --version ] && echo "$cc (Claude Code)" && exit 0
exit 1
EOF
cat >"$scratch/codex" <<EOF
#!/bin/sh
[ "\$1" = --version ] && echo "codex-cli $cx" && exit 0
exit 1
EOF
chmod +x "$scratch/claude" "$scratch/codex"
read -r gw proxy up <<<"$(python3 -c 'import socket
ss = [socket.socket() for _ in range(3)]
for s in ss: s.bind(("127.0.0.1", 0))
print(" ".join(str(s.getsockname()[1]) for s in ss))')"
sed -i.orig -e "s/^GW_PORT=18120 PROXY_PORT=18121 UP_PORT=18129$/GW_PORT=$gw PROXY_PORT=$proxy UP_PORT=$up/" \
  -e "s#mktemp -d /tmp/agent-gateway-e2e.XXXXXX#mktemp -d $scratch/e2e.XXXXXX#" "$script"
echo "## 1. stub CLIs that exit 1"
echo "the copy's scripts/e2e-cli.sh, as changed for this run:"
diff "$script.orig" "$script" | show
echo
echo "\$ CLAUDE=<stub> CODEX=<stub> scripts/e2e-cli.sh -record"
(cd "$tree" && CLAUDE="$scratch/claude" CODEX="$scratch/codex" bash scripts/e2e-cli.sh -record) >"$scratch/out.txt" 2>&1
rc=$?
show "$scratch/out.txt"
echo "exit $rc"
state

mkdir -p "$corpus"
cp "$scratch/corpus/"*.json "$corpus/"
for f in "$corpus"/*-claude-cli.json; do
  jq -c '{path, query, body,
    headers: ({"user-agent": (.cli | sub(" "; "/"))} + (if .beta then {"anthropic-beta": .beta[0]} else {} end))}' "$f"
done >"$scratch/claude-only.jsonl"
echo
echo "## 2. a record of Claude Code's requests only ($(grep -c . "$scratch/claude-only.jsonl") of them)"
echo "\$ (cd internal/schema && go test -count=1 -run 'TestReplay\$' -record claude-only.jsonl -v .)"
(cd "$tree/internal/schema" && go test -count=1 -run 'TestReplay$' -record "$scratch/claude-only.jsonl" -v .) >"$scratch/out.txt" 2>&1
rc=$?
show "$scratch/out.txt"
echo "exit $rc"
state

cp "$scratch/corpus/"*.json "$corpus/"
for f in "$scratch/corpus/"*.json; do # each CLI's first turn: its request with no tool result
  if grep -q -e tool_result -e function_call_output "$f"; then continue; fi
  case $(jq -r .cli "$f") in
  claude-cli*) jq -c .body "$f" >"$scratch/claude.json" && beta=$(jq -r '.beta[0]' "$f") ;;
  codex*) jq -c .body "$f" >"$scratch/codex.json" ;;
  esac
done
cat >"$scratch/claude" <<EOF
#!/bin/sh
[ "\$1" = --version ] && echo "$cc (Claude Code)" && exit 0
exec curl -sS "\$ANTHROPIC_BASE_URL/v1/messages?beta=true" -H "x-api-key: \$ANTHROPIC_API_KEY" -H "user-agent: claude-cli/$cc" \\
  -H "anthropic-version: 2023-06-01" -H "content-type: application/json" -H "anthropic-beta: $beta" --data-binary @$scratch/claude.json
EOF
cat >"$scratch/codex" <<EOF
#!/bin/sh
[ "\$1" = --version ] && echo "codex-cli $cx" && exit 0
exec curl -sS "http://127.0.0.1:$gw/openai/v1/responses" -H "authorization: Bearer \$GW_SESSION_KEY" -H "user-agent: codex_exec/$cx" \\
  -H "content-type: application/json" --data-binary @$scratch/codex.json
EOF
echo
echo "## 3. stub CLIs that send their first turn from the corpus and exit 0"
echo "\$ CLAUDE=<stub> CODEX=<stub> scripts/e2e-cli.sh -record"
(cd "$tree" && CLAUDE="$scratch/claude" CODEX="$scratch/codex" bash scripts/e2e-cli.sh -record) >"$scratch/out.txt" 2>&1
rc=$?
show "$scratch/out.txt"
echo "exit $rc"
state
rm -rf "$scratch"
