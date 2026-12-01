#!/usr/bin/env bash
# e2e.sh TREE: scripts/e2e-cli.sh's key check in TREE, a copy of the repo, as the review of #13 ran it: with stub CLIs
# that print the pinned version, then the session key they were given in an error line, as a CLI prints a refusal that
# quotes it. It lists the files the run left and, for each, how many of its lines hold the session key; no key is
# printed. Loopback only (ports 38120, 38121 and 38129), fake keys only; the scratch dir and the run are removed.
set -u
tree=$(cd "$1" && pwd)
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct GOFLAGS=-buildvcs=false
scratch=$(mktemp -d /tmp/agent-gateway-fix-key-scrub.XXXXXX)
cat >"$scratch/claude" <<EOF
#!/bin/sh
if [ "\$1" = --version ]; then echo "2.1.333 (Claude Code)"; exit 0; fi
printf %s "\$ANTHROPIC_API_KEY" >"$scratch/session.key"
echo "API error: key \$ANTHROPIC_API_KEY refused"; exit 1
EOF
cat >"$scratch/codex" <<'EOF'
#!/bin/sh
if [ "$1" = --version ]; then echo "codex-cli 0.172.0"; exit 0; fi
echo "error: key $GW_SESSION_KEY refused"; exit 1
EOF
chmod +x "$scratch/claude" "$scratch/codex"
echo "# Apple M5 Pro, $(go version | cut -d' ' -f3-), /bin/bash $BASH_VERSION"
echo
echo "## scripts/e2e-cli.sh, both CLIs print the session key"
mark=$(mktemp "$scratch/mark.XXXXXX")
(cd "$tree" && CLAUDE="$scratch/claude" CODEX="$scratch/codex" GW_PORT=38120 PROXY_PORT=38121 UP_PORT=38129 \
  bash scripts/e2e-cli.sh </dev/null 2>&1) | sed "s#$tree#\$TREE#g"
echo "  exit ${PIPESTATUS[0]}"
run=$(find "$tree/results/e2e-cli" -mindepth 1 -maxdepth 1 -type d -newer "$mark" | head -1)
for f in "$run"/*; do
  [ -e "$f" ] || continue
  echo "  left: $(basename "$f"), lines with the session key: $(grep -cF -f "$scratch/session.key" "$f")"
done
rm -rf "$run" "$scratch"
