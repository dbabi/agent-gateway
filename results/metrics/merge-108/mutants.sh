#!/usr/bin/env bash
# mutants.sh: the mutants of what the merge of main's #17 (reload, PR #108) into #18 (metrics) added, each mapped over
# the tree with go test -overlay, so the tree is never edited, and run against the test that must catch it.
# Run from the repo root: results/metrics/merge-108/mutants.sh > results/metrics/merge-108/mutants.txt
set -uo pipefail
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
tmp=$(mktemp -d /tmp/agent-gateway-fix-merge105-mutants.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

# mutant name file sed-expression package tests
mutant() {
	local name=$1 file=$2 expr=$3 pkg=$4 tests=$5
	sed "$expr" "$file" >"$tmp/$name.go"
	echo "== $name: $file, sed '$expr'; go test -run '$tests' $pkg"
	if cmp -s "$file" "$tmp/$name.go"; then
		echo "the edit changed nothing"
		return
	fi
	diff "$file" "$tmp/$name.go" | sed 's/^/   /'
	printf '{"Replace":{"%s":"%s"}}' "$PWD/$file" "$tmp/$name.go" >"$tmp/$name.json"
	go test -count=1 -overlay "$tmp/$name.json" -run "$tests" "$pkg" 2>&1 | grep -E '^(--- FAIL|ok|FAIL|panic| +[a-z_]+_test\.go:)'
}

echo "# $(go version); the tree at HEAD $(git rev-parse --short HEAD), merging $(git rev-parse --short MERGE_HEAD 2>/dev/null || echo nothing)"
# a session a reload serves on under its key starts its counts again, as Store.insert makes them
mutant counts-restart-at-reload internal/session/session.go \
	'/ns.counts = old.counts/d' \
	./internal/session/ 'TestStoreReload$'
# the counts follow the name, as a series does, so a session given a new key goes on with the old key's
mutant counts-follow-the-name internal/session/session.go \
	's/^\(\t*\)st.insert(ns, 0)$/\1st.insert(ns, 0); for _, t := range st.tombs { if t.s.Name == name { ns.counts = t.s.counts } }/' \
	./internal/session/ 'TestStoreReload$'
# metrics_listen named reloadable: a reload would apply a listener it never binds
mutant metrics-listen-reloadable internal/config/config.go \
	's/"ProxyIdle", "Warnings"}/"ProxyIdle", "Warnings", "MetricsListen"}/' \
	./internal/config/ 'TestReloadable'
