#!/usr/bin/env bash
# mutants.sh: the mutants of what the merge of main's #16 (a policy per session) into #17 (reload) added, each mapped
# over the tree with go test -overlay, so the tree is never edited, and run against the tests that must catch it.
# Run from the repo root: results/config/reload/merge-104/mutants.sh > results/config/reload/merge-104/mutants.txt
set -uo pipefail
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
tmp=$(mktemp -d /tmp/agent-gateway-fix-17merge-mutants.XXXXXX)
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
mutant reload-drops-policy internal/session/session.go \
	's/Canaries: n.Canaries, Policy: n.Policy, fixed: true/Canaries: n.Canaries, fixed: true/' \
	./internal/session/ 'TestStoreReloadPolicy'
mutant reload-drops-policy internal/session/session.go \
	's/Canaries: n.Canaries, Policy: n.Policy, fixed: true/Canaries: n.Canaries, fixed: true/' \
	./internal/gateway/ 'TestReloadPolicy'
mutant reload-ignores-policy internal/session/session.go \
	's/reflect.DeepEqual(n.Policy, s.Policy)/reflect.DeepEqual(n.Policy, n.Policy)/' \
	./internal/session/ 'TestStoreReloadPolicy'
mutant reload-ignores-policy internal/session/session.go \
	's/reflect.DeepEqual(n.Policy, s.Policy)/reflect.DeepEqual(n.Policy, n.Policy)/' \
	./internal/gateway/ 'TestReloadPolicy'
mutant reload-policy-by-pointer internal/session/session.go \
	's/reflect.DeepEqual(n.Policy, s.Policy)/reflect.ValueOf(n.Policy).Pointer() == reflect.ValueOf(s.Policy).Pointer()/' \
	./internal/session/ 'TestStoreReloadPolicy'
mutant policy-of-start-session internal/gateway/gateway.go \
	's/if ss := s.Sessions.Find(k); ss != nil \&\& ss.Policy != nil {/if ss := q.session; ss != nil \&\& ss.Policy != nil {/' \
	./internal/gateway/ 'TestReloadPolicy|TestSessionPolicy'
mutant no-session-policy internal/gateway/gateway.go \
	's/if ss := s.Sessions.Find(k); ss != nil \&\& ss.Policy != nil {/if ss := s.Sessions.Find(k); ss != nil \&\& false {/' \
	./internal/gateway/ 'TestReloadPolicy|TestSessionPolicy'
mutant policies-reloadable internal/config/config.go \
	's/"Sessions", "Policy", "Caps"/"Sessions", "Policy", "Policies", "Caps"/' \
	./internal/config/ 'TestReloadable'
