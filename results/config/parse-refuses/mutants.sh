#!/usr/bin/env bash
# mutants.sh [REV]: from the repo root. Four refusals in config.Parse had no test (#70 review): no listener, an
# unsafe_test_hosts name that is no host name, a policy.models vendor other than anthropic and openai, and a model with
# max output tokens below 1. In a copy of this tree under a new directory in /tmp, each is turned off in turn as
# `if false && (COND)`, and TestParseRefuses runs as at REV (default 664ca59, with no case for them) and as in this
# tree (one case each). Nothing in this tree changes, and the copy is removed at the end.
set -u
rev=${1:-664ca59}
m=$(mktemp -d /tmp/agent-gateway-fix-70-mutants.XXXXXX)
git archive HEAD | tar -x -C "$m"
cp internal/config/config.go "$m/config.go.orig"
cp internal/config/config_test.go "$m/new_test"
git show "$rev:internal/config/config_test.go" >"$m/old_test"
cd "$m" || exit 1
run() { # run CASE: TestParseRefuses, its result and CASE's lines only
  go test -count=1 -run '^TestParseRefuses$' -v ./internal/config/ 2>&1 |
    grep -E -e '^--- ' -e '^(ok|FAIL)[[:space:]]' -e "$1" | sed -E 's/[0-9]+\.[0-9]+s$/Ts/'
}
for mu in \
  'listen required|if len(f.Listen) == 0 {|if false \&\& (len(f.Listen) == 0) {|no listener' \
  'an unsafe_test_hosts name|egress.ParseEntry(h + ":1"); err != nil {|egress.ParseEntry(h + ":1"); false \&\& (err != nil) {|localhost as a test host' \
  'a policy.models vendor|if _, ok := DefaultBase\[v\]; !ok {|if _, ok := DefaultBase[v]; false \&\& (!ok) {|an unknown models vendor' \
  'max output tokens at least 1|if n < 1 {|if false \&\& (n < 1) {|a model of 0 max tokens'; do
  IFS='|' read -r title old new case <<<"$mu"
  sed "s/$old/$new/" config.go.orig >internal/config/config.go
  if [ "$(diff config.go.orig internal/config/config.go | grep -c '^>')" != 1 ]; then
    echo "### $title: the mutant did not change exactly one line"
    continue
  fi
  echo "### mutant: $title. config.go:$(grep -n -F 'false && (' internal/config/config.go | sed -E 's/:[[:space:]]+/: /')"
  echo "# the test as at $rev, with no case for it"
  cp old_test internal/config/config_test.go
  run "$case:"
  echo "# the test after, with the case \"$case\""
  cp new_test internal/config/config_test.go
  run "$case:"
done
cp config.go.orig internal/config/config.go
echo "### no mutant: the test after"
run 'no listener:|localhost as a test host:|an unknown models vendor:|a model of 0 max tokens:'
cd /tmp && rm -rf "$m"
