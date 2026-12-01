#!/usr/bin/env bash
# mutants.sh: each mutant of the hex view's skip, of the JSON decoder's count in an array and of a text column's cap, run
# against the test that pins it, then the tree as it is. It edits the tree in place with sed and puts every file back on
# exit.
#
#   results/canary/speed/mutants.sh
set -uo pipefail
cd "$(dirname "$0")/../../.." || exit
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
keep=$(mktemp -d /tmp/agent-gateway-fix-mutants.XXXXXX)
files="internal/gateway/views.go internal/canary/canary.go internal/schema/json.go"
for f in $files; do cp "$f" "$keep/"; done
restore() { for f in $files; do cp "$keep/$(basename "$f")" "$f"; done; }
trap 'restore; rm -rf "$keep"' EXIT
run() { # name, file, sed expression, test, package
	echo "## mutant: $1"
	echo "#  $2: sed '$3'"
	sed -i '' "$3" "$2"
	if cmp -s "$2" "$keep/$(basename "$2")"; then echo "#  (the sed changed nothing)"; fi
	go test -count=1 -run "$4" "$5" 2>&1 | grep -E '_test.go:[0-9]+:|^ok|^FAIL'
	restore
}
rule="c == 'b' || c == 'f' || c == 'u' || c|0x20 == 'x'"
run '\u left neutral' internal/gateway/views.go "s/$rule/c == 'b' || c == 'f' || c|0x20 == 'x'/" TestRequestCanaryHexEscapes ./internal/gateway/
run '\b left neutral' internal/gateway/views.go "s/$rule/c == 'f' || c == 'u' || c|0x20 == 'x'/" TestRequestCanaryHexEscapes ./internal/gateway/
run '\f left neutral' internal/gateway/views.go "s/$rule/c == 'b' || c == 'u' || c|0x20 == 'x'/" TestRequestCanaryHexEscapes ./internal/gateway/
run '\x and \X left neutral' internal/gateway/views.go "s/$rule/c == 'b' || c == 'f' || c == 'u'/" TestRequestCanaryHexEscapes ./internal/gateway/
run 'Reset keeps a ResetHex skip' internal/canary/canary.go 's/	s.split, s.sameHex = \[nViews\]bool{}, false/	s.split = [nViews]bool{}/' TestRequestCanaryHexEscapes ./internal/gateway/
run "an array counts an element at a '}'" internal/schema/json.go "s/		if d.space() == len(d.b) || d.b\[d.i\] == '}' {/		if d.space() == len(d.b) {/" FuzzDecodeOracle ./internal/schema/
run "dumps counts no text toward a column's cap" internal/canary/canary.go 's/^\t\t\t\tn--$/\t\t\t\t\/\/ n--/' 'TestScanLarge|FuzzOracle' ./internal/canary/
run "dump counts no byte toward a column's cap" internal/canary/canary.go 's/^\t\t\tl.text--$/\t\t\t\/\/ l.text--/' FuzzOracle ./internal/canary/
echo "## no mutant"
go test -count=1 -run 'TestRequestCanaryHexEscapes' ./internal/gateway/ 2>&1 | grep -E '^ok|^FAIL'
go test -count=1 -run 'FuzzDecodeOracle' ./internal/schema/ 2>&1 | grep -E '^ok|^FAIL'
go test -count=1 -run 'TestScanLarge|FuzzOracle' ./internal/canary/ 2>&1 | grep -E '^ok|^FAIL'
