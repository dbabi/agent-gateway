#!/usr/bin/env bash
# mutants.sh <tree> <scratch>: each mutant of the threat model, its links or a test it names, applied to a copy of
# <tree>, then TestThreatModel, which must fail on each. macOS sed (-i '').
set -uo pipefail
tree=$1 scratch=$2
mutant() { # name, file, sed expression
	local dir="$scratch/$1"
	mkdir -p "$dir"
	(cd "$tree" && tar --exclude .git -cf - .) | tar -xf - -C "$dir"
	sed -i '' "$3" "$dir/$2"
	echo "## $1"
	echo "# sed -i '' '$3' $2"
	diff <(cd "$tree" && cat "$2") "$dir/$2" | sed 's/^/# /' | cut -c1-160
	echo "# go test -count=1 -run '^TestThreatModel\$' ./docs/"
	(cd "$dir" && go test -count=1 -run '^TestThreatModel$' ./docs/ 2>&1)
	echo
}
# shellcheck disable=SC2016 # the backticks are markdown's, not a command substitution
mutant name-typo docs/THREAT-MODEL.md 's/`TestServerToolConfig`/`TestServerToolConfigs`/'
mutant test-renamed internal/session/session_test.go 's/^func TestOwner(/func TestOwnerOf(/'
mutant broken-link docs/THREAT-MODEL.md 's#(../results/harness/placeholder-check/)#(../results/harness/placeholder/)#'
mutant security-unlinked SECURITY.md 's#\[threat model\](docs/THREAT-MODEL.md)#threat model#'
mutant wiki-wrong-path docs/wiki/Security-Model.md 's#(../THREAT-MODEL.md)#(THREAT-MODEL.md)#'
