#!/usr/bin/env bash
# check.sh: the quality bar. gofmt, go vet, go test -race, shellcheck. Exits non-zero on the first failure.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then echo "gofmt: $unformatted" >&2; exit 1; fi
echo "gofmt: ok"
go vet ./...
echo "go vet: ok"
go test -race -count=1 ./... 2>&1 | grep -v '^20[0-9][0-9]/'
shellcheck scripts/*.sh examples/docker/*.sh
echo "shellcheck: ok"
