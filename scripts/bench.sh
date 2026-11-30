#!/usr/bin/env bash
# bench.sh: the gateway's benchmarks, with the host's load before and after, into results/bench/.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
mkdir -p results/bench
out="results/bench/gateway-$(date -u +%Y%m%dT%H%M%SZ).txt"
{
  echo "# go test -run '^\$' -bench . -benchtime 2s -count 5 ./internal/gateway/"
  echo "cpu: $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m), $(go version)"
  echo "load before: $(uptime)"
  go test -run '^$' -bench . -benchtime 2s -count 5 ./internal/gateway/ 2>&1 | grep -v '^20[0-9][0-9]/'
  echo "load after: $(uptime)"
} | tee "$out"
