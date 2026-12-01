#!/usr/bin/env bash
# turns.sh: the request and reply checks and the canary scans before and after #10, measured in turns, so the host's
# load hits both sides alike. Each round runs the before side's benchmarks, then the after side's.
#
#   results/canary/one-pass/turns.sh BEFORE_TREE [ROUNDS]
#
# BEFORE_TREE is a checkout of the commit before the change, such as `git worktree add --detach /tmp/x origin/main`.
# Its gateway benchmarks are built with this tree's internal/gateway/bench_test.go (through -overlay, so the checkout
# is left as it is), so both sides have BenchmarkRequestCanary and BenchmarkRequestSchema. ROUNDS is 3 by default.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct
before=$(cd "$1" && pwd) rounds=${2:-3}
tmp=$(mktemp -d /tmp/agent-gateway-fix-turns.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
printf '{"Replace":{"%s/internal/gateway/bench_test.go":"%s/internal/gateway/bench_test.go"}}' "$before" "$PWD" >"$tmp/overlay.json"
(cd "$before" && go test -c -o "$tmp/gateway-before.test" -overlay "$tmp/overlay.json" ./internal/gateway/ &&
  go test -c -o "$tmp/canary-before.test" ./internal/canary/)
go test -c -o "$tmp/gateway-after.test" ./internal/gateway/
go test -c -o "$tmp/canary-after.test" ./internal/canary/
echo "# before: $(git -C "$before" rev-parse --short HEAD), after: $(git rev-parse --short HEAD) and this tree's changes"
echo "# $(go version), $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m)"
for r in $(seq "$rounds"); do
  echo "## round $r, load: $(uptime | sed 's/.*load averages*: //')"
  for side in before after; do
    "$tmp/gateway-$side.test" -test.run '^$' -test.bench . -test.benchtime 2s -test.count 1 2>&1 | grep '^Benchmark' | sed "s/^/$side /"
    "$tmp/canary-$side.test" -test.run '^$' -test.bench BenchmarkScan -test.benchtime 1s -test.count 1 2>&1 | grep '^Benchmark' | sed "s/^/$side /"
  done
done | tee "$tmp/rounds.txt"
echo "## load after: $(uptime | sed 's/.*load averages*: //')"
# the range over the rounds, before -> after: MB/s where a benchmark has it, else µs per op
echo "## range over $rounds rounds, before -> after"
awk '$1 == "before" || $1 == "after" {
  name = $2; sub(/-[0-9]+$/, "", name)
  v = ($7 == "MB/s") ? $6 : $4 / 1000; unit[name] = ($7 == "MB/s") ? "MB/s" : "us/op"
  k = $1 SUBSEP name
  if (!(k in lo) || v < lo[k]) lo[k] = v
  if (!(k in hi) || v > hi[k]) hi[k] = v
  if (!(name in seen)) { seen[name] = 1; order[++n] = name }
} END {
  for (i = 1; i <= n; i++) {
    m = order[i]
    printf "%-36s %8.1f to %8.1f  -> %8.1f to %8.1f %s\n", m, lo["before" SUBSEP m], hi["before" SUBSEP m], lo["after" SUBSEP m], hi["after" SUBSEP m], unit[m]
  }
}' "$tmp/rounds.txt"
