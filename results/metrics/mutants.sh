#!/usr/bin/env bash
# Mutants for #18: each changes one or two lines of the fix, through go test -overlay, and the named test must fail.
# Run from the repo root: bash results/metrics/mutants.sh
# shellcheck disable=SC2016 # a $1 in a substitution is perl's
set -u
scratch=/tmp/agent-gateway-fix-18/mutants
mkdir -p "$scratch"
n=0 caught=0
# mutant NAME FILE PERL-SUBSTITUTION TEST PKG
mutant() {
	local name=$1 file=$2 sub=$3 test=$4 pkg=$5
	n=$((n + 1))
	local out
	out="$scratch/$n-$(basename "$file")"
	perl -0pe "$sub" "$file" >"$out"
	if cmp -s "$file" "$out"; then
		echo "## $n. $name: the substitution changed nothing; mutant not run"
		return
	fi
	printf '{"Replace":{"%s":"%s"}}' "$PWD/$file" "$out" >"$scratch/$n.json"
	echo "## $n. $name ($file), want $test to fail"
	diff -u "$file" "$out" | sed -n '3,$p' | grep '^[-+]' | sed 's/^/    /'
	local log
	log=$(go test -race -count=1 -overlay "$scratch/$n.json" -run "^$test\$" "$pkg" 2>&1)
	if echo "$log" | grep -q '^ok'; then
		echo "    NOT CAUGHT: $test passed"
	else
		caught=$((caught + 1))
		echo "$log" | grep -E -- '--- FAIL|panic:' | head -2 | sed 's/^/    /'
		echo "$log" | grep -E '_test.go:[0-9]+:' | grep -v -E 'the (text|metrics):$' | tail -2 | sed 's/^/    /'
		echo "    caught"
	fi
}
g=internal/gateway/gateway.go
m=internal/metrics/metrics.go
p=internal/egress/proxy.go
mutant "a refusal is not counted" $g 's/\n\ts\.Metrics\.Denial\(q\.vendor, what\) \/\/ every one, under a quota or not//' TestMetrics ./internal/gateway/
mutant "a refusal is counted by its name (the model, a beta, a slot) where it has one" $g 's/s\.Metrics\.Denial\(q\.vendor, what\)/s.Metrics.Denial(q.vendor, cmp.Or(name, what))/' TestMetrics ./internal/gateway/
mutant "every take of a body slot counts as a wait" $g 's/\tselect \{\n\tcase sem <- struct\{\}\{\}:\n\t\treturn true\n\tdefault:\n\t\}\n\tdefer/\tdefer/' TestMetrics ./internal/gateway/
mutant "a cut stream's bytes are not counted" $g 's/\n\t\ts\.Metrics\.ReplyBytes\(q\.vendor, n\)//' TestMetrics ./internal/gateway/
mutant "a session's refusals are not counted" $g 's/\n\t\tq\.session\.Counts\(\)\.Denials\.Add\(1\)//' TestMetrics ./internal/gateway/
mutant "a session whose name holds a value is listed" $m 's/h = (s\.audit\.Holds\(ss\.Name\) \|\| e != ss\.Name && s\.audit\.Holds\(e\))/h = false \&\& ($1)/' TestText ./internal/metrics/
mutant "a label value is not escaped" $m 's/escape\.Replace\(values\[i\]\)/values[i]/' TestText ./internal/metrics/
mutant "a value on a bound counts in the next bucket" $m 's/i, _ := slices\.BinarySearch\(Buckets, v\)/i, on := slices.BinarySearch(Buckets, v)\n\tif on {\n\t\ti++\n\t}/' TestText ./internal/metrics/
mutant "the buckets are not cumulative" $m 's/\t\t\tn \+= c\n/\t\t\tn = c\n/' TestText ./internal/metrics/
mutant "a proxy refusal is not counted" $p 's/\n\tp\.Metrics\.ProxyDenial\(code\) \/\/ every one, under a quota or not//' TestProxyMetrics ./internal/egress/
mutant "a tunnel that closes stays open in the gauge" $p 's/\n\tdefer p\.Metrics\.Tunnel\(-1\)//' TestProxyMetrics ./internal/egress/
mutant "metrics_listen is not checked against the other listeners" internal/config/config.go 's/listeners\("metrics_listen", f\.MetricsListen, seen\)/listeners("metrics_listen", f.MetricsListen, map[Listener]bool{})/' TestParseMetrics ./internal/config/
mutant "the metrics listener serves something else" cmd/agent-gateway/main.go 's/srv := httpServer\(m, c\)/srv := httpServer(http.NotFoundHandler(), c)/' TestServeMetrics ./cmd/agent-gateway/
# the review's fixes: a stream cut counts, the name is checked as the text writes it, a scrape checks names only after
# the forbidden values change, and the metrics listener's own cap and drain are tested
a=internal/audit/audit.go
main=cmd/agent-gateway/main.go
mutant "a stream cut is no refusal in the metrics" $g 's/\n\t\t\t\ts\.Metrics\.Denial\(q\.vendor, cut\)//' TestMetrics ./internal/gateway/
mutant "a stream cut is no refusal of its session" $g 's/(s\.Metrics\.Denial\(q\.vendor, cut\))\n\t\t\t\tq\.session\.Counts\(\)\.Denials\.Add\(1\)/$1/' TestMetrics ./internal/gateway/
mutant "a name is checked only as it is, not as the text writes it" $m 's/ \|\| e != ss\.Name && s\.audit\.Holds\(e\)/ || e != ss.Name \&\& false/' TestText ./internal/metrics/
mutant "a name is checked only as the text writes it" $m 's/h = s\.audit\.Holds\(ss\.Name\) \|\| e != ss\.Name && s\.audit\.Holds\(e\)/h = s.audit.Holds(e)/' TestText ./internal/metrics/
mutant "every scrape checks every name" $m 's/(h, ok := s\.held\[ss\.Name\])\n/$1\n\t\tok = false\n/' TestTextChecksNamesOnce ./internal/metrics/
mutant "a name's verdict is kept for good" $m 's/if !ok \|\| gen != s\.gen \{/if !ok {/' TestTextChecksNamesOnce ./internal/metrics/
mutant "a value forbidden anew leaves Gen as it was" $a 's/(\t\t\tl\.secret\[v\] = f\n)\t\t\tl\.gen\.Add\(1\)\n/$1/' TestTextChecksNamesOnce ./internal/metrics/
mutant "a value freed leaves Gen as it was" $a 's/(\t\t\t\tdelete\(l\.secret, v\)\n)\t\t\t\tl\.gen\.Add\(1\)\n/$1/' TestTextChecksNamesOnce ./internal/metrics/
mutant "the metrics listener has no connection cap" $main 's/srv\.Serve\(limit\(ln, c\.MaxConns\)\) \}\(\)\n(\t\tlog\.Printf\("metrics on)/srv.Serve(ln) }()\n$1/' TestServeMetricsCap ./cmd/agent-gateway/
mutant "the stop leaves the metrics server running" $main 's/(\t\tsrv := httpServer\(m, c\)\n)\t\tsrvs = append\(srvs, srv\)\n/$1/' TestServeMetricsCap ./cmd/agent-gateway/
echo "# $caught of $n mutants caught"
