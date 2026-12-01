#!/usr/bin/env bash
# review.sh <base> <branch> <scratch>: the review of the threat model (#23), before and after its fixes. <base> is the
# branch at 730acf0, <branch> the tree with the fixes. Each run copies a tree into <scratch>, changes it as shown, and
# runs go test there. macOS sed (-i '').
set -uo pipefail
base=$1 branch=$2 scratch=$3
n=0
# run <tree> <shell command, run in the copy> <go test arguments...>
run() {
	local tree=$1 change=$2 dir args="" a prev=""
	shift 2
	n=$((n + 1))
	dir="$scratch/$n"
	mkdir -p "$dir"
	(cd "$tree" && tar --exclude .git -cf - .) | tar -xf - -C "$dir"
	if [ "$change" = : ]; then echo "# no change"; else echo "# $change"; fi
	(cd "$dir" && eval "$change")
	diff -ru "$tree" "$dir" -x .git | grep -E '^[-+][^-+]' | sed 's/^/# /' | cut -c1-160
	for a in "$@"; do # the -run pattern quoted, as a shell needs it
		if [ "$prev" = -run ]; then args="$args '$a'"; else args="$args $a"; fi
		prev=$a
	done
	echo "# go test -count=1$args"
	(cd "$dir" && go test -count=1 "$@" 2>&1 | grep -v '^20[0-9][0-9]/')
	echo
}
gw=internal/gateway/gateway.go main=cmd/agent-gateway/main.go
encoding="sed -i '' 's/len(enc) > 1 || len(enc) == 1 && !strings.EqualFold(enc\[0\], \"identity\")/len(enc) > 1/' $gw"
adminPeer="sed -i '' 's|if err != nil { // uid means nothing then|if false { // uid means nothing then|' cmd/agent-gateway/admin.go"
socketPeer="sed -i '' 's|case err != nil: // uid means nothing then: log the error alone|case false:|' cmd/agent-gateway/sockets.go"
maxConns="sed -i '' 's/srv.Serve(limit(ln, c.MaxConns))/srv.Serve(ln)/' $main"
dialer="sed -i '' 's/Transport: d.Transport()/Transport: http.DefaultTransport/' $main"
auth403="sed -i '' 's/resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden/resp.StatusCode == http.StatusUnauthorized/' $gw"
readClose="sed -i '' 's/if !q.read {/if false {/' $gw"
umask="sed -i '' 's/syscall.Umask(0o177)/syscall.Umask(0o022)/' $main"

echo "## 1. Before: each check removed from <base>, then the tests its row names. Each passes: they did not prove it."
run "$base" "$encoding" -run '^TestReplyChecks$' ./internal/gateway/
run "$base" "$adminPeer" -run '^(TestAdmin|TestAdminPeer|TestParseAdmin|TestParseRefuses)$' ./cmd/agent-gateway/ ./internal/config/
run "$base" "$socketPeer" -run '^(TestSessionSockets|TestParseSessionDir)$' ./cmd/agent-gateway/ ./internal/config/
run "$base" "$maxConns" -run '^(TestLimit|TestWithheldBodyFreesSlot)$' ./cmd/agent-gateway/
run "$base" "$dialer" -run '^(TestDial|TestCheckRejectsUnservable)$' ./internal/egress/ ./internal/config/
run "$base" "$auth403" -run '^TestUpstreamAuth$' ./internal/gateway/
run "$base" "$readClose" -run '^(TestLimit|TestWithheldBodyFreesSlot)$' ./cmd/agent-gateway/
run "$base" "$umask" -run '^(TestServe|TestBind|TestParseRefuses|TestCheckRejectsUnservable|TestDuplicateListeners)$' ./cmd/agent-gateway/ ./internal/config/

echo "## 2. After: the same checks removed from <branch>, then the test its row names now. Each fails. The umask has no"
echo "## test: the page lists it with the checks no test proves."
run "$branch" "$encoding" -run '^TestReplyChecks$' ./internal/gateway/
run "$branch" "$adminPeer" -run '^TestAdminPeer$' ./cmd/agent-gateway/
run "$branch" "$socketPeer" -run '^TestSessionSockets$' ./cmd/agent-gateway/
run "$branch" "$maxConns" -run '^TestWithheldBodyFreesSlot$' ./cmd/agent-gateway/
run "$branch" "$dialer" -run '^TestServe$' ./cmd/agent-gateway/
run "$branch" "$auth403" -run '^TestReplyChecks$' ./internal/gateway/
run "$branch" "$readClose" -run '^TestDenyFloodBounded$' ./internal/gateway/

echo "## 3. TestThreatModel. <branch>'s, on <base>'s pages, fails. On <branch> it fails at each change, and passes unchanged."
mkdir -p "$scratch/base-guard"
(cd "$base" && tar --exclude .git -cf - .) | tar -xf - -C "$scratch/base-guard"
cp "$branch/docs/threatmodel_test.go" "$scratch/base-guard/docs/"
echo "# <base>, with <branch>'s docs/threatmodel_test.go"
run "$scratch/base-guard" ":" -run '^TestThreatModel$' ./docs/
run "$branch" "perl -0pi -e 's{^(func TestUpstreamAuth\(.*?^\}\n)}{/*\n\$1*/\n}ms' internal/gateway/gateway_test.go" -run '^TestThreatModel$' ./docs/
run "$branch" "printf '\nfunc TestOwner(*testing.T) {}\n' >> internal/audit/audit_test.go" -run '^TestThreatModel$' ./docs/
run "$branch" "perl -0pi -e 's{^package session}{//go:build ignore\n\npackage session}m' internal/session/session_test.go" -run '^TestThreatModel$' ./docs/
run "$branch" "sed -i '' 's/, \`TestQuota\` |/ |/' docs/wiki/Testing.md" -run '^TestThreatModel$' ./docs/
run "$branch" ":" -run '^TestThreatModel$' ./docs/

# crossProbe: a request and its reply are scanned for their own session's values only
crossProbe() {
	cat <<'EOF'
package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/session"
)

func TestZZProbeCrossSession(t *testing.T) {
	e := newEnv(t, nil)
	ka, kb, db := canary.Mint(), canary.Mint(), canary.Mint()
	e.server.Audit.Forbid(ka, kb, db)
	for _, s := range []session.Session{{Name: "wp-alpha", Key: ka}, {Name: "wp-bravo", Key: kb, Canaries: []string{db}}} {
		if added, err := e.server.Sessions.Add(s, 0, realAnthropic, realOpenAI); !added || err != nil {
			t.Fatal(err)
		}
	}
	alpha := httptest.NewServer(e.server.SessionHandler(e.server.Sessions.Find(ka), nil, nil))
	defer alpha.Close()
	for _, c := range []struct{ name, base, key, text, ua, value string }{
		{"wp-alpha's gw.sock, wp-bravo's key in the body", alpha.URL, ka, "here: " + kb, "", kb},
		{"wp-alpha's gw.sock, wp-bravo's decoy in the body", alpha.URL, ka, "here: " + db, "", db},
		{"wp-alpha's gw.sock, the config session s1's key in the body", alpha.URL, ka, "here: " + e.key, "", e.key},
		{"wp-alpha's gw.sock, wp-bravo's key as the User-Agent", alpha.URL, ka, "hi", kb, kb},
		{"the shared listener, s1's request, wp-bravo's key in the body", e.gw.URL, e.key, "here: " + kb, "", kb},
		{"wp-alpha's gw.sock, a reply that holds s1's key", alpha.URL, ka, "MODE:canary-body", "", e.key},
		{"wp-alpha's gw.sock, its own key in the body", alpha.URL, ka, "here: " + ka, "", ka},
	} {
		n := e.up.n()
		r, _ := http.NewRequest("POST", c.base+"/anthropic/v1/messages", strings.NewReader(msg(c.text)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Api-Key", c.key)
		if c.ua != "" {
			r.Header.Set("User-Agent", c.ua)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		up := false
		if e.up.n() > n {
			req, body := e.up.last()
			up = bytes.Contains(body, []byte(c.value)) || req.Header.Get("User-Agent") == c.value
		}
		t.Logf("%s: %d %q; the vendor got the value: %v; the agent got it in the reply: %v", c.name, resp.StatusCode,
			resp.Header.Get("Agent-Gateway-Denial"), up, bytes.Contains(b, []byte(c.value)))
	}
	t.Logf("alert records: %d", strings.Count(e.log.String(), `"type":"alert"`))
}
EOF
}

# modeProbe: the gateway creates its log 0600; a log already there keeps its mode, and so does that file once a
# rotation moves it aside
modeProbe() {
	cat <<'EOF'
package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZZProbeMode(t *testing.T) {
	mode := func(p string) string {
		st, err := os.Stat(p)
		if err != nil {
			return "none"
		}
		return st.Mode().Perm().String()
	}
	for _, there := range []bool{false, true} {
		p := filepath.Join(t.TempDir(), "audit.jsonl")
		if there {
			os.WriteFile(p, nil, 0o644)
			os.Chmod(p, 0o644)
		}
		l, err := Open(p, 100, 1)
		if err != nil {
			t.Fatal(err)
		}
		l.Write(map[string]any{"type": "t"})
		before := mode(p)
		l.Write(map[string]any{"type": "t", "pad": strings.Repeat("x", 60)}) // past the 100 bytes: one rotation
		l.Close()
		t.Logf("a log there before Open with mode 0644: %v. After a write: %s. After a rotation: the log %s, its old file %s",
			there, before, mode(p), mode(p+".1"))
	}
}
EOF
}

echo "## 4. Probes of the two limits the page now states, each a throwaway test written into a copy of <branch>."
run "$branch" "crossProbe > internal/gateway/zz_probe_test.go" -run '^TestZZProbeCrossSession$' -v ./internal/gateway/
run "$branch" "modeProbe > internal/audit/zz_probe_test.go" -run '^TestZZProbeMode$' -v ./internal/audit/
