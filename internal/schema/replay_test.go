package schema

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The replay corpus: the requests the pinned Claude Code and Codex sent in scripts/e2e-cli.sh, through agent-gateway
// to cmd/fake-upstream, which keeps each body. -record turns that file into
// testdata/replay: the shape of each request with its text replaced (every string but the closed-vocabulary ones the
// schema reads), so the corpus holds no prompt, tool description or system text. TestReplay checks that the gateway's
// default policy passes every one; TestReplayPins ties the corpus to the CLI versions scripts/e2e-cli.sh pins, so a
// version bump fails here until the corpus is recorded anew (scripts/e2e-cli.sh -record).
//
// Adapted from agentbox internal/keys/replay_test.go (Apache-2.0, same owner).
var record = flag.String("record", "", "fake-upstream's -record file from scripts/e2e-cli.sh: write testdata/replay from it")

type replayed struct {
	CLI   string          `json:"cli"`
	Path  string          `json:"path"`
	Query string          `json:"query"`
	Beta  []string        `json:"beta"`
	Body  json.RawMessage `json:"body"`
}

// keep are the keys whose string values the schema reads; every other string becomes "x".
var keep = []string{"type", "role", "model", "effort", "display", "ttl", "detail", "verbosity", "summary", "generate_summary",
	"service_tier", "truncation", "tool_choice", "include", "prompt_cache_retention", "status", "mode", "execution"}

func scrub(v any, parent string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = scrub(e, k)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = scrub(e, parent)
		}
		return x
	case string:
		switch {
		case slices.Contains(keep, parent):
			return x
		case strings.HasPrefix(x, "data:"):
			return "data:x"
		}
		return "x"
	}
	return v
}

var reUA = regexp.MustCompile(`^(claude-cli|codex_cli_rs|codex_exec)/([0-9][0-9.]*)`)

func TestReplay(t *testing.T) {
	dir := filepath.Join("testdata", "replay")
	if *record != "" {
		writeReplay(t, dir)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		t.Fatal("no replay corpus: run scripts/e2e-cli.sh -record")
	}
	clis := map[string]int{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var r replayed
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		ep, ok := Endpoints[map[string]string{"/v1/messages": "/anthropic", "/v1/messages/count_tokens": "/anthropic"}[r.Path]+r.Path]
		if !ok {
			ep, ok = Endpoints["/openai"+r.Path]
		}
		if !ok || !(r.Query == "" || ep.BetaQuery && r.Query == "beta=true") {
			t.Errorf("%s: %s %s?%s is no gateway endpoint", f, r.CLI, r.Path, r.Query)
			continue
		}
		if rj := CheckBetas(ep.Vendor, r.Beta, &Policy{}); rj != nil {
			t.Errorf("%s: %s: beta refused: %+v", f, r.CLI, *rj)
		}
		body := []byte(r.Body)
		if string(body) == "null" {
			body = nil
		}
		if _, rj := Validate(ep, body, &Policy{}); rj != nil {
			t.Errorf("%s: %s: refused: %+v", f, r.CLI, *rj)
		}
		clis[strings.Fields(r.CLI)[0]]++
		// the stand-in answers each CLI's first turn with a tool call, so the corpus holds the turn after
		var flat bytes.Buffer
		json.Compact(&flat, body)
		for _, typ := range []string{"tool_use", "tool_result", "thinking", "custom_tool_call", "custom_tool_call_output", "function_call", "function_call_output"} {
			if strings.Contains(flat.String(), `"type":"`+typ+`"`) {
				clis[typ]++
			}
		}
	}
	if clis["claude-cli"] == 0 || clis["codex_cli_rs"]+clis["codex_exec"] == 0 {
		t.Errorf("the corpus needs both CLIs: %v", clis)
	}
	// codex 0.172 runs its commands with the exec_command function, not 0.171's custom exec tool
	for _, typ := range []string{"tool_use", "tool_result", "thinking", "function_call", "function_call_output"} {
		if clis[typ] == 0 {
			t.Errorf("the corpus has no request with a %s block or item: record it again from an e2e run whose CLIs took a tool turn", typ)
		}
	}
}

// writeReplay keeps the CLIs' requests from the stand-in's record, scrubbed, one file each.
func writeReplay(t *testing.T, dir string) {
	b, err := os.ReadFile(*record)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var rec struct {
			Path, Query string
			Headers     map[string]string
			Body        json.RawMessage
		}
		if json.Unmarshal([]byte(l), &rec) != nil {
			continue
		}
		m := reUA.FindStringSubmatch(rec.Headers["user-agent"])
		if m == nil {
			continue // a request from no CLI
		}
		var body any
		json.Unmarshal(rec.Body, &body)
		sb, _ := json.Marshal(scrub(body, ""))
		// the betas as they reached the stand-in: the ones the gateway let through, after the CLI's retries
		var beta []string
		if v := rec.Headers["anthropic-beta"]; v != "" {
			beta = []string{v}
		}
		out, _ := json.MarshalIndent(replayed{CLI: m[1] + " " + m[2], Path: rec.Path, Query: rec.Query, Beta: beta, Body: sb}, "", " ")
		n++
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d-%s.json", n, m[1])), append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("recorded %d requests into %s", n, dir)
}

// TestReplayPins: the corpus was recorded with the CLI versions scripts/e2e-cli.sh pins.
func TestReplayPins(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", "e2e-cli.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cc := regexp.MustCompile(`(?m)^CLAUDE_VERSION=([0-9.]+)$`).FindSubmatch(b)
	cx := regexp.MustCompile(`(?m)^CODEX_VERSION=([0-9.]+)$`).FindSubmatch(b)
	if cc == nil || cx == nil {
		t.Fatal("scripts/e2e-cli.sh: no CLAUDE_VERSION= or CODEX_VERSION= pin")
	}
	pins := map[string]string{"claude-cli": string(cc[1]), "codex": string(cx[1])}
	files, _ := filepath.Glob(filepath.Join("testdata", "replay", "*.json"))
	for _, f := range files {
		var r replayed
		b, _ := os.ReadFile(f)
		json.Unmarshal(b, &r)
		name, ver, _ := strings.Cut(r.CLI, " ")
		if strings.HasPrefix(name, "codex") {
			name = "codex"
		}
		if pins[name] != ver {
			t.Errorf("%s was recorded with %s, but scripts/e2e-cli.sh pins %s %s: record the corpus again (scripts/e2e-cli.sh -record)", f, r.CLI, name, pins[name])
		}
	}
}
