package schema

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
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
	checkCorpus(t, dir)
}

// checkCorpus checks the corpus in dir: every request passes the default policy, and the requests come from both CLIs
// and hold their tool turns.
func checkCorpus(t *testing.T, dir string) {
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
		ep, ok := replayEndpoint(r.Path)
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
		for _, typ := range []string{"tool_use", "tool_result", "thinking", "custom_tool_call", "custom_tool_call_output", "function_call", "function_call_output",
			"tool_search_call", "tool_search_output"} {
			if strings.Contains(flat.String(), `"type":"`+typ+`"`) {
				clis[typ]++
			}
		}
	}
	if clis["claude-cli"] == 0 || clis["codex_cli_rs"]+clis["codex_exec"] == 0 {
		t.Errorf("the corpus needs both CLIs: %v", clis)
	}
	// codex 0.172 runs its commands with the exec_command function, not 0.171's custom exec tool, and runs the client
	// tool search the stand-in asks for first, over its deferred tools (#63)
	for _, typ := range []string{"tool_use", "tool_result", "thinking", "function_call", "function_call_output", "tool_search_call", "tool_search_output"} {
		if clis[typ] == 0 {
			t.Errorf("the corpus has no request with a %s block or item: record it again from an e2e run whose CLIs took a tool turn", typ)
		}
	}
}

// replayEndpoint is the gateway endpoint of a corpus request's path upstream.
func replayEndpoint(p string) (Endpoint, bool) {
	ep, ok := Endpoints[map[string]string{"/v1/messages": "/anthropic", "/v1/messages/count_tokens": "/anthropic"}[p]+p]
	if !ok {
		ep, ok = Endpoints["/openai"+p]
	}
	return ep, ok
}

// writeReplay keeps the CLIs' requests from the stand-in's record, scrubbed, one file each. It writes them beside dir,
// and swaps them in for dir only when they hold a request of each CLI and pass checkCorpus, so a record that fails
// either leaves dir as it was.
func writeReplay(t *testing.T, dir string) {
	b, err := os.ReadFile(*record)
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), filepath.Base(dir)+"-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	n, clis := 0, map[string]int{}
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
		clis[m[1]]++
		if err := os.WriteFile(filepath.Join(tmp, fmt.Sprintf("%02d-%s.json", n, m[1])), append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if clis["claude-cli"] == 0 || clis["codex_cli_rs"]+clis["codex_exec"] == 0 {
		t.Fatalf("%s holds requests of %v, not of both CLIs: %s is left as it was", *record, clis, dir)
	}
	if checkCorpus(t, tmp); t.Failed() {
		t.Fatalf("the new corpus fails the checks above: %s is left as it was", dir)
	}
	if err := os.Chmod(tmp, 0o755); err != nil { // MkdirTemp makes it 0700; the corpus was 0755
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, dir); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded %d requests into %s", n, dir)
}

// A -record run whose record lacks a CLI, or fails the corpus checks, fails and leaves the corpus as it was (#57).
// writeReplay removed the corpus before it read a request, so a failed scripts/e2e-cli.sh -record run left it empty,
// or with one CLI only. Then it swapped the new files in before TestReplay checked them, so a record of both CLIs with
// no tool turn still replaced the corpus. Each case runs this test binary's TestReplay -record in a copy of the
// corpus. The corpus's own requests, recorded again, give it back byte for byte.
func TestRecordKeepsCorpus(t *testing.T) {
	src, _ := filepath.Glob(filepath.Join("testdata", "replay", "*.json"))
	if len(src) == 0 || *record != "" {
		t.Skip("no corpus, or recording one")
	}
	exe, err := os.Executable() // os.Args[0] may be relative, and cmd.Dir would change what it names
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		keep func(r replayed) bool
		pass bool
		want string // in the run's output
	}{
		{"no Codex request", func(r replayed) bool { return strings.HasPrefix(r.CLI, "claude-cli") }, false, "not of both CLIs"},
		{"no request", func(replayed) bool { return false }, false, "not of both CLIs"},
		// each CLI's first turn only, as when the stand-in knows no tool of a CLI and answers it with text
		{"no tool turn", func(r replayed) bool {
			return !bytes.Contains(r.Body, []byte("tool_result")) && !bytes.Contains(r.Body, []byte("function_call_output"))
		}, false, "fails the checks above"},
		{"both CLIs", func(replayed) bool { return true }, true, "PASS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			corpus := filepath.Join(dir, "testdata", "replay")
			if err := os.MkdirAll(corpus, 0o755); err != nil {
				t.Fatal(err)
			}
			old := map[string][]byte{}
			var lines []string
			for _, f := range src {
				b, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				old[filepath.Base(f)] = b
				os.WriteFile(filepath.Join(corpus, filepath.Base(f)), b, 0o644)
				var r replayed
				json.Unmarshal(b, &r)
				if !tc.keep(r) {
					continue
				}
				h := map[string]string{"user-agent": strings.Replace(r.CLI, " ", "/", 1)}
				if len(r.Beta) > 0 {
					h["anthropic-beta"] = r.Beta[0]
				}
				l, _ := json.Marshal(map[string]any{"path": r.Path, "query": r.Query, "headers": h, "body": r.Body})
				lines = append(lines, string(l))
			}
			rec := filepath.Join(dir, "bodies.jsonl")
			os.WriteFile(rec, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
			cmd := exec.Command(exe, "-test.run=^TestReplay$", "-record="+rec)
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass || !strings.Contains(string(out), tc.want) {
				t.Errorf("TestReplay -record: %v, want it to pass: %v, and to print %q\n%s", err, tc.pass, tc.want, out)
			}
			got, _ := filepath.Glob(filepath.Join(corpus, "*"))
			if len(got) != len(old) {
				t.Errorf("the corpus holds %d files after the run, %d before", len(got), len(old))
			}
			for name, b := range old {
				if nb, err := os.ReadFile(filepath.Join(corpus, name)); err != nil || !bytes.Equal(nb, b) {
					t.Errorf("%s changed in the run: %v", name, err)
				}
			}
		})
	}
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
	// CI's e2e job (#13) installs the CLIs these pins name: it greps them out of the script and names no version of its
	// own, so the corpus, this test and the job have one pin each to keep up. The script stops if a CLI is not its pin.
	ci, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	reads := regexp.MustCompile(`grep [^\n]*'\^\(CLAUDE\|CODEX\)_[^\n]* scripts/e2e-cli\.sh`).Match(ci)
	if names := bytes.Contains(ci, cc[1]) || bytes.Contains(ci, cx[1]); !reads || names {
		t.Errorf(".github/workflows/ci.yml reads the pins from scripts/e2e-cli.sh: %v, and names %s or %s itself: %v; want true, false",
			reads, cc[1], cx[1], names)
	}
}
