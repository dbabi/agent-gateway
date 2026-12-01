package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The stand-in checks the key per vendor, logs a verdict but never the key, and records bodies without auth headers.
func TestVendor(t *testing.T) {
	dir := t.TempDir()
	lf, _ := os.Create(filepath.Join(dir, "log"))
	rf, _ := os.Create(filepath.Join(dir, "rec"))
	s := &state{keys: map[string][]string{"anthropic": {"ka-secret-123"}, "openai": {"ko-secret-456"}}, log: lf, record: rf}
	srv := httptest.NewServer(s.vendor())
	defer srv.Close()
	do := func(path, hdr, val, body string) (int, string) {
		r, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		r.Header.Set(hdr, val)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if st, b := do("/v1/messages", "X-Api-Key", "ka-secret-123", `{"model":"m","messages":[]}`); st != 200 || !strings.Contains(b, "fake upstream reply") {
		t.Fatalf("anthropic: %d %s", st, b)
	}
	if st, _ := do("/v1/messages", "X-Api-Key", "ko-secret-456", `{}`); st != 401 {
		t.Fatalf("openai's key on anthropic: %d", st)
	}
	if st, b := do("/v1/responses", "Authorization", "Bearer ko-secret-456", `{"model":"m","stream":true,"input":"x"}`); st != 200 || !strings.Contains(b, "response.completed") {
		t.Fatalf("openai stream: %d %s", st, b)
	}
	if st, b := do("/v1/messages", "X-Api-Key", "ka-secret-123", `{"model":"m","messages":[{"role":"user","content":"GATE-MODE:echo-400"}]}`); st != 400 || !strings.Contains(b, "ka-secret-123") {
		t.Fatalf("echo-400 mode: %d %s", st, b)
	}
	lf.Close()
	rf.Close()
	l, _ := os.ReadFile(filepath.Join(dir, "log"))
	r, _ := os.ReadFile(filepath.Join(dir, "rec"))
	if strings.Count(string(l), "\n") != 4 || !strings.Contains(string(l), `"auth":"ok:`) || !strings.Contains(string(l), `"auth":"bad"`) {
		t.Fatalf("log: %s", l)
	}
	if strings.Contains(string(l), "secret") || strings.Contains(string(r), "ka-secret") || strings.Contains(string(r), "Bearer") {
		t.Fatal("a key reached the log or the record")
	}
	if strings.Contains(string(l), `"placeholder"`) {
		t.Fatal("a placeholder verdict with no -placeholder")
	}
}

// With -placeholder, each log line says whether its request carried the session's placeholder anywhere a leaky gateway
// could put it, the auth headers the record leaves out included, and no line holds the placeholder itself (#71).
func TestPlaceholder(t *testing.T) {
	const ph = "agw-placeholder-0123456789abcdef"
	f, _ := os.Create(filepath.Join(t.TempDir(), "log"))
	s := &state{keys: map[string][]string{"anthropic": {"ka-secret-123"}, "openai": {"ko-secret-456"}}, placeholder: ph, log: f}
	srv := httptest.NewServer(s.vendor())
	defer srv.Close()
	ka, ko := [2]string{"X-Api-Key", "ka-secret-123"}, [2]string{"Authorization", "Bearer ko-secret-456"}
	cases := []struct {
		name, path, body string
		hdr              [][2]string
		want             bool
	}{
		{"a clean request", "/v1/messages", `{"model":"m"}`, [][2]string{ka}, false},
		{"in the body", "/v1/messages", `{"model":"m","x":"` + ph + `"}`, [][2]string{ka}, true},
		{"in a forwarded header", "/v1/messages", `{}`, [][2]string{ka, {"User-Agent", "cli " + ph}}, true},
		{"in a second x-api-key", "/v1/messages", `{}`, [][2]string{ka, {"X-Api-Key", ph}}, true},
		{"in Authorization to anthropic", "/v1/messages", `{}`, [][2]string{ka, {"Authorization", "Bearer " + ph}}, true},
		{"in x-api-key to openai", "/v1/responses", `{}`, [][2]string{ko, {"X-Api-Key", ph}}, true},
		{"in the query", "/v1/messages?beta=" + ph, `{}`, [][2]string{ka}, true},
		{"a clean openai request", "/v1/responses", `{"model":"m"}`, [][2]string{ko}, false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest("POST", srv.URL+c.path, strings.NewReader(c.body))
		for _, h := range c.hdr {
			r.Header.Add(h[0], h[1])
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	f.Close()
	l, _ := os.ReadFile(f.Name())
	if strings.Contains(string(l), ph) {
		t.Fatal("the log holds the placeholder")
	}
	lines := strings.Split(strings.TrimSpace(string(l)), "\n")
	for i, c := range cases {
		var e struct{ Placeholder *bool }
		if i >= len(lines) || json.Unmarshal([]byte(lines[i]), &e) != nil || e.Placeholder == nil || *e.Placeholder != c.want {
			t.Errorf("%s: log line %q, want placeholder %v", c.name, lines[min(i, len(lines)-1)], c.want)
		}
	}
}

// A Codex that offers a client tool_search gets a search first, and its command once it sent the search's output
// back (#63), so a recorded corpus holds both search items.
func TestSearchTurn(t *testing.T) {
	s := &state{keys: map[string][]string{}}
	turn := func(input string) string {
		body := `{"model":"gpt-5.5","stream":true,"tools":[{"type":"function","name":"exec_command"},{"type":"tool_search","execution":"client"}],
			"input":[` + input + `]}`
		w := httptest.NewRecorder()
		s.reply(w, httptest.NewRequest("POST", "/v1/responses", nil), "openai", "/v1/responses", []byte(body), "", "")
		return w.Body.String()
	}
	if b := turn(""); !strings.Contains(b, `"type":"tool_search_call"`) || !strings.Contains(b, `"execution":"client"`) {
		t.Errorf("first turn: want a client tool_search_call\n%s", b)
	}
	if b := turn(`{"type":"tool_search_call"},{"type":"tool_search_output"}`); !strings.Contains(b, `"name":"exec_command"`) {
		t.Errorf("after the search: want exec_command\n%s", b)
	}
}
