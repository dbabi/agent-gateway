package main

import (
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
