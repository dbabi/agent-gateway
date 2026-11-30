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
