package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWrite(t *testing.T) {
	var b bytes.Buffer
	l := New(&b)
	l.now = func() time.Time { return time.Date(2026, 11, 29, 1, 2, 3, 4e6, time.FixedZone("x", 3600)) }
	if err := l.Write(map[string]any{"type": "llm", "n": 1}); err != nil {
		t.Fatal(err)
	}
	if got := b.String(); got != `{"n":1,"ts":"2026-11-29T00:02:03.004Z","type":"llm"}`+"\n" {
		t.Fatalf("line %q", got)
	}
}

// A record that holds a forbidden value, raw or JSON-escaped, is never written: a redacted line is, and Write fails.
func TestForbid(t *testing.T) {
	var b bytes.Buffer
	l := New(&b)
	secret := "sk-test-<secret>-value"
	l.Forbid(secret, "short")
	for _, rec := range []map[string]any{{"type": "llm", "detail": "x " + secret}, {"type": "llm", "nested": map[string]any{"v": secret}}} {
		b.Reset()
		if err := l.Write(rec); !errors.Is(err, ErrSecret) {
			t.Fatalf("err %v, want ErrSecret", err)
		}
		if strings.Contains(b.String(), "secret") || !strings.Contains(b.String(), `"type":"audit_redacted"`) || !strings.Contains(b.String(), `"of":"llm"`) {
			t.Fatalf("line %q", b.String())
		}
	}
	b.Reset()
	if err := l.Write(map[string]any{"type": "llm", "detail": "short"}); err != nil || !strings.Contains(b.String(), "short") {
		t.Fatalf("a value under 8 bytes was forbidden: %v %q", err, b.String())
	}
	if !l.Holds("/x/"+secret) || l.Holds("/x/short") {
		t.Fatal("Holds disagrees with Write")
	}
}

func TestOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := range 2 {
		l, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Write(map[string]any{"type": "t", "i": i}); err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want 2 (appended)", len(lines))
	}
	for _, ln := range lines {
		if !json.Valid([]byte(ln)) {
			t.Fatalf("not JSON: %q", ln)
		}
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if _, err := Open(filepath.Join(p, "no", "dir")); err == nil {
		t.Fatal("opened under a file")
	}
}
