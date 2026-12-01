package audit

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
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

// A secret split by separators or encoded, as the canary scanner finds it, is held too (#38): a JSON pointer built
// from request key names can hold a session key cut in two by a '/'.
func TestSplitSecretNotLogged(t *testing.T) {
	var b bytes.Buffer
	l := New(&b)
	key := canary.Mint()
	other := "sk-test/not+url=safe/0123456789" // not URL-safe, so only checked whole
	l.Forbid(key, other)
	for name, v := range map[string]string{
		"split by /":    "/" + key[:50] + "/" + key[50:] + "/url",
		"split by .":    key[:20] + "." + key[20:],
		"base64":        base64.StdEncoding.EncodeToString([]byte(key)),
		"hex":           hex.EncodeToString([]byte(key)),
		"whole, unsafe": "x " + other,
	} {
		b.Reset()
		if !l.Holds(v) {
			t.Errorf("%s: Holds is false", name)
		}
		if err := l.Write(map[string]any{"type": "llm", "ptr": v}); !errors.Is(err, ErrSecret) || !strings.Contains(b.String(), `"type":"audit_redacted"`) {
			t.Errorf("%s: written, err %v", name, err)
		}
	}
	b.Reset()
	rec := map[string]any{"type": "llm", "ptr": "/messages/0/content/0/source/url", "name": "claude-opus-5-5", "id": "gw_0123456789abcdef"}
	if err := l.Write(rec); err != nil || strings.Contains(b.String(), "audit_redacted") {
		t.Errorf("a clean record was redacted: %v", err)
	}
}

// Forbid counts (#15). A value two holders forbade, a live session and an add of the admin socket that reused it and
// was rolled back, stays forbidden, raw and in the scanner's views, until the second Unforbid: the session's tomb
// dropped. An Unforbid past the count, or of a value never forbidden, does nothing.
func TestUnforbid(t *testing.T) {
	var b bytes.Buffer
	l := New(&b)
	k := canary.Mint()
	held := func() bool { return l.Holds("x "+k) && l.Holds(hex.EncodeToString([]byte(k))) }
	l.Forbid(k)   // the live session's key
	l.Forbid(k)   // an add that reuses it
	l.Unforbid(k) // that add refused, and rolled back
	if !held() {
		t.Fatal("one holder's Unforbid freed a value another holder forbids")
	}
	if err := l.Write(map[string]any{"type": "llm", "ptr": k}); !errors.Is(err, ErrSecret) || !strings.Contains(b.String(), `"type":"audit_redacted"`) {
		t.Fatalf("a record that holds a value still forbidden: err %v", err)
	}
	l.Unforbid(k) // the session's tomb dropped
	if l.Holds("x "+k) || l.Holds(hex.EncodeToString([]byte(k))) {
		t.Fatal("a value is forbidden after every Forbid of it was undone")
	}
	b.Reset()
	if err := l.Write(map[string]any{"type": "llm", "ptr": k}); err != nil || strings.Contains(b.String(), "audit_redacted") {
		t.Fatalf("a record that holds a freed value: err %v", err)
	}
	l.Unforbid(k)             // past the count
	l.Unforbid(canary.Mint()) // never forbidden
	l.Forbid(k)
	if !held() {
		t.Fatal("after an Unforbid past the count, one Forbid did not forbid the value")
	}
}

// benchRec is one allow record, as the gateway writes it.
var benchRec = map[string]any{"type": "llm", "id": "gw_5a01d9b13eeccfe0", "decision": "allow", "session": "agent-1", "vendor": "openai",
	"endpoint": "/v1/responses", "model": "gpt-5.5", "stream": true, "server_tools": nil,
	"body": map[string]any{"sha256": "0a450c0d28588bfe2e655b2c9130279d22eee086869a7a586c51bed3b3b9e034", "len": 40032}}

// BenchmarkWrite is one allow record, as the gateway writes it, checked for 4 secrets.
func BenchmarkWrite(b *testing.B) {
	l := New(io.Discard)
	l.Forbid(canary.Mint(), canary.Mint(), canary.Mint(), "ghp_"+strings.Repeat("Dc0y", 9))
	for b.Loop() {
		l.Write(benchRec)
	}
}

// BenchmarkWriteForbidden is BenchmarkWrite's record against n forbidden minted keys: each session the admin socket
// adds holds at least one, and so does each tomb (session.MaxTombs).
func BenchmarkWriteForbidden(b *testing.B) {
	for _, n := range []int{4, 64, 256, 512} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			l := New(io.Discard)
			for range n {
				l.Forbid(canary.Mint())
			}
			for b.Loop() {
				l.Write(benchRec)
			}
		})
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
