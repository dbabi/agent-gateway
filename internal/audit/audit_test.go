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

// BenchmarkWrite is one allow record, as the gateway writes it, checked for 4 secrets.
func BenchmarkWrite(b *testing.B) {
	l := New(io.Discard)
	l.Forbid(canary.Mint(), canary.Mint(), canary.Mint(), "ghp_"+strings.Repeat("Dc0y", 9))
	rec := map[string]any{"type": "llm", "id": "gw_5a01d9b13eeccfe0", "decision": "allow", "session": "agent-1", "vendor": "openai",
		"endpoint": "/v1/responses", "model": "gpt-5.5", "stream": true, "server_tools": nil,
		"body": map[string]any{"sha256": "0a450c0d28588bfe2e655b2c9130279d22eee086869a7a586c51bed3b3b9e034", "len": 40032}}
	for b.Loop() {
		l.Write(rec)
	}
}

func TestOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := range 2 {
		l, err := Open(p, 0, 0)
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
	if _, err := Open(filepath.Join(p, "no", "dir"), 0, 0); err == nil {
		t.Fatal("opened under a file")
	}
}

// The log rotates at its cap (#85): a line that would take the file past maxBytes goes to a new file, the full one
// becomes path.1, path.1 path.2, and so on, and only keep old files stay. So the files hold at most (keep+1)*maxBytes,
// each line whole and each file 0600, and the newest lines are all there, in order. A restart (Close, then Open) counts
// the bytes already in the file, and a write after Close fails and moves no file.
func TestRotate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	const maxBytes, keep, n = 1000, 3, 300
	l, err := Open(p, maxBytes, keep)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if i%10 == 9 { // a restart every 10 records, about half a file
			l.Close()
			if l, err = Open(p, maxBytes, keep); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.Write(map[string]any{"type": "t", "i": i}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	if err := l.Write(map[string]any{"type": "t", "pad": strings.Repeat("x", maxBytes)}); err == nil {
		t.Error("a write after Close rotated the log and wrote")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != keep+1 {
		t.Errorf("%d files, want %d", len(ents), keep+1)
	}
	var got []int
	var total int64
	for i := keep; i >= 0; i-- { // oldest first
		name := p
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		st, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > maxBytes || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %d bytes, mode %v", filepath.Base(name), st.Size(), st.Mode().Perm())
		}
		total += st.Size()
		b, _ := os.ReadFile(name)
		for _, ln := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
			var rec struct{ I int }
			if err := json.Unmarshal([]byte(ln), &rec); err != nil {
				t.Fatalf("%s: %q: %v", filepath.Base(name), ln, err)
			}
			got = append(got, rec.I)
		}
	}
	for j, i := range got {
		if i != got[0]+j {
			t.Fatalf("record %d of the kept ones is %d, want %d: a line is missing or out of order", j, i, got[0]+j)
		}
	}
	if got[len(got)-1] != n-1 || total > (keep+1)*maxBytes {
		t.Errorf("last record %d, %d bytes", got[len(got)-1], total)
	}
	t.Logf("%d records written, the last %d kept in %d files of at most %d bytes: %d bytes, the cap %d", n, len(got), keep+1,
		maxBytes, total, (keep+1)*maxBytes)
}

// A rotation that cannot be made fails the write (#85): the line goes to no file, so a caller that must audit first
// refuses (503 audit_unavailable), and the next write tries again. A file gone from path, moved aside by a rotate
// whose open failed or removed by hand, is not moved again, so the old files keep their places.
func TestRotateFailClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	l, err := Open(p, 100, 2) // each line is about 90 bytes, so each goes to a file of its own
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	write := func(i int) error { return l.Write(map[string]any{"type": "t", "i": i, "pad": strings.Repeat("x", 30)}) }
	read := func(name string) string { b, _ := os.ReadFile(name); return string(b) }
	for i := 1; i <= 2; i++ {
		if err := write(i); err != nil {
			t.Fatal(err)
		}
	}
	one, two := read(p+".1"), read(p)
	if !strings.Contains(one, `"i":1`) || !strings.Contains(two, `"i":2`) {
		t.Fatalf("before: path.1 %q, path %q", one, two)
	}
	if err := os.Mkdir(p+".2", 0o700); err != nil { // path.1 cannot be renamed onto a directory
		t.Fatal(err)
	}
	if err := write(3); err == nil || errors.Is(err, ErrSecret) {
		t.Fatalf("a rotation that failed: err %v", err)
	}
	if read(p+".1") != one || read(p) != two {
		t.Fatalf("a failed rotation changed the files: path.1 %q, path %q", read(p+".1"), read(p))
	}
	os.Remove(p + ".2")
	if err := write(4); err != nil {
		t.Fatal(err)
	}
	if read(p+".2") != one || read(p+".1") != two || !strings.Contains(read(p), `"i":4`) {
		t.Fatalf("after the retry: path.2 %q, path.1 %q, path %q", read(p+".2"), read(p+".1"), read(p))
	}
	os.Remove(p)
	if err := write(5); err != nil {
		t.Fatal(err)
	}
	if read(p+".2") != one || read(p+".1") != two || !strings.Contains(read(p), `"i":5`) {
		t.Fatalf("with path gone: path.2 %q, path.1 %q, path %q", read(p+".2"), read(p+".1"), read(p))
	}
	for _, name := range []string{p, p + ".1", p + ".2"} {
		if strings.Contains(read(name), `"i":3`) {
			t.Fatalf("%s holds the line whose write failed", filepath.Base(name))
		}
	}
}
