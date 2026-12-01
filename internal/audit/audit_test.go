package audit

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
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
	if got := b.String(); got != `{"n":1,"prev":"`+zeroHash+`","seq":1,"ts":"2026-11-29T00:02:03.004Z","type":"llm"}`+"\n" {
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
// the bytes already in the file, and a write after Close fails and moves no file. Each rotation logs a line, and the
// bytes of each file it drops: with those, the kept bytes add up to every byte written.
func TestRotate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	const maxBytes, keep, n = 1000, 3, 300
	stderr := logTo(t)
	l, err := Open(p, maxBytes, keep)
	if err != nil {
		t.Fatal(err)
	}
	var written int64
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
		// every ts is 24 bytes, and every prev 64; seq goes on across the restarts
		b, _ := json.Marshal(map[string]any{"type": "t", "i": i, "ts": "2026-11-30T00:00:00.000Z", "seq": i + 1, "prev": zeroHash})
		written += int64(len(b)) + 1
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
	// the first keep rotations drop nothing, and each later one drops path.<keep>
	var rotations, drops int
	var dropped int64
	for _, ln := range strings.Split(strings.TrimSuffix(rotLines(stderr), "\n"), "\n") {
		rotations++
		_, rest, ok := strings.Cut(ln, "audit: rotated "+p)
		if ok && rest == "" {
			continue
		}
		s, ok2 := strings.CutPrefix(rest, "; dropped the oldest file, "+p+"."+strconv.Itoa(keep)+", ")
		size, err := strconv.ParseInt(strings.TrimSuffix(s, " bytes"), 10, 64)
		if !ok || !ok2 || err != nil {
			t.Fatalf("stderr: %q", ln)
		}
		drops++
		dropped += size
	}
	if drops != rotations-keep || total+dropped != written {
		t.Errorf("stderr: %d rotations, %d drops of %d bytes in all; %d bytes kept, %d written", rotations, drops, dropped,
			total, written)
	}
	t.Logf("stderr: %d rotations, %d drops of %d bytes in all; with the %d bytes kept, the %d written", rotations, drops,
		dropped, total, written)
}

// Reopen (#19) lets an outside rotator such as logrotate move the file, then send SIGHUP: 8 writers write while the
// file is moved and the log reopened 20 times, and every record whose Write returned nil is in exactly one file,
// whole, and no other record is. With the log's own rotation on too, every file it made holds at most maxBytes, and a
// Reopen of a file nobody moved counts the bytes already in it. A Reopen whose open fails makes each Write fail,
// writing nowhere, until an open works; Close ends a Reopen too.
func TestReopen(t *testing.T) {
	for _, tc := range []struct {
		name           string
		maxBytes, keep int
	}{{"alone", 0, 0}, {"with the log's own rotation", 8192, 300}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "audit.jsonl")
			logTo(t)
			l, err := Open(p, int64(tc.maxBytes), tc.keep)
			if err != nil {
				t.Fatal(err)
			}
			const writers, moves = 8, 20
			type rec struct{ W, I int }
			ok := make([][]rec, writers) // each writer's records whose Write returned nil
			moved, done := make(chan struct{}), make(chan struct{})
			for w := range writers {
				go func() { // until the moves are done, and 100 records more
					defer func() { done <- struct{}{} }()
					for i, left := 0, 100; left > 0; i++ {
						select {
						case <-moved:
							left--
						default:
						}
						if l.Write(map[string]any{"type": "t", "w": w, "i": i}) == nil {
							ok[w] = append(ok[w], rec{w, i})
						}
					}
				}()
			}
			for k := range moves {
				time.Sleep(2 * time.Millisecond)
				if err := os.Rename(p, p+".moved"+strconv.Itoa(k)); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
				if err := l.Reopen(); err != nil {
					t.Fatalf("Reopen %d: %v", k, err)
				}
			}
			close(moved)
			for range writers {
				<-done
			}
			l.Close()
			want := map[rec]bool{}
			for _, rs := range ok {
				for _, r := range rs {
					want[r] = true
				}
			}
			ents, _ := os.ReadDir(dir)
			got, full := map[rec]int{}, 0 // full: the files that hold a record
			for _, e := range ents {
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if tc.maxBytes > 0 && !strings.Contains(e.Name(), ".moved") && len(b) > tc.maxBytes {
					t.Errorf("%s: %d bytes, past the cap of %d", e.Name(), len(b), tc.maxBytes)
				}
				if len(b) > 0 {
					full++
				}
				for _, ln := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
					var r rec
					if ln == "" {
						continue
					}
					if err := json.Unmarshal([]byte(ln), &r); err != nil {
						t.Fatalf("%s: a line that is not a whole record: %q", e.Name(), ln)
					}
					got[r]++
				}
			}
			for r, n := range got {
				if n != 1 || !want[r] {
					t.Errorf("record %v: in %d files, its Write returned nil %v", r, n, want[r])
				}
			}
			for r := range want {
				if got[r] == 0 {
					t.Errorf("record %v: its Write returned nil, and it is in no file", r)
				}
			}
			if full < moves/2 {
				t.Errorf("records in %d of %d files: the writes did not span the moves", full, len(ents))
			}
			t.Logf("%d records written, in %d of %d files, through %d moves and reopens", len(want), full, len(ents), moves)
		})
	}
	// a Reopen of a file no rotator moved, as for a SIGHUP that only reloads the config: the cap counts its bytes
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	logTo(t)
	l, err := Open(p, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 30 { // about 1600 bytes, past the cap once
		if i == 10 {
			if err := l.Reopen(); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.Write(map[string]any{"type": "t", "i": i}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	for _, name := range []string{p, p + ".1"} {
		if st, err := os.Stat(name); err != nil || st.Size() > 1000 {
			t.Errorf("%s after a Reopen in place: %v, want at most 1000 bytes", filepath.Base(name), err)
		}
	}
	// a Reopen whose open fails: the log fails closed until a later open works
	dir = t.TempDir()
	p = filepath.Join(dir, "audit.jsonl")
	if l, err = Open(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(map[string]any{"type": "t", "i": 1}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil { // the path can't be opened as a file
		t.Fatal(err)
	}
	if err := l.Reopen(); err == nil {
		t.Fatal("Reopen opened a directory")
	}
	if err := l.Write(map[string]any{"type": "t", "i": 2}); err == nil {
		t.Fatal("a Write after a Reopen that failed wrote")
	}
	os.Remove(p)
	if err := l.Write(map[string]any{"type": "t", "i": 3}); err != nil {
		t.Fatalf("a Write once the path opens again: %v", err)
	}
	one, _ := os.ReadFile(p + ".1")
	cur, _ := os.ReadFile(p)
	if !strings.Contains(string(one), `"i":1`) || strings.Contains(string(one)+string(cur), `"i":2`) ||
		!strings.Contains(string(cur), `"i":3`) || strings.Count(string(one)+string(cur), "\n") != 2 {
		t.Fatalf("the moved file %q, the new one %q", one, cur)
	}
	if err := os.Rename(p, p+".2"); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := l.Reopen(); err != nil {
		t.Fatalf("Reopen after Close: %v", err)
	}
	if err := l.Write(map[string]any{"type": "t", "i": 4}); err == nil {
		t.Error("a Write after Close and Reopen wrote")
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Reopen after Close made a file: %v", err)
	}
}

// rotLines is the process log without the lines of Open and Close, which name the chain's place.
func rotLines(b *bytes.Buffer) string {
	var out strings.Builder
	for _, ln := range strings.SplitAfter(b.String(), "\n") {
		if !strings.Contains(ln, "audit: opened ") && !strings.Contains(ln, "audit: closed ") {
			out.WriteString(ln)
		}
	}
	return out.String()
}

// logTo sends the process log to a buffer until the test ends.
func logTo(t *testing.T) *bytes.Buffer {
	var b bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &b
}

// A rotation that cannot be made fails the write (#85): the line goes to no file, so a caller that must audit first
// refuses (503 audit_unavailable), and the next write tries again. A file gone from path, moved aside by a rotate
// whose open failed or removed by hand, is not moved again, so the old files keep their places. Only a shift that is
// made logs its line, and one past a file removed by hand drops nothing, so its line names no file.
func TestRotateFailClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	stderr := logTo(t)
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
	os.Remove(p + ".1") // a gap below path.2: the next shift moves nothing onto it, so it drops no file
	if err := write(6); err != nil {
		t.Fatal(err)
	}
	if read(p+".2") != one || !strings.Contains(read(p+".1"), `"i":5`) || !strings.Contains(read(p), `"i":6`) {
		t.Fatalf("with a gap: path.2 %q, path.1 %q, path %q", read(p+".2"), read(p+".1"), read(p))
	}
	// the shifts of writes 2, 4 and 6, none of which dropped a file; the failed one and the one with path gone made none
	if got := rotLines(stderr); strings.Count(got, "audit: rotated "+p+"\n") != 3 || strings.Count(got, "\n") != 3 {
		t.Fatalf("stderr: %q", got)
	}
}
