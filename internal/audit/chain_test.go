package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writeN writes n records to l, numbered from i.
func writeN(t *testing.T, l *Log, i, n int) {
	t.Helper()
	for j := range n {
		if err := l.Write(map[string]any{"type": "t", "i": i + j}); err != nil {
			t.Fatal(err)
		}
	}
}

// The records are hash-chained (#20), across the log's own rotation, a restart, a redacted line, and a Reopen after an
// outside rotator moved the file: Verify reads them all, oldest first, as one chain with no break. Files lists the
// log's own old files, the highest number first, then the log itself. A start on an empty file begins a new chain, and
// a Write that fails leaves the chain where it was.
func TestChain(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	logTo(t)
	l, err := Open(p, 1000, 20) // about 7 records a file
	if err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 0, 20)
	l.Close()
	if l, err = Open(p, 1000, 20); err != nil { // a restart goes on with the chain
		t.Fatal(err)
	}
	writeN(t, l, 20, 19)
	// a record that holds a forbidden value: its redacted line is in the chain
	l.Forbid("sk-test-<secret>-value")
	if err := l.Write(map[string]any{"type": "t", "x": "sk-test-<secret>-value"}); !errors.Is(err, ErrSecret) {
		t.Fatalf("a record with a forbidden value: %v", err)
	}
	files, err := Files(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(files)
	if err != nil || v.Records != 40 || v.First != 1 || v.Last != 40 || v.Files != len(files) || len(files) < 5 {
		t.Fatalf("own rotation and a restart: %+v, %v; want 40 records, seq 1 to 40, in the %d files", v, err, len(files))
	}
	// an outside rotator moves the file twice, with a Reopen after each
	moved := []string{}
	for k := range 2 {
		name := p + "-2026120" + strconv.Itoa(k+1) // logrotate's dateext names: apart from the log's own
		if err := os.Rename(p, name); err != nil {
			t.Fatal(err)
		}
		moved = append(moved, name)
		if err := l.Reopen(); err != nil {
			t.Fatal(err)
		}
		writeN(t, l, 40+3*k, 3)
	}
	l.Close()
	all := append(append(files[:len(files)-1:len(files)-1], moved...), p)
	if v, err := Verify(all); err != nil || v.Records != 46 || v.Last != 46 || v.LastHash != hashOf(t, p) {
		t.Fatalf("with two reopens: %+v, %v; want 46 records, and the hash of the last line", v, err)
	}
	// a start on an empty file begins a new chain at its first line, with seq 1 and the zero hash
	if err := os.Rename(p, p+"-20261203"); err != nil {
		t.Fatal(err)
	}
	if l, err = Open(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 100, 2)
	l.Close()
	all = append(append(all[:len(all)-1:len(all)-1], p+"-20261203"), p)
	if v, err := Verify(all); err != nil || v.Records != 48 || v.Restarts != 1 || v.First != 1 || v.Last != 2 {
		t.Fatalf("a start on an empty file: %+v, %v; want 48 records, one restart, ending at seq 2", v, err)
	}
	names := []string{}
	for _, f := range all {
		names = append(names, filepath.Base(f))
	}
	t.Logf("one chain of 48 records across %d files: %v", len(all), names)
	// a Write that fails, here at a rotation, leaves the chain where it was: the next record goes on from the last one
	q := filepath.Join(t.TempDir(), "audit.jsonl")
	if l, err = Open(q, 200, 2); err != nil { // a record a file
		t.Fatal(err)
	}
	writeN(t, l, 0, 2)
	if err := os.Mkdir(q+".2", 0o700); err != nil { // q.1 can't be renamed onto a directory
		t.Fatal(err)
	}
	if err := l.Write(map[string]any{"type": "t", "i": 2}); err == nil {
		t.Fatal("a rotation that failed: the write went through")
	}
	os.Remove(q + ".2")
	writeN(t, l, 3, 1)
	l.Close()
	if v, err := Verify([]string{q + ".2", q + ".1", q}); err != nil || v.Records != 3 || v.Last != 3 {
		t.Fatalf("after a failed rotation: %+v, %v; want 3 records, seq 1 to 3", v, err)
	}
	// and so does a write the file refuses, as on a full disk
	var fw failOnce
	l = New(&fw)
	writeN(t, l, 0, 1)
	fw.fail = true
	if err := l.Write(map[string]any{"type": "t", "i": 1}); err == nil {
		t.Fatal("a write the file refused went through")
	}
	writeN(t, l, 2, 1)
	if err := os.WriteFile(q, fw.b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := Verify([]string{q}); err != nil || v.Records != 2 || v.Last != 2 {
		t.Fatalf("after a write the file refused: %+v, %v; want 2 records, seq 1 to 2", v, err)
	}
}

// failOnce refuses the write after fail is set, writing nothing, then takes the rest.
type failOnce struct {
	b    bytes.Buffer
	fail bool
}

func (f *failOnce) Write(p []byte) (int, error) {
	if f.fail {
		f.fail = false
		return 0, errors.New("no space left on device")
	}
	return f.b.Write(p)
}

// hashOf is the hex SHA-256 of path's last line, without its newline.
func hashOf(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	return lineHash([]byte(lines[len(lines)-1]))
}

// Verify reports the first break (#20): a record edited, one removed, a file cut at a line's end while the log goes on
// writing it, a file cut inside a line, an old file removed, and records out of order. Each break names the file and
// the line where the chain stops holding, and no value of the line. Lines from before the chain, at its head, are
// counted and skipped; a record of the chain after them chains to the last of them.
func TestVerifyBreaks(t *testing.T) {
	logTo(t)
	// fresh is a log of n records in a dir of its own, without rotation, still open
	fresh := func(t *testing.T, n int) (string, *Log) {
		p := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := Open(p, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		writeN(t, l, 0, n)
		return p, l
	}
	lines := func(p string) []string {
		b, _ := os.ReadFile(p)
		return strings.SplitAfter(string(b), "\n")
	}
	for _, tc := range []struct {
		name, want string
		tamper     func(t *testing.T, p string, l *Log)
	}{
		{"an edit", "audit.jsonl:6: ", func(_ *testing.T, p string, _ *Log) {
			ls := lines(p)
			ls[4] = strings.Replace(ls[4], `"i":4`, `"i":5`, 1)
			os.WriteFile(p, []byte(strings.Join(ls, "")), 0o600)
		}},
		{"a deletion", "audit.jsonl:5: seq 6 after seq 4", func(_ *testing.T, p string, _ *Log) {
			ls := lines(p)
			os.WriteFile(p, []byte(strings.Join(append(ls[:4:4], ls[5:]...), "")), 0o600)
		}},
		{"a truncation at a line's end, then a record", "audit.jsonl:8: seq 11 after seq 7", func(t *testing.T, p string, l *Log) {
			ls := lines(p)
			os.Truncate(p, int64(len(strings.Join(ls[:7], ""))))
			writeN(t, l, 10, 1) // the gateway, still running, appends its next record
		}},
		{"a truncation inside a line", "audit.jsonl:10: cut short", func(_ *testing.T, p string, _ *Log) {
			st, _ := os.Stat(p)
			os.Truncate(p, st.Size()-20)
		}},
		{"two records swapped", "audit.jsonl:3: seq 4 after seq 2", func(_ *testing.T, p string, _ *Log) {
			ls := lines(p)
			ls[2], ls[3] = ls[3], ls[2]
			os.WriteFile(p, []byte(strings.Join(ls, "")), 0o600)
		}},
		{"a line that is no record", "audit.jsonl:4: not a record of the chain", func(_ *testing.T, p string, _ *Log) {
			ls := lines(p)
			ls[3] = "{\"type\":\"t\"}\n"
			os.WriteFile(p, []byte(strings.Join(ls, "")), 0o600)
		}},
		{"a new chain inside a file", "audit.jsonl:6: seq 1 after seq 5", func(_ *testing.T, p string, _ *Log) {
			ls := lines(p)
			ls[5] = `{"prev":"` + zeroHash + `","seq":1,"type":"t"}` + "\n" // only a file's first line may start a chain
			os.WriteFile(p, []byte(strings.Join(ls[:6], "")), 0o600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, l := fresh(t, 10)
			if _, err := Verify([]string{p}); err != nil {
				t.Fatalf("before the change: %v", err)
			}
			tc.tamper(t, p, l)
			l.Close()
			_, err := Verify([]string{p})
			if err == nil || !strings.HasPrefix(err.Error(), p[:len(p)-len("audit.jsonl")]+tc.want) {
				t.Fatalf("Verify: %v, want a break at %s", err, tc.want)
			}
			if strings.Contains(err.Error(), `"type"`) {
				t.Errorf("the break quotes the line: %v", err)
			}
			t.Log(strings.TrimPrefix(err.Error(), filepath.Dir(p)+"/"))
		})
	}
	// an old file of the log's own rotation removed: Files names the gap, and Verify of what is left breaks there
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p, 1000, 20)
	if err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 0, 40)
	l.Close()
	if err := os.Remove(p + ".2"); err != nil {
		t.Fatal(err)
	}
	if _, err := Files(p); err == nil || !strings.Contains(err.Error(), "audit.jsonl.2 is missing") {
		t.Errorf("Files with .2 removed: %v", err)
	}
	files := []string{}
	for i := 6; i >= 1; i-- {
		if _, err := os.Stat(p + "." + strconv.Itoa(i)); err == nil {
			files = append(files, p+"."+strconv.Itoa(i))
		}
	}
	if _, err := Verify(append(files, p)); err == nil || !strings.Contains(err.Error(), "audit.jsonl.1:1: seq") {
		t.Errorf("Verify with .2 removed: %v, want a break at the first line of .1", err)
	}
	// lines from before the chain, then a restart that appends to them: skipped and counted
	p = filepath.Join(t.TempDir(), "audit.jsonl")
	old := "{\"type\":\"start\"}\n{\"type\":\"stop\"}\n"
	os.WriteFile(p, []byte(old), 0o600)
	if l, err = Open(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 0, 3)
	l.Close()
	if v, err := Verify([]string{p}); err != nil || v.Unchained != 2 || v.Records != 3 || v.First != 1 {
		t.Errorf("two lines from before the chain: %+v, %v", v, err)
	}
	b, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(b, []byte(`"stop"`), []byte(`"stoq"`), 1), 0o600)
	if _, err := Verify([]string{p}); err == nil || !strings.Contains(err.Error(), "audit.jsonl:3: ") {
		t.Errorf("the line before the chain changed: %v, want a break at the chain's first record", err)
	}
}
