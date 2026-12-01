package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	// and so does a write the file refuses whole, as a disk already full does; a write cut short is TestChainShortWrite's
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

// A write that the file takes only in part leaves no piece of its line there (#20): a full disk (ENOSPC), a quota
// (EDQUOT) or the file size limit (EFBIG) takes the bytes it has room for, then fails the write. The next record starts
// a line of its own, and the chain goes on with no break. So does a start on a file that ends inside a line, as a
// crash or a cut that failed leaves one: the first Write cuts those bytes off.
func TestChainShortWrite(t *testing.T) {
	stderr := logTo(t)
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 0, 3)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// the file size limit lets 40 bytes of the next line in; write(2) then fails with EFBIG (Go ignores SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) })
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(st.Size() + 40), Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	werr := l.Write(map[string]any{"type": "t", "i": 3})
	syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
	if !errors.Is(werr, syscall.EFBIG) {
		t.Fatalf("a write past the file size limit: %v, want EFBIG", werr)
	}
	if now, _ := os.Stat(p); now.Size() != st.Size() {
		t.Errorf("after the write cut short, the file has %d bytes, %d before it", now.Size(), st.Size())
	}
	writeN(t, l, 4, 2)
	l.Close()
	if v, err := Verify([]string{p}); err != nil || v.Records != 5 || v.Last != 5 {
		t.Fatalf("after a write cut short: %+v, %v; want 5 records, seq 1 to 5", v, err)
	}
	// a start on a file that ends inside a line
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"i":5,"prev":"`)
	f.Close()
	if l, err = Open(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 6, 2)
	l.Close()
	if v, err := Verify([]string{p}); err != nil || v.Records != 7 || v.Last != 7 {
		t.Fatalf("a start on a file that ends inside a line: %+v, %v; want 7 records, seq 1 to 7", v, err)
	}
	if got := strings.Count(stderr.String(), "audit: cut 40 bytes off the end of "+p) +
		strings.Count(stderr.String(), "audit: cut 15 bytes off the end of "+p); got != 2 {
		t.Errorf("stderr names %d of the 2 cuts: %q", got, stderr)
	}
	// the same start, but the file is moved and reopened before any Write: the bytes come off the moved file
	torn := func() {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(`{"i":8,"prev":"`)
		f.Close()
	}
	torn()
	if l, err = Open(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+"-20261201"); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 8, 1)
	l.Close()
	if v, err := Verify([]string{p + "-20261201", p}); err != nil || v.Records != 8 {
		t.Fatalf("a start on a file that ends inside a line, then a move and a reopen: %+v, %v; want 8 records", v, err)
	}
	// and if someone else empties the file before the first Write, there are no bytes left to cut
	torn()
	if l, err = Open(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	os.Truncate(p, 0)
	writeN(t, l, 9, 1)
	l.Close()
}

// With the log's own rotation and another tool's, such as logrotate with dateext and a SIGHUP after each move, the
// other tool's files sit among the log's own in time, and their names do not say where (#20). Files then refuses,
// naming such a file, where it once listed the log's own files alone, whose gap Verify took for a removed record. The
// files named oldest first verify as one chain.
func TestFilesOtherTool(t *testing.T) {
	logTo(t)
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p, 1000, 5) // about 7 records a file
	if err != nil {
		t.Fatal(err)
	}
	writeN(t, l, 0, 10) // the log's own rotation: .1, then the log
	// logrotate, with dateext
	if err := os.Rename(p, p+"-20261201"); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(); err != nil { // and its SIGHUP
		t.Fatal(err)
	}
	writeN(t, l, 10, 10) // the log's own rotation again: .1 becomes .2
	l.Close()
	if _, err := Files(p); err == nil || !strings.Contains(err.Error(), "audit.jsonl-20261201 is another tool's old file") {
		t.Fatalf("Files next to another tool's file: %v", err)
	}
	if v, err := Verify([]string{p + ".2", p + "-20261201", p + ".1", p}); err != nil || v.Records != 20 {
		t.Fatalf("the files named oldest first: %+v, %v; want 20 records", v, err)
	}
	// with no old file of its own, the log is newer than the other tool's files, and Files lists it alone, as before
	q := filepath.Join(t.TempDir(), "audit.jsonl")
	os.WriteFile(q+"-20261201", nil, 0o600)
	os.WriteFile(q, nil, 0o600)
	if files, err := Files(q); err != nil || len(files) != 1 {
		t.Fatalf("Files with another tool's file and none of the log's own: %v %v, want the log alone", files, err)
	}
}

// A start goes on from the file as it finds it, so a cut at a line's end, an edit of the last record, or the current
// file emptied, while the log is closed, leave Verify no break (#20). Close and Open log the chain's place, outside the
// files: after a clean stop, the start's place is the stop's, and after each of those changes it is not.
func TestChainPlaceAcrossRestart(t *testing.T) {
	// places is the seq and sha256 that each Open and Close line in stderr names, in order, with "opened" or "closed"
	places := func(stderr *bytes.Buffer, p string) []string {
		var out []string
		for _, ln := range strings.Split(stderr.String(), "\n") {
			for _, what := range []string{"opened", "closed"} {
				if _, at, ok := strings.Cut(ln, "audit: "+what+" "+p+" at "); ok {
					out = append(out, what+" at "+at)
				}
			}
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		change func(p string, ls []string)
	}{
		{"none", func(string, []string) {}},
		{"a cut at a line's end", func(p string, ls []string) { os.Truncate(p, int64(len(ls[0]))) }},
		{"an edit of the last record", func(p string, ls []string) {
			ls[len(ls)-1] = strings.Replace(ls[len(ls)-1], `"i":`, `"i":1`, 1)
			os.WriteFile(p, []byte(strings.Join(ls, "")), 0o600)
		}},
		{"the current file emptied", func(p string, _ []string) { os.Truncate(p, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderr := logTo(t)
			p := filepath.Join(t.TempDir(), "audit.jsonl")
			l, err := Open(p, 1000, 5)
			if err != nil {
				t.Fatal(err)
			}
			writeN(t, l, 0, 10) // 7 records in .1, and 3 in the log
			l.Close()
			last := hashOf(t, p)
			b, _ := os.ReadFile(p)
			ls := strings.SplitAfter(string(b), "\n")
			tc.change(p, ls[:len(ls)-1]) // each line with its newline
			if l, err = Open(p, 1000, 5); err != nil {
				t.Fatal(err)
			}
			writeN(t, l, 10, 2)
			l.Close()
			files, _ := Files(p)
			if _, err := Verify(files); err != nil {
				t.Fatalf("Verify: %v; the change was meant to leave no break", err)
			}
			got := places(stderr, p)
			if len(got) != 4 || got[0] != "opened at seq 0, sha256 "+zeroHash || got[1] != "closed at seq 10, sha256 "+last {
				t.Fatalf("stderr's places: %q", got)
			}
			stop, start := strings.TrimPrefix(got[1], "closed "), strings.TrimPrefix(got[2], "opened ")
			if (start == stop) != (tc.name == "none") {
				t.Errorf("the place the stop logged, %s, and the start's after %s, %s", stop, tc.name, start)
			}
			t.Logf("stopped %s; started %s", stop, start)
		})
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
