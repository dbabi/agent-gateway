package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dbabi/agent-gateway/internal/audit"
)

// agent-gateway audit verify (#20): given the log's path, it reads the log's own old files first and reports ok, with
// the records, the files and the last record's hash; given files, it reads those, in that order. A break fails the
// command, naming the file and the line, and nothing of the line.
func TestAuditVerify(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(p, 1<<10, 9)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 30 {
		if err := l.Write(map[string]any{"type": "llm", "i": i}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	var out bytes.Buffer
	if err := run([]string{"audit", "verify", p}, &out); err != nil || !strings.HasPrefix(out.String(), "audit verify: ok: 30 records in ") {
		t.Fatalf("audit verify of the log: %v, %q", err, out.String())
	}
	t.Logf("%s", out.String())
	files, err := audit.Files(p)
	if err != nil || len(files) < 3 {
		t.Fatalf("Files: %v %v", files, err)
	}
	out.Reset()
	if err := run(append([]string{"audit", "verify"}, files[1:]...), &out); err != nil || !strings.Contains(out.String(), "ok: ") {
		t.Fatalf("audit verify of all but the oldest file: %v, %q", err, out.String())
	}
	b, _ := os.ReadFile(files[1])
	os.WriteFile(files[1], bytes.Replace(b, []byte(`"type":"llm"`), []byte(`"type":"llx"`), 1), 0o600)
	err = run([]string{"audit", "verify", p}, io.Discard)
	if err == nil || !strings.HasPrefix(err.Error(), "audit verify: "+files[1]+":2: ") || strings.Contains(err.Error(), "llx") {
		t.Fatalf("audit verify after an edit of %s's first line: %v", filepath.Base(files[1]), err)
	}
	t.Logf("%v", err)
	for _, args := range [][]string{{"audit"}, {"audit", "verify"}, {"audit", "check", p}, {"audit", "verify", p + ".none"}} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}
