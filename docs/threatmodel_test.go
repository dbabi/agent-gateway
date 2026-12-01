// Package docs holds no code. Its test checks docs/THREAT-MODEL.md against the repo (#23).
package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	reFunc = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz|Benchmark)[A-Z]\w*)\(`)
	reName = regexp.MustCompile(`\b(?:Test|Fuzz|Benchmark)[A-Z]\w*`)
	reLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
)

// TestThreatModel: every test the threat model names is a test in this repo, every file it links is there, and
// SECURITY.md, README.md and the wiki's Security Model link it (#23). A test renamed or removed fails here until the
// threat model names the test that proves that mitigation now.
func TestThreatModel(t *testing.T) {
	doc, err := os.ReadFile("THREAT-MODEL.md")
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{}
	err = filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && p != ".." && strings.HasPrefix(d.Name(), "."): // .git, and the main checkout's .claude worktrees
			return filepath.SkipDir
		case strings.HasSuffix(p, "_test.go"):
			b, err := os.ReadFile(p)
			for _, m := range reFunc.FindAllSubmatch(b, -1) {
				tests[string(m[1])] = true
			}
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	names := reName.FindAllString(string(doc), -1)
	if len(names) == 0 {
		t.Fatal("THREAT-MODEL.md names no test")
	}
	for _, n := range names {
		if !tests[n] {
			t.Errorf("THREAT-MODEL.md names %s, which no _test.go file defines", n)
		}
	}
	for _, target := range links(doc) {
		if _, err := os.Stat(target); err != nil {
			t.Errorf("THREAT-MODEL.md links %s: %v", target, err)
		}
	}
	self, _ := os.Stat("THREAT-MODEL.md")
	for _, f := range []string{"../SECURITY.md", "../README.md", "wiki/Security-Model.md"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		linked := false
		for _, target := range links(b) {
			st, err := os.Stat(filepath.Join(filepath.Dir(f), target))
			linked = linked || err == nil && os.SameFile(st, self)
		}
		if !linked {
			t.Errorf("%s has no link to docs/THREAT-MODEL.md", f)
		}
	}
}

// links are the relative link targets in a markdown file, without their anchors.
func links(md []byte) []string {
	var out []string
	for _, m := range reLink.FindAllSubmatch(md, -1) {
		target, _, _ := strings.Cut(string(m[1]), "#")
		if target != "" && !strings.Contains(target, ":") {
			out = append(out, target)
		}
	}
	return out
}
