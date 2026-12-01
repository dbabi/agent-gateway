// Package docs holds no code. Its test checks docs/THREAT-MODEL.md against the repo (#23).
package docs

import (
	"bytes"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	reName = regexp.MustCompile(`\b(?:Test|Fuzz|Benchmark)[A-Z]\w*`)
	reLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
)

// TestThreatModel: every test the threat model names is declared in one package of this repo, and the wiki's Testing
// page names it too; every file it links is there; and SECURITY.md, README.md and the wiki's Security Model link it
// (#23). A test renamed, removed or commented out fails here until the threat model names the test that proves that
// mitigation now, and so does a second package's test of the same name, which would stand in for either one.
func TestThreatModel(t *testing.T) {
	doc, err := os.ReadFile("THREAT-MODEL.md")
	if err != nil {
		t.Fatal(err)
	}
	tests, err := declared("..")
	if err != nil {
		t.Fatal(err)
	}
	testingPage, err := os.ReadFile("wiki/Testing.md")
	if err != nil {
		t.Fatal(err)
	}
	names := reName.FindAllString(string(doc), -1)
	if len(names) == 0 {
		t.Fatal("THREAT-MODEL.md names no test")
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		switch dirs := tests[n]; {
		case len(dirs) == 0:
			t.Errorf("THREAT-MODEL.md names %s, which no _test.go file declares", n)
		case len(dirs) > 1:
			t.Errorf("THREAT-MODEL.md names %s, which %s each declare: give each its own name", n, strings.Join(dirs, " and "))
		}
		if !bytes.Contains(testingPage, []byte("`"+n+"`")) {
			t.Errorf("THREAT-MODEL.md names %s, which wiki/Testing.md does not", n)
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

// declared maps each function that a _test.go file under root declares, read as Go, so a test in a comment counts for
// nothing, to the dirs that declare it. A file counts if this platform or Linux, where CI runs, builds it: so
// TestPeerUID counts everywhere, and a file that no platform builds, such as one with //go:build ignore, counts
// nowhere. As go test does, it skips testdata and every dir whose name starts with . or _ (.git, and the main
// checkout's .claude worktrees).
func declared(root string) (map[string][]string, error) {
	linux := build.Default
	linux.GOOS = "linux"
	tests := map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && p != root && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_")):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(p, "_test.go"):
			return nil
		}
		dir, name := filepath.Dir(p), filepath.Base(p)
		ok, err := build.Default.MatchFile(dir, name)
		if err == nil && !ok {
			ok, err = linux.MatchFile(dir, name)
		}
		if err != nil || !ok {
			return err
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, dir)
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && !slices.Contains(tests[fn.Name.Name], rel) {
				tests[fn.Name.Name] = append(tests[fn.Name.Name], rel)
			}
		}
		return nil
	})
	return tests, err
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
