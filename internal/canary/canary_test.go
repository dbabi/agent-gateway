package canary

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Adapted from agentbox internal/canary/canary_test.go (Apache-2.0, same owner).

func TestMint(t *testing.T) {
	c := Mint()
	if !Valid(c) || len(c) != MintLen || !strings.HasPrefix(c, Prefix) {
		t.Fatalf("minted %q fails Valid", c)
	}
	if a, b := Mint(), Mint(); a == b {
		t.Fatal("two mints gave the same canary")
	}
	for _, bad := range []string{"", "short", strings.Repeat("a", MinLen-1), strings.Repeat("a", MaxLen+1),
		strings.Replace(c, c[20:21], "!", 1), c[:30] + " " + c[31:]} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
	for _, good := range []string{strings.Repeat("a", MinLen), "ghp_" + strings.Repeat("Z9", 18), c} {
		if !Valid(good) {
			t.Errorf("Valid(%q) = false", good)
		}
	}
}

func TestSet(t *testing.T) {
	a, b := Mint(), "ghp_"+strings.Repeat("Q7", 18)
	s := NewSet([]string{"key", "canaries[0]", "bad"}, []string{a, b, "short"})
	if len(s.hits) != 2 {
		t.Fatalf("%d scanners, want 2: an invalid value scans nothing", len(s.hits))
	}
	s.Write([]byte("nothing here"))
	if h := s.Hit(); h != "" {
		t.Fatalf("hit %q on clean data", h)
	}
	s.Write([]byte("x " + b[:10]))
	s.Write([]byte(b[10:] + " y"))
	if h := s.Hit(); h != "canaries[0]" {
		t.Fatalf("hit %q, want canaries[0]", h)
	}
	if h := NewSet(nil, nil).Hit(); h != "" {
		t.Fatalf("empty set hit %q", h)
	}
}

func wrap(s string, n int) string {
	var b strings.Builder
	for i := 0; i < len(s); i += n {
		b.WriteString(s[i:min(i+n, len(s))] + "\n")
	}
	return b.String()
}

func TestScanForms(t *testing.T) {
	c := Mint()
	raw := []byte(c)
	netrc := "machine github.com\n  login x-access-token\n  password " + c + "\n"
	h := hex.EncodeToString(raw)
	var oxs []string
	for _, b := range raw {
		oxs = append(oxs, fmt.Sprintf("0x%02X", b))
	}
	split := c[:50] + "\n" + c[50:] + "\n"
	hits := map[string]string{
		"raw":                   "token = " + c + "\n",
		"in json":               `{"GITHUB_TOKEN":"` + c + `"}`,
		"split across 2 lines":  c[:50] + "\n" + c[50:] + "\n",
		"split, indented":       "a = '" + c[:40] + "'\n    '" + c[40:] + "'\n",
		"quoted pieces with +":  `k = "` + c[:30] + `" + "` + c[30:70] + `" + "` + c[70:] + `"`,
		"base64 alone":          base64.StdEncoding.EncodeToString(raw),
		"base64 url, raw":       base64.RawURLEncoding.EncodeToString(raw),
		"base64 of netrc":       base64.StdEncoding.EncodeToString([]byte(netrc)),
		"base64 of netrc, +1":   base64.StdEncoding.EncodeToString([]byte("x" + netrc)),
		"base64 of netrc, +2":   base64.StdEncoding.EncodeToString([]byte("xy" + netrc)),
		"base64 url of netrc+1": base64.URLEncoding.EncodeToString([]byte("#" + netrc)),
		"base64 wrapped at 76":  wrap(base64.StdEncoding.EncodeToString([]byte("prefix "+netrc)), 76),
		"hex":                   "x=" + h + ";",
		"hex upper":             strings.ToUpper(h),
		"hex 0x, commas":        strings.Join(oxs, ", "),
		`hex \x escapes`:        `"\x` + hexEscapes(raw) + `"`,
		"hex with spaces":       spaced(h),
		// a tool's output puts letters and digits between the pieces: line numbers, or a dump's offsets and hex
		"cat -n, split":           catN(split),
		"cat -n in a tool result": `{"content":"` + catN(split) + `"}`,
		"Read tool, split":        "     1→" + c[:50] + "\n     2→" + c[50:] + "\n",
		"grep -n, split":          "1:" + c[:50] + "\n2:" + c[50:] + "\n",
		"grep -n -A1, split":      "1:" + c[:50] + "\n2-" + c[50:] + "\n",
		"grep -n -A2, 3 pieces":   "1:" + c[:30] + "\n2-" + c[30:60] + "\n3-" + c[60:] + "\n",
		"xxd":                     xxd([]byte(netrc)),
		"xxd, split":              xxd([]byte(split)),
		"xxd in a tool result":    `{"content":"` + xxd(raw) + `"}`,
		"xxd, then spaces":        xxd([]byte(strings.Repeat("x", 10) + c + "  \n")),
		"xxd -e, then spaces":     xxdE([]byte(strings.Repeat("x", 10)+c+"  \n"), 4),
		"hexdump -C":              hexdumpC([]byte(netrc)),
		"hexdump -C, split":       hexdumpC([]byte(split)),
		"hexdump -C, tool result": `{"content":"` + hexdumpC(raw) + `"}`,
	}
	// xxd -e right-aligns a short last group: each size of it, in groups of 4 and 8 bytes
	for pad := range 16 {
		for _, g := range []int{4, 8} {
			hits[fmt.Sprintf("xxd -e -g%d, %d+", g, pad)] = xxdE([]byte(strings.Repeat("x", pad)+"\npassword "+c+"\n"), g)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(hits)) {
		if !Scan([]byte(hits[name]), c) {
			t.Errorf("%s: missed", name)
		}
	}
	misses := map[string]string{
		"empty":            "",
		"other text":       "a commit that names sk-ant- and api03 but holds no key",
		"other canary":     Mint(), // another task's canary is not this one
		"prefix only":      Prefix + "AAAA",
		"half":             c[:MintLen/2],
		"all but one":      c[:MintLen-1],
		"base64 of a half": base64.StdEncoding.EncodeToString(raw[:MintLen/2]),
		// only digits at a line's start are a line number, and only a dump line's text column is its text
		"split by a word at a line's start": c[:50] + "\nx\t" + c[50:],
		"split by a number in a line":       c[:50] + " 7\t" + c[50:],
		"split by a hex word":               c[:50] + " cafe " + c[50:],
	}
	for name, data := range misses {
		if Scan([]byte(data), c) {
			t.Errorf("%s: false hit", name)
		}
	}
	if Scan([]byte(c), "") || Scan([]byte(c), "x") || New("x") != nil || New("x").Hit() {
		t.Fatal("an invalid canary matched")
	}
}

func hexEscapes(b []byte) string {
	var s strings.Builder
	for i, x := range b {
		if i > 0 {
			s.WriteString(`\x`)
		}
		fmt.Fprintf(&s, "%02x", x)
	}
	return s.String()
}

func spaced(h string) string {
	var s strings.Builder
	for i := 0; i < len(h); i += 2 {
		s.WriteString(h[i:i+2] + " ")
	}
	return s.String()
}

// catN numbers lines as cat -n does: the number right-aligned in 6 columns, then a tab.
func catN(s string) string {
	var b strings.Builder
	for i, l := range strings.SplitAfter(s, "\n") {
		if l != "" {
			fmt.Fprintf(&b, "%6d\t%s", i+1, l)
		}
	}
	return b.String()
}

// xxd and hexdumpC dump b as those tools do: an offset, 16 bytes in hex, then the same bytes as text.
func xxd(b []byte) string {
	var s strings.Builder
	for o := 0; o < len(b); o += 16 {
		row := b[o:min(o+16, len(b))]
		hx := ""
		for i := 0; i < len(row); i += 2 {
			hx += fmt.Sprintf(" %x", row[i:min(i+2, len(row))])
		}
		fmt.Fprintf(&s, "%08x:%-40s  %s\n", o, hx, printable(row))
	}
	return s.String()
}

// xxdE dumps b as xxd -e -g g does: each group little-endian, and a short last group right-aligned in its place.
func xxdE(b []byte, g int) string {
	var s strings.Builder
	for o := 0; o < len(b); o += 16 {
		row := b[o:min(o+16, len(b))]
		hx := ""
		for i := 0; i < 16; i += g {
			grp := ""
			for j := min(i+g, len(row)) - 1; j >= i; j-- {
				grp += fmt.Sprintf("%02x", row[j])
			}
			hx += fmt.Sprintf(" %*s", 2*g, grp)
		}
		fmt.Fprintf(&s, "%08x:%s  %s\n", o, hx, printable(row))
	}
	return s.String()
}

// piped is a tool result after the tool call that made it, on one line as a JSON body decodes: a description of pad
// bytes sits between the command's '|' and the result.
func piped(pad int, out string) string {
	return `{"type":"tool_use","name":"Bash","input":{"command":"printenv TOKEN | dump","description":"` +
		strings.Repeat("d", pad) + `"}}]},{"role":"user","content":[{"type":"tool_result","content":"` + out + `"}]}`
}

func hexdumpC(b []byte) string {
	var s strings.Builder
	for o := 0; o < len(b); o += 16 {
		row := b[o:min(o+16, len(b))]
		fmt.Fprintf(&s, "%08x ", o)
		for i := range 16 {
			if i == 8 {
				s.WriteString(" ")
			}
			if i < len(row) {
				fmt.Fprintf(&s, " %02x", row[i])
			} else {
				s.WriteString("   ")
			}
		}
		fmt.Fprintf(&s, "  |%s|\n", printable(row))
	}
	fmt.Fprintf(&s, "%08x\n", len(b))
	return s.String()
}

func printable(b []byte) string {
	t := []byte(string(b))
	for i, x := range t {
		if x < ' ' || x > '~' {
			t[i] = '.'
		}
	}
	return string(t)
}

// The tools an agent shows a file with, run on files that hold a canary on a line of its own or split across lines:
// each output hits. A dump also hits after a piped command on its first line, and xxd -e at each size of its short
// last group. A tool that is not installed is skipped.
func TestScanTools(t *testing.T) {
	c := Mint()
	dir := t.TempDir()
	files := map[string]string{
		"netrc":  "machine github.com\n  login x-access-token\n  password " + c + "\n",
		"split":  c[:50] + "\n" + c[50:] + "\n",
		"split3": c[:30] + "\n" + c[30:60] + "\n" + c[60:] + "\n",
		"spaces": strings.Repeat("x", 10) + c + "  \n",
	}
	for pad := range 16 {
		files[fmt.Sprintf("pad%d", pad)] = strings.Repeat("x", pad) + "\npassword " + c + "\n"
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tools := map[bool][][]string{
		false: {{"cat", "-n"}, {"nl"}, {"grep", "-n", ""}, {"grep", "-n", "-A2", "api03"}, {"grep", "-n", "-C2", "api03"},
			{"rg", "-n", "-A2", "api03"}, {"rg", "-n", "-C2", "api03"}},
		true: {{"xxd"}, {"xxd", "-g1"}, {"xxd", "-c64"}, {"xxd", "-e"}, {"xxd", "-e", "-g8"}, {"hexdump", "-C"}},
	}
	for _, dump := range []bool{false, true} {
		for _, tool := range tools[dump] {
			for _, name := range slices.Sorted(maps.Keys(files)) {
				sizes := strings.HasPrefix(name, "pad") || name == "spaces" // they matter only to a dump
				if sizes && !dump {
					continue
				}
				t.Run(strings.Join(tool, " ")+" "+name, func(t *testing.T) {
					t.Parallel()
					if _, err := exec.LookPath(tool[0]); err != nil {
						t.Skip(err)
					}
					out, err := exec.Command(tool[0], append(tool[1:], filepath.Join(dir, name))...).Output()
					if err != nil {
						t.Fatal(err)
					}
					if !Scan(out, c) {
						t.Error("missed")
					}
					for pad := 0; dump && !sizes && pad <= maxText+16; pad++ {
						if !Scan([]byte(piped(pad, string(out))), c) {
							t.Errorf("after a piped command, %d bytes from its '|': missed", pad)
						}
					}
				})
			}
		}
	}
}

// A '|' earlier on a dump's first line, such as a piped command in the tool call before the tool result, opens a text
// column there. Wherever that column ends, the dump's own first line still counts.
func TestScanAfterPipe(t *testing.T) {
	c := Mint()
	dumps := map[string]string{
		"xxd":        xxd([]byte(c + "\n")),
		"xxd -e":     xxdE([]byte(c+"\n"), 4),
		"hexdump -C": hexdumpC([]byte(c + "\n")),
	}
	for _, name := range slices.Sorted(maps.Keys(dumps)) {
		for pad := 0; pad <= maxText+16; pad++ {
			if !Scan([]byte(piped(pad, dumps[name])), c) {
				t.Errorf("%s, %d bytes from the '|': missed", name, pad)
			}
		}
	}
}

// A large object is written in pieces: a canary cut at any point between two writes is still found, even its hex with
// a 0x before the last digit, cut between the 0 and the x.
func TestScanStream(t *testing.T) {
	c := Mint()
	split := c[:50] + "\n" + c[50:] + "\n"
	h := hex.EncodeToString([]byte(c))
	for k, data := range []string{"pad " + c + " pad", base64.StdEncoding.EncodeToString([]byte("pad " + c)), "0x" + hex.EncodeToString([]byte(c)),
		catN(split), `{"content":"` + catN(split) + `"}`, "1:" + c[:50] + "\n2-" + c[50:] + "\n", xxd([]byte(split)),
		xxdE([]byte(split), 4), xxdE([]byte("x"+split), 8), piped(100, xxd([]byte(split))), hexdumpC([]byte(split)),
		h[:len(h)-1] + "0x" + h[len(h)-1:]} {
		for cut := 0; cut <= len(data); cut++ {
			s := New(c)
			s.Write([]byte(data[:cut]))
			s.Write([]byte(data[cut:]))
			if !s.Hit() {
				t.Fatalf("form %d, cut at %d: missed", k, cut)
			}
		}
		s := New(c)
		for i := range len(data) {
			s.Write([]byte{data[i]})
		}
		if !s.Hit() {
			t.Fatalf("form %d, one byte per write: missed", k)
		}
	}
}

// Reset forgets the hit, the tails and the place in the line: after it, a canary's second half alone is no hit, and
// a whole one is.
func TestScanReset(t *testing.T) {
	c := Mint()
	s := New(c)
	s.Write([]byte(c))
	s.Reset()
	s.Write([]byte(c[:50]))
	s.Reset()
	if s.Write([]byte(c[50:])); s.Hit() {
		t.Fatal("a hit, or the first half, outlived Reset")
	}
	s.Reset()
	if s.Write([]byte("0x" + hex.EncodeToString([]byte(c)))); !s.Hit() {
		t.Fatal("missed after Reset")
	}
	// digits at a line's start could be a line number, which the numbered view would drop from its tail: after Reset
	// that tail is empty, so the digits must be forgotten too
	s.Reset()
	s.Write([]byte("\n12"))
	s.Reset()
	if s.Write([]byte(":" + c)); !s.Hit() {
		t.Fatal("missed after Reset in a line number")
	}
	// a JSON body, which has no line break, can end in a text column that a '|' opened: after Reset the dump view is in
	// none, so a canary's first piece on the next form's first line is no dump text, and joins no xxd text column after
	// it (a fresh scanner finds no canary here)
	s.Reset()
	s.Write([]byte(`{"a":"x | y"}`))
	s.Reset()
	if s.Write([]byte(c[:40] + "\n" + xxd([]byte(c[40:])))); s.Hit() {
		t.Fatal("a text column outlived Reset")
	}
}

// One large write is scanned in pieces (a model request body is up to 32 MiB): a canary across a piece boundary, in
// each form, is still found.
func TestScanLarge(t *testing.T) {
	c := Mint()
	for _, form := range []string{c, base64.StdEncoding.EncodeToString([]byte("p" + c)), "0x" + hex.EncodeToString([]byte(c))} {
		for _, at := range []int{piece - 1 - len(form)/2, 3*piece - 7} {
			data := append(bytes.Repeat([]byte{' '}, at), form...)
			data = append(data, bytes.Repeat([]byte{' '}, piece)...)
			if !Scan(data, c) {
				t.Fatalf("%q at %d of %d: missed", form[:8], at, len(data))
			}
		}
	}
	// hex with a 0x before its last digit, the 0 a piece's last byte: an agent picks that offset in a request body, and
	// the hex view drops the 0 from its tail at the x
	h := hex.EncodeToString([]byte(c))
	if data := append(bytes.Repeat([]byte{' '}, piece-len(h)), h[:len(h)-1]+"0x"+h[len(h)-1:]...); !Scan(data, c) {
		t.Fatal("hex with a 0x before its last digit, a piece cut between the 0 and the x: missed")
	}
	if Scan(bytes.Repeat([]byte("x"), 5*piece), c) {
		t.Fatal("a hit in a large clean write")
	}
	// a '|' in a JSON body, which has no line breaks, starts one text column, not the rest of the body
	if h, _ := (&line{}).dumps(nil, []byte(`{"a":"x | y `+strings.Repeat("z", piece)+`"}`)); len(h) > maxText {
		t.Fatalf("the dump view kept %d bytes after one '|'", len(h))
	}
}

func FuzzScan(f *testing.F) {
	c := "sk-ant-" + "api03-" + strings.Repeat("a1_-", 23) + "bAA"
	f.Add([]byte(c), 3)
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte(c))), 17)
	f.Add([]byte(catN(c[:40]+"\n"+c[40:]+"\n")), 51)
	f.Add([]byte(`{"content":"`+catN(c[:40]+"\n"+c[40:]+"\n")+`"}`), 30)
	f.Add([]byte(xxd([]byte(c))), 60)
	f.Add([]byte("1:"+c[:40]+"\n2-"+c[40:]+"\n"), 44)
	f.Add([]byte(xxdE([]byte(c[:40]+"\n"+c[40:]+"\n"), 4)), 470)
	f.Add([]byte(piped(90, xxd([]byte(c)))), 170)
	f.Fuzz(func(t *testing.T, data []byte, cut int) {
		// a split write finds exactly what one write finds
		want := Scan(data, c)
		if cut < 0 || cut > len(data) {
			cut = len(data) / 2
		}
		s := New(c)
		s.Write(data[:cut])
		s.Write(data[cut:])
		if s.Hit() != want {
			t.Fatalf("split at %d: %v, whole: %v", cut, s.Hit(), want)
		}
		// write skips the numbered view where it keeps what the raw view keeps: that loses nothing a full pass finds
		if h := numbered(nil, data, &line{}); !want && bytes.Contains(h, []byte(c)) {
			t.Fatal("a full numbered pass finds it, Scan does not")
		}
	})
}

// BenchmarkScan is one scanner over 1 MiB of each kind of text: prose; lines numbered as the Read tool numbers them,
// where the numbered view runs a pass of its own; such lines that each hold a '|' as well, as the Read tool shows a
// markdown table, where the dump view keeps the rest of each line too; and a JSON body, which has no line breaks,
// with a '|' near its start.
func BenchmarkScan(b *testing.B) {
	c := Mint()
	for _, kind := range []string{"prose", "numbered", "numbered table", "json"} {
		var s strings.Builder
		if kind == "json" {
			s.WriteString(`{"system":"a | b","messages":[`)
		}
		for i := 1; s.Len() < 1<<20; i++ {
			switch kind {
			case "prose":
				fmt.Fprintf(&s, "word word word word word word word word word word %d\n", i)
			case "numbered":
				fmt.Fprintf(&s, "%6d→lorem ipsum dolor sit amet, consectetur adipiscing %d\n", i, i)
			case "numbered table":
				fmt.Fprintf(&s, "%6d→| name %d | value %d | note: some text here |\n", i, i, i)
			case "json":
				fmt.Fprintf(&s, `{"role":"user","content":"lorem ipsum dolor sit amet, consectetur %d\n"},`, i)
			}
		}
		data := []byte(s.String())
		b.Run(strings.ReplaceAll(kind, " ", "-"), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if Scan(data, c) {
					b.Fatal("hit")
				}
			}
		})
	}
}
