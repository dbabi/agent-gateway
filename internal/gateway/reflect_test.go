package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"
)

// From agentbox internal/keys/reflect_test.go (Apache-2.0, same owner).

const fakeKey = "sk-ant-api03-GATEfakeKEY0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-0123456789AA"

// feedAll runs b through a fresh matcher in chunks of n bytes: what passed, and whether it found the key.
func feedAll(key string, b []byte, n int) ([]byte, bool) {
	m := newMatcher(key)
	var out []byte
	for i := 0; i < len(b); i += n {
		o, found := m.feed(b[i:min(i+n, len(b))])
		if found {
			return out, true
		}
		out = append(out, o...)
	}
	return append(out, m.rest()...), false
}

// The key is caught raw, base64 (standard and URL-safe, at every alignment), percent-encoded and in hex (either case),
// at every chunk size, so split across any boundary; nothing of a stream that holds it passes past the match, and a
// stream that doesn't passes byte for byte.
func TestMatcher(t *testing.T) {
	var forms []string
	for a := range 3 {
		pre := strings.Repeat("p", a)
		forms = append(forms, base64.StdEncoding.EncodeToString([]byte(pre+fakeKey+"tail")),
			base64.URLEncoding.EncodeToString([]byte(pre+fakeKey+"q")), base64.RawStdEncoding.EncodeToString([]byte(pre+fakeKey)))
	}
	var pct strings.Builder
	for i := 0; i < len(fakeKey); i++ {
		pct.WriteString("%" + strings.ToUpper(string("0123456789abcdef"[fakeKey[i]>>4])) + strings.ToUpper(string("0123456789abcdef"[fakeKey[i]&15])))
	}
	forms = append(forms, fakeKey, pct.String(), strings.ToLower(pct.String()), hex.EncodeToString([]byte(fakeKey)),
		strings.ToUpper(hex.EncodeToString([]byte(fakeKey))))
	for _, f := range forms {
		stream := []byte(`event: content_block_delta` + "\ndata: {\"delta\":{\"text\":\"" + f + "\"}}\n\n")
		for _, n := range []int{1, 2, 3, 7, 64, 100, 4096} {
			out, found := feedAll(fakeKey, stream, n)
			if !found {
				t.Fatalf("form %.20s... missed at chunk size %d", f, n)
			}
			if bytes.Contains(out, []byte(f[:len(f)/2])) && len(f) > 40 {
				t.Fatalf("chunk size %d: half the encoded key passed before the match", n)
			}
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	clean := make([]byte, 1<<20)
	for i := range clean {
		clean[i] = byte(r.IntN(95) + 32)
	}
	clean = append(clean, []byte(fakeKey[:len(fakeKey)-1]+"!")...) // almost the key, at the very end
	for _, n := range []int{1, 13, 32 << 10} {
		out, found := feedAll(fakeKey, clean, n)
		if found || !bytes.Equal(out, clean) {
			t.Fatalf("chunk size %d: a clean stream came out changed (found %v)", n, found)
		}
	}
	// the forms a lenient decoder reads through are found too, by the canary scanner of the key, at every chunk size
	for name, f := range reflectForms(fakeKey) {
		for _, n := range []int{1, 7, 64, 4096} {
			if _, found := feedAll(fakeKey, []byte("x "+f+" y"), n); !found {
				t.Errorf("%s missed at chunk size %d", name, n)
			}
		}
		if !newMatcher(fakeKey).contains(f) {
			t.Errorf("%s: contains missed it", name)
		}
	}
	m := newMatcher(fakeKey)
	if !m.contains("x-echo: " + url.QueryEscape(fakeKey)) { // the key's characters need no escape: this is the raw key
		t.Error("a header with the key passed")
	}
	if out, _ := newMatcher("").feed([]byte("x")); string(out) != "x" {
		t.Error("an empty key held bytes back")
	}
}

// reflectForms are key in forms that a lenient decoder reads through, as the canary scanner does: base64 wrapped every
// 64 characters, as MIME wraps it, or with a space in it; hex with its first letter in upper case, or with a space
// between bytes; percent-encoding in mixed case; and the raw key split by a line break.
func reflectForms(key string) map[string]string {
	b := base64.StdEncoding.EncodeToString([]byte(key))
	var mime []string
	for s := b; s != ""; s = s[min(len(s), 64):] {
		mime = append(mime, s[:min(len(s), 64)])
	}
	h := hex.EncodeToString([]byte(key))
	i := strings.IndexAny(h, "abcdef")
	var spaced, pct []string
	for j := 0; j < len(h); j += 2 {
		spaced = append(spaced, h[j:j+2])
		if j%4 == 0 {
			pct = append(pct, "%"+strings.ToUpper(h[j:j+2]))
		} else {
			pct = append(pct, "%"+h[j:j+2])
		}
	}
	return map[string]string{
		"base64 wrapped at 64 columns":      strings.Join(mime, "\n"),
		"base64 with a space in it":         b[:len(b)/2] + " " + b[len(b)/2:],
		"hex in mixed case":                 h[:i] + strings.ToUpper(h[i:i+1]) + h[i+1:],
		"hex with a space between bytes":    strings.Join(spaced, " "),
		"percent-encoding in mixed case":    strings.Join(pct, ""),
		"the raw key split by a line break": key[:len(key)/2] + "\n" + key[len(key)/2:],
	}
}

// FuzzMatcher: chunked feeding finds the key exactly when the whole stream holds it, and a clean stream comes out as
// it went in.
func FuzzMatcher(f *testing.F) {
	f.Add([]byte("abc"+fakeKey+"def"), uint8(5))
	f.Add([]byte("nothing to see"), uint8(1))
	f.Fuzz(func(t *testing.T, b []byte, n uint8) {
		size := int(n%64) + 1
		out, found := feedAll(fakeKey, b, size)
		whole, wfound := feedAll(fakeKey, b, max(len(b), 1))
		if found != wfound {
			t.Fatalf("chunk size %d found %v, whole stream %v", size, found, wfound)
		}
		if !found && (!bytes.Equal(out, b) || !bytes.Equal(whole, b)) {
			t.Fatal("a clean stream came out changed")
		}
		if found != newMatcher(fakeKey).contains(string(b)) {
			t.Fatalf("feed and contains disagree on %q", b)
		}
	})
}
