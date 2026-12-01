package canary_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/dbabi/agent-gateway/internal/canary"
)

// A Set reads each byte once, into views that all its canaries share and whose buffers it keeps from one write to the
// next (#10). So once they have grown, a write allocates nothing, with 1 canary or 16. Before, each canary had a
// scanner of its own, and each of its 5 views grew a new buffer for every 64 KiB written.
func TestSetOnePass(t *testing.T) {
	var names, vals []string
	for i := range 16 {
		names, vals = append(names, fmt.Sprintf("canaries[%d]", i)), append(vals, canary.Mint())
	}
	data := []byte(strings.Repeat("lorem ipsum dolor sit amet, consectetur adipiscing elit\n", 4*canary.Piece/56))
	for _, k := range []int{1, 16} {
		s := canary.NewSet(names[:k], vals[:k])
		s.Write(data) // the buffers grow
		if n := testing.AllocsPerRun(3, func() { s.Write(data) }); n != 0 || s.Hit() != "" {
			t.Errorf("%d canaries: a %d KiB write allocated %v times, hit %q", k, len(data)>>10, n, s.Hit())
		}
	}
}

// The canaries the oracle tests look for: one shaped like a minted key, a decoy shaped like a GitHub token, and the
// key with its last two letters made digits, which a line number or an xxd -e group may yet drop.
var (
	oracleKey   = "sk-ant-" + "api03-" + strings.Repeat("a1_-", 23) + "bAA"
	oracleDecoy = "ghp_" + strings.Repeat("Dc0y", 9)
	oracleDigit = oracleKey[:len(oracleKey)-2] + "12"
)

// each is data cut into writes of size bytes.
func each(data []byte, size int) [][]byte {
	var w [][]byte
	for p := data; len(p) > 0; p = p[min(size, len(p)):] {
		w = append(w, p[:min(size, len(p))])
	}
	return w
}

// sameAsOracle fails t unless each canary of cs, in each way of writing it, is found exactly when the oracle finds it:
// alone, and in a Set, with each canary first in turn if rotate. Canaries are named by their place in cs, never by
// value.
func sameAsOracle(t *testing.T, ways map[string][][]byte, cs []string, rotate bool) {
	t.Helper()
	for how, w := range ways {
		for i, c := range cs {
			got, want := canary.New(c), New(c)
			for _, p := range w {
				got.Write(p)
				want.Write(p)
			}
			if got.Hit() != want.Hit() {
				t.Fatalf("canary %d, %s: hit %v, the oracle %v", i, how, got.Hit(), want.Hit())
			}
		}
		for r := range cs {
			if r > 0 && !rotate {
				break
			}
			vals := append(append([]string{}, cs[r:]...), cs[:r]...)
			names := make([]string, len(vals))
			for i := range vals {
				names[i] = fmt.Sprint((r + i) % len(cs))
			}
			got, want := canary.NewSet(names, vals), NewSet(names, vals)
			for _, p := range w {
				got.Write(p)
				want.Write(p)
			}
			if got.Hit() != want.Hit() {
				t.Fatalf("a Set from canary %d, %s: hit %q, the oracle %q", r, how, got.Hit(), want.Hit())
			}
		}
	}
}

// FuzzOracle checks the one-pass scanner against the scanner it replaced (oracle_test.go), on each form canary_test.go
// tests: each canary is found exactly when the oracle finds it, in one write, in two, and in writes of a few bytes. c
// is a canary of the fuzzer's own when it is Valid.
func FuzzOracle(f *testing.F) {
	key, split := oracleKey, oracleKey[:40]+"\n"+oracleKey[40:]+"\n"
	for _, s := range []string{key, "x " + oracleDecoy[:9] + "\n" + oracleDecoy[9:] + " y", base64.StdEncoding.EncodeToString([]byte("x" + key)),
		"0x" + hex.EncodeToString([]byte(key)), canary.CatN(split), `{"content":"` + canary.CatN(split) + `"}`,
		"1:" + key[:40] + "\n2-" + key[40:] + "\n", canary.XXD([]byte(split)), canary.XXDE([]byte(split), 4),
		canary.XXDE([]byte("x"+split), 8), canary.Piped(90, canary.XXD([]byte(key))), canary.HexdumpC([]byte(split))} {
		f.Add([]byte(s), len(s)/2, "")
	}
	// the digit canary whole only while its last digits wait at a line's start: a write that ends there finds it
	d := oracleDigit
	f.Add([]byte(d[:30]+"\n7:"+d[30:len(d)-2]+"\n12:"), len(d)+3, "")
	f.Add([]byte(canary.XXDE([]byte(d+"\n"), 4)), 40, d)
	// a '|' opens a text column of at most 258 bytes, of text or of bytes that look like xxd hex: the key's first piece
	// past it joins no xxd text column on the next line
	for _, fill := range []string{".", ": 4 "} {
		col := "| " + strings.Repeat(fill, 300/len(fill)) + key[:40] + "\nx: 41  " + key[40:] + "\n"
		f.Add([]byte(col), len(col)/2, "")
	}
	// a hex form with a 0x before its last digit, cut between the 0 and the x, and in 1-byte writes (cut 7), where the
	// x is a write of its own: the x drops the 0 from the hex view's tail, which keeps a byte more for it, so the value
	// is found alone and next to a longer canary, whose longer tail found it when a canary's own tail did not
	for _, c := range []string{oracleDecoy, oracleKey} {
		h := hex.EncodeToString([]byte(c))
		for _, cut := range []int{len(h), 7} {
			f.Add([]byte(h[:len(h)-1]+"0x"+h[len(h)-1:]), cut, strings.Repeat("L0ng", canary.MaxLen/4))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, cut int, c string) {
		cs := []string{oracleKey, oracleDecoy, oracleDigit}
		if Valid(c) {
			cs = append(cs, c)
		}
		if cut < 0 || cut > len(data) {
			cut = len(data) / 2
		}
		k := 1 + cut%7
		ways := map[string][][]byte{"one write": {data}, "two writes": {data[:cut], data[cut:]}, fmt.Sprintf("%d-byte writes", k): each(data, k)}
		sameAsOracle(t, ways, cs, true)
	})
}

// A write is scanned in 64 KiB pieces, and each view keeps a tail from one to the next: each form of FuzzOracle's
// seeds, cut by a piece boundary in its middle or just after its first byte, in text with and without line numbers, is
// found exactly when the oracle finds it.
func TestOracleLarge(t *testing.T) {
	key, split := oracleKey, oracleKey[:40]+"\n"+oracleKey[40:]+"\n"
	forms := []string{key, base64.StdEncoding.EncodeToString([]byte("x" + key)), "0x" + hex.EncodeToString([]byte(key)),
		canary.CatN(split), canary.XXDE([]byte(split), 4), canary.HexdumpC([]byte(split)), oracleDigit[:30] + "\n7:" + oracleDigit[30:]}
	fill := map[string][]byte{"spaces": bytes.Repeat([]byte{' '}, canary.Piece),
		"numbered": []byte(canary.CatN(strings.Repeat("lorem ipsum | dolor: sit amet\n", canary.Piece/30)))}
	for fname, f := range fill {
		for i, form := range forms {
			for _, at := range []int{canary.Piece - len(form)/2, canary.Piece - 1} {
				data := append(append(append([]byte{}, f[:at]...), form...), f[:1<<10]...)
				t.Run(fmt.Sprintf("%s/form %d at %d", fname, i, at), func(t *testing.T) {
					sameAsOracle(t, map[string][][]byte{"one write": {data}}, []string{oracleKey, oracleDecoy, oracleDigit}, false)
				})
			}
		}
	}
}
