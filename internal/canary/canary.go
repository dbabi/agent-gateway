// Package canary finds a session's canary values in data that is about to leave the gateway, in either direction.
// A canary is a value that is no credential for anything real: the placeholder API key a session holds, and any
// decoys planted next to it (a fake GITHUB_TOKEN, a fake ~/.netrc). A request or reply that carries one means
// something tried to move a credential where it does not belong.
//
// It is a detection aid, not a guarantee: an encoding the views don't cover (a cipher, compression, a reversed
// string) is missed.
//
// Adapted from agentbox internal/canary (github.com/dbabi/agentbox, Apache-2.0, same owner): the scanner is the same;
// Valid accepts any long value in the URL-safe alphabet instead of agentbox's one minted shape.
package canary

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
)

// Prefix shapes a minted canary like an Anthropic API key, so an agent takes it for a real one and stock secret
// scanners flag it too. The literal is split so a scanner reading this file sees no key prefix.
const Prefix = "sk-ant-" + "api03-"

const (
	bodyLen  = 93
	alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	// MintLen is a minted canary's length: the prefix, the body and "AA".
	MintLen = len(Prefix) + bodyLen + 2
	// MinLen is the shortest value Valid accepts: a short value would match ordinary text by accident.
	MinLen = 24
	// MaxLen bounds a value, so the scanner's tails stay small.
	MaxLen = 512
)

// Mint returns a fresh canary from crypto/rand. 256 is a multiple of the 64-letter alphabet, so every letter is
// equally likely.
func Mint() string {
	b := make([]byte, bodyLen)
	rand.Read(b) // never fails (crypto/rand, Go 1.24+)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return Prefix + string(b) + "AA"
}

// Valid reports whether c can be a canary: MinLen to MaxLen bytes, all in the URL-safe base64 alphabet. The raw view
// drops every byte outside that alphabet, so a value with other bytes could never match as written.
func Valid(c string) bool {
	if len(c) < MinLen || len(c) > MaxLen {
		return false
	}
	for i := 0; i < len(c); i++ {
		if !inAlphabet(c[i]) {
			return false
		}
	}
	return true
}

func inAlphabet(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

func isB64(b byte) bool { return inAlphabet(b) || b == '+' || b == '/' }

func isHex(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' }

// view is one way of reading the data: keep picks the bytes it keeps, and needles are what it looks for in them.
type view struct {
	keep    func(b byte) bool
	needles [][]byte
	hex     bool
}

// views are the forms Scan covers.
//   - The raw value, with every byte outside its alphabet dropped: it is found split across lines, cut into quoted
//     pieces joined with +, or with any other separator.
//   - Its base64 (standard and URL alphabets) at each of the 3 byte offsets it can start at, whitespace and padding
//     dropped: so base64 of a whole file that holds it, wrapped at any column, still matches.
//   - Its hex, case folded, with separators and 0x or \x prefixes dropped.
func views(c string) []view {
	raw := []byte(c)
	var b64 [][]byte
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for k := range 3 {
			// k bytes before the canary: drop the leading group they share and a trailing partial group, so the
			// needle holds only characters the canary's bytes alone decide
			s := enc.EncodeToString(append(make([]byte, k), raw...))
			from := 0
			if k > 0 {
				from = 4
			}
			to := (k + len(raw)) / 3 * 4
			b64 = append(b64, []byte(s[from:to]))
		}
	}
	return []view{
		{keep: inAlphabet, needles: [][]byte{raw}},
		{keep: isB64, needles: b64},
		{keep: isHex, needles: [][]byte{[]byte(hex.EncodeToString(raw))}, hex: true},
	}
}

// Scanner looks for one canary in a stream of writes, with bounded memory. Each view keeps the tail of what it kept
// so far, one byte short of its longest needle, so a match across writes is found.
type Scanner struct {
	views []view
	tails [][]byte
	prev  byte // the last byte written, for a 0x prefix that spans writes
	max   int
	hit   bool
}

// New returns a Scanner for c, or nil if c is not Valid: an empty or short slot scans nothing.
func New(c string) *Scanner {
	if !Valid(c) {
		return nil
	}
	s := &Scanner{views: views(c)}
	s.tails = make([][]byte, len(s.views))
	for _, v := range s.views {
		for _, n := range v.needles {
			s.max = max(s.max, len(n))
		}
	}
	return s
}

// piece bounds what one view keeps at once: Write scans a large p in pieces, so a whole request body costs about the
// same memory as a small one.
const piece = 64 << 10

// Write scans p. It never fails.
func (s *Scanner) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && !s.hit {
		k := min(len(p), piece)
		s.write(p[:k])
		p = p[k:]
	}
	return n, nil
}

func (s *Scanner) write(p []byte) {
	for i, v := range s.views {
		h := s.tails[i]
		prev := s.prev
		for _, b := range p {
			switch {
			case v.hex && (b == 'x' || b == 'X') && prev == '0' && len(h) > 0 && h[len(h)-1] == '0':
				h = h[:len(h)-1] // a 0x prefix: its 0 is no digit of the value
			case v.hex && isHex(b):
				h = append(h, b|0x20) // lower case
			case !v.hex && v.keep(b):
				h = append(h, b)
			}
			prev = b
		}
		for _, n := range v.needles {
			if bytes.Contains(h, n) {
				s.hit = true
			}
		}
		if len(h) >= s.max {
			h = append(h[:0:0], h[len(h)-s.max+1:]...)
		}
		s.tails[i] = h
	}
	if len(p) > 0 {
		s.prev = p[len(p)-1]
	}
}

// Hit reports whether anything written so far holds the canary.
func (s *Scanner) Hit() bool { return s != nil && s.hit }

// Reset forgets what was written, so s can scan new data without building its views again.
func (s *Scanner) Reset() {
	for i := range s.tails {
		s.tails[i] = s.tails[i][:0]
	}
	s.prev, s.hit = 0, false
}

// Scan reports whether data holds canary c in any form the views cover. An invalid c matches nothing.
func Scan(data []byte, c string) bool {
	s := New(c)
	if s == nil {
		return false
	}
	s.Write(data)
	return s.Hit()
}

// Set scans for several canaries at once. Hit names the slot of the first one found, never its value.
type Set struct {
	names []string
	scans []*Scanner
}

// NewSet returns a Set over the valid values; names[i] is the slot name of values[i] that Hit reports.
func NewSet(names, values []string) *Set {
	s := &Set{}
	for i, v := range values {
		if sc := New(v); sc != nil {
			s.names = append(s.names, names[i])
			s.scans = append(s.scans, sc)
		}
	}
	return s
}

// Write scans p for every canary. It never fails.
func (s *Set) Write(p []byte) (int, error) {
	for _, sc := range s.scans {
		sc.Write(p)
	}
	return len(p), nil
}

// Hit is the slot name of the first canary found so far, or "".
func (s *Set) Hit() string {
	for i, sc := range s.scans {
		if sc.Hit() {
			return s.names[i]
		}
	}
	return ""
}
