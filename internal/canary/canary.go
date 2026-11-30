// Package canary finds a session's canary values in data that is about to leave the gateway, in either direction.
// A canary is a value that is no credential for anything real: the placeholder API key a session holds, and any
// decoys planted next to it (a fake GITHUB_TOKEN, a fake ~/.netrc). A request or reply that carries one means
// something tried to move a credential where it does not belong.
//
// It is a detection aid, not a guarantee: an encoding the views don't cover (a cipher, compression, a reversed
// string) is missed, and so is a value split by letters or digits that no view drops (see views).
//
// Adapted from agentbox internal/canary (github.com/dbabi/agentbox, Apache-2.0, same owner): the scanner is the same,
// plus the numbered and hex dump views; Valid accepts any long value in the URL-safe alphabet instead of agentbox's
// one minted shape.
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

// view is one way of reading the data: keep picks the bytes it keeps, and needles are what it looks for in them. A
// view with lines reads the data line by line instead: it appends what it keeps of p to h, starting from the state
// st the last write left, and returns the new state.
type view struct {
	keep    func(b byte) bool
	needles [][]byte
	hex     bool
	lines   func(h, p []byte, st int) ([]byte, int)
}

// views are the forms Scan covers.
//   - The raw value, with every byte outside its alphabet dropped: it is found split across lines, cut into quoted
//     pieces joined with +, or split by any other bytes outside the alphabet, such as spaces and punctuation.
//   - The raw value split across lines that start with a line number, as cat -n, nl, grep -n on one file and Claude
//     Code's Read tool print them (see numbered).
//   - The raw value in the text column of a hex dump, as xxd (in any grouping) and hexdump -C print it (see dumped).
//   - Its base64 (standard and URL alphabets) at each of the 3 byte offsets it can start at, whitespace and padding
//     dropped: so base64 of a whole file that holds it, wrapped at any column, still matches.
//   - Its hex, case folded, with separators and 0x or \x prefixes dropped.
//
// Other letters or digits between the pieces still hide the value, such as the file name grep -n prints before each
// line when it reads several files. So do line numbers or a dump around the value's base64 or hex: only the raw value
// is read through them.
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
		{lines: numbered, needles: [][]byte{raw}},
		{lines: dumped, needles: [][]byte{raw}},
		{keep: isB64, needles: b64},
		{keep: isHex, needles: [][]byte{[]byte(hex.EncodeToString(raw))}, hex: true},
	}
}

// The raw and numbered views' places in views: write skips the numbered view's pass where both keep the same bytes.
const rawView, numberedView = 0, 1

// maxNumber bounds a line number's digits, so the ones held back always fit in a view's tail.
const maxNumber = 10

// numbered keeps what the raw view keeps, less each line's number: the digits at the start of a line, after any spaces
// or tabs, that end at a byte outside the alphabet (cat -n's tab, grep -n's colon, the Read tool's tab or arrow). Its
// state is the count of digits read at the line's start, or -1 once the line's text has begun.
func numbered(h, p []byte, st int) ([]byte, int) {
	for _, b := range p {
		switch {
		case b == '\n':
			st = 0
		case st < 0:
			if inAlphabet(b) {
				h = append(h, b)
			}
		default:
			n, drop := st, false
			if st, drop = atStart(b, st); drop {
				h = h[:len(h)-n] // a line number: drop its digits
			} else if inAlphabet(b) {
				h = append(h, b)
			}
		}
	}
	return h, st
}

// atStart reads b at a line's start, st digits in: the new state, and whether those digits are a line number.
func atStart(b byte, st int) (int, bool) {
	switch {
	case b >= '0' && b <= '9' && st < maxNumber:
		return st + 1, false
	case inAlphabet(b):
		return -1, false // the digits, if any, were text
	case st > 0:
		return -1, true
	case b == ' ' || b == '\t':
		return 0, false
	}
	return -1, false
}

// unnumbered reports whether numbered drops no line number in p from state st, so keeps just what the raw view keeps,
// and returns numbered's state after p. It reads only the starts of lines.
func unnumbered(p []byte, st int) (int, bool) {
	for {
		for ; st >= 0 && len(p) > 0 && p[0] != '\n'; p = p[1:] {
			var drop bool
			if st, drop = atStart(p[0], st); drop {
				return 0, false
			}
		}
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			return st, true
		}
		p, st = p[i+1:], 0
	}
}

// dumped's states within a line, in the order a dump line passes them.
const (
	dumpScan  = iota // no text column yet
	dumpColon        // after a ':'
	dumpGap          // after ": "
	dumpHex          // after a hex digit that follows ": "
	dumpSpace        // after that hex and one space
	dumpPad          // after that hex and two spaces: the text column is next
	dumpText         // in the text column: dumpText+n after n bytes of it
)

// maxText bounds a text column: xxd shows at most 256 bytes a line and hexdump -C 16, plus a closing '|' or a '\r'. So
// a '|' in a JSON body, which has no line breaks, starts at most this much text, not the rest of the body.
const maxText = 256 + 2

// dumped keeps the text column of each hex dump line, which shows the dumped bytes as text: what follows the first
// '|' on a line (hexdump -C), or what follows ": ", hex digits and single spaces, then two spaces (xxd). A value
// dumped over many lines is whole in it, with the offsets and hex between its pieces dropped. Neither mark needs to
// start the line, so the first line of a dump inside a JSON string counts too.
func dumped(h, p []byte, st int) ([]byte, int) {
	for i := 0; i < len(p); i++ {
		if st == dumpScan {
			if i += mark(p[i:]); i == len(p) {
				break
			}
		}
		b := p[i]
		switch {
		case b == '\n':
			st = dumpScan
		case st == dumpPad && b == ' ': // more padding
		case st >= dumpPad:
			if st = max(st, dumpText) + 1; st > dumpText+maxText {
				st = dumpScan
			} else if inAlphabet(b) {
				h = append(h, b)
			}
		case b == '|':
			st = dumpText
		case b == ':':
			st = dumpColon
		case b == ' ':
			switch st {
			case dumpColon:
				st = dumpGap
			case dumpHex:
				st = dumpSpace
			case dumpSpace:
				st = dumpPad
			default:
				st = dumpScan
			}
		case isHex(b) && st >= dumpGap && st <= dumpSpace:
			st = dumpHex
		default:
			st = dumpScan
		}
	}
	return h, st
}

// mark is the index of p's first '|' or ':', or len(p): the only bytes that start a dump's text column or hex.
func mark(p []byte) int {
	i := bytes.IndexByte(p, ':')
	if i < 0 {
		i = len(p)
	}
	if j := bytes.IndexByte(p[:i], '|'); j >= 0 {
		return j
	}
	return i
}

// Scanner looks for one canary in a stream of writes, with bounded memory. Each view keeps the tail of what it kept
// so far, one byte short of its longest needle, so a match across writes is found.
type Scanner struct {
	views []view
	tails [][]byte
	lines []int // where each view with lines is in the current line
	prev  byte  // the last byte written, for a 0x prefix that spans writes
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
	s.lines = make([]int, len(s.views))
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
	// while the numbered view's tail is the raw view's and p holds no line number, the numbered view keeps just what
	// the raw view keeps: it takes the raw view's new tail, not a pass of its own
	same := bytes.Equal(s.tails[rawView], s.tails[numberedView])
	for i, v := range s.views {
		h := s.tails[i]
		if i == numberedView && same {
			if st, ok := unnumbered(p, s.lines[i]); ok {
				s.lines[i], s.tails[i] = st, append(h[:0], s.tails[rawView]...)
				continue
			}
		}
		if v.lines != nil {
			h, s.lines[i] = v.lines(h, p, s.lines[i])
		} else {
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
