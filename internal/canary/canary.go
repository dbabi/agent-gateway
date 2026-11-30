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
// view with lines reads the data line by line instead: it appends what it keeps of p to h, from the place in the line
// l where the last write left it, and moves l on.
type view struct {
	keep    func(b byte) bool
	needles [][]byte
	hex     bool
	lines   func(h, p []byte, l *line) []byte
}

// line is a view's place in the current line, from one write to the next. The numbered view uses only st.
type line struct {
	st   int // numbered: the digits read at the line's start, or -1 once its text began. dumped: dumpScan to dumpPart
	w    int // dumped: the digits of the first hex group after ": "
	n    int // dumped: the digits of the group being read, or the spaces since the last group
	part int // dumped, in dumpPart: the digits kept that may yet be a hex group, not text
	text int // dumped: the bytes the text column may still take, or 0 outside one
}

// views are the forms Scan covers.
//   - The raw value, with every byte outside its alphabet dropped: it is found split across lines, cut into quoted
//     pieces joined with +, or split by any other bytes outside the alphabet, such as spaces and punctuation.
//   - The raw value split across lines that start with a line number, as cat -n, nl, grep -n on one file (with the
//     lines -A, -B or -C add) and Claude Code's Read tool print them (see numbered).
//   - The raw value in the text column of a hex dump, as xxd (in any grouping, -e too) and hexdump -C print it (see
//     dumped).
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
// or tabs, that end at a byte outside the alphabet or at a '-' (cat -n's tab, grep -n's colon, the '-' of a line that
// grep -n -A, -B or -C shows around a match, the Read tool's tab or arrow). l.st is the count of digits read at the
// line's start, or -1 once the line's text has begun.
func numbered(h, p []byte, l *line) []byte {
	st := l.st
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
	l.st = st
	return h
}

// atStart reads b at a line's start, st digits in: the new state, and whether those digits are a line number.
func atStart(b byte, st int) (int, bool) {
	switch {
	case b >= '0' && b <= '9' && st < maxNumber:
		return st + 1, false
	case b == '-' && st > 0:
		return -1, true // a context line's number, and the '-' goes with it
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

// dumped's states within a line, in the order an xxd line passes them.
const (
	dumpScan  = iota // no xxd hex yet
	dumpColon        // after a ':'
	dumpGap          // after ": "
	dumpLead         // after ": " and more spaces: xxd -e right-aligns a first group that is short
	dumpHex          // in a group of hex digits
	dumpSpace        // after a group and one space
	dumpPad          // after a group and two or more spaces: the text column is next
	dumpPart         // at the text column's start, in digits that may be a short last group that xxd -e right-aligns
)

// maxText bounds a text column: xxd shows at most 256 bytes a line and hexdump -C 16, plus a closing '|' or a '\r'. So
// a '|' in a JSON body, which has no line breaks, opens at most this much text, not the rest of the body.
const maxText = 256 + 2

// maxGroup bounds the hex group dumpPart looks for, since xxd puts at most 256 bytes in a group: so the digits a tail
// keeps for it stay few.
const maxGroup = 2 * 256

// dumped keeps the text column of each hex dump line, which shows the dumped bytes as text: what follows a '|'
// (hexdump -C), or what follows ": ", hex digits and single spaces, then two spaces (xxd). A value dumped over many
// lines is whole in it, with the offsets and hex between its pieces dropped. Neither mark needs to start the line, so
// the first line of a dump inside a JSON string counts too. Both marks are read inside a column as well, and each
// starts it over: so a column that an earlier '|' on the line opened, such as a piped command's in the tool call
// before the dump, never cuts the dump's own.
//
// xxd -e right-aligns a short last group in its place, so its digits follow an odd run of spaces: a group w digits
// wide that shows d of them sits after 1+w-d spaces. Digits that start the text column after such a run, exactly d of
// them and then a space, are that group, and are dropped again. Text that looks the same is a run of hex digits
// between two spaces: it can hold a whole value, which the raw view finds, but no piece of a split one.
func dumped(h, p []byte, l *line) []byte {
	for i := 0; i < len(p); i++ {
		if l.st == dumpScan && l.text == 0 {
			if i += mark(p[i:]); i == len(p) {
				break
			}
		} else if l.st == dumpScan {
			// in a column, with no xxd hex begun: only a ':', a '|' or the line's end changes anything before the cap
			n := l.text
			for ; i < len(p) && n > 0 && p[i] != ':' && p[i] != '|' && p[i] != '\n'; i++ {
				n--
				if inAlphabet(p[i]) {
					h = append(h, p[i])
				}
			}
			l.text = n
			if i == len(p) {
				break
			}
		}
		b := p[i]
		if b == '\n' {
			*l = line{}
			continue
		}
		open := l.st == dumpPad && b != ' ' // b starts an xxd text column
		if open {
			l.st = dumpScan
			if d := l.w + 1 - l.n; d >= 2 && d < l.w && d%2 == 0 && l.w <= maxGroup {
				l.st = dumpPart
			}
		}
		switch {
		case l.st == dumpPart && isHex(b) && l.part < l.w+1-l.n:
			l.part++
		case l.st == dumpPart && b == ' ' && l.part == l.w+1-l.n:
			// the short group, not text: drop its digits, and read on as after a group and a space
			h = h[:len(h)-min(l.part, len(h))]
			l.st, l.n, l.part, l.text = dumpSpace, 1, 0, 0
			continue
		case b == ':':
			l.st, l.w = dumpColon, 0
		case b == ' ':
			switch l.st {
			case dumpColon:
				l.st = dumpGap
			case dumpGap, dumpLead:
				l.st = dumpLead
			case dumpHex:
				if l.w == 0 {
					l.w = l.n
				}
				l.st, l.n = dumpSpace, 1
			case dumpSpace, dumpPad:
				l.st, l.n = dumpPad, l.n+1
			default:
				l.st = dumpScan
			}
		case isHex(b) && l.st >= dumpGap && l.st <= dumpSpace:
			if l.st != dumpHex {
				l.n = 0
			}
			l.st, l.n = dumpHex, l.n+1
		default:
			l.st = dumpScan
		}
		if l.st != dumpPart {
			l.part = 0 // text after all, if it was in dumpPart
		}
		switch {
		case b == '|':
			l.text = maxText // a column starts after it (hexdump -C), or starts over
		case open || l.text > 0:
			if open {
				l.text = maxText
			}
			if l.st != dumpPart {
				l.text--
			}
			if inAlphabet(b) {
				h = append(h, b)
			}
		}
	}
	return h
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
// so far, one byte short of its longest needle, so a match across writes is found. The dump view also keeps the digits
// it may still drop (dumpPart).
type Scanner struct {
	views []view
	tails [][]byte
	lines []line // where each view with lines is in the current line
	prev  byte   // the last byte written, for a 0x prefix that spans writes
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
	s.lines = make([]line, len(s.views))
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
			if st, ok := unnumbered(p, s.lines[i].st); ok {
				s.lines[i].st, s.tails[i] = st, append(h[:0], s.tails[rawView]...)
				continue
			}
		}
		if v.lines != nil {
			h = v.lines(h, p, &s.lines[i])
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
		if keep := s.max - 1 + s.lines[i].part; len(h) > keep {
			h = append(h[:0:0], h[len(h)-keep:]...)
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
	clear(s.lines) // the line views' places: a line number's digits held back are no longer in the tails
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
