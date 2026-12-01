// Package canary finds a session's canary values in data that is about to leave the gateway, in either direction.
// A canary is a value that is no credential for anything real: the placeholder API key a session holds, and any
// decoys planted next to it (a fake GITHUB_TOKEN, a fake ~/.netrc). A request or reply that carries one means
// something tried to move a credential where it does not belong.
//
// It is a detection aid, not a guarantee: an encoding the views don't cover (a cipher, compression, a reversed
// string) is missed, and so is a value split by letters or digits that no view drops (see rawView).
//
// Adapted from agentbox internal/canary (github.com/dbabi/agentbox, Apache-2.0, same owner): the views are the same,
// plus the numbered and hex dump views, and every canary now shares each view, which reads each write once for all of
// them (#10); Valid accepts any long value in the URL-safe alphabet instead of agentbox's one minted shape.
package canary

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"slices"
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

// The views Scan covers, the ways of reading the data that a Set reads for all its canaries at once. Each keeps some of
// the bytes, and looks for each canary's forms in what it kept.
//   - The raw value, with every byte outside its alphabet dropped: it is found split across lines, cut into quoted
//     pieces joined with +, or split by any other bytes outside the alphabet, such as spaces and punctuation.
//   - The raw value split across lines that start with a line number, as cat -n, nl, grep -n on one file (with the
//     lines -A, -B or -C add) and Claude Code's Read tool print them (see line.number).
//   - The raw value in the text column of a hex dump, as xxd (in any grouping, -e too) and hexdump -C print it (see
//     line.dump).
//   - Its base64 (standard and URL alphabets) at each of the 3 byte offsets it can start at, whitespace and padding
//     dropped: so base64 of a whole file that holds it, wrapped at any column, still matches.
//   - Its hex, case folded, with separators and 0x or \x prefixes dropped.
//
// Other letters or digits between the pieces still hide the value, such as the file name grep -n prints before each
// line when it reads several files. So do line numbers or a dump around the value's base64 or hex: only the raw value
// is read through them.
const (
	rawView = iota
	numberedView
	dumpedView
	b64View
	hexView
	nViews
)

// formOf is the form of a canary each view looks for: the raw, numbered and dump views all look for the raw value.
var formOf = [nViews]int{rawView: rawForm, numberedView: rawForm, dumpedView: rawForm, b64View: b64Form, hexView: hexForm}

const (
	rawForm = iota
	b64Form
	hexForm
	nForms
)

// forms are c's forms: the raw value, its base64 needles, and its hex.
func forms(c string) [nForms][][]byte {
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
	return [nForms][][]byte{{raw}, b64, {[]byte(hex.EncodeToString(raw))}}
}

// What each byte is to the views, by bit: each is the bit's place, so a pass adds class[b]>>k&1 to a view's length.
const (
	kAlpha = iota // the raw and numbered views keep it, and so does the dump view in a text column
	kB64          // the base64 view keeps it
	kHex          // the hex view keeps it
)

var class = func() (t [256]byte) {
	for i := range t {
		b := byte(i)
		for k, in := range [...]bool{kAlpha: inAlphabet(b), kB64: isB64(b), kHex: isHex(b)} {
			if in {
				t[i] |= 1 << k
			}
		}
	}
	return t
}()

// filter appends to h the bytes of p whose class has bit k, each ORed with or: the raw view's (kAlpha, 0), the base64
// view's (kB64, 0) or the hex view's in lower case (kHex, 0x20). h has room for p. Each byte is stored whether it is
// kept or not, so the loop has no branch.
func filter(h, p []byte, k uint, or byte) []byte {
	n := len(h)
	h = h[:n+len(p)]
	for _, b := range p {
		h[n] = b | or
		n += int(class[b] >> k & 1)
	}
	return h[:n]
}

// hexes appends p's hex digits to h in lower case, less the 0 of a 0x prefix: prev is the byte before p, and r what the
// raw view kept of p, which holds every hex digit of p and is shorter. h has room for p. With no 0x prefix in p, it
// reads r in a loop with no branch; else it reads p, a byte at a time. It returns h and the least length h had.
func hexes(h, p, r []byte, prev byte) ([]byte, int) {
	n, from := len(h), len(h)
	if !(prev == '0' && len(p) > 0 && p[0]|0x20 == 'x' || bytes.Contains(p, []byte("0x")) || bytes.Contains(p, []byte("0X"))) {
		return filter(h, r, kHex, 0x20), from
	}
	h = h[:n+len(p)]
	for _, b := range p {
		h[n] = b | 0x20
		n += int(class[b] >> kHex & 1)
		if b|0x20 == 'x' && prev == '0' && n > 0 && h[n-1] == '0' {
			n-- // a 0x prefix: its 0 is no digit of the value
			from = min(from, n)
		}
		prev = b
	}
	return h[:n], from
}

// line is a line view's place in the current line, from one byte to the next. The numbered view uses only st.
type line struct {
	st   int // numbered: the digits read at the line's start, or -1 once its text began. dumped: dumpScan to dumpPart
	w    int // dumped: the digits of the first hex group after ": "
	n    int // dumped: the digits of the group being read, or the spaces since the last group
	part int // dumped, in dumpPart: the digits kept that may yet be a hex group, not text
	text int // dumped: the bytes the text column may still take, or 0 outside one
}

// maxNumber bounds a line number's digits, so the ones held back always fit in a view's tail.
const maxNumber = 10

// number reads b for the numbered view, which keeps what the raw view keeps less each line's number: the digits at the
// start of a line, after any spaces or tabs, that end at a byte outside the alphabet or at a '-' (cat -n's tab, grep
// -n's colon, the '-' of a line that grep -n -A, -B or -C shows around a match, the Read tool's tab or arrow). The view
// has kept b if b is in the alphabet: number returns how many of the bytes it kept last go, a line number's digits and
// the '-' after one.
func (l *line) number(b byte) int {
	switch {
	case b == '\n':
		l.st = 0
	case l.st >= 0:
		d, drop := l.st, false
		if l.st, drop = atStart(b, l.st); drop {
			if inAlphabet(b) {
				return d + 1
			}
			return d
		}
	}
	return 0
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

// unnumbered reports whether the numbered view drops no line number in p from the place st, so keeps just what the raw
// view keeps, and returns its place after p. It reads only the starts of lines.
func unnumbered(p []byte, st int) (int, bool) {
	for len(p) > 0 {
		if st < 0 {
			i := bytes.IndexByte(p, '\n')
			if i < 0 {
				return st, true
			}
			p, st = p[i+1:], 0
			continue
		}
		b := p[0]
		p = p[1:]
		if b == '\n' {
			st = 0
			continue
		}
		var drop bool
		if st, drop = atStart(b, st); drop {
			return 0, false
		}
	}
	return st, true
}

// numbers appends what the raw view keeps of p to raw, and what the numbered view keeps to h, from the place l: each
// has room for p. The numbered view keeps the raw view's bytes less each line's number, so past a line's start it
// copies what the raw view kept up to the line's end. It returns raw, h and the least length h had.
func (l *line) numbers(raw, h, p []byte) ([]byte, []byte, int) {
	from := len(h)
	for len(p) > 0 {
		if l.st < 0 {
			i := bytes.IndexByte(p, '\n')
			if i < 0 {
				i = len(p)
			}
			r := len(raw)
			raw = filter(raw, p[:i], kAlpha, 0)
			h = append(h, raw[r:]...)
			if i == len(p) {
				break
			}
			p, l.st = p[i+1:], 0
			continue
		}
		// at a line's start: spaces and tabs, then digits, then the byte that tells whether the digits are a number
		for l.st == 0 && len(p) > 0 && (p[0] == ' ' || p[0] == '\t') {
			p = p[1:]
		}
		j := 0
		for j < len(p) && l.st+j < maxNumber && p[j] >= '0' && p[j] <= '9' {
			j++
		}
		raw, h, l.st, p = append(raw, p[:j]...), append(h, p[:j]...), l.st+j, p[j:]
		if len(p) == 0 {
			break
		}
		b := p[0]
		p = p[1:]
		if inAlphabet(b) {
			raw, h = append(raw, b), append(h, b)
		}
		if d := l.number(b); d > 0 {
			h = h[:len(h)-d] // a line number
			from = min(from, len(h))
		}
	}
	return raw, h, from
}

// dump's states within a line, in the order an xxd line passes them.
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

// reads reports whether the dump view reads b. Outside a dump and a text column, only a '|' or a ':' can start one.
func (l *line) reads(b byte) bool { return l.st != dumpScan || l.text != 0 || b == ':' || b == '|' }

// dump reads b for the dump view, which keeps the text column of each hex dump line, the dumped bytes shown as text:
// what follows a '|' (hexdump -C), or what follows ": ", hex digits and single spaces, then two spaces (xxd). It
// returns h with b kept if b is text, or less the digits it kept last if they turn out to be a group. A value dumped
// over many lines is whole in the view, with the offsets and hex between its pieces dropped. Neither mark needs to
// start the line, so the first line of a dump inside a JSON string counts too. Both marks are read inside a column as
// well, and each starts it over: so a column that an earlier '|' on the line opened, such as a piped command's in the
// tool call before the dump, never cuts the dump's own.
//
// xxd -e right-aligns a short last group in its place, so its digits follow an odd run of spaces: a group w digits
// wide that shows d of them sits after 1+w-d spaces. Digits that start the text column after such a run, exactly d of
// them and then a space, are that group, and are dropped again. Text that looks the same is a run of hex digits
// between two spaces: it can hold a whole value, which the raw view finds, but no piece of a split one.
func (l *line) dump(h []byte, b byte) []byte {
	if b == '\n' {
		*l = line{}
		return h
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
		return h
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
	return h
}

// dumps appends what the dump view keeps of p to h, from the place l: h has room for p. Outside a dump line and a text
// column only a ':' or a '|' can start one, so it skips to the next; in a column with no xxd hex begun, only a ':', a
// '|' or the line's end changes anything before the column's cap. It returns h and the least length h had.
func (l *line) dumps(h, p []byte) ([]byte, int) {
	from := len(h)
	colon, pipe := -1, -1 // the first ':' and '|' at or after i, once looked up
	for i := 0; i < len(p); i++ {
		switch {
		case l.st == dumpScan && l.text == 0:
			if colon < i {
				colon = next(p, i, ':')
			}
			if pipe < i {
				pipe = next(p, i, '|')
			}
			if i = min(colon, pipe); i == len(p) {
				return h, from
			}
		case l.st == dumpScan:
			n := l.text
			for ; i < len(p) && n > 0 && p[i] != ':' && p[i] != '|' && p[i] != '\n'; i++ {
				n--
				if inAlphabet(p[i]) {
					h = append(h, p[i])
				}
			}
			if l.text = n; i == len(p) {
				return h, from
			}
		}
		h = l.dump(h, p[i])
		from = min(from, len(h))
	}
	return h, from
}

// next is the index of the first c in p at or after i, or len(p).
func next(p []byte, i int, c byte) int {
	if j := bytes.IndexByte(p[i:], c); j >= 0 {
		return i + j
	}
	return len(p)
}

// gramLen is the length of the grams a finder reads: one 8-byte load.
const gramLen = 8

// maxStep bounds how far apart a finder reads its grams: further apart reads fewer of them, but each needle then has
// more for the table to hold.
const maxStep = 64

// direct is how many bytes in all a finder searches needle by needle, before it builds its table: a short scan, such as
// one of a few headers or of an audit record, is over before the table would pay for itself.
const direct = 1 << 10

// finder finds any of its needles in a view's bytes, in one pass that reads few of them. Every needle is at least
// step+7 bytes long, so wherever one sits, it holds the 8-byte gram at one of the places the pass reads, step bytes
// apart. The pass looks each gram up in a table of every needle's grams at offsets 0 to step-1, and compares a needle
// in full only where its gram is. While the bytes it has searched fit in direct, a finder has no table and searches
// for each needle in turn.
type finder struct {
	needles [][]byte
	owner   []int // the canary each needle is a form of
	long    int   // the longest needle's length
	step    int
	read    int     // the bytes searched needle by needle
	shift   uint    // a gram's bucket is the top bits of its hash
	start   []int32 // bucket b's grams are grams[start[b]:start[b+1]]
	grams   []gram  // nil until the table is built
}

type gram struct {
	bytes  uint64 // gramLen bytes of a needle, little-endian
	needle int32
	off    int32 // where they start in it
}

func (f *finder) bucket(g uint64) uint64 { return g * 0x9e3779b97f4a7c15 >> f.shift }

func newFinder(needles [][]byte, owner []int) *finder {
	f := &finder{needles: needles, owner: owner, step: maxStep}
	for _, n := range needles {
		f.long, f.step = max(f.long, len(n)), min(f.step, len(n)-gramLen+1)
	}
	return f
}

// build makes the table: twice as many buckets as grams at least, so most are empty, each gram counted into its
// bucket and then placed in it.
func (f *finder) build() {
	k := bits.Len(uint(2 * len(f.needles) * f.step))
	f.shift, f.start, f.grams = uint(64-k), make([]int32, 1<<k+1), make([]gram, len(f.needles)*f.step)
	for _, n := range f.needles {
		for o := range f.step {
			f.start[f.bucket(binary.LittleEndian.Uint64(n[o:]))]++
		}
	}
	for b := 1; b < len(f.start); b++ {
		f.start[b] += f.start[b-1] // the end of bucket b
	}
	for i, n := range f.needles {
		for o := range f.step {
			g := binary.LittleEndian.Uint64(n[o:])
			b := f.bucket(g)
			f.start[b]--
			f.grams[f.start[b]] = gram{g, int32(i), int32(o)}
		}
	}
}

// find marks the canaries with a needle in h that ends past from: what h holds before from, it held when it was
// searched last.
func (f *finder) find(h []byte, from int, s *Set) {
	lo := max(0, from-f.long+1)
	if f.grams == nil {
		if f.read += len(h) - lo; f.read <= direct {
			for i, n := range f.needles {
				if o := f.owner[i]; !s.hits[o] && bytes.Contains(h[lo:], n) {
					s.found(o)
				}
			}
			return
		}
		f.build()
	}
	for i := lo; i+gramLen <= len(h); i += f.step {
		g := binary.LittleEndian.Uint64(h[i:])
		b := f.bucket(g)
		for _, e := range f.grams[f.start[b]:f.start[b+1]] {
			n, o := f.needles[e.needle], f.owner[e.needle]
			if at := i - int(e.off); e.bytes == g && at >= 0 && at+len(n) <= len(h) && bytes.Equal(h[at:at+len(n)], n) {
				s.found(o)
			}
		}
	}
}

// Set looks for several canaries in a stream of writes, with bounded memory. Each view reads each write once, in a
// loop of its own, for every canary at once, and its bytes are searched once for every canary's forms. Each view keeps
// a tail of what it kept, one byte short of the longest needle (the hex of the longest canary), so a match across
// writes is found. The dump view also keeps the digits it may still drop (dumpPart), and the hex view a byte more for
// the 0 that a 0x prefix drops when a write, or a 64 KiB piece of one, ends between the 0 and the x. So no drop cuts
// into what a needle needs, and a shorter canary is found exactly where a scanner of its own finds it. Hit names the
// slot of the first canary found, never its value.
type Set struct {
	names []string
	hits  []bool          // one for each valid canary, in names' order
	finds [nForms]*finder // every canary's forms
	views [nViews][]byte  // what each view kept: the last write's tail, then the current write's
	// split is whether the numbered or the base64 view holds bytes of its own. While it does not, it keeps just what
	// the raw view keeps, so it is the raw view: it reads no byte, and only the raw view is searched for the raw value.
	split   [nViews]bool
	sameHex bool // the hex view reads nothing: see ResetHex
	num     line // the numbered view's place in the current line
	dump    line // the dump view's
	prev    byte // the last byte written, for a 0x prefix that spans writes
	keep    int  // a tail's length
	left    int  // the canaries not found yet
}

// NewSet returns a Set over the valid values; names[i] is the slot name of values[i] that Hit reports.
func NewSet(names, values []string) *Set {
	s := &Set{}
	var vals []string
	for i, v := range values {
		if Valid(v) {
			s.names, vals = append(s.names, names[i]), append(vals, v)
		}
	}
	s.init(vals)
	return s
}

func (s *Set) init(values []string) {
	s.hits, s.left = make([]bool, len(values)), len(values)
	if len(values) == 0 {
		return
	}
	var needles [nForms][][]byte
	var owner [nForms][]int
	for i, v := range values {
		for f, ns := range forms(v) {
			for _, n := range ns {
				needles[f], owner[f] = append(needles[f], n), append(owner[f], i)
				s.keep = max(s.keep, len(n)-1)
			}
		}
	}
	for f := range s.finds {
		s.finds[f] = newFinder(needles[f], owner[f])
	}
}

func (s *Set) found(i int) {
	if !s.hits[i] {
		s.hits[i] = true
		s.left--
	}
}

// piece bounds what one view keeps at once: Write scans a large p in pieces, so a whole request body costs about the
// same memory as a small one.
const piece = 64 << 10

// Write scans p for every canary. It never fails.
func (s *Set) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && s.left > 0 {
		k := min(len(p), piece)
		s.write(p[:k])
		p = p[k:]
	}
	return n, nil
}

// splitOff gives view i the raw view's tail as bytes of its own, before the raw view reads the current write.
func (s *Set) splitOff(i int) {
	s.split[i], s.views[i] = true, append(s.views[i][:0], s.views[rawView]...)
}

func (s *Set) write(p []byte) {
	// the numbered view keeps what the raw view keeps while their tails are the same and p holds no line number, and
	// the base64 view while p holds no '+' or '/'
	if !s.split[numberedView] {
		if st, ok := unnumbered(p, s.num.st); ok {
			s.num.st = st
		} else {
			s.splitOff(numberedView)
		}
	}
	if !s.split[b64View] && (bytes.IndexByte(p, '+') >= 0 || bytes.IndexByte(p, '/') >= 0) {
		s.splitOff(b64View)
	}
	// from is where each view's bytes start to differ from the ones it held at its last search
	var from [nViews]int
	v := &s.views
	for i := range v {
		if cap(v[i])-len(v[i]) < len(p) {
			// room for a tail as well, up to the longest, so the next piece fits too
			v[i] = slices.Grow(v[i], len(p)+min(len(p), s.keep+maxGroup+1))
		}
		from[i] = len(v[i])
	}
	if s.split[numberedView] {
		v[rawView], v[numberedView], from[numberedView] = s.num.numbers(v[rawView], v[numberedView], p)
	} else {
		v[rawView] = filter(v[rawView], p, kAlpha, 0)
	}
	if s.split[b64View] {
		v[b64View] = filter(v[b64View], p, kB64, 0)
	}
	if !s.sameHex {
		v[hexView], from[hexView] = hexes(v[hexView], p, v[rawView][from[rawView]:], s.prev)
	}
	v[dumpedView], from[dumpedView] = s.dump.dumps(v[dumpedView], p)
	for i, h := range v {
		f := from[i]
		switch {
		case i == numberedView && !s.split[i], i == hexView && s.sameHex:
			continue // the raw view's search covers it, or the last data's did
		case i == b64View && !s.split[i]:
			h, f = v[rawView], from[rawView]
		}
		s.finds[formOf[i]].find(h, f, s)
	}
	for i, h := range v {
		keep := s.keep
		switch i {
		case dumpedView:
			keep += s.dump.part // the digits it may still drop
		case hexView:
			keep++ // a 0 at the end, which an x next drops as a 0x prefix, still leaves a needle less one byte
		}
		if len(h) > keep {
			v[i] = h[:copy(h, h[len(h)-keep:])]
		}
	}
	for _, i := range [...]int{numberedView, b64View} {
		if s.split[i] && bytes.Equal(v[i], v[rawView]) {
			s.split[i], v[i] = false, v[i][:0] // the raw view's bytes again
		}
	}
	s.prev = p[len(p)-1]
}

// Hit is the slot name of the first canary found so far, or "".
func (s *Set) Hit() string {
	for i, hit := range s.hits {
		if hit {
			return s.names[i]
		}
	}
	return ""
}

// Reset forgets what was written, so s can scan new data without building its forms again.
func (s *Set) Reset() {
	for i := range s.views {
		s.views[i] = s.views[i][:0]
	}
	s.split, s.sameHex = [nViews]bool{}, false
	s.num, s.dump, s.prev = line{}, line{}, 0 // the line views' places: digits held back are no longer in the tails
	clear(s.hits)
	s.left = len(s.hits)
}

// ResetHex is Reset, for data whose hex digits, 0x prefixes and all, are in the hex view of the data written since the
// last Reset (or, if that was a ResetHex too, of the data before it), which found no canary. Until the next Reset the
// hex view reads nothing, since it could find only what it found there. The gateway calls it for a body's next
// JSON-unescaped form, when no escape it decoded holds a hex digit or stands for one or for an x.
func (s *Set) ResetHex() {
	s.Reset()
	s.sameHex = true
}

// Scanner looks for one canary: a Set of one, whose Hit is whether it was found.
type Scanner struct{ set Set }

// New returns a Scanner for c, or nil if c is not Valid: an empty or short slot scans nothing.
func New(c string) *Scanner {
	if !Valid(c) {
		return nil
	}
	s := &Scanner{}
	s.set.init([]string{c})
	return s
}

// Write scans p. It never fails.
func (s *Scanner) Write(p []byte) (int, error) { return s.set.Write(p) }

// Hit reports whether anything written so far holds the canary.
func (s *Scanner) Hit() bool { return s != nil && s.set.left == 0 }

// Reset forgets what was written, so s can scan new data without building its forms again.
func (s *Scanner) Reset() { s.set.Reset() }

// Scan reports whether data holds canary c in any form the views cover. An invalid c matches nothing.
func Scan(data []byte, c string) bool {
	s := New(c)
	if s == nil {
		return false
	}
	s.Write(data)
	return s.Hit()
}
