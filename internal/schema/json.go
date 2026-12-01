package schema

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

// MaxDepth and MaxValues cap a request body's JSON before the gateway builds its tree: the tree costs tens of bytes a
// value whatever the body's size, and the checks recurse once a level. The recorded Claude Code and Codex requests
// nest 10 to 16 levels deep, in their tool schemas; a long session adds values, not levels.
const (
	MaxDepth  = 64
	MaxValues = 1 << 18
)

var (
	errTooDeep = errors.New("too deep")
	errTooMany = errors.New("too many values")
)

// errSyntax is every refusal but a cap's: decodeRej words them all alike.
var errSyntax = errors.New("not one JSON value with unique keys")

// decodeLimited is one JSON value with numbers as json.Number, no repeated key at any depth and nothing after it,
// within depth and values: the vendor must parse the bytes the gateway checked as the gateway did. b is valid UTF-8,
// as Validate checks first. It reads b once and counts the values and levels as it goes, so no tree grows past its
// caps (#10). Before, a token walk read b for the caps, and encoding/json then decoded it again. That walk and decode,
// from agentbox internal/ops (DecodeLimited, walkJSON; Apache-2.0, same owner), are kept as the oracle FuzzDecodeOracle
// checks this against (json_oracle_test.go): the tree, which bodies are refused, and which for a cap, since a value is
// counted wherever the walk counted one.
func decodeLimited(b []byte, depth, values int) (any, error) {
	d := &decoder{b: b, depth: depth, values: values}
	v, err := d.value(0)
	if err == nil && d.space() < len(b) {
		err = errSyntax // more after the value
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

// decoder reads JSON from b at i, n values in so far, within depth and values (0 is no cap).
type decoder struct {
	b             []byte
	i, n          int
	depth, values int
}

// space skips JSON whitespace, and returns where it ends.
func (d *decoder) space() int {
	for ; d.i < len(d.b); d.i++ {
		if c := d.b[d.i]; c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			break
		}
	}
	return d.i
}

// count counts a value about to be read. The token walk counted one wherever it found more to read, even what then
// failed to parse, so this does too.
func (d *decoder) count() error {
	if d.n++; d.values > 0 && d.n > d.values {
		return errTooMany
	}
	return nil
}

// value counts the value at i, then reads it, lev levels in.
func (d *decoder) value(lev int) (any, error) {
	if err := d.count(); err != nil {
		return nil, err
	}
	return d.read(lev)
}

func (d *decoder) read(lev int) (any, error) {
	if d.space() == len(d.b) {
		return nil, errSyntax
	}
	switch c := d.b[d.i]; c {
	case '{', '[':
		if d.depth > 0 && lev >= d.depth {
			return nil, errTooDeep
		}
		d.i++
		if c == '{' {
			return d.object(lev + 1)
		}
		return d.array(lev + 1)
	case '"':
		s, err := d.str()
		if err != nil {
			return nil, err
		}
		return s, nil
	case 't':
		return d.literal("true", true)
	case 'f':
		return d.literal("false", false)
	case 'n':
		return d.literal("null", nil)
	}
	return d.number()
}

func (d *decoder) literal(lit string, v any) (any, error) {
	if string(d.b[d.i:min(len(d.b), d.i+len(lit))]) != lit {
		return nil, errSyntax
	}
	d.i += len(lit)
	return v, nil
}

// object reads an object's members, after its '{'.
func (d *decoder) object(lev int) (any, error) {
	m := map[string]any{}
	if d.space() < len(d.b) && d.b[d.i] == '}' {
		d.i++
		return m, nil
	}
	for {
		if d.space() == len(d.b) || d.b[d.i] != '"' {
			return nil, errSyntax
		}
		k, err := d.str()
		if err != nil {
			return nil, err
		}
		if _, ok := m[k]; ok {
			return nil, errSyntax // a repeated key
		}
		if err := d.count(); err != nil {
			return nil, err
		}
		if d.space() == len(d.b) || d.b[d.i] != ':' {
			return nil, errSyntax
		}
		d.i++
		v, err := d.read(lev)
		if err != nil {
			return nil, err
		}
		m[k] = v
		if d.space() == len(d.b) {
			return nil, errSyntax
		}
		switch d.b[d.i] {
		case ',':
			d.i++
		case '}':
			d.i++
			return m, nil
		default:
			return nil, errSyntax
		}
	}
}

// array reads an array's elements, after its '['. The token walk counted an element wherever the next byte was not
// one that ends an array or an object, so this does too, even where no comma comes first.
func (d *decoder) array(lev int) (any, error) {
	a := []any{}
	for {
		if d.space() == len(d.b) || d.b[d.i] == '}' {
			return nil, errSyntax
		}
		if d.b[d.i] == ']' {
			d.i++
			return a, nil
		}
		if len(a) > 0 {
			if d.b[d.i] != ',' {
				if err := d.count(); err != nil {
					return nil, err
				}
				return nil, errSyntax
			}
			d.i++
		}
		v, err := d.value(lev)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
}

// str reads the string whose opening quote is at i, unquoted as encoding/json unquotes it: a control byte or an
// escape it does not know is refused, and a \u surrogate not in a pair becomes U+FFFD. Its text up to each escape is
// copied whole.
func (d *decoder) str() (string, error) {
	b, i := d.b, d.i+1
	end := closing(b, i)
	if end < 0 {
		return "", errSyntax
	}
	j := i + plain(b[i:end])
	if j == end {
		d.i = end + 1
		return string(b[i:end]), nil
	}
	var s strings.Builder
	s.Grow(end - i) // no escape decodes to more bytes than it has
	for {
		s.Write(b[i:j])
		if j == end {
			d.i = end + 1
			return s.String(), nil
		}
		n := unescape(&s, b[j:end])
		if n == 0 {
			return "", errSyntax
		}
		i = j + n
		j = i + plain(b[i:end])
	}
}

// closing is the index of the quote that ends a string whose text starts at i: the first one after an even run of
// backslashes, or -1 if there is none.
func closing(b []byte, i int) int {
	for {
		q := bytes.IndexByte(b[i:], '"')
		if q < 0 {
			return -1
		}
		q += i
		k := q
		for k > i && b[k-1] == '\\' {
			k--
		}
		if (q-k)%2 == 0 {
			return q
		}
		i = q + 1
	}
}

// plain is the length of p up to its first backslash or control byte. It reads 8 bytes at a time: in each, the high
// bit of a byte below 0x20 or of a backslash's XOR with 0x5c is set by the subtraction, and the lowest bit set is the
// first such byte (a borrow sets bits only above it).
func plain(p []byte) int {
	const ones, highs = 0x0101010101010101, 0x8080808080808080
	i := 0
	for ; i+8 <= len(p); i += 8 {
		w := binary.LittleEndian.Uint64(p[i:])
		bs := w ^ '\\'*ones
		if m := ((w-' '*ones)&^w | (bs-ones)&^bs) & highs; m != 0 {
			return i + bits.TrailingZeros64(m)/8
		}
	}
	for ; i < len(p) && p[i] != '\\' && p[i] >= ' '; i++ {
	}
	return i
}

// unescape writes to s what the escape that starts p decodes to, and returns its length, or 0 if p starts with a
// control byte or an escape JSON does not have.
func unescape(s *strings.Builder, p []byte) int {
	if len(p) < 2 || p[0] != '\\' {
		return 0
	}
	switch c := p[1]; c {
	case '"', '\\', '/':
		s.WriteByte(c)
	case 'b':
		s.WriteByte('\b')
	case 'f':
		s.WriteByte('\f')
	case 'n':
		s.WriteByte('\n')
	case 'r':
		s.WriteByte('\r')
	case 't':
		s.WriteByte('\t')
	case 'u':
		r := u4(p)
		if r < 0 {
			return 0
		}
		if utf16.IsSurrogate(r) {
			if pair := utf16.DecodeRune(r, u4(p[6:])); pair != unicode.ReplacementChar {
				s.WriteRune(pair)
				return 12
			}
			r = unicode.ReplacementChar
		}
		s.WriteRune(r)
		return 6
	default:
		return 0
	}
	return 2
}

// u4 is the rune of the \uXXXX escape that starts p, or -1.
func u4(p []byte) rune {
	if len(p) < 6 || p[0] != '\\' || p[1] != 'u' {
		return -1
	}
	var r rune
	for _, c := range p[2:6] {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c -= 'a' - 10
		case 'A' <= c && c <= 'F':
			c -= 'A' - 10
		default:
			return -1
		}
		r = r<<4 | rune(c)
	}
	return r
}

// number reads a number as JSON's grammar has it, and keeps its text. One that a float64 cannot hold is refused, as the
// token walk, which decoded each number to a float64, refused it.
func (d *decoder) number() (any, error) {
	b, i := d.b, d.i
	digits := func() int {
		k := i
		for i < len(b) && '0' <= b[i] && b[i] <= '9' {
			i++
		}
		return i - k
	}
	if i < len(b) && b[i] == '-' {
		i++
	}
	switch {
	case i < len(b) && b[i] == '0':
		i++
	case digits() == 0:
		return nil, errSyntax
	}
	if i < len(b) && b[i] == '.' {
		if i++; digits() == 0 {
			return nil, errSyntax
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		if i++; i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if digits() == 0 {
			return nil, errSyntax
		}
	}
	s := string(b[d.i:i])
	if _, err := strconv.ParseFloat(s, 64); err != nil {
		return nil, errSyntax
	}
	d.i = i
	return json.Number(s), nil
}

// decodeRej is the refusal of a body decodeLimited refused, at the body's root.
func decodeRej(err error) *Rejection {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errTooDeep):
		return &Rejection{What: "field", Ptr: "/", Wording: fmt.Sprintf("the request body nests JSON deeper than %d levels", MaxDepth)}
	case errors.Is(err, errTooMany):
		return &Rejection{What: "field", Ptr: "/", Wording: fmt.Sprintf("the request body holds more than %d JSON values", MaxValues)}
	}
	return &Rejection{What: "field", Ptr: "/", Wording: "the request body is not one JSON object with unique keys"}
}

// encodeJSON is v with no HTML escaping and no trailing newline.
func encodeJSON(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}
