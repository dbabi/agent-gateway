package gateway

import (
	"bytes"
	"encoding/json"
	"unicode/utf16"
	"unicode/utf8"
)

// The scanners read bytes as they are on the wire. Two encodings sit between those bytes and what a client reads:
// JSON string escapes (a "\n" or "-" inside a value breaks the raw form of a value), and SSE framing (a client
// joins the text of many delta events, so a value split across two events is whole only after the join). These views
// undo each, so the scanners see what the client will.

// unescapeJSON is b with every JSON string escape decoded: \n, \t, \", \\, \/, \b, \f, \r and \uXXXX (surrogate
// pairs joined; a lone surrogate becomes U+FFFD). Bytes outside escapes pass as they are. It never fails.
func unescapeJSON(b []byte) []byte {
	out, _ := unescape(b)
	return out
}

// unescape is unescapeJSON(b), and whether it decoded only escapes that leave the hex digits as they were, with each
// 0x prefix: neither the escape nor what it stands for holds a hex digit, and it stands for no x after a 0. Only \b,
// \f, \u, \x and \X can do otherwise.
func unescape(b []byte) ([]byte, bool) {
	if bytes.IndexByte(b, '\\') < 0 {
		return b, true
	}
	hex := true
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			// the bytes up to the next escape pass as they are, in one copy
			j := bytes.IndexByte(b[i:], '\\')
			if j < 0 {
				return append(out, b[i:]...), hex
			}
			out = append(out, b[i:i+j]...)
			i += j
		}
		if i+1 >= len(b) {
			out = append(out, '\\')
			continue
		}
		i++
		if c := b[i]; c == 'b' || c == 'f' || c == 'u' || c|0x20 == 'x' {
			hex = false
		}
		switch b[i] {
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'u':
			r, n := hex4(b[i+1:])
			if n == 0 {
				out = append(out, '\\', 'u')
				continue
			}
			i += n
			if utf16.IsSurrogate(r) {
				if i+2 < len(b) && b[i+1] == '\\' && b[i+2] == 'u' {
					if r2, n2 := hex4(b[i+3:]); n2 > 0 {
						if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
							out = utf8.AppendRune(out, d)
							i += 2 + n2
							continue
						}
					}
				}
				r = utf8.RuneError
			}
			out = utf8.AppendRune(out, r)
		default: // \" \\ \/ and anything else: the byte itself
			out = append(out, b[i])
		}
	}
	return out, hex
}

// unescapedViews are b with its JSON escapes decoded once, as a JSON parser reads b, and twice, as a client reads
// OpenAI's tool-call arguments: a JSON document inside a JSON string. A level with no escape left to decode is left
// out, so b with no escape has no view.
func unescapedViews(b []byte) [][]byte {
	var vs [][]byte
	for range 2 {
		if bytes.IndexByte(b, '\\') < 0 {
			break
		}
		b = unescapeJSON(b)
		vs = append(vs, b)
	}
	return vs
}

func hex4(b []byte) (rune, int) {
	if len(b) < 4 {
		return 0, 0
	}
	var r rune
	for _, c := range b[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, 0
		}
	}
	return r, 4
}

// unescaper decodes text that comes in pieces as unescapeJSON decodes the whole, as a tool decodes the partial_json or
// arguments deltas it joins (#12): an escape split between two pieces, such as a "\u00" at the end of one and "2d" at
// the start of the next, waits in open for the next piece. A surrogate pair split between two decodes as two U+FFFD,
// not as its one rune: neither can be part of a key or a canary, which are ASCII.
type unescaper struct{ open []byte }

// feed is b, after the open escape, decoded but for an escape at its end that more bytes could still complete, which
// it keeps in open. With last, no more bytes come, and an escape left open is decoded as it stands.
func (u *unescaper) feed(b []byte, last bool) []byte {
	if len(u.open) > 0 {
		b = append(u.open, b...)
	}
	i := len(b)
	if !last {
		i = openEscape(b)
	}
	u.open = bytes.Clone(b[i:])
	return unescapeJSON(b[:i])
}

// openEscape is where b ends in an escape that more bytes could still complete: a "\" that starts one, or a "\u" with
// fewer than four hex digits. It is len(b) if b ends in none.
func openEscape(b []byte) int {
	from := max(0, len(b)-5) // the longest: "\u" and three hex digits
	i := bytes.LastIndexByte(b[from:], '\\')
	if i < 0 {
		return len(b)
	}
	i += from
	if r := b[i+1:]; len(r) > 0 && (r[0] != 'u' || len(bytes.Trim(r[1:], "0123456789abcdefABCDEF")) > 0) {
		return len(b) // a whole escape, such as \n, or a \u that a byte other than a hex digit ends
	}
	j := i
	for j > 0 && b[j-1] == '\\' {
		j--
	}
	if (i-j)%2 == 1 { // b[i] is the second byte of a \\
		return len(b)
	}
	return i
}

// maxLine bounds what sseText holds while it waits for an event's end: the line it reads and the event's data so
// far. Past it, feed fails (event_bytes), and the stream is cut: the view could not read the event.
const maxLine = 4 << 20

// sseText is the text a client assembles from an SSE stream's delta events: Anthropic's delta.text, partial_json and
// thinking, OpenAI Responses' delta strings, and Chat Completions' choices[].delta content, refusal, and the arguments
// of each tool call and of the deprecated function_call, and their names where no arguments come beside them, each
// block's after the text its start event carries. It reads the stream as the SSE spec and the SDKs do, whatever the
// upstream's framing: a line ends at CR, LF or CRLF, and an event's data lines are joined with LF and parsed at the
// empty line that ends it. A client that parses each data line alone reads them too, so an event whose data lines the
// two read as different text fails (event_lines): no one text is what both read. So does a line that starts with a
// BOM: Claude Code's reader and the TypeScript SDKs' drop one there, and the Python SDKs' keep it, so the line is a
// data line, or an event's end, for one and no field for the other.
type sseText struct {
	line  []byte // the line being read
	data  []byte // the event's data lines so far, each ended by LF
	lines int    // how many
	cr    bool   // the last line ended at a CR: an LF next is part of its end
	n     int64  // the bytes fed so far
	end   int64  // where the last event ended: the offset just past its empty line
}

// feed takes raw stream bytes and returns the delta text of the events they complete, or why it can't read on: what
// it holds passed maxLine (event_bytes), or an event's data lines, or a line behind a BOM, read as two texts
// (event_lines). Only the new bytes are searched for a line end, so a line open across many reads is not searched
// again on each (#31).
func (s *sseText) feed(b []byte) ([]byte, string) {
	var out []byte
	for len(b) > 0 {
		if s.cr {
			s.cr = false
			if b[0] == '\n' { // the LF of a CRLF
				b = b[1:]
				if s.n++; s.end == s.n-1 {
					s.end = s.n // it ended the event, and goes out with it
				}
				continue
			}
		}
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			i = len(b)
		}
		s.line = append(s.line, b[:i]...)
		if len(s.line)+len(s.data) > maxLine {
			return out, "event_bytes"
		}
		s.n += int64(i)
		if i == len(b) {
			break
		}
		s.cr = b[i] == '\r'
		s.n++
		b = b[i+1:]
		t, why := s.endLine()
		if out = append(out, t...); why != "" {
			return out, why
		}
	}
	return out, ""
}

// endLine reads the line that just ended: a data line adds its value to the event's data, and an empty line ends the
// event, with the event's delta text.
func (s *sseText) endLine() ([]byte, string) {
	line := s.line
	s.line = s.line[:0]
	if bytes.HasPrefix(line, []byte("\xef\xbb\xbf")) { // no vendor sends a BOM, so any line behind one fails
		return nil, "event_lines"
	}
	if len(line) == 0 {
		s.end = s.n
		return s.dispatch()
	}
	if name, value, _ := bytes.Cut(line, []byte(":")); string(name) == "data" {
		s.data = append(append(s.data, value...), '\n')
		s.lines++
	}
	return nil, ""
}

// dispatch is the delta text of the event that just ended, as an SDK reads it, joined, and as a client that parses
// each data line alone reads it: or event_lines, if the two differ. Data that is not one JSON document fails an
// SDK's parse, and its stream with it, so only the client that reads line by line reads on.
func (s *sseText) dispatch() ([]byte, string) {
	defer func() { s.data, s.lines = s.data[:0], 0 }()
	if s.lines == 0 {
		return nil, ""
	}
	data := s.data[:len(s.data)-1] // the last LF goes, as the spec says
	if s.lines == 1 {
		return deltaText(data), ""
	}
	var each []byte
	for _, d := range bytes.Split(data, []byte("\n")) {
		each = append(each, deltaText(d)...)
	}
	if json.Valid(data) && !bytes.Equal(deltaText(data), each) {
		return nil, "event_lines"
	}
	return each, ""
}

// deltaText is the delta text of one event's data, or the text a start event opens a block with. Each field is read
// alone, as a JavaScript or Python client reads the fields it knows: one of another type adds nothing and hides none
// of the others. Names match exactly, and of two members with one name the last counts, as JSON.parse and json.loads
// read them; encoding/json's structs fold case.
func deltaText(data []byte) []byte {
	ev := object(data)
	var out []byte
	add := func(o map[string]json.RawMessage, names ...string) {
		for _, n := range names {
			out = append(out, str(o[n])...)
		}
	}
	// a call's name counts only in a delta with no arguments text, where OpenAI sends it, at the call's start: the
	// SDKs keep the name apart from the arguments, so one an upstream repeats beside each arguments delta would split
	// them in the text (#12). The raw and per-event checks still read every name.
	call := func(o map[string]json.RawMessage) {
		if str(o["arguments"]) == "" {
			add(o, "name")
		}
		add(o, "arguments")
	}
	out = append(out, str(ev["delta"])...)                       // OpenAI Responses
	add(object(ev["delta"]), "text", "partial_json", "thinking") // Anthropic
	for _, c := range array(ev["choices"]) {                     // Chat Completions
		d := object(object(c)["delta"])
		add(d, "content", "refusal") // the SDKs join refusal into message.refusal, as content into message.content
		// a tool call's function, and the deprecated function_call: the SDKs join their arguments across deltas,
		// and the Python SDK their names too
		call(object(d["function_call"]))
		for _, t := range array(d["tool_calls"]) {
			call(object(object(t)["function"]))
		}
	}
	// the SDKs start a block's text with the one its start event carries, and append the block's deltas to it. Only
	// the start events count: a done event repeats a whole block, and response.completed the whole reply.
	start := func(b []byte) {
		o := object(b)
		add(o, "text", "thinking", "arguments")
		for _, p := range array(o["content"]) {
			add(object(p), "text")
		}
	}
	switch str(ev["type"]) {
	case "message_start": // Anthropic: the content a message starts with
		for _, b := range array(object(ev["message"])["content"]) {
			start(b)
		}
	case "content_block_start":
		start(ev["content_block"])
	case "response.created": // OpenAI Responses: the output a response starts with
		for _, b := range array(object(ev["response"])["output"]) {
			start(b)
		}
	case "response.output_item.added":
		start(ev["item"])
	case "response.content_part.added":
		start(ev["part"])
	}
	return out
}

// object, array and str read b as a client that expects that type of value: anything else, or nothing, is empty.
func object(b []byte) map[string]json.RawMessage {
	var o map[string]json.RawMessage
	json.Unmarshal(b, &o)
	return o
}

func array(b []byte) []json.RawMessage {
	var a []json.RawMessage
	json.Unmarshal(b, &a)
	return a
}

func str(b []byte) string {
	var s string
	json.Unmarshal(b, &s)
	return s
}
