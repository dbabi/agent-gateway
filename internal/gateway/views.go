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
	if bytes.IndexByte(b, '\\') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c != '\\' || i+1 >= len(b) {
			out = append(out, c)
			continue
		}
		i++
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
	return out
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

// maxLine bounds the SSE line sseText holds while it waits for the line's end; a longer line is dropped from the
// view (the raw view still scans it).
const maxLine = 4 << 20

// sseText is the text a client assembles from an SSE stream's delta events: Anthropic's delta.text, partial_json and
// thinking, OpenAI Responses' delta strings, and Chat Completions' choices[].delta content, refusal, and the name
// and arguments of each tool call and of the deprecated function_call.
// feed takes raw stream bytes and returns the delta text of the lines they complete.
type sseText struct {
	line []byte
	skip bool // the current line passed maxLine
}

func (s *sseText) feed(b []byte) []byte {
	var out []byte
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			if !s.skip {
				s.line = append(s.line, b...)
				if len(s.line) > maxLine {
					s.line, s.skip = nil, true
				}
			}
			return out
		}
		if !s.skip {
			s.line = append(s.line, b[:i]...)
			out = append(out, deltaText(bytes.TrimSuffix(s.line, []byte("\r")))...)
		}
		s.line, s.skip = s.line[:0], false
		b = b[i+1:]
	}
	return out
}

// deltaText is the delta text of one SSE line, or nil for any other line.
func deltaText(line []byte) []byte {
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return nil
	}
	var ev struct {
		Delta   json.RawMessage `json:"delta"`
		Choices []struct {
			Delta struct {
				Content      *string `json:"content"`
				Refusal      *string `json:"refusal"` // the SDKs join it into message.refusal, as content into message.content
				FunctionCall call    `json:"function_call"`
				ToolCalls    []struct {
					Function call `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if json.Unmarshal(bytes.TrimSpace(data), &ev) != nil {
		return nil
	}
	var out []byte
	var s string
	var d struct {
		Text, PartialJSON, Thinking string
	}
	switch {
	case json.Unmarshal(ev.Delta, &s) == nil:
		out = append(out, s...)
	case len(ev.Delta) > 0 && json.Unmarshal(ev.Delta, &struct {
		Text        *string `json:"text"`
		PartialJSON *string `json:"partial_json"`
		Thinking    *string `json:"thinking"`
	}{&d.Text, &d.PartialJSON, &d.Thinking}) == nil:
		out = append(append(append(out, d.Text...), d.PartialJSON...), d.Thinking...)
	}
	for _, c := range ev.Choices {
		if c.Delta.Content != nil {
			out = append(out, *c.Delta.Content...)
		}
		if c.Delta.Refusal != nil {
			out = append(out, *c.Delta.Refusal...)
		}
		out = append(append(out, c.Delta.FunctionCall.Name...), c.Delta.FunctionCall.Arguments...)
		for _, t := range c.Delta.ToolCalls {
			out = append(append(out, t.Function.Name...), t.Function.Arguments...)
		}
	}
	return out
}

// call is a Chat Completions function call in a delta: a tool call's, or the deprecated function_call. The SDKs join
// its arguments across deltas, and the Python SDK its name too.
type call struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}
